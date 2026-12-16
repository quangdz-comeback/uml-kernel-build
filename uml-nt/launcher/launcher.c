/* launcher.c — uml-nt M1.8: launch the freestanding UML kernel (D2/D9).
 *
 * The launcher is a plain mingw PE program. It:
 *   1. resolves every NT API the kernel may call into a versioned
 *      `struct uml_nt_api_table` (D9) — the kernel itself never parses
 *      PE/PEB;
 *   2. maps vmlinux.elf (ELF64 ET_EXEC) at its fixed vaddrs (S3 recipe:
 *      one 64K-granularity reservation, per-segment commit+protect);
 *   3. creates the pagefile-backed guest-RAM section (kernel maps views
 *      of it on demand, see os-Windows/process.c os_map_memory);
 *   4. builds `struct uml_boot_info` + argv/envp ON the fresh kernel
 *      stack, then switches rsp and jumps to the ELF entry with
 *      [rsp] = boot-info pointer — the handoff _start consumes.
 *
 * Same process afterwards: the kernel IS the process image now; when it
 * panics ("no rootfs" at M1) it terminates the process itself.
 *
 * Includes ntabi.h + boot-info.h straight from the kernel overlay —
 * one header source for launcher and kernel, so ABI drift fails to
 * compile here instead of failing silently at boot.
 */
#include "memparse.h"
#include <windows.h>
/* ntdll-types: OBJECT_ATTRIBUTES + IO_STATUS_BLOCK live here, not in
 * winnt.h. ntabi.h (below) reuses the host types in PE mode (D9). */
#include <winternl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "ntabi.h"
#include "boot-info.h"

/* ---- tiny ELF64 reader (S3 recipe) ------------------------------------ */
typedef struct {
	uint8_t e_ident[16];
	uint16_t e_type, e_machine;
	uint32_t e_version;
	uint64_t e_entry, e_phoff, e_shoff;
	uint32_t e_flags;
	uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
		 e_shstrndx;
} elf64_ehdr;

typedef struct {
	uint32_t p_type, p_flags;
	uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
} elf64_phdr;

#define PT_LOAD 1
#define GRAN    0x10000ULL /* NT allocation granularity (64K, S3 lesson) */

/* Shadow VA for the full physmem section — above wine's low/dos zone
 * and its preloads, well below the 0x60000000 kernel image area. */
#define UML_PHYSMEM_SHADOW_VA 0x48000000ULL

static void die(const char *what, unsigned long gle)
{
	fprintf(stderr, "launcher: %s failed (gle=%lu)\n", what, gle);
	exit(2);
}

/* S523: BREADCRUMBS + A NAMED HOST FAULT.
 *
 * The launcher process IS the kernel's host: rc=139 (SIGSEGV) at ~957 lines,
 * 3/3 attempts, with no WER dump and nothing in the log but the shell's own
 * "Segmentation fault" line. So two cheap witnesses, both launcher-side:
 *
 *   [lch] phase=… pid=… h=…     one line per startup/teardown step, so a death
 *                               between two lines names the step it died in
 *   [lch-fault] code= addr= rip= (module+off) frames=[…]   the OS's own
 *                               exception record + the return-address stack,
 *                               printed from a top-level filter BEFORE the
 *                               process dies (the dump still happens; the filter
 *                               returns CONTINUE_SEARCH).
 */
static HANDLE g_job;	/* S523: declared before its first use in [lch] */

static int lch_exit_rc;		/* S531 */
static char g_lch_modbase[64];	/* S542 */
static char g_lch_modsize[64];
extern int lch_hook_calls;	/* S531: called by launcher_dump, defined below */

static void lch_exit_print(void)
{
	fprintf(stderr, "[lch] exit child_rc=%d self_rc=%d\n",
		lch_hook_calls, lch_exit_rc);
	fflush(stderr);
}

static void lch_phase(const char *phase)
{
	fprintf(stderr, "[lch] phase=%s pid=%lu job=%p\n", phase,
		(unsigned long)GetCurrentProcessId(), g_job);
	fflush(stderr);
}

static LONG WINAPI lch_filter(EXCEPTION_POINTERS *ep)
{
	void *frames[8];
	unsigned short n, i;
	EXCEPTION_RECORD *er = ep != NULL ? ep->ExceptionRecord : NULL;
	CONTEXT *ctx = ep != NULL ? ep->ContextRecord : NULL;

	/* S536 (3): for an ACCESS_VIOLATION the two info words are the whole
	 * answer — info[0]=0 read / 1 write, info[1]=the address touched — and
	 * 535 showed the kernel's unowned copy of this record can be empty
	 * (code=0 addr=0). The host record is never empty. */
	fprintf(stderr, "[lch-fault] code=%08lx addr=%p info0=%llx info1=%llx "
		"nparams=%lu rip=%p rsp=%p rbp=%p\n",
		er != NULL ? (unsigned long)er->ExceptionCode : 0ul,
		er != NULL ? er->ExceptionAddress : NULL,
		er != NULL && er->NumberParameters > 0 ?
			(unsigned long long)er->ExceptionInformation[0] : 0ull,
		er != NULL && er->NumberParameters > 1 ?
			(unsigned long long)er->ExceptionInformation[1] : 0ull,
		er != NULL ? (unsigned long)er->NumberParameters : 0ul,
		ctx != NULL ? (void *)(uintptr_t)ctx->Rip : NULL,
		ctx != NULL ? (void *)(uintptr_t)ctx->Rsp : NULL,
		ctx != NULL ? (void *)(uintptr_t)ctx->Rbp : NULL);
	n = RtlCaptureStackBackTrace(0, 8, frames, NULL);
	fprintf(stderr, "[lch-fault] frames=%u [", (unsigned)n);
	for (i = 0; i < n; i++) {
		MEMORY_BASIC_INFORMATION mbi;
		unsigned long long off = 0;
		char mod[64] = "?";

		if (ctx != NULL && i == 0 && ctx->Rip != 0)
			frames[0] = (void *)(uintptr_t)ctx->Rip;
		if (VirtualQuery(frames[i], &mbi, sizeof(mbi)) != 0 &&
		    mbi.AllocationBase != NULL) {
			off = (unsigned long long)(uintptr_t)frames[i] -
			      (unsigned long long)(uintptr_t)mbi.AllocationBase;
			GetModuleFileNameA((HMODULE)mbi.AllocationBase, mod,
					   sizeof(mod));
		}
		fprintf(stderr, "%s%p(%s+0x%llx)", i ? " " : "", frames[i],
			mod, off);
	}
	fprintf(stderr, "]\n");
	fflush(stderr);
	return EXCEPTION_CONTINUE_SEARCH;	/* still die; the dump still happens */
}

/* ---- D9: resolve the whole table, fail loudly on any miss ------------- */
static struct uml_nt_api_table g_api;

/* M5.6b: the launcher's own kill-on-close job. The kernel runs IN
 * this process and hands the handle to every spawn (stub.exe,
 * netstack) — the launcher dying for ANY reason (panic, crash,
 * taskkill, normal exit) makes Windows take the whole tree down.
 * Before this, a dead kernel left stub.exe park_forever-ing on the
 * real machine (nobody left to terminate it). */
static void create_boot_job(void)
{
	JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;

	g_job = CreateJobObjectW(NULL, NULL);
	if (g_job == NULL)
		die("CreateJobObjectW", GetLastError());
	memset(&li, 0, sizeof(li));
	li.BasicLimitInformation.LimitFlags =
		JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
	if (!SetInformationJobObject(g_job,
				     JobObjectExtendedLimitInformation,
				     &li, sizeof(li)))
		die("SetInformationJobObject", GetLastError());
	/* Nested jobs (Win8+): a runner-owned parent job combs fine —
	 * this process ends up in both, our kill-on-close still fires
	 * on OUR handle's closure. Warn-and-continue (not die): the
	 * property is a real-machine guarantee; wine's job support is
	 * best-effort and the wine boot gate must stay green. */
	if (!AssignProcessToJobObject(g_job, GetCurrentProcess()))
		fprintf(stderr, "[launcher] job self-assign failed "
			"(gle=%lu) — zombie children possible on this "
			"host\n", GetLastError());
}


/* Shelley 216: when a conn dies, the launcher — still alive, still holding
 * the handle — writes a minidump of that process. A dump taken from inside
 * the dying process cannot work: TerminateProcess takes the watchdog with
 * it. This one runs in a different process and outlives the target. */
int (*uml_nt_dump_hook)(unsigned long pid);

int lch_hook_calls;	/* S531: how many child deaths the kernel reported */

static int launcher_dump(unsigned long pid)
{
	lch_hook_calls++;
	typedef BOOL (WINAPI *mwd_t)(HANDLE, DWORD, HANDLE, int, void *, void *,
				     void *);
	static mwd_t mwd;
	static int tries;
	JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acc;
	HANDLE proc, file;
	char path[MAX_PATH];
	BOOL ok;

	if (mwd == NULL && tries++ == 0) {
		HMODULE dbg = LoadLibraryA("dbghelp.dll");

		if (dbg != NULL)
			mwd = (mwd_t)GetProcAddress(dbg, "MiniDumpWriteDump");
		if (mwd == NULL) {
			fprintf(stderr, "[dump] dbghelp unavailable (gle=%lu)\n",
				GetLastError());
			return 0;
		}
	}
	if (mwd == NULL)
		return 0;
	/* what the OS itself thinks happened to our job */
	if (g_job && QueryInformationJobObject(g_job,
			JobObjectBasicAccountingInformation, &acc,
			sizeof(acc), NULL))
		fprintf(stderr, "[job] terminated_processes=%lu "
			"active=%lu total_user=%lld total_kernel=%lld\n",
			(unsigned long)acc.TotalTerminatedProcesses,
			(unsigned long)acc.ActiveProcesses,
			(long long)acc.ThisPeriodTotalUserTime.QuadPart,
			(long long)acc.ThisPeriodTotalKernelTime.QuadPart);
	proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
	if (proc == NULL) {
		fprintf(stderr, "[dump] OpenProcess(%lu) failed gle=%lu\n",
			pid, GetLastError());
		return 0;
	}
	GetTempPathA(sizeof(path), path);
	snprintf(path + strlen(path), sizeof(path) - strlen(path),
		 "stub-death-%lu.dmp", pid);
	file = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
			   FILE_ATTRIBUTE_NORMAL, NULL);
	if (file == INVALID_HANDLE_VALUE) {
		fprintf(stderr, "[dump] CreateFile(%s) failed gle=%lu\n", path,
			GetLastError());
		CloseHandle(proc);
		return 0;
	}
	/* ruling 217: thread context + module list is what we need, and a
	 * full-memory dump of a 1 GiB guest can blow the artifact limit. */
	ok = mwd(proc, (DWORD)pid, file,
		 0x00000004 /*WithProcessThreadData*/ |
		 0x00040000 /*WithThreadInfo*/ |
		 0x00000020 /*WithUnloadedModules*/,
		 NULL, NULL, NULL);
	fprintf(stderr, "[dump] pid %lu -> %s : %s (gle=%lu)\n", pid, path,
		ok ? "written" : "FAILED", GetLastError());
	CloseHandle(file);
	CloseHandle(proc);
	return ok ? 1 : 0;
}

#define RESOLVE(field, mod, name)                                          \
	do {                                                               \
		g_api.field = (typeof(g_api.field))GetProcAddress(mod, name); \
		if (g_api.field == NULL) {                              \
			fprintf(stderr, "launcher: missing export %s\n",\
				name);                                   \
			exit(2);                                         \
		}                                                        \
	} while (0)

static void resolve_api_table(void)
{
	HMODULE ntdll = GetModuleHandleA("ntdll.dll");
	HMODULE k32 = GetModuleHandleA("kernel32.dll");

	if (ntdll == NULL || k32 == NULL)
		die("GetModuleHandle", GetLastError());

	g_api.version = UML_NT_API_VERSION;
	g_api.size = sizeof(g_api);
	g_api.heap = GetProcessHeap();

	RESOLVE(NtCreateFile, ntdll, "NtCreateFile");
	RESOLVE(NtWriteFile, ntdll, "NtWriteFile");
	RESOLVE(NtReadFile, ntdll, "NtReadFile");
	RESOLVE(NtWaitForSingleObject, ntdll, "NtWaitForSingleObject");
	RESOLVE(NtClose, ntdll, "NtClose");
	RESOLVE(NtDelayExecution, ntdll, "NtDelayExecution");
	RESOLVE(NtCreateEvent, ntdll, "NtCreateEvent");
	RESOLVE(NtSetEvent, ntdll, "NtSetEvent");

	RESOLVE(QueryPerformanceCounter, k32, "QueryPerformanceCounter");
	/* Shelley 189: mini-debugger exports (diagnostics only) */
	RESOLVE(WaitForDebugEvent, k32, "WaitForDebugEvent");
	RESOLVE(ContinueDebugEvent, k32, "ContinueDebugEvent");
	RESOLVE(DebugActiveProcess, k32, "DebugActiveProcess");
	RESOLVE(DebugSetProcessKillOnExit, k32, "DebugSetProcessKillOnExit");
	RESOLVE(QueryPerformanceFrequency, k32, "QueryPerformanceFrequency");
	RESOLVE(GetSystemTimePreciseAsFileTime, k32,
		"GetSystemTimePreciseAsFileTime");
	RESOLVE(GetProcessTimes, k32, "GetProcessTimes");
	RESOLVE(CreateWaitableTimerExW, k32, "CreateWaitableTimerExW");
	RESOLVE(SetWaitableTimer, k32, "SetWaitableTimer");
	RESOLVE(CancelWaitableTimer, k32, "CancelWaitableTimer");

	RESOLVE(RtlAllocateHeap, ntdll, "RtlAllocateHeap");
	RESOLVE(RtlFreeHeap, ntdll, "RtlFreeHeap");
	RESOLVE(VirtualAlloc, k32, "VirtualAlloc");
	RESOLVE(VirtualFree, k32, "VirtualFree");
	RESOLVE(VirtualProtect, k32, "VirtualProtect");
	RESOLVE(VirtualQuery, k32, "VirtualQuery");
	RESOLVE(DiscardVirtualMemory, k32, "DiscardVirtualMemory");

	/* M1.7 additions */
	RESOLVE(CreateThread, k32, "CreateThread");
	RESOLVE(GetCurrentProcessId, k32, "GetCurrentProcessId");
	RESOLVE(NtTerminateProcess, ntdll, "NtTerminateProcess");
	RESOLVE(NtMapViewOfSection, ntdll, "NtMapViewOfSection");
	RESOLVE(NtUnmapViewOfSection, ntdll, "NtUnmapViewOfSection");
	RESOLVE(NtProtectVirtualMemory, ntdll, "NtProtectVirtualMemory");
	RESOLVE(RtlGetLastWin32Error, ntdll, "RtlGetLastWin32Error");
	RESOLVE(CloseHandle, k32, "CloseHandle");
        RESOLVE(GetEnvironmentVariableA, k32, "GetEnvironmentVariableA");
	RESOLVE(CreateFileMappingW, k32, "CreateFileMappingW");
	RESOLVE(CreateEventW, k32, "CreateEventW");
	RESOLVE(MapViewOfFileEx, k32, "MapViewOfFileEx");
	RESOLVE(UnmapViewOfFile, k32, "UnmapViewOfFile");

	/* M5.6b: the kernel assigns spawned children to the launcher's
	 * kill-on-close job (boot-info v4) — see create_boot_job(). */
	RESOLVE(AssignProcessToJobObject, k32, "AssignProcessToJobObject");
	RESOLVE(CreateProcessA, k32, "CreateProcessA");
	RESOLVE(ResumeThread, k32, "ResumeThread");
	/* D9 v5: the pivot sampler (kernel reads a running stub
	 * thread's CONTEXT between two rounds). */
	RESOLVE(SuspendThread, k32, "SuspendThread");
	RESOLVE(GetThreadContext, k32, "GetThreadContext");
	RESOLVE(GetExitCodeProcess, k32, "GetExitCodeProcess");
	RESOLVE(VirtualQueryEx, k32, "VirtualQueryEx");
	RESOLVE(ReadProcessMemory, k32, "ReadProcessMemory");
	RESOLVE(WaitForMultipleObjects, k32, "WaitForMultipleObjects");

	/* M3.5 additions (ubd host files) */
	RESOLVE(GetFileSizeEx, k32, "GetFileSizeEx");

	/* M3.8: kernel crash reporter (loud native faults) */
	RESOLVE(AddVectoredExceptionHandler, k32,
		"AddVectoredExceptionHandler");

	/* M5.1a: winsock for the kernel's TCP channel (D8 — no AF_UNIX).
	 * Loaded at runtime (LoadLibrary + GetProcAddress): no link-time
	 * ws2_32 dependency, same D9 shape as every other export. */
	{
		HMODULE ws2 = LoadLibraryA("ws2_32.dll");

		if (ws2 == NULL)
			die("LoadLibraryA(ws2_32.dll)", GetLastError());
		RESOLVE(WSAStartup, ws2, "WSAStartup");
		RESOLVE(socket, ws2, "socket");
		RESOLVE(closesocket, ws2, "closesocket");
		RESOLVE(connect, ws2, "connect");
		RESOLVE(send, ws2, "send");
		RESOLVE(recv, ws2, "recv");
		RESOLVE(WSACreateEvent, ws2, "WSACreateEvent");
		RESOLVE(WSACloseEvent, ws2, "WSACloseEvent");
		RESOLVE(WSAEventSelect, ws2, "WSAEventSelect");
		RESOLVE(WSAGetLastError, ws2, "WSAGetLastError");
	}

	fprintf(stderr, "[launcher] D9 table v%u: %u bytes, all exports "
			"resolved\n", g_api.version, g_api.size);
}

/* ---- guest physmem: pagefile-backed section --------------------------- */
#define DEFAULT_PHYSMEM UML_NT_MEM_DEFAULT /* section is the ceiling; the
					    * kernel's mem= picks the size */
#define GUEST_RAM_VA 0x60000000ULL

/* The ceiling is arithmetic, not taste: the guest bank starts at
 * GUEST_RAM_VA and must not cross the KUSER_SHARED_DATA page at 0x7FFE0000,
 * and the vmalloc band lives directly above the bank with a VMALLOC_OFFSET
 * hole. Everything below is derived, and a request above it is refused with
 * the number that was asked for and the number that is possible — never by
 * dying later inside setup_physmem. */
#define KUSER_SHARED_DATA_VA 0x7FFE0000ULL
#define VMALLOC_OFFSET_MIN   (8ULL << 20)
#define BAND_MIN             (64ULL << 20)
static unsigned long long g_physmem_size = DEFAULT_PHYSMEM;
static unsigned long long g_band_size = 256ULL << 20;

static unsigned long long physmem_ceiling(void)
{
	unsigned long long room = KUSER_SHARED_DATA_VA - GUEST_RAM_VA;

	if (room <= VMALLOC_OFFSET_MIN + BAND_MIN)
		return DEFAULT_PHYSMEM;
	return room - VMALLOC_OFFSET_MIN - BAND_MIN;
}

/* Guest RAM lives at [GUEST_RAM_VA, GUEST_RAM_VA + physmem) — ONE view
 * of the section covering the whole bank, image loaded straight into
 * it. This is the memfd analogue: guest physical X == GUEST_RAM_VA+X,
 * so os_map_memory is identity and fd-style r/w is a memcpy. */

static HANDLE create_physmem_section(unsigned long long size, void **base)
{
	/* PAGE_EXECUTE_READWRITE on the section: guest RAM is mapped
	 * RWX (guest code lives in it) — a PAGE_READWRITE section makes
	 * execute views fail with STATUS_ACCESS_DENIED (c0000022,
	 * verified under wine at M1.8).
	 *
	 * M2: inheritable — the kernel passes the handle value on the
	 * stub.exe command line (S5 bootstrap pattern). */
	SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
	HANDLE sec = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa,
					PAGE_EXECUTE_READWRITE,
					(DWORD)(size >> 32), (DWORD)size,
					NULL);
	PVOID at = (PVOID)(uintptr_t)GUEST_RAM_VA;
	SIZE_T view_size = 0;
	NTSTATUS s;

	if (sec == NULL)
		die("CreateFileMapping (physmem)", GetLastError());

	s = g_api.NtMapViewOfSection(sec, UML_NT_CURRENT_PROCESS, &at, 0, 0,
				     NULL, &view_size, 1 /* ViewShare */, 0,
				     PAGE_EXECUTE_READWRITE);
	if (s < 0 || (uintptr_t)at != GUEST_RAM_VA) {
		fprintf(stderr, "launcher: map guest RAM at 0x%llx failed "
			"%08x (base=%p)\n", GUEST_RAM_VA, s, at);
		exit(2);
	}
	*base = at;
	return sec;
}

/* ---- the kernel's out-of-RAM VA band (vmalloc) -------------------------
 * Reserve EARLY — before any CRT heap allocation can claim the free
 * region right above the section view. The kernel's out-of-RAM maps
 * back into this band with private 64K blocks (os_map_memory), and
 * the band's base is upstream-fixed: VMALLOC_START = mem-end +
 * VMALLOC_OFFSET (8MiB) — with mem=120M that is 0x68000000,
 * immediately above the flat view. Run 36793426224: an unplaced
 * allocation (heap-segment class) squatted there, every block commit
 * failed and the timer thread wrote an unbacked page. Reserved here
 * the band is exclusive: address space only, no commit charge; see
 * band_size below for the sizing vs the 2GiB line. */
static void reserve_vmalloc_band(void)
{
	unsigned long long band = GUEST_RAM_VA + g_physmem_size;
	/* 256MiB: the free gap under the 2GiB line is 384MiB minus the
	 * KUSER_SHARED_DATA page at 0x7FFE0000 (a 512MiB request
	 * crossed it — gle=487, run 36794554367); 256MiB covers band
	 * ends for any mem= up to the section ceiling (mem=128M: band
	 * [0x68800000, 0x70800000)) with 120MiB spare. */
	SIZE_T band_size = (SIZE_T)g_band_size;
	PVOID r = g_api.VirtualAlloc((PVOID)(uintptr_t)band, band_size,
				     MEM_RESERVE, PAGE_NOACCESS);

	if (r != NULL) {
		fprintf(stderr, "[launcher] vmalloc band reserved "
			"[0x%llx, 0x%llx)\n",
			band, band + (unsigned long long)band_size);
		return;
	}

	/* Name the squatter before dying: the region containing the
	 * band base (State/Protect/Type tell heap vs section vs
	 * free-but-refusing). */
	{
		MEMORY_BASIC_INFORMATION mbi;
		SIZE_T n = g_api.VirtualQuery((PVOID)(uintptr_t)band,
					      &mbi, sizeof(mbi));

		fprintf(stderr, "launcher: vmalloc band reserve @0x%llx "
			"failed (gle=%lu)", band, GetLastError());
		if (n == sizeof(mbi))
			fprintf(stderr, " — region base=%p size=%#zx "
				"state=%#lx protect=%#lx type=%#lx",
				mbi.BaseAddress, (size_t)mbi.RegionSize,
				(unsigned long)mbi.State,
				(unsigned long)mbi.Protect,
				(unsigned long)mbi.Type);
		fprintf(stderr, "\n");
	}
	exit(2);
}

/* ---- ELF mapping (S3 recipe, simplified: the guest-RAM view already
 * covers every image VA — segments load straight into it) ------------- */
static void *map_elf(const char *path, uint64_t *entry_out,
		     uint64_t *image_base_out, uint64_t *image_size_out)
{
	FILE *f = fopen(path, "rb");
	elf64_ehdr eh;
	elf64_phdr *ph;
	int i;
	uintptr_t lo = ~(uintptr_t)0, hi = 0;

	if (f == NULL)
		die("open kernel image", 0);
	if (fread(&eh, sizeof(eh), 1, f) != 1 ||
	    memcmp(eh.e_ident, "\x7f" "ELF", 4) != 0 ||
	    eh.e_ident[4] != 2 /* 64-bit */ || eh.e_type != 2 /* ET_EXEC */) {
		fprintf(stderr, "launcher: %s is not a static ELF64 "
				"ET_EXEC\n", path);
		exit(2);
	}

	ph = calloc(eh.e_phnum, eh.e_phentsize);
	if (fseek(f, (long)eh.e_phoff, SEEK_SET) != 0 ||
	    fread(ph, eh.e_phentsize, eh.e_phnum, f) != eh.e_phnum)
		die("read phdrs", 0);

	for (i = 0; i < eh.e_phnum; i++) {
		elf64_phdr *p = (elf64_phdr *)((char *)ph +
					       (size_t)i * eh.e_phentsize);
		uintptr_t s, e;

		if (p->p_type != PT_LOAD || p->p_memsz == 0)
			continue;
		s = p->p_vaddr & ~0xFFFULL;
		e = (p->p_vaddr + p->p_memsz + 0xFFFULL) & ~0xFFFULL;
		if (s < lo)
			lo = s;
		if (e > hi)
			hi = e;
	}
	lo &= ~(GRAN - 1);
	hi = (hi + GRAN - 1) & ~(GRAN - 1);
	if (lo != GUEST_RAM_VA) {
		fprintf(stderr, "launcher: image at 0x%llx does not start "
				"at guest RAM base 0x%llx\n",
			(unsigned long long)lo, GUEST_RAM_VA);
		exit(2);
	}

	/* The guest-RAM view already covers every image VA — load the
	 * segments straight into it (memcpy, no per-segment commit;
	 * everything is RWX for M1, per-segment protect at M4). */
	for (i = 0; i < eh.e_phnum; i++) {
		elf64_phdr *p = (elf64_phdr *)((char *)ph +
					       (size_t)i * eh.e_phentsize);

		if (p->p_type != PT_LOAD || p->p_filesz == 0)
			continue;
		if (fseek(f, (long)p->p_offset, SEEK_SET) != 0 ||
		    fread((void *)(uintptr_t)p->p_vaddr, 1, p->p_filesz, f) !=
		    p->p_filesz)
			die("read segment bytes", 0);
	}
	fclose(f);

	/* memsz tail (bss) is already zero: the section view starts
	 * zero-filled and the loader wrote no bytes there. */
	free(ph);

	*entry_out = eh.e_entry;
	*image_base_out = (uint64_t)lo;
	*image_size_out = (uint64_t)(hi - lo);
	return (void *)lo;
}

/* ---- guest exec image (M3.4): uml_nt_exec=<file> → section --------
 * The launcher path is the M3.4 source for the kernel-side guest ELF
 * loader (the execveat(memfd) source analogue): the kernel cannot
 * open host files yet (file.c opens only the physmem pseudo-fd), so
 * the launcher reads the file and hands a read-back section in the
 * boot info. From M3.5 (ubd) real rootfs blobs take over. */
static HANDLE load_exec_section(const char *path, unsigned long long *size_out)
{
	FILE *f = fopen(path, "rb");
	unsigned long long size;
	void *buf;
	HANDLE sec;
	void *view;

	if (f == NULL) {
		fprintf(stderr, "launcher: uml_nt_exec: cannot open %s\n",
			path);
		exit(2);
	}
	if (fseek(f, 0, SEEK_END) != 0 ||
	    (size = (unsigned long long)ftell(f)) == 0 ||
	    fseek(f, 0, SEEK_SET) != 0) {
		fprintf(stderr, "launcher: uml_nt_exec: %s unreadable\n",
			path);
		exit(2);
	}
	buf = malloc(size);
	if (buf == NULL || fread(buf, 1, size, f) != size)
		die("read exec image", 0);
	fclose(f);

	sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL,
				 PAGE_READWRITE, (DWORD)(size >> 32),
				 (DWORD)size, NULL);
	if (sec == NULL)
		die("CreateFileMapping (exec image)", GetLastError());
	view = MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0);
	if (view == NULL)
		die("MapViewOfFile (exec image)", GetLastError());
	memcpy(view, buf, size);
	UnmapViewOfFile(view);
	free(buf);

	*size_out = size;
	return sec;
}

/* ---- kernel stack + boot info + jump ---------------------------------- */
#define KERNEL_STACK_SIZE (4ULL << 20)

/* D19: pending-only alarms mean no async tick can interrupt a tight
 * IRQ-enabled loop — calibrate_delay's jiffies wait would hang the
 * boot. Pin the loops_per_jiffy the native runner measured
 * (8252.62 BogoMIPS → lpj=41263104, run 36642510991 boot log); the
 * kernel prints it and skips calibration. Revisit with M4's real
 * preemption work. */
#define UML_NT_LPJ "lpj=41263104"

int main(int argc, char **argv)
{
	uint64_t entry;
	uint64_t img_base, img_size;
	void *image_base;
	HANDLE section;
	void *physmem_base;
	void *stack;
	uintptr_t top;
	char *kargv[64];
	char *kenv[4];
	size_t i;
	int nargs = argc - 2; /* argv[1]=image, argv[2..]=UML cmdline */
	struct uml_boot_info *bi;
	char **kargv_p;
	char **kenv_p;
	uintptr_t cur;
	HANDLE std_out, std_err;
	HANDLE exec_sec = NULL;
	unsigned long long exec_size = 0;

	if (argc < 2) {
		fprintf(stderr, "usage: launcher.exe vmlinux.elf "
				"[UML args...]\n");
		return 2;
	}

	/* FIRST acts: the API table (no heap — GetProcAddress only),
	 * then the vmalloc band — claimed BEFORE any CRT/heap segment
	 * can grow into the free region above the (yet unmapped)
	 * guest-RAM window (load_exec_section's fopen below allocates;
	 * see the function comment). */
	resolve_api_table();
	/* mem= decides how big the bank is, so it is read before anything
	 * is reserved or created. */
	{
		unsigned long long mem = 0, sec, ceil;
		int rc = uml_nt_mem_arg(argc, argv, &mem);

		if (rc < 0) {
			fprintf(stderr, "[launcher] mem= is not a size I can "
				"read (try 128M, 512M, 1G)\n");
			return 2;
		}
		if (rc == 0)
			mem = DEFAULT_PHYSMEM;
		sec = uml_nt_mem_section_size(mem);
		ceil = physmem_ceiling();
		if (sec > ceil) {
			fprintf(stderr, "[launcher] mem=%lluM exceeds launcher "
				"physmem ceiling (max %lluM: the bank starts at "
				"0x%llx and must stay below KUSER_SHARED_DATA "
				"0x%llx with a vmalloc band above it)\n",
				mem >> 20, ceil >> 20,
				(unsigned long long)GUEST_RAM_VA,
				(unsigned long long)KUSER_SHARED_DATA_VA);
			return 2;
		}
		g_physmem_size = sec;
		/* the band takes what is left, never more than 256MiB */
		{
			unsigned long long room = KUSER_SHARED_DATA_VA -
				(GUEST_RAM_VA + sec) - VMALLOC_OFFSET_MIN;

			g_band_size = room > (256ULL << 20) ?
				(256ULL << 20) : (room & ~(UML_NT_MEM_MIB - 1));
			if (g_band_size < BAND_MIN)
				g_band_size = BAND_MIN;
		}
		fprintf(stderr, "[launcher] mem=%lluM -> section %llu MiB, "
			"band %llu MiB (ceiling %lluM)\n", mem >> 20,
			g_physmem_size >> 20, g_band_size >> 20, ceil >> 20);
	}
	SetUnhandledExceptionFilter(lch_filter);	/* S523 */
	atexit(lch_exit_print);			/* S531 */
	/* S542 (2): ASLR makes every caller address meaningless without the
	 * module's own base. Print it, and hand both numbers to the kernel in
	 * argv — the kernel cannot call GetModuleHandle. */
	{
		HMODULE hmod = GetModuleHandleA(NULL);
		unsigned long long base = (unsigned long long)(uintptr_t)hmod;
		unsigned long long size = 0;

		if (hmod != NULL) {
			unsigned char *pe = (unsigned char *)hmod;

			if (pe[0] == 'M' && pe[1] == 'Z') {
				unsigned long off = *(unsigned long *)(pe + 0x3c);

				if (off + 0x50 < 0x100000)
					size = *(unsigned int *)(pe + off + 0x50);
			}
		}
		fprintf(stderr, "[lch] modbase=0x%llx modsize=0x%llx\n",
			base, size);
		fflush(stderr);
		snprintf(g_lch_modbase, sizeof(g_lch_modbase),
			 "uml_nt_modbase=0x%llx", base);
		snprintf(g_lch_modsize, sizeof(g_lch_modsize),
			 "uml_nt_modsize=0x%llx", size);
	}
	lch_phase("start");
	create_boot_job();
	lch_phase("job");
	uml_nt_dump_hook = launcher_dump;
	reserve_vmalloc_band();

	/* M3.4: uml_nt_exec=<file> names the guest ELF the kernel-side
	 * loader will run (the launcher reads it, the kernel parses —
	 * the file path itself never crosses into kernel code). */
	for (int ai = 2; ai < argc; ai++) {
		const char *a = argv[ai];
		const char *pfx = "uml_nt_exec=";

		if (strncmp(a, pfx, strlen(pfx)) == 0)
			exec_sec = load_exec_section(a + strlen(pfx),
						     &exec_size);
	}
	if (exec_sec != NULL)
		fprintf(stderr, "[launcher] exec image: %llu bytes\n",
			exec_size);

	/* console handles travel to the kernel (early console, D9;
	 * M3.6 adds stdin for the console reader thread). */
	std_out = GetStdHandle(STD_OUTPUT_HANDLE);
	std_err = GetStdHandle(STD_ERROR_HANDLE);

	/* Section + shadow first: map_elf mirrors the loaded image into
	 * the shadow (guest RAM backing for image pages). */
	section = create_physmem_section(g_physmem_size, &physmem_base);
	image_base = map_elf(argv[1], &entry, &img_base, &img_size);
	fprintf(stderr, "[launcher] image mapped at %p [%llu KiB], "
			"entry=0x%llx; physmem section %llu MiB "
			"(shadow %p)\n", image_base,
		(unsigned long long)img_size >> 10,
		(unsigned long long)entry, g_physmem_size >> 20,
		physmem_base);

	/* Fresh stack; everything the kernel reads at boot sits at its
	 * top: strings, argv/envp arrays, boot_info, then the single
	 * pointer slot [rsp] _start consumes. */
	stack = VirtualAlloc(NULL, KERNEL_STACK_SIZE, MEM_RESERVE |
			     MEM_COMMIT, PAGE_READWRITE);
	if (stack == NULL)
		die("VirtualAlloc (kernel stack)", GetLastError());
	top = (uintptr_t)stack + KERNEL_STACK_SIZE;

	cur = top;
#define PUSH_BYTES(n) ((cur -= ((n) + 15ULL) & ~15ULL))
#define PUSH_PTR(n)   ((cur -= (n) * sizeof(void *)))

	/* kernel argv: argv[0]="vmlinux", earlyprintk (boot console →
	 * um_early_printk → NtWriteFile — the only console until the
	 * channel drivers return at M3), lpj= (D19: the alarm is
	 * pending-only — no async tick interrupts a tight loop, so
	 * calibrate_delay would hang forever waiting for jiffies; pin
	 * the native-measured value and skip calibration), then the
	 * UML args; env is a minimal PATH (get_top_address scans env
	 * strings upstream). */
	{
		/* UML_NT_NO_EARLYPRINTK=1 (host env): drop the earlyprintk
		 * arg so a quiet home boot shows only the console driver
		 * output (pair with kernel loglevel=0 + 2>nul). CI never
		 * sets it — the default argv is byte-identical. */
		int no_early = getenv("UML_NT_NO_EARLYPRINTK") != NULL;
		int n = nargs > 60 ? 60 : nargs;
		size_t need = strlen("vmlinux") + 1 +
			      (no_early ? 0 : strlen("earlyprintk") + 1) +
			      strlen(UML_NT_LPJ) + 1 +
			      strlen("PATH=C:\\Windows\\System32") + 1;
		int ni;

		/* fix dd5531e: the generic packer copies the USER args
		 * into the packed block too (the old code kept the
		 * launcher's-stack pointers) — their bytes were never
		 * in `need` and the push overflowed (M3 segfault,
		 * run 37043758107). Count them. */
		for (ni = 0; ni < n; ni++)
			need += strlen(argv[2 + ni]) + 1;
		need += strlen(g_lch_modbase) + 1 + strlen(g_lch_modsize) + 1;
		char *strs2;
		char *w;

		kargv[0] = "vmlinux";
		kargv[1] = no_early ? UML_NT_LPJ : "earlyprintk";
		kargv[2] = no_early ? NULL : UML_NT_LPJ;
		/* S542 (2): the module base travels to the kernel in argv. */
		if (no_early) {
			for (i = 0; i < (size_t)n; i++)
				kargv[2 + i] = argv[2 + i];
			kargv[2 + n] = g_lch_modbase;
			kargv[3 + n] = g_lch_modsize;
			kargv[4 + n] = NULL;
		} else {
			for (i = 0; i < (size_t)n; i++)
				kargv[3 + i] = argv[2 + i];
			kargv[3 + n] = g_lch_modbase;
			kargv[4 + n] = g_lch_modsize;
			kargv[5 + n] = NULL;
		}
		kenv[0] = "PATH=C:\\Windows\\System32";
		kenv[1] = NULL;

		strs2 = (char *)PUSH_BYTES(need);
		w = strs2;
		/* pack argv strings up to (and including) the first NULL,
		 * then the one env string — pointers rewritten below */
		{
			char *cur2 = w;
			int ai;
			for (ai = 0; kargv[ai]; ai++) {
				size_t l = strlen(kargv[ai]) + 1;
				memcpy(cur2, kargv[ai], l);
				cur2 += l;
			}
			memcpy(cur2, kenv[0], strlen(kenv[0]) + 1);
		}
		kargv[0] = w = strs2;
		for (i = 1; kargv[i]; i++) {
			w += strlen(w) + 1;
			kargv[i] = w;
		}
		w += strlen(w) + 1;
		kenv[0] = w;
		nargs = n + 1 + (no_early ? 0 : 1); /* lpj (+earlyprintk) */
	}

	kargv_p = (char **)PUSH_PTR(63 + 1);
	memcpy(kargv_p, kargv, sizeof(kargv));
	kenv_p = (char **)PUSH_PTR(4);
	memcpy(kenv_p, kenv, sizeof(kenv));

	bi = (struct uml_boot_info *)PUSH_BYTES(sizeof(*bi));
	bi->magic = UML_BOOT_MAGIC;
	bi->version = UML_BOOT_VERSION;
	bi->api = &g_api;
	bi->physmem_section = section;
	bi->physmem_base = physmem_base;
	bi->physmem_size = g_physmem_size;
	bi->image_base = (void *)(uintptr_t)img_base;
	bi->image_size = img_size;
	bi->stdio_out = std_out;
	bi->stdio_err = std_err;
	bi->stdio_in = GetStdHandle(STD_INPUT_HANDLE);
	bi->argc = nargs + 1; /* argv[0] + args (earlyprintk unless env-off) */
	bi->argv = kargv_p;
	bi->envp = kenv_p;
	bi->exec_section = exec_sec;
	bi->exec_size = exec_size;
	bi->job_object = g_job; /* v4: the kernel joins its spawns */
	/* Raw console: drop ENABLE_PROCESSED_INPUT so Ctrl-C is a 0x03
	 * byte the guest tty turns into SIGINT — the processed mode
	 * would let Windows swallow the key (and with it any chance
	 * the guest sees it); Shelley's 100-real-alpine freeze asks
	 * the interrupt to REACH the guest, not the host. */
	{
		HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
		DWORD m;

		if (in != INVALID_HANDLE_VALUE && GetConsoleMode(in, &m))
			SetConsoleMode(in,
				       m & ~(DWORD)ENABLE_PROCESSED_INPUT);
	}

	/* The slot _start reads: [rsp] = boot_info pointer. Keep rsp
	 * 16-aligned here; _start bumps by 8 to mimic call alignment. */
	cur -= 16;
	*(struct uml_boot_info **)cur = bi;

	/* S531 (3): a final breadcrumb with the numbers the OS will report, and a
	 * last-chance line if the kernel's dump hook ever ran. "[lch] exit" in a
	 * crash's tail means the launcher's own main returned; its ABSENCE means
	 * the process died inside (rc=139 arrives with no such line). */
	lch_phase("jump");
	fprintf(stderr, "[launcher] jumping to kernel: entry=0x%llx "
			"rsp=0x%llx\n", (unsigned long long)entry,
		(unsigned long long)cur);
	fflush(stderr);

#ifdef __x86_64__
	{
		uintptr_t e = (uintptr_t)entry, s = cur;

		__asm__ volatile(
			"movq %0, %%rsp\n\t"
			"jmp *%1\n\t"
			: : "r"(s), "r"(e) : "memory");
	}
#else
	fprintf(stderr, "launcher: x86_64 only\n");
	return 2;
#endif
}
