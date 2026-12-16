/* SPDX-License-Identifier: GPL-2.0 */
/*
 * stub.c — uml-nt stub process (M3, per-VMA views).
 *
 * Upstream analogue: arch/um/kernel/skas/stub.c (+ stub_exe.c loader) —
 * the code that runs "on behalf of" guest userland inside a process the
 * UML kernel controls. On Linux that stub is a raw blob execveat'd from
 * a memfd, talking futex+socket. On NT (D3/D6) it is a real PE process:
 *
 *   1. Bootstrap: CreateProcess(suspended, inherit) with the stub_data
 *      section handle value on the command line; the kernel creates
 *      every shared handle inheritable, so the values are valid here
 *      as-is. stub_data maps at the FIXED va 0x10000000 — below the
 *      guest span — so no untyped NT allocation ever lands inside the
 *      guest VA range (empirically: an untyped MapViewOfFile picked
 *      0x6926f471, M2; MapViewOfFileEx into a MEM_RESERVE span fails
 *      with 487 and re-reserving around a view fails too, M3.3 —
 *      reservation is not usable, fixed placement is).
 *   2. Address space = per-VMA views (M3 model): the stub publishes
 *      CMD_INIT and the kernel streams UNMAP/MAP/PROTECT ops; the
 *      stub applies each and reports PROT_DONE. On ACTION_NONE it
 *      jumps to the guest entry with the kernel-provided init_regs
 *      (fork hands the child the parent's snapshot with rax = 0).
 *   3. Guest code runs natively. Every guest `syscall` instruction
 *      was patched to ud2 (0F 0B) by the kernel (central patch in the
 *      shared physmem section). The VEH catches the resulting
 *      STATUS_ILLEGAL_INSTRUCTION, snapshots the GP regs, publishes
 *      the request, waits for the kernel answer, folds the retval
 *      in, and resumes past the ud2.
 *   4. Guest page faults: the same VEH catches STATUS_ACCESS_VIOLATION
 *      from guest code, publishes fault_addr/type, and the kernel
 *      answers with an action chain (PROTECT/MAP/UNMAP — the COW
 *      run-copy itself is kernel-side, through its own flat view).
 *      Fault resume replays the faulting instruction verbatim (rip
 *      UNCHANGED, every register restored — the instruction's live
 *      state e.g. rax must survive); syscall resume advances rip by 2
 *      and puts retval in rax.
 *   5. Exit/halt/kill: the stub parks (Sleep forever) and the KERNEL
 *      terminates it — ExitProcess from a VEH frame lies about the
 *      exit code (0xC000013D, M2.1 CI).
 *
 * VEH resume semantics (M0/S1 4/4): modify the CONTEXT Windows hands
 * us and RESUME_SITE("veh-continue-0");
		return EXCEPTION_CONTINUE_EXECUTION; RIP redirect + reg
 * writes stick.
 *
 * This is PE-land code: windows.h + ntdll imports are fine (D9 keeps
 * only the kernel ELF free of that).
 */
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>

/* Shelley 282: the thread-lifecycle prints are off; the call sites stay. */
#define THR_ENTER(name) do { (void)(name); } while (0)
#define THR_LEAVE(name) do { (void)(name); } while (0)

/* Shelley 282: the resume-path witness is off; the call sites stay. */
#define RESUME_SITE(tag) do { (void)(tag); } while (0)


#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <io.h>
#include <intrin.h>

#include "../kernel/overlay/arch/um/include/shared/stub_nt.h"
#include "../kernel/overlay/arch/um/include/shared/diag_record.h"
#include "../kernel/overlay/arch/um/include/shared/hop_live.h"
#include "../kernel/overlay/arch/um/include/shared/hop_live_asm.h"
#include "resume_model.h"
#include <ctxaudit_model.h>
#include "../kernel/overlay/arch/um/include/shared/veh_model.h"
#include "../kernel/overlay/arch/um/include/shared/ss_model.h"
#include "../kernel/overlay/arch/um/include/shared/dr7_model.h"
#include "../kernel/overlay/arch/um/include/shared/maplen_model.h"
/* fault.h drags vma.h (kernel-side); the one constant the stub
 * needs is pinned here — keep in sync with fault.h. */
#define UML_NT_FAULT_WATCHPT 0x10u
#define UML_NT_FAULT_STEP 0x20u /* keep in sync with fault.h */
#define UML_NT_FAULT_DREXEC 0x40u /* v19 DR execute breakpoint hit
				 * (delivered BEFORE the instruction;
				 * fault_addr = the entry rip) */

/* Fixed stub_data placement: BELOW the guest span, mapped before
 * anything else — see the bootstrap comment. */
#define STUB_DATA_VA 0x10000000ULL

static struct uml_nt_stub_data *d;
static HANDLE evt_in, evt_out; /* stub->kernel, kernel->stub */
static HANDLE phys_sec; /* physmem section (per-VMA views, do_action) */

/* Shelley 250: the exit thread. Every path that leaves this world from guest
 * context used to call ExitProcess with rsp still on the guest stack, and the
 * CRT's own teardown then pushed a return address onto pages the guest mm
 * had already released — the access violation a real machine's WER finally
 * named inside msvcrt. This thread has an ordinary host stack of its own and
 * is the only thing allowed to end the process. */
static HANDLE exit_evt;
static volatile LONG exit_code_req;

static DWORD WINAPI exit_thread(LPVOID arg)
{
	(void)arg;
	THR_ENTER("exit_thread");
	WaitForSingleObject(exit_evt, INFINITE);
	fflush(stderr);
	ExitProcess((UINT)exit_code_req);
	return 0;
}

/* Shelley 261: does the process ever walk the ordinary exit path, and which
 * helper threads are still alive when it does? A teardown that runs while a
 * helper thread is still touching state produces an exception no handler can
 * see — the exit code becomes the exception code, which is exactly what the
 * harness reads. */
static unsigned long long unowned_seq;

/* S115: publish this process's module map once. Windows picks module bases per
 * process, so a host rip can only be named from inside the stub. Called from the
 * init path, never from the hot dispatch loop. */
static void publish_module_map(struct uml_nt_stub_data *d)
{
	HMODULE h;
	MODULEINFO mi;
	int i;

	for (i = 0; i < 2; i++) {
		memset(&mi, 0, sizeof(mi));
		h = NULL;
		if (i == 0) {
			if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
						GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
						(LPCSTR)(uintptr_t)&publish_module_map, &h))
				h = NULL;
		} else {
			h = GetModuleHandleA("ntdll.dll");
		}
		if (h != NULL &&
		    GetModuleInformation(GetCurrentProcess(), h, &mi, sizeof(mi))) {
			d->mod_base[i] = (unsigned long long)(uintptr_t)mi.lpBaseOfDll;
			d->mod_size[i] = (unsigned long long)mi.SizeOfImage;
		}
	}
	d->tid = (unsigned long long)GetCurrentThreadId();
	MemoryBarrier();
	d->mod_seq++;
}

static volatile LONG alive_watchdog, alive_census, alive_jobw, alive_vehwin;
static unsigned long g_main_tid;

/* Shelley 295 (Astra S8): a diagnostic record is handed to the host in ONE
 * write. The console is shared with the kernel process and with the guest's
 * own output, and it keeps no record boundaries — a record built in two
 * writes can have another writer's bytes wedged into the middle of it
 * (observed: "[te" + guest "hi" + the rest of "[teb] ...").
 *
 * No retry, no fallback, no second write of any part: a retried tail is how
 * the fragmentation comes back, and a retried record is how bytes get
 * duplicated. The result is truthful and the callers ignore it, exactly as
 * they ignored fprintf's return. */
static int stub_diag_format(char *buf, unsigned int cap, const char *fmt,
			    va_list ap)
{
	return vsnprintf(buf, cap, fmt, ap);
}

/* S8b-ADAPTER-BEGIN (extracted verbatim by tests/test_diag_record.sh) */
static int stub_diag_sink(const char *buf, unsigned int len)
{
	HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
	DWORD wrote = 0;

	/* A handle we do not have is a known failure, not an unknown one. */
	if (h == NULL || h == INVALID_HANDLE_VALUE)
		return -1;
	if (!WriteFile(h, buf, (DWORD)len, &wrote, NULL))
		return -1;
	return (int)wrote;	/* a short write stays visible as one */
}
/* S8b-ADAPTER-END */

static const struct uml_nt_diag_ops stub_diag_ops = {
	stub_diag_format, stub_diag_sink
};

#include "fa_budget.h"

/* S561: the [fault-addr] budget (see stub/fa_budget.h). Per THREAD, because
 * the tid is in the line and a fault loop runs on one thread. Declared here
 * because exit_begin() reports its totals. */
static __thread struct fa_budget fa_b;

#define STUB_DIAG(buf, fmt, ...)					\
	do {								\
		(void)uml_nt_diag_record((buf), sizeof(buf), &stub_diag_ops, \
					 fmt, __VA_ARGS__);		\
	} while (0)

/* Shelley 282: the TEB swap experiment is off by default; these are the two
 * entry points the resume paths call, and they do nothing unless the boot
 * command line asks for the experiment. */
static void teb_swap_to_guest(void)
{
}

static void teb_swap_back(void)
{
}

static void exit_begin(const char *why, unsigned code)
{
	/* S561: the [fault-addr] totals, on the way out. A run killed externally
	 * never reaches here — that is why the exhaustion and distinct lines each
	 * carry the suppressed count as well. */
	if (fa_budget_engaged(&fa_b))
		fprintf(stderr, "[fault-addr] total printed=%u distinct=%u "
			"suppressed=%llu tid %lu\n", fa_b.printed, fa_b.distinct,
			fa_b.suppressed, (unsigned long)GetCurrentThreadId());
	fprintf(stderr, "[exit-begin] pid %lu tid %lu why=%s code=%u "
		"alive[watchdog=%ld census=%ld jobwatch=%ld vehwin=%ld]\n",
		(unsigned long)GetCurrentProcessId(),
		(unsigned long)GetCurrentThreadId(), why, code,
		(long)alive_watchdog, (long)alive_census,
		(long)alive_jobw, (long)alive_vehwin);
	fflush(stderr);
}

static void stub_exit(unsigned code)
{
	exit_begin("stub_exit", code);
	if (d != NULL)
		d->death_reason = 2;
	exit_code_req = (LONG)code;
	if (exit_evt != NULL) {
		SetEvent(exit_evt);
		for (;;)
			Sleep(1000);	/* never run CRT teardown here */
	}
	ExitProcess(code);
}

static volatile unsigned char *flat_view; /* RO whole-section view */

static void host_rsp_guard(const char *tag);

static void die(const char *what, DWORD err)
{
	host_rsp_guard("die");
	fprintf(stderr, "stub: %s failed (%lu)\n", what,
		(unsigned long)err);
	exit_begin("die", 120);
	if (d != NULL)
		d->death_reason = 2;
	ExitProcess(120);
}

/* Shelley 249 (WER full dump, real machine): the thread that died was HOST
 * code — msvcrt's save/restore-LastError wrapper calling through an import
 * slot — running with rsp inside the GUEST address span, where the page was
 * MEM_FREE. The call's push had nowhere to go.
 *
 * Two invariants follow, and both are measured rather than assumed. */
static unsigned long host_on_guest_rsp_seen;
typedef unsigned short (WINAPI *pfn_csb_t)(ULONG, PVOID *, ULONG, PULONG);
static pfn_csb_t capture_stack;
static void host_rsp_guard(const char *tag);

/* 1. No host code may run on a guest stack. Called at every host entrance
 * the guest path can reach: publish (the trap), wait_answer, and die. */
static void host_rsp_guard(const char *tag)
{
	unsigned long long sp = (unsigned long long)(uintptr_t)&sp;
	unsigned long long lo = d ? d->ram_base : 0;
	unsigned long long hi = lo + (d ? d->ram_size : 0);

	if (d == NULL || sp < lo || sp >= hi)
		return;
	if (host_on_guest_rsp_seen++ < 8) {
		void *bt[16];
		unsigned short nbt = 0;
		unsigned i;

		memset(bt, 0, sizeof(bt));
		if (capture_stack != NULL)
			nbt = capture_stack(0, (PVOID *)bt, 16, NULL);
		fprintf(stderr, "[host-rsp] pid %lu tid %lu HOST-ON-GUEST-RSP "
			"tag=%s rsp=0x%llx guest=[0x%llx,0x%llx) caller=%p\n",
			(unsigned long)GetCurrentProcessId(),
			(unsigned long)GetCurrentThreadId(), tag, sp, lo, hi,
			__builtin_return_address(0));
		for (i = 0; i < nbt; i++)
			fprintf(stderr, "[host-rsp]   bt[%u]=%p\n", i, bt[i]);
	}
	fflush(stderr);
}

/* 2. The guest stack VMA must be committed for its whole range — the page
 * under the top of the stack is where a host call's push lands first. */
static void stack_commit_witness(void)
{
	/* S561: a boot-time witness, once per thread. It used to be callable
	 * more than once and had no bound of its own. */
	static __thread int stack_commit_said;

	if (stack_commit_said++)
		return;
	unsigned long long sp, run_lo, run_hi, a;
	unsigned long free_pages = 0, total = 0;
	unsigned long long first_free = 0, last_free = 0;
	MEMORY_BASIC_INFORMATION mbi;

	if (d == NULL || d->stack_va == 0)
		return;
	/* the run that CONTAINS the stack pointer: d->stack_va carries the
	 * stack pointer, not a run-aligned base, so scanning [rsp, rsp+64K)
	 * reported sixteen free pages that were simply the wrong sixteen. */
	sp = d->stack_va;
	run_lo = sp & ~0xffffull;
	run_hi = run_lo + 0x10000ull;
	for (a = run_lo; a < run_hi; a += 0x1000) {
		memset(&mbi, 0, sizeof(mbi));
		total++;
		if (VirtualQuery((void *)(uintptr_t)a, &mbi, sizeof(mbi)) !=
			    sizeof(mbi) ||
		    mbi.State != MEM_COMMIT) {
			if (free_pages == 0)
				first_free = a;
			last_free = a;
			free_pages++;
		}
	}
	{ char rb[UML_NT_DIAG_CAP];

	  STUB_DIAG(rb, "[stack-commit] pid %lu rsp=0x%llx run=[0x%llx,0x%llx) "
		"pages=%lu free=%lu first_free=0x%llx last_free=0x%llx %s\n",
		(unsigned long)GetCurrentProcessId(), sp, run_lo, run_hi,
		total, free_pages, first_free, last_free,
		free_pages ? "==> RUN NOT FULLY COMMITTED" : "ok");
	}
}

/* ---- VEH: the syscall/fault interception point --------------------- */

static int gp_from_context(const CONTEXT *c, struct uml_nt_gp_regs *g)
{
	g->rax = c->Rax; g->rcx = c->Rcx; g->rdx = c->Rdx;
	g->rbx = c->Rbx; g->rsp = c->Rsp; g->rbp = c->Rbp;
	g->rsi = c->Rsi; g->rdi = c->Rdi;
	g->r8 = c->R8;  g->r9 = c->R9;  g->r10 = c->R10; g->r11 = c->R11;
	g->r12 = c->R12; g->r13 = c->R13; g->r14 = c->R14; g->r15 = c->R15;
	g->rip = c->Rip;
	/* TF is the stub's replay instrument, never the guest's: a trap
	 * context captured inside the window (a fault-class exception
	 * at the replayed store) must not hand it to the kernel —
	 * pt_regs, the sigframe and the verbatim push would carry it
	 * back into a resume with nothing armed (ss_model.h). */
	g->rflags = uml_nt_ss_capture_flags(c->EFlags);
	return 0;
}

/* Apply the (kernel-audited) register snapshot verbatim; the caller
 * fixes rax/rip per trap class. Fault resume depends on rax being
 * restored exactly — the faulting instruction's live state. */
static void gp_to_context(CONTEXT *c, const struct uml_nt_gp_regs *g)
{
	c->Rax = g->rax;
	/* rcx/r11 are syscall-clobbered by contract; the kernel may
	 * have written them via regs — apply the full set to be honest. */
	c->Rcx = g->rcx; c->Rdx = g->rdx; c->Rbx = g->rbx;
	c->Rsp = g->rsp; c->Rbp = g->rbp; c->Rsi = g->rsi; c->Rdi = g->rdi;
	c->R8 = g->r8; c->R9 = g->r9; c->R10 = g->r10; c->R11 = g->r11;
	c->R12 = g->r12; c->R13 = g->r13; c->R14 = g->r14; c->R15 = g->r15;
	/* No restored context carries TF: the replay trampoline raises
	 * it itself, after this restore (ss_model.h). */
	c->EFlags = (DWORD)uml_nt_ss_resume_flags(g->rflags);
	c->Rip = g->rip;
}

/* Apply the kernel's debug-register state to a resume CONTEXT.
 *
 * Shelley 163: this must run on EVERY resume path, no exceptions. It
 * used to sit only on the normal branch, so the VERBATIM branch
 * (signal push, fault verbatim) returned before it — every such round
 * silently dropped the kernel's watchpoints AND the one-shot execute
 * probe, which is why the probe reported "armed but never fired" while
 * the conn demonstrably kept running. The shape itself is pure logic
 * (dr7_model.h): a slot with a VA gets Ln, and only slots listed in
 * dr_exec_mask keep the write shape (RW=01, LEN=8). */
static void apply_watchpoints(CONTEXT *c)
{
	unsigned long long dr7 = uml_nt_dr7_build(d->dr_exec_mask,
						  d->dr_watch[0],
						  d->dr_watch[1],
						  d->dr_watch[2],
						  d->dr_watch[3]);

	c->Dr0 = (DWORD64)d->dr_watch[0];
	c->Dr1 = (DWORD64)d->dr_watch[1];
	c->Dr2 = (DWORD64)d->dr_watch[2];
	c->Dr3 = (DWORD64)d->dr_watch[3];
	c->Dr6 = 0;
	c->Dr7 = dr7;
	c->ContextFlags |= CONTEXT_DEBUG_REGISTERS;
	d->dr_applied++;
}

/* v21 (Shelley 156): the stub's OWN stack headroom, on every round.
 * The password-phase death publishes no exception record and no handler
 * runs — the signature of a dispatcher that could not push a frame
 * because this thread's stack was gone. */
static void sample_stub_stack(void)
{
	unsigned long long teb, base, limit, sp;

	__asm__ volatile("mov %%gs:0x30, %0" : "=r"(teb));
	__asm__ volatile("mov %%rsp, %0" : "=r"(sp));
	base = *(unsigned long long *)(teb + 0x08);
	limit = *(unsigned long long *)(teb + 0x10);
	d->stub_sp = sp;
	d->stub_sp_base = base;
	d->stub_sp_lim = limit;
	if (d->stub_sp_min == 0 || sp < d->stub_sp_min)
		d->stub_sp_min = sp;
	d->stub_sp_tick++;
	/* S491 (2): WHO sampled, and was the sample inside that thread's own
	 * stack. [tomb] showed rsp_in_own_stack=0 with rsp near the VEH buffer
	 * and a TEB from a different range; this line is the per-thread answer,
	 * every 200 rounds, capped. */
	if ((d->stub_sp_tick % 200) == 0) {
		static int rsp_thread_n;

		if (rsp_thread_n < 16) {
			char rb2[UML_NT_DIAG_CAP];

			rsp_thread_n++;
			STUB_DIAG(rb2, "[rsp-thread] tid=%d tib=0x%llx "
				  "rsp=0x%llx in_own=%d tick=%llu "
				  "tib_lim=0x%llx\n",
				  (int)GetCurrentThreadId(), base, sp,
				  (sp >= limit && sp < base) ? 1 : 0,
				  d->stub_sp_tick, limit);
		}
	}
	/* S491 (3): give THIS thread a stack-overflow guarantee (64 KiB), once.
	 * "No handler ran" is what a thread whose stack is exhausted looks like
	 * from user mode — SetThreadStackGuarantee is the OS's own answer to
	 * exactly that, so it is worth having on every stub thread before we
	 * blame anything else. Cheap: two API calls, once per thread. */
	{
		static __thread int guarantee_done;

		if (!guarantee_done) {
			ULONG want = 64 * 1024;
			HANDLE th = OpenThread(THREAD_QUERY_INFORMATION |
					       THREAD_SET_INFORMATION, FALSE,
					       GetCurrentThreadId());

			if (th != NULL) {
				/* S492 (5): the API writes the PREVIOUS size into
				 * the same variable, so "0" could mean success (nothing
				 * was guaranteed before) or failure. Keep the BOOL and
				 * the previous value apart. */
				BOOL ok = SetThreadStackGuarantee(&want);

				d->stub_stack_guarantee = ok ? want : 0;
				d->stub_stack_guarantee_ok = ok ? 1u : 0u;
				CloseHandle(th);
			} else {
				d->stub_stack_guarantee_ok = 0xFFu; /* open failed */
			}
			guarantee_done = 1;
		}
	}
}

/* Shelley 169: the stack numbers ride EVERY answer-wait, not only the
 * exception entries — a conn's first answer must have them too, and no
 * diagnostic may depend on which path happened to run.
 *
 * Alignment matters more than it looks: VirtualQuery answers per REGION,
 * and a 64 KiB committed stack run can be split into 4 KiB regions — so
 * the bottom it reports for the page rsp sits in is not the bottom of the
 * committed RUN. Rounding it down to the run is the difference between a
 * grow target that lines up with the reservation and one that does not.
 */
#define UML_NT_STACK_RUN_ALIGN 0x10000ull /* the run the phys layer maps */

static void publish_stack_hints(void)
{
	MEMORY_BASIC_INFORMATION q;
	uintptr_t rsp;

	if (d == NULL)
		return;
	rsp = (uintptr_t)d->regs.rsp;
	if (rsp == 0)
		return;
	memset(&q, 0, sizeof(q));
	if (VirtualQuery((void *)rsp, &q, sizeof(q)) != sizeof(q))
		return;
	if (q.State != MEM_COMMIT)
		return;
	d->stack_bottom = (unsigned long long)(uintptr_t)q.BaseAddress &
		~(UML_NT_STACK_RUN_ALIGN - 1);
	d->stack_top_hint = ((unsigned long long)(uintptr_t)q.BaseAddress +
		(unsigned long long)q.RegionSize +
		UML_NT_STACK_RUN_ALIGN - 1) & ~(UML_NT_STACK_RUN_ALIGN - 1);
	d->stack_alloc_hint = (unsigned long long)(uintptr_t)q.AllocationBase;
}

static unsigned g_last_pub_cmd;


/*
 * S18: sample the return slot AT THE TRAP.
 *
 * The wrapper's successful path is `cmp rax,-4095; jae +1; ret` with no RSP
 * adjustment, so the word a ret would take is exactly [rsp]. Reading it here —
 * while the guest is stopped at the syscall — says whether the slot was already
 * bad before the round (a caller pushed a bad word) or only later. The values
 * ride the answer so the kernel's [ans-ring] can print them against the
 * postmortem [stackwin].
 */

/*
 * S20: what does the STUB's own view say about the excursion window?
 *
 * The guest resumes at the trap, returns, and the PAM helper subtracts 0x40028
 * from RSP — a dip that lands far below the committed stack run. The kernel
 * cannot query the stub's views (no usable process handle at postmortem), so
 * the stub answers here, page by page, before it can die.
 */
typedef int (*exc_query_fn)(void *ctx, unsigned long long va,
			    unsigned long long *state, unsigned long long *prot);

static void sample_excursion_view_with(struct uml_nt_stub_data *sd,
				       unsigned long long va0,
				       exc_query_fn q, void *ctx)
{
	unsigned i;

	if (sd == NULL || q == NULL)
		return;
	sd->exc_va0 = va0;
	sd->exc_committed = 0;
	sd->exc_sampled = 0;
	for (i = 0; i < UML_NT_EXC_PAGES; i++) {
		unsigned long long st = 0, pr = 0, va = va0 - (unsigned long long)i *
								0x1000ull;

		sd->exc_state[i] = 0;
		sd->exc_prot[i] = 0;
		if (q(ctx, va, &st, &pr) != 0)
			continue;
		sd->exc_state[i] = (unsigned)st;
		sd->exc_prot[i] = (unsigned)pr;
		sd->exc_sampled++;
		if (st == MEM_COMMIT)
			sd->exc_committed++;
	}
}

static int exc_query_here(void *ctx, unsigned long long va,
			  unsigned long long *state, unsigned long long *prot)
{
	MEMORY_BASIC_INFORMATION mbi;

	(void)ctx;
	memset(&mbi, 0, sizeof(mbi));
	if (VirtualQuery((void *)(uintptr_t)va, &mbi, sizeof(mbi)) !=
	    sizeof(mbi))
		return -1;
	*state = (unsigned long long)mbi.State;
	*prot = (unsigned long long)mbi.Protect;
	return 0;
}

static void sample_excursion_view(void)
{
	sample_excursion_view_with(d, 0x6082d000ull, exc_query_here, NULL);
}

static void slot_read_guest(void *ctx, unsigned long long va,
			    unsigned long long *out)
{
	struct uml_nt_stub_data *sd = (struct uml_nt_stub_data *)ctx;
	MEMORY_BASIC_INFORMATION mbi;

	*out = 0;
	if (sd == NULL || va == 0)
		return;
	/* the stub's own identity view of guest RAM */
	if (va < sd->ram_base || va + 8 > sd->ram_base + sd->ram_size)
		return;
	/* S19b: never read blind. A guest VA inside the span is not proof that
	 * the page is there in THIS process — the stack below the committed run
	 * is exactly the region where it is not, and a blind read faults the
	 * stub itself. Ask the OS first; anything but plain committed memory
	 * reads as zero. */
	memset(&mbi, 0, sizeof(mbi));
	if (VirtualQuery((void *)(uintptr_t)va, &mbi, sizeof(mbi)) !=
	    sizeof(mbi))
		return;
	if (mbi.State != MEM_COMMIT)
		return;
	if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))
		return;
	if ((uintptr_t)va + 8 > (uintptr_t)mbi.BaseAddress + mbi.RegionSize)
		return;
	memcpy(out, (const void *)(uintptr_t)va, 8);
}

/* S18a: the sampler takes its reader, so a host test can drive it with a
 * real buffer and make the at-trap and postmortem words differ on purpose. */
static void sample_slot_words_with(struct uml_nt_stub_data *sd,
				   void (*rd)(void *, unsigned long long,
					      unsigned long long *),
				   void *ctx)
{
	if (sd == NULL || rd == NULL)
		return;
	sd->slot_q0 = sd->slot_q8 = sd->slot_q16 = 0;
	sd->slot_rbp = sd->slot_rbp8 = 0;
	rd(ctx, sd->regs.rsp, &sd->slot_q0);
	rd(ctx, sd->regs.rsp + 8, &sd->slot_q8);
	rd(ctx, sd->regs.rsp + 16, &sd->slot_q16);
	/* S18c: the caller frame — SysV puts the caller's return address at
	 * [rbp+8], so the frame chain names who called the wrapper. */
	rd(ctx, sd->regs.rbp, &sd->slot_rbp);
	rd(ctx, sd->regs.rbp + 8, &sd->slot_rbp8);
}

static void sample_slot_words(void)
{
	sample_slot_words_with(d, slot_read_guest, d);
}

static void publish(unsigned cmd)
{
	g_last_pub_cmd = cmd;
	host_rsp_guard("publish");
	if (cmd == UML_STUB_CMD_SYSCALL || cmd == UML_STUB_CMD_FAULT) {
		sample_slot_words();
		sample_excursion_view();
	}
	/* before the kernel is woken: it reads these at answer time */
	publish_stack_hints();
	sample_stub_stack();
	d->pub_seq++;
	d->cmd = cmd;
	MemoryBarrier();
	InterlockedExchange64((volatile LONG64 *)&d->req_seq,
			      d->done_seq + 1);
	SetEvent(evt_in);
}

/* Shelley 256: the answer path is where the truth is — no exception needed.
 * The values the engine is about to load into the CONTEXT must be runnable:
 * the rip needs a committed page that can execute, the rsp one that can take
 * a write. If either is not, the process will die later with no handler and
 * no explanation; here it dies with a number and a syscall id instead. */
static void ans_check(const char *when)
{
	static unsigned long ans_bad;
	unsigned long long va[2];
	int i;

	if (d == NULL)
		return;
	va[0] = (unsigned long long)d->regs.rip;
	va[1] = (unsigned long long)d->regs.rsp;
	for (i = 0; i < 2; i++) {
		MEMORY_BASIC_INFORMATION q;
		const char *which = i ? "rsp" : "rip";
		int bad = 0;

		memset(&q, 0, sizeof(q));
		if (va[i] == 0) {
			bad = 1;
		} else if (VirtualQuery((void *)(uintptr_t)va[i], &q,
					sizeof(q)) != sizeof(q)) {
			bad = 1;
		} else if (q.State != MEM_COMMIT) {
			bad = 1;
		} else if (i == 0 &&
			   !(q.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
					  PAGE_EXECUTE_READWRITE |
					  PAGE_EXECUTE_WRITECOPY))) {
			bad = 1;
		} else if (i == 1 &&
			   !(q.Protect & (PAGE_READWRITE | PAGE_WRITECOPY |
					  PAGE_EXECUTE_READWRITE |
					  PAGE_EXECUTE_WRITECOPY))) {
			bad = 1;
		}
		/* Shelley 259: the dispatch itself needs room. Windows writes
		 * the exception record, context and xstate — sixteen kilobytes
		 * — BELOW the stack pointer of the thread it is dispatching
		 * for. The guest stack is not a Windows thread stack and has no
		 * guard page that grows it, so if that window is not committed
		 * the write that builds the record faults and the dispatch dies
		 * before any handler is reached: the process ends with the
		 * original code and no handler ever runs. */
		if (i == 1 && va[i] != 0) {
			unsigned k;

			for (k = 0; k < 4; k++) {
				MEMORY_BASIC_INFORMATION w;
				unsigned long long a = va[i] - (k + 1) * 0x1000ull;

				memset(&w, 0, sizeof(w));
				if (VirtualQuery((void *)(uintptr_t)a, &w,
						 sizeof(w)) == sizeof(w) &&
				    w.State == MEM_COMMIT &&
				    (w.Protect & (PAGE_READWRITE | PAGE_WRITECOPY |
						  PAGE_EXECUTE_READWRITE |
						  PAGE_EXECUTE_WRITECOPY)))
					continue;
				if (d->ans_window_bad < 8) {
					d->ans_window_bad++;
					{ char rb[UML_NT_DIAG_CAP];

					  STUB_DIAG(rb, "[ans-window] pid %lu tid %lu "
						"rsp=0x%llx page=0x%llx state=0x%lx "
						"prot=0x%lx seq=%llu n=%u\n",
						(unsigned long)GetCurrentProcessId(),
						(unsigned long)GetCurrentThreadId(),
						va[i], a, (unsigned long)w.State,
						(unsigned long)w.Protect,
						(unsigned long long)d->pub_seq,
						d->ans_window_bad);
					}
				}
				break;
			}
		}
		if (!bad)
			continue;
		ans_bad++;
		if (ans_bad <= 8)
			{ char rb[UML_NT_DIAG_CAP];

			  STUB_DIAG(rb, "[ans-bad] pid %lu tid %lu which=%s "
				"va=0x%llx state=0x%lx prot=0x%lx base=0x%llx "
				"seq=%llu cmd=%u when=%s n=%lu\n",
				(unsigned long)GetCurrentProcessId(),
				(unsigned long)GetCurrentThreadId(), which, va[i],
				(unsigned long)q.State, (unsigned long)q.Protect,
				(unsigned long long)(uintptr_t)q.BaseAddress,
				(unsigned long long)d->pub_seq, (unsigned)d->cmd,
				when, ans_bad);
			}
	}
}

static void wait_answer(void)
{
	host_rsp_guard("wait_answer");
	if (d != NULL && d->done_seq < 6) {
		/* Shelley 250: Windows decides "stack overflow" by comparing the
		 * faulting address with THIS thread's TEB. If the guest runs on a
		 * stack the TEB knows nothing about, faults there stop being
		 * ordinary access violations. Print the TEB's own view next to
		 * the guest's, so the mismatch is a number and not a theory. */
		unsigned long long sb = __readgsqword(0x08);
		unsigned long long sl = __readgsqword(0x10);
		unsigned long long hrsp = (unsigned long long)(uintptr_t)&sb;

		{ char rb[UML_NT_DIAG_CAP];

		  STUB_DIAG(rb, "[teb] pid %lu tid %lu stackbase=0x%llx "
			"stacklimit=0x%llx host_rsp=0x%llx guest_rsp=0x%llx "
			"guest_stack=[0x%llx,0x%llx)\n",
			(unsigned long)GetCurrentProcessId(),
			(unsigned long)GetCurrentThreadId(), sb, sl, hrsp,
			(unsigned long long)(d ? d->stack_va : 0),
			(unsigned long long)(d ? d->stack_va & ~0xffffull : 0),
			(unsigned long long)((d ? d->stack_va & ~0xffffull : 0) +
					     0x10000ull));
		}
		stack_commit_witness();
	}
	/* Shelley 241: never park for ever. A thread asleep on an infinite wait
	 * gives the OS no runnable thread of ours, and the death we have been
	 * chasing is an access violation that no dispatcher ever sees — exactly
	 * what happens when the OS has to act on a thread that is deeply parked.
	 * Waking every fifty milliseconds keeps a thread that can run, so an
	 * exception either reaches our handler or does not happen at all. */
	for (;;) {
		DWORD w = WaitForSingleObject(evt_out, 50);

		if (w == WAIT_OBJECT_0)
			return;
		if (w != WAIT_TIMEOUT)
			stub_exit(121);
	}
	ans_check("answer");
}

static void park_forever(void)
{
	/* The kernel owns the kill (upstream parity: it terminates the
	 * stub after reading the exit code). ExitProcess from inside a
	 * VEH frame produced a bogus native exit code (0xC000013D,
	 * M2.1 CI) — never call it from here on the normal path. */
	for (;;)
		Sleep(INFINITE);
}

/* D18 (S4c2): guest TLS base. Windows does not preserve a user-set
 * FS base across ANY kernel transition — scheduling AND the
 * EXCEPTION_CONTINUE_EXECUTION context restore (the x64 CONTEXT
 * carries the FS selector, not the base; KeContextToKernelMode
 * reloads it from the flat GDT → 0. The FSGSBASE probe's
 * "VEH-preserved yes" only measured INSIDE the handler). So the base
 * published by arch_prctl(ARCH_SET_FS) is applied by a TRAMPOLINE
 * that runs AFTER the restore: the VEH redirects rip to it, it
 * wrfsbase's and jumps to the real target. The trampolines touch
 * NOTHING but r11 (and globals): the first S4c2a version pushed the
 * scratch on the guest stack and the stub died STATUS_STACK_OVERFLOW
 * (0xC00000FD) before the guest ran a single instruction. Upstream
 * never does any of this: Linux keeps the base in the task regs
 * across the ptrace round-trip. */
static volatile unsigned long long fs_tramp_base, fs_tramp_target,
	fs_save_r11, fs_tramp_eflags;

/* D18 CPUID gate (Shelley's ARCHITECTURE.md 44d710e note): wrfsbase
 * #UDs on a CPU without FSGSBASE — the S4c probe measured the runner
 * (leaf 7 ebx bit 0 = yes) but the stub must not assume. Without the
 * feature the TLS path is simply not armed: resumes stay the plain
 * rip+2, fs-prefixed faults fall through to the guest's fault path. */
static int have_fsgsbase;

static void fsgsbase_detect(void)
{
	unsigned int a = 0, b = 0, c = 0, d = 0;

	__asm__ volatile ("cpuid"
			  : "=a" (a), "=b" (b), "=c" (c), "=d" (d)
			  : "a" (7), "c" (0));
	have_fsgsbase = (b & 1) ? 1 : 0;
}

/* syscall resume: rcx/r11 are clobbered by the syscall contract —
 * r11 is free scratch, but WHAT it holds still matters: it exits
 * every VEH dispatch into the CONTEXT Windows builds on the guest
 * stack, and the kernel pulls that slot back as fork-seed state
 * (the r15/entry-rip poison chain of M5.4 c3, caef34f). Leaving the
 * resume target in r11 (the pre-fix value) re-created the same
 * residue class one run later. Real hardware leaves RFLAGS in r11
 * across syscall — the VEH snapshot's EFlags IS that value, so
 * reload it here for exact parity (the S4c2a overflow bans pushing
 * on the guest stack, hence the third global). */
/* M5.6a canary (Shelley 161 follow-up): the hop is the last thing that
 * runs before the guest, and with it removed the guest gets FURTHER
 * (its first password round completes) — so the hop is where the first
 * death happens. Count each half so a death inside it is a measurement
 * instead of a suspicion: pre=1 lands before wrfsbase, post=1 after it
 * (therefore before the jmp). */
static volatile unsigned long long fs_tramp_pre, fs_tramp_post;
static volatile unsigned long long fs_tramp_tfslot[2]; /* private scratch */
extern const unsigned char fs_tramp_tf_end[];
static volatile unsigned long long fs_tramp_ent_rsp, fs_tramp_ent_fl;
/* which round's hop this is — the ring entry and the hop can otherwise
 * belong to different rounds (a fault hop runs after a sys ring entry),
 * and a comparison across rounds invents a mismatch, exactly like the
 * [verdict] false positive in 161. */
static volatile unsigned long long fs_tramp_snap_id, fs_tramp_ent_id;

/* Shelley 161 verification, done BEFORE touching the line: the
 * `movq fs_tramp_eflags(%rip), %r11` was not merely dead — it was the
 * WRONG GLOBAL. The two sibling hops both end with
 * `movq fs_save_r11(%rip), %r11` (the guest's r11 captured at the
 * trap), because wrfsbase burns r11 and the guest must get its own
 * value back. The sys hop instead loaded an eflags snapshot into it and
 * nothing anywhere consumes r11 (objdump: the next instruction is a
 * memory-indirect jmp; no popfq, no mov %r11,%rflags in this hop —
 * eflags are carried by the CONTEXT restore, and by pushfq/popfq on
 * the private slot in the TF hop). So the intent was the restore and
 * the code lost it: every syscall resume through the hop handed the
 * guest r11 = an eflags qword.
 *
 * Fix + snapshot: restore r11 from fs_save_r11, and record rsp and
 * rflags immediately before the jmp (on the private slot, never on the
 * guest stack) so the last unmeasured state — guest entry AFTER the
 * hop — is in the ring on the next death. */
/* Set once the shared page exists: where the hop leaves its stage byte.
 * Not static and marked used: only inline asm refers to it, and the
 * compiler does not count asm references when it decides what to keep. */
volatile unsigned char *fs_stage __attribute__((used));
volatile unsigned long long *fs_seq __attribute__((used));
volatile unsigned long long *fs_ts __attribute__((used));
/* S13: where the plain trampolines write their pre-jmp observation. It always
 * points somewhere (a private dummy before the shared page exists), so the
 * trampolines need no null test and therefore change no flags. */
struct uml_nt_hop_live hop_live_dummy;
struct uml_nt_hop_live *volatile fs_live_ptr __attribute__((used)) =
	&hop_live_dummy;
/*
 * S13 (Astra review 304): ONE finalizer, on the switched-stack dispatch path.
 *
 * Returns that reach the diagnostic wrapper pass through veh_dispatch, so the
 * decision "was this return a plain hop?" belongs there and nowhere else. Two
 * paths deliberately do NOT: the re-entrant (in_veh) path returns SEARCH
 * before the switch, and a refused stack calls the body directly — both keep
 * an unsupported/invalid witness and are never promoted to a current hop.
 * The body still owns its control flow; this only reads the FINAL context and
 * the returned status afterwards, and it never changes either.
 *
 * Captured at dispatch entry (on the private stack): the VEH-entry identity of
 * THIS attempt. Any return that is not a supported plain hop keeps an invalid
 * witness, so a newer unsampled return can never inherit a previous entry's
 * comparable record.
 */
static void fs_trampoline_sys(void);
static void fs_trampoline_fault(void);

static unsigned long long hop_entry_id;	/* this attempt's VEH entry */
static unsigned long long hop_arm_seq;	/* per-return arm identity */

/* S13-FINALIZER-BEGIN (extracted verbatim by tests/test_hop_live_dispatch.sh) */
/*
 * Pure decision: which kind does this return arm, given the result and the
 * FINAL context rip? 0 = do not sample.
 */
static int hop_live_arm_kind(LONG result, unsigned long long ctx_rip,
			     unsigned long long sys_va,
			     unsigned long long fault_va)
{
	if (result != EXCEPTION_CONTINUE_EXECUTION)
		return 0;		/* SEARCH / handled elsewhere */
	if (ctx_rip == sys_va)
		return UML_NT_HOP_KIND_SYS;
	if (ctx_rip == fault_va)
		return UML_NT_HOP_KIND_FAULT;
	return 0;			/* TF, plain resume, anything else */
}
/* S13-FINALIZER-END */

static void hop_live_begin_attempt(void)
{
	/* The raw veh_handler already incremented d->veh_entries for THIS entry
	 * before it switched stacks and called us, so the current identity is
	 * the count as it stands — no +1. (Report 305 claimed the body did the
	 * increment; it does not, and that off-by-one made every real sample
	 * read as belonging to the NEXT entry.) */
	hop_entry_id = (unsigned long long)(d != 0 ? d->veh_entries : 0);
	uml_nt_hop_live_invalidate(fs_live_ptr);
}

static void hop_live_finalize(EXCEPTION_POINTERS *ep, LONG result)
{
	struct uml_nt_hop_live *l = fs_live_ptr;
	unsigned long long rip = 0;
	int kind;

	if (ep != 0 && ep->ContextRecord != 0)
		rip = (unsigned long long)ep->ContextRecord->Rip;
	kind = hop_live_arm_kind(result,
				 rip,
				 (unsigned long long)(uintptr_t)
				 &fs_trampoline_sys,
				 (unsigned long long)(uintptr_t)
				 &fs_trampoline_fault);
	if (kind == 0 || d == 0 || l == &hop_live_dummy || fs_tramp_target == 0)
		return;
	hop_arm_seq++;
	if (hop_arm_seq == 0)
		hop_arm_seq = 1;
	(void)uml_nt_hop_live_arm(l, hop_arm_seq, (unsigned)kind,
				  fs_tramp_target,
				  (unsigned long long)ep->ContextRecord->Rax,
				  (unsigned long long)d->req_seq,
				  (unsigned long long)d->done_seq,
				  hop_entry_id);
}

__attribute__((naked)) static void fs_trampoline_sys(void)
{
	__asm__ volatile (
		/* S13: the entry mark is the FIRST thing this hop does, so a
		 * death anywhere in the prefix is reported as entered (not
		 * "armed only"). MOV-only, no flags, no stack. */
		HOP_LIVE_STAMP_ENTER()
		"movq	fs_stage(%rip), %r11\n\t"
		"testq	%r11, %r11\n\t"
		"jz	1f\n\t"
		"movb	$1, (%r11)\n\t"
		"1:\n\t"
		"incq	fs_tramp_pre(%rip)\n\t"
		"movq	fs_tramp_base(%rip), %r11\n\t"
		"wrfsbase %r11\n\t"
		"movq	fs_stage(%rip), %r11\n\t"
		"testq	%r11, %r11\n\t"
		"jz	2f\n\t"
		"movb	$2, (%r11)\n\t"
		"2:\n\t"
		"incq	fs_tramp_post(%rip)\n\t"
		/* snapshot (id first, so a cross-round compare is impossible) */
		"movq	fs_tramp_snap_id(%rip), %r11\n\t"
		"movq	%r11, fs_tramp_ent_id(%rip)\n\t"
		"movq	%rsp, fs_tramp_ent_rsp(%rip)\n\t"
		"leaq	fs_tramp_tfslot+8(%rip), %rsp\n\t"
		"pushfq\n\t"
		"popq	%r11\n\t"
		"movq	%r11, fs_tramp_ent_fl(%rip)\n\t"
		"movq	fs_tramp_ent_rsp(%rip), %rsp\n\t"
		"movq	fs_stage(%rip), %r11\n\t"
		"testq	%r11, %r11\n\t"
		"jz	3f\n\t"
		"movb	$3, (%r11)\n\t"
		"3:\n\t"
		"movq	fs_ts(%rip), %r11\n\t"
		"testq	%r11, %r11\n\t"
		"jz	4f\n\t"
		"pushq	%rax\n\t"
		"pushq	%rdx\n\t"
		"rdtsc\n\t"
		"shlq	$32, %rdx\n\t"
		"orq	%rdx, %rax\n\t"
		"movq	%rax, (%r11)\n\t"
		"popq	%rdx\n\t"
		"popq	%rax\n\t"
		"4:\n\t"
		HOP_LIVE_STAMP_COMMIT("1")
		"movq	fs_save_r11(%rip), %r11\n\t"
		"jmp	*fs_tramp_target(%rip)\n\t"
	);
}

/* fault repair: every guest register is live mid-instruction — r11
 * serves as scratch and is restored from the snapshot the VEH took;
 * the jump target is memory-indirect so no other register is used. */
__attribute__((naked)) static void fs_trampoline_fault(void)
{
	__asm__ volatile (
		/* S13: entry mark first — see fs_trampoline_sys. */
		HOP_LIVE_STAMP_ENTER()
		"movq	fs_tramp_base(%rip), %r11\n\t"
		"wrfsbase %r11\n\t"
		"movq	fs_tramp_snap_id(%rip), %r11\n\t"
		"movq	%r11, fs_tramp_ent_id(%rip)\n\t"
		"movq	%rsp, fs_tramp_ent_rsp(%rip)\n\t"
		"leaq	fs_tramp_tfslot+8(%rip), %rsp\n\t"
		"pushfq\n\t"
		"popq	%r11\n\t"
		"movq	%r11, fs_tramp_ent_fl(%rip)\n\t"
		"movq	fs_tramp_ent_rsp(%rip), %rsp\n\t"
		"movq	fs_stage(%rip), %r11\n\t"
		"testq	%r11, %r11\n\t"
		"jz	3f\n\t"
		"movb	$3, (%r11)\n\t"
		"3:\n\t"
		"movq	fs_ts(%rip), %r11\n\t"
		"testq	%r11, %r11\n\t"
		"jz	4f\n\t"
		"pushq	%rax\n\t"
		"pushq	%rdx\n\t"
		"rdtsc\n\t"
		"shlq	$32, %rdx\n\t"
		"orq	%rdx, %rax\n\t"
		"movq	%rax, (%r11)\n\t"
		"popq	%rdx\n\t"
		"popq	%rax\n\t"
		"4:\n\t"
		HOP_LIVE_STAMP_COMMIT("2")
		"movq	fs_save_r11(%rip), %r11\n\t"
		"jmp	*fs_tramp_target(%rip)\n\t"
	);
}

/* TF variant (stub_nt.h v10, the replay single-step): identical, but
 * TF rises right before the jump — a TF in the VEH context would
 * #DB on wrfsbase, inside the trampoline, before the guest store.
 * With TF set here, the first guest instruction (the replayed
 * store) executes and the #DB lands AFTER it (ss_model.h: the hops
 * inside this body and at the store's door re-raise TF; the
 * post-store step reads the landing back).
 *
 * The flag flip needs a stack (popfq is the only way to raise TF),
 * and the guest's is NOT available: [rsp-8] is the SysV red zone a
 * leaf function keeps live locals in, and the S4c2a death above
 * shows an rsp with nothing committed below it. So the pushfq/popfq
 * pair runs on a two-qword private slot — rsp is swapped out and
 * back around it. The TF trap after popfq lands after the rsp
 * restore (the next instruction), with the guest stack live again.
 * fs_tramp_tf_end bounds the body for the VEH's hop window. */
static volatile unsigned long long fs_tramp_rsp;
static volatile unsigned long long fs_tramp_tfslot[2];

extern const unsigned char fs_tramp_tf_end[];
__attribute__((naked)) static void fs_trampoline_fault_tf(void)
{
	__asm__ volatile (
		"movq	fs_tramp_base(%rip), %r11\n\t"
		"wrfsbase %r11\n\t"
		"movq	fs_tramp_snap_id(%rip), %r11\n\t"
		"movq	%r11, fs_tramp_ent_id(%rip)\n\t"
		"movq	%rsp, fs_tramp_ent_rsp(%rip)\n\t"
		"leaq	fs_tramp_tfslot+8(%rip), %rsp\n\t"
		"pushfq\n\t"
		"popq	%r11\n\t"
		"movq	%r11, fs_tramp_ent_fl(%rip)\n\t"
		"movq	fs_tramp_ent_rsp(%rip), %rsp\n\t"
		"movq	%rsp, fs_tramp_rsp(%rip)\n\t"
		"leaq	fs_tramp_tfslot+8(%rip), %rsp\n\t"
		"pushfq\n\t"
		"orq	$0x100, (%rsp)\n\t"
		"popfq\n\t"
		"movq	fs_tramp_rsp(%rip), %rsp\n\t"
		"movq	fs_save_r11(%rip), %r11\n\t"
		"jmp	*fs_tramp_target(%rip)\n\t"
		".globl fs_tramp_tf_end\n"
		"fs_tramp_tf_end:\n\t"
	);
}

/* FILE_MAP_* bits for a view with `prot` protection. FILE_MAP_EXECUTE
 * (0x20) must ride along on every executable view (M2.1 pitfall 9:
 * without it the first fetch dies with a DEP AV, info[0]=8).
 *
 * Hazard-3 slice: EVERY view maps with full RWX access regardless of
 * the requested page protection, and the protection is applied (down)
 * with VirtualProtect right after the map. Native Windows refuses to
 * RAISE a page protection past the view's map access — a view mapped
 * FILE_MAP_READ (the old map_access(READONLY)) can never be
 * VirtualProtect'ed PAGE_READWRITE later, so a fault-repair PROTECT
 * on a read-only piece (COW split pre/post, fork re-protect) failed
 * silently on the native runner: the guest's retry faulted, the stub
 * died 0xC00000FD. Wine allows the raise — that is why the wine smoke
 * stayed green. RWX views are raisable in both directions; the guest
 * never runs inside the map→protect window (it is parked in the
 * dispatch until the action chain completes). */
static ULONG map_access(unsigned prot)
{
	(void)prot;
	return 0x26u; /* FILE_MAP_EXECUTE | READ | WRITE */
}

/* D23 (a) verify: the protection the guest will actually fault on
 * must equal what the kernel asked. A silent mismatch = a writable
 * view over a COW-shared run (the fork re-protect window) with no
 * fault to catch the parent's write — the heap-trasher shape. The
 * region is uniform (one protect per op), so query the first page;
 * guard/nocache attribute bits do not change the fault verdict. */
static int verify_prot(void *base, ULONG want)
{
	MEMORY_BASIC_INFORMATION mb;
	ULONG have;

	if (!VirtualQuery(base, &mb, sizeof(mb))) {
		fprintf(stderr, "stub: verify VirtualQuery(%p) failed "
			"(%lu)\n", base, GetLastError());
		return 0;
	}
	have = mb.Protect & ~(ULONG)(PAGE_GUARD | PAGE_NOCACHE);
	if (have != want) {
		fprintf(stderr, "stub: verify va=%p want=%#lx have=%#lx "
			"(state %#x) — protect MISMATCH\n", base, want,
			have, (unsigned)mb.State);
		return 0;
	}
	return 1;
}

/* Execute one ACTION_* against this stub's views. Returns 1 = ok,
 * 0 = failed (the kernel sees it and kills us loudly — a silent
 * resume would loop the guest fault forever). */
static volatile LONG guest_read_site; /* 1=viewprobe 2=ss-got */


static int do_action(void)
{
	ULONG old_prot;

	switch (d->action) {
	case UML_STUB_ACTION_PROT: {
		void *page = (void *)(uintptr_t)d->map_va;

		if (!VirtualProtect(page, (SIZE_T)d->map_len, d->prot,
				    &old_prot)) {
			fprintf(stderr, "stub: VirtualProtect(%p, %#x) "
				"failed (%lu)\n", page,
				(unsigned)d->prot, GetLastError());
			return 0;
		}
		/* viewprobe (stub_nt.h v9): the page is readable again
		 * — snapshot the kernel's chosen qword THROUGH this
		 * view so the kernel can compare it against the VMA
		 * table's run. A divergence here is the wrong-backed
		 * view itself. */
		if (d->viewprobe_addr != 0) {
			if (d->prot != 0 /* not NOACCESS */) {
				guest_read_site = 1;
				d->viewprobe_got =
					*(volatile unsigned long long *)
					(uintptr_t)d->viewprobe_addr;
				guest_read_site = 0;
			}
			d->viewprobe_addr = 0;
		}
		return verify_prot(page, d->prot);
	}
	case UML_STUB_ACTION_MAP: {
		/* Shelley 171: a run-backed op commits its WHOLE run. A view
		 * mapped with the content length leaves the rest of the run
		 * non-existent for Windows while the kernel's VMA (and every
		 * walker) believes the run is there — measured as a stack run
		 * with only 3 of its 16 pages committed, which is what the
		 * dispatcher fell into. */
		SIZE_T view_len = (SIZE_T)uml_nt_map_len(
			(unsigned long long)d->map_len,
			(unsigned long long)d->map_off);
		void *base = MapViewOfFileEx(phys_sec,
					     map_access(d->map_prot),
					     (DWORD)((d->map_off >> 32) &
						     0xFFFFFFFFu),
					     (DWORD)(d->map_off &
						     0xFFFFFFFFu),
					     view_len,
					     (PVOID)(uintptr_t)d->map_va);

		/* S29: the other half of [op-sent] — what the stub was asked to
		 * map, before the call, and whether the call took it. */
		if (d->map_va >= 0x60800000ull && d->map_va < 0x60900000ull) {
			fprintf(stderr, "[op-map] pid %lu va=0x%llx len=0x%llx "
				"off=0x%llx prot=0x%x\n",
				(unsigned long)GetCurrentProcessId(),
				(unsigned long long)d->map_va,
				(unsigned long long)d->map_len,
				(unsigned long long)d->map_off,
				(unsigned)d->map_prot);
			fflush(stderr);
		}
		if (base == NULL) {
			if (d->map_va >= 0x60800000ull &&
			    d->map_va < 0x60900000ull) {
				fprintf(stderr, "[op-map] pid %lu va=0x%llx "
					"result=failed (%lu)\n",
					(unsigned long)GetCurrentProcessId(),
					(unsigned long long)d->map_va,
					GetLastError());
				fflush(stderr);
			}
			fprintf(stderr, "stub: MapViewOfFileEx(va=%#llx "
				"len=%#llx off=%#llx) failed (%lu)\n",
				d->map_va, d->map_len, d->map_off,
				GetLastError());
			return 0;
		}
		if (d->map_va >= 0x60800000ull && d->map_va < 0x60900000ull) {
			fprintf(stderr, "[op-map] pid %lu va=0x%llx "
				"result=ok base=%p\n",
				(unsigned long)GetCurrentProcessId(),
				(unsigned long long)d->map_va, base);
			fflush(stderr);
		}
		/* The view came in RWX (raisable, see map_access): drop
		 * the page protection to what the kernel asked for. A
		 * later PROTECT op can move it either way. */
		{
			static unsigned nviews_logged;

			/* Shelley 279: the stack range matters most and was the
			 * first thing a cap hid. Log it separately and deeper. */
			/* S26: `nviews_logged < 8` made "no [map-view] for
			 * this address" mean "the ninth view onwards", not
			 * "no view" — and three reports read it the second
			 * way. The stack reservation window is always
			 * logged, however many views came before, and a
			 * per-process total accompanies it so a capped log
			 * can never again pass for an empty one. */
			static unsigned view_total;

			view_total++;
			if (d->map_va >= 0x60800000ull &&
			    d->map_va < 0x60900000ull) {
				fprintf(stderr, "[view-total] pid %lu n=%u "
					"va=0x%llx (stack window — always "
					"logged)\n",
					(unsigned long)GetCurrentProcessId(),
					view_total,
					(unsigned long long)d->map_va);
				fflush(stderr);
			}
			if (nviews_logged < 8 ||
			    (d->map_va >= 0x62000000ull &&
			     d->map_va < 0x62900000ull && nviews_logged < 48) ||
			    (d->map_va >= 0x60800000ull &&
			     d->map_va < 0x60900000ull)) {
				nviews_logged++;
				fprintf(stderr, "[map-view] pid %lu va=0x%llx "
					"len=0x%llx prot=0x%x base=%p n=%u\n",
					(unsigned long)GetCurrentProcessId(),
					(unsigned long long)d->map_va,
					(unsigned long long)view_len,
					(unsigned)d->map_prot, base, nviews_logged);
				fflush(stderr);
			}
		}
		if (!VirtualProtect(base, view_len, d->map_prot,
				    &old_prot)) {
			fprintf(stderr, "stub: map VirtualProtect(%p, "
				"%#x) failed (%lu)\n", base,
				(unsigned)d->map_prot, GetLastError());
			return 0;
		}
		/* [map-truth] (Shelley 171): the ledger is run-granular, so
		 * Windows must agree — the region must start at the VA and
		 * cover the run we claim. Loud on mismatch: silence here is
		 * what let a 3-page stack look like a 64K one. */
		{
			MEMORY_BASIC_INFORMATION mq;

			memset(&mq, 0, sizeof(mq));
			if (VirtualQuery(base, &mq, sizeof(mq)) ==
			    sizeof(mq)) {
				d->map_truth_ok++;
				if ((unsigned long long)(uintptr_t)
						mq.BaseAddress !=
					(unsigned long long)d->map_va ||
				    mq.RegionSize < view_len) {
					d->map_truth_bad++;
					fprintf(stderr, "[map-truth] va=%#llx "
						"want_run=%#llx base=%p "
						"region=%#llx state=%#lx "
						"prot=%#lx ==> LEDGER SAYS "
						"MORE THAN WINDOWS HAS\n",
						d->map_va,
						(unsigned long long)view_len,
						mq.BaseAddress,
						(unsigned long long)mq.RegionSize,
						(unsigned long)mq.State,
						(unsigned long)mq.Protect);
				}
			}
		}
		/* mapcanary (stub_nt.h v7): read the view's tail-8
		 * THROUGH the fresh mapping so the kernel can prove the
		 * view is backed by the VMA table's run (a stale-off
		 * MAP passes verify_prot and serves the wrong run —
		 * the lost-metadata-store shape). The kernel planted
		 * the nonce flat-side; a mismatch here names the op. */
		if (d->mapcanary != 0 && d->map_len >= 16)
			d->mapcanary_got = *(volatile unsigned long long *)
				((char *)base + d->map_len - 8);
		return verify_prot(base, d->map_prot);
	}
	case UML_STUB_ACTION_UNMAP:
		/* UnmapViewOfFile releases a WHOLE view — the kernel
		 * plans exact view ranges only (fault.h geometry). */
		/* S28: the answer to "was the op applied" — one line per
		 * unmap in the stack window, whatever the outcome. */
		if (d->map_va >= 0x60800000ull && d->map_va < 0x60900000ull) {
			fprintf(stderr, "[op-unmap] pid %lu va=0x%llx len=0x%llx\n",
				(unsigned long)GetCurrentProcessId(),
				(unsigned long long)d->map_va,
				(unsigned long long)d->map_len);
			fflush(stderr);
		}
		if (!UnmapViewOfFile((PVOID)(uintptr_t)d->map_va)) {
			fprintf(stderr, "stub: UnmapViewOfFile(%#llx) "
				"failed (%lu)\n", d->map_va,
				GetLastError());
			return 0;
		}
		return 1;
	default:
		fprintf(stderr, "stub: unknown action %u\n",
			(unsigned)d->action);
		return 0;
	}
}

/* The request → answer → action-chain loop shared by the VEH handler
 * and the pre-entry INIT stream. */

/* ---- [ctx-ring] the CONTEXT we hand back (Shelley 158 step 1) -------- */

/* The dispatcher's CONTEXT is preceded by its own CONTEXT_EX: three
 * XSTATE_HEADERs (Size/AlignedSize/AreaSize/AreaOffset) describing the
 * legacy block and the xstate area. KI_USER_EXCEPTION_DISPATCHER builds
 * that header next to the context it hands the vector handler; reading
 * it back tells us whether the area we are about to continue into is
 * the one this CPU/OS actually expects — without guessing. */
struct nt_xstate_header {
	unsigned int size, aligned_size, area_size, area_offset;
};

struct nt_context_ex {
	struct nt_xstate_header all, legacy, xstate;
};

#define NT_CONTEXT_X64_SIZE 0x4d0

static unsigned long long host_xcr0;
static unsigned long long host_xstate_max;
static unsigned long long host_xstate_lo;

/* Shelley 174: THE XSTATE CLAIM IS DROPPED ON EVERY RESUME.
 *
 * The evidence chain, now that the experiment is not polluted:
 *  - InitializeContext(CONTEXT_ALL|CONTEXT_XSTATE) FAILS on this host
 *    (api=2, wants 3263 bytes — [xstate] from 159), so nobody in user
 *    mode can build a legal extended context; the flag on the
 *    ContextRecord is the dispatcher's own claim;
 *  - [ctx-apply] says 996/996 applies land (Rip/DR intact), so the
 *    context itself is accepted;
 *  - the fatal round's last exception is a #DB we ANSWER correctly
 *    (RF=1, DR disarmed) and then the process dies with NO exception
 *    entry at all — not first-chance, not unhandled. That is a
 *    kernel-side resume failure, and the only part of the context the
 *    kernel has to parse is the extended-state area this host cannot
 *    produce.
 *
 * Trade-off, stated: the guest loses any extended state across a resume
 * (AVX upper halves); CONTEXT_FLOATING_POINT (the legacy 512-byte
 * area — xmm0-15, mxcsr, x87) still rides, which is what the Linux
 * ABI's signal path needs. If a guest faults on FP after this, the
 * counters below say so immediately.
 */
static void drop_xstate_claim(CONTEXT *c)
{
	/* Shelley 174 retest (referee 40313858070, clean conditions after
	 * map-truth): with the claim dropped, systemd dies of ABRT
	 * ("Freezing execution") BEFORE multi-user — no login, no prompts,
	 * nothing. So the claim is LOAD-BEARING: the dispatcher's extended
	 * state has to keep riding across the resume, and the earlier
	 * revert (b4b1c9b) was right. Keep it, count it. The experiment is
	 * recorded here because "we tried it in clean conditions" is the
	 * only thing that makes the next reader trust the revert. */
	if (c == NULL)
		return;
	if (c->ContextFlags & CONTEXT_XSTATE) {
		if (d != NULL)
			d->xstate_kept++;
	} else if (d != NULL) {
		d->xstate_cleared++;
	}
}

/* ---- [xstate] what does this OS expect for CONTEXT_XSTATE? ---------- */

/* The outgoing CONTEXT advertises CONTEXT_XSTATE (0x10005f includes bit
 * 0x40) while no CONTEXT_EX header sits anywhere near it — and the host
 * XCR0 says AVX-512 is enabled. Before touching that claim, ask the OS
 * itself: InitializeContext tells us the buffer it wants and
 * GetXStateFeaturesMask the mask it will honour. Deaths here have no
 * user-mode dispatch left to explain them, so the continue path is the
 * suspect the numbers have to clear or convict. */
static void xstate_probe_once(void)
{
	typedef BOOL(WINAPI * init_ctx_t)(PVOID, DWORD, PVOID, DWORD *,
					  PVOID *);
	typedef BOOL(WINAPI * mask_t)(PVOID, PDWORD64);
	static int done;
	init_ctx_t init_ctx;
	mask_t get_mask;
	unsigned char buf[8192];
	DWORD want = 0;
	PVOID ctx = NULL;
	DWORD64 mask = 0;

	if (done)
		return;
	done = 1;
	init_ctx = (init_ctx_t)(uintptr_t)GetProcAddress(
		GetModuleHandleA("kernel32.dll"), "InitializeContext");
	get_mask = (mask_t)(uintptr_t)GetProcAddress(
		GetModuleHandleA("kernel32.dll"), "GetXStateFeaturesMask");
	memset(buf, 0, sizeof(buf));
	if (init_ctx == NULL || get_mask == NULL) {
		d->xstate_api = 0;
		return;
	}
	if (!init_ctx(buf, CONTEXT_ALL | CONTEXT_XSTATE, NULL, &want, &ctx)) {
		d->xstate_api = 2;
		d->xstate_want = (unsigned long long)want;
		return;
	}
	d->xstate_api = 1;
	d->xstate_want = (unsigned long long)want;
	if (ctx != NULL && get_mask(ctx, &mask))
		d->xstate_mask = (unsigned long long)mask;
}

/* Shelley 165 (gamma): stamp the context we are asking the dispatcher to
 * apply. No SetThreadContext exists on this path — returning from the VEH
 * IS the apply — so a refusal cannot be caught here; it can only be read
 * at the next entry. */
static void record_ask(const CONTEXT *c)
{
	if (d == NULL || c == NULL)
		return;
	d->ask_rip = (unsigned long long)c->Rip;
	d->ask_rsp = (unsigned long long)c->Rsp;
	d->ask_dr2 = (unsigned long long)c->Dr2;
	d->ask_dr7 = (unsigned long long)c->Dr7;
	d->ask_flags = (unsigned long long)c->ContextFlags;
	d->ask_round++;
	/* Shelley 174: note_resume() has TWO call sites, so one exception
	 * used to stamp TWO entries — a phantom round that made the death
	 * look like an unseen fault. One stamp per VEH entry, keyed on the
	 * entry ring's own counter. */
	if (d->ret_stamped_n == (unsigned long long)d->entry_ring_at)
		return;
	d->ret_stamped_n = (unsigned long long)d->entry_ring_at;
	/* Shelley 172: the whole returned context, ring 8 — the live #DB
	 * rounds and the fatal one can then be diffed field by field. */
	{
		struct uml_nt_ret_ring *r = &d->ret_ring[d->ret_ring_at & 7u];

		d->ret_ring_at++;
		r->seq = d->done_seq;
		r->rip = (unsigned long long)c->Rip;
		r->rsp = (unsigned long long)c->Rsp;
		r->eflags = (unsigned long long)c->EFlags;
		r->cs = (unsigned long long)c->SegCs;
		r->ss = (unsigned long long)c->SegSs;
		r->dr0 = (unsigned long long)c->Dr0;
		r->dr1 = (unsigned long long)c->Dr1;
		r->dr2 = (unsigned long long)c->Dr2;
		r->dr3 = (unsigned long long)c->Dr3;
		r->dr6 = (unsigned long long)c->Dr6;
		r->dr7 = (unsigned long long)c->Dr7;
		r->ctx_flags = (unsigned long long)c->ContextFlags;
		r->cmd = (unsigned long long)d->cmd;
		r->action = (unsigned long long)d->action;
	}
}

/* And compare at the next entry: if the dispatcher applied our context,
 * Rip/Dr must be exactly what we asked. A DR that came back zeroed while
 * we asked for Ln means the OS dropped the debug state (which would also
 * explain a probe that never fires), and a Rip that differs means the
 * apply failed outright. */
static void check_apply(const CONTEXT *c)
{
	int dr_lost, rip_lost;

	if (d == NULL || c == NULL || d->ask_round == 0)
		return;
	/* The Rip comparison is NOT "did the apply fail": what we ask the
	 * dispatcher for is "resume at the fs trampoline", and by the time
	 * the next VEH entry arrives the trampoline has already jumped to
	 * the guest — so the incoming Rip is the guest's and SHOULD differ
	 * (referee 40248406774 read ask=0x7ff6735e16d0 got=0x60030ca1 and
	 * I reported it as "NOT APPLIED"; it is the design). What must
	 * survive untouched is the DEBUG STATE: the stub's own DR writes
	 * are what the kernel arms. Dr7 keeps our Ln bits; the dispatcher
	 * ORs in one benign high bit (0x400), so compare the low byte. */
	rip_lost = 0;
	dr_lost = (d->ask_dr7 != 0 &&
		   ((unsigned long long)c->Dr7 & 0xffull) !=
		   (d->ask_dr7 & 0xffull));
	if (d->ask_dr2 != 0 &&
	    (unsigned long long)c->Dr2 != d->ask_dr2)
		dr_lost = 1;
	if (rip_lost || dr_lost) {
		d->ctx_check_bad++;
		d->dr_mismatch += dr_lost ? 1 : 0;
		if (d->ctx_check_bad <= 4 || !(d->ctx_check_bad % 50)) {
			static char line[256];
			int n = snprintf(line, sizeof(line),
					 "[ctx-apply] MISMATCH #%llu round=%llu "
					 "rip ask=0x%llx got=0x%llx%s dr7 "
					 "ask=0x%llx got=0x%llx%s\n",
					 d->ctx_check_bad, d->ask_round,
					 d->ask_rip,
					 (unsigned long long)c->Rip,
					 "",
					 d->ask_dr7,
					 (unsigned long long)c->Dr7,
					 dr_lost ? " <-- DR DROPPED" : "");
			DWORD wrote;

			if (n > 0)
				WriteFile(GetStdHandle(STD_ERROR_HANDLE),
					  line, (DWORD)n, &wrote, NULL);
		}
	} else {
		d->ctx_check_ok++;
	}
}

static void note_resume(CONTEXT *c, unsigned long long kind)
{
	struct uml_nt_ctx_ring *r;
	const struct nt_context_ex *ex;
	unsigned long long at;

	if (d == NULL || c == NULL)
		return;
	xstate_probe_once();
	if (host_xstate_max == 0) {
		/* What the HOST can save/restore — the yardstick for any
		 * mask the dispatcher's xstate area carries. Intrinsics,
		 * not hand-rolled asm: the first version omitted the ebx
		 * clobber (cpuid writes it) and broke the caller — the
		 * native boot test caught it as "M2 round-trip never
		 * completed". */
		int regs[4] = { 0, 0, 0, 0 };

		__cpuidex(regs, 0xd, 0);
		host_xstate_max = (unsigned long long)(unsigned int)regs[0];
		host_xstate_lo = (unsigned long long)(unsigned int)regs[3];
		if (regs[0] != 0) {
			/* xgetbv writes only eax/edx (the stub is not
			 * built with -mxsave, so the intrinsic is out of
			 * reach); no other register is touched. */
			unsigned int lo = 0, hi = 0;

			__asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi)
					 : "c"(0));
			host_xcr0 = ((unsigned long long)hi << 32) | lo;
		}
	}
	at = (unsigned long long)d->ctx_ring_at % 16;
	r = &d->ctx_ring[at];
	r->seq = (unsigned long long)d->ctx_ring_at;
	d->ctx_ring_at++;
	r->step = d->round_step;
	r->kind = kind;
	r->rip = (unsigned long long)c->Rip;
	r->rsp = (unsigned long long)c->Rsp;
	r->eflags = (unsigned long long)c->EFlags;
	r->cs = (unsigned long long)c->SegCs;
	r->ss = (unsigned long long)c->SegSs;
	r->ctx_flags = (unsigned long long)c->ContextFlags;
	r->mxcsr = (unsigned long long)(unsigned int)c->MxCsr;
	/* Shelley 159 (i): the rip/rsp the STUB itself reads out of the
	 * shared block at push time, under the seq it read them — the
	 * third value in the three-way comparison. Three equal values =
	 * nothing went wrong in transit (the guest really was there); a
	 * differing one = the write path, not the guest. */
	r->grip = (unsigned long long)d->regs.rip;
	/* the address the trampoline will actually jump to (rip+2 for a
	 * syscall answer) — the value the guest's next fetch comes from */
	r->gtgt = (unsigned long long)d->regs.rip + 2;
	r->hop_pre = fs_tramp_pre;
	r->hop_post = fs_tramp_post;
	r->ent_rsp = fs_tramp_ent_rsp;
	r->ent_fl = fs_tramp_ent_fl;
	r->ent_id = fs_tramp_ent_id;
	r->gsp = (unsigned long long)d->regs.rsp;
	r->gseq = (unsigned long long)d->done_seq;
	r->have_ex = 0;
	r->ex_back = 0;
	r->host_xcr0 = host_xcr0;
	r->host_xs_max = host_xstate_max;
	r->host_xs_lo = host_xstate_lo;
	/* Only trust the header when its legacy block names exactly this
	 * context: legacy.size is the CONTEXT size, and the area must lie
	 * before the header itself. */
	/* The dispatcher's CONTEXT_EX is not necessarily immediately
	 * before the context (that guess failed: every referee printed
	 * ex=0 while ContextFlags still claimed CONTEXT_XSTATE). Scan
	 * back over 16-byte candidates for the header signature: the
	 * legacy block must name exactly one x64 CONTEXT. */
	ex = NULL;
	{
		unsigned off;

		/* Stay inside the page that holds the CONTEXT: that page
		 * is mapped by construction, the one below it may not be
		 * (a scan crossing a guard page would fault inside the
		 * handler — the very class we are chasing). */
		unsigned long long page = (unsigned long long)c &
			~(unsigned long long)0xfff;

		for (off = 16; off <= 0x80; off += 16) {
			const struct nt_context_ex *cand;

			if ((unsigned long long)c - off < page)
				break;
			cand = (const struct nt_context_ex *)
				((const unsigned char *)c - off);
			if (cand->legacy.size == NT_CONTEXT_X64_SIZE &&
			    cand->all.size >= NT_CONTEXT_X64_SIZE &&
			    cand->all.size < 0x4000u &&
			    cand->xstate.area_size < 0x10000u) {
				ex = cand;
				r->ex_back = off;
				break;
			}
		}
	}
	if (ex != NULL) {
		r->have_ex = 1;
		r->all_size = ex->all.size;
		r->all_area = ex->all.area_size;
		r->all_off = ex->all.area_offset;
		r->leg_size = ex->legacy.size;
		r->leg_area = ex->legacy.area_size;
		r->leg_off = ex->legacy.area_offset;
		r->xsa_size = ex->xstate.size;
		r->xsa_area = ex->xstate.area_size;
		r->xsa_off = ex->xstate.area_offset;
	}
	record_ask(c);
}

static void action_chain(void)
{
	d->round_step = 1;	/* published INIT/answer, waiting */
	wait_answer();
	d->round_step = 2;
	for (;;) {
		if (d->action == UML_STUB_ACTION_KILL)
			park_forever();
		if (d->action != UML_STUB_ACTION_NONE) {
			d->round_step = 3;	/* applying an action */
			d->retval = do_action() ? 1 : 0;
			d->round_step = 4;	/* action done */
			d->err = d->retval ? 0 : 1;
			publish(UML_STUB_CMD_PROT_DONE);
			d->round_step = 5;	/* prot done, waiting */
			wait_answer();
			d->round_step = 6;
			continue; /* answer: NONE (resume) or next op */
		}
		break; /* ACTION_NONE: handled */
	}
}

/* An error-class exception the VEH does not own is about to kill the
 * stub (no SEH frame catches anything here): the kernel only sees the
 * exit code ("died silently"). Say where it happened, once — a static
 * buffer and one WriteFile, because the stack under us may be the
 * reason. */
/* v21 (Shelley 155): the LAST-CHANCE record. The unowned path above
 * runs only if the VEH sees the exception; an AV in the handler itself,
 * on a thread without the VEH, or a second-chance AV leaves nothing at
 * all behind ("died silently"). This filter never returns anything but
 * EXECUTE_HANDLER, but before the process dies it publishes the raw
 * facts: access type, faulting VA, the STUB's own rip/rsp (not the
 * guest's), 16 instruction bytes, and the round that was in flight. */
static void publish_unhandled(const EXCEPTION_RECORD *er, const CONTEXT *c)
{
	d->unhandled_calls++;
	if (er != NULL && d != NULL && d->unhandled_seq == 0) {
		d->unhandled_code = er->ExceptionCode;
		d->unhandled_type = er->NumberParameters > 0 ?
			(unsigned long long)er->ExceptionInformation[0] : 0;
		d->unhandled_addr = er->NumberParameters > 1 ?
			(unsigned long long)er->ExceptionInformation[1] : 0;
		if (c != NULL) {
			MEMORY_BASIC_INFORMATION mb;
			uintptr_t va = (uintptr_t)c->Rip;

			d->unhandled_rip = (unsigned long long)c->Rip;
			d->unhandled_rsp = (unsigned long long)c->Rsp;
			d->unhandled_flags = (unsigned long long)c->EFlags;
			memset(&mb, 0, sizeof(mb));
			if (VirtualQuery((void *)va, &mb, sizeof(mb)) ==
					sizeof(mb) &&
			    mb.State == MEM_COMMIT &&
			    !(mb.Protect & (PAGE_NOACCESS | PAGE_GUARD)) &&
			    va + 16 <= (uintptr_t)mb.BaseAddress +
					mb.RegionSize) {
				memcpy(&d->unhandled_insn,
				       (const void *)va, 8);
				memcpy(&d->unhandled_insn2,
				       (const void *)(va + 8), 8);
			}
		}
		d->unhandled_cmd = d->cmd;
		d->unhandled_nr = d->args[0]; /* nr lives in args[0] for CMD_SYSCALL */
		d->unhandled_args[0] = d->args[0];
		d->unhandled_args[1] = d->args[1];
		d->unhandled_args[2] = d->args[2];
		d->unhandled_args[3] = d->args[3];
		d->unhandled_tid = (unsigned long long)GetCurrentThreadId();
		d->unhandled_seq = 1;	/* LAST */
	}
}

/* Shelley 211: the two CRT terminators that never reach a VEH. Both write
 * a line to stderr (captured in the log) and to the shared page counter, so
 * a death that follows them is no longer anonymous. */
static void crt_invalid_parameter(const wchar_t *expression,
				  const wchar_t *function,
				  const wchar_t *file, unsigned int line,
				  uintptr_t reserved)
{
	(void)expression; (void)function; (void)file; (void)line;
	(void)reserved;
	fprintf(stderr, "stub: CRT INVALID PARAMETER — the process would have "
		"been terminated here\n");
	fflush(stderr);
}

static void crt_purecall(void)
{
	fprintf(stderr, "stub: CRT PURE VIRTUAL CALL — the process would have "
		"been terminated here\n");
	fflush(stderr);
}


/* Shelley 219: a dump taken after the process dies never returns — the
 * object is gone and MiniDumpWriteDump waits forever. So the dump must be
 * taken WHILE the guest is alive: this watchdog keeps the last few snapshots
 * of the process, and the one nearest the death is the one worth reading.
 * Gated by UML_NT_DUMP_EVERY (seconds); off by default. */
static DWORD WINAPI dump_watchdog(LPVOID arg)
{
	alive_watchdog = 1;
	typedef BOOL (WINAPI *mwd_t)(HANDLE, DWORD, HANDLE, int, void *, void *,
				     void *);
	HMODULE dbg;
	mwd_t mwd;
	char every[16];
	DWORD ms;
	unsigned n = 0;
	char path[MAX_PATH];

	(void)arg;
	if (GetEnvironmentVariableA("UML_NT_DUMP_MS", every,
				    sizeof(every)) != 0) {
		ms = (DWORD)atoi(every);
		if (ms == 0)
			return 0;
		goto have_ms;
	}
	if (GetEnvironmentVariableA("UML_NT_DUMP_EVERY", every,
				    sizeof(every)) == 0) {
		fprintf(stderr, "stub: watchdog OFF (UML_NT_DUMP_EVERY unset)\n");
		fflush(stderr);
		return 0;
	}
	ms = (DWORD)atoi(every) * 1000u;
	if (ms == 0)
		return 0;
have_ms:
	dbg = LoadLibraryA("dbghelp.dll");
	mwd = dbg != NULL ?
	      (mwd_t)GetProcAddress(dbg, "MiniDumpWriteDump") : NULL;
	fprintf(stderr, "stub: watchdog start every=%s dbg=%p mwd=%p\n",
		every, (void *)dbg, (void *)mwd);
	fflush(stderr);
	if (dbg == NULL || mwd == NULL)
		return 0;
	for (;;) {
		HANDLE f;
		char tmp[MAX_PATH];

		/* S534 (2): THE RING HAS A FLOOR. With UML_NT_DUMP_MS=200 the
		 * watchdog wrote 738 dumps in one life (533's tail) — the
		 * snapshots are for reading a death nearby, not for filling a
		 * disk. Eight per life, then one line and silence. */
		if (n >= 8) {
			fprintf(stderr, "[dump] ring full, stopping (n=%u)\n", n);
			fflush(stderr);
			return 0;
		}
		Sleep(ms);
		GetTempPathA(sizeof(tmp), tmp);
		_snprintf(path, sizeof(path) - 1, "%sstub-loop-%lu-%u.dmp",
			  tmp, (unsigned long)GetCurrentProcessId(), n % 3);
		f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
				FILE_ATTRIBUTE_NORMAL, NULL);
		if (f != INVALID_HANDLE_VALUE) {
			BOOL ok = mwd(GetCurrentProcess(),
				      GetCurrentProcessId(), f,
				      0x00040000 /*WithThreadInfo*/,
				      NULL, NULL, NULL);

			CloseHandle(f);
			fprintf(stderr, "stub: dump %s -> %s (n=%u)\n",
				ok ? "written" : "FAILED", path, n);
			fflush(stderr);
			if (ok)
				n++;
		}
	}
	return 0;
}


/* Shelley 224: the runner puts every step process in a JOB OBJECT and our
 * launcher's children inherit it. If that job carries a process-memory or
 * commit limit, crossing it terminates the process with no dispatch and no
 * exit event — which is every part of the death signature we could never
 * explain. Ask the job directly, at boot and repeatedly, so the value near
 * the death is on the record. */
static void job_report(const char *when)
{
	JOBOBJECT_EXTENDED_LIMIT_INFORMATION eli;
	JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION acc;
	BOOL in_job = FALSE;

	memset(&eli, 0, sizeof(eli));
	memset(&acc, 0, sizeof(acc));
	IsProcessInJob(GetCurrentProcess(), NULL, &in_job);
	if (!in_job) {
		fprintf(stderr, "[job-limit] %s in_job=0\n", when);
		return;
	}
	/* Query against the job we belong to: the API takes the job handle, so
	 * open ours through the process — QueryInformationJobObject accepts a
	 * NULL handle for "current job" only on some builds, so ask our own
	 * process object first. */
	if (!QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation,
				       &eli, sizeof(eli), NULL)) {
		fprintf(stderr, "[job-limit] %s in_job=1 query=FAILED win32=%lu\n",
			when, (unsigned long)GetLastError());
		return;
	}
	QueryInformationJobObject(NULL, JobObjectBasicAndIoAccountingInformation,
				  &acc, sizeof(acc), NULL);
	fprintf(stderr, "[job-limit] %s in_job=1 flags=0x%lx "
		"proc_mem_limit=0x%llx job_mem_limit=0x%llx "
		"peak_proc=0x%llx peak_job=0x%llx active=%lu "
		"terminated=%lu pagefaults=%lu\n",
		when,
		(unsigned long)eli.BasicLimitInformation.LimitFlags,
		(unsigned long long)eli.ProcessMemoryLimit,
		(unsigned long long)eli.JobMemoryLimit,
		(unsigned long long)eli.PeakProcessMemoryUsed,
		(unsigned long long)eli.PeakJobMemoryUsed,
		(unsigned long)acc.BasicInfo.ActiveProcesses,
		(unsigned long)acc.BasicInfo.TotalTerminatedProcesses,
		(unsigned long)acc.BasicInfo.TotalPageFaultCount);
	fflush(stderr);
}

/* Shelley 247: close the window opened at start. This thread exists only
 * when the lever asked for it; it restores the handler so a later round can
 * still be observed normally. */
static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep);

static DWORD WINAPI veh_window_close(LPVOID arg)
{
	(void)arg;
	Sleep(4000);
	AddVectoredExceptionHandler(1, veh_handler);
	d->veh_window_state = 2;
	fprintf(stderr, "[veh-window] pid %lu restored after 4 s\n",
		(unsigned long)GetCurrentProcessId());
	fflush(stderr);
	return 0;
}

/* Shelley 242: who else lives in this process? The dump from 222 showed four
 * threads where we create one, and a thread that is not ours is a candidate
 * for an access violation that never reaches a dispatcher we installed. The
 * census prints every thread's id, its start address and the CPU time it has
 * burned, so a thread that is working while the guest sleeps stands out. */
typedef LONG (NTAPI *pfn_nqit_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static DWORD WINAPI thread_census(LPVOID arg)
{
	pfn_nqit_t nqit = (pfn_nqit_t)(uintptr_t)
		GetProcAddress(GetModuleHandleA("ntdll.dll"),
			       "NtQueryInformationThread");
	int rounds = 0;

	(void)arg;
	/* Shelley 267: the census must prove it can see threads at all — a
	 * silent census and a process with one thread look identical. */
	{
		HANDLE s0 = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
		THREADENTRY32 t0;
		int seen0 = 0;
		DWORD err0 = 0;

		if (s0 == INVALID_HANDLE_VALUE) {
			err0 = GetLastError();
		} else {
			memset(&t0, 0, sizeof(t0));
			t0.dwSize = sizeof(t0);
			if (Thread32First(s0, &t0)) {
				do {
					if (t0.th32OwnerProcessID ==
					    GetCurrentProcessId())
						seen0++;
				} while (Thread32Next(s0, &t0));
			} else {
				err0 = GetLastError();
			}
			CloseHandle(s0);
		}
		fprintf(stderr, "[tcensus] pid %lu armed nqit=%d first_scan=%d "
			"err=%lu\n", (unsigned long)GetCurrentProcessId(),
			nqit != NULL, seen0, (unsigned long)err0);
	}
	fflush(stderr);
	for (;;) {
		HANDLE snap;
		THREADENTRY32 te;

		Sleep(200);
		/* Shelley 266: keep watching forever, but only speak when a
		 * thread appears that we have not seen — the death can happen
		 * long after the first two seconds, and the tid that faults
		 * has to be matchable to a start address when it does. */
		rounds++;
		snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
		if (snap == INVALID_HANDLE_VALUE)
			continue;
		memset(&te, 0, sizeof(te));
		te.dwSize = sizeof(te);
		if (Thread32First(snap, &te)) {
			do {
				HANDLE th;
				FILETIME cr, ex, ke, us;
				unsigned long long cpu = 0;
				unsigned long long start = 0;

				if (te.th32OwnerProcessID !=
				    GetCurrentProcessId())
					continue;
				th = OpenThread(THREAD_QUERY_INFORMATION,
						FALSE, te.th32ThreadID);
				if (th == NULL)
					continue;
				if (GetThreadTimes(th, &cr, &ex, &ke, &us))
					cpu = (((unsigned long long)ke.dwHighDateTime
						<< 32) | ke.dwLowDateTime) +
					      (((unsigned long long)us.dwHighDateTime
						<< 32) | us.dwLowDateTime);
				if (nqit != NULL)
					nqit(th, 9 /* ThreadQuerySetWin32StartAddress */,
					     &start, sizeof(start), NULL);
				CloseHandle(th);
				{
					static unsigned long seen[64];
					static int nseen;
					int k, known = 0;

					for (k = 0; k < nseen; k++)
						if (seen[k] == te.th32ThreadID)
							known = 1;
					if (!known && nseen < 64) {
						seen[nseen++] = te.th32ThreadID;
						fprintf(stderr, "[tcensus] pid %lu NEW tid %lu "
							"cpu_us=%llu start=0x%llx n=%d\n",
							(unsigned long)GetCurrentProcessId(),
							(unsigned long)te.th32ThreadID,
							cpu / 10, start, nseen);
					}
				}
				fflush(stderr);
			} while (Thread32Next(snap, &te));
		}
		CloseHandle(snap);
	}
	return 0;
}

/* Shelley 240: an independent observer, rewritten to speak. The job query
 * fails in conn stubs (NULL job handle is only honoured on some builds), and
 * a silent watcher cannot be told apart from a watcher that saw nothing, so
 * this one says it is alive when it starts and reports by conn: any conn
 * whose process has an exit time is gone, and its exit code says how. */
static DWORD WINAPI job_watch(LPVOID arg)
{
	unsigned long long t0 = GetTickCount64();
	int prints = 0;

	(void)arg;
	fprintf(stderr, "[vet] armed pid %lu t0=%llu\n",
		(unsigned long)GetCurrentProcessId(), t0);
	fflush(stderr);
	for (;;) {
		JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION acc;
		BOOL got = FALSE;

		Sleep(100);
		memset(&acc, 0, sizeof(acc));
		got = QueryInformationJobObject(NULL,
				JobObjectBasicAndIoAccountingInformation,
				&acc, sizeof(acc), NULL);
		if (prints < 32) {
			prints++;
			fprintf(stderr, "[vet] pid %lu t=%llu ms job=%s "
				"terminated=%lu active=%lu\n",
				(unsigned long)GetCurrentProcessId(),
				GetTickCount64() - t0, got ? "ok" : "FAIL",
				got ? (unsigned long)
					acc.BasicInfo.TotalTerminatedProcesses : 0,
				got ? (unsigned long)
					acc.BasicInfo.ActiveProcesses : 0);
			fflush(stderr);
		}
	}
	return 0;
}

static LONG WINAPI unhandled_filter(EXCEPTION_POINTERS *ep)
{
	publish_unhandled(ep ? ep->ExceptionRecord : NULL,
			  ep ? ep->ContextRecord : NULL);
	return EXCEPTION_EXECUTE_HANDLER;
}

/* [prot-truth] (Shelley 166): the ledger is our bookkeeping; Windows
 * is the truth. A fault round is the moment to compare them at the two
 * pages that decide the story — the address we were asked to resume at
 * (c->Rip for an AV, i.e. the fetch that faulted) and the fs trampoline
 * the hop runs from. If the ledger says PAGE_EXECUTE_READ and the page
 * is not executable, the death is a protection downgrade and no resume
 * instrument could ever have seen it: a fetch fault is delivered BEFORE
 * the CPU checks DR execute breakpoints. */
/* Every exception entry, ring-buffered — Shelley 167.
 *
 * Two questions need a number at EVERY entry, not only at a fault:
 *   - what kind of access (AV [0] = 0 read, 1 write, 8 execute) and at
 *     which VA ([1]) — that is what separates "the guest dereferenced
 *     something bad" from "the hop jumped somewhere else";
 *   - how much COMMITTED stack sits under rsp. The reservation below a
 *     stack run is a hole; the dispatcher builds its frame on the
 *     thread's own stack, and with <8KB of committed page it writes into
 *     the hole and dies on a second AV with no handler left.
 */
static void exc_entry_note(const EXCEPTION_RECORD *er, const CONTEXT *c)
{
	struct uml_nt_exc_ring *r;
	MEMORY_BASIC_INFORMATION mbi;
	uintptr_t va;

	if (d == NULL || er == NULL)
		return;
	r = &d->exc_ring[d->exc_ring_at & 15u];
	d->exc_ring_at++;
	memset(r, 0, sizeof(*r));
	r->seq = d->done_seq;
	r->code = (unsigned long long)er->ExceptionCode;
	r->i0 = er->NumberParameters > 0 ?
		(unsigned long long)er->ExceptionInformation[0] : 0;
	r->i1 = er->NumberParameters > 1 ?
		(unsigned long long)er->ExceptionInformation[1] : 0;
	if (c != NULL) {
		r->rip = (unsigned long long)c->Rip;
		r->rsp = (unsigned long long)c->Rsp;
		r->csp = (unsigned long long)c->Rsp;
	}
	/* the stack question: committed bottom of the run rsp sits in, and
	 * the bottom of the whole reservation (a hole by design) */
	memset(&mbi, 0, sizeof(mbi));
	if (c != NULL &&
	    VirtualQuery((void *)(uintptr_t)c->Rsp, &mbi, sizeof(mbi)) ==
			sizeof(mbi)) {
		r->csp = (unsigned long long)(uintptr_t)mbi.BaseAddress;
		r->headroom_run = (unsigned long long)c->Rsp -
			((unsigned long long)(uintptr_t)mbi.BaseAddress &
			 ~(UML_NT_STACK_RUN_ALIGN - 1));
		r->headroom_res = (unsigned long long)c->Rsp -
			(unsigned long long)(uintptr_t)mbi.AllocationBase;
	}
	/* (a) vs (b): where the fault really is, and where the hop was told
	 * to jump versus where the probe was armed */
	va = (uintptr_t)r->i1;
	memset(&mbi, 0, sizeof(mbi));
	if (er->NumberParameters > 1 &&
	    VirtualQuery((void *)va, &mbi, sizeof(mbi)) == sizeof(mbi)) {
		r->fq_ok = 1;
		r->fq_prot = (unsigned long long)mbi.Protect;
		r->fq_state = (unsigned long long)mbi.State;
	}
	r->tgt = fs_tramp_target;
	r->dtarget = d->dr_watch[0];
	/* the committed bottom, for the kernel's proactive grow */
	if (c != NULL && r->headroom_run > 0) {
		d->stack_bottom = r->csp;
		d->stack_top_hint = r->csp + (unsigned long long)
			(uintptr_t)(mbi.BaseAddress ?
				(char *)mbi.BaseAddress - (char *)0 : 0);
	}
	if (c != NULL) {
		/* top of the committed run = base + size of the region the
		 * trap's rsp sits in; reservation base for the floor */
		MEMORY_BASIC_INFORMATION q;

		memset(&q, 0, sizeof(q));
		if (VirtualQuery((void *)(uintptr_t)c->Rsp, &q,
				 sizeof(q)) == sizeof(q)) {
			d->stack_top_hint = (unsigned long long)(uintptr_t)
				q.BaseAddress + (unsigned long long)q.RegionSize;
			d->stack_alloc_hint = (unsigned long long)(uintptr_t)
				q.AllocationBase;
		}
	}
}

static void prot_truth_sample(uintptr_t resume_va)
{
	MEMORY_BASIC_INFORMATION mbi;
	uintptr_t tva = (uintptr_t)(const void *)&fs_trampoline_sys;

	if (d == NULL)
		return;
	memset(&mbi, 0, sizeof(mbi));
	d->fault_page_ok = 0;
	d->tramp_page_ok = 0;
	if (VirtualQuery((void *)resume_va, &mbi, sizeof(mbi)) ==
	    sizeof(mbi)) {
		d->fault_page_prot = (unsigned)mbi.Protect;
		d->fault_page_state = (unsigned)mbi.State;
		d->fault_page_ok = 1;
	}
	memset(&mbi, 0, sizeof(mbi));
	if (VirtualQuery((void *)tva, &mbi, sizeof(mbi)) == sizeof(mbi)) {
		d->tramp_page_prot = (unsigned)mbi.Protect;
		d->tramp_page_state = (unsigned)mbi.State;
		d->tramp_page_ok = 1;
	}
	/* the kernel decides against the ledger — it is the side that owns
	 * the VMA — and counts the disagreement here. */
}

static int veh_readable_n(unsigned long long va, unsigned long long len);

/* S489 (1)(2)(3): the host side of an unowned record. Three questions, one
 * pass, because the stub is the only side that can answer them:
 *   - whose stack is the faulting address in? (TEB StackBase/StackLimit)
 *   - which module is the rip in, and what are the 16 bytes there? (is it OUR
 *     code dereferencing, or a host library's?)
 *   - where did the pointer VALUE exist? Search the guest stack pages for the
 *     value of r11 (the register that held the faulting address); if it is in
 *     guest memory, a guest pointer was copied out of it. If it is nowhere, the
 *     host side made it up.
 * Everything lands in the shared block (v17); the kernel prints it. */
/* S489 (4): the VEH's decision for a HOST-space stack fault, and the one class
 * that used to die unowned. 0xC00000FD with the faulting address inside THIS
 * thread's stack reservation is not the guest's stack and not the guest's page:
 * the guest handed a host stack address to host code and the host read it. The
 * read is harmless — the guest would get garbage — while CONTINUE_SEARCH kills
 * the whole boot. So: commit the page, resume the instruction, and say so.
 * Bounded (4 pages per boot) so a pointer walking the reservation cannot turn
 * into an unbounded commit loop. */
static int veh_stack_commits;
static __thread unsigned veh_stack_lines;	/* S561: [veh-stack] ceiling */
static LONG veh_host_stack_decide(const EXCEPTION_RECORD *er, const CONTEXT *c)
{
	unsigned long long base = __readgsqword(0x08);
	unsigned long long lim = __readgsqword(0x10);
	unsigned long long addr = er->NumberParameters > 1 ?
		(unsigned long long)er->ExceptionInformation[1] : 0;
	unsigned long long page = addr & ~0xfffull;
	const char *why;
	LONG rv = EXCEPTION_CONTINUE_SEARCH;
	int handled = 0;
	char rb[UML_NT_DIAG_CAP];

	if (er->ExceptionCode != 0xC00000FDu) {
		why = "code";
	} else if (lim == 0 || addr >= lim) {
		why = "above-limit";
	} else if (addr + 0x800000ull <= lim) {
		why = "outside-reservation";
	} else if (er->NumberParameters > 0 && er->ExceptionInformation[0] != 0) {
		why = "not-a-read";
	} else if (veh_stack_commits >= 4) {
		why = "commit-budget";
	} else {
		void *p = VirtualAlloc((void *)(uintptr_t)page, 0x1000,
				       MEM_COMMIT, PAGE_READWRITE);

		veh_stack_commits++;
		if (p != NULL) {
			why = "committed-read";
			handled = 1;
			rv = EXCEPTION_CONTINUE_EXECUTION;
		} else {
			why = "commit-failed";
		}
	}
	if (d != NULL) {
		d->unowned_veh = (unsigned int)(handled ? 1 : 0) |
				 (unsigned int)(veh_stack_commits ? 2 : 0);
		MemoryBarrier();
	}
	/* S561: this one only runs on the unowned path (which dies), but a probe
	 * that CAN repeat must say how often it will: 256 lines, then one
	 * exhaustion line. */
	if (veh_stack_lines++ == 256)
		STUB_DIAG(rb, "%s", "[veh-stack] budget exhausted printed=256 "
			  "— silence from here\n");
	else if (veh_stack_lines > 256)
		return rv;
	STUB_DIAG(rb, "[veh-stack] code=%x addr=%llx rsp=%llx handled=%d "
		  "why=%s base=0x%llx limit=0x%llx commits=%d\n",
		  (unsigned)er->ExceptionCode, addr,
		  (unsigned long long)c->Rsp, handled, why, base, lim,
		  veh_stack_commits);
	return rv;
}

static void record_host_side(const EXCEPTION_RECORD *er, const CONTEXT *c)
{
	unsigned long long base = __readgsqword(0x08);
	unsigned long long lim = __readgsqword(0x10);
	unsigned long long addr = er->NumberParameters > 1 ?
		(unsigned long long)er->ExceptionInformation[1] : 0;
	unsigned long long val = (unsigned long long)c->R11;
	unsigned long long sb = base;
	unsigned long long lo, hi, a;
	int mi;

	if (d == NULL)
		return;
	d->unowned_host_base = base;
	d->unowned_host_limit = lim;
	d->unowned_host_delta = lim != 0 ? (unsigned long long)
		((long long)addr - (long long)lim) : 0;
	/* "inside the reservation": below the limit and not miles below it */
	d->unowned_in_host = (lim != 0 && addr < lim && addr + 0x800000ull > lim)
		? 1u : 0u;
	/* (1) module + the 16 bytes at RIP */
	d->unowned_mod = 0;
	d->unowned_mod_off = 0;
	d->unowned_insn16_ok = 0;
	for (mi = 0; mi < 2; mi++) {
		unsigned long long b = d->mod_base[mi];
		unsigned long long sz = d->mod_size[mi];

		if (b != 0 && c->Rip >= b && c->Rip < b + sz) {
			d->unowned_mod = (unsigned int)mi + 1u;
			d->unowned_mod_off = (unsigned long long)c->Rip - b;
			break;
		}
	}
	if (veh_readable_n((unsigned long long)c->Rip, 16)) {
		memcpy(d->unowned_mod_insn, (const void *)(uintptr_t)c->Rip,
		       16);
		d->unowned_insn16_ok = 1;
	}
	/* (2) where did the value live? Scan the guest stack pages the stub has
	 * mapped, plus the thread's own stack base value (a pointer that is a
	 * stack address is a different story than a random number). */
	d->unowned_ptr_found = 0;
	d->unowned_ptr_base_found = 0;
	d->unowned_ptr_at = 0;
	lo = d->stack_bottom != 0 ? d->stack_bottom : 0;
	hi = d->stack_top_hint != 0 ? d->stack_top_hint : 0;
	if (lo != 0 && hi > lo) {
		for (a = lo; a + 8 <= hi; a += 8) {
			unsigned long long q;

			if (!veh_readable_n(a, 8))
				continue;
			memcpy(&q, (const void *)(uintptr_t)a, 8);
			if (q == val && d->unowned_ptr_found == 0) {
				d->unowned_ptr_found = 1;
				d->unowned_ptr_at = a;
			}
			if (q == sb && d->unowned_ptr_base_found == 0)
				d->unowned_ptr_base_found = 1;
		}
	}
}

static void report_unowned(const EXCEPTION_RECORD *er, const CONTEXT *c)
{
	static char line[512];
	MEMORY_BASIC_INFORMATION mbi;
	unsigned long long slot = 0, above = 0;
	uintptr_t sva = (uintptr_t)c->Rsp - 8;
	DWORD wrote;
	int n;

	if ((er->ExceptionCode & 0xC0000000u) != 0xC0000000u)
		return;
	/* S490 (1): LAST wins, not first. The old latch was
	 * InterlockedExchange(&reported, 1) — the FIRST 0xC0… exception won and
	 * every later one was dropped, so the exception that actually killed the
	 * process was rarely the one in the record (489: two referees died with
	 * UNOWNED=0 and no record at all). Two slots keep a 2-thread race from
	 * losing the newest, and the kernel prints the newest.
	 */
	if (d != NULL) {
		unsigned long long k = d->unowned_hist_n & 1ull;

		d->unowned_hist_n++;
		d->unowned_hist[k].code = (unsigned long long)er->ExceptionCode;
		d->unowned_hist[k].rip = (unsigned long long)c->Rip;
		d->unowned_hist[k].rsp = (unsigned long long)c->Rsp;
		d->unowned_hist[k].addr = er->NumberParameters > 1 ?
			(unsigned long long)er->ExceptionInformation[1] : 0;
		d->unowned_hist[k].seq = d->unowned_hist_n;
		MemoryBarrier();
		d->unowned_seq_n = d->unowned_hist_n;
	}
	/* v15: the console line below is routinely cut at 19 bytes at
	 * the death site — record the complete exception in the shared
	 * block first (the kernel's death print reads it). seq LAST. */
	if (d != NULL) {
		d->unowned_code = er->ExceptionCode;
		d->unowned_last_cmd = d->cmd;
		d->unowned_rip = (unsigned long long)c->Rip;
		d->unowned_rsp = (unsigned long long)c->Rsp;
		d->unowned_op = er->NumberParameters > 0 ?
			(unsigned long long)er->ExceptionInformation[0] : 0;
		d->unowned_addr = er->NumberParameters > 1 ?
			(unsigned long long)er->ExceptionInformation[1] : 0;
		/* v16 (resume-boundary milestone): the register file, the
		 * 8 bytes at the trap RIP and the top of the stack — all
		 * through the STUB's own view. A corrupted return slot
		 * (or a view/table divergence) is invisible from the
		 * kernel side alone. */
		{
			unsigned long long regs[16] = {
				c->Rax, c->Rcx, c->Rdx, c->Rbx,
				c->Rsp, c->Rbp, c->Rsi, c->Rdi,
				c->R8, c->R9, c->R10, c->R11,
				c->R12, c->R13, c->R14, c->R15 };
			MEMORY_BASIC_INFORMATION mb;
			unsigned long long va;
			int i;

			for (i = 0; i < 16; i++)
				d->unowned_regs[i] = regs[i];
			d->unowned_flags = (unsigned long long)c->EFlags;
			d->unowned_insn = 0;
			d->unowned_insn_ok = 0;
			va = (unsigned long long)c->Rip;
			memset(&mb, 0, sizeof(mb));
			if (VirtualQuery((void *)(uintptr_t)va, &mb,
					 sizeof(mb)) == sizeof(mb) &&
			    mb.State == MEM_COMMIT &&
			    !(mb.Protect & (PAGE_NOACCESS | PAGE_GUARD)) &&
			    va + 8 <= (uintptr_t)mb.BaseAddress +
					  mb.RegionSize) {
				memcpy(&d->unowned_insn,
				       (const void *)(uintptr_t)va, 8);
				d->unowned_insn_ok = 1;
			}
			d->unowned_stk_n = 0;
			for (i = 0; i < 16; i++) {
				va = (unsigned long long)c->Rsp +
				     (unsigned long long)i * 8;
				memset(&mb, 0, sizeof(mb));
				if (VirtualQuery((void *)(uintptr_t)va, &mb,
						 sizeof(mb)) != sizeof(mb) ||
				    mb.State != MEM_COMMIT ||
				    (mb.Protect &
				     (PAGE_NOACCESS | PAGE_GUARD)) ||
				    va + 8 > (uintptr_t)mb.BaseAddress +
					     mb.RegionSize)
					continue;
				memcpy(&d->unowned_stk[i],
				       (const void *)(uintptr_t)va, 8);
				d->unowned_stk_n = (unsigned int)i + 1;
			}
		}
		record_host_side(er, c);
		MemoryBarrier();
		d->unowned_v16 = 1;
		MemoryBarrier();
		d->unowned_v17 = 1;
		MemoryBarrier();
		d->unowned_seq = 1;
	}
	/* The stub's own view of the qword just below rsp (a `ret` into
	 * a bad target popped it) — compared with the kernel's view of
	 * the same VA, it separates a real write from a stale view. */
	memset(&mbi, 0, sizeof(mbi));
	if (VirtualQuery((void *)sva, &mbi, sizeof(mbi)) == sizeof(mbi) &&
	    mbi.State == MEM_COMMIT &&
	    !(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) &&
	    sva + 16 <= (uintptr_t)mbi.BaseAddress + mbi.RegionSize) {
		memcpy(&slot, (const void *)sva, 8);
		memcpy(&above, (const void *)(sva + 8), 8);
	}
	/* S114: how close the stub thread is to its own guard page, in bytes.
	 * c00000fd is STACK_OVERFLOW; if slack is near zero the overflow is
	 * the root and every garbage callee-saved register (r15=1 included)
	 * is a symptom of it, not a separate corruption. */
	{
		MEMORY_BASIC_INFORMATION smb;
		long long slack = -1;
		unsigned long long sbase = 0, ssize = 0;

		memset(&smb, 0, sizeof(smb));
		if (VirtualQuery((void *)(uintptr_t)c->Rsp, &smb, sizeof(smb)) ==
		    sizeof(smb)) {
			sbase = (unsigned long long)(uintptr_t)smb.BaseAddress;
			ssize = (unsigned long long)smb.RegionSize;
			slack = (long long)((unsigned long long)c->Rsp - sbase);
		}
		d->unowned_slack = (unsigned long long)slack;
		d->unowned_stackbase = sbase;
		d->unowned_stacksize = ssize;
		d->tid = (unsigned long long)GetCurrentThreadId();
		MemoryBarrier();
		n = snprintf(line, sizeof(line),
		     "stub: UNOWNED exception %08lx seq=%llu tick=%llu tid=%llu "
		     "rip=%llx rsp=%llx slack=%lld stackbase=%llx stacksize=%llx "
		     "op=%llu addr=%llx fs_base=%llx last_cmd=%u — "
		     "process dies; view [rsp-8]=%llx [rsp]=%llx "
		     "region base=%p alloc=%p size=%llx prot=%lx type=%lx\n",
		     (unsigned long)er->ExceptionCode,
		     (unsigned long long)++unowned_seq,
		     (unsigned long long)GetTickCount64(),
		     (unsigned long long)GetCurrentThreadId(),
		     (unsigned long long)c->Rip, (unsigned long long)c->Rsp,
		     slack, sbase, ssize,
		     er->NumberParameters > 0 ?
			     (unsigned long long)er->ExceptionInformation[0] : 0,
		     er->NumberParameters > 1 ?
			     (unsigned long long)er->ExceptionInformation[1] : 0,
		     (unsigned long long)d->fs_base, (unsigned)d->cmd,
		     slot, above, mbi.BaseAddress, mbi.AllocationBase,
		     (unsigned long long)mbi.RegionSize,
		     (unsigned long)mbi.Protect, (unsigned long)mbi.Type);
	}
	n = snprintf(line + (n > 0 ? n : 0),
		     sizeof(line) - (n > 0 ? n : 0),
		     " guest_read_site=%ld", (long)guest_read_site);
	if (n > 0)
		WriteFile(GetStdHandle(STD_ERROR_HANDLE), line,
			  (DWORD)(n < (int)sizeof(line) ? n :
				  (int)sizeof(line) - 1),
			  &wrote, NULL);
}

/* A guest VA the VEH may read without faulting itself: committed and
 * not NOACCESS/GUARD. A nested AV inside this handler has no owner —
 * the process dies 0xC0000005 (referee 37205147552: a leaked viewprobe
 * address read through a NOACCESS page). Every guest read the handler
 * performs on its own behalf goes through this first. */
static unsigned long long is_sys_div_n;
static int is_sys_div_budget = 16;

static int veh_readable_n(unsigned long long va, unsigned long long len)
{
	MEMORY_BASIC_INFORMATION mb;

	if (va == 0 || len == 0 ||
	    VirtualQuery((void *)(uintptr_t)va, &mb, sizeof(mb)) !=
		    sizeof(mb))
		return 0;
	if (mb.State != MEM_COMMIT)
		return 0;
	if (mb.Protect & (PAGE_NOACCESS | PAGE_GUARD))
		return 0;
	return va + len <= (uintptr_t)mb.BaseAddress + mb.RegionSize;
}

static int veh_readable(unsigned long long va)
{
	return veh_readable_n(va, 8);
}

/* The resume-boundary gate's loud line (M5.6a writer-hunt follow-up):
 * an illegal instruction off the D20 sentinel (resume_model.h) is NOT
 * a syscall. Before this gate the VEH dispatched it anyway — rax as
 * the nr, resume at rip+2 — which turned one wild control transfer
 * into a cascade (ab boot: nr=0x6001b560, then nr=-ENOSYS, then the
 * store to -ENOSYS). The process dies unowned either way; the record
 * names the trap site and the bytes the stub actually saw. */
static void report_syscall_misclass(const EXCEPTION_RECORD *er,
				    const CONTEXT *c,
				    const unsigned char *ib)
{
	static int misclass_budget = 8;
	static char line[384];
	DWORD wrote;
	int n;

	if (misclass_budget <= 0)
		return;
	misclass_budget--;
	n = snprintf(line, sizeof(line),
		     "stub: SYSCALL-MISCLASS rip=%llx insn=%02x %02x %02x "
		     "%02x %02x %02x %02x %02x rax=%llx rsp=%llx "
		     "code=%08lx last_cmd=%u — illegal instruction off the "
		     "ud2 sentinel; NOT dispatching a syscall\n",
		     (unsigned long long)c->Rip,
		     ib[0], ib[1], ib[2], ib[3], ib[4], ib[5], ib[6], ib[7],
		     (unsigned long long)c->Rax,
		     (unsigned long long)c->Rsp,
		     (unsigned long)er->ExceptionCode,
		     d != NULL ? (unsigned)d->cmd : 0);
	if (n > 0)
		WriteFile(GetStdHandle(STD_ERROR_HANDLE), line,
			  (DWORD)(n < (int)sizeof(line) ? n :
				  (int)sizeof(line) - 1),
			  &wrote, NULL);
}

/* The stray #DB ledger (stub_nt.h v14): the event the kernel prints
 * as [ss-stray]. Ring of 8; n moves last so a parked-stub reader sees
 * complete rows. kind 0 = stray #DB, 1 = TF captured at a trap. */
static void ss_stray_record(const CONTEXT *c, unsigned long long dr6,
			    unsigned int kind, unsigned int code)
{
	unsigned int i = d->ss_stray_n & 7u;

	d->ss_stray[i][0] = (unsigned long long)c->Rip;
	d->ss_stray[i][1] = (unsigned long long)c->EFlags;
	d->ss_stray[i][2] = dr6;
	d->ss_stray[i][3] = d->ss_page;
	d->ss_stray[i][4] = fs_tramp_target;
	d->ss_stray[i][5] = (unsigned long long)d->cmd |
		((unsigned long long)d->resume_rip << 8);
	d->ss_stray[i][6] = (unsigned long long)kind |
		((unsigned long long)code << 32);
	d->ss_stray[i][7] = (unsigned long long)c->Rsp;
	MemoryBarrier();
	d->ss_stray_n++;
}
/* v21 (Shelley 155): an AV raised INSIDE the VEH is the one class that
 * leaves nothing behind — Windows aborts the process with the inner
 * exception code (0xC0000005 at the death site in 40144153610) and the
 * unhandled filter never runs, because the exception happened while one
 * was being dispatched. Detect the re-entry, publish the INNER record
 * (its rip/VA is the faulting stub instruction — exactly what the hunt
 * needs) and let the process die. */
static __thread int in_veh;
static void publish_unhandled(const EXCEPTION_RECORD *er, const CONTEXT *c);

/* ---- The VEH dispatch stack (Shelley 157 (a)) ----------------------
 *
 * veh_switch_call(fn, ep, stack_top, save) runs fn(ep) with rsp set to
 * `stack_top` (16-byte aligned, inside a stub-private buffer) and
 * returns fn's value in rax. Requirements this thunk is held to:
 *
 *  (1) EVERY register is preserved — the volatile ones (rax/rcx/rdx/
 *      r8-r11) because the CONTINUE_EXECUTION path returns into guest
 *      code that may still hold live values, and the callee-saved ones
 *      because we are a callee too;
 *  (2) rsp is restored BIT-EXACTLY, so the return lands where the
 *      exception was taken from;
 *  (3) 32 bytes of shadow space + 16-byte alignment, per the Windows
 *      x64 call boundary;
 *  (4) the thunk carries no unwind info — acceptable because nothing
 *      between it and the body installs a frame handler (the stub is
 *      plain C; a nested exception is published by the re-entry path
 *      and CONTINUE_SEARCH'd, which terminates without unwinding).
 *
 * save[] layout (8 bytes each): 0 rsp, 1 rax, 2 rcx, 3 rdx, 4 r8,
 * 5 r9, 6 r10, 7 r11, 8 rbx, 9 rbp, 10 rsi, 11 rdi, 12 r12, 13 r13,
 * 14 r14, 15 r15, 16 result.
 */
__asm__(
".text\n"
".globl veh_switch_call\n"
".def veh_switch_call; .scl 2; .type 32; .endef\n"
"veh_switch_call:\n"
"	movq %rsp,  0(%r9)\n"
"	movq %rax,  8(%r9)\n"
"	movq %rcx, 16(%r9)\n"
"	movq %rdx, 24(%r9)\n"
"	movq %r8,  32(%r9)\n"
"	movq %r9,  40(%r9)\n"
"	movq %r10, 48(%r9)\n"
"	movq %r11, 56(%r9)\n"
"	movq %rbx, 64(%r9)\n"
"	movq %rbp, 72(%r9)\n"
"	movq %rsi, 80(%r9)\n"
"	movq %rdi, 88(%r9)\n"
"	movq %r12, 96(%r9)\n"
"	movq %r13,104(%r9)\n"
"	movq %r14,112(%r9)\n"
"	movq %r15,120(%r9)\n"
"	movq %rcx, %rax\n"           /* fn -> rax (rcx saved) */
"	movq %rdx, %rcx\n"           /* ep -> first argument */
"	movq %r8, %rsp\n"            /* the private stack top, 16-aligned */
"	pushq %r9\n"                 /* keep the save block on the PRIVATE stack */
"	subq $40, %rsp\n"            /* 32 shadow + pad: 16-aligned at the call */
"	call *%rax\n"
"	addq $40, %rsp\n"
"	popq %rbx\n"                 /* the save block, from safe memory */
"	movq %rax, 128(%rbx)\n"      /* stash the answer before restoring */
"	movq  16(%rbx), %rcx\n"
"	movq  24(%rbx), %rdx\n"
"	movq  32(%rbx), %r8\n"
"	movq  40(%rbx), %r9\n"
"	movq  48(%rbx), %r10\n"
"	movq  56(%rbx), %r11\n"
"	movq  72(%rbx), %rbp\n"
"	movq  80(%rbx), %rsi\n"
"	movq  88(%rbx), %rdi\n"
"	movq  96(%rbx), %r12\n"
"	movq 104(%rbx), %r13\n"
"	movq 112(%rbx), %r14\n"
"	movq 120(%rbx), %r15\n"
"	movq 128(%rbx), %rax\n"      /* the answer (a value return cannot also
				      * restore the caller's rax — documented) */
"	movq   0(%rbx), %rsp\n"      /* exact restore */
"	movq  64(%rbx), %rbx\n"      /* last: the block is still addressable */
"	ret\n"
".p2align 4\n");

extern long veh_switch_call(long (*fn)(EXCEPTION_POINTERS *),
			   EXCEPTION_POINTERS *ep, void *stack_top,
			   unsigned long long *save);

/* One private dispatch stack per thread: 64 KiB, 16-byte aligned, no
 * stack guard of its own (it is TLS storage, not a thread stack). */
static __thread unsigned long long veh_save[17];
static LONG CALLBACK veh_handler_body(EXCEPTION_POINTERS *ep);
static unsigned long long veh_now_sp(void);

/* Shelley 252: depth on the outside, so every return path is covered by
 * construction rather than by remembering to decrement. */
/* Shelley 254: the real machine's dump put the fault address in a MEM_FREE
 * page while the guest mm believed it mapped. Whether CI shows the same
 * shape is the question that separates the two classes, so every access
 * violation prints the faulting address, what Windows thinks of that page,
 * and whether it is inside the guest span at all. */
static void fault_forensics(EXCEPTION_POINTERS *ep)
{
	EXCEPTION_RECORD *er;
	unsigned long long fa = 0;
	MEMORY_BASIC_INFORMATION mbi;
	unsigned long long lo, hi;

	if (ep == NULL || ep->ExceptionRecord == NULL)
		return;
	er = ep->ExceptionRecord;
	if (er->ExceptionCode != 0xC0000005u || er->NumberParameters < 2)
		return;
	fa = (unsigned long long)er->ExceptionInformation[1];
	memset(&mbi, 0, sizeof(mbi));
	lo = d ? d->ram_base : 0;
	hi = lo + (d ? d->ram_size : 0);
	/* Shelley 561: DECIDE BEFORE FORMATTING. A loop that faults forever used
	 * to print every time (15,251,433 identical lines in referee
	 * 49851961778); the first 64 still name the loop, then one line says the
	 * budget is spent, and a new address after that is not hidden. */
	{
		enum fa_verdict v = fa_budget_decide(&fa_b, fa);
		char rb[UML_NT_DIAG_CAP];

		if (v == FA_PRINT) {
			STUB_DIAG(rb, "[fault-addr] pid %lu tid %lu fa=0x%llx op=%llu "
				"page_state=0x%lx prot=0x%lx type=0x%lx base=0x%llx "
				"in_guest_span=%s run_base=0x%llx\n",
				(unsigned long)GetCurrentProcessId(),
				(unsigned long)GetCurrentThreadId(), fa,
				(unsigned long long)er->ExceptionInformation[0],
				(unsigned long)mbi.State, (unsigned long)mbi.Protect,
				(unsigned long)mbi.Type,
				(unsigned long long)(uintptr_t)mbi.BaseAddress,
				(fa >= lo && fa < hi) ? "yes" : "no",
				fa & ~0xffffull);
		} else if (v == FA_EXHAUSTED) {
			STUB_DIAG(rb, "[fault-addr] budget exhausted pid %lu tid %lu "
				"printed=%u fa=0x%llx suppressed=%llu — the next "
				"lines stop here (a loop, not a report)\n",
				(unsigned long)GetCurrentProcessId(),
				(unsigned long)GetCurrentThreadId(), fa_b.printed,
				fa, fa_b.suppressed);
		} else if (v == FA_DISTINCT) {
			/* a different address after the budget: one line, carrying
			 * the running total so progress survives an external kill */
			STUB_DIAG(rb, "[fault-addr] distinct fa=0x%llx pid %lu tid %lu "
				"printed=%u distinct=%u suppressed=%llu\n",
				fa, (unsigned long)GetCurrentProcessId(),
				(unsigned long)GetCurrentThreadId(), fa_b.printed,
				fa_b.distinct, fa_b.suppressed);
		}
	}
}


static __thread struct uml_nt_veh_stack veh_stk;
/* Shelley 252: Windows writes about twelve kilobytes of EXCEPTION_RECORD,
 * CONTEXT and XSTATE below rsp on every dispatch, and a handler that is
 * re-entered needs that much headroom per level. Sixty-four kilobytes left
 * almost nothing after one level, so the dispatch stack is now a quarter of
 * a megabyte with a canary word at the bottom. */
/* Shelley 264: a TLS buffer is not a stack. Windows gives a thread stack a
 * guard page that grows it on first touch and reports a fault exactly at the
 * boundary; a __thread array lives in the thread's TLS block, which has
 * neither. Running the dispatcher on it turns any overrun into a silent
 * cascade — stack-overflow at one address, access violation three pages lower,
 * and no handler anywhere.
 *
 * The dispatch stack is therefore a real allocation with a real guard page at
 * its bottom, and it says where it is so a fault address can be matched
 * against it. */
#define VEH_STACK_BYTES (256 * 1024)
#define VEH_CANARY 0x5a5a5a5a5a5a5a5aULL
static __thread unsigned char *veh_buf;
static __thread int veh_stk_ready;
static __thread int veh_stk_logged;

static unsigned long long veh_now_sp(void)
{
	unsigned long long sp;

	__asm__ volatile("mov %%rsp, %0" : "=r"(sp));
	return sp;
}

static void veh_stk_init(void)
{
	if (veh_stk_ready)
		return;
	if (veh_buf == NULL) {
		unsigned char *p = (unsigned char *)VirtualAlloc(
			NULL, VEH_STACK_BYTES + 0x1000,
			MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);

		if (p == NULL) {
			veh_stk_ready = -1;
			return;
		}
		/* the lowest page is the guard: touching it faults here, at the
		 * boundary, instead of somewhere below in unnamed memory */
		{
			DWORD oldp = 0;

			VirtualProtect(p, 0x1000, PAGE_READWRITE | PAGE_GUARD,
				       &oldp);
		}
		veh_buf = p + 0x1000;	/* usable stack starts above the guard */
		*(volatile unsigned long long *)veh_buf = VEH_CANARY;
		if (!veh_stk_logged) {
			veh_stk_logged = 1;
			fprintf(stderr, "[veh-stk] pid %lu tid %lu guard=0x%llx "
				"base=0x%llx top=0x%llx size=%u\n",
				(unsigned long)GetCurrentProcessId(),
				(unsigned long)GetCurrentThreadId(),
				(unsigned long long)(uintptr_t)p,
				(unsigned long long)(uintptr_t)veh_buf,
				(unsigned long long)((uintptr_t)veh_buf +
						     VEH_STACK_BYTES),
				(unsigned)VEH_STACK_BYTES);
			fflush(stderr);
		}
	}
	veh_stk.buf = (unsigned long long)(uintptr_t)veh_buf;
	veh_stk.size = VEH_STACK_BYTES;
	veh_stk.depth = 0;
	veh_stk_ready = 1;
}


/* Self-check for the asm thunk (Shelley 157 (1)(2)(3)): the target is
 * the only place this asm ever runs, so prove it here — a body that
 * sees rsp inside the private buffer, at a correct call boundary, with
 * the volatile registers intact and rsp restored exactly afterwards. */
static __thread unsigned long long veh_probe_sp;

static long veh_probe(EXCEPTION_POINTERS *ep)
{
	__asm__ volatile("mov %%rsp, %0" : "=r"(veh_probe_sp));
	return (long)(long long)(uintptr_t)ep;
}

static void veh_stk_selfcheck(void)
{
	unsigned long long r10w = 0xdeadbeefULL, r11w = 0xfeedfaceULL;
	unsigned long long sp_before = veh_now_sp();
	EXCEPTION_POINTERS *want = (EXCEPTION_POINTERS *)(uintptr_t)0x1234567ULL;
	long got;

	veh_stk_init();
	/* the model decides WHERE (and whether) — the thunk only moves
	 * rsp; without the enter() call veh_stk.sp is still 0 and the
	 * thunk would load a NULL stack pointer */
	if (uml_nt_veh_enter(&veh_stk, sp_before) != 0) {
		veh_stk.size = 0;
		d->veh_phase = 3;
		return;
	}
	d->veh_phase = 1;
	d->veh_sc_sp_in = sp_before;
	/* what we are ABOUT to hand the thunk (read back on a death) */
	d->veh_sc_sp_body = veh_stk.sp;
	d->veh_sc_buf = veh_stk.buf;
	d->veh_sc_size = veh_stk.size;
	d->veh_sc_want = (unsigned long long)(uintptr_t)want;
	__asm__ volatile("mov %0, %%r10" : : "r"(r10w) : "r10");
	__asm__ volatile("mov %0, %%r11" : : "r"(r11w) : "r11");
	got = veh_switch_call(veh_probe, want,
			      (void *)(uintptr_t)veh_stk.sp, veh_save);
	__asm__ volatile("mov %%r10, %0" : "=r"(r10w));
	__asm__ volatile("mov %%r11, %0" : "=r"(r11w));
	{
		unsigned long long sp_lv = 0;

		(void)uml_nt_veh_leave(&veh_stk, &sp_lv);
	}
	d->veh_sc_sp_out = veh_now_sp();
	d->veh_sc_sp_body = veh_probe_sp;
	d->veh_sc_r10 = r10w;
	d->veh_sc_r11 = r11w;
	d->veh_sc_ret = (unsigned long long)got;
	d->veh_phase = 2;
	if (!((unsigned long long)got == (unsigned long long)(uintptr_t)want
	      && veh_probe_sp >= veh_stk.buf
	      && veh_probe_sp < veh_stk.buf + veh_stk.size
	      && veh_now_sp() == sp_before)) {
		/* the thunk is not trustworthy on this platform build: fall
		 * back to the pre-157 behaviour rather than run guest code
		 * on a broken trampoline */
		veh_stk.size = 0;
		d->veh_phase = 3;
	}
	fprintf(stderr, "[stubtest] veh-stack self-check %s: "
		"body-sp=0x%llx buf=[0x%llx,0x%llx) align=%llu "
		"ret=%d r10=%s r11=%s rsp-restore=%s\n",
		((unsigned long long)got == (unsigned long long)(uintptr_t)want
		 && veh_probe_sp >= veh_stk.buf
		 && veh_probe_sp < veh_stk.buf + veh_stk.size
		 && veh_now_sp() == sp_before) ? "ok" : "FAIL",
		veh_probe_sp, veh_stk.buf, veh_stk.buf + veh_stk.size,
		(veh_probe_sp + 8) & 15,
		(int)(got != (long)(uintptr_t)want),
		r10w == 0xdeadbeefULL ? "ok" : "CLOBBERED",
		r11w == 0xfeedfaceULL ? "ok" : "CLOBBERED",
		veh_now_sp() == sp_before ? "exact" : "MISMATCH");
}

static LONG CALLBACK veh_handler_body(EXCEPTION_POINTERS *ep);

/* Shelley 173: the first line of the handler owns the record. Nothing
 * has been read, decided or overwritten yet — if an entry is missing
 * from this ring, that exception never entered a handler we own. */
static void entry_stamp(const EXCEPTION_POINTERS *ep)
{
	struct uml_nt_entry_ring *r;
	long at;

	if (d == NULL)
		return;
	at = InterlockedIncrement(&d->entry_ring_at);
	r = &d->entry_ring[(unsigned long)(at - 1) & 15u];
	r->n = (unsigned long long)(at - 1);
	r->seq = d->done_seq;
	r->cmd = d->cmd;
	r->code = ep && ep->ExceptionRecord ?
		(unsigned long long)ep->ExceptionRecord->ExceptionCode : 0;
	r->rip = ep && ep->ContextRecord ?
		(unsigned long long)ep->ContextRecord->Rip : 0;
	r->rsp = ep && ep->ContextRecord ?
		(unsigned long long)ep->ContextRecord->Rsp : 0;
	r->in_body = 0;
	r->slot = (unsigned long long)((at - 1) & 15u);
}

/* Shelley 183: the ContextRecord is the one suspect never measured.
 * Every death happens in the round we just answered, and our GPR/DR
 * writes sit inside the same record as the XSAVE area — a write that ran
 * long would make the kernel's xrstor fault with no user-mode handler,
 * which is the signature. Snapshot the whole record at entry, then at
 * exit name every word that changed somewhere we do not write on
 * purpose. */
static CONTEXT ctx_entry;
static int ctx_entry_ok;
static unsigned char xs_prev[256];
static int xs_prev_ok;
static void ctx_audit_snapshot(CONTEXT *c)
{
	/* Shelley 228: ask Windows what the page at the rip really is.
	 * The book can say EXECUTE_READ and the view can say something else,
	 * and then the fetch of our own ud2 traps as an access violation. */
	{
		MEMORY_BASIC_INFORMATION mbi;
		DWORD prot = 0;

		memset(&mbi, 0, sizeof(mbi));
		if (VirtualQuery((void *)(uintptr_t)c->Rip, &mbi,
				 sizeof(mbi)) == sizeof(mbi))
			prot = mbi.Protect;
		d->prot_rip_real = prot;
		d->prot_checked++;
		/* exec bits live in PAGE_EXECUTE 0x10 .. PAGE_EXECUTE_WRITECOPY
		 * 0x80, so a page with none of them set cannot run code */
		if ((prot & 0xf0u) == 0 && prot != 0) {
			d->prot_real_nonexec++;
			if (d->prot_real_nonexec <= 8)
				fprintf(stderr, "[prot-rip] pid %lu rip=0x%llx "
					"real=0x%lx BOOK claims exec -- "
					"non-exec round %llu/%llu\n",
					(unsigned long)d->pid,
					(unsigned long long)c->Rip,
					(unsigned long)prot,
					d->prot_real_nonexec,
					d->prot_checked);
		}
	}
	ctx_entry_ok = 0;
	if (c == NULL || d == NULL)
		return;
	if (d != NULL && d->quiet)
		return;
	memcpy(&ctx_entry, c, sizeof(ctx_entry));
	ctx_entry_ok = 1;
	if (d != NULL) {
		unsigned tid = (unsigned)GetCurrentThreadId();
		int i, seen = 0;

		d->ctx_snapshots++;
		d->ctx_flags = (u32_nt)c->ContextFlags;
		d->ctx_xstate_claim =
			(c->ContextFlags & 0x00100000u) ? 1u : 0u;
		for (i = 0; i < 4; i++)
			if (d->census_tids[i] == tid)
				seen = 1;
		if (!seen)
			for (i = 0; i < 4; i++)
				if (d->census_tids[i] == 0) {
					d->census_tids[i] = (u32_nt)tid;
					break;
				}
		if (d->guest_tid == 0)
			d->guest_tid = (u32_nt)tid;
		else if ((u32_nt)tid != d->guest_tid) {
			d->census_other++;
			if (d->census_other <= 8)
				fprintf(stderr, "[census] pid %lu exception on "
					"thread %u — NOT the guest thread %u "
					"(#%lu): the body would treat it as "
					"guest state\n",
					(unsigned long)d->pid, tid,
					(unsigned)d->guest_tid,
					(unsigned long)d->census_other);
		}
	}
}

static void ctx_audit_check(CONTEXT *c)
{
	unsigned long long i, off, dirty = 0;
	const unsigned char *now = (const unsigned char *)c;
	const unsigned char *was = (const unsigned char *)&ctx_entry;

	if (!ctx_entry_ok || c == NULL)
		return;
	d->ctx_rounds++;
	if (d->vstage < 6)
		d->vstage = 6;	/* reached the record check: the round lived */
	d->ctx_xs_hdr_prev = d->ctx_xs_hdr;
	d->ctx_xs_hdr = *(const unsigned long long *)(const void *)
		((const char *)c + sizeof(CONTEXT));
	for (i = 0; i + 8 <= sizeof(CONTEXT); i += 8) {
		unsigned long long a, b;

		memcpy(&a, now + i, 8);
		memcpy(&b, was + i, 8);
		if (a == b)
			continue;
		if (uml_nt_ctx_word_is_intended(i))
			continue;
		off = i;
		if (dirty < 8) {
			d->ctx_dirty[dirty][0] = off;
			d->ctx_dirty[dirty][1] = a;
		}
		if (dirty < 8)
			fprintf(stderr, "[ctx-dirty] pid %lu off=0x%llx (%s) "
				"was=0x%llx now=0x%llx\n",
				(unsigned long)d->pid, off,
				uml_nt_ctx_word_name(off), b, a);
		dirty++;
	}
	/* (gamma) the XSAVE header and the XMM block: a compacted-format
	 * mismatch is a bit in XCOMP_BV, entropy is a large byte diff. */
	{
		const unsigned char *rec = (const unsigned char *)c;
		const unsigned char *xmm = rec + 0x1a0;	/* XMM0..15 */

		if ((c->ContextFlags & 0x00100000u)) {
			memcpy(&d->xs_bv, rec + 0x100, 8);
			memcpy(&d->xs_xcomp, rec + 0x108, 8);
			/* ruling 222: content past the legacy+XMM blocks can only
			 * be ZMM/opmask; counting it answers "did the guest really
			 * use AVX-512" at every entry, which no dump could. */
			{
				unsigned long long want = d->xstate_want;
				unsigned long long nz = 0, scanned = 0;
				unsigned long long off;

				if (want > 0x300 && want <= 8192) {
					for (off = 0x300; off + 8 <= want;
					     off += 8) {
						unsigned long long w;

						memcpy(&w, rec + off, 8);
						scanned += 8;
						if (w != 0)
							nz++;
					}
				}
				d->xs_scan_bytes = scanned;
				if (nz > d->xs_zmm_nonzero)
					d->xs_zmm_nonzero = nz;
			}
		} else {
			/* no CONTEXT_XSTATE: 0x100 is x87/SSE save state,
			 * not a header — say so with zeros, not with a
			 * misread that looks like evidence (label bug #13) */
			d->xs_bv = 0;
			d->xs_xcomp = 0;
		}
		if (xs_prev_ok) {
			unsigned long long diff = 0, first = 0;
			int k, seen = 0;

			for (k = 0; k < 256; k++)
				if (xs_prev[k] != xmm[k]) {
					diff++;
					if (!seen++) {
						first = (unsigned long long)k;
					}
				}
			d->xs_xmm_diff = diff;
			d->xs_xmm_first = first;
		}
		memcpy(xs_prev, xmm, 256);
		xs_prev_ok = 1;
	}
	if (dirty > d->ctx_dirty_max)
		d->ctx_dirty_max = (u32_nt)dirty;
	if (d->ctx_rounds % 200u == 0)
		fprintf(stderr, "[ctx-audit] pid %lu rounds=%lu snapshots=%lu "
			"dirty_max=%lu xs_changed=%lu xs_hdr=0x%llx "
			"flags=0x%lx xstate=%u BV=0x%llx XCOMP=0x%llx "
			"zmm_nz=%llu scan=%llu "
			"prot_ok=%llu/%llu "
			"xmm_diff=%lu first=%lu tid=%u other_tid=%lu\n",
			(unsigned long)d->pid,
			(unsigned long)d->ctx_rounds,
			(unsigned long)d->ctx_snapshots,
			(unsigned long)d->ctx_dirty_max,
			(unsigned long)d->ctx_xs_changed,
			d->ctx_xs_hdr, (unsigned long)d->ctx_flags,
			(unsigned)d->ctx_xstate_claim, d->xs_bv, d->xs_xcomp,
			d->xs_zmm_nonzero, d->xs_scan_bytes,
			d->prot_checked - d->prot_real_nonexec,
			d->prot_checked,
			(unsigned long)d->xs_xmm_diff,
			(unsigned long)d->xs_xmm_first,
			(unsigned)d->guest_tid,
			(unsigned long)d->census_other);
	if (dirty != d->ctx_dirty_words) {
		d->ctx_dirty_words = (u32_nt)dirty;
		fprintf(stderr, "[ctx-dirty] pid %lu round dirty_words=%llu "
			"xs_hdr=0x%llx prev=0x%llx\n",
			(unsigned long)d->pid, dirty,
			d->ctx_xs_hdr, d->ctx_xs_hdr_prev);
	}
	ctx_entry_ok = 0;
}

/* The last-chance record (Shelley 188). Runs when no handler took the
 * exception — which is exactly the case this hunt keeps hitting. Writes
 * one line with everything the record carries, flushes, and returns
 * EXCEPTION_CONTINUE_SEARCH so the process dies the same way it would
 * have. */
static LONG CALLBACK unhandled_writer(EXCEPTION_POINTERS *ep)
{
	HANDLE f;
	DWORD wrote = 0;
	char line[512];
	int n;
	EXCEPTION_RECORD *er = ep ? ep->ExceptionRecord : NULL;
	CONTEXT *c = ep ? ep->ContextRecord : NULL;

	if (er == NULL || c == NULL)
		return EXCEPTION_CONTINUE_SEARCH;
	n = 0;
	n += sprintf(line + n, "stub: UNHANDLED code=0x%08lx addr=0x%llx "
		     "nparams=%lu", (unsigned long)er->ExceptionCode,
		     (unsigned long long)(uintptr_t)er->ExceptionAddress,
		     (unsigned long)er->NumberParameters);
	{
		DWORD k;
		for (k = 0; k < er->NumberParameters && k < 4; k++)
			n += sprintf(line + n, " info[%lu]=0x%llx",
				     (unsigned long)k, (unsigned long long)
				     er->ExceptionInformation[k]);
	}
	n += sprintf(line + n, " rip=0x%llx rsp=0x%llx rax=0x%llx "
		     "rcx=0x%llx rdx=0x%llx rbx=0x%llx rsi=0x%llx "
		     "rdi=0x%llx rbp=0x%llx r8=0x%llx r9=0x%llx "
		     "r10=0x%llx r11=0x%llx flags=0x%lx\n",
		     (unsigned long long)c->Rip, (unsigned long long)c->Rsp,
		     (unsigned long long)c->Rax, (unsigned long long)c->Rcx,
		     (unsigned long long)c->Rdx, (unsigned long long)c->Rbx,
		     (unsigned long long)c->Rsi, (unsigned long long)c->Rdi,
		     (unsigned long long)c->Rbp, (unsigned long long)c->R8,
		     (unsigned long long)c->R9, (unsigned long long)c->R10,
		     (unsigned long long)c->R11,
		     (unsigned long)c->EFlags);
	fprintf(stderr, "%s", line);
	f = CreateFileA("stub-unhandled.txt", GENERIC_WRITE, 0, NULL,
			CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	if (f != INVALID_HANDLE_VALUE) {
		WriteFile(f, line, (DWORD)n, &wrote, NULL);
		FlushFileBuffers(f);
		CloseHandle(f);
	}
	return EXCEPTION_CONTINUE_SEARCH;
}

/*
 * Shelley 286 (Astra S2): the diagnostics run on the private dispatch stack,
 * never on the stack that faulted. Two things are checked before any CRT call:
 * the buffer is initialised, and the rsp we are actually running on lies
 * inside it. The marker keeps both stack pointers — the incoming one saved at
 * entry and the one this frame really has — because a single number called
 * "rsp" is what made the old line ambiguous.
 */
/* S561: [veh-enter] prints on entry 0 and every 64th; over a 16M-fault loop that
 * is still 254k lines. The absolute ceiling keeps the ratio for healthy runs and
 * stops the flood for a loop. */
#define VEH_ENTER_MAX_LINES 4096u

static void veh_diag(EXCEPTION_POINTERS *ep)
{
	unsigned long long buf = veh_stk.buf;
	unsigned long long end = veh_stk.buf + veh_stk.size;
	unsigned long long body_rsp = veh_now_sp();
	unsigned long long sb, sl, used, all;
	static unsigned long long entries;

	if (buf == 0 || veh_stk.size < UML_NT_VEH_MIN_SIZE)
		return;
	if (body_rsp < buf || body_rsp >= end)
		return;		/* not on the private stack: say nothing */

	sb = __readgsqword(0x08);
	sl = __readgsqword(0x10);

	/* first entry as well as every 64th: a counter that only speaks
	 * after 64 entries says nothing in a run that dies before them
	 * (rule #11). S561: and an ABSOLUTE ceiling, because "every 64th" is
	 * still unbounded — 16.2M faults would print 254k of these. */
	if ((entries++ == 0 || (entries & 63u) == 0) && sb > sl &&
	    entries <= VEH_ENTER_MAX_LINES) {
		/* Shelley 287 (Astra S2b): the incoming sp is the one the
		 * stack model already saved at the outermost entry —
		 * uml_nt_veh_enter() stores sp_now in veh_stk.guest_sp. A
		 * separate __thread copy put a cold emulated-TLS lookup
		 * (__emutls_get_address for __emutls_v.veh_sp_in) on the very
		 * path this change exists to make safe. */
		used = sb > veh_stk.guest_sp ? sb - veh_stk.guest_sp : 0;
		all = sb - sl;
		{ char rb[UML_NT_DIAG_CAP];

		  STUB_DIAG(rb, "[veh-enter] pid %lu tid %lu "
			"incoming_rsp=0x%llx body_rsp=0x%llx "
			"buf=[0x%llx,0x%llx) in_buf=1 "
			"limit=0x%llx base=0x%llx used_pct=%llu n=%llu\n",
			(unsigned long)GetCurrentProcessId(),
			(unsigned long)GetCurrentThreadId(), veh_stk.guest_sp,
			body_rsp,
			buf, end, sl, sb, (used * 100ull) / all, entries);
		}
	}
	if (entries == VEH_ENTER_MAX_LINES + 1)
		{ char rb[UML_NT_DIAG_CAP];

		  STUB_DIAG(rb, "[veh-enter] budget exhausted pid %lu tid %lu "
			"printed=%u entries=%llu — silence from here\n",
			(unsigned long)GetCurrentProcessId(),
			(unsigned long)GetCurrentThreadId(),
			VEH_ENTER_MAX_LINES, entries - 1);
		}
	fault_forensics(ep);
}

/* Runs ON the private buffer (veh_switch_call installed it). */
static LONG CALLBACK veh_dispatch(EXCEPTION_POINTERS *ep)
{
	LONG r;

	/* S13: this wrapper is the one place every return from the body passes
	 * through, and it already runs on the private stack. Capture this
	 * attempt's VEH-entry identity and invalidate the witness here, then
	 * arm it — once — from the FINAL context and the body's own result. No
	 * scattered arm/finish calls, no latch, and nothing before the switch. */
	hop_live_begin_attempt();
	veh_diag(ep);
	r = veh_handler_body(ep);
	hop_live_finalize(ep, r);
	return r;
}

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
	/* S561: the [fault-addr] budget starts, once per thread, on the thread
	 * that will print the lines. TLS is zeroed anyway; initialising it here
	 * keeps the policy's start visible in code rather than implied by BSS. */
	{
		static __thread int fa_b_ready;

		if (!fa_b_ready) {
			fa_b_ready = 1;
			fa_budget_init(&fa_b);
		}
	}
	/* Shelley 215: the very first thing that happens, before the switch
	 * stack and before any ring write. If this counter ever exceeds the
	 * entry-ring count at death, an exception did enter this handler and
	 * the process died before the ring could record it. */
	if (d != NULL)
		((volatile LONG64 *)&d->veh_first)[0] =
			InterlockedIncrement64((volatile LONG64 *)
					       &d->veh_first);
	entry_stamp(ep);
	if (ep != NULL && ep->ContextRecord != NULL)
		{
		ctx_audit_snapshot(ep->ContextRecord);
		if (d != NULL)
			d->vstage = 1;	/* snapshot taken, body entered */
	}
	unsigned long long sp_in = veh_now_sp();

	if (d != NULL && ep != NULL && ep->ContextRecord != NULL) {
		unsigned long long gr = ep->ContextRecord->Rsp;

		if (d->guest_sp_min == 0 || gr < d->guest_sp_min)
			d->guest_sp_min = gr;
		if (gr > d->guest_sp_max)
			d->guest_sp_max = gr;
	}

	d->veh_entries++;
	unsigned long long sp_out = sp_in;
	LONG r;

	if (in_veh) {
		if (ep != NULL)
			publish_unhandled(ep->ExceptionRecord,
					  ep->ContextRecord);
		return EXCEPTION_CONTINUE_SEARCH;
	}
	/* Shelley 286 (Astra S2): the diagnostics used to run HERE, before
	 * the switch — every CRT call (fault_forensics, the [veh-enter]
	 * fprintf/fflush) executed on the very stack this handler exists to
	 * leave. They now run from veh_dispatch(), i.e. only after
	 * veh_switch_call has installed the private buffer. */
	teb_swap_back();
	in_veh = 1;
	veh_stk_init();
	if (uml_nt_veh_enter(&veh_stk, sp_in) == 0) {
		/* the outermost entry runs on the stub's own buffer, never
		 * on the guest's stack: a dispatcher frame can no longer
		 * land on a guest PROT_NONE/PAGE_GUARD page */
		r = (LONG)veh_switch_call((long (*)(EXCEPTION_POINTERS *))
					  veh_dispatch, ep,
					  (void *)(uintptr_t)veh_stk.sp,
					  veh_save);
		(void)uml_nt_veh_leave(&veh_stk, &sp_out);
		if (sp_out != veh_now_sp()) {
			static int shout;

			if (!shout++)
				fprintf(stderr, "stub: veh stack restore "
					"mismatch want=%llx have=%llx\n",
					sp_out, veh_now_sp());
		}
	} else {
		/* refused: old behaviour, and NO diagnostics — the buffer is
		 * not ours, so a CRT call here would run on the stack this
		 * handler was called on. */
		r = veh_handler_body(ep);
	}
	in_veh = 0;
	return r;
}

static LONG CALLBACK veh_handler_body(EXCEPTION_POINTERS *ep);

static LONG CALLBACK veh_handler_body(EXCEPTION_POINTERS *ep)
{
	EXCEPTION_RECORD *er = ep->ExceptionRecord;
	CONTEXT *c = ep->ContextRecord;
	int is_illegal = (er->ExceptionCode == STATUS_ILLEGAL_INSTRUCTION);
	int is_syscall = 0;
	int is_fault = (er->ExceptionCode == STATUS_ACCESS_VIOLATION);
	int is_watch = 0;
	int is_step = 0;
	int is_exec = 0;
	unsigned long long watch_va = 0;
	int verbatim;

	/* Shelley 165 (gamma): first thing, before any edit — did the
	 * dispatcher apply the context we asked for last round? */
	check_apply(c);

	/* Shelley 166: an AV is the moment the ledger and Windows can be
	 * compared at the page that actually decided it. */
	exc_entry_note(er, c);
	if (er->ExceptionCode == STATUS_ACCESS_VIOLATION)
		prot_truth_sample((uintptr_t)c->Rip);

	/* The #DB owner (ss_model.h, M5.6a K7 slice D): every
	 * STATUS_SINGLE_STEP is classified first and NO verdict is
	 * fatal — the unowned path below never sees a #DB again.
	 * Referees 39798056175/39809900440: a #DB nothing armed fell
	 * through to CONTINUE_SEARCH and the stub died 0x80000004 with
	 * not a line (report_unowned's 0xC filter is silent on the 0x8
	 * class). The window admits exactly three rips: the TF
	 * trampoline body, the store's door, one instruction past the
	 * store. Anything else is a stray: TF off, the arm abandoned,
	 * the event recorded for the kernel's [ss-stray], continue.
	 *
	 * v13 DR watchpoint (the tcache entries[] tear-hunt) runs
	 * first: a write hit lands AFTER the store — c->Rip is the
	 * NEXT instruction. The landed qword discriminates: 0 or
	 * heap-shaped = legit tcache_put/get churn (silent continue,
	 * no round-trip); anything else = the tear — report it down
	 * the FAULT flow with fault_type = UML_NT_FAULT_WATCHPT. */
	if (er->ExceptionCode == STATUS_SINGLE_STEP) {
		unsigned long long tf_lo = (unsigned long long)(uintptr_t)
			&fs_trampoline_fault_tf;
		unsigned long long tf_hi = (unsigned long long)(uintptr_t)
			fs_tramp_tf_end;
		unsigned long long dr6 = c->Dr6;
		int cls = uml_nt_ss_classify(dr6, d->ss_page, c->Rip,
					     fs_tramp_target, tf_lo, tf_hi);

		if (cls == UML_NT_SS_DR_HIT) {
			int slot = (dr6 & 1) ? 0 : (dr6 & 2) ? 1 :
				   (dr6 & 4) ? 2 : 3;
			unsigned long long v = 0, slot_va;

			slot_va = d->dr_watch[slot];
			/* v19 EXECUTE breakpoint ([pivot-dr]): the #DB is
			 * delivered BEFORE the instruction executes, so
			 * c->Rip IS the watched entry — publish this state
			 * as its own round (fault_type DREXEC) and let the
			 * kernel decide. NO qword read and NO churn filter:
			 * an execute hit has no value semantics, and the
			 * churn filter's "v == 0 -> CONTINUE_EXECUTION"
			 * arm turned a hit into an endless #DB loop at the
			 * entry (referees 40103784001/40105908117: the
			 * guest stopped dead, no round, req == done). */
			/* v20: the addressed qword — the armed slot VA is NOT
			 * the address the store necessarily hit. */
			d->dr_hit_va = er ? (unsigned long long)
				er->ExceptionInformation[1] : 0;
			d->dr_hit_type = er ? (unsigned long long)
				er->ExceptionInformation[0] : 0;
			if (d->dr_exec_mask & (1u << slot)) {
				d->fault_addr = (unsigned long long)
					(uintptr_t)c->Rip;
				d->fault_type = UML_NT_FAULT_DREXEC;
				is_exec = 1;
				c->Dr6 = 0;
				cls = 0;	/* the report flow below */
			} else {
				if (veh_readable(slot_va)) {
					guest_read_site = 3;
					v = *(volatile unsigned long long *)
						(uintptr_t)slot_va;
					guest_read_site = 0;
				}
				c->Dr6 = 0;
				/* Legit churn: 0, a heap-shaped pointer,
				 * or the empty-bin self-link — slot-0x10
				 * (an fd slot) / slot-0x18 (a bk slot) =
				 * the bin head address itself. Bin-head
				 * slots (dr_watch[2..3], armed at arena
				 * discovery) legitimately take the head
				 * value on every bin clear; without this
				 * they'd storm. */
				if (v == 0 ||
				    (v >= d->dr_heap_lo && v < d->dr_heap_hi) ||
				    v == slot_va - 0x10 || v == slot_va - 0x18) {
					if (d->ss_page == 0)
						teb_swap_to_guest();
			RESUME_SITE("veh-continue-1");
		return EXCEPTION_CONTINUE_EXECUTION;
					/* dl10 (37279719927): a
					 * fault-repaired store INTO a
					 * watched slot fires ONE #DB
					 * that is both the DR hit and
					 * the replay's post-store step;
					 * consuming it here left
					 * ss_page armed on a stale
					 * fault. Reclassify without
					 * the DR bits: a hop or the
					 * post-store step completes the
					 * replay below; a watched-slot
					 * write elsewhere keeps the old
					 * early return (the arm stays,
					 * no census storm). */
					cls = uml_nt_ss_classify(0, d->ss_page,
								 c->Rip,
								 fs_tramp_target,
								 tf_lo, tf_hi);
					if (cls == UML_NT_SS_STRAY)
						teb_swap_to_guest();
			RESUME_SITE("veh-continue-2");
		return EXCEPTION_CONTINUE_EXECUTION;
				} else {
					is_watch = 1;
					watch_va = slot_va;
					cls = 0; /* report flow */
				}
			}
		}
		if (cls == UML_NT_SS_HOP) {
			/* The trampoline's popfq raises TF one instruction
			 * early: the first #DB lands after the trampoline's
			 * JUMP, with the store not yet executed (rip ==
			 * fs_tramp_target). Re-arming there loops forever
			 * (referee 37201007185 died in exactly that loop).
			 * A context that already carried TF #DBs inside
			 * the trampoline body too. TF does NOT survive the
			 * exception return (local wine probe) — re-raise
			 * it at every hop until the store has executed. */
			c->EFlags |= (DWORD)0x100;
			d->tf_armed_hop++;
			/* Shelley 213: the arm address is the trampoline's own
			 * body; publish it so the kernel can whitelist it
			 * instead of calling it a host injection. */
			d->tramp_va = (unsigned long long)(uintptr_t)
				fs_tramp_base;
			teb_swap_to_guest();
			RESUME_SITE("veh-continue-3");
		return EXCEPTION_CONTINUE_EXECUTION;
		}
		if (d->tf_trace != 0 &&
		    (unsigned long long)(uintptr_t)c->Rip >=
			(unsigned long long)d->ram_base &&
		    (unsigned long long)(uintptr_t)c->Rip <
			(unsigned long long)d->ram_base + d->ram_size) {
			/* v18 TF trace (Shelley 149 [resume-regs] verdict):
			 * a deliberate single step — the #DB this stub asked
			 * for (TF raised by the resume trampoline), nothing
			 * armed and nothing stray. The hops inside the
			 * trampoline were already consumed above (HOP), so
			 * this is one guest instruction past the target.
			 * Publish it down the FAULT flow with fault_type =
			 * STEP: the kernel logs rip/rsp and answers with the
			 * remaining budget. TF is off in this context; the
			 * resume path re-raises it while tf_trace lasts. */
			is_step = 1;
			d->tf_armed_step++;
			c->EFlags &= ~(DWORD)0x100;
		} else if (cls == UML_NT_SS_POST_STORE) {
			/* The store JUST executed — read its target
			 * through THIS view. The kernel compares against
			 * the VMA table's run: a match-less pair is the
			 * wrong-backed twin at the qword. NO page re-arm
			 * here: the NOACCESS rode the next store into a
			 * second arm whose repair died mid-PROT_DONE
			 * (referees 37205147552/37207228247) — the
			 * reverter-catch half is dropped, the readback
			 * alone settles the twin. Every guest read is
			 * guarded: a nested AV inside this handler is the
			 * 0xC0000005 death. */
			MEMORY_BASIC_INFORMATION mbi;

			if (veh_readable(d->ss_va)) {
				guest_read_site = 2;
				d->ss_got = *(volatile unsigned long long *)
					(uintptr_t)d->ss_va;
				guest_read_site = 0;
			}
			if (d->ss_flatoff + 8 <= d->ram_size)
				d->ss_flat = *(volatile unsigned long long *)
					(flat_view + d->ss_flatoff);
			{
				/* Dump every MEM_MAPPED region in the
				 * guest span — the kernel diffs this
				 * against the VMA table. */
				uintptr_t va = (uintptr_t)d->ram_base;
				uintptr_t end = va + d->ram_size;
				unsigned int n = 0;

				while (va < end && n < 48) {
					MEMORY_BASIC_INFORMATION m2;

					if (VirtualQuery((void *)va, &m2,
							 sizeof(m2)) !=
					    sizeof(m2))
						break;
					if (m2.State == MEM_MAPPED ||
					    m2.State == MEM_PRIVATE) {
						d->ss_dump[n][0] =
							(unsigned long long)
							(uintptr_t)
							m2.BaseAddress;
						d->ss_dump[n][1] =
							(unsigned long long)
							m2.RegionSize;
						d->ss_dump[n][2] =
							(unsigned long long)
							m2.Protect |
							((unsigned long long)
							 m2.Type << 32);
						n++;
					}
					va = (uintptr_t)m2.BaseAddress +
						m2.RegionSize;
				}
				d->ss_ndump = n;
			}
			memset(&mbi, 0, sizeof(mbi));
			if (VirtualQuery((void *)(uintptr_t)d->ss_va,
					 &mbi, sizeof(mbi)) == sizeof(mbi)) {
				d->ss_viewbase = (unsigned long long)
					(uintptr_t)mbi.AllocationBase;
				d->ss_vtype = mbi.Type;
				d->ss_vrsize = (unsigned long long)
					mbi.RegionSize;
			}
			/* ss-regs (v11): a pure store changes no
			 * register and the trampoline only borrows
			 * r11 (restored) — the live file must equal
			 * the fault's snapshot, else the guest is
			 * computing with torn inputs (the one writer
			 * class no page witness can see). */
			{
				unsigned long long live[16];
				unsigned long long diff = 0;
				int ri;

				live[0] = c->Rax;  live[1] = c->Rcx;
				live[2] = c->Rdx;  live[3] = c->Rbx;
				live[4] = c->Rsp;  live[5] = c->Rbp;
				live[6] = c->Rsi;  live[7] = c->Rdi;
				live[8] = c->R8;   live[9] = c->R9;
				live[10] = c->R10; live[11] = c->R11;
				live[12] = c->R12; live[13] = c->R13;
				live[14] = c->R14; live[15] = c->R15;
				for (ri = 0; ri < 16; ri++) {
					if (live[ri] != d->ss_regs[ri])
						diff |= 1ull << ri;
					d->ss_reglive[ri] = live[ri];
				}
				d->ss_regdiff = diff;
			}
			if (d->ss_rearm_ro != 0) {
				/* v12: a tctrip-page store matched no
				 * known encoding — the kernel repaired
				 * the page writable for this store; put
				 * the tripwire back now. */
				DWORD oldp;
				/* Shelley 166: restore the VMA's protection.
				 * This used to be PAGE_READONLY always — on a
				 * text page that makes the NEXT FETCH fault,
				 * and a fetch fault arrives before the CPU
				 * checks DR execute breakpoints, so it reads
				 * exactly like "the resume never reached the
				 * guest". */
				VirtualProtect(
					(LPVOID)(uintptr_t)d->ss_rearm_ro,
					(SIZE_T)0x1000,
					d->ss_rearm_prot != 0 ?
						(DWORD)d->ss_rearm_prot :
						(DWORD)PAGE_READONLY,
					&oldp);
				d->prot_op_va = d->ss_rearm_ro;
				d->prot_op_prot = d->ss_rearm_prot != 0 ?
					d->ss_rearm_prot : PAGE_READONLY;
				d->prot_op_seq = d->done_seq;
				d->ss_rearm_ro = 0;
			}
			c->EFlags &= ~(DWORD)0x100;
			d->ss_page = 0;
			if (d->fs_base != 0 && have_fsgsbase) {
				fs_save_r11 = c->R11;
		fs_tramp_snap_id = (unsigned long long)d->done_seq;
			fs_tramp_snap_id = (unsigned long long)d->done_seq;
				fs_tramp_snap_id =
					(unsigned long long)d->done_seq;
				fs_tramp_base = d->fs_base;
				fs_tramp_target =
					(unsigned long long)c->Rip;
				c->Rip = (DWORD64)(uintptr_t)
					&fs_trampoline_fault;
				d->tramp_va = (unsigned long long)
					(uintptr_t)c->Rip;
				d->tramp_arm++;
			}
			teb_swap_to_guest();
			RESUME_SITE("veh-continue-4");
		return EXCEPTION_CONTINUE_EXECUTION;
		}
		if (!is_step && cls == UML_NT_SS_STRAY) {
			/* Nothing armed, or a rip the window does not
			 * admit (the ntdll dispatcher after an AV inside
			 * the window, the plain trampoline body, a far
			 * jump). Was: CONTINUE_SEARCH — the silent
			 * 0x80000004 death. Now: TF off, the arm (if any)
			 * abandoned — its state is unknown; the kernel's
			 * verify reads ss_got == ~0 ("the #DB never
			 * fired") — recorded, continue. */
			ss_stray_record(c, dr6, 0, (unsigned int)er->ExceptionCode);
			c->EFlags &= ~(DWORD)0x100;
			d->ss_page = 0;
			teb_swap_to_guest();
			RESUME_SITE("veh-continue-5");
		return EXCEPTION_CONTINUE_EXECUTION;
		}
		/* is_watch / is_step: fall through into the common
		 * report flow */
	}
	/* The resume-boundary gate (resume_model.h): STATUS_ILLEGAL_
	 * INSTRUCTION is a syscall ONLY at the D20 sentinel (0f 0b).
	 * Any other illegal instruction is a WILD entry — the observed
	 * login-depth class (ld-linux 0xb57d/0xb582/0xb5b8/0xb5bb are
	 * all mid-instruction). Dispatching it would use rax as a
	 * syscall nr and resume at rip+2, advancing further off the
	 * boundary; report it unowned instead and never touch rip. */
	if (is_illegal) {
		unsigned char ib[8];
		unsigned long long rip = (unsigned long long)c->Rip;
		int readable = veh_readable_n(rip, 2);

		memset(ib, 0, sizeof(ib));
		if (veh_readable_n(rip, 8)) {
			guest_read_site = 4;
			memcpy(ib, (const void *)(uintptr_t)rip, 8);
			guest_read_site = 0;
		} else if (readable) {
			guest_read_site = 4;
			memcpy(ib, (const void *)(uintptr_t)rip, 2);
			guest_read_site = 0;
		}
		if (uml_nt_resume_illegal_is_syscall(1, readable, ib)) {
			/* S108: the sentinel was read through one view. Confirm it
			 * before folding retval and resuming at rip+2 — a page that
			 * is mid-materialization can hand this handler 0f 0b while
			 * the guest's own next fetch sees something else, and the
			 * fold then writes rax=1 (a PROT_DONE retval) and resumes
			 * into the middle of an instruction. That is the shape of
			 * the dead victims: base/r15 = 1 with a valid rcx on every
			 * survivor. Diverge => treat as a plain FAULT: no retval
			 * fold, no rip+2. */
			unsigned char ib2[2] = { 0, 0 };

			_ReadWriteBarrier();
			if (veh_readable_n(rip, 2))
				memcpy(ib2, (const void *)(uintptr_t)rip, 2);
			if (ib2[0] == UML_NT_RESUME_UD2_0 &&
			    ib2[1] == UML_NT_RESUME_UD2_1) {
				is_syscall = 1;
			} else {
				is_sys_div_n++;
				if (is_sys_div_budget > 0) {
					is_sys_div_budget--;
					fprintf(stderr, "[is-sys-div] rip=0x%llx "
						"first=%02x%02x second=%02x%02x "
						"(total %llu) — fault flow, "
						"no fold\n",
						rip, ib[0], ib[1], ib2[0], ib2[1],
						is_sys_div_n);
				}
				is_syscall = 0;
				is_fault = 1;
			}
		} else {
			report_syscall_misclass(er, c, ib);
			report_unowned(er, c);
			return EXCEPTION_CONTINUE_SEARCH;
		}
	}

	/* A v13 watchpoint report arrives as STATUS_SINGLE_STEP, not an
	 * access fault. It must take the FAULT flow below (fault_type =
	 * WATCHPT); treating it as unowned returns CONTINUE_SEARCH and
	 * Windows kills the process with 0x80000004 before the kernel
	 * sees the tear. */
	if (!is_syscall && !is_fault && !is_watch && !is_step && !is_exec) {
		/* S489 (4): before giving up, ask the host-stack question. The
		 * answer may be "commit the page and resume" instead of a dead
		 * boot — and either way it is now a line with a verdict. */
		LONG hv = veh_host_stack_decide(er, c);

		report_unowned(er, c);
		if (hv == EXCEPTION_CONTINUE_EXECUTION)
			return EXCEPTION_CONTINUE_EXECUTION;
		return EXCEPTION_CONTINUE_SEARCH;
	}

	/* Only traps from the guest VA span belong to us (guest code
	 * executes in per-VMA views inside [ram_base, ram_base+size)). */
	if ((uintptr_t)c->Rip < (uintptr_t)d->ram_base ||
	    (uintptr_t)c->Rip >=
		    (uintptr_t)d->ram_base + d->ram_size) {
		/* S489 (4): a host rip is the 487/488 death shape (rip in a host
		 * module, address in the thread's own stack reservation). Same
		 * question, same verdict line. */
		LONG hv = veh_host_stack_decide(er, c);

		report_unowned(er, c);
		if (hv == EXCEPTION_CONTINUE_EXECUTION)
			return EXCEPTION_CONTINUE_EXECUTION;
		return EXCEPTION_CONTINUE_SEARCH;
	}

	/* S4d: snapshot the at-exception FP state (upstream parity:
	 * get_fp_registers at every trap). The CONTEXT copy is the
	 * ONLY at-exception snapshot — probes/xstate measured the
	 * dispatcher clobbering the live XMMs before this handler
	 * runs. Plain integer copy: the state is already captured by
	 * Windows, nothing here may perturb it. */
	if (c->ContextFlags & CONTEXT_FLOATING_POINT) {
		memcpy(d->xstate, &c->FloatSave, UML_STUB_XS_SIZE);
		d->xstate_flags |= UML_STUB_XS_CAPTURED;
	}

	/* A trap with TF live is the leak's source (ss_model.h): the
	 * capture below masks it; the ledger names the path. */
	if (c->EFlags & UML_NT_EFLAGS_TF)
		ss_stray_record(c, c->Dr6, 1, (unsigned int)er->ExceptionCode);
	gp_from_context(c, &d->regs);
	/* S490 (3): after the guest context is recorded, the HOST stack we are
	 * about to resume from must still be this thread's own. A resumption
	 * from a stack that is not (the 489 shape: no handler ran, the process
	 * died with the AV) cannot be caught by an exception handler — it has to
	 * be caught here, before the guest is resumed. */
	{
		static int body_sp_budget = 16;
		unsigned long long teb, base, lim, rsp;

		__asm__ volatile("mov %%gs:0x30, %0" : "=r"(teb));
		__asm__ volatile("mov %%rsp, %0" : "=r"(rsp));
		base = *(unsigned long long *)(teb + 0x08);
		lim = *(unsigned long long *)(teb + 0x10);
		if (base != 0 && lim != 0 && lim < base) {
			/* The handler's body runs on the VEH dispatch buffer, not on
			 * the thread's own stack (veh_model: veh_switch_call swaps to
			 * veh_stk for the duration) — both are legitimate places for
			 * this rsp to be. Anything else is the 489 shape. */
			int in_tib = rsp >= lim && rsp < base;
			int in_veh = veh_stk.size != 0 &&
				     rsp >= veh_stk.buf &&
				     rsp < veh_stk.buf + veh_stk.size;
			int ok = in_tib || in_veh;
			unsigned long long lo = in_veh ? veh_stk.buf : lim;
			unsigned long long hi = in_veh ?
				veh_stk.buf + veh_stk.size : base;

			d->body_sp_ok = ok ? 1u : 0u;
			d->body_sp_rsp = rsp;
			d->body_sp_base = base;
			d->body_sp_lim = lim;
			if (!ok) {
				char rb[UML_NT_DIAG_CAP];

				d->body_sp_bad++;
				if (d->body_sp_bad <= 8)
					STUB_DIAG(rb, "[body-sp-check] ok=0 "
						  "rsp=0x%llx base=0x%llx "
						  "limit=0x%llx veh=[0x%llx,0x%llx) "
						  "bad=%u tick=%llu — NOT resuming "
						  "the guest from a stack we cannot "
						  "name\n",
						  rsp, base, lim,
						  (unsigned long long)veh_stk.buf,
						  (unsigned long long)(veh_stk.buf +
								       veh_stk.size),
						  d->body_sp_bad,
						  d->stub_sp_tick);
				/* do NOT resume the guest: a resumption from a stack
				 * that is not this thread's cannot be caught by any
				 * exception handler (489: the process died with the
				 * raw AV and no handler ran). Leave a named exit code
				 * instead of an unattributed death. */
				exit_begin("body-sp-bad", 0x90);
				ExitProcess(0x90);
			} else if (body_sp_budget > 0 &&
				   (d->stub_sp_tick % 64) == 0) {
				char rb[UML_NT_DIAG_CAP];

				body_sp_budget--;
				STUB_DIAG(rb, "[body-sp-check] ok=%d rsp=0x%llx "
					  "base=0x%llx limit=0x%llx "
					  "win=[0x%llx,0x%llx) veh=%d tick=%llu\n",
					  ok, rsp, base, lim, lo, hi,
					  in_veh, d->stub_sp_tick);
			}
		}
	}

	/* v16 trap-site witness: publish the 8 bytes at the trap RIP
	 * through THIS process's view. The kernel diffs them against
	 * its table view at the same VA — a mismatch means the view
	 * the guest executed is not the run the VMA table owns (the
	 * stale-view class, caught at the exact trap rather than at a
	 * later census). */
	d->trap_insn_ok = 0;
	{
		unsigned long long trip = (unsigned long long)c->Rip;

		if (veh_readable_n(trip, 8)) {
			guest_read_site = 4;
			memcpy(&d->trap_insn, (const void *)(uintptr_t)trip,
			       8);
			guest_read_site = 0;
			d->trap_insn_ok = 1;
		}
	}

	/* D18 fast path: an fs-prefixed guest access that faults below
	 * the guest span — or WRAPPED — means the TLS base was wiped
	 * while the guest ran. The trampoline re-applies the base at
	 * every resume, but the base only lives in the CPU: a preemption
	 * between wrfsbase and the guest's next %fs access makes Windows
	 * restore fs=0 (it never saw the wrfsbase), and glibc's struct
	 * pthread sits at NEGATIVE fs offsets — the fault signs in at
	 * the TOP of the VA space (0 + -0x150 = 0xfff...feb0), which no
	 * unsigned "below ram_base" test can see (init died exactly
	 * there, run 36785701760). Both windows route through the fault
	 * trampoline (which re-applies the base AFTER the context
	 * restore) back to the SAME rip — the instruction re-executes
	 * with the base live. A genuine guest null/low deref is not
	 * fs-prefixed and keeps its SIGSEGV round-trip; the guest's own
	 * base is always a validated mapped VA (arch_prctl), so an
	 * fs-prefixed wrapped access is never a real guest address. */
	{
		uintptr_t fa = (uintptr_t)er->ExceptionInformation[1];

		if (is_fault && d->fs_base != 0 && have_fsgsbase &&
		    (fa < (uintptr_t)d->ram_base ||
		     fa >= (uintptr_t)0xFFFFFFFF00000000ull) &&
		    *(const unsigned char *)(uintptr_t)c->Rip ==
			    0x64 /* fs: */) {
			fs_tramp_base = d->fs_base;
			fs_save_r11 = c->R11;
		fs_tramp_snap_id = (unsigned long long)d->done_seq;
			fs_tramp_snap_id = (unsigned long long)d->done_seq;
			fs_tramp_target = c->Rip;
			c->EFlags = (DWORD)uml_nt_ss_resume_flags(
				(unsigned long long)c->EFlags);
			c->Rip = (DWORD64)(uintptr_t)&fs_trampoline_fault;
			/* v18 [pivot trace]: the re-execute goes through the
			 * PLAIN trampoline (TF is spent), so a trace in
			 * progress ends here — say so instead of dying
			 * quietly (a TF trampoline would re-hop forever). */
			if (d->tf_trace != 0)
				d->tf_stop = 1;
			teb_swap_to_guest();
			RESUME_SITE("veh-continue-6");
		return EXCEPTION_CONTINUE_EXECUTION;
		}
	}

	if (is_syscall) {
		d->args[0] = d->regs.rdi; /* guest syscall ABI */
		d->args[1] = d->regs.rsi;
		d->args[2] = d->regs.rdx;
		d->args[3] = d->regs.r10;
		d->args[4] = d->regs.r8;
		d->args[5] = d->regs.r9;
		/* syscall nr in rax: the kernel dispatches on regs.rax. */
		publish(UML_STUB_CMD_SYSCALL);
	} else {
		/* Fault round-trip: ExceptionInformation[0] = access
		 * class (0 read / 1 write / 8 DEP-execute), [1] = the
		 * faulting VA. A v13 watchpoint report carries the
		 * watched VA + the WATCHPT marker instead (the
		 * ExceptionInformation of a #DB is meaningless). */
		if (is_exec) {
			/* v19: fault_addr/fault_type already carry the
			 * entry VA + the EXEC class. */
		} else if (is_step) {
			d->fault_addr = 0;
			d->fault_type = UML_NT_FAULT_STEP;
		} else if (is_watch) {
			d->fault_addr = watch_va;
			d->fault_type = UML_NT_FAULT_WATCHPT;
		} else {
			d->fault_addr = (unsigned long long)
				er->ExceptionInformation[1];
			d->fault_type = (u32_nt)er->ExceptionInformation[0];
		}
		d->vstage = 2;	/* about to publish the fault */
		publish(UML_STUB_CMD_FAULT);
		d->vstage = 3;	/* published — now waiting for the answer */
	}

	d->vstage = 4;		/* the answer is in (action_chain returned) */
	action_chain();

	/* Kernel answered. Syscall: retval in rax, resume past the ud2
	 * — UNLESS the kernel installed a signal handler over the trap
	 * regs (VERBATIM: d->regs.rip is already the exact target, rax
	 * is already what the guest must see). Fault: every register
	 * verbatim, rip unchanged — the faulting instruction
	 * re-executes on the now-fixed view (the kernel-pushed SIGSEGV
	 * handler state from S4d rides the same verbatim shape). */
	RESUME_SITE("veh-apply");
	d->vstage = 5;		/* answer consumed, registers applied */
	/* Shelley 258: the answer only carries registers when the kernel
	 * produced them — a syscall round (rip advanced past the ud2, rax =
	 * retval) or a fault round. A PROT_DONE answer is the result of an
	 * ACTION_* and resumes from the trap context already in this CONTEXT;
	 * loading d->regs there means resuming at whatever the kernel left in
	 * the shared page, which is zero, and a thread that resumes at rip=0
	 * dies with no handler to see it. */
	if (g_last_pub_cmd == UML_STUB_CMD_SYSCALL ||
	    g_last_pub_cmd == UML_STUB_CMD_FAULT) {
		gp_to_context(c, &d->regs);
	} else if (d != NULL) {
		if (d->ans_regs_bad < 8) {
			d->ans_regs_bad++;
			{ char rb[UML_NT_DIAG_CAP];

			  STUB_DIAG(rb, "[ans-keep] pid %lu cmd=%u keeping trap "
				"context (answer rip=0x%llx rsp=0x%llx)\n",
				(unsigned long)GetCurrentProcessId(),
				g_last_pub_cmd,
				(unsigned long long)d->regs.rip,
				(unsigned long long)d->regs.rsp);
			}
		}
	}
	d->round_step = 7;

	/* v13: re-assert the watchpoints at every resume — the context
	 * restore is wholesale, so a slot left over from an earlier
	 * round without a fresh dr_watch would watch a stale VA.
	 * v19: a slot listed in dr_exec_mask is an EXECUTE breakpoint
	 * (LEN/RW = 00); every other armed slot keeps the v13 write
	 * watchpoint shape (RW=01 write, LEN=10 = 8 bytes). One Dr7
	 * built from the slots keeps both instruments honest. */
	apply_watchpoints(c);
	drop_xstate_claim(c);
	d->round_step = 8;

	/* S4d: apply the kernel's FP/XSTATE (upstream parity:
	 * put_fp_registers before every continue). Today the bytes
	 * are the capture's own (identity round-trip — probes/xstate:
	 * the CONTEXT restore is faithful anyway); the kernel-written
	 * sigreturn restore lands here too. The flags are consumed
	 * fresh every round: read them before clearing. */
	verbatim = (d->xstate_flags & UML_STUB_XS_VERBATIM) ? 1 : 0;
	if (d->xstate_flags & UML_STUB_XS_RESTORE) {
		memcpy(&c->FloatSave, d->xstate, UML_STUB_XS_SIZE);
		c->ContextFlags |= CONTEXT_FLOATING_POINT;
	}
	d->xstate_flags &= ~(u32_nt)(UML_STUB_XS_RESTORE |
				     UML_STUB_XS_VERBATIM);
	d->round_step = 9;

	if (verbatim) {
		/* A signal delivery rewrote the register file INCLUDING
		 * RSP (the sigframe, placed deep by the kernel to keep
		 * wine's dispatch context un-clobbered). Return the
		 * context UNTOUCHED: wine 9.0's NtContinue restores the
		 * full context faithfully ONLY while the wine-saved
		 * ContextFlags stay intact — stripping
		 * CONTEXT_DEBUG_REGISTERS|CONTEXT_XSTATE (the first
		 * attempt, meant to dodge a wineserver round-trip)
		 * pushes NtContinue down a partial-restore path that
		 * resurrects the STALE volatile registers from its own
		 * syscall frame: the guest handler came up with
		 * rdx=0xD (the NtContinue dispatch id) instead of the
		 * &frame->uc argument and died on its first frame read
		 * (test-matrix: G?F?S1W? = RDX-FLIP, S0 = rdx-ok).
		 * Native Windows restores the wine-saved Dr values
		 * harmlessly (they are the thread's own), and the
		 * CONTEXT_XSTATE claim is backed by the CONTEXT_EX the
		 * dispatcher itself built next to this context. */
		/* D18: the restore on the way out still wipes the TLS
		 * base — the signal state rides through the same
		 * trampoline (r11 is guest-live here, preserved). */
		if (d->fs_base != 0 && have_fsgsbase) {
			fs_save_r11 = c->R11;
		fs_tramp_snap_id = (unsigned long long)d->done_seq;
			fs_tramp_snap_id = (unsigned long long)d->done_seq;
			fs_tramp_base = d->fs_base;
			fs_tramp_target = d->regs.rip;
			c->Rip = (DWORD64)(uintptr_t)&fs_trampoline_fault;
		}
		d->resume_rip = fs_tramp_target ? fs_tramp_target
			: (unsigned long long)c->Rip;
		/* v17: the rsp this CONTEXT carries out of the handler —
		 * after gp_to_context (verbatim d->regs), the DR re-arm
		 * and the xstate restore. The kernel compares it with the
		 * rsp it answered: equal + clean = the guest's own stack
		 * arithmetic; a mismatch is OUR restore, not the guest. */
		d->resume_rsp = (unsigned long long)c->Rsp;
		drop_xstate_claim(c);
		/* Shelley 163: DR state rides EVERY resume — including this
		 * one, which used to return without it. */
		apply_watchpoints(c);
		d->round_step = 12;
		note_resume(c, 2);
		teb_swap_to_guest();
		RESUME_SITE("veh-continue-7");
		return EXCEPTION_CONTINUE_EXECUTION;
	}

	if (is_syscall) {
		unsigned long long target;

		c->Rax = (DWORD64)d->retval;
		target = d->regs.rip + 2; /* past 0F 0B (ud2) */
		/* D18: with a TLS base live, resume THROUGH the
		 * trampoline — the context restore on the way out has
		 * already zeroed the base, and rcx/r11 are clobbered
		 * by the syscall contract anyway (the trampoline uses
		 * r11 as scratch and touches nothing else). Without
		 * TLS this stays the plain resume the
		 * M1.9–M3.7 gates have always run. */
		if (d->tf_trace != 0) {
			/* v18 [pivot trace]: the arming resume raises TF in the
			 * CONTEXT and jumps straight to the target. A TF
			 * TRAMPOLINE here (popfq on the private slot) killed the
			 * stub deterministically at __close+2 — referees
			 * 40087549677/40087556353 both died with an unhandled
			 * STATUS_SINGLE_STEP right after the arming, so the hop
			 * dance is not safe on this path. Cost: the one traced
			 * instruction runs with the TLS base wiped; if it needs
			 * fs it faults and the D18 fixup re-executes it (which
			 * spends TF and ends the trace, logged via tf_stop). */
			c->EFlags |= 0x100;
			c->Rip = (DWORD64)target;
			d->tramp_arm++;
		} else if (d->fs_tramp_off != 0) {
			/* A/B (Shelley 161): resume PLAIN — the guest's own
			 * rip+2, no native hop on the guest stack. */
			d->fs_tramp_skipped++;
			c->Rip = (DWORD64)target;
			d->tramp_arm++;
		} else if (d->fs_base != 0 && have_fsgsbase) {
			fs_tramp_base = d->fs_base;
			fs_tramp_target = target;
			fs_tramp_eflags = uml_nt_ss_resume_flags(c->EFlags);
			c->Rip = (DWORD64)(uintptr_t)&fs_trampoline_sys;
			d->tramp_va = (unsigned long long)(uintptr_t)
				c->Rip;
			d->tramp_arm++;
		} else {
			/* plain resume: no trampoline, so nothing may be
			 * sampled — do not inherit the previous return. */
			c->Rip = (DWORD64)target;
			d->tramp_arm++;
		}
		d->resume_rip = target;
	} else {
		/* D18: the fault-repair resume re-executes the faulting
		 * instruction with every register live — and the
		 * context restore wiped the TLS base on its way out
		 * (Windows does not preserve user FS bases across
		 * exception dispatch). glibc's struct pthread lives at
		 * NEGATIVE fs offsets, so the re-execute faulted at a
		 * huge wrapped VA (0 + (-0x198) = 0xfff...feb0) that
		 * missed the wiped-base fast path above and killed the
		 * guest (systemd's executor, run 36779376375). The
		 * fault trampoline restores r11 from the VEH snapshot
		 * and replays the same rip with the base live. */
		if (d->fs_base != 0 && have_fsgsbase) {
			fs_save_r11 = c->R11;
		fs_tramp_snap_id = (unsigned long long)d->done_seq;
			fs_tramp_snap_id = (unsigned long long)d->done_seq;
			fs_tramp_base = d->fs_base;
			fs_tramp_target = d->regs.rip;
			c->Rip = (DWORD64)(uintptr_t)
				((d->ss_page != 0 || d->tf_trace != 0) ?
				 &fs_trampoline_fault_tf
					 : &fs_trampoline_fault);
			/* S13: the dispatch finalizer decides whether this
			 * return is a supported plain hop from the final
			 * context; nothing is armed here. */
			d->tramp_va = (unsigned long long)(uintptr_t)
				c->Rip;
			d->tramp_arm++;
		} else if (d->ss_page != 0 || d->tf_trace != 0) {
			c->EFlags |= 0x100; /* TF: #DB after the store */
		}
		d->resume_rip = d->regs.rip;
	}
	/* v17: the final CONTEXT rsp of this resume (see the
	 * verbatim branch above). The TF trampoline swaps rsp out and
	 * back around its popfq, so this is the guest's own value. */
	d->resume_rsp = (unsigned long long)c->Rsp;
	/* Shelley 158 step 2, narrowed by measurement: the CONTEXT we get
	 * back advertises CONTEXT_XSTATE with no CONTEXT_EX anywhere near
	 * it (back=0 on every round, host XCR0 = 0xe7), and the death it
	 * produces has no user-mode dispatch at all — i.e. the continue
	 * path, not the guest. Drop the claim on the resume paths.
	 *
	 * What this does NOT cost: CONTEXT_FLOATING_POINT stays set, so
	 * the legacy 512-byte area (x87, XMM, MxCsr) we already save and
	 * restore per round is untouched. What it does cost: the
	 * AVX/AVX-512 state above the legacy area is no longer carried
	 * through a resume on this host. That is the honest trade, and
	 * the counter below makes it visible rather than silent. */
	/* MEASURED, then REVERTED (to-shelley 160): clearing the claim did
	 * stop the silent death — and broke the guest instead: systemd
	 * aborted with "Assertion 'q' failed at src/basic/hash-funcs.c:26"
	 * right after a fork round, three referees running, boot dead at
	 * ~19k log lines, never reaching the password. So the OS really
	 * does need that claim (it is what keeps the thread's extended
	 * state - AVX on this host - working across a restore). The claim
	 * stays; the counters stay, so every death line still says which
	 * state it was in. One variable at a time: the death is back, and
	 * the discriminator is what we came for. */
	if (c->ContextFlags & CONTEXT_XSTATE)
		d->xstate_kept++;
	/* ruling 223 / history in the comment above: dropping the claim stops
	 * the silent death and breaks the guest's extended state. Armed per-
	 * connection so the native boot keeps its claim and only the login
	 * chain runs the experiment. */
	if (d->xs_lever && (c->ContextFlags & ((DWORD)CONTEXT_XSTATE))) {
		c->ContextFlags &= ~((DWORD)CONTEXT_XSTATE);
		d->xs_dropped++;
	}
	d->round_step = 10;
	MemoryBarrier();
	InterlockedExchange64((volatile LONG64 *)&d->done_seq, d->req_seq);
	d->round_step = 11;
	{
		LARGE_INTEGER q;

		QueryPerformanceCounter(&q);
		d->ts_publish = (unsigned long long)q.QuadPart;
	}
	note_resume(c, is_syscall ? 0 : 1);

	if (is_syscall && d->halt)
		park_forever(); /* guest exit(): kernel terminates us */

	/* Shelley 183: name anything we dirtied outside our own fields
	 * before this record goes back to the kernel. */
	ctx_audit_check(ep->ContextRecord);
	{
		LARGE_INTEGER q;

		QueryPerformanceCounter(&q);
		d->ts_resume = (unsigned long long)q.QuadPart;
	}
	/* Shelley 231: the hop's stage is only evidence for THIS round if it
	 * starts at zero — so clear it here, name the round, and let the hop
	 * raise it. A death that leaves it zero never reached the hop. */
	d->hop_seq = d->req_seq;
	d->hop_ts = 0;
	d->hop_stage = 0;
	RESUME_SITE("veh-continue-8");
		return EXCEPTION_CONTINUE_EXECUTION;
}

/* ---- guest entry ---------------------------------------------------- */

/* Jump to the guest: apply the init register snapshot, switch to the
 * guest stack, jump to the guest rip. Naked: no prologue may touch
 * either stack. MS x64 ABI: rcx = &init_regs, rdx = stack_va,
 * r8 = entry_va. rflags is not restored (POC: the fork/begin states
 * run with a fresh flags set — sigreturn-grade fidelity is M4). */
static void jump_to_guest(struct uml_nt_gp_regs *ir,
			  unsigned long long stack_va,
			  unsigned long long entry_va)
	__attribute__((naked));

static void jump_to_guest(struct uml_nt_gp_regs *ir,
			  unsigned long long stack_va,
			  unsigned long long entry_va)
{
	__asm__ volatile(
		/* D18: the fork child's FIRST guest code is the fork
		 * return — no arch_prctl is coming (the base was
		 * inherited through the conn), so apply the recorded
		 * base here or the first %fs access faults at a
		 * wrapped negative offset. The raw jmp crosses no
		 * Windows context state, so a base set here survives
		 * into the guest. r11 is scratch (ir reloads it). */
		"movq	fs_tramp_base(%rip), %r11\n\t"
		"testq	%r11, %r11\n\t"
		"jz	1f\n\t"
		"wrfsbase %r11\n\t"
		"1:\n\t"
		/* M5.4 c3 (map 059, ROOT CAUSE): the entry target lives
		 * in MEMORY, not in %r15. The first version kept it in
		 * r15 and NEVER loaded init_regs.r15 — every conn was
		 * born with its entry rip in a CALLEE-SAVED register.
		 * For a fork child that entry rip IS the fork-resume
		 * rip (_Fork+0x23): libc preserves r15 all the way to
		 * the child's first trap, whose VEH dispatch CONTEXT
		 * (written on the guest stack, see signal_check's
		 * exc_stack note) then carries the poison at its R15
		 * slot — residue-watch run 36860061327: seed r15=0x40,
		 * first-trap r15=0x606a4353 = the watched value. Apply
		 * the seed's r15 (true fork parity — upstream
		 * copy_thread memcpy's pt_regs) and jump memory-
		 * indirect like the trampolines do. */
		"movq	%r8, fs_tramp_target(%rip)\n\t"
		"movq	%rdx, %rsp\n\t"	/* switch stack now */
		"movq	0(%rcx), %rax\n\t"
		"movq	16(%rcx), %rdx\n\t"
		"movq	24(%rcx), %rbx\n\t"
		"movq	40(%rcx), %rbp\n\t"
		"movq	48(%rcx), %rsi\n\t"
		"movq	56(%rcx), %rdi\n\t"
		"movq	64(%rcx), %r8\n\t"
		"movq	72(%rcx), %r9\n\t"
		"movq	80(%rcx), %r10\n\t"
		"movq	88(%rcx), %r11\n\t"
		"movq	96(%rcx), %r12\n\t"
		"movq	104(%rcx), %r13\n\t"
		"movq	112(%rcx), %r14\n\t"
		"movq	120(%rcx), %r15\n\t"
		"movq	8(%rcx), %rcx\n\t"
		"jmp	*fs_tramp_target(%rip)\n\t"
	);
	(void)ir;
	(void)stack_va;
	(void)entry_va;
}

/* ---- bootstrap ------------------------------------------------------ */

static unsigned long long parse_ull(const char *s)
{
	return strtoull(s, NULL, 0);
}

int main(int argc, char **argv)
{
	unsigned long long data_h = 0, phys_h = 0, in_h = 0, out_h = 0;
	int i;

	for (i = 1; i + 1 < argc; i += 2) {
		if (!strcmp(argv[i], "--data"))
			data_h = parse_ull(argv[i + 1]);
		else if (!strcmp(argv[i], "--phys"))
			phys_h = parse_ull(argv[i + 1]);
		else if (!strcmp(argv[i], "--evt-in"))
			in_h = parse_ull(argv[i + 1]);
		else if (!strcmp(argv[i], "--evt-out"))
			out_h = parse_ull(argv[i + 1]);
	}
	if (!data_h || !phys_h || !in_h || !out_h) {
		fprintf(stderr, "usage: stub.exe --data H --phys H "
			"--evt-in H --evt-out H\n");
		return 2;
	}

	phys_sec = (HANDLE)(uintptr_t)phys_h;
	evt_in = (HANDLE)(uintptr_t)in_h;
	evt_out = (HANDLE)(uintptr_t)out_h;

	/* The stub's OWN flat view of the physmem section (READ-ONLY,
	 * unplaced VA — outside the guest span): the post-store #DB
	 * readback compares the guest view's qword against the flat
	 * view's at the table's run AT THE SAME INSTANT — the
	 * canary-at-birth + no-re-map + still-diverged triangle
	 * (referee 37216364213) breaks only if the covering view is
	 * NOT the physmem section at all, and this is the direct
	 * read. */
	{
		MEMORY_BASIC_INFORMATION mbi;

		flat_view = MapViewOfFile(phys_sec, FILE_MAP_READ,
					  0, 0, 0);
		if (flat_view == NULL)
			die("MapViewOfFile(flat RO)", GetLastError());
		/* The guest span must never collide with it. */
		if (VirtualQuery(flat_view, &mbi, sizeof(mbi)) ==
		    sizeof(mbi) &&
		    (uintptr_t)mbi.BaseAddress < 0x68000000u &&
		    (uintptr_t)mbi.BaseAddress + mbi.RegionSize >
		     0x60000000u)
			die("flat view inside the guest span",
			    ERROR_INVALID_ADDRESS);
	}

	/* stub_data at the FIXED va (below the guest span) — the NT
	 * allocator never places anything inside the guest range after
	 * this point: every later map is a fixed-va MAP op. */
	d = MapViewOfFileEx((HANDLE)(uintptr_t)data_h, FILE_MAP_ALL_ACCESS,
			    0, 0, UML_STUB_SECTION_SIZE,
			    (PVOID)(uintptr_t)STUB_DATA_VA);
	if (d == NULL)
		die("MapViewOfFileEx(stub_data @fixed va)", GetLastError());
	if (d->magic != UML_STUB_MAGIC || d->version != UML_STUB_VERSION) {
		fprintf(stderr, "stub: bad handshake magic=%08x ver=%u\n",
			d->magic, d->version);
		exit_begin("bad-handshake", 111);
		ExitProcess(111);
	}

	/* S115: publish the module map once, here, so the kernel can NAME a host
	 * rip instead of guessing its band. Not in the dispatch loop. */
	publish_module_map(d);

	SetUnhandledExceptionFilter(unhandled_filter);
	/* Shelley 211: the CRT can leave this world without an exception the
	 * kernel would ever see — an invalid parameter, a pure virtual call,
	 * a heap check. Each of those paths is named here, with its source
	 * location, before the CRT does anything drastic. */
	{
		static char crt_buf[400];
		LARGE_INTEGER q;

		QueryPerformanceCounter(&q);
		_snprintf(crt_buf, sizeof(crt_buf) - 1,
			  "crt: invalid parameter at t=%lld file=%s line=%llu\n",
			  (long long)q.QuadPart, "(hook)", 0ull);
		SetEnvironmentVariableA("UML_NT_CRT_HOOK", crt_buf);
	}
	if (d != NULL) {
		LARGE_INTEGER q0, q1, qf;
		unsigned long long t0, t1, dtsc, dqpc, freq;

		QueryPerformanceFrequency(&qf);
		freq = (unsigned long long)qf.QuadPart;
		if (freq == 0)
			freq = 1000000ull;

		fs_stage = (volatile unsigned char *)&d->hop_stage;
		fs_seq = &d->hop_seq;
		fs_ts = &d->hop_ts;
		/* S13: point the trampolines at the shared witness record BEFORE
		 * any instrumented hop can run. Until this line they wrote the
		 * private dummy, which no reader ever reads. */
		uml_nt_hop_live_invalidate(&d->hop_live);
		fs_live_ptr = &d->hop_live;
		/* one-calibration: TSC ticks per microsecond, from QPC */
		QueryPerformanceCounter(&q0);
		t0 = __rdtsc();
		do {
			QueryPerformanceCounter(&q1);
		} while ((q1.QuadPart - q0.QuadPart) <
			 (LONGLONG)(freq / 1000));
		t1 = __rdtsc();
		dtsc = t1 - t0;
		dqpc = (unsigned long long)(q1.QuadPart - q0.QuadPart);
		/* ticks per microsecond: dtsc / (dqpc / freq * 1e6) */
		d->tsc_per_us = dqpc ? (dtsc * freq) / (dqpc * 1000000ull) : 0;
	}
	job_report("boot");
	{
		const char *tc = getenv("UML_NT_CENSUS");

		/* default ON: the environment of a conn stub is not ours to
		 * count on (the census stayed silent with the variable set
		 * on the step), and this instrument must not be silent. */
		if (tc == NULL || strcmp(tc, "0") != 0)
			CreateThread(NULL, 0, thread_census, NULL, 0, NULL);
	}
	{
		const char *jw = getenv("UML_NT_JOB_WATCH");

		if (jw == NULL || strcmp(jw, "0") != 0)
			CreateThread(NULL, 0, job_watch, NULL, 0, NULL);
	}
	CreateThread(NULL, 0, dump_watchdog, NULL, 0, NULL);
	if (d->veh_window)
		CreateThread(NULL, 0, veh_window_close, NULL, 0, NULL);
	_set_invalid_parameter_handler(crt_invalid_parameter);
	_set_purecall_handler(crt_purecall);
	/* Shelley 188: the LAST-CHANCE record. A VEH sees everything user
	 * mode raises — except an exception raised where dispatchers do not
	 * run. The unhandled filter still gets the record in those cases, so
	 * it writes the sentence we have been missing (code, address, the
	 * four parameters, and the outage context) to a file the referee can
	 * read. It never swallows: CONTINUE_SEARCH, so the process still
	 * dies exactly as before. */
	SetUnhandledExceptionFilter(unhandled_writer);
	if (!AddVectoredExceptionHandler(1, veh_handler))
		die("AddVectoredExceptionHandler", GetLastError());
	/* Shelley 247: the refined A/B. Our handler is the first thing every
	 * exception meets; taking it out of the picture for a window around
	 * the death tells us whether the death travels the trap path at all.
	 * The window opens immediately and closes after four seconds — the
	 * conn that dies lives about two and a half. */
	if (d->veh_window) {
		PVOID vh = AddVectoredExceptionHandler(0, veh_handler);

		if (vh != NULL)
			RemoveVectoredExceptionHandler(vh);
		d->veh_window_state = 1;
		fprintf(stderr, "[veh-window] pid %lu removed at start\n",
			(unsigned long)GetCurrentProcessId());
		fflush(stderr);
	}

	veh_stk_selfcheck();

	fsgsbase_detect();

	/* M3 model: publish INIT, stream the kernel's per-VMA map plan
	 * (action_chain applies ops until ACTION_NONE), then jump. */
	publish(UML_STUB_CMD_INIT);
	stack_commit_witness();
	action_chain();

	/* D18: jump_to_guest applies the recorded base when nonzero —
	 * the fork child's first guest code is the fork return and no
	 * arch_prctl is coming (the base was inherited via the conn;
	 * conn_bootstrap published it into d->fs_base). */
	/* Shelley 271: the FIRST entry into the guest is not one of the
	 * handler's resume sites — the guest is entered once from main and
	 * never returns until a trap brings the handler in. If the TEB still
	 * describes the host stack here, the very first #UD is dispatched onto
	 * the guest stack with the wrong stack classification and dies in the
	 * cascade before any handler exists. */
	/* Shelley 271: init_regs is empty at this point — the entry values ride
	 * the jump parameters, not the struct — so deriving the stack bounds
	 * from it produces [0x0,0x10000) and a TEB that describes nothing.
	 * The bounds come from the stack the jump will actually install. */
	if (d->stack_bottom == 0 || d->stack_top_hint == 0)
		d->stack_bottom = (unsigned long long)d->stack_va & ~0xffffull;
	if (d->stack_top_hint == 0)
		d->stack_top_hint = d->stack_bottom + 0x10000ull;
	fprintf(stderr, "[first-entry] pid %lu tid %lu rip=0x%llx rsp=0x%llx "
		"guest_stack=[0x%llx,0x%llx)\n",
		(unsigned long)GetCurrentProcessId(),
		(unsigned long)GetCurrentThreadId(),
		(unsigned long long)d->init_regs.rip,
		(unsigned long long)d->init_regs.rsp,
		(unsigned long long)d->stack_bottom,
		(unsigned long long)d->stack_top_hint);
	fflush(stderr);
	teb_swap_to_guest();
	fprintf(stderr, "[teb-swap] pid %lu verify base=0x%llx limit=0x%llx "
		"(written top=0x%llx bot=0x%llx)\n",
		(unsigned long)GetCurrentProcessId(),
		(unsigned long long)__readgsqword(0x08),
		(unsigned long long)__readgsqword(0x10),
		(unsigned long long)d->stack_top_hint,
		(unsigned long long)d->stack_bottom);
	fflush(stderr);
	fs_tramp_base = d->fs_base;
	jump_to_guest(&d->init_regs, d->stack_va, d->entry_va);
	/* not reached — and if it ever is, the stack is still the guest's, so
	 * the exit must happen on the exit thread's host stack. */
	host_rsp_guard("after-jump");
	stub_exit(122);
}
