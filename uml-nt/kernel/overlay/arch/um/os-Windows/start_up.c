// SPDX-License-Identifier: GPL-2.0
/*
 * os-Windows/start_up.c — pre-kernel start helpers.
 * Upstream: linux v6.18.37 arch/um/os-Linux/start_up.c
 *
 * Most of start_up.c upstream is ptrace/skas setup (D6: not on NT).
 * What remains for M1: cpu-feature feeding for the boot arch code,
 * boot-time checks (no-ops on NT), and the D9 table self-check.
 */
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/vmalloc.h>
#include <ntabi.h>
#include <stub-panic.h>

#include <os.h>
#include <threadrole.h>
#include "internal.h"

void os_early_checks(void)
{
	/* upstream: /tmp exec + tmpfs probes — nothing applies on NT */
}

void os_check_bugs(void)
{
	/* upstream /proc/cpuinfo sanity — nothing to check on NT */
}

void get_host_cpu_features(void (*flags_helper_func)(char *line),
			   void (*cache_helper_func)(char *line))
{
	/* Upstream feeds /proc/cpuinfo lines. NT: synthesize the one
	 * line the guest arch code needs (FPU flag so boot settles). */
	flags_helper_func("flags\t\t: fpu");
	cache_helper_func("cache_alignment\t: 64");
}

int __init parse_iomem(char *str, int *add)
{
	/* /proc/iomem doesn't exist on NT; no host iomem map for M1. */
	os_warn("parse_iomem: no host iomem on NT — ignored\n");
	return 0;
}

int uml_nt_check_api_table(void)
{
	/* Launcher must have handed a compatible table (D9). Checked in
	 * nt_main already; a second explicit check keeps os-layer code
	 * able to rely on `nt` unconditionally. */
	if (nt == NULL)
		return -1;
	if (nt->version != UML_NT_API_VERSION)
		return -1;
	if (nt->size < sizeof(struct uml_nt_api_table))
		return -1;
	return 0;
}

/* ---- M3.8: kernel-process crash reporter ----------------------------- *
 * Upstream parity: UML's kernel process installs a SIGSEGV handler
 * that panics loudly on kernel faults (arch/um/kernel/trap.c + the
 * os-Linux signal layer). On NT nothing caught a wild kernel-side
 * deref: the process died STATUS_ACCESS_VIOLATION and the CI shell
 * reported a bare "exit 139" — no location, no address (the busybox
 * S4c2 window). VEH fires before any debugger/wer machinery; the
 * handler must assume the world is broken:
 *   - write DIRECTLY via NtWriteFile on boot.stdio_out, bypassing
 *     nt_console_write's spinlock (the crashing thread may hold it);
 *   - then terminate exit 1 (os_dump_core parity) — never resume
 *     into a corrupted kernel.
 * Every exception in the kernel process is fatal-by-definition
 * (nothing here raises/handles exceptions legitimately — S1 kept
 * VEH strictly in the stub process). */

static void uml_nt_crash_write(const char *s, unsigned int n)
{
	IO_STATUS_BLOCK iosb;

	if (nt == NULL || uml_boot.stdio_out == NULL || n == 0)
		return;
	nt->NtWriteFile(uml_boot.stdio_out, NULL, NULL, NULL, &iosb,
			(void *)s, n, NULL, NULL);
}

/* Heuristic stack scan (the dump_trace recipe): walk [rsp, rsp+16K),
 * print every value that lands in the kernel image VA range — the
 * survivors near the top are the call chain. The reporter must not
 * assume WHICH thread faulted (dispatch vs timer host thread have
 * different stacks — rsp tells, the text hits tell why). VirtualQuery
 * first: a guard/reserved page in the scan window must skip, not
 * re-fault. */
#define UML_NT_PAGE_GUARD 0x100UL

static int uml_nt_page_readable(unsigned long long va)
{
	MEMORY_BASIC_INFORMATION mbi;

	if (nt->VirtualQuery((PVOID)(ULONG_PTR)va, &mbi, sizeof(mbi)) !=
	    sizeof(mbi))
		return 0;
	return mbi.State == MEM_COMMIT &&
	       mbi.Protect != PAGE_NOACCESS &&
	       !(mbi.Protect & UML_NT_PAGE_GUARD);
}

static void uml_nt_crash_scan_stack(unsigned long long rsp)
{
	unsigned long long va, pg = -1;
	int n = 0;
	char buf[96];

	/* RAW window first (M5.1c.3 diagnosis): the smash pattern itself
	 * (runs of -1, heap pointers, repeated values) names the writer
	 * even when no text address survives. M5.1c.4: start BELOW rsp
	 * too — a faulted/completed retq's return-address slot sits at
	 * [rsp-8] (the pop moved rsp past it); without this the slot
	 * that named the crash was never dumped. */
	{
		char line[128];
		unsigned long long lo = rsp >= 0x200 ? rsp - 0x200 : 0;

		/* M5.1c.5: the whole 0x400 window (128 qwords) — the
		 * smash ran to the stack TOP (rsp+0x150), past the old
		 * 72-qword cap. */
		for (va = lo & ~(unsigned long long)7, n = 0;
		     n < 128 && va < rsp + 0x200; va += 8, n++) {
			int m;

			if ((va & ~0xfffULL) != pg) {
				pg = va & ~0xfffULL;
				if (!uml_nt_page_readable(pg))
					break;
			}
			m = snprintf(line, sizeof(line),
				     "  raw %llx: %llx\n", va,
				     *(unsigned long long *)va);
			if (m > 0)
				uml_nt_crash_write(line, (unsigned int)m);
		}
	}

	for (va = rsp & ~(unsigned long long)7, n = 0;
	     n < 12 && va < rsp + 0x4000; va += 8) {
		unsigned long long v;

		if ((va & ~0xfffULL) != pg) {
			pg = va & ~0xfffULL;
			if (!uml_nt_page_readable(pg))
				break;
		}
		v = *(unsigned long long *)va;
		/* kernel image text/rodata zone (image < 8 MiB at
		 * UML base + entry 0x60001000) — text hits only */
		if (v < 0x60001000ull || v >= 0x60400000ull)
			continue;
		n++;
		{
			int m = snprintf(buf, sizeof(buf),
					 "  stack %llx: %llx\n",
					 va, v);

			if (m > 0)
				uml_nt_crash_write(buf, (unsigned int)m);
		}
	}
}

static volatile int in_crash_report;

/* [ktrip] (M5.6a, map 117): the DECISIVE writer witness. Every RO
 * arm so far lived in a STUB's views; the poison still lands on an
 * RO-armed page with no foreign mapper ([alias] census) and no
 * kernel funnel hit — the one writer class left standing is a flat
 * write through THIS process's own physmem view ([0x60000000,
 * +section) — never protected). Arm PAGE_READONLY on the witness
 * page inside that view: the FIRST kernel-side write trips HERE,
 * with rip + stack — the writer named in its own process. Repair =
 * the page returns to RW and the store replays on resume, so a
 * legit funnel writeback (read() into a heap buffer — they DO land
 * on the tcache page) costs one line and lives on; an UNKNOWN rip =
 * the stomper (zero-fill, ubd direct read, patcher, stale kernel
 * object). One window at a time; every re-arm unprotects the old
 * page first — a stale RO page would trip the VEH on future legit
 * writes far from the hunt. */
static volatile unsigned long long ktrip_lo, ktrip_hi;
static int ktrip_budget = 8;

void uml_nt_ktrip_arm(unsigned long long lo, unsigned long long hi)
{
	ULONG old;
	PVOID base;
	SIZE_T size;

	if (ktrip_budget <= 0 || hi <= lo || nt == NULL)
		return;
	if (ktrip_hi != 0) {
		base = (PVOID)(uintptr_t)ktrip_lo;
		size = (SIZE_T)(ktrip_hi - ktrip_lo);
		(void)nt->NtProtectVirtualMemory(UML_NT_CURRENT_PROCESS,
						 &base, &size, 0x04,
						 &old);
		ktrip_lo = 0;
		ktrip_hi = 0;
	}
	base = (PVOID)(uintptr_t)lo;
	size = (SIZE_T)(hi - lo);
	if (nt->NtProtectVirtualMemory(UML_NT_CURRENT_PROCESS, &base,
				       &size, 0x02, &old) < 0)
		return;
	ktrip_budget--;
	ktrip_lo = lo;
	ktrip_hi = hi;
	os_info("[ktrip] armed kernel-flat [0x%llx,0x%llx) READ-ONLY — "
		"the first kernel write here names the writer\n", lo,
		hi);
}

/* [ktrip-w] (referee 37124011556 decode): SECOND kernel-flat witness
 * window, independent of the struct-page arm above — that one
 * re-arms EVERY round (ktrip holds a single window, so a chunk page
 * armed at a [tcchunk-POISON] fire would be displaced by the next
 * struct re-arm). The fire path arms the fired chunk's own 4K page
 * here: the corruption lives at chunk+0/+8 (env text over
 * e->next+e->key — the clobbered key also blinds glibc's tcache
 * double-free check, leaving the chunk linked in tcache AND
 * unsorted — "corrupted double-linked list" is that desync
 * surfacing), and the next kernel-flat write to that page names its
 * rip. Same repair-and-replay contract: a legit funnel writeback
 * into a re-alloc'd chunk costs one line and lives on. */
static volatile unsigned long long ktrip_w_lo, ktrip_w_hi;
static int ktrip_w_budget = 8;

void uml_nt_ktrip_w_arm(unsigned long long lo, unsigned long long hi)
{
	ULONG old;
	PVOID base;
	SIZE_T size;

	if (ktrip_w_budget <= 0 || hi <= lo || nt == NULL)
		return;
	if (lo == ktrip_w_lo && hi == ktrip_w_hi)
		return; /* same page still armed — keep the budget */
	if (ktrip_w_hi != 0) {
		base = (PVOID)(uintptr_t)ktrip_w_lo;
		size = (SIZE_T)(ktrip_w_hi - ktrip_w_lo);
		(void)nt->NtProtectVirtualMemory(UML_NT_CURRENT_PROCESS,
						 &base, &size, 0x04,
						 &old);
		ktrip_w_lo = 0;
		ktrip_w_hi = 0;
	}
	base = (PVOID)(uintptr_t)lo;
	size = (SIZE_T)(hi - lo);
	if (nt->NtProtectVirtualMemory(UML_NT_CURRENT_PROCESS, &base,
				       &size, 0x02, &old) < 0)
		return;
	ktrip_w_budget--;
	ktrip_w_lo = lo;
	ktrip_w_hi = hi;
	os_info("[ktrip-w] armed kernel-flat [0x%llx,0x%llx) READ-ONLY — "
		"the first kernel write here names the writer\n", lo,
		hi);
}

/* [kheap] (referees 37124011556 + 37126690946 decode): the
 * PRE-EMPTIVE kernel-flat witness. Both post-hoc arms missed the
 * writer: [ktrip] (struct page) and [ktrip-w] (fired chunk page)
 * arm only AFTER a fire, and the poison's first write to a chunk
 * never came back — the writer strikes once per chunk. The census
 * side is now fully negative too: [uawrite] budget 4096 stayed
 * live through the fire window with ZERO env-text payloads and
 * zero writes to the poisoned VAs (the fill does NOT go through
 * the copy_to_user funnel), cowtrap catches are all legit malloc,
 * and the fire round signature is byte-identical across runs
 * (nr=1 ret=3 rip=0x606cce65 rsp=0x6006efe8 — one deterministic
 * point in the boot). So: protect EVERY page of the INIT heap
 * PAGE_READONLY in the kernel's physmem view BEFORE the corruption
 * lands — every kernel-flat write to a heap page trips the VEH
 * with its rip; a funnel/known site costs one line and lives on,
 * an unknown rip is the writer.
 * The heap is PIECEWISE (one VMA piece per re-homed run, run_off
 * arbitrary — 0x3940000/0x3b40000/0x52a0000/0x6bc0000 across one
 * boot), so the witness is a SET of flat ranges, one per piece,
 * synced by uml_nt_kheap_sync each round: a piece whose flat range
 * moved (re-home) = era change → the old range drops back to RW
 * wholesale (recycled pages must never trip outside the window —
 * a window-miss write fault takes the FATAL report), the new range
 * arms page-by-page (so a catch can unprotect exactly one page).
 * The VEH catch marks the faulting page dirty; the next sync
 * re-arms dirty pages that still belong to a live range. */
#define UML_NT_KHEAP_RANGES 12
#define UML_NT_KHEAP_DIRTY_MAX 256

static struct uml_nt_kheap_range {
	unsigned long long lo; /* flat, page-aligned */
	unsigned long long hi; /* flat, exclusive */
	int live;	       /* slot in use */
} kheap_r[UML_NT_KHEAP_RANGES];
static int kheap_log_budget = 64;
/* Pages a catch left RW for its replay (a burst writer can dirty
 * several before the next sync) — re-armed by the next sync, only
 * while their range stays live. */
static volatile unsigned long long kheap_dirty[UML_NT_KHEAP_DIRTY_MAX];
static volatile int kheap_dirty_n;

static void uml_nt_kheap_protect(unsigned long long lo,
				 unsigned long long hi, ULONG prot)
{
	ULONG old;
	PVOID base;
	SIZE_T size;
	unsigned long long page;

	for (page = lo & ~0xfffull; page < hi; page += 0x1000) {
		base = (PVOID)(uintptr_t)page;
		size = 0x1000;
		(void)nt->NtProtectVirtualMemory(UML_NT_CURRENT_PROCESS,
						 &base, &size, prot,
						 &old);
	}
}

void uml_nt_kheap_sync(const struct uml_nt_kheap_piece *pcs, int np)
{
	ULONG old;
	PVOID base;
	SIZE_T size;
	int i, j, i2;

	if (nt == NULL || pcs == NULL || np < 0)
		return;
	/* Drop ranges whose piece is gone (re-home): back to RW
	 * wholesale. */
	for (i = 0; i < UML_NT_KHEAP_RANGES; i++) {
		if (!kheap_r[i].live)
			continue;
		for (j = 0; j < np; j++)
			if (pcs[j].lo == kheap_r[i].lo)
				break;
		if (j < np)
			continue;
		base = (PVOID)(uintptr_t)kheap_r[i].lo;
		size = (SIZE_T)(kheap_r[i].hi - kheap_r[i].lo);
		(void)nt->NtProtectVirtualMemory(UML_NT_CURRENT_PROCESS,
						 &base, &size, 0x04,
						 &old);
		kheap_r[i].live = 0;
	}
	/* Arm/extend the current pieces. */
	for (j = 0; j < np; j++) {
		for (i = 0; i < UML_NT_KHEAP_RANGES; i++)
			if (kheap_r[i].live &&
			    kheap_r[i].lo == pcs[j].lo)
				break;
		if (i < UML_NT_KHEAP_RANGES) {
			if (pcs[j].hi > kheap_r[i].hi) {
				uml_nt_kheap_protect(kheap_r[i].hi,
						     pcs[j].hi, 0x02);
				kheap_r[i].hi = pcs[j].hi;
			}
			continue;
		}
		for (i = 0; i < UML_NT_KHEAP_RANGES; i++)
			if (!kheap_r[i].live)
				break;
		if (i == UML_NT_KHEAP_RANGES)
			return; /* piece table full — partial cover */
		uml_nt_kheap_protect(pcs[j].lo, pcs[j].hi, 0x02);
		kheap_r[i].lo = pcs[j].lo;
		kheap_r[i].hi = pcs[j].hi;
		kheap_r[i].live = 1;
		os_info("[kheap] armed kernel-flat piece [0x%llx,0x%llx) "
			"READ-ONLY — every kernel write to the heap "
			"names its rip\n", pcs[j].lo, pcs[j].hi);
	}
	/* Pages the VEH left RW for replays — back to RO, but only
	 * while their range is still live (a dropped era's pages
	 * belong to the pool now). */
	if (kheap_dirty_n > 0) {
		for (i2 = 0; i2 < kheap_dirty_n; i2++) {
			unsigned long long page = kheap_dirty[i2];

			if (page == 0)
				continue;
			for (i = 0; i < UML_NT_KHEAP_RANGES; i++)
				if (kheap_r[i].live &&
				    page >= kheap_r[i].lo &&
				    page < kheap_r[i].hi)
					break;
			if (i == UML_NT_KHEAP_RANGES)
				continue;
			base = (PVOID)(uintptr_t)page;
			size = 0x1000;
			(void)nt->NtProtectVirtualMemory(
				UML_NT_CURRENT_PROCESS, &base, &size,
				0x02, &old);
		}
		kheap_dirty_n = 0;
	}
}

/* Kernel conn dispatch is serialized and copy_verify does not nest:
 * one live record is the contract; the ring keeps recent context for
 * postmortems while flatcopy_active names the copy under the VEH. */
static struct uml_nt_flatcopy_rec flatcopy_ring[UML_NT_FLATCOPY_N];
static unsigned int flatcopy_cursor;
static int flatcopy_active = -1;

void uml_nt_flatcopy_begin(char *dst, const char *src,
			   unsigned long long len, const char *what,
			   unsigned long long caller)
{
	unsigned int i = flatcopy_cursor++ % UML_NT_FLATCOPY_N;

	flatcopy_ring[i].dst = (unsigned long long)(uintptr_t)dst;
	flatcopy_ring[i].src = (unsigned long long)(uintptr_t)src;
	flatcopy_ring[i].len = len;
	flatcopy_ring[i].caller = caller;
	flatcopy_ring[i].what = what;
	flatcopy_ring[i].active = 1;
	flatcopy_ring[i].tick = flatcopy_cursor;
	flatcopy_active = (int)i;
}

void uml_nt_flatcopy_end(void)
{
	if (flatcopy_active >= 0)
		flatcopy_ring[flatcopy_active].active = 0;
	flatcopy_active = -1;
}

int uml_nt_flatcopy_snapshot(struct uml_nt_flatcopy_rec *out)
{
	if (flatcopy_active < 0 || out == NULL)
		return 0;
	*out = flatcopy_ring[flatcopy_active];
	return out->active != 0;
}

int uml_nt_flatcopy_covering(unsigned long long flat_lo,
			     unsigned long long flat_hi,
			     struct uml_nt_flatcopy_rec *out, int max)
{
	int n = 0;
	unsigned int k;

	/* Walk newest-first: cursor is the next slot to overwrite. */
	for (k = 0; k < UML_NT_FLATCOPY_N && n < max; k++) {
		unsigned int i = (flatcopy_cursor - 1 - k) %
				 UML_NT_FLATCOPY_N;
		const struct uml_nt_flatcopy_rec *r = &flatcopy_ring[i];

		if (r->dst == 0 || r->dst + r->len <= flat_lo ||
		    r->dst >= flat_hi)
			continue;
		out[n++] = *r;
	}
	return n;
}

/* [kheap] VEH tail: a kernel-flat write inside an armed heap
 * piece. Log rip + regs + stack (budget-capped), unprotect ONLY
 * the faulting page (the rest of the heap stays armed), mark it
 * dirty for the next sync's re-arm, and replay the store. */
static int uml_nt_kheap_catch(
	const struct uml_nt_exception_pointers *e,
	const struct uml_nt_exception_record *r,
	unsigned long long rip)
{
	unsigned long long addr, page;
	char wbuf[224];
	int wn, i;
	ULONG old;
	PVOID base;
	SIZE_T size;

	if (nt == NULL || r == NULL || r->code != 0xC0000005ull ||
	    r->nparams <= 1 || r->info[0] != 1)
		return 0;
	addr = (unsigned long long)(uintptr_t)r->info[1];
	if (addr == 0)
		return 0;
	for (i = 0; i < UML_NT_KHEAP_RANGES; i++)
		if (kheap_r[i].live && addr >= kheap_r[i].lo &&
		    addr < kheap_r[i].hi)
			break;
	if (i == UML_NT_KHEAP_RANGES)
		return 0;
	if (kheap_log_budget > 0) {
		kheap_log_budget--;
		wn = snprintf(wbuf, sizeof(wbuf),
			      "[kheap] KERNEL FLAT WRITE caught: rip=%llx "
			      "addr=%llx rax=%llx rdi=%llx rsi=%llx "
			      "rbp=%llx\n",
			      rip, addr,
			      UML_NT_X64_CTX_RAX(e->context),
			      UML_NT_X64_CTX_RDI(e->context),
			      UML_NT_X64_CTX_RSI(e->context),
			      UML_NT_X64_CTX_RBP(e->context));
		if (wn > 0)
			uml_nt_crash_write(wbuf, (unsigned int)wn);
		{
			struct uml_nt_flatcopy_rec fc;
			int owned = uml_nt_flatcopy_snapshot(&fc);

			if (owned)
				wn = snprintf(wbuf, sizeof(wbuf),
				      "[kheap] COPY OWNER: %s caller=%llx "
				      "dst=%llx src=%llx len=%llu\n",
				      fc.what, fc.caller, fc.dst, fc.src,
				      fc.len);
			else
				wn = snprintf(wbuf, sizeof(wbuf),
				      "[kheap] COPY OWNER: none — not "
				      "uml_nt_copy_verify\n");
			if (wn > 0)
				uml_nt_crash_write(wbuf, (unsigned int)wn);
			if (!owned && e != NULL && e->context != NULL)
				uml_nt_crash_scan_stack(
					UML_NT_X64_CTX_RSP(e->context));
		}
	}
	page = addr & ~0xfffull;
	base = (PVOID)(uintptr_t)page;
	size = 0x1000;
	(void)nt->NtProtectVirtualMemory(UML_NT_CURRENT_PROCESS, &base,
					 &size, 0x04, &old);
	if (kheap_dirty_n < UML_NT_KHEAP_DIRTY_MAX) {
		int i2;

		for (i2 = 0; i2 < kheap_dirty_n; i2++)
			if (kheap_dirty[i2] == page)
				break;
		if (i2 == kheap_dirty_n) {
			kheap_dirty[kheap_dirty_n] = page;
			kheap_dirty_n++;
		}
	}
	return 1;
}

/* Shared tail of both kernel-flat witness windows ([ktrip] +
 * [ktrip-w]): a WRITE fault (info[0] == 1) whose DATA address
 * (info[1] — NOT r->address = the ExceptionAddress = rip, referee
 * 37099170639) falls inside the window prints the writer (rip + regs
 * + stack), unprotects the page and replays the store
 * (EXCEPTION_CONTINUE_EXECUTION). Returns 1 when this fault belonged
 * to the window. Raw console only — a VEH may not take locks. */
static int uml_nt_ktrip_window_catch(
	const struct uml_nt_exception_pointers *e,
	const struct uml_nt_exception_record *r,
	unsigned long long rip,
	volatile unsigned long long *wlo,
	volatile unsigned long long *whi,
	const char *tag)
{
	unsigned long long lo, hi, addr;
	char wbuf[224];
	int wn;
	ULONG old;
	PVOID base;
	SIZE_T size;

	if (nt == NULL || r == NULL || r->code != 0xC0000005ull ||
	    r->nparams <= 1 || r->info[0] != 1)
		return 0;
	lo = *wlo;
	hi = *whi;
	addr = (unsigned long long)(uintptr_t)r->info[1];
	if (lo == 0 || addr < lo || addr >= hi)
		return 0;
	wn = snprintf(wbuf, sizeof(wbuf),
		      "[%s] KERNEL FLAT WRITE caught: rip=%llx addr=%llx "
		      "rax=%llx rdi=%llx rsi=%llx rbp=%llx\n",
		      tag, rip, addr,
		      UML_NT_X64_CTX_RAX(e->context),
		      UML_NT_X64_CTX_RDI(e->context),
		      UML_NT_X64_CTX_RSI(e->context),
		      UML_NT_X64_CTX_RBP(e->context));
	if (wn > 0)
		uml_nt_crash_write(wbuf, (unsigned int)wn);
	if (e != NULL && e->context != NULL)
		uml_nt_crash_scan_stack(UML_NT_X64_CTX_RSP(e->context));
	base = (PVOID)(uintptr_t)lo;
	size = (SIZE_T)(hi - lo);
	(void)nt->NtProtectVirtualMemory(UML_NT_CURRENT_PROCESS, &base,
					 &size, 0x04, &old);
	*wlo = 0;
	*whi = 0;
	return 1;
}

/* Which kernel thread is running — set at each aux thread's entry,
 * read by the crash reporter (rsp alone can't name the thread). */
const char *uml_nt_thread_role = "boot/vcpu";

/* x64: gs:[0x30] = TEB; TEB+0x40 = ClientId {pid, tid}. The guest
 * only ever re-bases FS (arch_prctl SET_FS is the recorded syscall);
 * GS stays the host's, so this reads the true Windows tid even from
 * a vCPU mid-syscall. */
unsigned long long uml_nt_current_tid(void)
{
	unsigned long long teb;

	__asm__ volatile("mov %%gs:0x30, %0" : "=r"(teb));
	return *(unsigned long long *)(teb + 0x40 + 8);
}

/* S82 (D19): WHICH THREAD is running, answered per thread instead of by a
 * global the last writer owned.
 *
 * uml_nt_thread_role above is one string for the whole process: the timer thread
 * sets it to "timer" at startup and the crash report then prints "thread=timer"
 * for whatever thread actually faulted (report 381 §3 — the field was a red
 * herring). The console flush must only ever run on a conn/vCPU thread, so the
 * question "am I one?" needs an answer keyed by the running thread, not by
 * whoever wrote last. Claims are explicit (each aux thread claims its role at
 * entry); anything unclaimed is a conn thread, which is the default the port's
 * own history assumes. */
static struct uml_nt_thread_slot g_thread_slots[UML_NT_THREAD_SLOTS];

const char *uml_nt_thread_role_claim(const char *role)
{
	return uml_nt_thread_claim(g_thread_slots, UML_NT_THREAD_SLOTS,
				   uml_nt_current_tid(), role);
}

const char *uml_nt_thread_role_current(void)
{
	return uml_nt_thread_role_at(g_thread_slots, UML_NT_THREAD_SLOTS,
				     uml_nt_current_tid());
}

int uml_nt_thread_is_conn(void)
{
	return uml_nt_thread_is_conn_role(uml_nt_thread_role_current());
}

/* S455: the rip in the terminating report has been mid-instruction three times
 * in a row, so it cannot be trusted on its own. Record every exception as it
 * arrives (first chance) in a 32-entry ring and print the tail when the process
 * terminates: the last entries are what actually happened, before any recovery. */
struct uml_nt_av_rec {
	unsigned long long tid, rip, addr;
	int op, code;
};
static struct uml_nt_av_rec av_ring[32];
static unsigned int av_ring_n;

static void uml_nt_av_note(void *ep)
{
	const struct uml_nt_exception_pointers *e =
		(const struct uml_nt_exception_pointers *)ep;
	unsigned int i;

	if (e == NULL || e->record == NULL)
		return;
	i = av_ring_n % 32;
	av_ring[i].code = (int)e->record->code;
	av_ring[i].rip = (unsigned long long)(uintptr_t)e->record->address;
	av_ring[i].op = (e->record->nparams > 1) ?
		(int)e->record->info[0] : -1;
	av_ring[i].addr = (e->record->nparams > 1) ?
		(unsigned long long)e->record->info[1] : 0;
	av_ring[i].tid = (unsigned long long)uml_nt_current_tid();
	av_ring_n++;
}

/* S539 (2): the first exception of the process's life, latched once. */
struct uml_nt_exc_first {
	unsigned latched;
	unsigned long code, addr, info0, info1, nparams;
	unsigned long long rip, rsp;
	unsigned long long stack[8];
};
static struct uml_nt_exc_first g_exc_first;

static void uml_nt_exc_first_latch(const void *rr, unsigned long long rip,
				   const void *ep)
{
	const struct uml_nt_exception_pointers *e = ep;
	const struct uml_nt_exception_record *r = rr;
	unsigned long long rsp = 0;
	char b[320];
	int n, i;

	if (g_exc_first.latched)
		return;
	g_exc_first.latched = 1;
	g_exc_first.code = r != NULL ? (unsigned long)r->code : 0;
	g_exc_first.addr = r != NULL ? (unsigned long)r->address : 0;
	g_exc_first.nparams = r != NULL ? (unsigned long)r->nparams : 0;
	g_exc_first.info0 = (r != NULL && r->nparams > 0) ?
			    (unsigned long)r->info[0] : 0;
	g_exc_first.info1 = (r != NULL && r->nparams > 1) ?
			    (unsigned long)r->info[1] : 0;
	g_exc_first.rip = rip;
	if (e != NULL && e->context != NULL)
		rsp = UML_NT_X64_CTX_RSP(e->context);
	g_exc_first.rsp = rsp;
	if (rsp != 0) {
		const unsigned long long *sp =
			(const unsigned long long *)(uintptr_t)rsp;

		for (i = 0; i < 8; i++)
			g_exc_first.stack[i] = sp[i];
	}
	n = snprintf(b, sizeof(b), "[exc-first] code=%08lx addr=0x%llx "
		     "info0=0x%llx info1=0x%llx nparams=%lu rip=0x%llx "
		     "rsp=0x%llx\n", g_exc_first.code, g_exc_first.addr,
		     g_exc_first.info0, g_exc_first.info1,
		     g_exc_first.nparams, g_exc_first.rip, g_exc_first.rsp);
	if (n > 0)
		uml_nt_crash_write(b, (unsigned int)n);
	for (i = 0; i < 8; i++) {
		n = snprintf(b, sizeof(b), "[exc-first] stack[%d]=0x%llx\n",
			     i, g_exc_first.stack[i]);
		if (n > 0)
			uml_nt_crash_write(b, (unsigned int)n);
	}
	/* the sweep's own fault, named by the same record */
	if (g_exc_first.rip >= 0x60000000ull &&
	    g_exc_first.rip < 0x61000000ull) {
		n = snprintf(b, sizeof(b), "[sweep-fault] code=%08lx "
			     "addr=0x%llx info0=0x%llx info1=0x%llx "
			     "rip=0x%llx rsp=0x%llx\n",
			     g_exc_first.code, g_exc_first.addr,
			     g_exc_first.info0, g_exc_first.info1,
			     g_exc_first.rip, g_exc_first.rsp);
		if (n > 0)
			uml_nt_crash_write(b, (unsigned int)n);
	}
}

int uml_nt_exc_seen_p(void)
{
	return g_exc_first.latched != 0;
}

void uml_nt_exc_first_print(void)
{
	char b[320];
	int n;

	if (!g_exc_first.latched)
		return;
	n = snprintf(b, sizeof(b), "[exc-first] at-death code=%08lx "
		     "addr=0x%llx info0=0x%llx info1=0x%llx rip=0x%llx "
		     "rsp=0x%llx\n", g_exc_first.code, g_exc_first.addr,
		     g_exc_first.info0, g_exc_first.info1, g_exc_first.rip,
		     g_exc_first.rsp);
	if (n > 0)
		uml_nt_crash_write(b, (unsigned int)n);
}

static LONG __attribute__((ms_abi)) uml_nt_crash_report(void *ep)
{
	const struct uml_nt_exception_pointers *e = ep;
	const struct uml_nt_exception_record *r =
		(e != NULL) ? e->record : NULL;
	unsigned long long rip = (e != NULL && e->context != NULL) ?
				 UML_NT_X64_CTX_RIP(e->context) : 0;
	char buf[224];
	int n;

	/* S539 (2) FIRST-EXCEPTION-WINS. Faults cascade: by the time a report is
	 * written the process may have taken several, and 489's lesson is that
	 * latching the LAST (or latching at the wrong level) swallows the record
	 * that matters. This latch is written exactly once per process, from the
	 * FIRST handler, before anything could re-enter: code, address, the two
	 * AV info words, rip/rsp and eight qwords of the faulting stack. */
	uml_nt_exc_first_latch(r, rip, e);

	/* A fault inside this handler (dead console handle, trashed
	 * stack) must terminate, never recurse. */
	if (in_crash_report) {
		if (nt != NULL)
			nt->NtTerminateProcess(UML_NT_CURRENT_PROCESS, 1);
		for (;;)
			asm volatile("");
	}

	/* The M5.1c.5 "forgiving guard-hit" path is GONE with its only
	 * producer: the switch-guard tripwire (uml_nt_switch_trace)
	 * that left stack-tail pages read-only. Its VA gate
	 * [0x64000000, 0x68000000) was the mem=64M-era band anyway —
	 * with the launcher's band reserve at [0x68000000, 0x78000000)
	 * it could no longer see what it was built for. Every write
	 * fault now takes the fatal report below, which prints the
	 * same forensic data without unprotecting anything. */

	/* [ktrip]/[ktrip-w]: an armed kernel-flat window caught a
	 * WRITE. Name the writer (rip + regs + stack) and repair-and-
	 * replay: the page returns to RW, the store executes on
	 * resume. Raw console only (uml_nt_crash_write) — a VEH may
	 * not take locks. The rip IS the verdict: a funnel/known site
	 * = legit writeback (one line, lives on); anything else = the
	 * flat-write stomper the whole hunt is after. Two independent
	 * windows: the tcache-struct page ([ktrip], re-armed per
	 * round) and the [tcchunk-POISON] fire's chunk page ([ktrip-w],
	 * referee 37124011556). */
	/* Window test MUST use the write's DATA address (info[1]) —
	 * r->address is the ExceptionAddress (= rip). Referee
	 * 37099170639: the first funnel writeback (ksys_read filling
	 * the heap page) faulted INSIDE the armed window but the
	 * branch compared rip (0x60040190) against [ktrip_lo,ktrip_hi)
	 * and skipped the catch, so the boot took the fatal report.
	 * Verdict per map 117: rip=uml_nt_uacc_walk byte-copy, caller
	 * ksys_read = legit writeback — exactly the "one line, boot
	 * lives on" case. */
	/* [kheap] FIRST: the pre-emptive whole-heap witness owns every
	 * heap page (the [ktrip]/[ktrip-w] sub-windows below would
	 * otherwise unprotect single pages out from under it). */
	if (uml_nt_kheap_catch(e, r, rip))
		return -1L;
	if (uml_nt_ktrip_window_catch(e, r, rip, &ktrip_lo, &ktrip_hi,
				      "ktrip"))
		return -1L;
	if (uml_nt_ktrip_window_catch(e, r, rip, &ktrip_w_lo, &ktrip_w_hi,
				      "ktrip-w"))
		return -1L;

	uml_nt_av_note(ep);
	in_crash_report = 1;

	n = snprintf(buf, sizeof(buf),
		     "\numl-nt: KERNEL NATIVE FAULT code=%08x rip=%llx "
		     "rsp=%llx op=%d info1=%llx exaddr=%llx tid=%llu — "
		     "terminating\n",
		     r != NULL ? (unsigned int)r->code : 0, rip,
		     (e != NULL && e->context != NULL) ?
			     UML_NT_X64_CTX_RSP(e->context) : 0,
		     (r != NULL && r->nparams > 1) ?
			     (int)r->info[0] : -1,
		     (r != NULL && r->nparams > 1) ? r->info[1] : 0,
		     (r != NULL) ? (unsigned long long)(uintptr_t)
				     r->address : 0,
		     uml_nt_current_tid());
	if (n > 0)
		uml_nt_crash_write(buf, (unsigned int)n);
	/* S452: a rip in the MIDDLE of an instruction cannot be a real data
	 * fault — it means either the CPU fetched from a bogus address (a ret
	 * that popped 0x600595b3) or the reported rip is wrong. Three lines
	 * decide which, and none of them guesses:
	 *   bytes at rip   -> if the page is readable the encoding tells whether
	 *                     the rip is an instruction boundary at all
	 *   region state   -> decommitted text vs live text
	 *   stack top      -> the return address that brought us here
	 * Readability is asked through the crash path's own guarded reader
	 * (uml_nt_crash_readable), never a raw dereference: this code runs while
	 * the process is already dying and a nested fault would erase the log. */
	{
		unsigned char rb[16];
		unsigned long long stk[8];
		int have = uml_nt_page_readable(rip);
		int i, si;

		memset(rb, 0, sizeof(rb));
		if (have)
			memcpy(rb, (const void *)(uintptr_t)rip, sizeof(rb));
		n = snprintf(buf, sizeof(buf),
			     "  rip-page readable=%d bytes=%02x%02x%02x%02x"
			     "%02x%02x%02x%02x%02x%02x%02x%02x\n",
			     have, rb[0], rb[1], rb[2], rb[3], rb[4], rb[5],
			     rb[6], rb[7], rb[8], rb[9], rb[10], rb[11]);
		if (n > 0)
			uml_nt_crash_write(buf, (unsigned int)n);

		memset(stk, 0, sizeof(stk));
		{
			unsigned long long srsp = (e != NULL &&
				e->context != NULL) ?
				UML_NT_X64_CTX_RSP(e->context) : 0;

			if (srsp && uml_nt_page_readable(srsp) &&
			    uml_nt_page_readable(srsp + sizeof(stk) - 1))
				memcpy(stk, (const void *)(uintptr_t)srsp,
				       sizeof(stk));
		}
		for (si = 0; si < 8; si += 4) {
			n = snprintf(buf, sizeof(buf),
				     "  stack[%d..%d]=%llx %llx %llx %llx\n",
				     si, si + 3, stk[si], stk[si + 1],
				     stk[si + 2], stk[si + 3]);
			if (n > 0)
				uml_nt_crash_write(buf, (unsigned int)n);
		}
		/* S456: rbp is the frame this fault reads through — the instrument
		 * already proved rbp = 0x10730000 and [rbp+0x20] = info1. Print it
		 * and the four qwords it addresses, plus one more frame from
		 * [rsp+0x28], so the next fault needs no symbolization round trip. */
		{
			unsigned long long crbp = (e != NULL && e->context != NULL) ?
				(unsigned long long)UML_NT_X64_CTX_REG(
					e->context, 0xa0) : 0;
			unsigned long long rq[4];
			unsigned int ri2;

			/* S457: x64 CONTEXT offsets — Rax 0x78, Rcx 0x80, Rdx 0x88,
			 * Rbx 0x90, Rsp 0x98, Rbp 0xa0, Rsi 0xa8, Rdi 0xb0, R8 0xb8 …
			 * R15 0xf0. rbp is the frame the fault reads through and rbx
			 * + rdi form the store target (0x620030(%rbx,%rdi,1)), so all
			 * three had to be right and printed. */
#define CTXR(off) (e != NULL && e->context != NULL ? \
	(unsigned long long)UML_NT_X64_CTX_REG(e->context, (off)) : 0ULL)
			n = snprintf(buf, sizeof(buf),
				     "  regs16 rax=%llx rbx=%llx rcx=%llx rdx=%llx "
				     "rsi=%llx rdi=%llx rbp=%llx rsp=%llx\n",
				     CTXR(0x78), CTXR(0x90), CTXR(0x80), CTXR(0x88),
				     CTXR(0xa8), CTXR(0xb0), CTXR(0xa0), CTXR(0x98));
			if (n > 0)
				uml_nt_crash_write(buf, (unsigned int)n);
			n = snprintf(buf, sizeof(buf),
				     "  regs16 r8=%llx r9=%llx r10=%llx r11=%llx "
				     "r12=%llx r13=%llx r14=%llx r15=%llx\n",
				     CTXR(0xb8), CTXR(0xc0), CTXR(0xc8), CTXR(0xd0),
				     CTXR(0xd8), CTXR(0xe0), CTXR(0xe8), CTXR(0xf0));
			if (n > 0)
				uml_nt_crash_write(buf, (unsigned int)n);

			memset(rq, 0, sizeof(rq));
			if (crbp && uml_nt_page_readable(crbp) &&
			    uml_nt_page_readable(crbp + sizeof(rq) - 1))
				memcpy(rq, (const void *)(uintptr_t)crbp,
				       sizeof(rq));
			n = snprintf(buf, sizeof(buf),
				     "  [rbp] %llx %llx %llx %llx  (+0x20=%llx)\n",
				     rq[0], rq[1], rq[2], rq[3], rq[4 - 1]);
			if (n > 0)
				uml_nt_crash_write(buf, (unsigned int)n);

			{
				unsigned long long f2[8];
				unsigned long long a2 = 0;

				memset(f2, 0, sizeof(f2));
				if (e != NULL && e->context != NULL) {
					a2 = (unsigned long long)
						UML_NT_X64_CTX_REG(e->context, 0x98);
					a2 += 0x28;
				}
				if (a2 && uml_nt_page_readable(a2))
					memcpy(f2, (const void *)(uintptr_t)a2,
					       sizeof(f2));
				for (ri2 = 0; ri2 < 8; ri2 += 4) {
					n = snprintf(buf, sizeof(buf),
					     "  [rsp+0x28+%d]=%llx %llx %llx %llx\n",
					     ri2, f2[ri2], f2[ri2 + 1],
					     f2[ri2 + 2], f2[ri2 + 3]);
					if (n > 0)
						uml_nt_crash_write(buf,
							(unsigned int)n);
				}
			}
		}
	}

	/* S455: the last 32 exceptions in first-chance order. The terminating
	 * record's rip has been mid-instruction three times running, so the tail
	 * is the evidence about (rip, op, addr). */
	{
		unsigned int i, cnt = av_ring_n < 32 ? av_ring_n : 32;

		for (i = 0; i < cnt; i++) {
			unsigned int k = (av_ring_n + 32 - cnt + i) % 32;

			n = snprintf(buf, sizeof(buf),
				     "  [av] tid=%llu code=%08x rip=%llx op=%d "
				     "addr=%llx\n", av_ring[k].tid,
				     (unsigned int)av_ring[k].code,
				     av_ring[k].rip, av_ring[k].op,
				     av_ring[k].addr);
			if (n > 0)
				uml_nt_crash_write(buf, (unsigned int)n);
		}
	}

	/* Page-offset anchors: uml_physmem IS page_offset/PAGE_OFFSET —
	 * if it got trashed, every virt_to_page/kmem_cache_free faults
	 * far from the write that trashed it. Print them so a
	 * corruption signature is readable from the log alone
	 * (expected: physmem 0x60000000, high = physmem + mem= size). */
	{
		extern unsigned long uml_physmem;
		extern unsigned long high_physmem;
		extern unsigned long long physmem_size;

		n = snprintf(buf, sizeof(buf),
			     "  physmem=%llx high=%llx size=%llx\n",
			     (unsigned long long)uml_physmem,
			     (unsigned long long)high_physmem,
			     physmem_size);
		if (n > 0)
			uml_nt_crash_write(buf, (unsigned int)n);
	}
	if (e != NULL && e->context != NULL) {
		unsigned long long teb, base, limit;
		unsigned long long frsp = UML_NT_X64_CTX_RSP(e->context);

		__asm__ volatile("mov %%gs:0x30, %0" : "=r"(teb));
		base = *(unsigned long long *)(teb + 0x08);
		limit = *(unsigned long long *)(teb + 0x10);
		n = snprintf(buf, sizeof(buf),
			     "  rax=%llx rcx=%llx rdx=%llx rsi=%llx "
			     "rdi=%llx tid=%llu thread=%s stackbase=%llx "
			     "stacklimit=%llx inbounds=%d\n",
			     UML_NT_X64_CTX_RAX(e->context),
			     UML_NT_X64_CTX_RCX(e->context),
			     UML_NT_X64_CTX_RDX(e->context),
			     UML_NT_X64_CTX_RSI(e->context),
			     UML_NT_X64_CTX_RDI(e->context),
			     uml_nt_current_tid(),
			     uml_nt_thread_role, base, limit,
			     frsp <= base && frsp >= limit);
		if (n > 0)
			uml_nt_crash_write(buf, (unsigned int)n);
		uml_nt_crash_scan_stack(frsp);
	}
	/* M5.1c.4: WHO was running + the switch chain that led here.
	 * The TEB bounds above are NOT the kernel's truth (kernel
	 * contexts run on vmalloc'd task stacks — inbounds=0 is
	 * normal); the task identity + the last 32 switches are.
	 * M5.1c.5: the smash window (task 21's stack top ~0x360 bytes
	 * of 0/1 boolean bytes over the caller chain) vs the vmalloc
	 * area map — find_vm_area on the stack and on the smash
	 * window's edges aliases any object that owns those pages
	 * (a freed-and-reallocated stack, an overlapping net-ring or
	 * flat view), which is the root-cause class to name. */
	{
		const struct uml_nt_switch_rec *ring;
		unsigned long long have, i, frsp;
		struct task_struct *t = current;
		struct vm_struct *va;

		frsp = (e != NULL && e->context != NULL) ?
			       UML_NT_X64_CTX_RSP(e->context) :
			       (unsigned long long)(uintptr_t)task_stack_page(t);
		n = snprintf(buf, sizeof(buf),
			     "  task=%d stack=%px state=%ld\n",
			     t->pid, task_stack_page(t),
			     (long)t->__state);
		if (n > 0)
			uml_nt_crash_write(buf, (unsigned int)n);

		/* The stack's own vmalloc area + whatever owns the
		 * smash window's edges. */
		va = find_vm_area(task_stack_page(t));
		n = snprintf(buf, sizeof(buf),
			     "  vmalloc stack: %px size=%lx\n",
			     va != NULL ? va->addr : NULL,
			     va != NULL ? va->size : 0UL);
		if (n > 0)
			uml_nt_crash_write(buf, (unsigned int)n);
		va = find_vm_area((void *)(unsigned long)
				  ((frsp & ~(unsigned long long)7) - 0x8));
		n = snprintf(buf, sizeof(buf),
			     "  vmalloc rsp: %px size=%lx\n",
			     va != NULL ? va->addr : NULL,
			     va != NULL ? va->size : 0UL);
		if (n > 0)
			uml_nt_crash_write(buf, (unsigned int)n);

		{
			unsigned long long raddr, rhead, rtail;

			uml_nt_net_ring_info(&raddr, &rhead, &rtail);
			va = (raddr != 0) ? find_vm_area(
				(void *)(uintptr_t)raddr) : NULL;
			n = snprintf(buf, sizeof(buf),
				     "  net ring: %llx head=%llu tail=%llu "
				     "varea=%px size=%lx\n",
				     raddr, rhead, rtail,
				     va != NULL ? va->addr : NULL,
				     va != NULL ? va->size : 0UL);
			if (n > 0)
				uml_nt_crash_write(buf, (unsigned int)n);
		}

		/* Pending kernel PTE syncs (M5.1c.5): the port never
		 * syncs init_mm's marked range (vmalloc VAs run on the
		 * launcher's section identity bytes instead of their
		 * backing pages). Print how much the kernel thinks is
		 * still owed. */
		{
			extern struct task_struct init_task;

			n = snprintf(buf, sizeof(buf),
				     "  init_mm pending sync: from=%llx "
				     "to=%llx\n",
				     init_task.mm ?
				     (unsigned long long)init_task.mm->
				     context.sync_tlb_range_from : 0,
				     init_task.mm ?
				     (unsigned long long)init_task.mm->
				     context.sync_tlb_range_to : 0);
			if (n > 0)
				uml_nt_crash_write(buf, (unsigned int)n);
		}

		have = uml_nt_switch_ring(&ring);
		for (i = 0; i < have && i < UML_NT_SWITCH_RING; i++) {
			unsigned long long idx =
				(have <= UML_NT_SWITCH_RING) ?
					i :
					(have - UML_NT_SWITCH_RING + i) %
					UML_NT_SWITCH_RING;

			n = snprintf(buf, sizeof(buf),
				     "  sw[%llu] %llu -> %llu state=%llu "
				     "stack=%llx\n",
				     i, ring[idx].from_pid,
				     ring[idx].to_pid,
				     ring[idx].to_state,
				     ring[idx].to_stack);
			if (n > 0)
				uml_nt_crash_write(buf, (unsigned int)n);
		}

		/* The smash-writer hunt: resolve each page of the
		 * faulting task's stack to its section offset and ask
		 * the guest mms whether a VMA is backed by it — the
		 * flat view gives every section offset a permanent
		 * kernel-side identity, so a guest VMA over the same
		 * run = the same bytes under two owners (any guest
		 * write = a kernel-stack write). Runs after the ring
		 * dump: it uses os_info (console path) — if the fault
		 * happened inside console code this stalls instead of
		 * corrupting the report above. */
		{
			unsigned char *sp = task_stack_page(t);
			int pi;

			for (pi = 0; pi < THREAD_SIZE / PAGE_SIZE; pi++) {
				struct page *pg =
					vmalloc_to_page(sp +
							pi * PAGE_SIZE);
				unsigned long long off;

				if (pg == NULL)
					continue;
				off = (unsigned long long)
					page_to_pfn(pg) << PAGE_SHIFT;
				uml_nt_alias_scan(off, off + PAGE_SIZE);
			}
		}
	}
	/* S485: the run's last sentence, even on the fatal-exception path. The
	 * format-only half is used because this reporter must not take the console
	 * lock (the faulting thread may hold it) — uml_nt_crash_write writes
	 * straight to boot.stdio_out. */
	{
		char dbuf[384];
		unsigned int dn = uml_nt_con_diag_format(dbuf, sizeof(dbuf));

		uml_nt_crash_write(dbuf, dn);
	}
	if (nt != NULL)
		nt->NtTerminateProcess(UML_NT_CURRENT_PROCESS, 1);
	for (;;)
		asm volatile("");
	/* Unreachable at runtime (the loop above spins forever), but
	 * -ffinite-loops (GCC 13+) models the empty loop as exiting —
	 * the compiler wants the return, so it gets one. 0L = the
	 * EXCEPTION_CONTINUE_SEARCH disposition (ntabi.h keeps no
	 * winnt.h names). */
	return 0L;
}

void uml_nt_install_crash_reporter(void)
{
	/* FIRST handler: the reporter must see the exception before
	 * anything else could swallow it. A non-AV kill (terminate from
	 * outside) does not go through VEH — the process just exits. */
	if (nt->AddVectoredExceptionHandler(1,
			(PVOID)uml_nt_crash_report) == NULL)
		os_warn("crash reporter: VEH install failed win32=%u\n",
			nt->RtlGetLastWin32Error());
}

/* Kernel glue data (declared extern by kernel sources):
 * no seccomp on NT (D6); no auxv hwcap on NT (no ELF loader). */
int using_seccomp;
long elf_aux_hwcap;
