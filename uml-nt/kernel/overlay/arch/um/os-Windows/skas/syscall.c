// SPDX-License-Identifier: GPL-2.0
/*
 * os-Windows/skas/syscall.c — guest syscall surface (M3.7, D16).
 *
 * Upstream analogue: arch/um/kernel/skas/syscall.c handle_syscall()
 * (call sys_call_table[nr](args...), return value into the trap
 * regs). The NT dispatch serves the same ABI from the D10 slot:
 * d->regs.rax = nr, d->args[6] = the guest ABI registers, d->retval
 * back; ops (mmap/munmap/mprotect) stream through the conn's plan —
 * the stub executes them in its own address space exactly like a
 * fault repair, and the syscall return value is parked in
 * c->plan_retval across those rounds (the stub's op results travel
 * through d->retval).
 *
 * Handlers that only bookkeep (identity, brk, sigprocmask...) run
 * from any kernel context; buffer-touching paths go through the D15
 * uaccess (the conn's mm installed for exactly this handler run).
 * The guest VFS syscalls (openat family, fstat, getdents64, execve,
 * blocking waits) are NOT here on purpose: their bytes live inside
 * ext4 on ubda and only the guest kernel's own VFS can read them —
 * they need real kernel tasks (M3.8). The loud ENOSYS default is the
 * M3.8 boot-failure pointer ("cứ thêm + unit test").
 */
#include <linux/kernel.h>
#include <diag_record.h>

/* S94: the heavy diagnostic blocks are fault sites, not mechanisms — the
 * heapwalk fragscan, the capget witness and the abort capture each carve a
 * huge frame out of the switch stack. One switch, OFF by default. */
int uml_nt_heavy;		/* 0 by default; referee sets it if needed */

static inline int uml_nt_heavy_on(void)
{
	return uml_nt_heavy != 0;
}
#include <linux/binfmts.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/irqflags.h>
#include <linux/major.h>
#include <linux/mm.h>
#include <linux/ptrace.h>
#include <linux/string.h>

#include <asm/syscall.h>
#include <os.h>
#include <internal.h>
#include <physalloc.h>
#include <stub-panic.h>
#include <stub_nt.h>
#include <syscall.h>
#include <bench.h>
#include <uaccess_walk.h>
#include <lazyfile_model.h>
#include <elfpt_model.h>	/* S512: a mapped file's own PF_X ranges */
#include <d20sweep_model.h>
#include <fillrehome_model.h>
#include <ttymodel.h>
#include <feedgate.h>
#include "erestart_model.h"
#include "sigresolve_model.h"
#include "sigexit_model.h"		/* S497: the work-mask bits */
/* S486: the feed gate's stage lives in console.c, and the exec path is where it
 * moves to 3 — sys_execve is the only site that knows the conn that did it. */
extern struct uml_nt_feed_gate uml_nt_console_gate;
#include <diag_str.h>

/* S429: forward declaration (definition sits with the text helpers). */
int uml_nt_phys_read_checked(struct uml_nt_stub_conn *c,
			     unsigned long long off, void *dst,
			     unsigned long long n);

#define UML_NT_SYSCALLS_BASE UML_STUB_RAM_BASE

/* The real x86-64 UML table (arch/x86/um/sys_call_table_64.c). */
extern int syscall_table_size;

/* errno — x86_64 generic (asm-generic/errno.h values, UML included). */
#define SC_ENOSYS  38
#define SC_EFAULT  14
#define SC_EBADF   9
#define SC_ENOMEM  12
#define SC_EINVAL  22
#define SC_EAGAIN  11
#define SC_ECHILD  10
#define SC_ENOTTY  25
#define SC_EACCES  13
#define SC_EINTR   4

#define SC_RET(e) ((unsigned long long)-(long long)(e))

/* mmap(2) flags/values (asm-generic/mman.h). */
#define SC_PROT_READ  0x1u
#define SC_PROT_WRITE 0x2u
#define SC_PROT_EXEC  0x4u
#define SC_MAP_SHARED  0x01u
#define SC_MAP_PRIVATE 0x02u
#define SC_MAP_FIXED   0x10u
#define SC_MAP_ANONYMOUS 0x20u

/* clone(2) flags we must refuse (threads share the address space —
 * the per-stub-process model is M5). */
#define SC_CLONE_VM     0x00000100ull
#define SC_CLONE_THREAD 0x00010000ull

/* The fixup counter's last logged value (the dispatch-tail gate line
 * prints the delta — hazard-3 native evidence). */
static unsigned long uacc_fixups_seen;

/* Queue one op for the syscall answer (the stub executes ops one
 * round-trip each). The dispatch resets the plan at entry, so ops
 * APPEND: the handler's own op (mmap/munmap/mprotect), any uaccess
 * write-fixup ops (hazard 3 — COW runs made private mid-handler)
 * and the fork hook's parent re-protect ops accumulate in order.
 * Never reset here — that would drop the fixups an earlier step in
 * the same answer already queued. Shared with stub_ctl.c (the fork
 * hook re-protects the parent's views). */
int uml_nt_sc_plan_add(struct uml_nt_stub_conn *c, unsigned op, unsigned prot,
		       unsigned long long va, unsigned long long len,
		       unsigned long long off)
{
	if (c->plan.n_ops >= UML_NT_FAULT_MAX_OPS)
		return -1;
	c->plan.ops[c->plan.n_ops].op = op;
	c->plan.ops[c->plan.n_ops].prot = prot;
	c->plan.ops[c->plan.n_ops].va = va;
	c->plan.ops[c->plan.n_ops].len = len;
	c->plan.ops[c->plan.n_ops].off = off;
	c->plan.n_ops++;
	/* M5.6a (to-shelley 140 — stream atomicity): mid-drain the
	 * position is SACRED — the append rides behind the unissued
	 * tail and the prime (uml_nt_view_release_complete) recounts
	 * it (the 7496f70 drain-position restore keeps the PROT_DONE
	 * context's own accounting). The reset-at-0 below is the
	 * drained-plan, decision-time semantic every queued-op caller
	 * relies on. */
	if (c->plan_left == 0) {
		c->plan_next = 0;
		c->plan_left = c->plan.n_ops;
	}
	return 0;
}

/* M5.6a root-cause fix: the all-or-nothing capacity check for the
 * table<->view swap (see syscall.h). Pure delegation to the fault
 * core's host-tested helper. */
int uml_nt_sc_plan_reserve(struct uml_nt_stub_conn *c, int need)
{
	return uml_nt_fault_plan_reserve(&c->plan, need);
}

/* Route one VFS-backed syscall through the REAL kernel table —
 * upstream handle_syscall parity (sys_call_table[nr](args...)). This
 * is the M3.8 answer to "bytes nằm trong ext4": getname()'s
 * strncpy_from_user, read()'s copy_to_user, uname's fill — they all
 * land on the D15 walker (patch 0014), which translates guest VAs
 * through the conn's VMA tree onto the flat physmem view. The
 * hand-rolled handlers above stay os-specific: they drive stub ops
 * and conn state, not the VFS. */
static unsigned long long sys_vfs(unsigned long long nr,
				  const unsigned long long *a)
{
	/* Guest syscalls enter process context with IRQs enabled; ext4's
	 * buffer LRU asserts that invariant in check_irqs_on(). */
	local_irq_enable();
	if (nr >= (unsigned long long)syscall_table_size /
			  sizeof(sys_call_ptr_t))
		return SC_RET(SC_ENOSYS);
	return (unsigned long long)sys_call_table[nr](a[0], a[1], a[2],
						      a[3], a[4], a[5]);
}

/* S497: the return-to-guest work state, exported for the delivery point in
 * skas/process.c and the pre-service point in skas/stub_ctl.c. Both files
 * include the UML user.h, whose sized_strscpy declaration collides with
 * linux/string.h (the header linux/sched/signal.h drags in) — so the kernel
 * struct/TIF reads live HERE, where the signal headers are already in use. */
unsigned uml_nt_sig_work_flags(void)
{
	unsigned f = 0;

	if (current == NULL)
		return 0;
	if (test_thread_flag(TIF_SIGPENDING))
		f |= UML_NT_WE_SIGPENDING;
	if (test_thread_flag(TIF_NOTIFY_SIGNAL))
		f |= UML_NT_WE_SIGPENDING;
	if (test_thread_flag(TIF_NOTIFY_RESUME))
		f |= UML_NT_WE_NOTIFY;
	if (test_thread_flag(TIF_NEED_RESCHED))
		f |= UML_NT_WE_RESCHED;
	return f;
}

int uml_nt_sig_task_pid(void)
{
	return current != NULL ? (int)current->pid : -1;
}

/* S497: the caller's process group number — what TIOCGPGRP must answer when
 * nothing has set a foreground pgrp on the console yet. */
int uml_nt_sig_task_pgrp(void)
{
	if (current == NULL)
		return 0;
	return pid_vnr(task_pgrp(current));
}

void uml_nt_sig_masks(unsigned long long *priv, unsigned long long *shared)
{
	*priv = 0;
	*shared = 0;
	if (current == NULL)
		return;
	*priv = (unsigned long long)current->pending.signal.sig[0];
	if (current->signal != NULL)
		*shared = (unsigned long long)
			current->signal->shared_pending.signal.sig[0];
}

/* S493: THE RETURN PATH. -ERESTARTSYS (-512) is a request to the architecture,
 * not an errno: Linux's handle_syscall restarts the call or turns it into
 * -EINTR before user space can see it. This port calls sys_call_table[]
 * directly, so that job had no owner — and 492's [wait4] caught the result:
 * bash polled wait4(-1, NULL, 0, 0) with a live child and read -512 in a loop
 * (eight identical tomb rounds).
 *
 * Every syscall in the dispatch goes through here. The decision itself is the
 * pure model in erestart_model.h (a host test pins it); this only carries it
 * out: a pending signal with a handler means -EINTR so the guest runs it,
 * otherwise the syscall is re-issued — bounded, and the hatch is -EINTR, never
 * -512. */
static unsigned long long call_vfs(struct uml_nt_stub_conn *c,
				   unsigned long long nr,
				   const unsigned long long *a)
{
	unsigned long long ret;
	int restarts = 0;

	for (;;) {
		long long r;
		int pending = 0, handled = 0, sig = 0, blocked = 0;
		unsigned long long priv0 = 0, shared0 = 0;
		static int restart_n;	/* S493: [restart] budget */

		ret = sys_vfs(nr, a);
		if ((long long)ret != (long long)UML_NT_ERESTART)
			return ret;
		if (current != NULL) {
			priv0 = (unsigned long long)
				current->pending.signal.sig[0];
			if (current->signal != NULL)
				shared0 = (unsigned long long)
					current->signal->shared_pending.signal.sig[0];
			pending = signal_pending(current) ? 1 : 0;
			/* S495: resolve from the THREAD mask first, then the
			 * PROCESS-WIDE one — 494 printed sig=0 because it only read
			 * the private mask while the bit sat in shared_pending. */
			sig = uml_nt_sig_resolve(priv0, shared0);
			if (sig > 0 && current->sighand != NULL) {
				struct k_sigaction *ka =
					&current->sighand->action[sig - 1];

				handled = (ka->sa.sa_handler != SIG_DFL &&
					   ka->sa.sa_handler != SIG_IGN) ? 1 : 0;
				blocked = sigismember(&current->blocked,
						      sig) ? 1 : 0;
			}
		}
		r = uml_nt_restart_action((long long)ret, pending, handled,
					  restarts, 4);
		/* S494 (1): -ERESTARTSYS with sig=0 is a contradiction — do_wait
		 * only answers it when a signal is pending. Say which half is
		 * lying: the TIF flag (a stale bit the signal path never cleared)
		 * or the mask (real signals). pending0 is the raw bit mask. */
		if (restart_n < 16) {
			int tif = 0, fatal = 0;
			static int phantom_clears;
			static int phantom_sig;
			static unsigned long long phantom_shared;

			if (current != NULL) {
				tif = test_tsk_thread_flag(current,
							   TIF_SIGPENDING) ? 1 : 0;
				fatal = fatal_signal_pending(current) ? 1 : 0;
			}
			restart_n++;
			os_info("[restart] pid=%d nr=%llu ret=%lld sig=%d "
				"handler=%d action=%d restarts=%d tp=%d "
				"tif_sig=%d pending0=0x%llx shared0=0x%llx "
				"blocked=%d fatal=%d\n",
				(int)c->pid, nr, (long long)ret, sig, handled,
				(int)r, restarts, pending, tif, priv0, shared0,
				blocked, fatal);
			/* S496 (3): a pending signal whose default action is IGNORE
			 * or CONTINUE will never be run by anybody, and its bit keeps
			 * TIF_SIGPENDING set for the life of the task — every blocking
			 * syscall then restarts forever. Dequeue it (both masks) and
			 * recalculate: this is the one case where dropping the bit is
			 * correct, and it is NOT the fix for a STOP-class signal (that
			 * one must never be generated — patch 0021). */
			if (sig != 0 && !handled && !blocked &&
			    uml_nt_sig_default_ign_or_cont(sig)) {
				static int sigdrop_n;

				if (sigismember(&current->pending.signal, sig))
					sigdelset(&current->pending.signal, sig);
				if (current->signal != NULL &&
				    sigismember(&current->signal->
						shared_pending.signal, sig))
					sigdelset(&current->signal->
						  shared_pending.signal, sig);
				recalc_sigpending();
				if (sigdrop_n < 16) {
					sigdrop_n++;
					os_info("[sig-drop] pid=%d nr=%llu "
						"sig=%d why=default-ign-or-cont "
						"priv=0x%llx shared=0x%llx\n",
						(int)c->pid, nr, sig,
						(unsigned long long)
						current->pending.signal.sig[0],
						current->signal != NULL ?
						(unsigned long long)current->
						signal->shared_pending.signal.sig[0]
						: 0ull);
				}
			}
			/* S496 (3): and when a REAL signal is pending with no handler
			 * (a STOP or a fatal default), the park point says so — nobody
			 * may be left restarting on a signal no path ever delivers. */
			if (pending && !handled && !blocked && sig != 0 &&
			    !uml_nt_sig_default_ign_or_cont(sig)) {
				static int sigcheck_n;
				static unsigned long sig_stuck;

				sig_stuck++;
				if (sigcheck_n < 16) {
					sigcheck_n++;
					os_info("[sig-check] pid=%d nr=%llu "
						"pending=0x%llx shared=0x%llx "
						"delivered=0 sig=%d "
						"sig_stuck=%lu\n",
						(int)c->pid, nr, priv0, shared0,
						sig, sig_stuck);
				}
			}
			/* S495: recalculate the flag ONLY when both masks are empty
			 * — a real (even blocked) signal keeps its flag, and
			 * clearing it would lose the signal. This is the audit's
			 * conclusion in code form. */
			if (tif != 0 && uml_nt_sig_phantom(priv0, shared0)) {
				recalc_sigpending();
				os_info("[restart] pid=%d nr=%llu "
					"tif-phantom refreshed (both masks empty)\n",
					(int)c->pid, nr);
			} else if (tif != 0) {
				/* the bit is real: count the recalcs it survives. A
				 * blocked signal legitimately survives them all, and
				 * the line says so instead of blaming a stale flag. */
				if (sig != 0 && sig == phantom_sig &&
				    shared0 == phantom_shared)
					phantom_clears++;
				else {
					phantom_sig = sig;
					phantom_shared = shared0;
					phantom_clears = 1;
				}
				if (uml_nt_sig_is_phantom(phantom_clears, shared0,
							  sig)) {
					os_info("[sig-phantom] sig=%d "
						"shared0=0x%llx clears=%d "
						"blocked=%d handled=%d — the bit "
						"survives every recalc; the "
						"dequeue path is the question\n",
						sig, shared0, phantom_clears,
						blocked, handled);
					phantom_clears = 0;	/* say it once */
				}
			}
		}
		if (r == UML_NT_RESTART_PASS)
			return ret;	/* not -ERESTARTSYS: nothing to do */
		if (r == UML_NT_RESTART_EINTR)
			return SC_RET(SC_EINTR);
		if (r == UML_NT_RESTART_AGAIN) {
			restarts++;
			continue;	/* re-issue the syscall */
		}
		return SC_RET(SC_EINTR);	/* unreachable: the hatch */
	}
}

static unsigned linux_prot_to_nt(u32 lprot)
{
	if (lprot & SC_PROT_WRITE)
		return (lprot & SC_PROT_EXEC) ?
			UML_NT_PAGE_EXECUTE_READWRITE :
			UML_NT_PAGE_READWRITE;
	if (lprot & SC_PROT_READ)
		return (lprot & SC_PROT_EXEC) ?
			UML_NT_PAGE_EXECUTE_READ :
			UML_NT_PAGE_READONLY;
	if (lprot & SC_PROT_EXEC)
		return UML_NT_PAGE_EXECUTE;
	return UML_NT_PAGE_NOACCESS;
}

/* write(2): fds 0/1/2 are the console (the guest VFS owns its own
 * fds once real tasks exist — M3.8). Buffer translated single-VMA
 * (M3.4 contract): the console write reads straight out of the flat
 * view, no bounce buffer. */
static unsigned long long sys_write(struct uml_nt_stub_conn *c,
				    const unsigned long long *a)
{
	long long off;

	if (a[0] != 1 && a[0] != 2 && a[0] != 0)
		return SC_RET(SC_EBADF);
	if (a[2] > 0x40000000ull)
		return SC_RET(SC_EFAULT);
	off = uml_nt_vma_translate(c->mm, a[1], a[2]);
	if (off < 0)
		return SC_RET(SC_EFAULT);
	/* Map 049 item 2: a console write whose backing run nobody
	 * refs is a stolen run (the run 0x28b0000 class) — EFAULT, and
	 * the [phys] lines name the thief. */
	if (uml_nt_phys_refs(c->ph,
			     off & ~(long long)(UML_NT_PHYS_RUN_SIZE - 1)) ==
	    0) {
		os_info("[syscall] write 0x%llx: run off=0x%llx unowned "
			"(stolen VMA)\n", a[1], (unsigned long long)off);
		return SC_RET(SC_EFAULT);
	}
	/* S50: the prompt may be written before the login latch is set, so this
	 * does not wait for it. Any write whose bytes contain "ogin" is printed
	 * at once — that is the record that answers where a prompt went — and
	 * after the first such write the window stays bounded. A per-fd table is
	 * printed whenever a descriptor the login conn has not used yet shows up,
	 * so "who does login talk to" is answered even if it never says
	 * "login:".
	 */
	{
		const char *p = (const char *)uml_boot.physmem_base + off;
		unsigned len = (unsigned)a[2];
		static unsigned gw_n, gw_seen;
		static int fd_seen[32];
		static unsigned fd_cnt[32], fd_bytes[32];
		int fd = (int)a[0];

		if (len >= 4 && len < 4096 &&
		    uml_nt_feed_find(p, len, "ogin")) {
			if (gw_n < 200 && (gw_seen != 0 || 1)) {
				gw_n++;
				gw_seen = 1;
				os_info("[gwrite] fd=%d len=%u tail=\"%.32s\"\n",
					fd, len, p + (len > 32 ? len - 32 : 0));
			}
		}
		if (uml_nt_login_chain_seen() && len >= 1 && fd >= 0 &&
		    fd < 32) {
			fd_cnt[fd]++;
			fd_bytes[fd] += len;
			if (!fd_seen[fd]) {
				fd_seen[fd] = 1;
				os_info("[fdtab] new fd=%d count=%u bytes=%u "
					"(login chain write)\n", fd,
					fd_cnt[fd], fd_bytes[fd]);
			}
		}
	}
	nt_console_write((char *)uml_boot.physmem_base + off,
			 (unsigned int)a[2]);
	/* M4.1: the bench markers ride the console path — exact-match
	 * (length-gated) so ordinary writes never pay a memcmp. */
	uml_nt_bench_write_marker((const char *)uml_boot.physmem_base + off,
				  a[2]);
	return a[2];
}

#define UML_NT_MMAP_SPAN_RUNS 64

/* brk(2): the mm owns a pre-reserved, pre-mapped heap run (set up by
 * the exec path — heap_start..heap_end). Multi-run growth: a request
 * past the reservation appends delta run spans covering [old_end,
 * new_end) rather than re-homing the entire [heap_start, new_end)
 * heap. Appending delta runs preserves existing heap views across
 * COW splits (which subdivide [heap_start, old_end) into per-run VMAs)
 * and avoids double-allocating + copying the existing heap on every
 * growth step. */
static unsigned long long sys_brk(struct uml_nt_stub_conn *c,
				  const unsigned long long *a)
{
	struct uml_nt_mm *mm = c->mm;

	if (mm->heap_end == 0) {
		os_info("[syscall] brk: no heap reserved — ENOMEM\n");
		return mm->brk;
	}
	if (a[0] == 0)
		return mm->brk;
	if (a[0] < mm->heap_start) {
		os_info("[syscall] brk 0x%llx below heap start 0x%llx "
			"— kept 0x%llx\n",
			a[0], mm->heap_start, mm->brk);
		return mm->brk;
	}
	if (a[0] > mm->heap_end) {
		unsigned long long old_end = mm->heap_end;
		unsigned long long new_end, cur, clen = 0, chk;
		long long delta_runs;
		int plan_base, plan_left_base, plan_next_base;

		if (uml_nt_vma_find(mm, mm->heap_start) == NULL ||
		    uml_nt_vma_find(mm, old_end - 1) == NULL) {
			os_info("[syscall] brk: heap VMA [0x%llx,0x%llx) "
				"missing — kept 0x%llx\n",
				mm->heap_start, old_end, mm->brk);
			return mm->brk;
		}
		delta_runs = ((a[0] - old_end) +
			      UML_NT_PHYS_RUN_SIZE - 1) / UML_NT_PHYS_RUN_SIZE;
		new_end = old_end +
			(unsigned long long)delta_runs * UML_NT_PHYS_RUN_SIZE;
		for (chk = old_end; chk < new_end;
		     chk += UML_NT_PHYS_RUN_SIZE) {
			if (uml_nt_vma_find(mm, chk) != NULL) {
				os_info("[syscall] brk: [0x%llx,0x%llx) "
					"collides at 0x%llx — kept 0x%llx\n",
					old_end, new_end, chk, mm->brk);
				return mm->brk;
			}
		}

		plan_base = c->plan.n_ops;
		plan_left_base = c->plan_left;
		plan_next_base = c->plan_next;
		for (cur = old_end; cur < new_end; cur += clen) {
			unsigned long long rem_runs =
				(new_end - cur) / UML_NT_PHYS_RUN_SIZE;
			unsigned int want =
				(rem_runs > UML_NT_MMAP_SPAN_RUNS) ?
				UML_NT_MMAP_SPAN_RUNS :
				(unsigned int)rem_runs;
			unsigned long long sp = (unsigned long long)-1LL;

			while (want >= 1) {
				sp = (unsigned long long)
					uml_nt_phys_alloc_span(c->ph,
							       (int)want);
				if ((long long)sp >= 0)
					break;
				if (want == 1)
					break;
				{
					unsigned int p2 = 1;

					while ((p2 << 1) < want)
						p2 <<= 1;
					want = p2;
				}
			}
			if ((long long)sp < 0) {
				os_info("[syscall] brk: span of %llu run(s) "
					"at 0x%llx exhausted — kept 0x%llx\n",
					rem_runs, cur, mm->brk);
				goto rollback_brk;
			}
			clen = (unsigned long long)want *
			       UML_NT_PHYS_RUN_SIZE;
			if (uml_nt_sc_plan_reserve(c, 1) < 0) {
				unsigned long long roff;

				os_info("[syscall] brk: view-swap plan full "
					"at 0x%llx — kept 0x%llx\n",
					cur, mm->brk);
				for (roff = sp; roff < sp + clen;
				     roff += UML_NT_PHYS_RUN_SIZE)
					uml_nt_phys_unref_for(c->ph,
							      (long long)roff,
							      (const void *)0);
				goto rollback_brk;
			}
			if (uml_nt_vma_add_gen(mm, cur, cur + clen, sp,
					       UML_NT_PAGE_READWRITE, 0,
					       (unsigned long long)
					       uml_nt_phys_gen(
						       c->ph,
						       (long long)sp)) < 0) {
				unsigned long long roff;

				os_info("[syscall] brk: VMA add failed at "
					"0x%llx — kept 0x%llx\n",
					cur, mm->brk);
				for (roff = sp; roff < sp + clen;
				     roff += UML_NT_PHYS_RUN_SIZE)
					uml_nt_phys_unref_for(c->ph,
							      (long long)roff,
							      (const void *)0);
				goto rollback_brk;
			}
			uml_nt_sc_plan_add(c, UML_NT_FOP_MAP,
					   UML_NT_PAGE_READWRITE,
					   cur, clen, sp);
		}
		if (0) {
			unsigned long long rb;
rollback_brk:
			for (rb = old_end; rb < cur; ) {
				const struct uml_nt_vma *rv =
					uml_nt_vma_find(mm, rb);
				unsigned long long rlen, roff, roff_end;

				if (rv == NULL || rv->start != rb)
					break;
				rlen = rv->end - rv->start;
				roff = rv->run_off;
				roff_end = roff + rlen;
				uml_nt_vma_del(mm, rb, rb + rlen);
				for (; roff < roff_end;
				     roff += UML_NT_PHYS_RUN_SIZE)
					uml_nt_phys_unref_for(c->ph,
							      (long long)roff,
							      (const void *)0);
				rb += rlen;
			}
			c->plan.n_ops = plan_base;
			c->plan_left = plan_left_base;
			c->plan_next = plan_next_base;
			return mm->brk;
		}
		os_info("[syscall] brk grow: heap [0x%llx,0x%llx) -> "
			"[0x%llx,0x%llx) (+%lld run(s))\n",
			mm->heap_start, old_end, mm->heap_start,
			new_end, delta_runs);
		mm->heap_end = new_end;
	}
	mm->brk = a[0];
	return a[0];
}

/* The c2 file-backed helpers below; sys_mmap's MAP_FIXED branch
 * delegates the inside-a-file-VMA refill to them. */
static int uml_nt_mmap_fill(struct uml_nt_stub_conn *c,
			    unsigned long long map_start,
			    unsigned long long len, struct file *f,
			    unsigned long long off,
			    unsigned long long fsize, int zero);
static long long uml_nt_mmap_sweep(struct uml_nt_stub_conn *c,
				   unsigned long long map_start,
				   unsigned long long len);

/* c3: is [start, end) fully covered by FILE VMAs (fresh chunking
 * makes refills cross chunk boundaries)? *nchunks counts the VMAs
 * hit (a hole or a non-FILE VMA fails it). */
static int uml_nt_mmap_refill_ok(struct uml_nt_mm *mm,
				 unsigned long long start,
				 unsigned long long end, int *nchunks)
{
	unsigned long long cur = start;
	struct uml_nt_vma *v;
	int n = 0;

	while (cur < end) {
		v = uml_nt_vma_find(mm, cur);

		if (v == NULL || v->end <= cur ||
		    !(v->flags & UML_NT_VMA_FILE))
			return 0;
		cur = (end < v->end) ? end : v->end;
		n++;
	}
	*nchunks = n;
	return 1;
}

/* mmap(2), anonymous|private only: fresh runs (zeroed by the D11
 * backend) + a VMA + a MAP op for the stub's address space. MAP_FIXED
 * must land on a FREE range — silently replacing VMAs would need
 * stub-side view surgery (UnmapViewOfFile is whole-view); MAP_FIXED
 * over anything = -ENOMEM loud for now. */
static int lazy_unmap(struct uml_nt_stub_conn *c, unsigned long long start,
		      unsigned long long end);
static unsigned long long lazy_find_free(struct uml_nt_stub_conn *c,
					 unsigned long long len,
					 unsigned long long base,
					 unsigned long long limit);

static unsigned long long sys_mmap(struct uml_nt_stub_conn *c,
				   const unsigned long long *a)
{
	unsigned long long addr = a[0], len = a[1], va;
	unsigned prot, nruns, i;
	long long sp;
	u32 lprot = (u32)a[2];
	u32 flags = (u32)a[3];
	/* fd is an int in the mmap ABI: glibc's -1 arrives as the
	 * zero-extended 0xFFFFFFFF (mov r8d, -1) — Linux reads only
	 * the low 32 bits. */
	long long fd = (long long)(int)(unsigned)a[4];

	if (len == 0)
		return SC_RET(SC_EINVAL);
	if (!(flags & SC_MAP_ANONYMOUS) || fd != -1 || a[5] != 0) {
		os_info("[syscall] mmap: only anon|private for now "
			"(flags=0x%x fd=%lld off=%llu)\n", flags, fd, a[5]);
		return SC_RET(SC_ENOSYS);
	}
	len = (len + UML_NT_PHYS_RUN_SIZE - 1) &
	      ~(UML_NT_PHYS_RUN_SIZE - 1);
	prot = linux_prot_to_nt(lprot);

	/* D28: an explicit MAP_FIXED replace over a deferred file region
	 * drops (full cover) or materializes (partial) it first — the
	 * region is invisible to the VMA replace below. */
	if ((flags & SC_MAP_FIXED) && addr != 0 && len != 0 &&
	    uml_nt_lazy_overlap(c, addr, addr + len)) {
		if (lazy_unmap(c, addr, addr + len) < 0)
			return SC_RET(SC_ENOMEM);
	}

	if (flags & SC_MAP_FIXED) {
		static unsigned long long runs[UML_NT_PHYS_MAX_RUNS];
		unsigned long long req_len = a[1];
		int nfree, i;

		va = addr;
		/* Sub-run MAP_FIXED (page-aligned, inside ONE VMA backed
		 * by a private run): MATERIALIZED since M4 slice 5 —
		 * the musl mallocng brk guard
		 * mmap(brk_base, 4096, PROT_NONE, MAP_FIXED) gets real
		 * NOACCESS pages in the stub view + kernel guard state
		 * (a fault inside one is a real SIGSEGV, never
		 * auto-repaired — vma.h note). A non-NONE sub-run
		 * mapping (the view is already at the VMA prot) kills
		 * the guards under it: Linux lets the new mapping win. */
		if (req_len < UML_NT_PHYS_RUN_SIZE) {
			struct uml_nt_vma *gv = uml_nt_vma_find(c->mm, va);

			if (gv && va + req_len <= gv->end &&
			    !(va & (UML_NT_FAULT_PAGE_SIZE - 1)) &&
			    !((va + req_len) &
			      (UML_NT_FAULT_PAGE_SIZE - 1)) &&
			    uml_nt_phys_refs(c->ph,
					     (long long)(gv->run_off +
							 (va - gv->start))) <= 1) {
				int killed = uml_nt_guard_del_range(c->mm,
								 va,
								 va + req_len);

				if (prot == UML_NT_PAGE_NOACCESS) {
					/* M5.6a root-cause fix: the guard's
					 * NOACCESS view op is reserved
					 * BEFORE the guard state moves —
					 * a dropped op would leave a guard
					 * the guest writes straight
					 * through (fault truth and view
					 * silently diverged). All or
					 * nothing: no op, no guard. */
					if (uml_nt_sc_plan_reserve(c, 1) <
					    0) {
						os_info("[syscall] mmap "
							"MAP_FIXED 0x%llx: "
							"view-swap plan "
							"full — guard "
							"unmaterialized\n",
							va);
					} else if (uml_nt_guard_add(
							c->mm, va,
							va + req_len) < 0)
						os_info("[syscall] mmap "
							"MAP_FIXED 0x%llx: "
							"guard table full — "
							"unmaterialized\n",
							va);
					else
						uml_nt_sc_plan_add(c,
							UML_NT_FOP_PROTECT,
							UML_NT_PAGE_NOACCESS,
							va, req_len, 0);
				}
				os_info("[syscall] mmap MAP_FIXED 0x%llx+%llu "
					"prot=0x%x: sub-run %s (%d guard(s) "
					"cleared)\n", va, req_len, lprot,
					(prot == UML_NT_PAGE_NOACCESS) ?
					"guard placed" : "mapping", killed);
				return va;
			}
		}
		/* Upstream MAP_FIXED REPLACES what is there (unmap the
		 * range, then create). The stub unmaps one whole view
		 * per op, so the replace is only expressible when
		 * every intersecting VMA lies fully inside the range:
		 * queue one UNMAP per removed VMA (the op's map_va
		 * must BE the view base), drop the runs, then map
		 * fresh. A flank overlap = -ENOMEM loud.
		 *
		 * EXCEPTION (M5.4 c2, before the replace machinery):
		 * a MAP_FIXED range fully INSIDE one FILE VMA refills
		 * bytes instead — the loader's per-segment mappings
		 * (and the anon .bss tail: fd == -1 + MAP_ANONYMOUS
		 * arrives here as a ZERO refill) all sit mid-run,
		 * 4K-aligned, where a run cannot be split for a view.
		 * c3: big file mappings are CHUNKED (sys_mmap_file,
		 * span order cap), so the refill may cross several
		 * chunk VMAs — every intersecting VMA must be
		 * file-backed (the chunks tile the span, no holes),
		 * then the fill/sweep walk does the rest per-VMA.
		 * Non-NONE anon sub-run mappings on ANON VMAs keep the
		 * old semantics below (no refill — nothing maps there
		 * twice). */
		{
			int nfile = 0;

			/* The byte range, NOT the run-rounded len — a
			 * round-raised end would stick out of the file
			 * span and fail the walk (glibc's bss tail
			 * rides just under mapend). */
			if (uml_nt_mmap_refill_ok(c->mm, addr,
						  addr + req_len, &nfile)) {
				int killed = uml_nt_guard_del_range(c->mm,
								addr,
								addr +
								req_len);

				if (uml_nt_mmap_fill(c, addr, req_len, NULL,
						     0, 0, 1) < 0)
					return SC_RET(SC_EFAULT);
				if (lprot & SC_PROT_EXEC) {
					long long p = uml_nt_mmap_sweep(c,
							addr, req_len);

					if (p < 0)
						return SC_RET(SC_EFAULT);
				}
				os_info("[syscall] mmap MAP_FIXED 0x%llx+"
					"%llu prot=0x%x: file-VMA refill "
					"(%d chunk(s), %d guard(s) "
					"cleared)\n", addr, req_len, lprot,
					nfile, killed);
				return addr;
			}
		}
		/* Fresh/replace territory — run-aligned only (the VMA
		 * geometry contract). The refill paths above are
		 * byte-ranged and take any 4K-aligned address. */
		if (va & (UML_NT_PHYS_RUN_SIZE - 1)) {
			os_info("[syscall] mmap MAP_FIXED 0x%llx: not "
				"run-aligned\n", va);
			return SC_RET(SC_EINVAL);
		}
		if (uml_nt_vma_span_fits(c->mm, va, va + len) < 0) {
			os_info("[syscall] mmap MAP_FIXED 0x%llx+%llu: "
				"partial VMA overlap — unsupported\n",
				va, len);
			return SC_RET(SC_ENOMEM);
		}
		nfree = uml_nt_vma_span_runs(c->mm, va, va + len, runs,
					     UML_NT_PHYS_MAX_RUNS);
		if (nfree < 0)
			return SC_RET(SC_ENOMEM);
		if (nfree > 0) {
			/* M5.6a root-cause fix: all-or-nothing — the
			 * replace's whole op set (one UNMAP per removed
			 * VMA + the fresh MAP below) is reserved BEFORE
			 * the table moves. A dropped op here strands the
			 * stub's view on a dropped, recycled run (the
			 * K3 uaccess-fixup precedent, 37137513174).
			 * Refusal is Linux-shaped (-ENOMEM, loud). */
			int nvict = 0;

			for (i = 0; i < c->mm->nvma; i++) {
				unsigned long long s =
					c->mm->vma[i].start;
				unsigned long long e = c->mm->vma[i].end;

				if (s < va + len && e > va)
					nvict++;
			}
			if (uml_nt_sc_plan_reserve(c, nvict + 1) < 0) {
				os_info("[syscall] mmap MAP_FIXED "
					"0x%llx+%llu: view-swap plan "
					"full (%d op(s) needed) — "
					"ENOMEM\n", va, len, nvict + 1);
				return SC_RET(SC_ENOMEM);
			}
			for (i = 0; i < c->mm->nvma; i++) {
				unsigned long long s = c->mm->vma[i].start;
				unsigned long long e = c->mm->vma[i].end;

				if (s >= va + len || e <= va)
					continue;
				if (uml_nt_sc_plan_add(c, UML_NT_FOP_UNMAP,
						       0, s, e - s, 0) < 0) {
					/* Cannot happen (reserved above):
					 * the invariant is the fix's
					 * core — never silent. */
					os_info("[viewswap] replace UNMAP "
						"dropped post-reserve — "
						"INVARIANT BROKEN (pid "
						"%lu)\n",
						(unsigned long)c->pid);
					break;
				}
			}
			uml_nt_vma_del(c->mm, va, va + len);
			for (i = 0; i < nfree; i++)
				uml_nt_phys_unref_for(c->ph,
						      (long long)runs[i], c);
		}
	} else {
		va = lazy_find_free(c, len, UML_NT_SYSCALLS_BASE,
				    UML_NT_SYSCALLS_BASE +
				    uml_boot.physmem_size);
		if (va == 0)
			return SC_RET(SC_ENOMEM);
	}
	nruns = (unsigned)(len / UML_NT_PHYS_RUN_SIZE);
	if (nruns > UML_NT_MMAP_SPAN_RUNS) {
		os_info("[syscall] mmap 0x%llx+%llu: span of %u run(s) "
			"failed\n", va, len, nruns);
		return SC_RET(SC_ENOMEM);
	}
	{
		unsigned long long cur, clen = 0, first_sp = 0, first_clen = 0;
		int plan_base = c->plan.n_ops;
		int plan_left_base = c->plan_left;
		int plan_next_base = c->plan_next;

		for (cur = va; cur < va + len; cur += clen) {
			unsigned long long rem_runs =
				(va + len - cur) / UML_NT_PHYS_RUN_SIZE;
			unsigned int want = (unsigned int)rem_runs;

			sp = -1;
			while (want >= 1) {
				sp = uml_nt_phys_alloc_span(c->ph, (int)want);
				if (sp >= 0)
					break;
				if (want == 1)
					break;
				{
					unsigned int p2 = 1;

					while ((p2 << 1) < want)
						p2 <<= 1;
					want = p2;
				}
			}
			if (sp < 0) {
				os_info("[syscall] mmap 0x%llx+%llu: span of "
					"%llu run(s) at 0x%llx failed\n",
					va, len, rem_runs, cur);
				goto rollback_anon;
			}
			clen = (unsigned long long)want *
			       UML_NT_PHYS_RUN_SIZE;
			if (cur == va) {
				first_sp = (unsigned long long)sp;
				first_clen = clen;
			}
			if (uml_nt_sc_plan_reserve(c, 1) < 0) {
				os_info("[syscall] mmap 0x%llx+%llu: "
					"view-swap plan full — ENOMEM\n",
					va, len);
				for (i = 0; i < want; i++)
					uml_nt_phys_unref_for(c->ph, sp +
							      (long long)i *
							      UML_NT_PHYS_RUN_SIZE,
							      (const void *)0);
				goto rollback_anon;
			}
			if (uml_nt_vma_add_gen(c->mm, cur, cur + clen,
					       (unsigned long long)sp,
					       prot, 0,
					       (unsigned long long)
					       uml_nt_phys_gen(
						       c->ph,
						       (long long)sp)) < 0) {
				for (i = 0; i < want; i++)
					uml_nt_phys_unref_for(c->ph, sp +
							      (long long)i *
							      UML_NT_PHYS_RUN_SIZE,
							      (const void *)0);
				goto rollback_anon;
			}
			uml_nt_sc_plan_add(c, UML_NT_FOP_MAP, prot, cur, clen,
					   (unsigned long long)sp);
		}
		if (0) {
			unsigned long long rb;
rollback_anon:
			for (rb = va; rb < cur; ) {
				const struct uml_nt_vma *rv =
					uml_nt_vma_find(c->mm, rb);
				unsigned long long rlen, roff, roff_end;

				if (rv == NULL || rv->start != rb)
					break;
				rlen = rv->end - rv->start;
				roff = rv->run_off;
				roff_end = roff + rlen;
				uml_nt_vma_del(c->mm, rb, rb + rlen);
				for (; roff < roff_end;
				     roff += UML_NT_PHYS_RUN_SIZE)
					uml_nt_phys_unref_for(c->ph,
							      (long long)roff,
							      (const void *)0);
				rb += rlen;
			}
			c->plan.n_ops = plan_base;
			c->plan_left = plan_left_base;
			c->plan_next = plan_next_base;
			return SC_RET(SC_ENOMEM);
		}
		os_info("[syscall] mmap 0x%llx+%llu prot=0x%x flags=0x%x "
			"-> off=0x%llx%s\n", va, len, lprot, flags,
			first_sp,
			(flags & SC_MAP_FIXED) ? " FIXED" : "");
		/* [cowtrap] alloc-side arm: the first WRITE into a multi-run
		 * anon span names the poison-writer (report 106). */
		if (first_clen >= 2 * UML_NT_PHYS_RUN_SIZE)
			uml_nt_cowtrap_arm_alloc(c, va, first_clen, first_sp);
	}
	return va;
}

/* ---- M5.4 c2 (D20): file-backed mmap — the dynamic-loader path ----
 *
/* D21 span-cap (archive 066): alloc_pages refuses order >
 * MAX_PAGE_ORDER (10 -> 4MB = 64 runs). Max runs one fresh chunk may
 * span is 64 (4 MiB, order 10); sys_mmap_file always picks the largest
 * power-of-2 run count <= rem_runs (so runs_order never over-allocates
 * tail runs) and steps down (want >>= 1 down to 1 run) if high-order
 * buddy blocks are fragmented. */

/* ld.so maps every shared library through here: ONE span mapping
 * (first segment's prot, no MAP_FIXED — the kernel picks the base),
 * then one MAP_FIXED mapping per remaining segment (4K-aligned,
 * mid-run), then anon MAP_FIXED for the .bss tail. Model (vma.h
 * UML_NT_VMA_FILE note): the run is the backing unit (one view per
 * VMA), CONTENT is byte-ranged — each mapping refills exactly the VA
 * bytes it owns (file bytes, EOF-clamped, zeros beyond; the anon bss
 * mapping zeroes). File VMAs carry the view prot RWX (union-
 * privileged — segments arrive one per PT_LOAD and per-run prot
 * state buys nothing boot-critical). MAP_FIXED over a file VMA
 * REFILLS bytes instead of replacing VMAs (a run cannot be split
 * for view surgery).
 *
 * Every mapping whose prot carries EXEC sweeps its syscalls to ud2
 * at FIRST map (D20 (a) — the mmap twin of binfmt.c's load-time
 * uml_nt_patch_image): an unpatched guest `syscall` would be a REAL
 * host syscall inside the stub. Re-sweeps are idempotent (0F 05 is
 * gone after the first pass).
 *
 * COW scope note: the refill writes physmem directly — correct for
 * the loader (fresh runs, refs == 1, pre-fork). dlopen-after-fork
 * would need the uaccess-style COW surgery first (loud log, later
 * slice). */

int uml_nt_img_conn_is(void *conn);	/* S550 */
int uml_nt_death_p(void);		/* S554 */

/* scan_patch.c (binfmt.c re-declares the same way — no shared header
 * yet); the mark scratch must be >= len bytes. */
unsigned long uml_nt_patch_syscalls(void *buf, unsigned long len,
				    unsigned long entry_off, void *mark);
/* S536: the sweep names what it walks, and gets the physmem section's real
 * span as its absolute bound (never a VMA class). */
void uml_nt_scan_ctx(unsigned long long guest, unsigned long long run_start,
		     unsigned long long run_end, int file, int pid,
		     unsigned long long caller, unsigned long long sec_lo,
		     unsigned long long sec_hi);

/* Shared read-only / executable file-run cache (M5.6a):
 * Dynamic libraries (libc, libsystemd-shared, libcrypto, libgcrypt, ...)
 * and read-only data files (LC_COLLATE, hwdb.bin, ld.so.cache) are
 * mapped MAP_PRIVATE by every daemon and generator. For ELF shared
 * libraries, all 64 KiB runs strictly before the first PF_W PT_LOAD
 * segment (.data.rel.ro / .got / .data / .bss) are 100% read-only or
 * executable; for non-ELF PROT_READ mappings at offset 0, all runs are
 * read-only. Caching those read-only prefix runs across processes and
 * mapping them as UML_NT_PAGE_EXECUTE_READ (non-writable) avoids
 * duplicating ~18 MiB of physical runs per process while keeping the
 * writable .data/.bss tail runs private per process. */
#define UML_NT_FCACHE_MAX    64
#define UML_NT_FCACHE_CHUNKS 32
/* M5.6a: bounded-cache policy — the fcache exists to dedup
 * shared-library TEXT. A non-ELF file passes inspect_ro_prefix with
 * ro_runs == its whole span, so journald's grown journal (12.4 MiB
 * mapped PROT_READ, referee 39950787337) would pin ~200 runs behind
 * the reclaim loop's mapped-probe exemption: un-reclaimable while
 * mapped, and its 64-slot entry evicts real libraries. Files over
 * the cap map as plain private copies (freed at unmap/exit). 96
 * runs = 6 MiB covers every boot library (libcrypto.so.3 = 76). */
#define UML_NT_FCACHE_MAX_FILE_RUNS 96

struct uml_nt_fcache_chunk {
	unsigned long long run_off;
	unsigned int nruns;
};

struct uml_nt_fcache_entry {
	int used;
	const void *sb;
	unsigned long ino;
	unsigned long long fsize;
	long long mtime_sec;
	long mtime_nsec;
	unsigned int ro_runs;
	unsigned int nchunks;
	unsigned long long last_use;
	struct uml_nt_fcache_chunk chunks[UML_NT_FCACHE_CHUNKS];
};

static struct uml_nt_fcache_entry g_fcache[UML_NT_FCACHE_MAX];
static struct uml_nt_phys *g_fcache_ph;
static unsigned long long g_fcache_tick;
/* D20 sweep bookkeeping — M5.6a (referee 40197441363): a plain bit is
 * a lie once the content changes underneath it. Runs are SHARED (the
 * read-only file cache) and a later file fill memcpy's pristine bytes
 * over a patched run, restoring the guest's 0f 05 — which is a REAL
 * host syscall, i.e. a silent death with no dispatch and no record.
 * Record the generation the sweep patched instead of a bit, so any
 * re-created content re-arms the patch by construction. */
static unsigned long long fcache_run_swept_gen[UML_NT_PHYS_MAX_RUNS];

static int run_already_swept(struct uml_nt_stub_conn *c,
			     unsigned long long off, int exec_vma)
{
	unsigned int i = (unsigned int)(off / UML_NT_PHYS_RUN_SIZE);
	unsigned long long g;

	if (i >= UML_NT_PHYS_MAX_RUNS)
		return 0;
	g = (unsigned long long)uml_nt_phys_gen(c->ph, (long long)off);
	return !uml_nt_sweep_needed(exec_vma, fcache_run_swept_gen[i], g);
}

/* Shelley 209: the death scan needs the same verdict the sweeper would use. */
int uml_nt_run_is_swept(struct uml_nt_stub_conn *c, unsigned long long off,
			int exec_vma)
{
	return run_already_swept(c, off, exec_vma);
}

static void run_mark_swept(struct uml_nt_stub_conn *c,
			   unsigned long long off, int exec_vma)
{
	unsigned int i = (unsigned int)(off / UML_NT_PHYS_RUN_SIZE);

	if (i >= UML_NT_PHYS_MAX_RUNS)
		return;
	fcache_run_swept_gen[i] = exec_vma ?
		(unsigned long long)uml_nt_phys_gen(c->ph, (long long)off) : 0;
}

/* content was rewritten under the patch: forget, never carry the lie */
static void run_forget_swept(unsigned long long off, unsigned long long len)
{
	unsigned long long ro;

	for (ro = off & ~(unsigned long long)(UML_NT_PHYS_RUN_SIZE - 1);
	     ro < off + len; ro += UML_NT_PHYS_RUN_SIZE) {
		unsigned int i = (unsigned int)(ro / UML_NT_PHYS_RUN_SIZE);

		if (i < UML_NT_PHYS_MAX_RUNS)
			fcache_run_swept_gen[i] = 0;
	}
}

struct uml_nt_elf64_ehdr {
	unsigned char e_ident[16];
	u16 e_type;
	u16 e_machine;
	u32 e_version;
	u64 e_entry;
	u64 e_phoff;
	u64 e_shoff;
	u32 e_flags;
	u16 e_ehsize;
	u16 e_phentsize;
	u16 e_phnum;
	u16 e_shentsize;
	u16 e_shnum;
	u16 e_shstrndx;
};

struct uml_nt_elf64_phdr {
	u32 p_type;
	u32 p_flags;
	u64 p_offset;
	u64 p_vaddr;
	u64 p_paddr;
	u64 p_filesz;
	u64 p_memsz;
	u64 p_align;
};

static unsigned int uml_nt_inspect_ro_prefix(struct file *f,
					     unsigned long long fsize,
					     unsigned long long slen)
{
	static struct uml_nt_elf64_phdr phs[32];
	struct uml_nt_elf64_ehdr eh;
	unsigned int total_runs = (unsigned int)(slen / UML_NT_PHYS_RUN_SIZE);
	unsigned int ro_runs, i;
	unsigned long long min_rw, ro_bytes;
	int seen_load = 0;
	loff_t pos = 0;

	if (f == NULL || fsize == 0 || total_runs == 0)
		return 0;
	if (fsize < sizeof(eh) ||
	    kernel_read(f, &eh, sizeof(eh), &pos) != (ssize_t)sizeof(eh))
		return total_runs;
	if (eh.e_ident[0] != 0x7f || eh.e_ident[1] != 'E' ||
	    eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F')
		return total_runs;
	if (eh.e_ident[4] != 2 ||
	    eh.e_phentsize != sizeof(struct uml_nt_elf64_phdr) ||
	    eh.e_phnum == 0 || eh.e_phnum > 32)
		return 0;
	if (eh.e_phoff + (unsigned long long)eh.e_phnum *
	    sizeof(struct uml_nt_elf64_phdr) > fsize)
		return 0;
	pos = (loff_t)eh.e_phoff;
	if (kernel_read(f, phs,
			(size_t)eh.e_phnum * sizeof(struct uml_nt_elf64_phdr),
			&pos) !=
	    (ssize_t)((size_t)eh.e_phnum * sizeof(struct uml_nt_elf64_phdr)))
		return 0;

	min_rw = slen;
	for (i = 0; i < eh.e_phnum; i++) {
		if (phs[i].p_type != 1)
			continue;
		if (!seen_load) {
			if ((phs[i].p_vaddr & ~(UML_NT_PHYS_RUN_SIZE - 1)) != 0)
				return 0;
			seen_load = 1;
		}
		if ((phs[i].p_flags & 2) && phs[i].p_vaddr < min_rw)
			min_rw = phs[i].p_vaddr;
	}
	if (!seen_load)
		return 0;
	ro_runs = (unsigned int)(min_rw / UML_NT_PHYS_RUN_SIZE);
	if (ro_runs > total_runs)
		ro_runs = total_runs;
	if (ro_runs == 0)
		return 0;
	ro_bytes = (unsigned long long)ro_runs * UML_NT_PHYS_RUN_SIZE;
	for (i = 0; i < eh.e_phnum; i++) {
		if (phs[i].p_type != 1 || phs[i].p_vaddr >= ro_bytes)
			continue;
		if (phs[i].p_flags & 2)
			return 0;
		if (phs[i].p_vaddr != phs[i].p_offset ||
		    phs[i].p_filesz != phs[i].p_memsz)
			return 0;
		if (phs[i].p_flags & 1) {
			unsigned long long ex_end =
				(phs[i].p_vaddr + phs[i].p_filesz +
				 UML_NT_FAULT_PAGE_SIZE - 1) &
				~(UML_NT_FAULT_PAGE_SIZE - 1);

			if (ex_end > ro_bytes)
				return 0;
		}
	}
	return ro_runs;
}

static int current_pid_for_log(void)
{
	return uml_nt_sig_task_pid();
}

int uml_nt_fcache_reclaim_one(void)
{
	struct uml_nt_phys *ph = g_fcache_ph;
	int best = -1;
	unsigned long long best_use = ~0ULL;
	int i;

	if (ph == NULL)
		return 0;
	for (i = 0; i < UML_NT_FCACHE_MAX; i++) {
		struct uml_nt_fcache_entry *e = &g_fcache[i];
		unsigned int k, r;
		int busy = 0;

		if (!e->used)
			continue;
		for (k = 0; k < e->nchunks && !busy; k++) {
			unsigned long long sp = e->chunks[k].run_off;
			unsigned int nruns = e->chunks[k].nruns;

			for (r = 0; r < nruns; r++) {
				long long roff = (long long)(sp +
					(unsigned long long)r *
					UML_NT_PHYS_RUN_SIZE);

				if (uml_nt_phys_refs(ph, roff) != 1) {
					busy = 1;
					break;
				}
			}
			if (!busy &&
			    uml_nt_phys_mapped_probe !=
			    (uml_nt_phys_mapped_fn)0 &&
			    uml_nt_phys_mapped_probe((long long)sp,
						     (int)nruns) != 0)
				busy = 1;
		}
		if (!busy && e->last_use < best_use) {
			best_use = e->last_use;
			best = i;
		}
	}
	if (best < 0)
		return 0;
	{
		struct uml_nt_fcache_entry *e = &g_fcache[best];
		unsigned int k, r;
		static int reclaim_n;

		if (reclaim_n++ < 16) {
			os_info("[fcache-reclaim] ino=%lu fsize=%llu ro_runs=%u "
				"pid=%d — reclaiming a chunk (refs==1 and "
				"unmapped)\n", e->ino, e->fsize, e->ro_runs,
				(int)current_pid_for_log());
			for (k = 0; k < e->nchunks && reclaim_n < 16; k++)
				os_info("[fcache-reclaim]   chunk[%u] run=0x%llx "
					"nruns=%u refs=%d\n", k,
					e->chunks[k].run_off,
					e->chunks[k].nruns,
					uml_nt_phys_refs(ph, (long long)
						e->chunks[k].run_off));
		}
		e->used = 0;
		for (k = 0; k < e->nchunks; k++) {
			unsigned long long sp = e->chunks[k].run_off;
			unsigned int nruns = e->chunks[k].nruns;

			for (r = 0; r < nruns; r++) {
				unsigned int r_idx = (unsigned int)
					(sp / UML_NT_PHYS_RUN_SIZE) + r;

				if (r_idx < UML_NT_PHYS_MAX_RUNS)
					fcache_run_swept_gen[r_idx] = 0;
				uml_nt_phys_unref_for(ph,
					(long long)(sp +
					(unsigned long long)r *
					UML_NT_PHYS_RUN_SIZE),
					(const void *)0);
			}
		}
	}
	return 1;
}

void uml_nt_fcache_stats(int *entries, int *runs)
{
	int i, ne = 0, nr = 0;

	for (i = 0; i < UML_NT_FCACHE_MAX; i++) {
		if (!g_fcache[i].used)
			continue;
		ne++;
		nr += (int)g_fcache[i].ro_runs;
	}
	*entries = ne;
	*runs = nr;
}

/* S564i: the overlap CHECK is never budgeted (D39): a new cache chunk that lands
 * inside another live chunk, or inside a live conn's mapping, prints ALWAYS.
 * The info line is sampled instead. */
void uml_nt_fcache_overlap_check(unsigned long long off, int nruns,
				 unsigned long ino);

static struct uml_nt_fcache_entry *uml_nt_fcache_get(
	struct uml_nt_stub_conn *c, struct file *f,
	unsigned long long fsize, unsigned int ro_runs)
{
	struct inode *inode = file_inode(f);
	const void *sb = inode->i_sb;
	unsigned long ino = inode->i_ino;
	long long mtime_sec = inode_get_mtime_sec(inode);
	long mtime_nsec = inode_get_mtime_nsec(inode);
	struct uml_nt_fcache_entry *e = NULL;
	unsigned int rem, k, r;
	unsigned long long foff = 0;
	int i, slot = -1;

	g_fcache_ph = c->ph;
	for (i = 0; i < UML_NT_FCACHE_MAX; i++) {
		if (!g_fcache[i].used) {
			if (slot < 0)
				slot = i;
			continue;
		}
		if (g_fcache[i].sb == sb &&
		    g_fcache[i].ino == ino &&
		    g_fcache[i].fsize == fsize &&
		    g_fcache[i].mtime_sec == mtime_sec &&
		    g_fcache[i].mtime_nsec == mtime_nsec &&
		    g_fcache[i].ro_runs == ro_runs) {
			static int hit_n;

			g_fcache[i].last_use = ++g_fcache_tick;
			/* S564e (b): a HIT is the moment two processes start
			 * sharing one chunk — name the key so a cross-file hit
			 * (ino reuse) can be told from a legitimate one. */
			if (hit_n++ < 16)
				os_info("[fcache-key] hit ino=%lu fsize=%llu "
					"sb=%px ro_runs=%u pid=%d\n",
					ino, fsize, sb, ro_runs, (int)c->pid);
			return &g_fcache[i];
		}
	}
	if (slot < 0) {
		if (uml_nt_fcache_reclaim_one() > 0) {
			for (i = 0; i < UML_NT_FCACHE_MAX; i++) {
				if (!g_fcache[i].used) {
					slot = i;
					break;
				}
			}
		}
		if (slot < 0)
			return NULL;
	}

	e = &g_fcache[slot];
	e->used = 0;
	e->nchunks = 0;
	rem = ro_runs;
	while (rem > 0) {
		unsigned int want = (rem > UML_NT_MMAP_SPAN_RUNS) ?
				    UML_NT_MMAP_SPAN_RUNS : rem;
		long long sp = -1;
		unsigned long long clen;

		if (e->nchunks >= UML_NT_FCACHE_CHUNKS)
			goto fail_fcache;
		while (want >= 1) {
			sp = uml_nt_phys_alloc_span(c->ph, (int)want);
			if (sp >= 0 || want == 1)
				break;
			{
				unsigned int p2 = 1;

				while ((p2 << 1) < want)
					p2 <<= 1;
				want = p2;
			}
		}
		if (sp < 0)
			goto fail_fcache;
		e->chunks[e->nchunks].run_off = (unsigned long long)sp;
		e->chunks[e->nchunks].nruns = want;
		e->nchunks++;
		/* D39: this chunk against every other live chunk and every live
		 * VMA — unbudgeted, because "two caches sharing runs" is the
		 * question the dying page asks. */
		uml_nt_fcache_overlap_check((unsigned long long)sp, (int)want,
					    ino);
		for (r = 0; r < want; r++) {
			unsigned int r_idx =
				(unsigned int)((unsigned long long)sp /
					       UML_NT_PHYS_RUN_SIZE) + r;

			if (r_idx < UML_NT_PHYS_MAX_RUNS)
				fcache_run_swept_gen[r_idx] = 0;
		}
		clen = (unsigned long long)want * UML_NT_PHYS_RUN_SIZE;
		memset((char *)uml_boot.physmem_base + sp, 0, clen);
		if (foff < fsize) {
			unsigned long long avail = fsize - foff;
			unsigned long long n = (clen < avail) ? clen : avail;
			loff_t pos = (loff_t)foff;

			if (kernel_read(f, (char *)uml_boot.physmem_base + sp,
					n, &pos) != (ssize_t)n)
				goto fail_fcache;
		}
		foff += clen;
		rem -= want;
	}
	e->sb = sb;
	e->ino = ino;
	e->fsize = fsize;
	e->mtime_sec = mtime_sec;
	e->mtime_nsec = mtime_nsec;
	e->ro_runs = ro_runs;
	e->last_use = ++g_fcache_tick;
	e->used = 1;
	/* S564e (b): WHAT A CACHE CHUNK CLAIMS, as numbers — ino, file size,
	 * ro_runs and each chunk's run span and length. `ro_runs*64K <= fsize`
	 * is the property that rules out a memset past the file (measured: libc
	 * 28*64K=0x1c0000 <= 0x1d5458, libmount 6*64K=0x60000 <= 0x63a80,
	 * libblkid 5*64K=0x50000 <= 0x56c00). */
	{
		/* S564i: chunk_n was ONE counter for "entries" and "lines", so 16
		 * entries at 1 header + n chunk-lines exhausted it by line 1,018 of
		 * a 67k-line run — every later cache chunk was invisible, and
		 * "16 chunks, no overlap" was read as a measurement. Sampled info,
		 * and the overlap ALARM (above) never sampled. */
		static unsigned entry_n, line_n;

		if ((++entry_n & 63u) == 1 && line_n < 64) {
			os_info("[fcache-chunk] n=%u pid=%d ino=%lu fsize=%llu "
				"ro_runs=%u ro_bytes=0x%llx nchunks=%u\n",
				entry_n, (int)c->pid, ino, fsize, ro_runs,
				(unsigned long long)ro_runs *
				UML_NT_PHYS_RUN_SIZE, e->nchunks);
			line_n++;
			for (k = 0; k < e->nchunks && line_n < 64; k++, line_n++)
				os_info("[fcache-chunk]   chunk[%u] run=0x%llx "
					"nruns=%u clen=0x%llx\n", k,
					e->chunks[k].run_off,
					e->chunks[k].nruns,
					(unsigned long long)
					e->chunks[k].nruns *
					UML_NT_PHYS_RUN_SIZE);
		}
	}
	return e;

fail_fcache:
	for (k = 0; k < e->nchunks; k++) {
		unsigned long long sp = e->chunks[k].run_off;
		unsigned int nruns = e->chunks[k].nruns;

		for (r = 0; r < nruns; r++)
			uml_nt_phys_unref_for(c->ph,
				(long long)(sp + (unsigned long long)r *
					    UML_NT_PHYS_RUN_SIZE),
				(const void *)0);
	}
	e->nchunks = 0;
	return NULL;
}

/* File bytes at `off` → [map_start, map_start+len), zeros beyond EOF
 * (everywhere for the anon bss refill). Walks per-VMA pieces — the
 * range may cross VMAs (each segment mapping does); each piece lands
 * at ITS VMA's run offset. */
static int kcopy_budget = 24;

static int uml_nt_mmap_fill(struct uml_nt_stub_conn *c,
			    unsigned long long map_start,
			    unsigned long long len, struct file *f,
			    unsigned long long off,
			    unsigned long long fsize, int zero)
{
	unsigned long long cur = map_start, end = map_start + len;

	while (cur < end) {
		struct uml_nt_vma *v = uml_nt_vma_find(c->mm, cur);
		unsigned long long piece, dst, want, avail, n;
		loff_t pos;

		if (v == NULL || v->end <= cur) {
			os_info("[syscall] mmap fill 0x%llx: unmapped "
				"mid-range\n", cur);
			return -1;
		}
		piece = (end < v->end) ? end : v->end;
		if (!uml_nt_prot_writable(v->prot)) {
			cur = piece;
			continue;
		}
		dst = v->run_off + (cur - v->start);
		/* S564e (b): CROSS-FILE ALIAS WITNESS. 564e proved the dying page
		 * holds libmount[0x53000] at a VA inside pid 6580's libc VMA, and
		 * that another process (7072) refilled the same run with libblkid.
		 * If a run being filled also belongs to an fcache chunk of a
		 * DIFFERENT inode, that is the alias, as a line: who, which ino,
		 * which run. */
		{
			static int alias_n;
			unsigned long long dro = dst &
				~(unsigned long long)(UML_NT_PHYS_RUN_SIZE - 1);
			int fi;

			for (fi = 0; fi < UML_NT_FCACHE_MAX; fi++) {
				struct uml_nt_fcache_entry *fe = &g_fcache[fi];
				unsigned int fk;

				if (!fe->used)
					continue;
				for (fk = 0; fk < fe->nchunks; fk++) {
					unsigned long long clo =
						fe->chunks[fk].run_off;
					unsigned long long chi = clo +
						(unsigned long long)
						fe->chunks[fk].nruns *
						UML_NT_PHYS_RUN_SIZE;

					if (dro < clo || dro >= chi)
						continue;
					if (alias_n++ < 16)
						os_info("[fcache-alias] pid=%d "
							"fills run=0x%llx "
							"off=0x%llx but that run "
							"is fcache chunk %d of "
							"ino=%lu (fsize=%llu) "
							"— two files one run\n",
							(int)c->pid, dro,
							(unsigned long long)off,
							fi, fe->ino,
							fe->fsize);
				}
			}
		}
		/* Shelley 161: never write into a run with a second
		 * claimer. Re-home this run into a private one, leave the
		 * siblings on the old backing, and remap the piece so the
		 * stub sees the new run. */
		if (uml_nt_fill_needs_rehome(
			    uml_nt_prot_execable(v->prot),
			    (int)uml_nt_phys_refs(c->ph, (long long)dst))) {
			unsigned long long run_va =
				cur & ~(unsigned long long)
				(UML_NT_PHYS_RUN_SIZE - 1);
			long long nr = uml_nt_phys_alloc(c->ph);

			if (nr < 0)
				return -1;
			if (uml_nt_vma_cow_split(c->mm, c->ph, v, run_va,
						 (unsigned long long)nr) < 0) {
				uml_nt_phys_unref(c->ph, nr);
				return -1;
			}
			v = uml_nt_vma_find(c->mm, cur);
			if (v == NULL) {
				uml_nt_phys_unref(c->ph, nr);
				return -1;
			}
			dst = v->run_off + (cur - v->start);
			if (uml_nt_sc_plan_add(c, UML_NT_FOP_MAP, v->prot,
					       run_va, UML_NT_PHYS_RUN_SIZE,
					       dst) < 0)
				return -1;
			os_info("[fill-rehome] va=0x%llx run=0x%llx -> "
				"0x%llx (run was shared: never write "
				"another conn's bytes)\n",
				cur, v->run_off, dst);
		}
		/* KCOPY WITNESS (M5.6a, referees 37089977192 +
		 * 37091284391 decode): the [tctrip] negative witness
		 * PROVED the poison writer never faults — it writes
		 * physmem DIRECTLY, bypassing the stub view and every
		 * funnel. This fill IS such a writer: kernel_read/
		 * memset pour file bytes (the "SYSTEMD_" text class =
		 * unit-file/lib bytes) straight into a VMA's run, and
		 * the comment above already flagged post-fork fills as
		 * needing COW surgery "later slice". A fill whose
		 * dest rides an early-heap VA window, or any run still
		 * COW-shared (refs > 1 — the sibling maps these bytes
		 * too), = the stomper named. Log-only: one run names
		 * the site. */
		if (kcopy_budget > 0 && c->mm != NULL &&
		    c->mm->heap_start != 0) {
			unsigned long long drs = dst &
				~(unsigned long long)
				(UML_NT_PHYS_RUN_SIZE - 1);

			if ((cur >= c->mm->heap_start - 0x10000 &&
			     cur < c->mm->heap_start + 0x20000) ||
			    uml_nt_phys_refs(c->ph, (long long)drs) > 1) {
				kcopy_budget--;
				os_info("[kcopy] fill dest va=0x%llx "
					"len=%llu dst_off=0x%llx run="
					"0x%llx refs=%d %s vma="
					"[0x%llx,0x%llx) zero=%d heap="
					"[0x%llx,0x%llx)\n",
					cur, piece - cur, dst, drs,
					uml_nt_phys_refs(c->ph,
							 (long long)drs),
					zero ? "anon" : "file", v->start,
					v->end, zero, c->mm->heap_start,
					c->mm->heap_end);
			}
		}
		/* WRITER-HUNT (M5.6a): a fill piece that would leave
		 * the VMA's allocated span (cross-block / dead run) is
		 * the direct-write heap-trasher caught red-handed —
		 * refuse the write, fail the mapping loud. */
		if (uml_nt_phys_block_check(c->ph, (long long)dst,
					    piece - cur) < 0) {
			os_info("[fillguard] mmap_fill 0x%llx+%llu: dst "
				"off=0x%llx leaves the block (vma "
				"[0x%llx,0x%llx) off=0x%llx) — refused\n",
				cur, piece - cur, dst, v->start, v->end,
				v->run_off);
			return -1;
		}
		/* 098 δ ledger for the fill itself (referee 37121882179
		 * decode): every bulk kernel-direct writer must appear
		 * in the [cowwatch] kernel-write census — the fill was
		 * the last one missing. A fill touching a cowwatch-armed
		 * run (arm-on-fire heap runs included) now names itself;
		 * census silence on a poisoned armed run then EXCLUDES
		 * the fill class too. Log-only.
		 * K6 [flatwr]: capture the (run, gen) at the piece
		 * translate — the memset and the (blocking) file read
		 * below are the writes, the compare after them proves
		 * they landed in the same backing the table still owns. */
		{
			unsigned long long fg = (unsigned long long)
				uml_nt_phys_gen(c->ph, (long long)dst);

			uml_nt_cowwatch_touch(dst, piece - cur,
					      "mmap-fill");
			memset((char *)uml_boot.physmem_base + dst, 0,
			       piece - cur);
			if (!zero && f != NULL) {
				want = off + (cur - map_start);
				/* S524: THE EAGER FILL'S OFFSET, as a verdict. The
				 * expected file offset for this VA is
				 *     off + (va - map_start)
				 * and nothing else — not 0 (522's lazy bug), not
				 * (va - run_start). Eight pages per new mapping
				 * say whether the read used it. */
				{
					static int eager_n;
					unsigned long long expect =
						off + (cur - map_start);

					if (eager_n < 8) {
						eager_n++;
						os_info("[eager] va=0x%llx "
							"read_off=0x%llx "
							"expect=0x%llx "
							"verdict=%s\n", cur,
							want, expect,
							want == expect ? "OK" :
							"WRONG");
					}
				}
				avail = (want < fsize) ? fsize - want : 0;
				n = (piece - cur < avail) ? piece - cur
							  : avail;
				if (n > 0) {
					pos = (loff_t)want;
					if (kernel_read(f,
						(char *)uml_boot.physmem_base
							+ dst,
						n, &pos) != (ssize_t)n) {
						os_info("[syscall] mmap fill "
							"0x%llx: short "
							"read\n", cur);
						return -1;
					}
				}
			}
			uml_nt_flatwr_check(c,
				UML_NT_FLATWR_SITE_MMAP_FILL, cur,
				piece - cur, dst, fg, (long long)dst);
			/* D20 re-arm (M5.6a, referee 40197441363): the
			 * bytes we just wrote came from the FILE, not from
			 * a patched run — any earlier sweep of this run is
			 * void. Forget the mark, and if this VMA is code,
			 * patch the piece NOW: an unpatched guest syscall
			 * is a real host syscall and a silent death. */
			run_forget_swept(dst, piece - cur);
			if (uml_nt_prot_execable(v->prot)) {
				unsigned long long ro;
				unsigned long long np;

				uml_nt_scan_ctx(cur, v->start, v->end,
						(v->flags & UML_NT_VMA_FILE) != 0,
						(int)c->pid,
						(unsigned long long)(uintptr_t)
						__builtin_return_address(0),
						(unsigned long long)uml_boot.physmem_base,
						(unsigned long long)uml_boot.physmem_base +
						uml_boot.physmem_size);
				np = uml_nt_patch_syscalls(
					(char *)uml_boot.physmem_base + dst,
					piece - cur, 0, NULL);
				for (ro = dst &
					 ~(unsigned long long)
					 (UML_NT_PHYS_RUN_SIZE - 1);
				     ro < dst + (piece - cur);
				     ro += UML_NT_PHYS_RUN_SIZE)
					run_mark_swept(c, ro, 1);
				if (np > 0)
					os_info("[d20-repatch] va=0x%llx "
						"len=%llu run=0x%llx: %llu "
						"syscall(s) re-patched after a "
						"file fill\n", cur,
						piece - cur, dst, np);
			}
		}
		cur = piece;
	}
	return 0;
}

/* D20 (a): sweep the exec-able mapping's syscalls at first map. */
static long long uml_nt_mmap_sweep(struct uml_nt_stub_conn *c,
				   unsigned long long map_start,
				   unsigned long long len)
{
	unsigned long long cur = map_start, end = map_start + len;
	long long total = 0;

	while (cur < end) {
		struct uml_nt_vma *v = uml_nt_vma_find(c->mm, cur);
		unsigned long long piece, off;

		if (v == NULL || v->end <= cur) {
			os_info("[syscall] mmap sweep 0x%llx: unmapped "
				"mid-range\n", cur);
			return -1;
		}
		piece = (end < v->end) ? end : v->end;
		off = v->run_off + (cur - v->start);
		if (!uml_nt_prot_writable(v->prot) &&
		    run_already_swept(c, off, uml_nt_prot_execable(v->prot))) {
			cur = piece;
			continue;
		}
		/* K6 [flatwr]: the sweep PATCHES guest code in place —
		 * zero-alloc in-place decode (no kvmalloc/kvfree). */
		{
			unsigned long long sg = (unsigned long long)
				uml_nt_phys_gen(c->ph, (long long)off);

			uml_nt_scan_ctx(cur, v->start, v->end,
					(v->flags & UML_NT_VMA_FILE) != 0,
					(int)c->pid,
					(unsigned long long)(uintptr_t)
					__builtin_return_address(0),
					(unsigned long long)uml_boot.physmem_base,
					(unsigned long long)uml_boot.physmem_base +
					uml_boot.physmem_size);
			total += uml_nt_patch_syscalls(
				(char *)uml_boot.physmem_base + off,
				piece - cur, 0, NULL);
			/* 098 δ: the sweep PATCHES guest code in place —
			 * a cowwatch-armed run touched here is the writer. */
			uml_nt_cowwatch_touch(off, piece - cur,
					      "sweep-patch");
			uml_nt_flatwr_check(c, UML_NT_FLATWR_SITE_MMAP_SWEEP,
					    cur, piece - cur, off, sg,
					    (long long)off);
			if (!uml_nt_prot_writable(v->prot)) {
				unsigned long long ro;

				for (ro = off & ~(UML_NT_PHYS_RUN_SIZE - 1);
				     ro < off + (piece - cur);
				     ro += UML_NT_PHYS_RUN_SIZE)
					run_mark_swept(c, ro,
						       uml_nt_prot_execable(
							       v->prot));
			}
		}
		cur = piece;
	}
	return total;
}

/* ---- D27: lazy (demand-paged) file-backed VMAs --------------------
 *
 * Shelley 2026-10-23 (to-shelley/147): file-backed RO mappings must
 * demand-page like upstream — the run is allocated and the file read
 * at the FIRST fault. The eager fill stays for the exec ELF image
 * (binfmt's execve contract) and for bytes a syscall itself touches
 * (mmap_fill); the sharing cache (b6785e3) is untouched (it serves
 * its eligible mappings exactly as before).
 *
 * Eligibility (registration at mmap): fresh non-FIXED off==0
 * PROT_READ mapping, run-aligned VA, >= 1 MiB, that the eager cache
 * did NOT take. The referee case: udevd's 13 MiB hwdb.bin
 * single-mapper PROT_READ map — a binary-search trie touches a small
 * subset of its 199 runs but the eager copy burns 11% of the 120 MiB
 * budget before login.
 *
 * The region owns a struct file reference (get_file at mmap — the
 * guest may close the fd). A fault inside it materializes ONE run
 * (alloc -> zero -> kernel_read via the synchronous ubd path -> VMA +
 * MAP op) and the guest resumes. munmap/mprotect/refill/fresh-VA
 * overlap are structural: they eagerly materialize the region first
 * (fail-safe fallback; a long-lived database mapping never hits it).
 * fork clones the regions (the child materializes into its own mm);
 * mmctx destroy drops the file references. Budgeted [lazyfile] lines
 * register/demand/drop carry the touched-vs-file-run accounting that
 * quantifies the win. */
static unsigned long long lazy_demand_runs, lazy_eager_runs;
static unsigned long long lazy_unswept_syscalls, lazy_filled_runs;
/* S102: how often a file-backed run was skipped because a VMA already covered
 * it — the door that can hand a process a zero page instead of file bytes. */
static unsigned long long lazy_skip_runs;
static int lazy_skip_budget = 24;
static int lazy_unswept_budget = 12;
static int lazy_reg_budget = 16, lazy_drop_budget = 24;
static int lazy_demand_budget = 32;
/* live deferred regions + their file/touched run totals (the D28
 * point-1 instrument: the census prints the running ratio). */
static int g_regions;
static unsigned long long g_file_runs, g_touched;

void uml_nt_lazy_stats(int *regions, unsigned long long *file_runs,
		       unsigned long long *touched)
{
	*regions = g_regions;
	*file_runs = g_file_runs;
	*touched = g_touched;
}

static struct uml_nt_lazy_region *lazy_find(struct uml_nt_stub_conn *c,
					    unsigned long long addr)
{
	int i;

	for (i = 0; i < UML_NT_LAZY_MAX; i++) {
		struct uml_nt_lazy_region *r = &c->lazy[i];

		if (r->used && addr >= r->start && addr < r->end)
			return r;
	}
	return NULL;
}

int uml_nt_lazy_overlap(struct uml_nt_stub_conn *c, unsigned long long start,
			unsigned long long end)
{
	int i;

	for (i = 0; i < UML_NT_LAZY_MAX; i++) {
		struct uml_nt_lazy_region *r = &c->lazy[i];

		if (r->used && r->start < end && r->end > start)
			return 1;
	}
	return 0;
}

/* A hint-based VA search that SEES the deferred regions: the VMA
 * tree does not, so a plain find_free would hand the next mapping
 * the region's own VA (the guest would silently lose the file
 * mapping). Step the base past every collision. 0 = none. */
static unsigned long long lazy_find_free(struct uml_nt_stub_conn *c,
					 unsigned long long len,
					 unsigned long long base,
					 unsigned long long limit)
{
	unsigned long long va;
	int i;

	for (i = 0; i < 8; i++) {
		va = uml_nt_vma_find_free(c->mm, len, base, limit);
		if (va == 0)
			return 0;
		if (!uml_nt_lazy_overlap(c, va, va + len))
			return va;
		base = va + len;
	}
	return 0;
}

static int lazy_register(struct uml_nt_stub_conn *c, unsigned long long va,
			 unsigned long long slen, struct file *f,
			 unsigned long long fsize,
			 unsigned long long file_off)
{
	struct uml_nt_lazy_region *r = NULL;
	int i;

	if ((va & (UML_NT_PHYS_RUN_SIZE - 1)) != 0)
		return -1;
	for (i = 0; i < UML_NT_LAZY_MAX; i++) {
		if (!c->lazy[i].used) {
			r = &c->lazy[i];
			break;
		}
	}
	if (r == NULL)
		return -1;
	get_file(f);
	r->start = va;
	r->end = va + slen;
	/* S522: THE BUG. This was hardcoded 0, so every deferred run read the
	 * file from ITS START — a libc text mapping made at file offset 0x25000
	 * was filled with the file's FIRST bytes, and the guest then executed
	 * ASCII from the file header ("…bufg\0name…") inside a legitimate libc
	 * text page. 521's single MISMATCH is exactly this: the file says
	 * `85 c2 89 35 …` (code) at offset 0xd3a96, the guest sees strings. */
	r->file_off = file_off;
	{
		static int lsrc_n;

		if (lsrc_n < 32) {
			lsrc_n++;
			os_info("[fmap-src] tag=lazy va=0x%llx len=0x%llx file=1 "
				"off=0x%llx\n", va, slen, file_off);
		}
	}
	r->fsize = fsize;
	r->file = f;
	r->used = 1;
	r->touched_runs = 0;
	/* S512: read THIS file's own PT_LOADs once, and keep only the PF_X
	 * ranges (file-offset space). A file we cannot parse gets nexec = -1 —
	 * "unknown", so nothing may claim its text is text. */
	r->nexec = -1;
	{
		unsigned char hdr[64];
		loff_t pos0 = 0;
		long long got = kernel_read(f, hdr, sizeof(hdr), &pos0);

		if (got == (long long)sizeof(hdr) && hdr[0] == 0x7f &&
		    hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F') {
			unsigned long long phoff = 0;
			unsigned int phentsize = 0, phnum = 0, i;
			unsigned long long need;

			for (i = 0; i < 8; i++)
				phoff |= (unsigned long long)hdr[32 + i]
					 << (8 * i);
			for (i = 0; i < 2; i++)
				phentsize |= (unsigned int)hdr[54 + i]
					     << (8 * i);
			for (i = 0; i < 2; i++)
				phnum |= (unsigned int)hdr[56 + i] << (8 * i);
			need = (unsigned long long)phentsize * phnum;
			if (phentsize >= 56 && phnum > 0 && phnum <= 64 &&
			    need <= 4096) {
				unsigned char phb[4096];
				loff_t pos1 = (loff_t)phoff;

				if (kernel_read(f, phb, (size_t)need, &pos1)
				    == (long long)need)
					r->nexec = uml_nt_elfpt_exec_ranges(
						phb, phnum, phentsize,
						(struct uml_nt_elfpt_range *)
							r->exec, 8);
			}
		}
	}
	if (lazy_reg_budget > 0 || r->nexec >= 0) {
		static int ex_n;

		if (r->nexec >= 0 && ex_n++ < 8)
			os_info("[execpt] pid %lu fsize=%llu exec_segments=%d "
				"first=[0x%llx,0x%llx)\n",
				(unsigned long)c->pid, fsize, r->nexec,
				r->nexec > 0 ? r->exec[0].off : 0ull,
				r->nexec > 0 ? r->exec[0].end : 0ull);
	}
	g_regions++;
	g_file_runs += slen >> UML_NT_PHYS_RUN_SHIFT;
	if (lazy_reg_budget > 0) {
		lazy_reg_budget--;
		os_info("[lazyfile] register pid %lu va=0x%llx len=0x%llx "
			"fsize=%llu runs=%llu\n", (unsigned long)c->pid, va,
			slen, fsize, slen >> UML_NT_PHYS_RUN_SHIFT);
	}
	return 0;
}

/* One run: allocate, zero, read the file, install the VMA (+ MAP op
 * when the caller's stream needs it). 0 = ok/already mapped. */
static int lazy_run(struct uml_nt_stub_conn *c, struct uml_nt_lazy_region *r,
		    unsigned long long run_va, unsigned long long run_end,
		    int add_op)
{
	unsigned long long n, sp;
	loff_t pos;

	/* S102: THE MATERIALIZE-WITHOUT-READ DOOR. "A VMA already covers this
	 * run" was taken to mean "the page is there", but a VMA in the table is
	 * not a page in the file: fork seeding, clones and the exec pre-register
	 * path all install VMAs before any bytes are read. Returning 0 here
	 * leaves the run ZERO — and a process then executes 0x00 bytes inside
	 * /sbin/init and systemd-shared, which is exactly the signature of
	 * referee 42366157638: "[stubtest] SIGSEGV victim … insn=ALL ZEROS,
	 * rip=0x60e94353/0x60e3e4e0" with addr=0x0/0x63.
	 *
	 * The count decides the fix, so the door says how often it is used and
	 * what was standing there. */
	{
		struct uml_nt_vma *ex = uml_nt_vma_find(c->mm, run_va);

		if (ex != NULL) {
			lazy_skip_runs++;
			if (lazy_skip_budget > 0) {
				lazy_skip_budget--;
				os_info("[lazy-skip] pid %lu va=0x%llx run=0x%llx "
					"file=%d prot=0x%x: VMA exists, NO READ "
					"ISSUED (total %llu)\n",
					(unsigned long)c->pid, run_va,
					(unsigned long long)ex->run_off,
					(int)(ex->flags & UML_NT_VMA_FILE) != 0,
					(unsigned)ex->prot, lazy_skip_runs);
			}
			return 0;
		}
	}
	sp = (unsigned long long)uml_nt_phys_alloc(c->ph);
	if ((long long)sp < 0)
		return -1;
	memset((char *)uml_boot.physmem_base + sp, 0, UML_NT_PHYS_RUN_SIZE);
	n = uml_nt_lazy_read_len(r->start, r->file_off, r->fsize, run_va,
				 run_end - run_va);
	if (n > 0) {
		pos = (loff_t)(r->file_off + (run_va - r->start));
		if (kernel_read(r->file,
				(char *)uml_boot.physmem_base + sp, n,
				&pos) != (ssize_t)n) {
			uml_nt_phys_unref(c->ph, (long long)sp);
			return -1;
		}
	}
	/* Shelley 207 (the lazy hole): this fill is the ONE file writer that
	 * never patched. Swept runs get their 0f 05 replaced by ud2 at map
	 * time; a page that materializes LATER comes straight from the file,
	 * and the flat view makes every page executable in the host — so an
	 * unpatched syscall byte here is a real Windows syscall and a silent
	 * death. Count what we delivered; a positive number is the root. */
	if (n > 0) {
		unsigned long long i;
		unsigned np = 0;

		for (i = 0; i + 1 < n; i++) {
			if (((unsigned char *)
			     uml_boot.physmem_base)[sp + i] == 0x0f &&
			    ((unsigned char *)
			     uml_boot.physmem_base)[sp + i + 1] == 0x05)
				np++;
		}
		lazy_unswept_syscalls += np;
		lazy_filled_runs++;
		if (np > 0 && lazy_unswept_budget > 0) {
			lazy_unswept_budget--;
			os_info("[lazy-unswept] pid %lu va=0x%llx "
				"run=0x%llx len=%llu: %u syscall byte(s) "
				"materialized UNPATCHED (total %llu in "
				"%llu run(s))\n",
				(unsigned long)c->pid, run_va, sp, n, np,
				lazy_unswept_syscalls, lazy_filled_runs);
		}
	}
	if (uml_nt_vma_add_gen(c->mm, run_va, run_end, sp,
			       UML_NT_PAGE_READONLY, UML_NT_VMA_FILE,
			       (unsigned long long)
			       uml_nt_phys_gen(c->ph, (long long)sp)) < 0) {
		uml_nt_phys_unref(c->ph, (long long)sp);
		return -1;
	}
	if (add_op &&
	    uml_nt_sc_plan_add(c, UML_NT_FOP_MAP, UML_NT_PAGE_READONLY,
			       run_va, run_end - run_va, sp) < 0) {
		uml_nt_vma_del(c->mm, run_va, run_end);
		uml_nt_phys_unref(c->ph, (long long)sp);
		return -1;
	}
	r->touched_runs++;
	lazy_demand_runs++;
	g_touched++;
	return 0;
}

int uml_nt_lazy_fault(struct uml_nt_stub_conn *c, unsigned long long va,
		      unsigned type)
{
	struct uml_nt_lazy_region *r;
	unsigned long long run_va, run_end;

	if (type != UML_NT_FAULT_READ && type != UML_NT_FAULT_EXEC)
		return 0;
	if (uml_nt_vma_find(c->mm, va) != NULL)
		return 0;
	r = lazy_find(c, va);
	if (r == NULL)
		return 0;
	/* Reset the plan exactly as the fault decision would (the tail
	 * arms it via view_release_complete and issues op 0). */
	c->plan.kill = 0;
	c->plan.kill_why = 0;
	c->plan.n_ops = 0;
	c->plan.copy_src_off = 0;
	c->plan.copy_dst_off = 0;
	c->plan.cap_gen_src = 0;
	c->plan.cap_gen_dst = 0;
	c->plan.copy_src_refs = 0;
	c->plan_next = 0;
	c->plan_left = 0;
	if (uml_nt_lazy_run_window(r->start, r->end, va, &run_va,
				   &run_end) < 0 ||
	    lazy_run(c, r, run_va, run_end, 1) < 0) {
		c->plan.kill = 1;
		c->plan.kill_why = 'w';
		c->plan.n_ops = 0;
		return -1;
	}
	if (lazy_demand_budget > 0) {
		lazy_demand_budget--;
		os_info("[lazyfile] demand pid %lu va=0x%llx run=0x%llx "
			"foff=0x%llx len=0x%llx\n",
			(unsigned long)c->pid, va, run_va,
			r->file_off + (run_va - r->start),
			run_end - run_va);
	}
	return 1;
}

int uml_nt_lazy_eager(struct uml_nt_stub_conn *c, unsigned long long start,
		      unsigned long long end)
{
	unsigned long long rv;
	int i, need = 0;

	for (i = 0; i < UML_NT_LAZY_MAX; i++) {
		struct uml_nt_lazy_region *r = &c->lazy[i];

		if (r->used && r->start < end && r->end > start)
			need += (int)((r->end - r->start) >>
				      UML_NT_PHYS_RUN_SHIFT);
	}
	if (need == 0)
		return 0;
	if (uml_nt_sc_plan_reserve(c, need + 1) < 0) {
		os_info("[lazyfile] eager 0x%llx+0x%llx: plan capacity "
			"%d op(s) refused\n", start, end - start, need);
		return -1;
	}
	for (i = 0; i < UML_NT_LAZY_MAX; i++) {
		struct uml_nt_lazy_region *r = &c->lazy[i];

		if (!r->used || r->start >= end || r->end <= start)
			continue;
		for (rv = r->start; rv < r->end;
		     rv += UML_NT_PHYS_RUN_SIZE) {
			unsigned long long re = rv + UML_NT_PHYS_RUN_SIZE;

			if (re > r->end)
				re = r->end;
			if (lazy_run(c, r, rv, re, 1) < 0) {
				os_info("[lazyfile] eager fail pid %lu "
					"va=0x%llx\n",
					(unsigned long)c->pid, rv);
				return -1;
			}
			lazy_eager_runs++;
		}
		if (lazy_drop_budget > 0) {
			lazy_drop_budget--;
			os_info("[lazyfile] drop pid %lu va=0x%llx "
				"file_runs=%llu touched=%llu (eager; "
				"demand_total=%llu eager_total=%llu)\n",
				(unsigned long)c->pid, r->start,
				(r->end - r->start) >>
				UML_NT_PHYS_RUN_SHIFT,
				r->touched_runs, lazy_demand_runs,
				lazy_eager_runs);
		}
		g_regions--;
		g_file_runs -= (r->end - r->start) >>
			       UML_NT_PHYS_RUN_SHIFT;
		g_touched -= r->touched_runs;
		fput(r->file);
		r->used = 0;
	}
	return 0;
}

/* A munmap/MAP_FIXED replace over a deferred region: a FULL cover
 * drops it (upstream unmaps the mapping — no bytes ever needed); a
 * partial cover materializes eagerly and lets the normal VMA path
 * carve it. -1 = refusal. */
static int lazy_unmap(struct uml_nt_stub_conn *c, unsigned long long start,
		      unsigned long long end)
{
	int i, partial = 0;

	for (i = 0; i < UML_NT_LAZY_MAX; i++) {
		struct uml_nt_lazy_region *r = &c->lazy[i];

		if (!r->used || r->start >= end || r->end <= start)
			continue;
		if (start <= r->start && end >= r->end) {
			if (lazy_drop_budget > 0) {
				lazy_drop_budget--;
				os_info("[lazyfile] drop pid %lu va=0x%llx "
					"file_runs=%llu touched=%llu "
					"(unmapped)\n",
					(unsigned long)c->pid, r->start,
					(r->end - r->start) >>
					UML_NT_PHYS_RUN_SHIFT,
					r->touched_runs);
			}
			g_regions--;
			g_file_runs -= (r->end - r->start) >>
				       UML_NT_PHYS_RUN_SHIFT;
			g_touched -= r->touched_runs;
			fput(r->file);
			r->used = 0;
		} else {
			partial = 1;
		}
	}
	if (partial)
		return uml_nt_lazy_eager(c, start, end);
	return 0;
}

int uml_nt_lazy_clone(struct uml_nt_stub_conn *child,
		      struct uml_nt_stub_conn *parent)
{
	int i;

	for (i = 0; i < UML_NT_LAZY_MAX; i++) {
		struct uml_nt_lazy_region *pr = &parent->lazy[i];

		if (!pr->used)
			continue;
		child->lazy[i] = *pr;
		get_file(pr->file);
	}
	return 0;
}

void uml_nt_lazy_drop(struct uml_nt_stub_conn *c)
{
	int i;

	for (i = 0; i < UML_NT_LAZY_MAX; i++) {
		struct uml_nt_lazy_region *r = &c->lazy[i];

		if (!r->used)
			continue;
		if (lazy_drop_budget > 0) {
			lazy_drop_budget--;
			os_info("[lazyfile] drop pid %lu va=0x%llx "
				"file_runs=%llu touched=%llu "
				"demand_total=%llu\n",
				(unsigned long)c->pid, r->start,
				(r->end - r->start) >>
				UML_NT_PHYS_RUN_SHIFT,
				r->touched_runs, lazy_demand_runs);
		}
		g_regions--;
		g_file_runs -= (r->end - r->start) >>
			       UML_NT_PHYS_RUN_SHIFT;
		g_touched -= r->touched_runs;
		fput(r->file);
		r->used = 0;
	}
}

/* S513 (2): coverage as a measurement — is this VA inside a recorded file
 * mapping? Called from every place that classifies a rip, so "the classifier is
 * generic because it has no record" becomes a number (miss_total), not a guess. */
static unsigned long g_fmap_miss;

/* S515: the record table is GLOBAL, not per-conn. A fork clones the parent's
 * VMAs but not its bookkeeping, so a forked child executed libc through
 * mappings no table of its own had ever heard of — which is exactly the shape
 * 514's miss-sum showed (100% at bad-trap, same three VAs, 0 at death-map). One
 * bounded static table, keyed by VA, is what "coverage" actually means here. */
#define UML_NT_FMAP_GLOBAL 256
static struct uml_nt_fmap g_fmap[UML_NT_FMAP_GLOBAL];
/* S516: the file each record came from, referenced, so the CONTENT can be read
 * back at death and compared with what the guest sees. */
static struct file *g_fmap_file[UML_NT_FMAP_GLOBAL];
static int g_fmap_n;
static int g_fmap_drop_budget = 16;
static unsigned long long g_fmap_seq;	/* S518: record age */

/* S518 (2): several records can cover one VA inside the same pid (a file mapped,
 * unmapped, another mapped over the same address). "First match" made ld.so.cache
 * win over libc. The rule is now: NARROWEST span (the mapping that actually owns
 * the byte), and among equals the NEWEST seq. */
static struct uml_nt_fmap *fmap_for_pid(int pid, unsigned long long va)
{
	struct uml_nt_fmap *best = NULL;
	unsigned long long best_span = ~0ull;
	int i;

	for (i = 0; i < g_fmap_n; i++) {
		struct uml_nt_fmap *m = &g_fmap[i];
		unsigned long long span;

		if (!m->used || m->pid != pid || va < m->start || va >= m->end)
			continue;
		span = m->end - m->start;
		/* S520: NEWEST wins. A later mapping over the same VA owns the
		 * byte; narrowest-span was 519's rule and it preferred an old
		 * 9.5 KiB ld.so.cache mapping over the mapping that replaced it. */
		if (best == NULL || m->seq > best->seq) {
			best = m;
			best_span = span;
		}
	}
	return best;
}

/* S517b: a FORK child inherits the parent's mappings (mm_clone copies the VMAs),
 * so it must inherit the records too — 515's global table "fixed" the symptom by
 * ignoring identity, and 517's pid key removed the symptom's cause but brought
 * the miss back. Inheritance is the honest middle: same records, new pid. */
void uml_nt_fmap_inherit(int from_pid, int to_pid)
{
	int i, n = 0;

	if (from_pid <= 0 || to_pid <= 0 || from_pid == to_pid)
		return;
	for (i = 0; i < g_fmap_n && n < 32; i++) {
		int j;

		if (!g_fmap[i].used || g_fmap[i].pid != from_pid)
			continue;
		for (j = 0; j < UML_NT_FMAP_GLOBAL; j++) {
			if (g_fmap[j].used)
				continue;
			g_fmap[j] = g_fmap[i];
			g_fmap[j].pid = to_pid;
			g_fmap[j].origin = "fork-inherit";
			g_fmap_file[j] = g_fmap_file[i];
			if (g_fmap_file[j] != NULL)
				get_file(g_fmap_file[j]);
			g_fmap_n++;
			n++;
			break;
		}
	}
	if (n && g_fmap_drop_budget > 0) {
		g_fmap_drop_budget--;
		os_info("[execpt] inherit from=%d to=%d records=%d\n", from_pid,
			to_pid, n);
	}
}

/* S517: drop every record of a process — at exec-birth (a new image reuses the
 * same VAs) and at teardown. Two triggers, deliberately both. */
void uml_nt_fmap_drop_pid(int pid)
{
	int i, n = 0;

	for (i = 0; i < g_fmap_n; i++)
		if (g_fmap[i].used && g_fmap[i].pid == pid) {
			g_fmap[i].used = 0;
			if (g_fmap_file[i] != NULL) {
				fput(g_fmap_file[i]);
				g_fmap_file[i] = NULL;
			}
			n++;
		}
	if (n && g_fmap_drop_budget > 0) {
		g_fmap_drop_budget--;
		os_info("[execpt] drop pid=%d records=%d\n", pid, n);
	}
}

/* S515: the classification of a VA that a GLOBAL record covers: 1 = found, and
 * *why names it. The two labels are the whole point of the slice. */
int uml_nt_fmap_class(int pid, unsigned long long va, const char **why)
{
	struct uml_nt_fmap *m = fmap_for_pid(pid, va);
	unsigned long long off;
	int k;

	if (m == NULL)
		return 0;
	if (m->nexec < 0) {
		*why = "file-map-unknown";
		return 1;
	}
	off = m->file_off + (va - m->start);
	for (k = 0; k < m->nexec && k < 8; k++)
		if (off >= m->exec[k].off && off < m->exec[k].end) {
			*why = "libc-text";
			return 1;
		}
	*why = "libc-data";
	return 1;
}

/* S516 (1): the CONTENT PROOF. Given a guest VA in a recorded mapping, read the
 * same 16 bytes from the FILE the mapping came from and hand them back, with the
 * file offset and the record id. The death rip sits in libc's PF_X text yet the
 * bytes there spell ASCII — either the guest jumped into a string, or our
 * file-backed read is serving the wrong offset. This decides which. */
int uml_nt_fmap_file_read(int pid, unsigned long long va,
			  unsigned long long *out16,
			  unsigned long long *foff, int *fid,
			  const char **fname)
{
	int i;

	for (i = 0; i < g_fmap_n; i++) {
		struct uml_nt_fmap *m = &g_fmap[i];
		loff_t pos;
		unsigned char buf[16];

		if (!m->used || m->pid != pid || va < m->start ||
		    va >= m->end)
			continue;
		if (g_fmap_file[i] == NULL)
			return 0;
		*foff = m->file_off + (va - m->start);
		*fid = i;
		*fname = (g_fmap_file[i]->f_path.dentry != NULL) ?
			g_fmap_file[i]->f_path.dentry->d_name.name : "?";
		if (*foff + 16 > (unsigned long long)m->end - m->start +
		    m->file_off + (m->end - m->start))
			return 0;
		pos = (loff_t)*foff;
		if (kernel_read(g_fmap_file[i], buf, 16, &pos) != 16)
			return 0;
		__builtin_memcpy(out16, buf, 16);
		return 1;
	}
	return 0;
}

/* S528: the prot a FILE OFFSET deserves, from the PT_LOAD that contains it —
 * 0 when the file has no record (caller keeps its own prot). */
int uml_nt_fmap_prot_for(int pid, unsigned long long off)
{
	int i;

	for (i = 0; i < g_fmap_n; i++) {
		struct uml_nt_fmap *m = &g_fmap[i];
		unsigned long long moff;

		if (!m->used || m->pid != pid || m->nseg <= 0)
			continue;
		/* the record's file starts at m->file_off for m->start */
		moff = m->file_off + (off - m->file_off);
		{
			int pr = uml_nt_elfpt_prot_from_segments(
				(const struct uml_nt_elfpt_seg *)m->seg,
				m->nseg, moff);

			if (pr != 0)
				return pr;
		}
	}
	return 0;
}

/* S547: the prot of a whole RUN, as the UNION of every PT_LOAD it covers.
 *
 * 546 named the run that decides the boot: va=0x61000000 len=0x30000 off=0x10000
 * wanted=0x40 applied=0x2 — the guest image's text lowered to READ-ONLY, so init
 * could not execute its own code and exited 0. The per-offset lookup was asked
 * about ONE offset (the run's first byte, in the R-only first segment) and its
 * answer was applied to 192 KB that also contains text.
 *
 * A run spanning an R segment and an R+X segment must be RX; a run with both X
 * and W parts cannot be split (one VirtualProtect per run), so it gets RWX and
 * says so:
 *      [view-prot] union-xw=1 why=cannot-split
 * What must never happen again is text at 0x2.
 */
int uml_nt_fmap_prot_for_run(int pid, unsigned long long va,
			     unsigned long long len, int *partial)
{
	struct uml_nt_fmap *m = fmap_for_pid(pid, va);
	unsigned long long off;
	int pr;

	if (partial != 0)
		*partial = 0;
	if (m == NULL || m->nseg <= 0)
		return 0;
	off = m->file_off + (va - m->start);
	/* S549/D31: the union lives in the model (host-testable), so a green test
	 * means the behaviour, not the shape. A PARTIAL span answers 0 with the
	 * flag set: the caller keeps its own prot rather than receiving the
	 * covered part's (narrower) answer for the whole run. */
	pr = uml_nt_elfpt_prot_for_span_ex(
		(const struct uml_nt_elfpt_seg *)m->seg, m->nseg, off, len,
		partial);
	if (pr == 0x40 && len != 0) {
		static int ux_said;

		/* D31: after the ruling this line can only mean a FULLY covered
		 * span that mixes X and W (a partial span answered 0 and the
		 * caller logged partial=1 instead). */
		if (ux_said++ < 8)
			os_info("[view-prot] union-xw=1 why=cannot-split "
				"covered=full va=0x%llx len=0x%llx\n", va, len);
	}
	return pr;
}

/* S529: file offset of a VA in a recorded mapping (1 = found). */
int uml_nt_fmap_off_of(int pid, unsigned long long va, unsigned long long *foff)
{
	struct uml_nt_fmap *m = fmap_for_pid(pid, va);

	if (m == NULL)
		return 0;
	*foff = m->file_off + (va - m->start);
	return 1;
}

/* S529: the i-th PT_LOAD of the file behind this pid's records. */
int uml_nt_fmap_seg_at(int pid, int i, unsigned long long *off,
		       unsigned long long *end, int *x, int *w)
{
	int j, k = 0;

	for (j = 0; j < g_fmap_n; j++) {
		struct uml_nt_fmap *m = &g_fmap[j];

		if (!m->used || m->pid != pid || m->nseg <= 0)
			continue;
		if (k == i) {
			*off = m->seg[i].off;
			*end = m->seg[i].end;
			*x = m->seg[i].x;
			*w = m->seg[i].w;
			return 1;
		}
		k++;
	}
	return 0;
}

int uml_nt_fmap_seg_pick(int pid, unsigned long long foff)
{
	int j;

	for (j = 0; j < g_fmap_n; j++) {
		struct uml_nt_fmap *m = &g_fmap[j];

		if (!m->used || m->pid != pid || m->nseg <= 0)
			continue;
		return uml_nt_elfpt_picked(
			(const struct uml_nt_elfpt_seg *)m->seg, m->nseg, foff);
	}
	return -1;
}

int uml_nt_fmap_covered(void *conn, unsigned long long va)
{
	struct uml_nt_stub_conn *c = (struct uml_nt_stub_conn *)conn;
	int i;

	(void)conn;
	if (c != NULL && fmap_for_pid((int)c->pid, va) != NULL)
		return 1;
	if (c == NULL)
		return 0;
	for (i = 0; i < UML_NT_LAZY_MAX; i++)
		if (c->lazy[i].used && va >= c->lazy[i].start &&
		    va < c->lazy[i].end)
			return 1;
	return 0;
}

unsigned long uml_nt_fmap_miss_total(void)
{
	return g_fmap_miss;
}

/* A rip that could not be classified as text/data because no record covers it.
 * S514: counted per DOOR as well, and the first three VAs are kept, so a
 * remaining miss names the path that was never hooked instead of just a total. */
static unsigned long g_miss_by_door[4];
static unsigned long long g_miss_va[3];
static const char *const g_miss_door[4] = { "bad-trap", "death-map",
					    "resume-rip", "other" };

static int miss_door(const char *where)
{
	int i;

	for (i = 0; i < 3; i++)
		if (__builtin_strcmp(where, g_miss_door[i]) == 0)
			return i;
	return 3;
}

/* S520 (1): WHICH mapping is it, when nothing recorded it? The VMA at that VA
 * answers for itself — elf-image (a loader segment with a non-zero run), a
 * file map, anon, physmem, stack or unknown — so the remaining misses name the
 * door instead of just a number. */
void uml_nt_fmap_miss_va(void *conn, const char *where, unsigned long long va,
			 int pid)
{
	struct uml_nt_stub_conn *c = (struct uml_nt_stub_conn *)conn;
	int d = miss_door(where);
	const char *kind = "unknown";
	unsigned file = 0, prot = 0;
	unsigned long long run = 0, off = 0;

	if (c != NULL && c->mm != NULL) {
		struct uml_nt_vma *v = uml_nt_vma_find(c->mm, va);

		if (v != NULL) {
			file = (v->flags & UML_NT_VMA_FILE) ? 1 : 0;
			prot = v->prot;
			run = v->run_off;
			off = va - v->start;
			if (file)
				kind = "file-map";
			else if (uml_nt_imgwatch_is_image(c, v->run_off))
				kind = "elf-image";
			else if (uml_nt_prot_execable(v->prot))
				kind = "anon-exec";
			else if (v->start >= 0x60860000ull && v->start < 0x60a00000ull)
				kind = "stack";
			else
				kind = "anon";
		}
	}
	g_miss_by_door[d]++;
	g_fmap_miss++;
	if (g_fmap_miss <= 3)
		g_miss_va[g_fmap_miss - 1] = va;
	if (g_fmap_miss <= 12 || (g_fmap_miss & 255) == 0) {
		struct uml_nt_fmap *m = fmap_for_pid(pid, va);
		const char *origin = m != NULL && m->origin != NULL ?
			m->origin : "no-record";

		os_info("[execpt] miss va=0x%llx file=%u prot=0x%x kind=%s "
			"run=0x%llx off=0x%llx vma_origin=%s where=%s pid=%d "
			"miss_total=%lu\n", va, file, prot, kind, run, off,
			origin, where, pid, g_fmap_miss);
	}
}

void uml_nt_fmap_miss(const char *where, unsigned long long va, int pid)
{
	uml_nt_fmap_miss_va(NULL, where, va, pid);
}

/* S514 (3): the distribution, printed at death next to the total. */
void uml_nt_fmap_miss_summary(void)
{
	os_info("[execpt] miss-sum bad-trap=%lu death-map=%lu resume-rip=%lu "
		"other=%lu miss_total=%lu first_va=[0x%llx,0x%llx,0x%llx]\n",
		g_miss_by_door[0], g_miss_by_door[1], g_miss_by_door[2],
		g_miss_by_door[3], g_fmap_miss, g_miss_va[0], g_miss_va[1],
		g_miss_va[2]);
}

/* S512: read a file's own PF_X PT_LOADs (bounded) and remember them for the VA
 * span that mapping occupies. nexec = -1 means "could not parse" — nothing may
 * then claim that mapping's text is text. */

/* S519: the record the classifier actually picked, for the content proof. */
void uml_nt_fmap_chosen(int pid, unsigned long long va,
			unsigned long long *span, unsigned long long *seq,
			const char **fname)
{
	struct uml_nt_fmap *m = fmap_for_pid(pid, va);

	*span = 0;
	*seq = 0;
	*fname = "?";
	if (m == NULL)
		return;
	*span = m->end - m->start;
	*seq = m->seq;
	{
		int i;

		for (i = 0; i < UML_NT_FMAP_GLOBAL; i++)
			if (&g_fmap[i] == m && g_fmap_file[i] != NULL &&
			    g_fmap_file[i]->f_path.dentry != NULL) {
				*fname = g_fmap_file[i]->f_path.dentry->d_name.name;
				break;
			}
	}
}

int uml_nt_fmap_records(void)
{
	return g_fmap_n;
}

static void uml_nt_fmap_note_tag(struct uml_nt_stub_conn *c,
				 unsigned long long start,
				 unsigned long long len,
				 unsigned long long file_off, struct file *f,
				 const char *tag);
static void uml_nt_fmap_note(struct uml_nt_stub_conn *c,
			    unsigned long long start, unsigned long long len,
			    unsigned long long file_off, struct file *f)
{
	uml_nt_fmap_note_tag(c, start, len, file_off, f, "mmap");
}

static void uml_nt_fmap_note_tag(struct uml_nt_stub_conn *c,
				 unsigned long long start,
				 unsigned long long len,
				 unsigned long long file_off, struct file *f,
				 const char *tag)
{
	struct uml_nt_fmap *m = NULL;
	int i;

	if (c == NULL || f == NULL || len == 0)
		return;
	/* already covered? then the record exists (fresh+refill both land here) */
	if (fmap_for_pid((int)c->pid, start) != NULL &&
	    fmap_for_pid((int)c->pid, start + len - 1) != NULL)
		return;
	for (i = 0; i < UML_NT_FMAP_GLOBAL; i++) {
		if (!g_fmap[i].used) {
			m = &g_fmap[i];
			get_file(f);
			g_fmap_file[i] = f;
			break;
		}
	}
	if (m == NULL)
		return;			/* table full: classification stays generic */
	g_fmap_n++;
	m->used = 1;
	m->pid = (int)c->pid;
	m->origin = tag;
	m->seq = ++g_fmap_seq;
	{
		static int src_n;

		if (src_n < 32) {
			src_n++;
			os_info("[fmap-src] tag=%s va=0x%llx len=0x%llx file=1 "
				"off=0x%llx\n", tag, start, len, file_off);
		}
	}
	m->start = start;
	m->end = start + len;
	m->file_off = file_off;
	m->nexec = -1;
	/* PT_LOADs in a reused slot belong to the previous file. */
	m->nseg = 0;
	{
		unsigned char hdr[64];
		loff_t pos0 = 0;

		if (kernel_read(f, hdr, sizeof(hdr), &pos0) ==
		    (long long)sizeof(hdr) && hdr[0] == 0x7f &&
		    hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F') {
			unsigned long long phoff = 0;
			unsigned int phentsize = 0, phnum = 0, k;
			unsigned long long need;

			for (k = 0; k < 8; k++)
				phoff |= (unsigned long long)hdr[32 + k]
					 << (8 * k);
			for (k = 0; k < 2; k++)
				phentsize |= (unsigned int)hdr[54 + k]
					     << (8 * k);
			for (k = 0; k < 2; k++)
				phnum |= (unsigned int)hdr[56 + k] << (8 * k);
			need = (unsigned long long)phentsize * phnum;
			if (phentsize >= 56 && phnum > 0 && phnum <= 64 &&
			    need <= 4096) {
				unsigned char phb[4096];
				loff_t pos1 = (loff_t)phoff;

				if (kernel_read(f, phb, (size_t)need, &pos1)
				    == (long long)need) {
					m->nexec = uml_nt_elfpt_exec_ranges(
						phb, phnum, phentsize,
						(struct uml_nt_elfpt_range *)
							m->exec, 8);
					m->nseg = uml_nt_elfpt_segments(
						phb, phnum, phentsize,
						(struct uml_nt_elfpt_seg *)
							m->seg, 8);
				}
			}
		}
	}
	{
		static int fm_n;

		if (fm_n < 32) {
			fm_n++;
			os_info("[execpt] map pid %lu va=0x%llx+0x%llx "
				"off=0x%llx exec_segments=%d records=%d\n",
				(unsigned long)c->pid, start, len, file_off,
				m->nexec, g_fmap_n);
		}
	}
}

/* The fd is a GUEST fd in the serving task's files_struct (the same
 * table every routed sys_vfs call uses). */
static unsigned long long sys_mmap_file(struct uml_nt_stub_conn *c,
					const unsigned long long *a)
{
	unsigned long long addr = a[0], len = a[1], off = a[5];
	unsigned long long rs, re, fsize, nruns, sp, va, map_start;
	unsigned long long hint_base = UML_NT_SYSCALLS_BASE;
	struct uml_nt_vma *v = NULL;
	u32 lprot = (u32)a[2];
	u32 flags = (u32)a[3];
	/* fd is an int in the mmap ABI (see sys_mmap's note) — the
	 * loader's fd numbers and the -1 sentinel both fit 32 bits. */
	long long fd = (long long)(int)(unsigned)a[4];
	struct fd fdesc;
	struct file *f;
	int kind;

	if (len == 0)
		return SC_RET(SC_EINVAL);
	if (flags & SC_MAP_SHARED) {
		/* M5.5a gate: journald mmaps its seqnum + journal
		 * files MAP_SHARED and exits(1) when the open fails
		 * (run 36872271305: "Failed to open runtime journal:
		 * Function not implemented" -> status=1/FAILURE,
		 * restart loop -> start-limit-hit). The file view is
		 * already RWX with writes landing directly in the
		 * run, so SINGLE-MAPPER shared semantics hold for
		 * free. What this does NOT give: a second mapper of
		 * the same file gets its own eager copy (no page
		 * cache to share through) and nothing is ever
		 * written back at msync/munmap/exit — the file on
		 * disk stays untouched. Acceptable for the boot
		 * gate (journald is the only mapper; its reads go
		 * through the same runs), but this is NOT real
		 * MAP_SHARED — writeback + cross-mapper coherence
		 * are the M5.5b slice. Loud log on every map so the
		 * semantics are visible in the boot log. */
		os_info("[syscall] mmap file: MAP_SHARED as "
			"single-mapper, NO writeback (M5.5b owes the "
			"real semantics)\n");
	}
	if ((addr | off) & (UML_NT_FAULT_PAGE_SIZE - 1)) {
		os_info("[syscall] mmap file 0x%llx+%llu off=0x%llx: not "
			"page-aligned\n", addr, len, off);
		return SC_RET(SC_EINVAL);
	}
	fdesc = fdget_raw((unsigned)fd);
	if (fd_empty(fdesc)) {
		os_info("[syscall] mmap file: fd %lld not open\n", fd);
		return SC_RET(SC_EBADF);
	}
	f = fd_file(fdesc);
	if (!(f->f_mode & FMODE_CAN_READ)) {
		fdput(fdesc);
		os_info("[syscall] mmap file: fd %lld not readable\n", fd);
		return SC_RET(SC_EACCES);
	}
	fsize = i_size_read(file_inode(f));

	/* D27: a structural op over a deferred region materializes it
	 * eagerly first (the VMA tree sees a real mapping from here on;
	 * the registration path never targets a long-lived database
	 * mapping this way). */
	if (addr != 0 && len != 0 &&
	    uml_nt_lazy_overlap(c, addr, addr + len)) {
		if (lazy_unmap(c, addr, addr + len) < 0) {
			fdput(fdesc);
			return SC_RET(SC_ENOMEM);
		}
	}

	rs = addr & ~(UML_NT_PHYS_RUN_SIZE - 1);
	re = (addr + len + UML_NT_PHYS_RUN_SIZE - 1) &
	     ~(UML_NT_PHYS_RUN_SIZE - 1);
	if (addr + len < addr || re < rs) {
		fdput(fdesc);
		return SC_RET(SC_EINVAL);
	}
	kind = uml_nt_vma_map_kind(c->mm, addr, addr + len, &v);
	if (kind != 0 && !(flags & SC_MAP_FIXED)) {
		/* c3: without MAP_FIXED the address is a HINT, not a
		 * location — Linux searches free space from it. Our
		 * run-rounding makes the loader's next hint overlap
		 * the previous mapping's rounded span (its own
		 * bookkeeping rounds to 4K), so a plain hint must
		 * relocate, not fail. */
		kind = 0;
		hint_base = addr;
		v = NULL;
	}
	if (kind < 0) {
		/* FIXED and MIXED: a file refill crossing chunk VMAs
		 * (c3) — every intersecting VMA must be file-backed,
		 * then the fill walk does the rest per-VMA. */
		int nfile = 0;

		if (!uml_nt_mmap_refill_ok(c->mm, addr, addr + len,
					   &nfile)) {
			fdput(fdesc);
			os_info("[syscall] mmap file 0x%llx+%llu: flank "
				"overlap — unsupported\n", addr, len);
			return SC_RET(SC_ENOMEM);
		}
		uml_nt_guard_del_range(c->mm, addr, addr + len);
		if (uml_nt_mmap_fill(c, addr, len, f, off, fsize, 0) < 0) {
			fdput(fdesc);
			return SC_RET(SC_EFAULT);
		}
		if (lprot & SC_PROT_EXEC) {
			long long p = uml_nt_mmap_sweep(c, addr, len);

			if (p < 0) {
				fdput(fdesc);
				return SC_RET(SC_EFAULT);
			}
			os_info("[syscall] mmap exec sweep 0x%llx+%llu: "
				"%lld syscall(s) patched (D20)\n", addr,
				len, p);
		}
		/* S513: the record is taken once, at the common exit of this
		 * function (fresh and refill both pass there). */
		fdput(fdesc);
		os_info("[syscall] mmap file 0x%llx+%llu prot=0x%x -> "
			"refill 0x%llx off=0x%llx (size %llu, %d "
			"chunk(s))%s\n", addr, len, lprot, addr, off,
			fsize, nfile,
			(lprot & SC_PROT_EXEC) ? " EXEC" : "");
	/* S504 (1): a file mapping that asks for (or, by the port's
		 * union-privileged view, ends up with) execute — name the
		 * permissions it produced. */
		if (uml_nt_conn_is_login(c) || c->chain_login)
			uml_nt_exec_map_audit((void *)c, "mmap-file");
		return addr;
	}

	{
		unsigned long long slen = re - rs;
		unsigned long long cur = 0, clen = 0;
		unsigned long long err_ret = SC_RET(SC_ENOMEM);
		int plan_base = c->plan.n_ops;
		int plan_left_base = c->plan_left;
		int plan_next_base = c->plan_next;
		int have_fdesc = 1;

		if (kind == 0) {
			/* Fresh span. MAP_FIXED keeps the requested start (the
			 * VMA is run-rounded around it — the [rs, addr) head
			 * is a zero hole, run granularity); otherwise the
			 * mapping IS the VMA base (the file offset belongs to
			 * it). File VMAs map the view RWX (vma.h note).
			 *
			 * c3: a span is alloc_pages(order = RUN_ORDER +
			 * runs_order(nruns)) — order 10 (64 runs, 4MB) is the
			 * buddy's ceiling, so a bigger mapping (systemd's
			 * libcrypto.so.3 is 4.7MB) is split into chunk VMAs,
			 * each with its own span + view. fill/sweep and the
			 * refill walk per-VMA pieces already; nothing else
			 * knows the chunks exist. */
			if (flags & SC_MAP_FIXED) {
				va = rs;
				map_start = addr;
			} else {
				/* D28: a region-aware search — the VMA
				 * tree cannot see a deferred region. */
				va = lazy_find_free(c, slen, hint_base,
						    UML_NT_SYSCALLS_BASE +
						    uml_boot.physmem_size);
				if (va == 0) {
					fdput(fdesc);
					return SC_RET(SC_ENOMEM);
				}
				map_start = va;
			}
			cur = va;
			if (!(flags & (SC_MAP_SHARED | SC_MAP_FIXED)) &&
			    off == 0 && lprot == SC_PROT_READ) {
				unsigned int ro_runs =
					uml_nt_inspect_ro_prefix(f, fsize,
								 slen);
				struct uml_nt_fcache_entry *fce = NULL;

				if (ro_runs > UML_NT_FCACHE_MAX_FILE_RUNS) {
					os_info("[syscall] mmap file: %u ro "
						"runs > fcache cap — private "
						"copy (size %llu)\n",
						ro_runs, fsize);
					ro_runs = 0;
				}

				if (ro_runs > 0)
					fce = uml_nt_fcache_get(c, f, fsize,
								ro_runs);
				if (fce != NULL) {
					unsigned int ci;

					for (ci = 0; ci < fce->nchunks; ci++) {
						unsigned long long sp_c =
							fce->chunks[ci].run_off;
						unsigned long long clen_c =
							(unsigned long long)
							fce->chunks[ci].nruns *
							UML_NT_PHYS_RUN_SIZE;
						unsigned long long roff;

						if (uml_nt_sc_plan_reserve(c, 1) < 0)
							goto rollback_chunks;
						for (roff = sp_c;
						     roff < sp_c + clen_c;
						     roff += UML_NT_PHYS_RUN_SIZE) {
							if (uml_nt_phys_ref(c->ph,
								(long long)roff) < 0) {
								unsigned long long r2;

								for (r2 = sp_c;
								     r2 < roff;
								     r2 += UML_NT_PHYS_RUN_SIZE)
									uml_nt_phys_unref_for(
										c->ph,
										(long long)r2,
										(const void *)0);
								goto rollback_chunks;
							}
						}
						if (uml_nt_vma_add_gen(
							c->mm, cur,
							cur + clen_c, sp_c,
							UML_NT_PAGE_EXECUTE_READ,
							UML_NT_VMA_FILE,
							(unsigned long long)
							uml_nt_phys_gen(
								c->ph,
								(long long)sp_c)) < 0) {
							for (roff = sp_c;
							     roff < sp_c + clen_c;
							     roff += UML_NT_PHYS_RUN_SIZE)
								uml_nt_phys_unref_for(
									c->ph,
									(long long)roff,
									(const void *)0);
							goto rollback_chunks;
						}
						uml_nt_sc_plan_add(
							c, UML_NT_FOP_MAP,
							UML_NT_PAGE_EXECUTE_READ,
							cur, clen_c, sp_c);
						/* D20 at the ONE place that was
						 * missing it: the sharing cache
						 * hands this conn EXECUTE_READ
						 * runs that no sweep in THIS
						 * conn ever touched. The runs
						 * are shared, so another conn
						 * usually patched them — but
						 * "usually" is how an unpatched
						 * 0f 05 survives a cache
						 * eviction and becomes a real
						 * host syscall. Sweep what we
						 * hand out, every time; the
						 * generation check makes the
						 * repeat pass free. */
						if (uml_nt_mmap_sweep(c, cur,
								      clen_c) < 0)
							goto rollback_chunks;
						cur += clen_c;
					}
				}
			}
			/* D27: no eager bytes yet (the sharing cache did not
			 * take this mapping) and the guest asked for a
			 * read-only file view — DEFER it. Runs + file bytes
			 * are materialized at the first fault (the 13 MiB
			 * hwdb.bin case). Writable mappings stay eager (the
			 * single-mapper emulation lets writes land in the
			 * run; a lazy RO view would turn them into faults). */
			if (cur == va && !(flags & SC_MAP_FIXED) && off == 0 &&
			    lprot == SC_PROT_READ && len >= (1ull << 20) &&
			    fsize != 0 &&
			    lazy_register(c, va, slen, f, fsize, off) == 0) {
				fdput(fdesc);
				have_fdesc = 0;
				os_info("[syscall] mmap file 0x%llx+%llu: "
					"deferred (lazy runs, %llu byte(s))\n",
					va, len, fsize);
				return va;
			}

			/* Chunk allocation with buddy-order fallback and full
			 * rollback on mid-loop failure:
			 * 1. Try min(rem_runs, UML_NT_MMAP_SPAN_RUNS) first so a
			 *    normal shared library <= 4 MiB maps as a SINGLE VMA
			 *    (preserving the 128-slot UML_NT_VMA_MAX table).
			 * 2. If that order is fragmented in the buddy allocator,
			 *    step down to the largest power-of-2 run count strictly
			 *    below want ( down to 1 run = 64 KiB, order 4).
			 * 3. If any chunk fails (span alloc, plan reserve, or
			 *    VMA table), unref all runs of every chunk added in
			 *    [va, cur) and roll back VMAs + plan ops. */
			for (; cur < va + slen; cur += clen) {
				unsigned long long rem_runs =
					(va + slen - cur) / UML_NT_PHYS_RUN_SIZE;
				unsigned int want =
					(rem_runs > UML_NT_MMAP_SPAN_RUNS) ?
					UML_NT_MMAP_SPAN_RUNS :
					(unsigned int)rem_runs;

				sp = (unsigned long long)-1LL;
				while (want >= 1) {
					sp = (unsigned long long)
						uml_nt_phys_alloc_span(c->ph,
								       (int)want);
					if ((long long)sp >= 0)
						break;
					if (want == 1)
						break;
					{
						unsigned int p2 = 1;

						while ((p2 << 1) < want)
							p2 <<= 1;
						want = p2;
					}
				}
				if ((long long)sp < 0) {
					os_info("[syscall] mmap file 0x%llx+%llu: "
						"span of %llu run(s) at 0x%llx failed "
						"— ENOMEM\n", addr, len, rem_runs, cur);
					goto rollback_chunks;
				}
				nruns = want;
				clen = (unsigned long long)nruns *
				       UML_NT_PHYS_RUN_SIZE;
				if (uml_nt_sc_plan_reserve(c, 1) < 0) {
					unsigned long long roff;

					os_info("[syscall] mmap file 0x%llx+%llu: "
						"view-swap plan full at 0x%llx "
						"— ENOMEM\n", addr, len, cur);
					for (roff = sp; roff < sp + clen;
					     roff += UML_NT_PHYS_RUN_SIZE)
						uml_nt_phys_unref_for(c->ph,
								      (long long)roff,
								      (const void *)0);
					goto rollback_chunks;
				}
				if (uml_nt_vma_add_gen(c->mm, cur, cur + clen, sp,
						       UML_NT_PAGE_EXECUTE_READWRITE,
						       UML_NT_VMA_FILE,
						       (unsigned long long)
						       uml_nt_phys_gen(
							       c->ph,
							       (long long)sp)) < 0) {
					unsigned long long roff;

					os_info("[syscall] mmap file 0x%llx+%llu: "
						"vma table full at 0x%llx (nvma=%d) "
						"— ENOMEM\n", addr, len, cur,
						c->mm->nvma);
					for (roff = sp; roff < sp + clen;
					     roff += UML_NT_PHYS_RUN_SIZE)
						uml_nt_phys_unref_for(c->ph,
								      (long long)roff,
								      (const void *)0);
					goto rollback_chunks;
				}
				uml_nt_sc_plan_add(c, UML_NT_FOP_MAP,
						   UML_NT_PAGE_EXECUTE_READWRITE,
						   cur, clen, sp);
			}
		} else {
			va = addr;
			map_start = addr;
		}

		if (uml_nt_mmap_fill(c, map_start, len, f, off, fsize, 0) < 0) {
			err_ret = SC_RET(SC_EFAULT);
			if (kind == 0)
				goto rollback_chunks;
			fdput(fdesc);
			return err_ret;
		}
		fdput(fdesc);
		have_fdesc = 0;

		if (lprot & SC_PROT_EXEC) {
			long long p = uml_nt_mmap_sweep(c, map_start, len);

			if (p < 0) {
				err_ret = SC_RET(SC_EFAULT);
				if (kind == 0)
					goto rollback_chunks;
				return err_ret;
			}
			os_info("[syscall] mmap exec sweep 0x%llx+%llu: %lld "
				"syscall(s) patched (D20)\n", map_start, len, p);
		}
		if (0) {
			unsigned long long rb;
rollback_chunks:
			for (rb = va; rb < cur; ) {
				const struct uml_nt_vma *rv =
					uml_nt_vma_find(c->mm, rb);
				unsigned long long rlen, roff, roff_end;

				if (rv == NULL || rv->start != rb)
					break;
				rlen = rv->end - rv->start;
				roff = rv->run_off;
				roff_end = roff + rlen;
				uml_nt_vma_del(c->mm, rb, rb + rlen);
				for (; roff < roff_end;
				     roff += UML_NT_PHYS_RUN_SIZE)
					uml_nt_phys_unref_for(c->ph,
							      (long long)roff,
							      (const void *)0);
				rb += rlen;
			}
			c->plan.n_ops = plan_base;
			c->plan_left = plan_left_base;
			c->plan_next = plan_next_base;
			if (have_fdesc)
				fdput(fdesc);
			return err_ret;
		}
	}
	/* S513: EVERY file map lands here — fresh and refill alike — so this is
	 * the one place the mapping's file and its PF_X ranges must be recorded.
	 * 512 hooked only the refill branch and the region that mattered (the one
	 * covering the death rip) went through fresh, leaving the classifier
	 * generic. */
	uml_nt_fmap_note(c, va, len, off,
			 fd_empty(fdesc) ? NULL : fd_file(fdesc));
	/* S528: THE MAPPING'S PROT COMES FROM ITS OWN PT_LOAD. 527 showed 16
	 * guest stores into file-backed+PF_X pages whose VMA was 0x40 (RWX):
	 * the union-privileged view let a guest write into library text. The
	 * file offset now decides — X-only ⇒ EXECUTE_READ, W ⇒ READWRITE,
	 * R-only ⇒ READONLY — so PROT_EXEC no longer buys write access. */
	{
		int pf = uml_nt_fmap_prot_for((int)c->pid, off);

		if (pf != 0 && (lprot & (SC_PROT_WRITE | SC_PROT_EXEC))) {
			static int pm_n;

			if (pm_n < 8) {
				pm_n++;
				os_info("[prot-map] va=0x%llx len=0x%llx "
					"prot_from_pf=0x%x guest_prot=0x%x "
					"pg_prot=0x%x off=0x%llx\n", va, len,
					(unsigned)pf, (unsigned)lprot,
					(unsigned)pf, off);
			}
			lprot = (u32)pf;
		}
	}
	os_info("[syscall] mmap file 0x%llx+%llu prot=0x%x -> %s 0x%llx "
		"off=0x%llx (size %llu)%s\n", map_start, len, lprot,
		(kind == 0) ? "fresh" : "refill", va, off, fsize,
		(lprot & SC_PROT_EXEC) ? " EXEC" : "");
	return va;
}

/* munmap(2), POC: whole VMAs only — the stub's ACTION_UNMAP is
 * UnmapViewOfFile (whole view), so a partial-range unmap would leave
 * flank VMAs pointing at a dead view. Ranges that don't align with
 * the VMA edges fail loudly (Linux short mappings are the M3.8+).
 * Unmapping nothing succeeds (Linux: munmap doesn't validate). */
static unsigned long long sys_munmap(struct uml_nt_stub_conn *c,
				     const unsigned long long *a)
{
	/* M5.6a root-cause fix: the COMPLETE view-release set, one
	 * UNMAP op per removed whole VMA. Kernel-side serving is
	 * serialized (the pump owns it), so one shared static buffer
	 * serves every conn (the tce/claim_audit pattern) — the
	 * 16K-stack discipline forbids a second 10KB frame here. */
	static struct uml_nt_fault_op mun_views[UML_NT_VMA_MAX];
	static unsigned long long runs[UML_NT_PHYS_MAX_RUNS]; /* section offsets */
	unsigned long long addr = a[0], len = a[1];
	struct uml_nt_mm *mm = c->mm;
	int i, nruns, nviews;

	if (addr & (UML_NT_PHYS_RUN_SIZE - 1) || len == 0)
		return SC_RET(SC_EINVAL);
	len = (len + UML_NT_PHYS_RUN_SIZE - 1) &
	      ~(UML_NT_PHYS_RUN_SIZE - 1);
	/* D28: unmap of a deferred region — a full cover drops it (no
	 * bytes ever needed); a partial cover materializes it so the
	 * VMA enumeration below owns every byte it must release. */
	if (uml_nt_lazy_overlap(c, addr, addr + len)) {
		if (lazy_unmap(c, addr, addr + len) < 0)
			return SC_RET(SC_ENOMEM);
	}
	/* Partial-VMA refusal + the view enumeration in one pass:
	 * UnmapViewOfFile releases the WHOLE view at map_va, so the
	 * release op set is exactly one op per removed VMA (whole
	 * views only). The old code queued ONE op for the whole
	 * range: it released only the view containing `addr` and
	 * STRANDED every later VMA's view over runs the table had
	 * just dropped and recycled — the silent table-vs-view
	 * split-brain (guest stores through a stranded view land in
	 * a backing the table no longer owns, and the recycled runs
	 * are other mms' memory: the run-granular lost-update, dl18
	 * 37512134759's formation class). */
	nviews = uml_nt_fault_munmap_views(mm, addr, addr + len,
					   mun_views, UML_NT_VMA_MAX);
	if (nviews == -2) {
		for (i = 0; i < mm->nvma; i++) {
			unsigned long long s = mm->vma[i].start;
			unsigned long long e = mm->vma[i].end;

			if (s < addr + len && e > addr &&
			    (s < addr || e > addr + len)) {
				os_info("[syscall] munmap 0x%llx+%llu: "
					"partial VMA [0x%llx, 0x%llx) — "
					"unsupported (whole views "
					"only)\n", addr, len, s, e);
				break;
			}
		}
		return SC_RET(SC_EINVAL);
	}
	if (nviews < 0) {
		os_info("[syscall] munmap 0x%llx+%llu: view set overflow\n",
			addr, len);
		return SC_RET(SC_ENOMEM);
	}
	/* The unref set: each selected VMA contributes ITS OWN backing
	 * span, deduped per physical run (review M3.8: looping
	 * len/RUN from every VMA's run_off unrefs unrelated backing —
	 * underflows refcounts → premature frees). */
	nruns = uml_nt_vma_span_runs(mm, addr, addr + len, runs,
				     UML_NT_PHYS_MAX_RUNS);
	if (nruns < 0) {
		os_info("[syscall] munmap 0x%llx+%llu: unref set overflow\n",
			addr, len);
		return SC_RET(SC_ENOMEM);
	}
	if (nruns == 0)
		return 0; /* unmapped range: Linux succeeds */
	/* All-or-nothing: reserve the view ops BEFORE the table moves.
	 * A full plan refuses the munmap (loud) instead of dropping
	 * an op — a dropped op is the stranded-view class above. */
	if (uml_nt_sc_plan_reserve(c, nviews) < 0) {
		os_info("[syscall] munmap 0x%llx+%llu: view-swap plan "
			"full (%d op(s) needed) — ENOMEM\n", addr, len,
			nviews);
		return SC_RET(SC_ENOMEM);
	}
	if (uml_nt_vma_del(mm, addr, addr + len) < 0)
		return SC_RET(SC_ENOMEM);
	for (i = 0; i < nruns; i++)
		uml_nt_phys_unref_for(c->ph, (long long)runs[i], c);
	uml_nt_guard_del_range(mm, addr, addr + len); /* guards die too */
	for (i = 0; i < nviews; i++)
		if (uml_nt_sc_plan_add(c, UML_NT_FOP_UNMAP, 0,
				       mun_views[i].va,
				       mun_views[i].len, 0) < 0) {
			/* Cannot happen (reserved above) — never
			 * silent: the invariant is the fix's core. */
			os_info("[viewswap] munmap op dropped "
				"post-reserve — INVARIANT BROKEN "
				"(pid %lu)\n", (unsigned long)c->pid);
			break;
		}
	return 0;
}

/* mprotect(2): whole-VMA changes keep the wholesale VMA prot (the
 * fault repair maps back at it). Sub-run changes (page-aligned,
 * inside ONE VMA) are page-precise: the VMA keeps its base prot,
 * PROT_NONE arms a guard (kernel state + NOACCESS view op — the
 * musl mallocng meta-area pattern), any other prot kills the guards
 * under the range (Linux: the change wins). A real mprotect(RW) on a
 * COW VMA still forces a private copy first — unsupported (M4). */
static unsigned long long sys_mprotect(struct uml_nt_stub_conn *c,
				       const unsigned long long *a)
{
	unsigned long long addr = a[0], len = a[1];
	unsigned long long cur, end;
	unsigned prot = linux_prot_to_nt((u32)a[2]);
	struct uml_nt_vma *v;
	int nops = 0;

	if ((addr | len) & (UML_NT_FAULT_PAGE_SIZE - 1) || len == 0 ||
	    addr + len < addr)
		return SC_RET(SC_EINVAL);
	/* D27: mprotect over a deferred region materializes it (the
	 * walk below needs VMAs; a deferred region is invisible). */
	if (uml_nt_lazy_overlap(c, addr, addr + len)) {
		if (uml_nt_lazy_eager(c, addr, addr + len) < 0)
			return SC_RET(SC_ENOMEM);
	}
	end = addr + len;
	for (cur = addr; cur < end; ) {
		v = uml_nt_vma_find(c->mm, cur);
		if (v == NULL || v->end <= cur) {
			os_info("[syscall] mprotect 0x%llx+%llu: not inside "
				"mapped VMAs (hole at 0x%llx)\n",
				addr, len, cur);
			return SC_RET(SC_ENOMEM);
		}
		if ((v->flags & UML_NT_VMA_COW) &&
		    !(v->flags & UML_NT_VMA_FILE)) {
			os_info("[syscall] mprotect on COW VMA — unsupported "
				"(M4)\n");
			return SC_RET(SC_ENOSYS);
		}
		if (!(v->flags & UML_NT_VMA_FILE))
			nops++;
		cur = (end < v->end) ? end : v->end;
	}
	if (nops == 0) {
		/* File VMAs keep the union-privileged RWX view (vma.h
		 * note): a restriction (glibc's RELRO mprotect, which
		 * may span multiple chunk VMAs when a large library is
		 * split across buddy blocks) would brick later refills
		 * and fault repairs for no boot benefit — ack the call,
		 * change nothing. Guards under the range still die (the
		 * change wins). */
		int killed = uml_nt_guard_del_range(c->mm, addr, end);

		os_info("[syscall] mprotect 0x%llx+%llu -> 0x%x (file "
			"VMA — view stays RWX, %d guard(s) cleared)\n",
			addr, len, prot, killed);
		return 0;
	}
	/* M5.6a root-cause fix: the view PROTECT ops are reserved BEFORE
	 * the guard state / VMA prot moves — a dropped op here leaves the
	 * fault truth (the guard table / VMA prot) and the stub's view
	 * silently diverged (e.g. a NOACCESS guard the guest writes
	 * straight through). Refusal is loud, Linux-shaped. */
	if (uml_nt_sc_plan_reserve(c, nops) < 0) {
		os_info("[syscall] mprotect 0x%llx+%llu: view-swap plan "
			"full — ENOMEM\n", addr, len);
		return SC_RET(SC_ENOMEM);
	}
	for (cur = addr; cur < end; ) {
		unsigned long long piece, plen;
		int killed;

		v = uml_nt_vma_find(c->mm, cur);
		if (v == NULL || v->end <= cur)
			return SC_RET(SC_ENOMEM);
		piece = (end < v->end) ? end : v->end;
		plen = piece - cur;
		killed = uml_nt_guard_del_range(c->mm, cur, piece);
		if (v->flags & UML_NT_VMA_FILE) {
			cur = piece;
			continue;
		}
		if (cur == v->start && piece == v->end) {
			if (uml_nt_vma_chg(c->mm, cur, piece, prot) < 0)
				return SC_RET(SC_ENOMEM);
			/* An mprotect that makes a range exec-able for the
			 * FIRST time sweeps it too (D20 (a) — an unpatched
			 * guest syscall would be a real host syscall). Anon
			 * pages sweep to zero patches; file VMAs already
			 * swept at map (returned above). */
			if ((a[2] & SC_PROT_EXEC) &&
			    uml_nt_mmap_sweep(c, cur, plen) < 0)
				return SC_RET(SC_EFAULT);
			os_info("[syscall] mprotect 0x%llx+%llu -> 0x%x "
				"(whole VMA, was lprot 0x%llx, %d guard(s) "
				"cleared)\n", cur, plen, prot, a[2], killed);
		} else {
			if (prot == UML_NT_PAGE_NOACCESS) {
				if (uml_nt_guard_add(c->mm, cur, piece) < 0)
					return SC_RET(SC_ENOMEM);
			} else if ((a[2] & SC_PROT_EXEC) &&
				   uml_nt_mmap_sweep(c, cur, plen) < 0) {
				return SC_RET(SC_EFAULT);
			}
			os_info("[syscall] mprotect 0x%llx+%llu -> 0x%x "
				"(sub-run, was lprot 0x%llx, %d guard(s) %s)\n",
				cur, plen, prot, a[2], killed,
				(prot == UML_NT_PAGE_NOACCESS) ? "armed" :
				"cleared");
		}
		uml_nt_sc_plan_add(c, UML_NT_FOP_PROTECT, prot, cur,
				   plen, 0);
		cur = piece;
	}
	return 0;
}

/* clock_gettime(2): ns-since-boot (os_nsecs, QPC) split into the
 * timespec the guest asked for. CLOCK_MONOTONIC (1), CLOCK_REALTIME
 * (0) and CLOCK_BOOTTIME (7) all map to it — the kernel owns no
 * wall-clock offset (the sysbench gate times a monotonic window) and
 * this guest never suspends, so boottime == monotonic. */
static unsigned long long sys_clock_gettime(struct uml_nt_stub_conn *c,
					    const unsigned long long *a)
{
	long long nsecs;
	unsigned long long buf[2];

	/* S95: clockid 5 (CLOCK_MONOTONIC_RAW) returned -EINVAL and that is a
	 * bug, not a policy: no clock in the Linux ABI may be unanswerable to a
	 * guest that is only asking what time it is. Referee 42341779431 showed
	 * login ask for it after the syslog sendto — one more thing that would
	 * have made it give up. Answer every standard clockid; only the ones the
	 * ABI does not define (>= 12) keep EINVAL. Realtime vs monotonic differ
	 * only in what zero means, and this guest boots once and never suspends,
	 * so one boot-clock serves them all — but it says which one it saw. */
	if (a[0] >= 12)
		return SC_RET(SC_EINVAL);
	if (a[0] != 0 && a[0] != 1 && a[0] != 7 && !c->clock_odd_n)
		c->clock_odd_n++;
	if (a[1] == 0)
		return SC_RET(SC_EFAULT);
	nsecs = os_nsecs();
	buf[0] = (unsigned long long)(nsecs / 1000000000LL);
	buf[1] = (unsigned long long)(nsecs % 1000000000LL);
	if (uml_nt_uacc_walk(c->mm, uml_boot.physmem_base, a[1], 16,
			     (char *)buf, UML_NT_UACC_TO_GUEST) < 0)
		return SC_RET(SC_EFAULT);
	return 0;
}

/* rt_sigprocmask(2): signals are M4; the POC answers "mask was
 * empty" (zero the oldset the caller asked back) and succeeds. */static unsigned long long sys_sigprocmask(struct uml_nt_stub_conn *c,
					  const unsigned long long *a)
{
	if (a[2] != 0 && a[3] >= 8) {
		if (uml_nt_uacc_walk(c->mm, uml_boot.physmem_base,
				     a[2], 8, NULL,
				     UML_NT_UACC_ZERO_GUEST) < 0)
			return SC_RET(SC_EFAULT);
	}
	return 0;
}

/* M4.2: the REAL fork — the generic copy_process machinery through
 * the sys_call_table (upstream handle_syscall parity). The conn seed
 * hands the child conn its address space at birth (init_new_context
 * runs inside dup_mm); copy_thread gives the child a cold stack at
 * fork_handler whose userspace() loop serves its own conn; blocking
 * waits ride schedule(). The parent re-protect ops stream with the
 * fork answer (retval parked while plan_left > 0). */
static unsigned long long sys_fork_real(struct uml_nt_stub_conn *c,
					struct uml_nt_stub_data *d,
					const unsigned long long *a,
					unsigned long long nr)
{
	unsigned long long ret;
	/* map 053 item 1, task-backed path (the POC hook's diag never
	 * fires for systemd): the parent's live regs at the fork
	 * round. Snapshot AFTER the sync — current_pt_regs is one
	 * round STALE before conn_pull_regs lands the trap state
	 * (M4.2), so a pre-sync snapshot compares stale vs live and
	 * false-positives every round. If the parent ever carries
	 * _Fork+0x23's cluster in a callee-saved reg here, the
	 * save/restore path is the vector; if the values CHANGE
	 * across the round, the round smeared them. */
	struct uml_pt_regs *pr = &current_pt_regs()->regs;
	unsigned long long rbx, rbp, r12, r13, r14, r15;

	uml_nt_sync_trap_regs(&current_pt_regs()->regs, d);
	rbx = REGS_BX(pr->gp);
	rbp = REGS_BP(pr->gp);
	r12 = REGS_R12(pr->gp);
	r13 = REGS_R13(pr->gp);
	r14 = REGS_R14(pr->gp);
	r15 = REGS_R15(pr->gp);
	os_info("[syscall] fork round nr=%llu: parent rip=0x%llx "
		"rbx=0x%llx rbp=0x%llx r12=0x%llx r13=0x%llx r14=0x%llx "
		"r15=0x%llx\n", nr, REGS_IP(pr->gp), rbx, rbp, r12, r13,
		r14, r15);
	uml_nt_fork_arm(c, d->regs.rsp);
	ret = call_vfs(c, nr, a); /* generic fork/clone → copy_process */
	uml_nt_fork_disarm();
	uml_nt_fork_note(c, (long long)ret, c->exec_path);	/* S492 (3) */
	if (REGS_BX(pr->gp) != rbx || REGS_BP(pr->gp) != rbp ||
	    REGS_R12(pr->gp) != r12 || REGS_R13(pr->gp) != r13 ||
	    REGS_R14(pr->gp) != r14 || REGS_R15(pr->gp) != r15)
		os_info("[syscall] fork round SMEARED parent regs: "
			"rbx 0x%llx->0x%llx rbp 0x%llx->0x%llx "
			"r12 0x%llx->0x%llx r13 0x%llx->0x%llx "
			"r14 0x%llx->0x%llx r15 0x%llx->0x%llx\n",
			rbx, REGS_BX(pr->gp), rbp, REGS_BP(pr->gp),
			r12, REGS_R12(pr->gp), r13, REGS_R13(pr->gp),
			r14, REGS_R14(pr->gp), r15, REGS_R15(pr->gp));
	if ((long long)ret >= 0) {
		uml_nt_fork_reprotect_parent(c);
	} else {
		os_info("[syscall] fork nr=%llu failed: %lld\n", nr,
			(long long)ret);
	}
	return ret;
}

/* execve (below) destroys the conn MID-DISPATCH on success: exec_mmap
 * drops the old mm (destroy_context → mmctx_destroy frees the conn and
 * unmaps d) and binfmt_umlnt loads the new image into a NEW conn —
 * start_thread wrote its entry into current_pt_regs. The handler must
 * not touch c or d afterwards; serve_conn consumes this flag (and
 * bails the protocol round — the dead stub gets no evt_out) and the
 * userspace() loop restarts on the new conn. */
static int exec_pending;
/* S499: [argv] budget — eight execs, every element of each. Shared with
 * skas/binfmt.c (the caller line and the loader line are a comparison). */
int uml_nt_exec_argv_log;

/* S501 (A): uml_nt_ab=0|1|2 — the shell variant lever (see sys_execve). */
int uml_nt_ab_get(void)
{
	static int ab = -1;
	int i;

	if (ab >= 0)
		return ab;
	ab = 0;
	for (i = 0; i < uml_boot.argc; i++) {
		const char *a = uml_boot.argv[i];

		if (a == NULL || __builtin_strncmp(a, "uml_nt_ab=", 10) != 0)
			continue;
		ab = (a[10] == '1') ? 1 : (a[10] == '2') ? 2 : 0;
	}
	if (ab != 0)
		os_info("[ab] lever uml_nt_ab=%d — the login chain's shell is "
			"exec'd as variant %s\n", ab,
			ab == 1 ? "bash --noprofile --norc" : "/bin/sh -i");
	return ab;
}
static int ioctl_once; /* M5.1c.3 diag: the ioctl-done breadcrumb, once */

int uml_nt_syscall_consume_exec(void)
{
	int p = exec_pending;

	exec_pending = 0;
	return p;
}

/* execve(2): kernel_execve in THIS task's context (the pump thread —
 * upstream parity: the syscall runs in the guest task's kernel
 * thread; init is a user_mode_thread, so no PF_KTHREAD refusal).
 * Strings walk guest memory through the D15 uacc — argv/envp are
 * guest pointer arrays. Success never returns to the guest caller. */
static unsigned long long sys_execve(struct uml_nt_stub_conn *c,
				     const unsigned long long *a)
{
	/* argv + envp strings in one flat slab (64 × 513 ≈ 33 KB —
	 * kvmalloc, not the 16 KB task stack). */
#define UML_NT_EXEC_MAX_STR 32u
#define UML_NT_EXEC_STRLEN  512u
	char path[UML_NT_EXEC_STRLEN + 1];
	char (*strs)[UML_NT_EXEC_STRLEN + 1];
	const char **kargv, **kenvp;
	unsigned long long gptr[UML_NT_EXEC_MAX_STR];
	unsigned long long i, nav = 0, nev = 0;
	int rc;

	if (a[0] == 0) {
		os_info("[syscall] execve: NULL path (argv 0x%llx)\n",
			a[1]);
		return SC_RET(SC_EFAULT);
	}
	if (uml_nt_uacc_strncpy(path, c->mm, uml_boot.physmem_base, a[0],
				UML_NT_EXEC_STRLEN) < 0) {
		os_info("[syscall] execve: path 0x%llx unmapped\n", a[0]);
		return SC_RET(SC_EFAULT);
	}

	strs = kvmalloc((UML_NT_EXEC_MAX_STR * 2) * sizeof(*strs),
			GFP_KERNEL);
	kargv = kvmalloc((UML_NT_EXEC_MAX_STR + 1) * sizeof(*kargv),
			 GFP_KERNEL);
	kenvp = kvmalloc((UML_NT_EXEC_MAX_STR + 1) * sizeof(*kenvp),
			 GFP_KERNEL);
	if (strs == NULL || kargv == NULL || kenvp == NULL) {
		kvfree(strs);
		kvfree(kargv);
		kvfree(kenvp);
		os_info("[syscall] execve(%s): kvmalloc failed\n", path);
		return SC_RET(SC_ENOMEM);
	}

	if (a[1] != 0) {
		for (i = 0; i < UML_NT_EXEC_MAX_STR; i++) {
			unsigned long long p;

			if (uml_nt_uacc_walk(c->mm, uml_boot.physmem_base,
					     a[1] + i * 8, 8, (char *)&p,
					     UML_NT_UACC_FROM_GUEST) < 0)
				goto efault;
			if (p == 0)
				break;
			if (uml_nt_uacc_strncpy(strs[nav], c->mm,
						uml_boot.physmem_base, p,
						UML_NT_EXEC_STRLEN) < 0)
				goto efault;
			kargv[nav] = strs[nav];
			gptr[nav] = p;
			nav++;
		}
	}
	if (a[2] != 0) {
		for (i = 0; i < UML_NT_EXEC_MAX_STR; i++) {
			unsigned long long p;

			if (uml_nt_uacc_walk(c->mm, uml_boot.physmem_base,
					     a[2] + i * 8, 8, (char *)&p,
					     UML_NT_UACC_FROM_GUEST) < 0)
				goto efault;
			if (p == 0)
				break;
			if (uml_nt_uacc_strncpy(
				    strs[UML_NT_EXEC_MAX_STR + nev], c->mm,
				    uml_boot.physmem_base, p,
				    UML_NT_EXEC_STRLEN) < 0)
				goto efault;
			kenvp[nev] = strs[UML_NT_EXEC_MAX_STR + nev];
			nev++;
		}
	}
	kargv[nav] = NULL;
	kenvp[nev] = NULL;
	os_info("[syscall] execve(%s): %llu argv, %llu envp — calling "
		"kernel_execve\n", path, nav, nev);
	/* S499 (1): ARGV INTEGRITY, caller half. "execve(/usr/bin/id): 2 argv"
	 * is a COUNT, and a count cannot show that an element came back rotated
	 * or that one argument was split on its space ("id -u" -> "-u","id").
	 * Name every element with its pointer and length, for the first eight
	 * execs of the login chain, so the binfmt's own [argv] line has
	 * something to be compared against instead of trusted. */
	/* LOGIN CHAIN ONLY. The first cut keyed on "absolute path" and the
	 * budget was spent by systemd's own generators before login ever ran:
	 * eight slots, eight execs, and the one exec that matters (the shell)
	 * never printed. The chain flags are the honest gate. */
	if (uml_nt_exec_argv_log < 8 &&
	    (uml_nt_conn_is_login(c) || c->chain_login)) {
		uml_nt_exec_argv_log++;
		os_info("[argv] caller pid=%d path=\"%.40s\" argc=%llu envp=%llu "
			"argvp=0x%llx\n", (int)c->pid, path, nav, nev, a[1]);
		for (i = 0; i < nav && i < 8; i++)
			os_info("[argv]   a[%llu] ptr=0x%llx len=%llu \"%.48s\"\n",
				i, gptr[i],
				(unsigned long long)strlen(kargv[i]),
				kargv[i]);
	}
	/* S499 (2): FD IDENTITY at the moment of the exec — the question 498
	 * left open is "is the shell's stdin the console at all?". The fd table
	 * survives exec, so this is the shell's own view of fd 0/1/2. Login
	 * chain only: systemd's generators answer "null" 150 times and say
	 * nothing about the shell. */
	if (uml_nt_conn_is_login(c) || c->chain_login)
		uml_nt_console_note_exec_fds((int)c->pid);
	/* M5.6a [pivot trace]: the conn this exec birth creates adopts
	 * this name (mmctx_init → uml_nt_fork_seed) — the TF trace arms
	 * for the login class only, and every pivot line names the
	 * binary. */
	{
		int st0 = (int)uml_nt_console_gate.stage;

		/* S487 (1): the conn doing the exec is the only thing that knows
		 * whether the birth belongs to the login chain — record it before
		 * the kernel builds the new mm (the birth applies it in
		 * uml_nt_fork_seed). */
		uml_nt_exec_source_note(uml_nt_conn_is_login(c),
					(int)c->chain_login, (int)c->pid);
		uml_nt_exec_path_set(path);
		/* S486 (2): the stage machine's move, with the conn that caused it.
		 * Task 486's hypothesis H says the conn that becomes bash does not
		 * carry chain_login, so the value may move while the gate stays
		 * shut — this line and [stage-seen] say which of the two happened. */
		uml_nt_console_note_stage(st0, (int)uml_nt_console_gate.stage,
					  (int)c->pid,
					  uml_nt_conn_is_login(c),
					  (int)c->chain_login, "exec");
	}

	/* S501 (A): THE SHELL VARIANT LEVER. 498/499 could not tell "the shell
	 * never reaches a console read" apart from "the shell exits on its way
	 * there": both look like a marker nobody reads. The lever makes the two
	 * comparable inside one boot, chosen by cmdline:
	 *   uml_nt_ab=0  off (default; every earlier referee stays comparable)
	 *   uml_nt_ab=1  the shell runs with --noprofile --norc
	 *   uml_nt_ab=2  the shell becomes /bin/sh -i
	 * Only a login-chain shell exec is touched, and it says so. */
	if (uml_nt_ab_get() != 0 && uml_nt_exec_path_is_shell(path) &&
	    (uml_nt_conn_is_login(c) || c->chain_login)) {
		int variant = uml_nt_ab_get();

		os_info("[ab] variant=%d exec=\"%.40s\" argc=%llu orig_argv0=\"%.24s\"\n",
			variant, path, nav, nav > 0 ? kargv[0] : "");
		if (variant == 1 && nav + 2 < (unsigned long long)UML_NT_EXEC_MAX_STR) {
			/* keep argv[0] (the login shell's "-bash"), add the two
			 * flags that switch Debian's startup files off */
			__builtin_strncpy(strs[UML_NT_EXEC_MAX_STR - 2],
					  "--noprofile", UML_NT_EXEC_STRLEN);
			__builtin_strncpy(strs[UML_NT_EXEC_MAX_STR - 1],
					  "--norc", UML_NT_EXEC_STRLEN);
			kargv[nav] = strs[UML_NT_EXEC_MAX_STR - 2];
			kargv[nav + 1] = strs[UML_NT_EXEC_MAX_STR - 1];
			kargv[nav + 2] = NULL;
			nav += 2;
			os_info("[ab] argv now: a[0]=\"%.24s\" a[1]=--noprofile "
				"a[2]=--norc argc=%llu\n", kargv[0], nav);
		} else if (variant == 2) {
			__builtin_strncpy(path, "/bin/sh",
					  sizeof(path));
			kargv[0] = "/bin/sh";
			kargv[1] = "-i";
			kargv[2] = NULL;
			nav = 2;
			os_info("[ab] exec rewritten to /bin/sh -i (argc=2)\n");
		}
	}
	rc = kernel_execve(path, kargv, kenvp);
	kvfree(kargv);
	kvfree(kenvp);
	kvfree(strs);
	if (rc == 0) {
		exec_pending = 1;
		return 0; /* the guest caller no longer exists */
	}
	/* S487 (1): a failed exec must not leave a chain claim armed for a
	 * later birth that never came from this conn. */
	uml_nt_exec_source_clear();
	os_info("[syscall] execve(%s): failed rc=%d\n", path, rc);
	return (unsigned long long)(long long)rc;

efault:
	kvfree(kargv);
	kvfree(kenvp);
	kvfree(strs);
	os_info("[syscall] execve(%s): argv/envp walk faulted at "
		"[%llu argv, %llu envp]\n", path, nav, nev);
	return SC_RET(SC_EFAULT);
}

/* arch_prctl — musl TLS (S4c2). ARCH_SET_FS records the guest TLS
 * pointer in the conn and publishes it to the stub (d->fs_base); the
 * stub re-applies it at every resume into guest code (D18 — Windows
 * scheduling does not preserve a user FS base, probes/fsgsbase S4c
 * evidence; upstream keeps the base in the task regs, Linux-side).
 * The pointer must be guest-mapped: validated through the same
 * uaccess walk every other handler uses. ARCH_GET_FS returns it —
 * the *addr writeback is deferred until a caller needs it (musl
 * never queries). */
#define UML_NT_ARCH_SET_FS 0x1002ull
#define UML_NT_ARCH_GET_FS 0x1003ull

static unsigned long long sys_arch_prctl(struct uml_nt_stub_conn *c,
					 struct uml_nt_stub_data *d,
					 const unsigned long long *a)
{
	switch (a[0]) {
	case UML_NT_ARCH_SET_FS:
		/* The TLS pointer is a plain pointer, NOT a string —
		 * validate by VMA containment (the same lookup the
		 * walker translates through). A strncpy here "faults"
		 * on any tp whose first byte is not NUL. */
		if (a[1] == 0 ||
		    uml_nt_vma_translate(c->mm, a[1], 1) < 0) {
			os_info("[syscall] arch_prctl(SET_FS, 0x%llx): "
				"tp unmapped\n", a[1]);
			return SC_RET(SC_EFAULT);
		}
		c->fs_base = a[1];
		d->fs_base = a[1];
		os_info("[syscall] arch_prctl(SET_FS, 0x%llx): recorded\n",
			a[1]);
		return 0;
	case UML_NT_ARCH_GET_FS:
		return c->fs_base;
	default:
		os_info("[syscall] arch_prctl(cmd=0x%llx): unsupported\n",
			a[0]);
		return SC_RET(SC_EINVAL);
	}
}

/* prctl(2) — M5.4 c3 (systemd): the process-option cluster. Per-conn
 * state only (this conn IS the guest process): PR_SET_NAME stores
 * the 16-byte comm (guest string via the D15 walker — shows up in
 * "Comm:" panics), PDEATHSIG/DUMPABLE/NO_NEW_PRIVS are recorded and
 * ack'd. Unknown options = -EINVAL (systemd tolerates; a blanket 0
 * would lie about Getmm). */
#define UML_NT_PR_SET_PDEATHSIG  1
#define UML_NT_PR_GET_PDEATHSIG  2
#define UML_NT_PR_SET_DUMPABLE   4
#define UML_NT_PR_GET_DUMPABLE   5
#define UML_NT_PR_SET_NAME       15
#define UML_NT_PR_GET_NAME       16
#define UML_NT_PR_SET_NO_NEW_PRIVS 38

static unsigned long long sys_prctl(struct uml_nt_stub_conn *c,
				    const unsigned long long *a)
{
	char name[16];
	int i;

	switch (a[0]) {
	case UML_NT_PR_SET_NAME:
		if (uml_nt_uacc_strncpy(name, c->mm, uml_boot.physmem_base,
					a[1], sizeof(name) - 1) < 0)
			return SC_RET(SC_EFAULT);
		name[sizeof(name) - 1] = 0;
		for (i = 0; i < (int)sizeof(c->comm) && name[i]; i++)
			c->comm[i] = name[i];
		c->comm[i] = 0;
		return 0;
	case UML_NT_PR_GET_NAME:
		if (uml_nt_uacc_walk(c->mm, uml_boot.physmem_base, a[1],
				     sizeof(c->comm), c->comm,
				     UML_NT_UACC_TO_GUEST) < 0)
			return SC_RET(SC_EFAULT);
		return 0;
	case UML_NT_PR_SET_PDEATHSIG:
		c->pdeathsig = (u32)a[1];
		return 0;
	case UML_NT_PR_GET_PDEATHSIG:
		if (uml_nt_uacc_walk(c->mm, uml_boot.physmem_base, a[1],
				     sizeof(c->pdeathsig),
				     (char *)&c->pdeathsig,
				     UML_NT_UACC_TO_GUEST) < 0)
			return SC_RET(SC_EFAULT);
		return 0;
	case UML_NT_PR_SET_DUMPABLE:
		c->dumpable = (a[1] == 1);
		return 0;
	case UML_NT_PR_GET_DUMPABLE:
		return c->dumpable ? 1 : 0;
	case UML_NT_PR_SET_NO_NEW_PRIVS:
		c->no_new_privs = (a[1] != 0);
		return 0;
	default:
		os_info("[syscall] prctl(cmd=%llu): unsupported — "
			"EINVAL\n", a[0]);
		return SC_RET(SC_EINVAL);
	}
}

/* ---- M5.4 c3: the malloc-assertion predicate capture ----
 *
 * Astra decode (archive astra-m55a-oneshot-blocked-d21.md §2) pinned
 * the PID1 ABRT family on a glibc malloc assertion: __libc_message()
 * formats "Fatal glibc error: malloc assertion failure in %s: %s\n"
 * (the malloc function + the failed predicate), writev()s it to fd 2,
 * mmaps an anonymous copy of the message (__abort_msg — the final
 * PID1 mmap at 0x605c0000 in run 36891891282) and only then
 * abort() -> raise() reaches the tgkill trap the [abrt] tripwire
 * already watches. Neither the iovecs nor the message text was ever
 * captured (the console shows no such line — SYSTEMD_LOG_TARGET does
 * not control libc's direct fd-2 output). Per the approved request:
 * capture the fd-2 iovecs at the writev, or the __abort_msg string
 * at the tgkill — either yields the real {function, predicate} pair
 * so the corrupting-writer hunt starts from data. NO speculative
 * fix (zeroing stack/env/SIMD is explicitly out until this lands). */

/* Bounded guest-string read (walker FROM_GUEST — read-only, no sink
 * needed, no COW surgery). NUL-terminates within cap; returns the
 * string length, -1 when the bytes are unmappable. */
static int abrt_read_str(struct uml_nt_stub_conn *c, unsigned long long va,
			 char *out, int cap)
{
	if (uml_nt_uacc_walk(c->mm, uml_boot.physmem_base, va, cap, out,
			     UML_NT_UACC_FROM_GUEST) < 0)
		return -1;
	out[cap - 1] = 0;
	return (int)strnlen(out, cap);
}

/* os_info caps one line at 256 bytes (the R9 lesson: buf 256, cut
 * ~249) — chunk the message at 110. */
static void abrt_dump_text(const char *s, int len)
{
	int pos = 0, part = 0;

	while (pos < len && part < 5) {
		char chunk[112];
		int n = len - pos;

		if (n > (int)sizeof(chunk) - 1)
			n = (int)sizeof(chunk) - 1;
		memcpy(chunk, s + pos, n);
		chunk[n] = 0;
		os_info("[abrt] msg[%d]: \"%s\"\n", part, chunk);
		pos += n;
		part++;
	}
}

/* Record one successful mmap result (the dispatch tail calls this
 * for nr 9) — the tgkill-side capture's candidate ring. */
static void abrt_mmap_note(struct uml_nt_stub_conn *c,
			   unsigned long long ret)
{
	c->mmap_recent[c->mmap_recent_head] = ret;
	c->mmap_recent_head = (c->mmap_recent_head + 1) % 4;
	if (c->mmap_recent_n < 4)
		c->mmap_recent_n++;
}

/* The glibc fatal-message family (run 36898314217 decoded the OTHER
 * kind: malloc_printerr's plain strings — "malloc(): smallbin double
 * linked list corrupted" — carry the predicate in the message itself,
 * no %s args, and do NOT start with "Fatal glibc error"). */
static const char *const abrt_pfx[] = {
	"Fatal glibc ", "malloc():", "free():", "realloc():",
	"memalign():",
	/* glibc 2.36 malloc_printerr strings WITHOUT a function prefix
	 * (verified in the image's libc.so.6: 0x19805d = "corrupted
	 * double-linked list") — run 36919012169's task-1 abort fired
	 * through the writev (iov {libc+0x19805d, 28} in the raise
	 * dump) while the table missed it silently. */
	"corrupted", "invalid", "munmap", "unknown",
};

static int abrt_text_match(const char *s, int n)
{
	int p;

	for (p = 0; p < (int)ARRAY_SIZE(abrt_pfx); p++) {
		size_t len = strlen(abrt_pfx[p]);

		if (n >= (int)len && strncmp(s, abrt_pfx[p], len) == 0)
			return 1;
	}
	return 0;
}

/* The tgkill-half capture (primary per Astra §2). Two routes:
 *
 * 1. DIRECT — the raise frame carries the __abort_msg pointer at
 *    rsp+0x20 (0x605c0000 in BOTH the PID1 decode and every child
 *    dump): peek the message text there. Printable-ASCII gated.
 * 2. RING — this conn's recent successful mmap results, prefix-
 *    matched against the fatal-message family.
 *
 * Run 36898314217 (children aborting "malloc(): smallbin double
 * linked list corrupted") proved the prefix must cover the
 * malloc_printerr family too — the first capture stayed silent on
 * exactly those aborts. */
static void abrt_msg_capture(struct uml_nt_stub_conn *c,
			     unsigned long long msg_va)
{
	static int ncaptured, nmiss;
	char s[448];

	if (!uml_nt_heavy_on())
		return;
	int k;

	if (ncaptured >= 3)
		return;
	if (msg_va) {
		int got = abrt_read_str(c, msg_va, s, sizeof(s));
		int i, printable = got > 8;

		for (i = 0; printable && i < 8; i++)
			if ((s[i] < 0x20 || s[i] > 0x7e) && s[i] != '\n')
				printable = 0;
		if (printable) {
			ncaptured++;
			os_info("[abrt] message @0x%llx (frame rsp+0x20, "
				"task %d)\n", msg_va,
				current ? current->pid : 0);
			abrt_dump_text(s, got);
			return;
		}
		/* The peek verdict (hex, first 32 bytes): the
		 * __abort_msg copy is a WRITE INTO A FRESH ANON RUN —
		 * a zero/garbage read-back here would make the
		 * abort_msg path a live witness of the same
		 * fresh-mapping consistency class the heap corruption
		 * suspects (run 36905053855: the peek failed with the
		 * ring holding the mapping — say WHY). */
		if (nmiss < 1) {
			nmiss = 1;
			if (got < 0)
				os_info("[abrt] peek 0x%llx: walk failed "
					"(got=%d) — the abort_msg VMA is "
					"gone/unmapped at tgkill\n",
					msg_va, got);
			else {
				os_info("[abrt] peek 0x%llx got=%d hex:",
					msg_va, got);
				for (i = 0; i < 32; i += 8)
					os_info(" "
					"%02x%02x%02x%02x%02x%02x%02x%02x",
					s[i], s[i + 1], s[i + 2],
					s[i + 3], s[i + 4], s[i + 5],
					s[i + 6], s[i + 7]);
				os_info("\n");
			}
		}
	}
	for (k = 0; k < c->mmap_recent_n; k++) {
		unsigned long long va;
		int idx, got;

		idx = (c->mmap_recent_head + 3 - k) % 4;
		va = c->mmap_recent[idx];
		got = abrt_read_str(c, va, s, sizeof(s));
		if (got <= 0 || !abrt_text_match(s, got))
			continue;
		ncaptured++;
		os_info("[abrt] __abort_msg @0x%llx (mmap candidate %d/%d, "
			"task %d)\n", va, k + 1, c->mmap_recent_n,
			current ? current->pid : 0);
		abrt_dump_text(s, got);
		return;
	}
	/* The miss diag (once): ring contents + the peek verdict — the
	 * writer hunt reads the NEXT capture's shape from here. */
	if (nmiss < 1) {
		nmiss = 1;
		os_info("[abrt] capture miss: ring n=%d head=%d "
			"{0x%llx,0x%llx,0x%llx,0x%llx} msg_va=0x%llx "
			"(task %d)\n", c->mmap_recent_n,
			c->mmap_recent_head, c->mmap_recent[0],
			c->mmap_recent[1], c->mmap_recent[2],
			c->mmap_recent[3], msg_va,
			current ? current->pid : 0);
	}
}

/* K3 starhost (referee 37133302551 decode): the ARENA/BIN audit at
 * the abort. "corrupted double-linked list" = unlink_chunk's
 * fd->bk != p || bk->fd != p (image libc 2.36, BuildID 93ac61ec…:
 * unlink_chunk at file 0x95060, the plain string at rodata
 * 0x19805d, printerr call site 0x9510f — detector ret 0x95114).
 * The tcache struct dump is blind to this family (bins live
 * outside it; the heapwalk checks chain geometry, never bin
 * back-pointers). iov[0] points AT the message string in libc
 * rodata (glibc's __libc_message iovecs reference the printerr
 * string in place): an EXACT (len+bytes) match against the
 * printerr table yields the string's rodata offset → libc_base →
 * main_arena (+0x1d3c60 — verified: iov0 0x6076805d + 0x3bc03 =
 * 0x607a3c60 = [rbp+0] in run 37133302551). Self-checks gate
 * every walk (av->top in heap, unsorted head shape) — a wrong
 * derivation skips loudly, never walks garbage. The audit checks
 * every bin head's fd->bk/bk->fd pairing (the unlink predicate at
 * the boundary), always walks the unsorted member chain (≤16), and
 * walks any failed bin's chain — the first desync = the poisoned
 * chunk, printed with run_off + raw qwords + neighbor headers.
 * Plus a stack scan above rbp for libc-text qwords: offline, the
 * first hit past the unlink frame names unlink_chunk's CALLER
 * (_int_malloc / _int_free / malloc_consolidate). */
static const struct {
	unsigned int off;
	const char *msg;
} abrt_strtab[] = {
	{ 0x198040, "corrupted size vs. prev_size" },
	{ 0x19805d, "corrupted double-linked list" },
	{ 0x1980b1, "free(): invalid pointer" },
	{ 0x1980c9, "free(): invalid size" },
	{ 0x1980de, "invalid fastbin entry (free)" },
	{ 0x198159, "malloc(): corrupted top size" },
	{ 0x19cf30, "corrupted double-linked list (not small)" },
	{ 0x19cfc8, "corrupted size vs. prev_size in fastbins" },
	{ 0x19d038, "free(): too many chunks detected in tcache" },
	{ 0x19d068, "free(): unaligned chunk detected in tcache 2" },
	{ 0x19d098, "free(): double free detected in tcache 2" },
	{ 0x19d0c8, "free(): invalid next size (fast)" },
	{ 0x19d0f0, "double free or corruption (fasttop)" },
	{ 0x19d118, "double free or corruption (top)" },
	{ 0x19d138, "double free or corruption (out)" },
	{ 0x19d158, "double free or corruption (!prev)" },
	{ 0x19d180, "free(): invalid next size (normal)" },
	{ 0x19d1a8, "corrupted size vs. prev_size while consolidating" },
	{ 0x19d1e0, "free(): corrupted unsorted chunks" },
	{ 0x19d480, "malloc(): unaligned fastbin chunk detected 2" },
	{ 0x19d4b0, "malloc(): unaligned fastbin chunk detected" },
	{ 0x19d4e0, "malloc(): memory corruption (fast)" },
	{ 0x19d508, "malloc(): unaligned fastbin chunk detected 3" },
	{ 0x19d538, "malloc(): smallbin double linked list corrupted" },
	{ 0x19d568, "malloc(): invalid size (unsorted)" },
	{ 0x19d590, "malloc(): invalid next size (unsorted)" },
	{ 0x19d5b8, "malloc(): mismatching next->prev_size (unsorted)" },
	{ 0x19d5f0, "malloc(): unsorted double linked list corrupted" },
	{ 0x19d620, "malloc(): invalid next->prev_inuse (unsorted)" },
	{ 0x19d650, "malloc(): largebin double linked list corrupted (nextsize)" },
	{ 0x19d690, "malloc(): largebin double linked list corrupted (bk)" },
	{ 0x19d6c8, "malloc(): unaligned tcache chunk detected" },
	{ 0x19d6f8, "malloc(): corrupted unsorted chunks" },
	{ 0x19d750, "malloc(): corrupted unsorted chunks 2" },
};

/* main_arena file offset in the pinned image libc (BuildID
 * 93ac61ec5a8eb1396f9fbd350e3169a558528a40) — from __libc_malloc's
 * arena_get path (lea 0x1d3c60 at file 0x98cd8). */
#define UML_NT_MAIN_ARENA_OFF 0x1d3c60ull

static int abrt_qword(struct uml_nt_stub_conn *c,
		      unsigned long long va, unsigned long long *out)
{
	long long off = uml_nt_vma_translate(c->mm, va, 8);

	if (off < 0)
		return -1;
	*out = *(const unsigned long long *)
		(const void *)((char *)uml_boot.physmem_base + off);
	return 0;
}

/* syscall.c-local twin of stub_ctl.c's dump_guest_bytes (static
 * there) — 64-byte hex rows via os_info, read-only translate. */
static void abrt_dump_bytes(struct uml_nt_mm *mm, unsigned long long va,
			    int n, const char *tag)
{
	unsigned char buf[128];
	char line[3 * 64 + 1];
	long long off;
	int i;

	if (n > (int)sizeof(buf))
		n = (int)sizeof(buf);
	off = uml_nt_vma_translate(mm, va, n);
	if (off < 0) {
		os_info("[abrt]   %s 0x%llx: untranslatable (%lld)\n",
			tag, va, off);
		return;
	}
	memcpy(buf, (char *)uml_boot.physmem_base + off, n);
	for (i = 0; i < n; i += 64) {
		int chunk = (n - i < 64) ? n - i : 64;
		int j;

		for (j = 0; j < chunk; j++)
			snprintf(line + 3 * j, 4, "%02x ", buf[i + j]);
		os_info("[abrt]   %s 0x%llx: %s\n", tag, va + i, line);
	}
}

/* Return the desynced chunk's VA (0 = chain clean to the cap). */
static unsigned long long abrt_bin_walk(struct uml_nt_stub_conn *c,
					unsigned long long head, int idx,
					int maxwalk)
{
	unsigned long long cur;
	int k;

	if (abrt_qword(c, head + 0x10, &cur) < 0)
		return 0;
	for (k = 0; k < maxwalk && cur != head; k++) {
		unsigned long long size, fd, bk, fdbk, bkfd;
		long long coff;
		int bad;

		if (abrt_qword(c, cur + 0x8, &size) < 0 ||
		    abrt_qword(c, cur + 0x10, &fd) < 0 ||
		    abrt_qword(c, cur + 0x18, &bk) < 0) {
			os_info("[abrt]   bin[%d] member 0x%llx: "
				"untranslatable\n", idx, cur);
			break;
		}
		bad = abrt_qword(c, fd + 0x18, &fdbk) < 0 ||
		      fdbk != cur ||
		      abrt_qword(c, bk + 0x10, &bkfd) < 0 ||
		      bkfd != cur;
		coff = uml_nt_vma_translate(c->mm, cur, 8);
		os_info("[abrt]   bin[%d] member 0x%llx size=0x%llx "
			"fd=0x%llx bk=0x%llx fd->bk=%s bk->fd=%s "
			"run=0x%llx%s\n", idx, cur, size & ~7ull, fd, bk,
			fdbk == cur ? "ok" : "BAD", bkfd == cur ? "ok" : "BAD",
			coff >= 0 ? (unsigned long long)coff &
				    ~(UML_NT_PHYS_RUN_SIZE - 1) : 0,
			bad ? "  <== DESYNC" : "");
		if (bad) {
			abrt_dump_bytes(c->mm, cur, 0x40, "desync-chunk");
			abrt_dump_bytes(c->mm, fd, 0x20, "desync-fd");
			abrt_dump_bytes(c->mm, bk, 0x20, "desync-bk");
			return cur;
		}
		cur = fd;
	}
	return 0;
}

/* TWIN SCAN (K3 starhost, referee 37137513174 decode): the desync
 * state = HALF of one glibc operation's stores landed (the chunk's
 * fd/bk keep stale bin links while the head's pairing points at it,
 * or vice versa). The missing stores could not have faulted (every
 * fault prints; none did for those qwords) — so they executed
 * against a STALE VIEW of the page: a COW twin run the conn's stub
 * kept mapping after the table moved (the view-desync class — the
 * uacc fixup no-rollback hole / a wrong-offset re-MAP). The stores
 * LANDED on the twin; the twin's lineage in the [cowcopy]/[phys]
 * ledger then names the mechanism. Sweep ALL of physmem for the
 * page holding the expected-if-landed values, twice:
 *   A (arena twin): qwords at the unsorted head fd/bk + the
 *     desynced bin head fd's page offsets = {uhead, uhead, victim}
 *     (the removal+insert stores as they SHOULD look);
 *   B (chunk twin): the chunk's fd/bk = {uhead, uhead} (the
 *     unsorted-insert stores as they should look).
 * The believed pages never self-match (they hold the stale values
 * by construction). Pure flat-view qword reads — 3 per run, cheap
 * at abort time; hits print refs (a FREE run hit = an old twin
 * whose lineage the ledger still names). */
static void abrt_twin_scan(struct uml_nt_stub_conn *c,
			   unsigned long long av,
			   unsigned long long victim)
{
	const unsigned long long uhead = av + 0x60;
	const unsigned long long a_fd = (av + 0x70) & (UML_NT_PHYS_RUN_SIZE - 1);
	const unsigned long long a_bk = (av + 0x78) & (UML_NT_PHYS_RUN_SIZE - 1);
	const unsigned long long v_fd = (victim + 0x10) & (UML_NT_PHYS_RUN_SIZE - 1);
	const unsigned long long v_bk = (victim + 0x18) & (UML_NT_PHYS_RUN_SIZE - 1);
	const char *base = (const char *)uml_boot.physmem_base;
	unsigned long long run, size = uml_boot.physmem_size;
	unsigned long long hits_a = 0, hits_b = 0;
	unsigned long long vbk, bfd_off = 0;
	int have_bfd = 0;

	if (victim == 0 || size == 0)
		return;
	/* The third A-qword: the bin the victim's stale bk points into
	 * (the earlier pass's insert target) — its head fd should have
	 * become `victim`. Only when bk lands exactly on a bin head. */
	if (abrt_qword(c, victim + 0x18, &vbk) == 0 &&
	    vbk >= uhead && vbk < uhead + 126 * 16 &&
	    ((vbk - uhead) & 0xf) == 0) {
		bfd_off = (vbk + 0x10) & (UML_NT_PHYS_RUN_SIZE - 1);
		have_bfd = 1;
	}
	for (run = 0; run + UML_NT_PHYS_RUN_SIZE <= size;
		     run += UML_NT_PHYS_RUN_SIZE) {
		unsigned long long q0, q1;

		q0 = *(const unsigned long long *)(const void *)(base +
							 run + a_fd);
		if (q0 == uhead) {
			q1 = *(const unsigned long long *)(const void *)(base +
								 run + a_bk);
			if (q1 == uhead && (!have_bfd ||
			    *(const unsigned long long *)(const void *)(base +
						  run + bfd_off) == victim)) {
				hits_a++;
				if (hits_a <= 4)
					os_info("[abrt] TWIN-A run=0x%llx "
						"refs=%d: [fd]=uhead "
						"[bk]=uhead [binfd]=victim "
						"(the missing removal+insert "
						"stores landed HERE)\n", run,
						uml_nt_phys_refs(c->ph,
								 (long long)run));
			}
		}
		q0 = *(const unsigned long long *)(const void *)(base +
							 run + v_fd);
		if (q0 == uhead) {
			q1 = *(const unsigned long long *)(const void *)(base +
								 run + v_bk);
			if (q1 == uhead) {
				hits_b++;
				if (hits_b <= 4)
					os_info("[abrt] TWIN-B run=0x%llx "
						"refs=%d: chunk fd/bk = "
						"uhead/uhead (the missing "
						"insert stores landed "
						"HERE)\n", run,
						uml_nt_phys_refs(c->ph,
								 (long long)run));
			}
		}
	}
	os_info("[abrt] twin scan: %llu A-hit(s), %llu B-hit(s) over "
		"0x%llx bytes\n", hits_a, hits_b, size);
}

static void abrt_arena_audit(struct uml_nt_stub_conn *c,
			     const struct uml_nt_stub_data *d,
			     unsigned long long iov0_base,
			     unsigned long long iov0_len,
			     const char *s)
{
	unsigned long long libc_base = 0, av, top, ufd, ubk, sp, q;
	unsigned long long desync = 0;
	int i, badbins = 0, hits = 0;

	for (i = 0; i < (int)ARRAY_SIZE(abrt_strtab); i++) {
		if (strlen(abrt_strtab[i].msg) == iov0_len &&
		    !memcmp(s, abrt_strtab[i].msg, iov0_len)) {
			libc_base = iov0_base - abrt_strtab[i].off;
			break;
		}
	}
	if (libc_base == 0) {
		os_info("[abrt] arena: no strtab match (iov0 len=%llu) — "
			"bin audit skipped\n", iov0_len);
		return;
	}
	av = libc_base + UML_NT_MAIN_ARENA_OFF;
	os_info("[abrt] arena: libc_base=0x%llx main_arena=0x%llx "
		"(msg off=0x%x)\n", libc_base, av, abrt_strtab[i].off);
	/* Self-checks: av->top (+0x60) is a heap chunk; the unsorted
	 * head (chunk at av+0x60, fd/bk at +0x70/+0x78) is empty
	 * (self-linked) or in-heap. */
	if (abrt_qword(c, av + 0x60, &top) < 0 ||
	    top < c->mm->heap_start || top >= c->mm->heap_end ||
	    abrt_qword(c, av + 0x70, &ufd) < 0 ||
	    abrt_qword(c, av + 0x78, &ubk) < 0 ||
	    !((ufd == av + 0x60 && ubk == av + 0x60) ||
	      (ufd >= c->mm->heap_start && ufd < c->mm->heap_end &&
	       ubk >= c->mm->heap_start && ubk < c->mm->heap_end))) {
		os_info("[abrt] arena: self-check FAILED top=0x%llx "
			"ufd=0x%llx ubk=0x%llx heap [0x%llx,0x%llx) — "
			"derivation wrong, audit skipped\n", top, ufd, ubk,
			c->mm->heap_start, c->mm->heap_end);
		return;
	}
	os_info("[abrt] arena: top=0x%llx unsorted head fd=0x%llx "
		"bk=0x%llx\n", top, ufd, ubk);
	/* Every bin head: fd->bk == head && bk->fd == head (the unlink
	 * predicate at the boundary). bins[i] pair for bin i (1..126)
	 * lives at av+0x70+(i-1)*16; the head CHUNK is 0x10 below. */
	for (i = 1; i <= 126 && badbins < 3; i++) {
		unsigned long long head = av + 0x60 +
					  (unsigned long long)(i - 1) * 16;
		unsigned long long fd, bk, fdbk, bkfd, d2;

		if (abrt_qword(c, head + 0x10, &fd) < 0 ||
		    abrt_qword(c, head + 0x18, &bk) < 0)
			continue;
		if (fd == head && bk == head)
			continue;
		if (abrt_qword(c, fd + 0x18, &fdbk) < 0)
			fdbk = 0;
		if (abrt_qword(c, bk + 0x10, &bkfd) < 0)
			bkfd = 0;
		if (fdbk == head && bkfd == head) {
			if (i == 1) {
				d2 = abrt_bin_walk(c, head, i, 16);
				if (d2 != 0 && desync == 0)
					desync = d2;
			}
			continue;
		}
		badbins++;
		os_info("[abrt]   bin[%d] head 0x%llx fd=0x%llx "
			"bk=0x%llx fd->bk=0x%llx bk->fd=0x%llx — HEAD "
			"DESYNC\n", i, head, fd, bk, fdbk, bkfd);
		d2 = abrt_bin_walk(c, head, i, 16);
		if (d2 != 0 && desync == 0)
			desync = d2;
	}
	if (badbins == 0)
		os_info("[abrt] arena: all bin head pairings clean "
			"(unsorted member walk above)\n");
	/* The desync = a half-landed glibc store set — find the twin
	 * run the missing stores actually landed on (the view-desync
	 * class; see abrt_twin_scan). */
	if (desync != 0)
		abrt_twin_scan(c, av, desync);
	/* M5.6a P-hunter: the aborting check's chunk P sits in a
	 * callee-saved register (unlink_chunk's caller keeps it
	 * there). For each callee-saved reg that names a heap chunk
	 * whose fd/bk are heap-or-arena pointers, P is bin-shaped:
	 * scan ALL bin heads (1..127) and name the bin whose chain
	 * holds it — the corrupting bin, exactly (dl2's audit walked
	 * only bins 1..5 and saw a clean world; dl4's tear lived in
	 * bin[102]). */
	{
		unsigned long long cand[5];
		int ci, bj;

		cand[0] = d->regs.rbx;
		cand[1] = d->regs.r12;
		cand[2] = d->regs.r13;
		cand[3] = d->regs.r14;
		cand[4] = d->regs.r15;
		for (ci = 0; ci < 5; ci++) {
			unsigned long long pv = cand[ci], pfd, pbk;

			if (pv < c->mm->heap_start ||
			    pv >= c->mm->heap_end)
				continue;
			if (abrt_qword(c, pv + 0x10, &pfd) < 0 ||
			    abrt_qword(c, pv + 0x18, &pbk) < 0)
				continue;
			if (!((pfd >= c->mm->heap_start &&
			       pfd < c->mm->heap_end) ||
			      (pfd >= av && pfd < av + 0x900)) ||
			    !((pbk >= c->mm->heap_start &&
			       pbk < c->mm->heap_end) ||
			      (pbk >= av && pbk < av + 0x900)))
				continue;
			os_info("[abrt]   P-candidate 0x%llx fd=0x%llx "
				"bk=0x%llx (bin-shaped)\n",
				pv, pfd, pbk);
			for (bj = 1; bj <= 127; bj++) {
				unsigned long long bh =
					av + 0x50 + 16ull * bj;
				unsigned long long m;
				int st;

				if (abrt_qword(c, bh + 0x10, &m) < 0)
					continue;
				for (st = 0; st < 24 && m != bh;
				     st++) {
					if (m == pv) {
						os_info("[abrt]   P IS "
							"bin[%d] member "
							"#%d\n",
							bj, st);
						break;
					}
					if (m < c->mm->heap_start ||
					    m >= c->mm->heap_end)
						break;
					if (abrt_qword(c, m + 0x10,
						       &m) < 0)
						break;
				}
			}
		}
	}
	/* The caller hint: libc-text qwords above __libc_message's
	 * frame — the first hit past the unlink frame (libc+0x95114)
	 * is unlink_chunk's caller. */
	for (sp = d->regs.rbp + 0x20; sp < d->regs.rbp + 0x120 &&
	     hits < 8; sp += 8) {
		if (abrt_qword(c, sp, &q) < 0)
			continue;
		if (q >= libc_base + 0x26000 && q < libc_base + 0x1b0000) {
			hits++;
			os_info("[abrt]   stacktext [rbp+0x%02llx]: "
				"libc+0x%llx\n", sp - d->regs.rbp,
				q - libc_base);
		}
	}
}

/* The writev-half capture: glibc __libc_message() writev()s the fatal
 * text to fd 2 BEFORE the __abort_msg mmap — this yields the same
 * {function, predicate} pair a round earlier, plus the writev retval
 * that explains why the text never reached the console. Signature-
 * gated on the glibc fatal-message family (abrt_text_match) so every
 * normal fd-2 writev stays silent. */
/* ---- S11b capget (nr=125) round witness ---------------------------------
 *
 * The deterministic death in the referees is a fork child of /sbin/init that
 * never execs: 79 VMAs, a trap at a glibc capget stub, and a death outside
 * every handler. One line per round, framed by diag_record.h (one host write,
 * one attempt), answers the questions the death log cannot: which conn, seeded
 * from which parent, which guest VA pair, whether the data write would have
 * been granted, what the emulation returned, and what the plan held after the
 * handler ran.
 */
/* S11b-REC-BEGIN (extracted verbatim by tests/test_capget_witness.sh) */
struct uml_nt_capget_rec {
	unsigned long pid;
	unsigned long parent_pid;
	unsigned long long a0;
	unsigned long long a1;
	unsigned long long len;
	int granted;		/* 1 = the a1 data write would be served */
	const char *why;	/* uacc verdict: ok/translate/refs0/gen/prot */
	unsigned long long run_off;
	unsigned long long run_gen;
	long long retval;
	int plan_ops;
	unsigned long long trap_rip;
	int fork_seeded;
};
/* S11b-REC-END */

/* S11b-WITNESS-BEGIN (extracted verbatim by tests/test_capget_witness.sh) */
static int uml_nt_capget_emit(char *buf, unsigned int cap,
			      const struct uml_nt_diag_ops *ops,
			      const struct uml_nt_capget_rec *r)
{
	return uml_nt_diag_record(buf, cap, ops,
				  "[capget] pid=%lu parent=%lu "
				  "fork_seeded=%d a0=0x%llx a1=0x%llx len=%llu "
				  "uacc=%s why=%s run_off=0x%llx run_gen=0x%llx "
				  "ret=%lld plan_ops=%d trap_rip=0x%llx",
				  r->pid, r->parent_pid, r->fork_seeded,
				  r->a0, r->a1, r->len,
				  r->granted ? "granted" : "refused", r->why,
				  r->run_off, r->run_gen, r->retval,
				  r->plan_ops, r->trap_rip);
}
/* S11b-WITNESS-END */

static int capget_console_format(char *buf, unsigned int cap, const char *fmt,
				 va_list ap)
{
	return vsnprintf(buf, cap, fmt, ap);
}

static int capget_console_sink(const char *buf, unsigned int len)
{
	nt_console_write(buf, len);
	return UML_NT_DIAG_SINK_UNKNOWN_VALUE;
}

static const struct uml_nt_diag_ops capget_console_ops = {
	capget_console_format, capget_console_sink
};

/* First 32 rounds per conn: enough to see a pattern, bounded so a guest that
 * loops cannot flood the console. Read-only: nothing here changes the round. */
static void uml_nt_capget_witness(struct uml_nt_stub_conn *c,
				  unsigned long long nr,
				  const unsigned long long *a, long long ret)
{
	struct uml_nt_capget_rec r;
	unsigned long long len, off;
	long long tr;
	struct uml_nt_vma *v;
	char buf[UML_NT_DIAG_CAP];

	if (c == 0 || a == 0 || nr != 125)
		return;
	if (c->capget_rounds >= 32)
		return;
	c->capget_rounds++;

	memset(&r, 0, sizeof(r));
	r.pid = (unsigned long)c->pid;
	r.parent_pid = (unsigned long)c->fork_seed_parent;
	r.fork_seeded = c->fork_seed_parent != 0;
	r.a0 = a[0];
	r.a1 = a[1];
	len = a[2] != 0 ? a[2] : 8;	/* the struct capget writes back */
	r.len = len;
	r.retval = ret;
	r.plan_ops = c->plan.n_ops;
	r.trap_rip = c->d != 0 ? c->d->regs.rip : 0;
	r.why = "translate";

	/* Would the write to a1 have been served? Translate, then check that the
	 * run is owned and that the claim's generation still matches. */
	if (c->mm != 0 && c->ph != 0 && (tr = uml_nt_vma_translate(c->mm,
						      a[1], len)) >= 0) {
		off = (unsigned long long)tr &
		      ~(unsigned long long)(UML_NT_PHYS_RUN_SIZE - 1);
		r.run_off = (unsigned long long)tr;
		r.run_gen = uml_nt_phys_gen(c->ph, (long long)off);
		v = uml_nt_vma_find(c->mm, a[1]);
		if (uml_nt_phys_refs(c->ph, (long long)off) <= 0) {
			r.why = "refs0";
		} else if (v != 0 && v->gen != 0 &&
			   v->gen != uml_nt_phys_gen(c->ph, (long long)off)) {
			r.why = "gen";
		} else if (v != 0 && (v->prot & 0x04u) == 0) {
			r.why = "prot";
		} else {
			r.granted = 1;
			r.why = "ok";
		}
	}
	(void)uml_nt_capget_emit(buf, sizeof(buf), &capget_console_ops, &r);
}


static void abrt_writev_capture(struct uml_nt_stub_conn *c,
				const struct uml_nt_stub_data *d,
				const unsigned long long *a,
				unsigned long long ret)
{
	static int ncaptured;
	struct { unsigned long long base, len; } iov[8];
	unsigned long long cnt = a[2];
	char s[448];
	int n, i;

	/* S96: the gate is the FIRST thing this function does. It used to sit
	 * after a uml_nt_uacc_walk — a guest-memory walk that drives the uaccess
	 * sink — so a heavy=off build still entered a capture path, and the
	 * 16k-line referee run faulted here (syscall.c:3958). */
	if (!uml_nt_heavy_on())
		return;
	if (!c->task_backed || a[0] != 2 || ncaptured >= 3)
		return;
	if (cnt < 1 || cnt > 8)
		return;
	if (uml_nt_uacc_walk(c->mm, uml_boot.physmem_base, a[1],
			     cnt * sizeof(iov[0]), (char *)iov,
			     UML_NT_UACC_FROM_GUEST) < 0)
		return;
	if (!iov[0].base || iov[0].len < 16)
		return;
	n = abrt_read_str(c, iov[0].base, s, sizeof(s));
	/* 098 ε: fd 2 IS the abort channel — glibc writes every fatal
	 * message here, and the task-49/54 aborts died message-less
	 * because their texts didn't match the malloc family. Budget
	 * (3/boot) is the only spam guard; capture whatever stderr
	 * says. */
	if (n < 8)
		return;
	ncaptured++;
	os_info("[abrt] libc-message writev(2) -> %lld iovcnt=%llu "
		"(task %d conn-pid %lu)\n", (long long)ret, cnt,
		current ? current->pid : 0,
		(unsigned long)(c ? c->pid : 0));
	os_info("[abrt]   message class: %s\n",
		abrt_text_match(s, n) ? "malloc-family" : "OTHER");
	/* The writev trap is the EARLIEST fatal point — abort() has
	 * not unwound yet, so the callee-saved regs + the frame qwords
	 * still belong to __libc_message's malloc caller: the chunk
	 * context for the freelist decode (dump_ptr_at class). */
	os_info("[abrt] writev-trap regs: rip=0x%llx rsp=0x%llx "
		"rbx=0x%llx rbp=0x%llx r12=0x%llx r13=0x%llx "
		"r14=0x%llx r15=0x%llx\n", d->regs.rip, d->regs.rsp,
		d->regs.rbx, d->regs.rbp, d->regs.r12, d->regs.r13,
		d->regs.r14, d->regs.r15);
	for (i = 0; i < 6; i += 3) {
		long long foff = uml_nt_vma_translate(c->mm,
						      d->regs.rsp + i * 8,
						      24);

		if (foff >= 0) {
			const unsigned long long *q =
				(const void *)((char *)uml_boot.physmem_base +
					       foff);

			os_info("[abrt]   [rsp+0x%02x]: 0x%llx 0x%llx "
				"0x%llx\n", i * 8, q[0], q[1], q[2]);
		}
	}
	/* Writer hunt (065 item 3): the rbp chain. Run 36910037327's
	 * window stopped at rsp+0x30 — 0xd0 short of rbp. Frame math
	 * against the image's libc 2.36 (base 0x605d0000): trap rip
	 * 0x7f353 = the INLINE writev syscall inside __libc_message
	 * (frameless wrappers — trap rsp IS __libc_message's alloca'd
	 * rsp), rbp = its frame base; malloc_printerr (0x94850) is
	 * frameless with ONE call, so [rbp+8] = ret into malloc_
	 * printerr (0x9486a) and [rbp+0x10] = ret into the DETECTING
	 * malloc function (0x980b3 = tcache path in _int_malloc vs
	 * 0x98c27 = __libc_malloc fast path) — the one qword that
	 * names the detector. Read through the trap regs' rbp, no
	 * layout assumption at runtime. */
	for (i = 0; i < 4; i += 4) {
		long long foff = uml_nt_vma_translate(c->mm,
						      d->regs.rbp + i * 8,
						      32);

		if (foff < 0) {
			os_info("[abrt]   [rbp+0x%02x]: untranslatable "
				"(%lld)\n", i * 8, foff);
			continue;
		}
		{
			const unsigned long long *q =
				(const void *)((char *)uml_boot.physmem_base +
					       foff);

			os_info("[abrt]   [rbp+0x%02x]: 0x%llx 0x%llx "
				"0x%llx 0x%llx\n", i * 8, q[0], q[1],
				q[2], q[3]);
		}
	}
	/* K3 starhost: the arena/bin audit — the iov context anchors
	 * libc (iov[0] = the printerr string in rodata), the audit
	 * names the desynced bin chunk the tcache dump cannot see.
	 * s still holds iov[0]'s bytes here (the per-iov dump below
	 * reuses the buffer). */
	abrt_arena_audit(c, d, iov[0].base, iov[0].len, s);
	for (i = 0; i < (int)cnt; i++) {
		n = abrt_read_str(c, iov[i].base, s, sizeof(s));
		if (n < 0)
			os_info("[abrt]   iov[%d] base=0x%llx len=%llu "
				"unreadable\n", i, iov[i].base, iov[i].len);
		else {
			os_info("[abrt]   iov[%d] base=0x%llx len=%llu:\n",
				i, iov[i].base, iov[i].len);
			abrt_dump_text(s, n);
		}
	}
	/* Writer hunt: the tcache_perthread_struct — run 32907's rbp
	 * chain named the DETECTOR: [rbp+0x18] = 0x98c2c = ret into
	 * __libc_malloc's fastpath tcache_get, i.e. the tcache HEAD
	 * entry (mangled, safe-linked) for some index was unaligned.
	 * The struct is the first chunk of the task's main arena, data
	 * at heap_start+0x10: counts[64] then entries[64]. K3 starhost
	 * (referee 37133302551 decode): dump the FULL 0x290 struct
	 * (header row + all counts + all entries) at mm->heap_start —
	 * the fixed 0x67c00010 only ever covered task 1's layout; a
	 * child abort (task 49 class) found no VMA there and lost the
	 * struct. Offline decode: raw = mangled ^ (slot_va >> 12),
	 * compared against the SEGV-family wilds
	 * (0x7c9f8f0b93be870a / 0xf5aaec5571e07789). */
	{
		unsigned long long tcbase = c->mm->heap_start + 0x10;
		struct uml_nt_vma *hv = c->mm->heap_start != 0 ?
					uml_nt_vma_find(c->mm, tcbase) : NULL;

		if (hv != NULL) {
			int row;

			os_info("[abrt] tcache @0x%llx (vma "
				"[0x%llx,0x%llx) off=0x%llx):\n",
				tcbase, hv->start, hv->end, hv->run_off);
			/* [alias] census (decode 37095399220): same
			 * question as the tcdelta site, asked at the
			 * abort — who ELSE maps this run right now. */
			uml_nt_run_alias_census(c, hv->run_off,
						hv->end - hv->start);
			abrt_dump_bytes(c->mm, c->mm->heap_start, 0x10,
					"tcache-hdr");			for (row = 0; row < 10; row++) {
				long long foff =
					uml_nt_vma_translate(c->mm,
					tcbase + row * 64,
					64);

				if (foff < 0) {
					os_info("[abrt]   row %d: "
						"untranslatable (%lld)\n",
						row, foff);
					continue;
				}
				/* S429: translate() returning >= 0 does NOT mean the
				 * physical page is committed — a VMA can be registered
				 * before its run is materialized (the hole class of 399,
				 * met here on a different road). Dereferencing
				 * physmem_base + foff then faults at 0x10220020, which
				 * looks like a guest-physical address and cost a round.
				 * Every such read goes through the checked helper. */
				{
					unsigned long long q[8];

					if (uml_nt_phys_read_checked(
						    c, (unsigned long long)foff, q,
						    sizeof(q)) < 0) {
						/* S442: on failure NOTHING is printed
						 * from q. The first version printed four
						 * qwords of an uninitialised buffer —
						 * a read-after-fail and a provenance
						 * breach in the very branch written to
						 * enforce provenance. */
						os_info("[abrt]   +0x%03x: "
							"UNAVAILABLE(reason=phys-unmapped) "
							"bytes_valid=0\n", row * 64);
						continue;
					}
					os_info("[abrt]   +0x%03x: "
						"%016llx %016llx "
						"%016llx %016llx\n",
						row * 64, q[0], q[1],
						q[2], q[3]);
					os_info("[abrt]          "
						"%016llx %016llx "
						"%016llx %016llx\n",
						q[4], q[5], q[6], q[7]);
				}
			}
			/* WRITER-HUNT (068 suppl. 5): run
			 * 36936671540's dump — entries[1] =
			 * entries[2] = 0x5f444d455455245a =
			 * "Z$UTMED_" twice among mangled-sane
			 * pointers: a TEXT fragment over two bin
			 * heads. Offline grep: no rodata in the
			 * rootfs image nor vmlinux/launcher
			 * carries it — runtime string. When the
			 * head slot is text-shaped, scan the
			 * dying space + PID 1 + parent for the
			 * fragment itself (read-only, valscan
			 * machinery). entries[] start at
			 * data+0x80; entries[1] = data+0x88. */
			{
				unsigned long long frag = 0;
				long long foff =
					uml_nt_vma_translate(c->mm,
						tcbase + 0x88, 8);

				if (foff >= 0) {
					const unsigned char *b;
					int i;

					memcpy(&frag, (char *)
					       uml_boot.physmem_base +
					       foff, 8);
					b = (const unsigned char *)
					    &frag;
					for (i = 0; i < 8; i++)
						if (b[i] < 0x20 ||
						    b[i] > 0x7e)
							break;
					if (i == 8) {
						os_info("[abrt] fragscan pattern %016llx (\"%.8s\")\n",
							frag, b);
						uml_nt_stub_frag_scan(c,
								      b);
					}
				}
			}
		} else {
			os_info("[abrt] tcache: no VMA at heap_start+0x10 "
				"(0x%llx, nvma %d)\n", tcbase, c->mm->nvma);
		}
	}
	/* WRITER-HUNT (M5.6a, plan 085): the heap-chain walker. The
	 * fixed tcache watch stayed silent through run 36975582038 —
	 * counts <= 7, pair-state clean at abort — glibc's "corrupted
	 * double-linked list" fires on a BIN chunk elsewhere and 2.36's
	 * malloc_printerr names no address for this message. Walk the
	 * main-arena chunk chain from heap_start: geometry (size >=
	 * MINSIZE, 16-aligned below the flags, next <= heap_end),
	 * prev_size continuity (only when PREV_INUSE = 0 — otherwise
	 * prev_size is the previous chunk's data), and free-chunk fd
	 * (plain VA, NULL, or tcache-safe-linked with THE CHUNK'S OWN
	 * VA as the key — the walker knows it, so the mangle is
	 * reversible here; the entries[] slot was not). bk is checked
	 * soft (a fastbin's stale bk can be untranslatable garbage —
	 * printed, only geometry + fd convict). First bad link wins:
	 * VA + run off + raw qwords — the [cowcopy]/[eager]/[wire]/
	 * [phys] ledger around that run names the writer copy. One
	 * walk per boot (the first capture is the earliest fatal
	 * point). */
	{
		static int heapwalk_done;

		if (uml_nt_heavy_on() && !heapwalk_done &&
		    c->mm->heap_start != 0 &&
		    c->mm->heap_end > c->mm->heap_start) {
			unsigned long long va, prev_va = 0, prev_cs = 0;
			unsigned long long g1_va = 0, g1_cs = 0;
			unsigned long long g2_va = 0, g2_cs = 0;
			unsigned long long cur_size = 0, cur_ps = 0;
			unsigned long long heap_brk;
			const char *why = NULL;
			int idx;

			heapwalk_done = 1;
			/* Referee 37117711740 decode: the walk convicted
			 * chunk #4578 (va=0x67d0e680, size 0x18981 ending
			 * EXACTLY at brk=0x67d27000 — the abort dump
			 * prints "brk=0x67d27000") as "free-chunk fd
			 * untranslatable". That is the TOP CHUNK: the
			 * walker crossed glibc's brk, read the never-
			 * written zero pages past it as a zero "next
			 * header", took PREV_INUSE=0 as "this chunk is
			 * free", and link-validated fd/bk that glibc
			 * NEVER maintains for the top chunk (they hold
			 * leftover body data — the recurring
			 * {fd=0x1a,bk=0x8000} shape). The real smallbin
			 * victim was never reached. Bound the walk by
			 * brk (binfmt + brk-syscall bookkeeping, fork
			 * preserves it) and skip link validation for the
			 * last chunk before brk — the top chunk by
			 * construction. */
			heap_brk = (c->mm->brk > c->mm->heap_start &&
				    c->mm->brk <= c->mm->heap_end) ?
				   c->mm->brk : c->mm->heap_end;
			for (va = c->mm->heap_start, idx = 0;
			     va < heap_brk && idx < 32768;
			     idx++) {
				long long off =
					uml_nt_vma_translate(c->mm, va, 16);
				unsigned long long hdr[2] = { 0, 0 };
				unsigned long long cs, cs_raw, nxt;

				if (off < 0) {
					why = "header untranslatable";
					break;
				}
				memcpy(hdr, (char *)uml_boot.physmem_base +
				       off, 16);
				cur_ps = hdr[0];
				cur_size = hdr[1];
				cs_raw = hdr[1] & ~(unsigned long long)0x7;
				cs = cs_raw;
				if (cs < 0x20) {
					why = "size < MINSIZE";
					break;
				}
				if ((cs & 0xF) != 0) {
					why = "size not 16-aligned";
					break;
				}
				if (va + cs > heap_brk) {
					why = "chunk runs past heap brk";
					break;
				}
				if ((hdr[1] & 1) == 0 && prev_va != 0 &&
				    hdr[0] != prev_cs) {
					why = "prev_size mismatch";
					break;
				}
				nxt = va + cs;
				/* nxt == heap_brk → this chunk is the
				 * top chunk: skip the free-link check —
				 * its fd/bk are leftovers, not bin
				 * links (the FP class of 37117711740). */
				if (nxt < heap_brk) {
					long long noff = uml_nt_vma_translate(
						c->mm, nxt, 16);
					unsigned long long nh[2];

					if (noff < 0) {
						why = "next header "
						      "untranslatable";
						break;
					}
					memcpy(nh, (char *)uml_boot.
					       physmem_base + noff, 16);
					if ((nh[1] & 1) == 0) {
						/* this chunk is FREE:
						 * validate its links */
						unsigned long long fd = 0;
						long long foff =
							uml_nt_vma_translate(
							c->mm, va + 0x10, 8);
						int fd_ok;

						if (foff >= 0)
							memcpy(&fd, (char *)
							       uml_boot.
							       physmem_base +
							       foff, 8);
						{
							unsigned long long
							un = fd ^ (va >> 12);

							fd_ok =
								foff < 0 ||
								fd == 0 ||
								uml_nt_vma_translate(
								c->mm, fd, 1)
								>= 0 ||
								un == 0 ||
								uml_nt_vma_translate(
								c->mm, un, 1) >= 0;
						}
						if (!fd_ok) {
							why = "free-chunk fd "
							      "untranslatable";
							break;
						}
					}
				}
				if (idx > 0) {
					g2_va = g1_va;
					g2_cs = g1_cs;
					g1_va = prev_va;
					g1_cs = prev_cs;
				}
				prev_va = va;
				prev_cs = cs;
				va += cs;
			}
			if (why != NULL) {
				long long off2 =
					uml_nt_vma_translate(c->mm, va, 1);
				long long foff =
					uml_nt_vma_translate(c->mm, va, 64);

				os_info("[heapwalk] BAD chunk #%d va=0x%llx "
					"run_off=0x%llx: %s\n", idx, va,
					off2 < 0 ? (unsigned long long)-1 :
					(unsigned long long)off2 &
					~(UML_NT_PHYS_RUN_SIZE - 1), why);
				os_info("[heapwalk]   size=0x%llx "
					"prev_size=0x%llx prev_cs=0x%llx "
					"heap [0x%llx,0x%llx)\n",
					cur_size, cur_ps, prev_cs,
					c->mm->heap_start, c->mm->heap_end);
				os_info("[heapwalk]   last good: va=0x%llx "
					"cs=0x%llx, before: va=0x%llx "
					"cs=0x%llx\n", g1_va, g1_cs, g2_va,
					g2_cs);
				if (foff >= 0) {
					const unsigned long long *q =
						(const void *)((char *)
						uml_boot.physmem_base + foff);

					/* 097 α': 64 bytes at the bad
					 * header — the prev chunk's
					 * tail data included (a writer
					 * over the headers leaves its
					 * payload's SHAPE: the 0x1a/
					 * 0x8000 pair + text lived
					 * exactly here in run
					 * 37031558530). */
					os_info("[heapwalk]   raw: %016llx "
						"%016llx %016llx %016llx\n",
						q[0], q[1], q[2], q[3]);
					os_info("[heapwalk]   raw2: "
						"%016llx %016llx %016llx "
						"%016llx\n", q[4], q[5],
						q[6], q[7]);
					{
						const unsigned char *b;
						int i, j;

						for (j = 0; j < 8; j++) {
							b = (const unsigned
							     char *)&q[j];
							for (i = 0; i < 8; i++)
								if (b[i] <
								    0x20 ||
								    b[i] >
								    0x7e)
									break;
							if (i == 8)
								break;
						}
						if (j < 8) {
							os_info("[heapwalk]   fragscan pattern %016llx (\"%.8s\")\n",
								q[j],
								(const char *)
								&q[j]);
							uml_nt_stub_frag_scan(
								c, (const
								unsigned char *)
								&q[j]);
						}
					}
				}
				/* 097 α': the next chunk's header as the
				 * walk saw it — PREV_INUSE=0 there is
				 * what convicted this chunk, so its
				 * raw values name the stomp's reach
				 * (the neighbor's header is the
				 * writer's other victim). */
				{
					long long noff =
						uml_nt_vma_translate(
						c->mm, va + (cur_size &
						~(unsigned long long)0x7),
						16);

					if (noff >= 0) {
						const unsigned long long *nq =
							(const void *)((char *)
							uml_boot.physmem_base +
							noff);

						os_info("[heapwalk]   next hdr @0x%llx: "
							"prev_size=%016llx "
							"size=0x%llx\n",
							va + (cur_size &
							~(unsigned long long)
							0x7), nq[0], nq[1]);
					}
				}
			} else if (va < heap_brk) {
				/* Run 36979286356: the old 4096 cap hit
				 * and the "clean" message lied — a
				 * 1.2 MB heap of 0x20 chunks walks
				 * ~24k links. Say CAP HIT. */
				os_info("[heapwalk] CAP HIT va=0x%llx "
					"after %d chunks — chain untested "
					"beyond (heap [0x%llx,0x%llx))\n",
					va, idx, c->mm->heap_start,
					c->mm->heap_end);
			} else {
				os_info("[heapwalk] chain clean to brk "
					"(%d chunks, heap [0x%llx,0x%llx) "
					"brk 0x%llx)\n",
					idx, c->mm->heap_start,
					c->mm->heap_end, heap_brk);
			}
			/* WRITER-HUNT (M5.6a): the tcache poison
			 * witness. Run 36979286356 died
			 * "malloc(): unaligned tcache chunk detected" —
			 * entries[i] (the RAW head pointers, heap_start
			 * +0x90) held a pointer glibc can't dequeue; the
			 * mangle-free tcwatch can't see it (counts +
			 * pair-state only) and the chain walk reads
			 * headers, not the entries array. Dump every
			 * entry that is neither NULL nor 16-aligned,
			 * with its translation: a value that translates
			 * through THIS mm is an in-heap writer (match
			 * the run off against the [cowcopy]/[eager]/
			 * [wire]/[phys] ledger); one that doesn't
			 * convicts a ghost view / foreign writer. */
			{
				long long toff = uml_nt_vma_translate(
					c->mm, c->mm->heap_start, 16);

				if (toff >= 0) {
					unsigned long long thdr[2];
					int tidx;

					memcpy(thdr, (char *)uml_boot.
					       physmem_base + toff, 16);
					if ((thdr[1] & ~0x7ull) == 0x290) {
						for (tidx = 0; tidx < 64;
						     tidx++) {
							unsigned long long ev;
							long long eoff =
								uml_nt_vma_translate(
								c->mm,
								c->mm->heap_start +
								0x90 +
								(unsigned long long)
								tidx * 8, 8);

							if (eoff < 0)
								break;
							memcpy(&ev, (char *)
							       uml_boot.
							       physmem_base +
							       eoff, 8);
							if (ev != 0 &&
							    (ev & 0xF) != 0) {
								long long voff =
									uml_nt_vma_translate(
									c->mm,
									ev &
									~0xFull,
									1);

								os_info("[heapwalk] "
									"tcache entries[%d]"
									"=0x%llx MISALIGNED"
									" — translate %s"
									" (off=0x%llx)\n",
									tidx, ev,
									voff >= 0 ?
									"IN-mm" :
									"FOREIGN",
									voff < 0 ?
									(unsigned long long)-1 :
									(unsigned long long)voff &
									~(UML_NT_PHYS_RUN_SIZE - 1));
							}
						}
					}
				}
			}
		}
	}
}

/* S94: the heavy diagnostic blocks are the fault sites. Report 394 symbolized
 * all three rips into THIS file's instrument code — the heapwalk fragscan
 * (3972), the capget witness (4909) and the abort capture's 36-qword dump plus
 * physmem memcpy (4958) — and their frames plus register pressure live where
 * the crash lands. They are hunt leftovers, not mechanisms: default OFF, one
 * switch, and the cheap witnesses ([hdl], [shape], [gwrite], [con-read],
 * [feed-*]) stay on because they have never faulted. */

/* S95: what a chain conn was actually trying to say. The 64-line ring showed
 * login writing 34 bytes to fd 2 and then six ENOENT openats with the path
 * living on the heap — the ring names the numbers, never the strings. Read them
 * the safe way (VMA translate + physmem copy, the [abrt] block's pattern), not
 * through the uaccess sink. */

/* S101: WHERE pam_systemd is connecting, and what it got. The whole chain is
 * down to one door — pam_dispatch returns PAM_ABORT only when a module hands it
 * a value outside the PAM range, and pam_systemd's GetUserRecord is a varlink
 * call to /run/systemd/userdb/… . A raw -errno escaping as the module result
 * produces exactly the "Critical error - immediate abort." we keep reading. */
static void uml_nt_con_path_note(struct uml_nt_stub_conn *c,
				 unsigned long long sa, long long ret)
{
	char buf[112];
	struct { unsigned short fam; char path[110]; } __attribute__((packed)) s;
	long off;
	unsigned long i;

	if (c->mm == NULL || sa == 0)
		return;
	off = uml_nt_vma_translate(c->mm, sa, sizeof(s));
	if (off < 0)
		return;
	memcpy(&s, (char *)uml_boot.physmem_base + off, sizeof(s));
	memcpy(buf, s.path, sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = 0;
	for (i = 0; i < sizeof(buf) - 1 && buf[i]; i++)
		if (buf[i] < 0x20 || buf[i] > 0x7e)
			buf[i] = '.';
	os_info("[con-path] pid %d fam=%u ret=%lld path=\"%s\"\n",
		(int)c->pid, (unsigned)s.fam, ret, buf);
}

/* S100: which PAM module was being loaded when the stack went down. musl's
 * dlopen IS a chain of openats, so this needs no new mechanism — it is a filter
 * over the same safe read. Cheap: only a login/chain conn, only on success. */
static void uml_nt_pam_mod_note(struct uml_nt_stub_conn *c,
				unsigned long long va)
{
	char buf[80];
	long off;
	unsigned long i, n = 79;

	if (c->mm == NULL || va == 0)
		return;
	off = uml_nt_vma_translate(c->mm, va, n);
	if (off < 0)
		return;
	memcpy(buf, (char *)uml_boot.physmem_base + off, n);
	buf[n] = 0;
	for (i = 0; i < n && buf[i]; i++)
		if (buf[i] < 0x20 || buf[i] > 0x7e)
			buf[i] = '.';
	if (!strstr(buf, "pam_") && !strstr(buf, "/lib/security/"))
		return;
	os_info("[pam-mod] pid %d path=\"%s\"\n", (int)c->pid, buf);
}


/* S429/S431: read guest-physical bytes only if the ENGINE's own bookkeeping
 * says the run is materialized.
 *
 * The first version asked the host API and broke the link:
 * syscall.c is kernel side and this tree reaches NT only through the resolved
 * ntabi table, never by direct import. That accident pointed at the better
 * answer anyway: the phys table IS the source of truth. A run with refs>0 and
 * a continuous span is committed by definition; anything else is a hole, and a
 * hole is exactly what 0x10220020 was. No host call, no import, and faster.
 *
 * Returns 0 on a complete read, -1 (nothing copied) otherwise. */
int uml_nt_phys_read_checked(struct uml_nt_stub_conn *c,
			     unsigned long long off, void *dst,
			     unsigned long long n)
{
	if (c == NULL || c->ph == NULL || n == 0)
		return -1;
	if (off + n > (unsigned long long)UML_NT_PHYS_MAX_RUNS *
		      UML_NT_PHYS_RUN_SIZE)
		return -1;
	if (uml_nt_phys_block_check(c->ph, (long long)off, n) < 0)
		return -1;
	memcpy(dst, (char *)uml_boot.physmem_base + off, n);
	return 0;
}

static void uml_nt_note_text(struct uml_nt_stub_conn *c, const char *tag,
			     unsigned long long va, unsigned long len)
{
	char buf[80];
	long off;
	unsigned long i, n;

	if (c->mm == NULL || va == 0 || len == 0)
		return;
	n = len > sizeof(buf) - 1 ? sizeof(buf) - 1 : len;
	off = uml_nt_vma_translate(c->mm, va, n);
	if (off < 0) {
		/* S424: no successful read means no byte observation. Printing a
		 * zeroed buffer as a path is how "userdb…" garbage got into the
		 * record and sent the hunt after a string that never existed. */
		os_info("%s len=%lu readable=0 bytes_valid=0 text=UNAVAILABLE(reason=translate)\n",
			tag, len);
		return;
	}
	memcpy(buf, (char *)uml_boot.physmem_base + off, n);
	for (i = 0; i < n; i++)
		if (buf[i] < 0x20 || buf[i] > 0x7e)
			buf[i] = '.';
	buf[n] = 0;
	os_info("%s len=%lu readable=1 bytes_valid=1 text=\"%s\"\n",
		tag, len, buf);
}

/* S459: the snapshot must be the part the handler reads — not the whole
 * 13.7 KiB stub_data. The first version copied sizeof(struct
 * uml_nt_stub_data) onto the kernel stack and smashed it, killing the process
 * with a bare 'Segmentation fault' before the VEH could run (fault=0 because
 * there was no stack left). Measure before you place. */
struct uml_nt_snap {
	unsigned long long args[6];
	struct uml_nt_gp_regs regs;
	int cmd, err, halt;
	long long retval;
};
_Static_assert(sizeof(struct uml_nt_snap) <= 512,
	       "the handler snapshot must fit comfortably on the kernel stack");

/* S485: the destination fingerprint — 32 bytes, FNV-1a. A hash, not the bytes:
 * the delta question is binary (same or not), and the buffer may hold anything. */
static unsigned int uml_nt_rd_fp32(const unsigned char *p, unsigned int n)
{
	unsigned int h = 2166136261u;
	unsigned int i;

	for (i = 0; i < n; i++)
		h = (h ^ (unsigned int)p[i]) * 16777619u;
	return h;
}

void uml_nt_syscall_handle(struct uml_nt_stub_conn *c,
			   struct uml_nt_stub_data *d)
{
	/* S454: a stub_data view that is no longer live must not be read. Three
	 * referees faulted at s->args[0] (offset 0x20) inside unmapped views. */
	if (!uml_nt_stub_view_ok(d)) {
		uml_nt_dangling_stub_n++;
		if (uml_nt_dangling_stub_n <= 8)
			os_info("[dangling-stub] va=0x%llx caller=0x%llx pid=%d\n",
				(unsigned long long)(unsigned long)
				(const void *)d,
				(unsigned long long)(unsigned long)
				__builtin_return_address(0),
				(int)c->pid);
		return;	/* refuse, do not dereference */
	}
	/* S458: take ONE copy of the answer state and work from it. Another thread
	 * (login exit -> mmctx destroy) can UnmapViewOfFile between view_ok() and
	 * any later read of d; guard-then-deref is not atomic, which is how the
	 * same fault kept returning under three different pointers (451 sink, 454
	 * dangling, 457 race). Everything below reads s; d is touched again only in
	 * the guarded write-back. */
	struct uml_nt_snap s_local;
	struct uml_nt_snap *s = &s_local;

	s->args[0] = d->args[0]; s->args[1] = d->args[1];
	s->args[2] = d->args[2]; s->args[3] = d->args[3];
	s->args[4] = d->args[4]; s->args[5] = d->args[5];
	s->regs = d->regs;
	s->cmd = (int)d->cmd; s->err = (int)d->err;
	s->halt = (int)d->halt; s->retval = (long long)d->retval;
	const unsigned long long *a = s->args;
	unsigned long long nr = s->regs.rax;

	/* S487 (iii): the handler runs on THIS thread's stack; if it is near its
	 * guard page, the next deep call is the 0xC00000FD. Once per round. */
	uml_nt_stack_slack_probe("uml_nt_syscall_handle");

	/* S466: before the read is served, remember what the destination buffer
	 * held. Reads go through the real tty path, so comparing this with the
	 * post-read dump is the only way to know whether the copy ran. */
	/* S500: the console read's park identity, filled just before the VFS
	 * call and consumed just after it. */
	int i_console_read = 0;
	int i_console_port = -1;

	if (nr == 0 && s->args[0] <= 2 && s->args[1] != 0) {
		long rb_off = uml_nt_vma_translate(c->mm, s->args[1], 8);

		c->rd_dst = s->args[1];
		c->rd_before_ok = 0;
		if (rb_off >= 0 &&
		    uml_nt_phys_read_checked(c, (unsigned long long)rb_off,
					     c->rd_before, 8) == 0)
			c->rd_before_ok = 1;
	}
	/* S485: the READ TRANSACTION starts HERE, before the switch serves it.
	 * The 484 log settled the phase question: at a syscall trap d->regs.rax
	 * is the SYSCALL NUMBER, so the old [con-read] "fd=1 len=262" was
	 * newfstatat(1, "", buf, AT_EMPTY_PATH) and its "PS1" was the rodata
	 * after the empty pathname — a read is nr == 0, and only nr == 0 gets a
	 * transaction. The fd set is widened past 0-2 because the login chain's
	 * own console read is fd 4 ([read-fd] pid=6484 fd=4 in the same log): a
	 * gate that only looks at 0-2 cannot see the read it waits for.
	 *
	 * Everything needed at COMPLETION is copied into the conn NOW. A read may
	 * block, and by the time it returns d may be unmapped (S458) — the
	 * completion must never read d->args or regs for these again. */
	c->rd_txn_valid = 0;
	if (nr == 0 && c->mm != NULL && (s->args[0] <= 2 || c->chain_login ||
			uml_nt_conn_is_login(c))) {
		unsigned long long req = s->args[2];
		unsigned int pn = req > 32 ? 32u : (unsigned int)req;
		unsigned char pre[32];
		int pre_ok = 0;

		memset(pre, 0, sizeof(pre));
		if (s->args[1] != 0 && pn != 0) {
			long off = uml_nt_vma_translate(c->mm, s->args[1], pn);

			if (off >= 0 &&
			    uml_nt_phys_read_checked(c,
						     (unsigned long long)off,
						     pre, pn) == 0)
				pre_ok = 1;
		}
		c->rd_txn_seq = uml_nt_con_diag_seq();
		c->rd_txn_fd = s->args[0];
		c->rd_txn_buf = s->args[1];
		c->rd_txn_req = req;
		c->rd_pre_n = pn;
		c->rd_pre_ok = (unsigned int)pre_ok;
		c->rd_pre_hash = pre_ok ? uml_nt_rd_fp32(pre, pn) : 0;
		c->rd_txn_valid = 1;
		if (c->rd_in_n < 32) {
			c->rd_in_n++;
			os_info("[rd-in] seq=%llu pid=%d nr=%llu fd=%llu "
				"port=%d buf=0x%llx req=%llu\n",
				c->rd_txn_seq, (int)c->pid, nr, s->args[0],
				uml_nt_console_feed_port(), s->args[1], req);
		}
	}
	unsigned long long ret;
	struct uml_nt_uacc_sink sink;
	/* Nesting save (M4.2): a handler may BLOCK (wait4 → schedule)
	 * and a nested dispatch runs on the switched stack — it saves
	 * ours and we restore theirs at exit; clearing here would
	 * EFAULT the woken outer dispatch's writebacks. */
	struct uml_nt_mm *uacc_prev_mm;
	struct uml_nt_uacc_sink uacc_prev_sink;
	unsigned long long uacc_prev_nr;
	/* S93: the handler is where all three faulting rips live, so its own
	 * entry/exit must be visible. A stall that prints "in" and no "out" is a
	 * handler that never returned — the 272-line shape (kernel silent after
	 * tty0-enable, the "kernel owes an answer" question of 373) — and a
	 * fault between the two says which syscall carried the bad index. */
	static unsigned hdl_n;
	int hdl_trace = 0;
	unsigned hdl_tid = (unsigned)c->pid;

	if (hdl_n < 8) {
		hdl_trace = 1;
		hdl_n++;
		os_info("[hdl] in tid=%u pid=%d nr=%llu a0=0x%llx a1=0x%llx\n",
			hdl_tid, (int)c->pid, nr, a[0], a[1]);
	}

	/* [deadwrite] leak guard (lead 115): the exit route arms the
	 * destroy-path witness and do_exit never returns, so a fresh
	 * round on ANY conn (this thread serves them all) is the one
	 * point that reliably retires the armed context. */
	uml_nt_deadwrite_disarm();

	uacc_prev_mm = uml_nt_uacc_set_mm(c->mm);
	/* K6 (M5.6a): the current round's nr for the [uawrite]
	 * full-buffer witness — uml_nt_uacc_nr_enter installs the
	 * global AND stamps c->active_nr, the slot the stack-switch
	 * boundary re-arms from (stub_ctl.c uml_nt_switch_trace: a
	 * task woken inside its blocked handler keeps its OWN nr even
	 * after an intervening do_exit'd task never unwound its
	 * dispatch). Same nesting save/restore as the mm above (the
	 * local prev + plain set_nr at out:) — see uaccess_walk.h. */
	uacc_prev_nr = uml_nt_uacc_nr_enter(&c->active_nr, nr);
	/* The write-fixup channel (hazard 3): the handler's to_user/
	 * clear_user/futex writes force COW-shared runs private and
	 * queue their remap ops into THIS plan — streamed after the
	 * handler, retval parked (below). */
	sink.ph = c->ph;
	sink.plan = &c->plan;
	uml_nt_uacc_sink_own((unsigned int)c->pid);	/* S451: who owns it */
	uacc_prev_sink = uml_nt_uacc_set_sink(&sink);
	s->err = 0;
	s->halt = 0;
	c->plan.kill = 0;
	c->plan.n_ops = 0;
	c->plan.copy_src_off = 0;
	c->plan.copy_dst_off = 0;
	c->plan_next = 0;
	c->plan_left = 0;
	c->plan_has_retval = 0;
	/* [cowtrap] carrier: re-queue the armed page's NOACCESS op
	 * right after the plan reset (the serve-round tail where the
	 * arm appended it would be wiped by THIS reset). */
	uml_nt_cowtrap_pending(c);

	switch (nr) {
	case 60: /* exit */
	case 231: /* exit_group — POC conns: the halt parks the stub
		   * (no task to reap behind it). Task-backed conns go
		   * through the REAL exit_group → do_exit: PID 1
		   * trips the kernel's own "Attempted to kill init!"
		   * panic (the launcher stops with the M1 panic
		   * convention, exit 1 — the reader, the timers and
		   * every conn die with the process; the
		   * 100-real-alpine zombie had init exiting into a
		   * halt nobody served), and any other task reaps
		   * clean through the scheduler — its conn dies with
		   * its mm at destroy_context, never a panic. */
		s->retval = a[0];
		if (c->task_backed) {
			/* do_exit — for PID 1 the kernel panics (the
			 * launcher exits with the M1 panic code); for
			 * any other task the mm is dropped and the
			 * conn is freed MID-DISPATCH (the execve
			 * model): nothing of c/d may be touched
			 * after — same `goto out` the exec path
			 * uses, whose tail only unwinds the uacc
			 * globals. */
			/* [deadwrite] arm (lead 115): from here to conn
			 * death the DYING task's exit path owns this
			 * thread — the robust-list exit-fixup class
			 * writes through the walker/futex primitives
			 * right here. Every translate-then-write into
			 * the heap window logs with tag=exit. */
			uml_nt_deadwrite_arm(current ? current->pid : 0,
					     "exit");
			call_vfs(c, nr, a);
			goto out;
		}
		s->halt = 1;
		goto out;
	case 0: /* read — guest fds (init: 0/1/2 = /dev/console via
		 * console_on_rootfs; script/file fds from openat) */
	case 2: /* open — musl still issues plain open(2) */
	case 3: /* close — Shelley 184: the dying round is a close, so the
		 * value we hand back is named: fd, ret and the rip that will
		 * read it. A close that returns something odd is a whole
		 * class of guest bug we could be manufacturing. */
	case 63: /* uname — busybox sh queries at startup */
	case 72: /* fcntl — ash dups the script fd high (F_DUPFD*) */
	case 257: /* openat */
	case 4: /* stat — musl path resolution (sh /hi.sh) */
	case 5: /* fstat — musl stdio sizing/ash script fd */
	case 262: /* newfstatat — glibc's fstat/stat shape (AT_EMPTY_PATH) */
	case 332: /* statx — glibc stat variants */
	case 137: /* statfs — systemd probes mount-point fs types */
	case 138: /* fstatfs */
	case 318: /* getrandom — systemd + libcrypto key material */
	case 319: /* memfd_create — the executor's anonymous files */
	case 321: /* bpf — systemd probes; the honest kernel answer
		   * (enabled or -ENOSYS from the table) beats ours */
	case 439: /* faccessat2 — systemd file probes (RENAME flags) */
	case 83: /* mkdir — systemd /run /tmp /var runtime dirs */
	case 258: /* mkdirat */
	case 84: /* rmdir */
	case 87: /* unlink */
	case 263: /* unlinkat — the whole tmpfile/lockfile family */
	case 88: /* symlink */
	case 266: /* symlinkat — the systemd run-dir wiring */
	case 89: /* readlink — /proc/self/exe + unit aliases */
	case 267: /* readlinkat — glibc's canonicalize */
	case 90: /* chmod */
	case 91: /* fchmod */
	case 268: /* fchmodat — /run sockets/units perms */
	case 92: /* chown */
	case 93: /* fchown */
	case 260: /* fchownat */
	case 82: /* rename */
	case 264: /* renameat */
	case 316: /* renameat2 — atomic unit state moves */
	case 280: /* utimensat — timestamp touch */
	case 133: /* mknod — /dev/null-ish nodes systemd creates */
	case 165: /* mount — proc/sysfs/devtmpfs/cgroup2 by systemd */
	case 166: /* umount2 */
	case 8: /* lseek — ash reads the script by chunks */
	case 17: /* pread64 — glibc ld.so reads the ELF headers of the
		  * libs it maps (M5.4 c2 census, D20) */
	case 21: /* access — the glibc startup cluster's probe calls */
	case 273: /* set_robust_list — glibc TCB init (per-task record,
		   * no guest memory touched at registration) */
	case 302: /* prlimit64 — glibc stack/rlimit queries at start */
	case 334: /* rseq — glibc registers the per-task rseq block;
		   * failure is tolerated by the guest, but the real
		   * syscall rides the walker fine */
	case 80: /* chdir — systemd asserts chdir("/") at start
		  * (main.c:2906 "Assertion 'chdir("/") == 0' failed
		  * ... Aborting" ended the previous boot) */
	case 81: /* fchdir */
	case 259: /* mknodat — do_static_devnodes creates /dev/null,
		   * zero, full, random, urandom when /dev/null is
		   * missing (5 calls named by run 36772786755; mknod
		   * 133 was routed, the at-suffix twin was not) */
	case 79: /* getcwd — ash prompt/pwd */
	case 217: /* getdents64 — ash PATH search, glob */
	case 20: /* writev — musl __stdio_write IS writev: every byte
		  * busybox prints goes through here (fd 1/2 = the
		  * real console files of the exec'd task). The ABRT
		  * capture rides AFTER the real writev: glibc
		  * __libc_message (malloc assertion, Astra §2) emits
		  * the fatal text as fd-2 writev before it mmaps
		  * __abort_msg and aborts — signature-gated, silent
		  * for every normal console writev. */
		/* S500 (1): THE PARK/WAKE PAIR, for a console read of the login
		 * chain. "The read parked" and "the read was woken" are two
		 * events; the 497/498 logs only had the first, so "no
		 * completion" was indistinguishable from "the instrument never
		 * ran". Both are printed here, budgeted, and the park carries the
		 * (port, itty) identity the wake must use. */
		i_console_read = 0;
		if (nr == 0 && (uml_nt_conn_is_login(c) || c->chain_login)) {
			int crport = uml_nt_console_park_enter((int)c->pid,
					(int)a[0], (int)a[2]);

			if (crport >= 0) {
				i_console_read = 1;
				i_console_port = crport;
			}
		}
		ret = call_vfs(c, nr, a);
		if (i_console_read)
			uml_nt_console_park_leave((int)c->pid, i_console_port,
						  (long long)ret);
		/* S52: the close records were read as a damaged fd table; the loop
		 * could equally be open→read→close. Both halves are named now, with
		 * the path for the open, so the pair is visible. */
		if (nr == 257 && uml_nt_conn_is_login(c) && c->open_logged < 12) {
			char pbuf[64];
			long long poff = uml_nt_vma_translate(c->mm, a[1],
							     sizeof(pbuf) - 1);
			int pi;

			pbuf[0] = 0;
			if (poff >= 0) {
				const char *pp = (const char *)uml_boot.physmem_base + poff;

				for (pi = 0; pi < 63 && pp[pi] != 0; pi++)
					pbuf[pi] = pp[pi];
				pbuf[pi] = 0;
			}
			c->open_logged++;
			os_info("[open] pid %d dirfd=%lld path=\"%.48s\" fd=%lld "
				"rip=0x%llx\n", c->pid, (long long)a[0], pbuf,
				(long long)ret, (unsigned long long)s->regs.rip);
		}
		if (nr == 3 && uml_nt_conn_is_login(c) && c->close_logged < 12) {
			c->close_logged++;
			os_info("[close] pid %d fd=%llu ret=%lld rip=0x%llx\n",
				c->pid, (unsigned long long)a[0], (long long)ret,
				(unsigned long long)s->regs.rip);
		}
		abrt_writev_capture(c, d, a, ret);
		break;
	case 41: /* socket — M5.1c: AF_PACKET (udhcpc), AF_INET/ICMP
		  * (ping) — in-guest kernel sockets, no host side */
	case 42: /* connect */
	case 43: /* accept */
	case 44: /* sendto — the DHCP DISCOVER / ICMP echo */
	case 45: /* recvfrom — the OFFER/ACK / echo reply */
	case 46: /* sendmsg */
	case 47: /* recvmsg */
	case 48: /* shutdown */
	case 49: /* bind — udhcpc's AF_PACKET sll bind */
	case 50: /* listen */
	case 53: /* socketpair */
	case 54: /* setsockopt — SO_BROADCAST, SO_ATTACH_FILTER */
	case 55: /* getsockopt */
	case 51: /* getsockname — systemd's netlink open checks the
		  * bound address ("Failed to open netlink, ignoring"
		  * run 36774586381 — socket+bind succeeded, this was
		  * the missing tail) */
	case 52: /* getpeername */
	case 22: /* pipe — udhcpc's self-pipe (signal wakeup) */
	case 293: /* pipe2 */
	case 7: /* poll — udhcpc waits the lease window in poll() */
	case 23: /* select */
	case 270: /* pselect6 */
		/* fall through */

	case 271: /* ppoll — systemd's netlink wait ("Failed to wait
		   * for netlink event, ignoring") */
	case 35: /* nanosleep — ping interval, retry loops (hrtimer
		  * machinery: the same clock the sysbench window ran) */
	static unsigned syscall_armfds_n;

	/* S87 (steer 386 (1)): WHAT is the conn parked on? Logged without
	 * reading guest memory: uml_nt_uacc_walk() drives the uaccess SINK, and
	 * calling it inside a syscall dispatch clobbers the plan of the call in
	 * flight (M3.1 acceptance went red the moment it was added). The pollfd
	 * contents come back once the walker can save and restore the sink. */
	if ((nr == 271 || nr == 270) && syscall_armfds_n < 6) {
		syscall_armfds_n++;
		os_info("[arm-fds] nr=%llu a0=%#llx a1=%#llx\n",
			nr, a[0], a[1]);
	}
		ret = call_vfs(c, nr, a);
		break;
	case 77: /* ftruncate */
	case 74: /* fsync */
	case 75: /* fdatasync */
	case 285: /* fallocate — journal files */
	case 28: /* madvise */
	case 24: /* sched_yield */
	case 99: /* sysinfo */
	case 98: /* getrusage */
	case 202: /* futex — guest pthreads (the walker serves the
		   * guest pointers; hazard-3 fixups apply) */
	case 230: /* clock_nanosleep — unit timeout arithmetic */
	case 291: /* epoll_create1 — the systemd event loop */
	case 233: /* epoll_ctl */
	case 232: /* epoll_wait — rides the kernel poll backend */
	case 283: /* timerfd_create */
	case 286: /* timerfd_settime — unit timers */
	case 287: /* timerfd_gettime */
	case 289: /* signalfd4 */
	case 290: /* eventfd2 — the wake channel */
	case 253: /* inotify_init */
	case 254: /* inotify_add_watch */
	case 255: /* inotify_rm_watch */
	case 294: /* inotify_init1 — manager_new's control-group inotify
		   * object: "Failed to create control group inotify
		   * object" → "Failed to allocate manager object" →
		   * "Freezing execution" (run 36774586381) — THE hard
		   * stop of this boot; the real fs/notify machinery is
		   * kernel-internal and rides the bridge as-is */
	case 428: /* open_tree */
	case 437: /* openat2 — the glibc 2.34+ open shape */
	case 436: /* close_range — systemd closing its fds */
	case 34: /* pause — MUST block (a busy-looping unit ate 1.4M
		  * instant ENOSYS returns in one 2.7-minute boot) */
	case 112: /* setsid — systemd early boot (tolerated ENOSYS
		   * so far; the real call is one route away) */
	case 170: /* sethostname — "Failed to set hostname to <uml>" */
	case 169: /* reboot — RB_DISABLE_CAD bookkeeping ("Failed to
		   * enable ctrl-alt-del handling"); a real poweroff
		   * would ride machine_power_off — correct semantics */
	case 95: /* umask — systemd sets the boot umask */
	case 125: /* capget */
	case 126: /* capset — unit capability drops */
	case 227: /* clock_settime — systemd corrects the wall clock */
	case 164: /* settimeofday */
	case 159: /* adjtimex */
	case 162: /* sync */
	case 247: /* waitid */
	case 234: /* tgkill — glibc abort()/raise() (the previous boot
		   * died in the abort retry loop after the chdir assert
		   * fired; the kernel protects init from fatal
		   * default-action signals, non-init tasks die right) */
	case 37: /* alarm — the real itimer (SIGALRM to current via the
		  * M4d delivery machinery); ENOSYS counter 1x/boot
		  * (run 36782313512) */
	case 62: /* kill — the ABRT cascade of run 36786525015: every
		  * generator's crash handler forks a coredump child
		  * whose kill(getpid(), sig) got ENOSYS, so the child
		  * survived to assert_not_reached (crash-handler.c:85)
		  * and aborted its parent — the whole system-generators
		  * phase "terminated by signal ABRT" */
	case 197: /* removexattr — the cgroup/tmpfs xattr cleanup
		   * systemd does at boot (6x, same run); a missing
		   * attribute is the real -ENODATA answer */
	case 188: /* setxattr — systemd's "systemd" / "security.SMACK64"
		   * tmpfs xattr writes (14x in run 36787150906); the
		   * real VFS answers (or -ENOTSUP where the fs says
		   * so — the honest errno beats ENOSYS) */
	case 146: /* sched_getscheduler — systemd's cpu-shaping probe
		   * (1x in the same run) */
	case 147: /* sched_rr_get_interval — the probe's tail */
	case 303: /* name_to_handle_at — the file-handle probe; real
		   * VFS answers, systemd takes its graceful fallback
		   * path on any errno */
	case 27: /* mincore — residency probe; the generic impl walks
		  * the task's real kernel mm and answers (or -ENOMEM
		  * where nothing is mapped — callers tolerate) */
	case 73: /* flock — the guest's own file locks (kernel-
		  * internal; D13's no-op os_lock_file is the HOST
		  * layer, different thing) */
	case 131: /* sigaltstack — glibc's crash-handler setup on
		   * every pthread start; the kernel records the
		   * stack (delivery uses it via the M4d machinery) */
	case 191: /* getxattr — the GET side of the setxattr traffic:
		  * systemd reads the security/user namespaces' attrs
		  * back */
	case 192: /* lgetxattr (no-follow) */
	case 193: /* fgetxattr (fd-based) */
	case 190: /* fsetxattr — journald sets the journal-file attrs in
		   * its open path (run 36889953754: the MAP_SHARED
		   * single-mapper map succeeded, then fsetxattr +
		   * pwrite64 both ENOSYS'd → "Failed to open runtime
		   * journal" → restart loop). fd-based twin of
		   * 191/192/193. */
	case 18: /* pwrite64 — journald writes the journal header +
		  * seqnum right after the MAP_SHARED map (same run);
		  * the explicit-offset twin of write/pread64. */
	case 105: /* setuid */
	case 106: /* setgid */
	case 109: /* setpgid */
	case 111: /* getpgrp */
	case 113: /* setreuid — sd-executor setup_keyring() chowns the
		   * per-service user keyring under the service's UID/GID
		   * (systemd-resolved / systemd-networkd 237/KEYRING in
		   * referee H1/H2 when nr=114/113 hit default ENOSYS
		   * after b64ef19 enabled add_key). */
	case 114: /* setregid */
	case 115: /* getgroups */
	case 116: /* setgroups — systemd's "Failed at step GROUP
		   * spawning systemd-networkd" (execute.c:5314,
		   * "Failed to determine supplementary groups" — the
		   * initgroups tail; archive m5.4-c3 recorded it as
		   * "networkd chết 216/GROUP (setgroups?)" — this is
		   * the answer: the nr was never routed) */
	case 117: /* setresuid */
	case 118: /* getresuid */
	case 119: /* setresgid */
	case 120: /* getresgid */
	case 121: /* getpgid */
	case 122: /* setfsuid */
	case 123: /* setfsgid */
	case 124: /* getsid */
	case 204: /* sched_getaffinity — systemd's CPU-shaping probe
		   * (1x in run 36889953754); the honest answer here
		   * is 1 CPU (CPUs=1) */
	case 96:  /* gettimeofday */
	case 161: /* chroot */
	case 201: /* time */
	case 229: /* clock_getres */
	case 272: /* unshare */
	case 288: /* accept4 — socket activation (the AF_UNIX
		   * journald listeners are kernel-internal, D8 only
		   * bans the kernel<->helper channel) */
	case 429: /* move_mount */
	case 430: /* fsopen */
	case 431: /* fsconfig */
	case 432: /* fsmount */
	case 433: /* fspick */
	case 442: /* mount_setattr */
		ret = call_vfs(c, nr, a);
		break;
	case 1: /* write — fds 1/2 on console tty ride the console
		  * hand-path (probe conns have no files_struct; the
		  * bench markers ride here too, M4.1). fd >= 3, fd 0
		  * on task-backed conns (e.g. agetty opening /run/utmp
		  * on fd 0), or fds 1/2 redirected to pipes, sockets,
		  * regular files, or /dev/null ride the REAL VFS. */
		if (a[0] > 2 || (c->task_backed && a[0] == 0)) {
			ret = call_vfs(c, nr, a);
		} else if (c->task_backed) {
			struct fd f = fdget((unsigned int)a[0]);
			int use_vfs = 0;

			if (!fd_file(f)) {
				use_vfs = 1;
			} else {
				struct inode *ino = file_inode(fd_file(f));

				if (!S_ISCHR(ino->i_mode) ||
				    imajor(ino) == MEM_MAJOR)
					use_vfs = 1;
			}
			fdput(f);
			ret = use_vfs ? call_vfs(c, nr, a) : sys_write(c, a);
		} else {
			ret = sys_write(c, a);
		}
		break;
	case 9: /* mmap — file-backed (fd != -1) = the dynamic-loader
		 * path (M5.4 c2, D20); anon stays below. fd is an INT
		 * in the mmap ABI: glibc materializes -1 as the
		 * 32-bit 0xFFFFFFFF (mov r8d, -1 — zero-extended into
		 * the register), Linux reads only the low 32 bits. */
		if (!(a[3] & SC_MAP_ANONYMOUS) &&
		    (long long)(int)(unsigned)a[4] != -1L)
			ret = sys_mmap_file(c, a);
		else
			ret = sys_mmap(c, a);
		break;
	case 10: /* mprotect */
		ret = sys_mprotect(c, a);
		break;
	case 11: /* munmap */
		ret = sys_munmap(c, a);
		break;
	case 12: /* brk */
		ret = sys_brk(c, a);
		break;
	case 13: /* rt_sigaction — REAL on task-backed conns: the
		  * generic sys_rt_sigaction records the handler +
		  * SA_RESTORER; delivery runs in the pump's
		  * signal_check (interrupt_end → do_signal). POC
		  * conns keep the ack-only answer. */
		if (c->task_backed) {
			ret = call_vfs(c, nr, a);
			break;
		}
		ret = 0;
		break;
	case 14: /* rt_sigprocmask — REAL on task-backed conns: glibc
		  * abort() unblocks SIGABRT before raising it, and the
		  * POC ack-only answer below (zero oldset, ignore the
		  * new mask) would lie about the blocked set the
		  * delivery machinery consults. POC conns keep the
		  * ack (bench markers M4.1). */
		if (c->task_backed) {
			ret = call_vfs(c, nr, a);
			break;
		}
		ret = sys_sigprocmask(c, a);
		break;
	case 15: /* rt_sigreturn — the frame is read from the TRAP's
		  * rsp: sync the trap state into current->thread.regs
		  * first (the dispatch runs one round stale — the
		  * M4.2 fork lesson), then the generic
		  * sys_rt_sigreturn restores GP + FP from the frame's
		  * sigcontext/fpstate into thread.regs. The pump's
		  * signal_check pushes the restored state VERBATIM
		  * (no rip+2/rax=retval syscall resume over it). */
		if (c->task_backed) {
			uml_nt_sync_trap_regs(&current_pt_regs()->regs, d);
			ret = call_vfs(c, nr, a);
			/* M5.4 c3 (map 056): zero the DEAD frame. Upstream
			 * leaves the bytes too, but nothing may READ them:
			 * below-rsp is dead by the ABI. Here the residue
			 * went LIVE — the frame's uc_mcontext.rip (the
			 * fork-resume rip, trap+2: _Fork+0x23) survived at
			 * every depth the task ever ran at, deeper forks
			 * inherited it as "live" caller frames above the
			 * fork rsp (the seed's below-rsp zero cannot reach
			 * there), and the exec_child env-merge descending
			 * to deterministic depths read the mcontext/siginfo
			 * cluster as strv/vararg pointers — the 56×
			 * SIGSEGV strcspn signature, self-perpetuating
			 * (the victim's own SIGSEGV frame re-seeds it).
			 * Deliberate Linux-parity deviation, same class as
			 * the fork-seed zero (aca83a6). 0x600 covers the
			 * frame (pretcode + ucontext + siginfo) plus the
			 * fpstate block with slack — all dead at this
			 * point: the restore already read them into
			 * thread.regs, and the interrupted true_sp sits
			 * 0x2000 higher. */
			{
				unsigned long long frame = s->regs.rsp - 8;

				if (uml_nt_uacc_walk(c->mm,
						     uml_boot.physmem_base,
						     frame, 0x600, NULL,
						     UML_NT_UACC_ZERO_GUEST) <
				    0)
					os_info("[syscall] rt_sigreturn: "
						"dead-frame zero EFAULT "
						"(frame 0x%llx)\n", frame);
			}
			c->sig_regs_current = 1;
			c->push_verbatim = 1;
			break;
		}
		ret = SC_RET(SC_ENOSYS);
		break;
	case 16: /* ioctl — REAL: the net ioctls (SIOCGIFHWADDR/
		 * SIOCGIFINDEX/SIOCSIFADDR/SIOCSIFFLAGS/SIOCADDRT —
		 * ifconfig/udhcpc/ping wiring) plus the tty ioctls
		 * musl isatty sends. The console IS a real tty and the
		 * net stack is real — the generic bridge serves both;
		 * a non-tty fd gets the real ENOTTY. */
		/* §4a feed alignment: TCSETSF (= tcsetattr TCSAFLUSH)
		 * and TCFLSH with input are the tty's own flush
		 * boundary — drop the console ring's un-fed bytes there
		 * too, or a pre-prompt feed cycle lands on the next
		 * prompt as username/password (the "uml login: echo
		 * LOGIN-OK" desync). */
		if (a[1] == 0x5404 /* TCSETSF */ ||
		    (a[1] == 0x540b /* TCFLSH */ &&
		     (a[2] == 0 /* TCIFLUSH */ || a[2] == 2 /* TCIOFLUSH */)))
			uml_nt_console_drop_input();
		/* S41: the console answers for itself. This port has no kernel
		 * tty, so the generic path returned ENOTTY for TCGETS (referee
		 * 42069926848: ioctl(0x5401) -> -25) and /bin/login had nothing
		 * to ask. Only fds 0/1/2 belong to the console; anything else
		 * still goes to the real table. */
		/* S41b: not only fds 0-2. A task-backed conn's stdin is a real
		 * kernel file (that is what the VFS gives it), and the console
		 * device behind it has no tty driver — so the ENOTTY came from
		 * the kernel's own ioctl, on a descriptor number we do not own.
		 * Every tty question this port can answer is answered here. */
		/* S81: TCSETS carries a termios in. Read it through the D15
		 * walker so the model can REMEMBER it — Debian's glibc tcsetattr
		 * reads the state back and calls a set that did not stick an
		 * EINVAL (report 380: agetty died in termio_final for exactly
		 * that, eleven seconds after it had read the fed username). */
		if (c->mm != 0) {
			unsigned char ttybuf[UML_NT_TERMIOS_SIZE];
			unsigned char ttyin[UML_NT_TERMIOS_SIZE];
			const unsigned char *tin = NULL;
			int tn;

			{
				/* TIOCSPGRP carries 4 bytes, the termios
				 * setters 40 — read exactly what the request
				 * means (a 40-byte walk off a 4-byte int can
				 * cross into an unmapped page and EFAULT). */
				unsigned int need =
					(a[1] == UML_NT_TIOCSPGRP) ? 4u :
					UML_NT_TERMIOS_SIZE;

				if ((a[1] == UML_NT_TCSETS ||
				     a[1] == UML_NT_TCSETSW ||
				     a[1] == UML_NT_TCSETSF ||
				     a[1] == UML_NT_TIOCSPGRP) &&
				    uml_nt_uacc_walk(c->mm,
						     uml_boot.physmem_base, a[2],
						     need, (char *)ttyin,
						     UML_NT_UACC_FROM_GUEST) >= 0)
					tin = ttyin;
			}
			/* S497: TIOCGPGRP answers the caller's pgrp until a
			 * TIOCSPGRP sets one — answering 0 made bash stop
			 * itself with SIGTTIN (the sender [sig-src] named). */
			tn = uml_nt_tty_ioctl_fill(&c->tty_model, (unsigned)a[1],
						   tin, ttybuf,
						   (unsigned)sizeof(ttybuf),
						   uml_nt_sig_task_pgrp());

			if (tn >= 0) {
				static int tty_once;

				if (!tty_once) {
					tty_once = 1;
					os_info("[tty-ioctl] fd=%llu req=0x%llx "
						"replied %d byte(s) from the "
						"console model\n",
						a[0], a[1], tn);
				}
				if (tn > 0) {
					long long toff = uml_nt_vma_translate(
						c->mm, a[2], (unsigned long long)tn);

					if (toff < 0) {
						ret = SC_RET(SC_EFAULT);
						break;
					}
					memcpy((char *)uml_boot.physmem_base + toff,
					       ttybuf, (unsigned)tn);
				}
				ret = 0;
				break;
			}
		}
		ret = call_vfs(c, nr, a);
		if (!ioctl_once) {
			ioctl_once = 1;
			os_info("[syscall] ioctl(0x%llx) -> %lld (done)\n",
				a[1], (long long)ret);
		}
		break;
	case 39: /* getpid */
	case 186: /* gettid — one thread per task on this port */
		/* M5.4 c3: task-backed conns report the KERNEL's pid —
		 * the init task IS pid 1 and systemd refuses to run
		 * otherwise (its exec chain degraded to the systemctl
		 * client and exit(1) with the windows pid). POC conns
		 * keep the windows stub pid (the probe fork contract
		 * asserts it). */
		ret = c->task_backed ? current->pid : c->pid;
		break;
	case 110: /* getppid */
		if (c->task_backed) {
			ret = call_vfs(c, nr, a);
			break;
		}
		ret = c->ppid;
		break;
	case 102: /* getuid */
	case 104: /* getgid */
	case 107: /* geteuid */
	case 108: /* getegid */
		if (c->task_backed) {
			ret = call_vfs(c, nr, a);
			break;
		}
		ret = 0;
		break;
	case 135: /* personality — see the conn field comment (systemd
		  * LockPersonality=yes units died 228/SECCOMP on
		  * ENOSYS and journald restart-looped, run
		  * 36869737934). glibc passes the get sentinel as
		  * 0xffffffff (upper 32 zeroed by the mov). */
		ret = (long long)c->persona;
		if (a[0] != 0xffffffffULL)
			c->persona = a[0];
		break;
	case 32: /* dup */
	case 33: /* dup2 — xmove_fd (ping's socket setup) */
	case 292: /* dup3 */
		ret = call_vfs(c, nr, a);
		break;
	case 58: /* vfork — busybox's run_script (udhcpc's lease script).
		  * The per-stub model has no shared-mm vfork (the generic
		  * sys_vfork would clone with CLONE_VM): serve it as a
		  * plain COW fork — the child execs immediately, and COW
		  * isolation is strictly safer than vfork sharing. */
		if (c->task_backed) {
			ret = sys_fork_real(c, d, a, 57);
			break;
		}
		uml_nt_sys_fork(c, d);
		/* S485: the POC helper answers through d->retval. S458 replaced
		 * this read with s->retval, which is the value the block held at
		 * ENTRY (the PREVIOUS syscall's answer) — the fork answer has been
		 * a stale number ever since, and wait4's -EAGAIN became "a pid"
		 * with an unwritten status, so the M3.7 probe rightly bailed at
		 * .Lfail34 (guest exit 34) and every gate after it went silent.
		 * The helper just wrote this in the same non-blocking round. */
		ret = (long long)d->retval;
		break;
	case 56: /* clone */
		if (a[0] & (SC_CLONE_VM | SC_CLONE_THREAD)) {
			os_info("[syscall] clone(flags=0x%llx): threads "
				"unsupported (M5) → ENOSYS\n", a[0]);
			ret = SC_RET(SC_ENOSYS);
			break;
		}
		if (c->task_backed) {
			/* !CLONE_VM clone ≈ fork with flags: the generic
			 * path (M4.2) owns it end to end. */
			ret = sys_fork_real(c, d, a, nr);
			break;
		}
		uml_nt_sys_fork(c, d); /* fork semantics (POC) */
		ret = (long long)d->retval;	/* S485: the helper's answer */
		break;
	case 57: /* fork */
		if (c->task_backed) {
			ret = sys_fork_real(c, d, a, nr);
			break;
		}
		uml_nt_sys_fork(c, d);
		ret = (long long)d->retval;	/* S485: the helper's answer */
		break;
	case 59: /* execve — conn switch (see exec_pending above) */
		ret = sys_execve(c, a);
		break;
	case 61: /* wait4 */
		if (c->task_backed) {
			/* The REAL wait: do_wait blocks the task (TASK_
			 * INTERRUPTIBLE → schedule()) until the child's
			 * do_exit wakes it — the scheduler runs the
			 * child's stack (its userspace() loop serves its
			 * conn) while the parent waits. The POC hook
			 * below only serves the probe conns (no task). */
			ret = call_vfs(c, nr, a);
			uml_nt_wait4_note(c, a, (long long)ret);	/* S492 */
			break;
		}
		uml_nt_sys_wait4(c, d, a);
		ret = (long long)d->retval;	/* S485: the helper's answer */
		uml_nt_wait4_note(c, a, ret);	/* S492 (1)(2) */
		break;
	case 218: /* set_tid_address */
		c->clear_tid_va = a[0];
		ret = c->pid;
		break;
	case 158: /* arch_prctl — musl TLS (ARCH_SET_FS → D18) */
		ret = sys_arch_prctl(c, d, a);
		break;
	case 140: /* setpriority — pam_limits calls setpriority(PRIO_PROCESS,0,nice)
		    * in pam_sm_open_session; without it the call returned
		    * -ENOSYS, pam_limits logged 'cannot initialize' and returned
		    * PAM_ABORT, and login bailed for forty rounds.
		    * Stock semantics: only an invalid `which` is EINVAL; a nice
		    * value outside [-20,19] is CLAMPED, never refused. The guest
		    * here passes garbage in a2 (0x67c6f2e2), so clamping is also
		    * the only sane answer. */
		if ((long long)a[0] < 0 || (long long)a[0] > 2)
			ret = SC_RET(SC_EINVAL);
		else {
			long long nice = (long long)a[2];

			if (nice < -20)
				nice = -20;
			if (nice > 19)
				nice = 19;
			c->nice = (int)nice;
			ret = 0;
		}
		break;
	case 141: /* getpriority — the other half of pam_limits' check (it
		    * compares the return against -1 and inspects errno) */
		if ((long long)a[0] < 0 || (long long)a[0] > 2)
			ret = SC_RET(SC_EINVAL);
		else
			ret = (unsigned long long)(long long)c->nice;
		break;
	case 157: /* prctl — M5.4 c3: the systemd process-option
		   * cluster. REAL on task-backed conns: the generic
		   * prctl carries the commands the hand-rolled table
		   * lacked with honest cred/cap checks — sd-executor's
		   * PR_SET_PDEATHSIG (1 — the defines had 1/2 swapped:
		   * "Failed to set death signal: Invalid argument"),
		   * PR_SET_MM (35), PR_GET_AUXV (47, the repeated
		   * cmd=47 EINVALs). POC conns keep the hand-rolled
		   * answer. */
		if (c->task_backed) {
			ret = call_vfs(c, nr, a);
			break;
		}
		ret = sys_prctl(c, a);
		break;
	case 228: /* clock_gettime — the guest's time source (M4 sysbench):
		   * CLOCK_MONOTONIC/REALTIME both read os_nsecs() (QPC,
		   * D6) — the boot-relative ns clock the whole kernel
		   * already runs on. timespec walks the D15 walker
		   * (guest pointer). */
		ret = sys_clock_gettime(c, a);
		break;
	case 221: /* fadvise64 — the boot's single nr=221 of the
		   * referee ENOSYS table (dl13 + dl15, one call).
		   * POSIX_FADV_* is a page-cache hint: with no page
		   * cache to advise (the M4 mem model keeps none),
		   * the honest kernel answer is a no-op success —
		   * callers tolerate ENOSYS too, but the login-path
		   * table must go quiet. */
		ret = 0;
		break;
	case 248: /* add_key — the table's other straggler (dl13 +
		   * dl15, one call per boot). Same phantom-keyring
		   * family as keyctl JOIN below (b583f28): we keep
		   * no keyring, so the "added" key is a phantom
		   * serial — if a real keyring user reads it back
		   * through keyctl, the loud-ENOSYS branch below
		   * names it. */
		ret = 0x2ea; /* phantom key serial (keyring is 0x2e9) */
		break;
	case 250: /* keyctl — systemd's exec KEYRING step calls
		   * keyctl(KEYCTL_JOIN_SESSION_KEYRING) for every
		   * sandboxed service; ENOSYS fails the whole spawn
		   * (status=237/KEYRING — the dl1 networkd crash-loop).
		   * We keep no keyring: JOIN/GET_KEYRING_ID return a
		   * fake positive serial (the step succeeds, the
		   * session keyring is a phantom — nothing in the boot
		   * reads it back) and metadata/link mutations on the
		   * phantom serial (CHOWN/SETPERM/LINK/UNLINK/SET_TIMEOUT/
		   * SET_REQKEY_KEYRING/SESSION_TO_PARENT) succeed as
		   * no-ops. Other commands stay loud-ENOSYS so real
		   * keyring users name themselves. */
		if (a[0] == 0 /* KEYCTL_GET_KEYRING_ID */ ||
		    a[0] == 1 /* KEYCTL_JOIN_SESSION_KEYRING */)
			ret = 0x2e9;
		else if (a[0] == 4 /* KEYCTL_CHOWN */ ||
			 a[0] == 5 /* KEYCTL_SETPERM */ ||
			 a[0] == 8 /* KEYCTL_LINK */ ||
			 a[0] == 9 /* KEYCTL_UNLINK */ ||
			 a[0] == 14 /* KEYCTL_SET_REQKEY_KEYRING */ ||
			 a[0] == 15 /* KEYCTL_SET_TIMEOUT */ ||
			 a[0] == 18 /* KEYCTL_SESSION_TO_PARENT */)
			ret = 0;
		else {
			os_info("[syscall] keyctl cmd=%llu not "
				"implemented → ENOSYS\n", a[0]);
			ret = SC_RET(SC_ENOSYS);
		}
		break;
	case 312: /* kcmp — journald probes fd equality for stream dedup
		   * and falls back cleanly on ENOSYS; keep off the
		   * default loud table so 2200+ probes per boot do not
		   * flood the console. */
		ret = SC_RET(SC_ENOSYS);
		break;
	default:
		/* [fork-entry] audit: a fork-class nr that reaches the
		 * default = the child's conn spawns WITHOUT the arm/
		 * seed wrapper — an empty mirror at birth ("INIT: 0
		 * map op(s)" → rip=0, conn 3124's death). Loud here so
		 * the log names the branch; the generic sys_vfs below
		 * still runs (upstream parity). */
		if (nr == 56 || nr == 57 || nr == 58 || nr == 435)
			os_info("[fork-entry] nr=%llu hit the DEFAULT "
				"dispatch — arm/seed will MISS (child "
				"spawns unseeded)\n", nr);
		/* M5.6a writer-hunt follow-up: a nr outside the table
		 * cannot be a guest syscall — the stub's gate should have
		 * refused it (resume_model.h). Record the trap site and
		 * the table's bytes: the ab boot's cascade started exactly
		 * here (nr=0x6001b560, a code address, then nr=-ENOSYS). */
		if (nr >= (unsigned long long)syscall_table_size /
			  sizeof(sys_call_ptr_t)) {
			long long bo = -1;
			unsigned long long bq = 0;

			if (c->mm != NULL)
				bo = uml_nt_vma_translate(c->mm,
							  s->regs.rip, 8);
			if (bo >= 0)
				memcpy(&bq, (char *)uml_boot.physmem_base +
				       bo, 8);
			os_info("[syscall-BADNR] pid %lu nr=%llu (0x%llx) "
				"rip=0x%llx rsp=0x%llx tbl_insn=%016llx "
				"— an illegal instruction off the ud2 "
				"sentinel reached the dispatch\n",
				(unsigned long)c->pid, nr, nr, s->regs.rip,
				s->regs.rsp, bq);
		}
		os_info("[syscall] nr=%llu not implemented → ENOSYS "
			"(add it: STATUS M3.7 order)\n", nr);
		ret = SC_RET(SC_ENOSYS);
		break;
	}


	if (exec_pending) {
		/* The exec destroyed this conn (and d): touch neither.
		 * The out: teardown below only clears the globals. */
		goto out;
	}
	s->retval = ret;
	/* S485: the read COMPLETES here. Everything printed below comes from the
	 * copy saved at ENTRY — not one d->args, not one d->regs field — because
	 * the syscall may have blocked and the shared block may be gone (S458).
	 * That is also the answer to Astra's (a): 262 could never be the return
	 * of read(0, buf, 62), and this witness cannot make that mistake — it
	 * prints nr=0 by construction and the REQUESTED count with the return. */
	if (nr == 0 && c->rd_txn_valid) {
		unsigned long long seq = c->rd_txn_seq;
		unsigned long long rfd = c->rd_txn_fd;
		unsigned long long rbuf = c->rd_txn_buf;
		unsigned long long rreq = c->rd_txn_req;
		unsigned int pn = c->rd_pre_n;
		unsigned char post[32];
		unsigned int post_hash = 0;
		int post_ok = 0;
		int delta = -1; /* unmeasured */

		c->rd_txn_valid = 0;
		memset(post, 0, sizeof(post));
		if (c->mm != NULL && rbuf != 0 && pn != 0) {
			long off = uml_nt_vma_translate(c->mm, rbuf, pn);

			if (off >= 0 &&
			    uml_nt_phys_read_checked(c,
						     (unsigned long long)off,
						     post, pn) == 0) {
				post_ok = 1;
				post_hash = uml_nt_rd_fp32(post, pn);
			}
		}
		if (c->rd_pre_ok && post_ok)
			delta = (post_hash != c->rd_pre_hash);
		/* S498: the read and its ANSWER, for the conn that owns the login
		 * chain. 497's wall was a return value nobody printed: bash left
		 * after a read that answered 0, and the only line about it was the
		 * generic [rd-out]. Both halves are named here, with the console
		 * tty's own state, so "EOF" can be attributed (hung up vs zero
		 * timeout vs a real hangup in progress) instead of guessed. */
		if (c->chain_login || uml_nt_conn_is_login(c)) {
			int tcount = -1, thung = -1, thup = -1;
			int stage = uml_nt_console_gate.stage;

			uml_nt_console_tty_state(uml_nt_console_feed_port(),
						 &tcount, &thung, &thup);
			if (c->con_read_n < 32) {
				c->con_read_n++;
				os_info("[con-read] pid=%d fd=%llu ret=%lld req=%llu "
					"stage=%d tty_count=%d\n",
					(int)c->pid, rfd, (long long)ret, rreq,
					stage, tcount);
			}
			/* S501 (A1/A2): the FIRST completed console read of the
			 * chain is the number the A/B compares — "read0" in the
			 * [ab] line. Budgeted once per conn. */
			if ((long long)ret > 0 && !c->ab_read_logged) {
				c->ab_read_logged = 1;
				os_info("[ab] first-read pid=%d fd=%llu ret=%lld "
					"variant=%d exec=\"%.32s\"\n", (int)c->pid,
					rfd, (long long)ret, uml_nt_ab_get(),
					uml_nt_exec_path_get());
			}
			if ((long long)ret == 0 && c->con_eof_n < 8) {
				c->con_eof_n++;
				os_info("[con-eof] pid=%d fd=%llu stage=%d "
					"tty_count=%d hung=%d hupping=%d req=%llu "
					"— a console read answered EOF\n",
					(int)c->pid, rfd, stage, tcount, thung, thup,
					rreq);
			}
		}
		if (c->rd_out_n < 32) {
			c->rd_out_n++;
			os_info("[rd-out] seq=%llu pid=%d nr=%llu fd=%llu "
				"port=%d buf=0x%llx req=%llu ret=%lld\n",
				seq, (int)c->pid, 0ULL, rfd,
				uml_nt_console_feed_port(), rbuf, rreq,
				(long long)ret);
			/* A1, done the way 484 asked: same 32 bytes at the same VA,
			 * before and after the completion. ret>0 with changed=0 is the
			 * read that returned bytes and wrote none of them. pre_ok=0
			 * means the pre-image was unreadable (a hole), so the pair
			 * cannot decide — and says so instead of guessing. */
			os_info("[rd-delta] seq=%llu req=%llu ret=%lld pre=%08x "
				"post=%08x changed=%d pre_ok=%u post_ok=%u\n",
				seq, rreq, (long long)ret, c->rd_pre_hash,
				post_hash, delta > 0 ? 1 : 0, c->rd_pre_ok,
				(unsigned int)post_ok);
			if ((long long)ret > (long long)rreq) {
				uml_nt_con_diag_contract();
				os_info("[rd-contract] seq=%llu req=%llu ret=%lld\n",
					seq, rreq, (long long)ret);
			}
		} else if ((long long)ret > (long long)rreq) {
			uml_nt_con_diag_contract();
		}
		uml_nt_con_diag_read((long long)ret, delta);
	}
	/* Shelley 301: after the handler has answered, before anything else
	 * touches the round. The witness is read-only and never gated on the
	 * debugger/veh_window levers. */
	if (uml_nt_heavy_on())
		uml_nt_capget_witness(c, nr, a, ret);
	s->err = ((long long)ret < 0 && (long long)ret > -512) ? 1 : 0;
	/* M5.4 c3 diag: feed the SIGSEGV print (stub_ctl.c) — see the
	 * conn field comment. */
	c->last_nr = nr;
	c->last_ret = ret;
	/* The __abort_msg candidate ring (see abrt_mmap_note): every
	 * successful mmap is one entry — the fatal-message mapping is
	 * the last one before the ABRT tgkill trap. */
	if (nr == 9 && (long long)ret > 0)
		abrt_mmap_note(c, ret);
	/* Map 049 item 3 — the ABRT census: init dies "Caught <ABRT>
	 * (si_pid=1)" with NO assert text anywhere on the console
	 * (SYSTEMD_LOG_TARGET=console confirmed nothing routes past
	 * it). glibc abort()/raise() reach the kernel as tgkill(234)/
	 * kill(62) with sig==6, and every aborter installs SIGABRT
	 * (rt_sigaction 13) first — name the raiser's task + the
	 * syscall round in the log. */
	if ((nr == 234 && a[2] == 6) || (nr == 62 && a[1] == 6)) {
		/* Follow-up (run 36863167824): init STILL aborts with
		 * no assert or malloc text — the kmsg relay surfaced
		 * 2 systemd[1]: lines all boot, so the text is
		 * presumed lost in transit and the return-address
		 * chain is the only witness left. glibc abort() ->
		 * raise() -> tgkill trap puts abort()'s caller (the
		 * code that DECIDED to abort) one frame up the guest
		 * stack. Dump [rsp, rsp+0x120) at the trap — the frame
		 * math against the base-image libc 2.36: pthread_kill
		 * frame 0x38 + ret-to-raise 0x8 + raise's rbx 0x8 +
		 * ret-to-abort 0x8 + abort's frame 0xb8 = the abort
		 * CALLER's return address at trap_rsp+0x108. Decode
		 * the qwords offline against the rootfs binaries. */
		unsigned long long q[36];
		unsigned long long msg_va = 0;
		long long off;
		int i;

		os_info("[abrt] raise: nr=%llu a0=0x%llx a1=0x%llx -> %lld "
			"(task %d comm=%.16s)\n", nr, a[0], a[1],
			(long long)ret,
			current ? current->pid : 0,
			current ? current->comm : "(none)");
		off = uml_nt_vma_translate(c->mm, s->regs.rsp, sizeof(q));
		if (off >= 0) {
			memcpy(q, (char *)uml_boot.physmem_base + off,
			       sizeof(q));
			for (i = 0; i < 36; i += 4)
				os_info("[abrt]   rip=0x%llx [rsp+0x%02x]: "
					"0x%llx 0x%llx 0x%llx 0x%llx\n",
					s->regs.rip, i * 8, q[i], q[i + 1],
					q[i + 2], q[i + 3]);
			msg_va = q[4];
		} else {
			os_info("[abrt]   rip=0x%llx rsp=0x%llx stack "
				"untranslatable (%lld)\n", s->regs.rip,
				s->regs.rsp, off);
		}
		/* Astra request §2 — the predicate capture. msg_va =
		 * [rsp+0x20] = the __abort_msg pointer (both the PID1
		 * decode and every child dump agree on that slot). */
		abrt_msg_capture(c, msg_va);
		/* [cowtrap] follow-up (run 37054050100): the heapwalk
		 * spanned [0x67c00000,0x67d30000) while every logged
		 * brk grow stopped at 0x67c50000 — the arena VMA at
		 * [0x67d00000,...) sat inside the WALK's range. Name
		 * the bookkeeping at the abort so a walk that reads
		 * an adjacent arena as heap chunks is visible in the
		 * same boot. */
		os_info("[abrt] heap bookkeeping: start=0x%llx "
			"end=0x%llx brk=0x%llx nvma=%d\n",
			c->mm->heap_start, c->mm->heap_end,
			c->mm->brk, c->mm->nvma);
	} else if (nr == 13 && a[0] == 6 && c->task_backed)
		os_info("[abrt] sigaction SIGABRT act=0x%llx -> %lld "
			"(task %d)\n", a[1], (long long)ret,
			current ? current->pid : 0);
	/* M5.4 c3: the negative-retval census. Run 36800430061's
	 * dominant kill (28 SIGSEGVs, all at one libc memmove/strlen
	 * rip, faulting through a 0xffffffffffffffff pointer/length)
	 * = a guest consumer feeding a syscall's -1 into a length.
	 * glibc's own wrappers check (unsigned jae -4095), so the
	 * suspect is a raw-syscall user fed an unexpected errno. Log
	 * every DISTINCT (nr, errno) pair once — run 36804503133
	 * burned all 32 lines on init's routine openat/newfstatat
	 * ENOENT probing because the consecutive-pair dedup never
	 * fired on an alternating pattern; a global seen-table
	 * collapses that to a handful and the budget survives to the
	 * interesting tail of the boot. */
	{
		static unsigned long long seen[32][2];
		static int nseen, nlogged;

		if ((long long)ret < 0 && (long long)ret > -512) {
			unsigned long long err =
				(unsigned long long)(-(long long)ret);
			int i, found = 0;

			for (i = 0; i < nseen; i++) {
				if (seen[i][0] == nr && seen[i][1] == err) {
					found = 1;
					break;
				}
			}
			if (!found && nlogged < 32) {
				if (nseen < 32) {
					seen[nseen][0] = nr;
					seen[nseen][1] = err;
					nseen++;
				}
				nlogged++;
				os_info("[syscall] neg-retval #%d: nr=%llu "
					"-> %lld (task %d)\n",
					nlogged, nr, (long long)ret,
					current ? current->pid : 0);
			}
		}
	}
	if (c->plan.n_ops > 0) {
		/* The syscall carries stub ops: park the return value —
		 * the op results travel through s->retval and the plan
		 * re-publishes ours on the final NONE. K6 (cowcopy-
		 * race-class-fix): the test is the PLAN CONTENT, not
		 * plan_left — a round whose only view ops were uaccess
		 * COW fixups (uacc_plan_op appends without arming)
		 * left plan_left == 0, the retval never parked, and
		 * the ops never streamed: the fixup's cow_split had
		 * already moved the table while the stale view kept
		 * serving guest stores into the abandoned backing (the
		 * dl26 37539992560 conviction class). The tail's
		 * uml_nt_view_release_complete arms the stream from
		 * the same count. */
		c->plan_has_retval = 1;
		c->plan_retval = ret;
	}
	if (uml_nt_uacc_fixups != uacc_fixups_seen) {
		/* Hazard-3 gate evidence: a handler's to_user/clear/
		 * futex write hit a COW-shared run and the walker copied
		 * it private (the native CI gate greps this line). */
		uacc_fixups_seen = uml_nt_uacc_fixups;
		os_info("[stubtest] uacc COW fixup: run(s) copied private "
			"(total %lu)\n", uacc_fixups_seen);
		/* M5.4 c3 (map 057): the walker records WHERE (pure
		 * globals — uaccess_walk.c can't log). Round-correlated
		 * with the fork-residue cluster in run 36854409213. */
		os_info("[stubtest]   cow-fixup: vma [0x%llx,0x%llx) "
			"run 0x%llx -> 0x%llx (write va=0x%llx "
			"page=0x%llx)\n",
			uml_nt_uacc_fixup_vma_start,
			uml_nt_uacc_fixup_vma_end,
			uml_nt_uacc_fixup_old_run,
			uml_nt_uacc_fixup_new_run,
			uml_nt_uacc_fixup_va,
			uml_nt_uacc_fixup_page);
	}
out:
	/* S458 write-back — guarded. Everything above worked on the snapshot; d is
	 * only a delivery address now and may have been unmapped while we ran. */
	if (!uml_nt_stub_view_ok(d)) {
		uml_nt_late_write_refused++;
		if (uml_nt_late_write_refused <= 8)
			os_info("[late-write-refused] pid=%d va=0x%llx n=%llu\n",
				(int)c->pid,
				(unsigned long long)(unsigned long)
				(const void *)d,
				uml_nt_late_write_refused);
		return;
	}
	d->retval = (unsigned long long)s_local.retval;
	d->err = (unsigned long long)s_local.err;
	d->halt = (unsigned long long)s_local.halt;
	d->regs = s_local.regs;
	if (hdl_trace)
		os_info("[hdl] out tid=%u pid=%d nr=%llu ret=%lld\n",
			hdl_tid, (int)c->pid, nr, (long long)s_local.regs.rax);
	/* S95: the strings behind the numbers, for a login/chain conn only.
	 * login 6336 wrote 34 bytes to stderr and hit six ENOENT openats whose
	 * paths sat on the heap — the ring showed the calls, not the reason. */
	if (c->chain_login || uml_nt_conn_is_login(c)) {
		/* S96: a SUCCESSFUL write to stderr is still the message. The
		 * first cut gated both tags on ret <= 0 and threw away the one
		 * line the round was written for (login writes 34 bytes, ret=34).
		 * Only a failed open is an "open-miss". */
		if (nr == 1 && a[0] == 2)
			uml_nt_note_text(c, "[err-write]", a[1], a[2]);
		/* S99: the return value is `ret`, not d->regs.rax — rax still
		 * holds the SYSCALL NUMBER at this point, so testing it kept the
		 * six ENOENT openats of login 6336 silent while [err-write]
		 * (which had no return test at all) spoke. */
		else if (nr == 257 && (long long)ret < 0)
			uml_nt_note_text(c, "[open-miss]", a[1], 64);
		else if (nr == 257 && (long long)ret >= 0)
			uml_nt_pam_mod_note(c, a[1]);
		else if (nr == 42)
			uml_nt_con_path_note(c, a[1], (long long)ret);

		else if (nr == 39 && c->getpid_n < 5) {
			/* S440: syslog says login[87] while getpid answered 88/89. If
			 * login compares its own pid with a stored value, an
			 * off-by-one is enough to bail. */
			c->getpid_n++;
			os_info("[getpid-truth] pid %d ret=%lld task_pid=%d "
				"tid=%d\n", (int)c->pid, (long long)ret,
				c->task_backed && current ? current->pid : -1,
				c->task_backed && current ?
				(int)task_pid_nr(current) : -1);
		}
		/* S437: netlink replies are 36 bytes on x86-64: nlmsghdr (16) plus
		 * nlmsgerr (20 + the echoed header). nlmsgerr.error tells whether
		 * the kernel accepted the request (0 = ACK) or refused it (negative
		 * errno), and that single int decides whether libaudit treats a
		 * missing auditd as fatal. Decode it from the guest buffer with the
		 * checked reader, never a raw dereference. */
		else if (nr == 45 && (long long)ret >= 20 && a[1] != 0) {
			unsigned char buf[64];
			unsigned long n = (unsigned long)ret;

			if (n > sizeof(buf))
				n = sizeof(buf);
			if (uml_nt_phys_read_checked(
				    c, (unsigned long long)
				    uml_nt_vma_translate(c->mm, a[1], n), buf,
				    n) == 0) {
				int err = (int)((unsigned)buf[16] |
						((unsigned)buf[17] << 8) |
						((unsigned)buf[18] << 16) |
						((unsigned)buf[19] << 24));

				os_info("[nl-reply] pid %d len=%llu "
					"nlmsg_type=%u nlmsgerr.error=%d\n",
					(int)c->pid, (unsigned long long)ret,
					(unsigned)buf[4] | ((unsigned)buf[5] << 8),
					err);
			}
		}
	}
	/* S53: keep the last 200 syscalls of a login conn and print them in order
	 * at a few checkpoints — the tail of the run is what says where login
	 * stopped making progress. */
	/* S79: and of the CHAIN conn that asks the console for input. The feed is
	 * consumed by whoever is reading the tty, and on 69cbaed that reader was
	 * agetty — a chain conn, not the login binary — so the ring the hunt
	 * relies on was empty at exactly the moment that mattered: five reads,
	 * then the conn died with no further record (run 42265037880). The ring
	 * now follows the chain; the early checkpoints below stay login-only, and
	 * a chain conn's rolling tail is budgeted (rule #23) so a shell cannot
	 * flood the log. */
	/* S80: the console chain reports through /dev/log, not through the
	 * console. On 42274124035 the reader's last syscalls were
	 * socket/connect/sendto/close/clock_nanosleep — agetty's log_err()
	 * feeding syslog and then exit_slowly(sleep 10, exit) — and the text of
	 * that message went to journald, where a referee never sees it. Peek the
	 * payload out of guest memory (printable only, clamped) so the next run
	 * says WHAT the guest complained about instead of that it complained.
	 * Budgeted per conn (rule #23): a diagnostic, not a tap.
	 *
	 * S100: 4 -> 32 for the login chain. The cap cut exactly between
	 * pam_systemd's GetUserRecord and the abort, so every pam_syslog
	 * LOG_CRIT naming the module and the value it returned sat in record
	 * 5 and beyond — the log hid the answer by being thrifty. */
	if (nr == 44 /* sendto */ && ret > 0 &&
	    (uml_nt_conn_is_login(c) || c->chain_login) && c->syslog_n < 32) {
		char msg[161];
		unsigned long long want = (unsigned long long)ret;

		if (want > 160)
			want = 160;
		if (uml_nt_uacc_walk(c->mm, uml_boot.physmem_base, a[1],
				     want, msg, UML_NT_UACC_FROM_GUEST) >= 0) {
			unsigned n = uml_nt_diag_sanitize(msg, sizeof(msg), msg,
							  (unsigned)want);

			c->syslog_n++;
			os_info("[syslog] pid %lu len=%u msg=\"%s\"\n",
				(unsigned long)c->pid, n, msg);
		}
	}
	/* S550 (1): THE RING ONLY RECORDS LOGIN CONNS — that is why the image
	 * conn's [sc-tail] was n=0. Recording is extended to the conn that maps
	 * the image, so init's last syscalls exist at death. */
	if (uml_nt_conn_is_login(c) || c->chain_login ||
	    uml_nt_img_conn_is(c)) {
		static int ws_said;
		unsigned slot = c->sc_ri;

		if (!ws_said) {
			ws_said = 1;
			os_info("[sc-ring] write-site=syscall.c cond=login|chain|"
				"image-conn\n");
		}

		/* S435: sticky. The death dump used to re-read these flags at
		 * teardown, by which time they can be clear — the ledger was
		 * recorded and then never printed, which reads exactly like "no
		 * login activity". Remember it while it is true. */
		c->life_dump = 1;

		c->sc_ring[slot].nr = nr;		/* S553: restored — 552
							 * clobbered this line */
		c->sc_ring[slot].pid = (int)c->pid;	/* S552: whose syscall */
		c->sc_ring[slot].in_panic = uml_nt_death_p();	/* S554: junk filter */
		c->sc_ring[slot].a0 = a[0];
		c->sc_ring[slot].a1 = a[1];
		c->sc_ring[slot].a2 = a[2];
		/* S439: capture the return addresses BEFORE the value is lost —
		 * the guest stack at rsp holds the chain back into login.c. */
		{
			unsigned long long st[8] = { 0 };
			long so = uml_nt_vma_translate(c->mm, d->regs.rsp,
						       sizeof(st));

			/* S440: munmap is never a decision, always a consequence —
			 * and a sixteen-entry burst floods any small ring (this bit
			 * us three times now: canary, sc-final window, and this
			 * sub-ring). Exclude it, and keep 64 so the decisive
			 * write(2)/sendto entries survive the teardown. */
			if (nr != 11 && so >= 0 &&
			    uml_nt_phys_read_checked(c, (unsigned long long)so,
						     st, sizeof(st)) == 0) {
				unsigned k = c->ra_ri % 16;

				c->ra_ring[k].nr = (unsigned)nr;
				memcpy(c->ra_ring[k].ra, st, sizeof(st));
				c->ra_ri = k + 1;
			}
		}
		c->sc_ring[slot].ret = ret;
		c->sc_ring[slot].rip = d->regs.rip;
		c->sc_ri = (slot + 1) % 200;
		c->sc_total++;
		/* S54: a login that makes fewer than two hundred calls never
		 * reached the old checkpoints, so nothing was ever printed. The
		 * marks are small now, and past them a short tail is printed every
		 * eighth call — a rolling "final dump" that always shows the most
		 * recent activity, however the run ends. */
		/* S55: after 32, four lines every two calls — the window that was
		 * empty (33..63) is the one that matters. */
		if (c->sc_total > 32 && c->sc_total <= 128 &&
		    (c->sc_total & 1u) == 0 && uml_nt_conn_is_login(c)) {
			unsigned i, n = 4;
			unsigned start = (c->sc_ri + 200 - n) % 200;

			os_info("[sc4] total=%u last=%u\n", c->sc_total, n);
			for (i = 0; i < n; i++) {
				unsigned k = (start + i) % 200;

				os_info("[sc2] nr=%llu a0=0x%llx a1=0x%llx "
					"a2=0x%llx ret=%lld rip=0x%llx\n",
					c->sc_ring[k].nr, c->sc_ring[k].a0,
					c->sc_ring[k].a1, c->sc_ring[k].a2,
					(long long)c->sc_ring[k].ret,
					c->sc_ring[k].rip);
			}
			{
				int vi, hit = 0;

				for (vi = 0; vi < c->mm->nvma; vi++)
					if (c->mm->vma[vi].start < 0x60900000ull &&
					    c->mm->vma[vi].end > 0x60870000ull) {
						hit = 1;
						os_info("[sc4] vma[%d] "
							"[0x%llx,0x%llx) prot=0x%x "
							"meets the region above "
							"stack_top\n", vi,
							c->mm->vma[vi].start,
							c->mm->vma[vi].end,
							c->mm->vma[vi].prot);
					}
				if (!hit)
					os_info("[sc4] no VMA meets "
						"[0x60870000,0x60900000)\n");
			}
			os_info("[sc4] rounds sys=%u fault=%u other=%u total=%u\n",
				c->sc_rounds_sys, c->sc_rounds_fault,
				c->sc_rounds_other, c->sc_total);
		}
		/* the whole-ring dumps stay login-only (a chain conn's 16/32/64/128
		 * marks would print 240 lines for an agetty that is only walking
		 * to its first prompt) */
		if (c->sc_dumps < 8 && uml_nt_conn_is_login(c) &&
		    (c->sc_total == 16 || c->sc_total == 32 ||
		     c->sc_total == 64 || c->sc_total == 128)) {
			unsigned i, n = c->sc_total < 200 ? c->sc_total : 200;
			unsigned start = (c->sc_ri + 200 - n) % 200;

			c->sc_dumps++;
			os_info("[scring] pid %lu total=%u showing=%u (in order)\n",
				(unsigned long)c->pid, c->sc_total, n);
			for (i = 0; i < n; i++) {
				unsigned k = (start + i) % 200;

				os_info("[sc] %u nr=%llu a0=0x%llx a1=0x%llx "
					"a2=0x%llx ret=%lld rip=0x%llx\n",
					i, c->sc_ring[k].nr, c->sc_ring[k].a0,
					c->sc_ring[k].a1, c->sc_ring[k].a2,
					(long long)c->sc_ring[k].ret,
					c->sc_ring[k].rip);
			}
		}
		/* S55: a thread event is worth its own name — clone and futex are
		 * how a conn stops being one thread. */
		if (nr == 56 || nr == 202)
			os_info("[sc-ev] pid %lu nr=%llu a0=0x%llx ret=%lld "
				"total=%u\n", (unsigned long)c->pid, nr, a[0],
				(long long)ret, c->sc_total);
		/* the rolling tail: the last eight calls, every eighth call */
		if (c->sc_total > 128 && (c->sc_total & 7u) == 0 &&
		    (uml_nt_conn_is_login(c) || c->sc_tail_dumps < 32)) {
			unsigned i, n = c->sc_total < 8 ? c->sc_total : 8;
			unsigned start = (c->sc_ri + 200 - n) % 200;

			if (!uml_nt_conn_is_login(c))
				c->sc_tail_dumps++;

			os_info("[sc-tail] pid %lu total=%u\n",
				(unsigned long)c->pid, c->sc_total);
			for (i = 0; i < n; i++) {
				unsigned k = (start + i) % 200;

				os_info("[sct] nr=%llu a0=0x%llx a1=0x%llx "
					"a2=0x%llx ret=%lld rip=0x%llx\n",
					c->sc_ring[k].nr, c->sc_ring[k].a0,
					c->sc_ring[k].a1, c->sc_ring[k].a2,
					(long long)c->sc_ring[k].ret,
					c->sc_ring[k].rip);
			}
		}
	}
	uml_nt_uacc_set_mm(uacc_prev_mm);
	uml_nt_uacc_set_nr(uacc_prev_nr);
	uml_nt_uacc_set_sink(&uacc_prev_sink);
}

/* S79: death dumps the tail. Run 42265037880 ended a console reader (pid 628,
 * /sbin/agetty) five reads into the feed and the log said nothing about what
 * the conn did next — the rolling [sc-tail] only speaks every eighth call, and
 * the calls that follow the last dump are exactly the ones that matter. This
 * is called from the mmctx teardown, so every chain/login conn's ring is
 * printed once, in order, with the return value the kernel gave it. S80
 * widened the window from eight to sixteen: on 42274124035 the reader's death
 * sequence (syslog socket dance + sleep) filled all eight and still hid what
 * came before it. */
void uml_nt_sc_dump_final(struct uml_nt_stub_conn *c)
{
	unsigned i, n, start;

	if (c == NULL || c->sc_total == 0)
		return;
	if (!c->life_dump && !uml_nt_conn_is_login(c) && !c->chain_login)
		return;
	/* S438: sixty-four was still a window that could hide the decision.
	 * Referee 7633d6e showed util-linux login's bail() — syslog, audit event,
	 * exit — and its syslog sendto(3,102) had been pushed out of the printed
	 * tail by the audit traffic that FOLLOWS it. The ring holds 200; print all
	 * 200 for a life conn so the cause cannot be evicted by its own
	 * consequences. */
	n = c->sc_total < 200 ? c->sc_total : 200;
	start = (c->sc_ri + 200 - n) % 200;
	/* S91: the real door. [exit-why] was placed on the nr==231 case, but no
	 * 231 ever reached it — login's ring ends in the munmap burst, so the
	 * exit arrives through task teardown, not through a syscall the stub
	 * answers. Say so here, with the ring's own last entry as evidence. */
	{
		unsigned last = (c->sc_ri + 200 - 1) % 200;
		const char *how = "teardown";

		if (c->sc_ring[last].nr == 231 || c->sc_ring[last].nr == 60)
			how = "exit_syscall";
		else if (c->sc_ring[last].nr == 11)
			how = "munmap_burst";
		else if (c->sc_ring[last].nr == 0)
			how = "read_eof";
		/* S501 (A3): who ended the shell. exit_code is what the guest
		 * asked for (or what the teardown produced); hup_from is the
		 * process that sent SIGHUP last, recorded by [sig-src] — so
		 * "bash was killed" and "bash decided" stop being one line. */
		os_info("[exit-why] pid %lu how=%s last_nr=%llu last_ret=%lld "
			"total=%u login=%u chain=%u nvma=%d exit_code=0x%lx "
			"hup_from=%d(%.15s) hup_to=%d\n",
			(unsigned long)c->pid, how, c->sc_ring[last].nr,
			(long long)c->sc_ring[last].ret, c->sc_total,
			(unsigned)uml_nt_conn_is_login(c),
			(unsigned)c->chain_login,
			c->mm != NULL ? (int)c->mm->nvma : -1,
			(unsigned long)c->exit_code,
			uml_nt_hup_from_pid, uml_nt_hup_from_comm,
			uml_nt_hup_to_pid);
		/* S501 (A1/A2): the comparison line — did THIS chain's shell
		 * ever complete a console read, and did a prompt ever reach the
		 * console? Without both numbers "no marker" has two meanings. */
		os_info("[ab] end variant=%d exec=\"%.32s\" read0=%u prompt=%s\n",
			uml_nt_ab_get(), uml_nt_exec_path_get(),
			c->con_read_n, uml_nt_con_prompt_seen() ? "yes" : "no");
		/* S502 (B): BISECT THE PROFILE. With the real login shell (ab=0)
		 * bash exits before reading its console, and "the profile did it"
		 * is a name, not a step. The last 32 syscalls of the conn that
		 * carried the shell, oldest first, with a0 and the return, so the
		 * profile step that ends it is visible in order (open /etc/profile,
		 * read, close, then the step that exits). Only for the shell's own
		 * conn, and only when it really is the shell. */
		if (uml_nt_exec_path_is_shell(uml_nt_exec_path_get()) &&
		    !uml_nt_conn_is_login(c)) {
			unsigned nse = c->sc_total < 32 ? c->sc_total : 32;
			unsigned k;

			os_info("[shell-exit] pid %lu total=%u last %u (oldest "
				"first):\n", (unsigned long)c->pid, c->sc_total,
				nse);
			for (i = 0; i < nse; i++) {
				unsigned slot =
					(c->sc_ri + 200u - nse + i) % 200u;

				os_info("[shell-exit]   nr=%llu a0=0x%llx "
					"a1=0x%llx ret=%lld rip=0x%llx\n",
					(unsigned long long)c->sc_ring[slot].nr,
					(unsigned long long)c->sc_ring[slot].a0,
					(unsigned long long)c->sc_ring[slot].a1,
					(long long)c->sc_ring[slot].ret,
					(unsigned long long)c->sc_ring[slot].rip);
			}
			(void)k;
		}
	}
	/* S439: the caller chain, most recent first-class. */
	for (i = 0; i < 16 && i < c->ra_ri; i++) {
		unsigned k = (c->ra_ri + 16 - 1 - i) % 16;

		os_info("[sct-caller] pid %lu nr=%u ra1=0x%llx ra2=0x%llx "
			"ra3=0x%llx ra4=0x%llx ra5=0x%llx ra6=0x%llx ra7=0x%llx "
			"ra8=0x%llx\n",
			(unsigned long)c->pid, c->ra_ring[k].nr,
			c->ra_ring[k].ra[0], c->ra_ring[k].ra[1],
			c->ra_ring[k].ra[2], c->ra_ring[k].ra[3],
			c->ra_ring[k].ra[4], c->ra_ring[k].ra[5],
			c->ra_ring[k].ra[6], c->ra_ring[k].ra[7]);
		{
			/* S441: ranges measured from referee d3509a7's own log, not
			 * guessed: libc [0x608e0000,0x60aa0000), /bin/login
			 * ~[0x60870000,0x60880000) (64 KiB for a 53 KiB file,
			 * prot=0x20), a third library [0x60a70000,0x60d80000).
			 * They locate the frames well enough to say which image a
			 * return address belongs to; ASLR moves them, so a miss
			 * prints unknown rather than lying. */
			static const struct { unsigned long long lo, hi;
					      const char *nm; } mods[] = {
				{ 0x60870000ULL, 0x60880000ULL, "login" },
				{ 0x608e0000ULL, 0x60aa0000ULL, "libc" },
				{ 0x60a70000ULL, 0x60d80000ULL, "pam" },
			};
			const char *m = "unknown";
			unsigned mi, fi;

			for (fi = 0; fi < 8; fi++) {
				for (mi = 0; mi < 3; mi++)
					if (c->ra_ring[k].ra[fi] >= mods[mi].lo &&
					    c->ra_ring[k].ra[fi] < mods[mi].hi)
						m = mods[mi].nm;
				os_info("[sct-mod] nr=%u ra%u=0x%llx mod=%s\n",
					c->ra_ring[k].nr, fi + 1,
					c->ra_ring[k].ra[fi], m);
				m = "unknown";
			}
		}
	}
	os_info("[sc-final] pid %lu total=%u last=%u (in order, at death)\n",
		(unsigned long)c->pid, c->sc_total, n);
	for (i = 0; i < n; i++) {
		unsigned k = (start + i) % 200;

		os_info("[sct] nr=%llu a0=0x%llx a1=0x%llx a2=0x%llx ret=%lld "
			"rip=0x%llx\n",
			c->sc_ring[k].nr, c->sc_ring[k].a0,
			c->sc_ring[k].a1, c->sc_ring[k].a2,
			(long long)c->sc_ring[k].ret, c->sc_ring[k].rip);
	}
}
