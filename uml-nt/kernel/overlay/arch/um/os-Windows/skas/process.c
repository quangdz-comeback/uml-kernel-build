// SPDX-License-Identifier: GPL-2.0
/*
 * os-Windows/skas/process.c — the UML scheduler core, ported.
 * Upstream: linux v6.18.37 arch/um/os-Linux/skas/process.c
 *          (the setjmp/longjmp dispatcher half + the seccomp
 *          userspace loop, S2)
 *
 * UML 6.18 kernel tasks are STACKS, not host threads: every task has a
 * jmp_buf (switch_buf); scheduling = switch_threads(me, you) which
 * setjmp-saves the outgoing stack and longjmps into the incoming one.
 * start_idle_thread hosts the central dispatcher (initial_jmpbuf):
 * cold contexts are just {IP=handler, SP=stack_top} — new_thread fills
 * them, nothing is spawned. This is 100% host-thread agnostic, so the
 * NT port is a verbatim copy minus: set_handler(SIGWINCH) (D7 — no
 * signals), and the fatal_sigsegv path (os_dump_core instead).
 *
 * The userspace side (S2) mirrors upstream seccomp shape:
 *   init_new_context (mmctx.c, S1) spawned this mm's stub suspended;
 *   start_userspace = readiness (same call order as upstream);
 *   userspace(regs) = the per-task loop: interrupt_end → first round
 *   hands the conn its entry state and resumes the thread (the stub
 *   publishes CMD_INIT and the INIT plan streams back through the
 *   slot) → wait on THIS conn's evt_in (the D10 turnstile, per-conn —
 *   upstream blocks on the stub's futex/socket instead) → serve via
 *   uml_nt_pump_conn (the probe's machinery, one protocol) → pull
 *   the trap regs back → repeat. Syscall dispatch is the D16 surface
 *   for now; the upstream-parity handle_syscall path (sys_call_table
 *   + real VFS) lands with the task integration (S3+). The M3.7
 *   probe keeps its own service loop — two paths, one protocol.
 */
#include <linux/errno.h>
#include <hop_live.h>
#include <memwin.h>
#include <linux/kernel.h>
#include <linux/stddef.h>
#include <as-layout.h>
#include <kern_util.h>
#include <longjmp.h>
#include <mm_id.h>
#include <skas.h>
#include <deathsit_model.h>
#include <user.h>
#include <sigexit_model.h>		/* S497: the return-to-guest work rule */
#include <stub-panic.h>
#include <stub_nt.h>
#include <ss_model.h>
#include <prot_restore_model.h>
#include <regshape_model.h>
#include <syscall.h>
#include <bench.h>
#include <os.h>
#include <uaccess_walk.h>
#include "internal.h"

int is_skas_winch(int pid, int fd, void *data)
{
	stub_panic("skas/process.c: is_skas_winch — no SIGWINCH on NT (D7)");
}

/* ---- S2: start_userspace + the per-task userspace loop ------------- */

/* NtWaitForSingleObject timeout status (win32 WAIT_TIMEOUT == 258). */
#define UML_NT_STATUS_TIMEOUT ((NTSTATUS)0x00000102)
/* GetExitCodeProcess: 259 = STILL_ACTIVE (win32). */
void uml_nt_dbg_summary(void);
void dbg_drain(void);
void uml_nt_death_scan_exec(struct uml_nt_stub_conn *c);
/* Shelley 216: the launcher installs this if dbghelp is available; a weak
 * default keeps the kernel linkable on its own. */
/* S11a-HOOK-BEGIN (extracted verbatim by tests/test_dump_hook.sh) */
int (*uml_nt_dump_hook)(unsigned long pid) __attribute__((weak)) = NULL;
/* S11a-HOOK-END */
void uml_nt_host_mod(unsigned long long va, char *out, int len);
void uml_nt_death_rip_vma(struct uml_nt_stub_conn *c);

/* Shelley 232: exec_path is empty at spawn (ruling 199), so the flag that
 * actually names the login chain is chain_login — set at fork and at exec. */
int uml_nt_login_chain(const struct uml_nt_stub_conn *c);
#define login_conn(c) uml_nt_login_chain(c)
void uml_nt_sample_push(struct uml_nt_stub_conn *c);
/* S490 (2): the tomb. At the moment the death is DETECTED, say whose stack the
 * thread was on and where it ended. The 489 referees died with the AV while NO
 * handler ran (unhandled_calls=0, UNOWNED=0, veh_entries=1244) — the signature
 * of a thread whose stack could not be used to dispatch an exception. The stub
 * samples its own TEB + rsp every published round (stub_sp_*), so this is the
 * last number it managed to write, with the round counter that proves the
 * sampling was alive.
 *
 * Then the last eight syscalls the conn was served and the hop record: a death
 * inside a syscall round has to name the round, not just the pid. */
static void uml_nt_death_tomb(struct uml_nt_stub_conn *c)
{
	struct uml_nt_stub_data *d = c->d;
	unsigned long long base, lim, rsp, k;
	long long delta = 0;
	int in_stack = 0;
	int i;

	if (d == 0)
		return;
	base = d->stub_sp_base;
	lim = d->stub_sp_lim;
	rsp = d->stub_sp;
	if (base != 0 && lim != 0 && lim < base) {
		in_stack = rsp >= lim && rsp < base;
		delta = (long long)rsp - (long long)lim;
	}
	k = d->unowned_hist_n & 1ull;
	os_info("[tomb] pid=%lu tib_base=0x%llx tib_limit=0x%llx "
		"last_rsp=0x%llx tick=%llu rsp_in_own_stack=%d "
		"rsp_delta_from_limit=%lld veh_phase=%llu round_step=%llu "
		"cmd=%u body_sp_ok=%u body_sp_rsp=0x%llx body_sp_bad=%u "
		"stack_guarantee=%llu guarantee_ok=%u "
		"unowned_n=%llu newest_code=%08llx newest_rip=0x%llx "
		"newest_rsp=0x%llx\n",
		(unsigned long)c->pid, base, lim, rsp,
		(unsigned long long)d->stub_sp_tick, in_stack, delta,
		(unsigned long long)d->veh_phase,
		(unsigned long long)d->round_step, (unsigned)d->cmd,
		d->body_sp_ok, (unsigned long long)d->body_sp_rsp,
		d->body_sp_bad,
		(unsigned long long)d->stub_stack_guarantee,
		(unsigned)d->stub_stack_guarantee_ok,
		(unsigned long long)d->unowned_hist_n,
		(unsigned long long)(d->unowned_hist[k].code & 0xffffffffu),
		(unsigned long long)d->unowned_hist[k].rip,
		(unsigned long long)d->unowned_hist[k].rsp);
	for (i = 0; i < 8; i++) {
		unsigned slot = (c->sc_ri + 200u - 1u - (unsigned)i) % 200u;

		os_info("[tomb-sc] i=%d nr=%llu a0=0x%llx a1=0x%llx "
			"ret=%lld rip=0x%llx\n", i,
			(unsigned long long)c->sc_ring[slot].nr,
			(unsigned long long)c->sc_ring[slot].a0,
			(unsigned long long)c->sc_ring[slot].a1,
			(long long)c->sc_ring[slot].ret,
			(unsigned long long)c->sc_ring[slot].rip);
	}
	os_info("[tomb-hop] stage=%llu seq=%llu round=%llu veh=%llu "
		"steps=%u hop_ts=%llu tsc_per_us=%llu dtsc=%llu\n",
		(unsigned long long)d->hop_stage,
		(unsigned long long)d->hop_seq,
		(unsigned long long)d->req_seq,
		(unsigned long long)d->veh_entries,
		(unsigned)d->round_step,
		(unsigned long long)d->hop_ts,
		(unsigned long long)d->tsc_per_us,
		(unsigned long long)(d->tsc_death - d->hop_ts));
}

/* S504 (1): THE EXEC-PERM AUDIT. 503's [data-exec] showed a rip inside ASCII
 * data whose VMA was executable (prot=0x20, file=1) — an illegal instruction
 * that is really a W^X hole: a jump into data that "succeeds" because the
 * mapping allows it. Every executable VMA is now named with where it came
 * from, so "only the binary's text is executable" stops being an assumption:
 *
 *   [exec-map] vma=[start,end) prot=0x.. file=file|anon why=elf-text|elf-data|
 *              file-map|anon-exec|physmem
 *
 * elf-text = the run is in this conn's watched image set (a PT_LOAD the loader
 * mapped); elf-data/file-map = a file-backed run OUTSIDE that set (a data
 * section or a plain file mapping — it must not be executable); anon-exec = an
 * anonymous VMA with exec prot (JIT/trampoline class). */
void uml_nt_exec_map_audit(void *conn, const char *why)
{
	struct uml_nt_stub_conn *c = (struct uml_nt_stub_conn *)conn;
	int i, n = 0;

	if (c == NULL || c->mm == NULL)
		return;
	for (i = 0; i < c->mm->nvma && n < 48; i++) {
		struct uml_nt_vma *v = &c->mm->vma[i];
		const char *src;
		int img = 0;

		if (!uml_nt_prot_execable(v->prot))
			continue;
		img = uml_nt_imgwatch_is_image(c, v->run_off);
		if (img)
			src = "elf-text";
		else if (v->flags & UML_NT_VMA_FILE)
			src = "file-map (data in a file-backed run)";
		else
			src = "anon-exec (JIT/trampoline)";
		n++;
		os_info("[exec-map] vma=[0x%llx,0x%llx) prot=0x%x file=%s run=0x%llx "
			"why=%s => %s\n", v->start, v->end, v->prot,
			(v->flags & UML_NT_VMA_FILE) ? "file" : "anon",
			v->run_off, why ? why : "?", src);
	}
	os_info("[exec-map] audit why=%s executable_vmas=%d\n",
		why ? why : "?", n);
}

void uml_nt_sample_dump(const struct uml_nt_stub_conn *c);
void uml_nt_death_exit_check(struct uml_nt_stub_conn *c);
extern unsigned long long uml_nt_tick_spawn, uml_nt_tick_dbg;
extern unsigned long long uml_nt_tick_round;
extern unsigned long long uml_nt_qpc_ms(unsigned long long, unsigned long long);
extern unsigned long long uml_nt_qpc_us(unsigned long long, unsigned long long);
extern unsigned long long uml_nt_resume_to_exit_us(HANDLE, unsigned long long);
/* Shelley 195: the debug lever lives in stub_ctl.c; this file only needs
 * to know whether rounds are slow by design. Declared here to keep the two
 * translation units honest without a header churn. */
extern int uml_nt_dbg_on;
/* S541 (1): set only when a host pointer is USED (ret/call/arg); a mere
 * presence in the stack is a report. */
static int g_hp_fatal;

static int uml_nt_dbg_mode(void)
{
	return uml_nt_dbg_on == 1;
}

#define UML_NT_STILL_ACTIVE 259u

/* S4d: one XSTATE-CAPTURED line per boot (the CI gate's evidence). */
static int xstate_pull_logged;

int start_userspace(struct mm_id *mm_id)
{
	struct uml_nt_stub_conn *c;

	/* Upstream: init_new_context ran first and start_userspace
	 * cloned the stub process. NT: uml_nt_mmctx_init (S1) already
	 * spawned the stub suspended; readiness = the conn carries a
	 * live stub_data view. The owning task's first userspace()
	 * round hands over the entry state and resumes the thread. */
	if (mm_id == NULL || mm_id->nt_conn == NULL) {
		os_warn("start_userspace: mm without an NT conn\n");
		return -EINVAL;
	}
	c = mm_id->nt_conn;
	if (c->d == NULL || !c->alive) {
		os_warn("start_userspace: conn pid %d not ready "
			"(d=%p alive=%d)\n", mm_id->pid, (void *)c->d,
			c->alive);
		return -EINVAL;
	}
	return 0;
}

/* First round bootstrap: the task's pt_regs (binfmt wrote the guest
 * entry there) become the stub's jump state — the stub applies
 * init_regs and jumps AFTER its INIT plan streams back. */
/* [ctx-ring] (Shelley 158 step 1): the last CONTEXTs we handed to the
 * continue path, with the VMA verdict for rip and rsp (resuming into an
 * unmapped page, or at a non-executable rip, is OUR bug, not the
 * guest's) and the CONTEXT_EX header the dispatcher itself built. */
/* [ripvma] Where was the GUEST when the stub died? "no VMA" is a
 * verdict, not a detail: executing in a hole is a loader/mapping bug on
 * our side, executing in a mapped-but-non-exec page is a permission
 * bug, and either one explains a death with no user-mode dispatch
 * without any more guessing. */
static void uml_nt_guestsite(const char *what, unsigned long long va,
			     struct uml_nt_stub_conn *c)
{
	int i;
	int found = 0;
	unsigned long long nb = 0, ne = 0;

	if (c->mm != NULL) {
		for (i = 0; i < c->mm->nvma; i++) {
			struct uml_nt_vma *v = &c->mm->vma[i];

			if (va >= v->start && va < v->end) {
				os_info("[site] %s=0x%llx in [0x%llx,"
					"0x%llx) prot=0x%x flags=0x%x "
					"off=0x%llx\n", what, va,
					v->start, v->end, v->prot,
					v->flags, v->run_off);
				found = 1;
				break;
			}
			if (v->end <= va) {
				nb = v->end;
				ne = v->end;
			} else if (nb == 0 && v->start > va) {
				ne = v->start;
			}
		}
	}
	if (!found)
		os_info("[site] %s=0x%llx NO VMA (gap after 0x%llx, "
			"before 0x%llx) nvma=%d\n", what, va, nb, ne,
			c->mm != NULL ? c->mm->nvma : -1);
}

/* [death-site] (Shelley 159): three hypotheses, three different fixes,
 * and exactly one set of numbers separates them.
 *
 *   (i)   corruption in transit — the answer the kernel published, the
 *         block as it stands now, and the value the stub itself read
 *         under its seq disagree. Fix = the copy path (length,
 *         overlap, torn write), never the guest.
 *   (ii)  stale view — the kernel's table calls the VA a hole while the
 *         STUB still has it mapped (VirtualQueryEx on the live
 *         process), i.e. the guest kept running in a range the table
 *         already unmapped. Fix = the unmap lifecycle (never release a
 *         range the guest's rip still sits in).
 *   (iii) guest jump — table AND process both empty, and the rip equals
 *         (or sits next to) the value the kernel just returned: the
 *         guest jumped to a return value. Fix = whoever computed the
 *         target.
 */
/*
 * S13: what the LAST plain hop recorded, and what that does and does not mean.
 *
 * The two plain trampolines write their observation directly into the shared
 * page immediately before the final restore+jmp, so this reads the producer's
 * own words rather than a copy taken later. A committed sample says the
 * trampoline reached its pre-jmp snapshot with these values in flight; it does
 * NOT say the jmp executed, the guest instruction ran, or the kernel is
 * innocent. Everything short of a committed, sequence-matching sample is
 * reported as absent / armed-only / entered-only / stale.
 */
static int hop_live_sink(const char *buf, unsigned int len)
{
	nt_console_write(buf, len);
	return UML_NT_DIAG_SINK_UNKNOWN_VALUE;
}

static int hop_live_format(char *buf, unsigned int cap, const char *fmt,
			   va_list ap)
{
	return vsnprintf(buf, cap, fmt, ap);
}


/* S16: the death record reads the guest's own memory once more. */
static int memwin_read(void *ctx, __u64 va, unsigned int len, char *dst)
{
	struct uml_nt_stub_conn *c = (struct uml_nt_stub_conn *)ctx;

	if (c == 0 || c->mm == 0)
		return -1;
	return uml_nt_uacc_walk(c->mm, uml_boot.physmem_base, va, len, dst, 0);
}

static void memwin_find(void *ctx, __u64 va, struct uml_nt_memwin_vma *out)
{
	struct uml_nt_stub_conn *c = (struct uml_nt_stub_conn *)ctx;
	struct uml_nt_vma *v;

	uml_nt_memwin_zero(out, sizeof(*out));
	if (c == 0 || c->mm == 0)
		return;
	v = uml_nt_vma_find(c->mm, va);
	if (v == 0)
		return;
	out->present = 1;
	out->start = v->start;
	out->end = v->end;
	out->prot = v->prot;
	out->flags = v->flags;
}

/*
 * S16 [stackwin] — what a `ret` would take, and where it points.
 * The return address a `ret` reads is exactly the qword at RSP; if no VMA
 * covers it, the guest was about to return into a hole and that is said LOUD.
 */
/*
 * S16b: ONE logical record per observation.
 *
 * Both producers used to assemble their record from several os_info calls, and
 * each call is framed — and written — on its own. The console is shared with
 * the stub's diagnostics, so a competing writer could land between the pieces
 * and split the record: exactly the hazard S8/S14 closed elsewhere. Each line
 * is now built in a bounded buffer and emitted with a single call.
 *
 * Provenance, stated in the output itself because it bounds what the numbers
 * mean: everything here is read at POSTMORTEM from the kernel's guest backing
 * memory, at the LAST PUBLISHED trap's RSP — not a measured fault context, and
 * not proof that a RET, a jump or a guest instruction ever happened.
 */
static const char *const memwin_prov =
	"postmortem snapshot at last-trap rsp; not a fault context, not proof a "
	"ret/jmp ran";


/*
 * S17 [mapinfo] — where the two addresses of interest actually live.
 *
 * The death record can name a VMA range and a protection from the ledger, but
 * the ledger's `prot` is what the ENGINE recorded, and its `off` is an engine
 * run offset, not a file offset. What decides whether code at an address can
 * run is the STUB's real view, so that is queried directly, and the file
 * identity is reported as far as the kernel really retains it.
 *
 * Honest limits, printed with the record: the kernel keeps no path for eager
 * file mappings (only the lazy-file model keeps a file_off), so a path is
 * reported as unknown rather than guessed from an unrelated log line.
 */
static void uml_nt_mapinfo_one(struct uml_nt_stub_conn *c, const char *what,
			       unsigned long long va, int with_bytes)
{
	char line[UML_NT_DIAG_CAP];
	struct uml_nt_vma *v;
	int n, i;

	v = (c->mm != 0) ? uml_nt_vma_find(c->mm, va) : 0;
	n = snprintf(line, sizeof(line), "[mapinfo] %s va=0x%llx ", what, va);
	if (v == 0)
		n += snprintf(line + n, sizeof(line) - n, "NO-VMA ");
	else
		n += snprintf(line + n, sizeof(line) - n,
			       "vma=[0x%llx,0x%llx) ledger_prot=0x%x "
			       "ledger_flags=0x%x run_off=0x%llx ",
			       v->start, v->end, v->prot, v->flags,
			       v->run_off);
	/* the engine's view ledger entry, if one covers this VA */
	{
		int vi, found = -1;

		for (vi = 0; vi < (int)c->nviews; vi++)
			if (va >= c->views[vi].va &&
			    va < c->views[vi].va + c->views[vi].len)
				found = vi;
		if (found >= 0)
			n += snprintf(line + n, sizeof(line) - n,
				       "view=[0x%llx,+0x%llx) engine_run_off=0x%llx "
				       "view_prot=0x%x ",
				       c->views[found].va, c->views[found].len,
				       c->views[found].off,
				       (unsigned)c->views[found].prot);
		else
			n += snprintf(line + n, sizeof(line) - n,
				       "view=NONE ");
	}
	/* the only real file offset the kernel retains: the lazy model's */
	{
		int li, have = 0;
		unsigned long long foff = 0;

		for (li = 0; li < 4; li++)
			if (c->lazy[li].used && va >= c->lazy[li].start &&
			    va < c->lazy[li].end) {
				foff = c->lazy[li].file_off +
				       (va - c->lazy[li].start);
				have = 1;
			}
		if (have)
			n += snprintf(line + n, sizeof(line) - n,
				       "file_off=0x%llx ", foff);
		else
			n += snprintf(line + n, sizeof(line) - n,
				       "file_off=UNKNOWN ");
	}
	n += snprintf(line + n, sizeof(line) - n,
		      "file_path=UNKNOWN(eager file mappings keep no path) ");
	/* the STUB's real view: state and protection as Windows has them */
	if (c->proc != 0) {
		MEMORY_BASIC_INFORMATION mbi;

		uml_nt_memwin_zero(&mbi, sizeof(mbi));
		if (nt->VirtualQueryEx(c->proc, (void *)(uintptr_t)va, &mbi,
				       sizeof(mbi)) > 0)
			n += snprintf(line + n, sizeof(line) - n,
				       "real_state=0x%lx real_prot=0x%lx "
				       "real_base=0x%llx",
				       (unsigned long)mbi.State,
				       (unsigned long)mbi.Protect,
				       (unsigned long long)(uintptr_t)
				       mbi.BaseAddress);
		else
			n += snprintf(line + n, sizeof(line) - n,
				       "real_query=FAILED");
	} else {
		n += snprintf(line + n, sizeof(line) - n,
			       "real_query=NO-PROC-HANDLE");
	}
	if (n < 0)
		n = 0;
	if (n > (int)sizeof(line) - 120)
		n = (int)sizeof(line) - 120;

	/* S18b: the bytes belong to the SAME record — one observation, one write */
	if (with_bytes) {
		unsigned char b[16];
		int err = memwin_read(c, va & ~7ull, sizeof(b), (char *)b);

		if (err != 0) {
			n += snprintf(line + n, sizeof(line) - n,
				      "bytes@0x%llx=UNREADABLE err=%d",
				      va & ~7ull, err);
		} else {
			n += snprintf(line + n, sizeof(line) - n,
				      "bytes@0x%llx=", va & ~7ull);
			for (i = 0; i < (int)sizeof(b) &&
			     n < (int)sizeof(line) - 48; i++)
				n += snprintf(line + n, sizeof(line) - n, "%02x",
					      (unsigned)b[i]);
			n += snprintf(line + n, sizeof(line) - n,
				      " (guest bytes via the kernel view)");
		}
	}
	if (n < 0 || n >= (int)sizeof(line))
		n = (int)sizeof(line) - 1;
	line[n] = '\0';
	os_info("%s\n", line);
}


/*
 * S20 [excursion-view] — the dip the PAM frame makes, as the stub saw it.
 *
 * The stub sampled eight pages top-down from 0x6082d000 at the trap and
 * recorded each page's state and protection. If those pages were committed the
 * store could not have faulted there (so the fault is elsewhere); if they were
 * free or only reserved the proactive grow never reached this conn.
 */
static void uml_nt_excursion_report(struct uml_nt_stub_conn *c)
{
	char line[UML_NT_DIAG_CAP];
	int i, n;

	if (c == 0 || c->d == 0)
		return;
	n = snprintf(line, sizeof(line),
		     "[excursion-view] pid %d va0=0x%llx pages=%u sampled=%u "
		     "committed=%u grow_calls=%u grow_mapped=%u "
		     "ca_bottom=0x%llx ca_top=0x%llx ca_limit=0x%llx",
		     (int)c->pid, c->d->exc_va0,
		     (unsigned)UML_NT_EXC_PAGES, c->d->exc_sampled,
		     c->d->exc_committed, (unsigned)c->d->grow_calls,
		     (unsigned)c->d->grow_mapped,
		     (unsigned long long)c->mm->ca_committed,
		     (unsigned long long)c->mm->ca_top,
		     (unsigned long long)c->mm->ca_limit);
	for (i = 0; i < UML_NT_EXC_PAGES && n > 0 &&
	     n < (int)sizeof(line) - 40; i++)
		n += snprintf(line + n, sizeof(line) - n,
			      " p%d=%lx/%lx", i,
			      (unsigned long)c->d->exc_state[i],
			      (unsigned long)c->d->exc_prot[i]);
	if (n < 0)
		return;
	if (n >= (int)sizeof(line))
		n = (int)sizeof(line) - 1;
	line[n] = '\0';
	os_info("%s\n", line);
}

static void uml_nt_mapinfo_report(struct uml_nt_stub_conn *c)
{
	struct uml_nt_memwin_stack s;

	if (c == 0 || c->d == 0)
		return;
	/* the death rip, and the qword a ret would take (candidate only) */
	uml_nt_mapinfo_one(c, "death-rip", c->d->regs.rip, 0);
	uml_nt_memwin_stack(memwin_read, c, memwin_find, c, c->d->regs.rsp, &s);
	if (s.readable && s.q[4] != 0)
		uml_nt_mapinfo_one(c, "ret-candidate", s.q[4], 1);
}

static void uml_nt_stackwin_report(struct uml_nt_stub_conn *c)
{
	struct uml_nt_memwin_stack s;
	char line[UML_NT_DIAG_CAP];
	int n = 0;
	__u64 rsp;

	if (c == 0 || c->d == 0)
		return;
	rsp = c->d->regs.rsp;
	uml_nt_memwin_stack(memwin_read, c, memwin_find, c, rsp, &s);
	if (!s.readable) {
		os_info("[stackwin] pid %d rsp=0x%llx UNREADABLE err=%d "
			"==> the window around rsp cannot be read (%s)\n",
			(int)c->pid, rsp, s.err, memwin_prov);
		return;
	}
	n = snprintf(line, sizeof(line),
		      "[stackwin] pid %d rsp=0x%llx [rsp]=0x%llx "
		      "w-0x20=[0x%llx,0x%llx,0x%llx,0x%llx] "
		      "w+0x08=[0x%llx,0x%llx,0x%llx] ",
		      (int)c->pid, rsp, s.q[4],
		      s.q[0], s.q[1], s.q[2], s.q[3],
		      s.q[5], s.q[6], s.q[7]);
	if (n < 0)
		n = 0;
	if (n > (int)sizeof(line) - 96)
		n = (int)sizeof(line) - 96;
	if (s.retaddr_vma) {
		n += snprintf(line + n, sizeof(line) - n,
			       "retaddr=in-vma vma=[0x%llx,0x%llx) prot=0x%x "
			       "flags=0x%x candidate-ret=%s",
			       s.retaddr_where.start, s.retaddr_where.end,
			       s.retaddr_where.prot, s.retaddr_where.flags,
			       memwin_prov);
	} else {
		n += snprintf(line + n, sizeof(line) - n,
			       "retaddr=NO-VMA LOUD: 0x%llx is outside every "
			       "mapped region (candidate-ret; %s)",
			       s.q[4], memwin_prov);
	}
	if (n < 0)
		return;
	if (n >= (int)sizeof(line))
		n = (int)sizeof(line) - 1;
	line[n] = '\0';
	os_info("%s\n", line);
}

/*
 * S16 [capdata] — what the buffer held at postmortem.
 *
 * The [capget] witness's "granted" is a prediction from the VMA/run state; the
 * bytes are the observation. They do NOT establish that capget wrote them,
 * when, or through the victim's own view: this is a kernel-side snapshot of
 * guest backing memory, so a raw 24-byte dump is not a verified v2/v3 syscall
 * write (the header/version would be needed for that).
 */
static void uml_nt_capdata_report(struct uml_nt_stub_conn *c)
{
	struct uml_nt_memwin_capdata d;
	char line[UML_NT_DIAG_CAP];
	int i, n;
	int capget_round;

	if (c == 0 || c->d == 0)
		return;
	capget_round = (c->d->req_seq != 0 && c->last_nr == 125);
	if (!capget_round) {
		os_info("[capdata] pid %d no capget round on this conn "
			"(last_nr=%llu)\n", (int)c->pid,
			(unsigned long long)c->last_nr);
		return;
	}
	uml_nt_memwin_capdata(memwin_read, c, capget_round, c->d->args[1], &d);
	/* a NULL data pointer is the legitimate version-query shape, not
	 * evidence that no round happened — say that before trying to read */
	if (c->d->args[1] == 0) {
		os_info("[capdata] pid %d a1=0x0 (NULL data: version query "
			"shape, nothing to read)\n", (int)c->pid);
		return;
	}
	if (!d.readable) {
		os_info("[capdata] pid %d a1=0x%llx UNREADABLE err=%d "
			"==> the observation failed; this is NOT all-zero "
			"data\n", (int)c->pid, d.va, d.err);
		return;
	}
	n = snprintf(line, sizeof(line), "[capdata] pid %d a1=0x%llx bytes=",
		     (int)c->pid, d.va);
	for (i = 0; i < (int)sizeof(d.b) && n < (int)sizeof(line) - 8; i++)
		n += snprintf(line + n, sizeof(line) - n, "%02x",
			      (unsigned)d.b[i]);
	if (n < 0)
		return;
	if (n < (int)sizeof(line) - 96)
		n += snprintf(line + n, sizeof(line) - n,
			      " (24 raw bytes from guest backing memory; not "
			      "proof capget wrote them, nor a verified v2/v3 "
			      "write)");
	if (n >= (int)sizeof(line))
		n = (int)sizeof(line) - 1;
	line[n] = '\0';
	os_info("%s\n", line);
}

static void uml_nt_hop_live_report(struct uml_nt_stub_conn *c)
{
	static const struct uml_nt_diag_ops ops = { hop_live_format,
						    hop_live_sink };
	char buf[UML_NT_DIAG_CAP];

	if (c == 0 || c->d == 0) {
		os_info("[hop-live] no conn\n");
		return;
	}
	(void)uml_nt_hop_live_format(buf, sizeof(buf), &ops, &c->d->hop_live,
				     (__u64)c->d->req_seq,
				     (__u64)c->d->done_seq,
				     (__u64)c->d->veh_entries, (int)c->pid);
}

static void uml_nt_death_site(struct uml_nt_stub_conn *c)
{
	unsigned long long rip = c->d->regs.rip;
	unsigned long long xor_ans = c->ans_rip ^ rip;
	int vi = uml_nt_vp_view_find(c->views, c->nviews, rip);
	int ri = (c->d->ctx_ring_at > 0) ?
		(int)((c->d->ctx_ring_at - 1) % 16) : -1;
	int stub_has = 0;

	/* (ii) the ledger, then the live process itself */
	if (vi >= 0)
		os_info("[ledger] rip=0x%llx VIEW #%d base=0x%llx len=0x%llx "
			"off=0x%llx prot=0x%x (%d views)\n", rip, vi,
			c->views[vi].va, c->views[vi].len,
			c->views[vi].off, (unsigned)c->views[vi].prot,
			c->nviews);
	else
		os_info("[ledger] rip=0x%llx NO VIEW (%d views)\n",
			rip, c->nviews);

	if (c->proc != NULL) {
		MEMORY_BASIC_INFORMATION mbi;

		{
			unsigned char *z = (unsigned char *)&mbi;
			unsigned i;

			for (i = 0; i < sizeof(mbi); i++)
				z[i] = 0;
		}
		if (nt->VirtualQueryEx(c->proc, (void *)(uintptr_t)rip,
				       &mbi, sizeof(mbi)) > 0) {
			stub_has = (mbi.State == MEM_COMMIT);
			os_info("[stubview] rip=0x%llx state=0x%lx prot=0x%lx "
				"type=0x%lx base=0x%llx alloc=0x%llx ==> %s\n",
				rip, (unsigned long)mbi.State,
				(unsigned long)mbi.Protect,
				(unsigned long)mbi.Type,
				(unsigned long long)(uintptr_t)mbi.BaseAddress,
				(unsigned long long)mbi.AllocationBase,
				stub_has ? "the STUB still maps it" :
				"the stub does NOT map it");
		} else {
			os_info("[stubview] rip=0x%llx QUERY FAILED\n", rip);
		}
	}

	/* (i) the three rips */
	os_info("[rip3] answered=0x%llx(seq=%llu step=%llu) "
		"shared=0x%llx(req_seq=%llu step=%llu) "
		"stub_read=0x%llx(seq=%llu) xor=0x%llx\n",
		c->ans_rip, c->ans_seq, c->ans_step,
		rip, c->d->req_seq, c->d->round_step,
		ri >= 0 ? c->d->ctx_ring[ri].grip : 0ull,
		ri >= 0 ? c->d->ctx_ring[ri].gseq : 0ull,
		xor_ans);
	{
		/* The ring entry is written BEFORE the hop runs, so the hop's
		 * snapshot lands in the NEXT entry — an ordering artifact of
		 * my own instrument (third one today: label, round kind, now
		 * order). Look the round up by the id the hop itself
		 * stamped; no match = genuinely not comparable. */
		unsigned long long hid = ri >= 0 ?
			c->d->ctx_ring[ri].ent_id : 0ull;
		int hi = -1;
		int k;

		for (k = 0; k < 16; k++)
			if (c->d->ctx_ring[k].seq == hid && hid != 0)
				hi = k;
		os_info("[hop-entry] ent_id=%llu matched_ring=%d "
			"ent_rsp=0x%llx ctx_rsp=0x%llx ent_fl=0x%llx "
			"ctx_fl=0x%llx ==> %s\n",
			hid, hi,
			hid ? c->d->ctx_ring[ri].ent_rsp : 0ull,
			hi >= 0 ? c->d->ctx_ring[hi].gsp : 0ull,
			hid ? c->d->ctx_ring[ri].ent_fl : 0ull,
			hi >= 0 ? c->d->ctx_ring[hi].eflags : 0ull,
			hi < 0 ? "not comparable (the hop's round is not in "
				 "the ring)" :
			(c->d->ctx_ring[ri].ent_rsp !=
			 c->d->ctx_ring[hi].gsp ?
			 "the HOP changed rsp — fix the hop" :
			 "rsp survived the hop intact"));
	}
	os_info("[hop] entered=%llu cleared_wrfsbase=%llu (last ring "
		"entry: pre=%llu post=%llu) ==> %s\n",
		ri >= 0 ? c->d->ctx_ring[ri].hop_pre : 0ull,
		ri >= 0 ? c->d->ctx_ring[ri].hop_post : 0ull,
		ri >= 0 ? c->d->ctx_ring[ri].hop_pre : 0ull,
		ri >= 0 ? c->d->ctx_ring[ri].hop_post : 0ull,
		(ri >= 0 && c->d->ctx_ring[ri].hop_pre !=
		 c->d->ctx_ring[ri].hop_post) ?
		"died INSIDE the hop (after wrfsbase, before the jmp)" :
		"the hop completed; the death is at or after the jmp target");
	os_info("[rip3] req=0x%llx(seq=%llu) ans_rsp=0x%llx "
		"ans_rax=0x%llx ans_retval=0x%llx\n",
		c->req_rip, c->req_seq_seen, c->ans_rsp,
		c->ans_rax, c->ans_retval);

	/* the verdicts, one line each, so the class is never inferred from
	 * a reader's arithmetic again (the choice itself is pure logic,
	 * red-first in test_resume.c section 12) */
	/* MY OWN correction (Shelley 161): ans_rip belongs to the round kind
	 * we answered. A PROT_DONE round legitimately carries the PREVIOUS
	 * fault round's regs in the block (the stub does not republish them
	 * for an op), so comparing across kinds invents a TRANSIT that
	 * never happened — it did, once, in referee 40214141627. Only
	 * compare when the block still holds the round we answered. */
	if (c->ans_cmd != c->d->cmd || c->ans_seq != c->d->req_seq) {
		os_info("[verdict] (i) not comparable: the block holds a "
			"%u round (seq %llu), we answered a %u round (seq "
			"%llu) — the rip difference is the round kind, not a "
			"corruption\n", (unsigned)c->d->cmd, c->d->req_seq,
			c->ans_cmd, c->ans_seq);
		xor_ans = 0;
	}
	switch (uml_nt_deathsit_verdict(xor_ans == 0 ? rip : c->ans_rip,
					rip, vi >= 0, stub_has)) {
	case UML_NT_DS_TRANSIT:
		os_info("[verdict] (i) TRANSIT-CORRUPT: the block no longer "
			"holds what we answered (xor=0x%llx) — fix the copy "
			"path\n", xor_ans);
		break;
	case UML_NT_DS_STALE:
		os_info("[verdict] (ii) STALE VIEW: table says hole, the "
			"stub still maps it — the guest ran in a released "
			"range; fix the unmap lifecycle\n");
		break;
	case UML_NT_DS_JUMP:
		os_info("[verdict] (iii) GUEST JUMP: no table entry, no "
			"view, and the answer we gave was rip=0x%llx / "
			"retval=0x%llx%s — trace the target's source\n",
			c->ans_rip, c->ans_retval,
			uml_nt_deathsit_near_retval(rip, c->ans_retval,
						    0x10000) ?
			" (rip is WITHIN 64K of the retval we just "
			"returned)" : "");
		break;
	default:
		os_info("[verdict] SANE: guest rip sits in a mapped VMA "
			"AND a live view (prot=0x%x) — the death is not a "
			"mapping hole\n", (unsigned)c->views[vi].prot);
		break;
	}
}

static void uml_nt_ctx_ring_dump(struct uml_nt_stub_conn *c)
{
	unsigned long long n = c->d->ctx_ring_at;
	unsigned long long first = n > 16 ? n - 16 : 0;
	unsigned long long k;

	for (k = first; k < n; k++) {
		struct uml_nt_ctx_ring *r = &c->d->ctx_ring[k % 16];
		int rip_ok = 0, rsp_ok = 0, i;

		if (c->mm != NULL) {
			for (i = 0; i < c->mm->nvma; i++) {
				struct uml_nt_vma *v = &c->mm->vma[i];

				if (r->rip >= v->start && r->rip < v->end)
					rip_ok = (v->prot & 0xf0u) ? 1 : 3;
				if (r->rsp >= v->start && r->rsp < v->end)
					rsp_ok = (v->prot & 0x0fu) ? 1 : 3;
			}
		}
		os_info("[ctx] #%llu step=%llu kind=%llu rip=0x%llx"
			"(vma=%d) rsp=0x%llx(vma=%d) fl=0x%llx cs=%llu "
			"ss=%llu cf=0x%llx mxcsr=0x%llx ex=%llu "
			"all=[%llu/%llu/%llu] leg=[%llu/%llu/%llu] "
			"xsa=[%llu/%llu/%llu] back=%llu "
			"xcr0=0x%llx xsmax=%llu\n",
			r->seq, r->step, r->kind, r->rip, rip_ok,
			r->rsp, rsp_ok, r->eflags, r->cs, r->ss,
			r->ctx_flags, r->mxcsr, r->have_ex,
			r->all_size, r->all_area, r->all_off,
			r->leg_size, r->leg_area, r->leg_off,
			r->xsa_size, r->xsa_area, r->xsa_off,
			r->ex_back, r->host_xcr0, r->host_xs_max);
	}
}

static void conn_bootstrap(struct uml_nt_stub_conn *c,
			   struct uml_pt_regs *regs)
{
	struct uml_nt_gp_regs *g = &c->d->init_regs;

	/* Shelley 164: the slot ledger starts empty, and "no slot" is -1,
	 * not 0 — a conn that has never armed must not look like it owns
	 * slot 0. */
	uml_nt_drs_init(&c->drs);
	c->drex_slot = -1;

	/* No guest code yet: entry/stack/init stay zero until the
	 * owning task hands the conn its first state. __builtin_memset:
	 * linux/string.h collides with user.h's sized_strscpy here. */
	__builtin_memset(g, 0, sizeof(*g));
	g->rax = REGS_AX(regs->gp);
	g->rcx = REGS_CX(regs->gp);
	g->rdx = REGS_DX(regs->gp);
	g->rbx = REGS_BX(regs->gp);
	g->rsp = REGS_SP(regs->gp);
	g->rbp = REGS_BP(regs->gp);
	g->rsi = REGS_SI(regs->gp);
	g->rdi = REGS_DI(regs->gp);
	g->r8 = REGS_R8(regs->gp);
	g->r9 = REGS_R9(regs->gp);
	g->r10 = REGS_R10(regs->gp);
	g->r11 = REGS_R11(regs->gp);
	g->r12 = REGS_R12(regs->gp);
	g->r13 = REGS_R13(regs->gp);
	g->r14 = REGS_R14(regs->gp);
	g->r15 = REGS_R15(regs->gp);
	g->rip = REGS_IP(regs->gp);
	g->rflags = REGS_EFLAGS(regs->gp);
	/* M5.4 c3 (map 059, fix F): the fork seed's rcx is the parent's
	 * live rcx at the clone trap — ABI garbage (the syscall
	 * contract clobbers rcx; no code past the fork-resume rip
	 * reads it). Upstream inherits the same garbage harmlessly:
	 * nothing snapshots registers onto the guest stack on a
	 * syscall. Here EVERY trap leaves Windows' dispatch state
	 * (EXCEPTION_RECORD + full CONTEXT + xstate, ~12KB below the
	 * trap rsp — see uml_nt_signal_check's exc_stack note) on the
	 * guest stack, carrying the seed rcx at the CONTEXT's rcx
	 * slot: the fork-resume rip (_Fork+0x23 = 0x606a4353)
	 * re-entered the child's stack as data at its FIRST syscall
	 * (nr=273 set_robust_list, residue-watch run 36856047706) and
	 * the deterministic env-merge depth read it as a strv entry.
	 * Zero it at the seed so no VEH CONTEXT ever carries the
	 * poison: exec conns arrive with rcx=0 anyway (ELF_PLAT_INIT
	 * parity, 9fcdb9a) and POC conns memset it — this is the
	 * fork-child half of the same contract. Callee-saved stay
	 * verbatim (fork semantics); r11 stays as-is until the watch
	 * names it (only rcx is implicated by the decode). */
	g->rcx = 0;
	c->d->entry_va = REGS_IP(regs->gp);
	c->d->stack_va = REGS_SP(regs->gp);
	/* D18 fork: the fork seed records the inherited base in the
	 * CONN — the stub_data view does not exist yet (the stub is
	 * born suspended), so nothing published it to d. The exec path
	 * never notices (glibc calls arch_prctl before its first
	 * fs-relative access), the fork path does: glibc's struct
	 * pthread lives at NEGATIVE offsets from the TCB pointer, so
	 * a zero base faults at tiny-negative addresses (-408 = -0x198
	 * killed the sd-executor in run 36777774115). Publish the
	 * conn's base for the stub's first resume. */
	c->d->fs_base = c->fs_base;
	/* M5.4 c3 (map 053 item 1): the entry state every conn is
	 * born with. A fork child's line carries the parent's
	 * fork-round snapshot (rip = _Fork+0x23 + the live
	 * callee-saved — correct fork semantics). An EXEC conn's line
	 * must show ZEROES in rbx/rbp/r12-r15 (ELF_PLAT_INIT parity,
	 * binfmt.c) — any cluster value there = the entry-regs
	 * residue vector alive. (c->pid = the stub pid — unique per
	 * conn; task-backed conns report the kernel pid via getpid.) */
	/* map 059: seed vs residue byte-compare needs the FULL gp row
	 * the watch's callee line prints (r12-r15) plus rcx (the
	 * ABI-garbage slot zeroed above). */
	os_info("conn_bootstrap: stub-pid %lu rip=0x%llx rcx=0x%llx "
		"rbx=0x%llx r12=0x%llx r13=0x%llx r14=0x%llx "
		"r15=0x%llx\n", (unsigned long)c->pid,
		g->rip, g->rcx, g->rbx, g->r12, g->r13, g->r14, g->r15);
}

/* get_stub_state analogue: pull the trap regs back into the task.
 * The stub's VEH wrote d->regs at the trap; a syscall round carries
 * the return value in d->retval (the stub folds it into its own rax
 * on resume — mirror it here so the guest task sees the retval). */
static void conn_pull_regs(struct uml_pt_regs *regs,
			   const struct uml_nt_stub_data *d, unsigned cmd)
{
	const struct uml_nt_gp_regs *g = &d->regs;

	REGS_AX(regs->gp) = g->rax;
	REGS_CX(regs->gp) = g->rcx;
	REGS_DX(regs->gp) = g->rdx;
	REGS_BX(regs->gp) = g->rbx;
	REGS_SP(regs->gp) = g->rsp;
	REGS_BP(regs->gp) = g->rbp;
	REGS_SI(regs->gp) = g->rsi;
	REGS_DI(regs->gp) = g->rdi;
	REGS_R8(regs->gp) = g->r8;
	REGS_R9(regs->gp) = g->r9;
	REGS_R10(regs->gp) = g->r10;
	REGS_R11(regs->gp) = g->r11;
	REGS_R12(regs->gp) = g->r12;
	REGS_R13(regs->gp) = g->r13;
	REGS_R14(regs->gp) = g->r14;
	REGS_R15(regs->gp) = g->r15;
	REGS_IP(regs->gp) = g->rip;
	/* TF is the stub's replay instrument (ss_model.h): the guest
	 * never owns it, pt_regs never carries it. */
	REGS_EFLAGS(regs->gp) = uml_nt_ss_capture_flags(g->rflags);
	regs->is_user = 1;
	if (cmd == UML_STUB_CMD_SYSCALL) {
		UPT_SYSCALL_NR(regs) = (long)g->rax; /* the trap's nr */
		REGS_AX(regs->gp) = d->retval; /* guest-visible retval */
	} else {
		/* upstream: "assume it's not a syscall" */
		UPT_SYSCALL_NR(regs) = -1;
	}
	/* S4d: a fault round records the fault itself — copy_sc_to_user
	 * builds the sigframe's cr2/err/trapno from thread faultinfo
	 * (upstream fills it via get_skas_faultinfo at the SIGSEGV
	 * trap). NT mapping: cr2 = the faulting VA, trap 14 (page
	 * fault), x86 error-code bits (user | write | instruction). */
	if (cmd == UML_STUB_CMD_FAULT) {
		regs->faultinfo.cr2 = (unsigned long)d->fault_addr;
		regs->faultinfo.trap_no = 14;
		regs->faultinfo.error_code = 0x4 /* user */ |
			(d->fault_type == 1 ? 0x2 /* write */ :
			 d->fault_type == 8 ? 0x10 /* exec */ : 0);
	}
	/* S4d: the FP half of get_fp_registers — the stub captured the
	 * at-exception XSAVE_FORMAT block into d->xstate (context
	 * flags gated); the task's fp block is the kernel's live copy
	 * (signal setup copies it into the sigframe, sigreturn writes
	 * it back). Zero-size while no capture: INIT rounds and POC
	 * conns (no task) never wrote it. One log line per boot: the
	 * CI gate greps it as the round-trip-live evidence. */
	if (d->xstate_flags & UML_STUB_XS_CAPTURED) {
		__builtin_memcpy(regs->fp, (const void *)d->xstate,
				 host_fp_size);
		if (!xstate_pull_logged) {
			xstate_pull_logged = 1;
			os_info("[stubtest] XSTATE-CAPTURED: %lu fp bytes "
				"round-trip live (fcw=0x%04x)\n",
				host_fp_size,
				(unsigned short)*(u16 *)regs->fp);
		}
	}
}

/* S4d: the put_fp_registers half — publish the task's FP block to
 * the stub and flag the restore. Today the bytes are the capture's
 * own (the kernel changes regs->fp only via signal delivery /
 * sigreturn, the next slice); running the identity every round
 * exercises the full capture→pull→push→restore loop with zero
 * behavior change. */
void uml_nt_fp_push(struct uml_nt_stub_conn *c, struct uml_pt_regs *regs)
{
	struct uml_nt_stub_data *d = c->d;

	if (!(d->xstate_flags & UML_STUB_XS_CAPTURED))
		return;
	__builtin_memcpy((void *)d->xstate, regs->fp, host_fp_size);
	d->xstate_flags |= UML_STUB_XS_RESTORE;
}

/* D15's guest-write (uaccess.c; linux/uaccess.h can't be included
 * here — it collides with user.h's sized_strscpy). */
extern unsigned long raw_copy_to_user(void *to, const void *from,
				      unsigned long n);

/* S4d: signal delivery between "trap served" and "stub resumed" —
 * the position upstream gets from interrupt_end() at the bottom of
 * every userspace() iteration (the stub is STOPPED there; the
 * rewritten regs ride the next iteration's SETREGS push). The NT
 * pump answers in one go, so this runs in pump_conn before the
 * evt_out release:
 *
 * 1. make current->thread.regs THIS round's state (rt_sigreturn
 *    already wrote the restored state into it — skip the pull);
 * 2. interrupt_end(): the generic machinery runs get_signal →
 *    do_signal → setup_signal_stack_si — the sigframe (GP snapshot
 *    + FP block from regs->fp + siginfo) is written through the D15
 *    walker and regs become the HANDLER's entry state; with no
 *    handler the default action kills the task right here (do_exit
 *    → exit_mm → mmctx_destroy terminates the stub — no leak);
 * 3. a delivered signal (or the sigreturn's restored state) is
 *    pushed VERBATIM: the stub must not do its own rip+2/rax=retval
 *    syscall resume over it.
 *
 * The delivery here is the task's own — force_sig_fault (the fault
 * path's SIGSEGV) and the generic send-signal syscalls mark
 * TIF_SIGPENDING on THIS task; the POC conns never reach this.
 *
 * S497: `served` names WHERE in the round this runs, because the sigframe
 * records different states:
 *   served = 1  the trap was already served — the frame records the state
 *               the guest resumes at (syscall: trap rip + 2, the call ran);
 *               fault: the faulting state verbatim.
 *   served = 0  the trap has NOT been served (the pre-service work point at
 *               the top of a drained round): the frame records the TRAP rip
 *               and the syscall number in ax, so sigreturn re-executes the
 *               call. Nothing is lost, and a default-STOP signal can stop the
 *               task BEFORE the syscall enters — which is exactly what the
 *               login chain needs. */
/* D33.5 (S564): A DEATH LOOP IS NOT A RESULT. Referees 49886015210 /
 * 49892179473 had the same pid die 9,334 / 10,588 times at the same rip — about
 * 7.5 deaths per second for 1417 s, with not one guest syscall between them —
 * until the 1500 s bound killed the run. That burned 2.4M log lines and half an
 * hour per referee and taught nobody anything after the first ten deaths.
 * Sixty-four is plenty to see the pattern; then the run stops and says why. */
#define UML_NT_DEATH_LOOP_MAX 64

static struct { int pid; unsigned n; } g_death_loop[8];

static void uml_nt_death_loop_note(int pid, unsigned long long rip, int cmd)
{
	int i, slot = -1;

	for (i = 0; i < 8; i++) {
		if (g_death_loop[i].pid == pid) {
			slot = i;
			break;
		}
		if (slot < 0 && g_death_loop[i].pid == 0)
			slot = i;
	}
	if (slot < 0)
		slot = 0;
	g_death_loop[slot].pid = pid;
	g_death_loop[slot].n++;
	if (g_death_loop[slot].n == 64 ||
	    (g_death_loop[slot].n & 511u) == 0)
		os_info("[death-loop] pid=%d n=%u rip=0x%llx cmd=%d%s\n",
			pid, g_death_loop[slot].n, rip, cmd,
			g_death_loop[slot].n >= UML_NT_DEATH_LOOP_MAX ?
			" — stopping the boot (this is a loop, not a result)" :
			" (still counting)");
	if (g_death_loop[slot].n >= UML_NT_DEATH_LOOP_MAX) {
		/* D33b: with the stub-death path now running do_exit this cannot be
		 * reached from a dead stub — it stays as a safety net for any path
		 * that still re-enters without exiting. */
		os_info("[death-loop] pid=%d died %u times at rip=0x%llx; the run "
			"stops here instead of burning the bound (the task was not "
			"exited — see D33b)\n",
			pid, g_death_loop[slot].n, rip);
		os_dump_core();
	}
}

static int signal_check_common(struct uml_nt_stub_conn *c, int served)
{
	struct uml_pt_regs *regs = c->owner_regs;
	struct uml_nt_stub_data *d = c->d;
	struct uml_nt_uacc_sink sink;
	struct uml_nt_mm *prev_mm;
	struct uml_nt_uacc_sink prev_sink;
	unsigned long long rip_before;
	unsigned long long true_sp;
	unsigned long long sh_before = 0, pr_before = 0;
	unsigned long long sh_after = 0, pr_after = 0;
	int had_work = 0;
	int pushed = 0;

	if (!c->sig_regs_current) {
		if (!served) {
			/* S497: the trap is not served yet. Pull the trap
			 * state VERBATIM (no +2) and put the syscall number
			 * back into ax — conn_pull_regs writes the return
			 * value there, and for an unserved trap there is
			 * none: ax still holds the number the guest used. */
			conn_pull_regs(regs, d, d->cmd);
			REGS_AX(regs->gp) = d->regs.rax;
		} else if (d->cmd == UML_STUB_CMD_FAULT) {
			/* Fault rounds are mid-instruction: pull
			 * verbatim, no +2. */
			conn_pull_regs(regs, d, d->cmd);
		} else {
			/* Syscall-shaped rounds resume past the ud2 (the
			 * stub does rip+2) — the completed-syscall state is
			 * what a signal frame must record. */
			uml_nt_sync_trap_regs(regs, d);
		}
	}
	c->sig_regs_current = 0;

	/* S497: the work mask this return to user space must run — the
	 * thread's own flags, exactly like exit_to_user_mode_loop(). */
	had_work = uml_nt_sig_work_flags() != 0;
	if (had_work)
		uml_nt_sig_masks(&pr_before, &sh_before);

	/* The signal machinery WRITES GUEST MEMORY (the sigframe: GP
	 * snapshot + FP block + siginfo — copy_to_user/__put_user all
	 * walk through the D15 walker). The dispatch restored the
	 * uaccess globals at its exit; install THIS conn's mm + a sink
	 * for the duration (the dispatch's own pattern), so the frame
	 * setup cannot hit the null-mm fail-safe EFAULT — which would
	 * force_sigsegv the task to death with SIG_DFL (found on the
	 * first wine run: handler installed, delivery took the default
	 * action). COW fixups from the frame writes queue into the
	 * conn's plan and stream with this answer. */
	sink.ph = c->ph;
	sink.plan = &c->plan;
	uml_nt_uacc_sink_own((unsigned int)c->pid);	/* S451: who owns it */
	prev_mm = uml_nt_uacc_set_mm(c->mm);
	prev_sink = uml_nt_uacc_set_sink(&sink);

	/* The previous ops (if any) streamed to completion (the pump
	 * gates this call on plan_left == 0) — queue fresh.
	 * M5.6a (140): if that gate ever breaks, MERGE — never wipe
	 * a live stream (the reset class: orphaned MAPs + a floating
	 * copy). Loud, the gate's name is wanted. */
	if (c->plan_left != 0) {
		static int sigmid_budget = 4;

		if (sigmid_budget > 0) {
			sigmid_budget--;
			os_info("[streamsync] pid %lu signal delivery "
				"MID-DRAIN (left=%d next=%d n=%d) — "
				"MERGE, the queue wipe is forbidden\n",
				(unsigned long)c->pid, c->plan_left,
				c->plan_next, c->plan.n_ops);
		}
	} else {
		/* S497: a drained plan is ALSO a fresh plan — the position
		 * must be 0 or the frame's fixup ops (which append from
		 * n_ops) would be issued at a stale plan_next. serve_conn's
		 * syscall branch does this reset; the pre-service work point
		 * runs BEFORE that branch, so it does it here. */
		c->plan.n_ops = 0;
		c->plan_next = 0;
	}

	rip_before = REGS_IP(regs->gp);

	/* Wine builds the exception dispatch state (EXCEPTION_RECORD +
	 * full CONTEXT + xstate — the exc_stack) ON THE GUEST STACK,
	 * just below the trap rsp (~12KB with the xstate area), and
	 * the context buffer LIVES there while our VEH runs. The
	 * upstream frame placement (at the interrupted rsp, growing
	 * down) lands inside that window and corrupts the dispatch
	 * context mid-round-trip: the handler resumed with wine's
	 * saved registers replaced by sigframe bytes (rdx read as
	 * 0xD), and NtSetContextThread rejected the context
	 * (C000000D) — the dispatch fell to the SEH walk and died.
	 * Deliver the frame 8KB deeper instead, then patch the frame's
	 * saved mcontext rsp back to the TRUE trap rsp: rt_sigreturn
	 * restores the guest exactly where it was, and the handler's
	 * own execution (plus any wine dispatch below IT) stays inside
	 * the 64KB stack run, away from everything else. Upstream
	 * delivers at the interrupted rsp; the sigreturn path derives
	 * the frame from the live rsp (frame = sp - 8 after the
	 * handler's ret), so the frame position is free for us to
	 * choose. */
	true_sp = REGS_SP(regs->gp);
	REGS_SP(regs->gp) = true_sp - 0x2000;

	/* S497: THE WORK LOOP. interrupt_end() is upstream's own
	 * (schedule / do_signal / resume_user_mode_work) and it loops
	 * until the mask is clear. It is the only path that DEQUEUES a
	 * signal on this port — 496 measured a SIGTTIN that nothing
	 * dequeued — so it must run on every return to user space, not
	 * only on the rounds where the view stream happens to be empty. */
	interrupt_end();

	if (had_work) {
		static int sigexit_n;
		int dequeued, delivered;

		uml_nt_sig_masks(&pr_after, &sh_after);
		dequeued = uml_nt_exit_sig_dequeued(
			(int)((sh_before | pr_before) != 0),
			(int)((sh_after | pr_after) != 0));
		delivered = (int)(REGS_IP(regs->gp) != rip_before);
		/* S497: only the events that ANSWER something spend the budget.
		 * A lone TIF_NEED_RESCHED on systemd's own rounds ate all twelve
		 * lines of the first referee run, so the login chain's work
		 * point was invisible in the very log that needed it. The three
		 * that matter: the pre-service point ran (served=0), a bit was
		 * DEQUEUED, or a signal was DELIVERED. */
		if ((served == 0 || dequeued || delivered) && sigexit_n < 16) {
			sigexit_n++;
			os_info("[sig-exit] tid=%d pid=%lu served=%d cmd=%u "
				"ip=0x%llx shared 0x%llx->0x%llx priv "
				"0x%llx->0x%llx dequeued=%d delivered=%d "
				"tif_left=%d\n",
				uml_nt_sig_task_pid(),
				(unsigned long)c->pid, served, (unsigned)d->cmd,
				rip_before, sh_before, sh_after,
				pr_before, pr_after, dequeued, delivered,
				uml_nt_sig_work_flags() ? 1 : 0);
		}
	}

	if (REGS_IP(regs->gp) == rip_before) {
		/* Nothing delivered: the deep sp was only a frame
		 * placement. Put the real one back — after rt_sigreturn
		 * the verbatim push below resumes the guest at exactly
		 * this sp, and a 0x2000-deep one made its next `ret` pop
		 * stale stack (the net gate's sh died at rip 0 right
		 * after its first SIGCHLD). */
		REGS_SP(regs->gp) = true_sp;
	} else {
		/* Post-setup: SP = the frame (the handler's entry rsp,
		 * kept for the verbatim push). The setup saved the DEEP
		 * sp into the frame's mcontext — patch the saved rsp
		 * back to the true one (frame + pretcode 8 + uc_flags 8
		 * + uc_link 8 + uc_stack 24 = the mcontext;
		 * sigcontext_64's sp = its 16th qword = +120 → +168
		 * total). Through the walker while the mm/sink window is
		 * still open. */
		unsigned long *sp_slot =
			(unsigned long *)(REGS_SP(regs->gp) + 168);
		unsigned long true_rsp = (unsigned long)true_sp;

		if (raw_copy_to_user(sp_slot, &true_rsp, sizeof(true_rsp)))
			os_info("[stubtest] signal frame rsp fixup "
				"EFAULT (frame %llx)\n",
				(unsigned long long)REGS_SP(regs->gp));

		/* M5.6a writer-hunt follow-up: the frame (GP snapshot +
		 * fpstate, ~1KiB) must NEVER land in an image run. A
		 * stack/image run alias puts it into read-only text;
		 * the guest then executes the sigcontext as code — the
		 * login-depth wild entries (saved rip/eflags found at
		 * ld-linux 0xb560). Log-only, budgeted. */
		{
			static int sigimg_budget = 16;
			long long fo = uml_nt_vma_translate(c->mm,
					REGS_SP(regs->gp), 1);

			if (fo >= 0 && sigimg_budget > 0) {
				unsigned long long fr =
					((unsigned long long)fo) &
					~(UML_NT_PHYS_RUN_SIZE - 1);

				if (uml_nt_imgwatch_is_image(c, fr)) {
					sigimg_budget--;
					os_info("[sigframe-image] pid %lu "
						"frame=0x%llx run=0x%llx "
						"true-sp=0x%llx nr=%llu — "
						"the sigframe landed in "
						"an image run (stack/"
						"image alias)\n",
						(unsigned long)c->pid,
						REGS_SP(regs->gp), fr,
						true_sp, c->last_nr);
				}
			}
		}
	}

	uml_nt_uacc_set_mm(prev_mm);
	uml_nt_uacc_set_sink(&prev_sink);

	/* The frame setup queued stub ops (a COW-shared run went
	 * private mid-write): prime the plan streaming — the answer
	 * becomes the first op, the rest stream on the PROT_DONE
	 * rounds, and the VERBATIM push below survives until the
	 * stub's final resume (it clears the flags only there).
	 * K6 (cowcopy-race-class-fix): uml_nt_view_release_complete
	 * gives this re-homing stream its COMPLETE per-view release
	 * set and arms it — a fixup stream that never applied left
	 * the table moved and the stale view serving guest stores
	 * into the abandoned backing (dl26 37539992560). On refusal
	 * the conn is already KILLED loud — skip the prime. */
	if (c->plan.n_ops > 0 &&
	    uml_nt_view_release_complete(c) == 0)
		uml_nt_plan_issue_op(c, &c->plan.ops[c->plan_next]);

	/* M5.4 c3 (map 057): a delivery ON A WATCHED CONN is one of
	 * the two candidate writers of the fork-residue cluster (the
	 * sigframe's mcontext records trap+2 = the fork-resume rip
	 * when the interrupted state is still the seed). rip_before
	 * IS the value that landed in uc_mcontext.rip; REGS_SP is
	 * the frame placement. Correlate with the residue-watch
	 * scan's first-hit round in the same log. */
	if (REGS_IP(regs->gp) != rip_before && c->watch_val != 0)
		os_info("[sig] delivered on watched conn pid %lu: "
			"trap-rip=0x%llx frame=0x%llx true-sp=0x%llx\n",
			(unsigned long)c->pid, rip_before,
			(unsigned long long)REGS_SP(regs->gp),
			true_sp);

	if (REGS_IP(regs->gp) != rip_before || c->push_verbatim) {
		/* Delivered (or restored): regs = the exact resume
		 * state. Push the GP snapshot verbatim — the FP push
		 * follows in the pump (regs->fp is what setup copied
		 * into the frame, or what sigreturn restored). */
		struct uml_nt_gp_regs *g = &d->regs;

		g->rax = REGS_AX(regs->gp);
		g->rcx = REGS_CX(regs->gp);
		g->rdx = REGS_DX(regs->gp);
		g->rbx = REGS_BX(regs->gp);
		g->rsp = REGS_SP(regs->gp);
		g->rbp = REGS_BP(regs->gp);
		g->rsi = REGS_SI(regs->gp);
		g->rdi = REGS_DI(regs->gp);
		g->r8 = REGS_R8(regs->gp);
		g->r9 = REGS_R9(regs->gp);
		g->r10 = REGS_R10(regs->gp);
		g->r11 = REGS_R11(regs->gp);
		g->r12 = REGS_R12(regs->gp);
		g->r13 = REGS_R13(regs->gp);
		g->r14 = REGS_R14(regs->gp);
		g->r15 = REGS_R15(regs->gp);
		g->rip = REGS_IP(regs->gp);
		g->rflags = uml_nt_ss_resume_flags(REGS_EFLAGS(regs->gp));
		d->xstate_flags |= UML_STUB_XS_VERBATIM;
		pushed = 1;
	}
	c->push_verbatim = 0;
	return pushed;
}

/* The post-service point (upstream's position: after the trap was served). */
int uml_nt_signal_check(struct uml_nt_stub_conn *c)
{
	return signal_check_common(c, 1);
}

/* S497: the pre-service point. The trap is NOT served yet, so the frame it
 * writes records the trap itself (sigreturn re-executes the call) and the
 * caller must not serve this round. Only legal on a DRAINED plan (the frame's
 * own fixup ops are the single op the round answers with). */
int uml_nt_signal_check_pre(struct uml_nt_stub_conn *c)
{
	return signal_check_common(c, 0);
}

/* M4.2 fork prep: the generic fork's copy_thread memcpy's
 * current_pt_regs — which on this port is one round STALE (the
 * current trap lives in d->regs until conn_pull_regs runs after the
 * handler). Sync the trap state in, with rip +2: the child's first
 * conn_bootstrap jumps to shadow.rip, and it must resume PAST the
 * ud2 (the stub does the same +2 for the parent's own resume).
 * copy_thread then sets the child's syscall retval 0 — fork
 * semantics. */
void uml_nt_sync_trap_regs(struct uml_pt_regs *regs,
			   const struct uml_nt_stub_data *d)
{
	conn_pull_regs(regs, d, UML_STUB_CMD_SYSCALL);
	REGS_IP(regs->gp) += 2;
}

void userspace(struct uml_pt_regs *regs)
{
	interrupt_end();

	while (1) {
		struct mm_id *mm_id = current_mm_id();
		struct uml_nt_stub_conn *c;
		unsigned cmd;
		int rc;

		if (mm_id == NULL || mm_id->nt_conn == NULL) {
			printk(UM_KERN_ERR "userspace: task without an "
			       "NT mm conn\n");
			os_dump_core();
		}
		c = mm_id->nt_conn;
		/* S4d: the FP round-trip runs in the pump (before the
		 * answer releases the stub) and needs THIS task's
		 * pt_regs — record it on the conn every round (the mm
		 * can switch under execve; the conn dies with it). */
		c->owner_regs = regs;

		/* current_mm_sync() upstream flushes the pte batch into
		 * the stub; on NT the conn's VMA tree IS the truth —
		 * ops stream back through the slot at serve time. The
		 * first round hands over the entry state and starts
		 * the suspended thread. */
		if (!c->resumed) {
			conn_bootstrap(c, regs);
			c->resumed = 1;
			nt->ResumeThread(c->thread);
		}

		/* Turnstile (D10): block on THIS conn's evt_in — the
		 * per-task wait (upstream blocks on the stub's futex).
		 * M5.1c: the net reader thread also wakes us (the D19
		 * wake event) so RX IRQs run between stub traps — the
		 * upstream shape (SIGIO interrupts the blocking poll,
		 * the handler runs, delivery returns). The timeout
		 * keeps a dead/hung stub loud instead of a silent
		 * boot hang (M1.9 lesson). */
		{
		unsigned int wait_tmo = 0;

		for (;;) {
			HANDLE waits[3], hnet, hcon;
			ULONG w, code;
			int nwait = 1, idx_net = -1, idx_con = -1;

			waits[0] = c->evt_in;
			hnet = uml_nt_net_wake_event();
			hcon = uml_nt_console_wake_event();
			if (hnet != NULL) {
				idx_net = nwait;
				waits[nwait++] = hnet;
			}
			/* M5.6a slice A: the console input wake — the
			 * stdin reader thread edge-captures into the
			 * ring and SetEvents; the drain (tty feed)
			 * runs on THIS thread (D19). Absent stdin
			 * (closed/parked) leaves the event NULL and
			 * the wait is the old shape. */
			if (hcon != NULL) {
				idx_con = nwait;
				waits[nwait++] = hcon;
			}
			/* Shelley 232: for the login chain the wait is also the
			 * sampler clock — 50 ms gives three or four mid-compute
			 * samples inside the window the death comes out of, and
			 * it sharpens the detection from one second to fifty
			 * milliseconds as a bonus. */
			/* S69: where the task's own port-side position is. If a
			 * request is published while this says WAIT, the task is
			 * parked in the turnstile; if it says anything else, the
			 * task is not in the loop at all and the sampler will say
			 * which site it last reached. */
			c->site = UML_NT_SITE_WAIT;
			w = nt->WaitForMultipleObjects(nwait, waits, 0,
						       login_conn(c) ? 50 : 1000);
			c->site = UML_NT_SITE_AFTER_WAIT;
			if (w == 0) {
				/* S69: the loop's own census. A conn that publishes
				 * a request and then never comes back here is named by
				 * an exit without a matching enter. */
				c->site = UML_NT_SITE_TRAP;
				if (login_conn(c)) {
					c->loop_trap_n++;
					if (c->loop_trap_n <= 4 ||
					    (c->loop_trap_n & 255u) == 0)
						os_info("[loop] pid %d trap n=%u req=%llu done=%llu\n",
							(int)c->pid, c->loop_trap_n,
							c->d->req_seq, c->d->done_seq);
				}
				break; /* stub trap ready */
			}
			if (idx_net >= 0 && w == (ULONG)idx_net) {
				/* A frame was staged: run the SIGIO
				 * machinery (registry flush → the net
				 * IRQ) on THIS thread, then re-wait. */
				uml_nt_sigio_flush();
				continue;
			}
			if (idx_con >= 0 && w == (ULONG)idx_con) {
				/* Console input staged: drain the
				 * edge-capture ring into the tty core
				 * on THIS thread, then re-wait. */
				uml_nt_console_flush(1 /* pump wake door */);
				continue;
			}
			if (w == 258u /*WAIT_TIMEOUT*/) {
				/* Shelley 233: the sample must be taken on every
				 * tick, before anything looks at the exit code —
				 * placed after the death block it could only run
				 * once the death was already found (calls=0).
				 * The tick line is the positive counter that
				 * proves this clock runs at all. */
				/* S68: a request published and not answered, seen
				 * from inside the very task that owes it. If this
				 * never prints for a conn, the task is not in this
				 * loop at all — and that absence is the finding.
				 * dump_stack() uses current, so it needs no stack
				 * walk of a foreign task (the one that failed). */
				if (c->d->req_seq > c->d->done_seq) {
					c->req_stuck_rounds++;
					if (c->req_stuck_rounds >= 5 &&
					    c->req_dump_done == 0) {
						c->req_dump_done = 1;
						os_info("[reqstuck] pid %d rounds=%u req=%llu done=%llu — dumping this task's stack\n",
							(int)c->pid,
							c->req_stuck_rounds,
							c->d->req_seq,
							c->d->done_seq);
						dump_stack();
					}
				} else {
					c->req_stuck_rounds = 0;
				}
				if (login_conn(c)) {
					uml_nt_sample_push(c);
					if ((c->d->smp_calls % 200u) == 0)
						os_info("[tick] pid %d n=%u "
							"step=%u last=%llu\n",
							(int)c->pid,
							(unsigned)c->d->smp_calls,
							(unsigned)c->d->round_step,
							c->d->done_seq);
				}
				/* Shelley 202: the last poll happens BEFORE we
				 * read the exit code. An event raised in the
				 * five milliseconds we just spent in the wait
				 * is still queued, and the death path used to
				 * walk past it. */
				if (uml_nt_dbg_mode() != 0)
					dbg_drain();
				code = 0;
				nt->GetExitCodeProcess(c->proc, &code);
					/* v21 (Shelley 155, witness-first): the
					 * LAST-CHANCE record. Classification
					 * happens HERE because only the kernel
					 * owns the VMA tree and the view
					 * ledger. Three branches, three
					 * different fixes:
					 *  (a) inside a guest VMA + no such
					 *      view in the ledger = VIEW-HOLE
					 *  (b) outside every VMA = a guest
					 *      garbage pointer
					 *  (c) outside the guest span = a
					 *      real stub-code bug            */
					if (c->d->unhandled_seq == 1) {
						unsigned long long ua =
							c->d->unhandled_addr;
						unsigned long long ur =
							c->d->unhandled_rip;
						struct uml_nt_vma *uv =
							uml_nt_vma_find(c->mm, ua);
						struct uml_nt_vma *rv =
							uml_nt_vma_find(c->mm, ur);
						int vi, have_view = 0;

						for (vi = 0; vi < c->nviews; vi++)
							if (ua >= c->views[vi].va &&
							    ua < c->views[vi].va +
								 c->views[vi].len)
								have_view = 1;
						os_info("[unhandled] pid %d "
							"code=%08llx type=%llu "
							"addr=0x%llx rip=0x%llx "
							"rsp=0x%llx tid=%llu "
							"cmd=%llu args0=%llu "
							"a1=0x%llx a2=0x%llx\n",
							mm_id->pid,
							c->d->unhandled_code,
							c->d->unhandled_type,
							ua, ur,
							c->d->unhandled_rsp,
							c->d->unhandled_tid,
							c->d->unhandled_cmd,
							c->d->unhandled_nr,
							c->d->unhandled_args[1],
							c->d->unhandled_args[2]);
						os_info("[unhandled] insn "
							"0x%llx: %016llx %016llx "
							"(rip in %s)\n",
							ur, c->d->unhandled_insn,
							c->d->unhandled_insn2,
							rv ? "a guest VMA" :
							"NO guest VMA (stub "
							"code or table hole)");
						if (uv != NULL) {
							os_info("[unhandled] "
								"CLASS=VIEW-HOLE "
								"addr 0x%llx is in "
								"vma [0x%llx,0x%llx"
								") prot=0x%x "
								"flags=0x%x run=0x%llx "
								"gen=0x%llx — "
								"ledger says %s "
								"(%d/%d views, "
								"plan_left=%d, "
								"nvma=%d)\n",
								ua, uv->start,
								uv->end, uv->prot,
								uv->flags,
								uv->run_off, uv->gen,
								have_view ?
								"a view EXISTS (stale/wrong prot?)" :
								"NO VIEW was issued",
								c->nviews,
								(int)UML_NT_VIEW_MAX,
								c->plan_left,
								c->mm->nvma);
						} else if (ua < (1ull << 47)) {
							os_info("[unhandled] "
								"CLASS=GUEST-PTR "
								"addr 0x%llx is "
								"outside every VMA "
								"(guest passed a bad "
								"pointer) — %d/%d "
								"views, plan_left=%d, "
								"nvma=%d\n",
								ua, c->nviews,
								(int)UML_NT_VIEW_MAX,
								c->plan_left,
								c->mm->nvma);
						} else {
							os_info("[unhandled] "
								"CLASS=STUB-BUG "
								"addr 0x%llx is "
								"outside the guest "
								"span — stub code "
								"faulted; %d/%d "
								"views, plan_left=%d\n",
								ua, c->nviews,
								(int)UML_NT_VIEW_MAX,
								c->plan_left);
						}
					}
				if (code != UML_NT_STILL_ACTIVE) {
					/* The last published trap is the
					 * last state the kernel handed or
					 * saw — after a verbatim push it
					 * is the resume target itself. */
					os_info("[ctx-audit] pid %d rounds=%lu "
						"snapshots=%lu dirty_max=%lu "
						"xs_changed=%lu xs_hdr=0x%llx "
						"stage=%u ==> %s\n",
						c->pid,
						(unsigned long)c->d->ctx_rounds,
						(unsigned long)c->d->ctx_snapshots,
						(unsigned long)c->d->ctx_dirty_max,
						(unsigned long)c->d->ctx_xs_changed,
						c->d->ctx_xs_hdr,
						(unsigned)c->d->vstage,
						c->d->ctx_rounds == 0 ?
						"NEVER RAN — no truth, not a verdict" :
						c->d->ctx_dirty_max == 0 ?
						"ran and never found a dirty word"
						: "WE DIRTIED THE RECORD");
					os_info("[census] pid %d guest_tid=%u "
						"other_tid_entries=%lu tids=[%u,%u,%u,%u] "
						"==> %s\n",
						c->pid,
						(unsigned)c->d->guest_tid,
						(unsigned long)c->d->census_other,
						(unsigned)c->d->census_tids[0],
						(unsigned)c->d->census_tids[1],
						(unsigned)c->d->census_tids[2],
						(unsigned)c->d->census_tids[3],
						c->d->census_other > 0 ?
						"EXCEPTIONS ARRIVE ON OTHER THREADS (veh_body assumes the guest thread)" :
						"every exception was the guest thread");
					os_info("[xs-diff] pid %d flags=0x%lx xstate=%u "
						"BV=0x%llx "
						"XCOMP=0x%llx xmm_diff=%llu "
						"first=%llu ==> %s\n",
						c->pid,
						(unsigned long)c->d->ctx_flags,
						(unsigned)c->d->ctx_xstate_claim,
						c->d->xs_bv,
						c->d->xs_xcomp,
						c->d->xs_xmm_diff,
						c->d->xs_xmm_first,
						!c->d->ctx_xstate_claim ?
						"NO CONTEXT_XSTATE — 0x100 is FltSave, not a header (not evidence)"
						: (c->d->xs_xcomp >> 63) ?
						"COMPACTED format (XCOMP_BV bit 63 set)"
						: "standard format");
					os_info("[stage] pid %d last_stage=%u (%s)\n",
						c->pid, (unsigned)c->d->vstage,
						c->d->vstage == 1 ?
						"snapshot taken, body entered" :
						c->d->vstage == 2 ?
						"about to publish" :
						c->d->vstage == 3 ?
						"PUBLISHED — died while waiting for the answer" :
						c->d->vstage == 4 ?
						"answer in, before the register apply" :
						c->d->vstage == 5 ?
						"registers+watchpoints applied, before the record check" :
						c->d->vstage == 6 ?
						"record check reached (the round lived)" :
						"no stage");
					/* (alpha, Shelley 186): the number below
					 * IS GetExitCodeProcess's — the death
					 * line's source is named here so it can
					 * never be read as "an exception code we
					 * guessed". 0xC0000005 as an exit code
					 * means the thread died from an AV no
					 * handler took; TerminateThread would
					 * leave a different number. */
					{
						LARGE_INTEGER q;
						unsigned long long now;

					 nt->QueryPerformanceCounter(&q);
					 now = (unsigned long long)q.QuadPart;

					 os_info("[when] death tick=%llu "
						"since spawn=%llu ms "
						"since attach=%llu ms "
						"since last round=%llu ms\n",
						now,
						uml_nt_qpc_ms(uml_nt_tick_spawn,
							      now),
						uml_nt_qpc_ms(uml_nt_tick_dbg,
							      now),
						uml_nt_qpc_ms(uml_nt_tick_round,
							      now));
					 os_info("[gaps] pid %d "
						"now-publish=%llu us "
						"now-resume=%llu us "
						"veh_entries=%llu "
						"ts_publish=0x%llx ts_resume=0x%llx\n",
						c->pid,
						uml_nt_qpc_us(c->d->ts_publish,
							      now),
						uml_nt_qpc_us(c->d->ts_resume,
							      now),
						c->d->veh_entries,
						c->d->ts_publish,
						c->d->ts_resume);
					 os_info("[exit-when] pid %d "
						"resume->exit=%llu us "
						"(ts_resume=0x%llx)\n",
						c->pid,
						uml_nt_resume_to_exit_us(
							c->proc,
							c->d->ts_resume),
						c->d->ts_resume);
					}
					{
						int ei;
						long at =
						 c->d->entry_ring_at;

					 for (ei = 3; ei >= 1; ei--) {
						struct uml_nt_entry_ring *
						 e = &c->d->entry_ring[
						 (unsigned)(at - ei) & 15];

						os_info("[edge] -%d n=%llu "
							"seq=%llu cmd=%u "
							"code=0x%llx "
							"rip=0x%llx "
							"in_body=%llu\n",
							ei, e->n, e->seq,
							(unsigned)e->cmd,
							e->code, e->rip,
							e->in_body);
					 }
					}
					{
						int ri;
						char mo[64], mo2[64];
						unsigned rat =
						 c->d->ret_ring_at;

					 for (ri = 3; ri >= 1; ri--) {
						struct uml_nt_ret_ring *
						 r = &c->d->ret_ring[
						 (rat - ri) & 7];

						os_info("[ret3] -%d seq=%llu "
							"rip=0x%llx rsp=0x%llx "
							"eflags=0x%llx dr6=0x%llx "
							"dr7=0x%llx cmd=%llu "
							"action=%llu resuming=%llu\n",
							ri, r->seq, r->rip, r->rsp,
							r->eflags, r->dr6, r->dr7,
							r->cmd, r->action,
							r->resuming);
					 }
					 uml_nt_host_mod(c->d->regs.rip, mo,
							 sizeof(mo));
					 uml_nt_host_mod(c->d->regs.rsp, mo2,
							 sizeof(mo2));
					 os_info("[mods] death rip %s ; rsp %s "
						"(guest space is 0x60xxxxxx)\n",
						mo, mo2);
					 /* the eflags/DR state the guest was resumed
					  * WITH on the very last round */
					 os_info("[veh] first=%llu entries=%llu "
						"%s ; guest sp [0x%llx,0x%llx] "
						"death sp=0x%llx\n",
						c->d->veh_first,
						c->d->veh_entries,
						c->d->veh_first >
						  c->d->veh_entries ?
						  "==> AN EXCEPTION ENTERED AND DIED BEFORE THE RING"
						  : "==> every entry was recorded",
						c->d->guest_sp_min,
						c->d->guest_sp_max,
						c->d->regs.rsp);
					 os_info("[tf] tramp_arm=%llu ",
						c->d->tramp_arm);
					 os_info("[tf] hop_armed=%llu step_armed=%llu "
						"tramp_va=0x%llx (the ret3 rip above "
						"is the trampoline iff it matches)\n",
						c->d->tf_armed_hop,
						c->d->tf_armed_step,
						c->d->tramp_va);
					 os_info("[dr-now] eflags=0x%llx tf=%d "
						"got_dr7=0x%llx ask_dr7=0x%llx "
						"got_dr6=0x%llx\n",
						c->d->regs.rflags,
						(int)((c->d->regs.rflags >> 8) & 1),
						c->d->got_dr7, c->d->ask_dr7,
						c->d->got_flags);
					}
					/* Shelley 229: the death line above is long
					 * enough to be cut mid-print in the log, so the
					 * hop stage gets a line of its own — it is the
					 * whole point of this measurement. */
					{
						/* Shelley 231: the stage byte is sticky
						 * from the previous hop unless the seq
						 * names this round — and the TSC stamped
						 * just before the jmp says whether the
						 * thread even reached the hop. */
						unsigned long long now =
							__builtin_ia32_rdtsc();
						unsigned long long dt = 0, us = 0;

						if (c->d->hop_ts != 0 &&
						    now > c->d->hop_ts)
							dt = now - c->d->hop_ts;
						if (c->d->tsc_per_us != 0)
							us = dt / c->d->tsc_per_us;
						uml_nt_ans_ring_dump(c, "death");
					os_info("[grow] pid %d calls=%u mapped=%u\n",
						mm_id->pid,
						(unsigned)c->d->grow_calls,
						(unsigned)c->d->grow_mapped);
					os_info("[term-audit] pid %d "
						"in-tree kills=%u last_pid=%llu "
						"%s\n", mm_id->pid,
						(unsigned)c->d->term_calls,
						c->d->term_last_pid,
						c->d->term_calls == 0 ?
						"==> the killer is NOT in this tree" :
						"==> we killed something");
					uml_nt_sample_dump(c);
					os_info("[hop] pid %d stage=%llu "
							"seq=%llu round=%llu "
							"veh=%llu steps=%u "
							"dtsc=%llu us=%llu "
							"tsc_per_us=%llu\n",
							mm_id->pid,
							c->d->hop_stage,
							c->d->hop_seq,
							c->d->req_seq,
							c->d->veh_entries,
							(unsigned)c->d->round_step,
							dt, us,
							c->d->tsc_per_us);
					}
					/* ruling 223: the lever is only worth
					 * anything if it says it acted */
					os_info("[xs-lever] pid %d armed=%u "
						"dropped=%u\n",
						mm_id->pid,
						(unsigned)c->d->xs_lever,
						(unsigned)c->d->xs_dropped);
					/* Shelley 226: three victims, three rips, one
					 * class — the question is whether they sit in
					 * one library or anywhere at all. Name the VMA
					 * that holds the dying rip, with the offset. */
					uml_nt_death_rip_vma(c);
					uml_nt_death_exit_check(c);
					uml_nt_death_scan_exec(c);
					uml_nt_death_tomb(c);
					uml_nt_death_loop_note((int)mm_id->pid,
							       c->d->regs.rip,
							       (int)c->d->cmd);
					os_info("userspace: stub pid %d "
						"died silently (%lu from "
						"GetExitCodeProcess) — last "
						"cmd=%u rip=%llx rsp=%llx "
						"rax=%llx xs_flags=%x "
						"stub-stk=[%llx,%llx) "
						"sp=0x%llx min=0x%llx "
						"headroom=0x%llx "
						"retval=0x%llx err=%d "
						"step=%u halt=%u action=%u\n",
						mm_id->pid,
						(unsigned long)code,
						(unsigned)c->d->cmd,
						c->d->regs.rip,
						c->d->regs.rsp,
						c->d->regs.rax,
						(unsigned)c->d->xstate_flags,
						c->d->stub_sp_lim,
						c->d->stub_sp_base,
						c->d->stub_sp,
						c->d->stub_sp_min,
						c->d->stub_sp >
						  c->d->stub_sp_lim ?
						  c->d->stub_sp -
						  c->d->stub_sp_lim : 0,
						c->d->retval,
						(int)c->d->err,
						(unsigned)c->d->round_step,
						(unsigned)c->d->halt,
						(unsigned)c->d->action);
					uml_nt_dbg_summary();
					/* Shelley 219: the dump goes LAST. It used
					 * to run before the death line, and when
					 * MiniDumpWriteDump blocked the log simply
					 * stopped — an instrument that hides the
					 * observation it was meant to serve. */
					os_info("[dump] begin pid %d (all "
						"diagnostics above are already "
						"out)\n", mm_id->pid);
					if (uml_nt_dump_hook != NULL)
						os_info("[dump] returned %d\n",
							uml_nt_dump_hook(
							  (unsigned long)
							  mm_id->pid));
					else
						os_info("[dump] no hook\n");

					uml_nt_death_site(c);
					uml_nt_guestsite("rip", c->d->regs.rip, c);
					uml_nt_guestsite("rsp", c->d->regs.rsp, c);
					os_info("[site] last rax=0x%llx a0=0x%llx a1=0x%llx "
					        "a2=0x%llx nr=%llu\n",
					        c->d->regs.rax, c->d->args[0], c->d->args[1],
					        c->d->args[2], c->d->req_seq);
					uml_nt_stackwin_report(c);
					uml_nt_mapinfo_report(c);
					uml_nt_excursion_report(c);
					uml_nt_capdata_report(c);
					uml_nt_hop_live_report(c);
					os_info("[crumbs] pid %d "
						"round_step=%llu veh_entries=%llu "
						"unhandled_calls=%llu "
						"unhandled_seq=%llu "
						"action=%u cmd=%u\n",
						c->pid, c->d->round_step,
						c->d->veh_entries,
						c->d->unhandled_calls,
						c->d->unhandled_seq,
						(unsigned)c->d->action,
						(unsigned)c->d->cmd);
					uml_nt_ctx_ring_dump(c);
					os_info("[fs-tramp] pid %d off=%u "
						"skipped=%llu\n", c->pid,
						(unsigned)c->d->fs_tramp_off,
						c->d->fs_tramp_skipped);
					os_info("[ans-shape] pid %d cls=%u "
						"restarts=%llu other=%llu "
						"ring=%u%u%u%u%u%u%u%u trap=0x%llx\n",
						c->pid, c->ans_cls,
						c->ans_restarts, c->ans_other,
						c->ans_cls_ring[0],
						c->ans_cls_ring[1],
						c->ans_cls_ring[2],
						c->ans_cls_ring[3],
						c->ans_cls_ring[4],
						c->ans_cls_ring[5],
						c->ans_cls_ring[6],
						c->ans_cls_ring[7],
						c->res_trap_valid ?
						c->res_trap_rip : 0ull);
					{
		/* [regs-16] (Shelley 163): all sixteen, answered vs shared.
		 * A PROT_DONE round keeps the block invariant (no republish),
		 * so a register that MOVED between answer and death was
		 * written by somebody else — the op stream, a torn write, or
		 * the restore. '*' marks the movers. */
		const struct uml_nt_gp_regs *g = &c->d->regs;
		unsigned long long now[17];
		const char *nm[17] = { "rax", "rcx", "rdx", "rbx", "rsp",
			"rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
			"r12", "r13", "r14", "r15", "rip" };
		int i, nmoved = 0;

		now[0] = g->rax;  now[1] = g->rcx;  now[2] = g->rdx;
		now[3] = g->rbx;  now[4] = g->rsp;  now[5] = g->rbp;
		now[6] = g->rsi;  now[7] = g->rdi;  now[8] = g->r8;
		now[9] = g->r9;   now[10] = g->r10; now[11] = g->r11;
		now[12] = g->r12; now[13] = g->r13; now[14] = g->r14;
		now[15] = g->r15; now[16] = g->rip;
		for (i = 0; i < 17; i++)
			if (c->ans_regs[i] != now[i])
				nmoved++;
		if (nmoved >= 0 && c->d->pub_seq == c->ans_pub)
			nmoved = nmoved; /* same round: the count is real */
		if (c->d->pub_seq != c->ans_pub) {
			/* a NEW round was published after our answer: the
			 * block holds that round's trap state, and "moved"
			 * says nothing about who wrote what. */
			os_info("[regs-16] pid %d ans_cmd=%u now_cmd=%u "
				"STALE ans_pub=%llu now_pub=%llu — the block "
				"moved on to a later round; these are that "
				"round's registers, NOT a torn write\n",
				c->pid, c->ans_cmd, (unsigned)c->d->cmd,
				c->ans_pub, c->d->pub_seq);
			nmoved = -1;
		}
		os_info("[regs-16] pid %d ans_cmd=%u now_cmd=%u moved=%d\n",
			c->pid, c->ans_cmd, (unsigned)c->d->cmd, nmoved);
		for (i = 0; i < 17; i++)
			os_info("[regs-16] %s %-4s ans=0x%llx now=0x%llx%s\n",
				c->ans_regs[i] != now[i] ? "*" : " ", nm[i],
				c->ans_regs[i], now[i],
				c->ans_regs[i] != now[i] ? "  <-- MOVED" : "");
	}
	/* Shelley 177 (milestone): the register file at a FAULT round, with
	 * the shape of every value and which of them moved since the answer.
	 * The two garbage shapes have different sources and only a per-
	 * register reading can tell them apart. */
	if (c->d->cmd == UML_STUB_CMD_FAULT) {
		const struct uml_nt_gp_regs *g = &c->d->regs;
		unsigned long long now[17];
		const char *nm[17] = { "rax", "rcx", "rdx", "rbx", "rsp",
			"rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
			"r12", "r13", "r14", "r15", "rip" };
		int i, nshape = 0;

		now[0] = g->rax;  now[1] = g->rcx;  now[2] = g->rdx;
		now[3] = g->rbx;  now[4] = g->rsp;  now[5] = g->rbp;
		now[6] = g->rsi;  now[7] = g->rdi;  now[8] = g->r8;
		now[9] = g->r9;   now[10] = g->r10; now[11] = g->r11;
		now[12] = g->r12; now[13] = g->r13; now[14] = g->r14;
		now[15] = g->r15; now[16] = g->rip;
		for (i = 0; i < 17; i++)
			if (uml_nt_reg_shape(now[i]))
				nshape++;
		if (nshape > 0 && c->rg_logged < 12) {
			c->rg_logged++;
			/* Shelley 179: the REAL access type and address.
			 * fault_addr kept its v13 meaning (the armed slot
			 * VA); the pair (dr_hit_type, dr_hit_va) is what
			 * says whether this fault is a read, a write or a
			 * DEP/execute — and 0x601dce67 above was a RIP,
			 * never a fault VA. The 16 bytes at rip name the
			 * instruction (a `mov [reg],…` reads very
			 * differently from a `call` to a bad target). */
			/* The AV's OWN pair: stub.c publishes
			 * fault_type = ExceptionInformation[0] and
			 * fault_addr = ExceptionInformation[1] for every
			 * plain AV. dr_hit_* is the DR-hit publication and
			 * is meaningless on this path (label bug #10 —
			 * printed here as "(DR-only)" so it can never be
			 * read as this fault's truth again). */
			os_info("[fault-where] pid %d AV i0=%u (%s) "
				"i1=0x%llx | dr-only i0=%llu i1=0x%llx | "
				"rip=0x%llx nr=%llu rsp=0x%llx garbage=%d "
				"same_round=%s\n",
				c->pid,
				(unsigned)c->d->fault_type,
				c->d->fault_type == 0 ? "READ" :
				c->d->fault_type == 1 ? "WRITE" :
				c->d->fault_type == 8 ? "EXEC/DEP" :
				c->d->fault_type == UML_NT_FAULT_STEP ? "STEP" :
				c->d->fault_type == UML_NT_FAULT_WATCHPT ?
					"WATCHPT" :
				c->d->fault_type == UML_NT_FAULT_DREXEC ?
					"DREXEC" : "?",
				(unsigned long long)c->d->fault_addr,
				(unsigned long long)c->d->dr_hit_type,
				(unsigned long long)c->d->dr_hit_va,
				(unsigned long long)now[16],
				(unsigned long long)c->d->args[0],
				(unsigned long long)now[4], nshape,
				c->d->pub_seq == c->ans_pub ? "yes" : "STALE");
			os_info("[fault-where] (DR-only) i0=%llu i1=0x%llx "
				"ignored-for-AV\n",
				(unsigned long long)c->d->dr_hit_type,
				c->d->dr_hit_type == 0 ? "READ" :
				c->d->dr_hit_type == 1 ? "WRITE" :
				c->d->dr_hit_type == 8 ? "EXEC/DEP" : "?",
				(unsigned long long)c->d->dr_hit_va,
				(unsigned long long)now[16],
				(unsigned long long)c->d->args[0],
				(unsigned long long)now[4], nshape,
				c->d->pub_seq == c->ans_pub ? "yes" : "STALE");
			{
				unsigned char ib[16];
				int k, got = 0;

				MEMORY_BASIC_INFORMATION mbi;
				int ok, pprot;
				(void)pprot;

				for (k = 0; k < 16; k++)
					ib[k] = 0;
				ok = nt->VirtualQueryEx(c->proc,
						    (void *)(uintptr_t)now[16],
						    &mbi, sizeof(mbi)) > 0 &&
				     mbi.State == 0x1000 /* MEM_COMMIT */ &&
				     ((mbi.Protect & 0x0ff) == 0x20 /* EXECUTE_READ */ ||
				      (mbi.Protect & 0x0ff) == 0x40 /* EXECUTE_READWRITE */ ||
				      (mbi.Protect & 0x0ff) == 0x80 /* EXECUTE_WRITECOPY */ ||
				      (mbi.Protect & 0x0ff) == 0x02 /* READONLY */ ||
				      (mbi.Protect & 0x0ff) == 0x04 /* READWRITE */ ||
				      (mbi.Protect & 0x0ff) == 0x08 /* WRITECOPY */);
				if (ok) {
					SIZE_T got_n = 0;

					/* another process's memory: the host
					 * pointer is not ours to read */
					if (!nt->ReadProcessMemory(c->proc,
					    (void *)(uintptr_t)now[16],
					    ib, 16, &got_n) || got_n != 16) {
						for (k = 0; k < 16; k++)
							ib[k] = 0;
						ok = 0;
					}
				}
				for (k = 0; k < 16; k++)
					if (ib[k])
						got++;
				os_info("[fault-where] insn @0x%llx read=%s = "
					"%02x %02x %02x %02x %02x %02x %02x %02x"
					" %02x %02x %02x %02x %02x %02x %02x %02x"
					" (nonzero=%d)\n",
					(unsigned long long)now[16],
					ok ? "ok" : "NO-TRUTH",
					ib[0], ib[1], ib[2], ib[3], ib[4], ib[5],
					ib[6], ib[7], ib[8], ib[9], ib[10],
					ib[11], ib[12], ib[13], ib[14], ib[15],
					got);
			}
			os_info("[reg-fault] pid %d fault_addr=0x%llx nr=%llu "
				"garbage=%d same_round=%s\n",
				c->pid, (unsigned long long)c->d->fault_addr,
				(unsigned long long)c->d->args[0], nshape,
				c->d->pub_seq == c->ans_pub ? "yes" : "STALE");
			for (i = 0; i < 17; i++)
				os_info("[reg-fault] %-4s = 0x%016llx %-12s%s\n",
					nm[i], now[i],
					uml_nt_reg_shape_name(
						uml_nt_reg_shape(now[i])),
					(c->d->pub_seq == c->ans_pub &&
					 c->ans_regs[i] != now[i]) ?
					" <-- MOVED since answer" : "");
		}
	}
	/* Shelley 173: every VEH entry, stamped at the handler's first
	 * line. An exception here with no counterpart elsewhere is an
	 * exception that arrived while we were inside the dispatch. */
	{
		long at = c->d->entry_ring_at;
		unsigned i, n = at < 16 ? (unsigned)at : 16;

		os_info("[entry-ring] pid %d entries=%ld\n", c->pid, at);
		for (i = 0; i < n; i++) {
			struct uml_nt_entry_ring *r =
				&c->d->entry_ring[
					((unsigned long)(at - 1 - (long)i)) & 15u];

			os_info("[entry-ring] #%u n=%llu seq=%llu cmd=%llu "
				"code=0x%llx rip=0x%llx rsp=0x%llx\n",
				i, r->n, r->seq, r->cmd, r->code, r->rip,
				r->rsp);
		}
	}
	/* Shelley 172: the returned contexts, newest first — TF/RF and the
	 * DR state at each resume. The live #DB rounds and the fatal one are
	 * in here; the diff is the answer. */
	{
		unsigned at = c->d->ret_ring_at;
		unsigned i, n = at < 8 ? at : 8;

		os_info("[ret-ring] pid %d rounds=%u\n", c->pid, at);
		for (i = 0; i < n; i++) {
			struct uml_nt_ret_ring *r =
				&c->d->ret_ring[(at - 1 - i) & 7u];

			os_info("[ret-ring] #%u seq=%llu cmd=%llu act=%llu "
				"rip=0x%llx rsp=0x%llx rflags=0x%llx TF=%d RF=%d "
				"IF=%d dr0=0x%llx dr2=0x%llx dr6=0x%llx "
				"dr7=0x%llx ctx=0x%llx\n",
				i, r->seq, r->cmd, r->action, r->rip, r->rsp,
				r->eflags, (int)((r->eflags >> 8) & 1),
				(int)((r->eflags >> 16) & 1),
				(int)((r->eflags >> 9) & 1), r->dr0, r->dr2,
				r->dr6, r->dr7, r->ctx_flags);
		}
	}
	/* Shelley 170: the last grow decisions, in order — the one that
	 * matters is the round that died. */
	{
		unsigned at = c->sg_ring_at;
		unsigned i, n = at < 8 ? at : 8;

		os_info("[sg-ring] pid %d rounds=%u\n", c->pid, at);
		for (i = 0; i < n; i++) {
			int k = (int)((at - 1 - i) & 7u);

			os_info("[sg-ring] #%u rsp=0x%llx bottom=0x%llx "
				"top=0x%llx nvma=%d find=%s(0x%llx,0x%llx) "
				"sg=%d headroom=0x%llx\n",
				i, c->sg_ring[k].rsp, c->sg_ring[k].bottom,
				c->sg_ring[k].top, c->sg_ring[k].nvma,
				c->sg_ring[k].found ? "YES" : "NULL",
				c->sg_ring[k].find_start,
				c->sg_ring[k].find_end, c->sg_ring[k].sg,
				(c->sg_ring[k].rsp > c->sg_ring[k].bottom) ?
				c->sg_ring[k].rsp - c->sg_ring[k].bottom : 0);
		}
	}
	/* Shelley 167: the last exception entries, with the two numbers
	 * that decide between (a) a guest dereference, (b) the hop jumping
	 * to the wrong place, and (c) the dispatcher building a frame into
	 * the hole under a nearly-exhausted stack. */
	{
		unsigned at = c->d->exc_ring_at;
		unsigned i, n = at < 16 ? at : 16;

		os_info("[exc-ring] pid %d entries=%u\n", c->pid, at);
		for (i = 0; i < n; i++) {
			struct uml_nt_exc_ring *r =
				&c->d->exc_ring[(at - 1 - i) & 15u];

			os_info("[exc-ring] #%u seq=%llu code=0x%llx "
				"i0=%llu i1=0x%llx rip=0x%llx rsp=0x%llx "
				"headroom_run=0x%llx headroom_res=0x%llx "
				"fault_va(ok=%llu prot=0x%llx state=0x%llx) "
				"tramp_tgt=0x%llx dr0=0x%llx\n",
				i, r->seq, r->code, r->i0, r->i1, r->rip,
				r->rsp, r->headroom_run, r->headroom_res,
				r->fq_ok, r->fq_prot, r->fq_state, r->tgt,
				r->dtarget);
		}
	}
	/* Shelley 166 [prot-truth]: the ledger against Windows, at the
	 * two pages that decide the story. `bad` counts rounds where the
	 * ledger said the page is executable and Windows disagreed — the
	 * upgrade is the only thing that can make a fetch fault look like
	 * a resume that never happened. */
	{
		const struct uml_nt_vma *dv =
			c->mm ? uml_nt_vma_find(c->mm, c->d->regs.rip) : NULL;
		int ledger_exec = dv != NULL && (dv->prot & 0x60);
		int queried = c->d->fault_page_ok != 0;
		int actual_exec = queried && uml_nt_prot_executable(
			c->d->fault_page_prot);

		if (ledger_exec && queried && !actual_exec)
			c->d->prot_truth_bad++;
		os_info("[prot-truth] pid %d resume_page(vma prot=0x%x) "
			"actual=0x%x state=0x%x %s | trampoline actual=0x%x "
			"state=0x%x | bad=%llu last_prot_op va=0x%llx "
			"prot=0x%llx seq=%llu\n",
			c->pid, dv ? dv->prot : 0, c->d->fault_page_prot,
			c->d->fault_page_state,
			!queried ? "(VirtualQuery FAILED — no truth, not a "
				   "verdict: state=0 is what an unanswered "
				   "query looks like)" :
			(ledger_exec && !actual_exec) ?
			"<-- LEDGER SAYS EXEC, WINDOWS DOES NOT" : "",
			c->d->tramp_page_prot, c->d->tramp_page_state,
			c->d->prot_truth_bad, c->d->prot_op_va,
			c->d->prot_op_prot, c->d->prot_op_seq);
	}
	/* Shelley 165: the gamma witness — did the dispatcher apply the
	 * context we handed back? ask_* is what the stub requested at the
	 * last resume, and the counters say how often the next entry saw
	 * exactly that. A nonzero bad count with dr7 dropped is the OS
	 * refusing the debug state; a death with ask_round unattended is
	 * a resume that never reached a next entry. */
	os_info("[ctx-apply] pid %d asks=%llu ok=%llu bad=%llu dr_dropped=%llu "
		"last(ask rip=0x%llx rsp=0x%llx dr7=0x%llx flags=0x%llx)\n",
		c->pid, c->d->ask_round, c->d->ctx_check_ok,
		c->d->ctx_check_bad, c->d->dr_mismatch, c->d->ask_rip,
		c->d->ask_rsp, c->d->ask_dr7, c->d->ask_flags);
	os_info("[dr-exec] pid %d armed=%lu hits=%lu last_target=0x%llx "
		"==> %s\n", c->pid, c->drex_rounds, c->drex_hits_seen,
		c->drex_va,
		c->drex_hits_seen ? "the guest ran after at least one resume"
				  : "no armed resume was ever executed");
	os_info("[dr-exec] pid %d hits=%llu "
						"armed=%u va=0x%llx ==> %s\n",
						c->pid, c->d->drex_hits,
						c->drex_armed, c->drex_va,
						c->d->drex_hits ?
						"the guest RAN (death is at or after its first instruction)" :
						c->drex_armed ?
						"ARMED but never fired: the death happened BEFORE the guest executed anything" :
						"not armed this round");
					os_info("[d20-guard] pid %d guarded=%llu "
						"checks=%llu last rip=0x%llx "
						"vma=%u prot=0x%x off=0x%llx "
						"bytes=%02x%02x view=%u "
						"voff=0x%llx vbyte=%02x\n",
						c->pid, c->d->d20_guarded,
						c->gd_n, c->gd_rip, c->gd_vma,
						c->gd_prot, c->gd_off,
						c->gd_b0, c->gd_b1, c->gd_view,
						c->gd_voff, c->gd_vb0);
					os_info("[xstate] pid %d api=%llu want=%llu "
					        "mask=0x%llx cleared=%llu kept=%llu\n",
					        c->pid, c->d->xstate_api,
					        c->d->xstate_want, c->d->xstate_mask,
					        c->d->xstate_cleared, c->d->xstate_kept);
					os_info("[veh] pid %d phase=%llu "
						"in=0x%llx body=0x%llx "
						"out=0x%llx buf=0x%llx "
						"size=0x%llx ret=0x%llx "
						"want=0x%llx r10=0x%llx "
						"r11=0x%llx\n",
						c->pid, c->d->veh_phase,
						c->d->veh_sc_sp_in,
						c->d->veh_sc_sp_body,
						c->d->veh_sc_sp_out,
						c->d->veh_sc_buf,
						c->d->veh_sc_size,
						c->d->veh_sc_ret,
						c->d->veh_sc_want,
						c->d->veh_sc_r10,
						c->d->veh_sc_r11);
					/* v15 (D28 follow-up): the complete
					 * unowned-exception record — the
					 * console line that named it was cut
					 * to 19 bytes at the previous death
					 * sites. */
					if (c->d->unowned_seq == 1) {
						long long uo = -1;
						unsigned long long urun = 0;

						/* S487 (iii): 0xC00000FD is
						 * STACK_OVERFLOW, so the
						 * line must carry the stack:
						 * the stub thread's own
						 * slack (measured by the
						 * stub against ITS TEB),
						 * this thread's minimum,
						 * and whether a grow was
						 * refused. Otherwise "stack
						 * overflow" is a name for a
						 * symptom. */
						os_info("[stubtest] UNOWNED "
							"code=%08x last_cmd=%u "
							"rip=%llx rsp=%llx "
							"op=%llu addr=%llx "
							"stub_slack=%lld "
							"stub_stackbase=%llx "
							"stub_stacksize=%llx "
							"stub_tid=%llu "
							"kstack_min=%llu "
							"grow_refused=%lu\n",
							(unsigned)c->d->
								unowned_code,
							(unsigned)c->d->
								unowned_last_cmd,
							c->d->unowned_rip,
							c->d->unowned_rsp,
							c->d->unowned_op,
							c->d->unowned_addr,
							(long long)c->d->
								unowned_slack,
							c->d->
								unowned_stackbase,
							c->d->
								unowned_stacksize,
							c->d->tid,
							uml_nt_stack_slack_min(),
							uml_nt_stack_grow_refused);
						/* S488 (1)+(2): what the address
						 * actually is — VMA or not,
						 * committed or not, and the
						 * regions under it. */
						uml_nt_unowned_region_census(c);
						/* S489 (1)(2)(3)(4): whose stack,
						 * which module, where the pointer
						 * value lived, and what the VEH
						 * decided. */
						uml_nt_unowned_host_report(c);
						/* D28 follow-up: the exception
						 * RIP's backing run + the
						 * TO_GUEST ledger for it —
						 * the writer of a corrupted
						 * code page names itself. */
						if (c->mm != NULL)
							uo = uml_nt_vma_translate(
								c->mm,
								c->d->unowned_rip,
								1);
						if (uo >= 0) {
							struct uml_nt_vma *uv =
								uml_nt_vma_find(
								  c->mm,
								  c->d->unowned_rip);

							urun = ((unsigned long long)uo) &
								~(UML_NT_PHYS_RUN_SIZE - 1);
							if (uv != NULL)
								os_info("[stubtest] UNOWNED "
									"rip in vma [0x%llx,0x%llx) "
									"prot=0x%x flags=0x%x run=0x%llx\n",
									uv->start, uv->end,
									uv->prot, uv->flags,
									urun);
							uml_nt_uacc_towrite_dump(urun);
							/* Death-time imgwatch: is
							 * this run still the loaded
							 * image? MATCH = the wild
							 * entry came from control
							 * flow or a view/table
							 * divergence; MISMATCH =
							 * a rewritten page. */
							uml_nt_imgwatch_death_check(c,
										    urun);
						}
						/* v16 (resume-boundary
						 * milestone): the state the
						 * STUB itself saw. The
						 * kernel's table view is
						 * printed next to it — a
						 * divergence names the
						 * stale view; the stack
						 * ledger names a funnel
						 * write into the transfer's
						 * return slot. */
						if (c->d->unowned_v16 == 1) {
							unsigned long long *r =
								c->d->unowned_regs;
							unsigned long long *sk =
								c->d->unowned_stk;
							unsigned long long tq0 = 0, tq1 = 0,
								tq2 = 0, tq3 = 0;
							unsigned long long tins = 0;

							os_info("[stubtest] UNOWNED "
								"regs(stub) rax=%llx "
								"rcx=%llx rdx=%llx "
								"rbx=%llx rbp=%llx "
								"rsi=%llx rdi=%llx\n",
								r[0], r[1], r[2], r[3],
								r[5], r[6], r[7]);
							os_info("[stubtest] UNOWNED "
								"regs(stub) r8=%llx "
								"r9=%llx r10=%llx "
								"r11=%llx r12=%llx "
								"r13=%llx r14=%llx "
								"r15=%llx flags=%llx\n",
								r[8], r[9], r[10], r[11],
								r[12], r[13], r[14],
								r[15],
								c->d->unowned_flags);
							if (c->mm != NULL) {
								long long ti =
									uml_nt_vma_translate(
										c->mm,
										c->d->unowned_rip, 8);

								if (ti >= 0)
									__builtin_memcpy(&tins,
									       (char *)uml_boot.physmem_base +
									       ti, 8);
							}
							os_info("[stubtest] UNOWNED "
								"insn(stub)=%016llx "
								"table=%016llx ok=%u\n",
								c->d->unowned_insn, tins,
								c->d->unowned_insn_ok);
							if (c->mm != NULL) {
								long long si =
									uml_nt_vma_translate(
										c->mm,
										c->d->unowned_rsp, 8);

								if (si >= 0) {
									char *bp =
										(char *)uml_boot.physmem_base + si;

									__builtin_memcpy(&tq0, bp, 8);
									__builtin_memcpy(&tq1, bp + 8, 8);
									__builtin_memcpy(&tq2, bp + 16, 8);
									__builtin_memcpy(&tq3, bp + 24, 8);
								}
							}
							os_info("[stubtest] UNOWNED "
								"stk(stub) 0x%llx (%u): "
								"%016llx %016llx "
								"%016llx %016llx "
								"%016llx %016llx "
								"%016llx %016llx\n",
								c->d->unowned_rsp,
								c->d->unowned_stk_n,
								sk[0], sk[1], sk[2], sk[3],
								sk[4], sk[5], sk[6], sk[7]);
							os_info("[stubtest] UNOWNED "
								"stk(table) 0x%llx: "
								"%016llx %016llx "
								"%016llx %016llx\n",
								c->d->unowned_rsp,
								tq0, tq1, tq2, tq3);
							if (c->mm != NULL) {
								long long so =
									uml_nt_vma_translate(
										c->mm,
										c->d->unowned_rsp, 1);

								if (so >= 0)
									uml_nt_uacc_towrite_dump(
										((unsigned long long)so) &
										~(UML_NT_PHYS_RUN_SIZE - 1));
							}
							/* S502 (A): WAS THE RIP INSIDE DATA?
							 * c000001d at a rip that spells ASCII is
							 * "data executed", and the word the log
							 * needs is not "illegal instruction" but
							 * WHICH REGION the jump landed in and
							 * whether it may be executed at all. The
							 * VMAs carry prot+flags, so the verdict
							 * is a lookup, not a guess; the 16 bytes
							 * at rip are dumped raw so a byte that is
							 * printable is visible as such, and
							 * [tomb]/[tomb-sc]/[tomb-hop] (printed
							 * just above) carry the syscalls and the
							 * hop that led here. */
							/* S503 (1): NAME THE HOST FUNCTION. 487/488/502
							 * died at 0x7ff8c27bae67 / 0x7fffcda8ae67 /
							 * 0x7ff9d7a0ae67 — same tail, different DLL
							 * base: one function in one host module.
							 * VirtualQueryEx on the STUB process names
							 * the allocation base (the module) and the
							 * offset, which is the number that is
							 * stable across runs; the debug loader map
							 * adds the base list when it exists. */
							{
								MEMORY_BASIC_INFORMATION mbi;
								unsigned long long ib = 0;
								unsigned long mtype = 0,
									mprot = 0;
								char hmod[64];

								__builtin_memset(&mbi, 0,
									sizeof(mbi));
								if (nt->VirtualQueryEx != NULL &&
								    c->proc != NULL &&
								    nt->VirtualQueryEx(c->proc,
									(void *)(unsigned long)
									c->d->unowned_rip,
									&mbi,
									sizeof(mbi)) != 0) {
									ib = (unsigned long long)
										(unsigned long)
										mbi.AllocationBase;
									mtype = (unsigned long)mbi.Type;
									mprot = (unsigned long)mbi.Protect;
								}
								uml_nt_host_mod(c->d->unowned_rip, hmod,
										sizeof(hmod));
								os_info("[host-call] rip=0x%llx "
									"image_base=0x%llx off=0x%llx "
									"type=%lu protect=0x%lx module=%s "
									"symbol=%s\n",
									c->d->unowned_rip, ib,
									ib != 0 ? c->d->unowned_rip - ib : 0,
									mtype, mprot, hmod,
									ib != 0 ? "(resolve off in that image)" :
									"(no image: query failed)");
								uml_nt_host_mods_dump();
							}
							{
								struct uml_nt_vma *dv =
									c->mm != NULL ?
									uml_nt_vma_find(c->mm,
										c->d->unowned_rip) :
									NULL;
								unsigned long long d16[2] = {0, 0};

								if (c->mm != NULL) {
									long long d631 =
										uml_nt_vma_translate(
											c->mm,
											c->d->unowned_rip, 16);

									if (d631 >= 0)
										__builtin_memcpy(d16,
										       (char *)uml_boot.physmem_base +
										       d631, 16);
								}
								os_info("[data-exec] pid=%lu cmd=%u "
									"rip=0x%llx vma=[0x%llx,0x%llx) "
									"prot=0x%x flags=0x%x file=%d "
									"exec_ok=%d bytes=%016llx%016llx "
									"=> %s\n",
									(unsigned long)c->pid,
									(unsigned)c->d->unowned_last_cmd,
									c->d->unowned_rip,
									dv ? dv->start : 0,
									dv ? dv->end : 0,
									dv ? dv->prot : 0,
									dv ? dv->flags : 0,
									dv ? ((dv->flags & UML_NT_VMA_FILE) ?
									      1 : 0) : -1,
									dv ? (uml_nt_prot_execable(
										dv->prot) ? 1 : 0) : -1,
									d16[0], d16[1],
									dv == NULL ? "rip OUTSIDE every VMA "
										"(a wild pointer was called)" :
									!uml_nt_prot_execable(dv->prot) ?
										"DATA-EXEC: rip is in a "
										"non-executable region — a "
										"return address/timeout table/"
										"parsed string was CALLED" :
										"rip is in an executable "
										"region (image or JIT)");
							}
							/* S504 (3): WHERE THE OS PUTS ITS DISPATCH STATE.
							 * 503 found 12 host pointers in the guest stack,
							 * all below rsp — the shape of the exception
							 * dispatch window the OS builds there. Name the
							 * two ranges and the overlap, plus how far each
							 * leaked pointer sits from rsp, so "outside the
							 * range the guest will reuse" becomes checkable. */
							{
								struct uml_nt_vma *sv =
									c->mm != NULL ?
									uml_nt_vma_find(c->mm,
										c->d->unowned_rsp) :
									NULL;
								unsigned long long rsp =
									c->d->unowned_rsp;
								unsigned long long dlo =
									rsp > 0x3000 ?
									rsp - 0x3000 : 0;
								unsigned long long shi =
									sv ? sv->end : 0;
								unsigned long long slo =
									sv ? sv->start : 0;
								int ov = 0;

								if (sv != NULL && dlo < shi &&
								    rsp > slo)
									ov = 1;
								os_info("[stack-overlap] "
									"dispatch=[0x%llx,0x%llx) "
									"guest_stack=[0x%llx,0x%llx) "
									"rsp=0x%llx overlap=%d "
									"dispatch_below_rsp=0x%llx\n",
									dlo, rsp, slo, shi, rsp, ov,
									rsp - dlo);
								if (sv != NULL && c->mm != NULL) {
									unsigned long long i5;
									long long o5 =
										uml_nt_vma_translate(c->mm,
											dlo, 1);
									int shown = 0;

									if (o5 >= 0) {
										const unsigned long long *q5 =
											(const unsigned long long *)
											((char *)uml_boot.physmem_base +
											 o5);

										for (i5 = 0;
										     i5 < (rsp - dlo) / 8 &&
										     shown < 12; i5++) {
											unsigned long long v5 = q5[i5];

											if (v5 < 0x7ff000000000ull ||
											    v5 >= 0x800000000000ull)
												continue;
											shown++;
											os_info("[stack-overlap] "
												" host-ptr at=0x%llx "
												"rsp-%lld value=0x%llx\n",
												dlo + i5 * 8,
												(long long)(rsp - (dlo + i5 * 8)),
												v5);
										}
									}
									os_info("[stack-overlap] "
										"host_ptrs_in_dispatch_window=%d\n",
										shown);
								}
							}
							/* S510 (1): [resume-rip] — DID WE PUT THE DEATH
							 * RIP THERE? Before blaming the guest for jumping
							 * into data, ask whether the address it died on is
							 * the address WE released it at. equal=1 means the
							 * answer path is the bug (the src= field names
							 * which published word carried it); equal=0 means
							 * the guest went there by itself, and only then is
							 * a permission change the right repair. */
							{
								unsigned long long dr =
									c->d->unowned_seq ?
									c->d->unowned_rip :
									c->d->regs.rip;
								const char *rsrc = "none";
								int eq;

								eq = (dr == c->last_resume_rip);
								if (eq)
									rsrc = "regs";
								else if (dr == c->mc_want)
									rsrc = "mc_want";
								else if (dr == c->exp_resume_rip)
									rsrc = "resume_rip";
								else if (dr == c->res_trap_rip)
									rsrc = "trap";
								os_info("[resume-rip] "
									"fmap_miss_total=%lu\n",
									uml_nt_fmap_miss_total());
								if (c->last_resume_rip != 0 &&
								    c->last_src != NULL &&
								    c->last_src[0] == 'f')
									uml_nt_fmap_miss(
										"resume-rip",
										c->last_resume_rip,
										(int)c->pid);
								uml_nt_fmap_miss_summary();
								os_info("[resume-rip] last=0x%llx "
									"last_src=%s death=0x%llx "
									"equal=%d src=%s cmd=%u "
									"bad_trap=%d\n",
									c->last_resume_rip,
									c->last_src ? c->last_src : "none",
									dr, eq, rsrc,
									(unsigned)c->d->cmd,
									uml_nt_bad_trap_count());
							}
							/* S510 (2): and if the guest did it, show the
							 * SHAPE of the jump: the word at rsp and the 16
							 * instruction bytes ending at the rip (a ret, a
							 * call through a register, a jmp through a table
							 * each look different). */
							{
								unsigned long long rr =
									c->d->unowned_rsp;
								unsigned long long rav = 0;
								unsigned long long i16[2] = {0, 0};

								if (c->mm != NULL) {
									long long o1 = uml_nt_vma_translate(
										c->mm, rr, 8);
									long long o2 = uml_nt_vma_translate(
										c->mm,
										c->d->unowned_rip - 16, 16);

									if (o1 >= 0)
										__builtin_memcpy(&rav,
										       (char *)uml_boot.physmem_base +
										       o1, 8);
									if (o2 >= 0)
										__builtin_memcpy(i16,
										       (char *)uml_boot.physmem_base +
										       o2, 16);
								}
								os_info("[branch-src] ra_at=0x%llx "
									"ra_value=0x%llx insn16=%016llx%016llx "
									"rip=0x%llx++\n", rr, rav, i16[0],
									i16[1], c->d->unowned_rip);
							}
							/* S509 (1): [bad-ra] — WHICH VALUE IS BEING
							 * USED AS A RETURN ADDRESS. The death record has
							 * said "rip outside every VMA" since 502; the
							 * question is which stack word carried it and
							 * WHAT it is. Walking UP from rsp, every value
							 * that lies outside all guest VMAs is named with
							 * the word it sat in, and classified against the
							 * round's own trampoline VA:
							 *   host-is-tramp   the guest returned to the
							 *                   stub's trampoline (our own
							 *                   address, on a stack that was
							 *                   overwritten)
							 *   host-not-tramp  a foreign host pointer — then
							 *                   [host-ptr-write] says who
							 *                   published it
							 * The trampoline VA of THIS round rides along so
							 * the comparison is in the same record. */
							{
								unsigned long long ra_rsp =
									c->d->unowned_rsp;
								int shown_ra = 0;
								unsigned long long i9;

								os_info("[bad-ra] tramp_va=0x%llx "
									"rsp=0x%llx walking up\n",
									c->d->tramp_va, ra_rsp);
								if (c->mm != NULL && ra_rsp != 0) {
									for (i9 = 0; i9 < 512 &&
									     shown_ra < 8; i9++) {
										unsigned long long at =
											ra_rsp + i9 * 8;
										long long o9 =
											uml_nt_vma_translate(
												c->mm, at, 8);
										unsigned long long v9 = 0;
										const char *vd;

										if (o9 < 0)
											continue;
										__builtin_memcpy(&v9,
										       (char *)uml_boot.physmem_base +
										       o9, 8);
										if (v9 == 0)
											continue;
										if (uml_nt_vma_find(c->mm,
												    v9) != NULL)
											continue; /* guest-ok: a
												   guest address */
										/* S509b: "outside every
										 * VMA" is NOT the same as
										 * "a host pointer" — the
										 * first referee run printed
										 * 0x13, 0x20 and ASCII as
										 * host-not-tramp. Only the
										 * host image range gets a
										 * host verdict; anything
										 * else that is not guest
										 * memory is simply not an
										 * address. */
										vd = (v9 == c->d->tramp_va) ?
											"host-is-tramp" :
											(v9 >= 0x7ff000000000ull &&
											 v9 < 0x800000000000ull) ?
											"host-not-tramp" :
											"not-an-address";
										shown_ra++;
										os_info("[bad-ra] at=0x%llx "
											"value=0x%llx "
											"frame=0x%llx "
											"verdict=%s\n",
											at, v9, ra_rsp, vd);
									}
								}
								os_info("[bad-ra] hits=%d %s\n",
									shown_ra,
									shown_ra ? "" :
									"— no non-guest word in the "
									"first 512 stack qwords (the "
									"call came from a register, not "
									"the stack)");
							}
							/* S503 (2): WHO PUT THE HOST POINTER THERE? A value
							 * in the host image range got into memory the guest
							 * uses as a jump target, so somebody PUBLISHED it.
							 * Scan the two places that can: the guest stack runs
							 * around rsp, and every structure the port hands the
							 * guest (the stub block's published regs, the resume
							 * target, the trampoline, the planted mcontext word,
							 * the answer snapshot). Each hit is named by field
							 * and offset, so "the port published it" and "the
							 * guest built it" stop being the same guess. */
							{
								/* S541 (1): THE PROBE MAKES REPORTS, NOT
								 * VERDICTS. 540's last lines showed this
								 * very block calling os_dump_core: a host
								 * pointer sitting in a guest stack is the
								 * 503/507 class (LOAD-BEARING), not a
								 * reason to die. It is fatal only when the
								 * next step USES the value as a return
								 * address, a call target or an argument —
								 * and then the line says so. */
								int hp = 0, hi2;

								g_hp_fatal = 0;
								unsigned long long hv =
									c->d->unowned_rip;

								os_info("[host-ptr] value=0x%llx "
									"looking in published state "
									"and the stack runs\n", hv);
#define HP(name, val) do { \
	if ((unsigned long long)(val) == hv && hp < 12) { \
		hp++; \
		os_info("[host-ptr] found_in=%s at=field value=0x%llx\n", \
			(name), (unsigned long long)(val)); \
	} } while (0)
								HP("d->regs.rip", c->d->regs.rip);
								HP("d->regs.rax", c->d->regs.rax);
								HP("d->regs.rcx", c->d->regs.rcx);
								HP("d->regs.rdx", c->d->regs.rdx);
								HP("d->regs.rbx", c->d->regs.rbx);
								HP("d->regs.rsp", c->d->regs.rsp);
								HP("d->regs.rbp", c->d->regs.rbp);
								HP("d->regs.rsi", c->d->regs.rsi);
								HP("d->regs.rdi", c->d->regs.rdi);
								HP("d->regs.r8", c->d->regs.r8);
								HP("d->regs.r9", c->d->regs.r9);
								HP("d->resume_rip", c->d->resume_rip);
								HP("d->tramp_va", c->d->tramp_va);
								HP("c->exp_resume_rip",
								   c->exp_resume_rip);
								HP("c->res_trap_rip", c->res_trap_rip);
								HP("c->mc_want", c->mc_want);
								for (hi2 = 0; hi2 < 17; hi2++)
									if (c->ans_regs[hi2] == hv &&
									    hp < 12) {
										hp++;
										os_info("[host-ptr] "
											"found_in=ans_regs[%d] "
											"value=0x%llx\n", hi2,
											hv);
									}
#undef HP
								/* the guest stack: the run holding
								 * rsp plus the one above it */
								if (c->mm != NULL) {
									unsigned long long rr =
										c->d->unowned_rsp & ~(UML_NT_PHYS_RUN_SIZE - 1);
									int ri3;

									for (ri3 = 0; ri3 < 2; ri3++) {
										unsigned long long base =
											rr + (unsigned long long)ri3 *
											UML_NT_PHYS_RUN_SIZE;
										long long off3 =
											uml_nt_vma_translate(c->mm, base, 1);
										const unsigned long long *q;
										unsigned long long i3;

										if (off3 < 0)
											continue;
										q = (const unsigned long long *)
											((char *)uml_boot.physmem_base +
											 off3);
										for (i3 = 0; i3 < UML_NT_PHYS_RUN_SIZE / 8; i3++) {
											if (q[i3] < 0x7ff000000000ull ||
											    q[i3] >= 0x800000000000ull)
												continue;
											if (hp >= 12)
												break;
											hp++;
											os_info("[host-ptr] "
												"found_in=guest-stack "
												"at=0x%llx value=0x%llx "
												"(run %d slot %llu, rsp %s)\n",
												base + i3 * 8, q[i3],
												ri3, i3,
												(base + i3 * 8) >=
												 c->d->unowned_rsp ?
												"above" : "below");
										}
									}
								}
								os_info("[host-ptr] hits=%d fatal=%d "
									"action=report %s\n", hp,
									g_hp_fatal,
									hp ? "" : "— nothing published "
									"holds the value: it was built in "
									"the guest (a computed/loaded "
									"address), not handed over");
							}
							/* S502's bracket was on the wrong door: the
							 * shell dies THROUGH this UNOWNED path, so the
							 * profile bisect must print here — the same 32
							 * ring entries, oldest first, plus the [ab] end
							 * line, right under the death. */
							if (uml_nt_exec_path_is_shell(
								    uml_nt_exec_path_get())) {
								unsigned nse =
									c->sc_total < 32 ?
									c->sc_total : 32;
								unsigned si2;

								os_info("[ab] end variant=%d "
									"exec=\"%.32s\" read0=%u "
									"prompt=%s (at the UNOWNED "
									"death)\n", uml_nt_ab_get(),
									uml_nt_exec_path_get(),
									c->con_read_n,
									uml_nt_con_prompt_seen() ?
									"yes" : "no");
								os_info("[shell-exit] pid %lu "
									"total=%u last %u (oldest first, "
									"at the UNOWNED death):\n",
									(unsigned long)c->pid,
									c->sc_total, nse);
								for (si2 = 0; si2 < nse; si2++) {
									unsigned slot =
										(c->sc_ri + 200u - nse
										 + si2) % 200u;

									os_info("[shell-exit]   "
										"nr=%llu a0=0x%llx "
										"a1=0x%llx ret=%lld "
										"rip=0x%llx\n",
										(unsigned long long)
										c->sc_ring[slot].nr,
										(unsigned long long)
										c->sc_ring[slot].a0,
										(unsigned long long)
										c->sc_ring[slot].a1,
										(long long)
										c->sc_ring[slot].ret,
										(unsigned long long)
										c->sc_ring[slot].rip);
								}
							}
						}
					}
					/* S541 (1): the round continues when the only
					 * finding was a REPORTED host pointer. The task's
					 * own death is handled by its own path. */
					if (g_hp_fatal)
						os_dump_core();
					else
						os_info("[host-ptr] action=report "
							"fatal=0 — the round continues "
							"(the task's death is its own)\n");

					/* D33b (S564): THE TASK EXITS HERE. Until this
					 * line the branch printed 376 lines of
					 * diagnostics and then `continue`d, so the
					 * kernel never ran do_exit for a stub that had
					 * died: WaitForMultipleObjects timed out every
					 * 50 ms, GetExitCodeProcess still said
					 * "not STILL_ACTIVE", and the SAME death was
					 * reported again — 10,588 times in referee
					 * 49892179473 (~133.8 ms per round) until the
					 * 1500 s bound killed the run.
					 *
					 * The "guest halted" path (rc == 1, below) already
					 * exits the task; this path is the same event and
					 * gets the same treatment. Upstream UML does it in
					 * userspace() too. The consequence is the loud one
					 * the gates assert: a dead init panics
					 * ("Attempted to kill init") instead of looping. */
					os_info("[stub-death] pid=%d code=%lu cmd=%u "
						"rip=0x%llx — the stub is gone; the task "
						"exits now (do_exit, exit %u)\n",
						mm_id->pid, (unsigned long)code,
						(unsigned)c->d->cmd,
						c->d->regs.rip,
						(unsigned)(code & 0xffu));
					do_exit((long)(code & 0xffu) << 8);
				}
				wait_tmo++;
				/* Shelley 195: under the debugger every round is
				 * slower by design — the debuggee is frozen
				 * between events — so the same second counts must
				 * not scream at a valid slow round. The report
				 * moves out to 20/60/120s on that path. */
				if (uml_nt_dbg_mode() ?
				    (wait_tmo == 20 || wait_tmo == 60 ||
				     wait_tmo == 120) :
				    (wait_tmo == 5 || wait_tmo == 15 ||
				     wait_tmo == 30)) {
					os_info("[userspace-tmo] stub pid %d "
						"wait=%us cmd=%u req=%llu "
						"done=%llu action=%u left=%d "
						"next=%d last_nr=%llu "
						"rip=0x%llx rsp=0x%llx "
						"ss_page=0x%llx\n",
						mm_id->pid, wait_tmo,
						(unsigned)c->d->cmd,
						c->d->req_seq,
						c->d->done_seq,
						(unsigned)c->d->action,
						c->plan_left,
						c->plan_next,
						c->last_nr,
						c->d->regs.rip,
						c->d->regs.rsp,
						c->d->ss_page);
				}
				continue;
			}
			if (w == 0xFFFFFFFFu /*WAIT_FAILED*/) {
				os_info("userspace: wait failed "
					"win32=%lu\n",
					nt->RtlGetLastWin32Error());
				nt->NtDelayExecution(0, &(LARGE_INTEGER){
					.QuadPart = -100000LL /*10ms*/ });
				continue;
			}
			/* Any other wait outcome: treat as the trap
			 * being ready (defensive; not reachable). */
			break;
		}
		}

		cmd = c->d->cmd;
		rc = uml_nt_pump_conn(c);
		/* M4.1 bench: one QPC timestamp per round — the delta
		 * from the previous round is the full syscall RTT and
		 * is recorded only while the bench window is open
		 * (bench.c; nothing logs here per round). */
		uml_nt_bench_sample();
		if (rc == 2) {
			/* execve conn switch: the old conn (and its d)
			 * were destroyed mid-round — no reg pull (d is
			 * gone). The loop re-reads current_mm_id(); the
			 * NEW conn bootstraps from current_pt_regs,
			 * where binfmt's start_thread wrote the entry. */
			os_info("userspace: exec conn switch → new mm "
				"pid %d\n",
				current_mm_id() ? current_mm_id()->pid :
						  -1);
			continue;
		}
		/* The INIT round carries no trap regs (d->regs is still
		 * the zeroed bootstrap state — the stub publishes INIT
		 * before its first VEH trap); pulling there would wipe
		 * the task's pt_regs with zeros. Every LATER publish
		 * (VEH syscall/fault) wrote d->regs for real. */
		if (cmd != UML_STUB_CMD_INIT)
			conn_pull_regs(regs, c->d, cmd);

		if (rc < 0) {
			printk(UM_KERN_ERR "userspace: stub protocol "
			       "error (pid %d)\n", mm_id->pid);
			os_dump_core();
		}
		if (rc == 1) {
			/* The guest exited (halt) or died (KILL): the
			 * stub is already terminated. M4.2: THIS task
			 * exits kernel-side — do_exit runs the full
			 * teardown (exit_mm → destroy_context closes
			 * the conn, exit_notify wakes a wait4 parent,
			 * the scheduler moves on). The init task dying
			 * here panics generically ("Attempted to kill
			 * init") — same loud exit-1 the gates assert.
			 * Signal-death fidelity (which signal, core
			 * dump semantics) is the M4 signals slice;
			 * the wait status carries the exit code only. */
			os_info("userspace: guest pid %d halted "
				"(exit %lu) — task exit\n",
				mm_id->pid,
				(unsigned long)c->exit_code);
			do_exit((long)(c->exit_code & 0xffu) << 8);
		}
	}
}

void new_thread(void *stack, jmp_buf *buf, void (*handler)(void))
{
	(*buf)[0].JB_IP = (unsigned long) handler;
	(*buf)[0].JB_SP = (unsigned long) stack + UM_THREAD_SIZE -
		sizeof(void *);
}

void switch_threads(jmp_buf *me, jmp_buf *you)
{
	if (UML_SETJMP(me) == 0)
		UML_LONGJMP(you, 1);
}

static jmp_buf initial_jmpbuf;

static void (*cb_proc)(void *arg);
static void *cb_arg;
static jmp_buf *cb_back;

#define INIT_JMP_NEW_THREAD 0
#define INIT_JMP_CALLBACK 1
#define INIT_JMP_HALT 2
#define INIT_JMP_REBOOT 3

int start_idle_thread(void *stack, jmp_buf *switch_buf)
{
	int n;

	/*
	 * Raw setjmp (no UML_SETJMP): this context is jumped back to
	 * from arbitrary stacks — signals state must not be restored
	 * here (same reasoning as upstream).
	 */
	n = setjmp(initial_jmpbuf);
	switch (n) {
	case INIT_JMP_NEW_THREAD:
		(*switch_buf)[0].JB_IP = (unsigned long) uml_finishsetup;
		(*switch_buf)[0].JB_SP = (unsigned long) stack +
			UM_THREAD_SIZE - sizeof(void *);
		break;
	case INIT_JMP_CALLBACK:
		(*cb_proc)(cb_arg);
		longjmp(*cb_back, 1);
		break;
	case INIT_JMP_HALT:
		kmalloc_ok = 0;
		return 0;
	case INIT_JMP_REBOOT:
		kmalloc_ok = 0;
		return 1;
	default:
		printk(UM_KERN_ERR "Bad setjmp return in %s - %d\n",
		       __func__, n);
		os_dump_core();
	}
	longjmp(*switch_buf, 1);

	/* unreachable */
	printk(UM_KERN_ERR "impossible long jump!");
	os_dump_core();
	return 0;
}

void initial_thread_cb_skas(void (*proc)(void *), void *arg)
{
	jmp_buf here;

	cb_proc = proc;
	cb_arg = arg;
	cb_back = &here;

	block_signals_trace();
	if (UML_SETJMP(&here) == 0)
		UML_LONGJMP(&initial_jmpbuf, INIT_JMP_CALLBACK);
	unblock_signals_trace();

	cb_proc = 0;
	cb_arg = 0;
	cb_back = 0;
}

void halt_skas(void)
{
	longjmp(initial_jmpbuf, INIT_JMP_HALT);
}

void reboot_skas(void)
{
	longjmp(initial_jmpbuf, INIT_JMP_REBOOT);
}
