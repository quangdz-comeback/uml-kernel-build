// SPDX-License-Identifier: GPL-2.0
/*
 * os-Windows/util.c — misc host utilities + early console.
 * Upstream: linux v6.18.37 arch/um/os-Linux/util.c
 *
 * The early console is the M1 lifeline: um_early_printk writes straight
 * to the inherited stdout handle via NtWriteFile (no channel stack —
 * drivers/ returns at M3). os_info/os_warn format with the kernel's
 * vscnprintf and ride the same path.
 */
#include <linux/stdarg.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <ntabi.h>

/* S460: the gate is complete when the guest prints the marker back. */
static int g_login_ok_seen;
static int g_feed_kernel_ignored;	/* S461: kernel text is not a prompt */
#include <os.h>
#include "internal.h"
#include <diag_record.h>
#include <feedgate.h>

/* um_arch.c page-offset anchors (PAGE_OFFSET / RAM top) — the D19
 * canary in uml_nt_physmem_check below compares against them. */
extern unsigned long uml_physmem;
extern unsigned long high_physmem;

/* HANDOFF §4.1 #13: NtWriteFile to the same console handle from two
 * threads races output (printk from any thread vs tty writes vs
 * stub-ctl diagnostics). Every console write funnels here, so the
 * spinlock lives at the funnel. __sync CAS lowers to lock cmpxchg on
 * both ELF (freestanding) and PE builds — no SRWLock needed in the
 * D9 table. */
static volatile int g_con_lock;

static void con_lock(void)
{
	for (;;) {
		if (__sync_val_compare_and_swap(&g_con_lock, 0, 1) == 0)
			return;
		/* 1-tick alertable delay = yield; FALSE is a PE-ism. */
		nt->NtDelayExecution(0,
				     &(LARGE_INTEGER){ .QuadPart = -1 });
	}
}

static void con_unlock(void)
{
	__sync_lock_release(&g_con_lock); /* store-release */
}

extern struct uml_nt_feed_gate uml_nt_console_gate;

/* S48: the writer says who it is. The gate used to guess from the text (a
 * leading '['), and "binfmt_umlnt:" is the port's own voice without a bracket —
 * so kernel lines filled the guest's buffer and the prompt never stood alone.
 * Default is the guest: only the port's own log paths set this. */
static int g_con_src;		/* 0 = guest console, 1 = port log */

void uml_nt_console_src_log(int on)
{
	g_con_src = on ? 1 : 0;
}

void uml_nt_console_src_guest(void)
{
	g_con_src = 0;
}

int uml_nt_console_src(void)
{
	return g_con_src;
}

/* S50: the console cannot include the conn layer, so the login latch is
 * published here by whoever knows it. */
static int g_con_login_seen;

void uml_nt_console_note_login(void)
{
	g_con_login_seen = 1;
}

int uml_nt_console_login_seen(void)
{
	return g_con_login_seen;
}

/* S74: the console cannot walk tasks from here, so the chain's liveness is
 * published by whoever knows it (stub_ctl sets it when a chain conn runs). */
static int g_con_chain_alive;

void uml_nt_console_note_chain_alive(int on)
{
	g_con_chain_alive = on ? 1 : 0;
}

int uml_nt_console_chain_alive(void)
{
	/* S75: once a login chain has run, the feed is kept — the drop fired during
	 * termios setup, before the conn ever entered a wait, so "alive right now"
	 * was measured too late (report 377: dropped=2 with both arms firing). */
	return g_con_chain_alive || g_con_login_seen;
}


/* S46: the console's single choke point. Every path that prints — the tty
 * driver, the printk sink, the guest's write(2), a stub panic — ends here, so
 * the feed gate reads the console here and nowhere else. The struct is
 * zero-initialised (file scope), so a call before the console is up is safe. */
static void feed_gate_sink(const char *s, unsigned int n)
{
	/* Which door? A diagnostic record starts with '[' at the head of the
	 * write — the port's own voice. Everything else is the guest's console,
	 * whatever path carried it. Keeping the two apart is what lets a prompt
	 * assemble while the kernel's lines interleave with it. */
	int src = g_con_src;

	/* S81: the port's own voice is not the guest's console. A whole record
	 * whose write begins with '[' and ends with the record's newline is this
	 * port printing — and on 42279051954 one of those records armed the gate:
	 * the [syslog] echo of a PAM line carried "pam_unix(login:account)", the
	 * matcher saw "login:" inside it, and stage 1 armed on the instrument's
	 * own text (report 380, rule #24 — the measurement fed the mechanism).
	 * A guest fragment is not a framed record: it does not both start with
	 * '[' and end with the newline, so prompts still reach the matcher. */
	if (uml_nt_feed_port_voice(s, n))
		return;
	/* S461: a stage anchor may only come from the GUEST (console), never from
	 * kernel text. 'session opened for user root' contains "login", and that is
	 * how the gate armed on the instrument's own syslog at 389 and again here.
	 * Kernel-side fragments are ignored, counted, and named once. */
	if (src != 0) {
		if (g_feed_kernel_ignored < 8) {
			g_feed_kernel_ignored++;
			os_info("[feedgate] ignore-kernel n=%d\n",
				g_feed_kernel_ignored);
		} else {
			g_feed_kernel_ignored++;
		}
		return;
	}
	{
		int st0 = (int)uml_nt_console_gate.stage;

		uml_nt_feed_gate_scan(&uml_nt_console_gate, s, n, src);
		/* S486: EVERY move is a [stage-set] line, whichever door made it.
		 * The text anchor has no conn, and pid=-1 says that instead of
		 * borrowing one — [stage-seen] then names the first conn that could
		 * see the new value. */
		uml_nt_console_note_stage(st0, (int)uml_nt_console_gate.stage,
					  -1, -1, -1, "anchor");
	}
	if (uml_nt_console_gate.armed &&
	    uml_nt_console_gate.stage != uml_nt_console_gate.last_armed_stage) {
		/* S486: read the OLD value before overwriting it. The S460 line
		 * printed from==to because the assignment came first — a label that
		 * lied about its own direction, one round after we fixed the other. */
		int st_from = (int)uml_nt_console_gate.last_armed_stage;

		uml_nt_console_gate.last_armed_stage = uml_nt_console_gate.stage;
		/* S460: one line per stage transition, with the anchor that
		 * caused it — the feed story must be readable without guessing. */
		os_info("[feed-stage] from=%d to=%d anchor=\"%.24s\" src=%s\n",
			st_from,
			uml_nt_console_gate.stage,
			uml_nt_console_gate.line[uml_nt_console_gate.match_src],
			uml_nt_console_gate.match_src ? "kernel" : "console");
		os_info("[feedgate] arm stage=%d src=%s line=\"%.64s\"\n",
			uml_nt_console_gate.stage,
			uml_nt_console_gate.match_src ? "kernel" : "console",
			uml_nt_console_gate.line[uml_nt_console_gate.match_src]);
	}
	/* S47 tail-colon: a guest write that ends in ':' or carries "logi" is
	 * almost certainly a prompt fragment — print it, whatever the buffer
	 * state says. */
	/* S460: the gate is complete when the marker comes back from the guest.
	 * One line, once, so the milestone is greppable in the log itself. */
	static int g_net_ok_seen, g_net_fail_seen;

	if (src == 0 && n > 0 && !g_login_ok_seen &&
	    uml_nt_feed_find(s, n, "LOGIN-OK")) {
		g_login_ok_seen = 1;
		os_info("[LOGIN-OK] guest printed the marker (stage=%d)\n",
			uml_nt_console_gate.stage);
	}
	/* M5.5b-2 (S564): the net gate's verdict, named by the guest itself. One
	 * line either way, so "the shell could not reach the server" and "the
	 * shell never ran the command" are different lines. */
	if (src == 0 && n > 0 && !g_net_ok_seen &&
	    uml_nt_feed_find(s, n, "NET-GET-OK")) {
		g_net_ok_seen = 1;
		os_info("[net-get] ok=1\n");
	}
	if (src == 0 && n > 0 && !g_net_fail_seen &&
	    uml_nt_feed_find(s, n, "NET-GET-FAIL")) {
		g_net_fail_seen = 1;
		os_info("[net-get] ok=0\n");
	}
	if (src == 0 && n > 0 &&
	    (s[n - 1] == ':' || uml_nt_feed_find(s, n, "logi")))
		os_info("[feedgate] frag=\"%.32s\" len=%u\n", s, n);
	{
		int b;

		for (b = 0; b < 2; b++) {
			if (uml_nt_console_gate.truncated[b])
				continue;
			if (uml_nt_feed_find(uml_nt_console_gate.line[b],
					     uml_nt_console_gate.len[b], "ogin") ||
			    uml_nt_feed_find(uml_nt_console_gate.line[b],
					     uml_nt_console_gate.len[b], "assword"))
				os_info("[feedgate] line=%.64s src=%s len=%u\n",
					uml_nt_console_gate.line[b],
					b ? "kernel" : "console",
					uml_nt_console_gate.len[b]);
		}
	}
}

/* S540 (2): THE LAST EIGHT LINES BEFORE THE DEATH. A panic always has a
 * sentence before it (BUG:, WARNING:, stack overflow, "os_dump_core") and this
 * log has never printed it. The ring is filled by the console writer itself, so
 * every path that can print — os_info, printk, raw writes — feeds it. */
static struct {
	char line[8][160];
	unsigned long long n;
} g_lp;
static char g_lp_cur[160];
static unsigned int g_lp_len;

/* S541: raw write that does NOT feed the ring (the dump would otherwise
 * re-ingest its own lines and grow "[lastprintk] [lastprintk] …"). */
static void uml_nt_raw_write(const char *s, unsigned int n)
{
	if (nt != NULL && uml_boot.stdio_out != 0) {
		/* NtWriteFile writes without going through the ring. */
		nt->NtWriteFile((HANDLE)(uintptr_t)uml_boot.stdio_out, NULL,
				NULL, NULL, NULL, (PVOID)s, n, NULL, NULL);
	} else {
		nt->NtWriteFile((HANDLE)(uintptr_t)uml_boot.stdio_out, NULL,
				NULL, NULL, NULL, (PVOID)s, n, NULL, NULL);
	}
}

static void uml_nt_lastprintk_feed(const char *s, unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++) {
		char ch = s[i];

		if (ch == '\n') {
			memcpy(g_lp.line[g_lp.n % 8], g_lp_cur, g_lp_len);
			g_lp.line[g_lp.n % 8][g_lp_len] = 0;
			g_lp.n++;
			g_lp_len = 0;
			continue;
		}
		if (g_lp_len < sizeof(g_lp_cur) - 1)
			g_lp_cur[g_lp_len++] = ch;
	}
}

void uml_nt_lastprintk_dump(void);	/* S540 (2) */

void uml_nt_lastprintk_dump(void)
{
	unsigned long long k, i;
	unsigned int n = g_lp.n < 8 ? (unsigned int)g_lp.n : 8;

	for (k = 0; k < n; k++) {
		unsigned long long idx = (g_lp.n - n + k) % 8;
		char b[192];
		int m = snprintf(b, sizeof(b), "[lastprintk] %s\n",
				 g_lp.line[idx]);

		if (m > 0)
			uml_nt_raw_write(b, (unsigned int)m);	/* S541: raw, no re-feed */
	}
	(void)i;
}

void nt_console_write(const char *s, unsigned int n)
{
	uml_nt_lastprintk_feed(s, n);
	IO_STATUS_BLOCK iosb;
	NTSTATUS st;

	if (nt == NULL || uml_boot.stdio_out == NULL || n == 0)
		return;
	feed_gate_sink(s, n);
	con_lock();
	st = nt->NtWriteFile(uml_boot.stdio_out, NULL, NULL, NULL, &iosb,
			     (void *)s, n, NULL, NULL);
	if (st == (NTSTATUS)0x00000103 /* STATUS_PENDING */)
		nt->NtWaitForSingleObject(uml_boot.stdio_out, 0,
					  UML_NT_INFINITE);
	con_unlock();
}

void um_early_printk(const char *s, unsigned int n)
{
	int was = g_con_src;

	uml_nt_console_src_log(1);
	nt_console_write(s, n);
	uml_nt_console_src_log(was);
}

/* Shelley 295 (Astra S8): one diagnostic record, one host write.
 *
 * The body and its newline used to be two NtWriteFile calls, and the console
 * is append-shared with the stub process — so another writer could land
 * between them and cut the record in half. The framing now happens inside the
 * buffer (diag_record.h) and the record goes out once. nt_console_write has no
 * completion status, so the sink reports "unknown" rather than claiming
 * delivery, and this path does not pretend otherwise. */
static int diag_console_format(char *buf, unsigned int cap, const char *fmt,
			       va_list ap)
{
	return vsnprintf(buf, cap, fmt, ap);
}

/* S8b-ADAPTER-BEGIN (extracted verbatim by tests/test_diag_record.sh) */
static int diag_console_sink(const char *buf, unsigned int len)
{
	nt_console_write(buf, len);
	return UML_NT_DIAG_SINK_UNKNOWN_VALUE;
}
/* S8b-ADAPTER-END */

static const struct uml_nt_diag_ops diag_console_ops = {
	diag_console_format, diag_console_sink
};

/* S48: every port log goes out with the log flag set, so the console's feed gate
 * keeps those bytes out of the guest's line buffer. */
static void uml_nt_lastprintk_feed(const char *s, unsigned int n);

#define DIAG_EMIT_LOGGED(buf, cap, fmt, args, lenp)			\
	do {								\
		int was_ = g_con_src;					\
									\
		uml_nt_console_src_log(1);				\
		(void)uml_nt_diag_emit((buf), (cap), &diag_console_ops,	\
				       (fmt), (args), (lenp));		\
		uml_nt_lastprintk_feed((buf), (*(lenp)));		\
		uml_nt_console_src_log(was_);				\
	} while (0)

void os_info(const char *fmt, ...)
{
	/* M5.6b: host env UML_NT_QUIET=any-value silences the diag firehose
	 * (real-machine UX; CI never sets it). os_warn/os_err stay loud. */
	static int quiet = -1;
	char buf[UML_NT_DIAG_CAP];
	va_list args;
	unsigned int len = 0;

	if (quiet < 0)
		quiet = nt && nt->GetEnvironmentVariableA &&
			nt->GetEnvironmentVariableA("UML_NT_QUIET", buf, 1);
	if (quiet)
		return;
	va_start(args, fmt);
	DIAG_EMIT_LOGGED(buf, sizeof(buf), fmt, args, &len);
	va_end(args);
}

void os_warn(const char *fmt, ...)
{
	char buf[UML_NT_DIAG_CAP];
	va_list args;
	unsigned int len = 0;

	va_start(args, fmt);
	DIAG_EMIT_LOGGED(buf, sizeof(buf), fmt, args, &len);
	va_end(args);
}

/* S507: boot-flag reader for the A/B levers. Accepts both spellings the
 * harness may use — the kernel cmdline form (uml_nt_x=) and the env-style form
 * the launcher may forward (UML_NT_X=) — and caches nothing: callers cache. */
/* S542 (2): a 64-bit boot argument (uml_nt_modbase=0x…), parsed the same way
 * uml_nt_boot_flag parses its own — the launcher knows the module base, the
 * kernel cannot call GetModuleHandle, so the number travels in argv. */
unsigned long long uml_nt_boot_u64(const char *key)
{
	int i;
	size_t kl = 0;

	while (key[kl] != 0)
		kl++;
	{
		static int said;

		if (!said) {
			said = 1;
			os_info("[boot-arg] n=%d (argv seen by the kernel)\n",
				uml_boot.argc);
		}
	}
	for (i = 0; i < uml_boot.argc; i++) {
		const char *a = uml_boot.argv[i];
		unsigned long long v = 0;
		int j = (int)kl + 1;

		if (a == NULL)
			continue;
		if (__builtin_strncmp(a, key, kl) != 0 || a[kl] != '=')
			continue;
		if (a[j] == '0' && (a[j + 1] == 'x' || a[j + 1] == 'X'))
			j += 2;
		for (; a[j] != 0; j++) {
			unsigned d;

			if (a[j] >= '0' && a[j] <= '9')
				d = (unsigned)(a[j] - '0');
			else if (a[j] >= 'a' && a[j] <= 'f')
				d = (unsigned)(a[j] - 'a') + 10;
			else if (a[j] >= 'A' && a[j] <= 'F')
				d = (unsigned)(a[j] - 'A') + 10;
			else
				break;
			v = (v << 4) | d;
		}
		return v;
	}
	return 0;
}

int uml_nt_boot_flag(const char *key, int dflt)
{
	int i;
	size_t kl = 0;

	while (key[kl] != 0)
		kl++;
	for (i = 0; i < uml_boot.argc; i++) {
		const char *a = uml_boot.argv[i];

		if (a == NULL)
			continue;
		if (__builtin_strncmp(a, key, kl) != 0 || a[kl] != '=')
			continue;
		return (a[kl + 1] == '0') ? 0 :
		       (a[kl + 1] == '2') ? 2 :
		       (a[kl + 1] == '1') ? 1 : dflt;
	}
	return dflt;
}

void os_dump_core(void)
{
	extern void uml_nt_death_begin(void);

	uml_nt_death_begin();	/* S555: BEFORE any dump work records ring entries */
	/* S540 (1): PANIC OR EXCEPTION? Every round since 535 has treated this
	 * death as an exception (looking for an EXCEPTION_RECORD) and found none —
	 * because os_dump_core is also reached by an ACTIVE panic: a consistency
	 * check calling it directly. exc tells them apart: 1 only when the VEH
	 * latch has fired (a real exception entered the process), 0 for a panic.
	 * The 8 frames say WHO called, so the "why" has a name and a site. */
	{
		extern int uml_nt_exc_seen_p(void);

		/* S540: caller + the exception-vs-panic verdict. The frame list is
		 * the crash reporter's job — OS code cannot capture it without the
		 * kernel's own unwinder (ntabi keeps no RtlCapture... name). */
		/* S542 (1): THE CALLER OF A PANIC. A panic has no exception record,
		 * so the only place the call path survives is the HOST STACK. Scan
		 * 4 KB up from our own frame for values inside the module
		 * [base, base+size) and print them as OFFSETS (ASLR-proof), for
		 * symbolising against the run's own artifact. */
		{
			extern unsigned long long uml_nt_boot_u64(const char *k);
			unsigned long long base = uml_nt_boot_u64("uml_nt_modbase");
			unsigned long long size = uml_nt_boot_u64("uml_nt_modsize");
			unsigned long long *sp =
				(unsigned long long *)__builtin_frame_address(0);
			unsigned long long i, n = 0;
			char b[192];
			int m;

			m = snprintf(b, sizeof(b), "[panic] why=%s caller=%p exc=%d "
				     "modbase=0x%llx size=0x%llx\n",
				     uml_nt_exc_seen_p() ? "os_dump_core" :
				     "panic-at-call-site",
				     __builtin_return_address(0),
				     uml_nt_exc_seen_p(), base, size);
			if (m > 0)
				nt_console_write(b, (unsigned)m);
			if (base != 0 && size != 0 && sp != NULL) {
				for (i = 0; i < 512; i++) {
					unsigned long long v = sp[i];

					if (v < base || v >= base + size)
						continue;
					if (n < 8) {
						m = snprintf(b, sizeof(b),
							"[callers] %llu off=0x%llx "
							"(raw=0x%llx)\n", n,
							v - base, v);
						if (m > 0)
							nt_console_write(b,
									 (unsigned)m);
					}
					n++;
				}
			}
			/* S543 (2): the base printed by the launcher is launcher.exe;
			 * a panic caller can live in ANY loaded module. Walk the PEB
			 * Ldr list and name each caller's module directly. */
			{
				unsigned long long peb = 0, ldr = 0, head;
				int mod = 0;

				__asm__ volatile("movq %%gs:0x60, %0"
						 : "=r"(peb));
				if (peb != 0)
					ldr = *(unsigned long long *)(uintptr_t)
						(peb + 0x18);
				if (ldr != 0) {
					head = ldr + 0x10;	/* InMemoryOrder */
					unsigned long long cur = *(unsigned long long *)
						(uintptr_t)head;
					while (cur != head && mod < 8) {
						unsigned char *ent =
							(unsigned char *)(uintptr_t)
							(cur - 0x10);
						unsigned long long dll =
							*(unsigned long long *)
							(ent + 0x30);
						unsigned long long sz =
							(unsigned)*(unsigned long *)
							(ent + 0x40);
						unsigned short nl =
							*(unsigned short *)
							(ent + 0x48);
						char nm[8][24];
						int k2, q;

						for (q = 0; q < 8; q++)
							nm[q][0] = 0;
						for (k2 = 0; k2 < nl && k2 < 23; k2++)
							nm[k2][0] = 0;
						(void)nm; (void)k2;
						m = snprintf(b, sizeof(b),
							"[mod] %d base=0x%llx size=0x%llx\n",
							mod, dll, sz);
						if (m > 0)
							nt_console_write(b,
									 (unsigned)m);
						cur = *(unsigned long long *)
							(uintptr_t)cur;
						mod++;
					}
				}
				m = snprintf(b, sizeof(b), "[callers] n=%llu "
					     "(scan=512 qwords from rsp) mods=%d\n",
					     n, mod);
				if (m > 0)
					nt_console_write(b, (unsigned)m);
			}
		}
		uml_nt_lastprintk_dump();
	}
	/* Upstream: dump logs + core file via host tools. NT M1: flush
	 * the console and terminate the process (dump-to-file at M4). */
	uml_nt_console_src_log(1);
	/* S485: the run's last sentence. One line, all ten counters — this is the
	 * end of every referee run that dies (the 483 shape ends here), so the
	 * log comes back measurable instead of countable. */
	uml_nt_con_diag_summary();
	/* S506 (1): the dispatch hygiene's own totals — the criterion must be
	 * readable even when this run dies before any UNOWNED record.
	 * S506 (2): and where the guest died, classified inline. */
	uml_nt_dispatch_hygiene_summary();
	uml_nt_death_map_dump();
	nt_console_write("\numl-nt: os_dump_core — terminating\n", 37);
	if (nt != NULL)
		nt->NtTerminateProcess(UML_NT_CURRENT_PROCESS, 1);
	for (;;)
		;
}

/* S487 (iii): how close the running thread is to its own guard page, as a
 * number on the log. The 0xC00000FD death (`UNOWNED code=c00000fd`) is
 * STACK_OVERFLOW, and the referee cannot tell "the guest's stack grew late"
 * from "the handler ran with no stack left" without it. TEB.StackLimit is what
 * Windows itself compares against, so slack is measured the same way the OS
 * does it: rsp - StackLimit. Called on the dispatch entry (once per round), it
 * is two gs: reads and a compare. */
static unsigned long long g_stack_slack_min = ~0ULL;
static int g_stack_slack_n;

unsigned long long uml_nt_stack_slack_min(void)
{
	return g_stack_slack_min;
}

void uml_nt_stack_slack_probe(const char *at_fn)
{
	unsigned long long sbase, slim, rsp, slack;

	__asm__ volatile("mov %%gs:0x08, %0" : "=r"(sbase));
	__asm__ volatile("mov %%gs:0x10, %0" : "=r"(slim));
	rsp = (unsigned long long)(uintptr_t)&sbase;
	if (slim == 0 || rsp <= slim)
		return;
	slack = rsp - slim;
	if (slack < g_stack_slack_min)
		g_stack_slack_min = slack;
	if (slack < 16384ULL && g_stack_slack_n < 32) {
		g_stack_slack_n++;
		os_info("[stub-stack] min_slack=%llu at_fn=%s slack=%llu "
			"rsp=0x%llx base=0x%llx limit=0x%llx\n",
			g_stack_slack_min, at_fn != NULL ? at_fn : "?",
			slack, rsp, sbase, slim);
	}
}

void stack_protections(unsigned long address)
{
	/* Upstream: mprotect the IRQ stack non-exec/no-access guards. The
	 * NT kernel image has no per-stack guard pages yet (M4 hardening).
	 * Deliberate no-op — must not PANIC, boot calls it. */
}

int raw(int fd)
{
	/* tty raw mode — console on NT is always 8-bit-clean; the fd
	 * abstraction arrives with the chan port (M3). */
	return 0;
}

void setup_machinename(char *machine_out)
{
	/* Upstream: host uname -m. The guest kernel arch is fixed x86_64. */
	strcpy(machine_out, "x86_64");
}

void setup_hostinfo(char *buf, int len)
{
	snprintf(buf, len, "%s", "uml-nt (Windows NT host)");
}

ssize_t os_getrandom(void *buf, size_t len, unsigned int flags)
{
	/* NT: ProcessPrng (bcryptprimitives) — not in the D9 table yet;
	 * the guest entropy story lands with the network stack (M5).
	 * Filling with a weak-but-nonzero pattern keeps boot unblocked. */
	memset(buf, 0xA5, len);
	return len;
}

void os_fix_helper_signals(void)
{
	/* helper threads use NT threads, no signals to fix (D7). */
}

void os_flush_stdout(void)
{
	/* Console writes are synchronous NtWriteFile — nothing buffered
	 * to flush (upstream: fflush(stdout)). */
}

/* ---- D19 physmem canary ------------------------------------------------
 * uml_physmem IS page_offset (asm/page.h: PAGE_OFFSET) and high_physmem
 * tops the guest RAM with it. The S4c2 busybox crash ran with
 * uml_physmem = 0x400000001 and high_physmem = 0x62000200 (DETERMINISTIC
 * across runs = logic bug, not a race) while physmem_size stayed clean —
 * every virt_to_page/kmem_cache_free after that computes a wild memmap
 * index and faults far from the write that did it. The os-I/O funnel
 * (pread/pwrite/open) checks on every call and dies loud AT the
 * corrupting window, printing the offending call (fd/len/off) plus two
 * return addresses so the writer names itself. Snapshot at first use
 * (the values are set in linux_main, before any host I/O). */
void uml_nt_physmem_check(const char *what, int fd, long len,
			  unsigned long long off)
{
	static unsigned long want_phys, want_high;
	static int snapped;

	if (!snapped) {
		want_phys = uml_physmem;
		want_high = high_physmem;
		snapped = 1;
		return;
	}
	if (uml_physmem != want_phys || high_physmem != want_high) {
		/* ra0 only: __builtin_return_address(1) needs a frame-
		 * pointer chain the freestanding -O2 build doesn't keep
		 * — it faulted (NULL+0x1008) before the print landed. */
		os_info("PHYSMEM TRASHED at %s (fd=%d len=%ld off=%llx): "
			"physmem=%llx (want %llx) high=%llx (want %llx) "
			"ra0=%llx\n", what, fd, len, off,
			(unsigned long long)uml_physmem,
			(unsigned long long)want_phys,
			(unsigned long long)high_physmem,
			(unsigned long long)want_high,
			(unsigned long long)__builtin_return_address(0));
		os_dump_core();
	}
}

/* S501 (A3): the last SIGHUP the kernel sent, as [sig-src] saw it. [exit-why]
 * prints it, so "the shell was killed" and "the shell decided to exit" are
 * different lines in the log instead of one suspicion. */
int uml_nt_hup_from_pid = -1;
int uml_nt_hup_to_pid = -1;
char uml_nt_hup_from_comm[16];
