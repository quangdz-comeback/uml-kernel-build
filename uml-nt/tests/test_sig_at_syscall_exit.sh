#!/usr/bin/env bash
# S497: the TIF WORK LOOP at the return to guest space.
#
# 496 measured a SIGTTIN (default action STOP, no handler, not blocked) sitting in
# signal->shared_pending for the whole life of /bin/login: every blocking syscall
# answered -ERESTARTSYS -> -EINTR, and the bit survived every recalc. Upstream
# cannot show that shape: exit_to_user_mode_loop() runs the thread's TIF work mask
# on EVERY return to user space, and do_signal() DEQUEUES the signal before it
# acts on it — a default-STOP signal stops the task and leaves no bit behind.
#
# This port has the loop (interrupt_end(), called from uml_nt_signal_check), but it
# was reachable only at the tail of a real trap round AND only when that round left
# no plan op unissued. For the login chain the stack window re-arms a two-op plan on
# essentially every syscall round, so "plan_left == 0" after the service is the
# exception: the loop never ran, and the bit was never dequeued.
#
# What the test pins:
#   1. the RULE, as a model: work is wanted iff the thread's TIF work mask is set —
#      plan bookkeeping may decide WHERE the loop runs, never WHETHER;
#   2. the CODE: a work point that the op stream cannot starve, at the top of a real
#      trap round whose previous plan is drained, BEFORE the trap is served;
#   3. the trap is not lost by that early delivery (the frame records the trap rip,
#      no +2, so sigreturn re-executes the call);
#   4. the evidence: [sig-exit] says what ran, [tty-jc] says whether patch 0021's
#      exemption is alive, [sig-src] says who sends SIGTTIN;
#   5. NO LOOSENING: SIGTTIN's default action is STOP, so the drop rule keeps
#      ignoring it — [sig-drop] still refuses it.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
M="$O/sigexit_model.h"
S="$O/skas/syscall.c"
P="$O/skas/process.c"
C="$O/skas/stub_ctl.c"
H="$O/include/syscall.h"
P21="$HERE/../kernel/patches/0021-um-console-class-has-no-job-control.patch"
P22="$HERE/../kernel/patches/0022-um-name-the-sigttin-sender.patch"
CC="${CC:-clang}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ---- 1. the rule ---------------------------------------------------------
[ -f "$M" ] || { echo "FAIL: no sigexit model (the work-loop rule is not pinned)"; exit 1; }
cat > "$TMP/t.c" <<'EOF'
#include <stdio.h>
#include <sigexit_model.h>
#include <sigresolve_model.h>	/* uml_nt_sig_default_ign_or_cont: the drop class */
static int fails;
#define CHECK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
int main(void)
{
	/* work is wanted exactly when the thread has work — never because the
	 * kernel's view stream happens to be busy */
	CHECK(uml_nt_exit_work_wanted(UML_NT_WE_SIGPENDING) == 1);
	CHECK(uml_nt_exit_work_wanted(UML_NT_WE_NOTIFY) == 1);
	CHECK(uml_nt_exit_work_wanted(UML_NT_WE_RESCHED) == 1);
	CHECK(uml_nt_exit_work_wanted(0) == 0);

	/* the OLD rule: "the plan must be empty" — a pending signal with ops in
	 * flight was left pending. That is the starvation 495/496 measured. */
	CHECK(uml_nt_exit_work_allowed(UML_NT_WE_SIGPENDING, 1) == 1);
	CHECK(uml_nt_exit_work_allowed(UML_NT_WE_SIGPENDING, 2) == 1);
	CHECK(uml_nt_exit_work_allowed(0, 1) == 0);

	/* the pre-service point is a TIMING choice (a drained plan, so the
	 * sigframe's fixups are the round's single op) — and it applies to a
	 * real trap only */
	CHECK(uml_nt_exit_work_point_ok(1, 0) == 1);
	CHECK(uml_nt_exit_work_point_ok(1, 1) == 0);
	CHECK(uml_nt_exit_work_point_ok(0, 0) == 0);

	/* a default-STOP signal is DEQUEUED by the loop: the bit is gone before
	 * the action runs, so it can never be handed to the next blocking
	 * syscall again (and never left as a phantom) */
	CHECK(uml_nt_exit_sig_dequeued(1, 0) == 1);
	CHECK(uml_nt_exit_sig_dequeued(0, 0) == 0);
	CHECK(uml_nt_exit_sig_dequeued(1, 1) == 0);

	/* SIGTTIN's default action is STOP: it may NEVER be in the droppable
	 * (ignore/continue) class — the fix is not "swallow it" */
	CHECK(uml_nt_sig_default_ign_or_cont(21) == 0);	/* SIGTTIN */
	CHECK(uml_nt_sig_default_ign_or_cont(17) == 1);	/* SIGCHLD  */
	if (fails) { printf("sig_at_syscall_exit: %d failure(s)\n", fails); return 1; }
	printf("sig_at_syscall_exit: the work loop is gated by the thread, not by the plan\n");
	return 0;
}
EOF
"$CC" -O1 -Wall -Wextra -Werror -I"$O" -o "$TMP/t" "$TMP/t.c"
"$TMP/t"

# ---- 2. the code: a work point the op stream cannot starve ----------------
[ -f "$H" ] || { echo "FAIL: no syscall.h"; exit 1; }
grep -q 'int uml_nt_signal_check_pre(struct uml_nt_stub_conn \*c);' "$H" \
	|| { echo "FAIL: the pre-service work point is not declared"; exit 1; }
grep -q 'uml_nt_signal_check_pre(struct uml_nt_stub_conn \*c)' "$P" \
	|| { echo "FAIL: the pre-service work point is not implemented"; exit 1; }

BODY=$(awk '/^int uml_nt_pump_conn\(/,/^}/' "$C")
[ -n "$BODY" ] || { echo "FAIL: empty pump"; exit 1; }
printf '%s\n' "$BODY" | grep -q 'uml_nt_signal_check_pre(c)' \
	|| { echo "FAIL: the pump has no pre-service work point"; exit 1; }
# it fires on a real trap with a DRAINED plan (timing), for a task-backed conn
printf '%s\n' "$BODY" | grep -q 'c->plan_left == 0' \
	|| { echo "FAIL: the pre-service point does not require a drained plan"; exit 1; }
printf '%s\n' "$BODY" | grep -q 'uml_nt_sig_work_flags() != 0' \
	|| { echo "FAIL: the pre-service point does not look at the thread's work mask"; exit 1; }
# ... and it comes BEFORE the trap is served
PRE=$(printf '%s\n' "$BODY" | grep -n 'uml_nt_signal_check_pre(c)' | head -1 | cut -d: -f1)
SRV=$(printf '%s\n' "$BODY" | grep -n 'rc = serve_conn(c)' | head -1 | cut -d: -f1)
[ -n "$PRE" ] && [ -n "$SRV" ] && [ "$PRE" -lt "$SRV" ] \
	|| { echo "FAIL: the work point does not precede the service ($PRE/$SRV)"; exit 1; }
# a delivered signal means the trap is NOT served this round
printf '%s\n' "$BODY" | grep -q 'work_pre' \
	|| { echo "FAIL: no delivery flag skipping the service"; exit 1; }

# ---- 3. the trap survives the early delivery -----------------------------
# The pre-service pull must be the trap state itself (no +2): sigreturn then
# re-executes the syscall. The post-service pull keeps the +2.
awk '/^static int signal_check_common\(/,/^}/' "$P" > "$TMP/pre.c"
[ -s "$TMP/pre.c" ] || { echo "FAIL: no signal check body"; exit 1; }
grep -q 'conn_pull_regs(regs, d, d->cmd);' "$TMP/pre.c" \
	|| { echo "FAIL: the pre-service delivery does not take the trap state"; exit 1; }
# the pre-service wrapper is the unserved form, and it must not advance rip
awk '/^int uml_nt_signal_check_pre\(/,/^}/' "$P" | grep -q 'signal_check_common(c, 0)' \
	|| { echo "FAIL: the pre-service point is not the unserved form"; exit 1; }
if sed -n '/if (!served) {/,/} else if/p' "$TMP/pre.c" > "$TMP/unserved.c" &&
   ! [ -s "$TMP/unserved.c" ]; then
	echo "FAIL: no unserved branch in the delivery point"; exit 1
fi
grep -q 'REGS_AX(regs->gp) = d->regs.rax;' "$TMP/unserved.c" \
	|| { echo "FAIL: the unserved branch does not keep the syscall number in ax"; exit 1; }
if grep -q 'uml_nt_sync_trap_regs' "$TMP/unserved.c"; then
	echo "FAIL: the pre-service delivery advances rip (+2) — the syscall would be skipped"; exit 1
fi
# and the syscall number is preserved (ax is the nr, not a return value)
grep -q 'REGS_AX(regs->gp) = d->regs.rax;' "$P" \
	|| { echo "FAIL: the pre-service pull loses the syscall number"; exit 1; }

# ---- 4. the evidence -----------------------------------------------------
grep -q '\[sig-exit\]' "$P" || { echo "FAIL: no [sig-exit] evidence line"; exit 1; }
grep -q 'dequeued=' "$P" || { echo "FAIL: [sig-exit] does not say the bit was dequeued"; exit 1; }
grep -q '\[tty-jc\]' "$P21" || { echo "FAIL: patch 0021 has no [tty-jc] proof of life"; exit 1; }
grep -q 'exempt=1' "$P21" || { echo "FAIL: [tty-jc] does not report the live exemption"; exit 1; }
grep -q 'exempt=0' "$P21" || { echo "FAIL: [tty-jc] cannot report a DEAD exemption"; exit 1; }
grep -q '\[sig-src\]' "$P22" || { echo "FAIL: patch 0022 does not name the SIGTTIN sender"; exit 1; }
grep -q 'sigsrc_n < 8' "$P22" || { echo "FAIL: [sig-src] is not budgeted to eight"; exit 1; }

# ---- 5. no loosening: SIGTTIN stays out of the drop rule -----------------
W=$(awk '/^static unsigned long long call_vfs\(/,/^}/' "$S")
printf '%s\n' "$W" | grep -q 'uml_nt_sig_default_ign_or_cont(sig)' \
	|| { echo "FAIL: the drop rule is not limit-checked"; exit 1; }
printf '%s\n' "$W" | grep -q '\[sig-check\]' || { echo "FAIL: [sig-check] was removed"; exit 1; }
printf '%s\n' "$W" | grep -q '\[sig-drop\]' || { echo "FAIL: [sig-drop] was removed"; exit 1; }
if printf '%s\n' "$W" | grep -q 'sig == 21\|SIGTTIN'; then
	echo "FAIL: SIGTTIN is named in the return path — the fix is delivery, not a swallow"; exit 1
fi

echo "sig_at_syscall_exit: the work loop runs on the return to guest, and a default-STOP signal is dequeued"
