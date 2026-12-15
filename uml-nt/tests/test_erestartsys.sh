#!/usr/bin/env bash
# S493: -ERESTARTSYS (-512) must NEVER reach user space.
#
# 492's [wait4] caught the leak: bash polled wait4(-1, NULL, 0, 0) with a live
# child (children=1 zombies=0) and read ret=-512 in a loop — an errno that does
# not exist, from a value the kernel uses to mean "restart me". Linux's
# handle_syscall translates it (restart, or -EINTR when a handler waits); this
# port calls sys_call_table[] directly and had no return path, so the value went
# straight to the guest.
#
# Two halves: the pure decision (compiled and exercised here) and the dispatch
# actually routing every syscall through it.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
M="$HERE/../kernel/overlay/arch/um/os-Windows/erestart_model.h"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
CC="${CC:-clang}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ---- 1. the decision, as a table ----------------------------------------
cat > "$TMP/t.c" <<'EOF'
#include <stdio.h>
#include <erestart_model.h>
static int fails;
#define CHECK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
int main(void)
{
	/* anything that is not -ERESTARTSYS passes through untouched */
	CHECK(uml_nt_restart_action(0, 0, 0, 0, 4) == UML_NT_RESTART_PASS);
	CHECK(uml_nt_restart_action(-10, 1, 1, 0, 4) == UML_NT_RESTART_PASS);
	CHECK(uml_nt_restart_action(36, 0, 0, 2, 4) == UML_NT_RESTART_PASS);

	/* -ERESTARTSYS with no signal: restart, not a return */
	CHECK(uml_nt_restart_action(UML_NT_ERESTART, 0, 0, 0, 4) == UML_NT_RESTART_AGAIN);
	CHECK(uml_nt_restart_action(UML_NT_ERESTART, 0, 0, 3, 4) == UML_NT_RESTART_AGAIN);

	/* a pending signal with a handler the guest will run: -EINTR now */
	CHECK(uml_nt_restart_action(UML_NT_ERESTART, 1, 1, 0, 4) == UML_NT_RESTART_EINTR);

	/* a pending signal that the guest ignores: keep restarting (Linux's
	 * ERESTARTSYS shape — only a handler changes the answer) */
	CHECK(uml_nt_restart_action(UML_NT_ERESTART, 1, 0, 0, 4) == UML_NT_RESTART_AGAIN);

	/* the hatch: the budget is spent and it STILL says -ERESTARTSYS */
	CHECK(uml_nt_restart_action(UML_NT_ERESTART, 0, 0, 4, 4) == UML_NT_RESTART_EINTR);
	CHECK(uml_nt_restart_action(UML_NT_ERESTART, 1, 0, 9, 4) == UML_NT_RESTART_EINTR);
	if (fails) { printf("erestartsys: %d failure(s)\n", fails); return 1; }
	printf("erestartsys: -ERESTARTSYS restarts or becomes -EINTR, never a return value\n");
	return 0;
}
EOF
"$CC" -O1 -Wall -Wextra -Werror -I"$(dirname "$M")" -o "$TMP/t" "$TMP/t.c"
"$TMP/t"

# ---- 2. the dispatch actually routes EVERY syscall through the decision ---
grep -q 'erestart_model.h' "$S" || { echo "FAIL: the dispatch does not use the model"; exit 1; }
grep -q 'static unsigned long long call_vfs(' "$S" \
	|| { echo "FAIL: no wrapper on the syscall return path"; exit 1; }
BODY=$(awk '/^static unsigned long long call_vfs\(/,/^}/' "$S")
[ -n "$BODY" ] || { echo "FAIL: empty wrapper"; exit 1; }
for want in 'sys_vfs(nr, a)' 'uml_nt_restart_action' 'UML_NT_RESTART_AGAIN' \
	 'signal_pending' 'SC_EINTR' '\[restart\]'; do
	printf '%s\n' "$BODY" | grep -q "$want" \
		|| { echo "FAIL: the wrapper ignores $want"; exit 1; }
done
# the budget is bounded and the hatch is -EINTR, never -512
printf '%s\n' "$BODY" | grep -q 'restarts >= 4\|restarts < 4\|, 4)' \
	|| { echo "FAIL: the restart budget is not bounded"; exit 1; }
# NO syscall may bypass the wrapper: every sys_vfs(nr, a) in the dispatch is gone
if grep -n 'sys_vfs(nr, a)' "$S" | grep -v 'call_vfs\|^$' | grep -q 'sys_vfs(nr, a)'; then
	if grep -A3 '^static unsigned long long call_vfs' "$S" | grep -q 'sys_vfs(nr, a)'; then :; fi
	if [ "$(grep -c 'sys_vfs(nr, a)' "$S")" -ne 1 ]; then
		echo "FAIL: a syscall still bypasses the restart path ($(grep -c 'sys_vfs(nr, a)' "$S") call sites)"; exit 1
	fi
fi
[ "$(grep -c 'sys_vfs(nr, a)' "$S")" -eq 1 ] \
	|| { echo "FAIL: sys_vfs is called outside the wrapper"; exit 1; }
[ "$(grep -c 'call_vfs(c, nr, a)' "$S")" -ge 15 ] \
	|| { echo "FAIL: the dispatch does not route every syscall"; exit 1; }

# ---- 3. [restart] names the signal, so the loop can be fixed at its source --
printf '%s\n' "$BODY" | grep -q '\[restart\] pid=%d nr=%llu ret=%lld sig=%d ' \
	|| { echo "FAIL: [restart] does not name the signal"; exit 1; }
printf '%s\n' "$BODY" | grep -q 'handler=%d action=%d restarts=%d' \
	|| { echo "FAIL: [restart] does not name the action"; exit 1; }
printf '%s\n' "$BODY" | grep -q 'restart_n < 16' \
	|| { echo "FAIL: [restart] is unbounded"; exit 1; }

# ---- 4. the [fork] window opens at the exec of the shell, not only at arm ---
K="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
awk '/uml_nt_exec_path_is_shell\(g_exec_path\)/,/uml_nt_fork_watch_open\(\);/' "$K" \
	| grep -q 'uml_nt_fork_watch_open' \
	|| { echo "FAIL: the fork window does not open at stage 3"; exit 1; }

echo "erestartsys: the return path translates -ERESTARTSYS for every syscall"

# ---- 5. S494: the sig=0 contradiction is named, and a stale flag is cleared ----
awk '/^static unsigned long long call_vfs\(/,/^}/' "$S" > "$TMP/w"
grep -q 'tp=%d ' "$TMP/w" || { echo "FAIL: [restart] does not print tp"; exit 1; }
# S495 added shared0 and blocked between the two masks
grep -q 'tif_sig=%d pending0=0x%llx shared0=0x%llx' "$TMP/w" \
	|| { echo "FAIL: [restart] does not print both pending masks"; exit 1; }
grep -q 'blocked=%d fatal=%d' "$TMP/w" \
	|| { echo "FAIL: [restart] does not say whether the signal is blocked"; exit 1; }
grep -q 'TIF_SIGPENDING' "$TMP/w" || { echo "FAIL: no thread-info flag"; exit 1; }
grep -q 'fatal_signal_pending' "$TMP/w" || { echo "FAIL: no fatal check"; exit 1; }
# the stale-flag repair is guarded by an EMPTY mask (never clears a real signal)
grep -q 'uml_nt_sig_phantom(priv0, shared0)' "$TMP/w" \
	|| { echo "FAIL: the repair is not guarded by BOTH masks"; exit 1; }
grep -q 'recalc_sigpending()' "$TMP/w" \
	|| { echo "FAIL: no recalc_sigpending"; exit 1; }
echo "erestartsys: a stale TIF_SIGPENDING is named and refreshed, never a real signal"
