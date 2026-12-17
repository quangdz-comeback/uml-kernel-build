#!/usr/bin/env bash
# S496: a console has no job control — the SIGTTIN must not be GENERATED, and a
# default-ignore/continue signal must never be left pending forever.
#
# 495 named the bit: SIGTTIN (21), handler=0, blocked=0, in shared_pending,
# surviving three recalcs. Its default action is STOP, so the login chain stops
# being a chain: the shell's child (healthy, 165 rounds) is never reaped and every
# blocking syscall answers -ERESTARTSYS.
#
# The signal comes from n_tty's job_control(): upstream exempts /dev/console by
# testing the redirected write_iter, which a real TTY_DRIVER_TYPE_CONSOLE port
# never matches. So the fix is a source patch (the same exemption, for the driver
# class) — not a return-path swallow, which would only hide the next phantom.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
P="$HERE/../kernel/patches/0021-um-console-class-has-no-job-control.patch"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
S="$O/skas/syscall.c"
CC="${CC:-clang}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ---- 1. the source fix: no job control for a CONSOLE-typed driver ----------
[ -f "$P" ] || { echo "FAIL: no console job-control patch"; exit 1; }
grep -q 'drivers/tty/n_tty.c' "$P" || { echo "FAIL: the patch does not touch n_tty"; exit 1; }
grep -q 'TTY_DRIVER_TYPE_CONSOLE' "$P" \
	|| { echo "FAIL: the exemption is not by driver class"; exit 1; }
grep -q 'return 0;' "$P" || { echo "FAIL: the exemption does not return early"; exit 1; }
# it must sit BEFORE the __tty_check_change call (the place the signal is born)
awk '/@@/{p=1} p' "$P" | awk '/__tty_check_change/{c=NR} /TTY_DRIVER_TYPE_CONSOLE/{t=NR} END{exit !(t && c && t<c)}' \
	|| { echo "FAIL: the exemption is after the check"; exit 1; }
# and it is a patch, applied by the tree builder like every other one
[ -f "$HERE/../kernel/apply.sh" ] || { echo "FAIL: no apply.sh"; exit 1; }
# S559 moved the series behind $SERIES (so a toy series can be driven through the
# same script): the contract is that apply.sh walks the series *.patch files, not
# that the path is written literally.
apply=$(cat "$HERE/../kernel/apply.sh")
# shellcheck disable=SC2016  # the pattern is literal text inside the script
case "$apply" in *'"$SERIES"/*.patch'*|*patches/\*.patch*) ;; *)
	echo "FAIL: patches are not applied"; exit 1;; esac
# and the fix itself must be in the series it walks
ls "$HERE"/../kernel/patches/*.patch >/dev/null 2>&1 \
	|| { echo "FAIL: no patch series"; exit 1; }

# ---- 2. the model: which default actions need no handler ------------------
cat > "$TMP/t.c" <<'EOF'
#include <stdio.h>
#include <sigresolve_model.h>
static int fails;
#define CHECK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
int main(void)
{
	/* default IGNORE / CONTINUE: no handler will ever run them */
	CHECK(uml_nt_sig_default_ign_or_cont(17) == 1);	/* SIGCHLD */
	CHECK(uml_nt_sig_default_ign_or_cont(23) == 1);	/* SIGURG */
	CHECK(uml_nt_sig_default_ign_or_cont(28) == 1);	/* SIGWINCH */
	CHECK(uml_nt_sig_default_ign_or_cont(18) == 1);	/* SIGCONT */
	/* default STOP / TERMINATE / CORE: NOT ours to drop — SIGTTIN must not be
	 * generated at all (kill/reap and the source patch are different repairs) */
	CHECK(uml_nt_sig_default_ign_or_cont(21) == 0);	/* SIGTTIN */
	CHECK(uml_nt_sig_default_ign_or_cont(15) == 0);	/* SIGTERM */
	CHECK(uml_nt_sig_default_ign_or_cont(11) == 0);	/* SIGSEGV */
	if (fails) { printf("console_no_sigttin: %d failure(s)\n", fails); return 1; }
	printf("console_no_sigttin: only ignore/continue defaults may be dropped\n");
	return 0;
}
EOF
"$CC" -O1 -Wall -Wextra -Werror -I"$O" -o "$TMP/t" "$TMP/t.c"
"$TMP/t"

# ---- 3. the safety net in the return path --------------------------------
W=$(awk '/^static unsigned long long call_vfs\(/,/^}/' "$S")
printf '%s\n' "$W" | grep -q '\[sig-drop\]' || { echo "FAIL: no [sig-drop]"; exit 1; }
printf '%s\n' "$W" | grep -q 'uml_nt_sig_default_ign_or_cont(sig)' \
	|| { echo "FAIL: the drop is not limited to ignore/continue"; exit 1; }
# the drop dequeues BOTH masks and recalculates
printf '%s\n' "$W" | grep -q 'sigdelset(&current->pending.signal, sig)' \
	|| { echo "FAIL: the private bit is not dequeued"; exit 1; }
printf '%s\n' "$W" | grep -q 'shared_pending.signal, sig)' \
	|| { echo "FAIL: the shared bit is not dequeued"; exit 1; }
printf '%s\n' "$W" | grep -q 'recalc_sigpending();' \
	|| { echo "FAIL: the flag is not recalculated after the drop"; exit 1; }
# and a REAL pending signal with no handler is named, not silently retried
printf '%s\n' "$W" | grep -q '\[sig-check\] pid=%d nr=%llu ' \
	|| { echo "FAIL: no [sig-check]"; exit 1; }
printf '%s\n' "$W" | grep -q '"pending=0x%llx shared=0x%llx "' \
	|| { echo "FAIL: [sig-check] does not print both masks"; exit 1; }
printf '%s\n' "$W" | grep -q 'delivered=0 sig=%d' \
	|| { echo "FAIL: [sig-check] does not say the signal was not delivered"; exit 1; }
printf '%s\n' "$W" | grep -q 'sig_stuck=%lu' || { echo "FAIL: no sig_stuck counter"; exit 1; }
printf '%s\n' "$W" | grep -q '!uml_nt_sig_default_ign_or_cont(sig)' \
	|| { echo "FAIL: [sig-check] does not exclude the droppable class"; exit 1; }

# ---- 4. SIGTTIN specifically is never swallowed -------------------------
# the drop may not name SIGTTIN as droppable anywhere
if grep -n 'sig == 21\|SIGTTIN' "$S" | grep -q 'sigdelset\|sig-drop'; then
	echo "FAIL: SIGTTIN is being swallowed instead of not generated"; exit 1
fi

echo "console_no_sigttin: the console never generates it, and only ignore/continue bits are dropped"
