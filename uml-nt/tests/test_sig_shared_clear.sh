#!/usr/bin/env bash
# S495: where does the pending signal actually live, and may its flag be cleared?
#
# 494 proved the flag is not stale-by-forgotten (`recalc_sigpending()` ran five
# times and TIF stayed set). `signal_pending()` is only the TIF bit, while
# pending0 was the THREAD's private mask — so the audit question is whether the
# bit sits in signal->shared_pending (a process-wide SIGCHLD) and whether anyone
# dequeues it. The rule below is what the code may do:
#
#   resolve  private mask first, then the SHARED one
#   repair   only when BOTH masks are empty (a real, even blocked, signal keeps
#            its flag — clearing it would lose the signal)
#   name     a bit that survives three recalcs: [sig-phantom]
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
M="$HERE/../kernel/overlay/arch/um/os-Windows/sigresolve_model.h"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
K="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
CC="${CC:-clang}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ---- 1. the decision, exercised -----------------------------------------
cat > "$TMP/t.c" <<'EOF'
#include <stdio.h>
#include <sigresolve_model.h>
static int fails;
#define CHECK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
int main(void)
{
	/* private wins when it has anything */
	CHECK(uml_nt_sig_resolve(1ull << 16, 1ull << 16) == 17);
	CHECK(uml_nt_sig_resolve(1ull << 16, 0) == 17);
	/* ... and the SHARED mask is the answer when the private one is empty —
	 * this is the case the 494 line printed as sig=0 */
	CHECK(uml_nt_sig_resolve(0, 1ull << 16) == 17);	/* SIGCHLD */
	CHECK(uml_nt_sig_resolve(0, 1ull << 27) == 28);	/* SIGWINCH */
	CHECK(uml_nt_sig_resolve(0, 0) == 0);

	/* a flag may be cleared ONLY when both masks are empty */
	CHECK(uml_nt_sig_phantom(0, 0) == 1);
	CHECK(uml_nt_sig_phantom(0, 1ull << 16) == 0);
	CHECK(uml_nt_sig_phantom(1ull << 16, 0) == 0);

	/* naming a bit that survives three recalcs */
	CHECK(uml_nt_sig_is_phantom(3, 1ull << 16, 17) == 1);
	CHECK(uml_nt_sig_is_phantom(2, 1ull << 16, 17) == 0);

	if (fails) { printf("sig_shared_clear: %d failure(s)\n", fails); return 1; }
	printf("sig_shared_clear: a shared signal is resolved, and only an empty-flag pair is repaired\n");
	return 0;
}
EOF
"$CC" -O1 -Wall -Wextra -Werror -I"$(dirname "$M")" -o "$TMP/t" "$TMP/t.c"
"$TMP/t"

# ---- 2. the kernel uses it: shared0 printed, sig resolved from both --------
grep -q 'sigresolve_model.h' "$S" || { echo "FAIL: [restart] does not use the model"; exit 1; }
W=$(awk '/^static unsigned long long call_vfs\(/,/^}/' "$S")
for want in 'shared0=' 'current->signal->shared_pending' 'uml_nt_sig_resolve' \
	 'uml_nt_sig_phantom' 'blocked=' '\[sig-phantom\]'; do
	printf '%s\n' "$W" | grep -q "$want" \
		|| { echo "FAIL: [restart] is missing $want"; exit 1; }
done
# the repair may not fire while a bit exists anywhere
printf '%s\n' "$W" | grep -q 'uml_nt_sig_phantom(priv0, shared0)' \
	|| { echo "FAIL: the repair is not guarded by BOTH masks"; exit 1; }
if printf '%s\n' "$W" | grep -q 'recalc_sigpending();' &&
   ! printf '%s\n' "$W" | grep -q 'uml_nt_sig_phantom'; then
	echo "FAIL: recalc without the guard"; exit 1
fi

# ---- 3. [child-state]: per-conn counting, and the child's own rounds ------
grep -q 'child_rounds=%llu' "$K" || { echo "FAIL: [child-state] does not print child_rounds"; exit 1; }
grep -q 'wait4_conn' "$K" || { echo "FAIL: the census is not counted per conn"; exit 1; }
# first sight fires immediately, then every 500 rounds OF THIS CONN
grep -q 'children >= 1 && zombies == 0' "$K" \
	|| { echo "FAIL: the first sight of a live child is not an event"; exit 1; }
grep -q '% 500) == 0' "$K" || { echo "FAIL: the 500-round cadence is gone"; exit 1; }
if grep -q 'g_wait4_total % 500' "$K"; then
	echo "FAIL: the census still counts the GLOBAL wait4 total"; exit 1
fi

echo "sig_shared_clear: shared0 is printed and resolved; the child census is per-conn"
