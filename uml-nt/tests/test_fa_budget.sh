#!/usr/bin/env bash
# S561: fault_forensics must be BUDGETED, and the budget must be behaviour.
#
# The referee artifact (49851961778) was 2.0 GB: 15,251,433 copies of one
# "[fault-addr]" line. An instrument with no cap is a bug of its own.
#
#   1  the policy is testable on the host (tests/test_fa_budget.c drives the very
#      decide() the stub calls) — not a constant that merely exists;
#   2  the stub USES it before formatting ([fault-addr] is emitted only for
#      FA_PRINT/FA_DISTINCT, one exhaustion line, totals at exit);
#   3  no unbounded per-event [fault-addr] STUB_DIAG remains.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="$HERE/../stub/stub.c"
H="$HERE/../stub/fa_budget.h"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
CC="${CC:-clang}"

[ -f "$H" ] || { echo "FAIL: no fa_budget.h (no budget exists)"; exit 1; }
"$CC" -O1 -Wall -Wextra -Werror -I"$HERE/../stub" \
	-o "$TMP/t" "$HERE/test_fa_budget.c"
"$TMP/t" > "$TMP/out" || { cat "$TMP/out"; echo "FAIL: behaviour"; exit 1; }
grep -q '# all ok' "$TMP/out" || { cat "$TMP/out"; exit 1; }

# the stub consults the budget BEFORE it formats
grep -q 'fa_budget_decide' "$S" || { echo "FAIL: stub does not consult the budget"; exit 1; }
grep -q 'fa_budget_init' "$S" || { echo "FAIL: stub never initialises the budget"; exit 1; }
grep -q 'FA_EXHAUSTED' "$S" || { echo "FAIL: no exhaustion branch in the stub"; exit 1; }
grep -q 'FA_PRINT' "$S" || { echo "FAIL: the within-budget branch is missing"; exit 1; }
# the exit line exists (totals survive an external kill via the last line)
grep -q '\[fault-addr\] total printed=' "$S" || { echo "FAIL: no totals line"; exit 1; }
# and the [fault-addr] STUB_DIAG sits inside the decided branch (not at function top)
awk '/static void fault_forensics/{f=1}
     f && /fa_budget_decide\(/{d=1}
     f && /\[fault-addr\] pid/{p=1}
     f && /^\}/{exit !(d && p)}' "$S" \
	|| { echo "FAIL: [fault-addr] is printed without consulting the budget"; exit 1; }

echo "fa_budget: one fault loop can no longer flood a referee artifact"
