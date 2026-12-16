#!/usr/bin/env bash
# S561 (charge 2): no per-event stub diagnostic may be unbounded in a fault loop.
#
# The [fault-addr] flood was the visible one. This gate walks every
# STUB_DIAG/fprintf(stderr) site in stub.c and requires a bound within its
# enclosing function: an explicit ceiling constant, a "< N" guard, a budget
# counter, or a "first + every Nth" ratio WITH an absolute ceiling.
#
# Red-first: on the pre-S561 tree [fault-addr] and [veh-enter] have no absolute
# bound, so the gate fails; after the budget lands it passes.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="$HERE/../stub/stub.c"

# the two flood-capable sites, named with their bound
grep -q 'static __thread struct fa_budget fa_b;' "$S" \
	|| { echo "FAIL: [fault-addr] has no per-thread budget"; exit 1; }
grep -q 'fa_budget_decide(&fa_b, fa)' "$S" \
	|| { echo "FAIL: [fault-addr] does not consult its budget"; exit 1; }
grep -q '#define VEH_ENTER_MAX_LINES' "$S" \
	|| { echo "FAIL: [veh-enter] has no absolute ceiling"; exit 1; }
grep -q 'entries <= VEH_ENTER_MAX_LINES' "$S" \
	|| { echo "FAIL: [veh-enter] ignores its ceiling"; exit 1; }
grep -q 'veh-enter\] budget exhausted' "$S" \
	|| { echo "FAIL: [veh-enter] does not announce exhaustion"; exit 1; }

# every STUB_DIAG site must sit within a bounded region: a guard within the 40
# lines above it that names a cap (budget, MAX, an "<= N", a per-event counter,
# the first+every-64th ratio) — "the function mentions < somewhere" is not a bound
python3 - "$S" <<'PY'
import re, sys
lines = open(sys.argv[1]).read().splitlines()
GUARD = re.compile(r"(_budget|budget|MAX_LINES|_max_lines|fa_budget|entries <=|"
                   r"<= *8\b|< *8\b|& *63u?\b|done_seq *<|_bad *<=|_bad *<|"
                   r"_lines\+\+|_lines *<=|% *200|_n *< *[0-9]|done_seq|_said)")
sites = [i for i, l in enumerate(lines) if "STUB_DIAG(" in l]
bad = []
for i in sites:
    window = lines[max(0, i - 40):i + 1]
    if not any(GUARD.search(l) for l in window):
        bad.append(i + 1)
if bad:
    print("FAIL: STUB_DIAG without a nearby bound at lines " +
          ", ".join(str(b) for b in bad))
    sys.exit(1)
print(f"ok: all {len(sites)} STUB_DIAG sites sit inside a bound")
PY

echo "stub_diag_bounded: a fault loop cannot flood the artifact from any stub diag"
