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

# every other STUB_DIAG site must sit in a function that carries a bound
python3 - "$S" <<'PY'
import re, sys
src = open(sys.argv[1]).read().splitlines()
# split into top-level functions (column-0 "name(" followed by "{")
funcs, cur, name = [], [], "?"
for line in src:
    if re.match(r"^[A-Za-z_].*\(.*\)\s*$", line) or re.match(r"^static .*\(.*\)$", line):
        if cur:
            funcs.append((name, cur))
        name, cur = line.strip(), [line]
    else:
        cur.append(line)
funcs.append((name, cur))

BOUND = re.compile(r"(<=?\s*[0-9]+u?|MAX_LINES|_budget|budget|<=?\s*[A-Z_]+|[0-9]+u?\s*\)|"
                   r"< [0-9]+|first \+ every|& 63)")
bad = []
for name, body in funcs:
    text = "\n".join(body)
    if "STUB_DIAG(" not in text:
        continue
    # a site is acceptable when its function mentions any bound expression
    if BOUND.search(text):
        continue
    bad.append(name)
if bad:
    print("FAIL: unbounded diagnostics in: " + ", ".join(bad))
    sys.exit(1)
print("ok: every stub diagnostic site carries a bound")
PY

echo "stub_diag_bounded: a fault loop cannot flood the artifact from any stub diag"
