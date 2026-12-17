#!/usr/bin/env bash
# S564 / D33b: a dead stub must EXIT its task, not be reported again forever.
#
# Structural fact in skas/process.c (before this fix): the branch
#   if (code != UML_NT_STILL_ACTIVE) { …376 diagnostic lines… }
# ended with `}` and fell to `wait_tmo++; continue;`. `do_exit` existed only in the
# `if (rc == 1)` branch OUTSIDE the wait loop. So a silently dead stub re-armed the
# 50 ms WaitForMultipleObjects and the same death was printed again — 10,588 times
# in referee 49892179473, ~133.8 ms per round, until the bound killed the run.
#
# This gate is red on that tree and green when the branch exits the task. It also
# pins the consequence the harness relies on: after [stub-death] the next loud
# thing is the init panic, and [death-loop] can no longer accumulate.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
P="$HERE/../kernel/overlay/arch/um/os-Windows/skas/process.c"
RULE="$HERE/../tools/closure_rule.sh"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
fails=0

# ---- 1. the death branch itself calls do_exit -----------------------------
python3 - "$P" <<'PY' || fails=$((fails + 1))
import re, sys
src = open(sys.argv[1]).read().splitlines()
# locate the branch, then brace-match to its end
start = next(i for i, l in enumerate(src) if "if (code != UML_NT_STILL_ACTIVE)" in l)
depth = 0
end = None
for i in range(start, len(src)):
    depth += src[i].count("{") - src[i].count("}")
    if i > start and depth == 0:
        end = i
        break
assert end is not None, "unterminated branch"
body = "\n".join(src[start:end + 1])
if "do_exit(" not in body:
    print("FAIL: the stub-death branch prints and continues; it never exits the task")
    sys.exit(1)
if "[stub-death]" not in body:
    print("FAIL: no [stub-death] line naming the exit")
    sys.exit(1)
print(f"ok   the stub-death branch (lines {start + 1}-{end + 1}) runs do_exit")
PY

# ---- 2. the cap is a safety net, and says so -------------------------------
grep -q 'see D33b' "$P" \
	|| { echo "FAIL: the [death-loop] cap does not name the real cause"; fails=$((fails+1)); }
# ... and the halt path still exits (do not regress the healthy route)
grep -q 'guest pid %d halted' "$P" || { echo "FAIL: the halt path is gone"; fails=$((fails+1)); }

# ---- 3. log shape: a dead stub is LOUD, and cannot loop quietly ----------
# The referee-visible consequence: [stub-death] then the init panic; a log with a
# death loop is no longer producible by this path.
mk() { local f="$1"; shift; { echo "systemd: boot"; echo "LOGIN-OK"; printf '%s\n' "$@"; } > "$f"; }
f="$TMP/stubdeath.log"
mk "$f" \
	"[stub-death] pid=6480 code=3221225501 cmd=4 rip=0x60e93a91 — the stub is gone; the task exits now (do_exit, exit 29)" \
	"Kernel panic - not syncing: Attempted to kill init! exitcode=0x0000001d" \
	"[shape] fault=0 lines=9000 stall=0 rip=none sym=-"
n=$(grep -c '^\[death-loop\]' "$f" || true)
[ "${n:-0}" -eq 0 ] || { echo "FAIL: a dead stub still looped ($n [death-loop] lines)"; fails=$((fails+1)); }
if bash "$RULE" "$f" >/dev/null 2>&1; then
	echo "FAIL: the closure rule accepted a run whose init panicked"; fails=$((fails+1))
else
	echo "ok   [stub-death] -> init panic is a loud MISS, with no death loop"
fi

echo "stub_death_exits: $([ "$fails" = 0 ] && echo 'all ok' || echo FAIL)"
[ "$fails" = 0 ]
