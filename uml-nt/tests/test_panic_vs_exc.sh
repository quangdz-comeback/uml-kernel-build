#!/usr/bin/env bash
# S540: PANIC or EXCEPTION — the question every round since 535 got wrong.
#
# Every round looked for an EXCEPTION_RECORD and found none (exc-first 0 lines,
# [death-fault] empty). os_dump_core is ALSO reached by an ACTIVE panic — a
# consistency check calling it directly — and then there is no record, no VEH
# entry, and the [death-map] rip is just the rip at panic time.
#
#   [panic] why=os_dump_core caller=… exc=0|1     (exc=1 only if the VEH latched)
#   [lastprintk] …  ×8                            (the sentence before the death)
#
# plus [decode] as ONE line, and a GIVE-UP after 8 unbreakable bytes.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
U="$HERE/../kernel/overlay/arch/um/os-Windows/util.c"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/scan_patch.c"
A="$HERE/../kernel/overlay/arch/um/os-Windows/start_up.c"

# 542 split the label into why=%s (panic-at-call-site vs os_dump_core)
grep -q '\[panic\] why=%s caller=%p exc=%d' "$U" \
	|| { echo "FAIL: no [panic] with exc"; exit 1; }
grep -q 'panic-at-call-site' "$U" || { echo "FAIL: no honest label"; exit 1; }
grep -q 'uml_nt_exc_seen_p' "$A" || { echo "FAIL: no exc accessor"; exit 1; }
grep -q '\[lastprintk\] %s' "$U" || { echo "FAIL: no [lastprintk]"; exit 1; }
grep -q 'uml_nt_lastprintk_feed(s, n);' "$U" \
	|| { echo "FAIL: the ring is not fed by the console writer"; exit 1; }
grep -q 'uml_nt_lastprintk_dump();' "$U" \
	|| { echo "FAIL: the ring is not dumped at panic"; exit 1; }
# the ring is 8 lines
grep -q 'g_lp.line\[g_lp.n % 8\]' "$U" || { echo "FAIL: the ring is not 8 deep"; exit 1; }

# [decode] one line, and a give-up
grep -q 'scan_snprintf(dl, sizeof(dl),' "$S" || { echo "FAIL: [decode] not one line"; exit 1; }
# 551 replaced the fatal give-up with a page-local resync
grep -q '\[sweep\] resync ' "$S" || { echo "FAIL: no resync"; exit 1; }
# 551: a page's worth of unbreakable bytes (32) before the resync
grep -q 'run_l0 >= 32' "$S" || { echo "FAIL: give-up is not 32 deep"; exit 1; }

echo "panic_vs_exc: exc=0/1 names the caller, the last 8 lines are kept, decode is one line and gives up"
