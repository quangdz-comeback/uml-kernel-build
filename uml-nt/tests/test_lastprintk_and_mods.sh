#!/usr/bin/env bash
# S543: the ring must be fed where the log is WRITTEN, and the caller's module
# must be named without the launcher's help.
#
# 542 proved the death is deterministic (808/809/808) and that [lastprintk] was
# EMPTY — because the ring was fed in nt_console_write while os_info emits through
# uml_nt_diag_emit. Fourth time the instrument was attached to the wrong function
# (530 selector, 535 window, 538 loop, 543 writer): the test below pins the feed
# to the emit macro itself.
#
#   [boot-arg] n=%d            the kernel says how many argv it really saw
#   [mod] %d base=0x… size=0x…  a PEB Ldr walk names the modules
#   [callers] n=… mods=%d
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
U="$HERE/../kernel/overlay/arch/um/os-Windows/util.c"

# the ring is fed inside the emit macro (the one path every log line takes)
awk '/#define DIAG_EMIT_LOGGED/,/} while \(0\)/' "$U" | grep -q 'uml_nt_lastprintk_feed' \
	|| { echo "FAIL: the ring is not fed by the log emitter"; exit 1; }

grep -q '\[boot-arg\] n=%d' "$U" || { echo "FAIL: no [boot-arg]"; exit 1; }
grep -q 'movq %%gs:0x60' "$U" || { echo "FAIL: no PEB read"; exit 1; }
grep -q 'ldr + 0x10' "$U" || { echo "FAIL: no Ldr list walk"; exit 1; }
grep -q '\[mod\] %d base=0x%llx size=0x%llx' "$U" \
	|| { echo "FAIL: modules are not named"; exit 1; }
grep -q 'mods=%d' "$U" || { echo "FAIL: [callers] does not report the module count"; exit 1; }

echo "lastprintk_and_mods: the ring is fed at the emitter, and the caller's module is named"
