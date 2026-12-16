#!/usr/bin/env bash
# S534: two walls measured in 533's 29,713-line log.
#
# (2) "stub: dump written … n=738" — the self-minidump watchdog wrote 738
#     snapshots in one life. The ring is for reading a death nearby, not for
#     filling a disk: eight per life, then ONE "[dump] ring full, stopping" and
#     silence. It must not dump inside a loop.
#
# (3) "console: stdin status c000014b (class=fatal)" then "stdin reader stopped"
#     — STATUS_PIPE_BROKEN is EOF-FOR-NOW, not death. 0024 taught the console
#     never to EOF; on NT the same wall is a broken pipe. The reader must say
#     "[con-reopen] status=%08x attempt=%d", park 200 ms (handles cannot be
#     re-acquired without the pipe's name), and NEVER return.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
K="$HERE/../kernel/overlay/arch/um/os-Windows/console.c"
S="$HERE/../stub/stub.c"

# ---- 2. the dump cap ------------------------------------------------
grep -q 'if (n >= 8) {' "$S" || { echo "FAIL: the dump ring has no cap"; exit 1; }
grep -q '\[dump\] ring full, stopping (n=%u)' "$S" \
	|| { echo "FAIL: no single 'ring full' line"; exit 1; }
# the cap must sit BEFORE the Sleep/CreateFile pair, i.e. no dump is taken
# after the cap is reached
awk '/if \(n >= 8\)/{c=NR} /Sleep\(ms\);/{s=NR} END{exit !(c && s && c < s)}' "$S" \
	|| { echo "FAIL: the cap does not precede the dump"; exit 1; }

# ---- 3. the console park -------------------------------------------
grep -q '0xc000014b' "$K" || { echo "FAIL: PIPE_BROKEN is not singled out"; exit 1; }
grep -q '\[con-reopen\] status=%08x attempt=%u' "$K" \
	|| { echo "FAIL: no [con-reopen] line"; exit 1; }
# it parks and continues: never returns on that path
awk '/0xc000014b\)/{f=1} f && /return 0;/{exit 1} f && /continue;/{exit 0}' "$K" \
	|| { echo "FAIL: the PIPE_BROKEN path returns instead of parking"; exit 1; }
grep -q '.QuadPart = -200000' "$K" || { echo "FAIL: no 200 ms park"; exit 1; }
grep -q 'still-broken attempt=%u' "$K" || { echo "FAIL: a long park is silent"; exit 1; }


echo "dump_cap_and_con_park: 8 dumps per life, and a broken pipe parks instead of killing the console"
