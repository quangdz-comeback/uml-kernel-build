#!/usr/bin/env bash
# S551: the sweep re-anchors at page boundaries and never abandons a run.
#
# 550 measured giveup=1 on the image's 1.6 MB text run: eight undecodable bytes
# and the whole file went unpatched, so every 0f 05 in init stayed a real syscall
# — and 533's 29,713 lines fell to 1116 when the give-up was added.
#
#   [sweep] resync at=0x… skipped=0x…      (cap 8) a data stretch is stepped over
#   [sweep] found=… patched=… giveup=… skipped=0x… len=0x…
#
# plus the page re-anchor: a decode that straddles a boundary must not step past
# the next page's first byte.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/scan_patch.c"

grep -q '\[sweep\] resync at=0x%llx skipped=0x%llx' "$S" \
	|| { echo "FAIL: no [sweep] resync"; exit 1; }
grep -q 'skipped += adv;' "$S" || { echo "FAIL: skipped bytes not accumulated"; exit 1; }
grep -q 'o = nxt;' "$S" || { echo "FAIL: the sweep does not resume"; exit 1; }
# it must NOT return on the give-up path (that was the regression)
awk '/if \(++run_l0 >= 32\)/{f=1} f && /return patched;/{exit 1} f && /o = nxt;/{exit 0}' "$S" \
	|| { echo "FAIL: the give-up still abandons the run"; exit 1; }
# page re-anchor
grep -q 'if ((o & 0xfffull) > 0xff0ull)' "$S" \
	|| { echo "FAIL: no page re-anchor"; exit 1; }
# behaviour: header + two code pages, one data page between them
bash "$HERE/test_scan_patch.sh" >/dev/null || { echo "FAIL: decoder behaviour"; exit 1; }

echo "sweep_page_anchor: a run survives its header, and page boundaries re-align the walk"
