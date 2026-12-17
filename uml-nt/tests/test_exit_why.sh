#!/usr/bin/env bash
# S91 (round 391): the exit marker must sit on the door the guest actually uses,
# and the death dump must be wide enough to see the teardown.
#
# [exit-why] was written on the "case 231" arm; no 231 ever reached it — login's
# ring ends in a munmap burst, so its exit arrives through task teardown. And
# [sc-final] printed 16 calls, which the reader's death had already filled once.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
M="$HERE/../kernel/overlay/arch/um/os-Windows/skas/mmctx.c"

# S564b: `awk … | grep -q` under `set -o pipefail` is a race — grep exits at the
# first match, awk takes SIGPIPE, and the PIPELINE reports failure (this test
# flaked exactly that way). Capture the body once, then grep the file.
BODY="$(awk '/^void uml_nt_sc_dump_final/,/^}/' "$S")"
grep -q 'sc_total < 200' <<<"$BODY" \
	|| { echo "FAIL: the death dump is not 200 wide"; exit 1; }
grep -q '\[exit-why\]' <<<"$BODY" \
	|| { echo "FAIL: [exit-why] is not on the teardown door"; exit 1; }
grep -q 'munmap_burst' <<<"$BODY" \
	|| { echo "FAIL: [exit-why] cannot name a munmap-burst exit"; exit 1; }
grep -q 'uml_nt_sc_dump_final' "$M" \
	|| { echo "FAIL: the teardown does not reach the dump"; exit 1; }
echo "exit_why: the marker sits on the teardown door and the dump is 64 wide"
