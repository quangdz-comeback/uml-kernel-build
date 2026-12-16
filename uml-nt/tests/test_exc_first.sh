#!/usr/bin/env bash
# S539: the FIRST exception, latched once — and a zero decode length is never silent.
#
# rip from the jmpq class cannot be trusted: its record is empty (535/536/538 all
# printed code=0 addr=0). Two rules fix that:
#
#   [exc-first] code= addr= info0= info1= nparams= rip= rsp=   (+ stack[0..7])
#   [sweep-fault] …                                            (if rip is in the sweep)
#   [exc-first] at-death …                                     (re-printed at death)
#
# 489's lesson: latching LAST (or at the wrong level) swallows the record that
# matters — faults cascade, and the first one is the answer. The latch is written
# exactly once, from the FIRST handler.
#
#   [decode] L=… at=… guest_va=… bytes16=…     (cap 32, only when the decoder
#                                               cannot bound an instruction)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
U="$HERE/../kernel/overlay/arch/um/os-Windows/start_up.c"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/scan_patch.c"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"

# ---- first-exception-wins ------------------------------------------
grep -q '\[exc-first\] code=%08lx addr=0x%llx' "$U" || { echo "FAIL: no [exc-first]"; exit 1; }
grep -q 'info0=0x%llx info1=0x%llx' "$U" || { echo "FAIL: no AV info words"; exit 1; }
grep -q 'stack\[%d\]=0x%llx' "$U" || { echo "FAIL: no stack qwords"; exit 1; }
grep -q 'if (g_exc_first.latched)' "$U" || { echo "FAIL: the latch is not write-once"; exit 1; }
grep -q '\[sweep-fault\] code=%08lx' "$U" || { echo "FAIL: no [sweep-fault]"; exit 1; }
grep -q '\[exc-first\] at-death' "$U" || { echo "FAIL: no at-death reprint"; exit 1; }
grep -q 'uml_nt_exc_first_latch(r, rip, e);' "$U" \
	|| { echo "FAIL: the latch is not called from the FIRST handler"; exit 1; }
grep -q 'uml_nt_exc_first_print();' "$C" \
	|| { echo "FAIL: the death path does not print the first exception"; exit 1; }

# ---- a zero length is never silent ---------------------------------
grep -q '\[decode\] L=%d at=0x%llx' "$S" || { echo "FAIL: no [decode] L= line"; exit 1; }
grep -q 'guest_va=0x%llx bytes16=' "$S" || { echo "FAIL: [decode] lacks guest_va/bytes"; exit 1; }
# it must sit in the patcher's loop, i.e. after the sweep lever
awk '/\[sweep\] lever/{f=NR} /\[decode\] L=%d/{d=NR} END{exit !(f && d && d > f)}' "$S" \
	|| { echo "FAIL: [decode] is not in the patcher (after the lever)"; exit 1; }

echo "exc_first: the first fault is latched once with its address, and a zero decode length is loud"
