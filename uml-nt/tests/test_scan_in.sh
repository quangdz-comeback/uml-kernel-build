#!/usr/bin/env bash
# S536: measure the sweep's INPUT instead of guessing what it is.
#
# Two guesses in a row — 529's union RWX, 535's kernel-image window that
# swallowed the guest's own libc at 0x60dc0000 — came from inferring the sweep's
# target from a VMA class. The input is cheaper to measure:
#
#   [scan-in] buf= len= end= guest= run=[,) file= pid= caller=
#   [scan-in] clamp len 0x…->0x… why=uncommitted at=0x…
#
# and the decoder's absolute bound is the PHYSMEM SECTION's real span, handed in
# by the caller — never a class, never a window.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/scan_patch.c"
Y="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
L="$HERE/../launcher/launcher.c"

# ---- 1. the line in ------------------------------------------------
grep -q '\[scan-in\] buf=0x%llx len=0x%llx end=0x%llx' "$S" \
	|| { echo "FAIL: no [scan-in]"; exit 1; }
for k in 'guest=0x%llx' 'file=%d' 'pid=%d' 'caller=0x%llx'; do
	grep -qF "$k" "$S" || { echo "FAIL: [scan-in] lacks $k"; exit 1; }
done
grep -q 'run=\[0x%llx,0x%llx)' "$S" || { echo "FAIL: [scan-in] lacks run="; exit 1; }

# ---- 2. the section bound, not a class -----------------------------
grep -q 'sec_lo, sec_hi' "$S" || { echo "FAIL: no section span in the ctx"; exit 1; }
grep -q '\[scan-in\] clamp len 0x%llx->0x%llx' "$S" \
	|| { echo "FAIL: no clamp line"; exit 1; }
grep -q 'hi > g_scan_ctx.sec_hi' "$S" || { echo "FAIL: the clamp is not applied"; exit 1; }
grep -q 'lo < g_scan_ctx.sec_lo || lo >= g_scan_ctx.sec_hi' "$S" \
	|| { echo "FAIL: a buffer outside the section is not refused"; exit 1; }
# the call sites pass the section
# the declaration plus exactly two call sites
[ "$(grep -c 'uml_nt_scan_ctx(cur,' "$Y")" = 2 ] \
	|| { echo "FAIL: both sweep call sites must set the ctx"; exit 1; }
grep -q 'uml_boot.physmem_size);' "$Y" || { echo "FAIL: the section end is not passed"; exit 1; }

# ---- 3. the real fault record (host side) --------------------------
grep -q 'info0=%llx info1=%llx' "$L" \
	|| { echo "FAIL: [lch-fault] lacks the AV info words"; exit 1; }

echo "scan_in: the sweep names its input and is bounded by the section it really reads"
