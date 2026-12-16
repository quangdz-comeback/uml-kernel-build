#!/usr/bin/env bash
# S542: who called os_dump_core — and the module base that makes the answer readable.
#
# lines across rounds of the SAME death class: 501 / 747 / 806 / 1274 / 1346 /
# 1845 — a 4x spread, i.e. a RACE, and a movable target. Before fixing anything
# else we need the caller, and the caller's address is ASLR-shifted:
#
#   [lch] modbase=0x… modsize=0x…       launcher, from GetModuleHandle(NULL) + PE
#   [panic] why=panic-at-call-site …    exc=0 (kernel-image stays for exc=1)
#   [callers] 0 off=0x… (raw=0x…)       module-valued qwords in 4 KB from rsp
#   [callers] n=… (scan=512 qwords from rsp)
#
# Offsets, not addresses: the artifact symbolises them without the ASLR base.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
U="$HERE/../kernel/overlay/arch/um/os-Windows/util.c"
L="$HERE/../launcher/launcher.c"

# ---- 1. the unwinder ------------------------------------------------
grep -q '\[callers\] %llu off=0x%llx' "$U" || { echo "FAIL: no [callers]"; exit 1; }
# 543 appended mods= to the total line
grep -q 'scan=512 qwords from rsp) mods=%d' "$U" \
	|| { echo "FAIL: no [callers] total"; exit 1; }
grep -q 'for (i = 0; i < 512; i++)' "$U" || { echo "FAIL: the scan is not 4 KB"; exit 1; }
grep -q 'v < base || v >= base + size' "$U" \
	|| { echo "FAIL: the scan does not filter by the module"; exit 1; }

# ---- 2. the module base ---------------------------------------------
grep -q '\[lch\] modbase=0x%llx modsize=0x%llx' "$L" || { echo "FAIL: no [lch] modbase"; exit 1; }
grep -q 'GetModuleHandleA(NULL)' "$L" || { echo "FAIL: no GetModuleHandleA"; exit 1; }
grep -q 'pe + off + 0x50' "$L" || { echo "FAIL: SizeOfImage is not read"; exit 1; }
grep -q 'uml_nt_boot_u64("uml_nt_modbase")' "$U" \
	|| { echo "FAIL: the kernel does not read the base"; exit 1; }
grep -q 'uml_nt_modbase=0x%llx' "$L" || { echo "FAIL: the base is not passed in argv"; exit 1; }

# ---- 3. the honest label --------------------------------------------
grep -q 'panic-at-call-site' "$U" || { echo "FAIL: the label still lies"; exit 1; }

echo "callers_unwind: the panic names its call path as ASLR-proof offsets"
