#!/usr/bin/env bash
# S525: a write into a FILE-BACKED, EXECUTABLE run is the narrow filter.
#
# 524 closed the offset question from three sides (lazy 522, record selection
# 520/521, eager fill 8/8 OK), so the ASCII that sits inside libc's PF_X text was
# written AFTER the fill. Library text is read-only by construction, so EVERY
# write into it is abnormal — no need to watch all of guest memory:
#
#   [xcwr] seq= pid= va= old=- new=0x… site=N len=… nr=… xcwr_total=N
#   [xcwr] at death va=… total=N none — the bytes changed OUTSIDE our hooks
#   [xcwr] page now=… file=… => same-as-file | DIFFERS-FROM-FILE
#
# The site number is the existing flatwr vocabulary (fill / sweep / COW / refill /
# sigframe / uaccess), so the answer names the path instead of a theory.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
C="$O/skas/stub_ctl.c"

# ---- 0. S526: a RING, and a death-page intersection -------------------
grep -q 'define UML_NT_XCWR_RING 64' "$C" \
	|| { echo "FAIL: [xcwr] is not a 64-entry ring"; exit 1; }
awk '/^static void flatwr_core/,/^}/' "$C" | grep -q 'g_xcwr_ring\[g_xcwr_at' \
	|| { echo "FAIL: writes do not enter the ring"; exit 1; }
# the ring must NOT print per write (that was 525's cap bug)
if awk '/^static void flatwr_core/,/^}/' "$C" | grep -q '\[xcwr\] seq=%llu'; then
	echo "FAIL: the per-write print is back (a global cap hides the late writer)"; exit 1
fi
grep -q 'void uml_nt_xcwr_at_death(unsigned long long death_va)' "$C" \
	|| { echo "FAIL: no death-time ring dump"; exit 1; }
grep -q 'r->va >= hi || r->va + r->len <= lo' "$C" \
	|| { echo "FAIL: the intersection test is missing"; exit 1; }
grep -q 'none (writer bypasses the write hook)' "$C" \
	|| { echo "FAIL: the empty-intersection case is not stated"; exit 1; }
grep -q 'shown >= 8' "$C" || { echo "FAIL: the death dump is not capped at 8"; exit 1; }
grep -q '\[xcwr-fp\] seq=%llu va=0x%llx fp=0x%llx' "$C" \
	|| { echo "FAIL: no per-write page fingerprint"; exit 1; }
grep -q 'uml_nt_xcwr_at_death(rip);' "$C" \
	|| { echo "FAIL: the ring is not dumped at the death"; exit 1; }

# ---- 1. the filter: file-backed AND executable ------------------------
grep -q 'g_xcwr_ring\[g_xcwr_at & (UML_NT_XCWR_RING - 1)\]' "$C" \
	|| { echo "FAIL: no ring record"; exit 1; }
grep -q 'xv->flags & UML_NT_VMA_FILE' "$C" \
	|| { echo "FAIL: the filter does not require a file-backed VMA"; exit 1; }
grep -q 'uml_nt_prot_execable(xv->prot)' "$C" \
	|| { echo "FAIL: the filter does not require an executable VMA"; exit 1; }
# it must live inside the one core every flat write reaches
awk '/^static void flatwr_core/,/^}/' "$C" | grep -q 'g_xcwr_ring\[' \
	|| { echo "FAIL: the ring is not on the common write path"; exit 1; }
# S526: the print cap is gone on purpose — the RING is bounded instead
grep -q 'UML_NT_XCWR_RING 64' "$C" || { echo "FAIL: the ring is not bounded"; exit 1; }
grep -q 'g_xcwr_total++' "$C" || { echo "FAIL: no xcwr_total counter"; exit 1; }
grep -q 'unsigned long uml_nt_xcwr_total(void)' "$C" \
	|| { echo "FAIL: the total is not readable"; exit 1; }

# ---- 2. the zero case and the page fingerprint ----------------------

grep -q '\[xcwr\] page now=%016llx%016llx' "$C" \
	|| { echo "FAIL: no page fingerprint"; exit 1; }
grep -q '"DIFFERS-FROM-FILE (the page was rewritten)"' "$C" \
	|| { echo "FAIL: a rewritten page is not named"; exit 1; }
grep -q '"same-as-file"' "$C" || { echo "FAIL: the unchanged case is not named"; exit 1; }

# ---- 3. standing rules ---------------------------------------------
grep -q 'r->file_off = file_off;' "$O/skas/syscall.c" || { echo "FAIL: S522 fix gone"; exit 1; }
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$C" || { echo "FAIL: dhyg default changed"; exit 1; }
grep -q 'why = uml_nt_vma_class((void \*)c, rip);' "$C" \
	|| { echo "FAIL: classifier split again"; exit 1; }

echo "xcwr: every write into file-backed executable memory is named, and the death page is fingerprinted"
