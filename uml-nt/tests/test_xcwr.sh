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

# ---- 1. the filter: file-backed AND executable ------------------------
grep -q '\[xcwr\] seq=%llu pid=%lu va=0x%llx' "$C" \
	|| { echo "FAIL: no [xcwr] record"; exit 1; }
grep -q 'xv->flags & UML_NT_VMA_FILE' "$C" \
	|| { echo "FAIL: the filter does not require a file-backed VMA"; exit 1; }
grep -q 'uml_nt_prot_execable(xv->prot)' "$C" \
	|| { echo "FAIL: the filter does not require an executable VMA"; exit 1; }
# it must live inside the one core every flat write reaches
awk '/^static void flatwr_core/,/^}/' "$C" | grep -q '\[xcwr\] seq=' \
	|| { echo "FAIL: [xcwr] is not on the common write path"; exit 1; }
grep -q 'xcwr_n < 32' "$C" || { echo "FAIL: [xcwr] is not capped at 32"; exit 1; }
grep -q 'xcwr_total++' "$C" || { echo "FAIL: no xcwr_total counter"; exit 1; }
grep -q 'unsigned long uml_nt_xcwr_total(void)' "$C" \
	|| { echo "FAIL: the total is not readable"; exit 1; }

# ---- 2. the zero case and the page fingerprint ----------------------
grep -q '\[xcwr\] at death va=0x%llx total=%lu' "$C" \
	|| { echo "FAIL: no [xcwr] death line"; exit 1; }
grep -q 'none — no write into a file-backed exec run was seen' "$C" \
	|| { echo "FAIL: the zero case is not stated"; exit 1; }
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
