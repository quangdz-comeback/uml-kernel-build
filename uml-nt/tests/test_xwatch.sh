#!/usr/bin/env bash
# S527: the writer arrives as a WRITE FAULT on a text page — name it there.
#
# 526 proved no flat kernel write touches the death page (3.834 writes recorded,
# none in [0x60e93000,0x60e94000)) while the page differs from its file. So the
# writer comes through the guest's own mapping or the stub's view, and either way
# it must pass through the fault path as a WRITE fault on a page whose VMA is
# file-backed AND executable. That is the watchpoint, phrased in the machinery we
# already have (no new protection games):
#
#   [xwatch] writer rip= rsp= va= guest=1 tid= vma=[,) prot= run= insn16=…
#
# behind uml_nt_xw=1 (default 0 — a diagnostic lever, not a policy).
#
# And the death's own VMA is printed from the VMA TABLE (not from a record), so
# "does the record match the VMA?" becomes a measurement:
#   [death-vma] vma=[,) file= off= prot= pte_write= run_va= record_file= record_off=
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
C="$O/skas/stub_ctl.c"

# ---- 1. the lever, default off ---------------------------------------
grep -q 'int uml_nt_xw_on(void)' "$C" || { echo "FAIL: no xw lever"; exit 1; }
grep -q 'uml_nt_boot_flag("uml_nt_xw", 0)' "$C" \
	|| { echo "FAIL: the watchpoint is not default-off"; exit 1; }
grep -q '\[xwatch\] %s (uml_nt_xw=%d)' "$C" \
	|| { echo "FAIL: the lever does not announce its state"; exit 1; }

# ---- 2. the watchpoint: write fault + file-backed + executable -------
grep -q '\[xwatch\] writer rip=0x%llx' "$C" \
	|| { echo "FAIL: no [xwatch] writer line"; exit 1; }
for piece in 'rsp=0x%llx' 'va=0x%llx' 'guest=1' 'tid=%d' 'vma=[0x%llx,0x%llx)' 'insn16='; do
	grep -qF "$piece" "$C" || { echo "FAIL: [xwatch] cannot print $piece"; exit 1; }
done
grep -q 'd->fault_type == 1 && uml_nt_xw_on()' "$C" \
	|| { echo "FAIL: the watchpoint does not test write+lever"; exit 1; }
grep -q 'xv->flags & UML_NT_VMA_FILE' "$C" \
	|| { echo "FAIL: the watchpoint does not require a file VMA"; exit 1; }
grep -q 'uml_nt_prot_execable(xv->prot)' "$C" \
	|| { echo "FAIL: the watchpoint does not require an executable VMA"; exit 1; }
grep -q 'xw_n < 16' "$C" || { echo "FAIL: [xwatch] is not capped"; exit 1; }

# ---- 3. the death VMA, from the table -------------------------------
grep -q '\[death-vma\] vma=\[0x%llx,0x%llx)' "$C" \
	|| { echo "FAIL: no [death-vma] line"; exit 1; }
for piece in 'pte_write=%d' 'record_file=%s' 'record_off=0x%llx'; do
	grep -qF "$piece" "$C" || { echo "FAIL: [death-vma] cannot print $piece"; exit 1; }
done

# ---- 4. standing rules ---------------------------------------------
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$C" || { echo "FAIL: dhyg default changed"; exit 1; }
grep -q 'r->file_off = file_off;' "$O/skas/syscall.c" || { echo "FAIL: S522 fix gone"; exit 1; }
grep -q 'define UML_NT_XCWR_RING 64' "$C" || { echo "FAIL: the xcwr ring is gone"; exit 1; }

echo "xwatch: a write fault into file-backed executable memory is named, and the death VMA is printed"
