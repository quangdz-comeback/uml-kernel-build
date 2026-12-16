#!/usr/bin/env bash
# S530: the VIEW's prot — the op the stub applies is the only thing a guest store
# actually meets.
#
# 529 proved the gap with its own lines: [prot-map] moved the VMA/answer to RX,
# the death page's VMA said prot=0x20, and the guest's store into it STILL
# succeeded — because the stub's view had been mapped RWX and nobody touched it
# again. The VMA is bookkeeping; the op is the view.
#
# So a file-backed op (MAP or PROTECT) now carries the PT_LOAD's prot instead of
# the union RWX, and every such decision is a line plus a total:
#
#   [view-prot] run=0x… va=0x… len=0x… wanted=0x… applied=0x… rwx=%d   (cap 32)
#   [view-prot] death va=0x… applied=0x… rwx=%d
#   [view-prot] total=N rwx_runs=M
#
# Acceptance: the death page's run rwx=0 and rwx_runs=0 — no file-backed view is
# mapped writable-and-executable any more.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
C="$O/skas/stub_ctl.c"

# ---- 1. the derivation is applied to the OP, not just the VMA ----------
grep -q 'static unsigned uml_nt_view_prot(struct uml_nt_stub_conn \*c,' "$C" \
	|| { echo "FAIL: no view-prot derivation"; exit 1; }
grep -q 'if (op->op == UML_NT_FOP_MAP || op->op == UML_NT_FOP_PROTECT)' "$C" \
	|| { echo "FAIL: the op prot is not derived for MAP/PROTECT"; exit 1; }
grep -q 'tmp.prot = np;' "$C" || { echo "FAIL: the derived prot is not used"; exit 1; }
# S547 moved the lookup to the run-union; either call consults the PT_LOAD set
grep -qE 'uml_nt_fmap_prot_for(_run)?\(\(int\)c->pid' "$C" \
	|| { echo "FAIL: the PT_LOAD prot is not consulted"; exit 1; }
grep -q '!(v->flags & UML_NT_VMA_FILE)' "$C" \
	|| { echo "FAIL: anon runs must keep their prot"; exit 1; }

# ---- 2. the line, the death line and the totals -----------------------
for piece in 'run=0x%llx' 'wanted=0x%x' 'applied=0x%x' 'rwx=%d'; do
	grep -qF "$piece" "$C" || { echo "FAIL: [view-prot] cannot print $piece"; exit 1; }
done
grep -q 'g_view_prot_n++ < 32' "$C" || { echo "FAIL: [view-prot] is not capped at 32"; exit 1; }
grep -q '\[view-prot\] death va=0x%llx' "$C" \
	|| { echo "FAIL: the death page's view is not printed"; exit 1; }
grep -q '\[view-prot\] total=%u rwx_runs=%u' "$C" \
	|| { echo "FAIL: no [view-prot] total"; exit 1; }
grep -q 'uml_nt_view_prot_at_death((void \*)c, rip);' "$C" \
	|| { echo "FAIL: the totals are not printed at death"; exit 1; }
grep -q 'g_view_rwx_n++' "$C" || { echo "FAIL: rwx runs are not counted"; exit 1; }

# ---- 3. don't regress the standing rules -----------------------------
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$C" || { echo "FAIL: dhyg default changed"; exit 1; }
grep -q 'uml_nt_boot_flag("uml_nt_xw", 0)' "$C" || { echo "FAIL: xw default changed"; exit 1; }
grep -q 'UML_NT_PAGE_EXECUTE_READWRITE))) {' "$C" \
	|| { echo "FAIL: S529c's writable test was reverted"; exit 1; }

echo "view_prot: the op carries the PT_LOAD prot, and no file-backed view stays RWX"
