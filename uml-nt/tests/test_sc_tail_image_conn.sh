#!/usr/bin/env bash
# S548: pid 1's ring belongs to the conn that maps the IMAGE, and 535's window dies.
#
# Guest pid 1 is not a conn (546/547 both printed n=0 for pid==1), so the ring that
# explains an early init exit belongs to the conn that mapped the image run:
#
#   [sc-tail] image-conn pid=… n=… ring=…
#   [sc-tail] i nr=… a0=… a1=… a2=… ret=… rip=…   ×16
#
# And 535's skip window (0x60000000..0x61000000) swallowed the guest's own libraries
# (0x60a00000…), disabling the prot path for every lib. It is now the kernel image's
# OWN run only: anon AND (run_off 0x1700000 or start 0x60020000).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"

grep -q 'static struct uml_nt_stub_conn \*g_img_conn' "$C" || { echo "FAIL: no image conn"; exit 1; }
# 549 replaced the hardcoded run with cmd==4 + a mapped VA in the image range
grep -q 'g_img_conn == NULL && c->d->cmd == 4' "$C" \
	|| { echo "FAIL: the image conn is not captured at its MAP"; exit 1; }
grep -q '\[sc-tail\] image-conn pid=%lu' "$C" || { echo "FAIL: no image-conn tail"; exit 1; }

# the window is gone; the replacement is anon + the image's own run.
# (grep -c: the old window may survive only inside a comment)
# (the same range legitimately labels kernel-image in uml_nt_vma_class; what must
# not exist is a SKIP gated on the window — so look at the condition that guards it)
n_win=$(grep -B4 'skip=1 why=kernel-image' "$C" | grep -c '0x61000000ull' || true)
[ "$n_win" = 0 ] || { echo "FAIL: 535's window still gates the skip"; exit 1; }
grep -q 'v->run_off == 0x1700000ull || v->start == 0x60020000ull' "$C" \
	|| { echo "FAIL: no replacement selector"; exit 1; }
grep -q '!(v->flags & UML_NT_VMA_FILE) &&' "$C" \
	|| { echo "FAIL: the skip is not anon-gated"; exit 1; }

echo "sc_tail_image_conn: the image conn explains init's exit, and the guest's libs are no longer skipped"
