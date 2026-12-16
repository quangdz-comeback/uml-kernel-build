#!/usr/bin/env bash
# S535: the kernel's own image keeps its prot.
#
# 534's bisect had exactly one variable: viewprot=1 saw 577 lines and a death in
# insn_len+0x296 on the kernel image ([0x60020000,0x60060000), pte_write=1);
# viewprot=0 saw 29,713. The D20 sweep writes 0f 0b into that run, so lowering it
# to RX turned the sweep's own store into a write fault.
#
# Order (recorded because this bug returns): the sweep runs at exec/physmem
# setup, BEFORE these ops reach the stub — so it is not moved; what is forbidden
# is lowering a run the sweep still writes.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"

# the refusal exists and names itself
grep -q '\[view-prot\] skip=1 why=kernel-image' "$C" \
	|| { echo "FAIL: no kernel-image skip line"; exit 1; }
grep -q 'v->start >= 0x60000000ull && v->start < 0x61000000ull' "$C" \
	|| { echo "FAIL: the kernel-image test is missing"; exit 1; }

# ... and returns the caller's prot (not the PT_LOAD one) on that path
awk '/skip=1 why=kernel-image/{f=1}
     f && /return want;/{print "ok"; exit 0}
     f && /return np|return prot/{exit 1}' "$C" | grep -q ok \
	|| { echo "FAIL: the kernel-image path does not return want"; exit 1; }

# the order note is in the comment, next to the code
grep -q 'the sweep runs at exec/physmem setup, BEFORE' "$C" \
	|| { echo "FAIL: the order is not recorded"; exit 1; }

# the other runs still get the PT_LOAD prot
grep -q 'np = uml_nt_fmap_prot_for' "$C" || grep -q 'uml_nt_fmap_prot_for' "$C" \
	|| { echo "FAIL: the PT_LOAD lookup vanished"; exit 1; }

echo "view_prot_skip_kernel: kernel image keeps its prot; the D20 sweep keeps its store"
