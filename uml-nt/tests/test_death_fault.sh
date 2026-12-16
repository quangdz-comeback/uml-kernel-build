#!/usr/bin/env bash
# S532: the EARLY death is a kernel fault inside insn_len() (scan_patch.c), and
# the round must say which fault, at which address, in which registers.
#
# Symbolised against the run's OWN vmlinux artifact (never a local build — the
# bytes differ):
#   [death-map] rip=0x60040cd1  =>  insn_len+0x296   (scan_patch.c)
#   kernel_execve+0x163 = 0x6017077a (the stack's own marker, for the check)
#
# The witnesses this round adds:
#   [death-fault] code= addr= rip= rsp= rax= rbx= rcx= rdx= rsi= rdi= flags=
#   [view-prot] lever uml_nt_viewprot=0|1     (S532 bisect: 530 on/off)
#   kind=kernel-image                          (the kernel's own image is not "elf-text")
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
W="$HERE/../../.github/workflows/uml-nt-m55-systemd.yml"

# ---- 1. the fault line ----------------------------------------------
grep -q '\[death-fault\] code=%08llx addr=0x%llx rip=0x%llx' "$C" \
	|| { echo "FAIL: no [death-fault] with code+addr"; exit 1; }
for r in rax rbx rcx rdx rsi rdi; do
	grep -qF "$r=0x%llx" "$C" || { echo "FAIL: [death-fault] lacks $r"; exit 1; }
done
grep -q 'flags=0x%llx' "$C" || { echo "FAIL: [death-fault] lacks flags"; exit 1; }

# ---- 2. the bisect lever --------------------------------------------
grep -q 'uml_nt_boot_flag("uml_nt_viewprot", 1)' "$C" \
	|| { echo "FAIL: no viewprot lever"; exit 1; }
grep -q 'if (!uml_nt_viewprot_on())' "$C" \
	|| { echo "FAIL: the lever does not bypass 530"; exit 1; }
grep -qF 'inputs.viewprot' "$W" || { echo "FAIL: the workflow cannot set viewprot"; exit 1; }

# ---- 3. the label must not lie --------------------------------------
grep -q '"kernel-image"' "$C" || { echo "FAIL: kernel image still called elf-text"; exit 1; }
grep -q 'v->start >= 0x60000000ull && v->start < 0x61000000ull' "$C" \
	|| { echo "FAIL: the kernel-image test is missing"; exit 1; }

# ---- 4. standing rules ----------------------------------------------
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$C" || { echo "FAIL: dhyg changed"; exit 1; }
grep -q 'uml_nt_boot_flag("uml_nt_xw", 0)' "$C" || { echo "FAIL: xw changed"; exit 1; }

echo "death_fault: the fault's code, address and registers are named, and 530 can be bisected"
