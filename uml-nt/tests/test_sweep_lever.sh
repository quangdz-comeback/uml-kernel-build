#!/usr/bin/env bash
# S537: one bit decides whether D20 patching happens at all.
#
# 536's [scan-in] left exactly one question open: are the deaths at insn_len
# (rip 0x60040cd1 = `jmpq *(%rdi,%rax,8)` — a jump-table load) caused by WRITING
# ud2 into runs that were already lowered to RX? lever off => no sweep, no write,
# and the boot answers by living or dying.
#
#   [sweep] lever uml_nt_sweep=0 applied=0
#   [scan-write] va=0x… ok=1            (every patch, cap 8)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/scan_patch.c"
W="$HERE/../../.github/workflows/uml-nt-m55-systemd.yml"

grep -q 'uml_nt_boot_flag("uml_nt_sweep", 1)' "$S" \
	|| { echo "FAIL: no sweep lever"; exit 1; }
grep -q '\[sweep\] lever uml_nt_sweep=%d applied=%d' "$S" \
	|| { echo "FAIL: no [sweep] lever line"; exit 1; }
grep -q 'if (!sweep_on)' "$S" || { echo "FAIL: the lever does not disable the sweep"; exit 1; }
grep -q '\[scan-write\] va=0x%llx ok=1' "$S" || { echo "FAIL: no [scan-write]"; exit 1; }
grep -qF 'inputs.sweep' "$W" || { echo "FAIL: the workflow cannot set sweep"; exit 1; }
# the host test still builds (the lever's boot_flag is a stub there)
bash "$HERE/test_scan_patch.sh" >/dev/null || { echo "FAIL: host decoder test broke"; exit 1; }

echo "sweep_lever: D20 patching can be switched off in one bit, and every patch names its VA"
