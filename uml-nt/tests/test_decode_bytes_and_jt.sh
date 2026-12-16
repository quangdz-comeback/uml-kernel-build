#!/usr/bin/env bash
# S538: the decode input is printed as BYTES, and a jump-table index is bounded.
#
# 537 disassembled the death: `jmpq *(%rdi,%rax,8)` — a switch-table load inside
# insn_len. Two witnesses answer "is the index or the table wrong?":
#
#   [decode] at=0x… off=0x… L=… bytes16=…     the bytes being decoded (cap 32)
#   [jt] idx=… len=3 base=map refuse=1        an out-of-range index is REFUSED
#
# The refusal is red-before: forcing VEX map=0 must patch nothing and read
# nothing (the host test's new case 9).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/scan_patch.c"
T="$HERE/test_scan_patch.c"

# S541 removed the counter's block; the patcher's one-line form is the survivor
grep -q '\[decode\] L=%d at=0x%llx' "$S" || { echo "FAIL: no [decode]"; exit 1; }
grep -q 'bytes16=' "$S" || { echo "FAIL: [decode] does not print bytes"; exit 1; }
grep -q '\[jt\] idx=%d len=3 base=map refuse=1' "$S" \
	|| { echo "FAIL: no [jt] refusal for the VEX map"; exit 1; }
grep -q '\[jt\] idx=%d len=3 base=evex refuse=1' "$S" \
	|| { echo "FAIL: no [jt] refusal for the EVEX map"; exit 1; }
grep -q 'vex map 0 refused' "$T" || { echo "FAIL: the red-before case is missing"; exit 1; }
bash "$HERE/test_scan_patch.sh" >/dev/null || { echo "FAIL: host decoder test broke"; exit 1; }

echo "decode_bytes_and_jt: the decoder shows its input bytes and refuses an out-of-range table index"
