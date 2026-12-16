#!/usr/bin/env bash
# S522: the deferred (lazy) file run must read from THE MAPPING'S file offset.
#
# 521 left exactly one MISMATCH, and it was decisive:
#   record chosen: span=0x1e0f50 seq=5 file=libc.so.6
#   file16 =85 c2 89 35 77 ff ff f0 25 04 8b 48 64 2c 75 c0   (code, at offset 0xd3a96)
#   guest16=75 6f 72 67 00 66 62 75 00 00 00 65 6d 61 6e 70   ("…bufg\0name…")
#   verdict=MISMATCH
# The record was RIGHT (libc.so.6, newest); the MEMORY was wrong — the guest was
# executing strings inside a legitimate libc text page. The cause:
#
#   lazy_register() set r->file_off = 0 unconditionally
#
# so a text mapping made at file offset 0x25000 was filled from the file's START.
#
# This test pins the fix (the offset comes from the mmap call) and the tag
# vocabulary that will name any remaining un-hooked path:
#   [fmap-src] tag=mmap|lazy|fork-inherit va=… len=… file=1 off=…
#   [execpt] miss … vma_origin=…
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
S="$O/skas/syscall.c"
H="$O/include/syscall.h"

# ---- 1. the fix -------------------------------------------------------
grep -q 'r->file_off = file_off;' "$S" \
	|| { echo "FAIL: the lazy run still hardcodes the file offset"; exit 1; }
if grep -q 'r->file_off = 0;' "$S"; then
	echo "FAIL: the hardcoded 0 is back"; exit 1
fi
grep -q 'unsigned long long file_off)' "$S" \
	|| { echo "FAIL: lazy_register has no offset parameter"; exit 1; }
grep -q 'lazy_register(c, va, slen, f, fsize, off)' "$S" \
	|| { echo "FAIL: the mmap offset is not passed to the lazy registration"; exit 1; }
# the read uses the recorded offset, not a zero base
grep -q 'pos = (loff_t)(r->file_off + (run_va - r->start));' "$S" \
	|| { echo "FAIL: the read does not add the mapping offset"; exit 1; }

# ---- 2. tags for every path, and the origin at a miss -----------------
grep -q '\[fmap-src\] tag=%s va=0x%llx' "$S" \
	|| { echo "FAIL: no [fmap-src] tag line"; exit 1; }
grep -q '\[fmap-src\] tag=lazy ' "$S" || { echo "FAIL: the lazy path is not tagged"; exit 1; }
grep -q 'origin = "fork-inherit"' "$S" \
	|| { echo "FAIL: the inherit path is not tagged"; exit 1; }
grep -q 'vma_origin=%s' "$S" || { echo "FAIL: a miss does not name the origin"; exit 1; }
grep -q 'no-record' "$S" || { echo "FAIL: a miss with no record is not named"; exit 1; }
grep -q 'const char \*origin;' "$H" \
	|| { echo "FAIL: the record carries no origin"; exit 1; }

# ---- 3. don't regress the standing rules -----------------------------
grep -q 'if (best == NULL || m->seq > best->seq)' "$S" \
	|| { echo "FAIL: newest-record rule gone"; exit 1; }
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$O/skas/stub_ctl.c" \
	|| { echo "FAIL: dhyg default changed"; exit 1; }

echo "lazy_file_off: the deferred fill reads from the mapping's own offset, and every path is tagged"
