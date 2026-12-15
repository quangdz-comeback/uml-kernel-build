#!/usr/bin/env bash
# S516: is the memory what the FILE says it is?
#
# 515 left a sharp observation: the death rip 0x60e93a96 is inside libc's
# PF_X text (verdict libc-text) yet the bytes there are ASCII "…bufg\0name…".
# Two stories fit that:
#   (a) the guest jumped into a string that really lives in the executable
#       segment — a wild jump;
#   (b) our file-backed read served the WRONG OFFSET, so "libc text" contains
#       another file's data — the guest jumped correctly onto wrong bytes.
# Only the file can decide, so the record reads the same 16 bytes from the file
# the mapping came from:
#
#   [file-content] tag= file= offset=0x… vma_off=0x… file_id=N
#                  file16=<16> guest16=<16> verdict=MATCH|MISMATCH|NO-FILE
#
# MATCH pins story (a); MISMATCH is our bug in the file-backing path and would be
# fixed immediately. The proof is taken at the death rip AND for every [bad-trap]
# (the 7 rounds left after 515's coverage fix).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
S="$O/skas/syscall.c"
C="$O/skas/stub_ctl.c"

# ---- 1. the record keeps a real file handle ----------------------------
grep -q 'static struct file \*g_fmap_file\[UML_NT_FMAP_GLOBAL\];' "$S" \
	|| { echo "FAIL: the record does not keep the file"; exit 1; }
grep -q 'get_file(f);' "$S" || { echo "FAIL: the file is not referenced"; exit 1; }
grep -q 'kernel_read(g_fmap_file\[i\], buf, 16, &pos)' "$S" \
	|| { echo "FAIL: the proof does not read the file"; exit 1; }
grep -q '\*foff = m->file_off + (va - m->start);' "$S" \
	|| { echo "FAIL: the file offset is not derived from the mapping"; exit 1; }
grep -q 'f_path.dentry' "$S" || { echo "FAIL: the file is not named"; exit 1; }

# ---- 2. the record line and its three verdicts -------------------------
for piece in 'offset=0x%llx' 'vma_off=0x%llx' 'file_id=%d' \
             'file16=%016llx%016llx' 'guest16=%016llx%016llx' 'verdict=%s'; do
	grep -qF "$piece" "$C" || { echo "FAIL: [file-content] cannot print $piece"; exit 1; }
done
for v in '"MATCH"' '"MISMATCH"' '"NO-FILE"'; do
	grep -qF "$v" "$C" || { echo "FAIL: [file-content] cannot say $v"; exit 1; }
done
# the guest bytes come through the VMA walker (the guest's own view)
grep -q 'uml_nt_vma_translate(c->mm, va, 16)' "$C" \
	|| { echo "FAIL: the guest bytes are not read through the walker"; exit 1; }

# ---- 3. it runs at the death AND for every bad-trap --------------------
grep -q 'uml_nt_file_content_proof((void \*)c, rip, "death")' "$C" \
	|| { echo "FAIL: no proof at the death"; exit 1; }
grep -q 'uml_nt_file_content_proof((void \*)c, cur, "bad-trap")' "$C" \
	|| { echo "FAIL: no proof for the bad-trap rounds"; exit 1; }

# ---- 4. don't regress -------------------------------------------------
grep -q 'define UML_NT_FMAP_GLOBAL 256' "$S" || { echo "FAIL: table not global"; exit 1; }
grep -q 'why = uml_nt_vma_class((void \*)c, rip);' "$C" \
	|| { echo "FAIL: classifier split again"; exit 1; }
grep -q 'uml_nt_conn_registered(o)' "$C" || { echo "FAIL: stale-conn guard gone"; exit 1; }
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$C" || { echo "FAIL: dhyg default changed"; exit 1; }

echo "file_content: the guest's bytes and the file's bytes are compared, with a verdict"
