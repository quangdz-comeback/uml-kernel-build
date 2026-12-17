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
W="$HERE/../../.github/workflows/uml-nt-m55-systemd.yml"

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

# ---- 5. S517: the record belongs to a PROCESS, and dies with it -------
grep -qF 'a record belongs to the PROCESS' "$O/include/syscall.h" \
	|| { echo "FAIL: the record still has no pid"; exit 1; }
grep -q 'fmap_for_pid(int pid, unsigned long long va)' "$S" \
	|| { echo "FAIL: the lookup is not keyed by pid"; exit 1; }
grep -q 'void uml_nt_fmap_drop_pid(int pid)' "$S" \
	|| { echo "FAIL: no way to drop a process's records"; exit 1; }
grep -q 'uml_nt_fmap_drop_pid((int)c->pid);' "$O/skas/mmctx.c" \
	|| { echo "FAIL: records are not dropped at birth/teardown"; exit 1; }
[ "$(grep -c 'uml_nt_fmap_drop_pid((int)c->pid);' "$O/skas/mmctx.c")" -ge 2 ] \
	|| { echo "FAIL: only one of birth/teardown drops"; exit 1; }
# the proof and the classifier both carry the pid
grep -q 'uml_nt_fmap_file_read(c != NULL ? (int)c->pid : -1' "$C" \
	|| { echo "FAIL: the proof is not keyed by pid"; exit 1; }
grep -q 'uml_nt_fmap_class((int)c->pid, rip, &w)' "$C" \
	|| { echo "FAIL: the classifier is not keyed by pid"; exit 1; }
# (2) the one-entry-point line
grep -q '\[bad-trap\] why-here seq=%llu prev_nr=%llu' "$C" \
	|| { echo "FAIL: no why-here line"; exit 1; }
grep -q 'ONE entry point, not seven bugs' "$C" \
	|| { echo "FAIL: the one-entry-point verdict is not stated"; exit 1; }
# (3) the kfault resolver must refuse non-kernel rips
grep -q 'sym=(not kernel space)' "$W" \
	|| { echo "FAIL: [kfault] still resolves guest rips against the kernel"; exit 1; }

# a fork child inherits the parent's records (517b): dropping alone loses them
grep -q 'void uml_nt_fmap_inherit(int from_pid, int to_pid)' "$S" \
	|| { echo "FAIL: no inheritance on fork"; exit 1; }
grep -q 'uml_nt_fmap_inherit(g_fmap_parent_pid, (int)c->pid);' "$O/skas/mmctx.c" \
	|| { echo "FAIL: the child does not inherit"; exit 1; }

# ---- S518: inherit where the fork handoff is readable, and pick the best ----
grep -q 'g_fmap_parent_pid = uml_nt_fork_pending_pid();' "$O/skas/mmctx.c" \
	|| { echo "FAIL: the parent pid is not captured on the forking task"; exit 1; }
grep -q 'uml_nt_fmap_inherit(g_fmap_parent_pid, (int)c->pid);' "$O/skas/mmctx.c" \
	|| { echo "FAIL: inherit does not use the captured parent"; exit 1; }
# drop must precede inherit (a reused pid must not inherit stale records)
D=$(grep -n 'uml_nt_fmap_drop_pid((int)c->pid);' "$O/skas/mmctx.c" | head -1 | cut -d: -f1)
I=$(grep -n 'uml_nt_fmap_inherit(g_fmap_parent_pid' "$O/skas/mmctx.c" | head -1 | cut -d: -f1)
if ! { [ -n "$D" ] && [ -n "$I" ] && [ "$D" -lt "$I" ]; }; then
	echo "FAIL: inherit runs before the drop ($D/$I)"; exit 1
fi
# the record rule: narrowest span, then newest seq
# S520 replaced "narrowest span" with "newest seq" — a later mapping owns the byte
grep -q 'if (best == NULL || m->seq > best->seq)' "$S" \
	|| { echo "FAIL: no newest-record rule"; exit 1; }
grep -q 'm->seq > best->seq' "$S" || { echo "FAIL: no newest-seq tie-break"; exit 1; }
grep -q 'm->seq = ++g_fmap_seq;' "$S" || { echo "FAIL: records carry no age"; exit 1; }

echo "file_content: the guest's bytes and the file's bytes are compared, with a verdict"
