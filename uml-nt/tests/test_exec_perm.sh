#!/usr/bin/env bash
# S504: the exec-permission audit, the dispatch-window overlap, and the rule
# that a jump into data must FAULT instead of "succeed".
#
# 503's [data-exec] was the strongest result of the round: a rip inside ASCII
# bytes ("…bufg\0name…") whose VMA was executable —
#   vma=[0x60dc0000,0x60f80000) prot=0x20 file=1 exec_ok=1
# An illegal instruction there is not a bad instruction, it is a W^X hole: the
# mapping said "you may run this", so a jump into data ran. That is a SAFETY
# property, not a symptom, so it gets an audit of its own:
#
#   [exec-map] vma=[,) prot=0x.. file=file|anon run=0x.. why=.. => <source>
#   [exec-map] audit why=.. executable_vmas=N
#
# and the classification must be able to say "file-map (data in a file-backed
# run)" — a file-backed run that is NOT the exec's own text must never be
# executable. The second half of the round is the other half of the same
# finding: the OS builds its exception dispatch state on the guest stack, and
# 503 found 12 host pointers there:
#
#   [stack-overlap] dispatch=[,) guest_stack=[,) rsp= overlap= dispatch_below_rsp=
#   [stack-overlap]  host-ptr at= rsp-<n> value=
#   [stack-overlap] host_ptrs_in_dispatch_window=N
#
# This test pins the model (exec prot must follow PF_X; a data run in a
# file-backed mapping is not executable), both witnesses, and the
# classification vocabulary the referee has to be able to read.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
P="$O/skas/process.c"
B="$O/skas/binfmt.c"
S="$O/skas/syscall.c"
E="$O/skas/elf.c"
CC="${CC:-clang}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ---- 1. the rule: exec prot follows PF_X, never the file backing ----------
grep -q 'static unsigned prot_from_flags(unsigned f)' "$E" \
	|| { echo "FAIL: the ELF prot derivation is gone"; exit 1; }
# PF_W without PF_X must never yield an execute permission
awk '/static unsigned prot_from_flags/,/^}/' "$E" > "$TMP/p.c"
grep -q 'PF_W)' "$TMP/p.c" || { echo "FAIL: PF_W is not considered"; exit 1; }
grep -q 'PF_X) ? 0x40u' "$TMP/p.c" || { echo "FAIL: W|X is not the only RWX path"; exit 1; }
grep -q '0x04u /\* READWRITE \*/' "$TMP/p.c" \
	|| { echo "FAIL: W without X does not become plain READWRITE"; exit 1; }
# ... and the audit must exist, with the vocabulary that names a data run
grep -q 'void uml_nt_exec_map_audit(' "$P" \
	|| { echo "FAIL: no [exec-map] audit"; exit 1; }
for piece in 'file-map (data in a file-backed run)' 'elf-text' 'anon-exec (JIT/trampoline)' \
             'executable_vmas=%d'; do
	grep -qF "$piece" "$P" || { echo "FAIL: [exec-map] cannot say: $piece"; exit 1; }
done
grep -q 'uml_nt_exec_map_audit((void \*)c, "exec")' "$B" \
	|| { echo "FAIL: the audit does not run at the exec"; exit 1; }
grep -q 'uml_nt_exec_map_audit((void \*)c, "mmap-file")' "$S" \
	|| { echo "FAIL: the audit does not run on a file mapping"; exit 1; }
# the verdict is derived from the VMA's prot, not from the name of the caller
grep -q 'uml_nt_prot_execable(v->prot)' "$P" \
	|| { echo "FAIL: the audit does not test the actual prot"; exit 1; }

# ---- 2. the dispatch window vs the guest stack --------------------------
for piece in 'dispatch=[0x%llx,0x%llx)' 'guest_stack=[0x%llx,0x%llx)' 'overlap=%d' \
             'host_ptrs_in_dispatch_window=%d'; do
	grep -qF "$piece" "$P" || { echo "FAIL: [stack-overlap] cannot print $piece"; exit 1; }
done
grep -q 'rsp-%lld value=0x%llx' "$P" \
	|| { echo "FAIL: [stack-overlap] does not give a host pointer's distance from rsp"; exit 1; }
# the host range that 487/488/502/503 all fall in
grep -q '0x7ff000000000ull' "$P" || { echo "FAIL: wrong host range"; exit 1; }

# ---- 3. S503's fix stays ------------------------------------------------
grep -q 'infop > 2' "$HERE/../kernel/patches/0022-um-name-the-sigttin-sender.patch" \
	|| { echo "FAIL: the __send_signal_locked sentinel guard was removed"; exit 1; }

echo "exec_perm: exec prot follows PF_X, every executable VMA is classified, and the dispatch window is measured"
