#!/usr/bin/env bash
# S502: name the post-marker death, and bisect the profile step that ends bash.
#
# 501 got M5.5b-1 GREEN in a real referee — and the run still went red on the
# line right after it: "post-marker death in the log", [shape] fault=1. One
# thing stands between the milestone and a green run: an UNOWNED c000001d on the
# init conn, at a rip that spells ASCII. Two numbers are missing to act on it:
#
#   (A) WHERE the rip is. "Illegal instruction" is a symptom: a jump into a
#       non-executable region (a parsed string, a return address read out of a
#       timeout table) and a jump into an image are different bugs. The VMAs
#       carry prot+flags, so the verdict is a lookup:
#         [data-exec] pid= cmd= rip= vma=[,) prot= flags= file= exec_ok= bytes= => ...
#       with the 16 raw bytes at rip, next to [tomb]/[tomb-sc]/[tomb-hop] (the
#       syscalls and the hop that led there) that the death path already prints.
#
#   (B) WHICH profile step ends bash under the REAL login shell (ab=0). "The
#       Debian startup files did it" is a name, not a step:
#         [shell-exit] pid= total= last N (oldest first)
#         [shell-exit]   nr= a0= a1= ret= rip=
#       so /etc/profile's open/read/close sequence and the step that ends it are
#       visible in order.
#
# This test pins both witnesses (red before this commit: neither line exists),
# and the verdict vocabulary the referee has to be able to read.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
P="$O/skas/process.c"		# the UNOWNED death record
S="$O/skas/syscall.c"		# [exit-why]/[ab] end, where [shell-exit] hangs

# ---- (A) the data-exec verdict ------------------------------------------
grep -q '\[data-exec\] pid=%lu cmd=%u ' "$P" \
	|| { echo "FAIL: no [data-exec] verdict on the UNOWNED record"; exit 1; }
for piece in 'vma=[' '0x%llx,0x%llx)' 'prot=0x%x' 'flags=0x%x' 'file=%d'; do
	grep -qF "$piece" "$P" \
		|| { echo "FAIL: [data-exec] does not name $piece"; exit 1; }
done
grep -q 'exec_ok=%d' "$P" || { echo "FAIL: [data-exec] has no executability"; exit 1; }
grep -q 'uml_nt_prot_execable(dv->prot)' "$P" \
	|| { echo "FAIL: the verdict is not derived from the VMA's prot"; exit 1; }
grep -q 'DATA-EXEC: rip is in a ' "$P" \
	|| { echo "FAIL: the data-exec branch is not named"; exit 1; }
grep -q 'rip OUTSIDE every VMA' "$P" \
	|| { echo "FAIL: a rip outside every VMA is not distinguished"; exit 1; }
grep -q 'rip is in an executable ' "$P" \
	|| { echo "FAIL: an image rip is not distinguished from data"; exit 1; }
# 16 raw bytes at the rip (two qwords), so a printable string is visible as such
grep -q 'bytes=%016llx%016llx' "$P" \
	|| { echo "FAIL: [data-exec] does not dump 16 bytes at rip"; exit 1; }
grep -q 'c->d->unowned_rip, 16)' "$P" \
	|| { echo "FAIL: the 16-byte dump is not read at the rip"; exit 1; }
# it must sit on the death path, next to the tomb that names the syscalls
awk '/unowned_seq == 1/{u=NR} /\[data-exec\]/{d=NR} END{exit !(u && d && d>u)}' "$P" \
	|| { echo "FAIL: [data-exec] is not inside the UNOWNED death record"; exit 1; }

# ---- (B) the profile bisect --------------------------------------------
if ! grep -q '\[shell-exit\] pid %lu total=%u last %u' "$S" ||
   ! grep -q '(oldest ' "$S"; then
	echo "FAIL: no [shell-exit] ring dump"; exit 1
fi
for piece in 'nr=%llu' 'a0=0x%llx' 'a1=0x%llx' 'ret=%lld' 'rip=0x%llx'; do
	grep -qF "$piece" "$S" \
		|| { echo "FAIL: [shell-exit] does not print $piece"; exit 1; }
done
# oldest first, from the ring's own tail — a reversed tail would read as a
# different program
grep -q '(c->sc_ri + 200u - nse + i) % 200u' "$S" \
	|| { echo "FAIL: [shell-exit] is not oldest-first from the ring"; exit 1; }
grep -q 'c->sc_total < 32 ? c->sc_total : 32' "$S" \
	|| { echo "FAIL: [shell-exit] is not bounded to the last 32"; exit 1; }
# only the shell's own conn, and only when the exec path really is a shell
grep -q 'uml_nt_exec_path_is_shell(uml_nt_exec_path_get())' "$S" \
	|| { echo "FAIL: [shell-exit] is not scoped to a shell exec"; exit 1; }
grep -q '!uml_nt_conn_is_login(c)' "$S" \
	|| { echo "FAIL: [shell-exit] would also print for /bin/login"; exit 1; }

echo "post_marker_death: the rip's region and the profile step are both named"
