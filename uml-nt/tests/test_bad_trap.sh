#!/usr/bin/env bash
# S511: find the FORK IN THE ROAD — the round whose resume target first lands in
# file-backed data — not just the death it leads to.
#
# 510 showed death = last + 5: we released at 0x60e93a91, the guest ran five
# bytes of ASCII and faulted. So the trap that produced that release target was
# ALREADY in data, and the entry into data happened earlier. This round names it:
#
#   [bad-trap] seq= pid= prev_trap=0x… prev_src=elf-text|file-map-data|anon|
#              outside prev_nr=<syscall> prev_args=[a0,a1,a2] cur=0x… cur_src=…
#   [bad-trap] count=N            (carried in [resume-rip] … bad_trap=N)
#
# prev_nr/prev_args are the point: WHICH syscall returned a rip that is data.
# And every release now carries its own classification:
#
#   [resume-rip] last=0x… last_src=elf-text|file-map-data|anon|outside death=0x…
#                equal=0|1 src=regs|mc_want|resume_rip|trap cmd=… bad_trap=N
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
C="$O/skas/stub_ctl.c"
P="$O/skas/process.c"

# ---- 1. a shared classifier, same vocabulary as [exec-map]/[death-map] ---
grep -q 'const char \*uml_nt_vma_class(void \*conn, unsigned long long rip)' "$C" \
	|| { echo "FAIL: no VMA classifier"; exit 1; }
for cls in 'elf-text' 'file-map-data' 'anon-exec' 'non-exec' 'outside'; do
	grep -qF "\"$cls\"" "$C" || { echo "FAIL: classifier cannot say $cls"; exit 1; }
done
# it must reuse the image set and the file flag, like the audit does
grep -q 'uml_nt_imgwatch_is_image(c, v->run_off)' "$C" \
	|| { echo "FAIL: elf-text not decided by the image set"; exit 1; }
grep -q 'v->flags & UML_NT_VMA_FILE' "$C" \
	|| { echo "FAIL: file-map-data not decided by the file flag"; exit 1; }

# ---- 2. the release records its own classification ---------------------
grep -q 'c->last_src = csrc;' "$C" || { echo "FAIL: last_src is not stored"; exit 1; }
grep -q '\[resume-rip\] last=0x%llx' "$P" || { echo "FAIL: no [resume-rip]"; exit 1; }
grep -qF 'last_src=%s' "$P" || { echo "FAIL: [resume-rip] has no last_src"; exit 1; }
grep -qF 'bad_trap=%d' "$P" || { echo "FAIL: [resume-rip] has no bad_trap total"; exit 1; }

# ---- 3. the first into-data release, with the round BEFORE it ----------
grep -q '\[bad-trap\] seq=%llu pid=%d prev_trap=0x%llx' "$C" \
	|| { echo "FAIL: no [bad-trap] first"; exit 1; }
for piece in 'prev_src=%s' 'prev_nr=%llu' 'prev_args=[' '0x%llx,0x%llx,' 'cur_src=%s'; do
	grep -qF "$piece" "$C" || { echo "FAIL: [bad-trap] cannot print $piece"; exit 1; }
done
# the previous round's syscall + args are captured at every release
grep -q 'c->prev_nr = c->last_nr;' "$C" || { echo "FAIL: prev_nr is not stored"; exit 1; }
grep -q 'c->prev_args\[0\] = c->d->args\[0\];' "$C" \
	|| { echo "FAIL: prev_args are not stored"; exit 1; }
# it fires on the TRANSITION into file-backed data, once per conn, capped
grep -q 'int is_data = (csrc\[0\] == .f.);' "$C" \
	|| { echo "FAIL: the trigger is not 'this release is file-map-data'"; exit 1; }
grep -q 'c->bad_trap_n < 8' "$C" || { echo "FAIL: the record is not capped at 8"; exit 1; }
grep -q 'g_bad_trap_count++' "$C" || { echo "FAIL: the total is not counted"; exit 1; }
# it must run at the release (before the answer is handed over)
TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
awk '/int uml_nt_pump_conn\(/,/^}/' "$C" > "$TMP"
BT=$(grep -n '\[bad-trap\] seq=' "$TMP" | head -1 | cut -d: -f1)
RL=$(grep -n 'NtSetEvent(c->evt_out' "$TMP" | head -1 | cut -d: -f1)
if ! { [ -n "$BT" ] && [ -n "$RL" ] && [ "$BT" -lt "$RL" ]; }; then
	echo "FAIL: [bad-trap] does not run before the release ($BT/$RL)"; exit 1
fi

# ---- 4. keep 508/509/510 and dhyg=0 ------------------------------------
grep -q 'uml_nt_conn_registered(o)' "$C" || { echo "FAIL: stale-conn guard gone"; exit 1; }
grep -q 'uml_nt_stub_view_ok(o->d)' "$C" || { echo "FAIL: stale-view guard gone"; exit 1; }
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$C" || { echo "FAIL: dhyg default changed"; exit 1; }
grep -q 'c->last_resume_rip = c->d->regs.rip;' "$C" \
	|| { echo "FAIL: 510's resume-rip memory gone"; exit 1; }

echo "bad_trap: the release that first lands in file-backed data names the syscall before it"
