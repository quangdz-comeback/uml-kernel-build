#!/usr/bin/env bash
# S510: before blaming the guest for jumping into data, ask whether WE put the
# address there.
#
# 509 showed the post-marker death is a guest-space rip inside ASCII data of a
# file-backed VMA (why=file-map-data) — and proposed tightening the mapping. But
# tightening only turns "illegal instruction" into SIGSEGV: the conn still dies
# and the run is still red. The cheaper and more fundamental question is who
# SENT the guest there. This port releases the stub at an address it writes into
# the answer (d->regs.rip), so the first suspect is the answer path itself:
#
#   [resume-rip] last=0x… death=0x… equal=0|1 src=regs|mc_want|resume_rip|trap
#
# equal=1  the death rip IS the rip we resumed at ⇒ our bug, and src names the
#          published word that carried it
# equal=0  the guest went there by itself ⇒ then (and only then) a permission
#          change is the right repair, and the jump's shape is named too:
#   [branch-src] ra_at=0x… ra_value=0x… insn16=… rip=0x…++
#          (the word at rsp, and the 16 bytes ending at the rip: ret / call r /
#           jmp *table each look different)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
P="$O/skas/process.c"
C="$O/skas/stub_ctl.c"
H="$O/include/syscall.h"

# ---- 1. the per-conn memory of the released rip -----------------------
grep -q 'unsigned long long last_resume_rip;' "$H" \
	|| { echo "FAIL: no last_resume_rip on the conn"; exit 1; }
grep -q 'c->last_resume_rip = c->d->regs.rip;' "$C" \
	|| { echo "FAIL: the released rip is not recorded"; exit 1; }
# it must be recorded at the release, not somewhere later
TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
awk '/int uml_nt_pump_conn\(/,/^}/' "$C" > "$TMP"
RR=$(grep -n 'c->last_resume_rip = ' "$TMP" | head -1 | cut -d: -f1)
RL=$(grep -n 'NtSetEvent(c->evt_out' "$TMP" | head -1 | cut -d: -f1)
if ! { [ -n "$RR" ] && [ -n "$RL" ] && [ "$RR" -lt "$RL" ]; }; then
	echo "FAIL: the resume rip is recorded after the release ($RR/$RL)"; exit 1
fi

# ---- 2. the death verdict ---------------------------------------------
grep -q '\[resume-rip\] last=0x%llx' "$P" || { echo "FAIL: no [resume-rip]"; exit 1; }
for piece in 'death=0x%llx' 'equal=%d' 'src=%s'; do
	grep -qF "$piece" "$P" || { echo "FAIL: [resume-rip] cannot print $piece"; exit 1; }
done
grep -q 'eq = (dr == c->last_resume_rip);' "$P" \
	|| { echo "FAIL: the comparison is not against the released rip"; exit 1; }
for src in '"regs"' '"mc_want"' '"resume_rip"' '"trap"'; do
	grep -qF "$src" "$P" || { echo "FAIL: src cannot say $src"; exit 1; }
done

# ---- 3. the jump's shape ----------------------------------------------
for piece in 'ra_at=0x%llx' 'ra_value=0x%llx' 'insn16=%016llx%016llx'; do
	grep -qF "$piece" "$P" || { echo "FAIL: [branch-src] cannot print $piece"; exit 1; }
done
grep -q 'c->d->unowned_rip - 16, 16' "$P" \
	|| { echo "FAIL: [branch-src] does not read the 16 bytes BEFORE the rip"; exit 1; }

# ---- 4. don't regress 508/509 ------------------------------------------
grep -q 'uml_nt_conn_registered(o)' "$C" || { echo "FAIL: stale-conn guard gone"; exit 1; }
grep -q 'uml_nt_stub_view_ok(o->d)' "$C" || { echo "FAIL: stale-view guard gone"; exit 1; }
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$C" || { echo "FAIL: dhyg default changed"; exit 1; }
grep -q 'not-an-address' "$P" || { echo "FAIL: [bad-ra] lost the not-an-address verdict"; exit 1; }

echo "resume_rip: the death rip is compared with the rip we released at, and the jump's shape is named"
