#!/usr/bin/env bash
# S519: the stale-pointer rule belongs at the READ, not at the caller.
#
# Three faults in a row were the same class with the guard in the wrong place:
#   508  spin scan      — caller checked registry membership
#   516  [death-map]    — caller checked again
#   518  uml_nt_sample_read — read `incl 0x3d8(%rax)` two instructions in, on a
#        conn the caller had already freed. A caller's guard cannot protect a
#        callee, so every new caller re-offends.
#
# The rule is now implemented once and used at the read:
#   uml_nt_conn_live(c)   registry membership, POINTER COMPARISON only
#   uml_nt_view_live(d)   the stub view is still mapped (S454's contract)
# and the audit is a line in the log, not a code review:
#   [conn-audit] site=… guarded=2|1|0
#   [conn-audit] sites=N at_read=N caller_only=N unguarded=N
# guarded=2 = refuses at the read (the rule), 1 = caller-only (legacy), 0 = none.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
C="$O/skas/stub_ctl.c"
H="$O/include/syscall.h"

# ---- 1. the two helpers, and their nature -----------------------------
grep -q 'int uml_nt_conn_live(const struct uml_nt_stub_conn \*c);' "$H" \
	|| { echo "FAIL: no uml_nt_conn_live"; exit 1; }
grep -q 'int uml_nt_view_live(const struct uml_nt_stub_data \*d);' "$H" \
	|| { echo "FAIL: no uml_nt_view_live"; exit 1; }
grep -q 'return uml_nt_conn_registered(c);' "$C" \
	|| { echo "FAIL: conn_live is not the pointer-only registry test"; exit 1; }
grep -q 'return uml_nt_stub_view_ok(d);' "$C" \
	|| { echo "FAIL: view_live is not the S454 contract"; exit 1; }

# ---- 2. the reader refuses before its first field --------------------
awk '/static int uml_nt_sample_read\(/,/^}/' "$C" > /tmp/sr.$$ || true
# the guards must come before the first mention of c->smp_ctx *inside the reader*
SR=$(grep -n 'static int uml_nt_sample_read(' "$C" | head -1 | cut -d: -f1)
F=$(awk -v s="$SR" 'NR>s && /if \(!uml_nt_conn_live\(c\)\)/ {print NR; exit}' "$C")
V=$(awk -v s="$SR" 'NR>s && /if \(!uml_nt_view_live\(c->d\)\)/ {print NR; exit}' "$C")
D=$(awk -v s="$SR" 'NR>s && /ctx = c->smp_ctx;/ {print NR; exit}' "$C")
# conn_live must precede ANY field read (c->smp_ctx); the view guard must
# precede the first use of the VIEW (c->d), which may be later.
D2=$(awk -v s="$SR" 'NR>s && /c->d/ {print NR; exit}' "$C")
if ! { [ -n "$F" ] && [ -n "$D" ] && [ -n "$V" ] && [ "$F" -lt "$D" ] && [ "$V" -le "$D2" ]; }; then
	echo "FAIL: the reader touches fields before the guards ($F/$V/$D/$D2)"; exit 1
fi
grep -q '\[sample-guard\] stale conn %px' "$C" \
	|| { echo "FAIL: a refused conn is not named"; exit 1; }
grep -q '\[sample-guard\] conn %lu: view not live' "$C" \
	|| { echo "FAIL: a dead view is not named"; exit 1; }
rm -f /tmp/sr.$$

# ---- 3. the audit is a printed table with a summary ------------------
grep -q '\[conn-audit\] site=%s guarded=%d' "$C" \
	|| { echo "FAIL: no per-site audit line"; exit 1; }
grep -q '\[conn-audit\] sites=%u at_read=%d caller_only=%d unguarded=%d' "$C" \
	|| { echo "FAIL: no audit summary"; exit 1; }
grep -q 'uml_nt_conn_audit_print();' "$O/console.c" \
	|| { echo "FAIL: the audit is never printed at boot"; exit 1; }
# and the table must cover the three sites that actually faulted
for site in 'uml_nt_spin_scan' 'uml_nt_death_map_dump' 'uml_nt_sample_read'; do
	grep -q "$site" "$C" || { echo "FAIL: audit does not cover $site"; exit 1; }
done

# ---- 4. S519(3): the chosen record is named beside the verdict -------
grep -q '\[file-content\] record chosen: span=0x%llx seq=%llu' "$O/skas/stub_ctl.c" \
	|| { echo "FAIL: [file-content] does not name the chosen record"; exit 1; }
grep -q 'void uml_nt_fmap_chosen(int pid' "$O/skas/syscall.c" \
	|| { echo "FAIL: no way to ask which record was chosen"; exit 1; }

# ---- 5. the standing rules -------------------------------------------
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$C" || { echo "FAIL: dhyg default changed"; exit 1; }
grep -q 'sym=(not kernel space)' "$HERE/../../.github/workflows/uml-nt-m55-systemd.yml" \
	|| { echo "FAIL: [kfault] filter removed"; exit 1; }

echo "conn_audit: the refusal lives at the read, and the audit is a printed table"
