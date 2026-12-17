#!/usr/bin/env bash
# S508: the kernel fault that made the good baseline red, and who publishes the
# host pointers we must not wipe.
#
# (1) Referee 49650317071 walked 69.108 lines (dhyg=0 — the good baseline) and
# still printed "[shape] fault=1 rip=6004506f". Resolved against that run's own
# vmlinux the rip is inside nt_spin_thread, at
#   mov 0x3580(%rax,%r9,8),%r10
# i.e. an array read through `o`, a conn taken from a task's mm — a conn that
# had been destroyed and kvfree()d, so the 100 ms sampler read freed memory.
# The fix is a membership test that is safe ON a stale pointer (pointer
# comparison against the conn registry) plus a line that names what it skipped:
#   [spin-guard] stale conn ptr … from mm of pid … — skipped
#
# (3) And because 507 proved the dispatch-window host pointers are load-bearing,
# the writer is named at the moment of publishing:
#   [host-ptr-write] round= site= at=field value=
#
# (2) The runner can now symbolize a kernel-fault rip itself, so the next one is
# not hand-resolved: [kfault] rip=0x.. sym=.. src=file:line.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
C="$O/skas/stub_ctl.c"
H="$O/include/syscall.h"
W="$HERE/../../.github/workflows/uml-nt-m55-systemd.yml"

# ---- 1. the stale-conn guard -------------------------------------------
grep -q 'int uml_nt_conn_registered(const struct uml_nt_stub_conn \*c)' "$C" \
	|| { echo "FAIL: no registry membership test"; exit 1; }
grep -q 'int uml_nt_conn_registered(const struct uml_nt_stub_conn \*c);' "$H" \
	|| { echo "FAIL: the test is not declared"; exit 1; }
# it must compare pointers only — reading a field of a stale conn is the fault
awk '/^int uml_nt_conn_registered/,/^}/' "$C" | grep -q 'conn_reg\[i\] == c' \
	|| { echo "FAIL: the test does not compare pointers"; exit 1; }
if awk '/^int uml_nt_conn_registered/,/^}/' "$C" | grep -q 'c->'; then
	echo "FAIL: the test dereferences the pointer it is validating"; exit 1
fi
# the sampler asks BEFORE its first field read
awk '/static void uml_nt_spin_scan/,/spin_scanned\+\+/' "$C" > /tmp/sg.$$ || true
grep -q 'if (!uml_nt_conn_registered(o))' "$C" \
	|| { echo "FAIL: the spin scan never asks"; exit 1; }
SG=$(grep -n 'if (!uml_nt_conn_registered(o))' "$C" | head -1 | cut -d: -f1)
FIRST=$(grep -n 'o->thread == NULL' "$C" | head -1 | cut -d: -f1)
if ! { [ -n "$SG" ] && [ -n "$FIRST" ] && [ "$SG" -lt "$FIRST" ]; }; then
	echo "FAIL: the guard comes after the first dereference ($SG/$FIRST)"; exit 1
fi
grep -q '\[spin-guard\] stale conn ptr' "$C" \
	|| { echo "FAIL: a skipped stale conn is not named"; exit 1; }
# and the SECOND stale pointer the sampler reads: the stub view (d)
grep -q 'if (!uml_nt_stub_view_ok(o->d))' "$C" \
	|| { echo "FAIL: the sampler reads d without checking the view"; exit 1; }
VS=$(grep -n 'uml_nt_stub_view_ok(o->d)' "$C" | head -1 | cut -d: -f1)
FD=$(grep -n 'o->d->stub_sp_base\|o->req_frozen_req == o->d->req_seq' "$C" | head -1 | cut -d: -f1)
if ! { [ -n "$VS" ] && [ -n "$FD" ] && [ "$VS" -lt "$FD" ]; }; then
	echo "FAIL: the view check comes after the first d read ($VS/$FD)"; exit 1
fi
grep -q '\[spin-guard\] conn %lu: stub view not live' "$C" \
	|| { echo "FAIL: a dead view is not named"; exit 1; }
rm -f /tmp/sg.$$

# ---- 2. the publisher, named at publish time ---------------------------
grep -q '\[host-ptr-write\] round=%llu site=%s' "$C" \
	|| { echo "FAIL: no [host-ptr-write] with a site"; exit 1; }
for site in 'd->regs.rip' 'd->resume_rip' 'd->tramp_va' 'c->exp_resume_rip' 'c->mc_want'; do
	grep -qF "\"$site\"" "$C" || { echo "FAIL: [host-ptr-write] does not watch $site"; exit 1; }
done
grep -q '0x7ff000000000ull' "$C" || { echo "FAIL: wrong host range"; exit 1; }
# it must run before the answer is released, like the hygiene did
TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
awk '/int uml_nt_pump_conn\(/,/^}/' "$C" > "$TMP"
HW=$(grep -n 'host-ptr-write' "$TMP" | head -1 | cut -d: -f1)
RL=$(grep -n 'NtSetEvent(c->evt_out' "$TMP" | head -1 | cut -d: -f1)
if ! { [ -n "$HW" ] && [ -n "$RL" ] && [ "$HW" -lt "$RL" ]; }; then
	echo "FAIL: [host-ptr-write] does not run before the release ($HW/$RL)"; exit 1
fi

# ---- 3. the runner symbolizes kernel-fault rips ------------------------
# shellcheck disable=SC2016  # these are literal shell fragments of the workflow
grep -q '\[kfault\] rip=0x\$r sym=\$sym src=\$src' "$W" \
	|| { echo "FAIL: the runner does not emit [kfault]"; exit 1; }
# shellcheck disable=SC2016
grep -q 'addr2line -f -e "\$VMLINUX"' "$W" \
	|| { echo "FAIL: the runner does not resolve file:line"; exit 1; }
grep -q 'fault=1' "$W" || { echo "FAIL: the runner does not look at [shape] fault=1"; exit 1; }

echo "kfault_and_sites: the stale conn is refused before use, and the publisher is named"
