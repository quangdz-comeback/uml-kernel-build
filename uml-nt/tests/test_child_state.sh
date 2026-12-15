#!/usr/bin/env bash
# S494 (2): a child that exists is not the same as a child that RAN.
#
# 493 settled that bash's child exists ([fork] parent=4036 child=94
# cmd=/bin/bash, children=1 zombies=0) and that -ERESTARTSYS no longer reaches
# user space. What it cannot say is whether that child ever got a round: "alive
# and waiting" and "born but never scheduled" are different repairs (D22
# run-lifecycle vs. a conn that is never woken), and the child's own request
# sequence is the number that separates them.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
K="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"

grep -q 'static void uml_nt_child_state' "$K" || { echo "FAIL: no child census"; exit 1; }
grep -q '\[child-state\] pid=%d state=%c conn=%d ' "$K" \
	|| { echo "FAIL: [child-state] does not name pid/state/conn"; exit 1; }
grep -q '"parked=%d last_nr=%ld rounds=%llu ppid=%d "' "$K" \
	|| { echo "FAIL: [child-state] does not answer parked/last_nr/rounds"; exit 1; }
# rounds must come from the child's own conn, not from the parent's waits
awk '/^static void uml_nt_child_state/,/^}/' "$K" | grep -q 'pc->d->req_seq' \
	|| { echo "FAIL: rounds is not the child conn's own sequence"; exit 1; }
# the task->conn mapping is the one the rest of the tree uses
awk '/^static void uml_nt_child_state/,/^}/' "$K" | grep -q 'nt_conn' \
	|| { echo "FAIL: no conn for the child"; exit 1; }
# a child with no conn at all is itself the answer
awk '/^static void uml_nt_child_state/,/^}/' "$K" | grep -q 'conn=%d' \
	|| { echo "FAIL: a conn-less child would look like a normal one"; exit 1; }
# every 500 waits, bounded
# S495: per-conn cadence — the global total never reached 500 in 494 (census=0)
grep -q 'c->wait4_conn % 500' "$K" || { echo "FAIL: not every 500 round OF THIS conn"; exit 1; }
if grep -q 'g_wait4_total % 500' "$K"; then
	echo "FAIL: the global total is still the cadence"; exit 1
fi
grep -q 'child_dump_n < 16' "$K" || { echo "FAIL: the census is unbounded"; exit 1; }
# and a verdict when the tree says there is no child at all
grep -q 'verdict=no_child rounds=0' "$K" || { echo "FAIL: no verdict"; exit 1; }

echo "child_state: rounds comes from the child's own conn, so 'never scheduled' is a number"
