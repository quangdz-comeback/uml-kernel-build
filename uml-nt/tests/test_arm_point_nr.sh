#!/usr/bin/env bash
# S487 (2): the arm point must be the gate's park branch, not a dead condition.
#
# The old arm lived under `d->args[0] == 0` inside the block gated on
# `d->regs.rax > 0` — and rax at a syscall trap is the SYSCALL NUMBER, never a
# read. So the branch could only fire on a non-read syscall that happened to
# pass 0 as its first argument, and the referee's logs said what that meant:
# arm_commit=0, flush_in=0, marker pending=0 — in 69554 gate evaluations.
#
# The arm now lives where the park is: inside the login/chain gate, on the same
# nr set the gate already treats as "parked" (0/7/23/270/271), at stage >= 3.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
K="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"

# 1. the dead condition is gone from the arm path — anywhere in the file
if grep -q 'd->args\[0\] == 0 && uml_nt_console_marker_is_pending()' "$K"; then
	echo "FAIL: the rax>0 / args[0]==0 arm branch is still there"; exit 1
fi
if grep -q '\[feed-stage\] to=4 anchor=con-read' "$K"; then
	echo "FAIL: the arm still announces the dead door"; exit 1
fi

# 2. the arm is now inside `if (in_gate)` and asks the SAME parked set the gate
#    uses — no second definition of "parked".
gate=$(awk '/S73: a login conn parking/,/uml_nt_syscall_handle\(c, d\)/' "$K")
printf '%s\n' "$gate" | grep -q 'if (in_gate) {' \
	|| { echo "FAIL: the gate body is gone"; exit 1; }
printf '%s\n' "$gate" | grep -q 'to=4 anchor=arm-gate' \
	|| { echo "FAIL: the arm does not announce the gate door"; exit 1; }
printf '%s\n' "$gate" | grep -q 'uml_nt_console_marker_pending((int)c->pid)' \
	|| { echo "FAIL: nothing arms inside the gate"; exit 1; }
# it must be guarded by parked && stage >= 3, and must not arm twice
arm=$(printf '%s\n' "$gate" | awk '/S487 \(2\):/,/uml_nt_con_diag_arm_commit/')
printf '%s\n' "$arm" | grep -q 'parked' || { echo "FAIL: the arm ignores parked"; exit 1; }
printf '%s\n' "$arm" | grep -q 'stage >= 3' || { echo "FAIL: the arm ignores the stage"; exit 1; }
printf '%s\n' "$arm" | grep -q 'uml_nt_console_marker_pid() == 0' \
	|| { echo "FAIL: the arm can re-arm a conn that is already pending"; exit 1; }

# 3. S483's flush stays WITH the arm (it is what makes a parked bash deliverable)
printf '%s\n' "$arm" | grep -q 'uml_nt_console_flush_all(aport)' \
	|| { echo "FAIL: the flush left the arm point"; exit 1; }
printf '%s\n' "$arm" | grep -q 'uml_nt_con_diag_flush_in' \
	|| { echo "FAIL: the flush is no longer counted"; exit 1; }
printf '%s\n' "$arm" | grep -q 'uml_nt_con_diag_arm_commit' \
	|| { echo "FAIL: the arm is no longer counted"; exit 1; }
# ONE pick_port for the bracket (the S485 contract)
[ "$(printf '%s\n' "$arm" | grep -c 'nt_con_pick_port()' || true)" -eq 1 ] \
	|| { echo "FAIL: pick_port is not computed once"; exit 1; }

echo "arm_point_nr: the arm is a park in the gate, on nr 0/7/23/270/271"
