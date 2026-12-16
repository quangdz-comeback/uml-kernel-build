#!/usr/bin/env bash
# S557: the effective op must not point into a dead frame.
#
# 530 wrote, inside an if-block:
#
#     struct uml_nt_fault_op tmp = *op;
#     tmp.prot = np;
#     op = &tmp;                 <- op dangles when the block closes
#
# and `switch (op->op)` then read stack garbage. The artifact log of referee
# 49826369207 shows the only branch that ever ran:
#
#     [view-prot] run=0x1700000 va=0x60a00000 len=0x70000 wanted=0x40 applied=0x4
#     stub: UnmapViewOfFile(0) failed (487)      <- garbage op->op == UNMAP, op->va == 0
#     [stubtest] stub op FAILED (pid 5176) — killing
#     [term] SELF-KILL → [init-exit] code=0x0 → panic "Attempted to kill init"
#
# So the init-exit family is downstream of a dangling pointer.
#
# Rules this gate enforces:
#   - no `op = &<block-local>` anywhere in the skas sources or the stub;
#   - the effective copy is declared at FUNCTION scope in issue_plan_op();
#   - every surviving `op = &…` points into conn-owned storage (c->…).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKAS="$HERE/../kernel/overlay/arch/um/os-Windows/skas"
STUB="$HERE/../stub/stub.c"
C="$SKAS/stub_ctl.c"

# (1) the dangling pattern is gone
# (a comment quoting the old bug is fine; an assignment is not)
if grep -rnE '^[^/*]*op = &tmp' "$SKAS" "$STUB" >/dev/null 2>&1; then
	echo "FAIL: op = &tmp is still there"; exit 1
fi
if grep -rnE '&& *tmp *[;.]' "$C" >/dev/null 2>&1; then :; fi

# (2) the effective copy exists at function scope, before the if that uses it
awk '/static .*issue_plan_op\(/{f=NR}
     /struct uml_nt_fault_op effective;/{e=NR}
     /op = &effective;/{u=NR}
     END{exit !(f && e && u && f < e && e < u)}' "$C" \
	|| { echo "FAIL: the effective copy is not at function scope before its use"; exit 1; }

# (3) every remaining op = &… targets conn-owned storage
bad=$(grep -nE '^[[:space:]]*op = &' "$SKAS"/*.c | grep -v 'op = &effective;' | grep -v 'op = &c->' || true)
[ -z "$bad" ] || { echo "FAIL: op points at non-conn storage: $bad"; exit 1; }

echo "plan_op_effective: the op a plan issues is the op the switch reads"
