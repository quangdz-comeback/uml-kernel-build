#!/usr/bin/env bash
# S487 (iii): the 0xC00000FD death has to carry the stack that overflowed.
#
# Both referees of 486 ended with
#   [stubtest] UNOWNED code=c00000fd last_cmd=3 rip=... rsp=... op=0 addr=...
# and not one number about a stack. c00000fd is STACK_OVERFLOW, so the line names
# a symptom and not its owner. The stub already measures the part only it can see
# (its own thread's rsp against ITS TEB), and the kernel already measures the
# handler's thread; both numbers belong on that line, next to whether a guest
# stack grow had been refused.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
P="$HERE/../kernel/overlay/arch/um/os-Windows/skas/process.c"
U="$HERE/../kernel/overlay/arch/um/os-Windows/util.c"
F="$HERE/../kernel/overlay/arch/um/os-Windows/skas/fault.c"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
FH="$HERE/../kernel/overlay/arch/um/os-Windows/include/fault.h"
I="$HERE/../kernel/overlay/arch/um/os-Windows/internal.h"

# 1. the UNOWNED record carries the stack, from both sides
UN=$(awk '/S487 \(iii\): 0xC00000FD is/,/unowned_addr\);/' "$P")
for f in stub_slack stub_stackbase stub_stacksize stub_tid kstack_min grow_refused; do
	case "$UN" in
	*"$f="*) ;;
	*) echo "FAIL: UNOWNED does not print $f"; exit 1 ;;
	esac
done
# and the fields it prints are the ones the stub records (shared block)
grep -q 'unowned_slack' "$HERE/../kernel/overlay/arch/um/include/shared/stub_nt.h" \
	|| { echo "FAIL: the stub does not record its slack"; exit 1; }
grep -q 'unowned_stackbase' "$HERE/../kernel/overlay/arch/um/include/shared/stub_nt.h" \
	|| { echo "FAIL: the stub does not record its stack base"; exit 1; }

# 2. the probe: one line per near-guard window, bounded, and a minimum kept
awk '/^void uml_nt_stack_slack_probe/,/^}/' "$U" | grep -q 'gs:0x10' \
	|| { echo "FAIL: the probe does not read the TEB stack limit"; exit 1; }
grep -q '\[stub-stack\] min_slack=%llu at_fn=%s' "$U" \
	|| { echo "FAIL: no [stub-stack] line"; exit 1; }
awk '/^void uml_nt_stack_slack_probe/,/^}/' "$U" | grep -q 'slack < 16384ULL' \
	|| { echo "FAIL: the 16 KiB threshold is gone"; exit 1; }
awk '/^void uml_nt_stack_slack_probe/,/^}/' "$U" | grep -q 'g_stack_slack_n < 32' \
	|| { echo "FAIL: the probe is unbounded"; exit 1; }
grep -q 'uml_nt_stack_slack_min' "$U" || { echo "FAIL: no running minimum"; exit 1; }
grep -q 'uml_nt_stack_slack_probe("uml_nt_syscall_handle")' "$S" \
	|| { echo "FAIL: the dispatch entry does not probe"; exit 1; }
grep -q 'void uml_nt_stack_slack_probe(const char \*at_fn);' "$I" \
	|| { echo "FAIL: internal.h has no probe"; exit 1; }

# 3. grow_refused: counted on EVERY refusal path of uml_nt_stack_grow
grep -q 'unsigned long uml_nt_stack_grow_refused;' "$F" \
	|| { echo "FAIL: no refusal counter"; exit 1; }
grep -q 'extern unsigned long uml_nt_stack_grow_refused;' "$FH" \
	|| { echo "FAIL: the counter is not exported"; exit 1; }
# S488 split the body: the proximity door (uml_nt_stack_grow) and the covered
# door (uml_nt_stack_grow_covered) share stack_grow_do, and every refusal in the
# three is counted.
blk=$( { awk '/^static int stack_grow_do/,/^}/' "$F";
         awk '/^int uml_nt_stack_grow\(/,/^}/' "$F"; } )
bumps=$(printf '%s\n' "$blk" | grep -c 'uml_nt_stack_grow_refused++' || true)
returns=$(printf '%s\n' "$blk" | grep -c 'return -1;' || true)
if [ "$bumps" -ne "$returns" ] || [ "$bumps" -lt 4 ]; then
	echo "FAIL: $returns refusal paths, $bumps counted"; exit 1
fi

echo "stub_stack: the overflow line names the stack, the slack and the refusals"
