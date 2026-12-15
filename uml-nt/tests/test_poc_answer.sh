#!/usr/bin/env bash
# S485: the POC answer channel is the block, not the entry snapshot.
#
# S458 moved everything in uml_nt_syscall_handle onto one entry snapshot so a
# blocked handler could not touch a possibly-unmapped block — right for the
# handler's own state, but it also replaced the read-back of the POC helpers'
# answer:
#
#       uml_nt_sys_wait4(c, d, a);   /* helper writes d->retval + d->err */
#       ret = s->retval;             /* S458: = the PREVIOUS answer */
#
# so fork answered with a stale number and wait4 answered "a pid" with an
# unwritten wstatus. The M3.7 probe compared wstatus with 0x0700, did not match,
# and exited 34 (.Lfail34) — which is exactly the "ROUND-TRIP OK never printed"
# the M3 CI gate had recorded on 39 consecutive commits without a name.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"

# the helpers that answer THROUGH the block (POC / non-task-backed path)
grep -q 'void uml_nt_sys_fork' "$HERE/../kernel/overlay/arch/um/os-Windows/include/syscall.h" \
	|| { echo "FAIL: uml_nt_sys_fork vanished"; exit 1; }
grep -q 'uml_nt_sys_wait4(struct uml_nt_stub_conn' "$S" \
	|| grep -q 'void uml_nt_sys_wait4' "$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c" \
	|| { echo "FAIL: uml_nt_sys_wait4 vanished"; exit 1; }

# 1. no POC branch may read the answer out of the entry snapshot
if grep -q 'ret = s->retval' "$S"; then
	echo "FAIL: a POC branch answers from the ENTRY snapshot (stale value)"
	exit 1
fi

# 2. and every POC helper that answers through the block must be read back
#    from the block, once per branch that calls it
f=$(grep -c 'uml_nt_sys_fork(c, d)' "$S")
w=$(grep -c 'uml_nt_sys_wait4(c, d, a)' "$S")
r=$(grep -c 'ret = (long long)d->retval' "$S")
[ "$f" -ge 3 ] || { echo "FAIL: expected 3 POC fork call sites, found $f"; exit 1; }
[ "$w" -eq 1 ] || { echo "FAIL: expected 1 POC wait4 call site, found $w"; exit 1; }
[ "$r" -eq "$((f + w))" ] \
	|| { echo "FAIL: $((f + w)) helper answers, $r are read back"; exit 1; }

# 3. the reason is in the file, for the next reader of the diff
grep -q 'S485: the POC helper answers through d->retval' "$S" \
	|| { echo "FAIL: no explanation next to the fix"; exit 1; }

echo "poc_answer: helper answers are read from the block, not the snapshot"
