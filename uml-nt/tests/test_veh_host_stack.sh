#!/usr/bin/env bash
# S489: the host side of an UNOWNED record, and the one class that may be handled.
#
# Referee 488 settled what the 0xC00000FD is NOT: rsp-8 sat in a committed guest
# stack page, while the exception's own address was two MiB below the stub
# thread's stack limit — inside the thread's own stack RESERVATION. That is the
# "guest pointer handed to host code" class, and the VEH's answer to it decides
# whether the boot dies.
#
# This test pins: the record's host numbers, the pointer-origin search, the VEH
# verdict line, and the bounded commit-and-resume path that replaces
# CONTINUE_SEARCH for a read in that reservation.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ST="$HERE/../stub/stub.c"
H="$HERE/../kernel/overlay/arch/um/include/shared/stub_nt.h"
K="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
P="$HERE/../kernel/overlay/arch/um/os-Windows/skas/process.c"
HL="$HERE/../kernel/overlay/arch/um/include/shared/hop_live.h"

# 1. the shared block carries the host side, appended (the pinned hop offsets
#    must not move), and the size assertion was updated with it
for f in unowned_host_base unowned_host_limit unowned_host_delta \
	 unowned_mod_off unowned_mod_insn unowned_ptr_at unowned_in_host \
	 unowned_mod unowned_insn16_ok unowned_ptr_found \
	 unowned_ptr_base_found unowned_veh unowned_v17; do
	grep -q "$f" "$H" || { echo "FAIL: the block has no $f"; exit 1; }
done
grep -q 'UML_NT_STUB_DATA_HOP_LIVE_OFF	0x3350u' "$HL" \
	|| { echo "FAIL: the pinned hop_live offset moved"; exit 1; }
# the size constant must have grown past the pre-v17 value: adding fields to the
# block without moving it is exactly the drift the compile-time assertion catches,
# so the test checks the number, not a comment.
sz=$(grep -o 'UML_NT_STUB_DATA_SIZE_V8[[:space:]]*0x[0-9a-f]*' "$HL" | grep -o '0x[0-9a-f]*')
[ -n "$sz" ] || { echo "FAIL: no block size constant"; exit 1; }
if [ $((sz)) -le $((0x35d0)) ]; then
	echo "FAIL: the block size was not bumped for v17/v18 ($sz)"; exit 1
fi

# 2. the stub records it: TEB stack, module of the rip, 16 bytes there, and the
#    search for the faulting VALUE in the guest stack pages
REC=$(awk '/^static void record_host_side/,/^}/' "$ST")
[ -n "$REC" ] || { echo "FAIL: no host-side recorder"; exit 1; }
for want in 'gs' 'unowned_host_limit' 'unowned_mod_off' 'veh_readable_n' \
	 'unowned_ptr_found' 'unowned_ptr_base_found'; do
	case "$REC" in
	*"$want"*) ;;
	*) echo "FAIL: the recorder ignores $want"; exit 1 ;;
	esac
done
grep -q 'record_host_side(er, c)' "$ST" \
	|| { echo "FAIL: the recorder is never called"; exit 1; }

# 3. the VEH's decision for a host stack fault, printed, and taken BEFORE the
#    last-chance report on every path that used to die unowned
DEC=$(awk '/^static LONG veh_host_stack_decide/,/^}/' "$ST")
[ -n "$DEC" ] || { echo "FAIL: the VEH has no host-stack decision"; exit 1; }
for want in '0xC00000FDu' 'VirtualAlloc' 'MEM_COMMIT' \
	 'EXCEPTION_CONTINUE_EXECUTION' 'commit-budget'; do
	case "$DEC" in
	*"$want"*) ;;
	*) echo "FAIL: the decision ignores $want"; exit 1 ;;
	esac
done
grep -q '\[veh-stack\] code=%x addr=%llx rsp=%llx handled=%d' "$ST" \
	|| { echo "FAIL: the verdict is not printed"; exit 1; }
# bounded: a pointer walking the reservation cannot commit forever
case "$DEC" in
*'veh_stack_commits >= 4'*) ;;
*) echo "FAIL: the commit path is unbounded"; exit 1 ;;
esac
# a WRITE is not resumed (only a read is harmless)
case "$DEC" in
*'not-a-read'*) ;;
*) echo "FAIL: a write into the reservation would be resumed"; exit 1 ;;
esac
n=$(grep -c 'veh_host_stack_decide(er, c)' "$ST" || true)
[ "$n" -ge 2 ] || { echo "FAIL: only $n of the unowned paths ask"; exit 1; }

# 4. the kernel prints it: the exception address against the VMA tree, the
#    module+offset, [ptr-origin], and the [veh-stack] verdict
grep -q 'void uml_nt_unowned_host_report' "$K" \
	|| { echo "FAIL: no kernel-side host report"; exit 1; }
grep -q 'uml_nt_unowned_host_report(c)' "$P" \
	|| { echo "FAIL: the UNOWNED record does not print it"; exit 1; }
REP=$(awk '/^void uml_nt_unowned_host_report/,/^}/' "$K")
for want in '[ptr-origin] found_in_guest=%u at=0x%llx' \
	 '[veh-stack] code=%x addr=0x%llx' \
	 'module=%s +0x%llx' 'in_host_reservation=%u' 'delta_from_limit=%lld'; do
	printf '%s\n' "$REP" | grep -Fq "$want" \
		|| { echo "FAIL: the report is missing $want"; exit 1; }
done

echo "veh_host_stack: the record names whose stack it was, and a read there no longer kills the boot"
