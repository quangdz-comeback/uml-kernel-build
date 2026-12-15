#!/usr/bin/env bash
# S490: the death is recorded by whoever sees it LAST, and it says whose stack
# the thread was on.
#
# The 489 referees died with the AV and NO handler ran at all: unhandled_calls=0,
# UNOWNED=0, veh_entries=1244. Two consequences, both instruments:
#
#   (1) report_unowned's latch was FIRST-wins (InterlockedExchange), so the
#       exception that killed the process was dropped whenever anything earlier
#       had been recorded. Last wins now, with a 2-deep history.
#   (2) at the moment the death is detected, [tomb] names the thread's own TEB
#       (StackBase/StackLimit), the LAST rsp the stub managed to sample (with
#       the round counter that proves the sampler was alive) and the verdict
#       rsp_in_own_stack / rsp_delta_from_limit — the number that decides
#       between "the guest faulted" and "the stack could not be used".
#   (3) and the handler checks the same thing on its own resume stack every
#       round ([body-sp-check]); if it is not its own, the guest is NOT resumed.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ST="$HERE/../stub/stub.c"
H="$HERE/../kernel/overlay/arch/um/include/shared/stub_nt.h"
P="$HERE/../kernel/overlay/arch/um/os-Windows/skas/process.c"

# (1) last wins: no first-wins latch left, and a two-deep history exists
if grep -q 'static volatile LONG reported;' "$ST"; then
	echo "FAIL: the first-wins latch is still there"; exit 1
fi
grep -q 'S490 (1): LAST wins, not first' "$ST" \
	|| { echo "FAIL: the latch change is not explained"; exit 1; }
grep -q 'unowned_hist\[2\]' "$H" || { echo "FAIL: no 2-deep history"; exit 1; }
grep -q 'unowned_seq_n' "$H" || { echo "FAIL: no newest-sequence marker"; exit 1; }
REC=$(awk '/^static void report_unowned/,/^}/' "$ST")
case "$REC" in
*unowned_hist_n++*) ;;
*) echo "FAIL: the record does not count records"; exit 1 ;;
esac

# (2) the tomb: TEB of the dying thread, its last rsp, the tick, the verdict
TOMB=$(awk '/^static void uml_nt_death_tomb/,/^}/' "$P")
[ -n "$TOMB" ] || { echo "FAIL: no [tomb]"; exit 1; }
for want in 'stub_sp_base' 'stub_sp_lim' 'stub_sp' 'stub_sp_tick' \
	 'rsp_in_own_stack' 'rsp_delta_from_limit' 'veh_phase' \
	 'round_step'; do
	case "$TOMB" in
	*"$want"*) ;;
	*) echo "FAIL: [tomb] ignores $want"; exit 1 ;;
	esac
done
grep -q 'uml_nt_death_tomb(c)' "$P" || { echo "FAIL: [tomb] never prints"; exit 1; }
# the last eight served rounds and the hop, from what the kernel keeps
grep -q '\[tomb-sc\]' "$P" || { echo "FAIL: no syscall tail"; exit 1; }
grep -q '\[tomb-hop\]' "$P" || { echo "FAIL: no hop record"; exit 1; }
# the sampler must be counted, not claimed
grep -q 'd->stub_sp_tick++' "$ST" \
	|| { echo "FAIL: the per-round sample is not counted"; exit 1; }

# (3) the handler's own stack check, on the resume path, loud and not resuming
CHK=$(awk '/S490 \(3\): after the guest context is recorded/,/ExitProcess\(0x90\)/' "$ST")
[ -n "$CHK" ] || { echo "FAIL: no [body-sp-check]"; exit 1; }
for want in 'gs:0x30' 'base' 'lim' 'rsp >= lim && rsp < base' 'veh_stk.size'; do
	case "$CHK" in
	*"$want"*) ;;
	*) echo "FAIL: the check ignores $want"; exit 1 ;;
	esac
done
grep -q '\[body-sp-check\] ok=%d rsp=0x%llx' "$ST" \
	|| { echo "FAIL: the check is silent on the good path"; exit 1; }
grep -q '\[body-sp-check\] ok=0 ' "$ST" \
	|| { echo "FAIL: the check is silent on the bad path"; exit 1; }
case "$CHK" in
*'ExitProcess(0x90)'*) ;;
*) echo "FAIL: a bad resume stack still resumes the guest"; exit 1 ;;
esac
grep -q 'body_sp_bad' "$H" || { echo "FAIL: no bad-stack counter"; exit 1; }

# the marker chain is untouched by this round
grep -q 'to=4 anchor=arm-gate' "$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c" \
	|| { echo "FAIL: the arm point moved"; exit 1; }

echo "death_tomb: the last exception wins, and the tomb names whose stack it was"
