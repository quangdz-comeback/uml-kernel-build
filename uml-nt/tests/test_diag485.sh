#!/usr/bin/env bash
# S485: one boot, instruments only. The round has to answer three questions the
# 483 log could not, and every answer must be a line — not an inference:
#
#   (a) Astra: 262 cannot be the return of read(0, buf, 62). At a syscall trap
#       d->regs.rax is the SYSCALL NUMBER, so [con-read]/[feed-drain] keyed on
#       it were reading newfstatat(1, "", ...) and its pathname rodata. A read is
#       nr == 0; [rd-in]/[rd-out] must be keyed on that, and [rd-out] must print
#       the values SAVED at entry (a blocking read can lose d entirely — S458).
#   (b) Astra: the flush may not come back (lock recursion / a sleeping ldisc
#       called from the syscall handler). [arm-flush] ENTER/EXIT brackets it and
#       flush_in/flush_out make "did not return" countable.
#   (c) "no to=4" must be separable from "no read": [arm-eval] prints the gate's
#       own inputs before it decides, [con-read-gate] names every read.
#
# This test pins the SHAPE. The log is the measurement.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/console.c"
K="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
H="$HERE/../kernel/overlay/arch/um/os-Windows/include/syscall.h"
I="$HERE/../kernel/overlay/arch/um/os-Windows/internal.h"
U="$HERE/../kernel/overlay/arch/um/os-Windows/util.c"
ST="$HERE/../kernel/overlay/arch/um/os-Windows/start_up.c"

# 1. one summary line, all ten counters, printed where a referee run ends.
grep -q '\[diag-summary\] arm_eval=%lu arm_eligible=%lu flush_in=%lu' "$C" \
	|| { echo "FAIL: no [diag-summary] line"; exit 1; }
for f in flush_out arm_commit read_complete read_positive read_unchanged \
	 read_contract_violation tty_inserted; do
	grep -q "$f=%lu" "$C" || { echo "FAIL: summary is missing $f"; exit 1; }
done
awk '/^void os_dump_core/,/^}/' "$U" | grep -q 'uml_nt_con_diag_summary' \
	|| { echo "FAIL: the terminating path does not print the summary"; exit 1; }
grep -q 'uml_nt_con_diag_format(dbuf' "$ST" \
	|| { echo "FAIL: the fatal-exception path does not print the summary"; exit 1; }
grep -q 'uml_nt_con_diag_inserted' "$C" \
	|| { echo "FAIL: tty_inserted has no producer"; exit 1; }
for f in uml_nt_con_diag_seq uml_nt_con_diag_summary uml_nt_con_diag_format \
	 uml_nt_con_diag_flush_in uml_nt_con_diag_flush_out; do
	grep -q "$f" "$I" || { echo "FAIL: internal.h has no $f"; exit 1; }
done
grep -q '\[arm-flush\] ENTER' "$K" || { echo "FAIL: flush has no ENTER"; exit 1; }
grep -q '\[arm-flush\] EXIT' "$K" || { echo "FAIL: flush has no EXIT"; exit 1; }

# 2. the bracket: ONE pick_port, used by the ENTER line and the flush call.
blk=$(awk '/S485: Astra.s \(b\)/,/uml_nt_con_diag_arm_commit/' "$K")
n=$(printf '%s\n' "$blk" | grep -c 'nt_con_pick_port()' || true)
[ "$n" -eq 1 ] || { echo "FAIL: pick_port must be computed once ($n found)"; exit 1; }
printf '%s\n' "$blk" | grep -q 'uml_nt_console_flush_all(aport)' \
	|| { echo "FAIL: the flush does not take the picked port"; exit 1; }
a=$(printf '%s\n' "$blk" | grep -n 'uml_nt_con_diag_flush_in' | cut -d: -f1)
b=$(printf '%s\n' "$blk" | grep -n 'uml_nt_console_flush_all(aport)' | cut -d: -f1)
c=$(printf '%s\n' "$blk" | grep -n 'uml_nt_con_diag_flush_out' | cut -d: -f1)
if [ -z "$a" ] || [ -z "$b" ] || [ -z "$c" ] ||
	[ "$a" -ge "$b" ] || [ "$b" -ge "$c" ]; then
	echo "FAIL: flush_in / flush / flush_out are not in order"; exit 1
fi
printf '%s\n' "$blk" | grep -q 'uml_nt_con_diag_arm_commit' \
	|| { echo "FAIL: the arm itself is not counted"; exit 1; }

# 3. [arm-eval] carries the eight inputs of the decision and is printed BEFORE
#    the outermost gate condition, from predicates named once.
grep -q '\[arm-eval\] pid=%d target=%d stage=%d nr=%llu' "$K" \
	|| { echo "FAIL: no [arm-eval] line"; exit 1; }
grep -q '"fd=%llu gdport=%d parked=%d pending=%d "' "$K" \
	|| { echo "FAIL: [arm-eval] is missing fd/gdport/parked/pending"; exit 1; }
grep -q 'eligible=%d\\n"' "$K" || { echo "FAIL: [arm-eval] has no eligible"; exit 1; }
grep -q 'int eligible = is_mk && parked;' "$K" \
	|| { echo "FAIL: eligible is not the gate's own predicate"; exit 1; }
# S486 split the two flags out (is_login / chain_login), so the outermost
# condition is still named exactly once, now as the OR of the two names.
grep -q 'int is_login = uml_nt_conn_is_login(c);' "$K" \
	|| { echo "FAIL: is_login is not named (second opinion risk)"; exit 1; }
grep -q 'int in_gate = is_login || c->chain_login;' "$K" \
	|| { echo "FAIL: the outermost condition is not named"; exit 1; }
e=$(grep -n '\[arm-eval\] pid=%d' "$K" | head -1 | cut -d: -f1)
g=$(grep -n 'if (in_gate) {' "$K" | head -1 | cut -d: -f1)
if [ -z "$e" ] || [ -z "$g" ] || [ "$e" -ge "$g" ]; then
	echo "FAIL: [arm-eval] is not printed before the gate"; exit 1
fi
grep -q 'uml_nt_con_diag_arm_eval(eligible, uml_nt_console_gate.stage' "$K" \
	|| { echo "FAIL: the eval is not counted"; exit 1; }

# 4. [con-read-gate] exists for reads and says pid/fd/stage.
grep -q '\[con-read-gate\] pid=%d fd=%llu stage=%d' "$K" \
	|| { echo "FAIL: no [con-read-gate] line"; exit 1; }
awk '/S485: at a SYSCALL trap/,/\[con-read-gate\]/' "$K" | grep -q 'd->regs.rax == 0' \
	|| { echo "FAIL: [con-read-gate] is not keyed on nr == 0"; exit 1; }

# 5. the read transaction: [rd-in] before the dispatch, [rd-out] after it, and
#    the completion must not consult the live block at all.
grep -q '\[rd-in\] seq=%llu pid=%d nr=%llu fd=%llu ' "$S" \
	|| { echo "FAIL: no [rd-in]"; exit 1; }
grep -q '\[rd-out\] seq=%llu pid=%d nr=%llu fd=%llu ' "$S" \
	|| { echo "FAIL: no [rd-out]"; exit 1; }
grep -q '\[rd-contract\] seq=%llu req=%llu ret=%lld' "$S" \
	|| { echo "FAIL: no [rd-contract]"; exit 1; }
grep -q '\[rd-delta\] seq=%llu req=%llu ret=%lld pre=%08x ' "$S" \
	|| { echo "FAIL: no [rd-delta]"; exit 1; }
grep -q '"post=%08x changed=%d pre_ok=%u post_ok=%u' "$S" \
	|| { echo "FAIL: [rd-delta] is missing post/changed/pre_ok/post_ok"; exit 1; }
i=$(grep -n '\[rd-in\] seq=%llu' "$S" | head -1 | cut -d: -f1)
sw=$(grep -n 'switch (nr) {' "$S" | head -1 | cut -d: -f1)
o=$(grep -n '\[rd-out\] seq=%llu' "$S" | head -1 | cut -d: -f1)
rv=$(grep -n 's->retval = ret;' "$S" | head -1 | cut -d: -f1)
if [ -z "$i" ] || [ -z "$sw" ] || [ "$i" -ge "$sw" ]; then
	echo "FAIL: [rd-in] is not at ENTRY (after the dispatch)"; exit 1
fi
if [ -z "$o" ] || [ -z "$rv" ] || [ "$o" -le "$rv" ]; then
	echo "FAIL: [rd-out] is not at COMPLETION"; exit 1
fi
# the completion block must use the saved copy, not d->args / a[]
done_blk=$(awk '/S485: the read COMPLETES here/,/Shelley 301/' "$S")
if printf '%s\n' "$done_blk" | grep -v '^[[:space:]]*\*' | \
   grep -Eq 'd->args|(^|[^a-z_])a\[[01]\]'; then
	echo "FAIL: the completion re-reads the live round instead of the saved copy"
	exit 1
fi
printf '%s\n' "$done_blk" | grep -q 'c->rd_txn_req' \
	|| { echo "FAIL: the requested count is not the saved one"; exit 1; }
printf '%s\n' "$done_blk" | grep -q 'ret > (long long)rreq' \
	|| { echo "FAIL: the contract test is not ret > req"; exit 1; }

# 6. the saved slot exists in the conn, and it is a read (nr 0) that gets one.
for f in rd_txn_seq rd_txn_buf rd_txn_req rd_txn_fd rd_txn_valid rd_pre_hash; do
	grep -q "$f" "$H" || { echo "FAIL: conn has no $f"; exit 1; }
done
awk '/S485: the READ TRANSACTION starts HERE/,/\[rd-in\]/' "$S" | grep -q 'nr == 0' \
	|| { echo "FAIL: the transaction is not keyed on nr == 0"; exit 1; }
grep -q 'int delta = -1' "$S" \
	|| { echo "FAIL: an unmeasurable pair must say so, not read as unchanged"; exit 1; }

# 7. instrument-only: the decision itself did not move and the marker still
#    rides the same delivery guard.
grep -q 'uml_nt_console_deliver_marker_now((int)c->pid)' "$K" \
	|| { echo "FAIL: the marker branch changed"; exit 1; }
# S487 moved the arm to the gate (the con-read door could never fire: rax is
# the syscall number). The arm point still exists, under its own name.
grep -q 'to=4 anchor=arm-gate' "$K" || { echo "FAIL: the arm point vanished"; exit 1; }
grep -q 'uml_nt_console_flush_all' "$C" || { echo "FAIL: flush-all vanished"; exit 1; }

echo "diag485: one summary line, printed where the run ends"
echo "diag485: the flush is bracketed, and one pick_port serves it"
echo "diag485: the gate prints its own inputs before deciding"
echo "diag485: reads are nr==0, and the completion uses the saved copy"
echo "diag485: the buffer delta is measured, and 'unmeasured' says so"
