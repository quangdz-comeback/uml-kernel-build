#!/usr/bin/env bash
# S486: the instrument must be blind in NO window.
#
# The 485 summary (x2 referee, 61.4k/63.0k lines) said the whole marker pipeline
# dies at the PREDICATE — arm_eval=69554, arm_eligible=0 — and that flush_in=0,
# i.e. the flush was never called at all (it sits inside an arm that never
# happened). It then showed why it could not answer the next question: the 48
# [arm-eval] lines were three conns x sixteen rounds, ALL at stage 0/1, because
# the cap was per conn and the login conn lives through the whole chain
# (agetty -> login -> exec -> bash). The window that matters — stage >= 2 on a
# conn inside the gate — never printed once.
#
# So this round adds windows that cannot be exhausted and lines that name WHO:
#   (1) [arm-eval] ... win=hi, when in_gate && stage >= 2, own counter, cap 64
#   (2) [stage-set]  one line per stage move, with the conn's flags and why
#   (3) [arm-probe]  every 2000 evaluations (and one final, from the summary)
#   (4) is_login= / chain_login= separately in [arm-eval]
#   (5) the same two flags on [con-read] and [con-read-gate]
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/console.c"
K="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
H="$HERE/../kernel/overlay/arch/um/os-Windows/include/syscall.h"
I="$HERE/../kernel/overlay/arch/um/os-Windows/internal.h"

# (1) the high window: a second, per-conn budget for stage >= 2 inside the gate.
grep -q 'if (in_gate && uml_nt_console_gate.stage >= 2 &&' "$K" \
	|| { echo "FAIL: no stage>=2 window"; exit 1; }
grep -q 'c->arm_eval_hi_n < 64' "$K" \
	|| { echo "FAIL: the high window has no cap of its own"; exit 1; }
grep -q 'arm_eval_hi_n++;' "$K" || { echo "FAIL: high window not counted"; exit 1; }
grep -q 'eligible=%d win=hi' "$K" || { echo "FAIL: high lines are not labelled"; exit 1; }
grep -q 'arm_eval_hi_n' "$H" || { echo "FAIL: no conn field for the high window"; exit 1; }
# and it must NOT share the first-16 budget (that is the bug it fixes)
if awk '/S486 \(1\): the WINDOW/,/arm_eval_hi_n\+\+/' "$K" | grep -q 'c->arm_eval_n <'; then
	echo "FAIL: the high window still rides the exhausted first-16 cap"; exit 1
fi

# (2) [stage-set]: one line per move, with pid + both flags, emitted from the
#     setter (which is called where the move happens) and printed only on change.
grep -q 'void uml_nt_console_note_stage(int old_stage, int new_stage, int pid,' "$C" \
	|| { echo "FAIL: no stage-move setter"; exit 1; }
grep -q '\[stage-set\] stage=%d pid=%d is_login=%d ' "$C" \
	|| { echo "FAIL: [stage-set] does not name the conn"; exit 1; }
grep -q '"chain_login=%d old=%d why=%s\\n"' "$C" \
	|| { echo "FAIL: [stage-set] does not name the old value / the cause"; exit 1; }
awk '/^void uml_nt_console_note_stage/,/^}/' "$C" | grep -q 'old_stage == new_stage' \
	|| { echo "FAIL: [stage-set] would log every round, not every change"; exit 1; }
# the two sites that move the stage on purpose: arm-feed (0->1) and exec (->3)
awk '/^int uml_nt_console_arm_feed/,/^}/' "$C" | grep -q 'uml_nt_console_note_stage' \
	|| { echo "FAIL: the arm-feed move is silent"; exit 1; }
grep -q 'uml_nt_console_note_stage(st0, (int)uml_nt_console_gate.stage' "$S" \
	|| { echo "FAIL: the exec move is silent"; exit 1; }
# and the flags it prints are the ones of the round the arm point is in
grep -q 'void uml_nt_console_note_gate_conn' "$C" \
	|| { echo "FAIL: the arm point never hands its conn to the stage setter"; exit 1; }
grep -q 'uml_nt_console_note_gate_conn((int)c->pid, is_login,' "$K" \
	|| { echo "FAIL: the gate does not record its conn"; exit 1; }

# (3) [arm-probe]: periodic, unbounded by any per-conn cap, plus a final one from
#     the summary (the last periodic line can be 1999 rounds stale).
grep -q 'if (ae_n % 2000 == 0)' "$K" || { echo "FAIL: no periodic probe"; exit 1; }
grep -q '\[arm-probe\] n=%lu stage=%d pending=%d ' "$K" \
	|| { echo "FAIL: the periodic probe lacks the gate's own view"; exit 1; }
grep -q 'unsigned long uml_nt_con_diag_arm_eval_count(void)' "$C" \
	|| { echo "FAIL: no eval counter for the probe"; exit 1; }
awk '/^void uml_nt_con_diag_summary/,/^}/' "$C" | grep -q '\[arm-probe\] n=%lu' \
	|| { echo "FAIL: the summary does not print the final probe"; exit 1; }
grep -q 'last_stage' "$C" || { echo "FAIL: no last-evaluation state"; exit 1; }
grep -q 'unsigned long uml_nt_con_diag_arm_eval_count(void);' "$I" \
	|| { echo "FAIL: internal.h is missing the probe API"; exit 1; }

# (4) both flags, separately, in [arm-eval] — the merged in_gate hid H.
grep -q '"is_login=%d chain_login=%d "' "$K" \
	|| { echo "FAIL: [arm-eval] still merges the two flags"; exit 1; }
awk '/S485: BOTH predicates named once/,/int in_gate/' "$K" | grep -q 'int is_login = uml_nt_conn_is_login(c);' \
	|| { echo "FAIL: is_login is not its own name"; exit 1; }

# (5) the read witnesses carry the flags too: who is reading decides whether the
#     gate can ever see it.
grep -q '\[con-read\] pid=%d fd=%llu len=%llu gdport=%d ' "$K" \
	|| { echo "FAIL: [con-read] lost its shape"; exit 1; }
grep -q '"is_login=%d chain_login=%d\\n"' "$K" \
	|| { echo "FAIL: [con-read] does not name the conn"; exit 1; }
grep -q '\[con-read-gate\] pid=%d fd=%llu stage=%d ' "$K" \
	|| { echo "FAIL: [con-read-gate] lost its shape"; exit 1; }

# instrument-only: the decision itself is untouched.
grep -q 'int eligible = is_mk && parked;' "$K" || { echo "FAIL: predicate changed"; exit 1; }
grep -q 'uml_nt_console_marker_pending((int)c->pid)' "$K" || { echo "FAIL: arm changed"; exit 1; }
# the summary is printed where the run ends (S485 wired it; this round adds the
# final probe to it) — keep both facts in one place.
grep -q 'uml_nt_con_diag_summary' "$HERE/../kernel/overlay/arch/um/os-Windows/util.c" \
	|| { echo "FAIL: nothing prints the summary at the end"; exit 1; }

echo "diag486: the stage>=2 window has its own budget"
echo "diag486: a stage move names the conn that made it and the conn that sees it"
echo "diag486: the probe cannot be exhausted, and the summary prints the last one"
echo "diag486: is_login and chain_login are separate facts, on reads too"
