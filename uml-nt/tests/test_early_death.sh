#!/usr/bin/env bash
# S531: the early-death class eats every measurement — so it must leave evidence.
#
# 521's retry proved the class is not noise ([retry] attempt=1..3 rc=139 lines≈957,
# same tail: "[vet] pid … active=2" then bounded-run's "Segmentation fault"), and
# 530 added a 575-line variant plus legs with no log at all. Three witnesses, all
# cheap, and the rule that a death must name where it happened:
#
#   [early-death] attempt= rc= lines= tail:    the last 40 log lines, in the JOB log
#   [early-death] re-running with UML_NT_DUMP_MS=200   a second run with the stub's
#                                              own self-minidump ring (task 492)
#   [lch] exit child_rc= self_rc=              the launcher's own exit numbers —
#                                              their ABSENCE is itself the finding
#                                              (rc=139 never prints it)
# plus WER LocalDumps for stub.exe AND launcher.exe, and dumps/*.dmp uploaded
# if: always().
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
W="$HERE/../../.github/workflows/uml-nt-m55-systemd.yml"
L="$HERE/../launcher/launcher.c"

# ---- 1. the tail and the dump-run ------------------------------------
# shellcheck disable=SC2016  # the workflow's shell text is literal here
grep -q '\[early-death\] attempt=\$attempt rc=\$code lines=\$lines tail:' "$W" \
	|| { echo "FAIL: the early-death tail is not printed in the job log"; exit 1; }
grep -q 'tail -40 systemd.log' "$W" \
	|| { echo "FAIL: the tail is not 40 lines"; exit 1; }
grep -q '\[early-death\] re-running with UML_NT_DUMP_MS=200' "$W" \
	|| { echo "FAIL: no self-minidump run on an early death"; exit 1; }
grep -q 'UML_NT_DUMP_MS=200 bash bounded-run.sh' "$W" \
	|| { echo "FAIL: the dump-run does not set the 200 ms ring"; exit 1; }
# it triggers ONLY on the early-death shape
# shellcheck disable=SC2016  # the workflow's shell text is literal here
if ! grep -q 'lines" -lt 1000' "$W"; then
	echo "FAIL: the trigger is not 'rc!=0 and lines<1000'"; exit 1
fi

# ---- 2. WER covers both executables ---------------------------------
for exe in stub.exe launcher.exe; do
	grep -q "LocalDumps\\\\$exe" "$W" \
		|| { echo "FAIL: LocalDumps does not cover $exe"; exit 1; }
done
grep -q 'dumps/\*.dmp' "$W" || { echo "FAIL: dumps are not uploaded"; exit 1; }

# ---- 3. the launcher's own exit line --------------------------------
grep -q '\[lch\] exit child_rc=%d self_rc=%d' "$L" \
	|| { echo "FAIL: no [lch] exit line"; exit 1; }
grep -q 'atexit(lch_exit_print)' "$L" \
	|| { echo "FAIL: the exit line is not registered"; exit 1; }
grep -q 'lch_hook_calls++' "$L" \
	|| { echo "FAIL: child deaths are not counted"; exit 1; }

# ---- 4. standing rules ----------------------------------------------
# shellcheck disable=SC2016
grep -qF 'uml_nt_xw=${{ inputs.xw' "$W" || { echo "FAIL: xw lever gone"; exit 1; }
# shellcheck disable=SC2016
grep -qF 'uml_nt_dhyg=${{ inputs.dhyg' "$W" || { echo "FAIL: dhyg lever gone"; exit 1; }

echo "early_death: the tail, the dump-run, the launcher's exit numbers and WER coverage"
