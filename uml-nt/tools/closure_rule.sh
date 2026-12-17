#!/usr/bin/env bash
# closure_rule.sh — D33: the "may this run close a milestone" rule, in ONE place.
#
# The rule used to live inline in the workflow and it was BLIND: it grepped only
# `Caught <|Freezing|KERNEL NATIVE FAULT`, so referee 49886015210 and 49892179473
# both reported success while init died 9,334 / 10,588 times AFTER the marker at
# one fixed rip ("init jumped into a text buffer"), with no guest syscall between
# deaths, until the 1500 s bound killed the run. [shape] stall=1 was printed, and
# nobody read it because it was a label, not a gate.
#
# Usage: closure_rule.sh <log>
# Exit:  0 only when the run may close a milestone.
#
# What it demands (all of them):
#   1  an ANCHORED, standalone `LOGIN-OK` line;
#   2  NOTHING from the death list after the marker:
#      Caught <  | Freezing | KERNEL NATIVE FAULT | Kernel panic |
#      Attempted to kill init | died silently | SYSCALL-MISCLASS |
#      userspace-tmo | [death-loop]
#   3  the run's own [shape] line says stall=0 and fault=0.
set -uo pipefail

LOG="${1:?usage: closure_rule.sh <log>}"
[ -f "$LOG" ] || { echo "closure: no log at $LOG"; exit 2; }

mk=$(grep -n '^LOGIN-OK' "$LOG" | head -1 | cut -d: -f1)
if [ -z "$mk" ]; then
	echo "closure: MISS — no anchored LOGIN-OK marker (the login chain did not complete)"
	exit 1
fi
echo "closure: marker at line $mk"

# D33b: a PANIC is a death too — a run whose init panicked cannot close anything.
DEATH_RE='Caught <|Freezing|KERNEL NATIVE FAULT|Kernel panic|Attempted to kill init|died silently|SYSCALL-MISCLASS|userspace-tmo|\[death-loop\]'
post=$(tail -n +"$mk" "$LOG" | grep -nE "$DEATH_RE" | head -5)
if [ -n "$post" ]; then
	echo "closure: MISS — the run died after the marker (a milestone cannot close here):"
	printf '%s\n' "$post" | sed 's/^/closure:   post-marker /'
	exit 1
fi
echo "closure: post-marker death list is clean"

shape=$(awk '/\[shape\]/{s=$0} END{print s}' "$LOG")
if [ -z "$shape" ]; then
	echo "closure: MISS — no [shape] line: the run never reported its own totals"
	exit 1
fi
echo "closure: $shape"
case "$shape" in
*stall=0*) ;;
*)	echo "closure: MISS — [shape] reports stall=1 (the boot never settled; a death loop is the usual cause)"
	exit 1;;
esac
case "$shape" in
*fault=0*) ;;
*)	echo "closure: MISS — [shape] reports fault!=0"
	exit 1;;
esac

echo "closure: OK — this run may close a milestone"
exit 0
