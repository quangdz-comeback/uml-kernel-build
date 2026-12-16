#!/usr/bin/env bash
# S562 — D31: the model may only speak for a span it FULLY covers.
#
# Before the ruling the union was taken over whatever segments intersected the
# span and applied to the WHOLE run, so every segment end produced a 64K run
# whose tail no LOAD segment describes and which still received the covered
# part's protection (libsystemd-shared: run [0x330000,0x340000) got 0x04 for a
# tail [0x332000,0x340000) that belongs to no segment). A write there faults,
# the repair re-asks, gets the same narrow answer, and loops — b678594's class,
# partial.
#
#   1  per-page coverage, bss counts as covered-and-W
#   2  partial => 0 + *partial, caller keeps its own prot
#   3  the constant 0x40 answer is NOT used to paper over it
#   4  the caller logs it: [view-prot] partial=1 … why=tail-uncovered keep=…
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
M="$HERE/../kernel/overlay/arch/um/os-Windows/elfpt_model.h"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"

grep -q 'UML_NT_ELFPT_PAGE 0x1000ull' "$M" || { echo "FAIL: no page unit"; exit 1; }
grep -q 'uml_nt_elfpt_page_covered' "$M" || { echo "FAIL: no coverage test"; exit 1; }
grep -q 'uml_nt_elfpt_prot_for_span_ex' "$M" || { echo "FAIL: no partial-capable entry"; exit 1; }
# partial answers 0, never the covered union, never a constant RWX
awk '/for \(p = off & ~\(UML_NT_ELFPT_PAGE - 1\)/{f=1}
     f && /\*partial = 1;/{p=1}
     f && /return 0;/{r=1}
     f && /^\t\}/{exit !(p && r)}' "$M" \
	|| { echo "FAIL: a partial span does not answer 0 with the flag"; exit 1; }
grep -q 'CẤM.*0x40\|explicitly NOT allowed' "$M" \
	|| grep -q 'constant 0x40 answer is explicitly NOT allowed' "$M" \
	|| { echo "FAIL: the 0x40 shortcut is not ruled out in the model"; exit 1; }

# the caller keeps its prot and says so
grep -q 'int partial = 0;' "$C" || { echo "FAIL: caller has no partial flag"; exit 1; }
grep -q 'uml_nt_fmap_prot_for_run((int)c->pid, va, len, &partial)' "$C" \
	|| { echo "FAIL: caller does not pass the flag"; exit 1; }
grep -q '\[view-prot\] partial=1 va=0x%llx' "$C" \
	|| { echo "FAIL: no partial log line"; exit 1; }
grep -q 'if (pf == 0)' "$C" || { echo "FAIL: caller does not keep its prot"; exit 1; }
grep -q 'int \*partial' "$S" || { echo "FAIL: syscall.c does not thread the flag"; exit 1; }

# behaviour: the extended host test (straddle 4 + the K31 case + no narrowing)
bash "$HERE/test_prot_span_behaviour.sh" >/dev/null \
	|| { echo "FAIL: span behaviour"; exit 1; }

echo "partial_span_d31: partial spans get no record instead of a narrower prot"
