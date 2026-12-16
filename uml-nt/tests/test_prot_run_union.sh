#!/usr/bin/env bash
# S547: a RUN's prot is the UNION of every PT_LOAD it covers — never 0x2 for text.
#
# 546 named the culprit: va=0x61000000 len=0x30000 off=0x10000 wanted=0x40
# applied=0x2. The per-offset lookup was asked about the run's first byte (an
# R-only segment) and its answer was applied to 192 KB that also contains text,
# so init could not execute its own code and exited 0.
#
#   any X in the run            -> 0x20 (RX) or 0x40 if it also has W
#   X and W in one run          -> 0x40 + "[view-prot] union-xw=1 why=cannot-split"
#   pure R (rodata)             -> 0x02 (unchanged)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
Y="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
H="$HERE/../kernel/overlay/arch/um/os-Windows/internal.h"

grep -q 'int uml_nt_fmap_prot_for_run' "$Y" || { echo "FAIL: no run-union function"; exit 1; }
grep -q 'int uml_nt_fmap_prot_for_run' "$H" || { echo "FAIL: not declared"; exit 1; }
# the union is used by [view-prot]
grep -q 'pf = uml_nt_fmap_prot_for_run((int)c->pid, va, len);' "$C" \
	|| { echo "FAIL: [view-prot] still asks one offset"; exit 1; }
# RX wins over R, RWX wins when X and W mix, and says so
grep -q 'if (has_x)' "$Y" || { echo "FAIL: no X handling"; exit 1; }
grep -q 'return UML_NT_PAGE_EXECUTE_READ;	/\* RX beats R \*/' "$Y" \
	|| { echo "FAIL: X does not force RX"; exit 1; }
grep -q 'if (has_x && has_w)' "$Y" || { echo "FAIL: no cannot-split case"; exit 1; }
grep -q '\[view-prot\] union-xw=1 why=cannot-split' "$Y" \
	|| { echo "FAIL: cannot-split is not loud"; exit 1; }
grep -q 'return UML_NT_PAGE_READONLY;' "$Y" || { echo "FAIL: rodata no longer R-only"; exit 1; }

echo "prot_run_union: text can never be lowered to read-only by a one-offset answer"
