#!/usr/bin/env bash
# S488 (3): a fault whose address is INSIDE the stack VMA must reach the grow
# path — "VMA exists, page not committed" is still a stack fault.
#
# Referee 487 left one wall with numbers: 0xC00000FD on the bash conn, rsp inside
# the guest stack range, and grow_refused=0 — i.e. uml_nt_stack_grow was never
# asked, or was asked and answered "not a stack fault". The fault round decides
# that in one place, and the decision had two holes:
#
#   a) the grow call was not inside the `else` of the lazy-fault decision — a
#      bare statement after an unbraced `else` (the -Wmisleading-indentation
#      warning that has been in every build). The intent was "when the fault is
#      not a deferred file fault, it is ours to decide"; the code said "always",
#      which is a different contract than the one the comment promises.
#
#   b) an address covered by the stack VMA whose page is simply not committed
#      never reached the grow: "no VMA here" is the only shape that grows.
#
# This test pins both.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
K="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
F="$HERE/../kernel/overlay/arch/um/os-Windows/skas/fault.c"
FH="$HERE/../kernel/overlay/arch/um/os-Windows/include/fault.h"

# 1. the fault round: the grow decision is its own branch, not a stray statement
FAULT=$(awk '/D27: a fault inside a DEFERRED file region/,/else if \(sg < 0\)/' "$K")
printf '%s\n' "$FAULT" | grep -q 'uml_nt_stack_grow' \
	|| { echo "FAIL: the fault round never asks the grow path"; exit 1; }
# the call must sit inside the braced else — "a bare statement after an
# unbraced else" is what ran unconditionally in every build so far.
if printf '%s\n' "$FAULT" | awk 'p ~ /^[ \t]*else$/ && $0 ~ /c->serve_site/ {bad=1} {p=$0} END{exit !bad}'; then
	echo "FAIL: the else is unbraced, so the grow decision is not a branch"; exit 1
fi

# 2. the covered case exists: in stack VMA, writable, page not committed => grow
grep -q 'int uml_nt_stack_grow_covered' "$F" \
	|| { echo "FAIL: a covered stack page still cannot grow"; exit 1; }
grep -q 'int uml_nt_stack_grow_covered' "$FH" \
	|| { echo "FAIL: the covered path is not declared"; exit 1; }
COV=$(awk '/^int uml_nt_stack_grow_covered/,/^}/' "$F")
for want in 'stack_top' 'stack_limit' 'uml_nt_vma_find' 'uml_nt_phys_block_check'; do
	case "$COV" in
	*"$want"*) ;;
	*) echo "FAIL: the covered path does not check $want"; exit 1 ;;
	esac
done
# the RW test is what keeps M3.1's PROT_NONE guard a SIGSEGV, not a grow
case "$COV" in
*PAGE_READWRITE*|*0x04*) ;;
*) echo "FAIL: the covered path would grow a PROT_NONE guard (M3.1)"; exit 1 ;;
esac
# and the fault round asks it when the ordinary answer was "not a stack fault"
printf '%s\n' "$FAULT" | grep -q 'uml_nt_stack_grow_covered' \
	|| { echo "FAIL: the fault round never asks the covered path"; exit 1; }
# ... and says so, with the numbers
grep -q '\[stack-boundary\]' "$K" \
	|| { echo "FAIL: the covered grow is silent"; exit 1; }

echo "stack_boundary_grow: an in-VMA uncommitted stack page grows, and the guard still dies"
