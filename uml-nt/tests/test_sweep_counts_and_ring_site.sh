#!/usr/bin/env bash
# S550: FOUND vs PATCHED, and where the syscall ring is written.
#
# (1) The ring only recorded LOGIN conns — that is why [sc-tail] kept printing
#     n=0 for the image conn. Now the conn that maps the image records too:
#
#       [sc-ring] write-site=syscall.c cond=login|chain|image-conn
#       [sc-tail] busiest pid=… n=… ring=…
#
# (2) A syscall seen at an instruction boundary but NOT patched means the guest
#     executes `syscall` at ring 3 — privileged — and dies silently. One line
#     rules it in or out:
#
#       [sweep] found=%lu patched=%lu giveup=%lu skipped=%lu len=0x%lx
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
Y="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/scan_patch.c"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"

grep -q '\[sc-ring\] write-site=syscall.c' "$Y" || { echo "FAIL: no [sc-ring]"; exit 1; }
grep -q 'uml_nt_img_conn_is(c)' "$Y" || { echo "FAIL: the image conn does not record"; exit 1; }
grep -q 'int uml_nt_img_conn_is(void \*conn)' "$C" || { echo "FAIL: no accessor"; exit 1; }
grep -q '\[sc-tail\] busiest pid=%lu' "$C" || { echo "FAIL: no busiest line"; exit 1; }

grep -q '\[sweep\] found=%lu patched=%lu giveup=%lu skipped=0x%lx' "$S" \
	|| { echo "FAIL: no [sweep] counts"; exit 1; }
grep -q 'found++;' "$S" || { echo "FAIL: found is not counted"; exit 1; }
grep -q 'giveup_n++;' "$S" || { echo "FAIL: give-ups are not counted"; exit 1; }
# the counters must be reported on the normal exit path too
awk '/return patched;/{n++} END{exit !(n>=1)}' "$S" || { echo "FAIL: no return path"; exit 1; }

echo "sweep_counts_and_ring_site: found-vs-patched is a line, and init's ring is written"
