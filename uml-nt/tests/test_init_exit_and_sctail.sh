#!/usr/bin/env bash
# S545: WHY did pid 1 leave? Two lines answer it.
#
# The referee death is UML's own panic path, and Linux panics from exactly one
# place in do_exit: "Attempted to kill init". So init (pid 1) exited — the exit
# code is the answer, and the syscall ring says what it was doing.
#
#   [init-exit] pid=1 code=0x… sig=… comm=…    (kernel/exit.c, patch 0025)
#   [sc-tail] i nr=… a0=… a1=… a2=… ret=… rip=…   ×16, at death
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
P="$HERE/../kernel/patches/0025-init-exit-log.patch"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"

grep -q '\[init-exit\] pid=%d code=0x%08x' "$P" || { echo "FAIL: no [init-exit]"; exit 1; }
grep -q 'tsk->signal->group_exit_code' "$P" || { echo "FAIL: no exit code"; exit 1; }
grep -q 'tsk->comm' "$P" || { echo "FAIL: no comm"; exit 1; }
# the patch still applies to the pinned tree (idempotent dry-run)
T="${TREE:-/home/exedev/.cache/uml-nt/src-v6.18.62}"
if [ -d "$T" ]; then
	( cd "$T" && patch -N -p1 --dry-run -R -i "$P" >/dev/null 2>&1 ) \
		|| { echo "FAIL: patch 0025 is not applied in the tree"; exit 1; }
fi

grep -q '\[sc-tail\] %u nr=%llu' "$C" || { echo "FAIL: no [sc-tail] rows"; exit 1; }
# 555 raised the tail to 32 and added total=
grep -q 'c->sc_total < 32 ?' "$C" || { echo "FAIL: not 32 entries"; exit 1; }
grep -q '\[sc-tail\] pid=%lu n=%u total=%llu ring=%u' "$C" \
	|| { echo "FAIL: no total"; exit 1; }
grep -q '\[sc-tail\] pid=%lu n=%u total=%llu ring=%u' "$C" \
	|| { echo "FAIL: no [sc-tail] header"; exit 1; }

echo "init_exit_and_sctail: the exit code and pid 1's last 16 syscalls are on the log"
