#!/usr/bin/env bash
# S492: the wall was never the stack — it is wait4 with no child to wait for.
#
# 491's tomb tail was eight identical rounds: nr=61 (wait4), ret=-512
# (-ERESTARTSYS, a value that must never reach user space), guest rip on the ud2
# sentinel. Reading it as "the stack is gone" was my instrument's misreading;
# reading it as "bash forked a child and is waiting for one that never finishes"
# is a testable claim about the process tree.
#
#   [wait4]     pid, target, status pointer, return, children, zombies — on every
#               nr=61 (cap 32 per conn, plus a total)
#   [proc-tree] when there is no child at all: the guest's children, or the
#               verdict no_child (a fork that never produced one is a bug, a
#               reaped child is not)
#   [fork]      parent/child/cmd inside the window that opens at the arm point
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
K="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
H="$HERE/../kernel/overlay/arch/um/os-Windows/include/syscall.h"
W="$HERE/../../.github/workflows/uml-nt-m55-systemd.yml"
ST="$HERE/../stub/stub.c"

# (1) [wait4] with the census, on BOTH wait4 doors (task-backed and POC)
grep -q '\[wait4\] pid=%d nr=61 target=%lld status_ptr=0x%llx' "$K" \
	|| { echo "FAIL: no [wait4] line"; exit 1; }
grep -q '"ret=%lld children=%d zombies=%d total=%lu "' "$K" \
	|| { echo "FAIL: [wait4] does not count children/zombies"; exit 1; }
grep -q 'g_wait4_total++' "$K" || { echo "FAIL: no wait4 total"; exit 1; }
n=$(grep -c 'uml_nt_wait4_note(c, a,' "$S" || true)
[ "$n" -ge 2 ] || { echo "FAIL: only $n of the two wait4 doors is witnessed"; exit 1; }
grep -q 'wait4_n < 32' "$K" || { echo "FAIL: [wait4] is unbounded"; exit 1; }
grep -q 'wait4_n;' "$H" || { echo "FAIL: no per-conn cap field"; exit 1; }

# (2) [proc-tree]: children listed, or a verdict that says there are none
grep -q '\[proc-tree\] pid=%d verdict=no_child' "$K" \
	|| { echo "FAIL: no no_child verdict"; exit 1; }
grep -q '\[proc-tree\]   child pid=%d ppid=%d ' "$K" \
	|| { echo "FAIL: [proc-tree] does not list children"; exit 1; }
grep -q 'if (n < 8)' "$K" || { echo "FAIL: [proc-tree] is unbounded"; exit 1; }
grep -q 'EXIT_ZOMBIE' "$K" || { echo "FAIL: zombies are not identified"; exit 1; }

# (3) [fork] inside the window the arm point opens
grep -q '\[fork\] parent=%d child=%d cmd=%s' "$K" \
	|| { echo "FAIL: no [fork] line"; exit 1; }
grep -q 'uml_nt_fork_watch_open()' "$K" || { echo "FAIL: the window never opens"; exit 1; }
awk '/to=4 anchor=arm-gate/,/uml_nt_fork_watch_open/' "$K" | grep -q 'fork_watch_open' \
	|| { echo "FAIL: the window does not open at the arm point"; exit 1; }
grep -q 'g_fork_win = 16' "$K" || { echo "FAIL: the window is not 16 rounds"; exit 1; }
n=$(grep -c 'uml_nt_fork_note(' "$S" "$K" | awk -F: '{s+=$2} END{print s}')
[ "$n" -ge 2 ] || { echo "FAIL: only $n fork paths are witnessed"; exit 1; }

# (4) the self-dump the stub writes itself, since WER writes nothing for this death
grep -q 'UML_NT_DUMP_MS' "$W" || { echo "FAIL: the self-dump is not enabled"; exit 1; }
grep -q "inputs.dump_ms || '2000'" "$W" \
	|| { echo "FAIL: the dump period is not 2000 ms by default"; exit 1; }
grep -q 'dump_ms:' "$W" || { echo "FAIL: the input is not declared"; exit 1; }
grep -q 'n % 3' "$ST" || { echo "FAIL: the dump ring is not 3 files"; exit 1; }
grep -q 'dumps/\*\.dmp' "$W" || { echo "FAIL: dumps are not uploaded"; exit 1; }

# (5) the guarantee BOOL is kept apart from the previous value
grep -q 'BOOL ok = SetThreadStackGuarantee(&want);' "$ST" \
	|| { echo "FAIL: the API result is still thrown away"; exit 1; }
grep -q 'stub_stack_guarantee_ok' "$ST" \
	|| { echo "FAIL: the BOOL is not published"; exit 1; }
grep -q 'guarantee_ok=%u' \
	"$HERE/../kernel/overlay/arch/um/os-Windows/skas/process.c" \
	|| { echo "FAIL: [tomb] does not print the BOOL"; exit 1; }

echo "wait4_child: the wait is witnessed with its child census, and the fork window is open"
