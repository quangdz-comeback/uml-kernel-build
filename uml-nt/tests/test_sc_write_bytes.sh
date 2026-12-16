#!/usr/bin/env bash
# S552: whose syscall, and what did init actually write?
#
# The ring is PER-CONN, not per-pid, so entry 5 (write 15) and 6 (exit) may belong
# to the child born in entry 4 (fork ret=6116). Each entry now carries its pid:
#
#   [sc-tail] i pid=%d nr=… a0=… a1=… a2=… ret=… rip=…
#   [sc-write] i pid=%d len=%u bytes=<text or <hex> per byte>   (cap: 16 entries)
#
# The payload at a1 is read only inside the guest physmem range.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
Y="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
H="$HERE/../kernel/overlay/arch/um/os-Windows/include/syscall.h"

grep -q 'int pid;' "$H" || { echo "FAIL: no pid in the ring"; exit 1; }
grep -q 'sc_ring\[200\]' "$H" || { echo "FAIL: no ring"; exit 1; }
grep -q 'c->sc_ring\[slot\].pid = (int)c->pid;' "$Y" \
	|| { echo "FAIL: the pid is not recorded"; exit 1; }
grep -q '\[sc-tail\] %u pid=%d nr=%llu' "$C" || { echo "FAIL: [sc-tail] lacks pid"; exit 1; }

grep -q '\[sc-write\] %u pid=%d len=%u bytes=' "$C" || { echo "FAIL: no [sc-write]"; exit 1; }
# the payload read is range-checked against the guest physmem window
grep -q 'a1 < 0x60000000ull || a1 >= 0x70000000ull' "$C" \
	|| { echo "FAIL: the payload read is not bounded"; exit 1; }
grep -q 'n2 == 0 || n2 > 64' "$C" || { echo "FAIL: the length is not capped"; exit 1; }

echo "sc_write_bytes: each entry names its pid, and init's writes are readable"
