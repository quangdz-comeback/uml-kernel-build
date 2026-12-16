#!/usr/bin/env bash
# S553: the ring must record nr as well as pid (552 clobbered the nr line).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
Y="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
grep -q 'c->sc_ring\[slot\]\.nr = nr;' "$Y" || { echo "FAIL: nr is not recorded"; exit 1; }
grep -q 'c->sc_ring\[slot\]\.pid = (int)c->pid;' "$Y" || { echo "FAIL: pid is not recorded"; exit 1; }
echo "sc_ring_nr_kept: both nr and pid reach the ring"
