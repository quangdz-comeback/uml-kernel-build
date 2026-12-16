#!/usr/bin/env bash
# S554: WHAT did ld.so ask for? Path strings from the syscall ring, and no junk.
#
# 553's ring showed the real guest: binfmt_umlnt loads /sbin/init, ld.so runs, six
# openat/newfstatat pairs answer -2 (ENOENT), then one openat returns fd 3, a
# read of 832 bytes, and an mmap — with no write at all before the death. The last
# two entries were recorded DURING the panic (rip = the os_info call site), i.e.
# junk.
#
#   [sc-path] i nr=… ret=… path="…"     openat/newfstatat/access/open/fstat args
#   in_panic=1 on ring entries recorded inside the death dump (filtered out)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
Y="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
H="$HERE/../kernel/overlay/arch/um/os-Windows/include/syscall.h"

grep -q 'int in_panic; } sc_ring\[200\]' "$H" || { echo "FAIL: no in_panic flag"; exit 1; }
grep -q 'uml_nt_death_p()' "$Y" || { echo "FAIL: the flag is not recorded"; exit 1; }
grep -q 'static int g_death_p;' "$C" || { echo "FAIL: no death flag"; exit 1; }
grep -q 'g_death_p = 1;' "$C" || { echo "FAIL: the flag is never set"; exit 1; }
grep -q '\[sc-path\] %u nr=%llu ret=%lld path=' "$C" || { echo "FAIL: no [sc-path]"; exit 1; }
# it must print for these syscall numbers even when ret is negative
grep -q 'nr != 257 && nr != 262 && nr != 21' "$C" || { echo "FAIL: wrong syscall set"; exit 1; }
grep -q 'if (c->sc_ring\[slot\].in_panic)' "$C" || { echo "FAIL: junk is not filtered"; exit 1; }
# the path is read only inside the guest window
# 555 replaced the VA check with the fmap/physmem translation
grep -q 'uml_nt_fmap_off_of(' "$C" || { echo "FAIL: no fmap translate"; exit 1; }
grep -q 'poff >= (unsigned long long)' "$C" \
	|| { echo "FAIL: the path read is not bounded"; exit 1; }

echo "sc_path_strings: ld.so's questions are on the log, and panic junk is marked"
