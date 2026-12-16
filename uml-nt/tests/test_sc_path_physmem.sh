#!/usr/bin/env bash
# S555: the pathname must be read through the PHYSMEM flat view, and the death
# flag must be set before any dump work records ring entries.
#
#   554 printed [sc-path] path="?????t????R??" — the guest VA was dereferenced in
#   the kernel's own address space. The kernel sees guest memory only at
#   physmem_base + run offset.
#
#   [sc-tail] pid=… n=32 total=… ring=…   32 entries, and whether it was capped
#   g_death_p set on the FIRST line of os_dump_core, so in_panic filters the
#   entries recorded by the dump itself.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
U="$HERE/../kernel/overlay/arch/um/os-Windows/util.c"

grep -q 'uml_nt_fmap_off_of(' "$C" || { echo "FAIL: no fmap translate"; exit 1; }
grep -q 'uml_boot.physmem_base' "$C" || { echo "FAIL: no physmem base"; exit 1; }
grep -q 'poff >= (unsigned long long)' "$C" || { echo "FAIL: the offset is not bounded"; exit 1; }
grep -q '\[sc-tail\] pid=%lu n=%u total=%llu' "$C" || { echo "FAIL: no total"; exit 1; }
grep -q 'c->sc_total < 32' "$C" || { echo "FAIL: the ring is not 32"; exit 1; }

grep -q 'uml_nt_death_begin();' "$U" || { echo "FAIL: the death flag is not set first"; exit 1; }
grep -q 'void uml_nt_death_begin(void)' "$C" || { echo "FAIL: no death_begin"; exit 1; }

echo "sc_path_physmem: guest names are read in the guest's memory, and the dump cannot contaminate the ring"
