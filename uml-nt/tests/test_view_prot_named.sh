#!/usr/bin/env bash
# S546: name the run whose protection decides the boot, and count the console.
#
# One run's prot turns 29,713 lines into 828 ([view-prot] total=1), so which file
# it is must be a line:
#
#   [view-prot] run= va= len= file=%s off=0x%llx wanted= applied= pid=%d cmd=%d
#
# pid 1's own ring (not whatever conn died):
#   [sc-tail] init-conn pid=… n=… ring=…
#
# and the control number, so the console question is measurable:
#   [control] viewprot=%d tty_set=%u
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
K="$HERE/../kernel/overlay/arch/um/os-Windows/console.c"

if ! grep -q 'file=? ' "$C" \
	|| ! grep -q 'off=0x%llx wanted=0x%x applied=0x%x pid=%d cmd=%d' "$C"; then
	echo "FAIL: [view-prot] does not name the run/pid/cmd"; exit 1
fi
grep -q 'off=0x%llx wanted=0x%x applied=0x%x pid=%d cmd=%d' "$C" \
	|| { echo "FAIL: [view-prot] lacks off/pid/cmd"; exit 1; }
grep -q 'uml_nt_fmap_off_of((int)c->pid, va, &foff)' "$C" \
	|| { echo "FAIL: the offset is not from the fmap"; exit 1; }

grep -q 'static struct uml_nt_stub_conn \*g_init_conn' "$C" \
	|| { echo "FAIL: no init conn"; exit 1; }
grep -q 'if (c->pid == 1 && g_init_conn == NULL)' "$C" \
	|| { echo "FAIL: the init conn is not captured"; exit 1; }
grep -q '\[sc-tail\] init-conn pid=%lu' "$C" \
	|| { echo "FAIL: pid 1's ring is not dumped"; exit 1; }

grep -q 'g_con_tty_set_n++' "$K" || { echo "FAIL: no tty counter"; exit 1; }
grep -q '\[control\] viewprot=%d tty_set=%u' "$C" \
	|| { echo "FAIL: no [control] line"; exit 1; }

echo "view_prot_named: the deciding run has a name, pid 1 has its own ring, the console has a count"
