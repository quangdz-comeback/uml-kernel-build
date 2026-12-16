#!/usr/bin/env bash
# S541: the host-ptr probe reports, it does not execute.
#
# 540's last lines proved the probe itself called os_dump_core: a host pointer
# sitting in a guest stack (the 503/507 class — LOAD-BEARING) was treated as a
# death sentence. The policy is now:
#
#   [host-ptr] … fatal=0 action=report
#   [host-ptr] action=report fatal=0 — the round continues
#
# and os_dump_core is reachable only through g_hp_fatal, which is set when the
# next step USES the value (ret/call/arg) — never for mere presence.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
P="$HERE/../kernel/overlay/arch/um/os-Windows/skas/process.c"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/scan_patch.c"
U="$HERE/../kernel/overlay/arch/um/os-Windows/util.c"

grep -q 'int g_hp_fatal' "$P" || { echo "FAIL: no use-only fatal flag"; exit 1; }
grep -q 'fatal=%d' "$P" || { echo "FAIL: the report lacks fatal="; exit 1; }
grep -q 'action=report %s' "$P" || { echo "FAIL: the report lacks action=report"; exit 1; }
grep -q 'fatal=0 — the round continues' "$P" \
	|| { echo "FAIL: the round does not continue"; exit 1; }
# the dump call is gated, and g_hp_fatal starts 0 at every probe
grep -q 'if (g_hp_fatal)' "$P" || { echo "FAIL: os_dump_core is not gated"; exit 1; }
grep -q 'g_hp_fatal = 0;' "$P" || { echo "FAIL: the flag is not reset per probe"; exit 1; }

# ---- 3. cleanup: old decode block gone; lastprintk is raw ----
[ "$(grep -c 'S538 (3): the INPUT BYTES' "$S")" = 0 ] \
	|| { echo "FAIL: the old [decode] block still pollutes the counter"; exit 1; }
grep -q 'uml_nt_raw_write(b, (unsigned int)m);.*S541' "$U" \
	|| { echo "FAIL: [lastprintk] still re-feeds the ring"; exit 1; }
grep -q 'static void uml_nt_raw_write' "$U" \
	|| { echo "FAIL: no raw writer"; exit 1; }

echo "host_ptr_report_only: presence is reported, only use is fatal; the log is clean"
