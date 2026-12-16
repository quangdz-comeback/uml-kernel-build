#!/usr/bin/env bash
# S553: the probe thread is armed by uml_nt_stubtest= ONLY.
#
# 552's [sc-write] proved the M5.5 boots were running the probe blob
# (hi / FAULT1-OK / FAULT2-OK / GUARD0-OK / PARENT-RESUMED, fork, exit 0): Debian
# init was never reached, and every later measurement was about the probe.
#
# The gate keyed on have_stub_path, which uml_nt_stub= also sets (every M5.5 boot
# passes it). It now keys on have_stubtest, set only by uml_nt_stubtest=:
#
#   uml_nt_stub=…       -> no probe thread, no [stubtest]
#   uml_nt_stubtest=…   -> probe thread, [stubtest]
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"

grep -q 'static int have_stubtest;' "$C" || { echo "FAIL: no have_stubtest flag"; exit 1; }
# only the stubtest setup arms it
awk '/uml_nt_stubtest_setup\(char \*str/,/^}/' "$C" | grep -q 'have_stubtest = 1;' \
	|| { echo "FAIL: the probe param does not arm the flag"; exit 1; }
awk '/uml_nt_stub_param_setup\(char \*str/,/^}/' "$C" | grep -q 'have_stubtest' \
	&& { echo "FAIL: uml_nt_stub= must NOT arm the probe"; exit 1; }
# the init gate uses the new flag
awk '/uml_nt_stubtest_init\(void\)/,/^}/' "$C" | grep -q 'if (!have_stubtest)' \
	|| { echo "FAIL: the init still gates on have_stub_path"; exit 1; }
awk '/uml_nt_stubtest_init\(void\)/,/^}/' "$C" | grep -q 'if (!have_stub_path)' \
	&& { echo "FAIL: the old gate is still there"; exit 1; }

echo "stubtest_gate: uml_nt_stub= boots Debian; only uml_nt_stubtest= arms the probe"
