#!/usr/bin/env bash
# S523: rc=139 is the LAUNCHER faulting (the kernel runs inside it) — name it.
#
# 522's referee produced the cleanest possible evidence that this is not a
# "flake": three attempts, same place, every time.
#
#   [retry] attempt=1 rc=139 lines=957 reason=launcher-segfault
#   [retry] attempt=2 rc=139 lines=957 reason=launcher-segfault
#   [retry] attempt=3 rc=139 lines=957 reason=launcher-segfault
#
# with no WER dump (LocalDumps only covered stub.exe) and nothing in the log but
# the shell's own "Segmentation fault". So the launcher now carries two equal and
# opposite witnesses:
#
#   [lch] phase=start|job|jump …        breadcrumbs, so a death between two lines
#                                       names the step it died in
#   [lch-fault] code= addr= rip= rsp= rbp=   frames=[mod+0x… …]
#                                       the OS's exception record + the return
#                                       addresses, printed BEFORE the process dies
#
# and WER is told to dump launcher.exe too.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
L="$HERE/../launcher/launcher.c"
W="$HERE/../../.github/workflows/uml-nt-m55-systemd.yml"

# ---- 1. the breadcrumbs -------------------------------------------------
grep -q 'static void lch_phase(const char \*phase)' "$L" \
	|| { echo "FAIL: no [lch] breadcrumbs"; exit 1; }
for ph in start job jump; do
	grep -q "lch_phase(\"$ph\")" "$L" || { echo "FAIL: no lch phase=$ph"; exit 1; }
done
grep -q '\[lch\] phase=%s pid=%lu job=%p' "$L" \
	|| { echo "FAIL: the [lch] line does not print phase/pid/handle"; exit 1; }

# ---- 2. the fault witness ----------------------------------------------
grep -q 'SetUnhandledExceptionFilter(lch_filter)' "$L" \
	|| { echo "FAIL: the filter is not installed"; exit 1; }
for piece in 'code=%08lx' 'addr=%p' 'rip=%p' 'frames=%u' 'RtlCaptureStackBackTrace'; do
	grep -qF "$piece" "$L" || { echo "FAIL: [lch-fault] cannot print $piece"; exit 1; }
done
grep -q 'EXCEPTION_CONTINUE_SEARCH' "$L" \
	|| { echo "FAIL: the filter swallows the fault (the dump must still happen)"; exit 1; }

# ---- 3. WER covers the launcher too ------------------------------------
grep -q 'LocalDumps\\launcher.exe' "$W" \
	|| { echo "FAIL: LocalDumps does not cover launcher.exe"; exit 1; }
grep -q 'dumps/\*.dmp' "$W" || { echo "FAIL: dumps are not uploaded"; exit 1; }

# ---- 4. the standing rules ---------------------------------------------
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c" \
	|| { echo "FAIL: dhyg default changed"; exit 1; }
grep -q 'r->file_off = file_off;' "$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c" \
	|| { echo "FAIL: S522's file-offset fix was reverted"; exit 1; }

echo "launcher_fault_witness: the launcher's phases and its host fault are named, and WER dumps it"
