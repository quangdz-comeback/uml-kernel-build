#!/usr/bin/env bash
# S491: a dump, a per-thread answer, and the OS's own stack guarantee.
#
# 490's [tomb] said rsp_in_own_stack=0 with a TEB from one range and an rsp from
# another, and the death had NO handler (unowned_n=0). Three instruments:
#
#   (1) WER LocalDumps, set up BEFORE the boot and uploaded with if: always() —
#       a dump names the THREAD and the stack that failed, which no log line
#       can. This is the weapon that already answered it once.
#   (2) [rsp-thread] every 200 rounds: WHICH thread sampled, and was the sample
#       inside that thread's own stack. It separates "another thread's TEB" from
#       "this thread moved off its stack".
#   (3) SetThreadStackGuarantee(64 KiB) on every stub thread: if "no handler
#       ran" is a stack-overflow-guard exhaustion, this is the medicine.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
W="$HERE/../../.github/workflows/uml-nt-m55-systemd.yml"
ST="$HERE/../stub/stub.c"
H="$HERE/../kernel/overlay/arch/um/include/shared/stub_nt.h"
P="$HERE/../kernel/overlay/arch/um/os-Windows/skas/process.c"

# (1) the dump: key set before the boot, folder under the workspace, uploaded
grep -Fq 'DumpFolder /t REG_EXPAND_SZ' "$W" \
	|| { echo "FAIL: DumpFolder is not set with reg add"; exit 1; }
grep -Fq 'DumpType /t REG_DWORD /d 2' "$W" || { echo "FAIL: no DumpType=2"; exit 1; }
grep -Fq 'DumpCount /t REG_DWORD /d 10' "$W" || { echo "FAIL: no DumpCount=10"; exit 1; }
# the folder the key points at is inside the workspace and is uploaded
# shellcheck disable=SC2016
grep -q 'Join-Path $env:GITHUB_WORKSPACE "dumps"' "$W" \
	|| { echo "FAIL: the dump folder is not \$GITHUB_WORKSPACE\\dumps"; exit 1; }
grep -q 'dumps/\*\.dmp' "$W" || { echo "FAIL: dumps/*.dmp is not uploaded"; exit 1; }
# the WER step must come BEFORE the boot step, and the upload must be always()
awk '/WER LocalDumps for stub.exe/{w=NR} /NATIVE systemd boot \(M5.5a/{b=NR} END{exit !(w && b && w<b)}' "$W" \
	|| { echo "FAIL: the WER key is set after the boot (useless)"; exit 1; }
awk '/Upload WER dumps/{u=NR} /if: always/{a=NR} END{print ""}' "$W" >/dev/null
python3 - "$W" <<'PY'
import sys, re
src = open(sys.argv[1]).read()
i = src.index('Upload WER dumps')
seg = src[i:i+400]
if 'if: always()' not in seg:
    print("FAIL: the dump upload is not if: always()"); raise SystemExit(1)
PY

# (2) [rsp-thread]: every 200 rounds, capped, naming the thread
grep -q '\[rsp-thread\] tid=%d tib=0x%llx' "$ST" \
	|| { echo "FAIL: no [rsp-thread]"; exit 1; }
grep -q '"rsp=0x%llx in_own=%d tick=%llu "' "$ST" \
	|| { echo "FAIL: [rsp-thread] does not answer in_own"; exit 1; }
grep -q 'd->stub_sp_tick % 200' "$ST" || { echo "FAIL: not every 200 rounds"; exit 1; }
grep -q 'rsp_thread_n < 16' "$ST" || { echo "FAIL: [rsp-thread] is unbounded"; exit 1; }
grep -q 'GetCurrentThreadId' "$ST" || { echo "FAIL: no thread id"; exit 1; }

# (3) the guarantee, once per thread, and its value in the tomb
grep -q 'SetThreadStackGuarantee(&want)' "$ST" \
	|| { echo "FAIL: no SetThreadStackGuarantee"; exit 1; }
grep -q 'ULONG want = 64 \* 1024;' "$ST" || { echo "FAIL: guarantee is not 64 KiB"; exit 1; }
grep -q '__thread int guarantee_done' "$ST" \
	|| { echo "FAIL: the guarantee is not per-thread"; exit 1; }
grep -q 'stub_stack_guarantee' "$H" || { echo "FAIL: the value is not published"; exit 1; }
grep -q 'stack_guarantee=%llu' "$P" || { echo "FAIL: [tomb] does not print it"; exit 1; }

# the marker chain is untouched
grep -q 'to=4 anchor=arm-gate' "$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c" \
	|| { echo "FAIL: the arm point moved"; exit 1; }

echo "dump_and_thread: WER dumps before the boot, [rsp-thread], and a 64 KiB guarantee"
