#!/usr/bin/env bash
# S505 (1): the OS dispatch state must not survive into the stack the guest reuses.
#
# 504 measured it: [stack-overlap] dispatch=[rsp-0x3000,rsp) guest_stack=[,) overlap=1,
# with host pointers at rsp-10.4..10.9 KB — including the Windows sentinel
# 0x7ff6ffffffff. Windows builds EXCEPTION_RECORD/CONTEXT/xstate on the guest
# stack for every exception (and every syscall round here IS an exception, the
# ud2 trap), so when the guest later reuses that stack one of those host
# addresses becomes a return address and the guest "calls" it — the
# [data-exec]/[host-call] 0x7ff9…ae67 class.
#
# Before resuming a kernel task the window is now zeroed:
#
#   [dhyg] pid= rsp= zeroed=N qwords host_left=0 at=[rsp-0x3000,rsp-0x1000) port=
#
# The bounds matter as much as the write: the 128-byte red zone and the 4 KiB
# right below rsp are NOT touched (the guest's leaf frames live there, and a
# sigframe is placed at rsp-0x2000 only when the resume target IS that frame),
# and nothing past 0x3000 is wiped (a deep guest frame is not ours).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
C="$O/skas/stub_ctl.c"

# ---- 1. the window, exactly --------------------------------------------
grep -q 'void uml_nt_dispatch_hygiene(void \*conn)' "$C" \
	|| { echo "FAIL: no dispatch hygiene"; exit 1; }
grep -q 'lo = rsp - 0x3000;' "$C" || { echo "FAIL: lower bound is not rsp-0x3000"; exit 1; }
grep -q 'hi = rsp - 0x1000;' "$C" || { echo "FAIL: upper bound is not rsp-0x1000"; exit 1; }
# ... never above rsp-0x1000 (red zone + first page untouched)
if grep -q 'hi = rsp - 0x80\|hi = rsp;' "$C"; then
	echo "FAIL: the window reaches into the red zone"; exit 1
fi
grep -q 'if (rsp <= 0x3000)' "$C" \
	|| { echo "FAIL: a shallow rsp is not refused"; exit 1; }
# only qwords that translate, counted, and the host range measured
grep -q 'uml_nt_vma_translate(c->mm, q, 8)' "$C" \
	|| { echo "FAIL: the zeroing does not go through the VMA walker"; exit 1; }
grep -q '0x7ff000000000ull' "$C" || { echo "FAIL: host range missing"; exit 1; }
for piece in 'zeroed=%llu' 'host_removed=%llu' 'at=[0x%llx,0x%llx)'; do
	grep -qF "$piece" "$C" || { echo "FAIL: [dhyg] cannot print $piece"; exit 1; }
done
grep -q 'dh_n < 8' "$C" || { echo "FAIL: [dhyg] is not budgeted"; exit 1; }

# ---- 2. it runs before the guest is released ---------------------------
TMP_BODY=$(mktemp); trap 'rm -f "$TMP_BODY"' EXIT
awk '/int uml_nt_pump_conn\(/,/^}/' "$C" > "$TMP_BODY"
HY=$(grep -n 'uml_nt_dispatch_hygiene((void \*)c)' "$TMP_BODY" | head -1 | cut -d: -f1)
REL=$(grep -n 'NtSetEvent(c->evt_out' "$TMP_BODY" | head -1 | cut -d: -f1)
[ -n "$HY" ] || { echo "FAIL: hygiene is never called from the pump"; exit 1; }
[ -n "$REL" ] || { echo "FAIL: no answer release to compare against"; exit 1; }
[ "$HY" -lt "$REL" ] \
	|| { echo "FAIL: hygiene runs AFTER the stub is released ($HY/$REL)"; exit 1; }
# a resume-only answer: a round that streams ops must not have its plan state
# interpreted as a resume
grep -q 'c->d->action == UML_STUB_ACTION_NONE' "$C" \
	|| { echo "FAIL: hygiene is not scoped to a resume answer"; exit 1; }
grep -q 'if (c->task_backed &&' "$C" || { echo "FAIL: hygiene is not task-scoped"; exit 1; }

echo "dispatch_hygiene: [rsp-0x3000,rsp-0x1000) is zeroed before every resume, and it says how much"
