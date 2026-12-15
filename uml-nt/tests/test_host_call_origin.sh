#!/usr/bin/env bash
# S503: three deaths, one function — name the host callee and find who published it.
#
# 487 "rip=7ff8c27bae67", 488 "rip=7fffcda8ae67", 502 "rip=0x7ff9d7a0ae67": same
# tail, different DLL base. That is ONE function in ONE host module, so the
# question is no longer "what went wrong" but "which host address was called,
# and who put it where the guest used it as a jump target".
#
# This test pins:
#   1. [host-call] rip= image_base= off= type= protect= module= — the stable
#      number is off= (rip - AllocationBase, from VirtualQueryEx on the stub),
#      plus the debug loader's base list when it exists;
#   2. [host-ptr] — the publisher hunt: the published structures (stub regs,
#      resume target, trampoline, planted mcontext word, answer snapshot) and
#      the guest stack runs around rsp, each hit named by field/offset, with a
#      "nothing holds it" verdict when the guest computed the value itself;
#   3. [shell-exit] + [ab] end at the UNOWNED door — the shell dies there, not
#      at [exit-why], so the profile bisect has to print at that door.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
P="$O/skas/process.c"
C="$O/skas/stub_ctl.c"

# ---- 1. the host callee --------------------------------------------------
for piece in 'image_base=0x%llx' 'off=0x%llx' 'type=%lu' 'protect=0x%lx'; do
	grep -qF "$piece" "$P" \
		|| { echo "FAIL: [host-call] does not print $piece"; exit 1; }
done
grep -q 'VirtualQueryEx(c->proc' "$P" \
	|| { echo "FAIL: [host-call] does not ask the OS for the allocation base"; exit 1; }
grep -q 'c->d->unowned_rip - ib' "$P" \
	|| { echo "FAIL: the stable offset is not computed"; exit 1; }
for piece in 'module=%s' 'symbol=%s'; do
	grep -qF "$piece" "$P" \
		|| { echo "FAIL: [host-call] does not print $piece"; exit 1; }
done
grep -q 'void uml_nt_host_mods_dump(void)' "$C" \
	|| { echo "FAIL: no module-base list for the offline reader"; exit 1; }
grep -q 'debugger off: bases unknown, use off=' "$C" \
	|| { echo "FAIL: the empty-module-map case is not named"; exit 1; }

# ---- 2. the publisher hunt ----------------------------------------------
grep -q '\[host-ptr\] value=0x%llx' "$P" \
	|| { echo "FAIL: no [host-ptr] hunt"; exit 1; }
for f in 'd->regs.rip' 'd->resume_rip' 'd->tramp_va' 'c->exp_resume_rip' 'c->mc_want'; do
	grep -qF "\"$f\"" "$P" || { echo "FAIL: [host-ptr] does not check $f"; exit 1; }
done
grep -qF 'found_in=ans_regs[%d]' "$P" \
	|| { echo "FAIL: [host-ptr] does not check the published answer regs"; exit 1; }
grep -qF 'found_in=guest-stack' "$P" \
	|| { echo "FAIL: [host-ptr] does not scan the guest stack runs"; exit 1; }
# the host range is the range the three deaths live in
if ! grep -q '0x7ff000000000ull' "$P" || ! grep -q '0x800000000000ull' "$P"; then
	echo "FAIL: the host-address range is not the one observed"; exit 1
fi
grep -q 'nothing published' "$P" \
	|| { echo "FAIL: a no-hit verdict is not stated"; exit 1; }

# ---- 3. the shell's ring at the door it really uses --------------------
grep -q 'at the UNOWNED death' "$P" \
	|| { echo "FAIL: [shell-exit]/[ab] end are still only at [exit-why]"; exit 1; }
grep -q '(c->sc_ri + 200u - nse' "$P" \
	|| { echo "FAIL: the UNOWNED-door ring dump is not oldest-first"; exit 1; }

echo "host_call_origin: the host callee is named by offset, and every publisher is checked"
