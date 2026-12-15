#!/usr/bin/env bash
# S509: which value is being used as a RETURN ADDRESS, and what is it?
#
# 502/503/504 converged on "rip outside every guest VMA" — a host address being
# called (0x7ff9d7a0ae67 and friends; 508 then named d->tramp_va as the only
# host pointer the port publishes, every round). The death record could say WHERE
# the rip landed but not WHICH stack word carried it nor whether that word was
# the port's own trampoline:
#
#   [bad-ra] tramp_va=0x… rsp=0x… walking up
#   [bad-ra] at=0x… value=0x… frame=0x… verdict=host-is-tramp|host-not-tramp
#   [bad-ra] hits=N
#
# host-is-tramp   the guest returned into the stub's own trampoline — our address
#                 on a stack that was overwritten, so the fix is to stop using an
#                 absolute host VA as a return address (publish an offset, keep
#                 the trampoline in its own always-mapped page outside the stack)
# host-not-tramp  a foreign host pointer: then [host-ptr-write]'s site is the
#                 place to fix
#
# The walk goes UP from rsp and skips anything inside a guest VMA (guest-ok),
# so an ordinary stack of guest frames prints nothing.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
P="$O/skas/process.c"

# ---- 1. the record exists, with the round's trampoline VA --------------
grep -q '\[bad-ra\] tramp_va=0x%llx' "$P" \
	|| { echo "FAIL: [bad-ra] does not carry the round's tramp_va"; exit 1; }
for piece in 'at=0x%llx' 'value=0x%llx' 'verdict=%s'; do
	grep -qF "$piece" "$P" || { echo "FAIL: no [bad-ra] $piece"; exit 1; }
done
grep -qF 'frame=0x%llx' "$P" || { echo "FAIL: no frame in the record"; exit 1; }


# ---- 2. the three verdicts ---------------------------------------------
grep -q '"host-is-tramp"' "$P" || { echo "FAIL: host-is-tramp missing"; exit 1; }
grep -q '"host-not-tramp"' "$P" || { echo "FAIL: host-not-tramp missing"; exit 1; }
grep -q 'v9 == c->d->tramp_va' "$P" \
	|| { echo "FAIL: the verdict is not decided by the trampoline VA"; exit 1; }
# S509b: a small integer / ASCII is NOT a host return address
grep -q '"not-an-address"' "$P" \
	|| { echo "FAIL: non-address values are still called host pointers"; exit 1; }
if ! grep -A6 'vd = (v9 == c->d->tramp_va)' "$P" | grep -q '0x7ff000000000ull'; then
	echo "FAIL: the host verdict is not gated on the host range"; exit 1
fi

# ---- 3. the walk: up from rsp, guest words skipped, bounded ------------
# the assignment is wrapped over two source lines
if ! grep -A1 'ra_rsp =' "$P" | grep -q 'unowned_rsp'; then
	echo "FAIL: the walk does not start at the death rsp"; exit 1
fi
if ! grep -A2 'at =' "$P" | grep -q 'ra_rsp + i9 \* 8'; then
	echo "FAIL: the walk does not go UP from rsp"; exit 1
fi
grep -q 'uml_nt_vma_find(c->mm,' "$P" \
	|| { echo "FAIL: guest addresses are not recognised"; exit 1; }
grep -q 'i9 < 512' "$P" || { echo "FAIL: the walk is unbounded"; exit 1; }
grep -q 'shown_ra < 8' "$P" || { echo "FAIL: the record is not capped at 8"; exit 1; }
grep -q 'no non-guest word in the' "$P" \
	|| { echo "FAIL: the empty case is not stated"; exit 1; }

# ---- 4. 508's guards and the dhyg default stay -------------------------
grep -q 'uml_nt_conn_registered(o)' "$O/skas/stub_ctl.c" \
	|| { echo "FAIL: the stale-conn guard was removed"; exit 1; }
grep -q 'uml_nt_stub_view_ok(o->d)' "$O/skas/stub_ctl.c" \
	|| { echo "FAIL: the stale-view guard was removed"; exit 1; }
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$O/skas/stub_ctl.c" \
	|| { echo "FAIL: dhyg default is no longer 0"; exit 1; }

echo "bad_ra: the stack word and the trampoline VA are compared in one record"
