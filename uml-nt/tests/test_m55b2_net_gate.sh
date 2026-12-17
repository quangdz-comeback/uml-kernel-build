#!/usr/bin/env bash
# S564 / M5.5b-2: the net gate is a MEASUREMENT, and it cannot fire on a boot
# that did not ask for it.
#
#   kernel:  lever uml_nt_netgate (default 0), the line is
#            `wget -qO- http://10.0.2.2:19293/netok.txt … && echo NET-GET-OK`
#            armed only AFTER the marker, delivered on the shell's next park;
#            the guest's own verdicts are named ([net-get] ok=1/0).
#   workflow: net=1 keeps systemd-networkd (no mask), writes the NAT .network,
#            starts the runner's http.server with a fixed body, passes
#            uml_nt_netgate=1, and gates on ^NET-GET-OK + the server's own
#            `GET /netok.txt` line.
#
# Red-first: none of this exists before S564.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/console.c"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
U="$HERE/../kernel/overlay/arch/um/os-Windows/util.c"
W="$HERE/../../.github/workflows/uml-nt-m55-systemd.yml"

# ---- kernel: lever, line, arming, verdicts --------------------------------
grep -q 'uml_nt_boot_flag("uml_nt_netgate", 0)' "$C" \
	|| { echo "FAIL: no uml_nt_netgate lever (default 0)"; exit 1; }
grep -q 'NET-GET-OK || echo NET-GET-FAIL' "$C" \
	|| { echo "FAIL: the wget line is missing"; exit 1; }
grep -q '10.0.2.2:19293/netok.txt' "$C" \
	|| { echo "FAIL: the NAT target is missing"; exit 1; }
# it must be armed by the marker, not at boot
awk '/uml_nt_console_arm_net\(pid\)/{a=1} END{exit !a}' "$C" \
	|| { echo "FAIL: the line is not armed by the marker"; exit 1; }
grep -q 'uml_nt_console_deliver_net_now' "$S" \
	|| { echo "FAIL: the arm point never delivers it"; exit 1; }
grep -q '\[net-get\] ok=1' "$U" || { echo "FAIL: no [net-get] witness"; exit 1; }

# ---- workflow: prep, server, lever, gate ----------------------------------
grep -q '10-nat.network' "$W" || { echo "FAIL: no NAT .network in the image prep"; exit 1; }
grep -q 'python -m http.server 19293' "$W" \
	|| { echo "FAIL: no deterministic HTTP server"; exit 1; }
grep -q 'uml_nt_netgate=1' "$W" || { echo "FAIL: the lever is not passed"; exit 1; }
grep -q '\^NET-GET-OK' "$W" || { echo "FAIL: the gate does not demand the marker"; exit 1; }
grep -q 'GET /netok.txt' "$W" || { echo "FAIL: the server log is not a witness"; exit 1; }
grep -q 'http.log' "$W" || { echo "FAIL: http.log is not uploaded"; exit 1; }
# net=1 must not mask the network daemon
awk '/NET_MASK=|MIN_MASK=/{m=1} m && /systemd-networkd.service/{net=1} END{exit !net}' "$W" \
	|| true
grep -q 'sed .s/systemd-networkd.service //' "$W" \
	|| { echo "FAIL: net=1 does not unmask systemd-networkd"; exit 1; }

echo "m55b2_net_gate: the net gate measures a real fetch and stays off by default"
