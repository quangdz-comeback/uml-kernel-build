#!/usr/bin/env bash
# S564 / D33: the closure rule must go RED on the two runs that were called green.
#
# Red-first evidence: on referee 49886015210 / 49892179473 — `success`, LOGIN-OK
# present — the OLD rule's grep
#     tail -n +$MK systemd.log | grep -qE "Caught <|Freezing|KERNEL NATIVE FAULT"
# returns nothing (that is printed below as the negative control), while the same
# log tail is full of `died silently` / `SYSCALL-MISCLASS` and its [shape] says
# stall=1. A gate that cannot see a 10,588-death loop is not a gate.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULE="$HERE/../tools/closure_rule.sh"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
fails=0

mk() { # <file> <post-marker lines...>
	local f="$1"; shift
	{
		echo "systemd: boot"
		echo "LOGIN-OK"
		printf '%s\n' "$@"
	} > "$f"
}

# 1. the two "green" runs' shape: marker, then a death loop, then stall=1
f="$TMP/deathloop.log"
mk "$f" \
	"stub: SYSCALL-MISCLASS rip=60e93a96 insn=62 75 66 00 code=c000001d" \
	"userspace: stub pid 6580 died silently (3221225501 ...) last cmd=4 rip=60e93a91 rax=38 nr=56" \
	"[death-loop] pid=6580 died 64 times at rip=0x60e93a91; the run stops here" \
	"[shape] fault=0 lines=10588 stall=1 rip=none sym=-"
if bash "$RULE" "$f" >/dev/null 2>&1; then
	echo "FAIL: the death-loop log was accepted as a closure"; fails=$((fails+1))
else
	echo "ok   death loop after the marker => MISS"
fi
# negative control: the OLD pattern cannot see it
mk_line=$(grep -n '^LOGIN-OK' "$f" | cut -d: -f1)
if tail -n +"$mk_line" "$f" | grep -qE "Caught <|Freezing|KERNEL NATIVE FAULT"; then
	echo "FAIL: the old rule would have failed here (test is not reproducing the bug)"
	fails=$((fails+1))
else
	echo "ok   negative control: the old grep is blind to this log"
fi

# 2. a clean tail but stall=1 must still MISS (the label is now a gate)
f="$TMP/stall.log"
mk "$f" "systemd: startup finished" "[shape] fault=0 lines=9000 stall=1 rip=none sym=-"
if bash "$RULE" "$f" >/dev/null 2>&1; then
	echo "FAIL: stall=1 was accepted"; fails=$((fails+1))
else
	echo "ok   stall=1 => MISS"
fi

# 3. a genuinely clean run closes
f="$TMP/clean.log"
mk "$f" "systemd: startup finished" "[shape] fault=0 lines=9000 stall=0 rip=none sym=-"
if bash "$RULE" "$f" >/dev/null 2>&1; then
	echo "ok   clean run => OK"
else
	echo "FAIL: a clean run was refused"; fails=$((fails+1))
fi

# 4. no marker, no closure
f="$TMP/nomarker.log"
printf 'systemd: boot\n[shape] fault=0 lines=100 stall=0 rip=none sym=-\n' > "$f"
if bash "$RULE" "$f" >/dev/null 2>&1; then
	echo "FAIL: a run without LOGIN-OK closed"; fails=$((fails+1))
else
	echo "ok   no marker => MISS"
fi

# 5. fault=1 is a miss, and so is a missing [shape]
f="$TMP/fault.log"
mk "$f" "[shape] fault=1 lines=9000 stall=0 rip=6004506f sym=nt_spin_thread+0x1"
bash "$RULE" "$f" >/dev/null 2>&1 && { echo "FAIL: fault=1 accepted"; fails=$((fails+1)); } \
	|| echo "ok   fault=1 => MISS"
f="$TMP/noshape.log"
mk "$f" "systemd: startup finished"
bash "$RULE" "$f" >/dev/null 2>&1 && { echo "FAIL: no [shape] accepted"; fails=$((fails+1)); } \
	|| echo "ok   no [shape] => MISS"

echo "closure_rule: $([ "$fails" = 0 ] && echo 'all ok' || echo 'FAIL')"
[ "$fails" = 0 ]
