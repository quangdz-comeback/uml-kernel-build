#!/usr/bin/env bash
# S507: the regression is bisected, not argued about — the two witnesses added in
# 505/506 get boot flags, and the default hygiene becomes the narrow one.
#
# The line count walked backwards: 70k (504) -> 17.976 (505) -> 578 (506). Both
# 505 and 506 added work on the resume/death paths, so each gets a lever:
#
#   uml_nt_dhyg=0        hygiene OFF
#   uml_nt_dhyg=1        DEFAULT: zero only host-range pointers in the window
#                        (the class that can become a guest return address)
#   uml_nt_dhyg=2        the 505 behaviour: zero every non-zero qword
#   uml_nt_deathmap=0|1  [death-map] at every death (default on)
#
# and the narrow default is the point: the window can hold REAL guest data (this
# port keeps wire/argv tables and parked-answer copies on the stack), so a wipe
# that is too eager is a plausible cause of the regression. Refusals speak:
#   [dhyg] guard why=rsp-low|...
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
C="$O/skas/stub_ctl.c"
U="$O/util.c"
W="$HERE/../../.github/workflows/uml-nt-m55-systemd.yml"

# ---- 1. the flag reader -------------------------------------------------
grep -q 'int uml_nt_boot_flag(const char \*key, int dflt)' "$U" \
	|| { echo "FAIL: no boot-flag reader"; exit 1; }
grep -q "a\[kl\] != '='" "$U" || { echo "FAIL: the reader does not match key="; exit 1; }
# it must understand 0/1/2 and fall back to the default
if ! grep -q "a\[kl + 1\] == '0'" "$U" ||
   ! grep -q "a\[kl + 1\] == '2'" "$U"; then
	echo "FAIL: the reader does not decode 0/1/2"; exit 1
fi

# ---- 2. the two levers --------------------------------------------------
grep -q 'int uml_nt_dhyg_mode(void)' "$C" || { echo "FAIL: no dhyg mode"; exit 1; }
grep -q 'int uml_nt_deathmap_on(void)' "$C" || { echo "FAIL: no deathmap lever"; exit 1; }
# S507 bisect verdict: the hygiene is OFF by default (see the table in the
# round's report); 1 and 2 stay selectable for the work that fixes the publish
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$C" \
	|| { echo "FAIL: the dhyg default is not the bisect verdict (0)"; exit 1; }
grep -q 'uml_nt_boot_flag("uml_nt_deathmap", 1)' "$C" \
	|| { echo "FAIL: deathmap default is not 1"; exit 1; }
grep -q 'if (uml_nt_dhyg_mode() == 0)' "$C" || { echo "FAIL: dhyg=0 does not switch off"; exit 1; }
grep -q 'if (!uml_nt_deathmap_on())' "$C" || { echo "FAIL: deathmap=0 does not switch off"; exit 1; }
# both levers say their state once — a silent switch is not a measurement
grep -q '\[dhyg\] mode=%d (%s)' "$C" || { echo "FAIL: the dhyg mode is not announced"; exit 1; }
grep -q '\[death-map\] %s' "$C" || { echo "FAIL: the deathmap lever is not announced"; exit 1; }

# ---- 3. the narrow default ---------------------------------------------
# mode 1 = host-range qwords only; everything else is left alone
grep -q 'else if (uml_nt_dhyg_mode() == 1)' "$C" \
	|| { echo "FAIL: mode 1 does not skip ordinary qwords"; exit 1; }
if ! grep -A6 'else if (uml_nt_dhyg_mode() == 1)' "$C" | grep -q 'continue;'; then
	echo "FAIL: mode 1 does not continue past ordinary data"; exit 1
fi
# mode 2 keeps the 505 behaviour available for the bisect
grep -q 'uml_nt_dhyg_whole' "$C" \
	|| { echo "FAIL: the whole-window mode is not reachable"; exit 1; }
# a refusal speaks
grep -q '\[dhyg\] guard why=rsp-low' "$C" \
	|| { echo "FAIL: a refused window is not named"; exit 1; }

# ---- 4. the workflow can select the leg --------------------------------
# shellcheck disable=SC2016  # the workflow's ${{ }} is literal text here
for piece in 'inputs.dhyg' 'inputs.deathmap' 'uml_nt_dhyg=${{ inputs.dhyg' \
             'uml_nt_deathmap=${{ inputs.deathmap'; do
	grep -qF "$piece" "$W" || { echo "FAIL: the workflow cannot set $piece"; exit 1; }
done

echo "bisect_flags: dhyg 0/1/2 and deathmap 0/1 are switchable, and the safe mode is the default"
