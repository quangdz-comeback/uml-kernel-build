#!/usr/bin/env bash
# S501: WHY does the shell never read the console — decided by an A/B, not by a guess.
#
# 498/499/500 converged on one shape and one ambiguity. The shape: `/bin/bash`
# is exec'd as a login shell (`{-bash}`), its stdin IS the console (5:1), and it
# exits after its startup files without ever reading fd 0 — so the marker, which
# provably reaches the console queue (it is echoed), has no reader to be handed
# to. The ambiguity: "the shell never got to a prompt" and "the shell got there
# and chose not to read" are the same log shape unless the shell's startup files
# are switched off in one leg.
#
# So this round is an A/B inside one boot, chosen on the kernel command line:
#   uml_nt_ab=0  off (every earlier referee stays comparable)
#   uml_nt_ab=1  the chain's shell runs with --noprofile --norc
#   uml_nt_ab=2  the chain's shell becomes /bin/sh -i
# and every leg prints the same comparison line:
#   [ab] variant= exec= read0=<completed console reads> prompt=yes|no
# plus [ab] first-read (the moment that number becomes non-zero) and, in
# [exit-why], exit_code= and hup_from=<pid>(comm)/hup_to= — so "bash was killed"
# and "bash decided" are different lines too.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
S="$O/skas/syscall.c"
C="$O/console.c"
P22="$HERE/../kernel/patches/0022-um-name-the-sigttin-sender.patch"
W="$HERE/../../.github/workflows/uml-nt-m55-systemd.yml"

# ---- 1. the lever -------------------------------------------------------
grep -q 'int uml_nt_ab_get(void)' "$S" || { echo "FAIL: no uml_nt_ab lever"; exit 1; }
grep -q '"uml_nt_ab="' "$S" || { echo "FAIL: the lever does not read the cmdline"; exit 1; }
grep -q 'uml_nt_exec_path_is_shell(path)' "$S" \
	|| { echo "FAIL: the lever does not scope itself to a shell exec"; exit 1; }
grep -q 'uml_nt_conn_is_login(c) || c->chain_login' "$S" \
	|| { echo "FAIL: the lever is not scoped to the login chain"; exit 1; }
# variant 1 keeps argv[0] (a login shell must stay "-bash") and appends two flags
if ! grep -q '"--noprofile"' "$S" || ! grep -q '"--norc"' "$S"; then
	echo "FAIL: variant 1 does not append --noprofile --norc"; exit 1
fi
if ! grep -q '"/bin/sh"' "$S" || ! grep -q '"-i"' "$S"; then
	echo "FAIL: variant 2 does not become /bin/sh -i"; exit 1
fi
# the workflow can choose the leg
# shellcheck disable=SC2016  # the workflow's ${{ }} is literal text here
grep -q 'uml_nt_ab=\${{ inputs.ab' "$W" \
	|| { echo "FAIL: the workflow cannot select a variant"; exit 1; }
grep -q 'description: "S501 shell variant' "$W" \
	|| { echo "FAIL: the workflow has no ab input"; exit 1; }

# ---- 2. the comparison line and its two numbers -------------------------
grep -q '\[ab\] end variant=%d exec=' "$S" \
	|| { echo "FAIL: no [ab] summary line"; exit 1; }
grep -q 'read0=%u prompt=%s' "$S" || { echo "FAIL: [ab] has no read0/prompt"; exit 1; }
grep -q '\[ab\] first-read pid=%d' "$S" \
	|| { echo "FAIL: the first completed console read is not named"; exit 1; }
grep -q 'int uml_nt_con_prompt_seen(void)' "$C" \
	|| { echo "FAIL: no prompt detector"; exit 1; }
grep -q 'con_prompt_scan(buf, len)' "$C" \
	|| { echo "FAIL: the prompt detector is not on the console write path"; exit 1; }
# read0 must be a REAL count, not a boolean
grep -q 'c->con_read_n, uml_nt_con_prompt_seen()' "$S" \
	|| { echo "FAIL: read0 is not the console-read counter"; exit 1; }

# ---- 3. who killed the shell (A3) --------------------------------------
grep -q '\[sig-src\] sig=%d from=%d(%s)' "$P22" \
	|| { echo "FAIL: [sig-src] does not carry the signal number"; exit 1; }
grep -q 'sig == SIGTTIN || sig == SIGHUP' "$P22" \
	|| { echo "FAIL: [sig-src] still only watches SIGTTIN"; exit 1; }
# S503: the sentinel (SEND_SIG_PRIV/NOINFO/FORCED) must never be dereferenced —
# a kernel SIGHUP arrives as (void *)1 and reading info->si_code there is a
# NULL-page dereference inside __send_signal_locked ([shape] fault=1).
grep -q 'infop > 2' "$P22" \
	|| { echo "FAIL: [sig-src] dereferences a siginfo sentinel"; exit 1; }
grep -q 'code=%d via=%pS' "$P22" \
	|| { echo "FAIL: [sig-src] does not print the guarded code"; exit 1; }
grep -q 'uml_nt_hup_from_pid = current->pid' "$P22" \
	|| { echo "FAIL: the HUP sender is not recorded"; exit 1; }
grep -q 'exit_code=0x%lx' "$S" || { echo "FAIL: [exit-why] has no exit_code"; exit 1; }
grep -q 'hup_from=%d(%.15s) hup_to=%d' "$S" \
	|| { echo "FAIL: [exit-why] does not name the HUP sender"; exit 1; }
grep -q 'int uml_nt_hup_from_pid = -1;' "$O/util.c" \
	|| { echo "FAIL: the HUP record has no storage"; exit 1; }

echo "ab_shell_variant: the shell variant, read0/prompt and the HUP sender are all numbers"
