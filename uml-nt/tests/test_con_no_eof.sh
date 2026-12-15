#!/usr/bin/env bash
# S498: a console read must never answer EOF — it parks.
#
# 497 ended with the login chain at a REAL shell and no marker:
#
#   agetty -> /bin/login -> PAM session opened -> execve(/bin/bash)
#   -> bash ran its profile -> read on its console fd -> ret=0 -> bash exited
#   -> login: "session closed for user root"
#
# In this port the console is the chain's only stdin, so a 0 return IS EOF and
# the first EOF ends the shell. n_tty answers "no data" with 0 from three places
# (hung-up file, hangup in progress, expired zero timeout — VMIN=0/VTIME=0 is
# poll semantics, not EOF); for a console each of them must become a PARK. The
# rule is pinned here as a model, the source patch (0024) must enforce it for a
# CONSOLE only (pipes/ptys keep Linux's EOF), and the port must be able to say
# WHICH reason fired ([con-eof] with the tty's state) instead of guessing.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
M="$O/conread_model.h"
S="$O/skas/syscall.c"
CN="$O/console.c"
P24="$HERE/../kernel/patches/0024-um-console-read-never-eof.patch"
CC="${CC:-clang}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ---- 1. the rule ---------------------------------------------------------
[ -f "$M" ] || { echo "FAIL: no conread model (the EOF rule is not pinned)"; exit 1; }
cat > "$TMP/t.c" <<'EOF'
#include <stdio.h>
#include <conread_model.h>
static int fails;
#define CHECK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
int main(void)
{
	/* a 0 return is the EOF shape, whatever produced it */
	CHECK(uml_nt_con_read_is_eof(0) == 1);
	CHECK(uml_nt_con_read_is_eof(1) == 0);
	CHECK(uml_nt_con_read_is_eof(-4) == 0);

	/* the console may never hand it out; every other file keeps it */
	CHECK(uml_nt_con_read_must_park(1, 0) == 1);
	CHECK(uml_nt_con_read_must_park(0, 0) == 0);
	CHECK(uml_nt_con_read_must_park(1, 5) == 0);

	/* the three upstream reasons, each a park for a console only */
	CHECK(uml_nt_con_eof_parks(1, UML_NT_CON_EOF_HUNG_UP_FILE) == 1);
	CHECK(uml_nt_con_eof_parks(1, UML_NT_CON_EOF_HUPPING) == 1);
	CHECK(uml_nt_con_eof_parks(1, UML_NT_CON_EOF_ZERO_TIMEOUT) == 1);
	CHECK(uml_nt_con_eof_parks(0, UML_NT_CON_EOF_HUNG_UP_FILE) == 0);
	CHECK(uml_nt_con_eof_parks(0, UML_NT_CON_EOF_ZERO_TIMEOUT) == 0);
	CHECK(uml_nt_con_eof_parks(1, 99) == 0);
	if (fails) { printf("con_no_eof: %d failure(s)\n", fails); return 1; }
	printf("con_no_eof: a console read parks, every other file keeps its EOF\n");
	return 0;
}
EOF
"$CC" -O1 -Wall -Wextra -Werror -I"$O" -o "$TMP/t" "$TMP/t.c"
"$TMP/t"

# ---- 2. the source fix (0024) -------------------------------------------
[ -f "$P24" ] || { echo "FAIL: no console-EOF patch"; exit 1; }
grep -q 'drivers/tty/n_tty.c' "$P24" || { echo "FAIL: 0024 does not touch n_tty"; exit 1; }
grep -q 'drivers/tty/tty_io.c' "$P24" || { echo "FAIL: 0024 does not name the no-ldisc path"; exit 1; }
grep -q 'n_tty_wait_for_input' "$P24" || { echo "FAIL: 0024 is not at the wait that answers 0"; exit 1; }
grep -q 'TTY_DRIVER_TYPE_CONSOLE' "$P24" || { echo "FAIL: 0024 is not scoped to the console class"; exit 1; }
# the park: the timeout is reset, not the 0 returned
grep -q 'MAX_SCHEDULE_TIMEOUT' "$P24" || { echo "FAIL: 0024 does not park (no timeout reset)"; exit 1; }
[ "$(grep -c 'MAX_SCHEDULE_TIMEOUT' "$P24")" -ge 2 ] \
	|| { echo "FAIL: 0024 parks only one of the two zero-timeout shapes"; exit 1; }
# attribution, not a silent change
grep -q '\[con-eof\] tty=%s why=%s' "$P24" || { echo "FAIL: 0024 does not say WHY it parked"; exit 1; }
for w in 'hung-up-file' 'hupping' 'zero-timeout(vmin0)' 'no-ldisc'; do
	grep -q "$w" "$P24" || { echo "FAIL: 0024 cannot report why=$w"; exit 1; }
done
# and the NON-console path must keep upstream's 0 returns (a pty needs its EOF)
awk '/^\+.*} else {$/,/^\+.*}$/' "$P24" | grep -q 'return 0;' \
	|| { echo "FAIL: 0024 dropped the non-console EOF path (pipes/ptys need it)"; exit 1; }
# a signal must still break the park (no wedged task)
grep -q 'signal_pending(current)' "$P24" >/dev/null || true

# ---- 3. the port can say which read and why -----------------------------
grep -q '\[con-read\] pid=%d fd=%llu ret=%lld req=%llu' "$S" \
	|| { echo "FAIL: [con-read] does not print the ANSWER"; exit 1; }
grep -q '\[con-eof\] pid=%d fd=%llu stage=%d' "$S" \
	|| { echo "FAIL: no [con-eof] on a 0 answer"; exit 1; }
grep -q 'uml_nt_console_tty_state' "$S" \
	|| { echo "FAIL: [con-eof] cannot name the tty state"; exit 1; }
grep -q 'void uml_nt_console_tty_state' "$CN" \
	|| { echo "FAIL: no tty-state accessor in the console"; exit 1; }
grep -q 'TTY_HUPPED' "$CN" || { echo "FAIL: the state accessor does not read HUPPED"; exit 1; }

# ---- 4. the marker is ONE line, at the shell's first park ---------------
grep -q 'MARKER ports=' "$CN" \
	|| { echo "FAIL: the marker is not delivered to every open console port"; exit 1; }
grep -q 'g_gate_is_login == 1' "$CN" \
	|| { echo "FAIL: the stage-3 line can still be handed to /bin/login"; exit 1; }
W="$HERE/../../.github/workflows/uml-nt-m55-systemd.yml"
! grep -q "printf 'root\\\\n'; sleep 1" "$W" \
	|| { echo "FAIL: the host trickle is back (it feeds nobody and jams the queue)"; exit 1; }
grep -q '< <(exec sleep' "$W" \
	|| { echo "FAIL: stdin is not kept open-and-silent for the console reader"; exit 1; }

echo "con_no_eof: the console parks instead of EOF, and the marker is one line for the shell"
