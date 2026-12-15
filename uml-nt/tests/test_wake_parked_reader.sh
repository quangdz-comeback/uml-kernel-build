#!/usr/bin/env bash
# S500: inserting bytes into a console port must WAKE the reader parked on it —
# and the identity of that reader is (port, itty), not the port index alone.
#
# 499 left exactly one question: the shell's console read parked
# ([con-read] pid=3228 fd=0 len=9 with no completion) while the marker's bytes
# had already been echoed into the queue. Echo proves the bytes reached SOME line
# discipline; it does not prove they reached the reader's. A port index outlives
# the tty opened on it (close/reopen installs a new tty_struct), so "wake port 1"
# and "insert into port 1" can both address a tty with nobody waiting — the
# shell keeps parking while the marker sits in another tty's queue. That is the
# "any reader can eat the bytes" class: the key must be (port, reader).
#
# This test pins:
#   1. the RULE, as a model: park(pid,port,itty) + insert(port,itty) wakes
#      exactly the readers on that (port,itty); a reader on the same port but a
#      different tty is NOT woken; unparking removes it; overflow is loud;
#   2. the CODE emits the pair ([rd-park] with port+itty+req, [rd-wake] with
#      why+bytes) around the console read, and [mk-targets] at the insert;
#   3. the marker is delivered to THE PARKED READER'S port, not to every open
#      port (498's guess, and the reason a correct insert could still miss).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
M="$O/conwake_model.h"
C="$O/console.c"
S="$O/skas/syscall.c"
CC="${CC:-clang}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ---- 1. the rule ---------------------------------------------------------
[ -f "$M" ] || { echo "FAIL: no conwake model (the wake identity is not pinned)"; exit 1; }
cat > "$TMP/t.c" <<'TCEOF'
#include <stdio.h>
#include <conwake_model.h>
static int fails;
#define CHECK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
int main(void)
{
	struct uml_nt_con_readers t;
	int i;

	for (i = 0; i < UML_NT_CON_READERS_MAX; i++)
		t.r[i].used = 0;
	t.overflow = 0;

	/* one reader waiting on (port 1, tty A) */
	CHECK(uml_nt_con_park(&t, 3228, 0, 1, 0xAAAAull, 9) == 0);
	CHECK(uml_nt_con_parked_on(&t, 1, 0xAAAAull) == 1);
	/* a byte arriving on THAT tty wakes exactly that reader */
	CHECK(uml_nt_con_should_wake(&t.r[0], 1, 0xAAAAull) == 1);
	/* ... the same port with a DIFFERENT tty is a different reader: not woken */
	CHECK(uml_nt_con_should_wake(&t.r[0], 1, 0xBBBBull) == 0);
	/* ... another port is not woken either */
	CHECK(uml_nt_con_should_wake(&t.r[0], 0, 0xAAAAull) == 0);
	CHECK(uml_nt_con_parked_on(&t, 1, 0xBBBBull) == 0);

	/* two readers on the SAME tty: an insert wakes both, a port-only match
	 * would have been right here and wrong above — the model keeps them
	 * distinct */
	CHECK(uml_nt_con_park(&t, 3229, 0, 1, 0xAAAAull, 9) == 0);
	CHECK(uml_nt_con_parked_on(&t, 1, 0xAAAAull) == 2);

	/* the read returned: that reader stops being a target */
	CHECK(uml_nt_con_unpark(&t, 3228) == 1);
	CHECK(uml_nt_con_parked_on(&t, 1, 0xAAAAull) == 1);
	CHECK(uml_nt_con_unpark(&t, 3228) == 0);

	/* the marker goes to the port a PARKED reader waits on */
	t.r[0].used = 0;
	CHECK(uml_nt_con_first_parked_port(&t) == 1);
	CHECK(uml_nt_con_unpark(&t, 3229) == 1);
	CHECK(uml_nt_con_first_parked_port(&t) == -1);

	/* a table that cannot name a reader must say so, not drop it */
	for (i = 0; i < UML_NT_CON_READERS_MAX; i++)
		CHECK(uml_nt_con_park(&t, 4000 + i, 0, 1, 0xAAAAull, 1) == 0);
	CHECK(uml_nt_con_park(&t, 9999, 0, 1, 0xAAAAull, 1) == -1);
	CHECK(t.overflow == 1);

	if (fails) { printf("wake_parked_reader: %d failure(s)\n", fails); return 1; }
	printf("wake_parked_reader: an insert wakes the readers parked on THAT tty\n");
	return 0;
}
TCEOF
"$CC" -O1 -Wall -Wextra -Werror -I"$O" -o "$TMP/t" "$TMP/t.c"
"$TMP/t"

# ---- 2. the port emits the park/wake pair --------------------------------
grep -q '\[rd-park\] pid=%d fd=%d port=%d itty=%llx req=%d' "$C" \
	|| { echo "FAIL: no [rd-park] with port+itty+req"; exit 1; }
grep -q '\[rd-wake\] pid=%d port=%d why=%s bytes=%lld' "$C" \
	|| { echo "FAIL: no [rd-wake] with why+bytes"; exit 1; }
grep -q 'uml_nt_console_park_enter((int)c->pid' "$S" \
	|| { echo "FAIL: the console read does not announce its park"; exit 1; }
grep -q 'uml_nt_console_park_leave((int)c->pid' "$S" \
	|| { echo "FAIL: the console read does not announce its wake"; exit 1; }
# the wake must carry the SAME port the park named (a pairing, not two facts)
grep -q 'i_console_port = crport' "$S" \
	|| { echo "FAIL: the wake does not reuse the park's port"; exit 1; }
grep -q 'uml_nt_console_park_leave((int)c->pid, i_console_port' "$S" \
	|| { echo "FAIL: [rd-wake] is not paired with [rd-park]"; exit 1; }
# and the identity really is the tty the FILE holds
grep -q 'con_file_tty(f)' "$C" \
	|| { echo "FAIL: the park identity is not taken from the file's own tty"; exit 1; }

# ---- 3. the marker targets the parked reader's port ---------------------
grep -q '\[mk-targets\] %s port=%d parked=\[' "$C" \
	|| { echo "FAIL: no [mk-targets] at the insert"; exit 1; }
grep -q 'uml_nt_console_mk_targets("marker"' "$C" \
	|| { echo "FAIL: [mk-targets] is not emitted for the marker"; exit 1; }
if ! grep -q 'lo = pp;' "$C" || ! grep -q 'for (pi = lo; pi <= hi; pi++)' "$C"; then
	echo "FAIL: the marker still goes to every open port"; exit 1
fi
grep -q 'uml_nt_console_parked_port()' "$C" \
	|| { echo "FAIL: nothing asks which port has a parked reader"; exit 1; }
grep -q 'DIFFERENT tty' "$C" \
	|| { echo "FAIL: the same-port/different-tty case is never named"; exit 1; }

echo "wake_parked_reader: park and wake are one pair, keyed by (port, itty), and the marker follows the waiter"
