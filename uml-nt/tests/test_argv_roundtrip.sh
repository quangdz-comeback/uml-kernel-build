#!/usr/bin/env bash
# S499: ARGV INTEGRITY across the exec — and what fd 0 actually is.
#
# 498 left one line unexploited: the [wire] tail of an exec's stack run read
# "/bin/bash\0-u\0id\0". Read literally, that argv is {bash, -u, id} — "run the
# SCRIPT named id", which is exactly the non-interactive shape bash then showed
# (read the startup files, write 2 bytes, close 1/2, SIGHUP, exit, never read
# fd 0). If the guest really asked for {bash, -c, "id -u"}, then the marshalling
# lost an element and split the remaining argument on its space, and that single
# bug explains the whole wall.
#
# What this pins:
#   1. the SPLITTER keeps an argument whole — including one with a space and a
#      dash ("id -u" must not come back as "-u" and "id"), as pure logic;
#   2. the binary has BOTH halves of the comparison: the caller's argv at
#      execve (pointer, length, text) and the loader's argv (bprm), plus the
#      guest's own read-back of the vector it will see;
#   3. the fd identity witness exists ([exec-fd] for 0/1/2), because "the shell
#      never read fd 0" is only a finding if fd 0 is known to be the console;
#   4. the splitter validates the blob against argc/envc (a wrong count cannot
#      silently eat the filename).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
S="$O/skas/syscall.c"
B="$O/skas/binfmt.c"
C="$O/console.c"
SP="$O/skas/elf_split.c"
CC="${CC:-clang}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ---- 1. the splitter round-trips an argument with a space ----------------
[ -f "$SP" ] || { echo "FAIL: no splitter"; exit 1; }
cat > "$TMP/t.c" <<'EOF'
#include <stdio.h>
#include <string.h>
#include <elf.h>
static int fails;
#define CHECK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
int main(void)
{
	/* copy_strings packs BACKWARD from the stack top: ascending the blob is
	 * argv[0..], envp[0..], filename. Two argv shapes matter here: the one
	 * the log shows ({bash,-u,id}) and the one the guest probably asked for
	 * ({bash,-c,"id -u"}). */
	static const unsigned char b1[] = "bash\0-u\0id\0LANG=C\0/usr/bin/bash\0";
	static const unsigned char b2[] = "bash\0-c\0id -u\0LANG=C\0/usr/bin/bash\0";
	const char *av[8], *ev[8];
	unsigned char tmp[128];

	/* 3 argv, 1 envp: argv must come back element for element */
	memcpy(tmp, b2, sizeof(b2));
	CHECK(uml_nt_elf_split_args(tmp, sizeof(b2) - 1, 3, 1, av, ev) == 0);
	CHECK(strcmp(av[0], "bash") == 0);
	CHECK(strcmp(av[1], "-c") == 0);
	/* THE assertion: one argument, space and dash intact — never "-u"+"id" */
	CHECK(strcmp(av[2], "id -u") == 0);
	CHECK(strlen(av[2]) == 5);
	CHECK(strcmp(ev[0], "LANG=C") == 0);

	/* the shape the log showed, for contrast: three separate elements */
	memcpy(tmp, b1, sizeof(b1));
	CHECK(uml_nt_elf_split_args(tmp, sizeof(b1) - 1, 3, 1, av, ev) == 0);
	CHECK(strcmp(av[2], "id") == 0);
	CHECK(strcmp(av[1], "-u") == 0);

	/* a wrong count must be refused, not silently eat the filename */
	memcpy(tmp, b2, sizeof(b2));
	CHECK(uml_nt_elf_split_args(tmp, sizeof(b2) - 1, 4, 1, av, ev) != 0);
	CHECK(uml_nt_elf_split_args(tmp, sizeof(b2) - 1, 2, 1, av, ev) != 0);
	CHECK(uml_nt_elf_split_args(tmp, sizeof(b2) - 1, 3, 2, av, ev) != 0);
	if (fails) { printf("argv_roundtrip: %d failure(s)\n", fails); return 1; }
	printf("argv_roundtrip: an argument survives the blob whole, space and dash included\n");
	return 0;
}
EOF
"$CC" -O1 -Wall -Wextra -Werror -I"$O/include" -o "$TMP/t" "$TMP/t.c" "$SP"
"$TMP/t"

# ---- 2. both halves of the comparison are in the binary ------------------
grep -q '\[argv\] caller pid=%d path=' "$S" \
	|| { echo "FAIL: no caller-side [argv] (pointer, length, text)"; exit 1; }
grep -q 'gptr\[nav\] = p;' "$S" \
	|| { echo "FAIL: the caller's [argv] does not carry the guest pointer"; exit 1; }
grep -q '\[argv\] bprm path=' "$B" \
	|| { echo "FAIL: no loader-side [argv] (bprm argc/argv)"; exit 1; }
# the guest's OWN read-back of the vector it will see
grep -q '\[argv-post\] rsp=0x%llx argc=%llu' "$B" \
	|| { echo "FAIL: the vector is never read back from the stack run"; exit 1; }
grep -q 'OUTSIDE the stack run' "$B" \
	|| { echo "FAIL: [argv-post] cannot report a vector pointing outside the run"; exit 1; }
grep -q '\[wire-raw\]' "$B" \
	|| { echo "FAIL: no raw hex of the vector area"; exit 1; }
# both halves must run out of budget together (8 execs)
grep -q 'uml_nt_exec_argv_log < 8' "$B" || { echo "FAIL: loader half unbudgeted"; exit 1; }
grep -q 'uml_nt_exec_argv_log < 8' "$S" || { echo "FAIL: caller half unbudgeted"; exit 1; }
[ "$(grep -c 'uml_nt_exec_argv_log++' "$S" "$B" | awk -F: '{s+=$2} END{print s}')" -eq 2 ] \
	|| { echo "FAIL: the shared budget is not shared (one counter)"; exit 1; }

# ---- 3. the fd identity witness ----------------------------------------
grep -q '\[exec-fd\] pid=%d fd=%d kind=%s dev=%x' "$C" \
	|| { echo "FAIL: no [exec-fd] witness"; exit 1; }
for k in console tty-other null file closed; do
	grep -q "\"$k\"" "$C" || { echo "FAIL: [exec-fd] cannot say kind=$k"; exit 1; }
done
grep -q 'uml_nt_console_note_exec_fds((int)c->pid)' "$S" \
	|| { echo "FAIL: [exec-fd] is never called at the exec"; exit 1; }
grep -q 'g_con_fops = filp->f_op' "$C" \
	|| { echo "FAIL: the console f_op is not captured, so 'console' cannot be told"; exit 1; }

echo "argv_roundtrip: caller argv, loader argv, guest vector and fd 0/1/2 are all named"
