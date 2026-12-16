#!/usr/bin/env bash
# S558: referee 49884149836 panicked in fs/buffer.c:check_irqs_on() from
# sys_openat -> ext4_lookup. A guest VFS syscall runs in process context and
# must enter the real syscall table with IRQs enabled, even if the emulated
# flag was disabled when the native request arrived.
#
# Execute the production sys_vfs wrapper with signals_enabled=0. The table
# double records the flag it actually observes; this is red when the wrapper
# calls the table without repairing the entry state.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="${1:-$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
CC="${CC:-clang}"

python3 - "$S" "$TMP/t.c" <<'PYEXTRACT'
import sys

src = open(sys.argv[1], encoding="utf-8").read()
anchor = src.index("static unsigned long long sys_vfs(")
end = src.index("\n}\n", anchor) + 3
wrapper = src[anchor:end]
prog = r'''
#include <stdio.h>

typedef unsigned long long (*sys_call_ptr_t)(unsigned long long,
	unsigned long long, unsigned long long, unsigned long long,
	unsigned long long, unsigned long long);

static int signals_enabled;
static int enable_calls;
static int observed_irq_state = -1;

static __attribute__((unused)) void local_irq_enable(void)
{
	enable_calls++;
	signals_enabled = 1;
}

static unsigned long long openat_double(unsigned long long a0,
	unsigned long long a1, unsigned long long a2, unsigned long long a3,
	unsigned long long a4, unsigned long long a5)
{
	(void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
	observed_irq_state = signals_enabled;
	return 0;
}

static sys_call_ptr_t sys_call_table[512] = {
	[257] = openat_double,
};
int syscall_table_size = sizeof(sys_call_table);

#define SC_ENOSYS 38
#define SC_RET(e) ((unsigned long long)-(long long)(e))

''' + wrapper + r'''

int main(void)
{
	unsigned long long args[6] = { 0 };
	int fails = 0;

	signals_enabled = 0;
	if (sys_vfs(257, args) != 0) {
		printf("FAIL: the openat double did not run\n");
		fails++;
	}
	if (observed_irq_state != 1) {
		printf("FAIL: sys_call_table observed irqs_disabled at openat entry\n");
		fails++;
	}
	if (enable_calls != 1) {
		printf("FAIL: VFS entry enabled IRQs %d times, want 1\n", enable_calls);
		fails++;
	}

	signals_enabled = 1;
	if (sys_vfs(257, args) != 0 || observed_irq_state != 1) {
		printf("FAIL: the already-enabled entry changed behavior\n");
		fails++;
	}
	if (enable_calls != 2) {
		printf("FAIL: every VFS entry must establish the same IRQ invariant\n");
		fails++;
	}
	if (fails)
		return 1;
	printf("syscall_irqs_on: sys_call_table always runs with IRQs enabled\n");
	return 0;
}
'''
open(sys.argv[2], "w", encoding="utf-8").write(prog)
PYEXTRACT

"$CC" -O1 -Wall -Wextra -Werror -o "$TMP/t" "$TMP/t.c"
"$TMP/t"
