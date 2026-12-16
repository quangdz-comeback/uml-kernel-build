#!/usr/bin/env bash
# S558: a reused file-map slot must not lend its old ELF PT_LOADs to a
# non-ELF file. Referee 49870582271's journald write loop is the failure
# shape: a writable replacement at 0x60bc0000 can be repaired with the old
# slot's RX protection forever when nseg survives slot reuse.
#
# Extract the real record-initialization assignments and drive a slot that
# previously belonged to an ELF. The metadata must describe only this map.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="${1:-$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
CC="${CC:-clang}"

python3 - "$S" "$TMP/t.c" <<'PYEXTRACT'
import sys

src = open(sys.argv[1], encoding="utf-8").read()
anchor = src.index("static void uml_nt_fmap_note_tag(")
begin = src.index("\tm->start = start;", anchor)
end = src.index("\n\t{\n\t\tunsigned char hdr[64];", begin)
init = src[begin:end]
prog = r'''
#include <stdio.h>

struct fmap_init {
	unsigned long long start, end, file_off;
	int nexec, nseg;
};

static void initialize(struct fmap_init *m)
{
	unsigned long long start = 0x60bc0000ull;
	unsigned long long len = 8;
	unsigned long long file_off = 0;

''' + init + r'''
}

int main(void)
{
	struct fmap_init m = { 1, 2, 3, 4, 3 };
	int fails = 0;

	initialize(&m);
	if (m.start != 0x60bc0000ull || m.end != 0x60bc0008ull ||
	    m.file_off != 0 || m.nexec != -1) {
		printf("FAIL: basic mapping metadata was not initialized\n");
		fails++;
	}
	if (m.nseg != 0) {
		printf("FAIL: non-ELF map inherited nseg=%d from the old ELF slot\n",
		       m.nseg);
		fails++;
	}
	if (fails)
		return 1;
	printf("fmap_reuse: a non-ELF map starts with no PT_LOAD record\n");
	return 0;
}
'''
open(sys.argv[2], "w", encoding="utf-8").write(prog)
PYEXTRACT

"$CC" -O1 -Wall -Wextra -Werror -o "$TMP/t" "$TMP/t.c"
"$TMP/t"
