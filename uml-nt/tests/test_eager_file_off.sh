#!/usr/bin/env bash
# S524: the EAGER file fill must read from (mapping offset + (va - map_start)).
#
# 523's finding inverted the story: the deferred (lazy) path is not used for the
# pages that matter — no [fmap-src] tag=lazy appears in either referee — so 522's
# file_off fix is right but inert here, and the last MISMATCH must come from the
# EAGER fill in sys_mmap_file.
#
# The offset rule, as a model plus the code that must implement it:
#
#     want = off + (va - map_start)        <- the mapping's own offset
#     NOT 0                               <- 522's lazy bug
#     NOT (va - run_start)                <- a run-aligned base loses the delta
#
# and eight pages of every new mapping say which one was used:
#   [eager] va=0x… read_off=0x… expect=0x… verdict=OK|WRONG
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
S="$O/skas/syscall.c"
CC="${CC:-clang}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ---- 1. the rule, exercised on a host --------------------------------
cat > "$TMP/t.c" <<'EOF'
#include <stdio.h>
static int fails;
#define CHECK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
/* the expected file offset of a VA inside a file mapping */
static unsigned long long want_off(unsigned long long map_off,
				   unsigned long long va,
				   unsigned long long map_start)
{
	return map_off + (va - map_start);
}
int main(void)
{
	/* a mapping at file offset 0x25000, VA base 0x60dc0000 */
	CHECK(want_off(0x25000, 0x60dc0000, 0x60dc0000) == 0x25000);
	CHECK(want_off(0x25000, 0x60dc1000, 0x60dc0000) == 0x26000);
	CHECK(want_off(0x25000, 0x60dc0000 + 0xd3a96, 0x60dc0000) ==
	      0x25000 + 0xd3a96);
	/* the two wrong answers are wrong on purpose, visibly */
	CHECK(want_off(0x25000, 0x60dc1000, 0x60dc0000) != 0);
	CHECK(want_off(0x25000, 0x60dc1000, 0x60dc0000) !=
	      (0x60dc1000 - (0x60dc0000 & ~0xffffull)));
	if (fails) { printf("eager_file_off: %d failure(s)\n", fails); return 1; }
	printf("eager_file_off: the read offset is mapping_off + (va - map_start)\n");
	return 0;
}
EOF
"$CC" -O1 -Wall -Wextra -Werror -o "$TMP/t" "$TMP/t.c"
"$TMP/t"

# ---- 2. the code uses exactly that, and says so ---------------------
grep -q 'want = off + (cur - map_start);' "$S" \
	|| { echo "FAIL: the eager fill does not use the mapping offset"; exit 1; }
if grep -q 'want = cur - rs;\|want = (cur - rs)' "$S"; then
	echo "FAIL: the eager fill uses a run-relative offset"; exit 1
fi
for piece in 'va=0x%llx' 'read_off=0x%llx' 'expect=0x%llx' 'verdict=%s'; do
	grep -qF "$piece" "$S" || { echo "FAIL: [eager] cannot print $piece"; exit 1; }
done
if ! grep -q '"OK" :' "$S" || ! grep -q '"WRONG"' "$S"; then
	echo "FAIL: [eager] cannot say OK/WRONG"; exit 1
fi
if ! grep -A2 'unsigned long long expect =' "$S" | grep -q 'off + (cur - map_start)'; then
	echo "FAIL: the expected offset is not derived the same way"; exit 1
fi
grep -q 'eager_n < 8' "$S" || { echo "FAIL: [eager] is not bounded to 8 pages"; exit 1; }

# ---- 3. standing rules ----------------------------------------------
grep -q 'r->file_off = file_off;' "$S" || { echo "FAIL: S522's lazy fix gone"; exit 1; }
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$O/skas/stub_ctl.c" \
	|| { echo "FAIL: dhyg default changed"; exit 1; }

echo "eager_file_off: the eager fill's offset is mapping-based, and printed as a verdict"
