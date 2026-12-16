#!/usr/bin/env bash
# S512: a mapped file's TEXT is where its own PT_LOAD says PF_X, and nowhere else.
#
# 511 proved why the console chain could not tell libc's text from libc's data:
# the port classified a file-backed run by "is it part of the exec's image set?",
# and libc.so is mapped by ld.so long after that exec — so ALL of libc, text and
# data, was called "file-map-data" and 834 releases were counted as jumps into
# data when they were ordinary libc execution.
#
# The only honest source for "may this byte be executed?" is the file's own
# program headers. This round reads them once per mapped file and keeps the PF_X
# ranges in FILE-OFFSET space, so a guest VA is tested as
#     off = region.file_off + (va - region.start)
# and classified:
#     libc-text           off is inside a PF_X PT_LOAD  (legitimate execution)
#     libc-data           off is inside none of them    (must fault)
#     file-map-unknown    the file could not be parsed  (nothing may claim text)
#
# The pure half is host-tested here: a synthetic phdr table with one PF_X
# PT_LOAD and one RW one must yield exactly one range, in file offsets, and the
# offset test must agree with it.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
M="$O/elfpt_model.h"
S="$O/skas/syscall.c"
P="$O/skas/process.c"
C="$O/skas/stub_ctl.c"
CC="${CC:-clang}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ---- 1. the pure extractor ---------------------------------------------
[ -f "$M" ] || { echo "FAIL: no PT_LOAD model"; exit 1; }
cat > "$TMP/t.c" <<'EOF'
#include <stdio.h>
#include <string.h>
#include <elfpt_model.h>
static int fails;
#define CHECK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
static void put32(unsigned char *p, unsigned int v)
{ p[0]=v; p[1]=v>>8; p[2]=v>>16; p[3]=v>>24; }
static void put64(unsigned char *p, unsigned long long v)
{ put32(p, (unsigned)v); put32(p+4, (unsigned)(v>>32)); }
int main(void)
{
	unsigned char ph[3 * 56];
	struct uml_nt_elfpt_range r[8];
	int n;

	memset(ph, 0, sizeof(ph));
	/* [0] PT_LOAD PF_R|PF_X at file off 0x1000, filesz 0x2000 */
	put32(ph + 0, 1); put32(ph + 4, 1 | 4);
	put64(ph + 8, 0x1000); put64(ph + 16, 0x2000);
	put64(ph + 32, 0x2000); put64(ph + 40, 0x2000);
	/* [1] PT_LOAD PF_R|PF_W at file off 0x3000 — DATA, not exec */
	put32(ph + 56, 1); put32(ph + 60, 2 | 4);
	put64(ph + 56 + 8, 0x3000); put64(ph + 56 + 16, 0x4000);
	put64(ph + 56 + 32, 0x1000); put64(ph + 56 + 40, 0x1000);
	/* [2] PT_DYNAMIC — ignored */
	put32(ph + 112, 2); put32(ph + 116, 6);

	n = uml_nt_elfpt_exec_ranges(ph, 3, 56, r, 8);
	CHECK(n == 1);
	CHECK(r[0].off == 0x1000 && r[0].end == 0x3000);
	CHECK(uml_nt_elfpt_offset_exec(r, n, 0x1000) == 1);	/* text */
	CHECK(uml_nt_elfpt_offset_exec(r, n, 0x2fff) == 1);
	CHECK(uml_nt_elfpt_offset_exec(r, n, 0x3000) == 0);	/* data */
	CHECK(uml_nt_elfpt_offset_exec(r, n, 0x0fff) == 0);
	/* a bogus table is refused, not trusted */
	CHECK(uml_nt_elfpt_exec_ranges(0, 3, 56, r, 8) == -1);
	CHECK(uml_nt_elfpt_exec_ranges(ph, 3, 16, r, 8) == -1);
	if (fails) { printf("execpt: %d failure(s)\n", fails); return 1; }
	printf("execpt: only PF_X PT_LOADs are executable, in file-offset space\n");
	return 0;
}
EOF
"$CC" -O1 -Wall -Wextra -Werror -I"$O" -o "$TMP/t" "$TMP/t.c"
"$TMP/t"

# ---- 2. the port reads them once per mapped file ----------------------
grep -q 'uml_nt_elfpt_exec_ranges(' "$S" \
	|| { echo "FAIL: the mapper never reads the file's PT_LOADs"; exit 1; }
grep -q 'r->nexec = -1;' "$S" \
	|| { echo "FAIL: an unparseable file is not marked unknown"; exit 1; }
grep -q '\[execpt\]' "$S" || { echo "FAIL: the read is not reported"; exit 1; }
# S512b: eager file maps (ld.so's libc) get their own per-mapping record
grep -q 'struct uml_nt_fmap' "$O/include/syscall.h" \
	|| { echo "FAIL: no per-mapping record for eager file maps"; exit 1; }
grep -q 'uml_nt_fmap_note(' "$S" \
	|| { echo "FAIL: the file-mmap path does not record the ranges"; exit 1; }
grep -q 'need <= 4096' "$S" || { echo "FAIL: the phdr read is unbounded"; exit 1; }
# the ranges live on the region (per their own file), read via kernel_read
grep -q 'int nexec;' "$O/include/syscall.h" \
	|| { echo "FAIL: the ranges are not stored on the region"; exit 1; }

# ---- 3. the classifier uses them --------------------------------------
for cls in 'libc-text' 'libc-data' 'file-map-unknown'; do
	grep -qF "\"$cls\"" "$C" || { echo "FAIL: classifier cannot say $cls"; exit 1; }
done
grep -q 'off = r->file_off + (rip - r->start);' "$C" \
	|| { echo "FAIL: the VA is not converted to a file offset"; exit 1; }
# and the per-mapping record is consulted FIRST (the eager path)
if ! grep -A12 'if (uml_nt_fmap_covered((void \*)c, rip))' "$C" | grep -q 'uml_nt_fmap_class'; then
	echo "FAIL: the eager-mapping record is not consulted"; exit 1
fi
grep -q 'if (r->nexec < 0)' "$C" \
	|| { echo "FAIL: an unknown file can still claim text"; exit 1; }

# ---- 4. don't regress -------------------------------------------------
grep -q 'uml_nt_conn_registered(o)' "$C" || { echo "FAIL: stale-conn guard gone"; exit 1; }
grep -q 'uml_nt_stub_view_ok(o->d)' "$C" || { echo "FAIL: stale-view guard gone"; exit 1; }
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$C" || { echo "FAIL: dhyg default changed"; exit 1; }

# ---- 5. S513: EVERY file map is hooked, and coverage is a number -------
grep -q 'uml_nt_fmap_note(c, va, len, off,' "$S" \
	|| { echo "FAIL: the common file-map exit does not record (fresh path)"; exit 1; }
grep -q 'int uml_nt_fmap_covered(void \*conn, unsigned long long va)' "$S" \
	|| { echo "FAIL: no coverage test"; exit 1; }
grep -q 'uml_nt_fmap_miss_va((void \*)c, "bad-trap"' "$C" \
	|| { echo "FAIL: [bad-trap] does not report a coverage miss"; exit 1; }
grep -q 'uml_nt_fmap_miss_va((void \*)c, "death-map"' "$C" \
	|| { echo "FAIL: [death-map] does not report a coverage miss"; exit 1; }
# S520: the miss names the VMA behind it (kind/prot/run/off)
for piece in 'file=%u' 'prot=0x%x' 'kind=%s' 'run=0x%llx' 'off=0x%llx'; do
	grep -qF "$piece" "$S" || { echo "FAIL: [execpt] miss cannot print $piece"; exit 1; }
done
for kind in 'elf-image' 'file-map' 'anon-exec' 'anon' 'stack' 'unknown'; do
	grep -qF "\"$kind\"" "$S" || { echo "FAIL: kind cannot say $kind"; exit 1; }
done
grep -q 'fmap_miss_total=%lu' "$P" \
	|| { echo "FAIL: the miss total is not printed at death"; exit 1; }

# ---- 6. S514: room for a real process, one classifier, a distribution ----
grep -q 'define UML_NT_FMAP_MAX 64' "$O/include/syscall.h" \
	|| { echo "FAIL: the mapping table is still 8 entries"; exit 1; }
# ... still bounded and static: no allocation on the mapping path
if awk '/define UML_NT_FMAP_MAX 64/,/};/' "$O/include/syscall.h" | grep -q 'kvmalloc\|kmalloc'; then
	echo "FAIL: the table allocates on the hot path"; exit 1
fi
# ONE classifier: [death-map] must not re-derive its own verdict
grep -q 'why = uml_nt_vma_class((void \*)c, rip);' "$C" \
	|| { echo "FAIL: [death-map] still has its own classifier"; exit 1; }
if grep -q 'why = "file-map-data";' "$C"; then
	echo "FAIL: [death-map] can still disagree with [resume-rip]"; exit 1
fi
# the miss distribution names the door and the first VAs
for piece in 'miss-sum bad-trap=%lu death-map=%lu resume-rip=%lu' 'first_va=['; do
	grep -qF "$piece" "$S" || { echo "FAIL: [execpt] miss-sum cannot print $piece"; exit 1; }
done
grep -q 'uml_nt_fmap_miss_summary();' "$P" \
	|| { echo "FAIL: the distribution is not printed at death"; exit 1; }

# ---- 7. S515: a GLOBAL, inherited table; honest print budget -----------
grep -q 'define UML_NT_FMAP_GLOBAL 256' "$S" \
	|| { echo "FAIL: the record table is not global (fork loses it)"; exit 1; }
grep -q 'static struct uml_nt_fmap \*fmap_for_pid(int pid, unsigned long long va)' "$S" \
	|| { echo "FAIL: no lookup by (pid, VA)"; exit 1; }
grep -q 'uml_nt_fmap_covered((void \*)c, rip)' "$C" \
	|| { echo "FAIL: the classifier does not consult the global table"; exit 1; }
grep -q 'int uml_nt_fmap_class(int pid, unsigned long long va, const char \*\*why)' "$S" \
	|| { echo "FAIL: no shared text/data decision"; exit 1; }
# the print budget must be honest: 32 lines, each carrying the REAL record count
grep -q 'fm_n < 32' "$S" || { echo "FAIL: [execpt] map budget is still 8"; exit 1; }
grep -qF 'records=%d' "$S" || { echo "FAIL: the lines do not carry the record count"; exit 1; }
grep -q 'int uml_nt_fmap_records(void)' "$S" \
	|| { echo "FAIL: there is no way to ask how many records exist"; exit 1; }

echo "execpt: a file's PF_X ranges decide text, nothing else claims text, and coverage is counted"
