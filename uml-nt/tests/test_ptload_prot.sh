#!/usr/bin/env bash
# S528: the mapping's PROT comes from its own PT_LOAD — text is RX, not RWX.
#
# 527 was decisive: 16/16 text-writers were GUEST stores, and 16/16 of those pages
# had prot=0x40 (EXECUTE_READWRITE) — the D20 union-privileged view let a guest
# write into library text, so the ASCII in a "libc text" page was a WRITE THE
# MAPPING ALLOWED. D20's union has expired: the file offset now decides.
#
#   [prot-map] va=… len=… prot_from_pf=0x.. guest_prot=0x.. pg_prot=0x.. off=0x..
#   [wprot] pid= va= rip= handled=sigsegv vma=[,) prot=0x..   (guest write to text)
#
# The pure rule, host-tested: X-only segment ⇒ EXECUTE_READ; W ⇒ READWRITE;
# R-only ⇒ READONLY; no covering segment ⇒ 0 (caller keeps its prot).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
S="$O/skas/syscall.c"
C="$O/skas/stub_ctl.c"
CC="${CC:-clang}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ---- 1. the rule -------------------------------------------------------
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
	struct uml_nt_elfpt_seg r[8];
	int n;

	memset(ph, 0, sizeof(ph));
	/* R+X text at file off 0x1000, 0x2000 long (PF_X|PF_R) */
	put32(ph + 0, 1); put32(ph + 4, 1 | 4);
	put64(ph + 8, 0x1000); put64(ph + 32, 0x2000);
	/* R+W data at 0x3000 */
	put32(ph + 56, 1); put32(ph + 60, 2 | 4);
	put64(ph + 56 + 8, 0x3000); put64(ph + 56 + 32, 0x1000);
	/* R only at 0x4000 */
	put32(ph + 112, 1); put32(ph + 116, 4);
	put64(ph + 112 + 8, 0x4000); put64(ph + 112 + 32, 0x1000);

	n = uml_nt_elfpt_segments(ph, 3, 56, r, 8);
	CHECK(n == 3);
	CHECK(uml_nt_elfpt_prot_from_segments(r, n, 0x1000) == 0x20);	/* text: RX */
	CHECK(uml_nt_elfpt_prot_from_segments(r, n, 0x2fff) == 0x20);
	CHECK(uml_nt_elfpt_prot_from_segments(r, n, 0x3000) == 0x04);	/* data: RW */
	CHECK(uml_nt_elfpt_prot_from_segments(r, n, 0x4000) == 0x02);	/* ro: R */
	CHECK(uml_nt_elfpt_prot_from_segments(r, n, 0x9000) == 0);	/* outside */
	/* the point: text is NEVER writable */
	CHECK((uml_nt_elfpt_prot_from_segments(r, n, 0x1800) & 0x04) == 0);
	CHECK(uml_nt_elfpt_segments(0, 3, 56, r, 8) == -1);

	/* S529: LINUX'S BOUNDARY RULES. An R segment and an RW segment that SHARE
	 * a page: the page belongs to the LATER one (RW), and a bss tail
	 * [filesz, memsz) is RW as well. */
	{
		unsigned char b[2 * 56];
		struct uml_nt_elfpt_seg q[8];
		int m;

		memset(b, 0, sizeof(b));
		/* [0] R at file off 0x0, memsz 0x2000 (touches page 0x1000) */
		put32(b + 0, 1); put32(b + 4, 4);
		put64(b + 8, 0x0); put64(b + 32, 0x2000); put64(b + 40, 0x2000);
		/* [1] RW at file off 0x1000, filesz 0x100, memsz 0x800 */
		put32(b + 56, 1); put32(b + 60, 6);
		put64(b + 56 + 8, 0x1000); put64(b + 56 + 32, 0x100);
		put64(b + 56 + 40, 0x800);
		m = uml_nt_elfpt_segments(b, 2, 56, q, 8);
		CHECK(m == 2);
		/* the shared page 0x1000: LATER segment wins => RW */
		CHECK(uml_nt_elfpt_prot_from_segments(q, m, 0x1000) == 0x04);
		/* an offset in the bss tail (0x1100..0x1800) is RW too */
		CHECK(uml_nt_elfpt_prot_from_segments(q, m, 0x1500) == 0x04);
		/* page 0 is R only */
		CHECK(uml_nt_elfpt_prot_from_segments(q, m, 0x800) == 0x02);
		CHECK(uml_nt_elfpt_picked(q, m, 0x1000) == 1);
	}
	if (fails) { printf("ptload_prot: %d failure(s)\n", fails); return 1; }
	printf("ptload_prot: X⇒RX, W⇒RW, R⇒R — text is never writable\n");
	return 0;
}
EOF
"$CC" -O1 -Wall -Wextra -Werror -I"$O" -o "$TMP/t" "$TMP/t.c"
"$TMP/t"

# ---- 2. it is applied to the mapping, and printed ---------------------
grep -q 'uml_nt_fmap_prot_for((int)c->pid, off)' "$S" \
	|| { echo "FAIL: the mapping prot is not taken from PT_LOAD"; exit 1; }
grep -q 'lprot = (u32)pf;' "$S" || { echo "FAIL: the PF prot does not replace the guest's"; exit 1; }
for piece in 'prot_from_pf=0x%x' 'guest_prot=0x%x' 'pg_prot=0x%x'; do
	grep -qF "$piece" "$S" || { echo "FAIL: [prot-map] cannot print $piece"; exit 1; }
done

# ---- 3. a guest write into text is SIGSEGV ---------------------------
grep -q '\[wprot\] pid=%d va=0x%llx' "$C" || { echo "FAIL: no [wprot] line"; exit 1; }
grep -q 'handled=sigsegv' "$C" || { echo "FAIL: [wprot] does not say handled=sigsegv"; exit 1; }
grep -q 'force_sig_fault(SIGSEGV, SEGV_ACCERR' "$C" \
	|| { echo "FAIL: the write does not become a SIGSEGV for the task"; exit 1; }
grep -q '!(wv->prot & (UML_NT_PAGE_READWRITE |' "$C" \
	|| { echo "FAIL: [wprot] does not require a read-only-but-exec page"; exit 1; }
# S529c: EXECUTE_READWRITE (0x40) IS writable — 527's writers were on 0x40
if ! grep -A6 '!(wv->prot & (UML_NT_PAGE_READWRITE |' "$C" | grep -q 'UML_NT_PAGE_EXECUTE_READWRITE'; then
	echo "FAIL: [wprot] treats an RWX page as read-only"; exit 1
fi
grep -q 'wp_n < 16' "$C" || { echo "FAIL: [wprot] is not capped"; exit 1; }
# S529: the segment table and the picked index are printed with the verdict
for piece in '[wprot-seg] va=0x%llx foff=0x%llx segs=[' 'picked=%d' 'rule=%s'; do
	grep -qF "$piece" "$C" || { echo "FAIL: [wprot-seg] cannot print $piece"; exit 1; }
done
grep -q 'uml_nt_wprot_seg(c, d->fault_addr);' "$C" \
	|| { echo "FAIL: [wprot-seg] is not called"; exit 1; }

# ---- 3b. the death-vma reader must not pass a NULL output ----------
if grep -q 'uml_nt_fmap_file_read((int)c->pid, rip, (unsigned long long \*)0' "$C"; then
	echo "FAIL: [death-vma] passes NULL as the byte buffer (kernel fault)"; exit 1
fi
grep -q 'unsigned long long fo = 0, dbuf\[2\]' "$C" \
	|| { echo "FAIL: [death-vma] has no buffer for the file bytes"; exit 1; }

# ---- 3c. the record's seg mirror must match the model (S529b) -------
if ! awk '/int nseg;/,/} seg\[8\];/' "$O/include/syscall.h" | grep -q 'bss_from'; then
	echo "FAIL: the record's seg struct does not mirror uml_nt_elfpt_seg"; exit 1
fi

# ---- 4. standing rules ---------------------------------------------
grep -q 'uml_nt_boot_flag("uml_nt_xw", 0)' "$C" || { echo "FAIL: xw default changed"; exit 1; }
grep -q 'uml_nt_boot_flag("uml_nt_dhyg", 0)' "$C" || { echo "FAIL: dhyg default changed"; exit 1; }
grep -q 'define UML_NT_XCWR_RING 64' "$C" || { echo "FAIL: xcwr ring gone"; exit 1; }

echo "ptload_prot: text is RX from its own PT_LOAD, and a guest write to it is SIGSEGV"
