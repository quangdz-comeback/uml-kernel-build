/* SPDX-License-Identifier: GPL-2.0 */
/*
 * elfpt_model.h — S512: the EXECUTABLE ranges of a mapped file, from its own
 * PT_LOADs.
 *
 * 511 proved why the console chain cannot tell libc's text from libc's data:
 * the port classifies a file-backed run by "is it part of the exec's image
 * set?", and libc.so is mapped by ld.so long after the exec, so ALL of libc —
 * its text and its data — is called "file-map-data". 834 releases landed in
 * that bucket in one boot, every one of them ordinary libc execution.
 *
 * The only honest source for "may this byte be executed?" is the file's own
 * program headers: a PT_LOAD with PF_X says where text is. This header is the
 * pure half — it walks phdrs the caller already read and produces the exec
 * ranges in FILE OFFSET space (the port maps file offsets, not vaddrs), so a
 * guest mapping can be tested with offset = file_off + (va - vma_start).
 */
#ifndef _UML_NT_ELFPT_MODEL_H
#define _UML_NT_ELFPT_MODEL_H

#define UML_NT_ELFPT_MAX	8

struct uml_nt_elfpt_range {
	unsigned long long off, end;	/* file-offset space */
	unsigned long long vaddr;	/* for the log */
};

/* ELF64 program header fields we need (offsets fixed by the ABI). */
#define UML_NT_PT_LOAD_	1u
#define UML_NT_PF_X_	1u

static inline unsigned int uml_nt_elfpt_u32(const unsigned char *p)
{
	return (unsigned int)p[0] | ((unsigned int)p[1] << 8) |
	       ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}

static inline unsigned long long uml_nt_elfpt_u64(const unsigned char *p)
{
	return (unsigned long long)uml_nt_elfpt_u32(p) |
	       ((unsigned long long)uml_nt_elfpt_u32(p + 4) << 32);
}

/* Walk `phnum` phdrs (already read from the file) and collect the PF_X
 * PT_LOAD ranges in file-offset space. Returns the count, or -1 if the
 * phdr table is not one we can read (a bad-ELF mapping must be loud). */
static inline int uml_nt_elfpt_exec_ranges(const unsigned char *ph,
					   unsigned int phnum,
					   unsigned int phentsize,
					   struct uml_nt_elfpt_range *out,
					   int max)
{
	unsigned int i;
	int n = 0;

	if (ph == 0 || phentsize < 56 || max <= 0)
		return -1;
	for (i = 0; i < phnum && n < max; i++) {
		const unsigned char *e = ph + (unsigned long)i * phentsize;
		unsigned int type = uml_nt_elfpt_u32(e);
		unsigned int flags = uml_nt_elfpt_u32(e + 4);
		unsigned long long off = uml_nt_elfpt_u64(e + 8);
		unsigned long long vaddr = uml_nt_elfpt_u64(e + 16);
		unsigned long long filesz = uml_nt_elfpt_u64(e + 32);
		unsigned long long memsz = uml_nt_elfpt_u64(e + 40);

		if (type != UML_NT_PT_LOAD_ || !(flags & UML_NT_PF_X_))
			continue;
		out[n].off = off;
		/* A segment's executable bytes are the FILE bytes (the bss tail
		 * past filesz is zeroes, never code). memsz only matters when
		 * it is smaller (malformed) — clamp, do not trust it. */
		out[n].end = off + (filesz != 0 && filesz < memsz ?
				    filesz : (filesz != 0 ? filesz : memsz));
		out[n].vaddr = vaddr;
		n++;
	}
	return n;
}

/* S528: the same walk, but keeping W as well as X — the PROT a file offset
 * deserves comes from the segment that contains it, not from a union. */
struct uml_nt_elfpt_seg {
	unsigned long long off, end;	/* page-aligned file-offset span */
	unsigned long long bss_from, bss_to;	/* [filesz, memsz): zero-fill */
	int x, w;
};

/* S529: LINUX'S RULES, not a naive file range:
 *   - p_memsz, not p_filesz (the bss tail is part of the segment);
 *   - page-align start DOWN, end UP (a segment owns every page it touches);
 *   - the tail [filesz, memsz) is zero-fill — readable and writable;
 *   - segments are applied IN FILE ORDER and the LATER one wins on a shared
 *     page, which is exactly what makes the R/RW boundary page writable.
 * 528 used the raw file range, so libc's `0x60da2f88` (inside the DATA segment
 * but on a page the R segment also touches) was called read-only and a legal
 * ld.so store got SIGSEGV. */
#define UML_NT_ELFPT_PAGE 0x1000ull
static inline int uml_nt_elfpt_segments(const unsigned char *ph,
					unsigned int phnum,
					unsigned int phentsize,
					struct uml_nt_elfpt_seg *out, int max)
{
	unsigned int i;
	int n = 0;

	if (ph == 0 || phentsize < 56 || max <= 0)
		return -1;
	for (i = 0; i < phnum && n < max; i++) {
		const unsigned char *e = ph + (unsigned long)i * phentsize;
		unsigned int type = uml_nt_elfpt_u32(e);
		unsigned int flags = uml_nt_elfpt_u32(e + 4);
		unsigned long long off = uml_nt_elfpt_u64(e + 8);
		unsigned long long filesz = uml_nt_elfpt_u64(e + 32);
		unsigned long long memsz = uml_nt_elfpt_u64(e + 40);

		if (type != UML_NT_PT_LOAD_)
			continue;
		if (memsz < filesz)
			memsz = filesz;
		out[n].off = off & ~(UML_NT_ELFPT_PAGE - 1);
		out[n].end = (off + memsz + UML_NT_ELFPT_PAGE - 1) &
			     ~(UML_NT_ELFPT_PAGE - 1);
		out[n].x = (flags & 1) ? 1 : 0;	/* PF_X */
		out[n].w = (flags & 2) ? 1 : 0;	/* PF_W */
		out[n].bss_from = off + filesz;	/* zero-fill tail starts here */
		out[n].bss_to = off + memsz;
		n++;
	}
	return n;
}

/* The PAGE_* a file offset deserves, from the segment containing it. Returns 0
 * when no segment covers the offset (caller keeps its own prot). */
static inline int uml_nt_elfpt_prot_from_segments(
	const struct uml_nt_elfpt_seg *r, int n, unsigned long long off)
{
	int i, picked = -1;

	/* file order, later wins on a shared page */
	for (i = 0; i < n; i++)
		if (off >= r[i].off && off < r[i].end)
			picked = i;
	if (picked < 0)
		return 0;
	/* the zero-fill tail [filesz, memsz) is readable and writable */
	if (off >= r[picked].bss_from && off < r[picked].bss_to)
		return 0x04;
	if (r[picked].x && r[picked].w)
		return 0x40;
	if (r[picked].x)
		return 0x20;
	if (r[picked].w)
		return 0x04;
	return 0x02;
}

/* S549: the prot of a SPAN — the union over every segment it overlaps.
 *
 * 547/548 asked each segment about the span's FIRST byte only, so a run that
 * starts in rodata and covers text came back R-only: [view-prot]
 * wanted=0x20 applied=0x2 — and the guest could no longer execute init.
 *
 *   any X in the span   -> 0x20 (0x40 when the span also carries W)
 *   X and W in one span -> 0x40 (cannot split: one VirtualProtect per run)
 *   pure R              -> 0x02
 *   no segment overlap  -> 0 (caller keeps its own prot)
 */
/* D31 (2026-12-16, Shelley's ruling): THE MODEL MAY ONLY SPEAK FOR A SPAN IT
 * FULLY COVERS.
 *
 * Before this, the union was computed over whatever segments happened to
 * intersect the span and the answer was applied to the WHOLE run. Every segment
 * end therefore produced a 64K run whose tail no LOAD segment describes, and the
 * tail still received the covered part's protection — e.g. libsystemd-shared's
 * last RW segment [0x313000,0x332000) gives run [0x330000,0x340000) the answer
 * 0x04 for pages [0x332000,0x340000) that belong to no segment. A guest write
 * there faults, the repair re-asks, gets 0x04 again, and loops: the same class
 * as b678594, only partial.
 *
 * Coverage is per page-aligned 4K page of [off, off+len): a page is covered when
 * some segment's FILE span overlaps it, or when it lies inside that segment's
 * [bss_from,bss_to) range (a bss tail is covered — and writable). If any page is
 * uncovered the model returns 0 ("no record") and sets *partial, so the caller
 * keeps its own prot for that run instead of receiving a narrower one. The
 * constant 0x40 answer is explicitly NOT allowed: it would hide the difference
 * between "no record" and "we know it is RWX", which is what b678594 established.
 */
#define UML_NT_ELFPT_PAGE 0x1000ull

static inline int uml_nt_elfpt_page_covered(
	const struct uml_nt_elfpt_seg *r, int n, unsigned long long p)
{
	int i;

	for (i = 0; i < n; i++) {
		if (r[i].end <= r[i].off)
			continue;
		if (r[i].end > p && r[i].off < p + UML_NT_ELFPT_PAGE)
			return 1;	/* the file part covers this page */
		if (r[i].bss_to > r[i].bss_from &&
		    r[i].bss_to > p && r[i].bss_from < p + UML_NT_ELFPT_PAGE)
			return 1;	/* a bss tail is covered (and W) */
	}
	return 0;
}

static inline int uml_nt_elfpt_prot_for_span_ex(
	const struct uml_nt_elfpt_seg *r, int n,
	unsigned long long off, unsigned long long len, int *partial)
{
	unsigned long long lo = off, hi = off + len;
	unsigned long long p;
	int i, has_x = 0, has_w = 0, covered = 0;

	if (partial != 0)
		*partial = 0;
	if (len == 0)
		return uml_nt_elfpt_prot_from_segments(r, n, off);
	/* D31: every page the span touches must be described by a segment. */
	for (p = off & ~(UML_NT_ELFPT_PAGE - 1); p < hi;
	     p += UML_NT_ELFPT_PAGE) {
		if (!uml_nt_elfpt_page_covered(r, n, p)) {
			if (partial != 0)
				*partial = 1;
			return 0;
		}
	}
	for (i = 0; i < n; i++) {
		if (r[i].end <= r[i].off)
			continue;
		if (r[i].end <= lo || r[i].off >= hi)
			continue;	/* no overlap with the span */
		covered = 1;
		/* the bss tail is RW even when the file part is R */
		if (r[i].bss_to > r[i].bss_from &&
		    r[i].bss_to > lo && r[i].bss_from < hi)
			has_w = 1;
		if (r[i].x && r[i].w)
			has_x = has_w = 1;
		else if (r[i].x)
			has_x = 1;
		else if (r[i].w)
			has_w = 1;
	}
	if (!covered)
		return 0;
	if (has_x && has_w)
		return 0x40;
	if (has_x)
		return 0x20;
	if (has_w)
		return 0x04;
	return 0x02;
}

/* The original entry point: fully-covered spans get the union, a partial span
 * answers 0 (the caller keeps its prot). Callers that want to say "partial" in
 * the log use the _ex form. */
static inline int uml_nt_elfpt_prot_for_span(
	const struct uml_nt_elfpt_seg *r, int n,
	unsigned long long off, unsigned long long len)
{
	return uml_nt_elfpt_prot_for_span_ex(r, n, off, len, 0);
}



/* S529 (2): which segment was picked, for [wprot-seg]. */
static inline int uml_nt_elfpt_picked(const struct uml_nt_elfpt_seg *r, int n,
				      unsigned long long off)
{
	int i, picked = -1;

	for (i = 0; i < n; i++)
		if (off >= r[i].off && off < r[i].end)
			picked = i;
	return picked;
}

/* Is a FILE OFFSET inside one of the exec ranges? */
static inline int uml_nt_elfpt_offset_exec(const struct uml_nt_elfpt_range *r,
					   int n, unsigned long long off)
{
	int i;

	for (i = 0; i < n; i++)
		if (off >= r[i].off && off < r[i].end)
			return 1;
	return 0;
}

#endif /* _UML_NT_ELFPT_MODEL_H */
