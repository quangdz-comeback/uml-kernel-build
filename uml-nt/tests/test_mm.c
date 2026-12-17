/* test_mm.c — unit tests for the M3.2 memory core: physalloc (run
 * refcount layer + backend mocks), vma (mm/VMA surgery), fault (plan
 * generation). Pure logic, compiled with the overlay files as-is on
 * Linux CI (same pattern as test_scan_patch.c).
 *
 * Ownership model: a run enters use via uml_nt_phys_alloc (the backend
 * hands a page-allocator run, refs = 1); sharing bumps it via
 * uml_nt_phys_ref. Refcounts track REFERENCING CONTEXTS (mm's), not
 * VMA pieces — a COW split unrefs the old run.
 *
 * D11 (M3.3): the backend IS the kernel page allocator kernel-side
 * (alloc_pages order 4); here it is mocked. Offsets are DYNAMIC — the
 * mock deliberately starts at a non-zero base so no test can pass by
 * assuming the section head or a fixed layout above the image.
 *
 * Geometry contract under test (vma.h): VMAs are 64K-run multiples —
 * every COW split keeps MapViewOfFile offsets 64K-aligned.
 */
#include <stdio.h>
#include <string.h>
#include <fault.h>
#include <vma.h>
#include <physalloc.h>
#include <stub_nt.h>
#include "ans_free_live_fake.h"

static int fails;

#define CHECK(cond) do { if (!(cond)) { \
	fails++; \
	printf("FAIL %d: %s\n", __LINE__, #cond); \
} } while (0)

#define RUN  UML_NT_PHYS_RUN_SIZE
#define RAM  0x60000000ull

/* ---- backend mock (D11/D12): a tiny "buddy" of MOCK_RUNS runs ----
 * Block-granular like the real one: an nrun span hands a whole
 * 2^ceil(log2 n) block (contiguous), first-fit; the padding runs stay
 * taken while the block lives (the buddy never rehands them). */

#define MOCK_RUNS 16
#define MOCK_BASE (1ull << 20) /* 1 MiB — deliberately not the head */
static unsigned char mock_taken[MOCK_RUNS];
/* Shelley 291 (Astra S5): the ownership regression needs to see an
 * allocation that should not happen and a free that should not happen, and
 * it needs to force the allocator to fail on demand. Recording only — the
 * buddy above stays the same allocator. */
static int mock_alloc_calls;	/* attempts, including the failing ones */
static int mock_alloc_ok;	/* successful allocations */
static int mock_free_calls;	/* frees */
static int mock_fail_alloc;	/* 1 = the next allocation fails */

static void mock_reset(void)
{
	memset(mock_taken, 0, sizeof(mock_taken));
	mock_alloc_calls = 0;
	mock_alloc_ok = 0;
	mock_free_calls = 0;
	mock_fail_alloc = 0;
}

static int mock_need(int nruns)
{
	int k;

	for (k = 0; (1 << k) < nruns; k++)
		;
	return 1 << k;
}

long long uml_nt_phys_backend_alloc_span(void **page_out, int nruns)
{
	int i, j, need = mock_need(nruns);

	mock_alloc_calls++;
	if (mock_fail_alloc) {
		mock_fail_alloc = 0;
		return -1;
	}

	for (i = 0; i + need <= MOCK_RUNS; i++) {
		int ok = 1;

		for (j = 0; j < need; j++) {
			if (mock_taken[i + j]) {
				ok = 0;
				i += j; /* skip the busy run */
				break;
			}
		}
		if (!ok)
			continue;
		for (j = 0; j < need; j++)
			mock_taken[i + j] = 1;
		*page_out = &mock_taken[i];
		mock_alloc_ok++;
		return MOCK_BASE + (long long)i * RUN;
	}
	return -1;
}

void uml_nt_phys_backend_free(void *page, int nruns)
{
	int i = (int)((char *)page - (char *)mock_taken);
	int j, need = mock_need(nruns);

	mock_free_calls++;
	for (j = 0; j < need; j++)
		if (i + j >= 0 && i + j < MOCK_RUNS)
			mock_taken[i + j] = 0;
}

static void test_phys(void)
{
	struct uml_nt_phys p;
	unsigned long long r0, r1;

	CHECK(uml_nt_phys_init(&p, 64 * RUN) == 0);
	CHECK(uml_nt_phys_init(&p, (UML_NT_PHYS_MAX_RUNS + 1) *
			       RUN) == -1);

	mock_reset();
	r0 = uml_nt_phys_alloc(&p);
	r1 = uml_nt_phys_alloc(&p);
	CHECK(r0 == MOCK_BASE);
	CHECK(r1 == MOCK_BASE + (long long)RUN);
	CHECK(uml_nt_phys_refs(&p, r0) == 1);

	/* sharing: ref an ALLOCATED run */
	CHECK(uml_nt_phys_ref(&p, r0) == 2);
	CHECK(uml_nt_phys_unref(&p, r0) == 1);
	CHECK(uml_nt_phys_unref(&p, r0) == 0);
	CHECK(uml_nt_phys_refs(&p, r0) == 0);
	/* freed run is reusable (the backend hands it out again) */
	CHECK(uml_nt_phys_alloc(&p) == (long long)r0);

	/* bad handles */
	CHECK(uml_nt_phys_ref(&p, RUN * 1000) == -1);   /* out of range */
	CHECK(uml_nt_phys_ref(&p, 0x1000) == -1);       /* not run-aligned */
	CHECK(uml_nt_phys_unref(&p, r1 + 8 * RUN) == -1); /* free run */
	CHECK(uml_nt_phys_ref(&p, r1 + 8 * RUN) == -1);   /* ref free run */

	/* exhaust: the MOCK pool (16 runs), 2 taken so far */
	{
		int i;

		for (i = 0; i < MOCK_RUNS - 2; i++)
			CHECK((long long)uml_nt_phys_alloc(&p) >= 0);
		CHECK((long long)uml_nt_phys_alloc(&p) == -1);
	}
}

/* Span allocation (D12): one backend block for n runs, every run
 * refs=1, block released exactly once — when the LAST run drops. */
static void test_span(void)
{
	struct uml_nt_phys p;
	unsigned long long s;

	mock_reset();
	CHECK(uml_nt_phys_init(&p, 32 * RUN) == 0);

	/* degenerate requests */
	CHECK(uml_nt_phys_alloc_span(&p, 0) == -1);
	CHECK(uml_nt_phys_alloc_span(&p, -3) == -1);
	CHECK(uml_nt_phys_alloc_span(&p, UML_NT_PHYS_MAX_RUNS + 1) == -1);

	/* 3-run span: block granularity 4 — runs 0..2 tracked, run 3
	 * is block padding (taken at the backend, untracked here). */
	s = uml_nt_phys_alloc_span(&p, 3);
	CHECK(s == MOCK_BASE);
	CHECK(uml_nt_phys_refs(&p, s) == 1);
	CHECK(uml_nt_phys_refs(&p, s + RUN) == 1);
	CHECK(uml_nt_phys_refs(&p, s + 2 * RUN) == 1);

	/* pieces drop independently; the block survives until the
	 * LAST tracked run drops (COW pieces outlive the owner run) */
	CHECK(uml_nt_phys_unref(&p, s + RUN) == 0);
	CHECK(uml_nt_phys_refs(&p, s) == 1);
	/* padding run never rehanded while the block lives */
	CHECK((unsigned long long)uml_nt_phys_alloc(&p) ==
	      s + 4 * RUN);
	CHECK(uml_nt_phys_unref(&p, s) == 0);
	CHECK(uml_nt_phys_refs(&p, s + 2 * RUN) == 1);
	CHECK(mock_taken[0] && mock_taken[3]); /* block still alive */

	CHECK(uml_nt_phys_unref(&p, s + 2 * RUN) == 0);
	CHECK(!mock_taken[0] && !mock_taken[3]); /* freed exactly once */

	/* freed span is fully reusable */
	CHECK((unsigned long long)uml_nt_phys_alloc(&p) == s);
}

/* D22 (Shelley phê): owner-view quarantine — a dropped block does not
 * return to the backend while the dropping conn's pending plan UNMAP
 * may still have the stub view mapped; a mis-ordered settle (the
 * OTHER conn's) releases nothing; fork-mid (mm_clone) keeps a shared
 * run alive on the child's claim. */
static void test_phys_d22(void)
{
	struct uml_nt_phys p;
	struct uml_nt_mm parent, child;
	static int connA, connB;
	unsigned long long r;

	mock_reset();
	CHECK(uml_nt_phys_init(&p, 32 * RUN) == 0);

	/* two views of one run: alloc (A's claim) + ref (B's) */
	r = uml_nt_phys_alloc(&p);
	CHECK((long long)r >= 0);
	CHECK(uml_nt_phys_ref(&p, r) == 2);

	/* B drops first: refs 1 — no park, no free */
	uml_nt_phys_set_drop_owner(&p, &connB);
	CHECK(uml_nt_phys_unref(&p, r) == 1);
	CHECK(uml_nt_phys_parked(&p) == 0);
	CHECK(mock_taken[0]);

	/* A drops last: refs 0 — PARKED, the backend block stays
	 * claimed and the allocator cannot hand IT out (the mis-
	 * ordered drop must not free); other blocks are unaffected */
	uml_nt_phys_set_drop_owner(&p, &connA);
	CHECK(uml_nt_phys_unref(&p, r) == 0);
	CHECK(uml_nt_phys_parked(&p) == 1);
	CHECK(mock_taken[0]);
	{
		unsigned long long other =
			(unsigned long long)uml_nt_phys_alloc(&p);

		CHECK(other != r);
		uml_nt_phys_set_drop_owner(&p, (const void *)0);
		CHECK(uml_nt_phys_unref(&p, (long long)other) == 0);
	}

	/* the WRONG owner's settle releases nothing */
	uml_nt_phys_settle(&p, &connB);
	CHECK(uml_nt_phys_parked(&p) == 1);
	CHECK(mock_taken[0]);

	/* the owner's settle frees; the block is reusable again */
	uml_nt_phys_settle(&p, &connA);
	CHECK(uml_nt_phys_parked(&p) == 0);
	CHECK(!mock_taken[0]);
	CHECK((unsigned long long)uml_nt_phys_alloc(&p) == r);

	/* fork giữa chừng: the shared run survives both drops on the
	 * child's own claim; the last drop parks under ITS OWN conn
	 * (mm_drop_for names the dropper — M5.6a: the teardown never
	 * touches the table-global tag) */
	mock_reset();
	CHECK(uml_nt_phys_init(&p, 32 * RUN) == 0);
	uml_nt_mm_init(&parent);
	r = uml_nt_phys_alloc_span(&p, 2); /* the VMA backs 2 runs */
	CHECK((long long)r >= 0);
	CHECK(uml_nt_vma_add(&parent, RAM, RAM + 2 * RUN, r,
			     UML_NT_PAGE_READWRITE, UML_NT_VMA_COW) == 0);
	CHECK(uml_nt_mm_clone(&child, &parent, &p, 0) == 0);
	CHECK(uml_nt_phys_refs(&p, r) == 2);

	/* Shelley 284 (Astra S0): the release witness is part of the mm-drop
	 * contract, not a decoration — it is the one thing that would tell a
	 * live conn that the memory under it is going away. Assert the range
	 * and the reason, so a harness that loses the witness fails here
	 * instead of passing with a symbol nobody defines. */
	ans_free_live_fake_reset();
	uml_nt_mm_drop_for(&parent, &p, &connA);
	CHECK(ans_free_live_fake_count() == 1);
	/* S564i: the witness is handed the RELEASED RUN SPAN (physical), not the VA
	 * range — VA is per process and comparing it fired 1,033 false alarms. */
	CHECK(ans_free_live_fake_lo(0) == (unsigned long long)r);
	CHECK(ans_free_live_fake_hi(0) == (unsigned long long)r + 2 * RUN);
	CHECK(ans_free_live_fake_why(0) != NULL &&
	      strcmp(ans_free_live_fake_why(0), "mm-drop") == 0);
	CHECK(uml_nt_phys_refs(&p, r) == 1);
	CHECK(mock_taken[0]);

	ans_free_live_fake_reset();
	uml_nt_mm_drop_for(&child, &p, &connB);
	CHECK(ans_free_live_fake_count() == 1);
	CHECK(ans_free_live_fake_lo(0) == (unsigned long long)r);
	CHECK(ans_free_live_fake_hi(0) == (unsigned long long)r + 2 * RUN);
	CHECK(uml_nt_phys_parked(&p) == 1);
	CHECK(mock_taken[0]);

	/* the WRONG owner's settle frees nothing of B's park */
	uml_nt_phys_settle(&p, &connA);
	CHECK(uml_nt_phys_parked(&p) == 1);
	CHECK(mock_taken[0]);

	uml_nt_phys_settle(&p, &connB);
	CHECK(!mock_taken[0]);
	CHECK(uml_nt_phys_parked(&p) == 0);

	/* M5.6a regression (runs 36984940632 + 36987612985): a live
	 * conn's drop inside ANOTHER conn's teardown window parks
	 * under the LIVE conn — the dying conn's settle must not
	 * free it. unref_for ignores the table-global tag entirely
	 * (the old bug: the teardown overwrote the shared table's
	 * tag and its settle freed live conns' blocks with their
	 * UNMAP ops still pending — the free-while-mapped alias
	 * reborn). */
	mock_reset();
	CHECK(uml_nt_phys_init(&p, 32 * RUN) == 0);
	r = uml_nt_phys_alloc(&p); /* the LIVE conn's block */
	CHECK((long long)r >= 0);

	uml_nt_phys_set_drop_owner(&p, &connA); /* stale teardown tag */
	CHECK(uml_nt_phys_unref_for(&p, (long long)r, &connB) == 0);
	CHECK(uml_nt_phys_parked(&p) == 1);
	CHECK(mock_taken[0]);

	uml_nt_phys_settle(&p, &connA);      /* the teardown's settle */
	CHECK(uml_nt_phys_parked(&p) == 1);  /* B's park SURVIVES it */
	CHECK(mock_taken[0]);

	uml_nt_phys_settle(&p, &connB);      /* B's own round settle */
	CHECK(uml_nt_phys_parked(&p) == 0);
	CHECK(!mock_taken[0]);
}

/* D11 translate: syscall buffers go through the VMA tree, never the
 * identity (va - ram_base). */
static void test_translate(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm mm, child;
	struct uml_nt_fault_plan plan;
	unsigned long long r0, r1;

	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&mm);
	r0 = uml_nt_phys_alloc(&ph);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + 2 * RUN, r0,
			     UML_NT_PAGE_READWRITE, 0) == 0);

	/* inside → run_off + delta */
	CHECK(uml_nt_vma_translate(&mm, RAM + 0x1234, 8) ==
	      (long long)(r0 + 0x1234));
	/* len 0 at the last byte: fine */
	CHECK(uml_nt_vma_translate(&mm, RAM + 2 * RUN - 1, 0) ==
	      (long long)(r0 + 2 * RUN - 1));
	/* buffer crossing the VMA end: -EFAULT class */
	CHECK(uml_nt_vma_translate(&mm, RAM + 2 * RUN - 4, 8) == -1);
	/* unmapped */
	CHECK(uml_nt_vma_translate(&mm, RAM + 2 * RUN, 1) == -1);
	CHECK(uml_nt_vma_translate(&mm, RAM - 1, 1) == -1);

	/* translate follows COW: after a split the same VA resolves
	 * through the NEW run (this is the whole point of D11) */
	r1 = uml_nt_phys_alloc(&ph);
	CHECK(uml_nt_phys_ref(&ph, r0) == 2); /* a sharer joins */
	CHECK(uml_nt_vma_chg(&mm, RAM, RAM + 2 * RUN,
			     UML_NT_PAGE_READWRITE) == 0);
	mm.vma[0].flags |= UML_NT_VMA_COW;
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0x800, UML_NT_FAULT_WRITE,
			      &plan) == 0);
	CHECK(!plan.kill);
	/* single-run VMA: UNMAP + MAP(private) — the fresh run is the
	 * mock's next free one (r1 + RUN; the buddy owes nothing) */
	CHECK(mm.vma[0].run_off == r1 + RUN);
	CHECK(uml_nt_vma_translate(&mm, RAM + 0x1234, 8) ==
	      (long long)(r1 + RUN + 0x1234));

	/* clone keeps translating: the child shares the run (COW) so
	 * the same VA resolves to the SAME offset in the child */
	uml_nt_mm_init(&child);
	CHECK(uml_nt_mm_clone(&child, &mm, &ph, RAM + 4 * RUN) == 0);
	CHECK(uml_nt_vma_translate(&child, RAM + 0x1234, 8) ==
	      (long long)(r1 + RUN + 0x1234));
}

/* 048: the translate boundary is the PHYSMEM WINDOW, not the guest
 * VA base — a rotten VMA (freed-then-reused mm) whose run_off lands
 * between the section end and the VA base must refuse, not inject. */
static void test_translate_boundary(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm mm;
	unsigned long long r0, saved;

	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 8 * RUN) == 0);
	uml_nt_mm_init(&mm);
	r0 = uml_nt_phys_alloc(&ph);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + 2 * RUN, r0,
			     UML_NT_PAGE_READWRITE, 0) == 0);

	saved = uml_nt_vma_phys_limit;
	/* window tight INSIDE the VMA: limit = mid-span, so the
	 * boundary (not the VMA-end rule) is what refuses */
	uml_nt_vma_phys_limit = r0 + RUN + 0x1000;

	/* below the boundary: fine */
	CHECK(uml_nt_vma_translate(&mm, RAM + RUN, 0x800) ==
	      (long long)(r0 + RUN));
	CHECK(uml_nt_vma_translate(&mm, RAM + RUN + 0x800, 0x800) ==
	      (long long)(r0 + RUN + 0x800));
	/* AT the boundary: refused — and this offset is ~1 MB, far
	 * below the VA base: the e938b68 bound let it THROUGH */
	CHECK(uml_nt_vma_translate(&mm, RAM + RUN + 0x1000, 0x800) == -1);
	CHECK(uml_nt_vma_translate(&mm, RAM + 2 * RUN - 1, 1) == -1);

	/* the rotten run_off classes: a VMA whose base itself sits
	 * at/above the window (kernel-slab-shaped garbage below the
	 * VA base, and the absolute-VA shape as a bonus) */
	mm.vma[0].run_off = r0 + RUN + 0x1000;
	CHECK(uml_nt_vma_translate(&mm, RAM, 1) == -1);
	mm.vma[0].run_off = UML_NT_GUEST_VA_BASE - RUN;
	CHECK(uml_nt_vma_translate(&mm, RAM, 1) == -1);
	mm.vma[0].run_off = UML_NT_GUEST_VA_BASE;
	CHECK(uml_nt_vma_translate(&mm, RAM, 1) == -1);

	/* restore: the same VA translates again (no sticky state) */
	mm.vma[0].run_off = r0;
	uml_nt_vma_phys_limit = saved;
	CHECK(uml_nt_vma_translate(&mm, RAM + 0x1234, 8) ==
	      (long long)(r0 + 0x1234));
}

/* map 049: a vma_del CUT must keep translate continuity for the
 * survivor pieces — a piece's run_off keys off ITS OWN start, so a
 * head cut shifts the survivor's run base by the cut size and a
 * middle hole shifts the post piece. Both were latent (sys_munmap
 * refuses partial cuts; MAP_FIXED replace pre-checks span_fits) —
 * the same run_off-keying mistake cow_split's post piece made
 * (5c2f8d7). */
static void test_vma_del_pieces(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm mm;
	unsigned long long r0;

	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 8 * RUN) == 0);
	uml_nt_mm_init(&mm);
	r0 = uml_nt_phys_alloc(&ph);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + 4 * RUN, r0,
			     UML_NT_PAGE_READWRITE, 0) == 0);

	/* head cut [RAM, RAM+RUN): survivor [RAM+RUN, RAM+4*RUN) must
	 * translate EXACTLY like the original VMA did */
	CHECK(uml_nt_vma_translate(&mm, RAM + RUN + 0x1234, 8) ==
	      (long long)(r0 + RUN + 0x1234));
	CHECK(uml_nt_vma_del(&mm, RAM, RAM + RUN) == 0);
	CHECK(mm.nvma == 1 && mm.vma[0].start == RAM + RUN);
	CHECK(uml_nt_vma_translate(&mm, RAM + RUN + 0x1234, 8) ==
	      (long long)(r0 + RUN + 0x1234));

	/* middle hole [RAM+2*RUN, RAM+3*RUN) in the survivor: the post
	 * piece [RAM+3*RUN, RAM+4*RUN) keeps the original mapping */
	CHECK(uml_nt_vma_translate(&mm, RAM + 3 * RUN + 0x1234, 8) ==
	      (long long)(r0 + 3 * RUN + 0x1234));
	CHECK(uml_nt_vma_del(&mm, RAM + 2 * RUN,
			     RAM + 3 * RUN) == 0);
	CHECK(mm.nvma == 2);
	CHECK(uml_nt_vma_translate(&mm, RAM + RUN + 0x1234, 8) ==
	      (long long)(r0 + RUN + 0x1234));
	CHECK(uml_nt_vma_translate(&mm, RAM + 3 * RUN + 0x1234, 8) ==
	      (long long)(r0 + 3 * RUN + 0x1234));
	/* the hole is unmapped */
	CHECK(uml_nt_vma_translate(&mm, RAM + 2 * RUN, 1) == -1);

	/* tail cut: the head survivor's run_off is untouched (the
	 * original correct case) */
	CHECK(uml_nt_vma_del(&mm, RAM + 3 * RUN + 0x8000,
			     RAM + 4 * RUN) == 0);
	CHECK(mm.nvma == 2);
	CHECK(uml_nt_vma_translate(&mm, RAM + RUN + 0x1234, 8) ==
	      (long long)(r0 + RUN + 0x1234));
	/* the post survivor keeps [3*RUN, 3*RUN+0x8000): its first
	 * byte translates, the cut tail is unmapped */
	CHECK(uml_nt_vma_translate(&mm, RAM + 3 * RUN, 1) ==
	      (long long)(r0 + 3 * RUN));
	CHECK(uml_nt_vma_translate(&mm, RAM + 3 * RUN + 0x8000, 1) == -1);
}

static void test_vma(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm a, b, c;
	struct uml_nt_vma *v;
	unsigned long long r0, r1;

	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&a);

	/* add: sorted, run-multiple geometry enforced by the caller */
	CHECK(uml_nt_vma_add(&a, RAM + 0x10000, RAM + 0x30000,
			     0x10000, UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_vma_add(&a, RAM + 0x00000, RAM + 0x10000,
			     0x00000, UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(a.nvma == 2);

	/* overlap rejected */
	CHECK(uml_nt_vma_add(&a, RAM + 0x18000, RAM + 0x28000,
			     0x18000, UML_NT_PAGE_READWRITE, 0) == -1);
	/* degenerate range rejected */
	CHECK(uml_nt_vma_add(&a, RAM + 0x40000, RAM + 0x40000,
			     0x40000, UML_NT_PAGE_READWRITE, 0) == -1);

	/* find */
	v = uml_nt_vma_find(&a, RAM + 0x10800);
	CHECK(v != 0 && v->start == RAM + 0x10000);
	CHECK(uml_nt_vma_find(&a, RAM + 0xf0000) == 0);

	/* chg: prot update over a range */
	CHECK(uml_nt_vma_chg(&a, RAM + 0x10000, RAM + 0x20000,
			     UML_NT_PAGE_READONLY) == 0);
	v = uml_nt_vma_find(&a, RAM + 0x10800);
	CHECK(v->prot == UML_NT_PAGE_READONLY);
	CHECK(uml_nt_vma_chg(&a, RAM + 0x80000, RAM + 0x90000,
			     UML_NT_PAGE_READONLY) == -1);

	/* del: tail cut keeps the head piece */
	CHECK(uml_nt_vma_del(&a, RAM + 0x20000, RAM + 0x30000) == 0);
	v = uml_nt_vma_find(&a, RAM + 0x10800);
	CHECK(v != 0 && v->end == RAM + 0x20000);
	CHECK(uml_nt_vma_find(&a, RAM + 0x20000) == 0);

	/* del: full removal of the first VMA — the second survives */
	CHECK(uml_nt_vma_del(&a, RAM + 0x00000, RAM + 0x10000) == 0);
	CHECK(a.nvma == 1);
	CHECK(uml_nt_vma_del(&a, RAM + 0x00000, RAM + 0x10000) == -1);

	/* sorted-by-start invariant after out-of-order inserts —
	 * find_free_base (elf.c) walks the list assuming ascending
	 * order; vma_add's insert must keep it (M3.5 review note). */
	{
		int i;
		unsigned long long prev = 0;

		uml_nt_mm_init(&a);
		CHECK(uml_nt_vma_add(&a, RAM + 0x60000, RAM + 0x70000,
				     0x60000, UML_NT_PAGE_READWRITE,
				     0) == 0);
		CHECK(uml_nt_vma_add(&a, RAM + 0x30000, RAM + 0x40000,
				     0x30000, UML_NT_PAGE_READWRITE,
				     0) == 0);
		CHECK(uml_nt_vma_add(&a, RAM, RAM + 0x10000, 0,
				     UML_NT_PAGE_READWRITE, 0) == 0);
		CHECK(a.nvma == 3);
		for (i = 0; i < a.nvma; i++) {
			CHECK(a.vma[i].start >= prev);
			prev = a.vma[i].start;
		}
	}

	/* clone: writable VMAs become COW; every run of the span is
	 * reffed (owner alloc'd them); drop releases. rsp outside the
	 * VMA = nothing eager-copies. */
	mock_reset();
	uml_nt_mm_init(&a);
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	r0 = uml_nt_phys_alloc(&ph);
	r1 = uml_nt_phys_alloc(&ph);
	CHECK(r0 == MOCK_BASE && r1 == MOCK_BASE + (long long)RUN);
	CHECK(uml_nt_vma_add(&a, RAM, RAM + 2 * RUN, r0,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_mm_clone(&b, &a, &ph, RAM + 8 * RUN) == 0);
	CHECK(b.nvma == 1);
	CHECK((b.vma[0].flags & UML_NT_VMA_COW) != 0);
	CHECK(uml_nt_phys_refs(&ph, r0) == 2);
	CHECK(uml_nt_phys_refs(&ph, r1) == 2);
	uml_nt_mm_drop(&b, &ph);
	CHECK(uml_nt_phys_refs(&ph, r0) == 1);
	CHECK(uml_nt_phys_refs(&ph, r1) == 1);

	/* clone with rsp INSIDE the VMA (rsp = one past the last stack
	 * byte — the VMA owns [start, rsp)): eager-copy into a fresh
	 * run pair, no COW flag, source refs untouched. The pair is
	 * contiguous by construction: alloc_span hands a whole block
	 * (D12 — the mock mirrors the buddy's granularity). */
	mock_reset();
	uml_nt_mm_init(&a);
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	r0 = uml_nt_phys_alloc(&ph);
	r1 = uml_nt_phys_alloc(&ph);
	CHECK(uml_nt_vma_add(&a, RAM, RAM + 2 * RUN, r0,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_mm_clone(&b, &a, &ph, RAM + 2 * RUN) == 0);
	CHECK(b.nvma == 1);
	CHECK((b.vma[0].flags & UML_NT_VMA_COW) == 0);
	CHECK(b.vma[0].run_off == r0 + 2 * (long long)RUN);
	CHECK(uml_nt_phys_refs(&ph, r0) == 1);   /* parent-only now */
	CHECK(uml_nt_phys_refs(&ph, r1) == 1);
	CHECK(uml_nt_phys_refs(&ph, r0 + 2 * (long long)RUN) == 1);
	CHECK(uml_nt_phys_refs(&ph, r0 + 3 * (long long)RUN) == 1);
	uml_nt_mm_drop(&b, &ph);
	CHECK(uml_nt_phys_refs(&ph, r0 + 2 * (long long)RUN) == 0);
	CHECK(uml_nt_phys_refs(&ph, r0 + 3 * (long long)RUN) == 0);

	/* read-only VMAs do NOT become COW */
	mock_reset();
	uml_nt_mm_init(&a);
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	r0 = uml_nt_phys_alloc(&ph);
	CHECK(uml_nt_vma_add(&a, RAM, RAM + RUN, r0,
			     UML_NT_PAGE_READONLY, 0) == 0);
	CHECK(uml_nt_mm_clone(&c, &a, &ph, RAM + 8 * RUN) == 0);
	CHECK((c.vma[0].flags & UML_NT_VMA_COW) == 0);
	CHECK(uml_nt_phys_refs(&ph, r0) == 2);
	uml_nt_mm_drop(&c, &ph);
	CHECK(uml_nt_phys_refs(&ph, r0) == 1);

	/* cow_split: fault at RAM+RUN+0x8000 (run k=1 of a 2-run VMA) */
	mock_reset();
	uml_nt_mm_init(&a);
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	r0 = uml_nt_phys_alloc(&ph);
	r1 = uml_nt_phys_alloc(&ph);
	CHECK(uml_nt_phys_ref(&ph, r0) == 2);   /* a sharer joins */
	CHECK(uml_nt_phys_ref(&ph, r1) == 2);
	CHECK(uml_nt_vma_add(&a, RAM, RAM + 2 * RUN, r0,
			     UML_NT_PAGE_READWRITE, UML_NT_VMA_COW) == 0);
	{
		unsigned long long new_run = uml_nt_phys_alloc(&ph);

		CHECK(new_run == r0 + 2 * RUN);
		v = uml_nt_vma_find(&a, RAM + RUN + 0x8000);
		CHECK(v != 0);
		CHECK(uml_nt_vma_cow_split(&a, &ph, v, RAM + RUN + 0x8000,
					   new_run) == 0);
		CHECK(a.nvma == 2);
		/* pre piece: shared run, COW kept */
		v = uml_nt_vma_find(&a, RAM + 0x8000);
		CHECK(v != 0 && v->run_off == (unsigned long long)r0 &&
		      v->end == RAM + RUN &&
		      (v->flags & UML_NT_VMA_COW));
		/* middle piece: private run, COW cleared, prot intact */
		v = uml_nt_vma_find(&a, RAM + RUN + 0x8000);
		CHECK(v != 0 && v->run_off == (unsigned long long)new_run &&
		      v->start == RAM + RUN && v->end == RAM + 2 * RUN &&
		      !(v->flags & UML_NT_VMA_COW) &&
		      v->prot == UML_NT_PAGE_READWRITE);
		/* refcounts: this mm gave up its claim on the old run
		 * (2 -> 1, the sharer keeps it) and owns the new one */
		CHECK(uml_nt_phys_refs(&ph, r0) == 2);
		CHECK(uml_nt_phys_refs(&ph, r1) == 1);
		CHECK(uml_nt_phys_refs(&ph, new_run) == 1);
	}

	/* cow_split MIDDLE run of a 3-run VMA: BOTH flank pieces
	 * exist. The post piece's run_off is ITS OWN base within the
	 * shared block — translate/refcount/mm_drop all key off it.
	 * The block base here made a forked child's drop unref the
	 * parent's faulting run to 0 (the next fork died
	 * shared-run-refs-zero, run 36782313512 — no test caught it:
	 * the 2-run case above never produces a post piece). */
	mock_reset();
	uml_nt_mm_init(&a);
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	r0 = uml_nt_phys_alloc_span(&ph, 3);  /* one block, runs 0..2 */
	CHECK(r0 == MOCK_BASE);
	CHECK(uml_nt_phys_ref(&ph, r0) == 2); /* a sharer joins */
	CHECK(uml_nt_phys_ref(&ph, r0 + RUN) == 2);
	CHECK(uml_nt_phys_ref(&ph, r0 + 2 * RUN) == 2);
	CHECK(uml_nt_vma_add(&a, RAM, RAM + 3 * RUN, r0,
			     UML_NT_PAGE_READWRITE, UML_NT_VMA_COW) == 0);
	{
		unsigned long long new_run = uml_nt_phys_alloc_span(&ph, 1);

		/* the mock's 3-run span rides a 4-run block — the next
		 * handout starts after the padding */
		CHECK(new_run == r0 + 4 * RUN);
		v = uml_nt_vma_find(&a, RAM + RUN + 0x8000);
		CHECK(v != 0);
		CHECK(uml_nt_vma_cow_split(&a, &ph, v, RAM + RUN + 0x8000,
					   new_run) == 0);
		CHECK(a.nvma == 3);
		/* pre: [RAM, RAM+RUN) at the block base, COW kept */
		v = uml_nt_vma_find(&a, RAM + 0x8000);
		CHECK(v != 0 && v->run_off == (unsigned long long)r0 &&
		      v->end == RAM + RUN &&
		      (v->flags & UML_NT_VMA_COW));
		/* middle: private, COW cleared */
		v = uml_nt_vma_find(&a, RAM + RUN + 0x8000);
		CHECK(v != 0 && v->run_off == (unsigned long long)new_run &&
		      !(v->flags & UML_NT_VMA_COW));
		/* post: [RAM+2RUN, RAM+3RUN) at ITS OWN base — the fix */
		v = uml_nt_vma_find(&a, RAM + 2 * RUN + 0x8000);
		CHECK(v != 0 && v->start == RAM + 2 * RUN &&
		      v->run_off == (unsigned long long)(r0 + 2 * RUN) &&
		      (v->flags & UML_NT_VMA_COW));
		/* translate continuity: each piece maps to the ORIGINAL
		 * physical runs (this is the assertion the old code
		 * failed — the post piece translated to the block base) */
		CHECK(uml_nt_vma_translate(&a, RAM + 2 * RUN, 0) ==
		      (long long)(r0 + 2 * RUN));
		CHECK(uml_nt_vma_translate(&a, RAM + 3 * RUN - 1, 0) ==
		      (long long)(r0 + 3 * RUN - 1));
		/* refs: the faulting run's claim moved to new_run, the
		 * flanks keep theirs (this mm + the sharer) */
		CHECK(uml_nt_phys_refs(&ph, r0) == 2);
		CHECK(uml_nt_phys_refs(&ph, r0 + RUN) == 1);
		CHECK(uml_nt_phys_refs(&ph, r0 + 2 * RUN) == 2);
		CHECK(uml_nt_phys_refs(&ph, new_run) == 1);
		/* the drop must unref each run ONCE — the sharer's
		 * claims survive everywhere; the faulting run keeps
		 * the sharer's claim (this mm's moved to new_run) */
		uml_nt_mm_drop(&a, &ph);
		CHECK(uml_nt_phys_refs(&ph, r0) == 1);
		CHECK(uml_nt_phys_refs(&ph, r0 + RUN) == 1);
		CHECK(uml_nt_phys_refs(&ph, r0 + 2 * RUN) == 1);
		CHECK(uml_nt_phys_refs(&ph, new_run) == 0);
	}

	/* cow_split of a single-run VMA: no pieces beyond the middle */
	mock_reset();
	uml_nt_mm_init(&a);
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	r0 = uml_nt_phys_alloc(&ph);          /* sharer holder */
	CHECK(uml_nt_phys_ref(&ph, r0) == 2);
	CHECK(uml_nt_vma_add(&a, RAM, RAM + RUN, r0,
			     UML_NT_PAGE_READWRITE, UML_NT_VMA_COW) == 0);
	r1 = uml_nt_phys_alloc(&ph);          /* private target */
	CHECK(r1 == r0 + (long long)RUN);
	v = uml_nt_vma_find(&a, RAM + 0x8000);
	CHECK(v != 0);
	CHECK(uml_nt_vma_cow_split(&a, &ph, v, RAM + 0x8000, r1) == 0);
	CHECK(a.nvma == 1);
	CHECK(a.vma[0].run_off == (unsigned long long)r1 &&
	      !(a.vma[0].flags & UML_NT_VMA_COW));
	CHECK(uml_nt_phys_refs(&ph, r0) == 1); /* sharer keeps it */
	CHECK(uml_nt_phys_refs(&ph, r1) == 1);

	/* protection classification */
	CHECK(uml_nt_prot_writable(UML_NT_PAGE_READWRITE));
	CHECK(uml_nt_prot_writable(UML_NT_PAGE_EXECUTE_READWRITE));
	CHECK(!uml_nt_prot_writable(UML_NT_PAGE_READONLY));
	CHECK(uml_nt_prot_execable(UML_NT_PAGE_EXECUTE_READWRITE));
	CHECK(!uml_nt_prot_execable(UML_NT_PAGE_READWRITE));
	CHECK(uml_nt_prot_readonly(UML_NT_PAGE_READWRITE) == 0x02u);
	CHECK(uml_nt_prot_readonly(UML_NT_PAGE_EXECUTE_READWRITE) == 0x20u);
}

/* Fixture: a 2-run COW-shared VMA [RAM, RAM+2RUN) backed by the mock's
 * first two runs; a second context references both (refs = 2). The
 * offsets are recorded for the caller in fix_r0/fix_r1. */
static unsigned long long fix_r0, fix_r1;

static void fixture(struct uml_nt_phys *ph, struct uml_nt_mm *mm)
{
	mock_reset();
	CHECK(uml_nt_phys_init(ph, 32 * RUN) == 0);
	uml_nt_mm_init(mm);
	fix_r0 = uml_nt_phys_alloc(ph);
	fix_r1 = uml_nt_phys_alloc(ph);
	CHECK(uml_nt_phys_ref(ph, fix_r0) == 2);  /* the second context */
	CHECK(uml_nt_phys_ref(ph, fix_r1) == 2);
	CHECK(uml_nt_vma_add(mm, RAM, RAM + 2 * RUN, fix_r0,
			     UML_NT_PAGE_READWRITE, UML_NT_VMA_COW) == 0);
}

static void test_fault(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm mm;
	struct uml_nt_fault_plan plan;
	unsigned long long r0, r1;

	/* wild pointer */
	fixture(&ph, &mm);
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0xf0000, UML_NT_FAULT_WRITE,
			      &plan) == -1);
	CHECK(plan.kill);

	/* private write fault (unref the sharer): single PROTECT op
	 * with the VMA's own protection */
	fixture(&ph, &mm);
	CHECK(uml_nt_phys_unref(&ph, fix_r0) == 1);
	CHECK(uml_nt_phys_unref(&ph, fix_r1) == 1);
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0x800, UML_NT_FAULT_WRITE,
			      &plan) == 0);
	CHECK(!plan.kill && plan.n_ops == 1);
	CHECK(plan.ops[0].op == UML_NT_FOP_PROTECT);
	CHECK(plan.ops[0].prot == UML_NT_PAGE_READWRITE);
	CHECK(plan.ops[0].va == RAM);

	/* COW write fault on run k=1 (page RAM+RUN+0x8000): unmap the
	 * old view, map pre (readonly), map middle (private RW), copy
	 * directive run fix_r1 -> fresh run (allocated inside the
	 * fault path — the test does not pre-allocate it). */
	fixture(&ph, &mm);
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + RUN + 0x8000,
			      UML_NT_FAULT_WRITE, &plan) == 0);
	CHECK(!plan.kill && plan.n_ops == 3);
	CHECK(plan.ops[0].op == UML_NT_FOP_UNMAP);
	CHECK(plan.ops[0].va == RAM && plan.ops[0].len == 2 * RUN);
	CHECK(plan.ops[1].op == UML_NT_FOP_MAP);
	CHECK(plan.ops[1].va == RAM && plan.ops[1].len == RUN);
	CHECK(plan.ops[1].prot == UML_NT_PAGE_READONLY);
	CHECK(plan.ops[1].off == fix_r0);
	CHECK(plan.ops[2].op == UML_NT_FOP_MAP);
	CHECK(plan.ops[2].va == RAM + RUN &&
	      plan.ops[2].len == RUN);
	CHECK(plan.ops[2].prot == UML_NT_PAGE_READWRITE);
	CHECK(plan.ops[2].off == fix_r0 + 2 * RUN);
	CHECK(plan.copy_src_off == fix_r1 &&
	      plan.copy_dst_off == fix_r0 + 2 * RUN);
	/* K6 [flatwr] (feature flatwrite-retire-witness): the copy
	 * directive carries the (run, gen) captured at TRANSLATE
	 * time — the serve_conn copy site compares them with the phys
	 * gen and the current table translate at WRITE time (a
	 * mismatch = the copy wrote through a translation older than
	 * the table). */
	CHECK(plan.cap_gen_src == (unsigned long long)
	      uml_nt_phys_gen(&ph, (long long)fix_r1));
	CHECK(plan.cap_gen_dst == (unsigned long long)
	      uml_nt_phys_gen(&ph, (long long)(fix_r0 + 2 * RUN)));
	/* mm surgery visible: pre stays shared+COW, middle private */
	CHECK(mm.nvma == 2);
	CHECK(mm.vma[0].run_off == (unsigned long long)fix_r0 &&
	      (mm.vma[0].flags & UML_NT_VMA_COW));
	CHECK(mm.vma[1].run_off ==
	      (unsigned long long)(fix_r0 + 2 * RUN) &&
	      !(mm.vma[1].flags & UML_NT_VMA_COW));
	/* refcounts: old run 2 -> 1 (sharer), new run owned */
	CHECK(uml_nt_phys_refs(&ph, fix_r1) == 1);
	CHECK(uml_nt_phys_refs(&ph, fix_r0 + 2 * RUN) == 1);

	/* COW write fault on the FIRST run: no pre piece */
	fixture(&ph, &mm);
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0x8000, UML_NT_FAULT_WRITE,
			      &plan) == 0);
	CHECK(!plan.kill && plan.n_ops == 3);
	CHECK(plan.ops[0].op == UML_NT_FOP_UNMAP);
	CHECK(plan.ops[1].op == UML_NT_FOP_MAP);
	CHECK(plan.ops[1].va == RAM);       /* middle now */
	CHECK(plan.ops[1].off == fix_r0 + 2 * (long long)RUN);
	CHECK(plan.ops[2].op == UML_NT_FOP_MAP);
	CHECK(plan.ops[2].va == RAM + RUN); /* post piece */
	CHECK(plan.ops[2].off == fix_r1);
	CHECK(plan.copy_src_off == fix_r0);

	/* COW on a single-run VMA: UNMAP + MAP only */
	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&mm);
	r0 = uml_nt_phys_alloc(&ph);
	CHECK(uml_nt_phys_ref(&ph, r0) == 2);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + RUN, r0,
			     UML_NT_PAGE_READWRITE, UML_NT_VMA_COW) == 0);
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0x8000, UML_NT_FAULT_WRITE,
			      &plan) == 0);
	CHECK(!plan.kill && plan.n_ops == 2);
	CHECK(plan.ops[0].op == UML_NT_FOP_UNMAP);
	CHECK(plan.ops[1].op == UML_NT_FOP_MAP &&
	      plan.ops[1].prot == UML_NT_PAGE_READWRITE);
	CHECK(plan.copy_src_off == r0 &&
	      plan.copy_dst_off == r0 + (long long)RUN);

	/* write into a read-only VMA: kill (SIGSEGV at M4) */
	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&mm);
	r0 = uml_nt_phys_alloc(&ph);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + RUN, r0,
			     UML_NT_PAGE_READONLY, 0) == 0);
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0x800, UML_NT_FAULT_WRITE,
			      &plan) == -1);
	CHECK(plan.kill);

	/* DEP fault on an executable VMA: restore, no copy */
	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&mm);
	r0 = uml_nt_phys_alloc(&ph);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + RUN, r0,
			     UML_NT_PAGE_EXECUTE_READWRITE, 0) == 0);
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0x800, UML_NT_FAULT_EXEC,
			      &plan) == 0);
	CHECK(!plan.kill && plan.n_ops == 1 &&
	      plan.ops[0].prot == UML_NT_PAGE_EXECUTE_READWRITE);

	/* DEP fault on a non-exec VMA: kill */
	r1 = uml_nt_phys_alloc(&ph);
	uml_nt_mm_init(&mm);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + RUN, r1,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0x800, UML_NT_FAULT_EXEC,
			      &plan) == -1);
	CHECK(plan.kill);

	/* read fault restores the EFFECTIVE (readonly while shared)
	 * protection — reads never copy */
	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&mm);
	r0 = uml_nt_phys_alloc(&ph);
	CHECK(uml_nt_phys_ref(&ph, r0) == 2);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + RUN, r0,
			     UML_NT_PAGE_READWRITE, UML_NT_VMA_COW) == 0);
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0x800, UML_NT_FAULT_READ,
			      &plan) == 0);
	CHECK(!plan.kill && plan.n_ops == 1 &&
	      plan.ops[0].prot == UML_NT_PAGE_READONLY);
	CHECK(plan.copy_src_off == 0 && plan.copy_dst_off == 0);
	/* K6 [flatwr]: no copy directive, no capture. */
	CHECK(plan.cap_gen_src == 0 && plan.cap_gen_dst == 0);

	/* unknown access class: kill */
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0x800, 5u, &plan) == -1);
	CHECK(plan.kill);

	/* physmem exhaustion during COW: kill, no ops leak out */
	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&mm);
	{
		int i;

		for (i = 0; i < MOCK_RUNS; i++)
			CHECK(uml_nt_phys_alloc(&ph) >= 0);
	}
	CHECK(uml_nt_phys_ref(&ph, MOCK_BASE) == 2);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + RUN, MOCK_BASE,
			     UML_NT_PAGE_READWRITE, UML_NT_VMA_COW) == 0);
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0x8000, UML_NT_FAULT_WRITE,
			      &plan) == -1);
	CHECK(plan.kill && plan.n_ops == 0);

	/* INIT plan (M3.3): one MAP per VMA with the EFFECTIVE
	 * protection — COW-shared runs map read-only so the first
	 * write faults into the private copy. */
	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&mm);
	r0 = uml_nt_phys_alloc(&ph);
	r1 = uml_nt_phys_alloc(&ph);
	CHECK(uml_nt_phys_ref(&ph, r0) == 2);   /* a second context */
	CHECK(uml_nt_phys_ref(&ph, r1) == 2);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + RUN, r0,
			     UML_NT_PAGE_EXECUTE_READWRITE,
			     UML_NT_VMA_COW) == 0);
	CHECK(uml_nt_vma_add(&mm, RAM + RUN, RAM + 2 * RUN, r1,
			     UML_NT_PAGE_READWRITE, UML_NT_VMA_COW) == 0);
	CHECK(uml_nt_mm_init_plan(&mm, &ph, &plan) == 0);
	CHECK(!plan.kill && plan.n_ops == 2);
	CHECK(plan.ops[0].op == UML_NT_FOP_MAP);
	CHECK(plan.ops[0].prot == UML_NT_PAGE_EXECUTE_READ);
	CHECK(plan.ops[0].va == RAM && plan.ops[0].len == RUN &&
	      plan.ops[0].off == r0);
	CHECK(plan.ops[1].op == UML_NT_FOP_MAP);
	CHECK(plan.ops[1].prot == UML_NT_PAGE_READONLY);
	CHECK(plan.ops[1].va == RAM + RUN && plan.ops[1].len == RUN &&
	      plan.ops[1].off == r1);

	/* mirroring contract: plan ops == stub actions (drift breaks
	 * both sides silently) */
	CHECK(UML_NT_FOP_UNMAP == UML_STUB_ACTION_UNMAP);
	CHECK(UML_NT_FOP_MAP == UML_STUB_ACTION_MAP);
	CHECK(UML_NT_FOP_PROTECT == UML_STUB_ACTION_PROT);

	/* COW-BREAK AUDIT (M5.6a): the plan above maps shared runs
	 * READ-ONLY (the effective-prot contract) — the audit stays
	 * at 0. A WRITABLE view over a SHARED run = the heap-trasher
	 * class (the write skips the COW fault and eats the sharer's
	 * heap: cowwatch 37014552047/37017936382 — the fork child's
	 * own malloc init at nr=56/clone). The audit counts it and
	 * records the first offender. */
	CHECK(uml_nt_cowbreak_audit_count == 0);
	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&mm);
	r0 = uml_nt_phys_alloc(&ph);
	CHECK(r0 >= 0);
	CHECK(uml_nt_phys_ref(&ph, r0) == 2);   /* shared: two contexts */
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + RUN, r0,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_mm_init_plan(&mm, &ph, &plan) == 0);
	CHECK(uml_nt_cowbreak_audit_count == 1);
	CHECK(uml_nt_cowbreak_va == RAM &&
	      uml_nt_cowbreak_run == (unsigned long long)r0 &&
	      uml_nt_cowbreak_refs == 2);

	/* FAULT-side witness: a write fault on a NON-COW VMA whose run
	 * is shared = the restore-W remap stomps the sharer — the
	 * stomp counted, the recorded identity exact. */
	uml_nt_cowbreak_faults = 0;
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0x800, UML_NT_FAULT_WRITE,
			      &plan) == 0);
	CHECK(uml_nt_cowbreak_faults == 1);
	CHECK(uml_nt_cowbreak_va == RAM); /* the PAGE (0x800 is in it) */
	CHECK(uml_nt_cowbreak_run == (unsigned long long)r0);
	CHECK(uml_nt_cowbreak_refs == 2);
	/* and the plan itself = the stomp: a bare PROTECT-W, no copy */
	CHECK(plan.n_ops == 1 &&
	      plan.ops[0].op == UML_NT_FOP_PROTECT &&
	      plan.ops[0].prot == UML_NT_PAGE_READWRITE);
}

/* M3.7: first-gap placement (mmap without a hint) + brk bookkeeping
 * fields. VMAs are 1 run each, backed by REALLY allocated runs (the
 * refcount layer rejects refs of unused runs — clone's span_ref). */
static void test_find_free(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm mm;
	long long r0, r1, r2;

	CHECK(uml_nt_phys_init(&ph, MOCK_BASE + 16 * RUN) == 0);
	r0 = uml_nt_phys_alloc(&ph);
	r1 = uml_nt_phys_alloc(&ph);
	r2 = uml_nt_phys_alloc(&ph);
	CHECK(r0 >= 0 && r1 >= 0 && r2 >= 0);

	uml_nt_mm_init(&mm);
	CHECK(mm.heap_start == 0 && mm.heap_end == 0 && mm.brk == 0);
	/* empty mm: the whole span is one gap */
	CHECK(uml_nt_vma_find_free(&mm, 3 * RUN, RAM, RAM + 16 * RUN)
	      == RAM);
	/* one VMA at [RAM, +1 run): the gap AFTER it */
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + RUN, r0,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_vma_find_free(&mm, 2 * RUN, RAM, RAM + 16 * RUN)
	      == RAM + RUN);
	/* exactly fills the tail gap */
	CHECK(uml_nt_vma_find_free(&mm, 15 * RUN, RAM, RAM + 16 * RUN)
	      == RAM + RUN);
	/* one run more than the tail = 0 (nothing fits) */
	CHECK(uml_nt_vma_find_free(&mm, 16 * RUN, RAM, RAM + 16 * RUN)
	      == 0);
	/* second VMA far above: still fits in the tail, first-gap */
	CHECK(uml_nt_vma_add(&mm, RAM + 8 * RUN, RAM + 9 * RUN, r1,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_vma_find_free(&mm, 3 * RUN, RAM, RAM + 16 * RUN)
	      == RAM + RUN);
	/* bottom-up: first gap wins even when a smaller one exists */
	CHECK(uml_nt_vma_add(&mm, RAM + RUN, RAM + 2 * RUN, r2,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_vma_find_free(&mm, 2 * RUN, RAM, RAM + 16 * RUN)
	      == RAM + 2 * RUN);
	/* the 6-run hole [RAM+2, RAM+8) fits 6, not 7 */
	CHECK(uml_nt_vma_find_free(&mm, 6 * RUN, RAM, RAM + 16 * RUN)
	      == RAM + 2 * RUN);
	CHECK(uml_nt_vma_find_free(&mm, 7 * RUN, RAM, RAM + 16 * RUN)
	      == RAM + 9 * RUN);
	/* heap bookkeeping survives clone (child brk == parent brk) */
	{
		struct uml_nt_mm child;

		mm.heap_start = RAM + 12 * RUN;
		mm.heap_end = RAM + 13 * RUN;
		mm.brk = RAM + 12 * RUN + 0x100;
		CHECK(uml_nt_mm_clone(&child, &mm, &ph, 0) == 0);
		CHECK(child.heap_start == mm.heap_start);
		CHECK(child.heap_end == mm.heap_end);
		CHECK(child.brk == mm.brk);
		uml_nt_mm_drop(&child, &ph);
	}
}

/* M3.8 review regression: the munmap unref set must be each VMA's
 * OWN span, deduped per physical run — looping len/RUN from every
 * selected VMA's run_off unrefs unrelated backing (refcount
 * underflow → premature free). */
static void test_span_runs(void)
{
	struct uml_nt_mm mm;
	unsigned long long runs[UML_NT_VMA_MAX];
	int n;

	uml_nt_mm_init(&mm);
	/* VMA1: multi-run [RAM, +2R) on r0/r0+R; VMA2: [RAM+2R, +1R)
	 * on r2; VMA3: [RAM+3R, +1R) SHARES r2 (adjacent, same run);
	 * VMA4: [RAM+8R, +1R) on r3 — outside the probed range. */
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + 2 * RUN, 0x100000,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_vma_add(&mm, RAM + 2 * RUN, RAM + 3 * RUN, 0x300000,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_vma_add(&mm, RAM + 3 * RUN, RAM + 4 * RUN, 0x300000,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_vma_add(&mm, RAM + 8 * RUN, RAM + 9 * RUN, 0x500000,
			     UML_NT_PAGE_READWRITE, 0) == 0);

	/* whole 4-run range: VMA1's span (2 runs) + r2 (shared by
	 * VMA2+VMA3, counted ONCE) = 3 physical runs, never the
	 * neighbour run 0x500000 and never a duplicate 0x300000 */
	n = uml_nt_vma_span_runs(&mm, RAM, RAM + 4 * RUN, runs,
				 UML_NT_VMA_MAX);
	CHECK(n == 3);
	CHECK(runs[0] == 0x100000);
	CHECK(runs[1] == 0x100000 + RUN);
	CHECK(runs[2] == 0x300000);

	/* single middle VMA (shared run) → just r2 */
	n = uml_nt_vma_span_runs(&mm, RAM + 2 * RUN, RAM + 3 * RUN, runs,
				 UML_NT_VMA_MAX);
	CHECK(n == 1 && runs[0] == 0x300000);

	/* nothing intersecting → 0 */
	n = uml_nt_vma_span_runs(&mm, RAM + 4 * RUN, RAM + 6 * RUN, runs,
				 UML_NT_VMA_MAX);
	CHECK(n == 0);

	/* disjoint VMA contributes nothing even when the range ends
	 * flush against it */
	n = uml_nt_vma_span_runs(&mm, RAM, RAM + 2 * RUN, runs,
				 UML_NT_VMA_MAX);
	CHECK(n == 2 && runs[0] == 0x100000 && runs[1] == 0x100000 + RUN);

	/* overflow = -1 (tiny out buffer) */
	n = uml_nt_vma_span_runs(&mm, RAM, RAM + 4 * RUN, runs, 2);
	CHECK(n == -1);
}

/* M3.8 S4c3: MAP_FIXED replace semantics — the stub releases one
 * whole view per UNMAP op, so "replace the range" is only legal
 * when every intersecting VMA lies fully inside it. A flank piece
 * (head/tail cut, container VMA) must refuse loud. */
static void test_span_fits(void)
{
	struct uml_nt_mm mm;

	uml_nt_mm_init(&mm);
	/* empty mm: MAP_FIXED on free space fits */
	CHECK(uml_nt_vma_span_fits(&mm, RAM, RAM + 2 * RUN) == 0);
	CHECK(uml_nt_vma_add(&mm, RAM + 2 * RUN, RAM + 4 * RUN, 0x100000,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	/* the VMA is fully inside the probed range: replace ok */
	CHECK(uml_nt_vma_span_fits(&mm, RAM, RAM + 4 * RUN) == 0);
	/* exact match: ok */
	CHECK(uml_nt_vma_span_fits(&mm, RAM + 2 * RUN, RAM + 4 * RUN)
	      == 0);
	/* disjoint: ok */
	CHECK(uml_nt_vma_span_fits(&mm, RAM + 5 * RUN, RAM + 6 * RUN)
	      == 0);
	/* straddles the START (head cut): refuse */
	CHECK(uml_nt_vma_span_fits(&mm, RAM + 3 * RUN, RAM + 5 * RUN)
	      == -1);
	/* straddles the END (tail cut): refuse */
	CHECK(uml_nt_vma_span_fits(&mm, RAM + 1 * RUN, RAM + 3 * RUN)
	      == -1);
	/* container VMA (range strictly inside it): refuse */
	CHECK(uml_nt_vma_span_fits(&mm, RAM + 2 * RUN + 4,
				   RAM + 4 * RUN - 4) == -1);
}

/* M5.4 c2: the file-backed mmap target decision — FRESH (no VMA in
 * the run-rounded span), INSIDE (whole request in ONE VMA), MIXED
 * (flank overlap — no loader we serve needs it; refuse loud). */
static void test_map_kind(void)
{
	struct uml_nt_mm mm;
	struct uml_nt_vma *v;

	uml_nt_mm_init(&mm);
	CHECK(uml_nt_vma_add(&mm, RAM + RUN, RAM + 3 * RUN, 0x100000,
			     UML_NT_PAGE_EXECUTE_READWRITE,
			     UML_NT_VMA_FILE) == 0);
	/* far away: fresh */
	CHECK(uml_nt_vma_map_kind(&mm, RAM + 6 * RUN, RAM + 7 * RUN, &v)
	      == 0);
	/* 4K-aligned sub-range strictly inside: INSIDE, reports the
	 * VMA (the refill walks its runs) */
	CHECK(uml_nt_vma_map_kind(&mm, RAM + RUN + 0x1000,
				  RAM + 2 * RUN + 0x1000, &v) == 1);
	CHECK(v == uml_nt_vma_find(&mm, RAM + RUN));
	/* exact VMA bounds: INSIDE too */
	CHECK(uml_nt_vma_map_kind(&mm, RAM + RUN, RAM + 3 * RUN, &v)
	      == 1);
	/* head flank (the run-rounded span reaches below the VMA
	 * start): MIXED */
	CHECK(uml_nt_vma_map_kind(&mm, RAM + RUN - 0x1000,
				  RAM + 2 * RUN, &v) == -1);
	/* tail flank: MIXED */
	CHECK(uml_nt_vma_map_kind(&mm, RAM + 2 * RUN, RAM + 3 * RUN + 1,
				  &v) == -1);
	/* the 4K request sits in free space but its RUN-ROUNDED fresh
	 * VMA would flank the neighbour's tail run: MIXED (the
	 * decision uses the run span, not the request) */
	CHECK(uml_nt_vma_map_kind(&mm, RAM + 3 * RUN - 0x1000,
				  RAM + 4 * RUN, &v) == -1);
	/* free again after the VMA's run-rounded end: fresh */
	CHECK(uml_nt_vma_map_kind(&mm, RAM + 4 * RUN, RAM + 5 * RUN, &v)
	      == 0);
}

/* M4 slice 5: sub-run PROT_NONE guards — add/hit/del semantics, fault
 * kill ('g', never auto-repair), clone/drop survival, and guard ops
 * in the INIT plan (the fork child re-arms its inherited guards). */
static void test_guard(void)
{
	struct uml_nt_mm mm;
	struct uml_nt_phys ph;
	struct uml_nt_fault_plan plan;
	const unsigned long long g0 = RAM + 0x3000;
	long long heap_off, stack_off;

	mock_reset();
	/* 32 runs: the VMAs below live at run indexes the ph covers;
	 * the runs themselves must be ALLOCATED through this ph (the
	 * ref layer refuses to share unallocated runs). */
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&mm);

	/* misaligned (4K floor) → refuse */
	CHECK(uml_nt_guard_add(&mm, g0 + 0x800, g0 + 0x1800) == -1);
	/* empty range → refuse */
	CHECK(uml_nt_guard_add(&mm, g0, g0) == -1);
	/* the musl shape: one page inside the heap run */
	CHECK(uml_nt_guard_add(&mm, g0, g0 + 0x1000) == 0);
	/* overlap → refuse */
	CHECK(uml_nt_guard_add(&mm, g0 + 0xc00, g0 + 0x1c00) == -1);
	/* disjoint adds ok */
	CHECK(uml_nt_guard_add(&mm, g0 + 0x1000, g0 + 0x2000) == 0);

	CHECK(uml_nt_guard_hit(&mm, g0) == 1);
	CHECK(uml_nt_guard_hit(&mm, g0 + 0xfff) == 1);
	CHECK(uml_nt_guard_hit(&mm, g0 + 0x1000) == 1);
	CHECK(uml_nt_guard_hit(&mm, g0 + 0x2000) == 0); /* beside them */
	CHECK(uml_nt_guard_hit(&mm, g0 - 1) == 0);

	/* fault inside a guard: kill 'g', no repair ops — ANY class */
	{
		heap_off = uml_nt_phys_alloc(&ph);
		CHECK(heap_off > 0);
		CHECK(uml_nt_vma_add(&mm, RAM, RAM + RUN,
				     (unsigned long long)heap_off,
				     UML_NT_PAGE_READWRITE, 0) == 0);
		CHECK(uml_nt_vma_find(&mm, g0) != NULL);
		CHECK(uml_nt_mm_fault(&mm, &ph, g0 + 0x40,
				      UML_NT_FAULT_WRITE, &plan) < 0);
		CHECK(plan.kill == 1 && plan.kill_why == 'g');
		CHECK(plan.n_ops == 0);
		CHECK(uml_nt_mm_fault(&mm, &ph, g0 + 0x40,
				      UML_NT_FAULT_READ, &plan) < 0);
		CHECK(plan.kill == 1 && plan.kill_why == 'g');
	}
	/* mprotect RW over ONE guard: it dies (the change wins) */
	CHECK(uml_nt_guard_del_range(&mm, g0, g0 + 0x1000) == 1);
	CHECK(uml_nt_guard_hit(&mm, g0) == 0);
	CHECK(uml_nt_guard_hit(&mm, g0 + 0x1000) == 1);

	/* mmap-replace over the survivor (partial overlap kills too —
	 * an unrecorded NOACCESS region would mis-fault later) */
	CHECK(uml_nt_guard_del_range(&mm, g0 + 0xc00, g0 + 0x1c00) == 1);
	CHECK(uml_nt_guard_hit(&mm, g0 + 0x1000) == 0);

	/* INIT plan: guards emit NOACCESS protects after the maps */
	{
		int i, nmaps;

		stack_off = uml_nt_phys_alloc(&ph);
		CHECK(stack_off > 0);
		CHECK(uml_nt_vma_add(&mm, RAM + 4 * RUN, RAM + 5 * RUN,
				     (unsigned long long)stack_off,
				     UML_NT_PAGE_READWRITE, 0) == 0);
		uml_nt_guard_del_range(&mm, RAM, RAM + 8 * RUN);
		CHECK(uml_nt_guard_add(&mm, g0, g0 + 0x1000) == 0);
		CHECK(uml_nt_mm_init_plan(&mm, &ph, &plan) == 0);
		CHECK(plan.kill == 0 && plan.n_ops == 3);
		nmaps = 0;
		for (i = 0; i < plan.n_ops; i++)
			if (plan.ops[i].op == UML_NT_FOP_MAP)
				nmaps++;
		CHECK(nmaps == 2); /* heap + stack */
		CHECK(plan.ops[2].op == UML_NT_FOP_PROTECT &&
		      plan.ops[2].prot == UML_NT_PAGE_NOACCESS &&
		      plan.ops[2].va == g0 &&
		      plan.ops[2].len == 0x1000);
	}

	/* fork survival: clone copies the guard (the child's stack VMA
	 * eager-copies like a real fork; the heap COWs and the guard
	 * state rides along) */
	{
		struct uml_nt_mm child;

		uml_nt_mm_init(&child);
		CHECK(uml_nt_mm_clone(&child, &mm, &ph,
				      RAM + 5 * RUN) == 0);
		CHECK(child.nguard == 1 &&
		      child.guard[0].start == g0);
		uml_nt_mm_drop(&child, &ph);
		CHECK(child.nguard == 0);
		/* the parent's guards survive the child's drop */
		CHECK(mm.nguard == 1);
	}

	/* table full → -1 */
	{
		int i;

		uml_nt_mm_init(&mm);
		for (i = 0; i < UML_NT_GUARD_MAX; i++)
			CHECK(uml_nt_guard_add(&mm,
			       RAM + 0x1000ull * (unsigned long long)i,
			       RAM + 0x1000ull * (unsigned long long)i +
			       0x1000) == 0);
		CHECK(uml_nt_guard_add(&mm,
		       RAM + 0x1000ull * UML_NT_GUARD_MAX,
		       RAM + 0x1000ull * UML_NT_GUARD_MAX + 0x1000) == -1);
	}
}

/* map 049 item 2: a fault on a STOLEN run (live VMA, refs==0) kills
 * 'z' — every repair would read/write foreign bytes. */
static void test_fault_stolen(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm mm;
	struct uml_nt_fault_plan plan;
	unsigned long long run;

	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&mm);
	run = uml_nt_phys_alloc(&ph);
	CHECK(run == MOCK_BASE); /* the mock never hands the head */
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + RUN, run,
			     UML_NT_PAGE_READWRITE, 0) == 0);

	CHECK(uml_nt_phys_unref(&ph, (long long)run) == 0); /* the theft */
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0x1234, UML_NT_FAULT_WRITE,
			      &plan) < 0);
	CHECK(plan.kill == 1 && plan.kill_why == 'z');
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + 0x1234, UML_NT_FAULT_READ,
			      &plan) < 0);
	CHECK(plan.kill == 1 && plan.kill_why == 'z');

	/* the INIT plan refuses to map the stolen VMA (why='z') */
	CHECK(uml_nt_mm_init_plan(&mm, &ph, &plan) == -1);
	CHECK(plan.kill_why == 'z');
}

/* c00000fd fix (archive 065): the VEH dispatch window re-assert —
 * [rsp - GROW_AHEAD, rsp-page-end) clamped into the writable VMA
 * holding rsp-1, guards excluded, EFFECTIVE prot (COW-shared stays
 * read-only), stolen (refs==0) refused. */
static void test_stack_window(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm mm;
	struct uml_nt_fault_op win[8];
	unsigned long long run;

	/* deep rsp near the BOTTOM of a 1-run stack VMA: one merged
	 * RW op, the window clamped at the VMA start */
	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&mm);
	run = uml_nt_phys_alloc(&ph);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + RUN, run,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_stack_window_plan(&mm, &ph, RAM + 0x3028,
				       win, 8) == 1);
	CHECK(win[0].op == UML_NT_FOP_PROTECT);
	CHECK(win[0].prot == UML_NT_PAGE_READWRITE);
	CHECK(win[0].va == RAM);
	CHECK(win[0].va + win[0].len == RAM + 0x4000);

	/* mid-stack rsp: full 5-page window [rsp-16K, rsp-page-end) */
	CHECK(uml_nt_stack_window_plan(&mm, &ph, RAM + 0x6028,
				       win, 8) == 1);
	CHECK(win[0].va == RAM + 0x2000);
	CHECK(win[0].va + win[0].len == RAM + 0x7000);

	/* rsp at the very top byte: the page holding rsp-1 is the
	 * window's top page */
	CHECK(uml_nt_stack_window_plan(&mm, &ph, RAM + RUN,
				       win, 8) == 1);
	CHECK(win[0].va == RAM + RUN - 0x4000);
	CHECK(win[0].va + win[0].len == RAM + RUN);

	/* a guard inside the window splits it and keeps its NOACCESS
	 * range untouched (prot semantics = the fault truth) */
	CHECK(uml_nt_guard_add(&mm, RAM + 0x4000, RAM + 0x5000) == 0);
	CHECK(uml_nt_stack_window_plan(&mm, &ph, RAM + 0x6028,
				       win, 8) == 2);
	CHECK(win[0].va == RAM + 0x2000 && win[0].len == 0x2000);
	CHECK(win[0].prot == UML_NT_PAGE_READWRITE);
	CHECK(win[1].va == RAM + 0x5000 && win[1].len == 0x2000);
	CHECK(win[1].prot == UML_NT_PAGE_READWRITE);
	CHECK(uml_nt_guard_del_range(&mm, RAM + 0x4000, RAM + 0x5000) == 1);

	/* COW-shared run: the assertion carries the EFFECTIVE
	 * (read-only) prot — re-asserting RW would break fork sharing */
	CHECK(uml_nt_phys_ref(&ph, run) == 2);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + RUN, run,
			     UML_NT_PAGE_READWRITE, UML_NT_VMA_COW) == -1);
	{
		/* rebuild the mm with the COW flag (the add above
		 * rejected the overlap) */
		struct uml_nt_mm mm2;

		uml_nt_mm_init(&mm2);
		CHECK(uml_nt_vma_add(&mm2, RAM, RAM + RUN, run,
				     UML_NT_PAGE_READWRITE,
				     UML_NT_VMA_COW) == 0);
		CHECK(uml_nt_stack_window_plan(&mm2, &ph, RAM + 0x6028,
					       win, 8) == 1);
		CHECK(win[0].prot == UML_NT_PAGE_READONLY);
	}

	/* no writable VMA at rsp: nothing to assert */
	{
		struct uml_nt_mm mm3;

		uml_nt_mm_init(&mm3);
		CHECK(uml_nt_stack_window_plan(&mm3, &ph, RAM + 0x6028,
					       win, 8) == 0);
	}

	/* read-only VMA at rsp: nothing to assert (not a stack) */
	{
		struct uml_nt_mm mm4;

		uml_nt_mm_init(&mm4);
		CHECK(uml_nt_vma_add(&mm4, RAM, RAM + RUN, run,
				     UML_NT_PAGE_READONLY, 0) == 0);
		CHECK(uml_nt_stack_window_plan(&mm4, &ph, RAM + 0x6028,
					       win, 8) == 0);
	}

	/* stolen window run (refs==0): refused loud (-1) */
	CHECK(uml_nt_phys_unref(&ph, run) == 1);
	CHECK(uml_nt_phys_unref(&ph, run) == 0);
	CHECK(uml_nt_stack_window_plan(&mm, &ph, RAM + 0x6028,
				       win, 8) == -1);

	/* segment overflow: max_ops smaller than the guard-split
	 * segment count → -2 (the caller skips, never truncates) */
	{
		struct uml_nt_mm mm5;

		uml_nt_mm_init(&mm5);
		mock_reset();
		CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
		run = uml_nt_phys_alloc(&ph);
		CHECK(uml_nt_vma_add(&mm5, RAM, RAM + RUN, run,
				     UML_NT_PAGE_READWRITE, 0) == 0);
		CHECK(uml_nt_guard_add(&mm5, RAM + 0x2000, RAM + 0x3000) == 0);
		CHECK(uml_nt_guard_add(&mm5, RAM + 0x4000, RAM + 0x5000) == 0);
		CHECK(uml_nt_guard_add(&mm5, RAM + 0x6000, RAM + 0x7000) == 0);
		/* window [0x4000,0x9000): pages 0x4000(g) 0x5000(f)
		 * 0x6000(g) 0x7000(f) 0x8000(f) → segments
		 * [0x5000,0x6000) + [0x7000,0x9000) = 2 ops */
		CHECK(uml_nt_stack_window_plan(&mm5, &ph, RAM + 0x8028,
					       win, 1) == -2);
		/* and the full answer with a big-enough budget */
		CHECK(uml_nt_stack_window_plan(&mm5, &ph, RAM + 0x8028,
					       win, 8) == 2);
		CHECK(win[0].va == RAM + 0x5000 && win[0].len == 0x1000);
		CHECK(win[1].va == RAM + 0x7000 && win[1].len == 0x2000);
	}
}

/* Shelley-mandated (answer to 093+094, D23 (a)): the parent writes
 * its heap IMMEDIATELY after the clone retval — before ANY round.
 * The clone flagged the parent's view COW (vma.c mm_clone: "upstream
 * fork marks BOTH pte tables read-only"), so the write must take the
 * COW path (a private copy + the RO split pieces), NEVER the
 * private-page restore-W over the shared run (the stomp = the
 * heap-trasher, cowwatch 37014552047/37017936382/37021184517/
 * 37025633434). */
static void test_fork_cow_parent_write(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm parent, child;
	struct uml_nt_fault_plan plan;
	long long r0;

	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&parent);
	r0 = uml_nt_phys_alloc_span(&ph, 2); /* the heap = 2 runs */
	CHECK(r0 >= 0);
	/* the parent's heap: [RAM, RAM+2RUN) W, not COW yet (a fresh
	 * brk grow) */
	CHECK(uml_nt_vma_add(&parent, RAM, RAM + 2 * RUN, r0,
			     UML_NT_PAGE_READWRITE, 0) == 0);

	CHECK(uml_nt_mm_clone(&child, &parent, &ph, 0) == 0);
	CHECK(uml_nt_phys_refs(&ph, r0) == 2);
	CHECK(parent.vma[0].flags & UML_NT_VMA_COW);
	CHECK(child.vma[0].flags & UML_NT_VMA_COW);

	/* THE PARENT WRITES ITS HEAP IMMEDIATELY (no round in
	 * between): the fault must COW-copy, never restore-W over
	 * the shared run. */
	uml_nt_cowbreak_faults = 0;
	CHECK(uml_nt_mm_fault(&parent, &ph, RAM + RUN + 0x800,
			      UML_NT_FAULT_WRITE, &plan) == 0);
	CHECK(!plan.kill);
	CHECK(uml_nt_cowbreak_faults == 0);
	CHECK(plan.copy_src_off == (unsigned long long)r0 + RUN);
	CHECK(plan.copy_dst_off != 0);
	CHECK(uml_nt_phys_refs(&ph, r0 + RUN) == 1);
}

/* WRITER-HUNT (M5.6a): the bulk-fill boundary guard — every run
 * covering [off, off+len) must be live AND owned by the first run's
 * span (a fill spilling into the neighbor block / a dead run is the
 * direct-write heap-trasher class, refused before the write). */
static void test_phys_block_check(void)
{
	struct uml_nt_phys p;
	unsigned long long s, b;

	mock_reset();
	CHECK(uml_nt_phys_init(&p, 32 * RUN) == 0);

	/* 3-run span (mock block = 4 runs: run 3 is padding). */
	s = uml_nt_phys_alloc_span(&p, 3);
	CHECK(s == MOCK_BASE);

	/* in-span: whole span, unaligned mid-run window, tail-only */
	CHECK(uml_nt_phys_block_check(&p, (long long)s, 3 * RUN) == 0);
	CHECK(uml_nt_phys_block_check(&p, (long long)s + 0x10, RUN) == 0);
	CHECK(uml_nt_phys_block_check(&p, (long long)s + 2 * RUN - 8,
				      16) == 0);
	/* zero length is vacuously fine */
	CHECK(uml_nt_phys_block_check(&p, (long long)s, 0) == 0);

	/* out of bounds / dead runs */
	CHECK(uml_nt_phys_block_check(&p, -1, RUN) == -1);
	CHECK(uml_nt_phys_block_check(&p, 0, RUN) == -1); /* head unalloc */
	CHECK(uml_nt_phys_block_check(&p, (long long)s + 3 * RUN,
				      RUN) == -1); /* padding run */
	CHECK(uml_nt_phys_block_check(&p, (long long)s,
				      4 * RUN) == -1); /* into padding */
	CHECK(uml_nt_phys_block_check(&p, (long long)s,
				      32 * RUN) == -1); /* past table */

	/* adjacent span: a fill crossing the span boundary into the
	 * neighbor's LIVE run is refused (the spill catch) */
	b = uml_nt_phys_alloc_span(&p, 1);
	CHECK(b == s + 4 * RUN); /* mock: block padding run 3 held */
	CHECK(uml_nt_phys_block_check(&p, (long long)b, RUN) == 0);
	CHECK(uml_nt_phys_block_check(&p, (long long)s + 2 * RUN,
				      2 * RUN) == -1);
	CHECK(uml_nt_phys_block_check(&p, (long long)b - 8,
				      16) == -1); /* spill from b back */

	/* COW-piece shape: the middle run drops (refs 0), the block
	 * lives on runs 0/2 — a fill over the dead piece refused, the
	 * live tail alone still checks */
	CHECK(uml_nt_phys_unref(&p, (long long)s + RUN) == 0);
	CHECK(uml_nt_phys_block_check(&p, (long long)s,
				      2 * RUN) == -1);
	CHECK(uml_nt_phys_block_check(&p, (long long)s + 2 * RUN,
				      RUN) == 0);

	/* fully-dropped span is dead everywhere */
	CHECK(uml_nt_phys_unref(&p, (long long)s) == 0);
	CHECK(uml_nt_phys_unref(&p, (long long)s + 2 * RUN) == 0);
	CHECK(uml_nt_phys_block_check(&p, (long long)s, RUN) == -1);
}

/* WRITER-HUNT (M5.6a): the drop audit names cross-VMA run aliases —
 * two VMAs of one mm claiming overlapping runs (the double-claim /
 * refs under-count class: mm_drop's unref walk would free the run
 * out from under the survivor VMA). */
static void test_drop_audit(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm mm;
	unsigned long long r0, r1;

	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 64 * RUN) == 0);
	uml_nt_mm_init(&mm);
	CHECK(uml_nt_mm_drop_audit(&mm) == 0);

	r0 = uml_nt_phys_alloc(&ph);
	r1 = uml_nt_phys_alloc(&ph);
	r1 = uml_nt_phys_alloc(&ph); /* 2 runs beyond r0: the mock
				      * hands adjacent runs, and vma[0]
				      * below spans [r0, r0+2*RUN) — a
				      * VMA on r1 would be a REAL alias */
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + 2 * RUN, r0,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_mm_drop_audit(&mm) == 0);

	/* disjoint second VMA: clean */
	CHECK(uml_nt_vma_add(&mm, RAM + 4 * RUN, RAM + 5 * RUN, r1,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_mm_drop_audit(&mm) == 0);

	/* aliased second VMA (stale fork view on the same run block):
	 * the audit names BOTH members of the alias pair */
	CHECK(uml_nt_vma_add(&mm, RAM + 6 * RUN, RAM + 7 * RUN, r0,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_mm_drop_audit(&mm) == 2);
}

/* D25 (Shelley 2026-10-03, đáp to-shelley 134): the fork-storm —
 * 1000 re-home/share/drop rounds over 4 conns under the D22 serve
 * discipline (settle every round). Invariant under test: after EVERY
 * handout, the fresh span crosses NO live claim (the unit-level form
 * of the writer-2 pool alias the [alloc-alias] probe named
 * "kernel-side unseen path"), every drop is balanced (no theft), and
 * the park ring never spills. */
#define STORM_CONNS 4
#define STORM_ROUNDS 1000

static void test_fork_storm(void)
{
	struct uml_nt_phys ph;
	unsigned long long lo[STORM_CONNS], hi[STORM_CONNS];
	unsigned int seed = 0x3940;
	int round, i;

	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 64 * RUN) == 0);
	for (i = 0; i < STORM_CONNS; i++) {
		lo[i] = 1; /* hi < lo = no live claim */
		hi[i] = 0;
	}

	for (round = 0; round < STORM_ROUNDS; round++) {
		int c = (int)(seed % STORM_CONNS);
		int op = (int)((seed >> 8) % 4);
		const void *tag = (const void *)(long)(c + 1);
		unsigned long long q, s;
		int n;

		seed = seed * 1664525u + 1013904223u;
		if (op == 0) {
			/* re-home: drop own piece, hand a fresh one */
			if (hi[c] >= lo[c]) {
				for (q = lo[c]; q < hi[c]; q += RUN)
					CHECK(uml_nt_phys_unref_for(
						&ph, (long long)q,
						tag) >= 0);
				hi[c] = 0;
			}
			n = 1 + (int)((seed >> 12) % 3);
			s = uml_nt_phys_alloc_span(&ph, n);
			if (s < 0) {
				/* exhausted: legal ENOMEM, force churn
				 * by dropping every claim */
				for (i = 0; i < STORM_CONNS; i++) {
					const void *tg =
						(const void *)(long)(i + 1);

					for (q = lo[i]; q < hi[i]; q += RUN)
						CHECK(uml_nt_phys_unref_for(
							&ph, (long long)q,
							tg) >= 0);
					hi[i] = 0;
				}
				continue;
			}
			/* D25 assert: the handout crosses NO live claim */
			for (i = 0; i < STORM_CONNS; i++)
				if (hi[i] >= lo[i])
					CHECK(s + (long long)n * RUN <=
						      lo[i] ||
					      s >= hi[i]);
			lo[c] = s;
			hi[c] = s + (unsigned long long)n * RUN;
		} else if (op == 1 && hi[c] >= lo[c]) {
			/* fork: the child shares the parent's piece,
			 * one ref PER RUN of the span */
			int c2 = (c + 1 + (int)((seed >> 6) %
						(STORM_CONNS - 1))) %
				 STORM_CONNS;

			for (q = lo[c]; q < hi[c]; q += RUN)
				CHECK(uml_nt_phys_ref(&ph,
						      (long long)q) > 0);
			lo[c2] = lo[c];
			hi[c2] = hi[c];
		} else if (op == 2 && hi[c] >= lo[c]) {
			/* drop the conn's own claim */
			for (q = lo[c]; q < hi[c]; q += RUN)
				CHECK(uml_nt_phys_unref_for(
					&ph, (long long)q, tag) >= 0);
			hi[c] = 0;
		}
		/* the serve-round discipline: every conn settles each
		 * round (a new request proves its plan ops applied) */
		for (i = 0; i < STORM_CONNS; i++)
			uml_nt_phys_settle(&ph,
					   (const void *)(long)(i + 1));
		CHECK(uml_nt_phys_parked(&ph) <= UML_NT_PHYS_PARK_MAX);
	}
}

/* ---- M5.6a root-cause fix: the table<->view swap window ----
 * The pure protocol core the conn layer enforces: reserve capacity
 * BEFORE the table moves (a dropped view op strands the view on a
 * run the table no longer owns), enumerate the COMPLETE munmap
 * view-release set (one UNMAP per removed VMA), and refuse a MAP
 * op whose backing the table no longer claims. */
static void test_swap_window(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm mm;
	struct uml_nt_fault_plan plan;
	struct uml_nt_fault_op ops[UML_NT_VMA_MAX];
	unsigned long long r0, r1, r2;
	unsigned long long n1, n2;
	int n, i;

	/* --- reserve: all-or-nothing capacity --- */
	memset(&plan, 0, sizeof(plan));
	CHECK(uml_nt_fault_plan_reserve(&plan, 0) == 0);
	CHECK(uml_nt_fault_plan_reserve(&plan, UML_NT_FAULT_MAX_OPS) ==
	      0); /* exact fit */
	plan.n_ops = 1;
	CHECK(uml_nt_fault_plan_reserve(&plan,
					UML_NT_FAULT_MAX_OPS) == -1);
	plan.n_ops = UML_NT_FAULT_MAX_OPS - 2;
	CHECK(uml_nt_fault_plan_reserve(&plan, 2) == 0);
	CHECK(uml_nt_fault_plan_reserve(&plan, 3) == -1);
	CHECK(uml_nt_fault_plan_reserve(&plan, -1) == -1);
	CHECK(uml_nt_fault_plan_reserve((void *)0, 1) == -1);

	/* --- munmap geometry: one UNMAP per removed whole VMA --- */
	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 64 * RUN) == 0);
	uml_nt_mm_init(&mm);
	r0 = uml_nt_phys_alloc_span(&ph, 1);
	r1 = uml_nt_phys_alloc_span(&ph, 1);
	r2 = uml_nt_phys_alloc_span(&ph, 1);
	CHECK((long long)r0 >= 0 && (long long)r1 >= 0 &&
	      (long long)r2 >= 0);
	CHECK(uml_nt_vma_add_gen(&mm, RAM, RAM + RUN, r0,
				 UML_NT_PAGE_READWRITE, 0, 1) == 0);
	CHECK(uml_nt_vma_add_gen(&mm, RAM + RUN, RAM + 2 * RUN, r1,
				 UML_NT_PAGE_READWRITE, 0, 1) == 0);
	CHECK(uml_nt_vma_add_gen(&mm, RAM + 2 * RUN, RAM + 3 * RUN, r2,
				 UML_NT_PAGE_READWRITE, 0, 1) == 0);
	/* THE regression: a multi-VMA munmap must release EVERY view
	 * (the one-op shape stranded views 2..N over recycled runs) */
	n = uml_nt_fault_munmap_views(&mm, RAM, RAM + 3 * RUN, ops,
				      UML_NT_VMA_MAX);
	CHECK(n == 3);
	CHECK(ops[0].op == UML_NT_FOP_UNMAP && ops[0].va == RAM &&
	      ops[0].len == RUN);
	CHECK(ops[1].op == UML_NT_FOP_UNMAP &&
	      ops[1].va == RAM + RUN && ops[1].len == RUN);
	CHECK(ops[2].op == UML_NT_FOP_UNMAP &&
	      ops[2].va == RAM + 2 * RUN && ops[2].len == RUN);
	/* subrange: only the middle VMA */
	n = uml_nt_fault_munmap_views(&mm, RAM + RUN, RAM + 2 * RUN,
				      ops, UML_NT_VMA_MAX);
	CHECK(n == 1 && ops[0].va == RAM + RUN);
	/* disjoint: nothing to release */
	n = uml_nt_fault_munmap_views(&mm, RAM + 9 * RUN,
				      RAM + 10 * RUN, ops,
				      UML_NT_VMA_MAX);
	CHECK(n == 0);
	/* straddler: whole views only */
	n = uml_nt_fault_munmap_views(&mm, RAM + RUN / 2,
				      RAM + 2 * RUN, ops, UML_NT_VMA_MAX);
	CHECK(n == -2);
	/* overflow */
	n = uml_nt_fault_munmap_views(&mm, RAM, RAM + 3 * RUN, ops, 2);
	CHECK(n == -1);

	/* --- apply-time guard: a MAP op must match the table --- */
	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&mm);
	r0 = uml_nt_phys_alloc_span(&ph, 1);
	CHECK(uml_nt_vma_add_gen(&mm, RAM, RAM + RUN, r0,
				 UML_NT_PAGE_READWRITE, 0, 1) == 0);
	memset(&plan, 0, sizeof(plan));
	plan.ops[0].op = UML_NT_FOP_MAP;
	plan.ops[0].prot = UML_NT_PAGE_READWRITE;
	plan.ops[0].va = RAM;
	plan.ops[0].len = RUN;
	plan.ops[0].off = r0;
	plan.n_ops = 1;
	/* the fresh op: backed by its own table */
	CHECK(uml_nt_fault_op_backed(&plan.ops[0], &mm) == 1);
	/* PROTECT/UNMAP carry no backing claim */
	plan.ops[0].op = UML_NT_FOP_PROTECT;
	CHECK(uml_nt_fault_op_backed(&plan.ops[0], &mm) == 1);
	plan.ops[0].op = UML_NT_FOP_UNMAP;
	CHECK(uml_nt_fault_op_backed(&plan.ops[0], &mm) == 1);
	/* THE window: the table RE-HOMED (munmap dropped the VMA, a
	 * new one took its place on another run) — the stale queued
	 * op must be refused, never applied. The fresh span is
	 * allocated BEFORE the old run is released (re-home order),
	 * so the two offsets differ. */
	r1 = uml_nt_phys_alloc_span(&ph, 1);
	CHECK((long long)r1 >= 0 && r1 != r0);
	CHECK(uml_nt_vma_del(&mm, RAM, RAM + RUN) == 0);
	CHECK(uml_nt_phys_unref(&ph, (long long)r0) == 0);
	CHECK(uml_nt_vma_add_gen(&mm, RAM, RAM + RUN, r1,
				 UML_NT_PAGE_READWRITE, 0, 1) == 0);
	plan.ops[0].op = UML_NT_FOP_MAP;
	CHECK(uml_nt_fault_op_backed(&plan.ops[0], &mm) == 0);
	/* an op for a range the table dropped entirely */
	CHECK(uml_nt_vma_del(&mm, RAM, RAM + RUN) == 0);
	CHECK(uml_nt_fault_op_backed(&plan.ops[0], &mm) == 0);
	/* bad shapes */
	CHECK(uml_nt_fault_op_backed((void *)0, &mm) == 0);
	CHECK(uml_nt_fault_op_backed(&plan.ops[0], (void *)0) == 0);
	plan.ops[0].len = 0;
	CHECK(uml_nt_fault_op_backed(&plan.ops[0], &mm) == 0);

	/* --- the COW-split shape: every piece's own MAP validates --- */
	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 64 * RUN) == 0);
	uml_nt_mm_init(&mm);
	r0 = uml_nt_phys_alloc_span(&ph, 2);
	CHECK((long long)r0 >= 0);
	CHECK(uml_nt_phys_ref(&ph, (long long)r0) == 2);
	CHECK(uml_nt_phys_ref(&ph, (long long)(r0 + RUN)) == 2);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + 2 * RUN, r0,
			     UML_NT_PAGE_READWRITE, UML_NT_VMA_COW) == 0);
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + RUN + 0x8000,
			      UML_NT_FAULT_WRITE, &plan) == 0);
	CHECK(!plan.kill);
	for (i = 0; i < plan.n_ops; i++)
		if (plan.ops[i].op == UML_NT_FOP_MAP)
			CHECK(uml_nt_fault_op_backed(&plan.ops[i],
						     &mm) == 1);
	/* and the pre-split whole-range op is now refused (the exact
	 * in-flight window the fix closes) */
	{
		struct uml_nt_fault_op old;

		old.op = UML_NT_FOP_MAP;
		old.prot = UML_NT_PAGE_READWRITE;
		old.va = RAM;
		old.len = 2 * RUN;
		old.off = r0;
		CHECK(uml_nt_fault_op_backed(&old, &mm) == 0);
	}

	/* --- THE chained multi-run COW writeback (the scrutiny
	 * blocker on 6d3c932): a 16-byte writeback crossing the run
	 * boundary of a two-run shared VMA runs TWO cow fixups into
	 * ONE uaccess plan — the exact uml_nt_uacc_write_ptr op
	 * shape — so the FINAL table (both runs private) is already
	 * standing when op 0 streams. The intermediate shared-second
	 * MAP is NOT final-table-backed, and the old backed-only
	 * guard ACTION_KILL'd the syscall before the corrective
	 * UNMAP/MAP pair behind it applied. The protocol guard must
	 * allow the transition (superseded in-plan) with no false
	 * refusal — the guest sits parked until the plan drains. */
	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 64 * RUN) == 0);
	uml_nt_mm_init(&mm);
	memset(&plan, 0, sizeof(plan));
	r0 = uml_nt_phys_alloc_span(&ph, 2);
	CHECK((long long)r0 >= 0);
	CHECK(uml_nt_phys_ref(&ph, (long long)r0) == 2);
	CHECK(uml_nt_phys_ref(&ph, (long long)(r0 + RUN)) == 2);
	CHECK(uml_nt_vma_add(&mm, RAM, RAM + 2 * RUN, r0,
			     UML_NT_PAGE_READWRITE, UML_NT_VMA_COW) == 0);
	/* fixup 1 — the byte at the LAST page of run 1: the split
	 * re-homes run 1 private in the table, then write_ptr
	 * queues UNMAP(whole view), MAP(private first),
	 * MAP(shared second, read-only). */
	{
		struct uml_nt_vma *v = uml_nt_vma_find(&mm,
						       RAM + RUN - 1);

		CHECK(v != (struct uml_nt_vma *)0);
		n1 = (unsigned long long)uml_nt_phys_alloc(&ph);
		CHECK((long long)n1 >= 0);
		CHECK(uml_nt_vma_cow_split(&mm, &ph, v,
					   RAM + RUN - 0x1000, n1) == 0);
		CHECK(uml_nt_fault_plan_reserve(&plan, 3) == 0);
		plan.ops[plan.n_ops].op = UML_NT_FOP_UNMAP;
		plan.ops[plan.n_ops].prot = 0;
		plan.ops[plan.n_ops].va = RAM;
		plan.ops[plan.n_ops].len = 2 * RUN;
		plan.ops[plan.n_ops].off = 0;
		plan.n_ops++;
		plan.ops[plan.n_ops].op = UML_NT_FOP_MAP;
		plan.ops[plan.n_ops].prot = UML_NT_PAGE_READWRITE;
		plan.ops[plan.n_ops].va = RAM;
		plan.ops[plan.n_ops].len = RUN;
		plan.ops[plan.n_ops].off = n1;
		plan.n_ops++;
		plan.ops[plan.n_ops].op = UML_NT_FOP_MAP;
		plan.ops[plan.n_ops].prot = UML_NT_PAGE_READONLY;
		plan.ops[plan.n_ops].va = RAM + RUN;
		plan.ops[plan.n_ops].len = RUN;
		plan.ops[plan.n_ops].off = r0 + RUN;
		plan.n_ops++;
	}
	/* fixup 2 — the byte at the FIRST page of run 2 (the same
	 * writeback's second half): the post piece re-homes private,
	 * write_ptr queues UNMAP(second), MAP(private second). */
	{
		struct uml_nt_vma *v = uml_nt_vma_find(&mm, RAM + RUN);

		CHECK(v != (struct uml_nt_vma *)0);
		CHECK(v->start == RAM + RUN && v->end == RAM + 2 * RUN);
		n2 = (unsigned long long)uml_nt_phys_alloc(&ph);
		CHECK((long long)n2 >= 0);
		CHECK(uml_nt_vma_cow_split(&mm, &ph, v, RAM + RUN,
					   n2) == 0);
		CHECK(uml_nt_fault_plan_reserve(&plan, 2) == 0);
		plan.ops[plan.n_ops].op = UML_NT_FOP_UNMAP;
		plan.ops[plan.n_ops].prot = 0;
		plan.ops[plan.n_ops].va = RAM + RUN;
		plan.ops[plan.n_ops].len = RUN;
		plan.ops[plan.n_ops].off = 0;
		plan.n_ops++;
		plan.ops[plan.n_ops].op = UML_NT_FOP_MAP;
		plan.ops[plan.n_ops].prot = UML_NT_PAGE_READWRITE;
		plan.ops[plan.n_ops].va = RAM + RUN;
		plan.ops[plan.n_ops].len = RUN;
		plan.ops[plan.n_ops].off = n2;
		plan.n_ops++;
	}
	CHECK(plan.n_ops == 5);
	CHECK(plan.ops[0].op == UML_NT_FOP_UNMAP &&
	      plan.ops[0].va == RAM && plan.ops[0].len == 2 * RUN);
	CHECK(plan.ops[1].op == UML_NT_FOP_MAP &&
	      plan.ops[1].va == RAM && plan.ops[1].len == RUN);
	CHECK(plan.ops[2].op == UML_NT_FOP_MAP &&
	      plan.ops[2].va == RAM + RUN && plan.ops[2].len == RUN &&
	      plan.ops[2].off == r0 + RUN);
	CHECK(plan.ops[3].op == UML_NT_FOP_UNMAP &&
	      plan.ops[3].va == RAM + RUN);
	CHECK(plan.ops[4].op == UML_NT_FOP_MAP &&
	      plan.ops[4].va == RAM + RUN && plan.ops[4].len == RUN);
	/* the intermediate shared-second MAP is genuinely NOT
	 * final-table-backed (both runs went private) — this is the
	 * exact op the 6d3c932 backed-only guard refused */
	CHECK(uml_nt_fault_op_backed(&plan.ops[2], &mm) == 0);
	/* …but the plan itself releases that view before it
	 * completes: the corrective UNMAP at the same base sits
	 * behind it */
	CHECK(uml_nt_fault_op_superseded(&plan.ops[2], &plan) == 1);
	/* NO FALSE REFUSAL: every op of the chained writeback may
	 * issue */
	for (i = 0; i < plan.n_ops; i++)
		CHECK(uml_nt_fault_op_allowed(&plan.ops[i], &plan,
					       &mm) == 1);
	/* the final-backing invariant holds: every MAP whose view
	 * SURVIVES the plan (not superseded) is final-table-backed */
	for (i = 0; i < plan.n_ops; i++)
		if (plan.ops[i].op == UML_NT_FOP_MAP &&
		    !uml_nt_fault_op_superseded(&plan.ops[i], &plan))
			CHECK(uml_nt_fault_op_backed(&plan.ops[i],
						      &mm) == 1);

	/* --- the stale-op refusal SURVIVES the composed-plan
	 * protocol: a MAP the table re-homed under, with NO
	 * same-base release behind it in the plan, is still
	 * refused — the transition allowance is not a license for
	 * wrong-backed finals --- */
	r1 = uml_nt_phys_alloc_span(&ph, 1);
	CHECK((long long)r1 >= 0 && r1 != r0);
	CHECK(uml_nt_vma_del(&mm, RAM, RAM + RUN) == 0);
	CHECK(uml_nt_phys_unref(&ph, (long long)n1) == 0);
	CHECK(uml_nt_vma_add_gen(&mm, RAM, RAM + RUN, r1,
				 UML_NT_PAGE_READWRITE, 0, 1) == 0);
	memset(&plan, 0, sizeof(plan));
	/* the stale MAP: the pre-re-home private run the table no
	 * longer claims at [RAM, RAM+RUN) — a later UNMAP at a
	 * DIFFERENT base does not release its view */
	plan.ops[0].op = UML_NT_FOP_MAP;
	plan.ops[0].prot = UML_NT_PAGE_READWRITE;
	plan.ops[0].va = RAM;
	plan.ops[0].len = RUN;
	plan.ops[0].off = n1;
	plan.ops[1].op = UML_NT_FOP_UNMAP;
	plan.ops[1].prot = 0;
	plan.ops[1].va = RAM + RUN;
	plan.ops[1].len = RUN;
	plan.ops[1].off = 0;
	plan.n_ops = 2;
	CHECK(uml_nt_fault_op_backed(&plan.ops[0], &mm) == 0);
	CHECK(uml_nt_fault_op_superseded(&plan.ops[0], &plan) == 0);
	CHECK(uml_nt_fault_op_allowed(&plan.ops[0], &plan, &mm) == 0);
	/* an EARLIER same-base UNMAP released the PRE-plan view,
	 * not this MAP's — not superseded either */
	plan.ops[1] = plan.ops[0]; /* the stale MAP moves behind */
	plan.ops[0].op = UML_NT_FOP_UNMAP;
	plan.ops[0].prot = 0;
	plan.ops[0].va = RAM;
	plan.ops[0].len = RUN;
	plan.ops[0].off = 0;
	CHECK(uml_nt_fault_op_superseded(&plan.ops[1], &plan) == 0);
	CHECK(uml_nt_fault_op_allowed(&plan.ops[1], &plan, &mm) == 0);
	/* the transitional shape done RIGHT: the stale MAP carries
	 * its corrective UNMAP + fresh final behind it — allowed,
	 * and the surviving final is backed (no false refusal in
	 * either direction) */
	plan.ops[2].op = UML_NT_FOP_UNMAP;
	plan.ops[2].prot = 0;
	plan.ops[2].va = RAM;
	plan.ops[2].len = RUN;
	plan.ops[2].off = 0;
	plan.ops[3].op = UML_NT_FOP_MAP;
	plan.ops[3].prot = UML_NT_PAGE_READWRITE;
	plan.ops[3].va = RAM;
	plan.ops[3].len = RUN;
	plan.ops[3].off = r1;
	plan.n_ops = 4;
	CHECK(uml_nt_fault_op_superseded(&plan.ops[1], &plan) == 1);
	CHECK(uml_nt_fault_op_allowed(&plan.ops[1], &plan, &mm) == 1);
	CHECK(uml_nt_fault_op_superseded(&plan.ops[3], &plan) == 0);
	CHECK(uml_nt_fault_op_allowed(&plan.ops[3], &plan, &mm) == 1);
	/* PROTECT establishes no view: never superseded */
	plan.ops[2].op = UML_NT_FOP_PROTECT;
	CHECK(uml_nt_fault_op_superseded(&plan.ops[2], &plan) == 0);
	/* bad shapes */
	CHECK(uml_nt_fault_op_superseded((void *)0, &plan) == 0);
	CHECK(uml_nt_fault_op_superseded(&plan.ops[3],
					  (void *)0) == 0);
	CHECK(uml_nt_fault_op_allowed((void *)0, &plan, &mm) == 0);
	CHECK(uml_nt_fault_op_allowed(&plan.ops[3], &plan,
				       (void *)0) == 0);
}

/* K6 (M5.6a, feature cowcopy-race-class-fix, dl26 37539992560):
 * the per-view release-set completeness. UnmapViewOfFile releases
 * the ONE view at the given base — a re-homing plan's UNMAP-at-
 * range-start releases only the view whose base equals that start,
 * and any other issued view covering the re-homed range (a chained
 * COW split's piece view, a stale survivor) stays mapped over the
 * abandoned backing: pid 7484's own tcache_put pair (e->next,
 * e->key) landed in the abandoned source run 0x4090000 after the
 * fault-path COW copy moved the table to 0x11b0000 (dl26 verdict —
 * same stub, running=0 at all arms). The fix is by CLASS: the
 * issue-side view ledger + uml_nt_fault_augment_release_set give
 * every re-homing plan the COMPLETE per-view release set for the
 * range it re-homes, and the drain-side census refuses loudly when
 * anything survives. Host regression: a chained split over
 * multiple views with different bases — the release set must cover
 * ALL of them. */
static void test_release_set(void)
{
	struct uml_nt_fault_plan plan;
	struct uml_nt_view views[8];
	int nv = 0;

	memset(&plan, 0, sizeof(plan));
	memset(views, 0, sizeof(views));

	/* --- the view ledger: base-exact upsert --- */
	CHECK(uml_nt_view_track(views, &nv, 8, RAM, 4 * RUN, 0x100000,
				UML_NT_PAGE_READWRITE) == 0);
	CHECK(nv == 1);
	/* re-track at the same base = update, not append */
	CHECK(uml_nt_view_track(views, &nv, 8, RAM, 4 * RUN, 0x300000,
				UML_NT_PAGE_READONLY) == 0);
	CHECK(nv == 1);
	CHECK(views[0].off == 0x300000 &&
	      views[0].prot == UML_NT_PAGE_READONLY);
	/* two more views: a DIFFERENT base inside the range (the
	 * stranded class — a chained split's piece view) and an
	 * adjacent view outside it */
	CHECK(uml_nt_view_track(views, &nv, 8, RAM + 2 * RUN, RUN,
				0x120000, UML_NT_PAGE_READWRITE) == 0);
	CHECK(uml_nt_view_track(views, &nv, 8, RAM + 4 * RUN, RUN,
				0x140000, UML_NT_PAGE_READWRITE) == 0);
	CHECK(nv == 3);
	/* overflow is loud, never a silent drop */
	nv = 8;
	CHECK(uml_nt_view_track(views, &nv, 8, RAM + 5 * RUN, RUN,
				0x150000, UML_NT_PAGE_READWRITE) == -1);
	CHECK(nv == 8);
	nv = 3;
	/* bad shapes */
	CHECK(uml_nt_view_track((void *)0, &nv, 8, RAM, RUN, 0, 0) ==
	      -1);
	CHECK(uml_nt_view_track(views, (void *)0, 8, RAM, RUN, 0, 0) ==
	      -1);

	/* --- union containment (the drain census's core): adjacent
	 * same-prot section views can read as ONE VirtualQueryEx
	 * region — coverage is by UNION of issued views, never by a
	 * single one --- */
	CHECK(uml_nt_view_region_covered(views, nv, RAM, 5 * RUN) == 1);
	CHECK(uml_nt_view_region_covered(views, nv, RAM + 2 * RUN,
					 RUN) == 1);
	CHECK(uml_nt_view_region_covered(views, nv, RAM + RUN / 2,
					 RUN / 2) == 1);
	/* past the covered union */
	CHECK(uml_nt_view_region_covered(views, nv, RAM + 5 * RUN,
					 RUN) == 0);
	/* a gap inside the "region" (two views with a hole between
	 * them — union coverage must find it) */
	{
		struct uml_nt_view v2[2];

		memset(v2, 0, sizeof(v2));
		v2[0].va = RAM;
		v2[0].len = RUN;
		v2[1].va = RAM + 2 * RUN;
		v2[1].len = RUN;
		CHECK(uml_nt_view_region_covered(v2, 2, RAM, 3 * RUN) ==
		      0);
		CHECK(uml_nt_view_region_covered(v2, 2, RAM, RUN) == 1);
	}
	CHECK(uml_nt_view_region_covered((void *)0, 0, RAM, RUN) == 0);

	/* --- THE regression: the chained re-home's release set must
	 * cover EVERY view over the re-homed range, at each view's
	 * OWN base --- */
	memset(&plan, 0, sizeof(plan));
	plan.ops[0].op = UML_NT_FOP_UNMAP;
	plan.ops[0].va = RAM;
	plan.ops[0].len = 4 * RUN;
	plan.ops[1].op = UML_NT_FOP_MAP;
	plan.ops[1].prot = UML_NT_PAGE_READWRITE;
	plan.ops[1].va = RAM;
	plan.ops[1].len = 4 * RUN;
	plan.ops[1].off = 0x400000;
	plan.n_ops = 2;
	/* WITHOUT the augment, the single UNMAP at the range start
	 * releases only the base view; the mid-range view (a
	 * writable view over the abandoned span) survives the swap. */
	CHECK(uml_nt_fault_augment_release_set(&plan, views, nv) == 1);
	CHECK(plan.n_ops == 3);
	/* the extra release rides directly AFTER the triggering
	 * UNMAP — before the re-MAP can collide with the still-
	 * occupied range — and releases the survivor at ITS base */
	CHECK(plan.ops[1].op == UML_NT_FOP_UNMAP);
	CHECK(plan.ops[1].va == RAM + 2 * RUN);
	CHECK(plan.ops[1].len == RUN);
	CHECK(plan.ops[2].op == UML_NT_FOP_MAP);
	/* the adjacent view (outside the re-homed range) untouched */

	/* --- dedup: a view whose base the plan already releases
	 * never gets a second UNMAP --- */
	memset(&plan, 0, sizeof(plan));
	plan.ops[0].op = UML_NT_FOP_UNMAP;
	plan.ops[0].va = RAM;
	plan.ops[0].len = 4 * RUN;
	plan.ops[1].op = UML_NT_FOP_UNMAP;
	plan.ops[1].va = RAM + 2 * RUN;
	plan.ops[1].len = RUN;
	plan.ops[2].op = UML_NT_FOP_MAP;
	plan.ops[2].prot = UML_NT_PAGE_READWRITE;
	plan.ops[2].va = RAM;
	plan.ops[2].len = 4 * RUN;
	plan.ops[2].off = 0x400000;
	plan.n_ops = 3;
	CHECK(uml_nt_fault_augment_release_set(&plan, views, nv) == 0);
	CHECK(plan.n_ops == 3);

	/* --- chained split over MULTIPLE views with different bases:
	 * every survivor over the re-homed range is covered, in
	 * ledger order, each at its own base --- */
	memset(&plan, 0, sizeof(plan));
	plan.ops[0].op = UML_NT_FOP_UNMAP;
	plan.ops[0].va = RAM;
	plan.ops[0].len = 4 * RUN;
	plan.ops[1].op = UML_NT_FOP_MAP;
	plan.ops[1].prot = UML_NT_PAGE_READWRITE;
	plan.ops[1].va = RAM;
	plan.ops[1].len = 4 * RUN;
	plan.ops[1].off = 0x400000;
	plan.n_ops = 2;
	{
		struct uml_nt_view chain[8];
		int nc = 0;

		memset(chain, 0, sizeof(chain));
		CHECK(uml_nt_view_track(chain, &nc, 8, RAM, 4 * RUN,
					0x100000,
					UML_NT_PAGE_READWRITE) == 0);
		CHECK(uml_nt_view_track(chain, &nc, 8, RAM + RUN, RUN,
					0x110000,
					UML_NT_PAGE_READWRITE) == 0);
		CHECK(uml_nt_view_track(chain, &nc, 8, RAM + 3 * RUN,
					RUN, 0x130000,
					UML_NT_PAGE_READWRITE) == 0);
		CHECK(uml_nt_view_track(chain, &nc, 8, RAM + 6 * RUN,
					RUN, 0x160000,
					UML_NT_PAGE_READWRITE) == 0);
		CHECK(nc == 4);
		CHECK(uml_nt_fault_augment_release_set(&plan, chain,
						       nc) == 2);
		CHECK(plan.n_ops == 4);
		CHECK(plan.ops[1].op == UML_NT_FOP_UNMAP &&
		      plan.ops[1].va == RAM + RUN);
		CHECK(plan.ops[2].op == UML_NT_FOP_UNMAP &&
		      plan.ops[2].va == RAM + 3 * RUN);
		CHECK(plan.ops[3].op == UML_NT_FOP_MAP);
	}

	/* --- overflow refuses loud: a full plan NEVER silently
	 * drops a release --- */
	memset(&plan, 0, sizeof(plan));
	plan.ops[0].op = UML_NT_FOP_UNMAP;
	plan.ops[0].va = RAM;
	plan.ops[0].len = 4 * RUN;
	plan.n_ops = UML_NT_FAULT_MAX_OPS;
	CHECK(uml_nt_fault_augment_release_set(&plan, views, nv) == -1);
	/* no UNMAP, no range: nothing to do */
	memset(&plan, 0, sizeof(plan));
	plan.ops[0].op = UML_NT_FOP_PROTECT;
	plan.ops[0].va = RAM;
	plan.ops[0].len = 4 * RUN;
	plan.n_ops = 1;
	CHECK(uml_nt_fault_augment_release_set(&plan, views, nv) == 0);
	CHECK(uml_nt_fault_augment_release_set((void *)0, views, nv) ==
	      0);
	CHECK(uml_nt_fault_augment_release_set(&plan, (void *)0, 0) ==
	      0);
}

/* ---- K6 (M5.6a, feature cowcopy-race-class-fix, dlW 37576991123 /
 * dlX 37579340518 — the RETIRE-LOST verdict): the deferred-copy
 * decision + the serialization precondition + the release gate.
 *
 * The verdict: guest stores land in the COPY SOURCE after the copy
 * and before or while the conn's stub view is swapped to the new
 * backing; the source is then released as a dead backing. The class
 * fix: the fault-path COW copy runs AFTER the plan's releases applied
 * (the source view is torn down before the copy is taken — no store
 * of the conn can then race the snapshot), and a block may not go
 * back to the backend while a stub view still maps it. */

/* The deferred-copy decision (pure): a PENDING copy (the caller's
 * gate — serve_conn's copy_pend_kind, kind 1 the fault-path COW
 * directive, kind 2 the brk re-home descriptor whose plan carries
 * no plan-level directive) runs when the re-MAP phase begins — the
 * next op to issue is NOT a release, or the plan is exhausted (the
 * drain-end fallback). Never due for a NULL/empty plan (no drain
 * rounds would carry the hook). */
/* M5.6a (to-shelley 140 — stream atomicity): the mid-drain merge
 * primitives. A prime arriving mid-drain must NOT restart the
 * stream from op0: the reset class double-UNMAPs applied releases,
 * orphans the unissued MAPs while the table already moved (the
 * dl139b park-reads-zeros formation), and lets the pending copy
 * float past its own drain. */
static void test_mid_drain_merge(void)
{
	struct uml_nt_fault_plan plan, full, from0;
	struct uml_nt_view views[8];
	int nv = 0, i;

	memset(views, 0, sizeof(views));
	/* v0: base of the ISSUED unmap's range (dedup by op0).
	 * v1: mid-range of the ISSUED unmap — the prime-time pass's
	 *     job; the merge must leave it alone.
	 * v2: base of the UNISSUED unmap's range (dedup by op2 —
	 *     the dedup walk spans the whole plan).
	 * v3: mid-range of the UNISSUED unmap — the merge inserts
	 *     this one, after op2. */
	CHECK(uml_nt_view_track(views, &nv, 8, RAM, 4 * RUN, 0x100000,
				UML_NT_PAGE_READWRITE) == 0);
	CHECK(uml_nt_view_track(views, &nv, 8, RAM + 2 * RUN, RUN,
				0x120000, UML_NT_PAGE_READWRITE) == 0);
	CHECK(uml_nt_view_track(views, &nv, 8, RAM + 8 * RUN, 2 * RUN,
				0x180000, UML_NT_PAGE_READWRITE) == 0);
	CHECK(uml_nt_view_track(views, &nv, 8, RAM + 9 * RUN, RUN,
				0x190000, UML_NT_PAGE_READWRITE) == 0);
	CHECK(nv == 4);

	memset(&plan, 0, sizeof(plan));
	plan.ops[0].op = UML_NT_FOP_UNMAP;
	plan.ops[0].va = RAM;
	plan.ops[0].len = 4 * RUN;
	plan.ops[1].op = UML_NT_FOP_MAP;
	plan.ops[1].prot = UML_NT_PAGE_READWRITE;
	plan.ops[1].va = RAM;
	plan.ops[1].len = 4 * RUN;
	plan.ops[1].off = 0x400000;
	plan.ops[2].op = UML_NT_FOP_UNMAP;
	plan.ops[2].va = RAM + 8 * RUN;
	plan.ops[2].len = 2 * RUN;
	plan.ops[3].op = UML_NT_FOP_MAP;
	plan.ops[3].prot = UML_NT_PAGE_READWRITE;
	plan.ops[3].va = RAM + 8 * RUN;
	plan.ops[3].len = 2 * RUN;
	plan.ops[3].off = 0x500000;
	plan.n_ops = 4;
	/* the drain sits at plan_next = 2: ops 0,1 issued/applied,
	 * ops 2,3 still to stream */

	CHECK(uml_nt_fault_augment_release_set_from(&plan, views, nv,
						    2) == 1);
	CHECK(plan.n_ops == 5);
	/* the issued prefix is byte-identical — the position is
	 * sacred */
	CHECK(plan.ops[0].op == UML_NT_FOP_UNMAP &&
	      plan.ops[0].va == RAM && plan.ops[0].len == 4 * RUN);
	CHECK(plan.ops[1].op == UML_NT_FOP_MAP &&
	      plan.ops[1].va == RAM && plan.ops[1].off == 0x400000);
	CHECK(plan.ops[2].op == UML_NT_FOP_UNMAP &&
	      plan.ops[2].va == RAM + 8 * RUN);
	/* v3's release lands directly after its trigger, at ITS
	 * base; the re-MAP shifts behind it */
	CHECK(plan.ops[3].op == UML_NT_FOP_UNMAP);
	CHECK(plan.ops[3].va == RAM + 9 * RUN);
	CHECK(plan.ops[3].len == RUN);
	CHECK(plan.ops[4].op == UML_NT_FOP_MAP);
	CHECK(plan.ops[4].va == RAM + 8 * RUN);
	/* v1 (issued trigger's range) got NO insert — its release
	 * belonged to the prime-time pass */
	for (i = 0; i < plan.n_ops; i++)
		CHECK(!(plan.ops[i].op == UML_NT_FOP_UNMAP &&
			plan.ops[i].va == RAM + 2 * RUN));

	/* the merge re-arm at a trap: nothing in flight, the count
	 * is exactly the unissued tail */
	CHECK(uml_nt_fault_plan_left_at_trap(&plan, 2) == 3);
	CHECK(uml_nt_fault_plan_left_at_trap(&plan, 0) == 5);
	CHECK(uml_nt_fault_plan_left_at_trap(&plan, 5) == 0);
	CHECK(uml_nt_fault_plan_left_at_trap(&plan, 99) == 0);
	CHECK(uml_nt_fault_plan_left_at_trap((void *)0, 0) == 0);
	{
		struct uml_nt_fault_plan empty;

		memset(&empty, 0, sizeof(empty));
		CHECK(uml_nt_fault_plan_left_at_trap(&empty, 0) == 0);
	}

	/* parity: start <= 0 IS the prime-time full pass */
	memset(&full, 0, sizeof(full));
	full.ops[0].op = UML_NT_FOP_UNMAP;
	full.ops[0].va = RAM;
	full.ops[0].len = 4 * RUN;
	full.ops[1].op = UML_NT_FOP_MAP;
	full.ops[1].prot = UML_NT_PAGE_READWRITE;
	full.ops[1].va = RAM;
	full.ops[1].len = 4 * RUN;
	full.ops[1].off = 0x400000;
	full.ops[2].op = UML_NT_FOP_UNMAP;
	full.ops[2].va = RAM + 8 * RUN;
	full.ops[2].len = 2 * RUN;
	full.ops[3].op = UML_NT_FOP_MAP;
	full.ops[3].prot = UML_NT_PAGE_READWRITE;
	full.ops[3].va = RAM + 8 * RUN;
	full.ops[3].len = 2 * RUN;
	full.ops[3].off = 0x500000;
	full.n_ops = 4;
	memcpy(&from0, &full, sizeof(full));
	CHECK(uml_nt_fault_augment_release_set(&full, views, nv) == 2);
	CHECK(uml_nt_fault_augment_release_set_from(&from0, views, nv,
						    0) == 2);
	CHECK(full.n_ops == 6 && from0.n_ops == 6);
	CHECK(memcmp(full.ops, from0.ops,
		     sizeof(full.ops[0]) * (unsigned)full.n_ops) == 0);
	/* idempotent on the completed plan: every view's base is
	 * released in-plan — a re-run (any start) adds nothing */
	CHECK(uml_nt_fault_augment_release_set_from(&from0, views, nv,
						    -3) == 0);
	CHECK(from0.n_ops == 6);

	/* start past the end: nothing unissued, nothing to do */
	memset(&plan, 0, sizeof(plan));
	plan.ops[0].op = UML_NT_FOP_UNMAP;
	plan.ops[0].va = RAM;
	plan.ops[0].len = 4 * RUN;
	plan.n_ops = 1;
	CHECK(uml_nt_fault_augment_release_set_from(&plan, views, nv,
						    1) == 0);
	CHECK(plan.n_ops == 1);
	/* bad shapes */
	CHECK(uml_nt_fault_augment_release_set_from((void *)0, views,
						    nv, 0) == 0);
	CHECK(uml_nt_fault_augment_release_set_from(&plan, (void *)0,
						    nv, 0) == 0);
}

static void test_copy_due(void)
{
	struct uml_nt_fault_plan plan;

	memset(&plan, 0, sizeof(plan));
	/* NULL plan: never due */
	CHECK(uml_nt_fault_copy_due((void *)0, 0) == 0);
	CHECK(uml_nt_fault_copy_due((void *)0, 5) == 0);
	/* empty plan: no drain rounds carry the hook */
	CHECK(uml_nt_fault_copy_due(&plan, 0) == 0);

	/* the brk shape (no plan-level directive — the conn
	 * descriptor owns the copy): not due while the release op
	 * still streams, due the moment the re-MAP begins */
	plan.ops[0].op = UML_NT_FOP_UNMAP;
	plan.ops[1].op = UML_NT_FOP_MAP;
	plan.n_ops = 2;
	CHECK(uml_nt_fault_copy_due(&plan, 0) == 0);
	CHECK(uml_nt_fault_copy_due(&plan, 1) == 1);
	/* plan exhausted (every op applied): the drain-end fallback */
	CHECK(uml_nt_fault_copy_due(&plan, 2) == 1);
	CHECK(uml_nt_fault_copy_due(&plan, 99) == 1);

	/* the augmented fault plan: chained releases (the per-view
	 * release set inserts UNMAPs behind the triggering one)
	 * delay the copy until every one of them applied */
	memset(&plan, 0, sizeof(plan));
	plan.copy_src_off = 0x100000;
	plan.copy_dst_off = 0x200000;
	plan.ops[0].op = UML_NT_FOP_UNMAP;
	plan.ops[1].op = UML_NT_FOP_UNMAP;   /* the augment's release */
	plan.ops[2].op = UML_NT_FOP_MAP;
	plan.n_ops = 3;
	CHECK(uml_nt_fault_copy_due(&plan, 0) == 0);
	CHECK(uml_nt_fault_copy_due(&plan, 1) == 0);
	CHECK(uml_nt_fault_copy_due(&plan, 2) == 1);
	CHECK(uml_nt_fault_copy_due(&plan, 3) == 1);
}

static void test_copy_mode(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm mm;
	struct uml_nt_fault_plan plan;

	/* the D26 ruling: no sharer at the decision (refs<=1) = copy
	 * INLINE before any op streams; refs>=2 = defer, and the
	 * dst-covering MAP is held out of the stream until the copy
	 * has run */
	CHECK(uml_nt_fault_copy_mode(0) == 1);
	CHECK(uml_nt_fault_copy_mode(1) == 1);
	CHECK(uml_nt_fault_copy_mode(2) == 2);
	CHECK(uml_nt_fault_copy_mode(7) == 2);

	/* driven through the REAL fault: the decision snapshots the
	 * src refs BEFORE the split unrefs (the mode input the
	 * dispatch must not have to re-derive mid-drain) */
	fixture(&ph, &mm);
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + RUN + 0x8000,
			      UML_NT_FAULT_WRITE, &plan) == 0);
	CHECK(!plan.kill && plan.copy_src_off != 0);
	CHECK(plan.copy_src_refs >= 2);
	CHECK(plan.copy_src_refs ==
	      (unsigned int)uml_nt_phys_refs(&ph, plan.copy_src_off) + 1);
	CHECK(uml_nt_fault_copy_mode(plan.copy_src_refs) == 2);
}

/* D26 MAP-hold predicate: an op "covers" a pending copy iff it is a
 * MAP intersecting the copy's VA range — the drain must never issue
 * such an op while the copy is still pending. */
static void test_map_covers(void)
{
	struct uml_nt_fault_op op;

	memset(&op, 0, sizeof(op));
	op.op = UML_NT_FOP_MAP;
	op.va = 0x10000;
	op.len = 0x10000;
	CHECK(uml_nt_fault_map_covers(&op, 0x10000, 0x10000) == 1);
	CHECK(uml_nt_fault_map_covers(&op, 0x18000, 0x8000) == 1);
	CHECK(uml_nt_fault_map_covers(&op, 0x8000, 0x8001) == 1);
	CHECK(uml_nt_fault_map_covers(&op, 0x20000, 0x10000) == 0);
	CHECK(uml_nt_fault_map_covers(&op, 0x0, 0x10000) == 0);
	op.op = UML_NT_FOP_UNMAP;
	CHECK(uml_nt_fault_map_covers(&op, 0x10000, 0x10000) == 0);
	op.op = UML_NT_FOP_MAP;
	CHECK(uml_nt_fault_map_covers(&op, 0x10000, 0) == 0);
	CHECK(uml_nt_fault_map_covers((void *)0, 0x10000, 0x10000) == 0);
}
/* The serialization precondition, driven through the REAL
 * uml_nt_mm_fault: every release op precedes every re-MAP op in a
 * COW plan, so "the first MAP is about to issue" (the deferred
 * copy's trigger) PROVES the source view teardown completed — there
 * must be no window in which the table says dst while the conn's
 * view still maps src once the copy has been taken. */
static void test_swap_serial(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm mm;
	struct uml_nt_fault_plan plan;
	int i, first_map = -1, last_unmap = -1;

	fixture(&ph, &mm);
	CHECK(uml_nt_mm_fault(&mm, &ph, RAM + RUN + 0x8000,
			      UML_NT_FAULT_WRITE, &plan) == 0);
	CHECK(!plan.kill && plan.n_ops >= 3);
	for (i = 0; i < plan.n_ops; i++) {
		if (plan.ops[i].op == UML_NT_FOP_UNMAP)
			last_unmap = i;
		if (plan.ops[i].op == UML_NT_FOP_MAP &&
		    first_map < 0)
			first_map = i;
	}
	CHECK(first_map == 1 && last_unmap == 0);
	/* the copy directive is exactly the re-home the plan performs
	 * (the src the releases abandon, the dst the middle MAP
	 * installs) */
	CHECK(plan.copy_src_off == fix_r1);
	CHECK(plan.copy_dst_off == fix_r0 + 2 * RUN);
	CHECK(plan.ops[2].off == plan.copy_dst_off);
	/* copy-due is FALSE at every release index and TRUE at the
	 * first re-MAP index — the deferred copy fires exactly at the
	 * teardown/re-map boundary */
	CHECK(uml_nt_fault_copy_due(&plan, 0) == 0);
	CHECK(uml_nt_fault_copy_due(&plan, 1) == 1);
}

/* The RELEASE GATE (pure physalloc, mocked probe + event hook): a
 * block dropped to 0 must NOT go back to the backend while a stub
 * view still maps it — the release refuses LOUD (the event) and the
 * park RIDES (the owner's next settle retries). Never a silent
 * recycle under a live mapping. */
static unsigned long long gate_off_seen;
static int gate_nruns_seen, gate_ret;
static char gate_kinds[8][32];
static int gate_event_n;

static int gate_probe(long long off, int nruns)
{
	gate_off_seen = (unsigned long long)off;
	gate_nruns_seen = nruns;
	return gate_ret;
}

static void gate_event(const char *kind, long long off, int nruns,
		       int refs, const void *owner)
{
	(void)off;
	(void)nruns;
	(void)refs;
	(void)owner;
	if (gate_event_n < 8) {
		snprintf(gate_kinds[gate_event_n],
			 sizeof(gate_kinds[0]), "%s", kind);
		gate_event_n++;
	}
}

static void test_release_gate(void)
{
	struct uml_nt_phys p;
	unsigned long long r, r2;
	static int connA;
	int ev;

	mock_reset();
	CHECK(uml_nt_phys_init(&p, 32 * RUN) == 0);

	/* --- the immediate path (untagged drop, no pending ops can
	 * exist): the gate consults, refuses, and the block stays OUT
	 * of the backend — never re-handed under the mapping --- */
	r = uml_nt_phys_alloc(&p);
	CHECK((long long)r >= 0);
	uml_nt_phys_mapped_probe = gate_probe;
	uml_nt_phys_event = gate_event;
	gate_ret = 1;
	gate_event_n = 0;
	CHECK(uml_nt_phys_unref(&p, r) == 0);
	/* the gate was consulted with the block's own geometry */
	CHECK(gate_off_seen == r && gate_nruns_seen == 1);
	/* NOT freed to the backend (the buddy never saw it back) */
	CHECK(uml_nt_phys_refs(&p, r) == 0);
	CHECK(mock_taken[(int)((r - MOCK_BASE) / RUN)] == 1);
	/* the refusal is loud: the event fired */
	for (ev = 0; ev < gate_event_n; ev++)
		if (strcmp(gate_kinds[ev], "release-refused") == 0)
			break;
	CHECK(ev < gate_event_n);
	/* and the backend cannot re-hand it (the mock still holds the
	 * run taken) */
	CHECK((unsigned long long)uml_nt_phys_alloc(&p) ==
	      r + RUN);

	/* --- the quarantine path: the drop under a tagged conn parks;
	 * the settle REFUSES while mapped (the park rides) and
	 * releases once the mapper is gone --- */
	r2 = uml_nt_phys_alloc(&p);
	CHECK((long long)r2 >= 0);
	uml_nt_phys_set_drop_owner(&p, &connA);
	CHECK(uml_nt_phys_unref_for(&p, r2, &connA) == 0);
	CHECK(uml_nt_phys_parked(&p) == 1);
	gate_ret = 1;
	gate_event_n = 0;
	uml_nt_phys_settle(&p, &connA);
	CHECK(uml_nt_phys_parked(&p) == 1);  /* refused: still parked */
	CHECK(mock_taken[(int)((r2 - MOCK_BASE) / RUN)] == 1);
	for (ev = 0; ev < gate_event_n; ev++)
		if (strcmp(gate_kinds[ev], "release-refused") == 0)
			break;
	CHECK(ev < gate_event_n);
	/* the mapper released: the retry succeeds, the block returns
	 * exactly once */
	gate_ret = 0;
	uml_nt_phys_settle(&p, &connA);
	CHECK(uml_nt_phys_parked(&p) == 0);
	CHECK(mock_taken[(int)((r2 - MOCK_BASE) / RUN)] == 0);

	/* --- with no probe pinned the behavior is the pre-gate one
	 * (NULL in unit tests is the neutral default) --- */
	uml_nt_phys_mapped_probe = (int (*)(long long, int))0;
	uml_nt_phys_event = (void (*)(const char *, long long, int,
				      int, const void *))0;
}

/* M5.6a (referee 39840684191): a multi-run COW VMA whose FIRST run has
 * dropped to refs==1 (because the fork peer COW-split run 0 before the
 * child ran UML_STUB_CMD_INIT) while later runs remain shared (refs>=2)
 * MUST still map READONLY in uml_nt_vma_effective_prot /
 * uml_nt_mm_init_plan, and uml_nt_mm_init_plan must also check every run
 * for refs==0 (kill_why='z') and cowbreak audit. */
static void test_multirun_cow_effective_prot(void)
{
	struct uml_nt_phys ph;
	struct uml_nt_mm parent, child;
	struct uml_nt_fault_plan pplan, cplan;
	long long span;

	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&parent);
	uml_nt_mm_init(&child);

	span = uml_nt_phys_alloc_span(&ph, 4);
	CHECK(span >= 0);
	CHECK(uml_nt_vma_add(&parent, RAM, RAM + 4 * RUN,
			     (unsigned long long)span,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	CHECK(uml_nt_mm_clone(&child, &parent, &ph, RAM + 8 * RUN) == 0);
	/* All 4 runs start at refs == 2 */
	CHECK(uml_nt_phys_refs(&ph, span + 0 * RUN) == 2);
	CHECK(uml_nt_phys_refs(&ph, span + 1 * RUN) == 2);
	CHECK(uml_nt_phys_refs(&ph, span + 2 * RUN) == 2);
	CHECK(uml_nt_phys_refs(&ph, span + 3 * RUN) == 2);

	/* Parent faults on run 0 BEFORE child runs init_plan: run 0 drops
	 * to refs==1, while runs 1..3 remain shared (refs==2) and the
	 * child still has a single 4-run VMA starting at run 0. */
	CHECK(uml_nt_mm_fault(&parent, &ph, RAM + 0x100,
			      UML_NT_FAULT_WRITE, &pplan) == 0);
	CHECK(!pplan.kill);
	CHECK(uml_nt_phys_refs(&ph, span + 0 * RUN) == 1);
	CHECK(uml_nt_phys_refs(&ph, span + 1 * RUN) == 2);
	CHECK(child.nvma == 1);

	/* Child's 4-run VMA has refs(run_off)==1, but runs 1..3 have
	 * refs==2: effective_prot and init_plan MUST return READONLY! */
	CHECK(uml_nt_vma_effective_prot(&child.vma[0], &ph) ==
	      UML_NT_PAGE_READONLY);
	CHECK(uml_nt_mm_init_plan(&child, &ph, &cplan) == 0);
	CHECK(cplan.n_ops == 1);
	CHECK(cplan.ops[0].prot == UML_NT_PAGE_READONLY);
	CHECK(uml_nt_cowbreak_audit_count == 0);

	/* If a non-first run in a multi-run VMA has refs==0, init_plan
	 * must refuse with kill_why == 'z'. */
	CHECK(uml_nt_phys_unref(&ph, span + 2 * RUN) == 1);
	CHECK(uml_nt_phys_unref(&ph, span + 2 * RUN) == 0);
	CHECK(uml_nt_mm_init_plan(&child, &ph, &cplan) < 0);
	CHECK(cplan.kill_why == 'z');
}

static void test_stack_grow(void);
static void test_clone_carries_stack_bounds(void);
static void test_find_free_avoids_stack_reserve(void);
static void test_commit_ahead_ownership(void);

int main(void)
{
	test_commit_ahead_ownership();
	test_stack_grow();
	test_clone_carries_stack_bounds();
	test_find_free_avoids_stack_reserve();
	test_phys();
	test_span();
	test_phys_d22();
	test_fork_cow_parent_write();
	test_phys_block_check();
	test_vma();
	test_vma_del_pieces();
	test_translate();
	test_translate_boundary();
	test_fault();
	test_find_free();
	test_span_runs();
	test_span_fits();
	test_map_kind();
	test_guard();
	test_fault_stolen();
	test_stack_window();
	test_drop_audit();
	test_fork_storm();
	test_swap_window();
	test_release_set();
	test_mid_drain_merge();
	test_copy_due();
	test_copy_mode();
	test_map_covers();
	test_swap_serial();
	test_release_gate();
	test_multirun_cow_effective_prot();

	if (fails) {
		printf("test_mm: %d failure(s)\n", fails);
		return 1;
	}
	printf("test_mm: all ok\n");
	return 0;
}

/* ============================================================
 * Section S — the Linux-shaped stack (Shelley 154 ruling):
 * the reservation is RLIMIT_STACK (8 MiB) below the same top,
 * commitment is lazy (one grow unit per fault), and anything
 * below the reservation is a CLEAN SIGSEGV — never a silent
 * write into the interp's text (referee evidence: a 64 KiB
 * stack sitting directly above a RWX ld.so).
 * ============================================================ */
/* ---- S5 (Astra, report 291): commit-ahead ownership --------------------
 * uml_nt_stack_commit_ahead may add ONE new run-backed VMA plus ONE MAP.
 * It may never touch a VMA that already covers the target — not remap it,
 * not unref it, not "repair" it — and it may never turn a failed allocation
 * into a queued MAP. These cases drive the REAL fault.c through the REAL
 * vma.c/physalloc.c over the recording backend mock above.
 *
 * Fixture (all zero-initialised explicitly: uml_nt_mm_init does not clear
 * every diagnostic field): committed == rsp == CA_COMMITTED, so the model
 * asks for the run just below the committed bottom, CA_START. */
#define CA_TOP      0x60100000ull
#define CA_LIMIT    0x60000000ull
#define CA_COMMITTED 0x60040000ull
#define CA_RSP      0x60040000ull
#define CA_START    (CA_COMMITTED - RUN)
#define CA_WANT     0x80000ull

static void ca_fixture(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
		       struct uml_nt_fault_plan *plan)
{
	mock_reset();
	memset(mm, 0, sizeof(*mm));
	memset(plan, 0, sizeof(*plan));
	uml_nt_mm_init(mm);
	CHECK(uml_nt_phys_init(ph, 32 * RUN) == 0);
}

static int ca_call(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
		   struct uml_nt_fault_plan *plan)
{
	return uml_nt_stack_commit_ahead(mm, ph, CA_RSP, CA_COMMITTED,
					 CA_TOP, CA_LIMIT, CA_WANT, plan);
}

/* Narrow, and only what it says: no op carries the UINT64_MAX offset a
 * backend -1 turns into, and no op has a zero length. It does NOT prove the
 * allocator handed out every offset named here — the cases below check the
 * one offset this helper is allowed to add against the VMA it registered. */
static void ca_check_no_sentinel(const struct uml_nt_fault_plan *plan,
				 int from)
{
	int i;

	for (i = from; i < plan->n_ops; i++) {
		CHECK(plan->ops[i].off != (unsigned long long)-1);
		CHECK(plan->ops[i].len != 0);
	}
}

/* A refusal must leave the plan byte-identical, including ops, n_ops,
 * kill/kill_why and the COW copy metadata. */
static void ca_plan_unchanged(const struct uml_nt_fault_plan *before,
			      const struct uml_nt_fault_plan *now)
{
	CHECK(memcmp(before, now, sizeof(*before)) == 0);
}

static void test_commit_ahead_ownership(void)
{
	struct uml_nt_mm mm;
	struct uml_nt_phys ph;
	struct uml_nt_fault_plan plan;

	/* 1. fresh uncovered target: exactly one allocation, VMA and MAP
	 * agree in VA/off/gen, and mm_drop gives the run back. */
	ca_fixture(&mm, &ph, &plan);
	CHECK(ca_call(&mm, &ph, &plan) == 1);
	CHECK(mock_alloc_calls == 1 && mock_alloc_ok == 1);
	CHECK(mm.nvma == 1);
	CHECK(mm.vma[0].start == CA_START && mm.vma[0].end == CA_START + RUN);
	CHECK(plan.n_ops == 1);
	CHECK(plan.ops[0].op == UML_NT_FOP_MAP);
	CHECK(plan.ops[0].va == CA_START && plan.ops[0].len == RUN);
	CHECK(plan.ops[0].off == mm.vma[0].run_off);
	CHECK(mm.vma[0].gen == uml_nt_phys_gen(&ph,
					       (long long)mm.vma[0].run_off));
	ca_check_no_sentinel(&plan, 0);
	CHECK(mock_free_calls == 0);
	uml_nt_mm_drop(&mm, &ph);
	CHECK(mock_free_calls == 1);
	CHECK(uml_nt_phys_refs(&ph, (long long)mm.vma[0].run_off) == 0);

	/* 2. the same call again: nothing new, nothing re-mapped, nothing
	 * freed — TWICE: once with the first answer's plan still queued, and
	 * again after the plan is reset, which is what the next answer does. */
	ca_fixture(&mm, &ph, &plan);
	CHECK(ca_call(&mm, &ph, &plan) == 1);
	{
		struct uml_nt_fault_plan p1 = plan;
		struct uml_nt_vma v1 = mm.vma[0];
		unsigned long long run0 = mm.vma[0].run_off;

		/* (a) the plan still holds the MAP this helper queued */
		CHECK(ca_call(&mm, &ph, &plan) == 0);
		CHECK(mock_alloc_calls == 1 && mock_free_calls == 0);
		ca_plan_unchanged(&p1, &plan);
		CHECK(mm.nvma == 1);
		CHECK(memcmp(&mm.vma[0], &v1, sizeof(v1)) == 0);
		CHECK(uml_nt_phys_refs(&ph, (long long)run0) == 1);

		/* (b) the next answer: a drained plan */
		memset(&plan, 0, sizeof(plan));
		CHECK(ca_call(&mm, &ph, &plan) == 0);
		CHECK(mock_alloc_calls == 1 && mock_free_calls == 0);
		CHECK(plan.n_ops == 0);
		CHECK(mm.nvma == 1);
		CHECK(memcmp(&mm.vma[0], &v1, sizeof(v1)) == 0);
		CHECK(uml_nt_phys_refs(&ph, (long long)run0) == 1);
	}

	/* 3a. a private VMA already covering the target: keep its owner. */
	ca_fixture(&mm, &ph, &plan);
	{
		unsigned long long r = uml_nt_phys_alloc(&ph);

		struct uml_nt_fault_plan p0;
		struct uml_nt_vma v0;
		unsigned long long g0;

		CHECK(uml_nt_vma_add(&mm, CA_START, CA_START + RUN, r,
				     UML_NT_PAGE_READONLY, 0) == 0);
		g0 = uml_nt_phys_gen(&ph, r);
		p0 = plan;
		v0 = mm.vma[0];
		mock_alloc_calls = mock_alloc_ok = mock_free_calls = 0;
		CHECK(ca_call(&mm, &ph, &plan) == 0);
		CHECK(mock_alloc_calls == 0 && mock_free_calls == 0);
		ca_plan_unchanged(&p0, &plan);
		CHECK(mm.nvma == 1);
		CHECK(memcmp(&mm.vma[0], &v0, sizeof(v0)) == 0);
		CHECK(mm.vma[0].run_off == r);
		CHECK(mm.vma[0].prot == UML_NT_PAGE_READONLY);
		CHECK(uml_nt_phys_gen(&ph, r) == g0);
		CHECK(uml_nt_phys_refs(&ph, (long long)r) == 1);
		uml_nt_mm_drop(&mm, &ph);
	}

	/* 3b. a TRUE interior target: a four-run COW span whose SECOND run is
	 * the one this helper asks for, two of its runs shared (refs==2), and
	 * a sub-page guard intersecting the target. Nothing may move. */
	ca_fixture(&mm, &ph, &plan);
	{
		long long span = uml_nt_phys_alloc_span(&ph, 4);
		struct uml_nt_fault_plan p0;
		struct uml_nt_vma v0;
		struct uml_nt_guard g0;
		unsigned long long gens[4];
		int i;

		CHECK(span >= 0);
		/* [CA_START-RUN, CA_START+3*RUN): the target CA_START is run #1
		 * of 4, so it is neither the first nor the last run. */
		CHECK(uml_nt_vma_add(&mm, CA_START - RUN, CA_START + 3 * RUN,
				     (unsigned long long)span,
				     UML_NT_PAGE_READWRITE,
				     UML_NT_VMA_COW) == 0);
		CHECK(uml_nt_phys_ref(&ph, span) == 2);
		CHECK(uml_nt_phys_ref(&ph, span + RUN) == 2);
		CHECK(uml_nt_guard_add(&mm, CA_START + 0x1000,
				       CA_START + 0x2000) == 0);
		for (i = 0; i < 4; i++)
			gens[i] = uml_nt_phys_gen(&ph, span + i * RUN);

		p0 = plan;
		v0 = mm.vma[0];
		g0 = mm.guard[0];
		mock_alloc_calls = mock_alloc_ok = mock_free_calls = 0;

		CHECK(ca_call(&mm, &ph, &plan) == 0);
		CHECK(mock_alloc_calls == 0 && mock_free_calls == 0);
		ca_plan_unchanged(&p0, &plan);
		CHECK(mm.nvma == 1);
		CHECK(memcmp(&mm.vma[0], &v0, sizeof(v0)) == 0);
		CHECK(mm.vma[0].start == CA_START - RUN);
		CHECK(mm.vma[0].end == CA_START + 3 * RUN);
		CHECK(mm.vma[0].run_off == (unsigned long long)span);
		CHECK(mm.vma[0].prot == UML_NT_PAGE_READWRITE);
		CHECK((mm.vma[0].flags & UML_NT_VMA_COW) == UML_NT_VMA_COW);
		CHECK(mm.nguard == 1);
		CHECK(memcmp(&mm.guard[0], &g0, sizeof(g0)) == 0);
		CHECK(uml_nt_guard_hit(&mm, CA_START + 0x1000) == 1);
		/* the shared runs keep BOTH references, and every epoch stands */
		CHECK(uml_nt_phys_refs(&ph, span) == 2);
		CHECK(uml_nt_phys_refs(&ph, span + RUN) == 2);
		CHECK(uml_nt_phys_refs(&ph, span + 2 * RUN) == 1);
		CHECK(uml_nt_phys_refs(&ph, span + 3 * RUN) == 1);
		for (i = 0; i < 4; i++)
			CHECK(uml_nt_phys_gen(&ph, span + i * RUN) == gens[i]);
		/* leave the shared refs before the drop unrefs the span */
		CHECK(uml_nt_phys_unref(&ph, span) == 1);
		CHECK(uml_nt_phys_unref(&ph, span + RUN) == 1);
		uml_nt_mm_drop(&mm, &ph);
	}

	/* 3c. PARTIAL overlap: still occupied, still not ours to fix. */
	ca_fixture(&mm, &ph, &plan);
	{
		unsigned long long r = uml_nt_phys_alloc(&ph);

		struct uml_nt_fault_plan p0;
		struct uml_nt_vma v0;

		CHECK(uml_nt_vma_add(&mm, CA_START + RUN / 2,
				     CA_START + RUN + RUN / 2, r,
				     UML_NT_PAGE_READWRITE, 0) == 0);
		p0 = plan;
		v0 = mm.vma[0];
		mock_alloc_calls = mock_alloc_ok = mock_free_calls = 0;
		CHECK(ca_call(&mm, &ph, &plan) == 0);
		CHECK(mock_alloc_calls == 0 && mock_free_calls == 0);
		ca_plan_unchanged(&p0, &plan);
		CHECK(mm.nvma == 1);
		CHECK(memcmp(&mm.vma[0], &v0, sizeof(v0)) == 0);
		CHECK(mm.vma[0].start == CA_START + RUN / 2);
		CHECK(uml_nt_phys_refs(&ph, (long long)r) == 1);
		uml_nt_mm_drop(&mm, &ph);
	}

	/* 4. dead backing (refs==0) and a stale generation: a VMA that covers
	 * the target is still not repaired, unref'd or replaced. */
	ca_fixture(&mm, &ph, &plan);
	{
		unsigned long long r = uml_nt_phys_alloc(&ph);

		struct uml_nt_fault_plan p0;
		struct uml_nt_vma v0;

		CHECK(uml_nt_vma_add_gen(&mm, CA_START, CA_START + RUN, r,
					 UML_NT_PAGE_READWRITE, 0,
					 0x1234ull /* stale gen */) == 0);
		CHECK(uml_nt_phys_unref(&ph, (long long)r) == 0);
		CHECK(uml_nt_phys_refs(&ph, (long long)r) == 0);
		p0 = plan;
		v0 = mm.vma[0];
		mock_alloc_calls = mock_alloc_ok = mock_free_calls = 0;
		CHECK(ca_call(&mm, &ph, &plan) == 0);
		CHECK(mock_alloc_calls == 0 && mock_free_calls == 0);
		ca_plan_unchanged(&p0, &plan);
		CHECK(mm.nvma == 1 && mm.vma[0].run_off == r);
		CHECK(mm.vma[0].gen == 0x1234ull);
		CHECK(memcmp(&mm.vma[0], &v0, sizeof(v0)) == 0);
		CHECK(uml_nt_phys_refs(&ph, (long long)r) == 0);
	}

	/* 4b. a DISTINCT stale-generation case: the old claim stays, the run is
	 * freed and re-handed to a DIFFERENT owner/mm under a NEW epoch at the
	 * same VA. commit-ahead must touch neither claim, and the live owner's
	 * reference must still be the only one. */
	ca_fixture(&mm, &ph, &plan);
	{
		struct uml_nt_mm other;
		struct uml_nt_vma v_old, v_new, v_guard;
		struct uml_nt_fault_plan p0;
		long long r = uml_nt_phys_alloc(&ph);
		long long r2;
		unsigned long long g1, g2;

		CHECK(r >= 0);
		g1 = uml_nt_phys_gen(&ph, r);
		CHECK(uml_nt_vma_add_gen(&mm, CA_START, CA_START + RUN, r,
					 UML_NT_PAGE_READWRITE, 0,
					 g1) == 0);
		v_old = mm.vma[0];
		/* the stale claim is left behind on purpose */
		CHECK(uml_nt_phys_unref(&ph, r) == 0);
		CHECK(uml_nt_phys_refs(&ph, r) == 0);
		/* a different owner takes the same offset under a new epoch */
		r2 = uml_nt_phys_alloc(&ph);
		CHECK(r2 == r);
		g2 = uml_nt_phys_gen(&ph, r2);
		CHECK(g2 != 0 && g2 != g1);
		uml_nt_mm_init(&other);
		CHECK(uml_nt_vma_add_gen(&other, CA_START, CA_START + RUN, r2,
					 UML_NT_PAGE_READWRITE, 0,
					 g2) == 0);
		v_new = other.vma[0];
		v_guard = mm.vma[0];
		p0 = plan;
		mock_alloc_calls = mock_alloc_ok = mock_free_calls = 0;

		CHECK(ca_call(&mm, &ph, &plan) == 0);
		CHECK(mock_alloc_calls == 0 && mock_free_calls == 0);
		ca_plan_unchanged(&p0, &plan);
		CHECK(mm.nvma == 1);
		CHECK(memcmp(&mm.vma[0], &v_old, sizeof(v_old)) == 0);
		CHECK(mm.vma[0].gen == g1);
		CHECK(other.nvma == 1);
		CHECK(memcmp(&other.vma[0], &v_new, sizeof(v_new)) == 0);
		CHECK(other.vma[0].gen == g2);
		CHECK(memcmp(&mm.vma[0], &v_guard, sizeof(v_guard)) == 0);
		/* the live owner's claim is intact and is the only one */
		CHECK(uml_nt_phys_refs(&ph, r) == 1);
		CHECK(uml_nt_phys_gen(&ph, r) == g2);
		/* drop ONLY the live owner: mm keeps its stale claim, so dropping
		 * it here would release someone else's reference */
		uml_nt_mm_drop(&other, &ph);
		CHECK(uml_nt_phys_refs(&ph, r) == 0);
	}

	/* 5. allocator failure on an uncovered target: no VMA, no MAP, no
	 * sentinel, no diagnostic claiming a mapping — and a populated
	 * unrelated VMA and its run survive untouched. */
	ca_fixture(&mm, &ph, &plan);
	{
		struct uml_nt_fault_plan p0;
		struct uml_nt_vma v0;
		long long un = uml_nt_phys_alloc(&ph);

		CHECK(un >= 0);
		CHECK(uml_nt_vma_add(&mm, CA_START + 8 * RUN,
				     CA_START + 9 * RUN, un,
				     UML_NT_PAGE_READWRITE, 0) == 0);
		v0 = mm.vma[0];
		plan.n_ops = 1;		/* an unrelated op must survive */
		plan.ops[0].op = UML_NT_FOP_PROTECT;
		plan.ops[0].va = 0x60001000ull;
		plan.ops[0].len = 0x1000ull;
		plan.ops[0].off = 0;
		plan.ops[0].prot = UML_NT_PAGE_READONLY;
		plan.copy_src_off = 0x11110000ull;
		plan.copy_dst_off = 0x22220000ull;
		plan.cap_gen_src = 0x33ull;
		plan.cap_gen_dst = 0x44ull;
		p0 = plan;
		mock_alloc_calls = mock_alloc_ok = mock_free_calls = 0;
		mock_fail_alloc = 1;
		CHECK(ca_call(&mm, &ph, &plan) == 0);
		CHECK(mock_alloc_calls == 1 && mock_alloc_ok == 0);
		CHECK(mock_free_calls == 0);
		CHECK(mm.nvma == 1);
		CHECK(memcmp(&mm.vma[0], &v0, sizeof(v0)) == 0);
		CHECK(uml_nt_phys_refs(&ph, un) == 1);
		ca_plan_unchanged(&p0, &plan);
		ca_check_no_sentinel(&plan, 0);
		CHECK(mm.ca_alloc <= 0);
		uml_nt_mm_drop(&mm, &ph);
	}

	/* 6a. plan saturated: refuse BEFORE allocating, keep every op and the
	 * whole copy/kill state; a populated unrelated VMA survives too. */
	ca_fixture(&mm, &ph, &plan);
	{
		struct uml_nt_fault_plan p0;
		struct uml_nt_vma v0;
		long long un = uml_nt_phys_alloc(&ph);
		int i;

		CHECK(un >= 0);
		CHECK(uml_nt_vma_add(&mm, CA_START + 8 * RUN,
				     CA_START + 9 * RUN, un,
				     UML_NT_PAGE_READWRITE, 0) == 0);
		v0 = mm.vma[0];
		plan.n_ops = UML_NT_FAULT_MAX_OPS;
		for (i = 0; i < 3; i++) {
			plan.ops[i].op = UML_NT_FOP_PROTECT;
			plan.ops[i].va = 0x60002000ull + (unsigned long long)i *
					 0x1000ull;
			plan.ops[i].len = 0x1000ull;
			plan.ops[i].prot = UML_NT_PAGE_READONLY;
		}
		plan.kill = 1;
		plan.kill_why = 'p';
		plan.cap_gen_src = 0x55ull;
		plan.cap_gen_dst = 0x66ull;
		p0 = plan;
		mock_alloc_calls = mock_alloc_ok = mock_free_calls = 0;
		CHECK(ca_call(&mm, &ph, &plan) == 0);
		CHECK(mock_alloc_calls == 0 && mock_alloc_ok == 0);
		CHECK(mm.nvma == 1);
		CHECK(memcmp(&mm.vma[0], &v0, sizeof(v0)) == 0);
		CHECK(uml_nt_phys_refs(&ph, un) == 1);
		ca_plan_unchanged(&p0, &plan);
		uml_nt_mm_drop(&mm, &ph);
	}

	/* 6b. VMA table full with REAL geometry: sorted, non-overlapping,
	 * page-sized entries away from the target. The runs are NOT backed —
	 * this is a capacity fixture, not an address space (a limitation of
	 * the fixture, not of the helper). The table must come out of the
	 * refusal byte-identical. */
	ca_fixture(&mm, &ph, &plan);
	{
		static struct uml_nt_vma table0[UML_NT_VMA_MAX];
		int i;

		for (i = 0; i < UML_NT_VMA_MAX; i++) {
			mm.vma[i].start = 0x70000000ull +
					  (unsigned long long)i * 0x2000ull;
			mm.vma[i].end = mm.vma[i].start + 0x1000ull;
			mm.vma[i].run_off = 0;
			mm.vma[i].prot = UML_NT_PAGE_READWRITE;
			mm.vma[i].flags = 0;
			mm.vma[i].gen = 1;
		}
		mm.nvma = UML_NT_VMA_MAX;
		memcpy(table0, mm.vma, sizeof(mm.vma));
		CHECK(ca_call(&mm, &ph, &plan) == 0);
		CHECK(mock_alloc_calls == 0 && mock_alloc_ok == 0);
		CHECK(mm.nvma == UML_NT_VMA_MAX);
		CHECK(memcmp(table0, mm.vma, sizeof(mm.vma)) == 0);
		CHECK(plan.n_ops == 0);
		/* the helper's own overflow guard must not have fired either */
		CHECK(mm.ca_alloc == 0 && mm.ca_plan == 0);
	}
}

/*
 * S19a: a fork child must inherit the parent's stack bounds.
 *
 * The child's mm is built by uml_nt_mm_clone, and every stack decision (is this
 * a stack fault? may it grow? where is the floor?) reads stack_top and
 * stack_limit. A clone that leaves them zero makes the child's own stack
 * invisible to the fault machinery: a dip below the committed run stops being a
 * stack fault and becomes a wild access. The victim's referee logs show exactly
 * that pair of zeros.
 */
static void test_clone_carries_stack_bounds(void)
{
	struct uml_nt_mm parent, child;
	struct uml_nt_phys ph;
	unsigned long long r;

	mock_reset();
	CHECK(uml_nt_phys_init(&ph, 32 * RUN) == 0);
	uml_nt_mm_init(&parent);
	r = (unsigned long long)uml_nt_phys_alloc(&ph);
	CHECK((long long)r >= 0);
	CHECK(uml_nt_vma_add(&parent, RAM, RAM + RUN, r,
			     UML_NT_PAGE_READWRITE, 0) == 0);
	parent.stack_top = RAM + RUN;
	parent.stack_limit = RAM - 0x7f0000ull;

	CHECK(uml_nt_mm_clone(&child, &parent, &ph, RAM + RUN - 0x10) == 0);
	CHECK(child.stack_top == parent.stack_top);
	CHECK(child.stack_limit == parent.stack_limit);

	/* the machinery must now agree that a dip below the run is a stack
	 * fault for the CHILD too */
	CHECK(uml_nt_stack_want_grow(child.stack_top, child.stack_limit,
				     RAM - 0x2000, RAM - 0x1f00,
				     UML_NT_STACK_GROW_UNIT) != 0);
}

/*
 * S21: the stack reservation is not a VMA, so a bottom-up gap search does not
 * see it — and hands the next mapping an address inside the guest's own stack
 * reservation. The guest then grows into a library page and the store faults.
 * The allocator must treat [stack_limit, stack_top) as excluded.
 */
static void test_find_free_avoids_stack_reserve(void)
{
	struct uml_nt_mm mm;
	unsigned long long lo = RAM, hi = RAM + 0x2000000ull;
	unsigned long long got;

	uml_nt_mm_init(&mm);
	mm.stack_top = RAM + 0x100000ull;
	mm.stack_limit = mm.stack_top - 0x800000ull;	/* 8 MiB reserve */

	/* nothing else mapped: the first gap starts at the bottom and the
	 * reserve must push the answer above stack_top */
	got = uml_nt_vma_find_free(&mm, 0x10000ull, lo, hi);
	CHECK(got != 0);
	CHECK(!(got < mm.stack_top && got + 0x10000ull > mm.stack_limit));

	/* an allocation that would land in the middle of the reserve */
	got = uml_nt_vma_find_free(&mm, 0x10000ull,
				   mm.stack_limit + 0x100000ull, hi);
	CHECK(got != 0);
	CHECK(got >= mm.stack_top);

	/* a window that exists ONLY inside the reserve has nothing to give */
	got = uml_nt_vma_find_free(&mm, 0x10000ull,
				   mm.stack_limit + 0x1000ull,
				   mm.stack_top - 0x10000ull);
	CHECK(got == 0);
}

static void test_stack_grow(void)
{
	unsigned long long top = 0x60060000ull;
	unsigned long long lim = top - UML_NT_STACK_RLIMIT;

	/* inside the reservation, just below the committed stack, and
	 * near the stack pointer: grow */
	CHECK(uml_nt_stack_want_grow(top, lim, top - 0x20000, top - 0x19000,
				     UML_NT_STACK_GROW_UNIT) == 1);
	/* deep but still inside: grows (that is the whole point — the
	 * resolver's XSAVE area is ~2.5 KiB, a PAM/NSS chain is deeper) */
	CHECK(uml_nt_stack_want_grow(top, lim, lim + 0x1000, lim + 0x2000,
				     UML_NT_STACK_GROW_UNIT) == 1);
	/* below the reservation: clean SIGSEGV, unconditionally */
	CHECK(uml_nt_stack_want_grow(top, lim, lim - 0x1000, lim - 0x800,
				     UML_NT_STACK_GROW_UNIT) == -1);
	/* a far-below address — a guard probe, a wild pointer — is NOT a
	 * stack access even when it is below the floor: the ordinary
	 * path must see it (CI M3 40140365399: the M3.1 guard test
	 * probes PROT_NONE 7 MiB under rsp) */
	CHECK(uml_nt_stack_want_grow(top, lim, lim - 0x700000,
				     top - 0x1000,
				     UML_NT_STACK_GROW_UNIT) == 0);
	/* a wild pointer far below rsp is NOT a stack access: leave it
	 * to the ordinary wild-pointer kill */
	CHECK(uml_nt_stack_want_grow(top, lim, lim + 0x1000, lim + 0x400000,
				     UML_NT_STACK_GROW_UNIT) == 0);
	/* above the top, or a conn with no reservation */
	CHECK(uml_nt_stack_want_grow(top, lim, top + 0x1000, top,
				     UML_NT_STACK_GROW_UNIT) == 0);
	CHECK(uml_nt_stack_want_grow(0, 0, 0x60010000, 0x60010000,
				     UML_NT_STACK_GROW_UNIT) == 0);
	/* a reservation that has collapsed to nothing cannot grow */
	CHECK(uml_nt_stack_want_grow(top, top, top - 0x1000, top - 0x800,
				     UML_NT_STACK_GROW_UNIT) == 0);
	/* the unit is clamped to the reservation floor */
	{
		unsigned long long s = uml_nt_stack_grow_start(
			lim, top - UML_NT_STACK_GROW_UNIT, lim + 0x10);

		CHECK(s == lim);
	}
	{
		unsigned long long s = uml_nt_stack_grow_start(
			lim, 0x60050000ull, 0x6004f123ull);

		CHECK(s == 0x60040000ull);
	}
}
