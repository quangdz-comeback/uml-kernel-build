// SPDX-License-Identifier: GPL-2.0
/*
 * os-Windows/skas/fault.c — guest page-fault decision (M3.2).
 *
 * VMA-tree driven (vma.h): recoverable faults produce a plan of stub
 * ops; fatal ones (wild pointer, bad access class, RO write, physmem
 * exhaustion) kill loudly — never guess (M1 pitfall 17).
 *
 * Why decide here and not in the caller: the decision is pure logic
 * over the VMA tree — unit-testable on Linux CI without any NT
 * machinery (HANDOFF §8). The caller (kernel dispatch) executes the
 * copy directive in its own flat view, then drives the plan's ops
 * through the stub channel one round-trip each.
 *
 * COW geometry (run-multiple VMAs, vma.h): the VMA spans consecutive
 * runs [run_off, run_off + len). A write-fault on run k copies that
 * run to a fresh one and splits the VMA into pre [s, mid_s) @ span,
 * middle [mid_s, mid_e) @ new run, post [mid_e, e) @ span + (mid_e -
 * s) — every offset stays 64K-aligned.
 */
#include <fault.h>
#include <stackgrow_model.h>

/* COW-BREAK AUDIT globals (fault.h): the init-plan's writable-map-
 * on-shared-run census — see the audit block in uml_nt_mm_init_plan. */
int uml_nt_cowbreak_audit_count;
unsigned long long uml_nt_cowbreak_va, uml_nt_cowbreak_run;
int uml_nt_cowbreak_refs;

/* COW-BREAK FAULT witness (fault.h): the restore-W rounds that hit a
 * SHARED run — the stomp itself (the mm = mid-fault; the caller owns
 * the round identity). */
int uml_nt_cowbreak_faults;
unsigned int uml_nt_cowbreak_prot, uml_nt_cowbreak_flags;

/* The faulting page's run: VMAs are run multiples (vma.h contract),
 * so run index k = (page - start) / RUN and the shared run's section
 * offset is run_off + k * RUN. */
static unsigned long long page_run_off(const struct uml_nt_vma *vma,
				       unsigned long long page)
{
	return vma->run_off + ((page - vma->start) / UML_NT_PHYS_RUN_SIZE) *
				      UML_NT_PHYS_RUN_SIZE;
}

unsigned uml_nt_vma_effective_prot(const struct uml_nt_vma *vma,
				   struct uml_nt_phys *ph)
{
	unsigned long long off, end_off;

	if (vma->flags & UML_NT_VMA_COW) {
		end_off = vma->run_off + (vma->end - vma->start);
		for (off = vma->run_off; off < end_off;
		     off += UML_NT_PHYS_RUN_SIZE) {
			if (uml_nt_phys_refs(ph, (long long)off) > 1)
				return uml_nt_prot_readonly(vma->prot);
		}
	}
	return vma->prot;
}

static int plan_op(struct uml_nt_fault_plan *plan, unsigned op, unsigned prot,
		   unsigned long long va, unsigned long long len,
		   unsigned long long off)
{
	if (plan->n_ops >= UML_NT_FAULT_MAX_OPS)
		return -1;
	plan->ops[plan->n_ops].op = op;
	plan->ops[plan->n_ops].prot = prot;
	plan->ops[plan->n_ops].va = va;
	plan->ops[plan->n_ops].len = len;
	plan->ops[plan->n_ops].off = off;
	plan->n_ops++;
	return 0;
}

/* Every goto kill records its reason — the stub_ctl FATAL print
 * reports it (CI triage: 'w' = the VMA was not in the tree, 'p' =
 * prot mismatch, 'g' = the sub-run PROT_NONE guard tripped, ...). */
#define KILL(w) do { plan->kill_why = (w); goto kill; } while (0)

/* Re-apply the NOACCESS guards intersecting [s, e) — after any plan
 * that (re)maps a range's pages writable (COW split pieces, the brk
 * span swap): the guard STATE is the fault truth, so the view must
 * match it or the tripwire dies silently. Pieces are run-multiple,
 * guards page-granular: clamp each guard to the piece it rides. */
static int plan_guards(const struct uml_nt_mm *mm,
		       struct uml_nt_fault_plan *plan,
		       unsigned long long s, unsigned long long e)
{
	int i;

	for (i = 0; i < mm->nguard; i++) {
		unsigned long long gs = mm->guard[i].start;
		unsigned long long ge = mm->guard[i].end;

		if (gs >= e || ge <= s)
			continue;
		if (gs < s)
			gs = s;
		if (ge > e)
			ge = e;
		if (plan_op(plan, UML_NT_FOP_PROTECT,
			    UML_NT_PAGE_NOACCESS, gs, ge - gs, 0) < 0)
			return -1;
	}
	return 0;
}

/* THE LINUX-SHAPED STACK (fault.h, Shelley 154): a fault on an address
 * no VMA covers, inside [stack_limit, stack_top) and near the stack
 * pointer, grows the stack downwards by committing one GROW_UNIT chunk
 * (upstream expand_downwards). Returns:
 *   1  = grew; `plan` carries the MAP op that makes the chunk visible
 *  -1  = below the reservation: kill with plan->kill_why = 'k'
 *        (clean SIGSEGV, upstream semantics — never a silent write)
 *   0  = not a stack fault: the caller falls through to the ordinary
 *        wild-pointer decision.
 */
/* S487 (iii): how many grows were REFUSED. A 0xC00000FD death next to a nonzero
 * count is "the stack wanted to grow and was told no"; next to zero it is some
 * other stack (the thread's own, or the guest's below its floor). */
unsigned long uml_nt_stack_grow_refused;

/* One grow, two doors: the proximity decision above and the covered-page
 * decision below must produce the SAME chunk, the same refusals and the same
 * `plan` op — otherwise the two paths could disagree about what a stack is. */
static int stack_grow_do(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			 unsigned long long addr,
			 struct uml_nt_fault_plan *plan)
{
	unsigned long long start, committed = 0, off;
	int i;

	/* the committed stack's current bottom (the VMA that contains
	 * the top); 0 = none */
	for (i = 0; i < mm->nvma; i++)
		if (addr < mm->vma[i].end && mm->vma[i].end <= mm->stack_top &&
		    (committed == 0 || mm->vma[i].start < committed))
			committed = mm->vma[i].start;
	start = uml_nt_stack_grow_start(mm->stack_limit, committed, addr);
	off = uml_nt_phys_alloc_span(ph, UML_NT_STACK_GROW_UNIT /
					UML_NT_PHYS_RUN_SIZE);
	if (off < 0) {
		uml_nt_stack_grow_refused++;
		plan->kill = 1;
		plan->kill_why = 'a';
		return -1;
	}
	if (uml_nt_vma_add_gen(mm, start, start + UML_NT_STACK_GROW_UNIT,
			       (unsigned long long)off, 0x04u /* RW */, 0,
			       (unsigned long long)uml_nt_phys_gen(ph, off)) < 0) {
		uml_nt_phys_unref(ph, off);
		uml_nt_stack_grow_refused++;
		plan->kill = 1;
		plan->kill_why = '?';
		return -1;
	}
	if (plan_op(plan, UML_NT_FOP_MAP, 0x04u, start,
		    UML_NT_STACK_GROW_UNIT, (unsigned long long)off) < 0) {
		uml_nt_stack_grow_refused++;
		plan->kill = 1;
		plan->kill_why = 'o';
		return -1;
	}
	return 1;
}

int uml_nt_stack_grow(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
		      unsigned long long addr, unsigned long long rsp,
		      struct uml_nt_fault_plan *plan)
{
	int d = uml_nt_stack_want_grow(mm->stack_top, mm->stack_limit, addr,
				       rsp, UML_NT_STACK_GROW_UNIT);

	if (d == 0)
		return 0;
	if (d < 0) {
		uml_nt_stack_grow_refused++;
		plan->kill = 1;
		plan->kill_why = 'k';
		return -1;
	}
	return stack_grow_do(mm, ph, addr, plan);
}

/* S488 (4): a fault INSIDE the stack VMA whose page is not committed is a stack
 * fault even when the proximity rule refuses to call it one. Referee 487 left a
 * 0xC00000FD with grow_refused=0, i.e. the grow path was never offered the
 * fault at all.
 *
 * The three conditions below are what keep this from eating the M3.1 gate: the
 * address must be inside the reservation, the VMA that covers it must be
 * WRITABLE (that test's guard is PROT_NONE, so it still dies), and the page must
 * be a hole in the phys table (not a COW/prot fault of a materialized page).
 * Returns the same 1 / 0 / -1 as uml_nt_stack_grow. */
int uml_nt_stack_grow_covered(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			      unsigned long long addr,
			      struct uml_nt_fault_plan *plan)
{
	const struct uml_nt_vma *v;
	long long off;

	if (mm == 0 || ph == 0 || plan == 0)
		return 0;
	if (mm->stack_top == 0 || mm->stack_limit == 0 ||
	    mm->stack_limit >= mm->stack_top)
		return 0;
	if (addr < mm->stack_limit || addr >= mm->stack_top)
		return 0;
	v = uml_nt_vma_find(mm, addr);
	if (v == 0)
		return 0;	/* no VMA: the ordinary path already grows it */
	if (v->prot != UML_NT_PAGE_READWRITE &&
	    v->prot != UML_NT_PAGE_EXECUTE_READWRITE)
		return 0;	/* M3.1's PROT_NONE guard must stay a SIGSEGV */
	off = uml_nt_vma_translate(mm, addr, 1);
	if (off >= 0 && uml_nt_phys_block_check(ph, off, 1) == 0)
		return 0;	/* the page IS committed: this is not a grow */
	return stack_grow_do(mm, ph, addr, plan);
}

/* Shelley 168: the proactive grow. Called at ANSWER time, where the
 * kernel already has rsp and owns the plan — no round trip, no stall,
 * and every exception that follows (the guest's, the dispatcher's, and
 * our own instrument's #DB) has a committed page to build a frame on.
 *
 * Same discipline as the fault-driven grow: one run, immediately below
 * the committed bottom, inside the reservation, floor = RLIMIT. */
int uml_nt_stack_precommit(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			   unsigned long long rsp, unsigned long long hint_bottom,
			   unsigned long long top_hint,
			   unsigned long long alloc_hint,
			   struct uml_nt_fault_plan *plan)
{
	unsigned long long committed = 0, start = 0, off, vma_top = 0;
	int i, d;

	if (mm == 0 || ph == 0 || plan == 0)
		return 0;
	/* the stub's VirtualQuery answer is the authority on what Windows
	 * has committed (Shelley 168); the VMA scan is the fallback for a
	 * round where the stub had no exception to measure */
	/* Shelley 169: the kernel OWNS the VMA table, so it should not need
	 * the stub to tell it where the stack run starts. The earlier scan
	 * failed only because it demanded `end <= stack_top` — a condition
	 * that is simply false for the run rsp is in. The run containing rsp
	 * IS the committed bottom, and VMA starts are run-aligned by
	 * construction, so the grow target lines up by definition. */
	committed = 0;
	{
		unsigned long long best = 0, best_end = 0;

		for (i = 0; i < mm->nvma; i++) {
			struct uml_nt_vma *v = &mm->vma[i];

			if (rsp >= v->start && rsp < v->end &&
			    v->start >= best) {
				best = v->start;
				best_end = v->end;
			}
		}
		if (best != 0) {
			committed = best;
			vma_top = best_end;
		}
	}
	if (committed == 0)
		committed = hint_bottom;
	/* the kernel's own stack numbers can be 0 for a conn that never
	 * went through the ELF image path; the stub measured them */
	{
		unsigned long long top = mm->stack_top ? mm->stack_top :
			(vma_top ? vma_top : top_hint);
		unsigned long long lim = mm->stack_limit ? mm->stack_limit :
			(committed > UML_NT_STACK_RLIMIT ?
			 committed - UML_NT_STACK_RLIMIT :
			 (alloc_hint ? alloc_hint : 0));

		d = uml_nt_sg_precommit(top, lim, rsp, committed,
					UML_NT_SG_RUN, &start);
	}
	if (d <= 0)
		return d;
	off = uml_nt_phys_alloc_span(ph, UML_NT_SG_RUN / UML_NT_PHYS_RUN_SIZE);
	if (off < 0) {
		/* silence here would look like "headroom was fine" — the
		 * one thing a grow must never do is fail quietly */
		(void)rsp;
		(void)committed;
		return 0;
	}
	if (uml_nt_vma_add_gen(mm, start, start + UML_NT_SG_RUN,
			       (unsigned long long)off, 0x04u /* RW */, 0,
			       (unsigned long long)uml_nt_phys_gen(ph, off)) < 0) {
		uml_nt_phys_unref(ph, off);
		return 0;
	}
	if (plan_op(plan, UML_NT_FOP_MAP, 0x04u, start, UML_NT_SG_RUN,
		    (unsigned long long)off) < 0) {
		/* an OPPORTUNISTIC grow must never kill a conn: if the plan
		 * cannot carry the op, the VMA goes back and the round goes
		 * out as it would have (Shelley 168's discipline — grow
		 * ahead is a courtesy, not a repair). */
		uml_nt_phys_unref(ph, off);
		return 0;
	}
	return 1;
}

/* Shelley 273: the proactive reserve. Same machinery as the opportunistic
 * grow, but the target is a fixed number of bytes below the stack pointer
 * instead of a single headroom check. */
int uml_nt_stack_commit_ahead(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			      unsigned long long rsp,
			      unsigned long long committed,
			      unsigned long long top,
			      unsigned long long limit,
			      unsigned long long want,
			      struct uml_nt_fault_plan *plan)
{
	unsigned long long start = 0;
	long long alloc;
	int d, i, v, p;

	if (mm == 0 || ph == 0 || plan == 0)
		return 0;
	/* Shelley 274: rsp and the committed bottom come from the stub's own
	 * publication — at an action answer the kernel's register copy is
	 * empty, and a scan of the VMA table at that moment finds nothing.
	 * The stub knows; the kernel uses what it said. */
	mm->ca_rsp = rsp;
	mm->ca_committed = committed;
	mm->ca_top = top;
	mm->ca_limit = limit;
	mm->ca_want = want;
	mm->ca_n++;
	/* S88: the memo is keyed on (rsp, plan_n_ops), and only a plan with NO
	 * op still queued may answer "already covered": a VMA in the table does
	 * not prove the stub applied the MAP behind it, so mid-drain the answer
	 * stays 0 (report 387 §1 — the shortcut alone cost an acceptance test). */
	if (mm->ca_stop_rsp == rsp &&
	    mm->ca_stop_ops == (unsigned int)plan->n_ops && plan->n_ops == 0)
		return 2;
	if (rsp == 0 || committed == 0 || top == 0 || limit == 0)
		return 0;
	d = uml_nt_sg_commit_ahead(top, limit, rsp, committed,
				   UML_NT_SG_RUN, want, &start);
	if (d <= 0)
		return d;
	/* Shelley 275: a refusal without a reason costs another run. */
	mm->ca_alloc = 0;
	mm->ca_vma = 0;
	mm->ca_plan = 0;
	mm->ca_nvma = (int)mm->nvma;

	/* Shelley 291 (Astra S5): this helper only ever ADDS a new run-backed
	 * VMA and its MAP. A target that any existing VMA already covers is
	 * not ours to touch: it may be shared, COW, span-backed, dead-ref or
	 * stale, and remapping it — or unref'ing it to "make room" — invents
	 * ownership and can hand a live mapping to a different run. Say
	 * nothing, change nothing, return 0. An occupied target is also not
	 * proof that the reservation is satisfied; that question belongs to
	 * the progress model, not here. */
	for (i = 0; i < mm->nvma; i++) {
		if (mm->vma[i].start == mm->vma[i].end)
			continue;
		if (start < mm->vma[i].end &&
		    start + UML_NT_SG_RUN > mm->vma[i].start) {
			mm->ca_inside = 1;
			/* S36: name the VMA that refused, so "the reserve said
			 * no" is never again an inference. */
			mm->ca_inside_va = mm->vma[i].start;
			mm->ca_inside_end = mm->vma[i].end;
			mm->ca_inside_off = mm->vma[i].run_off +
				(start - mm->vma[i].start);
			return 0;
		}
	}

	/* Capacity preflight, BEFORE anything is allocated: a full plan or a
	 * full table must not leave a run that no VMA owns. The plan's ops and
	 * its copy/kill state stay exactly as they were. */
	if (plan->n_ops >= UML_NT_FAULT_MAX_OPS || mm->nvma >= UML_NT_VMA_MAX)
		return 0;

	/* Signed, and validated before any use: -1 is not an offset. */
	alloc = (long long)uml_nt_phys_alloc_span(ph,
						 UML_NT_SG_RUN /
						 UML_NT_PHYS_RUN_SIZE);
	if (alloc < 0) {
		mm->ca_alloc = (int)(alloc < -32767 ? -1 : alloc);
		{
			int k, free_runs = 0;

			for (k = 0; k < (int)(ph->size >> 16); k++)
				if (ph->refs[k] == 0)
					free_runs++;
			mm->ca_free = free_runs;
		}
		return 0;
	}
	mm->ca_alloc = 1;
	v = uml_nt_vma_add_gen(mm, start, start + UML_NT_SG_RUN,
			       (unsigned long long)alloc, 0x04u, 0,
			       (unsigned long long)uml_nt_phys_gen(ph, alloc));
	mm->ca_vma = v;
	if (v < 0) {
		/* nothing was registered: release only the new run */
		uml_nt_phys_unref(ph, alloc);
		mm->ca_alloc = 0;
		return 0;
	}
	p = plan_op(plan, UML_NT_FOP_MAP, 0x04u, start, UML_NT_SG_RUN,
		    (unsigned long long)alloc);
	mm->ca_plan = p;
	if (p < 0) {
		/* undoing the registration BEFORE releasing its run: no VMA
		 * may survive pointing at a run this helper has released */
		(void)uml_nt_vma_del(mm, start, start + UML_NT_SG_RUN);
		mm->ca_vma = 0;
		uml_nt_phys_unref(ph, alloc);
		mm->ca_alloc = 0;
		return 0;
	}
	mm->ca_plan = 1;
	return 1;
}

/* S36: the margin INSIDE an existing VMA.
 *
 * A fork child inherits the stack VMA its parent had, and the reservation below
 * it can be covered by that same VMA. The add-only reserve refuses to touch it —
 * correctly, because the VMA may be shared, COW or span-backed — so the margin
 * had no way in and the dip pages stayed free (referee 42055980664: mapped=0,
 * alloc=0, committed=0 across the whole window).
 *
 * This is a SECOND path with a narrower contract, and it exists only for that
 * margin: it never adds a VMA, never moves a bound, never allocates, and it
 * refuses unless the range it would map is already owned by the VMA that covers
 * it — same run_off, live refs. Then a MAP op is all the stub needs: the pages
 * become committed without the table changing shape.
 */
/* S39: fill only the GAP between the margin floor and what the conn already
 * covers.
 *
 * A fork child's coverage is the run it was born on — [0x60850000,0x60870000) in
 * the referee — while the PAM dip reaches 0x6082d000. The margin therefore needs
 * the part nobody covers, and only that part: the pages already mapped must not
 * be re-mapped or re-claimed, and a VMA that overlaps an existing one is exactly
 * what the add-only rule refuses (correctly — it may be shared or COW).
 *
 * Gap = [top - margin, lowest VMA start at or above that floor). If it is empty
 * there is nothing to do. One span backs the whole gap, one VMA maps it, and the
 * plan that brings the conn up carries its MAP — so the pages are there before
 * the guest runs, at 3 runs per conn instead of the 8 MiB a full-reservation VMA
 * would cost.
 */
int uml_nt_ca_margin_gap(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			 int runs, unsigned long long *gap_lo_out,
			 unsigned long long *gap_hi_out)
{
	unsigned long long floor, low = 0, gap_lo, gap_hi, need;
	long long off;
	int i, n;

	if (mm == 0 || ph == 0 || runs <= 0)
		return 0;
	if (mm->stack_top <= mm->stack_limit)
		return 0;
	floor = mm->stack_top - (unsigned long long)runs * UML_NT_SG_RUN;
	if (floor < mm->stack_limit)
		floor = mm->stack_limit;
	/* the lowest coverage at or above the floor bounds the gap */
	for (i = 0; i < mm->nvma; i++) {
		if (mm->vma[i].end <= floor || mm->vma[i].start >= mm->stack_top)
			continue;
		if (low == 0 || mm->vma[i].start < low)
			low = mm->vma[i].start;
	}
	gap_hi = low != 0 ? low : mm->stack_top;
	gap_lo = floor;
	if (gap_hi <= gap_lo)
		return 0;			/* already covered */
	need = gap_hi - gap_lo;
	n = (int)(need / UML_NT_SG_RUN);
	if (n <= 0 || (unsigned long long)n * UML_NT_SG_RUN != need)
		return 0;			/* only whole runs */
	if (mm->nvma >= UML_NT_VMA_MAX)
		return 0;
	off = uml_nt_phys_alloc_span(ph, n);
	if (off < 0)
		return 0;
	if (uml_nt_vma_add_gen(mm, gap_lo, gap_hi, (unsigned long long)off,
			       0x04u /* RW */, 0,
			       (unsigned long long)uml_nt_phys_gen(ph, off)) < 0) {
		uml_nt_phys_unref(ph, off);
		return 0;
	}
	if (gap_lo_out != 0)
		*gap_lo_out = gap_lo;
	if (gap_hi_out != 0)
		*gap_hi_out = gap_hi;
	return n;
}

int uml_nt_ca_margin_inside(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			    struct uml_nt_fault_plan *plan,
			    unsigned long long top, unsigned long long limit,
			    int runs, int *why)
{
	int r, added = 0;
	unsigned long long bot = top - UML_NT_SG_RUN;

	if (why != 0)
		*why = 0;
	for (r = 0; r < runs; r++, bot -= UML_NT_SG_RUN) {
		struct uml_nt_vma *v = 0;
		unsigned long long off;
		int i;

		if (bot < limit) {
			if (why != 0)
				*why = UML_NT_CAM_LIMIT;
			break;
		}
		for (i = 0; i < mm->nvma; i++)
			if (bot >= mm->vma[i].start && bot < mm->vma[i].end) {
				v = &mm->vma[i];
				break;
			}
		if (v == 0) {
			if (why != 0) {
				*why = UML_NT_CAM_NOVMA;
				mm->ca_stop_bot = bot;
			}
			break;			/* outside every VMA: not ours */
		}
		off = v->run_off + (bot - v->start);
		if (why != 0) {
			mm->ca_stop_bot = bot;
			mm->ca_stop_v_lo = v->start;
			mm->ca_stop_v_hi = v->end;
			mm->ca_stop_off = off;
			mm->ca_stop_refs = (unsigned)uml_nt_phys_refs(ph,
							      (long long)off);
			mm->ca_stop_runs = (unsigned)(ph->size >>
						      UML_NT_PHYS_RUN_SHIFT);
		}
		/* The range belongs to this VMA by construction; a page that was
		 * never committed simply has no run yet. Claim that exact run —
		 * the placement call keeps the VMA's backing where it is, which
		 * is what a fault-grow would do minus the shape change. */
		/* refs < 1 covers both "free" (0) and "not in the table" (-1): a
		 * range the table does not know is not a range we may map. */
		if (uml_nt_phys_refs(ph, (long long)off) < 1 &&
		    uml_nt_phys_alloc_at(ph, (long long)off, 1) < 0) {
			if (why != 0)
				*why = UML_NT_CAM_CLAIM;
			break;
		}
		if (plan_op(plan, UML_NT_FOP_MAP, 0x04u, bot,
			    UML_NT_SG_RUN, off) < 0) {
			if (why != 0)
				*why = UML_NT_CAM_PLAN;
			break;
		}
		added++;
	}
	return added;
}

int uml_nt_mm_fault(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
		    unsigned long long addr, unsigned type,
		    struct uml_nt_fault_plan *plan)
{
	struct uml_nt_vma *vma;
	unsigned long long page;

	plan->kill = 0;
	plan->kill_why = 0;
	/* S27: a stream with unsent ops is NOT reset — the repair appends to its
	 * tail. Resetting dropped a queued MAP whose VMA was already in the
	 * table; the run then had no view and the teardown's UNMAP for it was
	 * answered 487. Every op the stream carries is an op whose VMA exists,
	 * so the tail must survive. */
	if (!plan->keep_tail)
		plan->n_ops = 0;
	plan->copy_src_off = 0;
	plan->copy_dst_off = 0;
	plan->cap_gen_src = 0;
	plan->cap_gen_dst = 0;
	plan->copy_src_refs = 0;

	/* The sub-run PROT_NONE guard (M4 slice 5): ANY access inside
	 * one is a guest bug the guard exists to catch — real SIGSEGV
	 * (ACCERR at the delivery), never auto-repair. */
	if (uml_nt_guard_hit(mm, addr))
		KILL('g');

	vma = uml_nt_vma_find(mm, addr);
	if (vma == 0)
		KILL('w'); /* wild pointer — SIGSEGV semantics at M4 */

	page = addr & ~(UML_NT_FAULT_PAGE_SIZE - 1);
	if (page < vma->start || page + UML_NT_FAULT_PAGE_SIZE > vma->end)
		KILL('b'); /* run-multiple VMAs make this unreachable */

	/* Map 049 item 2 — ownership guard: a live VMA whose backing
	 * run shows 0 refs is a STOLEN run (an unbalanced drop freed
	 * it under this mm — the run 0x28b0000 double-claim class).
	 * Every repair below would read/write foreign bytes: kill
	 * loud. The [phys] event lines name the thief. */
	if (uml_nt_phys_refs(ph, (long long)page_run_off(vma, page)) == 0)
		KILL('z');

	switch (type) {
	case UML_NT_FAULT_READ:
		/* Reads never copy: restore the effective protection.
		 * A read fault on an unreadable VMA is a guest bug —
		 * kill instead of looping. */
		if (!uml_nt_prot_readable(vma->prot))
			KILL('r');
		if (plan_op(plan, UML_NT_FOP_PROTECT,
			    uml_nt_vma_effective_prot(vma, ph), page,
			    UML_NT_FAULT_PAGE_SIZE, 0) < 0)
			KILL('o');
		return 0;

	case UML_NT_FAULT_EXEC:
		/* Executable VMAs carry exec prot; a DEP fault on a
		 * non-exec VMA is a guest bug — kill, don't loop. */
		if (!uml_nt_prot_execable(vma->prot))
			KILL('x');
		if (plan_op(plan, UML_NT_FOP_PROTECT,
			    uml_nt_vma_effective_prot(vma, ph), page,
			    UML_NT_FAULT_PAGE_SIZE, 0) < 0)
			KILL('o');
		return 0;

	case UML_NT_FAULT_WRITE: {
		unsigned long long s, e, span_base, run_start, mid_s, mid_e;
		unsigned long long old_run, new_run;
		unsigned prot;
		int rc;

		if (!uml_nt_prot_writable(vma->prot))
			KILL('p'); /* true RO violation — SIGSEGV at M4 */

		if (!(vma->flags & UML_NT_VMA_COW) ||
		    uml_nt_phys_refs(ph, (long long)page_run_off(vma, page)) <= 1) {
			/* COW-BREAK WITNESS (M5.6a): the private-page
			 * path restores WRITING on the run — legal ONLY
			 * when the run is truly private (refs <= 1). A
			 * non-COW VMA (the flag lost somewhere) on a
			 * SHARED run reaches here and the restore-W
			 * remap hands the sharer's memory to this
			 * guest's writes — the heap-trasher stomp.
			 * Pure file: record for the caller's log. */
			if (uml_nt_phys_refs(ph,
			    (long long)page_run_off(vma, page)) >= 2) {
				uml_nt_cowbreak_faults++;
				uml_nt_cowbreak_va = page;
				uml_nt_cowbreak_run =
					page_run_off(vma, page);
				uml_nt_cowbreak_refs =
					uml_nt_phys_refs(ph,
					    (long long)
					    page_run_off(vma, page));
				uml_nt_cowbreak_prot = vma->prot;
				uml_nt_cowbreak_flags = vma->flags;
			}
			/* Private page: restore write protection. The
			 * section is fully committed (pagefile-section
			 * analogue of upstream's memfd: untouched pages
			 * read zero) — no alloc needed. */
			if (plan_op(plan, UML_NT_FOP_PROTECT, vma->prot,
				    page, UML_NT_FAULT_PAGE_SIZE, 0) < 0)
				KILL('o');
			return 0;
		}

		/* COW: copy the faulting RUN private, split the VMA at
		 * its run boundaries, remap the pieces. */
		s = vma->start;
		e = vma->end;
		span_base = vma->run_off;
		prot = vma->prot;
		old_run = page_run_off(vma, page);

		new_run = (unsigned long long)uml_nt_phys_alloc(ph);
		if (new_run == (unsigned long long)-1)
			KILL('a'); /* loud: physmem exhausted */
		/* alloc returns the byte offset already (run-aligned) */

		plan->copy_src_off = old_run;
		plan->copy_dst_off = new_run;
		/* K6 [flatwr]: the gens captured at translate time (the
		 * src still claims this mm; the dst is fresh from the
		 * alloc) — the serve_conn copy site compares them at
		 * write time. */
		plan->cap_gen_src = (unsigned long long)
			uml_nt_phys_gen(ph, (long long)old_run);
		plan->cap_gen_dst = (unsigned long long)
			uml_nt_phys_gen(ph, (long long)new_run);
		/* D26: snapshot the PRE-SPLIT refs — the split below
		 * unrefs the caller's own claim, so anyone asking
		 * afterwards sees one less than the sharing degree
		 * the copy mode needs. */
		plan->copy_src_refs = (unsigned int)
			uml_nt_phys_refs(ph, (long long)old_run);

		rc = uml_nt_vma_cow_split(mm, ph, vma, page, new_run);
		if (rc < 0) {
			uml_nt_phys_unref(ph, (long long)new_run);
			KILL('s'); /* table full — loud */
		}

		run_start = page & ~(UML_NT_PHYS_RUN_SIZE - 1);
		mid_s = run_start > s ? run_start : s;
		mid_e = run_start + UML_NT_PHYS_RUN_SIZE < e ?
			run_start + UML_NT_PHYS_RUN_SIZE : e;

		if (plan_op(plan, UML_NT_FOP_UNMAP, 0, s, e - s, 0) < 0)
			KILL('o');
		if (mid_s > s &&
		    plan_op(plan, UML_NT_FOP_MAP,
			    uml_nt_prot_readonly(prot), s, mid_s - s,
			    span_base) < 0)
			KILL('o');
		if (plan_op(plan, UML_NT_FOP_MAP, prot, mid_s, mid_e - mid_s,
			    new_run) < 0)
			KILL('o');
		if (mid_e < e &&
		    plan_op(plan, UML_NT_FOP_MAP,
			    uml_nt_prot_readonly(prot), mid_e, e - mid_e,
			    span_base + (mid_e - s)) < 0)
			KILL('o');
		if (plan_guards(mm, plan, s, e) < 0)
			KILL('o');
		return 0;
	}

	default:
		KILL('?'); /* unknown access class — the NT contract
			    * grew, or the record is garbage */
	}

kill:
	plan->kill = 1;
	plan->n_ops = 0;
	plan->copy_src_off = 0;
	plan->copy_dst_off = 0;
	plan->cap_gen_src = 0;
	plan->cap_gen_dst = 0;
	plan->copy_src_refs = 0;
	return -1;
}

int uml_nt_stack_window_plan(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			     unsigned long long rsp,
			     struct uml_nt_fault_op *ops, int max_ops)
{
	struct uml_nt_vma *vma;
	unsigned long long lo, hi, cur, run;
	unsigned prot;
	int n = 0;

	/* The stack VMA owns [start, rsp) — find it by rsp-1, the last
	 * stack byte (M3.3 lesson: a naive "contains rsp" test puts
	 * the fork rsp into the guard run). */
	if (rsp < 2)
		return 0;
	vma = uml_nt_vma_find(mm, rsp - 1);
	if (vma == 0 || !uml_nt_prot_writable(vma->prot))
		return 0;

	/* Effective prot: a COW-shared stack run re-asserts READ-ONLY
	 * (fork semantics — the first write must fault into the COW
	 * machinery); the M3.3 eager stack copy makes this the
	 * non-case for the rsp VMA at fork time, so a RO assertion
	 * here is an invariant sighting the caller logs. */
	prot = uml_nt_vma_effective_prot(vma, ph);

	/* The window: GROW_AHEAD below the trap rsp (the dispatch
	 * state + the handler's own frames live there), through the
	 * page containing rsp-1 — clamped into the VMA. */
	lo = (rsp >= UML_NT_STACK_GROW_AHEAD) ?
		rsp - UML_NT_STACK_GROW_AHEAD : 0;
	lo &= ~(UML_NT_FAULT_PAGE_SIZE - 1);
	if (lo < vma->start)
		lo = vma->start;
	hi = ((rsp - 1) & ~(UML_NT_FAULT_PAGE_SIZE - 1)) +
		UML_NT_FAULT_PAGE_SIZE;
	if (hi > vma->end)
		hi = vma->end;
	if (lo >= hi)
		return 0;

	/* Map-049 ownership: every run the window touches must show
	 * refs > 0 — a PROTECT op would not read/write bytes, but a
	 * zero-ref window is exactly the stolen-run shape (an
	 * unbalanced drop freed the backing under a live mm). */
	for (run = vma->run_off + ((lo - vma->start) /
				   UML_NT_PHYS_RUN_SIZE) *
			  UML_NT_PHYS_RUN_SIZE;
	     run < vma->run_off + (hi - vma->start);
	     run += UML_NT_PHYS_RUN_SIZE) {
		if (uml_nt_phys_refs(ph, (long long)run) == 0)
			return -1;
	}

	/* Emit the guard-free segments as merged PROTECT ops (guards
	 * keep their NOACCESS: the guard state is the fault truth, the
	 * view must match it — vma.h note; the decider's own
	 * plan_guards re-apply runs after these in the COW plans). */
	for (cur = lo; cur < hi;) {
		unsigned long long seg_end = cur + UML_NT_FAULT_PAGE_SIZE;

		if (uml_nt_guard_hit(mm, cur)) {
			cur = seg_end;
			continue;
		}
		while (seg_end < hi && !uml_nt_guard_hit(mm, seg_end))
			seg_end += UML_NT_FAULT_PAGE_SIZE;
		if (n < max_ops) {
			ops[n].op = UML_NT_FOP_PROTECT;
			ops[n].prot = prot;
			ops[n].va = cur;
			ops[n].len = seg_end - cur;
			ops[n].off = 0;
		}
		n++;
		cur = seg_end;
	}
	return (n > max_ops) ? -2 : n;
}

int uml_nt_mm_init_plan(const struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			struct uml_nt_fault_plan *plan)
{
	int i;

	plan->kill = 0;
	plan->kill_why = 0;
	plan->n_ops = 0;
	plan->copy_src_off = 0;
	plan->copy_dst_off = 0;
	plan->cap_gen_src = 0;
	plan->cap_gen_dst = 0;
	plan->copy_src_refs = 0;

	if (mm->nvma > UML_NT_FAULT_MAX_OPS ||
	    mm->nvma + mm->nguard > UML_NT_FAULT_MAX_OPS)
		return -1;
	for (i = 0; i < mm->nvma; i++) {
		const struct uml_nt_vma *v = &mm->vma[i];
		unsigned long long off, end_off;

		/* Map 049 item 2: refuse to map a VMA whose run the
		 * table no longer counts (stolen at an unbalanced
		 * drop) — the child would boot on foreign bytes.
		 * kill_why='z' for the caller's log. Check EVERY run
		 * of a multi-run VMA, not just run_off. */
		end_off = v->run_off + (v->end - v->start);
		for (off = v->run_off; off < end_off;
		     off += UML_NT_PHYS_RUN_SIZE) {
			if (uml_nt_phys_refs(ph, (long long)off) == 0) {
				plan->kill_why = 'z';
				return -1;
			}
		}
		if (plan_op(plan, UML_NT_FOP_MAP,
			    uml_nt_vma_effective_prot(v, ph),
			    v->start, v->end - v->start, v->run_off) < 0)
			return -1;
	}
	/* COW-BREAK AUDIT (M5.6a, cowwatch 37014552047/37017936382):
	 * the writer = a fork child WRITING ITS OWN heap at nr=56
	 * (clone) through ITS OWN mapping — the run was SHARED
	 * (refs>=2) and the child's view was mapped WRITABLE: the
	 * write skipped the COW fault and ate the sharer's heap
	 * (the deterministic fd=0x1a bk=0x8000 = the same malloc
	 * arena field at the same heap VA every process gets).
	 * Audit the emitted MAP ops across every run they cover:
	 * writable + shared = the break, recorded for the caller's
	 * log (pure file: no os_info). */
	{
		int ai;

		uml_nt_cowbreak_audit_count = 0;
		for (ai = 0; ai < plan->n_ops; ai++) {
			struct uml_nt_fault_op *ao = &plan->ops[ai];
			unsigned long long off, end_off;

			if (ao->op != UML_NT_FOP_MAP ||
			    !uml_nt_prot_writable(ao->prot))
				continue;
			end_off = ao->off + ao->len;
			for (off = ao->off; off < end_off;
			     off += UML_NT_PHYS_RUN_SIZE) {
				if (uml_nt_phys_refs(ph,
					    (long long)off) < 2)
					continue;
				if (uml_nt_cowbreak_audit_count == 0) {
					uml_nt_cowbreak_va = ao->va +
						(off - ao->off);
					uml_nt_cowbreak_run = off;
					uml_nt_cowbreak_refs =
						uml_nt_phys_refs(ph,
						    (long long)off);
				}
				uml_nt_cowbreak_audit_count++;
			}
		}
	}
	/* The fork child inherits the parent's guards (vma.h): the
	 * fresh views come up at the VMA prots — re-apply NOACCESS so
	 * the tripwires survive the clone. */
	if (plan_guards(mm, plan, 0, ~0ull) < 0)
		return -1;
	return 0;
}

/* ---- M5.6a root-cause fix: the table<->view swap window airtight --
 *
 * dl18 (37512134759, [tcekey] verdict MATCH) named the tear's
 * formation class: stores a guest issued in the run-migration window
 * land in a backing the VMA table no longer owns — the run-granular
 * lost-update (a tcache_put's two CHUNK-side stores vanished while
 * its two STRUCT-side stores landed, the loss straddling the piece
 * boundary). The stub's views are built ONLY by plan ops streaming
 * from the table, so that window is exactly "a view op that does not
 * match the table": an op silently DROPPED by a full plan (the K3
 * uaccess-fixup precedent, referee 37137513174: "a plan overflow
 * AFTER the copy+split left the stub's view stranded on the OLD
 * run"), a view STRANDED by the one-UNMAP-multi-view munmap geometry
 * (UnmapViewOfFile releases the WHOLE view at map_va — one op for a
 * multi-VMA range left every later VMA's view alive over dropped,
 * recycled runs), or a STALE op issued after the table moved under
 * it. The pure helpers below are the fix's protocol core
 * (host-tested in test_mm.c): reserve the capacity BEFORE the table
 * moves, enumerate the COMPLETE view-release set, guard every MAP
 * at apply time against the table's truth, and — the composed-plan
 * refinement (the scrutiny blocker on 6d3c932) — validate each MAP
 * against the state the plan ITSELF produces: a composed plan can
 * queue several COW surgeries before op 0 streams, so an
 * intermediate MAP superseded by a later same-base UNMAP in the
 * SAME plan is a legal transition, while a MAP whose view
 * SURVIVES the plan must still be final-table-backed. */
int uml_nt_fault_plan_reserve(const struct uml_nt_fault_plan *plan,
			      int need)
{
	if (plan == (const struct uml_nt_fault_plan *)0 || need < 0)
		return -1;
	if (plan->n_ops + need > UML_NT_FAULT_MAX_OPS)
		return -1;
	return 0;
}

int uml_nt_fault_op_backed(const struct uml_nt_fault_op *op,
			   const struct uml_nt_mm *mm)
{
	long long lo, hi;

	if (op == (const struct uml_nt_fault_op *)0 ||
	    mm == (const struct uml_nt_mm *)0)
		return 0;
	if (op->op != UML_NT_FOP_MAP)
		return 1; /* PROTECT/UNMAP carry no backing claim */
	if (op->len < 8)
		return 0;
	/* Both endpoints: a MAP op's range is always exactly one
	 * VMA (every producer pairs it with its own vma_add /
	 * cow_split piece), so the first and last qword must both
	 * translate to the op's own span. A table that moved under
	 * the op (re-home, munmap, a later fixup) breaks one of the
	 * two — the refused-op signal. */
	lo = uml_nt_vma_translate(mm, op->va, 8);
	if (lo < 0)
		return 0;
	hi = uml_nt_vma_translate(mm, op->va + op->len - 8, 8);
	if (hi < 0)
		return 0;
	return (unsigned long long)lo == op->off &&
	       (unsigned long long)hi == op->off + op->len - 8;
}

int uml_nt_fault_op_superseded(const struct uml_nt_fault_op *op,
			       const struct uml_nt_fault_plan *plan)
{
	int i, self;

	if (op == (const struct uml_nt_fault_op *)0 ||
	    plan == (const struct uml_nt_fault_plan *)0)
		return 0;
	if (op->op != UML_NT_FOP_MAP)
		return 0; /* PROTECT/UNMAP establish no view */
	self = (int)(op - &plan->ops[0]);
	if (self < 0 || self >= plan->n_ops)
		return 0; /* not a member of this plan */
	/* Release-at-base: UnmapViewOfFile tears the view AT the
	 * given va down whole (the stub's do_action), so a later
	 * same-base UNMAP releases exactly the view this MAP
	 * establishes — views at one base alternate UNMAP/MAP, and
	 * a re-MAP at an occupied base would fail outright. */
	for (i = self + 1; i < plan->n_ops; i++)
		if (plan->ops[i].op == UML_NT_FOP_UNMAP &&
		    plan->ops[i].va == op->va)
			return 1;
	return 0;
}

int uml_nt_fault_op_allowed(const struct uml_nt_fault_op *op,
			    const struct uml_nt_fault_plan *plan,
			    const struct uml_nt_mm *mm)
{
	/* The two legal MAP classes at apply time: a view that
	 * SURVIVES the plan must be backed by the table's own run
	 * (the final-backing invariant), and a view the plan itself
	 * releases before it completes may transition through a
	 * backing the final table no longer owns (the corrective
	 * ops queued behind it repair the view state — the guest
	 * stays parked while the plan streams, so nothing observes
	 * the transient view). Anything else would strand a
	 * wrong-backed view: refuse. */
	if (uml_nt_fault_op_backed(op, mm))
		return 1;
	return uml_nt_fault_op_superseded(op, plan);
}

int uml_nt_fault_munmap_views(const struct uml_nt_mm *mm,
			      unsigned long long s, unsigned long long e,
			      struct uml_nt_fault_op *ops, int max)
{
	int i, n = 0;

	if (mm == (const struct uml_nt_mm *)0 || s >= e)
		return 0;
	for (i = 0; i < mm->nvma; i++) {
		unsigned long long vs = mm->vma[i].start;
		unsigned long long ve = mm->vma[i].end;

		if (vs >= e || ve <= s)
			continue; /* disjoint */
		if (vs < s || ve > e)
			return -2; /* partial VMA — whole views only */
		if (n >= max)
			return -1;
		if (ops != (struct uml_nt_fault_op *)0) {
			ops[n].op = UML_NT_FOP_UNMAP;
			ops[n].prot = 0;
			ops[n].va = vs;
			ops[n].len = ve - vs;
			ops[n].off = 0;
		}
		n++;
	}
	return n;
}

/* ---- K6 (M5.6a, cowcopy-race-class-fix): the view ledger ----
 * See fault.h's block comment for the class conviction (dl26
 * 37539992560: the tcache_put pair in the abandoned source run —
 * a writable view the re-homing plan never released). Pure
 * logic, host-tested in test_mm.c test_release_set. */
int uml_nt_view_track(struct uml_nt_view *vs, int *n, int max,
		      unsigned long long va, unsigned long long len,
		      unsigned long long off, unsigned prot)
{
	int i;

	if (vs == (struct uml_nt_view *)0 || n == (int *)0 ||
	    va == 0 || len == 0)
		return -1;
	for (i = 0; i < *n; i++) {
		if (vs[i].va != va)
			continue;
		vs[i].len = len;
		vs[i].off = off;
		vs[i].prot = prot;
		return 0;
	}
	if (*n >= max)
		return -1;
	vs[*n].va = va;
	vs[*n].len = len;
	vs[*n].off = off;
	vs[*n].prot = prot;
	(*n)++;
	return 0;
}

int uml_nt_view_region_covered(const struct uml_nt_view *vs, int n,
			       unsigned long long base,
			       unsigned long long len)
{
	unsigned long long pos = base;

	if (vs == (const struct uml_nt_view *)0 || n <= 0 ||
	    len == 0)
		return 0;
	while (pos < base + len) {
		int i, hit = 0;

		for (i = 0; i < n; i++) {
			if (pos >= vs[i].va &&
			    pos < vs[i].va + vs[i].len) {
				pos = vs[i].va + vs[i].len;
				hit = 1;
				break;
			}
		}
		if (!hit)
			return 0;
	}
	return 1;
}

int uml_nt_fault_augment_release_set_from(struct uml_nt_fault_plan *plan,
					    const struct uml_nt_view *vs, int n,
					    int start)
{
	int i, inserted = 0;

	if (plan == (struct uml_nt_fault_plan *)0 ||
	    vs == (const struct uml_nt_view *)0)
		return 0;
	/* M5.6a (140): the mid-drain merge — only UNISSUED unmaps
	 * (index >= start) trigger; insertions land past start, so
	 * the drain position is preserved. start <= 0 = the full
	 * prime-time pass. */
	i = start > 0 ? start : 0;
	while (i < plan->n_ops) {
		int v, added = 0;

		if (plan->ops[i].op != UML_NT_FOP_UNMAP ||
		    plan->ops[i].len == 0) {
			i++;
			continue;
		}
		/* reverse ledger walk: each insert lands directly
		 * after the trigger, so descending order leaves the
		 * extras in LEDGER order (deterministic op streams —
		 * same coverage either way, all before any re-MAP) */
		for (v = n - 1; v >= 0; v--) {
			int j, released;

			if (vs[v].va == 0 || vs[v].len == 0)
				continue;
			if (vs[v].va >= plan->ops[i].va +
					    plan->ops[i].len ||
			    vs[v].va + vs[v].len <= plan->ops[i].va)
				continue; /* disjoint from the release */
			/* The plan's own UNMAPs (original + the
			 * extras already inserted) release at
			 * bases — a view whose base is covered
			 * needs no second op. */
			released = 0;
			for (j = 0; j < plan->n_ops; j++) {
				if (plan->ops[j].op == UML_NT_FOP_UNMAP &&
				    plan->ops[j].va == vs[v].va) {
					released = 1;
					break;
				}
			}
			if (released)
				continue;
			if (plan->n_ops >= UML_NT_FAULT_MAX_OPS)
				return -1;
			/* Insert directly AFTER the triggering UNMAP:
			 * every release lands before the plan's later
			 * re-MAPs, so a surviving view can never
			 * collide with a fresh mapping at the occupied
			 * range. Explicit shift loop — the file stays
			 * pure (no libc; vma.c's convention). */
			for (j = plan->n_ops; j > i + 1; j--)
				plan->ops[j] = plan->ops[j - 1];
			plan->ops[i + 1].op = UML_NT_FOP_UNMAP;
			plan->ops[i + 1].prot = 0;
			plan->ops[i + 1].va = vs[v].va;
			plan->ops[i + 1].len = vs[v].len;
			plan->ops[i + 1].off = 0;
			plan->n_ops++;
			inserted++;
			added++;
		}
		/* step past the triggering op AND its inserted
		 * releases (they are complete by construction and
		 * never re-trigger) */
		i += added + 1;
	}
	return inserted;
}

int uml_nt_fault_augment_release_set(struct uml_nt_fault_plan *plan,
				     const struct uml_nt_view *vs, int n)
{
	return uml_nt_fault_augment_release_set_from(plan, vs, n, 0);
}

/* M5.6a (to-shelley 140 — stream atomicity): the merge re-arm at a
 * TRAP context. The stub waits for this round's answer, so NO op is
 * in flight (unlike the PROT_DONE context, whose count carries the
 * not-yet-consumed report — the +1 there is deliberate): the
 * remaining stream is exactly the unissued tail. */
int uml_nt_fault_plan_left_at_trap(const struct uml_nt_fault_plan *plan,
				   int plan_next)
{
	if (plan == (const struct uml_nt_fault_plan *)0 ||
	    plan->n_ops <= 0)
		return 0;
	if (plan_next <= 0)
		return plan->n_ops;
	if (plan_next >= plan->n_ops)
		return 0;
	return plan->n_ops - plan_next;
}

/* K6 (M5.6a, feature cowcopy-race-class-fix, dlW 37576991123 / dlX
 * 37579340518 — the RETIRE-LOST verdict): the deferred-copy
 * decision. The fault-path COW copy AND the brk re-home bulk copy
 * (stub_ctl.c's conn descriptor, kind 2) run at the teardown/re-map
 * boundary of their own plan's drain (see fault.h's block comment):
 * NOT while release ops still stream — every release of the source's
 * views must have applied before the snapshot is taken. The caller
 * owns the "a copy is pending" gate (serve_conn's drain hook:
 * copy_pend_kind != 0 — the brk plan carries no plan-level copy
 * directive); this predicate answers only WHEN: due once the next
 * op to issue is not a release (the re-MAP phase begins — the
 * plan's release ops all precede its re-MAPs, uml_nt_fault_augment_
 * release_set's insertion order) or at drain end (the fallback).
 * Pure logic, host-tested in test_mm.c (test_copy_due). */
int uml_nt_fault_copy_due(const struct uml_nt_fault_plan *plan,
			  int plan_next)
{
	if (plan == (const struct uml_nt_fault_plan *)0 ||
	    plan->n_ops == 0)
		return 0;
	if (plan_next >= plan->n_ops)
		return 1;  /* every op issued/applied — the drain-end
			    * fallback (a copy plan with no re-MAPs is
			    * degenerate, but the copy must still run
			    * before the guest resumes) */
	if (plan->ops[plan_next].op == UML_NT_FOP_UNMAP)
		return 0;  /* a release is still queued at this index:
			    * the source view teardown is not done */
	return 1;     /* the re-MAP phase begins: every release has
		       * applied (the plan's op stream confirms one op
		       * per round-trip) — copy NOW, before any new
		       * view of the source's range issues */
}

int uml_nt_fault_copy_mode(unsigned int src_refs)
{
	return src_refs >= 2 ? 2 : 1;
}

int uml_nt_fault_map_covers(const struct uml_nt_fault_op *op,
			    unsigned long long va,
			    unsigned long long len)
{
	if (op == 0 || op->op != UML_NT_FOP_MAP || len == 0)
		return 0;
	return op->va < va + len && va < op->va + op->len;
}

