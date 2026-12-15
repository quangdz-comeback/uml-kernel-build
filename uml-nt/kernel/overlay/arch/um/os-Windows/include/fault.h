/* SPDX-License-Identifier: GPL-2.0 */
/*
 * fault.h — guest page-fault decision (M3.2), uml-nt.
 *
 * Upstream analogue: arch/um/kernel/tlb.c fault handling + the VMA
 * walk in handle_mm_fault() — on Linux the host MMU delivers a
 * SIGSEGV/SIGTRAP and the kernel consults its VMA tree. On NT the
 * stub's VEH delivers STATUS_ACCESS_VIOLATION with the access class +
 * faulting VA; uml_nt_mm_fault() consults the per-mm VMA manager
 * (vma.h) and produces a PLAN: the stub ops (unmap/map/protect) that
 * fix the guest view, plus a kernel-side copy directive for COW.
 *
 * Geometry contract (vma.h): VMAs are 64K-run multiples — the guest
 * kernel 64K-aligns every mapping (upstream UML constrains guest VA
 * layout for host-side reasons the same way). That keeps every
 * MapViewOfFile offset 64K-aligned through any COW split.
 *
 * Pure logic, no kernel includes: the unit test compiles fault.c
 * standalone on Linux CI (same pattern as scan_patch.c).
 */
#ifndef __UM_OS_WINDOWS_FAULT_H
#define __UM_OS_WINDOWS_FAULT_H

#include <vma.h>

#ifndef UML_NT_FAULT_PAGE_SIZE /* owned by vma.h since M4 slice 5 */
#define UML_NT_FAULT_PAGE_SIZE 0x1000ull /* guest page granularity */
#endif

/* ExceptionInformation[0] access classes for STATUS_ACCESS_VIOLATION
 * (NT exception record contract; 8 = DEP — execute on non-exec page). */
#define UML_NT_FAULT_READ  0u
#define UML_NT_FAULT_WRITE 1u
#define UML_NT_FAULT_EXEC  8u
#define UML_NT_FAULT_WATCHPT 0x10u /* v13 DR watchpoint report (no
				    * repair; the store already
				    * landed — pure witness) */
#define UML_NT_FAULT_STEP 0x20u
#define UML_NT_FAULT_DREXEC 0x40u  /* v19 DR execute breakpoint (the
				    * #DB lands BEFORE the instruction;
				    * fault_addr = the entry rip) */    /* v18 TF trace step (no repair:
				    * the guest is being single-
				    * stepped on purpose, one
				    * instruction per round) */

/* Stub ops in a plan — the codes ARE the stub actions (1:1 with
 * UML_STUB_ACTION_*; test_mm asserts the mirroring). */
#define UML_NT_FOP_PROTECT 1u
#define UML_NT_FOP_MAP     3u
#define UML_NT_FOP_UNMAP   4u

/* COW-BREAK AUDIT (M5.6a): uml_nt_mm_init_plan counts the emitted
 * MAP ops that map a SHARED run (refs >= 2) WRITABLE — a write
 * through such a view skips the COW fault and eats the sharer's
 * memory (the heap-trasher class: cowwatch runs 37014552047 +
 * 37017936382 — the writer = the fork child's own malloc init at
 * nr=56/clone, rip = the glibc clone wrapper). Pure-file globals:
 * the caller logs them at the INIT round. */
extern int uml_nt_cowbreak_audit_count;
extern unsigned long long uml_nt_cowbreak_va, uml_nt_cowbreak_run;
extern int uml_nt_cowbreak_refs;

/* The FAULT-side witness: a write fault on a non-COW VMA whose run is
 * SHARED (refs >= 2) = the restore-W remap stomps the sharer's memory
 * (the heap-trasher stomp itself). The caller (owning the round:
 * pid/nr/ret/rip) prints when uml_nt_cowbreak_faults increments. */
extern int uml_nt_cowbreak_faults;
extern unsigned int uml_nt_cowbreak_prot, uml_nt_cowbreak_flags;

/* 098 δ: kernel-direct write census. Called by every bulk-write site
 * (fork seed/eager copies, the brk re-home, the sweep patcher, the
 * zero fills) with the physmem offset + length it is about to write;
 * prints when the range touches a cowwatch-armed run. stub_ctl.c
 * owns the ring. */
void uml_nt_cowwatch_touch(unsigned long long off, unsigned long long len,
			   const char *what);

/* UNMAP + up to 3 MAP pieces (COW split), or an INIT plan: one MAP
 * per VMA + guard NOACCESS protects. The plan is kernel-side only
 * (the stub sees ONE op per round-trip), so the cap is memory, not
 * protocol: it lives embedded in the conn (kzalloc) — 256 ops * 32B
 * = 8KB, no kernel-stack copies.
 *
 * 64 was the hazard-3 slice number and it broke the fork re-protect
 * (run 36787150906): the fork answer re-protects the parent's
 * writable COW views read-only at 2 ops per view — 64 ops capped
 * that at EXACTLY 32 views ("fork: re-protected 32 parent view(s)"
 * on every fork), and the rest of the parent's ~40 writable views
 * kept their WRITABLE stub views over runs shared with the child.
 * The parent's post-fork writes then landed on the child's pages
 * without faulting — no COW machinery — and the child read torn
 * malloc metadata (wild list nodes 0x61432 / -1 in the executors,
 * SIGSEGV 'w'). 256 covers the systemd boot: ~50 VMAs (INIT plans),
 * ~40 writable views * 2 ops, plus the uaccess fixup bursts (4 per
 * COW run fixed mid-syscall). */
#define UML_NT_FAULT_MAX_OPS 768

/* The VEH dispatch window (c00000fd fix, archive 065 work order):
 * Windows builds the exception dispatch state (EXCEPTION_RECORD +
 * full CONTEXT + xstate, ~12KB) on the guest stack BELOW the trap
 * rsp at EVERY trap, and the stub's own VEH handler + do_action
 * frames push deeper still (ntdll MapViewOfFileEx/VirtualProtect run
 * mid-answer). When the committed (RW) extent below the trap rsp is
 * smaller than that, the dispatch machinery itself faults and NT
 * latches STATUS_STACK_OVERFLOW (c00000fd) — an exception class the
 * stub's VEH does not own ("UNOWNED exception c00000fd", 3/8 runs of
 * session R15/R16, byte-identical: RW region = [rsp-page, stack top),
 * everything below non-RW inside the very same mapped view). Only
 * kernel-queued OPS change stub views, so only op-carrying rounds
 * can break the window: the kernel re-asserts it at every
 * op-carrying answer (uml_nt_stack_window_plan, called from
 * serve_conn). Spawn needs nothing extra: the INIT plan maps whole
 * VMAs, so a fresh conn's stack run starts fully RW. */
#define UML_NT_STACK_GROW_AHEAD 0x4000ull /* 16KB below the trap rsp */

/* ============================================================
 * THE LINUX-SHAPED STACK (Shelley's ruling on to-shelley 154).
 *
 * Upstream a process starts with a stack VMA whose *reservation* is
 * RLIMIT_STACK (8 MiB, the getrlimit default) while only the top
 * pages are committed; a fault below the committed start grows it
 * downwards (`expand_downwards`, guarded by the rsp proximity check)
 * and a fault below the reservation is a clean SIGSEGV.
 *
 * uml-nt instead mapped ONE 64 KiB run for the stack, directly above
 * the interpreter's mapping, whose views we keep RWX. That silently
 * turns any stack excursion deeper than 64 KiB into a write into
 * ld.so's own text: referees 40114317847/40122644293 caught the lazy
 * binding resolver (`and $-64,%rsp` + `sub _rtld_global_ro+0x1b0`,
 * a 0x9c0-byte XSAVE area) running with rsp ALREADY inside that text
 * and then the whole NSS/PAM call chain pushing into it — the
 * 258-byte footprint, the wild entry, the login death. A real Linux
 * stack absorbs all of it.
 *
 * So: reservation = 8 MiB below the same top, commitment = lazy in
 * GROW_UNIT chunks (reservation is NOT commitment — mem=120M stands),
 * beyond the reservation = SIGSEGV with upstream semantics.
 * ============================================================ */
#define UML_NT_STACK_RLIMIT	(8ull << 20)	/* RLIMIT_STACK default */
/* One RUN per fault: the run that faulted is by definition uncovered
 * (VMAs are run-granular), so a growth can never collide with a
 * neighbouring VMA — a 512 KiB chunk could, and did kill the host
 * kernel's own boot (CI M3 run 40139934966: kill '?'). Large
 * excursions simply fault once per run. */
#define UML_NT_STACK_GROW_UNIT	(UML_NT_PHYS_RUN_SIZE)	/* 64 KiB */
/* `address + 65536 + 32 * sizeof(unsigned long) >= sp` is what
 * expand_downwards() requires before it believes a fault is a stack
 * access at all; anything further below rsp stays an ordinary wild
 * pointer. */
#define UML_NT_STACK_NEAR	(64ull << 10)

/* Is `addr` (which no VMA covers) a stack growth request?
 *  1 = yes, grow down (caller commits a chunk)
 * -1 = below the reservation: clean SIGSEGV
 *  0 = not ours: the ordinary wild-pointer decision */
static inline int uml_nt_stack_want_grow(unsigned long long top,
					 unsigned long long limit,
					 unsigned long long addr,
					 unsigned long long rsp,
					 unsigned long long unit)
{
	if (top == 0 || limit == 0 || limit >= top)
		return 0;
	/* PROXIMITY FIRST (CI M3 run 40140365399: the M3.1 guard test
	 * probes a PROT_NONE guard 0x7 MiB below the stack pointer; a
	 * "below the floor = SIGSEGV" test that ran first killed it
	 * before uml_nt_mm_fault could see the guard). Only an address
	 * that could be the stack pointer's own growth is ours at all. */
	if (rsp == 0 || addr + UML_NT_STACK_NEAR + 0x100 < rsp)
		return 0;
	if (addr >= top)
		return 0;
	if (addr < limit)
		return -1;
	(void)unit;
	return 1;
}

/* Where the new chunk starts: the run containing `addr`, never below
 * the reservation floor and never above the committed stack. */
static inline unsigned long long
uml_nt_stack_grow_start(unsigned long long limit,
			unsigned long long committed_start,
			unsigned long long addr)
{
	unsigned long long start = addr & ~(UML_NT_PHYS_RUN_SIZE - 1);

	if (committed_start != 0 && start >= committed_start)
		start = (committed_start >= UML_NT_PHYS_RUN_SIZE) ?
			committed_start - UML_NT_PHYS_RUN_SIZE : 0;
	if (start < limit)
		start = limit & ~(UML_NT_PHYS_RUN_SIZE - 1);
	return start;
}

struct uml_nt_fault_op {
	unsigned op;   /* UML_NT_FOP_* */
	unsigned prot; /* MAP/PROTECT: NT PAGE_* */
	unsigned long long va;  /* guest VA (PROTECT: page base) */
	unsigned long long len; /* bytes (PROTECT: 4096) */
	unsigned long long off; /* section offset, 64K aligned (MAP) */
};

struct uml_nt_fault_plan {
	int kill;        /* 1 = fatal: stub parks, kernel terminates */
	char kill_why;   /* kill reason: 'w' wild VMA, 'b' page outside
			  * the VMA, 'p' RO write, 'r' unreadable read,
			  * 'x' DEP exec, 'o' plan full, 'a' alloc fail,
			  * 's' split fail, '?' unknown access class;
			  * 0 = not a kill decision */
	int n_ops;
	/* S27: the caller's stream still has UNSENT ops (plan_left > 0). A new
	 * repair must APPEND to that tail, not reset it: the reset dropped a
	 * queued MAP whose VMA was already registered, and the orphan's
	 * teardown UNMAP then named an address the stub never mapped. */
	int keep_tail;
	struct uml_nt_fault_op ops[UML_NT_FAULT_MAX_OPS];
	/* COW copy directive (integration: kernel memcpy through its
	 * own flat view, 64K run, BEFORE the ops reach the stub).
	 * copy_src_off == 0 && copy_dst_off == 0 = none.
	 * K6 [flatwr] (feature flatwrite-retire-witness): the (run,
	 * gen) pair captured at TRANSLATE time — the serve_conn copy
	 * site compares them with the phys gen and the CURRENT table
	 * translate at WRITE time (a mismatch = the copy wrote through
	 * a translation older than the table). */
	unsigned long long copy_src_off;
	unsigned long long copy_dst_off;
	unsigned long long cap_gen_src;
	unsigned long long cap_gen_dst;
	/* D26: the src run's refs AT THE DECISION, before the split
	 * unrefs its own claim — the copy-mode input the dispatch must
	 * not have to re-derive mid-drain. 0 = no copy directive. */
	unsigned int copy_src_refs;
};

/*
 * Decide one guest page fault against the mm's VMA tree.
 *
 * Returns 0 with a repair plan (ops for the stub) when the fault is
 * recoverable, -1 with plan->kill = 1 when it is fatal (wild pointer,
 * unknown access class, write to read-only VMA, physmem exhausted —
 * every fail path loud). `addr` is the raw faulting VA.
 */
/* S38: why a margin claim stopped — the four exits were silent, and "2 runs"
 * was then a matter of opinion. */
#define UML_NT_CAM_LIMIT	1	/* bot fell below the stack limit */
#define UML_NT_CAM_NOVMA	2	/* no VMA of this conn covers bot */
#define UML_NT_CAM_CLAIM	3	/* the run could not be claimed in place */
#define UML_NT_CAM_PLAN		4	/* the plan refused the op */
/* S39: fill only the gap the conn does not already cover. */
int uml_nt_ca_margin_gap(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			 int runs, unsigned long long *gap_lo_out,
			 unsigned long long *gap_hi_out);
int uml_nt_ca_margin_inside(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			    struct uml_nt_fault_plan *plan,
			    unsigned long long top, unsigned long long limit,
			    int runs, int *why);
int uml_nt_stack_grow(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
		      unsigned long long addr, unsigned long long rsp,
		      struct uml_nt_fault_plan *plan);
/* S487 (iii): every refusal above is counted, so a 0xC00000FD death can say
 * whether a grow was refused at all. */
extern unsigned long uml_nt_stack_grow_refused;
/* S488 (4): the same grow, entered from "the address is inside the stack VMA
 * and its page is not committed" instead of from rsp proximity. */
int uml_nt_stack_grow_covered(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			      unsigned long long addr,
			      struct uml_nt_fault_plan *plan);

/* Shelley 168: grow the stack at ANSWER time, before any exception can
 * need a dispatcher frame on it. Returns 1 = grew (the plan carries the
 * MAP op), 0 = enough headroom, -1 = below the floor. */
int uml_nt_stack_commit_ahead(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			      unsigned long long rsp,
			      unsigned long long committed,
			      unsigned long long top,
			      unsigned long long limit,
			      unsigned long long want,
			      struct uml_nt_fault_plan *plan);
int uml_nt_stack_precommit(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			   unsigned long long rsp, unsigned long long hint_bottom,
			   unsigned long long top_hint,
			   unsigned long long alloc_hint,
			   struct uml_nt_fault_plan *plan);

int uml_nt_mm_fault(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
		    unsigned long long addr, unsigned type,
		    struct uml_nt_fault_plan *plan);

/*
 * Re-assert the VEH dispatch window below `rsp` as PROTECT ops
 * (grow-ahead — the c00000fd fix; see UML_NT_STACK_GROW_AHEAD).
 * Pure logic. The window is [rsp - GROW_AHEAD, rsp-page-end) clamped
 * into the WRITABLE VMA containing rsp-1 (M3.3: rsp = the first byte
 * PAST the stack); guard ranges keep their NOACCESS (prot semantics
 * are the fault truth — the segments split around them). Ops carry
 * the VMA's EFFECTIVE protection: a COW-shared run re-asserts
 * READ-ONLY (re-asserting RW there would break fork sharing — that
 * state is an invariant sighting for the log, not something to hide).
 * Fills up to max_ops ops; returns the op count, 0 when there is
 * nothing to assert (no writable VMA at rsp — e.g. a POC bootstrap
 * rsp), -1 when the window's run shows 0 refs (stolen — the map-049
 * contract; the caller logs once and skips), -2 when the segments
 * exceed max_ops.
 */
int uml_nt_stack_window_plan(struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			     unsigned long long rsp,
			     struct uml_nt_fault_op *ops, int max_ops);

/*
 * Build the INIT plan for a (fresh or forked) stub: MAP every VMA
 * with its EFFECTIVE protection (COW-shared VMAs map read-only — the
 * first write faults into the private copy). The caller may append
 * extra ops (e.g. guard pages NOACCESS) — up to MAX_OPS total.
 * Returns 0, -1 when the mm does not fit the plan.
 */
int uml_nt_mm_init_plan(const struct uml_nt_mm *mm, struct uml_nt_phys *ph,
			struct uml_nt_fault_plan *plan);

/* The protection a VMA is mapped with RIGHT NOW: COW-shared writable
 * VMAs map read-only (writes must fault to reach the COW logic). */
unsigned uml_nt_vma_effective_prot(const struct uml_nt_vma *vma,
				   struct uml_nt_phys *ph);

/* ---- M5.6a root-cause fix: the table<->view swap window airtight --
 * Pure protocol core, host-tested in test_mm.c. See the block comment
 * at the helpers' definitions in fault.c (dl18 37512134759, [tcekey]
 * verdict MATCH: run-granular lost-update at the swap window). */

/*
 * All-or-nothing capacity: 0 when plan can hold `need` MORE ops
 * (n_ops + need <= MAX_OPS), -1 when not. A table mutation that
 * queues view ops reserves FIRST and refuses (Linux failure
 * semantics) when this fails — a view op silently dropped by a full
 * plan strands the stub's view on a run the table no longer owns
 * (the K3 uaccess-fixup precedent, referee 37137513174).
 */
int uml_nt_fault_plan_reserve(const struct uml_nt_fault_plan *plan,
			      int need);

/*
 * The apply-time guard for a MAP op: 1 when the CURRENT VMA table
 * still backs the op's exact range with the op's own run (both
 * endpoints translate to op->off), 0 when the table moved under the
 * op (re-home/munmap/fixup after queueing) or the op claims a range
 * the table does not own. PROTECT/UNMAP carry no backing claim and
 * always pass. The conn layer REFUSES (kills) a MAP op that fails
 * this — applying it would hand the guest a wrong-backed view.
 */
int uml_nt_fault_op_backed(const struct uml_nt_fault_op *op,
			   const struct uml_nt_mm *mm);

/*
 * A MAP op whose view the plan itself tears down before it
 * completes: 1 when a LATER op in the SAME plan is an UNMAP at
 * the op's own base va (UnmapViewOfFile releases the view AT its
 * base — the stub's do_action — so a same-base UNMAP queued
 * behind the MAP is exactly "this view gets released in-plan").
 * The chained multi-run COW writeback queues this shape: a
 * writeback crossing the run boundary of a multi-run shared VMA
 * runs two cow fixups into ONE plan, and the first fixup's
 * re-map of the still-shared tail is superseded by the second
 * fixup's corrective UNMAP/MAP pair. Intermediate views are
 * invisible to the guest: it stays parked in the stub's
 * action_chain until the plan drains (ACTION_NONE). 0 when the
 * op is NULL, not a MAP, outside the plan, or nothing behind it
 * releases its view.
 */
int uml_nt_fault_op_superseded(const struct uml_nt_fault_op *op,
			       const struct uml_nt_fault_plan *plan);

/*
 * The apply-time MAP decision: 1 when the op may issue — its
 * view survives the plan AND the CURRENT VMA table backs its
 * exact range with its own run (uml_nt_fault_op_backed: the
 * final-backing invariant — no surviving view may map a backing
 * the table does not own), OR its view is superseded in-plan
 * (released before the plan completes; the corrective ops
 * queued behind it repair the view state the plan itself will
 * produce). 0 = refuse: applying it would strand a wrong-backed
 * view with no in-plan repair.
 */
int uml_nt_fault_op_allowed(const struct uml_nt_fault_op *op,
			    const struct uml_nt_fault_plan *plan,
			    const struct uml_nt_mm *mm);

/*
 * The COMPLETE view-release set for a whole-VMA munmap of [s, e):
 * one UNMAP op per VMA fully inside the range, into ops[0..max).
 * Returns the op count, 0 when the range intersects nothing,
 * -1 when there are more views than max, -2 when a VMA straddles
 * the range edges (whole views only — the munmap contract).
 * UnmapViewOfFile releases the WHOLE view at map_va: one op for a
 * multi-VMA range released only the first view and stranded the
 * rest over dropped, recycled runs (the split-brain class).
 */
int uml_nt_fault_munmap_views(const struct uml_nt_mm *mm,
			      unsigned long long s, unsigned long long e,
			      struct uml_nt_fault_op *ops, int max);

/* ---- K6 (M5.6a, feature cowcopy-race-class-fix, dl26 37539992560):
 * the per-view release-set completeness — the view ledger ----
 *
 * The dl26 verdict (cowcopy-race-witness, af7aa78): pid 7484's own
 * tcache_put pair (e->next, e->key) landed in the ABANDONED source
 * run 0x4090000 AFTER the fault-path COW copy moved the table to
 * 0x11b0000 (running=0 at all 129 arms — the vector is the SAME
 * stub, not a concurrent sharer). UnmapViewOfFile releases the ONE
 * view at the given base, so a re-homing plan's UNMAP-at-range-
 * start releases only the view whose base equals that start — any
 * other issued view covering the re-homed range (a chained COW
 * split's piece view, a stale survivor) stays mapped, writable,
 * over the abandoned backing, and every later guest store through
 * it lands in a run the table no longer owns (the D22/D25
 * invariant broken silently). This is the same class that
 * uml_nt_fault_munmap_views closed for munmap in 6d3c932,
 * generalized: the conn keeps a LEDGER of every view its op
 * stream issues (stub_ctl.c issue_plan_op records MAPs, retires
 * at UNMAP bases, updates prots on PROTECTs), and every re-homing
 * plan — fault-path COW split/copy, uaccess COW fixup, brk
 * re-home, mmap MAP_FIXED replace, fork re-protect — is AUGMENTED
 * at prime time with the COMPLETE per-view release set for the
 * ranges it releases, each release at the view's OWN base.
 *
 * The helpers are pure logic, host-tested in test_mm.c
 * (test_release_set): the chained-split-over-multiple-bases
 * regression the fix mandates. */

/* One issued stub view (the ledger entry). va IS the view's BASE —
 * the only address UnmapViewOfFile accepts; len/off/prot are the
 * census's bookkeeping (what the view maps, and how). */
struct uml_nt_view {
	unsigned long long va;  /* the view's BASE */
	unsigned long long len; /* byte length of the view */
	unsigned long long off; /* section offset the view maps */
	unsigned prot;          /* the NT prot the view last carried */
};

/* The ledger cap: views are 1:1 with table VMAs (every MAP op
 * pairs with the VMA it materializes), so the VMA table's own cap
 * bounds it — an overflow is a broken protocol state, killed
 * loud at issue time, never silently dropped. */
#define UML_NT_VIEW_MAX UML_NT_VMA_MAX

/*
 * Record/refresh one view in the ledger (base-exact upsert: a
 * re-MAP at an occupied base replaces the entry — the stub would
 * refuse the mapping outright otherwise). Returns 0, -1 when the
 * ledger is full (the caller refuses loud) or the args are bad.
 * Pure logic.
 */
int uml_nt_view_track(struct uml_nt_view *vs, int *n, int max,
		      unsigned long long va, unsigned long long len,
		      unsigned long long off, unsigned prot);

/*
 * Union containment — the drain-side census's core test: 1 when
 * every byte of [base, base+len) lies inside SOME ledger view.
 * Adjacent same-prot section views can read as ONE VirtualQueryEx
 * region, so coverage must be by UNION, never by a single view
 * (a single-view test false-refuses exactly the healthy fork
 * re-protect drains). 0 when any part is uncovered. Pure logic.
 */
int uml_nt_view_region_covered(const struct uml_nt_view *vs, int n,
			       unsigned long long base,
			       unsigned long long len);

/*
 * THE release-set completeness: walk `plan`'s UNMAP ops and, for
 * every ledger view that INTERSECTS a released range but is NOT
 * already released at its own base by the plan's own UNMAPs,
 * insert an UNMAP at that view's base directly after the
 * triggering op — BEFORE any later re-MAP can collide with the
 * still-occupied range. Inserted ops are releases themselves and
 * never re-trigger. Returns the number inserted, -1 when the plan
 * cannot hold the complete set (the caller refuses LOUD — a
 * dropped release is the stranding class itself). Pure logic,
 * host-tested (test_mm.c test_release_set).
 */
int uml_nt_fault_augment_release_set(struct uml_nt_fault_plan *plan,
				     const struct uml_nt_view *vs, int n);

/* ---- M5.6a (to-shelley 140 — stream atomicity): the MID-DRAIN
 * merge primitives ----
 *
 * The pre-fix stream had two unconditional resets of the same
 * class: view_release_complete re-armed plan_next=0/plan_left=n_ops
 * at EVERY prime site, and the syscall-trap entry zeroed the plan
 * outright — both fine on a drained plan, both fatal mid-drain (a
 * restart from op0 re-issues the applied releases = double-UNMAP,
 * the orphaned MAPs never stream while the table already moved =
 * the dl139b park-reads-zeros formation, pid 3068, and the pending
 * copy floats past its own drain = [cowcopy] after the park).
 * The merge contract instead: only UNMAP ops at index >= start
 * (still unissued) trigger release inserts; insertions land at
 * index > start so the drain position is preserved; the dedup walk
 * still spans the WHOLE plan (an issued UNMAP already released its
 * base — never insert a second). start <= 0 = the prime-time full
 * pass (identical to the function above). */
int uml_nt_fault_augment_release_set_from(struct uml_nt_fault_plan *plan,
					  const struct uml_nt_view *vs, int n,
					  int start);

/*
 * The merge re-arm at a TRAP context (the stub waits for this
 * round's answer — NO op is in flight, unlike the PROT_DONE
 * context whose accounting carries the not-yet-consumed report):
 * plan_left = n_ops - plan_next. plan_next <= 0 = a fresh arm
 * (n_ops); plan_next past the end = 0 (nothing left to stream).
 * Pure; host-tested in test_mm.c (test_mid_drain_merge).
 */
int uml_nt_fault_plan_left_at_trap(const struct uml_nt_fault_plan *plan,
				   int plan_next);

/* ---- K6 (M5.6a, feature cowcopy-race-class-fix, dlW 37576991123 /
 * dlX 37579340518 — the RETIRE-LOST verdict): the view-swap
 * serialization ----
 *
 * The verdict (library/hunt-findings.md, flatwrite-retire-witness):
 * candidate (c) carries the lost pair — guest stores land in the
 * COPY SOURCE after the copy and before or while the conn's stub
 * view is swapped to the new backing, and the source is then
 * released as a dead backing (16 RETIRE-LOST fires per referee run,
 * budget-capped, on the tcache-heap runs; each fire's src is the
 * previous arm's dst; copy byte-exact at t0; gen intact; refs=0 at
 * release). Candidate (b) is excluded ([flatwr] 0 records at all 11
 * kernel flat-write sites).
 *
 * The class fix: the fault-path COW copy is DEFERRED to the
 * teardown/re-map boundary of its own plan's drain — the copy runs
 * after EVERY release op of the plan applied (the conn's view of
 * the source is torn down) and before the first re-MAP issues (so
 * the new views cannot race the snapshot), in the SAME drain that
 * published the new backing in the table. There is then no window
 * in which the table says dst while the conn's view still maps src
 * at copy time: the snapshot the new backing is built from is taken
 * from a source the conn can no longer store to. Stores that landed
 * in the source during the release phase are included in the copy
 * (transported into the live backing), and the release gate
 * (physalloc.c uml_nt_phys_mapped_probe) refuses to hand a block
 * back to the backend while any stub view still maps it. */

/*
 * The deferred-copy decision (pure): 1 when a pending copy (the
 * caller's gate — serve_conn's copy_pend_kind: the fault-path COW
 * repair's plan directive, or the brk re-home's conn descriptor)
 * must execute NOW — the op at plan_next is NOT a release (the
 * re-MAP phase begins, every UNMAP has applied), or plan_next is
 * past the plan's end (the drain-end fallback). 0 while releases
 * still stream, and always 0 for a NULL plan or an empty one (no
 * drain rounds would carry the hook anyway).
 */
int uml_nt_fault_copy_due(const struct uml_nt_fault_plan *plan,
			  int plan_next);

/* D26 (to-shelley 144): a plan that carries a copy directive must
 * run the copy BEFORE the first re-MAP of the dst VA streams. The
 * mode comes from the src run's refs at the decision:
 *   1 (refs <= 1) — no sharer: no release-store window can exist,
 *     the copy runs INLINE at the decision/arm, before any op;
 *   2 (refs >= 2) — shared: defer to the release/MAP boundary (the
 *     due hook), and the dst-covering MAP stays out of the stream
 *     until the copy has run (the MAP-hold gate enforces that
 *     structurally, the [copypend-maphold] witness reports it).
 */
int uml_nt_fault_copy_mode(unsigned int src_refs);

/* D26 MAP-hold predicate: 1 iff `op` is a MAP whose VA range
 * intersects the pending copy's [va, va+len) — such an op must never
 * issue while the copy is still pending. */
int uml_nt_fault_map_covers(const struct uml_nt_fault_op *op,
			    unsigned long long va,
			    unsigned long long len);

#endif /* __UM_OS_WINDOWS_FAULT_H */
