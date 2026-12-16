// SPDX-License-Identifier: GPL-2.0
/*
 * os-Windows/skas/mmctx.c — per-mm NT context lifecycle (S1).
 *
 * Upstream analogue: arch/um/kernel/skas/mmu.c init_new_context/
 * destroy_context — upstream allocates the stub_data pages, clones
 * the stub process (start_userspace) and tracks it on mm_list for
 * SIGCHLD reaping. On NT (D3/D10) the whole stub-side protocol state
 * lives in ONE conn (struct uml_nt_stub_conn) that this module
 * kzallocs into mm_id->nt_conn; the stub.exe process spawns
 * suspended (uml_nt_spawn_stub — the S5 pattern the probe uses).
 *
 * Upstream parity kept: init_new_context still runs from mm_init()
 * for EVERY new mm (bprm_mm_init at exec, dup_mm at fork) and
 * destroy_context from mmdrop — same call order, different
 * mechanics. mm_list/SIGCHLD-irq reaping is upstream-only (S4/M4:
 * the conn alive flag + explicit destroy cover the POC lifetime).
 *
 * Spawn safety (M2 pitfall 11): CreateProcessA burned >2 MB of stack
 * natively — the spawn runs on a dedicated fat NT thread, never on
 * a UML task stack (UML tasks are THREAD_SIZE switch stacks).
 *
 * D1: freestanding — every NT call goes through the D9 table, HANDLE
 * = void*, no windows.h.
 */
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <mm_id.h>
#include <ntabi.h>
#include <os.h>
#include <physalloc.h>
#include <stub_nt.h>
#include <syscall.h>
#include <vma.h>
#include "internal.h"

struct uml_nt_spawn_req {
	struct uml_nt_stub_conn *c;
	int rc;
};

/* Runs on its own fat thread: CreateProcessA needs the stack room
 * (M2 pitfall 11 — the boot/task stacks are 16 KB). */
static unsigned long __attribute__((ms_abi)) mmctx_spawn_thread(void *arg)
{
	struct uml_nt_spawn_req *req = arg;
	struct uml_nt_gp_regs init;

	/* No guest code yet: entry/stack/init stay zero until the
	 * owning task hands the conn its first state (binfmt, S3+).
	 * The stub stays suspended until then. */
	memset(&init, 0, sizeof(init));
	req->rc = uml_nt_spawn_stub(req->c, 0, 0, &init);
	return 0;
}

/* Global physical run reference table shared across all task-backed
 * guest address spaces. Using a single table prevents parent-exit UAF
 * when a parent (formerly ph_shared == 0) exits or execs while forked
 * children (ph_shared == 1) still reference the table, and avoids a
 * 128 KiB order-5 kzalloc on every fork/exec. */
static struct uml_nt_phys g_mmctx_phys;
static int g_mmctx_phys_inited;

/* init_new_context body (CONFIG_OS_WINDOWS). Returns 0 on success,
 * -errno on failure — mm_init() aborts the mm (and the exec/fork)
 * exactly like the upstream start_userspace failure. */
/* S518: the fork handoff is PER TASK, and the conn is born on a SPAWN THREAD —
 * so asking uml_nt_fork_pending_pid() there answers "no fork" (that was 517's
 * placement bug: inherit never ran, miss went 0 -> 17.573). Capture it here, on
 * the forking task's own stack, and hand it to the birth below. */
static int g_fmap_parent_pid = -1;

int uml_nt_mmctx_init(struct mm_id *id)
{
	struct uml_nt_stub_conn *c;
	struct uml_nt_spawn_req req;
	struct uml_nt_mm *mm;
	ULONG tid;
	HANDLE th;

	g_fmap_parent_pid = uml_nt_fork_pending_pid();	/* S518 */

	id->nt_conn = NULL;
	id->pid = -1;

	if (uml_nt_stub_path() == NULL) {
		os_warn("mmctx: no stub path configured (uml_nt_stub=<exe>)\n");
		return -ENODEV;
	}

	c = kvzalloc(sizeof(*c), GFP_KERNEL);
	mm = kvzalloc(sizeof(*mm), GFP_KERNEL);
	if (c == NULL || mm == NULL) {
		kvfree(mm);
		kvfree(c);
		return -ENOMEM;
	}

	/* Fresh address-space bookkeeping: empty VMA tree + the shared
	 * physical run reference table over the buddy backend. */
	uml_nt_mm_init(mm);
	if (!g_mmctx_phys_inited) {
		if (uml_nt_phys_init(&g_mmctx_phys,
				     uml_boot.physmem_size) < 0) {
			os_warn("mmctx: phys run table init failed\n");
			goto fail;
		}
		g_mmctx_phys_inited = 1;
	}
	c->mm = mm;
	c->ph = &g_mmctx_phys;
	c->ph_shared = 1;

	/* Fat thread for CreateProcessA (pitfall 11); the spawn itself
	 * is CreateProcess(suspended) — S5 measured ~1ms. */
	req.c = c;
	req.rc = -1;
	th = nt->CreateThread(NULL, 0x2000000, mmctx_spawn_thread, &req,
			      0, &tid);
	if (th == NULL) {
		os_warn("mmctx: spawn thread failed win32=%lu\n",
			nt->RtlGetLastWin32Error());
		goto fail;
	}
	nt->NtWaitForSingleObject(th, 0, UML_NT_INFINITE);
	nt->CloseHandle(th);

	if (req.rc < 0) {
		os_warn("mmctx: stub spawn failed\n");
		goto fail;
	}

	/* M4.2: this conn is backed by a REAL kernel task (its
	 * userspace() loop will serve it) — fork/wait4 go through the
	 * generic scheduler path, not the POC hooks. */
	c->task_backed = 1;

	/* A fork in flight (armed by the forking task's dispatch around
	 * the generic fork): the child's address space is cloned into
	 * THIS conn at birth — failure aborts the mm, and with it the
	 * fork (mm_init's -errno path), exactly like an upstream
	 * start_userspace failure. */
	if (uml_nt_fork_seed(c) < 0) {
		os_warn("mmctx: fork seed failed\n");
		goto fail;
	}

	id->nt_conn = c;
	uml_nt_conn_register(c);
	/* S517: a new image reuses the same VAs — drop this pid's stale mapping
	 * records at birth, so [file-content] can never explain one image's bytes
	 * with another image's file. The teardown does the same. */
	/* S517b: a fork child inherits the parent's mappings — and their records.
	 * An exec birth has no parent pid, so this is a no-op there. */
	/* S518: drop first (a reused pid must not inherit stale records), then
	 * inherit from the parent captured on the forking task. */
	uml_nt_fmap_drop_pid((int)c->pid);
	uml_nt_fmap_inherit(g_fmap_parent_pid, (int)c->pid);
	g_fmap_parent_pid = -1;
	id->pid = (int)c->pid;
	/* [fork-entry] audit (107/108): the two birth classes must be
	 * tellable apart in the log — a fork-seeded conn carries the
	 * cloned mirror, an exec/bprm conn starts empty and waits for
	 * the binfmt. Conn 3124's "INIT: 0 map op(s)" death = one of
	 * these two never completing; this line names which. */
	os_info("mmctx: stub spawned pid %d (suspended, entry pending)%s "
		"fork-pending pid %d, mm nvma=%d\n", id->pid,
		uml_nt_fork_pending_pid() >= 0 ? " fork-seeded;" : " exec/bprm;",
		uml_nt_fork_pending_pid(), mm->nvma);
	return 0;

fail:
	/* Tear down whatever was created (destroy walks the conn
	 * handle set as-soon-as-created, so this cannot leak). */
	if (c != NULL) {
		id->nt_conn = c;
		uml_nt_mmctx_destroy(id);
	}
	return -ENOMEM;
}

/* destroy_context body (CONFIG_OS_WINDOWS). nt_conn NULL = the mm
 * never got a conn (init_new_context never ran/completed) — the
 * upstream pid sanity check covers the same cases there. */
void uml_nt_mmctx_destroy(struct mm_id *id)
{
	struct uml_nt_stub_conn *c;

	if (id == NULL || id->nt_conn == NULL)
		return;
	c = id->nt_conn;

	/* [deadwrite] arm (lead 115): the mmctx-destroy adjacency
	 * precedes every poison detection in both decoded boots.
	 * Teardown here does not walk guest mem through the funnel,
	 * but the witness also covers any straggler writeback issued
	 * while this destroy runs nested inside an exit (tag
	 * "exit" would already be armed — this names the narrower
	 * site when the destroy is the caller). */
	uml_nt_deadwrite_arm(id->pid, "destroy");

	/* M5.6a census: the dying conn still holds its runs here — the
	 * exit line is the churn curve's down-tick (and the imgwatch
	 * verify still sees this conn's image intact). */
	uml_nt_census("exit", (long long)id->pid);
	/* S79: a chain/login conn's last eight syscalls, printed HERE — the
	 * ring's rolling dump misses the calls that end the conn, and on
	 * 42265037880 the console reader died five reads into the feed with
	 * no record of what it did next. */
	/* S451: the walker's global sink must never point into this mm after
	 * it dies — that is exactly the stale plan the timer-thread fault read. */
	uml_nt_uacc_sink_clear((unsigned int)c->pid);
	uml_nt_sc_dump_final(c);
	/* D27: drop the deferred file regions' file references (the
	 * touched-vs-file-run [lazyfile] line rides this path). */
	uml_nt_lazy_drop(c);

	/* Kernel owns the kill (M2.2 parity): the stub may still be
	 * suspended (never got guest code — the normal S1/S2 fate for
	 * an mm whose exec failed) or parked after a halt. */
	if (c->alive) {
		os_info("[term] mmctx: killing stub pid %lu code=0\n",
			(unsigned long)c->pid);
		/* Shelley 239: the counter speaks even when the kill is ours. */
		if (c->d != NULL) {
			c->d->term_calls++;
			c->d->term_last_pid = (unsigned long long)c->pid;
			c->d->death_reason = 1;
		}
		os_info("[kill-proc] pid %lu code=0 why=mmctx-destroy caller=%p\n",
			(unsigned long)c->pid, __builtin_return_address(0));
		nt->NtTerminateProcess(c->proc, 0);
		c->alive = 0;
	}
	os_info("mmctx: destroy pid %d: stub terminated\n", id->pid);
	if (c->d != NULL) {
		/* S457: the braces were missing, so only the registry delete was
		 * conditional and UnmapViewOfFile ran on a NULL view too. Both
		 * statements belong inside the test. */
		/* S454: the view is about to die — forget it, so any later use of
		 * the pointer is a named refusal instead of a fault at +0x20. */
		uml_nt_stub_view_del((unsigned long long)(unsigned long)
				     (const void *)c->d);
		nt->UnmapViewOfFile(c->d);
	}
	if (c->dsec != NULL)
		nt->CloseHandle(c->dsec);
	if (c->evt_in != NULL)
		nt->CloseHandle(c->evt_in);
	if (c->evt_out != NULL)
		nt->CloseHandle(c->evt_out);
	os_info("mmctx: destroy pid %d: section + events closed\n",
		id->pid);
	if (c->proc != NULL)
		nt->CloseHandle(c->proc);
	if (c->thread != NULL)
		nt->CloseHandle(c->thread);

	/* Release the mm's run claims (the exit/exec teardown hygiene,
	 * M4.2): span_unref per VMA — shared runs survive on the other
	 * contexts' refs (the table counts contexts, S3), private runs
	 * return to the buddy backend. Then the table itself: forked
	 * children SHARE the parent's (ph_shared) — never free that.
	 * D22: the dying conn tags its drops and settles immediately
	 * after — its views die with the process (NtTerminateProcess),
	 * so nothing it parked can alias anyone anymore. */
	/* D22/M5.6a repair (runs 36984940632 + 36987612985): the
	 * teardown names its OWN conn at every drop (mm_drop_for —
	 * the parks belong to it, its settle releases them) and
	 * NEVER touches the table-global drop_owner tag: that tag
	 * belongs to whichever conn is in dispatch (serve_conn sets
	 * it per round; the table is SHARED between forked conns).
	 * Overwriting it here mis-tagged live conns' drops inside
	 * the teardown window and this settle freed their blocks
	 * while their UNMAP ops were still pending — the
	 * free-while-mapped alias reborn: PID 1's heap runs handed
	 * to other conns whose legit writes land inside PID 1's
	 * malloc metadata (the heap-trasher ABRT family). The dying
	 * conn's views die with the process (NtTerminateProcess),
	 * so nothing it parked can alias anyone anymore. */
	{
		int na = uml_nt_mm_drop_audit(c->mm);

		if (na != 0)
			os_info("[phys-alias] drop pid %d: %d cross-VMA "
				"run alias(es) — double-claim witness\n",
				id->pid, na);
	}
	/* K6 (M5.6a, feature cowcopy-race-class-fix): the RELEASE GATE
	 * probe (uml_nt_release_mapped_scan) walks view LEDGERS — the
	 * process is terminated and its handle closed above, so this
	 * conn's views are GONE; retire the ledger BEFORE the drops
	 * (a ledgered-but-dead conn would otherwise fail-safe-refuse
	 * its own teardown drops and hold every dying mm's block
	 * dead — a leak, not a safety win). */
	c->nviews = 0;
	if (c->mm != NULL && c->ph != NULL) {
		uml_nt_mm_drop(c->mm, c->ph);
		uml_nt_phys_settle(c->ph, c);
	}
	if (uml_nt_syscall_mm() == c->mm)
		uml_nt_uacc_set_mm(NULL);
	kvfree(c->mm);
	if (!c->ph_shared)
		kvfree(c->ph);
	/* Stamp BEFORE kvfree (048): any consumer still reaching this
	 * conn through a retained pointer must see DEAD and refuse the
	 * walk (the census caught walks through freed-then-reused mm
	 * structs — the VMA table carried pointer-shaped garbage: the
	 * injection class). The dispatch entry does NOT check this —
	 * that check ran out of order with the fork seed (d9808b9,
	 * reverted). */
	uml_nt_conn_unregister(c);
	uml_nt_fmap_drop_pid((int)c->pid);	/* S517: teardown drops too */
	c->dead_magic = UML_NT_CONN_DEAD;
	kvfree(c);
	id->nt_conn = NULL;
	id->pid = -1;
	/* [deadwrite]: the teardown wrote nothing through the funnel
	 * — retire the armed context so a pump-side destroy cannot
	 * mis-tag the next conn's legit writebacks (the dispatch
	 * entry is the other disarm, for the exit route that never
	 * returns here). */
	uml_nt_deadwrite_disarm();
}
