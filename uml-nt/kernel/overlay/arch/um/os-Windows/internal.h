/* SPDX-License-Identifier: GPL-2.0 */
/*
 * os-Windows/internal.h — state + helpers shared between os-Windows
 * modules. Upstream: arch/um/os-Linux/internal.h.
 */
#ifndef __UM_OS_WINDOWS_INTERNAL_H
#define __UM_OS_WINDOWS_INTERNAL_H

#include <ntabi.h>
#include <boot-info.h>

/* Validated copy of the launcher handoff (main.c, before any os_* call). */
extern struct uml_boot_info uml_boot;

/* Shorthand: the D9 table. main.c has validated version/size first. */
extern struct uml_nt_api_table *nt;

/* Pseudo-fd create_mem_file hands back (M1: single guest RAM bank). */
#define UML_NT_MEMFD_PHYS 0

/* Early console: NtWriteFile to boot.stdio_out (util.c). */
void nt_console_write(const char *s, unsigned int n);
/* S48: who is writing: the guest console or the port log. */
void uml_nt_console_src_log(int on);
void uml_nt_console_src_guest(void);
int uml_nt_console_src(void);
/* S50: has the login binary run? (set by the console's own observer) */
int uml_nt_console_login_seen(void);
void uml_nt_console_note_login(void);
/* S73: arm one feed line because the guest is waiting for input. */
int uml_nt_console_arm_feed(void);
/* S90: which port the last delivery/arm targeted — so [con-read] can be
 * compared against [feed-drain] instead of guessed. */
int uml_nt_console_feed_port(void);

/* S498: the state of the console tty a reader is on — count plus the HUPPED/
 * HUPPING flags. A read that returns 0 must be attributable: a hung-up console
 * is a different repair from a zero-timeout one. -1 = no tty on this port. */
void uml_nt_console_tty_state(int port, int *count, int *hunged, int *hupping);

/* S499 (2): the fd 0/1/2 identity at exec time — console / tty-other / null /
 * file / closed (the 498 question: the shell never read fd 0). */
void uml_nt_console_note_exec_fds(int pid);

/* S500: (port, itty) reader identity — a console read parks, says where, and
 * says when it is woken. The marker is then handed to the tty the PARKED
 * READER holds, not to "every open port". */
int uml_nt_console_park_enter(int pid, int fd, int req);
void uml_nt_console_park_leave(int pid, int port, long long ret);
int uml_nt_console_parked_on(int port, unsigned long long itty);

/* S501 (A): the shell-variant lever, the exec path, and whether a prompt ever
 * reached the console — the three numbers that make "no marker" decidable. */
int uml_nt_ab_get(void);
const char *uml_nt_exec_path_get(void);
int uml_nt_con_prompt_seen(void);

/* S503: the host module bases the debug loader saw (empty without uml_nt_dbg). */
void uml_nt_host_mods_dump(void);

/* S504 (1): every executable VMA, with where it came from (elf text vs a
 * file-backed data run vs an anonymous exec mapping). */
/* void *: the tag's identity differs between this header's parse order and
 * skas/syscall.c's, and the audit only needs the conn's mm. */
void uml_nt_exec_map_audit(void *conn, const char *why);

/* S505 (1): zero the OS exception-dispatch window [rsp-0x3000, rsp-0x1000)
 * before resuming a kernel task, so a host address left there can never become
 * a guest return address. */
void uml_nt_dispatch_hygiene(void *conn);
/* S506: the hygiene's totals (one line at death) and [death-map], the
 * inline classification of the rip the guest died on. */
void uml_nt_dispatch_hygiene_summary(void);
void uml_nt_death_note_conn(void *conn);
void uml_nt_death_map_dump(void);
void uml_nt_conn_audit_print(void);
/* S516: the guest's bytes next to the FILE's bytes at the same offset. */
unsigned long uml_nt_xcwr_total(void);
void uml_nt_xcwr_at_death(unsigned long long death_va);
int uml_nt_xw_on(void);
int uml_nt_fmap_prot_for(int pid, unsigned long long off);
/* S547: the prot of a whole run = union of every PT_LOAD it covers. */
/* D31: *partial is set when the run is not fully described by segments; the
 * function then returns 0 and the caller keeps its own prot. */
int uml_nt_fmap_prot_for_run(int pid, unsigned long long va,
			     unsigned long long len, int *partial);
int uml_nt_fmap_off_of(int pid, unsigned long long va, unsigned long long *foff);
int uml_nt_fmap_seg_at(int pid, int i, unsigned long long *off,
		       unsigned long long *end, int *x, int *w);
int uml_nt_fmap_seg_pick(int pid, unsigned long long foff);
void uml_nt_wprot_seg(void *conn, unsigned long long va);
void uml_nt_view_prot_at_death(void *conn, unsigned long long va);
void uml_nt_file_content_proof(void *conn, unsigned long long va,
			       const char *tag);

/* S511: classify a rip by region ([exec-map] vocabulary) and count the rounds
 * released into file-backed data. */
const char *uml_nt_vma_class(void *conn, unsigned long long rip);
int uml_nt_bad_trap_count(void);

/* S513: is a VA covered by a recorded file mapping, and how many rips were not
 * (coverage as a number). */
int uml_nt_fmap_covered(void *conn, unsigned long long va);
int uml_nt_fmap_records(void);
void uml_nt_fmap_drop_pid(int pid);
void uml_nt_fmap_inherit(int from_pid, int to_pid);
void uml_nt_fmap_chosen(int pid, unsigned long long va,
			unsigned long long *span, unsigned long long *seq,
			const char **fname);
int uml_nt_fmap_file_read(int pid, unsigned long long va, unsigned long long *out16,
			  unsigned long long *foff, int *fid,
			  const char **fname);
unsigned long uml_nt_fmap_miss_total(void);
void uml_nt_fmap_miss(const char *where, unsigned long long va, int pid);
void uml_nt_fmap_miss_va(void *conn, const char *where, unsigned long long va,
			 int pid);
void uml_nt_fmap_miss_summary(void);

/* S507: boot flags for the two witnesses added in 505/506, so the regression
 * can be bisected without rebuilding: uml_nt_dhyg=0|1|2 (off | host-pointers
 * only | whole window) and uml_nt_deathmap=0|1. Uppercase env-style spellings
 * are accepted too. */
int uml_nt_boot_flag(const char *key, int dflt);
int uml_nt_dhyg_mode(void);
int uml_nt_deathmap_on(void);

/* S501 (A3): the last SIGHUP's sender, recorded by [sig-src] in kernel/signal.c
 * (patch 0022) so [exit-why] can say who ended the shell. */
extern int uml_nt_hup_from_pid;
extern int uml_nt_hup_to_pid;
extern char uml_nt_hup_from_comm[16];
void uml_nt_console_deliver_marker(int pid);
/* M5.5b-2 (S564): the net gate's line, armed by the marker and delivered on the
 * shell's next park; the lever is uml_nt_netgate=1 (default 0). */
int uml_nt_console_netgate_on(void);
void uml_nt_console_arm_net(int pid);
int uml_nt_console_net_pending(void);
int uml_nt_console_net_target(void);
int uml_nt_console_deliver_net_now(int pid);
void *uml_nt_console_port_itty(int port);
int uml_nt_console_flush_port(int dport);
int uml_nt_console_flush_all(int dport);
void uml_nt_console_marker_pending(int pid);
int uml_nt_console_marker_is_pending(void);
int uml_nt_console_marker_pid(void);
int uml_nt_console_marker_attempts(void);
void uml_nt_console_marker_attempt(void);
void uml_nt_console_marker_delivered(void);
int nt_con_deliver_marker_line(int dport);
int uml_nt_console_deliver_marker_now(int pid);
void uml_nt_console_set_owner(int pid);
/* S74: is a login chain conn alive (the feed must survive its TCSAFLUSH)? */
int uml_nt_console_chain_alive(void);
void uml_nt_console_note_chain_alive(int on);

/* S485 — the measurement round. One counter set, one summary line, and the
 * read-transaction id. The 484 log showed the console witnesses were keyed on
 * d->regs.rax, which at a syscall trap is the syscall NUMBER: n=262 was
 * newfstatat(1,"",...) and the "PS1" was the rodata after an empty pathname.
 * These counters say what actually happened; flush_in vs flush_out says whether
 * the flush RETURNED (the lock-recursion/sleep hypothesis of 485). */
unsigned long long uml_nt_con_diag_seq(void);
/* S486: (eligible, stage, pending, target) — the last evaluation is kept so the
 * summary can print one [arm-probe] at the end of the run. */
void uml_nt_con_diag_arm_eval(int eligible, int stage, int pending, int target);
unsigned long uml_nt_con_diag_arm_eval_count(void);
/* S486: the stage machine's own voice — the conn flags come from the gate
 * round the arm point is in (uml_nt_console_note_gate_conn). */
void uml_nt_console_note_gate_conn(int pid, int is_login, int chain_login);
void uml_nt_console_note_stage(int old_stage, int new_stage, int pid,
			       int is_login, int chain_login, const char *why);

/* S487 (1): the exec birth inherits the chain from the conn that exec'd, not
 * from the binary's name (/bin/bash is not a login-chain path). */
void uml_nt_exec_source_note(int is_login, int chain_login, int pid);
void uml_nt_exec_source_clear(void);

/* S487 (iii): how close the running thread is to its own guard page. Called on
 * the dispatch entry; prints when slack < 16 KiB (cap 32) and keeps the
 * running minimum for the terminating report. */
void uml_nt_stack_slack_probe(const char *at_fn);
unsigned long long uml_nt_stack_slack_min(void);

/* S488 (1)+(2): at a 0xC00000FD record, name what covers the faulting address
 * (rsp-8, its VirtualQuery region base, and one byte below that) and the 64 KiB
 * under the region, so "VMA exists, page not committed" is separable from
 * "beyond vm_start". */
void uml_nt_unowned_region_census(struct uml_nt_stub_conn *c);
/* S489: the host side of the same record — the thread's stack limits, the
 * module the rip is in, where the faulting VALUE exists, and the VEH verdict. */
void uml_nt_unowned_host_report(struct uml_nt_stub_conn *c);
void uml_nt_con_diag_flush_in(void);
void uml_nt_con_diag_flush_out(void);
void uml_nt_con_diag_arm_commit(void);
void uml_nt_con_diag_contract(void);
/* delta: 0 = pre==post (measured), 1 = changed (measured), -1 = unmeasured */
void uml_nt_con_diag_read(long long ret, int delta);
void uml_nt_con_diag_inserted(unsigned int n);
void uml_nt_con_diag_summary(void);
unsigned int uml_nt_con_diag_format(char *buf, unsigned int cap);

/* M3.8: last-chance VEH — any native exception in the kernel process
 * prints rip/fault-address (direct NtWriteFile, no console lock —
 * the crashing thread may hold it) and terminates exit 1. Install
 * from nt_main right after the D9 table check (start_up.c). */
void uml_nt_install_crash_reporter(void);

/* D19 canary: verify uml_physmem/high_physmem still hold their boot
 * values. A trashed page_offset makes every virt_to_page/kmem_cache_
 * free fault far from the offending write (the S4c2 busybox crash:
 * physmem read 0x400000001, high 0x62000200 — deterministic,
 * address-shaped values), so the os-I/O layer checks on every call,
 * prints the offending call's context + return addresses, and dies
 * loud AT the corrupting window. */
void uml_nt_physmem_check(const char *what, int fd, long len,
			  unsigned long long off);

/* net_win.c (M5.1a): winsock seam for the netstack channel (D8).
 * uml_nt_ws_init is idempotent; dial returns UML_NT_INVALID_SOCKET on
 * failure (reason already logged). Frame io speaks the 2-byte
 * big-endian length-prefix protocol of vdeplug-go's TCP transport. */
int uml_nt_ws_init(void);
unsigned long long uml_nt_net_dial(const char *host_port);
int uml_nt_net_send_frame(unsigned long long s, const void *buf,
			  unsigned int len);
int uml_nt_net_recv_frame(unsigned long long s, void *buf,
			  unsigned int maxlen);

/* irq.c (M5.1c): the net RX wake multiplex. uml_nt_net_wake_event is
 * the auto-reset event the userspace() wait listens on alongside the
 * stub's evt_in (lazily created, CAS-guarded — vCPU side). The aux
 * reader thread calls uml_nt_net_rx_ready(fd) when a frame is staged:
 * registry flag + mark_sigio_pending + SetEvent (D19 handoff). */
HANDLE uml_nt_net_wake_event(void);
void uml_nt_net_rx_ready(int fd);

/* signal.c (M5.1c): vCPU-side SIGIO flush for waiters with signals
 * enabled (the userspace() wake path). */
void uml_nt_sigio_flush(void);

/* console.c (M5.6a slice A, D19 pending-only console input): the
 * stdin reader thread is edge-capture only (con_ring push + SetEvent
 * on this wake event); the vCPU drains the ring into the tty flip
 * buffer at the safe points — the userspace() wait multiplex listens
 * on uml_nt_console_wake_event() (NULL when stdin is absent), and
 * unblock_signals() flushes on uml_nt_console_pending(). */
HANDLE uml_nt_console_wake_event(void);
int uml_nt_console_pending(void);
void uml_nt_console_flush(int door);
/* §4a feed alignment: drop the console ring's un-fed bytes at the
 * tty's own input flush (TCSETSF/TCFLSH) so a queued feed cycle
 * cannot land on the next prompt. */
void uml_nt_console_drop_input(void);

/* start_up.c (M5.1c.3 diagnosis): which aux thread is running — set
 * at thread entry, printed by the crash reporter. */
extern const char *uml_nt_thread_role;
/* S82: per-thread identity — the global above names the LAST writer, not the
 * thread that is running (report 381 §3). */
unsigned long long uml_nt_current_tid(void);
const char *uml_nt_thread_role_claim(const char *role);
const char *uml_nt_thread_role_current(void);
int uml_nt_thread_is_conn(void);

/* skas/process.c (M5.1c.4): scheduler switch-trace ring. The hooks are
 * called from arch/um/kernel/process.c (__switch_to / fork_handler)
 * via patch 0017 under CONFIG_OS_WINDOWS; the crash reporter prints
 * the ring so a crash names the task chain that led to it (the M5.1c
 * fault dies on a task stack that is NOT the one the switch history
 * explains — the ring discriminates stale-task vs switch mid-flush). */
struct uml_nt_switch_rec {
	unsigned long long from_pid, to_pid, to_state, to_stack;
};

#define UML_NT_SWITCH_RING 32

/* Snapshot of the last UML_NT_SWITCH_RECORD switches; *out points at
 * the ring, the return value = number of valid records (oldest first). */
unsigned long long uml_nt_switch_ring(const struct uml_nt_switch_rec **out);

/* void task_struct* args: internal.h stays sched.h-free (os modules
 * include it without kernel/sched types); skas/process.c casts. */
void uml_nt_switch_trace(void *from, void *to);
void uml_nt_fork_trace(void);

/* vector_user.c (M5.1c.5): the net SPSC ring identity for the crash
 * report — the ring is the biggest kmalloc'd object of the net window;
 * if its backing got aliased with vmalloc'd task stacks (allocator
 * bug), find_vm_area on both names it. */
void uml_nt_net_ring_info(unsigned long long *addr,
			  unsigned long long *head,
			  unsigned long long *tail);

/* stub_ctl.c (M5.1c.5): the smash-writer hunt. The flat-view design
 * gives every guest-physical offset a PERMANENT kernel-side identity
 * (physmem_base+off), while kernel vmalloc objects (task stacks!)
 * get mapped to the same section at a second VA — so a guest VMA
 * backed by a run that the buddy also owns as a kernel object = the
 * same bytes under two owners. Scan both live mms' VMA trees for
 * VMA backing ([run_off, run_off+len)) intersecting the section
 * offsets [lo, hi) and print the guilty VMAs (guest VA range + mm
 * name) — the reporter calls this per page of a smashed task stack
 * (stack VA -> vmalloc_to_page -> pfn -> section offset). */
void uml_nt_alias_scan(unsigned long long lo, unsigned long long hi);

/* stub_ctl.c (map 049 + M5.6a): the phys refcount event log — pinned
 * as uml_nt_phys_event in nt_main. One os_info line per block free,
 * unref-refused (the claim-theft signal) and alloc-reject (the
 * double-free signature); park/free/park-spill events additionally
 * run the release-under-vma tripwire (the 0x3960000 tcache-run
 * recycle class — names the surviving conn's VMA, exempts the
 * dropping owner's own dying views). */
void uml_nt_phys_zero_flat(long long off, int nruns);
void uml_nt_phys_event_log(const char *kind, long long off, int nruns,
			   int refs, const void *owner);

/* stub_ctl.c (K6 [flatwr], M5.6a feature flatwrite-retire-witness):
 * the uacc walker's inline fixup-copy hook implementation — pinned
 * as uml_nt_flatwr_uacc_hook in nt_main (the physalloc zero/alias
 * hook pattern; the hook extern itself is in uaccess_walk.h).
 * Captures both ends' (run, gen) at the translate and compares them
 * with the phys gen + the current table translate at write time. */
struct uml_nt_mm;
struct uml_nt_phys;
void uml_nt_flatwr_uacc_fixup(const struct uml_nt_mm *mm,
			      struct uml_nt_phys *ph,
			      unsigned long long va,
			      unsigned long long src_off,
			      unsigned long long gen_src,
			      unsigned long long dst_off,
			      unsigned long long gen_dst);

/* process.c (R17 DIAG): dump the vmalloc-band ledger ring — the
 * last n os_map_memory/os_unmap_memory window ops. Callers: the
 * flat-view tripwires in os_unmap_memory and the sweep mark-buffer
 * alloc failure (the stale-PTE WARN precedent, run 36984931372). */
void uml_nt_vmr_dump(const char *why, unsigned int n);

/* start_up.c (M5.6a [ktrip], map 117): arm the KERNEL-flat witness —
 * PAGE_READONLY on [lo,hi) inside THIS process's physmem view, the
 * one mapping no witness has ever protected. The crash reporter's
 * VEH repairs (back to RW) + replays on the first write, logging rip
 * + stack: a legit funnel writeback costs one line, an unknown rip
 * is the flat-write stomper. One window at a time; re-arms unprotect
 * the old page. */
void uml_nt_ktrip_arm(unsigned long long lo, unsigned long long hi);

/* start_up.c (M5.6a [ktrip-w], referee 37124011556 decode): SECOND
 * kernel-flat witness window, independent of the struct-page arm —
 * the struct page re-arms EVERY round (its static page tracker
 * unprotects whatever single window ktrip holds), so a fire-armed
 * chunk page would be displaced after one round. The
 * [tcchunk-POISON] fire path arms the fired chunk's own 4K page
 * here: the corruption lives at chunk+0/+8 (env text over
 * e->next+e->key — the clobbered key also blinds glibc's tcache
 * double-free check, leaving the chunk linked in tcache AND
 * unsorted), and the next kernel-flat write to that page names its
 * rip. Stub-side writes stay covered by the run-level cowtrap. */
void uml_nt_ktrip_w_arm(unsigned long long lo, unsigned long long hi);

/* start_up.c (M5.6a [kheap], referees 37124011556 + 37126690946): the
 * PRE-EMPTIVE whole-heap kernel-flat witness — [heap_start, heap_end)
 * PAGE_READONLY page-by-page in THIS process's physmem view, armed
 * BEFORE the corruption lands. Every kernel-flat write to a heap page
 * trips the VEH with its rip (funnel writeback = legit, one line;
 * unknown rip = the flat-write stomper). The catch unprotects only the
 * faulting page (replay) and the next uml_nt_kheap_sync call re-arms
 * dirty pages + drops/extends ranges whose piece re-homed (era
 * change). The heap is PIECEWISE (one VMA piece per re-homed run) so
 * the witness is a SET of flat ranges, one per piece. */
#define UML_NT_KHEAP_RANGES 12
struct uml_nt_kheap_piece {
	unsigned long long lo; /* flat, page-aligned */
	unsigned long long hi; /* flat, exclusive */
};
void uml_nt_kheap_sync(const struct uml_nt_kheap_piece *pcs, int n);

/* The [kheap] copy-owner ledger (M5.6a, referee 39791542482 line
 * ~89663): uml_nt_copy_verify registers the live bulk flat memcpy
 * before touching dst, so a kernel-flat trap inside memcpy names the
 * funnel by contract — not by heuristic stack slots. caller is the
 * copy_verify callsite (__builtin_return_address there). */
#define UML_NT_FLATCOPY_N 64
struct uml_nt_flatcopy_rec {
	unsigned long long dst, src, len;
	unsigned long long caller;
	const char *what;
	unsigned int active;
	unsigned int tick; /* flatcopy_cursor at begin — age order */
};
void uml_nt_flatcopy_begin(char *dst, const char *src,
			   unsigned long long len, const char *what,
			   unsigned long long caller);
void uml_nt_flatcopy_end(void);
int uml_nt_flatcopy_snapshot(struct uml_nt_flatcopy_rec *out);
/* Newest-first records whose dst range overlaps [flat_lo,flat_hi) —
 * the replay-lost fire's revert hunt: [kheap] only watches armed
 * pieces, so a copy_verify landing on an un-watched run is visible
 * only here. Returns the count filled (<= max). */
int uml_nt_flatcopy_covering(unsigned long long flat_lo,
			     unsigned long long flat_hi,
			     struct uml_nt_flatcopy_rec *out, int max);

/* stub_ctl.c (M5.6a [alloc-alias], map 121): the physalloc handout
 * probe — scan every live conn's VMAs into the freshly claimed
 * [off, off+nruns*RUN) range; a hit names the stale translation
 * ("alloc over a live run", the heap-trasher family). Log-only. */
void uml_nt_alloc_alias_scan(long long off, int nruns);

/* stub_ctl.c (M5.6a, feature cowcopy-race-class-fix): the RELEASE
 * GATE probe's kernel answer (pinned by main.c into
 * uml_nt_phys_mapped_probe, physalloc.h) — 1 while any live conn's
 * view LEDGER (VirtualQueryEx-confirmed) still maps [off, off+
 * nruns*RUN); a release that answers 1 refuses loud. */
int uml_nt_release_mapped_scan(long long off, int nruns);

/* skas/uaccess.c (M5.6a [deadwrite], lead 115): arm the destroy-path
 * writeback witness. While armed, EVERY translate-then-write (raw_
 * copy_to_user / clear_user / futex atomics) landing in the dying
 * mm's heap window [heap_start, +0x20000) logs "[deadwrite] tag=...
 * dying=..." with the call-site tag. Arm sites: the dispatch's
 * task-backed exit_group route (tag "exit") and uml_nt_mmctx_destroy
 * (tag "destroy") — the robust-list exit-fixup suspect set. The
 * dispatch entry disarms: a fresh syscall round on any conn is a
 * live context, and do_exit never returns, so the exit arm would
 * otherwise leak into every later round on this thread. */
void uml_nt_deadwrite_arm(int pid, const char *tag);
void uml_nt_deadwrite_disarm(void);

/* stub_ctl.c (M5.6a census + IMGWATCH, the why=a/why=p autopsy
 * pair): the run-pool census at exec/exit/pressure + the pure-RO
 * image-run fingerprints. See the census block comment in
 * stub_ctl.c. uml_nt_pressure_census is pinned into
 * uml_nt_phys_pressure_probe by main.c. */
struct uml_nt_stub_conn;
struct uml_nt_elf_image;
struct uml_nt_phys;
unsigned long long uml_nt_imgw_hash(const void *run_base);
void uml_nt_imgwatch_capture(struct uml_nt_stub_conn *c,
			     const struct uml_nt_elf_image *img, int reset);
void uml_nt_census(const char *tag, long long pid);
void uml_nt_pressure_census(struct uml_nt_phys *p);
/* syscall.c: the shared RO file cache's occupancy (entries/runs). */
void uml_nt_fcache_stats(int *entries, int *runs);

#endif
