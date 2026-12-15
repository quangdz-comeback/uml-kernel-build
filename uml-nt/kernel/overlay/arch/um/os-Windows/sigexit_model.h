/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sigexit_model.h — S497: WHEN the return-to-guest work loop must run.
 *
 * Upstream Linux runs the thread's TIF work mask (reschedule, do_signal →
 * DEQUEUE, task_work/notify-resume, recalc) on EVERY return to user space —
 * exit_to_user_mode_loop()'s only gate is the thread's own flags. This port has
 * the loop (interrupt_end(), reached from uml_nt_signal_check) but had added a
 * plan-bookkeeping gate in front of it: "only when the round left no view op
 * unissued". Referee 495/496 measured what that costs: for the login chain the
 * stack window re-arms a two-op plan on essentially every syscall round, so the
 * gate was closed nearly always, the loop never ran, and a SIGTTIN in
 * signal->shared_pending (default action STOP) was never dequeued — every
 * blocking syscall answered -ERESTARTSYS → -EINTR for the life of the task.
 *
 * The rule this file pins, as a pure model the host test exercises:
 *
 *   WHETHER the loop runs  = the thread's work mask, and nothing else.
 *   WHERE it runs          = a real trap round whose previous plan is drained,
 *                            at the TOP of the round (before the trap is
 *                            served) — so a sigframe's own fixup ops are the
 *                            single op that round answers with, and so the
 *                            stream can never starve the delivery.
 *   WHAT a delivery costs  = the trap is not served this round; the frame
 *                            records the TRAP rip (no +2), so sigreturn
 *                            re-executes the syscall. No syscall is lost.
 */
#ifndef _UML_NT_SIGEXIT_MODEL_H
#define _UML_NT_SIGEXIT_MODEL_H

/* The subset of the kernel's TIF work mask this port can act on. */
#define UML_NT_WE_RESCHED	1u	/* TIF_NEED_RESCHED	*/
#define UML_NT_WE_SIGPENDING	2u	/* TIF_SIGPENDING | NOTIFY_SIGNAL */
#define UML_NT_WE_NOTIFY	4u	/* TIF_NOTIFY_RESUME	*/

#define UML_NT_WE_ALL		(UML_NT_WE_RESCHED | UML_NT_WE_SIGPENDING | \
				 UML_NT_WE_NOTIFY)

/* Anything to do at this return to user space? */
static inline int uml_nt_exit_work_wanted(unsigned flags)
{
	return (flags & UML_NT_WE_ALL) != 0;
}

/* The loop's gate: the thread decides. plan_left is named so the signature
 * shows it was considered — and ignored on purpose. */
static inline int uml_nt_exit_work_allowed(unsigned flags, int plan_left)
{
	(void)plan_left;
	return uml_nt_exit_work_wanted(flags);
}

/* The pre-service point exists only on a real trap with a drained plan. This
 * is a timing constraint on WHERE the loop runs; it never decides whether a
 * pending signal is handled — a closed point is retried on the next trap
 * round by construction (every trap round re-arms the point). */
static inline int uml_nt_exit_work_point_ok(int real_trap, int plan_left)
{
	return real_trap && plan_left == 0;
}

/* do_signal() dequeues before it acts: after one step a signal that was
 * pending is no longer in the mask. A default-STOP signal (SIGTTIN) therefore
 * stops the task and leaves NO bit for the next syscall to restart on. */
static inline int uml_nt_exit_sig_dequeued(int pending_before,
					   int pending_after)
{
	return pending_before && !pending_after;
}

#endif /* _UML_NT_SIGEXIT_MODEL_H */
