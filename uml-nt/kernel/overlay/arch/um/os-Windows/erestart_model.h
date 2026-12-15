/* SPDX-License-Identifier: GPL-2.0 */
/*
 * erestart_model.h — what to do when a syscall answers -ERESTARTSYS.
 *
 * -ERESTARTSYS (-512) is a request from the syscall implementation to the
 * ARCHITECTURE's return path: "nothing has been done, restart me, or turn me
 * into -EINTR if a signal handler is waiting". It is not an errno. Linux's
 * handle_syscall never lets it reach user space, which is why the value is
 * outside the errno range that every other path here guards (`ret > -512`).
 *
 * This port calls sys_call_table[] directly from the D16 dispatch, so there is
 * no return path that does that job — and referee 492 caught the consequence:
 * bash polled wait4(-1, NULL, 0, 0) with a live child and read -512, an errno
 * that does not exist, in a loop (8 identical tomb rounds, ret=-512).
 *
 * The decision is pure on purpose: a host test can pin it (test_erestartsys.sh)
 * and the kernel only carries it out.
 */
#ifndef __UML_NT_ERESTART_MODEL_H
#define __UML_NT_ERESTART_MODEL_H

#define UML_NT_ERESTART		(-512LL)	/* -ERESTARTSYS */

/* Outcomes. */
#define UML_NT_RESTART_PASS	0	/* not -ERESTARTSYS: hand it to the guest */
#define UML_NT_RESTART_EINTR	1	/* answer -EINTR (the guest runs its handler) */
#define UML_NT_RESTART_AGAIN	2	/* re-issue the syscall */

/*
 * ret       the syscall's answer
 * pending   a signal is pending on the calling task
 * handled   that signal has a handler the guest will run
 * restarts  how many times this syscall has already been re-issued
 * max       the budget (a syscall that keeps saying -ERESTARTSYS with no signal
 *           is broken; the hatch is -EINTR, never -512)
 */
static inline int uml_nt_restart_action(long long ret, int pending, int handled,
					int restarts, int max)
{
	if (ret != UML_NT_ERESTART)
		return UML_NT_RESTART_PASS;
	if (pending && handled)
		return UML_NT_RESTART_EINTR;
	if (restarts >= max)
		return UML_NT_RESTART_EINTR;	/* the hatch: -512 never escapes */
	return UML_NT_RESTART_AGAIN;
}

#endif /* __UML_NT_ERESTART_MODEL_H */
