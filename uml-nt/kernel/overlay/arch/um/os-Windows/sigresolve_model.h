/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sigresolve_model.h — where a pending signal actually lives, and when a flag
 * with no bit behind it may be repaired.
 *
 * Referee 494 printed `[restart] … tp=1 tif_sig=1 pending0=0x0 fatal=0` and five
 * `recalc_sigpending()` calls did not move it. `signal_pending()` is only the
 * TIF_SIGPENDING bit; `pending0` was the THREAD's private mask. A signal that
 * arrives process-wide (SIGCHLD from an exiting child) lives in
 * signal->shared_pending, so the flag is real and the bit was simply not printed.
 *
 * The repair rule below is deliberately narrow: a flag may only be recalculated
 * when BOTH masks are empty. A blocked-but-real signal keeps its flag — that is
 * correct, and clearing it would lose a signal.
 */
#ifndef __UML_NT_SIGRESOLVE_MODEL_H
#define __UML_NT_SIGRESOLVE_MODEL_H

/* Resolve the signal number from the two pending masks, private first (a
 * thread's own signal is the more specific answer). Returns 0 when neither mask
 * holds anything — which is the ONLY state in which the flag is a phantom. */
static inline int uml_nt_sig_resolve(unsigned long long priv0,
				     unsigned long long shared0)
{
	unsigned long long m = priv0 != 0 ? priv0 : shared0;
	int i;

	if (m == 0)
		return 0;
	for (i = 1; i <= 64; i++)
		if (m & (1ull << (i - 1)))
			return i;
	return 0;
}

/* May the TIF flag be recalculated away? Only when nothing is pending anywhere.
 * `blocked` is reported separately: a real signal that the guest blocks keeps
 * the flag set, and that is a fact about the guest, not a bug here. */
static inline int uml_nt_sig_phantom(unsigned long long priv0,
				     unsigned long long shared0)
{
	return (priv0 == 0 && shared0 == 0) ? 1 : 0;
}

/* Three separate recalcs with the same bit still there is not a race — it is a
 * phantom that needs naming (the [sig-phantom] line). */
#define UML_NT_SIG_PHANTOM_CLEARS	3

static inline int uml_nt_sig_is_phantom(int clears, unsigned long long shared0,
					int sig)
{
	return (clears >= UML_NT_SIG_PHANTOM_CLEARS && sig != 0 &&
		shared0 != 0) ? 1 : 0;
}

/* S496: the default actions that need no handler. A signal whose default is
 * IGNORE or CONTINUE is never going to be run by anybody — leaving its bit
 * pending keeps TIF_SIGPENDING set and makes every blocking syscall restart
 * forever (the SIGTTIN shape of 495 was the STOP variant of the same hole).
 * x86-64 numbers, as the tree uses them. */
#define UML_NT_SIGURG	23
#define UML_NT_SIGCONT	18
#define UML_NT_SIGCHLD	17
#define UML_NT_SIGWINCH	28

static inline int uml_nt_sig_default_ign_or_cont(int sig)
{
	return (sig == UML_NT_SIGCHLD || sig == UML_NT_SIGURG ||
		sig == UML_NT_SIGWINCH || sig == UML_NT_SIGCONT) ? 1 : 0;
}

#endif /* __UML_NT_SIGRESOLVE_MODEL_H */
