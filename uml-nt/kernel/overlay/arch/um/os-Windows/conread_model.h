/* SPDX-License-Identifier: GPL-2.0 */
/*
 * conread_model.h — S498: WHEN a console read may report EOF.
 *
 * 497 left the login chain at a shell that exited by itself:
 *
 *   agetty -> /bin/login -> PAM session opened -> execve(/bin/bash)
 *   -> bash runs its profile -> bash reads its console fd -> ret=0 -> exit
 *   -> login: "session closed for user root"
 *
 * In this port the console is the chain's only stdin, so a 0 return IS EOF, and
 * the first EOF ends the shell. Upstream n_tty answers "no data, stop here" with
 * 0 from three places (hung-up file, hangup in progress, expired zero timeout —
 * VMIN=0/VTIME=0 is poll semantics, not EOF). For a pipe or a pty that is
 * correct and must stay; for a console it hands the reader an EOF no writer
 * meant. A console has no writer to lose, so its answer is PARK, and only a
 * signal (or the guest closing the fd) ends the wait.
 *
 * The rule, as a pure model the host test exercises.
 */
#ifndef _UML_NT_CONREAD_MODEL_H
#define _UML_NT_CONREAD_MODEL_H

/* Is this return value an EOF (nothing read, no error)? */
static inline int uml_nt_con_read_is_eof(long long ret)
{
	return ret == 0;
}

/* May a read on this kind of file report EOF with no data? A console may not;
 * every other file (pipe, pty, regular) keeps Linux's answer. */
static inline int uml_nt_con_read_must_park(int is_console, long long ret)
{
	return is_console && uml_nt_con_read_is_eof(ret);
}

/* The three upstream reasons a wait returns 0 — each becomes "park" for a
 * console and stays a 0 return everywhere else. */
#define UML_NT_CON_EOF_HUNG_UP_FILE	1
#define UML_NT_CON_EOF_HUPPING		2
#define UML_NT_CON_EOF_ZERO_TIMEOUT	3

static inline int uml_nt_con_eof_parks(int is_console, int reason)
{
	if (reason == UML_NT_CON_EOF_HUNG_UP_FILE ||
	    reason == UML_NT_CON_EOF_HUPPING ||
	    reason == UML_NT_CON_EOF_ZERO_TIMEOUT)
		return is_console ? 1 : 0;
	return 0;
}

#endif /* _UML_NT_CONREAD_MODEL_H */
