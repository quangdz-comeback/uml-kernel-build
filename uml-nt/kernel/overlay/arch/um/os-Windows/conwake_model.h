/* SPDX-License-Identifier: GPL-2.0 */
/*
 * conwake_model.h — S500: WHICH parked reader a console insert wakes.
 *
 * 499 left one narrow question: the shell's console read parked
 * ([con-read] pid=3228 fd=0 len=9 with no completion) while the marker's 14
 * bytes had already been echoed into the queue. Echo proves the bytes reached
 * SOME line discipline; it does not prove they reached the reader's.
 *
 * The identity of a reader is (port, itty) — the port index it parked through
 * and the tty object the file it reads really holds — NOT the port index alone.
 * A port index outlives the tty opened on it (close/reopen installs a new
 * tty_struct), so waking "whatever port 1 holds now" can wake nobody, and
 * inserting into it can hand the bytes to a tty with no reader while the real
 * reader keeps parking forever. That is the "any reader can eat the bytes"
 * class: the key must be (port, reader), not just port.
 *
 * The rule, as a pure model the host test exercises:
 *   park(pid, port, itty, req)  — a read is waiting on that exact tty
 *   insert(port, itty)          — bytes arrived on that exact tty
 *   -> the readers woken are exactly those parked on (port, itty)
 *   -> a reader parked on the same port but a DIFFERENT itty is NOT woken
 */
#ifndef _UML_NT_CONWAKE_MODEL_H
#define _UML_NT_CONWAKE_MODEL_H

#define UML_NT_CON_READERS_MAX	8

struct uml_nt_con_reader {
	int used;
	int pid;
	int fd;
	int port;
	unsigned long long itty;
	int req;
};

struct uml_nt_con_readers {
	struct uml_nt_con_reader r[UML_NT_CON_READERS_MAX];
	int overflow;		/* a park that did not fit — counted, never silent */
};

/* A read is about to wait on (port, itty). Returns 0, or -1 when the table is
 * full: a reader that cannot be named must be LOUD, because the marker's
 * target list would otherwise be a lie. */
static inline int uml_nt_con_park(struct uml_nt_con_readers *t, int pid,
				  int fd, int port,
				  unsigned long long itty, int req)
{
	int i;

	for (i = 0; i < UML_NT_CON_READERS_MAX; i++) {
		if (t->r[i].used)
			continue;
		t->r[i].used = 1;
		t->r[i].pid = pid;
		t->r[i].fd = fd;
		t->r[i].port = port;
		t->r[i].itty = itty;
		t->r[i].req = req;
		return 0;
	}
	t->overflow++;
	return -1;
}

/* The read returned (bytes>=0) or failed: that reader is no longer waiting. */
static inline int uml_nt_con_unpark(struct uml_nt_con_readers *t, int pid)
{
	int i, n = 0;

	for (i = 0; i < UML_NT_CON_READERS_MAX; i++) {
		if (t->r[i].used && t->r[i].pid == pid) {
			t->r[i].used = 0;
			n++;
		}
	}
	return n;
}

/* How many readers are parked on this exact (port, itty) — the number an insert
 * must wake. */
static inline int uml_nt_con_parked_on(const struct uml_nt_con_readers *t,
				       int port, unsigned long long itty)
{
	int i, n = 0;

	for (i = 0; i < UML_NT_CON_READERS_MAX; i++)
		if (t->r[i].used && t->r[i].port == port &&
		    t->r[i].itty == itty)
			n++;
	return n;
}

/* The wake decision, one reader at a time: same port AND same tty. */
static inline int uml_nt_con_should_wake(const struct uml_nt_con_reader *r,
					 int port, unsigned long long itty)
{
	return r->used && r->port == port && r->itty == itty;
}

/* The port a marker must be inserted into, given the parked readers: the port
 * of the (port, itty) pair that actually has a waiter, or -1 when nobody is
 * waiting (then the caller falls back to every open port). */
static inline int uml_nt_con_first_parked_port(const struct uml_nt_con_readers *t)
{
	int i;

	for (i = 0; i < UML_NT_CON_READERS_MAX; i++)
		if (t->r[i].used)
			return t->r[i].port;
	return -1;
}

#endif /* _UML_NT_CONWAKE_MODEL_H */
