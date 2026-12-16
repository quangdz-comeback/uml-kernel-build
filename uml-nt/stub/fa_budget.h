/* SPDX-License-Identifier: GPL-2.0 */
/*
 * os-Windows stub — the [fault-addr] print budget (S561).
 *
 * Referee 49851961778 produced a 2.0 GB artifact: 16,282,909 lines, of which
 * 15,251,433 were the SAME "[fault-addr] pid … fa=0x60da2f88 …" line. The loop
 * behind it was a real bug (fixed elsewhere), but an instrument with no cap is a
 * bug of its own: one fault loop must not be able to turn a referee artifact into
 * gigabytes of identical lines, and it must not hide the loop's own start.
 *
 * The policy, per THREAD (the tid is in the line):
 *
 *   - the first FA_BUDGET_LINES calls print in full — they name the loop's start
 *     and its first distinct addresses;
 *   - the next call prints exactly ONE line saying the budget is exhausted, with
 *     the suppressed count so far (that call is itself counted as suppressed);
 *   - after that, silence — except that each NEW distinct address gets one line
 *     (up to FA_BUDGET_DISTINCT) carrying the running suppressed total, so a
 *     second, different loop is not hidden by the first;
 *   - the final totals are printed at exit (or on the next distinct address,
 *     whichever comes first) — a run killed by the harness still leaves the
 *     numbers on the last line it printed.
 *
 * Pure, allocation-free and host-testable: tests/test_fa_budget.c drives the same
 * decide() the stub calls.
 */
#ifndef UML_NT_FA_BUDGET_H
#define UML_NT_FA_BUDGET_H

#define FA_BUDGET_LINES     64u	/* full lines per thread */
#define FA_BUDGET_DISTINCT   8u	/* one line per new address after that */

enum fa_verdict {
	FA_PRINT = 0,		/* within budget: print the full line */
	FA_EXHAUSTED,		/* the one "budget exhausted" line */
	FA_DISTINCT,		/* a new address after exhaustion */
	FA_SILENT,		/* count it and say nothing */
};

struct fa_budget {
	unsigned printed;		/* full lines printed */
	unsigned distinct;		/* distinct-address lines after that */
	unsigned long long suppressed;	/* calls not printed */
	unsigned long long last_fa;	/* last address printed */
	int exhausted_said;
};

static inline void fa_budget_init(struct fa_budget *b)
{
	b->printed = 0;
	b->distinct = 0;
	b->suppressed = 0;
	b->last_fa = 0;
	b->exhausted_said = 0;
}

static inline enum fa_verdict fa_budget_decide(struct fa_budget *b,
					       unsigned long long fa)
{
	if (b->printed < FA_BUDGET_LINES) {
		b->printed++;
		b->last_fa = fa;
		return FA_PRINT;
	}
	b->suppressed++;
	if (!b->exhausted_said) {
		b->exhausted_said = 1;
		b->last_fa = fa;
		return FA_EXHAUSTED;
	}
	if (fa != b->last_fa && b->distinct < FA_BUDGET_DISTINCT) {
		b->distinct++;
		b->last_fa = fa;
		return FA_DISTINCT;
	}
	return FA_SILENT;
}

/* did this thread's budget ever engage? (the exit line's condition) */
static inline int fa_budget_engaged(const struct fa_budget *b)
{
	return b->printed > FA_BUDGET_LINES || b->suppressed != 0;
}

#endif /* UML_NT_FA_BUDGET_H */
