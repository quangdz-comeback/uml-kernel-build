/* S561: the [fault-addr] budget, driven exactly as the stub drives it.
 *
 * Red-first: before ui-561 this file does not compile (no fa_budget.h) and the
 * sequence below is what fault_forensics printed 15,251,433 times in referee
 * 49851961778 — one line per fault, forever.
 *
 * The cases pin the four verdicts and the invariant that matters: a loop must be
 * bounded, its START must be visible, and a NEW address must not be hidden.
 */
#include <stdio.h>
#include <string.h>
#include "fa_budget.h"

static int fails;

static void ck(const char *what, int cond, long got, long want)
{
	if (cond) {
		printf("ok   %s (got %ld)\n", what, got);
	} else {
		printf("FAIL %s (got %ld want %ld)\n", what, got, want);
		fails++;
	}
}

int main(void)
{
	struct fa_budget b;
	unsigned i, prints = 0, exhausted = 0, distinct = 0, silent = 0;
	unsigned long long fa_a = 0x60da2f88ull, fa_b2 = 0x60db0000ull;

	/* 1: one address, 10000 faults — the referee's shape */
	fa_budget_init(&b);
	for (i = 0; i < 10000; i++) {
		switch (fa_budget_decide(&b, fa_a)) {
		case FA_PRINT: prints++; break;
		case FA_EXHAUSTED: exhausted++; break;
		case FA_DISTINCT: distinct++; break;
		default: silent++; break;
		}
	}
	ck("64 full lines (the loop's start is kept)", prints == FA_BUDGET_LINES,
	   prints, FA_BUDGET_LINES);
	ck("exactly one exhaustion line", exhausted == 1, exhausted, 1);
	ck("no distinct lines for one address", distinct == 0, distinct, 0);
	ck("everything else is silent", silent == 10000 - 64 - 1, silent,
	   10000 - 64 - 1);
	/* every call past the 64th is suppressed, including the one that
	 * announced the exhaustion */
	ck("suppressed counted", b.suppressed == 10000 - 64,
	   (long)b.suppressed, 10000 - 64);
	ck("budget engaged", fa_budget_engaged(&b) != 0, fa_budget_engaged(&b), 1);

	/* 2: a SECOND address after exhaustion is not hidden */
	ck("a new address gets one line",
	   fa_budget_decide(&b, fa_b2) == FA_DISTINCT, 0, 0);
	ck("  and only once", fa_budget_decide(&b, fa_b2) == FA_SILENT, 0, 0);

	/* 3: distinct announcements are themselves bounded */
	for (i = 0; i < 100; i++) {
		unsigned long long fa = 0x60da0000ull + (unsigned long long)i * 0x1000;

		fa_budget_decide(&b, fa);
	}
	ck("distinct lines capped", b.distinct <= FA_BUDGET_DISTINCT,
	   b.distinct, FA_BUDGET_DISTINCT);

	/* 4: a healthy run (few faults) is untouched */
	fa_budget_init(&b);
	for (i = 0; i < 10; i++)
		fa_budget_decide(&b, fa_a + i * 8);
	ck("10 distinct faults print in full", b.printed == 10, b.printed, 10);
	ck("nothing suppressed in a healthy run", b.suppressed == 0,
	   (long)b.suppressed, 0);
	ck("budget not engaged in a healthy run", fa_budget_engaged(&b) == 0,
	   fa_budget_engaged(&b), 0);

	printf(fails ? "# FAIL\n" : "# all ok\n");
	return fails != 0;
}
