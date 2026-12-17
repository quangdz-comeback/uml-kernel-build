/* S549 + D31: the union's BEHAVIOUR, and the partial-span ruling.
 *
 * S549 (kept): the union wins over a single offset's answer.
 * D31 (S562): the model may only speak for a span it FULLY covers. A run whose
 * tail no LOAD segment describes must get 0 ("no record") with *partial set, so
 * the caller keeps its own prot — never the covered part's narrower prot, which
 * re-asks the write repair forever (b678594's class, partial).
 *
 * The straddle cases are libsystemd-shared-252's real LOADs, page-aligned:
 *   seg0 R  [0x0,0x6b000)
 *   seg1 RX [0x6b000,0x252000)
 *   seg2 R  [0x252000,0x314000)
 *   seg3 RW [0x313000,0x332000)
 */
#include <stdio.h>
#include <string.h>
#include "elfpt_model.h"

static int fails;

static void chk(const char *what, int got, int want)
{
	if (got != want) {
		printf("FAIL %s: got 0x%x want 0x%x\n", what, got, want);
		fails++;
	} else {
		printf("ok   %s: 0x%x\n", what, got);
	}
}

/* S563: the call WRITES `partial`, so it must be sequenced BEFORE the flag is
 * read — reading both in one full-expression is undefined behaviour (C11
 * 6.5p2): clang let the call win, gcc let the read win and every straddle case
 * printed partial=-1. CHKP exists so this cannot be written wrongly again. */
#define CHKP(what, want, wantp, call) do {		\
		int g_ = (call);			\
		int gp_ = partial;			\
							\
		chkp((what), g_, (want), gp_, (wantp));	\
	} while (0)

static void chkp(const char *what, int got, int want, int gotp, int wantp)
{
	if (got != want || gotp != wantp) {
		printf("FAIL %s: got 0x%x partial=%d want 0x%x partial=%d\n",
		       what, got, gotp, want, wantp);
		fails++;
	} else {
		printf("ok   %s: 0x%x partial=%d\n", what, got, gotp);
	}
}

int main(void)
{
	struct uml_nt_elfpt_seg s[3];
	struct uml_nt_elfpt_seg lib[4];
	int partial;

	/* --- S549's cases (still true: a fully covered span unions) --- */
	memset(s, 0, sizeof(s));
	s[0].off = 0;      s[0].end = 0x1000;  s[0].x = 0; s[0].w = 0;
	s[1].off = 0x1000; s[1].end = 0x2000;  s[1].x = 1; s[1].w = 0;

	chk("run covering R+text", uml_nt_elfpt_prot_for_span(s, 2, 0, 0x2000), 0x20);
	chk("run inside text",     uml_nt_elfpt_prot_for_span(s, 2, 0x1000, 0x1000), 0x20);
	chk("run inside rodata",   uml_nt_elfpt_prot_for_span(s, 2, 0, 0x1000), 0x02);

	s[2].off = 0x2000; s[2].end = 0x3000; s[2].x = 0; s[2].w = 1;
	chk("run with text+writable", uml_nt_elfpt_prot_for_span(s, 3, 0, 0x3000), 0x40);

	/* the bss tail is RW even when the file part is R, and counts as covered */
	s[0].bss_from = 0x800; s[0].bss_to = 0x1000;
	chk("run with a bss tail", uml_nt_elfpt_prot_for_span(s, 1, 0, 0x1000), 0x04);

	/* --- D31: the four real straddle cases --- */
	memset(lib, 0, sizeof(lib));
	lib[0].off = 0x0;      lib[0].end = 0x6b000;  lib[0].x = 0; lib[0].w = 0;
	lib[1].off = 0x6b000;  lib[1].end = 0x252000; lib[1].x = 1; lib[1].w = 0;
	lib[2].off = 0x252000; lib[2].end = 0x314000; lib[2].x = 0; lib[2].w = 0;
	lib[3].off = 0x313000; lib[3].end = 0x332000; lib[3].x = 0; lib[3].w = 1;

	partial = -1;
	CHKP("straddle 1 [0x60000,0x70000) R+text", 0x20, 0,
	     uml_nt_elfpt_prot_for_span_ex(lib, 4, 0x60000, 0x10000, &partial));
	partial = -1;
	CHKP("straddle 2 [0x250000,0x260000) text+R", 0x20, 0,
	     uml_nt_elfpt_prot_for_span_ex(lib, 4, 0x250000, 0x10000, &partial));
	partial = -1;
	CHKP("straddle 3 [0x310000,0x320000) R+RW", 0x04, 0,
	     uml_nt_elfpt_prot_for_span_ex(lib, 4, 0x310000, 0x10000, &partial));

	/* THE RULING: the tail [0x332000,0x340000) belongs to no segment, so the
	 * model must not answer for the run at all. */
	partial = -1;
	CHKP("straddle 4 [0x330000,0x340000) PARTIAL gets no record", 0, 1,
	     uml_nt_elfpt_prot_for_span_ex(lib, 4, 0x330000, 0x10000, &partial));

	/* K31's case must stay 0: a fully uncovered span has no record. */
	partial = -1;
	CHKP("uncovered [0x332000,0x333000) stays no-record", 0, 1,
	     uml_nt_elfpt_prot_for_span_ex(lib, 4, 0x332000, 0x1000, &partial));

	/* THE LOOP-PREVENTION ASSERTION: the partial run must not be handed the
	 * covered part's 0x04 — that answer is what a write repair would re-read
	 * forever. */
	partial = -1;
	{
		int got = uml_nt_elfpt_prot_for_span_ex(lib, 4, 0x330000,
							0x10000, &partial);

		if (got == 0x04 || got == 0x40) {
			printf("FAIL tail was narrowed to 0x%x (a repair would "
			       "re-ask forever)\n", got);
			fails++;
		} else {
			printf("ok   tail is not narrowed to the covered "
			       "union (got 0x%x partial=%d)\n", got, partial);
		}
	}

	/* a run that ENDS exactly at the last segment's end is fully covered */
	partial = -1;
	CHKP("run ending at the segment end is covered", 0x04, 0,
	     uml_nt_elfpt_prot_for_span_ex(lib, 4, 0x330000, 0x2000, &partial));

	/* --- K31/S558: libsystemd's BSS page beyond the last segment --- */
	/* libsystemd-shared-252: its last LOAD ends at file model offset
	 * 0x32fff0, while the loader's writable BSS page is at 0x332000.
	 * No segment covers that page; 0 tells view_prot to keep the VMA's
	 * writable protection instead of manufacturing a read-only answer. */
	s[0].off = 0x313ef0; s[0].end = 0x32fff0;
	s[0].bss_from = 0x330cc0; s[0].bss_to = 0x32fff0;
	s[0].x = 0; s[0].w = 1;
	chk("BSS page beyond every recorded segment",
	    uml_nt_elfpt_prot_for_span(s, 1, 0x332000, 0x1000), 0);

	printf(fails ? "# FAIL\n" : "# all ok\n");
	return fails != 0;
}
