/* S549: the union's BEHAVIOUR, not its shape.
 *
 * 547's test asserted a function existed and a branch was present; the function
 * then asked every segment about the span's FIRST byte and answered 0x02 for a
 * run that also covers text (548: wanted=0x20 applied=0x2, init could not run).
 * These cases call the model directly.
 *
 *   seg [0,0x1000)    R
 *   seg [0x1000,0x2000) RX
 *   run [0,0x2000)    -> 0x20   (text anywhere in the run wins)
 *   run [0x1000,0x2000)-> 0x20
 *   run [0,0x1000)    -> 0x02   (rodata stays read-only)
 *   plus: X and W in one span -> 0x40 (cannot split)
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

int main(void)
{
	struct uml_nt_elfpt_seg s[3];

	memset(s, 0, sizeof(s));
	s[0].off = 0;      s[0].end = 0x1000;  s[0].x = 0; s[0].w = 0;
	s[1].off = 0x1000; s[1].end = 0x2000;  s[1].x = 1; s[1].w = 0;

	chk("run covering R+text", uml_nt_elfpt_prot_for_span(s, 2, 0, 0x2000), 0x20);
	chk("run inside text",     uml_nt_elfpt_prot_for_span(s, 2, 0x1000, 0x1000), 0x20);
	chk("run inside rodata",   uml_nt_elfpt_prot_for_span(s, 2, 0, 0x1000), 0x02);

	/* X and W in one span: cannot split, so RWX and say so */
	s[2].off = 0x2000; s[2].end = 0x3000; s[2].x = 0; s[2].w = 1;
	chk("run with text+writable", uml_nt_elfpt_prot_for_span(s, 3, 0, 0x3000), 0x40);

	/* the bss tail is RW even when the file part is R */
	s[0].bss_from = 0x800; s[0].bss_to = 0x1000;
	chk("run with a bss tail", uml_nt_elfpt_prot_for_span(s, 1, 0, 0x1000), 0x04);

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
