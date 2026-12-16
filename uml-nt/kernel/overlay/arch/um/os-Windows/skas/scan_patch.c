// SPDX-License-Identifier: GPL-2.0
/*
 * os-Windows/skas/scan_patch.c — central syscall→ud2 patcher (§5.1).
 *
 * Upstream seccomp UML lets guest `syscall` instructions hit a
 * SECCOMP_RET_TRAP filter. There is no seccomp on NT: instead every
 * guest `0F 05` (syscall) is patched to `0F 0B` (ud2) ONCE in the
 * shared physmem section — every stub maps the same physical pages
 * and sees the patch immediately. R3 false-positive risk: immediates
 * and jump tables may contain `0F 05` bytes — only patch what a
 * linear-sweep length decoder confirms as an instruction boundary
 * (M0/S6: 0 FP on the busybox/libc corpus).
 *
 * Decoder ported verbatim from spikes/s6_scan.c (freestanding now).
 * Unknown opcode → bail on the sweep position (conservative: never
 * patch what we cannot decode).
 *
 * Self-contained on purpose: tests/test_scan_patch.sh compiles this
 * file directly on Linux CI (no kernel headers in scope). No libc
 * calls — the kernel build has none (-nostdlib).
 */
typedef unsigned char u8_scan;

/* S533: the host test compiles this file without the kernel's logger. */
#ifdef UML_NT_SCAN_NO_LOG
#define scan_log(...) do { } while (0)
extern int snprintf(char *buf, unsigned long n, const char *fmt, ...);
#define scan_snprintf snprintf
static int uml_nt_boot_flag(const char *k, int d)
{
	(void)k;
	return d;
}
#else
extern void os_info(const char *fmt, ...);
extern int snprintf(char *buf, unsigned long n, const char *fmt, ...);
#define scan_snprintf snprintf
extern int uml_nt_boot_flag(const char *key, int def);
#define scan_log(...) os_info(__VA_ARGS__)
#endif

/* S533: one line when the sweep is handed a pointer it must not read. */
static void bad_scan_ptr(unsigned long caller, unsigned long ptr)
{
	static int n;

	if (n++ > 4)
		return;
	scan_log("[scan-patch] bad-ptr=0x%lx caller=0x%lx src=%d\n",
		 ptr, caller, 0);
}

static int addr_len(const u8_scan *p, const u8_scan *end)
{
	u8_scan m, mod, rm, s;
	int n = 1;

	if (p >= end)
		return -1;
	m = *p++; mod = m >> 6; rm = m & 7;
	if (mod == 3)
		return 1;
	if (rm == 4) {
		if (p >= end)
			return -1;
		s = *p++; n++;
		if ((s & 7) == 5 && mod == 0)
			n += 4;
	} else if (mod == 0 && rm == 5) {
		n += 4;
	}
	if (mod == 1)
		n += 1;
	else if (mod == 2)
		n += 4;
	return n;
}

/* ModRM (+SIB/disp) plus a trailing immediate; 0 = truncated. */
static int modrm_imm(const u8_scan *s, const u8_scan *p,
		     const u8_scan *end, int imm)
{
	int al = addr_len(p, end);

	if (al < 0 || p + al + imm > end)
		return 0;
	return (int)(p - s) + al + imm;
}

/* Length of the opcode + operands that follow a map selector: `map`
 * 1 = 0F, 2 = 0F 38, 3 = 0F 3A. Shared by the legacy escapes and the
 * VEX/EVEX prefixes (which name the map instead of spelling it). */
static int map_len(const u8_scan *s, const u8_scan *p, const u8_scan *end,
		   int map)
{
	u8_scan o2;

	if (p >= end)
		return 0;
	o2 = *p++;
	if (map == 2)
		return modrm_imm(s, p, end, 0);
	if (map == 3)
		return modrm_imm(s, p, end, 1);

	if (o2 >= 0x80 && o2 <= 0x8F) /* jcc rel32 */
		return p + 4 > end ? 0 : (int)(p - s) + 4;
	if ((o2 >= 0x05 && o2 <= 0x09) || o2 == 0x0B || o2 == 0x0E ||
	    (o2 >= 0x30 && o2 <= 0x37) || o2 == 0x77 ||
	    o2 == 0xA0 || o2 == 0xA1 || o2 == 0xA2 || o2 == 0xA8 ||
	    o2 == 0xA9 || o2 == 0xAA || (o2 >= 0xC8 && o2 <= 0xCF))
		return (int)(p - s); /* no operands */
	if (o2 == 0x04 || o2 == 0x0A || o2 == 0x0C ||
	    (o2 >= 0x24 && o2 <= 0x27) || o2 == 0x36 || o2 == 0x39 ||
	    (o2 >= 0x3B && o2 <= 0x3F) || o2 == 0x7A || o2 == 0x7B)
		return 0; /* undefined */
	if ((o2 >= 0x70 && o2 <= 0x73) || o2 == 0xA4 || o2 == 0xAC ||
	    o2 == 0xBA || o2 == 0xC2 || (o2 >= 0xC4 && o2 <= 0xC6) ||
	    o2 == 0x0F /* 3DNow! suffix byte */)
		return modrm_imm(s, p, end, 1);
	return modrm_imm(s, p, end, 0); /* every other 0F xx has ModRM */
}

/*
 * x86-64 instruction length. Every defined one-byte opcode, the 0F /
 * 0F 38 / 0F 3A maps and the VEX/EVEX encodings are sized exactly; a
 * wrong length desyncs the sweep and silently skips the next
 * `syscall` — the M5.1c busybox had 4 of 115 left raw (MOVSXD 0x63
 * missing, 0x81 without its ModRM, 0x66 imm16 ignored, 0F BA/C1/A4/AC
 * missing), and a raw `syscall` runs an NT system service with Linux
 * arguments. Invalid-in-64-bit opcodes return 0 (the sweep steps one
 * byte and resyncs).
 */
static int insn_len(const u8_scan *p, const u8_scan *end)
{
	const u8_scan *s = p;
	u8_scan b, op;
	int rexw = 0, opsz16 = 0, adsz32 = 0, immz;

	for (;;) {
		if (p >= end)
			return 0;
		b = *p;
		if (b == 0x66) {
			opsz16 = 1;
			p++;
			continue;
		}
		if (b == 0x67) {
			adsz32 = 1;
			p++;
			continue;
		}
		if (b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x3E ||
		    b == 0x26 || b == 0x36 || b == 0x64 || b == 0x65 ||
		    b == 0xF0) {
			p++;
			continue;
		}
		if (b >= 0x40 && b <= 0x4F) {
			/* REX binds only when it directly precedes the
			 * opcode; a later prefix voids it (harmless for
			 * lengths either way). */
			rexw = (b & 8) != 0;
			p++;
			continue;
		}
		break;
	}
	if (p >= end)
		return 0;
	op = *p++;
	/* REX.W wins over 0x66 for operand size. */
	immz = (opsz16 && !rexw) ? 2 : 4;

	if (op == 0x0F) {
		if (p >= end)
			return 0;
		if (*p == 0x38)
			return map_len(s, p + 1, end, 2);
		if (*p == 0x3A)
			return map_len(s, p + 1, end, 3);
		return map_len(s, p, end, 1);
	}

	/* VEX: C5 = 2-byte (implied map 0F), C4 = 3-byte (map in the
	 * low 5 bits of the first payload byte). Always VEX in 64-bit
	 * mode. */
	if (op == 0xC5) {
		if (p >= end)
			return 0;
		return map_len(s, p + 1, end, 1);
	}
	if (op == 0xC4) {
		int map;

		if (p + 2 > end)
			return 0;
		map = p[0] & 0x1F;
		if (map < 1 || map > 3) {
			static int jt_said;

			if (jt_said++ < 8)
				scan_log("[jt] idx=%d len=3 base=map refuse=1 "
					 "foreign-table=0\n", map);
			return 0;
		}
		return map_len(s, p + 2, end, map);
	}
	/* EVEX: 62 P0 P1 P2, map in P0's low bits (disp8*N keeps the
	 * one-byte displacement size). */
	if (op == 0x62) {
		int map;

		if (p + 3 > end)
			return 0;
		map = p[0] & 0x07;
		if (map < 1 || map > 3) {
			static int jt_said2;

			if (jt_said2++ < 8)
				scan_log("[jt] idx=%d len=3 base=evex refuse=1 "
					 "foreign-table=0\n", map);
			return 0;
		}
		return map_len(s, p + 3, end, map);
	}

	if (op < 0x40) {
		switch (op & 7) {
		case 0: case 1: case 2: case 3:
			return modrm_imm(s, p, end, 0);
		case 4:
			return p + 1 > end ? 0 : (int)(p - s) + 1;
		case 5:
			return p + immz > end ? 0 : (int)(p - s) + immz;
		default:
			return 0; /* 06/07/0E/16/17/1E/1F/27/2F/37/3F:
				   * invalid in 64-bit (prefixes and 0F
				   * were consumed above) */
		}
	}
	if (op >= 0x50 && op <= 0x5F)
		return (int)(p - s);
	if (op == 0x63)
		return modrm_imm(s, p, end, 0);
	if (op == 0x68)
		return p + immz > end ? 0 : (int)(p - s) + immz;
	if (op == 0x69)
		return modrm_imm(s, p, end, immz);
	if (op == 0x6A)
		return p + 1 > end ? 0 : (int)(p - s) + 1;
	if (op == 0x6B)
		return modrm_imm(s, p, end, 1);
	if (op >= 0x6C && op <= 0x6F)
		return (int)(p - s);
	if (op >= 0x70 && op <= 0x7F)
		return p + 1 > end ? 0 : (int)(p - s) + 1;
	if (op == 0x80 || op == 0x83)
		return modrm_imm(s, p, end, 1);
	if (op == 0x81)
		return modrm_imm(s, p, end, immz);
	if (op >= 0x84 && op <= 0x8F)
		return modrm_imm(s, p, end, 0);
	if (op >= 0x90 && op <= 0x99)
		return (int)(p - s);
	if (op >= 0x9B && op <= 0x9F)
		return (int)(p - s);
	if (op >= 0xA0 && op <= 0xA3) {
		int moffs = adsz32 ? 4 : 8;

		return p + moffs > end ? 0 : (int)(p - s) + moffs;
	}
	if ((op >= 0xA4 && op <= 0xA7) || (op >= 0xAA && op <= 0xAF))
		return (int)(p - s);
	if (op == 0xA8)
		return p + 1 > end ? 0 : (int)(p - s) + 1;
	if (op == 0xA9)
		return p + immz > end ? 0 : (int)(p - s) + immz;
	if (op >= 0xB0 && op <= 0xB7)
		return p + 1 > end ? 0 : (int)(p - s) + 1;
	if (op >= 0xB8 && op <= 0xBF) {
		int n = rexw ? 8 : (opsz16 ? 2 : 4);

		return p + n > end ? 0 : (int)(p - s) + n;
	}
	if (op == 0xC0 || op == 0xC1 || op == 0xC6)
		return modrm_imm(s, p, end, 1);
	if (op == 0xC7)
		return modrm_imm(s, p, end, immz);
	if (op == 0xC2 || op == 0xCA)
		return p + 2 > end ? 0 : (int)(p - s) + 2;
	if (op == 0xC8)
		return p + 3 > end ? 0 : (int)(p - s) + 3;
	if (op == 0xC3 || op == 0xC9 || op == 0xCB || op == 0xCC ||
	    op == 0xCF)
		return (int)(p - s);
	if (op == 0xCD)
		return p + 1 > end ? 0 : (int)(p - s) + 1;
	if ((op >= 0xD0 && op <= 0xD3) || (op >= 0xD8 && op <= 0xDF))
		return modrm_imm(s, p, end, 0);
	if (op == 0xD7)
		return (int)(p - s);
	if ((op >= 0xE0 && op <= 0xE7) || op == 0xEB)
		return p + 1 > end ? 0 : (int)(p - s) + 1;
	if (op == 0xE8 || op == 0xE9)
		return p + 4 > end ? 0 : (int)(p - s) + 4;
	if (op >= 0xEC && op <= 0xEF)
		return (int)(p - s);
	if (op == 0xF1 || op == 0xF4 || op == 0xF5 ||
	    (op >= 0xF8 && op <= 0xFD))
		return (int)(p - s);
	if (op == 0xF6 || op == 0xF7) {
		/* group 3: only TEST (/0, /1) carries an immediate */
		if (p >= end)
			return 0;
		if ((p[0] & 0x38) <= 0x08)
			return modrm_imm(s, p, end, op == 0xF6 ? 1 : immz);
		return modrm_imm(s, p, end, 0);
	}
	if (op == 0xFE || op == 0xFF)
		return modrm_imm(s, p, end, 0);
	return 0; /* invalid in 64-bit mode → the sweep steps a byte */
}

/*
 * Scan [buf, len) from `entry_off` (plus a sweep from offset 0 — same
 * two-pass trick as S6) and patch every decoded `0F 05` to `0F 0B`.
 * Returns the number of patches applied.
 *
 * `markp` = caller-provided scratch of at least `len` bytes. M5.1c.6b:
 * this used to be `__builtin_alloca(len)` with the note "caller keeps
 * len small (M2 init)" — the exec loader broke that promise the first
 * time it loaded a real image (busybox text segment = 0x30000): the
 * alloca sank rsp ~192KB below the THREAD_SIZE kernel stack, and the
 * memset over it zeroed the four neighbouring vmalloc task stacks
 * (the off-CPU pad guard caught the fill at rip 6001d362 = memset_orig,
 * rdx=0x30000) and sprayed the mark bytes — 0/1 per decoded byte — over
 * suspended tasks' schedule chains, which killed the net reader
 * (ret-to-0x1000100) the moment the vector channel went live.
 */
/* Shelley 210: count what the patcher WOULD patch, using the patcher's own
 * criterion — an instruction-boundary 2-byte 0f 05. A byte-pair scan is not
 * a witness (sixteen "hits" in libc were immediates and tables); this is. */
unsigned long uml_nt_count_syscalls(void *buf, unsigned long len)
{
	u8_scan *b = buf, *end = b + len;
	unsigned long o = 0, n = 0;

	while (o + 2 <= len) {
		int L = insn_len(b + o, end);

		if (L <= 0 || o + L > (unsigned long)len) {
			o++;
			continue;
		}
		if (L == 2 && b[o] == 0x0F && b[o + 1] == 0x05)
			n++;
		o += L;
	}
	return n;
}

/* S536: THE SWEEP SAYS WHAT IT WALKS. Two guesses in a row (529's union RWX,
 * 535's kernel-image window) came from inferring the sweep's target from a VMA
 * class; the input is cheaper to measure than to guess: buf, len, end, the run
 * it belongs to, whose task it is, and who called. */
struct uml_nt_scan_ctx {
	unsigned long long guest, run_start, run_end;
	int file, pid;
	unsigned long long caller;
	unsigned long long sec_lo, sec_hi;	/* the physmem section's real span */
};
static struct uml_nt_scan_ctx g_scan_ctx;

void uml_nt_scan_ctx(unsigned long long guest, unsigned long long run_start,
		     unsigned long long run_end, int file, int pid,
		     unsigned long long caller, unsigned long long sec_lo,
		     unsigned long long sec_hi)
{
	g_scan_ctx.sec_lo = sec_lo;
	g_scan_ctx.sec_hi = sec_hi;
	/* the section span comes from the caller (this file stays freestanding) */
	g_scan_ctx.guest = guest;
	g_scan_ctx.run_start = run_start;
	g_scan_ctx.run_end = run_end;
	g_scan_ctx.file = file;
	g_scan_ctx.pid = pid;
	g_scan_ctx.caller = caller;
}

/* S550 (2): FOUND vs PATCHED. If the sweep saw a syscall at an instruction
 * boundary and did not patch it, the guest will execute `syscall` at ring 3 —
 * a privileged instruction — and die without a message. That is a candidate for
 * "init exits 0" that costs one line to rule in or out. */
static void sweep_say(unsigned long found, unsigned long patched,
		      unsigned long giveup, unsigned long skipped,
		      unsigned long len)
{
	static int said;

	if (said++ < 8)
		scan_log("[sweep] found=%lu patched=%lu giveup=%lu skipped=0x%lx "
			 "len=0x%lx\n", found, patched, giveup, skipped, len);
}

unsigned long uml_nt_patch_syscalls(void *buf, unsigned long len,
				    unsigned long entry_off, void *markp)
{
	u8_scan *b = buf, *end;
	unsigned long o, patched = 0;
	unsigned found = 0, giveup_n = 0, skipped = 0;
	int pass;

	(void)markp;
	/* S537 (3): THE SWEEP-DISABLE LEVER. One bit decides whether D20 patching
	 * happens at all, because 536's [scan-in] left exactly one question open:
	 * are the deaths near insn_len caused by WRITING ud2 into runs that were
	 * already lowered to RX? lever off => no sweep, no write, and the boot gets
	 * to answer by living or dying. */
	{
		static int sweep_on = -1;

		if (sweep_on < 0) {
			sweep_on = uml_nt_boot_flag("uml_nt_sweep", 1);
			scan_log("[sweep] lever uml_nt_sweep=%d applied=%d\n",
				 sweep_on, sweep_on);
		}
		if (!sweep_on)
			return 0;
	}
	/* S533: THE SWEEP MUST NOT RUN OFF THE RUN. insn_len() already refuses to
	 * decode past `end`, but a wild `buf` makes `end` itself meaningless, and
	 * 532's death (insn_len+0x296, pte_write=1, kernel image) is a deref that
	 * the decoder thought was in bounds. Two invariants, cheap and absolute:
	 *   1. the span [buf, buf+len) must not wrap;
	 *   2. buf must be non-NULL and len >= 2.
	 * A violation is named, not tolerated. */
	{
		/* S536 (1): one line in, naming the input — and (2) the REAL
		 * bound: the sweep may only walk what the physmem section
		 * actually holds. If it is handed more, LEN IS CLAMPED to the
		 * section's end; a buffer that starts outside it is refused.
		 * Neither decision consults a VMA class. */
		static int in_said;
		unsigned long long lo = (unsigned long long)buf;
		unsigned long long hi = lo + len;

		if (in_said++ < 8)
			scan_log("[scan-in] buf=0x%llx len=0x%llx end=0x%llx "
				 "guest=0x%llx run=[0x%llx,0x%llx) file=%d "
				 "pid=%d caller=0x%llx\n",
				 lo, (unsigned long long)len, hi,
				 g_scan_ctx.guest, g_scan_ctx.run_start,
				 g_scan_ctx.run_end, g_scan_ctx.file,
				 g_scan_ctx.pid, g_scan_ctx.caller);
	}
	if (buf == 0 || len < 2) {
		bad_scan_ptr(0, (unsigned long)buf);
		return 0;
	}
	/* S536 (2): THE REAL BOUND IS THE SECTION, NOT A CLASS. The decoder must
	 * never read past what the physmem section actually holds; if the caller
	 * hands more, LEN IS CLAMPED to the section's end (one line, cap 8). A
	 * buffer starting outside the section is refused outright. */
	if (g_scan_ctx.sec_hi != 0) {
		unsigned long long lo = (unsigned long long)buf;
		unsigned long long hi = lo + len;

		if (lo < g_scan_ctx.sec_lo || lo >= g_scan_ctx.sec_hi) {
			bad_scan_ptr(g_scan_ctx.caller, lo);
			return 0;
		}
		if (hi > g_scan_ctx.sec_hi) {
			static int clamp_said;
			unsigned long long nl = g_scan_ctx.sec_hi - lo;

			if (clamp_said++ < 8)
				scan_log("[scan-in] clamp len 0x%llx->0x%llx "
					 "why=uncommitted at=0x%llx\n",
					 (unsigned long long)len, nl, lo);
			len = (unsigned long)nl;
		}
	}
	end = b + len;
	if ((unsigned long)buf + len < (unsigned long)buf) {
		bad_scan_ptr(0, (unsigned long)buf);
		return 0;
	}

	for (pass = 0; pass < 2; pass++) {
		o = (pass == 0) ? 0 : entry_off;
		if (pass == 1 && entry_off >= len)
			continue;
		while (o + 2 <= len) {
			static int run_l0;
			int L;

			/* S551 (2): RE-ANCHOR AT PAGE BOUNDARIES. A decode that
			 * straddles the boundary lands the walk at an odd offset
			 * and every 2-byte instruction afterwards steps past the
			 * next page's first byte — 550's image text was missed
			 * exactly this way. Snapping near the boundary costs
			 * nothing and keeps the code pages aligned. */
			if ((o & 0xfffull) > 0xff0ull) {
				o = (o | 0xfffull) + 1ull;
				run_l0 = 0;
				continue;
			}
			L = insn_len(b + o, end);

			if (L <= 0 || o + L > (unsigned long)len) {
				/* S539 (3)(4): SILENCE IS THE BUG. A zero length
				 * means the decoder could not bound this
				 * instruction; the byte is skipped one at a time
				 * (a legitimate way to find 0f 05) but the event
				 * is counted, and the first 32 say where and what
				 * the bytes were — plus the guest VA the caller
				 * named, so a boundary error is visible. */
				static int d_said;

				if (d_said++ < 32) {
					unsigned k, nb = (len - o < 16) ?
							 (unsigned)(len - o) : 16;
					unsigned long long gva =
						g_scan_ctx.guest +
						(unsigned long long)o;

					{
						/* S540 (4): ONE snprintf for the
						 * whole line — chunked scan_log
						 * left bytes16 empty (539). */
						char dl[160];
						int dn, off2 = 0, k2;

						dn = scan_snprintf(dl, sizeof(dl),
							"[decode] L=%d at=0x%llx "
							"guest_va=0x%llx bytes16=",
							L, (unsigned long long)o,
							gva);
						for (k2 = 0; k2 < (int)nb &&
						     dn + off2 < (int)sizeof(dl) - 3;
						     k2++, off2 += 2)
							scan_snprintf(dl + dn + off2,
								 3, "%02x",
								 (unsigned)b[o + k2]);
						if (dn > 0)
							scan_log("%s\n", dl);
						(void)k;
					}
				}
				/* S540 (5): GIVE-UP. Eight unbreakable bytes in
				 * a row mean this is not an instruction stream;
				 * walking on only manufactures false hits (and the
				 * jmpq-class faults). Stop this run, loudly. */
				{
					if (++run_l0 >= 32) {
						/* S551: GIVE-UP IS LOCAL, NOT FATAL TO
						 * THE RUN. 550 showed the image's 1.6 MB
						 * text abandoned after eight bytes of
						 * ELF header — and with it every
						 * `0f 05` the guest would execute at
						 * ring 3. Skip to the next page
						 * boundary and keep decoding; data
						 * pages cost one resync each. */
						unsigned long long from = o;
						/* S551: step a 16-byte block, not a whole
						 * page: an ELF header is 64 bytes and the
						 * code behind it lives in the SAME page.
						 * Only a page that yields nothing for a
						 * full sweep reaches the page skip below. */
						unsigned long long nxt =
							(o + 16ull) & ~(16ull - 1);
						unsigned long long adv;

						/* only a page's worth of
						 * unbreakable bytes means data;
						 * shorter stretches are walked
						 * byte-by-byte (533 patched the
						 * image that way). */
						if (nxt <= o)
							nxt = o + 16ull;
						if (nxt > (unsigned long long)len)
							nxt = (unsigned long long)len;
						adv = nxt - from;
						skipped += adv;
						giveup_n++;
						if (giveup_n <= 8)
							scan_log("[sweep] resync "
								 "at=0x%llx skipped=0x%llx\n",
								 nxt, adv);
						if (nxt >= (unsigned long long)len) {
							sweep_say(found, patched,
								  giveup_n,
								  skipped, len);
							return patched;
						}
						o = nxt;
						run_l0 = 0;
						continue;
					}
				}
				o++;
				continue;
			}
			run_l0 = 0;
			if (L == 2 && b[o] == 0x0F && b[o + 1] == 0x05) {
				found++;
				static int w_said;

				/* S537 (5): every patch names its VA, so a write into a
				 * lowered run is a line and not an inference. */
				if (w_said++ < 8)
					scan_log("[scan-write] va=0x%llx ok=1\n",
						 (unsigned long long)o);
				b[o + 1] = 0x0B;
				patched++;
			}
			o += L;
		}
	}
	sweep_say(found, patched, giveup_n, skipped, len);
	return patched;
}
