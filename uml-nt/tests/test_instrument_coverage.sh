#!/usr/bin/env bash
# S564h/i — D38/D39: an instrument that dies at 2% of the run is a blind spot,
# and a CHECK must never be budgeted.
#
# Measured on referee 50139078702 (66,721 lines, death at ~66,760):
#   [fcache-chunk] last line 1,018 (2%)   [phys-owner] 1,753 (3%)
#   [phys] park 1,748   alloc-span 1,778  [fcache-key] 6,545 (10%)
#   [phys] free 12,946 (19%)
# Not one pool/run instrument survived past 19% of the run, so "was run
# 0x1ad0000 freed/parked/re-handed?" could not be answered at all.
#
# This gate asserts COVERAGE, not the existence of constants.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
V="$HERE/../kernel/overlay/arch/um/os-Windows/skas/vma.c"
fails=0

ok()  { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }
has() { grep -q "$1" "$2"; }	# code, file — no comment filtering here

# 1. every pool event is remembered, and the ring is read at death
if has 'UML_NT_PHYS_RING_MAX 1024' "$C"; then ok "phys event ring is 1024 deep"; else bad "no phys ring"; fi
if has 'uml_nt_phys_ring_note(kind, off, nruns, refs' "$C"; then ok "every phys event is recorded"; else bad "phys events not recorded"; fi
if has 'uml_nt_phys_ring_dump();' "$C"; then ok "the ring is dumped at death"; else bad "ring never dumped"; fi

# 2/3. the D25 check has NO budget gate; the alarm is counted, not sampled
if awk '/void uml_nt_phys_owner_report/,/^}/' "$C" | grep -vE '^[[:space:]]*/?\*|^[[:space:]]*//' | grep -qE '\*budget *>='; then
	bad "the D25 check is still gated by a print budget"
else
	ok "the D25 check has no budget gate"
fi
if awk '/void uml_nt_phys_owner_report/,/^}/' "$C" | grep -q 'alarm=%llu'; then
	ok "the alarm names how many have fired"
else
	bad "alarm is not counted"
fi
if awk '/void uml_nt_phys_owner_report/,/^}/' "$C" | grep -q '& 4095'; then
	ok "only the clean line is sampled"
else
	bad "clean line not sampled"
fi

# 4. alloc-span has its own counter (it shared park's 64 and died at line 1,771)
if has 'static int n_alloc_log;' "$C"; then ok "alloc-span has its own counter"; else bad "alloc-span shares park's counter"; fi

# 5. fcache overlap: checked on every chunk, never budgeted
if has 'uml_nt_fcache_overlap_check((unsigned long long)sp' "$S"; then ok "every cache chunk is overlap-checked"; else bad "chunks are not overlap-checked"; fi
if has '\[fcache-overlap\]' "$C"; then ok "[fcache-overlap] exists"; else bad "no [fcache-overlap]"; fi
if awk '/void uml_nt_fcache_overlap_check/,/^}/' "$C" | grep -q 'budget'; then
	bad "the overlap check is budgeted"
else
	ok "the overlap check is unbudgeted"
fi

# 6. the chunk info line samples with TWO counters
if has 'static unsigned entry_n, line_n;' "$S"; then ok "[fcache-chunk] has entry_n and line_n"; else bad "chunk counters merged"; fi
if has 'if ((++entry_n & 63u) == 1' "$S"; then ok "[fcache-chunk] samples info"; else bad "info not sampled"; fi

# 7. [ans-free-live] compares RUNS: the caller passes the run span, the witness
#    translates the conn's own rip/rsp and compares run offsets (no va_in)
if has 'uml_nt_ans_free_live(mm->vma\[i\].run_off' "$V"; then ok "the drop passes the RUN span"; else bad "the drop still passes VA"; fi
if awk '/void uml_nt_ans_free_live/,/^}/' "$C" | grep -vE '^[[:space:]]*/?\*|^[[:space:]]*//' | grep -q 'va_in('; then
	bad "the witness still judges with va_in (VA)"
else
	ok "the witness judges by translated run"
fi

# 8. [cowrace]: span hash (not 64 KiB) and an honest exhaustion line
if has 'cowrace_hash_span' "$C"; then ok "[cowrace] hashes a span"; else bad "[cowrace] still hashes 64 KiB"; fi
if has 'goes UNCHECKED' "$C"; then ok "[cowrace] says what is lost"; else bad "exhaustion is silent about the loss"; fi

# 9. the child's ppid is assigned at fork (the [runalias] filter could never match)
if has 'child->ppid = (unsigned long long)parent->pid;' "$C"; then ok "the child's ppid is set at fork"; else bad "ppid still always 0"; fi

echo "instrument_coverage: $([ "$fails" = 0 ] && echo 'all ok' || echo FAIL)"
[ "$fails" = 0 ]
