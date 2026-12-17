#!/usr/bin/env bash
# S564c: three instruments for "the libc text page had somebody else's bytes".
#
# (a) [ans-free-live] compared a LIVE conn's saved rip against ANOTHER mm's VA
#     range — VA spaces are per process, so all 189 alarms in referee 49892179473
#     were false (the mm being dropped was pid 7812's; pid 6580 merely maps libc at
#     the same VA). It now translates through the live conn's OWN mm and compares
#     the RUN it lives in with the run span being released.
# (b/d) [phys-owner] names every live conn whose mm still translates into a run at
#     the moment that run goes back to the pool — "the pool may hand these pages to
#     another file", with pid, va, prot and the file the conn believes is there.
# (c) [death-page] gives the death page's provenance as numbers: physical run,
#     4K page index inside the run, the file+offset the record says is there, and a
#     line-by-line comparison with the file ([file-content] death-page).
#
# Red-first: none of the three exists before S564c. Each is capped (8 frees, 8
# owners per free) — the [fault-addr] 16M-line lesson.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
V="$HERE/../kernel/overlay/arch/um/os-Windows/skas/vma.c"
fails=0

# (a) the witness must compare RUNS through the live conn's own mm
grep -q 'uml_nt_vma_translate(c->mm, lo, 1)' "$C" \
	|| { echo "FAIL: [ans-free-live] still compares VA ranges across processes"; fails=$((fails+1)); }
grep -q 'S564c (a): VA RANGES ARE PER PROCESS' "$C" \
	|| { echo "FAIL: the false-witness reason is not recorded"; fails=$((fails+1)); }

# (b/d) the owner report exists, is wired into a free, and is bounded
grep -q 'void uml_nt_phys_owner_report' "$C" \
	|| { echo "FAIL: no [phys-owner] report"; fails=$((fails+1)); }
grep -q 'uml_nt_phys_owner_report(off, nruns, refs, &owner_n)' "$C" \
	|| { echo "FAIL: the owner report is not called on a free"; fails=$((fails+1)); }
grep -q 'STILL MAPPED by pid' "$C" \
	|| { echo "FAIL: the owner line does not name the live mapper"; fails=$((fails+1)); }
grep -q 'claimed twice (D25)' "$C" \
	|| { echo "FAIL: the line does not state the consequence"; fails=$((fails+1)); }
grep -q 'if (\*budget >= 8)' "$C" \
	|| { echo "FAIL: the owner report is unbounded"; fails=$((fails+1)); }

# (c) the death page names its run, its page index and its record
grep -q '\[death-page\] rip=0x%llx vma_off=0x%llx run=0x%llx' "$C" \
	|| { echo "FAIL: no [death-page] provenance line"; fails=$((fails+1)); }
grep -q 'page_in_run=%llu' "$C" \
	|| { echo "FAIL: the page index inside the run is missing"; fails=$((fails+1)); }
grep -q 'uml_nt_file_content_proof((void \*)c, rip, "death-page")' "$C" \
	|| { echo "FAIL: the death page is not compared with its file"; fails=$((fails+1)); }

# the mm-drop path itself is unchanged in kind: still one unref per VMA
grep -q 'span_unref_for(ph, &mm->vma\[i\], owner)' "$V" \
	|| { echo "FAIL: the drop no longer unrefs per VMA"; fails=$((fails+1)); }


# (f) S564f: park and free had ONE shared budget of 64 — reached at line 5669 of a
#     67k-line run, so every later free printed nothing and "not seen" was read as
#     "did not happen" (wrong twice). Free now has its own budget, and the
#     live-mapping report is reached even when the print is budgeted out.
grep -q 'static int n_free_log;' "$C" || { echo "FAIL: free has no budget of its own"; fails=$((fails+1)); }
grep -q '(is_free ? ++n_free_log : ++n_park_log) <=' "$C" \
	|| { echo "FAIL: park and free still share one counter"; fails=$((fails+1)); }
awk '/if \(owner != \(const void \*\)0\)/,/return;/' "$C" | grep -q 'uml_nt_phys_owner_report' \
	|| { echo "FAIL: the owner report is skipped on the tagged (owner!=NULL) path"; fails=$((fails+1)); }
grep -q '\[fcache-reclaim\] ino=%lu fsize=%llu ro_runs=%u' "$S" \
	|| { echo "FAIL: no [fcache-reclaim] line"; fails=$((fails+1)); }


# (g) S564g: the D25 overlap is checkable AT THE HANDOUT. A span that lands inside
#     a live conn's mapping is the shape of the dying run (a 6-run span at
#     0x1a80000 sits inside libc's 28-run cached chunk [0x1a00000,0x1bc0000)).
P="$HERE/../kernel/overlay/arch/um/os-Windows/skas/physalloc.c"
grep -q 'uml_nt_phys_event("alloc-span"' "$P" \
	|| { echo "FAIL: the handout is not reported"; fails=$((fails+1)); }
grep -q 'for (k = 0; k < nruns; k++) {' "$P" || true
grep -q 'is_alloc' "$C" || { echo "FAIL: alloc-span does not reach the report"; fails=$((fails+1)); }
grep -q 'claimed twice (D25)' "$C" \
	|| { echo "FAIL: the report does not name the D25 claim"; fails=$((fails+1)); }

echo "phys_owner_witness: $([ "$fails" = 0 ] && echo 'all ok' || echo FAIL)"
[ "$fails" = 0 ]
