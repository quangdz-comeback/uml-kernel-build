#!/usr/bin/env bash
# S506: classify the rip the guest died on — inline, at every death.
#
# 505 died early (17.976 lines vs the usual 70k) on
#   [exc-ring] pid 7204 code=0xc000001d rip=0x608cc057 rsp=0x6087ca90
# in a conn with 63 rounds, and the log could not say whether that rip was the
# binary's TEXT or DATA inside a file-backed run — the question [exec-map]
# answers at map time, asked at the only moment it matters. A dump that only
# runs at map time cannot answer it for a conn that died later.
#
#   [death-map] pid= cmd= rip= vma=[,) prot= run= why=elf-text|file-map-data|
#               anon-exec|non-exec-region|outside bytes=<16 raw>
#   [death-map] verdict: rip is NOT executable — …
#
# and the hygiene's own totals, so its criterion is readable even in a run that
# dies before any UNOWNED record prints one:
#
#   [dhyg] sum windows=N evicted_host=M
#
# The field that counts host pointers REMOVED is named host_removed (it was
# mislabelled host_left in 505, which read as "left behind").
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="$HERE/../kernel/overlay/arch/um/os-Windows"
C="$O/skas/stub_ctl.c"
U="$O/util.c"

# ---- 1. host_removed, not host_left ------------------------------------
grep -q 'host_removed=%llu' "$C" || { echo "FAIL: the eviction count is not named host_removed"; exit 1; }
if grep -q 'host_left=' "$C"; then
	echo "FAIL: the mislabelled host_left is still printed"; exit 1
fi
grep -q '\[dhyg\] sum windows=%d evicted_host=%llu' "$C" \
	|| { echo "FAIL: no [dhyg] sum line"; exit 1; }
grep -q 'g_dhyg_evicted += host;' "$C" \
	|| { echo "FAIL: the eviction total is not accumulated"; exit 1; }
grep -q 'g_dhyg_windows++;' "$C" || { echo "FAIL: windows are not counted"; exit 1; }

# ---- 2. [death-map] at every death ------------------------------------
grep -q 'void uml_nt_death_map_dump(void)' "$C" \
	|| { echo "FAIL: no [death-map] dump"; exit 1; }
for piece in 'why=%s' 'bytes=%016llx%016llx' 'vma=[0x%llx,0x%llx)' 'prot=0x%x'; do
	grep -qF "$piece" "$C" || { echo "FAIL: [death-map] cannot print $piece"; exit 1; }
done
# S514 unified the classifier: [death-map] now returns uml_nt_vma_class()'s
# label, so the vocabulary lives in that one function.
grep -q 'why = uml_nt_vma_class((void \*)c, rip);' "$C" \
	|| { echo "FAIL: [death-map] does not use the shared classifier"; exit 1; }
for why in 'elf-text' 'libc-text' 'libc-data' 'file-map-unknown' 'anon-exec' 'outside' 'non-exec'; do
	grep -qF "\"$why\"" "$C" || { echo "FAIL: classifier cannot say $why"; exit 1; }
done
# the classification must reuse the exec-map vocabulary
grep -q 'uml_nt_imgwatch_is_image(c, v->run_off)' "$C" \
	|| { echo "FAIL: elf-text is not decided by the image set"; exit 1; }
grep -q 'v->flags & UML_NT_VMA_FILE' "$C" \
	|| { echo "FAIL: file-map-data is not decided by the file flag"; exit 1; }
# ... and it must fire from the death funnel, not only at map time
grep -q 'uml_nt_death_map_dump();' "$U" \
	|| { echo "FAIL: [death-map] is not called from os_dump_core"; exit 1; }
grep -q 'uml_nt_dispatch_hygiene_summary();' "$U" \
	|| { echo "FAIL: [dhyg] sum is not called from os_dump_core"; exit 1; }
# the funnel has no conn argument: the round's conn is remembered
grep -q 'uml_nt_death_note_conn((void \*)c)' "$C" \
	|| { echo "FAIL: the round's conn is not recorded for the death funnel"; exit 1; }
grep -q 'no conn for this death' "$C" \
	|| { echo "FAIL: a death outside a round is not named as such"; exit 1; }
# S516b: the remembered conn can be a FREED one — refuse it by pointer compare
grep -q 'if (c != NULL && !uml_nt_conn_registered(c))' "$C" \
	|| { echo "FAIL: [death-map] dereferences a stale conn"; exit 1; }
grep -q 'stale conn pointer %px' "$C" \
	|| { echo "FAIL: a stale conn is not named at the death"; exit 1; }
grep -q 'uml_nt_stub_view_ok(c->d)' "$C" \
	|| { echo "FAIL: [death-map] reads d without checking the view"; exit 1; }
# a non-executable rip gets an explicit verdict
grep -q 'verdict: rip is NOT executable' "$C" \
	|| { echo "FAIL: the non-executable verdict is missing"; exit 1; }

echo "death_map: every death names its rip's region, and the hygiene totals are readable"
