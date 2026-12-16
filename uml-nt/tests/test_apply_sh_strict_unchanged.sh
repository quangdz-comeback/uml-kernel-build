#!/usr/bin/env bash
# S559: the pin's path must not regress.
#
# apply.sh keeps its old behaviour on a clean series: every patch applies with
# `patch -N -p1`, nothing else runs, and the ladder is never mentioned. Only a
# refused patch may summon the ladder — and then it must print the rung and the
# drift.
# shellcheck disable=SC2016  # the script's own shell text is literal here
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
A="$HERE/../kernel/apply.sh"

grep -q 'strict_ok=0' "$A" || { echo "FAIL: no strict counter"; exit 1; }
grep -q 'if \[ "\$strict_bad" = 0 \]' "$A" || { echo "FAIL: no strict-first branch"; exit 1; }
grep -q 'falling back to the ladder' "$A" || { echo "FAIL: no fallback notice"; exit 1; }
grep -q 'tools/series_apply.py' "$A" || { echo "FAIL: the ladder is not wired"; exit 1; }
# the strict branch must apply with the ORIGINAL command, unchanged
grep -q 'patch -s -N -p1 -d "\$TREE" -i "\$p"' "$A" \
	|| { echo "FAIL: the original strict command changed"; exit 1; }
bash -n "$A" || { echo "FAIL: syntax"; exit 1; }

# behaviour: a tiny clean series applies strictly and says so, with no [series] line
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/kernel/patches" "$TMP/kernel/overlay" "$TMP/tree"
printf 'one\ntwo\nthree\n' > "$TMP/tree/f.txt"
cat > "$TMP/kernel/patches/0001-t.patch" <<'P'
--- a/f.txt
+++ b/f.txt
@@ -1,3 +1,3 @@
-one
+ONE
 two
 three
P
out=$(UML_NT_SERIES="$TMP/kernel/patches" UML_NT_OVERLAY="$TMP/kernel/overlay" \
	UML_NT_REFERENCE="$TMP/kernel/reference" bash "$A" "$TMP/tree" 2>&1) && rc=0 || rc=$?
[ "$rc" = 0 ] || { echo "FAIL: clean series did not apply"; echo "$out"; exit 1; }
echo "$out" | grep -q 'apply.sh: strict 1/1 — no ladder needed' \
	|| { echo "FAIL: no strict verdict line"; echo "$out"; exit 1; }
echo "$out" | grep -q '\[series\]' && { echo "FAIL: the ladder ran on a clean series"; exit 1; }
grep -q '^ONE$' "$TMP/tree/f.txt" || { echo "FAIL: the patch did not land"; exit 1; }

# and a drifted series must NOT be silently accepted: it must reach the ladder
printf 'one\ntwo\nthree\n' > "$TMP/tree/f.txt"
# every context line differs -> strict `patch -N -p1` refuses, the ladder must run
cat > "$TMP/kernel/patches/0001-t.patch" <<'P'
--- a/f.txt
+++ b/f.txt
@@ -1,3 +1,3 @@
-ONE
+ONE-HERE
 two
 three
P
mkdir -p "$TMP/kernel/reference"
printf 'one\ntwo\nthree\n' > "$TMP/kernel/reference/f.txt"
out2=$(UML_NT_SERIES="$TMP/kernel/patches" UML_NT_OVERLAY="$TMP/kernel/overlay" \
	UML_NT_REFERENCE="$TMP/kernel/reference" bash "$A" "$TMP/tree" 2>&1) || true
echo "$out2" | grep -q 'falling back to the ladder' \
	|| { echo "FAIL: drift did not reach the ladder"; echo "$out2"; exit 1; }
echo "$out2" | grep -q 'level=' || { echo "FAIL: no rung printed"; echo "$out2"; exit 1; }

echo "apply_sh_strict_unchanged: clean series is byte-for-byte the old path; only drift climbs"
