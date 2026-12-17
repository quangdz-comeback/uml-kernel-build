#!/usr/bin/env bash
# S556: rotation-check is ONE COMMAND for "does the next base apply cleanly".
#
# It must, without network:
#   - copy the overlay into the tree,
#   - dry-run every patch and NAME the file + hunk that fails,
#   - be idempotent on a tree that already carries the series (already-applied),
#   - exit non-zero exactly when something failed.
#
# The real series is 23 patches; this test runs the same logic on a tiny fake
# series so the behaviour (not the corpus) is what is pinned.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOL="$HERE/../tools/rotation-check.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

shellcheck -x "$TOOL" >/dev/null || { echo "FAIL: shellcheck"; exit 1; }

mkdir -p "$TMP/tree" "$TMP/overlay" "$TMP/series"
printf 'one\ntwo\nthree\n' > "$TMP/tree/file.txt"
printf 'from overlay\n' > "$TMP/overlay/ov.txt"

# a patch that applies cleanly
cat > "$TMP/series/0001-good.patch" <<'P'
--- a/file.txt
+++ b/file.txt
@@ -1,3 +1,3 @@
-one
+ONE
 two
 three
P

# a patch that does NOT apply (hunk 1, wrong context)
cat > "$TMP/series/0002-bad.patch" <<'P'
--- a/file.txt
+++ b/file.txt
@@ -1,3 +1,3 @@
-nope
+NOPE
 two
 three
P

out=$(TREE="$TMP/tree" SERIES="$TMP/series" OVERLAY="$TMP/overlay" \
	bash "$TOOL" --no-fetch 2>&1) && rc=0 || rc=$?
echo "$out" | grep -q 'overlay: copied' || { echo "FAIL: overlay not copied"; exit 1; }
# S559: the ladder prints one level= line per patch (and the summary counts
echo "$out" | grep -q '0001-good.patch level=strict(-C3) OK' \
	|| { echo "FAIL: good patch not clean"; exit 1; }
echo "$out" | grep -q 'FAILED 0002-bad.patch file=file.txt hunk=1' \
	|| { echo "FAIL: the failing file+hunk are not named"; exit 1; }
echo "$out" | grep -q 'summary clean=1 strict=1 laddered=0 already=0 skipped=0 failed=1' \
	|| { echo "FAIL: bad summary"; exit 1; }
[ "$rc" != 0 ] || { echo "FAIL: exit 0 with a failure"; exit 1; }

# idempotent re-run: the good patch is already applied -> already-applied, still non-zero for bad
out2=$(TREE="$TMP/tree" SERIES="$TMP/series" OVERLAY="$TMP/overlay" \
	bash "$TOOL" --no-fetch 2>&1) && rc2=0 || rc2=$?
echo "$out2" | grep -q '0001-good.patch level=already OK' \
	|| { echo "FAIL: idempotent re-run not recognised"; exit 1; }
# the bad patch is still bad, so the second run still exits non-zero
[ "$rc2" != 0 ] || { echo "FAIL: exit 0 on an idempotent re-run with a failure"; exit 1; }

echo "rotation_check_tool: one command names the failing file+hunk, and says CLEAN only when it is"
