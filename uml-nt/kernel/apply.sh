#!/usr/bin/env bash
# apply.sh — materialize the uml-nt overlay + patch series onto a fetched
# v6.18.62 tree (from `fetch.sh extract`). Never modifies the repo: the
# tree lives in the cache outside git (HANDOFF hard-rule 1).
#
# Why overlay+patches instead of a forked tree: kernel patches stay a
# readable series against pristine upstream; our new files (os-Windows/,
# defconfig, Makefile-os-Windows) copy in verbatim.
#
# Usage: apply.sh <tree-dir>   (idempotent — safe to re-run)
set -euo pipefail

TREE="${1:?usage: apply.sh <tree-dir>}"
# S559: the paths are overridable so a test can exercise the same script with a
# toy series (the pin's own invocation passes nothing and sees the real tree).
SERIES="${UML_NT_SERIES:-$ROOT/patches}"
OVERLAY="${UML_NT_OVERLAY:-$ROOT/overlay}"
REFERENCE="${UML_NT_REFERENCE:-$ROOT/reference}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
command -v patch >/dev/null 2>&1 || { echo "apply.sh: patch(1) not found" >&2; exit 1; }

cp -a "$OVERLAY/." "$TREE/"

status=0
# S559 (D30): the pin's own path is STRICT FIRST. On a clean series this is
# byte-for-byte the behaviour it always had — every patch applies with
# `patch -N -p1` and nothing else runs. Only when a patch refuses (a base whose
# context drifted) does the LADDER take over for THAT patch, printing the rung it
# needed and the drift it absorbed. The overlay is never the fix.
strict_ok=0
strict_bad=0
for p in "$SERIES"/*.patch; do
	if patch -s -N -p1 --dry-run -d "$TREE" -i "$p" 2>/dev/null; then
		strict_ok=$((strict_ok + 1))
	elif patch -s -N -R -p1 --dry-run -d "$TREE" -i "$p" 2>/dev/null; then
		strict_ok=$((strict_ok + 1))	# already applied
	else
		strict_bad=$((strict_bad + 1))
	fi
done

if [ "$strict_bad" = 0 ]; then
	# the pin's path: unchanged behaviour, no ladder in sight
	for p in "$SERIES"/*.patch; do
		if patch -s -N -p1 --dry-run -d "$TREE" -i "$p" 2>/dev/null; then
			patch -s -N -p1 -d "$TREE" -i "$p"
		fi
	done
	n_patches=$(find "$SERIES" -name '*.patch' | wc -l)
	echo "apply.sh: strict $strict_ok/$n_patches — no ladder needed"
	exit 0
fi

echo "apply.sh: strict failed on $strict_bad patch(es) — falling back to the ladder" >&2
python3 "$ROOT/../tools/series_apply.py" --tree "$TREE" \
	--series "$SERIES" --reference "$REFERENCE" || status=1
exit "$status"
