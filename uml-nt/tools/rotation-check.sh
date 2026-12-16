#!/usr/bin/env bash
# rotation-check.sh — ONE COMMAND: does the next base apply cleanly?
#
# S556 (base rotation policy): M5.5b is declared stable on the PIN only
# (kernel/fetch.sh LINUX_VERSION + PIN_SHA256_DEFAULT, overlay+patches 23/23
# clean). Before M5.7 the base rotates, and the first question is never "does it
# build" but "does the series still apply". This answers that, with the failing
# file and hunk named, and without touching the repo.
#
# Usage:
#   V=6.18.68 SHA256=<tar.xz sha256> uml-nt/tools/rotation-check.sh
#   V=7.3.9  uml-nt/tools/rotation-check.sh --no-fetch   # reuse a cached tree
#
# Env:
#   V         target kernel version (required unless --no-fetch)
#   SHA256    pin for the tarball (optional; fetch.sh keeps its default pin)
#   TREE      reuse an extracted tree (implies --no-fetch)
#   CACHE     cache dir (default: fetch.sh's)
#
# Output:
#   [rotation] version=… tree=…
#   [rotation] overlay: copied
#   [rotation] patch NN/23 clean|FAILED file=… hunk=…
#   [rotation] summary clean=N failed=M (of T)
#   exit 0 only when every patch applies cleanly
#
# The patch ladder this check justifies lives in ARCHITECTURE D30: when a patch
# fails on a new base, the PATCH SERIES becomes tolerant (-C3/-C1/-C0/merge3),
# the overlay is not rewritten.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"			# …/uml-nt
SERIES="${SERIES:-$ROOT/kernel/patches}"
OVERLAY="${OVERLAY:-$ROOT/kernel/overlay}"
# D30: the pristine reference for the merge3 rung (only files the series edits)
REFERENCE="${REFERENCE:-$ROOT/kernel/reference}"
FETCH="$ROOT/kernel/fetch.sh"

no_fetch=0
[ "${1:-}" = "--no-fetch" ] && no_fetch=1

V="${V:-${UML_NT_LINUX_VERSION:-}}"
CACHE="${CACHE:-}"
TREE="${TREE:-}"

if [ -z "$TREE" ]; then
	if [ -z "$V" ]; then
		echo "[rotation] usage: V=<version> $0 (or TREE=<extracted tree> $0 --no-fetch)" >&2
		exit 2
	fi
	if [ "$no_fetch" = 0 ]; then
		echo "[rotation] fetching linux-$V …"
		UML_NT_LINUX_VERSION="$V" ${SHA256:+UML_NT_PIN_SHA256="$SHA256"} \
			bash "$FETCH" extract || { echo "[rotation] fetch FAILED"; exit 2; }
	fi
	TREE=$(
		UML_NT_LINUX_VERSION="$V" bash -c '
			. "$1" >/dev/null 2>&1 || true
			printf "%s" "${CACHE_DIR:-}"' _ "$FETCH" 2>/dev/null
	)
	if [ -z "$TREE" ] || [ ! -d "$TREE/src-v$V" ]; then
		# fall back to fetch.sh's documented cache layout
		TREE="${HOME}/.cache/uml-nt/src-v$V"
	fi
fi

if [ ! -d "$TREE" ]; then
	echo "[rotation] no tree at $TREE (fetch it or pass TREE=…)" >&2
	exit 2
fi

V="${V:-$(basename "$TREE" | sed 's/^src-v//')}"
echo "[rotation] version=$V tree=$TREE"

# ---- overlay (verbatim copy; the policy says the overlay is never the fix) ----
cp -a "$OVERLAY/." "$TREE/" || { echo "[rotation] overlay copy FAILED"; exit 2; }
echo "[rotation] overlay: copied"

# ---- the series through the LADDER (D30), level per patch printed -----------
# rungs: git apply -C3 -> -C1 -> -C0 -> patch --fuzz=3 -> three-way merge against
# the in-repo pristine reference/ tree; every applied patch is verified line by
# line (added lines must be present) before it is accepted.
SUMM="$(mktemp)"
python3 "$ROOT/tools/series_apply.py" --tree "$TREE" --series "$SERIES" \
	${REFERENCE:+--reference "$REFERENCE"} --report "$SUMM" \
	| sed 's/^/[rotation] /'
clean=$(awk -F'\t' '$3=="ok"' "$SUMM" | wc -l)
failed=$(awk -F'\t' '$3=="fail"' "$SUMM" | wc -l)
already=$(awk -F'\t' '$2=="already"' "$SUMM" | wc -l)
skipped=$(awk -F'\t' '$2 ~ /^skipped/' "$SUMM" | wc -l)
laddered=$(awk -F'\t' '$3=="ok" && $2!="strict(-C3)" && $2!="already" && $2 !~ /^skipped/' "$SUMM" | wc -l)
leveltab=$(awk -F'\t' '$3=="ok" && $2!="strict(-C3)" && $2!="already" && $2 !~ /^skipped/ {print "  " $1 " -> " $2}' "$SUMM")
gatedtab=$(awk -F'\t' '$2 ~ /^skipped/ {print "  " $1 " -> " $2}' "$SUMM")
rm -f "$SUMM"

echo "[rotation] summary clean=$clean strict=$((clean-laddered-already-skipped)) laddered=$laddered already=$already skipped=$skipped failed=$failed"
[ -n "$leveltab" ] && printf "[rotation] ladder:\n%s\n" "$leveltab"
[ -n "$gatedtab" ] && printf "[rotation] gated-out:\n%s\n" "$gatedtab"
[ "$failed" = 0 ] && echo "[rotation] verdict: CLEAN — the series applies to $V" \
	|| echo "[rotation] verdict: NOT CLEAN — make the series tolerant (ARCHITECTURE D30), do not rewrite the overlay"
[ "$failed" = 0 ]
