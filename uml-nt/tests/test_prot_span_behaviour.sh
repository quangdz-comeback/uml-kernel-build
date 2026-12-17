#!/usr/bin/env bash
# S549/D31/S563: the span union is tested by BEHAVIOUR — and the behaviour must
# be COMPILER-INDEPENDENT.
#
# S563: the first version of this gate read `partial` as one argument of the very
# call that writes it (C11 6.5p2, undefined behaviour). clang let the call win;
# gcc let the read win and every straddle case printed partial=-1. A green gate
# that is a compiler coin-flip is not a contract, so this runs the SAME source
# through both compilers (and through -O0/-O2 of each) and fails if any of them
# disagrees with the others or with itself.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INC="$HERE/../kernel/overlay/arch/um/os-Windows"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

comps=()
for c in clang gcc cc; do
	command -v "$c" >/dev/null 2>&1 && comps+=("$c")
done
# dedupe (cc is often gcc)
uniq_comps=()
for c in "${comps[@]}"; do
	id="$("$c" --version 2>/dev/null | head -1)"
	dup=0
	for u in "${uniq_comps[@]}"; do
		uid="$("$u" --version 2>/dev/null | head -1)"
		[ "$uid" = "$id" ] && dup=1
	done
	[ "$dup" = 0 ] && uniq_comps+=("$c")
done
[ "${#uniq_comps[@]}" -ge 1 ] || { echo "FAIL: no C compiler"; exit 1; }

# at least two DISTINCT builds: two compilers, or two optimisation levels
variants=()
if [ "${#uniq_comps[@]}" -ge 2 ]; then
	for c in "${uniq_comps[@]}"; do variants+=("$c -O2"); done
else
	variants+=("${uniq_comps[0]} -O0" "${uniq_comps[0]} -O2")
fi

ref=""
refname=""
for v in "${variants[@]}"; do
	# shellcheck disable=SC2086
	set -- $v
	cc="$1"; opt="$2"; tag="$cc $opt"
	# shellcheck disable=SC2086
	"$cc" $opt -Wall -Wextra -Werror -I"$INC" \
		-o "$TMP/t" "$HERE/test_prot_span_behaviour.c" \
		|| { echo "FAIL: $tag did not build"; exit 1; }
	if ! "$TMP/t" > "$TMP/out" 2>&1; then
		echo "FAIL: $tag: behaviour failed"
		cat "$TMP/out"
		exit 1
	fi
	got="$(cat "$TMP/out")"
	if [ -z "$ref" ]; then
		ref="$got"; refname="$tag"
	elif [ "$got" != "$ref" ]; then
		echo "FAIL: compiler-dependent behaviour ($refname vs $tag)"
		diff <(printf '%s\n' "$ref") <(printf '%s\n' "$got") | head -20
		exit 1
	fi
done

printf '%s\n' "$ref"

# --- S563 self-check: the gate must be able to FAIL -------------------------
# Re-create the unsequenced read (the S562 bug) in a copy and confirm that a
# compiler genuinely disagrees with itself/others about it. If this "negative
# control" passes everywhere, the agreement above proves nothing.
neg="$TMP/neg.c"
python3 - "$HERE/test_prot_span_behaviour.c" "$neg" <<'PYNEG'
import re, sys
src = open(sys.argv[1]).read()
bug = """	partial = -1;
	chkp("straddle 1 [0x60000,0x70000) R+text",
	     uml_nt_elfpt_prot_for_span_ex(lib, 4, 0x60000, 0x10000, &partial),
	     0x20, partial, 0);"""
good = re.search(r"\tpartial = -1;\n\tCHKP\(\"straddle 1[^\n]*\n[^\n]*\n?", src)
if not good:
    sys.exit(2)
open(sys.argv[2], "w").write(src.replace(good.group(0), bug))
PYNEG
neg_seen=0
for v in "${variants[@]}"; do
	# shellcheck disable=SC2086
	set -- $v
	cc="$1"; opt="$2"
	# shellcheck disable=SC2086
	"$cc" $opt -w -I"$INC" -o "$TMP/neg" "$neg" 2>/dev/null || continue
	"$TMP/neg" > "$TMP/neg.out" 2>&1 || neg_seen=1
done
[ "$neg_seen" = 1 ] || { echo "FAIL: the gate cannot detect the UB it exists for"; exit 1; }

echo "prot_span_behaviour: $refname + $(( ${#variants[@]} - 1 )) other build(s) agree, and the UB case is detected"
