#!/usr/bin/env bash
# S549: the span union is tested by BEHAVIOUR (see the .c file's cases).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
CC="${CC:-clang}"
"$CC" -O1 -Wall -Wextra -Werror -I"$HERE/../kernel/overlay/arch/um/os-Windows" \
	-o "$TMP/t" "$HERE/test_prot_span_behaviour.c"
"$TMP/t"
