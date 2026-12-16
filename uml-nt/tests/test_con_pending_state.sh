#!/usr/bin/env bash
# S544 (ii): what does uml_nt_console_pending() decide on?
#
# 544's panic stack put the death in uml_nt_console_pending+0xd — inside the exec
# window that console.c's own comment (S84) calls unsafe: "the flush runs kernel
# tty code from unblock_signals … inside the window where that very conn is
# committing an exec and its old mm is already gone".
#
#   [con-pending] live= armed= tty0= tty1= wq0= wq1= ring=   (cap 8)
#
# so the state the decision reads is a line, not an inference.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/console.c"

grep -q '\[con-pending\] live=%d armed=%d' "$C" || { echo "FAIL: no [con-pending]"; exit 1; }
for k in 'tty0=%p' 'tty1=%p' 'wq0=%d' 'wq1=%d' 'ring=%u'; do
	grep -qF "$k" "$C" || { echo "FAIL: [con-pending] lacks $k"; exit 1; }
done
# it must sit inside uml_nt_console_pending, before the return
awk '/int uml_nt_console_pending\(void\)/{f=1} f && /\[con-pending\]/{d=1} f && /^}/{exit !d}' "$C" \
	|| { echo "FAIL: the line is not inside pending()"; exit 1; }
grep -q 'if (cp_said++ < 8)' "$C" || { echo "FAIL: not capped"; exit 1; }

echo "con_pending_state: the pending decision names the state it reads"
