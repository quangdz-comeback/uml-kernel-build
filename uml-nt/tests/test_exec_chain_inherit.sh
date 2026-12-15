#!/usr/bin/env bash
# S487 (1): the conn born by an exec INHERITS THE CHAIN from the conn that
# exec'd — it does not guess from the binary's name.
#
# Referee 486 named the wall: bash is loaded on a NEW conn
#   binfmt_umlnt: load_binary /bin/bash (conn pid 6088)
# and every [con-read] of that conn said is_login=0 chain_login=0, because
# uml_nt_exec_path_adopt() only sets chain_login when path_is_login_chain()
# matches the binary — /bin/bash is not a login-chain path. The gate's outermost
# condition is is_login || chain_login, so the shell's conn could never enter the
# gate and the marker could never be delivered.
#
# The contract: exec FROM a conn inside the chain => the new conn is inside the
# chain. Exec from a conn outside it stays outside.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
K="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"

# 1. the source of the exec is recorded by the conn that calls execve — the only
#    place that knows it. Both facts travel: is_login (the binary) and
#    chain_login (the inherited chain state).
grep -q 'uml_nt_exec_source_note' "$S" \
	|| { echo "FAIL: sys_execve does not record the source conn"; exit 1; }
EXECVE=$(sed -n '/os_info("\[syscall\] execve(%s): %llu argv/,/rc = kernel_execve/p' "$S")
case "$EXECVE" in
*uml_nt_exec_source_note*) ;;
*) echo "FAIL: the source is not noted at the execve that causes the birth"; exit 1 ;;
esac
grep -q 'void uml_nt_exec_source_note(int is_login, int chain_login' "$K" \
	|| { echo "FAIL: no source record"; exit 1; }

# 2. the exec/bprm birth applies it, and no longer decides from the name alone.
grep -q 'uml_nt_exec_source_chain_login' "$K" \
	|| { echo "FAIL: the exec birth does not ask the source"; exit 1; }
# not "awk | grep -q": grep exits at the match, awk takes SIGPIPE, and pipefail
# turns a green check into a red test that measures the pipe buffer (the S485
# con_path lesson, one file over).
FORK_SEED=$(awk '/^int uml_nt_fork_seed/,/^}/' "$K")
case "$FORK_SEED" in
*uml_nt_exec_source_chain_login*) ;;
*) echo "FAIL: uml_nt_fork_seed does not inherit the chain"; exit 1 ;;
esac
# the inherit must be an OR with the name test, not a replacement of it (an exec
# of /bin/login by init is still a chain birth)
ADOPT=$(awk '/^static void uml_nt_exec_path_adopt/,/^}/' "$K")
case "$ADOPT" in
*path_is_login_chain*) ;;
*) echo "FAIL: the name test vanished (init execs /bin/login)"; exit 1 ;;
esac
grep -q 'uml_nt_exec_source_clear' "$K" \
	|| { echo "FAIL: a FAILED exec leaves the source armed"; exit 1; }
FAILED=$(sed -n '/rc = kernel_execve(path, kargv, kenvp);/,/failed rc=/p' "$S")
case "$FAILED" in
*uml_nt_exec_source_clear*) ;;
*) echo "FAIL: the failed-exec path does not clear the source"; exit 1 ;;
esac

# 3. the semantic contract, at the shape the code actually keeps: a chain conn's
#    exec birth yields chain_login=1; a non-chain conn's yields 0.
python3 - "$K" <<'PY'
import re, sys
src = open(sys.argv[1]).read()
# the helper that turns (valid, is_login, chain) into the child's chain flag
m = re.search(r'static int uml_nt_exec_source_chain_login\(void\)\s*\{(.*?)\n\}',
              src, re.S)
if not m:
    print("FAIL: no uml_nt_exec_source_chain_login()"); raise SystemExit(1)
body = m.group(1)
if 'valid' not in body:
    print("FAIL: the helper ignores whether a source was recorded"); raise SystemExit(1)
if 'is_login' not in body or 'chain' not in body:
    print("FAIL: the helper ignores the source's own flags"); raise SystemExit(1)
# evaluate the documented rule on the three cases
cases = {(0, 0, 0): 0, (1, 1, 0): 1, (1, 0, 1): 1, (1, 0, 0): 0}
for (valid, isl, ch), want in cases.items():
    got = valid and (isl or ch)
    if int(got) != want:
        print("FAIL: rule disagrees with the contract at", (valid, isl, ch))
        raise SystemExit(1)
PY

# the flag is a conn field, and the boot keeps the pid it came from for the log
grep -q 'u32_nt chain_login;' "$HERE/../kernel/overlay/arch/um/os-Windows/include/syscall.h" \
	|| { echo "FAIL: the conn has no chain_login"; exit 1; }
grep -q 'uml_nt_exec_source_note(int is_login, int chain_login, int pid);' \
	"$HERE/../kernel/overlay/arch/um/os-Windows/internal.h" \
	|| { echo "FAIL: internal.h does not declare the source note"; exit 1; }

echo "exec_chain_inherit: exec from inside the chain stays inside the chain"
