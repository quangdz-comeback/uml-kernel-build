#!/usr/bin/env bash
# S564b / D34: every `run:` block of every workflow must be valid BASH.
#
# Referee 50133849036 died in PREP: a `printf '... \'echo ...\' ...'` in a
# SINGLE-quoted shell string closed the string (in single quotes `\'` is not an
# escape), phase-shifted the rest of the step, and swallowed the `awk '` opening
# 50 lines below — bash reported a syntax error at the awk body and the runner
# burned. 123 unit tests and three green workflows did not see it, because
# NOTHING ran `bash -n` over the workflows.
#
# This gate does, and it is honest about shells:
#   - a step whose effective shell is powershell/pwsh is SKIPPED (bash -n on
#     PowerShell is a false alarm — six of them);
#   - `defaults.run.shell` at job and workflow level is honoured;
#   - a NEGATIVE CONTROL proves the gate can fail: the exact D34 string, quoted
#     wrongly, must be rejected.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WF="$HERE/../../.github/workflows"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

fail=0
okn=0
skipn=0

emit() { # <python> <file>
	python3 "$1" "$2"
}

cat > "$TMP/extract.py" <<'PYX'
import json, sys, yaml

wf = sys.argv[1]
doc = yaml.safe_load(open(wf))
wf_shell = ((doc.get("defaults") or {}).get("run") or {}).get("shell", "")
out = []
for job_name, job in (doc.get("jobs") or {}).items():
    job_shell = ((job.get("defaults") or {}).get("run") or {}).get("shell",
                                                                 wf_shell)
    for i, step in enumerate(job.get("steps") or []):
        run = step.get("run")
        if not isinstance(run, str):
            continue
        shell = step.get("shell", job_shell) or "bash"
        out.append({"job": job_name, "i": i, "name": step.get("name", ""),
                    "shell": shell, "run": run})
print(json.dumps(out))
PYX

for wf in "$WF"/*.yml; do
	base=$(basename "$wf")
	json=$(emit "$TMP/extract.py" "$wf") || {
		echo "FAIL: cannot parse $base"; fail=$((fail+1)); continue; }
	count=$(printf '%s' "$json" | python3 -c 'import json,sys;print(len(json.load(sys.stdin)))')
	for ((k = 0; k < count; k++)); do
		shell=$(printf '%s' "$json" | python3 -c "import json,sys;d=json.load(sys.stdin)[$k];print(d['shell'])")
		case "$shell" in
		*pwsh*|*powershell*)
			skipn=$((skipn + 1)); continue ;;
		esac
		name=$(printf '%s' "$json" | python3 -c "import json,sys;d=json.load(sys.stdin)[$k];print(d['name'] or ('step %d' % d['i']))")
		printf '%s' "$json" | python3 -c "import json,sys;d=json.load(sys.stdin)[$k];sys.stdout.write(d['run'])" \
			> "$TMP/run.sh"
		if out=$(bash -n "$TMP/run.sh" 2>&1); then
			okn=$((okn + 1))
		else
			fail=$((fail + 1))
			echo "FAIL: $base :: $name (shell=$shell)"
			printf '%s\n' "$out" | head -3 | sed 's/^/  /'
		fi
	done
done

# ---- negative control: the gate must be able to FAIL ----------------------
cat > "$TMP/bad.sh" <<'BAD'
printf 'a\'b' > /dev/null
BAD
if bash -n "$TMP/bad.sh" >/dev/null 2>&1; then
	echo "FAIL: negative control was accepted — the gate cannot detect D34"
	fail=$((fail + 1))
else
	echo "ok   negative control: the D34 quoting bug is rejected"
fi

echo "workflow_bash_syntax: bash ok=$okn  pwsh skipped=$skipn  bad=$fail"
[ "$fail" = 0 ]
