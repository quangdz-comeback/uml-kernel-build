#!/usr/bin/env python3
"""series_apply.py — apply the uml-nt patch series with a per-file LADDER.

D30: when a patch fails on a new base, the SERIES becomes tolerant — the overlay
is never rewritten. The ladder, modelled on the ARM port's applier:

    rung 1  git apply -C3            (three lines of context may drift)
    rung 2  git apply -C1
    rung 3  git apply -C0            (context-free match)
    rung 4  patch -p1 --fuzz=3       (patch(1)'s own fuzzy matcher)
    rung 5  three-way merge          (pristine reference/<file> as the base:
                                      patch applied to the reference file, then
                                      git merge-file ours/base/theirs)

Measured while writing this: rungs 1-4 are content-searching, so rung 5 only ever
fires when the base ALREADY diverged at the very lines the patch changes — and
then git merge-file reports a conflict, which the tool surfaces as "needs a human
port". That is the rung's real value: it produces the evidence instead of a
silently wrong tree.

Every rung result is VERIFIED before it is accepted: every added line the patch
declares must be present in the target file (this is what catches a merge that
"applied" but dropped a line). Failures are reported with file, hunk and the
tried rung, never forced.

Usage:
    series_apply.py --tree <tree> --series <dir> [--reference <dir>]
                    [--only <patch>] [--report <file>] [--strict]

Exit status: 0 when every patch applied (by any rung) AND verified; 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field

RUNGS = ["strict(-C3)", "context1(-C1)", "context0(-C0)", "fuzz3", "merge3"]


@dataclass
class Result:
    patch: str
    level: str = ""
    ok: bool = False
    files: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    detail: str = ""


def run(cmd: list[str], cwd: str | None = None) -> tuple[int, str]:
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)


def tree_major(tree: str) -> int:
    """The tree's VERSION number from its top Makefile (0 when unknown)."""
    try:
        with open(os.path.join(tree, "Makefile"), errors="replace") as f:
            for line in f:
                m = re.match(r"^VERSION\s*=\s*(\d+)", line)
                if m:
                    return int(m.group(1))
    except OSError:
        pass
    return 0


def patch_gate(patch: str) -> str:
    """A patch may declare `# uml_nt_version: <op><n>` (op in <, <=, >=, >, =).

    D30 does not allow one hunk to be faked across a real API change, so a
    version-specific port carries its gate in the body and the applier honours it
    loudly: the patch is SKIPPED (a counted, printed outcome), never silently
    applied to the wrong base.
    """
    try:
        with open(patch, errors="replace") as f:
            for line in f:
                m = re.match(r"^#\s*uml_nt_version:\s*([<>=]+)\s*(\d+)\s*$", line)
                if m:
                    return m.group(1) + m.group(2)
    except OSError:
        pass
    return ""


def gate_ok(gate: str, major: int) -> bool:
    if not gate or major == 0:
        return True
    m = re.match(r"^([<>=]+)(\d+)$", gate)
    if not m:
        return True
    op, n = m.group(1), int(m.group(2))
    return {"<": major < n, "<=": major <= n, ">": major > n,
            ">=": major >= n, "=": major == n, "==": major == n}.get(op, True)


def patch_files(patch: str) -> list[str]:
    """Files a patch touches, from its --- a/ lines."""
    out: list[str] = []
    with open(patch, "r", errors="replace") as f:
        for line in f:
            m = re.match(r"^--- a/(\S+)", line)
            if m and m.group(1) != "/dev/null" and m.group(1) not in out:
                out.append(m.group(1))
    return out


def patch_hunks(patch: str) -> dict[str, list[int]]:
    """file -> list of hunk numbers, from @@ -a,b +c,d @@ headers."""
    hunks: dict[str, list[int]] = {}
    cur = None
    with open(patch, "r", errors="replace") as f:
        for line in f:
            m = re.match(r"^--- a/(\S+)", line)
            if m:
                cur = m.group(1)
                hunks.setdefault(cur, [])
                continue
            m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
            if m and cur:
                hunks[cur].append(len(hunks[cur]) + 1)
    return hunks


def added_lines(patch: str) -> list[str]:
    """The '+' lines a patch declares, per file (order preserved)."""
    out: list[str] = []
    with open(patch, "r", errors="replace") as f:
        for line in f:
            if line.startswith("+++"):
                continue
            if line.startswith("+"):
                body = line[1:].rstrip("\n")
                if body.strip() == "":
                    continue
                out.append(body)
    return out


def verify(tree: str, patch: str) -> list[str]:
    """Added lines that are missing from the target tree."""
    missing = []
    files = patch_files(patch)
    for line in added_lines(patch):
        needle = line.strip()
        if not needle:
            continue
        found = False
        for rel in files:
            path = os.path.join(tree, rel)
            if not os.path.exists(path):
                continue
            try:
                with open(path, "r", errors="replace") as f:
                    if needle in f.read():
                        found = True
                        break
            except OSError:
                continue
        if not found:
            missing.append(needle)
    return missing


def ensure_repo(tree: str) -> None:
    """git apply resolves paths against a repo root; a tree nested inside another
    repo (this one lives under $HOME, which is one) would apply into the WRONG
    root and report success while nothing landed. Give the tree its own."""
    if not os.path.isdir(os.path.join(tree, ".git")):
        run(["git", "init", "-q", "."], cwd=tree)
        # git apply works on the index's view of paths; an unindexed tree makes
        # it refuse (or worse, resolve paths against a parent repo's root).
        run(["git", "add", "-A", "."], cwd=tree)


def try_git_apply(tree: str, patch: str, c: int) -> tuple[bool, str]:
    ensure_repo(tree)
    # NO --recount: our series carries correct counts, and recount rewrites them
    # from the body, which makes already-valid hunks fail (0009 was the proof).
    rc, out = run(["git", "apply", f"-C{c}",
                   "--whitespace=nowarn", os.path.abspath(patch)], cwd=tree)
    return rc == 0, out


def try_patch_fuzz(tree: str, patch: str, fuzz: int) -> tuple[bool, str]:
    rc, out = run(["patch", "-p1", f"--fuzz={fuzz}", "--forward", "-i",
                   os.path.abspath(patch)], cwd=tree)
    ok = rc == 0 and "FAILED" not in out
    return ok, out


def try_merge3(tree: str, patch: str, reference: str) -> tuple[bool, str]:
    """Three-way merge: patch applied to the pristine reference is 'theirs'.

    ours = target file, base = reference file, theirs = reference+patch.
    Only files the patch touches are merged; a file missing from the reference
    makes this rung impossible (reported, not forced).
    """
    files = patch_files(patch)
    log = []
    for rel in files:
        ref = os.path.join(reference, rel)
        dst = os.path.join(tree, rel)
        if not os.path.exists(ref) or not os.path.exists(dst):
            return False, f"merge3 impossible: {rel} missing (ref={os.path.exists(ref)}, tree={os.path.exists(dst)})"
        with tempfile.TemporaryDirectory() as td:
            base = os.path.join(td, "base")
            theirs = os.path.join(td, "theirs")
            ours = os.path.join(td, "ours")
            shutil.copy(ref, base)
            shutil.copy(ref, theirs)
            # apply the patch to a mini-tree holding just the reference file
            mini = os.path.join(td, "mini")
            for other in files:
                src = os.path.join(reference, other)
                dst2 = os.path.join(mini, other)
                if os.path.exists(src):
                    os.makedirs(os.path.dirname(dst2) or mini, exist_ok=True)
                    shutil.copy(src, dst2)
            rc, out = run(["patch", "-p1", "--fuzz=3", "--forward", "-i",
                           os.path.abspath(patch)], cwd=mini)
            if rc != 0 or "FAILED" in out:
                return False, f"merge3 base patch failed for {rel}: {out.strip()[:200]}"
            shutil.copy(os.path.join(mini, rel), theirs)
            shutil.copy(dst, ours)
            rc, out = run(["git", "merge-file", "-p", "--quiet", ours, base, theirs])
            if rc != 0:
                return False, (f"merge3 conflict in {rel} (git merge-file "
                               f"rc={rc}) — this patch needs a human port")
            with open(dst, "w") as f:
                f.write(out)
            log.append(f"{rel}")
    return True, "merged " + ", ".join(log)


def already_applied(tree: str, patch: str) -> bool:
    """A tree that already carries the series (idempotent re-run)."""
    ensure_repo(tree)
    rc, out = run(["patch", "-p1", "-R", "--dry-run", "-i",
                   os.path.abspath(patch)], cwd=tree)
    return rc == 0 and "FAILED" not in out


def apply_one(tree: str, patch: str, reference: str, strict: bool) -> Result:
    res = Result(patch=os.path.basename(patch), files=patch_files(patch))
    gate = patch_gate(patch)
    if gate and not gate_ok(gate, tree_major(tree)):
        res.level = f"skipped(version {gate})"
        res.ok = True		# not applicable here, and saying so is the answer
        res.detail = f"gate {gate} vs tree major {tree_major(tree)}"
        return res
    if already_applied(tree, patch):
        res.level = "already"
        res.ok = True
        return res
    rungs = RUNGS[:1] if strict else RUNGS
    drift = patch_hunks(patch)
    last_level = "none"
    for level in rungs:
        last_level = level
        if level.startswith("strict"):
            ok, out = try_git_apply(tree, patch, 3)
        elif level.startswith("context1"):
            ok, out = try_git_apply(tree, patch, 1)
        elif level.startswith("context0"):
            ok, out = try_git_apply(tree, patch, 0)
        elif level == "fuzz3":
            ok, out = try_patch_fuzz(tree, patch, 3)
        else:
            ok, out = try_merge3(tree, patch, reference)
        if not ok:
            res.detail = (res.detail + " | " + out.strip().replace("\n", "; "))[-600:]
            continue
        missing = verify(tree, patch)
        if missing:
            res.level = level
            res.missing = missing
            res.detail = "applied but " + str(len(missing)) + " added line(s) missing"
            return res          # verified failure: do not accept, do not retry
        res.level = level
        res.ok = True
        if level != RUNGS[0]:
            res.detail = "drift: " + ", ".join(
                f"{f}#hunks{drift.get(f, [])}" for f in res.files)
        return res
    res.level = last_level if last_level != RUNGS[0] else "none"
    res.detail = res.detail or "every rung failed"
    return res


def failure_where(detail: str) -> str:
    """S556's contract: a FAILED line names the file and the hunk.

    Both tools say so, in their own words:
      git apply   "error: patch failed: file.txt:7" / "error: file.txt: patch does not apply"
      patch(1)    "patching file file.txt" + "Hunk #2 FAILED at 41."
    Take the first file and the first hunk either of them named; when neither
    said it, say nothing rather than invent one.
    """
    f = re.search(r"patch failed: ([^\s:;]+)", detail) or \
        re.search(r"error: ([^\s:;]+): patch does not apply", detail) or \
        re.search(r"patching file ([^\s;]+)", detail)
    h = re.search(r"Hunk #(\d+) FAILED", detail)
    out = ""
    if f:
        out += " file=" + f.group(1)
    if h:
        out += " hunk=" + h.group(1)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True)
    ap.add_argument("--series", required=True)
    ap.add_argument("--reference", default="")
    ap.add_argument("--only", default="")
    ap.add_argument("--report", default="")
    ap.add_argument("--json", default="")
    ap.add_argument("--strict", action="store_true",
                    help="rung 1 only (the pin's own path)")
    a = ap.parse_args()

    patches = sorted(
        os.path.join(a.series, p) for p in os.listdir(a.series)
        if p.endswith(".patch"))
    if a.only:
        patches = [p for p in patches if a.only in p]
    if not patches:
        print("[series] no patches found", file=sys.stderr)
        return 1

    results = []
    for p in patches:
        r = apply_one(a.tree, p, a.reference, a.strict)
        results.append(r)
        line = (f"[series] {r.patch} level={r.level} "
                f"{'OK' if r.ok else 'FAIL'}")
        if r.detail:
            line += f" {r.detail}"
        if r.missing:
            line += " missing=" + str(len(r.missing))
        print(line)

    clean = sum(1 for r in results if r.ok)
    already = [r for r in results if r.ok and r.level == "already"]
    skipped = [r for r in results if r.ok and r.level.startswith("skipped")]
    laddered = [r for r in results
                if r.ok and r.level not in (RUNGS[0], "already")
                and not r.level.startswith("skipped")]
    failed = [r for r in results if not r.ok]
    print(f"[series] summary clean={clean}/{len(results)} "
          f"strict={sum(1 for r in results if r.ok and r.level == RUNGS[0])} "
          f"laddered={len(laddered)} already={len(already)} "
          f"skipped={len(skipped)} failed={len(failed)}")
    for r in laddered:
        print(f"[series] level {r.patch}: {r.level}")
    for r in failed:
        print(f"[series] FAILED {r.patch}{failure_where(r.detail)}: {r.detail}")

    if a.json:
        with open(a.json, "w") as f:
            json.dump([r.__dict__ for r in results], f, indent=1)
    if a.report:
        with open(a.report, "w") as f:
            for r in results:
                f.write(f"{r.patch}\t{r.level}\t{'ok' if r.ok else 'fail'}\t"
                        f"{r.detail}\n")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
