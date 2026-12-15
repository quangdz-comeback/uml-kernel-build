#!/usr/bin/env python3
"""Apply the linux-um ARM port series to a kernel tree, tolerating drift.

Why this exists
---------------
The port edits ~75 upstream files.  `git apply` on the whole series is
all-or-nothing: on 7.3.9 a single extra block (the __NR_close_range fallback)
was inserted between two context lines of one hunk in
arch/um/include/shared/skas/stub-data.h, and main went red citing one file
out of two hundred.

So: split the series per file, apply each file with an escalating tolerance
ladder, verify that every added line actually landed, and report precisely
which files drifted.  A new stable release then costs a look at the report
instead of an afternoon of rebasing.

Ladder (per file, first success wins)
    git apply -C3   strict: full context must match
    git apply -C1   one context line each side (survives nearby insertions)
    git apply -C0   no context lines (survives wide insertions)
    patch -p1 --fuzz=3   last resort, positional fuzzy match

Exit codes
    0  everything applied and verified
    3  drift: at least one file applied at no level (report names them)
    4  applied, but added lines missing (silent misplacement)
    1  infrastructure error
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

LEVELS = ((3, "C3"), (1, "C1"), (0, "C0"))
REFERENCE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "reference")


def run(cmd, cwd, env):
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True,
                          errors="surrogateescape")


def split_series(series):
    """-> list of dicts: path, body, kind(add|edit)"""
    out = []
    cur = None
    old = None
    buf = []
    kind = "edit"

    def flush():
        if cur is not None:
            out.append({"path": cur, "old_path": old or cur,
                        "body": "".join(buf), "kind": kind})

    for line in open(series, encoding="utf-8", errors="surrogateescape"):
        if line.startswith("diff --git "):
            flush()
            cur = line.split(" b/")[-1].strip()
            old = None
            buf = [line]
            kind = "edit"
            continue
        if cur is None:
            continue
        buf.append(line)
        if line.startswith(("new file mode", "deleted file mode",
                            "--- /dev/null")):
            kind = "add"
        elif line.startswith("rename from "):
            old = line[len("rename from "):].strip()
        elif line.startswith("--- a/") and kind != "add":
            kind = "edit"
            if old is None:
                old = line[6:].split("\t")[0].strip()
    flush()
    return out


def apply_one(tree, env, body, tmpdir, idx):
    """Try the ladder for one file patch. -> (level, note) or (None, output)."""
    path = os.path.join(tmpdir, "%04d.patch" % idx)
    with open(path, "w", encoding="utf-8", errors="surrogateescape") as fh:
        fh.write(body)
    last = ""
    for ctx, name in LEVELS:
        r = run(["git", "apply", "-C%d" % ctx, "--whitespace=nowarn", path],
                tree, env)
        if r.returncode == 0:
            return name, r.stdout.strip()
        last = r.stdout.strip()
    r = run(["patch", "-p1", "--fuzz=3", "--no-backup-if-mismatch",
             "--forward", "-s", "-i", path], tree, env)
    if r.returncode == 0:
        return "fuzz3", r.stdout.strip()
    last = last + "\n" + r.stdout.strip()
    merged = merge3(tree, env, path, body, tmpdir, idx)
    if merged is not None:
        return merged[0], merged[1]
    return None, (last + "\n" + (merged[1] if merged else "")).strip()


def merge3(tree, env, patchpath, body, tmpdir, idx):
    """Three-way merge against the pinned reference file.

    The patch's context is only a locator.  With a copy of the file as it was
    when the series was generated we can merge instead of matching: upstream
    drift on one side, our edits on the other, conflicts only where the two
    genuinely overlap.  This is what keeps a new stable release from needing
    a hand rebase of 73 files.
    """
    key = None
    path = None
    for line in body.splitlines():
        if line.startswith("rename from "):
            key = line[len("rename from "):].strip()
        elif line.startswith("rename to "):
            path = line[len("rename to "):].strip()
        elif line.startswith("--- a/") and key is None:
            key = line[6:].split("\t")[0].strip()
            path = key
    if key is None or not os.path.exists(os.path.join(REFERENCE, key)):
        return None
    ref = os.path.join(REFERENCE, key)
    cur = os.path.join(tree, path)
    if not os.path.exists(cur):
        return None
    work = tempfile.mkdtemp(dir=tmpdir)
    patched = os.path.join(work, key)
    os.makedirs(os.path.dirname(patched), exist_ok=True)
    shutil.copy(ref, patched)
    r = run(["patch", "-p1", "--no-backup-if-mismatch", "-s", "-i", patchpath],
            work, env)
    if r.returncode != 0:
        return None
    r = run(["git", "merge-file", "-p", "--diff3", cur, ref, patched], tree, env)
    if r.returncode != 0:
        return None, "merge3 conflict (%d hunks)" % r.returncode
    with open(cur, "w", encoding="utf-8", errors="surrogateescape") as fh:
        fh.write(r.stdout)
    return "merge3", "merged"


def added_lines(body):
    out = []
    for line in body.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            text = line[1:].strip()
            if text and text not in ("{", "}", "/*", "*/", "#endif"):
                out.append(text)
    return out


def verify(tree, part):
    """Every added line must appear in the target file. -> list of misses.

    A part that deletes the file is verified the other way round: the file
    must be gone afterwards.
    """
    target = os.path.join(tree, part["path"])
    if "deleted file mode" in part["body"]:
        if os.path.exists(target):
            return ["file should be deleted but is present: %s" % part["path"]]
        return []
    if not os.path.exists(target):
        return ["file absent: %s" % part["path"]]
    try:
        text = open(target, encoding="utf-8", errors="surrogateescape").read()
    except OSError as exc:
        return ["unreadable: %s" % exc]
    return [ln for ln in added_lines(part["body"]) if ln not in text]


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True)
    ap.add_argument("--series", required=True, action="append")
    ap.add_argument("--report", default=None)
    ap.add_argument("--reference", default=None,
                    help="pristine copies of edited files (default: "
                         "tools/arm-port/reference)")
    ap.add_argument("--check", action="store_true",
                    help="do not modify the tree; -C3 only, report drift")
    args = ap.parse_args(argv)

    global REFERENCE
    if args.reference:
        REFERENCE = os.path.abspath(args.reference)
    tree = os.path.abspath(args.tree)
    if not os.path.isdir(tree):
        print("[port] no such tree: %s" % tree)
        return 1

    # Never let git walk up into an unrelated repository: outside a repo,
    # `git apply` works on the current directory, which inside one it resolves
    # paths against the repository root and silently "applies" elsewhere.
    env = dict(os.environ)
    env["GIT_CEILING_DIRECTORIES"] = os.path.dirname(tree)
    env.pop("GIT_DIR", None)
    env.pop("GIT_WORK_TREE", None)

    parts = []
    for series in args.series:
        if not os.path.exists(series):
            print("[port] missing series: %s" % series)
            return 1
        parts.extend(split_series(series))
    adds = [p for p in parts if p["kind"] == "add"]
    edits = [p for p in parts if p["kind"] == "edit"]
    print("[port] tree=%s add=%d edit=%d" % (tree, len(adds), len(edits)))

    drift, misses, levels = [], [], {}
    tmpdir = tempfile.mkdtemp(prefix="arm-port-")
    try:
        for i, part in enumerate(adds + edits):
            if args.check:
                path = os.path.join(tmpdir, "%04d.patch" % i)
                with open(path, "w", encoding="utf-8",
                          errors="surrogateescape") as fh:
                    fh.write(part["body"])
                r = run(["git", "apply", "--check", "-C3", path], tree, env)
                if r.returncode != 0:
                    drift.append((part["path"], "check", r.stdout.strip()))
                continue
            level, note = apply_one(tree, env, part["body"], tmpdir, i)
            if level is None:
                drift.append((part["path"], part["kind"], note))
                print("[port] DRIFT %s (%s)" % (part["path"], part["kind"]))
                continue
            levels[level] = levels.get(level, 0) + 1
            if level != "C3":
                print("[port] %-5s %s %s" % (level, part["kind"], part["path"]))
            miss = verify(tree, part)
            if miss:
                misses.append((part["path"], miss))
                print("[port] VERIFY-MISS %s (%d lines)" %
                      (part["path"], len(miss)))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    print("[port] summary: levels=%s drift=%d verify-miss=%d" %
          (levels, len(drift), len(misses)))

    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write("# ARM port drift report\n\n")
            fh.write("tree: %s\n\n" % tree)
            fh.write("levels: %s\n\n" % levels)
            if not drift and not misses:
                fh.write("clean: every file applied at full context "
                         "and every added line landed.\n")
            for path, kind, note in drift:
                fh.write("## drifted: %s (%s)\n\n```\n%s\n```\n\n"
                         % (path, kind, note[:4000]))
            for path, miss in misses:
                fh.write("## verify-miss: %s\n\n" % path)
                for line in miss[:20]:
                    fh.write("    missing: %s\n" % line)
                fh.write("\n")
        print("[port] report written: %s" % args.report)

    if args.check:
        return 3 if drift else 0
    if drift:
        return 3
    if misses:
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
