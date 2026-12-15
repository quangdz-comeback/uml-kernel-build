#!/usr/bin/env python3
"""Split a port series into per-file patches, sorted by drift risk.

Why: `git apply` on one big series is all-or-nothing.  If a new stable
release moves one line inside one hunk's context window, the whole port
stops applying, and the reported reason is one file out of two hundred.

Splitting lets the applier be per-file and tolerant: a drifted file is
reported by name and skipped, the other 199 still land.  Files that are
NEW upstream are conflict-free by construction and are applied strictly;
files that EDIT upstream code are the drift surface and get fallbacks.

usage: split.py <series.patch> <outdir>
writes <outdir>/add/NNN-<flatpath>.patch and <outdir>/edit/NNN-<flatpath>.patch
"""
import os
import re
import sys


def classify(series):
    """Return (adds, edits) as lists of (path, body)."""
    add, edit = [], []
    cur = None
    buf = []
    kind = "edit"

    def flush():
        if cur is None:
            return
        body = "".join(buf)
        (add if kind == "add" else edit).append((cur, body))

    for line in open(series, encoding="utf-8", errors="surrogateescape"):
        if line.startswith("diff --git "):
            flush()
            cur = line.split(" b/")[-1].strip()
            buf = [line]
            kind = "edit"
            continue
        if cur is None:
            continue
        buf.append(line)
        if line.startswith(("new file mode", "deleted file mode",
                            "--- /dev/null")):
            kind = "add"
        elif line.startswith("--- a/"):
            if kind != "add":
                kind = "edit"
    flush()
    return add, edit


def write(outdir, name, items):
    d = os.path.join(outdir, name)
    os.makedirs(d, exist_ok=True)
    for i, (path, body) in enumerate(items):
        flat = re.sub(r"[^A-Za-z0-9._-]", "__", path)
        with open(os.path.join(d, "%03d-%s.patch" % (i, flat)), "w",
                  encoding="utf-8", errors="surrogateescape") as fh:
            fh.write(body)


def main(argv):
    if len(argv) != 3:
        sys.exit(__doc__)
    add, edit = classify(argv[1])
    write(argv[2], "add", add)
    write(argv[2], "edit", edit)
    print("add=%d edit=%d total=%d" % (len(add), len(edit), len(add) + len(edit)))


if __name__ == "__main__":
    main(sys.argv)
