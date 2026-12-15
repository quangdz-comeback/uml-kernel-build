#!/usr/bin/env python3
"""Refresh tools/arm-port/reference/ from a pristine kernel tree.

The reference copies are the edited files *as they were when the series was
generated*. The applier merges against them, so they must be regenerated
whenever the series is rebased onto a new kernel version — otherwise the
merge base is wrong and every drift becomes a conflict.

usage: refgen.py --base <tree without the port applied>
                  --series patches/arm/arm64-port.patch [--series ...]
The base tree must already have the bundled patches applied, because the CI
applies those first and the series is generated on top of them.
"""
import argparse
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import apply as A                     # noqa: E402


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True,
                    help="kernel tree with the bundled patches, no port")
    ap.add_argument("--series", required=True, action="append")
    ap.add_argument("--out", default=os.path.join(HERE, "reference"))
    ap.add_argument("--clean", action="store_true",
                    help="delete the output directory first")
    args = ap.parse_args(argv)

    base = os.path.abspath(args.base)
    out = os.path.abspath(args.out)
    if args.clean and os.path.isdir(out):
        shutil.rmtree(out)

    seen = set()
    kept, missing = 0, []
    for series in args.series:
        for part in A.split_series(series):
            if part["kind"] != "edit":
                continue
            # A rename's shared history lives at its old path; that is the
            # key the applier's three-way merge looks up.
            path = part["old_path"]
            if path in seen:
                continue
            seen.add(path)
            src = os.path.join(base, path)
            if not os.path.exists(src):
                missing.append(path)
                continue
            dst = os.path.join(out, path)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy(src, dst)
            kept += 1

    print("[refgen] reference=%d files, missing-in-base=%d" % (kept, len(missing)))
    for path in missing:
        print("[refgen] not in base tree: %s" % path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
