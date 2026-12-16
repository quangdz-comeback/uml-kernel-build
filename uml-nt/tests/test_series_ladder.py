#!/usr/bin/env python3
"""S559: the ladder's rungs, and the verifier that guards them.

Each case is a synthetic series against a tiny tree, so the rung is what is
tested — not the real corpus. Red-first: every assertion below failed against the
pre-ladder applier (which had one rung and no verifier).

Cases:
  1  a patch whose context drifted by one outer line   -> context1(-C1)
  2  a patch whose context drifted entirely            -> context0(-C0)
  3  a patch whose lines upstream already changed      -> merge3 CONFLICT, which
     (the rung's real job: it says "a human must port this", with the conflict)
  4  --strict refuses to climb (the pin's path)
  5  verify() catches an added line that did not land
  6  an already-applied tree re-runs as `already`
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import series_apply as SA  # noqa: E402

FAILS = 0


def check(what, cond, detail=""):
    global FAILS
    if cond:
        print(f"ok   {what}")
    else:
        print(f"FAIL {what} {detail}")
        FAILS += 1


def write(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def read(path):
    with open(path) as f:
        return f.read()


def make_patch(td, before, after, rel="f.txt"):
    """A real unified diff from before/after texts."""
    a = os.path.join(td, "a", rel)
    b = os.path.join(td, "b", rel)
    write(a, before)
    write(b, after)
    r = subprocess.run(["git", "diff", "--no-index", "--no-prefix",
                        os.path.join("a", rel), os.path.join("b", rel)],
                       cwd=td, capture_output=True, text=True)
    diff = r.stdout
    # normalise to a/ b/ prefixes so -p1 works
    diff = diff.replace("--- a/", "--- a/").replace("+++ b/", "+++ b/")
    p = os.path.join(td, "p.patch")
    with open(p, "w") as f:
        f.write(diff)
    return p


BASE = "l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\n"
PATCHED = "l1\nl2\nl3\nl4\nNEW\nl5\nl6\nl7\nl8\nl9\n"
# a patch that MODIFIES a line (the deletion line must match exactly, so -C0
# cannot place it by content alone — that is what merge3 is for)
MOD_BASE = "m1\nm2\nm3\nm4\nm5\nm6\nm7\nm8\nm9\n"
MOD_AFTER = "m1\nm2\nm3\nm4\nM5\nm6\nm7\nm8\nm9\n"


def run_patch(td, tree, patch, strict=False):
    ref = os.path.join(td, "ref")
    return SA.apply_one(tree, patch, ref, strict)


def case_C1():
    with tempfile.TemporaryDirectory() as td:
        p = make_patch(td, BASE, PATCHED)
        tree = os.path.join(td, "tree")
        # drift the OUTER context lines the hunk carries (l2 and l7): -C3 needs
        # three of them, -C1 needs one adjacent (l4 / l6 still match)
        drifted = BASE.replace("l2\n", "L2-changed\n", 1).replace(
            "l7\n", "L7-changed\n", 1)
        write(os.path.join(tree, "f.txt"), drifted)
        r = run_patch(td, tree, p)
        check("C1: rung context1(-C1) chosen", r.ok and r.level == "context1(-C1)",
              f"level={r.level} ok={r.ok} {r.detail}")
        check("C1: the added line landed", "NEW" in read(os.path.join(tree, "f.txt")))


def case_C0():
    with tempfile.TemporaryDirectory() as td:
        p = make_patch(td, BASE, PATCHED)
        tree = os.path.join(td, "tree")
        # every context line differs; the inserted line is what matters, and
        # -C0 places a pure insertion by content alone
        drifted = "".join("  " + line for line in BASE.splitlines(True))
        write(os.path.join(tree, "f.txt"), drifted)
        r = run_patch(td, tree, p)
        check("C0: a rung at or below context0 was used",
              r.ok and r.level in ("context0(-C0)", "fuzz3"),
              f"level={r.level} {r.detail}")
        check("C0: the added line landed", "NEW" in read(os.path.join(tree, "f.txt")))


def case_merge3():
    with tempfile.TemporaryDirectory() as td:
        p = make_patch(td, MOD_BASE, MOD_AFTER)
        ref = os.path.join(td, "ref")
        write(os.path.join(ref, "f.txt"), MOD_BASE)
        tree = os.path.join(td, "tree")
        # the tree already changed the very line the patch deletes, so every
        # git/patch rung refuses; only a three-way merge against the reference
        # can place the change (as a conflict-free merge here)
        write(os.path.join(tree, "f.txt"),
              MOD_BASE.replace("m5\n", "M5-tree\n"))
        r = SA.apply_one(tree, p, ref, False)
        check("merge3: a diverged line is reported as needing a human port",
              (not r.ok) and r.level == "merge3" and "human port" in r.detail,
              f"level={r.level} ok={r.ok} {r.detail}")


def case_strict():
    with tempfile.TemporaryDirectory() as td:
        p = make_patch(td, BASE, PATCHED)
        tree = os.path.join(td, "tree")
        write(os.path.join(tree, "f.txt"),
              BASE.replace("l2\n", "L2-changed\n", 1))
        r = run_patch(td, tree, p, strict=True)
        check("strict: refuses to climb", (not r.ok) and r.level == "none",
              f"level={r.level} ok={r.ok}")


def case_verify():
    with tempfile.TemporaryDirectory() as td:
        p = make_patch(td, BASE, PATCHED)
        tree = os.path.join(td, "tree")
        write(os.path.join(tree, "f.txt"), BASE)   # patch NOT applied
        missing = SA.verify(tree, p)
        check("verify: a missing added line is reported", missing == ["NEW"], str(missing))
        # and it is silent once the line is there
        write(os.path.join(tree, "f.txt"), PATCHED)
        check("verify: silence when the line is present", SA.verify(tree, p) == [])


def case_already():
    with tempfile.TemporaryDirectory() as td:
        p = make_patch(td, BASE, PATCHED)
        tree = os.path.join(td, "tree")
        write(os.path.join(tree, "f.txt"), BASE)
        r1 = run_patch(td, tree, p)
        r2 = run_patch(td, tree, p)
        check("already: first run applies", r1.ok)
        check("already: second run is a no-op", r2.ok and r2.level == "already",
              f"level={r2.level}")


def main():
    case_C1()
    case_C0()
    case_merge3()
    case_strict()
    case_verify()
    case_already()
    print("# FAIL" if FAILS else "# all ok")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
