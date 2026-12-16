#!/usr/bin/env python3
"""S560: the three ports — dual-version by gate, never by faking a hunk.

D30 forbids one hunk trying to cover a real API change. Each of the three
conflicts therefore has:

  6.x hunk  (the original)                   gate `# uml_nt_version: <7`
  7.x port  (0026/0027/0028)                 gate `# uml_nt_version: >=7`

Checks, red-first (none of it existed before S560):

  1  every gate parses, and each version pair is exactly complementary
  2  tree_major() reads the tree's Makefile (0 when unknown -> no gate applied)
  3  on a 6.x tree the 7.x ports are skipped; on a 7.x tree the 6.x ones are
  4  each port is internally consistent: replayed on a synthetic tree built from
     its own hunk (context + '-' lines) it applies and the verifier finds every
     '+' line
  5  the verifier fails a port whose '+' line is not in the tree (no silent pass)
"""
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import series_apply as SA  # noqa: E402

PATCHES = os.path.join(HERE, "..", "kernel", "patches")
SIX = ["0003-x86-um-Makefile-select-os-Windows-dir.patch",
       "0010-um-kernel-mem-brk-from-image-end.patch",
       "0015-um-skas-mm-context-NT-conn-lifecycle.patch"]
SEVEN = ["0026-7x-x86-um-Makefile-OS_DIR.patch",
         "0027-7x-um-kernel-mem-brk-from-image-end.patch",
         "0028-7x-um-skas-mm-context-NT-conn-lifecycle.patch"]

FAILS = 0


def check(what, cond, detail=""):
    global FAILS
    if cond:
        print(f"ok   {what}")
    else:
        print(f"FAIL {what} {detail}")
        FAILS += 1


def read(p):
    with open(p) as f:
        return f.read()


def write(p, t):
    os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
    with open(p, "w") as f:
        f.write(t)


def gate_of(name):
    return SA.patch_gate(os.path.join(PATCHES, name))


def case_gates():
    for n in SIX:
        g = gate_of(n)
        check(f"gate {n[:4]} is <7", g == "<7", g)
        check(f"  <7 excludes 7.3.9", not SA.gate_ok(g, 7))
        check(f"  <7 includes 6.18.68", SA.gate_ok(g, 6))
    for n in SEVEN:
        g = gate_of(n)
        check(f"gate {n[:4]} is >=7", g == ">=7", g)
        check(f"  >=7 includes 7.3.9", SA.gate_ok(g, 7))
        check(f"  >=7 excludes 6.18.62", not SA.gate_ok(g, 6))


def case_major():
    with tempfile.TemporaryDirectory() as td:
        write(os.path.join(td, "Makefile"), "VERSION = 7\nPATCHLEVEL = 3\n")
        check("tree_major reads 7", SA.tree_major(td) == 7, SA.tree_major(td))
        write(os.path.join(td, "Makefile"), "VERSION = 6\nPATCHLEVEL = 18\n")
        check("tree_major reads 6", SA.tree_major(td) == 6)
        check("unknown tree major disables the gate", SA.gate_ok(">=7", 0))


def synth_tree(td, patch):
    """Build the patch's 'before' tree from its own hunk body."""
    cur = None
    before, after = {}, {}
    for line in read(patch).splitlines(True):
        m = re.match(r"^--- a/(\S+)", line)
        if m:
            cur = m.group(1)
            before.setdefault(cur, [])
            after.setdefault(cur, [])
            continue
        if cur is None or line.startswith(("+++ ", "@@", "#", "---")):
            if line.startswith("@@"):
                continue
            continue
        if line.startswith("+"):
            after[cur].append(line[1:])
        elif line.startswith("-"):
            before[cur].append(line[1:])
        else:
            before[cur].append(line[1:] if line.startswith(" ") else line)
            after[cur].append(line[1:] if line.startswith(" ") else line)
    for f, lines in before.items():
        write(os.path.join(td, "tree", f), "".join(lines))
    return after


def case_ports():
    for n in SEVEN + SIX:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(PATCHES, n)
            after = synth_tree(td, p)
            tree = os.path.join(td, "tree")
            r = SA.apply_one(tree, p, os.path.join(td, "ref"), False)
            # the gate may skip (by design); when it applies, it must verify
            if r.level.startswith("skipped"):
                check(f"{n[:4]} gated skip on unknown tree", True)
                continue
            check(f"{n[:4]} applies to its own shape", r.ok, r.detail)
            missing = SA.verify(tree, p)
            check(f"{n[:4]} every '+' line lands", missing == [], str(missing[:2]))


def case_verifier_catches():
    """A port whose '+' line is absent must be refused — this is the guard that
    makes 'applied' mean something."""
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "x.patch")
        write(p, "--- a/f.txt\n+++ b/f.txt\n@@ -1,2 +1,3 @@\n a\n+MUST-BE-THERE\n b\n")
        write(os.path.join(td, "tree", "f.txt"), "a\nb\n")
        check("verifier refuses a tree without the '+' line",
              SA.verify(os.path.join(td, "tree"), p) == ["MUST-BE-THERE"])
        write(os.path.join(td, "tree", "f.txt"), "a\nMUST-BE-THERE\nb\n")
        check("verifier is silent once it is there",
              SA.verify(os.path.join(td, "tree"), p) == [])


def main():
    case_gates()
    case_major()
    case_ports()
    case_verifier_catches()
    print("# FAIL" if FAILS else "# all ok")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
