#!/usr/bin/env python3
"""Tests for tools/arm-port: split, ladder, merge3, verify, exit codes.

Every test builds a throwaway tree and a throwaway series; nothing here needs
a kernel checkout, so the suite runs in about a second and can gate CI.
"""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)          # tools/arm-port
sys.path.insert(0, ROOT)
import apply as A                     # noqa: E402


EDIT_BASE = """/* header */
#include <stdio.h>
#include <stdlib.h>

#define KEEP_ME 1

int target(void)
{
\treturn KEEP_ME;
}
"""

EDIT_WANT = """/* header */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KEEP_ME 1

int target(void)
{
\treturn KEEP_ME + 1;
}

int added_by_port(void)
{
\treturn 42;
}
"""

NEW_FILE = """/* a file the port owns */
int arm_owned(void)
{
\treturn 1;
}
"""


def make_series(edit_base, edit_want, new_text, path="a/file.c",
                new_path="a/owned.c"):
    """Build a unified series that edits `path` and adds `new_path`."""
    d = tempfile.mkdtemp()

    def w(name, text):
        p = os.path.join(d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
        return p

    old = w("old/" + path, edit_base)
    new = w("new/" + path, edit_want)
    add = w("new/" + new_path, new_text)
    diff = subprocess.run(["diff", "-u", old, new], stdout=subprocess.PIPE,
                          text=True).stdout
    series = "diff --git a/%s b/%s\n" % (path, path)
    series += "--- a/%s\n+++ b/%s\n" % (path, path) + diff.split("\n", 2)[2]
    series += "diff --git a/%s b/%s\n" % (new_path, new_path)
    series += "new file mode 100644\n--- /dev/null\n+++ b/%s\n" % new_path
    lines = new_text.splitlines(True)
    series += "@@ -0,0 +1,%d @@\n" % len(lines)
    for line in lines:
        series += "+" + line
    sp = os.path.join(d, "series.patch")
    with open(sp, "w") as fh:
        fh.write(series)
    return sp, d


def make_tree(path="a/file.c", text=EDIT_BASE):
    t = tempfile.mkdtemp()
    p = os.path.join(t, path)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(text)
    return t


def run_apply(tree, series, *extra):
    r = subprocess.run([sys.executable, os.path.join(ROOT, "apply.py"),
                        "--tree", tree, "--series", series] + list(extra),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True)
    return r.returncode, r.stdout


class T01Split(unittest.TestCase):
    def test_classifies_add_and_edit(self):
        sp, _ = make_series(EDIT_BASE, EDIT_WANT, NEW_FILE)
        kinds = {p["path"]: p["kind"] for p in A.split_series(sp)}
        self.assertEqual(kinds["a/file.c"], "edit")
        self.assertEqual(kinds["a/owned.c"], "add")

    def test_every_part_keeps_its_diff_header(self):
        sp, _ = make_series(EDIT_BASE, EDIT_WANT, NEW_FILE)
        for p in A.split_series(sp):
            self.assertTrue(p["body"].startswith("diff --git "), p["path"])


class T02Ladder(unittest.TestCase):
    def test_clean_tree_applies_at_full_context(self):
        sp, _ = make_series(EDIT_BASE, EDIT_WANT, NEW_FILE)
        tree = make_tree()
        rc, out = run_apply(tree, sp)
        self.assertEqual(rc, 0, out)
        self.assertIn("'C3': 2", out)
        self.assertEqual(open(os.path.join(tree, "a/file.c")).read(), EDIT_WANT)
        self.assertTrue(os.path.exists(os.path.join(tree, "a/owned.c")))

    def test_drift_between_context_lines_falls_back_not_fails(self):
        # the 7.3.9 shape: an insertion between two lines of a hunk's context
        drifted = EDIT_BASE.replace("#define KEEP_ME 1",
                                    "/* inserted upstream */\n#define KEEP_ME 1")
        sp, _ = make_series(EDIT_BASE, EDIT_WANT, NEW_FILE)
        tree = make_tree(text=drifted)
        rc, out = run_apply(tree, sp, "--reference", _refdir(EDIT_BASE))
        self.assertEqual(rc, 0, out)
        self.assertTrue(any(lv in out for lv in ("'C1'", "'C0'", "fuzz3",
                                                "merge3")), out)
        got = open(os.path.join(tree, "a/file.c")).read()
        self.assertIn("#include <string.h>", got)
        self.assertIn("inserted upstream", got)     # drift preserved

    def test_edit_of_the_drifted_line_is_reported_as_drift(self):
        # rewrite the very function the hunk edits: genuinely semantic
        drifted = EDIT_BASE.replace(
            "int target(void)\n{\n\treturn KEEP_ME;\n}",
            "int target(int a, int b)\n{\n\treturn a + b;\n}")
        sp, _ = make_series(EDIT_BASE, EDIT_WANT, NEW_FILE)
        tree = make_tree(text=drifted)
        rep = os.path.join(tree, "r.md")
        rc, out = run_apply(tree, sp, "--report", rep,
                            "--reference", _refdir(EDIT_BASE))
        self.assertEqual(rc, 3, out)
        self.assertIn("DRIFT a/file.c", out)
        self.assertIn("drifted: a/file.c", open(rep).read())


def _refdir(text=EDIT_BASE, path="a/file.c"):
    """A reference tree: the file as it was when the series was generated."""
    d = tempfile.mkdtemp()
    p = os.path.join(d, path)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(text)
    return d


class T03Merge3(unittest.TestCase):
    def _merge(self, drift):
        sp, _ = make_series(EDIT_BASE, EDIT_WANT, NEW_FILE)
        part = [p for p in A.split_series(sp) if p["path"] == "a/file.c"][0]
        tree = make_tree(text=drift)
        A.REFERENCE = _refdir()
        tmp = tempfile.mkdtemp()
        pp = os.path.join(tmp, "p.patch")
        with open(pp, "w") as fh:
            fh.write(part["body"])
        env = dict(os.environ)
        env["GIT_CEILING_DIRECTORIES"] = os.path.dirname(tree)
        return A.merge3(tree, env, pp, part["body"], tmp, 0), tree

    def test_merge3_keeps_drift_and_lands_the_edit(self):
        drift = EDIT_BASE.replace("#include <stdio.h>",
                                  "#include <stdio.h> /* upstream tweak */")
        result, tree = self._merge(drift)
        self.assertEqual(result[0], "merge3", result)
        got = open(os.path.join(tree, "a/file.c")).read()
        self.assertIn("added_by_port", got)          # our edit landed
        self.assertIn("upstream tweak", got)         # their drift kept
        self.assertIn("KEEP_ME + 1", got)

    def test_merge3_refuses_when_both_sides_edit_the_same_line(self):
        drift = EDIT_BASE.replace("\treturn KEEP_ME;", "\treturn 99;")
        result, tree = self._merge(drift)
        self.assertIsNone(result[0])
        self.assertIn("conflict", result[1])
        self.assertEqual(open(os.path.join(tree, "a/file.c")).read(), drift)

    def test_merge3_skips_when_there_is_no_reference(self):
        sp, _ = make_series(EDIT_BASE, EDIT_WANT, NEW_FILE)
        part = [p for p in A.split_series(sp) if p["path"] == "a/file.c"][0]
        A.REFERENCE = tempfile.mkdtemp()             # empty
        tree = make_tree(text=EDIT_BASE)
        tmp = tempfile.mkdtemp()
        pp = os.path.join(tmp, "p.patch")
        with open(pp, "w") as fh:
            fh.write(part["body"])
        env = dict(os.environ)
        env["GIT_CEILING_DIRECTORIES"] = os.path.dirname(tree)
        self.assertIsNone(A.merge3(tree, env, pp, part["body"], tmp, 0))


class T04Verify(unittest.TestCase):
    def test_verify_catches_a_dropped_hunk(self):
        sp, _ = make_series(EDIT_BASE, EDIT_WANT, NEW_FILE)
        part = [p for p in A.split_series(sp) if p["path"] == "a/file.c"][0]
        tree = make_tree(text=EDIT_BASE)          # nothing applied
        miss = A.verify(tree, part)
        self.assertTrue(miss, "an unapplied hunk must not verify clean")
        self.assertIn("int added_by_port(void)", " ".join(miss))

    def test_verify_passes_once_applied(self):
        sp, _ = make_series(EDIT_BASE, EDIT_WANT, NEW_FILE)
        part = [p for p in A.split_series(sp) if p["path"] == "a/file.c"][0]
        self.assertEqual(A.verify(make_tree(text=EDIT_WANT), part), [])

    def test_verify_of_a_deletion_expects_the_file_gone(self):
        st = ("diff --git a/gone.c b/gone.c\ndeleted file mode 100644\n"
              "--- a/gone.c\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-int a;\n-int b;\n")
        d = tempfile.mkdtemp()
        p = os.path.join(d, "s.patch")
        open(p, "w").write(st)
        part = A.split_series(p)[0]
        tree = make_tree()                        # gone.c absent
        self.assertEqual(A.verify(tree, part), [])
        open(os.path.join(tree, "gone.c"), "w").write("int a;\nint b;\n")
        self.assertTrue(A.verify(tree, part))

    def test_added_lines_skips_pure_syntax(self):
        self.assertEqual(A.added_lines("@@ -1 +1 @@\n+{\n+}\n+/*\n"), [])


class T05CheckMode(unittest.TestCase):
    def test_check_mode_never_writes(self):
        sp, _ = make_series(EDIT_BASE, EDIT_WANT, NEW_FILE)
        tree = make_tree()
        rc, out = run_apply(tree, sp, "--check")
        self.assertEqual(rc, 0, out)
        self.assertEqual(open(os.path.join(tree, "a/file.c")).read(), EDIT_BASE)
        self.assertFalse(os.path.exists(os.path.join(tree, "a/owned.c")))

    def test_check_mode_reports_drift_without_writing(self):
        drifted = EDIT_BASE.replace(
            "int target(void)\n{\n\treturn KEEP_ME;\n}",
            "int target(int a)\n{\n\treturn a;\n}")
        sp, _ = make_series(EDIT_BASE, EDIT_WANT, NEW_FILE)
        tree = make_tree(text=drifted)
        rc, out = run_apply(tree, sp, "--check")
        self.assertEqual(rc, 3, out)
        self.assertEqual(open(os.path.join(tree, "a/file.c")).read(), drifted)


class T06Ceiling(unittest.TestCase):
    def test_applier_never_writes_outside_the_tree(self):
        """A parent git repo must not capture `git apply`."""
        outer = tempfile.mkdtemp()
        subprocess.run(["git", "init", "-q", outer], check=True)
        tree = os.path.join(outer, "k")
        os.makedirs(os.path.join(tree, "a"))
        with open(os.path.join(tree, "a/file.c"), "w") as fh:
            fh.write(EDIT_BASE)
        sp, _ = make_series(EDIT_BASE, EDIT_WANT, NEW_FILE)
        rc, out = run_apply(tree, sp)
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.exists(os.path.join(outer, "a/file.c")),
                         "the patch leaked into the parent repository")


if __name__ == "__main__":
    unittest.main(verbosity=2)
