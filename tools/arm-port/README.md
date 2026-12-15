# arm-port — apply the linux-um ARM port without chasing kernel releases

The ARM port series edits **~75 upstream files** out of ~215 it touches. Those
edits are the whole maintenance burden: every new stable release can move a
line inside a hunk's context window, and on 7.3.9 exactly one such line
(the `__NR_close_range` fallback block in
`arch/um/include/shared/skas/stub-data.h`) made `git apply` refuse the entire
series — 1 file out of 200, reported as "does not apply".

This directory removes the all-or-nothing property.

## What the applier does

`apply.py --tree <kernel> --series patches/arm/arm64-port.patch`

1. Splits the series per file. Files the port **adds** are conflict-free by
   construction and are applied strictly; files it **edits** are the drift
   surface.
2. Applies each edited file with an escalating ladder, first success wins:

   | level | meaning |
   |---|---|
   | `C3` | full 3-line context matches (the patch is in sync) |
   | `C1` | one context line each side — survives nearby insertions |
   | `C0` | no context needed — survives wide insertions |
   | `fuzz3` | `patch --fuzz=3` positional match |
   | `merge3` | three-way merge against `reference/` |

3. Verifies that **every added line actually landed** in the target file (and
   that deleted files are gone). A hunk that silently vanished is caught here
   rather than at link time.
4. Writes a drift report naming the exact files that no level could place, with
   the failing hunk and its window — so a rebase is a five-minute job.

Exit codes: `0` clean, `3` drift (report names the files), `4` verify-miss,
`1` infrastructure error.

## `reference/`

Pristine copies of the edited files **as they were when the series was
generated** (linux-7.3.9 + bundled patches). 72 files, ~420 KiB. They exist so
the applier can *merge* instead of *match*: upstream drift on one side, the
port's edits on the other, conflicts only where the two genuinely overlap.

Regenerate after any series rebase:

    python3 tools/arm-port/refgen.py --base <tree-without-port> \
        --series patches/arm/arm64-port.patch patches/arm/arm32-port.patch

## Tests

    python3 tools/arm-port/tests/test_arm_port.py

15 tests, no kernel checkout needed: classification, every ladder rung, the
three-way merge (including the refusal case), added-line verification,
deletion verification, `--check` mode, and the guard that stops `git apply`
from leaking into a parent repository.

## CI

* `stable_arm64.yml`, `stable_arm32.yml`, `bionic_android.yml` call the applier.
  A drift report is printed and the job fails only when the port really did not
  land.
* `arm_port_drift_watch.yml` runs weekly against the newest stable and
  publishes a drift report as an artifact — early warning, never blocks main.
