#!/usr/bin/env bash
# S558: fetch.sh can carry a rotation candidate, not only the pin.
#
# The pre-check needs V=6.18.68 / V=7.3.9 to arrive through the SAME sanctioned
# entry point as the pin, without weakening it:
#
#   - the URL directory follows the major version (v6.x, v7.x);
#   - the tree's Makefile fields are compared against LINUX_VERSION, not a
#     literal "6 18 62";
#   - the sha256 pin still applies (caller supplies the official sum).
# shellcheck disable=SC2016  # the script's own shell text is literal here
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
F="$HERE/../kernel/fetch.sh"

grep -q 'SERIES_DIR="v${LINUX_VERSION%%.*}.x"' "$F" || { echo "FAIL: no series dir"; exit 1; }
grep -q 'kernel/${SERIES_DIR}/${TARBALL}' "$F" || { echo "FAIL: urls not series-aware"; exit 1; }
grep -q 'compare against the version being fetched, not a literal' "$F" \
	|| { echo "FAIL: verify_tree is still literal"; exit 1; }
grep -q 'want="\$v \${rest%%.*} \${rest#\*.} "' "$F" || { echo "FAIL: no derived expectation"; exit 1; }
# the pin is still verified for whatever version is asked for
grep -q 'verify_sha256 "\$tp.partial" "\$PIN_SHA256"' "$F" || { echo "FAIL: pin check dropped"; exit 1; }
bash -n "$F" || { echo "FAIL: syntax"; exit 1; }

echo "fetch_rotation_versions: one entry point, version-aware, pin intact"
