#!/usr/bin/env bash
# uml-nt — fetch pinned Linux source (v6.18.62) on the fly. NEVER commit source.
#
# Why: HANDOFF hard-rule 1 forbids committing/pre-downloading Linux source into
# the repo; this script is the single sanctioned entry point to obtain it:
#
#   fetch.sh check    — cheap URL/pin validation, no big download (CI every push)
#   fetch.sh tarball  — download + sha256-verify tarball into cache
#   fetch.sh extract  — tarball + extract + verify tree (Makefile version pin)
#   fetch.sh file P   — fetch one file at the pinned tag (patch-series helper)
#   fetch.sh clean    — remove cache
#
# Pin facts (verified 2026-11-06):
#   - torvalds/linux does NOT carry sublevel tags: raw.githubusercontent.com/
#     torvalds/linux/v6.18.62 and the matching codeload tarball return 404.
#     HANDOFF's documented fallback therefore becomes primary:
#       * per-file fetches  -> cgit stable ?h=v6.18.62
#       * tarball           -> kernel.org pub/linux/kernel/v6.x CDN, checksum
#         cross-checked against the official sha256sums.asc of that directory.
set -euo pipefail

# S556: the base may be overridden for the rotation check (tools/rotation-check.sh);
# the default pin is what M5.5b is declared stable on.
readonly LINUX_VERSION="${UML_NT_LINUX_VERSION:-6.18.62}"
readonly TARBALL="linux-${LINUX_VERSION}.tar.xz"
# sha256 from kernel.org pub/linux/kernel/v6.x/sha256sums.asc (official sums).
readonly PIN_SHA256_DEFAULT="490a7aedf1b355c565d3a6c05333ccccb5da82064eca46b590448a7099d7d651"
# Test hook only (tests/test_fetch.sh overrides it for fixture tarballs).
PIN_SHA256="${UML_NT_PIN_SHA256:-$PIN_SHA256_DEFAULT}"

# S558: the URL directory follows the major version (v6.x, v7.x, …) so the same
# script can fetch a rotation candidate as well as the pin.
readonly SERIES_DIR="v${LINUX_VERSION%%.*}.x"
readonly TARBALL_URLS=(
  "https://mirrors.edge.kernel.org/pub/linux/kernel/${SERIES_DIR}/${TARBALL}"
  "https://www.kernel.org/pub/linux/kernel/${SERIES_DIR}/${TARBALL}"
)
readonly SHA256SUMS_URL="https://mirrors.edge.kernel.org/pub/linux/kernel/${SERIES_DIR}/sha256sums.asc"
# S485: the mirror rotates releases out of its directory (and out of its sums
# file) as the v6.x line moves on — 6.18.62's tarball is a 404 on the edge mirror
# while the origin still serves it, and its hash is no longer listed there. The
# origin's own list is the authority when the mirror has rotated; checking only
# the mirror made the pin gate red for a reason that had nothing to do with the
# pin.
readonly SHA256SUMS_URL_ORIGIN="https://www.kernel.org/pub/linux/kernel/${SERIES_DIR}/sha256sums.asc"
# Per-file pin template (torvalds raw is 404 for sublevel tags — see header).
readonly FILE_URL_TEMPLATE="https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/{path}?h=v${LINUX_VERSION}"

err() { printf 'fetch.sh: %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

cache_dir() { printf '%s' "${UML_NT_CACHE_DIR:-${HOME:?}/.cache/uml-nt}"; }
tarball_path() { printf '%s/%s' "$(cache_dir)" "${TARBALL:?}"; }
tree_path() { printf '%s/src-v%s' "$(cache_dir)" "${LINUX_VERSION:?}"; }
file_url() { printf '%s' "${FILE_URL_TEMPLATE/\{path\}/$1}"; }

# Thin network wrapper so unit tests can intercept it; do not bypass.
do_curl() { curl -fSL --retry 3 --connect-timeout 15 "$@"; }

verify_sha256() { # <file> <expected-hex>
  local got
  got="$(sha256sum "$1")" || return 1
  got="${got%% *}"
  if [[ "$got" != "$2" ]]; then
    err "sha256 mismatch for $1: got $got want $2"
    return 1
  fi
}

verify_tree() { # <dir> — cheap content pin: Makefile version fields
  local dir="${1:?}" fields
  if [[ ! -f "$dir/Makefile" ]]; then
    err "no Makefile in $dir"
    return 1
  fi
  fields="$(awk '/^(VERSION|PATCHLEVEL|SUBLEVEL) =/ {printf "%s ", $3}' "$dir/Makefile")"
  # S558: compare against the version being fetched, not a literal.
  local v="${LINUX_VERSION%%.*}" rest="${LINUX_VERSION#*.}"
  local want="$v ${rest%%.*} ${rest#*.} "
  if [[ "$fields" != "$want" ]]; then
    err "Makefile version fields '$fields' != pinned $want"
    return 1
  fi
  if [[ ! -d "$dir/arch/um" ]]; then
    err "arch/um missing — not a usable kernel tree"
    return 1
  fi
}

# ensure_* return non-zero instead of exiting: callers (incl. tests in `if`
# context) must be able to compose them; only main() terminates the process.
ensure_tarball() {
  local tp url ok=""
  tp="$(tarball_path)"
  mkdir -p "$(cache_dir)"
  if [[ -f "$tp" ]]; then
    if ! verify_sha256 "$tp" "$PIN_SHA256"; then
      rm -f "$tp"
      err "cached tarball corrupt — removed, re-run to re-download"
      return 1
    fi
    return 0
  fi
  for url in "${TARBALL_URLS[@]}"; do
    err "downloading $url"
    if do_curl --output "$tp.partial" "$url"; then
      ok=1
      break
    fi
    rm -f "$tp.partial"
  done
  if [[ -z "$ok" ]]; then
    err "all mirrors failed for $TARBALL"
    return 1
  fi
  if ! verify_sha256 "$tp.partial" "$PIN_SHA256"; then
    rm -f "$tp.partial"
    err "downloaded tarball failed pin check"
    return 1
  fi
  mv "$tp.partial" "$tp"
}

ensure_tree() {
  local tree tmp
  tree="$(tree_path)"
  if [[ -d "$tree" ]] && verify_tree "$tree"; then
    return 0
  fi
  ensure_tarball || return 1
  tmp="$(tree_path).tmp.$$"
  rm -rf "$tree" "$tmp"
  mkdir -p "$tmp"
  err "extracting $TARBALL"
  if ! tar -xJf "$(tarball_path)" -C "$tmp" --strip-components=1; then
    rm -rf "$tmp"
    err "extraction failed"
    return 1
  fi
  if ! verify_tree "$tmp"; then
    rm -rf "$tmp"
    err "extracted tree failed pin check"
    return 1
  fi
  mv "$tmp" "$tree"
}

cmd_tarball() { ensure_tarball; printf '%s\n' "$(tarball_path)"; }
cmd_extract() { ensure_tree; printf '%s\n' "$(tree_path)"; }

cmd_file() { # <repo-relative-path> [dest]
  if [[ $# -lt 1 ]]; then
    die "usage: fetch.sh file <path> [dest]"
  fi
  do_curl "$(file_url "$1")" --output "${2:-/dev/stdout}"
}

cmd_check() { # validate pins cheaply — runs on every CI push
  local url code
  for url in "${TARBALL_URLS[@]}"; do
    code="$(curl -sIL -o /dev/null -w '%{http_code}' --max-time 30 "$url" || true)"
    printf 'tarball %-4s %s\n' "$code" "$url"
  done
  code="$(curl -sL -o /dev/null -w '%{http_code}' --max-time 30 "$(file_url Makefile)" || true)"
  printf 'file    %-4s %s\n' "$code" "$(file_url Makefile)"
  # Re-validate the pin against kernel.org's official sums (catches a bad pin).
  # Mirror first, origin second: a released version is listed by at least one,
  # and the one that still hosts the tarball is the one that still lists it.
  local found=0 sums
  for sums in "$SHA256SUMS_URL" "$SHA256SUMS_URL_ORIGIN"; do
    if curl -sL --max-time 60 "$sums" | grep -F "$PIN_SHA256_DEFAULT" >/dev/null; then
      printf 'pin     ok    %s (%s)\n' "$PIN_SHA256_DEFAULT" "$sums"
      found=1
      break
    fi
  done
  if [[ "$found" -eq 0 ]]; then
    err "PIN_SHA256 not found in official sums ($SHA256SUMS_URL, $SHA256SUMS_URL_ORIGIN)"
    return 1
  fi
}

cmd_clean() {
  local dir
  dir="$(cache_dir)"
  rm -rf "${dir:?}/"
}

main() {
  case "${1:-}" in
    tarball) shift; cmd_tarball "$@" ;;
    extract) shift; cmd_extract "$@" ;;
    file)    shift; cmd_file "$@" ;;
    check)   shift; cmd_check "$@" ;;
    clean)   shift; cmd_clean "$@" ;;
    *) die "usage: fetch.sh {check|tarball|extract|file <path> [dest]|clean}" ;;
  esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
