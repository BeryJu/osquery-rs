#!/usr/bin/env bash
# Sets the release version everywhere it's pinned: the workspace version, the
# workspace's osquery-sys dependency pin (needed by `cargo publish`, see
# Cargo.toml), and the prebuilt-path test crate. Used by release.yml; also
# fine to run by hand.
#
# Usage: .github/scripts/bump-version.sh 0.2.8
set -euo pipefail

version="${1:?usage: $0 <version>}"
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "error: '$version' is not a semver version (e.g. 0.2.8)" >&2
  exit 1
fi

cd "$(git rev-parse --show-toplevel)"

# `sed -i.bak` + rm works with both GNU and BSD sed.
replace() {
  local file="$1" expr="$2" expect="$3"
  sed -i.bak -E "$expr" "$file"
  rm -f "$file.bak"
  if ! grep -qF -- "$expect" "$file"; then
    echo "error: failed to set version in $file (expected: $expect)" >&2
    exit 1
  fi
}

replace Cargo.toml \
  "s/^(osquery-sys = \{ path = \"osquery-sys\", version = )\"[^\"]*\"/\1\"$version\"/" \
  "osquery-sys = { path = \"osquery-sys\", version = \"$version\" }"
replace Cargo.toml \
  "s/^version = \"[^\"]*\"/version = \"$version\"/" \
  "version = \"$version\""
replace test/Cargo.toml \
  "s/^version = \"[^\"]*\"/version = \"$version\"/" \
  "version = \"$version\""
replace test/Cargo.toml \
  "s/^(osquery = \{ git = \"[^\"]*\", version = )\"[^\"]*\"/\1\"$version\"/" \
  "version = \"$version\" }"

git --no-pager diff --stat -- Cargo.toml test/Cargo.toml
