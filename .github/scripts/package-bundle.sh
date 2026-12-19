#!/usr/bin/env bash
# Packs a staged prebuilt bundle (pkg/, see OSQUERY_SYS_PACKAGE_DIR in
# osquery-sys/build.rs) into dist/osquery-sys-$VERSION-<target>.{tar.gz,tar.zst}
# plus a .sha256 file (bare lowercase hex) next to each. Used by release.yml
# on every platform (Git Bash on Windows).
#
# Two formats -- see build.rs's `ARCHIVE_FORMATS`: plain gzip decodes with
# every `tar` (including AlmaLinux 8's, which lacks zstd); .tar.zst is the
# smaller option for hosts that support it.
#
# Usage: VERSION=0.2.8 .github/scripts/package-bundle.sh <target-triple>
set -euo pipefail

target="${1:?usage: VERSION=<version> $0 <target-triple>}"
: "${VERSION:?VERSION must be set}"

tar_bin=tar
# On Windows, Git Bash's GNU tar may lack zstd support; Windows' own
# bsdtar (what earlier releases used) has it.
if [ -x /c/Windows/System32/tar.exe ]; then
  tar_bin=/c/Windows/System32/tar.exe
fi

sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}' # macOS
  fi
}

mkdir -p dist
base="dist/osquery-sys-${VERSION}-${target}"
"$tar_bin" -czf "${base}.tar.gz" -C pkg .
"$tar_bin" --zstd -cf "${base}.tar.zst" -C pkg .
for fmt in tar.gz tar.zst; do
  sha256 "${base}.${fmt}" > "${base}.${fmt}.sha256"
done
ls -l dist
