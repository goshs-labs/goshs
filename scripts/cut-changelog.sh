#!/bin/sh
# Turns what is under "## [Unreleased]" in CHANGELOG.md into the section of a
# release, dated today, and leaves an empty Unreleased section above it:
#
#   scripts/cut-changelog.sh v2.2.0
#
# Used by `make new-version`. Changes nothing when it fails.
set -eu
dir=$(dirname "$0")
file="$dir/../CHANGELOG.md"
printf '%s\n' "${1:-}" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || { echo "usage: $0 vX.Y.Z" >&2; exit 2; }
v="${1#v}"
if grep -qF "## [$v]" "$file"; then
  echo "CHANGELOG.md already has a section \"## [$v]\"" >&2
  exit 1
fi
"$dir/release-notes.sh" Unreleased > /dev/null
awk -v h="## [$v] - $(date +%Y-%m-%d)" '
  { print }
  /^## \[Unreleased\]/ { print ""; print h }' "$file" > "$file.tmp"
mv "$file.tmp" "$file"
