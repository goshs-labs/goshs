#!/bin/sh
# Prints the section of CHANGELOG.md for a release, without its heading:
#
#   scripts/release-notes.sh v2.2.0
#   scripts/release-notes.sh Unreleased
#
# The release workflow (.github/workflows/release.yml) uses it for the GitHub
# release's notes. Fails when the section is missing or has no entries.
set -eu
v="${1:-}"; v="${v#v}"
[ -n "$v" ] || { echo "usage: $0 vX.Y.Z|Unreleased" >&2; exit 2; }
notes=$(awk -v v="$v" '
  /^## \[/ { if (on) exit; on = index($0, "## [" v "]") == 1; next }
  on' "$(dirname "$0")/../CHANGELOG.md")
# Headings alone are not notes.
if [ -z "$(printf '%s\n' "$notes" | grep -v '^#' | tr -d '[:space:]')" ]; then
  echo "CHANGELOG.md has no entries under \"## [$v]\"" >&2
  exit 1
fi
printf '%s\n' "$notes" | sed -e '/./,$!d'
