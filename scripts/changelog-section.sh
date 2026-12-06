#!/bin/sh
# Print the CHANGELOG.md section of version $1 (release notes).
set -eu
cd "$(dirname "$0")/.."
awk -v v="$1" '
  /^## \[/ { if (on) exit; if (index($0, "## [" v "]") == 1) { on = 1; next } }
  on' CHANGELOG.md
