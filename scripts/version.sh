#!/bin/sh
# VERSION is the single source of truth. The broker, the Python CLI and the bash CLI
# each embed a copy (so a lone downloaded script still knows its version).
#   sh scripts/version.sh                 print VERSION
#   sh scripts/version.sh check [TAG]     fail if a copy differs from VERSION (or TAG != v$VERSION)
#   sh scripts/version.sh set X.Y.Z       write X.Y.Z to VERSION and every copy
set -eu
cd "$(dirname "$0")/.."
SEMVER='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
current() { tr -d ' \r\n' < VERSION; }
copies() {
  sed -n 's/^__version__ = "\([^"]*\)".*/app.py \1/p' app.py
  sed -n 's/^__version__ = "\([^"]*\)".*/a2a_cli.py \1/p' a2a_cli.py
  sed -n 's/^VERSION="\([^"]*\)".*/a2a.sh \1/p' a2a.sh
}
case "${1:-}" in
  "") current ;;
  check)
    v=$(current); bad=0
    echo "$v" | grep -Eq "$SEMVER" || { echo "VERSION '$v' is not semver" >&2; bad=1; }
    [ "$(copies | wc -l)" -eq 3 ] || { echo "a version line is missing" >&2; bad=1; }
    copies | while read -r f cv; do
      [ "$cv" = "$v" ] || { echo "$f has $cv, VERSION has $v" >&2; exit 1; }
    done || bad=1
    if [ -n "${2:-}" ] && [ "$2" != "v$v" ]; then echo "tag $2 != v$v" >&2; bad=1; fi
    grep -q "^## \[$v\]" CHANGELOG.md || { echo "CHANGELOG.md has no '## [$v]' section" >&2; bad=1; }
    [ $bad -eq 0 ] && echo "version $v OK" ;;
  set)
    v=${2:?usage: version.sh set X.Y.Z}
    echo "$v" | grep -Eq "$SEMVER" || { echo "'$v' is not semver" >&2; exit 2; }
    echo "$v" > VERSION
    sed -i.bak "s/^__version__ = \"[^\"]*\"/__version__ = \"$v\"/" app.py a2a_cli.py
    sed -i.bak "s/^VERSION=\"[^\"]*\"/VERSION=\"$v\"/" a2a.sh
    rm -f app.py.bak a2a_cli.py.bak a2a.sh.bak
    echo "version set to $v (add a '## [$v]' section to CHANGELOG.md)" ;;
  *) sed -n '2,6p' "$0" >&2; exit 2 ;;
esac
