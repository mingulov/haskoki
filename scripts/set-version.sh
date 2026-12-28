#!/bin/sh
# scripts/set-version.sh X.Y.Z.W: write Haskoki's own version everywhere it
# stands. haskoki-ctl takes it from haskoki.cabal by itself. The changelog
# section and docs/release-notes-X.Y.Z.W.md are written by hand.
set -eu
cd "$(dirname "$0")/.."
new=${1:-}
echo "$new" | grep -qxE '(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){3}' \
  || { echo "usage: $0 X.Y.Z.W" >&2; exit 2; }
major=$(echo "$new" | cut -d. -f1)
minor=$(echo "$new" | cut -d. -f2)
v='[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+'

# put FILE BEFORE [AFTER]: the version between the two patterns becomes new.
put() {
  grep -qE "$2$v${3:-}" "$1" || { echo "set-version: no version after '$2' in $1" >&2; exit 1; }
  sed -i -E "s#($2)$v(${3:-})#\\1$new\\2#g" "$1"
}
put haskoki.cabal '^version: +'
put README.md '^V='
put docker/Dockerfile.demo '^ARG VERSION='
put docker/Dockerfile.demo 'haskoki-demo:'
put docker/haskoki-demo '^VERSION="'
put docs/demo-walkthrough.md '^HASKOKI_VERSION='
put docs/p11scope-trace.md '^haskoki-' '/'
put docs/release-results.md 'With Haskoki '
put docs/use-in-ci.md ' HASKOKI: '
put docs/use-in-ci.md 'mingulov/haskoki@v'

# C_GetInfo and the firmware versions take the first two numbers from this
# header; the C tests check them.
sed -i -E -e "s/(_VERSION_MAJOR )[0-9]+/\1$major/" -e "s/(_VERSION_MINOR )[0-9]+/\1$minor/" cbits/haskoki_version.h
for f in tests/c/loader.c tests/c/consumer_discovery.c tests/c/release_smoke.c; do
  grep -q 'libraryVersion\.major' "$f" || { echo "set-version: no libraryVersion in $f" >&2; exit 1; }
  sed -i -E \
    -e "s/(libraryVersion\.major (==|=) )[0-9]+/\1$major/" \
    -e "s/(libraryVersion\.minor (==|=) )[0-9]+/\1$minor/" \
    -e "s/(libraryVersion == |library version |reports lib |tracks the package \()[0-9]+\.[0-9]+/\1$major.$minor/" \
    -e "s/\([0-9]+\.[0-9]+ for [0-9]+\.[0-9]+\.x\)/($major.$minor for $major.$minor.x)/" \
    "$f"
done

python3 scripts/generate_compat.py
echo "set-version: $new. Write the CHANGELOG.md section and docs/release-notes-$new.md,"
echo "then check: python3 scripts/check-version.py"
