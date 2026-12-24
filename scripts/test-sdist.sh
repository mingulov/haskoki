#!/usr/bin/env bash
# The source package builds and passes its tests away from the checkout.
# Runs in the toolchain image; leaves dist-newstyle/sdist/haskoki-<version>.tar.gz.
set -euo pipefail
cd "$(dirname "$0")/.."
cabal sdist  # the main package only: the client has its own archive
ver=$(awk '/^version:/{print $2; exit}' haskoki.cabal)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
tar xzf "dist-newstyle/sdist/haskoki-$ver.tar.gz" -C "$work"
cd "$work/haskoki-$ver"
# The checkout's settings for direct-sqlite, so that the image's SQLite is used.
{ echo 'packages: .'; echo 'allow-newer: all'; sed -n '/^package direct-sqlite/,$p' "$OLDPWD/cabal.project"; } > cabal.project
cabal build all --enable-tests
cabal test all --enable-tests
echo "SDIST: ok"
