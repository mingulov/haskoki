#!/usr/bin/env bash
# Test coverage of the two libraries, for reading, not a gate. Runs in the
# toolchain image; writes coverage/summary.txt and HTML pages.
set -euo pipefail
cd "$(dirname "$0")/.."
B=dist-coverage
cabal build all --builddir=$B --enable-tests --enable-coverage
cabal test all --builddir=$B --enable-tests --enable-coverage
rm -rf coverage; mkdir coverage
mapfile -t tix < <(find $B -name '*.tix' -path '*hpc/vanilla/tix/*')
hpc sum --union "${tix[@]}" --output=coverage/all.tix
dirs=(); units=(); include=()
for lib in haskoki-core haskoki-internal; do
  mix=$(find $B -type d -path "*l/$lib/build/*/hpc/vanilla/mix" | head -1)
  dirs+=("--hpcdir=$mix"); units+=("$(ls "$mix")"); include+=("--include=$(ls "$mix"):")
done
for u in "${units[@]}"; do
  echo "== $u"
  hpc report coverage/all.tix "${dirs[@]}" --include="$u:" --exclude=Paths_haskoki
done > coverage/summary.txt
hpc markup coverage/all.tix "${dirs[@]}" "${include[@]}" --exclude=Paths_haskoki --destdir=coverage/html > /dev/null
cat coverage/summary.txt
