#!/bin/sh
# scripts/find-module.sh BUILDDIR: print the built libhaskoki.so of the
# version in haskoki.cabal. A version bump leaves the old build directory
# behind, so the version is part of the path. Callers check the count.
version=$(sed -n 's/^version:[[:space:]]*//p' "$(dirname "$0")/../haskoki.cabal" | head -n1)
[ -n "$version" ] || { echo "find-module: no version in haskoki.cabal" >&2; exit 1; }
find "$1" -path "*/haskoki-$version/*" -name libhaskoki.so 2>/dev/null | sort
