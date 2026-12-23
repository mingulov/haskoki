#!/usr/bin/env bash
# Refuse a release request that does not match the repository.
#   scripts/release-check.sh VERSION COMMIT
# Runs in the release workflow before the builds and again before publishing.
# Reads GITHUB_SHA, GITHUB_REF and GITHUB_REPOSITORY; needs gh and GH_TOKEN.
set -euo pipefail
cd "$(dirname "$0")/.."
ver=${1:-} sha=${2:-} bad=0
no() { echo "release refused: $1"; bad=1; }
[ "$GITHUB_REF" = refs/heads/main ] || no "run it on main, not $GITHUB_REF"
[ "$sha" = "$GITHUB_SHA" ] || no "sha input '$sha' is not the selected commit $GITHUB_SHA"
[ "$ver" = "$(awk '/^version:/{print $2; exit}' haskoki.cabal)" ] || no "version '$ver' is not the Cabal version"
[ -s "docs/release-notes-$ver.md" ] || no "docs/release-notes-$ver.md is missing"
grep -qF "$ver" CHANGELOG.md || no "CHANGELOG.md does not mention $ver"
[ "$bad" -eq 0 ] || exit 1
if gh release view "v$ver" -R "$GITHUB_REPOSITORY" >/dev/null 2>&1; then no "release v$ver exists"; fi
tag=$(gh api "repos/$GITHUB_REPOSITORY/commits/v$ver" --jq .sha 2>/dev/null || true)
case $tag in "$sha"|""|*[!0-9a-f]*) ;; *) no "tag v$ver points to $tag" ;; esac
[ "$bad" -eq 0 ] && echo "release request ok: v$ver at $sha"
exit "$bad"
