#!/bin/sh
# scripts/bootstrap-test-mirror.sh -- clone/update the checker TEST MIRROR.
#
# Usage: scripts/bootstrap-test-mirror.sh <pin40>
#
# The mirror lives at ~/.cache/haskoki-test-mirrors/pkcs11-check.git (frozen
# path). The remote defaults to https://github.com/mingulov/pkcs11-check (the
# SAME remote CI checks out); HASKOKI_CHECKER_REMOTE overrides it (tests use
# file:// fixtures). After clone/update the pin MUST resolve to a commit or
# the bootstrap fails closed. Tests needing a real pin fail closed with this
# command in the message when the mirror lacks it (no silent skip, no network
# in-test -- the bootstrap is an explicit actor step, run ONCE per pin).
set -eu
[ "$#" -eq 1 ] || {
  printf 'usage: bootstrap-test-mirror.sh <pin>\n' >&2
  exit 2
}
PIN=$1
case "$PIN" in
  *[!0-9a-f]* | "") printf 'bootstrap-test-mirror: pin must be 40 hex\n' >&2; exit 2 ;;
esac
[ "${#PIN}" -eq 40 ] || {
  printf 'bootstrap-test-mirror: pin must be 40 hex\n' >&2
  exit 2
}
[ -n "${HOME:-}" ] || {
  printf 'bootstrap-test-mirror: HOME unset\n' >&2
  exit 1
}
MIRROR="$HOME/.cache/haskoki-test-mirrors/pkcs11-check.git"
REMOTE=${HASKOKI_CHECKER_REMOTE:-https://github.com/mingulov/pkcs11-check}
if [ -d "$MIRROR" ]; then
  git --git-dir="$MIRROR" remote update --prune >&2 || {
    printf 'bootstrap-test-mirror: mirror update failed\n' >&2
    exit 1
  }
else
  mkdir -p "$(dirname "$MIRROR")" || exit 1
  git clone --mirror "$REMOTE" "$MIRROR" >&2 || {
    printf 'bootstrap-test-mirror: mirror clone failed\n' >&2
    exit 1
  }
fi
[ "$(git --git-dir="$MIRROR" cat-file -t "$PIN" 2>/dev/null)" = "commit" ] || {
  printf 'bootstrap-test-mirror: pin %s not present in %s\n' \
    "$PIN" "$MIRROR" >&2
  exit 1
}
printf 'test mirror ready: %s @ %s\n' "$MIRROR" "$PIN"
