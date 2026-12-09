#!/bin/sh
# scripts/actor-setup.sh -- establish HASKOKI_WS_ROOT (SOURCED, frozen).
#
# Usage (frozen blanket rule -- every frozen command taking a WS_ROOT-derived
# path is PRECEDED by this):
#   . scripts/actor-setup.sh && <frozen command>
#
# An explicit export WINS; otherwise WS_ROOT is DISCOVERED by walking UP from
# CWD to the nearest ancestor containing BOTH .git/ AND the frozen program
# plan ws/plans/2026-11-29-haskoki-next-release-plan.md (unique umbrella
# anchor). The result is exported ABSOLUTE and VALIDATED (ws/evidence exists
# and the path is its own repository top level). Fails closed.
if [ -z "${HASKOKI_WS_ROOT:-}" ]; then
  _actor_d=$PWD
  _actor_found=""
  while :; do
    if [ -d "$_actor_d/.git" ] \
        && [ -f "$_actor_d/ws/plans/2026-11-29-haskoki-next-release-plan.md" ]; then
      _actor_found=$_actor_d
      break
    fi
    if [ "$_actor_d" = "/" ]; then
      break
    fi
    _actor_d=$(dirname "$_actor_d")
  done
  if [ -z "$_actor_found" ]; then
    printf 'HASKOKI_WS_ROOT unset and not discoverable\n' >&2
    return 1 2>/dev/null || exit 1
  fi
  HASKOKI_WS_ROOT=$_actor_found
fi
# cd prints the resolved directory when CDPATH matches, which would corrupt
# this captured resolution (a relative explicit root + CDPATH=. yields two
# lines). This file is SOURCED, so the caller's CDPATH must stay untouched:
# the clear is scoped to this one command only (R7-2 defect-class sweep).
_actor_abs=$(CDPATH= cd "$HASKOKI_WS_ROOT" && pwd -P) || {
  printf 'HASKOKI_WS_ROOT invalid: not a directory\n' >&2
  return 1 2>/dev/null || exit 1
}
HASKOKI_WS_ROOT=$_actor_abs
export HASKOKI_WS_ROOT
if [ ! -d "$HASKOKI_WS_ROOT/ws/evidence" ]; then
  printf 'HASKOKI_WS_ROOT invalid: no ws/evidence under %s\n' \
    "$HASKOKI_WS_ROOT" >&2
  return 1 2>/dev/null || exit 1
fi
_actor_top=$(git -C "$HASKOKI_WS_ROOT" rev-parse --show-toplevel \
  2>/dev/null) || _actor_top=""
if [ "$_actor_top" != "$HASKOKI_WS_ROOT" ]; then
  printf 'HASKOKI_WS_ROOT invalid: not a repository top level: %s\n' \
    "$HASKOKI_WS_ROOT" >&2
  return 1 2>/dev/null || exit 1
fi
unset _actor_d _actor_found _actor_top _actor_abs
