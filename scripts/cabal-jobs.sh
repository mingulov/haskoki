#!/bin/sh
# scripts/cabal-jobs.sh -- cabal-specific jobs selection.
#
# Prints one jobs count to stdout and appends the inputs +
# decision to <evidence-dir>/gate-concurrency.log. Used ONLY by
# the CABAL-JOBS block in run-gates.sh (Phase 3 Task 2c); the
# DEMO fan-out keeps scripts/gate-concurrency.sh with its 2/3
# load-band policy untouched, which is why this lives in a
# separate helper instead of a branch there (a branch selected
# by the HASKOKI_JOBS name would change the shared helper's
# tested HASKOKI_JOBS path and regress Task 2b's banked units).
#
# Usage: sh scripts/cabal-jobs.sh <evidence-dir>
#
# Precedence (highest first): explicit HASKOKI_JOBS override (a
# positive integer, honored exactly and logged as override) >
# cabal policy > floor clamp. An override that is set but not a
# positive integer is ignored (logged as override-invalid) and
# the policy decides. HASKOKI_MAX_SLOTS never applies here.
#
# Cabal policy: jobs = min(nproc, floor(memavail_kb / 1 GiB))
# with floor min(2, nproc) and NO upper clamp below nproc.
# Load does NOT reduce cabal jobs: cabal builds are CPU-bound
# batch work and oversubscription-tolerant, so load-throttling
# only hurts (measured same-rev build+test wall: 442s at
# cabal's parallel default on nproc=8 vs 530s at jobs=3 under
# the 2/3 fan-out policy, identical 8/8 PASS suites). The 1 GiB
# per job memory term is the only throttle: it keeps parallel
# GHC/link steps off swap. Unreadable memory fails closed to
# the floor; unreadable nproc fails closed to 1.
# Concurrency affects wall time only, never verdicts.
#
# Load1 is read and logged for context only; it never affects
# the decision. Log schema matches gate-concurrency.sh
# (var=HASKOKI_JOBS nproc= load1= memavail_kb= slots= reason=).
#
# Test-only fakes (logged as fake-inputs, never used in gates):
# HASKOKI_FAKE_NPROC, HASKOKI_FAKE_LOADAVG, HASKOKI_FAKE_MEMAVAIL_KB.
# An invalid fake falls back to the live read for that input.
# Accepted integers normalize to decimal (leading zeros stripped)
# before any arithmetic, so shell octal never misreads them.
set -u

usage() {
  echo "usage: $0 <evidence-dir>" >&2
  exit 2
}

[ $# -eq 1 ] || usage
EVIDENCE_DIR="$1"

is_pos_int() {
  case "$1" in
    "" | *[!0-9]*) return 1 ;;
    *) [ "$1" -gt 0 ] 2>/dev/null ;;
  esac
}

# Strip leading zeros so shell arithmetic never reads an accepted
# value as octal (04194304 is valid decimal input, not octal).
to_decimal() {
  _dec="${1#"${1%%[!0]*}"}"
  [ -n "$_dec" ] || _dec=0
  echo "$_dec"
}

# --- inputs (fakes first, then live reads, then fail-closed defaults) ---
FAKE_USED=""
NPROC="${HASKOKI_FAKE_NPROC:-}"
if [ -n "$NPROC" ]; then
  FAKE_USED=1
  is_pos_int "$NPROC" || NPROC=""
fi
if [ -z "${NPROC:-}" ]; then
  NPROC=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo "")
  is_pos_int "$NPROC" || NPROC=""
fi
if [ -z "${NPROC:-}" ] && [ -r /proc/cpuinfo ]; then
  NPROC=$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo "")
  is_pos_int "$NPROC" || NPROC=""
fi
[ -n "${NPROC:-}" ] || NPROC=1
NPROC=$(to_decimal "$NPROC")

LOAD1="${HASKOKI_FAKE_LOADAVG:-}"
if [ -n "$LOAD1" ]; then
  FAKE_USED=1
  case "$LOAD1" in
    *[!0-9.]*) LOAD1="" ;;
    *.*.*) LOAD1="" ;;
    "" | ".") LOAD1="" ;;
  esac
fi
if [ -z "${LOAD1:-}" ] && [ -r /proc/loadavg ]; then
  LOAD1=$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo "")
  case "$LOAD1" in
    *[!0-9.]*) LOAD1="" ;;
    *.*.*) LOAD1="" ;;
    "" | ".") LOAD1="" ;;
  esac
fi
# Context only: never affects the decision.
[ -n "${LOAD1:-}" ] || LOAD1="unknown"

MEM_KB="${HASKOKI_FAKE_MEMAVAIL_KB:-}"
if [ -n "$MEM_KB" ]; then
  FAKE_USED=1
  is_pos_int "$MEM_KB" || MEM_KB=""
fi
if [ -z "${MEM_KB:-}" ] && [ -r /proc/meminfo ]; then
  MEM_KB=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null || echo "")
  is_pos_int "$MEM_KB" || MEM_KB=""
fi
# Unreadable memory fails closed: the floor (never above it).
[ -n "${MEM_KB:-}" ] || MEM_KB=0
MEM_KB=$(to_decimal "$MEM_KB")

# --- decision ---
OVERRIDE="${HASKOKI_JOBS:-}"
OVERRIDE_SET="${HASKOKI_JOBS+x}"
REASON=""
if [ -n "$OVERRIDE" ] && is_pos_int "$OVERRIDE"; then
  SLOTS=$(to_decimal "$OVERRIDE")
  REASON="override"
elif [ -n "$OVERRIDE_SET" ]; then
  OVERRIDE_INVALID=1
fi
if [ -z "$REASON" ]; then
  MEM_JOBS=$((MEM_KB / 1048576))
  if [ "$MEM_JOBS" -ge "$NPROC" ]; then
    SLOTS="$NPROC"
    REASON="nproc"
  else
    SLOTS="$MEM_JOBS"
    REASON="mem"
  fi
  if [ "$NPROC" -lt 2 ]; then
    FLOOR="$NPROC"
  else
    FLOOR=2
  fi
  if [ "$SLOTS" -lt "$FLOOR" ]; then
    SLOTS="$FLOOR"
    REASON="$REASON,clamped-floor"
  fi
fi
[ -n "${OVERRIDE_INVALID:-}" ] && REASON="$REASON,override-invalid"
[ -n "$FAKE_USED" ] && FAKE_TAG=" fake-inputs" || FAKE_TAG=""

echo "$SLOTS"
STAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LOG_LINE="$STAMP var=HASKOKI_JOBS nproc=$NPROC load1=$LOAD1 memavail_kb=$MEM_KB slots=$SLOTS reason=$REASON$FAKE_TAG"
if mkdir -p "$EVIDENCE_DIR" 2>/dev/null \
   && echo "$LOG_LINE" >>"$EVIDENCE_DIR/gate-concurrency.log" 2>/dev/null; then
  :
else
  echo "cabal-jobs: warning: cannot log to $EVIDENCE_DIR (decision still stands: slots=$SLOTS)" >&2
fi
exit 0
