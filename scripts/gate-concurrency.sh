#!/bin/sh
# scripts/gate-concurrency.sh -- shared load-aware slot selection.
#
# Prints one slot count to stdout and appends the inputs + decision
# to <evidence-dir>/gate-concurrency.log. Used by the demo-phase
# fan-out (Task 2b), adaptive cabal jobs (Task 2c) and the driver
# fan-out (Task 2d); every caller passes the override variable it
# honors so HASKOKI_MAX_SLOTS (fan-out) and HASKOKI_JOBS (cabal)
# never leak into each other's decisions.
#
# Usage: sh scripts/gate-concurrency.sh HASKOKI_MAX_SLOTS|HASKOKI_JOBS <evidence-dir>
#
# Precedence (highest first): explicit env override (a positive
# integer in the named variable, logged as override) > load policy
# > floor/cap clamp. An override that is set but not a positive
# integer is ignored (logged as override-invalid) and the policy
# decides. The override is honored exactly (1 forces serial); only
# the policy result is clamped.
#
# Load policy (measured Task 2b Step 3 on f03240e7, 8 CPUs, ~21 GiB avail:
# serial 7888s; 3-wide 4267s from load 4.9, max phase at 79% of its kill
# guard; 2-wide 4773s from load 3.1, max phase at 63%. All three runs
# verdict-identical with byte-identical outcome sets, 16/16 lane keys):
#   idle band: load1*2 < nproc AND memavail >= 8 GiB -> 3 slots
#   else (loaded or low-memory band)                 -> 2 slots
# The threshold is conservative: 3-wide passed starting loaded, so
# idle-3 has margin; the 8 GiB floor is a guard (never binding here).
# Floor = min(2, nproc) (no conflict on small hosts), cap = nproc.
# Inputs: nproc (nproc/getconf//proc/cpuinfo/1 fallback chain),
# load1 (/proc/loadavg), memavail_kb (/proc/meminfo MemAvailable).
# Unreadable inputs fail closed toward the loaded band.
# Concurrency affects wall time only, never verdicts.
#
# Test-only fakes (logged as fake-inputs, never used in gates):
# HASKOKI_FAKE_NPROC, HASKOKI_FAKE_LOADAVG, HASKOKI_FAKE_MEMAVAIL_KB.
# An invalid fake falls back to the live read for that input.
set -u

usage() {
  echo "usage: $0 HASKOKI_MAX_SLOTS|HASKOKI_JOBS <evidence-dir>" >&2
  exit 2
}

[ $# -eq 2 ] || usage
OVERRIDE_VAR="$1"
EVIDENCE_DIR="$2"
case "$OVERRIDE_VAR" in
  HASKOKI_MAX_SLOTS | HASKOKI_JOBS) ;;
  *) echo "gate-concurrency: refusing unknown override var: $OVERRIDE_VAR" >&2; exit 2 ;;
esac

is_pos_int() {
  case "$1" in
    "" | *[!0-9]*) return 1 ;;
    *) [ "$1" -gt 0 ] 2>/dev/null ;;
  esac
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
# Unreadable load fails closed: the loaded band (never idle).
[ -n "${LOAD1:-}" ] || LOAD1="$NPROC"

MEM_KB="${HASKOKI_FAKE_MEMAVAIL_KB:-}"
if [ -n "$MEM_KB" ]; then
  FAKE_USED=1
  is_pos_int "$MEM_KB" || MEM_KB=""
fi
if [ -z "${MEM_KB:-}" ] && [ -r /proc/meminfo ]; then
  MEM_KB=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null || echo "")
  is_pos_int "$MEM_KB" || MEM_KB=""
fi
# Unreadable memory fails closed: below the idle floor.
[ -n "${MEM_KB:-}" ] || MEM_KB=0

# --- decision ---
eval 'OVERRIDE=${'"$OVERRIDE_VAR"':-}' 2>/dev/null || OVERRIDE=""
eval 'OVERRIDE_SET=${'"$OVERRIDE_VAR"'+x}' 2>/dev/null || OVERRIDE_SET=""
REASON=""
if [ -n "$OVERRIDE" ] && is_pos_int "$OVERRIDE"; then
  SLOTS="$OVERRIDE"
  REASON="override"
elif [ -n "$OVERRIDE_SET" ]; then
  OVERRIDE_INVALID=1
fi
if [ -z "$REASON" ]; then
  if awk -v l="$LOAD1" -v n="$NPROC" 'BEGIN{exit !(l*2 < n)}' 2>/dev/null \
     && [ "$MEM_KB" -ge 8388608 ]; then
    SLOTS=3
    REASON="idle"
  else
    SLOTS=2
    REASON="loaded"
  fi
  if [ "$NPROC" -lt 2 ]; then
    FLOOR="$NPROC"
  else
    FLOOR=2
  fi
  if [ "$SLOTS" -lt "$FLOOR" ]; then
    SLOTS="$FLOOR"
    REASON="$REASON,clamped-floor"
  elif [ "$SLOTS" -gt "$NPROC" ]; then
    SLOTS="$NPROC"
    REASON="$REASON,clamped-cap"
  fi
fi
[ -n "${OVERRIDE_INVALID:-}" ] && REASON="$REASON,override-invalid"
[ -n "$FAKE_USED" ] && FAKE_TAG=" fake-inputs" || FAKE_TAG=""

echo "$SLOTS"
STAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LOG_LINE="$STAMP var=$OVERRIDE_VAR nproc=$NPROC load1=$LOAD1 memavail_kb=$MEM_KB slots=$SLOTS reason=$REASON$FAKE_TAG"
if mkdir -p "$EVIDENCE_DIR" 2>/dev/null \
   && echo "$LOG_LINE" >>"$EVIDENCE_DIR/gate-concurrency.log" 2>/dev/null; then
  :
else
  echo "gate-concurrency: warning: cannot log to $EVIDENCE_DIR (decision still stands: slots=$SLOTS)" >&2
fi
exit 0
