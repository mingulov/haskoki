#!/bin/sh
# Step-manifest shared snippet (stage 3, receipt schema v2).
#
# Sourced by scripts/release-evidence.sh AND scripts/run-gates.sh: the
# single init+append+encoding implementation for step-manifest.txt (a
# second copy anywhere is a bug). Dash-clean (release-evidence.sh runs
# under sh) and bash-compatible. Defines functions ONLY: sourcing has
# no side effects.
#
# Root resolution: $EVIDENCE_DIR wins when set (release-evidence.sh
# always sets it, including --evidence-only DIR overrides); else
# $HASKOKI_EVIDENCE_DIR (run-gates.sh). Both runners agree on one root
# per run; an unresolvable root fails the call (fail closed).
#
# Line format (frozen): step=<key> log=<relpath-or--> digest=<sha-or-->
# (unquoted; readers split on the LAST " digest=" then the LAST
# " log="). step_manifest_append echoes the appended log field
# (relpath or --) to stdout so callers reuse one placement.

# sqm: manifest escaping. The SAME rule as release-evidence.sh sq()
# (single-quote escape) under a DISTINCT name, so sourcing this file
# never overrides sq().
sqm() {
  printf '%s' "$1" | sed "s/'/'\\\\''/g"
}

# Resolve the evidence root (prints it; nonzero when unresolvable).
_step_manifest_root() {
  if [ -n "${EVIDENCE_DIR:-}" ]; then
    printf '%s' "$EVIDENCE_DIR"
  elif [ -n "${HASKOKI_EVIDENCE_DIR:-}" ]; then
    printf '%s' "$HASKOKI_EVIDENCE_DIR"
  else
    echo "step-manifest: no evidence root (EVIDENCE_DIR/HASKOKI_EVIDENCE_DIR unset)" >&2
    return 1
  fi
}

# Read one string field from the run request (fail-soft: prints
# nothing on any error; callers default to none/unresolved).
_step_manifest_request_field() {
  [ -f "$1/run-request.json" ] || return 0
  python3 - "$1/run-request.json" "$2" 2>/dev/null <<'PYEOF' || true
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as handle:
        data = json.load(handle)
    value = data.get(sys.argv[2])
    if isinstance(value, str) and value and "\n" not in value \
            and "\r" not in value:
        sys.stdout.write(value)
except Exception:
    pass
PYEOF
}

# Idempotent init: create the manifest + run-id header iff absent
# (called before the first append by BOTH producers, and again inside
# every append so a missing header can never slip through).
init_step_manifest() {
  _ISM_ROOT=$(_step_manifest_root) || return 1
  _ISM_FILE="$_ISM_ROOT/step-manifest.txt"
  [ -f "$_ISM_FILE" ] && return 0
  _ISM_RUN_ID=$(_step_manifest_request_field "$_ISM_ROOT" "run_id")
  [ -n "$_ISM_RUN_ID" ] || _ISM_RUN_ID="none"
  printf 'run-id: %s\n' "$_ISM_RUN_ID" >"$_ISM_FILE" || return 1
}

# Append one entry; prints the appended log field (relpath or --).
# step_manifest_append <key> <logpath-or-empty> <digest-or-empty>
# (frozen signature). A missing/empty log or an empty digest appends
# -- markers. A log under the evidence root appends its relpath
# directly; any other log is copied to logs/<key>.log (frozen layout;
# "/" in the key sanitizes to "_" in the FILENAME only) and the copy
# is rehashed (mismatch fails). A newline in key/path refuses the
# record (fail closed). Any failure returns nonzero with NOTHING
# appended.
step_manifest_append() {
  _SMA_KEY=$1; _SMA_LOG=$2; _SMA_DIGEST=$3
  [ -n "$_SMA_KEY" ] || {
    echo "step-manifest: refusing empty key" >&2
    return 1
  }
  case "$_SMA_KEY" in
    *"
"*)
      echo "step-manifest: refusing newline in key" >&2
      return 1
      ;;
  esac
  case "$_SMA_LOG" in
    *"
"*)
      echo "step-manifest: refusing newline in path" >&2
      return 1
      ;;
  esac
  init_step_manifest || return 1
  _SMA_ROOT=$(_step_manifest_root) || return 1
  if [ -z "$_SMA_DIGEST" ] || [ -z "$_SMA_LOG" ] \
      || [ ! -f "$_SMA_LOG" ]; then
    _SMA_FIELD_LOG="--"
    _SMA_FIELD_DIGEST="--"
  else
    case "$_SMA_LOG" in
      "$_SMA_ROOT"/*)
        _SMA_FIELD_LOG=${_SMA_LOG#"$_SMA_ROOT"/}
        ;;
      *)
        _SMA_SAFE_KEY=$(printf '%s' "$_SMA_KEY" | tr '/' '_')
        [ -n "$_SMA_SAFE_KEY" ] || {
          echo "step-manifest: empty key" >&2
          return 1
        }
        mkdir -p "$_SMA_ROOT/logs" || return 1
        cp "$_SMA_LOG" "$_SMA_ROOT/logs/$_SMA_SAFE_KEY.log" || return 1
        _SMA_COPY_DIGEST=$(sha256sum "$_SMA_ROOT/logs/$_SMA_SAFE_KEY.log" 2>/dev/null | cut -d' ' -f1)
        [ "$_SMA_COPY_DIGEST" = "$_SMA_DIGEST" ] || {
          echo "step-manifest: copy rehash mismatch for $_SMA_KEY" >&2
          return 1
        }
        _SMA_FIELD_LOG="logs/$_SMA_SAFE_KEY.log"
        ;;
    esac
    _SMA_FIELD_DIGEST=$_SMA_DIGEST
  fi
  printf 'step=%s log=%s digest=%s\n' "$(sqm "$_SMA_KEY")" "$(sqm "$_SMA_FIELD_LOG")" "$_SMA_FIELD_DIGEST" \
    >>"$_SMA_ROOT/step-manifest.txt" || return 1
  printf '%s' "$_SMA_FIELD_LOG"
}
