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

# Read the current emit attempt (prints the 32-hex id, else nothing;
# callers treat empty as unknown). Single validation point for the
# emit-attempt record (the binding check, the mark writer, and the
# legacy classifier below all read through here). Silent on every
# path; safe under set -e (every fallible expansion is guarded).
_step_manifest_current_attempt() {
  _SMCA_A=""
  if [ -f "$1/emit-attempt" ]; then
    _SMCA_A=$(cat "$1/emit-attempt" 2>/dev/null) || _SMCA_A=""
    case "$_SMCA_A" in
      *[!0-9a-f]*|"") _SMCA_A="" ;;
      *) [ "${#_SMCA_A}" -eq 32 ] || _SMCA_A="" ;;
    esac
  fi
  printf '%s' "$_SMCA_A"
}

# Idempotent init: create the manifest + run-id header iff absent
# (called before the first append by BOTH producers, and again inside
# every append so a missing header can never slip through). A freshly
# created manifest also drops any consumption mark from a previous
# association (the gate runner removes the manifest when a new run
# starts, so a mark met here is stale by construction -- clearing it
# keeps reruns into a reused dir bound to their own fresh rows).
# The emit-time snapshot beside the attempt is deliberately NOT
# cleared here (only the emit rotates it; clearing it would let a
# recreated manifest re-validate bytes the current emit saw).
init_step_manifest() {
  _ISM_ROOT=$(_step_manifest_root) || return 1
  _ISM_FILE="$_ISM_ROOT/step-manifest.txt"
  [ -f "$_ISM_FILE" ] && return 0
  _ISM_RUN_ID=$(_step_manifest_request_field "$_ISM_ROOT" "run_id")
  [ -n "$_ISM_RUN_ID" ] || _ISM_RUN_ID="none"
  printf 'run-id: %s\n' "$_ISM_RUN_ID" >"$_ISM_FILE" || return 1
  rm -f "$_ISM_ROOT/run-gates-rows.consumed" 2>/dev/null || true
}

# Gate-fragment attempt binding: the run-id header alone cannot
# prove same-run membership for direct runs (all are run-id
# none), so the EMIT phase records its attempt identity in
# emit-attempt plus a snapshot of the fragment bytes it saw in
# emit-fragment (release-evidence.sh writes both on EVERY emit,
# before any prerequisite can fail). A gate-owned emit also
# records the prefix it owns in emit-bind (BOUND_ATTEMPT +
# BOUND_DIGEST, same pre-prerequisite discipline, reconciled --
# removed -- by emits that must not bind), and the evidence
# phase marks the folded bytes in run-gates-rows.consumed
# (CONSUMED_ATTEMPT + FRAGMENT_DIGEST of the exact bytes
# folded). step_manifest_fragment_bound returns 0 iff the
# fragment is bound to the CURRENT attempt: consumed-by-
# current (a same-handoff retry re-honors its exact bytes),
# changed-since-consumption (a rerun's fresh rows), unmarked
# bytes exactly matching the current attempt's binding (the
# gate-owned prefix, even when cancellation prevented any
# post-emit appends), unmarked bytes that grew after the emit
# (post-emit gate appends), or any unmarked fragment with no
# published attempt at all (a legacy retry, which skips the
# mark) or with an attempt that predates the snapshot record
# (grace). A missing, malformed, or mismatched binding is
# ignored (the snapshot rule decides). Consumed-by-another (a
# fresh emit rotated the attempt: the old rows belong to the
# old receipt), unmarked bytes the current emit already saw (a
# stale fragment under a fresh attempt), an unreadable mark or
# snapshot, or a missing/empty fragment is UNBOUND (nonzero).
# Silent on every path: routine unbound shapes (fresh dirs)
# must not spam stderr. Safe under set -e (every fallible
# expansion is guarded).
step_manifest_fragment_bound() {
  _SMB_ROOT=$(_step_manifest_root 2>/dev/null) || return 1
  _SMB_FRAG="$_SMB_ROOT/run-gates-rows.txt"
  [ -s "$_SMB_FRAG" ] || return 1
  _SMB_ATTEMPT=$(_step_manifest_current_attempt "$_SMB_ROOT" \
    2>/dev/null) || _SMB_ATTEMPT=""
  _SMB_SIDE="$_SMB_ROOT/run-gates-rows.consumed"
  if [ ! -f "$_SMB_SIDE" ]; then
    # No consumption mark: without a published attempt this is a
    # legacy retry (retain); with one, the emit-time snapshot
    # decides (bytes the emit already saw are stale, bytes that
    # grew after it are live); a missing snapshot predates the
    # record (grace), garbage refuses.
    [ -n "$_SMB_ATTEMPT" ] || return 0
    _SMB_SNAP_FILE="$_SMB_ROOT/emit-fragment"
    [ -f "$_SMB_SNAP_FILE" ] || return 0
    _SMB_SNAP=$(cat "$_SMB_SNAP_FILE" 2>/dev/null) || return 1
    case "$_SMB_SNAP" in
      none) ;;
      *[!0-9a-f]*|"") return 1 ;;
      *) [ "${#_SMB_SNAP}" -eq 64 ] || return 1 ;;
    esac
    _SMB_D_NOW=$(sha256sum "$_SMB_FRAG" 2>/dev/null | cut -d' ' -f1) \
      || return 1
    [ -n "$_SMB_D_NOW" ] || return 1
    # Pre-handoff binding permit: an exact (attempt, digest)
    # match binds the gate-owned prefix even when it is
    # snapshot-identical (cancellation prevented any post-emit
    # appends). Anything else -- missing, malformed, or
    # mismatched -- is ignored: the snapshot rule below
    # decides. Reuses the already-read attempt + digest (no
    # new validation caller).
    _SMB_BIND="$_SMB_ROOT/emit-bind"
    if [ -f "$_SMB_BIND" ]; then
      _SMB_B_LINES=$(wc -l <"$_SMB_BIND" 2>/dev/null) \
        || _SMB_B_LINES=""
      _SMB_B_LINES=${_SMB_B_LINES##* }
      if [ "$_SMB_B_LINES" = "2" ]; then
        _SMB_B_N1=$(grep -c '^BOUND_ATTEMPT=' "$_SMB_BIND" \
          2>/dev/null) || _SMB_B_N1="0"
        _SMB_B_N2=$(grep -c '^BOUND_DIGEST=' "$_SMB_BIND" \
          2>/dev/null) || _SMB_B_N2="0"
        if [ "$_SMB_B_N1" = "1" ] && [ "$_SMB_B_N2" = "1" ]; then
          _SMB_B_ATTEMPT=$(grep '^BOUND_ATTEMPT=' "$_SMB_BIND" \
            2>/dev/null | cut -d= -f2-) || _SMB_B_ATTEMPT=""
          _SMB_B_DIGEST=$(grep '^BOUND_DIGEST=' "$_SMB_BIND" \
            2>/dev/null | cut -d= -f2-) || _SMB_B_DIGEST=""
          case "$_SMB_B_ATTEMPT" in
            *[!0-9a-f]*|"") _SMB_B_ATTEMPT="" ;;
            *) [ "${#_SMB_B_ATTEMPT}" -eq 32 ] \
              || _SMB_B_ATTEMPT="" ;;
          esac
          case "$_SMB_B_DIGEST" in
            *[!0-9a-f]*|"") _SMB_B_DIGEST="" ;;
            *) [ "${#_SMB_B_DIGEST}" -eq 64 ] \
              || _SMB_B_DIGEST="" ;;
          esac
          if [ -n "$_SMB_B_ATTEMPT" ] \
              && [ "$_SMB_B_ATTEMPT" = "$_SMB_ATTEMPT" ] \
              && [ -n "$_SMB_B_DIGEST" ] \
              && [ "$_SMB_B_DIGEST" = "$_SMB_D_NOW" ]; then
            return 0
          fi
        fi
      fi
    fi
    [ "$_SMB_SNAP" = "$_SMB_D_NOW" ] && return 1
    return 0
  fi
  _SMB_LINES=$(wc -l <"$_SMB_SIDE" 2>/dev/null) || return 1
  _SMB_LINES=${_SMB_LINES##* }
  [ "$_SMB_LINES" = "2" ] || return 1
  _SMB_N1=$(grep -c '^CONSUMED_ATTEMPT=' "$_SMB_SIDE" 2>/dev/null) \
    || _SMB_N1="0"
  _SMB_N2=$(grep -c '^FRAGMENT_DIGEST=' "$_SMB_SIDE" 2>/dev/null) \
    || _SMB_N2="0"
  [ "$_SMB_N1" = "1" ] || return 1
  [ "$_SMB_N2" = "1" ] || return 1
  _SMB_C_ATTEMPT=$(grep '^CONSUMED_ATTEMPT=' "$_SMB_SIDE" 2>/dev/null \
    | cut -d= -f2-) || _SMB_C_ATTEMPT=""
  _SMB_C_DIGEST=$(grep '^FRAGMENT_DIGEST=' "$_SMB_SIDE" 2>/dev/null \
    | cut -d= -f2-) || _SMB_C_DIGEST=""
  case "$_SMB_C_ATTEMPT" in
    *[!0-9a-f]*|"") return 1 ;;
    *) [ "${#_SMB_C_ATTEMPT}" -eq 32 ] || return 1 ;;
  esac
  case "$_SMB_C_DIGEST" in
    *[!0-9a-f]*|"") return 1 ;;
    *) [ "${#_SMB_C_DIGEST}" -eq 64 ] || return 1 ;;
  esac
  _SMB_D_NOW=$(sha256sum "$_SMB_FRAG" 2>/dev/null | cut -d' ' -f1) \
    || return 1
  [ -n "$_SMB_D_NOW" ] || return 1
  [ "$_SMB_C_DIGEST" = "$_SMB_D_NOW" ] || return 0
  [ -n "$_SMB_ATTEMPT" ] || return 1
  [ "$_SMB_C_ATTEMPT" = "$_SMB_ATTEMPT" ] || return 1
  return 0
}

# Mark the CURRENT fragment bytes consumed by the CURRENT attempt
# (the evidence phase calls this exactly when it folds the
# fragment into a receipt). Re-verifies the binding first (a
# foreign/consumed fragment refuses), then records
# CONSUMED_ATTEMPT + FRAGMENT_DIGEST via tmp+rename (no torn mark
# survives a crash or kill). Nonzero WITHOUT touching the old
# mark when the fragment is unbound, the attempt unknown, or the
# write fails. Silent; safe under set -e (guarded throughout).
step_manifest_fragment_consumed() {
  _SMC_ROOT=$(_step_manifest_root 2>/dev/null) || return 1
  step_manifest_fragment_bound 2>/dev/null || return 1
  _SMC_ATTEMPT=$(_step_manifest_current_attempt "$_SMC_ROOT" \
    2>/dev/null) || return 1
  [ -n "$_SMC_ATTEMPT" ] || return 1
  _SMC_DIGEST=$(sha256sum "$_SMC_ROOT/run-gates-rows.txt" 2>/dev/null \
    | cut -d' ' -f1) || return 1
  [ -n "$_SMC_DIGEST" ] || return 1
  case "$_SMC_DIGEST" in
    *[!0-9a-f]*) return 1 ;;
  esac
  [ "${#_SMC_DIGEST}" -eq 64 ] || return 1
  _SMC_SIDE="$_SMC_ROOT/run-gates-rows.consumed"
  _SMC_TMP="$_SMC_SIDE.mark.$$"
  rm -f "$_SMC_TMP" 2>/dev/null || true
  {
    printf 'CONSUMED_ATTEMPT=%s\n' "$_SMC_ATTEMPT"
    printf 'FRAGMENT_DIGEST=%s\n' "$_SMC_DIGEST"
  } >"$_SMC_TMP" 2>/dev/null \
    || { rm -f "$_SMC_TMP" 2>/dev/null; return 1; }
  mv "$_SMC_TMP" "$_SMC_SIDE" 2>/dev/null \
    || { rm -f "$_SMC_TMP" 2>/dev/null; return 1; }
}

# Legacy classifier: true iff the fragment predates the attempt
# record (a present fragment, no published attempt, no mark
# residue of any kind). The evidence phase uses it ONLY to tell
# a legacy retry (skip the attempt-requiring mark with a
# warning) from a genuine mark-write failure (fail closed).
# Silent on every path; safe under set -e (guarded throughout).
step_manifest_fragment_legacy() {
  _SML_ROOT=$(_step_manifest_root 2>/dev/null) || return 1
  [ -s "$_SML_ROOT/run-gates-rows.txt" ] || return 1
  [ -e "$_SML_ROOT/run-gates-rows.consumed" ] && return 1
  [ -z "$(_step_manifest_current_attempt "$_SML_ROOT" \
    2>/dev/null)" ] || return 1
  return 0
}

# Evidence-attempt reset: recreate the EVIDENCE producer's bindings
# for a new attempt in the same root (the documented
# --evidence-only retry), so every step keeps exactly one line.
# The gate producer's prefix survives ONLY when bound to the same
# run: the existing header must carry this root's current run-id,
# the fragment must be bound to the current emit attempt (see
# above -- run-id none matches none vacuously, so the binding
# decides for direct runs), and a line survives iff its key is
# recorded in the gate fragment (run-gates-rows.txt, first token
# per row -- run-gates keys never contain spaces). Anything else
# (prior evidence bindings, interrupted-attempt residue,
# unparseable lines) is dropped. Single-run two-producer flow is
# preserved: on the first evidence phase of a gate run the
# fragment lists exactly the gate keys already appended, so they
# are retained in order. Fail closed: on any error the original
# file is left untouched.
step_manifest_reset_evidence() {
  _SMR_ROOT=$(_step_manifest_root) || return 1
  _SMR_FILE="$_SMR_ROOT/step-manifest.txt"
  if [ ! -f "$_SMR_FILE" ]; then
    init_step_manifest || return 1
    return 0
  fi
  _SMR_RUN_ID=$(_step_manifest_request_field "$_SMR_ROOT" "run_id")
  [ -n "$_SMR_RUN_ID" ] || _SMR_RUN_ID="none"
  if step_manifest_fragment_bound 2>/dev/null; then
    _SMR_BOUND="1"
  else
    _SMR_BOUND="0"
  fi
  _SMR_TMP="$_SMR_FILE.reset.$$"
  python3 - "$_SMR_FILE" "$_SMR_ROOT/run-gates-rows.txt" "$_SMR_RUN_ID" "$_SMR_BOUND" >"$_SMR_TMP" <<'PYEOF' || { rm -f "$_SMR_TMP"; return 1; }
import sys

manifest_path, fragment_path, run_id, bound = sys.argv[1:5]
gate_keys = set()
try:
    with open(fragment_path, "r", encoding="utf-8") as handle:
        for row in handle.read().splitlines():
            fields = row.split(" ")
            if len(fields) >= 2 \
                    and fields[1] in ("PASS", "MISS", "BLOCKED"):
                gate_keys.add(fields[0])
except OSError:
    gate_keys = set()
with open(manifest_path, "r", encoding="utf-8") as handle:
    lines = handle.read().splitlines()
header = "run-id: %s" % run_id
out = [header]
if lines and lines[0] == header and bound == "1":
    seen = set()
    for line in lines[1:]:
        head, sep, _digest = line.rpartition(" digest=")
        if not sep:
            continue
        keypart, sep, _log = head.rpartition(" log=")
        if not sep or not keypart.startswith("step="):
            continue
        key = keypart[len("step="):].replace("'\\''", "'")
        if key in gate_keys and key not in seen:
            seen.add(key)
            out.append(line)
sys.stdout.write("\n".join(out) + "\n")
PYEOF
  [ -s "$_SMR_TMP" ] || { rm -f "$_SMR_TMP"; return 1; }
  mv "$_SMR_TMP" "$_SMR_FILE" || { rm -f "$_SMR_TMP"; return 1; }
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
