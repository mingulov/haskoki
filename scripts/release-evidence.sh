#!/bin/sh
# scripts/release-evidence.sh -- release-evidence manifest.
#
# ONE entry point for the C consumer/parity/release story: runs every
# driver plus the ABI sensitivity leg (`test-c-abi.sh --negative`,
# T-1) plus the release build + clean-container install, and records
# per-driver logs plus a MANIFEST.txt. Passing here (invoked as the
# final step of scripts/run-gates.sh) means a passing release story.
#
# Layout (17 container drivers + release build + 2 host drivers +
# 1 nested child), from scripts/driver-inventory.json:
#   * each role=container driver runs INSIDE the pinned toolchain
#     container (per its header recipe), with the standing hard rules
#     (timeout -s KILL + --network host); test-proxy-parity.sh
#     additionally bind-mounts $HASKOKI_PROXY_DIR at
#     /opt/pkcs11-proxy-ng:ro (its default; see its header);
#   * the ABI sensitivity leg (`test-c-abi.sh --negative`) runs
#     INSIDE the container right after the driver loop and is
#     recorded as its own manifest line (a leg, not a 16th driver);
#   * scripts/make-release.sh rebuilds the artifact in-container;
#   * the runner then stages ONE fresh tarball from that just-built
#     bundle tree into the evidence dir and passes its exact path
#     (plus the exact tree path) to scripts/test-release-install.sh,
#     which runs ON THE HOST (it drives docker itself against a bare
#     image). No default pathname, older archive or failed-build
#     output can satisfy this prerequisite: the install leg never
#     falls back to dist-release/*.tar.gz on its own;
#   * scripts/test-demo-image.sh runs ON THE HOST in four phases
#     (build once, then contracts/full/compare against the frozen
#     image id - the CI sharding, fanned out locally with at most N
#     in flight per scripts/gate-concurrency.sh): it rebuilds the
#     demo image and drives the entrypoint lanes itself. Each phase
#     runs in its own session under its own kill guard (group plus
#     session kill, so nested timeout subtrees cannot escape) with a
#     fresh out dir, log and rc file under
#     $EVIDENCE_DIR/demo-image/<phase>; the freeze reads the build's
#     own image.id output (the mutable tag is never re-inspected);
#     the join waits for all, requires all to pass, and checks each
#     log is fresh, phase-matching and closed; recorded as ONE
#     manifest step whose command replays the executed topology (test
#     phases reread the rebuilt image id), whose phaselogs field
#     carries all four rehashed log digests (not-run for unexecuted
#     phases), and whose log names every phase, exit, duration and log;
#   * role=nested drivers (test-demo-onboarding.sh, under
#     test-demo-image.sh) run ONLY inside their parent and are never
#     executed standalone here, so the parent pipeline runs once.
#
#   * role=qualification drivers (test-ownership-matrix.sh) are owned
#     by the inventory but SKIPPED here: they belong to the
#     qualification workflow and stay outside the 21-step manifest;
# The driver inventory is the single source of truth AND is
# drift-checked against scripts/test-*.sh: a new driver script fails
# this manifest until it is classified there, and an inventory entry
# without its file (or with a bad role/parent/cycle) fails too. Env:
#   HASKOKI_EVIDENCE_DIR  evidence root (default ./dist-release-evidence/<utc-stamp>)
#   HASKOKI_PROXY_DIR     host dir holding the canonical proxy pair (for proxy-parity)
#   HASKOKI_PROXY_PORT    loopback listener port for the parity leg (default 17512)
#   HASKOKI_IMAGE         toolchain image (default haskoki-dev:ghc-9.10.3)
#   HASKOKI_INSTALL_IMAGE bare install image (default ubuntu:26.04)
#
# Exit status: 0 iff every driver + build + both host tests pass. A
# failed bundle build marks the dependent install BLOCKED (still a
# miss overall) while independent drivers keep their own evidence.
set -u

HERE=$(dirname "$0")
PKG="$HERE/.."
cd "$PKG" || exit 1

IMAGE="${HASKOKI_IMAGE:-haskoki-dev:ghc-9.10.3}"
INSTALL_IMAGE="${HASKOKI_INSTALL_IMAGE:-ubuntu:26.04}"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
EVIDENCE_DIR="${HASKOKI_EVIDENCE_DIR:-$PWD/dist-release-evidence/$STAMP}"
DRIVER_TIMEOUT=1800
INVENTORY="scripts/driver-inventory.json"

fail() {
  echo "FAIL: $1"
  exit 1
}

command -v docker >/dev/null 2>&1 || fail "docker required (host invocation)"
command -v timeout >/dev/null 2>&1 || fail "timeout required (host invocation)"
command -v setsid >/dev/null 2>&1 || fail "setsid required (host invocation)"
command -v python3 >/dev/null 2>&1 || fail "python3 required (inventory validation)"
[ -f "$INVENTORY" ] || fail "driver inventory missing: $INVENTORY"

# Validate the inventory and cover every test-*.sh exactly once. Prints
# shell assignments (names are charset-restricted, so eval is safe);
# any drift/invalid entry fails the manifest before anything runs.
INV_OUT=$(python3 - "$INVENTORY" "scripts" <<'PYEOF'
import json, os, re, sys
inv_path, scripts_dir = sys.argv[1], sys.argv[2]
def die(msg):
    print(f"FAIL: driver inventory: {msg}", file=sys.stderr)
    sys.exit(1)
try:
    inv = json.load(open(inv_path))
except Exception as e:
    die(f"unparseable JSON: {e}")
drivers = inv.get("drivers") if isinstance(inv, dict) else None
if not isinstance(drivers, list) or not drivers:
    die("missing non-empty 'drivers' array")
seen = {}
order = []
for i, d in enumerate(drivers):
    if not isinstance(d, dict):
        die(f"entry {i} is not an object")
    name, role, parent = d.get("name"), d.get("role"), d.get("parent")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.sh", name):
        die(f"entry {i} has bad name: {name!r}")
    if name in seen:
        die(f"duplicate driver: {name}")
    if role not in ("container", "host", "nested", "qualification"):
        die(f"{name}: bad role: {role!r}")
    if role in ("container", "host", "qualification"):
        if parent is not None:
            die(f"{name}: top-level {role} driver must have null parent")
    elif not isinstance(parent, str) or parent == name:
        die(f"{name}: bad nested parent: {parent!r}")
    seen[name] = (role, parent)
    order.append(name)
on_disk = sorted(f for f in os.listdir(scripts_dir)
                 if f.startswith("test-") and f.endswith(".sh"))
for f in on_disk:
    if f not in seen:
        die(f"unowned driver on disk (classify in inventory): {f}")
for name in order:
    if not os.path.isfile(os.path.join(scripts_dir, name)):
        die(f"missing driver file: {name}")
def resolve(n, chain):
    _role, parent = seen[n]
    if parent is None:
        return
    if parent not in seen:
        die(f"{n}: unknown nested parent: {parent}")
    if parent in chain:
        die(f"nested cycle: {' -> '.join([*chain, parent])}")
    resolve(parent, [*chain, parent])
for n in order:
    if seen[n][0] == "nested":
        resolve(n, [n])
container = [n for n in order if seen[n][0] == "container"]
host = [n for n in order if seen[n][0] == "host"]
nested = [f"{n}:{seen[n][1]}" for n in order if seen[n][0] == "nested"]
print(f"CONTAINER_DRIVERS='{' '.join(container)}'")
print(f"HOST_DRIVERS='{' '.join(host)}'")
print(f"NESTED_DRIVERS='{' '.join(nested)}'")
PYEOF
) || fail "driver inventory invalid (see above)"
eval "$INV_OUT"

mkdir -p "$EVIDENCE_DIR" || fail "cannot create $EVIDENCE_DIR"

# Image identity for the manifest. Fail closed when the daemon cannot
# answer: unidentified images must not produce a passing manifest.
IMAGE_ID=$(timeout -s KILL 60 docker inspect "$IMAGE" --format '{{.Id}}' 2>/dev/null) \
  || fail "cannot verify toolchain image identity: $IMAGE"
[ -n "$IMAGE_ID" ] || fail "cannot verify toolchain image identity: $IMAGE"

echo "evidence dir: $EVIDENCE_DIR"
echo "image: $IMAGE ($IMAGE_ID)"
PASS=0
MISS=0
BLOCKED=0
RESULTS=""

# sq <text>: single-quote-escape for the cmd=/reason= manifest fields.
sq() {
  printf '%s' "$1" | sed "s/'/'\\\\''/g"
}

record() {
  # $1 = name, $2 = rc, $3 = log path, $4 = command, $5 = extra fields (optional)
  SUM=$(sha256sum "$3" 2>/dev/null | awk '{print $1}')
  CMD_ESC=$(sq "$4")
  EXTRA_FIELDS=""
  [ $# -ge 5 ] && EXTRA_FIELDS=" $5"
  if [ "$2" -eq 0 ]; then
    echo "PASS: $1 (log: $3)"
    PASS=$((PASS + 1))
    RESULTS="$RESULTS$1 PASS rc=$2 cmd='$CMD_ESC' log=$SUM$EXTRA_FIELDS
"
  else
    echo "MISS: $1 rc=$2 (log: $3)"
    MISS=$((MISS + 1))
    RESULTS="$RESULTS$1 MISS rc=$2 cmd='$CMD_ESC' log=$SUM$EXTRA_FIELDS
"
  fi
}

record_blocked() {
  # $1 = name, $2 = log path, $3 = command, $4 = reason
  SUM=$(sha256sum "$2" 2>/dev/null | awk '{print $1}')
  CMD_ESC=$(sq "$3")
  WHY_ESC=$(sq "$4")
  echo "BLOCKED: $1 ($4; log: $2)"
  MISS=$((MISS + 1))
  BLOCKED=$((BLOCKED + 1))
  RESULTS="$RESULTS$1 BLOCKED rc=- cmd='$CMD_ESC' log=$SUM reason='$WHY_ESC'
"
}

# DEMO-PHASES-BEGIN -- extractable block: the verification runbook
# copies these functions verbatim to run the demo-image leg
# standalone against an evidence dir. Keep them free of record/fail
# calls: results come back in DEMO_RC/DEMO_CMD/DEMO_LOG/DEMO_IMAGE_ID
# so the caller records ONE manifest step.
run_demo_guarded() {
  # $1=log $2=seconds $3..=command. Runs the command with stdout+stderr
  # to the log in its own session (setsid): after the wait, SIGKILLs the
  # whole process group and then the whole session - timeout(1) kills
  # only its direct child, and the driver's nested timeout(1) subtree
  # leaves the guard's process group for its own (same session, later
  # reparented to init once the leader dies), so orphaned grandchildren
  # would otherwise outlive the guard while still holding the log open -
  # and reaps before returning. A guard timeout propagates timeout(1)'s
  # status (137 with -s KILL: the phase died of SIGKILL).
  # Sets DEMO_GUARD_RC.
  _RG_LOG="$1"; _RG_SECS="$2"; shift 2
  setsid timeout -s KILL "$_RG_SECS" "$@" >"$_RG_LOG" 2>&1 &
  _RG_PID=$!
  wait "$_RG_PID"
  DEMO_GUARD_RC=$?
  kill -KILL "-$_RG_PID" 2>/dev/null
  demo_kill_session "$_RG_PID"
  _RG_N=0
  while kill -0 "-$_RG_PID" 2>/dev/null && [ "$_RG_N" -lt 50 ]; do
    sleep 0.1
    _RG_N=$((_RG_N + 1))
  done
}

demo_session_members() {
  # $1 = session id. Prints the pids in that session (space-separated,
  # one line): via ps when it works, else a /proc stat walk (the session
  # is the field after state/ppid/pgrp past the comm). Empty when
  # neither source exists. A ps that exists yet rejects the options (or
  # prints nothing usable - our own pid must be listed WITH a numeric
  # sid: a PID-only row proves the sid column is missing and falls
  # through to /proc like a missing row) never returns a false-empty set.
  _SM_SID="$1"
  if command -v ps >/dev/null 2>&1; then
    _SM_TABLE=$(ps -eo pid=,sid= 2>/dev/null) || _SM_TABLE=""
    if [ -n "$_SM_TABLE" ]; then
      _SM_OUT=""
      _SM_SELF=0
      while read -r _SM_PID _SM_PS_SID _SM_REST; do
        case "$_SM_PID" in ''|*[!0-9]*) continue;; esac
        if [ "$_SM_PID" = "$$" ]; then
          case "${_SM_PS_SID:-}" in
            ''|*[!0-9]*) ;;
            *) _SM_SELF=1 ;;
          esac
        fi
        if [ "${_SM_PS_SID:-}" = "$_SM_SID" ]; then
          _SM_OUT="${_SM_OUT:+$_SM_OUT }$_SM_PID"
        fi
      done <<EOF_SM_TABLE
$_SM_TABLE
EOF_SM_TABLE
      if [ "$_SM_SELF" = "1" ]; then
        printf '%s' "$_SM_OUT"
        return 0
      fi
    fi
  fi
  [ -d /proc/self/fd ] || return 0
  _SM_OUT=""
  for _SM_S in /proc/[0-9]*/stat; do
    [ -r "$_SM_S" ] || continue
    _SM_PID=${_SM_S#/proc/}; _SM_PID=${_SM_PID%/stat}
    case "$_SM_PID" in ''|*[!0-9]*) continue;; esac
    IFS= read -r _SM_LINE <"$_SM_S" 2>/dev/null || continue
    _SM_R=${_SM_LINE##*)}
    _SM_R=${_SM_R# }; _SM_R=${_SM_R#* }; _SM_R=${_SM_R#* }; _SM_R=${_SM_R#* }
    if [ "${_SM_R%% *}" = "$_SM_SID" ]; then
      _SM_OUT="${_SM_OUT:+$_SM_OUT }$_SM_PID"
    fi
  done
  printf '%s' "$_SM_OUT"
}

demo_pid_sid() {
  # $1 = pid. Prints its session id, else nothing: ps when it answers
  # with a numeric sid, else a /proc stat read. A ps that exists yet
  # rejects the options must fall through to /proc, never return empty
  # (an empty answer would skip the kill and leak the session).
  if command -v ps >/dev/null 2>&1; then
    _PS_SID=$(ps -o sid= -p "$1" 2>/dev/null) || _PS_SID=""
    _PS_SID=${_PS_SID##* }
    _PS_SID=${_PS_SID%% *}
    case "$_PS_SID" in
      ''|*[!0-9]*) ;;
      *) printf '%s' "$_PS_SID"; return 0 ;;
    esac
  fi
  if [ -r "/proc/$1/stat" ]; then
    IFS= read -r _PS_LINE <"/proc/$1/stat" 2>/dev/null || return 0
    _PS_R=${_PS_LINE##*)}
    _PS_R=${_PS_R# }; _PS_R=${_PS_R#* }; _PS_R=${_PS_R#* }; _PS_R=${_PS_R#* }
    printf '%s' "${_PS_R%% *}"
  fi
  return 0
}

demo_kill_session() {
  # $1 = session id (the guard leader's pid: setsid founds a session
  # with the leader's pid as its id). SIGKILLs every surviving member:
  # the driver's nested timeout(1) subtree leaves the guard's process
  # group but stays in its session (reparenting never changes it, not
  # even to init after the leader dies), so a group kill alone cannot
  # see it. Each pid is re-verified in-session immediately before the
  # kill (a reused pid must never aim the SIGKILL elsewhere); repeats
  # until the session is empty. Members can only be phase residue: the
  # session was founded fresh by the guard, and only a setsid escapee
  # (the join's open check still guards those) ever leaves it. Best
  # effort when neither ps nor /proc exists (the group kill above
  # still ran first).
  _KS_SID="$1"
  case "$_KS_SID" in ''|*[!0-9]*) return 0;; esac
  _KS_ROUND=0
  while [ "$_KS_ROUND" -lt 50 ]; do
    _KS_ROUND=$((_KS_ROUND + 1))
    _KS_MEMBERS=$(demo_session_members "$_KS_SID")
    [ -n "$_KS_MEMBERS" ] || return 0
    for _KS_PID in $_KS_MEMBERS; do
      case "$_KS_PID" in ''|*[!0-9]*) continue;; esac
      _KS_ACTUAL=$(demo_pid_sid "$_KS_PID")
      if [ -n "$_KS_ACTUAL" ] && [ "$_KS_ACTUAL" = "$_KS_SID" ]; then
        kill -KILL "$_KS_PID" 2>/dev/null
      fi
    done
    sleep 0.1
  done
  return 0
}

demo_valid_image_id_file() {
  # $1 = image-id file path. Prints the validated image id, else
  # nothing (always returns 0: emptiness is the verdict). The file must
  # be EXACTLY one digest line (sha256:<64 lowercase hex) with at most
  # one trailing newline: command substitution strips trailing newlines
  # and NULs, so the $(cat) value alone would bless a digest plus a
  # blank line (or NUL bytes). The byte size (71, or 72 with a trailing
  # newline - od ships with the already-required sha256sum coreutils)
  # plus the value shape closes that: any extra byte fails the size, a
  # 72nd byte that is not a newline fails the last-byte check, and
  # anything else fails the shape.
  _VI_F="$1"
  _VI_CAND=$(cat "$_VI_F" 2>/dev/null) || _VI_CAND=""
  _VI_HEX=""
  case "$_VI_CAND" in
    sha256:*) _VI_HEX=${_VI_CAND#sha256:} ;;
  esac
  case "$_VI_HEX" in
    ''|*[!0-9a-f]*) return 0 ;;
    *) [ "${#_VI_HEX}" -eq 64 ] || return 0 ;;
  esac
  _VI_SIZE=$(wc -c <"$_VI_F" 2>/dev/null) || return 0
  _VI_SIZE=${_VI_SIZE##* }
  case "$_VI_SIZE" in
    71) ;;
    72)
      _VI_LAST=$(tail -c 1 "$_VI_F" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')
      [ "$_VI_LAST" = "0a" ] || return 0
      ;;
    *) return 0 ;;
  esac
  printf '%s' "sha256:$_VI_HEX"
}

demo_log_held_open() {
  # $1=log path. True (0) when a live process still holds the log open.
  # fuser when present, else a /proc scan; when neither is available the
  # check is skipped with a warning (the group guard above stays the
  # primary reaper).
  _HO_LOG="$1"
  if command -v fuser >/dev/null 2>&1; then
    fuser -s "$_HO_LOG" >/dev/null 2>&1
    return $?
  fi
  if [ -d /proc/self/fd ]; then
    for _HO_FD in /proc/[0-9]*/fd/*; do
      [ -e "$_HO_FD" ] || continue
      _HO_TGT=$(readlink "$_HO_FD" 2>/dev/null) || continue
      if [ "$_HO_TGT" = "$_HO_LOG" ]; then
        return 0
      fi
    done
    return 1
  fi
  echo "log-open check unavailable for $_HO_LOG (no fuser or /proc)" >>"$DEMO_LOG"
  return 1
}

run_demo_phase() {
  # $1=name $2=out-dir $3=log $4=image $5=driver-phase $6=rc-file. Runs
  # one demo-image phase in the foreground under the kill guard and
  # appends one receipt line (exit, duration, log) to the combined
  # DEMO_LOG. The out dir, log and rc file are always recreated, never
  # reused, so no prior-run evidence can satisfy the join.
  # Sets DEMO_PHASE_RC to the phase exit status.
  _DP_NAME="$1"; _DP_OUT="$2"; _DP_LOG="$3"; _DP_IMAGE="$4"; _DP_PHASE="$5"; _DP_RCFILE="$6"
  if ! rm -rf "$_DP_OUT" || ! mkdir -p "$_DP_OUT"; then
    echo "phase $_DP_NAME: cannot recreate $_DP_OUT" >>"$DEMO_LOG"
    DEMO_PHASE_RC=1
    return
  fi
  rm -f "$_DP_LOG" "$_DP_RCFILE"
  _DP_START=$(date +%s)
  run_demo_guarded "$_DP_LOG" "${DEMO_GUARD_SECS:-5400}" env \
    "HASKOKI_DEMO_IMAGE=$_DP_IMAGE" "HASKOKI_DEMO_TEST_OUT=$_DP_OUT" \
    bash scripts/test-demo-image.sh "$_DP_PHASE"
  DEMO_PHASE_RC=$DEMO_GUARD_RC
  echo "$DEMO_PHASE_RC" >"$_DP_RCFILE"
  _DP_DUR=$(($(date +%s) - _DP_START))
  echo "phase $_DP_NAME: rc=$DEMO_PHASE_RC duration=${_DP_DUR}s log=$_DP_LOG" >>"$DEMO_LOG"
}

run_demo_phase_bg() {
  # $1=name $2=out-dir $3=log $4=image $5=driver-phase $6=rc-file.
  # Background worker: fresh out dir, log and rc file (never reused),
  # one phase under the kill guard, the exit status in the rc file, and
  # one receipt line (exit, duration, log) appended to the combined
  # DEMO_LOG. Single appends are atomic.
  _BG_NAME="$1"; _BG_OUT="$2"; _BG_LOG="$3"; _BG_IMAGE="$4"; _BG_PHASE="$5"; _BG_RCFILE="$6"
  if ! rm -rf "$_BG_OUT" || ! mkdir -p "$_BG_OUT"; then
    echo "phase $_BG_NAME: cannot recreate $_BG_OUT" >>"$DEMO_LOG"
    echo 1 >"$_BG_RCFILE"
    return
  fi
  rm -f "$_BG_LOG" "$_BG_RCFILE"
  _BG_START=$(date +%s)
  run_demo_guarded "$_BG_LOG" "${DEMO_GUARD_SECS:-5400}" env \
    "HASKOKI_DEMO_IMAGE=$_BG_IMAGE" "HASKOKI_DEMO_TEST_OUT=$_BG_OUT" \
    bash scripts/test-demo-image.sh "$_BG_PHASE"
  _BG_RC_VAL=$DEMO_GUARD_RC
  echo "$_BG_RC_VAL" >"$_BG_RCFILE"
  _BG_DUR=$(($(date +%s) - _BG_START))
  echo "phase $_BG_NAME: rc=$_BG_RC_VAL duration=${_BG_DUR}s log=$_BG_LOG" >>"$DEMO_LOG"
}

join_demo_phase() {
  # $1=name $2=out-dir $3=log $4=rc-file $5=start-marker. Fail-closed
  # join for one finished phase: a numeric rc fresher than the run start,
  # a log that exists, is fresher than the run start, carries THIS
  # phase's marker and is no longer held open, plus the out dir.
  # Sets DEMO_JOIN_RC to the phase exit status, or 1 with a marker
  # line when anything is missing, stale, mismatched or still open -
  # except a guard kill (rc 137) with a straggler-held log, which keeps
  # the kill's 137 with its own marker line (still a miss, distinctly).
  _JN_NAME="$1"; _JN_OUT="$2"; _JN_LOG="$3"; _JN_RCFILE="$4"; _JN_MARK="$5"
  DEMO_JOIN_RC=1
  _JN_VAL=$(cat "$_JN_RCFILE" 2>/dev/null) || _JN_VAL=""
  case "$_JN_VAL" in ''|*[!0-9]*)
    echo "phase $_JN_NAME: MISSING RC (fail closed)" >>"$DEMO_LOG"
    return ;;
  esac
  if [ -z "$(find "$_JN_RCFILE" -newer "$_JN_MARK" 2>/dev/null)" ]; then
    echo "phase $_JN_NAME: STALE RC (fail closed)" >>"$DEMO_LOG"
    return
  fi
  if [ ! -f "$_JN_LOG" ]; then
    echo "phase $_JN_NAME: MISSING LOG (fail closed)" >>"$DEMO_LOG"
    return
  fi
  if [ -z "$(find "$_JN_LOG" -newer "$_JN_MARK" 2>/dev/null)" ]; then
    echo "phase $_JN_NAME: STALE LOG (fail closed)" >>"$DEMO_LOG"
    return
  fi
  if ! grep -q "(phase[ =]$_JN_NAME[ )]" "$_JN_LOG" 2>/dev/null; then
    echo "phase $_JN_NAME: MISMATCH LOG (fail closed)" >>"$DEMO_LOG"
    return
  fi
  if demo_log_held_open "$_JN_LOG"; then
    if [ "$_JN_VAL" = "137" ]; then
      echo "phase $_JN_NAME: LOG STILL OPEN after guard kill rc=137 (fail closed)" >>"$DEMO_LOG"
      DEMO_JOIN_RC=137
    else
      echo "phase $_JN_NAME: LOG STILL OPEN (fail closed)" >>"$DEMO_LOG"
    fi
    return
  fi
  if [ ! -d "$_JN_OUT" ]; then
    echo "phase $_JN_NAME: MISSING OUT DIR (fail closed)" >>"$DEMO_LOG"
    return
  fi
  DEMO_JOIN_RC="$_JN_VAL"
}

hash_demo_logs() {
  # Rehashes each EXECUTED phase log at join time into DEMO_LOGSUMS
  # ("build=<sha> contracts=<sha> ...", "missing" for an executed
  # phase whose log is absent, "not-run" for phases this run never
  # executed): a phase with no rc file fresher than the run start ($1,
  # default the run's .run-start marker) contributes no hash, so stale
  # prior-run logs can never pass as phase evidence. Appends one
  # receipt line per phase to the combined DEMO_LOG.
  _HM_MARK="${1:-$_DI_DIR/.run-start}"
  DEMO_LOGSUMS=""
  for _HL_P in build contracts full compare; do
    if [ -z "$(find "$_DI_DIR/$_HL_P.rc" -newer "$_HM_MARK" 2>/dev/null)" ]; then
      _HL_SUM="not-run"
    else
      _HL_SUM=$(sha256sum "$_DI_DIR/$_HL_P.log" 2>/dev/null | awk '{print $1}')
      [ -n "$_HL_SUM" ] || _HL_SUM="missing"
    fi
    DEMO_LOGSUMS="${DEMO_LOGSUMS:+$DEMO_LOGSUMS }$_HL_P=$_HL_SUM"
    echo "phase $_HL_P: log-sha256=$_HL_SUM" >>"$DEMO_LOG"
  done
}

run_demo_image_phases() {
  # $1=evidence dir. Build the demo image once, freeze the id from the
  # build's own output (its image.id file - the shared mutable tag is
  # never re-inspected, so a concurrent retag cannot redirect this run),
  # then run the contracts/full/compare test phases against that id with
  # at most N in flight (N from gate-concurrency.sh, capped to the three
  # phases; the CI sharding, fanned out locally). Each phase runs in its
  # own session under its own kill guard (HASKOKI_DEMO_GUARD_SECS,
  # default 5400). A failed build, build evidence that fails the join,
  # or an unresolvable image id still gates every test phase (NOT RUN);
  # the join then waits for all launched phases and requires all to pass
  # (CI fail-fast:false semantics). Concurrency affects wall time only,
  # never verdicts.
  # Sets DEMO_RC (0 iff build + all three phases exit 0), DEMO_CMD (the
  # executed topology: build, then the width-specific concurrent group
  # with failure propagation), DEMO_LOG (combined log), DEMO_IMAGE_ID
  # and DEMO_LOGSUMS (the four rehashed phase log digests).
  _DI_EV="$1"
  _DI_DIR="$_DI_EV/demo-image"
  DEMO_LOG="$_DI_EV/test-demo-image.sh.log"
  DEMO_RC=1
  DEMO_IMAGE_ID=""
  DEMO_LOGSUMS=""
  DEMO_GUARD_SECS="${HASKOKI_DEMO_GUARD_SECS:-5400}"
  case "$DEMO_GUARD_SECS" in ''|*[!0-9]*) DEMO_GUARD_SECS=5400;; esac
  if [ "$DEMO_GUARD_SECS" -lt 1 ]; then
    DEMO_GUARD_SECS=5400
  fi
  _DI_VER=$(grep -m1 '^version:' haskoki.cabal 2>/dev/null | awk '{print $2}')
  _DI_TAG="${HASKOKI_DEMO_IMAGE:-haskoki-demo:${_DI_VER:-unknown}}"
  DEMO_CMD="HASKOKI_DEMO_IMAGE=$_DI_TAG HASKOKI_DEMO_TEST_OUT=$_DI_DIR/build timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh build && { HASKOKI_DEMO_IMAGE='<frozen-id>' HASKOKI_DEMO_TEST_OUT=$_DI_DIR/contracts timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh contracts & p1=\$!; HASKOKI_DEMO_IMAGE='<frozen-id>' HASKOKI_DEMO_TEST_OUT=$_DI_DIR/full timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh full & p2=\$!; HASKOKI_DEMO_IMAGE='<frozen-id>' HASKOKI_DEMO_TEST_OUT=$_DI_DIR/compare timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh compare & p3=\$!; wait \$p1; r1=\$?; wait \$p2; r2=\$?; wait \$p3; r3=\$?; [ \$r1 -eq 0 ] && [ \$r2 -eq 0 ] && [ \$r3 -eq 0 ]; }"
  mkdir -p "$_DI_DIR" || return 0
  # A retry over a reused evidence dir must not see prior-run phase
  # evidence: clear every phase out dir, log and rc file up front, so a
  # blocked path (NOT RUN) leaves nothing behind to hash.
  for _DI_P in build contracts full compare; do
    rm -rf "$_DI_DIR/$_DI_P" "$_DI_DIR/$_DI_P.log" "$_DI_DIR/$_DI_P.rc"
  done
  : >"$DEMO_LOG" || return 0
  _DI_MARK="$_DI_DIR/.run-start"
  touch "$_DI_MARK" 2>/dev/null || _DI_MARK="/nonexistent-run-start"
  echo "demo-image phases: build, then contracts/full/compare fanned out (each timeout -s KILL $DEMO_GUARD_SECS)" >>"$DEMO_LOG"
  if [ -z "$_DI_VER" ]; then
    echo "image tag: cannot parse version from haskoki.cabal" >>"$DEMO_LOG"
    for _DI_P in build contracts full compare; do
      echo "phase $_DI_P: NOT RUN (no version)" >>"$DEMO_LOG"
    done
    hash_demo_logs
    return 0
  fi
  echo "build tag: $_DI_TAG" >>"$DEMO_LOG"
  run_demo_phase build "$_DI_DIR/build" "$_DI_DIR/build.log" "$_DI_TAG" build "$_DI_DIR/build.rc"
  join_demo_phase build "$_DI_DIR/build" "$_DI_DIR/build.log" "$_DI_DIR/build.rc" "$_DI_MARK"
  if [ "$DEMO_JOIN_RC" -ne 0 ]; then
    for _DI_P in contracts full compare; do
      echo "phase $_DI_P: NOT RUN (build evidence rc=$DEMO_JOIN_RC)" >>"$DEMO_LOG"
    done
    DEMO_RC=$DEMO_JOIN_RC
    hash_demo_logs
    return 0
  fi
  # Raw-byte validation: the file must be exactly the digest plus at
  # most one trailing newline - a $(cat) value check alone would bless
  # a digest plus a blank line or NULs (stripped before validation).
  DEMO_IMAGE_ID=$(demo_valid_image_id_file "$_DI_DIR/build/image.id")
  if [ -z "$DEMO_IMAGE_ID" ]; then
    echo "image id: cannot resolve from the build output ($_DI_DIR/build/image.id) (fail closed)" >>"$DEMO_LOG"
    for _DI_P in contracts full compare; do
      echo "phase $_DI_P: NOT RUN (no image id)" >>"$DEMO_LOG"
    done
    DEMO_RC=1
    hash_demo_logs
    return 0
  fi
  echo "image id: $DEMO_IMAGE_ID ($_DI_TAG)" >>"$DEMO_LOG"
  _DI_SLOTS=$(sh scripts/gate-concurrency.sh HASKOKI_MAX_SLOTS "$_DI_EV" 2>>"$DEMO_LOG") || _DI_SLOTS=""
  case "$_DI_SLOTS" in ''|*[!0-9]*) _DI_SLOTS="0";; esac
  if [ "$_DI_SLOTS" -lt 1 ]; then
    echo "slots: helper output unusable, serial fallback (1 in flight)" >>"$DEMO_LOG"
    _DI_SLOTS=1
  elif [ "$_DI_SLOTS" -gt 3 ]; then
    _DI_SLOTS=3
  fi
  echo "slots: $_DI_SLOTS in flight (decision: gate-concurrency.log)" >>"$DEMO_LOG"
  _DI_B="HASKOKI_DEMO_IMAGE=$_DI_TAG HASKOKI_DEMO_TEST_OUT=$_DI_DIR/build timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh build"
  # The recorded test phases read the REBUILT image id back from the
  # replay build's own output: baking this run's id in would test the
  # previous image on replay.
  _DI_FRESH="\$(cat \"$_DI_DIR/build/image.id\")"
  _DI_C="HASKOKI_DEMO_IMAGE=$_DI_FRESH HASKOKI_DEMO_TEST_OUT=$_DI_DIR/contracts timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh contracts"
  _DI_F="HASKOKI_DEMO_IMAGE=$_DI_FRESH HASKOKI_DEMO_TEST_OUT=$_DI_DIR/full timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh full"
  _DI_K="HASKOKI_DEMO_IMAGE=$_DI_FRESH HASKOKI_DEMO_TEST_OUT=$_DI_DIR/compare timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh compare"
  _DI_PROP='[ $r1 -eq 0 ] && [ $r2 -eq 0 ] && [ $r3 -eq 0 ]'
  if [ "$_DI_SLOTS" -ge 3 ]; then
    DEMO_CMD="$_DI_B && { $_DI_C & p1=\$!; $_DI_F & p2=\$!; $_DI_K & p3=\$!; wait \$p1; r1=\$?; wait \$p2; r2=\$?; wait \$p3; r3=\$?; $_DI_PROP; }"
  elif [ "$_DI_SLOTS" -eq 2 ]; then
    DEMO_CMD="$_DI_B && { $_DI_C & p1=\$!; $_DI_F & p2=\$!; wait \$p1; r1=\$?; $_DI_K & p3=\$!; wait \$p2; r2=\$?; wait \$p3; r3=\$?; $_DI_PROP; }"
  else
    DEMO_CMD="$_DI_B && { $_DI_C; r1=\$?; $_DI_F; r2=\$?; $_DI_K; r3=\$?; $_DI_PROP; }"
  fi
  _DI_RUNNING=""
  _DI_COUNT=0
  for _DI_P in contracts full compare; do
    if [ "$_DI_COUNT" -ge "$_DI_SLOTS" ]; then
      _DI_OLDEST=${_DI_RUNNING%% *}
      wait "$_DI_OLDEST" 2>/dev/null
      case "$_DI_RUNNING" in
        *" "*) _DI_RUNNING=${_DI_RUNNING#* } ;;
        *) _DI_RUNNING="" ;;
      esac
      _DI_COUNT=$((_DI_COUNT - 1))
    fi
    run_demo_phase_bg "$_DI_P" "$_DI_DIR/$_DI_P" "$_DI_DIR/$_DI_P.log" "$DEMO_IMAGE_ID" "$_DI_P" "$_DI_DIR/$_DI_P.rc" &
    _DI_RUNNING="${_DI_RUNNING:+$_DI_RUNNING }$!"
    _DI_COUNT=$((_DI_COUNT + 1))
  done
  for _DI_PID in $_DI_RUNNING; do
    wait "$_DI_PID" 2>/dev/null
  done
  DEMO_RC=0
  for _DI_P in contracts full compare; do
    join_demo_phase "$_DI_P" "$_DI_DIR/$_DI_P" "$_DI_DIR/$_DI_P.log" "$_DI_DIR/$_DI_P.rc" "$_DI_MARK"
    if [ "$DEMO_JOIN_RC" -ne 0 ] && [ "$DEMO_RC" -eq 0 ]; then
      DEMO_RC="$DEMO_JOIN_RC"
    fi
  done
  hash_demo_logs
  echo "demo-image step: rc=$DEMO_RC" >>"$DEMO_LOG"
  return 0
}
# DEMO-PHASES-END

for d in $CONTAINER_DRIVERS; do
  LOG="$EVIDENCE_DIR/$d.log"
  echo "--- driver: $d"
  if [ "$d" = "test-proxy-parity.sh" ] && [ -n "${HASKOKI_PROXY_DIR:-}" ]; then
    [ -f "$HASKOKI_PROXY_DIR/pkcs11-proxy-ng" ] || fail "proxy dir lacks daemon: $HASKOKI_PROXY_DIR"
    CMD="timeout -s KILL $DRIVER_TIMEOUT docker run --rm --network host -v \$PWD:/work -w /work -v $HASKOKI_PROXY_DIR:/opt/pkcs11-proxy-ng:ro --env HASKOKI_PROXY_PORT=${HASKOKI_PROXY_PORT:-17512} $IMAGE scripts/$d"
    timeout -s KILL $DRIVER_TIMEOUT docker run --rm --network host \
      -v "$PWD:/work" -w /work \
      -v "$HASKOKI_PROXY_DIR:/opt/pkcs11-proxy-ng:ro" \
      --env HASKOKI_PROXY_PORT="${HASKOKI_PROXY_PORT:-17512}" \
      "$IMAGE" "scripts/$d" >"$LOG" 2>&1
    RC=$?
  else
    CMD="timeout -s KILL $DRIVER_TIMEOUT docker run --rm --network host -v \$PWD:/work -w /work $IMAGE scripts/$d"
    timeout -s KILL $DRIVER_TIMEOUT docker run --rm --network host \
      -v "$PWD:/work" -w /work \
      "$IMAGE" "scripts/$d" >"$LOG" 2>&1
    RC=$?
  fi
  record "$d" "$RC" "$LOG" "$CMD"
done

# ABI sensitivity control (T-1): the layout probes' headline property
# (hardcoded independent expectations) is proven, not just asserted.
# A leg of test-c-abi.sh, not a 16th driver: the inventory above is
# unaffected (no new test-*.sh).
echo "--- sensitivity leg: test-c-abi.sh --negative"
ABI_CMD="timeout -s KILL $DRIVER_TIMEOUT docker run --rm --network host -v \$PWD:/work -w /work $IMAGE scripts/test-c-abi.sh --negative"
timeout -s KILL $DRIVER_TIMEOUT docker run --rm --network host \
  -v "$PWD:/work" -w /work \
  "$IMAGE" scripts/test-c-abi.sh --negative >"$EVIDENCE_DIR/test-c-abi-negative.log" 2>&1
record "test-c-abi.sh --negative" "$?" "$EVIDENCE_DIR/test-c-abi-negative.log" "$ABI_CMD"

echo "--- release build: make-release.sh"
BUILD_CMD="timeout -s KILL $DRIVER_TIMEOUT docker run --rm --network host -v \$PWD:/work -w /work $IMAGE scripts/make-release.sh"
timeout -s KILL $DRIVER_TIMEOUT docker run --rm --network host \
  -v "$PWD:/work" -w /work \
  "$IMAGE" scripts/make-release.sh >"$EVIDENCE_DIR/make-release.sh.log" 2>&1
BUILD_RC=$?
record "make-release.sh" "$BUILD_RC" "$EVIDENCE_DIR/make-release.sh.log" "$BUILD_CMD"

# Stage one fresh tarball from the just-built bundle for the install
# leg. A stale archive at the old default path can never satisfy this:
# the path below is created fresh this run and passed explicitly.
# Staging diagnostics go to their own log: the build log was already
# hashed into its manifest line and must stay byte-identical to it.
STAGED="none"
ARCH_SHA="none"
TREE="none"
STAGE_LOG="$EVIDENCE_DIR/stage-archive.log"
if [ "$BUILD_RC" -ne 0 ]; then
  echo "staging skipped: bundle build failed (rc=$BUILD_RC)" >"$STAGE_LOG"
fi
if [ "$BUILD_RC" -eq 0 ]; then
  VER=$(grep -m1 '^version:' haskoki.cabal | awk '{print $2}')
  if [ -z "$VER" ]; then
    echo "cannot parse version from haskoki.cabal" >"$STAGE_LOG"
    BUILD_RC=1
  elif [ ! -f "dist-release/haskoki-$VER/lib/libhaskoki.so" ]; then
    echo "bundle tree incomplete after successful build: dist-release/haskoki-$VER" \
      >"$STAGE_LOG"
    BUILD_RC=1
  else
    TREE="dist-release/haskoki-$VER"
    STAGE_DIR="$EVIDENCE_DIR/staged"
    mkdir -p "$STAGE_DIR" || fail "cannot create $STAGE_DIR"
    STAGED="$STAGE_DIR/haskoki-$VER-linux-x86_64.tar.gz"
    if tar czf "$STAGED" -C dist-release "haskoki-$VER" \
        >"$STAGE_LOG" 2>&1 \
        && tar tzf "$STAGED" >/dev/null 2>&1; then
      ARCH_SHA=$(sha256sum "$STAGED" | awk '{print $1}')
      echo "staged fresh archive: $STAGED ($ARCH_SHA)" | tee -a "$STAGE_LOG"
    else
      echo "fresh-archive staging failed: $STAGED" >>"$STAGE_LOG"
      rm -f "$STAGED"
      STAGED="none"
      ARCH_SHA="none"
      BUILD_RC=1
    fi
  fi
fi
if [ "$BUILD_RC" -ne 0 ]; then
  # A post-build staging failure still blocks the dependent install;
  # the build line above already records the build's own exit status.
  STAGED="none"
  ARCH_SHA="none"
fi

# The install leg depends on the fresh bundle: exact staged paths in,
# never defaults. A bundle failure marks it BLOCKED (a miss overall)
# while independent host drivers below still produce evidence.
echo "--- host install test: test-release-install.sh"
INSTALL_LOG="$EVIDENCE_DIR/test-release-install.sh.log"
if [ "$BUILD_RC" -eq 0 ]; then
  TREE_ABS="$PWD/$TREE"
  INSTALL_CMD="HASKOKI_REQUIRE_EXPLICIT_ARGS=1 timeout -s KILL 900 bash scripts/test-release-install.sh $TREE_ABS $INSTALL_IMAGE $STAGED"
  HASKOKI_REQUIRE_EXPLICIT_ARGS=1 \
    timeout -s KILL 900 bash scripts/test-release-install.sh \
    "$TREE_ABS" "$INSTALL_IMAGE" "$STAGED" >"$INSTALL_LOG" 2>&1
  record "test-release-install.sh" "$?" "$INSTALL_LOG" "$INSTALL_CMD"
else
  INSTALL_CMD="bash scripts/test-release-install.sh <blocked: no fresh bundle>"
  echo "install blocked: bundle build/staging failed (see make-release.sh.log and stage-archive.log)" >"$INSTALL_LOG"
  record_blocked "test-release-install.sh" "$INSTALL_LOG" "$INSTALL_CMD" \
    "bundle build failed"
fi

for h in $HOST_DRIVERS; do
  if [ "$h" = "test-release-install.sh" ]; then
    continue
  fi
  case "$h" in
    test-demo-image.sh)
      echo "--- host demo-image driver: test-demo-image.sh (build + contracts/full/compare)"
      run_demo_image_phases "$EVIDENCE_DIR"
      record "test-demo-image.sh" "$DEMO_RC" "$DEMO_LOG" "$DEMO_CMD" "phaselogs='$DEMO_LOGSUMS'"
      ;;
    *)
      echo "--- host driver: $h"
      HOST_CMD="timeout -s KILL $DRIVER_TIMEOUT bash scripts/$h"
      timeout -s KILL $DRIVER_TIMEOUT bash "scripts/$h" >"$EVIDENCE_DIR/$h.log" 2>&1
      record "$h" "$?" "$EVIDENCE_DIR/$h.log" "$HOST_CMD"
      ;;
  esac
done

# Nested children run only inside their parent (never standalone here);
# informational lines, outside the pass/miss counts.
for n in $NESTED_DRIVERS; do
  NAME=${n%%:*}
  PARENT=${n#*:}
  RESULTS="$RESULTS$NAME NESTED parent=$PARENT (evidence inside parent log)
"
done

{
  echo "release evidence manifest"
  echo "stamp: $STAMP (utc)"
  echo "rev: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "image: $IMAGE"
  echo "image id: $IMAGE_ID"
  echo "install image: $INSTALL_IMAGE"
  echo "proxy dir: ${HASKOKI_PROXY_DIR:-<unset>}"
  echo "bundle tree: $TREE"
  echo "archive: $STAGED"
  echo "archive sha256: $ARCH_SHA"
  echo "pass: $PASS miss: $MISS blocked: $BLOCKED"
  printf '%s' "$RESULTS"
} >"$EVIDENCE_DIR/MANIFEST.txt"
cat "$EVIDENCE_DIR/MANIFEST.txt"

if [ "$MISS" -ne 0 ]; then
  fail "$MISS of $((PASS + MISS)) evidence steps missed"
fi
echo "PASS: release-evidence.sh ($PASS/$((PASS + MISS)) steps passing)"
