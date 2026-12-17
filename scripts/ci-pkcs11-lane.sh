#!/bin/sh
# scripts/ci-pkcs11-lane.sh -- pkcs11-check conformance lane (fast, kat or fuzz).
#
# Runs the external pkcs11-check consumer against a release artifact:
# `doctor` first (hard gate: the module must load, seat one token,
# and advertise the mechanism catalog), then `test` with the lane
# markers. Test findings (exit 1) are REPORTED, not gating: this
# module is a demonstrator whose honest refusals the oracle records
# as findings. Exit >= 2 (setup/usage error) fails the lane.
#
# Lanes:
#   fast  offline markers, no vector data:
#         'not (wycheproof or acvp or cctv or stress or fuzz or slow)'
#   kat   full markers over fetched vector data: 'not (stress or fuzz)'
#         (requires PKCS11_CHECK_DATA_DIR with wycheproof/acvp/cctv/
#         x509-limbo content; see `pkcs11-check fetch-data all`)
#   fuzz  fuzz markers only, no vector data: 'fuzz and not stress'
#
# Usage:
#   scripts/ci-pkcs11-lane.sh fast <artifact-dir> [results.json]
#   scripts/ci-pkcs11-lane.sh kat <artifact-dir> [results.json]
#   scripts/ci-pkcs11-lane.sh fuzz <artifact-dir> [results.json]
#
# Env:
#   PKCS11_CHECK          pkcs11-check entry point, words allowed
#                         (default: pkcs11-check). Ignored for launching
#                         when PKCS11_CHECK_DIR is set (noted on stdout).
#   PKCS11_CHECK_DIR      checker checkout dir for gated runs: the lane
#                         launches "uv run --project DIR pkcs11-check" and
#                         records DIR's HEAD (must be clean) at
#                         provenance.framework.commit in the results.
#                         Unset (ad-hoc runs): no envelope is written and
#                         the baseline gate will refuse the results.
#   HASKOKI_CONFIG        backend config (default: scripts/ci-backend.toml)
#   PKCS11_CHECK_DATA_DIR vector data root (kat lane requires content;
#                         fast/fuzz default to an explicit empty dir
#                         when unset, so ambient vector data cannot
#                         change a no-data run)
#   PKCS11_CHECK_PIN      user PIN (default 1234, the demo token PIN)
#   PKCS11_CHECK_SO_PIN   SO PIN (default 5678, the demo token PIN)
#   PKCS11_CHECK_EXTRA_ARGS extra `test` args (word-split)
#   HASKOKI_LANE_HERMETIC 1: hermetic lane (closed env, wrapper-owned
#                         uv provisioning, provenance; see header note)
#   HASKOKI_LANE_CONTAINER 1 (with hermetic): run inside ubuntu:26.04
#   HASKOKI_UV_BIN        uv binary (default: uv, resolved ONCE to an
#                         absolute path; that exact path is version-
#                         asserted AND executed for every phase)
#   HASKOKI_STEP_FINGERPRINT  no-docker CI lane: the workflow step's
#                         pristine image-fingerprint.txt (default
#                         <work>/image-fingerprint.txt; the workflow
#                         writes it OUTSIDE the checkout, which wipes
#                         the workspace)
#   HASKOKI_LANE_KEEP_RUNROOT 1: keep the per-run scratch dirs
#                         (diagnostics; default: removed on exit)
#   HASKOKI_CHECKER_PIN   expected checker HEAD (default: run-request
#                         pin, else self-attested HEAD)
#   HASKOKI_DOCKER_BIN    docker binary (default: docker)
#
# Exit status: 0 on doctor-pass + test exit 0/1; 1 otherwise.
set -u

# Cleanup scoping: the EXIT trap below must remove only what this
# run created. An inherited EMPTY_DATA_DIR (var-set path callers
# create nothing) must never be removed, so both the cleanup path
# and its arming flag start empty; the flag is set only after this
# run's own mktemp succeeds.
EMPTY_DATA_DIR=""
EMPTY_DATA_DIR_ARMED=""

HERE=$(dirname "$0")
PKG="$HERE/.."
cd "$PKG" || exit 1

fail() {
  echo "FAIL: $1"
  exit 1
}

# Task 2f hermetic lane (HASKOKI_LANE_HERMETIC=1): closed per-phase
# env, wrapper-owned uv provisioning (pinned 0.12.23), optional
# containerization (HASKOKI_LANE_CONTAINER=1), provenance + image
# fingerprint per run. Call signature UNCHANGED; the legacy path
# below keeps its launch behavior when the flag is unset, but first
# owns its destinations (stale results, `lane:` provenance, image
# fingerprint) so a refusal can never leave a previous run's.
# UV_VER/UV_SHA mirror ci.yml (checked by TestUvCache).
UV_VER=0.12.23
UV_SHA=9167d72b3319674b6303c4cbe071854bba13ebdf3d76b1a7cbdc175471fb66d6
HERMETIC_IMAGE=ubuntu:26.04
HERMETIC_PATH=/usr/bin:/bin

lane_marker() {
  case "$1" in
    fast) printf '%s' 'not (wycheproof or acvp or cctv or stress or fuzz or slow)' ;;
    kat) printf '%s' 'not (stress or fuzz)' ;;
    fuzz) printf '%s' 'fuzz and not stress' ;;
  esac
}

lane_refuse() {
  echo "FAIL: lane refused: $1"
  exit 1
}

_HH_CID=""
_H_STAGE=""
_H_RUNROOT=""
_hh_cleanup() {
  if [ -n "$_HH_CID" ] && [ -n "${_H_DOCKER:-}" ]; then
    $_H_DOCKER rm "$_HH_CID" >/dev/null 2>&1 || true
  fi
  if [ -n "$_H_STAGE" ]; then
    rm -f "$_H_STAGE"
  fi
  # Per-run scratch (home/cwd/data/uv-fetch): removed on EVERY exit
  # path (refusals included) so reruns neither accumulate residue nor
  # inherit a previous run's HOME. Diagnostics may keep it.
  if [ -n "$_H_RUNROOT" ] && [ "${HASKOKI_LANE_KEEP_RUNROOT:-0}" != "1" ]; then
    rm -rf "$_H_RUNROOT"
  fi
}

hermetic_inner_prologue() {
  # Inner-container setup (mirrors the CI Base-packages step):
  # userland + pinned uv. Runs INSIDE the lane container only.
  # Fingerprint FIRST (frozen provisioning point): the pristine
  # observation, BEFORE setup mutates /var/lib/dpkg/status (apt
  # install changes it: grounded pristine 5bf05307... vs post-apt
  # 7f98d133...). The main flow moves this file into place below
  # and never re-collects.
  sha256sum /etc/os-release /usr/lib/x86_64-linux-gnu/libc.so.6 \
    /var/lib/dpkg/status >/tmp/hsk-fp-early.txt \
    || fail "inner setup failed: pristine fingerprint"
  chmod 0644 /tmp/hsk-fp-early.txt
  export DEBIAN_FRONTEND=noninteractive
  apt-get update || fail "inner setup failed: apt-get update"
  # The package list EQUALS the CI Base-packages step (the real
  # bundle needs libgmp10/libffi8/libnuma1 to dlopen: doctor fails
  # without them; asserted by test_inner_prologue_packages_match_ci).
  apt-get install -y --no-install-recommends ca-certificates curl git python3 libgmp10 libffi8 libnuma1 \
    || fail "inner setup failed: apt-get install"
  rm -rf /tmp/uv-x86_64-unknown-linux-gnu /tmp/uv.tgz
  curl -fsSL "https://github.com/astral-sh/uv/releases/download/${UV_VER}/uv-x86_64-unknown-linux-gnu.tar.gz" \
    -o /tmp/uv.tgz || fail "inner setup failed: uv download"
  printf '%s  /tmp/uv.tgz\n' "$UV_SHA" | sha256sum -c - \
    || fail "inner setup failed: uv sha"
  tar -xzf /tmp/uv.tgz -C /tmp || fail "inner setup failed: uv unpack"
  install -m 0755 /tmp/uv-x86_64-unknown-linux-gnu/uv /usr/local/bin/uv \
    || fail "inner setup failed: uv install"
}

hermetic_observe() {
  # Set _HO_DIGEST to the tag's current Id (D_pre), refusing when
  # uninspectable. Callers read the variable: a refusal raised inside
  # $(...) would only leave the subshell and be lost.
  _ho_image=$1
  _HO_DIGEST=""
  _ho_d_pre=$($_H_DOCKER inspect --format '{{.Id}}' "$_ho_image" 2>/dev/null) \
    || lane_refuse "lane image missing: $_ho_image"
  [ -n "$_ho_d_pre" ] || lane_refuse "lane image missing: $_ho_image"
  _HO_DIGEST="$_ho_d_pre"
}

# Remove every artifact this lane run publishes (or whose presence a
# later receipt would read as THIS run's evidence) BEFORE the first
# refusal can happen, in every evidence location: a refused or failed
# rerun in a reused dir must never leave a previous run's provenance,
# fingerprint or results behind (the W5 stale-reuse class).
# $1 = also remove the image fingerprint (modes that write one); a
# file that IS the workflow step's source fingerprint is kept.
lane_clear_stale() {
  _lcs_fp=$1
  for _lcs_dir in "$_H_OUTDIR" "${HASKOKI_EVIDENCE_DIR:-}"; do
    [ -n "$_lcs_dir" ] || continue
    rm -f "$_lcs_dir/lane-provenance-$LANE.json"
    if [ "$_lcs_fp" = "1" ]; then
      if [ -n "${_H_STEP_FP:-}" ] && [ "$_lcs_dir/image-fingerprint.txt" -ef "$_H_STEP_FP" ]; then
        continue
      fi
      rm -f "$_lcs_dir/image-fingerprint.txt"
    fi
  done
  rm -f "$_H_OUT"
}

hermetic_create_assert_start() {
  # $1=D_pre, $@[2..]=docker-create argv. Create -> inspect (D_run)
  # -> assert == D_pre -> start -a -> rm. Sets _HH_DIGEST=D_pre,
  # returns the start exit code. CID removal is trap-armed.
  _hc_pre=$1; shift
  _HH_CID=$($_H_DOCKER create "$@") || lane_refuse "lane create failed"
  [ -n "$_HH_CID" ] || lane_refuse "lane create failed"
  _hc_run=$($_H_DOCKER inspect --format '{{.Image}}' "$_HH_CID" 2>/dev/null) \
    || { $_H_DOCKER rm "$_HH_CID" >/dev/null 2>&1 || true; _HH_CID=""; lane_refuse "lane inspect failed"; }
  if [ "$_hc_pre" != "$_hc_run" ]; then
    $_H_DOCKER rm "$_HH_CID" >/dev/null 2>&1 || true
    _HH_CID=""
    lane_refuse "image digest mismatch (tag moved between observe and launch)"
  fi
  $_H_DOCKER start -a "$_HH_CID"
  _hc_rc=$?
  $_H_DOCKER rm "$_HH_CID" >/dev/null 2>&1 || true
  _HH_CID=""
  _HH_DIGEST="$_hc_pre"
  return $_hc_rc
}

hermetic_phase_run() {
  # Run "$@" in the closed phase env (EXACTLY the 12 vars) with CWD
  # at the fresh phase dir.
  (cd "$_H_CWD" && env -i \
    "PKCS11_CHECK_DIR=$_H_CHECKER" \
    "HASKOKI_CONFIG=$_H_CFG" \
    "PATH=$HERMETIC_PATH" \
    "HOME=$_H_HOME" \
    "PKCS11_CHECK_DATA_DIR=$_H_DATA_EFF" \
    "PKCS11_CHECK_COUNTERS_FLUSH_K=100" \
    "LANG=C.UTF-8" \
    "LC_ALL=C.UTF-8" \
    "UV_PYTHON_DOWNLOADS=never" \
    "UV_NO_CONFIG=1" \
    "UV_CACHE_DIR=$_H_CACHE" \
    "UV_PYTHON=$_H_INTERP" \
    "$@")
}

hermetic_provenance() {
  # Write lane-provenance-<lane>.json beside OUT from validated vars.
  _H_PROV="$_H_OUTDIR/lane-provenance-$LANE.json"
  if [ -n "$_H_FP" ]; then
    _H_FP_SHA=$(sha256sum "$_H_FP" | cut -d' ' -f1) \
      || lane_refuse "fingerprint unreadable"
  else
    _H_FP_SHA="none"
  fi
  _H_LOCK_SHA=$(sha256sum "$_H_CHECKER/uv.lock" | cut -d' ' -f1) \
    || lane_refuse "lockfile unreadable"
  _H_CFG_SHA=$(sha256sum "$_H_CFG" | cut -d' ' -f1) \
    || lane_refuse "config unreadable"
  _H_VENV="$_H_CHECKER/.venv"
  LANE="$_H_LANE" REV="$_H_REV" PIN="$_H_PIN" UVV="$UV_VER" \
    LOCKH="$_H_LOCK_SHA" INTERP="$_H_INTERP" INTERPV="$_H_INTERPV" \
    IMGL="$_H_IMG" MOUNTS="$_H_MOUNTS" DATAE="$_H_DATA_EFF" \
    FPS="$_H_FP_SHA" OUTP="$_H_PROV" CFGS="$_H_CFG_SHA" \
    CHECKER="$_H_CHECKER" HEAD="$_H_HEAD" PINSRC="$_H_PIN_SRC" \
    CFG="$_H_CFG" CACHE="$_H_CACHE" HOMEF="$_H_HOME" \
    CWDF="$_H_CWD" VENV="$_H_VENV" DATAC="$_H_DATA_CALLER" \
    FLUSHC="$_H_FLUSH_CALLER" EXTRA="$_H_EXTRA_STATE" \
    UVB="$_H_UV" MODE="$_H_MODE" VRES="$_H_VRES" VVER="$_H_VVER" VSKIP="$_H_VSKIP" \
    python3 - <<'PYEOF' || lane_refuse "provenance unwritable"
import hashlib, json, os
e = os.environ
closed = {
    "PKCS11_CHECK_DIR": e["CHECKER"], "HASKOKI_CONFIG": e["CFG"],
    "PATH": "/usr/bin:/bin", "HOME": e["HOMEF"],
    "PKCS11_CHECK_DATA_DIR": e["DATAE"],
    "PKCS11_CHECK_COUNTERS_FLUSH_K": "100",
    "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
    "UV_PYTHON_DOWNLOADS": "never", "UV_NO_CONFIG": "1",
    "UV_CACHE_DIR": e["CACHE"], "UV_PYTHON": e["INTERP"]}
env_id = hashlib.sha256(
    ("".join("%s=%s\n" % (k, closed[k]) for k in sorted(closed))
     ).encode()).hexdigest()
doc = {
    "lane": e["LANE"], "rev": e["REV"], "pin": e["PIN"],
    "uv": e["UVV"], "lock": e["LOCKH"], "env": env_id,
    "interp": e["INTERP"], "interpver": e["INTERPV"],
    "img_local": e["IMGL"], "img_ci": "pending",
    "mounts": e["MOUNTS"], "data": e["DATAE"], "args": e["EXTRA"],
    "fp": e["FPS"], "mode": e["MODE"],
    "ctrl": {"checker_dir": e["CHECKER"], "checker_pin": e["PIN"],
             "pin_source": e["PINSRC"], "config": e["CFG"],
             "cache_dir": e["CACHE"],
             "pins": {"pin": "1234", "so_pin": "5678"},
             "extra_args": e["EXTRA"],
             "data_dir_caller": e["DATAC"],
             "flush_k_caller": e["FLUSHC"], "lane": e["LANE"],
             "uv_bin": e["UVB"]},
    "eff": {"checker_dir": e["CHECKER"], "checker_head": e["HEAD"],
            "checker_clean": True, "config": e["CFG"],
            "config_digest": e["CFGS"], "cache_dir": e["CACHE"],
            "home": e["HOMEF"], "cwd": e["CWDF"],
            "data_dir": e["DATAE"],
            "pins": {"pin": "1234", "so_pin": "5678"},
            "extra_args": e["EXTRA"], "interp": e["INTERP"],
            "interpver": e["INTERPV"], "uv": e["UVV"],
            "lock": e["LOCKH"], "mounts": e["MOUNTS"],
            "img_local": e["IMGL"], "venv": e["VENV"], "env": closed,
            "uv_added": {
                "VIRTUAL_ENV": e["VENV"],
                "PATH": "%s/bin:/usr/bin:/bin" % e["VENV"],
                "UV": e["UVB"], "UV_RUN_RECURSION_DEPTH": "1"}},
    "verifier": {"result": e["VRES"], "verified": int(e["VVER"]),
                 "skipped": int(e["VSKIP"])}}
with open(e["OUTP"], "w", encoding="utf-8") as handle:
    json.dump(doc, handle, indent=1, sort_keys=True)
    handle.write("\n")
PYEOF
  echo "provenance: $_H_PROV"
}

hermetic_main() {
  [ $# -eq 2 ] || [ $# -eq 3 ] \
    || fail "usage: ci-pkcs11-lane.sh fast|kat|fuzz <artifact-dir> [results.json]"
  _H_LANE="$1"; _H_ART_IN="$2"; _H_OUT_IN="${3:-pkcs11-$1-results.json}"
  [ "$_H_LANE" = "fast" ] || [ "$_H_LANE" = "kat" ] || [ "$_H_LANE" = "fuzz" ] \
    || fail "lane must be fast, kat or fuzz"
  LANE="$_H_LANE"
  _H_INNER="${HASKOKI_LANE_INNER:-0}"
  trap '_hh_cleanup' EXIT
  trap '_hh_cleanup; exit 130' INT
  trap '_hh_cleanup; exit 143' TERM
  if [ "$_H_INNER" = "1" ] && [ "${HASKOKI_LANE_STAGE:-1}" = "1" ]; then
    # Stage 1 (root): provision the container userland + pinned uv,
    # then DROP to the invoking user's uid:gid for the lane itself,
    # so everything the lane writes into the bind mounts is owned by
    # the invoker (no root-owned residue the invoker cannot remove).
    hermetic_inner_prologue
    if [ "$(id -u)" = "0" ] && [ -n "${HASKOKI_LANE_UID:-}" ] \
      && [ "${HASKOKI_LANE_UID}" != "0" ]; then
      exec setpriv "--reuid=$HASKOKI_LANE_UID" \
        "--regid=${HASKOKI_LANE_GID:-$HASKOKI_LANE_UID}" --clear-groups \
        env HOME=/tmp HASKOKI_LANE_STAGE=2 bash "$0" "$@" \
        || fail "inner privilege drop failed"
    fi
  fi
  _H_WORK=$(pwd -P) || fail "cannot resolve work dir"
  case "$_H_ART_IN" in
    /*) _H_ART="$_H_ART_IN" ;;
    *) _H_ART="$_H_WORK/$_H_ART_IN" ;;
  esac
  case "$_H_OUT_IN" in
    /*) _H_OUT="$_H_OUT_IN" ;;
    *) _H_OUT="$_H_WORK/$_H_OUT_IN" ;;
  esac
  _H_OUTDIR=$(dirname "$_H_OUT")
  _H_DOCKER="${HASKOKI_DOCKER_BIN:-docker}"
  # Execution mode (decided BEFORE any refusal so stale artifacts are
  # cleared first): container-inner | container (outer, containerize)
  # | ci-host (no docker daemon: the CI job IS the container) | host
  # (docker around but NOT containerized: records no image identity).
  _H_NODOCKER=0
  if [ "$_H_INNER" = "1" ]; then
    _H_MODE="container-inner"
  elif [ "${HASKOKI_LANE_CONTAINER:-0}" = "1" ]; then
    _H_MODE="container"
  elif ! command -v "$_H_DOCKER" >/dev/null 2>&1; then
    _H_MODE="ci-host"
    _H_NODOCKER=1
  else
    _H_MODE="host"
  fi
  _H_STEP_FP=""
  if [ "$_H_MODE" = "ci-host" ]; then
    _H_STEP_FP="${HASKOKI_STEP_FINGERPRINT:-$_H_WORK/image-fingerprint.txt}"
  fi
  lane_clear_stale 1
  _H_SO="$_H_ART/lib/libhaskoki.so"
  [ -f "$_H_SO" ] || fail "artifact module missing: $_H_SO (run: scripts/make-release.sh)"
  # Entry checks (pure shell): extra args, DATA_DIR at entry, PINs.
  _H_EXTRA_STATE="empty"
  if [ -n "${PKCS11_CHECK_EXTRA_ARGS:-}" ]; then
    if [ "$_H_LANE" = "kat" ]; then
      _H_EXTRA_STATE="sha256:$(printf '%s' "$PKCS11_CHECK_EXTRA_ARGS" \
        | sha256sum | cut -d' ' -f1)"
    else
      lane_refuse "extra-args non-empty (only the kat lane takes shard args)"
    fi
  fi
  if [ "$_H_LANE" = "fast" ]; then
    if [ -n "${PKCS11_CHECK_DATA_DIR+set}" ]; then
      lane_refuse "data-dir set at entry (fast takes unset->mktemp only)"
    fi
    _H_DATA_CALLER="unset"
  elif [ "$_H_LANE" = "fuzz" ]; then
    if [ -n "${PKCS11_CHECK_DATA_DIR+set}" ]; then
      _H_DATA_CALLER="set"
    else
      _H_DATA_CALLER="unset"
    fi
  else
    [ -n "${PKCS11_CHECK_DATA_DIR:-}" ] \
      || lane_refuse "kat lane needs PKCS11_CHECK_DATA_DIR"
    _H_DATA_CALLER="set"
  fi
  if [ "${PKCS11_CHECK_PIN:-1234}" != "1234" ] \
    || [ "${PKCS11_CHECK_SO_PIN:-5678}" != "5678" ]; then
    lane_refuse "pin deviation (provisioning-time defaults only)"
  fi
  _H_FLUSH_CALLER="${PKCS11_CHECK_COUNTERS_FLUSH_K:-unset}"
  # The controller-layer observation was made by the OUTER lane: the
  # inner (which cannot see the caller's environment) carries it.
  if [ "$_H_INNER" = "1" ] && [ -n "${HASKOKI_LANE_OUTER_FLUSH:-}" ]; then
    _H_FLUSH_CALLER="$HASKOKI_LANE_OUTER_FLUSH"
  fi
  # Tools: uv (resolved ONCE to an absolute path, that exact path
  # version-asserted and later executed -- the closed phase PATH
  # would otherwise resolve a DIFFERENT `uv`), docker, cache, config,
  # checker. The OUTER of a containerized lane never runs uv (the
  # inner provisions + asserts the pinned binary), so it needs none.
  if [ "$_H_MODE" = "container" ]; then
    _H_UV="${HASKOKI_UV_BIN:-uv}"
  else
    _H_UV_IN="${HASKOKI_UV_BIN:-uv}"
    case "$_H_UV_IN" in
      */*) _H_UV="$_H_UV_IN" ;;
      *) _H_UV=$(command -v "$_H_UV_IN" 2>/dev/null) \
           || lane_refuse "uv unavailable: $_H_UV_IN" ;;
    esac
    case "$_H_UV" in
      /*) ;;
      *) _H_UV="$_H_WORK/$_H_UV" ;;
    esac
    _H_UV_VER_OUT=$("$_H_UV" --version 2>/dev/null) \
      || lane_refuse "uv unavailable: $_H_UV"
    _H_UV_VER_TOK=$(printf '%s' "$_H_UV_VER_OUT" | cut -d' ' -f2)
    [ "$_H_UV_VER_TOK" = "$UV_VER" ] \
      || lane_refuse "uv version mismatch (want $UV_VER, got $_H_UV_VER_TOK)"
  fi
  [ -n "${UV_CACHE_DIR:-}" ] || lane_refuse "uv-cache unset"
  case "$UV_CACHE_DIR" in
    /*) _H_CACHE="$UV_CACHE_DIR" ;;
    *) _H_CACHE="$_H_WORK/$UV_CACHE_DIR" ;;
  esac
  # A cold cache is honest (the CI job has none yet): provision it
  # here so the controlled sync never meets a missing dir.
  mkdir -p "$_H_CACHE" 2>/dev/null || true
  [ -d "$_H_CACHE" ] || lane_refuse "uv-cache uncreatable: $_H_CACHE"
  if [ "$_H_MODE" = "container" ] \
    && ! command -v "$_H_DOCKER" >/dev/null 2>&1; then
    lane_refuse "no-docker (containerize needs docker)"
  fi
  _H_CFG="${HASKOKI_CONFIG:-$_H_WORK/scripts/ci-backend.toml}"
  case "$_H_CFG" in
    /*) ;;
    *) _H_CFG="$_H_WORK/$_H_CFG" ;;
  esac
  [ -f "$_H_CFG" ] || lane_refuse "config missing: $_H_CFG"
  [ -f "$_H_WORK/scripts/ci-backend.toml" ] \
    || lane_refuse "tracked config missing: $_H_WORK/scripts/ci-backend.toml"
  _H_CFG_SUM=$(sha256sum "$_H_CFG" | cut -d' ' -f1)
  _H_TRACK_SUM=$(sha256sum "$_H_WORK/scripts/ci-backend.toml" | cut -d' ' -f1)
  [ -n "$_H_CFG_SUM" ] && [ "$_H_CFG_SUM" = "$_H_TRACK_SUM" ] \
    || lane_refuse "hsk-config drift ($_H_CFG differs from the tracked file)"
  _H_CHECKER="${PKCS11_CHECK_DIR:-}"
  [ -n "$_H_CHECKER" ] || lane_refuse "checker dir unset"
  case "$_H_CHECKER" in
    /*) ;;
    *) _H_CHECKER="$_H_WORK/$_H_CHECKER" ;;
  esac
  [ -d "$_H_CHECKER" ] || lane_refuse "checker dir missing: $_H_CHECKER"
  # Canonicalize ONCE (like _H_WORK, which is `pwd -P`): every later
  # prefix comparison is between physical paths, so a checkout reached
  # through a symlinked or `..` path is not a false "outside work".
  _H_CHECKER=$(cd "$_H_CHECKER" && pwd -P) \
    || lane_refuse "checker dir missing: $_H_CHECKER"
  [ -e "$_H_CHECKER/.git" ] || lane_refuse "$_H_CHECKER is not a git checkout"
  [ -f "$_H_CHECKER/pyproject.toml" ] \
    || lane_refuse "$_H_CHECKER has no pyproject.toml (not the checker root?)"
  [ -d "$_H_CHECKER/src/pkcs11_check" ] \
    || lane_refuse "$_H_CHECKER has no src/pkcs11_check (not the checker root?)"
  _H_GIT_STATUS=$(git -c safe.directory="$_H_CHECKER" -C "$_H_CHECKER" \
    status --porcelain) || lane_refuse "cannot inspect $_H_CHECKER"
  [ -z "$_H_GIT_STATUS" ] || lane_refuse "dirty checker ($_H_CHECKER)"
  _H_HEAD=$(git -c safe.directory="$_H_CHECKER" -C "$_H_CHECKER" \
    rev-parse HEAD) || lane_refuse "cannot resolve $_H_CHECKER HEAD"
  # Pin: explicit env > run-request.json > self-attested HEAD.
  _H_PIN=""; _H_PIN_SRC=""
  if [ -n "${HASKOKI_CHECKER_PIN:-}" ]; then
    _H_PIN="$HASKOKI_CHECKER_PIN"; _H_PIN_SRC="env"
  elif [ -n "${HASKOKI_EVIDENCE_DIR:-}" ] \
    && [ -f "$HASKOKI_EVIDENCE_DIR/run-request.json" ]; then
    _H_PIN=$(python3 - "$HASKOKI_EVIDENCE_DIR/run-request.json" <<'PYEOF' 2>/dev/null
import json, sys
try:
    print(json.load(open(sys.argv[1])).get("checker_pin", ""))
except (OSError, ValueError):
    print("")
PYEOF
) || _H_PIN=""
    [ -n "$_H_PIN" ] && _H_PIN_SRC="run-request"
  fi
  if [ -z "$_H_PIN" ]; then
    _H_PIN="$_H_HEAD"; _H_PIN_SRC="self"
  fi
  # Same for the pin SOURCE: the outer hands the pin down through
  # HASKOKI_CHECKER_PIN (so the inner always sees "env"); the original
  # source is controller metadata.
  if [ "$_H_INNER" = "1" ] && [ -n "${HASKOKI_LANE_OUTER_PINSRC:-}" ]; then
    _H_PIN_SRC="$HASKOKI_LANE_OUTER_PINSRC"
  fi
  [ "$_H_HEAD" = "$_H_PIN" ] \
    || lane_refuse "checker sha mismatch (HEAD $_H_HEAD != pin $_H_PIN)"
  [ -e "$_H_CHECKER/.venv" ] && lane_refuse "reused env ($_H_CHECKER/.venv exists)"
  _H_MARKER=$(lane_marker "$_H_LANE")
  echo "lane: $_H_LANE"
  echo "module: $_H_SO"
  echo "config: $_H_CFG"
  echo "marker: $_H_MARKER"
  echo "mode: hermetic ($_H_MODE)"
  # Containerize (outer only).
  if [ "$_H_INNER" != "1" ] \
    && [ "${HASKOKI_LANE_CONTAINER:-0}" = "1" ]; then
    hermetic_containerize
    exit $?
  fi
  # Fresh run dirs under the OUT dir (unique per run -- $$ is 1 in
  # every container --, removed by the exit trap).
  mkdir -p "$_H_OUTDIR" || fail "cannot create $_H_OUTDIR"
  _H_RUNROOT=$(mktemp -d "$_H_OUTDIR/lane-run-$_H_LANE-XXXXXX") \
    || fail "cannot create run root"
  mkdir -p "$_H_RUNROOT/home" "$_H_RUNROOT/cwd" \
    || fail "cannot create run dirs"
  _H_HOME="$_H_RUNROOT/home"
  _H_CWD="$_H_RUNROOT/cwd"
  if [ "$_H_LANE" = "kat" ]; then
    _H_DATA_EFF="$PKCS11_CHECK_DATA_DIR"
    [ -d "$_H_DATA_EFF/wycheproof" ] || [ -d "$_H_DATA_EFF/acvp" ] \
      || [ -d "$_H_DATA_EFF/cctv" ] || [ -d "$_H_DATA_EFF/x509-limbo" ] \
      || lane_refuse "kat lane needs fetched vectors under $_H_DATA_EFF"
  elif [ "$_H_LANE" = "fuzz" ] && [ "$_H_DATA_CALLER" = "set" ]; then
    _H_DATA_EFF="$PKCS11_CHECK_DATA_DIR"
    [ -d "$_H_DATA_EFF" ] || lane_refuse "data dir missing: $_H_DATA_EFF"
  else
    _H_DATA_EFF="$_H_RUNROOT/data"
    mkdir -p "$_H_DATA_EFF" || fail "cannot create data dir"
    echo "data dir: unset -> $_H_DATA_EFF (explicit empty)"
  fi
  # Image digest: outer handshakes, inner inherits the asserted D.
  if [ "$_H_INNER" = "1" ]; then
    [ -n "${HASKOKI_LANE_IMG_LOCAL:-}" ] \
      || lane_refuse "inner missing asserted image digest"
    [ -n "${HASKOKI_LANE_MOUNTS:-}" ] \
      || lane_refuse "inner missing mount record"
    _H_IMG="$HASKOKI_LANE_IMG_LOCAL"
    _H_MOUNTS="$HASKOKI_LANE_MOUNTS"
  else
    # ci-host / host: the lane runs HERE, not in a container this
    # wrapper created or observed: no image digest is recorded
    # (`pending`, mounts `none`); a host run claims no image identity.
    _H_IMG="pending"
    _H_MOUNTS="none"
  fi
  # Provision: select interpreter, sync, verify after every sync.
  _H_INTERP=$(env -i "PATH=$HERMETIC_PATH" "HOME=$_H_HOME" \
    "UV_CACHE_DIR=$_H_CACHE" "UV_PYTHON_DOWNLOADS=never" \
    "UV_NO_CONFIG=1" "$_H_UV" python find) \
    || lane_refuse "uv python find failed"
  case "$_H_INTERP" in
    /*) ;;
    *) lane_refuse "uv python find returned non-absolute: $_H_INTERP" ;;
  esac
  _H_INTERPV=$(env -i "PATH=$HERMETIC_PATH" "HOME=$_H_HOME" \
    "UV_CACHE_DIR=$_H_CACHE" "UV_PYTHON_DOWNLOADS=never" \
    "UV_NO_CONFIG=1" "$_H_INTERP" --version 2>&1) \
    || lane_refuse "interpreter unusable: $_H_INTERP"
  [ -n "$_H_INTERPV" ] || lane_refuse "interpreter unusable: $_H_INTERP"
  (cd "$_H_CWD" && env -i "PATH=$HERMETIC_PATH" "HOME=$_H_HOME" \
    "UV_PYTHON=$_H_INTERP" "UV_CACHE_DIR=$_H_CACHE" \
    "UV_PYTHON_DOWNLOADS=never" "UV_NO_CONFIG=1" \
    "$_H_UV" sync --project "$_H_CHECKER" --frozen --extra dev \
    --python "$_H_INTERP") || lane_refuse "uv sync failed"
  _H_FETCH="$_H_RUNROOT/uv-fetch"
  mkdir -p "$_H_FETCH" || fail "cannot create fetch dir"
  _H_VOUT=$(python3 "$_H_WORK/scripts/verify-uv-cache.py" \
    --project "$_H_CHECKER" --env "$_H_CHECKER/.venv" \
    --fetch-dir "$_H_FETCH" 2>&1) \
    || { printf '%s\n' "$_H_VOUT"; lane_refuse "cache verify failed"; }
  printf '%s\n' "$_H_VOUT"
  _H_VRES="PASS"
  _H_VVER=$(printf '%s' "$_H_VOUT" | grep -c '^ok ')
  _H_VSKIP=$(printf '%s' "$_H_VOUT" | grep -c '^skip ')
  # Doctor + test under the closed phase env.
  hermetic_phase_run "$_H_UV" run --no-sync --frozen \
    --project "$_H_CHECKER" pkcs11-check doctor --module "$_H_SO" \
    || fail "doctor failed (module must load + seat token)"
  _H_STAGE="$_H_OUT.stage.$$"
  rm -f "$_H_STAGE"
  _H_RC=0
  if [ "$_H_LANE" = "kat" ]; then
    # shellcheck disable=SC2086
    hermetic_phase_run "$_H_UV" run --no-sync --frozen \
      --project "$_H_CHECKER" pkcs11-check test --module "$_H_SO" \
      --slot 0 --isolation auto --timeout 180 --marker "$_H_MARKER" \
      --output json --output-file "$_H_STAGE" --pin 1234 \
      --so-pin 5678 ${PKCS11_CHECK_EXTRA_ARGS:-} || _H_RC=$?
  else
    hermetic_phase_run "$_H_UV" run --no-sync --frozen \
      --project "$_H_CHECKER" pkcs11-check test --module "$_H_SO" \
      --slot 0 --isolation auto --timeout 180 --marker "$_H_MARKER" \
      --output json --output-file "$_H_STAGE" --pin 1234 \
      --so-pin 5678 || _H_RC=$?
  fi
  echo "pkcs11-check exit code: $_H_RC"
  if [ "$_H_RC" -ge 2 ]; then
    rm -f "$_H_STAGE" "$_H_OUT"
    _H_STAGE=""
    fail "pkcs11-check setup error (rc=$_H_RC)"
  fi
  if [ ! -f "$_H_STAGE" ]; then
    rm -f "$_H_STAGE" "$_H_OUT"
    _H_STAGE=""
    fail "checker produced no fresh results (stale output removed)"
  fi
  CHECKER_SHA="$_H_HEAD" STAGE="$_H_STAGE" OUT="$_H_OUT" python3 - <<'PYEOF' \
    || { rm -f "$_H_STAGE" "$_H_OUT"; _H_STAGE=""; fail "cannot publish results to $_H_OUT"; }
import json, os, sys
stage, out, sha = (os.environ["STAGE"], os.environ["OUT"],
                   os.environ["CHECKER_SHA"])
try:
    with open(stage, "r", encoding="utf-8") as f:
        data = json.load(f)
    if data.get("tool") != "pkcs11-check" or data.get("kind") != "test-run":
        print("staging is not a pkcs11-check test-run report",
              file=sys.stderr)
        sys.exit(1)
    s = data.get("summary", {})
    g = s.get
    print("lane summary: %d tests - %d passed, %d failed, %d crashed, "
          "%d timeout, %d xfailed, %d skipped" % (
              g("total", 0), g("passed", 0), g("failed", 0), g("crashed", 0),
              g("timeout", 0), g("xfailed", 0), g("skipped", 0)))
    fw = data["provenance"]["framework"]
    if not isinstance(fw, dict):
        print("staging provenance.framework is not an object",
              file=sys.stderr)
        sys.exit(1)
    stamped = fw.get("commit")
    if stamped and stamped != sha:
        print("staging carries foreign checker commit %s "
              "(launched %s)" % (stamped, sha), file=sys.stderr)
        sys.exit(1)
    fw["commit"] = sha
    fw["commit_source"] = "ci-pkcs11-lane.sh PKCS11_CHECK_DIR rev-parse"
    with open(stage, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
        f.write("\n")
    os.replace(stage, out)
except (OSError, ValueError, KeyError, TypeError) as e:
    print("cannot publish results: %s" % e, file=sys.stderr)
    sys.exit(1)
PYEOF
  _H_STAGE=""
  echo "envelope: checker $_H_HEAD recorded in $_H_OUT"
  # Fingerprint: inner collects inside THE lane container; the CI
  # (no docker) lane consumes the workflow step's pristine
  # collection from inside the very container it runs in; a host
  # run (docker around, no container) has no honest image
  # observation and records none.
  _H_FP="$_H_OUTDIR/image-fingerprint.txt"
  if [ "$_H_INNER" = "1" ]; then
    [ -f /tmp/hsk-fp-early.txt ] \
      || lane_refuse "inner produced no pristine fingerprint"
    cp /tmp/hsk-fp-early.txt "$_H_FP" \
      || lane_refuse "fingerprint failed"
  elif [ "$_H_MODE" = "ci-host" ]; then
    # The workflow's fingerprint step (BEFORE Base packages) already
    # collected the pristine observation at a path the checkout
    # cannot wipe -- consume it (completeness-validated below like
    # any collection). An absent file refuses LOUDLY (never a
    # host-dependent silent fallback).
    [ -f "$_H_STEP_FP" ] || lane_refuse \
      "no step-collected image-fingerprint.txt at $_H_STEP_FP (no docker: pre-collect via the frozen sha256sum command)"
    if [ ! "$_H_STEP_FP" -ef "$_H_FP" ]; then
      cp "$_H_STEP_FP" "$_H_FP" || lane_refuse "fingerprint copy failed"
    fi
  else
    _H_FP=""
  fi
  if [ -n "$_H_FP" ]; then
    [ "$(wc -l <"$_H_FP" | tr -d ' ')" = "3" ] \
      || lane_refuse "fingerprint incomplete"
    grep -q /etc/os-release "$_H_FP" \
      && grep -q /usr/lib/x86_64-linux-gnu/libc.so.6 "$_H_FP" \
      && grep -q /var/lib/dpkg/status "$_H_FP" \
      || lane_refuse "fingerprint incomplete"
  fi
  hermetic_resolve_rev
  hermetic_provenance
  if [ "$_H_INNER" != "1" ] && [ -n "$_H_FP" ] \
    && [ -n "${HASKOKI_EVIDENCE_DIR:-}" ]; then
    _H_EVF="$HASKOKI_EVIDENCE_DIR/image-fingerprint.txt"
    if [ ! "$_H_EVF" -ef "$_H_FP" ]; then
      cp "$_H_FP" "$_H_EVF" || lane_refuse "fingerprint copy failed"
    fi
  fi
  echo "PASS: ci-pkcs11-lane.sh ($LANE; findings in $_H_OUT)"
}

hermetic_resolve_rev() {
  # Inner inherits the outer-resolved rev; outer: run-request.json >
  # work HEAD > unknown.
  if [ "$_H_INNER" = "1" ]; then
    [ -n "${HASKOKI_LANE_REV:-}" ] || lane_refuse "inner missing rev"
    _H_REV="$HASKOKI_LANE_REV"
    return 0
  fi
  _H_REV="unknown"
  if [ -n "${HASKOKI_EVIDENCE_DIR:-}" ] \
    && [ -f "$HASKOKI_EVIDENCE_DIR/run-request.json" ]; then
    _H_REV=$(python3 - "$HASKOKI_EVIDENCE_DIR/run-request.json" <<'PYEOF' 2>/dev/null
import json, sys
try:
    print(json.load(open(sys.argv[1])).get("rev", "unknown"))
except (OSError, ValueError):
    print("unknown")
PYEOF
) || _H_REV="unknown"
  fi
  if { [ "$_H_REV" = "unknown" ] || [ -z "$_H_REV" ]; } \
    && [ -e "$_H_WORK/.git" ]; then
    _H_REV=$(git -c safe.directory="$_H_WORK" -C "$_H_WORK" \
      rev-parse HEAD 2>/dev/null) || _H_REV="unknown"
  fi
  [ -n "$_H_REV" ] || _H_REV="unknown"
}

hermetic_containerize() {
  # Outer-only: re-run this lane inside ubuntu:26.04 with the frozen
  # mounts, then relay inner bytes + rc.
  [ "$_H_LANE" != "kat" ] || lane_refuse "kat lane is CI-only (not containerized)"
  case "$_H_CHECKER" in
    "$_H_WORK"/*) ;;
    *) lane_refuse "checker outside work checkout ($_H_CHECKER)" ;;
  esac
  _H_CKREL=${_H_CHECKER#"$_H_WORK"/}
  _H_BASE=$(basename "$_H_OUT")
  if [ "$_H_LANE" = "fuzz" ] && [ "$_H_DATA_CALLER" = "set" ]; then
    _H_DATA_PHYS=$(cd "$PKCS11_CHECK_DATA_DIR" 2>/dev/null && pwd -P) \
      || lane_refuse "data dir missing: $PKCS11_CHECK_DATA_DIR"
    case "$_H_DATA_PHYS" in
      "$_H_WORK"/*) ;;
      *) lane_refuse "data outside work checkout" ;;
    esac
    _H_FUZZDATA="/hsk/work/${_H_DATA_PHYS#"$_H_WORK"/}"
  else
    _H_FUZZDATA=""
  fi
  _H_OUTDIR_HOST=$(dirname "$_H_OUT")
  mkdir -p "$_H_OUTDIR_HOST" || fail "cannot create $_H_OUTDIR_HOST"
  _H_PAIRS="$_H_WORK:/hsk/work:rw,$_H_OUTDIR_HOST:/hsk/out:rw,$_H_CACHE:/hsk/cache:rw,$_H_ART:/hsk/artifact:ro,$_H_CFG:/hsk/config/ci-backend.toml:ro"
  hermetic_resolve_rev
  hermetic_observe "$HERMETIC_IMAGE"
  _H_IMG_PRE="$_HO_DIGEST"
  set -- \
    -v "$_H_WORK:/hsk/work:rw" \
    -v "$_H_OUTDIR_HOST:/hsk/out:rw" \
    -v "$_H_CACHE:/hsk/cache:rw" \
    -v "$_H_ART:/hsk/artifact:ro" \
    -v "$_H_CFG:/hsk/config/ci-backend.toml:ro" \
    -e HASKOKI_LANE_INNER=1 \
    -e HASKOKI_LANE_HERMETIC=1 \
    -e HASKOKI_LANE_CONTAINER=1 \
    -e "PKCS11_CHECK_DIR=/hsk/work/$_H_CKREL" \
    -e HASKOKI_CONFIG=/hsk/config/ci-backend.toml \
    -e UV_CACHE_DIR=/hsk/cache \
    -e "HASKOKI_CHECKER_PIN=$_H_PIN" \
    -e "HASKOKI_LANE_OUTER_PINSRC=$_H_PIN_SRC" \
    -e "HASKOKI_LANE_OUTER_FLUSH=$_H_FLUSH_CALLER" \
    -e "HASKOKI_UV_BIN=/usr/local/bin/uv" \
    -e "HASKOKI_LANE_MOUNTS=$_H_PAIRS" \
    -e "HASKOKI_LANE_IMG_LOCAL=$_H_IMG_PRE" \
    -e "HASKOKI_LANE_REV=$_H_REV" \
    -e "HASKOKI_LANE_UID=$(id -u)" \
    -e "HASKOKI_LANE_GID=$(id -g)" \
    -e "PKCS11_CHECK_PIN=${PKCS11_CHECK_PIN:-1234}" \
    -e "PKCS11_CHECK_SO_PIN=${PKCS11_CHECK_SO_PIN:-5678}"
  if [ -n "$_H_FUZZDATA" ]; then
    set -- "$@" -e "PKCS11_CHECK_DATA_DIR=$_H_FUZZDATA"
  fi
  set -- "$@" "$HERMETIC_IMAGE" bash \
    /hsk/work/scripts/ci-pkcs11-lane.sh "$_H_LANE" /hsk/artifact \
    "/hsk/out/$_H_BASE"
  hermetic_create_assert_start "$_H_IMG_PRE" "$@"
  _hc_rc=$?
  _H_IMG="$_HH_DIGEST"
  _H_INNER_PROV="$_H_OUTDIR_HOST/lane-provenance-$_H_LANE.json"
  _H_INNER_FP="$_H_OUTDIR_HOST/image-fingerprint.txt"
  _H_INNER_OUT="$_H_OUTDIR_HOST/$_H_BASE"
  if [ "$_hc_rc" -ne 0 ]; then
    exit $_hc_rc
  fi
  [ -f "$_H_INNER_OUT" ] || lane_refuse "inner produced no results"
  [ -f "$_H_INNER_PROV" ] || lane_refuse "inner produced no provenance"
  [ -f "$_H_INNER_FP" ] || lane_refuse "inner produced no fingerprint"
  _H_PAIRS_CK="$_H_PAIRS" _H_IMG_CK="$_H_IMG" _H_PROV_CK="$_H_INNER_PROV" python3 - <<'PYEOF' \
    || lane_refuse "inner provenance mismatch"
import json, os
doc = json.load(open(os.environ["_H_PROV_CK"]))
assert doc["mounts"] == os.environ["_H_PAIRS_CK"], "mounts"
assert doc["img_local"] == os.environ["_H_IMG_CK"], "img"
PYEOF
  if [ -n "${HASKOKI_EVIDENCE_DIR:-}" ]; then
    _H_EVF="$HASKOKI_EVIDENCE_DIR/image-fingerprint.txt"
    if [ ! "$_H_EVF" -ef "$_H_INNER_FP" ]; then
      cp "$_H_INNER_FP" "$_H_EVF" || lane_refuse "fingerprint copy failed"
    fi
  fi
  return 0
}

if [ "${HASKOKI_LANE_HERMETIC:-0}" = "1" ]; then
  hermetic_main "$@"
  exit $?
fi

[ $# -ge 2 ] || fail "usage: ci-pkcs11-lane.sh fast|kat|fuzz <artifact-dir> [results.json]"
LANE="$1"
ART="$2"
OUT="${3:-pkcs11-$LANE-results.json}"

[ "$LANE" = "fast" ] || [ "$LANE" = "kat" ] || [ "$LANE" = "fuzz" ] || fail "lane must be fast, kat or fuzz"
# A non-hermetic run records no lane provenance: a previous hermetic
# run's record in a reused evidence dir must not survive to be read
# as THIS run's `lane:` row (stale-reuse class; cleared before any
# refusal below).
rm -f "$OUT" 2>/dev/null || true
for _lg_dir in "$(dirname "$OUT")" "${HASKOKI_EVIDENCE_DIR:-}"; do
  [ -n "$_lg_dir" ] || continue
  rm -f "$_lg_dir/lane-provenance-$LANE.json"
  # ... nor a previous hermetic run's image fingerprint (a legacy run
  # observed no image); the CI step's own file is never touched.
  if [ -z "${HASKOKI_STEP_FINGERPRINT:-}" ] \
    || [ ! "$_lg_dir/image-fingerprint.txt" -ef \
      "$HASKOKI_STEP_FINGERPRINT" ]; then
    rm -f "$_lg_dir/image-fingerprint.txt"
  fi
done
SO="$ART/lib/libhaskoki.so"
[ -f "$SO" ] || fail "artifact module missing: $SO (run: scripts/make-release.sh)"
CFG="${HASKOKI_CONFIG:-scripts/ci-backend.toml}"
[ -f "$CFG" ] || fail "backend config missing: $CFG"
export HASKOKI_CONFIG="$CFG"

# No LD_LIBRARY_PATH needed: the artifact module resolves its bundled
# closure from its own directory ($ORIGIN RUNPATH). Deliberately left
# unset here so the lane proves the bundle is self-resolving.

CHECKER_DIR="${PKCS11_CHECK_DIR:-}"
CHECKER_SHA=""
if [ -n "$CHECKER_DIR" ]; then
  [ -d "$CHECKER_DIR" ] || fail "PKCS11_CHECK_DIR is not a directory: $CHECKER_DIR"
  CHECKER_DIR=$(cd "$CHECKER_DIR" && pwd) || fail "cannot resolve $CHECKER_DIR"
  # A single directory binds the recorded SHA to the launched checker:
  # it must be the checker project root and git-clean, so the SHA
  # identifies repeatable content. Container-proof git invocation
  # (check-findings-ledger.py precedent: safe.directory).
  [ -e "$CHECKER_DIR/.git" ] || fail "$CHECKER_DIR is not a git checkout"
  [ -f "$CHECKER_DIR/pyproject.toml" ] || fail "$CHECKER_DIR has no pyproject.toml (not the checker root?)"
  [ -d "$CHECKER_DIR/src/pkcs11_check" ] || fail "$CHECKER_DIR has no src/pkcs11_check (not the checker root?)"
  GIT_STATUS_OUT=$(git -c safe.directory="$CHECKER_DIR" -C "$CHECKER_DIR" status --porcelain) \
    || fail "cannot inspect cleanliness of $CHECKER_DIR"
  [ -z "$GIT_STATUS_OUT" ] \
    || fail "checker checkout $CHECKER_DIR is dirty (gated runs need a clean tree)"
  CHECKER_SHA=$(git -c safe.directory="$CHECKER_DIR" -C "$CHECKER_DIR" rev-parse HEAD) \
    || fail "cannot resolve checker HEAD in $CHECKER_DIR"
  echo "checker: $CHECKER_DIR @ $CHECKER_SHA"
fi

P11="${PKCS11_CHECK:-pkcs11-check}"
if [ -n "$CHECKER_DIR" ]; then
  [ -z "${PKCS11_CHECK:-}" ] || echo "note: PKCS11_CHECK_DIR takes precedence over PKCS11_CHECK for gated runs"
fi

run_p11() {
  if [ -n "$CHECKER_DIR" ]; then
    uv run --project "$CHECKER_DIR" pkcs11-check "$@"
  else
    # Word-split entry point is the ad-hoc interface.
    # shellcheck disable=SC2086
    $P11 "$@"
  fi
}
PIN="${PKCS11_CHECK_PIN:-1234}"
SO_PIN="${PKCS11_CHECK_SO_PIN:-5678}"

echo "lane: $LANE"
echo "module: $SO"
echo "config: $CFG"

run_p11 doctor --module "$SO" || fail "doctor failed (module must load + seat token)"

if [ "$LANE" = "kat" ]; then
  DATA="${PKCS11_CHECK_DATA_DIR:-}"
  [ -n "$DATA" ] || fail "kat lane needs PKCS11_CHECK_DATA_DIR"
  [ -d "$DATA/wycheproof" ] || [ -d "$DATA/acvp" ] || [ -d "$DATA/cctv" ] || [ -d "$DATA/x509-limbo" ] \
    || fail "kat lane needs fetched vectors under $DATA (run: pkcs11-check fetch-data all)"
  MARKER=$(lane_marker kat)
  export PKCS11_CHECK_DATA_DIR="$DATA"
elif [ "$LANE" = "fuzz" ]; then
  MARKER=$(lane_marker fuzz)
else
  MARKER=$(lane_marker fast)
fi
if [ "$LANE" != "kat" ] && [ -z "${PKCS11_CHECK_DATA_DIR:-}" ]; then
  # Hermetic no-data default: with the var unset the checker
  # discovers ambient vector data (its default data dir), which
  # changes fast/fuzz outcomes (extra collected tests). Point it at
  # an explicit empty dir instead. Callers that set the var (CI
  # included) take the untouched path below and are unaffected.
  # `test`-only: `doctor` above runs first, may still see ambient vector data.
  EMPTY_DATA_DIR=$(mktemp -d "${TMPDIR:-/tmp}/p11-no-data.XXXXXX") \
    || fail "cannot create empty data dir for $LANE lane"
  EMPTY_DATA_DIR_ARMED=1
  export PKCS11_CHECK_DATA_DIR="$EMPTY_DATA_DIR"
  echo "data dir: unset -> $EMPTY_DATA_DIR (explicit empty)"
fi
echo "marker: $MARKER"

RC=0
# Fresh output only: the checker writes a unique staging file, never $OUT
# directly, so a failed run cannot stamp or re-read a stale report.
STAGE="$OUT.stage.$$"
rm -f "$STAGE"
trap 'rm -f "$STAGE"; [ -n "$EMPTY_DATA_DIR_ARMED" ] && rm -rf "$EMPTY_DATA_DIR"' EXIT
# Word-split extra args are the interface.
# shellcheck disable=SC2086
run_p11 test --module "$SO" --slot 0 --isolation auto --timeout 180 \
  --marker "$MARKER" --output json --output-file "$STAGE" \
  --pin "$PIN" --so-pin "$SO_PIN" ${PKCS11_CHECK_EXTRA_ARGS:-} || RC=$?
echo "pkcs11-check exit code: $RC"
# 0 = all pass; 1 = provider findings (expected, captured fresh).
# >= 2 = setup/usage error: the run never happened, fail loudly.
if [ "$RC" -ge 2 ]; then
  rm -f "$STAGE" "$OUT"
  fail "pkcs11-check setup error (rc=$RC)"
fi
if [ ! -f "$STAGE" ]; then
  rm -f "$STAGE" "$OUT"
  fail "checker produced no fresh results (stale output removed)"
fi
CHECKER_SHA="$CHECKER_SHA" STAGE="$STAGE" OUT="$OUT" python3 - <<'PY' || { rm -f "$STAGE" "$OUT"; fail "cannot publish results to $OUT"; }
import json, os, sys
stage, out, sha = (os.environ["STAGE"], os.environ["OUT"],
                   os.environ["CHECKER_SHA"])
try:
    with open(stage, "r", encoding="utf-8") as f:
        data = json.load(f)
    if data.get("tool") != "pkcs11-check" or data.get("kind") != "test-run":
        print("staging is not a pkcs11-check test-run report",
              file=sys.stderr)
        sys.exit(1)
    s = data.get("summary", {})
    g = s.get
    print("lane summary: %d tests - %d passed, %d failed, %d crashed, "
          "%d timeout, %d xfailed, %d skipped" % (
              g("total", 0), g("passed", 0), g("failed", 0), g("crashed", 0),
              g("timeout", 0), g("xfailed", 0), g("skipped", 0)))
    if sha:
        fw = data["provenance"]["framework"]
        if not isinstance(fw, dict):
            print("staging provenance.framework is not an object",
                  file=sys.stderr)
            sys.exit(1)
        stamped = fw.get("commit")
        if stamped and stamped != sha:
            print("staging carries foreign checker commit %s "
                  "(launched %s)" % (stamped, sha), file=sys.stderr)
            sys.exit(1)
        fw["commit"] = sha
        fw["commit_source"] = "ci-pkcs11-lane.sh PKCS11_CHECK_DIR rev-parse"
    with open(stage, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
        f.write("\n")
    os.replace(stage, out)
except (OSError, ValueError, KeyError, TypeError) as e:
    print("cannot publish results: %s" % e, file=sys.stderr)
    sys.exit(1)
PY
if [ -n "$CHECKER_DIR" ]; then
  echo "envelope: checker $CHECKER_SHA recorded in $OUT"
else
  echo "note: no PKCS11_CHECK_DIR: results carry no checker SHA (the baseline gate will refuse them)"
fi
echo "PASS: ci-pkcs11-lane.sh ($LANE; findings in $OUT)"
