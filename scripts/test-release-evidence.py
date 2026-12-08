#!/usr/bin/env python3
"""Build-free fixture tests for scripts/release-evidence.sh (V1).

The real runner is copied into a temporary repo fixture with fake
docker/timeout/build commands on PATH, so no container is ever invoked.
Covers: unowned/missing/duplicate drivers, invalid nested parents and
cycles, failed bundle builds (dependent install BLOCKED, independent
drivers still produce evidence), stale archives at the old default path,
and the successful exact-path fresh-archive flow.

Run: python3 scripts/test-release-evidence.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RUNNER = REPO / "scripts" / "release-evidence.sh"
INVENTORY = REPO / "scripts" / "driver-inventory.json"
INSTALL = REPO / "scripts" / "test-release-install.sh"

VER = "9.9.9-v1"
FAKE_IMAGE = "fake-toolchain:test"
FAKE_IMAGE_ID = "sha256:" + "ab12" * 16
# A build output id that differs from what the mutable tag inspects to
# (the retag-between-build-and-freeze race): the freeze must follow this.
FAKE_RETAG_BUILD_ID = "sha256:" + "cd34" * 16
FRESH_MARKER = "fresh-bundle-v1"
STALE_BYTES = b"stale-archive-bytes"

FAKE_DOCKER = """#!/bin/sh
# Fake docker: log every invocation, emulate inspect/run/ps/rm locally.
# Never contacts a real daemon (no docker reference below by design).
echo "docker $*" >> "$FAKE_DOCKER_LOG"
_DSTATE="$FIXTURE_ROOT/docker-state"
sub="$1"; shift
case "$sub" in
  inspect)
    # Image identity (.Id) vs container state (.State.Running/.Name),
    # distinguished by the --format string.
    _fmt=""; _tgt=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --format|-f) _fmt="${2:-}"; shift 2;;
        *) _tgt="$1"; shift;;
      esac
    done
    case "$_fmt" in
      *State.Running*)
        if [ -f "$_DSTATE/$_tgt" ]; then
          echo "true"; exit 0
        fi
        echo "fake docker: No such container: $_tgt" >&2; exit 1;;
      *.Name*)
        if [ -f "$_DSTATE/$_tgt" ]; then
          echo "/$(cat "$_DSTATE/$_tgt")"; exit 0
        fi
        echo "fake docker: No such container: $_tgt" >&2; exit 1;;
    esac
    if [ "${FAKE_INSPECT_RC:-0}" -ne 0 ]; then
      echo "fake docker: injected inspect failure" >&2
      exit 1
    fi
    # FAKE_INSPECT_IDS: space-separated per-call image ids, simulating a
    # retag between calls (call N sees id N, later calls the last id).
    _ID="__FAKE_IMAGE_ID__"
    if [ -n "${FAKE_INSPECT_IDS:-}" ]; then
      mkdir -p "$_DSTATE"
      _N=$(cat "$_DSTATE/inspect-n" 2>/dev/null) || _N=""
      case "$_N" in ''|*[!0-9]*) _N=1;; esac
      _I=1
      for _CAND in $FAKE_INSPECT_IDS; do
        _ID="$_CAND"
        [ "$_I" -ge "$_N" ] && break
        _I=$((_I + 1))
      done
      echo $((_N + 1)) > "$_DSTATE/inspect-n"
    fi
    case "${FAKE_INSPECT_MODE:-valid}" in
      trailing-blank) printf '%s\\n\\n' "$_ID"; exit 0;;
      nul) printf '%s\\0\\n' "$_ID"; exit 0;;
      *) echo "$_ID"; exit 0;;
    esac
    ;;
  build)
    iidfile=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --iidfile) iidfile="${2:-}"; shift 2;;
        *) shift;;
      esac
    done
    [ -n "$iidfile" ] || { echo "fake docker: build without --iidfile" >&2; exit 99; }
    case "${FAKE_BUILD_IID_MODE:-valid}" in
      trailing-blank) printf '%s\\n\\n' "__FAKE_IMAGE_ID__" > "$iidfile";;
      nul) printf '%s\\0\\n' "__FAKE_IMAGE_ID__" > "$iidfile";;
      *) printf '%s\\n' "__FAKE_IMAGE_ID__" > "$iidfile";;
    esac
    echo "fake docker: build ok (iidfile $iidfile)"
    exit 0
    ;;
  run)
    script=""; _cidfile=""; _cname=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --env) shift; case "${1:-}" in *=*) export "$1";; esac; shift;;
        --cidfile) _cidfile="${2:-}"; shift 2;;
        --name) _cname="${2:-}"; shift 2;;
        -v|--volume)
          _VOL="${2:-}"; shift 2
          _VH="${_VOL%%:*}"
          [ -e "$_VH" ] || { echo "fake docker: missing mount host path: $_VH" >&2; exit 99; };;
        scripts/*) script="$1"; shift; break;;
        *) shift;;
      esac
    done
    # Container lifecycle: --cidfile records a fake id and a state file
    # (the name, for ps filtering); _finish_run emulates --rm by
    # deleting the state at exit unless the unit is an injected
    # survivor (FAKE_SURVIVOR_UNITS, space-separated unit keys).
    _CID=""
    if [ -n "$_cidfile" ]; then
      # Docker parity: the daemon refuses a pre-existing cidfile
      # (rc=125), so replaying a recorded command against retained
      # evidence must fail unless the command clears it first.
      if [ -e "$_cidfile" ]; then
        echo "fake docker: container ID file found, make sure the other container isn't running or delete $_cidfile" >&2
        exit 125
      fi
      mkdir -p "$_DSTATE"
      if [ -n "$script" ]; then
        _CID="fakecid-$(basename "$script")"
        [ "${1:-}" = "--negative" ] && _CID="$_CID-negative"
      else
        _CID="fakecid-prebuild"
      fi
      printf '%s' "$_CID" > "$_cidfile"
      printf '%s' "${_cname:-unnamed}" > "$_DSTATE/$_CID"
    fi
    _finish_run() {
      _FR_RC="$1"
      if [ -n "$_CID" ]; then
        case " ${FAKE_SURVIVOR_UNITS:-} " in
          *" $2 "*) ;;
          *) rm -f "$_DSTATE/$_CID";;
        esac
      fi
      exit "$_FR_RC"
    }
    if [ -z "$script" ]; then
      echo "fake docker: non-scripts run emulated (rc=${FAKE_PREBUILD_RC:-0})" >&2
      _finish_run "${FAKE_PREBUILD_RC:-0}" prebuild
    fi
    base=$(basename "$script")
    _UKEY="$base"
    [ "${1:-}" = "--negative" ] && _UKEY="$base --negative"
    case " ${FAKE_FAIL_DRIVERS:-} " in
      *" $base "*) echo "fake docker: injected failure for $base" >&2; _finish_run 3 "$_UKEY";;
    esac
    [ -f "$FIXTURE_ROOT/$script" ] || { echo "fake docker: missing $script" >&2; _finish_run 99 "$_UKEY"; }
    ( cd "$FIXTURE_ROOT" && sh "$script" "$@" )
    _RUN_RC=$?
    _finish_run "$_RUN_RC" "$_UKEY"
    ;;
  ps)
    if [ "${FAKE_PS_FAIL:-0}" = "1" ]; then
      echo "fake docker: injected ps failure" >&2; exit 1
    fi
    _PREF=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --filter) case "${2:-}" in name=*) _PREF="${2#name=}";; esac; shift 2;;
        *) shift;;
      esac
    done
    [ -d "$_DSTATE" ] || exit 0
    for _SF in "$_DSTATE"/fakecid-*; do
      [ -f "$_SF" ] || continue
      case "$(cat "$_SF")" in *"$_PREF"*) echo "${_SF##*/}";; esac
    done
    exit 0
    ;;
  rm)
    if [ "${FAKE_RM_FAIL:-0}" = "1" ]; then
      echo "fake docker: injected rm failure" >&2; exit 1
    fi
    _RRC=0
    for _RARG in "$@"; do
      case "$_RARG" in -*) continue;; esac
      if [ -f "$_DSTATE/$_RARG" ]; then
        rm -f "$_DSTATE/$_RARG"; echo "$_RARG"
      else
        echo "fake docker: No such container: $_RARG" >&2; _RRC=1
      fi
    done
    exit $_RRC
    ;;
  *)
    echo "fake docker: unsupported subcommand: $sub" >&2
    exit 99
    ;;
esac
"""

FAKE_TIMEOUT = """#!/bin/sh
# Fake timeout: drop flags + duration, exec the rest. Never sleeps.
while [ $# -gt 0 ]; do
  case "$1" in
    -s) shift; [ $# -gt 0 ] && shift;;
    -*) shift;;
    *[!0-9]*|"") break;;
    *) shift; break;;
  esac
done
[ $# -gt 0 ] || { echo "fake timeout: no command" >&2; exit 99; }
exec "$@"
"""

FAKE_MAKE_RELEASE = """#!/bin/sh
# Fake bundle builder, controlled by FAKE_MAKE_RELEASE_RC.
cd "$(dirname "$0")/.." || exit 1
VER=$(grep -m1 '^version:' haskoki.cabal | awk '{print $2}')
OUT="dist-release/haskoki-$VER"
if [ "${FAKE_MAKE_RELEASE_RC:-0}" -ne 0 ]; then
  echo "fake make-release: injected bundle failure"
  exit 1
fi
rm -rf "$OUT"
mkdir -p "$OUT/lib" || exit 1
if [ "${FAKE_SKIP_TREE:-0}" = "1" ]; then
  echo "fake make-release: bundle complete but lib missing (injected)"
  exit 0
fi
echo "${FAKE_FRESH_MARKER:-fresh}" > "$OUT/lib/libhaskoki.so"
echo "fake make-release: bundle complete: $OUT"
exit 0
"""

FAKE_INSTALL = """#!/bin/sh
# Fake install leg: records the exact args the runner passed.
{
  echo "install invoked: n=$# explicit=${HASKOKI_REQUIRE_EXPLICIT_ARGS:-unset}"
  echo "arg1=${1-}"
  echo "arg2=${2-}"
  echo "arg3=${3-}"
} >> "$FAKE_INSTALL_ARGS"
[ "${HASKOKI_REQUIRE_EXPLICIT_ARGS:-0}" = "1" ] || { echo "FAIL: runner must set HASKOKI_REQUIRE_EXPLICIT_ARGS=1"; exit 2; }
[ "$#" -eq 3 ] || { echo "FAIL: want exactly 3 explicit args, got $#"; exit 2; }
[ -f "${3-}" ] || { echo "FAIL: tarball missing: ${3-}"; exit 2; }
exit ${FAKE_INSTALL_RC:-0}
"""

STUB_DRIVER = """#!/bin/sh
# Fixture stub for release-evidence driver units (one per scripts/test-*.sh
# plus the c-abi --negative leg, which runs test-c-abi.sh --negative).
# The ONLY line carrying a driver name is the marker line: the wave join
# requires each unit log to contain its own unit name, and the mismatch
# knob below proves a swapped log fails closed.
_UNIT="$(basename "$0")${1:+ $*}"
_SAFE=$(printf '%s' "$_UNIT" | tr -c 'A-Za-z0-9' '_')
_EVD="${HASKOKI_EVIDENCE_DIR:-/none}"
_MARKERS="$_EVD/driver-wave/markers"
if [ "$_UNIT" = "${FAKE_DRIVER_MISMATCH_DRIVER:-__none__}" ]; then
  _MARKER_UNIT="test-loader.sh"
  [ "$(basename "$0")" = "test-loader.sh" ] && _MARKER_UNIT="test-client.sh"
else
  _MARKER_UNIT="$_UNIT"
fi
echo "stub driver $_MARKER_UNIT ok (args: $*)"
echo "seen-port: ${HASKOKI_PROXY_PORT:-unset}"
if [ "${HASKOKI_DRIVER_SKIP_BUILD:-0}" = "1" ]; then
  echo "build skipped by coordinator (HASKOKI_DRIVER_SKIP_BUILD=1)"
else
  echo "build ran (HASKOKI_DRIVER_SKIP_BUILD unset)"
fi
_LOG="$_EVD/$(basename "$0").log"
[ "${1:-}" = "--negative" ] && _LOG="$_EVD/test-c-abi-negative.log"
# Join-harness knobs (each exits 0 unless it is also the fail unit):
# FAKE_DRIVER_SLEEP=N sleeps N seconds while holding start/end epoch
# markers, so the overlap tests observe serial vs concurrent execution;
# FAKE_DRIVER_FAIL_DRIVER exits 3; FAKE_DRIVER_NOLOG_DRIVER deletes the
# unit log mid-run (missing log); FAKE_DRIVER_STALE_DRIVER backdates it
# one hour (ordinary prior-run evidence); FAKE_DRIVER_MISMATCH_DRIVER
# logs under a DIFFERENT unit's marker (cross-unit evidence swap);
# FAKE_DRIVER_TAMPER_PATH appends a comment marker to one
# fixture-root-relative path mid-wave (input-tamper fixture);
# FAKE_DRIVER_STRAY_HOLD spawns a sleep grandchild holding the unit log
# open past stub exit (the guard must reap it; pid in markers/stray-*).
if [ -n "${FAKE_DRIVER_STRAY_HOLD:-}" ]; then
  mkdir -p "$_MARKERS" 2>/dev/null
  sleep 60 >>"$_LOG" 2>&1 & echo $! > "$_MARKERS/stray-$_SAFE.pid"
fi
if [ -n "${FAKE_DRIVER_SLEEP:-}" ]; then
  mkdir -p "$_MARKERS" 2>/dev/null
  date +%s > "$_MARKERS/started-$_SAFE"
  sleep "$FAKE_DRIVER_SLEEP"
  date +%s > "$_MARKERS/ended-$_SAFE"
fi
if [ "$_UNIT" = "${FAKE_DRIVER_NOLOG_DRIVER:-__none__}" ]; then
  echo "stub driver deleting log" >&2
  rm -f "$_LOG"
fi
if [ "$_UNIT" = "${FAKE_DRIVER_STALE_DRIVER:-__none__}" ]; then
  echo "stub driver backdating log" >&2
  touch -d "@$(($(date +%s) - 3600))" "$_LOG"
fi
# FAKE_DRIVER_TAMPER_PATH (fixture-root-relative) appends a comment
# marker mid-wave: harmless to executed scripts, fatal to digests.
if [ -n "${FAKE_DRIVER_TAMPER_PATH:-}" ]; then
  echo "# wave-input tamper marker by $_UNIT" >> "$FIXTURE_ROOT/$FAKE_DRIVER_TAMPER_PATH" 2>/dev/null || true
fi
if [ "$_UNIT" = "${FAKE_DRIVER_FAIL_DRIVER:-__none__}" ]; then
  echo "stub driver injected failure" >&2
  exit 3
fi
exit 0
"""

# The nested onboarding stub trips a marker if the RUNNER ever executes
# it standalone. The fixture parent stub never invokes it, so any marker
# means the runner ran the nested child directly (double pipeline).
STUB_ONBOARDING = """#!/bin/sh
echo "stub driver test-demo-onboarding.sh ok (args: $*)"
touch "$FIXTURE_ROOT/onboarding-direct-run"
exit 0
"""

# Phase-aware demo-image stub: records the phase plus the freeze env the
# runner threaded (image id for test phases, build tag for the build),
# and fails the injected phase (FAKE_DEMO_FAIL_PHASE) with exit 3.
# Join-harness knobs (each exits 0 unless it is also the fail phase):
# FAKE_DEMO_NOLOG_PHASE deletes the phase log mid-run (missing log);
# FAKE_DEMO_STALE_PHASE backdates it one hour (ordinary prior-run
# evidence: older than the run start, newer than any fixed epoch);
# FAKE_DEMO_NOOUT_PHASE removes the phase out dir (log/out-dir
# mismatch); FAKE_DEMO_MISMATCH_PHASE logs under a DIFFERENT phase's
# marker (cross-phase evidence swap). FAKE_DEMO_SLEEP=N sleeps N seconds
# in test phases while holding start/end epoch markers in the out dir,
# so the overlap tests observe serial vs concurrent execution (the build
# stays fast so guard tests time out only the test phases).
# Freeze knobs: the build writes FAKE_DEMO_BUILD_ID to $OUT/image.id
# (the build's own output the freeze must read, never a tag re-inspect);
# a trailing newline in FAKE_DEMO_BUILD_ID plants a digest-plus-blank-line
# (echo adds its own newline); FAKE_DEMO_BUILD_ID_NUL=1 embeds a raw NUL
# between the digest and the newline instead (bytes the env cannot
# carry); FAKE_DEMO_NOID_PHASE=build deletes it (unresolvable image id).
# Subtree knobs: FAKE_DEMO_STRAY_HOLD spawns a sleep grandchild holding
# the phase log open past stub exit (the guard must reap it);
# FAKE_DEMO_STRAY_ESCAPE spawns one in a NEW session holding the log (a
# session escape: no guard kill can see it, only the join's open check).
# FAKE_DEMO_NESTED_TIMEOUT spawns a real nested timeout(1) subtree
# holding the log (the production driver shape: its own process group
# but the SAME session - the group guard misses it, the session guard
# must reap it); the inner timeout pid goes to $OUT/nested-timeout.pid
# and its child pid to $OUT/nested-child.pid. FAKE_DEMO_STRAY_ESCAPE=1
# fires in every phase, otherwise only in the named phase. Hold/escape
# knobs record the sleep pid in $OUT/stray.pid for the survivor asserts.
# Subrun receipts (Task 2e): full/compare phases record their two lane
# subruns in $OUT/subrun-receipts.tsv (lane rc findings log-relpath
# command, one line per lane) ahead of the fail exit, so a failed
# phase still carries lane evidence like a classification failure.
# The stub also plants the independently-checkable evidence the
# receipt cross-check reads: per-lane run dirs with findings.txt (24
# lines) + report.json, lane logs carrying their "run dir:" line
# (check-<lane>-full.log for full, compare.log for compare).
# Receipt commands carry the deterministic checker-container --name.
# Knobs:
# FAKE_DEMO_NOSUBRUN_PHASE skips the receipt;
# FAKE_DEMO_STALE_SUBRUN_PHASE backdates it one hour;
# FAKE_DEMO_SUBRUN_NOLOG_PHASE deletes a referenced lane log;
# FAKE_DEMO_SUBRUN_STALELOG_PHASE backdates a referenced lane log;
# FAKE_DEMO_SUBRUN_GARBAGE_PHASE keeps one valid line plus a malformed
# line (malformed line AND incomplete lane set);
# FAKE_DEMO_SUBRUN_TAMPER_RC_PHASE rewrites the direct line's rc to 99;
# FAKE_DEMO_SUBRUN_TAMPER_FINDINGS_PHASE rewrites its findings to 777;
# FAKE_DEMO_SUBRUN_TAMPER_CMD_PHASE replaces its command with junk;
# FAKE_DEMO_SUBRUN_SWAPLOG_PHASE points its logpath at the proxy log;
# FAKE_DEMO_SUBRUN_NORUNID_PHASE strips the direct run identity (the
# run-dir line of check-direct-full.log for full, of compare.log for
# compare).
# The stub prints the driver slot-decision line (overlapped, serial
# bit 0) for full/compare phases; the compare receipt records that
# bit. FAKE_DEMO_SUBRUN_SERIAL1_PHASE switches the decision to
# sequential with bit-1 rows; FAKE_DEMO_SUBRUN_SPLIT_SERIAL_PHASE
# flips only the proxy row to bit 1 (rows disagree for one launch);
# FAKE_DEMO_SUBRUN_WRONG_SERIAL_PHASE flips both rows to bit 1
# (rows agree, but not with the retained decision).
STUB_DEMO_IMAGE = """#!/bin/sh
_LOG="$(dirname "${HASKOKI_DEMO_TEST_OUT:-/none}")/${1-}.log"
_LOG_PHASE="${1-}"
if [ "${1-}" = "${FAKE_DEMO_MISMATCH_PHASE:-__none__}" ]; then
  _LOG_PHASE="full"
  [ "${1-}" = "full" ] && _LOG_PHASE="contracts"
fi
echo "stub driver test-demo-image.sh ok (phase=$_LOG_PHASE image=${HASKOKI_DEMO_IMAGE:-unset} out=${HASKOKI_DEMO_TEST_OUT:-unset})"
_SR_SERIAL=0
if [ "${1-}" = "full" ] || [ "${1-}" = "compare" ]; then
  _SR_SLOTS_LINE="slots: 2 (decision: ${HASKOKI_DEMO_TEST_OUT:-none}/gate-concurrency.log; subruns overlapped)"
  if [ "${1-}" = "${FAKE_DEMO_SUBRUN_SERIAL1_PHASE:-__none__}" ]; then
    _SR_SERIAL=1
    _SR_SLOTS_LINE="slots: 1 (decision: ${HASKOKI_DEMO_TEST_OUT:-none}/gate-concurrency.log; subruns sequential)"
  fi
  echo "$_SR_SLOTS_LINE"
fi
if [ "${1-}" = "build" ] && [ -n "${HASKOKI_DEMO_TEST_OUT:-}" ]; then
  echo "${FAKE_DEMO_BUILD_ID:-missing}" > "$HASKOKI_DEMO_TEST_OUT/image.id"
  if [ -n "${FAKE_DEMO_BUILD_ID_NUL:-}" ]; then
    printf '%s\\0\\n' "${FAKE_DEMO_BUILD_ID:-missing}" > "$HASKOKI_DEMO_TEST_OUT/image.id"
  fi
  if [ "${1-}" = "${FAKE_DEMO_NOID_PHASE:-__none__}" ]; then
    echo "stub driver test-demo-image.sh deleting image.id for phase $1" >&2
    rm -f "$HASKOKI_DEMO_TEST_OUT/image.id"
  fi
fi
if [ -n "${FAKE_DEMO_STRAY_HOLD:-}" ] && [ -n "${HASKOKI_DEMO_TEST_OUT:-}" ]; then
  sleep 60 >>"$_LOG" 2>&1 & echo $! > "$HASKOKI_DEMO_TEST_OUT/stray.pid"
fi
if { [ "${FAKE_DEMO_STRAY_ESCAPE:-__none__}" = "1" ] || [ "${FAKE_DEMO_STRAY_ESCAPE:-__none__}" = "${1-}" ]; } && [ -n "${HASKOKI_DEMO_TEST_OUT:-}" ]; then
  setsid sh -c 'echo $$ > "$0"; exec sleep 60' "$HASKOKI_DEMO_TEST_OUT/stray.pid" >>"$_LOG" 2>&1 &
  _ESC_N=0
  while [ ! -s "$HASKOKI_DEMO_TEST_OUT/stray.pid" ] && [ "$_ESC_N" -lt 50 ]; do
    sleep 0.1
    _ESC_N=$((_ESC_N + 1))
  done
fi
if [ -n "${FAKE_DEMO_NESTED_TIMEOUT:-}" ] && [ -n "${HASKOKI_DEMO_TEST_OUT:-}" ]; then
  timeout -s KILL 60 sh -c 'echo $$ > "$1"; exec sleep 60' _ "$HASKOKI_DEMO_TEST_OUT/nested-child.pid" >>"$_LOG" 2>&1 &
  echo $! > "$HASKOKI_DEMO_TEST_OUT/nested-timeout.pid"
  _NT_N=0
  while [ ! -s "$HASKOKI_DEMO_TEST_OUT/nested-child.pid" ] && [ "$_NT_N" -lt 50 ]; do
    sleep 0.1
    _NT_N=$((_NT_N + 1))
  done
fi
if [ -n "${FAKE_DEMO_SLEEP:-}" ] && [ "${1-}" != "build" ] && [ -n "${HASKOKI_DEMO_TEST_OUT:-}" ]; then
  date +%s > "$HASKOKI_DEMO_TEST_OUT/started-$1"
  sleep "$FAKE_DEMO_SLEEP"
  date +%s > "$HASKOKI_DEMO_TEST_OUT/ended-$1"
fi
if [ "${1-}" = "${FAKE_DEMO_NOLOG_PHASE:-__none__}" ]; then
  echo "stub driver test-demo-image.sh deleting log for phase $1" >&2
  rm -f "$_LOG"
fi
if [ "${1-}" = "${FAKE_DEMO_STALE_PHASE:-__none__}" ]; then
  echo "stub driver test-demo-image.sh backdating log for phase $1" >&2
  touch -d "@$(($(date +%s) - 3600))" "$_LOG"
fi
if [ "${1-}" = "${FAKE_DEMO_NOOUT_PHASE:-__none__}" ]; then
  echo "stub driver test-demo-image.sh removing out dir for phase $1" >&2
  rm -rf "${HASKOKI_DEMO_TEST_OUT:-/none/nonexistent}"
fi
if { [ "${1-}" = "full" ] || [ "${1-}" = "compare" ]; } && [ -n "${HASKOKI_DEMO_TEST_OUT:-}" ]; then
  if [ "${1-}" != "${FAKE_DEMO_NOSUBRUN_PHASE:-__none__}" ]; then
    _SR_OUT="$HASKOKI_DEMO_TEST_OUT"
    _SR_IMG="${HASKOKI_DEMO_IMAGE:-unset}"
    _SR_HASH=$(printf '%s' "$_SR_OUT" | sha256sum | awk '{print $1}' | cut -c1-16)
    if [ "${1-}" = "full" ]; then
      for _SR_LANE in direct proxy; do
        mkdir -p "$_SR_OUT/check-$_SR_LANE-full-stub" || exit 99
        : > "$_SR_OUT/check-$_SR_LANE-full-stub/findings.txt"
        _SR_I=1
        while [ "$_SR_I" -le 24 ]; do
          echo "failed stub::finding_${_SR_LANE}_$_SR_I" >> "$_SR_OUT/check-$_SR_LANE-full-stub/findings.txt"
          _SR_I=$((_SR_I + 1))
        done
        printf '{"command": "check", "mode": "%s", "profile": "full", "exit_code": 1, "findings_count": 24}\n' \
          "$_SR_LANE" > "$_SR_OUT/check-$_SR_LANE-full-stub/report.json"
        {
          echo "run dir: $_SR_OUT/check-$_SR_LANE-full-stub"
          echo "check summary [$_SR_LANE/full] ($_SR_OUT/check-$_SR_LANE-full-stub):"
          echo "lane log $_SR_LANE/full (stub)"
        } > "$_SR_OUT/check-$_SR_LANE-full.log"
      done
      {
        echo "direct 1 24 check-direct-full.log timeout -s KILL 7200 docker run --rm --network none --name haskoki-demo-$_SR_HASH-check-direct-full -v '$_SR_OUT:/out' '$_SR_IMG' check --mode direct --profile full"
        echo "proxy 1 24 check-proxy-full.log timeout -s KILL 7200 docker run --rm --network none --name haskoki-demo-$_SR_HASH-check-proxy-full -v '$_SR_OUT:/out' '$_SR_IMG' check --mode proxy --profile full"
      } > "$_SR_OUT/subrun-receipts.tsv"
    else
      mkdir -p "$_SR_OUT/compare-stub/direct" "$_SR_OUT/compare-stub/proxy"
      for _SR_LANE in direct proxy; do
        : > "$_SR_OUT/compare-stub/$_SR_LANE/findings.txt"
        _SR_I=1
        while [ "$_SR_I" -le 24 ]; do
          echo "failed stub::finding_${_SR_LANE}_$_SR_I" >> "$_SR_OUT/compare-stub/$_SR_LANE/findings.txt"
          _SR_I=$((_SR_I + 1))
        done
        echo "lane log $_SR_LANE (stub)" > "$_SR_OUT/compare-stub/$_SR_LANE/checker.log"
        echo "check summary [$_SR_LANE/full]" >> "$_SR_OUT/compare-stub/$_SR_LANE/checker.log"
      done
      if [ "compare" != "${FAKE_DEMO_SUBRUN_NORUNID_PHASE:-__none__}" ]; then
        {
          echo "run dir: $_SR_OUT/compare-stub"
          echo "compare-FINDINGS: 65 unexpected diff(s) + 24 shared finding(s); report: $_SR_OUT/compare-stub/report.json"
        } > "$_SR_OUT/compare.log"
      fi
      {
        echo "direct 0 24 compare-stub/direct/checker.log timeout -s KILL 7200 docker run --rm --network none --name haskoki-demo-$_SR_HASH-compare -v '$_SR_OUT:/out' -e HASKOKI_DEMO_SERIAL_SUBRUNS=$_SR_SERIAL '$_SR_IMG' compare"
        echo "proxy 0 24 compare-stub/proxy/checker.log timeout -s KILL 7200 docker run --rm --network none --name haskoki-demo-$_SR_HASH-compare -v '$_SR_OUT:/out' -e HASKOKI_DEMO_SERIAL_SUBRUNS=$_SR_SERIAL '$_SR_IMG' compare"
      } > "$_SR_OUT/subrun-receipts.tsv"
    fi
    if [ "${1-}" = "${FAKE_DEMO_SUBRUN_NOLOG_PHASE:-__none__}" ]; then
      echo "stub driver test-demo-image.sh deleting subrun log for phase $1" >&2
      if [ "${1-}" = "full" ]; then rm -f "$_SR_OUT/check-proxy-full.log";
      else rm -f "$_SR_OUT/compare-stub/proxy/checker.log"; fi
    fi
    if [ "${1-}" = "${FAKE_DEMO_SUBRUN_STALELOG_PHASE:-__none__}" ]; then
      echo "stub driver test-demo-image.sh backdating subrun log for phase $1" >&2
      if [ "${1-}" = "full" ]; then
        touch -d "@$(($(date +%s) - 3600))" "$_SR_OUT/check-proxy-full.log"
      else
        touch -d "@$(($(date +%s) - 3600))" "$_SR_OUT/compare-stub/proxy/checker.log"
      fi
    fi
    if [ "${1-}" = "${FAKE_DEMO_SUBRUN_GARBAGE_PHASE:-__none__}" ]; then
      echo "stub driver test-demo-image.sh garbling subrun receipt for phase $1" >&2
      head -n 1 "$_SR_OUT/subrun-receipts.tsv" > "$_SR_OUT/subrun-receipts.tsv.tmp"
      echo "bogus receipt line without fields" >> "$_SR_OUT/subrun-receipts.tsv.tmp"
      mv "$_SR_OUT/subrun-receipts.tsv.tmp" "$_SR_OUT/subrun-receipts.tsv"
    fi
    if [ "${1-}" = "${FAKE_DEMO_SUBRUN_TAMPER_RC_PHASE:-__none__}" ]; then
      echo "stub driver test-demo-image.sh tampering subrun rc for phase $1" >&2
      awk 'NR==1{$2=99; print} NR!=1' "$_SR_OUT/subrun-receipts.tsv" > "$_SR_OUT/subrun-receipts.tsv.tmp"
      mv "$_SR_OUT/subrun-receipts.tsv.tmp" "$_SR_OUT/subrun-receipts.tsv"
    fi
    if [ "${1-}" = "${FAKE_DEMO_SUBRUN_TAMPER_FINDINGS_PHASE:-__none__}" ]; then
      echo "stub driver test-demo-image.sh tampering subrun findings for phase $1" >&2
      awk 'NR==1{$3=777; print} NR!=1' "$_SR_OUT/subrun-receipts.tsv" > "$_SR_OUT/subrun-receipts.tsv.tmp"
      mv "$_SR_OUT/subrun-receipts.tsv.tmp" "$_SR_OUT/subrun-receipts.tsv"
    fi
    if [ "${1-}" = "${FAKE_DEMO_SUBRUN_TAMPER_CMD_PHASE:-__none__}" ]; then
      echo "stub driver test-demo-image.sh tampering subrun command for phase $1" >&2
      awk 'NR==1{print $1, $2, $3, $4, "echo pwned"} NR!=1' "$_SR_OUT/subrun-receipts.tsv" > "$_SR_OUT/subrun-receipts.tsv.tmp"
      mv "$_SR_OUT/subrun-receipts.tsv.tmp" "$_SR_OUT/subrun-receipts.tsv"
    fi
    if [ "${1-}" = "${FAKE_DEMO_SUBRUN_SWAPLOG_PHASE:-__none__}" ]; then
      echo "stub driver test-demo-image.sh swapping subrun logpath for phase $1" >&2
      if [ "${1-}" = "full" ]; then
        _SR_TO="check-proxy-full.log"
      else
        _SR_TO="compare-stub/proxy/checker.log"
      fi
      awk -v to="$_SR_TO" 'NR==1{$4=to; print} NR!=1' "$_SR_OUT/subrun-receipts.tsv" > "$_SR_OUT/subrun-receipts.tsv.tmp"
      mv "$_SR_OUT/subrun-receipts.tsv.tmp" "$_SR_OUT/subrun-receipts.tsv"
    fi
    if [ "${1-}" = "${FAKE_DEMO_SUBRUN_SPLIT_SERIAL_PHASE:-__none__}" ]; then
      echo "stub driver test-demo-image.sh splitting subrun serial bit for phase $1" >&2
      sed '2s/HASKOKI_DEMO_SERIAL_SUBRUNS=0/HASKOKI_DEMO_SERIAL_SUBRUNS=1/' "$_SR_OUT/subrun-receipts.tsv" > "$_SR_OUT/subrun-receipts.tsv.tmp"
      mv "$_SR_OUT/subrun-receipts.tsv.tmp" "$_SR_OUT/subrun-receipts.tsv"
    fi
    if [ "${1-}" = "${FAKE_DEMO_SUBRUN_WRONG_SERIAL_PHASE:-__none__}" ]; then
      echo "stub driver test-demo-image.sh rewriting subrun serial bits for phase $1" >&2
      sed 's/HASKOKI_DEMO_SERIAL_SUBRUNS=0/HASKOKI_DEMO_SERIAL_SUBRUNS=1/g' "$_SR_OUT/subrun-receipts.tsv" > "$_SR_OUT/subrun-receipts.tsv.tmp"
      mv "$_SR_OUT/subrun-receipts.tsv.tmp" "$_SR_OUT/subrun-receipts.tsv"
    fi
    if [ "${1-}" = "${FAKE_DEMO_STALE_SUBRUN_PHASE:-__none__}" ]; then
      echo "stub driver test-demo-image.sh backdating subrun receipt for phase $1" >&2
      touch -d "@$(($(date +%s) - 3600))" "$_SR_OUT/subrun-receipts.tsv"
    fi
    if [ "${1-}" = "${FAKE_DEMO_SUBRUN_NORUNID_PHASE:-__none__}" ] && [ "${1-}" = "full" ]; then
      echo "stub driver test-demo-image.sh stripping lane run id for phase $1" >&2
      grep -v '^run dir: ' "$_SR_OUT/check-direct-full.log" > "$_SR_OUT/check-direct-full.log.tmp"
      mv "$_SR_OUT/check-direct-full.log.tmp" "$_SR_OUT/check-direct-full.log"
    fi
  fi
fi
if [ "${1-}" = "${FAKE_DEMO_FAIL_PHASE:-__none__}" ]; then
  echo "stub driver test-demo-image.sh injected failure for phase $1" >&2
  exit 3
fi
exit 0
"""


class Fixture:
    """Temporary repo fixture running the real release-evidence.sh."""

    def __init__(self, test, inventory=None, stubs="inventory",
                 extra_stubs=(), drop_stubs=(), env=None,
                 plant_stale=False, use_real_timeout=False,
                 plant_tree=True):
        self.test = test
        self.tmp = Path(tempfile.mkdtemp(prefix="release-evidence-"))
        self.root = self.tmp / "repo"
        (self.root / "scripts").mkdir(parents=True)
        (self.root / "bin").mkdir(parents=True)
        (self.root / "haskoki.cabal").write_text(
            f"cabal-version: 2.4\nname: haskoki-fixture\nversion: {VER}\n")
        shutil.copy(RUNNER, self.root / "scripts" / "release-evidence.sh")
        shutil.copy(REPO / "scripts" / "gate-concurrency.sh",
                    self.root / "scripts" / "gate-concurrency.sh")
        inv = inventory if inventory is not None else json.loads(INVENTORY.read_text())
        (self.root / "scripts" / "driver-inventory.json").write_text(json.dumps(inv))
        self.inventory = inv
        (self.root / "scripts" / "make-release.sh").write_text(FAKE_MAKE_RELEASE)
        (self.root / "scripts" / "test-release-install.sh").write_text(FAKE_INSTALL)
        (self.root / "bin" / "docker").write_text(
            FAKE_DOCKER.replace("__FAKE_IMAGE_ID__", FAKE_IMAGE_ID))
        # Guard tests need a timeout that really fires; every other test
        # keeps the instant fake.
        if not use_real_timeout:
            (self.root / "bin" / "timeout").write_text(FAKE_TIMEOUT)
        for name in ("docker", "timeout"):
            if (self.root / "bin" / name).exists():
                (self.root / "bin" / name).chmod(0o755)
        if stubs == "inventory":
            names = [d["name"] for d in inv["drivers"]]
        else:
            names = list(stubs)
        names = [n for n in names if n not in drop_stubs]
        names.extend(extra_stubs)
        for name in names:
            if name == "test-release-install.sh":
                continue  # the fake above already owns this path
            if name == "test-demo-onboarding.sh":
                body = STUB_ONBOARDING
            elif name == "test-demo-image.sh":
                body = STUB_DEMO_IMAGE
            else:
                body = STUB_DRIVER
            (self.root / "scripts" / name).write_text(body)
        if plant_stale:
            tree = self.root / "dist-release"
            tree.mkdir(parents=True)
            (tree / f"haskoki-{VER}-linux-x86_64.tar.gz").write_bytes(STALE_BYTES)
        if plant_tree:
            # Minimal built tree for the coordinator pre-verify: exactly
            # one shared module, the client CLI and the lifecycle probe.
            # plant_tree=False leaves the tree unbuilt (pre-verify must
            # fail closed before any wave unit launches).
            so_dir = self.root / "dist-newstyle" / "fake-unit"
            so_dir.mkdir(parents=True)
            (so_dir / "libhaskoki-fixture.so").write_bytes(b"fake-module-bytes")
            cli_dir = self.root / "dist-newstyle" / "fake-exe" / "haskoki-client"
            cli_dir.mkdir(parents=True)
            (cli_dir / "haskoki-client").write_bytes(b"fake-client")
            probe_dir = self.root / "dist-newstyle" / "fake-test"
            probe_dir.mkdir(parents=True)
            (probe_dir / "lifecycle-probe").write_bytes(b"fake-probe")
        self.env = dict(os.environ)
        self.env.update({
            "PATH": str(self.root / "bin") + os.pathsep + os.environ.get("PATH", ""),
            "HASKOKI_EVIDENCE_DIR": str(self.root / "evidence"),
            "HASKOKI_IMAGE": FAKE_IMAGE,
            "FIXTURE_ROOT": str(self.root),
            "FAKE_DOCKER_LOG": str(self.root / "docker.log"),
            "FAKE_INSTALL_ARGS": str(self.root / "install.args"),
            "FAKE_FRESH_MARKER": FRESH_MARKER,
            # What the stub build reports as its own image id; the fake
            # tag inspect returns FAKE_IMAGE_ID, so overriding this one
            # simulates a retag between build and freeze.
            "FAKE_DEMO_BUILD_ID": FAKE_IMAGE_ID,
        })
        self.env.pop("HASKOKI_PROXY_DIR", None)
        # The runbook exports demo-image settings (e.g. a unique
        # HASKOKI_DEMO_IMAGE tag) for the real run; the fixture must not
        # inherit them, or the default-tag assertions see the caller's tag.
        # Concurrency overrides and fakes are scrubbed for the same reason:
        # an ambient HASKOKI_MAX_SLOTS would change the fan-out width.
        for name in [k for k in self.env
                     if k.startswith("HASKOKI_DEMO_") or k.startswith("HASKOKI_FAKE_")
                     or k.startswith("HASKOKI_DRIVER_")
                     or k in ("HASKOKI_MAX_SLOTS", "HASKOKI_JOBS")]:
            del self.env[name]
        if env:
            self.env.update(env)
        self.proc = None

    def run_runner(self):
        self.proc = subprocess.run(
            ["sh", "scripts/release-evidence.sh"], cwd=self.root,
            env=self.env, capture_output=True, text=True, timeout=180)
        return self.proc

    def manifest(self):
        return (self.root / "evidence" / "MANIFEST.txt").read_text()

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.fixtures = []

    def tearDown(self):
        for fix in self.fixtures:
            fix.cleanup()

    def make(self, **kwargs):
        fix = Fixture(self, **kwargs)
        self.fixtures.append(fix)
        return fix

    def real_inventory(self):
        return json.loads(INVENTORY.read_text())

    def without_driver(self, name):
        inv = self.real_inventory()
        inv["drivers"] = [d for d in inv["drivers"] if d["name"] != name]
        return inv

    # Inventory validation: the unclassified-onboarding shape that broke
    # the old inline-list runner must still fail the manifest loudly.
    def test_unowned_onboarding_driver_fails(self):
        # The stub stays on disk while the inventory drops it: the exact
        # unclassified-onboarding shape that broke the old runner.
        fix = self.make(inventory=self.without_driver("test-demo-onboarding.sh"),
                        extra_stubs=("test-demo-onboarding.sh",))
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-onboarding.sh", proc.stdout + proc.stderr)

    def test_missing_inventory_file_fails(self):
        inv = self.real_inventory()
        inv["drivers"].append({"name": "test-ghost.sh", "role": "container", "parent": None})
        fix = self.make(inventory=inv, drop_stubs=("test-ghost.sh",))
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-ghost.sh", proc.stdout + proc.stderr)

    def test_duplicate_driver_fails(self):
        inv = self.real_inventory()
        dup = dict(inv["drivers"][-1])
        inv["drivers"].append(dup)
        fix = self.make(inventory=inv)
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("duplicate", (proc.stdout + proc.stderr).lower())

    def test_invalid_nested_parent_fails(self):
        inv = self.real_inventory()
        for d in inv["drivers"]:
            if d["role"] == "nested":
                d["parent"] = "test-ghost.sh"
        fix = self.make(inventory=inv)
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-ghost.sh", proc.stdout + proc.stderr)

    def test_nested_cycle_fails(self):
        inv = self.real_inventory()
        inv["drivers"].extend([
            {"name": "test-cycle-a.sh", "role": "nested", "parent": "test-cycle-b.sh"},
            {"name": "test-cycle-b.sh", "role": "nested", "parent": "test-cycle-a.sh"},
        ])
        fix = self.make(inventory=inv,
                        extra_stubs=("test-cycle-a.sh", "test-cycle-b.sh"))
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cycle", (proc.stdout + proc.stderr).lower())

    # A failed bundle build blocks the dependent install, while
    # independent drivers still produce evidence; overall still fails.
    def test_failed_bundle_blocks_install(self):
        fix = self.make(env={"FAKE_MAKE_RELEASE_RC": "1"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        manifest = fix.manifest()
        self.assertIn("test-release-install.sh BLOCKED", manifest)
        self.assertIn("archive: none", manifest)
        self.assertFalse((fix.root / "install.args").exists(),
                         "install must not run after bundle failure")
        demo_log = fix.root / "evidence" / "test-demo-image.sh.log"
        self.assertTrue(demo_log.exists(), "independent host driver still runs")
        combined = demo_log.read_text()
        for phase in ("build", "contracts", "full", "compare"):
            self.assertIn(f"phase {phase}: rc=0", combined)
            phase_log = fix.root / "evidence" / "demo-image" / f"{phase}.log"
            self.assertTrue(phase_log.exists(), f"phase log still runs: {phase}")
            self.assertIn(f"stub driver test-demo-image.sh ok (phase={phase} ",
                          phase_log.read_text())
        loader_log = fix.root / "evidence" / "test-loader.sh.log"
        self.assertTrue(loader_log.exists(), "independent container drivers still run")

    # Unverifiable image identity fails closed before any driver runs:
    # no passing manifest without identified images.
    def test_image_identity_required(self):
        fix = self.make(env={"FAKE_INSPECT_RC": "1"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("image identity", proc.stdout + proc.stderr)

    # Staging diagnostics must not mutate the already-hashed build log:
    # the manifest hash stays byte-identical to the build log file, and
    # the staging receipt carries the failure instead.
    def test_staging_failure_keeps_build_log_hash(self):
        import hashlib
        import re
        fix = self.make(env={"FAKE_SKIP_TREE": "1"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        manifest = fix.manifest()
        self.assertIn("test-release-install.sh BLOCKED", manifest)
        self.assertIn("archive: none", manifest)
        stage_log = fix.root / "evidence" / "stage-archive.log"
        self.assertTrue(stage_log.exists())
        self.assertIn("bundle tree incomplete", stage_log.read_text())
        build_log = fix.root / "evidence" / "make-release.sh.log"
        line = next(line for line in manifest.splitlines()
                    if line.startswith("make-release.sh "))
        logged = re.search(r"log=([0-9a-f]{64})", line)
        self.assertIsNotNone(logged, line)
        self.assertEqual(logged.group(1), hashlib.sha256(build_log.read_bytes()).hexdigest())

    # A stale archive at the old default path is neither used nor
    # overwritten: the runner stages one fresh tarball and passes its
    # exact path to the install leg.
    def test_stale_default_archive_not_used(self):
        fix = self.make(plant_stale=True)
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        stale = fix.root / "dist-release" / f"haskoki-{VER}-linux-x86_64.tar.gz"
        self.assertEqual(stale.read_bytes(), STALE_BYTES, "stale default archive untouched")
        args = (fix.root / "install.args").read_text().splitlines()
        self.assertEqual(args[1], f"arg1={fix.root}/dist-release/haskoki-{VER}")
        tarball = args[3].removeprefix("arg3=")
        self.assertTrue(tarball.startswith(str(fix.root / "evidence" / "staged")),
                        f"install must get the staged tarball, got: {tarball}")
        staged_bytes = Path(tarball).read_bytes()
        self.assertNotEqual(staged_bytes, STALE_BYTES)
        import tarfile
        with tarfile.open(tarball, "r:gz") as tf:
            member = tf.extractfile(f"haskoki-{VER}/lib/libhaskoki.so")
            self.assertIsNotNone(member, "staged tarball lacks the fresh bundle tree")
            self.assertIn(FRESH_MARKER.encode(), member.read())
        manifest = fix.manifest()
        self.assertIn(f"archive: {tarball}", manifest)
        import hashlib
        self.assertIn(f"archive sha256: {hashlib.sha256(staged_bytes).hexdigest()}",
                      manifest)

    # Successful flow: exact paths in, complete manifest out (source SHA,
    # image identity, per-step command/exit/log hash, archive hash), and
    # the nested child never runs standalone.
    def test_successful_flow_records_complete_manifest(self):
        fix = self.make()
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = fix.manifest()
        self.assertIn("rev: ", manifest)
        self.assertIn(f"image: {FAKE_IMAGE}", manifest)
        self.assertIn(f"image id: {FAKE_IMAGE_ID}", manifest)
        self.assertIn("pass: 21 miss: 0 blocked: 0", manifest)
        for name in ("test-loader.sh", "test-c-abi.sh --negative",
                     "make-release.sh", "test-release-install.sh",
                     "test-demo-image.sh"):
            line = next(line for line in manifest.splitlines()
                        if line.startswith(name + " "))
            self.assertIn("rc=0", line, name)
            self.assertIn("cmd=", line, name)
            self.assertIn("log=", line, name)
        self.assertRegex(manifest, r"archive sha256: [0-9a-f]{64}")
        import hashlib
        import re
        build_line = next(line for line in manifest.splitlines()
                          if line.startswith("make-release.sh "))
        logged = re.search(r"log=([0-9a-f]{64})", build_line)
        self.assertIsNotNone(logged, build_line)
        build_log = fix.root / "evidence" / "make-release.sh.log"
        self.assertEqual(logged.group(1),
                         hashlib.sha256(build_log.read_bytes()).hexdigest())
        nested = [line for line in manifest.splitlines()
                  if line.startswith("test-demo-onboarding.sh ")]
        self.assertEqual(len(nested), 1)
        self.assertIn("NESTED", nested[0])
        self.assertIn("parent=test-demo-image.sh", nested[0])
        self.assertFalse((fix.root / "onboarding-direct-run").exists(),
                         "runner must not execute the nested child standalone")
        docker_log = (fix.root / "docker.log").read_text()
        self.assertNotIn("scripts/test-demo-onboarding.sh", docker_log)

    # The demo-image leg builds once, freezes the inspected image id,
    # and runs the three test phases against it (the CI sharding,
    # serialized): one manifest step, one combined log, per-phase logs
    # and out dirs, each phase under its own 5400s guard.
    def test_demo_image_runs_build_then_frozen_phases(self):
        fix = self.make()
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        ev = fix.root / "evidence"
        combined = (ev / "test-demo-image.sh.log").read_text()
        self.assertIn(f"image id: {FAKE_IMAGE_ID}", combined)
        for phase in ("build", "contracts", "full", "compare"):
            line = next(line for line in combined.splitlines()
                        if line.startswith(f"phase {phase}: "))
            self.assertIn("rc=0", line)
            self.assertRegex(line, r"duration=\d+s")
            self.assertIn(f"log={ev}/demo-image/{phase}.log", line)
        build_log = (ev / "demo-image" / "build.log").read_text()
        self.assertIn(f"(phase=build image=haskoki-demo:{VER} ", build_log)
        self.assertIn(f"out={ev}/demo-image/build)", build_log)
        for phase in ("contracts", "full", "compare"):
            text = (ev / "demo-image" / f"{phase}.log").read_text()
            self.assertIn(f"(phase={phase} image={FAKE_IMAGE_ID} ", text)
            self.assertIn(f"out={ev}/demo-image/{phase})", text)
        manifest = fix.manifest()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-demo-image.sh "))
        self.assertIn("PASS", line)
        self.assertIn("rc=0", line)
        for phase in ("build", "contracts", "full", "compare"):
            self.assertIn(f"bash scripts/test-demo-image.sh {phase}", line)
        self.assertIn(
            f'HASKOKI_DEMO_IMAGE=$(cat "{ev}/demo-image/build/image.id")', line)
        self.assertNotIn(f"HASKOKI_DEMO_IMAGE={FAKE_IMAGE_ID}", line,
                         "replay must read the rebuilt id, not the recorded one")
        self.assertIn("timeout -s KILL 5400", line)

    # A caller-provided build tag (the runbook's unique-tag convention)
    # is what gets built and inspected; test phases still freeze to id.
    def test_demo_image_honors_unique_build_tag(self):
        tag = "haskoki-demo:unique-qual"
        fix = self.make(env={"HASKOKI_DEMO_IMAGE": tag})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        ev = fix.root / "evidence"
        build_log = (ev / "demo-image" / "build.log").read_text()
        self.assertIn(f"(phase=build image={tag} ", build_log)
        for phase in ("contracts", "full", "compare"):
            text = (ev / "demo-image" / f"{phase}.log").read_text()
            self.assertIn(f"image={FAKE_IMAGE_ID} ", text)

    def phase_markers(self, ev):
        marks = {}
        for phase in ("contracts", "full", "compare"):
            out = ev / "demo-image" / phase
            marks[phase] = (int((out / f"started-{phase}").read_text()),
                            int((out / f"ended-{phase}").read_text()))
        return marks

    # Fan-out: with three slots the stub phases overlap in time and the
    # step still passes with one manifest line covering all four phases.
    def test_demo_phases_run_concurrently(self):
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "3", "FAKE_DEMO_SLEEP": "2"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        marks = self.phase_markers(fix.root / "evidence")
        starts = [s for s, _ in marks.values()]
        ends = [e for _, e in marks.values()]
        self.assertLess(max(starts), min(ends),
                        f"phases must overlap, got: {marks}")
        line = next(line for line in fix.manifest().splitlines()
                    if line.startswith("test-demo-image.sh "))
        self.assertIn("PASS", line)
        for phase in ("build", "contracts", "full", "compare"):
            self.assertIn(f"bash scripts/test-demo-image.sh {phase}", line)

    # The slots=1 override runs the phases strictly one at a time (the
    # serial baseline mode): no overlap, same passing verdict.
    def test_demo_max_slots_one_runs_serially(self):
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "1", "FAKE_DEMO_SLEEP": "1"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        marks = self.phase_markers(fix.root / "evidence")
        ordered = sorted(marks.values())
        for (_, prev_end), (start, _) in zip(ordered, ordered[1:]):
            self.assertGreaterEqual(start, prev_end,
                                    f"serial phases must not overlap: {marks}")

    # The join waits for every phase and requires all to pass: a failing
    # middle phase fails the step but the later phase still runs (CI
    # fail-fast:false join semantics, not the old stop-after-first-failure).
    def test_failing_phase_fails_step_but_all_phases_run(self):
        fix = self.make(env={"FAKE_DEMO_FAIL_PHASE": "full"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        manifest = fix.manifest()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-demo-image.sh "))
        self.assertIn("MISS", line)
        self.assertIn("rc=3", line)
        for phase in ("build", "contracts", "full", "compare"):
            self.assertIn(f"bash scripts/test-demo-image.sh {phase}", line)
        ev = fix.root / "evidence"
        combined = (ev / "test-demo-image.sh.log").read_text()
        self.assertIn("phase build: rc=0", combined)
        self.assertIn("phase contracts: rc=0", combined)
        self.assertIn("phase full: rc=3", combined)
        self.assertIn("phase compare: rc=0", combined)
        self.assertNotIn("NOT RUN", combined)
        self.assertIn("stub driver test-demo-image.sh ok (phase=compare ",
                      (ev / "demo-image" / "compare.log").read_text())
        self.assertIn("pass: 20 miss: 1 blocked: 0", manifest)

    # Fail closed: a phase that exits 0 but leaves no log fails the step.
    def test_missing_phase_log_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_NOLOG_PHASE": "compare"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        manifest = fix.manifest()
        self.assertIn("test-demo-image.sh MISS", manifest)
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("phase compare: rc=0", combined)
        self.assertIn("phase compare: MISSING LOG (fail closed)", combined)

    # Fail closed: an ordinary prior-run log (one hour old, not a 1999
    # relic) fails the step: the run-start marker is the actual run start.
    def test_stale_phase_log_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_STALE_PHASE": "full"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("phase full: rc=0", combined)
        self.assertIn("phase full: STALE LOG (fail closed)", combined)

    # Fail closed: a phase log without its out dir (mismatched evidence
    # pair) fails the step even though the phase exited 0.
    def test_missing_out_dir_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_NOOUT_PHASE": "contracts"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("phase contracts: MISSING OUT DIR (fail closed)", combined)

    # The manifest keeps every counted step in inventory order (container
    # drivers, ABI leg, build, install, host drivers) with freshly
    # rehashed log digests; nested children stay informational at the end.
    def test_manifest_steps_follow_inventory_order_with_rehashed_digests(self):
        import hashlib
        import re
        fix = self.make()
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        inv = json.loads(INVENTORY.read_text())
        container = [d["name"] for d in inv["drivers"] if d["role"] == "container"]
        host = [d["name"] for d in inv["drivers"] if d["role"] == "host"]
        expected = [*container, "test-c-abi.sh --negative", "make-release.sh",
                    "test-release-install.sh",
                    *[h for h in host if h != "test-release-install.sh"]]
        lines = fix.manifest().splitlines()
        step_lines = [ln for ln in lines
                      if re.match(r"^[A-Za-z0-9].* (PASS|MISS|BLOCKED) rc=", ln)]
        names = [ln.split(" PASS rc=")[0].split(" MISS rc=")[0].split(" BLOCKED rc=")[0]
                 for ln in step_lines]
        self.assertEqual(names, expected)
        ev = fix.root / "evidence"
        for ln in step_lines:
            logged = re.search(r"log=([0-9a-f]{64})", ln)
            self.assertIsNotNone(logged, ln)
            name = ln.split(" PASS rc=")[0].split(" MISS rc=")[0].split(" BLOCKED rc=")[0]
            if name == "test-c-abi.sh --negative":
                log = ev / "test-c-abi-negative.log"
            else:
                log = ev / f"{name}.log"
            self.assertEqual(logged.group(1),
                             hashlib.sha256(log.read_bytes()).hexdigest(), name)

    # The slot decision is recorded: inputs, chosen width and reason.
    def test_concurrency_decision_logged(self):
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "3"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        log_path = fix.root / "evidence" / "gate-concurrency.log"
        self.assertTrue(log_path.exists(), "slot decision must be logged")
        log = log_path.read_text()
        self.assertIn("slots=3", log)
        self.assertIn("reason=override", log)

    # A failed build runs no test phase and resolves no image id.
    def test_failing_build_phase_skips_tests_and_inspect(self):
        fix = self.make(env={"FAKE_DEMO_FAIL_PHASE": "build"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("phase build: rc=3", combined)
        for phase in ("contracts", "full", "compare"):
            self.assertIn(f"phase {phase}: NOT RUN", combined)
            self.assertFalse(
                (fix.root / "evidence" / "demo-image" / f"{phase}.log").exists())
        docker_log = (fix.root / "docker.log").read_text()
        self.assertNotIn("haskoki-demo", docker_log,
                         "no image id is resolved when the build fails")

    # An unresolvable image id (the build produced no image.id) fails
    # the step and runs no test phase.
    def test_missing_demo_image_id_fails_step(self):
        fix = self.make(env={"FAKE_DEMO_NOID_PHASE": "build"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        manifest = fix.manifest()
        self.assertIn("test-demo-image.sh MISS", manifest)
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("phase build: rc=0", combined)
        self.assertIn("cannot resolve", combined)
        for phase in ("contracts", "full", "compare"):
            self.assertIn(f"phase {phase}: NOT RUN", combined)
            self.assertFalse(
                (fix.root / "evidence" / "demo-image" / f"{phase}.log").exists())

    # Fail closed: a valid digest plus a second invalid line is not a
    # usable image id (a line-oriented shape check must not bless the
    # whole value); no test phase runs.
    def test_multiline_image_id_with_trailing_garbage_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_BUILD_ID":
                             f"{FAKE_IMAGE_ID}\nsecond-invalid-line"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("cannot resolve", combined)
        for phase in ("contracts", "full", "compare"):
            self.assertIn(f"phase {phase}: NOT RUN", combined)

    # Fail closed: two valid-looking lines are still not one image id
    # (exactly one line, else no test phase runs).
    def test_two_line_image_id_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_BUILD_ID":
                             f"{FAKE_IMAGE_ID}\n{FAKE_RETAG_BUILD_ID}"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("cannot resolve", combined)
        for phase in ("contracts", "full", "compare"):
            self.assertIn(f"phase {phase}: NOT RUN", combined)

    # Fail closed: a valid digest plus a trailing blank line is not one
    # image id. Command substitution strips the blank line, so only a
    # raw-byte gate on the file sees it; no test phase runs.
    def test_trailing_blank_image_id_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_BUILD_ID": f"{FAKE_IMAGE_ID}\n"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("cannot resolve", combined)
        for phase in ("contracts", "full", "compare"):
            self.assertIn(f"phase {phase}: NOT RUN", combined)

    # Fail closed: a digest with an embedded NUL is not one image id.
    # Command substitution strips the NUL, so only a raw-byte gate on
    # the file sees it; no test phase runs.
    def test_nul_image_id_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_BUILD_ID_NUL": "1"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("cannot resolve", combined)
        for phase in ("contracts", "full", "compare"):
            self.assertIn(f"phase {phase}: NOT RUN", combined)

    def run_real_driver(self, phase, env_extra, staged=False):
        # Runs the REAL test-demo-image.sh (not the fixture stub) with
        # fake docker, so the driver's own image-id read paths are under
        # test. Build phases get a planted staged bundle (no rebuild).
        fix = self.make(env=dict(env_extra))
        shutil.copy(REPO / "scripts" / "test-demo-image.sh",
                    fix.root / "scripts" / "test-demo-image.sh")
        fix.env["HASKOKI_DEMO_TEST_OUT"] = str(fix.root / "driver-out")
        if phase != "build":
            fix.env["HASKOKI_DEMO_IMAGE"] = "fake-candidate:test"
        if staged:
            tree = fix.root / "dist-release" / f"haskoki-{VER}"
            (tree / "lib").mkdir(parents=True)
            (tree / "lib" / "libhaskoki.so").write_text("fake lib bytes")
            (tree / "bin").mkdir(parents=True)
            ctl = tree / "bin" / "haskoki-ctl"
            ctl.write_text("#!/bin/sh\nexit 0\n")
            ctl.chmod(0o755)
            (tree / "toolchain-record.txt").write_text("fake toolchain\n")
            fix.env["HASKOKI_DEMO_USE_STAGED"] = "1"
        proc = subprocess.run(
            ["sh", "scripts/test-demo-image.sh", phase], cwd=fix.root,
            env=fix.env, capture_output=True, text=True, timeout=120)
        return fix, proc

    # The driver's build read path (image.id from its own build output)
    # rejects a digest plus a trailing blank line: raw bytes, real path.
    def test_driver_build_rejects_trailing_blank_image_id(self):
        _, proc = self.run_real_driver(
            "build", {"FAKE_BUILD_IID_MODE": "trailing-blank"}, staged=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("unexpected shape", proc.stdout + proc.stderr)

    # The driver's build read path rejects a digest with an embedded NUL.
    def test_driver_build_rejects_nul_image_id(self):
        _, proc = self.run_real_driver(
            "build", {"FAKE_BUILD_IID_MODE": "nul"}, staged=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("unexpected shape", proc.stdout + proc.stderr)

    # Positive control: the driver's build read path accepts a
    # well-formed iidfile (the raw-byte gate must not reject clean ids).
    def test_driver_build_accepts_clean_image_id(self):
        _, proc = self.run_real_driver("build", {}, staged=True)
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertIn(f"image id: {FAKE_IMAGE_ID}", out)

    # The driver's inspect read path (test phases) rejects a digest plus
    # a trailing blank line: raw bytes, real path.
    def test_driver_inspect_rejects_trailing_blank_image_id(self):
        _, proc = self.run_real_driver(
            "contracts", {"FAKE_INSPECT_MODE": "trailing-blank"})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("unexpected shape", proc.stdout + proc.stderr)

    # The driver's inspect read path rejects a digest with an embedded NUL.
    def test_driver_inspect_rejects_nul_image_id(self):
        _, proc = self.run_real_driver(
            "contracts", {"FAKE_INSPECT_MODE": "nul"})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("unexpected shape", proc.stdout + proc.stderr)

    # Positive control: a well-formed inspect id passes validation (the
    # phase then fails later at the demo run: fake docker has no
    # entrypoint to execute).
    def test_driver_inspect_accepts_clean_image_id(self):
        _, proc = self.run_real_driver("contracts", {})
        out = proc.stdout + proc.stderr
        self.assertIn(f"image id: {FAKE_IMAGE_ID}", out)
        self.assertNotIn("unexpected shape", out)

    # Fresh per-run phase dirs: prior-run out dirs, logs and rc files
    # are never reused; a planted stale tree is wiped and rebuilt.
    def test_prior_run_dirs_are_not_reused(self):
        import time
        fix = self.make()
        ev = fix.root / "evidence" / "demo-image"
        (ev / "full").mkdir(parents=True)
        (ev / "full" / "stale-junk").write_text("prior run bytes")
        (ev / "full.log").write_text("prior run log")
        (ev / "full.rc").write_text("0")
        old = time.time() - 7200
        os.utime(ev / "full.log", (old, old))
        os.utime(ev / "full.rc", (old, old))
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse((ev / "full" / "stale-junk").exists(),
                         "prior-run out dir must not be reused")
        self.assertIn("stub driver test-demo-image.sh ok (phase=full ",
                      (ev / "full.log").read_text())

    # A failed retry over a reused evidence dir records no prior-run
    # phase evidence: NOT RUN phases contribute no log hashes (the
    # stale bytes are cleared at run start and never hashed).
    def test_failed_build_retry_records_no_stale_phase_evidence(self):
        import hashlib
        import re
        import time
        fix = self.make(env={"FAKE_DEMO_FAIL_PHASE": "build"})
        ev = fix.root / "evidence" / "demo-image"
        stale = {}
        for phase in ("contracts", "full", "compare"):
            (ev / phase).mkdir(parents=True)
            (ev / phase / "stale-junk").write_text("prior run bytes")
            blob = f"prior run log for {phase}".encode()
            (ev / f"{phase}.log").write_bytes(blob)
            (ev / f"{phase}.rc").write_text("0")
            stale[phase] = hashlib.sha256(blob).hexdigest()
            old = time.time() - 7200
            os.utime(ev / f"{phase}.log", (old, old))
            os.utime(ev / f"{phase}.rc", (old, old))
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        for phase in ("contracts", "full", "compare"):
            self.assertIn(f"phase {phase}: NOT RUN", combined)
            self.assertFalse((ev / phase / "stale-junk").exists(),
                             f"prior-run {phase} dir must be cleared at run start")
        line = next(line for line in fix.manifest().splitlines()
                    if line.startswith("test-demo-image.sh "))
        found = re.search(r"phaselogs='([^']*)'", line)
        self.assertIsNotNone(found, line)
        sums = dict(part.split("=", 1) for part in found.group(1).split())
        self.assertRegex(line, r"build=[0-9a-f]{64}")
        for phase in ("contracts", "full", "compare"):
            self.assertEqual(sums[phase], "not-run", line)
            self.assertNotIn(stale[phase], line)

    # Fail closed: a phase log carrying another phase's marker
    # (cross-phase evidence swap) fails the step, not just any log.
    def test_cross_phase_log_swap_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_MISMATCH_PHASE": "contracts"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("phase contracts: MISMATCH", combined)

    # Fail closed: the build log goes through the same evidence checks;
    # a stale build log gates every test phase, like a build failure.
    def test_stale_build_log_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_STALE_PHASE": "build"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("phase build: STALE LOG (fail closed)", combined)
        for phase in ("contracts", "full", "compare"):
            self.assertIn(f"phase {phase}: NOT RUN", combined)

    # The manifest authenticates every phase log, not just the combined
    # receipt: build/contracts/full/compare hashes, rehashed at join.
    def test_demo_manifest_records_phase_log_hashes(self):
        import hashlib
        import re
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "3"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        line = next(line for line in fix.manifest().splitlines()
                    if line.startswith("test-demo-image.sh "))
        found = re.search(r"phaselogs='([^']*)'", line)
        self.assertIsNotNone(found, line)
        sums = dict(part.split("=", 1) for part in found.group(1).split())
        self.assertEqual(set(sums), {"build", "contracts", "full", "compare"})
        ev = fix.root / "evidence" / "demo-image"
        for phase, want in sums.items():
            self.assertEqual(want, hashlib.sha256(
                (ev / f"{phase}.log").read_bytes()).hexdigest(), phase)

    def replay_cmd(self, fix):
        import re
        line = next(line for line in fix.manifest().splitlines()
                    if line.startswith("test-demo-image.sh "))
        found = re.search(r"cmd='((?:[^']|'\\'')*)'", line)
        self.assertIsNotNone(found, line)
        return found.group(1).replace("'\\''", "'")

    # The recorded command reproduces the executed 3-wide topology with
    # failure propagation: replaying it against the same stubs fails.
    def test_recorded_command_replay_propagates_failure(self):
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "3",
                             "FAKE_DEMO_FAIL_PHASE": "full"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        cmd = self.replay_cmd(fix)
        self.assertIn("wait $p1", cmd)
        self.assertLess(cmd.rindex(" & "), cmd.index("wait $p1"), cmd)
        replay = subprocess.run(["sh", "-c", cmd], cwd=fix.root, env=fix.env,
                                capture_output=True, text=True, timeout=120)
        self.assertNotEqual(replay.returncode, 0,
                            f"replayed command must propagate the phase failure:\n{cmd}")

    # The serial fallback records a serial command (no background jobs)
    # that still runs every phase and propagates a failure.
    def test_recorded_command_serial_fallback_shape(self):
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "1"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        cmd = self.replay_cmd(fix)
        self.assertNotIn(" & ", cmd)
        for phase in ("build", "contracts", "full", "compare"):
            self.assertIn(f"bash scripts/test-demo-image.sh {phase}", cmd)
        replay = subprocess.run(
            ["sh", "-c", cmd], cwd=fix.root,
            env=dict(fix.env, FAKE_DEMO_FAIL_PHASE="full"),
            capture_output=True, text=True, timeout=120)
        self.assertNotEqual(replay.returncode, 0, cmd)

    # The 2-wide topology records its own shape: the third phase
    # launches only after the first completes (not three at once).
    def test_recorded_command_two_slot_shape(self):
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "2"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        cmd = self.replay_cmd(fix)
        self.assertIn("wait $p1", cmd)
        self.assertLess(cmd.index("wait $p1"), cmd.rindex(" & "), cmd)

    # The recorded command replays against the REBUILT image: replaying
    # with a changed build id must send the new id (read back from the
    # replay build's own output), never the recorded run's id.
    def test_replay_uses_rebuilt_image_id(self):
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "3",
                             "FAKE_DEMO_BUILD_ID": FAKE_IMAGE_ID})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        cmd = self.replay_cmd(fix)
        replay = subprocess.run(
            ["sh", "-c", cmd], cwd=fix.root,
            env=dict(fix.env, FAKE_DEMO_BUILD_ID=FAKE_RETAG_BUILD_ID),
            capture_output=True, text=True, timeout=120)
        self.assertEqual(replay.returncode, 0,
                         f"replay must pass with the rebuilt id:\n{cmd}\n"
                         f"{replay.stdout}\n{replay.stderr}")
        for phase in ("contracts", "full", "compare"):
            self.assertIn(f"(phase={phase} image={FAKE_RETAG_BUILD_ID} ",
                          replay.stdout)
        self.assertNotIn(f"image={FAKE_IMAGE_ID} ", replay.stdout)

    # The early-failure receipt (no frozen id: the build never produced
    # one) must quote the <frozen-id> placeholder: bare it parses as
    # shell input redirection, not an image reference.
    def test_early_failure_receipt_quotes_frozen_placeholder(self):
        fix = self.make(env={"FAKE_DEMO_FAIL_PHASE": "build"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        cmd = self.replay_cmd(fix)
        self.assertIn("HASKOKI_DEMO_IMAGE='<frozen-id>'", cmd)
        self.assertNotIn("=<frozen-id>", cmd)

    # The freeze follows the build's own output: when the mutable tag
    # was retagged between build and freeze (inspect returns a different
    # id), all phases still run against the built image, and the mutable
    # tag is never re-inspected.
    def test_demo_freeze_uses_build_output_not_tag_inspect(self):
        fix = self.make(env={"FAKE_DEMO_BUILD_ID": FAKE_RETAG_BUILD_ID})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        ev = fix.root / "evidence"
        combined = (ev / "test-demo-image.sh.log").read_text()
        self.assertIn(f"image id: {FAKE_RETAG_BUILD_ID}", combined)
        for phase in ("contracts", "full", "compare"):
            text = (ev / "demo-image" / f"{phase}.log").read_text()
            self.assertIn(f"(phase={phase} image={FAKE_RETAG_BUILD_ID} ", text)
        docker_log = (fix.root / "docker.log").read_text()
        self.assertNotIn("haskoki-demo", docker_log,
                         "freeze must not re-inspect the mutable tag")

    # --- Task 2e: demo direct/proxy subrun manifest lines ---

    def subrun_lines(self, fix):
        import re
        return [line for line in fix.manifest().splitlines()
                if re.match(r"^(full|compare)-(direct|proxy) SUBRUN ", line)]

    # Per-subrun manifest lines: full/compare each contribute their two
    # lanes with rehashed log digests; the 21-step inventory is unchanged
    # (SUBRUN lines are informational, like NESTED lines).
    def test_demo_subruns_recorded_with_rehashed_digests(self):
        import hashlib
        import re
        fix = self.make()
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = fix.manifest()
        self.assertIn("pass: 21 miss: 0 blocked: 0", manifest)
        lines = self.subrun_lines(fix)
        self.assertEqual(len(lines), 4, manifest)
        names = sorted(line.split(" SUBRUN ")[0] for line in lines)
        self.assertEqual(names, ["compare-direct", "compare-proxy",
                                 "full-direct", "full-proxy"])
        ev = fix.root / "evidence" / "demo-image"
        for line in lines:
            name = line.split(" SUBRUN ")[0]
            phase, lane = name.split("-", 1)
            self.assertRegex(line, r"rc=\d+", line)
            self.assertRegex(line, r"findings=\d+", line)
            found = re.search(r"cmd='((?:[^']|'\\'')*)'", line)
            self.assertIsNotNone(found, line)
            cmd = found.group(1).replace("'\\''", "'")
            if phase == "full":
                self.assertIn(f"check --mode {lane} --profile full", cmd, line)
            else:
                self.assertTrue(cmd.rstrip().endswith(" compare"), line)
            logged = re.search(r"log=([0-9a-f]{64})", line)
            self.assertIsNotNone(logged, line)
            path = re.search(r"logpath=(\S+)", line)
            self.assertIsNotNone(path, line)
            log = ev / phase / path.group(1)
            self.assertTrue(log.exists(), line)
            self.assertEqual(logged.group(1),
                             hashlib.sha256(log.read_bytes()).hexdigest(), name)

    # Fail closed: a passed phase without a subrun receipt misses the
    # step; the sibling phase's lines are still recorded (fail-fast:false).
    def test_demo_missing_subrun_receipt_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_NOSUBRUN_PHASE": "full"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns full: MISSING RECEIPT (fail closed)", combined)
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["compare-direct", "compare-proxy"])

    def test_demo_stale_subrun_receipt_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_STALE_SUBRUN_PHASE": "compare"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns compare: STALE RECEIPT (fail closed)", combined)
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["full-direct", "full-proxy"])

    # Fail closed: a receipt naming a vanished or stale lane log, or a
    # malformed receipt (bad line and incomplete lane set), misses too.
    def test_demo_subrun_missing_log_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_SUBRUN_NOLOG_PHASE": "full"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns full: MISSING LOG (fail closed)", combined)

    def test_demo_subrun_stale_log_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_SUBRUN_STALELOG_PHASE": "compare"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns compare: STALE LOG (fail closed)", combined)

    def test_demo_subrun_garbled_receipt_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_SUBRUN_GARBAGE_PHASE": "full"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns full: BAD RECEIPT (fail closed)", combined)

    # Receipt cross-checks: a well-formed but tampered direct line is
    # rejected against independently retained launch/result data
    # (status, finding count, command, lane log path), never hashed
    # and emitted. One test per tampered dimension.
    def test_demo_subrun_tampered_status_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_SUBRUN_TAMPER_RC_PHASE": "full"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns full: direct STATUS MISMATCH (fail closed)",
                      combined)
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["compare-direct", "compare-proxy"])

    def test_demo_subrun_tampered_findings_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_SUBRUN_TAMPER_FINDINGS_PHASE": "compare"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns compare: direct FINDINGS MISMATCH (fail closed)",
                      combined)
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["full-direct", "full-proxy"])

    def test_demo_subrun_tampered_command_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_SUBRUN_TAMPER_CMD_PHASE": "full"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns full: direct COMMAND MISMATCH (fail closed)",
                      combined)
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["compare-direct", "compare-proxy"])

    def test_demo_subrun_swapped_logpath_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_SUBRUN_SWAPLOG_PHASE": "compare"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns compare: direct LOGPATH MISMATCH (fail closed)",
                      combined)
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["full-direct", "full-proxy"])

    # The full tamper combo (rc + findings + command + logpath on one
    # line) is rejected without emitting that phase's lane lines.
    def test_demo_subrun_tampered_combo_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_SUBRUN_TAMPER_RC_PHASE": "full",
                             "FAKE_DEMO_SUBRUN_TAMPER_FINDINGS_PHASE": "full",
                             "FAKE_DEMO_SUBRUN_TAMPER_CMD_PHASE": "full",
                             "FAKE_DEMO_SUBRUN_SWAPLOG_PHASE": "full"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["compare-direct", "compare-proxy"])

    # Run-identity pinning: a receipt whose lane/phase log carries
    # no run-dir line cannot pin its run and is rejected.
    def test_demo_subrun_missing_lane_run_id_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_SUBRUN_NORUNID_PHASE": "full"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns full: direct RUN ID MISMATCH (fail closed)",
                      combined)
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["compare-direct", "compare-proxy"])

    def test_demo_subrun_missing_compare_run_id_fails_closed(self):
        fix = self.make(env={"FAKE_DEMO_SUBRUN_NORUNID_PHASE": "compare"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns compare: RUN ID MISMATCH (fail closed)",
                      combined)
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["full-direct", "full-proxy"])

    # Slot-decision agreement: both compare rows must record the ONE
    # launched command (the phase log's retained slot decision), so
    # rows disagreeing on the serial bit for one launch are rejected.
    def test_demo_compare_split_serial_bit_rejected(self):
        fix = self.make(env={"FAKE_DEMO_SUBRUN_SPLIT_SERIAL_PHASE": "compare"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns compare: proxy COMMAND MISMATCH (fail closed)",
                      combined)
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["full-direct", "full-proxy"])

    # ... and rows that agree with each other but not with the retained
    # decision are rejected too (agreement alone is not the check).
    def test_demo_compare_wrong_serial_bit_rejected(self):
        fix = self.make(env={"FAKE_DEMO_SUBRUN_WRONG_SERIAL_PHASE": "compare"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns compare: direct COMMAND MISMATCH (fail closed)",
                      combined)
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["full-direct", "full-proxy"])

    # The validator follows the retained decision: a serial launch
    # (decision bit 1) with both rows recording bit 1 passes.
    def test_demo_compare_serial_decision_bit_one_passes(self):
        fix = self.make(env={"FAKE_DEMO_SUBRUN_SERIAL1_PHASE": "compare"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = fix.manifest()
        self.assertIn("pass: 21 miss: 0 blocked: 0", manifest)
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["compare-direct", "compare-proxy",
                                 "full-direct", "full-proxy"])

    # Missed-phase relaxation: a failed phase has no honest lane
    # status to check against, so an intact receipt still emits its
    # lane evidence lines while the step keeps its miss.
    def test_demo_failed_phase_still_emits_intact_subrun_lines(self):
        fix = self.make(env={"FAKE_DEMO_FAIL_PHASE": "full"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["compare-direct", "compare-proxy",
                                 "full-direct", "full-proxy"])

    # ... while a tampered receipt on a failed phase emits nothing
    # for that phase (noted as already missed, not a new failure).
    def test_demo_failed_phase_with_tampered_receipt_emits_no_lines(self):
        fix = self.make(env={"FAKE_DEMO_FAIL_PHASE": "compare",
                             "FAKE_DEMO_SUBRUN_TAMPER_CMD_PHASE": "compare"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("subruns compare: receipt unusable "
                      "(direct COMMAND MISMATCH; phase already missed)",
                      combined)
        names = sorted(line.split(" SUBRUN ")[0] for line in self.subrun_lines(fix))
        self.assertEqual(names, ["full-direct", "full-proxy"])

    def read_pidfile(self, pidfile, timeout_secs=5.0):
        # Pidfiles are opened before their content lands (the child
        # writes its pid after spawning): wait bounded for NON-EMPTY
        # content, then answer the pid, or None when the file never
        # carries one. A missing record fails the shape asserts; an
        # empty read must never crash the parse or aim a kill.
        deadline = time.monotonic() + timeout_secs
        while time.monotonic() < deadline:
            try:
                if pidfile.stat().st_size > 0:
                    break
            except OSError:
                return None
            time.sleep(0.05)
        try:
            text = pidfile.read_text().strip()
        except OSError:
            return None
        try:
            return int(text)
        except ValueError:
            return None

    def stray_pids(self, fix, phases=("build", "contracts", "full", "compare")):
        pids = {}
        for phase in phases:
            pid = self.read_pidfile(
                fix.root / "evidence" / "demo-image" / phase / "stray.pid")
            if pid is not None:
                pids[phase] = pid
        return pids

    def stray_alive(self, pid):
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                return b"sleep" in fh.read()
        except OSError:
            pass
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    def reap_strays(self, pids):
        # Liveness first, then SIGKILL every survivor so no test ever
        # leaks a sleep; returns the pids that were still alive.
        alive = {phase: pid for phase, pid in pids.items()
                 if self.stray_alive(pid)}
        for pid in alive.values():
            try:
                os.kill(pid, 9)
            except OSError:
                pass
        return alive

    def nested_pids(self, fix, phases=("build", "contracts", "full", "compare")):
        pids = {}
        for phase in phases:
            for kind in ("nested-timeout", "nested-child"):
                pid = self.read_pidfile(
                    fix.root / "evidence" / "demo-image" / phase / f"{kind}.pid")
                if pid is not None:
                    pids[f"{phase}/{kind}"] = pid
        return pids

    # read_pidfile waits for pid CONTENT, not mere existence: a pidfile
    # opened empty whose pid lands late must still answer the pid (an
    # immediate read crashes the parse on the empty file); a pidfile
    # that never carries a pid answers None instead of aiming a kill.
    def test_read_pidfile_waits_for_delayed_pid_content(self):
        fix = self.make()
        pidfile = fix.root / "stray.pid"
        pidfile.write_text("")
        timer = threading.Timer(1.0, lambda: pidfile.write_text("424242\n"))
        timer.start()
        try:
            self.assertEqual(self.read_pidfile(pidfile), 424242)
        finally:
            timer.join()
        self.assertIsNone(self.read_pidfile(fix.root / "no-such.pid",
                                            timeout_secs=0.5))
        blank = fix.root / "blank.pid"
        blank.write_text("")
        self.assertIsNone(self.read_pidfile(blank, timeout_secs=0.5))
        garbage = fix.root / "garbage.pid"
        garbage.write_text("not-a-pid\n")
        self.assertIsNone(self.read_pidfile(garbage, timeout_secs=0.5))

    # The kill guard terminates the whole phase subtree: with a short
    # guard every test phase times out (rc=137, the -s KILL report,
    # surfaced by the join) and no log-holding grandchild survives.
    def test_guard_timeout_kills_subtree_and_join_reports_kill(self):
        fix = self.make(use_real_timeout=True,
                        env={"HASKOKI_DEMO_GUARD_SECS": "2",
                             "FAKE_DEMO_SLEEP": "30",
                             "FAKE_DEMO_STRAY_HOLD": "1",
                             "HASKOKI_MAX_SLOTS": "3"})
        proc = fix.run_runner()
        pids = self.stray_pids(fix)
        self.assertEqual(set(pids), {"build", "contracts", "full", "compare"})
        alive = self.reap_strays(pids)
        self.assertNotEqual(proc.returncode, 0)
        line = next(line for line in fix.manifest().splitlines()
                    if line.startswith("test-demo-image.sh "))
        self.assertIn("MISS", line)
        self.assertIn("rc=137", line)
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("phase contracts: rc=137", combined)
        self.assertEqual(alive, {}, f"guard survivors: {alive}")

    # The kill guard reaps the production nested-timeout shape: a real
    # nested timeout(1) subtree sits in its own process group (same
    # session), so the group kill misses it. With a short guard every
    # phase times out (rc=137 surfaced by the join) and zero nested
    # processes of any group survive.
    def test_guard_timeout_kills_nested_separate_group_and_reports_kill(self):
        fix = self.make(use_real_timeout=True,
                        env={"HASKOKI_DEMO_GUARD_SECS": "2",
                             "FAKE_DEMO_SLEEP": "30",
                             "FAKE_DEMO_NESTED_TIMEOUT": "1",
                             "HASKOKI_MAX_SLOTS": "3"})
        proc = fix.run_runner()
        pids = self.nested_pids(fix)
        expected = {f"{phase}/{kind}" for phase in ("build", "contracts", "full", "compare")
                    for kind in ("nested-timeout", "nested-child")}
        self.assertEqual(set(pids), expected,
                         "the nested-timeout repro shape must be recorded before asserting cleanup")
        # The inner timeout argv carries its sleep script, so the sleep
        # liveness check sees both pids.
        alive = self.reap_strays(pids)
        self.assertNotEqual(proc.returncode, 0)
        line = next(line for line in fix.manifest().splitlines()
                    if line.startswith("test-demo-image.sh "))
        self.assertIn("MISS", line)
        self.assertIn("rc=137", line)
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("phase contracts: rc=137", combined)
        self.assertEqual(alive, {}, f"nested guard survivors: {alive}")

    # ps exists but rejects the guard's options: session enumeration AND
    # the per-PID session check must both fall back to /proc, else the
    # nested timeout subtree survives the guard (rc=137 with strays).
    def test_guard_timeout_kills_nested_when_ps_rejects_options(self):
        fix = self.make(use_real_timeout=True,
                        env={"HASKOKI_DEMO_GUARD_SECS": "2",
                             "FAKE_DEMO_SLEEP": "30",
                             "FAKE_DEMO_NESTED_TIMEOUT": "1",
                             "HASKOKI_MAX_SLOTS": "3"})
        broken = fix.root / "bin" / "ps"
        broken.write_text("#!/bin/sh\necho 'ps: unrecognized option' >&2\nexit 1\n")
        broken.chmod(0o755)
        proc = fix.run_runner()
        pids = self.nested_pids(fix)
        expected = {f"{phase}/{kind}" for phase in ("build", "contracts", "full", "compare")
                    for kind in ("nested-timeout", "nested-child")}
        self.assertEqual(set(pids), expected,
                         "the nested-timeout repro shape must be recorded before asserting cleanup")
        alive = self.reap_strays(pids)
        self.assertEqual(alive, {}, f"nested guard survivors with broken ps: {alive}")
        self.assertNotEqual(proc.returncode, 0)
        line = next(line for line in fix.manifest().splitlines()
                    if line.startswith("test-demo-image.sh "))
        self.assertIn("MISS", line)
        self.assertIn("rc=137", line)
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("phase contracts: rc=137", combined)

    # ps succeeds but answers PID-only (no SID column): the session
    # table must be distrusted unless our own pid is listed WITH a
    # numeric SID, else the guard trusts a false-empty member set
    # (rc=137 with the nested subtree alive). The per-PID query
    # answers empty so it falls through to /proc like any SID-less ps.
    def test_guard_timeout_kills_nested_when_ps_lists_pid_without_sid(self):
        fix = self.make(use_real_timeout=True,
                        env={"HASKOKI_DEMO_GUARD_SECS": "2",
                             "FAKE_DEMO_SLEEP": "30",
                             "FAKE_DEMO_NESTED_TIMEOUT": "1",
                             "HASKOKI_MAX_SLOTS": "3"})
        pidonly = fix.root / "bin" / "ps"
        pidonly.write_text(
            "#!/bin/sh\n"
            "# PID-only ps probe: the table form exits 0 but lists pids\n"
            "# WITHOUT sids; the per-pid sid query answers empty.\n"
            "case \"$*\" in\n"
            "  *-p\\ *) echo ''; exit 0;;\n"
            "esac\n"
            "for _d in /proc/[0-9]*; do\n"
            "  _p=${_d#/proc/}\n"
            "  case \"$_p\" in ''|*[!0-9]*) continue;; esac\n"
            "  echo \" $_p\"\n"
            "done\n"
            "exit 0\n")
        pidonly.chmod(0o755)
        proc = fix.run_runner()
        pids = self.nested_pids(fix)
        expected = {f"{phase}/{kind}" for phase in ("build", "contracts", "full", "compare")
                    for kind in ("nested-timeout", "nested-child")}
        self.assertEqual(set(pids), expected,
                         "the nested-timeout repro shape must be recorded before asserting cleanup")
        alive = self.reap_strays(pids)
        self.assertEqual(alive, {}, f"nested guard survivors with PID-only ps: {alive}")
        self.assertNotEqual(proc.returncode, 0)
        line = next(line for line in fix.manifest().splitlines()
                    if line.startswith("test-demo-image.sh "))
        self.assertIn("MISS", line)
        self.assertIn("rc=137", line)
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("phase contracts: rc=137", combined)

    # The nested stub waits for child-pid CONTENT, not mere existence:
    # a child that opens the pidfile but writes its pid late (after a
    # probe delay) must still be recorded - an existence wait lets the
    # stub proceed with an empty pidfile while the pid is still in
    # flight (the guard behind it then kills an unrecorded child).
    def test_nested_stub_waits_for_child_pid_content(self):
        fix = self.make()
        probe = fix.root / "bin" / "timeout"
        probe.write_text(
            "#!/bin/sh\n"
            "# Delayed-write probe: open the pidfile now (exists, empty),\n"
            "# write the pid only after a delay, then hold as sleep.\n"
            "_pidfile=\"\"; for _a in \"$@\"; do _pidfile=\"$_a\"; done\n"
            ": > \"$_pidfile\"\n"
            "sleep 2\n"
            "echo $$ > \"$_pidfile\"\n"
            "exec sleep 30\n")
        probe.chmod(0o755)
        out = fix.root / "stub-out"
        out.mkdir()
        env = dict(fix.env)
        env["HASKOKI_DEMO_TEST_OUT"] = str(out)
        env["FAKE_DEMO_NESTED_TIMEOUT"] = "1"
        proc = subprocess.run(
            ["sh", "scripts/test-demo-image.sh", "contracts"], cwd=fix.root,
            env=env, capture_output=True, text=True, timeout=120)
        try:
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            content = (out / "nested-child.pid").read_text().strip()
            self.assertRegex(content, r"^[0-9]+$",
                             "nested-child.pid must hold the child pid, not an empty file")
        finally:
            # Reap the delayed sleep the probe timeout left behind.
            tpp = out / "nested-timeout.pid"
            if tpp.exists() and tpp.read_text().strip().isdigit():
                try:
                    os.kill(int(tpp.read_text().strip()), 9)
                except OSError:
                    pass

    # The escape stub waits for stray-pid CONTENT, not mere existence:
    # a stray that opens the pidfile but writes its pid late (after a
    # probe delay) must still be recorded - an existence wait lets the
    # stub proceed with an empty pidfile while the pid is still in
    # flight (the join behind it then fails on an unrecorded escapee).
    # The pid is read back through read_pidfile, the waiter the escape
    # survivor asserts use.
    def test_escape_stub_waits_for_stray_pid_content(self):
        fix = self.make()
        probe = fix.root / "bin" / "setsid"
        probe.write_text(
            "#!/bin/sh\n"
            "# Delayed-write probe: open the pidfile now (exists, empty),\n"
            "# write the pid only after a delay, then hold as sleep.\n"
            "_pidfile=\"\"; for _a in \"$@\"; do _pidfile=\"$_a\"; done\n"
            ": > \"$_pidfile\"\n"
            "sleep 2\n"
            "echo $$ > \"$_pidfile\"\n"
            "exec sleep 30\n")
        probe.chmod(0o755)
        out = fix.root / "stub-out"
        out.mkdir()
        env = dict(fix.env)
        env["HASKOKI_DEMO_TEST_OUT"] = str(out)
        env["FAKE_DEMO_STRAY_ESCAPE"] = "contracts"
        proc = subprocess.run(
            ["sh", "scripts/test-demo-image.sh", "contracts"], cwd=fix.root,
            env=env, capture_output=True, text=True, timeout=120)
        try:
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            content = (out / "stray.pid").read_text().strip()
            self.assertRegex(content, r"^[0-9]+$",
                             "stray.pid must hold the stray pid, not an empty file")
            self.assertEqual(self.read_pidfile(out / "stray.pid"), int(content))
        finally:
            # Reap the delayed sleep the probe setsid left behind.
            pid = self.read_pidfile(out / "stray.pid", timeout_secs=5.0)
            if pid is not None:
                try:
                    os.kill(pid, 9)
                except OSError:
                    pass

    # The join reports the guard kill distinctly even when a straggler
    # held the log: a session escapee (a new session the guard cannot
    # see) plus a guard timeout must surface rc=137, not the generic
    # still-open rc=1.
    def test_guard_kill_with_log_straggler_reports_kill_distinctly(self):
        fix = self.make(use_real_timeout=True,
                        env={"HASKOKI_DEMO_GUARD_SECS": "2",
                             "FAKE_DEMO_SLEEP": "30",
                             "FAKE_DEMO_STRAY_ESCAPE": "contracts",
                             "HASKOKI_MAX_SLOTS": "3"})
        proc = fix.run_runner()
        pids = self.stray_pids(fix)
        self.assertEqual(set(pids), {"contracts"})
        alive = self.reap_strays(pids)
        self.assertEqual(set(alive), {"contracts"},
                         "the session escapee must survive the guard (the join's check tests it)")
        self.assertNotEqual(proc.returncode, 0)
        line = next(line for line in fix.manifest().splitlines()
                    if line.startswith("test-demo-image.sh "))
        self.assertIn("MISS", line)
        self.assertIn("rc=137", line)
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("phase contracts: LOG STILL OPEN after guard kill rc=137",
                      combined)

    # A grandchild holding the phase log past stub exit is reaped by the
    # group guard: the step passes with no survivors.
    def test_stray_holding_log_is_reaped_by_group_guard(self):
        fix = self.make(env={"FAKE_DEMO_STRAY_HOLD": "1"})
        proc = fix.run_runner()
        pids = self.stray_pids(fix)
        self.assertEqual(set(pids), {"build", "contracts", "full", "compare"})
        alive = self.reap_strays(pids)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(alive, {}, f"phase strays must not survive: {alive}")

    # A stray that escapes the process group holding the log open still
    # fails the join closed: the join never completes on an open log.
    def test_escaped_stray_holding_log_fails_join_closed(self):
        fix = self.make(env={"FAKE_DEMO_STRAY_ESCAPE": "1"})
        proc = fix.run_runner()
        pids = self.stray_pids(fix)
        self.reap_strays(pids)
        # The build escapee holds the build log open, so the build join
        # fails closed and gates every test phase (NOT RUN): build is
        # the ONLY recorded escapee - a missing build record, or any
        # unexpected record, fails the shape.
        self.assertEqual(set(pids), {"build"},
                         "the build escapee must be recorded before asserting the open join")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-demo-image.sh MISS", fix.manifest())
        combined = (fix.root / "evidence" / "test-demo-image.sh.log").read_text()
        self.assertIn("STILL OPEN", combined)
        self.assertIn("phase contracts: NOT RUN (build evidence rc=1)", combined)

    # Install argument contract (real script, build-free: both cases fail
    # before any docker use).
    # Ruling 3: a role=qualification driver is inventoried (so the
    # drift rule still owns it) but never executed by the manifest: the
    # manifest stays at 19 steps.
    def test_qualification_role_is_skipped_and_manifest_stays_21(self):
        inv = json.loads(INVENTORY.read_text())
        roles = {d["name"]: d["role"] for d in inv["drivers"]}
        self.assertEqual(roles.get("test-ownership-matrix.sh"), "qualification")
        fix = self.make()
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("pass: 21 miss: 0 blocked: 0", fix.manifest())
        self.assertNotIn("test-ownership-matrix.sh", fix.manifest())
        self.assertNotIn("test-ownership-matrix.sh",
                         (fix.root / "docker.log").read_text())

    def test_qualification_driver_with_parent_fails(self):
        inv = json.loads(INVENTORY.read_text())
        for d in inv["drivers"]:
            if d["name"] == "test-ownership-matrix.sh":
                d["parent"] = "test-loader.sh"
        fix = self.make(inventory=inv)
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)

    def test_install_contract_requires_explicit_args(self):
        fix = self.make()
        proc = subprocess.run(
            ["sh", str(INSTALL)], cwd=fix.root, capture_output=True, text=True,
            env={**os.environ, "HASKOKI_REQUIRE_EXPLICIT_ARGS": "1"}, timeout=60)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("explicit artifact args required", proc.stdout + proc.stderr)

    def test_install_contract_threads_explicit_paths(self):
        # The real script anchors to its own checkout; explicit relative
        # paths must resolve (and fail loudly) against that root.
        proc = subprocess.run(
            ["sh", str(INSTALL), "custom-tree", "custom-image:test", "custom.tar.gz"],
            cwd=REPO, capture_output=True, text=True,
            env={**os.environ, "HASKOKI_REQUIRE_EXPLICIT_ARGS": "1"}, timeout=60)
        self.assertNotEqual(proc.returncode, 0)
        out = proc.stdout + proc.stderr
        self.assertIn(f"artifact missing: {REPO}/custom-tree", out)

    # --- Task 2d: driver fan-out ---

    # Static tier classification (initial; race membership revisits in
    # Step 3 after loaded repeats): A = container-local scratch only,
    # B = shared-tree readers (skip-build) + private-tree builders +
    # the port user, C = quiet serial tail.
    TIER_A = ("test-c-output.sh", "test-c-mutexes.sh")
    TIER_B = ("test-loader.sh", "test-c-abi.sh", "test-consumers.sh",
              "test-client.sh", "test-crypto-routed.sh",
              "test-ossl4-bounds.sh", "test-sim-threaded.sh",
              "test-finalize-race.sh", "test-async-attached.sh",
              "test-async-detached.sh", "test-control-events.sh",
              "test-lifecycle.sh", "test-proxy-parity.sh",
              "test-usdt-live.sh")
    TIER_C = ("test-usdt-bench.sh",)
    PORT_USERS = ("test-proxy-parity.sh",)
    # The c-abi sensitivity leg runs as its own wave unit, last in wave
    # order (its serial position: after every container driver).
    WAVE_LEG = "test-c-abi.sh --negative"
    SKIP_GUARD_DRIVERS = ("test-loader.sh", "test-c-abi.sh",
                          "test-consumers.sh", "test-client.sh",
                          "test-crypto-routed.sh", "test-sim-threaded.sh",
                          "test-finalize-race.sh", "test-async-attached.sh",
                          "test-async-detached.sh", "test-control-events.sh",
                          "test-lifecycle.sh", "test-proxy-parity.sh")
    # Scripts that must NEVER skip their build: tier A has no build
    # lines at all; ossl4/live/bench/make-release rebuild deliberately
    # (private tree or serial tail) and self-normalize flavor.
    NO_SKIP_DRIVERS = ("test-c-output.sh", "test-c-mutexes.sh",
                       "test-ossl4-bounds.sh", "test-usdt-bench.sh",
                       "test-usdt-live.sh", "make-release.sh")

    def tiered_inventory(self):
        inv = self.real_inventory()
        for d in inv["drivers"]:
            if d["role"] != "container":
                continue
            if d["name"] in self.TIER_A:
                d["tier"] = "A"
            elif d["name"] in self.TIER_C:
                d["tier"] = "C"
            else:
                d["tier"] = "B"
            if d["name"] in self.PORT_USERS:
                d["needs_proxy_port"] = True
        return inv

    def driver_markers(self, ev):
        import re
        marks = {}
        mdir = ev / "driver-wave" / "markers"
        for started in mdir.glob("started-*"):
            unit = started.name.removeprefix("started-")
            ended = mdir / f"ended-{unit}"
            marks[unit] = (int(started.read_text()), int(ended.read_text()))
        return marks

    def safe_unit(self, unit):
        import re
        return re.sub(r"[^A-Za-z0-9]", "_", unit)

    def wave_receipt(self, fix):
        return (fix.root / "evidence" / "driver-wave.log").read_text()

    # Tier membership: every inventory driver is classified exactly
    # once — container drivers carry exactly one valid tier, every
    # other role carries none (role-determined, never tiered).
    def test_tier_membership_every_inventory_driver_classified_exactly_once(self):
        inv = json.loads(INVENTORY.read_text())
        got = {"A": set(), "B": set(), "C": set()}
        for d in inv["drivers"]:
            if d["role"] == "container":
                self.assertIn(d.get("tier"), ("A", "B", "C"), d["name"])
                got[d["tier"]].add(d["name"])
            else:
                self.assertNotIn("tier", d, d["name"])
                self.assertNotIn("needs_proxy_port", d, d["name"])
        self.assertEqual(got["A"], set(self.TIER_A))
        self.assertEqual(got["B"], set(self.TIER_B))
        self.assertEqual(got["C"], set(self.TIER_C))
        ports = sorted(n for n in
                       (d["name"] for d in inv["drivers"])
                       if next(d for d in inv["drivers"]
                               if d["name"] == n).get("needs_proxy_port") is True)
        self.assertEqual(ports, sorted(self.PORT_USERS))

    def test_container_driver_without_tier_fails_closed(self):
        inv = self.tiered_inventory()
        for d in inv["drivers"]:
            if d["name"] == "test-loader.sh":
                del d["tier"]
        fix = self.make(inventory=inv)
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("tier", (proc.stdout + proc.stderr).lower())

    def test_container_driver_with_bad_tier_fails_closed(self):
        inv = self.tiered_inventory()
        for d in inv["drivers"]:
            if d["name"] == "test-loader.sh":
                d["tier"] = "Z"
        fix = self.make(inventory=inv)
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("tier", (proc.stdout + proc.stderr).lower())

    def test_noncontainer_driver_with_tier_fails_closed(self):
        inv = self.tiered_inventory()
        for d in inv["drivers"]:
            if d["name"] == "test-demo-image.sh":
                d["tier"] = "B"
        fix = self.make(inventory=inv)
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("tier", (proc.stdout + proc.stderr).lower())

    def test_proxy_port_on_serial_tier_fails_closed(self):
        inv = self.tiered_inventory()
        for d in inv["drivers"]:
            if d["name"] == "test-usdt-bench.sh":
                d["needs_proxy_port"] = True
        fix = self.make(inventory=inv)
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("port", (proc.stdout + proc.stderr).lower())

    def test_proxy_port_on_noncontainer_fails_closed(self):
        inv = self.tiered_inventory()
        for d in inv["drivers"]:
            if d["name"] == "test-demo-image.sh":
                d["needs_proxy_port"] = True
        fix = self.make(inventory=inv)
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("port", (proc.stdout + proc.stderr).lower())

    # Wave semantics: with three slots the stub units overlap in time
    # (three in flight at once) and the step set still passes.
    def test_wave_units_overlap_with_width(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_MAX_SLOTS": "3", "FAKE_DRIVER_SLEEP": "2"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        marks = self.driver_markers(fix.root / "evidence")
        wave = {self.safe_unit(u) for u in
                (*self.TIER_A, *self.TIER_B, self.WAVE_LEG)}
        self.assertTrue(wave <= set(marks), f"wave units must all run: {marks}")
        starts = sorted(marks[u][0] for u in wave)
        ends = sorted(marks[u][1] for u in wave)
        self.assertLess(starts[2], ends[0],
                        f"three wave units must overlap, got: {marks}")

    # The slots=1 override runs the wave strictly one unit at a time
    # (the serial baseline mode): no overlap, same passing verdict,
    # and the width is recorded in the wave receipt.
    def test_wave_serial_with_slots_one(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_MAX_SLOTS": "1", "FAKE_DRIVER_SLEEP": "1"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        marks = self.driver_markers(fix.root / "evidence")
        self.assertEqual(len(marks), len(self.TIER_A) + len(self.TIER_B)
                         + len(self.TIER_C) + 1)
        ordered = sorted(marks.values())
        for (_, prev_end), (start, _) in zip(ordered, ordered[1:]):
            self.assertGreaterEqual(start, prev_end,
                                    f"serial wave units must not overlap: {marks}")
        receipt = self.wave_receipt(fix)
        self.assertIn("slots: 1", receipt)

    # Quiet-bench exclusion: the bench runs after every wave unit ends
    # and never appears in the wave unit list.
    def test_bench_excluded_from_wave(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_MAX_SLOTS": "3", "FAKE_DRIVER_SLEEP": "2"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        marks = self.driver_markers(fix.root / "evidence")
        wave = {self.safe_unit(u) for u in
                (*self.TIER_A, *self.TIER_B, self.WAVE_LEG)}
        bench_start = marks[self.safe_unit("test-usdt-bench.sh")][0]
        for u in wave:
            self.assertGreaterEqual(
                bench_start, marks[u][1],
                f"bench must start after wave unit {u} ends: {marks}")
        units_line = next(line for line in self.wave_receipt(fix).splitlines()
                          if line.startswith("wave units:"))
        self.assertNotIn("test-usdt-bench.sh", units_line)
        self.assertIn("test-proxy-parity.sh", units_line)

    # Unique-port assignment: concurrent proxy users get distinct
    # recorded ports (base+i), visible to the units and in the receipt.
    def test_proxy_ports_unique_across_concurrent_users(self):
        inv = self.tiered_inventory()
        for d in inv["drivers"]:
            if d["name"] == "test-crypto-routed.sh":
                d["needs_proxy_port"] = True
        fix = self.make(inventory=inv, env={"HASKOKI_MAX_SLOTS": "3"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        ev = fix.root / "evidence"
        parity = (ev / "test-proxy-parity.sh.log").read_text()
        crypto = (ev / "test-crypto-routed.sh.log").read_text()
        # Inventory order: crypto-routed precedes proxy-parity.
        self.assertIn("seen-port: 17512", crypto)
        self.assertIn("seen-port: 17513", parity)
        receipt = self.wave_receipt(fix)
        self.assertIn("test-crypto-routed.sh=17512", receipt)
        self.assertIn("test-proxy-parity.sh=17513", receipt)
        docker_log = (fix.root / "docker.log").read_text()
        self.assertIn("--env HASKOKI_PROXY_PORT=17512", docker_log)
        self.assertIn("--env HASKOKI_PROXY_PORT=17513", docker_log)

    def test_proxy_port_default_recorded(self):
        fix = self.make(inventory=self.tiered_inventory())
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        parity = (fix.root / "evidence" / "test-proxy-parity.sh.log").read_text()
        self.assertIn("seen-port: 17512", parity)
        line = next(line for line in fix.manifest().splitlines()
                    if line.startswith("test-proxy-parity.sh "))
        self.assertIn("HASKOKI_PROXY_PORT=17512", line)

    def test_proxy_port_override_honored(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_PROXY_PORT": "18001"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        parity = (fix.root / "evidence" / "test-proxy-parity.sh.log").read_text()
        self.assertIn("seen-port: 18001", parity)
        self.assertIn("test-proxy-parity.sh=18001", self.wave_receipt(fix))

    def test_proxy_port_leading_zero_base_is_decimal(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_PROXY_PORT": "017512"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        parity = (fix.root / "evidence" / "test-proxy-parity.sh.log").read_text()
        self.assertIn("seen-port: 17512", parity)
        self.assertIn("test-proxy-parity.sh=17512", self.wave_receipt(fix))

    def test_proxy_port_leading_zero_with_eight_is_decimal(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_PROXY_PORT": "08000"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        parity = (fix.root / "evidence" / "test-proxy-parity.sh.log").read_text()
        self.assertIn("seen-port: 8000", parity)
        self.assertIn("test-proxy-parity.sh=8000", self.wave_receipt(fix))

    def test_proxy_port_invalid_fails_closed(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_PROXY_PORT": "garbage"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("port", (proc.stdout + proc.stderr).lower())

    def test_proxy_port_out_of_range_fails_closed(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_PROXY_PORT": "70000"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("port", (proc.stdout + proc.stderr).lower())

    # Huge bases must fail closed BEFORE shell arithmetic: 2^64+8000
    # wraps to 8000 in $(( )) while the [ -gt ] checks error out yet
    # fall through, allocating a wrapped in-range port.
    def test_proxy_port_huge_base_rejected_before_arithmetic(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_PROXY_PORT": "18446744073709559616"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("port", (proc.stdout + proc.stderr).lower())
        self.assertNotIn("test-proxy-parity.sh=8000", proc.stdout + proc.stderr)

    def test_proxy_port_max_base_ok(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_PROXY_PORT": "65535"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        parity = (fix.root / "evidence" / "test-proxy-parity.sh.log").read_text()
        self.assertIn("seen-port: 65535", parity)

    def test_proxy_port_just_over_max_rejected(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_PROXY_PORT": "65536"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("port", (proc.stdout + proc.stderr).lower())

    # The magnitude check runs on the zero-stripped value: leading
    # zeros are octal-safe input (fix-1), not magnitude, so a 6-char
    # "008000" still allocates port 8000.
    def test_proxy_port_leading_zero_long_base_ok(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_PROXY_PORT": "008000"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        parity = (fix.root / "evidence" / "test-proxy-parity.sh.log").read_text()
        self.assertIn("seen-port: 8000", parity)

    # base+i overflow: with two port users, base 65535 assigns the
    # second user 65536 and must fail closed before any unit launches.
    def test_proxy_port_base_plus_index_overflow_rejected(self):
        inv = self.tiered_inventory()
        for d in inv["drivers"]:
            if d["name"] == "test-crypto-routed.sh":
                d["needs_proxy_port"] = True
        fix = self.make(inventory=inv,
                        env={"HASKOKI_PROXY_PORT": "65535"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("port", (proc.stdout + proc.stderr).lower())
        self.assertFalse((fix.root / "evidence" / "test-loader.sh.log").exists())

    # Fail closed: a unit that exits 0 but leaves no log misses its
    # step (the serial runner would record PASS rc=0 with an empty
    # hash; the join requires the evidence).
    def test_wave_missing_unit_log_fails_closed(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"FAKE_DRIVER_NOLOG_DRIVER": "test-client.sh"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-client.sh MISS", fix.manifest())
        self.assertIn("test-client.sh: MISSING LOG (fail closed)",
                      self.wave_receipt(fix))

    def test_wave_stale_unit_log_fails_closed(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"FAKE_DRIVER_STALE_DRIVER": "test-client.sh"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-client.sh MISS", fix.manifest())
        self.assertIn("test-client.sh: STALE LOG (fail closed)",
                      self.wave_receipt(fix))

    def test_wave_mismatched_unit_log_fails_closed(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"FAKE_DRIVER_MISMATCH_DRIVER": "test-client.sh"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test-client.sh MISS", fix.manifest())
        self.assertIn("test-client.sh: MISMATCH LOG (fail closed)",
                      self.wave_receipt(fix))

    # Record-time evidence validation: a log that disappears (or turns
    # unreadable) between the join and the manifest record fails the
    # manifest closed — no PASS with an empty digest, ever.
    def test_record_time_missing_log_fails_manifest_closed(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_FAKE_DELETE_JOINED_LOG": "test-client.sh.log"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("missing/unreadable", proc.stdout + proc.stderr)
        self.assertFalse((fix.root / "evidence" / "MANIFEST.txt").exists())

    def test_record_time_unreadable_log_fails_manifest_closed(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_FAKE_UNREADABLE_JOINED_LOG": "test-client.sh.log"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("missing/unreadable", proc.stdout + proc.stderr)
        self.assertFalse((fix.root / "evidence" / "MANIFEST.txt").exists())

    # Join semantics: a failing unit misses its step but every unit
    # still runs and every step is still recorded in inventory order.
    def test_wave_failure_misses_step_but_all_recorded(self):
        import re
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"FAKE_DRIVER_FAIL_DRIVER": "test-client.sh"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        manifest = fix.manifest()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-client.sh "))
        self.assertIn("MISS", line)
        self.assertIn("rc=3", line)
        self.assertIn("pass: 20 miss: 1 blocked: 0", manifest)
        step_lines = [ln for ln in manifest.splitlines()
                      if re.match(r"^[A-Za-z0-9].* (PASS|MISS|BLOCKED) rc=", ln)]
        self.assertEqual(len(step_lines), 21)

    # Private build trees: ossl4 and usdt-live run against shadowed
    # snapshots of the built tree (verified against the pre-verify
    # digests), and the snapshots are RETAINED as replayable evidence
    # (the recorded manifest commands bind them; pruned with the
    # evidence dir by the operator, never auto-deleted).
    def test_private_trees_snapshot_shadow_and_retained(self):
        import hashlib
        fix = self.make(inventory=self.tiered_inventory())
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        docker_log = (fix.root / "docker.log").read_text()
        shadows = [line for line in docker_log.splitlines()
                   if ":/work/dist-newstyle" in line]
        self.assertEqual(len(shadows), 2, docker_log)
        hosts = sorted(line.split(":/work/dist-newstyle")[0].rsplit(" ", 1)[1]
                       for line in shadows)
        self.assertNotEqual(hosts[0], hosts[1])
        for host in hosts:
            self.assertTrue(host.startswith(
                str(fix.root / "evidence" / "driver-trees")), host)
        receipt = self.wave_receipt(fix)
        want = hashlib.sha256(b"fake-module-bytes").hexdigest()
        want_cli = hashlib.sha256(b"fake-client").hexdigest()
        want_probe = hashlib.sha256(b"fake-probe").hexdigest()
        self.assertIn(f"module-sha256={want}", receipt)
        self.assertIn(f"client-sha256={want_cli}", receipt)
        self.assertIn(f"probe-sha256={want_probe}", receipt)
        self.assertIn("snapshot test-ossl4-bounds.sh", receipt)
        self.assertIn("snapshot test-usdt-live.sh", receipt)
        self.assertIn("retained test-ossl4-bounds.sh tree", receipt)
        self.assertIn("retained test-usdt-live.sh tree", receipt)
        self.assertTrue((fix.root / "evidence" / "driver-trees"
                         / "test-ossl4-bounds.sh" / "dist-newstyle").is_dir())
        self.assertTrue((fix.root / "evidence" / "driver-trees"
                         / "test-usdt-live.sh" / "dist-newstyle").is_dir())

    # Skip-build: wave units run with the coordinator env (their own
    # `cabal build all` is already done + verified); the serial tail
    # builds normally.
    def test_skip_build_passed_to_wave_units_only(self):
        fix = self.make(inventory=self.tiered_inventory())
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        ev = fix.root / "evidence"
        for name in ("test-loader.sh", "test-proxy-parity.sh",
                     "test-c-abi-negative.log"):
            self.assertIn("build skipped by coordinator",
                          (ev / (name if name.endswith(".log")
                                 else f"{name}.log")).read_text(), name)
        self.assertIn("build ran",
                      (ev / "test-usdt-bench.sh.log").read_text())
        manifest = fix.manifest()
        loader_line = next(line for line in manifest.splitlines()
                           if line.startswith("test-loader.sh "))
        self.assertIn("HASKOKI_DRIVER_SKIP_BUILD=1", loader_line)
        bench_line = next(line for line in manifest.splitlines()
                          if line.startswith("test-usdt-bench.sh "))
        self.assertNotIn("HASKOKI_DRIVER_SKIP_BUILD", bench_line)

    # Frozen image: wave units launch by the frozen image id, never
    # the mutable tag — a retag between the freeze and a launch cannot
    # redirect the wave (same class as the Task 2b iidfile fix).
    def test_wave_launches_use_frozen_image_id_not_tag(self):
        retag_id = "sha256:" + "cd34" * 16
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"FAKE_INSPECT_IDS": f"{FAKE_IMAGE_ID} {retag_id}"})
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        docker_log = (fix.root / "docker.log").read_text()
        run_lines = [ln for ln in docker_log.splitlines() if "docker run" in ln]
        self.assertTrue(run_lines)
        for ln in run_lines:
            if "scripts/make-release.sh" in ln:
                continue  # serial post-wave step outside the frozen wave
            self.assertNotIn(FAKE_IMAGE, ln, ln)
            self.assertIn(FAKE_IMAGE_ID, ln, ln)
        self.assertNotIn(retag_id, docker_log)
        self.assertIn(f"image id: {FAKE_IMAGE_ID}", fix.manifest())

    # Frozen inputs: the coordinator builds once and verifies the
    # artifacts before any unit launches; an unbuilt tree fails closed
    # with no unit launched.
    def test_wave_preverify_records_all_artifact_digests(self):
        import hashlib
        fix = self.make(inventory=self.tiered_inventory())
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        receipt = self.wave_receipt(fix)
        self.assertIn("module-sha256="
                      + hashlib.sha256(b"fake-module-bytes").hexdigest(), receipt)
        self.assertIn("client-sha256="
                      + hashlib.sha256(b"fake-client").hexdigest(), receipt)
        self.assertIn("probe-sha256="
                      + hashlib.sha256(b"fake-probe").hexdigest(), receipt)

    def test_wave_snapshot_client_digest_mismatch_fails_closed(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_FAKE_CORRUPT_SNAPSHOT": "client"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("digest mismatch", proc.stdout + proc.stderr)
        self.assertFalse((fix.root / "evidence" / "test-loader.sh.log").exists())

    def test_wave_snapshot_probe_digest_mismatch_fails_closed(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"HASKOKI_FAKE_CORRUPT_SNAPSHOT": "probe"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("digest mismatch", proc.stdout + proc.stderr)
        self.assertFalse((fix.root / "evidence" / "test-loader.sh.log").exists())

    # Mid-wave tamper: shared-tree units only read the tree, so any
    # drift in a frozen input (artifact, unit script, proxy daemon)
    # fails closed before the bench.
    def test_wave_midwave_artifact_tamper_fails_closed(self):
        fix = self.make(inventory=self.tiered_inventory())
        cli = next(p for p in (fix.root / "dist-newstyle").rglob("haskoki-client")
                   if p.is_file())
        fix.env["FAKE_DRIVER_TAMPER_PATH"] = str(cli.relative_to(fix.root))
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("inputs changed mid-wave", proc.stdout + proc.stderr)
        self.assertFalse((fix.root / "evidence" / "test-usdt-bench.sh.log").exists())

    def test_wave_midwave_script_tamper_fails_closed(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"FAKE_DRIVER_TAMPER_PATH": "scripts/test-usdt-bench.sh"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("inputs changed mid-wave", proc.stdout + proc.stderr)
        self.assertFalse((fix.root / "evidence" / "test-usdt-bench.sh.log").exists())

    def test_wave_midwave_proxy_tamper_fails_closed(self):
        fix = self.make(inventory=self.tiered_inventory())
        proxydir = fix.root / "proxy"
        proxydir.mkdir()
        (proxydir / "pkcs11-proxy-ng").write_bytes(b"fake-daemon")
        fix.env["HASKOKI_PROXY_DIR"] = str(proxydir)
        fix.env["FAKE_DRIVER_TAMPER_PATH"] = "proxy/pkcs11-proxy-ng"
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("inputs changed mid-wave", proc.stdout + proc.stderr)
        self.assertFalse((fix.root / "evidence" / "test-usdt-bench.sh.log").exists())

    def test_preverify_fails_closed_without_tree(self):
        fix = self.make(inventory=self.tiered_inventory(), plant_tree=False)
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        out = proc.stdout + proc.stderr
        self.assertTrue("no loadable module" in out or "pre-verify" in out, out)
        ev = fix.root / "evidence"
        self.assertFalse((ev / "test-loader.sh.log").exists())
        self.assertFalse((ev / "driver-wave" / "markers").exists())

    def test_prebuild_failure_fails_closed(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"FAKE_PREBUILD_RC": "1"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse((fix.root / "evidence" / "test-loader.sh.log").exists())

    def test_prebuild_runs_through_docker(self):
        fix = self.make(inventory=self.tiered_inventory())
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("cabal build all --enable-tests --enable-benchmarks",
                      (fix.root / "docker.log").read_text())

    # Guard pins: the 12 shared-tree scripts skip their entry build
    # under the coordinator env; the no-skip set keeps building.
    def test_driver_skip_guards_present(self):
        for name in self.SKIP_GUARD_DRIVERS:
            text = (REPO / "scripts" / name).read_text()
            self.assertIn("HASKOKI_DRIVER_SKIP_BUILD", text, name)
            self.assertIn("cabal build all", text, name)
        for name in self.NO_SKIP_DRIVERS:
            text = (REPO / "scripts" / name).read_text()
            self.assertNotIn("HASKOKI_DRIVER_SKIP_BUILD", text, name)

    # Behavioral guard proof on the real loader script: with the env
    # set no cabal invocation happens (the skip line prints); unset,
    # the entry build runs (the guard wraps a live build line).
    def test_loader_skip_build_behavioral(self):
        import stat
        fix = self.make()
        shutil.copy(REPO / "scripts" / "test-loader.sh",
                    fix.root / "scripts" / "test-loader.sh")
        loader_c = fix.root / "tests" / "c"
        loader_c.mkdir(parents=True)
        shutil.copy(REPO / "tests" / "c" / "loader.c", loader_c / "loader.c")
        cabal = fix.root / "bin" / "cabal"
        cabal.write_text("#!/bin/sh\necho \"cabal $*\" >> \"$FAKE_CABAL_LOG\"\nexit 0\n")
        cabal.chmod(cabal.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP
                    | stat.S_IXOTH)

        def run_loader(extra):
            log = fix.root / f"cabal-{len(extra)}.log"
            if log.exists():
                log.unlink()
            env = dict(fix.env, FAKE_CABAL_LOG=str(log))
            env.update(extra)
            proc = subprocess.run(
                ["sh", "scripts/test-loader.sh"], cwd=fix.root,
                env=env, capture_output=True, text=True, timeout=120)
            calls = log.read_text() if log.exists() else ""
            return proc, calls

        proc, calls = run_loader({"HASKOKI_DRIVER_SKIP_BUILD": "1"})
        out = proc.stdout + proc.stderr
        self.assertIn("build skipped by coordinator", out)
        self.assertEqual(calls, "", "skipped build must not invoke cabal")
        proc, calls = run_loader({})
        self.assertIn("cabal build", calls,
                      "unset guard must run the live entry build")

    # Serial parity: a proxy dir without the daemon fails the manifest
    # before any unit launches.
    def test_proxy_dir_without_daemon_fails_closed(self):
        fix = self.make(inventory=self.tiered_inventory())
        proxydir = fix.root / "empty-proxy"
        proxydir.mkdir()
        fix.env["HASKOKI_PROXY_DIR"] = str(proxydir)
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("proxy dir lacks daemon", proc.stdout + proc.stderr)
        self.assertFalse((fix.root / "evidence" / "test-loader.sh.log").exists())

    def driver_replay_cmd(self, fix, name):
        import re
        line = next(line for line in fix.manifest().splitlines()
                    if line.startswith(name + " "))
        found = re.search(r"cmd='((?:[^']|'\\'')*)'", line)
        self.assertIsNotNone(found, line)
        return found.group(1).replace("'\\''", "'")

    # The recorded unit command replays: the manifest cmd= is the
    # executed argv (serial shape plus wave options), so replaying it
    # reproduces the unit outcome.
    def test_recorded_unit_command_replays(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"FAKE_DRIVER_FAIL_DRIVER": "test-client.sh"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        loader_cmd = self.driver_replay_cmd(fix, "test-loader.sh")
        self.assertIn("HASKOKI_DRIVER_SKIP_BUILD=1", loader_cmd)
        replay = subprocess.run(["sh", "-c", loader_cmd], cwd=fix.root,
                                env=fix.env, capture_output=True, text=True,
                                timeout=120)
        self.assertEqual(replay.returncode, 0,
                         f"recorded loader command must replay rc=0:\n{loader_cmd}")
        client_cmd = self.driver_replay_cmd(fix, "test-client.sh")
        replay = subprocess.run(["sh", "-c", client_cmd], cwd=fix.root,
                                env=fix.env, capture_output=True, text=True,
                                timeout=120)
        self.assertEqual(replay.returncode, 3,
                         f"recorded client command must replay the failure:\n{client_cmd}")

    # Fixture/docker parity: the fake refuses a pre-existing cidfile
    # with docker's rc=125 (never silently overwrites), so a recorded
    # command that replays against retained evidence without clearing
    # the cidfile first fails here exactly as it does against docker.
    def test_fake_docker_refuses_preexisting_cidfile_like_docker(self):
        fix = self.make(inventory=self.tiered_inventory())
        cid = fix.root / "stale.cid"
        cid.write_text("stale-id")
        proc = subprocess.run(
            ["docker", "run", "--rm", "--cidfile", str(cid),
             FAKE_IMAGE, "scripts/test-loader.sh"],
            cwd=fix.root, env=fix.env,
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 125, proc.stdout + proc.stderr)
        self.assertIn("container ID file found", proc.stderr)
        self.assertEqual(cid.read_text(), "stale-id")

    # The recorded unit command clears the retained cidfile first
    # (docker rejects existing cidfiles), keeping verbatim replay passing.
    def test_recorded_unit_command_clears_cidfile_first(self):
        fix = self.make(inventory=self.tiered_inventory())
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        cmd = self.driver_replay_cmd(fix, "test-loader.sh")
        self.assertTrue(cmd.startswith("rm -f "), cmd)
        self.assertIn("test-loader.sh.cid' && timeout -s KILL", cmd)

    # The logged pre-build command replays verbatim too: its cidfile
    # is retained evidence and docker refuses existing cidfiles, so
    # the recorded line clears it first like the unit commands.
    def test_recorded_prebuild_command_replays(self):
        fix = self.make(inventory=self.tiered_inventory())
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        log = (fix.root / "evidence" / "driver-wave.log").read_text()
        line = next(ln for ln in log.splitlines()
                    if ln.startswith("pre-build: ") and "docker run" in ln)
        cmd = line[len("pre-build: "):]
        self.assertTrue(cmd.startswith("rm -f "), cmd)
        replay = subprocess.run(["sh", "-c", cmd], cwd=fix.root,
                                env=fix.env, capture_output=True, text=True,
                                timeout=120)
        self.assertEqual(replay.returncode, 0,
                         f"recorded pre-build command must replay rc=0:\n{cmd}")

    # The recorded private-tree commands replay verbatim: the bound
    # snapshots are retained as evidence, so re-running the manifest
    # cmd= reproduces the unit outcome.
    def test_recorded_private_tree_commands_replay(self):
        fix = self.make(inventory=self.tiered_inventory())
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        for name in ("test-ossl4-bounds.sh", "test-usdt-live.sh"):
            cmd = self.driver_replay_cmd(fix, name)
            self.assertIn(":/work/dist-newstyle", cmd)
            replay = subprocess.run(["sh", "-c", cmd], cwd=fix.root,
                                    env=fix.env, capture_output=True, text=True,
                                    timeout=120)
            self.assertEqual(replay.returncode, 0,
                             f"recorded {name} command must replay rc=0:\n{cmd}")

    # Recorded mount args keep exact quoting: paths with spaces replay
    # verbatim (evidence dir and proxy dir both spaced here).
    def test_recorded_commands_replay_with_spaces_in_paths(self):
        import re
        fix = self.make(inventory=self.tiered_inventory())
        ev = fix.root / "ev dir"
        proxydir = fix.root / "proxy dir"
        proxydir.mkdir()
        (proxydir / "pkcs11-proxy-ng").write_bytes(b"fake-daemon")
        fix.env["HASKOKI_EVIDENCE_DIR"] = str(ev)
        fix.env["HASKOKI_PROXY_DIR"] = str(proxydir)
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = (ev / "MANIFEST.txt").read_text()
        for name in ("test-loader.sh", "test-ossl4-bounds.sh",
                     "test-usdt-live.sh", "test-proxy-parity.sh"):
            line = next(ln for ln in manifest.splitlines()
                        if ln.startswith(name + " "))
            found = re.search(r"cmd='((?:[^']|'\\'')*)'", line)
            self.assertIsNotNone(found, line)
            cmd = found.group(1).replace("'\\''", "'")
            replay = subprocess.run(["sh", "-c", cmd], cwd=fix.root,
                                    env=fix.env, capture_output=True, text=True,
                                    timeout=120)
            self.assertEqual(replay.returncode, 0,
                             f"recorded {name} command must replay rc=0:\n{cmd}")

    # Escape-expanding echo must not corrupt the logged pre-build
    # command: under xpg_echo semantics (bash -O xpg_echo) an `echo`
    # logger interprets the literal backslash in a path like
    # "ev dir\cache" (`\c` truncates the line), leaving an unterminated
    # quote that fails `sh -n` and breaks verbatim replay. No rc
    # assertion: the run itself still fails closed later at the
    # private-tree snapshot digest check (sha256sum backslash-escapes
    # the copy path, a pre-existing out-of-scope quirk); the pre-build
    # line is logged before that and must stay intact regardless.
    def test_recorded_prebuild_command_replays_with_backslash_under_xpg_echo(self):
        fix = self.make(inventory=self.tiered_inventory())
        ev = fix.root / "ev dir\\cache"
        fix.env["HASKOKI_EVIDENCE_DIR"] = str(ev)
        fix.env["BASHOPTS"] = "xpg_echo"
        fix.run_runner()
        log = (ev / "driver-wave.log").read_text()
        line = next(ln for ln in log.splitlines()
                    if ln.startswith("pre-build: "))
        cmd = line[len("pre-build: "):]
        self.assertTrue(cmd.startswith("rm -f "), cmd)
        self.assertIn("ev dir\\cache", cmd)
        self.assertIn("docker run", cmd)
        syntax = subprocess.run(["sh", "-n"], input=cmd,
                                cwd=fix.root, env=fix.env,
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(syntax.returncode, 0,
                         f"recorded pre-build command must parse:\n{cmd}\n"
                         f"{syntax.stderr}")
        replay = subprocess.run(["sh", "-c", cmd], cwd=fix.root,
                                env=fix.env, capture_output=True, text=True,
                                timeout=120)
        self.assertEqual(replay.returncode, 0,
                         f"recorded pre-build command must replay rc=0:\n{cmd}")

    # Wave containers never outlive the join: the guard kills the host
    # docker client, but --rm removal happens at container exit, so the
    # join verifies every wave container exited (recorded cid),
    # force-removes survivors, and fails the owning unit closed. The
    # serial tail (bench) starts only with zero wave containers left.
    def test_wave_survivor_container_forced_miss_and_removed(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"FAKE_SURVIVOR_UNITS": "test-client.sh"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        manifest = fix.manifest()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-client.sh "))
        self.assertIn("MISS", line)
        self.assertIn("test-client.sh: SURVIVOR", self.wave_receipt(fix))
        docker_log = (fix.root / "docker.log").read_text()
        self.assertIn("rm -f fakecid-test-client.sh", docker_log)
        # Zero verified after removal: the serial tail still runs.
        self.assertTrue((fix.root / "evidence" / "test-usdt-bench.sh.log").exists())
        self.assertIn("pass: 20 miss: 1 blocked: 0", manifest)

    # An unverifiable sweep fails closed too: when the container
    # listing itself errors (daemon stall/timeout), "zero remaining"
    # is unproven and the bench must not start.
    def test_wave_unlistable_containers_abort_before_bench(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"FAKE_PS_FAIL": "1"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot list wave containers", proc.stdout + proc.stderr)
        self.assertFalse((fix.root / "evidence" / "test-usdt-bench.sh.log").exists())

    def test_wave_unremovable_survivor_aborts_before_bench(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"FAKE_SURVIVOR_UNITS": "test-client.sh",
                             "FAKE_RM_FAIL": "1"})
        proc = fix.run_runner()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("survive force-removal", proc.stdout + proc.stderr)
        self.assertFalse((fix.root / "evidence" / "test-usdt-bench.sh.log").exists())

    def test_wave_join_verifies_container_exit_on_happy_path(self):
        fix = self.make(inventory=self.tiered_inventory())
        proc = fix.run_runner()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        docker_log = (fix.root / "docker.log").read_text()
        self.assertIn("--cidfile", docker_log)
        self.assertIn("--name haskoki-wave-", docker_log)
        self.assertIn("docker ps", docker_log)
        self.assertNotIn("SURVIVOR", self.wave_receipt(fix))

    # The kill guard reaps a log-holding grandchild: the step passes
    # with no survivors.
    def test_stray_holding_driver_log_reaped_by_guard(self):
        fix = self.make(inventory=self.tiered_inventory(),
                        env={"FAKE_DRIVER_STRAY_HOLD": "1"})
        proc = fix.run_runner()
        pids = {}
        mdir = fix.root / "evidence" / "driver-wave" / "markers"
        for pidfile in sorted(mdir.glob("stray-*.pid")):
            pid = self.read_pidfile(pidfile)
            if pid is not None:
                pids[pidfile.name] = pid
        alive = self.reap_strays(pids)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(pids, "stray pids must be recorded before asserting cleanup")
        self.assertEqual(alive, {}, f"wave strays must not survive: {alive}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
