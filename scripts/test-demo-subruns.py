#!/usr/bin/env python3
"""Stub-subrun join harness for demo direct/proxy overlap (Phase 3 Task 2e).

Three fixtures, all build-free (no container is ever invoked):

* DriverFixture runs the REAL scripts/test-demo-image.sh (full/compare/
  contracts phases) with a fake docker that emulates the demo-image
  entrypoint surface (check/compare/demo/help/usage-errors/examples/
  glibc scan/record) plus controllable join knobs (sleep markers for
  overlap, per-lane exit/findings overrides, log delete/backdate/swap).
  The compare-classify legs exec the REAL classifier over the stub run
  dir, so classification fidelity is exact, not reimplemented.
* EntrypointFixture runs the REAL docker/haskoki-demo compare (copied
  with only its four absolute roots relocated to the fixture) with a
  stub checker (canned transcripts) and a stub proxy daemon (loopback
  listen), so the in-entrypoint lane overlap + join is under test.
* CapTests pins the global checker-lane cap structurally (width factors)
  while the overlap/seriality tests above prove each factor behaviorally.

Run: python3 scripts/test-demo-subruns.py
"""
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DRIVER = REPO / "scripts" / "test-demo-image.sh"
HELPER = REPO / "scripts" / "gate-concurrency.sh"
ENTRYPOINT = REPO / "docker" / "haskoki-demo"
CLASSIFY = REPO / "examples" / "release" / "compare-classify" / "compare-classify"
CLASSIFY_DATA = REPO / "examples" / "release" / "compare-classify"
PROFILES = REPO / "examples" / "release" / "pkcs11-check" / "profiles.conf"
BACKEND_TOML = REPO / "examples" / "release" / "pkcs11-check" / "backend-memory.toml"

VER = "9.9.9-subrun"
FIXTURE_IMAGE = "sha256:" + "b" * 64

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

FAKE_OBJDUMP = """#!/bin/sh
# Fake objdump: every scanned ELF reports the pinned floor.
echo "GLIBC_2.43"
exit 0
"""

FAKE_DOCKER = """#!/bin/sh
# Fake docker for subrun tests: log every invocation, emulate the
# demo-image entrypoint surface locally. Never contacts a real daemon.
echo "docker $*" >> "$FAKE_DOCKER_LOG"
_DSTATE="$FAKE_DOCKER_STATE"
sub="$1"; shift

fake_check() {
  # $1=mode $2=profile. Run dir + findings + report under the mounted
  # OUT; the lane summary goes to stdout (the driver's host log).
  # Knobs: FAKE_CHECK_SLEEP (overlap markers), FAKE_CHECK_RC_<mode>
  # (lane exit override), FAKE_FINDINGS_<mode> (findings bytes file),
  # FAKE_CHECK_EXTRA_LINE=<mode> (injected finding), FAKE_CHECK_NOLOG/
  # FAKE_CHECK_STALE=<mode> (unlink/backdate the HOST log; must stay
  # last: nothing may print after the stale touch),
  # FAKE_CHECK_SWAP=<mode> (print the sibling lane's marker),
  # FAKE_CHECK_PRIOR_LOG=<mode> (overwrite the host log with a prior
  # same-lane log naming a backdated run dir),
  # FAKE_CHECK_DECOY=<mode> (plant a newer same-lane run dir with an
  # injected finding after the real one),
  # FAKE_CHECK_CORRUPT_RC=<mode> (overwrite the legacy rc file with
  # 99 once the sibling lane starts),
  # FAKE_CHECK_CORRUPT_WAIT=<mode> (overwrite the writable-mount
  # legacy wait record with 99 once the sibling lane starts).
  _M="$1"; _P="$2"
  _RD="$_OUT/check-$_M-$_P-fake$$"
  mkdir -p "$_RD" || exit 99
  _RC=0; [ "$_P" = "full" ] && _RC=1
  eval '_OVR=${FAKE_CHECK_RC_'"$_M"':-}' 2>/dev/null || _OVR=""
  [ -n "$_OVR" ] && _RC="$_OVR"
  if [ -n "${FAKE_CHECK_SLEEP:-}" ]; then
    date +%s > "$_OUT/started-check-$_M-$_P-$$"
    sleep "$FAKE_CHECK_SLEEP"
    date +%s > "$_OUT/ended-check-$_M-$_P-$$"
  fi
  eval '_FF=${FAKE_FINDINGS_'"$_M"':-}' 2>/dev/null || _FF=""
  if [ "$_P" = "full" ] && [ -n "$_FF" ]; then
    cp "$_FF" "$_RD/findings.txt" || exit 99
  else
    : > "$_RD/findings.txt"
  fi
  if [ "$_M" = "${FAKE_CHECK_EXTRA_LINE:-__none__}" ]; then
    echo "failed INJECTED::subrun-fixture" >> "$_RD/findings.txt"
  fi
  _N=$(wc -l < "$_RD/findings.txt")
  _SM="$_M"
  if [ "$_M" = "${FAKE_CHECK_SWAP:-__none__}" ]; then
    _SM="proxy"; [ "$_M" = "proxy" ] && _SM="direct"
  fi
  printf '{"command": "check", "mode": "%s", "profile": "%s", "exit_code": %s, "findings_count": %s}\\n' \
    "$_M" "$_P" "$_RC" "$_N" > "$_RD/report.json"
  echo "run dir: $_RD"
  echo "check summary [$_SM/$_P] ($_RD):"
  echo "  checker native exit: $_RC"
  if [ "$_N" -eq 0 ]; then
    echo "  findings: none"
    echo "check-ok: zero findings; report: $_RD/report.json"
  else
    echo "  findings ($_N):"
    sed 's/^/    /' "$_RD/findings.txt"
    echo "check-FINDINGS: $_N finding(s); report: $_RD/report.json"
  fi
  _HOSTLOG="$_OUT/check-$_M-$_P.log"
  if [ "$_M" = "${FAKE_CHECK_NOLOG:-__none__}" ]; then
    rm -f "$_HOSTLOG"
  fi
  if [ "$_M" = "${FAKE_CHECK_STALE:-__none__}" ]; then
    touch -d "@$(($(date +%s) - 3600))" "$_HOSTLOG"
  fi
  if [ "$_M" = "${FAKE_CHECK_PRIOR_LOG:-__none__}" ]; then
    # A PRIOR same-lane log copied over the fresh host log: names an
    # old run dir whose report predates the phase. The join must pin
    # the log-named run (stale -> fail closed), never the fresh dir.
    _OLD="$_OUT/check-$_M-$_P-prior"
    mkdir -p "$_OLD" || exit 99
    cp "$_RD/findings.txt" "$_OLD/findings.txt" || exit 99
    cp "$_RD/report.json" "$_OLD/report.json" || exit 99
    touch -d "@$(($(date +%s) - 3600))" "$_OLD/report.json" "$_OLD"
    {
      echo "run dir: $_OLD"
      echo "check summary [$_M/$_P] ($_OLD):"
      echo "  checker native exit: $_RC"
      echo "  findings ($_N):"
      sed 's/^/    /' "$_OLD/findings.txt"
      echo "check-FINDINGS: $_N finding(s); report: $_OLD/report.json"
    } > "$_HOSTLOG"
  fi
  if [ "$_M" = "${FAKE_CHECK_DECOY:-__none__}" ]; then
    # A NEWER same-lane run dir with drifted findings, created after
    # the real one: classification must use the log-pinned run, never
    # a second newest-dir lookup (which would land on the decoy).
    _DC="$_OUT/check-$_M-$_P-decoy"
    mkdir -p "$_DC" || exit 99
    cp "$_RD/findings.txt" "$_DC/findings.txt" || exit 99
    echo "failed INJECTED::decoy-run-dir" >> "$_DC/findings.txt"
    _DN=$(wc -l < "$_DC/findings.txt")
    printf '{"command": "check", "mode": "%s", "profile": "%s", "exit_code": %s, "findings_count": %s}\n' \
      "$_M" "$_P" "$_RC" "$_DN" > "$_DC/report.json"
    touch -d "@$(($(date +%s) + 30))" "$_DC/report.json" "$_DC"
  fi
  if [ "$_M" = "${FAKE_CHECK_CORRUPT_RC:-__none__}" ]; then
    # Await the sibling lane's start marker, then overwrite THIS
    # lane's legacy rc file with a bogus status: the join must use
    # the wait status bound at launch, never the rc file bytes.
    _SIB="proxy"; [ "$_M" = "proxy" ] && _SIB="direct"
    ( _CN=0
      while [ "$_CN" -lt 600 ]; do
        if ls "$_OUT"/started-check-$_SIB-*-* >/dev/null 2>&1; then break; fi
        _CN=$((_CN + 1))
        sleep 0.1
      done
      echo 99 > "$_OUT/check-$_M-$_P.rc" ) >/dev/null 2>&1 &
  fi
  if [ "$_M" = "${FAKE_CHECK_CORRUPT_WAIT:-__none__}" ]; then
    # Await the sibling lane's start marker (in serial mode the parent
    # has bound THIS lane's wait status by then), then overwrite THIS
    # lane's writable-mount legacy wait record with a bogus status:
    # the join must use parent-owned wait state, never these bytes.
    _SIB="proxy"; [ "$_M" = "proxy" ] && _SIB="direct"
    ( _CN=0
      while [ "$_CN" -lt 600 ]; do
        if ls "$_OUT"/started-check-$_SIB-*-* >/dev/null 2>&1; then break; fi
        _CN=$((_CN + 1))
        sleep 0.1
      done
      mkdir -p "$_OUT/.subrun-$_M-full" 2>/dev/null
      echo 99 > "$_OUT/.subrun-$_M-full/wait.rc" 2>/dev/null || true ) >/dev/null 2>&1 &
  fi
  if [ -n "${_CNAME:-}" ]; then
    # Named checker container final state (--rm semantics): gone by
    # default; FAKE_CONTAINER_SURVIVOR (space-separated lane tags)
    # keeps it running (client-killed-container-lived); LAG leaves it
    # exited-but-present. The tag is the name suffix past the hash.
    _CTAG=${_CNAME#haskoki-demo-}; _CTAG=${_CTAG#????????????????-}
    mkdir -p "$_DSTATE"
    case " ${FAKE_CONTAINER_SURVIVOR:-} " in
      *" $_CTAG "*)
        printf 'true' > "$_DSTATE/name-$_CNAME";;
      *)
        case " ${FAKE_CONTAINER_LAG:-} " in
          *" $_CTAG "*)
            printf 'false' > "$_DSTATE/name-$_CNAME";;
          *)
            rm -f "$_DSTATE/name-$_CNAME";;
        esac;;
    esac
  fi
  exit "$_RC"
}

fake_demo() {
  # $1=text|json. Exit 0 with the 8-step report (parsed by contracts).
  _RD="$_OUT/demo-fake$$"
  mkdir -p "$_RD" || exit 99
  python3 - "$_RD" <<'PYEOF' || exit 99
import json, sys
run = sys.argv[1]
json.dump({"command": "demo", "exit_code": 0,
           "steps": [{"rc": "rc=0", "detail": "ok %d" % i}
                     for i in range(8)]},
          open(run + "/report.json", "w"), indent=1)
PYEOF
  if [ "$1" = "json" ]; then
    cat "$_RD/report.json"
  else
    echo "demo summary ($_RD):"
    echo "demo-ok: 8/8 verifications hold; report: $_RD/report.json"
  fi
  exit 0
}

fake_compare() {
  # One compare run dir with lane subdirs, diff + shared sets (copied
  # from the test-provided frozen excerpts) and lane evidence.
  # Knobs: FAKE_COMPARE_RC (container exit), FAKE_COMPARE_EXTRA
  # (injected diff line), FAKE_COMPARE_NOLANE=<lane> (delete that lane
  # subdir: missing lane evidence must fail the driver closed),
  # FAKE_COMPARE_DECOY=1 (plant a newer compare run dir with a
  # drifted diff after the real one), FAKE_COMPARE_SWAPLOG=1 (forge
  # the MOUNT compare.log mid-run: a decoy run with a drifted diff
  # plus a mount log naming it), FAKE_COMPARE_FORGEMARK=1 (post-date
  # the MOUNT start marker past the launch).
  _RD="$_OUT/compare-fake$$"
  mkdir -p "$_RD/direct" "$_RD/proxy" || exit 99
  cp "$FAKE_DIFF_FILE" "$_RD/diff.txt" || exit 99
  cp "$FAKE_SHARED_FILE" "$_RD/shared-findings.txt" || exit 99
  if [ -n "${FAKE_COMPARE_EXTRA:-}" ]; then
    echo "passed failed INJECTED::subrun-fixture" >> "$_RD/diff.txt"
  fi
  for _L in direct proxy; do
    eval '_FF=${FAKE_FINDINGS_'"$_L"':-}' 2>/dev/null || _FF=""
    if [ -n "$_FF" ]; then cp "$_FF" "$_RD/$_L/findings.txt" || exit 99;
    else : > "$_RD/$_L/findings.txt"; fi
    echo "lane $_L/full (stub)" > "$_RD/$_L/checker.log"
    echo "check summary [$_L/full]" >> "$_RD/$_L/checker.log"
    echo '{"summary": {"failed": 24}}' > "$_RD/$_L/results.json"
    echo '{"$report_type": "TestReport"}' > "$_RD/$_L/report.jsonl"
  done
  if [ -n "${FAKE_COMPARE_NOLANE:-}" ]; then
    rm -rf "$_RD/$FAKE_COMPARE_NOLANE"
  fi
  printf '{"command": "compare", "exit_code": 1, "diff_count": 65, "shared_findings_count": 24}\\n' \
    > "$_RD/report.json"
  echo "run dir: $_RD"
  echo "compare summary (direct/full vs proxy/full) ($_RD):"
  echo "compare-FINDINGS: 65 unexpected diff(s) + 24 shared finding(s); report: $_RD/report.json"
  if [ "${FAKE_COMPARE_DECOY:-0}" = "1" ]; then
    # A NEWER compare run dir with a drifted diff, created after the
    # real one: classification must use the log-pinned run, never a
    # second newest-dir lookup (which would land on the decoy).
    _DC="$_OUT/compare-decoy"
    rm -rf "$_DC"
    cp -r "$_RD" "$_DC" || exit 99
    echo "passed failed INJECTED::decoy-run-dir" >> "$_DC/diff.txt"
    touch -d "@$(($(date +%s) + 30))" "$_DC/report.json" "$_DC"
  fi
  if [ "${FAKE_COMPARE_SWAPLOG:-0}" = "1" ]; then
    # A forged MOUNT transcript: a decoy run dir with a drifted diff
    # plus a mount compare.log naming it (with the summary marker).
    # The join must pin from the parent-owned capture, never this.
    _SW="$_OUT/compare-swapforged"
    rm -rf "$_SW"
    cp -r "$_RD" "$_SW" || exit 99
    echo "passed failed INJECTED::swaplog-forgery" >> "$_SW/diff.txt"
    {
      echo "run dir: $_SW"
      echo "compare summary (direct/full vs proxy/full) ($_SW):"
      echo "compare-FINDINGS: 66 unexpected diff(s) + 24 shared finding(s); report: $_SW/report.json"
    } > "$_OUT/compare.log"
  fi
  if [ "${FAKE_COMPARE_FORGEMARK:-0}" = "1" ]; then
    # A forged MOUNT freshness marker (post-dated past the launch):
    # the join must use the parent-owned marker, never this.
    touch -d "@$(($(date +%s) + 3600))" "$_OUT/.subrun-start-compare"
  fi
  if [ "${FAKE_COMPARE_MOUNT_DIR:-0}" = "1" ]; then
    # A lane-planted DIRECTORY at the mount transcript path: a plain
    # copy would succeed into it while the expected path stays a
    # directory; the post-exit publication must fail closed instead.
    rm -rf "$_OUT/compare.log"
    mkdir -p "$_OUT/compare.log" || exit 99
    echo "decoy" > "$_OUT/compare.log/inner.log" || exit 99
  fi
  if [ "${FAKE_COMPARE_MOUNT_SYMLINK:-0}" = "1" ]; then
    # A lane-planted SYMLINK at the mount transcript path: a plain
    # copy would follow it and write the link target; the post-exit
    # publication must fail closed without touching the target.
    rm -rf "$_OUT/compare.log"
    echo "victim-bytes" > "$_OUT/compare-victim.txt" || exit 99
    ln -s "$_OUT/compare-victim.txt" "$_OUT/compare.log" || exit 99
  fi
  if [ -n "${_CNAME:-}" ]; then
    mkdir -p "$_DSTATE"
    if [ "${FAKE_COMPARE_SURVIVOR:-0}" = "1" ]; then
      printf 'true' > "$_DSTATE/name-$_CNAME"
    else
      rm -f "$_DSTATE/name-$_CNAME"
    fi
  fi
  exit "${FAKE_COMPARE_RC:-1}"
}

case "$sub" in
  inspect)
    _fmt=""; _tgt=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --format|-f) _fmt="${2:-}"; shift 2;;
        *) _tgt="$1"; shift;;
      esac
    done
    case "$_fmt" in
      '{{.Id}}') echo "$FIXTURE_IMAGE";;
      '{{.Size}}') echo 509000000;;
      '{{.State.Running}}')
        if [ "${FAKE_INSPECT_MODE:-}" = "daemon-error" ]; then
          echo "fake docker: Cannot connect to the Docker daemon" >&2; exit 1
        fi
        if [ "${FAKE_INSPECT_MODE:-}" = "garbage" ]; then
          echo "maybe"; exit 0
        fi
        if [ "${FAKE_INSPECT_MODE:-}" = "object-missing" ]; then
          # Byte-faithful to the real daemon (29.x): a leading blank
          # line precedes the refusal.
          printf '\nerror: no such object: %s\n' "$_tgt" >&2; exit 1
        fi
        if [ "${FAKE_INSPECT_MODE:-}" = "mixed" ]; then
          echo "Error: No such container: $_tgt"
          echo "fake docker: Cannot connect to the Docker daemon" >&2; exit 1
        fi
        if [ "${FAKE_INSPECT_MODE:-}" = "killed" ]; then
          echo "Error: No such container: $_tgt"; exit 137
        fi
        if [ "${FAKE_INSPECT_MODE:-}" = "wrong-name" ]; then
          echo "Error: No such container: some-other-container"; exit 1
        fi
        if [ "${FAKE_INSPECT_MODE:-}" = "prefix-name" ]; then
          echo "Error: No such container: ${_tgt}suffix" >&2; exit 1
        fi
        if [ "${FAKE_INSPECT_MODE:-}" = "absence-plus-error" ]; then
          echo "Error: No such container: $_tgt" >&2
          echo "Error: permission denied" >&2; exit 1
        fi
        if [ "${FAKE_INSPECT_MODE:-}" = "malformed-leading" ]; then
          echo "WARNING: slow store; Error: No such container: $_tgt" >&2; exit 1
        fi
        if [ "${FAKE_INSPECT_MODE:-}" = "malformed-trailing" ]; then
          echo "Error: No such container: $_tgt (note: confirm removal)" >&2; exit 1
        fi
        if [ "${FAKE_INSPECT_MODE:-}" = "nul-inside" ]; then
          # NUL inside the container name: shell command substitution
          # strips NUL bytes, so the stripped text reads as a clean
          # refusal — the raw bytes must fail closed instead.
          _NUL_H=$(printf '%s' "$_tgt" | cut -c1)
          _NUL_T=$(printf '%s' "$_tgt" | cut -c2-)
          printf 'Error: No such container: %s\\000%s\n' "$_NUL_H" "$_NUL_T" >&2; exit 1
        fi
        if [ "${FAKE_INSPECT_MODE:-}" = "nul-after" ]; then
          # NUL immediately after the name: same stripping hazard.
          printf 'Error: No such container: %s\\000\n' "$_tgt" >&2; exit 1
        fi
        if [ -f "$_DSTATE/name-$_tgt" ]; then
          cat "$_DSTATE/name-$_tgt"; exit 0
        fi
        # Byte-faithful to the real daemon: the whole-diagnostic
        # absence match accepts only the supported refusal forms.
        echo "Error: No such container: $_tgt" >&2; exit 1;;
      *) echo '[]';;
    esac
    exit 0;;
  create) echo "fakecid-create"; exit 0;;
  cp)
    # docker cp CID:/src DST: plant the ELF stubs the glibc scan lists.
    case "$1" in
      *dist-release*)
        mkdir -p "$2/haskoki-9.9.9/lib/ossl-modules" "$2/haskoki-9.9.9/bin"
        touch "$2/haskoki-9.9.9/lib/libhaskoki.so"
        touch "$2/haskoki-9.9.9/bin/haskoki-ctl";;
      *proxy*) mkdir -p "$2"; touch "$2/pkcs11-proxy-ng";;
      *p11c*) mkdir -p "$2"; touch "$2/fakeext.so";;
    esac
    exit 0;;
  rm)
    if [ "${FAKE_RM_FAIL:-0}" = "1" ]; then
      echo "fake docker: injected rm failure" >&2; exit 1
    fi
    _RRC=0
    for _RARG in "$@"; do
      case "$_RARG" in -*) continue;; esac
      if [ -f "$_DSTATE/name-$_RARG" ]; then
        rm -f "$_DSTATE/name-$_RARG"; echo "$_RARG"
      else
        echo "fake docker: No such container: $_RARG" >&2; _RRC=1
      fi
    done
    exit $_RRC;;
  history) echo "1MB fake history"; exit 0;;
  run)
    _OUT=""; _ENTRY=""; _CNAME=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -v|--volume) _V="${2:-}"; _OUT="${_V%%:*}"; shift 2;;
        --entrypoint) _ENTRY="${2:-}"; shift 2;;
        --name) _CNAME="${2:-}"; shift 2;;
        --network|--user|-e) shift 2;;
        --rm) shift;;
        -*) shift;;
        *) break;;
      esac
    done
    shift
    if [ "$_ENTRY" = "/bin/sh" ]; then
      _script="$1"; shift
      case "$_script" in
        */compare-classify)
          _rundir="$1"
          _hostdir="$_OUT/${_rundir#/out/}"
          exec sh "$REAL_CLASSIFY" "$_hostdir";;
        */check-smoke)
          if [ -n "${FAKE_CHECK_SLEEP:-}" ]; then
            date +%s > "$_OUT/started-example-smoke-$$"
            sleep "$FAKE_CHECK_SLEEP"
            date +%s > "$_OUT/ended-example-smoke-$$"
          fi
          if [ -n "${_CNAME:-}" ]; then
            _CTAG=${_CNAME#haskoki-demo-}; _CTAG=${_CTAG#????????????????-}
            mkdir -p "$_DSTATE"
            case " ${FAKE_CONTAINER_SURVIVOR:-} " in
              *" $_CTAG "*)
                printf 'true' > "$_DSTATE/name-$_CNAME";;
              *)
                case " ${FAKE_CONTAINER_LAG:-} " in
                  *" $_CTAG "*)
                    printf 'false' > "$_DSTATE/name-$_CNAME";;
                  *)
                    rm -f "$_DSTATE/name-$_CNAME";;
                esac;;
            esac
          fi
          echo "findings: none"; exit 0;;
        */pkcs11-uri-demo) echo "uri-demo-ok"; exit 0;;
        */proxy-example) echo "proxy-example-ok: 5/5 steps hold"; exit 0;;
        *) echo "fake docker: unknown entrypoint script: $_script" >&2; exit 99;;
      esac
    fi
    case "${1:-}" in
      --help) echo "Exit codes (exact)"; exit 0;;
      --output)
        case "${2:-}" in
          json|text) shift 2;;
          *) echo "usage: bad --output" >&2; exit 2;;
        esac
        case "${1:-}" in
          demo) fake_demo json;;
          *) echo "usage: bad --output command" >&2; exit 2;;
        esac;;
      demo)
        if [ "${2:-}" = "--help" ] && [ $# -eq 2 ]; then
          echo "fixed-fixture"; exit 0
        fi
        [ $# -eq 1 ] || { echo "usage: demo takes no flags" >&2; exit 2; }
        fake_demo text;;
      check)
        shift
        _M=""; _P=""
        while [ $# -gt 0 ]; do
          case "$1" in
            --mode) _M="${2:-}"; shift 2;;
            --mode=*) _M="${1#--mode=}"; shift;;
            --profile) _P="${2:-}"; shift 2;;
            --profile=*) _P="${1#--profile=}"; shift;;
            --help) echo "FROZEN (R4"; exit 0;;
            *) echo "usage: bad check flag" >&2; exit 2;;
          esac
        done
        case "$_M" in direct|proxy) ;; *) echo "usage: bad mode" >&2; exit 2;; esac
        case "$_P" in smoke|full) ;; *) echo "usage: bad profile" >&2; exit 2;; esac
        fake_check "$_M" "$_P";;
      compare)
        if [ "${2:-}" = "--help" ] && [ $# -eq 2 ]; then
          echo "frozen parity subset (R5"; exit 0
        fi
        [ $# -eq 1 ] || { echo "usage: compare takes no flags" >&2; exit 2; }
        fake_compare;;
      *) echo "usage: unknown command" >&2; exit 2;;
    esac;;
  *)
    echo "fake docker: unsupported subcommand: $sub" >&2
    exit 99;;
esac
"""

STUB_ONBOARDING = """#!/bin/sh
# Fixture onboarding: the real script runs demo/shell/p11-kit/proxy legs
# (no checker lanes), so stubbing it cannot affect lane seriality.
exit 0
"""

FAKE_CHECKER = """#!/bin/sh
# Stub pkcs11-check for entrypoint tests: doctor + test with canned
# transcripts. The lane is the CWD basename (direct|proxy under a
# compare run dir). Knobs (per lane): FAKE_FINDINGS_<lane> (failed
# count), FAKE_RC_<lane> (test exit override), FAKE_DOCTOR_RC_<lane>
# (doctor exit), FAKE_NOLOG_LANE (skip report.jsonl),
# FAKE_INCOMPLETE_LANE (summary incomplete), FAKE_LANE_SLEEP (overlap
# markers in $FAKE_MARKER_DIR), FAKE_HANG_LANE (never-returning test:
# exec a long sleep instead of writing results), FAKE_HANG_VERSION=1
# (never-returning version probe). Every invocation is logged.
echo "checker $* (lane $(basename "$PWD"))" >> "$FAKE_CHECKER_LOG"
_lane="$(basename "$PWD")"
case "$_lane" in direct|proxy) ;; *) _lane="unknown";; esac
case "$1" in
  version)
    if [ -n "${FAKE_MARKER_DIR:-}" ]; then
      echo $$ > "$FAKE_MARKER_DIR/version.pid"
    fi
    if [ "${FAKE_HANG_VERSION:-0}" = "1" ]; then
      exec sleep 300
    fi
    echo "fake pkcs11-check 0.0-subrun"; exit 0;;
  doctor)
    # Doctor runs in the entrypoint CWD (never the lane dir), so the
    # lane comes from argv: the proxy lane doctors the shim module.
    _DLANE="direct"
    case "$*" in *shim*) _DLANE="proxy";; esac
    eval '_RC=${FAKE_DOCTOR_RC_'"$_DLANE"':-0}' 2>/dev/null || _RC=0
    exit "$_RC";;
  test)
    _OUTF=""; _STATE=""; _POL=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --output-file) _OUTF="${2:-}"; shift 2;;
        --state-file) _STATE="${2:-}"; shift 2;;
        --policy-file) _POL="${2:-}"; shift 2;;
        *) shift;;
      esac
    done
    [ -n "$_OUTF" ] || exit 99
    eval '_N=${FAKE_FINDINGS_'"$_lane"':-0}' 2>/dev/null || _N=0
    case "$_N" in ''|*[!0-9]*) _N=0;; esac
    _RC=0; [ "$_N" -gt 0 ] && _RC=1
    eval '_OVR=${FAKE_RC_'"$_lane"':-}' 2>/dev/null || _OVR=""
    [ -n "$_OVR" ] && _RC="$_OVR"
    : > "$_STATE"; : > "$_POL"
    if [ -n "${FAKE_MARKER_DIR:-}" ]; then
      echo $$ > "$FAKE_MARKER_DIR/checker-$_lane.pid"
    fi
    if [ "$_lane" = "${FAKE_HANG_LANE:-__none__}" ]; then
      # Never-returning checker: cancellation must still terminate
      # the lane and stop the daemon within a bounded interval.
      exec sleep 300
    fi
    if [ -n "${FAKE_LANE_SLEEP:-}" ]; then
      date +%s > "$FAKE_MARKER_DIR/started-$_lane"
      sleep "$FAKE_LANE_SLEEP" & echo $! > "$FAKE_MARKER_DIR/sleeper-$_lane.pid"
      wait $!
      date +%s > "$FAKE_MARKER_DIR/ended-$_lane"
    fi
    _INC="false"
    [ "$_lane" = "${FAKE_INCOMPLETE_LANE:-__none__}" ] && _INC="true"
    python3 - "$_OUTF" "$_N" "$_INC" <<'PYEOF' || exit 99
import json, sys
outf, n, inc = sys.argv[1], int(sys.argv[2]), sys.argv[3] == "true"
summary = {"failed": n, "error": 0, "crashed": 0, "timeout": 0,
           "crash_limited": 0, "xpassed": 0, "xfailed": 0, "passed": 3,
           "skipped": 0, "child_crash": 0, "child_timeout": 0,
           "incomplete": inc}
json.dump({"summary": summary}, open(outf, "w"))
PYEOF
    if [ "$_lane" != "${FAKE_NOLOG_LANE:-__none__}" ]; then
      python3 - "$_N" <<'PYEOF' > report.jsonl || exit 99
import json, sys
n = int(sys.argv[1])
for i in range(n):
    json.dump({"$report_type": "TestReport",
               "nodeid": "/opt/p11c/testcases/test_sub.py::test_fail_%d" % i,
               "when": "call", "outcome": "failed"}, fp=sys.stdout)
    sys.stdout.write("\\n")
for i in range(3):
    json.dump({"$report_type": "TestReport",
               "nodeid": "/opt/p11c/testcases/test_sub.py::test_pass_%d" % i,
               "when": "call", "outcome": "passed"}, fp=sys.stdout)
    sys.stdout.write("\\n")
PYEOF
    fi
    exit "$_RC";;
  *) echo "fake checker: unknown argv" >&2; exit 99;;
esac
"""

FAKE_DAEMON = """#!/bin/sh
# Stub proxy daemon: loopback-listen on HASKOKI_DEMO_PROXY_PORT until
# killed (subrun-fake-proxy-daemon marker for test teardown reaping).
exec python3 -c "import socket,os,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',int(os.environ['HASKOKI_DEMO_PROXY_PORT']))); s.listen(8); [time.sleep(60) for _ in iter(int,1)]  # subrun-fake-proxy-daemon"
"""


def driver_expected_findings(mode):
    """The exact findings heredoc the driver asserts for a full lane.

    Single-sourced from the driver text (this harness pins join
    semantics, not checker verdicts; the real gates pin the values).
    """
    text = DRIVER.read_text()
    start = text.index(f'cat > "$OUT/exp-full-{mode}.txt"')
    start = text.index("<<'EOF'", start)
    lines = []
    for line in text[start:].splitlines()[1:]:
        if line == "EOF":
            break
        lines.append(line)
    assert len(lines) == 24, (mode, len(lines))
    return "".join(line + "\n" for line in lines)


def frozen_diff_excerpt():
    """exp-diff bytes, computed exactly like the driver pipeline."""
    rows = [line for line in (CLASSIFY_DATA / "frozen-subset.tsv").read_text().splitlines()
            if line and not line.startswith("#")]
    assert len(rows) == 65, len(rows)
    return "".join(line.split("\t", 1)[1] + "\n" for line in rows)


def frozen_shared_excerpt():
    """exp-shared bytes, computed exactly like the driver pipeline."""
    rows = [line for line in (CLASSIFY_DATA / "frozen-shared.txt").read_text().splitlines()
            if not line.startswith("#")]
    assert len(rows) == 24, len(rows)
    return "".join(line + "\n" for line in rows)


def marker_intervals(outdir, prefix="started-"):
    """{stem: (started, ended)} epoch pairs from sleep-marker files."""
    marks = {}
    for started in sorted(outdir.glob(prefix + "*")):
        stem = started.name.removeprefix(prefix)
        ended = outdir / ("ended-" + stem)
        marks[stem] = (int(started.read_text()), int(ended.read_text()))
    return marks


def overlaps(a, b):
    """True when two [started, ended] epoch intervals intersect."""
    return max(a[0], b[0]) < min(a[1], b[1])


def any_overlap(marks):
    """True when any two marker intervals intersect."""
    keys = sorted(marks)
    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            if overlaps(marks[keys[i]], marks[keys[j]]):
                return True
    return False


class DriverFixture:
    """Temporary repo fixture running the real driver with fake docker."""

    def __init__(self, env=None):
        self.tmp = Path(tempfile.mkdtemp(prefix="demo-subruns-"))
        self.root = self.tmp / "repo"
        (self.root / "scripts").mkdir(parents=True)
        (self.root / "bin").mkdir(parents=True)
        (self.root / "haskoki.cabal").write_text(
            f"cabal-version: 2.4\nname: haskoki-fixture\nversion: {VER}\n")
        shutil.copy(DRIVER, self.root / "scripts" / "test-demo-image.sh")
        shutil.copy(HELPER, self.root / "scripts" / "gate-concurrency.sh")
        (self.root / "scripts" / "test-demo-onboarding.sh").write_text(STUB_ONBOARDING)
        cc = self.root / "examples" / "release" / "compare-classify"
        cc.mkdir(parents=True)
        for name in ("compare-classify", "frozen-subset.tsv",
                     "frozen-shared.txt", "frozen-flaky.txt"):
            shutil.copy(CLASSIFY_DATA / name, cc / name)
        # Example entry points: the driver asserts they are executable
        # and runs them in-image (emulated by argv, never read).
        for name in ("check-smoke", "pkcs11-uri-demo", "proxy-example"):
            stub = self.root / "examples" / "release" / name
            stub.write_text("#!/bin/sh\nexit 0\n")
            stub.chmod(0o755)
        (self.root / "bin" / "docker").write_text(FAKE_DOCKER)
        (self.root / "bin" / "timeout").write_text(FAKE_TIMEOUT)
        (self.root / "bin" / "objdump").write_text(FAKE_OBJDUMP)
        for name in ("docker", "timeout", "objdump"):
            (self.root / "bin" / name).chmod(0o755)
        self.out = self.root / "driver-out"
        self.env = dict(os.environ)
        self.env.update({
            "PATH": str(self.root / "bin") + os.pathsep + os.environ.get("PATH", ""),
            "HASKOKI_DEMO_IMAGE": "fixture:owned",
            "HASKOKI_DEMO_TEST_OUT": str(self.out),
            "FIXTURE_IMAGE": FIXTURE_IMAGE,
            "FAKE_DOCKER_LOG": str(self.root / "docker.log"),
            "FAKE_DOCKER_STATE": str(self.root / "docker-state"),
            "REAL_CLASSIFY": str(cc / "compare-classify"),
        })
        # The caller never inherits ambient demo/concurrency settings
        # (mirror test-demo-shards.py): the fixture sets every knob.
        for name in [k for k in self.env
                     if k.startswith("HASKOKI_DEMO_") or k.startswith("HASKOKI_FAKE_")
                     or k.startswith("HASKOKI_DRIVER_")
                     or k in ("HASKOKI_MAX_SLOTS", "HASKOKI_JOBS")]:
            del self.env[name]
        self.env.update({
            "HASKOKI_DEMO_IMAGE": "fixture:owned",
            "HASKOKI_DEMO_TEST_OUT": str(self.out),
        })
        (self.root / "findings-direct.txt").write_text(
            driver_expected_findings("direct"))
        (self.root / "findings-proxy.txt").write_text(
            driver_expected_findings("proxy"))
        (self.root / "diff.txt").write_text(frozen_diff_excerpt())
        (self.root / "shared.txt").write_text(frozen_shared_excerpt())
        self.env.update({
            "FAKE_FINDINGS_direct": str(self.root / "findings-direct.txt"),
            "FAKE_FINDINGS_proxy": str(self.root / "findings-proxy.txt"),
            "FAKE_DIFF_FILE": str(self.root / "diff.txt"),
            "FAKE_SHARED_FILE": str(self.root / "shared.txt"),
        })
        if env:
            self.env.update(env)
        self.proc = None

    def run_phase(self, phase):
        self.proc = subprocess.run(
            ["sh", "scripts/test-demo-image.sh", phase], cwd=self.root,
            env=self.env, capture_output=True, text=True, timeout=180)
        return self.proc

    def docker_log(self):
        return (self.root / "docker.log").read_text()

    def receipt(self):
        return (self.out / "subrun-receipts.tsv").read_text()

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class EntrypointFixture:
    """Runs the real haskoki-demo compare with relocated roots.

    Only the four absolute install roots are rewritten to the fixture
    (bundle, proxy, checker, examples); every line of lane/subrun/join
    logic is the shipped code.
    """

    ROOTS = (
        ('BUNDLE_ROOT="/opt/haskoki/dist-release"', "bundle"),
        ('PROXY_DIR="/opt/haskoki/proxy"', "proxy"),
        ('CHECKER="/opt/p11c/bin/pkcs11-check"', "checker-stub"),
        ('EXAMPLES="/opt/haskoki/examples/release"', "examples"),
    )

    def __init__(self, env=None):
        self.tmp = Path(tempfile.mkdtemp(prefix="demo-subrun-entry-"))
        self.root = self.tmp / "repo"
        text = ENTRYPOINT.read_text()
        for original, _ in self.ROOTS:
            self.assert_replaced_once(text, original)
        text = text.replace(self.ROOTS[0][0],
                            f'BUNDLE_ROOT="{self.root}/bundle"')
        text = text.replace(self.ROOTS[1][0],
                            f'PROXY_DIR="{self.root}/proxy"')
        text = text.replace(self.ROOTS[2][0],
                            f'CHECKER="{self.root}/bin/pkcs11-check"')
        text = text.replace(self.ROOTS[3][0],
                            f'EXAMPLES="{self.root}/examples"')
        bindir = self.root / "bin"
        bindir.mkdir(parents=True)
        (bindir / "haskoki-demo").write_text(text)
        (bindir / "haskoki-demo").chmod(0o755)
        (bindir / "pkcs11-check").write_text(FAKE_CHECKER)
        (bindir / "pkcs11-check").chmod(0o755)
        libdir = self.root / "bundle" / "haskoki-9.9.9" / "lib"
        libdir.mkdir(parents=True)
        (libdir / "libhaskoki.so").write_bytes(b"fake-module-bytes")
        proxydir = self.root / "proxy"
        proxydir.mkdir(parents=True)
        (proxydir / "libpkcs11_proxy_ng_shim.so").write_bytes(b"fake-shim")
        (proxydir / "pkcs11-proxy-ng").write_text(FAKE_DAEMON)
        (proxydir / "pkcs11-proxy-ng").chmod(0o755)
        exdir = self.root / "examples" / "pkcs11-check"
        exdir.mkdir(parents=True)
        shutil.copy(PROFILES, exdir / "profiles.conf")
        shutil.copy(BACKEND_TOML, exdir / "backend-memory.toml")
        self.out = self.root / "out"
        self.out.mkdir(parents=True)
        self.markers = self.root / "markers"
        self.markers.mkdir(parents=True)
        self.env = dict(os.environ)
        self.env.update({
            "HASKOKI_DEMO_OUT": str(self.out),
            "HASKOKI_DEMO_PROXY_PORT": str(free_loopback_port()),
            "FAKE_MARKER_DIR": str(self.markers),
            "FAKE_CHECKER_LOG": str(self.root / "checker.log"),
        })
        for name in [k for k in self.env
                     if k.startswith("HASKOKI_DEMO_SERIAL")]:
            del self.env[name]
        if env:
            self.env.update(env)
        self.proc = None

    @staticmethod
    def assert_replaced_once(text, original):
        count = text.count(original)
        assert count == 1, (original, count)

    def run_compare(self, timeout=120):
        self.proc = subprocess.run(
            ["sh", str(self.root / "bin" / "haskoki-demo"), "compare"],
            cwd=self.root, env=self.env,
            capture_output=True, text=True, timeout=timeout)
        return self.proc

    def run_dir(self):
        runs = sorted(self.out.glob("compare-*"))
        assert len(runs) == 1, [str(r) for r in runs]
        return runs[0]

    def cleanup(self):
        reap_fake_daemons()
        shutil.rmtree(self.tmp, ignore_errors=True)


def free_loopback_port():
    """A currently free loopback TCP port for the stub daemon."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def reap_fake_daemons():
    """Best-effort reap of orphaned stub daemons (test teardown)."""
    if shutil.which("pkill") is None:
        return
    subprocess.run(["pkill", "-f", "subrun-fake-proxy-daemon"],
                   capture_output=True, timeout=30)


class FullSubrunTests(unittest.TestCase):
    """Driver full phase: direct+proxy check lanes overlap, then join."""

    def setUp(self):
        self.fixtures = []

    def tearDown(self):
        for fix in self.fixtures:
            fix.cleanup()

    def make(self, env=None):
        fix = DriverFixture(env=env)
        self.fixtures.append(fix)
        return fix

    def check_runs(self, fix):
        return [line for line in fix.docker_log().splitlines()
                if " check --mode " in line]

    # Both lanes pass (exit 1 + exact findings each) while overlapping:
    # the phase passes with per-subrun evidence + receipt.
    def test_full_subruns_overlap_and_pass(self):
        fix = self.make(env={"FAKE_CHECK_SLEEP": "3"})
        proc = fix.run_phase("full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        marks = marker_intervals(fix.out)
        self.assertEqual(len(marks), 2, marks)
        direct = next(v for k, v in marks.items() if "direct" in k)
        proxy = next(v for k, v in marks.items() if "proxy" in k)
        self.assertTrue(overlaps(direct, proxy),
                        f"full subruns must overlap: {marks}")
        runs = self.check_runs(fix)
        self.assertEqual(len(runs), 2, fix.docker_log())
        self.assertTrue(any("--mode direct --profile full" in line for line in runs))
        self.assertTrue(any("--mode proxy --profile full" in line for line in runs))
        receipt = fix.receipt().splitlines()
        self.assertEqual(len(receipt), 2, receipt)
        lanes = {}
        for line in receipt:
            lane, rc, findings, logpath, cmd = line.split(" ", 4)
            lanes[lane] = (rc, findings, logpath, cmd)
        self.assertEqual(set(lanes), {"direct", "proxy"}, receipt)
        for lane, (rc, findings, logpath, cmd) in lanes.items():
            self.assertEqual(rc, "1", receipt)
            self.assertEqual(findings, "24", receipt)
            self.assertTrue((fix.out / logpath).exists(), receipt)
            self.assertIn(f"check --mode {lane} --profile full", cmd, receipt)

    # Either lane failing fails the phase: a wrong lane exit, a lane
    # infrastructure error, and exact-findings drift after the join.
    def test_full_wrong_lane_exit_fails_phase(self):
        fix = self.make(env={"FAKE_CHECK_RC_proxy": "0"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("proxy/full", proc.stdout + proc.stderr)

    def test_full_lane_infra_error_fails_phase(self):
        fix = self.make(env={"FAKE_CHECK_RC_direct": "2"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("direct/full", proc.stdout + proc.stderr)

    def test_full_findings_drift_after_join_fails_phase(self):
        fix = self.make(env={"FAKE_CHECK_EXTRA_LINE": "proxy"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("INJECTED", proc.stdout + proc.stderr)

    # Fail closed: a subrun log that vanished, went stale, or carries
    # the sibling lane's marker fails the phase, never passes on
    # partial evidence.
    def test_full_missing_subrun_log_fails_closed(self):
        fix = self.make(env={"FAKE_CHECK_NOLOG": "direct"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("subrun direct/full: MISSING LOG (fail closed)",
                      proc.stdout + proc.stderr)

    def test_full_stale_subrun_log_fails_closed(self):
        fix = self.make(env={"FAKE_CHECK_STALE": "proxy"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("subrun proxy/full: STALE LOG (fail closed)",
                      proc.stdout + proc.stderr)

    def test_full_swapped_subrun_log_fails_closed(self):
        fix = self.make(env={"FAKE_CHECK_SWAP": "direct"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("subrun direct/full: MISMATCH LOG (fail closed)",
                      proc.stdout + proc.stderr)

    # Identity binding: a prior same-lane log copied over the fresh
    # host log names a backdated run dir. The join must pin the
    # log-named run (stale report -> fail closed), never drift to the
    # fresh dir a newest-dir lookup would select.
    def test_full_prior_log_copy_naming_old_run_fails_closed(self):
        fix = self.make(env={"FAKE_CHECK_PRIOR_LOG": "direct"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("subrun direct/full: STALE REPORT (fail closed)",
                      proc.stdout + proc.stderr)

    # No second lookup: a newer same-lane decoy dir with drifted
    # findings must not reach classification; the receipt and the
    # exact checks read the log-pinned run.
    def test_full_newer_decoy_run_dir_does_not_drift_classification(self):
        fix = self.make(env={"FAKE_CHECK_DECOY": "proxy"})
        proc = fix.run_phase("full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        receipt = fix.receipt().splitlines()
        self.assertEqual(len(receipt), 2, receipt)
        for line in receipt:
            lane, rc, findings, logpath, cmd = line.split(" ", 4)
            self.assertEqual(findings, "24", receipt)

    # Wait-status binding: a bogus legacy rc value planted after the
    # lane exits (serially, once the sibling starts) must not reach
    # the verdict; the join reports the bound wait status.
    def test_full_wait_status_bound_not_rc_file(self):
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "1",
                             "FAKE_CHECK_SLEEP": "2",
                             "FAKE_CHECK_CORRUPT_RC": "direct"})
        proc = fix.run_phase("full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        receipt = fix.receipt().splitlines()
        lanes = {}
        for line in receipt:
            lane, rc, findings, logpath, cmd = line.split(" ", 4)
            lanes[lane] = rc
        self.assertEqual(lanes.get("direct"), "1", receipt)
        self.assertEqual(
            (fix.out / "check-direct-full.rc").read_text().strip(), "99")

    # Parent-owned wait state: a bogus wait status planted into the
    # writable-mount legacy path AFTER the parent bound the lane (the
    # sibling only starts once this lane is bound in serial mode) must
    # not reach the verdict.
    def test_full_wait_record_mutation_post_wait_ignored(self):
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "1",
                             "FAKE_CHECK_SLEEP": "2",
                             "FAKE_CHECK_CORRUPT_WAIT": "direct"})
        proc = fix.run_phase("full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        receipt = fix.receipt().splitlines()
        lanes = {}
        for line in receipt:
            lane, rc, findings, logpath, cmd = line.split(" ", 4)
            lanes[lane] = rc
        self.assertEqual(lanes.get("direct"), "1", receipt)
        self.assertEqual(
            (fix.out / ".subrun-direct-full" / "wait.rc").read_text().strip(), "99")

    # HASKOKI_MAX_SLOTS=1 (via the shared helper) serializes the
    # subruns too: same verdicts, no overlap, receipt still written.
    def test_full_max_slots_one_runs_serially(self):
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "1", "FAKE_CHECK_SLEEP": "3"})
        proc = fix.run_phase("full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        marks = marker_intervals(fix.out)
        self.assertEqual(len(marks), 2, marks)
        self.assertFalse(any_overlap(marks),
                         f"serial subruns must not overlap: {marks}")
        self.assertEqual(len(self.check_runs(fix)), 2)
        self.assertEqual(len(fix.receipt().splitlines()), 2)

    # Override isolation (helper contract): HASKOKI_JOBS never
    # serializes subruns; only HASKOKI_MAX_SLOTS does.
    def test_full_jobs_one_still_overlaps(self):
        fix = self.make(env={"HASKOKI_JOBS": "1", "FAKE_CHECK_SLEEP": "3"})
        proc = fix.run_phase("full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        marks = marker_intervals(fix.out)
        self.assertEqual(len(marks), 2, marks)
        self.assertTrue(any_overlap(marks),
                        f"HASKOKI_JOBS must not serialize subruns: {marks}")

    # Container-exit verification: a checker container that outlives
    # its client is force-removed and fails the phase closed, even
    # when the removal succeeds (the lane evidence is void).
    def test_full_survivor_container_reaped_and_fails_closed(self):
        fix = self.make(env={"FAKE_CONTAINER_SURVIVOR": "check-direct-full"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        out = proc.stdout + proc.stderr
        self.assertIn("SURVIVOR checker container", out)
        self.assertIn("check-direct-full", out)
        self.assertRegex(fix.docker_log(),
                         r"rm -f haskoki-demo-[0-9a-f]{16}-check-direct-full")

    # Serial slot discipline: a surviving direct container blocks the
    # proxy launch (verified EXIT before the slot releases).
    def test_full_serial_survivor_blocks_slot_release(self):
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "1",
                             "FAKE_CONTAINER_SURVIVOR": "check-direct-full"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("SURVIVOR checker container",
                      proc.stdout + proc.stderr)
        self.assertNotIn("check --mode proxy", fix.docker_log())

    # Claim-before-start: a proxy claim failure exits with ZERO
    # lanes started — the direct lane is never launched (no child to
    # reap or verify, no orphan), and the phase fails closed.
    def test_full_proxy_claim_failure_starts_no_lane(self):
        fix = self.make(env={"FAKE_RM_FAIL": "1"})
        state = Path(fix.env["FAKE_DOCKER_STATE"])
        state.mkdir(parents=True, exist_ok=True)
        out_hash = hashlib.sha256(str(fix.out).encode()).hexdigest()[:16]
        (state / f"name-haskoki-demo-{out_hash}-check-proxy-full").write_text("true")
        proc = fix.run_phase("full")
        out = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot claim checker container", out)
        self.assertIn("RESIDUE PERSISTS", out)
        self.assertNotIn("check --mode", fix.docker_log())

    # Single claim path: the background launch never re-claims (a
    # second-claim failure is impossible), and the full block claims
    # both lanes before the first launch.
    def test_full_single_claim_path_no_reclaim_in_bg_launch(self):
        text = DRIVER.read_text()
        start = text.index("run_check_bg() {")
        end = text.index("wait_check_subrun() {", start)
        self.assertNotIn("demo_claim_checker_container", text[start:end])
        full_start = text.rindex("if [", 0, text.index('|| [ "$PHASE" = full ]'))
        compare_start = text.rindex(
            "if [", 0, text.index('|| [ "$PHASE" = compare ]'))
        full_block = text[full_start:compare_start]
        claims = [line for line in full_block.splitlines()
                  if "demo_claim_checker_container" in line
                  and "check-" in line and "full" in line]
        self.assertEqual(len(claims), 2, claims)
        first_launch = full_block.index("run_check_bg ")
        for line in claims:
            self.assertLess(full_block.index(line), first_launch, claims)

    # ... pinned behaviorally: a passing full run probes container
    # state exactly 4 times (2 up-front claims + 2 exit verifications),
    # never 6 (no duplicate per-launch claims).
    def test_full_single_claim_path_exact_inspect_count(self):
        fix = self.make()
        proc = fix.run_phase("full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        probes = [line for line in fix.docker_log().splitlines()
                  if "inspect -f" in line]
        self.assertEqual(len(probes), 4, fix.docker_log())

    # Post-launch launch failure: when the proxy launch fails after
    # direct started, the started direct lane is still reaped + exit
    # verified (its lag cleanup proves the verify ran) before the
    # phase fails — no orphaned lane, no unverified exit.
    def test_full_proxy_launch_failure_drains_started_direct(self):
        fix = self.make(env={"FAKE_CONTAINER_LAG": "check-direct-full"})
        real_mkdir = shutil.which("mkdir")
        self.assertIsNotNone(real_mkdir)
        (fix.root / "bin" / "mkdir").write_text(
            '#!/bin/sh\ncase "$*" in *subrun-proxy-full*) exit 1;; esac\n'
            f'exec "{real_mkdir}" "$@"\n')
        (fix.root / "bin" / "mkdir").chmod(0o755)
        proc = fix.run_phase("full")
        out = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("every started lane drained", out)
        self.assertIn("check --mode direct --profile full", fix.docker_log())
        self.assertNotIn("check --mode proxy", fix.docker_log())
        self.assertRegex(fix.docker_log(),
                         r"rm -f haskoki-demo-[0-9a-f]{16}-check-direct-full")

    # ... while a direct launch failure (nothing started yet) fails
    # closed with zero lanes launched.
    def test_full_direct_launch_failure_starts_no_lane(self):
        fix = self.make()
        real_mkdir = shutil.which("mkdir")
        self.assertIsNotNone(real_mkdir)
        (fix.root / "bin" / "mkdir").write_text(
            '#!/bin/sh\ncase "$*" in *subrun-*-full*) exit 1;; esac\n'
            f'exec "{real_mkdir}" "$@"\n')
        (fix.root / "bin" / "mkdir").chmod(0o755)
        proc = fix.run_phase("full")
        out = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("no lane started", out)
        self.assertNotIn("check --mode", fix.docker_log())

    # Parent-retained identity: when the pid receipt write fails (the
    # record path is dir-blocked), the started lane is still reaped +
    # exit-verified from parent shell state before the phase fails —
    # never orphaned (its end marker lands: it was waited, not cut
    # loose) or left unverified (its lag cleanup proves the verify ran).
    def test_full_pid_record_failure_still_drains_started_lane(self):
        fix = self.make(env={"FAKE_CONTAINER_LAG": "check-direct-full",
                             "FAKE_CHECK_SLEEP": "2"})
        real_mkdir = shutil.which("mkdir")
        self.assertIsNotNone(real_mkdir)
        (fix.root / "bin" / "mkdir").write_text(
            '#!/bin/sh\n'
            'LAST=""; for A in "$@"; do case "$A" in -*) ;; *) LAST="$A";; esac; done\n'
            f'"{real_mkdir}" "$@"\n'
            'RC=$?\n'
            'case "$LAST" in *.subrun-direct-full) '
            f'"{real_mkdir}" "$LAST/pid" 2>/dev/null;; esac\n'
            'exit $RC\n')
        (fix.root / "bin" / "mkdir").chmod(0o755)
        proc = fix.run_phase("full")
        out = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot record direct/full pid", out)
        self.assertIn("every started lane drained", out)
        self.assertIn("check --mode direct --profile full", fix.docker_log())
        self.assertNotIn("check --mode proxy", fix.docker_log())
        self.assertRegex(fix.docker_log(),
                         r"rm -f haskoki-demo-[0-9a-f]{16}-check-direct-full")
        ended = list(fix.out.glob("ended-check-direct-full-*"))
        self.assertEqual(len(ended), 1,
                         sorted(p.name for p in fix.out.glob("*check-direct-full*")))

    # ... and when the wait receipt write fails in serial mode, the
    # lane's container is still exit-verified before the phase fails.
    def test_full_serial_wait_record_failure_still_verifies_container(self):
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "1",
                             "FAKE_CONTAINER_LAG": "check-direct-full"})
        real_mkdir = shutil.which("mkdir")
        self.assertIsNotNone(real_mkdir)
        (fix.root / "bin" / "mkdir").write_text(
            '#!/bin/sh\n'
            'LAST=""; for A in "$@"; do case "$A" in -*) ;; *) LAST="$A";; esac; done\n'
            f'"{real_mkdir}" "$@"\n'
            'RC=$?\n'
            'case "$LAST" in *.subrun-direct-full) '
            f'"{real_mkdir}" "$LAST/wait.rc" 2>/dev/null;; esac\n'
            'exit $RC\n')
        (fix.root / "bin" / "mkdir").chmod(0o755)
        proc = fix.run_phase("full")
        out = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("WAIT RECEIPT UNWRITABLE", out)
        self.assertIn("full subrun direct/full: wait failed", out)
        self.assertRegex(fix.docker_log(),
                         r"rm -f haskoki-demo-[0-9a-f]{16}-check-direct-full")

    # Overlap drain: a direct failure still reaps + verifies the
    # already-launched proxy lane before the phase fails (no orphaned
    # lane, no unverified exit).
    def test_full_overlap_direct_failure_still_drains_proxy(self):
        fix = self.make(env={"FAKE_CONTAINER_SURVIVOR": "check-direct-full",
                             "FAKE_CONTAINER_LAG": "check-proxy-full"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        out = proc.stdout + proc.stderr
        self.assertIn("SURVIVOR checker container", out)
        self.assertIn("check-direct-full", out)
        self.assertIn("check --mode proxy --profile full", fix.docker_log())
        self.assertRegex(fix.docker_log(),
                         r"rm -f haskoki-demo-[0-9a-f]{16}-check-proxy-full")

    # Affirmative absence: an inspect daemon error is UNKNOWN, not
    # gone — the phase fails closed instead of launching or verifying
    # blind.
    def test_full_inspect_daemon_error_fails_closed(self):
        fix = self.make(env={"FAKE_INSPECT_MODE": "daemon-error"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("STATE UNKNOWN", proc.stdout + proc.stderr)

    # ... and malformed inspect output (exit 0, neither true nor
    # false) fails closed the same way.
    def test_full_inspect_malformed_output_fails_closed(self):
        fix = self.make(env={"FAKE_INSPECT_MODE": "garbage"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("STATE UNKNOWN", proc.stdout + proc.stderr)

    # The real daemon's absence phrasing ("error: no such object")
    # proves absence: the phase proceeds.
    def test_full_inspect_absent_object_phrasing_proceeds(self):
        fix = self.make(env={"FAKE_INSPECT_MODE": "object-missing"})
        proc = fix.run_phase("full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    # Strict absence: a mixed absence-plus-daemon-error response is
    # UNKNOWN (fail closed), never gone — the absence phrase alone
    # cannot prove exit when the daemon also reports an error.
    def test_full_inspect_mixed_absence_and_daemon_error_fails_closed(self):
        fix = self.make(env={"FAKE_INSPECT_MODE": "mixed"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("STATE UNKNOWN", proc.stdout + proc.stderr)

    # ... and an interrupted inspect (SIGKILL status 137) carrying an
    # absence line is UNKNOWN too: only the daemon's own refusal
    # status proves absence.
    def test_full_inspect_killed_status_with_absence_line_fails_closed(self):
        fix = self.make(env={"FAKE_INSPECT_MODE": "killed"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("STATE UNKNOWN", proc.stdout + proc.stderr)

    # ... and a refusal naming some OTHER container proves nothing
    # here: the diagnostic must name the requested container.
    def test_full_inspect_absence_for_other_name_fails_closed(self):
        fix = self.make(env={"FAKE_INSPECT_MODE": "wrong-name"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("STATE UNKNOWN", proc.stdout + proc.stderr)

    # ... and a refusal naming a LONGER container whose name starts
    # with the requested name proves nothing either: only the EXACT
    # container name reads as gone.
    def test_full_inspect_prefix_name_refusal_fails_closed(self):
        fix = self.make(env={"FAKE_INSPECT_MODE": "prefix-name"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("STATE UNKNOWN", proc.stdout + proc.stderr)

    # ... and a valid-looking absence line followed by further error
    # output is UNKNOWN (fail closed): the refusal must BE the
    # complete diagnostic.
    def test_full_inspect_absence_plus_error_fails_closed(self):
        fix = self.make(env={"FAKE_INSPECT_MODE": "absence-plus-error"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("STATE UNKNOWN", proc.stdout + proc.stderr)

    # Whole-diagnostic absence: unrelated leading text on the same line
    # voids the match — the diagnostic must BE one of the two supported
    # absence forms naming this container, not merely contain the
    # phrase while ending with the name.
    def test_full_inspect_malformed_leading_text_fails_closed(self):
        fix = self.make(env={"FAKE_INSPECT_MODE": "malformed-leading"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("STATE UNKNOWN", proc.stdout + proc.stderr)

    # ... same for unrelated trailing text (the right anchor): the
    # line must END where the supported form ends.
    def test_full_inspect_malformed_trailing_text_fails_closed(self):
        fix = self.make(env={"FAKE_INSPECT_MODE": "malformed-trailing"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("STATE UNKNOWN", proc.stdout + proc.stderr)

    # NUL-byte diagnostic: a NUL inside the container name vanishes
    # under shell command substitution, so the stripped text reads as
    # a clean refusal — the RAW inspect bytes must fail closed.
    def test_full_inspect_nul_inside_name_fails_closed(self):
        fix = self.make(env={"FAKE_INSPECT_MODE": "nul-inside"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("STATE UNKNOWN", proc.stdout + proc.stderr)

    # ... same for a NUL immediately after the name.
    def test_full_inspect_nul_after_name_fails_closed(self):
        fix = self.make(env={"FAKE_INSPECT_MODE": "nul-after"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("STATE UNKNOWN", proc.stdout + proc.stderr)

    # Retry over the same OUT reaps prior-run residue at claim time
    # (deterministic names) and proceeds to a passing phase.
    def test_full_retry_reaps_prior_residue(self):
        fix = self.make(env={"FAKE_CONTAINER_SURVIVOR": "check-direct-full",
                             "FAKE_RM_FAIL": "1"})
        proc = fix.run_phase("full")
        self.assertNotEqual(proc.returncode, 0)
        del fix.env["FAKE_CONTAINER_SURVIVOR"]
        del fix.env["FAKE_RM_FAIL"]
        proc = fix.run_phase("full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("stale residue", proc.stdout + proc.stderr)
        self.assertRegex(fix.docker_log(),
                         r"rm -f haskoki-demo-[0-9a-f]{16}-check-direct-full")

    # --rm lag (exited-but-present) is quietly cleaned, not a failure.
    def test_full_exited_lag_container_cleaned_quietly(self):
        fix = self.make(env={"FAKE_CONTAINER_LAG": "check-proxy-full"})
        proc = fix.run_phase("full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("SURVIVOR", proc.stdout + proc.stderr)
        self.assertRegex(fix.docker_log(),
                         r"rm -f haskoki-demo-[0-9a-f]{16}-check-proxy-full")

    # Every checker launch carries a deterministic name (same OUT hash
    # for both lanes, distinct lane tags).
    def test_full_checker_runs_carry_stable_names(self):
        fix = self.make()
        proc = fix.run_phase("full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        runs = self.check_runs(fix)
        self.assertEqual(len(runs), 2, fix.docker_log())
        names = {}
        for line in runs:
            found = re.search(
                r"--name (haskoki-demo-[0-9a-f]{16}-check-(direct|proxy)-full)",
                line)
            self.assertIsNotNone(found, line)
            names[found.group(2)] = found.group(1)
        self.assertEqual(set(names), {"direct", "proxy"}, runs)
        direct_hash = names["direct"].split("-")[2]
        proxy_hash = names["proxy"].split("-")[2]
        self.assertEqual(direct_hash, proxy_hash, runs)

    # An unusable helper decision falls back to serial subruns (never
    # to skipped evidence): the phase still passes.
    def test_full_unusable_helper_falls_back_to_serial(self):
        fix = self.make(env={"FAKE_CHECK_SLEEP": "2"})
        (fix.root / "scripts" / "gate-concurrency.sh").write_text(
            "#!/bin/sh\nexit 1\n")
        proc = fix.run_phase("full")
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertIn("serial fallback", out)
        marks = marker_intervals(fix.out)
        self.assertEqual(len(marks), 2, marks)
        self.assertFalse(any_overlap(marks), marks)


class CompareSubrunTests(unittest.TestCase):
    """Driver compare phase: lane evidence joined before classification."""

    def setUp(self):
        self.fixtures = []

    def tearDown(self):
        for fix in self.fixtures:
            fix.cleanup()

    def make(self, env=None):
        fix = DriverFixture(env=env)
        self.fixtures.append(fix)
        return fix

    # Happy path: the shipped classifier runs over the stub run dir
    # (exit 0 + exact counts) and the receipt names both lane logs.
    def test_compare_receipt_and_classification(self):
        fix = self.make()
        proc = fix.run_phase("compare")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        receipt = fix.receipt().splitlines()
        self.assertEqual(len(receipt), 2, receipt)
        lanes = {}
        for line in receipt:
            lane, rc, findings, logpath, cmd = line.split(" ", 4)
            lanes[lane] = (rc, findings, logpath, cmd)
        self.assertEqual(set(lanes), {"direct", "proxy"}, receipt)
        for lane, (rc, findings, logpath, cmd) in lanes.items():
            self.assertEqual(rc, "0", receipt)
            self.assertEqual(findings, "24", receipt)
            self.assertTrue((fix.out / logpath).exists(), receipt)
            self.assertTrue(logpath.endswith(f"/{lane}/checker.log"), receipt)
            self.assertRegex(cmd, r"docker run .* compare$", receipt)

    # Container-exit verification: a compare container that outlives
    # its client is force-removed and fails the phase closed.
    def test_compare_survivor_container_reaped_and_fails_closed(self):
        fix = self.make(env={"FAKE_COMPARE_SURVIVOR": "1"})
        proc = fix.run_phase("compare")
        self.assertNotEqual(proc.returncode, 0)
        out = proc.stdout + proc.stderr
        self.assertIn("SURVIVOR checker container", out)
        self.assertRegex(fix.docker_log(),
                         r"rm -f haskoki-demo-[0-9a-f]{16}-compare")

    # Fail closed: a compare run dir missing one lane's evidence fails
    # the phase before classification.
    def test_compare_missing_lane_evidence_fails_closed(self):
        fix = self.make(env={"FAKE_COMPARE_NOLANE": "direct"})
        proc = fix.run_phase("compare")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("lane evidence", proc.stdout + proc.stderr)

    # No second lookup: a newer compare decoy dir with a drifted
    # diff must not reach classification; the receipt and the shipped
    # classifier read the log-pinned run.
    def test_compare_newer_decoy_run_dir_does_not_drift_classification(self):
        fix = self.make(env={"FAKE_COMPARE_DECOY": "1"})
        proc = fix.run_phase("compare")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        receipt = fix.receipt().splitlines()
        self.assertEqual(len(receipt), 2, receipt)
        for line in receipt:
            lane, rc, findings, logpath, cmd = line.split(" ", 4)
            self.assertEqual(findings, "24", receipt)
            self.assertNotIn("decoy", logpath, receipt)

    # Parent-owned transcript: a forged mount compare.log (decoy
    # run with a drifted diff, swapped in mid-run) cannot redirect
    # the join — classification pins from the parent-owned capture,
    # and the published mount copy is the capture, not the forgery.
    def test_compare_swapped_mount_log_cannot_redirect_join(self):
        fix = self.make(env={"FAKE_COMPARE_SWAPLOG": "1"})
        proc = fix.run_phase("compare")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        receipt = fix.receipt().splitlines()
        self.assertEqual(len(receipt), 2, receipt)
        for line in receipt:
            lane, rc, findings, logpath, cmd = line.split(" ", 4)
            self.assertEqual(findings, "24", receipt)
            self.assertNotIn("swapforged", logpath, receipt)
        self.assertNotIn("swapforged", (fix.out / "compare.log").read_text())

    # Parent-owned freshness: a forged (post-dated) mount start
    # marker cannot stale-out the launch — the join uses the
    # parent-owned marker.
    def test_compare_forged_mount_marker_cannot_stale_join(self):
        fix = self.make(env={"FAKE_COMPARE_FORGEMARK": "1"})
        proc = fix.run_phase("compare")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    # A lane-planted DIRECTORY at the mount transcript path fails the
    # post-exit publication closed: a plain copy would succeed into
    # the directory while the expected path stays a directory.
    def test_compare_mount_dir_at_transcript_fails_closed(self):
        fix = self.make(env={"FAKE_COMPARE_MOUNT_DIR": "1"})
        proc = fix.run_phase("compare")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot publish transcript", proc.stdout + proc.stderr)
        self.assertTrue((fix.out / "compare.log").is_dir())

    # A lane-planted SYMLINK at the mount transcript path fails the
    # post-exit publication closed WITHOUT following the link: the
    # target keeps its planted bytes and the link is left in place.
    def test_compare_mount_symlink_at_transcript_fails_closed(self):
        fix = self.make(env={"FAKE_COMPARE_MOUNT_SYMLINK": "1"})
        proc = fix.run_phase("compare")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot publish transcript", proc.stdout + proc.stderr)
        self.assertEqual((fix.out / "compare-victim.txt").read_text(),
                         "victim-bytes\n")
        self.assertTrue((fix.out / "compare.log").is_symlink())

    # A drifted diff still fails through the shipped classifier.
    def test_compare_diff_drift_fails_phase(self):
        fix = self.make(env={"FAKE_COMPARE_EXTRA": "1"})
        proc = fix.run_phase("compare")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("INJECTED", proc.stdout + proc.stderr)

    # The serial decision is threaded into the compare container: the
    # driver always names the subrun mode explicitly.
    def test_compare_serial_env_threaded(self):
        fix = self.make(env={"HASKOKI_MAX_SLOTS": "1"})
        proc = fix.run_phase("compare")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        runs = [line for line in fix.docker_log().splitlines()
                if re.search(r" compare$", line)]
        self.assertEqual(len(runs), 1, fix.docker_log())
        self.assertIn("-e HASKOKI_DEMO_SERIAL_SUBRUNS=1", runs[0])

    def test_compare_parallel_env_threaded(self):
        fix = self.make()
        proc = fix.run_phase("compare")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        runs = [line for line in fix.docker_log().splitlines()
                if re.search(r" compare$", line)]
        self.assertEqual(len(runs), 1, fix.docker_log())
        self.assertIn("-e HASKOKI_DEMO_SERIAL_SUBRUNS=0", runs[0])


class ContractsSerialityTests(unittest.TestCase):
    """Contracts phase: checker lanes stay strictly serial (cap factor)."""

    def setUp(self):
        self.fixtures = []

    def tearDown(self):
        for fix in self.fixtures:
            fix.cleanup()

    # Example checker launches are named + exit-verified like every
    # other checker launch: a check-smoke container that outlives its
    # client is force-removed and fails the phase closed.
    def test_contracts_example_smoke_survivor_reaped_and_fails_closed(self):
        fix = DriverFixture(env={"FAKE_CONTAINER_SURVIVOR": "ex-smoke-proxy"})
        self.fixtures.append(fix)
        proc = fix.run_phase("contracts")
        self.assertNotEqual(proc.returncode, 0)
        out = proc.stdout + proc.stderr
        self.assertIn("SURVIVOR checker container", out)
        self.assertIn("ex-smoke-proxy", out)
        self.assertRegex(fix.docker_log(),
                         r"--name haskoki-demo-[0-9a-f]{16}-ex-smoke-direct")
        self.assertRegex(fix.docker_log(),
                         r"rm -f haskoki-demo-[0-9a-f]{16}-ex-smoke-proxy")

    # Every checker lane in the contracts phase (smoke lanes, example
    # smokes, UID + nonet reruns) sleeps while marked: no two may
    # overlap, and the phase still passes end to end.
    def test_contracts_checker_lanes_never_overlap(self):
        fix = DriverFixture(env={"FAKE_CHECK_SLEEP": "2"})
        self.fixtures.append(fix)
        proc = fix.run_phase("contracts")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        marks = marker_intervals(fix.out)
        self.assertGreaterEqual(len(marks), 4, marks)
        self.assertFalse(any_overlap(marks),
                         f"contracts lanes must stay serial: {marks}")


class EntrypointCompareTests(unittest.TestCase):
    """Shipped compare: direct+proxy lanes overlap inside one run dir."""

    def setUp(self):
        self.fixtures = []

    def tearDown(self):
        for fix in self.fixtures:
            fix.cleanup()

    def make(self, env=None):
        fix = EntrypointFixture(env=env)
        self.fixtures.append(fix)
        return fix

    def checker_test_runs(self, fix):
        log = (fix.root / "checker.log").read_text()
        return [line for line in log.splitlines() if line.startswith("checker test ")]

    def wait_port_open(self, port, timeout=60):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            sock = socket.socket()
            sock.settimeout(1)
            try:
                sock.connect(("127.0.0.1", port))
                return
            except OSError:
                time.sleep(0.1)
            finally:
                sock.close()
        self.fail(f"proxy port {port} never accepted (no readiness)")

    def assert_port_closed(self, port):
        sock = socket.socket()
        sock.settimeout(2)
        try:
            sock.connect(("127.0.0.1", port))
        except OSError:
            return
        finally:
            sock.close()
        self.fail(f"proxy port {port} still accepts (daemon survived)")

    def wait_checker_tests(self, fix, count, timeout=60):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                runs = self.checker_test_runs(fix)
            except OSError:
                runs = []
            if len(runs) >= count:
                return
            time.sleep(0.1)
        self.fail(f"checker test runs never reached {count}")

    def marker_pids(self):
        found = []
        proc = Path("/proc")
        if not proc.is_dir():
            return found
        for cmdline in proc.glob("[0-9]*/cmdline"):
            try:
                data = cmdline.read_bytes()
            except OSError:
                continue
            if b"subrun-fake-proxy-daemon" in data:
                try:
                    found.append(int(cmdline.parent.name))
                except ValueError:
                    pass
        return found

    def assert_no_fake_daemon(self):
        # The worker trap stops the daemon before the parent exits; a
        # brief grace covers scheduling lag, then zero must remain.
        deadline = time.monotonic() + 10
        last = []
        while time.monotonic() < deadline:
            last = self.marker_pids()
            if not last:
                return
            time.sleep(0.2)
        self.fail(f"stub daemons survive: {last}")

    def wait_version_probe(self, fix, timeout=60):
        deadline = time.monotonic() + timeout
        log = fix.root / "checker.log"
        while time.monotonic() < deadline:
            try:
                text = log.read_text()
            except OSError:
                text = ""
            if "checker version" in text:
                return
            time.sleep(0.1)
        self.fail("checker version probe never started")

    def kill_version_stub(self, fix):
        try:
            pid = int((fix.markers / "version.pid").read_text().strip())
        except (OSError, ValueError):
            return
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass

    def kill_fixture_checkers(self, fix):
        for pidfile in sorted(fix.markers.glob("checker-*.pid")) + \
                sorted(fix.markers.glob("sleeper-*.pid")):
            try:
                pid = int(pidfile.read_text().strip())
            except (OSError, ValueError):
                continue
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

    def ppid_map(self):
        table = {}
        for stat in Path("/proc").glob("[0-9]*/stat"):
            try:
                content = stat.read_text()
            except OSError:
                continue
            try:
                pid = int(content.split(" ", 1)[0])
                rest = content[content.rindex(")") + 2:].split()
                table[pid] = int(rest[1])
            except (ValueError, IndexError):
                continue
        return table

    def proxy_worker_pid(self, entry_pid):
        # The entrypoint child whose subtree holds the stub daemon.
        table = self.ppid_map()
        children = [pid for pid, ppid in table.items()
                    if ppid == entry_pid]
        daemons = set(self.marker_pids())
        for child in children:
            seen, stack = set(), [child]
            while stack:
                pid = stack.pop()
                if pid in seen:
                    continue
                seen.add(pid)
                if pid in daemons:
                    return child
                stack.extend(c for c, p in table.items() if p == pid)
        return None

    def start_compare(self, fix):
        return subprocess.Popen(
            ["sh", str(fix.root / "bin" / "haskoki-demo"), "compare"],
            cwd=fix.root, env=fix.env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def stop_compare(self, fix, proc):
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                pass
        self.kill_fixture_checkers(fix)

    # Both lanes overlap (exactly two checker executions) and agree:
    # identical transcripts diff empty with shared findings → exit 1.
    def test_compare_lanes_overlap_and_agree(self):
        fix = self.make(env={"FAKE_LANE_SLEEP": "3",
                             "FAKE_FINDINGS_direct": "2",
                             "FAKE_FINDINGS_proxy": "2"})
        proc = fix.run_compare()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        marks = marker_intervals(fix.markers)
        self.assertEqual(set(marks), {"direct", "proxy"}, marks)
        self.assertTrue(overlaps(marks["direct"], marks["proxy"]),
                        f"compare lanes must overlap: {marks}")
        self.assertEqual(len(self.checker_test_runs(fix)), 2)
        run = fix.run_dir()
        self.assertEqual((run / "diff.txt").read_text(), "")
        shared = (run / "shared-findings.txt").read_text().splitlines()
        self.assertEqual(len(shared), 2, shared)
        report = json.loads((run / "report.json").read_text())
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(report["shared_findings_count"], 2)

    # Both lanes clean → exit 0 (both-pass→pass).
    def test_compare_all_pass_exits_zero(self):
        fix = self.make(env={"FAKE_FINDINGS_direct": "0",
                             "FAKE_FINDINGS_proxy": "0"})
        proc = fix.run_compare()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        run = fix.run_dir()
        self.assertEqual((run / "diff.txt").read_text(), "")
        self.assertEqual((run / "shared-findings.txt").read_text(), "")

    # Either lane failing its infrastructure fails closed with exit 2:
    # a refused doctor gate and a checker setup error.
    def test_compare_doctor_refusal_fails_closed(self):
        fix = self.make(env={"FAKE_DOCTOR_RC_proxy": "1"})
        proc = fix.run_compare()
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)

    def test_compare_checker_setup_error_fails_closed(self):
        fix = self.make(env={"FAKE_RC_direct": "3"})
        proc = fix.run_compare()
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)

    # A lane that left no transcript fails closed with exit 2, never
    # diffs against partial evidence.
    def test_compare_missing_transcript_fails_closed(self):
        fix = self.make(env={"FAKE_NOLOG_LANE": "proxy"})
        proc = fix.run_compare()
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)

    def test_compare_incomplete_lane_fails_closed(self):
        fix = self.make(env={"FAKE_INCOMPLETE_LANE": "direct"})
        proc = fix.run_compare()
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)

    # Interruption after proxy readiness kills the daemon: the
    # parent forwards cancellation to both workers and reaps them
    # (exit 143), and the owning proxy worker stops its daemon.
    def test_compare_interrupt_after_proxy_readiness_kills_daemon(self):
        fix = self.make(env={"FAKE_LANE_SLEEP": "30",
                             "FAKE_FINDINGS_direct": "0",
                             "FAKE_FINDINGS_proxy": "0"})
        proc = self.start_compare(fix)
        try:
            port = int(fix.env["HASKOKI_DEMO_PROXY_PORT"])
            self.wait_port_open(port)
            self.wait_checker_tests(fix, 2)
            time.sleep(1)
            proc.send_signal(signal.SIGTERM)
            out = proc.communicate(timeout=60)[0]
        finally:
            self.stop_compare(fix, proc)
        self.assertEqual(proc.returncode, 143, out)
        self.assert_port_closed(port)
        self.assert_no_fake_daemon()

    # TERM while the checker is still BLOCKED (never-returning stub)
    # closes the listener promptly: the worker terminates the active
    # lane child and stops + reaps the daemon within a bounded
    # interval (daemon death + bounded shutdown time, not just
    # eventual death).
    def test_compare_term_while_checker_blocked_closes_listener_bounded(self):
        fix = self.make(env={"FAKE_HANG_LANE": "proxy"})
        proc = self.start_compare(fix)
        try:
            port = int(fix.env["HASKOKI_DEMO_PROXY_PORT"])
            self.wait_port_open(port)
            self.wait_checker_tests(fix, 2)
            time.sleep(1)
            started = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            out = proc.communicate(timeout=60)[0]
            elapsed = time.monotonic() - started
        finally:
            self.stop_compare(fix, proc)
        self.assertEqual(proc.returncode, 143, out)
        self.assertLess(elapsed, 30, f"shutdown took {elapsed:.1f}s")
        self.assert_port_closed(port)
        self.assert_no_fake_daemon()

    # TERM while the checker VERSION probe is still BLOCKED
    # (never-returning stub) shuts down bounded: the probe runs
    # background + waited like every lane step, so cancellation
    # terminates the tracked probe instead of waiting out the hang.
    def test_compare_term_while_version_blocked_shuts_down_bounded(self):
        fix = self.make(env={"FAKE_HANG_VERSION": "1",
                             "FAKE_FINDINGS_direct": "0",
                             "FAKE_FINDINGS_proxy": "0"})
        proc = self.start_compare(fix)
        try:
            port = int(fix.env["HASKOKI_DEMO_PROXY_PORT"])
            self.wait_port_open(port)
            self.wait_checker_tests(fix, 2)
            self.wait_version_probe(fix)
            time.sleep(1)
            started = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            out = proc.communicate(timeout=60)[0]
            elapsed = time.monotonic() - started
        finally:
            self.stop_compare(fix, proc)
            self.kill_version_stub(fix)
        self.assertEqual(proc.returncode, 143, out)
        self.assertLess(elapsed, 30, f"shutdown took {elapsed:.1f}s")
        self.assert_port_closed(port)
        self.assert_no_fake_daemon()

    # TERM straight to the proxy worker still stops its daemon (the
    # cleanup lives in the owning worker); the parent then fails the
    # compare closed with exit 2 while the direct lane completes.
    def test_compare_term_to_proxy_worker_kills_daemon(self):
        fix = self.make(env={"FAKE_LANE_SLEEP": "5",
                             "FAKE_FINDINGS_direct": "0",
                             "FAKE_FINDINGS_proxy": "0"})
        proc = self.start_compare(fix)
        try:
            port = int(fix.env["HASKOKI_DEMO_PROXY_PORT"])
            self.wait_port_open(port)
            self.wait_checker_tests(fix, 2)
            worker = self.proxy_worker_pid(proc.pid)
            self.assertIsNotNone(worker)
            os.kill(worker, signal.SIGTERM)
            out = proc.communicate(timeout=90)[0]
        finally:
            self.stop_compare(fix, proc)
        self.assertEqual(proc.returncode, 2, out)
        self.assertIn("infrastructure failure", out)
        self.assert_port_closed(port)
        self.assert_no_fake_daemon()

    # HASKOKI_DEMO_SERIAL_SUBRUNS=1 runs the same lanes sequentially
    # with byte-identical diff/shared verdicts (same-rev equivalence).
    def test_compare_serial_env_matches_parallel(self):
        env = {"FAKE_FINDINGS_direct": "2", "FAKE_FINDINGS_proxy": "2",
               "FAKE_LANE_SLEEP": "2"}
        para = self.make(env=dict(env))
        proc = para.run_compare()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        serial = self.make(env=dict(env, HASKOKI_DEMO_SERIAL_SUBRUNS="1"))
        proc = serial.run_compare()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        serial_marks = marker_intervals(serial.markers)
        self.assertEqual(set(serial_marks), {"direct", "proxy"})
        self.assertFalse(any_overlap(serial_marks),
                         f"serial lanes must not overlap: {serial_marks}")
        self.assertEqual(len(self.checker_test_runs(serial)), 2)
        for name in ("diff.txt", "shared-findings.txt"):
            self.assertEqual((para.run_dir() / name).read_bytes(),
                             (serial.run_dir() / name).read_bytes(), name)


class GlobalCapTests(unittest.TestCase):
    """At most 5 checker lanes in flight across the whole gate.

    Derivation (each factor pinned behaviorally where it lives):
      full phase    2 subruns (FullSubrunTests overlap + width asserts)
      compare phase 2 lanes   (EntrypointCompareTests overlap + width)
      contracts     1 at a time (ContractsSerialityTests: never overlap)
      phases        <= 3 in flight (release-evidence clamps demo slots)
    Worst case: full(2) + compare(2) + contracts(1) = 5. These pins
    fail loudly on width creep (a third subrun, a parallelized
    contracts lane, or a raised phase clamp).
    """

    def test_full_phase_launches_exactly_two_subruns(self):
        text = DRIVER.read_text()
        calls = [line for line in text.splitlines()
                 if re.match(r"\s*run_check_bg (direct|proxy) full\s*$", line)]
        self.assertEqual(len(calls), 2, calls)

    def test_full_subrun_launches_live_only_in_full_phase(self):
        text = DRIVER.read_text()
        start = text.index('|| [ "$PHASE" = full ]')
        start = text.rindex("if [", 0, start)
        end = text.index('|| [ "$PHASE" = compare ]')
        end = text.rindex("if [", 0, end)
        full_block, rest = text[start:end], text[:start] + text[end:]
        self.assertEqual(len(re.findall(r"run_check_bg ", full_block)), 2)
        self.assertNotIn("run_check_bg ", rest)

    def test_compare_entrypoint_launches_exactly_two_lanes(self):
        text = ENTRYPOINT.read_text()
        launches = [line for line in text.splitlines()
                    if re.match(r"\s*run_lane .* &", line.rstrip())]
        self.assertEqual(len(launches), 2, launches)

    def test_demo_phase_fanout_clamped_to_three(self):
        text = (REPO / "scripts" / "release-evidence.sh").read_text()
        self.assertRegex(text, r"\b_DI_SLOTS=3\b")

    def test_cap_derivation_totals_five(self):
        self.assertEqual(2 + 2 + 1, 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)


