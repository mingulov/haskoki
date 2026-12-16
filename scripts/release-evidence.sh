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
#     container drivers run as one coordinated wave schedule (see the
#     DRIVER-WAVE block): wave P (tiers A+B plus the ABI leg below) at
#     the gate-concurrency.sh width over frozen inputs (one coordinator
#     pre-build + verified artifacts; wave units skip their entry
#     build; private-tree units build in a digest-verified snapshot;
#     each port user gets a unique recorded HASKOKI_PROXY_PORT), then
#     the width-1 serial tail (tier C: the quiet bench). Every wave
#     unit runs in its own session under its own kill guard with a
#     fresh log + rc + cmd + cid files and a unique container name per
#     run; the join waits for all, requires fresh joined evidence per
#     unit, verifies every container exited (survivors are force-
#     removed and fail the unit; the bench starts only with zero wave
#     containers left), and records one manifest line per driver in
#     inventory order with rehashed digests;
#   * the ABI sensitivity leg (`test-c-abi.sh --negative`) runs
#     INSIDE the container as the last wave-P unit and is recorded as
#     its own manifest line in its serial position (a leg, not a 16th
#     driver);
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
#     full/compare additionally contribute one SUBRUN manifest line per
#     direct/proxy lane (command, exit, findings, rehashed lane-log
#     digest) from the phase subrun receipt - informational, like the
#     NESTED lines (the 21-step inventory is unchanged); a passed phase
#     with an unusable receipt fails the step closed;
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
#   HASKOKI_PROXY_PORT    loopback listener port base for wave port users
#                         (default 17512; user i gets base+i, recorded)
#   HASKOKI_DRIVER_GUARD_SECS
#                         per-unit kill-guard backstop seconds (default 2100)
#   HASKOKI_IMAGE         toolchain image (default haskoki-dev:ghc-9.10.3)
#   HASKOKI_INSTALL_IMAGE bare install image (default ubuntu:26.04)
#
# Exit status: 0 iff every driver + build + both host tests pass. A
# failed bundle build marks the dependent install BLOCKED (still a
# miss overall) while independent drivers keep their own evidence.
#
# Split phases (stage-1 fast lane; the SAME shared phase functions run
# in every entry -- no forked logic):
#   scripts/release-evidence.sh                                # both, S=full
#   scripts/release-evidence.sh --emit-bundle DIR --scope full # build+stage
#   scripts/release-evidence.sh --evidence-only DIR --scope full
# --emit-bundle builds + stages only, writes <DIR>/bundle-handoff.env
# (BUNDLE_TREE/STAGED_ARCHIVE/TREE_DIGEST/TREE_MANIFEST/
# ARCHIVE_DIGEST/BUILD_STATUS/BUILD_LOG) and exits; --evidence-only
# validates the handoff (recompute + byte-compare, BUILD_STATUS==ok +
# archive digest recomputed-equal) and runs drivers/install/manifest.
# The scope flag is REQUIRED on both and both scopes must be EQUAL
# (the evidence phase compares against the emit record; mismatch fails
# closed). The value threads to the driver enumeration only (an
# explicit non-full scope overrides the driver selector); header
# emission lands with the writer. No-arg dispatches
# through BOTH phases in-process with S=full injected, so the
# qualification fallback call shape keeps working bit-for-bit. Order is
# frozen: emit (+usdt build) BEFORE evidence (waves rebuild default
# fresh); the fast lane + install consume COPIED tree bytes only.
set -u

HERE=$(dirname "$0")
PKG="$HERE/.."
cd "$PKG" || exit 1
# Step-manifest shared snippet (sourced when present; contexts whose
# copy predates it -- the frozen test-release-evidence.py fixture
# allowlist copies only this file + gate-concurrency.sh -- run in
# legacy shape without step-manifest entries. Receipts without a
# step-manifest are never accepted by the stage 4 verifier, so the
# degradation fails closed at verification time.
if [ -f "scripts/step-manifest.sh" ]; then
  . "scripts/step-manifest.sh"
fi

IMAGE="${HASKOKI_IMAGE:-haskoki-dev:ghc-9.10.3}"
INSTALL_IMAGE="${HASKOKI_INSTALL_IMAGE:-ubuntu:26.04}"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
EVIDENCE_DIR="${HASKOKI_EVIDENCE_DIR:-}"
DRIVER_TIMEOUT=1800
INVENTORY="scripts/driver-inventory.json"

fail() {
  echo "FAIL: $1"
  exit 1
}

# Phase argv (frozen shapes; no-arg dispatches both in-process).
PHASE_DIR=""
PHASES="emit evidence"
SCOPE_REQ="full"
if [ $# -gt 0 ]; then
  if [ $# -eq 4 ] && [ "$1" = "--emit-bundle" ] && [ "$3" = "--scope" ] \
      && [ -n "$2" ]; then
    PHASE_DIR="$2"; PHASES="emit"; SCOPE_REQ="$4"
  elif [ $# -eq 4 ] && [ "$1" = "--evidence-only" ] && [ "$3" = "--scope" ] \
      && [ -n "$2" ]; then
    PHASE_DIR="$2"; PHASES="evidence"; SCOPE_REQ="$4"
  elif [ $# -eq 4 ] && [ "$1" = "--check-bundle" ] && [ "$3" = "--scope" ] \
      && [ -n "$2" ]; then
    PHASE_DIR="$2"; PHASES="check"; SCOPE_REQ="$4"
  elif [ $# -eq 2 ] && [ "$1" = "--scope" ] && [ -n "$2" ]; then
    # Direct both-phases run with an explicit scope (the qualification
    # fallback passes --scope release-evidence-fallback); same
    # in-process dispatch as no-arg, no default scope injected.
    SCOPE_REQ="$2"
  else
    echo "usage: $0 [--emit-bundle DIR --scope S | --evidence-only DIR --scope S | --check-bundle DIR --scope S | --scope S]" >&2
    exit 2
  fi
fi
[ -n "$SCOPE_REQ" ] || fail "scope required (--scope S)"
# Minimal scope vocabulary (argv shape only; the cell vocabulary is
# defined where cells run): full, the fallback scope, driver:<cell>.
case "$SCOPE_REQ" in
  full|release-evidence-fallback) ;;
  driver:*)
    [ -n "${SCOPE_REQ#driver:}" ] \
      || fail "scope cell empty: [$SCOPE_REQ]"
    ;;
  *) fail "scope unknown: [$SCOPE_REQ]" ;;
esac
if [ -n "$PHASE_DIR" ]; then
  EVIDENCE_DIR="$PHASE_DIR"
elif [ -z "$EVIDENCE_DIR" ]; then
  # Exclusive allocation: a timestamp-only name lets two same-second
  # runs share one dir.
  mkdir -p "$PWD/dist-release-evidence" \
    || fail "cannot create $PWD/dist-release-evidence"
  EVIDENCE_DIR=$(mktemp -d "$PWD/dist-release-evidence/$STAMP.XXXXXX") \
    || fail "cannot allocate evidence dir"
fi
# A relative dir (flag or env) resolves against this checkout (the cd
# above), absolutely, BEFORE any phase cds elsewhere: the digest
# helper + manifest outputs must not resolve against the bundle tree.
case "$EVIDENCE_DIR" in
  /*) ;;
  *) EVIDENCE_DIR="$PWD/$EVIDENCE_DIR" ;;
esac
# Pre-prerequisite invalidation (stale refusal): EVERY valid emit
# invocation (standalone --emit-bundle AND no-arg dispatch, which
# contains the emit phase) invalidates the prior handoff BEFORE any
# prerequisite check (rev validation, inventory, image identity). A
# failed emit must never leave the previous handoff usable: without
# this, an inspect failure exits before phase_emit_bundle's cleanup
# and a later --evidence-only resumes the stale bytes. Evidence-only
# never invalidates (it consumes the handoff).
case "$PHASES" in
  *emit*)
    rm -rf "$EVIDENCE_DIR/bundle-handoff.env" \
      "$EVIDENCE_DIR/make-release.sh.rc" \
      "$EVIDENCE_DIR/make-release.sh.cmd" \
      "$EVIDENCE_DIR/tree.manifest" \
      "$EVIDENCE_DIR/emit-scope" 2>/dev/null
    ;;
esac
# Banked source rev (run-gates derives it from run-request.json; the
# manifest + bundle build use it instead of rev-parse when set).
case "${HASKOKI_SOURCE_REV:-}" in
  "") ;;
  *)
    case "$HASKOKI_SOURCE_REV" in *[!0-9a-f]*)
      fail "bad HASKOKI_SOURCE_REV (want 40 hex)" ;;
    esac
    [ "${#HASKOKI_SOURCE_REV}" -eq 40 ] \
      || fail "bad HASKOKI_SOURCE_REV (want 40 hex)"
    ;;
esac
# ONE ROOT PER BUILD PHASE (frozen): the wave searches the DEFAULT
# root, ALWAYS dist-newstyle (the bundle phase owns its own root).
DEFAULT_BUILD_DIR="dist-newstyle"

command -v docker >/dev/null 2>&1 || fail "docker required (host invocation)"
command -v timeout >/dev/null 2>&1 || fail "timeout required (host invocation)"
command -v setsid >/dev/null 2>&1 || fail "setsid required (host invocation)"
command -v python3 >/dev/null 2>&1 || fail "python3 required (inventory validation)"
[ -f "$INVENTORY" ] || fail "driver inventory missing: $INVENTORY"

# Validate the inventory and cover every test-*.sh exactly once. Prints
# shell assignments (names are charset-restricted, so eval is safe);
# any drift/invalid entry fails the manifest before anything runs.
# INVENTORY-PARSE-BEGIN -- extractable with DRIVER-WAVE for standalone
# wave runs (needs INVENTORY + fail() from the caller).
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
tiers = {}
ports = []
for i, d in enumerate(drivers):
    if not isinstance(d, dict):
        die(f"entry {i} is not an object")
    name, role, parent = d.get("name"), d.get("role"), d.get("parent")
    tier, port = d.get("tier"), d.get("needs_proxy_port", False)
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
    if port is None:
        port = False
    if port is not True and port is not False:
        die(f"{name}: bad needs_proxy_port: {port!r}")
    if role == "container":
        if tier not in ("A", "B", "C"):
            die(f"{name}: container driver needs tier A/B/C, got {tier!r}")
        tiers[name] = tier
        if port is True:
            if tier == "C":
                die(f"{name}: serial-tier driver cannot take a wave port")
            ports.append(name)
    else:
        if tier is not None:
            die(f"{name}: non-container driver must not carry a tier")
        if port is True:
            die(f"{name}: non-container driver must not take a wave port")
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
print(f"FULL_ORDER='{' '.join(n for n in order if seen[n][0] in ('container', 'host', 'nested'))}'")
for tier in ("A", "B", "C"):
    members = [n for n in order if tiers.get(n) == tier]
    print(f"TIER_{tier}='{' '.join(members)}'")
print(f"PORT_USERS='{' '.join(ports)}'")
PYEOF
) || fail "driver inventory invalid (see above)"
eval "$INV_OUT"
# INVENTORY-PARSE-END

# Driver selection (frozen interface): HASKOKI_DRIVER_SET=timed runs
# the 7 timed-deterministic container drivers plus the ABI leg the
# wave schedule appends itself; host/nested legs are full-only, so a
# timed run enumerates no install, demo, or nested child. Absent means
# the legacy full default; anything else refuses. The selector
# applies ONLY when scope==full: an explicit --scope
# (release-evidence-fallback, driver:<cell>) overrides it and keeps
# the whole-inventory enumeration.
TIMED_CONTAINER_DRIVERS="test-loader.sh test-c-abi.sh test-c-output.sh test-c-mutexes.sh test-consumers.sh test-client.sh test-ossl4-bounds.sh"
_DRIVER_SET="${HASKOKI_DRIVER_SET-full}"
case "$_DRIVER_SET" in
  timed|full) ;;
  *) fail "bad HASKOKI_DRIVER_SET (want timed|full): [$_DRIVER_SET]" ;;
esac
DRIVERS_TIMED=0
if [ "$_DRIVER_SET" = "timed" ] && [ "$SCOPE_REQ" = "full" ]; then
  DRIVERS_TIMED=1
fi
if [ "$DRIVERS_TIMED" = "1" ]; then
  _SEL_CONTAINER=""
  for _d in $CONTAINER_DRIVERS; do
    case " $TIMED_CONTAINER_DRIVERS " in
      *" $_d "*) _SEL_CONTAINER="$_SEL_CONTAINER${_SEL_CONTAINER:+ }$_d" ;;
    esac
  done
  CONTAINER_DRIVERS="$_SEL_CONTAINER"
  _SEL_A=""
  for _d in $TIER_A; do
    case " $TIMED_CONTAINER_DRIVERS " in
      *" $_d "*) _SEL_A="$_SEL_A${_SEL_A:+ }$_d" ;;
    esac
  done
  TIER_A="$_SEL_A"
  _SEL_B=""
  for _d in $TIER_B; do
    case " $TIMED_CONTAINER_DRIVERS " in
      *" $_d "*) _SEL_B="$_SEL_B${_SEL_B:+ }$_d" ;;
    esac
  done
  TIER_B="$_SEL_B"
  _SEL_C=""
  for _d in $TIER_C; do
    case " $TIMED_CONTAINER_DRIVERS " in
      *" $_d "*) _SEL_C="$_SEL_C${_SEL_C:+ }$_d" ;;
    esac
  done
  TIER_C="$_SEL_C"
  _SEL_PORTS=""
  for _d in $PORT_USERS; do
    case " $TIMED_CONTAINER_DRIVERS " in
      *" $_d "*) _SEL_PORTS="$_SEL_PORTS${_SEL_PORTS:+ }$_d" ;;
    esac
  done
  PORT_USERS="$_SEL_PORTS"
  HOST_DRIVERS=""
  NESTED_DRIVERS=""
fi

mkdir -p "$EVIDENCE_DIR" || fail "cannot create $EVIDENCE_DIR"
# The emit scope record (cross-phase equality input): every emit
# invocation records its scope before any prerequisite can fail, so a
# later evidence phase proves (or refuses) scope equality against the
# emit that actually ran.
case "$PHASES" in
  *emit*)
    printf '%s\n' "$SCOPE_REQ" >"$EVIDENCE_DIR/emit-scope" \
      || fail "cannot record emit scope"
    # The emit attempt identity: a fresh 128-bit id per emit
    # invocation, recorded before any prerequisite can fail. The
    # gate-fragment binding (see step-manifest.sh) honors ONLY
    # fragments bound to this attempt, so rotating it here
    # invalidates any prior association -- including on emits
    # that fail later (a failed emit must never leave the
    # previous bindings usable, like the handoff above).
    _EMIT_ATTEMPT_ID=$(python3 -c \
      'import secrets,sys; sys.stdout.write(secrets.token_hex(16))' \
      2>/dev/null) || fail "cannot mint emit attempt"
    case "$_EMIT_ATTEMPT_ID" in
      *[!0-9a-f]*|"") fail "cannot mint emit attempt" ;;
      *) [ "${#_EMIT_ATTEMPT_ID}" -eq 32 ] \
        || fail "cannot mint emit attempt" ;;
    esac
    printf '%s\n' "$_EMIT_ATTEMPT_ID" >"$EVIDENCE_DIR/emit-attempt" \
      || fail "cannot record emit attempt"
    # The emit-time fragment snapshot: the exact bytes the new
    # attempt saw (`none` when no fragment exists yet). The
    # binding check refuses unmarked bytes identical to this
    # snapshot (a stale fragment under a fresh attempt) while
    # bytes that grew after it stay live (post-emit gate
    # appends). Recorded beside the attempt, under the same
    # pre-prerequisite discipline (a failed emit still
    # invalidates).
    _EMIT_FRAG_SNAP="none"
    if [ -s "$EVIDENCE_DIR/run-gates-rows.txt" ]; then
      _EMIT_FRAG_RAW=$(sha256sum "$EVIDENCE_DIR/run-gates-rows.txt" \
        2>/dev/null) || fail "cannot record emit fragment"
      _EMIT_FRAG_SNAP=${_EMIT_FRAG_RAW%% *}
      case "$_EMIT_FRAG_SNAP" in
        *[!0-9a-f]*|"") fail "cannot record emit fragment" ;;
        *) [ "${#_EMIT_FRAG_SNAP}" -eq 64 ] \
          || fail "cannot record emit fragment" ;;
      esac
    fi
    # The pre-rotation snapshot (for the binding veto below --
    # read before the new snapshot lands).
    _EMIT_FRAG_OLD=""
    _EMIT_FRAG_OLD_HAD=""
    if [ -f "$EVIDENCE_DIR/emit-fragment" ]; then
      _EMIT_FRAG_OLD_HAD=1
      _EMIT_FRAG_OLD=$(cat "$EVIDENCE_DIR/emit-fragment" \
        2>/dev/null) || _EMIT_FRAG_OLD="garbage"
      [ -n "$_EMIT_FRAG_OLD" ] || _EMIT_FRAG_OLD="garbage"
    fi
    printf '%s\n' "$_EMIT_FRAG_SNAP" >"$EVIDENCE_DIR/emit-fragment" \
      || fail "cannot record emit fragment"
    # The pre-handoff prefix binding: a gate-owned emit records
    # (attempt, prefix digest) in emit-bind, under the same
    # pre-prerequisite discipline (a failed emit still records
    # it, and the permit needs no handoff). Reset + fold honor
    # an exact match even when the bytes are
    # snapshot-identical -- the cancel-before-post-emit-appends
    # shape. All three arms must hold, else the emit reconciles
    # (removes) any stale binding: the gate's per-run ownership
    # token is present and well-formed (run-gates.sh mints it
    # and passes it ONLY to its internal emit call; the driver
    # selector selects drivers and proves nothing about
    # ownership), the manifest holds gate bindings only (any
    # evidence line proves a prior evidence phase), and the
    # prefix is fresh to this emit (the pre-rotation snapshot
    # never saw these bytes). A binding write failure fails the
    # emit, like the attempt + snapshot records.
    _EMIT_BIND_OK=""
    _EMIT_GATE_TOKEN="${HASKOKI_GATE_EMIT_TOKEN:-}"
    case "$_EMIT_GATE_TOKEN" in
      *[!0-9a-f]*|"") _EMIT_GATE_TOKEN="" ;;
      *) [ "${#_EMIT_GATE_TOKEN}" -eq 32 ] \
        || _EMIT_GATE_TOKEN="" ;;
    esac
    if [ -n "$_EMIT_GATE_TOKEN" ] \
        && [ "$_EMIT_FRAG_SNAP" != "none" ]; then
      _EMIT_BIND_FRESH=""
      if [ -z "$_EMIT_FRAG_OLD_HAD" ]; then
        _EMIT_BIND_FRESH=1
      else
        case "$_EMIT_FRAG_OLD" in
          none) _EMIT_BIND_FRESH=1 ;;
          *[!0-9a-f]*|"") ;;
          *)
            if [ "${#_EMIT_FRAG_OLD}" -eq 64 ] \
                && [ "$_EMIT_FRAG_OLD" != "$_EMIT_FRAG_SNAP" ]; then
              _EMIT_BIND_FRESH=1
            fi
            ;;
        esac
      fi
      if [ -n "$_EMIT_BIND_FRESH" ]; then
        _EMIT_BIND_SHAPE=$(python3 - "$EVIDENCE_DIR" 2>/dev/null \
          <<'PYEOF' || echo MIXED
import os, sys
root = sys.argv[1]
try:
    with open(os.path.join(root, "run-gates-rows.txt"), "r",
              encoding="utf-8") as handle:
        frag = handle.read().splitlines()
    with open(os.path.join(root, "step-manifest.txt"), "r",
              encoding="utf-8") as handle:
        manifest = handle.read().splitlines()
except OSError:
    print("MIXED")
    raise SystemExit
gate_keys = set()
for row in frag:
    fields = row.split(" ")
    if len(fields) >= 2 and fields[1] in ("PASS", "MISS", "BLOCKED"):
        gate_keys.add(fields[0])
headers = 0
steps = 0
for line in manifest:
    if line.startswith("run-id: "):
        headers += 1
        continue
    head, sep, _digest = line.rpartition(" digest=")
    if not sep:
        print("MIXED")
        raise SystemExit
    keypart, sep, _log = head.rpartition(" log=")
    if not sep or not keypart.startswith("step="):
        print("MIXED")
        raise SystemExit
    if keypart[len("step="):].replace("'\\''", "'") not in gate_keys:
        print("MIXED")
        raise SystemExit
    steps += 1
if headers == 1 and steps >= 1:
    print("GATE-ONLY")
else:
    print("MIXED")
PYEOF
)
        case "$_EMIT_BIND_SHAPE" in
          GATE-ONLY) _EMIT_BIND_OK=1 ;;
        esac
      fi
    fi
    if [ -n "$_EMIT_BIND_OK" ]; then
      {
        printf 'BOUND_ATTEMPT=%s\n' "$_EMIT_ATTEMPT_ID"
        printf 'BOUND_DIGEST=%s\n' "$_EMIT_FRAG_SNAP"
      } >"$EVIDENCE_DIR/emit-bind" 2>/dev/null \
        || fail "cannot record emit binding"
    else
      rm -f "$EVIDENCE_DIR/emit-bind" 2>/dev/null || true
    fi
    ;;
esac

# Image identity for the manifest. Fail closed when the daemon cannot
# answer: unidentified images must not produce a passing manifest. The
# id must be exactly sha256:<64 hex>: the wave launches by this frozen
# id, never the mutable tag, so a malformed id fails here too.
IMAGE_ID=$(timeout -s KILL 60 docker inspect "$IMAGE" --format '{{.Id}}' 2>/dev/null) \
  || fail "cannot verify toolchain image identity: $IMAGE"
[ -n "$IMAGE_ID" ] || fail "cannot verify toolchain image identity: $IMAGE"
_IMAGE_HEX=${IMAGE_ID#sha256:}
case "$IMAGE_ID" in sha256:*) ;; *) fail "toolchain image id has bad shape: $IMAGE" ;; esac
case "$_IMAGE_HEX" in ''|*[!0-9a-f]*) fail "toolchain image id has bad shape: $IMAGE" ;; esac
[ "${#_IMAGE_HEX}" -eq 64 ] || fail "toolchain image id has bad shape: $IMAGE"

echo "evidence dir: $EVIDENCE_DIR"
echo "image: $IMAGE ($IMAGE_ID)"
# Manifest counters live in phase_evidence_only (single init point;
# the emit phase never touches them).

# sq <text>: single-quote-escape for the cmd=/reason= manifest fields.
sq() {
  printf '%s' "$1" | sed "s/'/'\\\\''/g"
}

record() {
  # $1 = name, $2 = rc, $3 = log path, $4 = command, $5 = extra fields (optional)
  # The digest is rehashed at record time. A PASS needs its evidence:
  # a log that vanished (or turned unreadable) between the join and
  # the record fails the manifest closed — no PASS with an empty
  # digest, ever. A MISS records the best-effort digest (possibly
  # empty when the unit left no log): the miss verdict is itself the
  # fail-closed outcome and the manifest still fails overall.
  # Schema v2 rows carry digest= (== log=) + path= (evidence-relative,
  # sq-escaped) after log=; a MISS with no digestable log takes the
  # MISS-ABSENT form (log= EMPTY, digest=- path=-). Every record also
  # appends its step-manifest entry via the shared snippet.
  if [ "$2" -eq 0 ]; then
    if [ ! -f "$3" ] || [ ! -r "$3" ]; then
      fail "evidence missing/unreadable at record time: $1 ($3)"
    fi
    SUM=$(sha256sum "$3" 2>/dev/null | awk '{print $1}')
    [ -n "$SUM" ] || fail "evidence digest empty at record time: $1 ($3)"
  else
    SUM=$(sha256sum "$3" 2>/dev/null | awk '{print $1}')
  fi
  # Step-manifest entry (guarded: legacy copies without the snippet
  # degrade to a prefix-strip relpath for path=; receipts without a
  # step-manifest are never accepted by the stage 4 verifier).
  if command -v step_manifest_append >/dev/null 2>&1; then
    if [ -n "$SUM" ]; then
      REC_REL=$(step_manifest_append "$1" "$3" "$SUM") \
        || fail "release-evidence.sh: cannot record step manifest for $1"
    else
      step_manifest_append "$1" "" "" >/dev/null \
        || fail "release-evidence.sh: cannot record step manifest for $1"
      REC_REL="--"
    fi
  else
    case "$3" in
      "$EVIDENCE_DIR"/*) REC_REL=${3#"$EVIDENCE_DIR"/} ;;
      *) REC_REL=$3 ;;
    esac
  fi
  CMD_ESC=$(sq "$4")
  REL_ESC=$(sq "$REC_REL")
  EXTRA_FIELDS=""
  [ $# -ge 5 ] && EXTRA_FIELDS=" $5"
  if [ "$2" -eq 0 ]; then
    echo "PASS: $1 (log: $3)"
    PASS=$((PASS + 1))
    RESULTS="$RESULTS$1 PASS rc=$2 cmd='$CMD_ESC' log=$SUM digest=$SUM path='$REL_ESC'$EXTRA_FIELDS
"
  else
    echo "MISS: $1 rc=$2 (log: $3)"
    MISS=$((MISS + 1))
    if [ -n "$SUM" ]; then
      RESULTS="$RESULTS$1 MISS rc=$2 cmd='$CMD_ESC' log=$SUM digest=$SUM path='$REL_ESC'$EXTRA_FIELDS
"
    else
      RESULTS="$RESULTS$1 MISS rc=$2 cmd='$CMD_ESC' log= digest=- path=-$EXTRA_FIELDS
"
    fi
  fi
}

record_blocked() {
  # $1 = name, $2 = log path, $3 = command, $4 = reason
  SUM=$(sha256sum "$2" 2>/dev/null | awk '{print $1}')
  if command -v step_manifest_append >/dev/null 2>&1; then
    step_manifest_append "$1" "$2" "$SUM" >/dev/null \
      || fail "release-evidence.sh: cannot record step manifest for $1"
  fi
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
# so the caller records ONE manifest step. (The SUBRUN acceptance
# loop's guarded step_manifest_append is the single exception: a
# no-op in runbook copies, which lack the snippet.)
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
  # Single-bundle-owner: the demo build consumes the VALIDATED handoff
  # tree through the driver's staged-bundle path (never a second
  # make-release build over the live tree, which the lane and install
  # digests already bind).
  run_demo_guarded "$_DP_LOG" "${DEMO_GUARD_SECS:-5400}" env \
    "HASKOKI_DEMO_IMAGE=$_DP_IMAGE" "HASKOKI_DEMO_TEST_OUT=$_DP_OUT" \
    "HASKOKI_DEMO_USE_STAGED=1" \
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
    "HASKOKI_DEMO_USE_STAGED=1" \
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

demo_subrun_runid() {
  # $1 = log path, $2 = required "run dir:" basename prefix
  # (check-<lane>-full- | compare-). Prints the validated run
  # basename, else nothing (always returns 0: emptiness is the
  # verdict). Mirrors the driver's join pinning
  # (scripts/test-demo-image.sh): exactly one run-dir line, a
  # lane-shaped basename, and a strict suffix charset.
  _RID_N=$(grep -c '^run dir: ' "$1" 2>/dev/null) || _RID_N=0
  [ "$_RID_N" = "1" ] || return 0
  _RID_LINE=$(grep '^run dir: ' "$1" 2>/dev/null)
  _RID_BASE=${_RID_LINE##*/}
  case "$_RID_BASE" in
    "$2"*) ;;
    *) return 0 ;;
  esac
  _RID_SUF=${_RID_BASE#"$2"}
  case "$_RID_SUF" in ''|*[!A-Za-z0-9_.-]*) return 0 ;; esac
  printf '%s' "$_RID_BASE"
}

demo_subrun_cname() {
  # $1 = phase OUT dir, $2 = lane tag. Prints the deterministic
  # checker-container name (mirrors demo_lane_cname in
  # scripts/test-demo-image.sh; the phase OUT is this runner's own
  # launch parameter, so this is independently retained data, not
  # receipt data).
  _SC_HASH=$(printf '%s' "$1" | sha256sum | awk '{print $1}' | cut -c1-16)
  printf 'haskoki-demo-%s-%s' "$_SC_HASH" "$2"
}

demo_subrun_check_cmd() {
  # $1 = phase OUT dir, $2 = lane, $3 = step timeout, $4 = image id.
  # Prints the expected full-lane check command (mirrors
  # check_cmd_for in scripts/test-demo-image.sh byte-exactly; the
  # quote-escaping sed is inlined like the receipt emitter below,
  # since this block is copied verbatim).
  _SE_OUT=$(printf '%s' "$1" | sed "s/'/'\\\\''/g")
  _SE_IMG=$(printf '%s' "$4" | sed "s/'/'\\\\''/g")
  printf "timeout -s KILL %s docker run --rm --network none --name %s -v '%s:/out' '%s' check --mode %s --profile full" \
    "$3" "$(demo_subrun_cname "$1" "check-$2-full")" "$_SE_OUT" "$_SE_IMG" "$2"
}

demo_subrun_compare_cmd() {
  # $1 = phase OUT dir, $2 = serial env (0|1), $3 = step timeout,
  # $4 = image id. Prints the expected compare command (mirrors
  # compare_cmd_for in scripts/test-demo-image.sh byte-exactly).
  _SE_OUT=$(printf '%s' "$1" | sed "s/'/'\\\\''/g")
  _SE_IMG=$(printf '%s' "$4" | sed "s/'/'\\\\''/g")
  printf "timeout -s KILL %s docker run --rm --network none --name %s -v '%s:/out' -e HASKOKI_DEMO_SERIAL_SUBRUNS=%s '%s' compare" \
    "$3" "$(demo_subrun_cname "$1" "compare")" "$_SE_OUT" "$2" "$_SE_IMG"
}

join_subrun_receipts() {
  # No args (uses _DI_DIR/_DI_MARK/DEMO_LOG/DEMO_RC plus the stashed
  # _DI_JRC_full/_DI_JRC_compare join verdicts). For full/compare:
  # validates $phase/subrun-receipts.tsv (fresh, exactly the
  # direct+proxy lanes, numeric rc/findings, a log relpath resolving
  # under the phase OUT dir and fresher than the run start, non-empty
  # command) and CROSS-CHECKS every field against independently
  # retained launch/result data BEFORE hashing and emitting the
  # SUBRUN manifest line: the lane log path must equal the expected
  # relpath, the run identity must pin from the hashed lane log's own
  # "run dir:" line (the check lane log for full; for compare the
  # driver's post-exit published copy of its parent-owned capture —
  # the lane is dead and verified gone before the driver writes it,
  # so both run-ID checks pin from the same capture bytes), the
  # command must equal the recomputed launch argv
  # (compare requires the phase log's retained slot-decision bit: one
  # launch means ONE command, so both rows must match that same
  # command), the status must equal the
  # passed phase's implied lane exit (a missed phase has no honest
  # expectation, so numeric shape only), and the finding count must
  # equal the pinned findings.txt line count. A passed phase with an
  # unusable receipt fails the step closed; a missed phase keeps its
  # verdict (lines are emitted when the receipt is usable, as lane
  # evidence); a phase that never ran contributes nothing. Free of
  # record/fail calls like the other join helpers: verdicts flow
  # through DEMO_RC + DEMO_LOG marker lines.
  DEMO_SUBRUN_RESULTS=""
  _SR_STEP_TIMEOUT="${HASKOKI_DEMO_STEP_TIMEOUT:-7200}"
  for _SR_P in full compare; do
    _SR_OUT="$_DI_DIR/$_SR_P"
    _SR_RCF="$_DI_DIR/$_SR_P.rc"
    if [ -z "$(find "$_SR_RCF" -newer "$_DI_MARK" 2>/dev/null)" ]; then
      continue
    fi
    case "$_SR_P" in
      full) _SR_JRC="${_DI_JRC_full:-1}";;
      compare) _SR_JRC="${_DI_JRC_compare:-1}";;
    esac
    _SR_FILE="$_SR_OUT/subrun-receipts.tsv"
    _SR_BAD=""
    _SR_CMP_RUNID=""
    _SR_SLOT_BIT=""
    if [ "$_SR_P" = "compare" ]; then
      _SR_CMP_RUNID=$(demo_subrun_runid "$_SR_OUT/compare.log" "compare-")
      # The ACTUAL slot decision for this launch, retained
      # independently in the phase log (the driver's own
      # decide_subrun_width record: overlapped means serial bit 0,
      # sequential means bit 1). Exactly one decision line must pin
      # the single expected command for both rows.
      _SR_PHASELOG="$_DI_DIR/$_SR_P.log"
      _SR_OV=$(grep -c "subruns overlapped" "$_SR_PHASELOG" 2>/dev/null) || _SR_OV=0
      _SR_SQ=$(grep -c "subruns sequential" "$_SR_PHASELOG" 2>/dev/null) || _SR_SQ=0
      case "$_SR_OV/$_SR_SQ" in
        1/0) _SR_SLOT_BIT=0 ;;
        0/1) _SR_SLOT_BIT=1 ;;
      esac
    fi
    if [ ! -f "$_SR_FILE" ]; then
      _SR_BAD="MISSING RECEIPT"
    elif [ -z "$(find "$_SR_FILE" -newer "$_DI_MARK" 2>/dev/null)" ]; then
      _SR_BAD="STALE RECEIPT"
    elif [ "$_SR_P" = "compare" ] && [ -z "$_SR_CMP_RUNID" ]; then
      _SR_BAD="RUN ID MISMATCH"
    elif [ "$_SR_P" = "compare" ] && [ -z "$_SR_SLOT_BIT" ]; then
      _SR_BAD="SLOT DECISION MISMATCH"
    else
      _SR_SEEN=""
      _SR_TMP=""
      _SR_OK=1
      while IFS= read -r _SR_LINE || [ -n "${_SR_LINE:-}" ]; do
        case "$_SR_LINE" in '') _SR_OK=0; break;; esac
        _SR_WORDS=$(printf '%s' "$_SR_LINE" | wc -w)
        if [ "$_SR_WORDS" -lt 5 ]; then _SR_OK=0; break; fi
        _SR_LANE=${_SR_LINE%% *}; _SR_REST=${_SR_LINE#* }
        _SR_RCV=${_SR_REST%% *}; _SR_REST=${_SR_REST#* }
        _SR_FIND=${_SR_REST%% *}; _SR_REST=${_SR_REST#* }
        _SR_LREL=${_SR_REST%% *}; _SR_CMD=${_SR_REST#* }
        case "$_SR_LANE" in direct|proxy) ;; *) _SR_OK=0; break;; esac
        case "$_SR_RCV" in ''|*[!0-9]*) _SR_OK=0; break;; esac
        case "$_SR_FIND" in ''|*[!0-9]*) _SR_OK=0; break;; esac
        case "$_SR_LREL" in
          ''|*..*|/*|*[' ']*|*\\*) _SR_OK=0; break;;
        esac
        case "$_SR_CMD" in '') _SR_OK=0; break;; esac
        case " $_SR_SEEN " in *" $_SR_LANE "*) _SR_OK=0; break;; esac
        _SR_SEEN="${_SR_SEEN:+$_SR_SEEN }$_SR_LANE"
        if [ "$_SR_P" = "full" ]; then
          _SR_WANTLOG="check-$_SR_LANE-full.log"
        else
          _SR_WANTLOG="$_SR_CMP_RUNID/$_SR_LANE/checker.log"
        fi
        if [ "$_SR_LREL" != "$_SR_WANTLOG" ]; then
          _SR_BAD="$_SR_LANE LOGPATH MISMATCH"; _SR_OK=0; break
        fi
        _SR_PATH="$_SR_OUT/$_SR_LREL"
        if [ ! -f "$_SR_PATH" ]; then _SR_BAD="MISSING LOG"; _SR_OK=0; break; fi
        if [ -z "$(find "$_SR_PATH" -newer "$_DI_MARK" 2>/dev/null)" ]; then
          _SR_BAD="STALE LOG"; _SR_OK=0; break
        fi
        if [ "$_SR_P" = "full" ]; then
          _SR_RUNID=$(demo_subrun_runid "$_SR_PATH" "check-$_SR_LANE-full-")
          _SR_FINDFILE="$_SR_OUT/$_SR_RUNID/findings.txt"
        else
          _SR_RUNID="$_SR_CMP_RUNID"
          _SR_FINDFILE="$_SR_OUT/$_SR_RUNID/$_SR_LANE/findings.txt"
        fi
        if [ -z "$_SR_RUNID" ]; then
          _SR_BAD="$_SR_LANE RUN ID MISMATCH"; _SR_OK=0; break
        fi
        _SR_WANTFIND=$(wc -l <"$_SR_FINDFILE" 2>/dev/null) || _SR_WANTFIND=""
        _SR_WANTFIND=${_SR_WANTFIND##* }
        case "$_SR_WANTFIND" in ''|*[!0-9]*)
          _SR_BAD="$_SR_LANE FINDINGS MISMATCH"; _SR_OK=0; break;;
        esac
        if [ "$_SR_FIND" != "$_SR_WANTFIND" ]; then
          _SR_BAD="$_SR_LANE FINDINGS MISMATCH"; _SR_OK=0; break
        fi
        if [ "$_SR_P" = "full" ]; then
          _SR_WANTCMD=$(demo_subrun_check_cmd "$_SR_OUT" "$_SR_LANE" "$_SR_STEP_TIMEOUT" "$DEMO_IMAGE_ID")
          if [ "$_SR_CMD" != "$_SR_WANTCMD" ]; then
            _SR_BAD="$_SR_LANE COMMAND MISMATCH"; _SR_OK=0; break
          fi
          _SR_WANTRC=1
        else
          _SR_WANTCMD=$(demo_subrun_compare_cmd "$_SR_OUT" "$_SR_SLOT_BIT" "$_SR_STEP_TIMEOUT" "$DEMO_IMAGE_ID")
          if [ "$_SR_CMD" != "$_SR_WANTCMD" ]; then
            _SR_BAD="$_SR_LANE COMMAND MISMATCH"; _SR_OK=0; break
          fi
          _SR_WANTRC=0
        fi
        if [ "$_SR_JRC" -eq 0 ] && [ "$_SR_RCV" != "$_SR_WANTRC" ]; then
          _SR_BAD="$_SR_LANE STATUS MISMATCH"; _SR_OK=0; break
        fi
        _SR_SUM=$(sha256sum "$_SR_PATH" 2>/dev/null | awk '{print $1}')
        if [ -z "$_SR_SUM" ]; then _SR_OK=0; break; fi
        _SR_CESC=$(printf '%s' "$_SR_CMD" | sed "s/'/'\\\\''/g")
        _SR_TMP="$_SR_TMP$_SR_P-$_SR_LANE SUBRUN rc=$_SR_RCV findings=$_SR_FIND cmd='$_SR_CESC' log=$_SR_SUM logpath=$_SR_LREL
"
      done <"$_SR_FILE"
      if [ "$_SR_OK" = "1" ]; then
        case "$_SR_SEEN" in
          "direct proxy"|"proxy direct") ;;
          *) _SR_OK=0 ;;
        esac
      fi
      if [ "$_SR_OK" = "1" ]; then
        DEMO_SUBRUN_RESULTS="$DEMO_SUBRUN_RESULTS$_SR_TMP"
        # Third step-manifest append point: every ACCEPTED composed
        # line appends (key=<phase-lane>, logpath, log-digest) via the
        # shared snippet (guarded like record(): legacy copies
        # degrade). Sourced from the validated receipt (the same lane
        # + relpath the composed lines carry), so a rejected phase
        # appends nothing.
        if command -v step_manifest_append >/dev/null 2>&1; then
          while IFS= read -r _SR_MLINE || [ -n "${_SR_MLINE:-}" ]; do
            case "$_SR_MLINE" in '') continue;; esac
            _SR_MLANE=${_SR_MLINE%% *}; _SR_MREST=${_SR_MLINE#* }
            _SR_MREST=${_SR_MREST#* }; _SR_MREST=${_SR_MREST#* }
            _SR_MLREL=${_SR_MREST%% *}
            _SR_MSUM=$(sha256sum "$_SR_OUT/$_SR_MLREL" 2>/dev/null | awk '{print $1}')
            step_manifest_append "$_SR_P-$_SR_MLANE" "$_SR_OUT/$_SR_MLREL" "$_SR_MSUM" >/dev/null \
              || fail "release-evidence.sh: cannot record step manifest for $_SR_P-$_SR_MLANE"
          done <"$_SR_FILE"
        fi
      elif [ -z "$_SR_BAD" ]; then
        _SR_BAD="BAD RECEIPT"
      fi
    fi
    if [ -n "$_SR_BAD" ]; then
      if [ "$_SR_JRC" -eq 0 ]; then
        echo "subruns $_SR_P: $_SR_BAD (fail closed)" >>"$DEMO_LOG"
        DEMO_RC=1
      else
        echo "subruns $_SR_P: receipt unusable ($_SR_BAD; phase already missed)" >>"$DEMO_LOG"
      fi
    fi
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
  # Sets DEMO_RC (0 iff build + all three phases exit 0 AND every passed
  # full/compare phase carries a usable subrun receipt), DEMO_CMD (the
  # executed topology: build, then the width-specific concurrent group
  # with failure propagation), DEMO_LOG (combined log), DEMO_IMAGE_ID,
  # DEMO_LOGSUMS (the four rehashed phase log digests) and
  # DEMO_SUBRUN_RESULTS (one SUBRUN manifest line per direct/proxy lane
  # of full/compare; the caller appends these to the manifest beside
  # the step line).
  _DI_EV="$1"
  _DI_DIR="$_DI_EV/demo-image"
  DEMO_LOG="$_DI_EV/test-demo-image.sh.log"
  DEMO_RC=1
  DEMO_IMAGE_ID=""
  DEMO_LOGSUMS=""
  DEMO_SUBRUN_RESULTS=""
  DEMO_GUARD_SECS="${HASKOKI_DEMO_GUARD_SECS:-5400}"
  case "$DEMO_GUARD_SECS" in ''|*[!0-9]*) DEMO_GUARD_SECS=5400;; esac
  if [ "$DEMO_GUARD_SECS" -lt 1 ]; then
    DEMO_GUARD_SECS=5400
  fi
  _DI_VER=$(grep -m1 '^version:' haskoki.cabal 2>/dev/null | awk '{print $2}')
  _DI_TAG="${HASKOKI_DEMO_IMAGE:-haskoki-demo:${_DI_VER:-unknown}}"
  DEMO_CMD="HASKOKI_DEMO_IMAGE=$_DI_TAG HASKOKI_DEMO_TEST_OUT=$_DI_DIR/build HASKOKI_DEMO_USE_STAGED=1 timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh build && { HASKOKI_DEMO_IMAGE='<frozen-id>' HASKOKI_DEMO_TEST_OUT=$_DI_DIR/contracts HASKOKI_DEMO_USE_STAGED=1 timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh contracts & p1=\$!; HASKOKI_DEMO_IMAGE='<frozen-id>' HASKOKI_DEMO_TEST_OUT=$_DI_DIR/full HASKOKI_DEMO_USE_STAGED=1 timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh full & p2=\$!; HASKOKI_DEMO_IMAGE='<frozen-id>' HASKOKI_DEMO_TEST_OUT=$_DI_DIR/compare HASKOKI_DEMO_USE_STAGED=1 timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh compare & p3=\$!; wait \$p1; r1=\$?; wait \$p2; r2=\$?; wait \$p3; r3=\$?; [ \$r1 -eq 0 ] && [ \$r2 -eq 0 ] && [ \$r3 -eq 0 ]; }"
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
  _DI_B="HASKOKI_DEMO_IMAGE=$_DI_TAG HASKOKI_DEMO_TEST_OUT=$_DI_DIR/build HASKOKI_DEMO_USE_STAGED=1 timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh build"
  # The recorded test phases read the REBUILT image id back from the
  # replay build's own output: baking this run's id in would test the
  # previous image on replay.
  _DI_FRESH="\$(cat \"$_DI_DIR/build/image.id\")"
  _DI_C="HASKOKI_DEMO_IMAGE=$_DI_FRESH HASKOKI_DEMO_TEST_OUT=$_DI_DIR/contracts HASKOKI_DEMO_USE_STAGED=1 timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh contracts"
  _DI_F="HASKOKI_DEMO_IMAGE=$_DI_FRESH HASKOKI_DEMO_TEST_OUT=$_DI_DIR/full HASKOKI_DEMO_USE_STAGED=1 timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh full"
  _DI_K="HASKOKI_DEMO_IMAGE=$_DI_FRESH HASKOKI_DEMO_TEST_OUT=$_DI_DIR/compare HASKOKI_DEMO_USE_STAGED=1 timeout -s KILL $DEMO_GUARD_SECS bash scripts/test-demo-image.sh compare"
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
    case "$_DI_P" in
      contracts) _DI_JRC_contracts="$DEMO_JOIN_RC";;
      full) _DI_JRC_full="$DEMO_JOIN_RC";;
      compare) _DI_JRC_compare="$DEMO_JOIN_RC";;
    esac
    if [ "$DEMO_JOIN_RC" -ne 0 ] && [ "$DEMO_RC" -eq 0 ]; then
      DEMO_RC="$DEMO_JOIN_RC"
    fi
  done
  hash_demo_logs
  join_subrun_receipts
  echo "demo-image step: rc=$DEMO_RC" >>"$DEMO_LOG"
  return 0
}
# DEMO-PHASES-END

# DRIVER-WAVE-BEGIN -- extractable block: the verification runbook
# copies this block plus the DEMO-PHASES kill-guard functions above
# (run_demo_guarded/demo_kill_session/demo_session_members/
# demo_pid_sid/demo_log_held_open) plus the INVENTORY-PARSE region
# verbatim to run the container-driver waves standalone against an
# evidence dir. Prerequisites the caller provides, from the package
# root (relative paths below resolve there): WAVE_IMAGE (the frozen
# toolchain image id from the caller's own inspect, validated
# sha256:<64 hex> — the block re-validates and never launches a
# mutable tag), DRIVER_TIMEOUT, EVIDENCE_DIR, INVENTORY, the tier
# lists (TIER_A/TIER_B/TIER_C) + PORT_USERS (both from the validated
# inventory), HASKOKI_PROXY_DIR/HASKOKI_PROXY_PORT passthrough, and
# fail(). Keep free of record() calls: per-unit results come back in
# joined rc + cmd files under the wave dir, and the caller records
# every manifest step in inventory order.
#
# Schedule: wave P (tiers A+B plus the c-abi sensitivity leg) at the
# helper width, then the width-1 serial tail (tier C). Wave P runs on
# frozen inputs: the coordinator builds once (the run-gates plan
# flags, a no-op in the gate) by the frozen image id and verifies the
# artifacts (exactly one shared module, client CLI, lifecycle probe,
# content digests recorded), freezes digests for every wave input
# (artifacts + unit scripts + inventory + proxy daemon), wave units
# launch by the frozen id, skip their entry build
# (HASKOKI_DRIVER_SKIP_BUILD=1) and only read the tree, mid-wave
# writers are isolated (private-tree units build in a digest-verified
# snapshot shadowed at /work/dist-newstyle), and each port user gets a
# unique recorded HASKOKI_PROXY_PORT (base+i in inventory order). The
# join re-verifies every frozen byte plus every container exit
# (survivors are force-removed and fail the unit; a name-filter sweep
# backstops the per-unit cid checks) before the serial tail, which runs
# the legacy shape (normal builds, no skip env) under the same
# worker+join machinery at width 1, so the quiet bench keeps quiet.
# Concurrency affects wall time only, never verdicts.
#
# Units that rebuild mid-run (validated wave members; anything else
# here fails the manifest before launch).
WAVE_PRIVATE_TREES="test-ossl4-bounds.sh test-usdt-live.sh"
# A timed run drops the unscheduled members (usdt-live is full-only);
# the membership check below still guards the scheduled remainder.
if [ "${DRIVERS_TIMED:-0}" = "1" ]; then
  _SEL_PT=""
  for _pt in $WAVE_PRIVATE_TREES; do
    case " $TIER_A $TIER_B " in
      *" $_pt "*) _SEL_PT="$_SEL_PT${_SEL_PT:+ }$_pt" ;;
    esac
  done
  WAVE_PRIVATE_TREES="$_SEL_PT"
fi

wave_sq() {
  # Single-quote-escape for the recorded command string (same shape as
  # the manifest sq()).
  printf '%s' "$1" | sed "s/'/'\\\\''/g"
}

wave_to_decimal() {
  # Strip leading zeros so shell arithmetic never reads an accepted
  # value as octal (same to_decimal pattern as scripts/cabal-jobs.sh).
  _TD_RET="${1#"${1%%[!0]*}"}"
  [ -n "$_TD_RET" ] || _TD_RET=0
  printf '%s' "$_TD_RET"
}

wave_valid_image_id() {
  # $1 = candidate wave image. Prints it when it is exactly a frozen
  # sha256:<64 hex> id, else nothing (always returns 0: emptiness is
  # the verdict — a mutable tag never launches a wave unit).
  case "$1" in
    sha256:*) _VII_HEX=${1#sha256:} ;;
    *) return 0 ;;
  esac
  case "$_VII_HEX" in ''|*[!0-9a-f]*) return 0 ;; esac
  [ "${#_VII_HEX}" -eq 64 ] || return 0
  printf '%s' "$1"
}

wave_inspect_running() {
  # $1 = container id. Prints the container state ("true"/"false"), or
  # nothing when the container is gone or the daemon does not answer
  # (always returns 0: emptiness means gone).
  _WIR_OUT=$(timeout -s KILL 60 docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null) || _WIR_OUT=""
  printf '%s' "$_WIR_OUT"
}

wave_remove_container() {
  # $1 = container id. Best-effort force removal into the wave receipt
  # (always returns 0; the caller re-verifies).
  timeout -s KILL 60 docker rm -f "$1" >>"$WAVE_LOG" 2>&1 || true
}

wave_reap_cid() {
  # $1 = container id, $2 = log label ("unit X" / "pre-build"). Reaps
  # one recorded container: gone already -> 0 silent; exited-but-
  # present (--rm lag) -> quiet rm, 0; still running -> SURVIVOR line,
  # rm -f, re-verify: 1 when removed (caller fails the owner closed),
  # 2 when it survives removal (caller aborts: residue persists).
  _WR_CID="$1"; _WR_WHAT="$2"
  _WR_STATE=$(wave_inspect_running "$_WR_CID")
  if [ -z "$_WR_STATE" ]; then
    return 0
  fi
  if [ "$_WR_STATE" != "true" ]; then
    wave_remove_container "$_WR_CID"
    return 0
  fi
  echo "$_WR_WHAT: SURVIVOR container $_WR_CID (fail closed)" >>"$WAVE_LOG"
  wave_remove_container "$_WR_CID"
  _WR_STATE=$(wave_inspect_running "$_WR_CID")
  if [ "$_WR_STATE" = "true" ]; then
    return 2
  fi
  return 1
}

wave_sweep_containers() {
  # Name-filter backstop over every container of this run (the unique
  # WAVE_RUN_ID all wave units carry in --name): force MISS on the
  # owning units, remove the survivors, verify zero remain. Returns 0
  # with zero VERIFIED remaining; 1 with WAVE_ERROR set when residue
  # persists, maps to no unit, or the listing itself errors (a daemon
  # stall/timeout proves nothing: the caller aborts, since the bench
  # never starts over unverified wave residue).
  _SW_LEFT=$(timeout -s KILL 60 docker ps -aq --filter "name=haskoki-wave-$WAVE_RUN_ID" 2>/dev/null)
  _SW_RC=$?
  if [ "$_SW_RC" -ne 0 ]; then
    WAVE_ERROR="cannot list wave containers (fail closed)"
    wave_log "FAIL: $WAVE_ERROR"
    return 1
  fi
  if [ -z "$_SW_LEFT" ]; then
    return 0
  fi
  _SW_UNMAPPED=""
  for _SW_CID in $_SW_LEFT; do
    _SW_NAME=$(timeout -s KILL 60 docker inspect -f '{{.Name}}' "$_SW_CID" 2>/dev/null) || _SW_NAME=""
    _SW_NAME=${_SW_NAME#/}
    case "$_SW_NAME" in
      "haskoki-wave-$WAVE_RUN_ID-"*)
        _SW_KEY=${_SW_NAME#"haskoki-wave-$WAVE_RUN_ID-"}
        wave_log "unit key $_SW_KEY: SURVIVOR container $_SW_CID ($_SW_NAME) force-removed (fail closed)"
        echo 1 >"$WAVE_RC/$_SW_KEY.joined"
        ;;
      *)
        _SW_UNMAPPED="${_SW_UNMAPPED:+$_SW_UNMAPPED }$_SW_CID"
        ;;
    esac
    wave_remove_container "$_SW_CID"
  done
  _SW_LEFT=$(timeout -s KILL 60 docker ps -aq --filter "name=haskoki-wave-$WAVE_RUN_ID" 2>/dev/null)
  _SW_RC=$?
  if [ "$_SW_RC" -ne 0 ]; then
    WAVE_ERROR="cannot list wave containers (fail closed)"
    wave_log "FAIL: $WAVE_ERROR"
    return 1
  fi
  if [ -n "$_SW_LEFT" ]; then
    WAVE_ERROR="wave containers survive force-removal: [$_SW_LEFT]"
    wave_log "FAIL: $WAVE_ERROR"
    return 1
  fi
  if [ -n "$_SW_UNMAPPED" ]; then
    WAVE_ERROR="unmapped survivor container(s): [$_SW_UNMAPPED]"
    wave_log "FAIL: $WAVE_ERROR"
    return 1
  fi
  return 0
}

wave_log() {
  # $1.. = line. Appends to WAVE_LOG and echoes to stdout.
  # printf, never echo: an escape-expanding echo (bash -O xpg_echo)
  # would interpret literal backslashes in recorded commands (`\c`
  # truncates the line), corrupting verbatim replay.
  printf '%s\n' "$*"
  printf '%s\n' "$*" >>"$WAVE_LOG"
}

wave_unit_key() {
  # $1 = unit ("test-x.sh" or "test-c-abi.sh --negative"). Prints the
  # wave-dir file key ("test-x.sh" or "test-c-abi-negative").
  if [ "$1" = "test-c-abi.sh --negative" ]; then
    printf '%s' "test-c-abi-negative"
  else
    printf '%s' "$1"
  fi
}

wave_unit_log() {
  # $1 = unit. Prints the unit log path (the serial log paths: the
  # manifest hashes these same files).
  if [ "$1" = "test-c-abi.sh --negative" ]; then
    printf '%s' "$EVIDENCE_DIR/test-c-abi-negative.log"
  else
    printf '%s' "$EVIDENCE_DIR/$1.log"
  fi
}

wave_port_for() {
  # $1 = unit. Prints the assigned proxy port for a port user from
  # WAVE_PORTS ("unit=port ...", inventory order), else nothing.
  _WPF_U="$1"
  for _WPF_A in $WAVE_PORTS; do
    case "$_WPF_A" in
      "$_WPF_U="*) printf '%s' "${_WPF_A#*=}"; return 0 ;;
    esac
  done
  return 0
}

assign_wave_ports() {
  # Assigns base+i ports (inventory order) to PORT_USERS into
  # WAVE_PORTS and returns 0; with no port users there is nothing to
  # assign. The base is HASKOKI_PROXY_PORT (default 17512); a
  # non-numeric or out-of-range base fails closed (WAVE_ERROR +
  # return 1, the caller fails the manifest before any unit launches).
  WAVE_PORTS=""
  [ -n "$PORT_USERS" ] || return 0
  _AW_BASE="${HASKOKI_PROXY_PORT:-17512}"
  case "$_AW_BASE" in ''|*[!0-9]*)
    WAVE_ERROR="proxy port base is not a positive integer: [$_AW_BASE]"
    return 1 ;;
  esac
  _AW_BASE=$(wave_to_decimal "$_AW_BASE")
  # Reject absurd magnitudes BEFORE any shell arithmetic: [ -gt ] and
  # $(( )) wrap or error-but-fall-through on huge values (2^64+8000
  # allocates wrapped port 8000). Any 6+-digit value exceeds 65535.
  if [ "${#_AW_BASE}" -gt 5 ]; then
    WAVE_ERROR="proxy port base out of range 1..65535: [$_AW_BASE]"
    return 1
  fi
  if [ "$_AW_BASE" -lt 1 ] || [ "$_AW_BASE" -gt 65535 ]; then
    WAVE_ERROR="proxy port base out of range 1..65535: [$_AW_BASE]"
    return 1
  fi
  _AW_I=0
  for _AW_U in $PORT_USERS; do
    _AW_P=$((_AW_BASE + _AW_I))
    if [ "$_AW_P" -gt 65535 ]; then
      WAVE_ERROR="proxy port out of range for $_AW_U (base $_AW_BASE + $_AW_I)"
      return 1
    fi
    WAVE_PORTS="${WAVE_PORTS:+$WAVE_PORTS }$_AW_U=$_AW_P"
    _AW_I=$((_AW_I + 1))
  done
  return 0
}

wave_prebuild() {
  # One coordinator build covering every unit's needs (the run-gates
  # plan flags, so this is a no-op there) plus a host-side artifact
  # verification: exactly one shared module, the client CLI and the
  # lifecycle probe, with content digests into the receipt. The build
  # launches by the frozen WAVE_IMAGE id, never the mutable tag. Fails
  # closed (WAVE_ERROR + return 1) before any unit launches.
  # Sets WAVE_SO_DIGEST/WAVE_CLI_DIGEST/WAVE_PROBE_DIGEST and the
  # matching WAVE_*_PATHs.
  _WP_CIDFILE="$WAVE_RC/prebuild.cid"
  # The recorded command clears the stale cidfile first (same as the
  # unit commands: retained evidence, docker refuses existing
  # --cidfiles with rc=125), keeping verbatim replay passing.
  _WP_CMD="rm -f '$(wave_sq "$_WP_CIDFILE")' && timeout -s KILL $DRIVER_TIMEOUT docker run --rm --network host -v \"\$PWD:/work\" -w /work --cidfile '$(wave_sq "$_WP_CIDFILE")' $WAVE_IMAGE cabal build all --enable-tests --enable-benchmarks"
  wave_log "pre-build: $_WP_CMD"
  rm -f "$_WP_CIDFILE"
  if ! timeout -s KILL "$DRIVER_TIMEOUT" docker run --rm --network host \
      -v "$PWD:/work" -w /work \
      --cidfile "$_WP_CIDFILE" \
      "$WAVE_IMAGE" cabal build all --enable-tests --enable-benchmarks \
      >>"$WAVE_LOG" 2>&1; then
    _WP_CID=$(cat "$_WP_CIDFILE" 2>/dev/null) || _WP_CID=""
    case "$_WP_CID" in ''|*[!0-9a-zA-Z_.-]*) ;; *) wave_remove_container "$_WP_CID";; esac
    WAVE_ERROR="coordinator pre-build failed (see driver-wave.log)"
    return 1
  fi
  wave_log "pre-build: rc=0"
  _WP_CID=$(cat "$_WP_CIDFILE" 2>/dev/null) || _WP_CID=""
  case "$_WP_CID" in
    ''|*[!0-9a-zA-Z_.-]*) ;;
    *)
      if ! wave_reap_cid "$_WP_CID" "pre-build"; then
        WAVE_ERROR="pre-build container survived (see driver-wave.log)"
        return 1
      fi
      ;;
  esac
  _WP_SO=$(find "$DEFAULT_BUILD_DIR" -name 'libhaskoki*.so' 2>/dev/null | sort)
  _WP_N=$(printf '%s' "$_WP_SO" | grep -c . || true)
  if [ -z "$_WP_SO" ]; then
    WAVE_ERROR="pre-verify: no loadable module found (run: cabal build all)"
    return 1
  fi
  if [ "$_WP_N" -ne 1 ]; then
    WAVE_ERROR="pre-verify: expected exactly one libhaskoki*.so, found $_WP_N"
    return 1
  fi
  _WP_CLI=$(find "$DEFAULT_BUILD_DIR" -path '*haskoki-client/haskoki-client' -type f 2>/dev/null | sort | head -1)
  if [ -z "$_WP_CLI" ]; then
    WAVE_ERROR="pre-verify: haskoki-client binary not found (run: cabal build all)"
    return 1
  fi
  _WP_PROBE=$(find "$DEFAULT_BUILD_DIR" -name 'lifecycle-probe' -type f 2>/dev/null | sort | head -1)
  if [ -z "$_WP_PROBE" ]; then
    WAVE_ERROR="pre-verify: lifecycle-probe binary not found (run: cabal build all)"
    return 1
  fi
  WAVE_SO_DIGEST=$(sha256sum "$_WP_SO" | awk '{print $1}')
  if [ -z "$WAVE_SO_DIGEST" ]; then
    WAVE_ERROR="pre-verify: cannot hash $_WP_SO"
    return 1
  fi
  WAVE_CLI_DIGEST=$(sha256sum "$_WP_CLI" | awk '{print $1}')
  if [ -z "$WAVE_CLI_DIGEST" ]; then
    WAVE_ERROR="pre-verify: cannot hash $_WP_CLI"
    return 1
  fi
  WAVE_PROBE_DIGEST=$(sha256sum "$_WP_PROBE" | awk '{print $1}')
  if [ -z "$WAVE_PROBE_DIGEST" ]; then
    WAVE_ERROR="pre-verify: cannot hash $_WP_PROBE"
    return 1
  fi
  WAVE_SO_PATH="$_WP_SO"; WAVE_CLI_PATH="$_WP_CLI"; WAVE_PROBE_PATH="$_WP_PROBE"
  wave_log "pre-verify: module=$_WP_SO module-sha256=$WAVE_SO_DIGEST"
  wave_log "pre-verify: client=$_WP_CLI client-sha256=$WAVE_CLI_DIGEST"
  wave_log "pre-verify: probe=$_WP_PROBE probe-sha256=$WAVE_PROBE_DIGEST"
  return 0
}

wave_freeze_inputs() {
  # Records content digests for every wave input (the three verified
  # artifacts, every container-unit script, the inventory, the proxy
  # daemon when mounted) into the wave inputs manifest.
  # wave_reverify_inputs re-checks every byte after wave P:
  # shared-tree units only read the tree, so any drift is tampering
  # (or a mid-wave rebuild, which the skip guards forbid) and fails
  # closed before the bench.
  _WF_LIST="$WAVE_SO_PATH
$WAVE_CLI_PATH
$WAVE_PROBE_PATH"
  for _WF_U in $TIER_A $TIER_B $TIER_C; do
    _WF_LIST="$_WF_LIST
scripts/$_WF_U"
  done
  _WF_LIST="$_WF_LIST
$INVENTORY"
  if [ -n "${HASKOKI_PROXY_DIR:-}" ]; then
    _WF_LIST="$_WF_LIST
$HASKOKI_PROXY_DIR/pkcs11-proxy-ng"
  fi
  printf '%s\n' "$_WF_LIST" >"$WAVE_RC/inputs.list" \
    || { WAVE_ERROR="freeze inputs: cannot write inputs list"; return 1; }
  : >"$WAVE_RC/inputs.manifest" \
    || { WAVE_ERROR="freeze inputs: cannot write inputs manifest"; return 1; }
  while IFS= read -r _WF_F; do
    case "$_WF_F" in '') continue;; esac
    _WF_SUM=$(sha256sum "$_WF_F" 2>/dev/null | awk '{print $1}')
    if [ -z "$_WF_SUM" ]; then
      WAVE_ERROR="freeze inputs: cannot hash $_WF_F"
      return 1
    fi
    printf '%s  %s\n' "$_WF_SUM" "$_WF_F" >>"$WAVE_RC/inputs.manifest"
  done <"$WAVE_RC/inputs.list"
  _WF_N=$(wc -l <"$WAVE_RC/inputs.manifest")
  wave_log "inputs frozen: ${_WF_N##* } files (artifacts + unit scripts + inventory${HASKOKI_PROXY_DIR:+ + proxy daemon})"
  return 0
}

wave_reverify_inputs() {
  # Re-checks every frozen input byte after wave P (plus the .so
  # cardinality, which pins the pre-verify selection: a second module
  # appearing mid-wave is a rebuild the skip guards forbid). Any drift
  # fails closed before the bench.
  _WRI_SO=$(find "$DEFAULT_BUILD_DIR" -name 'libhaskoki*.so' 2>/dev/null | sort)
  _WRI_N=$(printf '%s' "$_WRI_SO" | grep -c . || true)
  if [ "$_WRI_N" -ne 1 ]; then
    WAVE_ERROR="wave inputs changed mid-wave: expected exactly one libhaskoki*.so, found $_WRI_N"
    return 1
  fi
  if ! sha256sum -c "$WAVE_RC/inputs.manifest" >>"$WAVE_LOG" 2>&1; then
    WAVE_ERROR="wave inputs changed mid-wave (see driver-wave.log)"
    return 1
  fi
  wave_log "inputs re-verified: unchanged after wave P"
  return 0
}

wave_snapshot_tree() {
  # $1 = unit (a WAVE_PRIVATE_TREES member). Copies dist-newstyle to
  # a private snapshot under the evidence dir and verifies the
  # snapshot carries the pre-verified artifact digests (module, client
  # CLI, lifecycle probe: a partial/stale copy fails closed). Sets
  # WAVE_SNAP_DIR to the snapshot path.
  _WS_U="$1"
  _WS_DST="$EVIDENCE_DIR/driver-trees/$_WS_U"
  rm -rf "$_WS_DST"
  if ! mkdir -p "$_WS_DST"; then
    WAVE_ERROR="snapshot $_WS_U: cannot create $_WS_DST"
    return 1
  fi
  if ! cp -a dist-newstyle "$_WS_DST/dist-newstyle"; then
    WAVE_ERROR="snapshot $_WS_U: copy failed"
    return 1
  fi
  _WS_SO=$(find "$_WS_DST/dist-newstyle" -name 'libhaskoki*.so' 2>/dev/null | sort)
  _WS_N=$(printf '%s' "$_WS_SO" | grep -c . || true)
  if [ "$_WS_N" -ne 1 ]; then
    WAVE_ERROR="snapshot $_WS_U: expected exactly one module in copy, found $_WS_N"
    return 1
  fi
  _WS_CLI=$(find "$_WS_DST/dist-newstyle" -path '*haskoki-client/haskoki-client' -type f 2>/dev/null | sort | head -1)
  _WS_PROBE=$(find "$_WS_DST/dist-newstyle" -name 'lifecycle-probe' -type f 2>/dev/null | sort | head -1)
  # Test-only fault injection (HASKOKI_FAKE_* knob, never set in
  # gates): corrupt one snapshot artifact so the digest comparison
  # below is exercised.
  case "${HASKOKI_FAKE_CORRUPT_SNAPSHOT:-}" in
    so) echo "# corrupt" >>"$_WS_SO" ;;
    client) [ -n "$_WS_CLI" ] && echo "# corrupt" >>"$_WS_CLI" ;;
    probe) [ -n "$_WS_PROBE" ] && echo "# corrupt" >>"$_WS_PROBE" ;;
  esac
  _WS_SUM=$(sha256sum "$_WS_SO" | awk '{print $1}')
  if [ -z "$_WS_SUM" ] || [ "$_WS_SUM" != "$WAVE_SO_DIGEST" ]; then
    WAVE_ERROR="snapshot $_WS_U: module digest mismatch (copy fidelity)"
    return 1
  fi
  _WS_CSUM=$(sha256sum "$_WS_CLI" 2>/dev/null | awk '{print $1}')
  if [ -z "$_WS_CLI" ] || [ -z "$_WS_CSUM" ] || [ "$_WS_CSUM" != "$WAVE_CLI_DIGEST" ]; then
    WAVE_ERROR="snapshot $_WS_U: client digest mismatch (copy fidelity)"
    return 1
  fi
  _WS_PSUM=$(sha256sum "$_WS_PROBE" 2>/dev/null | awk '{print $1}')
  if [ -z "$_WS_PROBE" ] || [ -z "$_WS_PSUM" ] || [ "$_WS_PSUM" != "$WAVE_PROBE_DIGEST" ]; then
    WAVE_ERROR="snapshot $_WS_U: probe digest mismatch (copy fidelity)"
    return 1
  fi
  _WS_FILES=$(find "$_WS_DST/dist-newstyle" -type f 2>/dev/null | wc -l)
  wave_log "snapshot $_WS_U: $_WS_DST/dist-newstyle (files=${_WS_FILES##* } module-sha256=$_WS_SUM client-sha256=$_WS_CSUM probe-sha256=$_WS_PSUM)"
  WAVE_SNAP_DIR="$_WS_DST/dist-newstyle"
  return 0
}

run_driver_unit_bg() {
  # $1=unit $2=key $3=log $4=skip(0/1) $5=snapshot-dir-or-empty
  # $6=port-or-empty. Background worker: fresh log, rc, cmd and cid
  # files (never reused), one unit under the kill guard, the exit
  # status in the rc file, the exact command in the cmd file, the
  # container id in the cid file (--cidfile, plus a unique --name per
  # run for the sweep backstop), and one receipt line appended. The
  # docker argv and the recorded command are built from the same
  # conditionals (serial argv shape plus the wave options), and every
  # interpolated path in the recorded command keeps exact shell
  # quoting; the replay test executes the recorded command verbatim.
  _WU_U="$1"; _WU_KEY="$2"; _WU_LOG="$3"; _WU_SKIP="$4"; _WU_SNAP="$5"; _WU_PORT="$6"
  _WU_CIDFILE="$WAVE_RC/$_WU_KEY.cid"
  _WU_CNAME="haskoki-wave-$WAVE_RUN_ID-$_WU_KEY"
  # The recorded command clears the stale cidfile first: the cid file
  # is retained evidence, and docker refuses an existing --cidfile
  # (rc=125), so a verbatim replay would fail without this prefix.
  _WU_CMD="rm -f '$(wave_sq "$_WU_CIDFILE")' && timeout -s KILL $DRIVER_TIMEOUT docker run --rm --network host -v \"\$PWD:/work\" -w /work --cidfile '$(wave_sq "$_WU_CIDFILE")' --name $_WU_CNAME"
  set -- run --rm --network host -v "$PWD:/work" -w /work \
    --cidfile "$_WU_CIDFILE" --name "$_WU_CNAME"
  if [ -n "$_WU_SNAP" ]; then
    _WU_CMD="$_WU_CMD -v '$(wave_sq "$_WU_SNAP"):/work/dist-newstyle'"
    set -- "$@" -v "$_WU_SNAP:/work/dist-newstyle"
  fi
  if [ "$_WU_U" = "test-proxy-parity.sh" ] && [ -n "${HASKOKI_PROXY_DIR:-}" ]; then
    _WU_CMD="$_WU_CMD -v '$(wave_sq "$HASKOKI_PROXY_DIR"):/opt/pkcs11-proxy-ng:ro'"
    set -- "$@" -v "$HASKOKI_PROXY_DIR:/opt/pkcs11-proxy-ng:ro"
  fi
  if [ "$_WU_SKIP" = "1" ]; then
    _WU_CMD="$_WU_CMD --env HASKOKI_DRIVER_SKIP_BUILD=1"
    set -- "$@" --env HASKOKI_DRIVER_SKIP_BUILD=1
  fi
  if [ -n "$_WU_PORT" ]; then
    _WU_CMD="$_WU_CMD --env HASKOKI_PROXY_PORT=$_WU_PORT"
    set -- "$@" --env "HASKOKI_PROXY_PORT=$_WU_PORT"
  fi
  if [ "$_WU_U" = "test-c-abi.sh --negative" ]; then
    _WU_CMD="$_WU_CMD $WAVE_IMAGE scripts/test-c-abi.sh --negative"
    set -- "$@" "$WAVE_IMAGE" scripts/test-c-abi.sh --negative
  else
    _WU_CMD="$_WU_CMD $WAVE_IMAGE scripts/$_WU_U"
    set -- "$@" "$WAVE_IMAGE" "scripts/$_WU_U"
  fi
  rm -f "$_WU_LOG" "$WAVE_RC/$_WU_KEY.rc" "$WAVE_RC/$_WU_KEY.cmd" "$_WU_CIDFILE"
  printf '%s' "$_WU_CMD" >"$WAVE_RC/$_WU_KEY.cmd"
  _WU_START=$(date +%s)
  run_demo_guarded "$_WU_LOG" "$WAVE_GUARD_SECS" \
    timeout -s KILL "$DRIVER_TIMEOUT" docker "$@"
  _WU_RC=$DEMO_GUARD_RC
  echo "$_WU_RC" >"$WAVE_RC/$_WU_KEY.rc"
  _WU_DUR=$(($(date +%s) - _WU_START))
  echo "unit $_WU_U: rc=$_WU_RC duration=${_WU_DUR}s log=$_WU_LOG" >>"$WAVE_LOG"
}

join_driver_unit() {
  # $1=unit $2=key $3=log. Fail-closed join for one finished unit: a
  # numeric rc fresher than the run start, a log that exists, is
  # fresher than the run start, carries THIS unit's marker and is no
  # longer held open, plus a verified-exited container (recorded cid;
  # survivors are force-removed and fail the unit). Sets JOIN_RC to
  # the unit exit status and writes it to the key's .joined file, or 1
  # with a marker line when anything is missing, stale, mismatched,
  # still open or surviving - except a guard kill (rc 137) with a
  # straggler-held log, which keeps 137 with its own marker line
  # (still a miss, distinctly).
  _WJ_U="$1"; _WJ_KEY="$2"; _WJ_LOG="$3"
  JOIN_RC=1
  _WJ_VAL=$(cat "$WAVE_RC/$_WJ_KEY.rc" 2>/dev/null) || _WJ_VAL=""
  case "$_WJ_VAL" in ''|*[!0-9]*)
    echo "unit $_WJ_U: MISSING RC (fail closed)" >>"$WAVE_LOG"
    echo 1 >"$WAVE_RC/$_WJ_KEY.joined"
    return ;;
  esac
  if [ -z "$(find "$WAVE_RC/$_WJ_KEY.rc" -newer "$WAVE_MARK" 2>/dev/null)" ]; then
    echo "unit $_WJ_U: STALE RC (fail closed)" >>"$WAVE_LOG"
    echo 1 >"$WAVE_RC/$_WJ_KEY.joined"
    return
  fi
  if [ ! -f "$_WJ_LOG" ]; then
    echo "unit $_WJ_U: MISSING LOG (fail closed)" >>"$WAVE_LOG"
    echo 1 >"$WAVE_RC/$_WJ_KEY.joined"
    return
  fi
  if [ -z "$(find "$_WJ_LOG" -newer "$WAVE_MARK" 2>/dev/null)" ]; then
    echo "unit $_WJ_U: STALE LOG (fail closed)" >>"$WAVE_LOG"
    echo 1 >"$WAVE_RC/$_WJ_KEY.joined"
    return
  fi
  if ! grep -F -q "$_WJ_U" "$_WJ_LOG" 2>/dev/null; then
    echo "unit $_WJ_U: MISMATCH LOG (fail closed)" >>"$WAVE_LOG"
    echo 1 >"$WAVE_RC/$_WJ_KEY.joined"
    return
  fi
  if demo_log_held_open "$_WJ_LOG"; then
    if [ "$_WJ_VAL" = "137" ]; then
      echo "unit $_WJ_U: LOG STILL OPEN after guard kill rc=137 (fail closed)" >>"$WAVE_LOG"
      echo 137 >"$WAVE_RC/$_WJ_KEY.joined"
      JOIN_RC=137
    else
      echo "unit $_WJ_U: LOG STILL OPEN (fail closed)" >>"$WAVE_LOG"
      echo 1 >"$WAVE_RC/$_WJ_KEY.joined"
    fi
    return
  fi
  # The guard killed the host client, but --rm removal happens at
  # container exit: verify this unit's container exited (recorded cid),
  # force-remove survivors, fail the unit closed. A missing/garbled cid
  # record (client died before create) has nothing per-unit to verify;
  # the name-filter sweep still catches orphans.
  _WJ_CID=$(cat "$WAVE_RC/$_WJ_KEY.cid" 2>/dev/null) || _WJ_CID=""
  case "$_WJ_CID" in
    ''|*[!0-9a-zA-Z_.-]*)
      echo "unit $_WJ_U: no cid record (name sweep still applies)" >>"$WAVE_LOG"
      ;;
    *)
      wave_reap_cid "$_WJ_CID" "unit $_WJ_U"
      _WJ_REAP=$?
      if [ "$_WJ_REAP" -ne 0 ]; then
        echo 1 >"$WAVE_RC/$_WJ_KEY.joined"
        JOIN_RC=1
        return
      fi
      ;;
  esac
  echo "$_WJ_VAL" >"$WAVE_RC/$_WJ_KEY.joined"
  JOIN_RC="$_WJ_VAL"
}

run_driver_wave() {
  # $1=wave-name ("P" or "C") $2=width $3=skip(0/1) $4...=units
  # ("test-x.sh" or "test-c-abi.sh --negative", the leg quoted by the
  # caller). Runs one wave with at most $2 units in flight, then joins
  # every unit (fail-fast:false: a miss never stops the wave).
  _RW_NAME="$1"; _RW_WIDTH="$2"; _RW_SKIP="$3"; shift 3
  wave_log "wave $_RW_NAME start (width=$_RW_WIDTH skip=$_RW_SKIP)"
  _RW_RUNNING=""
  _RW_COUNT=0
  for _RW_U in "$@"; do
    if [ "$_RW_COUNT" -ge "$_RW_WIDTH" ]; then
      _RW_OLDEST=${_RW_RUNNING%% *}
      wait "$_RW_OLDEST" 2>/dev/null
      case "$_RW_RUNNING" in
        *" "*) _RW_RUNNING=${_RW_RUNNING#* } ;;
        *) _RW_RUNNING="" ;;
      esac
      _RW_COUNT=$((_RW_COUNT - 1))
    fi
    _RW_KEY=$(wave_unit_key "$_RW_U")
    _RW_LOG=$(wave_unit_log "$_RW_U")
    _RW_PORT=$(wave_port_for "$_RW_U")
    _RW_SNAP=""
    case " $WAVE_PRIVATE_TREES " in
      *" $_RW_U "*) _RW_SNAP="$EVIDENCE_DIR/driver-trees/$_RW_U/dist-newstyle" ;;
    esac
    echo "--- wave unit: $_RW_U"
    run_driver_unit_bg "$_RW_U" "$_RW_KEY" "$_RW_LOG" "$_RW_SKIP" "$_RW_SNAP" "$_RW_PORT" &
    _RW_RUNNING="${_RW_RUNNING:+$_RW_RUNNING }$!"
    _RW_COUNT=$((_RW_COUNT + 1))
  done
  for _RW_PID in $_RW_RUNNING; do
    wait "$_RW_PID" 2>/dev/null
  done
  for _RW_U in "$@"; do
    join_driver_unit "$_RW_U" "$(wave_unit_key "$_RW_U")" "$(wave_unit_log "$_RW_U")"
  done
  if ! wave_sweep_containers; then
    WAVE_SWEEP_FAILED=1
  fi
  wave_log "wave $_RW_NAME joined"
  return 0
}

run_driver_waves() {
  # $1=evidence dir. The coordinator: frozen inputs (pre-build +
  # pre-verify + inputs manifest), port assignment, private-tree
  # snapshots, wave P at the helper width, input/container
  # re-verification, then the width-1 serial tail. Snapshots are
  # retained as replayable evidence (see below).
  # Per-unit results land in joined rc + cmd files; the caller records
  # the manifest in inventory order. Setup failures return 1
  # (WAVE_ERROR set, no unit launched); a unit miss never stops the
  # waves (fail-fast:false join, like the serial runner).
  WAVE_ERROR=""
  WAVE_SWEEP_FAILED=""
  WAVE_RUN_ID="$$-$(date +%s)"
  _RWS_EV="$1"
  WAVE_LOG="$_RWS_EV/driver-wave.log"
  WAVE_RC="$_RWS_EV/driver-wave"
  # The held-open check's fallback line when neither fuser nor /proc
  # exists names DEMO_LOG; point it at this receipt (the demo leg
  # re-points it later).
  DEMO_LOG="$WAVE_LOG"
  : >"$WAVE_LOG" || { WAVE_ERROR="cannot write $WAVE_LOG"; return 1; }
  rm -rf "$WAVE_RC" "$_RWS_EV/driver-trees"
  mkdir -p "$WAVE_RC" || { WAVE_ERROR="cannot create $WAVE_RC"; return 1; }
  WAVE_MARK="$WAVE_RC/.run-start"
  touch "$WAVE_MARK" 2>/dev/null || WAVE_MARK="/nonexistent-run-start"
  WAVE_GUARD_SECS="${HASKOKI_DRIVER_GUARD_SECS:-2100}"
  case "$WAVE_GUARD_SECS" in ''|*[!0-9]*) WAVE_GUARD_SECS=2100;; esac
  if [ "$WAVE_GUARD_SECS" -lt 1 ]; then
    WAVE_GUARD_SECS=2100
  fi
  WAVE_IMAGE=$(wave_valid_image_id "${WAVE_IMAGE:-}")
  if [ -z "$WAVE_IMAGE" ]; then
    WAVE_ERROR="wave image is not a frozen id (launch by digest, never the mutable tag)"
    wave_log "FAIL: $WAVE_ERROR"
    return 1
  fi
  wave_log "driver waves: pre-build + pre-verify, then wave P (helper width), then serial tail C (width 1)"
  wave_log "guard: $WAVE_GUARD_SECS s backstop around each timeout -s KILL $DRIVER_TIMEOUT unit"
  wave_log "wave image: $WAVE_IMAGE (frozen id)"
  if ! wave_prebuild; then
    wave_log "FAIL: $WAVE_ERROR"
    return 1
  fi
  if ! wave_freeze_inputs; then
    wave_log "FAIL: $WAVE_ERROR"
    return 1
  fi
  if ! assign_wave_ports; then
    wave_log "FAIL: $WAVE_ERROR"
    return 1
  fi
  if [ -n "$WAVE_PORTS" ]; then
    wave_log "wave ports: $WAVE_PORTS"
  else
    wave_log "wave ports: <none>"
  fi
  for _RWS_PT in $WAVE_PRIVATE_TREES; do
    _RWS_KNOWN=0
    for _RWS_W in $TIER_A $TIER_B; do
      if [ "$_RWS_PT" = "$_RWS_W" ]; then
        _RWS_KNOWN=1
      fi
    done
    if [ "$_RWS_KNOWN" -ne 1 ]; then
      WAVE_ERROR="private-tree member is not a wave unit: $_RWS_PT"
      wave_log "FAIL: $WAVE_ERROR"
      return 1
    fi
  done
  for _RWS_PT in $WAVE_PRIVATE_TREES; do
    if ! wave_snapshot_tree "$_RWS_PT"; then
      wave_log "FAIL: $WAVE_ERROR"
      return 1
    fi
  done
  _RWS_SLOTS=$(sh scripts/gate-concurrency.sh HASKOKI_MAX_SLOTS "$_RWS_EV" 2>>"$WAVE_LOG") || _RWS_SLOTS=""
  case "$_RWS_SLOTS" in ''|*[!0-9]*) _RWS_SLOTS="0";; esac
  _RWS_P_COUNT=1
  for _RWS_U in $TIER_A $TIER_B; do
    _RWS_P_COUNT=$((_RWS_P_COUNT + 1))
  done
  if [ "$_RWS_SLOTS" -lt 1 ]; then
    wave_log "slots: helper output unusable, serial fallback (1 in flight)"
    _RWS_SLOTS=1
  elif [ "$_RWS_SLOTS" -gt "$_RWS_P_COUNT" ]; then
    _RWS_SLOTS="$_RWS_P_COUNT"
  fi
  wave_log "slots: $_RWS_SLOTS in flight (decision: gate-concurrency.log)"
  wave_log "run id: $WAVE_RUN_ID (wave container names: haskoki-wave-$WAVE_RUN_ID-<key>)"
  wave_log "wave units: $TIER_A $TIER_B test-c-abi.sh --negative"
  run_driver_wave P "$_RWS_SLOTS" 1 $TIER_A $TIER_B "test-c-abi.sh --negative"
  if [ -n "$WAVE_SWEEP_FAILED" ]; then
    wave_log "wave P residue persists: bench never starts (fail closed)"
    return 1
  fi
  if ! wave_reverify_inputs; then
    wave_log "FAIL: $WAVE_ERROR"
    return 1
  fi
  _RWS_LOAD="$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo unknown)"
  _RWS_NPROC="$(nproc 2>/dev/null || echo unknown)"
  _RWS_MEM="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null || echo unknown)"
  wave_log "bench gate: load1=$_RWS_LOAD nproc=$_RWS_NPROC memavail_kb=$_RWS_MEM (zero wave containers verified)"
  wave_log "serial tail units: $TIER_C"
  # No wave-vs-serial bench timing comparison here: the plan's
  # +/-15% band was dropped per owner ruling — on this shared
  # host wave-free serials alone differed +22/+24% per leg, so
  # the noise floor swamps the band and any cross-run timing
  # comparison is meaningless. The bench's own 2x
  # off/unattached criterion stays the per-run sanity check.
  # To reinstate: a quiet host plus a re-measured noise floor.
  run_driver_wave C 1 0 $TIER_C
  if [ -n "$WAVE_SWEEP_FAILED" ]; then
    return 1
  fi
  # Snapshot lifecycle: created + digest-verified before wave P (see
  # wave_snapshot_tree), mounted by the private-tree units, then
  # RETAINED as replayable evidence — the recorded manifest commands
  # bind these paths, so auto-deleting them would unreplay the
  # manifest. Pruned with the evidence dir by the operator, never by
  # the runner. (A fresh run over a reused evidence dir clears them up
  # front with the wave dir.)
  for _RWS_PT in $WAVE_PRIVATE_TREES; do
    wave_log "retained $_RWS_PT tree ($EVIDENCE_DIR/driver-trees/$_RWS_PT) as replayable evidence"
  done
  wave_log "driver waves: joins complete"
  return 0
}
# DRIVER-WAVE-END

# BUNDLE-HANDOFF-BEGIN -- the NUL-safe tree digest + handoff writers +
# validator shared by both phases (single recomputation mechanism: the
# producer writes, evidence-only recomputes + byte-compares).
valid_digest() {
  # $1 = candidate. True iff 64 lowercase hex (a usable sha256: a
  # failed hash yields EMPTY, which must never validate).
  case "$1" in
    ""|*[!0-9a-f]*) return 1 ;;
  esac
  [ "${#1}" -eq 64 ]
}

sha_of_file() {
  # $1 = path. Prints the file's sha256, else nothing (rc nonzero).
  # No pipeline: the hash operation's own status is the verdict (a
  # `sha256sum | awk` pipe would report awk's success on failure).
  _SOF_RAW=$(sha256sum -z "$1" 2>/dev/null) || return 1
  _SOF_HEX=${_SOF_RAW%% *}
  [ -n "$_SOF_HEX" ] || return 1
  printf '%s' "$_SOF_HEX"
}

write_tree_manifest() {
  # $1 = tree, $2 = manifest out (absolute). Writes EXACTLY the
  # concatenated typed NUL-framed records for every regular file and
  # symlink under the tree, in frozen find|sort order: `F <mode-octal>
  # <name>\0<sha256-of-bytes>\0` for files, `L <mode-octal>
  # <name>\0<readlink-target>\0` for links (targets recorded, NEVER
  # followed: a retarget to same-content bytes changes the record).
  # Returns nonzero without writing a usable manifest on any error.
  _WTM_TREE="$1"; _WTM_OUT="$2"
  [ -d "$_WTM_TREE" ] || return 1
  # The consumer runs from a file (not `python3 -`): its stdin carries
  # the find/sort data stream, which a heredoc script would displace.
  _WTM_PY="$EVIDENCE_DIR/.tree-manifest-consumer.py"
  cat >"$_WTM_PY" <<'PYEOF' || return 1
import hashlib, os, stat, sys
out = sys.argv[1]
recs = []
for name in sys.stdin.buffer.read().split(b"\0"):
    if not name:
        continue
    st = os.lstat(name)
    mode = format(stat.S_IMODE(st.st_mode), "o").encode("ascii")
    if stat.S_ISLNK(st.st_mode):
        recs.append(b"L " + mode + b" " + name + b"\0"
                    + os.readlink(name) + b"\0")
    elif stat.S_ISREG(st.st_mode):
        with open(name, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        recs.append(b"F " + mode + b" " + name + b"\0"
                    + digest.encode("ascii") + b"\0")
    else:
        sys.stderr.write("tree manifest: not a file or link: %r\n"
                         % (name,))
        sys.exit(1)
with open(out, "wb") as handle:
    for rec in recs:
        handle.write(rec)
PYEOF
  # STAGED, never piped: POSIX sh has no pipefail, so a find|sort
  # pipeline would hide a failed find/sort behind the consumer's
  # success. Every stage's own status is checked; the stage files are
  # recreated per walk (never reused).
  _WTM_LIST="$EVIDENCE_DIR/.tree-manifest.list"
  _WTM_SORTED="$EVIDENCE_DIR/.tree-manifest.sorted"
  rm -f "$_WTM_LIST" "$_WTM_SORTED"
  ( cd "$_WTM_TREE" && find . \( -type f -o -type l \) -print0 \
    >"$_WTM_LIST" ) || return 1
  LC_ALL=C sort -z "$_WTM_LIST" -o "$_WTM_SORTED" || return 1
  # The consumer runs with cwd INSIDE the tree (entry names are
  # tree-relative); the helper + outputs are absolute (resolved
  # against the checkout before the walk), so they stay addressable.
  ( cd "$_WTM_TREE" && python3 "$_WTM_PY" "$_WTM_OUT" \
    <"$_WTM_SORTED" ) || return 1
  rm -f "$_WTM_LIST" "$_WTM_SORTED"
  return 0
}

write_handoff_ok() {
  # Bundles TREE/STAGED/TREE_DIGEST/ARCH_SHA (emit globals) into the
  # frozen 7-field handoff with BUILD_STATUS=ok. printf, never echo:
  # values carry paths (an escape-expanding echo truncates at `\c`).
  {
    printf '%s\n' "BUNDLE_TREE=$TREE"
    printf '%s\n' "STAGED_ARCHIVE=$STAGED"
    printf '%s\n' "TREE_DIGEST=$TREE_DIGEST"
    printf '%s\n' "TREE_MANIFEST=$EVIDENCE_DIR/tree.manifest"
    printf '%s\n' "ARCHIVE_DIGEST=$ARCH_SHA"
    printf '%s\n' "BUILD_STATUS=ok"
    printf '%s\n' "BUILD_LOG=$EVIDENCE_DIR/make-release.sh.log"
  } >"$EVIDENCE_DIR/bundle-handoff.env" \
    || fail "cannot write bundle handoff"
}

write_handoff_failed() {
  # $1 = build|stage. Identity fields stay none (nothing to bind);
  # BUNDLE_TREE keeps its path when the tree exists (as today).
  {
    printf '%s\n' "BUNDLE_TREE=$TREE"
    printf '%s\n' "STAGED_ARCHIVE=none"
    printf '%s\n' "TREE_DIGEST=none"
    printf '%s\n' "TREE_MANIFEST=none"
    printf '%s\n' "ARCHIVE_DIGEST=none"
    printf '%s\n' "BUILD_STATUS=failed:$1"
    printf '%s\n' "BUILD_LOG=$EVIDENCE_DIR/make-release.sh.log"
  } >"$EVIDENCE_DIR/bundle-handoff.env" \
    || fail "cannot write bundle handoff"
}

bundle_physical_roots() {
  # Resolves the physical checkout/evidence roots + bundle version for
  # path anchoring. Sets _BPR_PWD _BPR_EV _BPR_VER. Returns 1 with
  # _BUNDLE_CHECK_WHY on failure. Shared by the pre-wave check and the
  # install/lane boundaries (single mechanism, no drift).
  _BUNDLE_CHECK_WHY=""
  _BPR_VER=$(grep -m1 '^version:' haskoki.cabal 2>/dev/null | awk '{print $2}')
  [ -n "$_BPR_VER" ] \
    || { _BUNDLE_CHECK_WHY="cannot parse version from haskoki.cabal"; return 1; }
  _BPR_PWD=$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$PWD" 2>/dev/null) || _BPR_PWD=""
  _BPR_EV=$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$EVIDENCE_DIR" 2>/dev/null) || _BPR_EV=""
  if [ -z "$_BPR_PWD" ] || [ -z "$_BPR_EV" ]; then
    _BUNDLE_CHECK_WHY="cannot resolve physical roots"
    return 1
  fi
  return 0
}

bundle_assert_physical() {
  # $1 = path, $2 = expected realpath. Refuses a symlink at the path
  # itself (leaf) or in any parent dir below the roots (realpath
  # inequality) -- byte-identical foreign bytes still refuse: the bundle
  # is BOUND to this run's output. Returns 1 with _BUNDLE_CHECK_WHY on
  # refusal. Shared by the pre-wave check and the install/lane
  # boundaries (single mechanism, no drift).
  if [ -L "$1" ]; then
    _BUNDLE_CHECK_WHY="symlink substitution refused: $1"
    return 1
  fi
  _BAP_REAL=$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1" 2>/dev/null) || _BAP_REAL=""
  if [ -z "$_BAP_REAL" ]; then
    _BUNDLE_CHECK_WHY="cannot resolve $1"
    return 1
  fi
  if [ "$_BAP_REAL" != "$2" ]; then
    _BUNDLE_CHECK_WHY="symlink substitution refused: $1 (-> $_BAP_REAL)"
    return 1
  fi
  return 0
}

bundle_check_live_inputs() {
  # $1 = bundle tree (checkout-relative or absolute, as validated),
  # $2 = staged archive (absolute), $3 = validated tree digest,
  # $4 = validated archive digest, $5 = scratch manifest path.
  # Revalidates the LIVE install/lane inputs against previously VALIDATED
  # digests (caller-held, never re-read from disk): physical anchoring of
  # both inputs + tree-manifest recompute compared DIRECTLY against $3
  # (the on-disk manifest is untrusted input here, not a baseline) +
  # archive rehash compared against $4. Sets _BUNDLE_TREE_ACTUAL and
  # _BUNDLE_ARCH_ACTUAL (digests of what the consumer opened; empty when
  # unreadable) and returns 1 with _BUNDLE_CHECK_WHY on any divergence.
  _BCLI_TREE="$1"; _BCLI_STAGED="$2"; _BCLI_TDIGEST="$3"
  _BCLI_ADIGEST="$4"; _BCLI_TMP="$5"
  _BUNDLE_TREE_ACTUAL=""; _BUNDLE_ARCH_ACTUAL=""; _BUNDLE_CHECK_WHY=""
  bundle_physical_roots || return 1
  case "$_BCLI_TREE" in
    /*) _BCLI_TREE_ABS="$_BCLI_TREE" ;;
    *) _BCLI_TREE_ABS="$PWD/$_BCLI_TREE" ;;
  esac
  bundle_assert_physical "$_BCLI_TREE_ABS" \
    "$_BPR_PWD/dist-release/haskoki-$_BPR_VER" || return 1
  bundle_assert_physical "$_BCLI_STAGED" \
    "$_BPR_EV/staged/haskoki-$_BPR_VER-linux-x86_64.tar.gz" || return 1
  # Best-effort actuals first (the row records what was opened even on
  # refusal), then the binding comparisons in order.
  if write_tree_manifest "$_BCLI_TREE" "$_BCLI_TMP" 2>/dev/null; then
    _BUNDLE_TREE_ACTUAL=$(sha_of_file "$_BCLI_TMP" 2>/dev/null) \
      || _BUNDLE_TREE_ACTUAL=""
  fi
  _BUNDLE_ARCH_ACTUAL=$(sha_of_file "$_BCLI_STAGED" 2>/dev/null) \
    || _BUNDLE_ARCH_ACTUAL=""
  if [ -z "$_BUNDLE_TREE_ACTUAL" ]; then
    _BUNDLE_CHECK_WHY="bundle tree unreadable: $_BCLI_TREE"
    return 1
  fi
  if [ "$_BUNDLE_TREE_ACTUAL" != "$_BCLI_TDIGEST" ]; then
    _BUNDLE_CHECK_WHY="bundle tree digest mismatch: live tree differs from validated digest"
    return 1
  fi
  if [ -z "$_BUNDLE_ARCH_ACTUAL" ]; then
    _BUNDLE_CHECK_WHY="staged archive unreadable: $_BCLI_STAGED"
    return 1
  fi
  if [ "$_BUNDLE_ARCH_ACTUAL" != "$_BCLI_ADIGEST" ]; then
    _BUNDLE_CHECK_WHY="staged archive digest mismatch: live archive differs from validated digest"
    return 1
  fi
  return 0
}

validate_handoff() {
  # First step of the evidence phase: structure-check the handoff and,
  # on ok, recompute + byte-compare every digest. Fails closed (no
  # manifest, no waves) on anything unexpected, EXCEPT a poisoned BUILD_LOG
  # on a FAILED handoff (which warns and continues -- a poisoned log path
  # must never stop the waves; the build line records MISS against a
  # synthesized diagnostic). Exports VH_TREE, VH_STAGED, VH_TREE_DIGEST,
  # VH_MANIFEST, VH_ARCH_DIGEST, VH_STATUS, VH_BUILDLOG,
  # VH_BUILDLOG_POISONED, VH_RC, VH_CMD for the caller.
  _VH_F="$EVIDENCE_DIR/bundle-handoff.env"
  [ -f "$_VH_F" ] \
    || fail "bundle handoff missing: $_VH_F (run --emit-bundle first)"
  # Cross-phase scope equality: this phase's scope must EQUAL the
  # emit record (a missing record refuses just as loudly).
  _VH_EMIT_SCOPE=$(head -n 1 "$EVIDENCE_DIR/emit-scope" 2>/dev/null) \
    || _VH_EMIT_SCOPE=""
  [ "$_VH_EMIT_SCOPE" = "$SCOPE_REQ" ] \
    || fail "scope mismatch: emit [${_VH_EMIT_SCOPE:-missing}] vs this phase [$SCOPE_REQ]"
  for _VH_K in BUNDLE_TREE STAGED_ARCHIVE TREE_DIGEST TREE_MANIFEST \
      ARCHIVE_DIGEST BUILD_STATUS BUILD_LOG; do
    _VH_C=$(grep -c "^$_VH_K=" "$_VH_F" 2>/dev/null) || _VH_C=0
    [ "$_VH_C" -eq 1 ] \
      || fail "bundle handoff malformed: $_VH_K not exactly once"
  done
  VH_TREE=$(grep '^BUNDLE_TREE=' "$_VH_F" | cut -d= -f2-)
  VH_STAGED=$(grep '^STAGED_ARCHIVE=' "$_VH_F" | cut -d= -f2-)
  VH_TREE_DIGEST=$(grep '^TREE_DIGEST=' "$_VH_F" | cut -d= -f2-)
  VH_MANIFEST=$(grep '^TREE_MANIFEST=' "$_VH_F" | cut -d= -f2-)
  VH_ARCH_DIGEST=$(grep '^ARCHIVE_DIGEST=' "$_VH_F" | cut -d= -f2-)
  VH_STATUS=$(grep '^BUILD_STATUS=' "$_VH_F" | cut -d= -f2-)
  VH_BUILDLOG=$(grep '^BUILD_LOG=' "$_VH_F" | cut -d= -f2-)
  case "$VH_STATUS" in
    ok|failed:build|failed:stage) ;;
    *) fail "bundle handoff has bad BUILD_STATUS: [$VH_STATUS]" ;;
  esac
  [ -f "$EVIDENCE_DIR/make-release.sh.rc" ] \
    || fail "bundle handoff validation failed: build record inconsistent (make-release.sh.rc missing)"
  [ -f "$EVIDENCE_DIR/make-release.sh.cmd" ] \
    || fail "bundle handoff validation failed: build record inconsistent (make-release.sh.cmd missing)"
  VH_RC=$(cat "$EVIDENCE_DIR/make-release.sh.rc" 2>/dev/null) || VH_RC=""
  case "$VH_RC" in ''|*[!0-9]*)
    fail "bundle handoff validation failed: build record inconsistent (rc not numeric)" ;;
  esac
  VH_CMD=$(cat "$EVIDENCE_DIR/make-release.sh.cmd" 2>/dev/null) || VH_CMD=""
  [ -n "$VH_CMD" ] \
    || fail "bundle handoff validation failed: build record inconsistent (empty build command)"
  if [ "$VH_RC" -eq 0 ]; then
    case "$VH_STATUS" in
      ok|failed:stage) ;;
      *) fail "bundle handoff validation failed: build record inconsistent (rc=0 with $VH_STATUS)" ;;
    esac
  else
    [ "$VH_STATUS" = "failed:build" ] \
      || fail "bundle handoff validation failed: build record inconsistent (rc=$VH_RC with $VH_STATUS)"
  fi
  VH_BUILDLOG_POISONED=""
  if [ ! -f "$VH_BUILDLOG" ]; then
    case "$VH_STATUS" in
      failed:build|failed:stage)
        echo "warning: build log unusable on $VH_STATUS handoff: $VH_BUILDLOG (continuing: waves + BLOCKED)" >&2
        VH_BUILDLOG_POISONED=1
        ;;
      *)
        fail "bundle handoff validation failed: build log missing: $VH_BUILDLOG"
        ;;
    esac
  fi
  if [ "$VH_STATUS" = "ok" ]; then
    # Path binding: the bundle is BOUND to THIS run's output (path +
    # digest recorded). The expected paths derive from the current
    # checkout (version) + evidence dir -- never from the handoff
    # itself -- so a foreign or rewritten BUNDLE_TREE refuses EVEN
    # when byte-identical.
    _VH_VER=$(grep -m1 '^version:' haskoki.cabal 2>/dev/null | awk '{print $2}')
    [ -n "$_VH_VER" ] \
      || fail "bundle handoff validation failed: cannot parse version from haskoki.cabal"
    [ "$VH_TREE" = "dist-release/haskoki-$_VH_VER" ] \
      || fail "bundle handoff validation failed: bundle tree not from this emit: $VH_TREE"
    [ "$VH_STAGED" = "$EVIDENCE_DIR/staged/haskoki-$_VH_VER-linux-x86_64.tar.gz" ] \
      || fail "bundle handoff validation failed: staged archive not from this emit: $VH_STAGED"
    [ "$VH_MANIFEST" = "$EVIDENCE_DIR/tree.manifest" ] \
      || fail "bundle handoff validation failed: tree manifest not from this emit: $VH_MANIFEST"
    [ "$VH_BUILDLOG" = "$EVIDENCE_DIR/make-release.sh.log" ] \
      || fail "bundle handoff validation failed: build log not from this emit: $VH_BUILDLOG"
    # Physical anchoring: the expected outputs must be REAL paths under the
    # physical checkout/evidence roots -- no symlink at the expected location
    # or in any parent dir below the roots (a symlink there resolving to
    # byte-identical foreign bytes still refuses: the bundle is BOUND to THIS
    # run's output). Interior tree symlinks (bundle CONTENT, recorded as L
    # records) are unaffected: only the output paths themselves are checked.
    # The install/lane boundaries share this exact mechanism
    # (bundle_physical_roots + bundle_assert_physical): one anchoring rule,
    # no drift between call sites.
    bundle_physical_roots \
      || fail "bundle handoff validation failed: $_BUNDLE_CHECK_WHY"
    bundle_assert_physical "$PWD/$VH_TREE" \
      "$_BPR_PWD/dist-release/haskoki-$_BPR_VER" \
      || fail "bundle handoff validation failed: $_BUNDLE_CHECK_WHY"
    bundle_assert_physical "$VH_STAGED" \
      "$_BPR_EV/staged/haskoki-$_BPR_VER-linux-x86_64.tar.gz" \
      || fail "bundle handoff validation failed: $_BUNDLE_CHECK_WHY"
    bundle_assert_physical "$VH_MANIFEST" "$_BPR_EV/tree.manifest" \
      || fail "bundle handoff validation failed: $_BUNDLE_CHECK_WHY"
    bundle_assert_physical "$VH_BUILDLOG" "$_BPR_EV/make-release.sh.log" \
      || fail "bundle handoff validation failed: $_BUNDLE_CHECK_WHY"
    [ "$VH_TREE" != "none" ] && [ -d "$VH_TREE" ] \
      || fail "bundle handoff validation failed: bundle tree missing: $VH_TREE"
    [ -f "$VH_MANIFEST" ] \
      || fail "bundle handoff validation failed: tree manifest missing: $VH_MANIFEST"
    _VH_TMP="$EVIDENCE_DIR/.tree-manifest.check"
    write_tree_manifest "$VH_TREE" "$_VH_TMP" \
      || fail "bundle handoff validation failed: tree re-digest failed"
    cmp -s "$_VH_TMP" "$VH_MANIFEST" \
      || fail "bundle handoff validation failed: tree digest mismatch"
    rm -f "$_VH_TMP"
    valid_digest "$VH_TREE_DIGEST" \
      || fail "bundle handoff validation failed: manifest digest malformed"
    _VH_MD=$(sha_of_file "$VH_MANIFEST") || _VH_MD=""
    valid_digest "$_VH_MD" \
      || fail "bundle handoff validation failed: manifest rehash failed"
    [ "$_VH_MD" = "$VH_TREE_DIGEST" ] \
      || fail "bundle handoff validation failed: manifest digest mismatch"
    [ -f "$VH_STAGED" ] \
      || fail "bundle handoff validation failed: staged archive missing: $VH_STAGED"
    valid_digest "$VH_ARCH_DIGEST" \
      || fail "bundle handoff validation failed: archive digest malformed"
    _VH_AD=$(sha_of_file "$VH_STAGED") || _VH_AD=""
    valid_digest "$_VH_AD" \
      || fail "bundle handoff validation failed: archive rehash failed"
    [ "$_VH_AD" = "$VH_ARCH_DIGEST" ] \
      || fail "bundle handoff validation failed: archive digest mismatch"
  fi
  rm -f "$EVIDENCE_DIR/.tree-manifest.check"
}
# BUNDLE-HANDOFF-END

own_emit_path() {
  # $1 = emit output path. Ensures it is ABSENT, preserving obstructing
  # evidence by MOVE-ASIDE (never deleting evidence a human might need).
  # Tries rm -rf first (normal prior-run outputs); when that fails (e.g. a
  # directory with a read-only subtree), renames the entry aside within the
  # writable evidence dir -- rename needs only parent write permission, so
  # it moves read-only subtrees WITHOUT chmod (no chmod is ever done: one
  # would enable a later rm to delete the preserved human evidence).
  # Returns nonzero with the path still present when even the move fails
  # (caller fails loud; for LOG paths the evidence phase still continues
  # the waves -- see validate_handoff).
  _OEP_P="$1"
  [ -e "$_OEP_P" ] || [ -L "$_OEP_P" ] || return 0
  rm -rf "$_OEP_P" 2>/dev/null
  [ -e "$_OEP_P" ] || [ -L "$_OEP_P" ] || return 0
  _OEP_SIDE="$_OEP_P.obstructed.$$"
  if [ -e "$_OEP_SIDE" ] || [ -L "$_OEP_SIDE" ]; then
    _OEP_SIDE="$_OEP_P.obstructed.$$.$(date -u +%Y%m%dT%H%M%SZ 2>/dev/null || echo retry)"
  fi
  mv "$_OEP_P" "$_OEP_SIDE" 2>/dev/null
  [ -e "$_OEP_P" ] || [ -L "$_OEP_P" ] || return 0
  return 1
}

install_write_diagnostic() {
  # $1 = diagnostic text (one line), $2 = primary install log,
  # $3 = alternate diagnostic. Writes the text to the first writable
  # of: the primary AS-IS (never swept -- a fault between the cleanup
  # and this write refuses the primary, fail closed), the owned
  # alternate, a FRESH mktemp filename (the fixed alternate may itself
  # be obstructed). Each candidate is attempted with a SINGLE scoped
  # redirection (a plain `>file` duplicating onto stdout -- no fixed
  # high fd, so fd exhaustion cannot defeat the open while ordinary
  # writes still work; a redirection failure on `printf`, a regular
  # builtin, is a plain nonzero status under every shell, never fatal
  # the way it is on the special builtin `exec`). The WRITE ITSELF is
  # checked (status plus a non-empty file) BEFORE the path binds: a
  # failed or short write falls through to the next candidate instead
  # of recording. Sets _IOD_PATH to the written file. Returns 0 with a
  # successfully-written diagnostic, 1 with NOTHING bound (the caller
  # then fails closed LOUDLY with NO row: record_blocked's retained
  # shape requires log=<valid-hash>, which only a written diagnostic
  # can carry).
  _IOD_PATH=""
  _IWD_TEXT="$1"
  # (stderr is silenced BEFORE the data open on each arm: redirections
  # apply left to right, so the open-failure diagnostic itself goes to
  # /dev/null instead of leaking onto the phase's stderr.)
  if printf '%s\n' "$_IWD_TEXT" 2>/dev/null >"$2" && [ -s "$2" ]; then
    _IOD_PATH="$2"
    return 0
  fi
  own_emit_path "$3" 2>/dev/null || true
  if printf '%s\n' "$_IWD_TEXT" 2>/dev/null >"$3" && [ -s "$3" ]; then
    _IOD_PATH="$3"
    return 0
  fi
  _IOD_FRESH=""
  _IOD_FRESH=$(mktemp "$EVIDENCE_DIR/test-release-install.sh.log.diagnostic.XXXXXX" 2>/dev/null) || _IOD_FRESH=""
  if [ -n "$_IOD_FRESH" ] \
      && printf '%s\n' "$_IWD_TEXT" 2>/dev/null >"$_IOD_FRESH" \
      && [ -s "$_IOD_FRESH" ]; then
    _IOD_PATH="$_IOD_FRESH"
    return 0
  fi
  if [ -n "$_IOD_FRESH" ]; then
    rm -f "$_IOD_FRESH" 2>/dev/null || true
  fi
  return 1
}

emit_fail_before_build() {
  # $1 = diagnostic. A pre-build failure (fallback files, pre-build
  # cleanup): publish a failed:build handoff with a usable
  # diagnostic log + consistent rc/cmd records, so the consumer
  # records the install BLOCKED and independent collection
  # continues. Never exits handoff-less (only a truly unwritable
  # evidence dir still fails hard via fail). A poisoned LOG path that
  # even move-aside cannot clear still yields a failed handoff (pointing
  # at the frozen poisoned path, which evidence-only tolerates for failed
  # handoffs -- waves continue); the diagnostic lands at an alternate
  # regular file instead.
  _EFB_WHY="$1"
  TREE="none"
  STAGED="none"
  ARCH_SHA="none"
  own_emit_path "$EVIDENCE_DIR/make-release.sh.log" 2>/dev/null || true
  if ! printf '%s\n' "emit pre-build failure: $_EFB_WHY" \
      >"$EVIDENCE_DIR/make-release.sh.log" 2>/dev/null; then
    printf '%s\n' "emit pre-build failure: $_EFB_WHY (frozen log path obstructed)" \
      >"$EVIDENCE_DIR/make-release.sh.log.diagnostic" 2>/dev/null || true
  fi
  printf '%s\n' "1" >"$EVIDENCE_DIR/make-release.sh.rc" \
    || fail "cannot write make-release.sh.rc"
  printf '%s\n' "no build launched: $_EFB_WHY" \
    >"$EVIDENCE_DIR/make-release.sh.cmd" \
    || fail "cannot write make-release.sh.cmd"
  printf '%s\n' "emit pre-build failure: $_EFB_WHY" \
    >"$EVIDENCE_DIR/stage-archive.log" 2>/dev/null || true
  write_handoff_failed build
  return 1
}

phase_emit_bundle() {
  # Build + stage only (the single-build callee). ALWAYS writes the
  # handoff (ok or failed:<stage>) and returns honestly; only a
  # truly unwritable evidence dir still fails hard.
  # Own every emit output path up front (own_emit_path, never bare rm -f:
  # a DIRECTORY at any of these file paths -- even one with a read-only
  # subtree that defeats rm -- is moved aside, so a later write never
  # fails on it and a failed handoff never points at a directory the
  # consumer rejects before the waves run; unmovable LOG paths still
  # yield failed handoffs whose poisoned BUILD_LOG the consumer tolerates
  # with waves continuing).
  for _EMIT_OWN in bundle-handoff.env make-release.sh.rc \
      make-release.sh.cmd tree.manifest make-release.sh.log \
      stage-archive.log .tree-manifest.list .tree-manifest.sorted \
      .tree-manifest.check .tree-manifest.install-check \
      .tree-manifest.lane-check .tree-manifest-consumer.py \
      .bundle-snapshot staged; do
    own_emit_path "$EVIDENCE_DIR/$_EMIT_OWN" 2>/dev/null || true
  done
  # Fallback two-root layout (active only when HASKOKI_BUNDLE_FALLBACK
  # is 1, i.e. only if the overwrite proof ever fails): a generated
  # bundle project + the frozen freeze copy, then the ONE bundle build
  # with --project-file + --builddir (no separate emit-side build, no
  # default-project build on this path).
  _EMIT_EXTRA_ARGS=""
  if [ "${HASKOKI_BUNDLE_FALLBACK:-0}" = "1" ]; then
    printf 'import: cabal.project\n' >cabal.bundle.project \
      || { emit_fail_before_build "cannot write cabal.bundle.project"; return 1; }
    if [ ! -f cabal.project.freeze ]; then
      emit_fail_before_build "fallback needs cabal.project.freeze (frozen set missing)"
      return 1
    fi
    cp cabal.project.freeze cabal.bundle.project.freeze \
      || { emit_fail_before_build "cannot write cabal.bundle.project.freeze"; return 1; }
    cmp -s cabal.project.freeze cabal.bundle.project.freeze \
      || { emit_fail_before_build "fallback freeze copy mismatch"; return 1; }
    _EMIT_EXTRA_ARGS=" --project-file cabal.bundle.project --builddir dist-bundle"
  fi
  if [ -n "${HASKOKI_SOURCE_REV:-}" ]; then
    _EMIT_EXTRA_ARGS=" --source-rev $HASKOKI_SOURCE_REV$_EMIT_EXTRA_ARGS"
  fi
  # Pre-build output cleanup (stale refusal): the packager MUST
  # recreate the expected tree. Clear it BEFORE the build so an
  # exit-0 packager that writes nothing (stale bytes, no fresh
  # build) fails closed below instead of re-staging old bytes.
  _EMIT_PRE_VER=$(grep -m1 '^version:' haskoki.cabal 2>/dev/null | awk '{print $2}')
  case "$_EMIT_PRE_VER" in
    ""|*/*|.*) ;;
    *)
      if [ -e "dist-release/haskoki-$_EMIT_PRE_VER" ] \
          && ! rm -rf "dist-release/haskoki-$_EMIT_PRE_VER"; then
        emit_fail_before_build "cannot clear pre-build output tree: dist-release/haskoki-$_EMIT_PRE_VER"
        return 1
      fi
      ;;
  esac
  echo "--- release build: make-release.sh"
  BUILD_CMD="timeout -s KILL $DRIVER_TIMEOUT docker run --rm --network host -v \$PWD:/work -w /work $IMAGE scripts/make-release.sh$_EMIT_EXTRA_ARGS"
  printf '%s\n' "$BUILD_CMD" >"$EVIDENCE_DIR/make-release.sh.cmd" \
    || fail "cannot write make-release.sh.cmd"
  # Word-split extra args are the interface (frozen literals + a
  # validated 40-hex rev: no whitespace by construction).
  # shellcheck disable=SC2086
  timeout -s KILL $DRIVER_TIMEOUT docker run --rm --network host \
    -v "$PWD:/work" -w /work \
    "$IMAGE" scripts/make-release.sh $_EMIT_EXTRA_ARGS >"$EVIDENCE_DIR/make-release.sh.log" 2>&1
  BUILD_RC=$?
  printf '%s\n' "$BUILD_RC" >"$EVIDENCE_DIR/make-release.sh.rc" \
    || fail "cannot write make-release.sh.rc"
  # Belt: the build log path was owned above, so the redirection
  # landed; if it somehow did not (or an obstruction reappeared), move it
  # aside and publish a REGULAR diagnostic log BEFORE any failed handoff
  # (a handoff pointing at a directory would stop the consumer before the
  # waves). When even the move fails, the diagnostic lands at an alternate
  # regular file and the failed handoff still points at the frozen
  # (poisoned) path, which evidence-only tolerates for failed handoffs.
  if [ ! -f "$EVIDENCE_DIR/make-release.sh.log" ]; then
    own_emit_path "$EVIDENCE_DIR/make-release.sh.log" 2>/dev/null || true
    if ! echo "build log missing after build (rc=$BUILD_RC)" \
        >"$EVIDENCE_DIR/make-release.sh.log" 2>/dev/null; then
      echo "build log missing after build (rc=$BUILD_RC; frozen log path obstructed)" \
        >"$EVIDENCE_DIR/make-release.sh.log.diagnostic" 2>/dev/null || true
    fi
  fi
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
    write_handoff_failed build
    return 1
  fi
  VER=$(grep -m1 '^version:' haskoki.cabal | awk '{print $2}')
  if [ -z "$VER" ]; then
    echo "cannot parse version from haskoki.cabal" >"$STAGE_LOG"
    write_handoff_failed stage
    return 1
  elif [ ! -f "dist-release/haskoki-$VER/lib/libhaskoki.so" ]; then
    echo "bundle tree incomplete after successful build: dist-release/haskoki-$VER" \
      >"$STAGE_LOG"
    write_handoff_failed stage
    return 1
  fi
  TREE="dist-release/haskoki-$VER"
  # ONE STABLE SNAPSHOT: freeze the just-built tree bytes NOW; the
  # staged archive AND the tree manifest below both derive from this
  # snapshot, never from the live tree. Two independent live reads
  # (tar, then manifest) could straddle a mid-emit mutation and
  # publish divergent artifacts that still validate; a single frozen
  # source makes that impossible. Evidence-only later recomputes
  # from the LIVE tree and byte-compares against this manifest, so
  # any post-emit live mutation still refuses.
  _SNAP_PARENT="$EVIDENCE_DIR/.bundle-snapshot"
  rm -rf "$_SNAP_PARENT"
  if ! mkdir -p "$_SNAP_PARENT" 2>/dev/null; then
    echo "bundle snapshot failed: cannot create $_SNAP_PARENT" >>"$STAGE_LOG"
    write_handoff_failed stage
    return 1
  fi
  if ! cp -a "$TREE" "$_SNAP_PARENT/" 2>>"$STAGE_LOG"; then
    echo "bundle snapshot failed: cannot freeze $TREE" >>"$STAGE_LOG"
    rm -rf "$_SNAP_PARENT"
    write_handoff_failed stage
    return 1
  fi
  _SNAP_TREE="$_SNAP_PARENT/haskoki-$VER"
  if [ ! -f "$_SNAP_TREE/lib/libhaskoki.so" ]; then
    echo "bundle snapshot incomplete: $_SNAP_TREE" >>"$STAGE_LOG"
    rm -rf "$_SNAP_PARENT"
    write_handoff_failed stage
    return 1
  fi
  STAGE_DIR="$EVIDENCE_DIR/staged"
  # Staging failures route through the failed handoff (install BLOCKED,
  # independent collection continues), never a bare exit.
  if ! mkdir -p "$STAGE_DIR" 2>>"$STAGE_LOG"; then
    echo "cannot create staging dir: $STAGE_DIR" >>"$STAGE_LOG"
    rm -rf "$_SNAP_PARENT"
    write_handoff_failed stage
    return 1
  fi
  STAGED="$STAGE_DIR/haskoki-$VER-linux-x86_64.tar.gz"
  # Deterministic member order: --sort=name EXPLICITLY (never ambient
  # TAR_OPTIONS, which no-arg/CI may not set). Without it tar emits members
  # in readdir order, which is unspecified (creation order on btrfs, hash
  # order on tmpfs) and may differ across fresh per-emit snapshots.
  if tar --sort=name -czf "$STAGED" -C "$_SNAP_PARENT" "haskoki-$VER" \
      >"$STAGE_LOG" 2>&1 \
      && tar tzf "$STAGED" >/dev/null 2>&1; then
    ARCH_SHA=$(sha_of_file "$STAGED") || ARCH_SHA=""
    if ! valid_digest "$ARCH_SHA"; then
      printf '%s\n' "fresh-archive hash failed: $STAGED" >>"$STAGE_LOG"
      rm -f "$STAGED"
      rm -rf "$_SNAP_PARENT"
      STAGED="none"
      ARCH_SHA="none"
      write_handoff_failed stage
      return 1
    fi
    printf '%s\n' "staged fresh archive: $STAGED ($ARCH_SHA)" | tee -a "$STAGE_LOG"
  else
    printf '%s\n' "fresh-archive staging failed: $STAGED" >>"$STAGE_LOG"
    rm -f "$STAGED"
    rm -rf "$_SNAP_PARENT"
    STAGED="none"
    ARCH_SHA="none"
    write_handoff_failed stage
    return 1
  fi
  if ! write_tree_manifest "$_SNAP_TREE" "$EVIDENCE_DIR/tree.manifest"; then
    echo "tree digest failed: $TREE" >>"$STAGE_LOG"
    rm -f "$STAGED" "$EVIDENCE_DIR/tree.manifest"
    rm -rf "$_SNAP_PARENT"
    STAGED="none"
    ARCH_SHA="none"
    write_handoff_failed stage
    return 1
  fi
  TREE_DIGEST=$(sha_of_file "$EVIDENCE_DIR/tree.manifest") || TREE_DIGEST=""
  if ! valid_digest "$TREE_DIGEST"; then
    echo "tree digest invalid: $TREE" >>"$STAGE_LOG"
    rm -f "$STAGED" "$EVIDENCE_DIR/tree.manifest"
    rm -rf "$_SNAP_PARENT"
    STAGED="none"
    ARCH_SHA="none"
    write_handoff_failed stage
    return 1
  fi
  rm -rf "$_SNAP_PARENT"
  write_handoff_ok
  return 0
}

phase_check_bundle() {
  # Read-only binding gate for the fast lane (no waves, no manifest, no
  # state changes): validates the handoff, then revalidates the LIVE tree
  # + archive against the validated digests through the SAME shared
  # mechanism as the install boundary. Exits 0 iff the lane may open
  # these bytes NOW; exits 1 otherwise (the lane never launches).
  validate_handoff
  [ "$VH_STATUS" = "ok" ] \
    || fail "bundle binding check failed: no fresh bundle (BUILD_STATUS=$VH_STATUS)"
  _CB_TMP="$EVIDENCE_DIR/.tree-manifest.lane-check"
  if bundle_check_live_inputs "$VH_TREE" "$VH_STAGED" "$VH_TREE_DIGEST" \
      "$VH_ARCH_DIGEST" "$_CB_TMP"; then
    rm -f "$_CB_TMP"
    echo "bundle binding check: ok ($VH_TREE @ $VH_TREE_DIGEST)"
    return 0
  fi
  rm -f "$_CB_TMP"
  fail "bundle binding check failed: $_BUNDLE_CHECK_WHY"
}

# Atomically publish receipt.txt = byte-identical copy of MANIFEST.txt
# at the evidence root (tmp file + rename; no partial receipt survives
# a crash or kill -- an incomplete run publishes NOTHING).
publish_receipt() {
  _PR_MANIFEST="$1/MANIFEST.txt"
  [ -f "$_PR_MANIFEST" ] || return 1
  _PR_TMP="$1/.receipt.$$"
  rm -f "$_PR_TMP"
  cp "$_PR_MANIFEST" "$_PR_TMP" || return 1
  mv "$_PR_TMP" "$1/receipt.txt" || return 1
}

phase_evidence_only() {
  # Validates the handoff, runs drivers/install/manifest. Fails closed
  # (no manifest) when the handoff is missing or mismatched; a VALID
  # handoff recording failure still collects independent evidence with
  # the install BLOCKED.
  validate_handoff
  PASS=0
  MISS=0
  BLOCKED=0
  RESULTS=""
  # This producer's attempt boundary: reset the evidence-phase
  # bindings for THIS attempt (a retry recreates them, one line
  # per step) while the gate producer's same-run prefix survives
  # (step-manifest.sh owns the rule). Legacy copies without the
  # reset keep the idempotent init.
  if command -v step_manifest_reset_evidence >/dev/null 2>&1; then
    step_manifest_reset_evidence \
      || fail "release-evidence.sh: cannot reset step manifest for evidence attempt"
  elif command -v init_step_manifest >/dev/null 2>&1; then
    init_step_manifest \
      || fail "release-evidence.sh: cannot init step manifest"
  fi
# Container drivers run as one coordinated wave schedule (wave P at the
# helper width, then the width-1 serial tail); the manifest below still
# records every step in inventory order with rehashed digests.
if [ -n "${HASKOKI_PROXY_DIR:-}" ]; then
  [ -f "$HASKOKI_PROXY_DIR/pkcs11-proxy-ng" ] || fail "proxy dir lacks daemon: $HASKOKI_PROXY_DIR"
fi
WAVE_IMAGE="$IMAGE_ID"
run_driver_waves "$EVIDENCE_DIR" || fail "driver waves: $WAVE_ERROR"
# Test-only fault injection for the join-to-record window
# (HASKOKI_FAKE_* knobs, never set in gates): delete or chmod-000 one
# joined unit log so the record-time validation above is exercised.
if [ -n "${HASKOKI_FAKE_DELETE_JOINED_LOG:-}" ]; then
  rm -f "$EVIDENCE_DIR/$HASKOKI_FAKE_DELETE_JOINED_LOG"
fi
if [ -n "${HASKOKI_FAKE_UNREADABLE_JOINED_LOG:-}" ]; then
  chmod 000 "$EVIDENCE_DIR/$HASKOKI_FAKE_UNREADABLE_JOINED_LOG" 2>/dev/null || true
fi
for d in $CONTAINER_DRIVERS; do
  LOG="$EVIDENCE_DIR/$d.log"
  JRC=$(cat "$EVIDENCE_DIR/driver-wave/$d.joined" 2>/dev/null) || JRC=""
  JCMD=$(cat "$EVIDENCE_DIR/driver-wave/$d.cmd" 2>/dev/null) || JCMD=""
  case "$JRC" in ''|*[!0-9]*)
    fail "driver waves: missing join record for $d" ;;
  esac
  [ -n "$JCMD" ] || fail "driver waves: missing command record for $d"
  record "$d" "$JRC" "$LOG" "$JCMD"
done

# ABI sensitivity control (T-1): the layout probes' headline property
# (hardcoded independent expectations) is proven, not just asserted.
# A leg of test-c-abi.sh, not a 16th driver: the inventory above is
# unaffected (no new test-*.sh). It ran as the last wave-P unit;
# recorded here in its serial manifest position.
ABI_JRC=$(cat "$EVIDENCE_DIR/driver-wave/test-c-abi-negative.joined" 2>/dev/null) || ABI_JRC=""
ABI_JCMD=$(cat "$EVIDENCE_DIR/driver-wave/test-c-abi-negative.cmd" 2>/dev/null) || ABI_JCMD=""
case "$ABI_JRC" in ''|*[!0-9]*)
  fail "driver waves: missing join record for test-c-abi.sh --negative" ;;
esac
[ -n "$ABI_JCMD" ] || fail "driver waves: missing command record for test-c-abi.sh --negative"
record "test-c-abi.sh --negative" "$ABI_JRC" "$EVIDENCE_DIR/test-c-abi-negative.log" "$ABI_JCMD"

# The bundle ran in the emit phase: record its witnessed outcome (the
# build's own exit status; a staging failure still records the build
# PASS here while the install below goes BLOCKED). A poisoned BUILD_LOG on
# a failed handoff (unmovable obstruction) records MISS against a
# synthesized diagnostic -- the waves above already ran, and the poisoned
# path must never have stopped them.
if [ -n "${VH_BUILDLOG_POISONED:-}" ]; then
  _POISON_DIAG="$EVIDENCE_DIR/make-release.sh.log.unusable"
  printf '%s\n' "build log unusable at $VH_BUILDLOG (obstructed path; failed handoff, waves continued)" \
    >"$_POISON_DIAG" 2>/dev/null || true
  record "make-release.sh" 1 "$_POISON_DIAG" "$VH_CMD"
else
  record "make-release.sh" "$VH_RC" "$VH_BUILDLOG" "$VH_CMD"
fi

# (Bundle staging lives in the emit phase now; this phase consumes the
# validated handoff tree + archive below.)

# The install leg depends on the fresh bundle: exact handoff paths in,
# never defaults. A bundle failure marks it BLOCKED (a miss overall)
# while independent host drivers below still produce evidence. The row
# records BOTH digests of the input it ACTUALLY opened (handoff digests on
# the clean path, where they equal the recomputed actuals; recomputed
# actuals on the MISS path) -- or, when the boundary refuses unbound or
# undigested inputs, BLOCKED with NO opened digests (the installer never
# launched, so it opened nothing).
echo "--- host install test: test-release-install.sh"
INSTALL_LOG="$EVIDENCE_DIR/test-release-install.sh.log"
_INSTALL_DIAG="$EVIDENCE_DIR/test-release-install.sh.log.diagnostic"
# Pre-launch owning is cleanup of stale priors, NOT proof: the single
# scoped capture below is the proof. The installer launches ONLY inside
# a brace group whose own `>log` redirection is the one and only open
# of the primary (duplicating onto stdout -- no fixed high fd, so fd
# exhaustion cannot defeat it while ordinary writes still work, and no
# probe-then-open gap to plant into: open and launch are ONE step; a
# plant between the cleanup and this open refuses, fail closed, never
# swept). Any refusal is recorded with record_blocked (NO opened-input
# fields -- the installer never started, so it opened NOTHING) against
# a SUCCESSFULLY-WRITTEN diagnostic (the write itself is checked before
# the path binds; a FRESH filename when both fixed paths are obstructed
# -- never an empty log= field); when NOTHING is writable the refusal
# is loud console text with NO row (MISS is still counted: the retained
# BLOCKED shape requires log=<valid-hash>, which only a written
# diagnostic can carry).
own_emit_path "$INSTALL_LOG" 2>/dev/null || true
if [ "$DRIVERS_TIMED" = "1" ]; then
  echo "install skipped: timed driver set runs no full-only legs"
elif [ "$VH_STATUS" = "ok" ]; then
  case "$VH_TREE" in
    /*) TREE_ABS="$VH_TREE" ;;
    *) TREE_ABS="$PWD/$VH_TREE" ;;
  esac
  INSTALL_CMD="HASKOKI_REQUIRE_EXPLICIT_ARGS=1 timeout -s KILL 900 bash scripts/test-release-install.sh $TREE_ABS $INSTALL_IMAGE $VH_STAGED"
  # Install-boundary revalidation: validate_handoff ran BEFORE the waves, so
  # the live tree/archive may have drifted since (a file added during the
  # waves reaches install). Revalidate BOTH live inputs NOW against the
  # previously VALIDATED digests (in-memory VH_TREE_DIGEST/VH_ARCH_DIGEST,
  # never re-read from disk: the on-disk manifest is untrusted input here,
  # not a baseline) with the SAME physical-root + symlink checks as the
  # pre-wave binding. Physical binding failure (the check returns BEFORE
  # hashing either live input) or an unavailable actual digest means the
  # installer must NEVER run: it is SKIPPED and the refusal is recorded
  # with record_blocked (the row claims NO opened digests -- a refused
  # consumer opened NOTHING, so no handoff value is ever backfilled onto
  # this row). A digest MISMATCH with both actuals available still runs
  # the installer and records MISS with the ACTUAL opened digests (never
  # PASS with stale ones).
  _IB_DRIFT=""
  _IB_TMP="$EVIDENCE_DIR/.tree-manifest.install-check"
  _IB_TREE_ACTUAL=""
  _IB_ARCH_ACTUAL=""
  if bundle_check_live_inputs "$VH_TREE" "$VH_STAGED" "$VH_TREE_DIGEST" \
      "$VH_ARCH_DIGEST" "$_IB_TMP"; then
    _IB_TREE_ACTUAL="$_BUNDLE_TREE_ACTUAL"
    _IB_ARCH_ACTUAL="$_BUNDLE_ARCH_ACTUAL"
  else
    _IB_DRIFT="$_BUNDLE_CHECK_WHY"
    _IB_TREE_ACTUAL="$_BUNDLE_TREE_ACTUAL"
    _IB_ARCH_ACTUAL="$_BUNDLE_ARCH_ACTUAL"
  fi
  rm -f "$_IB_TMP"
  # Single scoped capture, immediately before the launch: the launch
  # group below carries the ONLY open of the primary (a plain `>log`
  # redirection, duplicating onto stdout -- no fixed high fd, so fd
  # exhaustion cannot defeat it while ordinary writes still work).
  # Open and launch are ONE step: if the redirection fails the body
  # never runs (no marker set) and the refusal branch below records;
  # no pathname open happens at launch time beyond this one, and there
  # is no probe-then-open gap to plant into. No re-own: a plant between
  # the cleanup and this open refuses (fail closed), it is never swept.
  # (A redirection failure on a brace group is a plain nonzero status,
  # never fatal -- unlike on the special builtin `exec` -- uniformly
  # under bash, POSIX sh, busybox sh, and dash.)
  _IB_LAUNCHED=""
  _IB_RC=0
  if [ -n "$_IB_TREE_ACTUAL" ] && [ -n "$_IB_ARCH_ACTUAL" ]; then
    {
      HASKOKI_REQUIRE_EXPLICIT_ARGS=1 \
        timeout -s KILL 900 bash scripts/test-release-install.sh \
        "$TREE_ABS" "$INSTALL_IMAGE" "$VH_STAGED"
      _IB_RC=$?
      if [ -n "$_IB_DRIFT" ]; then
        printf '%s\n' "install refused PASS: $_IB_DRIFT (expected tree $VH_TREE_DIGEST archive $VH_ARCH_DIGEST; opened tree $_IB_TREE_ACTUAL archive $_IB_ARCH_ACTUAL)" 2>/dev/null || true
      fi
      _IB_LAUNCHED=1
    } >"$INSTALL_LOG" 2>&1
  fi
  if [ -n "$_IB_LAUNCHED" ]; then
    if [ -n "$_IB_DRIFT" ]; then
      record "test-release-install.sh" 1 "$INSTALL_LOG" "$INSTALL_CMD" \
        "treedigest=$_IB_TREE_ACTUAL archivedigest=$_IB_ARCH_ACTUAL"
    else
      record "test-release-install.sh" "$_IB_RC" "$INSTALL_LOG" "$INSTALL_CMD" \
        "treedigest=$VH_TREE_DIGEST archivedigest=$VH_ARCH_DIGEST"
    fi
  elif [ -z "$_IB_TREE_ACTUAL" ] || [ -z "$_IB_ARCH_ACTUAL" ]; then
    _IB_WHY="$_IB_DRIFT"
    [ -n "$_IB_WHY" ] || _IB_WHY="install inputs undigested"
    if install_write_diagnostic "install refused: $_IB_WHY (installer not launched; opened nothing; expected tree $VH_TREE_DIGEST archive $VH_ARCH_DIGEST)" "$INSTALL_LOG" "$_INSTALL_DIAG"; then
      record_blocked "test-release-install.sh" "$_IOD_PATH" "$INSTALL_CMD" \
        "install refused: $_IB_WHY (installer not launched)"
    else
      echo "install refused: $_IB_WHY (installer not launched; no writable diagnostic; recorded nothing)"
      MISS=$((MISS + 1))
    fi
  else
    if install_write_diagnostic "install refused: install log unwritable (installer not launched; opened nothing; expected tree $VH_TREE_DIGEST archive $VH_ARCH_DIGEST)" "$INSTALL_LOG" "$_INSTALL_DIAG"; then
      record_blocked "test-release-install.sh" "$_IOD_PATH" "$INSTALL_CMD" \
        "install refused: install log unwritable (installer not launched)"
    else
      echo "install refused: install log unwritable (installer not launched; no writable diagnostic; recorded nothing)"
      MISS=$((MISS + 1))
    fi
  fi
else
  INSTALL_CMD="bash scripts/test-release-install.sh <blocked: no fresh bundle>"
  if install_write_diagnostic "install blocked: bundle build/staging failed (see make-release.sh.log and stage-archive.log)" "$INSTALL_LOG" "$_INSTALL_DIAG"; then
    if [ "$VH_STATUS" = "failed:stage" ]; then
      record_blocked "test-release-install.sh" "$_IOD_PATH" "$INSTALL_CMD" \
        "bundle staging failed"
    else
      record_blocked "test-release-install.sh" "$_IOD_PATH" "$INSTALL_CMD" \
        "bundle build failed"
    fi
  else
    echo "install refused: bundle build/staging failed (installer not launched; no writable diagnostic; recorded nothing)"
    MISS=$((MISS + 1))
  fi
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
      # Per-lane SUBRUN lines beside their parent step: informational
      # (outside the pass/miss counts, like NESTED lines).
      RESULTS="$RESULTS$DEMO_SUBRUN_RESULTS"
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

# Schema v2 identities (one fail-soft read; the stage 4 verifier
# judges). mode= follows the executed set (DRIVERS_TIMED); scope= is
# the requested scope (full on the bank-run task path BY DESIGN: task
# receipts are full-SHAPE with omissions); run-id/nonce come from the
# run request (direct runs have none); the checker pin is the
# checker_pin content field of the exactly-one baseline (same rule as
# bank-run's resolve_checker_pin); the proxy pair is sha256(shim) +
# ":" + sha256(daemon) over EXACTLY the two pair members, sorted (same
# rule as resolve_proxy_hash), read from the export when set else the
# parity driver's own default (/opt/pkcs11-proxy-ng -- the run's own
# render source; a leg pins the spelling equal to the driver's).
# HASKOKI_FAKE_PROXY_DIR_DEFAULT overrides ONLY that default
# (fixture-only seam, never set in gates). Bytes nowhere renderable
# still emit `unresolved` (fix-round-1 STOP residual: refusal breaks
# the frozen export-less fixtures, and the grammar has no third value
# -- owner question, see task-3-report.md Fix round 1).
if [ "${DRIVERS_TIMED:-0}" = "1" ]; then
  M_MODE="task"
else
  M_MODE="full"
fi
M_PAIR_DIR="${HASKOKI_PROXY_DIR:-${HASKOKI_FAKE_PROXY_DIR_DEFAULT:-/opt/pkcs11-proxy-ng}}"
M_IDENT_OUT=$(python3 - "$EVIDENCE_DIR/run-request.json" "$PWD" "$M_PAIR_DIR" 2>/dev/null <<'PYEOF'
import glob
import hashlib
import json
import os
import re
import sys


def clean(value):
    if not isinstance(value, str) or not value:
        return ""
    if "\n" in value or "\r" in value:
        return ""
    return value


req_path, checkout, proxydir = sys.argv[1], sys.argv[2], sys.argv[3]
run_id = nonce = ""
try:
    with open(req_path, encoding="utf-8") as handle:
        req = json.load(handle)
    run_id = clean(req.get("run_id"))
    nonce = clean(req.get("nonce"))
except Exception:
    pass
pin = ""
try:
    cands = sorted(glob.glob(os.path.join(
        checkout, "spec", "pkcs11-check",
        "baseline-fast-*-openssl-memory.json")))
    if len(cands) == 1:
        with open(cands[0], encoding="utf-8") as handle:
            data = json.load(handle)
        cand = data.get("checker_pin")
        if isinstance(cand, str) \
                and re.fullmatch(r"[0-9a-f]{40}", cand):
            pin = cand
except Exception:
    pass
pair = ""
try:
    if proxydir and os.path.isdir(proxydir):
        want = ["libpkcs11_proxy_ng_shim.so", "pkcs11-proxy-ng"]
        if sorted(os.listdir(proxydir)) == sorted(want):
            hashes = []
            for member in sorted(want):
                with open(os.path.join(proxydir, member),
                          "rb") as handle:
                    hashes.append(hashlib.sha256(handle.read())
                                  .hexdigest())
            pair = ":".join(hashes)
except Exception:
    pass
sys.stdout.write("run_id=%s\nnonce=%s\nchecker_pin=%s\nproxy_pair=%s\n"
                 % (run_id, nonce, pin, pair))
PYEOF
) || M_IDENT_OUT=""
M_RUN_ID="none"
M_NONCE="none"
M_PIN="unresolved"
M_PAIR="unresolved"
M_TMP=$(printf '%s' "$M_IDENT_OUT" | grep '^run_id=' | cut -d= -f2-)
[ -n "$M_TMP" ] && M_RUN_ID=$M_TMP
M_TMP=$(printf '%s' "$M_IDENT_OUT" | grep '^nonce=' | cut -d= -f2-)
[ -n "$M_TMP" ] && M_NONCE=$M_TMP
M_TMP=$(printf '%s' "$M_IDENT_OUT" | grep '^checker_pin=' | cut -d= -f2-)
[ -n "$M_TMP" ] && M_PIN=$M_TMP
M_TMP=$(printf '%s' "$M_IDENT_OUT" | grep '^proxy_pair=' | cut -d= -f2-)
[ -n "$M_TMP" ] && M_PAIR=$M_TMP

# run-gates.sh fragment: non-driver rows recorded by record_gate()
# prepend in execution order, with their counts folded into the
# summary (exact $2 status match -- run-gates keys never contain
# spaces). The fold honors ONLY fragments bound to the current
# emit attempt (see step-manifest.sh): rows already consumed into
# an older receipt -- a prior run's gate evidence -- are never
# folded into this one, nor are unmarked bytes a fresh emit
# already saw (stale under a new attempt). Legacy copies whose
# snippet predates the binding keep the presence fold, exactly
# as before.
M_FRAG="$EVIDENCE_DIR/run-gates-rows.txt"
M_FRAG_FOLD=0
if [ -s "$M_FRAG" ]; then
  if command -v step_manifest_fragment_bound >/dev/null 2>&1; then
    if step_manifest_fragment_bound 2>/dev/null; then
      M_FRAG_FOLD=1
    fi
  else
    M_FRAG_FOLD=1
  fi
fi
# v1 scope snapshot: the fail gate below predates run-gates rows (the
# fragment fold is new). Run-gates step outcomes are enforced by
# run-gates.sh itself (per-step guards + FAST_RC), so only RESULTS
# (drivers/bundle/install) MISS fails the evidence phase; the tally
# line below still counts every row. A fragment MISS (a passed step
# with path-unreachable evidence, or a fast-stage failure) refuses at
# VERIFY time via its MISS status, never here.
M_PASS_RESULTS=$PASS
M_MISS_RESULTS=$MISS
if [ "$M_FRAG_FOLD" = "1" ]; then
  M_COUNTS=$(awk '$2 == "PASS" {p++} $2 == "MISS" {m++} $2 == "BLOCKED" {b++} END {print (p+0) ":" (m+0) ":" (b+0)}' "$M_FRAG")
  M_REST=${M_COUNTS#*:}
  PASS=$((PASS + ${M_COUNTS%%:*}))
  MISS=$((MISS + ${M_REST%%:*}))
  BLOCKED=$((BLOCKED + ${M_REST#*:}))
fi

# Task-mode omissions: every FULL_ORDER inventory name with no
# recorded row (exact key + status-token match, so the
# "test-c-abi.sh --negative" leg never masks its driver). Full mode
# omits nothing; the lines are absent never empty.
M_OMITTED=""
if [ "${DRIVERS_TIMED:-0}" = "1" ]; then
  M_NL='
'
  M_SEARCH="$M_NL$RESULTS"
  for M_NAME in $FULL_ORDER; do
    case "$M_SEARCH" in
      *"$M_NL$M_NAME PASS "*|*"$M_NL$M_NAME MISS "*|*"$M_NL$M_NAME BLOCKED "*|*"$M_NL$M_NAME NESTED "*) ;;
      *) M_OMITTED="${M_OMITTED}omitted: $M_NAME${M_NL}" ;;
    esac
  done
fi

# Bind the folded bytes to this attempt: the mark records
# (attempt, fragment digest) so a same-handoff retry re-honors
# these exact bytes while a fresh emit (whose rotation changed
# the attempt) refuses them. Unfolded bytes are never marked; a
# mark failure fails closed before the manifest is written --
# except a legacy retry (no published attempt), which has no
# attempt to bind to and keeps its prefix with a warning (any
# later emit still invalidates it via the snapshot).
if [ "$M_FRAG_FOLD" = "1" ]; then
  if command -v step_manifest_fragment_consumed >/dev/null 2>&1; then
    if step_manifest_fragment_consumed 2>/dev/null; then
      :
    elif command -v step_manifest_fragment_legacy >/dev/null 2>&1 \
        && step_manifest_fragment_legacy 2>/dev/null; then
      echo "warning: legacy gate fragment retained without consumption mark (no emit attempt)" >&2
    else
      fail "release-evidence.sh: cannot mark gate fragment consumed"
    fi
  fi
fi

{
  echo "release evidence manifest"
  echo "stamp: $STAMP (utc)"
  echo "rev: ${HASKOKI_SOURCE_REV:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
  echo "image: $IMAGE"
  echo "image id: $IMAGE_ID"
  echo "install image: $INSTALL_IMAGE"
  echo "proxy dir: ${HASKOKI_PROXY_DIR:-<unset>}"
  echo "bundle tree: $VH_TREE"
  echo "archive: $VH_STAGED"
  echo "archive sha256: $VH_ARCH_DIGEST"
  printf '%s\n' "manifest-schema: 2"
  printf '%s\n' "mode: $M_MODE"
  printf '%s\n' "scope: $SCOPE_REQ"
  printf '%s\n' "run-id: $M_RUN_ID"
  if [ "$M_MODE" = "full" ]; then
    printf '%s\n' "freshness-nonce: $M_NONCE"
  fi
  printf '%s\n' "proxy-pair: $M_PAIR"
  printf '%s\n' "checker-pin: $M_PIN"
  # Task 2f: lane: provenance lines, one per lane-provenance-*.json
  # in the evidence dir (header block: the frozen verifier ignores
  # unknown headers; nothing is emitted without lane evidence).
  if ls "$EVIDENCE_DIR"/lane-provenance-*.json >/dev/null 2>&1; then
    for _M_PROV in "$EVIDENCE_DIR"/lane-provenance-*.json; do
      python3 - "$_M_PROV" <<'PYEOF' || exit 1
import json, re, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
order = ("rev", "pin", "uv", "lock", "env", "interp", "interpver",
         "img_local", "img_ci", "mounts", "data", "args", "ctrl",
         "eff", "fp")
safe = re.compile(r"^[A-Za-z0-9_@%+=:,./-]+$")
def sq(value):
    if isinstance(value, dict):
        value = json.dumps(value, sort_keys=True)
    else:
        value = str(value)
    if safe.match(value):
        return value
    return "'" + value.replace("'", "'\\''") + "'"
missing = [key for key in ("lane",) + order if key not in doc]
if missing:
    raise SystemExit("lane provenance %s lacks %s"
                     % (sys.argv[1], ",".join(missing)))
print("lane: %s %s" % (
    doc["lane"],
    " ".join("%s=%s" % (key, sq(doc[key])) for key in order)))
PYEOF
    done
  fi
  echo "pass: $PASS miss: $MISS blocked: $BLOCKED"
  if [ "$M_FRAG_FOLD" = "1" ]; then
    cat "$M_FRAG"
  fi
  printf '%s' "$RESULTS$M_OMITTED"
} >"$EVIDENCE_DIR/MANIFEST.txt"
publish_receipt "$EVIDENCE_DIR" \
  || fail "release-evidence.sh: cannot publish receipt.txt"
cat "$EVIDENCE_DIR/MANIFEST.txt"

if [ "$M_MISS_RESULTS" -ne 0 ]; then
  fail "$M_MISS_RESULTS of $((M_PASS_RESULTS + M_MISS_RESULTS)) evidence steps missed"
fi
echo "PASS: release-evidence.sh ($PASS/$((PASS + MISS)) steps passing)"
}

# --- Phase dispatch: no-arg runs emit + evidence in-process (frozen
# order: emit first, so the waves rebuild default fresh over the +usdt
# bundle build); split entries run one phase each.
case "$PHASES" in
  "emit evidence")
    phase_emit_bundle || true
    phase_evidence_only
    ;;
  emit)
    phase_emit_bundle
    exit $?
    ;;
  evidence)
    phase_evidence_only
    ;;
  check)
    phase_check_bundle
    ;;
esac
