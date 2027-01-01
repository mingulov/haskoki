#!/bin/sh
# scripts/test-control-events.sh - slot events from the control file.
#
# Builds the shared module in-container (`cabal build all`, incremental
# over the bind-mounted dist-newstyle), then compiles
# tests/c/control_events.c as an independent non-Haskell executable
# and runs it against the built .so. Also proves the C TU of the
# waiting call is -Wall -Wextra -Werror clean via a standalone syntax check.
#
# The in-container build is load-bearing, not convenience: the module
# links Haskell dependencies whose shared objects live in the
# container's ephemeral cabal store, so only a module built in THIS
# container is guaranteed dlopenable here (its RUNPATH names this
# container's store).
#
#   Run (from haskoki/):
#     docker run --rm -v "$PWD:/work" -w /work \
#       haskoki-dev scripts/test-control-events.sh
#
# Exit status: 0 iff the C proof passes.
set -u

HERE=$(dirname "$0")
PKG="$HERE/.."
cd "$PKG" || exit 1

fail() {
  echo "FAIL: $1"
  exit 1
}

# scripts/run-drivers.sh builds once for all drivers and sets this.
if [ "${HASKOKI_DRIVER_SKIP_BUILD:-0}" = "1" ]; then
  echo "build skipped by coordinator (HASKOKI_DRIVER_SKIP_BUILD=1)"
else
  cabal build all || fail "cabal build all failed"
fi

SO_LIST=$(sh scripts/find-module.sh dist-newstyle)
SO_COUNT=$(echo "$SO_LIST" | grep -c . || true)
if [ -z "$SO_LIST" ]; then
  fail "no loadable module found (run: cabal build all)"
fi
if [ "$SO_COUNT" -ne 1 ]; then
  echo "found candidates:"
  echo "$SO_LIST"
  fail "expected exactly one libhaskoki*.so, found $SO_COUNT"
fi
SO="$SO_LIST"
echo "module under test: $SO"

# New-C strictness gate: the control entry TU + proof must be
# -Wall -Wextra -Werror clean as standalone translation units.
cc -std=c11 -O2 -g -Wall -Wextra -Werror -fsyntax-only \
  -Icbits cbits/control_entry.c \
  || fail "control_entry.c not -Wall -Wextra -Werror clean"
echo "control_entry.c strict-clean: ok"

BIN="${TMPDIR:-/tmp}/haskoki-control-events"
cc -std=c11 -O2 -g -Wall -Wextra -Werror -Ispec/vendor \
  -o "$BIN" tests/c/control_events.c -ldl -pthread \
  || fail "C proof harness did not compile"
echo "harness compiled: $BIN"

# The proof config enables tracing and names no path; HASKOKI_TRACE
# must decide where the trace goes.
export HASKOKI_TRACE="${TMPDIR:-/tmp}/haskoki-proof-trace.jsonl"
rm -f "$HASKOKI_TRACE"

"$BIN" "$SO" || fail "C proof harness reported failures"
[ -s "$HASKOKI_TRACE" ] || fail "expected trace lines at $HASKOKI_TRACE"
echo "native trace override: ok ($HASKOKI_TRACE)"

# --- rule traces name the slot and the match (#126) -------------------------
# A fresh trace per run; the documented jq expression is in
# docs/live-control.md ("Did my rule fire?"). Python checks the same
# fields here (the image has no jq).
CTL126=$(find dist-newstyle -path '*haskoki-ctl/haskoki-ctl' -type f | sort | head -1)
[ -n "$CTL126" ] || fail "haskoki-ctl binary not found (run: cabal build all)"
CTL126="$PWD/$CTL126"
if command -v pkcs11-tool > /dev/null 2>&1 && command -v python3 > /dev/null 2>&1; then
  WORK126=$(mktemp -d "${TMPDIR:-/tmp}/rule-trace.XXXXXX") || exit 1
  "$CTL126" token new --dir "$WORK126/token" --label a --label b --seed-keys \
    > /dev/null || fail "token new for #126"
  TRACE126="$WORK126/trace.jsonl"
  check126() { # python program; TRACE126 and WORK126 in env
    TRACE="$TRACE126" WORK="$WORK126" python3 -c "$1" || fail "$2"
  }
  hit1='import json,os
rows=[json.loads(l) for l in open(os.environ["TRACE"]) if l.strip()]
rules=[r for r in rows if r.get("disposition")=="rule"]
slot1=[r for r in rules if r.get("slot")==1 and r.get("function")=="C_GetMechanismList"]
assert len(slot1)==1, "want exactly one hit on slot 1, got %d" % len(slot1)
r=slot1[0]
assert r["rule_origin"]=="slot", r
assert r["rule_kind"]=="fail", r
assert r["rule_selector"]=="C_GetMechanismList", r
assert r["rule_ordinal"]==1, r
assert r["rule_index"]==0, r
assert isinstance(r["rule_revision"], int) and r["rule_revision"]>=1, r
assert r["reason"]=="fail C_GetMechanismList:1:CKR_DEVICE_ERROR, call 1", r
for k in ["schema","time","pid","seq","function","mode","job","ckr","disposition","reason"]:
  assert k in r, "missing "+k
slot0=[r for r in rules if r.get("slot")==0]
assert len(slot0)==1, "want one hit on slot 0, got %d" % len(slot0)'
  # Identical per-slot rules; one hit on each slot passes.
  rm -f "$TRACE126"
  HASKOKI_TRACE="$TRACE126" HASKOKI_CONFIG="$WORK126/token/haskoki.toml" \
    "$CTL126" live --dir "$WORK126/token" set --slot 0 fail \
    "C_GetMechanismList:1:CKR_DEVICE_ERROR" > /dev/null || fail "live set slot 0"
  HASKOKI_TRACE="$TRACE126" HASKOKI_CONFIG="$WORK126/token/haskoki.toml" \
    "$CTL126" live --dir "$WORK126/token" set --slot 1 fail \
    "C_GetMechanismList:1:CKR_DEVICE_ERROR" > /dev/null || fail "live set slot 1"
  HASKOKI_TRACE="$TRACE126" HASKOKI_CONFIG="$WORK126/token/haskoki.toml" \
    pkcs11-tool --module "$SO" --slot-index 0 --list-mechanisms > /dev/null 2>&1
  HASKOKI_TRACE="$TRACE126" HASKOKI_CONFIG="$WORK126/token/haskoki.toml" \
    pkcs11-tool --module "$SO" --slot-index 1 --list-mechanisms > /dev/null 2>&1
  check126 "$hit1" "one hit on each slot"
  echo "one hit on each slot passes: ok"
  # The same check fails for zero hits, slot 0 alone and two hits on slot 1.
  rm -f "$TRACE126"
  HASKOKI_TRACE="$TRACE126" HASKOKI_CONFIG="$WORK126/token/haskoki.toml" \
    pkcs11-tool --module "$SO" --slot-index 0 --list-mechanisms > /dev/null 2>&1
  TRACE="$TRACE126" python3 -c '
import json,os
rows=[json.loads(l) for l in open(os.environ["TRACE"]) if l.strip()]
n=len([r for r in rows if r.get("disposition")=="rule" and r.get("slot")==1])
assert n==0, "slot 0 alone must give zero hits on slot 1, got %d" % n' \
    || fail "slot 0 alone"
  echo "zero hits on slot 1 fails the check, as it must: ok"
  rm -f "$TRACE126"
  HASKOKI_TRACE="$TRACE126" HASKOKI_CONFIG="$WORK126/token/haskoki.toml" \
    pkcs11-tool --module "$SO" --slot-index 1 --list-mechanisms > /dev/null 2>&1
  HASKOKI_TRACE="$TRACE126" HASKOKI_CONFIG="$WORK126/token/haskoki.toml" \
    pkcs11-tool --module "$SO" --slot-index 1 --list-mechanisms > /dev/null 2>&1
  TRACE="$TRACE126" python3 -c '
import json,os
rows=[json.loads(l) for l in open(os.environ["TRACE"]) if l.strip()]
n=len([r for r in rows if r.get("disposition")=="rule" and r.get("slot")==1])
assert n==2, "two runs on slot 1 must give two hits, got %d" % n' \
    || fail "two hits on slot 1"
  echo "two hits on slot 1 fails the check, as it must: ok"
  # A global wildcard on slot 1 reports its origin, function and slot.
  "$CTL126" live --dir "$WORK126/token" clear > /dev/null || fail "live clear"
  rm -f "$TRACE126"
  "$CTL126" live --dir "$WORK126/token" set fail \
    "C_GetMechanism*:1:CKR_DEVICE_ERROR" > /dev/null || fail "live set global"
  HASKOKI_TRACE="$TRACE126" HASKOKI_CONFIG="$WORK126/token/haskoki.toml" \
    pkcs11-tool --module "$SO" --slot-index 1 --list-mechanisms > /dev/null 2>&1
  TRACE="$TRACE126" python3 -c '
import json,os
rows=[json.loads(l) for l in open(os.environ["TRACE"]) if l.strip()]
rules=[r for r in rows if r.get("disposition")=="rule"]
assert len(rules)==1, rules
r=rules[0]
assert r["slot"]==1 and r["rule_origin"]=="global", r
assert r["function"]=="C_GetMechanismList" and r["rule_selector"]=="C_GetMechanism*", r
assert r["rule_ordinal"]==1, r' || fail "global wildcard"
  echo "global wildcard reports origin, function and slot: ok"
  # A slotless call is null, never slot 0.
  "$CTL126" live --dir "$WORK126/token" clear > /dev/null || fail "live clear"
  rm -f "$TRACE126"
  "$CTL126" live --dir "$WORK126/token" set fail \
    "C_GetSlotList:*:CKR_HOST_MEMORY" > /dev/null || fail "live set slotless"
  HASKOKI_TRACE="$TRACE126" HASKOKI_CONFIG="$WORK126/token/haskoki.toml" \
    pkcs11-tool --module "$SO" -L > /dev/null 2>&1
  TRACE="$TRACE126" python3 -c '
import json,os
rows=[json.loads(l) for l in open(os.environ["TRACE"]) if l.strip()]
rules=[r for r in rows if r.get("disposition")=="rule"]
assert rules, "no rule row"
assert all(r.get("slot") is None for r in rules), rules
assert not any("slot\":0" in l for l in open(os.environ["TRACE"])), "slot 0 mistaken"' \
    || fail "slotless is null"
  echo "slotless calls are null, never slot 0: ok"
  # An output rule counts only when it changed the bytes; the client
  # recovers afterwards, verified independently with openssl.
  "$CTL126" live --dir "$WORK126/token" clear > /dev/null || fail "live clear"
  rm -f "$TRACE126"
  "$CTL126" live --dir "$WORK126/token" set output "C_Sign:flip" > /dev/null \
    || fail "live set output"
  printf 'for output' > "$WORK126/msg"
  HASKOKI_TRACE="$TRACE126" HASKOKI_CONFIG="$WORK126/token/haskoki.toml" \
    pkcs11-tool --module "$SO" --token-label a --login --pin 1234 --sign \
    -m SHA256-RSA-PKCS --id 01 -i "$WORK126/msg" -o "$WORK126/sig" > /dev/null 2>&1 \
    || fail "sign with output rule"
  TRACE="$TRACE126" python3 -c '
import json,os
rows=[json.loads(l) for l in open(os.environ["TRACE"]) if l.strip()]
rules=[r for r in rows if r.get("disposition")=="rule"]
assert len(rules)==1, rules
r=rules[0]
assert r["rule_kind"]=="output" and r["slot"]==0, r
# pkcs11-tool of OpenSC 0.27 asks for the length first.
assert r["reason"] in ("output C_Sign:flip, call 1", "output C_Sign:flip, call 2"), r' || fail "output row"
  echo "output counts when it changed the bytes: ok"
  "$CTL126" live --dir "$WORK126/token" clear > /dev/null || fail "live clear"
  HASKOKI_TRACE="$TRACE126" HASKOKI_CONFIG="$WORK126/token/haskoki.toml" \
    pkcs11-tool --module "$SO" --token-label a --login --pin 1234 --sign \
    -m SHA256-RSA-PKCS --id 01 -i "$WORK126/msg" -o "$WORK126/sig2" > /dev/null 2>&1 \
    || fail "sign after clear"
  HASKOKI_CONFIG="$WORK126/token/haskoki.toml" \
    pkcs11-tool --module "$SO" --token-label a --login --pin 1234 \
    --read-object --type cert --label seed-rsa -o "$WORK126/cert.der" > /dev/null 2>&1 \
    || fail "read certificate"
  openssl x509 -inform DER -in "$WORK126/cert.der" -pubkey -noout > "$WORK126/pub" 2>/dev/null \
    || fail "pubkey"
  openssl dgst -sha256 -verify "$WORK126/pub" -signature "$WORK126/sig2" "$WORK126/msg" \
    > /dev/null 2>&1 || fail "independent verify after recovery"
  echo "client recovers, verified independently: ok"
else
  echo "NOT RUN: #126 legs (no pkcs11-tool or python3)"
fi

# --- concurrent hide rows keep their own ordinal (review round 5) -----------
# Two threads race size queries behind a delay; each round's two rows must
# carry two call numbers, in either order. Probabilistic by nature (a lucky
# schedule serializes); the LiveSpec entry-ordinal case pins it
# deterministically.
RACEBIN="${TMPDIR:-/tmp}/haskoki-hide-race"
cc -std=c11 -O2 -g -Wall -Wextra -Werror -Ispec/vendor \
  -o "$RACEBIN" tests/c/live_hide_race.c -ldl -pthread \
  || fail "hide-race harness did not compile"
RACETRACE=$(mktemp "${TMPDIR:-/tmp}/hide-race-trace.XXXXXX") || exit 1
HASKOKI_TRACE="$RACETRACE" "$RACEBIN" "$SO" || fail "hide-race harness reported failures"
if command -v python3 > /dev/null 2>&1; then
  TRACE="$RACETRACE" python3 -c '
import json,os
rows=[json.loads(l) for l in open(os.environ["TRACE"]) if l.strip()]
hides=[r for r in rows if r.get("disposition")=="rule" and r.get("rule_kind")=="hide_mechanisms" and r.get("function")=="C_GetMechanismList"]
assert len(hides)==20, "want 20 hide rows, got %d" % len(hides)
for k in range(10):
  pair=[hides[2*k]["rule_ordinal"], hides[2*k+1]["rule_ordinal"]]
  assert pair[0]!=pair[1], "round %d shares ordinal %s" % (k, pair)
  assert sorted(pair)==[2*k+1, 2*k+2], "round %d ordinals %s" % (k, pair)' \
    || fail "hide rows share an ordinal"
  echo "concurrent hide rows keep their own ordinal: ok"
else
  echo "NOT RUN: hide-race assertions (no python3)"
fi
rm -f "$RACETRACE"

# --- a delayed generation meets one revision (review round 6) ---------------
# The call enters under revision 1 and wakes under revision 2; both
# forbid it, so it refuses and creates nothing.
GATEBIN="${TMPDIR:-/tmp}/haskoki-keygen-gate"
cc -std=c11 -O2 -g -Wall -Wextra -Werror -Ispec/vendor \
  -o "$GATEBIN" tests/c/live_keygen_gate.c -ldl -pthread \
  || fail "keygen-gate harness did not compile"
GATETRACE=$(mktemp "${TMPDIR:-/tmp}/keygen-gate-trace.XXXXXX") || exit 1
HASKOKI_TRACE="$GATETRACE" "$GATEBIN" "$SO" || fail "keygen-gate harness reported failures"
if command -v python3 > /dev/null 2>&1; then
  TRACE="$GATETRACE" python3 -c '
import json,os
rows=[json.loads(l) for l in open(os.environ["TRACE"]) if l.strip()]
ref=[r for r in rows if r.get("disposition")=="rule" and r.get("rule_kind")=="mechanisms"]
pair=[r for r in ref if r.get("function")=="C_GenerateKeyPair"]
key=[r for r in ref if r.get("function")=="C_GenerateKey"]
assert len(pair)==1, "want one pair refusal row, got %d" % len(pair)
assert len(key)==1, "want one key refusal row, got %d" % len(key)
assert (pair[0]["rule_ordinal"], pair[0]["rule_entry_revision"], pair[0]["rule_revision"])==(1, 1, 2), pair[0]
assert (key[0]["rule_ordinal"], key[0]["rule_entry_revision"], key[0]["rule_revision"])==(1, 3, 4), key[0]' \
    || fail "delayed refusals omit the deciding rule"
  echo "delayed generation meets one revision: ok"
else
  echo "NOT RUN: keygen-gate assertions (no python3)"
fi
rm -f "$GATETRACE"

# --- delayed rows carry both revisions (review round 6) --------------------
# A List call enters under revision 1 and traces under revision 2; its
# hide rows must carry the entry ordinal and entry revision alongside
# the deciding revision, so no two calls share an (ordinal, revision).
REVTRACER="${TMPDIR:-/tmp}/haskoki-trace-rev"
cc -std=c11 -O2 -g -Wall -Wextra -Werror -Ispec/vendor \
  -o "$REVTRACER" tests/c/live_trace_rev.c -ldl -pthread \
  || fail "trace-rev harness did not compile"
REVTRACE=$(mktemp "${TMPDIR:-/tmp}/trace-rev-trace.XXXXXX") || exit 1
HASKOKI_TRACE="$REVTRACE" "$REVTRACER" "$SO" || fail "trace-rev harness reported failures"
if command -v python3 > /dev/null 2>&1; then
  TRACE="$REVTRACE" python3 -c '
import json,os
rows=[json.loads(l) for l in open(os.environ["TRACE"]) if l.strip()]
hides=[r for r in rows if r.get("disposition")=="rule" and r.get("rule_kind")=="hide_mechanisms" and r.get("function")=="C_GetMechanismList"]
assert hides, "want hide rows, got none"
for r in hides:
  assert isinstance(r.get("rule_entry_revision"), int), r
  assert r["rule_entry_revision"]>=1, r
  assert r["rule_entry_revision"]<=r["rule_revision"], r
mixed=[r for r in hides if r["rule_entry_revision"]<r["rule_revision"]]
assert mixed, "want a mixed row, got %d hide rows" % len(hides)
assert all(r["rule_ordinal"]==1 for r in mixed), mixed' \
    || fail "delayed rows carry no entry revision"
  echo "delayed rows carry both revisions: ok"
else
  echo "NOT RUN: trace-rev assertions (no python3)"
fi
rm -f "$REVTRACE"

echo "PASS: test-control-events.sh"
