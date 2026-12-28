#!/usr/bin/env bash
# Build the demo image and check what a user of it sees. Host side, needs docker.
#   bash scripts/test-demo-image.sh build      from dist-release/haskoki-<version>
#   bash scripts/test-demo-image.sh contracts  every documented command (minutes)
#   bash scripts/test-demo-image.sh compare    whole checker, direct and proxied
# HASKOKI_DEMO_IMAGE names the image (default haskoki-demo:<version>),
# HASKOKI_DEMO_TEST_OUT the output directory, HASKOKI_DEMO_REVISION the source
# commit for the image label.
set -euo pipefail
cd "$(dirname "$0")/.."
VER=$(awk '/^version:/{print $2; exit}' haskoki.cabal)
IMAGE=${HASKOKI_DEMO_IMAGE:-haskoki-demo:$VER}
OUT=${HASKOKI_DEMO_TEST_OUT:-$(mktemp -d "${TMPDIR:-/tmp}/haskoki-demo.XXXXXX")}
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd); chmod 777 "$OUT"

demo() { timeout -k 10 3600 docker run --rm --network none --user 19876:19876 -v "$OUT:/out" "$IMAGE" "$@"; }

# leg NAME WANTED_EXIT WANTED_TEXT COMMAND...
leg() {
  local name=$1 want=$2 text=$3 rc=0; shift 3
  "$@" > "$OUT/$name.log" 2>&1 || rc=$?
  if [ "$rc" -eq "$want" ] && grep -qF -- "$text" "$OUT/$name.log"; then
    echo "ok    $name"
  else
    echo "FAIL  $name (exit $rc, want $want and '$text')"; tail -30 "$OUT/$name.log" | sed 's/^/      /'
    return 1
  fi
}

build() {
  local bundle="dist-release/haskoki-$VER"
  [ -x "$bundle/bin/haskoki-ctl" ] || { echo "no bundle in $bundle (run scripts/make-release.sh in the toolchain image)"; exit 2; }
  rm -rf staged-bundle; mkdir staged-bundle; cp -a "$bundle" staged-bundle/
  docker build -f docker/Dockerfile.demo --build-arg "VERSION=$VER" \
    --build-arg "REVISION=${HASKOKI_DEMO_REVISION:-unknown}" \
    --build-arg "CREATED=$(git log -1 --format=%cI)" -t "$IMAGE" .
  rm -rf staged-bundle
}

json_demo() { demo --output json demo | python3 -c 'import json, sys; d = json.load(sys.stdin); print("json", d["command"], d["exit_code"], len(d["steps"]))'; }
example() { local script=$1; shift; timeout -k 10 1800 docker run --rm --network none -v "$OUT:/out" --entrypoint /bin/sh "$IMAGE" "/opt/haskoki/examples/release/$script" "$@"; }

contracts() {
  local pids=() rc=0 p
  # Independent containers, a few at a time.
  leg demo          0 'demo-ok: 8/8 verifications hold' demo demo & pids+=($!)
  leg json          0 'json demo 0 8' json_demo & pids+=($!)
  leg check-direct  0 'check-ok: zero findings' demo check --mode direct --profile smoke & pids+=($!)
  leg check-proxy   0 'check-ok: zero findings' demo check --mode proxy --profile smoke & pids+=($!)
  for p in "${pids[@]}"; do wait "$p" || rc=1; done
  pids=()
  leg ex-uri        0 'uri-demo-ok' example pkcs11-uri-demo & pids+=($!)
  leg ex-certselect 0 'cert-select-ok' example cert-select & pids+=($!)
  leg ex-proxy      0 'proxy-example-ok: 5/5 steps hold' example proxy-example & pids+=($!)
  leg ex-smoke      0 'findings: none' example check-smoke & pids+=($!)
  leg onboarding    0 'PASS: onboarding hands-on' sh scripts/test-demo-onboarding.sh "$IMAGE" "$OUT/onboarding" & pids+=($!)
  for p in "${pids[@]}"; do wait "$p" || rc=1; done
  leg help          0 'Exit codes' demo --help || rc=1
  local c; for c in demo check compare; do leg "help-$c" 0 "$c" demo "$c" --help || rc=1; done
  leg program       0 'ran in the image' demo sh -c 'test -f "$HASKOKI_MODULE" && echo ran in the image' || rc=1
  leg bad-command   2 '' demo frobnicate || rc=1
  leg bad-mode      2 '' demo check --mode bogus --profile smoke || rc=1
  leg bad-missing   2 '' demo check --mode direct || rc=1
  leg bad-flag      2 '' demo demo --bogus-flag || rc=1
  return "$rc"
}

compare() {
  # Exit 1 means "there are findings or differences"; the classifier decides.
  leg compare 1 'compare' demo compare || return 1
  local run; run=$(ls -dt "$OUT"/compare-*/ | head -1)
  leg classify 0 'compare-classify: ok' example compare-classify/compare-classify "/out/$(basename "$run")" || return 1
  cat "$OUT/classify.log"
  # Fewer known lines means a fix, or a run that lost its tests: update the
  # lists on purpose (examples/release/compare-classify/frozen-*).
  if grep -q '^known but not seen any more' "$OUT/classify.log"; then
    echo "compare: known lines are gone"; return 1
  fi
}

case ${1:-} in
  build|contracts|compare) "$1" ;;
  *) sed -n '2,9p' "$0"; exit 2 ;;
esac
echo "DEMO IMAGE: $1 ok ($IMAGE, logs in $OUT)"
