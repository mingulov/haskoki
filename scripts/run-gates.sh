#!/usr/bin/env bash
# Local gates. Everything runs in the toolchain image (docs/toolchain.md).
#   bash scripts/run-gates.sh static   build-free checks (seconds)
#   bash scripts/run-gates.sh quick    static + build + Haskell suites
#   bash scripts/run-gates.sh          quick + C drivers + release bundle +
#                                      install test + pkcs11-check fast lane
# The demo image, the KAT vectors and the sdist rebuild run in CI.
# The build is incremental; for a warning-proof clean build run `cabal clean`
# first (CI always builds clean).
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${HASKOKI_IMAGE:-haskoki-dev:ghc-9.10.3}
FLAGS="--enable-tests --enable-benchmarks"
PROXY=${HASKOKI_PROXY_DIR:-/opt/pkcs11-proxy-ng}
mount=(); [ -d "$PROXY" ] && mount=(-v "$PROXY:/opt/pkcs11-proxy-ng:ro")
in_image() { docker run --rm --network host -v "$PWD:/work" "${mount[@]}" -w /work "$IMAGE" "$@"; }
step() { echo "=== $* ($(date +%T))"; }

mode=${1:-full}
case $mode in static|quick|full) ;; *) sed -n '2,10p' "$0"; exit 2 ;; esac

step static checks
bash scripts/static-gates.sh
[ "$mode" != static ] || exit 0

step build and Haskell suites
in_image bash scripts/build-and-test.sh $FLAGS

[ "$mode" != quick ] || { echo "GATES: quick set passing"; exit 0; }

step C drivers
in_image bash scripts/run-drivers.sh

step release bundle and install test
in_image scripts/make-release.sh --builddir dist-bundle --source-rev "$(git rev-parse HEAD)"
VER=$(awk '/^version:/{print $2; exit}' haskoki.cabal)
tar -C dist-release -czf "dist-release/haskoki-$VER-linux-x86_64.tar.gz" "haskoki-$VER"
bash scripts/test-release-install.sh "dist-release/haskoki-$VER" ubuntu:26.04 "dist-release/haskoki-$VER-linux-x86_64.tar.gz"

step pkcs11-check fast lane
PIN=$(cat spec/pkcs11-check/PIN)
CHECKER=${PKCS11_CHECK_DIR:-$PWD/.pkcs11-check}
[ -d "$CHECKER" ] || git clone --quiet https://github.com/mingulov/pkcs11-check.git "$CHECKER"
git -C "$CHECKER" rev-parse --quiet --verify "$PIN^{commit}" >/dev/null || git -C "$CHECKER" fetch --quiet
[ -n "${PKCS11_CHECK_DIR:-}" ] || git -C "$CHECKER" checkout --quiet "$PIN"
[ "$(git -C "$CHECKER" rev-parse HEAD)" = "$PIN" ] || { echo "$CHECKER is not at $PIN"; exit 1; }
docker run --rm --network host -v "$PWD:/work" -v "$(realpath "$CHECKER"):/checker:ro" -w /work \
  -e PKCS11_CHECK_DIR=/checker ubuntu:26.04 bash -c "
    set -e
    bash scripts/ci-setup-checker.sh
    rc=0
    bash scripts/ci-pkcs11-lane.sh fast dist-release/haskoki-$VER out/fast/results.json || rc=\$?
    chown -R $(id -u):$(id -g) out
    exit \$rc"
python3 scripts/check-pkcs11-baseline.py spec/pkcs11-check/fast.json out/fast/results.json
echo "GATES: all passing"
