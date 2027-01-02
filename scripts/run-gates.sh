#!/usr/bin/env bash
# Local gates. Everything runs in the toolchain image (docs/dev/toolchain.md).
#   bash scripts/run-gates.sh static   build-free checks (seconds)
#   bash scripts/run-gates.sh quick    static + build + Haskell suites
#   bash scripts/run-gates.sh          quick + C drivers + source package +
#                                      release bundle + install test +
#                                      pkcs11-check fast lane
# The demo image and the KAT vectors run in CI.
# The build is incremental; for a warning-proof clean build run `cabal clean`
# first (CI always builds clean).
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${HASKOKI_IMAGE:-haskoki-dev}
FLAGS="--enable-tests"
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

step source package
in_image bash scripts/test-sdist.sh

step release bundle and install test
in_image scripts/make-release.sh --builddir dist-bundle --source-rev "$(git rev-parse HEAD)"
VER=$(awk '/^version:/{print $2; exit}' haskoki.cabal)
tar -C dist-release -czf "dist-release/haskoki-$VER-linux-$(uname -m).tar.gz" "haskoki-$VER"
bash scripts/test-release-install.sh "dist-release/haskoki-$VER-linux-$(uname -m).tar.gz"

step pkcs11-check fast lane
docker run --rm --network host -v "$PWD:/work" -w /work \
  -e PKCS11_CHECK_VERSION=${PKCS11_CHECK_VERSION:-} \
  -e PKCS11_CHECK_WORKERS=${PKCS11_CHECK_WORKERS:-} ubuntu:26.04 bash -c "
    set -e
    bash scripts/ci-setup-checker.sh
    rc=0
    bash scripts/ci-pkcs11-lane.sh fast dist-release/haskoki-$VER out/fast/results.json || rc=\$?
    chown -R $(id -u):$(id -g) out
    exit \$rc"
python3 scripts/check-pkcs11-baseline.py spec/pkcs11-check/fast.json out/fast/results.json
echo "GATES: all passing"
