#!/usr/bin/env bash
# Run the client journeys (OpenSC, GnuTLS, Java, openssl, native C) against a
# release bundle in a fresh ubuntu:26.04 container. Host side, needs docker,
# python3 and gcc.
#   bash scripts/test-client-portfolio.sh dist-release/haskoki-<version>-linux-x86_64.tar.gz [OUT-DIR]
set -euo pipefail
cd "$(dirname "$0")/.."
bundle=$(realpath "${1:?usage: test-client-portfolio.sh BUNDLE.tar.gz [OUT-DIR]}")
out=${2:-$(mktemp -d)}; mkdir -p "$out"; out=$(cd "$out" && pwd)
[ ! -e "$out/run" ] || { echo "$out/run exists"; exit 2; }
sh scripts/test-client-journeys.sh --build-native "$out/native"
docker run --rm --network host -v "$PWD:/src:ro" -v "$out:$out" -v "$bundle:$bundle:ro" -w /src \
  -e OUT="$out" -e BUNDLE="$bundle" -e SHA="$(git rev-parse HEAD)" -e OWNER="$(id -u):$(id -g)" \
  ubuntu:26.04 sh -ec '
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends opensc gnutls-bin \
      default-jdk-headless openssl python3 libgmp10 libffi8 libnuma1 >/dev/null
    rc=0
    sh scripts/test-client-journeys.sh --profile portfolio --out "$OUT/run" --bundle-tar "$BUNDLE" \
      --native-dir "$OUT/native" --source-sha "$SHA" --source-dirty false || rc=$?
    chown -R "$OWNER" "$OUT"
    exit "$rc"'
echo "CLIENT PORTFOLIO: ok ($out/run)"
