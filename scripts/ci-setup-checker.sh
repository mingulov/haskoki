#!/bin/sh
# Prepare a plain ubuntu:26.04 container to run pkcs11-check against a bundle:
# the bundle's runtime libraries and a pinned uv.
set -eu
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
  ca-certificates curl python3 git libgmp10 libffi8 libnuma1 > /dev/null
UV=0.12.23
cd "$(mktemp -d)"
curl -fsSLO "https://github.com/astral-sh/uv/releases/download/$UV/uv-x86_64-unknown-linux-gnu.tar.gz"
echo "9167d72b3319674b6303c4cbe071854bba13ebdf3d76b1a7cbdc175471fb66d6  uv-x86_64-unknown-linux-gnu.tar.gz" | sha256sum -c -
tar xzf uv-x86_64-unknown-linux-gnu.tar.gz
install -m 0755 uv-x86_64-unknown-linux-gnu/uv /usr/local/bin/uv
