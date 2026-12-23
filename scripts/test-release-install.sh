#!/usr/bin/env bash
# Unpack the release bundle and use it on bare distribution images, several at
# a time, with no package installed and no network. Host side, needs docker.
#   bash scripts/test-release-install.sh BUNDLE.tar.gz [IMAGE...]
# Without IMAGE: every system SUPPORTED-HOSTS.md lists as tested.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
tarball=${1:?usage: test-release-install.sh BUNDLE.tar.gz [IMAGE...]}; shift
[ $# -gt 0 ] || set -- almalinux:9 almalinux:10 debian:12 debian:13 \
  ubuntu:22.04 ubuntu:24.04 ubuntu:26.04

[ -f "$tarball" ] || { echo "INSTALL: no $tarball"; exit 1; }
tarball=$(realpath "$tarball")
LOGS=${HASKOKI_INSTALL_LOGS:-test-logs}; mkdir -p "$LOGS" || exit 2

# Runs in the image; the path has a space on purpose.
check='
  set -eu
  unset LD_LIBRARY_PATH
  mkdir "/a dir"
  tar xzf /bundle.tar.gz -C "/a dir"
  B=$(echo "/a dir"/haskoki-*)
  ldd --version | head -1
  for f in "$B/lib/libhaskoki.so" "$B/lib/ossl-modules/legacy.so" "$B/bin/haskoki-ctl"; do
    ldd "$f" > /tmp/ldd
    if grep "not found" /tmp/ldd; then exit 1; fi
    # Anything that is not from the bundle has to be glibc.
    if grep "=> /" /tmp/ldd | grep -vF "=> $B/" \
      | grep -vE "^[[:space:]]*lib(c|m|dl|rt|util|pthread)\.so\.[0-9] "; then exit 1; fi
  done
  "$B/bin/haskoki-ctl" --version
  "$B/smoke/release_smoke" "$B/lib/libhaskoki.so"
'
pids=()
for image in "$@"; do
  {
    docker image inspect "$image" > /dev/null 2>&1 || docker pull -q "$image" > /dev/null
    timeout -k 10 300 docker run --rm --network none -v "$tarball:/bundle.tar.gz:ro" \
      "$image" sh -c "$check"
  } > "$LOGS/install-${image//[^a-z0-9.]/-}.log" 2>&1 &
  pids+=($!)
done
rc=0 i=0
for image in "$@"; do
  log=$LOGS/install-${image//[^a-z0-9.]/-}.log
  if wait "${pids[$i]}" && grep -q SMOKE-OK "$log"; then
    echo "ok    $image ($(grep -m1 -oE '[0-9]+\.[0-9]+$' "$log" | sed 's/^/glibc /'))"
  else
    echo "FAIL  $image"; sed 's/^/      /' "$log"; rc=1
  fi
  i=$((i + 1))
done
[ "$rc" -eq 0 ] && echo "INSTALL: all passing" || echo "INSTALL: failed"
exit "$rc"
