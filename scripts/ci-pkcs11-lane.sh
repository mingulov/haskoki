#!/usr/bin/env bash
# Run pkcs11-check against a release bundle.
#   scripts/ci-pkcs11-lane.sh LANE BUNDLE-DIR RESULTS.json [SHARD/COUNT]
#   fast  everything that needs no test vectors
#   kat   everything, with the Wycheproof/ACVP/CCTV vectors (contains fast)
#   fuzz  the fuzz tests
# The checker comes from PyPI at the version in
# spec/pkcs11-check/VERSION (PKCS11_CHECK_VERSION overrides it);
# uvx runs it, so no checkout is needed.
# PKCS11_CHECK_WORKERS runs that many checker workers (default 3);
# each gets its own directory, token and config, generated below.
# 1 keeps the old sequential single-token invocation. A sqlite base
# config always runs 1 worker: the workers would share one db file.
# PKCS11_CHECK_DATA_DIR keeps the vectors (kat only, fetched when empty).
# Test failures do not fail this script: check-pkcs11-baseline.py judges them.
set -euo pipefail
[ $# -ge 3 ] || { sed -n '2,14p' "$0"; exit 2; }
lane=$1 module=$(realpath "$2/lib/libhaskoki.so") results=$(realpath -m "$3") shard=${4:-}
root=$(realpath "$(dirname "$0")/..")
ver=${PKCS11_CHECK_VERSION:-$(cat "$root/spec/pkcs11-check/VERSION")}
workers=${PKCS11_CHECK_WORKERS:-3}
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
data=$work/no-data
case $lane in
  fast) marker='not (wycheproof or acvp or cctv or stress or fuzz or slow)' ;;
  kat)  marker='not (stress or fuzz)'; data=$(realpath -m "${PKCS11_CHECK_DATA_DIR:-data}") ;;
  fuzz) marker='fuzz and not stress' ;;
  *) echo "unknown lane: $lane" >&2; exit 2 ;;
esac
mkdir -p "$data" "$(dirname "$results")"; rm -f "$results"
export PKCS11_CHECK_DATA_DIR=$data PKCS11_CHECK_COUNTERS_FLUSH_K=100
export HASKOKI_CONFIG=${HASKOKI_CONFIG:-$root/scripts/ci-backend.toml}
export PYTHONDONTWRITEBYTECODE=1 UV_CACHE_DIR=${UV_CACHE_DIR:-$work/uv-cache}

check() { uvx --from "pkcs11-check==$ver" pkcs11-check "$@"; }
cd "$work"
if [ "$lane" = kat ] && [ -z "$(ls -A "$data")" ]; then
  check fetch-data all --data-dir "$data"
  check fetch-disabled --data-dir "$data"
fi
files=()
if [ -n "$shard" ]; then
  # The lines form is a shlex-quoted list made for shell consumption;
  # eval it so spaced paths survive (read -ra splits them).
  shard_line=$(check shard-units -n "${shard#*/}" --format lines \
    | sed -n "$((${shard%/*} + 1))p")
  eval "files=($shard_line)"
  [ ${#files[@]} -gt 0 ] || { echo "shard $shard is empty"; exit 1; }
  echo "shard $shard: ${#files[@]} files"
fi
check doctor --module "$module"
slot_args=(--slot 0)
# Per-worker configs inherit [storage] from the base config, so with a
# sqlite base every worker would open the same db file; stay sequential
# (the pre-workers behavior) instead of parallelizing writers that only
# serialize on the file.
is_sqlite_base() {
  awk '/^[[:space:]]*\[/ {
      h=$0; sub(/#.*/, "", h)
      in_storage=(h ~ /^[[:space:]]*\[[[:space:]]*storage[[:space:]]*\]/)
      next
    }
    in_storage && /^[[:space:]]*kind[[:space:]]*=/ {
      if ($0 ~ /=[[:space:]]*["'"'"']sqlite["'"'"']/) found=1; exit
    }
    END{exit found?0:1}' "$1"
}
if [ "$workers" -gt 1 ] && [ -f "$HASKOKI_CONFIG" ] \
    && is_sqlite_base "$HASKOKI_CONFIG"; then
  echo "sqlite base config shares one db file: running 1 worker (sequential)" >&2
  workers=1
fi
if [ "$workers" -gt 1 ]; then
  grep -q '^\[tokens\]' "$HASKOKI_CONFIG" && \
    { echo "worker configs need a tokenless base config" >&2; exit 2; }
  : > "$work/workers.toml"
  for i in $(seq 1 "$workers"); do
    mkdir -p "$work/w$i"
    { cat "$HASKOKI_CONFIG"; printf '\n[tokens]\nlabels = ["haskoki-demo-%s"]\nso_pins = ["5678"]\nuser_pins = ["1234"]\n' "$i"; } > "$work/w$i/config.toml"
    printf '[[worker]]\nid = "w%s"\nslot = 0\n[worker.env]\nHASKOKI_CONFIG = "%s"\n' \
      "$i" "$work/w$i/config.toml" >> "$work/workers.toml"
  done
  slot_args=(--workers "$workers" --worker-config "$work/workers.toml")
fi
rc=0
# SSH_KDF has no OASIS code point yet; map our vendor id so the checker's
# SSH tests exercise our row. A no-op while the row is undiscoverable.
check test --module "$module" "${slot_args[@]}" --isolation auto --timeout 180 --marker "$marker" \
  --vendor-mechanism SSH_KDF=0x80535348 \
  --pin 1234 --so-pin 5678 --output json --output-file "$results" ${files[@]+"${files[@]}"} || rc=$?
[ "$rc" -le 1 ] && [ -s "$results" ] || { echo "checker did not complete (exit $rc)"; exit 1; }
echo "lane $lane $shard done: $results"
