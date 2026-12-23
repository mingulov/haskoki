#!/usr/bin/env bash
# Run pkcs11-check against a release bundle.
#   scripts/ci-pkcs11-lane.sh LANE BUNDLE-DIR RESULTS.json [SHARD/COUNT]
#   fast  everything that needs no test vectors
#   kat   everything, with the Wycheproof/ACVP/CCTV vectors (contains fast)
#   fuzz  the fuzz tests
# PKCS11_CHECK_DIR is a pkcs11-check checkout; its uv.lock pins the rest.
# PKCS11_CHECK_DATA_DIR keeps the vectors (kat only, fetched when empty).
# Test failures do not fail this script: check-pkcs11-baseline.py judges them.
set -euo pipefail
[ $# -ge 3 ] || { sed -n '2,10p' "$0"; exit 2; }
lane=$1 module=$(realpath "$2/lib/libhaskoki.so") results=$(realpath -m "$3") shard=${4:-}
root=$(realpath "$(dirname "$0")/..")
checker=$(realpath "${PKCS11_CHECK_DIR:?set PKCS11_CHECK_DIR to a pkcs11-check checkout}")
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
export UV_PROJECT_ENVIRONMENT=$work/venv PYTHONDONTWRITEBYTECODE=1

uv sync --quiet --project "$checker" --frozen --extra dev
check() { uv run --no-sync --project "$checker" pkcs11-check "$@"; }
cd "$work"
if [ "$lane" = kat ] && [ -z "$(ls -A "$data")" ]; then
  check fetch-data all --data-dir "$data"
  check fetch-disabled --data-dir "$data"
fi
files=()
if [ -n "$shard" ]; then
  read -ra files < <(check shard-units -n "${shard#*/}" --format lines \
    --testcases "$checker/src/pkcs11_check/testcases" | sed -n "$((${shard%/*} + 1))p")
  [ ${#files[@]} -gt 0 ] || { echo "shard $shard is empty"; exit 1; }
  echo "shard $shard: ${#files[@]} files"
fi
check doctor --module "$module"
rc=0
check test --module "$module" --slot 0 --isolation auto --timeout 180 --marker "$marker" \
  --pin 1234 --so-pin 5678 --output json --output-file "$results" ${files[@]+"${files[@]}"} || rc=$?
[ "$rc" -le 1 ] && [ -s "$results" ] || { echo "checker did not complete (exit $rc)"; exit 1; }
echo "lane $lane $shard done: $results"
