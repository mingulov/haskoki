#!/bin/sh
# scripts/ci-request.sh -- runtime request generator for CI routes.
#
# Task 2f hermetic lane (stage 5): existing-CI-fast + staged-push-fast
# write their lane runtime request through this exact schema (local
# runs use Task 0 bank-run's run-request.json instead).
#
# Usage:
#   RUNNER_TEMP=<dir> CHECKER_PIN=<sha40> [HASKOKI_LANE=<lane>]
#   [HASKOKI_CONFIG=<path>] [UV_CACHE_DIR=<path>]
#   scripts/ci-request.sh <run_id> <attempt> <rev>
#
# Writes $RUNNER_TEMP/ci-request.json with EXACTLY the keys
# {rev, run_id, attempt, lane, checker_pin, config_path, cache_path,
# image_tag} (no nonce: freshness binds via run_id+attempt).
# Call site: the existing `pkcs11-fast` CI job (ci.yml, step
# "Generate lane request"); the Task 7 consumers read the file.
set -eu

fail() {
  echo "ci-request: $1" >&2
  exit 1
}

[ $# -eq 3 ] || fail "usage: ci-request.sh <run_id> <attempt> <rev>"
RUN_ID="$1"
ATTEMPT="$2"
REV="$3"
case "$RUN_ID" in
  *[!0-9]* | "") fail "run_id must be a positive integer" ;;
esac
case "$ATTEMPT" in
  *[!0-9]* | "" | "0") fail "attempt must be a positive integer" ;;
esac
case "$REV" in
  *[!0-9a-f]* | "") fail "rev must be a sha40" ;;
esac
[ "${#REV}" -eq 40 ] || fail "rev must be a sha40"
[ -n "${RUNNER_TEMP:-}" ] || fail "RUNNER_TEMP unset"
[ -d "$RUNNER_TEMP" ] || fail "RUNNER_TEMP is not a directory"
[ -n "${CHECKER_PIN:-}" ] || fail "CHECKER_PIN unset"
case "$CHECKER_PIN" in
  *[!0-9a-f]* | "") fail "CHECKER_PIN must be a sha40" ;;
esac
[ "${#CHECKER_PIN}" -eq 40 ] || fail "CHECKER_PIN must be a sha40"
LANE="${HASKOKI_LANE:-fast}"
[ "$LANE" = "fast" ] || [ "$LANE" = "kat" ] || [ "$LANE" = "fuzz" ] \
  || fail "lane must be fast, kat or fuzz"
[ -n "${HASKOKI_CONFIG:-}" ] || fail "HASKOKI_CONFIG unset"
[ -n "${UV_CACHE_DIR:-}" ] || fail "UV_CACHE_DIR unset"

python3 - "$RUNNER_TEMP/ci-request.json" "$REV" "$RUN_ID" "$ATTEMPT" \
  "$LANE" "$CHECKER_PIN" "$HASKOKI_CONFIG" "$UV_CACHE_DIR" <<'PYEOF' \
  || fail "cannot write ci-request.json"
import json, sys
path, rev, run_id, attempt, lane, pin, config, cache = sys.argv[1:9]
doc = {"rev": rev, "run_id": int(run_id), "attempt": int(attempt),
       "lane": lane, "checker_pin": pin, "config_path": config,
       "cache_path": cache, "image_tag": "ubuntu:26.04"}
with open(path, "w", encoding="utf-8") as handle:
    json.dump(doc, handle, indent=2, sort_keys=True)
    handle.write("\n")
PYEOF
