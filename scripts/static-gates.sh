#!/usr/bin/env bash
# Build-free checks, run in parallel. CI and scripts/run-gates.sh both call
# this script, so there is one list. Needs python3 and git only.
#   bash scripts/static-gates.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

# Generated files match their sources, sources match the vendored header.
CHECKS="
validate-spec.py
check-mechanisms.py
check-attributes.py
check-denominators.py
check-ckr.py
check-rv-generated.py
check-compat.py
check-version.py
publish-coverage.py --check
generate-ckr-matrix.py --check
generate-proxy-matrix.py --check
check-core-boundary.py
check-ossl4-surface.py
check-ossl4-laziness.py
check-usdt-codes.py
check-usdt-redaction.py
check-test-wiring.py
test-pkcs11-baseline.py
test-shell-config.py
"

LOGS=$(mktemp -d) || exit 2
trap 'rm -rf "$LOGS"' EXIT
export LOGS
run_one() {
  local log="$LOGS/${1// /_}" rc=0
  # shellcheck disable=SC2086
  python3 scripts/$1 > "$log" 2>&1 || rc=$?
  if [ "$rc" -eq 0 ]; then echo "ok    $1"; return 0; fi
  echo "FAIL  $1 (exit $rc)"; sed 's/^/      /' "$log"
  return 1
}
export -f run_one
rc=0
grep -v '^$' <<< "$CHECKS" | xargs -P "$(nproc)" -I{} bash -c 'run_one "$1"' _ {} || rc=1

# Third-party actions are pinned to a full commit SHA.
if grep -nE '^[^#]*\buses:' .github/workflows/*.yml .github/actions/*/action.yml \
    | grep -vE 'uses: +(\./|[A-Za-z0-9_./-]+@[0-9a-f]{40}( |$))'; then
  echo "FAIL  the actions above are not pinned to a commit SHA"; rc=1
fi
for f in scripts/*.sh docker/haskoki-demo; do
  case "$(head -1 "$f")" in *bash*) sh=bash ;; *) sh=sh ;; esac
  "$sh" -n "$f" || { echo "FAIL  $f does not parse"; rc=1; }
done

[ "$rc" -eq 0 ] && echo "STATIC: all passing" || echo "STATIC: failed"
exit "$rc"
