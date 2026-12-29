#!/usr/bin/env bash
# The step of action.yml: get a release bundle, check it against the
# release's SHA256SUMS, make a token with keys and give its variables to the
# later steps of the job. VERSION, LABELS and SEED_LABELS (a token name on
# each line) are the action's inputs. HASKOKI_RELEASES is another place for
# the releases (our own CI tests the bundle that it has just built).
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
version=${VERSION#v}
[ -n "$version" ] || version=$(awk '/^version:/{print $2; exit}' "$here/haskoki.cabal")
[[ $version =~ ^[0-9]+(\.[0-9]+){3}$ ]] ||
  { echo "haskoki: version must be like 0.9.0.0, not '$version'" >&2; exit 1; }
[ "$(uname -s)" = Linux ] || { echo "haskoki: needs a Linux runner" >&2; exit 1; }
case $(uname -m) in
  x86_64 | aarch64) ;;
  *) echo "haskoki: no bundle for $(uname -m)" >&2; exit 1 ;;
esac

name=haskoki-$version-linux-$(uname -m).tar.gz
url=${HASKOKI_RELEASES:-https://github.com/mingulov/haskoki/releases/download}/v$version
work=$(mktemp -d "${RUNNER_TEMP:?}/haskoki.XXXXXX")
cd "$work"
for file in "$name" SHA256SUMS; do
  curl -fsSL --retry 3 -o "$file" "$url/$file"
done
grep -F "  $name" SHA256SUMS > wanted ||
  { echo "haskoki: $name is not in SHA256SUMS" >&2; exit 1; }
sha256sum --check wanted
tar xzf "$name"
bundle=$work/haskoki-$version

args=()
while IFS= read -r label; do
  [ -z "$label" ] || args+=(--label "$label")
done <<< "${LABELS:-}"
seeds=()
while IFS= read -r label; do
  [ -z "$label" ] || seeds+=(--seed-token "$label")
done <<< "${SEED_LABELS:-}"
if [ "${#seeds[@]}" -gt 0 ]; then
  "$bundle/bin/haskoki-ctl" token new --help | grep -qF -- '--seed-token' ||
    { echo "haskoki: seed-labels needs haskoki 0.10.0.0 or later (this bundle has no --seed-token)" >&2; exit 1; }
  "$bundle/bin/haskoki-ctl" token new --dir "$work/token" ${args[@]+"${args[@]}"} ${seeds[@]+"${seeds[@]}"}
else
  "$bundle/bin/haskoki-ctl" token new --dir "$work/token" --seed-keys ${args[@]+"${args[@]}"}
fi
cat "$work/token/token.env" >> "${GITHUB_ENV:?}"
echo "$bundle/bin" >> "${GITHUB_PATH:?}"
