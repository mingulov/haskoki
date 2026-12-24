# Publishing a release

1. On main, set the version in `haskoki.cabal` (and the places
   `scripts/check-version.py` names), write `docs/release-notes-X.Y.Z.W.md`
   and add the version to `CHANGELOG.md`.
2. Wait for a green CI run on main.
3. **Actions -> CI and Release -> Run workflow**, on main, or:

   ```sh
   gh workflow run ci.yml --ref main -f mode=release \
     -f version=X.Y.Z.W -f sha="$(git rev-parse origin/main)"
   ```

The run fails in its first minute, and publishes nothing, if the version is
not the Cabal version, the notes are missing, `sha` is not the selected
commit, or the release already exists
([release-check.sh](../../scripts/release-check.sh)). It runs the same jobs as
every pull request, and `publish` ships the files those jobs tested, without
a rebuild:

- the demo image as `ghcr.io/mingulov/haskoki-demo:vX.Y.Z.W`, then `:latest` and `:vX.Y`
  (only a release moves a tag):
  one manifest list for amd64 and arm64, made from the two tested images,
  which are pushed as `:vX.Y.Z.W-amd64` and `:vX.Y.Z.W-arm64`;
- a GitHub release with the native bundles
  (`haskoki-X.Y.Z.W-linux-x86_64.tar.gz` and `-linux-aarch64.tar.gz`), the
  source package (`haskoki-X.Y.Z.W.tar.gz`) and `SHA256SUMS`;
- a GitHub build attestation for each archive and for the manifest list.

`mode=build` (the default) does everything except `publish`.

## When a release run fails

The GitHub release is created last. If `publish` fails before that, use
**Re-run failed jobs**: it pushes the same tested images and files again. Once
the release exists, a problem needs a new version; published versions are
never replaced.

## Verify a download

```sh
sha256sum -c SHA256SUMS
gh attestation verify haskoki-X.Y.Z.W-linux-x86_64.tar.gz -R mingulov/haskoki
gh attestation verify oci://ghcr.io/mingulov/haskoki-demo:vX.Y.Z.W -R mingulov/haskoki
```

The attestation says which commit and workflow run built the file. It says
nothing about security: Haskoki is a demo and test token.

## Try an unreleased image

Download the `demo-image-amd64` or `demo-image-arm64` artifact of a CI run, unpack it, then:

```sh
gunzip -c demo-image.tar.gz | docker load
docker run --rm --network none haskoki-demo:candidate
```
