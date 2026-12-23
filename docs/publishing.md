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
([release-check.sh](../scripts/release-check.sh)). It runs the same jobs as
every pull request, and `publish` ships the files those jobs tested, without
a rebuild:

- the demo image as `ghcr.io/mingulov/haskoki-demo:vX.Y.Z.W`, then `:latest`;
- a GitHub release with the native bundle
  (`haskoki-X.Y.Z.W-linux-x86_64.tar.gz`), the source package
  (`haskoki-X.Y.Z.W.tar.gz`) and `SHA256SUMS`;
- a GitHub build attestation for each archive and for the image.

`mode=build` (the default) does everything except `publish`.

## When a release run fails

If `publish` fails before the last step there is no release yet: use
**Re-run failed jobs**. It pushes the same tested image and files again. When
the release exists, fix the problem and publish a new version; published
versions are never replaced.

## Verify a download

```sh
sha256sum -c SHA256SUMS
gh attestation verify haskoki-X.Y.Z.W-linux-x86_64.tar.gz -R mingulov/haskoki
gh attestation verify oci://ghcr.io/mingulov/haskoki-demo:vX.Y.Z.W -R mingulov/haskoki
```

The attestation says which commit and workflow run built the file. It says
nothing about security: Haskoki is a demo and test token.

## Try an unreleased image

Download the `demo-image` artifact of a CI run, unpack it, then:

```sh
gunzip -c demo-image.tar.gz | docker load
docker run --rm --network none haskoki-demo:candidate
```
