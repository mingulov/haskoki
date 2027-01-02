# Demo results

## Current result

With Haskoki 0.10.0.0 and `pkcs11-check` 0.5.1, the smoke selection reports no finding and the
full one reports one, directly and through the proxy: the checker expects
[another class](dev/pkcs11-check-upstream-issues.md) for a generated HOTP key than the standard
gives it. CI repeats this on every pull request and additionally runs the Wycheproof, ACVP and
CCTV vectors.

About half of the collected cases are skipped, mostly because they need a
mechanism that Haskoki does not serve, and several hundred are expected
failures. The counts do not measure conformance.

`compare` lists the tests whose result changes behind the proxy. The
[known differences and their reasons](../examples/release/compare-classify/frozen-subset.tsv)
come from the proxy, not from the token; [the demo driver](../scripts/test-demo-image.sh)
fails on any other line. [Qualification notes](dev/pkcs11-oracle-triage.md) explain
inputs and attribution. The counters of 0.6.0.0 are kept in the
[JSON summary](release-results/summary.json).

## Client journeys

OpenSC `pkcs11-tool`, GnuTLS, Java (SunPKCS11) and OpenSSL pass **61 of
61** legs against the installed 0.6.0.0 bundle and **28 of 28** in the
candidate demo image, recorded in
[client-journeys.json](release-results/client-journeys.json). Both runs
were replayed locally from the November 25 CI artifacts
(`release-bundle` artifact 15031955815, re-tared to the harness layout
with identical inner bytes; `demo-image-tested` artifact 15037407080,
image `0074ddc8…f54dd`) with the legs.json-pinned clients in
`ubuntu:26.04`, following the qualification recipe; both carry module
`68d81bb6…f975` and pass the driver's own `--check`.

## Run and interpret the checks

[Try Haskoki](try-it.md) gives the image setup and commands. The image pins
`pkcs11-check` 0.5.1 and `pkcs11-proxy-ng` v0.4.0. Smoke/full select offline
cases, excluding vector corpora, stress, fuzz, and slow tests. Timeouts are
180 seconds per direct case and 360 per proxy case. `doctor` must pass first.

- The short demo expects `demo-ok: 8/8 verifications hold` and exit 0.
- Smoke expects zero findings and exit 0 in either mode.
- Full expects this one finding and exit 1. Raw `compare` exits 1 because of it and
  of the known proxy differences.
- The comparison classifier exits 0 when it sees only known lines.
- Setup or argument trouble exits 2 from the image entrypoint.

Mounted output contains the raw checker counters, per-case outcomes, logs,
and command reports. Keep those files together when investigating a failure.
For scale, earlier measurements took roughly 17 minutes direct/full,
20 minutes proxy/full, and 47 minutes for comparison; durations depend on
the machine. Run one checker command at a time in each container.

The [GitHub workflow](dev/publishing.md) builds one candidate image and tests
its commands and the full comparison on it.
Its framework jobs share the checker's pin but select
differently: demo full uses the CI fast marker verbatim, smoke adds
a category match filter, and the vector lane uses its own selection
over fetched data. Keep their counters separate from this table.

## Vector-data runs

The image includes everything needed for its normal demo and offline
profiles. Larger vector collections are optional and require network access
to download. Use a directory dedicated to these downloads: the fetcher
replaces each per-source subdirectory.

```sh
# HASKOKI_IMAGE is selected in Try Haskoki.
mkdir -p vectors
docker run --rm --user "$(id -u):$(id -g)" \
  --entrypoint /opt/p11c/bin/pkcs11-check \
  -v "$PWD/vectors:/data" "$HASKOKI_IMAGE" fetch-data all --data-dir /data
```

Allow about 1 GB for the previously measured collection; its size may change.
Check the fetch verdict and `versions.json`. The image entrypoint exposes
only smoke/full profiles; vector tests use the checker directly or the
native [fast/KAT recipe](dev/pkcs11-oracle-triage.md#reproduce-a-checker-run).
GitHub's KAT job downloads and runs its selected corpora.

For a direct checker invocation, mount the data read-only and set
`PKCS11_CHECK_DATA_DIR=/data`; `test` has no `--data-dir` option. Require the
selected corpus, its expected pin and files, and meaningful collection.
An earlier CCTV measurement collected 1,365 cases with data but only four
without it; both exited 0. An exit code alone cannot establish vector coverage.

Earlier measured counters are retained in the summary's `historical_snapshot`
with their older
27-finding and 11,003-collected figures, plus the October 8 baseline lanes.
The [vector snapshot](release-results/environment.json)
records the dated corpus pins and download sizes. The November 25 KAT run
(checker 0.3.1, same CI run as the baseline above) fetched and ran four
corpora: wycheproof `65ca494727a5`, cctv `b88c4b206254`, acvp
`975de31eb83d`, and x509-limbo `519f4bcf6a31`.
