# Interpreting external checks

Haskoki is tested through its model, native C consumers, and external
PKCS#11 clients. Each covers a different boundary. The
[evidence levels](trust-ladder.md) explain that distinction; the
[release results](../release-results.md) contain the measured counters.

## A successful job can still contain findings

The [CI checker wrapper](../../scripts/ci-pkcs11-lane.sh) first requires
`doctor` to load the module. It then accepts a checker exit of 0 or 1:
1 means the run completed with findings. Setup/usage errors fail the job.
Read `results.json` and the per-case report instead of treating its success
badge as a clean result.

A listed mechanism, non-null function pointer, collected test, skipped
case, or source-defined stress test is not evidence of successful execution.
Compare the actual input, return code, and output before assigning a finding
in [the upstream register](pkcs11-check-upstream-issues.md).

## Reproduce a checker run

The easiest route is the image's `check` command in
[Try Haskoki](../try-it.md#check-the-token). For a native reproduction, first
install the bundle in the [developer environment](toolchain.md), with `uv`
on the path. Then run from the repository root:

```sh
# The checker comes from PyPI at the version in
# spec/pkcs11-check/VERSION; no checkout is needed. Adjust the
# path to your extracted bundle.
scripts/ci-pkcs11-lane.sh fast "$PWD/haskoki-<version>" fast-results.json

# Optional larger-vector run. It downloads the vectors into an empty
# directory, which needs network access and disk space.
mkdir -p vectors
PKCS11_CHECK_DATA_DIR="$PWD/vectors" \
  scripts/ci-pkcs11-lane.sh kat "$PWD/haskoki-<version>" kat-results.json
```

Use a directory owned by this vector download: fetching replaces its
per-source subdirectories. Check the corpus and collected counts so missing
data does not turn the run into mostly skips. The image contains the same
checker version. The lane runs 3 checker workers by default, each with its
own directory, token and config; `PKCS11_CHECK_WORKERS=1` restores the
sequential single-token run.
Demo full uses the CI fast marker verbatim, so those two counters are
comparable; smoke adds a category match filter and the vector lane uses
its own selection over fetched data — compare counters within each mode.

## Current demo findings

The full profile has no findings with checker 0.5.1, direct or through the
proxy. Releases before 0.7.1.0 had 24: twenty key values that were read back as
DER instead of the raw value, and four BLAKE2b cases where the checker itself was
wrong.

AES-GCM, AES-CCM and ChaCha20-Poly1305 have both message flags since 0.9.0.0,
with the native message structures. The AES-GMAC message flags were withdrawn
because the standard has no message parameters for it. HOTP also advertises no message
flags (no per-message parameter shape is defined; message init refuses
`CKR_MECHANISM_INVALID`, and classic init takes the standard `CK_OTP_PARAMS`
with its `CK_OTP_COUNTER` entry required because Haskoki keeps no token
counter). The four message-init lines left the finding set differently per
mechanism. AES-GMAC's ten message test ids were not collected in the re-freeze
run; why the checker does not collect them is not established here. HOTP's message tests are still
collected and are now expected failures in both lanes, because HOTP has no
message routes and message init refuses `CKR_MECHANISM_INVALID`. Basic classic-shaped message tests do not establish
general v3 message conformance. CBC/recover recipe findings from earlier
runs are not current baseline findings.

## Native behavior beyond checker availability tests

### Message operations

[message_routed.c](../../tests/c/message_routed.c) exercises all twenty message
entries through 3.0, 3.1, and 3.2 tables, with AES-CBC and HMAC bytes,
output canaries, staged retries, and lifecycle/error cases. Mechanism
parameters and advertised flags remain separate from function reachability.

### Public async operations

[async_routed.c](../../tests/c/async_routed.c) submits real pending Digest
and Sign jobs on explicit async sessions through the 3.2 table, checks
completed SHA-256 bytes and HMAC signatures, revokes old output storage,
and exercises SQLite restart/rejoin.
Ordinary sessions and query/short-buffer recalls stay synchronous. This
is Digest and Sign public async coverage, not key generation.
See the [output contract](../operations-notes.md#public-32-async-routing).
A failed durable delivery mark cannot undo delivered bytes, so the
successful-store restart case does not prove crash-safe exactly-once delivery.

### Notifications

[notifications_routed.c](../../tests/c/notifications_routed.c) exercises actual
slot indications, waits, finalization, removal, and Digest surrender
callbacks. Presence changes coalesce into pending slot flags; queries do not
consume them. Callback reentry has strict restrictions. The
[runtime reference](../operations-notes.md#session-notification-callbacks-and-reentry)
describes ownership and the callback contract.

### Certificates

[consumer_certificates.c](../../tests/c/consumer_certificates.c) exercises
creation, attributes, lifecycle, persistence, and identity linkage.
Certificate metadata remains caller-supplied opaque bytes; there is no DER
coherence or chain-validation claim. See the [certificate policy](../certificate-objects.md).

## Direct and proxy scope

The demo pins `pkcs11-proxy-ng` v0.3.1. Its qualified subset supports the
backend's 3.1 table and ordinary certificate lifecycle calls. The
[parity driver](../../scripts/test-proxy-parity.sh) keeps these direct-only
boundaries:

- Message operations: [issue 23](https://github.com/mingulov/pkcs11-proxy-ng/issues/23).
- Public async output ownership and detach/join: [issue 24](https://github.com/mingulov/pkcs11-proxy-ng/issues/24).
- Rich waits/callback/control semantics: [issue 25](https://github.com/mingulov/pkcs11-proxy-ng/issues/25).

The certificate visibility and restart legs run proxied. Two restart
assertions check the proxy's own behavior instead of the provider's
(nearest upstream reference:
[issue 27](https://github.com/mingulov/pkcs11-proxy-ng/issues/27)); see
[proxy exclusions](proxy-exclusions.md#proxy-owned-divergences-inside-gated-consumers).

Larger direct-only probes also exceed the proxy's request limit. These
exclusions and the checker's frozen comparison differences are different
sets; neither should be counted as successful forwarded coverage.
