# Interpreting external checks

Haskoki is tested through its model, native C consumers, and external
PKCS#11 clients. Each covers a different boundary. The
[evidence levels](trust-ladder.md) explain that distinction; the
[release results](release-results.md) contain the measured counters.

## A successful job can still contain findings

The [CI checker wrapper](../scripts/ci-pkcs11-lane.sh) first requires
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
[Try Haskoki](try-it.md#check-the-token). For a native reproduction, first
install the bundle in the [developer environment](toolchain.md). Install
the checker using the **Checkout framework** and `uv sync` steps in
[CI](../.github/workflows/ci.yml), whose default framework ref is `3d75c264569f195e2b90417dd8b792ffdac012a3`.
Then run from the repository root with that environment:

```sh
# Adjust the path to your extracted bundle.
export PKCS11_CHECK='uv run --project pkcs11-check pkcs11-check'
scripts/ci-pkcs11-lane.sh fast "$PWD/haskoki-<version>" fast-results.json

# Optional larger-vector run; fetching needs network access and disk space.
mkdir -p vectors
uv run --project pkcs11-check pkcs11-check fetch-data all --data-dir "$PWD/vectors"
PKCS11_CHECK_DATA_DIR="$PWD/vectors" \
  scripts/ci-pkcs11-lane.sh kat "$PWD/haskoki-<version>" kat-results.json
```

Use a directory owned by this vector download: fetching replaces its
per-source subdirectories. Check the corpus and collected counts so missing
data does not turn the run into mostly skips. CI's fast/vector framework
default and the image checker both resolve to `3d75c264` (checker 0.3.2).
Demo full uses the CI fast marker verbatim, so those two counters are
comparable; smoke adds a category match filter and the vector lane uses
its own selection over fetched data — compare counters within each mode.

## Current demo findings

The frozen full profile has 25 findings shared by direct and proxy modes (0.3.1 re-freeze with the DES-parity provider fix: 44 carried from the 0.3.0 set plus 51 new parity ids, minus all 71 parity ids fixed — provider fix verified by re-run; the 0.3.0 history — 4 ECDSA subgroup-width ids fixed in 0.6.0.0, rows retired; the 21 v0.5 ids all passing at 0.3.0 — stays retired; P-04 rsa-pkcs-cipher re-freeze: serving CKM_RSA_PKCS encrypt exposes test_encrypt_with_sign_key, a checker-side absent-means-false usage-default assumption vs the reviewed generation-time default-true semantics, ledgered as checker-fix):

| Family | Count | Interpretation |
| --- | ---: | --- |
| DES parity on derive | 0 (was 20 byte-concat + 48 digest-KD + 3 sha1-param, fixed) | Provider fixed in 0.6.0.0: derived DES/DES2/DES3/CDMF key bytes take FIPS 46-3 odd-parity adjustment at finish on every derive mechanism. 22 DES2 ids now xfail on the checker's own marker (downstream ECB KAT init refuses: DES2 cipher rows unserved, separate gap) |
| Attribute value encodings | 8 | Provider limitation: reads return DER/textual forms instead of raw bytes (R-08 DER row) |
| Public CKA_VALUE exposure | 4 | Provider over-exposure: EC/Edwards public keys expose CKA_VALUE though their tables define none; removal needs a consumer-impact review |
| Sealed-component reads | 8 | Provider gap, probably DER-family: unsealed import reads report impossible lengths (size/bytes mismatch) |
| ECDSA subgroup width | 0 (was 4, retired) | Provider fixed in 0.6.0.0: the checker was right (SEC 2 orders are 161/225-bit, nLen is order width); sign halves are order bytes now (42/58), scalars order-bounded |
| BLAKE2 generic-secret KAT | 4 | Provider-side, import path: 85 sibling BLAKE2 tests pass, so the primitive is sound; only generic-secret-keyed message KATs mismatch |
| Keygen usage defaults | 1 | Checker-side assumption: the checker generates a sign-only pair (absent CKA_ENCRYPT) and expects encrypt refused; Haskoki defaults absent operation flags TRUE on the generation path (reviewed SoftHSM/NSS-compatible semantics); explicit FALSE refuses |

The AES-GCM and AES-GMAC message flags were withdrawn because those routes
have no normative message-parameter shape. HOTP also advertises no message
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

[message_routed.c](../tests/c/message_routed.c) exercises all twenty message
entries through 3.0, 3.1, and 3.2 tables, with AES-CBC and HMAC bytes,
output canaries, staged retries, and lifecycle/error cases. Mechanism
parameters and advertised flags remain separate from function reachability.

### Public async operations

[async_routed.c](../tests/c/async_routed.c) submits a real pending Digest
on an explicit async session through the 3.2 table, checks completed SHA-256
bytes, revokes old output storage, and exercises SQLite restart/rejoin.
Ordinary sessions and query/short-buffer recalls stay synchronous. This
is Digest-only public async coverage, not async Sign or key generation.
See the [output contract](operations-notes.md#public-32-async-routing).
A failed durable delivery mark cannot undo delivered bytes, so the
successful-store restart case does not prove crash-safe exactly-once delivery.

### Notifications

[notifications_routed.c](../tests/c/notifications_routed.c) exercises actual
slot indications, waits, finalization, removal, and Digest surrender
callbacks. Presence changes coalesce into pending slot flags; queries do not
consume them. Callback reentry has strict restrictions. The
[runtime reference](operations-notes.md#session-notification-callbacks-and-reentry)
describes ownership and the callback contract.

### Certificates

[consumer_certificates.c](../tests/c/consumer_certificates.c) exercises
creation, attributes, lifecycle, persistence, and identity linkage.
Certificate metadata remains caller-supplied opaque bytes; there is no DER
coherence or chain-validation claim. See the [certificate policy](certificate-objects.md).

## Direct and proxy scope

The demo pins `pkcs11-proxy-ng` v0.3.1. Its qualified subset supports the
backend's 3.1 table and ordinary certificate lifecycle calls. The
[parity driver](../scripts/test-proxy-parity.sh) keeps these direct-only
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
