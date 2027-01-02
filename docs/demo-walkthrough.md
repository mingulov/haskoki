# Native clients and operator reference

For the Docker demo and hands-on signing, start with [Try Haskoki](try-it.md).
This page covers loading the native module, configuration, and developer
checks. [docs/dev/trust-ladder.md](dev/trust-ladder.md) explains their evidence levels.

## Install the native bundle

Download the native archive and `SHA256SUMS` from
[GitHub Releases](https://github.com/mingulov/haskoki/releases). Check its
checksum against the downloaded file. There is one for x86-64 and, from
0.8.0.0 on, one for ARM (`linux-aarch64`). It runs on Linux with
glibc 2.34 or newer (RHEL 9, Ubuntu 22.04, Debian 12 and later; see
[host requirements](../SUPPORTED-HOSTS.md)) and needs no other package.
Extract the whole bundle so the module can find its runtime libraries.

```sh
HASKOKI_VERSION=0.10.0.0
tar -xzf "haskoki-$HASKOKI_VERSION-linux-x86_64.tar.gz"
HASKOKI_BUNDLE="$PWD/haskoki-$HASKOKI_VERSION"
"$HASKOKI_BUNDLE/bin/haskoki-ctl" --version
export HASKOKI_MODULE="$HASKOKI_BUNDLE/lib/libhaskoki.so"
```

Create a configuration for a disposable persistent token. Replace this
store with a new path to start over.

```sh
cat > backend.toml <<EOF
schema_version = 1
[storage]
kind = "sqlite"
path = "$PWD/token.sqlite"
[trace]
enabled = false
EOF
export HASKOKI_CONFIG="$PWD/backend.toml"
"$HASKOKI_BUNDLE/bin/haskoki-ctl" config check --config "$HASKOKI_CONFIG"
"$HASKOKI_BUNDLE/bin/haskoki-ctl" capabilities --config "$HASKOKI_CONFIG"

# Requires OpenSC installed on the host.
pkcs11-tool --module "$HASKOKI_MODULE" --list-slots
```

Use `$HASKOKI_MODULE` as your application's PKCS#11 library and pass
`HASKOKI_CONFIG` to the process loading it. Direct loading brings the GHC
runtime into that process; the [remoting examples](try-it.md#try-another-process)
show two ways to move it to another process.

### Upgrading a v0.4 token store

A store written by v0.4 or earlier needs one migration to schema 3 before
v0.5 or later serves it. The `store check` and `store migrate` commands below
are in the bundle installed above (the v0.4.0.0 bundle has `store inspect`
and `store reset` only). Rehearse on a copy first (see
Upgrade, backup and recovery in
[operations-notes.md](operations-notes.md#upgrade-backup-and-recovery)):

```sh
mkdir -p /tmp/rehearsal /tmp/rehearsal/backups
cp "$PWD/token.sqlite" /tmp/rehearsal/token.sqlite
sed "s#^path = .*#path = \"/tmp/rehearsal/token.sqlite\"#" "$PWD/backend.toml" > /tmp/rehearsal/backend.toml
"$HASKOKI_BUNDLE/bin/haskoki-ctl" store check --path /tmp/rehearsal/token.sqlite --config /tmp/rehearsal/backend.toml
"$HASKOKI_BUNDLE/bin/haskoki-ctl" store migrate --path /tmp/rehearsal/token.sqlite \
  --config /tmp/rehearsal/backend.toml --backup-dir /tmp/rehearsal/backups
"$HASKOKI_BUNDLE/bin/haskoki-ctl" store check --path /tmp/rehearsal/token.sqlite --config /tmp/rehearsal/backend.toml
```

## Token provisioning and state

The default token is slot 0, label `haskoki-demo`, with public fixture PINs:
user `1234`, security officer `5678`; these are the initial credentials the
token serves until they are changed in-band. With a SQLite store they are
stored with the token when it is created, so a later edit of the configured
PINs does not change an existing token. The label is stored in the same way.
`C_InitToken` reinitializes a
token (no sessions may be open: the label becomes the caller label, the
caller PIN must match the existing SO PIN to authorize the reset, every
object and pending detached job on the token is destroyed, and the user
PIN becomes uninitialized), the SO then sets the user PIN
with `C_InitPIN` from a read/write SO session, and `C_SetPIN` changes the
session role's own PIN (a read/write SO session changes the SO PIN; any
other read/write session — public, user, or context — changes the user
PIN, with the old PIN as the authentication, so no login is required;
read-only sessions refuse). New PINs keep the 4..32 policy; a refused call
changes nothing. Changed PINs persist across restarts; so does a new
label. `tokens.labels` counts only when a token is made; if the two differ,
`haskoki-ctl config check` says which label the token has.
Wrong guesses commit per-role retries before the return code is observed,
until `CKR_PIN_LOCKED`; a restart keeps the counters, and the third strike
locks durably. A correct login resets retries before lockout and commits
the reset, but does not unlock a locked role; a wrong old PIN in `C_SetPIN`
consumes one attempt exactly like a login strike. A user login against an
uninitialized user PIN refuses with `CKR_USER_PIN_NOT_INITIALIZED` without
consuming an attempt.

Memory storage starts fresh in each process. SQLite reloads token objects
and attempt/lockout state; session objects are transient, and a reopened
session is always public: the login itself is never restored, so a second
process observes the same lockout through its own `C_Login` return codes
but never inherits an authenticated session. Both store types use
unencrypted key material. The store database is
created mode 0600; a trace file takes the umask default. Several
processes can use one SQLite store at the same time. Stop clients
before removing or replacing a store.

Recovery: a locked-out user recovers through the SO — an SO login plus
`C_InitPIN` sets a fresh user PIN, clears the lock, and resets the counter.
A retry write that cannot land fails the call with `CKR_GENERAL_ERROR`
instead of answering as if it had counted. An uncertain commit reloads and
reconciles instead of replaying the operation: a landed write reloads inline
and serves on, while an unlanded one stays unserved until close and reopen.
`MultiSessionSpec` (`caseLoginLockoutDurable`, `caseLoginFailClosed`,
`caseLoginUnknownLanded`, plus the `caseSetPinDurable`,
`caseInitPinRecovery`, `caseInitTokenResets`, and
`caseSetPinRefusedPreserves` provisioning cases), `CommitSpec` (the
`auth-only` and `credential` cases), and `tests/c/consumer_provisioning.c`
hold the checks behind these behaviors.

A `[tokens]` catalog can configure up to 16 tokens. Slot IDs are their array
indices. Labels must be unique, labels and PIN arrays must have
equal lengths, and the configured slot limit must fit the catalog:

```toml
[tokens]
labels = ["haskoki-demo", "haskoki-ops", "haskoki-audit"]
so_pins = ["5678", "6789", "7890"]
user_pins = ["1234", "2345", "3456"]
```

Objects and login state are scoped to their token. SQLite restart seats
tokens as present with clear pending slot flags; removal/reinsertion does
not reset their durable data. See the [configuration reference](configuration.md)
and [runtime limits](operations-notes.md).

## Change a loaded token

Failing and slow calls, a pulled token and more come from a small file that
the loaded module looks at, see [live control](live-control.md).

## Native behavior checks

Contributors use the [developer environment](dev/toolchain.md); GitHub runs the
build and qualification jobs. From a prepared source checkout:

```sh
scripts/test-consumers.sh
scripts/test-proxy-parity.sh
scripts/test-control-events.sh
python3 scripts/publish-coverage.py --check
```

| Consumer | Coverage |
| --- | --- |
| [consumer_discovery.c](../tests/c/consumer_discovery.c) | Function tables, slots, tokens, sessions, and mechanism records |
| [consumer_roundtrip.c](../tests/c/consumer_roundtrip.c) | Real crypto, authentication, objects, wrapping, derivation, and refusals |
| [consumer_multitoken.c](../tests/c/consumer_multitoken.c) | Token-scoped authentication and object isolation |
| [consumer_streaming.c](../tests/c/consumer_streaming.c) | Multipart digest bytes, larger inputs, and close-mid-stream cleanup |
| [message_routed.c](../tests/c/message_routed.c) | Actual 3.x message entries, bytes, canaries, retries, and lifecycle |
| [async_routed.c](../tests/c/async_routed.c) | Public 3.2 Digest submission, completion, output revocation, and SQLite recovery |
| [notifications_routed.c](../tests/c/notifications_routed.c) | Slot indications, waits, removal, finalization, and surrender callbacks |
| [consumer_certificates.c](../tests/c/consumer_certificates.c) | Certificate attributes, lifecycle, persistence, and ID linkage |

Parity covers matching forwarded calls only. Message, public async, rich
notifications, and certificate visibility/restart have explicit transport
exclusions in the driver. The p11-kit demo checks basic operations separately;
it is not the full parity matrix.

## Coverage and buffering

The [inventory](coverage.md) has 465 mechanisms: 329 behavior-tested,
99 unsupported with reasons, 2 not applicable, and 35 planned. The native
surface serves the 329 `support.real == "tested"` rows and, by default, 6 of the
[3.3 draft](clients.md#experimental-mechanisms-proposed-for-pkcs-11-v33); a listed mechanism
does not mean every parameter shape has been exercised through C.

Classic multipart digest streams through backend contexts. Resource cleanup
runs through the three `publishCommit` funnels and the `Runtime`/`Async`
drains, including close-mid-stream and rejected allocations.

`C_GetOperationState` and `C_SetOperationState` save and resume one active
operation per session
([consumer_streaming](../tests/c/consumer_streaming.c)). The state holds no
key bytes, so keyed operations need their key handle again, and their
state restores only until `C_Finalize`; another process or instance answers
`CKR_KEY_CHANGED`. A digest state restores anywhere. A live digest is
saved through the backend's serialized hash state, which exists for SHA-2 and
SHA-3 only. `CKR_STATE_UNSAVEABLE` answers other live digests and a digest that
absorbed a key through `C_DigestKey`. A session with two independent operations
active, such as a digest and an encryption, cannot be saved and also answers
`CKR_STATE_UNSAVEABLE`.

Sign/verify remain **STAY BUFFERED**: `sign`/`verify` take the full message,
as do `macSign`/`macVerify` in [Backend.hs](../src/Haskoki/Engine/Backend.hs).
The 16 MiB bound also applies to one-shot input, message inner buffering,
and fully buffered cipher modes. CBC and ECB updates give out the full blocks
and keep the rest. CTR, CFB, OFB and ChaCha20 updates give out as many bytes as
they get, and their final call gives none. AEAD, asymmetric, CTS, key-wrap, XTS,
and RC4 accumulate input until the final call.
The proxy imposes its own separate request limit.

## Optional parts that are not served

- AES-GCM and AES-CCM in `C_WrapKey` and `C_UnwrapKey`; the calls with
  `Authenticated` in the name have them.
- IKE derives: no AES-XCBC or AES-CMAC as the PRF.
- SP800-108 KDFs: no key handle in the PRF input; counters and lengths are 8,
  16, 24 or 32 bits wide.
- `CKM_CHACHA20_POLY1305`: a 96-bit nonce only, no 64-bit or 192-bit one.
- `C_EncapsulateKey` with RSA and ECDH mechanisms; ML-KEM has it.
- EdDSA with a context or prehash for a key whose `CKA_EC_PARAMS` is the OID, and
  Ed25519ctx with an empty context, which OpenSSL refuses.
- EC keys with a compressed point (`CKR_TEMPLATE_INCONSISTENT`); the mechanisms have no
  `CKF_EC_COMPRESS`. ECDH takes a compressed point of the other side.
- RSA private keys with more than two primes: PKCS#11 has attributes for two, so
  `C_UnwrapKey` answers `CKR_WRAPPED_KEY_INVALID`.
- `C_UnwrapKey` of an ML-DSA or ML-KEM key that holds only the seed
  (`CKR_WRAPPED_KEY_INVALID`). The expanded key alone or both forms work, and
  `C_CreateObject` takes a seed alone.
- ML-KEM into an AES-128 key (`CKR_TEMPLATE_INCONSISTENT`).
- PBKDF2 with more than 16,777,216 iterations.
- `CKA_CHECK_VALUE` is answered for secret keys and certificates only. A block
  cipher key encrypts a block of zeros; for every other secret key it is the start
  of the SHA-1 hash of the value.

## Random and seed semantics

`C_GenerateRandom` and `C_SeedRandom` are served through all four tables.
Seeds cap at 1048576 bytes (`seedRandomMaxBytes`); empty seeds are accepted.
The synthetic `seedRandom` replaces the stream origin and resets its
counter; `caseSeedRandomReplay` in
[SyntheticSpec](../tests/engine/SyntheticSpec.hs) checks replay.
C-table determinism is **NOT asserted**, because native serving uses OpenSSL.

OpenSSL mixes caller bytes via `RAND_add`, with no entropy credit;
`HSK_OSSL4_SEED_ENTROPY_ESTIMATE` in [ossl4_ctx.c](../cbits/ossl4_ctx.c)
pins that estimate. The mix lands on the default-context DRBG while `randomBytes` reads draw from the private libctx DRBG, so no read-observable effect is asserted.
OpenSSL bytes and labeled synthetic test bytes have a structural agreement
contract, not byte equality.

## Full checker comparison

`compare` runs the full checker profile in both modes. It intentionally
exits 1 for documented findings. The shipped classifier knows the expected
differences and findings: it exits 0 when nothing else shows up, and lists
the known ones that are gone.
From your host terminal, with the image selected in [Try Haskoki](try-it.md#choose-the-image):

```sh
mkdir -p out
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$PWD/out:/out" "$HASKOKI_IMAGE" compare
# Use the compare directory printed by the command.
HASKOKI_COMPARE_DIR=/out/compare-XXXXXXXX
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$PWD/out:/out" --entrypoint /bin/sh "$HASKOKI_IMAGE" \
  /opt/haskoki/examples/release/compare-classify/compare-classify \
  "$HASKOKI_COMPARE_DIR"
```

Read [release results](release-results.md) for counts, finding families, and
expected duration before running this longer check.
