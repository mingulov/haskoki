# Changelog

## [0.10.0.0] - unreleased

Answers every open report about 0.9. Detail in
[docs/release-notes-0.10.0.0.md](docs/release-notes-0.10.0.0.md).

### Added

- Control file: `async_pending_polls`, `gen_rsa_sizes`, `gen_ec_curves`; the trace names the
  slot and the rule that was used.
- `HASKOKI_CALLS` counts every call, `HASKOKI_CALL_LOG` writes each one down.
- OTP keys: the class `CKO_OTP_KEY` for HOTP, with a counter that the token keeps.
- ECDH with the SP 800-56A and BLAKE2b functions, X9.42 DH with its two, HKDF with a salt key
  and SHA-3, IKE rekey and seed key, the original ChaCha20, AES-GCM IVs of any length,
  OAEP with SHA-512/224 and SHA-512/256, SP 800-108 with triple DES CMAC.
- `C_Sign` as an async job; saved digest jobs on every token of a SQLite store.
- `token new --seed-token`, `seed-labels` of the GitHub action, the example `cert-select`.
- `experimental_mechanisms`: KMAC, two IKEv2 derivations, the external mu producer, the SSH
  KDF and mechanism objects, as proposed for PKCS#11 3.3. On by default.

### Changed

- HKDF takes only generic secret and HKDF keys, of any length.
- Templates: `CKA_KEY_TYPE` is needed for every key, `CKA_VALUE`, `CKA_MODULUS` and other
  parts of its value are refused when a key is generated or unwrapped, and attributes for the use of a key only belong to keys.
- ML-DSA, SLH-DSA and ML-KEM pairs need `CKA_PARAMETER_SET`; broken ML-DSA and ML-KEM private
  keys are refused when they come in.
- HOTP signatures are a `CK_OTP_SIGNATURE_INFO`.
- The USDT probes fire only with `usdt = true` in the configuration. They are in every build.
- The IV counters of AEAD messages belong to the key and stay over a restart.
- Several return values, see the notes.
- Less memory and time for large inputs, full stores and calls with many parts.

### Fixed

- A wrong call does not end the program: a false address answers `CKR_ARGUMENTS_BAD`.
- Ctrl-C in programs that load the module.
- HKDF with a salt over 64 KiB is not refused any more.
- `C_AsyncGetID` after 256 saved jobs, canceled async jobs, message calls without a
  parameter, and more.

### Removed

- The private functions `haskoki_crypto_*`, `haskoki_async_*`, `haskoki_initialize`,
  `haskoki_finalize` and `haskoki_get_slot_list`.

## [0.9.0.0] - 2026-12-25

The last release with new features for a long time. Detail in
[docs/release-notes-0.9.0.0.md](docs/release-notes-0.9.0.0.md).

### Added

- Control file: more kinds of errors, wrong answers, a list of mechanisms, one token of
  several; three files with the limits of real devices.
- One line that says why the token does not open; default places for the configuration;
  blank tokens; a setup action for GitHub workflows; the image runs any program.
- AEAD messages, authenticated key wrap, X9.63 KDF, key templates, profile objects,
  `CKA_PUBLIC_KEY_INFO`, `CKM_ML_DSA_EXTERNAL_MU`.

### Changed

- OpenSSL 4.1.1, SQLite 3.55.0, GHC 9.14.2.
- Relative paths count from the configuration file. A setting written twice is an error.
- `C_WrapKeyAuthenticated` uses the form of the standard; keys wrapped by 0.8 cannot be
  unwrapped.
- New names in the JSON output and the trace.

### Removed

- `haskoki-ctl doctor`, `store inspect`, `store reset`, `scenario run`; `HASKOKI_Control`;
  settings without effect; ten key generators that no mechanism could use.

## [0.8.2.0] - 2026-12-24

More bug fixes. Detail in
[docs/release-notes-0.8.2.0.md](docs/release-notes-0.8.2.0.md).

### Changed

- `CKM_AES_CBC` wraps keys with zeros up to a full block, as the standard says. Unwrap
  what older versions wrapped with `CKM_AES_CBC_PAD`.
- `CKM_AES_CBC` unwrap needs `CKA_VALUE_LEN` where the key type has more than one length
  that fits (AES-192 and AES-256, generic secret, HMAC); without it the answer is
  `CKR_TEMPLATE_INCOMPLETE`.
- Seven refusals answer the code of the standard. An unknown key type and parts of a key
  pair on a secret key are refused.

### Fixed

- No more crash in programs that link SQLite themselves, such as Node.js of Ubuntu.
- `CKM_AES_CBC_PAD` and five other CBC_PAD mechanisms wrap and unwrap keys, so NSS can
  load a .p12 file. `CKA_SUBJECT` of keys can be changed.
- AES key wrap and Diffie-Hellman key pairs from Java, AES-GCM from PyKCS11 and GnuTLS.
- Unwrapped secret keys answer `CKA_VALUE_LEN`; certificates and data objects answer the
  attributes that have a default.
- `C_InitToken` with a new label no longer makes `C_Initialize` fail for every program.
  Slot 0 takes a new label too.
- Closed sessions and destroyed objects leave nothing behind in long-running programs.
- `haskoki-ctl` no longer fails on a label that the locale cannot print.

## [0.8.1.0] - 2026-12-24

Bug fixes. Detail in
[docs/release-notes-0.8.1.0.md](docs/release-notes-0.8.1.0.md).

### Fixed

- `CKM_AES_KEY_WRAP` wraps and unwraps keys of any length from 9 bytes, private keys
  included (#87).
- TLS 1.2 through NSS with the key in the token: the TLS key and MAC derivations take
  a template with the length of the keys, and the plain HMAC mechanisms the length of
  the MAC as a parameter.
- An error from a `fail` rule of the control file ends the operation, so the client
  can start again.
- Private and secret keys answer `CKA_WRAP_WITH_TRUSTED` (always false).
- The ARM image is compressed again, a much smaller download.

## [0.8.0.0] - 2026-12-24

A token for your own tests. Detail in
[docs/release-notes-0.8.0.0.md](docs/release-notes-0.8.0.0.md).

### Added

- Bundles for x86-64 and aarch64 from glibc 2.34 on, and a demo image for both.
- Live control of a loaded token: failing and slow calls, lost sessions, a pulled
  or write-protected token, limits, PIN states (`haskoki-ctl live`).
- `haskoki-ctl token new`, `token show` and `token reset`.
- Several processes on one SQLite store.
- `C_VerifySignature*`, `C_LoginUser`, `C_GetSessionValidationFlags`.
- EdDSA with context and prehash, Edwards curves by name, HKDF extract alone,
  the segment length and optional counter of SP 800-108.
- `pin_tries`; any label for slot 0.
- Pages about clients, pre-fork servers, p11scope and CI.

### Changed

- Usage attributes that a template leaves out are true where the key type has a
  mechanism for them, for imported, unwrapped and derived keys too.
- A key with `CKA_ALWAYS_AUTHENTICATE` is private by default, and never public.
- CAST3 keys are 1 to 8 bytes.
- Several return values and the PIN flags, see the notes.
- Processes of 0.7 and 0.8 cannot share a store.

### Fixed

- Combined calls with `CKA_ALWAYS_AUTHENTICATE` keys, `CKA_ALLOWED_MECHANISMS`
  for `CKM_PUB_KEY_FROM_PRIV_KEY`.
- The PRF input of SP 800-108 follows the order of the caller.
- Destroyed objects are erased from the database file.

### Removed

- The generated CKR matrix, proxy matrix and function contract pages.

## [0.7.2.0] - 2026-12-24

Bug-fix release. Detail in
[docs/release-notes-0.7.2.0.md](docs/release-notes-0.7.2.0.md).

### Added

- `CKA_UNIQUE_ID` on every storage object, `CKA_NAME_HASH_ALGORITHM` on
  certificates, `CKF_EC_*` flags of the EC mechanisms.
- RSA key generation from 1024 bits, generic secrets up to 1024 bytes,
  curve names for Montgomery keys.

### Changed

- `C_SetAttributeValue` refuses to change `CKA_TOKEN`.
- A MAC of a wrong length answers `CKR_SIGNATURE_LEN_RANGE`, a full store
  or disk `CKR_DEVICE_MEMORY`.
- `CKK_DH` parameter objects have no `CKA_SUBPRIME`.

### Fixed

- `C_Initialize` hung when the program's OpenSSL configuration loaded
  pkcs11-provider; the module no longer reads that configuration.
- `C_UnwrapKey` for private keys, `CKK_DES2` keys in Triple-DES.
- TLS, SSL3, IKE and SP 800-108 derivation, ECDH peer point forms.
- RSA-PSS salt length, AES-CTR counter width, AES-GCM IV length, `CBC_PAD`
  updates, `CKM_RSA_PKCS` over empty data.
- `CKA_CHECK_VALUE` and empty dates in templates were refused.
- Slow writes to a store with many large objects.

## [0.7.1.0] - 2026-12-23

Bug-fix release. Detail in
[docs/release-notes-0.7.1.0.md](docs/release-notes-0.7.1.0.md).

### Added

- `C_GetOperationState` and `C_SetOperationState` for digests (SHA-2,
  SHA-3), ciphers and MACs.
- ML-KEM and ML-DSA private key import from the seed alone.

### Changed

- `CKA_VALUE` of asymmetric keys is the raw value, not DER (#73, #69).
- Keys have `CKA_ALWAYS_AUTHENTICATE`, `CKA_START_DATE` and other
  attributes with a default in the standard (#79).
- Encapsulated keys are extractable by default (#68).
- `C_SessionCancel` without flags changes nothing; the `CKF_MESSAGE_*`
  flags work (#67). Init with a NULL mechanism cancels the operation (#77).
- ChaCha20-Poly1305 nonce length in bits (#71), SSL3 MAC length in
  bytes (#72), key generator sizes in standard units (#78).
- Return values of wrap, unwrap, KEM and EC key generation name the bad
  input (#81). `C_UnwrapKey` checks `CKA_VALUE_LEN`.

### Fixed

- After a length query or `CKR_BUFFER_TOO_SMALL`, a call with other data
  returned the result for the earlier data with `CKR_OK`.
- Seeds that do not match the key (#70) and invalid templates (#80) are
  refused.
- RC2 multi-part (#75), CAST/CAST3 key lengths (#74), RSA X9.31 input
  format (#76), raw RSA-PSS (#64).
- Use of freed OpenSSL memory by threads that outlive `C_Finalize` (#61).
- Digest contexts leaked by refused digest calls.
- `C_Initialize` failed while a forked child of the program still ran.

### CI

- One small set of scripts for local runs and CI; pkcs11-check with test
  vectors is a gate; release evidence is replaced by GitHub attestations.
- The demo image contains `pkcs11-check` 0.3.5.

## [0.7.0.0] - 2026-12-18

Breadth and hardening release: PQC pre-hash mechanisms, the RSA
`CKM_RSA_PKCS` single-part cipher, three more C entry points
served, SO PIN lockout, new `haskoki-ctl` commands, and stricter
refusal ordering. Detail in
[docs/release-notes-0.7.0.0.md](docs/release-notes-0.7.0.0.md).
Reports `libraryVersion` 0.7 and `haskoki-ctl 0.7.0.0`.

### Added

- PQC pre-hash signatures: generic `CKM_HASH_ML_DSA` and
  `CKM_HASH_SLH_DSA` (single-part only, caller digests) plus the
  10 hash-specific variants of each (single- and multiple-part).
  22 mechanism rows; behavior-tested mechanisms 316 -> 338 of 464.
  ACVP preHash vectors cover both families.
- `CKM_RSA_PKCS` single-part encrypt and decrypt, with
  `CKF_ENCRYPT|DECRYPT` (and the message pair) advertised.
  Multipart, message begins and dual-operation admission refuse
  `CKR_MECHANISM_INVALID`; init enforces the key role
  (`CKR_KEY_TYPE_INCONSISTENT` on a swapped role).
- `C_GetObjectSize` is routed (a refused stub in 0.6.5.0).
- `C_WrapKeyAuthenticated` and `C_UnwrapKeyAuthenticated` (3.2) are
  served for AES-CBC authenticated wrap (stubs in 0.6.5.0).
- `profile = "restricted"` config value: refuses to seed or freeze
  the catalog example PINs on a persistent store
  (`store-demo-pins-refused`).
- `haskoki-ctl`: `doctor SYMPTOM`, `config init --output FILE
  [--force]`, `capabilities --json`, and `store unlock` (clears an
  offline store's PIN retry counters and locks).
- Gated simulated CKR overrides for fault-injection scenarios
  (`sim.ckr_overrides`, `ckr.override`; `docs/sim-ckr-overrides.md`).
- Generated CKR-by-operation and proxy-forwarding matrices,
  classical-route gap tables, and an ADR on baseline semantics.

### Changed

- A `C_InitToken` wrong SO PIN now uses up one SO strike; the third
  consecutive strike locks the SO role (`CKR_PIN_LOCKED`).
- Persisting the catalog example PINs onto a durable store warns
  with a `demo-pins:` line.
- Ragged encrypt one-shot lengths in the message API are refused
  before the authentication gate.
- RSA message rows answer `CKR_ARGUMENTS_BAD` before the
  authentication gate for inputs they do not take: a nonempty
  per-message parameter on sign/verify and on `CKM_RSA_X_509`
  encrypt/decrypt (was `CKR_GENERAL_ERROR`), and a nonempty AAD on
  `CKM_RSA_X_509` and `CKM_RSA_PKCS_OAEP` encrypt/decrypt (was
  `CKR_MECHANISM_INVALID`).
- The synthetic test engine (test suites only; the C library always
  runs OpenSSL) bounds RSA PKCS#1 v1.5 and OAEP input lengths like
  OpenSSL; its wrapped blobs are modulus-wide.
- The demo image's `compare` runs its direct and proxied sub-runs
  concurrently; `HASKOKI_DEMO_SERIAL_SUBRUNS=1` restores the serial
  order. Any nonzero sub-run status is an infrastructure failure.
- The control channel parses requests as UTF-8 and escapes
  non-ASCII output as JSON `\u` sequences.
- Every `haskoki-ctl --flag VALUE` option treats an option-shaped
  value as missing and reports usage.
- The demo image checker is re-pinned to `pkcs11-check` 0.3.2.

### Fixed

- CTR data past the counter maximum (one-shot and multipart) is
  refused with `CKR_DATA_LEN_RANGE` / `CKR_ENCRYPTED_DATA_LEN_RANGE`
  instead of wrapping the keystream.

### CI

- Advisory `Push fast` workflow for non-main branches; a final,
  route-named `full` check that publishing requires; manual
  release dispatch requires the `sha` input.
- Conformance lane pinned by commit SHA with a separate fuzz lane;
  HPC per-library totals ratchet.
- The source distribution ships `scripts/ci-backend.toml`.
- Hermetic fast lane with a pinned uv; local `run-gates.sh`
  prerequisites documented in `docs/dev/toolchain.md`.

## [0.6.5.0] - 2026-11-28

Maintainability release. No behavior change: the Registry table
split lands (Types/Tables/ExplicitTables/TableBuilders), R1
consolidates Word32/Word64 takes into `Haskoki.Bytes`, and safe
HLint classes apply (ratchet 1644 -> 1036). Detail in
[docs/release-notes-0.6.5.0.md](docs/release-notes-0.6.5.0.md).
Reports `libraryVersion` 0.6 and `haskoki-ctl 0.6.5.0`.

## [0.6.4.0] - 2026-11-28

Maintainability release. No behavior change: the four 0.6.3
follow-up splits land (Der, Derive, Synthetic, FfiAsyncSpec),
integer framing merges into one `Haskoki.Bytes` home, the deferred
OpenSSL const colocation completes, and new guardrails (family
import confinement, HLint ratchet) lock the shape in. Detail in
[docs/release-notes-0.6.4.0.md](docs/release-notes-0.6.4.0.md).
Reports `libraryVersion` 0.6 and `haskoki-ctl 0.6.4.0`.

## [0.6.3.0] - 2026-11-28

Architecture release. No behavior change: the large Haskell
modules are split into small single-concern family modules
behind re-export shells (public APIs and export lists
byte-identical). The per-split detail is in
[docs/release-notes-0.6.3.0.md](docs/release-notes-0.6.3.0.md).
Reports `libraryVersion` 0.6 and `haskoki-ctl 0.6.3.0`.

### Refactor

- Lib splits: Driver (31 family modules), KeyManagement (9),
  SQLite (12), Async (9), Detached (8), Object (11),
  Storage (17) — 97 new modules, each behind its original
  export list.
- Test splits: KeyManagementSpec (12), StoreSpec (9),
  OpenSSLSpec (12) grouped by suite structure; the 36
  hand-built `testSession` copies share one parameterized
  helper in `tests/support/TestSession.hs`.
- New module-size ratchet in `check-exposure.py` (1200-line
  lib / 4000-line test budgets, 7 pinned exceptions);
  test-wiring gate learns dotted helper modules.

### Verification

- Golden sweep passing (67,808 rows, zero EXN), all 8 test
  suites passing with identical test counts, zero-warning
  builds, `.so` export parity (C ABI identical; remaining
  `nm` diffs are GHC-internal renames only).

## [0.6.2.0] - 2026-11-28

Cleanup release. The per-change detail is in
[docs/release-notes-0.6.2.0.md](docs/release-notes-0.6.2.0.md).
Reports `libraryVersion` 0.6 and `haskoki-ctl 0.6.2.0`.

### Fixed

- Model contract: a null-intent retry on a staged message slot
  re-reports the staged length (`CKR_BUFFER_TOO_SMALL`) and
  keeps the staged bytes, instead of delivering, counting, and
  dropping them (`retryMessageStaged` IntentNull arm). C API
  behavior is unchanged (NULL queries already answered OK plus
  length); the visible effect is that re-queries now pass
  through the retain path like classic retries.
- Spec validation gate repaired and wired into CI: the
  GENERATED-HEADER stub pins (stale since the crypto slices
  began routing stubs, then message and async routing) now
  match the generated `abi_stubs.inc`, and `validate-spec.py`
  runs in static gates.

### Tests

- `file:` URI twin agreement locked down with new pins (lock
  and alias twins; sidecar twins pre-existed). No behavior
  change: the decode-once rule already held.

### CI

- KAT lane split into 4 file-balanced shards with a merge job
  (same report artifact); expected wall ~15-20m per shard.

## [0.6.1.0] - 2026-11-27

USDT observability release. The per-change detail is in
[docs/release-notes-0.6.1.0.md](docs/release-notes-0.6.1.0.md).

### Added

- USDT probes in two providers: Latchset-compatible
  `crypto_auditing` records (one per delivered public-key
  operation) and a private `haskoki` namespace (`operation_end`,
  `policy_reject`, `job_state`). Compiled in behind the `usdt`
  Cabal flag (on for the official bundle and demo image); no
  secret bytes in any probe.

## [0.6.0.0] - 2026-11-25

Testable RnD release. The per-change detail is in
[docs/release-notes-0.6.0.0.md](docs/release-notes-0.6.0.0.md).
Reports `libraryVersion` 0.6 and `haskoki-ctl 0.6.0.0`.

### Added

- Compatibility matrix (`docs/compatibility.md`, generated): every
  binary × store × config × interface combination resolves to
  `works`, `migrate`, or `refuse`, gated in CI. Store schemas 1
  and 2 open only through an explicit `haskoki-ctl store migrate`.
- Three newly served return codes (63 total): `CKR_DEVICE_ERROR`,
  `CKR_DOMAIN_PARAMS_INVALID`, `CKR_WRAPPED_KEY_LEN_RANGE`.
- Config-gated test seams: `storage.allow_env_seams` (default
  `false`) opts the config-driven serving open into consulting
  `HASKOKI_PROC_ROOT` (owner liveness) and `HASKOKI_OPEN_PAUSE*`
  (fresh-init pause on create, with a `go`-file handshake and a
  ~30s poll-budget fallback). Serving opens run masked with
  bounded, single-deadline cancellation cleanup.
- Firefox client-authentication example (`examples/firefox`):
  a disposable scripted-browser desktop doing client-auth through
  the PKCS#11 module, with a Marionette acceptance client.

### Changed

- Supply chain: OpenSSL 4.1.0 (statically linked `libcrypto`,
  shipped legacy provider), `pkcs11-check` 0.3.1 and
  `pkcs11-proxy-ng` v0.3.1 in the demo image and CI lanes.
- Exact per-function errors: rejected key material, over-length
  input, lost backend state, and ceilings report the spec-listed
  code for the calling function instead of `CKR_GENERAL_ERROR`;
  deliberately unclassified failures keep it and emit one JSONL
  trace row each with the typed cause.
- Scenario-async config rename: `[async]` becomes
  `[scenario.async]`. Files using only the legacy header keep
  loading with values migrated; files with keys under both
  headers refuse with a remedy.

### Removed

- No public Haskell library: the package exposes only the C ABI.
  The stub facade (`Haskoki.PKCS11`, already deprecated) and its
  top-level re-export are deleted; out-of-tree `import Haskoki.*`
  now fails at dependency resolution (checked in CI).

### Fixed

- ECDSA raw signatures on wider-order curves are order-width now
  (PKCS#11 §6.3.1 nLen): secp160r1/r2/k1 sign 42 bytes (was 40),
  secp224k1 signs 58 (was 56). Short even forms still verify, so
  previously emitted signatures keep verifying.
- EC private import bounds scalars by the group order (SEC1
  §2.3.6) and enforces 1 ≤ d < n: 21-byte scalars load on the
  160-bit curves with 161-bit orders (were refused); 52-byte
  scalars refuse on sect409k1 (51-byte order; were accepted).
- Store-path spelling is one rule everywhere: bare `file:` URIs
  decode once up front, so the guards, SQLite, the trace-alias
  guard, the config select, and migrate's backup dir all act on
  the same path. Query/fragment, undecodable, nested,
  non-local-authority, and resolve-produced URIs refuse, as do
  the empty path and `:memory:` (SQLite would open a temporary
  or in-memory database the file guards cannot see).
- Derived DES-family keys take FIPS 46-3 odd-parity adjustment
  (DES/DES2/DES3/CDMF, on every derive mechanism — byte ops,
  digest KDFs, SHA1-KD — not just PBE), so `C_DeriveKey` output
  carries valid parity bits instead of raw construction bytes.

## [0.5.0.0] - 2026-10-19

First public release. The complete per-change list is in the
[0.5.0.0 changelog at the release tag](https://github.com/mingulov/haskoki/blob/v0.5.0.0/CHANGELOG.md).

### Added

- Attribute sensitivity: new private and secret keys are unextractable by
  default, sensitive values are never returned or matched, and the token
  stamps creation history itself.
- Storage schema 3 with a one-time `haskoki-ctl store migrate` (verified
  backup and receipt) and a read-only `haskoki-ctl store check`.
- Client journeys with OpenSC, GnuTLS, Java (SunPKCS11) and OpenSSL: 61 of
  61 with the installed bundle, 28 of 28 in the demo image.

### Changed

- New keys default to `CKA_DERIVE=false`; set it in the template to derive.
- Token serials are the token id as 16 hex digits; update saved `pkcs11:`
  URIs that select by `serial=`.
- Clearer error codes: mechanism parameter errors return
  `CKR_MECHANISM_PARAM_INVALID`, bad key handles `CKR_KEY_HANDLE_INVALID`,
  and wrong-length signatures `CKR_SIGNATURE_LEN_RANGE`.
- HOTP takes the standard `CK_OTP_PARAMS`.
- Tracing is off by default; `[trace] enabled = true` turns it on.
- Non-ASCII token labels and PINs are refused.

### Fixed

- A hang in hosts running two or more GHC RTS capabilities, a
  use-after-free on session close with a native async call in flight, and
  a race between concurrent first native calls.
- DH shared secrets keep their leading zero bytes.
- Stale store locks, including those left by a killed container, are taken
  over; lock descriptors no longer leak into child processes.
- `C_FindObjects` matches public keys by the value `C_GetAttributeValue`
  returns, and generated EC private keys carry `CKA_EC_PARAMS`.

### Security

These also affect 0.4.0.0, which has no patch release; upgrade to 0.5.0.0.

- Seeds of protected ML-DSA, ML-KEM and SLH-DSA private keys are sealed.
- Byte derivations and copy templates can no longer reveal a protected key.
- `CKA_ALLOWED_MECHANISMS` is enforced on derive, wrap, unwrap and KEM.
- Keys of the wrong type or class are refused, so an RSA-typed secret
  object cannot sign with an EC key.

## [0.4.0.0] - 2026-10-15

- Token provisioning lifecycle: `C_InitToken`, `C_InitPIN`, and `C_SetPIN`
  are routed end to end with durable SQLite persistence, catalog-seeded
  credentials until the first commit, and consumer coverage.
- Token re-initialization now checks the caller PIN against the existing
  SO PIN (PKCS#11 v3.2, section 5.5.7). A wrong PIN is refused with
  `CKR_PIN_INCORRECT` and changes nothing: no objects, credentials,
  attempts, or locks are touched.
- Serving credential view with fail-closed resync: after an ambiguous
  store write, authentication re-reads the durable rows instead of
  trusting a possibly stale view.
- Logout oracle and executable reference, plus login-reopen and
  provisioning-guard journey tests.
- Documentation: supported-hosts matrix, operations notes, and refreshed
  publishing, hands-on, and results guides.
- Function-contract catalog regenerated with reworded reason texts
  (section 4 of the B3 docs inventory records each row).
  The C library version is now {0, 4}.
- `C_DeriveKey` checks the derived key type and length before it does
  any work and again before it creates an object. An AES result must be
  16, 24, or 32 bytes, and RC4 1 to 256 bytes. A secret key cannot use
  an RSA, EC, or other asymmetric key type, or an unserved vendor type.
  A length the mechanism can produce but the key type does not allow
  fails with `CKR_TEMPLATE_INCONSISTENT`. A length beyond the
  mechanism's output (for example more than 32 bytes from SHA-256 key
  derivation) still fails first with `CKR_KEY_SIZE_RANGE`. Refused
  requests create no object and leave the output handle unchanged.
- Fixed-width hash key derivation (the MD5, SHA-1, SHA-2, SHA-3 and
  BLAKE2B rows) and the concatenate and XOR mechanisms follow the PKCS#11
  length defaults. With no key type and no length, the result is a
  generic secret of the natural width: the digest width for hash key
  derivation, the combined input width for concatenation, and the base
  key length for XOR. A key type with a single defined length takes
  that length when none is given (for example DES 8, DES2 16, DES3 24
  and ChaCha20 32 bytes); if the mechanism cannot produce that many
  bytes, the request fails with `CKR_KEY_SIZE_RANGE`. A key type
  without a single defined length, such as AES, fails with
  `CKR_TEMPLATE_INCOMPLETE`. For hash key derivation an explicit
  `CKK_GENERIC_SECRET` without a length also fails with
  `CKR_TEMPLATE_INCOMPLETE`; this changes BLAKE2B, which used to give
  it the digest width. Concatenation and XOR still give an explicit
  generic secret the natural width.
- A multi-output `C_DeriveKey` (SP 800-108 with additional derived
  keys) that mixes valid and invalid destinations refuses as a whole.
  A new native journey test pins this for token objects: no handle
  slot is written, no object or handle is consumed, and after the
  SQLite store is closed and reopened no subset of the outputs exists.
- SP 800-108 additional-key templates are decoded by the same template
  decoder as the primary `C_DeriveKey` template. A malformed value (for
  example a `CKA_VALUE_LEN` that is not exactly a `CK_ULONG`, which was
  read as a shorter integer and accepted) now fails with the primary
  template's code: `CKR_TEMPLATE_INCONSISTENT` for a value of the wrong
  shape, `CKR_ATTRIBUTE_TYPE_INVALID` for an unknown attribute type.
  A `CK_ULONG` larger than a platform integer fails with
  `CKR_KEY_SIZE_RANGE`, and a byte value over 4 MiB with
  `CKR_TEMPLATE_INCONSISTENT` (both were `CKR_ARGUMENTS_BAD`); a new
  limit on the total packed template size fails with
  `CKR_ARGUMENTS_BAD`. A `CKA_EC_PARAMS` OID is mapped to a curve name
  as for primary-created objects. The whole request then creates
  nothing.
- SQLite write transactions stop at the first failed statement group. A
  failure after SQLite has already rolled the transaction back can no
  longer be followed by a later group committing independently while
  the caller is told "not committed" (this could durably clear a user
  PIN).
- A `COMMIT` error after the transaction ended is an unknown outcome and
  the store reconciles: if the write landed the PKCS#11 call returns
  `CKR_OK`; if not, `CKR_GENERAL_ERROR`, and the affected token is
  quarantined until `C_Finalize`. While quarantined, its writes
  (including login-counter writes) fail with `CKR_GENERAL_ERROR`.
  `COMMIT` returning `SQLITE_BUSY` is unchanged: a clean "not
  committed", now pinned by a test.
- A `ROLLBACK` failure is no longer silently discarded. If the
  transaction still ended, the affected tokens are quarantined; if it
  stays open, the whole connection is quarantined and `C_Login`,
  `C_InitToken`/`C_InitPIN`/`C_SetPIN`, token-object creation, derive
  and job reservation fail with `CKR_GENERAL_ERROR` until `C_Finalize`
  and a fresh `C_Initialize`. There is no on-disk format change;
  quarantine is process-local.

## [0.3.1.0] - 2026-10-12

- Shorter onboarding, a clearer development story, and dated model-usage
  statistics.
- The Docker demo runs without an output mount; `shell` prepares a token
  and the client tools for hands-on experiments.
- `proxy-demo` runs the direct/proxy example. `p11-kit-demo` adds a local
  server/client example with signing, verification, digest, tamper, and
  disconnected-server checks.
- GitHub tests the new beginner commands on the same saved image as the
  full checker and comparison jobs. Image builds record their size.
- Public references describe current behavior and link to reproducible
  tests instead of embedded campaign logs.

## [0.3.0.0] - 2026-10-09

First tagged release (not announced): a native Linux x86-64 bundle,
verified source archive, test reports, checksums, release manifest,
and Docker demo image.
See the [release notes](docs/release-notes-0.3.0.0.md) and
[measured results](docs/release-results.md).

The release exposes PKCS#11 2.40, 3.0, 3.1, and 3.2 layouts. The mechanism
catalog has 464 entries, of which 316 have behavior tests and are served
through the C surface. Unsupported operations retain explicit refusals.

Development leading to this release included:

- Sessions, token-scoped login and object visibility, PIN lockout, key
  generation, signing, encryption, wrapping, derivation, and random bytes.
  `C_SeedRandom` uses engine-specific seed semantics; caller bytes are not
  credited as entropy on the OpenSSL path.
- Real OpenSSL crypto and a separate synthetic engine for controlled model
  tests, with broader cipher, curve, and post-quantum coverage.
- Streamed multipart digests and framed block-cipher updates. Digest
  resources release through the three `publishCommit` funnels plus the
  `Runtime`/`Async` drains, including aborted and rejected operations
  ([consumer tests](tests/c/consumer_streaming.c)).
- PKCS#11 message routing, Digest-only public 3.2 async work, detached
  SQLite recovery, slot notifications, and synchronous Digest callbacks.
- Multiple configured tokens, certificate objects, single-writer SQLite
  persistence, bounded job retention, and explicit storage-failure handling.
- Native client and direct/proxy tests, external-checker triage, coverage
  publication, relocatable runtime packaging, and GitHub release checks.

## Earlier development

These were development milestones, before the first tagged release:

- **September 20, 2026:** first C-loadable Haskell module, function-table
  layouts, and a small SHA-256 path.
- **September 21-23:** behavior model, sessions and objects, client tests,
  and native packaging.
- **September 24:** [public repository import](https://github.com/mingulov/haskoki/commit/2cd3f37).
- **September 25-October 8:** expanded crypto coverage, newer interfaces,
  notifications and certificates, followed by demo and release preparation.

The [creation story](docs/haskoki-creation-story.md) and
[timeline](docs/haskoki-creation-story-timeline.md) explain how these pieces
fit together.
