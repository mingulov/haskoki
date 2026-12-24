# Haskoki 0.7.0.0 release notes

Breadth and hardening release over 0.6.5.0: two more mechanism
families, three more C entry points served, SO PIN lockout, new
`haskoki-ctl` commands, and stricter, earlier refusals.

```sh
docker run --rm --network none ghcr.io/mingulov/haskoki-demo:v0.7.0.0
```

## New mechanisms

- PQC pre-hash signatures: the generic `CKM_HASH_ML_DSA` and
  `CKM_HASH_SLH_DSA` (single-part only, the caller supplies the
  digest) plus the 10 hash-specific variants of each (single- and
  multiple-part, the token hashes). 22 mechanism rows in total;
  the behavior-tested mechanism count goes from 316 to 338 (of 464
  catalog entries). The token builds the external `M'` encoding
  and signs or verifies it with provider message encoding
  disabled. ACVP preHash vectors cover both families. The generic
  rows are single-part only in the message API too. Per-message
  parameters refuse `CKR_ARGUMENTS_BAD`.
- `CKM_RSA_PKCS` single-part encrypt and decrypt. The raw v1.5 row
  now advertises `CKF_ENCRYPT` and `CKF_DECRYPT` (and the message
  pair). One-shots round-trip through block-type-2 padding
  (`CKR_ENCRYPTED_DATA_INVALID` on padding failure). Multipart
  updates and finals, message begins and dual-operation admission
  refuse with `CKR_MECHANISM_INVALID`; a single-part final that
  refuses terminates the operation. Init checks the key role
  (`CKR_KEY_TYPE_INCONSISTENT` on a swapped role).

## Newly served C functions

- `C_GetObjectSize` is routed. In 0.6.5.0 it answered
  `CKR_FUNCTION_NOT_SUPPORTED`.
- `C_WrapKeyAuthenticated` and `C_UnwrapKeyAuthenticated` (3.2) are
  served for AES-CBC authenticated wrap. The tag covers the IV, the
  associated data and the ciphertext. They were refused stubs in
  0.6.5.0.

## New configuration

- `profile = "restricted"` refuses to persist the catalog example
  PINs onto a persistent store (a fresh-token seed at serving open,
  a credential freeze in `store migrate`; `store check` reports the
  same refusal) with `store-demo-pins-refused`.

## New `haskoki-ctl` features

- `haskoki-ctl doctor SYMPTOM` maps a failure symptom (`null-input`,
  `input-too-large`, `null-output`, `driver-failure`,
  `invalid-state`, `native-failure`) to its cause and fix; an
  unknown symptom exits 1 and lists the known ones.
- `haskoki-ctl config init --output FILE [--force]` writes a
  starter TOML config that loads back unchanged.
- `haskoki-ctl capabilities --config FILE --json` prints the
  capabilities report as one JSON object.
- `haskoki-ctl store unlock` clears an offline store's PIN retry
  counters and lock flags without touching objects or credentials.
- Gated simulated CKR overrides for fault-injection scenarios:
  `sim.ckr_overrides` in the config and `ckr.override` scenario
  steps, active only on a simulation or test instance. See
  `docs/sim-ckr-overrides.md`.

## Behavior changes you may notice

- A `C_InitToken` call with a wrong SO PIN now uses up one SO
  strike (it used none before), and the third consecutive strike
  locks the SO role (`CKR_PIN_LOCKED`). Repair a locked store with
  `haskoki-ctl store unlock`.
- Persisting the catalog example PINs onto a durable store now
  warns with a `demo-pins:` line (stderr at open, stdout in
  `store migrate`).
- CTR data that would run past the counter maximum is refused with
  `CKR_DATA_LEN_RANGE` (encrypt) or `CKR_ENCRYPTED_DATA_LEN_RANGE`
  (decrypt) instead of wrapping the keystream. This covers
  one-shots and multipart updates.
- Ragged or short encrypt one-shot lengths in the message API
  (unaligned unpadded input, CTS input under one block) are refused
  with `CKR_DATA_LEN_RANGE` before the authentication gate.
- RSA message rows now answer `CKR_ARGUMENTS_BAD`, before the
  authentication gate, for inputs these rows do not take: a
  nonempty per-message parameter on sign/verify (PKCS#1 v1.5 raw
  and hash-bound, X.509, X9.31; was `CKR_GENERAL_ERROR`) and on
  `CKM_RSA_X_509` encrypt/decrypt (was `CKR_GENERAL_ERROR`), and a
  nonempty AAD on `CKM_RSA_X_509` and `CKM_RSA_PKCS_OAEP`
  encrypt/decrypt (was `CKR_MECHANISM_INVALID`).
- The synthetic test engine (used only by the in-tree test suites;
  the C library always runs OpenSSL) now bounds RSA PKCS#1 v1.5
  and OAEP input lengths like OpenSSL, and its wrapped blobs are
  modulus-wide.
- The demo image's `compare` runs its direct and proxied sub-runs
  concurrently; `HASKOKI_DEMO_SERIAL_SUBRUNS=1` restores the serial
  order (same verdicts). Sub-run output is printed per lane after
  both finish, and any nonzero sub-run status is reported as a
  sub-run infrastructure failure.
- The control channel parses requests as UTF-8 and combines
  surrogate-pair escapes. It escapes non-ASCII output as JSON
  `\u` sequences (surrogate pairs above U+FFFF) where it used to
  corrupt it.
- For every `haskoki-ctl` `--flag VALUE` option, an option-shaped
  value (`--other`) is no longer taken as the value; the command
  reports usage.
- The demo image checker is re-pinned to `pkcs11-check` 0.3.2.

## Documentation

- Generated CKR-by-operation matrix (`docs/ckr-operation-matrix.md`),
  proxy-forwarding matrix (`docs/proxy-forwarding-matrix.md`),
  classical-route gap tables (`docs/dev/classical-route-gaps.md`), and
  an ADR on baseline semantics (ADR-23) with a 3.3 rotation
  rehearsal script.

## Build, CI and process

- New advisory `Push fast` workflow runs the fast checks on
  non-main branches.
- A final route-named `full` check is the one publishing requires.
- Manual release dispatch requires the `sha` input
  (`docs/dev/publishing.md`).
- Conformance lane: the checker is pinned by commit SHA (pkcs11-check
  0.3.2), with a separate fuzz lane; coverage totals have a
  ratchet in the HPC workflow.
- The source distribution ships `scripts/ci-backend.toml`, which
  the simulation spec needs.
- The fast lane is hermetic and uses a pinned uv.
- Prerequisites for the local `scripts/run-gates.sh` full gate are
  documented in `docs/dev/toolchain.md`.

## Identity

`libraryVersion` reports 0.7; `haskoki-ctl --version` reports
`haskoki-ctl 0.7.0.0`; the demo image is
`ghcr.io/mingulov/haskoki-demo:v0.7.0.0`.
