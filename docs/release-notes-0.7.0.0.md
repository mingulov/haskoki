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
  rows are single-part only in the message API too.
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

## New `haskoki-ctl` features

- `haskoki-ctl doctor SYMPTOM` maps a failure symptom (null input,
  oversize input, null output, driver failure, invalid state,
  native failure) to its cause and fix; an unknown symptom stays
  unknown.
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
- The restricted profile refuses the catalog example PINs on a
  persistent store (`store-demo-pins-refused`). Other profiles warn
  with a `demo-pins:` line when example PINs are persisted.
- CTR data that would run past the counter maximum is refused with
  `CKR_DATA_LEN_RANGE` (encrypt) or `CKR_ENCRYPTED_DATA_LEN_RANGE`
  (decrypt) instead of wrapping the keystream. This covers
  one-shots and multipart updates.
- Refusal order: per-message parameters on pre-hash and single-part
  RSA rows, nonempty AAD on single-part RSA cipher rows, and ragged
  cipher one-shot lengths are refused before the authentication
  gate.
- RSA sign and verify message rows (hash-bound PKCS#1 v1.5, X.509,
  X9.31) given a nonempty per-message parameter now answer
  `CKR_ARGUMENTS_BAD` instead of `CKR_GENERAL_ERROR`.
- The default (synthetic) engine's RSA PKCS#1 v1.5 and OAEP now
  bound input lengths the way the OpenSSL engine does, and wrapped
  blobs are modulus-wide.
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
  classical-route gap tables (`docs/classical-route-gaps.md`), and
  an ADR on baseline semantics (ADR-23) with a 3.3 rotation
  rehearsal script.

## Build, CI and process

- New advisory `Push fast` workflow runs the fast checks on
  non-main branches.
- A final route-named `full` check is the one publishing requires.
- Manual release dispatch requires the `sha` input
  (`docs/publishing.md`).
- Conformance lane: the checker is pinned by commit SHA (pkcs11-check
  0.3.2), with a separate fuzz lane; coverage totals have a
  ratchet in the HPC workflow.
- The source distribution ships `scripts/ci-backend.toml`, which
  the simulation spec needs.
- The fast lane is hermetic and uses a pinned uv.
- Prerequisites for the local `scripts/run-gates.sh` full gate are
  documented in `docs/toolchain.md`.

## Identity

`libraryVersion` reports 0.7; `haskoki-ctl --version` reports
`haskoki-ctl 0.7.0.0`; the demo image is
`ghcr.io/mingulov/haskoki-demo:v0.7.0.0`.
