# Haskoki 0.7.0.0 release notes

Shipped 2026-12-18.

## New mechanisms

- PQC pre-hash signatures: the generic `CKM_HASH_ML_DSA` and
  `CKM_HASH_SLH_DSA` (single-part only, the caller supplies the
  digest) plus the 10 hash-specific variants of each (single- and
  multiple-part, the token hashes). 22 mechanism rows in total;
  the behavior-tested mechanism count goes from 316 to 338 (of 464
  catalog entries). The token builds the external `M'` encoding
  and signs or verifies it with provider message encoding
  disabled. ACVP preHash vectors cover both families.
- `CKM_RSA_PKCS` single-part encrypt and decrypt. The raw v1.5 row
  now advertises `CKF_ENCRYPT` and `CKF_DECRYPT` (and the message
  pair). One-shots round-trip through block-type-2 padding
  (`ENCRYPTED_DATA_INVALID` on padding failure). Multipart updates
  and finals, message begins and dual-operation admission refuse
  with `CKR_MECHANISM_INVALID`. Init checks the key role
  (`CKR_KEY_TYPE_INCONSISTENT` on a swapped role).

## Behavior fixes

- The control channel parses requests as UTF-8 and combines
  surrogate-pair escapes.
- `config init` command-line parsing fixed.
- CTR multipart counter exhaustion is detected.
- Refusal order: pre-hash per-message parameters, per-message
  parameters or AAD on single-part RSA rows, and ragged cipher
  one-shot lengths are now refused before the authentication gate.
- A staged single-part final that refuses now terminates the
  operation.
- Generic pre-hash rows are single-part only in the message API.
- The default (synthetic) engine: RSA PKCS#1 v1.5 and OAEP now
  bound input lengths the way the OpenSSL engine does, and wrap
  blobs are modulus-wide.

## Process and CI

- New advisory `Push fast` workflow runs the fast checks on
  non-main branches.
- A final route-named `full` check is the one publishing requires.
- Manual release dispatch requires the `sha` input
  ([docs/publishing.md](publishing.md)).
- The fast lane is hermetic and uses a pinned uv.
- Prerequisites for the local `scripts/run-gates.sh` full gate are
  documented in [docs/toolchain.md](toolchain.md).
- The receipt and bank gate machinery is removed; the repository
  no longer depends on any external workspace.

## Identity

`libraryVersion` reports 0.7; `haskoki-ctl --version` reports
`haskoki-ctl 0.7.0.0`; the demo image is `haskoki-demo:0.7.0.0`.
