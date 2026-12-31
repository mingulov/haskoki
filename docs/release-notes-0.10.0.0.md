# Haskoki 0.10.0.0 release notes

Every open 0.9 report is answered: restored operations return the right bytes,
canceled jobs cannot deliver, failed calls preserve the required state, and
fixture changes survive reopening by another client.
AEAD counter generators (`CKG_GENERATE_COUNTER`,
`CKG_GENERATE_COUNTER_XOR`) now count per key instead of per operation:
token keys keep their counter across restarts and across `token reset`
(NIST SP 800-38D), and copies of one key share it. A key's numbering map and fixed-bits
layout pin on first use: plain counting and a zero-basis XOR share
the plain map, while a generator switch or a layout change across
operations is refused instead of minting a repeat; within one
operation the core still owns consistency. Calls that fail
validation spend nothing and pin nothing. On a write-protected
store, counter IVs refuse: clients sharing the store would mint
from separate memory maps, and a shared durable reservation is
impossible without writes.

Client authors get deterministic async polls, attached signing, multi-token
digest recovery, attributable live-rule traces, named seed targets for
failover tests, per-slot generation limits, and a certificate selection
example.

Compatibility: HKDF now takes hash-long generic-secret and HKDF bases only
(spec 6.62.3). Short bases refuse `CKR_KEY_SIZE_RANGE` and HMAC bases
refuse `CKR_KEY_TYPE_INCONSISTENT` (0.9 accepted both); the hybrid-kex
example joins, hashes, and expands instead of feeding a 64-byte secret
straight into HKDF.

Experimental PKCS#11 3.3 additions ship at frozen OASIS working pin
`b5ecd251` (2026-11-18), outside the stable interface and coverage: no new
function table, no conformance claim. With `experimental_mechanisms = true`,
six rows serve: `CKM_KMAC128`/`CKM_KMAC256` (single-part and multipart
sign/verify), `CKM_IKE2_PRF_MULTI_KEY_DERIVE`/`CKM_IKE2_PRF_RESUME_DERIVE`
(derive), `CKM_ML_DSA_EXTERNAL_MU_GEN` (digest) and `CKM_HASKOKI_SSH_KDF`
(derive); every other prospective id stays undiscoverable and refused,
and the coverage report names each row and its reason.
`CKM_ML_DSA_EXTERNAL_MU` stays supported by its stable number `0x403C`.

```sh
docker run --rm --network none ghcr.io/mingulov/haskoki-demo:v0.10.0.0
```

Stores of 0.9 open without a migration.
