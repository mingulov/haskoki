# Haskoki 0.10.0.0 release notes

Every open 0.9 report is answered: restored operations return the right bytes,
canceled jobs cannot deliver, failed calls preserve the required state, and
fixture changes survive reopening by another client.

Client authors get deterministic async polls, attached signing, multi-token
digest recovery, attributable live-rule traces, named seed targets for
failover tests, per-slot generation limits, and a certificate selection
example.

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
