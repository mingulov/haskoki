# Haskoki 0.7.1.0 release notes

Bug-fix release over 0.7.0.0. Most fixes bring return values, attributes and
parameters in line with the PKCS#11 text; several of them change what a client
sees. Stores written by 0.7.0.0 work without a migration.

```sh
docker run --rm --network none ghcr.io/mingulov/haskoki-demo:v0.7.1.0
```

## Changes you may notice

- **Raw key values.** `CKA_VALUE` of asymmetric keys is the raw value of the
  standard, for imported and generated keys. It was PKCS#8 or SPKI DER. RSA
  keys and EC, Edwards and Montgomery public keys have no `CKA_VALUE` and answer
  `CKR_ATTRIBUTE_TYPE_INVALID`, also when the RSA key is sensitive (#73, #69).
- **Attribute defaults.** Every key has the attributes for which the standard
  defines a default, such as `CKA_ALWAYS_AUTHENTICATE` and `CKA_START_DATE` (#79).
- **Seeds.** An ML-KEM or ML-DSA private key whose `CKA_SEED` does not belong to
  its `CKA_VALUE` is refused with `CKR_TEMPLATE_INCONSISTENT`, a seed of the
  wrong length with `CKR_ATTRIBUTE_VALUE_INVALID` (#70).
- **Invalid templates.** `C_CreateObject` refuses a point that is not on the
  curve, a public or private key of a symmetric key type, and
  `CKA_MODULUS_BITS` on an RSA public key (#80).
- **Encapsulated keys** are extractable unless the template says otherwise (#68).
- **Cancel.** `C_SessionCancel` with no flags changes nothing (it cancelled
  everything), and the `CKF_MESSAGE_*` flags cancel message operations (#67). An
  Init call with a NULL mechanism cancels that operation (#77).
- **Parameter units.** The ChaCha20-Poly1305 nonce length is in bits; the byte
  counts 12 and 8 still work (#71). The SSL3 MAC length is in bytes (#72).
- **Key sizes.** `C_GetMechanismInfo` reports the sizes of key generators in the
  unit of the standard, and real ranges for RSA and EC (#78).
- **Return values** of wrap, unwrap, encapsulate and other calls are those that
  the standard lists for the function (#81).

## Fixed

- RC2 multi-part operations failed with `CKR_GENERAL_ERROR` (#75).
- CAST and CAST3 accepted a single key length each (#74).
- `CKM_RSA_X9_31` refused the digest followed by the hash identifier byte (#76).
- `CKM_RSA_PKCS_PSS` did not sign and verify the digest of the caller (#64).
- An application thread that ended after `C_Finalize` could read freed OpenSSL
  memory. The module now keeps one OpenSSL context for the life of the process (#61).
- A refused `C_DigestUpdate` or `C_DigestKey` kept its digest context until
  `C_Finalize`.

## New

- `C_GetOperationState` and `C_SetOperationState` save and restore a running
  digest (SHA-2, SHA-3), cipher or MAC. States that OpenSSL cannot save, such as
  SHA-1 and MD5 digests, and two independent operations at once answer
  `CKR_STATE_UNSAVEABLE`. The state is protected against damage, not against
  forgery.
- ML-KEM and ML-DSA private keys can be imported from the seed alone.

## Demo image

The image contains pkcs11-check 0.3.5. FINDINGS-LINE

## For contributors

Tests and CI are much smaller: the same scripts run locally and in CI, and
checks of documents, workflows and other checks are gone. The release no longer
ships a manifest, evidence archives or a test-results archive; every file has a
GitHub attestation instead:

```sh
gh attestation verify haskoki-0.7.1.0-linux-x86_64.tar.gz -R mingulov/haskoki
```

See [toolchain](toolchain.md#checks) and [publishing](publishing.md).
