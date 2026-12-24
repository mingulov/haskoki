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
- **Attribute defaults.** Keys now have `CKA_ALWAYS_AUTHENTICATE`,
  `CKA_START_DATE` and other attributes for which the standard defines a default
  (#79). `CKA_WRAP_WITH_TRUSTED` and `CKA_PUBLIC_KEY_INFO` are still missing.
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
  counts 12 and 8 still work (#71). The SSL3 MAC length is in bytes, 4 to 8 (#72).
- **Raw PSS.** `CKM_RSA_PKCS_PSS` signs the digest that the caller made; data of
  another length answers `CKR_DATA_LEN_RANGE` (#64).
- **Key sizes.** `C_GetMechanismInfo` reports the sizes of key generators in the
  unit of the standard, and real ranges for RSA and EC (#78).
- **Return values.** A damaged wrapped key answers `CKR_WRAPPED_KEY_INVALID`, a
  wrapped key or ML-KEM ciphertext of the wrong length
  `CKR_WRAPPED_KEY_LEN_RANGE`, a bad key handle the handle code of the function,
  too much data for `CKM_RSA_PKCS` `CKR_DATA_LEN_RANGE`, and EC parameters that
  are not served `CKR_CURVE_NOT_SUPPORTED` or `CKR_DOMAIN_PARAMS_INVALID` (#81).
- `C_UnwrapKey` refuses a `CKA_VALUE_LEN` that differs from the unwrapped key.

## Fixed

- **Wrong result after a length query.** `C_Digest`, `C_Sign`, `C_Encrypt`,
  `C_Decrypt`, the recover calls and the message calls keep the output when a
  call only asks for the length or its buffer is too small. The next call
  returned that output with `CKR_OK` even when it passed other data, for example
  when the length query had passed no data at all. The output is now computed
  again when the data differs. 0.7.0.0 has this bug.
- RC2 multi-part operations failed with `CKR_GENERAL_ERROR` (#75).
- CAST and CAST3 accepted a single key length each (#74).
- `CKM_RSA_X9_31` refused the digest followed by the hash identifier byte (#76).
- Threads that outlived `C_Finalize` left OpenSSL state behind that could be used
  after it was freed. The module now keeps one OpenSSL context for the life of
  the process, and repeated initialize and finalize no longer leaks (#61).
- `C_Initialize` after `C_Finalize` failed while a forked child of the program
  was still running (SQLite store).
- The `CKM_ECDSA*` mechanisms report the key sizes that they serve, 160 to 571.
- A refused `C_DigestUpdate` or `C_DigestKey` kept its digest context until
  `C_Finalize`.

## New

- `C_GetOperationState` and `C_SetOperationState` save and restore a running
  digest (SHA-2, SHA-3), cipher or MAC. States that OpenSSL cannot save, such as
  SHA-1 and MD5 digests, and two independent operations at once answer
  `CKR_STATE_UNSAVEABLE`. The state of an operation with a key can be restored
  only until `C_Finalize`. The state is protected against damage, not against
  forgery.
- ML-KEM and ML-DSA private keys can be imported from the seed alone.

## Demo image

The image contains pkcs11-check 0.3.5. Its offline tests, about 12,250,
report no findings; 0.7.0.0 had 24. Twenty of them were key values read back in
the wrong form (#73), four were a mistake in the older checker.

## For contributors

Tests and CI are much smaller: the same scripts run locally and in CI, and
checks of documents, workflows and other checks are gone. The release no longer
ships a manifest, evidence archives or a test-results archive; every file has a
GitHub attestation instead:

```sh
gh attestation verify haskoki-0.7.1.0-linux-x86_64.tar.gz -R mingulov/haskoki
```

See [toolchain](dev/toolchain.md#checks) and [publishing](dev/publishing.md).
