# Haskoki 0.7.2.0 release notes

Bug-fix release over 0.7.1.0. The bugs were found by our own tests and by running
the test suites of other PKCS#11 projects. Stores written by 0.7.x work without a
migration.

```sh
docker run --rm --network none ghcr.io/mingulov/haskoki-demo:v0.7.2.0
```

## Changes you may notice

- **Session object to token object.** `C_SetAttributeValue` refuses to change
  `CKA_TOKEN` with `CKR_ATTRIBUTE_READ_ONLY`. Use `C_CopyObject`, as the standard
  says.
- **CAST3 keys** are 1 to 8 bytes. `CKM_PBE_MD5_CAST3_CBC` made a 10-byte key,
  which no CAST3 key may be. A stored 10-byte key answers `CKR_KEY_SIZE_RANGE`.
- **Return values.** A MAC of a wrong length answers `CKR_SIGNATURE_LEN_RANGE`,
  raw RSA input above the modulus `CKR_DATA_INVALID`, a full store or disk
  `CKR_DEVICE_MEMORY`, SP 800-108 parameters that are not served
  `CKR_MECHANISM_PARAM_INVALID`.
- **DH parameters.** Generated `CKK_DH` parameter objects have no `CKA_SUBPRIME`.
- **OpenSSL configuration.** The module no longer reads the `OPENSSL_CONF` file of
  the program that loads it.

## Fixed

Keys and objects:

- `C_UnwrapKey` restores private keys. It refused every template with
  `CKO_PRIVATE_KEY`.
- `CKK_DES2` keys work with the Triple-DES mechanisms.
- RSA keys of every even size from 1024 to 4096 bits can be generated.
- Generic secrets of 1 to 1024 bytes can be generated; the limit was 255.
- `edwards25519`, `curve25519` and the other curve names are accepted in
  `CKA_EC_PARAMS`.
- Every storage object has a `CKA_UNIQUE_ID`, and certificates keep
  `CKA_NAME_HASH_ALGORITHM`.
- `CKA_CHECK_VALUE` in a template is ignored, not refused; an empty
  `CKA_START_DATE` or `CKA_END_DATE` means no date.

Mechanisms:

- TLS and SSL3 master key derivation returns the protocol version, and does not
  ask for `CKA_VALUE_LEN`. The IKE derivations imply the length too.
- `CKM_ECDH1_DERIVE` takes the peer point as a DER OCTET STRING (what
  `CKA_EC_POINT` returns) and compressed points.
- SP 800-108 derivation works without the DKM length, with HMAC key types and with
  AES-CMAC. Derivations that join or cut bytes take any secret key.
- RSA-PSS takes every salt length that fits the key.
- AES-CTR takes counters of 1 to 128 bits, not only 128.
- AES-GCM and AES-GMAC take an IV of up to 128 bytes.
- `CBC_PAD` encryption gives out every full block in `C_EncryptUpdate`.
- `C_Verify` accepts a `CKM_RSA_PKCS` signature over empty data.
- `C_GetMechanismInfo` reports the `CKF_EC_*` flags.

Store and start:

- `C_Initialize` hung when the OpenSSL configuration of the program loaded
  pkcs11-provider with Haskoki as its module.
- A write to a store with many large objects took seconds; it no longer reads
  every object.
- After a full disk the token refused every write until `C_Finalize`, also the
  ones that free space.

The optional parts of the standard that Haskoki does not serve are listed in
[demo-walkthrough.md](demo-walkthrough.md), and the limits of the store in
[try-it.md](try-it.md).
