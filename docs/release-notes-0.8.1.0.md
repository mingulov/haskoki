# Haskoki 0.8.1.0 release notes

Bug-fix release over 0.8.0.0. Stores of 0.8.0.0 work without a migration, and
processes of both versions can share a store.

```sh
docker run --rm --network none ghcr.io/mingulov/haskoki-demo:v0.8.1.0
```

## Fixed

- **`CKM_AES_KEY_WRAP` takes keys of any length** (#87). `C_WrapKey` refused
  secrets whose length is not a multiple of 8 and most private keys with
  `CKR_DATA_LEN_RANGE`. It now pads them with zero bytes, as the standard says.
  `C_UnwrapKey` ignores the padding after a private key, and cuts a secret key to
  the `CKA_VALUE_LEN` of the template. Without `CKA_VALUE_LEN` the padding stays in
  the key: the wrapped form does not say how long the key was. Secrets of 1 to 8
  bytes are still refused, AES key wrap needs two blocks. `C_Encrypt` still takes
  only multiples of 8. If you can choose, use `CKM_AES_KEY_WRAP_KWP`.
- **TLS 1.2 with keys in the token through NSS.** The key and MAC derivations of
  SSL 3.0 to TLS 1.2 refused a template that repeats the length of the keys.
- **An error on request ends the operation.** After `fail = ["C_Sign:1:..."]` in the
  control file the session was unusable: every new `C_SignInit` answered
  `CKR_OPERATION_ACTIVE`. Now the client can start again, as after a real error.
- **`CKA_WRAP_WITH_TRUSTED`.** Private and secret keys answer it: always false. They
  said that the attribute does not exist. A template that asks for true is refused,
  because the token does not enforce it.

Issue #86 (several keys from one SP 800-108 derivation) was fixed in 0.8.0.0; its
numbers are now part of the tests.
