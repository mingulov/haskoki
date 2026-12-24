# Haskoki 0.8.2.0 release notes

Bug-fix release over 0.8.1.0. Stores of 0.8.x work without a migration, and
processes of these versions can share a store.

```sh
docker run --rm --network none ghcr.io/mingulov/haskoki-demo:v0.8.2.0
```

## Please note

- **Keys wrapped with `CKM_AES_CBC` by 0.8.1.0 or older:** unwrap them with
  `CKM_AES_CBC_PAD`, the same IV and no `CKA_VALUE_LEN`. The old format was the one of
  that mechanism.
- **`CKM_AES_CBC` needs `CKA_VALUE_LEN` to unwrap** AES keys of 24 and 32 bytes and keys
  of free length (generic secret, HMAC), as the standard says: the zeros do not tell where
  the key ends. Without it `C_UnwrapKey` answers `CKR_TEMPLATE_INCOMPLETE`.
- **A renamed token:** 0.8.1.0 and older cannot open a store after `C_InitToken` gave
  a token a new label (`CKR_GENERAL_ERROR` in `C_Initialize`), until the new label is
  in `tokens.labels` (ASCII labels only; rename the token with this version first).
  This version can.
- **Return codes:** if your tests compare them, see the table below.

## Fixed

- **Crash in programs that link SQLite themselves**, such as Node.js of Ubuntu and
  Fedora. `C_Finalize` used the SQLite of the program for our store.
- **`CKM_AES_CBC` wraps keys in the format of the standard:** zeros up to a full block. A
  32-byte key gives 32 bytes, not 48, and keys wrapped by other modules can be unwrapped.
- **`CKM_AES_CBC_PAD` wraps and unwraps keys**, and so do the same mechanisms of 3DES,
  Camellia, ARIA, SEED and Blowfish. NSS can load a .p12 file into the token
  (`pk12util -i`) and write one. For this, `CKA_SUBJECT` of public and private keys can
  now be changed.
- **Java:** `Cipher` with `AES/KW/NoPadding` and `AES/KWP/NoPadding`, and
  `KeyPairGenerator` for Diffie-Hellman. Key wrap takes the initial value as a parameter,
  and DH key generation takes `CKA_VALUE_BITS`. The page
  [clients.md](clients.md#java) has the two lines that Java needs in its configuration.
- **AES-GCM with `ulIvBits` 0**, as PyKCS11 and GnuTLS send it.
- **Unwrapped secret keys answer `CKA_VALUE_LEN`.** Java could not use them. Keys in
  existing stores answer it too.
- **Certificates and data objects** answer the attributes that have a default in the
  standard, such as `CKA_ID`, `CKA_TRUSTED` or `CKA_APPLICATION`. They said that the
  attribute does not exist.
- **`C_InitToken` with a new label.** The call succeeded, and after it no program could
  open the store. Now the label is kept in the store and every token can be renamed, the
  one in slot 0 too. `tokens.labels` counts only when a token is made; `haskoki-ctl config
  check` tells you where the two differ.
- **Long-running programs:** a closed session left some bytes behind, and a destroyed
  object made every later search slower.
- `haskoki-ctl token show` failed on a label that the locale cannot print.

## Return codes that changed

| Case | Before | Now |
|---|---|---|
| read-only session while the SO is logged in | `CKR_SESSION_READ_ONLY_EXISTS` | `CKR_SESSION_READ_WRITE_SO_EXISTS` |
| `C_SetAttributeValue`, object with `CKA_MODIFIABLE` false | `CKR_ATTRIBUTE_READ_ONLY` | `CKR_ACTION_PROHIBITED` |
| `CKA_LOCAL` and other attributes that the token sets, in a template | `CKR_TEMPLATE_INCONSISTENT` | `CKR_ATTRIBUTE_READ_ONLY` |
| value of a wrong size, unknown class, malformed date | `CKR_TEMPLATE_INCONSISTENT` | `CKR_ATTRIBUTE_VALUE_INVALID` |
| `C_DigestKey` with a key that is not a secret key | `CKR_KEY_TYPE_INCONSISTENT` | `CKR_KEY_INDIGESTIBLE` |
| unknown key type below the vendor range | accepted | `CKR_ATTRIBUTE_VALUE_INVALID` |
| secret key with `CKA_MODULUS` or other parts of a key pair | accepted | `CKR_TEMPLATE_INCONSISTENT` |
