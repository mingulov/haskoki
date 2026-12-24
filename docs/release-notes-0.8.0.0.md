# Haskoki 0.8.0.0 release notes

A token for your own tests: it runs on more systems, is ready in one step, and
fails when you ask it to. Stores written by 0.7.x work without a migration.

```sh
docker run --rm --network none ghcr.io/mingulov/haskoki-demo:v0.8.0.0
```

## New

- **One bundle for current Linux systems**, for x86-64 and ARM (aarch64): glibc
  2.34 or newer, that is Ubuntu 22.04, Debian 12, RHEL 9 and later. 0.7 needed
  glibc 2.43. The demo image runs on both architectures under one tag.
- **Live control.** One small file changes a loaded token while your client uses
  it: the third `C_Sign` fails, a call takes half a second longer, all sessions are
  gone, the token is pulled and put back, the token is write-protected, a session or
  object limit is reached, the PIN has to be changed. The client needs no change.
  `haskoki-ctl live` edits the file. See [live control](live-control.md).
- **A ready token in one step.** `haskoki-ctl token new` makes the configuration,
  the store, PINs, keys and certificates, and can import PEM files. `token show`
  lists what a token holds, `token reset` puts it back as it was. See
  [a test token in CI](use-in-ci.md).
- **Several processes on one token.** Programs can use one SQLite store at the same
  time; a change by one is seen by the others at their next call.
- **The rest of the 3.x functions**: `C_VerifySignatureInit`, `C_VerifySignature`,
  `C_VerifySignatureUpdate`, `C_VerifySignatureFinal`, `C_LoginUser` and
  `C_GetSessionValidationFlags`.
- **EdDSA with context and prehash.** A key made with the curve name
  `edwards25519` or `edwards448` in `CKA_EC_PARAMS` signs with Ed25519, Ed25519ctx,
  Ed25519ph, Ed448 or Ed448ph, as `CK_EDDSA_PARAMS` says. A key made with the OID is
  always in pure mode, as before. `CKA_EC_PARAMS` reads back in the form that was
  given, also for `curve25519` and `curve448`.
- HKDF with the extract stage alone; for SP 800-108 the length of all segments and
  the optional counter; HMAC keys of up to 1024 bytes can be generated.
- Slot 0 can have any label, and `pin_tries` sets how many wrong PINs lock.
- Pages about [clients whose tests run against Haskoki](clients.md),
  [pre-fork servers](pre-fork.md) and [p11scope](p11scope-trace.md).

## Changes you may notice

- **Usage attributes.** A key made without `CKA_SIGN`, `CKA_DECRYPT`, `CKA_WRAP` and
  so on can now do everything that its class and type have a mechanism for, whether
  it was imported, generated, unwrapped or derived. Imported, unwrapped and derived
  keys could do nothing before, and generated keys also got uses that they do not
  have. `CKA_DERIVE` and `CKA_PRIVATE` are still false by default. Stored keys do not
  change.
- **`CKA_ALWAYS_AUTHENTICATE`** is for private objects only. A key with it becomes
  private when the template does not name `CKA_PRIVATE`; `CKA_PRIVATE` false, or the
  mark on a public key, is refused with `CKR_TEMPLATE_INCONSISTENT`.
- **CAST3 keys** are 1 to 8 bytes. `CKM_PBE_MD5_CAST3_CBC` made a 10-byte key; a
  stored one answers `CKR_KEY_SIZE_RANGE`.
- **Return values.** A bad IV or parameter in `C_WrapKey` and `C_UnwrapKey` answers
  `CKR_MECHANISM_PARAM_INVALID`, malformed EC parameters in `C_CreateObject`
  `CKR_DOMAIN_PARAMS_INVALID`, an RSA key size out of range in `C_GenerateKeyPair`
  `CKR_ATTRIBUTE_VALUE_INVALID`, one object too many `CKR_DEVICE_MEMORY` (it was
  `CKR_HOST_MEMORY`).
- **SP 800-108.** The PRF input follows the order and byte order that the caller
  lists, and each additional key starts a new PRF output, as the standard says.
  Additional keys therefore differ from those of 0.7. A counter format on the
  iteration variable of the feedback and double-pipeline modes is refused; it was
  ignored.
- **PIN flags.** `CKF_USER_PIN_COUNT_LOW` is set after any wrong PIN,
  `CKF_USER_PIN_FINAL_TRY` when one more locks the PIN.
- **The store.** Processes of 0.7 and 0.8 cannot use one store at the same time; the
  second is refused. A store on NFS is not supported. A call that writes waits for
  other processes, up to a minute. The setting `storage.allow_env_seams` has no
  effect any more.
- `libhaskoki.so` exports only the PKCS#11 functions and its own functions, whose
  names start with `haskoki_`, `HASKOKI_` or `hsk_`.

## Fixed

- The combined calls `C_SignEncryptUpdate` and `C_DecryptVerifyUpdate` failed when
  one of their two keys had `CKA_ALWAYS_AUTHENTICATE`.
- `CKM_PUB_KEY_FROM_PRIV_KEY` ignored the `CKA_ALLOWED_MECHANISMS` of its key.
- Destroyed objects stayed readable in the database file. They are now overwritten.
- HKDF looked at the salt fields without the extract stage, and at the info fields
  without the expand stage.
- `C_GetInfo` left bytes of the stack in the gaps of `CK_INFO`.

## Known limits

- GnuTLS 3.8.9 (Debian 13) cannot load the module directly. It works when p11-kit
  runs the module in a process of its own, see
  [supported hosts](../SUPPORTED-HOSTS.md#gnutls-389-debian-13).
- A forked child has to call `exec` before it uses the module, or use
  pkcs11-proxy-ng. See [pre-fork servers](pre-fork.md).
