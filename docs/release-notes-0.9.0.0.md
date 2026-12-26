# Haskoki 0.9.0.0 release notes

For the tools that test and watch PKCS#11 clients: your token can now give wrong
answers on request, looks like a smaller device, and says why it does not start.

This is the last release with new features for a long time. Later releases update
OpenSSL, GHC and the libraries. [One page](stable-names.md) lists the names and formats
that stay. Stores of 0.8 open without a migration.

```sh
docker run --rm --network none ghcr.io/mingulov/haskoki-demo:v0.9.0.0
```

## New

### Control a running token

- **More kinds of errors.** The control file can say "calls 3 to 5", "all functions",
  `C_Sign*`, or a vendor code. `report` does the work and then answers an error,
  `output` gives a wrong, short, empty or longer result, `crash` ends the process.
- **Wrong answers.** `attributes` makes an attribute missing, longer than the buffer or
  another value; `hide_mechanisms` leaves a mechanism out of the list.
- **Fewer mechanisms.** `mechanisms = [...]` makes a token that has only these. Three
  [example files](../examples/devices) have the limits of Google Cloud KMS, AWS
  CloudHSM and a YubiKey.
- **One token of several.** A table `[slot.1]` breaks one token while the others work.
- **Did my rule fire?** With the trace on, each rule that was used writes a line.
- `haskoki-ctl live drop-sessions` closes the sessions each time you call it.

See [live control](live-control.md).

### Set up a token

- **When the token does not open**, one line on stderr says which file, which setting and
  why. `HASKOKI_TRACE=FILE` alone turns the trace on, and `haskoki-ctl config check`
  finds the same problems before a client does.
- **Default places.** Without `HASKOKI_CONFIG` Haskoki reads
  `~/.config/haskoki/haskoki.toml`, then `/etc/haskoki/haskoki.toml`. A token directory
  can be moved or mounted elsewhere.
- Every `haskoki-ctl` command takes `--dir`, `--config` or the file that the module would
  read, and has `--help`.
- `token new --blank N` makes empty tokens for clients that call `C_InitToken`
  themselves. `--label` can be given more than once. `token new` also writes `token.env`
  for `docker run --env-file`, systemd and GitHub. `token show` says whether a PIN is
  locked.
- Lists in the configuration can go over several lines, 'single quotes' work.
- **GitHub workflows:** `uses: mingulov/haskoki@v0.9.0.0` sets up a token. The demo image
  runs any program, so GitLab can use it as it is, and has a moving tag `v0.9`. See
  [a test token in CI](use-in-ci.md).

### PKCS#11

- **AEAD messages.** `C_EncryptMessage`, `C_DecryptMessage` and the functions around them
  work with AES-GCM, AES-CCM and ChaCha20-Poly1305 as the standard says.
- **Authenticated key wrap** with AES-GCM and AES-CCM.
- **ECDH with the X9.63 KDF**, `CKM_HKDF_DERIVE` with an HMAC mechanism as PRF, PBKDF2 for
  every secret key type that can be derived.
- **Templates of keys** for wrap, unwrap, derive, encapsulate and decapsulate, and
  `CKA_WRAP_WITH_TRUSTED`.
- **Profile objects.** NSS lists certificates without a PIN.
- **A private key gives its public key** (`CKA_PUBLIC_KEY_INFO`), so `openssl req` works
  with pkcs11-provider 1.3.0 when only the private key is on the token.
- Data, certificate and trust objects take the attributes of PKCS#11 3.2 that clients use.
- Stream ciphers give out every byte in `C_EncryptUpdate` and `C_DecryptUpdate`.
- The [experimental external μ mechanism](clients.md#experimental-external-mu)
  signs and verifies a caller-supplied 64-byte μ. The OASIS PKCS 11 TC allocated
  `0x403C` in its working materials for v3.3.

### Inside

- Built with OpenSSL 4.1.1, SQLite 3.55.0 and GHC 9.14.2. The module uses its own SQLite,
  also in a program that brings another one.
- Tools such as p11scope find the function tables in the module file again.

## What to change when you come from 0.8

- **Relative paths** in a configuration count from the directory of that file, not from
  the working directory. `~` at the start of a path is an error.
- **A setting written twice** is an error, in the configuration and in the control file.
- **A search without a template** also finds the profile objects. Search for a class.
- **Keys wrapped with `C_WrapKeyAuthenticated`** by 0.8 used our own AES-CBC form. 0.9
  cannot unwrap them: unwrap them with 0.8 and wrap them again.
- **`haskoki-ctl`** refuses arguments that it does not know, with exit code 2. `doctor`,
  `store inspect`, `store reset`, `scenario run` and `--async-home` are gone. Use
  `store check`, `token show`, `token reset` and `live`.
- **`capabilities --json`, `token show --json` and the trace** have new field names, which
  now stay. The trace no longer has the fields that never said anything (`interface`,
  `mechanism`, `session`, `object`, `input_len`, `output_len`, `secret`).
- **Settings** that did nothing are no longer used. Files that have them still load, and
  `config check` names them. The private control entry `HASKOKI_Control` is gone; live
  control does the same under any client.
- **Key generators** for SKIPJACK, BATON, JUNIPER, CDMF, TWOFISH, GOST28147, RC5, SALSA20,
  the WTLS pre-master secret and SHA-512/t are gone: no mechanism could use such keys.
  Keys in a store stay readable.
- **`C_GetInfo`** gives the version of the function list that you call: 2.40, 3.0, 3.1 or
  3.2.
- **Return values.** A wrong key length or a malformed value in a template answers
  `CKR_ATTRIBUTE_VALUE_INVALID` (it was `CKR_TEMPLATE_INCONSISTENT`); an empty signature or
  a one-time password of another length `CKR_SIGNATURE_LEN_RANGE` (`CKR_SIGNATURE_INVALID`);
  `C_DeriveKey` and `C_GenerateKey` with a mechanism that cannot do it
  `CKR_MECHANISM_INVALID`; a derived key over the maximum `CKR_KEY_SIZE_RANGE`; an unknown
  ML-KEM, ML-DSA or SLH-DSA parameter set `CKR_PARAMETER_SET_NOT_SUPPORTED`.
- **A wrong `CKA_CHECK_VALUE` or `CKA_PUBLIC_KEY_INFO`** in a template is refused with
  `CKR_ATTRIBUTE_VALUE_INVALID`; 0.8 ignored it. Leave the attribute out, or give it
  empty.
- **The way back.** 0.8 cannot open a store after you used a new attribute, a key template
  or a blank token.
- The `shell` command of the image makes its token with `token new`. For a session made
  with 0.8 keep `-e HASKOKI_CONFIG=/out/session-XXXXXXXX/backend.toml`.
- **From source:** the developer image is `haskoki-dev`; a native build needs SQLite in
  `/opt/sqlite`. Pages for developers are in `docs/dev/`.

## Fixed

- `C_SignMessage` and the other message calls without a parameter use the one of the init
  call. HMAC with a chosen length failed.
- The SSL 3.0 MACs accepted keys of a wrong type.
- `CKM_PBE_SHA1_RC4_128` and `CKM_PBE_SHA1_RC4_40` ignore `pInitVector`.
- `C_GetMechanismInfo` gives a key size range for the mechanisms that said 0 to 0.
- A module built with one release of OpenSSL 4.1 starts with another one.
