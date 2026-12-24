# Will my client work?

The test suites of other PKCS#11 projects, run against the x86-64 bundle of
Haskoki 0.8.0.0 with a new SQLite token on Ubuntu 26.04 (OpenSSL 3.5.5). The
numbers are the suites' own counts.

| Project | Version | Passed | Failed | Skipped | Why tests fail |
| --- | --- | --- | --- | --- | --- |
| python-pkcs11 | 0.10.1 | 151 | 3 | 9 | [expectations](#expectations-of-the-suites), [ML-KEM](#not-served) |
| pkcs11-provider (OpenSSL 3) | 1.3.0 | 25 | 10 | 2 | [fork](#fork), [stream ciphers](#stream-ciphers-in-parts), [not served](#not-served), [expectations](#expectations-of-the-suites) |
| rust-cryptoki | 0.12.1 | 89 | 16 | 2 | [not served](#not-served), [defaults](#defaults), [expectations](#expectations-of-the-suites) |
| miekg/pkcs11 (Go) | 1.1.2 | 28 | 1 | 0 | [expectations](#expectations-of-the-suites) |
| crypto11 (Go) | 2.0.4 | 622 | 1 | 1 | [PIN lock](#defaults) |
| libp11 (engine and provider) | 0.4.21 | 48 | 4 | 1 | [fork](#fork) |
| `pkcs11-tool --test` (OpenSC) | 0.27.0~rc1 | no errors | | | |

Java and GnuTLS: [client portfolio](client-portfolio.md) and
[supported hosts](../SUPPORTED-HOSTS.md).

## Fork

A child of a process that called `C_Initialize` has to call `exec` before it uses
the module; its own `C_Initialize` answers `CKR_GENERAL_ERROR`. What a server that
forks its workers can do: [pre-fork servers](pre-fork.md).

## Stream ciphers in parts

AES-OFB gives its whole output in the final call. The standard allows it, but
OpenSSL has room for one block there, so `openssl enc` through pkcs11-provider
fails with "bad encrypt" for more than 16 bytes. AES-CTR and AES-CFB hold back
only an incomplete block and work. One-part calls are fine.

## Not served

These answer `CKR_MECHANISM_PARAM_INVALID` unless noted.

- EdDSA with a context or prehash for a key whose `CKA_EC_PARAMS` is the OID; the
  standard gives these to keys made with the curve name. pkcs11-provider makes its
  keys with the OID, `pkcs11-tool --key-type EC:edwards25519` with the name.
- ECDH with a key derivation function other than `CKD_NULL` (`openssl cms` with
  EC keys).
- `C_MessageEncryptInit` and `C_MessageDecryptInit` with AES-GCM or
  ChaCha20-Poly1305. TLS works with a key and certificate in the token; it does
  not when pkcs11-provider has to do every operation of the connection.
- An AES-GCM IV longer than 128 bytes.
- ML-KEM into an AES-128 key (`CKR_TEMPLATE_INCONSISTENT`).

## Defaults

- Three wrong PINs lock the user PIN. `pin_tries = 0` in the configuration never
  locks it.
- `C_CreateObject` makes a secret or private key that is not extractable, unless
  the template says so. `CKM_EXTRACT_KEY_FROM_KEY` refuses such a key, and a key
  derived from it by concatenation or XOR is not shorter and not extractable.
- A key made without `CKA_SIGN`, `CKA_ENCRYPT` and so on can do what its type
  allows. An AES key can sign, because AES-CMAC exists.
- `C_InitToken` wants the SO PIN of the token (5678, or `--so-pin` of `token new`),
  and refuses the label of another token (`CKR_ARGUMENTS_BAD`). A new label stays:
  `tokens.labels` in the configuration counts only when a token is made.

## Java

SunPKCS11 needs two lines in its configuration, because of the defaults above. The
first is for Diffie-Hellman, the second for wrapping secret keys that Java created:

```
attributes(generate,CKO_PRIVATE_KEY,CKK_DH) = { CKA_DERIVE = true }
attributes(*,CKO_SECRET_KEY,*) = { CKA_EXTRACTABLE = true }
```

`AES/KW/NoPadding` and `AES/KWP/NoPadding` work. `AES/KW/PKCS5Padding` does not: it uses
the deprecated `CKM_AES_KEY_WRAP_PAD`, which is the same as `CKM_AES_KEY_WRAP_KWP` here.

## Expectations of the suites

Not limits of Haskoki: a test for the manufacturer name "SoftHSM", tests that want
another return code or a call to be missing, or `C_GetInfo` of the 2.40 function
list to say 3.x.

## Run them yourself

```sh
haskoki-ctl token new --dir token --label "Test Token"   # see the table
. token/env.sh
```

| Suite | Token | How to point it at Haskoki |
| --- | --- | --- |
| python-pkcs11 | any | `PKCS11_MODULE=$HASKOKI_MODULE`, `PKCS11_TOKEN_LABEL`, `PKCS11_TOKEN_PIN`, `PKCS11_TOKEN_SO_PIN` |
| pkcs11-provider | made by a setup script like its `softhsm-init.sh` | add the script to `tests/setup.sh` and `tests/meson.build`; run with `--num-processes 1`; RSA 3072 in place of 3092 |
| rust-cryptoki | `--label "Test Token" --so-pin abcdef654321 --user-pin fedcba123456` | `TEST_PKCS11_MODULE=$HASKOKI_MODULE cargo test --no-fail-fast --tests -- --test-threads=1 --skip wait_for_slot_event` |
| miekg/pkcs11 | default | `SOFTHSM_LIB=$HASKOKI_MODULE go test .` |
| crypto11 | labels `haskoki-demo`, `token1`, `token2` in the configuration | `PKCS11_MODULE=$HASKOKI_MODULE PKCS11_PIN=1234 PKCS11_TOKEN_LABEL=haskoki-demo CRYPTO11_PROVISION=0 go test .` |
| libp11 | written by the tests | in `tests/common.sh` set `MODULE`, and let `init_card` write the labels into a Haskoki configuration instead of calling `softhsm2-util` |
