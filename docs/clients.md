# Will my client work?

The test suites of other PKCS#11 projects, run against the x86-64 bundle of
Haskoki 0.9.0.0 with a new SQLite token on Ubuntu 26.04 (OpenSSL 3.5.5). The
numbers are the suites' own counts.

| Project | Version | Passed | Failed | Skipped | Why tests fail |
| --- | --- | --- | --- | --- | --- |
| python-pkcs11 | 0.10.1 | 150 | 4 | 9 | [expectations](#expectations-of-the-suites), [ML-KEM](#not-served) |
| pkcs11-provider (OpenSSL 3) | 1.3.0 | 29 | 6 | 2 | [fork](#fork), [not served](#not-served), [expectations](#expectations-of-the-suites) |
| rust-cryptoki | 0.12.1 | 93 | 12 | 2 | [not served](#not-served), [defaults](#defaults), [expectations](#expectations-of-the-suites) |
| miekg/pkcs11 (Go) | 1.1.2 | 28 | 1 | 0 | [expectations](#expectations-of-the-suites) |
| crypto11 (Go) | 2.0.4 | 622 | 1 | 1 | [PIN lock](#defaults) |
| libp11 (engine and provider) | 0.4.21 | 48 | 4 | 1 | [fork](#fork) |
| `pkcs11-tool --test` (OpenSC) | 0.27.0~rc1 | no errors | | | |
| NSS (`selfserv` with `tstclnt`) | 3.120 | 6 | 1 | 0 | [NSS](#nss) |

Java and GnuTLS: [client portfolio](client-portfolio.md) and
[supported hosts](../SUPPORTED-HOSTS.md).

## Fork

A child of a process that called `C_Initialize` has to call `exec` before it uses
the module; its own `C_Initialize` answers `CKR_GENERAL_ERROR`. What a server that
forks its workers can do: [pre-fork servers](pre-fork.md).

## Stream ciphers in parts

AES-CTR, AES-CFB, AES-OFB and ChaCha20 give out as many bytes as each call gets,
so `openssl enc` through pkcs11-provider works for every length. RC4 still gives
its whole output in the final call.

## NSS

One TLS connection for each suite, with the server's RSA key and certificate in the
token.

- These work, and the token also derives and uses the traffic keys:
  `TLS_RSA_WITH_AES_128_GCM_SHA256`, `TLS_RSA_WITH_AES_256_GCM_SHA384`,
  `TLS_RSA_WITH_AES_128_CBC_SHA` and `TLS_RSA_WITH_3DES_EDE_CBC_SHA` with TLS 1.2.
- These work, and the token only signs: `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` and
  TLS 1.3.
- TLS 1.1 with RSA key exchange fails: NSS gives `CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE`
  the hash `CKM_TLS_PRF`, which the standard does not have there.

For the CBC suites NSS gives `CKM_SHA_1_HMAC` the MAC length as a parameter. The
standard has no parameter here. The plain `CKM_*_HMAC` mechanisms accept exactly
their full MAC length and then work as without a parameter.

For AES-GCM and ChaCha20-Poly1305 NSS uses the message functions: one
`C_MessageEncryptInit` without a parameter, then `C_EncryptMessage` for each TLS record.

A derived key of the type `CKK_GENERIC_SECRET` or `CKK_HKDF` without `CKA_VALUE_LEN`
takes all that the mechanism gives. The standard wants
an error for `CKM_CONCATENATE_BASE_AND_KEY` and its like, but NSS joins the two secrets of
a hybrid TLS handshake this way. HKDF takes a base key of any length for the same reason:
the standard asks for the length of the hash, but TLS 1.3 starts from 32 bytes with
SHA-384 and from 64 with a hybrid group.

`C_WrapKeyAuthenticated` and `C_UnwrapKeyAuthenticated` work with AES-GCM and AES-CCM
and `CK_GCM_MESSAGE_PARAMS` or `CK_CCM_MESSAGE_PARAMS`: the wrapped key is the
ciphertext alone, and the tag goes through the structure. The IV can be the caller's,
`CKG_GENERATE` or `CKG_GENERATE_RANDOM`; a counter generator answers
`CKR_MECHANISM_PARAM_INVALID`, because a wrap has no operation to count in. An unwrap
without `CKA_KEY_TYPE` makes a generic secret key.
`C_WrapKey` does not take AES-GCM or AES-CCM, so they do not have `CKF_WRAP`.

HOTP keys have the class `CKO_OTP_KEY` and the `CKA_OTP_...` attributes of the standard.
The key keeps its counter in `CKA_OTP_COUNTER`:

- `C_SignInit` without `CK_OTP_COUNTER` takes the counter of the key and moves it on. So no
  two signatures use the same counter, also with several threads or processes on one store
  and after a restart. A signature that you start and do not finish skips its value. A
  write-protected token answers `CKR_TOKEN_WRITE_PROTECTED`, and after the last counter
  comes `CKR_KEY_EXHAUSTED`.
- A `CK_OTP_COUNTER` of the caller is used as it is and leaves the key alone. With
  `CKA_OTP_COUNTER_REQUIREMENT` the key can insist on one (`CK_OTP_PARAM_MANDATORY`) or
  ignore it (`CK_OTP_PARAM_IGNORED`).
- `C_VerifyInit` always needs a `CK_OTP_COUNTER`, as the standard says.
- `CKA_OTP_LENGTH` is the default length, 6 to 8 digits. The values are decimal; another
  format, `CKF_NEXT_OTP` and `CKF_EXCLUDE_COUNTER` are refused.
- `C_SetAttributeValue` can set the counter, but not for a sensitive or unextractable key.

`CKM_HOTP_KEY_GEN` makes such a key, or one of the class `CKO_SECRET_KEY` if the template
says so. HOTP keys of that class work as in 0.9: they have no counter, so every call names
one.

## Experimental mechanisms proposed for PKCS #11 v3.3

These mechanisms follow a working draft, so a number or a structure can still change.
They are on by default; `experimental_mechanisms = false` switches them off:

- `CKM_KMAC128` (`0x1E`) and `CKM_KMAC256` (`0x22`): single-part and multipart
  sign/verify over `CK_KMAC_PARAMS`. The params-carried key handle must equal
  the init handle; the tag length runs 1..256 bytes (0 selects XOF mode and is
  refused); the customization is NULL+0 or up to 512 bytes; verification takes
  only the exact length. Keys run 4..512 bytes; anything else refuses at init
  with `CKR_KEY_SIZE_RANGE`. Keys are `CKK_GENERIC_SECRET` or `CKK_KMAC`
  (create the latter
  with `C_CreateObject` and `CKA_VALUE`; the draft defines no KMAC generator).
- `CKM_IKE2_PRF_MULTI_KEY_DERIVE` (`0x54`): one multi-key IKEv2 PRF/PRF+
  derivation per call over the base plus a caller SK array of generic-secret
  or HMAC keys (`CK_IKE2_PRF_MULTI_KEY_DERIVE_PARAMS`: HMAC PRF id, PRF+
  flag, SK handle array, initiator/responder nonces). The derived total caps at 255 PRF
  outputs. Without `CKA_VALUE_LEN` in the template the call refuses with
  `CKR_TEMPLATE_INCOMPLETE`.
- `CKM_IKE2_PRF_RESUME_DERIVE` (`0x55`): one fixed-width resumption derivation
  per call over the base plus nonces (`CK_IKE2_PRF_RESUME_DERIVE_PARAMS`: HMAC
  PRF id and the two nonces); a `CKA_VALUE_LEN` contradicts the row and refuses with
  `CKR_TEMPLATE_INCONSISTENT`.
- `CKM_ML_DSA_EXTERNAL_MU_GEN` (`0x403B`): the FIPS 204 μ producer as a digest
  over `CK_MU_GEN_PARAMS`: exactly one of an ML-DSA key handle, public or
  private (any served set; the private half reads TR at bytes 64..127 of
  its expanded key), or an explicit 64-byte TR, plus a context
  of 0..255 bytes. Single-part and multipart serve; dual digest operations
  refuse.
- `CKM_HASKOKI_SSH_KDF` (`0x80535348`, a vendor id: no OASIS allocation
  exists): the proposed SSH key derivation over `CK_SSH_KDF_PARAMS` (hash
  mechanism, derived-key type 1..6, exchange hash, session id) from a
  `CKK_GENERIC_SECRET` base holding the raw shared secret. Client/server IV
  selectors yield readable material (`CKO_DATA` or a forced-readable generic
  secret); ENC/MAC selectors fill `CKA_ENCRYPT`/`CKA_DECRYPT` or
  `CKA_SIGN`/`CKA_VERIFY` (an explicit false refuses with
  `CKR_TEMPLATE_INCONSISTENT`) and take an explicit key type or default to
  generic. The total caps at 255 hash blocks.
- Read-only `CKO_MECHANISM` objects, one per served mechanism, carrying
  `CKA_MECHANISM_TYPE`, `CKA_FLAGS` (the `CK_MECHANISM_INFO.flags` mirror)
  and `CKA_SUPPORTED_PARAMETER_SETS` (the actual sets: ML-DSA/ML-KEM 1..3,
  SLH-DSA 1..12, empty elsewhere). Only a search that names their class or a
  mechanism type finds them, so a search for all objects does not list them;
  creation, copy, set and destroy refuse.

`pkcs11-proxy-ng` 0.4.0 does not know the parameters of the KMAC, IKEv2 and mu mechanisms and
refuses them ([#94](https://github.com/mingulov/pkcs11-proxy-ng/issues/94)).

Switched off, every id above stays out of discovery and refuses with
`CKR_MECHANISM_INVALID`, and no mechanism objects are found. Every other
prospective id (SHAKE digest, composite, FrodoKEM) is undiscoverable and
refused either way;
the [coverage report](coverage.md#experimental-mechanisms-proposed-pkcs-1133)
names each row and its reason. These names are not covered by
[what stays stable](stable-names.md).

<a id="experimental-external-mu"></a>
## External mu (stable-number extension)

`CKM_ML_DSA_EXTERNAL_MU` signs and verifies a caller-supplied 64-byte μ in one
part. The OASIS PKCS 11 TC [allocated `0x403C`](https://github.com/oasis-tcs/pkcs11/blob/b5ecd251d63ec4bb6a73d9677c4099bcd03c18e6/working/identifier_db/raw_ids.db#L530-L531)
for this mechanism. The [working text for v3.3](https://github.com/oasis-tcs/pkcs11/blob/b5ecd251d63ec4bb6a73d9677c4099bcd03c18e6/working/doc/spec/ml_dsa.md#L364-L406)
may change. The mechanism is outside the published v3.2 specification, and it
is served by its stable number, not as an experiment: the switch does not change it.
It takes the parameter of `CKM_ML_DSA` to pick the hedge, with an empty context,
because the context is already in mu. The producer row
`CKM_ML_DSA_EXTERNAL_MU_GEN` (`0x403B`) is under
`experimental_mechanisms` (see above).

## Profiles

A token advertises Baseline Provider, Extended Provider and Authentication
Token through read-only `CKO_PROFILE` objects. It also advertises Public
Certificates Token when the certificate and key visibility rules below
allow it. See [PKCS #11 Profiles Version 3.2, sections 5 and 6](https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/os/pkcs11-profiles-v3.2-os.html)
for the requirements behind each claim.

NSS looks for the Public Certificates Token profile, and then `certutil -L` and
`cmsutil -E` ask for no PIN. That object is absent while the token holds a
certificate with `CKA_PRIVATE` true, or a certificate whose private key cannot be
found without a login (neither the private nor the public key with the same
`CKA_ID` has `CKA_PRIVATE` false). A program cannot create profile objects.

## Templates of keys

A key can carry templates for the keys that it makes or wraps:

- `CKA_WRAP_TEMPLATE`: `C_WrapKey` refuses a key that does not match with
  `CKR_KEY_HANDLE_INVALID`. The rules are those of a search, so an attribute that
  the key does not have, or does not reveal, is a mismatch.
- `CKA_UNWRAP_TEMPLATE`, `CKA_DERIVE_TEMPLATE`, `CKA_ENCAPSULATE_TEMPLATE` and
  `CKA_DECAPSULATE_TEMPLATE`: the new key gets these attributes. A template of the
  caller that wants another value is refused with `CKR_TEMPLATE_INCONSISTENT`.

They are given when the key is made and do not change later. The templates in one
call have at most 64 attributes and 4 MiB together, and are nested at most four deep.

A key with `CKA_WRAP_WITH_TRUSTED` true can be wrapped only with a key that has
`CKA_TRUSTED` true (`CKR_KEY_NOT_WRAPPABLE` otherwise), and only the security officer
sets `CKA_TRUSTED`.

## Not served

These answer `CKR_MECHANISM_PARAM_INVALID` unless noted.

- EdDSA with a context or prehash for a key whose `CKA_EC_PARAMS` is the OID; the
  standard gives these to keys made with the curve name. pkcs11-provider makes its
  keys with the OID, `pkcs11-tool --key-type EC:edwards25519` with the name.
- A message (`C_EncryptMessageBegin` and `Next`) with AES-GCM, AES-CCM or
  ChaCha20-Poly1305 gives all its output with the last part, for decryption
  because the tag is checked first. A buffer that holds only the last part gets
  `CKR_BUFFER_TOO_SMALL`; the call can be repeated with a larger one.
- ML-KEM into an AES-128 key (`CKR_TEMPLATE_INCONSISTENT`).

The whole list is in the [walkthrough](demo-walkthrough.md#optional-parts-that-are-not-served).

ECDH has all key derivation functions of the standard, so `openssl cms` and NSS
`cmsutil` decrypt S/MIME mail with an EC key on the token.

## A token that can do less

Haskoki serves more than most devices. To see what the client does on a smaller
token, list what that token has in the [control file](live-control.md):

```sh
haskoki-ctl live set mechanisms CKM_RSA_PKCS_KEY_PAIR_GEN,CKM_RSA_PKCS,CKM_SHA256
```

Every other mechanism, here RSA-PSS and all of EC, now answers `CKR_MECHANISM_INVALID`.

Key sizes narrow the same way. A token that only makes P-256 and P-384
keys, and RSA keys of 2048 or 3072 bits:

```sh
haskoki-ctl live set gen_ec_curves P-256,P-384
haskoki-ctl live set gen_rsa_sizes 2048,3072
```

`C_GetMechanismInfo` then reports 256 to 384 bits for
`CKM_EC_KEY_PAIR_GEN` and 2048 to 3072 for
`CKM_RSA_PKCS_KEY_PAIR_GEN`. Generating P-521 answers
`CKR_CURVE_NOT_SUPPORTED`, RSA-4096 `CKR_KEY_SIZE_RANGE`, and nothing
is created. Keys that are already there, imports and every other
mechanism work as before. Details are on the
[control file](live-control.md#generation-allowlists) page.

## Defaults

- Three wrong PINs lock the user PIN. `haskoki-ctl store unlock` unlocks it, and
  `pin_tries = 0` in the configuration never locks it.
- `C_CreateObject` makes a secret or private key that is not extractable, unless
  the template says so. A key made from its bytes (`CKM_EXTRACT_KEY_FROM_KEY`,
  concatenation, XOR) is not extractable either, and
  one of less than 8 bytes is refused. Still, whoever may derive from a key with these
  mechanisms can find its value, for example by a concatenation with known bytes. This is how
  the standard has it; a key with `CKA_DERIVE` false does not give its bytes.
- A key made without `CKA_SIGN`, `CKA_ENCRYPT` and so on can do what its type
  allows. An AES key can sign, because AES-CMAC exists.
- A private key answers `CKA_PUBLIC_KEY_INFO`, computed from the key itself. So
  `openssl pkey -pubout` and `openssl req -new -x509` work with pkcs11-provider
  1.3.0 when the token has only the private key. pkcs11-provider 1.1 does not ask
  for this attribute: with it only RSA keys work this way, and other keys need
  the public key object.
- `C_InitToken` on a [blank token](configuration.md#a-blank-token) (`token new --blank 1`)
  takes any SO PIN, on another one it wants the SO PIN of the token (5678, or `--so-pin` of `token new`),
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
another return code or a call to be missing, a test that expects a search without a
template to find no profile objects.

## Run them yourself

```sh
haskoki-ctl token new --dir token --label "Test Token"   # see the table
. token/env.sh
```

| Suite | Token | How to point it at Haskoki |
| --- | --- | --- |
| python-pkcs11 | any | `PKCS11_MODULE=$HASKOKI_MODULE`, `PKCS11_TOKEN_LABEL`, `PKCS11_TOKEN_PIN`, `PKCS11_TOKEN_SO_PIN` |
| pkcs11-provider | made by a setup script like its `softhsm-init.sh` | add the script to `tests/setup.sh` and `tests/meson.build`; run with `--num-processes 1 -t 20` (`skey` starts `openssl` 800 times); RSA 3072 in place of 3092 |
| rust-cryptoki | `--label "Test Token" --so-pin abcdef654321 --user-pin fedcba123456` | `TEST_PKCS11_MODULE=$HASKOKI_MODULE cargo test --no-fail-fast --tests -- --test-threads=1 --skip wait_for_slot_event` |
| miekg/pkcs11 | default | `SOFTHSM_LIB=$HASKOKI_MODULE go test .` |
| crypto11 | labels `haskoki-demo`, `token1`, `token2` in the configuration | `PKCS11_MODULE=$HASKOKI_MODULE PKCS11_PIN=1234 PKCS11_TOKEN_LABEL=haskoki-demo CRYPTO11_PROVISION=0 go test .` |
| libp11 | written by the tests | in `tests/common.sh` set `MODULE`, and let `init_card` write the labels into a Haskoki configuration instead of calling `softhsm2-util` |
