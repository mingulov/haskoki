# Haskoki 0.10.0.0 release notes

Answers every open report about 0.9, is faster and smaller with large inputs, and lets you
try mechanisms that are proposed for PKCS#11 3.3.

```sh
docker run --rm --network none ghcr.io/mingulov/haskoki-demo:v0.10.0.0
```

Stores of 0.9 open without a migration, and 0.9 opens a store that 0.10 wrote,
unless an OTP key with its `CKA_OTP_...` attributes is in it: then 0.9 says that a newer
version wrote the store, and leaves it as it is.

## New

### For tests of clients

- **A wrong call does not end your program.** An address that is not there, or that cannot
  be written when it has to be, answers `CKR_ARGUMENTS_BAD`, also inside templates.
  Inside the parameters of a mechanism it is `CKR_MECHANISM_PARAM_INVALID`, or
  `CKR_ARGUMENTS_BAD` in `C_DeriveKey`. A callback has to point to code. 0.9 crashed.
  Under valgrind only NULL and the like are refused: valgrind reports other false
  addresses itself.
  What the module cannot see is a length that is too long for its buffer while the memory
  after it belongs to your program too, and a callback that points to other code.
- **Async jobs on your pace.** `async_pending_polls` in the control file says how many
  times `C_AsyncComplete` answers `CKR_PENDING`. `C_Sign` with `CKM_SHA256_HMAC` and
  `CKM_SHA256_RSA_PKCS` runs as a job too. Every token of a SQLite store can save a digest
  job and resume it, not only the first. See the
  [example](../examples/async-pending/async-pending.c).
- **A device that makes few keys.** `gen_rsa_sizes` and `gen_ec_curves` limit what
  `C_GenerateKeyPair` makes, for all tokens or for one.
- **Failover.** `haskoki-ctl token new --seed-token NAME` and `seed-labels` of the GitHub
  action put keys on the tokens that you name, other keys on each.
- **Which rule was it?** A rule in the trace names the slot, the rule, its place in the
  list and the number of the call.
- **Which calls came in?** `HASKOKI_CALLS=FILE` counts every call per function, return code
  and mechanism, with a summary at each `C_Finalize`. `HASKOKI_CALL_LOG=FILE` writes a line
  for each call, in order. See [the record of calls](call-record.md).
- **Certificates to choose from.** The example `cert-select` in the bundle and the image
  makes a token with a current, an expired and an unpaired certificate.

See [live control](live-control.md) and [a test token in CI](use-in-ci.md).

### More of the standard

- **ECDH** has the functions of SP 800-56A (`CKD_SHA1_KDF_SP800` to `CKD_SHA3_512_KDF_SP800`)
  and BLAKE2b, **X9.42 DH** has `CKD_SHA1_KDF_ASN1` and `CKD_SHA1_KDF_CONCATENATE`.
- **HKDF** takes a key as the salt (`CKF_HKDF_SALT_KEY`) and MD5, RIPEMD-160 and SHA-3 as
  the hash.
- **IKE:** `CKM_IKE_PRF_DERIVE` with `bRekey`, `CKM_IKE2_PRF_PLUS_DERIVE` with a seed key.
- **ChaCha20** in its original form, with a nonce and a counter of 64 bits.
- **AES-GCM and GMAC** with an IV of any length. The limit was 128 bytes. An IV that the
  message functions generate has up to 256 bytes.
- **OAEP** with SHA-512/224 and SHA-512/256, **SP 800-108** with triple DES CMAC, **PBKDF2**
  with up to 16,777,216 iterations, more than 15 times faster.
- **Several keys in one call** (SP 800-108): when one template is wrong, the handle of that
  key becomes `CK_INVALID_HANDLE`.
- `C_WrapKey` takes public keys, `CKM_PUB_KEY_FROM_PRIV_KEY` every EC key, and
  `CKA_VALUE` of a data object can be changed.

### OTP keys

HOTP keys can have the class `CKO_OTP_KEY` with the `CKA_OTP_...` attributes. The key keeps
its counter: each `C_Sign` without a counter of the caller gets the next value of RFC 4226,
also across threads, processes and restarts. See [clients](clients.md).

### Proposed for PKCS#11 3.3

The token also has `CKM_KMAC128`, `CKM_KMAC256`,
`CKM_IKE2_PRF_MULTI_KEY_DERIVE`, `CKM_IKE2_PRF_RESUME_DERIVE`,
`CKM_ML_DSA_EXTERNAL_MU_GEN`, `CKM_HASKOKI_SSH_KDF` and read-only mechanism objects. They
follow a working draft of OASIS of 2026-11-18 and can change. They are on by default;
`experimental_mechanisms = false` hides and refuses them. `haskoki-ctl capabilities` lists them. A search finds the mechanism objects
only when it names their class or a mechanism type. See [clients](clients.md#experimental-mechanisms-proposed-for-pkcs-11-v33).

### Inside

- **Large inputs.** A digest of 16 MiB in one call needs 76 MB of memory, it was 1.2 GB.
  Calls with many parts take time in proportion to the data.
- **Short calls.** Digests, MACs and ciphers of 1 KiB take about a tenth of the time
  they took in 0.9, or less. To destroy an object costs the same in a full token as in an empty one.
- **P-384 and P-521** sign several times faster: OpenSSL is built with its fast code for them.
- **A store shared by several processes.** A write costs the same in a full store as in an
  empty one, and another process reads only what changed.
- HMAC in parts has no limit of 16 MiB any more.
- The demo image has pkcs11-proxy-ng 0.4.0 and pkcs11-check 0.5.1.
- Every rule of the module now lives in one place. It has about 11,000 lines less than 0.9.

## What to change when you come from 0.9

- **HKDF** takes a base key of type generic secret or HKDF only. HMAC keys answer
  `CKR_KEY_TYPE_INCONSISTENT`. The key can have any length, as in RFC 5869 and in 0.9.
- **HKDF** takes a salt and an info string over 64 KiB. They were refused.
- **`C_CreateObject` needs `CKA_KEY_TYPE`** for every key: `CKR_TEMPLATE_INCOMPLETE`.
- **The USDT probes** are off until the configuration has `usdt = true`; no other build is
  needed. In 0.9 they always fired, which cost time in each call. Set it before you use
  `crau-agent` or `bpftrace`. A build from source has the probes too now, and the Cabal
  flag `usdt` is gone. See [USDT](usdt.md).
- **The value of a new key in its template**, such as `CKA_VALUE`, `CKA_MODULUS`,
  `CKA_PRIVATE_EXPONENT` or `CKA_EC_POINT`, is refused with `CKR_TEMPLATE_INCONSISTENT` when
  the key is generated, unwrapped or derived. 0.9 ignored it.
- **Attributes for the use of a key** (`CKA_SIGN`, `CKA_ENCRYPT`, ...) on data,
  certificates and domain parameters answer `CKR_TEMPLATE_INCONSISTENT` in
  `C_CreateObject` and `CKR_ATTRIBUTE_READ_ONLY` in a change or a copy.
- **Dates** of keys and certificates must be empty or a `CK_DATE`: 8 digits, a year from 1900, month
  01 to 12, day 01 to 31. Keys follow this also when they are generated, derived or unwrapped:
  `CKR_ATTRIBUTE_VALUE_INVALID`. `C_SetAttributeValue` and `C_CopyObject` can give a key other dates.
- **AES-GMAC** is no mechanism of the message functions: `CKR_MECHANISM_INVALID`. The standard has
  no message parameter for it, and the one IV of an Init served several messages.
- **`C_GetMechanismInfo`** names the smallest RSA key that has room for the hash: 617 bits for
  SHA-384, 745 for SHA-512, 522 for SHA-512 with PSS. It said 512, and such a key was refused.
- **HOTP:** `C_Sign` answers a `CK_OTP_SIGNATURE_INFO`, not only the digits.
  `CKM_HOTP_KEY_GEN` makes a key of the class `CKO_OTP_KEY` when the template names no class.
- **A sensitive or unextractable base key** derives with `CKM_EXTRACT_KEY_FROM_KEY`, XOR,
  concatenation and `CKM_IKE1_EXTENDED_DERIVE` as any other key, also a shorter key and of any
  type. 0.9 refused this. The new key is sensitive or unextractable too, as the standard says.
  A cut key of less than 8 bytes gets `CKR_KEY_SIZE_RANGE`. This stops only the simplest way
  to read the base key: with these mechanisms, whoever may derive from a key can find its
  value. Set `CKA_DERIVE` to false on a key that must not give its bytes.
- **`C_MessageEncryptInit` and `C_MessageDecryptInit`** with AES-GCM, AES-CCM and
  ChaCha20-Poly1305 need no parameter, as in the standard; it comes with each message. They
  answered `CKR_MECHANISM_INVALID`. NSS now uses the message functions.
- **The `..._ENCRYPT_DATA` derivations** answer `CKR_DATA_LEN_RANGE` when the data is too
  short for the key (it was `CKR_KEY_SIZE_RANGE`).
- **More than 16 MiB** in one call, or in the parts of an operation that has to keep them
  until the end (AES-GCM, CCM, messages), answers the length code of the function,
  `CKR_DATA_LEN_RANGE` or `CKR_ENCRYPTED_DATA_LEN_RANGE` (it was `CKR_ARGUMENTS_BAD`).
  `C_Digest` and `C_DigestUpdate` have no such code and stay as they were.
- **The length of an output buffer** must be its real length. All of it has to be there,
  also when the result is shorter: `CKR_ARGUMENTS_BAD`.
- **`CKM_IKE_PRF_DERIVE`** refuses a length other than that of the PRF:
  `CKR_KEY_SIZE_RANGE`.
- **A key of the wrong type** for DSA, EdDSA, ML-DSA or SLH-DSA is refused when the
  operation starts: `CKR_KEY_TYPE_INCONSISTENT`. 0.9 took it, and the signature then
  failed with `CKR_FUNCTION_FAILED`. The XCBC MACs take AES keys of 128 bits only:
  `CKR_KEY_SIZE_RANGE`, and `C_GetMechanismInfo` says so.
- **A wrong length** has its own code in more places, where it was `CKR_GENERAL_ERROR`:
  `CKR_KEY_SIZE_RANGE` from the init call for a key that the MACs of DES3, Camellia and
  ARIA, Poly1305 and ChaCha20-Poly1305 cannot use, or an RSA key too short for the hash;
  `CKR_DATA_LEN_RANGE` or `CKR_ENCRYPTED_DATA_LEN_RANGE` for CCM data that is not as long
  as `ulDataLen` says, data for HOTP, and no data for `C_SignRecover` with
  `CKM_RSA_X_509`.
- **Derived keys** follow one rule without `CKA_VALUE_LEN`: a type with one length, such as
  DES3, takes that; a generic secret or HKDF key takes all that the mechanism gives; AES and
  HMAC keys need the length. The digest derivations take every secret
  key as the base.
- **Missing or wrong parameters** of the derivations are `CKR_MECHANISM_PARAM_INVALID`, not
  `CKR_ARGUMENTS_BAD`. Shared data with `CKD_NULL` is one of them.
- **`C_GenerateKeyPair`** for ML-DSA, SLH-DSA and ML-KEM needs `CKA_PARAMETER_SET`:
  `CKR_TEMPLATE_INCOMPLETE`.
- **A broken ML-DSA or ML-KEM private key** is refused when it comes in,
  `CKR_ATTRIBUTE_VALUE_INVALID` or `CKR_WRAPPED_KEY_INVALID`. 0.9 took it, and its first use
  failed with `CKR_FUNCTION_FAILED`. `C_UnwrapKey` also refuses a key with the seed of another
  key, or with a seed of a wrong length.
- **An ECDSA signature of an impossible length** is `CKR_SIGNATURE_LEN_RANGE`.
- **ChaCha20** ends after its last block number, `CKR_DATA_LEN_RANGE`. 0.9 went on with the
  next nonce.
- **Async calls** take the exact name of the function that started the job. A refused
  `C_AsyncJoin` answers `CKR_ARGUMENTS_BAD`, `CKR_SAVED_STATE_INVALID` or
  `CKR_BUFFER_TOO_SMALL`, `C_AsyncGetID` without a store `CKR_STATE_UNSAVEABLE`. A closed
  session leaves a joined job for others.
- **An error in `C_EncryptMessageNext`** and the calls like it ends the message, except for
  `CKR_BUFFER_TOO_SMALL`.
- **The IV counters of `CKG_GENERATE_COUNTER`** and `CKG_GENERATE_COUNTER_XOR` belong to the
  key, not to the operation. Keys of the token keep them over a restart and
  `token reset`. A key stays with the generator and the fixed bits of its first use: others
  answer `CKR_MECHANISM_PARAM_INVALID`. A write-protected token refuses counters, because
  it cannot store them.
- **`C_GetOperationState`** answers `CKR_STATE_UNSAVEABLE` for an HMAC that has got data.
- **`C_GetAttributeValue`** looks at the handle first, then at the template. On a full
  token a wrong template is named before `CKR_DEVICE_MEMORY`.
- **`haskoki-ctl`** refuses what it took by mistake: a cut-off PEM file, two labels that are
  the same at 32 bytes, a control file over 64 KiB, `token reset` without a usable saved
  copy.
- **The private functions** `haskoki_crypto_*`, `haskoki_async_*`, `haskoki_initialize`,
  `haskoki_finalize` and `haskoki_get_slot_list` are not in the module any more. Use the calls of PKCS#11.

## Fixed

- Ctrl-C works in a program that loads the module. 0.9 took the handler of the program
  away, and its next call did not come back.
- More than 256 saved async jobs: the older half of the finished ones makes room for new
  ones. In 0.9 every further `C_AsyncGetID` failed.
- A canceled async job cannot be delivered any more.
- A saved operation never gives the answer of another input, and an output that waits for a
  larger buffer belongs to the call that made it.
- `C_EncryptMessage` and the calls like it without a parameter use the one of the init call.
  XTS and DES messages take the lengths that the classic calls take.
- A parameter that comes with a message follows the rule of the init call: the same
  structures, the same limits of the key, and `CKR_MECHANISM_PARAM_INVALID` for a wrong one. 0.9 answered
  `CKR_GENERAL_ERROR` or `CKR_ARGUMENTS_BAD`, and refused the structures of CTR, GMAC, PSS
  and OAEP.
- `C_Initialize` on a new empty store and `C_AsyncGetID` wait up to a minute for another
  process that writes, as all other calls do. They gave up after 5 seconds.
- A part after a last part that did not fit goes on with the message.
- HKDF and the IKE derivations ignore the handle of a salt key, seed key, new key, previous
  key or `g^xy` key when the structure says that there is none. A number left in such a field
  answered `CKR_ARGUMENTS_BAD`.
- `C_GetMechanismInfo` sets `CKF_MULTI_MESSAGE` for the 173 mechanisms that take a message in
  parts (`C_EncryptMessageBegin`, `C_SignMessageBegin` and the others).
- `C_SignFinal` and the calls like it while a message operation runs answer
  `CKR_OPERATION_NOT_INITIALIZED`. It was `CKR_GENERAL_ERROR`.
- Copies of trust objects follow the same rules as new ones.
- `haskoki-ctl live drop-sessions` closes the sessions also when it runs several times within
  a millisecond. It could write an old number again, which a program then did not notice.
- `report` of success over a refused mechanism does no work.
- `config check` finds seeds that a read-only store cannot take; a store filled under a
  higher `max_objects` opens again.
- `config init` writes every setting.
- The cause of a `CKR_GENERAL_ERROR` is in the trace at once, also when the program ends
  after it. When memory runs out the answer is `CKR_HOST_MEMORY` in most calls,
  and never a bad signature or bad encrypted data. The Haskell runtime itself ends the process when
  it gets no memory.
