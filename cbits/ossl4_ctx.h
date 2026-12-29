/* Narrow OpenSSL 4 provider-only shim for the Haskoki OpenSSL4 backend.
 *
 * Exposes exactly: private OSSL_LIB_CTX lifecycle, explicit provider
 * load/unload, fetch probing, and typed fetch+run helpers per family.
 * Every helper takes OSSL_LIB_CTX* + property query and returns fresh
 * caller-owned buffers (OPENSSL_malloc); the Haskell side copies them
 * into ByteStrings and releases them with hsk_ossl4_free
 * (OPENSSL_clear_free).
 *
 * Provider-only surface: EVP_MD/EVP_CIPHER/EVP_MAC fetch, EVP_PKEY,
 * OSSL_PARAM, OSSL_PROVIDER_*. No ENGINE_*, no *_meth_*, no low-level
 * RSA_/AES_/EC_KEY_*, no OPENSSL_cleanup/OPENSSL_atexit, and no
 * PKCS#11-backed provider is ever loaded here.
 */
#ifndef HSK_OSSL4_CTX_H
#define HSK_OSSL4_CTX_H

#include <stddef.h>

#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque multipart-digest handle (owns EVP_MD_CTX + fetched EVP_MD). */
typedef struct hsk_ossl4_md hsk_ossl4_md_t;

/* Opaque multipart-HMAC handle (owns the EVP_MAC context, or the
 * sized two-pass state: fetched EVP_MD, inner EVP_MD_CTX, outer
 * pad). */
typedef struct hsk_ossl4_hmac hsk_ossl4_hmac_t;

/* Opaque backend env, one per open backend. All envs share one private
 * libctx and its providers, kept for the life of the process so that
 * host threads may exit after an env is freed. */
typedef struct hsk_ossl4_env hsk_ossl4_env_t;

/* Error codes (negative return values). AUTHFAIL is a verdict
 * (padding/tag mismatch: wrong key, label, or tampered input), not
 * a malfunction; the Haskell side maps it onto BackendAuthFailed.
 * SIGLEN is a verdict too: the signature length alone disproves
 * the signature (the Haskell side maps it onto
 * CKR_SIGNATURE_LEN_RANGE). */
#define HSK_OSSL4_OK 0
#define HSK_OSSL4_ERR_NATIVE (-1)
#define HSK_OSSL4_ERR_BADPARAM (-2)
#define HSK_OSSL4_ERR_BADKEY (-3)
#define HSK_OSSL4_ERR_NOMEM (-4)
#define HSK_OSSL4_ERR_AUTHFAIL (-5)
#define HSK_OSSL4_ERR_BADPEER (-6)
#define HSK_OSSL4_ERR_SIGLEN (-7)

/* --- private context lifecycle -------------------------------------- */

/* Create a fresh private OSSL_LIB_CTX (NULL on failure). */
OSSL_LIB_CTX *hsk_ossl4_new_ctx(void);

/* Load a named provider (e.g. "default") into ctx (NULL on failure). */
OSSL_PROVIDER *hsk_ossl4_load_provider(OSSL_LIB_CTX *ctx, const char *name);

/* Unload one provider previously returned by hsk_ossl4_load_provider. */
void hsk_ossl4_unload_provider(OSSL_PROVIDER *prov);

/* Free a context created by hsk_ossl4_new_ctx. */
void hsk_ossl4_free_ctx(OSSL_LIB_CTX *ctx);

/* --- env wrapper (one ForeignPtr finalizer per open backend) --------- */

hsk_ossl4_env_t *hsk_ossl4_env_new(void);
int hsk_ossl4_env_load(hsk_ossl4_env_t *env, const char *name);
OSSL_LIB_CTX *hsk_ossl4_env_ctx(const hsk_ossl4_env_t *env);
void hsk_ossl4_env_free(hsk_ossl4_env_t *env);

/* --- misc ------------------------------------------------------------ */

/* Static libcrypto version string ("OpenSSL 4.1 ..."); do not free. */
const char *hsk_ossl4_version(void);

/* Release a buffer returned by a fetch+run helper (clears it first). */
void hsk_ossl4_free(void *ptr, size_t len);

/* Copy the oldest queued error into buf (NUL-terminated, up to buflen
 * bytes incl. NUL); clears the queue. Returns bytes written excl. NUL. */
size_t hsk_ossl4_last_error(char *buf, size_t buflen);

/* Probe: can kind/name be fetched under propq? kind is "md", "mac",
 * "cipher", or "pkey". Returns 1 (yes), 0 (no), HSK_OSSL4_ERR_* (<0)
 * on misuse (NULL args, unknown kind). */
int hsk_ossl4_probe(OSSL_LIB_CTX *ctx, const char *kind, const char *name,
                    const char *propq);

/* --- one-shot digest ------------------------------------------------- */

/* Returns output length (>=0) with *out set to a fresh buffer, or a
 * negative HSK_OSSL4_ERR_* code with *out untouched. */
long hsk_ossl4_digest(OSSL_LIB_CTX *ctx, const char *mdname, const char *propq,
                      const unsigned char *msg, size_t msglen,
                      unsigned char **out);

/* Sized one-shot digest: like 'hsk_ossl4_digest' but the init carries
 * OSSL_DIGEST_PARAM_SIZE (native nn parameterization for BLAKE2b;
 * outsize must be within 1..64). Unknown sizes or digests that
 * reject the parameter fail NATIVE with *out untouched. */
long hsk_ossl4_digest_sized(OSSL_LIB_CTX *ctx, const char *mdname,
                            const char *propq, const unsigned char *msg,
                            size_t msglen, int outsize,
                            unsigned char **out);

/* XOF one-shot digest: like 'hsk_ossl4_digest' but finalizes with
 * EVP_DigestFinalXOF at the requested length (outsize within
 * 1..1MiB; non-XOF digests fail NATIVE with *out untouched). */
long hsk_ossl4_digest_xof(OSSL_LIB_CTX *ctx, const char *mdname,
                          const char *propq, const unsigned char *msg,
                          size_t msglen, int outsize,
                          unsigned char **out);

/* --- multipart digest ------------------------------------------------ */

hsk_ossl4_md_t *hsk_ossl4_digest_init(OSSL_LIB_CTX *ctx, const char *mdname,
                                     const char *propq);

/* Sized multipart init: like 'hsk_ossl4_digest_init' with the
 * OSSL_DIGEST_PARAM_SIZE init parameter (outsize within 1..64). */
hsk_ossl4_md_t *hsk_ossl4_digest_init_sized(OSSL_LIB_CTX *ctx,
                                           const char *mdname,
                                           const char *propq, int outsize);
int hsk_ossl4_digest_update(hsk_ossl4_md_t *h, const unsigned char *msg,
                            size_t msglen);
/* Finalizes and frees the handle; returns output length with *out set,
 * or a negative HSK_OSSL4_ERR_* code. */
long hsk_ossl4_digest_final(hsk_ossl4_md_t *h, unsigned char **out);
void hsk_ossl4_digest_free(hsk_ossl4_md_t *h);
/* Running-hash state of a live context (not every digest can give it);
 * import expects a fresh context of the same digest. */
long hsk_ossl4_digest_export(hsk_ossl4_md_t *h, unsigned char **out);
int hsk_ossl4_digest_import(hsk_ossl4_md_t *h, const unsigned char *in,
                            size_t inlen);

/* --- HMAC ------------------------------------------------------------ */

long hsk_ossl4_hmac(OSSL_LIB_CTX *ctx, const char *mdname, const char *propq,
                    const unsigned char *key, size_t keylen,
                    const unsigned char *msg, size_t msglen,
                    unsigned char **out);

/* Sized HMAC: the RFC 2104 two-pass construction over the sized
 * digest (EVP_MAC HMAC takes no output-size parameter, so a sized
 * tag cannot go through it). The block size comes from the fetched
 * digest; outsize must be within 1..64. */
long hsk_ossl4_hmac_sized(OSSL_LIB_CTX *ctx, const char *mdname,
                          const char *propq, const unsigned char *key,
                          size_t keylen, const unsigned char *msg,
                          size_t msglen, int outsize,
                          unsigned char **out);

/* --- multipart HMAC -------------------------------------------------- */

/* Incremental HMAC over mdname: init binds the key (oversized keys
 * hash down per RFC 2104 section 2 - by EVP_MAC on the ordinary
 * path, by the sized digest on the sized path), update feeds one
 * part, final emits the full-width tag and frees the handle.
 * Sized inits carry OSSL_DIGEST_PARAM_SIZE (outsize within 1..64).
 * Inits return NULL on any failure; update returns HSK_OSSL4_OK or
 * HSK_OSSL4_ERR_*; final returns the tag length with *out set, or
 * a negative HSK_OSSL4_ERR_* code. */
hsk_ossl4_hmac_t *hsk_ossl4_hmac_init(OSSL_LIB_CTX *ctx, const char *mdname,
                                     const char *propq,
                                     const unsigned char *key, size_t keylen);
hsk_ossl4_hmac_t *hsk_ossl4_hmac_init_sized(OSSL_LIB_CTX *ctx,
                                           const char *mdname,
                                           const char *propq,
                                           const unsigned char *key,
                                           size_t keylen, int outsize);
int hsk_ossl4_hmac_update(hsk_ossl4_hmac_t *h, const unsigned char *msg,
                          size_t msglen);
long hsk_ossl4_hmac_final(hsk_ossl4_hmac_t *h, unsigned char **out);
void hsk_ossl4_hmac_free(hsk_ossl4_hmac_t *h);

/* --- KMAC ------------------------------------------------------------ */

/* KMAC one-shot: exact tag length, customization string. Returns
 * the tag length with *out set, or a negative HSK_OSSL4_ERR_*
 * code. outlen must be within 1..256. */
long hsk_ossl4_kmac(OSSL_LIB_CTX *ctx, const char *macname,
                    const char *propq, const unsigned char *key,
                    size_t keylen, const unsigned char *custom,
                    size_t customlen, const unsigned char *msg,
                    size_t msglen, int outlen, unsigned char **out);

/* Incremental KMAC over macname: init binds the key, the
 * customization string and the exact tag length (outlen within
 * 1..256); update and final are shared with HMAC (the final
 * honors the length the init carried). Returns NULL on any
 * failure. */
hsk_ossl4_hmac_t *hsk_ossl4_kmac_init(OSSL_LIB_CTX *ctx, const char *macname,
                                     const char *propq,
                                     const unsigned char *key, size_t keylen,
                                     const unsigned char *custom,
                                     size_t customlen, int outlen);

/* Poly1305 one-shot: 32-byte key, 16-byte tag. Returns the tag
 * length (16) or HSK_OSSL4_ERR_* (a non-32-byte key fails in the
 * provider init). */
long hsk_ossl4_poly1305(OSSL_LIB_CTX *ctx, const char *propq,
                        const unsigned char *key, size_t keylen,
                        const unsigned char *msg, size_t msglen,
                        unsigned char **out);

/* --- AES-CBC without padding (input must be block-aligned) ----------- */

/* enc: 1 = encrypt, 0 = decrypt. Key/iv lengths are checked against
 * the fetched cipher; misaligned input returns HSK_OSSL4_ERR_BADPARAM. */
long hsk_ossl4_cipher_cbc(OSSL_LIB_CTX *ctx, const char *ciphername,
                          const char *propq, int enc, const unsigned char *key,
                          size_t keylen, const unsigned char *iv, size_t ivlen,
                          const unsigned char *in, size_t inlen,
                          unsigned char **out);

/* --- legacy-provider ciphers (variable key length + RC2 key bits) ------ */

/* enc: 1 = encrypt, 0 = decrypt. Same one-shot shape as cipher_cbc,
 * plus: (a) key lengths other than the fetched default take the
 * two-step init (set_key_length before the key; provider refusal is
 * HSK_OSSL4_ERR_BADPARAM); (b) keybits > 0 runs the RC2
 * effective-bits control before the key (range 1..1024 enforced
 * here - the control itself validates nothing, probe record - so
 * out-of-range bits are HSK_OSSL4_ERR_BADPARAM, never silent).
 * keybits == 0 skips the control. Stream modes (provider block
 * size 1: CFB/OFB/RC4) accept any input length through the same
 * block-multiple check. Padding disabled, like cipher_cbc. */
long hsk_ossl4_cipher_legacy(OSSL_LIB_CTX *ctx, const char *ciphername,
                             const char *propq, int enc,
                             const unsigned char *key, size_t keylen, int keybits,
                             const unsigned char *iv, size_t ivlen,
                             const unsigned char *in, size_t inlen,
                             unsigned char **out);

/* --- AES-CTS (CBC-CS1 over the fetched ECB primitive) ------------------ */

/* enc: 1 = encrypt, 0 = decrypt. The shim runs the NIST SP 800-38A
 * Addendum CBC-CS1 construction with the fetched ECB cipher as the
 * block primitive (instead of the provider AES-CBC-CTS fetch).
 * Wire order is short-tail
 * first, full pair block second (pinned by the ACVP CBC-CS1
 * vectors, not the RFC 3962 order).
 * Key length must match the fetched ECB cipher; iv is one block;
 * input keeps its length and must be >= 1 block (shorter input
 * returns HSK_OSSL4_ERR_BADPARAM). A single-block input degenerates
 * to plain CBC. Output length always equals input length. */
long hsk_ossl4_cipher_cts(OSSL_LIB_CTX *ctx, const char *ecbname,
                          const char *propq, int enc, const unsigned char *key,
                          size_t keylen, const unsigned char *iv, size_t ivlen,
                          const unsigned char *in, size_t inlen,
                          unsigned char **out);

/* --- AES key wrap (RFC 3394 KW / RFC 5649 KWP) ------------------------- */

/* enc: 1 = wrap, 0 = unwrap. kwp: 0 = KW (ciphername AES-*-WRAP),
 * 1 = KWP (ciphername AES-*-WRAP-PAD). The provider implements both
 * (fetch probe record: AES-{128,192,256}-WRAP{,-PAD} fetch from the
 * default provider); the shim runs the fetched cipher one-shot with
 * padding disabled. iv/ivlen carry the alternate initial value:
 * empty selects the fixed AIV; KW takes 8 bytes, KWP 4 (any other
 * width is HSK_OSSL4_ERR_BADPARAM). Key length must match the
 * fetched cipher. Geometry (provider-proven):
 * KW input is a multiple of 8 bytes and >= 16 (shorter or
 * unaligned input returns HSK_OSSL4_ERR_BADPARAM); KWP input is
 * >= 1 byte (empty input is HSK_OSSL4_ERR_BADPARAM - the provider
 * answers empty input with a vacuous 0-byte success, which the
 * shim refuses rather than emitting a non-unwrappable blob).
 * Output expands: KW outlen is inlen + 8; KWP outlen is
 * ceil8(inlen) + 8. Any decrypt-side EVP failure (integrity)
 * returns HSK_OSSL4_ERR_AUTHFAIL with *out untouched (GCM
 * tag-failure precedent). */
long hsk_ossl4_cipher_wrap(OSSL_LIB_CTX *ctx, const char *ciphername,
                           const char *propq, int enc, int kwp,
                           const unsigned char *key, size_t keylen,
                           const unsigned char *iv, size_t ivlen,
                           const unsigned char *in, size_t inlen,
                           unsigned char **out);

/* --- AES-XTS (IEEE 1619 disk mode) ------------------------------------ */

/* enc: 1 = encrypt, 0 = decrypt. The provider implements XTS (fetch
 * probe record: AES-128-XTS/AES-256-XTS fetch from the default
 * provider; AES-192-XTS is absent); the shim runs the fetched
 * cipher one-shot with padding disabled over the 16-byte tweak IV
 * (tweak rides as the IV). Key length (32/64: data + tweak
 * halves) and tweak length (16) must match the fetched cipher.
 * Geometry (provider-proven): input is >= 16 bytes, any length
 * above (stealing covers ragged tails, length-preserving);
 * shorter input returns HSK_OSSL4_ERR_BADPARAM. Init failure
 * (the provider's equal-halves weak-key refusal) returns
 * HSK_OSSL4_ERR_BADKEY. */
long hsk_ossl4_cipher_xts(OSSL_LIB_CTX *ctx, const char *ciphername,
                          const char *propq, int enc,
                          const unsigned char *key, size_t keylen,
                          const unsigned char *tweak, size_t tweaklen,
                          const unsigned char *in, size_t inlen,
                          unsigned char **out);

/* --- AEAD (AES-GCM; output is ct || tag) ------------------------------- */

/* Encrypt: *out is ct || tag (inlen + taglen bytes). Decrypt takes
 * ct and the expected tag separately; a tag mismatch (or any
 * authentication failure) returns HSK_OSSL4_ERR_AUTHFAIL with *out
 * untouched. Key length must match the fetched cipher; iv 1..64
 * bytes (non-default lengths via SET_IVLEN); tag 1..16 bytes (the
 * recipe admits only the approved widths). */
long hsk_ossl4_aead_encrypt(OSSL_LIB_CTX *ctx, const char *ciphername,
                            const char *propq, const unsigned char *key,
                            size_t keylen, const unsigned char *iv,
                            size_t ivlen, const unsigned char *aad,
                            size_t aadlen, const unsigned char *in,
                            size_t inlen, size_t taglen,
                            unsigned char **out);
long hsk_ossl4_aead_decrypt(OSSL_LIB_CTX *ctx, const char *ciphername,
                            const char *propq, const unsigned char *key,
                            size_t keylen, const unsigned char *iv,
                            size_t ivlen, const unsigned char *aad,
                            size_t aadlen, const unsigned char *in,
                            size_t inlen, const unsigned char *tag,
                            size_t taglen, unsigned char **out);
/* CCM twins: same signatures; nonce 7..13 bytes, tag even 4..16. */
long hsk_ossl4_aead_ccm_encrypt(OSSL_LIB_CTX *ctx, const char *ciphername,
                            const char *propq, const unsigned char *key,
                            size_t keylen, const unsigned char *iv,
                            size_t ivlen, const unsigned char *aad,
                            size_t aadlen, const unsigned char *in,
                            size_t inlen, size_t taglen,
                            unsigned char **out);
long hsk_ossl4_aead_ccm_decrypt(OSSL_LIB_CTX *ctx, const char *ciphername,
                            const char *propq, const unsigned char *key,
                            size_t keylen, const unsigned char *iv,
                            size_t ivlen, const unsigned char *aad,
                            size_t aadlen, const unsigned char *in,
                            size_t inlen, const unsigned char *tag,
                            size_t taglen, unsigned char **out);

/* --- EC keygen (SEC1-traditional + SPKI DER out) ---------------------- */
/* NOTE: the private half is traditional SEC1 (i2d_PrivateKey
 * prefers the traditional encoding), NOT PKCS#8 as the import
 * path ('ecPrivateDer') assembles. Every consumer re-imports
 * through d2i auto-detection, so the split is invisible today;
 * unifying on PKCS#8 needs an oracle length/format audit first
 * (CKA_VALUE reads serve these bytes verbatim). */

int hsk_ossl4_ec_gen(OSSL_LIB_CTX *ctx, const char *groupname,
                     const char *propq, unsigned char **priv_der,
                     size_t *priv_len, unsigned char **pub_der,
                     size_t *pub_len);

/* --- RSA keygen (PKCS#8 + SPKI DER out) ------------------------------- */

/* bits in {2048, 3072, 4096}, e_len/e_be the big-endian public
 * exponent (odd, >= 3); anything else is HSK_OSSL4_ERR_BADPARAM.
 * Ownership mirrors ec_gen (OPENSSL_malloc'd DERs, caller frees). */
int hsk_ossl4_rsa_gen_keypair(OSSL_LIB_CTX *ctx, int bits,
                              const unsigned char *e_be, size_t e_len,
                              const char *propq, unsigned char **priv_der,
                              size_t *priv_len, unsigned char **pub_der,
                              size_t *pub_len);

/* --- Random bytes ------------------------------------------------ */

/* nbytes of RAND_bytes_ex under ctx (1..1048576); returns the byte
 * count with *out set, or a negative HSK_OSSL4_ERR_* code. */
long hsk_ossl4_rand_bytes(OSSL_LIB_CTX *ctx, size_t nbytes,
                          unsigned char **out);

/* Mix seed[0..seedlen) into the DRBG via RAND_add: additional
 * input only, never a state replacement, with entropy estimate 0.0
 * (the single named home in ossl4_ctx.c -- caller bytes are never
 * credited as entropy). seedlen 0..1048576 (empty is a vacuous OK);
 * returns HSK_OSSL4_OK or a negative HSK_OSSL4_ERR_* code. */
long hsk_ossl4_rand_seed(OSSL_LIB_CTX *ctx, const unsigned char *seed,
                         size_t seedlen);

/* --- ECDSA sign/verify ------------------------------------------------ */

/* priv_der: PKCS#8 DER. want_raw: 0 = DER signature, nonzero = raw
 * fixed-size r||s. no_hash: 0 = hash-and-sign via EVP_DigestSign
 * (mdname fetched under libctx+propq), nonzero = raw operation over
 * the input (mdname ignored; overlong input truncates to the
 * leftmost group-order bits per SEC1 section 4.1.3 / PKCS#11 section 2.3.1). The
 * curve always follows the key (the DER<->raw conversion derives
 * the coordinate size from the key's point). Returns output length
 * with *out set, or a negative HSK_OSSL4_ERR_* code (bad DER key ->
 * HSK_OSSL4_ERR_BADKEY). */
long hsk_ossl4_ecdsa_sign(OSSL_LIB_CTX *ctx, const char *mdname,
                          const char *propq, const unsigned char *priv_der,
                          size_t priv_len, const unsigned char *msg,
                          size_t msglen, int want_raw, int no_hash,
                          unsigned char **out);

/* pub_der: SPKI DER. is_raw: 0 = DER signature, nonzero = raw r||s.
 * no_hash selects the same operation as sign (overlong input
 * truncates likewise). Malformed DER and odd-length raw
 * signatures answer 0 (mismatch - they can never be valid), as
 * does degenerate verification math landing on the point at
 * infinity (X9.62 section 7.4.2 rejects; OpenSSL reports rc -1). Returns
 * 1 (valid), 0 (bad signature), HSK_OSSL4_ERR_BADKEY (bad DER
 * key), or HSK_OSSL4_ERR_* on other failures. */
int hsk_ossl4_ecdsa_verify(OSSL_LIB_CTX *ctx, const char *mdname,
                           const char *propq, const unsigned char *pub_der,
                           size_t pub_len, const unsigned char *msg,
                           size_t msglen, const unsigned char *sig,
                           size_t siglen, int is_raw, int no_hash);

/* --- DSA sign/verify (FIPS 186) --------------------------------------- */
/* Same contract as the ECDSA pair, with two DSA deltas: the raw
 * operation (no_hash) enforces the PKCS#11 20-byte digest floor
 * (shorter answers HSK_OSSL4_ERR_BADPARAM - the planner enforces
 * CKR_DATA_LEN_RANGE first, this is defense in depth), and
 * overlong raw input truncates to the leftmost subprime (q) bits
 * (FIPS 186-4 section 4.6). Raw signatures are r||s padded to the q
 * length derived from the key's FFC parameters. */
long hsk_ossl4_dsa_sign(OSSL_LIB_CTX *ctx, const char *mdname,
                        const char *propq, const unsigned char *priv_der,
                        size_t priv_len, const unsigned char *msg,
                        size_t msglen, int want_raw, int no_hash,
                        unsigned char **out);
int hsk_ossl4_dsa_verify(OSSL_LIB_CTX *ctx, const char *mdname,
                         const char *propq, const unsigned char *pub_der,
                         size_t pub_len, const unsigned char *msg,
                         size_t msglen, const unsigned char *sig,
                         size_t siglen, int is_raw, int no_hash);

/* --- DSA paramgen + keygen -------------------------------------------- */
/* hsk_ossl4_dsa_gen_params mints domain parameters for an
 * approved (pbits, qbits) pair -- 186-2 at (1024,160), 186-4 at
 * (2048,224), (2048,256), (3072,256); anything else is BADPARAM --
 * and answers
 * the DER-encoded DSS-Parms SEQUENCE (byte length on success).
 * hsk_ossl4_dsa_gen_keypair mints a pair from DER params and
 * answers the PKCS#8 private + SPKI public DER halves
 * (HSK_OSSL4_OK); undecodable params are BADKEY. */
long hsk_ossl4_dsa_gen_params(OSSL_LIB_CTX *ctx, const char *propq,
                              int pbits, int qbits, unsigned char **out);
int hsk_ossl4_dsa_gen_keypair(OSSL_LIB_CTX *ctx, const char *propq,
                              const unsigned char *params_der,
                              size_t params_len, unsigned char **priv_der,
                              size_t *priv_len, unsigned char **pub_der,
                              size_t *pub_len);

/* --- EdDSA sign/verify/keygen (RFC 8032) ------------------------------ */
/* curvename: "ED25519" or "ED448" (anything else is BADPARAM).
 * priv_der: PKCS#8 DER; the key's actual algorithm must match the
 * requested curve (cross-curve execution is BADKEY). prehash and the
 * context (at most 255 bytes) select the scheme: Ed25519, Ed25519ctx
 * (with a context), Ed25519ph, Ed448 or Ed448ph; msg is always the
 * message itself. One-shot; empty messages serve. Answers the raw
 * signature length with *out set (64/114 bytes), or a negative
 * HSK_OSSL4_ERR_* code. */
long hsk_ossl4_eddsa_sign(OSSL_LIB_CTX *ctx, const char *curvename,
                          const char *propq, const unsigned char *priv_der,
                          size_t priv_len, const unsigned char *msg,
                          size_t msglen, int prehash,
                          const unsigned char *ctxstr, size_t ctxlen,
                          unsigned char **out);
/* pub_der: SPKI DER (same curve-match rule as sign). Off-width
 * signatures (anything but 64/114 for the curve) answer 0
 * (mismatch - they can never be valid). Returns 1 (valid), 0
 * (bad signature), HSK_OSSL4_ERR_BADKEY (bad DER key), or
 * HSK_OSSL4_ERR_* on other failures. */
int hsk_ossl4_eddsa_verify(OSSL_LIB_CTX *ctx, const char *curvename,
                           const char *propq, const unsigned char *pub_der,
                           size_t pub_len, const unsigned char *msg,
                           size_t msglen, int prehash,
                           const unsigned char *ctxstr, size_t ctxlen,
                           const unsigned char *sig, size_t siglen);
/* Mints an Edwards pair and answers the PKCS#8 private + SPKI
 * public DER halves (HSK_OSSL4_OK); an unknown curve name is
 * BADPARAM. */
int hsk_ossl4_edwards_gen(OSSL_LIB_CTX *ctx, const char *propq,
                          const char *curvename, unsigned char **priv_der,
                          size_t *priv_len, unsigned char **pub_der,
                          size_t *pub_len);
/* Mints a Montgomery pair and answers the PKCS#8 private + SPKI
 * public DER halves (HSK_OSSL4_OK); an unknown curve name is
 * BADPARAM. */
int hsk_ossl4_montgomery_gen(OSSL_LIB_CTX *ctx, const char *propq,
                             const char *curvename, unsigned char **priv_der,
                             size_t *priv_len, unsigned char **pub_der,
                             size_t *pub_len);

/* --- ML-DSA sign/verify/keygen (FIPS 204, pure + context) --------- */
/* algname: "ML-DSA-44", "ML-DSA-65", or "ML-DSA-87" (anything
 * else is BADPARAM). priv_der: PKCS#8 DER; the key's actual
 * algorithm must match the requested level (provider ML-DSA
 * keys report base_id 0, so the shim compares the keymgmt type
 * name; cross-level execution is BADKEY). Pure ML-DSA is
 * one-shot with a NULL digest; ctxstr/ctxlen carry the optional
 * context string (NULL ctxstr means absent; over 255 bytes is
 * BADPARAM). deterministic: nonzero selects FIPS 204
 * deterministic signing (CKH_DETERMINISTIC_REQUIRED), zero is
 * the provider default (proven hedged - serves
 * CKH_HEDGE_PREFERRED and CKH_HEDGE_REQUIRED). Answers the raw
 * signature length with *out set (2420/3309/4627 bytes), or a
 * negative HSK_OSSL4_ERR_* code. */
long hsk_ossl4_mldsa_sign(OSSL_LIB_CTX *ctx, const char *algname,
                          const char *propq, const unsigned char *priv_der,
                          size_t priv_len, const unsigned char *msg,
                          size_t msglen, const unsigned char *ctxstr,
                          size_t ctxlen, int deterministic,
                          int mu, unsigned char **out);
/* pub_der: SPKI DER (same level-match rule as sign). Off-width
 * signatures (anything but 2420/3309/4627 for the level)
 * answer 0 (mismatch - they can never be valid). Returns 1
 * (valid), 0 (bad signature), HSK_OSSL4_ERR_BADKEY (bad DER
 * key), or HSK_OSSL4_ERR_* on other failures. */
int hsk_ossl4_mldsa_verify(OSSL_LIB_CTX *ctx, const char *algname,
                           const char *propq, const unsigned char *pub_der,
                           size_t pub_len, const unsigned char *msg,
                           size_t msglen, const unsigned char *ctxstr,
                           size_t ctxlen, const unsigned char *sig,
                           size_t siglen, int mu);
/* Mints an ML-DSA pair and answers the PKCS#8 private + SPKI
 * public DER halves (HSK_OSSL4_OK); an unknown level name is
 * BADPARAM. */
int hsk_ossl4_mldsa_gen(OSSL_LIB_CTX *ctx, const char *propq,
                        const char *algname, unsigned char **priv_der,
                        size_t *priv_len, unsigned char **pub_der,
                        size_t *pub_len);
/* Pre-hash ML-DSA sign (FIPS 204 HashML-DSA): msg is the
 * caller-formed external encoding M' (0x01 || len(ctx) || ctx
 * || DER-OID(PH) || PH(message)), signed with internal
 * encoding disabled (message-encoding 0); no context-string
 * param (the context rides inside M' only). deterministic:
 * nonzero selects deterministic signing, zero is the provider
 * default (proven hedged). Same level names, key rules,
 * widths, and error codes as hsk_ossl4_mldsa_sign. */
long hsk_ossl4_mldsa_sign_ph(OSSL_LIB_CTX *ctx, const char *algname,
                             const char *propq, const unsigned char *priv_der,
                             size_t priv_len, const unsigned char *msg,
                             size_t msglen, int deterministic,
                             unsigned char **out);
/* Pre-hash ML-DSA verify over the caller-formed M' (same
 * encoding-0 path as pre-hash sign). Returns 1 (valid), 0
 * (bad signature), HSK_OSSL4_ERR_SIGLEN (off-width
 * signature), HSK_OSSL4_ERR_BADKEY (bad DER key), or
 * HSK_OSSL4_ERR_* on other failures. */
int hsk_ossl4_mldsa_verify_ph(OSSL_LIB_CTX *ctx, const char *algname,
                              const char *propq, const unsigned char *pub_der,
                              size_t pub_len, const unsigned char *msg,
                              size_t msglen, const unsigned char *sig,
                              size_t siglen);

/* --- SLH-DSA sign/verify/keygen ------------------------------- */

/* Signs with an SLH-DSA private key (PKCS#8 DER). The key's
 * actual keymgmt type name must match algname (provider SLH-DSA
 * keys report base_id 0, so NIDs cannot work - BADKEY
 * otherwise). Pure SLH-DSA is one-shot with a NULL digest;
 * ctxstr/ctxlen carry the optional context string (NULL ctxstr
 * means absent; over 255 bytes is BADPARAM). deterministic:
 * nonzero selects FIPS 205 deterministic signing
 * (CKH_DETERMINISTIC_REQUIRED), zero is the provider default
 * (proven hedged - serves CKH_HEDGE_PREFERRED and
 * CKH_HEDGE_REQUIRED). Answers the raw signature length with
 * *out set (7856/17088/16224/35664/29792/49856 bytes), or a
 * negative HSK_OSSL4_ERR_* code. */
long hsk_ossl4_slhdsa_sign(OSSL_LIB_CTX *ctx, const char *algname,
                           const char *propq, const unsigned char *priv_der,
                           size_t priv_len, const unsigned char *msg,
                           size_t msglen, const unsigned char *ctxstr,
                           size_t ctxlen, int deterministic,
                           unsigned char **out);
/* pub_der: SPKI DER (same set-match rule as sign). Off-width
 * signatures answer 0 (mismatch - they can never be valid).
 * Returns 1 (valid), 0 (bad signature),
 * HSK_OSSL4_ERR_BADKEY (bad DER key), or HSK_OSSL4_ERR_* on
 * other failures. */
int hsk_ossl4_slhdsa_verify(OSSL_LIB_CTX *ctx, const char *algname,
                            const char *propq, const unsigned char *pub_der,
                            size_t pub_len, const unsigned char *msg,
                            size_t msglen, const unsigned char *ctxstr,
                            size_t ctxlen, const unsigned char *sig,
                            size_t siglen);
/* Mints an SLH-DSA pair and answers the PKCS#8 private + SPKI
 * public DER halves (HSK_OSSL4_OK); an unknown set name is
 * BADPARAM. */
int hsk_ossl4_slhdsa_gen(OSSL_LIB_CTX *ctx, const char *propq,
                         const char *algname, unsigned char **priv_der,
                         size_t *priv_len, unsigned char **pub_der,
                         size_t *pub_len);
/* Pre-hash SLH-DSA sign (FIPS 205 HashSLH-DSA): msg is the
 * caller-formed external encoding M' (0x01 || len(ctx) || ctx
 * || DER-OID(PH) || PH(message)), signed with internal
 * encoding disabled (message-encoding 0); no context-string
 * param (the context rides inside M' only). deterministic:
 * nonzero selects deterministic signing, zero is the provider
 * default (proven hedged). Same set names, key rules,
 * widths, and error codes as hsk_ossl4_slhdsa_sign. */
long hsk_ossl4_slhdsa_sign_ph(OSSL_LIB_CTX *ctx, const char *algname,
                              const char *propq, const unsigned char *priv_der,
                              size_t priv_len, const unsigned char *msg,
                              size_t msglen, int deterministic,
                              unsigned char **out);
/* Pre-hash SLH-DSA verify over the caller-formed M' (same
 * encoding-0 path as pre-hash sign). Returns 1 (valid), 0
 * (bad signature), HSK_OSSL4_ERR_SIGLEN (off-width
 * signature), HSK_OSSL4_ERR_BADKEY (bad DER key), or
 * HSK_OSSL4_ERR_* on other failures. */
int hsk_ossl4_slhdsa_verify_ph(OSSL_LIB_CTX *ctx, const char *algname,
                               const char *propq, const unsigned char *pub_der,
                               size_t pub_len, const unsigned char *msg,
                               size_t msglen, const unsigned char *sig,
                               size_t siglen);

/* --- ML-KEM encapsulate/decapsulate/keygen ------------------- */

/* Encapsulates to a KEM public key (SPKI DER or width-exact
 * raw ek; the set name gates both shapes). The key's actual
 * set must match algname (BADKEY otherwise). Answers ct||ss
 * (768+32/1088+32/1568+32 bytes) with *out set, or a negative
 * HSK_OSSL4_ERR_* code. */
long hsk_ossl4_mlkem_encaps(OSSL_LIB_CTX *ctx, const char *algname,
                            const char *propq, const unsigned char *pub,
                            size_t pub_len, unsigned char **out);
/* Decapsulates with a KEM private key (provider-form PKCS#8
 * DER or width-exact raw dk; the set name gates both shapes).
 * The ciphertext must be exactly the set width (BADPARAM
 * otherwise). Answers the 32-byte shared secret with *out
 * set, or a negative HSK_OSSL4_ERR_* code. FIPS 203 implicit
 * rejection is provider-owned: malformed ciphertexts yield a
 * pseudorandom secret, never an error. */
long hsk_ossl4_mlkem_decaps(OSSL_LIB_CTX *ctx, const char *algname,
                            const char *propq, const unsigned char *priv,
                            size_t priv_len, const unsigned char *ct,
                            size_t ctlen, unsigned char **out);
/* Mints an ML-KEM pair and answers the provider-form PKCS#8
 * private + SPKI public DER halves (HSK_OSSL4_OK); an unknown
 * set name is BADPARAM. */
int hsk_ossl4_mlkem_gen(OSSL_LIB_CTX *ctx, const char *propq,
                        const char *algname, unsigned char **priv_der,
                        size_t *priv_len, unsigned char **pub_der,
                        size_t *pub_len);

/* --- ECDH agreement ------------------------------------------ */

/* priv_der: PKCS#8 DER base key; peer_der: SPKI DER peer key. cofactor:
 * 0 = plain agreement, nonzero = cofactor multiplication (a no-op on
 * the h=1 NIST prime curves, threaded through for mechanism honesty).
 * Returns the raw x-coordinate secret length with *out set, or a
 * negative HSK_OSSL4_ERR_* code (bad base DER ->
 * HSK_OSSL4_ERR_BADKEY; a rejected peer - bad encoding, off-curve,
 * or a base/peer curve mismatch - answers
 * HSK_OSSL4_ERR_BADPEER: the peer rides in the mechanism
 * parameters, so it is a parameter fault, not a key fault). */
long hsk_ossl4_ecdh_derive(OSSL_LIB_CTX *ctx, const char *propq,
                           const unsigned char *priv_der, size_t priv_len,
                           const unsigned char *peer_der, size_t peer_len,
                           int cofactor, unsigned char **out);

/* --- XDH agreement (X25519/X448, RFC 7748) ---------------------- */

/* priv_der: PKCS#8 Montgomery DER base key (X25519/X448 only; any
 * other key type -> HSK_OSSL4_ERR_BADKEY). peer_raw: the bare
 * RFC 7748 u-coordinate at exactly the curve width (32/56);
 * anything else answers HSK_OSSL4_ERR_BADPEER. A low-order peer
 * (the provider refuses zero-output derives) answers
 * HSK_OSSL4_ERR_BADPEER as well: the peer rides in the mechanism
 * parameters, so it is a parameter fault, not a key fault. (The
 * final derive has no other failure mode on width-exact inputs -
 * the clamped scalar is always valid - so every derive failure
 * attributes the peer.) Returns the raw shared secret length
 * (curve width) with *out set, or a negative HSK_OSSL4_ERR_*
 * code. */
long hsk_ossl4_xdh_derive(OSSL_LIB_CTX *ctx, const char *propq,
                          const unsigned char *priv_der, size_t priv_len,
                          const unsigned char *peer_raw, size_t peer_len,
                          unsigned char **out);

/* --- Public key from private (CKM_PUB_KEY_FROM_PRIV_KEY) -------- */

/* priv_der: PKCS#8 DER private half of a served family (RSA, EC,
 * Montgomery, Edwards; anything else -> HSK_OSSL4_ERR_BADKEY).
 * Exports the DER SubjectPublicKeyInfo with *out set and returns
 * its length, or a negative HSK_OSSL4_ERR_* code (bad DER ->
 * HSK_OSSL4_ERR_BADKEY). Type scope and the EC embedded-point
 * stance are the Haskell planner's; this entry is the mechanism. */
long hsk_ossl4_pub_from_priv(OSSL_LIB_CTX *ctx, const char *propq,
                             const unsigned char *priv_der, size_t priv_len,
                             unsigned char **out);

/* --- Key check and re-encoding (object import) ------------------ */

/* Load one key (is_private: PKCS#8, else SubjectPublicKeyInfo) and
 * emit the provider's own encoding of it. A public key must also
 * pass the provider's public-key check, so a point off its curve
 * refuses. A seed-only ML-DSA/ML-KEM PKCS#8 comes back with the
 * expanded key next to the seed. Returns the length with *out set,
 * or a negative HSK_OSSL4_ERR_* code (key refused ->
 * HSK_OSSL4_ERR_BADKEY). */
long hsk_ossl4_check_key(OSSL_LIB_CTX *ctx, const char *propq, int is_private,
                         const unsigned char *der, size_t derlen,
                         unsigned char **out);

/* --- Finite-field DH agreement -------------------------------- */

/* priv_der: PKCS#8 DH DER. peer_val: the bare big-endian peer
 * public value (the PKCS#11 parameter form, never DER-framed).
 * The peer is range-checked natively (1 < y < p - 1) before any
 * agreement; out-of-range, overlong (> 4 KiB input bound), or
 * empty peers answer HSK_OSSL4_ERR_BADPEER. Returns the raw
 * shared secret length (prime byte width, left-padded inside the
 * provider via DH padding) with *out set, or a negative
 * HSK_OSSL4_ERR_* code (bad base DER -> HSK_OSSL4_ERR_BADKEY). */
long hsk_ossl4_dh_derive(OSSL_LIB_CTX *ctx, const char *propq,
                         const unsigned char *priv_der, size_t priv_len,
                         const unsigned char *peer_val, size_t peer_len,
                         unsigned char **out);

/* params_der: DER domain parameters - PKCS#3 SEQ{p, g} or X9.42
 * SEQ{p, g, q} - decoded under "DH" then "DHX". Answers the
 * PKCS#8 private + SPKI public DER halves (HSK_OSSL4_OK);
 * undecodable params are HSK_OSSL4_ERR_BADKEY. priv_bits 0 leaves
 * the private value to the provider; else it has exactly that many
 * bits (PKCS#3), and a width outside 1..bits(p)-1 is
 * HSK_OSSL4_ERR_BADPARAM. */
int hsk_ossl4_dh_gen_keypair(OSSL_LIB_CTX *ctx, const char *propq,
                             const unsigned char *params_der,
                             size_t params_len, int priv_bits,
                             unsigned char **priv_der,
                             size_t *priv_len, unsigned char **pub_der,
                             size_t *pub_len);

/* --- RSA PKCS#1 v1.5 sign/verify ------------------------------ */

/* priv_der: PKCS#8 DER. raw: 0 = hash-and-sign via EVP_DigestSign
 * (mdname fetched under libctx+propq; PKCS#1 v1.5 is the provider
 * default for RSA), nonzero = raw block-type-1 operation over the
 * input (mdname ignored). Returns output length with *out set, or a
 * negative HSK_OSSL4_ERR_* code (bad DER key -> HSK_OSSL4_ERR_BADKEY). */
long hsk_ossl4_rsa_sign(OSSL_LIB_CTX *ctx, const char *mdname,
                        const char *propq, const unsigned char *priv_der,
                        size_t priv_len, const unsigned char *msg,
                        size_t msglen, int raw, unsigned char **out);

/* pub_der: SPKI DER. raw selects the same operation as sign.
 * Returns 1 (valid), 0 (bad signature), HSK_OSSL4_ERR_BADKEY (bad DER
 * key), or HSK_OSSL4_ERR_* on other failures. */
int hsk_ossl4_rsa_verify(OSSL_LIB_CTX *ctx, const char *mdname,
                         const char *propq, const unsigned char *pub_der,
                         size_t pub_len, const unsigned char *msg,
                         size_t msglen, const unsigned char *sig,
                         size_t siglen, int raw);

/* --- RSA-PSS sign/verify -------------------------------------- */

/* priv_der: PKCS#8 DER. PSS hash-and-sign with explicit MGF1 digest
 * and salt length (negative saltlen is rejected). Returns output
 * length with *out set, or a negative HSK_OSSL4_ERR_* code. */
long hsk_ossl4_rsa_pss_sign(OSSL_LIB_CTX *ctx, const char *mdname,
                            const char *mgfname, int saltlen,
                            const char *propq, const unsigned char *priv_der,
                            size_t priv_len, const unsigned char *msg,
                            size_t msglen, unsigned char **out);

/* pub_der: SPKI DER. Returns 1 (valid), 0 (bad signature),
 * HSK_OSSL4_ERR_BADKEY (bad DER key), or HSK_OSSL4_ERR_* on other
 * failures. */
int hsk_ossl4_rsa_pss_verify(OSSL_LIB_CTX *ctx, const char *mdname,
                             const char *mgfname, int saltlen,
                             const char *propq, const unsigned char *pub_der,
                             size_t pub_len, const unsigned char *msg,
                             size_t msglen, const unsigned char *sig,
                             size_t siglen);

/* The same two operations over a caller-computed digest: dgstlen
 * must be the width of mdname. */
long hsk_ossl4_rsa_pss_sign_digest(OSSL_LIB_CTX *ctx, const char *mdname,
                                   const char *mgfname, int saltlen,
                                   const char *propq,
                                   const unsigned char *priv_der,
                                   size_t priv_len, const unsigned char *dgst,
                                   size_t dgstlen, unsigned char **out);
int hsk_ossl4_rsa_pss_verify_digest(OSSL_LIB_CTX *ctx, const char *mdname,
                                    const char *mgfname, int saltlen,
                                    const char *propq,
                                    const unsigned char *pub_der,
                                    size_t pub_len, const unsigned char *dgst,
                                    size_t dgstlen, const unsigned char *sig,
                                    size_t siglen);

/* --- RSA-X9.31 sign/verify -------------------------------------- */

/* prehash: 1 = sign the caller digest directly (mdname selects the
 * X9.31 hash id only), 0 = hash the message with mdname inside the
 * provider. Sign returns the signature length or HSK_OSSL4_ERR_*. */
long hsk_ossl4_rsa_x931_sign(OSSL_LIB_CTX *ctx, const char *mdname,
                             const char *propq, const unsigned char *priv_der,
                             size_t priv_len, const unsigned char *msg,
                             size_t msglen, int prehash,
                             unsigned char **out);

/* pub_der: SPKI DER. Returns 1 (valid), 0 (bad signature),
 * HSK_OSSL4_ERR_BADKEY (bad DER key), or HSK_OSSL4_ERR_* on other
 * failures. */
int hsk_ossl4_rsa_x931_verify(OSSL_LIB_CTX *ctx, const char *mdname,
                              const char *propq, const unsigned char *pub_der,
                              size_t pub_len, const unsigned char *msg,
                              size_t msglen, const unsigned char *sig,
                              size_t siglen, int prehash);

/* --- RSA-OAEP encrypt/decrypt ---------------------------------- */

/* pub_der: SPKI DER. OAEP with explicit hash, MGF1 digest, and label
 * (labellen 0 selects the empty label). Overlong input is
 * HSK_OSSL4_ERR_BADPARAM (typed bound: k - 2*hLen - 2). Returns
 * output length with *out set, or a negative HSK_OSSL4_ERR_* code. */
long hsk_ossl4_rsa_oaep_encrypt(OSSL_LIB_CTX *ctx, const char *mdname,
                               const char *mgfname,
                               const unsigned char *label, size_t labellen,
                               const char *propq, const unsigned char *pub_der,
                               size_t pub_len, const unsigned char *in,
                               size_t inlen, unsigned char **out);

/* priv_der: PKCS#8 DER. Padding/label failures answer
 * HSK_OSSL4_ERR_AUTHFAIL (a verdict); off-modulus input lengths
 * answer HSK_OSSL4_ERR_BADPARAM; internal errors stay
 * HSK_OSSL4_ERR_NATIVE. Returns output length with *out set. */
long hsk_ossl4_rsa_oaep_decrypt(OSSL_LIB_CTX *ctx, const char *mdname,
                               const char *mgfname,
                               const unsigned char *label, size_t labellen,
                               const char *propq, const unsigned char *priv_der,
                               size_t priv_len, const unsigned char *in,
                               size_t inlen, unsigned char **out);

/* --- RSA PKCS#1 v1.5 encrypt/decrypt ------------------------------ */

/* pub_der: SPKI DER. Overlong input is HSK_OSSL4_ERR_BADPARAM
 * (typed bound: k - 11). Returns output length with *out set, or a
 * negative HSK_OSSL4_ERR_* code. */
long hsk_ossl4_rsa_pkcs1_encrypt(OSSL_LIB_CTX *ctx, const char *propq,
                                 const unsigned char *pub_der, size_t pub_len,
                                 const unsigned char *in, size_t inlen,
                                 unsigned char **out);

/* priv_der: PKCS#8 DER. Raw decrypt plus constant-time type-2
 * unpad (the 4.0 provider answers padded v1.5 failures with
 * implicit rejection, which cannot surface a verdict). Padding
 * failures answer HSK_OSSL4_ERR_AUTHFAIL (a verdict, uniform
 * like OAEP); off-modulus input lengths answer
 * HSK_OSSL4_ERR_BADPARAM; internal errors stay
 * HSK_OSSL4_ERR_NATIVE. Returns output length with *out set. */
long hsk_ossl4_rsa_pkcs1_decrypt(OSSL_LIB_CTX *ctx, const char *propq,
                                 const unsigned char *priv_der,
                                 size_t priv_len, const unsigned char *in,
                                 size_t inlen, unsigned char **out);

/* --- RSA-X.509 raw encrypt/decrypt/sign/verify -------------------- */

/* pub_der: SPKI DER. Short inputs left-pad with zero bytes to the
 * modulus width; empty or over-wide input is
 * HSK_OSSL4_ERR_BADPARAM. Returns the k-byte block length with
 * *out set, or a negative HSK_OSSL4_ERR_* code. */
long hsk_ossl4_rsa_x509_encrypt(OSSL_LIB_CTX *ctx, const char *propq,
                                const unsigned char *pub_der, size_t pub_len,
                                const unsigned char *in, size_t inlen,
                                unsigned char **out);

/* priv_der: PKCS#8 DER. The input must be exactly one modulus
 * wide (anything else is HSK_OSSL4_ERR_BADPARAM); unusable
 * blocks answer HSK_OSSL4_ERR_AUTHFAIL (a verdict, uniform like
 * v1.5/OAEP). Returns the k-byte block length with *out set. */
long hsk_ossl4_rsa_x509_decrypt(OSSL_LIB_CTX *ctx, const char *propq,
                                const unsigned char *priv_der,
                                size_t priv_len, const unsigned char *in,
                                size_t inlen, unsigned char **out);

/* priv_der: PKCS#8 DER. Same input rule as x509_encrypt.
 * Returns the k-byte signature length with *out set, or a
 * negative HSK_OSSL4_ERR_* code. */
long hsk_ossl4_rsa_x509_sign(OSSL_LIB_CTX *ctx, const char *propq,
                             const unsigned char *priv_der, size_t priv_len,
                             const unsigned char *in, size_t inlen,
                             unsigned char **out);

/* pub_der: SPKI DER. 1 is valid, 0 is a verdict-shaped mismatch
 * (bad public operation or unequal blocks, constant-time
 * compare); shape errors answer the negative HSK_OSSL4_ERR_*
 * codes. */
int hsk_ossl4_rsa_x509_verify(OSSL_LIB_CTX *ctx, const char *propq,
                              const unsigned char *pub_der, size_t pub_len,
                              const unsigned char *msg, size_t msglen,
                              const unsigned char *sig, size_t siglen);

/* --- TEST-ONLY ownership hooks (inert unless used) ----------------------- */
/*
 * Fault injection + ownership accounting for the native transfer
 * tests. Everything below except the gate type is compiled only
 * with HSK_OSSL4_TEST_HOOKS (the Haskell library's test
 * configuration); the shipped foreign library defines none of
 * it. Production paths pass no gate (NULL) and never consult
 * hook state, so a normal configuration behaves exactly as
 * before: the hooks are inert unless a test explicitly creates a
 * gate and routes gated operations through it. Gates are
 * per-test objects; parallel suites cannot cross-trigger.
 *
 * Per-gate accounting notes +1 at creation and -1 on the ACTUAL
 * native destroy (the destroy path itself notes, never the
 * Haskell cleanup claim): the counters prove native destruction
 * rather than echoing Haskell-side bookkeeping. A leaked object
 * strands a +1 exactly where the leak occurred.
 *
 * Digest handles and envs additionally ride exact process-wide
 * live-sets: creation inserts (object, gate-or-NULL), and only
 * the matching destroy claims it (returning the creating gate
 * for the -1). The sets hold every live object, however many.
 * A claim of an unknown handle records a double-free attempt
 * and skips destruction (safe no-op; the pointer is never
 * dereferenced). Attempts stay counted until a test
 * acknowledges them with hsk_ossl4_test_live_acknowledge; an
 * attempt still counted at process exit makes the process exit
 * 70. They are identically zero under the fixed ownership
 * transfer, so tests assert them without needing cross-test
 * quiescence.
 *
 * CHECKPOINT protocol (async-kill tests): a parked call is a
 * plain safe foreign call, so a parked waiter CANNOT be killed
 * out from under the gate mutex - a kill queued while parked is
 * delivered at the Haskell level only after the release lets the
 * call return, which is exactly the cleanup-before-delivery
 * ordering the transfer guarantees. Gates are freed only after
 * every waiter has returned (destroying a condition with waiters
 * is undefined); the test bracket releases before freeing.
 */
typedef struct hsk_ossl4_test_gate hsk_ossl4_test_gate_t;

#ifdef HSK_OSSL4_TEST_HOOKS

hsk_ossl4_test_gate_t *hsk_ossl4_test_gate_new(void);
void hsk_ossl4_test_gate_free(hsk_ossl4_test_gate_t *g);

/* Checkpoint arming (one-shot): mode 1 fails the next gated
 * checkpoint, mode 2 parks the next gated checkpoint until
 * released, mode 3 fails the second gated checkpoint after this
 * arm (the between-pair-copies window). Checkpoints are the
 * gated copy sites and the gated provider loads. Any other mode
 * disarms. */
void hsk_ossl4_test_gate_arm_checkpoint(hsk_ossl4_test_gate_t *g, int mode);

/* Alloc-fault arming (one-shot): the next gated allocation entry
 * fails without allocating, consuming the arm. */
void hsk_ossl4_test_gate_arm_alloc_fail(hsk_ossl4_test_gate_t *g);

/* Gate poll (never blocks): 0 proceed, 1 synchronous fault,
 * 2 park (the caller must then call gate_park). Consumes
 * one-shot arms. NULL gate: 0. */
int hsk_ossl4_test_gate_poll(hsk_ossl4_test_gate_t *g);

/* Park until gate_release (a plain safe foreign call on the
 * Haskell side, so it returns before any async exception can
 * land). Returns the release verdict (0 proceed, nonzero
 * fault). */
int hsk_ossl4_test_gate_park(hsk_ossl4_test_gate_t *g);

/* Nonzero while a checkpoint is parked in the gate (the test's
 * rendezvous: observe 1, then release - kill-mode tests queue
 * the kill while parked and release after). */
int hsk_ossl4_test_gate_parked(hsk_ossl4_test_gate_t *g);

/* Release a parked checkpoint: verdict 0 proceeds, nonzero
 * faults. The release latches - a worker that polls after it
 * consumes the verdict in its park instead of waiting - so an
 * early cleanup release is never lost. Broadcasts; harmless with
 * nobody parked. */
void hsk_ossl4_test_gate_release(hsk_ossl4_test_gate_t *g, int verdict);

/* Per-gate accounting: +1 at creation, -1 on the actual native
 * destroy (NULL-tolerant; NULL notes nothing). */
void hsk_ossl4_test_gate_note_buf(hsk_ossl4_test_gate_t *g, long delta);
long hsk_ossl4_test_gate_buf_outstanding(hsk_ossl4_test_gate_t *g);
void hsk_ossl4_test_gate_note_digest(hsk_ossl4_test_gate_t *g, long delta);
long hsk_ossl4_test_gate_digest_outstanding(hsk_ossl4_test_gate_t *g);
void hsk_ossl4_test_gate_note_env(hsk_ossl4_test_gate_t *g, long delta);
long hsk_ossl4_test_gate_env_outstanding(hsk_ossl4_test_gate_t *g);

/* Gated provider load: polls the checkpoint first (fault or park
 * per the arm), then loads like its ungated twin. Nonzero
 * verdicts and poll faults answer -1. */
int hsk_ossl4_env_load_gated(hsk_ossl4_test_gate_t *g, hsk_ossl4_env_t *env,
                             const char *name);

/* Gated allocation entries: like their ungated twins, except a
 * consumed alloc-fail arm fails first (env/init return NULL, the
 * one-shot digests answer NOMEM, final consumes its handle and
 * answers NOMEM). Successful gated env/handle creations note +1
 * env/digest; the matching -1 fires on the actual destroy
 * (env_free/digest_free claim the live-set entry). NULL gate:
 * identical to ungated. */
hsk_ossl4_env_t *hsk_ossl4_env_new_gated(hsk_ossl4_test_gate_t *g);
hsk_ossl4_md_t *hsk_ossl4_digest_init_gated(hsk_ossl4_test_gate_t *g,
                                           OSSL_LIB_CTX *ctx,
                                           const char *mdname,
                                           const char *propq);
hsk_ossl4_md_t *hsk_ossl4_digest_init_sized_gated(hsk_ossl4_test_gate_t *g,
                                                 OSSL_LIB_CTX *ctx,
                                                 const char *mdname,
                                                 const char *propq,
                                                 int outsize);
long hsk_ossl4_digest_gated(hsk_ossl4_test_gate_t *g, OSSL_LIB_CTX *ctx,
                           const char *mdname, const char *propq,
                           const unsigned char *msg, size_t msglen,
                           unsigned char **out);
long hsk_ossl4_digest_sized_gated(hsk_ossl4_test_gate_t *g, OSSL_LIB_CTX *ctx,
                                 const char *mdname, const char *propq,
                                 const unsigned char *msg, size_t msglen,
                                 int outsize, unsigned char **out);
long hsk_ossl4_digest_xof_gated(hsk_ossl4_test_gate_t *g, OSSL_LIB_CTX *ctx,
                               const char *mdname, const char *propq,
                               const unsigned char *msg, size_t msglen,
                               int outsize, unsigned char **out);
long hsk_ossl4_digest_final_gated(hsk_ossl4_test_gate_t *g, hsk_ossl4_md_t *h,
                                 unsigned char **out);

/* Gated buffer free: like hsk_ossl4_free, then notes the ACTUAL
 * native -1 buffer to the gate (the destroy path notes, never
 * the Haskell cleanup claim). */
void hsk_ossl4_free_gated(hsk_ossl4_test_gate_t *g, void *ptr, size_t len);

/* Digest double-free attempts since process start (a live-set
 * destroy of an unknown handle with no pending credit).
 * Identically zero under the fixed transfer; tests assert it. */
long hsk_ossl4_test_digest_doublefree(void);

/* Env double-free attempts since process start (same convention
 * as the digest twin). Tests assert zero. */
long hsk_ossl4_test_env_doublefree(void);

/* Returns the summed digest and env double-free attempts and
 * zeroes them. A test that provokes attempts on purpose must
 * acknowledge them, or the process exits 70 at exit. */
long hsk_ossl4_test_live_acknowledge(void);

/* Derive seams: forced faults for the BN export in the finite-field DH peer
 * pack, for the second (output) derive of the three key agreements, for
 * the output decrypt, encrypt, and sign paths. `which` selects the buffer
 * noted last. */
#define HSK_OSSL4_SEAM_PACK 0   /* dh_derive peer pack buffer (pbuf, total) */
#define HSK_OSSL4_SEAM_SECRET 1 /* derive secret buffer (secret, secretalloc) */
#define HSK_OSSL4_SEAM_OAEP 2   /* decrypt output buffer (buf, alloc) */
#define HSK_OSSL4_SEAM_ENCRYPT 3 /* encrypt output buffer (buf, alloc) */
#define HSK_OSSL4_SEAM_PKEY_SIGN 4 /* PKEY sign output buffer (buf, alloc) */
#define HSK_OSSL4_SEAM_DIGEST_SIGN 5 /* DigestSign output buffer (buf, alloc) */
void hsk_ossl4_test_seam_reset(void);
/* The nth BN_bn2nativepad call since this arm fails (1-based). */
void hsk_ossl4_test_seam_arm_bn_fail(int nth);
/* The next second derive reports *len += delta; succeed 0 fails it after
 * writing 0x5A over the whole buffer, succeed 1 lets it succeed. */
void hsk_ossl4_test_seam_arm_derive(long delta, int succeed);
/* The next output decrypt reports *len += delta and fails: realfirst 0
 * fails without calling the provider (after writing 0x5A over the whole
 * buffer), realfirst 1 performs the real call first, so provider state
 * matches the unarmed run, and then reports failure. */
void hsk_ossl4_test_seam_arm_decrypt(long delta, int realfirst);
/* The next output encrypt fails after writing 0x5A over the whole
 * buffer and reporting *len += delta. */
void hsk_ossl4_test_seam_arm_encrypt(long delta);
/* The next PKEY sign fails with -1 after writing 0x5A over the whole
 * buffer and reporting *len += delta (the negative return pins the
 * <= 0 checks: EVP_PKEY_sign answers -1/-2 on error or when the
 * operation is unsupported). */
void hsk_ossl4_test_seam_arm_pkey_sign(long delta);
/* The next DigestSign reports *len += delta; succeed 0 fails it after
 * writing 0x5A over the whole buffer, succeed 1 lets the real call
 * run and moves the reported length (mirrors arm_derive). */
void hsk_ossl4_test_seam_arm_digest_sign(long delta, int succeed);
long hsk_ossl4_test_seam_bn_calls(void);
long hsk_ossl4_test_seam_fired(void);
/* The last allocation noted for `which`: returns 1 and fills *ptr and
 * *alloc, or 0 when nothing was noted since the reset. */
int hsk_ossl4_test_seam_target(int which, void **ptr, size_t *alloc);

#endif /* HSK_OSSL4_TEST_HOOKS */

#ifdef __cplusplus
}
#endif

#endif /* HSK_OSSL4_CTX_H */
