/* Narrow OpenSSL 4 provider-only shim: private libctx lifecycle plus
 * typed fetch+run helpers. See ossl4_ctx.h for the contract.
 *
 * Provider-only API surface used here: OSSL_LIB_CTX_*, OSSL_PROVIDER_*,
 * EVP_MD_fetch, EVP_CIPHER_fetch, EVP_MAC_fetch, EVP_PKEY_* (CTX_new_from_name,
 * CTX_new_from_pkey, keygen, DigestSign/Verify, sign/verify, RSA padding
 * selection, get_octet_string_param), OSSL_PARAM, d2i/i2d
 * key codecs, RAND_bytes_ex (libctx DRBG), plus BIGNUM/ECDSA_SIG
 * helpers for the DER<->raw signature encoding conversion (encoding
 * only; no key operations). Banned and absent by construction:
 * ENGINE_*, *_meth_*, RSA_sign, AES_encrypt, EC_KEY_*,
 * OPENSSL_cleanup, OPENSSL_atexit.
 */

/* Private to the cbits/ossl4_*.c files: ossl4_ctx.h is the contract. */

#ifndef HSK_OSSL4_INTERNAL_H
#define HSK_OSSL4_INTERNAL_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "ossl4_ctx.h"

#include <dlfcn.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/decoder.h>
#include <openssl/dh.h>
#include <openssl/dsa.h>
#include <openssl/ec.h>
#include <openssl/ecerr.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/rsaerr.h>
#include <openssl/x509.h>

/* haskoki.map exports every hsk_ symbol of the module; a helper shared
 * between these files must stay out of that surface. */
#define HSK_HIDDEN __attribute__((visibility("hidden")))

/* --- derive seams (test configuration only) --------------------------------
 * The test configuration routes the BN export in the finite-field DH peer
 * pack, the second (output) derive, and the output decrypt, encrypt, and
 * sign calls through seams, so the tests can force the faults that no
 * provider produces on demand. The shipped module calls the OpenSSL
 * functions directly. */
#ifdef HSK_OSSL4_TEST_HOOKS
HSK_HIDDEN int hsk_seam_bn2nativepad(
    const BIGNUM *a, unsigned char *to, int n);
HSK_HIDDEN int hsk_seam_pkey_derive(
    EVP_PKEY_CTX *c, unsigned char *k, size_t *l);
HSK_HIDDEN int hsk_seam_pkey_decrypt(EVP_PKEY_CTX *c, unsigned char *o,
                                     size_t *l, const unsigned char *in,
                                     size_t inlen);
HSK_HIDDEN int hsk_seam_pkey_encrypt(EVP_PKEY_CTX *c, unsigned char *o,
                                     size_t *l, const unsigned char *in,
                                     size_t inlen);
HSK_HIDDEN int hsk_seam_pkey_sign(EVP_PKEY_CTX *c, unsigned char *s, size_t *l,
                                  const unsigned char *t, size_t tlen);
HSK_HIDDEN int hsk_seam_digest_sign(EVP_MD_CTX *c, unsigned char *s, size_t *l,
                                    const unsigned char *t, size_t tlen);
HSK_HIDDEN void hsk_seam_note(int which, void *p, size_t n);
#define HSK_BN2NATIVEPAD(a, to, n) hsk_seam_bn2nativepad((a), (to), (n))
#define HSK_PKEY_DERIVE_OUT(c, k, l) hsk_seam_pkey_derive((c), (k), (l))
#define HSK_PKEY_DECRYPT_OUT(c, o, l, i, n) \
    hsk_seam_pkey_decrypt((c), (o), (l), (i), (n))
#define HSK_PKEY_ENCRYPT_OUT(c, o, l, i, n) \
    hsk_seam_pkey_encrypt((c), (o), (l), (i), (n))
#define HSK_PKEY_SIGN_OUT(c, s, l, t, n) \
    hsk_seam_pkey_sign((c), (s), (l), (t), (n))
#define HSK_DIGEST_SIGN_OUT(c, s, l, t, n) \
    hsk_seam_digest_sign((c), (s), (l), (t), (n))
#define HSK_SEAM_NOTE(w, p, n) hsk_seam_note((w), (p), (n))
#else
#define HSK_BN2NATIVEPAD(a, to, n) BN_bn2nativepad((a), (to), (n))
#define HSK_PKEY_DERIVE_OUT(c, k, l) EVP_PKEY_derive((c), (k), (l))
#define HSK_PKEY_DECRYPT_OUT(c, o, l, i, n) EVP_PKEY_decrypt((c), (o), (l), (i), (n))
#define HSK_PKEY_ENCRYPT_OUT(c, o, l, i, n) EVP_PKEY_encrypt((c), (o), (l), (i), (n))
#define HSK_PKEY_SIGN_OUT(c, s, l, t, n) EVP_PKEY_sign((c), (s), (l), (t), (n))
#define HSK_DIGEST_SIGN_OUT(c, s, l, t, n) EVP_DigestSign((c), (s), (l), (t), (n))
#define HSK_SEAM_NOTE(w, p, n) ((void)0)
#endif

#ifdef HSK_OSSL4_TEST_HOOKS
/* --- TEST-ONLY live-sets (actual-destroy attribution + hardening) --------- */
/*
 * Every digest handle and env rides an exact process-wide set:
 * creation inserts (object, gate-or-NULL), destruction claims.
 * The set grows without bound (libc realloc by doubling, never
 * OPENSSL_*, so the instrument stays out of OpenSSL allocation
 * counts; a failed growth aborts), so every live object is
 * tracked and every claim finds its own entry. The claim hands
 * the creating gate back so the destroy path itself can note the
 * ACTUAL native destruction (ungated: none). A claim of an
 * unknown handle records a double-free attempt and skips
 * destruction: it never destroys and never dereferences the
 * pointer. Comparison is by pointer value only. Caveat: an
 * address reused by a LATER object between a destroy and a stale
 * repeat misattributes the stale free to the new owner, whose own
 * free is then the unknown one; either way the attempt is
 * counted. Attempts must be acknowledged: an attempt still
 * counted at process exit makes the process exit 70.
 */
typedef struct hsk_test_live {
    pthread_mutex_t mu;
    const void **ptrs;
    hsk_ossl4_test_gate_t **gates;
    size_t n, cap;
    long doublefree; /* unknown destroys, until acknowledged */
} hsk_test_live_t;

HSK_HIDDEN extern hsk_test_live_t hsk_test_digests;
HSK_HIDDEN extern hsk_test_live_t hsk_test_envs;

HSK_HIDDEN void hsk_test_live_insert(hsk_test_live_t *s, const void *h,
                                     hsk_ossl4_test_gate_t *g);
HSK_HIDDEN int hsk_test_live_claim(hsk_test_live_t *s, const void *h,
                                   hsk_ossl4_test_gate_t **gate);

#define HSK_LIVE_INSERT(set, h, g) hsk_test_live_insert((set), (h), (g))
#else
/* Production configuration: no live-sets; the gate is always NULL. */
#define HSK_LIVE_INSERT(set, h, g) ((void)(g))
#endif /* HSK_OSSL4_TEST_HOOKS */

/* --- shared helpers ---------------------------------------------------- */

/* defined in ossl4_ctx.c */
HSK_HIDDEN hsk_ossl4_env_t *hsk_ossl4_env_new_core(hsk_ossl4_test_gate_t *g);
HSK_HIDDEN long hsk_ossl4_digest_sign_alloc(EVP_MD_CTX *mctx,
                                            const unsigned char *msg,
                                            size_t msglen, unsigned char **out,
                                            size_t *alloc);
HSK_HIDDEN long hsk_ossl4_pkey_sign_alloc(EVP_PKEY_CTX *pctx,
                                          const unsigned char *in,
                                          size_t inlen, unsigned char **out,
                                          size_t *alloc);
HSK_HIDDEN long hsk_ossl4_digest_sign_out(EVP_MD_CTX *mctx,
                                          const unsigned char *msg,
                                          size_t msglen, unsigned char **out);
HSK_HIDDEN long hsk_ossl4_pkey_sign_out(EVP_PKEY_CTX *pctx,
                                        const unsigned char *in, size_t inlen,
                                        unsigned char **out);
HSK_HIDDEN hsk_ossl4_md_t *hsk_ossl4_digest_init_core(hsk_ossl4_test_gate_t *g,
                                                      OSSL_LIB_CTX *ctx,
                                                      const char *mdname,
                                                      const char *propq,
                                                      int outsize);
HSK_HIDDEN int hsk_ossl4_emit_keypair(EVP_PKEY *pkey, int pkcs8,
                                      unsigned char **priv_der,
                                      size_t *priv_len,
                                      unsigned char **pub_der,
                                      size_t *pub_len);
HSK_HIDDEN int hsk_ossl4_gen_named(OSSL_LIB_CTX *ctx, const char *propq,
                                   const char *algname,
                                   unsigned char **priv_der, size_t *priv_len,
                                   unsigned char **pub_der, size_t *pub_len);
HSK_HIDDEN EVP_PKEY *hsk_ossl4_load_priv(OSSL_LIB_CTX *ctx, const char *propq,
                                         const unsigned char *der,
                                         size_t derlen);
HSK_HIDDEN EVP_PKEY *hsk_ossl4_load_pub(OSSL_LIB_CTX *ctx, const char *propq,
                                        const unsigned char *der,
                                        size_t derlen);
/* Decode DER domain parameters of one type (DH, DHX or DSA), NULL when they
 * are not of that type; generate a key pair in a domain. */
HSK_HIDDEN EVP_PKEY *hsk_ossl4_load_domain(OSSL_LIB_CTX *ctx,
                                           const char *propq, const char *type,
                                           const unsigned char *der,
                                           size_t derlen);
HSK_HIDDEN int hsk_ossl4_gen_in_domain(EVP_PKEY *domain,
                                       unsigned char **priv_der,
                                       size_t *priv_len,
                                       unsigned char **pub_der,
                                       size_t *pub_len);
/* The answer of a provider verify call: 1 good, 0 bad signature, which is
 * no error, or HSK_OSSL4_ERR_NATIVE. */
HSK_HIDDEN int hsk_ossl4_verdict(int answer);

#endif /* HSK_OSSL4_INTERNAL_H */
