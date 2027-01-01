/* The ossl4 shim: RSA keygen, signatures and encryption. */

#include "ossl4_internal.h"

static long hsk_ossl4_encrypt_out(EVP_PKEY_CTX *pctx, const unsigned char *in,
                                  size_t inlen, unsigned char **out)
{
    unsigned char *buf;
    size_t buflen = 0, alloc;

    if (EVP_PKEY_encrypt(pctx, NULL, &buflen, in, inlen) <= 0)
        return HSK_OSSL4_ERR_NATIVE;
    alloc = buflen;
    buf = OPENSSL_malloc(alloc);
    if (buf == NULL)
        return HSK_OSSL4_ERR_NOMEM;
    HSK_SEAM_NOTE(HSK_OSSL4_SEAM_ENCRYPT, buf, alloc);
    if (HSK_PKEY_ENCRYPT_OUT(pctx, buf, &buflen, in, inlen) <= 0) {
        OPENSSL_clear_free(buf, alloc);
        return HSK_OSSL4_ERR_NATIVE;
    }
    *out = buf;
    return (long)buflen;
}

/* --- RSA keygen ------------------------------------------------------- */

int hsk_ossl4_rsa_gen_keypair(OSSL_LIB_CTX *ctx, int bits,
                              const unsigned char *e_be, size_t e_len,
                              const char *propq, unsigned char **priv_der,
                              size_t *priv_len, unsigned char **pub_der,
                              size_t *pub_len)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[3];
    BIGNUM *ebn = NULL;
    unsigned char ele[8];
    int rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || e_be == NULL || e_len == 0 || e_len > 8 ||
        propq == NULL || priv_der == NULL || priv_len == NULL ||
        pub_der == NULL || pub_len == NULL)
        return HSK_OSSL4_ERR_BADPARAM;
    /* An odd size from 2048 up would be rounded down silently. */
    if (bits < 1024 || bits > 4096 || bits % 2 != 0)
        return HSK_OSSL4_ERR_BADPARAM;
    if ((e_be[e_len - 1] & 1) == 0)
        return HSK_OSSL4_ERR_BADPARAM;

    pctx = EVP_PKEY_CTX_new_from_name(ctx, "RSA", propq);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_keygen_init(pctx) <= 0)
        goto end;
    params[0] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_RSA_BITS, &bits);
    /* e arrives big-endian; OSSL_PARAM BN import reads
     * native-endian (see the DH peer build), so convert. The
     * stock 65537 is a byte-palindrome and masked this; a
     * non-palindromic e silently minted the wrong exponent. */
    ebn = BN_bin2bn(e_be, (int)e_len, NULL);
    if (ebn == NULL || BN_bn2nativepad(ebn, ele, (int)e_len) <= 0)
        goto end;
    params[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_E, ele, e_len);
    params[2] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_set_params(pctx, params) <= 0) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    if (EVP_PKEY_generate(pctx, &pkey) <= 0)
        goto end;
    rc = hsk_ossl4_emit_keypair(pkey, 1, priv_der, priv_len, pub_der,
                                pub_len);

end:
    BN_free(ebn);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    return rc;
}

/* Load an RSA key and its modulus width. NULL when the bytes are no RSA key:
 * another key would reach the wrong provider operation. RSA-PSS keys pass;
 * each operation still refuses what its provider call does not serve. */
static EVP_PKEY *rsa_key(OSSL_LIB_CTX *ctx, const char *propq,
                         const unsigned char *der, size_t len, int is_private,
                         size_t *k)
{
    EVP_PKEY *pkey = is_private ? hsk_ossl4_load_priv(ctx, propq, der, len)
                                : hsk_ossl4_load_pub(ctx, propq, der, len);
    int size;

    if (pkey == NULL)
        return NULL;
    size = EVP_PKEY_get_size(pkey);
    if (size <= 0 ||
        !(EVP_PKEY_is_a(pkey, "RSA") || EVP_PKEY_is_a(pkey, "RSA-PSS"))) {
        EVP_PKEY_free(pkey);
        return NULL;
    }
    *k = (size_t)size;
    return pkey;
}

/* --- RSA signatures ------------------------------------------------------ */

/* How a signature is made. */
typedef struct {
    int pad;         /* RSA_PKCS1_PADDING, _PSS_PADDING or RSA_X931_PADDING */
    const char *md;  /* NULL: the input goes in as it is, without a hash */
    const char *mgf; /* PSS only */
    int saltlen;     /* PSS only */
    int ready;       /* the input is not hashed here */
} rsa_scheme;

static int rsa_scheme_known(const rsa_scheme *how)
{
    return (how->ready == 0 || how->ready == 1) &&
        (how->md != NULL || (how->ready && how->pad == RSA_PKCS1_PADDING)) &&
        (how->mgf != NULL || how->pad != RSA_PKCS1_PSS_PADDING);
}

/* Set the padding of a signature, with the salt length and the MGF1 hash
 * for PSS. */
static int rsa_sig_padding(OSSL_LIB_CTX *ctx, const char *propq,
                           EVP_PKEY_CTX *pctx, const rsa_scheme *how)
{
    EVP_MD *mgf;
    int ok;

    if (how->pad != RSA_PKCS1_PSS_PADDING)
        return EVP_PKEY_CTX_set_rsa_padding(pctx, how->pad) > 0
            ? HSK_OSSL4_OK : HSK_OSSL4_ERR_NATIVE;
    mgf = EVP_MD_fetch(ctx, how->mgf, propq);
    ok = mgf != NULL && how->saltlen >= 0 &&
        EVP_PKEY_CTX_set_rsa_padding(pctx, how->pad) > 0 &&
        EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, how->saltlen) > 0 &&
        EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, mgf) > 0;
    EVP_MD_free(mgf);
    return ok ? HSK_OSSL4_OK : HSK_OSSL4_ERR_BADPARAM;
}

/* Prepare to sign or verify. Input to hash gives *mctx, other input *pctx;
 * the caller frees both, also after an error. */
static int rsa_sig_start(OSSL_LIB_CTX *ctx, const char *propq, EVP_PKEY *pkey,
                         const rsa_scheme *how, int sign, size_t inlen,
                         EVP_MD_CTX **mctx, EVP_PKEY_CTX **pctx)
{
    EVP_PKEY_CTX *inner = NULL; /* owned by *mctx */
    EVP_MD *md;
    int ok;

    if (!how->ready) {
        *mctx = EVP_MD_CTX_new();
        if (*mctx == NULL)
            return HSK_OSSL4_ERR_NATIVE;
        ok = sign ? EVP_DigestSignInit_ex(*mctx, &inner, how->md, ctx, propq,
                                          pkey, NULL)
                  : EVP_DigestVerifyInit_ex(*mctx, &inner, how->md, ctx, propq,
                                            pkey, NULL);
        if (ok <= 0)
            return HSK_OSSL4_ERR_NATIVE;
        /* PKCS#1 v1.5 is the default of the provider. */
        return how->pad == RSA_PKCS1_PADDING
            ? HSK_OSSL4_OK : rsa_sig_padding(ctx, propq, inner, how);
    }
    *pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
    if (*pctx == NULL ||
        (sign ? EVP_PKEY_sign_init(*pctx) : EVP_PKEY_verify_init(*pctx)) <= 0)
        return HSK_OSSL4_ERR_NATIVE;
    if (how->md != NULL) {
        /* Before the padding: X9.31 is refused without a hash. */
        md = EVP_MD_fetch(ctx, how->md, propq);
        if (md != NULL && how->pad == RSA_PKCS1_PSS_PADDING &&
            inlen != (size_t)EVP_MD_get_size(md)) {
            EVP_MD_free(md);
            return HSK_OSSL4_ERR_BADPARAM;
        }
        ok = md != NULL && EVP_PKEY_CTX_set_signature_md(*pctx, md) > 0;
        EVP_MD_free(md);
        if (!ok)
            return HSK_OSSL4_ERR_NATIVE;
    }
    return rsa_sig_padding(ctx, propq, *pctx, how);
}

static long rsa_sign(OSSL_LIB_CTX *ctx, const char *propq,
                     const unsigned char *der, size_t derlen,
                     const rsa_scheme *how, const unsigned char *msg,
                     size_t msglen, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    size_t k;
    long rc;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (msg == NULL && msglen > 0) || !rsa_scheme_known(how))
        return HSK_OSSL4_ERR_BADPARAM;
    pkey = rsa_key(ctx, propq, der, derlen, 1, &k);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* PKCS#1 block type 1 takes at most the modulus width less 11 bytes. */
    if (how->md == NULL && (k < 11 || msglen > k - 11)) {
        EVP_PKEY_free(pkey);
        return HSK_OSSL4_ERR_BADPARAM;
    }
    /* X9.31 adds a header, the id of the hash and a trailer. */
    if (how->ready && how->pad == RSA_X931_PADDING && msglen + 3 > k) {
        EVP_PKEY_free(pkey);
        return HSK_OSSL4_ERR_BADPARAM;
    }
    rc = rsa_sig_start(ctx, propq, pkey, how, 1, msglen, &mctx, &pctx);
    if (rc == HSK_OSSL4_OK)
        rc = how->ready ? hsk_ossl4_pkey_sign_out(pctx, msg, msglen, out)
                        : hsk_ossl4_digest_sign_out(mctx, msg, msglen, out);
    EVP_PKEY_CTX_free(pctx);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc;
}

static long rsa_raw(OSSL_LIB_CTX *ctx, const char *propq, EVP_PKEY *pkey,
                    int is_private, const unsigned char *in, size_t k,
                    unsigned char **out);

/* Verify a PKCS#1 v1.5 signature over empty data. libcrypto takes the
 * empty recovered data for a failure, so compare the whole block:
 * 00 01 FF..FF 00. Returns 1, 0 or a negative HSK_OSSL4_ERR_* code. */
static int rsa_verify_empty(OSSL_LIB_CTX *ctx, const char *propq,
                            EVP_PKEY *pkey, const unsigned char *sig,
                            size_t k)
{
    unsigned char *em = NULL;
    size_t i;
    int ok = 1;
    long n = rsa_raw(ctx, propq, pkey, 0, sig, k, &em);

    if (n == HSK_OSSL4_ERR_NOMEM)
        return HSK_OSSL4_ERR_NOMEM;
    if (n < 0) /* not below the modulus: no signature of this key */
        return 0;
    for (i = 0; i < k; i++) {
        unsigned char want = i == 0 || i == k - 1 ? 0x00 : i == 1 ? 0x01 : 0xFF;
        if (em[i] != want)
            ok = 0;
    }
    OPENSSL_free(em);
    return ok;
}

/* 1 for a good signature, 0 for a bad one. */
static int rsa_verify(OSSL_LIB_CTX *ctx, const char *propq,
                      const unsigned char *der, size_t derlen,
                      const rsa_scheme *how, const unsigned char *msg,
                      size_t msglen, const unsigned char *sig, size_t siglen)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    size_t k;
    int rc;

    if (ctx == NULL || propq == NULL || sig == NULL ||
        (msg == NULL && msglen > 0) || !rsa_scheme_known(how))
        return HSK_OSSL4_ERR_BADPARAM;
    pkey = rsa_key(ctx, propq, der, derlen, 0, &k);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    if (siglen != k) {
        rc = HSK_OSSL4_ERR_SIGLEN; /* a signature is as wide as the modulus */
    } else if (how->md == NULL && msglen == 0) {
        rc = rsa_verify_empty(ctx, propq, pkey, sig, siglen);
        if (rc >= 0)
            rc = hsk_ossl4_verdict(rc);
    } else {
        rc = rsa_sig_start(ctx, propq, pkey, how, 0, msglen, &mctx, &pctx);
        if (rc == HSK_OSSL4_OK) {
            rc = hsk_ossl4_verdict(
                how->ready ? EVP_PKEY_verify(pctx, sig, siglen, msg, msglen)
                           : EVP_DigestVerify(mctx, sig, siglen, msg, msglen));
        }
    }
    EVP_PKEY_CTX_free(pctx);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc;
}

/* PKCS#1 v1.5. With raw set the input is the block to pad (CKM_RSA_PKCS). */
long hsk_ossl4_rsa_sign(OSSL_LIB_CTX *ctx, const char *mdname,
                        const char *propq, const unsigned char *priv_der,
                        size_t priv_len, const unsigned char *msg,
                        size_t msglen, int raw, unsigned char **out)
{
    rsa_scheme how = { RSA_PKCS1_PADDING, raw ? NULL : mdname, NULL, 0, raw };

    return rsa_sign(ctx, propq, priv_der, priv_len, &how, msg, msglen, out);
}

int hsk_ossl4_rsa_verify(OSSL_LIB_CTX *ctx, const char *mdname,
                         const char *propq, const unsigned char *pub_der,
                         size_t pub_len, const unsigned char *msg,
                         size_t msglen, const unsigned char *sig,
                         size_t siglen, int raw)
{
    rsa_scheme how = { RSA_PKCS1_PADDING, raw ? NULL : mdname, NULL, 0, raw };

    return rsa_verify(ctx, propq, pub_der, pub_len, &how, msg, msglen, sig,
                      siglen);
}

long hsk_ossl4_rsa_pss_sign(OSSL_LIB_CTX *ctx, const char *mdname,
                            const char *mgfname, int saltlen,
                            const char *propq, const unsigned char *priv_der,
                            size_t priv_len, const unsigned char *msg,
                            size_t msglen, unsigned char **out)
{
    rsa_scheme how = { RSA_PKCS1_PSS_PADDING, mdname, mgfname, saltlen, 0 };

    return rsa_sign(ctx, propq, priv_der, priv_len, &how, msg, msglen, out);
}

int hsk_ossl4_rsa_pss_verify(OSSL_LIB_CTX *ctx, const char *mdname,
                             const char *mgfname, int saltlen,
                             const char *propq, const unsigned char *pub_der,
                             size_t pub_len, const unsigned char *msg,
                             size_t msglen, const unsigned char *sig,
                             size_t siglen)
{
    rsa_scheme how = { RSA_PKCS1_PSS_PADDING, mdname, mgfname, saltlen, 0 };

    return rsa_verify(ctx, propq, pub_der, pub_len, &how, msg, msglen, sig,
                      siglen);
}

long hsk_ossl4_rsa_pss_sign_digest(OSSL_LIB_CTX *ctx, const char *mdname,
                                   const char *mgfname, int saltlen,
                                   const char *propq,
                                   const unsigned char *priv_der,
                                   size_t priv_len, const unsigned char *dgst,
                                   size_t dgstlen, unsigned char **out)
{
    rsa_scheme how = { RSA_PKCS1_PSS_PADDING, mdname, mgfname, saltlen, 1 };

    return rsa_sign(ctx, propq, priv_der, priv_len, &how, dgst, dgstlen, out);
}

int hsk_ossl4_rsa_pss_verify_digest(OSSL_LIB_CTX *ctx, const char *mdname,
                                    const char *mgfname, int saltlen,
                                    const char *propq,
                                    const unsigned char *pub_der,
                                    size_t pub_len, const unsigned char *dgst,
                                    size_t dgstlen, const unsigned char *sig,
                                    size_t siglen)
{
    rsa_scheme how = { RSA_PKCS1_PSS_PADDING, mdname, mgfname, saltlen, 1 };

    return rsa_verify(ctx, propq, pub_der, pub_len, &how, dgst, dgstlen, sig,
                      siglen);
}

/* X9.31. With prehash set the input is the digest. */
long hsk_ossl4_rsa_x931_sign(OSSL_LIB_CTX *ctx, const char *mdname,
                             const char *propq, const unsigned char *priv_der,
                             size_t priv_len, const unsigned char *msg,
                             size_t msglen, int prehash, unsigned char **out)
{
    rsa_scheme how = { RSA_X931_PADDING, mdname, NULL, 0, prehash };

    return rsa_sign(ctx, propq, priv_der, priv_len, &how, msg, msglen, out);
}

int hsk_ossl4_rsa_x931_verify(OSSL_LIB_CTX *ctx, const char *mdname,
                              const char *propq, const unsigned char *pub_der,
                              size_t pub_len, const unsigned char *msg,
                              size_t msglen, const unsigned char *sig,
                              size_t siglen, int prehash)
{
    rsa_scheme how = { RSA_X931_PADDING, mdname, NULL, 0, prehash };

    return rsa_verify(ctx, propq, pub_der, pub_len, &how, msg, msglen, sig,
                      siglen);
}

/* --- RSA encryption ------------------------------------------------------- */

/* The OAEP hashes and label. */
typedef struct {
    EVP_MD *md;
    EVP_MD *mgf;
    const unsigned char *label;
    size_t labellen;
} rsa_oaep;

/* A context to encrypt or decrypt with one padding; NULL after an error. */
static EVP_PKEY_CTX *rsa_cipher_ctx(OSSL_LIB_CTX *ctx, const char *propq,
                                    EVP_PKEY *pkey, int encrypt, int pad,
                                    const rsa_oaep *oaep)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
    OSSL_PARAM params[2];

    if (pctx == NULL)
        return NULL;
    if ((encrypt ? EVP_PKEY_encrypt_init(pctx)
                 : EVP_PKEY_decrypt_init(pctx)) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(pctx, pad) <= 0)
        goto fail;
    if (oaep != NULL) {
        if (EVP_PKEY_CTX_set_rsa_oaep_md(pctx, oaep->md) <= 0 ||
            EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, oaep->mgf) <= 0)
            goto fail;
        /* The provider copies the label. */
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL, (void *)oaep->label,
            oaep->labellen);
        params[1] = OSSL_PARAM_construct_end();
        if (oaep->labellen > 0 && EVP_PKEY_CTX_set_params(pctx, params) <= 0)
            goto fail;
    }
    return pctx;

fail:
    EVP_PKEY_CTX_free(pctx);
    return NULL;
}

/* Decrypt one block to a new buffer of *alloc bytes, which the caller
 * clears by that size. After a good setup and a length check each failure
 * comes from the data, so all give the same answer: telling them apart helps
 * an attacker (Manger 2001), and PKCS#11 v3.2 asks for
 * CKR_ENCRYPTED_DATA_INVALID. */
static long rsa_decrypt_out(EVP_PKEY_CTX *pctx, const unsigned char *in,
                            size_t inlen, unsigned char **out, size_t *alloc)
{
    unsigned char *buf;
    size_t buflen = 0;

    if (EVP_PKEY_decrypt(pctx, NULL, &buflen, in, inlen) <= 0)
        goto bad;
    *alloc = buflen > 0 ? buflen : 1;
    buf = OPENSSL_malloc(*alloc);
    if (buf == NULL)
        return HSK_OSSL4_ERR_NOMEM;
    HSK_SEAM_NOTE(HSK_OSSL4_SEAM_OAEP, buf, *alloc);
    /* A failed call may still write buflen. */
    if (HSK_PKEY_DECRYPT_OUT(pctx, buf, &buflen, in, inlen) <= 0) {
        OPENSSL_clear_free(buf, *alloc);
        goto bad;
    }
    *out = buf;
    return (long)buflen;

bad:
    if (hsk_ossl4_out_of_memory())
        return HSK_OSSL4_ERR_NOMEM;
    ERR_clear_error();
    return HSK_OSSL4_ERR_AUTHFAIL;
}

/* The RSA operation itself over a block as wide as the modulus. A number
 * that is not below the modulus gives HSK_OSSL4_ERR_AUTHFAIL. */
static long rsa_raw(OSSL_LIB_CTX *ctx, const char *propq, EVP_PKEY *pkey,
                    int is_private, const unsigned char *in, size_t k,
                    unsigned char **out)
{
    EVP_PKEY_CTX *pctx =
        rsa_cipher_ctx(ctx, propq, pkey, !is_private, RSA_NO_PADDING, NULL);
    size_t alloc = 0;
    long rc;

    if (pctx == NULL)
        return HSK_OSSL4_ERR_NATIVE;
    rc = is_private ? rsa_decrypt_out(pctx, in, k, out, &alloc)
                    : hsk_ossl4_encrypt_out(pctx, in, k, out);
    EVP_PKEY_CTX_free(pctx);
    return rc == HSK_OSSL4_ERR_NATIVE ? HSK_OSSL4_ERR_AUTHFAIL : rc;
}

/* The input with zeros in front, as wide as the modulus; the caller clears
 * it. NULL with *rc set for an empty or too long input. */
static unsigned char *rsa_left_pad(const unsigned char *in, size_t inlen,
                                   size_t k, long *rc)
{
    unsigned char *padded;

    *rc = HSK_OSSL4_ERR_BADPARAM;
    if (inlen == 0 || inlen > k)
        return NULL;
    *rc = HSK_OSSL4_ERR_NOMEM;
    padded = OPENSSL_malloc(k);
    if (padded == NULL)
        return NULL;
    memset(padded, 0, k - inlen);
    memcpy(padded + (k - inlen), in, inlen);
    return padded;
}

/* Encrypt with a padding that takes at most the modulus width less
 * overhead bytes. */
static long rsa_encrypt(OSSL_LIB_CTX *ctx, const char *propq,
                        EVP_PKEY *pkey, size_t k, size_t overhead, int pad,
                        const rsa_oaep *oaep, const unsigned char *in,
                        size_t inlen, unsigned char **out)
{
    EVP_PKEY_CTX *pctx;
    long rc;

    if (k <= overhead || inlen > k - overhead)
        return HSK_OSSL4_ERR_BADPARAM;
    pctx = rsa_cipher_ctx(ctx, propq, pkey, 1, pad, oaep);
    if (pctx == NULL)
        return HSK_OSSL4_ERR_NATIVE;
    rc = hsk_ossl4_encrypt_out(pctx, in, inlen, out);
    EVP_PKEY_CTX_free(pctx);
    return rc;
}

/* OAEP in one direction. */
static long rsa_oaep_run(OSSL_LIB_CTX *ctx, int encrypt, const char *mdname,
                         const char *mgfname, const unsigned char *label,
                         size_t labellen, const char *propq,
                         const unsigned char *der, size_t derlen,
                         const unsigned char *in, size_t inlen,
                         unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    rsa_oaep oaep = { NULL, NULL, label, labellen };
    EVP_PKEY_CTX *pctx;
    EVP_PKEY *pkey;
    size_t k, alloc = 0;
    long rc = HSK_OSSL4_ERR_BADPARAM;

    if (ctx == NULL || mdname == NULL || mgfname == NULL || propq == NULL ||
        out == NULL || (in == NULL && inlen > 0) ||
        (label == NULL && labellen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    pkey = rsa_key(ctx, propq, der, derlen, !encrypt, &k);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    oaep.md = EVP_MD_fetch(ctx, mdname, propq);
    oaep.mgf = EVP_MD_fetch(ctx, mgfname, propq);
    if (oaep.md != NULL && oaep.mgf != NULL && encrypt) {
        rc = rsa_encrypt(ctx, propq, pkey, k,
                         2 * (size_t)EVP_MD_get_size(oaep.md) + 2,
                         RSA_PKCS1_OAEP_PADDING, &oaep, in, inlen, out);
    } else if (oaep.md != NULL && oaep.mgf != NULL && inlen == k) {
        /* A ciphertext of another length is refused above, as wrong use. */
        pctx = rsa_cipher_ctx(ctx, propq, pkey, 0, RSA_PKCS1_OAEP_PADDING,
                              &oaep);
        if (pctx != NULL)
            rc = rsa_decrypt_out(pctx, in, inlen, out, &alloc);
        EVP_PKEY_CTX_free(pctx);
    }
    EVP_MD_free(oaep.mgf);
    EVP_MD_free(oaep.md);
    EVP_PKEY_free(pkey);
    return rc;
}

long hsk_ossl4_rsa_oaep_encrypt(OSSL_LIB_CTX *ctx, const char *mdname,
                               const char *mgfname,
                               const unsigned char *label, size_t labellen,
                               const char *propq, const unsigned char *pub_der,
                               size_t pub_len, const unsigned char *in,
                               size_t inlen, unsigned char **out)
{
    return rsa_oaep_run(ctx, 1, mdname, mgfname, label, labellen, propq,
                        pub_der, pub_len, in, inlen, out);
}

long hsk_ossl4_rsa_oaep_decrypt(OSSL_LIB_CTX *ctx, const char *mdname,
                               const char *mgfname,
                               const unsigned char *label, size_t labellen,
                               const char *propq, const unsigned char *priv_der,
                               size_t priv_len, const unsigned char *in,
                               size_t inlen, unsigned char **out)
{
    return rsa_oaep_run(ctx, 0, mdname, mgfname, label, labellen, propq,
                        priv_der, priv_len, in, inlen, out);
}

long hsk_ossl4_rsa_pkcs1_encrypt(OSSL_LIB_CTX *ctx, const char *propq,
                                 const unsigned char *pub_der, size_t pub_len,
                                 const unsigned char *in, size_t inlen,
                                 unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey;
    size_t k;
    long rc;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (in == NULL && inlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    pkey = rsa_key(ctx, propq, pub_der, pub_len, 0, &k);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    rc = rsa_encrypt(ctx, propq, pkey, k, 11, RSA_PKCS1_PADDING, NULL, in,
                     inlen, out);
    EVP_PKEY_free(pkey);
    return rc;
}

/* The provider answers a bad PKCS#1 v1.5 padding with random bytes and no
 * error, but PKCS#11 wants a verdict. So decrypt the raw block and take the
 * padding off here, in constant time. */
long hsk_ossl4_rsa_pkcs1_decrypt(OSSL_LIB_CTX *ctx, const char *propq,
                                 const unsigned char *priv_der,
                                 size_t priv_len, const unsigned char *in,
                                 size_t inlen, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey;
    unsigned char *em = NULL;
    unsigned char *msg = NULL;
    size_t k;
    int len;
    long rc = HSK_OSSL4_ERR_BADPARAM;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (in == NULL && inlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    pkey = rsa_key(ctx, propq, priv_der, priv_len, 1, &k);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    if (inlen != k)
        goto end;
    rc = rsa_raw(ctx, propq, pkey, 1, in, k, &em);
    if (rc < 0)
        goto end;
    msg = OPENSSL_malloc(k);
    if (msg == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    /* Deprecated since 3.0, but EVP has no call that gives the verdict. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    len = RSA_padding_check_PKCS1_type_2(msg, (int)k, em, (int)k, (int)k);
#pragma GCC diagnostic pop
    if (len < 0) {
        rc = HSK_OSSL4_ERR_AUTHFAIL;
        goto end;
    }
    *out = OPENSSL_malloc(len > 0 ? (size_t)len : 1);
    if (*out == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    memcpy(*out, msg, (size_t)len);
    rc = len;

end:
    OPENSSL_clear_free(msg, k);
    OPENSSL_clear_free(em, k);
    EVP_PKEY_free(pkey);
    return rc;
}

/* --- raw RSA (CKM_RSA_X_509) ----------------------------------------------- */

/* The raw operation over an input of up to the modulus width. */
static long rsa_x509_run(OSSL_LIB_CTX *ctx, const char *propq,
                         const unsigned char *der, size_t derlen,
                         int is_private, int pads, const unsigned char *in,
                         size_t inlen, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey;
    unsigned char *padded;
    size_t k;
    long rc = HSK_OSSL4_ERR_BADPARAM;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (in == NULL && inlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    pkey = rsa_key(ctx, propq, der, derlen, is_private, &k);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    if (pads || inlen == k) {
        padded = rsa_left_pad(in, inlen, k, &rc);
        if (padded != NULL) {
            rc = rsa_raw(ctx, propq, pkey, is_private, padded, k, out);
            OPENSSL_clear_free(padded, k);
        }
    }
    EVP_PKEY_free(pkey);
    return rc;
}

long hsk_ossl4_rsa_x509_encrypt(OSSL_LIB_CTX *ctx, const char *propq,
                                const unsigned char *pub_der, size_t pub_len,
                                const unsigned char *in, size_t inlen,
                                unsigned char **out)
{
    return rsa_x509_run(ctx, propq, pub_der, pub_len, 0, 1, in, inlen, out);
}

/* A ciphertext is exactly as wide as the modulus. */
long hsk_ossl4_rsa_x509_decrypt(OSSL_LIB_CTX *ctx, const char *propq,
                                const unsigned char *priv_der, size_t priv_len,
                                const unsigned char *in, size_t inlen,
                                unsigned char **out)
{
    return rsa_x509_run(ctx, propq, priv_der, priv_len, 1, 0, in, inlen, out);
}

long hsk_ossl4_rsa_x509_sign(OSSL_LIB_CTX *ctx, const char *propq,
                             const unsigned char *priv_der, size_t priv_len,
                             const unsigned char *in, size_t inlen,
                             unsigned char **out)
{
    return rsa_x509_run(ctx, propq, priv_der, priv_len, 1, 1, in, inlen, out);
}

int hsk_ossl4_rsa_x509_verify(OSSL_LIB_CTX *ctx, const char *propq,
                              const unsigned char *pub_der, size_t pub_len,
                              const unsigned char *msg, size_t msglen,
                              const unsigned char *sig, size_t siglen)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey;
    unsigned char *padded = NULL;
    unsigned char *recovered = NULL;
    size_t k;
    long rc = HSK_OSSL4_ERR_SIGLEN;

    if (ctx == NULL || propq == NULL ||
        (msg == NULL && msglen > 0) || (sig == NULL && siglen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    pkey = rsa_key(ctx, propq, pub_der, pub_len, 0, &k);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    if (siglen == k)
        padded = rsa_left_pad(msg, msglen, k, &rc);
    if (padded != NULL) {
        rc = rsa_raw(ctx, propq, pkey, 0, sig, k, &recovered);
        if (rc != HSK_OSSL4_ERR_NOMEM)
            rc = rc == (long)k && CRYPTO_memcmp(recovered, padded, k) == 0;
    }
    OPENSSL_clear_free(padded, k);
    OPENSSL_clear_free(recovered, k);
    EVP_PKEY_free(pkey);
    return (int)rc;
}
