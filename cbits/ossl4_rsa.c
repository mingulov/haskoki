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

/* RSA-family shims serve RSA keys only: a foreign key would otherwise
 * dispatch into the wrong provider operation. RSA-PSS keys pass; each
 * operation still refuses combinations its provider call does not serve.
 * Takes the loaded key; NULL, with the key freed, when it is not RSA. */
static EVP_PKEY *hsk_ossl4_rsa_only(EVP_PKEY *pkey)
{
    if (pkey != NULL &&
        !(EVP_PKEY_is_a(pkey, "RSA") || EVP_PKEY_is_a(pkey, "RSA-PSS"))) {
        EVP_PKEY_free(pkey);
        return NULL;
    }
    return pkey;
}

/* RSA signatures are exactly one modulus wide; any other length is
 * disproved by length alone (SIGLEN). */
static int hsk_ossl4_rsa_sig_width(EVP_PKEY *pkey, size_t siglen)
{
    int ksize = EVP_PKEY_get_size(pkey);

    if (ksize <= 0)
        return HSK_OSSL4_ERR_BADPARAM;
    return siglen == (size_t)ksize ? HSK_OSSL4_OK : HSK_OSSL4_ERR_SIGLEN;
}

/* --- RSA PKCS#1 v1.5 sign/verify ------------------------------- */

long hsk_ossl4_rsa_sign(OSSL_LIB_CTX *ctx, const char *mdname,
                        const char *propq, const unsigned char *priv_der,
                        size_t priv_len, const unsigned char *msg,
                        size_t msglen, int raw, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (msg == NULL && msglen > 0) ||
        (raw != 0 && raw != 1) || (raw == 0 && mdname == NULL))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;

    if (raw == 0) {
        /* Hash-and-sign: the provider defaults RSA to PKCS#1 v1.5. */
        mctx = EVP_MD_CTX_new();
        if (mctx == NULL)
            goto end;
        if (!EVP_DigestSignInit_ex(mctx, NULL, mdname, ctx, propq, pkey, NULL))
            goto end;
        rc = hsk_ossl4_digest_sign_out(mctx, msg, msglen, out);
    } else {
        /* Raw block-type-1 operation over the input (CKM_RSA_PKCS):
         * no hashing; the provider pads. Block type 1 takes at most
         * the modulus width less 11 bytes. */
        int ksize = EVP_PKEY_get_size(pkey);
        if (ksize < 11 || msglen > (size_t)ksize - 11) {
            rc = HSK_OSSL4_ERR_BADPARAM;
            goto end;
        }
        pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
        if (pctx == NULL)
            goto end;
        if (EVP_PKEY_sign_init(pctx) <= 0 ||
            EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) <= 0)
            goto end;
        rc = hsk_ossl4_pkey_sign_out(pctx, msg, msglen, out);
    }

end:
    EVP_PKEY_CTX_free(pctx);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc;
}

static long x509_pub_op(OSSL_LIB_CTX *ctx, const char *propq, EVP_PKEY *pkey,
                        const unsigned char *in, size_t k,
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
    long n = x509_pub_op(ctx, propq, pkey, sig, k, &em);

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

int hsk_ossl4_rsa_verify(OSSL_LIB_CTX *ctx, const char *mdname,
                         const char *propq, const unsigned char *pub_der,
                         size_t pub_len, const unsigned char *msg,
                         size_t msglen, const unsigned char *sig,
                         size_t siglen, int raw)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    int rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || sig == NULL ||
        (msg == NULL && msglen > 0) ||
        (raw != 0 && raw != 1) || (raw == 0 && mdname == NULL))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_pub(ctx, propq, pub_der, pub_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;

    {
        int fit = hsk_ossl4_rsa_sig_width(pkey, siglen);
        if (fit != HSK_OSSL4_OK) {
            EVP_PKEY_free(pkey);
            return fit;
        }
    }

    if (raw == 0) {
        mctx = EVP_MD_CTX_new();
        if (mctx == NULL)
            goto end;
        if (!EVP_DigestVerifyInit_ex(mctx, NULL, mdname, ctx, propq, pkey, NULL))
            goto end;
        rc = EVP_DigestVerify(mctx, sig, siglen, msg, msglen);
    } else if (msglen == 0) {
        rc = rsa_verify_empty(ctx, propq, pkey, sig, siglen);
    } else {
        pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
        if (pctx == NULL)
            goto end;
        if (EVP_PKEY_verify_init(pctx) <= 0 ||
            EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) <= 0)
            goto end;
        rc = EVP_PKEY_verify(pctx, sig, siglen, msg, msglen);
    }
    if (rc < 0) {
        /* Internal error (not a plain mismatch); keep the queue clean. */
        rc = HSK_OSSL4_ERR_NATIVE;
        goto end;
    }
    /* rc is 1 (valid) or 0 (bad signature) here. */
    ERR_clear_error();

end:
    EVP_PKEY_CTX_free(pctx);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc;
}

/* --- RSA-PSS sign/verify --------------------------------------- */

/* Configure PSS padding on an initialized DigestSign/Verify md context:
 * fetch the MGF1 digest under libctx+propq, select PSS + salt length +
 * MGF. The md context owns pctx (freed by EVP_MD_CTX_free). */
static int hsk_ossl4_pss_params(OSSL_LIB_CTX *ctx, EVP_PKEY_CTX **pctx,
                                const char *mgfname, int saltlen,
                                const char *propq)
{
    EVP_MD *mgfmd = NULL;
    int ok = 0;

    if (saltlen < 0)
        return 0;
    mgfmd = EVP_MD_fetch(ctx, mgfname, propq);
    if (mgfmd == NULL)
        return 0;
    if (*pctx == NULL)
        goto end;
    ok = EVP_PKEY_CTX_set_rsa_padding(*pctx, RSA_PKCS1_PSS_PADDING) > 0 &&
        EVP_PKEY_CTX_set_rsa_pss_saltlen(*pctx, saltlen) > 0 &&
        EVP_PKEY_CTX_set_rsa_mgf1_md(*pctx, mgfmd) > 0;

end:
    EVP_MD_free(mgfmd);
    return ok;
}

long hsk_ossl4_rsa_pss_sign(OSSL_LIB_CTX *ctx, const char *mdname,
                            const char *mgfname, int saltlen,
                            const char *propq, const unsigned char *priv_der,
                            size_t priv_len, const unsigned char *msg,
                            size_t msglen, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || mdname == NULL || mgfname == NULL || propq == NULL ||
        out == NULL || (msg == NULL && msglen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    mctx = EVP_MD_CTX_new();
    if (mctx == NULL)
        goto end;
    if (!EVP_DigestSignInit_ex(mctx, &pctx, mdname, ctx, propq, pkey, NULL))
        goto end;
    if (!hsk_ossl4_pss_params(ctx, &pctx, mgfname, saltlen, propq)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    rc = hsk_ossl4_digest_sign_out(mctx, msg, msglen, out);

end:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc;
}

int hsk_ossl4_rsa_pss_verify(OSSL_LIB_CTX *ctx, const char *mdname,
                             const char *mgfname, int saltlen,
                             const char *propq, const unsigned char *pub_der,
                             size_t pub_len, const unsigned char *msg,
                             size_t msglen, const unsigned char *sig,
                             size_t siglen)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    int rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || mdname == NULL || mgfname == NULL || propq == NULL ||
        sig == NULL || (msg == NULL && msglen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_pub(ctx, propq, pub_der, pub_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;

    {
        int fit = hsk_ossl4_rsa_sig_width(pkey, siglen);
        if (fit != HSK_OSSL4_OK) {
            EVP_PKEY_free(pkey);
            return fit;
        }
    }
    mctx = EVP_MD_CTX_new();
    if (mctx == NULL)
        goto end;
    if (!EVP_DigestVerifyInit_ex(mctx, &pctx, mdname, ctx, propq, pkey, NULL))
        goto end;
    if (!hsk_ossl4_pss_params(ctx, &pctx, mgfname, saltlen, propq)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    rc = EVP_DigestVerify(mctx, sig, siglen, msg, msglen);
    if (rc < 0) {
        /* Internal error (not a plain mismatch); keep the queue clean. */
        rc = HSK_OSSL4_ERR_NATIVE;
        goto end;
    }
    /* rc is 1 (valid) or 0 (bad signature) here. */
    ERR_clear_error();

end:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc;
}

/* A PKEY context set up for PSS over a ready digest; NULL with *rc
 * typed on failure. */
static EVP_PKEY_CTX *hsk_ossl4_pss_digest_ctx(
    OSSL_LIB_CTX *ctx, EVP_PKEY *pkey, const char *mdname,
    const char *mgfname, int saltlen, const char *propq, size_t dgstlen,
    int sign, int *rc)
{
    EVP_PKEY_CTX *pctx = NULL;
    EVP_MD *md = NULL;
    int size;

    *rc = HSK_OSSL4_ERR_NATIVE;
    md = EVP_MD_fetch(ctx, mdname, propq);
    if (md == NULL)
        goto fail;
    size = EVP_MD_get_size(md);
    if (size <= 0 || dgstlen != (size_t)size) {
        *rc = HSK_OSSL4_ERR_BADPARAM;
        goto fail;
    }
    pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
    if (pctx == NULL ||
        (sign ? EVP_PKEY_sign_init(pctx) : EVP_PKEY_verify_init(pctx)) <= 0)
        goto fail;
    if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_signature_md(pctx, md) <= 0 ||
        !hsk_ossl4_pss_params(ctx, &pctx, mgfname, saltlen, propq)) {
        *rc = HSK_OSSL4_ERR_BADPARAM;
        goto fail;
    }
    EVP_MD_free(md);
    return pctx;

fail:
    EVP_MD_free(md);
    EVP_PKEY_CTX_free(pctx);
    return NULL;
}

long hsk_ossl4_rsa_pss_sign_digest(OSSL_LIB_CTX *ctx, const char *mdname,
                                   const char *mgfname, int saltlen,
                                   const char *propq,
                                   const unsigned char *priv_der,
                                   size_t priv_len, const unsigned char *dgst,
                                   size_t dgstlen, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    int setup = HSK_OSSL4_ERR_NATIVE;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || mdname == NULL || mgfname == NULL || propq == NULL ||
        out == NULL || dgst == NULL)
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    pctx = hsk_ossl4_pss_digest_ctx(ctx, pkey, mdname, mgfname, saltlen,
                                    propq, dgstlen, 1, &setup);
    if (pctx == NULL) {
        rc = setup;
        goto end;
    }
    rc = hsk_ossl4_pkey_sign_out(pctx, dgst, dgstlen, out);

end:
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(pkey);
    return rc;
}

int hsk_ossl4_rsa_pss_verify_digest(OSSL_LIB_CTX *ctx, const char *mdname,
                                    const char *mgfname, int saltlen,
                                    const char *propq,
                                    const unsigned char *pub_der,
                                    size_t pub_len, const unsigned char *dgst,
                                    size_t dgstlen, const unsigned char *sig,
                                    size_t siglen)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    int rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || mdname == NULL || mgfname == NULL || propq == NULL ||
        sig == NULL || dgst == NULL)
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_pub(ctx, propq, pub_der, pub_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    {
        int fit = hsk_ossl4_rsa_sig_width(pkey, siglen);
        if (fit != HSK_OSSL4_OK) {
            EVP_PKEY_free(pkey);
            return fit;
        }
    }
    pctx = hsk_ossl4_pss_digest_ctx(ctx, pkey, mdname, mgfname, saltlen,
                                    propq, dgstlen, 0, &rc);
    if (pctx != NULL) {
        rc = EVP_PKEY_verify(pctx, sig, siglen, dgst, dgstlen);
        if (rc < 0)
            rc = HSK_OSSL4_ERR_NATIVE;
        else
            ERR_clear_error(); /* 1 valid, 0 bad signature */
    }
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(pkey);
    return rc;
}

/* --- RSA-X9.31 sign/verify --------------------------------------- */

/* X9.31 needs the digest set before the pad mode (the provider
 * rejects pad-first with "invalid x931 digest"); prehash mode
 * signs the caller digest directly (the md only selects the hash
 * id), digested mode hashes inside the provider. */
long hsk_ossl4_rsa_x931_sign(OSSL_LIB_CTX *ctx, const char *mdname,
                             const char *propq, const unsigned char *priv_der,
                             size_t priv_len, const unsigned char *msg,
                             size_t msglen, int prehash, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY_CTX *sctx = NULL;
    EVP_MD *md = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || mdname == NULL || propq == NULL || out == NULL ||
        (msg == NULL && msglen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    if (prehash) {
        sctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
        if (sctx == NULL)
            goto end;
        if (EVP_PKEY_sign_init(sctx) <= 0)
            goto end;
        md = EVP_MD_fetch(ctx, mdname, propq);
        if (md == NULL)
            goto end;
        if (EVP_PKEY_CTX_set_signature_md(sctx, md) <= 0)
            goto end;
        if (EVP_PKEY_CTX_set_rsa_padding(sctx, RSA_X931_PADDING) <= 0)
            goto end;
        rc = hsk_ossl4_pkey_sign_out(sctx, msg, msglen, out);
    } else {
        mctx = EVP_MD_CTX_new();
        if (mctx == NULL)
            goto end;
        if (!EVP_DigestSignInit_ex(mctx, &pctx, mdname, ctx, propq, pkey, NULL))
            goto end;
        if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_X931_PADDING) <= 0)
            goto end;
        rc = hsk_ossl4_digest_sign_out(mctx, msg, msglen, out);
    }

end:
    EVP_MD_free(md);
    EVP_PKEY_CTX_free(sctx);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc;
}

int hsk_ossl4_rsa_x931_verify(OSSL_LIB_CTX *ctx, const char *mdname,
                              const char *propq, const unsigned char *pub_der,
                              size_t pub_len, const unsigned char *msg,
                              size_t msglen, const unsigned char *sig,
                              size_t siglen, int prehash)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY_CTX *vctx = NULL;
    EVP_MD *md = NULL;
    int rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || mdname == NULL || propq == NULL || sig == NULL ||
        (msg == NULL && msglen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_pub(ctx, propq, pub_der, pub_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;

    {
        int fit = hsk_ossl4_rsa_sig_width(pkey, siglen);
        if (fit != HSK_OSSL4_OK) {
            EVP_PKEY_free(pkey);
            return fit;
        }
    }
    if (prehash) {
        vctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
        if (vctx == NULL)
            goto end;
        if (EVP_PKEY_verify_init(vctx) <= 0)
            goto end;
        md = EVP_MD_fetch(ctx, mdname, propq);
        if (md == NULL)
            goto end;
        if (EVP_PKEY_CTX_set_signature_md(vctx, md) <= 0)
            goto end;
        if (EVP_PKEY_CTX_set_rsa_padding(vctx, RSA_X931_PADDING) <= 0)
            goto end;
        rc = EVP_PKEY_verify(vctx, sig, siglen, msg, msglen);
    } else {
        mctx = EVP_MD_CTX_new();
        if (mctx == NULL)
            goto end;
        if (!EVP_DigestVerifyInit_ex(mctx, &pctx, mdname, ctx, propq, pkey, NULL))
            goto end;
        if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_X931_PADDING) <= 0)
            goto end;
        rc = EVP_DigestVerify(mctx, sig, siglen, msg, msglen);
    }
    if (rc < 0) {
        /* Internal error (not a plain mismatch); keep the queue clean. */
        rc = HSK_OSSL4_ERR_NATIVE;
        goto end;
    }
    /* rc is 1 (valid) or 0 (bad signature) here. */
    ERR_clear_error();

end:
    EVP_MD_free(md);
    EVP_PKEY_CTX_free(vctx);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc;
}

/* --- RSA-OAEP encrypt/decrypt ----------------------------------- */

/* A failed OAEP decrypt is always a padding verdict. This function
 * runs only after init succeeded and the ciphertext length checked,
 * so every failure here is data-dependent: distinguishing OpenSSL
 * reason codes would partition invalid ciphertexts into categories
 * (Manger 2001). Error uniformity is the security property;
 * PKCS#11 v3.2 says implementations SHOULD return
 * CKR_ENCRYPTED_DATA_INVALID uniformly. Typed caller/key faults
 * (BADPARAM/BADKEY/NOMEM) return before this point and stay typed. */
static long hsk_ossl4_oaep_fail(void)
{
    ERR_clear_error();
    return HSK_OSSL4_ERR_AUTHFAIL;
}

/* Configure OAEP padding on an encrypt/decrypt pkey context: hash,
 * MGF1 digest, and the label (empty label when labellen is 0). The
 * label travels as an OSSL_PARAM octet string (copied by the
 * provider; no ownership questions). */
static int hsk_ossl4_oaep_params(EVP_PKEY_CTX *pctx, EVP_MD *md, EVP_MD *mgfmd,
                                 const unsigned char *label, size_t labellen)
{
    OSSL_PARAM params[2];

    if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(pctx, md) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, mgfmd) <= 0)
        return 0;
    if (labellen == 0)
        return 1;
    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL, (void *)label, labellen);
    params[1] = OSSL_PARAM_construct_end();
    return EVP_PKEY_CTX_set_params(pctx, params) > 0;
}

long hsk_ossl4_rsa_oaep_encrypt(OSSL_LIB_CTX *ctx, const char *mdname,
                               const char *mgfname,
                               const unsigned char *label, size_t labellen,
                               const char *propq, const unsigned char *pub_der,
                               size_t pub_len, const unsigned char *in,
                               size_t inlen, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_MD *md = NULL;
    EVP_MD *mgfmd = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    size_t hlen;
    size_t k;
    int ksize;
    int mdsize;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || mdname == NULL || mgfname == NULL || propq == NULL ||
        out == NULL || (in == NULL && inlen > 0) ||
        (label == NULL && labellen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_pub(ctx, propq, pub_der, pub_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    md = EVP_MD_fetch(ctx, mdname, propq);
    mgfmd = EVP_MD_fetch(ctx, mgfname, propq);
    if (md == NULL || mgfmd == NULL) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    /* Typed input bound: mLen <= k - 2*hLen - 2. */
    ksize = EVP_PKEY_get_size(pkey);
    mdsize = EVP_MD_get_size(md);
    if (ksize <= 0 || mdsize <= 0) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    k = (size_t)ksize;
    hlen = (size_t)mdsize;
    if (k <= 2 * hlen + 2 || inlen > k - 2 * hlen - 2) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_encrypt_init(pctx) <= 0 ||
        !hsk_ossl4_oaep_params(pctx, md, mgfmd, label, labellen))
        goto end;
    rc = hsk_ossl4_encrypt_out(pctx, in, inlen, out);

end:
    EVP_PKEY_CTX_free(pctx);
    EVP_MD_free(mgfmd);
    EVP_MD_free(md);
    EVP_PKEY_free(pkey);
    return rc;
}

long hsk_ossl4_rsa_pkcs1_encrypt(OSSL_LIB_CTX *ctx, const char *propq,
                                 const unsigned char *pub_der, size_t pub_len,
                                 const unsigned char *in, size_t inlen,
                                 unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    size_t k;
    int ksize;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (in == NULL && inlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_pub(ctx, propq, pub_der, pub_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* Typed input bound: mLen <= k - 11. */
    ksize = EVP_PKEY_get_size(pkey);
    if (ksize <= 0) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    k = (size_t)ksize;
    if (k <= 11 || inlen > k - 11) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_encrypt_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) <= 0)
        goto end;
    rc = hsk_ossl4_encrypt_out(pctx, in, inlen, out);

end:
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(pkey);
    return rc;
}

long hsk_ossl4_rsa_pkcs1_decrypt(OSSL_LIB_CTX *ctx, const char *propq,
                                 const unsigned char *priv_der,
                                 size_t priv_len, const unsigned char *in,
                                 size_t inlen, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    unsigned char *em = NULL;
    unsigned char *msg = NULL;
    unsigned char *outbuf = NULL;
    size_t emlen = 0;
    size_t alloc = 0;
    size_t k;
    size_t mlen;
    int ksize;
    int padlen;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (in == NULL && inlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* Off-modulus input is a caller shape error, not a padding verdict. */
    ksize = EVP_PKEY_get_size(pkey);
    if (ksize <= 0) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    k = (size_t)ksize;
    if (inlen != k) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    /* Raw decrypt plus manual type-2 unpad: the 4.0 provider
     * answers PKCS#1 v1.5 padding failures with implicit rejection
     * (rc 0, random bytes), which cannot surface the PKCS#11
     * ENCRYPTED_DATA_INVALID verdict. Unpadding here keeps every
     * padding failure a uniform AUTHFAIL. */
    pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_decrypt_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_NO_PADDING) <= 0) {
        rc = HSK_OSSL4_ERR_NATIVE;
        goto end;
    }
    if (EVP_PKEY_decrypt(pctx, NULL, &emlen, in, inlen) <= 0 ||
        emlen != k) {
        /* Modulus-wide but unusable (e.g. above n): a verdict,
         * uniform with every other padding failure. */
        rc = HSK_OSSL4_ERR_AUTHFAIL;
        goto end;
    }
    alloc = emlen;
    em = OPENSSL_malloc(alloc);
    if (em == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    HSK_SEAM_NOTE(HSK_OSSL4_SEAM_OAEP, em, alloc);
    if (HSK_PKEY_DECRYPT_OUT(pctx, em, &emlen, in, inlen) <= 0 ||
        emlen != k) {
        rc = HSK_OSSL4_ERR_AUTHFAIL;
        goto end;
    }
    /* Constant-time type-2 unpad via the vetted primitive
     * (EM = 00 02 PS 00 M, |PS| >= 8): the message length, or -1
     * for every padding failure shape - one AUTHFAIL verdict, no
     * secret-dependent branches of our own. Unpad into a scratch
     * k-block, then move exactly mlen bytes to the owned output. */
    msg = OPENSSL_malloc(k);
    if (msg == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    /* Deprecated since 3.0 in favor of EVP, but the EVP padded
     * path answers failures with implicit rejection (no verdict),
     * so the vetted constant-time unpad stays. The toolchain pins
     * OpenSSL 4.1, where the symbol ships. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    padlen = RSA_padding_check_PKCS1_type_2(msg, ksize, em, ksize, ksize);
#pragma GCC diagnostic pop
    if (padlen < 0) {
        rc = HSK_OSSL4_ERR_AUTHFAIL;
        goto end;
    }
    mlen = (size_t)padlen;
    outbuf = OPENSSL_malloc(mlen > 0 ? mlen : 1);
    if (outbuf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    if (mlen > 0)
        memcpy(outbuf, msg, mlen);
    *out = outbuf;
    outbuf = NULL;
    rc = (long)mlen;

end:
    /* outbuf is NULL on every arrival (moved to *out on success);
     * msg is the k-byte unpad scratch (cleared whole). */
    if (msg != NULL)
        OPENSSL_clear_free(msg, k);
    if (em != NULL)
        OPENSSL_clear_free(em, alloc);
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(pkey);
    return rc;
}

/* --- RSA-X.509 raw operations (CKM_RSA_X_509) ---------------------- */

/* One RSA_NO_PADDING public operation over a k-block. Returns the
 * output length (always k) with *out set, or a negative
 * HSK_OSSL4_ERR_* code. */
static long x509_pub_op(OSSL_LIB_CTX *ctx, const char *propq, EVP_PKEY *pkey,
                        const unsigned char *in, size_t k,
                        unsigned char **out)
{
    EVP_PKEY_CTX *pctx = NULL;
    unsigned char *buf = NULL;
    size_t buflen = 0;
    long rc = HSK_OSSL4_ERR_NATIVE;

    pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_encrypt_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_NO_PADDING) <= 0 ||
        EVP_PKEY_encrypt(pctx, NULL, &buflen, in, k) <= 0 ||
        buflen != k)
        goto end;
    buf = OPENSSL_malloc(buflen);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    if (EVP_PKEY_encrypt(pctx, buf, &buflen, in, k) <= 0 ||
        buflen != k) {
        OPENSSL_clear_free(buf, k);
        buf = NULL;
        goto end;
    }
    *out = buf;
    buf = NULL;
    rc = (long)buflen;

end:
    if (buf != NULL)
        OPENSSL_clear_free(buf, k);
    EVP_PKEY_CTX_free(pctx);
    return rc;
}

/* One RSA_NO_PADDING private operation over a k-block. Returns the
 * output length (always k) with *out set, or a negative
 * HSK_OSSL4_ERR_* code. */
static long x509_priv_op(OSSL_LIB_CTX *ctx, const char *propq, EVP_PKEY *pkey,
                         const unsigned char *in, size_t k,
                         unsigned char **out)
{
    EVP_PKEY_CTX *pctx = NULL;
    unsigned char *buf = NULL;
    size_t buflen = 0;
    long rc = HSK_OSSL4_ERR_NATIVE;

    pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_decrypt_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_NO_PADDING) <= 0 ||
        EVP_PKEY_decrypt(pctx, NULL, &buflen, in, k) <= 0 ||
        buflen != k)
        goto end;
    buf = OPENSSL_malloc(buflen);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    if (EVP_PKEY_decrypt(pctx, buf, &buflen, in, k) <= 0 ||
        buflen != k) {
        OPENSSL_clear_free(buf, k);
        buf = NULL;
        goto end;
    }
    *out = buf;
    buf = NULL;
    rc = (long)buflen;

end:
    if (buf != NULL)
        OPENSSL_clear_free(buf, k);
    EVP_PKEY_CTX_free(pctx);
    return rc;
}

long hsk_ossl4_rsa_x509_encrypt(OSSL_LIB_CTX *ctx, const char *propq,
                                const unsigned char *pub_der, size_t pub_len,
                                const unsigned char *in, size_t inlen,
                                unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    unsigned char *padded = NULL;
    size_t k;
    int ksize;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (in == NULL && inlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_pub(ctx, propq, pub_der, pub_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* Typed input bound: 1 <= mLen <= k, left-padded. */
    ksize = EVP_PKEY_get_size(pkey);
    if (ksize <= 0) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    k = (size_t)ksize;
    if (inlen == 0 || inlen > k) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    padded = OPENSSL_malloc(k);
    if (padded == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    memset(padded, 0, k - inlen);
    memcpy(padded + (k - inlen), in, inlen);
    rc = x509_pub_op(ctx, propq, pkey, padded, k, out);
    if (rc == HSK_OSSL4_ERR_NATIVE && inlen == k)
        rc = HSK_OSSL4_ERR_AUTHFAIL; /* the number is not below n */

end:
    if (padded != NULL)
        OPENSSL_clear_free(padded, k);
    EVP_PKEY_free(pkey);
    return rc;
}

long hsk_ossl4_rsa_x509_decrypt(OSSL_LIB_CTX *ctx, const char *propq,
                                const unsigned char *priv_der, size_t priv_len,
                                const unsigned char *in, size_t inlen,
                                unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    unsigned char *blk = NULL;
    size_t k = 0;
    int ksize;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (in == NULL && inlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* Ciphertexts are exactly one modulus wide; anything else is a
     * typed length refusal, never a verdict. */
    ksize = EVP_PKEY_get_size(pkey);
    if (ksize <= 0) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    k = (size_t)ksize;
    if (inlen != k) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    rc = x509_priv_op(ctx, propq, pkey, in, k, &blk);
    if (rc == HSK_OSSL4_ERR_NATIVE) {
        /* Modulus-wide but unusable (e.g. above n): a verdict,
         * uniform with every other padding failure. */
        rc = HSK_OSSL4_ERR_AUTHFAIL;
        goto end;
    }
    if (rc < 0)
        goto end;
    *out = blk;
    blk = NULL;

end:
    if (blk != NULL)
        OPENSSL_clear_free(blk, k);
    EVP_PKEY_free(pkey);
    return rc;
}

long hsk_ossl4_rsa_x509_sign(OSSL_LIB_CTX *ctx, const char *propq,
                             const unsigned char *priv_der, size_t priv_len,
                             const unsigned char *in, size_t inlen,
                             unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    unsigned char *padded = NULL;
    size_t k = 0;
    int ksize;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (in == NULL && inlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* Typed input bound: 1 <= mLen <= k, left-padded. */
    ksize = EVP_PKEY_get_size(pkey);
    if (ksize <= 0) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    k = (size_t)ksize;
    if (inlen == 0 || inlen > k) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    padded = OPENSSL_malloc(k);
    if (padded == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    memset(padded, 0, k - inlen);
    memcpy(padded + (k - inlen), in, inlen);
    rc = x509_priv_op(ctx, propq, pkey, padded, k, out);
    if (rc == HSK_OSSL4_ERR_NATIVE && inlen == k)
        rc = HSK_OSSL4_ERR_AUTHFAIL; /* the number is not below n */

end:
    if (padded != NULL)
        OPENSSL_clear_free(padded, k);
    EVP_PKEY_free(pkey);
    return rc;
}

int hsk_ossl4_rsa_x509_verify(OSSL_LIB_CTX *ctx, const char *propq,
                              const unsigned char *pub_der, size_t pub_len,
                              const unsigned char *msg, size_t msglen,
                              const unsigned char *sig, size_t siglen)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    unsigned char *padded = NULL;
    unsigned char *recovered = NULL;
    size_t k = 0;
    int ksize;
    int ok = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL ||
        (msg == NULL && msglen > 0) || (sig == NULL && siglen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_pub(ctx, propq, pub_der, pub_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    ksize = EVP_PKEY_get_size(pkey);
    if (ksize <= 0) {
        ok = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    k = (size_t)ksize;
    if (siglen != k) {
        ok = HSK_OSSL4_ERR_SIGLEN;
        goto end;
    }
    if (msglen == 0 || msglen > k) {
        ok = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    padded = OPENSSL_malloc(k);
    if (padded == NULL) {
        ok = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    memset(padded, 0, k - msglen);
    memcpy(padded + (k - msglen), msg, msglen);
    {
        long sub = x509_pub_op(ctx, propq, pkey, sig, k, &recovered);
        if (sub == HSK_OSSL4_ERR_NOMEM) {
            ok = HSK_OSSL4_ERR_NOMEM;
            goto end;
        }
        if (sub < 0) {
            ok = 0;
            goto end;
        }
    }
    ok = (CRYPTO_memcmp(recovered, padded, k) == 0) ? 1 : 0;

end:
    if (padded != NULL)
        OPENSSL_clear_free(padded, k);
    if (recovered != NULL)
        OPENSSL_clear_free(recovered, k);
    EVP_PKEY_free(pkey);
    return ok;
}

long hsk_ossl4_rsa_oaep_decrypt(OSSL_LIB_CTX *ctx, const char *mdname,
                               const char *mgfname,
                               const unsigned char *label, size_t labellen,
                               const char *propq, const unsigned char *priv_der,
                               size_t priv_len, const unsigned char *in,
                               size_t inlen, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_MD *md = NULL;
    EVP_MD *mgfmd = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    unsigned char *buf = NULL;
    size_t buflen = 0;
    size_t alloc = 0;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || mdname == NULL || mgfname == NULL || propq == NULL ||
        out == NULL || (in == NULL && inlen > 0) ||
        (label == NULL && labellen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_rsa_only(
        hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len));
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* OAEP ciphertexts are exactly one modulus wide; anything else
     * is a typed length refusal, never a padding verdict. */
    if (inlen != (size_t)EVP_PKEY_get_size(pkey)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    md = EVP_MD_fetch(ctx, mdname, propq);
    mgfmd = EVP_MD_fetch(ctx, mgfname, propq);
    if (md == NULL || mgfmd == NULL) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_decrypt_init(pctx) <= 0 ||
        !hsk_ossl4_oaep_params(pctx, md, mgfmd, label, labellen)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    if (EVP_PKEY_decrypt(pctx, NULL, &buflen, in, inlen) <= 0) {
        rc = hsk_ossl4_oaep_fail();
        goto end;
    }
    /* The output call may write buflen even on failure; the cleanse below
     * uses the allocation size, never the reported length. */
    alloc = buflen > 0 ? buflen : 1;
    buf = OPENSSL_malloc(alloc);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    HSK_SEAM_NOTE(HSK_OSSL4_SEAM_OAEP, buf, alloc);
    if (HSK_PKEY_DECRYPT_OUT(pctx, buf, &buflen, in, inlen) <= 0) {
        OPENSSL_clear_free(buf, alloc);
        buf = NULL;
        rc = hsk_ossl4_oaep_fail();
        goto end;
    }
    *out = buf;
    buf = NULL;
    rc = (long)buflen;

end:
    if (buf != NULL)
        OPENSSL_clear_free(buf, alloc);
    EVP_PKEY_CTX_free(pctx);
    EVP_MD_free(mgfmd);
    EVP_MD_free(md);
    EVP_PKEY_free(pkey);
    return rc;
}
