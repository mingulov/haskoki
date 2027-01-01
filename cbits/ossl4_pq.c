/* The ossl4 shim: ML-DSA, SLH-DSA and ML-KEM. */

#include "ossl4_internal.h"

/* --- ML-DSA and SLH-DSA sign/verify/keygen (FIPS 204/205) ----------- */

/* Fixed signature width of a canonical set name (the backend's fetch
 * spelling; FIPS 204 Table 2, FIPS 205 Table 2) within one family
 * ("ML-DSA-" or "SLH-DSA-"); 0 for anything else. */
static size_t pq_sig_width(const char *algname, const char *family)
{
    static const struct {
        const char *name;
        size_t siglen;
    } sets[] = {
        { "ML-DSA-44", 2420 },
        { "ML-DSA-65", 3309 },
        { "ML-DSA-87", 4627 },
        { "SLH-DSA-SHA2-128s", 7856 },
        { "SLH-DSA-SHA2-128f", 17088 },
        { "SLH-DSA-SHA2-192s", 16224 },
        { "SLH-DSA-SHA2-192f", 35664 },
        { "SLH-DSA-SHA2-256s", 29792 },
        { "SLH-DSA-SHA2-256f", 49856 },
        { "SLH-DSA-SHAKE-128s", 7856 },
        { "SLH-DSA-SHAKE-128f", 17088 },
        { "SLH-DSA-SHAKE-192s", 16224 },
        { "SLH-DSA-SHAKE-192f", 35664 },
        { "SLH-DSA-SHAKE-256s", 29792 },
        { "SLH-DSA-SHAKE-256f", 49856 },
    };
    size_t i;

    if (algname == NULL || strncmp(algname, family, strlen(family)) != 0)
        return 0;
    for (i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
        if (strcmp(algname, sets[i].name) == 0)
            return sets[i].siglen;
    }
    return 0;
}

/* The key's actual algorithm must match the requested set. Provider
 * ML-DSA and SLH-DSA keys report base_id 0 / id -1 (probed
 * 2026-09-26), so the EdDSA NID check cannot work here: compare the
 * keymgmt type name against the canonical fetch spelling instead.
 * Returns 1 on match, 0 otherwise. */
static int hsk_ossl4_pq_key_matches(EVP_PKEY *pkey, const char *algname)
{
    const char *tname;

    if (pkey == NULL || algname == NULL)
        return 0;
    tname = EVP_PKEY_get0_type_name(pkey);
    if (tname == NULL)
        return 0;
    return strcmp(tname, algname) == 0;
}

/* Pure one-shot sign of both families; expect is the fixed signature
 * width of algname, 0 when the name is not of the caller's family. */
static long pq_sign(OSSL_LIB_CTX *ctx, const char *algname, size_t expect,
                    const char *propq, const unsigned char *priv_der,
                    size_t priv_len, const unsigned char *msg, size_t msglen,
                    const unsigned char *ctxstr, size_t ctxlen,
                    int deterministic, int mu, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *sctx = NULL;
    EVP_MD_CTX *mctx = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (msg == NULL && msglen > 0) ||
        (ctxstr == NULL && ctxlen > 0) || ctxlen > 255 ||
        (mu && (msglen != 64 || ctxstr != NULL)))
        return HSK_OSSL4_ERR_BADPARAM;
    if (expect == 0)
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* The key's actual algorithm must match the requested set:
     * cross-set execution refuses here rather than past the
     * advertised cap set. */
    if (!hsk_ossl4_pq_key_matches(pkey, algname)) {
        EVP_PKEY_free(pkey);
        return HSK_OSSL4_ERR_BADKEY;
    }
    /* Pure signing is one-shot with a NULL digest; the optional
     * context string rides the signature ctx params (NULL ctxstr
     * means absent, matching CK_SIGN_ADDITIONAL_CONTEXT with
     * ulContextLen 0 / NULL pContext, or no parameter at
     * all). Nonzero deterministic selects the FIPS 204/205
     * deterministic signing (CKH_DETERMINISTIC_REQUIRED);
     * zero is the provider default, proven randomized
     * (hedged) by probe, which also serves
     * CKH_HEDGE_PREFERRED and CKH_HEDGE_REQUIRED - the
     * provider exposes no force-hedge param. */
    mctx = EVP_MD_CTX_new();
    if (mctx == NULL)
        goto end;
    if (!EVP_DigestSignInit_ex(mctx, &sctx, NULL, ctx, propq, pkey, NULL))
        goto end;
    if (ctxstr != NULL || deterministic || mu) {
        OSSL_PARAM params[4];
        size_t n = 0;

        /* mu: the input is the message representative itself. */
        if (mu)
            params[n++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU,
                                                   &mu);
        if (ctxstr != NULL)
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctxstr,
                ctxlen);
        if (deterministic)
            params[n++] = OSSL_PARAM_construct_int(
                OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic);
        params[n] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_set_params(sctx, params) <= 0)
            goto end;
    }
    rc = hsk_ossl4_digest_sign_out(mctx, msg, msglen, out);

end:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc;
}

/* Load the public key for a verify. A signature of another width than
 * the set's is disproved by length alone (SIGLEN) without calling the
 * provider. *pkey is the caller's only on HSK_OSSL4_OK. */
static int pq_verify_key(OSSL_LIB_CTX *ctx, const char *propq,
                         const unsigned char *pub_der, size_t pub_len,
                         const char *algname, size_t siglen, size_t expect,
                         EVP_PKEY **pkey)
{
    EVP_PKEY *key = hsk_ossl4_load_pub(ctx, propq, pub_der, pub_len);

    if (key == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    if (!hsk_ossl4_pq_key_matches(key, algname)) {
        EVP_PKEY_free(key);
        return HSK_OSSL4_ERR_BADKEY;
    }
    if (siglen != expect) {
        EVP_PKEY_free(key);
        ERR_clear_error();
        return HSK_OSSL4_ERR_SIGLEN;
    }
    *pkey = key;
    return HSK_OSSL4_OK;
}

static int pq_verify(OSSL_LIB_CTX *ctx, const char *algname, size_t expect,
                     const char *propq, const unsigned char *pub_der,
                     size_t pub_len, const unsigned char *msg, size_t msglen,
                     const unsigned char *ctxstr, size_t ctxlen,
                     const unsigned char *sig, size_t siglen, int mu)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *sctx = NULL;
    EVP_MD_CTX *mctx = NULL;
    int rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || sig == NULL ||
        (msg == NULL && msglen > 0) ||
        (ctxstr == NULL && ctxlen > 0) || ctxlen > 255 ||
        (mu && (msglen != 64 || ctxstr != NULL)))
        return HSK_OSSL4_ERR_BADPARAM;
    if (expect == 0)
        return HSK_OSSL4_ERR_BADPARAM;

    rc = pq_verify_key(ctx, propq, pub_der, pub_len, algname, siglen, expect,
                       &pkey);
    if (rc != HSK_OSSL4_OK)
        return rc;
    rc = HSK_OSSL4_ERR_NATIVE;
    mctx = EVP_MD_CTX_new();
    if (mctx == NULL)
        goto end;
    if (!EVP_DigestVerifyInit_ex(mctx, &sctx, NULL, ctx, propq, pkey, NULL))
        goto end;
    if (ctxstr != NULL || mu) {
        OSSL_PARAM params[2];

        if (mu)
            params[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU, &mu);
        else
            params[0] = OSSL_PARAM_construct_octet_string(
                OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctxstr, ctxlen);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_set_params(sctx, params) <= 0)
            goto end;
    }
    rc = EVP_DigestVerify(mctx, sig, siglen, msg, msglen);
    /* 1 (valid) or 0 (bad signature); provider-internal failures
     * stay native. */
    if (rc < 0)
        rc = HSK_OSSL4_ERR_NATIVE;
    else
        ERR_clear_error();

end:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc;
}

/* Pre-hash signing (HashML-DSA, HashSLH-DSA): msg is the
 * caller-formed external encoding M' = 0x01 || len(ctx) || ctx
 * || DER-OID(PH) || PH(message), signed with internal encoding
 * disabled (message-encoding 0 - the R-11 probe path, never the
 * pure-encoding shortcut). The context rides inside M' only
 * (calibrated ctx_mode=embed: no context-string param here).
 * deterministic selects the FIPS 204/205 deterministic signing
 * (CKH_DETERMINISTIC_REQUIRED); zero is the provider default
 * (proven hedged). Key rules, signature widths, and error codes
 * match pq_sign. */
static long pq_sign_ph(OSSL_LIB_CTX *ctx, const char *algname, size_t expect,
                       const char *propq, const unsigned char *priv_der,
                       size_t priv_len, const unsigned char *msg,
                       size_t msglen, int deterministic, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *sctx = NULL;
    EVP_SIGNATURE *sigalg = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;
    int encoding = 0;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (msg == NULL && msglen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    if (expect == 0)
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* Same rule as pure sign: the key's actual algorithm must
     * match the requested set. */
    if (!hsk_ossl4_pq_key_matches(pkey, algname)) {
        EVP_PKEY_free(pkey);
        return HSK_OSSL4_ERR_BADKEY;
    }
    sctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
    sigalg = EVP_SIGNATURE_fetch(ctx, algname, propq);
    if (sctx == NULL || sigalg == NULL)
        goto end;
    {
        OSSL_PARAM params[3];
        size_t n = 0;

        params[n++] = OSSL_PARAM_construct_int(
            OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &encoding);
        if (deterministic)
            params[n++] = OSSL_PARAM_construct_int(
                OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic);
        params[n] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_sign_message_init(sctx, sigalg, params) <= 0)
            goto end;
    }
    rc = hsk_ossl4_pkey_sign_out(sctx, msg, msglen, out);

end:
    EVP_SIGNATURE_free(sigalg);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_free(pkey);
    return rc;
}

/* Pre-hash verify over the caller-formed M' (same encoding-0
 * path as pre-hash sign). Right-length bad signatures answer
 * mismatch (0). */
static int pq_verify_ph(OSSL_LIB_CTX *ctx, const char *algname, size_t expect,
                        const char *propq, const unsigned char *pub_der,
                        size_t pub_len, const unsigned char *msg,
                        size_t msglen, const unsigned char *sig, size_t siglen)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *vctx = NULL;
    EVP_SIGNATURE *sigalg = NULL;
    int rc = HSK_OSSL4_ERR_NATIVE;
    int encoding = 0;

    if (ctx == NULL || propq == NULL || sig == NULL ||
        (msg == NULL && msglen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    if (expect == 0)
        return HSK_OSSL4_ERR_BADPARAM;

    rc = pq_verify_key(ctx, propq, pub_der, pub_len, algname, siglen, expect,
                       &pkey);
    if (rc != HSK_OSSL4_OK)
        return rc;
    rc = HSK_OSSL4_ERR_NATIVE;
    vctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
    sigalg = EVP_SIGNATURE_fetch(ctx, algname, propq);
    if (vctx == NULL || sigalg == NULL)
        goto end;
    {
        OSSL_PARAM params[2];

        params[0] = OSSL_PARAM_construct_int(
            OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &encoding);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_verify_message_init(vctx, sigalg, params) <= 0)
            goto end;
    }
    rc = EVP_PKEY_verify(vctx, sig, siglen, msg, msglen);
    /* 1 (valid) or 0 (bad signature); provider-internal failures
     * stay native. */
    if (rc < 0)
        rc = HSK_OSSL4_ERR_NATIVE;
    else
        ERR_clear_error();

end:
    EVP_SIGNATURE_free(sigalg);
    EVP_PKEY_CTX_free(vctx);
    EVP_PKEY_free(pkey);
    return rc;
}

long hsk_ossl4_mldsa_sign(OSSL_LIB_CTX *ctx, const char *algname,
                          const char *propq, const unsigned char *priv_der,
                          size_t priv_len, const unsigned char *msg,
                          size_t msglen, const unsigned char *ctxstr,
                          size_t ctxlen, int deterministic, int mu,
                          unsigned char **out)
{
    return pq_sign(ctx, algname, pq_sig_width(algname, "ML-DSA-"), propq,
                   priv_der, priv_len, msg, msglen, ctxstr, ctxlen,
                   deterministic, mu, out);
}

int hsk_ossl4_mldsa_verify(OSSL_LIB_CTX *ctx, const char *algname,
                           const char *propq, const unsigned char *pub_der,
                           size_t pub_len, const unsigned char *msg,
                           size_t msglen, const unsigned char *ctxstr,
                           size_t ctxlen, const unsigned char *sig,
                           size_t siglen, int mu)
{
    return pq_verify(ctx, algname, pq_sig_width(algname, "ML-DSA-"), propq,
                     pub_der, pub_len, msg, msglen, ctxstr, ctxlen, sig,
                     siglen, mu);
}

long hsk_ossl4_mldsa_sign_ph(OSSL_LIB_CTX *ctx, const char *algname,
                             const char *propq, const unsigned char *priv_der,
                             size_t priv_len, const unsigned char *msg,
                             size_t msglen, int deterministic,
                             unsigned char **out)
{
    return pq_sign_ph(ctx, algname, pq_sig_width(algname, "ML-DSA-"), propq,
                      priv_der, priv_len, msg, msglen, deterministic, out);
}

int hsk_ossl4_mldsa_verify_ph(OSSL_LIB_CTX *ctx, const char *algname,
                              const char *propq, const unsigned char *pub_der,
                              size_t pub_len, const unsigned char *msg,
                              size_t msglen, const unsigned char *sig,
                              size_t siglen)
{
    return pq_verify_ph(ctx, algname, pq_sig_width(algname, "ML-DSA-"), propq,
                        pub_der, pub_len, msg, msglen, sig, siglen);
}

int hsk_ossl4_mldsa_gen(OSSL_LIB_CTX *ctx, const char *propq,
                        const char *algname, unsigned char **priv_der,
                        size_t *priv_len, unsigned char **pub_der,
                        size_t *pub_len)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    return hsk_ossl4_gen_named(
        ctx, propq, pq_sig_width(algname, "ML-DSA-") ? algname : NULL, priv_der,
        priv_len, pub_der, pub_len);
}

long hsk_ossl4_slhdsa_sign(OSSL_LIB_CTX *ctx, const char *algname,
                           const char *propq, const unsigned char *priv_der,
                           size_t priv_len, const unsigned char *msg,
                           size_t msglen, const unsigned char *ctxstr,
                           size_t ctxlen, int deterministic,
                           unsigned char **out)
{
    return pq_sign(ctx, algname, pq_sig_width(algname, "SLH-DSA-"), propq,
                   priv_der, priv_len, msg, msglen, ctxstr, ctxlen,
                   deterministic, 0, out);
}

int hsk_ossl4_slhdsa_verify(OSSL_LIB_CTX *ctx, const char *algname,
                            const char *propq, const unsigned char *pub_der,
                            size_t pub_len, const unsigned char *msg,
                            size_t msglen, const unsigned char *ctxstr,
                            size_t ctxlen, const unsigned char *sig,
                            size_t siglen)
{
    return pq_verify(ctx, algname, pq_sig_width(algname, "SLH-DSA-"), propq,
                     pub_der, pub_len, msg, msglen, ctxstr, ctxlen, sig,
                     siglen, 0);
}

long hsk_ossl4_slhdsa_sign_ph(OSSL_LIB_CTX *ctx, const char *algname,
                              const char *propq, const unsigned char *priv_der,
                              size_t priv_len, const unsigned char *msg,
                              size_t msglen, int deterministic,
                              unsigned char **out)
{
    return pq_sign_ph(ctx, algname, pq_sig_width(algname, "SLH-DSA-"), propq,
                      priv_der, priv_len, msg, msglen, deterministic, out);
}

int hsk_ossl4_slhdsa_verify_ph(OSSL_LIB_CTX *ctx, const char *algname,
                               const char *propq, const unsigned char *pub_der,
                               size_t pub_len, const unsigned char *msg,
                               size_t msglen, const unsigned char *sig,
                               size_t siglen)
{
    return pq_verify_ph(ctx, algname, pq_sig_width(algname, "SLH-DSA-"), propq,
                        pub_der, pub_len, msg, msglen, sig, siglen);
}

int hsk_ossl4_slhdsa_gen(OSSL_LIB_CTX *ctx, const char *propq,
                         const char *algname, unsigned char **priv_der,
                         size_t *priv_len, unsigned char **pub_der,
                         size_t *pub_len)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    return hsk_ossl4_gen_named(
        ctx, propq, pq_sig_width(algname, "SLH-DSA-") ? algname : NULL, priv_der,
        priv_len, pub_der, pub_len);
}

/* --- ML-KEM encapsulate/decapsulate/keygen (FIPS 203) --------- */

/* Canonical set name ("ML-KEM-512"/"ML-KEM-768"/"ML-KEM-1024",
 * the backend's fetch spelling); NULL for anything else. */
static const char *hsk_ossl4_mlkem_name(const char *algname)
{
    if (algname == NULL)
        return NULL;
    if (strcmp(algname, "ML-KEM-512") == 0 ||
        strcmp(algname, "ML-KEM-768") == 0 ||
        strcmp(algname, "ML-KEM-1024") == 0)
        return algname;
    return NULL;
}

/* Fixed widths for a canonical set name (FIPS 203 Table 2):
 * encapsulation key, decapsulation key, ciphertext. Every
 * shared secret is 32 bytes. Returns 1 on a known set, 0
 * otherwise. */
static int hsk_ossl4_mlkem_widths(const char *algname, size_t *eklen,
                                  size_t *dklen, size_t *ctlen)
{
    if (algname == NULL)
        return 0;
    if (strcmp(algname, "ML-KEM-512") == 0) {
        *eklen = 800; *dklen = 1632; *ctlen = 768;
        return 1;
    }
    if (strcmp(algname, "ML-KEM-768") == 0) {
        *eklen = 1184; *dklen = 2400; *ctlen = 1088;
        return 1;
    }
    if (strcmp(algname, "ML-KEM-1024") == 0) {
        *eklen = 1568; *dklen = 3168; *ctlen = 1568;
        return 1;
    }
    return 0;
}

/* The key's actual algorithm must match the requested set
 * (the ML-DSA lesson: provider PQC keys report base_id 0, so
 * compare the keymgmt type name, never a NID). Returns 1 on
 * match, 0 otherwise. */
static int hsk_ossl4_mlkem_key_matches(EVP_PKEY *pkey, const char *algname)
{
    const char *tname;

    if (pkey == NULL || algname == NULL)
        return 0;
    tname = EVP_PKEY_get0_type_name(pkey);
    if (tname == NULL)
        return 0;
    return strcmp(tname, algname) == 0;
}

/* Build a public key from width-exact raw ek bytes (fromdata).
 * Import stores raw eks only as assembled SPKI, but the
 * fallback keeps the loader total over both shapes; fromdata
 * re-validates the modulus, so a non-canonical ek refuses
 * here even if it ever reaches the backend. */
static EVP_PKEY *hsk_ossl4_mlkem_fromdata_pub(OSSL_LIB_CTX *ctx,
                                              const char *propq,
                                              const char *algname,
                                              const unsigned char *ek,
                                              size_t eklen)
{
    EVP_PKEY_CTX *fctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM bld[2];

    fctx = EVP_PKEY_CTX_new_from_name(ctx, algname, propq);
    if (fctx == NULL)
        return NULL;
    bld[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                               (void *)ek, eklen);
    bld[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata_init(fctx) <= 0 ||
        EVP_PKEY_fromdata(fctx, &pkey, EVP_PKEY_PUBLIC_KEY, bld) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(fctx);
    return pkey;
}

/* Build a keypair from a width-exact raw dk (fromdata). This
 * is the dk-only import path: no decodable DER exists without
 * the seed (the provider refuses flat-dk PKCS#8 - proven by
 * probe), so the raw dk stores verbatim and loads here. */
static EVP_PKEY *hsk_ossl4_mlkem_fromdata_priv(OSSL_LIB_CTX *ctx,
                                               const char *propq,
                                               const char *algname,
                                               const unsigned char *dk,
                                               size_t dklen)
{
    EVP_PKEY_CTX *fctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM bld[2];

    fctx = EVP_PKEY_CTX_new_from_name(ctx, algname, propq);
    if (fctx == NULL)
        return NULL;
    bld[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                               (void *)dk, dklen);
    bld[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata_init(fctx) <= 0 ||
        EVP_PKEY_fromdata(fctx, &pkey, EVP_PKEY_KEYPAIR, bld) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(fctx);
    return pkey;
}

/* Load a KEM public key from SPKI DER or raw ek bytes: DER
 * first; when the decode fails the queue is cleared and raw
 * fromdata is tried if the width is exact for the set. NULL
 * when neither shape loads (the queue keeps the last error
 * for last_error). */
static EVP_PKEY *hsk_ossl4_mlkem_load_pub(OSSL_LIB_CTX *ctx, const char *propq,
                                          const char *algname,
                                          const unsigned char *kb,
                                          size_t kblen)
{
    EVP_PKEY *pkey;
    size_t eklen, dklen, ctlen;

    pkey = hsk_ossl4_load_pub(ctx, propq, kb, kblen);
    if (pkey != NULL)
        return pkey;
    ERR_clear_error();
    if (!hsk_ossl4_mlkem_widths(algname, &eklen, &dklen, &ctlen) ||
        kblen != eklen)
        return NULL;
    pkey = hsk_ossl4_mlkem_fromdata_pub(ctx, propq, algname, kb, kblen);
    if (pkey != NULL)
        ERR_clear_error();
    return pkey;
}

/* Load a KEM private key from provider-form PKCS#8 DER or raw
 * dk bytes (same DER-first discipline as the public loader). */
static EVP_PKEY *hsk_ossl4_mlkem_load_priv(OSSL_LIB_CTX *ctx, const char *propq,
                                           const char *algname,
                                           const unsigned char *kb,
                                           size_t kblen)
{
    EVP_PKEY *pkey;
    size_t eklen, dklen, ctlen;

    pkey = hsk_ossl4_load_priv(ctx, propq, kb, kblen);
    if (pkey != NULL)
        return pkey;
    ERR_clear_error();
    if (!hsk_ossl4_mlkem_widths(algname, &eklen, &dklen, &ctlen) ||
        kblen != dklen)
        return NULL;
    pkey = hsk_ossl4_mlkem_fromdata_priv(ctx, propq, algname, kb, kblen);
    if (pkey != NULL)
        ERR_clear_error();
    return pkey;
}

long hsk_ossl4_mlkem_encaps(OSSL_LIB_CTX *ctx, const char *algname,
                            const char *propq, const unsigned char *pub,
                            size_t pub_len, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ectx = NULL;
    unsigned char *buf = NULL;
    size_t eklen, dklen, ctlen, ctq = 0, ssq = 0;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL)
        return HSK_OSSL4_ERR_BADPARAM;
    if (hsk_ossl4_mlkem_name(algname) == NULL ||
        !hsk_ossl4_mlkem_widths(algname, &eklen, &dklen, &ctlen))
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_mlkem_load_pub(ctx, propq, algname, pub, pub_len);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* The key's actual set must match the requested set:
     * cross-set execution refuses here rather than past the
     * advertised cap set. */
    if (!hsk_ossl4_mlkem_key_matches(pkey, algname)) {
        EVP_PKEY_free(pkey);
        return HSK_OSSL4_ERR_BADKEY;
    }
    ectx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
    if (ectx == NULL)
        goto end;
    if (EVP_PKEY_encapsulate_init(ectx, NULL) <= 0)
        goto end;
    /* NULL-query the output lengths (probed 768/1088/1568 ct,
     * 32 ss); the provider is authoritative for sizing, the
     * table for framing - disagreement is a native error. */
    if (EVP_PKEY_encapsulate(ectx, NULL, &ctq, NULL, &ssq) <= 0)
        goto end;
    if (ctq != ctlen || ssq != 32)
        goto end;
    buf = OPENSSL_malloc(ctlen + 32);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    if (EVP_PKEY_encapsulate(ectx, buf, &ctq, buf + ctlen, &ssq) <= 0 ||
        ctq != ctlen || ssq != 32) {
        OPENSSL_clear_free(buf, ctlen + 32);
        buf = NULL;
        goto end;
    }
    *out = buf;
    rc = (long)(ctlen + 32);
    buf = NULL;

end:
    if (buf != NULL)
        OPENSSL_clear_free(buf, ctlen + 32);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_free(pkey);
    return rc;
}

long hsk_ossl4_mlkem_decaps(OSSL_LIB_CTX *ctx, const char *algname,
                            const char *propq, const unsigned char *priv,
                            size_t priv_len, const unsigned char *ct,
                            size_t ctlen_in, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *dctx = NULL;
    unsigned char *ss = NULL;
    size_t eklen, dklen, ctlen, ssq = 0;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL)
        return HSK_OSSL4_ERR_BADPARAM;
    if (hsk_ossl4_mlkem_name(algname) == NULL ||
        !hsk_ossl4_mlkem_widths(algname, &eklen, &dklen, &ctlen))
        return HSK_OSSL4_ERR_BADPARAM;
    /* Off-width ciphertexts can never decapsulate (the model
     * layer enforces this first; defense in depth here). */
    if (ct == NULL || ctlen_in != ctlen)
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_mlkem_load_priv(ctx, propq, algname, priv, priv_len);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    if (!hsk_ossl4_mlkem_key_matches(pkey, algname)) {
        EVP_PKEY_free(pkey);
        return HSK_OSSL4_ERR_BADKEY;
    }
    dctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
    if (dctx == NULL)
        goto end;
    if (EVP_PKEY_decapsulate_init(dctx, NULL) <= 0)
        goto end;
    if (EVP_PKEY_decapsulate(dctx, NULL, &ssq, ct, ctlen_in) <= 0)
        goto end;
    if (ssq != 32)
        goto end;
    ss = OPENSSL_malloc(32);
    if (ss == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    if (EVP_PKEY_decapsulate(dctx, ss, &ssq, ct, ctlen_in) <= 0 || ssq != 32) {
        OPENSSL_clear_free(ss, 32);
        ss = NULL;
        goto end;
    }
    /* FIPS 203 implicit rejection: a malformed ciphertext
     * yields a pseudorandom secret, never an error - the
     * provider owns that behavior end to end. */
    *out = ss;
    rc = 32;
    ss = NULL;

end:
    if (ss != NULL)
        OPENSSL_clear_free(ss, 32);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(pkey);
    return rc;
}

int hsk_ossl4_mlkem_gen(OSSL_LIB_CTX *ctx, const char *propq,
                        const char *algname, unsigned char **priv_der,
                        size_t *priv_len, unsigned char **pub_der,
                        size_t *pub_len)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    return hsk_ossl4_gen_named(
        ctx, propq, hsk_ossl4_mlkem_name(algname) ? algname : NULL, priv_der,
        priv_len, pub_der, pub_len);
}
