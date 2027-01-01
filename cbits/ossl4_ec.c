/* The ossl4 shim: EC keygen, ECDSA, DSA and EdDSA. */

#include "ossl4_internal.h"

/* Largest EC coordinate width over the covered curves (sect571, 72
 * bytes; P-521's 66 no longer the max). Uncompressed-point scratch
 * buffers derive from this. */
#define HSK_OSSL4_EC_MAX_COORD 72

/* --- EC keygen -------------------------------------------------------- */

int hsk_ossl4_ec_gen(OSSL_LIB_CTX *ctx, const char *groupname,
                     const char *propq, unsigned char **priv_der,
                     size_t *priv_len, unsigned char **pub_der,
                     size_t *pub_len)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];
    int rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || groupname == NULL || propq == NULL || priv_der == NULL ||
        priv_len == NULL || pub_der == NULL || pub_len == NULL)
        return HSK_OSSL4_ERR_BADPARAM;

    pctx = EVP_PKEY_CTX_new_from_name(ctx, "EC", propq);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_keygen_init(pctx) <= 0)
        goto end;
    params[0] =
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                         (char *)groupname, 0);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_set_params(pctx, params) <= 0) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    if (EVP_PKEY_generate(pctx, &pkey) <= 0)
        goto end;
    rc = hsk_ossl4_emit_keypair(pkey, 0, priv_der, priv_len, pub_der,
                                pub_len);

end:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    return rc;
}

/* --- ECDSA sign/verify -------------------------------------------------- */

/* Group order size in bits from the provider key (SEC1 truncation
 * input: E is the leftmost min(N, n) bits of the input). Exact for
 * every curve, including non-byte-aligned orders (P-521: 521).
 * Returns 1 on success, 0 otherwise. */
static int hsk_ossl4_ec_orderbits(EVP_PKEY *pkey, unsigned int *bits)
{
    BIGNUM *ord = NULL;
    int n = 0;

    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_ORDER, &ord)
        || ord == NULL)
        return 0;
    n = BN_num_bits(ord);
    BN_free(ord);
    if (n <= 0)
        return 0;
    *bits = (unsigned int)n;
    return 1;
}

/* Raw ECDSA sign-side half-width for one key: the group order
 * size in bytes (PKCS#11 section 6.3.1 nLen - scalars range over the
 * order, not the field). Curves whose order is narrower than the
 * field keep order halves (sect409k1 emits 51 bytes, not 52);
 * wider-order curves emit order halves too (secp160r1/r2/k1 emit
 * 21 bytes, secp224k1 29) - a field clamp would truncate scalars
 * that need the full order width. The encoded point is still
 * read to validate its shape. Verify takes the bound below
 * instead. Returns the width in bytes, or -1 when either size is
 * unreadable. */
static int hsk_ossl4_ec_raw_width(EVP_PKEY *pkey)
{
    unsigned char point[1 + 2 * HSK_OSSL4_EC_MAX_COORD]; /* 0x04 || X || Y */
    size_t pointlen = 0;
    size_t coordlen;
    unsigned int orderbits = 0;
    size_t orderbytes;

    if (!hsk_ossl4_ec_orderbits(pkey, &orderbits))
        return -1;
    if (!EVP_PKEY_get_octet_string_param(pkey,
                                         OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                         point, sizeof(point), &pointlen)
        || pointlen < 3 || point[0] != 0x04
        || ((pointlen - 1) % 2) != 0)
        return -1;
    coordlen = (pointlen - 1) / 2;
    if (coordlen == 0 || coordlen > HSK_OSSL4_EC_MAX_COORD)
        return -1;
    orderbytes = (orderbits + 7) / 8;
    if (orderbytes == 0)
        return -1;
    return (int)orderbytes;
}

/* Raw ECDSA verify-side bound for one key (PKCS#11 section 6.3.1): twice
 * the wider of the group order width and the field coordinate
 * width. Short even forms verify (clients that strip leading
 * zeros; wider-order curves signing 2*nLen), while a zero, odd or
 * past-bound length is disproved by length alone. The max keeps
 * wider-than-order signatures verifying (e.g. 104-byte sect409k1
 * signatures from before the sign side narrowed). Returns the
 * bound in bytes, or 0 when either size is unreadable. */
static size_t hsk_ossl4_ec_verify_bound(EVP_PKEY *pkey)
{
    unsigned char point[1 + 2 * HSK_OSSL4_EC_MAX_COORD]; /* 0x04 || X || Y */
    size_t pointlen = 0;
    size_t coordlen;
    unsigned int orderbits = 0;
    size_t nlen;

    if (!hsk_ossl4_ec_orderbits(pkey, &orderbits))
        return 0;
    if (!EVP_PKEY_get_octet_string_param(pkey,
                                         OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                         point, sizeof(point), &pointlen)
        || pointlen < 3 || point[0] != 0x04
        || ((pointlen - 1) % 2) != 0)
        return 0;
    coordlen = (pointlen - 1) / 2;
    if (coordlen == 0 || coordlen > HSK_OSSL4_EC_MAX_COORD)
        return 0;
    nlen = (orderbits + 7) / 8;
    if (nlen == 0)
        return 0;
    return 2 * (nlen > coordlen ? nlen : coordlen);
}

/* Truncate a raw-operation input to the leftmost orderbits bits
 * of the order or subprime (SEC1 section 4.1.3 / PKCS#11 section 2.3.1 /
 * FIPS 186-4 section 4.6): full bytes plus a masked partial byte when
 * it is not byte-aligned. Returns 1 with *out
 * holding a fresh *outlen-byte buffer when truncation applies, 0
 * when the input already fits (caller keeps the original), -1 on
 * allocation failure. The fits check is overflow-free: msglen*8 >
 * orderbits iff msglen > orderbits/8 over the integers. */
static int hsk_ossl4_truncate(const unsigned char *msg, size_t msglen,
                                 unsigned int orderbits,
                                 unsigned char **out, size_t *outlen)
{
    size_t keep;
    unsigned int rem;
    unsigned char *buf;

    if (out == NULL || outlen == NULL || orderbits == 0)
        return -1;
    if (msglen <= orderbits / 8)
        return 0;
    if (msg == NULL)
        return -1;
    rem = orderbits % 8;
    keep = orderbits / 8 + (rem ? 1 : 0);
    buf = OPENSSL_malloc(keep);
    if (buf == NULL)
        return -1;
    memcpy(buf, msg, keep);
    if (rem)
        buf[keep - 1] &= (unsigned char)(0xFF00 >> rem);
    *out = buf;
    *outlen = keep;
    return 1;
}

/* Map a failed ECDSA verify return onto the shim contract. X9.62
 * section 7.4.2 says verification math landing on the point at infinity
 * REJECTS the signature, but OpenSSL reports it as an internal
 * error (rc -1 with EC_R_POINT_AT_INFINITY at the head of the
 * queue). That one degenerate-math reason answers mismatch (0);
 * anything else - including a queue that also carries a malloc
 * failure or overflows the drain bound - stays native.
 * Non-infinity failures leave the queue untouched for last_error
 * (peek only); the re-put path below runs solely when an
 * infinity-headed queue also signals resource exhaustion (lib and
 * reason codes preserved; func is legacy-ignored by ERR_PACK, and
 * file/line/data strings are dropped on that path only). */
static int hsk_ossl4_ecdsa_verify_post(int rc)
{
    unsigned long first, saved[32];
    int n = 0, saw_nomem = 0, i;
    unsigned long e;

    if (rc >= 0)
        return rc;
    first = ERR_peek_error();
    if (ERR_GET_LIB(first) != ERR_LIB_EC
        || ERR_GET_REASON(first) != EC_R_POINT_AT_INFINITY)
        return HSK_OSSL4_ERR_NATIVE;
    /* Infinity-headed: drain (bounded) and scan for malloc failure. */
    while (n < 32 && (e = ERR_get_error()) != 0) {
        saved[n++] = e;
        if (ERR_GET_REASON(e) == ERR_R_MALLOC_FAILURE)
            saw_nomem = 1;
    }
    while (ERR_get_error() != 0)
        saw_nomem = 1; /* overfull queue: fail safe, stay native */
    if (saw_nomem) {
        for (i = 0; i < n; i++)
            ERR_put_error(ERR_GET_LIB(saved[i]), 0,
                          ERR_GET_REASON(saved[i]), "", 0);
        return HSK_OSSL4_ERR_NATIVE;
    }
    return 0;
}

/* Subprime (q) size in bits from the provider key (FIPS 186-4 section 4.6
 * truncation input: the signed digest is the leftmost min(N, n)
 * bits of the input). Returns 1 on success, 0 otherwise. */
static int hsk_ossl4_dsa_qbits(EVP_PKEY *pkey, unsigned int *bits)
{
    BIGNUM *q = NULL;
    int n = 0;

    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_FFC_Q, &q)
        || q == NULL)
        return 0;
    n = BN_num_bits(q);
    BN_free(q);
    if (n <= 0)
        return 0;
    *bits = (unsigned int)n;
    return 1;
}

/* DSA raw half-width: the subprime length in bytes, 0 when unreadable. */
static int hsk_ossl4_dsa_raw_width(EVP_PKEY *pkey)
{
    unsigned int qbits = 0;

    if (!hsk_ossl4_dsa_qbits(pkey, &qbits))
        return 0;
    return (int)((qbits + 7) / 8);
}

/* DSA has no degenerate-math mismatch case: a failure stays native. */
static int hsk_ossl4_dsa_verify_post(int rc)
{
    return rc < 0 ? HSK_OSSL4_ERR_NATIVE : rc;
}

/* Is a raw r||s signature of this length worth verifying for this key?
 * 1 yes, 0 disproved by length alone, -1 the key sizes are unreadable.
 * ECDSA takes any even non-zero length up to the verify bound
 * (PKCS#11 section 6.3.1). */
static int hsk_ossl4_ecdsa_raw_len(EVP_PKEY *pkey, size_t siglen)
{
    size_t bound = hsk_ossl4_ec_verify_bound(pkey);

    if (bound == 0)
        return -1;
    return siglen != 0 && (siglen % 2) == 0 && siglen <= bound;
}

/* DSA takes exactly two q-width halves (the width the sign side emits). */
static int hsk_ossl4_dsa_raw_len(EVP_PKEY *pkey, size_t siglen)
{
    int half = hsk_ossl4_dsa_raw_width(pkey);

    if (half <= 0)
        return -1;
    return siglen == 2 * (size_t)half;
}

static int hsk_ossl4_is_ec(EVP_PKEY *pkey)
{
    return EVP_PKEY_is_a(pkey, "EC");
}

static int hsk_ossl4_is_dsa(EVP_PKEY *pkey)
{
    return EVP_PKEY_get_base_id(pkey) == EVP_PKEY_DSA;
}

/* What differs between ECDSA and DSA. Both signatures are a DER
 * SEQUENCE of r and s, so ECDSA_SIG serves both. */
typedef struct {
    int (*is_key)(EVP_PKEY *);
    int (*order_bits)(EVP_PKEY *, unsigned int *);
    int (*raw_width)(EVP_PKEY *);            /* sign half-width, <= 0: none */
    int (*raw_len)(EVP_PKEY *, size_t);      /* verify length check */
    int (*verify_post)(int);
    size_t min_raw_msg;                      /* raw-operation digest floor */
} hsk_dsa_kind_t;

static const hsk_dsa_kind_t hsk_kind_ecdsa = {
    hsk_ossl4_is_ec,         hsk_ossl4_ec_orderbits,
    hsk_ossl4_ec_raw_width,  hsk_ossl4_ecdsa_raw_len,
    hsk_ossl4_ecdsa_verify_post, 0
};

static const hsk_dsa_kind_t hsk_kind_dsa = {
    hsk_ossl4_is_dsa,        hsk_ossl4_dsa_qbits,
    hsk_ossl4_dsa_raw_width, hsk_ossl4_dsa_raw_len,
    hsk_ossl4_dsa_verify_post,
    20 /* PKCS#11 20-byte digest floor */
};

/* Cut a raw-operation input to the order bits of the key. When that
 * applies, *msg and *msglen move to the copy that *trunc owns. */
static int hsk_ossl4_rs_raw_input(const hsk_dsa_kind_t *kind, EVP_PKEY *pkey,
                                  const unsigned char **msg, size_t *msglen,
                                  unsigned char **trunc, size_t *trunclen)
{
    unsigned int orderbits = 0;
    int trc;

    if (!kind->order_bits(pkey, &orderbits))
        return HSK_OSSL4_ERR_BADPARAM;
    trc = hsk_ossl4_truncate(*msg, *msglen, orderbits, trunc, trunclen);
    if (trc < 0)
        return HSK_OSSL4_ERR_NOMEM;
    if (trc > 0) {
        *msg = *trunc;
        *msglen = *trunclen;
    }
    return HSK_OSSL4_OK;
}

static long hsk_ossl4_rs_sign(const hsk_dsa_kind_t *kind, OSSL_LIB_CTX *ctx,
                              const char *mdname, const char *propq,
                              const unsigned char *priv_der, size_t priv_len,
                              const unsigned char *msg, size_t msglen,
                              int want_raw, int no_hash, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    unsigned char *der = NULL;
    size_t derlen = 0;
    size_t alloc = 0;
    unsigned char *trunc = NULL; /* SEC1 truncation buffer, if any */
    size_t trunclen = 0;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (msg == NULL && msglen > 0) ||
        (no_hash != 0 && no_hash != 1) || (no_hash == 0 && mdname == NULL))
        return HSK_OSSL4_ERR_BADPARAM;
    if (no_hash && msglen < kind->min_raw_msg)
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* A well-formed foreign key would otherwise dispatch into the wrong
     * provider operation, past the advertised cap set (DER mode would
     * return that key's own signature). */
    if (!kind->is_key(pkey)) {
        EVP_PKEY_free(pkey);
        return HSK_OSSL4_ERR_BADKEY;
    }
    if (no_hash) {
        /* Raw operation (CKM_ECDSA, CKM_DSA): sign the input directly
         * with no hashing; overlong input truncates to the leftmost
         * order bits. */
        rc = hsk_ossl4_rs_raw_input(kind, pkey, &msg, &msglen, &trunc,
                                    &trunclen);
        if (rc != HSK_OSSL4_OK)
            goto end;
        rc = HSK_OSSL4_ERR_NATIVE;
        pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
        if (pctx == NULL)
            goto end;
        if (EVP_PKEY_sign_init(pctx) <= 0)
            goto end;
        rc = hsk_ossl4_pkey_sign_alloc(pctx, msg, msglen, &der, &alloc);
        if (rc < 0)
            goto end;
    } else {
        mctx = EVP_MD_CTX_new();
        if (mctx == NULL)
            goto end;
        /* OpenSSL 4 fetches the digest by name under libctx+propq here. */
        if (!EVP_DigestSignInit_ex(mctx, NULL, mdname, ctx, propq, pkey, NULL))
            goto end;
        rc = hsk_ossl4_digest_sign_alloc(mctx, msg, msglen, &der, &alloc);
        if (rc < 0)
            goto end;
    }
    derlen = (size_t)rc;
    rc = HSK_OSSL4_ERR_NATIVE;
    if (!want_raw) {
        *out = der;
        rc = (long)derlen;
        der = NULL;
        goto end;
    }
    /* DER -> raw r||s: parse the ASN.1 signature, pad each scalar to
     * the raw half-width. */
    {
        const unsigned char *p = der;
        ECDSA_SIG *sig = d2i_ECDSA_SIG(NULL, &p, (long)derlen);
        const BIGNUM *r = NULL, *s = NULL;
        unsigned char *raw = NULL;
        int width = 0;
        if (sig == NULL)
            goto end;
        ECDSA_SIG_get0(sig, &r, &s);
        width = kind->raw_width(pkey);
        if (width <= 0) {
            ECDSA_SIG_free(sig);
            goto end;
        }
        raw = OPENSSL_malloc(2 * (size_t)width);
        if (raw == NULL) {
            ECDSA_SIG_free(sig);
            rc = HSK_OSSL4_ERR_NOMEM;
            goto end;
        }
        if (BN_bn2binpad(r, raw, width) < 0 ||
            BN_bn2binpad(s, raw + width, width) < 0) {
            OPENSSL_clear_free(raw, 2 * (size_t)width);
            ECDSA_SIG_free(sig);
            goto end;
        }
        ECDSA_SIG_free(sig);
        *out = raw;
        rc = (long)(2 * width);
    }

end:
    if (der != NULL)
        OPENSSL_clear_free(der, alloc);
    if (trunc != NULL)
        OPENSSL_clear_free(trunc, trunclen);
    EVP_PKEY_CTX_free(pctx);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc;
}

static int hsk_ossl4_rs_verify(const hsk_dsa_kind_t *kind, OSSL_LIB_CTX *ctx,
                               const char *mdname, const char *propq,
                               const unsigned char *pub_der, size_t pub_len,
                               const unsigned char *msg, size_t msglen,
                               const unsigned char *sig, size_t siglen,
                               int is_raw, int no_hash)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    const unsigned char *der = NULL;
    size_t derlen = 0;
    unsigned char *conv = NULL; /* raw -> DER conversion buffer, if any */
    size_t convlen = 0;
    unsigned char *trunc = NULL; /* SEC1 truncation buffer, if any */
    size_t trunclen = 0;
    int rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || sig == NULL ||
        (msg == NULL && msglen > 0) ||
        (no_hash != 0 && no_hash != 1) || (no_hash == 0 && mdname == NULL))
        return HSK_OSSL4_ERR_BADPARAM;
    if (no_hash && msglen < kind->min_raw_msg)
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_load_pub(ctx, propq, pub_der, pub_len);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* Same key-type rule as sign. */
    if (!kind->is_key(pkey)) {
        EVP_PKEY_free(pkey);
        return HSK_OSSL4_ERR_BADKEY;
    }
    if (no_hash) {
        /* Raw operation: overlong input truncates to the leftmost
         * order bits. */
        rc = hsk_ossl4_rs_raw_input(kind, pkey, &msg, &msglen, &trunc,
                                    &trunclen);
        if (rc != HSK_OSSL4_OK)
            goto end;
        rc = HSK_OSSL4_ERR_NATIVE;
    } else {
        mctx = EVP_MD_CTX_new();
        if (mctx == NULL)
            goto end;
    }

    if (!is_raw) {
        /* Malformed DER can never verify: answer mismatch (0) without
         * calling the provider, so encoding errors surface as
         * authentication failures rather than native errors. */
        const unsigned char *q = sig;
        ECDSA_SIG *chk = NULL;
        if (siglen == 0 || siglen > (size_t)INT_MAX) {
            rc = HSK_OSSL4_ERR_BADPARAM;
            goto end;
        }
        chk = d2i_ECDSA_SIG(NULL, &q, (long)siglen);
        if (chk == NULL || (size_t)(q - sig) != siglen) {
            ECDSA_SIG_free(chk);
            ERR_clear_error();
            rc = 0;
            goto end;
        }
        ECDSA_SIG_free(chk);
        der = sig;
        derlen = siglen;
    } else {
        /* Raw r||s -> DER, split at half the presented length; a
         * length the key rules out is disproved without calling the
         * provider (SIGLEN). Range is enforced by the provider math,
         * not here. */
        ECDSA_SIG *osig = NULL;
        BIGNUM *r = NULL, *s = NULL;
        unsigned char *p = NULL;
        int len;
        size_t half = 0;
        int fit = kind->raw_len(pkey, siglen);
        if (fit < 0)
            goto end;
        if (fit == 0) {
            ERR_clear_error();
            rc = HSK_OSSL4_ERR_SIGLEN;
            goto end;
        }
        half = siglen / 2;
        r = BN_bin2bn(sig, (int)half, NULL);
        s = BN_bin2bn(sig + half, (int)half, NULL);
        osig = ECDSA_SIG_new();
        if (r == NULL || s == NULL || osig == NULL ||
            !ECDSA_SIG_set0(osig, r, s)) {
            BN_free(r);
            BN_free(s);
            ECDSA_SIG_free(osig);
            rc = HSK_OSSL4_ERR_BADPARAM;
            goto end;
        }
        r = s = NULL; /* owned by osig now */
        len = i2d_ECDSA_SIG(osig, NULL);
        if (len <= 0) {
            ECDSA_SIG_free(osig);
            goto end;
        }
        conv = OPENSSL_malloc((size_t)len);
        if (conv == NULL) {
            ECDSA_SIG_free(osig);
            rc = HSK_OSSL4_ERR_NOMEM;
            goto end;
        }
        p = conv;
        convlen = (size_t)len;
        if (i2d_ECDSA_SIG(osig, &p) != len) {
            ECDSA_SIG_free(osig);
            goto end;
        }
        ECDSA_SIG_free(osig);
        der = conv;
        derlen = convlen;
    }

    if (no_hash) {
        /* Raw operation: verify the input directly. */
        pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
        if (pctx == NULL)
            goto end;
        if (EVP_PKEY_verify_init(pctx) <= 0)
            goto end;
        rc = EVP_PKEY_verify(pctx, der, derlen, msg, msglen);
    } else {
        /* OpenSSL 4 fetches the digest by name under libctx+propq here. */
        if (!EVP_DigestVerifyInit_ex(mctx, NULL, mdname, ctx, propq, pkey, NULL))
            goto end;
        rc = EVP_DigestVerify(mctx, der, derlen, msg, msglen);
    }
    rc = kind->verify_post(rc);
    if (rc < 0)
        goto end;
    /* rc is 1 (valid) or 0 (bad signature) here. */
    ERR_clear_error();

end:
    if (conv != NULL)
        OPENSSL_clear_free(conv, convlen);
    if (trunc != NULL)
        OPENSSL_clear_free(trunc, trunclen);
    EVP_PKEY_CTX_free(pctx);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc;
}

long hsk_ossl4_ecdsa_sign(OSSL_LIB_CTX *ctx, const char *mdname,
                          const char *propq, const unsigned char *priv_der,
                          size_t priv_len, const unsigned char *msg,
                          size_t msglen, int want_raw, int no_hash,
                          unsigned char **out)
{
    return hsk_ossl4_rs_sign(&hsk_kind_ecdsa, ctx, mdname, propq, priv_der,
                             priv_len, msg, msglen, want_raw, no_hash, out);
}

int hsk_ossl4_ecdsa_verify(OSSL_LIB_CTX *ctx, const char *mdname,
                           const char *propq, const unsigned char *pub_der,
                           size_t pub_len, const unsigned char *msg,
                           size_t msglen, const unsigned char *sig,
                           size_t siglen, int is_raw, int no_hash)
{
    return hsk_ossl4_rs_verify(&hsk_kind_ecdsa, ctx, mdname, propq, pub_der,
                               pub_len, msg, msglen, sig, siglen, is_raw,
                               no_hash);
}

long hsk_ossl4_dsa_sign(OSSL_LIB_CTX *ctx, const char *mdname,
                        const char *propq, const unsigned char *priv_der,
                        size_t priv_len, const unsigned char *msg,
                        size_t msglen, int want_raw, int no_hash,
                        unsigned char **out)
{
    return hsk_ossl4_rs_sign(&hsk_kind_dsa, ctx, mdname, propq, priv_der,
                             priv_len, msg, msglen, want_raw, no_hash, out);
}

int hsk_ossl4_dsa_verify(OSSL_LIB_CTX *ctx, const char *mdname,
                         const char *propq, const unsigned char *pub_der,
                         size_t pub_len, const unsigned char *msg,
                         size_t msglen, const unsigned char *sig,
                         size_t siglen, int is_raw, int no_hash)
{
    return hsk_ossl4_rs_verify(&hsk_kind_dsa, ctx, mdname, propq, pub_der,
                               pub_len, msg, msglen, sig, siglen, is_raw,
                               no_hash);
}

/* --- DSA paramgen + keygen -------------------------------------------- */

long hsk_ossl4_dsa_gen_params(OSSL_LIB_CTX *ctx, const char *propq,
                              int pbits, int qbits, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *params = NULL;
    OSSL_PARAM bld[3];
    unsigned char *der = NULL;
    int derlen = 0;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL)
        return HSK_OSSL4_ERR_BADPARAM;
    /* Approved (L, N) pairs: (1024,160) runs FIPS 186-2, the rest FIPS 186-4. */
    if (!((pbits == 1024 && qbits == 160) ||
          (pbits == 2048 && (qbits == 224 || qbits == 256)) ||
          (pbits == 3072 && qbits == 256)))
        return HSK_OSSL4_ERR_BADPARAM;

    pctx = EVP_PKEY_CTX_new_from_name(ctx, "DSA", propq);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_paramgen_init(pctx) <= 0)
        goto end;
    bld[0] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_FFC_PBITS, &pbits);
    bld[1] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_FFC_QBITS, &qbits);
    bld[2] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_set_params(pctx, bld) <= 0) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    if (EVP_PKEY_paramgen(pctx, &params) <= 0)
        goto end;
    derlen = i2d_KeyParams(params, &der);
    if (derlen <= 0) {
        OPENSSL_free(der);
        goto end;
    }
    *out = der;
    rc = (long)derlen;

end:
    EVP_PKEY_free(params);
    EVP_PKEY_CTX_free(pctx);
    return rc;
}

int hsk_ossl4_dsa_gen_keypair(OSSL_LIB_CTX *ctx, const char *propq,
                              const unsigned char *params_der,
                              size_t params_len, unsigned char **priv_der,
                              size_t *priv_len, unsigned char **pub_der,
                              size_t *pub_len)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    OSSL_DECODER_CTX *dctx = NULL;
    EVP_PKEY *params = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey = NULL;
    int rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || params_der == NULL ||
        params_len == 0 || params_len > (size_t)INT_MAX ||
        priv_der == NULL || priv_len == NULL ||
        pub_der == NULL || pub_len == NULL)
        return HSK_OSSL4_ERR_BADPARAM;

    /* Decode DER domain parameters into a provider key (libctx +
     * propq bound); undecodable params are BADKEY. */
    dctx = OSSL_DECODER_CTX_new_for_pkey(&params, "DER", NULL, "DSA",
                                         OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS,
                                         ctx, propq);
    if (dctx == NULL)
        goto end;
    {
        const unsigned char *p = params_der;
        size_t len = params_len;
        if (!OSSL_DECODER_from_data(dctx, &p, &len)) {
            rc = HSK_OSSL4_ERR_BADKEY;
            goto end;
        }
    }
    if (params == NULL) {
        rc = HSK_OSSL4_ERR_BADKEY;
        goto end;
    }
    pctx = EVP_PKEY_CTX_new(params, NULL);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_keygen_init(pctx) <= 0 || EVP_PKEY_keygen(pctx, &pkey) <= 0)
        goto end;
    rc = hsk_ossl4_emit_keypair(pkey, 1, priv_der, priv_len, pub_der,
                                pub_len);

end:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(params);
    OSSL_DECODER_CTX_free(dctx);
    return rc;
}

/* --- EdDSA sign/verify/keygen (RFC 8032) ------------------------------ */

/* Provider key type for an engine curve name ("ED25519"/"ED448",
 * the backend's fetch spelling of Ed25519/Ed448); NID_undef for
 * anything else. */
static int hsk_ossl4_eddsa_nid(const char *curvename)
{
    if (curvename == NULL)
        return NID_undef;
    if (strcmp(curvename, "ED25519") == 0)
        return EVP_PKEY_ED25519;
    if (strcmp(curvename, "ED448") == 0)
        return EVP_PKEY_ED448;
    return NID_undef;
}

/* The provider parameters of an RFC 8032 scheme: Ed25519 with a context
 * is Ed25519ctx, Ed448 always has one (it may be empty). */
static void hsk_ossl4_eddsa_params(OSSL_PARAM params[3], int nid, int prehash,
                                   const unsigned char *ctxstr, size_t ctxlen)
{
    const char *name = nid == EVP_PKEY_ED448
        ? (prehash ? "Ed448ph" : "Ed448")
        : (prehash ? "Ed25519ph" : ctxlen > 0 ? "Ed25519ctx" : "Ed25519");

    params[0] = OSSL_PARAM_construct_utf8_string(
        OSSL_SIGNATURE_PARAM_INSTANCE, (char *)name, 0);
    params[1] = ctxlen == 0 ? OSSL_PARAM_construct_end()
        : OSSL_PARAM_construct_octet_string(
            OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctxstr, ctxlen);
    params[2] = OSSL_PARAM_construct_end();
}

long hsk_ossl4_eddsa_sign(OSSL_LIB_CTX *ctx, const char *curvename,
                          const char *propq, const unsigned char *priv_der,
                          size_t priv_len, const unsigned char *msg,
                          size_t msglen, int prehash,
                          const unsigned char *ctxstr, size_t ctxlen,
                          unsigned char **out)
{
    OSSL_PARAM params[3];
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;
    int nid;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (msg == NULL && msglen > 0) || (ctxstr == NULL && ctxlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    nid = hsk_ossl4_eddsa_nid(curvename);
    if (nid == NID_undef)
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* The key's actual algorithm must match the requested curve:
     * cross-curve execution refuses here rather than past the
     * advertised cap set. */
    if (EVP_PKEY_get_base_id(pkey) != nid) {
        EVP_PKEY_free(pkey);
        return HSK_OSSL4_ERR_BADKEY;
    }
    /* One-shot with a NULL digest: the provider hashes the message,
     * also for the prehash schemes. */
    hsk_ossl4_eddsa_params(params, nid, prehash, ctxstr, ctxlen);
    mctx = EVP_MD_CTX_new();
    if (mctx == NULL)
        goto end;
    if (!EVP_DigestSignInit_ex(mctx, NULL, NULL, ctx, propq, pkey, params))
        goto end;
    rc = hsk_ossl4_digest_sign_out(mctx, msg, msglen, out);

end:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc;
}

int hsk_ossl4_eddsa_verify(OSSL_LIB_CTX *ctx, const char *curvename,
                           const char *propq, const unsigned char *pub_der,
                           size_t pub_len, const unsigned char *msg,
                           size_t msglen, int prehash,
                           const unsigned char *ctxstr, size_t ctxlen,
                           const unsigned char *sig, size_t siglen)
{
    OSSL_PARAM params[3];
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    int rc = HSK_OSSL4_ERR_NATIVE;
    int nid;

    if (ctx == NULL || propq == NULL || sig == NULL ||
        (msg == NULL && msglen > 0) || (ctxstr == NULL && ctxlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    nid = hsk_ossl4_eddsa_nid(curvename);
    if (nid == NID_undef)
        return HSK_OSSL4_ERR_BADPARAM;

    pkey = hsk_ossl4_load_pub(ctx, propq, pub_der, pub_len);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    if (EVP_PKEY_get_base_id(pkey) != nid) {
        EVP_PKEY_free(pkey);
        return HSK_OSSL4_ERR_BADKEY;
    }
    /* Fixed widths (64/114): anything else is disproved by length
     * alone (SIGLEN) without calling the provider; right-length
     * bad signatures still answer mismatch (0) below. */
    if ((nid == EVP_PKEY_ED25519 && siglen != 64) ||
        (nid == EVP_PKEY_ED448 && siglen != 114)) {
        EVP_PKEY_free(pkey);
        ERR_clear_error();
        return HSK_OSSL4_ERR_SIGLEN;
    }
    hsk_ossl4_eddsa_params(params, nid, prehash, ctxstr, ctxlen);
    mctx = EVP_MD_CTX_new();
    if (mctx == NULL)
        goto end;
    if (!EVP_DigestVerifyInit_ex(mctx, NULL, NULL, ctx, propq, pkey, params))
        goto end;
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

int hsk_ossl4_edwards_gen(OSSL_LIB_CTX *ctx, const char *propq,
                          const char *curvename, unsigned char **priv_der,
                          size_t *priv_len, unsigned char **pub_der,
                          size_t *pub_len)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    return hsk_ossl4_gen_named(
        ctx, propq, hsk_ossl4_eddsa_nid(curvename) != NID_undef ? curvename : NULL, priv_der,
        priv_len, pub_der, pub_len);
}
