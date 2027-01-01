/* The ossl4 shim: Montgomery keygen, ECDH, XDH, finite-field DH, and the
 * public key and key check helpers. */

#include "ossl4_internal.h"

/* Finish a key agreement; fail is the verdict when the provider refuses
 * the derive itself. */
static long hsk_ossl4_derive_out(EVP_PKEY_CTX *pctx, long fail,
                                 unsigned char **out)
{
    unsigned char *secret;
    size_t secretlen = 0, secretalloc;

    if (EVP_PKEY_derive(pctx, NULL, &secretlen) <= 0)
        return HSK_OSSL4_ERR_NATIVE;
    secret = OPENSSL_malloc(secretlen);
    if (secret == NULL)
        return HSK_OSSL4_ERR_NOMEM;
    /* The failed derive below may mutate secretlen: cleanse with the
     * allocation length, never the out-param. */
    secretalloc = secretlen;
    HSK_SEAM_NOTE(HSK_OSSL4_SEAM_SECRET, secret, secretalloc);
    if (HSK_PKEY_DERIVE_OUT(pctx, secret, &secretlen) <= 0) {
        OPENSSL_clear_free(secret, secretalloc);
        return fail;
    }
    if (secretlen > secretalloc) {
        /* More than the size query allowed: fail closed and
         * cleanse the whole allocation. */
        OPENSSL_clear_free(secret, secretalloc);
        return HSK_OSSL4_ERR_NATIVE;
    }
    if (secretlen < secretalloc) /* the caller frees with secretlen */
        OPENSSL_cleanse(secret + secretlen, secretalloc - secretlen);
    *out = secret;
    return (long)secretlen;
}

/* Raw SEC1 peer fallback for ECDH: PKCS#11 carries the peer as a
 * bare point (0x04 || X || Y), not SPKI. Build the peer key from
 * the private key's group plus the point octets (fromdata checks
 * on-curve membership). Uncompressed or compressed form; anything else is
 * NULL. Group name buffer fits every named curve. */
static EVP_PKEY *hsk_ossl4_load_raw_point(OSSL_LIB_CTX *ctx, const char *propq,
                                          EVP_PKEY *priv,
                                          const unsigned char *pt, size_t len)
{
    char group[64];
    size_t grouplen = 0;
    OSSL_PARAM params[3];
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *peer = NULL;

    if (pt == NULL || len < 3 || (pt[0] != 0x02 && pt[0] != 0x03 && pt[0] != 0x04))
        return NULL;
    if (!EVP_PKEY_get_utf8_string_param(priv, OSSL_PKEY_PARAM_GROUP_NAME,
                                        group, sizeof(group), &grouplen))
        return NULL;
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                 group, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                  (void *)pt, len);
    params[2] = OSSL_PARAM_construct_end();
    pctx = EVP_PKEY_CTX_new_from_name(ctx, "EC", propq);
    if (pctx == NULL)
        return NULL;
    if (EVP_PKEY_fromdata_init(pctx) <= 0
        || EVP_PKEY_fromdata(pctx, &peer, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(pctx);
    return peer;
}

/* --- Montgomery keygen (X25519/X448, RFC 7748) ------------------- */

/* Provider key type for an engine curve name ("X25519"/"X448",
 * identical to the fetch spelling); NULL for anything else. */
static const char *hsk_ossl4_montgomery_name(const char *curvename)
{
    if (curvename == NULL)
        return NULL;
    if (strcmp(curvename, "X25519") == 0 ||
        strcmp(curvename, "X448") == 0)
        return curvename;
    return NULL;
}

int hsk_ossl4_montgomery_gen(OSSL_LIB_CTX *ctx, const char *propq,
                             const char *curvename, unsigned char **priv_der,
                             size_t *priv_len, unsigned char **pub_der,
                             size_t *pub_len)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    return hsk_ossl4_gen_named(
        ctx, propq, hsk_ossl4_montgomery_name(curvename) ? curvename : NULL, priv_der,
        priv_len, pub_der, pub_len);
}

/* --- ECDH agreement ------------------------------------------- */

long hsk_ossl4_ecdh_derive(OSSL_LIB_CTX *ctx, const char *propq,
                           const unsigned char *priv_der, size_t priv_len,
                           const unsigned char *peer_der, size_t peer_len,
                           int cofactor, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *priv = NULL;
    EVP_PKEY *peer = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (cofactor != 0 && cofactor != 1))
        return HSK_OSSL4_ERR_BADPARAM;

    priv = hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len);
    if (priv == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* ECDH serves EC keys only: a foreign key would otherwise
     * dispatch into the wrong provider operation. */
    if (!EVP_PKEY_is_a(priv, "EC")) {
        EVP_PKEY_free(priv);
        return HSK_OSSL4_ERR_BADKEY;
    }
    peer = hsk_ossl4_load_pub(ctx, propq, peer_der, peer_len);
    if (peer == NULL) {
        /* Not SPKI: try the PKCS#11 raw-point form on the
         * private key's group. */
        ERR_clear_error();
        peer = hsk_ossl4_load_raw_point(ctx, propq, priv, peer_der, peer_len);
    }
    if (peer == NULL) {
        /* The peer arrives inside the mechanism parameters, so a
         * rejected peer is a parameter fault (BADPEER), distinct
         * from a bad base key (BADKEY). */
        rc = HSK_OSSL4_ERR_BADPEER;
        goto end;
    }
    pctx = EVP_PKEY_CTX_new_from_pkey(ctx, priv, propq);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_derive_init(pctx) <= 0)
        goto end;
    if (cofactor && EVP_PKEY_CTX_set_ecdh_cofactor_mode(pctx, 1) <= 0)
        goto end;
    /* A peer on another curve (or a non-EC peer) fails here: a
     * parameter fault (the peer rides in the mechanism params),
     * not a native malfunction. */
    if (EVP_PKEY_derive_set_peer(pctx, peer) <= 0) {
        rc = HSK_OSSL4_ERR_BADPEER;
        goto end;
    }
    rc = hsk_ossl4_derive_out(pctx, HSK_OSSL4_ERR_NATIVE, out);

end:
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(priv);
    return rc;
}

/* --- XDH agreement (X25519/X448, RFC 7748) ---------------------- */

long hsk_ossl4_xdh_derive(OSSL_LIB_CTX *ctx, const char *propq,
                          const unsigned char *priv_der, size_t priv_len,
                          const unsigned char *peer_raw, size_t peer_len,
                          unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *priv = NULL;
    EVP_PKEY *peer = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    size_t keylen = 0;
    const char *keytype = NULL;
    int base_id;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL)
        return HSK_OSSL4_ERR_BADPARAM;

    priv = hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len);
    if (priv == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    /* Montgomery only: the peer width gates on the base type, and
     * a non-Montgomery base here is a caller key fault (the
     * Haskell gate routes Weierstrass bases to ECDH instead). */
    base_id = EVP_PKEY_get_base_id(priv);
    if (base_id == EVP_PKEY_X25519) {
        keytype = "X25519";
        keylen = 32;
    } else if (base_id == EVP_PKEY_X448) {
        keytype = "X448";
        keylen = 56;
    } else {
        EVP_PKEY_free(priv);
        return HSK_OSSL4_ERR_BADKEY;
    }
    /* The peer is the bare u-coordinate at exactly the curve
     * width; it rides in the mechanism parameters, so a
     * width fault is a parameter fault (BADPEER). */
    if (peer_raw == NULL || peer_len != keylen) {
        EVP_PKEY_free(priv);
        return HSK_OSSL4_ERR_BADPEER;
    }
    peer = EVP_PKEY_new_raw_public_key_ex(ctx, keytype, propq,
                                          peer_raw, peer_len);
    if (peer == NULL) {
        EVP_PKEY_free(priv);
        return HSK_OSSL4_ERR_BADPEER;
    }
    pctx = EVP_PKEY_CTX_new_from_pkey(ctx, priv, propq);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_derive_init(pctx) <= 0)
        goto end;
    if (EVP_PKEY_derive_set_peer(pctx, peer) <= 0) {
        rc = HSK_OSSL4_ERR_BADPEER;
        goto end;
    }
    /* A low-order peer: the provider refuses zero-output derives. The
     * clamped scalar is always valid, so on width-exact inputs no other
     * failure mode exists - every derive failure attributes the peer. */
    rc = hsk_ossl4_derive_out(pctx, HSK_OSSL4_ERR_BADPEER, out);

end:
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(priv);
    return rc;
}

/* --- Public key from private (CKA_PUBLIC_KEY_INFO of any private key,
 * CKM_PUB_KEY_FROM_PRIV_KEY) --- */

long hsk_ossl4_pub_from_priv(OSSL_LIB_CTX *ctx, const char *propq,
                             const unsigned char *priv_der, size_t priv_len,
                             unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *priv = NULL;
    unsigned char *spki = NULL;
    int spkilen = 0;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL)
        return HSK_OSSL4_ERR_BADPARAM;

    priv = hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len);
    if (priv == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    spkilen = i2d_PUBKEY(priv, &spki);
    EVP_PKEY_free(priv);
    if (spkilen <= 0 || spki == NULL) {
        OPENSSL_free(spki);
        return HSK_OSSL4_ERR_NATIVE;
    }
    *out = spki;
    rc = (long)spkilen;
    return rc;
}

/* --- Key check and re-encoding (object import) ------------------ */

long hsk_ossl4_check_key(OSSL_LIB_CTX *ctx, const char *propq, int is_private,
                         const unsigned char *der, size_t derlen,
                         unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    unsigned char *enc = NULL;
    int enclen = 0;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL)
        return HSK_OSSL4_ERR_BADPARAM;
    pkey = is_private ? hsk_ossl4_load_priv(ctx, propq, der, derlen)
                      : hsk_ossl4_load_pub(ctx, propq, der, derlen);
    if (pkey == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    if (!is_private) {
        pctx = EVP_PKEY_CTX_new_from_pkey(ctx, pkey, propq);
        if (pctx == NULL)
            goto end;
        if (EVP_PKEY_public_check(pctx) <= 0) {
            rc = HSK_OSSL4_ERR_BADKEY;
            goto end;
        }
    }
    enclen = is_private ? i2d_PrivateKey(pkey, &enc) : i2d_PUBKEY(pkey, &enc);
    if (enclen <= 0 || enc == NULL)
        goto end;
    *out = enc;
    rc = (long)enclen;

end:
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(pkey);
    return rc;
}

/* --- Finite-field DH agreement -------------------------------- */

#define HSK_OSSL4_DH_PEER_MAX 4096

long hsk_ossl4_dh_derive(OSSL_LIB_CTX *ctx, const char *propq,
                         const unsigned char *priv_der, size_t priv_len,
                         const unsigned char *peer_val, size_t peer_len,
                         unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_PKEY *priv = NULL;
    EVP_PKEY *peer = NULL;
    EVP_PKEY_CTX *fromctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    BIGNUM *p = NULL, *g = NULL, *y = NULL, *pm1 = NULL, *q = NULL;
    OSSL_PARAM *fromparams = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL)
        return HSK_OSSL4_ERR_BADPARAM;
    if (peer_val == NULL || peer_len == 0 || peer_len > HSK_OSSL4_DH_PEER_MAX)
        return HSK_OSSL4_ERR_BADPEER;

    priv = hsk_ossl4_load_priv(ctx, propq, priv_der, priv_len);
    if (priv == NULL)
        return HSK_OSSL4_ERR_BADKEY;
    if (EVP_PKEY_get_bn_param(priv, OSSL_PKEY_PARAM_FFC_P, &p) <= 0 ||
        EVP_PKEY_get_bn_param(priv, OSSL_PKEY_PARAM_FFC_G, &g) <= 0) {
        /* Not a finite-field DH base (EC/RSA/DSA DER, or DH
         * without exportable domain parameters). */
        rc = HSK_OSSL4_ERR_BADKEY;
        goto end;
    }
    /* The optional X9.42 subgroup order rides along when present so
     * a q-carrying base still matches its rebuilt peer; absence is
     * normal for PKCS#3 bases, never an error. */
    (void)EVP_PKEY_get_bn_param(priv, OSSL_PKEY_PARAM_FFC_Q, &q);
    y = BN_bin2bn(peer_val, (int)peer_len, NULL);
    pm1 = BN_dup(p);
    if (y == NULL || pm1 == NULL || !BN_sub_word(pm1, 1)) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    /* Fail closed on the group: 1 < y < p - 1, before any
     * exponentiation. */
    if (BN_cmp(y, BN_value_one()) <= 0 || BN_cmp(y, pm1) >= 0) {
        rc = HSK_OSSL4_ERR_BADPEER;
        goto end;
    }
    fromparams = OPENSSL_malloc(5 * sizeof(*fromparams));
    if (fromparams == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    /* Rebuild the peer on the base's domain: the peer key type
     * follows the base (a DHX base needs a DHX peer - set_peer
     * refuses a cross-type pair as mismatching domain
     * parameters), and a named-group base needs a named-group
     * peer (the decoder canonicalizes RFC 3526 params to
     * ffdheNNNN, and set_peer compares group names). Only
     * genuinely explicit params travel as p/g/q BIGNUMs,
     * exported big-endian into one scratch buffer (BN limbs are
     * host-order, unusable directly). */
    {
        unsigned char *pbuf = NULL, *gbuf = NULL, *ybuf = NULL, *qbuf = NULL;
        char group[64];
        size_t grouplen = 0;
        const char *tname = EVP_PKEY_get0_type_name(priv);
        const char *dhname =
            (tname != NULL && strcmp(tname, "DHX") == 0) ? "DHX" : "DH";
        int have_group;
        int pn = BN_num_bytes(p), gn = BN_num_bytes(g), yn = BN_num_bytes(y);
        int qn = (q == NULL) ? 0 : BN_num_bytes(q);
        size_t total;
        memset(group, 0, sizeof(group));
        have_group =
            EVP_PKEY_get_utf8_string_param(priv, OSSL_PKEY_PARAM_GROUP_NAME,
                                           group, sizeof(group), &grouplen) > 0
            && grouplen > 0 && grouplen < sizeof(group);
        if (pn <= 0 || gn <= 0 || yn <= 0)
            goto end;
        if (have_group) {
            /* Named group plus the public value; the provider
             * supplies p/g/q from the group. Native byte order:
             * OSSL_PARAM BN import reads native-endian, so
             * big-endian bytes would store byte-reversed and
             * derive a wrong (but plausible) secret - the KAT
             * caught exactly that. */
            pbuf = OPENSSL_malloc((size_t)yn);
            if (pbuf == NULL) {
                rc = HSK_OSSL4_ERR_NOMEM;
                goto end;
            }
            total = (size_t)yn;
            HSK_SEAM_NOTE(HSK_OSSL4_SEAM_PACK, pbuf, total);
            ybuf = pbuf;
            if (HSK_BN2NATIVEPAD(y, ybuf, yn) <= 0) {
                OPENSSL_clear_free(pbuf, total);
                goto end;
            }
            fromparams[0] = OSSL_PARAM_construct_utf8_string(
                OSSL_PKEY_PARAM_GROUP_NAME, group, 0);
            fromparams[1] = OSSL_PARAM_construct_BN(
                OSSL_PKEY_PARAM_PUB_KEY, ybuf, (size_t)yn);
            fromparams[2] = OSSL_PARAM_construct_end();
        } else {
            total = (size_t)(pn + gn + yn + qn);
            pbuf = OPENSSL_malloc(total);
            if (pbuf == NULL) {
                rc = HSK_OSSL4_ERR_NOMEM;
                goto end;
            }
            HSK_SEAM_NOTE(HSK_OSSL4_SEAM_PACK, pbuf, total);
            gbuf = pbuf + pn;
            ybuf = gbuf + gn;
            qbuf = ybuf + yn;
            /* Native order (see above): BE bytes would store
             * byte-reversed. */
            if (HSK_BN2NATIVEPAD(p, pbuf, pn) <= 0 ||
                HSK_BN2NATIVEPAD(g, gbuf, gn) <= 0 ||
                HSK_BN2NATIVEPAD(y, ybuf, yn) <= 0) {
                OPENSSL_clear_free(pbuf, total);
                goto end;
            }
            fromparams[0] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_FFC_P, pbuf, (size_t)pn);
            fromparams[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_FFC_G, gbuf, (size_t)gn);
            fromparams[2] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PUB_KEY, ybuf, (size_t)yn);
            if (qn > 0) {
                if (HSK_BN2NATIVEPAD(q, qbuf, qn) <= 0) {
                    OPENSSL_clear_free(pbuf, total);
                    goto end;
                }
                fromparams[3] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_FFC_Q, qbuf, (size_t)qn);
                fromparams[4] = OSSL_PARAM_construct_end();
            } else {
                fromparams[3] = OSSL_PARAM_construct_end();
            }
        }
        fromctx = EVP_PKEY_CTX_new_from_name(ctx, dhname, propq);
        if (fromctx == NULL) {
            OPENSSL_clear_free(pbuf, total);
            goto end;
        }
        if (EVP_PKEY_fromdata_init(fromctx) <= 0 ||
            EVP_PKEY_fromdata(fromctx, &peer, EVP_PKEY_PUBLIC_KEY, fromparams) <= 0) {
            OPENSSL_clear_free(pbuf, total);
            /* Well-formed but provider-rejected (e.g. small-subgroup
             * policy): still the peer's fault. */
            ERR_clear_error();
            rc = HSK_OSSL4_ERR_BADPEER;
            goto end;
        }
        OPENSSL_clear_free(pbuf, total);
    }
    OPENSSL_free(fromparams);
    fromparams = NULL;
    pctx = EVP_PKEY_CTX_new_from_pkey(ctx, priv, propq);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_derive_init(pctx) <= 0)
        goto end;
    /* Full-width output: without DH padding the provider strips
     * leading zero bytes, while the entry contract is the prime
     * byte width (PKCS #3). */
    if (EVP_PKEY_CTX_set_dh_pad(pctx, 1) <= 0)
        goto end;
    if (EVP_PKEY_derive_set_peer(pctx, peer) <= 0) {
        rc = HSK_OSSL4_ERR_BADPEER;
        goto end;
    }
    rc = hsk_ossl4_derive_out(pctx, HSK_OSSL4_ERR_NATIVE, out);

end:
    OPENSSL_free(fromparams);
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_CTX_free(fromctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(priv);
    BN_clear_free(p);
    BN_clear_free(g);
    BN_clear_free(y);
    BN_free(pm1);
    BN_free(q);
    return rc;
}

/* A DH keypair over the domain of params whose private value has
 * exactly bits bits. The provider's own generation reads a length
 * as an upper bound for the named groups, so x is drawn here. */
static int hsk_ossl4_dh_sized(OSSL_LIB_CTX *ctx, const char *propq,
                              const EVP_PKEY *params, int bits,
                              EVP_PKEY **pkey)
{
    BIGNUM *p = NULL, *g = NULL, *x = NULL, *y = NULL;
    BN_CTX *bn = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *built = NULL;
    EVP_PKEY_CTX *fctx = NULL;
    int rc = HSK_OSSL4_ERR_NATIVE;

    if (!EVP_PKEY_get_bn_param(params, OSSL_PKEY_PARAM_FFC_P, &p) ||
        !EVP_PKEY_get_bn_param(params, OSSL_PKEY_PARAM_FFC_G, &g))
        goto end;
    if (bits < 1 || bits >= BN_num_bits(p)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    bn = BN_CTX_new_ex(ctx);
    x = BN_secure_new();
    y = BN_new();
    bld = OSSL_PARAM_BLD_new();
    if (bn == NULL || x == NULL || y == NULL || bld == NULL ||
        !BN_priv_rand_ex(x, bits, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY, 0, bn))
        goto end;
    BN_set_flags(x, BN_FLG_CONSTTIME);
    if (!BN_mod_exp(y, g, x, p, bn) ||
        !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_P, p) ||
        !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_G, g) ||
        !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PUB_KEY, y) ||
        !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, x))
        goto end;
    built = OSSL_PARAM_BLD_to_param(bld);
    fctx = EVP_PKEY_CTX_new_from_name(ctx, "DH", propq);
    if (built == NULL || fctx == NULL ||
        EVP_PKEY_fromdata_init(fctx) <= 0 ||
        EVP_PKEY_fromdata(fctx, pkey, EVP_PKEY_KEYPAIR, built) <= 0)
        goto end;
    rc = HSK_OSSL4_OK;

end:
    EVP_PKEY_CTX_free(fctx);
    OSSL_PARAM_free(built);
    OSSL_PARAM_BLD_free(bld);
    BN_CTX_free(bn);
    BN_clear_free(x);
    BN_free(y);
    BN_free(p);
    BN_free(g);
    return rc;
}

int hsk_ossl4_dh_gen_keypair(OSSL_LIB_CTX *ctx, const char *propq,
                             const unsigned char *params_der,
                             size_t params_len, int priv_bits,
                             unsigned char **priv_der,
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
     * propq bound): PKCS#3 SEQ{p, g} under "DH", X9.42 SEQ{p, g,
     * q} under "DHX" (each decoder takes exactly its shape -
     * proven by probe). Undecodable params are BADKEY. */
    {
        const char *kinds[2] = { "DH", "DHX" };
        int i;
        for (i = 0; i < 2 && params == NULL; i++) {
            const unsigned char *p = params_der;
            size_t len = params_len;
            dctx = OSSL_DECODER_CTX_new_for_pkey(&params, "DER", NULL,
                                                kinds[i],
                                                OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS,
                                                ctx, propq);
            if (dctx == NULL)
                goto end;
            if (!OSSL_DECODER_from_data(dctx, &p, &len)) {
                EVP_PKEY_free(params);
                params = NULL;
            }
            OSSL_DECODER_CTX_free(dctx);
            dctx = NULL;
        }
    }
    if (params == NULL) {
        rc = HSK_OSSL4_ERR_BADKEY;
        goto end;
    }
    if (priv_bits != 0) {
        rc = hsk_ossl4_dh_sized(ctx, propq, params, priv_bits, &pkey);
        if (rc != HSK_OSSL4_OK)
            goto end;
        rc = HSK_OSSL4_ERR_NATIVE;
    } else {
        pctx = EVP_PKEY_CTX_new(params, NULL);
        if (pctx == NULL)
            goto end;
        if (EVP_PKEY_keygen_init(pctx) <= 0 ||
            EVP_PKEY_keygen(pctx, &pkey) <= 0)
            goto end;
    }
    rc = hsk_ossl4_emit_keypair(pkey, 1, priv_der, priv_len, pub_der,
                                pub_len);

end:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(params);
    OSSL_DECODER_CTX_free(dctx);
    return rc;
}
