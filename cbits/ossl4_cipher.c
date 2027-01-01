/* The ossl4 shim: block, wrap, stream and AEAD ciphers. */

#include "ossl4_internal.h"

/* --- whole messages without padding ------------------------------------- */

/* What one of these ciphers needs besides key, IV and data. */
typedef struct {
    int any_keylen; /* the cipher takes keys of other lengths than its own */
    int keybits;    /* effective key bits of RC2; 0: by the key */
    int own_sizes;  /* its caller checks the lengths of IV and data */
    int bad_init;   /* the error when key and IV are refused */
    int bad_data;   /* the error when the data is refused */
    const OSSL_PARAM *params; /* settings of the cipher, or NULL */
} cipher_use;

static int cipher_init(EVP_CIPHER_CTX *cctx, EVP_CIPHER *cipher, int enc,
                       const unsigned char *key, size_t keylen,
                       const unsigned char *iv, const cipher_use *use)
{
    int usual = keylen == (size_t)EVP_CIPHER_get_key_length(cipher);

    if (!usual && !use->any_keylen)
        return HSK_OSSL4_ERR_BADPARAM;
    /* Length and key bits come before the key. */
    if (!usual || use->keybits > 0) {
        if (!EVP_CipherInit_ex2(cctx, cipher, NULL, NULL, enc, NULL) ||
            (!usual && !EVP_CIPHER_CTX_set_key_length(cctx, (int)keylen)))
            return HSK_OSSL4_ERR_BADPARAM;
        if (use->keybits > 0 &&
            !EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_SET_RC2_KEY_BITS, use->keybits,
                                 NULL))
            return HSK_OSSL4_ERR_NATIVE;
        cipher = NULL;
    }
    return EVP_CipherInit_ex2(cctx, cipher, key, iv, enc, use->params)
        ? HSK_OSSL4_OK : use->bad_init;
}

static long cipher_run(OSSL_LIB_CTX *ctx, const char *name, const char *propq,
                       int enc, const unsigned char *key, size_t keylen,
                       const unsigned char *iv, size_t ivlen,
                       const unsigned char *in, size_t inlen,
                       unsigned char **out, const cipher_use *use)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char *buf = NULL;
    size_t cap = inlen + 16; /* a key wrap adds up to 15 bytes */
    int outl1 = 0, outl2 = 0;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || name == NULL || propq == NULL || out == NULL ||
        key == NULL || (iv == NULL && (ivlen > 0 || !use->own_sizes)) ||
        (in == NULL && inlen > 0) || inlen > INT_MAX)
        return HSK_OSSL4_ERR_BADPARAM;
    cipher = EVP_CIPHER_fetch(ctx, name, propq);
    cctx = EVP_CIPHER_CTX_new();
    if (cipher == NULL || cctx == NULL)
        goto end;
    if (!use->own_sizes &&
        (ivlen != (size_t)EVP_CIPHER_get_iv_length(cipher) ||
         inlen % (size_t)EVP_CIPHER_get_block_size(cipher) != 0)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    rc = cipher_init(cctx, cipher, enc, key, keylen, ivlen > 0 ? iv : NULL,
                     use);
    if (rc != HSK_OSSL4_OK)
        goto end;
    EVP_CIPHER_CTX_set_padding(cctx, 0);
    buf = OPENSSL_malloc(cap);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    if ((inlen > 0 && !EVP_CipherUpdate(cctx, buf, &outl1, in, (int)inlen)) ||
        !EVP_CipherFinal_ex(cctx, buf + outl1, &outl2)) {
        OPENSSL_clear_free(buf, cap);
        rc = use->bad_data;
        goto end;
    }
    *out = buf;
    rc = (long)outl1 + outl2;

end:
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(cipher);
    return rc;
}

long hsk_ossl4_cipher_cbc(OSSL_LIB_CTX *ctx, const char *ciphername,
                          const char *propq, int enc, const unsigned char *key,
                          size_t keylen, const unsigned char *iv, size_t ivlen,
                          const unsigned char *in, size_t inlen,
                          unsigned char **out)
{
    cipher_use use = { 0, 0, 0, HSK_OSSL4_ERR_BADPARAM, HSK_OSSL4_ERR_NATIVE,
                       NULL };

    return cipher_run(ctx, ciphername, propq, enc, key, keylen, iv, ivlen, in,
                      inlen, out, &use);
}

/* The ciphers of the legacy provider: other key lengths, RC2 key bits. */
long hsk_ossl4_cipher_legacy(OSSL_LIB_CTX *ctx, const char *ciphername,
                             const char *propq, int enc,
                             const unsigned char *key, size_t keylen, int keybits,
                             const unsigned char *iv, size_t ivlen,
                             const unsigned char *in, size_t inlen,
                             unsigned char **out)
{
    cipher_use use = { 1, keybits, 0, HSK_OSSL4_ERR_BADPARAM,
                       HSK_OSSL4_ERR_NATIVE, NULL };

    if (keybits < 0 || keybits > 1024)
        return HSK_OSSL4_ERR_BADPARAM;
    return cipher_run(ctx, ciphername, propq, enc, key, keylen, iv, ivlen, in,
                      inlen, out, &use);
}

/* AES key wrap (RFC 3394 KW, RFC 5649 KWP). Without an IV the cipher uses
 * the fixed one; KW takes another of 8 bytes, KWP of 4. Unwrapping refuses
 * data that does not check out with HSK_OSSL4_ERR_AUTHFAIL. */
long hsk_ossl4_cipher_wrap(OSSL_LIB_CTX *ctx, const char *ciphername,
                           const char *propq, int enc, int kwp,
                           const unsigned char *key, size_t keylen,
                           const unsigned char *iv, size_t ivlen,
                           const unsigned char *in, size_t inlen,
                           unsigned char **out)
{
    cipher_use use = { 0, 0, 1, HSK_OSSL4_ERR_BADPARAM,
                       enc ? HSK_OSSL4_ERR_NATIVE : HSK_OSSL4_ERR_AUTHFAIL,
                       NULL };

    if ((ivlen != 0 && ivlen != (kwp ? 4 : 8)) ||
        (kwp ? inlen == 0 : inlen < 16 || inlen % 8 != 0))
        return HSK_OSSL4_ERR_BADPARAM;
    return cipher_run(ctx, ciphername, propq, enc, key, keylen, iv, ivlen, in,
                      inlen, out, &use);
}

/* AES-XTS takes 16 bytes or more. It refuses a key with two equal halves. */
long hsk_ossl4_cipher_xts(OSSL_LIB_CTX *ctx, const char *ciphername,
                          const char *propq, int enc,
                          const unsigned char *key, size_t keylen,
                          const unsigned char *tweak, size_t tweaklen,
                          const unsigned char *in, size_t inlen,
                          unsigned char **out)
{
    cipher_use use = { 0, 0, 0, HSK_OSSL4_ERR_BADKEY, HSK_OSSL4_ERR_NATIVE,
                       NULL };

    if (inlen < 16)
        return HSK_OSSL4_ERR_BADPARAM;
    return cipher_run(ctx, ciphername, propq, enc, key, keylen, tweak,
                      tweaklen, in, inlen, out, &use);
}

/* CBC with ciphertext stealing, the CS1 order of blocks: 16 bytes or more. */
long hsk_ossl4_cipher_cts(OSSL_LIB_CTX *ctx, const char *ciphername,
                          const char *propq, int enc, const unsigned char *key,
                          size_t keylen, const unsigned char *iv, size_t ivlen,
                          const unsigned char *in, size_t inlen,
                          unsigned char **out)
{
    OSSL_PARAM mode[] = {
        OSSL_PARAM_utf8_string(OSSL_CIPHER_PARAM_CTS_MODE, "CS1", 3),
        OSSL_PARAM_END
    };
    cipher_use use = { 0, 0, 1, HSK_OSSL4_ERR_BADPARAM, HSK_OSSL4_ERR_NATIVE,
                       mode };

    if (ivlen != 16 || inlen < 16)
        return HSK_OSSL4_ERR_BADPARAM;
    return cipher_run(ctx, ciphername, propq, enc, key, keylen, iv, ivlen, in,
                      inlen, out, &use);
}

/* --- AEAD (AES-GCM, ChaCha20-Poly1305, AES-CCM) ----------------------------- */

/* Set key, nonce and tag length, and the tag to check when decrypting. CCM
 * takes the tag before the key, and the data length before all data. */
static int aead_init(EVP_CIPHER_CTX *cctx, EVP_CIPHER *cipher, int enc,
                     int ccm, const unsigned char *key,
                     const unsigned char *iv, size_t ivlen,
                     const unsigned char *tag, size_t taglen)
{
    void *check = enc ? NULL : (void *)tag;

    return EVP_CipherInit_ex2(cctx, cipher, NULL, NULL, enc, NULL) &&
        EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_SET_IVLEN, (int)ivlen, NULL) &&
        (!ccm || EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_SET_TAG, (int)taglen,
                                     check)) &&
        EVP_CipherInit_ex2(cctx, NULL, key, iv, enc, NULL) &&
        (ccm || enc || EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_SET_TAG,
                                           (int)taglen, check));
}

/* --- GCM with a long IV ---
 * libcrypto takes an IV of at most 128 bytes, SP 800-38D any length. GCM
 * hashes an IV other than 96 bits into its first counter block,
 *   J0 = ((Y ^ last block) * H ^ length) * H,  Y over the blocks before,
 * so for each long IV there is one of 16 bytes with the same J0:
 *   short = Y ^ last block ^ (length ^ 128) * 1/H
 * and the cipher does the same work with that. */

typedef struct { uint64_t hi, lo; } gf128_t; /* the first bit is the top of hi */

static gf128_t gf128_load(const unsigned char *in, size_t len)
{
    unsigned char b[16] = {0};
    gf128_t x = {0, 0};
    int i;

    memcpy(b, in, len < 16 ? len : 16);
    for (i = 0; i < 8; i++) {
        x.hi = x.hi << 8 | b[i];
        x.lo = x.lo << 8 | b[8 + i];
    }
    return x;
}

static gf128_t gf128_add(gf128_t a, gf128_t b)
{
    a.hi ^= b.hi;
    a.lo ^= b.lo;
    return a;
}

static gf128_t gf128_mul(gf128_t a, gf128_t b)
{
    gf128_t z = {0, 0};
    int i;

    for (i = 0; i < 128; i++) {
        uint64_t take = 0 - ((i < 64 ? a.hi >> (63 - i) : a.lo >> (127 - i)) & 1);
        uint64_t carry = 0 - (b.lo & 1);

        z.hi ^= b.hi & take;
        z.lo ^= b.lo & take;
        b.lo = b.lo >> 1 | b.hi << 63;
        b.hi = b.hi >> 1 ^ (carry & UINT64_C(0xe1) << 56);
    }
    return z;
}

static int gcm_short_iv(OSSL_LIB_CTX *ctx, const char *propq,
                        const unsigned char *key, size_t keylen,
                        const unsigned char *iv, size_t ivlen,
                        unsigned char out[16])
{
    static const unsigned char zero[16];
    char name[16];
    unsigned char block[16];
    EVP_CIPHER *ecb;
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    gf128_t h, inverse = {UINT64_C(1) << 63, 0}, y = {0, 0}, lengths = {0, 0};
    int i, n = 0, ok;

    snprintf(name, sizeof name, "AES-%d-ECB", (int)keylen * 8);
    ecb = EVP_CIPHER_fetch(ctx, name, propq);
    ok = ecb != NULL && cctx != NULL &&
        EVP_EncryptInit_ex2(cctx, ecb, key, NULL, NULL) &&
        EVP_EncryptUpdate(cctx, block, &n, zero, 16) && n == 16;
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(ecb);
    if (!ok)
        return 0;
    h = gf128_load(block, 16);
    for (; ivlen > 16; iv += 16, ivlen -= 16, lengths.lo += 128)
        y = gf128_mul(gf128_add(y, gf128_load(iv, 16)), h);
    y = gf128_add(y, gf128_load(iv, ivlen));
    lengths.lo = (lengths.lo + ivlen * 8) ^ 128;
    /* 1/H is H to the power of 2^128 - 2. */
    for (i = 1; i < 128; i++) {
        h = gf128_mul(h, h);
        inverse = gf128_mul(inverse, h);
    }
    y = gf128_add(y, gf128_mul(lengths, inverse));
    for (i = 0; i < 8; i++) {
        out[i] = (unsigned char)(y.hi >> (56 - 8 * i));
        out[8 + i] = (unsigned char)(y.lo >> (56 - 8 * i));
    }
    OPENSSL_cleanse(block, sizeof block);
    OPENSSL_cleanse(&h, sizeof h);
    OPENSSL_cleanse(&inverse, sizeof inverse);
    return 1;
}

/* One whole message. Encrypting puts the tag behind the ciphertext;
 * decrypting checks tag and answers HSK_OSSL4_ERR_AUTHFAIL for a bad one. */
static long aead_run(OSSL_LIB_CTX *ctx, const char *name, const char *propq,
                     int enc, int ccm, const unsigned char *key, size_t keylen,
                     const unsigned char *iv, size_t ivlen,
                     const unsigned char *aad, size_t aadlen,
                     const unsigned char *in, size_t inlen,
                     const unsigned char *tag, size_t taglen,
                     unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char *buf = NULL, short_iv[16];
    size_t cap = inlen + taglen;
    int skipped = 0, outl1 = 0, outl2 = 0;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || name == NULL || propq == NULL || out == NULL ||
        key == NULL || iv == NULL || (!enc && tag == NULL) ||
        inlen > INT_MAX || aadlen > INT_MAX ||
        (in == NULL && inlen > 0) || (aad == NULL && aadlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    cipher = EVP_CIPHER_fetch(ctx, name, propq);
    cctx = EVP_CIPHER_CTX_new();
    if (cipher == NULL || cctx == NULL)
        goto end;
    if (ivlen > 128 && keylen == (size_t)EVP_CIPHER_get_key_length(cipher)) {
        if (!gcm_short_iv(ctx, propq, key, keylen, iv, ivlen, short_iv))
            goto end;
        iv = short_iv;
        ivlen = sizeof short_iv;
    }
    if (keylen != (size_t)EVP_CIPHER_get_key_length(cipher) ||
        (ccm ? EVP_CIPHER_get_mode(cipher) != EVP_CIPH_CCM_MODE
             : EVP_CIPHER_get_mode(cipher) != EVP_CIPH_GCM_MODE &&
               EVP_CIPHER_get_nid(cipher) != NID_chacha20_poly1305) ||
        !aead_init(cctx, cipher, enc, ccm, key, iv, ivlen, tag, taglen)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    buf = OPENSSL_malloc(cap);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    /* The length and the associated data report a size that is no output. */
    if ((ccm && !EVP_CipherUpdate(cctx, NULL, &skipped, NULL, (int)inlen)) ||
        (aadlen > 0 &&
         !EVP_CipherUpdate(cctx, NULL, &skipped, aad, (int)aadlen)) ||
        (inlen > 0 && !EVP_CipherUpdate(cctx, buf, &outl1, in, (int)inlen)) ||
        !EVP_CipherFinal_ex(cctx, buf + outl1, &outl2)) {
        if (!enc)
            rc = HSK_OSSL4_ERR_AUTHFAIL;
    } else if ((size_t)outl1 + (size_t)outl2 == inlen &&
               (!enc || EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_GET_TAG,
                                            (int)taglen, buf + inlen))) {
        rc = (long)(enc ? cap : inlen);
        *out = buf;
        buf = NULL;
    }

end:
    OPENSSL_clear_free(buf, cap);
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(cipher);
    return rc;
}

static int gcm_sizes(size_t ivlen, size_t taglen)
{
    return ivlen >= 1 && taglen >= 1 && taglen <= 16;
}

/* SP 800-38C */
static int ccm_sizes(size_t ivlen, size_t taglen)
{
    return ivlen >= 7 && ivlen <= 13 && taglen >= 4 && taglen <= 16 &&
        taglen % 2 == 0;
}

long hsk_ossl4_aead_encrypt(OSSL_LIB_CTX *ctx, const char *ciphername,
                            const char *propq, const unsigned char *key,
                            size_t keylen, const unsigned char *iv,
                            size_t ivlen, const unsigned char *aad,
                            size_t aadlen, const unsigned char *in,
                            size_t inlen, size_t taglen,
                            unsigned char **out)
{
    if (!gcm_sizes(ivlen, taglen))
        return HSK_OSSL4_ERR_BADPARAM;
    return aead_run(ctx, ciphername, propq, 1, 0, key, keylen, iv, ivlen, aad,
                    aadlen, in, inlen, NULL, taglen, out);
}

long hsk_ossl4_aead_decrypt(OSSL_LIB_CTX *ctx, const char *ciphername,
                            const char *propq, const unsigned char *key,
                            size_t keylen, const unsigned char *iv,
                            size_t ivlen, const unsigned char *aad,
                            size_t aadlen, const unsigned char *in,
                            size_t inlen, const unsigned char *tag,
                            size_t taglen, unsigned char **out)
{
    if (!gcm_sizes(ivlen, taglen))
        return HSK_OSSL4_ERR_BADPARAM;
    return aead_run(ctx, ciphername, propq, 0, 0, key, keylen, iv, ivlen, aad,
                    aadlen, in, inlen, tag, taglen, out);
}

long hsk_ossl4_aead_ccm_encrypt(OSSL_LIB_CTX *ctx, const char *ciphername,
                            const char *propq, const unsigned char *key,
                            size_t keylen, const unsigned char *iv,
                            size_t ivlen, const unsigned char *aad,
                            size_t aadlen, const unsigned char *in,
                            size_t inlen, size_t taglen,
                            unsigned char **out)
{
    if (!ccm_sizes(ivlen, taglen))
        return HSK_OSSL4_ERR_BADPARAM;
    return aead_run(ctx, ciphername, propq, 1, 1, key, keylen, iv, ivlen, aad,
                    aadlen, in, inlen, NULL, taglen, out);
}

long hsk_ossl4_aead_ccm_decrypt(OSSL_LIB_CTX *ctx, const char *ciphername,
                            const char *propq, const unsigned char *key,
                            size_t keylen, const unsigned char *iv,
                            size_t ivlen, const unsigned char *aad,
                            size_t aadlen, const unsigned char *in,
                            size_t inlen, const unsigned char *tag,
                            size_t taglen, unsigned char **out)
{
    if (!ccm_sizes(ivlen, taglen))
        return HSK_OSSL4_ERR_BADPARAM;
    return aead_run(ctx, ciphername, propq, 0, 1, key, keylen, iv, ivlen, aad,
                    aadlen, in, inlen, tag, taglen, out);
}
