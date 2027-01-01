/* The ossl4 shim: block, wrap, stream and AEAD ciphers. */

#include "ossl4_internal.h"

/* --- whole messages without padding ------------------------------------- */

/* What one of these ciphers needs besides key, IV and data. */
typedef struct {
    int any_keylen; /* the cipher takes keys of other lengths than its own */
    int keybits;    /* effective key bits of RC2; 0: by the key */
    int is_wrap;    /* a key wrap: its caller checks the lengths */
    int bad_init;   /* the error when key and IV are refused */
    int bad_data;   /* the error when the data is refused */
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
    return EVP_CipherInit_ex2(cctx, cipher, key, iv, enc, NULL)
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
        key == NULL || (iv == NULL && (ivlen > 0 || !use->is_wrap)) ||
        (in == NULL && inlen > 0) || inlen > INT_MAX)
        return HSK_OSSL4_ERR_BADPARAM;
    cipher = EVP_CIPHER_fetch(ctx, name, propq);
    cctx = EVP_CIPHER_CTX_new();
    if (cipher == NULL || cctx == NULL)
        goto end;
    if (!use->is_wrap &&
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
    cipher_use use = { 0, 0, 0, HSK_OSSL4_ERR_BADPARAM, HSK_OSSL4_ERR_NATIVE };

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
                       HSK_OSSL4_ERR_NATIVE };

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
                       enc ? HSK_OSSL4_ERR_NATIVE : HSK_OSSL4_ERR_AUTHFAIL };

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
    cipher_use use = { 0, 0, 0, HSK_OSSL4_ERR_BADKEY, HSK_OSSL4_ERR_NATIVE };

    if (inlen < 16)
        return HSK_OSSL4_ERR_BADPARAM;
    return cipher_run(ctx, ciphername, propq, enc, key, keylen, tweak,
                      tweaklen, in, inlen, out, &use);
}

/* --- AES-CTS (CBC-CS1) ------------------------------------------------ */

/* Fixed 16-byte XOR over stack block buffers. */
static void
hsk_cts_xor(unsigned char dst[16], const unsigned char a[16],
            const unsigned char b[16])
{
    size_t i;
    for (i = 0; i < 16; i++)
        dst[i] = (unsigned char)(a[i] ^ b[i]);
}

/* One ECB block through an Update-only context (padding disabled at
 * init; each 16-byte Update emits exactly one block). Returns 1 on
 * success, 0 on failure. */
static int
hsk_cts_block(EVP_CIPHER_CTX *cctx, unsigned char out[16],
              const unsigned char in[16])
{
    int outl = 0;
    if (!EVP_CipherUpdate(cctx, out, &outl, in, 16))
        return 0;
    return outl == 16;
}

long hsk_ossl4_cipher_cts(OSSL_LIB_CTX *ctx, const char *ecbname,
                          const char *propq, int enc, const unsigned char *key,
                          size_t keylen, const unsigned char *iv, size_t ivlen,
                          const unsigned char *in, size_t inlen,
                          unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_CIPHER *ecb = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char *buf = NULL;
    unsigned char chain[16], tmp[16], e1[16], pad[16];
    size_t nfull, rem, pairOff, tailLen, i;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || ecbname == NULL || propq == NULL || out == NULL ||
        key == NULL || iv == NULL || (in == NULL && inlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    ecb = EVP_CIPHER_fetch(ctx, ecbname, propq);
    if (ecb == NULL)
        goto end;
    /* The construction below is written for a 16-byte block; refuse
     * anything else rather than mis-framing. */
    if (EVP_CIPHER_get_block_size(ecb) != 16 ||
        EVP_CIPHER_get_mode(ecb) != EVP_CIPH_ECB_MODE ||
        keylen != (size_t)EVP_CIPHER_get_key_length(ecb) || ivlen != 16) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    if (inlen < 16 || inlen > INT_MAX) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL)
        goto end;
    if (!EVP_CipherInit_ex2(cctx, ecb, key, NULL, enc ? 1 : 0, NULL)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    EVP_CIPHER_CTX_set_padding(cctx, 0);
    buf = OPENSSL_malloc(inlen);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }

    nfull = inlen / 16;
    rem = inlen % 16;
    if (nfull == 1 && rem == 0) {
        /* Single block: plain CBC. */
        if (enc) {
            hsk_cts_xor(tmp, in, iv);
            if (!hsk_cts_block(cctx, buf, tmp))
                goto end;
        } else {
            if (!hsk_cts_block(cctx, tmp, in))
                goto end;
            hsk_cts_xor(buf, tmp, iv);
        }
        rc = (long)inlen;
        goto end;
    }
    /* Steal pair: the last full block plus the tail (a partial tail
     * when rem > 0, else the final full block). Everything before the
     * pair chains as plain CBC. */
    pairOff = rem > 0 ? (nfull - 1) * 16 : (nfull - 2) * 16;
    tailLen = rem > 0 ? rem : 16;
    memcpy(chain, iv, 16);
    if (enc) {
        for (i = 0; i < pairOff; i += 16) {
            hsk_cts_xor(tmp, in + i, chain);
            if (!hsk_cts_block(cctx, buf + i, tmp))
                goto end;
            memcpy(chain, buf + i, 16);
        }
        hsk_cts_xor(tmp, in + pairOff, chain);
        if (!hsk_cts_block(cctx, e1, tmp))
            goto end;
        /* CS1 wire order: the stolen tail first, then the full pair
         * block (ACVP CBC-CS1 vectors pin this order). */
        memcpy(buf + pairOff, e1, tailLen);
        memset(pad, 0, 16);
        memcpy(pad, in + pairOff + 16, tailLen);
        hsk_cts_xor(tmp, pad, e1);
        if (!hsk_cts_block(cctx, buf + pairOff + tailLen, tmp))
            goto end;
    } else {
        for (i = 0; i < pairOff; i += 16) {
            if (!hsk_cts_block(cctx, tmp, in + i))
                goto end;
            hsk_cts_xor(buf + i, tmp, chain);
            memcpy(chain, in + i, 16);
        }
        /* Ciphertext wire order: stolen tail first, full pair block
         * second; the plaintext pair stays in place. */
        if (!hsk_cts_block(cctx, e1, in + pairOff + tailLen))
            goto end;
        /* P_tail = head(D(C_pair)) ^ C_tail: the decrypted head still
         * carries the stolen bytes. */
        for (i = 0; i < tailLen; i++)
            buf[pairOff + 16 + i] = (unsigned char)(e1[i] ^ in[pairOff + i]);
        /* Splice the transmitted tail over the decrypted head. */
        memcpy(tmp, e1, 16);
        memcpy(tmp, in + pairOff, tailLen);
        if (!hsk_cts_block(cctx, pad, tmp))
            goto end;
        hsk_cts_xor(buf + pairOff, pad, chain);
    }
    rc = (long)inlen;

end:
    OPENSSL_cleanse(chain, sizeof chain);
    OPENSSL_cleanse(tmp, sizeof tmp);
    OPENSSL_cleanse(e1, sizeof e1);
    OPENSSL_cleanse(pad, sizeof pad);
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(ecb);
    if (rc < 0) {
        if (buf != NULL)
            OPENSSL_clear_free(buf, inlen);
    } else {
        *out = buf;
    }
    return rc;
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
    unsigned char *buf = NULL;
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
    return ivlen >= 1 && ivlen <= 128 && taglen >= 1 && taglen <= 16;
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
