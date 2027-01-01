/* The ossl4 shim: block, wrap, stream and AEAD ciphers. */

#include "ossl4_internal.h"

/* Run a whole unpadded input through an initialized cipher. */
static long hsk_ossl4_cipher_out(EVP_CIPHER_CTX *cctx, const unsigned char *in,
                                 size_t inlen, unsigned char **out)
{
    size_t alloc = inlen > 0 ? inlen : 1;
    unsigned char *buf = OPENSSL_malloc(alloc);
    int outl1 = 0, outl2 = 0;

    if (buf == NULL)
        return HSK_OSSL4_ERR_NOMEM;
    if ((inlen > 0 && !EVP_CipherUpdate(cctx, buf, &outl1, in, (int)inlen)) ||
        !EVP_CipherFinal_ex(cctx, buf + outl1, &outl2)) {
        OPENSSL_clear_free(buf, alloc);
        return HSK_OSSL4_ERR_NATIVE;
    }
    *out = buf;
    return (long)(outl1 + outl2);
}

/* --- AES-CBC without padding ----------------------------------------- */

long hsk_ossl4_cipher_cbc(OSSL_LIB_CTX *ctx, const char *ciphername,
                          const char *propq, int enc, const unsigned char *key,
                          size_t keylen, const unsigned char *iv, size_t ivlen,
                          const unsigned char *in, size_t inlen,
                          unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || ciphername == NULL || propq == NULL || out == NULL ||
        key == NULL || iv == NULL || (in == NULL && inlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    cipher = EVP_CIPHER_fetch(ctx, ciphername, propq);
    if (cipher == NULL)
        goto end;
    if (keylen != (size_t)EVP_CIPHER_get_key_length(cipher) ||
        ivlen != (size_t)EVP_CIPHER_get_iv_length(cipher)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    if (inlen % (size_t)EVP_CIPHER_get_block_size(cipher) != 0) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL)
        goto end;
    if (!EVP_CipherInit_ex2(cctx, cipher, key, iv, enc, NULL)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    EVP_CIPHER_CTX_set_padding(cctx, 0);
    rc = hsk_ossl4_cipher_out(cctx, in, inlen, out);

end:
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(cipher);
    return rc;
}

/* --- legacy-provider ciphers (variable key length + RC2 key bits) - */

long hsk_ossl4_cipher_legacy(OSSL_LIB_CTX *ctx, const char *ciphername,
                             const char *propq, int enc,
                             const unsigned char *key, size_t keylen, int keybits,
                             const unsigned char *iv, size_t ivlen,
                             const unsigned char *in, size_t inlen,
                             unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || ciphername == NULL || propq == NULL || out == NULL ||
        key == NULL || iv == NULL || (in == NULL && inlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    if (keybits < 0 || keybits > 1024)
        return HSK_OSSL4_ERR_BADPARAM;

    cipher = EVP_CIPHER_fetch(ctx, ciphername, propq);
    if (cipher == NULL)
        goto end;
    if (ivlen != (size_t)EVP_CIPHER_get_iv_length(cipher)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    if (inlen % (size_t)EVP_CIPHER_get_block_size(cipher) != 0) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL)
        goto end;
    if (keylen == (size_t)EVP_CIPHER_get_key_length(cipher) && keybits == 0) {
        /* Default length, no key-bits control: the single-step
         * init, identical to cipher_cbc (fixed-length rows keep
         * byte-identical behavior). */
        if (!EVP_CipherInit_ex2(cctx, cipher, key, iv, enc, NULL)) {
            rc = HSK_OSSL4_ERR_BADPARAM;
            goto end;
        }
    } else {
        /* Off-default length and/or RC2 key bits: cipher-only
         * init, then the key length, then the effective-bits
         * control, then the key (EVP ordering: both controls
         * precede the key schedule). */
        if (!EVP_CipherInit_ex2(cctx, cipher, NULL, NULL, enc, NULL)) {
            rc = HSK_OSSL4_ERR_BADPARAM;
            goto end;
        }
        if (keylen != (size_t)EVP_CIPHER_get_key_length(cipher) &&
            !EVP_CIPHER_CTX_set_key_length(cctx, (int)keylen)) {
            rc = HSK_OSSL4_ERR_BADPARAM;
            goto end;
        }
        if (keybits > 0 &&
            !EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_SET_RC2_KEY_BITS, keybits, NULL))
            goto end;
        if (!EVP_CipherInit_ex2(cctx, NULL, key, iv, enc, NULL)) {
            rc = HSK_OSSL4_ERR_BADPARAM;
            goto end;
        }
    }
    EVP_CIPHER_CTX_set_padding(cctx, 0);
    rc = hsk_ossl4_cipher_out(cctx, in, inlen, out);

end:
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(cipher);
    return rc;
}

/* --- AES key wrap (RFC 3394 KW / RFC 5649 KWP) ------------------------ */

long hsk_ossl4_cipher_wrap(OSSL_LIB_CTX *ctx, const char *ciphername,
                           const char *propq, int enc, int kwp,
                           const unsigned char *key, size_t keylen,
                           const unsigned char *iv, size_t ivlen,
                           const unsigned char *in, size_t inlen,
                           unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char *buf = NULL;
    size_t cap = 0;
    int outl1 = 0, outl2 = 0;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || ciphername == NULL || propq == NULL || out == NULL ||
        key == NULL || (in == NULL && inlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    /* Alternate initial value: empty selects the fixed AIV; KW
     * takes 8 bytes, KWP 4 (spec geometry; probe record:
     * AES-128-WRAP + 8-byte IV and AES-128-WRAP-PAD + 4-byte IV
     * round-trip on the pinned provider). */
    if (kwp) {
        if (ivlen != 0 && ivlen != 4)
            return HSK_OSSL4_ERR_BADPARAM;
    } else {
        if (ivlen != 0 && ivlen != 8)
            return HSK_OSSL4_ERR_BADPARAM;
    }
    if (ivlen > 0 && iv == NULL)
        return HSK_OSSL4_ERR_BADPARAM;

    cipher = EVP_CIPHER_fetch(ctx, ciphername, propq);
    if (cipher == NULL)
        goto end;
    if (keylen != (size_t)EVP_CIPHER_get_key_length(cipher)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    if (kwp) {
        if (inlen == 0) {
            rc = HSK_OSSL4_ERR_BADPARAM;
            goto end;
        }
    } else {
        if (inlen < 16 || inlen % 8 != 0) {
            rc = HSK_OSSL4_ERR_BADPARAM;
            goto end;
        }
    }
    cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL)
        goto end;
    /* Direction-specific init (probe record: NULL IV works; wraps
     * use the fixed AIV unless the caller passes the alternate
     * value). Padding disabled: KW/KWP frame the input
     * themselves. */
    if (enc) {
        if (!EVP_EncryptInit_ex(cctx, cipher, NULL, key,
                                ivlen == 0 ? NULL : iv)) {
            rc = HSK_OSSL4_ERR_BADPARAM;
            goto end;
        }
    } else {
        if (!EVP_DecryptInit_ex(cctx, cipher, NULL, key,
                                ivlen == 0 ? NULL : iv)) {
            rc = HSK_OSSL4_ERR_BADPARAM;
            goto end;
        }
    }
    EVP_CIPHER_CTX_set_padding(cctx, 0);
    /* KW emits inlen + 8; KWP emits ceil8(inlen) + 8 (<= inlen + 15). */
    cap = inlen + 16;
    buf = OPENSSL_malloc(cap);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    if (enc) {
        if (!EVP_EncryptUpdate(cctx, buf, &outl1, in, (int)inlen))
            goto end;
        if (!EVP_EncryptFinal_ex(cctx, buf + outl1, &outl2))
            goto end;
    } else {
        /* Integrity failures surface at Update for wraps (probe
         * record); either way a decrypt-side EVP failure is an
         * authentication failure, never wrong plaintext. */
        if (!EVP_DecryptUpdate(cctx, buf, &outl1, in, (int)inlen)) {
            rc = HSK_OSSL4_ERR_AUTHFAIL;
            goto end;
        }
        if (!EVP_DecryptFinal_ex(cctx, buf + outl1, &outl2)) {
            rc = HSK_OSSL4_ERR_AUTHFAIL;
            goto end;
        }
    }
    *out = buf;
    rc = (long)(outl1 + outl2);

end:
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(cipher);
    if (rc < 0 && buf != NULL)
        OPENSSL_clear_free(buf, cap);
    return rc;
}

/* --- AES-XTS (IEEE 1619 disk mode) ------------------------------------ */

long hsk_ossl4_cipher_xts(OSSL_LIB_CTX *ctx, const char *ciphername,
                          const char *propq, int enc,
                          const unsigned char *key, size_t keylen,
                          const unsigned char *tweak, size_t tweaklen,
                          const unsigned char *in, size_t inlen,
                          unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char *buf = NULL;
    size_t cap = 0;
    int outl1 = 0, outl2 = 0;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || ciphername == NULL || propq == NULL || out == NULL ||
        key == NULL || tweak == NULL || (in == NULL && inlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    cipher = EVP_CIPHER_fetch(ctx, ciphername, propq);
    if (cipher == NULL)
        goto end;
    if (keylen != (size_t)EVP_CIPHER_get_key_length(cipher)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    if (tweaklen != (size_t)EVP_CIPHER_get_iv_length(cipher)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    /* XTS floor (provider-proven): >= 16 bytes, any length above. */
    if (inlen < 16) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL)
        goto end;
    /* Init failure is the provider's weak-key refusal (equal data
     * and tweak halves): a bad key, never a bad parameter. */
    if (enc) {
        if (!EVP_EncryptInit_ex(cctx, cipher, NULL, key, tweak)) {
            rc = HSK_OSSL4_ERR_BADKEY;
            goto end;
        }
    } else {
        if (!EVP_DecryptInit_ex(cctx, cipher, NULL, key, tweak)) {
            rc = HSK_OSSL4_ERR_BADKEY;
            goto end;
        }
    }
    EVP_CIPHER_CTX_set_padding(cctx, 0);
    /* XTS is length-preserving (block size 1); margin for safety. */
    cap = inlen + 16;
    buf = OPENSSL_malloc(cap);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    if (enc) {
        if (!EVP_EncryptUpdate(cctx, buf, &outl1, in, (int)inlen))
            goto end;
        if (!EVP_EncryptFinal_ex(cctx, buf + outl1, &outl2))
            goto end;
    } else {
        if (!EVP_DecryptUpdate(cctx, buf, &outl1, in, (int)inlen))
            goto end;
        if (!EVP_DecryptFinal_ex(cctx, buf + outl1, &outl2))
            goto end;
    }
    *out = buf;
    rc = (long)(outl1 + outl2);

end:
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(cipher);
    if (rc < 0 && buf != NULL)
        OPENSSL_clear_free(buf, cap);
    return rc;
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

/* The data part of an AEAD operation, after key, nonce and (CCM) lengths
 * are set. buf holds inlen bytes, plus taglen when sealing. */
static long hsk_ossl4_aead_seal(EVP_CIPHER_CTX *cctx, const unsigned char *aad,
                                size_t aadlen, const unsigned char *in,
                                size_t inlen, size_t taglen,
                                unsigned char *buf)
{
    int outl1 = 0, outl2 = 0;

    /* AAD Update reports aadlen through its outl argument; keep it in a
       throwaway so an empty message cannot inherit aadlen as ct length. */
    if (aadlen > 0) {
        int aadl = 0;
        if (!EVP_EncryptUpdate(cctx, NULL, &aadl, aad, (int)aadlen))
            return HSK_OSSL4_ERR_NATIVE;
    }
    if (inlen > 0 &&
        !EVP_EncryptUpdate(cctx, buf, &outl1, in, (int)inlen))
        return HSK_OSSL4_ERR_NATIVE;
    if (!EVP_EncryptFinal_ex(cctx, buf + outl1, &outl2))
        return HSK_OSSL4_ERR_NATIVE;
    /* Bound the provider's emitted length before the tag append: buf
     * holds inlen + taglen, so over-emit is a provider fault. The GCM
     * and CCM tag controls are the same number. */
    if ((long)outl1 + (long)outl2 > (long)inlen)
        return HSK_OSSL4_ERR_NATIVE;
    if (!EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_GET_TAG, (int)taglen,
                             buf + outl1 + outl2))
        return HSK_OSSL4_ERR_NATIVE;
    return (long)(outl1 + outl2 + taglen);
}

static long hsk_ossl4_aead_open(EVP_CIPHER_CTX *cctx, const unsigned char *aad,
                                size_t aadlen, const unsigned char *in,
                                size_t inlen, unsigned char *buf)
{
    int outl1 = 0, outl2 = 0;

    /* AAD Update reports aadlen through its outl argument; keep it in a
       throwaway so an empty message cannot inherit aadlen as pt length. */
    if (aadlen > 0) {
        int aadl = 0;
        if (!EVP_DecryptUpdate(cctx, NULL, &aadl, aad, (int)aadlen))
            return HSK_OSSL4_ERR_AUTHFAIL;
    }
    if (inlen > 0 &&
        !EVP_DecryptUpdate(cctx, buf, &outl1, in, (int)inlen))
        return HSK_OSSL4_ERR_AUTHFAIL;
    if (!EVP_DecryptFinal_ex(cctx, buf + outl1, &outl2))
        return HSK_OSSL4_ERR_AUTHFAIL;
    /* Bound the provider's emitted length: buf holds inlen bytes, so
     * over-emit is a provider fault (not an auth verdict). */
    if ((long)outl1 + (long)outl2 > (long)inlen)
        return HSK_OSSL4_ERR_NATIVE;
    return (long)(outl1 + outl2);
}

/* --- AEAD (AES-GCM) --------------------------------------------------- */

long hsk_ossl4_aead_encrypt(OSSL_LIB_CTX *ctx, const char *ciphername,
                            const char *propq, const unsigned char *key,
                            size_t keylen, const unsigned char *iv,
                            size_t ivlen, const unsigned char *aad,
                            size_t aadlen, const unsigned char *in,
                            size_t inlen, size_t taglen,
                            unsigned char **out)
{
    ERR_clear_error();
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char *buf = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || ciphername == NULL || propq == NULL || out == NULL ||
        key == NULL || iv == NULL || ivlen < 1 || ivlen > 128 ||
        taglen < 1 || taglen > 16 || inlen > INT_MAX || aadlen > INT_MAX ||
        (in == NULL && inlen > 0) || (aad == NULL && aadlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    cipher = EVP_CIPHER_fetch(ctx, ciphername, propq);
    if (cipher == NULL)
        goto end;
    if (keylen != (size_t)EVP_CIPHER_get_key_length(cipher) ||
        (EVP_CIPHER_get_mode(cipher) != EVP_CIPH_GCM_MODE &&
         EVP_CIPHER_get_nid(cipher) != NID_chacha20_poly1305)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL)
        goto end;
    if (!EVP_EncryptInit_ex(cctx, cipher, NULL, NULL, NULL) ||
        !EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_SET_IVLEN, (int)ivlen, NULL) ||
        !EVP_EncryptInit_ex(cctx, NULL, NULL, key, iv)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    buf = OPENSSL_malloc(inlen + taglen > 0 ? inlen + taglen : 1);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    rc = hsk_ossl4_aead_seal(cctx, aad, aadlen, in, inlen, taglen, buf);
    if (rc >= 0)
        *out = buf;

end:
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(cipher);
    if (rc < 0 && buf != NULL)
        OPENSSL_clear_free(buf, inlen + taglen > 0 ? inlen + taglen : 1);
    return rc;
}

long hsk_ossl4_aead_decrypt(OSSL_LIB_CTX *ctx, const char *ciphername,
                            const char *propq, const unsigned char *key,
                            size_t keylen, const unsigned char *iv,
                            size_t ivlen, const unsigned char *aad,
                            size_t aadlen, const unsigned char *in,
                            size_t inlen, const unsigned char *tag,
                            size_t taglen, unsigned char **out)
{
    ERR_clear_error();
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char *buf = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || ciphername == NULL || propq == NULL || out == NULL ||
        key == NULL || iv == NULL || ivlen < 1 || ivlen > 128 ||
        tag == NULL || taglen < 1 || taglen > 16 ||
        inlen > INT_MAX || aadlen > INT_MAX ||
        (in == NULL && inlen > 0) || (aad == NULL && aadlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    cipher = EVP_CIPHER_fetch(ctx, ciphername, propq);
    if (cipher == NULL)
        goto end;
    if (keylen != (size_t)EVP_CIPHER_get_key_length(cipher) ||
        (EVP_CIPHER_get_mode(cipher) != EVP_CIPH_GCM_MODE &&
         EVP_CIPHER_get_nid(cipher) != NID_chacha20_poly1305)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL)
        goto end;
    if (!EVP_DecryptInit_ex(cctx, cipher, NULL, NULL, NULL) ||
        !EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_SET_IVLEN, (int)ivlen, NULL) ||
        !EVP_DecryptInit_ex(cctx, NULL, NULL, key, iv)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    if (!EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_SET_TAG, (int)taglen,
                             (void *)tag)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    buf = OPENSSL_malloc(inlen > 0 ? inlen : 1);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    rc = hsk_ossl4_aead_open(cctx, aad, aadlen, in, inlen, buf);
    if (rc >= 0)
        *out = buf;

end:
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(cipher);
    if (rc < 0 && buf != NULL)
        OPENSSL_clear_free(buf, inlen > 0 ? inlen : 1);
    return rc;
}

/* --- AEAD (AES-CCM) --------------------------------------------------- */
/* Same contract as the GCM shims, plus the CCM call-order rules: the
 * tag length and nonce length are fixed before key/iv init, and the
 * total plaintext length is preset with a NULL-data Update before
 * any AAD or data. Nonce 7..13 bytes, tag even 4..16 (SP 800-38C);
 * anything else is BADPARAM, never a native failure. */

long hsk_ossl4_aead_ccm_encrypt(OSSL_LIB_CTX *ctx, const char *ciphername,
                            const char *propq, const unsigned char *key,
                            size_t keylen, const unsigned char *iv,
                            size_t ivlen, const unsigned char *aad,
                            size_t aadlen, const unsigned char *in,
                            size_t inlen, size_t taglen,
                            unsigned char **out)
{
    ERR_clear_error();
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char *buf = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || ciphername == NULL || propq == NULL || out == NULL ||
        key == NULL || iv == NULL || ivlen < 7 || ivlen > 13 ||
        taglen < 4 || taglen > 16 || (taglen % 2 != 0) ||
        inlen > INT_MAX || aadlen > INT_MAX ||
        (in == NULL && inlen > 0) || (aad == NULL && aadlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    cipher = EVP_CIPHER_fetch(ctx, ciphername, propq);
    if (cipher == NULL)
        goto end;
    if (keylen != (size_t)EVP_CIPHER_get_key_length(cipher) ||
        EVP_CIPHER_get_mode(cipher) != EVP_CIPH_CCM_MODE) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL)
        goto end;
    if (!EVP_EncryptInit_ex(cctx, cipher, NULL, NULL, NULL) ||
        !EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_CCM_SET_IVLEN, (int)ivlen, NULL) ||
        !EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_CCM_SET_TAG, (int)taglen, NULL) ||
        !EVP_EncryptInit_ex(cctx, NULL, NULL, key, iv)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    buf = OPENSSL_malloc(inlen + taglen > 0 ? inlen + taglen : 1);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    /* CCM requires the total plaintext length before any AAD or data. */
    {
        int tmplen = 0;
        if (!EVP_EncryptUpdate(cctx, NULL, &tmplen, NULL, (int)inlen))
            goto end;
    }
    rc = hsk_ossl4_aead_seal(cctx, aad, aadlen, in, inlen, taglen, buf);
    if (rc >= 0)
        *out = buf;

end:
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(cipher);
    if (rc < 0 && buf != NULL)
        OPENSSL_clear_free(buf, inlen + taglen > 0 ? inlen + taglen : 1);
    return rc;
}

long hsk_ossl4_aead_ccm_decrypt(OSSL_LIB_CTX *ctx, const char *ciphername,
                            const char *propq, const unsigned char *key,
                            size_t keylen, const unsigned char *iv,
                            size_t ivlen, const unsigned char *aad,
                            size_t aadlen, const unsigned char *in,
                            size_t inlen, const unsigned char *tag,
                            size_t taglen, unsigned char **out)
{
    ERR_clear_error();
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char *buf = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || ciphername == NULL || propq == NULL || out == NULL ||
        key == NULL || iv == NULL || ivlen < 7 || ivlen > 13 ||
        tag == NULL || taglen < 4 || taglen > 16 || (taglen % 2 != 0) ||
        inlen > INT_MAX || aadlen > INT_MAX ||
        (in == NULL && inlen > 0) || (aad == NULL && aadlen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    cipher = EVP_CIPHER_fetch(ctx, ciphername, propq);
    if (cipher == NULL)
        goto end;
    if (keylen != (size_t)EVP_CIPHER_get_key_length(cipher) ||
        EVP_CIPHER_get_mode(cipher) != EVP_CIPH_CCM_MODE) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL)
        goto end;
    if (!EVP_DecryptInit_ex(cctx, cipher, NULL, NULL, NULL) ||
        !EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_CCM_SET_IVLEN, (int)ivlen, NULL) ||
        !EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_CCM_SET_TAG, (int)taglen,
                             (void *)tag) ||
        !EVP_DecryptInit_ex(cctx, NULL, NULL, key, iv)) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto end;
    }
    buf = OPENSSL_malloc(inlen > 0 ? inlen : 1);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    /* CCM requires the total ciphertext length before any AAD or data. */
    {
        int tmplen = 0;
        if (!EVP_DecryptUpdate(cctx, NULL, &tmplen, NULL, (int)inlen)) {
            rc = HSK_OSSL4_ERR_AUTHFAIL;
            goto end;
        }
    }
    rc = hsk_ossl4_aead_open(cctx, aad, aadlen, in, inlen, buf);
    if (rc >= 0)
        *out = buf;

end:
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(cipher);
    if (rc < 0 && buf != NULL)
        OPENSSL_clear_free(buf, inlen > 0 ? inlen : 1);
    return rc;
}
