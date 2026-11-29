/* R-11 pre-hash probe (committed; receipt spec/pqc-prehash-probe-receipt.json):
 * one-shot EVP sign/verify with an explicit message-encoding param,
 * mirroring the documented external-prehash path (EVP_SIGNATURE-ML-DSA(7) /
 * EVP_SIGNATURE-SLH-DSA(7)): caller forms the FIPS 204/205 pre-hash
 * encoding externally, provider signs/verifies it with internal
 * encoding disabled (message-encoding 0).
 *
 * Build (inside ossl410-dev:4.1.0, prefix /opt/openssl-4.1.0):
 *   cc -std=c11 -O2 -Wall -Wextra -o /work/probe /work/probe.c \
 *     -I/opt/openssl-4.1.0/include /opt/openssl-4.1.0/lib/libcrypto.a
 * See README.md in this directory for the full reproduction.
 *
 * Usage:
 *   probe sign   <alg> <priv-raw> <msg> <sig-out> <encoding> <det> [ctx-hex]
 *   probe verify <alg> <pub-raw>  <msg> <sig>     <encoding>       [ctx-hex]
 *
 * sign prints "SIGN-OK <len>" and writes the signature; verify prints
 * "VALID" (exit 0) or "INVALID" (exit 1). EVP failures print
 * "EVP-FAIL <queue>" and exit 2. <encoding>/<det> are 0/1 integers.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

static unsigned char *readfile(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb");
    unsigned char *buf = NULL;
    size_t cap = 0, len = 0, r;

    if (f == NULL) {
        fprintf(stderr, "EVP-FAIL cannot open %s\n", path);
        return NULL;
    }
    while (!feof(f)) {
        if (len == cap) {
            size_t ncap = cap ? cap * 2 : 4096;
            unsigned char *nbuf = realloc(buf, ncap);

            if (nbuf == NULL) {
                fclose(f);
                free(buf);
                return NULL;
            }
            buf = nbuf;
            cap = ncap;
        }
        r = fread(buf + len, 1, cap - len, f);
        len += r;
        if (ferror(f)) {
            fclose(f);
            free(buf);
            return NULL;
        }
    }
    fclose(f);
    *n = len;
    return buf;
}

static void evp_fail(const char *what)
{
    unsigned long e;
    int first = 1;

    fprintf(stderr, "EVP-FAIL %s:", what);
    while ((e = ERR_get_error()) != 0) {
        fprintf(stderr, "%s%s", first ? " " : " | ",
                ERR_reason_error_string(e));
        first = 0;
    }
    if (first)
        fprintf(stderr, " (empty queue)");
    fprintf(stderr, "\n");
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Caller buffer (256 max covers the 255-byte context bound). */
static int parse_hex(const char *hex, unsigned char *out, size_t *n)
{
    size_t i, len = strlen(hex);

    if (len % 2 != 0 || len / 2 > 256)
        return 0;
    for (i = 0; i < len / 2; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);

        if (hi < 0 || lo < 0)
            return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    *n = len / 2;
    return 1;
}

static EVP_PKEY *import_key(const char *alg, const unsigned char *raw,
                            size_t rawlen, int is_priv)
{
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_octet_string(
        is_priv ? OSSL_PKEY_PARAM_PRIV_KEY : OSSL_PKEY_PARAM_PUB_KEY,
        (void *)raw, rawlen);
    params[1] = OSSL_PARAM_construct_end();
    ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (ctx == NULL
        || EVP_PKEY_fromdata_init(ctx) <= 0
        || EVP_PKEY_fromdata(ctx, &pkey,
                             is_priv ? OSSL_KEYMGMT_SELECT_PRIVATE_KEY
                                     : OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                             params) <= 0) {
        evp_fail("import");
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int do_sign(const char *alg, const char *privf, const char *msgf,
                   const char *sigf, int encoding, int det,
                   const unsigned char *ctxstr, size_t ctxlen, int have_ctx)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *sctx = NULL;
    EVP_SIGNATURE *sigalg = NULL;
    unsigned char *priv = NULL, *msg = NULL, *sig = NULL;
    size_t privlen = 0, msglen = 0, siglen = 0;
    OSSL_PARAM params[4];
    int rc = 2;
    FILE *f;

    priv = readfile(privf, &privlen);
    msg = readfile(msgf, &msglen);
    if (priv == NULL || msg == NULL)
        goto end;
    pkey = import_key(alg, priv, privlen, 1);
    if (pkey == NULL)
        goto end;
    sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    sigalg = EVP_SIGNATURE_fetch(NULL, alg, NULL);
    if (sctx == NULL || sigalg == NULL) {
        evp_fail("sign ctx/fetch");
        goto end;
    }
    {
        OSSL_PARAM *p = params;

        *p++ = OSSL_PARAM_construct_int(
            OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &encoding);
        *p++ = OSSL_PARAM_construct_int(
            OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
        if (have_ctx)
            *p++ = OSSL_PARAM_construct_octet_string(
                OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                (void *)ctxstr, ctxlen);
        *p = OSSL_PARAM_construct_end();
    }
    if (EVP_PKEY_sign_message_init(sctx, sigalg, params) <= 0) {
        evp_fail("sign_message_init");
        goto end;
    }
    if (EVP_PKEY_sign(sctx, NULL, &siglen, msg, msglen) <= 0) {
        evp_fail("sign size");
        goto end;
    }
    sig = OPENSSL_malloc(siglen);
    if (sig == NULL)
        goto end;
    if (EVP_PKEY_sign(sctx, sig, &siglen, msg, msglen) <= 0) {
        evp_fail("sign");
        goto end;
    }
    f = fopen(sigf, "wb");
    if (f == NULL || fwrite(sig, 1, siglen, f) != siglen) {
        fprintf(stderr, "EVP-FAIL cannot write %s\n", sigf);
        if (f != NULL)
            fclose(f);
        goto end;
    }
    fclose(f);
    printf("SIGN-OK %zu\n", siglen);
    rc = 0;
end:
    OPENSSL_free(sig);
    free(priv);
    free(msg);
    EVP_SIGNATURE_free(sigalg);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_free(pkey);
    return rc;
}

static int do_verify(const char *alg, const char *pubf, const char *msgf,
                     const char *sigf, int encoding,
                     const unsigned char *ctxstr, size_t ctxlen, int have_ctx)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *vctx = NULL;
    EVP_SIGNATURE *sigalg = NULL;
    unsigned char *pub = NULL, *msg = NULL, *sig = NULL;
    size_t publen = 0, msglen = 0, siglen = 0;
    OSSL_PARAM params[3];
    int rc = 2, v;

    pub = readfile(pubf, &publen);
    msg = readfile(msgf, &msglen);
    sig = readfile(sigf, &siglen);
    if (pub == NULL || msg == NULL || sig == NULL)
        goto end;
    pkey = import_key(alg, pub, publen, 0);
    if (pkey == NULL)
        goto end;
    vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    sigalg = EVP_SIGNATURE_fetch(NULL, alg, NULL);
    if (vctx == NULL || sigalg == NULL) {
        evp_fail("verify ctx/fetch");
        goto end;
    }
    {
        OSSL_PARAM *p = params;

        *p++ = OSSL_PARAM_construct_int(
            OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &encoding);
        if (have_ctx)
            *p++ = OSSL_PARAM_construct_octet_string(
                OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                (void *)ctxstr, ctxlen);
        *p = OSSL_PARAM_construct_end();
    }
    if (EVP_PKEY_verify_message_init(vctx, sigalg, params) <= 0) {
        evp_fail("verify_message_init");
        goto end;
    }
    v = EVP_PKEY_verify(vctx, sig, siglen, msg, msglen);
    if (v < 0) {
        evp_fail("verify");
        goto end;
    }
    if (v == 1) {
        printf("VALID\n");
        rc = 0;
    } else {
        printf("INVALID\n");
        rc = 1;
    }
end:
    free(pub);
    free(msg);
    free(sig);
    EVP_SIGNATURE_free(sigalg);
    EVP_PKEY_CTX_free(vctx);
    EVP_PKEY_free(pkey);
    return rc;
}

int main(int argc, char **argv)
{
    unsigned char ctxstr[256];
    size_t ctxlen = 0;
    int have_ctx = 0;
    int encoding, rc;

    if (argc < 7) {
        fprintf(stderr, "usage: probe sign <alg> <priv> <msg> <sig-out> "
                "<enc> <det> [ctx-hex]\n"
                "       probe verify <alg> <pub> <msg> <sig> <enc> [ctx-hex]\n");
        return 2;
    }
    encoding = atoi(argv[6]);
    if (strcmp(argv[1], "sign") == 0) {
        int det;

        if (argc < 8)
            return 2;
        det = atoi(argv[7]);
        if (argc > 8) {
            if (!parse_hex(argv[8], ctxstr, &ctxlen))
                return 2;
            have_ctx = 1;
        }
        OSSL_PROVIDER_load(NULL, "default");
        rc = do_sign(argv[2], argv[3], argv[4], argv[5], encoding, det,
                     ctxstr, ctxlen, have_ctx);
    } else if (strcmp(argv[1], "verify") == 0) {
        if (argc > 7) {
            if (!parse_hex(argv[7], ctxstr, &ctxlen))
                return 2;
            have_ctx = 1;
        }
        OSSL_PROVIDER_load(NULL, "default");
        rc = do_verify(argv[2], argv[3], argv[4], argv[5], encoding,
                       ctxstr, ctxlen, have_ctx);
    } else {
        fprintf(stderr, "unknown op %s\n", argv[1]);
        return 2;
    }
    return rc;
}
