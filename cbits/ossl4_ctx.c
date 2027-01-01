/* The ossl4 shim: library context, environments, probe, random bytes,
 * digests and MACs, plus the key and output helpers the other files share. */

#include "ossl4_internal.h"

#define HSK_OSSL4_MAX_PROV 4

struct hsk_ossl4_md {
    EVP_MD_CTX *mctx;
    EVP_MD *md;
};

/* Incremental HMAC state. Ordinary HMAC runs EVP_MAC; the sized
 * rows (native nn-parameterized BLAKE2b, which EVP_MAC cannot
 * express) run the RFC 2104 two-pass construction over the sized
 * digest, with the inner context pre-fed with the ipad block and
 * the opad block retained for the final. Only one side is
 * populated, selected by 'sized'. */
struct hsk_ossl4_hmac {
    int sized;
    EVP_MAC *mac;
    EVP_MAC_CTX *mctx;
    EVP_MD *md;
    EVP_MD_CTX *inner;
    unsigned char *opad;
    size_t block;
    int outsize;
};

struct hsk_ossl4_env {
    OSSL_LIB_CTX *ctx; /* the shared context, never owned */
};

/* --- private context lifecycle -------------------------------------- */

/* Anchor the provider search path off the loaded object when the
 * release layout is present. R1 loads the "legacy" provider at open
 * and the legacy cipher module is a separate .so resolved through
 * the libctx search path (default: the pinned build's baked
 * MODULESDIR under /opt, absent on install hosts). The release
 * artifact ships its own legacy.so (lib/ossl-modules, plus the
 * lib/libcrypto.so.4 it binds on module builds), so point the fresh
 * context at the sibling modules dir when it exists; otherwise keep
 * the baked default (dev tree resolves /opt as before). The second
 * suffix covers the artifact's bin/haskoki-ctl, which is a separate
 * image with the same cbits linked in. Best effort only: any failure
 * keeps the default path, and the R1 load verdict (fail closed when
 * legacy is truly absent) is unchanged. */
static void hsk_ossl4_anchor_providers(OSSL_LIB_CTX *ctx)
{
    static const char *const suffixes[] = {
        "/ossl-modules",
        "/../lib/ossl-modules",
    };
    Dl_info info;
    char self[PATH_MAX];
    char dir[PATH_MAX];
    char cand[PATH_MAX];
    char probe[PATH_MAX];
    char *slash;
    size_t i;
    int n;

    if (ctx == NULL)
        return;
    if (dladdr((const void *)&hsk_ossl4_new_ctx, &info) == 0)
        return;
    if (info.dli_fname == NULL)
        return;
    /* dli_fname tracks how the object was loaded (possibly a relative
     * path); absolutize so the anchor survives later chdirs. */
    if (realpath(info.dli_fname, self) == NULL)
        return;
    n = snprintf(dir, sizeof(dir), "%s", self);
    if (n < 0 || (size_t)n >= sizeof(dir))
        return;
    slash = strrchr(dir, '/');
    if (slash == NULL)
        return;
    *slash = '\0';
    for (i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
        n = snprintf(cand, sizeof(cand), "%s%s", dir, suffixes[i]);
        if (n < 0 || (size_t)n >= sizeof(cand))
            continue;
        n = snprintf(probe, sizeof(probe), "%s/legacy.so", cand);
        if (n < 0 || (size_t)n >= sizeof(probe))
            continue;
        if (access(probe, F_OK) != 0)
            continue;
        OSSL_PROVIDER_set_default_search_path(ctx, cand);
        return;
    }
}

/* The application's OpenSSL configuration is not ours to read.
 * Loading a provider makes libcrypto read it into the default context
 * first, and a configuration that loads a PKCS#11 provider would then
 * call C_Initialize from inside C_Initialize. This libcrypto is the
 * module's own copy, so turn configuration off before anything uses it. */
__attribute__((constructor)) static void hsk_ossl4_no_config(void)
{
    OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);
}

OSSL_LIB_CTX *hsk_ossl4_new_ctx(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    if (ctx != NULL)
        hsk_ossl4_anchor_providers(ctx);
    return ctx;
}

OSSL_PROVIDER *hsk_ossl4_load_provider(OSSL_LIB_CTX *ctx, const char *name)
{
    if (ctx == NULL || name == NULL)
        return NULL;
    return OSSL_PROVIDER_load(ctx, name);
}

void hsk_ossl4_unload_provider(OSSL_PROVIDER *prov)
{
    if (prov != NULL)
        OSSL_PROVIDER_unload(prov);
}

void hsk_ossl4_free_ctx(OSSL_LIB_CTX *ctx)
{
    if (ctx != NULL)
        OSSL_LIB_CTX_free(ctx);
}

/* --- the shared context ---------------------------------------------- */

/* Every env uses one private context, created on first use and kept
 * with its providers until the process ends.
 *
 * OpenSSL keeps per-thread state for a context (its child DRBGs and a
 * thread-exit handler) on every thread that used it, keyed by the
 * context address. OSSL_LIB_CTX_free clears it on the calling thread
 * only. A host thread that outlives C_Finalize would leak that state or
 * clean it up through freed memory, and a new context at the same
 * address could inherit the dead one's DRBGs. We cannot stop host threads, so the
 * context stays valid instead. The module is never unloaded, so this
 * costs one context, not one per init cycle.
 *
 * Nothing in the context depends on the configuration: property queries
 * and parameters travel with each call, seeds go to the default
 * context's DRBG, and both providers are always loaded. The DRBG state
 * carries over, and OpenSSL reseeds it by itself after a fork. */
static pthread_mutex_t hsk_shared_mu = PTHREAD_MUTEX_INITIALIZER;

static OSSL_LIB_CTX *hsk_shared_ctx;

static OSSL_PROVIDER *hsk_shared_provs[HSK_OSSL4_MAX_PROV];

static size_t hsk_shared_nprov;

static OSSL_LIB_CTX *hsk_shared_get(void)
{
    OSSL_LIB_CTX *ctx;
    pthread_mutex_lock(&hsk_shared_mu);
    if (hsk_shared_ctx == NULL)
        hsk_shared_ctx = hsk_ossl4_new_ctx();
    ctx = hsk_shared_ctx;
    pthread_mutex_unlock(&hsk_shared_mu);
    return ctx;
}

/* Load a provider once; a failed load is retried by the next env. */
static int hsk_shared_load(const char *name)
{
    OSSL_PROVIDER *prov;
    size_t i;
    int rc = HSK_OSSL4_OK;
    pthread_mutex_lock(&hsk_shared_mu);
    for (i = 0; i < hsk_shared_nprov; i++)
        if (strcmp(OSSL_PROVIDER_get0_name(hsk_shared_provs[i]), name) == 0)
            goto done;
    if (hsk_shared_nprov >= HSK_OSSL4_MAX_PROV) {
        rc = HSK_OSSL4_ERR_BADPARAM;
        goto done;
    }
    prov = hsk_ossl4_load_provider(hsk_shared_ctx, name);
    if (prov == NULL)
        rc = HSK_OSSL4_ERR_NATIVE;
    else
        hsk_shared_provs[hsk_shared_nprov++] = prov;
done:
    pthread_mutex_unlock(&hsk_shared_mu);
    return rc;
}

/* --- env wrapper ----------------------------------------------------- */

hsk_ossl4_env_t *hsk_ossl4_env_new_core(hsk_ossl4_test_gate_t *g)
{
    hsk_ossl4_env_t *env = OPENSSL_malloc(sizeof(*env));
    if (env == NULL)
        return NULL;
    env->ctx = hsk_shared_get();
    if (env->ctx == NULL) {
        OPENSSL_free(env);
        return NULL;
    }
    HSK_LIVE_INSERT(&hsk_test_envs, env, g);
    return env;
}

hsk_ossl4_env_t *hsk_ossl4_env_new(void)
{
    return hsk_ossl4_env_new_core(NULL);
}

int hsk_ossl4_env_load(hsk_ossl4_env_t *env, const char *name)
{
    if (env == NULL || name == NULL)
        return HSK_OSSL4_ERR_BADPARAM;
    return hsk_shared_load(name);
}

OSSL_LIB_CTX *hsk_ossl4_env_ctx(const hsk_ossl4_env_t *env)
{
    if (env == NULL)
        return NULL;
    return env->ctx;
}

void hsk_ossl4_env_free(hsk_ossl4_env_t *env)
{
    if (env == NULL)
        return;
#ifdef HSK_OSSL4_TEST_HOOKS
    /* Single-free: destroy exactly when claimed; the -1 notes the
     * ACTUAL native destruction to the creating gate (NULL: none). */
    {
        hsk_ossl4_test_gate_t *g = NULL;
        if (!hsk_test_live_claim(&hsk_test_envs, env, &g))
            return;
        hsk_ossl4_test_gate_note_env(g, -1);
    }
#endif
    OPENSSL_free(env); /* the context and its providers stay */
}

/* --- misc ------------------------------------------------------------ */

const char *hsk_ossl4_version(void)
{
    return OpenSSL_version(OPENSSL_VERSION_STRING);
}

void hsk_ossl4_free(void *ptr, size_t len)
{
    if (ptr != NULL)
        OPENSSL_clear_free(ptr, len);
}

/* The first error is the cause of those after it. */
int hsk_ossl4_out_of_memory(void)
{
    return ERR_GET_REASON(ERR_peek_error()) == ERR_R_MALLOC_FAILURE;
}

size_t hsk_ossl4_last_error(char *buf, size_t buflen)
{
    unsigned long code;
    if (buf == NULL || buflen == 0) {
        ERR_clear_error();
        return 0;
    }
    code = ERR_get_error();
    if (code == 0) {
        buf[0] = '\0';
        return 0;
    }
    ERR_error_string_n(code, buf, buflen);
    ERR_clear_error();
    buf[buflen - 1] = '\0';
    return strlen(buf);
}

int hsk_ossl4_probe(OSSL_LIB_CTX *ctx, const char *kind, const char *name,
                    const char *propq)
{
    int ok = 0;
    if (ctx == NULL || kind == NULL || name == NULL || propq == NULL)
        return HSK_OSSL4_ERR_BADPARAM;
    if (strcmp(kind, "md") == 0) {
        EVP_MD *md = EVP_MD_fetch(ctx, name, propq);
        ok = (md != NULL);
        EVP_MD_free(md);
    } else if (strcmp(kind, "mac") == 0) {
        EVP_MAC *mac = EVP_MAC_fetch(ctx, name, propq);
        ok = (mac != NULL);
        EVP_MAC_free(mac);
    } else if (strcmp(kind, "cipher") == 0) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(ctx, name, propq);
        ok = (c != NULL);
        EVP_CIPHER_free(c);
    } else if (strcmp(kind, "pkey") == 0) {
        EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(ctx, name, propq);
        ok = (pctx != NULL);
        EVP_PKEY_CTX_free(pctx);
    } else {
        return HSK_OSSL4_ERR_BADPARAM;
    }
    if (!ok)
        ERR_clear_error();
    return ok;
}

/* --- output buffers ---------------------------------------------------- */

/* Each helper below hands a fresh buffer to the caller through *out on
 * success only, and returns its length or a negative error. */

/* Finish a digest. */
static long hsk_ossl4_digest_final_out(EVP_MD_CTX *mctx, unsigned char **out)
{
    unsigned char *buf = OPENSSL_malloc(EVP_MAX_MD_SIZE);
    unsigned int outlen = 0;

    if (buf == NULL)
        return HSK_OSSL4_ERR_NOMEM;
    if (!EVP_DigestFinal_ex(mctx, buf, &outlen)) {
        OPENSSL_clear_free(buf, EVP_MAX_MD_SIZE);
        return HSK_OSSL4_ERR_NATIVE;
    }
    *out = buf;
    return (long)outlen;
}

/* The output call of a two-call operation may write the length even on
 * failure, so every cleanse uses the allocation length, never that
 * out-param. The sign helpers also report the allocation length for
 * callers that keep the signature as an intermediate. */
long hsk_ossl4_digest_sign_alloc(EVP_MD_CTX *mctx, const unsigned char *msg,
                                 size_t msglen, unsigned char **out,
                                 size_t *alloc)
{
    unsigned char *sig;
    size_t siglen = 0;

    if (!EVP_DigestSign(mctx, NULL, &siglen, msg, msglen))
        return HSK_OSSL4_ERR_NATIVE;
    *alloc = siglen;
    sig = OPENSSL_malloc(*alloc);
    if (sig == NULL)
        return HSK_OSSL4_ERR_NOMEM;
    HSK_SEAM_NOTE(HSK_OSSL4_SEAM_DIGEST_SIGN, sig, *alloc);
    if (!HSK_DIGEST_SIGN_OUT(mctx, sig, &siglen, msg, msglen)) {
        OPENSSL_clear_free(sig, *alloc);
        return HSK_OSSL4_ERR_NATIVE;
    }
    *out = sig;
    return (long)siglen;
}

long hsk_ossl4_pkey_sign_alloc(EVP_PKEY_CTX *pctx, const unsigned char *in,
                               size_t inlen, unsigned char **out,
                               size_t *alloc)
{
    unsigned char *sig;
    size_t siglen = 0;

    if (EVP_PKEY_sign(pctx, NULL, &siglen, in, inlen) <= 0)
        return HSK_OSSL4_ERR_NATIVE;
    *alloc = siglen;
    sig = OPENSSL_malloc(*alloc);
    if (sig == NULL)
        return HSK_OSSL4_ERR_NOMEM;
    HSK_SEAM_NOTE(HSK_OSSL4_SEAM_PKEY_SIGN, sig, *alloc);
    if (HSK_PKEY_SIGN_OUT(pctx, sig, &siglen, in, inlen) <= 0) {
        OPENSSL_clear_free(sig, *alloc);
        return HSK_OSSL4_ERR_NATIVE;
    }
    *out = sig;
    return (long)siglen;
}

long hsk_ossl4_digest_sign_out(EVP_MD_CTX *mctx, const unsigned char *msg,
                               size_t msglen, unsigned char **out)
{
    size_t alloc = 0;

    return hsk_ossl4_digest_sign_alloc(mctx, msg, msglen, out, &alloc);
}

long hsk_ossl4_pkey_sign_out(EVP_PKEY_CTX *pctx, const unsigned char *in,
                             size_t inlen, unsigned char **out)
{
    size_t alloc = 0;

    return hsk_ossl4_pkey_sign_alloc(pctx, in, inlen, out, &alloc);
}

/* --- one-shot digest ------------------------------------------------- */

/* Start a digest. outsize sets the width of a digest that takes one
 * (BLAKE2b); 0 keeps the digest's own. */
static int digest_start(EVP_MD_CTX *mctx, const EVP_MD *md, int outsize)
{
    OSSL_PARAM params[2] = { OSSL_PARAM_END, OSSL_PARAM_END };

    if (outsize > 0)
        params[0] = OSSL_PARAM_construct_int(OSSL_DIGEST_PARAM_SIZE, &outsize);
    return EVP_DigestInit_ex2(mctx, md, params);
}

/* A context that has taken in all of msg, or NULL. */
static EVP_MD_CTX *digest_over(OSSL_LIB_CTX *ctx, const char *mdname,
                               const char *propq, const unsigned char *msg,
                               size_t msglen, int outsize)
{
    EVP_MD *md = EVP_MD_fetch(ctx, mdname, propq);
    EVP_MD_CTX *mctx = md == NULL ? NULL : EVP_MD_CTX_new();

    if (mctx != NULL && (!digest_start(mctx, md, outsize) ||
                         (msglen > 0 && !EVP_DigestUpdate(mctx, msg, msglen)))) {
        EVP_MD_CTX_free(mctx);
        mctx = NULL;
    }
    EVP_MD_free(md); /* a started context holds its own reference */
    return mctx;
}

long hsk_ossl4_digest(OSSL_LIB_CTX *ctx, const char *mdname, const char *propq,
                      const unsigned char *msg, size_t msglen, int outsize,
                      unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_MD_CTX *mctx = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || mdname == NULL || propq == NULL || out == NULL ||
        (msg == NULL && msglen > 0) || outsize < 0 || outsize > 64)
        return HSK_OSSL4_ERR_BADPARAM;

    mctx = digest_over(ctx, mdname, propq, msg, msglen, outsize);
    if (mctx != NULL)
        rc = hsk_ossl4_digest_final_out(mctx, out);
    EVP_MD_CTX_free(mctx);
    return rc;
}

/* --- XOF one-shot digest --------------------------------------------- */

/* 1 MiB malloc sanity bound: allocation safety only, never policy
 * (the planner and driver own the 64 KiB XOF output ceiling). */
#define HSK_OSSL4_XOF_MAX 1048576

long hsk_ossl4_digest_xof(OSSL_LIB_CTX *ctx, const char *mdname,
                          const char *propq, const unsigned char *msg,
                          size_t msglen, int outsize,
                          unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_MD_CTX *mctx = NULL;
    unsigned char *buf = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || mdname == NULL || propq == NULL || out == NULL ||
        (msg == NULL && msglen > 0) || outsize < 1 ||
        outsize > HSK_OSSL4_XOF_MAX)
        return HSK_OSSL4_ERR_BADPARAM;

    mctx = digest_over(ctx, mdname, propq, msg, msglen, 0);
    if (mctx == NULL)
        goto end;
    buf = OPENSSL_malloc((size_t)outsize);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    if (!EVP_DigestFinalXOF(mctx, buf, (size_t)outsize)) {
        OPENSSL_clear_free(buf, (size_t)outsize);
        goto end;
    }
    *out = buf;
    rc = (long)outsize;

end:
    EVP_MD_CTX_free(mctx);
    return rc;
}

/* --- multipart digest ------------------------------------------------ */

hsk_ossl4_md_t *hsk_ossl4_digest_init_core(hsk_ossl4_test_gate_t *g,
                                           OSSL_LIB_CTX *ctx,
                                           const char *mdname,
                                           const char *propq, int outsize)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    hsk_ossl4_md_t *h = NULL;
    if (ctx == NULL || mdname == NULL || propq == NULL ||
        outsize < 0 || outsize > 64)
        return NULL;
    h = OPENSSL_malloc(sizeof(*h));
    if (h == NULL)
        return NULL;
    h->mctx = NULL;
    h->md = EVP_MD_fetch(ctx, mdname, propq);
    if (h->md == NULL)
        goto fail;
    h->mctx = EVP_MD_CTX_new();
    if (h->mctx == NULL)
        goto fail;
    if (!digest_start(h->mctx, h->md, outsize))
        goto fail;
    HSK_LIVE_INSERT(&hsk_test_digests, h, g);
    return h;
fail:
    EVP_MD_CTX_free(h->mctx);
    EVP_MD_free(h->md);
    OPENSSL_free(h);
    return NULL;
}

hsk_ossl4_md_t *hsk_ossl4_digest_init(OSSL_LIB_CTX *ctx, const char *mdname,
                                     const char *propq, int outsize)
{
    return hsk_ossl4_digest_init_core(NULL, ctx, mdname, propq, outsize);
}

int hsk_ossl4_digest_update(hsk_ossl4_md_t *h, const unsigned char *msg,
                            size_t msglen)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    if (h == NULL || (msg == NULL && msglen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    if (msglen > 0 && !EVP_DigestUpdate(h->mctx, msg, msglen))
        return HSK_OSSL4_ERR_NATIVE;
    return HSK_OSSL4_OK;
}

long hsk_ossl4_digest_export(hsk_ossl4_md_t *h, unsigned char **out)
{
    size_t len = 0;
    unsigned char *buf;
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    if (h == NULL || out == NULL)
        return HSK_OSSL4_ERR_BADPARAM;
    if (EVP_MD_CTX_serialize(h->mctx, NULL, &len) != 1 || len == 0)
        return HSK_OSSL4_ERR_NATIVE;
    buf = OPENSSL_malloc(len);
    if (buf == NULL)
        return HSK_OSSL4_ERR_NOMEM;
    if (EVP_MD_CTX_serialize(h->mctx, buf, &len) != 1) {
        OPENSSL_clear_free(buf, len);
        return HSK_OSSL4_ERR_NATIVE;
    }
    *out = buf;
    return (long)len;
}

int hsk_ossl4_digest_import(hsk_ossl4_md_t *h, const unsigned char *in,
                            size_t inlen)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    if (h == NULL || in == NULL || inlen == 0)
        return HSK_OSSL4_ERR_BADPARAM;
    if (EVP_MD_CTX_deserialize(h->mctx, in, inlen) != 1)
        return HSK_OSSL4_ERR_NATIVE;
    return HSK_OSSL4_OK;
}

long hsk_ossl4_digest_final(hsk_ossl4_md_t *h, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    if (h == NULL || out == NULL)
        return HSK_OSSL4_ERR_BADPARAM;
    long rc = hsk_ossl4_digest_final_out(h->mctx, out);
    /* Final consumes the handle: digest contexts are single-shot. */
    hsk_ossl4_digest_free(h);
    return rc;
}

void hsk_ossl4_digest_free(hsk_ossl4_md_t *h)
{
    if (h == NULL)
        return;
#ifdef HSK_OSSL4_TEST_HOOKS
    /* Single-free: destroy exactly when claimed; the -1 notes the
     * ACTUAL native destruction to the creating gate (NULL: none). */
    {
        hsk_ossl4_test_gate_t *g = NULL;
        if (!hsk_test_live_claim(&hsk_test_digests, h, &g))
            return;
        hsk_ossl4_test_gate_note_digest(g, -1);
    }
#endif
    EVP_MD_CTX_free(h->mctx);
    EVP_MD_free(h->md);
    OPENSSL_clear_free(h, sizeof(*h));
}

/* --- HMAC ------------------------------------------------------------ */

/* Incremental ordinary HMAC over EVP_MAC. Oversized keys hash down
 * inside EVP_MAC_init per RFC 2104 section 2. */
static hsk_ossl4_hmac_t *hmac_init_plain(OSSL_LIB_CTX *ctx, const char *mdname,
                                         const char *propq,
                                         const unsigned char *key,
                                         size_t keylen)
{
    hsk_ossl4_hmac_t *h = NULL;
    OSSL_PARAM params[2];
    h = OPENSSL_malloc(sizeof(*h));
    if (h == NULL)
        return NULL;
    memset(h, 0, sizeof(*h));
    h->mac = EVP_MAC_fetch(ctx, "HMAC", propq);
    if (h->mac == NULL)
        goto fail;
    h->mctx = EVP_MAC_CTX_new(h->mac);
    if (h->mctx == NULL)
        goto fail;
    params[0] =
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                         (char *)mdname, 0);
    params[1] = OSSL_PARAM_construct_end();
    if (!EVP_MAC_init(h->mctx, key, keylen, params))
        goto fail;
    return h;
fail:
    EVP_MAC_CTX_free(h->mctx);
    EVP_MAC_free(h->mac);
    OPENSSL_free(h);
    return NULL;
}

/* --- KMAC (EVP_MAC, exact output length, customization) ------------ */

/* Incremental KMAC over macname. The customization string and the
 * exact tag length ride the init parameters; the update and final
 * are shared with HMAC (the final honors the carried length). */
hsk_ossl4_hmac_t *hsk_ossl4_kmac_init(OSSL_LIB_CTX *ctx, const char *macname,
                                     const char *propq,
                                     const unsigned char *key, size_t keylen,
                                     const unsigned char *custom,
                                     size_t customlen, int outlen)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    hsk_ossl4_hmac_t *h = NULL;
    OSSL_PARAM params[3];
    size_t out_param = 0;
    if (ctx == NULL || macname == NULL || propq == NULL ||
        (key == NULL && keylen > 0) ||
        (custom == NULL && customlen > 0) ||
        outlen < 1 || outlen > 256)
        return NULL;
    h = OPENSSL_malloc(sizeof(*h));
    if (h == NULL)
        return NULL;
    memset(h, 0, sizeof(*h));
    h->mac = EVP_MAC_fetch(ctx, macname, propq);
    if (h->mac == NULL)
        goto fail;
    h->mctx = EVP_MAC_CTX_new(h->mac);
    if (h->mctx == NULL)
        goto fail;
    out_param = (size_t)outlen;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_CUSTOM,
                                                 (void *)custom, customlen);
    params[1] = OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &out_param);
    params[2] = OSSL_PARAM_construct_end();
    if (!EVP_MAC_init(h->mctx, key, keylen, params))
        goto fail;
    h->outsize = outlen;
    return h;
fail:
    EVP_MAC_CTX_free(h->mctx);
    EVP_MAC_free(h->mac);
    OPENSSL_free(h);
    return NULL;
}

/* The end of the one-call MACs: one update and the tag. */
static long hsk_ossl4_mac_whole(hsk_ossl4_hmac_t *h, const unsigned char *msg,
                                size_t msglen, unsigned char **out)
{
    int urc;

    if (h == NULL)
        return HSK_OSSL4_ERR_NATIVE;
    urc = hsk_ossl4_hmac_update(h, msg, msglen);
    if (urc != HSK_OSSL4_OK) {
        hsk_ossl4_hmac_free(h);
        return (long)urc;
    }
    return hsk_ossl4_hmac_final(h, out);
}

long hsk_ossl4_kmac(OSSL_LIB_CTX *ctx, const char *macname, const char *propq,
                    const unsigned char *key, size_t keylen,
                    const unsigned char *custom, size_t customlen,
                    const unsigned char *msg, size_t msglen, int outlen,
                    unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    hsk_ossl4_hmac_t *h = NULL;

    if (ctx == NULL || macname == NULL || propq == NULL || out == NULL ||
        (key == NULL && keylen > 0) ||
        (custom == NULL && customlen > 0) ||
        (msg == NULL && msglen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    /* The one-shot shares the incremental core, so both spellings
     * key, customize, size and encode identically by construction. */
    h = hsk_ossl4_kmac_init(ctx, macname, propq, key, keylen,
                            custom, customlen, outlen);
    return hsk_ossl4_mac_whole(h, msg, msglen, out);
}

/* --- Poly1305 one-shot (EVP_MAC, 32-byte key, 16-byte tag) ----------- */

long hsk_ossl4_poly1305(OSSL_LIB_CTX *ctx, const char *propq,
                        const unsigned char *key, size_t keylen,
                        const unsigned char *msg, size_t msglen,
                        unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_MAC *mac = NULL;
    EVP_MAC_CTX *mctx = NULL;
    unsigned char *buf = NULL;
    size_t outlen = 16;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || out == NULL ||
        (key == NULL && keylen > 0) || (msg == NULL && msglen > 0))
        return HSK_OSSL4_ERR_BADPARAM;

    mac = EVP_MAC_fetch(ctx, "POLY1305", propq);
    if (mac == NULL)
        goto end;
    mctx = EVP_MAC_CTX_new(mac);
    if (mctx == NULL)
        goto end;
    if (!EVP_MAC_init(mctx, key, keylen, NULL))
        goto end;
    if (msglen > 0 && !EVP_MAC_update(mctx, msg, msglen))
        goto end;
    buf = OPENSSL_malloc(16);
    if (buf == NULL) {
        rc = HSK_OSSL4_ERR_NOMEM;
        goto end;
    }
    if (!EVP_MAC_final(mctx, buf, &outlen, 16)) {
        OPENSSL_clear_free(buf, 16);
        goto end;
    }
    *out = buf;
    rc = (long)outlen;

end:
    EVP_MAC_CTX_free(mctx);
    EVP_MAC_free(mac);
    return rc;
}

/* --- sized HMAC (RFC 2104 two-pass over the sized digest) ------------ */

/* One sized digest over two parts; returns 1 on success. */
static int sized_digest_2(EVP_MD *md, int outsize,
                          const unsigned char *a, size_t alen,
                          const unsigned char *b, size_t blen,
                          unsigned char *out, unsigned int *outlen)
{
    EVP_MD_CTX *mctx = NULL;
    int ok = 0;
    mctx = EVP_MD_CTX_new();
    if (mctx == NULL)
        return 0;
    if (!digest_start(mctx, md, outsize))
        goto end;
    if (alen > 0 && !EVP_DigestUpdate(mctx, a, alen))
        goto end;
    if (blen > 0 && !EVP_DigestUpdate(mctx, b, blen))
        goto end;
    if (!EVP_DigestFinal_ex(mctx, out, outlen))
        goto end;
    ok = 1;
end:
    EVP_MD_CTX_free(mctx);
    return ok;
}

/* Incremental sized HMAC: the RFC 2104 two-pass construction over
 * the sized digest (EVP_MAC HMAC takes no output-size parameter, so
 * a sized tag cannot go through it). The init normalizes the key
 * (oversized keys hash down through the sized digest), pre-feeds
 * the inner context with the ipad block, and retains the opad block
 * for the final. */
static hsk_ossl4_hmac_t *hmac_init_sized(OSSL_LIB_CTX *ctx,
                                         const char *mdname,
                                         const char *propq,
                                         const unsigned char *key,
                                         size_t keylen, int outsize)
{
    hsk_ossl4_hmac_t *h = NULL;
    unsigned char *kbuf = NULL;
    int block = 0;
    size_t i;

    h = OPENSSL_malloc(sizeof(*h));
    if (h == NULL)
        return NULL;
    memset(h, 0, sizeof(*h));
    h->sized = 1;
    h->outsize = outsize;
    h->md = EVP_MD_fetch(ctx, mdname, propq);
    if (h->md == NULL)
        goto fail;
    block = EVP_MD_get_block_size(h->md);
    if (block <= 0 || block > 1024)
        goto fail;
    h->block = (size_t)block;
    kbuf = OPENSSL_malloc(h->block);
    h->opad = OPENSSL_malloc(h->block);
    if (kbuf == NULL || h->opad == NULL)
        goto fail;
    memset(kbuf, 0, h->block);
    if (keylen > h->block) {
        unsigned int hashed = 0;
        unsigned char kh[EVP_MAX_MD_SIZE];
        if (!sized_digest_2(h->md, outsize, key, keylen, NULL, 0,
                            kh, &hashed)) {
            OPENSSL_cleanse(kh, sizeof(kh));
            goto fail;
        }
        if (hashed > h->block) {
            OPENSSL_cleanse(kh, sizeof(kh));
            goto fail;
        }
        memcpy(kbuf, kh, hashed);
        OPENSSL_cleanse(kh, sizeof(kh));
    } else if (keylen > 0) {
        memcpy(kbuf, key, keylen);
    }
    for (i = 0; i < h->block; i++)
        h->opad[i] = (unsigned char)(kbuf[i] ^ 0x5c);
    h->inner = EVP_MD_CTX_new();
    if (h->inner == NULL)
        goto fail;
    if (!digest_start(h->inner, h->md, outsize))
        goto fail;
    /* Inner pass opens with the ipad block; updates extend it. */
    for (i = 0; i < h->block; i++)
        kbuf[i] ^= 0x36;
    if (!EVP_DigestUpdate(h->inner, kbuf, h->block))
        goto fail;
    OPENSSL_clear_free(kbuf, h->block);
    return h;
fail:
    if (kbuf != NULL)
        OPENSSL_clear_free(kbuf, h->block);
    hsk_ossl4_hmac_free(h);
    return NULL;
}

hsk_ossl4_hmac_t *hsk_ossl4_hmac_init(OSSL_LIB_CTX *ctx, const char *mdname,
                                     const char *propq,
                                     const unsigned char *key, size_t keylen,
                                     int outsize)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    if (ctx == NULL || mdname == NULL || propq == NULL ||
        (key == NULL && keylen > 0) || outsize < 0 || outsize > 64)
        return NULL;
    return outsize > 0
        ? hmac_init_sized(ctx, mdname, propq, key, keylen, outsize)
        : hmac_init_plain(ctx, mdname, propq, key, keylen);
}

int hsk_ossl4_hmac_update(hsk_ossl4_hmac_t *h, const unsigned char *msg,
                          size_t msglen)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    if (h == NULL || (msg == NULL && msglen > 0))
        return HSK_OSSL4_ERR_BADPARAM;
    if (msglen == 0)
        return HSK_OSSL4_OK;
    if (h->sized) {
        if (!EVP_DigestUpdate(h->inner, msg, msglen))
            return HSK_OSSL4_ERR_NATIVE;
    } else {
        if (!EVP_MAC_update(h->mctx, msg, msglen))
            return HSK_OSSL4_ERR_NATIVE;
    }
    return HSK_OSSL4_OK;
}

long hsk_ossl4_hmac_final(hsk_ossl4_hmac_t *h, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    unsigned char *buf = NULL;
    long rc = HSK_OSSL4_ERR_NATIVE;
    if (h == NULL || out == NULL)
        return HSK_OSSL4_ERR_BADPARAM;
    if (h->sized) {
        unsigned char inner[EVP_MAX_MD_SIZE];
        unsigned int innerlen = 0, outlen = 0;
        if (!EVP_DigestFinal_ex(h->inner, inner, &innerlen)) {
            OPENSSL_cleanse(inner, sizeof(inner));
            goto end;
        }
        buf = OPENSSL_malloc(EVP_MAX_MD_SIZE);
        if (buf == NULL) {
            OPENSSL_cleanse(inner, sizeof(inner));
            rc = HSK_OSSL4_ERR_NOMEM;
            goto end;
        }
        /* Outer pass: digest(opad || inner). */
        if (!sized_digest_2(h->md, h->outsize, h->opad, h->block,
                            inner, innerlen, buf, &outlen)) {
            OPENSSL_cleanse(inner, sizeof(inner));
            OPENSSL_clear_free(buf, EVP_MAX_MD_SIZE);
            goto end;
        }
        OPENSSL_cleanse(inner, sizeof(inner));
        *out = buf;
        rc = (long)outlen;
    } else {
        /* Ordinary pass. KMAC inits carry the exact tag length in
         * outsize; HMAC inits leave it zero (digest width, capped
         * by the buffer). */
        size_t want = h->outsize > 0 ? (size_t)h->outsize : EVP_MAX_MD_SIZE;
        size_t outlen = want;
        buf = OPENSSL_malloc(want);
        if (buf == NULL) {
            rc = HSK_OSSL4_ERR_NOMEM;
            goto end;
        }
        if (!EVP_MAC_final(h->mctx, buf, &outlen, outlen)) {
            OPENSSL_clear_free(buf, want);
            goto end;
        }
        *out = buf;
        rc = (long)outlen;
    }
end:
    /* Final consumes the handle: HMAC contexts are single-shot. */
    hsk_ossl4_hmac_free(h);
    return rc;
}

void hsk_ossl4_hmac_free(hsk_ossl4_hmac_t *h)
{
    if (h == NULL)
        return;
    EVP_MAC_CTX_free(h->mctx);
    EVP_MAC_free(h->mac);
    EVP_MD_CTX_free(h->inner);
    EVP_MD_free(h->md);
    if (h->opad != NULL)
        OPENSSL_clear_free(h->opad, h->block);
    OPENSSL_clear_free(h, sizeof(*h));
}

long hsk_ossl4_hmac(OSSL_LIB_CTX *ctx, const char *mdname, const char *propq,
                    const unsigned char *key, size_t keylen,
                    const unsigned char *msg, size_t msglen, int outsize,
                    unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    hsk_ossl4_hmac_t *h = NULL;

    if (ctx == NULL || mdname == NULL || propq == NULL || out == NULL ||
        (key == NULL && keylen > 0) || (msg == NULL && msglen > 0) ||
        outsize < 0 || outsize > 64)
        return HSK_OSSL4_ERR_BADPARAM;

    /* The one-shot shares the incremental core, so both spellings
     * key, hash and encode identically by construction. */
    h = hsk_ossl4_hmac_init(ctx, mdname, propq, key, keylen, outsize);
    return hsk_ossl4_mac_whole(h, msg, msglen, out);
}

long hsk_ossl4_pbkdf2(OSSL_LIB_CTX *ctx, const char *mdname, const char *propq,
                      const unsigned char *pass, size_t passlen,
                      const unsigned char *salt, size_t saltlen,
                      uint64_t iters, size_t outlen, unsigned char **out)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *kctx = NULL;
    unsigned char *buf = NULL;
    int no_limits = 1;
    long rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || mdname == NULL || propq == NULL || pass == NULL ||
        salt == NULL || out == NULL || iters < 1 || outlen < 1 ||
        outlen > LONG_MAX)
        return HSK_OSSL4_ERR_BADPARAM;

    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)mdname, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, (char *)propq, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PASSWORD, (void *)pass, passlen),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, saltlen),
        OSSL_PARAM_uint64(OSSL_KDF_PARAM_ITER, &iters),
        OSSL_PARAM_int(OSSL_KDF_PARAM_PKCS5, &no_limits),
        OSSL_PARAM_END
    };
    params[0].data_size = strlen(mdname);
    params[1].data_size = strlen(propq);

    kdf = EVP_KDF_fetch(ctx, "PBKDF2", propq);
    if (kdf == NULL)
        return HSK_OSSL4_ERR_NATIVE;
    kctx = EVP_KDF_CTX_new(kdf);
    buf = OPENSSL_malloc(outlen);
    if (buf == NULL)
        rc = HSK_OSSL4_ERR_NOMEM;
    else if (kctx != NULL && EVP_KDF_derive(kctx, buf, outlen, params) > 0) {
        *out = buf;
        buf = NULL;
        rc = (long)outlen;
    }
    if (buf != NULL)
        OPENSSL_clear_free(buf, outlen);
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return rc;
}

/* --- keypair generation: shared tails ---------------------------------- */

/* Encode a fresh keypair and hand both DERs to the caller. pkcs8 asks
 * for PrivateKeyInfo explicitly: i2d_PrivateKey prefers the traditional
 * encoding for RSA, DSA and DH, but the house convention (and the keygen
 * stamping that parses these bytes) is PKCS#8. */
int hsk_ossl4_emit_keypair(EVP_PKEY *pkey, int pkcs8, unsigned char **priv_der,
                           size_t *priv_len, unsigned char **pub_der,
                           size_t *pub_len)
{
    unsigned char *priv = NULL, *pub = NULL;
    int privlen = 0, publen = 0;

    if (pkcs8) {
        PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(pkey);
        if (p8 == NULL)
            return HSK_OSSL4_ERR_NATIVE;
        privlen = i2d_PKCS8_PRIV_KEY_INFO(p8, &priv);
        PKCS8_PRIV_KEY_INFO_free(p8);
    } else {
        privlen = i2d_PrivateKey(pkey, &priv);
    }
    publen = i2d_PUBKEY(pkey, &pub);
    if (privlen <= 0 || publen <= 0) {
        if (priv != NULL)
            OPENSSL_clear_free(priv, privlen > 0 ? (size_t)privlen : 0);
        OPENSSL_free(pub);
        return HSK_OSSL4_ERR_NATIVE;
    }
    *priv_der = priv;
    *priv_len = (size_t)privlen;
    *pub_der = pub;
    *pub_len = (size_t)publen;
    return HSK_OSSL4_OK;
}

/* Generate a key of an algorithm that takes no parameters. algname is
 * NULL when the caller does not serve the requested name. */
int hsk_ossl4_gen_named(OSSL_LIB_CTX *ctx, const char *propq,
                        const char *algname, unsigned char **priv_der,
                        size_t *priv_len, unsigned char **pub_der,
                        size_t *pub_len)
{
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey = NULL;
    int rc = HSK_OSSL4_ERR_NATIVE;

    if (ctx == NULL || propq == NULL || algname == NULL || priv_der == NULL ||
        priv_len == NULL || pub_der == NULL || pub_len == NULL)
        return HSK_OSSL4_ERR_BADPARAM;

    pctx = EVP_PKEY_CTX_new_from_name(ctx, algname, propq);
    if (pctx == NULL)
        goto end;
    if (EVP_PKEY_keygen_init(pctx) <= 0)
        goto end;
    if (EVP_PKEY_generate(pctx, &pkey) <= 0)
        goto end;
    rc = hsk_ossl4_emit_keypair(pkey, 0, priv_der, priv_len, pub_der, pub_len);

end:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    return rc;
}

/* --- Random bytes ------------------------------------------------ */

long hsk_ossl4_rand_bytes(OSSL_LIB_CTX *ctx, size_t nbytes,
                          unsigned char **out)
{
    unsigned char *buf = NULL;

    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    if (ctx == NULL || out == NULL)
        return HSK_OSSL4_ERR_BADPARAM;
    if (nbytes < 1 || nbytes > 1048576)
        return HSK_OSSL4_ERR_BADPARAM;
    buf = OPENSSL_malloc(nbytes);
    if (buf == NULL)
        return HSK_OSSL4_ERR_NOMEM;
    if (RAND_bytes_ex(ctx, buf, nbytes, 0) != 1) {
        OPENSSL_clear_free(buf, nbytes);
        return HSK_OSSL4_ERR_NATIVE;
    }
    *out = buf;
    return (long)nbytes;
}

/* --- Random reseed -------------------------------------------------- */

/* The ONLY entropy estimate the seed path ever claims: 0.0. RAND_add
 * mixes additional input without replacing the DRBG state, and caller
 * bytes are never credited as entropy. Pinned by
 * tests/engine/OpenSSLSpec.hs (caseSeedEntropyHonesty). */
#define HSK_OSSL4_SEED_ENTROPY_ESTIMATE 0.0

long hsk_ossl4_rand_seed(OSSL_LIB_CTX *ctx, const unsigned char *seed,
                         size_t seedlen)
{
    ERR_clear_error(); /* fresh queue; failures keep it for last_error */
    if (ctx == NULL || (seed == NULL && seedlen != 0))
        return HSK_OSSL4_ERR_BADPARAM;
    if (seedlen > 1048576)
        return HSK_OSSL4_ERR_BADPARAM;
    if (seedlen == 0)
        return HSK_OSSL4_OK; /* vacuous seed: nothing to mix */
    RAND_add(seed, (int)seedlen, HSK_OSSL4_SEED_ENTROPY_ESTIMATE);
    return HSK_OSSL4_OK;
}

/* --- key loading ------------------------------------------------------ */

/* Decode one private key (PKCS#8 DER) or public key (SPKI DER) under the
 * private libctx. Returns NULL on bad DER, leaving the queue for
 * hsk_ossl4_last_error. */
EVP_PKEY *hsk_ossl4_load_priv(OSSL_LIB_CTX *ctx, const char *propq,
                              const unsigned char *der, size_t derlen)
{
    EVP_PKEY *pkey = NULL;
    const unsigned char *p = der;
    if (der == NULL || derlen == 0 || derlen > (size_t)INT_MAX)
        return NULL;
    /* PKCS#8 PrivateKeyInfo carries its algorithm OID; auto-detect it. */
    pkey = d2i_AutoPrivateKey_ex(NULL, &p, (long)derlen, ctx, propq);
    return pkey;
}

EVP_PKEY *hsk_ossl4_load_pub(OSSL_LIB_CTX *ctx, const char *propq,
                             const unsigned char *der, size_t derlen)
{
    EVP_PKEY *pkey = NULL;
    const unsigned char *p = der;
    if (der == NULL || derlen == 0 || derlen > (size_t)INT_MAX)
        return NULL;
    pkey = d2i_PUBKEY_ex(NULL, &p, (long)derlen, ctx, propq);
    return pkey;
}

EVP_PKEY *hsk_ossl4_load_domain(OSSL_LIB_CTX *ctx, const char *propq,
                                const char *type, const unsigned char *der,
                                size_t derlen)
{
    EVP_PKEY *domain = NULL;
    OSSL_DECODER_CTX *dctx;

    if (der == NULL || derlen == 0 || derlen > (size_t)INT_MAX)
        return NULL;
    dctx = OSSL_DECODER_CTX_new_for_pkey(
        &domain, "DER", NULL, type, OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS, ctx,
        propq);
    if (dctx != NULL && !OSSL_DECODER_from_data(dctx, &der, &derlen)) {
        EVP_PKEY_free(domain);
        domain = NULL;
    }
    OSSL_DECODER_CTX_free(dctx);
    return domain;
}

int hsk_ossl4_gen_in_domain(EVP_PKEY *domain, unsigned char **priv_der,
                            size_t *priv_len, unsigned char **pub_der,
                            size_t *pub_len)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(domain, NULL);
    EVP_PKEY *pkey = NULL;
    int rc = HSK_OSSL4_ERR_NATIVE;

    if (pctx != NULL && EVP_PKEY_keygen_init(pctx) > 0 &&
        EVP_PKEY_keygen(pctx, &pkey) > 0)
        rc = hsk_ossl4_emit_keypair(pkey, 1, priv_der, priv_len, pub_der,
                                    pub_len);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    return rc;
}

int hsk_ossl4_verdict(int answer)
{
    if (answer < 0)
        return HSK_OSSL4_ERR_NATIVE;
    if (answer == 0 && hsk_ossl4_out_of_memory())
        return HSK_OSSL4_ERR_NOMEM;
    ERR_clear_error();
    return answer;
}
