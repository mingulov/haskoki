/* The ossl4 shim, test configuration only: the live-sets, the ownership
 * gates and the fault seams. Empty in the shipped module. */

#include "ossl4_internal.h"

#ifdef HSK_OSSL4_TEST_HOOKS

hsk_test_live_t hsk_test_digests = {
    PTHREAD_MUTEX_INITIALIZER, NULL, NULL, 0, 0, 0
};
hsk_test_live_t hsk_test_envs = {
    PTHREAD_MUTEX_INITIALIZER, NULL, NULL, 0, 0, 0
};

void hsk_test_live_insert(hsk_test_live_t *s, const void *h,
                          hsk_ossl4_test_gate_t *g)
{
    pthread_mutex_lock(&s->mu);
    if (s->n == s->cap) {
        size_t ncap = s->cap ? s->cap * 2 : 64;
        const void **np = realloc((void *)s->ptrs, ncap * sizeof(*np));
        hsk_ossl4_test_gate_t **ng;
        if (np == NULL)
            abort();
        s->ptrs = np;
        ng = realloc((void *)s->gates, ncap * sizeof(*ng));
        if (ng == NULL)
            abort();
        s->gates = ng;
        s->cap = ncap;
    }
    s->ptrs[s->n] = h;
    s->gates[s->n] = g;
    s->n++;
    pthread_mutex_unlock(&s->mu);
}

/* Claims h for destruction, returning its gate (NULL when ungated).
 * Returns nonzero when the caller must destroy; an unknown handle
 * records a double-free attempt and returns zero (safe no-op). */
int hsk_test_live_claim(hsk_test_live_t *s, const void *h,
                        hsk_ossl4_test_gate_t **gate)
{
    size_t i;
    int destroy = 0;
    *gate = NULL;
    pthread_mutex_lock(&s->mu);
    for (i = 0; i < s->n; i++) {
        if (s->ptrs[i] == h) {
            *gate = s->gates[i];
            s->n--;
            s->ptrs[i] = s->ptrs[s->n];
            s->gates[i] = s->gates[s->n];
            destroy = 1;
            break;
        }
    }
    if (!destroy)
        s->doublefree++;
    pthread_mutex_unlock(&s->mu);
    return destroy;
}

/* --- TEST-ONLY ownership hooks ------------------------------------------- */

struct hsk_ossl4_test_gate {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int copy_mode; /* 0 off, 1 fail-next, 2 park-next, 3 fail-2nd */
    int copy_queries; /* gated-copy polls since the arm (mode 3) */
    int parked; /* a gated copy is parked */
    int released; /* a release was posted */
    int verdict; /* the posted release verdict */
    int alloc_fail; /* a gated allocation fails next (one-shot) */
    long buf_outstanding;
    long digest_outstanding;
    long env_outstanding;
};

hsk_ossl4_test_gate_t *hsk_ossl4_test_gate_new(void)
{
    hsk_ossl4_test_gate_t *g = OPENSSL_malloc(sizeof(*g));
    if (g == NULL)
        return NULL;
    if (pthread_mutex_init(&g->mu, NULL) != 0) {
        OPENSSL_free(g);
        return NULL;
    }
    if (pthread_cond_init(&g->cv, NULL) != 0) {
        pthread_mutex_destroy(&g->mu);
        OPENSSL_free(g);
        return NULL;
    }
    g->copy_mode = 0;
    g->copy_queries = 0;
    g->parked = 0;
    g->released = 0;
    g->verdict = 0;
    g->alloc_fail = 0;
    g->buf_outstanding = 0;
    g->digest_outstanding = 0;
    g->env_outstanding = 0;
    return g;
}

void hsk_ossl4_test_gate_free(hsk_ossl4_test_gate_t *g)
{
    if (g == NULL)
        return;
    /* Callers release before freeing (destroying a condition with
     * waiters is undefined); the test bracket always releases. */
    pthread_cond_destroy(&g->cv);
    pthread_mutex_destroy(&g->mu);
    OPENSSL_free(g);
}

void hsk_ossl4_test_gate_arm_checkpoint(hsk_ossl4_test_gate_t *g, int mode)
{
    if (g == NULL)
        return;
    pthread_mutex_lock(&g->mu);
    g->copy_mode = (mode >= 1 && mode <= 3) ? mode : 0;
    g->copy_queries = 0;
    pthread_mutex_unlock(&g->mu);
}

void hsk_ossl4_test_gate_arm_alloc_fail(hsk_ossl4_test_gate_t *g)
{
    if (g == NULL)
        return;
    pthread_mutex_lock(&g->mu);
    g->alloc_fail = 1;
    pthread_mutex_unlock(&g->mu);
}

int hsk_ossl4_test_gate_poll(hsk_ossl4_test_gate_t *g)
{
    int r = 0;
    if (g == NULL)
        return 0;
    pthread_mutex_lock(&g->mu);
    switch (g->copy_mode) {
    case 1:
        g->copy_mode = 0;
        r = 1;
        break;
    case 2:
        g->copy_mode = 0;
        /* Latch: a release posted before checkpoint entry must
         * survive the poll - the next park consumes it (returning
         * its verdict immediately) instead of waiting. Resetting
         * 'released' here would lose an early cleanup release and
         * strand the worker in a park nobody will release. */
        g->parked = 1;
        r = 2;
        break;
    case 3:
        g->copy_queries++;
        if (g->copy_queries >= 2) {
            g->copy_mode = 0;
            g->copy_queries = 0;
            r = 1;
        }
        break;
    default:
        break;
    }
    pthread_mutex_unlock(&g->mu);
    return r;
}

int hsk_ossl4_test_gate_park(hsk_ossl4_test_gate_t *g)
{
    int v = 0;
    if (g == NULL)
        return 0;
    /* A parked call is a plain safe foreign call: the waiter
     * CANNOT be killed out from under the mutex - a kill queued
     * while parked lands at the Haskell level only after the
     * release lets this return. */
    pthread_mutex_lock(&g->mu);
    while (!g->released)
        pthread_cond_wait(&g->cv, &g->mu);
    v = g->verdict;
    g->parked = 0;
    g->released = 0;
    pthread_mutex_unlock(&g->mu);
    return v;
}

int hsk_ossl4_test_gate_parked(hsk_ossl4_test_gate_t *g)
{
    int r = 0;
    if (g == NULL)
        return 0;
    pthread_mutex_lock(&g->mu);
    r = g->parked;
    pthread_mutex_unlock(&g->mu);
    return r;
}

void hsk_ossl4_test_gate_release(hsk_ossl4_test_gate_t *g, int verdict)
{
    if (g == NULL)
        return;
    pthread_mutex_lock(&g->mu);
    g->verdict = verdict;
    g->released = 1;
    /* The release latches: a waiter wakes now, and a worker that
     * polls after this consumes the verdict in its park instead
     * of waiting (no waiter then; the broadcast is harmless). */
    g->parked = 0;
    pthread_cond_broadcast(&g->cv);
    pthread_mutex_unlock(&g->mu);
}

void hsk_ossl4_test_gate_note_buf(hsk_ossl4_test_gate_t *g, long delta)
{
    if (g == NULL)
        return;
    pthread_mutex_lock(&g->mu);
    g->buf_outstanding += delta;
    pthread_mutex_unlock(&g->mu);
}

long hsk_ossl4_test_gate_buf_outstanding(hsk_ossl4_test_gate_t *g)
{
    long r = 0;
    if (g == NULL)
        return 0;
    pthread_mutex_lock(&g->mu);
    r = g->buf_outstanding;
    pthread_mutex_unlock(&g->mu);
    return r;
}

void hsk_ossl4_test_gate_note_digest(hsk_ossl4_test_gate_t *g, long delta)
{
    if (g == NULL)
        return;
    pthread_mutex_lock(&g->mu);
    g->digest_outstanding += delta;
    pthread_mutex_unlock(&g->mu);
}

long hsk_ossl4_test_gate_digest_outstanding(hsk_ossl4_test_gate_t *g)
{
    long r = 0;
    if (g == NULL)
        return 0;
    pthread_mutex_lock(&g->mu);
    r = g->digest_outstanding;
    pthread_mutex_unlock(&g->mu);
    return r;
}

void hsk_ossl4_test_gate_note_env(hsk_ossl4_test_gate_t *g, long delta)
{
    if (g == NULL)
        return;
    pthread_mutex_lock(&g->mu);
    g->env_outstanding += delta;
    pthread_mutex_unlock(&g->mu);
}

long hsk_ossl4_test_gate_env_outstanding(hsk_ossl4_test_gate_t *g)
{
    long r = 0;
    if (g == NULL)
        return 0;
    pthread_mutex_lock(&g->mu);
    r = g->env_outstanding;
    pthread_mutex_unlock(&g->mu);
    return r;
}

/* Consumes a pending alloc-fail arm (the gated entries fail
 * without allocating when this returns nonzero). */
static int hsk_test_gate_consume_alloc_fail(hsk_ossl4_test_gate_t *g)
{
    int r = 0;
    if (g == NULL)
        return 0;
    pthread_mutex_lock(&g->mu);
    r = g->alloc_fail;
    g->alloc_fail = 0;
    pthread_mutex_unlock(&g->mu);
    return r;
}

hsk_ossl4_env_t *hsk_ossl4_env_new_gated(hsk_ossl4_test_gate_t *g)
{
    hsk_ossl4_env_t *env;
    if (hsk_test_gate_consume_alloc_fail(g))
        return NULL;
    env = hsk_ossl4_env_new_core(g);
    /* The +1 notes the creation; the matching -1 fires on the
     * ACTUAL native destroy (env_free claims the live-set entry). */
    if (env != NULL)
        hsk_ossl4_test_gate_note_env(g, 1);
    return env;
}

int hsk_ossl4_env_load_gated(hsk_ossl4_test_gate_t *g, hsk_ossl4_env_t *env,
                             const char *name)
{
    if (g != NULL) {
        /* A checkpoint arm parks/fails the load: the open
         * bracketing owns the live env on every exit. */
        int v = hsk_ossl4_test_gate_poll(g);
        if (v == 1)
            return -1;
        if (v == 2) {
            int w = hsk_ossl4_test_gate_park(g);
            if (w != 0)
                return -1;
        }
    }
    return hsk_ossl4_env_load(env, name);
}

hsk_ossl4_md_t *hsk_ossl4_digest_init_gated(hsk_ossl4_test_gate_t *g,
                                           OSSL_LIB_CTX *ctx,
                                           const char *mdname,
                                           const char *propq)
{
    hsk_ossl4_md_t *h;
    if (hsk_test_gate_consume_alloc_fail(g))
        return NULL;
    h = hsk_ossl4_digest_init_core(g, ctx, mdname, propq);
    if (h != NULL)
        hsk_ossl4_test_gate_note_digest(g, 1);
    return h;
}

hsk_ossl4_md_t *hsk_ossl4_digest_init_sized_gated(hsk_ossl4_test_gate_t *g,
                                                 OSSL_LIB_CTX *ctx,
                                                 const char *mdname,
                                                 const char *propq,
                                                 int outsize)
{
    hsk_ossl4_md_t *h;
    if (hsk_test_gate_consume_alloc_fail(g))
        return NULL;
    h = hsk_ossl4_digest_init_sized_core(g, ctx, mdname, propq, outsize);
    if (h != NULL)
        hsk_ossl4_test_gate_note_digest(g, 1);
    return h;
}

long hsk_ossl4_digest_gated(hsk_ossl4_test_gate_t *g, OSSL_LIB_CTX *ctx,
                           const char *mdname, const char *propq,
                           const unsigned char *msg, size_t msglen,
                           unsigned char **out)
{
    if (hsk_test_gate_consume_alloc_fail(g))
        return HSK_OSSL4_ERR_NOMEM;
    return hsk_ossl4_digest(ctx, mdname, propq, msg, msglen, out);
}

long hsk_ossl4_digest_sized_gated(hsk_ossl4_test_gate_t *g, OSSL_LIB_CTX *ctx,
                                 const char *mdname, const char *propq,
                                 const unsigned char *msg, size_t msglen,
                                 int outsize, unsigned char **out)
{
    if (hsk_test_gate_consume_alloc_fail(g))
        return HSK_OSSL4_ERR_NOMEM;
    return hsk_ossl4_digest_sized(ctx, mdname, propq, msg, msglen, outsize,
                                 out);
}

long hsk_ossl4_digest_xof_gated(hsk_ossl4_test_gate_t *g, OSSL_LIB_CTX *ctx,
                               const char *mdname, const char *propq,
                               const unsigned char *msg, size_t msglen,
                               int outsize, unsigned char **out)
{
    if (hsk_test_gate_consume_alloc_fail(g))
        return HSK_OSSL4_ERR_NOMEM;
    return hsk_ossl4_digest_xof(ctx, mdname, propq, msg, msglen, outsize,
                               out);
}

long hsk_ossl4_digest_final_gated(hsk_ossl4_test_gate_t *g, hsk_ossl4_md_t *h,
                                 unsigned char **out)
{
    int fault = hsk_test_gate_consume_alloc_fail(g);
    if (h == NULL) {
        /* Nothing to consume; a consumed arm still faults without
         * touching accounting (no handle existed). */
        if (fault)
            return HSK_OSSL4_ERR_NOMEM;
        return hsk_ossl4_digest_final(h, out);
    }
    if (fault) {
        /* The real final consumes its handle even on NOMEM; the
         * gated fault preserves that (consume, then NOMEM). The
         * -1 fires on the destroy path inside digest_free (the
         * digest live-set hands the creating gate back). */
        hsk_ossl4_digest_free(h);
        return HSK_OSSL4_ERR_NOMEM;
    }
    return hsk_ossl4_digest_final(h, out);
}

void hsk_ossl4_free_gated(hsk_ossl4_test_gate_t *g, void *ptr, size_t len)
{
    hsk_ossl4_free(ptr, len);
    /* The -1 notes the ACTUAL native free (this call), not the
     * Haskell cleanup claim. */
    hsk_ossl4_test_gate_note_buf(g, -1);
}

/* Sums the digest and env double-free attempts and zeroes them. */
long hsk_ossl4_test_live_acknowledge(void)
{
    long r;
    pthread_mutex_lock(&hsk_test_digests.mu);
    r = hsk_test_digests.doublefree;
    hsk_test_digests.doublefree = 0;
    pthread_mutex_unlock(&hsk_test_digests.mu);
    pthread_mutex_lock(&hsk_test_envs.mu);
    r += hsk_test_envs.doublefree;
    hsk_test_envs.doublefree = 0;
    pthread_mutex_unlock(&hsk_test_envs.mu);
    return r;
}

long hsk_ossl4_test_digest_doublefree(void)
{
    long r;
    pthread_mutex_lock(&hsk_test_digests.mu);
    r = hsk_test_digests.doublefree;
    pthread_mutex_unlock(&hsk_test_digests.mu);
    return r;
}

long hsk_ossl4_test_env_doublefree(void)
{
    long r;
    pthread_mutex_lock(&hsk_test_envs.mu);
    r = hsk_test_envs.doublefree;
    pthread_mutex_unlock(&hsk_test_envs.mu);
    return r;
}

/* Exit-time gate: an attempt nobody acknowledged is a real double
 * free; fail the process loudly instead of letting it pass. */
__attribute__((destructor)) static void hsk_test_live_exit_gate(void)
{
    long n = hsk_ossl4_test_digest_doublefree() +
             hsk_ossl4_test_env_doublefree();
    if (n > 0) {
        fprintf(stderr,
                "hsk_ossl4 test live-set: %ld unacknowledged double-free "
                "attempt(s)\n",
                n);
        _exit(70);
    }
}

/* --- derive seams -------------------------------------------------------- */

typedef struct {
    pthread_mutex_t mu;
    long bn_calls;
    int bn_fail_nth; /* 0 unarmed */
    int derive_armed;
    long derive_delta;
    int derive_succeed;
    int decrypt_armed;
    long decrypt_delta;
    int decrypt_realfirst;
    int encrypt_armed;
    long encrypt_delta;
    int pkey_sign_armed;
    long pkey_sign_delta;
    int digest_sign_armed;
    long digest_sign_delta;
    int digest_sign_succeed;
    long fired;
    void *ptr[6];
    size_t alloc[6];
} hsk_seam_state_t;

static hsk_seam_state_t hsk_seam = { PTHREAD_MUTEX_INITIALIZER, 0, 0, 0, 0,
                                     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                     { NULL, NULL, NULL, NULL, NULL, NULL },
                                     { 0, 0, 0, 0, 0, 0 } };

void hsk_ossl4_test_seam_reset(void)
{
    pthread_mutex_lock(&hsk_seam.mu);
    hsk_seam.bn_calls = 0;
    hsk_seam.bn_fail_nth = 0;
    hsk_seam.derive_armed = 0;
    hsk_seam.derive_delta = 0;
    hsk_seam.derive_succeed = 0;
    hsk_seam.decrypt_armed = 0;
    hsk_seam.decrypt_delta = 0;
    hsk_seam.decrypt_realfirst = 0;
    hsk_seam.encrypt_armed = 0;
    hsk_seam.encrypt_delta = 0;
    hsk_seam.pkey_sign_armed = 0;
    hsk_seam.pkey_sign_delta = 0;
    hsk_seam.digest_sign_armed = 0;
    hsk_seam.digest_sign_delta = 0;
    hsk_seam.digest_sign_succeed = 0;
    hsk_seam.fired = 0;
    hsk_seam.ptr[0] = hsk_seam.ptr[1] = hsk_seam.ptr[2] = NULL;
    hsk_seam.ptr[3] = hsk_seam.ptr[4] = hsk_seam.ptr[5] = NULL;
    hsk_seam.alloc[0] = hsk_seam.alloc[1] = hsk_seam.alloc[2] = 0;
    hsk_seam.alloc[3] = hsk_seam.alloc[4] = hsk_seam.alloc[5] = 0;
    pthread_mutex_unlock(&hsk_seam.mu);
}

void hsk_ossl4_test_seam_arm_bn_fail(int nth)
{
    pthread_mutex_lock(&hsk_seam.mu);
    hsk_seam.bn_calls = 0;
    hsk_seam.bn_fail_nth = nth;
    pthread_mutex_unlock(&hsk_seam.mu);
}

void hsk_ossl4_test_seam_arm_derive(long delta, int succeed)
{
    pthread_mutex_lock(&hsk_seam.mu);
    hsk_seam.derive_armed = 1;
    hsk_seam.derive_delta = delta;
    hsk_seam.derive_succeed = succeed;
    pthread_mutex_unlock(&hsk_seam.mu);
}

void hsk_ossl4_test_seam_arm_decrypt(long delta, int realfirst)
{
    pthread_mutex_lock(&hsk_seam.mu);
    hsk_seam.decrypt_armed = 1;
    hsk_seam.decrypt_delta = delta;
    hsk_seam.decrypt_realfirst = realfirst;
    pthread_mutex_unlock(&hsk_seam.mu);
}

void hsk_ossl4_test_seam_arm_encrypt(long delta)
{
    pthread_mutex_lock(&hsk_seam.mu);
    hsk_seam.encrypt_armed = 1;
    hsk_seam.encrypt_delta = delta;
    pthread_mutex_unlock(&hsk_seam.mu);
}

void hsk_ossl4_test_seam_arm_pkey_sign(long delta)
{
    pthread_mutex_lock(&hsk_seam.mu);
    hsk_seam.pkey_sign_armed = 1;
    hsk_seam.pkey_sign_delta = delta;
    pthread_mutex_unlock(&hsk_seam.mu);
}

void hsk_ossl4_test_seam_arm_digest_sign(long delta, int succeed)
{
    pthread_mutex_lock(&hsk_seam.mu);
    hsk_seam.digest_sign_armed = 1;
    hsk_seam.digest_sign_delta = delta;
    hsk_seam.digest_sign_succeed = succeed;
    pthread_mutex_unlock(&hsk_seam.mu);
}

long hsk_ossl4_test_seam_bn_calls(void)
{
    long r;
    pthread_mutex_lock(&hsk_seam.mu);
    r = hsk_seam.bn_calls;
    pthread_mutex_unlock(&hsk_seam.mu);
    return r;
}

long hsk_ossl4_test_seam_fired(void)
{
    long r;
    pthread_mutex_lock(&hsk_seam.mu);
    r = hsk_seam.fired;
    pthread_mutex_unlock(&hsk_seam.mu);
    return r;
}

int hsk_ossl4_test_seam_target(int which, void **ptr, size_t *alloc)
{
    int r = 0;
    if (which < 0 || which > 5)
        return 0;
    pthread_mutex_lock(&hsk_seam.mu);
    if (hsk_seam.ptr[which] != NULL) {
        if (ptr != NULL)
            *ptr = hsk_seam.ptr[which];
        if (alloc != NULL)
            *alloc = hsk_seam.alloc[which];
        r = 1;
    }
    pthread_mutex_unlock(&hsk_seam.mu);
    return r;
}

int hsk_seam_bn2nativepad(const BIGNUM *a, unsigned char *to, int n)
{
    int fail = 0;
    pthread_mutex_lock(&hsk_seam.mu);
    hsk_seam.bn_calls++;
    if (hsk_seam.bn_fail_nth > 0 &&
        hsk_seam.bn_calls == hsk_seam.bn_fail_nth) {
        hsk_seam.bn_fail_nth = 0;
        hsk_seam.fired++;
        fail = 1;
    }
    pthread_mutex_unlock(&hsk_seam.mu);
    if (fail)
        return -1;
    return BN_bn2nativepad(a, to, n);
}

int hsk_seam_pkey_derive(EVP_PKEY_CTX *c, unsigned char *k, size_t *l)
{
    int armed, succeed;
    long delta;
    pthread_mutex_lock(&hsk_seam.mu);
    armed = hsk_seam.derive_armed;
    succeed = hsk_seam.derive_succeed;
    delta = hsk_seam.derive_delta;
    if (armed) {
        hsk_seam.derive_armed = 0;
        hsk_seam.fired++;
    }
    pthread_mutex_unlock(&hsk_seam.mu);
    if (!armed)
        return EVP_PKEY_derive(c, k, l);
    if (!succeed) {
        /* A provider that wrote the secret, then reported failure
         * with a changed length. */
        memset(k, 0x5A, *l);
        *l = (size_t)((long)*l + delta);
        return 0;
    }
    {
        int r = EVP_PKEY_derive(c, k, l);
        if (r > 0)
            *l = (size_t)((long)*l + delta);
        return r;
    }
}

int hsk_seam_pkey_decrypt(EVP_PKEY_CTX *c, unsigned char *o, size_t *l,
                          const unsigned char *in, size_t inlen)
{
    int armed, realfirst;
    long delta;
    pthread_mutex_lock(&hsk_seam.mu);
    armed = hsk_seam.decrypt_armed;
    delta = hsk_seam.decrypt_delta;
    realfirst = hsk_seam.decrypt_realfirst;
    if (armed) {
        hsk_seam.decrypt_armed = 0;
        hsk_seam.fired++;
    }
    pthread_mutex_unlock(&hsk_seam.mu);
    if (!armed)
        return EVP_PKEY_decrypt(c, o, l, in, inlen);
    if (realfirst) {
        /* The real call runs first, so provider state matches the
         * unarmed run; the seam then reports failure with a changed
         * length either way. */
        EVP_PKEY_decrypt(c, o, l, in, inlen);
        *l = (size_t)((long)*l + delta);
        return 0;
    }
    /* A provider that wrote the plaintext, then reported failure
     * with a changed length. */
    memset(o, 0x5A, *l);
    *l = (size_t)((long)*l + delta);
    return 0;
}

int hsk_seam_pkey_encrypt(EVP_PKEY_CTX *c, unsigned char *o, size_t *l,
                          const unsigned char *in, size_t inlen)
{
    int armed;
    long delta;
    pthread_mutex_lock(&hsk_seam.mu);
    armed = hsk_seam.encrypt_armed;
    delta = hsk_seam.encrypt_delta;
    if (armed) {
        hsk_seam.encrypt_armed = 0;
        hsk_seam.fired++;
    }
    pthread_mutex_unlock(&hsk_seam.mu);
    if (!armed)
        return EVP_PKEY_encrypt(c, o, l, in, inlen);
    /* A provider that wrote the ciphertext, then reported failure
     * with a changed length. */
    memset(o, 0x5A, *l);
    *l = (size_t)((long)*l + delta);
    return 0;
}

int hsk_seam_pkey_sign(EVP_PKEY_CTX *c, unsigned char *s, size_t *l,
                       const unsigned char *t, size_t tlen)
{
    int armed;
    long delta;
    pthread_mutex_lock(&hsk_seam.mu);
    armed = hsk_seam.pkey_sign_armed;
    delta = hsk_seam.pkey_sign_delta;
    if (armed) {
        hsk_seam.pkey_sign_armed = 0;
        hsk_seam.fired++;
    }
    pthread_mutex_unlock(&hsk_seam.mu);
    if (!armed)
        return EVP_PKEY_sign(c, s, l, t, tlen);
    /* A provider that wrote the signature, then reported failure
     * with a changed length. The -1 return pins the <= 0 checks at
     * the call sites (a bare ! would misread it as success). */
    memset(s, 0x5A, *l);
    *l = (size_t)((long)*l + delta);
    return -1;
}

int hsk_seam_digest_sign(EVP_MD_CTX *c, unsigned char *s, size_t *l,
                         const unsigned char *t, size_t tlen)
{
    int armed, succeed;
    long delta;
    pthread_mutex_lock(&hsk_seam.mu);
    armed = hsk_seam.digest_sign_armed;
    delta = hsk_seam.digest_sign_delta;
    succeed = hsk_seam.digest_sign_succeed;
    if (armed) {
        hsk_seam.digest_sign_armed = 0;
        hsk_seam.fired++;
    }
    pthread_mutex_unlock(&hsk_seam.mu);
    if (!armed)
        return EVP_DigestSign(c, s, l, t, tlen);
    if (succeed) {
        int r = EVP_DigestSign(c, s, l, t, tlen);
        if (r > 0)
            *l = (size_t)((long)*l + delta);
        return r;
    }
    /* A provider that wrote the signature, then reported failure
     * with a changed length. */
    memset(s, 0x5A, *l);
    *l = (size_t)((long)*l + delta);
    return 0;
}

void hsk_seam_note(int which, void *p, size_t n)
{
    if (which < 0 || which > 5)
        return;
    pthread_mutex_lock(&hsk_seam.mu);
    hsk_seam.ptr[which] = p;
    hsk_seam.alloc[which] = n;
    pthread_mutex_unlock(&hsk_seam.mu);
}

#endif /* HSK_OSSL4_TEST_HOOKS */
