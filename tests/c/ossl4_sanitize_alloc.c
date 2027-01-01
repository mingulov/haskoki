/* The harness's tracking allocator and the controls the cases use on it. */

#include "ossl4_sanitize.h"

/* --- tracking allocator ---------------------------------------------- */

#define TRK_MAGIC 0x48534b54524b4d41ULL
#define TRK_HDR 32
#define TRK_CANARY 16
#define TRK_BYTE 0xC3
#define TRK_FILL 0xA5

typedef struct {
    unsigned long long magic;
    size_t size;
    unsigned long long serial;
    size_t pad;
} trk_hdr_t;

typedef struct {
    const void *ptr;
    size_t size;
    size_t nonzero;
    int canary_ok;
} trk_freed_t;

static pthread_mutex_t trk_mu = PTHREAD_MUTEX_INITIALIZER;
long trk_live;        /* live tracked blocks */
long trk_canary_bad;  /* frees with a damaged canary */
static unsigned long long trk_serial;
#define TRK_LOG 16384
static trk_freed_t trk_log[TRK_LOG];
static size_t trk_nlog; /* frees since trk_mark() */
int trk_quarantine; /* never hand a freed block back to libc */
const void *trk_reuse_target;
static void *trk_stash; /* base of a block held back for reuse */
static size_t trk_stash_size;
/* Blocks withheld from libc stay on this list so a leak checker sees them
 * as reachable (a withheld block is not a leak); the link is stored in the
 * dead header's pad word. */
static unsigned char *trk_held;
long trk_stash_hits; /* mallocs served from the stash */

void trk_mark(void)
{
    pthread_mutex_lock(&trk_mu);
    trk_nlog = 0;
    pthread_mutex_unlock(&trk_mu);
}

#ifdef HSK_OSSL4_TEST_HOOKS
/* Number of logged frees matching (p, size); reports the first match's
 * nonzero count and canary state. */
long trk_freed(const void *p, size_t size, size_t *nonzero,
                      int *canary_ok)
{
    long n = 0;
    size_t i;
    pthread_mutex_lock(&trk_mu);
    for (i = 0; i < trk_nlog; i++) {
        if (trk_log[i].ptr == p && trk_log[i].size == size) {
            if (n == 0) {
                if (nonzero != NULL)
                    *nonzero = trk_log[i].nonzero;
                if (canary_ok != NULL)
                    *canary_ok = trk_log[i].canary_ok;
            }
            n++;
        }
    }
    pthread_mutex_unlock(&trk_mu);
    return n;
}
#endif

static void *trk_wrap(unsigned char *base, size_t n)
{
    trk_hdr_t *hd = (trk_hdr_t *)base;
    unsigned char *user = base + TRK_HDR + TRK_CANARY;
    hd->magic = TRK_MAGIC;
    hd->size = n;
    hd->serial = ++trk_serial;
    hd->pad = 0;
    memset(base + TRK_HDR, TRK_BYTE, TRK_CANARY);
    memset(user, TRK_FILL, n);
    memset(user + n, TRK_BYTE, TRK_CANARY);
    trk_live++;
    return user;
}

void *trk_malloc(size_t n, const char *file, int line)
{
    unsigned char *base;
    (void)file;
    (void)line;
    pthread_mutex_lock(&trk_mu);
    if (trk_stash != NULL && trk_stash_size == n) {
        base = trk_stash;
        trk_stash = NULL;
        trk_stash_size = 0;
        trk_stash_hits++;
    } else {
        base = malloc(TRK_HDR + 2 * TRK_CANARY + n);
        if (base == NULL) {
            pthread_mutex_unlock(&trk_mu);
            return NULL;
        }
    }
    {
        void *u = trk_wrap(base, n);
        pthread_mutex_unlock(&trk_mu);
        return u;
    }
}

void trk_free(void *ptr, const char *file, int line)
{
    unsigned char *user = ptr, *base;
    trk_hdr_t *hd;
    size_t i, nz = 0, n;
    int ok = 1;
    (void)file;
    (void)line;
    if (ptr == NULL)
        return;
    pthread_mutex_lock(&trk_mu);
    base = user - TRK_HDR - TRK_CANARY;
    hd = (trk_hdr_t *)base;
    if (hd->magic != TRK_MAGIC) {
        fprintf(stderr, "foreign free %p\n", ptr);
        trk_canary_bad++;
        pthread_mutex_unlock(&trk_mu);
        return;
    }
    n = hd->size;
    for (i = 0; i < n; i++)
        if (user[i] != 0)
            nz++;
    for (i = 0; i < TRK_CANARY; i++)
        if (base[TRK_HDR + i] != TRK_BYTE || user[n + i] != TRK_BYTE)
            ok = 0;
    if (!ok)
        trk_canary_bad++;
    if (trk_nlog < TRK_LOG) {
        trk_log[trk_nlog].ptr = ptr;
        trk_log[trk_nlog].size = n;
        trk_log[trk_nlog].nonzero = nz;
        trk_log[trk_nlog].canary_ok = ok;
        trk_nlog++;
    }
    trk_live--;
    if (ptr == trk_reuse_target) {
        trk_reuse_target = NULL;
        trk_stash = base;
        trk_stash_size = n;
    } else {
        hd->magic = 0;
        if (!trk_quarantine) {
            free(base);
        } else {
            hd->pad = (size_t)(uintptr_t)trk_held;
            trk_held = base;
        }
    }
    pthread_mutex_unlock(&trk_mu);
}

void *trk_realloc(void *ptr, size_t n, const char *file, int line)
{
    void *np;
    if (ptr == NULL)
        return trk_malloc(n, file, line);
    np = trk_malloc(n, file, line);
    if (np != NULL) {
        size_t old = ((trk_hdr_t *)((unsigned char *)ptr - TRK_HDR -
                                    TRK_CANARY))->size;
        memcpy(np, ptr, old < n ? old : n);
        trk_free(ptr, file, line);
    }
    return np;
}

long live_now(void)
{
    long r;
    pthread_mutex_lock(&trk_mu);
    r = trk_live;
    pthread_mutex_unlock(&trk_mu);
    return r;
}
