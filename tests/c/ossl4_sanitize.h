/* Shared between the files of the ownership harness, ossl4_sanitize*.c. */

#ifndef HSK_OSSL4_SANITIZE_H
#define HSK_OSSL4_SANITIZE_H

#define _POSIX_C_SOURCE 200809L

#include "ossl4_ctx.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/dh.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <limits.h>
#include <stdint.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- tracking allocator and fault controls ----------------------------- */

extern long trk_live;
extern long trk_canary_bad;
extern int trk_quarantine;
extern const void *trk_reuse_target;
extern long trk_stash_hits;

void trk_mark(void);
void *trk_malloc(size_t n, const char *file, int line);
void trk_free(void *ptr, const char *file, int line);
void *trk_realloc(void *ptr, size_t n, const char *file, int line);
long live_now(void);
#ifdef HSK_OSSL4_TEST_HOOKS
long trk_freed(const void *p, size_t size, size_t *nonzero,
               int *canary_ok);
#endif

/* --- case plumbing ---------------------------------------------------- */

extern int g_track;
extern int g_noarm;
extern OSSL_LIB_CTX *g_lib;
extern OSSL_PROVIDER *g_prov;

extern const char *g_reason;
extern long g_live_delta;
extern long g_target_frees;
extern long g_nonzero;
extern long g_seam;
extern long g_doublefree;
#ifdef HSK_OSSL4_TEST_HOOKS
extern int g_skip_final_ack; /* the exit-gate case leaves its attempt */
#endif
extern int g_argc;

#define REQ(cond, msg)                                                      \
    do {                                                                    \
        if (!(cond)) {                                                      \
            g_reason = (msg);                                               \
            return;                                                         \
        }                                                                   \
    } while (0)

/* The allocation-count check: only meaningful with the tracker. */
#define REQ_LIVE(before)                                                    \
    do {                                                                    \
        if (g_track) {                                                      \
            g_live_delta = live_now() - (before);                           \
            REQ(g_live_delta == 0, "trk_live-moved");                       \
        }                                                                   \
    } while (0)

long mark_live(void);

typedef struct {
    const char *name;
    void (*fn)(void);
    int hooks_only;
    int track_only;
    int hidden; /* a negative control: run by name, not listed */
} case_t;

/* --- helpers of the common cases --------------------------------------- */

typedef struct {
    unsigned char *priv;
    size_t privlen;
    unsigned char *peer;
    size_t peerlen;
} seam_keys_t;

void seam_keys_free(seam_keys_t *k);
int priv_der(EVP_PKEY *pkey, unsigned char **der, size_t *len);
EVP_PKEY *gen_from(const char *alg, const char *group);
int dh_pub_bytes(EVP_PKEY *k, unsigned char **out, size_t *len);

extern const case_t common_cases[];
extern const size_t n_common_cases;
#ifdef HSK_OSSL4_TEST_HOOKS
extern const case_t hook_cases[];
extern const size_t n_hook_cases;
#endif

#endif /* HSK_OSSL4_SANITIZE_H */
