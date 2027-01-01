/* tests/c/ossl4_sanitize.c -- native ownership harness for the ossl4 shim.
 *
 * Links the shim object directly (not the shipped module) and drives
 * ownership cases against an exact, independent allocation count.
 *
 *   ossl4_sanitize --mem track|plain --case NAME [--no-arm]
 *   ossl4_sanitize --list
 *
 * --mem track installs a tracking allocator (CRYPTO_set_mem_functions)
 * that counts live blocks, brackets every block with canaries, poisons
 * fresh memory, and logs every free (pointer, size, nonzero user bytes,
 * canary state). The count is independent of the shim's own test
 * bookkeeping. --mem plain leaves the OpenSSL allocator alone so the
 * same cases run under AddressSanitizer.
 *
 * --no-arm runs a case without arming its fault seam; a case whose seam
 * never fires must fail, which proves the seam is what the case tests.
 * The seam-* cases force the BN export and second-derive faults of the
 * three key agreements and check the freed extents.
 *
 * One output line per run:
 *   CASE <name> PASS|FAIL variant=<hooks|prod> mem=<m> live_delta=<n>
 *        target_frees=<n> nonzero=<n> canary_bad=<n> seam_fired=<n>
 *        doublefree=<n> reason=<text>
 * Exit: 0 pass, 1 fail, 2 usage, 70 the shim's exit-time gate.
 */

#include "ossl4_sanitize.h"

int g_track;
int g_noarm;
OSSL_LIB_CTX *g_lib;
OSSL_PROVIDER *g_prov;

const char *g_reason = "";
long g_live_delta;
long g_target_frees;
long g_nonzero;
long g_seam;
long g_doublefree;
#ifdef HSK_OSSL4_TEST_HOOKS
int g_skip_final_ack; /* the exit-gate case leaves its attempt */
#endif

long mark_live(void)
{
    trk_mark();
    return g_track ? live_now() : 0;
}

#ifdef HSK_OSSL4_TEST_HOOKS
#define VARIANT "hooks"
#else
#define VARIANT "prod"
#endif

/* The i-th case over both tables; NULL past the end. */
static const case_t *case_at(size_t i)
{
    if (i < n_common_cases)
        return &common_cases[i];
    i -= n_common_cases;
#ifdef HSK_OSSL4_TEST_HOOKS
    if (i < n_hook_cases)
        return &hook_cases[i];
#endif
    return NULL;
}

static int usage(void)
{
    fprintf(stderr,
            "usage: ossl4_sanitize --mem track|plain --case NAME [--no-arm]\n"
            "       ossl4_sanitize --list\n");
    return 2;
}

/* The shim's constructor initializes libcrypto, which allocates, and
 * libcrypto refuses a new allocator after that. Install the tracker from
 * a constructor that runs first (glibc passes the arguments to it). */
static int g_tracker_installed;

__attribute__((constructor(101))) static void install_tracker(int argc,
                                                             char **argv)
{
    int a;

    for (a = 1; a + 1 < argc; a++)
        if (strcmp(argv[a], "--mem") == 0 && strcmp(argv[a + 1], "track") == 0) {
            g_tracker_installed = CRYPTO_set_mem_functions(
                trk_malloc, trk_realloc, trk_free);
            return;
        }
}

int main(int argc, char **argv)
{
    const char *mem = NULL, *name = NULL;
    const case_t *c = NULL;
    size_t i;
    int pass;
    int a;

    g_argc = argc;
    for (a = 1; a < argc; a++) {
        if (strcmp(argv[a], "--list") == 0) {
            for (i = 0; (c = case_at(i)) != NULL; i++)
                if (!c->hidden)
                    printf("%s\n", c->name);
            return 0;
        } else if (strcmp(argv[a], "--mem") == 0 && a + 1 < argc) {
            mem = argv[++a];
        } else if (strcmp(argv[a], "--case") == 0 && a + 1 < argc) {
            name = argv[++a];
        } else if (strcmp(argv[a], "--no-arm") == 0) {
            g_noarm = 1;
        } else {
            return usage();
        }
    }
    if (mem == NULL || name == NULL)
        return usage();
    if (strcmp(mem, "track") == 0)
        g_track = 1;
    else if (strcmp(mem, "plain") != 0)
        return usage();
    for (i = 0; (c = case_at(i)) != NULL; i++)
        if (strcmp(c->name, name) == 0)
            break;
    if (c == NULL)
        return usage();
    if (c->track_only && !g_track) {
        fprintf(stderr, "case %s needs --mem track\n", name);
        return 2;
    }

    if (g_track && !g_tracker_installed) {
        printf("CASE %s FAIL variant=%s mem=%s live_delta=0 target_frees=0 "
               "nonzero=0 canary_bad=0 seam_fired=0 doublefree=0 "
               "reason=mem-functions-not-installed\n",
               name, VARIANT, mem);
        return 1;
    }

    g_lib = hsk_ossl4_new_ctx();
    if (g_lib != NULL)
        g_prov = hsk_ossl4_load_provider(g_lib, "default");
    if (g_lib == NULL || g_prov == NULL) {
        g_reason = "lib-setup";
    } else {
        c->fn();
    }
#ifdef HSK_OSSL4_TEST_HOOKS
    if (!g_skip_final_ack)
        g_doublefree += hsk_ossl4_test_live_acknowledge();
#endif
    pass = (*g_reason == 0 && trk_canary_bad == 0);
    if (pass && g_doublefree != 0 && strcmp(name, "credit-gone") != 0 &&
        strcmp(name, "address-reuse") != 0)
        pass = 0, g_reason = "unexpected-doublefree";
    if (!pass && *g_reason == 0)
        g_reason = "canary-or-foreign-free";
    printf("CASE %s %s variant=%s mem=%s live_delta=%ld target_frees=%ld "
           "nonzero=%ld canary_bad=%ld seam_fired=%ld doublefree=%ld "
           "reason=%s\n",
           name, pass ? "PASS" : "FAIL", VARIANT, mem, g_live_delta,
           g_target_frees, g_nonzero, trk_canary_bad, g_seam, g_doublefree,
           *g_reason ? g_reason : "ok");
    fflush(stdout);
    if (g_prov != NULL)
        hsk_ossl4_unload_provider(g_prov);
    hsk_ossl4_free_ctx(g_lib);
    OPENSSL_cleanup();
    return pass ? 0 : 1;
}
