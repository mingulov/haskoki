/* tests/c/live_hide_race.c - concurrent hide rows keep their own ordinal.
 *
 * Two threads issue C_GetMechanismList size queries while one mechanism
 * hides behind a delay. Each query's hide row must carry that query's own
 * call number, not the counter's latest: the driver (python, in
 * scripts/test-control-events.sh) pairs the rows of each round and asserts
 * the pair's ordinals differ. No timing is asserted here; the delay only
 * overlaps the two calls.
 *
 * The standard surface is reached through the pinned 2.40 headers +
 * C_GetFunctionList only.
 *
 * Compile with -Ispec/vendor. Part of
 * scripts/test-control-events.sh.
 * Usage: live_hide_race <path-to-libhaskoki.so>
 */
#define _GNU_SOURCE

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#include "pkcs11.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_failures = 0;

#include "live_common.h"

typedef struct query_arg {
  CK_C_GetMechanismList fn;
  CK_SLOT_ID slot;
  CK_RV rv;
} query_arg;

static void *query_thread(void *arg) {
  query_arg *qa = (query_arg *)arg;
  CK_ULONG count = 0;
  qa->rv = qa->fn(qa->slot, NULL_PTR, &count);
  return 0;
}

int main(int argc, char **argv) {
  struct live l;
  int rc;
  CK_FUNCTION_LIST_PTR fns = 0;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }

  rc = live_begin(&l, argv[1], "race",
                  "hide_mechanisms = [\"CKM_RSA_PKCS\"]\n"
                  "delay_ms = [\"C_GetMechanismList:200\"]\n");
  if (rc != 0) {
    return rc;
  }
  fns = l.fns;

  for (int round = 0; round < 10; round++) {
    query_arg a = {fns->C_GetMechanismList, l.slot, 0};
    query_arg b = {fns->C_GetMechanismList, l.slot, 0};
    pthread_t ta, tb;
    if (pthread_create(&ta, 0, query_thread, &a) != 0 ||
        pthread_create(&tb, 0, query_thread, &b) != 0) {
      fns->C_Finalize(NULL_PTR);
      return 2;
    }
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);
    CHECK(a.rv == CKR_OK && b.rv == CKR_OK, "round %d: both queries ok", round);
    if (g_failures) {
      fns->C_Finalize(NULL_PTR);
      return 1;
    }
  }

  return live_end(&l, "live_hide_race", argv[1]);
}
