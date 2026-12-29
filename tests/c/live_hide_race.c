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

#define CHECK(cond, ...)                                                   \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("FAIL [%s:%d]: ", __FILE__, __LINE__);                        \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("ok: ");                                                      \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)

static char g_cfg[64], g_live[80];

static void write_file(const char *path, const char *text) {
  FILE *f = fopen(path, "w");
  if (!f || fputs(text, f) < 0 || fclose(f) != 0) {
    perror(path);
    exit(2);
  }
}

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
  void *handle;
  CK_C_GetFunctionList pGetList;
  CK_FUNCTION_LIST_PTR fns = 0;
  CK_RV rv;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }

  char tmpl[] = "/tmp/haskoki-race-XXXXXX";
  int fd = mkstemp(tmpl);
  if (fd < 0) {
    perror("mkstemp");
    return 2;
  }
  close(fd);
  snprintf(g_cfg, sizeof(g_cfg), "%s", tmpl);
  snprintf(g_live, sizeof(g_live), "%s.live", tmpl);
  char body[256];
  snprintf(body, sizeof(body),
           "schema_version = 1\n[control]\nfile = \"%s\"\n"
           "[trace]\nenabled = true\n",
           g_live);
  write_file(g_cfg, body);
  setenv("HASKOKI_CONFIG", g_cfg, 1);
  write_file(g_live,
             "hide_mechanisms = [\"CKM_RSA_PKCS\"]\n"
             "delay_ms = [\"C_GetMechanismList:200\"]\n");

  handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  CHECK(handle != 0, "dlopen module");
  if (!handle) {
    fprintf(stderr, "dlerror: %s\n", dlerror());
    return 1;
  }
  pGetList = (CK_C_GetFunctionList)dlsym(handle, "C_GetFunctionList");
  CHECK(pGetList != 0, "dlsym C_GetFunctionList");
  if (!pGetList) {
    return 1;
  }

  rv = pGetList(&fns);
  CHECK(rv == CKR_OK && fns != 0, "C_GetFunctionList ok");
  rv = fns->C_Initialize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Initialize ok (rv=%lu)", rv);

  CK_SLOT_ID slots[16];
  CK_ULONG slot_count = 16;
  rv = fns->C_GetSlotList(CK_TRUE, slots, &slot_count);
  CHECK(rv == CKR_OK && slot_count > 0, "discover one slot");
  if (rv != CKR_OK || !slot_count) {
    fns->C_Finalize(NULL_PTR);
    return 1;
  }

  for (int round = 0; round < 10; round++) {
    query_arg a = {fns->C_GetMechanismList, slots[0], 0};
    query_arg b = {fns->C_GetMechanismList, slots[0], 0};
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

  rv = fns->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok (rv=%lu)", rv);

  unlink(g_cfg);
  unlink(g_live);
  dlclose(handle);

  if (g_failures == 0) {
    printf("PASS: live_hide_race (%s)\n", argv[1]);
    return 0;
  }
  printf("FAIL: live_hide_race (%d failures)\n", g_failures);
  return 1;
}
