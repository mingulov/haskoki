/* tests/c/live_trace_rev.c - delayed rows carry both revisions.
 *
 * A C_GetMechanismList call enters under revision 1 (hiding
 * CKM_RSA_PKCS) and sleeps through its delay. The main thread waits
 * for the call's entry-time delay row in the trace - the deterministic
 * proof that the call entered - then edits the file (revision 2, one
 * more hidden mechanism) and pokes so revision 2 loads before the
 * call wakes. The call's hide rows must carry the entry ordinal and
 * entry revision alongside the deciding revision. The driver (python,
 * in scripts/test-control-events.sh) asserts the mixed row. No timing
 * is asserted; the poll has a generous timeout and its expiry fails.
 *
 * The standard surface is reached through the pinned 2.40 headers +
 * C_GetFunctionList only.
 *
 * Compile with -Ispec/vendor. Part of
 * scripts/test-control-events.sh.
 * Usage: live_trace_rev <path-to-libhaskoki.so>
 * Environment: HASKOKI_TRACE points at the trace file.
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

/* The entry-time delay row proves the query entered before the edit. */
static int await_delay_row(const char *trace) {
  for (int i = 0; i < 600; i++) {
    FILE *f = fopen(trace, "r");
    if (f) {
      char line[2048];
      while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "\"rule_kind\":\"delay_ms\"") &&
            strstr(line, "\"function\":\"C_GetMechanismList\"")) {
          fclose(f);
          return 1;
        }
      }
      fclose(f);
    }
    usleep(100000);
  }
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
  const char *trace = getenv("HASKOKI_TRACE");
  if (!trace) {
    fprintf(stderr, "HASKOKI_TRACE is not set\n");
    return 2;
  }

  char tmpl[] = "/tmp/haskoki-trace-rev-XXXXXX";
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
  /* Revision 1: one hidden mechanism, a delayed List. */
  write_file(g_live,
             "hide_mechanisms = [\"CKM_RSA_PKCS\"]\n"
             "delay_ms = [\"C_GetMechanismList:2000\"]\n");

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

  query_arg qa = {fns->C_GetMechanismList, slots[0], CKR_OK};
  pthread_t th;
  if (pthread_create(&th, 0, query_thread, &qa) != 0) {
    fns->C_Finalize(NULL_PTR);
    return 2;
  }
  CHECK(await_delay_row(trace), "the query entered before the edit");
  if (g_failures) {
    pthread_join(th, NULL);
    fns->C_Finalize(NULL_PTR);
    return 1;
  }
  /* Revision 2: one more hidden mechanism. */
  write_file(g_live,
             "hide_mechanisms = [\"CKM_RSA_PKCS\", \"CKM_SHA256\"]\n"
             "delay_ms = [\"C_GetMechanismList:2000\"]\n");
  /* A poke call loads revision 2 before the query wakes. */
  {
    CK_SLOT_ID probe[16];
    CK_ULONG nprobe = 16;
    rv = fns->C_GetSlotList(CK_TRUE, probe, &nprobe);
    CHECK(rv == CKR_OK, "poke loads revision 2");
  }
  pthread_join(th, NULL);
  CHECK(qa.rv == CKR_OK, "the delayed query succeeds (rv=%lu)", qa.rv);

  rv = fns->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok (rv=%lu)", rv);

  unlink(g_cfg);
  unlink(g_live);
  dlclose(handle);

  if (g_failures == 0) {
    printf("PASS: live_trace_rev (%s)\n", argv[1]);
    return 0;
  }
  printf("FAIL: live_trace_rev (%d failures)\n", g_failures);
  return 1;
}
