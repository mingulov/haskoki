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
  struct live l;
  int rc;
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

  /* Revision 1: one hidden mechanism, a delayed List. */
  rc = live_begin(&l, argv[1], "trace-rev",
                  "hide_mechanisms = [\"CKM_RSA_PKCS\"]\n"
                  "delay_ms = [\"C_GetMechanismList:2000\"]\n");
  if (rc != 0) {
    return rc;
  }
  fns = l.fns;

  query_arg qa = {fns->C_GetMechanismList, l.slot, CKR_OK};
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
  write_file(l.rules,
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

  return live_end(&l, "live_trace_rev", argv[1]);
}
