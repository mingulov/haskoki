/* tests/c/live_keygen_gate.c - a delayed generation meets one revision.
 *
 * A 3072-bit RSA generation enters while the mechanism is enabled but
 * only 2048-bit keys generate (revision 1), sleeps through its delay,
 * and wakes after a live set removed the mechanism and allowed 3072
 * bits (revision 2, loaded by a poke call). Every revision forbids the
 * call, so it must refuse with CKR_MECHANISM_INVALID and create
 * nothing: the gate re-checks the mechanism against the same settings
 * it takes the allowlist from. A second scenario covers symmetric
 * keys the same way. No timing is asserted; the delay only overlaps
 * the call with the edit.
 *
 * The standard surface is reached through the pinned 2.40 headers +
 * C_GetFunctionList only.
 *
 * Compile with -Ispec/vendor. Part of
 * scripts/test-control-events.sh.
 * Usage: live_keygen_gate <path-to-libhaskoki.so>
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

typedef struct gen_arg {
  CK_FUNCTION_LIST_PTR fns;
  CK_SESSION_HANDLE session;
  CK_RV rv;
} gen_arg;

static void *gen_thread(void *arg) {
  gen_arg *ga = (gen_arg *)arg;
  CK_MECHANISM mech = {CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0};
  CK_ULONG bits = 3072;
  CK_BYTE exp[] = {0x01, 0x00, 0x01};
  CK_BBOOL no = CK_FALSE;
  CK_ATTRIBUTE pub[] = {
    {CKA_TOKEN, &no, sizeof(no)},
    {CKA_MODULUS_BITS, &bits, sizeof(bits)},
    {CKA_PUBLIC_EXPONENT, exp, sizeof(exp)},
  };
  CK_ATTRIBUTE priv[] = {
    {CKA_TOKEN, &no, sizeof(no)},
  };
  CK_OBJECT_HANDLE hpub = CK_INVALID_HANDLE, hpriv = CK_INVALID_HANDLE;
  ga->rv = ga->fns->C_GenerateKeyPair(ga->session, &mech, pub, 3, priv, 1,
                                      &hpub, &hpriv);
  return 0;
}

static CK_ULONG object_count(CK_FUNCTION_LIST_PTR fns, CK_SESSION_HANDLE s) {
  CK_OBJECT_HANDLE found[64];
  CK_ULONG n = 0;
  if (fns->C_FindObjectsInit(s, NULL_PTR, 0) != CKR_OK) return 9999;
  if (fns->C_FindObjects(s, found, 64, &n) != CKR_OK) n = 9999;
  fns->C_FindObjectsFinal(s);
  return n;
}

typedef struct sym_arg {
  CK_FUNCTION_LIST_PTR fns;
  CK_SESSION_HANDLE session;
  CK_RV rv;
} sym_arg;

static void *sym_thread(void *arg) {
  sym_arg *sa = (sym_arg *)arg;
  CK_MECHANISM mech = {CKM_AES_KEY_GEN, NULL_PTR, 0};
  CK_ULONG len = 32;
  CK_BBOOL no = CK_FALSE;
  CK_ATTRIBUTE tmpl[] = {
    {CKA_TOKEN, &no, sizeof(no)},
    {CKA_VALUE_LEN, &len, sizeof(len)},
  };
  CK_OBJECT_HANDLE hkey = CK_INVALID_HANDLE;
  sa->rv = sa->fns->C_GenerateKey(sa->session, &mech, tmpl, 2, &hkey);
  return 0;
}

static void poke(CK_FUNCTION_LIST_PTR fns) {
  CK_SLOT_ID probe[16];
  CK_ULONG nprobe = 16;
  CK_RV rv = fns->C_GetSlotList(CK_TRUE, probe, &nprobe);
  CHECK(rv == CKR_OK, "poke loads the new revision");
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

  char tmpl[] = "/tmp/haskoki-keygen-gate-XXXXXX";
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
  /* Revision 1: the mechanism is there, but only 2048-bit keys. */
  write_file(g_live,
             "mechanisms = [\"CKM_RSA_PKCS_KEY_PAIR_GEN\"]\n"
             "gen_rsa_sizes = [\"2048\"]\n"
             "delay_ms = [\"C_GenerateKeyPair:2000\"]\n");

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

  CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
  rv = fns->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                          NULL_PTR, NULL_PTR, &session);
  CHECK(rv == CKR_OK, "open session");
  if (rv != CKR_OK) {
    fns->C_Finalize(NULL_PTR);
    return 1;
  }
  CK_ULONG before = object_count(fns, session);

  gen_arg ga = {fns, session, CKR_OK};
  pthread_t th;
  if (pthread_create(&th, 0, gen_thread, &ga) != 0) {
    fns->C_Finalize(NULL_PTR);
    return 2;
  }
  /* Let the generation enter and sleep; the delay overlaps the edit. */
  usleep(500000);
  /* Revision 2: 3072 bits allowed, but the mechanism is gone. */
  write_file(g_live,
             "mechanisms = []\n"
             "gen_rsa_sizes = [\"3072\"]\n"
             "delay_ms = [\"C_GenerateKeyPair:2000\"]\n");
  /* A poke call loads revision 2 before the generation wakes. */
  poke(fns);
  pthread_join(th, NULL);
  CHECK(ga.rv == CKR_MECHANISM_INVALID, "delayed generation refused (rv=%lu)",
        ga.rv);
  CHECK(object_count(fns, session) == before, "nothing was created");

  /* The same shape for symmetric keys: an AES generation enters
   * while its mechanism stands and wakes after its removal. */
  write_file(g_live,
             "mechanisms = [\"CKM_AES_KEY_GEN\"]\n"
             "delay_ms = [\"C_GenerateKey:2000\"]\n");
  poke(fns);
  CK_ULONG before_sym = object_count(fns, session);
  sym_arg sa = {fns, session, CKR_OK};
  pthread_t th_sym;
  if (pthread_create(&th_sym, 0, sym_thread, &sa) != 0) {
    fns->C_Finalize(NULL_PTR);
    return 2;
  }
  usleep(500000);
  write_file(g_live,
             "mechanisms = []\n"
             "delay_ms = [\"C_GenerateKey:2000\"]\n");
  poke(fns);
  pthread_join(th_sym, NULL);
  CHECK(sa.rv == CKR_MECHANISM_INVALID,
        "delayed symmetric generation refused (rv=%lu)", sa.rv);
  CHECK(object_count(fns, session) == before_sym, "nothing was created");

  rv = fns->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok (rv=%lu)", rv);

  unlink(g_cfg);
  unlink(g_live);
  dlclose(handle);

  if (g_failures == 0) {
    printf("PASS: live_keygen_gate (%s)\n", argv[1]);
    return 0;
  }
  printf("FAIL: live_keygen_gate (%d failures)\n", g_failures);
  return 1;
}
