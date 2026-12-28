/* An async digest through the public PKCS#11 3.2 table: submit on an
 * explicit async session, poll C_AsyncComplete until it delivers, then
 * cancel a second job before it finishes. The live control file sets
 * async_pending_polls = 2, so the first job answers CKR_PENDING twice
 * before CKR_OK; without the setting the default is 1.
 *
 * Build and run, from the repository (the headers are the OASIS 3.2 ones):
 *   cc -Ispec/vendor -o async-pending examples/async-pending/async-pending.c -ldl
 *   ./async-pending "$HASKOKI_MODULE"
 * The program writes its own configuration to a temporary directory and
 * points HASKOKI_CONFIG at it; memory storage keeps no files behind.
 */
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
#include "pkcs11.h"

static CK_FUNCTION_LIST_3_2 *p11;

static void check(CK_RV rv, CK_RV want, const char *what) {
  if (rv != want) {
    fprintf(stderr, "async-pending: %s: got CKR 0x%lx, want 0x%lx\n",
            what, (unsigned long)rv, (unsigned long)want);
    exit(1);
  }
  printf("async-pending: %-28s CKR 0x%lx\n", what, (unsigned long)rv);
}

static const CK_BYTE sha256_abc[32] = {
  0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
  0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
  0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
  0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};

static void write_file(const char *path, const char *text) {
  FILE *file = fopen(path, "w");
  if (file == NULL || fputs(text, file) < 0 || fclose(file) != 0) {
    fprintf(stderr, "async-pending: cannot write %s\n", path);
    exit(2);
  }
}

int main(int argc, char **argv) {
  const char *module = argc > 1 ? argv[1] : getenv("HASKOKI_MODULE");
  CK_VERSION v32 = {3, 2};
  CK_INTERFACE *iface = NULL;
  CK_C_GetInterface get_interface;
  CK_SLOT_ID slots[16];
  CK_ULONG nslots = 16;
  CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
  CK_MECHANISM mechanism = {CKM_SHA256, NULL, 0};
  CK_BYTE input[] = {'a', 'b', 'c'};
  CK_BYTE digest[32];
  CK_ULONG length;
  CK_ASYNC_DATA result;
  char dir[] = "/tmp/haskoki-async-pending-XXXXXX";
  char config[256], live[256], text[512];
  void *dl;

  if (module == NULL) {
    fprintf(stderr, "usage: async-pending MODULE\n");
    return 2;
  }
  if (mkdtemp(dir) == NULL) {
    fprintf(stderr, "async-pending: cannot make a temporary directory\n");
    return 2;
  }
  snprintf(config, sizeof(config), "%s/haskoki.toml", dir);
  snprintf(live, sizeof(live), "%s/live.toml", dir);
  snprintf(text, sizeof(text),
           "schema_version = 1\n"
           "[tokens]\n"
           "labels = [\"haskoki-demo\"]\n"
           "so_pins = [\"5678\"]\n"
           "user_pins = [\"1234\"]\n"
           "[storage]\n"
           "kind = \"memory\"\n"
           "[control]\n"
           "file = \"%s\"\n",
           live);
  write_file(config, text);
  write_file(live, "async_pending_polls = 2\n");
  if (setenv("HASKOKI_CONFIG", config, 1) != 0) {
    fprintf(stderr, "async-pending: cannot set HASKOKI_CONFIG\n");
    return 2;
  }

  dl = dlopen(module, RTLD_NOW);
  if (dl == NULL) {
    fprintf(stderr, "async-pending: %s\n", dlerror());
    return 2;
  }
  get_interface = (CK_C_GetInterface)dlsym(dl, "C_GetInterface");
  if (get_interface == NULL) {
    fprintf(stderr, "async-pending: the module has no PKCS#11 3.x interface\n");
    return 2;
  }
  check(get_interface((CK_UTF8CHAR *)"PKCS 11", &v32, &iface, 0),
        CKR_OK, "the 3.2 interface");
  p11 = iface->pFunctionList;
  check(p11->C_Initialize(NULL), CKR_OK, "C_Initialize");
  check(p11->C_GetSlotList(CK_TRUE, slots, &nslots), CKR_OK, "slot list");
  if (nslots == 0) {
    fprintf(stderr, "async-pending: no token\n");
    return 1;
  }
  check(p11->C_OpenSession(slots[0],
                           CKF_SERIAL_SESSION | CKF_RW_SESSION | CKF_ASYNC_SESSION,
                           NULL, NULL, &session),
        CKR_OK, "async session");
  check(p11->C_DigestInit(session, &mechanism), CKR_OK, "C_DigestInit");
  memset(digest, 0, sizeof(digest));
  length = sizeof(digest);
  check(p11->C_Digest(session, input, sizeof(input), digest, &length),
        CKR_PENDING, "C_Digest submits");
  memset(&result, 0, sizeof(result));
  check(p11->C_AsyncComplete(session, (CK_UTF8CHAR *)"C_Digest", &result),
        CKR_PENDING, "first poll still pending");
  check(p11->C_AsyncComplete(session, (CK_UTF8CHAR *)"C_Digest", &result),
        CKR_PENDING, "second poll still pending");
  check(p11->C_AsyncComplete(session, (CK_UTF8CHAR *)"C_Digest", &result),
        CKR_OK, "third poll delivers");
  if (result.ulValue != sizeof(digest) ||
      memcmp(digest, sha256_abc, sizeof(digest)) != 0) {
    fprintf(stderr, "async-pending: wrong digest bytes\n");
    return 1;
  }
  printf("async-pending: digest of \"abc\" matches SHA-256\n");

  check(p11->C_DigestInit(session, &mechanism), CKR_OK, "second C_DigestInit");
  memset(digest, 0xa5, sizeof(digest));
  length = sizeof(digest);
  check(p11->C_Digest(session, input, sizeof(input), digest, &length),
        CKR_PENDING, "second job submits");
  check(p11->C_SessionCancel(session, CKF_DIGEST), CKR_OK, "cancel the job");
  memset(&result, 0, sizeof(result));
  check(p11->C_AsyncComplete(session, (CK_UTF8CHAR *)"C_Digest", &result),
        CKR_OPERATION_NOT_INITIALIZED, "nothing delivers later");
  if (digest[0] != 0xa5 || digest[sizeof(digest) - 1] != 0xa5) {
    fprintf(stderr, "async-pending: canceled bytes were written\n");
    return 1;
  }
  check(p11->C_CloseSession(session), CKR_OK, "C_CloseSession");
  check(p11->C_Finalize(NULL), CKR_OK, "C_Finalize");
  puts("async-pending: PASS (completion and cancellation)");
  return 0;
}
