/* tests/c/consumer_objectsize.c -- C_GetObjectSize live pins.
 *
 * Drives the routed legacy C_GetObjectSize entry through the built
 * shared module: a data object sizes to the stored-only canonical
 * sum (8-byte class ULong, 1-byte bools, raw value bytes), the size
 * scales with the payload, re-reads are stable, and the
 * resolve+visibility gate refuses loudly (bad object handle,
 * bad session handle, NULL out-pointer).
 *
 * Scenario (legacy table; the entry lives there):
 *   - data object {CLASS, TOKEN=false, PRIVATE=false,
 *     LABEL="size-probe", APPLICATION="obj-size",
 *     VALUE="0123456789abcdef"} sizes to exactly
 *     8+1+1+10+8+16 = 44
 *   - a second object with a 32-byte value sizes 16 higher
 *   - re-reading the first object returns the same size
 *   - NULL pulSize is CKR_ARGUMENTS_BAD
 *   - an unknown object handle is CKR_OBJECT_HANDLE_INVALID
 *   - an unknown session handle is CKR_SESSION_HANDLE_INVALID
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module and drives it through the pinned 2.40
 * headers. Part of scripts/test-consumers.sh and
 * scripts/test-proxy-parity.sh.
 * Usage: consumer_objectsize <path-to-libhaskoki.so>
 */
#define _POSIX_C_SOURCE 200809L

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
/* NULL_PTR comes from the vendored PD header (always defined). */
#include "pkcs11.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_failures = 0;
static int g_isProxy = 0;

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

static char g_cfg_path[256];

static void write_config(void) {
  static const char body[] = "schema_version = 1\n"
                             "profile = \"real-crypto\"\n"
                             "[storage]\n"
                             "kind = \"memory\"\n"
                             "[engine]\n"
                             "kind = \"openssl\"\n"
                             "allow_synthetic_fallback = false\n"
                             "private_library_context = true\n"
                             "[trace]\n"
                             "enabled = false\n";
  char tmpl[] = "/tmp/haskoki-objsize-XXXXXX";
  int fd = mkstemp(tmpl);
  size_t want;
  if (fd < 0) {
    perror("mkstemp");
    exit(2);
  }
  want = sizeof(body) - 1;
  if (write(fd, body, want) != (ssize_t)want) {
    perror("write");
    exit(2);
  }
  close(fd);
  snprintf(g_cfg_path, sizeof(g_cfg_path), "%s", tmpl);
  if (setenv("HASKOKI_CONFIG", g_cfg_path, 1) != 0) {
    perror("setenv");
    exit(2);
  }
}

typedef CK_RV (*fn_open_session)(CK_SLOT_ID, CK_FLAGS, CK_VOID_PTR,
                                CK_NOTIFY, CK_SESSION_HANDLE_PTR);
typedef CK_RV (*fn_close_session)(CK_SESSION_HANDLE);
typedef CK_RV (*fn_create_object)(CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR,
                                 CK_ULONG, CK_OBJECT_HANDLE_PTR);
typedef CK_RV (*fn_get_object_size)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE,
                                   CK_ULONG_PTR);
typedef CK_RV (*fn_get_slot_list)(CK_BBOOL, CK_SLOT_ID_PTR, CK_ULONG_PTR);

static void run_objectsize_scenario(const char *tag, fn_open_session pOpen,
                                   fn_close_session pClose,
                                   fn_create_object pCreate,
                                   fn_get_object_size pSize,
                                   fn_get_slot_list pSlots) {
  CK_SESSION_HANDLE sess = 0;
  CK_OBJECT_CLASS cls = CKO_DATA;
  CK_BBOOL bFalse = CK_FALSE;
  CK_OBJECT_HANDLE h1 = 0, h2 = 0;
  CK_ULONG size = 0, sizeAgain = 0, size2 = 0;
  CK_SLOT_ID slots[8];
  CK_ULONG nslots = 8;
  CK_RV rv;
  static CK_BYTE label1[] = "size-probe";
  static CK_BYTE app1[] = "obj-size";
  static CK_BYTE value1[] = "0123456789abcdef";
  static CK_BYTE value2[] = "0123456789abcdef0123456789abcdef";
  CK_ATTRIBUTE tmpl1[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_TOKEN, &bFalse, sizeof(bFalse) },
    { CKA_PRIVATE, &bFalse, sizeof(bFalse) },
    { CKA_LABEL, label1, sizeof(label1) - 1 },
    { CKA_APPLICATION, app1, sizeof(app1) - 1 },
    { CKA_VALUE, value1, sizeof(value1) - 1 },
  };
  CK_ATTRIBUTE tmpl2[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_TOKEN, &bFalse, sizeof(bFalse) },
    { CKA_PRIVATE, &bFalse, sizeof(bFalse) },
    { CKA_LABEL, label1, sizeof(label1) - 1 },
    { CKA_APPLICATION, app1, sizeof(app1) - 1 },
    { CKA_VALUE, value2, sizeof(value2) - 1 },
  };

  rv = pSlots(CK_FALSE, slots, &nslots);
  CHECK(rv == CKR_OK && nslots >= 1, "%s: slot list", tag);
  rv = pOpen(slots[0], CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &sess);
  CHECK(rv == CKR_OK, "%s: session opens", tag);

  rv = pCreate(sess, tmpl1, 6, &h1);
  CHECK(rv == CKR_OK && h1 != 0, "%s: data object created", tag);

  /* Stored-only canonical sum: 8 (class ULong) + 1 + 1 (bools) +
   * 10 (label) + 8 (application) + 16 (value) = 44. Reported
   * storage defaults are not stored, so they add nothing. */
  size = 0;
  rv = pSize(sess, h1, &size);
  CHECK(rv == CKR_OK && size == 44, "%s: size is 44 (rv=0x%lx size=%lu)",
        tag, (unsigned long)rv, (unsigned long)size);

  /* Stability: a re-read returns the same size. */
  sizeAgain = 0;
  rv = pSize(sess, h1, &sizeAgain);
  CHECK(rv == CKR_OK && sizeAgain == size,
        "%s: size stable across reads", tag);

  /* Scaling: 16 more value bytes size 16 higher. */
  rv = pCreate(sess, tmpl2, 6, &h2);
  CHECK(rv == CKR_OK && h2 != 0, "%s: second object created", tag);
  size2 = 0;
  rv = pSize(sess, h2, &size2);
  CHECK(rv == CKR_OK && size2 == size + 16,
        "%s: size scales with payload (%lu vs %lu)", tag,
        (unsigned long)size2, (unsigned long)size);

  /* Gate refusals: NULL out-pointer, unknown object, unknown session. */
  rv = pSize(sess, h1, NULL_PTR);
  CHECK(rv == CKR_ARGUMENTS_BAD, "%s: NULL out-pointer refused", tag);
  size = 0;
  rv = pSize(sess, 0xFFFFFFFFUL, &size);
  CHECK(rv == CKR_OBJECT_HANDLE_INVALID,
        "%s: unknown object refused (rv=0x%lx)", tag, (unsigned long)rv);
  rv = pSize(0xFFFFFFFEUL, h1, &size);
  CHECK(rv == CKR_SESSION_HANDLE_INVALID,
        "%s: unknown session refused (rv=0x%lx)", tag, (unsigned long)rv);

  rv = pClose(sess);
  CHECK(rv == CKR_OK, "%s: session closes", tag);
}

int main(int argc, char **argv) {
  void *handle;
  CK_C_GetFunctionList pGetList;
  CK_FUNCTION_LIST_PTR legacy = NULL_PTR;
  CK_RV rv;
  const char *topo;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  topo = getenv("HASKOKI_CONSUMER_TOPOLOGY");
  g_isProxy = topo && strcmp(topo, "proxy") == 0;
  printf("topology: %s\n", g_isProxy ? "proxy" : "direct");
  write_config();
  handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!handle) {
    fprintf(stderr, "dlopen failed: %s\n", dlerror());
    return 2;
  }
  pGetList = (CK_C_GetFunctionList)dlsym(handle, "C_GetFunctionList");
  CHECK(pGetList != NULL_PTR, "discovery symbol resolves");
  if (!pGetList) {
    return 2;
  }
  rv = pGetList(&legacy);
  CHECK(rv == CKR_OK && legacy != NULL_PTR, "legacy table fetched");
  if (!legacy) {
    return 2;
  }

  rv = legacy->C_Initialize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Initialize ok (rv=%lu)", (unsigned long)rv);
  if (rv != CKR_OK) {
    return 2;
  }

  run_objectsize_scenario("legacy", legacy->C_OpenSession,
                          legacy->C_CloseSession, legacy->C_CreateObject,
                          legacy->C_GetObjectSize, legacy->C_GetSlotList);

  rv = legacy->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok");

  unlink(g_cfg_path);
  if (g_failures) {
    printf("FAIL: %d check(s) failed\n", g_failures);
    return 1;
  }
  printf("PASS: objectsize consumer\n");
  return 0;
}
