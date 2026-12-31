/* tests/c/layout_320.c - 3.2 independent layout/prototype probe.
 *
 * Compiled against the single pinned header ONLY
 * (spec/vendor), never against provider-generated types,
 * plus the shared tests/c/layout_cases.h skeleton:
 * compile with -I spec/vendor -I cbits.
 * Part of scripts/test-c-abi.sh (acceptance A01/A02 source/ABI slice).
 *
 * Compile time: scalar widths, struct sizes/offsets (incl. CK_INTERFACE
 * and CK_ASYNC_DATA), constant values and all 104
 * CK_FUNCTION_LIST_3_2 positions/prototypes are pinned.
 * Run time: interface-list/discovery matrix, dual-version-table
 * isolation (two clients holding different versioned tables
 * simultaneously), and the lifecycle-aware 3.2 stub policy.
 */

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
#include "pkcs11.h"
#include "abi_probe.h"

#include <dlfcn.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define LAYOUT_TAG "320"
#include "layout_cases.h"

/* ============ 3.2-pinned extras (structs, aliases, extents, 104 ordinals) ============ */

_Static_assert(sizeof(CK_ASYNC_DATA) == 40, "CK_ASYNC_DATA size");
_Static_assert(offsetof(CK_ASYNC_DATA, ulVersion) == 0, "async.version");
_Static_assert(offsetof(CK_ASYNC_DATA, pValue) == 8, "async.value");
_Static_assert(offsetof(CK_ASYNC_DATA, ulValue) == 16, "async.valuelen");
_Static_assert(offsetof(CK_ASYNC_DATA, hObject) == 24, "async.object");
_Static_assert(offsetof(CK_ASYNC_DATA, hAdditionalObject) == 32, "async.object2");

_Static_assert(CKS_LAST_VALIDATION_OK == 0x1UL, "CKS_LAST_VALIDATION_OK");
/* 3.2 alias pairs. */
_Static_assert(CKM_SHA3_256_KEY_DERIVE == CKM_SHA3_256_KEY_DERIVATION, "3.2 alias sha3");
_Static_assert(CKM_SHA3_256_KEY_DERIVATION == 0x397UL, "3.2 alias sha3 value");
_Static_assert(CK_SP800_108_COUNTER == CK_SP800_108_OPTIONAL_COUNTER, "3.2 alias sp800");
_Static_assert(CK_SP800_108_OPTIONAL_COUNTER == 0x2UL, "3.2 alias sp800 value");

/* 3.2 table: 2 version bytes + 6 pad + 104 pointers. */
_Static_assert(sizeof(CK_FUNCTION_LIST_3_2) == 840, "CK_FUNCTION_LIST_3_2 size");
_Static_assert(sizeof(CK_FUNCTION_LIST_3_0) == 744, "3.0 extent in 3.2 hdrs");
_Static_assert(sizeof(CK_FUNCTION_LIST) == 552, "legacy extent in 3.2 hdrs");
/* The 104 ordinals (shared tables in layout_cases.h, pinned here
 * against the 3.2 list type). */
#define LAYOUT_PIN_FN(idx, name) CHECK_FN(CK_FUNCTION_LIST_3_2, idx, name)
LAYOUT_LEGACY_68(LAYOUT_PIN_FN)
LAYOUT_V30_EXTRA_24(LAYOUT_PIN_FN)
LAYOUT_V32_EXTRA_12(LAYOUT_PIN_FN)
#undef LAYOUT_PIN_FN

/* ============ run-time checks against the loaded module ============ */

static int g_fails = 0;
static int g_checks = 0;

int main(int argc, char **argv) {
  void *h;
  CK_C_GetInterfaceList get_list;
  CK_C_GetInterface get_iface;
  CK_ULONG count = 0;
  CK_RV rv;
  CK_INTERFACE got[4];
  CK_VERSION want;
  CK_INTERFACE_PTR i30 = NULL;
  CK_INTERFACE_PTR i31 = NULL;
  CK_INTERFACE_PTR i32 = NULL;
  CK_INTERFACE_PTR idef = NULL;
  CK_FUNCTION_LIST_3_0_PTR tbl30 = NULL;
  CK_FUNCTION_LIST_3_2_PTR tbl32 = NULL;
  CK_INFO info30;
  CK_INFO info32;
  CK_OBJECT_HANDLE key = 0;
  CK_ULONG ctlen = 0;
  size_t i;
  /* Canary-guarded short buffer: [canary][1 entry][canary]. */
  unsigned char guarded[16 + sizeof(CK_INTERFACE) + 16];
  CK_INTERFACE_PTR one = (CK_INTERFACE_PTR)(guarded + 16);

  if (argc != 2) {
    printf("usage: layout_320 <libhaskoki.so>\n");
    return 2;
  }
  h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  CHECK(h != NULL, "dlopen %s: %s", argv[1], dlerror());
  if (h == NULL) {
    printf("layout_320: %d/%d checks passed\n", g_checks - g_fails, g_checks);
    return 1;
  }
  get_list = (CK_C_GetInterfaceList)dlsym(h, "C_GetInterfaceList");
  get_iface = (CK_C_GetInterface)dlsym(h, "C_GetInterface");
  CHECK(get_list != NULL, "dlsym C_GetInterfaceList");
  CHECK(get_iface != NULL, "dlsym C_GetInterface");
  if (get_list == NULL || get_iface == NULL) {
    dlclose(h);
    return 1;
  }

  /* ---- interface-list matrix (A01, pre-init) ---- */
  rv = get_list(NULL, &count);
  CHECK(rv == CKR_OK, "list NULL rv=%lu", (unsigned long)rv);
  CHECK(count == 3, "list count=%lu, want 3", (unsigned long)count);
  rv = get_list(NULL, NULL);
  CHECK(rv == CKR_ARGUMENTS_BAD, "list NULL count rv=%lu", (unsigned long)rv);

  haskoki_canary_fill(guarded, 16);
  haskoki_canary_fill(guarded + 16 + sizeof(CK_INTERFACE), 16);
  memset(one, 0xCC, sizeof(*one));
  count = 1;
  rv = get_list(one, &count);
  CHECK(rv == CKR_BUFFER_TOO_SMALL, "list short rv=%lu", (unsigned long)rv);
  CHECK(count == 3, "list short count=%lu", (unsigned long)count);
  CHECK(haskoki_canary_check(guarded, 16) &&
            haskoki_canary_check(guarded + 16 + sizeof(CK_INTERFACE), 16),
        "list short-buffer overrun");
  {
    int untouched = 1;
    size_t k;
    for (k = 0; k < sizeof(*one); k++) {
      if (((unsigned char *)one)[k] != 0xCC) {
        untouched = 0;
      }
    }
    CHECK(untouched, "list short-buffer wrote output");
  }

  memset(got, 0xCC, sizeof(got));
  count = 4;
  rv = get_list(got, &count);
  CHECK(rv == CKR_OK, "list exact rv=%lu", (unsigned long)rv);
  CHECK(count == 3, "list exact count=%lu", (unsigned long)count);
  for (i = 0; i < 3; i++) {
    CHECK(strcmp((const char *)got[i].pInterfaceName, "PKCS 11") == 0,
          "iface %lu name", (unsigned long)i);
    CHECK(got[i].flags == 0, "iface %lu flags=%lu", (unsigned long)i,
          (unsigned long)got[i].flags);
    CHECK(got[i].pFunctionList != NULL, "iface %lu list NULL", (unsigned long)i);
  }

  /* ---- interface selection matrix (A02) ---- */
  want.major = 3;
  want.minor = 0;
  rv = get_iface((CK_UTF8CHAR_PTR)"PKCS 11", &want, &i30, 0);
  CHECK(rv == CKR_OK, "get 3.0 rv=%lu", (unsigned long)rv);
  want.major = 3;
  want.minor = 1;
  rv = get_iface((CK_UTF8CHAR_PTR)"PKCS 11", &want, &i31, 0);
  CHECK(rv == CKR_OK, "get 3.1 rv=%lu", (unsigned long)rv);
  want.major = 3;
  want.minor = 2;
  rv = get_iface((CK_UTF8CHAR_PTR)"PKCS 11", &want, &i32, 0);
  CHECK(rv == CKR_OK, "get 3.2 rv=%lu", (unsigned long)rv);
  rv = get_iface(NULL, NULL, &idef, 0);
  CHECK(rv == CKR_OK, "get default rv=%lu", (unsigned long)rv);
  if (i30 == NULL || i31 == NULL || i32 == NULL || idef == NULL) {
    dlclose(h);
    return 1;
  }
  CHECK(idef->pFunctionList == i32->pFunctionList, "default must be 3.2");
  rv = get_iface((CK_UTF8CHAR_PTR)"PKCS 11", NULL, &idef, 0);
  CHECK(rv == CKR_OK && idef->pFunctionList == i32->pFunctionList,
        "name-only lookup must be 3.2");
  rv = get_iface((CK_UTF8CHAR_PTR)"No Such Interface", NULL, &idef, 0);
  CHECK(rv == CKR_ARGUMENTS_BAD, "unknown name rv=%lu", (unsigned long)rv);
  want.major = 9;
  want.minor = 9;
  rv = get_iface((CK_UTF8CHAR_PTR)"PKCS 11", &want, &idef, 0);
  CHECK(rv == CKR_ARGUMENTS_BAD, "unknown version rv=%lu", (unsigned long)rv);
  want.major = 2;
  want.minor = 40;
  rv = get_iface((CK_UTF8CHAR_PTR)"PKCS 11", &want, &idef, 0);
  CHECK(rv == CKR_ARGUMENTS_BAD, "legacy version via GetInterface rv=%lu",
        (unsigned long)rv);
  rv = get_iface((CK_UTF8CHAR_PTR)"PKCS 11", NULL, &idef,
                 CKF_INTERFACE_FORK_SAFE);
  CHECK(rv == CKR_ARGUMENTS_BAD, "unadvertised-flag lookup rv=%lu",
        (unsigned long)rv);
  rv = get_iface((CK_UTF8CHAR_PTR)"PKCS 11", NULL, NULL, 0);
  CHECK(rv == CKR_ARGUMENTS_BAD, "NULL out-param rv=%lu", (unsigned long)rv);

  /* ---- dual-version-table isolation ---- */
  tbl30 = (CK_FUNCTION_LIST_3_0_PTR)i30->pFunctionList;
  tbl32 = (CK_FUNCTION_LIST_3_2_PTR)i32->pFunctionList;
  CHECK((const void *)tbl30 != (const void *)tbl32, "3.0/3.2 share an instance");
  CHECK(haskoki_version_eq(tbl30->version.major, tbl30->version.minor, 3, 0),
        "3.0 version %u.%u", tbl30->version.major, tbl30->version.minor);
  CHECK(haskoki_version_eq(tbl32->version.major, tbl32->version.minor, 3, 2),
        "3.2 version %u.%u", tbl32->version.major, tbl32->version.minor);
  for (i = 0; i < 104; i++) {
    const void *slot = (const char *)tbl32 + 8 + i * sizeof(void *);
    CHECK(slot_nonnull(slot), "3.2 entry %lu is NULL", (unsigned long)i);
  }
  /* Use both tables: selecting one must not change the other's context. */
  memset(&info30, 0, sizeof(info30));
  memset(&info32, 0, sizeof(info32));
  rv = tbl30->C_GetInfo(&info30);
  CHECK(rv == CKR_OK, "3.0 C_GetInfo rv=%lu", (unsigned long)rv);
  rv = tbl32->C_GetInfo(&info32);
  CHECK(rv == CKR_OK, "3.2 C_GetInfo rv=%lu", (unsigned long)rv);
  CHECK(haskoki_version_eq(tbl30->version.major, tbl30->version.minor, 3, 0),
        "3.0 version moved");
  CHECK(haskoki_version_eq(tbl32->version.major, tbl32->version.minor, 3, 2),
        "3.2 version moved");
  CHECK(haskoki_version_eq(info30.cryptokiVersion.major,
                           info30.cryptokiVersion.minor, 3, 0),
        "info via 3.0 reports %u.%u", info30.cryptokiVersion.major,
        info30.cryptokiVersion.minor);
  CHECK(haskoki_version_eq(info32.cryptokiVersion.major,
                           info32.cryptokiVersion.minor, 3, 2),
        "info via 3.2 reports %u.%u", info32.cryptokiVersion.major,
        info32.cryptokiVersion.minor);

  /* ---- lifecycle-aware 3.2 entries: pre -> live -> pre ----
   * (encapsulate is ROUTED: a NULL mechanism is an argument
   * error on a live token, never NOT_SUPPORTED). */
  rv = tbl32->C_EncapsulateKey(0, NULL, 0, NULL, 0, NULL, &ctlen, &key);
  CHECK(rv == CKR_CRYPTOKI_NOT_INITIALIZED, "encaps pre-init rv=%lu",
        (unsigned long)rv);
  rv = tbl32->C_Initialize(NULL);
  CHECK(rv == CKR_OK, "init via 3.2 rv=%lu", (unsigned long)rv);
  rv = tbl32->C_EncapsulateKey(0, NULL, 0, NULL, 0, NULL, &ctlen, &key);
  CHECK(rv == CKR_ARGUMENTS_BAD, "encaps live rv=%lu",
        (unsigned long)rv);
  CHECK(haskoki_version_eq(tbl30->version.major, tbl30->version.minor, 3, 0),
        "3.0 version moved across init");
  rv = tbl32->C_Finalize(NULL);
  CHECK(rv == CKR_OK, "finalize via 3.2 rv=%lu", (unsigned long)rv);
  rv = tbl32->C_EncapsulateKey(0, NULL, 0, NULL, 0, NULL, &ctlen, &key);
  CHECK(rv == CKR_CRYPTOKI_NOT_INITIALIZED, "encaps post-finalize rv=%lu",
        (unsigned long)rv);

  dlclose(h);
  printf("layout_320: %d/%d checks passed\n", g_checks - g_fails, g_checks);
  if (g_fails) {
    printf("FAIL: layout_320\n");
    return 1;
  }
  printf("PASS: layout_320\n");
  return 0;
}
