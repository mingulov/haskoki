/* tests/c/layout_310.c - 3.1 independent layout/prototype probe.
 *
 * Compiled against the single pinned header ONLY
 * (spec/vendor/pkcs11.h), never against provider-generated types,
 * plus the shared tests/c/layout_cases.h skeleton:
 * compile with -I spec/vendor -I cbits.
 * Part of scripts/test-c-abi.sh (acceptance A01/A02 source/ABI slice).
 *
 * Interface 3.1 reuses the CK_FUNCTION_LIST_3_0 physical layout: this
 * probe pins the same 92 positions/prototypes as layout_300.c (compiled
 * here against the 3.1 family) and the same 744-byte extent, proving no
 * new 3.1 struct exists or is needed. At run time it selects
 * ("PKCS 11", {3,1}) and checks the REAL table carries version {3,1} in
 * a DISTINCT instance from the 3.0 table.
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

#define LAYOUT_TAG "310"
#include "layout_cases.h"

/* ============ 3.1-pinned extras (aliases, extent, 92 ordinals) ============ */

/* 3.1 alias pairs (same corrected spellings as the 3.0 family). */
_Static_assert(CKM_SHA3_256_KEY_DERIVE == CKM_SHA3_256_KEY_DERIVATION, "3.1 alias sha3");
_Static_assert(CKM_SHA3_256_KEY_DERIVATION == 0x397UL, "3.1 alias sha3 value");
_Static_assert(CKF_MULTI_MESSGE == CKF_MULTI_MESSAGE, "3.1 alias multi");
_Static_assert(CKF_MULTI_MESSAGE == 0x20UL, "3.1 alias multi value");

/* 3.1's table IS the 3.0 layout: same 744-byte extent, same 92 order. */
_Static_assert(sizeof(CK_FUNCTION_LIST_3_0) == 744, "3.1 reuses 3.0 extent");
/* The same 92 ordinals as the 3.0 family (shared tables in
 * layout_cases.h), pinned here against the reused 3.0 list type. */
#define LAYOUT_PIN_FN(idx, name) CHECK_FN(CK_FUNCTION_LIST_3_0, idx, name)
LAYOUT_LEGACY_68(LAYOUT_PIN_FN)
LAYOUT_V30_EXTRA_24(LAYOUT_PIN_FN)
#undef LAYOUT_PIN_FN

/* ============ run-time checks against the loaded module ============ */

static int g_fails = 0;
static int g_checks = 0;

int main(int argc, char **argv) {
  void *h;
  CK_C_GetInterface get_iface;
  CK_VERSION want;
  CK_INTERFACE_PTR iface31 = NULL;
  CK_INTERFACE_PTR iface30 = NULL;
  CK_FUNCTION_LIST_3_0_PTR tbl31 = NULL;
  CK_FUNCTION_LIST_3_0_PTR tbl30 = NULL;
  CK_RV rv;
  CK_INFO info;
  size_t i;

  if (argc != 2) {
    printf("usage: layout_310 <libhaskoki.so>\n");
    return 2;
  }
  h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  CHECK(h != NULL, "dlopen %s: %s", argv[1], dlerror());
  if (h == NULL) {
    printf("layout_310: %d/%d checks passed\n", g_checks - g_fails, g_checks);
    return 1;
  }
  get_iface = (CK_C_GetInterface)dlsym(h, "C_GetInterface");
  CHECK(get_iface != NULL, "dlsym C_GetInterface");
  if (get_iface == NULL) {
    dlclose(h);
    return 1;
  }

  /* Select ("PKCS 11", {3,1}) before initialize: version {3,1} in the
   * provider's 3.1 instance, which must differ from the 3.0 instance. */
  want.major = 3;
  want.minor = 1;
  rv = get_iface((CK_UTF8CHAR_PTR)"PKCS 11", &want, &iface31, 0);
  CHECK(rv == CKR_OK, "C_GetInterface 3.1 rv=%lu", (unsigned long)rv);
  CHECK(iface31 != NULL, "3.1 interface pointer NULL");
  want.major = 3;
  want.minor = 0;
  rv = get_iface((CK_UTF8CHAR_PTR)"PKCS 11", &want, &iface30, 0);
  CHECK(rv == CKR_OK, "C_GetInterface 3.0 rv=%lu", (unsigned long)rv);
  CHECK(iface30 != NULL, "3.0 interface pointer NULL");
  if (iface31 == NULL || iface30 == NULL) {
    dlclose(h);
    return 1;
  }
  tbl31 = (CK_FUNCTION_LIST_3_0_PTR)iface31->pFunctionList;
  tbl30 = (CK_FUNCTION_LIST_3_0_PTR)iface30->pFunctionList;
  CHECK(tbl31 != NULL && tbl30 != NULL, "3.1/3.0 function lists NULL");
  CHECK((const void *)tbl31 != (const void *)tbl30,
        "3.1 table must be a distinct instance from 3.0");
  CHECK(haskoki_version_eq(tbl31->version.major, tbl31->version.minor, 3, 1),
        "3.1 table version %u.%u", tbl31->version.major, tbl31->version.minor);
  CHECK(haskoki_version_eq(tbl30->version.major, tbl30->version.minor, 3, 0),
        "3.0 table version %u.%u", tbl30->version.major, tbl30->version.minor);

  /* All 92 entries of the 3.1 instance non-NULL. */
  for (i = 0; i < 92; i++) {
    const void *slot = (const char *)tbl31 + 8 + i * sizeof(void *);
    CHECK(slot_nonnull(slot), "3.1 entry %lu is NULL", (unsigned long)i);
  }

  /* Spots through pinned 3.1 offsets (pre-init). */
  memset(&info, 0, sizeof(info));
  rv = tbl31->C_GetInfo(&info);
  CHECK(rv == CKR_OK, "3.1 C_GetInfo rv=%lu", (unsigned long)rv);
  CHECK(haskoki_version_eq(info.cryptokiVersion.major,
                           info.cryptokiVersion.minor, 3, 1),
        "info via 3.1 reports %u.%u", info.cryptokiVersion.major,
        info.cryptokiVersion.minor);
  rv = tbl31->C_SessionCancel(0, 0);
  CHECK(rv == CKR_CRYPTOKI_NOT_INITIALIZED, "3.1 C_SessionCancel pre-init rv=%lu",
        (unsigned long)rv);

  dlclose(h);
  printf("layout_310: %d/%d checks passed\n", g_checks - g_fails, g_checks);
  if (g_fails) {
    printf("FAIL: layout_310\n");
    return 1;
  }
  printf("PASS: layout_310\n");
  return 0;
}
