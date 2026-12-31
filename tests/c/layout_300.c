/* tests/c/layout_300.c - 3.0 independent layout/prototype probe.
 *
 * Compiled against the single pinned header ONLY
 * (spec/vendor/pkcs11.h - never provider-generated types) plus the
 * shared tests/c/layout_cases.h skeleton: compile
 * with -I spec/vendor -I cbits -DPKCS11_DEPRECATED=1 (the flag exposes
 * the DSA typo spelling asserted below).
 * Part of scripts/test-c-abi.sh (acceptance A01/A02 source/ABI slice).
 *
 * Compile time: scalar widths, struct sizes/offsets, constant values and
 * all 92 CK_FUNCTION_LIST_3_0 positions/prototypes are pinned with
 * _Static_assert. Run time: the probe loads libhaskoki.so (argv[1]),
 * selects interface ("PKCS 11", {3,0}) and checks the REAL 3.0 table.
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

#define LAYOUT_TAG "300"
#include "layout_cases.h"

/* ============ 3.0-pinned extras (aliases, extents, 92 ordinals) ============ */

/* Corrected-family alias pairs: typo/canonical spellings share one value. */
_Static_assert(CKM_SHA3_256_KEY_DERIVE == CKM_SHA3_256_KEY_DERIVATION, "3.0 alias sha3");
_Static_assert(CKM_SHA3_256_KEY_DERIVATION == 0x397UL, "3.0 alias sha3 value");
_Static_assert(CKF_MULTI_MESSGE == CKF_MULTI_MESSAGE, "3.0 alias multi");
_Static_assert(CKF_MULTI_MESSAGE == 0x20UL, "3.0 alias multi value");
_Static_assert(CKM_DSA_PROBABLISTIC_PARAMETER_GEN ==
                  CKM_DSA_PROBABILISTIC_PARAMETER_GEN,
              "3.0 alias dsa");
_Static_assert(CKM_DSA_PROBABILISTIC_PARAMETER_GEN == 0x2003UL, "3.0 alias dsa value");

/* Legacy layout inside the 3.0 headers is still the 68-entry shape. */
_Static_assert(sizeof(CK_FUNCTION_LIST) == 552, "legacy list size in 3.0 hdrs");

/* 3.0 table: 2 version bytes + 6 pad + 92 pointers. */
_Static_assert(sizeof(CK_FUNCTION_LIST_3_0) == 744, "CK_FUNCTION_LIST_3_0 size");
/* The 92 ordinals (shared tables in layout_cases.h, pinned here
 * against the 3.0 list type). */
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
  CK_INTERFACE_PTR iface = NULL;
  CK_FUNCTION_LIST_3_0_PTR tbl30 = NULL;
  CK_RV rv;
  CK_INFO info;
  size_t i;

  if (argc != 2) {
    printf("usage: layout_300 <libhaskoki.so>\n");
    return 2;
  }
  h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  CHECK(h != NULL, "dlopen %s: %s", argv[1], dlerror());
  if (h == NULL) {
    printf("layout_300: %d/%d checks passed\n", g_checks - g_fails, g_checks);
    return 1;
  }
  get_iface = (CK_C_GetInterface)dlsym(h, "C_GetInterface");
  CHECK(get_iface != NULL, "dlsym C_GetInterface");
  if (get_iface == NULL) {
    dlclose(h);
    return 1;
  }

  /* Select interface ("PKCS 11", {3,0}) before initialize (A01/A02). */
  want.major = 3;
  want.minor = 0;
  rv = get_iface((CK_UTF8CHAR_PTR)"PKCS 11", &want, &iface, 0);
  CHECK(rv == CKR_OK, "C_GetInterface 3.0 rv=%lu", (unsigned long)rv);
  CHECK(iface != NULL, "3.0 interface pointer NULL");
  if (iface == NULL) {
    dlclose(h);
    return 1;
  }
  CHECK(iface->flags == 0, "3.0 interface flags=%lu (fork-safe unclaimed)",
        (unsigned long)iface->flags);
  tbl30 = (CK_FUNCTION_LIST_3_0_PTR)iface->pFunctionList;
  CHECK(tbl30 != NULL, "3.0 function list NULL");
  CHECK(haskoki_version_eq(tbl30->version.major, tbl30->version.minor, 3, 0),
        "3.0 table version %u.%u", tbl30->version.major, tbl30->version.minor);

  /* All 92 entries non-NULL. */
  for (i = 0; i < 92; i++) {
    const void *slot = (const char *)tbl30 + 8 + i * sizeof(void *);
    CHECK(slot_nonnull(slot), "3.0 entry %lu is NULL", (unsigned long)i);
  }

  /* Spots through pinned 3.0 offsets (pre-init): discovery works, new
   * functions observe no live interval. */
  memset(&info, 0, sizeof(info));
  rv = tbl30->C_GetInfo(&info);
  CHECK(rv == CKR_OK, "3.0 C_GetInfo rv=%lu", (unsigned long)rv);
  rv = tbl30->C_LoginUser(0, 0, NULL, 0, NULL, 0);
  CHECK(rv == CKR_CRYPTOKI_NOT_INITIALIZED, "3.0 C_LoginUser pre-init rv=%lu",
        (unsigned long)rv);
  rv = tbl30->C_SessionCancel(0, 0);
  CHECK(rv == CKR_CRYPTOKI_NOT_INITIALIZED, "3.0 C_SessionCancel pre-init rv=%lu",
        (unsigned long)rv);

  dlclose(h);
  printf("layout_300: %d/%d checks passed\n", g_checks - g_fails, g_checks);
  if (g_fails) {
    printf("FAIL: layout_300\n");
    return 1;
  }
  printf("PASS: layout_300\n");
  return 0;
}
