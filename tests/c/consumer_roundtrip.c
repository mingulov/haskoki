/* tests/c/consumer_roundtrip.c - direct-load consumer, fully wired:
 * real session/object/sign/encrypt round-trips plus pinned refusals
 * for the genuinely unrouted calls.
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module (or, in proxy topology, the pkcs11-proxy-ng
 * shim) and drives it through the pinned 3.2 headers:
 *   - REAL digest round-trips via the routed engine:
 *     one-shot/size-query/short-buffer recall over SHA-256, SHA-1
 *     and SHA-512 (FIPS "abc" bytes), multipart update/final flows,
 *     and init/update/final edge codes, on a real session in both
 *     topologies
 *   - the SAME bytes via the routed haskoki_crypto_* trampolines
 *     (Haskell engine path; prototypes redeclared locally, never from
 *     provider headers) and a byte cross-check between both paths
 *     (direct topology only; the shim has no vendor trampolines)
 *   - REAL session and object flows: create/get/
 *     copy/find/destroy incl. visibility, the find cursor, and edge
 *     codes
 *   - PINNED honest refusals for the genuinely unrouted calls
 *     (CKR_FUNCTION_NOT_SUPPORTED from the surviving stubs in
 *     cbits/function_tables.c): no phantom support is claimed, and
 *     any future wiring flips these pins loudly instead of silently
 *   - slot-event no-event behavior + post-finalize state-first ordering
 *
 * Topology: HASKOKI_CONSUMER_TOPOLOGY=proxy selects proxy-mode
 * expectations for handle-carrying calls (CKR_SESSION_HANDLE_INVALID
 * from shim-side session validation - the backend never sees these
 * calls) and skips the routed-trampoline section. Lines prefixed
 * "crypto:"/"routed:" carry topology-specific assertions; all other
 * check lines carry topology-independent assertions over forwarded
 * calls, and the parity script diffs exactly those lines
 * direct-vs-proxied.
 *
 * This TU deliberately includes ONLY the pinned vendor headers plus
 * tests/c/prelude.h and tests/c/roundtrip.h (shared harness prelude
 * and the private leg fixture); it never consumes
 * provider-generated artifacts (enforced by the driver script's
 * independence guard).
 *
 * One driver binary split by family (v0.10.0 C3): this file keeps the
 * prelude, the fixture, and the session/login/keygen/random/object
 * legs; the digest/sign/cipher/wrap/derive legs live in
 * tests/c/roundtrip_<family>.c (see tests/c/roundtrip.h) and run in
 * the original positions.
 *
 * Compile with -Ispec/vendor. Part of
 * scripts/test-consumers.sh and scripts/test-proxy-parity.sh.
 * Usage: consumer_roundtrip <path-to-libhaskoki.so>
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

#include "prelude.h"
#include "roundtrip.h"

/* One failure count for the whole binary (the leg units share it). */
int g_failures = 0;

/* Topology-scoped checks (CHECKC in prelude.h): prefixed so the parity
 * script excludes them (handle-carrying calls legitimately diverge:
 * the backend answers from its direct path while the shim rejects
 * unopened handles first). */
static char g_cfg_path[256];

int main(int argc, char **argv) {
  void *handle;
  CK_C_GetFunctionList pGetList;
  CK_FUNCTION_LIST_PTR f = NULL_PTR;
  CK_RV rv;
  CK_SESSION_HANDLE sess = 0;
  const char *topo;
  int isProxy;
  struct rt_fixture fx;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  topo = getenv("HASKOKI_CONSUMER_TOPOLOGY");
  isProxy = topo && strcmp(topo, "proxy") == 0;
  printf("topology: %s\n", isProxy ? "proxy" : "direct");
  hsk_write_config(g_cfg_path, sizeof(g_cfg_path), "consumer",
                   HSK_DEFAULT_CONFIG, sizeof(HSK_DEFAULT_CONFIG) - 1);
  handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!handle) {
    fprintf(stderr, "dlopen failed: %s\n", dlerror());
    return 2;
  }
  pGetList = (CK_C_GetFunctionList)dlsym(handle, "C_GetFunctionList");
  CHECK(pGetList != NULL, "C_GetFunctionList resolves");
  rv = pGetList(&f);
  CHECK(rv == CKR_OK && f, "function list fetches");
  rv = f->C_Initialize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Initialize ok");

  fx.f = f;
  fx.handle = handle;
  fx.isProxy = isProxy;
  fx.wsess = 0;
  fx.sealedKey = 0;
  fx.hkdfBase = 0;
  roundtrip_digest_legs(&fx);

  /* ---- sessions are real; the rest stays pinned ----
   * Direct: sessions open/close against the routed engine; the calls
   * below still return CKR_FUNCTION_NOT_SUPPORTED from the remaining
   * stubs - no sessions meant no objects/login/keygen/sign/encrypt,
   * and now the survivors are exactly the genuinely unrouted calls.
   * Proxy: handle-free calls forward the same refusal; handle-
   * carrying calls are rejected pre-forward with
   * CKR_SESSION_HANDLE_INVALID (shim session validation). */
  rv = f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                        NULL_PTR, &sess);
  if (rv == CKR_SLOT_ID_INVALID) {
    /* Proxy slot ids are remapped (observed: backend 0 -> proxy 1),
     * so retry with the discovered id when slot 0 misses. */
    CK_SLOT_ID psl[8];
    CK_ULONG pn = 8;
    if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
      rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                            NULL_PTR, NULL_PTR, &sess);
    }
  }
  CHECK(rv == CKR_OK && sess != 0, "OpenSession RW ok");
  /* Sessions are open, so InitToken refuses without mutating
   * (the full lifecycle lives in consumer_provisioning.c). The
   * label honors the 32-byte caller contract and the slot-0
   * stability anchor, so the refusal is SESSION_EXISTS (an
   * off-anchor label would refuse earlier, on the arguments). */
  {
    CK_UTF8CHAR rtlabel[32];
    memset(rtlabel, ' ', sizeof(rtlabel));
    memcpy(rtlabel, "haskoki-demo", 12);
    rv = f->C_InitToken(0, (CK_UTF8CHAR_PTR) "5678", 4, rtlabel);
    if (!isProxy) {
      CHECK(rv == CKR_SESSION_EXISTS, "InitToken with sessions refuses");
    } else {
      if (rv == CKR_SLOT_ID_INVALID) {
        CK_SLOT_ID psl[8];
        CK_ULONG pn = 8;
        if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
          rv = f->C_InitToken(psl[0], (CK_UTF8CHAR_PTR) "5678", 4, rtlabel);
        }
      }
      CHECK(rv == CKR_SESSION_EXISTS, "InitToken with sessions refuses");
    }
  }
  roundtrip_login_legs(&fx, sess);
  roundtrip_keygen_legs(&fx);
  roundtrip_sign_legs(&fx);
  roundtrip_cipher_legs(&fx);
  roundtrip_random_legs(&fx);
  roundtrip_wrap_legs(&fx);
  roundtrip_derive_legs(&fx);
  roundtrip_objects_legs(&fx, sess);
  roundtrip_import_legs(&fx, sess);
  roundtrip_keymat_legs(&fx, sess);
  roundtrip_import_close_legs(&fx, sess);
  roundtrip_objects_close_legs(&fx, sess);
  rv = f->C_CloseSession(sess);
  CHECKC(rv == CKR_OK, "CloseSession ok");
  rv = f->C_CloseSession(sess);
  CHECKC(rv == CKR_SESSION_HANDLE_INVALID, "double close invalid");

  /* ---- slot-event no-event + post-finalize state-first ---- */
  {
    CK_SLOT_ID sl = 0xDEADUL;
    rv = f->C_WaitForSlotEvent(CKF_DONT_BLOCK, &sl, NULL_PTR);
    CHECK(rv == CKR_NO_EVENT && sl == 0xDEADUL,
          "nonblocking wait reports NO_EVENT, slot untouched");
  }
  rv = f->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok");
  rv = f->C_OpenSession(0, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &sess);
  CHECK(rv == CKR_CRYPTOKI_NOT_INITIALIZED,
        "post-finalize OpenSession needs init (state first)");

  dlclose(handle);
  unlink(g_cfg_path);
  if (g_failures == 0) {
    printf("PASS: consumer_roundtrip (%s)\n", argv[1]);
    return 0;
  }
  printf("FAILURES: %d\n", g_failures);
  return 1;
}
