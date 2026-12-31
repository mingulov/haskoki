/* tests/c/roundtrip.h -- private fixture shared by the roundtrip legs.
 *
 * consumer_roundtrip.c is one driver binary split by family (v0.10.0
 * C3 and followup): the driver keeps the prelude, the session legs
 * and main, while roundtrip_digest.c, roundtrip_login.c,
 * roundtrip_keygen.c, roundtrip_sign.c, roundtrip_sign_pqc.c,
 * roundtrip_cipher.c, roundtrip_wrap.c, roundtrip_derive.c,
 * roundtrip_object.c, roundtrip_import.c and roundtrip_keymat.c own
 * their legs verbatim. This header carries what the legs share: the
 * fixture (function table, module handle, topology flag, and the
 * wrap -> derive session/handle handoff), the routed-trampoline
 * typedefs, the CHECKR verdict macro, and the shared failure count.
 * Include AFTER "pkcs11.h" (with the TU's CK_* defines).
 */
#ifndef HASKOKI_ROUNDTRIP_H
#define HASKOKI_ROUNDTRIP_H

/* Routed-digest trampolines: locally declared prototypes (independent
 * consumer; this header deliberately does NOT include cbits headers). */
typedef void *haskoki_crypto_ctx_t;
typedef haskoki_crypto_ctx_t (*fn_crypto_open)(void);
typedef void (*fn_crypto_close)(haskoki_crypto_ctx_t ctx);
typedef CK_RV (*fn_crypto_digest_init)(haskoki_crypto_ctx_t ctx,
                                      CK_SESSION_HANDLE hSession,
                                      CK_MECHANISM_TYPE mech,
                                      CK_BYTE_PTR pParams,
                                      CK_ULONG ulParamsLen);
typedef CK_RV (*fn_crypto_digest)(haskoki_crypto_ctx_t ctx,
                                 CK_SESSION_HANDLE hSession,
                                 CK_BYTE_PTR pData, CK_ULONG ulDataLen,
                                 CK_BYTE_PTR pDigest,
                                 CK_ULONG_PTR pulDigestLen);

/* What the family legs inherit: the loaded table, the dlopen handle
 * (the digest legs dlsym the routed trampolines), the topology flag,
 * and the wrap -> derive handoff (valid after roundtrip_wrap_legs):
 * the shared wrap session plus the derive base keys it minted. */
struct rt_fixture {
  CK_FUNCTION_LIST_PTR f;
  void *handle;
  int isProxy;
  CK_SESSION_HANDLE wsess;
  CK_OBJECT_HANDLE sealedKey;
  CK_OBJECT_HANDLE hkdfBase;
};

void roundtrip_digest_legs(struct rt_fixture *fx);
void roundtrip_login_legs(struct rt_fixture *fx, CK_SESSION_HANDLE sess);
void roundtrip_keygen_legs(struct rt_fixture *fx);
void roundtrip_sign_legs(struct rt_fixture *fx);
void roundtrip_sign_pqc_legs(struct rt_fixture *fx, CK_SESSION_HANDLE ssess);
void roundtrip_cipher_legs(struct rt_fixture *fx);
void roundtrip_random_legs(struct rt_fixture *fx);
void roundtrip_wrap_legs(struct rt_fixture *fx);
void roundtrip_derive_legs(struct rt_fixture *fx);
void roundtrip_objects_legs(struct rt_fixture *fx, CK_SESSION_HANDLE sess);
void roundtrip_objects_close_legs(struct rt_fixture *fx, CK_SESSION_HANDLE sess);
void roundtrip_import_legs(struct rt_fixture *fx, CK_SESSION_HANDLE sess);
void roundtrip_import_close_legs(struct rt_fixture *fx, CK_SESSION_HANDLE sess);
void roundtrip_keymat_legs(struct rt_fixture *fx, CK_SESSION_HANDLE sess);

/* One failure count for the whole binary (defined in the driver). */
extern int g_failures;

#define CHECKR(cond, ...)                                                  \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("routed: FAIL [%s:%d]: ", __FILE__, __LINE__);                \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("routed: ok: ");                                              \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)

#endif /* HASKOKI_ROUNDTRIP_H */
