/* tests/c/consumer_context_auth.c - WP02b: per-use context-specific
 * authentication (CKA_ALWAYS_AUTHENTICATE / CKU_CONTEXT_SPECIFIC) matrix
 * through the public C ABI.
 *
 * The implemented policy (core/Haskoki/Operation.hs gateDataCall,
 * grantAdmitsPending; core/Haskoki/Session.hs loginAttempt;
 * core/Haskoki/Transition.hs planLogin/planSessionCancel/
 * invalidateStaleGrant/logoutTransition; ffi terminateSlotDelta) is
 * pinned at the model level by tests/model/OperationSpec.hs
 * (caseGate, caseHasAuthPendingOp, caseSecondPendingInitRefused,
 * caseCancelDropsPendingAuth, caseGrantTwoKey, casePremature) and
 * tests/model/SessionSpec.hs (caseContextGrant, caseContextEligible,
 * casePinLockout). This consumer qualifies the same contract end to end
 * with real marked-key DATA USE, never stopping at the context login:
 *
 *   C1  marked one-shot sign succeeds after C_Login(CKU_CONTEXT_SPECIFIC)
 *       (RFC 4231 test case 6 HMAC-SHA256 known answer); the op ends.
 *   C2  replay: a fresh init of the same key without a new context login
 *       denies CKR_USER_NOT_LOGGED_IN and terminates (no output); a late
 *       grant finds nothing pending (CKR_OPERATION_NOT_INITIALIZED,
 *       refused before PIN evaluation: no attempt consumed).
 *   C3  next key: a grant spent on key A never authorizes key B; B then
 *       succeeds under its own grant (bytes = unmarked twin reference).
 *   C4  multipart: the grant spends on the first SignUpdate; later
 *       updates and the final proceed; bytes are the known answer.
 *   C5  query (NULL output) and short buffer (CKR_BUFFER_TOO_SMALL) keep
 *       the authorization for the retry, one-shot and final; the spent
 *       grant does not survive into the next operation.
 *   C6  two-session isolation: an idle session takes no grant while a
 *       sibling holds the pending op; a grant on session 1 never
 *       authorizes session 2's pending op on the same key.
 *   C7  a plain digest runs beside a held grant without spending it;
 *       the marked op then succeeds.
 *   C8  while a grant is outstanding a second marked init refuses
 *       CKR_OPERATION_ACTIVE (verify and sign re-init) without
 *       disturbing the bound op (bytes prove key A, not B).
 *   C9  ambiguity: two pending marked ops take no grant.
 *   C10 terminal failure (NULL-argument data call) retires the grant
 *       (DIRECT-ONLY, invent:-scoped: the proxy shim normalizes NULL
 *       input, so the failing call never reaches the module).
 *   C11 C_SessionCancel: an unrelated mask keeps the grant; the sign
 *       mask (and the zero mask) retire it.
 *   C12 a context-PIN miss bumps the user counter without granting;
 *       the correct context PIN then grants and clears the counter.
 *   C14 a marked key is private, also when the template does not say so;
 *       the mark never fits CKA_PRIVATE=false or a public key.
 *   C15-C17 generated, imported and unwrapped marked keys: the mark
 *       reads back and every use needs its own context login.
 *   C18 combined sign-encrypt and decrypt-verify with one marked side.
 *   C19 CKA_ALLOWED_MECHANISMS refuses unlisted mechanisms at every
 *       init, wrap, unwrap and derive.
 *   C13 context-PIN lockout (LAST: the token is this process's fresh
 *       in-memory token directly, a fresh per-scenario daemon behind the
 *       proxy): the locking miss performs the full logout transition -
 *       every session public, pending marked ops on BOTH sessions
 *       retired, private session keys destroyed, user/context logins
 *       PIN_LOCKED - then the SO restores the user PIN (C_InitPIN, the
 *       policy's recovery path) and the per-use contract works again.
 *
 * Every case asserts the exact CKR, the exact output bytes on success,
 * and an untouched output canary on every refusal.
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module (or the pkcs11-proxy-ng shim in proxy
 * topology) and drives it through the pinned 3.2 headers. The config is
 * hermetic (single default token, memory storage, real OpenSSL engine),
 * the same serving shape as the proxy parity backend.
 *
 * This TU deliberately includes ONLY the pinned vendor headers; it never
 * consumes provider-generated artifacts (enforced by the driver script's
 * independence guard).
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh and
 * scripts/test-proxy-parity.sh.
 * Usage: consumer_context_auth <path-to-libhaskoki.so>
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
static int g_checks = 0;
static int g_isProxy = 0;
/* Line prefix: "" for forwarded-call lines (diffed by the proxy parity
 * driver); "invent: " inside the DIRECT-ONLY leg (diff-excluded,
 * asserted strictly direct, skipped loud behind the proxy). */
static const char *g_pfx = "";

#define CHECK(cond, ...)                                                   \
  do {                                                                     \
    g_checks++;                                                            \
    if (!(cond)) {                                                         \
      printf("%sFAIL [%s:%d]: ", g_pfx, __FILE__, __LINE__);               \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("%sok: ", g_pfx);                                             \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)

/* Expect an exact CKR; the message carries the observed code on failure. */
#define EXPECT_RV(call, want, msg)                                         \
  do {                                                                     \
    CK_RV rv_ = (call);                                                    \
    CHECK(rv_ == (CK_RV)(want), "%s (want 0x%lx, got 0x%lx)", msg,         \
          (unsigned long)(want), (unsigned long)rv_);                      \
  } while (0)

static CK_FUNCTION_LIST_3_2_PTR F = NULL_PTR;
static CK_SLOT_ID g_slot = 0;
static char g_cfg_path[256];

static const CK_UTF8CHAR kUserPin[] = "1234";
static const CK_UTF8CHAR kSoPin[] = "5678";
static const CK_UTF8CHAR kBadPin[] = "9999";

/* RFC 4231 test case 6: HMAC-SHA-256, 131-byte 0xaa key. */
static const char kMsgA[] =
    "Test Using Larger Than Block-Size Key - Hash Key First";
static const CK_BYTE kMacA[32] = {
    0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26,
    0xaa, 0xcb, 0xf5, 0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28,
    0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f, 0x0e, 0xe3, 0x7f, 0x54};
/* FIPS 180-2 SHA-256("abc"). */
static const CK_BYTE kSha256Abc[32] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
    0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
    0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};

static CK_BYTE g_keyA[131];
static CK_BYTE g_keyB[32];
static CK_BYTE g_macB[32]; /* reference via the unmarked twin of B */

#define CANARY 0xEE
#define SIG_CAP 64

static void fill(CK_BYTE *b, size_t n) { memset(b, CANARY, n); }

static int untouched(const CK_BYTE *b, size_t n) {
  size_t i;
  for (i = 0; i < n; i++) {
    if (b[i] != CANARY) {
      return 0;
    }
  }
  return 1;
}

static void write_config(void) {
  static const char body[] = "schema_version = 1\n"
                             "[storage]\n"
                             "kind = \"memory\"\n"
                             "[trace]\n"
                             "enabled = false\n";
  char tmpl[] = "/tmp/haskoki-ctxauth-XXXXXX";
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

static CK_SESSION_HANDLE open_rw(const char *tag) {
  CK_SESSION_HANDLE s = 0;
  CK_RV rv = F->C_OpenSession(g_slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                              NULL_PTR, NULL_PTR, &s);
  CHECK(rv == CKR_OK && s != 0, "%s: RW session opens", tag);
  return s;
}

static CK_RV ctx_login(CK_SESSION_HANDLE s, const CK_UTF8CHAR *pin) {
  return F->C_Login(s, CKU_CONTEXT_SPECIFIC, (CK_UTF8CHAR_PTR)pin,
                    (CK_ULONG)strlen((const char *)pin));
}

/* Private session HMAC key; marked = CKA_ALWAYS_AUTHENTICATE. */
static CK_OBJECT_HANDLE make_key(CK_SESSION_HANDLE s, const CK_BYTE *val,
                                 CK_ULONG len, CK_BBOOL marked,
                                 const char *tag) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  CK_OBJECT_HANDLE h = 0;
  CK_ATTRIBUTE t[] = {
      {CKA_CLASS, &cls, sizeof(cls)},
      {CKA_KEY_TYPE, &kt, sizeof(kt)},
      {CKA_VALUE, (CK_VOID_PTR)val, len},
      {CKA_TOKEN, &no, sizeof(no)},
      {CKA_PRIVATE, &yes, sizeof(yes)},
      {CKA_SIGN, &yes, sizeof(yes)},
      {CKA_VERIFY, &yes, sizeof(yes)},
      {CKA_ALWAYS_AUTHENTICATE, &marked, sizeof(marked)},
  };
  CK_RV rv = F->C_CreateObject(s, t, sizeof(t) / sizeof(t[0]), &h);
  CHECK(rv == CKR_OK && h != 0, "%s: key created", tag);
  return h;
}

static CK_RV sign_init(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k) {
  CK_MECHANISM m = {CKM_SHA256_HMAC, NULL_PTR, 0};
  return F->C_SignInit(s, &m, k);
}

static CK_RV verify_init(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k) {
  CK_MECHANISM m = {CKM_SHA256_HMAC, NULL_PTR, 0};
  return F->C_VerifyInit(s, &m, k);
}

static CK_RV sign_msg_a(CK_SESSION_HANDLE s, CK_BYTE *out, CK_ULONG *len) {
  return F->C_Sign(s, (CK_BYTE_PTR)kMsgA, (CK_ULONG)(sizeof(kMsgA) - 1), out,
                   len);
}

/* A data call that must refuse with `want` and leave the output canary. */
static void sign_refused(CK_SESSION_HANDLE s, CK_RV want, const char *tag) {
  CK_BYTE out[SIG_CAP];
  CK_ULONG len = sizeof(out);
  CK_RV rv;
  fill(out, sizeof(out));
  rv = sign_msg_a(s, out, &len);
  CHECK(rv == want, "%s: C_Sign refuses (want 0x%lx, got 0x%lx)", tag,
        (unsigned long)want, (unsigned long)rv);
  CHECK(untouched(out, sizeof(out)), "%s: no signature bytes written", tag);
}

/* A full one-shot sign that must succeed with exactly `expect`. */
static void sign_exact(CK_SESSION_HANDLE s, const CK_BYTE *expect,
                       const char *tag) {
  CK_BYTE out[SIG_CAP];
  CK_ULONG len = sizeof(out);
  CK_RV rv;
  fill(out, sizeof(out));
  rv = sign_msg_a(s, out, &len);
  CHECK(rv == CKR_OK, "%s: C_Sign ok (got 0x%lx)", tag, (unsigned long)rv);
  CHECK(len == 32 && memcmp(out, expect, 32) == 0,
        "%s: signature bytes exact", tag);
  CHECK(untouched(out + 32, sizeof(out) - 32), "%s: no write past length",
        tag);
}

static CK_FLAGS token_flags(void) {
  CK_TOKEN_INFO ti;
  memset(&ti, 0, sizeof(ti));
  if (F->C_GetTokenInfo(g_slot, &ti) != CKR_OK) {
    return (CK_FLAGS)~(CK_FLAGS)0;
  }
  return ti.flags;
}

static CK_STATE session_state(CK_SESSION_HANDLE s) {
  CK_SESSION_INFO si;
  memset(&si, 0, sizeof(si));
  if (F->C_GetSessionInfo(s, &si) != CKR_OK) {
    return (CK_STATE)~(CK_STATE)0;
  }
  return si.state;
}

static const CK_BYTE kP256[] = {0x06, 0x08, 0x2a, 0x86, 0x48,
                                0xce, 0x3d, 0x03, 0x01, 0x07};

/* A session key pair; `marked` goes on the private half. */
static CK_RV make_pair(CK_SESSION_HANDLE s, CK_MECHANISM_TYPE type,
                       CK_BBOOL priv, CK_BBOOL marked, CK_BBOOL pubMarked,
                       CK_OBJECT_HANDLE *hPub, CK_OBJECT_HANDLE *hPriv) {
  CK_MECHANISM m = {type, NULL_PTR, 0};
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_ULONG bits = 2048;
  CK_ATTRIBUTE pubT[] = {{CKA_TOKEN, &no, sizeof(no)},
                         {CKA_EC_PARAMS, (CK_VOID_PTR)kP256, sizeof(kP256)},
                         {CKA_ALWAYS_AUTHENTICATE, &yes, sizeof(yes)}};
  CK_ATTRIBUTE prvT[] = {{CKA_TOKEN, &no, sizeof(no)},
                         {CKA_ALWAYS_AUTHENTICATE, &marked, sizeof(marked)},
                         {CKA_PRIVATE, &priv, sizeof(priv)},
                         {CKA_SIGN_RECOVER, &yes, sizeof(yes)}};
  CK_ULONG nPrv = 3;
  if (type == CKM_RSA_PKCS_KEY_PAIR_GEN) {
    pubT[1].type = CKA_MODULUS_BITS;
    pubT[1].pValue = &bits;
    pubT[1].ulValueLen = sizeof(bits);
    nPrv = 4;
  }
  return F->C_GenerateKeyPair(s, &m, pubT, pubMarked ? 3 : 2, prvT,
                              priv == (CK_BBOOL)2 ? 2 : nPrv, hPub, hPriv);
}

static int marked_attr(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h) {
  CK_BBOOL b = 2;
  CK_ATTRIBUTE a = {CKA_ALWAYS_AUTHENTICATE, &b, sizeof(b)};
  return F->C_GetAttributeValue(s, h, &a, 1) == CKR_OK && b == CK_TRUE;
}

/* The key-policy legs around private keys and the other init families. */
static void other_uses(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE kA) {
  CK_OBJECT_HANDLE pub = 0, prv = 0;
  CK_BYTE out[256], data[32];
  CK_ULONG len;
  memset(data, 0x31, sizeof(data));

  /* ---- C14: the mark needs a private object ---- */
  EXPECT_RV(make_pair(s, CKM_EC_KEY_PAIR_GEN, CK_FALSE, CK_TRUE, CK_FALSE,
                      &pub, &prv),
            CKR_TEMPLATE_INCONSISTENT, "C14: mark on a CKA_PRIVATE=false key");
  EXPECT_RV(make_pair(s, CKM_EC_KEY_PAIR_GEN, (CK_BBOOL)2, CK_TRUE, CK_FALSE,
                      &pub, &prv),
            CKR_OK, "C14: mark without CKA_PRIVATE");
  {
    CK_BBOOL isPrivate = CK_FALSE;
    CK_ATTRIBUTE a = {CKA_PRIVATE, &isPrivate, sizeof(isPrivate)};
    EXPECT_RV(F->C_GetAttributeValue(s, prv, &a, 1), CKR_OK, "C14: read back");
    CHECK(isPrivate == CK_TRUE && marked_attr(s, prv),
          "C14: such a key is private and keeps the mark");
  }
  EXPECT_RV(make_pair(s, CKM_EC_KEY_PAIR_GEN, CK_TRUE, CK_TRUE, CK_TRUE, &pub,
                      &prv),
            CKR_TEMPLATE_INCONSISTENT, "C14: mark on a public key");

  /* ---- C15: generated EC private key ---- */
  EXPECT_RV(make_pair(s, CKM_EC_KEY_PAIR_GEN, CK_TRUE, CK_TRUE, CK_FALSE, &pub,
                      &prv),
            CKR_OK, "C15: marked EC pair");
  CHECK(marked_attr(s, prv), "C15: private half reports the mark");
  {
    CK_MECHANISM ec = {CKM_ECDSA, NULL_PTR, 0};
    CK_BBOOL no = CK_FALSE;
    CK_ATTRIBUTE drop = {CKA_ALWAYS_AUTHENTICATE, &no, sizeof(no)};
    CHECK(F->C_SetAttributeValue(s, prv, &drop, 1) != CKR_OK,
          "C15: the mark cannot be removed");
    EXPECT_RV(F->C_SignInit(s, &ec, prv), CKR_OK, "C15: sign init");
    len = sizeof(out);
    EXPECT_RV(F->C_Sign(s, data, sizeof(data), out, &len),
              CKR_USER_NOT_LOGGED_IN, "C15: sign without the context login");
    EXPECT_RV(F->C_SignInit(s, &ec, prv), CKR_OK, "C15: sign re-init");
    EXPECT_RV(ctx_login(s, kUserPin), CKR_OK, "C15: grant");
    len = sizeof(out);
    EXPECT_RV(F->C_Sign(s, data, sizeof(data), out, &len), CKR_OK,
              "C15: sign under the grant");
  }

  /* ---- C16: imported private key ---- */
  {
    CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
    CK_KEY_TYPE kt = CKK_EC;
    CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
    CK_MECHANISM ec = {CKM_ECDSA, NULL_PTR, 0};
    CK_ATTRIBUTE t[] = {
        {CKA_CLASS, &cls, sizeof(cls)},
        {CKA_KEY_TYPE, &kt, sizeof(kt)},
        {CKA_EC_PARAMS, (CK_VOID_PTR)kP256, sizeof(kP256)},
        {CKA_VALUE, data, sizeof(data)},
        {CKA_TOKEN, &no, sizeof(no)},
        {CKA_PRIVATE, &yes, sizeof(yes)},
        {CKA_SIGN, &yes, sizeof(yes)},
        {CKA_ALWAYS_AUTHENTICATE, &yes, sizeof(yes)},
    };
    CK_OBJECT_HANDLE imp = 0;
    EXPECT_RV(F->C_CreateObject(s, t, 8, &imp), CKR_OK, "C16: marked import");
    CHECK(marked_attr(s, imp), "C16: import reports the mark");
    EXPECT_RV(F->C_SignInit(s, &ec, imp), CKR_OK, "C16: sign init");
    EXPECT_RV(ctx_login(s, kUserPin), CKR_OK, "C16: grant");
    len = sizeof(out);
    EXPECT_RV(F->C_Sign(s, data, sizeof(data), out, &len), CKR_OK,
              "C16: imported key signs under the grant");
    t[5].pValue = &no;
    EXPECT_RV(F->C_CreateObject(s, t, 8, &imp), CKR_TEMPLATE_INCONSISTENT,
              "C16: marked import with CKA_PRIVATE=false");
  }

  /* ---- C17: RSA decrypt, sign-recover and unwrap ---- */
  EXPECT_RV(make_pair(s, CKM_RSA_PKCS_KEY_PAIR_GEN, CK_TRUE, CK_TRUE, CK_FALSE,
                      &pub, &prv),
            CKR_OK, "C17: marked RSA pair");
  {
    CK_MECHANISM rsa = {CKM_RSA_PKCS, NULL_PTR, 0};
    CK_BYTE ct[256], pt[256];
    CK_ULONG ctLen = sizeof(ct), ptLen = sizeof(pt);
    EXPECT_RV(F->C_EncryptInit(s, &rsa, pub), CKR_OK, "C17: encrypt init");
    EXPECT_RV(F->C_Encrypt(s, data, sizeof(data), ct, &ctLen), CKR_OK,
              "C17: public encrypt needs no context login");
    EXPECT_RV(F->C_DecryptInit(s, &rsa, prv), CKR_OK, "C17: decrypt init");
    EXPECT_RV(F->C_Decrypt(s, ct, ctLen, pt, &ptLen), CKR_USER_NOT_LOGGED_IN,
              "C17: decrypt without the context login");
    EXPECT_RV(F->C_DecryptInit(s, &rsa, prv), CKR_OK, "C17: decrypt re-init");
    EXPECT_RV(ctx_login(s, kUserPin), CKR_OK, "C17: decrypt grant");
    ptLen = sizeof(pt);
    EXPECT_RV(F->C_Decrypt(s, ct, ctLen, pt, &ptLen), CKR_OK,
              "C17: decrypt under the grant");
    CHECK(ptLen == 32 && memcmp(pt, data, 32) == 0, "C17: plaintext");
    EXPECT_RV(F->C_SignRecoverInit(s, &rsa, prv), CKR_OK,
              "C17: sign-recover init");
    EXPECT_RV(ctx_login(s, kUserPin), CKR_OK, "C17: sign-recover grant");
    len = sizeof(out);
    EXPECT_RV(F->C_SignRecover(s, data, sizeof(data), out, &len), CKR_OK,
              "C17: sign-recover under the grant");
    EXPECT_RV(F->C_SignRecoverInit(s, &rsa, prv), CKR_OK,
              "C17: sign-recover re-init");
    len = sizeof(out);
    EXPECT_RV(F->C_SignRecover(s, data, sizeof(data), out, &len),
              CKR_USER_NOT_LOGGED_IN, "C17: sign-recover without a grant");
  }
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE aes = CKK_AES;
    CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
    CK_BYTE val[32], wrapped[64];
    CK_ULONG wLen = sizeof(wrapped);
    CK_MECHANISM kw = {CKM_AES_KEY_WRAP, NULL_PTR, 0};
    CK_ATTRIBUTE wt[] = {
        {CKA_CLASS, &cls, sizeof(cls)},   {CKA_KEY_TYPE, &aes, sizeof(aes)},
        {CKA_VALUE, val, sizeof(val)},    {CKA_TOKEN, &no, sizeof(no)},
        {CKA_PRIVATE, &yes, sizeof(yes)}, {CKA_WRAP, &yes, sizeof(yes)},
        {CKA_UNWRAP, &yes, sizeof(yes)},  {CKA_EXTRACTABLE, &yes, sizeof(yes)},
        {CKA_ENCRYPT, &yes, sizeof(yes)}, {CKA_DECRYPT, &yes, sizeof(yes)},
    };
    CK_ATTRIBUTE ut[] = {
        {CKA_CLASS, &cls, sizeof(cls)},   {CKA_KEY_TYPE, &aes, sizeof(aes)},
        {CKA_TOKEN, &no, sizeof(no)},     {CKA_PRIVATE, &yes, sizeof(yes)},
        {CKA_ALWAYS_AUTHENTICATE, &yes, sizeof(yes)},
        {CKA_ENCRYPT, &yes, sizeof(yes)},
    };
    CK_OBJECT_HANDLE w = 0, u = 0;
    CK_MECHANISM ecb = {CKM_AES_ECB, NULL_PTR, 0};
    memset(val, 0x42, sizeof(val));
    EXPECT_RV(F->C_CreateObject(s, wt, 10, &w), CKR_OK, "C17: wrapping key");
    EXPECT_RV(F->C_WrapKey(s, &kw, w, w, wrapped, &wLen), CKR_OK, "C17: wrap");
    EXPECT_RV(F->C_UnwrapKey(s, &kw, w, wrapped, wLen, ut, 6, &u), CKR_OK,
              "C17: marked unwrap");
    CHECK(marked_attr(s, u), "C17: unwrapped key reports the mark");
    EXPECT_RV(F->C_EncryptInit(s, &ecb, u), CKR_OK, "C17: use init");
    len = sizeof(out);
    EXPECT_RV(F->C_Encrypt(s, data, sizeof(data), out, &len),
              CKR_USER_NOT_LOGGED_IN, "C17: unwrapped key needs the grant");
    ut[3].pValue = &no;
    EXPECT_RV(F->C_UnwrapKey(s, &kw, w, wrapped, wLen, ut, 6, &u),
              CKR_TEMPLATE_INCONSISTENT, "C17: marked unwrap, not private");

    /* ---- C18: combined calls, one marked side each ---- */
    {
      CK_BYTE iv[16] = {0};
      CK_MECHANISM cbc = {CKM_AES_CBC, iv, sizeof(iv)};
      CK_MECHANISM hmac = {CKM_SHA256_HMAC, NULL_PTR, 0};
      CK_BYTE ct[64];
      CK_ULONG ctLen = sizeof(ct);
      EXPECT_RV(F->C_SignInit(s, &hmac, kA), CKR_OK, "C18: marked sign init");
      EXPECT_RV(ctx_login(s, kUserPin), CKR_OK, "C18: grant");
      EXPECT_RV(F->C_EncryptInit(s, &cbc, w), CKR_OK, "C18: encrypt init");
      EXPECT_RV(F->C_SignEncryptUpdate(s, data, sizeof(data), ct, &ctLen),
                CKR_OK, "C18: sign-encrypt under the grant");
      len = sizeof(out);
      EXPECT_RV(F->C_SignFinal(s, out, &len), CKR_OK, "C18: sign final");
      ctLen = sizeof(ct);
      EXPECT_RV(F->C_EncryptFinal(s, ct, &ctLen), CKR_OK, "C18: encrypt final");
    }
    {
      CK_MECHANISM hmac = {CKM_SHA256_HMAC, NULL_PTR, 0};
      CK_BYTE pt[64];
      CK_ULONG ptLen = sizeof(pt);
      EXPECT_RV(F->C_VerifyInit(s, &hmac, kA), CKR_OK, "C18: marked verify");
      EXPECT_RV(ctx_login(s, kUserPin), CKR_OK, "C18: verify grant");
      EXPECT_RV(F->C_DecryptInit(s, &ecb, w), CKR_OK, "C18: decrypt init");
      EXPECT_RV(F->C_DecryptVerifyUpdate(s, data, sizeof(data), pt, &ptLen),
                CKR_OK, "C18: decrypt-verify under the grant");
      EXPECT_RV(F->C_SessionCancel(s, 0), CKR_OK, "C18: cancel");
    }
  }
}

/* ---- C20: an AEAD message with a marked key ---- */
static void message_aead(CK_SESSION_HANDLE s) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_AES;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  CK_BYTE val[16] = {1}, nonce[12] = {0}, tag[16] = {0}, out[8] = {0};
  CK_ULONG len = 0;
  CK_OBJECT_HANDLE k = 0;
  CK_ATTRIBUTE t[] = {
      {CKA_CLASS, &cls, sizeof(cls)},     {CKA_KEY_TYPE, &kt, sizeof(kt)},
      {CKA_VALUE, val, sizeof(val)},      {CKA_TOKEN, &no, sizeof(no)},
      {CKA_PRIVATE, &yes, sizeof(yes)},   {CKA_ENCRYPT, &yes, sizeof(yes)},
      {CKA_ALWAYS_AUTHENTICATE, &yes, sizeof(yes)},
  };
  CK_GCM_MESSAGE_PARAMS p = {nonce, 12, 0, CKG_GENERATE_COUNTER, tag, 128};
  CK_MECHANISM gcm = {CKM_AES_GCM, NULL_PTR, 0};

  EXPECT_RV(F->C_CreateObject(s, t, 7, &k), CKR_OK, "C20: marked AES key");
  EXPECT_RV(F->C_MessageEncryptInit(s, &gcm, k), CKR_OK, "C20: init");
  EXPECT_RV(F->C_EncryptMessage(s, &p, sizeof(p), NULL_PTR, 0, val, 8,
                                NULL_PTR, &len),
            CKR_USER_NOT_LOGGED_IN, "C20: a query needs the PIN");
  len = sizeof(out);
  EXPECT_RV(F->C_EncryptMessage(s, &p, sizeof(p), NULL_PTR, 0, val, 8, out,
                                &len),
            CKR_OPERATION_NOT_INITIALIZED, "C20: the refusal ended it");
  EXPECT_RV(F->C_MessageEncryptInit(s, &gcm, k), CKR_OK, "C20: init again");
  EXPECT_RV(ctx_login(s, kUserPin), CKR_OK, "C20: context PIN");
  EXPECT_RV(F->C_EncryptMessage(s, &p, sizeof(p), NULL_PTR, 0, val, 8,
                                NULL_PTR, &len),
            CKR_OK, "C20: a query keeps the grant");
  EXPECT_RV(F->C_EncryptMessage(s, &p, sizeof(p), NULL_PTR, 0, val, 8, out,
                                &len),
            CKR_OK, "C20: encrypts");
  EXPECT_RV(F->C_MessageEncryptFinal(s), CKR_OK, "C20: final");
  EXPECT_RV(F->C_DestroyObject(s, k), CKR_OK, "C20: destroy");
}

/* CKA_ALLOWED_MECHANISMS: every way of using a key refuses a mechanism
 * outside its list. */
static void allowed_list(CK_SESSION_HANDLE s) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_AES;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  CK_MECHANISM_TYPE only = CKM_AES_ECB;
  CK_BYTE val[16] = {1, 2, 3}, iv[16] = {0}, wrapped[64];
  CK_ULONG len = sizeof(wrapped);
  CK_OBJECT_HANDLE k = 0, u = 0, pub = 0, prv = 0;
  CK_ATTRIBUTE t[] = {
      {CKA_CLASS, &cls, sizeof(cls)},
      {CKA_KEY_TYPE, &kt, sizeof(kt)},
      {CKA_VALUE, val, sizeof(val)},
      {CKA_TOKEN, &no, sizeof(no)},
      {CKA_PRIVATE, &yes, sizeof(yes)},
      {CKA_ENCRYPT, &yes, sizeof(yes)},
      {CKA_DECRYPT, &yes, sizeof(yes)},
      {CKA_SIGN, &yes, sizeof(yes)},
      {CKA_VERIFY, &yes, sizeof(yes)},
      {CKA_WRAP, &yes, sizeof(yes)},
      {CKA_UNWRAP, &yes, sizeof(yes)},
      {CKA_DERIVE, &yes, sizeof(yes)},
      {CKA_EXTRACTABLE, &yes, sizeof(yes)},
      {CKA_ALLOWED_MECHANISMS, &only, sizeof(only)},
  };
  CK_ATTRIBUTE ut[] = {{CKA_CLASS, &cls, sizeof(cls)},
                       {CKA_KEY_TYPE, &kt, sizeof(kt)},
                       {CKA_TOKEN, &no, sizeof(no)}};
  CK_MECHANISM ecb = {CKM_AES_ECB, NULL_PTR, 0};
  CK_MECHANISM cbc = {CKM_AES_CBC, iv, sizeof(iv)};
  CK_GCM_PARAMS gp = {iv, 12, 96, NULL_PTR, 0, 128};
  CK_MECHANISM gcm = {CKM_AES_GCM, &gp, sizeof(gp)};
  CK_MECHANISM cmac = {CKM_AES_CMAC, NULL_PTR, 0};
  CK_MECHANISM kw = {CKM_AES_KEY_WRAP, NULL_PTR, 0};
  CK_KEY_DERIVATION_STRING_DATA dd = {val, sizeof(val)};
  CK_MECHANISM der = {CKM_AES_ECB_ENCRYPT_DATA, &dd, sizeof(dd)};
  const CK_RV no_ = CKR_KEY_FUNCTION_NOT_PERMITTED;

  EXPECT_RV(F->C_CreateObject(s, t, 14, &k), CKR_OK, "C19: listed AES key");
  EXPECT_RV(F->C_EncryptInit(s, &ecb, k), CKR_OK, "C19: listed mechanism");
  len = sizeof(wrapped);
  EXPECT_RV(F->C_Encrypt(s, iv, sizeof(iv), wrapped, &len), CKR_OK,
            "C19: listed mechanism encrypts");
  EXPECT_RV(F->C_EncryptInit(s, &cbc, k), no_, "C19: encrypt");
  EXPECT_RV(F->C_DecryptInit(s, &cbc, k), no_, "C19: decrypt");
  EXPECT_RV(F->C_SignInit(s, &cmac, k), no_, "C19: sign");
  EXPECT_RV(F->C_VerifyInit(s, &cmac, k), no_, "C19: verify");
  EXPECT_RV(F->C_MessageEncryptInit(s, &gcm, k), no_, "C19: message encrypt");
  EXPECT_RV(F->C_MessageDecryptInit(s, &gcm, k), no_, "C19: message decrypt");
  EXPECT_RV(F->C_WrapKey(s, &kw, k, k, wrapped, &len), no_, "C19: wrap");
  EXPECT_RV(F->C_UnwrapKey(s, &kw, k, wrapped, 24, ut, 3, &u),
            no_, "C19: unwrap");
  EXPECT_RV(F->C_DeriveKey(s, &der, k, ut, 3, &u), no_, "C19: derive");

  only = CKM_SHA256_RSA_PKCS;
  {
    CK_MECHANISM gen = {CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0};
    CK_MECHANISM rsa = {CKM_RSA_PKCS, NULL_PTR, 0};
    CK_MECHANISM p2p = {CKM_PUB_KEY_FROM_PRIV_KEY, NULL_PTR, 0};
    CK_ULONG bits = 2048;
    CK_OBJECT_CLASS pcls = CKO_PUBLIC_KEY;
    CK_KEY_TYPE rkt = CKK_RSA;
    CK_ATTRIBUTE pubT[] = {{CKA_MODULUS_BITS, &bits, sizeof(bits)},
                           {CKA_VERIFY_RECOVER, &yes, sizeof(yes)},
                           {CKA_ALLOWED_MECHANISMS, &only, sizeof(only)}};
    CK_ATTRIBUTE prvT[] = {{CKA_SIGN_RECOVER, &yes, sizeof(yes)},
                           {CKA_ALLOWED_MECHANISMS, &only, sizeof(only)}};
    CK_ATTRIBUTE fromT[] = {{CKA_CLASS, &pcls, sizeof(pcls)},
                            {CKA_KEY_TYPE, &rkt, sizeof(rkt)},
                            {CKA_TOKEN, &no, sizeof(no)}};
    EXPECT_RV(F->C_GenerateKeyPair(s, &gen, pubT, 3, prvT, 2, &pub, &prv),
              CKR_OK, "C19: listed RSA pair");
    EXPECT_RV(F->C_SignRecoverInit(s, &rsa, prv), no_, "C19: sign-recover");
    EXPECT_RV(F->C_VerifyRecoverInit(s, &rsa, pub), no_,
              "C19: verify-recover");
    EXPECT_RV(F->C_DeriveKey(s, &p2p, prv, fromT, 3, &u), no_,
              "C19: public key from private key");
  }
}

#define PIN_FLAGS                                                          \
  (CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY | CKF_USER_PIN_LOCKED)

int main(int argc, char **argv) {
  void *dl;
  CK_C_GetInterface pGetInterface;
  CK_INTERFACE_PTR pIf = NULL_PTR;
  CK_VERSION v;
  CK_RV rv;
  const char *topo;
  CK_SLOT_ID slots[8];
  CK_ULONG nslots = 8;
  CK_SESSION_HANDLE s1 = 0, s2 = 0;
  CK_OBJECT_HANDLE kA = 0, kB = 0, kBref = 0;
  size_t i;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  topo = getenv("HASKOKI_CONSUMER_TOPOLOGY");
  g_isProxy = topo && strcmp(topo, "proxy") == 0;
  printf("topology: %s\n", g_isProxy ? "proxy" : "direct");
  for (i = 0; i < sizeof(g_keyA); i++) {
    g_keyA[i] = 0xaa;
  }
  for (i = 0; i < sizeof(g_keyB); i++) {
    g_keyB[i] = (CK_BYTE)(0x5b ^ i);
  }
  write_config();
  dl = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!dl) {
    fprintf(stderr, "dlopen failed: %s\n", dlerror());
    unlink(g_cfg_path);
    return 2;
  }
  pGetInterface = (CK_C_GetInterface)dlsym(dl, "C_GetInterface");
  CHECK(pGetInterface != NULL, "C_GetInterface resolves");
  if (!pGetInterface) {
    unlink(g_cfg_path);
    return 2;
  }
  v.major = 3;
  v.minor = 2;
  rv = pGetInterface((CK_UTF8CHAR_PTR) "PKCS 11", &v, &pIf, 0);
  CHECK(rv == CKR_OK && pIf != NULL_PTR, "GetInterface selects 3.2");
  if (rv != CKR_OK || pIf == NULL_PTR) {
    unlink(g_cfg_path);
    return 2;
  }
  F = (CK_FUNCTION_LIST_3_2_PTR)pIf->pFunctionList;
  EXPECT_RV(F->C_Initialize(NULL_PTR), CKR_OK, "C_Initialize");
  rv = F->C_GetSlotList(CK_TRUE, slots, &nslots);
  CHECK(rv == CKR_OK && nslots >= 1, "token slot present");
  if (rv != CKR_OK || nslots < 1) {
    unlink(g_cfg_path);
    return 1;
  }
  g_slot = slots[0];

  /* ---- setup: user login, two marked keys, B's unmarked twin ---- */
  s1 = open_rw("setup");
  EXPECT_RV(ctx_login(s1, kUserPin), CKR_USER_NOT_LOGGED_IN,
            "setup: context login needs a user login");
  EXPECT_RV(F->C_Login(s1, CKU_USER, (CK_UTF8CHAR_PTR)kUserPin, 4), CKR_OK,
            "setup: user login");
  CHECK((token_flags() & PIN_FLAGS) == 0, "setup: no user PIN flags");
  kA = make_key(s1, g_keyA, sizeof(g_keyA), CK_TRUE, "setup A (marked)");
  kB = make_key(s1, g_keyB, sizeof(g_keyB), CK_TRUE, "setup B (marked)");
  kBref = make_key(s1, g_keyB, sizeof(g_keyB), CK_FALSE,
                   "setup B twin (unmarked)");
  {
    CK_ULONG len = sizeof(g_macB);
    EXPECT_RV(sign_init(s1, kBref), CKR_OK, "setup: unmarked twin init");
    rv = sign_msg_a(s1, g_macB, &len);
    CHECK(rv == CKR_OK && len == 32,
          "setup: unmarked key signs without any context login");
    CHECK(memcmp(g_macB, kMacA, 32) != 0,
          "setup: B reference differs from A known answer");
  }
  EXPECT_RV(ctx_login(s1, kUserPin), CKR_OPERATION_NOT_INITIALIZED,
            "setup: idle session takes no context grant");

  /* ---- C1: marked one-shot data use after the context login ---- */
  EXPECT_RV(sign_init(s1, kA), CKR_OK, "C1: marked sign init under user");
  EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C1: context login grants");
  CHECK(session_state(s1) == CKS_RW_USER_FUNCTIONS,
        "C1: session shows user functions under the grant");
  sign_exact(s1, kMacA, "C1 (RFC 4231 TC6)");
  sign_refused(s1, CKR_OPERATION_NOT_INITIALIZED, "C1 after completion");

  /* ---- C2: replay of the same key needs a new context login ---- */
  EXPECT_RV(sign_init(s1, kA), CKR_OK, "C2: re-init same marked key");
  sign_refused(s1, CKR_USER_NOT_LOGGED_IN, "C2 replay without grant");
  sign_refused(s1, CKR_OPERATION_NOT_INITIALIZED,
               "C2 grantless first use terminated the op");
  EXPECT_RV(ctx_login(s1, kBadPin), CKR_OPERATION_NOT_INITIALIZED,
            "C2: late grant refuses before PIN evaluation");
  CHECK((token_flags() & PIN_FLAGS) == 0,
        "C2: refused late grant consumed no attempt");
  EXPECT_RV(ctx_login(s1, kUserPin), CKR_OPERATION_NOT_INITIALIZED,
            "C2: late correct grant finds nothing pending");
  sign_refused(s1, CKR_OPERATION_NOT_INITIALIZED, "C2 after late grant");

  /* ---- C3: a grant spent on key A never authorizes key B ---- */
  EXPECT_RV(sign_init(s1, kA), CKR_OK, "C3: init A");
  EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C3: grant for A");
  sign_exact(s1, kMacA, "C3 A");
  EXPECT_RV(sign_init(s1, kB), CKR_OK, "C3: init B after A's grant spent");
  sign_refused(s1, CKR_USER_NOT_LOGGED_IN, "C3 B under A's spent grant");
  sign_refused(s1, CKR_OPERATION_NOT_INITIALIZED, "C3 B terminated");
  EXPECT_RV(sign_init(s1, kB), CKR_OK, "C3: re-init B");
  EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C3: grant for B");
  sign_exact(s1, g_macB, "C3 B under its own grant");

  /* ---- C4: multipart; the grant spends on the first update ---- */
  {
    CK_BYTE out[SIG_CAP];
    CK_ULONG len = sizeof(out);
    const CK_ULONG cut = 20;
    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C4: init A");
    EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C4: grant");
    EXPECT_RV(F->C_SignUpdate(s1, (CK_BYTE_PTR)kMsgA, cut), CKR_OK,
              "C4: first update spends the grant");
    EXPECT_RV(F->C_SignUpdate(s1, (CK_BYTE_PTR)kMsgA + cut,
                              (CK_ULONG)(sizeof(kMsgA) - 1) - cut),
              CKR_OK, "C4: second update proceeds on the satisfied op");
    fill(out, sizeof(out));
    EXPECT_RV(F->C_SignFinal(s1, out, &len), CKR_OK, "C4: final");
    CHECK(len == 32 && memcmp(out, kMacA, 32) == 0,
          "C4: multipart bytes equal the known answer");
    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C4: next op init");
    EXPECT_RV(F->C_SignUpdate(s1, (CK_BYTE_PTR)kMsgA, cut),
              CKR_USER_NOT_LOGGED_IN, "C4: next multipart needs a new grant");
    EXPECT_RV(F->C_SignUpdate(s1, (CK_BYTE_PTR)kMsgA, cut),
              CKR_OPERATION_NOT_INITIALIZED, "C4: grantless update terminated");
  }

  /* ---- C5: query and short buffer retain the authorization ---- */
  {
    CK_BYTE out[SIG_CAP];
    CK_ULONG len;
    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C5: init A (one-shot)");
    EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C5: grant");
    len = 0;
    rv = sign_msg_a(s1, NULL_PTR, &len);
    CHECK(rv == CKR_OK && len == 32,
          "C5: NULL-output query reports 32 (rv 0x%lx len %lu)",
          (unsigned long)rv, (unsigned long)len);
    fill(out, sizeof(out));
    len = 8;
    rv = sign_msg_a(s1, out, &len);
    CHECK(rv == CKR_BUFFER_TOO_SMALL && len == 32,
          "C5: short buffer is BUFFER_TOO_SMALL with length 32 "
          "(rv 0x%lx len %lu)",
          (unsigned long)rv, (unsigned long)len);
    CHECK(untouched(out, sizeof(out)), "C5: short buffer left untouched");
    sign_exact(s1, kMacA, "C5 retry after query+short (no new login)");
    sign_refused(s1, CKR_OPERATION_NOT_INITIALIZED, "C5 one-shot finished");

    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C5: init A (multipart final)");
    EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C5: grant (final)");
    EXPECT_RV(F->C_SignUpdate(s1, (CK_BYTE_PTR)kMsgA,
                              (CK_ULONG)(sizeof(kMsgA) - 1)),
              CKR_OK, "C5: update spends the grant");
    len = 0;
    rv = F->C_SignFinal(s1, NULL_PTR, &len);
    CHECK(rv == CKR_OK && len == 32, "C5: final query reports 32");
    fill(out, sizeof(out));
    len = 16;
    rv = F->C_SignFinal(s1, out, &len);
    CHECK(rv == CKR_BUFFER_TOO_SMALL && len == 32,
          "C5: short final is BUFFER_TOO_SMALL with length 32");
    CHECK(untouched(out, sizeof(out)), "C5: short final left untouched");
    fill(out, sizeof(out));
    len = sizeof(out);
    EXPECT_RV(F->C_SignFinal(s1, out, &len), CKR_OK, "C5: final retry");
    CHECK(len == 32 && memcmp(out, kMacA, 32) == 0,
          "C5: final retry bytes exact");

    /* The query spent the grant: it does not carry to the next op. */
    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C5: next op init");
    len = 0;
    rv = sign_msg_a(s1, NULL_PTR, &len);
    CHECK(rv == CKR_USER_NOT_LOGGED_IN,
          "C5: next op's query needs a new grant (got 0x%lx)",
          (unsigned long)rv);
    sign_refused(s1, CKR_OPERATION_NOT_INITIALIZED,
                 "C5 grantless query terminated");
  }

  /* ---- C6: two-session isolation (same key, same token login) ---- */
  s2 = open_rw("C6");
  CHECK(session_state(s2) == CKS_RW_USER_FUNCTIONS,
        "C6: second session observes the token-wide user login");
  EXPECT_RV(sign_init(s1, kA), CKR_OK, "C6: session 1 pending");
  EXPECT_RV(ctx_login(s2, kUserPin), CKR_OPERATION_NOT_INITIALIZED,
            "C6: idle session 2 takes no grant for session 1's op");
  EXPECT_RV(sign_init(s2, kA), CKR_OK, "C6: session 2 pending");
  EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C6: grant on session 1");
  sign_refused(s2, CKR_USER_NOT_LOGGED_IN, "C6 session 2 under s1 grant");
  sign_refused(s2, CKR_OPERATION_NOT_INITIALIZED, "C6 session 2 terminated");
  sign_exact(s1, kMacA, "C6 session 1 spends its own grant");
  EXPECT_RV(sign_init(s2, kA), CKR_OK, "C6: session 2 re-init");
  EXPECT_RV(ctx_login(s2, kUserPin), CKR_OK, "C6: grant on session 2");
  sign_exact(s2, kMacA, "C6 session 2 under its own grant");

  /* ---- C7: a plain digest runs beside a held grant ---- */
  {
    CK_MECHANISM dm = {CKM_SHA256, NULL_PTR, 0};
    CK_BYTE dg[SIG_CAP];
    CK_ULONG dlen = sizeof(dg);
    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C7: init A");
    EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C7: grant");
    EXPECT_RV(F->C_DigestInit(s1, &dm), CKR_OK,
              "C7: plain digest init admits under the grant");
    fill(dg, sizeof(dg));
    rv = F->C_Digest(s1, (CK_BYTE_PTR) "abc", 3, dg, &dlen);
    CHECK(rv == CKR_OK && dlen == 32 && memcmp(dg, kSha256Abc, 32) == 0,
          "C7: plain digest runs under the held grant (got 0x%lx)",
          (unsigned long)rv);
    sign_exact(s1, kMacA, "C7 grant was not spent by the digest");
  }

  /* ---- C8: second marked init refuses while a grant is held ---- */
  EXPECT_RV(sign_init(s1, kA), CKR_OK, "C8: init A");
  EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C8: grant");
  EXPECT_RV(verify_init(s1, kA), CKR_OPERATION_ACTIVE,
            "C8: second marked (verify) init refuses under the grant");
  EXPECT_RV(sign_init(s1, kB), CKR_OPERATION_ACTIVE,
            "C8: sign re-init refuses while the bound op is live");
  sign_exact(s1, kMacA, "C8 bound op intact (key A bytes, not B)");

  /* ---- C9: two pending marked ops take no grant ---- */
  {
    CK_BYTE out[SIG_CAP];
    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C9: sign A pending");
    EXPECT_RV(verify_init(s1, kA), CKR_OK,
              "C9: ungranted pending pair admits");
    EXPECT_RV(ctx_login(s1, kUserPin), CKR_OPERATION_NOT_INITIALIZED,
              "C9: ambiguous pair takes no grant");
    sign_refused(s1, CKR_USER_NOT_LOGGED_IN, "C9 sign side grantless");
    memcpy(out, kMacA, 32);
    EXPECT_RV(F->C_Verify(s1, (CK_BYTE_PTR)kMsgA,
                          (CK_ULONG)(sizeof(kMsgA) - 1), out, 32),
              CKR_USER_NOT_LOGGED_IN, "C9: verify side grantless");
    EXPECT_RV(F->C_Verify(s1, (CK_BYTE_PTR)kMsgA,
                          (CK_ULONG)(sizeof(kMsgA) - 1), out, 32),
              CKR_OPERATION_NOT_INITIALIZED, "C9: verify side terminated");
  }

  /* ---- C10: a terminal failure retires the unspent grant ----
   * DIRECT-ONLY (invent:-scoped). Every pre-consumption terminal
   * failure of a pending marked op is a C-ABI argument refusal
   * (refuse_null_arg / refuseArgsTerminate -> terminateSlotDelta):
   * planner-side failures all sit after gateDataCall, where the grant
   * is already spent. The pinned pkcs11-proxy-ng shim normalizes NULL
   * input before forwarding (observed: C_Sign(NULL, 5, ...) returns
   * CKR_OK with a 32-byte signature behind the shim), so the failing
   * call never reaches the module and the leg has nothing to compare
   * proxied. */
  if (g_isProxy) {
    printf("invent: C10 skipped: DIRECT-ONLY (shim normalizes NULL input; "
           "the failing call never reaches the module)\n");
  } else {
    CK_BYTE out[SIG_CAP];
    CK_ULONG len = sizeof(out);
    g_pfx = "invent: ";
    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C10: init A");
    EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C10: grant");
    fill(out, sizeof(out));
    rv = F->C_Sign(s1, NULL_PTR, 5, out, &len);
    CHECK(rv == CKR_ARGUMENTS_BAD,
          "C10: NULL data with length is ARGUMENTS_BAD (got 0x%lx)",
          (unsigned long)rv);
    CHECK(untouched(out, sizeof(out)), "C10: no bytes on the failure");
    /* No intermediate data call: a probe on the dead slot would retire
     * a stranded grant on the step path and mask the terminal-failure
     * retirement under test. The fresh init admitting (instead of
     * OPERATION_ACTIVE) is itself the proof the failure terminated. */
    EXPECT_RV(sign_init(s1, kA), CKR_OK,
              "C10: failure terminated the op (fresh init admits)");
    sign_refused(s1, CKR_USER_NOT_LOGGED_IN,
                 "C10 retired grant does not authorize the fresh op");
    sign_refused(s1, CKR_OPERATION_NOT_INITIALIZED,
                 "C10 grantless fresh op terminated");
    g_pfx = "";
  }

  /* ---- C11: C_SessionCancel keeps or retires the grant by mask ---- */
  if (F->C_SessionCancel == NULL) {
    printf("invent: C11 skipped: C_SessionCancel slot is NULL (%s)\n",
           g_isProxy ? "proxy shim" : "direct");
    CHECK(g_isProxy, "C11: only the proxy shim may omit C_SessionCancel");
  } else {
    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C11: init A");
    EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C11: grant");
    EXPECT_RV(F->C_SessionCancel(s1, CKF_DECRYPT), CKR_OK,
              "C11: unrelated-mask cancel");
    sign_exact(s1, kMacA, "C11 unrelated cancel keeps the grant");

    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C11: init A again");
    EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C11: grant again");
    EXPECT_RV(F->C_SessionCancel(s1, CKF_SIGN), CKR_OK,
              "C11: sign-mask cancel");
    /* As in C10: no probe between cancel and re-init (a data call on
     * the empty slot would retire a stranded grant on the step path). */
    EXPECT_RV(sign_init(s1, kA), CKR_OK,
              "C11: cancelled op gone (re-init admits)");
    sign_refused(s1, CKR_USER_NOT_LOGGED_IN,
                 "C11 cancelled grant does not authorize the re-init");
    sign_refused(s1, CKR_OPERATION_NOT_INITIALIZED,
                 "C11 grantless re-init terminated");

    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C11: init A (zero mask)");
    EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C11: grant (zero mask)");
    EXPECT_RV(F->C_SessionCancel(s1, CKF_ENCRYPT | CKF_DECRYPT | CKF_DIGEST |
                                           CKF_SIGN | CKF_VERIFY),
              CKR_OK, "C11: all-operations cancel");
    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C11: re-init after zero mask");
    sign_refused(s1, CKR_USER_NOT_LOGGED_IN,
                 "C11 zero-mask cancel retired the grant");
    sign_refused(s1, CKR_OPERATION_NOT_INITIALIZED,
                 "C11 zero-mask grantless re-init terminated");
  }

  /* ---- C12: a context-PIN miss neither grants nor ends the op ---- */
  EXPECT_RV(sign_init(s1, kA), CKR_OK, "C12: init A");
  EXPECT_RV(ctx_login(s1, kBadPin), CKR_PIN_INCORRECT,
            "C12: wrong context PIN");
  CHECK((token_flags() & PIN_FLAGS) == CKF_USER_PIN_COUNT_LOW,
        "C12: the miss counts against the user PIN");
  EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK,
            "C12: correct context PIN grants for the still-pending op");
  CHECK((token_flags() & PIN_FLAGS) == 0, "C12: grant clears the counter");
  sign_exact(s1, kMacA, "C12 after miss then grant");

  other_uses(s1, kA);
  if (!g_isProxy) message_aead(s1); /* pkcs11-proxy-ng #23 */
  {
    CK_SESSION_HANDLE fresh = open_rw("C19");
    allowed_list(fresh);
    EXPECT_RV(F->C_CloseSession(fresh), CKR_OK, "C19: close");
  }

  /* ---- C13: context-PIN lockout retires everything (runs LAST) ---- */
  {
    CK_BYTE out[SIG_CAP];
    CK_ULONG len = sizeof(out);
    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C13: session 1 pending");
    EXPECT_RV(sign_init(s2, kB), CKR_OK, "C13: session 2 pending");
    EXPECT_RV(ctx_login(s1, kBadPin), CKR_PIN_INCORRECT, "C13: miss 1");
    CHECK((token_flags() & PIN_FLAGS) == CKF_USER_PIN_COUNT_LOW,
          "C13: count low after miss 1");
    EXPECT_RV(ctx_login(s1, kBadPin), CKR_PIN_INCORRECT, "C13: miss 2");
    CHECK((token_flags() & PIN_FLAGS) ==
              (CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY),
          "C13: final try after miss 2");
    EXPECT_RV(ctx_login(s1, kBadPin), CKR_PIN_LOCKED,
              "C13: miss 3 locks the user PIN");
    CHECK((token_flags() & CKF_USER_PIN_LOCKED) != 0,
          "C13: token reports the user PIN locked");
    CHECK(session_state(s1) == CKS_RW_PUBLIC_SESSION,
          "C13: session 1 returned to public");
    CHECK(session_state(s2) == CKS_RW_PUBLIC_SESSION,
          "C13: session 2 returned to public");
    sign_refused(s1, CKR_OPERATION_NOT_INITIALIZED,
                 "C13 session 1 pending op retired");
    sign_refused(s2, CKR_OPERATION_NOT_INITIALIZED,
                 "C13 session 2 pending op retired");
    EXPECT_RV(F->C_Logout(s1), CKR_USER_NOT_LOGGED_IN,
              "C13: lockout already logged the token out");
    EXPECT_RV(ctx_login(s1, kUserPin), CKR_PIN_LOCKED,
              "C13: correct context PIN stays locked");
    EXPECT_RV(F->C_Login(s1, CKU_USER, (CK_UTF8CHAR_PTR)kUserPin, 4),
              CKR_PIN_LOCKED, "C13: correct user PIN stays locked");
    /* Logout destroys private session objects and stales their handles;
     * init refuses a dead key handle with KEY_HANDLE_INVALID (PKCS#11
     * v3.1 section 5.1.6; C_SignInit 5.13.1 lists it, not
     * OBJECT_HANDLE_INVALID), the code consumer_so_isolation pins for
     * an invisible key. */
    EXPECT_RV(sign_init(s1, kA), CKR_KEY_HANDLE_INVALID,
              "C13: private session key gone after the lockout logout");
    fill(out, sizeof(out));
    rv = sign_msg_a(s1, out, &len);
    CHECK(rv == CKR_OPERATION_NOT_INITIALIZED && untouched(out, sizeof(out)),
          "C13: nothing signs after the lockout");

    /* Recovery path the policy allows: SO C_InitPIN clears the lock. */
    EXPECT_RV(F->C_Login(s1, CKU_SO, (CK_UTF8CHAR_PTR)kSoPin, 4), CKR_OK,
              "C13: SO login for recovery");
    EXPECT_RV(F->C_InitPIN(s1, (CK_UTF8CHAR_PTR)kUserPin, 4), CKR_OK,
              "C13: SO re-initializes the user PIN");
    CHECK((token_flags() & PIN_FLAGS) == 0, "C13: lock cleared");
    EXPECT_RV(F->C_Logout(s1), CKR_OK, "C13: SO logout");
    EXPECT_RV(F->C_Login(s1, CKU_USER, (CK_UTF8CHAR_PTR)kUserPin, 4), CKR_OK,
              "C13: user login after recovery");
    kA = make_key(s1, g_keyA, sizeof(g_keyA), CK_TRUE, "C13 fresh A");
    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C13: fresh marked init");
    sign_refused(s1, CKR_USER_NOT_LOGGED_IN,
                 "C13 per-use contract after recovery: no grant");
    EXPECT_RV(sign_init(s1, kA), CKR_OK, "C13: fresh marked re-init");
    EXPECT_RV(ctx_login(s1, kUserPin), CKR_OK, "C13: grant after recovery");
    sign_exact(s1, kMacA, "C13 per-use contract after recovery");
    EXPECT_RV(F->C_Logout(s1), CKR_OK, "C13: final logout");
  }

  EXPECT_RV(F->C_CloseSession(s2), CKR_OK, "close session 2");
  EXPECT_RV(F->C_CloseSession(s1), CKR_OK, "close session 1");
  EXPECT_RV(F->C_Finalize(NULL_PTR), CKR_OK, "C_Finalize");
  unlink(g_cfg_path);
  /* Check totals differ by topology (the DIRECT-ONLY leg): diff-excluded. */
  printf("topology: context-auth: %d checks, %d failures\n", g_checks,
         g_failures);
  if (g_failures) {
    printf("FAIL: %d check(s) failed\n", g_failures);
    return 1;
  }
  printf("PASS: context-auth consumer\n");
  return 0;
}
