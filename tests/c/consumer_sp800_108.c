/* tests/c/consumer_sp800_108.c - the PRF input of the SP 800-108 KDFs
 * (PKCS #11 3.2 section 6.42).
 *
 * The caller lists the pieces of the PRF input: the iteration variable,
 * a counter, the length of the keying material, bytes. They count in the
 * order given, in either byte order. The length counts the keys or all
 * PRF output, and each of several keys starts a new PRF output. Shapes
 * the mode does not allow refuse with CKR_MECHANISM_PARAM_INVALID.
 *
 * The expected bytes come from a separate Python construction; its
 * feedback form agrees with the KBKDF of the openssl command.
 *
 * The keys of issue #86 (want_issue, want_48*, want_fb48) were made with
 * Python hmac and hashlib: one HMAC-SHA256 per segment, each key cut from
 * the start of its own segments.
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module and drives it through the pinned 3.2 headers.
 * This TU deliberately includes ONLY the pinned vendor headers; it never
 * consumes provider-generated artifacts (enforced by the driver script's
 * independence guard).
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_sp800_108 <path-to-libhaskoki.so>
 */
#define _POSIX_C_SOURCE 200809L

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#include "pkcs11.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, ...)                                                   \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("FAIL [%s:%d]: ", __FILE__, __LINE__);                        \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    }                                                                      \
  } while (0)

static CK_FUNCTION_LIST_PTR f = NULL;
static CK_BBOOL bTrue = CK_TRUE, bFalse = CK_FALSE;
static CK_OBJECT_CLASS seccls = CKO_SECRET_KEY;
static CK_KEY_TYPE genkt = CKK_GENERIC_SECRET;


#define MAX_OUT 3

/* Derive generic secrets of these lengths; the first is the call's own
 * key, the others are additional keys. */
static CK_RV derive(CK_SESSION_HANDLE s, CK_MECHANISM_TYPE mech,
                    CK_OBJECT_HANDLE base, CK_PRF_DATA_PARAM *dp,
                    CK_ULONG ndp, CK_ULONG *lens, CK_ULONG nkeys,
                    CK_OBJECT_HANDLE *out) {
  CK_ATTRIBUTE t[MAX_OUT][5];
  CK_DERIVED_KEY dk[MAX_OUT];
  CK_SP800_108_KDF_PARAMS kp;
  CK_SP800_108_FEEDBACK_KDF_PARAMS fp;
  CK_MECHANISM m;
  CK_ULONG i;
  for (i = 0; i < nkeys; i++) {
    CK_ATTRIBUTE a[] = {
      { CKA_CLASS, &seccls, sizeof(seccls) },
      { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
      { CKA_VALUE_LEN, &lens[i], sizeof(lens[i]) },
      { CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
      { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
    };
    memcpy(t[i], a, sizeof(a));
    out[i] = 0;
    if (i > 0) {
      dk[i - 1].pTemplate = t[i];
      dk[i - 1].ulAttributeCount = 5;
      dk[i - 1].phKey = &out[i];
    }
  }
  memset(&kp, 0, sizeof(kp));
  memset(&fp, 0, sizeof(fp));
  kp.prfType = fp.prfType = CKM_SHA256_HMAC;
  kp.ulNumberOfDataParams = fp.ulNumberOfDataParams = ndp;
  kp.pDataParams = fp.pDataParams = dp;
  kp.ulAdditionalDerivedKeys = fp.ulAdditionalDerivedKeys = nkeys - 1;
  kp.pAdditionalDerivedKeys = fp.pAdditionalDerivedKeys =
    nkeys > 1 ? dk : NULL_PTR;
  m.mechanism = mech;
  if (mech == CKM_SP800_108_FEEDBACK_KDF) {
    m.pParameter = &fp;
    m.ulParameterLen = sizeof(fp);
  } else {
    m.pParameter = &kp;
    m.ulParameterLen = sizeof(kp);
  }
  return f->C_DeriveKey(s, &m, base, t[0], 5, &out[0]);
}

/* The keys hold the bytes of want, one after the other. */
static void expect(CK_SESSION_HANDLE s, CK_MECHANISM_TYPE mech,
                   CK_OBJECT_HANDLE base, CK_PRF_DATA_PARAM *dp, CK_ULONG ndp,
                   CK_ULONG *lens, CK_ULONG nkeys, const CK_BYTE *want,
                   const char *what) {
  CK_OBJECT_HANDLE h[MAX_OUT];
  CK_ULONG i;
  CK_RV rv = derive(s, mech, base, dp, ndp, lens, nkeys, h);
  CHECK(rv == CKR_OK, "%s derives (rv=0x%lx)", what, (unsigned long)rv);
  if (rv != CKR_OK) {
    return;
  }
  for (i = 0; i < nkeys; i++) {
    CK_BYTE got[64];
    CK_ATTRIBUTE g = { CKA_VALUE, got, sizeof(got) };
    rv = f->C_GetAttributeValue(s, h[i], &g, 1);
    CHECK(rv == CKR_OK && g.ulValueLen == lens[i] &&
          memcmp(got, want, lens[i]) == 0,
          "%s key %lu has the expected bytes (rv=0x%lx)", what,
          (unsigned long)i, (unsigned long)rv);
    want += lens[i];
    CHECK(f->C_DestroyObject(s, h[i]) == CKR_OK, "%s key destroyed", what);
  }
}

static void refuse(CK_SESSION_HANDLE s, CK_MECHANISM_TYPE mech,
                   CK_OBJECT_HANDLE base, CK_PRF_DATA_PARAM *dp, CK_ULONG ndp,
                   const char *what) {
  CK_OBJECT_HANDLE h[MAX_OUT];
  CK_ULONG len = 16;
  CK_RV rv = derive(s, mech, base, dp, ndp, &len, 1, h);
  CHECK(rv == CKR_MECHANISM_PARAM_INVALID && h[0] == 0,
        "%s refuses (rv=0x%lx)", what, (unsigned long)rv);
}

int main(int argc, char **argv) {
  static const CK_BYTE want_fb[] = {
    0x0d, 0x11, 0x9f, 0x2b, 0xed, 0x75, 0x2d, 0x87, 0x3d, 0x55,
    0xb9, 0x39, 0x7c, 0xf3, 0xe0, 0x06, 0x82, 0xbd, 0x11, 0xab,
    0x07, 0xc8, 0x84, 0xba, 0xe4, 0x55, 0x63, 0xa6, 0x91, 0x99,
    0xa3, 0xb3, 0xfa, 0xbd, 0x7b, 0x8a, 0x1f, 0xcf, 0xae, 0x4a };
  static const CK_BYTE want_keys[] = {
    0xee, 0x99, 0x65, 0x7a, 0x4f, 0x76, 0x80, 0x6d, 0x1c, 0xaf,
    0x54, 0xcf, 0x2f, 0x5f, 0x87, 0xa0, 0x01, 0x40, 0xf0, 0x01,
    0x68, 0x2c, 0x6f, 0x47, 0x23, 0x16, 0x9d, 0x96, 0x42, 0xbd,
    0x4e, 0xff, 0xdc, 0x61, 0x48, 0xee, 0x82, 0x4c, 0x3f, 0x20,
    0x9c, 0x84, 0x1c, 0x4b, 0x27, 0xfc, 0xe2, 0x8b, 0x8b, 0x16,
    0xac, 0xa7, 0xa4, 0xe4, 0xb8, 0x4e, 0xb0, 0xaf, 0x5b, 0x23,
    0x6c, 0x46, 0x79, 0xe9, 0x31, 0x07, 0x10, 0x7c };
  static const CK_BYTE want_segs[] = {
    0xbe, 0x67, 0xce, 0xa4, 0xf4, 0x5a, 0xfe, 0x38, 0x4b, 0x75,
    0xf4, 0x74, 0x09, 0x23, 0x5f, 0x40, 0xfc, 0x3e, 0xda, 0xb5,
    0x50, 0xb4, 0xd3, 0xed, 0xd3, 0xe9, 0x0a, 0xeb, 0x2c, 0x26,
    0x44, 0x3c, 0xda, 0xc7, 0x7e, 0x4b, 0xb2, 0x47, 0x6a, 0x1c,
    0x7a, 0x9d, 0xd4, 0xe4, 0x3a, 0x63, 0xfa, 0xca, 0xbf, 0xc5,
    0xfa, 0xf8, 0x1a, 0xfb, 0x3f, 0xdc, 0x71, 0x9b, 0x0c, 0x89,
    0xe6, 0x24, 0x93, 0x01, 0xa8, 0x47, 0x3d, 0x5b };
  static const CK_BYTE want_mid[] = {
    0xb1, 0x3e, 0x22, 0xf8, 0x23, 0x20, 0x80, 0x64, 0x0e, 0xc4,
    0x3c, 0xab, 0x12, 0xbe, 0x4a, 0xc4, 0x33, 0xd2, 0x1e, 0xa3,
    0x24, 0x24, 0x9c, 0x38, 0x44, 0xea, 0x16, 0x87, 0x6e, 0x5c,
    0xee, 0x51, 0x57, 0x4d, 0x4d, 0x2f, 0xf2, 0xa2, 0x06, 0x46 };
  static const CK_BYTE want_le[] = {
    0xf7, 0x0e, 0x12, 0xea, 0x98, 0x2a, 0x98, 0x9f, 0xa4, 0x39,
    0xf9, 0x91, 0x6c, 0x7d, 0xb7, 0x02, 0x35, 0x74, 0x9f, 0x97,
    0x72, 0x51, 0xd2, 0xf8, 0x3d, 0xd6, 0x65, 0xdd, 0xd0, 0xc3,
    0x66, 0x19, 0xba, 0x55, 0x52, 0x8c, 0x63, 0x73, 0xd7, 0x8f };
  static const CK_BYTE want_dp[] = {
    0x02, 0xa5, 0x0b, 0x75, 0x95, 0x0c, 0x91, 0x4c, 0xcf, 0xb2,
    0x91, 0x51, 0x92, 0xf0, 0x06, 0x61, 0x06, 0xfd, 0x64, 0x2d,
    0xc1, 0x64, 0xdf, 0xf7, 0xd3, 0x75, 0xff, 0xd1, 0xa8, 0xd1,
    0x1e, 0xba, 0xb3, 0x5c, 0xf9, 0x6a, 0x41, 0xdf, 0x89, 0x9e };
  static const CK_BYTE want_issue[] = {
    0x30, 0x37, 0x90, 0xcf, 0xe3, 0x63, 0xab, 0xe9, 0x68, 0x2d,
    0xbf, 0xff, 0x59, 0x41, 0xf2, 0x3b, 0x8c, 0x8d, 0x65, 0x50,
    0x41, 0x4c, 0x40, 0x60, 0xac, 0x98, 0x31, 0x20, 0x08, 0xdf,
    0x50, 0x90 };
  static const CK_BYTE want_48keys[] = {
    0xa9, 0x67, 0x42, 0xda, 0xb6, 0x29, 0x38, 0x5c, 0x2f, 0xda,
    0x3a, 0xb3, 0x1f, 0xf8, 0x0a, 0xe5, 0xab, 0x8f, 0x18, 0xd6,
    0x1a, 0x90, 0x3f, 0x75, 0xd4, 0xcb, 0x97, 0x42, 0x2e, 0x3b,
    0x95, 0x86, 0x4f, 0x65, 0x03, 0x29, 0xd5, 0x58, 0xa4, 0x92,
    0x70, 0x7f, 0xde, 0x74, 0x67, 0x25, 0x06, 0x78, 0x92, 0xb5,
    0x90, 0xfe, 0x0a, 0xa2, 0x31, 0xee, 0x45, 0x88, 0x0d, 0x55,
    0x69, 0x0a, 0x77, 0x9e };
  static const CK_BYTE want_48segs[] = {
    0x71, 0xa9, 0x16, 0x7c, 0xf4, 0xed, 0x4f, 0xfe, 0x52, 0xf1,
    0xae, 0x73, 0xfd, 0x4b, 0x94, 0xc7, 0x84, 0x5e, 0xf2, 0xf8,
    0xe3, 0xa7, 0x57, 0x2b, 0x3e, 0xfa, 0x6b, 0xcc, 0x4f, 0xc0,
    0x42, 0xdd, 0x3b, 0x13, 0x6f, 0x63, 0x73, 0x7c, 0x58, 0xb4,
    0x80, 0xd6, 0x39, 0x5b, 0x3c, 0x08, 0xc9, 0xd7, 0x47, 0x56,
    0x68, 0x8c, 0x19, 0x34, 0x5e, 0x8b, 0x19, 0x1b, 0x4d, 0xd9,
    0x12, 0xd2, 0x82, 0x30 };
  static const CK_BYTE want_fb48[] = {
    0xbe, 0xb5, 0xb7, 0x8b, 0x0a, 0xb0, 0xa8, 0x18, 0x3e, 0xf9,
    0xe7, 0x0a, 0x67, 0xe1, 0xfb, 0xa6, 0xf3, 0xd1, 0xea, 0x55,
    0x76, 0x46, 0xfe, 0x6c, 0x82, 0xc5, 0xde, 0xa6, 0x5a, 0xde,
    0xc9, 0x2d, 0x61, 0x3b, 0x1b, 0x45, 0xc0, 0xf3, 0xb2, 0x62,
    0xe7, 0x59, 0xd0, 0x0c, 0x76, 0xf0, 0xd5, 0x9a, 0x00, 0x62,
    0x7e, 0xb9, 0xdc, 0x0d, 0x3a, 0x6c, 0xab, 0x97, 0xf6, 0x4f,
    0xd2, 0x8d, 0x78, 0xbd };
  CK_RV rv;
  CK_C_GetFunctionList getList = NULL;
  void *dl = NULL;
  CK_SLOT_ID slots[8];
  CK_ULONG nslots = 8;
  CK_SESSION_HANDLE sess = 0;
  CK_OBJECT_HANDLE base = 0;
  CK_BYTE val[32], zero = 0;
  CK_BYTE label[] = "SP800-108 test label", ctx[] = "SP800-108 test context";
  CK_ULONG i, len40 = 40, lens[] = { 16, 20, 32 };
  CK_SP800_108_COUNTER_FORMAT be32 = { CK_FALSE, 32 }, be8 = { CK_FALSE, 8 };
  CK_SP800_108_COUNTER_FORMAT le16 = { CK_TRUE, 16 }, odd = { CK_FALSE, 12 };
  CK_SP800_108_DKM_LENGTH_FORMAT keys32 = {
    CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS, CK_FALSE, 32 };
  CK_SP800_108_DKM_LENGTH_FORMAT keys16 = {
    CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS, CK_FALSE, 16 };
  CK_SP800_108_DKM_LENGTH_FORMAT keysLe24 = {
    CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS, CK_TRUE, 24 };
  CK_SP800_108_DKM_LENGTH_FORMAT segs32 = {
    CK_SP800_108_DKM_LENGTH_SUM_OF_SEGMENTS, CK_FALSE, 32 };

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  dl = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  CHECK(dl != NULL, "dlopen %s", argv[1]);
  if (dl == NULL) {
    return 1;
  }
  getList = (CK_C_GetFunctionList)dlsym(dl, "C_GetFunctionList");
  CHECK(getList != NULL, "dlsym C_GetFunctionList");
  if (getList == NULL) {
    return 1;
  }
  rv = getList(&f);
  CHECK(rv == CKR_OK && f != NULL, "C_GetFunctionList ok");
  if (rv != CKR_OK || f == NULL) {
    return 1;
  }
  rv = f->C_Initialize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Initialize ok");
  rv = f->C_GetSlotList(CK_FALSE, slots, &nslots);
  CHECK(rv == CKR_OK && nslots >= 1, "slot present");
  rv = f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                        NULL_PTR, NULL_PTR, &sess);
  CHECK(rv == CKR_OK && sess != 0, "OpenSession RW ok");
  rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR)"1234", 4);
  CHECK(rv == CKR_OK, "Login user ok");

  for (i = 0; i < 32; i++) {
    val[i] = (CK_BYTE)i;
  }
  {
    CK_ATTRIBUTE t[] = {
      { CKA_CLASS, &seccls, sizeof(seccls) },
      { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
      { CKA_DERIVE, &bTrue, sizeof(bTrue) },
      { CKA_VALUE, val, sizeof(val) }
    };
    rv = f->C_CreateObject(sess, t, 4, &base);
    CHECK(rv == CKR_OK && base != 0, "import base (rv=0x%lx)",
          (unsigned long)rv);
  }

#define ITER(fmt) { CK_SP800_108_ITERATION_VARIABLE, &fmt, sizeof(fmt) }
#define ITER_NONE { CK_SP800_108_ITERATION_VARIABLE, NULL_PTR, 0 }
#define COUNTER(fmt) { CK_SP800_108_COUNTER, &fmt, sizeof(fmt) }
#define DKMLEN(fmt) { CK_SP800_108_DKM_LENGTH, &fmt, sizeof(fmt) }
#define BYTES(b, n) { CK_SP800_108_BYTE_ARRAY, b, n }
#define FIXED BYTES(label, 20), BYTES(&zero, 1), BYTES(ctx, 22)
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
  {
    CK_PRF_DATA_PARAM keys[] = { ITER(be32), FIXED, DKMLEN(keys32) };
    CK_PRF_DATA_PARAM segs[] = { ITER(be32), FIXED, DKMLEN(segs32) };
    CK_PRF_DATA_PARAM mid[] = { BYTES(label, 20), BYTES(&zero, 1),
                                DKMLEN(keys16), ITER(be8), BYTES(ctx, 22) };
    CK_PRF_DATA_PARAM le[] = { ITER(le16), FIXED, DKMLEN(keysLe24) };
    CK_PRF_DATA_PARAM fb[] = { ITER_NONE, COUNTER(be32), FIXED,
                               DKMLEN(keys32) };
    CK_PRF_DATA_PARAM dp[] = { ITER_NONE, COUNTER(be8), FIXED,
                               DKMLEN(keys32) };
    expect(sess, CKM_SP800_108_COUNTER_KDF, base, keys, COUNT(keys), lens, 3,
           want_keys, "three keys, length of the keys");
    expect(sess, CKM_SP800_108_COUNTER_KDF, base, segs, COUNT(segs), lens, 3,
           want_segs, "three keys, length of the segments");
    expect(sess, CKM_SP800_108_COUNTER_KDF, base, mid, COUNT(mid), &len40, 1,
           want_mid, "length and counter in the middle");
    expect(sess, CKM_SP800_108_COUNTER_KDF, base, le, COUNT(le), &len40, 1,
           want_le, "little-endian counter and length");
    expect(sess, CKM_SP800_108_FEEDBACK_KDF, base, fb, COUNT(fb), &len40, 1,
           want_fb, "feedback with a counter");
    expect(sess, CKM_SP800_108_DOUBLE_PIPELINE_KDF, base, dp, COUNT(dp),
           &len40, 1, want_dp, "double pipeline with a counter");
  }
  {
    /* Issue #86: every key starts a new segment, 48 and 16 bytes of
     * SHA-256 take three (PKCS #11 3.2 section 6.42.6). */
    CK_BYTE shortLabel[] = "label", shortCtx[] = "context", iv[16];
    CK_ULONG two[] = { 16, 16 }, ex[] = { 48, 16 };
#define SHORT BYTES(shortLabel, 5), BYTES(&zero, 1), BYTES(shortCtx, 7)
    CK_PRF_DATA_PARAM keys[] = { ITER(be32), SHORT, DKMLEN(keys32) };
    CK_PRF_DATA_PARAM segs[] = { ITER(be32), SHORT, DKMLEN(segs32) };
    CK_PRF_DATA_PARAM fb[] = { ITER_NONE, SHORT, DKMLEN(segs32) };
    CK_SP800_108_FEEDBACK_KDF_PARAMS fp = {
      CKM_SHA256_HMAC, COUNT(fb), fb, sizeof(iv), iv, 1, NULL_PTR };
    CK_MECHANISM m = { CKM_SP800_108_FEEDBACK_KDF, &fp, sizeof(fp) };
    CK_ATTRIBUTE t[] = {
      { CKA_CLASS, &seccls, sizeof(seccls) },
      { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
      { CKA_VALUE_LEN, &ex[0], sizeof(ex[0]) },
      { CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
      { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
    };
    CK_ATTRIBUTE t2[5];
    CK_OBJECT_HANDLE first = 0, second = 0;
    CK_DERIVED_KEY dk = { t2, 5, &second };
    CK_BYTE got[64];
    CK_ATTRIBUTE g = { CKA_VALUE, got, sizeof(got) };

    expect(sess, CKM_SP800_108_COUNTER_KDF, base, keys, COUNT(keys), two, 2,
           want_issue, "two 16-byte keys");
    expect(sess, CKM_SP800_108_COUNTER_KDF, base, keys, COUNT(keys), ex, 2,
           want_48keys, "48 and 16 bytes, length of the keys");
    expect(sess, CKM_SP800_108_COUNTER_KDF, base, segs, COUNT(segs), ex, 2,
           want_48segs, "48 and 16 bytes, length of the segments");

    /* expect() has no IV, so the feedback case is spelled out. */
    for (i = 0; i < sizeof(iv); i++) {
      iv[i] = (CK_BYTE)i;
    }
    memcpy(t2, t, sizeof(t));
    t2[2].pValue = &ex[1];
    fp.pAdditionalDerivedKeys = &dk;
    rv = f->C_DeriveKey(sess, &m, base, t, 5, &first);
    CHECK(rv == CKR_OK, "feedback 48 and 16 derives (rv=0x%lx)",
          (unsigned long)rv);
    rv = f->C_GetAttributeValue(sess, first, &g, 1);
    CHECK(rv == CKR_OK && g.ulValueLen == 48 && !memcmp(got, want_fb48, 48),
          "feedback first key has the expected bytes");
    g.ulValueLen = sizeof(got);
    rv = f->C_GetAttributeValue(sess, second, &g, 1);
    CHECK(rv == CKR_OK && g.ulValueLen == 16 &&
          !memcmp(got, want_fb48 + 48, 16),
          "feedback second key has the expected bytes");
    CHECK(f->C_DestroyObject(sess, first) == CKR_OK &&
          f->C_DestroyObject(sess, second) == CKR_OK, "feedback keys destroyed");
  }
  {
    CK_SP800_108_DKM_LENGTH_FORMAT unknown = { 3, CK_FALSE, 32 };
    CK_OBJECT_HANDLE otherKey = base;
    CK_PRF_DATA_PARAM method[] = { ITER(be32), FIXED, DKMLEN(unknown) };
    CK_PRF_DATA_PARAM handle[] = {
      ITER(be32), { CK_SP800_108_KEY_HANDLE, &otherKey, sizeof(otherKey) } };
    refuse(sess, CKM_SP800_108_COUNTER_KDF, base, method, COUNT(method),
           "an unknown length method");
    refuse(sess, CKM_SP800_108_COUNTER_KDF, base, handle, COUNT(handle),
           "a key handle in the input");
  }
  {
    CK_PRF_DATA_PARAM none[] = { FIXED, DKMLEN(keys32) };
    CK_PRF_DATA_PARAM bare[] = { ITER_NONE, FIXED };
    CK_PRF_DATA_PARAM fmt[] = { ITER(be32), FIXED };
    CK_PRF_DATA_PARAM both[] = { ITER(be32), COUNTER(be32), FIXED };
    CK_PRF_DATA_PARAM twoIter[] = { ITER(be32), ITER(be32), FIXED };
    CK_PRF_DATA_PARAM twoLen[] = { ITER(be32), DKMLEN(keys32),
                                   DKMLEN(keys32) };
    CK_PRF_DATA_PARAM twoCount[] = { ITER_NONE, COUNTER(be32), COUNTER(be32) };
    CK_PRF_DATA_PARAM width[] = { ITER(odd), FIXED };
    refuse(sess, CKM_SP800_108_COUNTER_KDF, base, none, COUNT(none),
           "no iteration variable");
    refuse(sess, CKM_SP800_108_COUNTER_KDF, base, bare, COUNT(bare),
           "counter mode without a counter format");
    refuse(sess, CKM_SP800_108_COUNTER_KDF, base, both, COUNT(both),
           "counter mode with a second counter");
    refuse(sess, CKM_SP800_108_COUNTER_KDF, base, twoIter, COUNT(twoIter),
           "two iteration variables");
    refuse(sess, CKM_SP800_108_COUNTER_KDF, base, twoLen, COUNT(twoLen),
           "two lengths");
    refuse(sess, CKM_SP800_108_COUNTER_KDF, base, width, COUNT(width),
           "a 12-bit counter");
    refuse(sess, CKM_SP800_108_FEEDBACK_KDF, base, fmt, COUNT(fmt),
           "feedback with a format on the iteration variable");
    refuse(sess, CKM_SP800_108_DOUBLE_PIPELINE_KDF, base, fmt, COUNT(fmt),
           "double pipeline with a format on the iteration variable");
    refuse(sess, CKM_SP800_108_FEEDBACK_KDF, base, twoCount, COUNT(twoCount),
           "feedback with two counters");
  }
  CHECK(f->C_DestroyObject(sess, base) == CKR_OK, "base destroyed");

  rv = f->C_Logout(sess);
  CHECK(rv == CKR_OK, "Logout ok");
  rv = f->C_CloseSession(sess);
  CHECK(rv == CKR_OK, "CloseSession ok");
  rv = f->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok");
  dlclose(dl);

  if (g_failures == 0) {
    printf("PASS: consumer_sp800_108 (SP 800-108 PRF input)\n");
    return 0;
  }
  printf("FAILURES: %d\n", g_failures);
  return 1;
}
