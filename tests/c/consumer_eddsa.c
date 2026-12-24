/* tests/c/consumer_eddsa.c - EdDSA keys by curve name and by OID.
 *
 * PKCS#11 v3.2 section 6.3.14: a key whose CKA_EC_PARAMS is a curveName is
 * an RFC 8032 key and the mechanism parameter selects the scheme (Table 73);
 * a key named by OID is an RFC 8410 key and always signs in pure mode.
 * CKA_EC_PARAMS keeps the form that the client gave.
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module and drives it through the pinned 3.2 headers.
 * This TU deliberately includes ONLY the pinned vendor headers; it never
 * consumes provider-generated artifacts (enforced by the driver script's
 * independence guard).
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_eddsa <path-to-libhaskoki.so>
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

#define CHECK_RV(got, want, ...)                                           \
  do {                                                                     \
    CK_RV rv_ = (got);                                                     \
    CHECK(rv_ == (want), __VA_ARGS__);                                     \
    if (rv_ != (want))                                                     \
      printf("  0x%lx, want 0x%lx\n", (unsigned long)rv_,                  \
             (unsigned long)(want));                                       \
  } while (0)

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static CK_FUNCTION_LIST_PTR f = NULL;
static CK_SESSION_HANDLE s;
static CK_BBOOL bTrue = CK_TRUE, bFalse = CK_FALSE;
static CK_OBJECT_CLASS cPub = CKO_PUBLIC_KEY, cPriv = CKO_PRIVATE_KEY;
static CK_KEY_TYPE edwards = CKK_EC_EDWARDS, montgomery = CKK_EC_MONTGOMERY;

typedef struct {
  CK_BYTE b[128];
  CK_ULONG n;
} bytes;

static bytes unhex(const char *h) {
  bytes r = {{0}, strlen(h) / 2};
  for (CK_ULONG i = 0; i < r.n; i++) {
    unsigned v = 0;
    (void)sscanf(h + 2 * i, "%2x", &v);
    r.b[i] = (CK_BYTE)v;
  }
  return r;
}

/* CKA_EC_PARAMS as a curveName: a PrintableString. */
static bytes curve_name(const char *name) {
  bytes r = {{0x13, (CK_BYTE)strlen(name)}, strlen(name) + 2};
  memcpy(r.b + 2, name, strlen(name));
  return r;
}

static const struct {
  const char *what, *curve;
  CK_BBOOL ph;
  const char *seed, *point, *msg, *ctx, *sig;
} vectors[] = {
    {"Ed25519ctx, foo", "edwards25519", CK_FALSE,
     "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
     "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
     "f726936d19c800494e3fdaff20b276a8", "666f6f",
     "55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a"
     "8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d"},
    {"Ed25519ph, TEST abc", "edwards25519", CK_TRUE,
     "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     "616263", "",
     "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae41"
     "31f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406"},
    {"Ed448, Blank", "edwards448", CK_FALSE,
     "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3"
     "528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
     "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778"
     "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
     "", "",
     "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f"
     "2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a"
     "9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db"
     "b61149f05a7363268c71d95808ff2e652600"},
    {"Ed448, 1 octet (with context)", "edwards448", CK_FALSE,
     "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a"
     "fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
     "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c086"
     "6aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
     "03", "666f6f",
     "d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2"
     "151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da"
     "1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d"
     "5428407e85dcbc98a49155c13764e66c3c00"},
    {"Ed448ph, TEST abc", "edwards448", CK_TRUE,
     "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42"
     "ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49",
     "259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743"
     "c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880",
     "616263", "",
     "822f6901f7480f3d5f562c592994d9693602875614483256505600bbc281ae38"
     "1f54d6bce2ea911574932f52a4e6cadd78769375ec3ffd1b801a0d9b3f4030cd"
     "433964b6457ea39476511214f97469b57dd32dbc560a9a94d00bff07620464a3"
     "ad203df7dc7ce360c3cd3696d9d9fab90f00"},
    {"Ed448ph, TEST abc (with context)", "edwards448", CK_TRUE,
     "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42"
     "ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49",
     "259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743"
     "c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880",
     "616263", "666f6f",
     "c32299d46ec8ff02b54540982814dce9a05812f81962b649d528095916a2aa48"
     "1065b1580423ef927ecf0af5888f90da0f6a9a85ad5dc3f280d91224ba9911a3"
     "653d00e484e2ce232521481c8658df304bb7745a73514cdb9bf3e15784ab7128"
     "4f8d0704a608c54a6b62d97beb511d132100"},
};

static void open_token(void) {
  CK_SLOT_ID slots[16];
  CK_ULONG n = COUNT(slots);
  CHECK_RV(f->C_Initialize(NULL), CKR_OK, "initialize");
  CHECK_RV(f->C_GetSlotList(CK_TRUE, slots, &n), CKR_OK, "slots");
  CHECK_RV(f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                            NULL, NULL, &s),
           CKR_OK, "session");
  CHECK_RV(f->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4), CKR_OK,
           "login");
}

static CK_OBJECT_HANDLE import_half(int priv, const bytes *params,
                                    const bytes *value) {
  CK_OBJECT_HANDLE h = 0;
  CK_ATTRIBUTE t[] = {
      {CKA_CLASS, priv ? &cPriv : &cPub, sizeof(CK_OBJECT_CLASS)},
      {CKA_KEY_TYPE, &edwards, sizeof(edwards)},
      {CKA_EC_PARAMS, (void *)params->b, params->n},
      {priv ? CKA_VALUE : CKA_EC_POINT, (void *)value->b, value->n},
      {priv ? CKA_SIGN : CKA_VERIFY, &bTrue, sizeof(bTrue)}};
  CHECK_RV(f->C_CreateObject(s, t, COUNT(t), &h), CKR_OK, "import %s",
           priv ? "private" : "public");
  return h;
}

/* The stored CKA_EC_PARAMS are the bytes of the template. */
static void check_params(const char *what, CK_OBJECT_HANDLE h,
                         const bytes *want) {
  CK_BYTE got[64];
  CK_ATTRIBUTE a = {CKA_EC_PARAMS, got, sizeof(got)};
  CHECK_RV(f->C_GetAttributeValue(s, h, &a, 1), CKR_OK, "%s: read", what);
  CHECK(a.ulValueLen == want->n && memcmp(got, want->b, want->n) == 0,
        "%s: CKA_EC_PARAMS came back in another form (%lu bytes)", what,
        (unsigned long)a.ulValueLen);
}

/* RFC 8032 sections 7.2 to 7.5, in one part and in several. */
static void rfc_vectors(void) {
  for (size_t i = 0; i < COUNT(vectors); i++) {
    bytes params = curve_name(vectors[i].curve);
    bytes seed = unhex(vectors[i].seed), point = unhex(vectors[i].point);
    bytes msg = unhex(vectors[i].msg), ctx = unhex(vectors[i].ctx);
    bytes want = unhex(vectors[i].sig);
    CK_EDDSA_PARAMS p = {vectors[i].ph, ctx.n, ctx.n ? ctx.b : NULL};
    CK_EDDSA_PARAMS other = {!vectors[i].ph, 3, (CK_BYTE_PTR) "bar"};
    CK_MECHANISM m = {CKM_EDDSA, &p, sizeof(p)};
    CK_MECHANISM mOther = {CKM_EDDSA, &other, sizeof(other)};
    CK_OBJECT_HANDLE prv = import_half(1, &params, &seed);
    CK_OBJECT_HANDLE pub = import_half(0, &params, &point);
    CK_BYTE sig[128];
    CK_ULONG n = sizeof(sig);
    const char *what = vectors[i].what;

    CHECK_RV(f->C_SignInit(s, &m, prv), CKR_OK, "%s: sign init", what);
    CHECK_RV(f->C_Sign(s, msg.b, msg.n, sig, &n), CKR_OK, "%s: sign", what);
    CHECK(n == want.n && memcmp(sig, want.b, n) == 0,
          "%s: not the signature of the RFC", what);
    CHECK_RV(f->C_VerifyInit(s, &m, pub), CKR_OK, "%s: verify init", what);
    CHECK_RV(f->C_Verify(s, msg.b, msg.n, want.b, want.n), CKR_OK,
             "%s: verify", what);
    CHECK_RV(f->C_VerifyInit(s, &mOther, pub), CKR_OK, "%s: other init", what);
    CHECK_RV(f->C_Verify(s, msg.b, msg.n, want.b, want.n),
             CKR_SIGNATURE_INVALID, "%s: another scheme verifies", what);
    if (msg.n < 2) continue;
    n = sizeof(sig);
    CHECK_RV(f->C_SignInit(s, &m, prv), CKR_OK, "%s: parts init", what);
    CHECK_RV(f->C_SignUpdate(s, msg.b, 1), CKR_OK, "%s: part 1", what);
    CHECK_RV(f->C_SignUpdate(s, msg.b + 1, msg.n - 1), CKR_OK, "%s: part 2",
             what);
    CHECK_RV(f->C_SignFinal(s, sig, &n), CKR_OK, "%s: final", what);
    CHECK(n == want.n && memcmp(sig, want.b, n) == 0,
          "%s: the parts give another signature", what);
  }
}

/* The parameters that each form of key takes. */
static void parameter_rules(void) {
  static CK_BYTE big[256];
  static const struct {
    const char *what;
    CK_BBOOL param, ph;
    CK_ULONG ctx;
    int name25519, name448, oid; /* accepted? */
  } rows[] = {{"no parameter", 0, 0, 0, 1, 0, 1},
              {"empty context", 1, 0, 0, 0, 1, 1},
              {"context", 1, 0, 3, 1, 1, 0},
              {"longest context", 1, 0, 255, 1, 1, 0},
              {"too long context", 1, 0, 256, 0, 0, 0},
              {"prehash", 1, 1, 0, 1, 1, 0},
              {"prehash and context", 1, 1, 3, 1, 1, 0},
              {"prehash and too long context", 1, 1, 256, 0, 0, 0}};
  /* The Ed25519ctx and the blank Ed448 key. */
  bytes seed25519 = unhex(vectors[0].seed), point25519 = unhex(vectors[0].point);
  bytes seed448 = unhex(vectors[2].seed), point448 = unhex(vectors[2].point);
  struct {
    const char *what;
    bytes params, *seed, *point;
  } keys[] = {{"edwards25519", curve_name("edwards25519"), &seed25519, &point25519},
              {"edwards448", curve_name("edwards448"), &seed448, &point448},
              {"id-Ed25519", unhex("06032b6570"), &seed25519, &point25519},
              {"id-Ed448", unhex("06032b6571"), &seed448, &point448}};
  for (size_t k = 0; k < COUNT(keys); k++) {
    CK_OBJECT_HANDLE prv = import_half(1, &keys[k].params, keys[k].seed);
    CK_OBJECT_HANDLE pub = import_half(0, &keys[k].params, keys[k].point);
    for (size_t i = 0; i < COUNT(rows); i++) {
      CK_EDDSA_PARAMS p = {rows[i].ph, rows[i].ctx, rows[i].ctx ? big : NULL};
      CK_MECHANISM m = {CKM_EDDSA, rows[i].param ? &p : NULL,
                        rows[i].param ? sizeof(p) : 0};
      int ok = k == 0 ? rows[i].name25519 : k == 1 ? rows[i].name448
                                                   : rows[i].oid;
      CK_RV want = ok ? CKR_OK : CKR_MECHANISM_PARAM_INVALID;
      CK_BYTE sig[128];
      CK_ULONG n = sizeof(sig);
      CK_RV rs = f->C_SignInit(s, &m, prv);
      CHECK_RV(rs, want, "%s, %s: sign init", keys[k].what, rows[i].what);
      if (rs == CKR_OK)
        CHECK_RV(f->C_Sign(s, (CK_BYTE_PTR) "msg", 3, sig, &n), CKR_OK,
                 "%s, %s: sign", keys[k].what, rows[i].what);
      CK_RV rv = f->C_VerifyInit(s, &m, pub);
      CHECK_RV(rv, want, "%s, %s: verify init", keys[k].what, rows[i].what);
      if (rv == CKR_OK)
        CHECK_RV(f->C_Verify(s, (CK_BYTE_PTR) "msg", 3, sig, n), CKR_OK,
                 "%s, %s: verify", keys[k].what, rows[i].what);
    }
  }
}

static CK_ULONG count_by_params(CK_BYTE id, const bytes *params,
                                CK_OBJECT_HANDLE *out) {
  CK_ULONG n = 0;
  CK_ATTRIBUTE t[] = {{CKA_ID, &id, 1},
                      {CKA_EC_PARAMS, (void *)params->b, params->n}};
  CHECK_RV(f->C_FindObjectsInit(s, t, COUNT(t)), CKR_OK, "find init");
  CHECK_RV(f->C_FindObjects(s, out, 4, &n), CKR_OK, "find");
  CHECK_RV(f->C_FindObjectsFinal(s), CKR_OK, "find final");
  return n;
}

/* The form stays with both halves of a pair, copies, wrapped keys, derived
 * public keys, and the key in the store. */
static void forms_kept(void) {
  struct {
    const char *what;
    CK_MECHANISM_TYPE gen;
    CK_KEY_TYPE *type;
    bytes params, other, wrong;
  } rows[] = {
      {"edwards25519", CKM_EC_EDWARDS_KEY_PAIR_GEN, &edwards,
       curve_name("edwards25519"), unhex("06032b6570"), curve_name("edwards448")},
      {"edwards448", CKM_EC_EDWARDS_KEY_PAIR_GEN, &edwards,
       curve_name("edwards448"), unhex("06032b6571"), curve_name("edwards25519")},
      {"id-Ed25519", CKM_EC_EDWARDS_KEY_PAIR_GEN, &edwards,
       unhex("06032b6570"), curve_name("edwards25519"), unhex("06032b6571")},
      {"curve25519", CKM_EC_MONTGOMERY_KEY_PAIR_GEN, &montgomery,
       curve_name("curve25519"), unhex("06032b656e"), curve_name("curve448")},
      {"curve448", CKM_EC_MONTGOMERY_KEY_PAIR_GEN, &montgomery,
       curve_name("curve448"), unhex("06032b656f"), curve_name("curve25519")}};
  CK_BYTE kek[32] = {7};
  CK_OBJECT_CLASS secret = CKO_SECRET_KEY;
  CK_KEY_TYPE aes = CKK_AES;
  CK_ATTRIBUTE kt[] = {{CKA_CLASS, &secret, sizeof(secret)},
                       {CKA_KEY_TYPE, &aes, sizeof(aes)},
                       {CKA_VALUE, kek, sizeof(kek)},
                       {CKA_WRAP, &bTrue, sizeof(bTrue)},
                       {CKA_UNWRAP, &bTrue, sizeof(bTrue)}};
  CK_MECHANISM kwp = {CKM_AES_KEY_WRAP_KWP, NULL, 0};
  CK_MECHANISM toPub = {CKM_PUB_KEY_FROM_PRIV_KEY, NULL, 0};
  CK_OBJECT_HANDLE w = 0, found[4];
  CHECK_RV(f->C_CreateObject(s, kt, COUNT(kt), &w), CKR_OK, "wrapping key");
  for (size_t i = 0; i < COUNT(rows); i++) {
    const char *what = rows[i].what;
    CK_BYTE id = (CK_BYTE)(0xe0 + i), blob[256];
    CK_ULONG n = sizeof(blob);
    CK_MECHANISM gen = {rows[i].gen, NULL, 0};
    CK_OBJECT_HANDLE pub = 0, prv = 0, h = 0;
    CK_ATTRIBUTE pt[] = {{CKA_EC_PARAMS, rows[i].params.b, rows[i].params.n},
                         {CKA_TOKEN, &bTrue, sizeof(bTrue)},
                         {CKA_ID, &id, 1}};
    CK_ATTRIBUTE st[] = {{CKA_TOKEN, &bTrue, sizeof(bTrue)},
                         {CKA_ID, &id, 1},
                         {CKA_EXTRACTABLE, &bTrue, sizeof(bTrue)},
                         {CKA_DERIVE, &bTrue, sizeof(bTrue)},
                         {CKA_EC_PARAMS, rows[i].other.b, rows[i].other.n}};
    CK_ATTRIBUTE copy = {CKA_TOKEN, &bFalse, sizeof(bFalse)};
    CK_ATTRIBUTE ut[] = {{CKA_CLASS, &cPriv, sizeof(cPriv)},
                         {CKA_KEY_TYPE, rows[i].type, sizeof(CK_KEY_TYPE)},
                         {CKA_EC_PARAMS, rows[i].params.b, rows[i].params.n}};
    bytes oid = rows[i].params.b[0] == 0x06 ? rows[i].params : rows[i].other;
    CHECK_RV(f->C_GenerateKeyPair(s, &gen, pt, COUNT(pt), st, COUNT(st), &pub,
                                  &prv),
             CKR_TEMPLATE_INCONSISTENT, "%s: halves in two forms", what);
    CHECK_RV(f->C_GenerateKeyPair(s, &gen, pt, COUNT(pt), st, COUNT(st) - 1,
                                  &pub, &prv),
             CKR_OK, "%s: generate", what);
    check_params(what, pub, &rows[i].params);
    check_params(what, prv, &rows[i].params);
    CHECK(count_by_params(id, &rows[i].params, found) == 2,
          "%s: not found by its own form", what);
    CHECK(count_by_params(id, &rows[i].other, found) == 0,
          "%s: found by the other form", what);
    CHECK_RV(f->C_CopyObject(s, prv, &copy, 1, &h), CKR_OK, "%s: copy", what);
    check_params(what, h, &rows[i].params);
    CHECK_RV(f->C_DeriveKey(s, &toPub, prv, &copy, 1, &h), CKR_OK,
             "%s: public from private", what);
    check_params(what, h, &rows[i].params);
    CHECK_RV(f->C_WrapKey(s, &kwp, w, prv, blob, &n), CKR_OK, "%s: wrap", what);
    CHECK_RV(f->C_UnwrapKey(s, &kwp, w, blob, n, ut, 2, &h), CKR_OK,
             "%s: unwrap", what);
    check_params("unwrapped without the attribute", h, &oid);
    CHECK_RV(f->C_UnwrapKey(s, &kwp, w, blob, n, ut, 3, &h), CKR_OK,
             "%s: unwrap with the form", what);
    check_params("unwrapped with the attribute", h, &rows[i].params);
    ut[2].pValue = rows[i].wrong.b;
    ut[2].ulValueLen = rows[i].wrong.n;
    CHECK_RV(f->C_UnwrapKey(s, &kwp, w, blob, n, ut, 3, &h),
             CKR_TEMPLATE_INCONSISTENT, "%s: unwrap as another curve", what);
  }

  CHECK_RV(f->C_Finalize(NULL), CKR_OK, "finalize before the restart");
  open_token();
  for (size_t i = 0; i < COUNT(rows); i++) {
    CK_ULONG n = count_by_params((CK_BYTE)(0xe0 + i), &rows[i].params, found);
    CHECK(n == 2, "%s: %lu keys after the restart", rows[i].what,
          (unsigned long)n);
    while (n-- > 0) {
      check_params(rows[i].what, found[n], &rows[i].params);
      CHECK_RV(f->C_DestroyObject(s, found[n]), CKR_OK, "destroy");
    }
  }
}

/* Its own SQLite store, so that the keys outlive C_Finalize. */
static int configure(void) {
  static char dir[] = "/tmp/haskoki-eddsa-XXXXXX", cfg[64];
  FILE *out;
  if (mkdtemp(dir) == NULL) return 0;
  snprintf(cfg, sizeof(cfg), "%s/c.toml", dir);
  out = fopen(cfg, "w");
  if (out == NULL) return 0;
  fprintf(out, "schema_version = 1\n[storage]\nkind = \"sqlite\"\n"
               "path = \"%s/t.sqlite\"\n", dir);
  fclose(out);
  return setenv("HASKOKI_CONFIG", cfg, 1) == 0;
}

int main(int argc, char **argv) {
  void *so;
  CK_C_GetFunctionList getList;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  so = dlopen(argv[1], RTLD_NOW);
  if (so == NULL) {
    fprintf(stderr, "dlopen: %s\n", dlerror());
    return 2;
  }
  *(void **)(&getList) = dlsym(so, "C_GetFunctionList");
  if (!configure() || getList == NULL || getList(&f) != CKR_OK) {
    printf("FAIL: setup\n");
    return 1;
  }
  open_token();
  rfc_vectors();
  parameter_rules();
  forms_kept();
  CHECK_RV(f->C_Finalize(NULL), CKR_OK, "finalize");
  if (g_failures != 0) {
    printf("consumer_eddsa: %d FAILURES\n", g_failures);
    return 1;
  }
  printf("consumer_eddsa: all checks passed\n");
  return 0;
}
