/* tests/c/consumer_template_attrs.c - direct-load consumer: template attributes.
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module and pins the T1 template-attribute slice:
 *   - C_CreateObject secret-key import carries CKA_ALLOWED_MECHANISMS
 *     (accepted, readable back, enforced: listed mech works, unlisted
 *     mech is refused)
 *   - CKA_VALUE_LEN coherence on import: must match len(CKA_VALUE);
 *     oversized/absurd VALUE_LEN refused; AES lengths restricted to
 *     16/24/32
 *   - CKA_COPYABLE=false blocks C_CopyObject; CKA_DESTROYABLE=false
 *     blocks C_DestroyObject (true allows it); a copy cannot set
 *     CKA_EXTRACTABLE=true on a key created without it
 *   - C_SetAttributeValue: LABEL/APPLICATION/ID mutable; EXTRACTABLE
 *     only true->false; SENSITIVE only false->true;
 *     COPYABLE/DESTROYABLE only true->false; TOKEN, CLASS, KEY_TYPE,
 *     VALUE, VALUE_LEN never mutable; mixed templates are atomic
 *     (all-or-nothing)
 *   - CKO_CERTIFICATE creation with CERTIFICATE_TYPE/VALUE/SUBJECT/ID
 *   - CKO_DATA up to 1 MiB round-trips
 *   - CKA_ENCAPSULATE on AES keygen refused (non-PQC key)
 *   - CKA_DERIVE omitted on import reads CK_FALSE; the other usage
 *     attributes read CK_TRUE when the key type has a mechanism for
 *     them, and an explicit CK_FALSE wins
 *   - CKA_VALUE of generated keys is the raw key value, and absent
 *     where the attribute table has none; a raw value re-imports as
 *     the same key
 *
 * This TU deliberately includes ONLY the pinned vendor headers; it
 * never consumes provider-generated artifacts (enforced by the
 * driver script's independence guard).
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_template_attrs <path-to-libhaskoki.so>
 *
 * The ALLOWED_MECHANISMS readback and the oversized-VALUE_LEN legs
 * are direct-only (isProxy-gated): the pkcs11-proxy-ng Rust shim
 * mangles the 0x40000600 attribute id on the response path and
 * panics allocating for VALUE_LEN=2^64-1 ("exceeds allocation
 * limit"), so those pins assert our module's contract, not the
 * shim's. All other legs run in both topologies under
 * scripts/test-proxy-parity.sh.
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
#include <unistd.h>

static int g_failures = 0;

#define CHECK(cond, ...)                                                   \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("crypto: FAIL [%s:%d]: ", __FILE__, __LINE__);                \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("crypto: ok: ");                                              \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)

/* Hermetic config: real-crypto engine, trace off (no stray files),
 * memory storage. */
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
  char tmpl[] = "/tmp/haskoki-consumer-XXXXXX";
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

/* Length of an attribute, or CK_UNAVAILABLE_INFORMATION; the call's
 * return value lands in *rv. */
static CK_ULONG attr_len(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE sess,
                         CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_TYPE type,
                         CK_RV *rv) {
  CK_ATTRIBUTE q = {type, NULL_PTR, 0};
  *rv = f->C_GetAttributeValue(sess, obj, &q, 1);
  return q.ulValueLen;
}

/* One boolean attribute; CK_FALSE and rv on failure. */
static CK_BBOOL attr_bool(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE sess,
                          CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_TYPE type,
                          CK_RV *rv) {
  CK_BBOOL b = CK_FALSE;
  CK_ATTRIBUTE q = {type, &b, sizeof(b)};
  *rv = f->C_GetAttributeValue(sess, obj, &q, 1);
  return b;
}

/* Attributes a pair template leaves out still read. */
static void check_pair_defaults(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE sess,
                                const char *name, CK_OBJECT_HANDLE pub,
                                CK_OBJECT_HANDLE priv) {
  CK_OBJECT_HANDLE both[2];
  CK_RV rv;
  size_t i;
  both[0] = pub;
  both[1] = priv;
  for (i = 0; i < 2; i++) {
    CHECK(attr_len(f, sess, both[i], CKA_START_DATE, &rv) == 0 && rv == CKR_OK,
          "%s start date reads empty", name);
    CHECK(attr_len(f, sess, both[i], CKA_END_DATE, &rv) == 0 && rv == CKR_OK,
          "%s end date reads empty", name);
  }
  CHECK(!attr_bool(f, sess, priv, CKA_ALWAYS_AUTHENTICATE, &rv) && rv == CKR_OK,
        "%s always-authenticate reads false", name);
  CHECK(!attr_bool(f, sess, priv, CKA_SIGN_RECOVER, &rv) && rv == CKR_OK,
        "%s sign-recover reads false", name);
  CHECK(!attr_bool(f, sess, pub, CKA_VERIFY_RECOVER, &rv) && rv == CKR_OK,
        "%s verify-recover reads false", name);
}

/* One generated pair: the private value has priv_len bytes, the public
 * value pub_len bytes, or is absent when pub_len is 0. */
static void check_pair_values(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE sess,
                              const char *name, CK_MECHANISM_TYPE gen,
                              CK_ATTRIBUTE extra, CK_ULONG priv_len,
                              CK_ULONG pub_len) {
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_MECHANISM m = {gen, NULL_PTR, 0};
  CK_ATTRIBUTE pubT[2];
  CK_ATTRIBUTE privT[] = {
      {CKA_TOKEN, &no, sizeof(no)},
      {CKA_SENSITIVE, &no, sizeof(no)},
      {CKA_EXTRACTABLE, &yes, sizeof(yes)},
  };
  CK_OBJECT_HANDLE pub = 0, priv = 0;
  CK_ULONG n;
  CK_RV rv;
  pubT[0].type = CKA_TOKEN;
  pubT[0].pValue = &no;
  pubT[0].ulValueLen = sizeof(no);
  pubT[1] = extra;
  rv = f->C_GenerateKeyPair(sess, &m, pubT, 2, privT, 3, &pub, &priv);
  CHECK(rv == CKR_OK, "%s pair generates (rv=0x%lx)", name, (unsigned long)rv);
  if (rv != CKR_OK) return;
  n = attr_len(f, sess, priv, CKA_VALUE, &rv);
  CHECK(rv == CKR_OK && n == priv_len, "%s private value is raw (%lu bytes)",
        name, (unsigned long)n);
  n = attr_len(f, sess, pub, CKA_VALUE, &rv);
  if (pub_len == 0)
    CHECK(rv == CKR_ATTRIBUTE_TYPE_INVALID, "%s public has no value (rv=0x%lx)",
          name, (unsigned long)rv);
  else
    CHECK(rv == CKR_OK && n == pub_len, "%s public value is raw (%lu bytes)",
          name, (unsigned long)n);
  check_pair_defaults(f, sess, name, pub, priv);
  f->C_DestroyObject(sess, pub);
  f->C_DestroyObject(sess, priv);
}

/* Export a generated EC key as (params, value), import it again, and
 * verify a signature of the new object with the original public key. */
static void check_ec_value_moves(CK_FUNCTION_LIST_PTR f,
                                 CK_SESSION_HANDLE sess, CK_BYTE *params,
                                 CK_ULONG params_len) {
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
  CK_KEY_TYPE kt = CKK_EC;
  CK_MECHANISM gen = {CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0};
  CK_MECHANISM ecdsa = {CKM_ECDSA, NULL_PTR, 0};
  CK_BYTE d[32], digest[32], sig[64];
  CK_ULONG sig_len = sizeof(sig);
  CK_OBJECT_HANDLE pub = 0, priv = 0, moved = 0;
  CK_ATTRIBUTE pubT[] = {{CKA_TOKEN, &no, sizeof(no)},
                         {CKA_EC_PARAMS, params, params_len}};
  CK_ATTRIBUTE privT[] = {{CKA_TOKEN, &no, sizeof(no)},
                          {CKA_SENSITIVE, &no, sizeof(no)},
                          {CKA_EXTRACTABLE, &yes, sizeof(yes)}};
  CK_ATTRIBUTE rd = {CKA_VALUE, d, sizeof(d)};
  CK_ATTRIBUTE imp[] = {{CKA_CLASS, &cls, sizeof(cls)},
                        {CKA_KEY_TYPE, &kt, sizeof(kt)},
                        {CKA_TOKEN, &no, sizeof(no)},
                        {CKA_SIGN, &yes, sizeof(yes)},
                        {CKA_EC_PARAMS, params, params_len},
                        {CKA_VALUE, d, sizeof(d)}};
  CK_ATTRIBUTE bare[] = {{CKA_CLASS, &cls, sizeof(cls)},
                         {CKA_KEY_TYPE, &kt, sizeof(kt)},
                         {CKA_TOKEN, &no, sizeof(no)},
                         {CKA_EC_PARAMS, params, params_len},
                         {CKA_VALUE, d, sizeof(d)}};
  CK_RV rv = f->C_GenerateKeyPair(sess, &gen, pubT, 2, privT, 3, &pub, &priv);
  CHECK(rv == CKR_OK, "EC pair to move generates");
  if (rv != CKR_OK) return;
  rv = f->C_GetAttributeValue(sess, priv, &rd, 1);
  CHECK(rv == CKR_OK && rd.ulValueLen == sizeof(d), "EC value exports");
  rv = f->C_CreateObject(sess, imp, 6, &moved);
  CHECK(rv == CKR_OK, "exported EC value imports");
  memset(digest, 0x3c, sizeof(digest));
  rv = f->C_SignInit(sess, &ecdsa, moved);
  if (rv == CKR_OK) rv = f->C_Sign(sess, digest, sizeof(digest), sig, &sig_len);
  CHECK(rv == CKR_OK, "moved EC key signs");
  rv = f->C_VerifyInit(sess, &ecdsa, pub);
  if (rv == CKR_OK) rv = f->C_Verify(sess, digest, sizeof(digest), sig, sig_len);
  CHECK(rv == CKR_OK, "original public key verifies the moved key");
  f->C_DestroyObject(sess, moved);
  moved = 0;
  /* The template of pkcs11-tool --write-object names no usage. */
  rv = f->C_CreateObject(sess, bare, 5, &moved);
  CHECK(rv == CKR_OK, "EC import without usage attributes ok");
  CHECK(attr_bool(f, sess, moved, CKA_SIGN, &rv) && rv == CKR_OK,
        "omitted CKA_SIGN reads CK_TRUE on an EC key");
  CHECK(!attr_bool(f, sess, moved, CKA_DECRYPT, &rv) && rv == CKR_OK,
        "omitted CKA_DECRYPT reads CK_FALSE on an EC key");
  sig_len = sizeof(sig);
  rv = f->C_SignInit(sess, &ecdsa, moved);
  if (rv == CKR_OK) rv = f->C_Sign(sess, digest, sizeof(digest), sig, &sig_len);
  CHECK(rv == CKR_OK, "EC key imported without usage attributes signs");
  f->C_DestroyObject(sess, moved);
  moved = 0;
  imp[3].pValue = &no;
  rv = f->C_CreateObject(sess, imp, 6, &moved);
  CHECK(rv == CKR_OK, "EC import with CKA_SIGN false ok");
  rv = f->C_SignInit(sess, &ecdsa, moved);
  CHECK(rv == CKR_KEY_FUNCTION_NOT_PERMITTED,
        "explicit CKA_SIGN false refuses (rv=0x%lx)", (unsigned long)rv);
  f->C_DestroyObject(sess, pub);
  f->C_DestroyObject(sess, priv);
  f->C_DestroyObject(sess, moved);
}

/* Create a private key from a parameter set and optional value and
 * seed (NULL leaves the attribute out). */
static CK_RV import_seeded(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE sess,
                           CK_KEY_TYPE kt, CK_ULONG set, CK_BYTE *value,
                           CK_ULONG value_len, CK_BYTE *seed,
                           CK_ULONG seed_len, CK_OBJECT_HANDLE *obj) {
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
  CK_ATTRIBUTE t[8] = {{CKA_CLASS, &cls, sizeof(cls)},
                       {CKA_KEY_TYPE, &kt, sizeof(kt)},
                       {CKA_TOKEN, &no, sizeof(no)},
                       {CKA_PARAMETER_SET, &set, sizeof(set)},
                       {CKA_SENSITIVE, &no, sizeof(no)},
                       {CKA_EXTRACTABLE, &yes, sizeof(yes)}};
  CK_ULONG n = 6;
  if (value != NULL) {
    t[n].type = CKA_VALUE;
    t[n].pValue = value;
    t[n++].ulValueLen = value_len;
  }
  if (seed != NULL) {
    t[n].type = CKA_SEED;
    t[n].pValue = seed;
    t[n++].ulValueLen = seed_len;
  }
  return f->C_CreateObject(sess, t, n, obj);
}

/* A private key import must not store a seed that does not expand to
 * the value next to it; a seed alone imports the expanded key. */
static void check_seeded_import(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE sess,
                                const char *name, CK_MECHANISM_TYPE gen,
                                CK_KEY_TYPE kt, CK_ULONG set,
                                CK_ULONG value_len, CK_ULONG seed_len) {
  static CK_BYTE value[8192];
  CK_BYTE seed[64];
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_MECHANISM m = {gen, NULL_PTR, 0};
  CK_ATTRIBUTE pubT[] = {{CKA_TOKEN, &no, sizeof(no)},
                         {CKA_PARAMETER_SET, &set, sizeof(set)}};
  CK_ATTRIBUTE privT[] = {{CKA_TOKEN, &no, sizeof(no)},
                          {CKA_SENSITIVE, &no, sizeof(no)},
                          {CKA_EXTRACTABLE, &yes, sizeof(yes)}};
  CK_ATTRIBUTE rd[] = {{CKA_VALUE, value, sizeof(value)},
                       {CKA_SEED, seed, sizeof(seed)}};
  CK_OBJECT_HANDLE pub = 0, priv = 0, obj = 0;
  CK_RV rv = f->C_GenerateKeyPair(sess, &m, pubT, 2, privT, 3, &pub, &priv);
  CHECK(rv == CKR_OK, "%s pair for seed import generates", name);
  if (rv != CKR_OK) return;
  rv = f->C_GetAttributeValue(sess, priv, rd, 2);
  CHECK(rv == CKR_OK && rd[0].ulValueLen == value_len &&
            rd[1].ulValueLen == seed_len,
        "%s generated value and seed read (rv=0x%lx)", name, (unsigned long)rv);
  if (rv != CKR_OK) return;
  rv = import_seeded(f, sess, kt, set, value, value_len, seed, seed_len, &obj);
  CHECK(rv == CKR_OK, "%s matching seed imports (rv=0x%lx)", name,
        (unsigned long)rv);
  if (rv == CKR_OK) f->C_DestroyObject(sess, obj);
  rv = import_seeded(f, sess, kt, set, value, value_len, seed, seed_len - 1,
                     &obj);
  CHECK(rv == CKR_ATTRIBUTE_VALUE_INVALID, "%s short seed refused (rv=0x%lx)",
        name, (unsigned long)rv);
  seed[0] ^= 1;
  rv = import_seeded(f, sess, kt, set, value, value_len, seed, seed_len, &obj);
  CHECK(rv == CKR_TEMPLATE_INCONSISTENT, "%s foreign seed refused (rv=0x%lx)",
        name, (unsigned long)rv);
  seed[0] ^= 1;
  rv = import_seeded(f, sess, kt, set, NULL, 0, seed, seed_len, &obj);
  CHECK(rv == CKR_OK, "%s seed alone imports (rv=0x%lx)", name,
        (unsigned long)rv);
  if (rv == CKR_OK) {
    static CK_BYTE expanded[8192];
    CK_ATTRIBUTE ex = {CKA_VALUE, expanded, sizeof(expanded)};
    rv = f->C_GetAttributeValue(sess, obj, &ex, 1);
    CHECK(rv == CKR_OK && ex.ulValueLen == value_len &&
              memcmp(expanded, value, value_len) == 0,
          "%s seed expands to the generated value", name);
    f->C_DestroyObject(sess, obj);
  }
  f->C_DestroyObject(sess, pub);
  f->C_DestroyObject(sess, priv);
}

/* Import a P-256 public key: the generator, or a point one bit off. */
static CK_RV import_point(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE sess,
                          CK_BYTE *params, CK_ULONG params_len,
                          CK_BYTE flip) {
  static const CK_BYTE g[] = {
      0x04, 0x41, 0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8,
      0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d,
      0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f,
      0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c,
      0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb,
      0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5};
  CK_BYTE point[sizeof(g)];
  CK_BBOOL no = CK_FALSE;
  CK_OBJECT_CLASS cls = CKO_PUBLIC_KEY;
  CK_KEY_TYPE kt = CKK_EC;
  CK_OBJECT_HANDLE obj = 0;
  CK_ATTRIBUTE t[] = {{CKA_CLASS, &cls, sizeof(cls)},
                      {CKA_KEY_TYPE, &kt, sizeof(kt)},
                      {CKA_TOKEN, &no, sizeof(no)},
                      {CKA_EC_PARAMS, params, params_len},
                      {CKA_EC_POINT, point, sizeof(point)}};
  CK_RV rv;
  memcpy(point, g, sizeof(g));
  point[sizeof(point) - 1] ^= flip;
  rv = f->C_CreateObject(sess, t, 5, &obj);
  if (rv == CKR_OK) f->C_DestroyObject(sess, obj);
  return rv;
}

int main(int argc, char **argv) {
  void *handle;
  CK_C_GetFunctionList pGetList;
  CK_FUNCTION_LIST_PTR f = NULL_PTR;
  CK_RV rv;
  CK_SLOT_ID slots[16];
  CK_ULONG nslots = 16;
  CK_SESSION_HANDLE sess = 0;
  CK_MECHANISM mech;
  CK_OBJECT_HANDLE key = 0, key2 = 0, cert = 0, data = 0, tmp = 0;
  CK_OBJECT_CLASS cls;
  CK_KEY_TYPE kt;
  CK_ULONG vlen;
  CK_MECHANISM_TYPE allowed[2];
  CK_BBOOL bFalse = CK_FALSE, bTrue = CK_TRUE;
  CK_BYTE key16[16], key15[15], pt[16], ct[32];
  CK_ULONG len;
  CK_BYTE label0[] = "label-zero";
  CK_BYTE label1[] = "label-one";
  CK_BYTE id0[] = {0x01, 0x02};
  CK_BYTE id1[] = {0xaa, 0xbb};
  CK_BYTE subject[] = "CN=probe";
  CK_BYTE der[64];
  CK_ULONG certType;
  CK_BYTE *big = NULL;
  const char *topo;
  int isProxy;
  size_t i;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  topo = getenv("HASKOKI_CONSUMER_TOPOLOGY");
  isProxy = topo && strcmp(topo, "proxy") == 0;
  printf("topology: %s\n", isProxy ? "proxy" : "direct");
  write_config();
  handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (handle == NULL) {
    fprintf(stderr, "dlopen failed: %s\n", dlerror());
    return 2;
  }
  pGetList = (CK_C_GetFunctionList)dlsym(handle, "C_GetFunctionList");
  if (pGetList == NULL) {
    fprintf(stderr, "dlsym C_GetFunctionList failed: %s\n", dlerror());
    return 2;
  }
  rv = pGetList(&f);
  if (rv != CKR_OK || f == NULL_PTR) {
    fprintf(stderr, "C_GetFunctionList failed: 0x%lx\n", (unsigned long)rv);
    return 2;
  }
  for (i = 0; i < sizeof(key16); i++) key16[i] = (CK_BYTE)i;
  for (i = 0; i < sizeof(key15); i++) key15[i] = (CK_BYTE)i;
  for (i = 0; i < sizeof(pt); i++) pt[i] = (CK_BYTE)(0x40 + i);
  for (i = 0; i < sizeof(der); i++) der[i] = (CK_BYTE)(0x30 + (i % 16));

  rv = f->C_Initialize(NULL_PTR);
  CHECK(rv == CKR_OK, "initialize ok");
  rv = f->C_GetSlotList(CK_TRUE, slots, &nslots);
  CHECK(rv == CKR_OK && nslots > 0, "slot list ok");
  rv = f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                        NULL_PTR, NULL_PTR, &sess);
  CHECK(rv == CKR_OK, "session opens");

  /* ---- 1. import with CKA_ALLOWED_MECHANISMS ---- */
  cls = CKO_SECRET_KEY;
  kt = CKK_AES;
  allowed[0] = CKM_AES_ECB;
  {
    CK_ATTRIBUTE tmpl[] = {
        {CKA_CLASS, &cls, sizeof(cls)},
        {CKA_KEY_TYPE, &kt, sizeof(kt)},
        {CKA_VALUE, key16, sizeof(key16)},
        {CKA_ENCRYPT, &bTrue, sizeof(bTrue)},
        {CKA_DECRYPT, &bTrue, sizeof(bTrue)},
        {CKA_TOKEN, &bFalse, sizeof(bFalse)},
        {CKA_ALLOWED_MECHANISMS, allowed, sizeof(allowed[0])},
    };
    rv = f->C_CreateObject(sess, tmpl, 7, &key);
    CHECK(rv == CKR_OK, "import with ALLOWED_MECHANISMS ok");
  }
  if (key != 0) {
    CK_MECHANISM_TYPE got[4];
    CK_ATTRIBUTE rd[] = {
        {CKA_ALLOWED_MECHANISMS, got, sizeof(got)},
    };
    if (isProxy) {
      printf("crypto: ok: ALLOWED_MECHANISMS readback skipped (proxy)\n");
    } else {
      rv = f->C_GetAttributeValue(sess, key, rd, 1);
      CHECK(rv == CKR_OK && rd[0].ulValueLen == sizeof(allowed[0]) &&
                got[0] == CKM_AES_ECB,
            "ALLOWED_MECHANISMS reads back");
    }
    /* Listed mechanism works. */
    mech.mechanism = CKM_AES_ECB;
    mech.pParameter = NULL_PTR;
    mech.ulParameterLen = 0;
    rv = f->C_EncryptInit(sess, &mech, key);
    CHECK(rv == CKR_OK, "allowed mech init ok");
    if (rv == CKR_OK) {
      len = sizeof(ct);
      rv = f->C_Encrypt(sess, pt, sizeof(pt), ct, &len);
      CHECK(rv == CKR_OK && len == 16, "allowed mech encrypts");
    }
    /* Unlisted mechanism refused. */
    mech.mechanism = CKM_AES_CBC;
    {
      CK_BYTE iv[16];
      memset(iv, 0, sizeof(iv));
      mech.pParameter = iv;
      mech.ulParameterLen = sizeof(iv);
    }
    rv = f->C_EncryptInit(sess, &mech, key);
    CHECK(rv != CKR_OK, "unlisted mech refused");
    f->C_DestroyObject(sess, key);
    key = 0;
  }

  /* ---- 2. VALUE_LEN coherence ---- */
  cls = CKO_SECRET_KEY;
  kt = CKK_AES;
  vlen = 16;
  {
    CK_ATTRIBUTE tmpl[] = {
        {CKA_CLASS, &cls, sizeof(cls)},
        {CKA_KEY_TYPE, &kt, sizeof(kt)},
        {CKA_VALUE, key16, sizeof(key16)},
        {CKA_VALUE_LEN, &vlen, sizeof(vlen)},
        {CKA_TOKEN, &bFalse, sizeof(bFalse)},
    };
    key = 0;
    rv = f->C_CreateObject(sess, tmpl, 5, &key);
    CHECK(rv == CKR_OK, "matching VALUE_LEN ok");
    if (key != 0) {
      f->C_DestroyObject(sess, key);
      key = 0;
    }
  }
  vlen = 17;
  {
    CK_ATTRIBUTE tmpl[] = {
        {CKA_CLASS, &cls, sizeof(cls)},
        {CKA_KEY_TYPE, &kt, sizeof(kt)},
        {CKA_VALUE, key16, sizeof(key16)},
        {CKA_VALUE_LEN, &vlen, sizeof(vlen)},
        {CKA_TOKEN, &bFalse, sizeof(bFalse)},
    };
    tmp = 0;
    rv = f->C_CreateObject(sess, tmpl, 5, &tmp);
    CHECK(rv != CKR_OK, "mismatched VALUE_LEN refused");
    if (rv == CKR_OK) f->C_DestroyObject(sess, tmp);
  }
  vlen = (CK_ULONG)-1;
  if (isProxy) {
    printf("crypto: ok: oversized VALUE_LEN skipped (proxy)\n");
  } else {
    CK_ATTRIBUTE tmpl[] = {
        {CKA_CLASS, &cls, sizeof(cls)},
        {CKA_KEY_TYPE, &kt, sizeof(kt)},
        {CKA_VALUE, key16, sizeof(key16)},
        {CKA_VALUE_LEN, &vlen, sizeof(vlen)},
        {CKA_TOKEN, &bFalse, sizeof(bFalse)},
    };
    tmp = 0;
    rv = f->C_CreateObject(sess, tmpl, 5, &tmp);
    CHECK(rv != CKR_OK, "oversized VALUE_LEN refused");
    if (rv == CKR_OK) f->C_DestroyObject(sess, tmp);
  }
  {
    CK_ATTRIBUTE tmpl[] = {
        {CKA_CLASS, &cls, sizeof(cls)},
        {CKA_KEY_TYPE, &kt, sizeof(kt)},
        {CKA_VALUE, key15, sizeof(key15)},
        {CKA_TOKEN, &bFalse, sizeof(bFalse)},
    };
    tmp = 0;
    rv = f->C_CreateObject(sess, tmpl, 4, &tmp);
    CHECK(rv != CKR_OK, "15-byte AES value refused");
    if (rv == CKR_OK) f->C_DestroyObject(sess, tmp);
  }

  /* ---- 3. COPYABLE / DESTROYABLE ---- */
  {
    CK_MECHANISM kgm;
    CK_ATTRIBUTE ktmpl[8];
    int n = 0;
    CK_OBJECT_CLASS scls = CKO_SECRET_KEY;
    CK_KEY_TYPE akkt = CKK_AES;
    CK_ULONG alen = 16;
    kgm.mechanism = CKM_AES_KEY_GEN;
    kgm.pParameter = NULL_PTR;
    kgm.ulParameterLen = 0;
    ktmpl[n].type = CKA_CLASS;
    ktmpl[n].pValue = &scls;
    ktmpl[n].ulValueLen = sizeof(scls);
    n++;
    ktmpl[n].type = CKA_KEY_TYPE;
    ktmpl[n].pValue = &akkt;
    ktmpl[n].ulValueLen = sizeof(akkt);
    n++;
    ktmpl[n].type = CKA_VALUE_LEN;
    ktmpl[n].pValue = &alen;
    ktmpl[n].ulValueLen = sizeof(alen);
    n++;
    ktmpl[n].type = CKA_TOKEN;
    ktmpl[n].pValue = &bFalse;
    ktmpl[n].ulValueLen = sizeof(bFalse);
    n++;
    ktmpl[n].type = CKA_COPYABLE;
    ktmpl[n].pValue = &bFalse;
    ktmpl[n].ulValueLen = sizeof(bFalse);
    n++;
    key = 0;
    rv = f->C_GenerateKey(sess, &kgm, ktmpl, (CK_ULONG)n, &key);
    CHECK(rv == CKR_OK, "keygen COPYABLE=false ok");
    if (key != 0) {
      key2 = 0;
      rv = f->C_CopyObject(sess, key, NULL_PTR, 0, &key2);
      CHECK(rv != CKR_OK, "copy of COPYABLE=false refused");
      if (rv == CKR_OK) f->C_DestroyObject(sess, key2);
      f->C_DestroyObject(sess, key);
      key = 0;
    }
  }
  {
    CK_MECHANISM kgm;
    CK_ATTRIBUTE ktmpl[8];
    int n = 0;
    CK_OBJECT_CLASS scls = CKO_SECRET_KEY;
    CK_KEY_TYPE akkt = CKK_AES;
    CK_ULONG alen = 16;
    kgm.mechanism = CKM_AES_KEY_GEN;
    kgm.pParameter = NULL_PTR;
    kgm.ulParameterLen = 0;
    ktmpl[n].type = CKA_CLASS;
    ktmpl[n].pValue = &scls;
    ktmpl[n].ulValueLen = sizeof(scls);
    n++;
    ktmpl[n].type = CKA_KEY_TYPE;
    ktmpl[n].pValue = &akkt;
    ktmpl[n].ulValueLen = sizeof(akkt);
    n++;
    ktmpl[n].type = CKA_VALUE_LEN;
    ktmpl[n].pValue = &alen;
    ktmpl[n].ulValueLen = sizeof(alen);
    n++;
    ktmpl[n].type = CKA_TOKEN;
    ktmpl[n].pValue = &bFalse;
    ktmpl[n].ulValueLen = sizeof(bFalse);
    n++;
    ktmpl[n].type = CKA_DESTROYABLE;
    ktmpl[n].pValue = &bFalse;
    ktmpl[n].ulValueLen = sizeof(bFalse);
    n++;
    key = 0;
    rv = f->C_GenerateKey(sess, &kgm, ktmpl, (CK_ULONG)n, &key);
    CHECK(rv == CKR_OK, "keygen DESTROYABLE=false ok");
    if (key != 0) {
      rv = f->C_DestroyObject(sess, key);
      CHECK(rv != CKR_OK, "destroy of DESTROYABLE=false refused");
      /* Session object: reclaimed at C_CloseSession. */
      if (rv == CKR_OK) key = 0;
    }
  }

  /* ---- 4. C_SetAttributeValue ---- */
  {
    CK_MECHANISM kgm;
    CK_ATTRIBUTE ktmpl[8];
    int n = 0;
    CK_OBJECT_CLASS scls = CKO_SECRET_KEY;
    CK_KEY_TYPE akkt = CKK_AES;
    CK_ULONG alen = 16;
    kgm.mechanism = CKM_AES_KEY_GEN;
    kgm.pParameter = NULL_PTR;
    kgm.ulParameterLen = 0;
    ktmpl[n].type = CKA_CLASS;
    ktmpl[n].pValue = &scls;
    ktmpl[n].ulValueLen = sizeof(scls);
    n++;
    ktmpl[n].type = CKA_KEY_TYPE;
    ktmpl[n].pValue = &akkt;
    ktmpl[n].ulValueLen = sizeof(akkt);
    n++;
    ktmpl[n].type = CKA_VALUE_LEN;
    ktmpl[n].pValue = &alen;
    ktmpl[n].ulValueLen = sizeof(alen);
    n++;
    ktmpl[n].type = CKA_TOKEN;
    ktmpl[n].pValue = &bFalse;
    ktmpl[n].ulValueLen = sizeof(bFalse);
    n++;
    ktmpl[n].type = CKA_LABEL;
    ktmpl[n].pValue = label0;
    ktmpl[n].ulValueLen = sizeof(label0) - 1;
    n++;
    ktmpl[n].type = CKA_ID;
    ktmpl[n].pValue = id0;
    ktmpl[n].ulValueLen = sizeof(id0);
    n++;
    key = 0;
    rv = f->C_GenerateKey(sess, &kgm, ktmpl, (CK_ULONG)n, &key);
    CHECK(rv == CKR_OK, "setattr keygen ok");
  }
  if (key != 0) {
    CK_BYTE got[32];
    CK_ATTRIBUTE lset[] = {
        {CKA_LABEL, label1, sizeof(label1) - 1},
    };
    CK_ATTRIBUTE lrd[] = {
        {CKA_LABEL, got, sizeof(got)},
    };
    rv = f->C_SetAttributeValue(sess, key, lset, 1);
    CHECK(rv == CKR_OK, "LABEL change ok");
    rv = f->C_GetAttributeValue(sess, key, lrd, 1);
    CHECK(rv == CKR_OK && lrd[0].ulValueLen == sizeof(label1) - 1 &&
              memcmp(got, label1, sizeof(label1) - 1) == 0,
          "LABEL readback ok");
    {
      CK_ATTRIBUTE iset[] = {
          {CKA_ID, id1, sizeof(id1)},
      };
      CK_ATTRIBUTE ird[] = {
          {CKA_ID, got, sizeof(got)},
      };
      rv = f->C_SetAttributeValue(sess, key, iset, 1);
      CHECK(rv == CKR_OK, "ID change ok");
      rv = f->C_GetAttributeValue(sess, key, ird, 1);
      CHECK(rv == CKR_OK && ird[0].ulValueLen == sizeof(id1) &&
                memcmp(got, id1, sizeof(id1)) == 0,
          "ID readback ok");
    }
    {
      CK_ATTRIBUTE eset[] = {
          {CKA_EXTRACTABLE, &bFalse, sizeof(bFalse)},
      };
      rv = f->C_SetAttributeValue(sess, key, eset, 1);
      CHECK(rv == CKR_OK, "EXTRACTABLE true->false ok");
      eset[0].pValue = &bTrue;
      rv = f->C_SetAttributeValue(sess, key, eset, 1);
      CHECK(rv == CKR_ATTRIBUTE_READ_ONLY, "EXTRACTABLE false->true refused");
    }
    {
      CK_ATTRIBUTE sset[] = {
          {CKA_SENSITIVE, &bTrue, sizeof(bTrue)},
      };
      rv = f->C_SetAttributeValue(sess, key, sset, 1);
      CHECK(rv == CKR_OK, "SENSITIVE false->true ok");
      sset[0].pValue = &bFalse;
      rv = f->C_SetAttributeValue(sess, key, sset, 1);
      CHECK(rv == CKR_ATTRIBUTE_READ_ONLY, "SENSITIVE true->false refused");
    }
    {
      CK_ATTRIBUTE tset[] = {
          {CKA_TOKEN, &bTrue, sizeof(bTrue)},
      };
      CK_BBOOL gotTok = CK_TRUE;
      CK_ATTRIBUTE trd[] = {
          {CKA_TOKEN, &gotTok, sizeof(gotTok)},
      };
      rv = f->C_SetAttributeValue(sess, key, tset, 1);
      CHECK(rv == CKR_ATTRIBUTE_READ_ONLY, "TOKEN false->true refused");
      rv = f->C_GetAttributeValue(sess, key, trd, 1);
      CHECK(rv == CKR_OK && gotTok == CK_FALSE, "TOKEN readback false");
      tset[0].pValue = &bFalse;
      rv = f->C_SetAttributeValue(sess, key, tset, 1);
      CHECK(rv == CKR_OK, "TOKEN unchanged ok");
    }
    {
      /* Atomicity: LABEL valid + CLASS invalid must change nothing. */
      CK_OBJECT_CLASS other = CKO_DATA;
      CK_ATTRIBUTE mix[] = {
          {CKA_LABEL, label0, sizeof(label0) - 1},
          {CKA_CLASS, &other, sizeof(other)},
      };
      CK_ATTRIBUTE lrd2[] = {
          {CKA_LABEL, got, sizeof(got)},
      };
      rv = f->C_SetAttributeValue(sess, key, mix, 2);
      CHECK(rv != CKR_OK, "mixed template refused");
      rv = f->C_GetAttributeValue(sess, key, lrd2, 1);
      CHECK(rv == CKR_OK && lrd2[0].ulValueLen == sizeof(label1) - 1 &&
                memcmp(got, label1, sizeof(label1) - 1) == 0,
          "mixed template atomic (LABEL kept)");
    }
    {
      CK_BYTE newval[16];
      CK_ATTRIBUTE vset[] = {
          {CKA_VALUE, newval, sizeof(newval)},
      };
      memset(newval, 0xee, sizeof(newval));
      rv = f->C_SetAttributeValue(sess, key, vset, 1);
      CHECK(rv != CKR_OK, "VALUE change refused");
    }
    f->C_DestroyObject(sess, key);
    key = 0;
  }

  /* ---- 4b. COPYABLE / DESTROYABLE ratchet only true->false ---- */
  {
    CK_OBJECT_CLASS dcls = CKO_DATA;
    CK_ATTRIBUTE_TYPE flags[2] = {CKA_COPYABLE, CKA_DESTROYABLE};
    const char *names[2] = {"COPYABLE", "DESTROYABLE"};
    for (int i = 0; i < 2; i++) {
      CK_OBJECT_HANDLE obj = 0, cpy = 0;
      CK_ATTRIBUTE dtmpl[] = {
          {CKA_CLASS, &dcls, sizeof(dcls)},
          {CKA_TOKEN, &bFalse, sizeof(bFalse)},
          {CKA_VALUE, (CK_VOID_PTR) "ratchet", 7},
          {flags[i], &bFalse, sizeof(bFalse)},
      };
      CK_ATTRIBUTE fset[] = {
          {flags[i], &bFalse, sizeof(bFalse)},
      };
      /* Created without the flag: it reads true, false commits, and
       * true is then refused; the gated action is prohibited. */
      rv = f->C_CreateObject(sess, dtmpl, 3, &obj);
      CHECK(rv == CKR_OK && obj != 0, "%s absent create ok", names[i]);
      rv = f->C_SetAttributeValue(sess, obj, fset, 1);
      CHECK(rv == CKR_OK, "%s absent->false ok", names[i]);
      fset[0].pValue = &bTrue;
      rv = f->C_SetAttributeValue(sess, obj, fset, 1);
      CHECK(rv == CKR_ATTRIBUTE_READ_ONLY, "%s false->true refused (rv=0x%lx)",
            names[i], (unsigned long)rv);
      if (i == 0) {
        rv = f->C_CopyObject(sess, obj, NULL_PTR, 0, &cpy);
        CHECK(rv == CKR_ACTION_PROHIBITED && cpy == 0,
              "copy after COPYABLE=false prohibited (rv=0x%lx)",
              (unsigned long)rv);
      } else {
        rv = f->C_DestroyObject(sess, obj);
        CHECK(rv == CKR_ACTION_PROHIBITED,
              "destroy after DESTROYABLE=false prohibited (rv=0x%lx)",
              (unsigned long)rv);
      }
      /* Created with an explicit false: true is refused. */
      obj = 0;
      rv = f->C_CreateObject(sess, dtmpl, 4, &obj);
      CHECK(rv == CKR_OK && obj != 0, "%s explicit-false create ok", names[i]);
      rv = f->C_SetAttributeValue(sess, obj, fset, 1);
      CHECK(rv == CKR_ATTRIBUTE_READ_ONLY,
            "%s explicit false->true refused (rv=0x%lx)", names[i],
            (unsigned long)rv);
    }
  }

  /* ---- 4c. a copy cannot make an unextractable key extractable ---- */
  {
    CK_OBJECT_CLASS kcls = CKO_SECRET_KEY;
    CK_KEY_TYPE kkt = CKK_AES;
    CK_BYTE kval[16];
    CK_OBJECT_HANDLE k = 0, cpy = 0;
    memset(kval, 0x5c, sizeof(kval));
    CK_ATTRIBUTE ktmpl[] = {
        {CKA_CLASS, &kcls, sizeof(kcls)},
        {CKA_KEY_TYPE, &kkt, sizeof(kkt)},
        {CKA_TOKEN, &bFalse, sizeof(bFalse)},
        {CKA_SENSITIVE, &bTrue, sizeof(bTrue)},
        {CKA_VALUE, kval, sizeof(kval)},
    };
    CK_ATTRIBUTE up[] = {
        {CKA_EXTRACTABLE, &bTrue, sizeof(bTrue)},
    };
    rv = f->C_CreateObject(sess, ktmpl, 5, &k);
    CHECK(rv == CKR_OK && k != 0, "sensitive key without EXTRACTABLE imported");
    rv = f->C_CopyObject(sess, k, up, 1, &cpy);
    CHECK(rv == CKR_ATTRIBUTE_READ_ONLY && cpy == 0,
          "copy to EXTRACTABLE=true refused (rv=0x%lx)", (unsigned long)rv);
    up[0].pValue = &bFalse;
    rv = f->C_CopyObject(sess, k, up, 1, &cpy);
    CHECK(rv == CKR_OK && cpy != 0, "copy to EXTRACTABLE=false ok");
    /* A history attribute in a copy override is refused: caller
     * templates may not forge history. Each of the four rows is
     * attempted toward stronger protection on its own. */
    {
      CK_ULONG forgeKgm = CKM_AES_KEY_GEN;
      struct {
        CK_ATTRIBUTE_TYPE type;
        void *val;
        CK_ULONG len;
        const char *name;
      } forges[] = {
          {CKA_ALWAYS_SENSITIVE, &bTrue, sizeof(bTrue), "ALWAYS_SENSITIVE"},
          {CKA_NEVER_EXTRACTABLE, &bTrue, sizeof(bTrue), "NEVER_EXTRACTABLE"},
          {CKA_LOCAL, &bTrue, sizeof(bTrue), "LOCAL"},
          {CKA_KEY_GEN_MECHANISM, &forgeKgm, sizeof(forgeKgm), "KEY_GEN_MECHANISM"},
      };
      size_t fi;
      for (fi = 0; fi < sizeof(forges) / sizeof(forges[0]); fi++) {
        CK_ATTRIBUTE histUp[] = {
            {forges[fi].type, forges[fi].val, forges[fi].len},
        };
        CK_OBJECT_HANDLE hHist = 0;
        rv = f->C_CopyObject(sess, k, histUp, 1, &hHist);
        CHECK(rv == CKR_ATTRIBUTE_READ_ONLY && hHist == 0,
              "copy %s-upgrade refused (rv=0x%lx)", forges[fi].name,
              (unsigned long)rv);
      }
    }
    /* The tightened copy reports its derived protection: the
     * inherited sensitive-true, the tightened extractable-false,
     * the inherited history, and the unavailable mechanism id. */
    if (cpy != 0) {
      {
        CK_BBOOL got = 0xa5;
        CK_ATTRIBUTE q[] = {{CKA_EXTRACTABLE, &got, sizeof(got)}};
        rv = f->C_GetAttributeValue(sess, cpy, q, 1);
        CHECK(rv == CKR_OK && got == CK_FALSE && q[0].ulValueLen == sizeof(got),
              "EXTRACTABLE reads false (rv=0x%lx)", (unsigned long)rv);
      }
      {
        CK_BBOOL got = 0xa5;
        CK_ATTRIBUTE q[] = {{CKA_SENSITIVE, &got, sizeof(got)}};
        rv = f->C_GetAttributeValue(sess, cpy, q, 1);
        CHECK(rv == CKR_OK && got == CK_TRUE && q[0].ulValueLen == sizeof(got),
              "SENSITIVE reads true (rv=0x%lx)", (unsigned long)rv);
      }
      {
        CK_BBOOL got = 0xa5;
        CK_ATTRIBUTE q[] = {{CKA_ALWAYS_SENSITIVE, &got, sizeof(got)}};
        rv = f->C_GetAttributeValue(sess, cpy, q, 1);
        CHECK(rv == CKR_OK && got == CK_FALSE && q[0].ulValueLen == sizeof(got),
              "ALWAYS_SENSITIVE reads false (rv=0x%lx)", (unsigned long)rv);
      }
      {
        CK_BBOOL got = 0xa5;
        CK_ATTRIBUTE q[] = {{CKA_NEVER_EXTRACTABLE, &got, sizeof(got)}};
        rv = f->C_GetAttributeValue(sess, cpy, q, 1);
        CHECK(rv == CKR_OK && got == CK_FALSE && q[0].ulValueLen == sizeof(got),
              "NEVER_EXTRACTABLE reads false (rv=0x%lx)", (unsigned long)rv);
      }
      {
        CK_BBOOL got = 0xa5;
        CK_ATTRIBUTE q[] = {{CKA_LOCAL, &got, sizeof(got)}};
        rv = f->C_GetAttributeValue(sess, cpy, q, 1);
        CHECK(rv == CKR_OK && got == CK_FALSE && q[0].ulValueLen == sizeof(got),
              "LOCAL reads false (rv=0x%lx)", (unsigned long)rv);
      }
      {
        CK_ULONG kgm = 0;
        CK_ATTRIBUTE q[] = {{CKA_KEY_GEN_MECHANISM, &kgm, sizeof(kgm)}};
        rv = f->C_GetAttributeValue(sess, cpy, q, 1);
        CHECK(rv == CKR_OK && kgm == (CK_ULONG)~0UL && q[0].ulValueLen == sizeof(kgm),
              "KGM reads unavailable (rv=0x%lx)", (unsigned long)rv);
      }
    }
    if (cpy != 0) f->C_DestroyObject(sess, cpy);
    f->C_DestroyObject(sess, k);
  }

  /* ---- 5. certificate object ---- */
  cls = CKO_CERTIFICATE;
  certType = CKC_X_509;
  {
    CK_BYTE spki[] = {0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
                      0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};
    CK_BYTE hsh[20];
    CK_ATTRIBUTE tmpl[] = {
        {CKA_CLASS, &cls, sizeof(cls)},
        {CKA_CERTIFICATE_TYPE, &certType, sizeof(certType)},
        {CKA_VALUE, der, sizeof(der)},
        {CKA_SUBJECT, subject, sizeof(subject) - 1},
        {CKA_ID, id0, sizeof(id0)},
        {CKA_TOKEN, &bFalse, sizeof(bFalse)},
        {CKA_PUBLIC_KEY_INFO, spki, sizeof(spki)},
        {CKA_HASH_OF_SUBJECT_PUBLIC_KEY, hsh, sizeof(hsh)},
        {CKA_HASH_OF_ISSUER_PUBLIC_KEY, hsh, sizeof(hsh)},
    };
    memset(hsh, 0x5a, sizeof(hsh));
    cert = 0;
    rv = f->C_CreateObject(sess, tmpl, 9, &cert);
    CHECK(rv == CKR_OK, "certificate create ok");
    if (cert != 0) {
      CK_BYTE gotd[128];
      CK_ATTRIBUTE rd[] = {
          {CKA_VALUE, gotd, sizeof(gotd)},
      };
      rv = f->C_GetAttributeValue(sess, cert, rd, 1);
      CHECK(rv == CKR_OK && rd[0].ulValueLen == sizeof(der) &&
                memcmp(gotd, der, sizeof(der)) == 0,
          "certificate VALUE readback ok");
      f->C_DestroyObject(sess, cert);
      cert = 0;
    }
  }

  /* ---- 6. large data object (1 MiB) ---- */
  big = (CK_BYTE *)malloc(1024 * 1024);
  CHECK(big != NULL, "1 MiB buffer allocated");
  if (big != NULL) {
    CK_ATTRIBUTE tmpl[4];
    CK_OBJECT_CLASS dcls = CKO_DATA;
    memset(big, 0xab, 1024 * 1024);
    tmpl[0].type = CKA_CLASS;
    tmpl[0].pValue = &dcls;
    tmpl[0].ulValueLen = sizeof(dcls);
    tmpl[1].type = CKA_LABEL;
    tmpl[1].pValue = label0;
    tmpl[1].ulValueLen = sizeof(label0) - 1;
    tmpl[2].type = CKA_VALUE;
    tmpl[2].pValue = big;
    tmpl[2].ulValueLen = 1024 * 1024;
    tmpl[3].type = CKA_TOKEN;
    tmpl[3].pValue = &bFalse;
    tmpl[3].ulValueLen = sizeof(bFalse);
    data = 0;
    rv = f->C_CreateObject(sess, tmpl, 4, &data);
    CHECK(rv == CKR_OK, "1 MiB data create ok");
    if (data != 0) {
      CK_ATTRIBUTE rd[] = {
          {CKA_VALUE, NULL_PTR, 0},
      };
      rv = f->C_GetAttributeValue(sess, data, rd, 1);
      CHECK(rv == CKR_OK && rd[0].ulValueLen == 1024 * 1024,
          "1 MiB data length readback ok");
      f->C_DestroyObject(sess, data);
      data = 0;
    }
    free(big);
    big = NULL;
  }

  /* ---- 7. encapsulate on AES keygen refused ---- */
  {
    CK_MECHANISM kgm;
    CK_ATTRIBUTE ktmpl[8];
    int n = 0;
    CK_OBJECT_CLASS scls = CKO_SECRET_KEY;
    CK_KEY_TYPE akkt = CKK_AES;
    CK_ULONG alen = 16;
    kgm.mechanism = CKM_AES_KEY_GEN;
    kgm.pParameter = NULL_PTR;
    kgm.ulParameterLen = 0;
    ktmpl[n].type = CKA_CLASS;
    ktmpl[n].pValue = &scls;
    ktmpl[n].ulValueLen = sizeof(scls);
    n++;
    ktmpl[n].type = CKA_KEY_TYPE;
    ktmpl[n].pValue = &akkt;
    ktmpl[n].ulValueLen = sizeof(akkt);
    n++;
    ktmpl[n].type = CKA_VALUE_LEN;
    ktmpl[n].pValue = &alen;
    ktmpl[n].ulValueLen = sizeof(alen);
    n++;
    ktmpl[n].type = CKA_TOKEN;
    ktmpl[n].pValue = &bFalse;
    ktmpl[n].ulValueLen = sizeof(bFalse);
    n++;
    ktmpl[n].type = CKA_ENCAPSULATE;
    ktmpl[n].pValue = &bTrue;
    ktmpl[n].ulValueLen = sizeof(bTrue);
    n++;
    tmp = 0;
    rv = f->C_GenerateKey(sess, &kgm, ktmpl, (CK_ULONG)n, &tmp);
    CHECK(rv != CKR_OK, "ENCAPSULATE on AES keygen refused");
    if (rv == CKR_OK) f->C_DestroyObject(sess, tmp);
  }

  /* ---- 8. omitted CKA_DERIVE reads CK_FALSE ---- */
  cls = CKO_SECRET_KEY;
  kt = CKK_AES;
  {
    CK_ATTRIBUTE tmpl[] = {
        {CKA_CLASS, &cls, sizeof(cls)},
        {CKA_KEY_TYPE, &kt, sizeof(kt)},
        {CKA_VALUE, key16, sizeof(key16)},
        {CKA_TOKEN, &bFalse, sizeof(bFalse)},
    };
    CK_BBOOL der = 0xFF;
    CK_ATTRIBUTE rd[] = {
        {CKA_DERIVE, &der, sizeof(der)},
    };
    tmp = 0;
    rv = f->C_CreateObject(sess, tmpl, 4, &tmp);
    CHECK(rv == CKR_OK, "derive-default import ok");
    if (tmp != 0) {
      rv = f->C_GetAttributeValue(sess, tmp, rd, 1);
      CHECK(rv == CKR_OK && rd[0].ulValueLen == sizeof(der) &&
                der == CK_FALSE,
            "omitted CKA_DERIVE reads CK_FALSE");
      f->C_DestroyObject(sess, tmp);
      tmp = 0;
    }
  }

  /* ---- 9. CKA_VALUE of generated keys ---- */
  {
    CK_BYTE p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
                      0x3d, 0x03, 0x01, 0x07};
    CK_BYTE ed25519[] = {0x06, 0x03, 0x2b, 0x65, 0x70};
    CK_BYTE x25519[] = {0x06, 0x03, 0x2b, 0x65, 0x6e};
    CK_ULONG mldsa44 = CKP_ML_DSA_44, mlkem512 = CKP_ML_KEM_512;
    CK_ULONG slh128f = CKP_SLH_DSA_SHA2_128F;
    CK_ATTRIBUTE a;
    a.type = CKA_EC_PARAMS;
    a.pValue = p256;
    a.ulValueLen = sizeof(p256);
    check_pair_values(f, sess, "EC P-256", CKM_EC_KEY_PAIR_GEN, a, 32, 0);
    a.pValue = ed25519;
    a.ulValueLen = sizeof(ed25519);
    check_pair_values(f, sess, "Ed25519", CKM_EC_EDWARDS_KEY_PAIR_GEN, a, 32, 0);
    a.pValue = x25519;
    a.ulValueLen = sizeof(x25519);
    check_pair_values(f, sess, "X25519", CKM_EC_MONTGOMERY_KEY_PAIR_GEN, a, 32,
                      0);
    a.type = CKA_PARAMETER_SET;
    a.ulValueLen = sizeof(CK_ULONG);
    a.pValue = &mldsa44;
    check_pair_values(f, sess, "ML-DSA-44", CKM_ML_DSA_KEY_PAIR_GEN, a, 2560,
                      1312);
    a.pValue = &mlkem512;
    check_pair_values(f, sess, "ML-KEM-512", CKM_ML_KEM_KEY_PAIR_GEN, a, 1632,
                      800);
    a.pValue = &slh128f;
    check_pair_values(f, sess, "SLH-DSA-128f", CKM_SLH_DSA_KEY_PAIR_GEN, a, 64,
                      32);
    check_ec_value_moves(f, sess, p256, sizeof(p256));
    rv = import_point(f, sess, p256, sizeof(p256), 0);
    CHECK(rv == CKR_OK, "public point on the curve imports (rv=0x%lx)",
          (unsigned long)rv);
    rv = import_point(f, sess, p256, sizeof(p256), 1);
    CHECK(rv == CKR_ATTRIBUTE_VALUE_INVALID,
          "public point off the curve refused (rv=0x%lx)", (unsigned long)rv);
    check_seeded_import(f, sess, "ML-DSA-44", CKM_ML_DSA_KEY_PAIR_GEN,
                        CKK_ML_DSA, mldsa44, 2560, 32);
    check_seeded_import(f, sess, "ML-KEM-512", CKM_ML_KEM_KEY_PAIR_GEN,
                        CKK_ML_KEM, mlkem512, 1632, 64);
  }

  rv = f->C_CloseSession(sess);
  CHECK(rv == CKR_OK, "session closes");
  rv = f->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "finalize ok");

  dlclose(handle);
  unlink(g_cfg_path);
  if (g_failures == 0) {
    printf("PASS: consumer_template_attrs (%s)\n", argv[1]);
    return 0;
  }
  printf("FAILURES: %d\n", g_failures);
  return 1;
}
