/* tests/c/consumer_otp_keys.c - OTP keys (CKO_OTP_KEY) with HOTP.
 *
 * PKCS#11 v3.2 sections 6.53.2 (OTP key objects) and 6.53.7 (OATH HOTP),
 * with the values of RFC 4226 appendix D: the key with its attributes, a
 * counter that the caller gives, and the counter of the key, which no two
 * signatures may share - not in one thread, several threads, a later
 * process or two processes at once.
 *
 * Every leg runs in a process of its own (this program forks before it
 * loads the module). Compile with -Ispec/vendor. Part of
 * scripts/test-consumers.sh.
 * Usage: consumer_otp_keys <path-to-libhaskoki.so>
 */
#define _GNU_SOURCE

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#include "pkcs11.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define HSK_PRELUDE_QUIET_CHECK
#include "prelude.h"

static int g_failures = 0;
static const char *g_so;

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define CHECK_RV(got, want, ...)                                           \
  do {                                                                     \
    CK_RV rv_ = (got);                                                     \
    char what_[160];                                                       \
    snprintf(what_, sizeof(what_), __VA_ARGS__);                           \
    CHECK(rv_ == (want), "%s: 0x%lx, want 0x%lx", what_,                   \
          (unsigned long)rv_, (unsigned long)(want));                      \
  } while (0)

static CK_FUNCTION_LIST_3_2_PTR f;
static CK_SESSION_HANDLE s;
static CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
static CK_OBJECT_CLASS otpClass = CKO_OTP_KEY, secretClass = CKO_SECRET_KEY;
static CK_KEY_TYPE hotpType = CKK_HOTP, aesType = CKK_AES;
static const char seed[] = "12345678901234567890";
static const char *rfc[10] = {"755224", "287082", "359152", "969429",
                              "338314", "254676", "287922", "162583",
                              "399871", "520489"};

static void be8(unsigned long n, CK_BYTE *out) {
  for (int i = 7; i >= 0; i--, n >>= 8) out[i] = (CK_BYTE)n;
}

/* ---- keys ---------------------------------------------------------- */

/* The RFC 4226 key as an OTP key, readable, plus the given attributes. */
static CK_RV make_key(const CK_ATTRIBUTE *more, CK_ULONG nMore,
                      CK_OBJECT_HANDLE *key) {
  CK_ATTRIBUTE t[24] = {{CKA_CLASS, &otpClass, sizeof(otpClass)},
                        {CKA_KEY_TYPE, &hotpType, sizeof(hotpType)},
                        {CKA_PRIVATE, &no, sizeof(no)},
                        {CKA_SENSITIVE, &no, sizeof(no)},
                        {CKA_EXTRACTABLE, &yes, sizeof(yes)},
                        {CKA_VALUE, (void *)seed, 20}};
  for (CK_ULONG i = 0; i < nMore; i++) t[6 + i] = more[i];
  *key = 0;
  return f->C_CreateObject(s, t, 6 + nMore, key);
}

static CK_OBJECT_HANDLE key_with(const CK_ATTRIBUTE *more, CK_ULONG nMore) {
  CK_OBJECT_HANDLE key;
  CHECK_RV(make_key(more, nMore, &key), CKR_OK, "create an OTP key");
  return key;
}

static CK_OBJECT_HANDLE key_with_ulong(CK_ATTRIBUTE_TYPE type, CK_ULONG v) {
  CK_ATTRIBUTE a = {type, &v, sizeof(v)};
  return key_with(&a, 1);
}

static CK_ULONG read_ulong(CK_OBJECT_HANDLE key, CK_ATTRIBUTE_TYPE type) {
  CK_ULONG v = 0xdead;
  CK_ATTRIBUTE a = {type, &v, sizeof(v)};
  CHECK_RV(f->C_GetAttributeValue(s, key, &a, 1), CKR_OK,
           "read attribute 0x%lx", (unsigned long)type);
  return v;
}

static unsigned long read_counter(CK_OBJECT_HANDLE key) {
  CK_BYTE c[8] = {0};
  unsigned long n = 0;
  CK_ATTRIBUTE a = {CKA_OTP_COUNTER, c, sizeof(c)};
  CHECK_RV(f->C_GetAttributeValue(s, key, &a, 1), CKR_OK, "read the counter");
  CHECK(a.ulValueLen == 8, "the counter has %lu bytes",
        (unsigned long)a.ulValueLen);
  for (int i = 0; i < 8; i++) n = n << 8 | c[i];
  return n;
}

/* ---- OTP values ---------------------------------------------------- */

static CK_RV init_with(CK_SESSION_HANDLE ss, CK_BBOOL verify,
                       CK_OBJECT_HANDLE key, CK_OTP_PARAM *p, CK_ULONG n) {
  CK_OTP_PARAMS ps = {p, n};
  CK_MECHANISM m = {CKM_HOTP, &ps, sizeof(ps)};
  return verify ? f->C_VerifyInit(ss, &m, key) : f->C_SignInit(ss, &m, key);
}

/* One OTP value as text. */
static CK_RV otp_in(CK_SESSION_HANDLE ss, CK_OBJECT_HANDLE key,
                    CK_OTP_PARAM *p, CK_ULONG n, char *out) {
  CK_BYTE sig[256];
  CK_ULONG len = sizeof(sig);
  CK_RV rv = init_with(ss, CK_FALSE, key, p, n);
  out[0] = '\0';
  if (rv == CKR_OK) rv = f->C_Sign(ss, NULL_PTR, 0, sig, &len);
  if (rv != CKR_OK) return rv;
  const CK_OTP_SIGNATURE_INFO *info = (const CK_OTP_SIGNATURE_INFO *)sig;
  for (CK_ULONG i = 0; i < info->ulCount; i++) {
    if (info->pParams[i].type != CK_OTP_VALUE) continue;
    memcpy(out, info->pParams[i].pValue, info->pParams[i].ulValueLen);
    out[info->pParams[i].ulValueLen] = '\0';
  }
  return CKR_OK;
}

static void expect_otp(CK_OBJECT_HANDLE key, CK_OTP_PARAM *p, CK_ULONG n,
                       const char *want, const char *tag) {
  char got[64];
  CHECK_RV(otp_in(s, key, p, n, got), CKR_OK, "%s", tag);
  CHECK(strcmp(got, want) == 0, "%s: '%s', want '%s'", tag, got, want);
}

static void expect_init(CK_BBOOL verify, CK_OBJECT_HANDLE key,
                        CK_OTP_PARAM *p, CK_ULONG n, CK_RV want,
                        const char *tag) {
  CK_RV rv = init_with(s, verify, key, p, n);
  CHECK_RV(rv, want, "%s", tag);
  if (rv == CKR_OK) f->C_SessionCancel(s, verify ? CKF_VERIFY : CKF_SIGN);
}

/* ---- legs ---------------------------------------------------------- */

static void open_module(void) {
  CK_VERSION want = {3, 2};
  CK_INTERFACE_PTR iface = NULL;
  CK_C_GetInterface get = NULL;
  void *module = dlopen(g_so, RTLD_NOW | RTLD_LOCAL);
  if (module != NULL) *(void **)(&get) = dlsym(module, "C_GetInterface");
  if (get == NULL || get(NULL, &want, &iface, 0) != CKR_OK) {
    printf("FAIL: no 3.2 interface: %s\n", dlerror());
    exit(2);
  }
  f = (CK_FUNCTION_LIST_3_2_PTR)iface->pFunctionList;
  CK_C_INITIALIZE_ARGS args = {.flags = CKF_OS_LOCKING_OK};
  CHECK_RV(f->C_Initialize(&args), CKR_OK, "C_Initialize");
  s = hsk_open_session(f, hsk_pick_slot(f));
  CHECK_RV(f->C_Login(s, CKU_USER, (CK_BYTE *)"1234", 4), CKR_OK, "login");
}

/* The sample template of section 6.53.7.1, and what the key reports. */
static void leg_attributes(void) {
  CK_ULONG format = CK_OTP_FORMAT_DECIMAL, length = 7;
  CK_DATE end = {{'2', '0', '3', '0'}, {'1', '2'}, {'3', '1'}};
  CK_BYTE counter[8] = {0, 0, 0, 0, 0, 0, 1, 2}, id[] = {1, 2, 3};
  CK_ATTRIBUTE sample[] = {{CKA_CLASS, &otpClass, sizeof(otpClass)},
                           {CKA_KEY_TYPE, &hotpType, sizeof(hotpType)},
                           {CKA_END_DATE, &end, sizeof(end)},
                           {CKA_TOKEN, &yes, sizeof(yes)},
                           {CKA_SENSITIVE, &yes, sizeof(yes)},
                           {CKA_LABEL, "HOTP secret key object", 22},
                           {CKA_SIGN, &yes, sizeof(yes)},
                           {CKA_VERIFY, &yes, sizeof(yes)},
                           {CKA_ID, id, sizeof(id)},
                           {CKA_OTP_FORMAT, &format, sizeof(format)},
                           {CKA_OTP_LENGTH, &length, sizeof(length)},
                           {CKA_OTP_COUNTER, counter, sizeof(counter)},
                           {CKA_VALUE, (void *)seed, 20}};
  CK_OBJECT_HANDLE key = 0, found[4];
  CK_ULONG n = 0;
  CHECK_RV(f->C_CreateObject(s, sample, COUNT(sample), &key), CKR_OK,
           "the sample template of the standard");
  CHECK(read_ulong(key, CKA_CLASS) == CKO_OTP_KEY, "class");
  CHECK(read_ulong(key, CKA_OTP_LENGTH) == 7, "length");
  CHECK(read_counter(key) == 0x102, "counter");
  CHECK_RV(f->C_FindObjectsInit(s, sample, 2), CKR_OK, "find by class");
  CHECK_RV(f->C_FindObjects(s, found, 4, &n), CKR_OK, "find");
  CHECK_RV(f->C_FindObjectsFinal(s), CKR_OK, "find final");
  CHECK(n == 1 && found[0] == key, "one OTP key is found, not %lu",
        (unsigned long)n);
  CHECK_RV(f->C_DestroyObject(s, key), CKR_OK, "destroy");

  /* Defaults (table 189): HOTP needs no challenge, time or PIN. */
  key = key_with(NULL, 0);
  CHECK(read_ulong(key, CKA_OTP_FORMAT) == CK_OTP_FORMAT_DECIMAL, "format");
  CHECK(read_ulong(key, CKA_OTP_LENGTH) == 6, "default length");
  CHECK(read_ulong(key, CKA_OTP_COUNTER_REQUIREMENT) == CK_OTP_PARAM_OPTIONAL,
        "default counter requirement");
  CHECK(read_ulong(key, CKA_VALUE_LEN) == 20, "value length");
  CHECK(read_counter(key) == 0, "default counter");
  static const CK_ATTRIBUTE_TYPE ignored[] = {CKA_OTP_CHALLENGE_REQUIREMENT,
                                              CKA_OTP_TIME_REQUIREMENT,
                                              CKA_OTP_PIN_REQUIREMENT};
  for (size_t i = 0; i < COUNT(ignored); i++)
    CHECK(read_ulong(key, ignored[i]) == CK_OTP_PARAM_IGNORED,
          "default of 0x%lx", (unsigned long)ignored[i]);
  static const CK_ATTRIBUTE_TYPE empty[] = {
      CKA_OTP_TIME, CKA_OTP_USER_IDENTIFIER, CKA_OTP_SERVICE_IDENTIFIER,
      CKA_OTP_SERVICE_LOGO, CKA_OTP_SERVICE_LOGO_TYPE};
  for (size_t i = 0; i < COUNT(empty); i++) {
    CK_ATTRIBUTE a = {empty[i], NULL, 99};
    CHECK_RV(f->C_GetAttributeValue(s, key, &a, 1), CKR_OK, "0x%lx",
             (unsigned long)empty[i]);
    CHECK(a.ulValueLen == 0, "0x%lx is empty", (unsigned long)empty[i]);
  }
  CK_BBOOL friendly = 9, sign = 9, verify = 9;
  CK_ATTRIBUTE flags[] = {
      {CKA_OTP_USER_FRIENDLY_MODE, &friendly, sizeof(friendly)},
      {CKA_SIGN, &sign, sizeof(sign)},
      {CKA_VERIFY, &verify, sizeof(verify)}};
  CHECK_RV(f->C_GetAttributeValue(s, key, flags, 3), CKR_OK, "flags");
  CHECK(friendly == CK_TRUE && sign == CK_TRUE && verify == CK_TRUE,
        "decimal values are for people; the key signs and verifies");

  CK_ATTRIBUTE texts[] = {{CKA_OTP_USER_IDENTIFIER, "ann", 3},
                          {CKA_OTP_SERVICE_IDENTIFIER, "shop", 4},
                          {CKA_OTP_SERVICE_LOGO, id, sizeof(id)},
                          {CKA_OTP_SERVICE_LOGO_TYPE, "image/png", 9},
                          {CKA_OTP_TIME, "20270101120000", 14}};
  key = key_with(texts, COUNT(texts));
  CHECK_RV(f->C_FindObjectsInit(s, texts, COUNT(texts)), CKR_OK, "find texts");
  CHECK_RV(f->C_FindObjects(s, found, 4, &n), CKR_OK, "find");
  CHECK_RV(f->C_FindObjectsFinal(s), CKR_OK, "find final");
  CHECK(n == 1 && found[0] == key, "the service finds its key");
}

static void leg_bad_templates(void) {
  static CK_ULONG one = 1, three = 3, five = 5, nine = 9;
  static CK_BYTE seven[7] = {0}, eight[8] = {0};
  struct { CK_ATTRIBUTE a; CK_RV want; const char *tag; } rows[] = {
      {{CKA_OTP_COUNTER, seven, 7}, CKR_ATTRIBUTE_VALUE_INVALID,
       "a counter of 7 bytes"},
      {{CKA_OTP_COUNTER, seven, 0}, CKR_ATTRIBUTE_VALUE_INVALID,
       "a counter without bytes"},
      {{CKA_OTP_LENGTH, &five, 8}, CKR_ATTRIBUTE_VALUE_INVALID, "5 digits"},
      {{CKA_OTP_LENGTH, &nine, 8}, CKR_ATTRIBUTE_VALUE_INVALID, "9 digits"},
      {{CKA_OTP_FORMAT, &one, 8}, CKR_ATTRIBUTE_VALUE_INVALID,
       "hexadecimal values"},
      {{CKA_OTP_COUNTER_REQUIREMENT, &three, 8}, CKR_ATTRIBUTE_VALUE_INVALID,
       "requirement 3"},
      {{CKA_OTP_TIME, "2027", 4}, CKR_ATTRIBUTE_VALUE_INVALID,
       "a time of 4 digits"}};
  CK_OBJECT_HANDLE key;
  for (size_t i = 0; i < COUNT(rows); i++)
    CHECK_RV(make_key(&rows[i].a, 1, &key), rows[i].want, "%s", rows[i].tag);

  CK_ATTRIBUTE t[] = {{CKA_CLASS, &otpClass, sizeof(otpClass)},
                      {CKA_KEY_TYPE, &aesType, sizeof(aesType)},
                      {CKA_VALUE, (void *)seed, 16}};
  CHECK_RV(f->C_CreateObject(s, t, 3, &key), CKR_TEMPLATE_INCONSISTENT,
           "an AES key of the OTP class");
  CHECK_RV(f->C_CreateObject(s, t, 1, &key), CKR_TEMPLATE_INCOMPLETE,
           "an OTP key without a key type");
  t[1].pValue = &hotpType;
  CHECK_RV(f->C_CreateObject(s, t, 2, &key), CKR_TEMPLATE_INCOMPLETE,
           "an OTP key without a value");
  CK_ATTRIBUTE u[] = {{CKA_CLASS, &secretClass, sizeof(secretClass)},
                      {CKA_KEY_TYPE, &aesType, sizeof(aesType)},
                      {CKA_VALUE, (void *)seed, 16},
                      {CKA_OTP_COUNTER, eight, 8}};
  CHECK_RV(f->C_CreateObject(s, u, 4, &key), CKR_TEMPLATE_INCONSISTENT,
           "an AES key with an OTP counter");
}

/* The parameters of an operation, checked against the key. */
static void leg_parameters(void) {
  CK_BYTE c[8];
  CK_ULONG len = 8, bad = 9, hex = CK_OTP_FORMAT_HEXADECIMAL,
           dec = CK_OTP_FORMAT_DECIMAL, flags;
  CK_OTP_PARAM count = {CK_OTP_COUNTER, c, 8};
  CK_OBJECT_HANDLE key = key_with(NULL, 0);
  be8(0, c);
  for (unsigned i = 0; i < 10; i++) {
    be8(i, c);
    expect_otp(key, &count, 1, rfc[i], "RFC 4226");
  }
  CHECK(read_counter(key) == 0, "a given counter leaves the one of the key");

  be8(0, c);
  CK_OTP_PARAM with[2] = {{CK_OTP_COUNTER, c, 8},
                          {CK_OTP_OUTPUT_LENGTH, &len, sizeof(len)}};
  expect_otp(key, with, 2, "84755224", "8 digits");
  with[1].pValue = &bad;
  expect_init(CK_FALSE, key, with, 2, CKR_MECHANISM_PARAM_INVALID, "9 digits");
  with[1] = (CK_OTP_PARAM){CK_OTP_OUTPUT_FORMAT, &dec, sizeof(dec)};
  expect_otp(key, with, 2, rfc[0], "decimal");
  with[1].pValue = &hex;
  expect_init(CK_FALSE, key, with, 2, CKR_MECHANISM_PARAM_INVALID, "hex");
  /* HOTP has neither: ignored as the requirement says. */
  with[1] = (CK_OTP_PARAM){CK_OTP_PIN, "1234", 4};
  expect_otp(key, with, 2, rfc[0], "a PIN that the key ignores");
  with[1] = (CK_OTP_PARAM){CK_OTP_COUNTER, c, 8};
  expect_init(CK_FALSE, key, with, 2, CKR_MECHANISM_PARAM_INVALID,
              "two counters");
  with[1] = (CK_OTP_PARAM){CK_OTP_VALUE, "755224", 6};
  expect_init(CK_FALSE, key, with, 2, CKR_MECHANISM_PARAM_INVALID,
              "a value as a parameter");
  struct { CK_FLAGS f; CK_RV want; } rows[] = {
      {0, CKR_OK},
      {CKF_EXCLUDE_TIME | CKF_EXCLUDE_PIN | CKF_EXCLUDE_CHALLENGE, CKR_OK},
      {CKF_USER_FRIENDLY_OTP, CKR_OK},
      {CKF_EXCLUDE_COUNTER, CKR_MECHANISM_PARAM_INVALID},
      {CKF_NEXT_OTP, CKR_MECHANISM_PARAM_INVALID},
      {0x40, CKR_MECHANISM_PARAM_INVALID}};
  with[1] = (CK_OTP_PARAM){CK_OTP_FLAGS, &flags, sizeof(flags)};
  for (size_t i = 0; i < COUNT(rows); i++) {
    char tag[32];
    flags = rows[i].f;
    snprintf(tag, sizeof(tag), "flags 0x%lx", (unsigned long)flags);
    expect_init(CK_FALSE, key, with, 2, rows[i].want, tag);
  }
  CK_ATTRIBUTE plain = {CKA_OTP_USER_FRIENDLY_MODE, &no, sizeof(no)};
  flags = CKF_USER_FRIENDLY_OTP;
  expect_init(CK_FALSE, key_with(&plain, 1), with, 2,
              CKR_MECHANISM_PARAM_INVALID, "no user friendly mode");
  flags = CKF_EXCLUDE_TIME;
  CK_OBJECT_HANDLE timed =
      key_with_ulong(CKA_OTP_TIME_REQUIREMENT, CK_OTP_PARAM_MANDATORY);
  expect_init(CK_FALSE, timed, with, 2, CKR_MECHANISM_PARAM_INVALID,
              "a mandatory time that a flag excludes");
  expect_init(CK_FALSE, timed, with, 1, CKR_MECHANISM_PARAM_INVALID,
              "a mandatory time that is missing");
  with[1] = (CK_OTP_PARAM){CK_OTP_TIME, "20270101120000", 14};
  expect_otp(timed, with, 2, rfc[0], "a mandatory time");

  CK_OBJECT_HANDLE eight = key_with_ulong(CKA_OTP_LENGTH, 8);
  expect_otp(eight, with, 1, "84755224", "8 digits from the key");

  /* A refused call takes no value of the key. */
  with[1] = (CK_OTP_PARAM){CK_OTP_OUTPUT_LENGTH, &bad, sizeof(bad)};
  expect_init(CK_FALSE, key, with + 1, 1, CKR_MECHANISM_PARAM_INVALID,
              "9 digits with the counter of the key");
  CHECK_RV(init_with(s, CK_FALSE, key, &count, 1), CKR_OK, "sign init");
  CHECK_RV(init_with(s, CK_FALSE, key, NULL, 0), CKR_OPERATION_ACTIVE,
           "a second init");
  CHECK_RV(f->C_SignInit(s, NULL_PTR, 0), CKR_OK, "cancel");
  CHECK(read_counter(key) == 0, "counter %lu after refused calls",
        read_counter(key));

  /* C_VerifyInit needs the counter. */
  CK_BYTE *good = (CK_BYTE *)rfc[1];
  be8(1, c);
  expect_init(CK_TRUE, key, NULL, 0, CKR_MECHANISM_PARAM_INVALID,
              "verify without a counter");
  CHECK_RV(init_with(s, CK_TRUE, key, &count, 1), CKR_OK, "verify init");
  CHECK_RV(f->C_Verify(s, NULL_PTR, 0, good, 6), CKR_OK, "verify");
  be8(2, c);
  CHECK_RV(init_with(s, CK_TRUE, key, &count, 1), CKR_OK, "verify init");
  CHECK_RV(f->C_Verify(s, NULL_PTR, 0, good, 6), CKR_SIGNATURE_INVALID,
           "the value of another counter");
}

/* The counter of the key. */
static void leg_counter(void) {
  CK_BYTE c[8], sig[256], small[8];
  CK_ULONG len;
  CK_OTP_PARAM count = {CK_OTP_COUNTER, c, 8};
  CK_OBJECT_HANDLE key = key_with(NULL, 0);
  for (unsigned i = 0; i < 3; i++)
    expect_otp(key, NULL, 0, rfc[i], "the counter of the key");
  CHECK(read_counter(key) == 3, "3 values, counter %lu", read_counter(key));

  /* Asking for the length, and a short buffer, are the same signature. */
  CHECK_RV(init_with(s, CK_FALSE, key, NULL, 0), CKR_OK, "init");
  CHECK_RV(f->C_Sign(s, NULL_PTR, 0, NULL_PTR, &len), CKR_OK, "length");
  len = sizeof(small);
  CHECK_RV(f->C_Sign(s, NULL_PTR, 0, small, &len), CKR_BUFFER_TOO_SMALL,
           "short buffer");
  CHECK(len <= sizeof(sig), "length %lu", (unsigned long)len);
  CHECK_RV(f->C_Sign(s, NULL_PTR, 0, sig, &len), CKR_OK, "sign");
  CHECK(otp_info_ok(sig, len, rfc[3], 6), "the value of counter 3");
  CHECK(read_counter(key) == 4, "one signature, counter %lu",
        read_counter(key));

  /* A refused call takes no value. */
  CHECK_RV(init_with(s, CK_FALSE, key, NULL, 0), CKR_OK, "init");
  CHECK_RV(init_with(s, CK_FALSE, key, NULL, 0), CKR_OPERATION_ACTIVE,
           "second init");
  CHECK_RV(f->C_Sign(s, NULL_PTR, 0, sig, (len = sizeof(sig), &len)), CKR_OK,
           "sign");
  CHECK(read_counter(key) == 5, "counter %lu", read_counter(key));

  CK_OBJECT_HANDLE own =
      key_with_ulong(CKA_OTP_COUNTER_REQUIREMENT, CK_OTP_PARAM_IGNORED);
  be8(7, c);
  expect_otp(own, &count, 1, rfc[0], "a given counter is ignored");
  expect_otp(own, &count, 1, rfc[1], "a given counter is ignored again");
  CK_OBJECT_HANDLE theirs =
      key_with_ulong(CKA_OTP_COUNTER_REQUIREMENT, CK_OTP_PARAM_MANDATORY);
  expect_init(CK_FALSE, theirs, NULL, 0, CKR_MECHANISM_PARAM_INVALID,
              "a mandatory counter that is missing");
  expect_otp(theirs, &count, 1, rfc[7], "a mandatory counter");

  /* Set it, copy it, use it up. */
  CK_ATTRIBUTE set = {CKA_OTP_COUNTER, c, 8};
  CHECK_RV(f->C_SetAttributeValue(s, key, &set, 1), CKR_OK, "set");
  CK_OBJECT_HANDLE copy = 0;
  CHECK_RV(f->C_CopyObject(s, key, NULL, 0, &copy), CKR_OK, "copy");
  expect_otp(key, NULL, 0, rfc[7], "after the change");
  expect_otp(copy, NULL, 0, rfc[7], "the copy has a counter of its own");
  set.ulValueLen = 7;
  CHECK_RV(f->C_SetAttributeValue(s, key, &set, 1),
           CKR_ATTRIBUTE_VALUE_INVALID, "set 7 bytes");
  set.ulValueLen = 8;
  CK_ATTRIBUTE hide = {CKA_SENSITIVE, &yes, sizeof(yes)};
  CHECK_RV(f->C_SetAttributeValue(s, copy, &hide, 1), CKR_OK, "sensitive");
  CHECK_RV(f->C_SetAttributeValue(s, copy, &set, 1), CKR_ATTRIBUTE_READ_ONLY,
           "the counter of a sensitive key goes forward only");
  memset(c, 0xff, 8);
  CHECK_RV(f->C_SetAttributeValue(s, key, &set, 1), CKR_OK, "set the last");
  expect_init(CK_FALSE, key, NULL, 0, CKR_KEY_EXHAUSTED, "no value is left");

  /* A key of the class CKO_SECRET_KEY, as older clients make it, has no
   * counter: the caller must give one. */
  CK_ATTRIBUTE old[] = {{CKA_CLASS, &secretClass, sizeof(secretClass)},
                        {CKA_KEY_TYPE, &hotpType, sizeof(hotpType)},
                        {CKA_VALUE, (void *)seed, 20}};
  CHECK_RV(f->C_CreateObject(s, old, 3, &key), CKR_OK, "older key");
  be8(4, c);
  expect_otp(key, &count, 1, rfc[4], "older key");
  expect_init(CK_FALSE, key, NULL, 0, CKR_MECHANISM_PARAM_INVALID,
              "older key without a counter");
}

static void leg_generate(void) {
  CK_MECHANISM gen = {CKM_HOTP_KEY_GEN, NULL_PTR, 0};
  CK_ULONG n = 20;
  CK_BYTE start[8], first[64];
  CK_OBJECT_HANDLE key = 0;
  char a[64], b[64];
  be8(5, start);
  CK_ATTRIBUTE t[] = {{CKA_VALUE_LEN, &n, sizeof(n)},
                      {CKA_CLASS, &otpClass, sizeof(otpClass)},
                      {CKA_KEY_TYPE, &hotpType, sizeof(hotpType)},
                      {CKA_OTP_COUNTER, start, sizeof(start)}};
  CHECK_RV(f->C_GenerateKey(s, &gen, t, 1, &key), CKR_OK, "generate");
  CHECK(read_ulong(key, CKA_CLASS) == CKO_OTP_KEY,
        "the mechanism makes an OTP key");
  CHECK(read_ulong(key, CKA_KEY_TYPE) == CKK_HOTP, "key type");
  CHECK(read_counter(key) == 0, "counter");
  CHECK_RV(f->C_GenerateKey(s, &gen, t, 4, &key), CKR_OK, "generate at 5");
  CHECK(read_counter(key) == 5, "counter 5");
  CHECK_RV(otp_in(s, key, NULL, 0, a), CKR_OK, "sign");
  CK_OTP_PARAM count = {CK_OTP_COUNTER, start, 8};
  CHECK_RV(otp_in(s, key, &count, 1, b), CKR_OK, "sign at 5");
  CHECK(strlen(a) == 6 && strcmp(a, b) == 0, "the same value: %s %s", a, b);
  CHECK_RV(f->C_GenerateKey(s, &gen, t + 1, 3, &key),
           CKR_TEMPLATE_INCOMPLETE, "generate without a length");
  t[1].pValue = &secretClass;
  CHECK_RV(f->C_GenerateKey(s, &gen, t, 3, &key), CKR_OK, "older template");
  CHECK(read_ulong(key, CKA_CLASS) == CKO_SECRET_KEY, "the class it names");
  CHECK_RV(f->C_GenerateKey(s, &gen, t, 4, &key), CKR_TEMPLATE_INCONSISTENT,
           "a secret key with an OTP counter");

  /* Out and in again. */
  CK_MECHANISM aesGen = {CKM_AES_KEY_GEN, NULL_PTR, 0},
               wrap = {CKM_AES_KEY_WRAP_PAD, NULL_PTR, 0};
  CK_ULONG n32 = 32, wrapped = sizeof(first);
  CK_ATTRIBUTE kt[] = {{CKA_VALUE_LEN, &n32, sizeof(n32)},
                       {CKA_WRAP, &yes, sizeof(yes)},
                       {CKA_UNWRAP, &yes, sizeof(yes)}};
  CK_OBJECT_HANDLE kek = 0, back = 0;
  CHECK_RV(f->C_GenerateKey(s, &aesGen, kt, 3, &kek), CKR_OK, "AES key");
  CHECK_RV(f->C_WrapKey(s, &wrap, kek, key_with(NULL, 0), first, &wrapped),
           CKR_OK, "wrap");
  t[1].pValue = &otpClass;
  CHECK_RV(f->C_UnwrapKey(s, &wrap, kek, first, wrapped, t + 1, 3, &back),
           CKR_OK, "unwrap as an OTP key");
  expect_otp(back, NULL, 0, rfc[5], "the unwrapped key");
  CHECK(read_counter(back) == 6, "its counter");
}

/* ---- at the same time ---------------------------------------------- */

#define THREADS 4
#define EACH 25
static CK_OBJECT_HANDLE g_key;
static char g_got[THREADS][EACH][16];

static void *many(void *arg) {
  char(*out)[16] = arg;
  CK_SESSION_HANDLE mine = hsk_open_session(f, hsk_pick_slot(f));
  for (int i = 0; i < EACH; i++) {
    char got[64];
    CK_RV rv = otp_in(mine, g_key, NULL, 0, got);
    if (rv != CKR_OK) snprintf(got, sizeof(got), "rv 0x%lx", (unsigned long)rv);
    snprintf(out[i], 16, "%.15s", got);
  }
  return NULL;
}

/* Strike every value off the list of the counters that were due. */
static void each_once(char got[][16], int n, unsigned long from) {
  char(*due)[16] = calloc((size_t)n, 16);
  for (int i = 0; i < n; i++) {
    CK_BYTE c[8];
    char want[64];
    CK_OTP_PARAM count = {CK_OTP_COUNTER, c, 8};
    be8(from + (unsigned long)i, c);
    CHECK_RV(otp_in(s, g_key, &count, 1, want), CKR_OK, "due value");
    snprintf(due[i], 16, "%.15s", want);
  }
  for (int i = 0; i < n; i++) {
    int j = 0;
    while (j < n && strcmp(due[j], got[i]) != 0) j++;
    CHECK(j < n, "value %d (%s) came twice or is not due", i, got[i]);
    if (j < n) due[j][0] = '\0';
  }
  free(due);
}

static void leg_threads(void) {
  pthread_t t[THREADS];
  g_key = key_with(NULL, 0);
  for (int i = 0; i < THREADS; i++)
    pthread_create(&t[i], NULL, many, g_got[i]);
  for (int i = 0; i < THREADS; i++) pthread_join(t[i], NULL);
  CHECK(read_counter(g_key) == THREADS * EACH, "counter %lu",
        read_counter(g_key));
  each_once(g_got[0], THREADS * EACH, 0);
}

static void find_stored(void) {
  CK_ATTRIBUTE label = {CKA_LABEL, "stored", 6};
  CK_ULONG n = 0;
  CHECK_RV(f->C_FindObjectsInit(s, &label, 1), CKR_OK, "find init");
  CHECK_RV(f->C_FindObjects(s, &g_key, 1, &n), CKR_OK, "find");
  CHECK_RV(f->C_FindObjectsFinal(s), CKR_OK, "find final");
  CHECK(n == 1, "the stored key is there");
}

static void store_first(void) {
  CK_ATTRIBUTE t[] = {{CKA_TOKEN, &yes, sizeof(yes)},
                      {CKA_LABEL, "stored", 6}};
  CK_OBJECT_HANDLE key = key_with(t, 2);
  expect_otp(key, NULL, 0, rfc[0], "first process");
  expect_otp(key, NULL, 0, rfc[1], "first process");
}

/* A session for reading is enough to sign. */
static void store_later(void) {
  CK_SESSION_HANDLE reader = 0;
  char got[64];
  find_stored();
  CHECK(read_counter(g_key) == 2, "stored counter %lu", read_counter(g_key));
  CHECK_RV(f->C_OpenSession(hsk_pick_slot(f), CKF_SERIAL_SESSION, NULL, NULL,
                            &reader), CKR_OK, "read-only session");
  CHECK_RV(otp_in(reader, g_key, NULL, 0, got), CKR_OK, "sign");
  CHECK(strcmp(got, rfc[2]) == 0, "later process: %s", got);
}

static int g_out[2];

static void store_many(void) {
  char got[EACH][16];
  find_stored();
  many(got);
  CHECK(write(g_out[1], got, sizeof(got)) == (ssize_t)sizeof(got), "pipe");
}

static void store_last(void) {
  find_stored();
  CHECK(read(g_out[0], g_got, 2 * EACH * 16) == 2 * EACH * 16, "pipe");
  CHECK(read_counter(g_key) == 3 + 2 * EACH, "counter %lu",
        read_counter(g_key));
  each_once(g_got[0], 2 * EACH, 3);
}

/* ---- a token that may not be written -------------------------------- */

static char g_live[128];

static void leg_protected(void) {
  CK_ATTRIBUTE t = {CKA_TOKEN, &yes, sizeof(yes)};
  CK_BYTE c[8] = {0};
  CK_OTP_PARAM count = {CK_OTP_COUNTER, c, 8};
  char next[160];
  CK_OBJECT_HANDLE key = key_with(&t, 1), own = key_with(NULL, 0);
  snprintf(next, sizeof(next), "%s.new", g_live);
  FILE *file = fopen(next, "w");
  CHECK(file != NULL && fputs("write_protected = true\n", file) >= 0 &&
            fclose(file) == 0 && rename(next, g_live) == 0, "live file");
  expect_init(CK_FALSE, key, NULL, 0, CKR_TOKEN_WRITE_PROTECTED,
              "the counter cannot be kept");
  CHECK(read_counter(key) == 0, "counter");
  expect_otp(key, &count, 1, rfc[0], "a given counter needs no write");
  expect_otp(own, NULL, 0, rfc[0], "a session key is not on the token");
}

/* ---- processes ------------------------------------------------------ */

static pid_t start(const char *cfg, void (*leg)(void)) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid != 0) return pid;
  alarm(300);
  setenv("HASKOKI_CONFIG", cfg, 1);
  open_module();
  leg();
  CHECK_RV(f->C_Finalize(NULL), CKR_OK, "C_Finalize");
  fflush(stdout);
  _exit(g_failures == 0 ? 0 : 1);
}

static void finish(pid_t pid, const char *tag) {
  int st = -1;
  waitpid(pid, &st, 0);
  CHECK(st == 0, "%s: status 0x%x", tag, (unsigned)st);
  if (st == 0) printf("ok: %s\n", tag);
}

int main(int argc, char **argv) {
  char mem[160] = "", ctl[160] = "", body[512], dir[160], db[200], cfg[160];
  if (argc < 2) return 2;
  g_so = argv[1];
  hsk_write_default_config(mem, sizeof(mem), "otp");
  snprintf(g_live, sizeof(g_live), "%s.live", mem);
  hsk_control_body(0, g_live, body, sizeof(body));
  hsk_write_config(ctl, sizeof(ctl), "otp-live", body, strlen(body));
  hsk_new_sql_config("otp", dir, sizeof(dir), db, sizeof(db), cfg, sizeof(cfg));

  finish(start(mem, leg_attributes), "attributes");
  finish(start(mem, leg_bad_templates), "bad templates");
  finish(start(mem, leg_parameters), "parameters");
  finish(start(mem, leg_counter), "the counter of the key");
  finish(start(mem, leg_generate), "generate, wrap, unwrap");
  finish(start(mem, leg_threads), "threads in memory");
  finish(start(ctl, leg_protected), "write-protected token");
  finish(start(cfg, leg_threads), "threads with a store");
  finish(start(cfg, store_first), "first process");
  finish(start(cfg, store_later), "later process");
  if (pipe(g_out) != 0) return 2;
  pid_t a = start(cfg, store_many), b = start(cfg, store_many);
  finish(a, "one of two processes");
  finish(b, "two of two processes");
  finish(start(cfg, store_last), "after two processes");

  unlink(mem);
  unlink(ctl);
  unlink(g_live);
  unlink(cfg);
  unlink(db);
  rmdir(dir);
  printf("consumer_otp_keys: %s\n", g_failures == 0 ? "PASS" : "FAIL");
  return g_failures == 0 ? 0 : 1;
}
