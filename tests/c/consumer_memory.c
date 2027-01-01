/* tests/c/consumer_memory.c - large calls keep the host small.
 *
 * The peak of the process (VmHWM) may grow by a few copies of the
 * input, not by a multiple of it, and not with the number of parts or
 * the iteration count of a key derivation. Peak memory only: no time is measured.
 * A call over the limit of 16 MiB is refused with the code for it.
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_memory <path-to-libhaskoki.so>
 */
#define _POSIX_C_SOURCE 200809L

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#include "pkcs11.h"

#include "prelude.h"

#define MIB (1024UL * 1024UL)

static int g_failures = 0;

static long peak_mib(void) {
  char line[256];
  long kib = -1;
  FILE *f = fopen("/proc/self/status", "r");
  while (f && fgets(line, sizeof line, f))
    if (strncmp(line, "VmHWM:", 6) == 0)
      kib = atol(line + 6);
  if (f)
    fclose(f);
  return kib / 1024;
}

static void digest_leg(CK_FUNCTION_LIST_3_2_PTR f, CK_SESSION_HANDLE s,
                       CK_BYTE *input) {
  CK_MECHANISM m = {CKM_SHA256, NULL_PTR, 0};
  CK_BYTE out[32];
  CK_ULONG len = sizeof out;
  long before = peak_mib();
  CHECK(f->C_DigestInit(s, &m) == CKR_OK, "digest init");
  CHECK(f->C_Digest(s, input, 16 * MIB, out, &len) == CKR_OK,
        "digest of 16 MiB in one call");
  CHECK(peak_mib() - before < 64, "the digest needs less than 64 MiB");
}

/* AES-GCM keeps the parts until the end: 16 MiB in parts of 1 KiB give
 * the same bytes as one call. */
static void gcm_leg(CK_FUNCTION_LIST_3_2_PTR f, CK_SESSION_HANDLE s,
                    CK_BYTE *input) {
  CK_BYTE iv[12] = {1, 2, 3}, part[2048];
  CK_GCM_PARAMS p = {iv, sizeof iv, 8 * sizeof iv, NULL_PTR, 0, 128};
  CK_MECHANISM gen = {CKM_AES_KEY_GEN, NULL_PTR, 0};
  CK_MECHANISM m = {CKM_AES_GCM, &p, sizeof p};
  CK_ULONG width = 32, room = 16 * MIB + 16, whole = room, rest = room, i;
  CK_ATTRIBUTE tmpl[] = {{CKA_VALUE_LEN, &width, sizeof width}};
  CK_BYTE *one = malloc(room), *parts = malloc(room);
  CK_OBJECT_HANDLE key = 0;
  CK_RV rv = CKR_OK;
  long before;
  CHECK(one && parts, "room for the answers");
  if (!one || !parts)
    return;
  memset(one, 0, room);
  memset(parts, 0, room);
  CHECK(f->C_GenerateKey(s, &gen, tmpl, 1, &key) == CKR_OK, "AES key");
  CHECK(f->C_EncryptInit(s, &m, key) == CKR_OK &&
            f->C_Encrypt(s, input, 16 * MIB, one, &whole) == CKR_OK,
        "AES-GCM of 16 MiB in one call");
  before = peak_mib();
  CHECK(f->C_EncryptInit(s, &m, key) == CKR_OK, "encrypt init");
  for (i = 0; i < 16 * 1024 && rv == CKR_OK; i++) {
    CK_ULONG n = sizeof part;
    rv = f->C_EncryptUpdate(s, input + i * 1024, 1024, part, &n);
    if (n != 0)
      rv = CKR_GENERAL_ERROR;
  }
  CHECK(rv == CKR_OK, "16384 parts are kept");
  CHECK(f->C_EncryptFinal(s, parts, &rest) == CKR_OK, "encrypt final");
  CHECK(rest == whole && memcmp(one, parts, room) == 0,
        "the parts give the bytes of one call");
  CHECK(peak_mib() - before < 96, "the parts need less than 96 MiB more");
  free(one);
  free(parts);
}

/* One call takes at most 16 MiB. More gets the length code that PKCS#11
 * lists for the function; C_Digest has none. */
static void too_long_leg(CK_FUNCTION_LIST_3_2_PTR f, CK_SESSION_HANDLE s) {
  CK_BYTE iv[16] = {0}, mac[64];
  CK_GCM_MESSAGE_PARAMS gp = {iv, 12, 0, CKG_NO_GENERATE, mac, 128};
  CK_MECHANISM kg = {CKM_GENERIC_SECRET_KEY_GEN, NULL_PTR, 0};
  CK_MECHANISM ag = {CKM_AES_KEY_GEN, NULL_PTR, 0};
  CK_MECHANISM hmac = {CKM_SHA256_HMAC, NULL_PTR, 0};
  CK_MECHANISM sha = {CKM_SHA256, NULL_PTR, 0};
  CK_MECHANISM cbc = {CKM_AES_CBC_PAD, iv, sizeof iv};
  CK_MECHANISM gcm = {CKM_AES_GCM, &gp, sizeof gp};
  CK_ULONG width = 32, n = 17 * MIB, room = n + 64, len;
  CK_BBOOL yes = CK_TRUE;
  CK_ATTRIBUTE mk[] = {{CKA_VALUE_LEN, &width, sizeof width},
                       {CKA_SIGN, &yes, sizeof yes},
                       {CKA_VERIFY, &yes, sizeof yes}};
  CK_ATTRIBUTE ck[] = {{CKA_VALUE_LEN, &width, sizeof width},
                       {CKA_ENCRYPT, &yes, sizeof yes},
                       {CKA_DECRYPT, &yes, sizeof yes}};
  CK_BYTE *in = calloc(1, n), *out = malloc(room);
  CK_OBJECT_HANDLE h = 0, c = 0;
#define TOO_LONG(init, call, want)                          \
  len = room;                                               \
  CHECK((init) == CKR_OK, #init);                           \
  CHECK((call) == (want), #call " over the limit: " #want)
  CHECK(in && out && f->C_GenerateKey(s, &kg, mk, 3, &h) == CKR_OK &&
            f->C_GenerateKey(s, &ag, ck, 3, &c) == CKR_OK,
        "keys for calls over the limit");
  if (!in || !out)
    return;
  TOO_LONG(f->C_DigestInit(s, &sha), f->C_Digest(s, in, n, out, &len),
           CKR_ARGUMENTS_BAD);
  TOO_LONG(f->C_SignInit(s, &hmac, h), f->C_Sign(s, in, n, out, &len),
           CKR_DATA_LEN_RANGE);
  TOO_LONG(f->C_SignInit(s, &hmac, h), f->C_SignUpdate(s, in, n),
           CKR_DATA_LEN_RANGE);
  TOO_LONG(f->C_VerifyInit(s, &hmac, h), f->C_Verify(s, in, n, mac, 32),
           CKR_DATA_LEN_RANGE);
  TOO_LONG(f->C_EncryptInit(s, &cbc, c), f->C_Encrypt(s, in, n, out, &len),
           CKR_DATA_LEN_RANGE);
  TOO_LONG(f->C_EncryptInit(s, &cbc, c), f->C_EncryptUpdate(s, in, n, out, &len),
           CKR_DATA_LEN_RANGE);
  TOO_LONG(f->C_DecryptInit(s, &cbc, c), f->C_Decrypt(s, in, n, out, &len),
           CKR_ENCRYPTED_DATA_LEN_RANGE);
  TOO_LONG(f->C_DecryptInit(s, &cbc, c), f->C_DecryptUpdate(s, in, n, out, &len),
           CKR_ENCRYPTED_DATA_LEN_RANGE);
  TOO_LONG(f->C_MessageEncryptInit(s, &gcm, c),
           f->C_EncryptMessage(s, &gp, sizeof gp, NULL_PTR, 0, in, n, out, &len),
           CKR_DATA_LEN_RANGE);
  CHECK(f->C_MessageEncryptFinal(s) == CKR_OK, "message encrypt final");
  TOO_LONG(f->C_MessageDecryptInit(s, &gcm, c),
           f->C_DecryptMessage(s, &gp, sizeof gp, NULL_PTR, 0, in, n, out, &len),
           CKR_ENCRYPTED_DATA_LEN_RANGE);
  CHECK(f->C_MessageDecryptFinal(s) == CKR_OK, "message decrypt final");
#undef TOO_LONG
  free(in);
  free(out);
}

static void pbkdf2_leg(CK_FUNCTION_LIST_3_2_PTR f, CK_SESSION_HANDLE s) {
  static const CK_BYTE want[4] = {0x44, 0xdb, 0xa7, 0x58};
  CK_PKCS5_PBKD2_PARAMS2 p;
  CK_MECHANISM m = {CKM_PKCS5_PBKD2, &p, sizeof p};
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE type = CKK_GENERIC_SECRET;
  CK_ULONG width = 32;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  CK_BYTE value[32];
  CK_ATTRIBUTE tmpl[] = {{CKA_CLASS, &cls, sizeof cls},
                         {CKA_KEY_TYPE, &type, sizeof type},
                         {CKA_VALUE_LEN, &width, sizeof width},
                         {CKA_SENSITIVE, &no, sizeof no},
                         {CKA_PRIVATE, &no, sizeof no},
                         {CKA_EXTRACTABLE, &yes, sizeof yes}};
  CK_ATTRIBUTE get = {CKA_VALUE, value, sizeof value};
  CK_OBJECT_HANDLE key = 0;
  long before = peak_mib();
  memset(&p, 0, sizeof p);
  p.saltSource = CKZ_SALT_SPECIFIED;
  p.pSaltSourceData = (void *)"saltsalt";
  p.ulSaltSourceDataLen = 8;
  p.iterations = 200000;
  p.prf = CKP_PKCS5_PBKD2_HMAC_SHA256;
  p.pPassword = (CK_UTF8CHAR_PTR) "password";
  p.ulPasswordLen = 8;
  CHECK(f->C_GenerateKey(s, &m, tmpl, 6, &key) == CKR_OK,
        "PBKDF2 with 200000 iterations");
  CHECK(f->C_GetAttributeValue(s, key, &get, 1) == CKR_OK &&
            memcmp(value, want, sizeof want) == 0,
        "PBKDF2 gives the known key");
  CHECK(peak_mib() - before < 32, "PBKDF2 needs less than 32 MiB");
}

int main(int argc, char **argv) {
  CK_C_GetInterface get;
  CK_INTERFACE_PTR face = NULL_PTR;
  CK_FUNCTION_LIST_3_2_PTR f;
  CK_VERSION v = {3, 2};
  CK_SESSION_HANDLE s = 0;
  CK_BYTE *input = calloc(16, MIB);
  char cfg[256] = "";
  void *handle;

  if (argc != 2 || !input) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  memset(input, 0x5a, 16 * MIB);
  hsk_write_default_config(cfg, sizeof cfg, "memory");
  handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  get = handle ? (CK_C_GetInterface)dlsym(handle, "C_GetInterface") : NULL;
  if (!get || get((CK_UTF8CHAR_PTR) "PKCS 11", &v, &face, 0) != CKR_OK) {
    fprintf(stderr, "no 3.2 interface\n");
    return 2;
  }
  f = (CK_FUNCTION_LIST_3_2_PTR)face->pFunctionList;
  CHECK(f->C_Initialize(NULL_PTR) == CKR_OK, "C_Initialize");
  CHECK(f->C_OpenSession(hsk_pick_slot(f), CKF_SERIAL_SESSION, NULL_PTR,
                         NULL_PTR, &s) == CKR_OK,
        "session opens");
  pbkdf2_leg(f, s);
  digest_leg(f, s, input);
  gcm_leg(f, s, input);
  too_long_leg(f, s);
  CHECK(f->C_Finalize(NULL_PTR) == CKR_OK, "C_Finalize");
  unlink(cfg);
  free(input);
  printf("%s: consumer_memory\n", g_failures == 0 ? "PASS" : "FAIL");
  return g_failures == 0 ? 0 : 1;
}
