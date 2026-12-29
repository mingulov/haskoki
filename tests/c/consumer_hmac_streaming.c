/* tests/c/consumer_hmac_streaming.c - HMAC multipart streaming (#96):
 *   - 16 MiB + 1 byte in 17 x 1 MiB SignUpdates matches its KAT
 *     (over the 16 MiB per-buffer bound: only the streamed path
 *     completes this; the buffered planner refuses part 17)
 *   - the final answers a length query and a short buffer before
 *     the tag, and the tag matches the KAT
 *   - the same stream verifies, and a tampered tag does not
 *   - one-shot 16 MiB matches its KAT and the 16-part stream
 *   - one-shot 16 MiB + 1 refuses CKR_DATA_LEN_RANGE and ends the op
 *   - a single 16 MiB + 1 update refuses CKR_DATA_LEN_RANGE too
 *   - SHA256-HMAC-GENERAL/16 streams to the truncated tag
 *   - AES-CBC-PAD + HMAC combined calls stream past 16 MiB with the
 *     same tag (the decrypt-final tail goes through one explicit
 *     peer update, per 5.17.2/5.17.4)
 *   - a live HMAC refuses C_GetOperationState (key bytes are not
 *     serialized)
 *
 * KATs: HMAC-SHA-256(key = 20 x 0x0b) over the deterministic
 * pattern byte[i] = (i*31+7)&0xFF (python hashlib plus the
 * container openssl CLI 4.1.1 'mac HMAC', agreeing).
 *
 * Direct topology only: the 16 MiB single messages exceed the
 * proxy's message cap, and C_GetOperationState stays unwired
 * behind the shim. Proxy mode skips loud with an invent: note.
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module and drives it through the pinned 3.2 headers.
 *
 * This TU deliberately includes ONLY the pinned vendor headers; it
 * never consumes provider-generated artifacts (enforced by the
 * driver script's independence guard).
 *
 * Compile with -Ispec/vendor. Part of
 * scripts/test-consumers.sh.
 * Usage: consumer_hmac_streaming <path-to-libhaskoki.so>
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
      printf("FAIL [%s:%d]: ", __FILE__, __LINE__);                        \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("ok: ");                                                      \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)

/* Topology-scoped checks: prefixed so the parity script excludes them. */
#define CHECKC(cond, ...)                                                  \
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

static const CK_BYTE k16M[32] = {
  0x3e, 0x77, 0x21, 0x2f, 0xea, 0x3f, 0xa2, 0xd4, 0x21, 0x3e, 0x1c, 0x7f,
  0xd8, 0xbb, 0x4b, 0x1c, 0xe7, 0xab, 0xf2, 0x5f, 0xe9, 0xdb, 0x9d, 0xee,
  0x25, 0x0c, 0x76, 0x93, 0xca, 0xaf, 0x2b, 0x88
};
static const CK_BYTE k16M1[32] = {
  0x04, 0x63, 0xcd, 0x41, 0xd1, 0x06, 0xec, 0xa4, 0xbd, 0x35, 0xd0, 0xcd,
  0x1a, 0x33, 0xfc, 0x28, 0x82, 0x9f, 0x75, 0xb4, 0xf0, 0x7e, 0x95, 0xc1,
  0x98, 0xc1, 0xe2, 0x1b, 0xcc, 0x9d, 0x1f, 0xc5
};

#define LEN_1M (1u * 1024u * 1024u)
#define LEN_16M (16u * 1024u * 1024u)

static char g_cfg_path[256];

static void write_config(void) {
  static const char body[] = "schema_version = 1\n"
                             "[storage]\n"
                             "kind = \"memory\"\n"
                             "[trace]\n"
                             "enabled = false\n";
  char tmpl[] = "/tmp/haskoki-hmac-stream-XXXXXX";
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

static void fill_pattern(CK_BYTE *buf, size_t len) {
  size_t i;
  for (i = 0; i < len; i++) {
    buf[i] = (CK_BYTE)((i * 31u + 7u) & 0xFFu);
  }
}

static CK_OBJECT_HANDLE import_key(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE s,
                                   CK_KEY_TYPE kt, const CK_BYTE *value,
                                   CK_ULONG n) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_BBOOL yes = CK_TRUE;
  CK_ATTRIBUTE tmpl[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_VALUE, (CK_VOID_PTR)value, n },
    { CKA_ENCRYPT, &yes, sizeof(yes) },
    { CKA_DECRYPT, &yes, sizeof(yes) },
    { CKA_SIGN, &yes, sizeof(yes) },
    { CKA_VERIFY, &yes, sizeof(yes) }
  };
  CK_OBJECT_HANDLE h = 0;
  CHECKC(f->C_CreateObject(s, tmpl, 7, &h) == CKR_OK, "hmac: key imported");
  return h;
}

/* Feed the whole buffer in 1 MiB updates through the given update
 * entry point. */
static CK_RV feed_all(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE s,
                      CK_RV (*update)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG),
                      CK_BYTE_PTR buf, size_t len) {
  size_t off = 0;
  (void)f;
  while (off < len) {
    size_t part = len - off > LEN_1M ? LEN_1M : len - off;
    CK_RV rv = update(s, buf + off, (CK_ULONG)part);
    if (rv != CKR_OK) {
      return rv;
    }
    off += part;
  }
  return CKR_OK;
}

static void hmac_streaming_scenario(CK_FUNCTION_LIST_PTR f) {
  static const CK_BYTE keyBytes[20] = {
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
  };
  CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL_PTR, 0 };
  CK_SESSION_HANDLE s = 0;
  CK_OBJECT_HANDLE key = 0;
  CK_BYTE_PTR buf = NULL;
  CK_BYTE tag[64];
  CK_BYTE bad[64];
  CK_ULONG len;
  int i;

  buf = (CK_BYTE_PTR)malloc(LEN_16M + 1);
  if (!buf) {
    printf("FAIL: stream buffer did not allocate\n");
    g_failures++;
    return;
  }
  fill_pattern(buf, LEN_16M + 1);

  CHECKC(f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &s) == CKR_OK,
         "hmac: session");
  key = import_key(f, s, CKK_GENERIC_SECRET, keyBytes, sizeof(keyBytes));

  /* 16 MiB + 1 in 17 updates: only the streamed path completes. */
  CHECKC(f->C_SignInit(s, &hmac, key) == CKR_OK, "hmac: sign init");
  CHECKC(feed_all(f, s, f->C_SignUpdate, buf, LEN_16M + 1) == CKR_OK,
         "hmac: 17 updates stream");
  len = sizeof(tag);
  CHECKC(f->C_GetOperationState(s, tag, &len) == CKR_STATE_UNSAVEABLE,
         "hmac: live stream refuses save");
  len = 0;
  CHECKC(f->C_SignFinal(s, NULL_PTR, &len) == CKR_OK && len == 32,
         "hmac: final length query reports 32");
  len = 31;
  CHECKC(f->C_SignFinal(s, tag, &len) == CKR_BUFFER_TOO_SMALL && len == 32,
         "hmac: final short buffer stages");
  len = sizeof(tag);
  CHECKC(f->C_SignFinal(s, tag, &len) == CKR_OK && len == 32 &&
         memcmp(tag, k16M1, 32) == 0, "hmac: streamed tag matches the KAT");

  /* The same stream verifies; a tampered tag does not. */
  CHECKC(f->C_VerifyInit(s, &hmac, key) == CKR_OK, "hmac: verify init");
  CHECKC(feed_all(f, s, f->C_VerifyUpdate, buf, LEN_16M + 1) == CKR_OK,
         "hmac: verify updates stream");
  CHECKC(f->C_VerifyFinal(s, tag, 32) == CKR_OK, "hmac: streamed tag verifies");
  memcpy(bad, tag, 32);
  bad[31]++;
  CHECKC(f->C_VerifyInit(s, &hmac, key) == CKR_OK, "hmac: verify re-init");
  CHECKC(feed_all(f, s, f->C_VerifyUpdate, buf, LEN_16M + 1) == CKR_OK,
         "hmac: verify updates stream again");
  CHECKC(f->C_VerifyFinal(s, bad, 32) == CKR_SIGNATURE_INVALID,
         "hmac: tampered tag rejected");

  /* One-shot 16 MiB matches its KAT and the 16-part stream. */
  len = sizeof(tag);
  CHECKC(f->C_SignInit(s, &hmac, key) == CKR_OK &&
         f->C_Sign(s, buf, LEN_16M, tag, &len) == CKR_OK && len == 32 &&
         memcmp(tag, k16M, 32) == 0, "hmac: one-shot 16 MiB matches its KAT");
  CHECKC(f->C_SignInit(s, &hmac, key) == CKR_OK, "hmac: stream re-init");
  for (i = 0; i < 16; i++) {
    if (f->C_SignUpdate(s, buf + (size_t)i * LEN_1M, LEN_1M) != CKR_OK) {
      break;
    }
  }
  len = sizeof(tag);
  CHECKC(i == 16 && f->C_SignFinal(s, tag, &len) == CKR_OK && len == 32 &&
         memcmp(tag, k16M, 32) == 0, "hmac: 16-part stream matches one-shot");

  /* One-shot 16 MiB + 1 refuses with the data length code and ends
   * the operation. */
  CHECKC(f->C_SignInit(s, &hmac, key) == CKR_OK, "hmac: oversize init");
  CHECKC(f->C_Sign(s, buf, LEN_16M + 1, tag, &len) == CKR_DATA_LEN_RANGE,
         "hmac: one-shot past the bound is DATA_LEN_RANGE");
  len = sizeof(tag);
  CHECKC(f->C_SignFinal(s, tag, &len) == CKR_OPERATION_NOT_INITIALIZED,
         "hmac: refused one-shot terminated the slot");

  /* A single past-bound update refuses the same way. */
  CHECKC(f->C_SignInit(s, &hmac, key) == CKR_OK, "hmac: update init");
  CHECKC(f->C_SignUpdate(s, buf, LEN_16M + 1) == CKR_DATA_LEN_RANGE,
         "hmac: past-bound update is DATA_LEN_RANGE");
  len = sizeof(tag);
  CHECKC(f->C_SignFinal(s, tag, &len) == CKR_OPERATION_NOT_INITIALIZED,
         "hmac: refused update terminated the slot");

  /* GENERAL/16 streams to the truncated tag. */
  {
    /* CK_MAC_GENERAL_PARAMS is a native CK_ULONG: 8 little-endian
     * bytes on this platform. */
    static const CK_BYTE p16[8] = { 16, 0, 0, 0, 0, 0, 0, 0 };
    CK_MECHANISM gen = { CKM_SHA256_HMAC_GENERAL, (CK_VOID_PTR)p16,
                         sizeof(p16) };
    CK_BYTE full[64];
    CK_ULONG fullLen = sizeof(full);
    CHECKC(f->C_SignInit(s, &hmac, key) == CKR_OK &&
           f->C_SignUpdate(s, buf, 100) == CKR_OK &&
           f->C_SignUpdate(s, buf + 100, 900) == CKR_OK &&
           f->C_SignFinal(s, full, &fullLen) == CKR_OK && fullLen == 32,
           "hmac: plain prefix streams");
    len = sizeof(tag);
    CHECKC(f->C_SignInit(s, &gen, key) == CKR_OK &&
           f->C_SignUpdate(s, buf, 100) == CKR_OK &&
           f->C_SignUpdate(s, buf + 100, 900) == CKR_OK &&
           f->C_SignFinal(s, tag, &len) == CKR_OK && len == 16 &&
           memcmp(tag, full, 16) == 0, "hmac: GENERAL/16 is the tag prefix");
  }

  CHECKC(f->C_CloseSession(s) == CKR_OK, "hmac: session closes");
  free(buf);
}

static void hmac_combined_scenario(CK_FUNCTION_LIST_PTR f) {
  static const CK_BYTE keyBytes[20] = {
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
  };
  static const CK_BYTE aesBytes[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
  };
  CK_BYTE iv[16] = { 0 };
  CK_MECHANISM cbc = { CKM_AES_CBC_PAD, iv, sizeof(iv) };
  CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL_PTR, 0 };
  CK_SESSION_HANDLE a = 0, b = 0;
  CK_OBJECT_HANDLE mac = 0, aes = 0;
  CK_BYTE_PTR pt = NULL;
  CK_BYTE_PTR ct = NULL;
  CK_BYTE_PTR back = NULL;
  CK_BYTE tag[64];
  CK_ULONG len, out;
  size_t off, total, ctLen;
  int ok;

  pt = (CK_BYTE_PTR)malloc(LEN_16M + 1);
  ct = (CK_BYTE_PTR)malloc(LEN_16M + 16);
  back = (CK_BYTE_PTR)malloc(LEN_16M + 1);
  if (!pt || !ct || !back) {
    printf("FAIL: combined buffers did not allocate\n");
    g_failures++;
    free(pt);
    free(ct);
    free(back);
    return;
  }
  fill_pattern(pt, LEN_16M + 1);

  CHECKC(f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &a) == CKR_OK &&
         f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &b) == CKR_OK,
         "hmac-combined: sessions");
  mac = import_key(f, a, CKK_GENERIC_SECRET, keyBytes, sizeof(keyBytes));
  aes = import_key(f, a, CKK_AES, aesBytes, sizeof(aesBytes));

  /* Sign+encrypt the 16 MiB + 1 plaintext in combined updates. */
  CHECKC(f->C_EncryptInit(a, &cbc, aes) == CKR_OK &&
         f->C_SignInit(a, &hmac, mac) == CKR_OK,
         "hmac-combined: inits");
  off = 0;
  total = 0;
  ok = 1;
  while (off < LEN_16M + 1) {
    size_t part = LEN_16M + 1 - off > LEN_1M ? LEN_1M : LEN_16M + 1 - off;
    out = (CK_ULONG)(LEN_16M + 16 - total);
    if (f->C_SignEncryptUpdate(a, pt + off, (CK_ULONG)part, ct + total, &out) !=
        CKR_OK) {
      ok = 0;
      break;
    }
    off += part;
    total += out;
  }
  CHECKC(ok && off == LEN_16M + 1, "hmac-combined: 17 updates stream");
  out = (CK_ULONG)(LEN_16M + 16 - total);
  len = sizeof(tag);
  CHECKC(f->C_EncryptFinal(a, ct + total, &out) == CKR_OK &&
         f->C_SignFinal(a, tag, &len) == CKR_OK && len == 32 &&
         memcmp(tag, k16M1, 32) == 0, "hmac-combined: tag matches the KAT");
  total += out;
  ctLen = total;
  CHECKC(ctLen == LEN_16M + 16, "hmac-combined: pad block out");

  /* Decrypt+verify the ciphertext back in combined updates. */
  memset(iv, 0, sizeof(iv));
  CHECKC(f->C_DecryptInit(b, &cbc, aes) == CKR_OK &&
         f->C_VerifyInit(b, &hmac, mac) == CKR_OK,
         "hmac-combined: peer inits");
  off = 0;
  total = 0;
  ok = 1;
  while (off < ctLen) {
    size_t part = ctLen - off > LEN_1M ? LEN_1M : ctLen - off;
    out = (CK_ULONG)(LEN_16M + 1 - total);
    if (f->C_DecryptVerifyUpdate(b, ct + off, (CK_ULONG)part, back + total,
                                 &out) != CKR_OK) {
      ok = 0;
      break;
    }
    off += part;
    total += out;
  }
  CHECKC(ok && off == ctLen, "hmac-combined: decrypt updates stream");
  out = (CK_ULONG)(LEN_16M + 1 - total);
  CHECKC(f->C_DecryptFinal(b, back + total, &out) == CKR_OK,
         "hmac-combined: decrypt final recovers the tail");
  total += out;
  /* The recovered tail reaches the peer through one explicit
   * update (5.17.2/5.17.4), then the final decides. */
  CHECKC(total == LEN_16M + 1 && memcmp(back, pt, total) == 0,
         "hmac-combined: plaintext round-trips");
  CHECKC(f->C_VerifyUpdate(b, back + total - out, out) == CKR_OK,
         "hmac-combined: explicit tail update");
  CHECKC(f->C_VerifyFinal(b, tag, 32) == CKR_OK,
         "hmac-combined: streamed tag verifies");

  CHECKC(f->C_CloseSession(a) == CKR_OK && f->C_CloseSession(b) == CKR_OK,
         "hmac-combined: sessions close");
  free(pt);
  free(ct);
  free(back);
}

int main(int argc, char **argv) {
  void *handle;
  CK_C_GetFunctionList pGetList;
  CK_FUNCTION_LIST_PTR f = NULL_PTR;
  CK_RV rv;
  const char *topo;
  int isProxy;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  topo = getenv("HASKOKI_CONSUMER_TOPOLOGY");
  isProxy = topo && strcmp(topo, "proxy") == 0;
  printf("topology: %s\n", isProxy ? "proxy" : "direct");
  if (isProxy) {
    /* 16 MiB single messages exceed the proxy's message cap, and
     * C_GetOperationState stays unwired behind the shim. */
    printf("invent: proxy skips the HMAC streaming journey\n");
    printf("PASS: consumer_hmac_streaming (proxy skips)\n");
    return 0;
  }
  write_config();
  handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!handle) {
    fprintf(stderr, "dlopen failed: %s\n", dlerror());
    return 2;
  }
  pGetList = (CK_C_GetFunctionList)dlsym(handle, "C_GetFunctionList");
  CHECKC(pGetList != NULL, "dlsym C_GetFunctionList");
  if (pGetList == NULL) {
    return 1;
  }
  rv = pGetList(&f);
  CHECKC(rv == CKR_OK && f != NULL, "C_GetFunctionList ok");
  if (rv != CKR_OK || f == NULL) {
    return 1;
  }
  CHECKC(f->C_Initialize(NULL_PTR) == CKR_OK, "C_Initialize ok");

  hmac_streaming_scenario(f);
  hmac_combined_scenario(f);

  /* Topology-scoped like the journey: the proxied leg self-skips. */
  CHECKC(f->C_Finalize(NULL_PTR) == CKR_OK, "C_Finalize ok");

  dlclose(handle);
  unlink(g_cfg_path);

  if (g_failures == 0) {
    printf("PASS: consumer_hmac_streaming (HMAC multipart streaming)\n");
    return 0;
  }
  printf("FAIL: consumer_hmac_streaming (%d failures)\n", g_failures);
  return 1;
}
