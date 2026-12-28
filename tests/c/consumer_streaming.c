/* tests/c/consumer_streaming.c - streaming multipart proof:
 * digest Init/Update/Final over the legacy 2.40 + 3.x tables:
 *   - small multipart ("hello, world") matches its KAT
 *   - 8 MiB in 64 KiB parts matches its KAT (under the 16 MiB
 *     bound: buffered plans complete this too)
 *   - 1 MiB stream matches its KAT plus a one-shot cross-check on
 *     a second session (kept under the proxy's 4 MiB default
 *     message cap so the cross-check runs in both topologies)
 *   - 20 MiB in 64 KiB parts matches its KAT (over the 16 MiB
 *     per-buffer bound: only the streamed path completes this; the
 *     buffered planner refuses part 257 with CKR_ARGUMENTS_BAD)
 *   - abort: closing a session mid-stream succeeds and a fresh
 *     digest on a new session works (no session-poisoning)
 *   - a length query or a short buffer never answers a later call with
 *     other data (direct topology only)
 *   - C_GetOperationState/C_SetOperationState resume digests, a
 *     cipher and an unstarted MAC mid-stream, and refuse what they
 *     cannot (a live MAC context holds key bytes: unsaveable)
 *     (direct topology only)
 *   - stream ciphers give out each part whole, inside a block too: with
 *     length queries, short buffers, saved state and combined calls
 *     (direct topology only)
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module (or, in proxy topology, the pkcs11-proxy-ng
 * shim) and drives it through the pinned 3.2 headers.
 *
 * Topology: HASKOKI_CONSUMER_TOPOLOGY=proxy selects proxy-mode
 * expectations (no 3.1 table behind the shim). Lines prefixed
 * "crypto:" carry per-table digest assertions; all other check lines
 * carry topology-independent assertions, and the parity script diffs
 * exactly those lines direct-vs-proxied.
 *
 * This TU deliberately includes ONLY the pinned vendor headers; it
 * never consumes provider-generated artifacts (enforced by the
 * driver script's independence guard).
 *
 * Compile with -Ispec/vendor. Part of
 * scripts/test-consumers.sh and scripts/test-proxy-parity.sh.
 * Usage: consumer_streaming <path-to-libhaskoki.so>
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

/* Topology-scoped checks: prefixed so the parity script excludes them
 * (handle-carrying calls legitimately diverge: the backend answers
 * from its direct path while the shim rejects unopened handles first). */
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

#define CHECKM(cond, ...)                                                  \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("invent: FAIL [%s:%d]: ", __FILE__, __LINE__);                \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("invent: ok: ");                                              \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)

/* KATs: SHA-256 over the deterministic pattern byte[i] = (i*31+7)&0xFF
 * (1 MiB / 8 MiB / 20 MiB), plus SHA-256("hello, world") and
 * SHA-256("abc"). */
static const CK_BYTE k1M[32] = {
  0x06, 0xb7, 0xbb, 0xfb, 0x78, 0x24, 0xaa, 0x03, 0x38, 0x20, 0x51, 0x69,
  0x16, 0x30, 0xeb, 0x26, 0xde, 0x85, 0x10, 0x2d, 0x1b, 0x08, 0xa8, 0x1e,
  0x90, 0x7e, 0xc0, 0x74, 0x4c, 0xd8, 0xa2, 0x86
};
static const CK_BYTE kHello[32] = {
  0x09, 0xca, 0x7e, 0x4e, 0xaa, 0x6e, 0x8a, 0xe9, 0xc7, 0xd2, 0x61, 0x16,
  0x71, 0x29, 0x18, 0x48, 0x83, 0x64, 0x4d, 0x07, 0xdf, 0xba, 0x7c, 0xbf,
  0xbc, 0x4c, 0x8a, 0x2e, 0x08, 0x36, 0x0d, 0x5b
};
static const CK_BYTE k8M[32] = {
  0x0f, 0xf4, 0xd6, 0xc0, 0x68, 0xbe, 0x24, 0x63, 0x7e, 0x84, 0xea, 0x9f,
  0x48, 0x1c, 0x3c, 0x29, 0xf7, 0xaf, 0xcd, 0xef, 0x1e, 0x06, 0xe1, 0xf4,
  0x0a, 0x68, 0xe5, 0xde, 0x85, 0xdc, 0xbb, 0x5b
};
static const CK_BYTE k20M[32] = {
  0x3f, 0x09, 0x51, 0x1f, 0x94, 0xe2, 0x98, 0xb2, 0x2e, 0xd7, 0x6f, 0xd0,
  0x36, 0x1c, 0x1c, 0x5b, 0x3a, 0x23, 0x83, 0xaf, 0x38, 0x79, 0x3d, 0x37,
  0x14, 0x65, 0xe5, 0x07, 0x0e, 0xc8, 0xf3, 0x56
};
static const CK_BYTE kAbc[32] = {
  0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde,
  0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
  0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};

#define PART_LEN (64u * 1024u)
#define LEN_1M (1u * 1024u * 1024u)
#define LEN_8M (8u * 1024u * 1024u)
#define LEN_20M (20u * 1024u * 1024u)

static CK_BYTE *g_buf8 = NULL;
static CK_BYTE *g_buf20 = NULL;

static char g_cfg_path[256];

static void write_config(void) {
  static const char body[] = "schema_version = 1\n"
                             "[storage]\n"
                             "kind = \"memory\"\n"
                             "[trace]\n"
                             "enabled = false\n";
  char tmpl[] = "/tmp/haskoki-streaming-XXXXXX";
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

/* The streaming scenario, instantiated once per available table. The
 * table expression has that table's own type, so each table's real
 * entry points are exercised. */
#define STREAM_SCENARIO(tag, T)                                            \
  do {                                                                     \
    CK_SESSION_HANDLE sess = 0;                                            \
    CK_SESSION_HANDLE sess2 = 0;                                           \
    CK_MECHANISM mech;                                                     \
    CK_BYTE out[64];                                                       \
    CK_BYTE cross[64];                                                     \
    CK_ULONG outLen;                                                       \
    CK_ULONG crossLen;                                                     \
    CK_RV prv;                                                             \
    size_t off;                                                            \
    mech.mechanism = CKM_SHA256;                                           \
    mech.pParameter = NULL_PTR;                                            \
    mech.ulParameterLen = 0;                                               \
    prv = (T)->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION,       \
                             NULL_PTR, NULL_PTR, &sess);                   \
    if (prv == CKR_SLOT_ID_INVALID) {                                      \
      CK_SLOT_ID psl[8];                                                   \
      CK_ULONG pn = 8;                                                     \
      if ((T)->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {           \
        prv = (T)->C_OpenSession(psl[0],                                   \
                                 CKF_SERIAL_SESSION | CKF_RW_SESSION,      \
                                 NULL_PTR, NULL_PTR, &sess);               \
      }                                                                    \
    }                                                                      \
    CHECKC(prv == CKR_OK && sess != 0, "%s: session opens", tag);           \
    /* small multipart == KAT */                                           \
    prv = (T)->C_DigestInit(sess, &mech);                                  \
    CHECKC(prv == CKR_OK, "%s: small DigestInit ok", tag);                 \
    prv = (T)->C_DigestUpdate(sess, (CK_BYTE_PTR) "hello, ", 7);           \
    CHECKC(prv == CKR_OK, "%s: small update 1 ok", tag);                   \
    prv = (T)->C_DigestUpdate(sess, (CK_BYTE_PTR) "world", 5);             \
    CHECKC(prv == CKR_OK, "%s: small update 2 ok", tag);                   \
    outLen = sizeof(out);                                                  \
    prv = (T)->C_DigestFinal(sess, out, &outLen);                          \
    CHECKC(prv == CKR_OK && outLen == 32 && memcmp(out, kHello, 32) == 0,   \
           "%s: small multipart matches KAT", tag);                        \
    /* 8 MiB stream + KAT */                                                \
    prv = (T)->C_DigestInit(sess, &mech);                                  \
    CHECKC(prv == CKR_OK, "%s: 8M DigestInit ok", tag);                    \
    for (off = 0; off < LEN_8M; off += PART_LEN) {                         \
      prv = (T)->C_DigestUpdate(sess, g_buf8 + off, PART_LEN);              \
      if (prv != CKR_OK) {                                                 \
        break;                                                             \
      }                                                                    \
    }                                                                      \
    CHECKC(prv == CKR_OK && off == LEN_8M, "%s: 8M streams in parts", tag); \
    outLen = sizeof(out);                                                  \
    prv = (T)->C_DigestFinal(sess, out, &outLen);                          \
    CHECKC(prv == CKR_OK && outLen == 32 && memcmp(out, k8M, 32) == 0,      \
           "%s: 8M stream matches KAT", tag);                              \
    prv = (T)->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION,       \
                             NULL_PTR, NULL_PTR, &sess2);                  \
    if (prv == CKR_SLOT_ID_INVALID) {                                      \
      CK_SLOT_ID psl[8];                                                   \
      CK_ULONG pn = 8;                                                     \
      if ((T)->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {           \
        prv = (T)->C_OpenSession(psl[0],                                   \
                                 CKF_SERIAL_SESSION | CKF_RW_SESSION,      \
                                 NULL_PTR, NULL_PTR, &sess2);              \
      }                                                                    \
    }                                                                      \
    /* 1 MiB stream + KAT + one-shot cross-check (under the proxy cap) */  \
    prv = (T)->C_DigestInit(sess, &mech);                                  \
    CHECKC(prv == CKR_OK, "%s: 1M DigestInit ok", tag);                    \
    for (off = 0; off < LEN_1M; off += PART_LEN) {                         \
      prv = (T)->C_DigestUpdate(sess, g_buf8 + off, PART_LEN);              \
      if (prv != CKR_OK) {                                                 \
        break;                                                             \
      }                                                                    \
    }                                                                      \
    CHECKC(prv == CKR_OK && off == LEN_1M, "%s: 1M streams in parts", tag); \
    outLen = sizeof(out);                                                  \
    prv = (T)->C_DigestFinal(sess, out, &outLen);                          \
    CHECKC(prv == CKR_OK && outLen == 32 && memcmp(out, k1M, 32) == 0,      \
           "%s: 1M stream matches KAT", tag);                              \
    CHECKC(prv == CKR_OK && sess2 != 0, "%s: cross session opens", tag);   \
    prv = (T)->C_DigestInit(sess2, &mech);                                 \
    CHECKC(prv == CKR_OK, "%s: cross DigestInit ok", tag);                 \
    crossLen = sizeof(cross);                                              \
    prv = (T)->C_Digest(sess2, g_buf8, LEN_1M, cross, &crossLen);           \
    CHECKC(prv == CKR_OK && crossLen == 32 &&                              \
               memcmp(cross, out, 32) == 0,                                \
           "%s: 1M one-shot cross-checks the stream", tag);                \
    prv = (T)->C_CloseSession(sess2);                                      \
    CHECKC(prv == CKR_OK, "%s: cross session closes", tag);                \
    sess2 = 0;                                                             \
    /* 20 MiB stream: over the 16 MiB bound, KAT-checked */                \
    prv = (T)->C_DigestInit(sess, &mech);                                  \
    CHECKC(prv == CKR_OK, "%s: 20M DigestInit ok", tag);                   \
    for (off = 0; off < LEN_20M; off += PART_LEN) {                        \
      prv = (T)->C_DigestUpdate(sess, g_buf20 + off, PART_LEN);             \
      if (prv != CKR_OK) {                                                 \
        break;                                                             \
      }                                                                    \
    }                                                                      \
    CHECKC(prv == CKR_OK && off == LEN_20M,                                \
           "%s: 20M streams past the bound", tag);                         \
    outLen = sizeof(out);                                                  \
    prv = (T)->C_DigestFinal(sess, out, &outLen);                          \
    CHECKC(prv == CKR_OK && outLen == 32 && memcmp(out, k20M, 32) == 0,     \
           "%s: 20M stream matches KAT", tag);                             \
    /* abort: close mid-stream, then a fresh digest works */               \
    prv = (T)->C_DigestInit(sess, &mech);                                  \
    CHECKC(prv == CKR_OK, "%s: abort DigestInit ok", tag);                 \
    prv = (T)->C_DigestUpdate(sess, (CK_BYTE_PTR) "abc", 3);               \
    CHECKC(prv == CKR_OK, "%s: abort update ok", tag);                     \
    prv = (T)->C_CloseSession(sess);                                       \
    CHECKC(prv == CKR_OK, "%s: close mid-stream ok", tag);                 \
    sess = 0;                                                              \
    prv = (T)->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION,       \
                             NULL_PTR, NULL_PTR, &sess);                   \
    if (prv == CKR_SLOT_ID_INVALID) {                                      \
      CK_SLOT_ID psl[8];                                                   \
      CK_ULONG pn = 8;                                                     \
      if ((T)->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {           \
        prv = (T)->C_OpenSession(psl[0],                                   \
                                 CKF_SERIAL_SESSION | CKF_RW_SESSION,      \
                                 NULL_PTR, NULL_PTR, &sess);               \
      }                                                                    \
    }                                                                      \
    CHECKC(prv == CKR_OK && sess != 0, "%s: post-abort session opens",     \
           tag);                                                           \
    prv = (T)->C_DigestInit(sess, &mech);                                  \
    CHECKC(prv == CKR_OK, "%s: post-abort DigestInit ok", tag);            \
    outLen = sizeof(out);                                                  \
    prv = (T)->C_Digest(sess, (CK_BYTE_PTR) "abc", 3, out, &outLen);       \
    CHECKC(prv == CKR_OK && outLen == 32 && memcmp(out, kAbc, 32) == 0,     \
           "%s: post-abort one-shot keeps FIPS bytes", tag);               \
    prv = (T)->C_CloseSession(sess);                                       \
    CHECKC(prv == CKR_OK, "%s: post-abort session closes", tag);           \
    sess = 0;                                                              \
  } while (0)

/* ---- saving and restoring a running operation ---------------------- */

static CK_BBOOL has_bytes(const CK_BYTE *hay, size_t n, const CK_BYTE *needle,
                          size_t m) {
  size_t i;
  for (i = 0; i + m <= n; i++) {
    if (memcmp(hay + i, needle, m) == 0) {
      return CK_TRUE;
    }
  }
  return CK_FALSE;
}

static CK_OBJECT_HANDLE secret_key(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE s,
                                   CK_KEY_TYPE kt, const CK_BYTE *value) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_BBOOL yes = CK_TRUE;
  CK_ATTRIBUTE tmpl[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_VALUE, (CK_VOID_PTR)value, 16 },
    { CKA_ENCRYPT, &yes, sizeof(yes) },
    { CKA_SIGN, &yes, sizeof(yes) }
  };
  CK_OBJECT_HANDLE h = 0;
  CHECKC(f->C_CreateObject(s, tmpl, 5, &h) == CKR_OK, "state: key created");
  return h;
}

/* A length query or a short buffer answers its own input only: the next
 * call with other data must compute over that data. */
static void other_input_scenario(CK_FUNCTION_LIST_PTR f) {
  static const char *names[] = { "digest", "sign", "encrypt" };
  CK_BYTE iv[16] = { 0 }, key[16] = { 7 };
  CK_MECHANISM mechs[] = { { CKM_SHA256, NULL_PTR, 0 },
                           { CKM_SHA256_HMAC, NULL_PTR, 0 },
                           { CKM_AES_CBC_PAD, iv, sizeof(iv) } };
  CK_SESSION_HANDLE s = 0;
  CK_OBJECT_HANDLE keys[3] = { 0, 0, 0 };
  int op, round;

  CHECKC(f->C_OpenSession(0, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &s) ==
         CKR_OK, "other input: session");
  keys[1] = secret_key(f, s, CKK_GENERIC_SECRET, key);
  keys[2] = secret_key(f, s, CKK_AES, key);
#define INIT() (op == 0 ? f->C_DigestInit(s, &mechs[0])                      \
                : op == 1 ? f->C_SignInit(s, &mechs[1], keys[1])             \
                          : f->C_EncryptInit(s, &mechs[2], keys[2]))
#define CALL(in, n, out, len) (op == 0 ? f->C_Digest(s, in, n, out, len)     \
                               : op == 1 ? f->C_Sign(s, in, n, out, len)     \
                                         : f->C_Encrypt(s, in, n, out, len))
  for (op = 0; op < 3; op++) {
    CK_BYTE want[64], got[64];
    CK_ULONG wantLen = sizeof(want), len;
    CHECKC(INIT() == CKR_OK && CALL(g_buf8, 40, want, &wantLen) == CKR_OK,
           "other input: %s direct", names[op]);
    for (round = 0; round < 2; round++) {
      CHECKC(INIT() == CKR_OK, "other input: %s init", names[op]);
      if (round == 0) {
        len = 0;
        CHECKC(CALL(NULL_PTR, 0, NULL_PTR, &len) == CKR_OK && len > 0,
               "other input: %s length query without data", names[op]);
      } else {
        len = 1;
        CHECKC(CALL(g_buf8 + 1, 40, got, &len) == CKR_BUFFER_TOO_SMALL,
               "other input: %s short buffer", names[op]);
      }
      /* A staged answer to a recorded input cannot be saved faithfully. */
      {
        CK_ULONG need = 0;
        CHECKC(f->C_GetOperationState(s, NULL_PTR, &need) ==
                 CKR_STATE_UNSAVEABLE,
               "other input: %s staged call unsaveable", names[op]);
      }
      len = sizeof(got);
      CHECKC(CALL(g_buf8, 40, got, &len) == CKR_OK && len == wantLen &&
             memcmp(got, want, len) == 0,
             "other input: %s result is for the data of this call", names[op]);
    }
  }
#undef INIT
#undef CALL
  CHECKC(f->C_CloseSession(s) == CKR_OK, "other input: session closes");
}

/* Digest of head||tail, saving after head and finishing in `into`. */
static void digest_saved(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE from,
                         CK_SESSION_HANDLE into, CK_MECHANISM_TYPE type,
                         const char *name) {
  CK_MECHANISM m = { type, NULL_PTR, 0 };
  CK_BYTE state[2048], whole[64], resumed[64];
  CK_ULONG need = 0, len, wholeLen = sizeof(whole), outLen = sizeof(resumed);
  CK_RV rv;

  CHECKC(f->C_DigestInit(from, &m) == CKR_OK &&
         f->C_DigestUpdate(from, g_buf8, 100) == CKR_OK &&
         f->C_DigestUpdate(from, g_buf8 + 100, 900) == CKR_OK &&
         f->C_DigestFinal(from, whole, &wholeLen) == CKR_OK,
         "state: %s uninterrupted run", name);
  CHECKC(f->C_DigestInit(from, &m) == CKR_OK &&
         f->C_DigestUpdate(from, g_buf8, 100) == CKR_OK,
         "state: %s first part", name);
  CHECKC(f->C_GetOperationState(from, NULL_PTR, &need) == CKR_OK && need > 0 &&
         need <= sizeof(state), "state: %s length query", name);
  len = need - 1;
  rv = f->C_GetOperationState(from, state, &len);
  CHECKC(rv == CKR_BUFFER_TOO_SMALL && len == need,
         "state: %s short buffer", name);
  len = sizeof(state);
  CHECKC(f->C_GetOperationState(from, state, &len) == CKR_OK && len == need,
         "state: %s saved", name);
  if (into == from) {
    /* Disturb the running operation; the restore must replace it. */
    CHECKC(f->C_DigestUpdate(from, g_buf8, 7) == CKR_OK, "state: %s disturbed",
           name);
  }
  CHECKC(f->C_SetOperationState(into, state, len, 0, 0) == CKR_OK,
         "state: %s restored", name);
  CHECKC(f->C_Digest(into, g_buf8, 1, resumed, &outLen) ==
         CKR_OPERATION_ACTIVE, "state: %s restored as multipart", name);
  CHECKC(f->C_SetOperationState(into, state, len, 0, 0) == CKR_OK,
         "state: %s restored again", name);
  outLen = sizeof(resumed);
  CHECKC(f->C_DigestUpdate(into, g_buf8 + 100, 900) == CKR_OK &&
         f->C_DigestFinal(into, resumed, &outLen) == CKR_OK &&
         outLen == wholeLen && memcmp(whole, resumed, wholeLen) == 0,
         "state: %s resumed digest matches", name);
  if (into != from) {
    CK_BYTE scratch[64];
    CK_ULONG scratchLen = sizeof(scratch);
    CHECKC(f->C_DigestFinal(from, scratch, &scratchLen) == CKR_OK,
           "state: %s source keeps its operation", name);
  }
}

static void operation_state_scenario(CK_FUNCTION_LIST_PTR f) {
  static const CK_BYTE aesValue[17] = "0123456789abcdef";
  static const CK_BYTE otherValue[17] = "fedcba9876543210";
  CK_SESSION_HANDLE a = 0, b = 0;
  CK_SLOT_ID slots[8];
  CK_ULONG nslots = 8;
  CK_OBJECT_HANDLE aes, other, mac;
  CK_BYTE iv[16] = { 0 };
  CK_MECHANISM cbc = { CKM_AES_CBC_PAD, iv, sizeof(iv) };
  CK_MECHANISM sha = { CKM_SHA256, NULL_PTR, 0 };
  CK_MECHANISM md5 = { CKM_MD5, NULL_PTR, 0 };
  CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL_PTR, 0 };
  CK_BYTE state[2048], bad[2048], whole[96], split[96];
  CK_ULONG len, wholeLen, part, last, stateLen;
  int i;

  CHECKC(f->C_GetSlotList(0, slots, &nslots) == CKR_OK && nslots >= 1,
         "state: slot");
  CHECKC(f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                          NULL_PTR, NULL_PTR, &a) == CKR_OK &&
         f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                          NULL_PTR, NULL_PTR, &b) == CKR_OK,
         "state: sessions");
  len = sizeof(state);
  CHECKC(f->C_GetOperationState(a, state, &len) ==
         CKR_OPERATION_NOT_INITIALIZED, "state: nothing to save");
  CHECKC(f->C_GetOperationState(a, state, NULL_PTR) == CKR_ARGUMENTS_BAD &&
         f->C_SetOperationState(a, NULL_PTR, 1, 0, 0) == CKR_ARGUMENTS_BAD,
         "state: NULL arguments");
  CHECKC(f->C_GetOperationState(0xFFFFFFFFUL, state, &len) ==
         CKR_SESSION_HANDLE_INVALID, "state: unknown session");

  digest_saved(f, a, a, CKM_SHA256, "SHA-256 same session");
  digest_saved(f, a, b, CKM_SHA256, "SHA-256 other session");
  digest_saved(f, a, b, CKM_SHA512, "SHA-512 other session");
  digest_saved(f, a, b, CKM_SHA3_256, "SHA3-256 other session");

  CHECKC(f->C_DigestInit(a, &md5) == CKR_OK, "state: MD5 init");
  len = sizeof(state);
  CHECKC(f->C_GetOperationState(a, state, &len) == CKR_STATE_UNSAVEABLE,
         "state: MD5 context cannot be saved");
  CHECKC(f->C_DigestInit(a, NULL_PTR) == CKR_OK, "state: MD5 ended");

  aes = secret_key(f, a, CKK_AES, aesValue);
  other = secret_key(f, a, CKK_AES, otherValue);
  mac = secret_key(f, a, CKK_GENERIC_SECRET, aesValue);

  /* A digest that absorbed a key value would carry it in its state. */
  CHECKC(f->C_DigestInit(a, &sha) == CKR_OK && f->C_DigestKey(a, mac) == CKR_OK,
         "state: digest a key");
  len = sizeof(state);
  CHECKC(f->C_GetOperationState(a, state, &len) == CKR_STATE_UNSAVEABLE,
         "state: key-fed digest cannot be saved");
  CHECKC(f->C_DigestInit(a, NULL_PTR) == CKR_OK, "state: key digest ended");

  /* Keyed cipher, saved mid-stream. */
  wholeLen = sizeof(whole);
  CHECKC(f->C_EncryptInit(a, &cbc, aes) == CKR_OK &&
         f->C_Encrypt(a, g_buf8, 40, whole, &wholeLen) == CKR_OK,
         "state: cipher uninterrupted");
  part = sizeof(split);
  CHECKC(f->C_EncryptInit(a, &cbc, aes) == CKR_OK &&
         f->C_EncryptUpdate(a, g_buf8, 20, split, &part) == CKR_OK,
         "state: cipher first part");
  stateLen = sizeof(state);
  CHECKC(f->C_GetOperationState(a, state, &stateLen) == CKR_OK,
         "state: cipher saved");
  CHECKC(!has_bytes(state, stateLen, aesValue, 16),
         "state: no key bytes in the saved state");
  CHECKC(f->C_SetOperationState(b, state, stateLen, 0, 0) == CKR_KEY_NEEDED,
         "state: key needed");
  CHECKC(f->C_SetOperationState(b, state, stateLen, aes, mac) ==
         CKR_KEY_NOT_NEEDED, "state: extra key");
  CHECKC(f->C_SetOperationState(b, state, stateLen, other, 0) ==
         CKR_KEY_CHANGED, "state: other key");
  CHECKC(f->C_SetOperationState(b, state, stateLen, 0xFFFFFFFFUL, 0) ==
         CKR_KEY_CHANGED, "state: unknown key handle");
  /* Damaged blobs change nothing: b's own digest survives each. */
  CHECKC(f->C_DigestInit(b, &sha) == CKR_OK, "state: target busy");
  CHECKC(f->C_SetOperationState(b, state, stateLen - 1, aes, 0) ==
         CKR_SAVED_STATE_INVALID &&
         f->C_SetOperationState(b, state, 0, aes, 0) ==
         CKR_SAVED_STATE_INVALID, "state: truncated");
  for (i = 0; i < 3; i++) {
    CK_ULONG at = i == 0 ? 0 : i == 1 ? stateLen / 2 : stateLen - 1;
    memcpy(bad, state, stateLen);
    bad[at] ^= 0x40;
    CHECKC(f->C_SetOperationState(b, bad, stateLen, aes, 0) ==
           CKR_SAVED_STATE_INVALID, "state: flipped byte %d", i);
  }
  CHECKC(f->C_DigestInit(b, &sha) == CKR_OPERATION_ACTIVE,
         "state: failed restores left the target alone");
  CHECKC(f->C_SetOperationState(b, state, stateLen, aes, 0) == CKR_OK,
         "state: cipher restored elsewhere");
  CHECKC(f->C_DigestInit(b, &sha) == CKR_OK,
         "state: restore replaced the target's operation");
  CHECKC(f->C_DigestInit(b, NULL_PTR) == CKR_OK, "state: digest ended");
  len = sizeof(split) - part;
  CHECKC(f->C_EncryptUpdate(b, g_buf8 + 20, 20, split + part, &len) == CKR_OK,
         "state: cipher continues");
  last = sizeof(split) - part - len;
  CHECKC(f->C_EncryptFinal(b, split + part + len, &last) == CKR_OK &&
         part + len + last == wholeLen &&
         memcmp(whole, split, wholeLen) == 0,
         "state: resumed ciphertext matches");

  /* Aligned parts come out at once, and the pad follows at the end. */
  CHECKC(f->C_EncryptInit(a, NULL_PTR, 0) == CKR_OK, "cbc-pad: a idle");
  wholeLen = sizeof(whole);
  CHECKC(f->C_EncryptInit(a, &cbc, aes) == CKR_OK &&
         f->C_Encrypt(a, g_buf8, 32, whole, &wholeLen) == CKR_OK &&
         wholeLen == 48, "cbc-pad: aligned one-shot");
  part = sizeof(split);
  CHECKC(f->C_EncryptInit(a, &cbc, aes) == CKR_OK &&
         f->C_EncryptUpdate(a, g_buf8, 16, split, &part) == CKR_OK &&
         part == 16, "cbc-pad: first block out at once");
  len = sizeof(split) - part;
  CHECKC(f->C_EncryptUpdate(a, g_buf8 + 16, 16, split + part, &len) ==
         CKR_OK && len == 16, "cbc-pad: second block out at once");
  last = sizeof(split) - part - len;
  CHECKC(f->C_EncryptFinal(a, split + part + len, &last) == CKR_OK &&
         last == 16 && memcmp(whole, split, 48) == 0,
         "cbc-pad: final is the pad block of the same chain");

  /* An unstarted MAC saves and restores with its authentication
   * key; once updates stream, the live context holds key bytes and
   * refuses. */
  wholeLen = sizeof(whole);
  CHECKC(f->C_SignInit(a, &hmac, mac) == CKR_OK &&
         f->C_Sign(a, g_buf8, 40, whole, &wholeLen) == CKR_OK,
         "state: MAC uninterrupted");
  CHECKC(f->C_SignInit(a, &hmac, mac) == CKR_OK, "state: MAC re-init");
  CHECKC(f->C_EncryptInit(a, NULL_PTR, 0) == CKR_OK, "state: cipher ended");
  stateLen = sizeof(state);
  CHECKC(f->C_GetOperationState(a, state, &stateLen) == CKR_OK,
         "state: unstarted MAC saved");
  CHECKC(f->C_SetOperationState(b, state, stateLen, mac, 0) == CKR_KEY_NEEDED &&
         f->C_SetOperationState(b, state, stateLen, 0, mac) == CKR_OK,
         "state: MAC restored with the authentication key");
  len = sizeof(split);
  CHECKC(f->C_SignUpdate(b, g_buf8, 20) == CKR_OK &&
         f->C_SignUpdate(b, g_buf8 + 20, 20) == CKR_OK &&
         f->C_SignFinal(b, split, &len) == CKR_OK && len == wholeLen &&
         memcmp(whole, split, wholeLen) == 0, "state: resumed MAC matches");
  /* The unstarted operation on a starts streaming now: its live
   * context refuses to save, while the session keeps working. */
  CHECKC(f->C_SignUpdate(a, g_buf8, 20) == CKR_OK,
         "state: MAC first part streams");
  stateLen = sizeof(state);
  CHECKC(f->C_GetOperationState(a, state, &stateLen) == CKR_STATE_UNSAVEABLE,
         "state: live MAC refuses save");

  /* Digest state takes no keys, and one operation is all it holds. */
  CHECKC(f->C_DigestInit(b, &sha) == CKR_OK, "state: digest for key checks");
  stateLen = sizeof(state);
  CHECKC(f->C_GetOperationState(b, state, &stateLen) == CKR_OK &&
         f->C_SetOperationState(b, state, stateLen, aes, 0) ==
         CKR_KEY_NOT_NEEDED &&
         f->C_SetOperationState(b, state, stateLen, 0, mac) ==
         CKR_KEY_NOT_NEEDED, "state: digest takes no key");
  CHECKC(f->C_SignInit(b, &hmac, mac) == CKR_OK, "state: second operation");
  stateLen = sizeof(state);
  CHECKC(f->C_GetOperationState(b, state, &stateLen) == CKR_STATE_UNSAVEABLE,
         "state: two operations are not saved");

  CHECKC(f->C_CloseSession(a) == CKR_OK && f->C_CloseSession(b) == CKR_OK,
         "state: sessions close");
}

/* Stream ciphers in parts that never end at a block: each update answers
 * as many bytes as it got and the final none. */
static void stream_cipher_scenario(CK_FUNCTION_LIST_PTR f) {
  static const CK_BYTE value[17] = "0123456789abcdef";
  static const CK_ULONG parts[] = { 0, 1, 4093, 14, 1, 65537, 3 };
  const CK_ULONG total = 2 * LEN_1M + 5;
  CK_AES_CTR_PARAMS ctr = { 32, { 0 } };
  CK_BYTE iv[16] = { 9 }, state[1024], small[8], dgWhole[32], dgParts[32];
  struct { const char *name; CK_MECHANISM m; } modes[] = {
    { "CTR", { CKM_AES_CTR, &ctr, sizeof(ctr) } },
    { "OFB", { CKM_AES_OFB, iv, sizeof(iv) } },
    { "CFB128", { CKM_AES_CFB128, iv, sizeof(iv) } },
    { "CFB8", { CKM_AES_CFB8, iv, sizeof(iv) } },
  };
  CK_MECHANISM sha = { CKM_SHA256, NULL_PTR, 0 };
  CK_SESSION_HANDLE a = 0, b = 0;
  CK_BYTE_PTR whole = (CK_BYTE_PTR)malloc(total);
  CK_BYTE_PTR split = (CK_BYTE_PTR)malloc(total);
  CK_OBJECT_HANDLE key;
  size_t i;

  CHECKC(whole && split, "stream: buffers");
  if (!whole || !split) return;
  ctr.cb[0] = 0xa5;
  CHECKC(f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &a) == CKR_OK &&
         f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &b) == CKR_OK, "stream: sessions");
  key = secret_key(f, a, CKK_AES, value);
  for (i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
    const char *name = modes[i].name;
    CK_SESSION_HANDLE s = a;
    CK_ULONG n, at = 0, k = 0, stateLen, same = 1;
    CK_RV rv;

    n = total;
    CHECKC(f->C_EncryptInit(a, &modes[i].m, key) == CKR_OK &&
           f->C_Encrypt(a, g_buf8, total, whole, &n) == CKR_OK && n == total,
           "stream: %s in one part", name);

    rv = f->C_EncryptInit(a, &modes[i].m, key);
    while (rv == CKR_OK && at < total) {
      CK_ULONG len = parts[k++ % (sizeof(parts) / sizeof(parts[0]))];
      if (len > total - at) len = total - at;
      n = len; /* exactly the room a stream cipher needs */
      rv = f->C_EncryptUpdate(s, g_buf8 + at, len, split + at, &n);
      same = same && n == len;
      at += len;
    }
    n = 0;
    CHECKC(rv == CKR_OK && same && f->C_EncryptFinal(s, small, &n) == CKR_OK &&
           n == 0 && memcmp(whole, split, total) == 0,
           "stream: %s in parts", name);

    /* 5 bytes, then a query and a short buffer, which use nothing up,
     * then the rest in the other session. */
    memset(split, 0, 64);
    n = 5;
    CHECKC(f->C_EncryptInit(a, &modes[i].m, key) == CKR_OK &&
           f->C_EncryptUpdate(a, g_buf8, 5, split, &n) == CKR_OK && n == 5,
           "stream: %s stops inside a block", name);
    CHECKC(f->C_EncryptUpdate(a, g_buf8 + 5, 20, NULL_PTR, &n) == CKR_OK &&
           n == 20, "stream: %s length query", name);
    n = 19;
    CHECKC(f->C_EncryptUpdate(a, g_buf8 + 5, 20, split + 5, &n) ==
           CKR_BUFFER_TOO_SMALL && n == 20, "stream: %s short buffer", name);
    stateLen = sizeof(state);
    CHECKC(f->C_GetOperationState(a, state, &stateLen) == CKR_OK &&
           f->C_SetOperationState(b, state, stateLen, key, 0) == CKR_OK,
           "stream: %s state inside a block", name);
    n = 20;
    CHECKC(f->C_EncryptUpdate(b, g_buf8 + 5, 20, split + 5, &n) == CKR_OK &&
           n == 20 && memcmp(whole, split, 25) == 0,
           "stream: %s goes on elsewhere", name);
    n = 1;
    CHECKC(f->C_EncryptUpdate(a, g_buf8 + 5, 1, split, &n) == CKR_OK &&
           n == 1 && split[0] == whole[5], "stream: %s goes on here", name);
    n = 0;
    CHECKC(f->C_EncryptFinal(a, small, &n) == CKR_OK && n == 0 &&
           f->C_EncryptFinal(b, NULL_PTR, &n) == CKR_OK && n == 0 &&
           f->C_EncryptFinal(b, small, &n) == CKR_OK && n == 0,
           "stream: %s finals give nothing", name);

    /* Combined calls, both directions. */
    rv = f->C_EncryptInit(a, &modes[i].m, key);
    if (rv == CKR_OK) rv = f->C_DigestInit(a, &sha);
    for (at = 0; rv == CKR_OK && at < 1000; at += n) {
      n = 1000 - at < 77 ? 1000 - at : 77;
      rv = f->C_DigestEncryptUpdate(a, g_buf8 + at, n, split + at, &n);
    }
    n = sizeof(dgWhole);
    CHECKC(rv == CKR_OK && at == 1000 && memcmp(whole, split, 1000) == 0 &&
           f->C_DigestFinal(a, dgWhole, &n) == CKR_OK &&
           (n = 0, f->C_EncryptFinal(a, small, &n) == CKR_OK) && n == 0,
           "stream: %s digest-encrypt", name);
    rv = f->C_DecryptInit(a, &modes[i].m, key);
    if (rv == CKR_OK) rv = f->C_DigestInit(a, &sha);
    for (at = 0; rv == CKR_OK && at < 1000; at += n) {
      n = 1000 - at < 33 ? 1000 - at : 33;
      rv = f->C_DecryptDigestUpdate(a, whole + at, n, split + at, &n);
    }
    n = 0;
    CHECKC(rv == CKR_OK && at == 1000 && memcmp(g_buf8, split, 1000) == 0 &&
           f->C_DecryptFinal(a, small, &n) == CKR_OK && n == 0,
           "stream: %s decrypt-digest", name);
    n = sizeof(dgParts);
    CHECKC(f->C_DigestFinal(a, dgParts, &n) == CKR_OK &&
           memcmp(dgParts, dgWhole, 32) == 0,
           "stream: %s decrypt-digest saw every byte", name);
  }
  CHECKC(f->C_CloseSession(a) == CKR_OK && f->C_CloseSession(b) == CKR_OK,
         "stream: sessions close");
  free(whole);
  free(split);
}

/* One AES-CBC-PAD encryption saved part way, in a fresh session. */
static CK_ULONG keyed_state(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE *s,
                            CK_OBJECT_HANDLE *key, const CK_BYTE *value,
                            CK_BYTE *state, CK_ULONG cap) {
  CK_BYTE iv[16] = { 0 };
  CK_BYTE part[32];
  CK_ULONG partLen = sizeof(part), len = cap;
  CK_MECHANISM cbc = { CKM_AES_CBC_PAD, iv, sizeof(iv) };
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_AES;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  CK_ATTRIBUTE tmpl[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_VALUE, (CK_VOID_PTR)value, 16 },
    { CKA_ENCRYPT, &yes, sizeof(yes) },
    { CKA_SENSITIVE, &yes, sizeof(yes) },
    { CKA_EXTRACTABLE, &no, sizeof(no) }
  };
  CHECKC(f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, s) == CKR_OK &&
         f->C_CreateObject(*s, tmpl, 6, key) == CKR_OK &&
         f->C_EncryptInit(*s, &cbc, *key) == CKR_OK &&
         f->C_EncryptUpdate(*s, g_buf8, 17, part, &partLen) == CKR_OK &&
         f->C_GetOperationState(*s, state, &len) == CKR_OK,
         "state: sensitive key saved");
  return len;
}

/* The state says which key it needs without letting anyone test a guess
 * for that key, so it holds no value that another instance reproduces. */
static void operation_state_instances(CK_FUNCTION_LIST_PTR f) {
  static const CK_BYTE value[17] = "0123456789abcdef";
  CK_BYTE first[512], again[512], second[512], digest[512], fnv[8];
  CK_ULONG firstLen, againLen = sizeof(again), secondLen;
  CK_ULONG digestLen = sizeof(digest);
  CK_SESSION_HANDLE s = 0;
  CK_OBJECT_HANDLE key = 0;
  CK_MECHANISM sha = { CKM_SHA256, NULL_PTR, 0 };
  unsigned long long h = 14695981039346656037ULL;
  int i;

  for (i = 0; i < 16; i++) {
    h = (h ^ value[i]) * 1099511628211ULL;
  }
  for (i = 0; i < 8; i++) {
    fnv[i] = (CK_BYTE)(h >> (56 - 8 * i));
  }
  firstLen = keyed_state(f, &s, &key, value, first, sizeof(first));
  CHECKC(!has_bytes(first, firstLen, fnv, 8),
         "state: no unkeyed hash of the key");
  CHECKC(f->C_GetOperationState(s, again, &againLen) == CKR_OK &&
         againLen == firstLen && memcmp(first, again, firstLen) == 0,
         "state: stable within one instance");
  CHECKC(f->C_CloseSession(s) == CKR_OK, "state: session closed");
  CHECKC(f->C_OpenSession(0, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &s) ==
         CKR_OK && f->C_DigestInit(s, &sha) == CKR_OK &&
         f->C_DigestUpdate(s, g_buf8, 100) == CKR_OK &&
         f->C_GetOperationState(s, digest, &digestLen) == CKR_OK,
         "state: digest saved");

  CHECKC(f->C_Finalize(NULL_PTR) == CKR_OK &&
         f->C_Initialize(NULL_PTR) == CKR_OK, "state: new instance");
  secondLen = keyed_state(f, &s, &key, value, second, sizeof(second));
  CHECKC(secondLen == firstLen && memcmp(first, second, firstLen) != 0,
         "state: another instance marks the same key differently");
  CHECKC(f->C_SetOperationState(s, first, firstLen, key, 0) ==
         CKR_KEY_CHANGED, "state: keyed state stays with its instance");
  CHECKC(f->C_SetOperationState(s, second, secondLen, key, 0) == CKR_OK,
         "state: own state restores with the key");
  CHECKC(f->C_SetOperationState(s, digest, digestLen, 0, 0) == CKR_OK,
         "state: digest restores in another instance");
  CHECKC(f->C_CloseSession(s) == CKR_OK, "state: closed");
}

int main(int argc, char **argv) {
  void *handle;
  CK_C_GetFunctionList pGetList;
  CK_C_GetInterfaceList pGetInterfaceList;
  CK_C_GetInterface pGetInterface;
  CK_FUNCTION_LIST_PTR legacy = NULL_PTR;
  CK_INTERFACE_PTR p32 = NULL_PTR, p31 = NULL_PTR, p30 = NULL_PTR;
  CK_FUNCTION_LIST_3_2_PTR tbl32 = NULL_PTR;
  CK_FUNCTION_LIST_3_0_PTR tbl31 = NULL_PTR, tbl30 = NULL_PTR;
  CK_VERSION v;
  CK_RV rv;
  CK_SESSION_HANDLE sess = 0;
  const char *topo;
  int isProxy;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  topo = getenv("HASKOKI_CONSUMER_TOPOLOGY");
  isProxy = topo && strcmp(topo, "proxy") == 0;
  printf("topology: %s\n", isProxy ? "proxy" : "direct");
  write_config();
  g_buf8 = (CK_BYTE_PTR)malloc(LEN_8M);
  g_buf20 = (CK_BYTE_PTR)malloc(LEN_20M);
  if (!g_buf8 || !g_buf20) {
    fprintf(stderr, "stream buffers did not allocate\n");
    return 2;
  }
  fill_pattern(g_buf8, LEN_8M);
  fill_pattern(g_buf20, LEN_20M);
  handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!handle) {
    fprintf(stderr, "dlopen failed: %s\n", dlerror());
    return 2;
  }
  pGetList = (CK_C_GetFunctionList)dlsym(handle, "C_GetFunctionList");
  pGetInterfaceList =
      (CK_C_GetInterfaceList)dlsym(handle, "C_GetInterfaceList");
  pGetInterface = (CK_C_GetInterface)dlsym(handle, "C_GetInterface");
  CHECK(pGetList && pGetInterfaceList && pGetInterface,
        "discovery symbols resolve");

  /* ---- tables (3.1 exists direct-only; the shim has no 3.1) ---- */
  v.major = 3;
  v.minor = 2;
  rv = pGetInterface((CK_UTF8CHAR_PTR) "PKCS 11", &v, &p32, 0);
  CHECK(rv == CKR_OK && p32 != NULL_PTR, "GetInterface selects 3.2");
  v.minor = 1;
  p31 = NULL_PTR;
  rv = pGetInterface((CK_UTF8CHAR_PTR) "PKCS 11", &v, &p31, 0);
  if (!isProxy) {
    CHECKM(rv == CKR_OK && p31 != NULL_PTR, "GetInterface selects 3.1");
  } else {
    /* Backend-published 3.1 is merged into the live catalog. */
    CHECKM(rv == CKR_OK && p31 != NULL_PTR,
           "GetInterface selects proxied 3.1");
  }
  v.minor = 0;
  rv = pGetInterface((CK_UTF8CHAR_PTR) "PKCS 11", &v, &p30, 0);
  CHECK(rv == CKR_OK && p30 != NULL_PTR, "GetInterface selects 3.0");
  if (p32 != NULL_PTR) {
    tbl32 = (CK_FUNCTION_LIST_3_2_PTR)p32->pFunctionList;
  }
  if (p31 != NULL_PTR) {
    tbl31 = (CK_FUNCTION_LIST_3_0_PTR)p31->pFunctionList;
  }
  if (p30 != NULL_PTR) {
    tbl30 = (CK_FUNCTION_LIST_3_0_PTR)p30->pFunctionList;
  }
  rv = pGetList(&legacy);
  CHECK(rv == CKR_OK && legacy, "legacy GetFunctionList resolves");
  CHECK(legacy->version.major == 2 && legacy->version.minor == 40,
        "legacy table version is 2.40");
  CHECK(tbl32 && tbl30, "3.2 and 3.0 tables selected");
  if (!tbl32 || !tbl30 || !legacy) {
    printf("FAIL: required tables missing; aborting\n");
    return 1;
  }

  rv = legacy->C_Initialize(NULL_PTR);
  CHECK(rv == CKR_OK, "legacy C_Initialize ok");

  STREAM_SCENARIO("2.40", legacy);
  STREAM_SCENARIO("3.0", tbl30);
  if (tbl31 != NULL_PTR) {
    STREAM_SCENARIO("3.1", tbl31);
  }
  STREAM_SCENARIO("3.2", tbl32);
  if (!isProxy) {
    other_input_scenario(legacy);
    operation_state_scenario(legacy);
    stream_cipher_scenario(legacy);
    operation_state_instances(legacy);
  }

  rv = legacy->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok");
  rv = legacy->C_OpenSession(0, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &sess);
  CHECK(rv == CKR_CRYPTOKI_NOT_INITIALIZED,
        "post-finalize OpenSession needs init (state first)");

  dlclose(handle);
  unlink(g_cfg_path);
  free(g_buf8);
  free(g_buf20);
  if (g_failures == 0) {
    printf("PASS: consumer_streaming (%s)\n", argv[1]);
    return 0;
  }
  printf("FAILURES: %d\n", g_failures);
  return 1;
}
