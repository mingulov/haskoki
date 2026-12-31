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
 * This TU deliberately includes ONLY the pinned vendor headers; it
 * never consumes provider-generated artifacts (enforced by the
 * driver script's independence guard).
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

/* Routed-digest trampolines: locally declared prototypes (independent
 * consumer; this TU deliberately does NOT include cbits headers). */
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
/* A C_Sign answer for CKM_HOTP: CK_OTP_SIGNATURE_INFO with one
 * CK_OTP_VALUE entry, pointers inside the buffer (#94). */
static int otp_info_ok(const CK_BYTE *sig, CK_ULONG sigLen,
                       const char *want, CK_ULONG wantLen) {
  const CK_OTP_SIGNATURE_INFO *info = (const CK_OTP_SIGNATURE_INFO *)sig;
  const CK_OTP_PARAM *param;
  if (sigLen != 16 + 24 + wantLen)
    return 0;
  if (info->ulCount != 1 ||
      info->pParams != (const CK_OTP_PARAM *)(sig + 16))
    return 0;
  param = info->pParams;
  return param->type == CK_OTP_VALUE && param->ulValueLen == wantLen &&
         param->pValue == (const void *)(sig + 40) &&
         memcmp(param->pValue, want, wantLen) == 0;
}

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

/* FIPS 180-4: SHA-256("abc"). */
static const CK_BYTE kWant[32] = {
  0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde,
  0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
  0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};

static char g_cfg_path[256];

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static CK_ULONG hex_to_bytes(const char *hex, CK_BYTE *out, CK_ULONG outlen) {
  CK_ULONG i = 0, n = 0;
  while (hex[i] && hex[i + 1] && n < outlen) {
    int hi = hex_nibble(hex[i]), lo = hex_nibble(hex[i + 1]);
    if (hi < 0 || lo < 0) break;
    out[n++] = (CK_BYTE)((hi << 4) | lo);
    i += 2;
  }
  return n;
}

static void write_config(void) {
  static const char body[] = "schema_version = 1\n"
                             "[storage]\n"
                             "kind = \"memory\"\n"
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

/* ---- DSA domain-parameter oracle helpers --------------------------
 * CKA_PRIME / CKA_SUBPRIME / CKA_BASE are unsigned big-endian
 * integers: the length a provider reports is the minimal encoding of
 * the value, so a valid generator g (a random element mod p) is
 * shorter than |p| with probability about 1/256 per byte position.
 * The oracle therefore (a) reads the lengths the provider returns,
 * (b) validates the value (bit length, range), and (c) forwards
 * exactly those lengths to key templates -- never a fixed width with
 * an unfilled tail.
 *
 * Fixed deterministic domain (FIPS 186 shape, p 1024-bit, q 160-bit),
 * generated offline with Python pow()/Miller-Rabin (seed 20261015):
 * q prime with bit 159 set, p = k*q + 1 prime with 1024 bits, and
 * g = h^((p-1)/q) mod p for the smallest h (24) whose result is
 * shorter than 128 bytes.  Verified: g^q mod p == 1, 1 < g < p-1,
 * q | p-1, p.bit_length()==1024, q.bit_length()==160.  g is 127
 * bytes (1013 bits, leading byte 0x1c) so its minimal encoding is
 * one byte shorter than p's. */
static const CK_BYTE kDsaP[128] = {
    0xcd, 0xb5, 0xd2, 0x81, 0x97, 0x06, 0x98, 0xde,
    0xd8, 0x9f, 0xdb, 0x8b, 0x9b, 0x92, 0x53, 0x0b,
    0x2f, 0xc7, 0x78, 0x8e, 0xa1, 0x13, 0x90, 0xbe,
    0xca, 0x58, 0x1f, 0x1d, 0x85, 0x72, 0x13, 0x96,
    0x0f, 0x36, 0x9b, 0xed, 0x9c, 0x50, 0x1b, 0x70,
    0xbc, 0x42, 0x6a, 0x60, 0x01, 0xcf, 0x0f, 0x4e,
    0x97, 0xfb, 0xb7, 0x24, 0x09, 0xa7, 0xae, 0xd7,
    0x01, 0xdd, 0xfd, 0x99, 0xec, 0x97, 0xce, 0x0c,
    0x17, 0xdb, 0xa5, 0xd6, 0xc4, 0xcb, 0xc5, 0x75,
    0xe7, 0xfc, 0x59, 0xc8, 0xaf, 0xac, 0xcc, 0x36,
    0x91, 0x1a, 0xbb, 0xf7, 0xce, 0xc2, 0x99, 0x02,
    0x2b, 0x9f, 0xa2, 0x91, 0xde, 0x09, 0xf1, 0xa6,
    0xea, 0x83, 0x0f, 0xdf, 0x1b, 0x3a, 0xac, 0x6a,
    0xa2, 0x6e, 0xf6, 0x53, 0x29, 0x95, 0xb2, 0xd3,
    0xa3, 0x77, 0xb9, 0xec, 0x31, 0xfc, 0x19, 0x92,
    0x8a, 0x7a, 0xc6, 0x25, 0x15, 0xe5, 0x67, 0x2b,
};
static const CK_BYTE kDsaQ[20] = {
    0xb2, 0x41, 0x53, 0x54, 0xa0, 0x92, 0x47, 0x23,
    0x79, 0x4e, 0xf9, 0xb8, 0x3e, 0x81, 0xfc, 0x5b,
    0x22, 0x7d, 0x6a, 0xcb,
};
static const CK_BYTE kDsaG127[127] = {
    0x1c, 0x7f, 0x7c, 0xe8, 0xc2, 0xac, 0x2c, 0x29,
    0x6d, 0x08, 0x99, 0xcd, 0x76, 0xb5, 0x47, 0x7b,
    0x1d, 0x1a, 0x23, 0x25, 0x15, 0x83, 0xb3, 0x43,
    0xf3, 0x8d, 0xba, 0x82, 0x0e, 0x62, 0x91, 0xdf,
    0x84, 0xd9, 0x9e, 0xda, 0x11, 0x95, 0xf8, 0x65,
    0xa3, 0x95, 0x0b, 0xfd, 0x56, 0x59, 0x68, 0x78,
    0xa8, 0x70, 0xfa, 0x5e, 0x0e, 0x8b, 0x1e, 0x39,
    0x65, 0x5d, 0xcb, 0x2d, 0x29, 0x33, 0xb6, 0x06,
    0x1e, 0xdc, 0x6f, 0xa3, 0x41, 0x50, 0x12, 0xa0,
    0x12, 0xa9, 0x96, 0x59, 0xa0, 0x2a, 0xc1, 0x13,
    0x06, 0x2b, 0xbc, 0x9b, 0xac, 0x0b, 0x8b, 0xfa,
    0x9e, 0x29, 0x09, 0x53, 0x50, 0x0d, 0x23, 0x37,
    0xee, 0x7c, 0xc4, 0xe2, 0xbe, 0xf6, 0x7c, 0xfe,
    0xe2, 0xda, 0x76, 0x86, 0xc8, 0xea, 0xf1, 0x71,
    0x9a, 0x40, 0xe2, 0x98, 0x5c, 0x5a, 0x47, 0x2f,
    0x65, 0x29, 0xa0, 0x02, 0xfa, 0x36, 0xf6,
};

/* Bit length of an unsigned big-endian integer (leading zeros ignored). */
static unsigned be_bitlen(const CK_BYTE *v, CK_ULONG n) {
  CK_ULONG i = 0;
  unsigned b = 0;
  CK_BYTE top;
  while (i < n && v[i] == 0) i++;
  if (i == n) return 0;
  top = v[i];
  while (top) { b++; top >>= 1; }
  return b + (unsigned) (n - i - 1) * 8u;
}

/* Compare unsigned big-endian integers (leading zeros ignored). */
static int be_cmp(const CK_BYTE *a, CK_ULONG an, const CK_BYTE *b, CK_ULONG bn) {
  unsigned ab = be_bitlen(a, an), bb = be_bitlen(b, bn);
  CK_ULONG ai, bi;
  if (ab != bb) return ab < bb ? -1 : 1;
  if (ab == 0) return 0;
  ai = an - (CK_ULONG) ((ab + 7) / 8);
  bi = bn - (CK_ULONG) ((bb + 7) / 8);
  for (; ai < an; ai++, bi++) {
    if (a[ai] != b[bi]) return a[ai] < b[bi] ? -1 : 1;
  }
  return 0;
}

static void dump_hex(const char *label, const CK_BYTE *v, CK_ULONG n) {
  CK_ULONG i;
  printf("crypto: diag: %s (%lu bytes):", label, (unsigned long) n);
  for (i = 0; i < n; i++) printf("%s%02x", (i % 32 == 0) ? "\n  " : "", v[i]);
  printf("\n");
}

/* Mint an (unwrapped, session) DSA pair from explicit domain bytes of
 * the given lengths.  Returns the C_GenerateKeyPair result and the
 * handles; on failure dumps what was forwarded. */
static CK_RV dsa_pair_from_domain(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE s,
                                  const CK_BYTE *p, CK_ULONG pl,
                                  const CK_BYTE *q, CK_ULONG ql,
                                  const CK_BYTE *g, CK_ULONG gl,
                                  CK_OBJECT_HANDLE *pub,
                                  CK_OBJECT_HANDLE *priv) {
  CK_OBJECT_CLASS pcls = CKO_PUBLIC_KEY, scls = CKO_PRIVATE_KEY;
  CK_KEY_TYPE kt = CKK_DSA;
  CK_BBOOL bF = CK_FALSE, bT = CK_TRUE;
  CK_MECHANISM m;
  CK_ATTRIBUTE pubT[7], privT[4];
  *pub = 0;
  *priv = 0;
  pubT[0].type = CKA_CLASS; pubT[0].pValue = &pcls; pubT[0].ulValueLen = sizeof(pcls);
  pubT[1].type = CKA_KEY_TYPE; pubT[1].pValue = &kt; pubT[1].ulValueLen = sizeof(kt);
  pubT[2].type = CKA_PRIME; pubT[2].pValue = (CK_VOID_PTR) p; pubT[2].ulValueLen = pl;
  pubT[3].type = CKA_SUBPRIME; pubT[3].pValue = (CK_VOID_PTR) q; pubT[3].ulValueLen = ql;
  pubT[4].type = CKA_BASE; pubT[4].pValue = (CK_VOID_PTR) g; pubT[4].ulValueLen = gl;
  pubT[5].type = CKA_TOKEN; pubT[5].pValue = &bF; pubT[5].ulValueLen = sizeof(bF);
  pubT[6].type = CKA_VERIFY; pubT[6].pValue = &bT; pubT[6].ulValueLen = sizeof(bT);
  privT[0].type = CKA_CLASS; privT[0].pValue = &scls; privT[0].ulValueLen = sizeof(scls);
  privT[1].type = CKA_KEY_TYPE; privT[1].pValue = &kt; privT[1].ulValueLen = sizeof(kt);
  privT[2].type = CKA_TOKEN; privT[2].pValue = &bF; privT[2].ulValueLen = sizeof(bF);
  privT[3].type = CKA_SIGN; privT[3].pValue = &bT; privT[3].ulValueLen = sizeof(bT);
  m.mechanism = CKM_DSA_KEY_PAIR_GEN;
  m.pParameter = NULL_PTR;
  m.ulParameterLen = 0;
  return f->C_GenerateKeyPair(s, &m, pubT, 7, privT, 4, pub, priv);
}

/* Sign/verify/tamper round-trip on a minted DSA pair. */
static void dsa_pair_roundtrip(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE s,
                               CK_OBJECT_HANDLE pub, CK_OBJECT_HANDLE priv,
                               const char *tag) {
  CK_MECHANISM m;
  CK_BYTE sg[64];
  CK_ULONG sl = sizeof(sg);
  CK_RV r;
  m.mechanism = CKM_DSA_SHA256;
  m.pParameter = NULL_PTR;
  m.ulParameterLen = 0;
  r = f->C_SignInit(s, &m, priv);
  CHECKC(r == CKR_OK, "%s: DSA SignInit ok", tag);
  r = f->C_Sign(s, (CK_BYTE_PTR) "dsa-domain", 10, sg, &sl);
  CHECKC(r == CKR_OK && sl == 40, "%s: DSA sign yields 40 bytes", tag);
  r = f->C_VerifyInit(s, &m, pub);
  CHECKC(r == CKR_OK, "%s: DSA VerifyInit ok", tag);
  r = f->C_Verify(s, (CK_BYTE_PTR) "dsa-domain", 10, sg, sl);
  CHECKC(r == CKR_OK, "%s: DSA verify ok", tag);
  r = f->C_VerifyInit(s, &m, pub);
  CHECKC(r == CKR_OK, "%s: DSA re-init for tamper", tag);
  sg[sl - 1] ^= 0xFF;
  r = f->C_Verify(s, (CK_BYTE_PTR) "dsa-domain", 10, sg, sl);
  CHECKC(r == CKR_SIGNATURE_INVALID, "%s: tampered DSA refused", tag);
}

/* XOR_BASE_AND_DATA over unequal lengths (PKCS#11 3.x 6.43.6):
 * the result covers the shorter of base and data. Base bytes are
 * (13i+5) and data bytes (37i+11), mod 256; the expected bytes come
 * from an independent Python XOR of the truncated operands. Legs:
 * base 16 / data 24 and base 24 / data 16 give 16 bytes with or
 * without a template length; CKA_VALUE_LEN 17 refuses. */
static void xor_unequal_legs(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE s) {
  static const CK_BYTE want[16] = {
    0x0e, 0x22, 0x4a, 0x56, 0xa6, 0x82, 0xba, 0x6e,
    0x5e, 0x22, 0xfa, 0x36, 0x66, 0x42, 0xaa, 0xfe
  };
  static const CK_ULONG baseLens[2] = { 16, 24 };
  static const CK_ULONG dataLens[2] = { 24, 16 };
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
  CK_BBOOL t = CK_TRUE, fa = CK_FALSE;
  CK_ULONG len16 = 16, len17 = 17;
  int leg, i;
  for (leg = 0; leg < 2; leg++) {
    CK_BYTE base[24], data[24], got[24];
    CK_OBJECT_HANDLE hb = 0, hd = 0;
    CK_KEY_DERIVATION_STRING_DATA sd;
    CK_MECHANISM m;
    CK_RV r;
    /* Explicitly readable base: absent flags report
     * unextractable, which would refuse the readable output
     * template below. */
    CK_ATTRIBUTE baseT[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &fa, sizeof(fa) },
      { CKA_DERIVE, &t, sizeof(t) },
      { CKA_SENSITIVE, &fa, sizeof(fa) },
      { CKA_EXTRACTABLE, &t, sizeof(t) },
      { CKA_VALUE, base, baseLens[leg] },
    };
    CK_ATTRIBUTE outT[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &fa, sizeof(fa) },
      { CKA_SENSITIVE, &fa, sizeof(fa) },
      { CKA_EXTRACTABLE, &t, sizeof(t) },
      { CKA_VALUE_LEN, &len16, sizeof(len16) },
    };
    CK_ATTRIBUTE g[] = { { CKA_VALUE, got, sizeof(got) } };
    for (i = 0; i < 24; i++) {
      base[i] = (CK_BYTE)(i * 13 + 5);
      data[i] = (CK_BYTE)(i * 37 + 11);
    }
    r = f->C_CreateObject(s, baseT, 7, &hb);
    CHECKC(r == CKR_OK && hb != 0, "xor-unequal/%lu-%lu: base imports",
           baseLens[leg], dataLens[leg]);
    sd.pData = data;
    sd.ulLen = dataLens[leg];
    m.mechanism = CKM_XOR_BASE_AND_DATA;
    m.pParameter = &sd;
    m.ulParameterLen = sizeof(sd);
    /* Explicit length at the minimum, then no length (natural). */
    for (i = 0; i < 2; i++) {
      CK_ULONG n = i == 0 ? 6 : 5;
      hd = 0;
      r = f->C_DeriveKey(s, &m, hb, outT, n, &hd);
      CHECKC(r == CKR_OK && hd != 0, "xor-unequal/%lu-%lu/%s: derive ok rv=0x%lx",
             baseLens[leg], dataLens[leg], i == 0 ? "len16" : "natural",
             (unsigned long)r);
      memset(got, 0, sizeof(got));
      g[0].ulValueLen = sizeof(got);
      r = f->C_GetAttributeValue(s, hd, g, 1);
      CHECKC(r == CKR_OK && g[0].ulValueLen == 16 && memcmp(got, want, 16) == 0,
             "xor-unequal/%lu-%lu/%s: 16 bytes match the oracle",
             baseLens[leg], dataLens[leg], i == 0 ? "len16" : "natural");
      if (hd != 0) f->C_DestroyObject(s, hd);
    }
    outT[5].pValue = &len17;
    hd = 0;
    r = f->C_DeriveKey(s, &m, hb, outT, 6, &hd);
    CHECKC(r == CKR_KEY_SIZE_RANGE && hd == 0,
           "xor-unequal/%lu-%lu: length 17 past the shorter operand refused rv=0x%lx",
           baseLens[leg], dataLens[leg], (unsigned long)r);
    if (hd != 0) f->C_DestroyObject(s, hd);
    if (hb != 0) f->C_DestroyObject(s, hb);
  }
}

/* Wycheproof rsa_pss_2048_sha256_mgf1_{0,32}, tcId 3: message
 * "Test", public vectors. */
static CK_BYTE pssKatN[256] = {
  0xa2, 0xb4, 0x51, 0xa0, 0x7d, 0x0a, 0xa5, 0xf9, 0x6e, 0x45, 0x56, 0x71,
  0x51, 0x35, 0x50, 0x51, 0x4a, 0x8a, 0x5b, 0x46, 0x2e, 0xbe, 0xf7, 0x17,
  0x09, 0x4f, 0xa1, 0xfe, 0xe8, 0x22, 0x24, 0xe6, 0x37, 0xf9, 0x74, 0x6d,
  0x3f, 0x7c, 0xaf, 0xd3, 0x18, 0x78, 0xd8, 0x03, 0x25, 0xb6, 0xef, 0x5a,
  0x17, 0x00, 0xf6, 0x59, 0x03, 0xb4, 0x69, 0x42, 0x9e, 0x89, 0xd6, 0xea,
  0xc8, 0x84, 0x50, 0x97, 0xb5, 0xab, 0x39, 0x31, 0x89, 0xdb, 0x92, 0x51,
  0x2e, 0xd8, 0xa7, 0x71, 0x1a, 0x12, 0x53, 0xfa, 0xcd, 0x20, 0xf7, 0x9c,
  0x15, 0xe8, 0x24, 0x7f, 0x3d, 0x3e, 0x42, 0xe4, 0x6e, 0x48, 0xc9, 0x8e,
  0x25, 0x4a, 0x2f, 0xe9, 0x76, 0x53, 0x13, 0xa0, 0x3e, 0xff, 0x8f, 0x17,
  0xe1, 0xa0, 0x29, 0x39, 0x7a, 0x1f, 0xa2, 0x6a, 0x8d, 0xce, 0x26, 0xf4,
  0x90, 0xed, 0x81, 0x29, 0x96, 0x15, 0xd9, 0x81, 0x4c, 0x22, 0xda, 0x61,
  0x04, 0x28, 0xe0, 0x9c, 0x7d, 0x96, 0x58, 0x59, 0x42, 0x66, 0xf5, 0xc0,
  0x21, 0xd0, 0xfc, 0xec, 0xa0, 0x8d, 0x94, 0x5a, 0x12, 0xbe, 0x82, 0xde,
  0x4d, 0x1e, 0xce, 0x6b, 0x4c, 0x03, 0x14, 0x5b, 0x5d, 0x34, 0x95, 0xd4,
  0xed, 0x54, 0x11, 0xeb, 0x87, 0x8d, 0xaf, 0x05, 0xfd, 0x7a, 0xfc, 0x3e,
  0x09, 0xad, 0xa0, 0xf1, 0x12, 0x64, 0x22, 0xf5, 0x90, 0x97, 0x5a, 0x19,
  0x69, 0x81, 0x6f, 0x48, 0x69, 0x8b, 0xcb, 0xba, 0x1b, 0x4d, 0x9c, 0xae,
  0x79, 0xd4, 0x60, 0xd8, 0xf9, 0xf8, 0x5e, 0x79, 0x75, 0x00, 0x5d, 0x9b,
  0xc2, 0x2c, 0x4e, 0x5a, 0xc0, 0xf7, 0xc1, 0xa4, 0x5d, 0x12, 0x56, 0x9a,
  0x62, 0x80, 0x7d, 0x3b, 0x9a, 0x02, 0xe5, 0xa5, 0x30, 0xe7, 0x73, 0x06,
  0x6f, 0x45, 0x3d, 0x1f, 0x5b, 0x4c, 0x2e, 0x9c, 0xf7, 0x82, 0x02, 0x83,
  0xf7, 0x42, 0xb9, 0xd5,
};
static CK_BYTE pssKatSig0[256] = {
  0x2b, 0x31, 0x55, 0xb1, 0x49, 0x71, 0xf7, 0x9c, 0x9e, 0x32, 0x94, 0x72,
  0x3c, 0x7e, 0x41, 0xde, 0xd4, 0x1a, 0xf7, 0x09, 0xf6, 0xed, 0xb2, 0xc1,
  0x9f, 0x35, 0x26, 0x58, 0x4a, 0xaa, 0x1e, 0xf2, 0xde, 0x2e, 0x7a, 0x8d,
  0xca, 0xf5, 0xd7, 0xc3, 0x23, 0x9f, 0x60, 0x4c, 0x42, 0x16, 0x56, 0xdc,
  0x58, 0xe8, 0xb0, 0x85, 0x2f, 0x7a, 0x65, 0xcd, 0x55, 0x77, 0x24, 0xa9,
  0xb2, 0xa1, 0x7c, 0xac, 0x38, 0xd8, 0x02, 0x0e, 0x93, 0x9b, 0xfe, 0xfe,
  0xc5, 0xdc, 0xe0, 0xd8, 0x99, 0x3e, 0x75, 0x61, 0x5b, 0x97, 0x49, 0x44,
  0xe4, 0xc4, 0xa8, 0x11, 0xe4, 0x0d, 0xb6, 0x3f, 0x13, 0xd2, 0xb6, 0x26,
  0xbf, 0x26, 0x25, 0x7a, 0x70, 0x6a, 0x7b, 0xed, 0xc8, 0x63, 0xd0, 0x10,
  0x0b, 0x67, 0x6a, 0xb7, 0x0d, 0x4a, 0x4f, 0x6e, 0xaf, 0x46, 0x92, 0xe0,
  0xb6, 0x9e, 0xe4, 0x42, 0x6c, 0xfe, 0x7c, 0xfc, 0x3e, 0x92, 0xd9, 0x3b,
  0xb8, 0x04, 0x56, 0x98, 0x83, 0xcf, 0x31, 0xfb, 0x28, 0x2e, 0xfa, 0x5a,
  0x81, 0xce, 0x9f, 0x6d, 0x9f, 0x0e, 0xd7, 0x92, 0x51, 0xef, 0x2a, 0x0b,
  0x59, 0x6f, 0x80, 0xe0, 0xeb, 0x96, 0xed, 0xe6, 0x7e, 0x30, 0x45, 0x7a,
  0x07, 0x65, 0x5d, 0x77, 0x79, 0x28, 0xb8, 0x98, 0xed, 0x16, 0x79, 0x04,
  0x66, 0x73, 0xe4, 0x89, 0xd9, 0xc6, 0x30, 0x5d, 0xee, 0x05, 0xab, 0xfd,
  0xeb, 0xa7, 0x35, 0x70, 0x99, 0xf9, 0xcf, 0xfd, 0x00, 0x73, 0x51, 0x65,
  0xdd, 0xc3, 0x9a, 0xa7, 0x35, 0x5b, 0x10, 0xa8, 0xb8, 0x61, 0x2d, 0xfa,
  0x2f, 0x83, 0x6f, 0xb9, 0xf5, 0xf8, 0x9f, 0x14, 0x07, 0x36, 0x5d, 0x6b,
  0x39, 0xa3, 0x9e, 0x89, 0xc6, 0x64, 0x7f, 0xf9, 0xda, 0x5f, 0xc6, 0xf9,
  0x60, 0x30, 0x66, 0x86, 0xa8, 0xed, 0x8e, 0x2c, 0xe1, 0x2c, 0xc7, 0xfd,
  0x98, 0x70, 0xd5, 0x76,
};
static CK_BYTE pssKatSig32[256] = {
  0x40, 0x1e, 0xb0, 0x3c, 0xdb, 0x47, 0xca, 0x88, 0x03, 0x3e, 0x30, 0x30,
  0xf6, 0xbd, 0xec, 0xba, 0xc8, 0xf5, 0xc8, 0xfc, 0x1d, 0xd6, 0xa1, 0x3d,
  0x23, 0xd3, 0x79, 0xed, 0x9a, 0x2b, 0x30, 0x98, 0x91, 0xd1, 0x3d, 0x74,
  0xfe, 0xa9, 0xd2, 0x1d, 0x15, 0x9b, 0x9e, 0x6d, 0x8f, 0x37, 0xef, 0xa2,
  0x48, 0x99, 0x62, 0xe2, 0x45, 0x55, 0xf5, 0x6d, 0xd4, 0x34, 0xff, 0x1d,
  0x31, 0xce, 0x4f, 0x9f, 0x5a, 0xbd, 0x3f, 0x22, 0xcb, 0xea, 0x8b, 0x69,
  0x1d, 0x6a, 0x11, 0xe4, 0x4e, 0xfb, 0x83, 0xe2, 0xbc, 0xa1, 0x55, 0xe6,
  0xa1, 0x64, 0x32, 0x5e, 0x0f, 0xde, 0x2a, 0x88, 0x65, 0xaf, 0xd5, 0xc9,
  0xf5, 0x11, 0x61, 0xa9, 0xd6, 0x15, 0xf6, 0x2a, 0xf7, 0xec, 0x2e, 0x31,
  0xb3, 0xe5, 0xab, 0x64, 0x9c, 0x16, 0x44, 0x90, 0xd3, 0x1d, 0x88, 0xcf,
  0xae, 0x35, 0xb8, 0x4a, 0xea, 0x79, 0x25, 0x69, 0x0f, 0x92, 0x9a, 0x14,
  0x4b, 0x6d, 0x2f, 0x48, 0xe8, 0xfb, 0x89, 0x4a, 0x52, 0xde, 0xec, 0xd1,
  0xb9, 0xa6, 0x49, 0x69, 0x90, 0xc4, 0xec, 0xf1, 0x58, 0x86, 0x99, 0xa4,
  0x2c, 0xac, 0xd1, 0x0c, 0x53, 0xaf, 0x35, 0x05, 0x14, 0xe4, 0x29, 0x1e,
  0xa9, 0xa0, 0x58, 0xe7, 0x7f, 0x10, 0x1e, 0x32, 0xc1, 0xc0, 0xce, 0xfa,
  0x61, 0xd9, 0x45, 0xf7, 0xbc, 0x93, 0x1f, 0x8b, 0xd1, 0x9e, 0x7b, 0xa3,
  0x16, 0x93, 0x58, 0xa6, 0x0e, 0x5a, 0x8b, 0x01, 0x23, 0xbc, 0x31, 0x99,
  0xb9, 0xfd, 0xca, 0xfe, 0x8e, 0x51, 0x9c, 0x41, 0xba, 0x67, 0x54, 0x91,
  0xa2, 0x7b, 0x85, 0xe4, 0x4e, 0xf2, 0xd7, 0x72, 0x77, 0xc1, 0x0f, 0xe1,
  0x07, 0x29, 0x3c, 0x82, 0x90, 0x18, 0x69, 0x13, 0xbc, 0x9a, 0x99, 0xb6,
  0x40, 0xd8, 0xda, 0x04, 0x1b, 0x64, 0xf3, 0x1e, 0xab, 0x1d, 0x35, 0x92,
  0x09, 0x85, 0xf4, 0xa5,
};
static CK_BYTE pssKatHash[32] = {
  0x53, 0x2e, 0xaa, 0xbd, 0x95, 0x74, 0x88, 0x0d, 0xbf, 0x76, 0xb9, 0xb8,
  0xcc, 0x00, 0x83, 0x2c, 0x20, 0xa6, 0xec, 0x11, 0x3d, 0x68, 0x22, 0x99,
  0x55, 0x0d, 0x7a, 0x6e, 0x0f, 0x34, 0x5e, 0x25,
};

/* Raw CKM_RSA_PKCS_PSS takes the digest itself: its signatures and
 * the hashing mechanisms' signatures are interchangeable. */
static void pssRawChecks(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE sess,
                         CK_OBJECT_HANDLE priv, CK_OBJECT_HANDLE pub) {
  static const struct {
    CK_MECHANISM_TYPE hash, mgf, bound;
    CK_ULONG len;
  } rows[] = {
    { CKM_SHA_1, CKG_MGF1_SHA1, CKM_SHA1_RSA_PKCS_PSS, 20 },
    { CKM_SHA224, CKG_MGF1_SHA224, CKM_SHA224_RSA_PKCS_PSS, 28 },
    { CKM_SHA256, CKG_MGF1_SHA256, CKM_SHA256_RSA_PKCS_PSS, 32 },
    { CKM_SHA384, CKG_MGF1_SHA384, CKM_SHA384_RSA_PKCS_PSS, 48 },
    { CKM_SHA512, CKG_MGF1_SHA512, CKM_SHA512_RSA_PKCS_PSS, 64 },
  };
  CK_BYTE msg[3] = { 'a', 'b', 'c' };
  size_t i;
  for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
    int salted;
    for (salted = 0; salted < 2; salted++) {
      CK_RSA_PKCS_PSS_PARAMS pp;
      CK_MECHANISM raw = { CKM_RSA_PKCS_PSS, &pp, sizeof(pp) };
      CK_MECHANISM bound = { rows[i].bound, &pp, sizeof(pp) };
      CK_MECHANISM hm = { rows[i].hash, NULL_PTR, 0 };
      CK_BYTE digest[64], sig[256];
      CK_ULONG dlen = sizeof(digest), slen = sizeof(sig);
      CK_RV rv;
      pp.hashAlg = rows[i].hash;
      pp.mgf = rows[i].mgf;
      pp.sLen = salted ? rows[i].len : 0;
      rv = f->C_DigestInit(sess, &hm);
      if (rv == CKR_OK)
        rv = f->C_Digest(sess, msg, sizeof(msg), digest, &dlen);
      CHECKC(rv == CKR_OK && dlen == rows[i].len, "PSS raw: digest");
      rv = f->C_SignInit(sess, &raw, priv);
      if (rv == CKR_OK)
        rv = f->C_Sign(sess, digest, dlen, sig, &slen);
      CHECKC(rv == CKR_OK && slen == 256, "PSS raw sign");
      rv = f->C_VerifyInit(sess, &bound, pub);
      if (rv == CKR_OK)
        rv = f->C_Verify(sess, msg, sizeof(msg), sig, slen);
      CHECKC(rv == CKR_OK, "PSS raw signature verifies as hashed");
      slen = sizeof(sig);
      rv = f->C_SignInit(sess, &bound, priv);
      if (rv == CKR_OK)
        rv = f->C_Sign(sess, msg, sizeof(msg), sig, &slen);
      CHECKC(rv == CKR_OK, "PSS hashed sign");
      rv = f->C_VerifyInit(sess, &raw, pub);
      if (rv == CKR_OK)
        rv = f->C_Verify(sess, digest, dlen, sig, slen);
      CHECKC(rv == CKR_OK, "PSS hashed signature verifies raw");
      slen = sizeof(sig);
      rv = f->C_SignInit(sess, &raw, priv);
      if (rv == CKR_OK)
        rv = f->C_Sign(sess, digest, dlen - 1, sig, &slen);
      CHECKC(rv == CKR_DATA_LEN_RANGE, "PSS raw sign refuses a short digest");
      rv = f->C_VerifyInit(sess, &raw, pub);
      if (rv == CKR_OK)
        rv = f->C_Verify(sess, digest, dlen - 1, sig, 256);
      CHECKC(rv == CKR_DATA_LEN_RANGE,
             "PSS raw verify refuses a short digest");
    }
  }
  {
    CK_OBJECT_CLASS cls = CKO_PUBLIC_KEY;
    CK_KEY_TYPE kt = CKK_RSA;
    CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
    CK_BYTE e[3] = { 1, 0, 1 };
    CK_ATTRIBUTE t[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_VERIFY, &yes, sizeof(yes) },
      { CKA_MODULUS, pssKatN, sizeof(pssKatN) },
      { CKA_PUBLIC_EXPONENT, e, sizeof(e) },
    };
    CK_OBJECT_HANDLE kat = 0;
    int salted;
    CK_RV rv = f->C_CreateObject(sess, t, 6, &kat);
    CHECKC(rv == CKR_OK, "PSS KAT key imports");
    for (salted = 0; salted < 2; salted++) {
      CK_RSA_PKCS_PSS_PARAMS pp = { CKM_SHA256, CKG_MGF1_SHA256, 0 };
      CK_MECHANISM raw = { CKM_RSA_PKCS_PSS, &pp, sizeof(pp) };
      pp.sLen = salted ? 32 : 0;
      rv = f->C_VerifyInit(sess, &raw, kat);
      if (rv == CKR_OK)
        rv = f->C_Verify(sess, pssKatHash, sizeof(pssKatHash),
                         salted ? pssKatSig32 : pssKatSig0, 256);
      CHECKC(rv == CKR_OK, "PSS raw verifies the published vector");
    }
  }
}

/* AES-CTR never runs past the counter maximum: one-shot and
 * multi-part, both directions, with a partial last block in range. */
static void ctrLimitChecks(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE sess) {
  CK_MECHANISM gen = { CKM_AES_KEY_GEN, NULL_PTR, 0 };
  CK_ULONG klen = 16;
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_ATTRIBUTE t[] = {
    { CKA_TOKEN, &no, sizeof(no) },
    { CKA_VALUE_LEN, &klen, sizeof(klen) },
    { CKA_ENCRYPT, &yes, sizeof(yes) },
    { CKA_DECRYPT, &yes, sizeof(yes) },
  };
  CK_OBJECT_HANDLE key = 0;
  CK_BYTE in[48] = { 0 }, out[64];
  int dec;
  CK_RV rv = f->C_GenerateKey(sess, &gen, t, 4, &key);
  CHECKC(rv == CKR_OK, "ctr limit key");
  for (dec = 0; dec < 2; dec++) {
    CK_RV over = dec ? CKR_ENCRYPTED_DATA_LEN_RANGE : CKR_DATA_LEN_RANGE;
    CK_RV (*init)(CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE) =
        dec ? f->C_DecryptInit : f->C_EncryptInit;
    CK_RV (*one)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR,
                 CK_ULONG_PTR) = dec ? f->C_Decrypt : f->C_Encrypt;
    CK_RV (*update)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR,
                    CK_ULONG_PTR) =
        dec ? f->C_DecryptUpdate : f->C_EncryptUpdate;
    CK_RV (*final)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR) =
        dec ? f->C_DecryptFinal : f->C_EncryptFinal;
    CK_AES_CTR_PARAMS cp;
    CK_MECHANISM m = { CKM_AES_CTR, &cp, sizeof(cp) };
    CK_ULONG n, done;
    /* two counter values left */
    cp.ulCounterBits = 128;
    memset(cp.cb, 0xff, sizeof(cp.cb));
    cp.cb[15] = 0xfe;

    n = sizeof(out);
    rv = init(sess, &m, key);
    if (rv == CKR_OK)
      rv = one(sess, in, 33, out, &n);
    CHECKC(rv == over, "ctr one-shot past the maximum refuses");

    n = sizeof(out);
    rv = init(sess, &m, key);
    if (rv == CKR_OK)
      rv = one(sess, in, 20, out, &n);
    CHECKC(rv == CKR_OK && n == 20, "ctr one-shot partial block in range");

    rv = init(sess, &m, key);
    n = sizeof(out);
    if (rv == CKR_OK)
      rv = update(sess, in, 16, out, &n);
    CHECKC(rv == CKR_OK && n == 16, "ctr update in range");
    n = sizeof(out);
    rv = update(sess, in, 16, out, &n);
    CHECKC(rv == CKR_OK && n == 16, "ctr update takes the last block");
    n = sizeof(out);
    rv = update(sess, in, 1, out, &n);
    CHECKC(rv == over, "ctr update past the maximum refuses");

    /* one byte over, met across two updates */
    rv = init(sess, &m, key);
    n = sizeof(out);
    if (rv == CKR_OK)
      rv = update(sess, in, 16, out, &n);
    n = sizeof(out);
    if (rv == CKR_OK)
      rv = update(sess, in, 17, out, &n);
    CHECKC(rv == over, "ctr update refuses a tail past the maximum");

    rv = init(sess, &m, key);
    done = sizeof(out);
    if (rv == CKR_OK)
      rv = update(sess, in, 16, out, &done);
    n = sizeof(out) - done;
    if (rv == CKR_OK)
      rv = update(sess, in, 4, out + done, &n);
    done += n;
    n = sizeof(out) - done;
    if (rv == CKR_OK)
      rv = final(sess, out + done, &n);
    CHECKC(rv == CKR_OK && done == 20 && n == 0,
           "ctr multi-part partial block in range");
  }
}

/* Each refusal answers a code its function lists and that names
 * the bad input. */
static void refusalCodeChecks(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE sess,
                              CK_OBJECT_HANDLE rsaPriv) {
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_OBJECT_CLASS secret = CKO_SECRET_KEY;
  CK_KEY_TYPE aes = CKK_AES, xts = CKK_AES_XTS;
  CK_MECHANISM gen = { CKM_AES_KEY_GEN, NULL_PTR, 0 };
  CK_ULONG klen = 16;
  CK_ATTRIBUTE kekT[] = {
    { CKA_TOKEN, &no, sizeof(no) },
    { CKA_VALUE_LEN, &klen, sizeof(klen) },
    { CKA_WRAP, &yes, sizeof(yes) },
    { CKA_UNWRAP, &yes, sizeof(yes) },
    { CKA_EXTRACTABLE, &yes, sizeof(yes) },
  };
  CK_ATTRIBUTE outT[] = {
    { CKA_CLASS, &secret, sizeof(secret) },
    { CKA_KEY_TYPE, &aes, sizeof(aes) },
    { CKA_TOKEN, &no, sizeof(no) },
  };
  CK_OBJECT_HANDLE kek = 0, out = 0;
  const CK_OBJECT_HANDLE gone = 0x7fffff;
  CK_BYTE blob[64] = { 0 }, iv[16] = { 0 };
  CK_ULONG blobLen;
  CK_MECHANISM kw[] = {
    { CKM_AES_KEY_WRAP, NULL_PTR, 0 },
    { CKM_AES_KEY_WRAP_KWP, NULL_PTR, 0 },
    { CKM_AES_CBC_PAD, iv, sizeof(iv) },
  };
  size_t i;
  CK_RV rv = f->C_GenerateKey(sess, &gen, kekT, 5, &kek);
  CHECKC(rv == CKR_OK, "refusal codes: wrapping key");

  for (i = 0; i < sizeof(kw) / sizeof(kw[0]); i++) {
    blobLen = sizeof(blob);
    rv = f->C_WrapKey(sess, &kw[i], kek, kek, blob, &blobLen);
    CHECKC(rv == CKR_OK, "wrap for the integrity legs");
    /* in CBC this flips the last pad byte itself */
    blob[blobLen - 17] ^= 0x55;
    rv = f->C_UnwrapKey(sess, &kw[i], kek, blob, blobLen, outT, 3, &out);
    CHECKC(rv == CKR_WRAPPED_KEY_INVALID,
           "damaged wrapped key is WRAPPED_KEY_INVALID");
    rv = f->C_UnwrapKey(sess, &kw[i], kek, blob, blobLen - 1, outT, 3, &out);
    CHECKC(rv == CKR_WRAPPED_KEY_LEN_RANGE,
           "misframed wrapped key is WRAPPED_KEY_LEN_RANGE");
  }

  blobLen = sizeof(blob);
  rv = f->C_WrapKey(sess, &kw[0], gone, kek, blob, &blobLen);
  CHECKC(rv == CKR_WRAPPING_KEY_HANDLE_INVALID, "wrap: bad wrapping handle");
  blobLen = sizeof(blob);
  rv = f->C_WrapKey(sess, &kw[0], kek, gone, blob, &blobLen);
  CHECKC(rv == CKR_KEY_HANDLE_INVALID, "wrap: bad target handle");
  rv = f->C_UnwrapKey(sess, &kw[0], gone, blob, 24, outT, 3, &out);
  CHECKC(rv == CKR_UNWRAPPING_KEY_HANDLE_INVALID,
         "unwrap: bad unwrapping handle");

  {
    CK_MECHANISM pk = { CKM_RSA_PKCS, NULL_PTR, 0 };
    CK_BYTE data[250] = { 0 }, sig[256];
    CK_ULONG slen = sizeof(sig);
    rv = f->C_SignInit(sess, &pk, rsaPriv);
    if (rv == CKR_OK)
      rv = f->C_Sign(sess, data, sizeof(data), sig, &slen);
    CHECKC(rv == CKR_DATA_LEN_RANGE, "RSA_PKCS oversize is DATA_LEN_RANGE");
  }

  {
    static CK_BYTE badOid[] = { 0x06, 0x03, 0x2a, 0x03, 0x04 };
    static CK_BYTE junk[] = { 0xff, 0x01, 0x02 };
    static CK_BYTE curveName[] = "\x13\x09secp256r1";
    static const CK_MECHANISM_TYPE pairs[] = {
      CKM_EC_KEY_PAIR_GEN, CKM_EC_EDWARDS_KEY_PAIR_GEN,
      CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
    };
    for (i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
      CK_MECHANISM kp = { pairs[i], NULL_PTR, 0 };
      CK_ATTRIBUTE pubT[] = { { CKA_EC_PARAMS, badOid, sizeof(badOid) } };
      CK_OBJECT_HANDLE a = 0, b = 0;
      rv = f->C_GenerateKeyPair(sess, &kp, pubT, 1, NULL_PTR, 0, &a, &b);
      CHECKC(rv == CKR_CURVE_NOT_SUPPORTED, "unknown curve OID");
      pubT[0].pValue = junk;
      pubT[0].ulValueLen = sizeof(junk);
      rv = f->C_GenerateKeyPair(sess, &kp, pubT, 1, NULL_PTR, 0, &a, &b);
      CHECKC(rv == CKR_DOMAIN_PARAMS_INVALID, "malformed EC parameters");
      pubT[0].pValue = curveName;
      pubT[0].ulValueLen = sizeof(curveName) - 1;
      rv = f->C_GenerateKeyPair(sess, &kp, pubT, 1, NULL_PTR, 0, &a, &b);
      CHECKC(rv == CKR_DOMAIN_PARAMS_INVALID, "curve name instead of an OID");
    }
  }

  {
    CK_BYTE value[48] = { 1, 2, 3 };
    CK_ATTRIBUTE t[] = {
      { CKA_CLASS, &secret, sizeof(secret) },
      { CKA_KEY_TYPE, &xts, sizeof(xts) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_ENCRYPT, &yes, sizeof(yes) },
      { CKA_VALUE, value, sizeof(value) },
    };
    CK_MECHANISM m = { CKM_AES_XTS, iv, sizeof(iv) };
    CK_OBJECT_HANDLE key = 0;
    rv = f->C_CreateObject(sess, t, 5, &key);
    CHECKC(rv == CKR_OK, "48-byte XTS key imports");
    rv = f->C_EncryptInit(sess, &m, key);
    CHECKC(rv == CKR_KEY_SIZE_RANGE, "48-byte XTS key is KEY_SIZE_RANGE");
  }
}

int main(int argc, char **argv) {
  void *handle;
  CK_C_GetFunctionList pGetList;
  CK_FUNCTION_LIST_PTR f = NULL_PTR;
  CK_RV rv;
  CK_MECHANISM mech;
  CK_BYTE out[64];
  CK_ULONG outLen;
  CK_BYTE routed[64];
  CK_ULONG routedLen;
  int routedRan = 0;
  fn_crypto_open pOpen;
  fn_crypto_close pClose;
  fn_crypto_digest_init pInit;
  fn_crypto_digest pDigest;
  haskoki_crypto_ctx_t ctx;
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

  mech.mechanism = CKM_SHA256;
  mech.pParameter = NULL_PTR;
  mech.ulParameterLen = 0;
  /* ---- REAL digest via the routed engine: one-shot,
   * size-query, short-buffer recall, and multipart, on a real
   * session in both topologies (the shim forwards opened
   * handles). ---- */
  {
    static const CK_BYTE kWant1[20] = {
      0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
      0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
    };
    static const CK_BYTE kWant512[64] = {
      0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41,
      0x73, 0x49, 0xae, 0x20, 0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e,
      0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55,
      0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8,
      0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d,
      0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f,
      0xa5, 0x4c, 0xa4, 0x9f
    };
    CK_SESSION_HANDLE dsess = 0;
    CK_BYTE big[64];
    CK_ULONG bigLen;
    rv = f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &dsess);
    if (rv == CKR_SLOT_ID_INVALID) {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                              NULL_PTR, NULL_PTR, &dsess);
      }
    }
    CHECKC(rv == CKR_OK && dsess != 0, "digest session opens");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "digest without init is NOT_INITIALIZED");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "DigestInit SHA256 ok");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OPERATION_ACTIVE, "second DigestInit is ACTIVE");
    outLen = 0;
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, NULL_PTR, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32, "size query reports 32");
    /* A successful size query does not terminate the op (PKCS#11 v3.1
     * C_Digest: a call "to determine the length of the buffer needed"
     * leaves the operation live): the follow-up one-shot completes. */
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "one-shot after query completes with FIPS bytes");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "re-init after one-shot");
    outLen = 8;
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_BUFFER_TOO_SMALL && outLen == 32,
           "short buffer reports 32");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "recall completes with FIPS bytes");
    /* A query finalizes the one-shot: updates refuse, but the staged
     * output stays for the recall. */
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "re-init for query-update edge");
    outLen = 0;
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, NULL_PTR, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32, "edge query reports 32");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "abc", 3);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "update after query is NOT_INITIALIZED");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "recall after refused update keeps FIPS bytes");
    /* A second size query re-reports the length; the op stays live. */
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "re-init for double query");
    outLen = 0;
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, NULL_PTR, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32, "first query reports 32");
    outLen = 0;
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, NULL_PTR, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32, "second query reports 32");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "one-shot after double query completes");
    rv = f->C_DigestInit(dsess, NULL_PTR);
    CHECKC(rv == CKR_OK, "NULL mechanism with nothing active is OK");
    mech.mechanism = 0xDEADUL;
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_MECHANISM_INVALID, "bogus init is MECHANISM_INVALID");
    mech.mechanism = CKM_SHA_1;
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "SHA-1 init ok (multi-digest)");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 20 && memcmp(out, kWant1, 20) == 0,
           "SHA-1 one-shot FIPS bytes");
    mech.mechanism = CKM_SHA512;
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "SHA-512 init ok");
    bigLen = sizeof(big);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, big, &bigLen);
    CHECKC(rv == CKR_OK && bigLen == 64 && memcmp(big, kWant512, 64) == 0,
           "SHA-512 one-shot FIPS bytes");
    mech.mechanism = CKM_SHA256;
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "update without init is NOT_INITIALIZED");
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "final without init is NOT_INITIALIZED");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "multipart init ok");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OK, "multipart update one ok");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "bc", 2);
    CHECKC(rv == CKR_OK, "multipart update two ok");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OPERATION_ACTIVE, "one-shot over buffered is ACTIVE");
    /* The refused one-shot terminates the op (spec: every error
     * other than BUFFER_TOO_SMALL terminates); a re-init follows. */
    outLen = sizeof(out);
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "final after refused one-shot is NOT_INITIALIZED");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "re-init after termination ok");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "abc", 3);
    CHECKC(rv == CKR_OK, "update after re-init ok");
    outLen = sizeof(out);
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "multipart final FIPS bytes");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "update after final is NOT_INITIALIZED");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "init for final-query");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "abc", 3);
    CHECKC(rv == CKR_OK, "update for final-query");
    outLen = 0;
    rv = f->C_DigestFinal(dsess, NULL_PTR, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32, "final query reports 32");
    outLen = sizeof(out);
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "final after query completes with FIPS bytes");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "init for short final");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "abc", 3);
    CHECKC(rv == CKR_OK, "update for short final");
    outLen = 8;
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_BUFFER_TOO_SMALL && outLen == 32,
           "short final reports 32");
    /* A second short call re-reports the required length. */
    outLen = 8;
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_BUFFER_TOO_SMALL && outLen == 32,
           "second short final reports 32");
    outLen = sizeof(out);
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "final recall FIPS bytes");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "re-init after final");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32, "terminating one-shot");
    {
      /* C_DigestKey feeds the secret value exactly like an update:
       * digest-of-key equals digest-of-extracted-value. */
      CK_OBJECT_HANDLE dkey = 0;
      CK_OBJECT_CLASS dcls = CKO_SECRET_KEY;
      CK_KEY_TYPE dkt = CKK_AES;
      CK_ULONG dlen = 16;
      CK_BBOOL bFalse = CK_FALSE, bTrue = CK_TRUE;
      CK_BYTE kval[32];
      CK_BYTE d1[64], d2[64];
      CK_ULONG d1Len, d2Len;
      CK_MECHANISM dkgm;
      CK_ATTRIBUTE dtmpl[] = {
        { CKA_CLASS, &dcls, sizeof(dcls) },
        { CKA_KEY_TYPE, &dkt, sizeof(dkt) },
        { CKA_VALUE_LEN, &dlen, sizeof(dlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE vtmpl[] = {
        { CKA_VALUE, kval, sizeof(kval) }
      };
      dkgm.mechanism = CKM_AES_KEY_GEN;
      dkgm.pParameter = NULL_PTR;
      dkgm.ulParameterLen = 0;
      rv = f->C_GenerateKey(dsess, &dkgm, dtmpl, 6, &dkey);
      CHECKC(rv == CKR_OK && dkey != 0, "digest-key AES keygen ok");
      rv = f->C_DigestInit(dsess, &mech);
      CHECKC(rv == CKR_OK, "init for digest-key");
      rv = f->C_DigestKey(dsess, dkey);
      CHECKC(rv == CKR_OK, "digest-key feeds");
      d1Len = sizeof(d1);
      rv = f->C_DigestFinal(dsess, d1, &d1Len);
      CHECKC(rv == CKR_OK && d1Len == 32, "digest-key final ok");
      /* The op stays multipart-capable: key bytes mix with updates. */
      rv = f->C_DigestInit(dsess, &mech);
      CHECKC(rv == CKR_OK, "init for mixed feed");
      rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "pre", 3);
      CHECKC(rv == CKR_OK, "mixed update ok");
      rv = f->C_DigestKey(dsess, dkey);
      CHECKC(rv == CKR_OK, "mixed digest-key ok");
      rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "post", 4);
      CHECKC(rv == CKR_OK, "mixed trailing update ok");
      d2Len = sizeof(d2);
      rv = f->C_DigestFinal(dsess, d2, &d2Len);
      CHECKC(rv == CKR_OK && d2Len == 32, "mixed final ok");
      rv = f->C_GetAttributeValue(dsess, dkey, vtmpl, 1);
      CHECKC(rv == CKR_OK && vtmpl[0].ulValueLen == 16,
             "key value extracts");
      rv = f->C_DigestInit(dsess, &mech);
      CHECKC(rv == CKR_OK, "init for value comparison");
      rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "pre", 3);
      CHECKC(rv == CKR_OK, "comparison update ok");
      rv = f->C_DigestUpdate(dsess, kval, 16);
      CHECKC(rv == CKR_OK, "comparison value update ok");
      rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "post", 4);
      CHECKC(rv == CKR_OK, "comparison trailing update ok");
      d1Len = sizeof(d1);
      rv = f->C_DigestFinal(dsess, d1, &d1Len);
      CHECKC(rv == CKR_OK && d1Len == 32 &&
                 memcmp(d1, d2, 32) == 0,
             "digest-key equals digest-of-value");
      rv = f->C_DigestKey(dsess, dkey);
      CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
             "digest-key without init is NOT_INITIALIZED");
      rv = f->C_DigestInit(dsess, &mech);
      CHECKC(rv == CKR_OK, "init for bad-handle leg");
      rv = f->C_DigestKey(dsess, 0xFFFFFFFFUL);
      /* PKCS#11 v3.1 section 5.1.6; C_DigestKey (5.12.4) lists
       * CKR_KEY_HANDLE_INVALID, not CKR_OBJECT_HANDLE_INVALID. */
      CHECKC(rv == CKR_KEY_HANDLE_INVALID,
             "digest-key bad handle is KEY_HANDLE_INVALID");
      rv = f->C_DigestInit(dsess, &mech);
      CHECKC(rv == CKR_OK, "re-init after bad handle ok (terminated)");
      rv = f->C_DestroyObject(dsess, dkey);
      CHECKC(rv == CKR_OK, "digest key destroys");
      d1Len = sizeof(d1);
      rv = f->C_DigestFinal(dsess, d1, &d1Len);
      CHECKC(rv == CKR_OK && d1Len == 32, "cleanup final ok");
    }
    {
      /* The engine recipe requires empty digest params
       * (checkMechParams): a stray param byte is
       * MECHANISM_PARAM_INVALID (PKCS#11 v3.1 section 5.1.6: invalid
       * parameters supplied to the mechanism). */
      CK_MECHANISM bad;
      CK_BYTE param = 0;
      bad.mechanism = CKM_SHA256;
      bad.pParameter = &param;
      bad.ulParameterLen = 1;
      rv = f->C_DigestInit(dsess, &bad);
      if (!isProxy) {
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "SHA-256 with stray param is MECHANISM_PARAM_INVALID");
      } else {
        /* Init params are forwarded to the backend, whose
         * MECHANISM_PARAM_INVALID surfaces unchanged. */
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "proxied stray param surfaces backend PARAM_INVALID");
      }
    }
    rv = f->C_CloseSession(dsess);
    CHECKC(rv == CKR_OK, "digest session closes");
  }

  /* ---- SAME bytes via the routed Haskell-engine trampolines ----
   * Direct topology only: the shim exports no vendor trampolines. */
  pOpen = (fn_crypto_open)dlsym(handle, "haskoki_crypto_open");
  pClose = (fn_crypto_close)dlsym(handle, "haskoki_crypto_close");
  pInit = (fn_crypto_digest_init)dlsym(handle, "haskoki_crypto_digest_init");
  pDigest = (fn_crypto_digest)dlsym(handle, "haskoki_crypto_digest");
  if (!pOpen || !pClose || !pInit || !pDigest) {
    if (!isProxy) {
      CHECKR(0, "routed trampolines resolve");
    } else {
      printf("routed: skip: shim has no vendor trampolines\n");
    }
  } else {
    ctx = pOpen();
    CHECKR(ctx != NULL, "routed ctx opens");
    if (ctx != NULL) {
      rv = pInit(ctx, 1, CKM_SHA256, NULL_PTR, 0);
      CHECKR(rv == CKR_OK, "routed digest init ok");
      routedLen = sizeof(routed);
      rv = pDigest(ctx, 1, (CK_BYTE_PTR) "abc", 3, routed, &routedLen);
      CHECKR(rv == CKR_OK && routedLen == 32 && memcmp(routed, kWant, 32) == 0,
             "routed digest yields FIPS bytes");
      routedRan = (rv == CKR_OK && routedLen == 32);
      pClose(ctx);
    }
  }
  if (!isProxy && routedRan) {
    CHECKR(memcmp(out, routed, 32) == 0,
           "C-surface and routed bytes agree");
  }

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
  /* ---- login/logout are real ---- */
  {
    CK_SESSION_INFO sinfo;
    CK_TOKEN_INFO tinf;
    CK_SLOT_ID here = 0;
    {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        here = psl[0];
      }
    }
    rv = f->C_GetSessionInfo(sess, &sinfo);
    CHECKC(rv == CKR_OK && sinfo.state == CKS_RW_PUBLIC_SESSION,
           "pre-login state public");
    rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_OK, "user login ok");
    rv = f->C_GetSessionInfo(sess, &sinfo);
    CHECKC(rv == CKR_OK && sinfo.state == CKS_RW_USER_FUNCTIONS,
           "post-login state user");
    rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_USER_ALREADY_LOGGED_IN, "double login refused");
    rv = f->C_Logout(sess);
    CHECKC(rv == CKR_OK, "logout ok");
    rv = f->C_GetSessionInfo(sess, &sinfo);
    CHECKC(rv == CKR_OK && sinfo.state == CKS_RW_PUBLIC_SESSION,
           "post-logout state public");
    rv = f->C_Logout(sess);
    CHECKC(rv == CKR_USER_NOT_LOGGED_IN, "logout without login refused");
    rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "9999", 4);
    CHECKC(rv == CKR_PIN_INCORRECT, "wrong PIN incorrect");
    rv = f->C_GetTokenInfo(here, &tinf);
    CHECKC(rv == CKR_OK && (tinf.flags & CKF_USER_PIN_COUNT_LOW) != 0 &&
               (tinf.flags & CKF_USER_PIN_FINAL_TRY) == 0,
           "one miss shows count-low");
    rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_OK, "correct PIN after a miss");
    rv = f->C_GetTokenInfo(here, &tinf);
    CHECKC(rv == CKR_OK && (tinf.flags & CKF_USER_PIN_COUNT_LOW) == 0,
           "success clears count-low");
    rv = f->C_Logout(sess);
    CHECKC(rv == CKR_OK, "logout before visibility flip");
    {
      CK_OBJECT_CLASS klass = CKO_DATA;
      CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
      CK_OBJECT_HANDLE priv = 0;
      CK_BYTE buf[64];
      CK_ATTRIBUTE ptmpl[] = {
        { CKA_CLASS, &klass, sizeof(klass) },
        { CKA_TOKEN, &no, sizeof(no) },
        { CKA_PRIVATE, &yes, sizeof(yes) },
        { CKA_LABEL, "s3-priv", 7 },
      };
      CK_ATTRIBUTE ttmpl[] = {
        { CKA_CLASS, &klass, sizeof(klass) },
        { CKA_TOKEN, &yes, sizeof(yes) },
        { CKA_PRIVATE, &yes, sizeof(yes) },
        { CKA_LABEL, "s3-priv-tok", 11 },
      };
      CK_OBJECT_HANDLE tpriv = 0;
      CK_ATTRIBUTE g[] = { { CKA_LABEL, buf, sizeof(buf) } };
      rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
      CHECKC(rv == CKR_OK, "login for visibility flip");
      rv = f->C_CreateObject(sess, ptmpl, 4, &priv);
      CHECKC(rv == CKR_OK && priv != 0, "private created while logged in");
      if (!isProxy) {
        rv = f->C_CreateObject(sess, ttmpl, 4, &tpriv);
        CHECKC(rv == CKR_OK && tpriv != 0,
               "private token created while logged in");
      }
      rv = f->C_GetAttributeValue(sess, priv, g, 1);
      CHECKC(rv == CKR_OK && g[0].ulValueLen == 7 &&
                 memcmp(buf, "s3-priv", 7) == 0,
             "private readable while logged in");
      rv = f->C_Logout(sess);
      CHECKC(rv == CKR_OK, "logout hides private");
      rv = f->C_GetAttributeValue(sess, priv, g, 1);
      CHECKC(rv == CKR_OBJECT_HANDLE_INVALID, "private hidden on logout");
      rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
      CHECKC(rv == CKR_OK, "re-login after visibility flip");
      rv = f->C_GetAttributeValue(sess, priv, g, 1);
      CHECKC(rv == CKR_OBJECT_HANDLE_INVALID,
             "logout-killed handle stays dead after re-login");
      if (!isProxy) {
        {
          /* Session-destruction leg: logout destroys private
           * SESSION objects slot-wide, so the session label
           * re-finds nothing. */
          CK_OBJECT_HANDLE fresh[4];
          CK_ULONG nfresh = 4;
          CK_ATTRIBUTE match[] = { { CKA_LABEL, "s3-priv", 7 } };
          rv = f->C_FindObjectsInit(sess, match, 1);
          CHECKC(rv == CKR_OK, "re-find init after re-login");
          rv = f->C_FindObjects(sess, fresh, 4, &nfresh);
          CHECKC(rv == CKR_OK && nfresh == 0,
                 "session object destroyed on logout");
          rv = f->C_FindObjectsFinal(sess);
          CHECKC(rv == CKR_OK, "re-find final");
        }
        g[0].ulValueLen = sizeof(buf);
        rv = f->C_GetAttributeValue(sess, tpriv, g, 1);
        CHECKC(rv == CKR_OBJECT_HANDLE_INVALID,
               "token pre-logout binding died");
        {
          /* Token-lifetime leg: the private TOKEN object
           * survives logout; only its pre-logout binding died,
           * so it re-finds for a fresh handle. */
          CK_OBJECT_HANDLE tfresh[4];
          CK_ULONG ntfresh = 4;
          CK_ATTRIBUTE tmatch[] = { { CKA_LABEL, "s3-priv-tok", 11 } };
          rv = f->C_FindObjectsInit(sess, tmatch, 1);
          CHECKC(rv == CKR_OK, "token re-find init after re-login");
          rv = f->C_FindObjects(sess, tfresh, 4, &ntfresh);
          CHECKC(rv == CKR_OK && ntfresh == 1, "token re-find yields one");
          rv = f->C_FindObjectsFinal(sess);
          CHECKC(rv == CKR_OK, "token re-find final");
          tpriv = tfresh[0];
        }
        g[0].ulValueLen = sizeof(buf);
        rv = f->C_GetAttributeValue(sess, tpriv, g, 1);
        CHECKC(rv == CKR_OK && g[0].ulValueLen == 11 &&
                   memcmp(buf, "s3-priv-tok", 11) == 0,
               "token private readable again");
        rv = f->C_DestroyObject(sess, tpriv);
        CHECKC(rv == CKR_OK, "token private destroyed while logged in");
      } else {
        /* DIRECT-ONLY: the re-find tail pins haskoki logout
         * semantics (private session objects are destroyed
         * while token objects survive); proxied skips loud via
         * a diff-excluded topology notice (upstream
         * mingulov/pkcs11-proxy-ng#35 keeps proxied re-find
         * behavior version-dependent). The session stays
         * USER-logged-in for the assertions below. */
        printf("topology: DIRECT-ONLY visibility-flip tail (logout destruction semantics)\n");
      }
      rv = f->C_Logout(sess);
      CHECKC(rv == CKR_OK, "logout after visibility flip");
    }
    if (!isProxy) {
      /* Find-result retirement: a logout retires every find
       * cursor on the slot, so a sibling session's cached
       * handles never serve past the transition. */
      CK_SESSION_HANDLE vsess = 0;
      CK_OBJECT_CLASS ccls = CKO_DATA;
      CK_BBOOL cyes = CK_TRUE, cno = CK_FALSE;
      CK_OBJECT_HANDLE cobj = 0, got[4];
      CK_ULONG ngot = 4;
      CK_ATTRIBUTE ctmpl[] = {
        { CKA_CLASS, &ccls, sizeof(ccls) },
        { CKA_TOKEN, &cno, sizeof(cno) },
        { CKA_PRIVATE, &cyes, sizeof(cyes) },
        { CKA_LABEL, "cursor-pin", 10 },
      };
      CK_ATTRIBUTE cmatch[] = { { CKA_LABEL, "cursor-pin", 10 } };
      rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
      CHECKC(rv == CKR_OK, "login for cursor retirement");
      rv = f->C_CreateObject(sess, ctmpl, 4, &cobj);
      CHECKC(rv == CKR_OK && cobj != 0, "cursor pin object created");
      rv = f->C_OpenSession(here, CKF_RW_SESSION | CKF_SERIAL_SESSION,
                            NULL_PTR, NULL_PTR, &vsess);
      CHECKC(rv == CKR_OK && vsess != 0, "sibling session for cursor check");
      rv = f->C_FindObjectsInit(sess, cmatch, 1);
      CHECKC(rv == CKR_OK, "caller find init before logout");
      rv = f->C_FindObjectsInit(vsess, cmatch, 1);
      CHECKC(rv == CKR_OK, "sibling find init before logout");
      rv = f->C_Logout(sess);
      CHECKC(rv == CKR_OK, "logout retires slot cursors");
      ngot = 4;
      rv = f->C_FindObjects(sess, got, 4, &ngot);
      CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
             "caller cursor retired on logout");
      ngot = 4;
      rv = f->C_FindObjects(vsess, got, 4, &ngot);
      CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
             "sibling cursor retired on logout");
      rv = f->C_CloseSession(vsess);
      CHECKC(rv == CKR_OK, "sibling session closed");
    } else {
      printf("topology: DIRECT-ONLY cursor-retirement leg (sibling find cursors)\n");
    }
    rv = f->C_Login(sess, CKU_SO, (CK_UTF8CHAR_PTR) "5678", 4);
    CHECKC(rv == CKR_OK, "SO login ok");
    rv = f->C_GetSessionInfo(sess, &sinfo);
    CHECKC(rv == CKR_OK && sinfo.state == CKS_RW_SO_FUNCTIONS,
           "SO session state");
    {
      CK_SESSION_HANDLE rosess = 0;
      rv = f->C_OpenSession(here, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR,
                            &rosess);
      CHECKC(rv == CKR_SESSION_READ_WRITE_SO_EXISTS, "RO session refused while the SO is logged in");
    }
    rv = f->C_Logout(sess);
    CHECKC(rv == CKR_OK, "SO logout ok");
    {
      CK_SESSION_HANDLE rosess = 0;
      rv = f->C_OpenSession(here, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR,
                            &rosess);
      CHECKC(rv == CKR_OK && rosess != 0, "RO session for SO refusal");
      rv = f->C_Login(rosess, CKU_SO, (CK_UTF8CHAR_PTR) "5678", 4);
      CHECKC(rv == CKR_SESSION_READ_ONLY_EXISTS, "SO on RO refused");
      rv = f->C_Login(sess, CKU_SO, (CK_UTF8CHAR_PTR) "5678", 4);
      CHECKC(rv == CKR_SESSION_READ_ONLY_EXISTS, "SO with RO open refused");
      rv = f->C_CloseSession(rosess);
      CHECKC(rv == CKR_OK, "RO session closed");
    }
    rv = f->C_Login(sess, CKU_CONTEXT_SPECIFIC, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_USER_NOT_LOGGED_IN, "context login needs a user login");
    rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_OK, "user login for context re-auth");
    rv = f->C_Login(sess, CKU_CONTEXT_SPECIFIC, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "context re-auth needs an active op");
    {
      /* Context grants bind by uniqueness: a merely active plain
       * digest no longer qualifies - the scratch session must
       * hold exactly one pending always-authenticate operation.
       * The op and the re-auth live on the scratch session so
       * the main session stays clean; closing the scratch
       * session drops them. */
      CK_SESSION_HANDLE csess = 0;
      CK_MECHANISM dmech = { CKM_SHA256, NULL_PTR, 0 };
      CK_MECHANISM hmech = { CKM_SHA256_HMAC, NULL_PTR, 0 };
      CK_OBJECT_CLASS scls = CKO_SECRET_KEY;
      CK_KEY_TYPE gkt = CKK_GENERIC_SECRET;
      CK_BBOOL bTrue = CK_TRUE, bFalse = CK_FALSE;
      CK_BYTE kval[32];
      CK_OBJECT_HANDLE akey = 0;
      CK_ATTRIBUTE atmpl[] = {
        { CKA_CLASS, &scls, sizeof(scls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_VALUE, kval, sizeof(kval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_PRIVATE, &bTrue, sizeof(bTrue) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_ALWAYS_AUTHENTICATE, &bTrue, sizeof(bTrue) },
      };
      memset(kval, 0x6B, sizeof(kval));
      rv = f->C_OpenSession(here, CKF_RW_SESSION | CKF_SERIAL_SESSION,
                            NULL_PTR, NULL_PTR, &csess);
      CHECKC(rv == CKR_OK && csess != 0, "scratch session for re-auth");
      rv = f->C_DigestInit(csess, &dmech);
      CHECKC(rv == CKR_OK, "digest init for context re-auth");
      rv = f->C_Login(csess, CKU_CONTEXT_SPECIFIC, (CK_UTF8CHAR_PTR) "1234", 4);
      CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
             "plain digest does not grant context");
      rv = f->C_CreateObject(csess, atmpl, 7, &akey);
      CHECKC(rv == CKR_OK && akey != 0, "always-auth key mints");
      rv = f->C_SignInit(csess, &hmech, akey);
      CHECKC(rv == CKR_OK, "marked sign init for context re-auth");
      rv = f->C_Login(csess, CKU_CONTEXT_SPECIFIC, (CK_UTF8CHAR_PTR) "1234", 4);
      CHECKC(rv == CKR_OK, "context re-auth ok");
      rv = f->C_GetSessionInfo(csess, &sinfo);
      CHECKC(rv == CKR_OK && sinfo.state == CKS_RW_USER_FUNCTIONS,
             "context session shows user functions");
      rv = f->C_CloseSession(csess);
      CHECKC(rv == CKR_OK, "scratch session closed");
    }
    rv = f->C_Logout(sess);
    CHECKC(rv == CKR_OK, "logout after context ok");
    rv = f->C_Login(sess, 99, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_USER_TYPE_INVALID, "bogus user type invalid");
    rv = f->C_Login(sess, CKU_USER, NULL_PTR, 0);
    CHECKC(rv == CKR_PIN_INCORRECT, "empty PIN incorrect");
    /* SO lockout last: three misses lock the role (user flows
     * elsewhere in this run are unaffected). */
    rv = f->C_Login(sess, CKU_SO, (CK_UTF8CHAR_PTR) "bad1", 4);
    CHECKC(rv == CKR_PIN_INCORRECT, "SO miss one");
    rv = f->C_Login(sess, CKU_SO, (CK_UTF8CHAR_PTR) "bad2", 4);
    CHECKC(rv == CKR_PIN_INCORRECT, "SO miss two");
    rv = f->C_Login(sess, CKU_SO, (CK_UTF8CHAR_PTR) "bad3", 4);
    CHECKC(rv == CKR_PIN_LOCKED, "SO miss three locks");
    rv = f->C_Login(sess, CKU_SO, (CK_UTF8CHAR_PTR) "5678", 4);
    CHECKC(rv == CKR_PIN_LOCKED, "locked SO stays locked");
    rv = f->C_GetTokenInfo(here, &tinf);
    CHECKC(rv == CKR_OK && (tinf.flags & CKF_SO_PIN_LOCKED) != 0,
           "token shows SO locked");
  }
  /* ---- keygen is real: AES + RSA pair on a real
   * session, both topologies (public session objects: no login
   * dependence) ---- */
  {
    CK_SESSION_HANDLE ksess = 0;
    CK_OBJECT_CLASS cls;
    CK_KEY_TYPE kt;
    CK_ULONG vlen;
    CK_BBOOL bFalse = CK_FALSE;
    CK_BBOOL bTrue = CK_TRUE;
    CK_OBJECT_HANDLE key = 0, key2 = 0, pub = 0, priv = 0;
    CK_ULONG rlen;
    CK_OBJECT_CLASS rcls;
    CK_ATTRIBUTE get[1];
    CK_MECHANISM kgm;
    rv = f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &ksess);
    if (rv == CKR_SLOT_ID_INVALID) {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                              NULL_PTR, NULL_PTR, &ksess);
      }
    }
    CHECKC(rv == CKR_OK && ksess != 0, "keygen session opens");
    cls = CKO_SECRET_KEY;
    kt = CKK_AES;
    vlen = 16;
    {
      CK_BYTE val1[16];
      CK_BYTE val2[16];
      CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &cls, sizeof(cls) },
        { CKA_KEY_TYPE, &kt, sizeof(kt) },
        { CKA_VALUE_LEN, &vlen, sizeof(vlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_PRIVATE, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      kgm.mechanism = CKM_AES_KEY_GEN;
      kgm.pParameter = NULL_PTR;
      kgm.ulParameterLen = 0;
      rv = f->C_GenerateKey(ksess, NULL_PTR, tmpl, 6, &key);
      CHECKC(rv == CKR_ARGUMENTS_BAD, "GenerateKey NULL mech refused");
      rv = f->C_GenerateKey(ksess, &kgm, tmpl, 6, NULL_PTR);
      CHECKC(rv == CKR_ARGUMENTS_BAD, "GenerateKey NULL handle refused");
      rv = f->C_GenerateKey(ksess, &kgm, tmpl, 6, &key);
      CHECKC(rv == CKR_OK && key != 0, "AES-128 keygen ok");
      get[0].type = CKA_VALUE_LEN;
      get[0].pValue = &rlen;
      get[0].ulValueLen = sizeof(rlen);
      rv = f->C_GetAttributeValue(ksess, key, get, 1);
      CHECKC(rv == CKR_OK && rlen == 16, "genned key VALUE_LEN 16");
      get[0].type = CKA_VALUE;
      get[0].pValue = val1;
      get[0].ulValueLen = sizeof(val1);
      rv = f->C_GetAttributeValue(ksess, key, get, 1);
      CHECKC(rv == CKR_OK && get[0].ulValueLen == 16, "genned key VALUE reads");
      rv = f->C_GenerateKey(ksess, &kgm, tmpl, 6, &key2);
      CHECKC(rv == CKR_OK && key2 != 0 && key2 != key, "second AES keygen ok");
      get[0].type = CKA_VALUE;
      get[0].pValue = val2;
      get[0].ulValueLen = sizeof(val2);
      rv = f->C_GetAttributeValue(ksess, key2, get, 1);
      CHECKC(rv == CKR_OK && memcmp(val1, val2, 16) != 0,
             "two keygens differ (fresh randomness)");
      key2 = 0;
      vlen = 15;
      rv = f->C_GenerateKey(ksess, &kgm, tmpl, 6, &key2);
      CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID, "AES-15 refused");
      CHECKC(key2 == 0, "refused keygen writes no handle");
      rv = f->C_GenerateKey(ksess, &kgm, tmpl, 2, &key2);
      CHECKC(rv == CKR_TEMPLATE_INCOMPLETE, "missing VALUE_LEN incomplete");
    }
    /* RSA pairgen is real (spec real: tested): the pair
     * lands with distinct handles, honest classes, and stamped
     * components (256-byte modulus, default exponent).
     * Out-of-window sizes refuse without writing handles. */
    {
      CK_OBJECT_CLASS pcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS scls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE rkt = CKK_RSA;
      CK_ULONG bits = 2048;
      CK_ULONG rbits = 0;
      CK_BYTE ebuf[8];
      static CK_BYTE mod[256];
      CK_ATTRIBUTE pubT[] = {
        { CKA_CLASS, &pcls, sizeof(pcls) },
        { CKA_KEY_TYPE, &rkt, sizeof(rkt) },
        { CKA_MODULUS_BITS, &bits, sizeof(bits) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE privT[] = {
        { CKA_CLASS, &scls, sizeof(scls) },
        { CKA_KEY_TYPE, &rkt, sizeof(rkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      pub = 0;
      priv = 0;
      kgm.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;
      kgm.pParameter = NULL_PTR;
      kgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(ksess, &kgm, pubT, 4, privT, 3, &pub, &priv);
      CHECKC(rv == CKR_OK && pub != 0 && priv != 0 && pub != priv,
             "RSA pair ok with distinct handles");
      get[0].type = CKA_CLASS;
      get[0].pValue = &rcls;
      get[0].ulValueLen = sizeof(rcls);
      rv = f->C_GetAttributeValue(ksess, pub, get, 1);
      CHECKC(rv == CKR_OK && rcls == CKO_PUBLIC_KEY,
             "RSA pair pub class reads");
      get[0].type = CKA_MODULUS;
      get[0].pValue = mod;
      get[0].ulValueLen = sizeof(mod);
      rv = f->C_GetAttributeValue(ksess, pub, get, 1);
      CHECKC(rv == CKR_OK && get[0].ulValueLen == 256,
             "RSA pair modulus reads 256 bytes");
      get[0].type = CKA_PUBLIC_EXPONENT;
      get[0].pValue = ebuf;
      get[0].ulValueLen = sizeof(ebuf);
      rv = f->C_GetAttributeValue(ksess, pub, get, 1);
      CHECKC(rv == CKR_OK && get[0].ulValueLen == 3 && ebuf[0] == 1 &&
                 ebuf[1] == 0 && ebuf[2] == 1,
             "RSA pair default exponent reads 65537");
      get[0].type = CKA_MODULUS_BITS;
      get[0].pValue = &rbits;
      get[0].ulValueLen = sizeof(rbits);
      rv = f->C_GetAttributeValue(ksess, pub, get, 1);
      CHECKC(rv == CKR_OK && rbits == 2048,
             "RSA pair modulus bits read 2048");
      get[0].type = CKA_MODULUS_BITS;
      get[0].pValue = &rbits;
      get[0].ulValueLen = sizeof(rbits);
      rv = f->C_GetAttributeValue(ksess, priv, get, 1);
      CHECKC(rv == CKR_ATTRIBUTE_TYPE_INVALID &&
                 get[0].ulValueLen == CK_UNAVAILABLE_INFORMATION,
             "RSA private modulus bits invalid");
      bits = 512;
      pub = 0;
      priv = 0;
      rv = f->C_GenerateKeyPair(ksess, &kgm, pubT, 4, privT, 3, &pub, &priv);
      CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID, "RSA-512 refused");
      CHECKC(pub == 0 && priv == 0, "refused pairgen writes no handles");
    }
    /* EC P-256 pairgen is real (spec real: tested): the pair
     * lands with distinct handles, honest classes, and private
     * material; the sign section below proves it signs. */
    {
      static const CK_BYTE p256oid[] = {
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
      };
      CK_OBJECT_CLASS pcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS scls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE ekt = CKK_EC;
      CK_ATTRIBUTE pubT[] = {
        { CKA_CLASS, &pcls, sizeof(pcls) },
        { CKA_KEY_TYPE, &ekt, sizeof(ekt) },
        { CKA_EC_PARAMS, (CK_VOID_PTR) p256oid, sizeof(p256oid) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_PRIVATE, &bFalse, sizeof(bFalse) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE privT[] = {
        { CKA_CLASS, &scls, sizeof(scls) },
        { CKA_KEY_TYPE, &ekt, sizeof(ekt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_PRIVATE, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      CK_ULONG vlen2 = 0;
      pub = 0;
      priv = 0;
      kgm.mechanism = CKM_EC_KEY_PAIR_GEN;
      kgm.pParameter = NULL_PTR;
      kgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(ksess, NULL_PTR, pubT, 6, privT, 6,
                                &pub, &priv);
      CHECKC(rv == CKR_ARGUMENTS_BAD, "GenerateKeyPair NULL mech refused");
      rv = f->C_GenerateKeyPair(ksess, &kgm, pubT, 6, privT, 6, &pub, &priv);
      CHECKC(rv == CKR_OK && pub != 0 && priv != 0 && pub != priv,
             "EC P-256 pair ok with distinct handles");
      get[0].type = CKA_CLASS;
      get[0].pValue = &rcls;
      get[0].ulValueLen = sizeof(rcls);
      rv = f->C_GetAttributeValue(ksess, pub, get, 1);
      CHECKC(rv == CKR_OK && rcls == CKO_PUBLIC_KEY, "EC pair pub class reads");
      rv = f->C_GetAttributeValue(ksess, priv, get, 1);
      CHECKC(rv == CKR_OK && rcls == CKO_PRIVATE_KEY,
             "EC pair priv class reads");
      get[0].type = CKA_VALUE;
      get[0].pValue = NULL_PTR;
      get[0].ulValueLen = 0;
      rv = f->C_GetAttributeValue(ksess, priv, get, 1);
      vlen2 = get[0].ulValueLen;
      CHECKC(rv == CKR_OK && vlen2 == 32,
             "EC pair priv value is the raw scalar");
    }
    rv = f->C_CloseSession(ksess);
    CHECKC(rv == CKR_OK, "keygen session closes");
  }
  /* ---- sign/verify are real: ECDSA + HMAC one-shot
   * and multipart on a real session, both topologies ---- */
  {
    static const CK_BYTE p256oid[] = {
      0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
    };
    CK_SESSION_HANDLE ssess = 0;
    CK_OBJECT_CLASS pcls = CKO_PUBLIC_KEY;
    CK_OBJECT_CLASS scls = CKO_PRIVATE_KEY;
    CK_OBJECT_CLASS ckcls = CKO_SECRET_KEY;
    CK_KEY_TYPE ekt = CKK_EC;
    CK_KEY_TYPE gkt = CKK_GENERIC_SECRET;
    CK_ULONG vlen = 16;
    CK_BBOOL bFalse = CK_FALSE;
    CK_BBOOL bTrue = CK_TRUE;
    CK_OBJECT_HANDLE pub = 0, priv = 0, hmkey = 0;
    CK_BYTE sig[128];
    CK_ULONG sigLen;
    CK_MECHANISM kgm;
    CK_MECHANISM sm;
    CK_MECHANISM hm;
    CK_MECHANISM gm;
    CK_ULONG gpar = 16;
    rv = f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &ssess);
    if (rv == CKR_SLOT_ID_INVALID) {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                              NULL_PTR, NULL_PTR, &ssess);
      }
    }
    CHECKC(rv == CKR_OK && ssess != 0, "sign session opens");
    {
      CK_ATTRIBUTE pubT[] = {
        { CKA_CLASS, &pcls, sizeof(pcls) },
        { CKA_KEY_TYPE, &ekt, sizeof(ekt) },
        { CKA_EC_PARAMS, (CK_VOID_PTR) p256oid, sizeof(p256oid) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE privT[] = {
        { CKA_CLASS, &scls, sizeof(scls) },
        { CKA_KEY_TYPE, &ekt, sizeof(ekt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        /* Absent usage flags default true at keygen; the
         * sign-only refusal leg needs an explicit false. */
        { CKA_VERIFY, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE htmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_VALUE_LEN, &vlen, sizeof(vlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      sm.mechanism = CKM_ECDSA_SHA256;
      sm.pParameter = NULL_PTR;
      sm.ulParameterLen = 0;
      kgm.mechanism = CKM_EC_KEY_PAIR_GEN;
      kgm.pParameter = NULL_PTR;
      kgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(ssess, &kgm, pubT, 5, privT, 5,
                                &pub, &priv);
      CHECKC(rv == CKR_OK && pub != 0 && priv != 0, "sign EC pair mints");
      hm.mechanism = CKM_GENERIC_SECRET_KEY_GEN;
      hm.pParameter = NULL_PTR;
      hm.ulParameterLen = 0;
      rv = f->C_GenerateKey(ssess, &hm, htmpl, 6, &hmkey);
      CHECKC(rv == CKR_OK && hmkey != 0, "sign HMAC key mints");
    }
    /* ECDSA one-shot + edges. */
    sigLen = sizeof(sig);
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, sig, &sigLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "sign without init is NOT_INITIALIZED");
    rv = f->C_SignInit(ssess, NULL_PTR, priv);
    CHECKC(rv == CKR_OK, "SignInit NULL mech with nothing active");
    rv = f->C_SignInit(ssess, &sm, 9999);
    /* PKCS#11 v3.1 section 5.1.6: an unknown key handle at init is
     * CKR_KEY_HANDLE_INVALID (the init return lists carry it). */
    CHECKC(rv == CKR_KEY_HANDLE_INVALID, "SignInit bad key refused");
    rv = f->C_SignInit(ssess, &sm, pub);
    CHECKC(rv == CKR_KEY_FUNCTION_NOT_PERMITTED,
           "SignInit with verify-only key refused");
    rv = f->C_SignInit(ssess, &sm, priv);
    CHECKC(rv == CKR_OK, "ECDSA SignInit ok");
    rv = f->C_SignInit(ssess, &sm, priv);
    CHECKC(rv == CKR_OPERATION_ACTIVE, "second SignInit is ACTIVE");
    sigLen = 0;
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, NULL_PTR, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 64,
           "sign size query reports raw length");
    /* The query leaves the op live: the follow-up one-shot signs. */
    sigLen = sizeof(sig);
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, sig, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 64,
           "one-shot after query yields raw bytes");
    rv = f->C_SignInit(ssess, &sm, priv);
    CHECKC(rv == CKR_OK, "re-init after one-shot");
    sigLen = 10;
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, sig, &sigLen);
    CHECKC(rv == CKR_BUFFER_TOO_SMALL && sigLen == 64,
           "short sign buffer reports raw length");
    sigLen = sizeof(sig);
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, sig, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 64,
           "one-shot sign yields raw bytes");
    /* ECDSA verify one-shot + tamper. */
    rv = f->C_Verify(ssess, (CK_BYTE_PTR) "abc", 3, sig, sigLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "verify without init is NOT_INITIALIZED");
    rv = f->C_VerifyInit(ssess, &sm, priv);
    CHECKC(rv == CKR_KEY_FUNCTION_NOT_PERMITTED,
           "VerifyInit with sign-only key refused");
    rv = f->C_VerifyInit(ssess, &sm, pub);
    CHECKC(rv == CKR_OK, "ECDSA VerifyInit ok");
    rv = f->C_Verify(ssess, (CK_BYTE_PTR) "abc", 3, sig, sigLen);
    CHECKC(rv == CKR_OK, "ECDSA verify ok");
    rv = f->C_VerifyInit(ssess, &sm, pub);
    CHECKC(rv == CKR_OK, "re-init for tamper");
    sig[((size_t) sigLen) - 1] ^= 0xFF;
    rv = f->C_Verify(ssess, (CK_BYTE_PTR) "abc", 3, sig, sigLen);
    CHECKC(rv == CKR_SIGNATURE_INVALID, "tampered ECDSA refused");
    /* Explicit DER encoding stays available on request (our
     * vendor params convention), direct and proxied alike: init
     * params are forwarded to the backend, so the one-shot Sign
     * below terminates the op in both topologies. */
    {
      CK_MECHANISM dsm;
      CK_BYTE derp[] = { 'D', 'E', 'R' };
      dsm.mechanism = CKM_ECDSA_SHA256;
      dsm.pParameter = derp;
      dsm.ulParameterLen = sizeof(derp);
      rv = f->C_SignInit(ssess, &dsm, priv);
      if (!isProxy) {
        CHECKC(rv == CKR_OK, "DER SignInit ok");
        sigLen = sizeof(sig);
        rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, sig, &sigLen);
        CHECKC(rv == CKR_OK && sigLen > 64 && sigLen <= 72 && sig[0] == 0x30,
               "explicit DER yields DER bytes");
      } else {
        /* Init params are forwarded to the backend, so the vendor
         * DER convention works through the proxy exactly as direct
         * (v0.2.0 refused shim-side with PARAM_INVALID). */
        CHECKC(rv == CKR_OK, "proxied DER SignInit ok");
        sigLen = sizeof(sig);
        rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, sig, &sigLen);
        CHECKC(rv == CKR_OK && sigLen > 64 && sigLen <= 72 && sig[0] == 0x30,
               "proxied explicit DER yields DER bytes");
      }
    }
    /* ECDSA multipart. */
    rv = f->C_SignUpdate(ssess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "sign update without init refused");
    rv = f->C_SignFinal(ssess, sig, &sigLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "sign final without init refused");
    rv = f->C_SignInit(ssess, &sm, priv);
    CHECKC(rv == CKR_OK, "multipart sign init ok");
    rv = f->C_SignUpdate(ssess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OK, "multipart sign update one ok");
    rv = f->C_SignUpdate(ssess, (CK_BYTE_PTR) "bc", 2);
    CHECKC(rv == CKR_OK, "multipart sign update two ok");
    sigLen = sizeof(sig);
    rv = f->C_SignFinal(ssess, sig, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 64,
           "multipart sign final yields raw");
    /* Final size query preserves the staged signature. */
    rv = f->C_SignInit(ssess, &sm, priv);
    CHECKC(rv == CKR_OK, "sign init for final-query");
    rv = f->C_SignUpdate(ssess, (CK_BYTE_PTR) "abc", 3);
    CHECKC(rv == CKR_OK, "sign update for final-query");
    sigLen = 0;
    rv = f->C_SignFinal(ssess, NULL_PTR, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 64,
           "sign final query reports raw length");
    sigLen = sizeof(sig);
    rv = f->C_SignFinal(ssess, sig, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 64,
           "sign final after query yields raw bytes");
    rv = f->C_VerifyUpdate(ssess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "verify update without init refused");
    rv = f->C_VerifyInit(ssess, &sm, pub);
    CHECKC(rv == CKR_OK, "multipart verify init ok");
    rv = f->C_VerifyUpdate(ssess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OK, "multipart verify update one ok");
    rv = f->C_VerifyUpdate(ssess, (CK_BYTE_PTR) "bc", 2);
    CHECKC(rv == CKR_OK, "multipart verify update two ok");
    rv = f->C_VerifyFinal(ssess, sig, sigLen);
    CHECKC(rv == CKR_OK, "multipart verify final ok");
    /* HMAC one-shot + GENERAL truncation. */
    hm.mechanism = CKM_SHA256_HMAC;
    hm.pParameter = NULL_PTR;
    hm.ulParameterLen = 0;
    rv = f->C_SignInit(ssess, &hm, hmkey);
    CHECKC(rv == CKR_OK, "HMAC SignInit ok");
    sigLen = sizeof(sig);
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "Hi There", 8, sig, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 32, "HMAC sign yields 32 bytes");
    rv = f->C_VerifyInit(ssess, &hm, hmkey);
    CHECKC(rv == CKR_OK, "HMAC VerifyInit ok");
    rv = f->C_Verify(ssess, (CK_BYTE_PTR) "Hi There", 8, sig, sigLen);
    CHECKC(rv == CKR_OK, "HMAC verify ok");
    /* Key-type matrix: wrong-typed keys refuse INCONSISTENT. */
    {
      CK_KEY_TYPE aakt = CKK_AES;
      CK_ULONG avlen = 16;
      CK_ATTRIBUTE atmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &aakt, sizeof(aakt) },
        { CKA_VALUE_LEN, &avlen, sizeof(avlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM agm, cm;
      CK_BYTE iv[16] = { 0 };
      CK_OBJECT_HANDLE aeskey = 0;
      agm.mechanism = CKM_AES_KEY_GEN;
      agm.pParameter = NULL_PTR;
      agm.ulParameterLen = 0;
      rv = f->C_GenerateKey(ssess, &agm, atmpl, 6, &aeskey);
      CHECKC(rv == CKR_OK && aeskey != 0, "matrix AES key mints");
      rv = f->C_SignInit(ssess, &hm, aeskey);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "HMAC SignInit with AES key refused");
      cm.mechanism = CKM_AES_CBC;
      cm.pParameter = iv;
      cm.ulParameterLen = sizeof(iv);
      rv = f->C_EncryptInit(ssess, &cm, hmkey);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "AES-CBC EncryptInit with generic key refused");
    }
    /* Per-digest HMAC key types serve their own mechanism only. */
    {
      CK_KEY_TYPE h256kt = CKK_SHA256_HMAC, h512kt = CKK_SHA512_HMAC;
      CK_BYTE hval[32] = { 0 };
      CK_OBJECT_HANDLE h256 = 0, h512 = 0;
      CK_ATTRIBUTE ht[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &h256kt, sizeof(h256kt) },
        { CKA_VALUE, hval, sizeof(hval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) }
      };
      rv = f->C_CreateObject(ssess, ht, 5, &h256);
      CHECKC(rv == CKR_OK && h256 != 0, "SHA256-HMAC key imports");
      ht[1].pValue = &h512kt;
      rv = f->C_CreateObject(ssess, ht, 5, &h512);
      CHECKC(rv == CKR_OK && h512 != 0, "SHA512-HMAC key imports");
      rv = f->C_SignInit(ssess, &hm, h256);
      CHECKC(rv == CKR_OK, "HMAC SignInit with matching HMAC key ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "x", 1, sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 32, "matching HMAC key signs");
      rv = f->C_SignInit(ssess, &hm, h512);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "HMAC SignInit with mismatched HMAC key refused");
    }
    /* HOTP matrix row: CKK_HOTP keys only; RFC 4226 vector 0. */
    {
      CK_KEY_TYPE hotpkt = CKK_HOTP;
      CK_BYTE hotpval[20] = { '1','2','3','4','5','6','7','8','9','0',
                                 '1','2','3','4','5','6','7','8','9','0' };
      CK_OBJECT_HANDLE hotpk = 0;
      CK_ATTRIBUTE hott[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &hotpkt, sizeof(hotpkt) },
        { CKA_VALUE, hotpval, sizeof(hotpval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM hotpm;
      /* Standard CK_OTP_PARAMS (PKCS#11 6.53.7.1): CK_OTP_COUNTER is
       * 8 bytes big-endian; CK_OTP_OUTPUT_LENGTH is a CK_ULONG. */
      CK_BYTE hotpctr[8] = { 0,0,0,0,0,0,0,0 };
      CK_BYTE hotpctr1[8] = { 0,0,0,0,0,0,0,1 };
      CK_ULONG hotplen8 = 8;
      CK_OTP_PARAM hotpent[2];
      CK_OTP_PARAMS hotpp;
      hotpent[0].type = CK_OTP_COUNTER;
      hotpent[0].pValue = hotpctr;
      hotpent[0].ulValueLen = sizeof(hotpctr);
      hotpent[1].type = CK_OTP_OUTPUT_LENGTH;
      hotpent[1].pValue = &hotplen8;
      hotpent[1].ulValueLen = sizeof(hotplen8);
      hotpp.pParams = hotpent;
      hotpp.ulCount = 1;
      rv = f->C_CreateObject(ssess, hott, 6, &hotpk);
      CHECKC(rv == CKR_OK && hotpk != 0, "HOTP key imports");
      hotpm.mechanism = CKM_HOTP;
      hotpm.pParameter = &hotpp;
      hotpm.ulParameterLen = sizeof(hotpp);
      if (!isProxy) {
        CK_BYTE_PTR digits = NULL_PTR;
        int otpOk = 0;
        rv = f->C_SignInit(ssess, &hotpm, hmkey);
        CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
               "HOTP SignInit with generic key refused");
        rv = f->C_SignInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_OK, "HOTP SignInit with HOTP key ok");
        sigLen = 0;
        rv = f->C_Sign(ssess, (CK_BYTE_PTR) "", 0, NULL_PTR, &sigLen);
        CHECKC(rv == CKR_OK && sigLen == 46,
               "HOTP size query is the info struct");
        sigLen = sizeof(sig);
        rv = f->C_Sign(ssess, (CK_BYTE_PTR) "", 0, sig, &sigLen);
        otpOk = rv == CKR_OK && otp_info_ok(sig, sigLen, "755224", 6);
        CHECKC(otpOk, "HOTP counter 0 yields 755224 in CK_OTP_SIGNATURE_INFO");
        digits = otpOk ? ((CK_OTP_SIGNATURE_INFO *)sig)->pParams->pValue
                       : NULL_PTR;
        rv = f->C_VerifyInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_OK, "HOTP VerifyInit with HOTP key ok");
        rv = f->C_Verify(ssess, (CK_BYTE_PTR) "", 0, digits, 6);
        CHECKC(rv == CKR_OK, "HOTP verify of its own digits ok");
        /* A code of another length than the asked one. */
        rv = f->C_VerifyInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_OK, "HOTP VerifyInit again");
        rv = f->C_Verify(ssess, (CK_BYTE_PTR) "", 0, digits, 5);
        CHECKC(rv == CKR_SIGNATURE_LEN_RANGE, "HOTP code of 5 digits rv=0x%lx",
               (unsigned long)rv);
        /* C_SignFinal answers the struct too. */
        rv = f->C_SignInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_OK, "HOTP SignInit for final ok");
        sigLen = 0;
        rv = f->C_SignFinal(ssess, NULL_PTR, &sigLen);
        CHECKC(rv == CKR_OK && sigLen == 46,
               "HOTP final size query is the info struct");
        sigLen = sizeof(sig);
        rv = f->C_SignFinal(ssess, sig, &sigLen);
        CHECKC(rv == CKR_OK && otp_info_ok(sig, sigLen, "755224", 6),
               "HOTP final yields the info struct");
        /* RFC 4226 vector 1 with an 8-digit output-length entry:
         * the 31-bit value 1094287082 gives "94287082". */
        hotpent[0].pValue = hotpctr1;
        hotpp.ulCount = 2;
        rv = f->C_SignInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_OK, "HOTP SignInit with counter 1 and 8 digits ok");
        sigLen = sizeof(sig);
        rv = f->C_Sign(ssess, (CK_BYTE_PTR) "", 0, sig, &sigLen);
        CHECKC(rv == CKR_OK && otp_info_ok(sig, sigLen, "94287082", 8),
               "HOTP counter 1, 8 digits yields 94287082");
        /* Verify needs the counter (6.53.9.3): the counter-free array
         * (output length only) refuses, and so does sign, since this
         * stateless profile keeps no token counter. */
        hotpp.pParams = &hotpent[1];
        hotpp.ulCount = 1;
        rv = f->C_VerifyInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "HOTP VerifyInit without a counter refused rv=0x%lx", (unsigned long)rv);
        rv = f->C_SignInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "HOTP SignInit without a counter refused rv=0x%lx", (unsigned long)rv);
        /* A short counter and an empty array refuse. */
        hotpp.pParams = hotpent;
        hotpent[0].ulValueLen = 4;
        rv = f->C_SignInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "HOTP 4-byte counter refused rv=0x%lx", (unsigned long)rv);
        hotpent[0].ulValueLen = sizeof(hotpctr);
        hotpp.ulCount = 0;
        rv = f->C_SignInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "HOTP empty CK_OTP_PARAMS refused rv=0x%lx", (unsigned long)rv);
        /* Decoder guards over the real struct. Each shape refuses at
         * init for sign and verify; none may reach the recipe. */
        {
          /* The pre-v0.5 hotp-params/1 image (counter 1, 6 digits,
           * both u64 big-endian) is no longer a caller format. */
          CK_BYTE oldimg[16] = { 0,0,0,0,0,0,0,1, 0,0,0,0,0,0,0,6 };
          CK_MECHANISM oldm = { CKM_HOTP, oldimg, sizeof(oldimg) };
          CK_ULONG len4 = 4, len9 = 9;
          CK_OTP_PARAM many[9];
          CK_ULONG k;
          rv = f->C_SignInit(ssess, &oldm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP old 16-byte image refused for sign rv=0x%lx", (unsigned long)rv);
          rv = f->C_VerifyInit(ssess, &oldm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP old 16-byte image refused for verify rv=0x%lx", (unsigned long)rv);
          /* NULL entry array with a nonzero count. */
          hotpp.pParams = NULL_PTR;
          hotpp.ulCount = 1;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP NULL entry array refused rv=0x%lx", (unsigned long)rv);
          /* More than eight entries, all well formed counters. */
          for (k = 0; k < 9; k++) {
            many[k].type = CK_OTP_COUNTER;
            many[k].pValue = hotpctr;
            many[k].ulValueLen = sizeof(hotpctr);
          }
          hotpp.pParams = many;
          hotpp.ulCount = 9;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP nine entries refused rv=0x%lx", (unsigned long)rv);
          /* Duplicate counter entries. */
          hotpp.ulCount = 2;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP duplicate counter refused rv=0x%lx", (unsigned long)rv);
          /* A foreign entry type next to a valid counter. */
          many[1].type = CK_OTP_PIN;
          rv = f->C_VerifyInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP foreign CK_OTP_PIN entry refused rv=0x%lx", (unsigned long)rv);
          /* Output-length entries: a value shorter than a CK_ULONG, a
           * NULL value of CK_ULONG size, and out-of-range lengths. */
          many[1].type = CK_OTP_OUTPUT_LENGTH;
          many[1].pValue = &hotplen8;
          many[1].ulValueLen = sizeof(CK_ULONG) - 1;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP short output-length value refused rv=0x%lx", (unsigned long)rv);
          many[1].pValue = NULL_PTR;
          many[1].ulValueLen = sizeof(CK_ULONG);
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP NULL output-length value refused rv=0x%lx", (unsigned long)rv);
          many[1].pValue = &len9;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP 9-digit output length refused rv=0x%lx", (unsigned long)rv);
          many[1].pValue = &len4;
          rv = f->C_VerifyInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP 4-digit output length refused rv=0x%lx", (unsigned long)rv);
          /* A NULL counter value of the right length. */
          many[0].pValue = NULL_PTR;
          hotpp.ulCount = 1;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP NULL counter value refused rv=0x%lx", (unsigned long)rv);
          /* The guards refuse without poisoning the key: the valid
           * counter-0 struct still signs 755224. */
          hotpp.pParams = hotpent;
          hotpent[0].pValue = hotpctr;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          sigLen = sizeof(sig);
          if (rv == CKR_OK)
            rv = f->C_Sign(ssess, (CK_BYTE_PTR) "", 0, sig, &sigLen);
          CHECKC(rv == CKR_OK && otp_info_ok(sig, sigLen, "755224", 6),
                 "HOTP valid struct still signs after refusals rv=0x%lx", (unsigned long)rv);
        }
      } else {
        /* The shim's check_operation rejects parameterized
         * invocations for mechanisms absent from its shape
         * registry (0x291 unmapped in
         * mechanism_params_default.toml) with PARAM_INVALID
         * before forwarding - the ECDSA-DER precedent. */
        rv = f->C_SignInit(ssess, &hotpm, hmkey);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "proxied HOTP params are PARAM_INVALID");
      }
    }
    /* 11f MAC slice: AES-MAC half-block KAT, GENERAL
     * truncation, XCBC/XCBC-96 RFC 3566 KATs, GMAC over
     * CK_GCM_PARAMS, and the ARIA matrix row. */
    {
      CK_KEY_TYPE makt = CKK_AES;
      CK_BYTE maval[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
      };
      CK_OBJECT_HANDLE makey = 0;
      CK_ATTRIBUTE matmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &makt, sizeof(makt) },
        { CKA_VALUE, maval, sizeof(maval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM mam;
      CK_ULONG maglen = 12;
      CK_BYTE mab1[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
      };
      CK_BYTE ma8[8] = { 0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30 };
      CK_BYTE mx16[16] = {
        0xd2, 0xa2, 0x46, 0xfa, 0x34, 0x9b, 0x68, 0xa7,
        0x99, 0x98, 0xa4, 0x39, 0x4f, 0xf7, 0xa2, 0x63
      };
      CK_BYTE mx96[12] = {
        0xd2, 0xa2, 0x46, 0xfa, 0x34, 0x9b, 0x68, 0xa7,
        0x99, 0x98, 0xa4, 0x39
      };
      CK_BYTE mgiv[12] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
      CK_AES_GCM_PARAMS mgp;
      CK_BYTE mg16[16] = {
        0xe0, 0x13, 0x12, 0x14, 0x61, 0x76, 0xab, 0xd6,
        0x43, 0xfc, 0xee, 0x9d, 0x4a, 0x64, 0x01, 0x84
      };
      CK_KEY_TYPE markt = CKK_ARIA;
      CK_BYTE marval[16] = {
        0x6d, 0xe7, 0x4e, 0xbf, 0x33, 0x9e, 0xe3, 0x4b,
        0x1a, 0xba, 0xf3, 0xfb, 0xab, 0x7f, 0xee, 0xe5
      };
      CK_OBJECT_HANDLE markey = 0;
      CK_ATTRIBUTE martmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &markt, sizeof(markt) },
        { CKA_VALUE, marval, sizeof(marval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_BYTE mar1[16] = {
        0xf7, 0xa6, 0x89, 0x4b, 0x0a, 0x98, 0xa6, 0x91,
        0x10, 0x16, 0x59, 0xf3, 0x22, 0x5c, 0x28, 0xea
      };
      CK_BYTE mar8[8] = { 0xb5, 0xc1, 0x1c, 0x14, 0x94, 0x61, 0x5d, 0xc7 };
      rv = f->C_CreateObject(ssess, matmpl, 6, &makey);
      CHECKC(rv == CKR_OK && makey != 0, "mac AES key imports");
      /* AES-MAC: FIPS-197 block emits the half-block tag. */
      mam.mechanism = CKM_AES_MAC;
      mam.pParameter = NULL_PTR;
      mam.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "aes-mac SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, mab1, sizeof(mab1), sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 8 && memcmp(sig, ma8, 8) == 0,
             "aes-mac yields the half-block KAT");
      rv = f->C_VerifyInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "aes-mac VerifyInit ok");
      rv = f->C_Verify(ssess, mab1, sizeof(mab1), sig, sigLen);
      CHECKC(rv == CKR_OK, "aes-mac verify ok");
      /* GENERAL truncation. */
      mam.mechanism = CKM_AES_MAC_GENERAL;
      mam.pParameter = &maglen;
      mam.ulParameterLen = sizeof(maglen);
      rv = f->C_SignInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "aes-mac-general SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, mab1, sizeof(mab1), sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 12, "aes-mac-general yields 12 bytes");
      rv = f->C_VerifyInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "aes-mac-general VerifyInit ok");
      rv = f->C_Verify(ssess, mab1, sizeof(mab1), sig, sigLen);
      CHECKC(rv == CKR_OK, "aes-mac-general verify ok");
      /* XCBC + XCBC-96: RFC 3566 case #3. */
      mam.mechanism = CKM_AES_XCBC_MAC;
      mam.pParameter = NULL_PTR;
      mam.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "xcbc SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, maval, sizeof(maval), sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 16 && memcmp(sig, mx16, 16) == 0,
             "xcbc yields RFC 3566 case 3");
      rv = f->C_VerifyInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "xcbc VerifyInit ok");
      rv = f->C_Verify(ssess, maval, sizeof(maval), sig, sigLen);
      CHECKC(rv == CKR_OK, "xcbc verify ok");
      mam.mechanism = CKM_AES_XCBC_MAC_96;
      rv = f->C_SignInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "xcbc-96 SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, maval, sizeof(maval), sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 12 && memcmp(sig, mx96, 12) == 0,
             "xcbc-96 yields the 96-bit prefix");
      /* GMAC over CK_GCM_PARAMS (message as AAD). */
      mgp.pIv = mgiv;
      mgp.ulIvLen = sizeof(mgiv);
      mgp.ulIvBits = sizeof(mgiv) * 8;
      mgp.pAAD = NULL_PTR;
      mgp.ulAADLen = 0;
      mgp.ulTagBits = 128;
      mam.mechanism = CKM_AES_GMAC;
      mam.pParameter = &mgp;
      mam.ulParameterLen = sizeof(mgp);
      rv = f->C_SignInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "gmac SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "aad-data", 8, sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 16 && memcmp(sig, mg16, 16) == 0,
             "gmac yields the pinned tag");
      rv = f->C_VerifyInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "gmac VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "aad-data", 8, sig, sigLen);
      CHECKC(rv == CKR_OK, "gmac verify ok");
      /* ARIA matrix row: AES keys refuse, ARIA keys serve. */
      rv = f->C_CreateObject(ssess, martmpl, 6, &markey);
      CHECKC(rv == CKR_OK && markey != 0, "mac ARIA key imports");
      mam.mechanism = CKM_ARIA_MAC;
      mam.pParameter = NULL_PTR;
      mam.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &mam, makey);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "aria-mac SignInit with AES key refused");
      rv = f->C_SignInit(ssess, &mam, markey);
      CHECKC(rv == CKR_OK, "aria-mac SignInit with ARIA key ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, mar1, sizeof(mar1), sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 8 && memcmp(sig, mar8, 8) == 0,
             "aria-mac yields the oracle KAT");
    }
    /* BLAKE2B-512: digest KAT, HMAC keygen (exact-64) ->
     * sign/verify KAT, GENERAL truncation, typed refuses. */
    {
      static const CK_BYTE b2abc[64] = {
        0xba, 0x80, 0xa5, 0x3f, 0x98, 0x1c, 0x4d, 0x0d, 0x6a, 0x27,
        0x97, 0xb6, 0x9f, 0x12, 0xf6, 0xe9, 0x4c, 0x21, 0x2f, 0x14,
        0x68, 0x5a, 0xc4, 0xb7, 0x4b, 0x12, 0xbb, 0x6f, 0xdb, 0xff,
        0xa2, 0xd1, 0x7d, 0x87, 0xc5, 0x39, 0x2a, 0xab, 0x79, 0x2d,
        0xc2, 0x52, 0xd5, 0xde, 0x45, 0x33, 0xcc, 0x95, 0x18, 0xd3,
        0x8a, 0xa8, 0xdb, 0xf1, 0x92, 0x5a, 0xb9, 0x23, 0x86, 0xed,
        0xd4, 0x00, 0x99, 0x23
      };
      static const CK_BYTE b2tc1[64] = {
        0x35, 0x8a, 0x6a, 0x18, 0x49, 0x24, 0x89, 0x4f, 0xc3, 0x4b,
        0xee, 0x56, 0x80, 0xee, 0xdf, 0x57, 0xd8, 0x4a, 0x37, 0xbb,
        0x38, 0x83, 0x2f, 0x28, 0x8e, 0x3b, 0x27, 0xdc, 0x63, 0xa9,
        0x8c, 0xc8, 0xc9, 0x1e, 0x76, 0xda, 0x47, 0x6b, 0x50, 0x8b,
        0xc6, 0xb2, 0xd4, 0x08, 0xa2, 0x48, 0x85, 0x74, 0x52, 0x90,
        0x6e, 0x4a, 0x20, 0xb4, 0x8c, 0x6b, 0x4b, 0x55, 0xd2, 0xdf,
        0x0f, 0xe1, 0xdd, 0x24
      };
      CK_MECHANISM b2dm, b2hm, b2gm, b2kg;
      CK_KEY_TYPE b2kt = CKK_BLAKE2B_512_HMAC;
      CK_ULONG b2vlen = 64, b2trunc = 32;
      CK_BYTE b2dig[64], b2key[20], b2hb[64], b2g[32];
      CK_ULONG b2digLen, b2hbLen, b2gLen;
      CK_OBJECT_HANDLE b2h = 0, b2gkey = 0;
      CK_ATTRIBUTE b2tmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &b2kt, sizeof(b2kt) },
        { CKA_VALUE, b2key, sizeof(b2key) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE b2gtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &b2kt, sizeof(b2kt) },
        { CKA_VALUE_LEN, &b2vlen, sizeof(b2vlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      memset(b2key, 0x0b, sizeof(b2key));
      b2dm.mechanism = CKM_BLAKE2B_512;
      b2dm.pParameter = NULL_PTR;
      b2dm.ulParameterLen = 0;
      rv = f->C_DigestInit(ssess, &b2dm);
      CHECKC(rv == CKR_OK, "BLAKE2B-512 DigestInit ok");
      b2digLen = sizeof(b2dig);
      rv = f->C_Digest(ssess, (CK_BYTE_PTR) "abc", 3, b2dig, &b2digLen);
      CHECKC(rv == CKR_OK && b2digLen == 64 &&
             memcmp(b2dig, b2abc, 64) == 0, "BLAKE2B-512 digest KAT");
      b2kg.mechanism = CKM_BLAKE2B_512_KEY_GEN;
      b2kg.pParameter = NULL_PTR;
      b2kg.ulParameterLen = 0;
      rv = f->C_GenerateKey(ssess, &b2kg, b2gtmpl, 6, &b2gkey);
      CHECKC(rv == CKR_OK && b2gkey != 0, "BLAKE2B-512 keygen ok");
      /* HMAC keygens take a VALUE_LEN-sized key (slice 11a):
       * 32 bytes mint where the old exact-64 arm refused. */
      b2vlen = 32;
      b2gkey = 0;
      rv = f->C_GenerateKey(ssess, &b2kg, b2gtmpl, 6, &b2gkey);
      CHECKC(rv == CKR_OK && b2gkey != 0,
             "BLAKE2B-512 keygen short width ok");
      b2vlen = 64;
      rv = f->C_CreateObject(ssess, b2tmpl, 6, &b2h);
      CHECKC(rv == CKR_OK && b2h != 0, "BLAKE2B-512-HMAC key imports");
      b2hm.mechanism = CKM_BLAKE2B_512_HMAC;
      b2hm.pParameter = NULL_PTR;
      b2hm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &b2hm, b2h);
      CHECKC(rv == CKR_OK, "BLAKE2B-512-HMAC SignInit ok");
      b2hbLen = sizeof(b2hb);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "Hi There", 8, b2hb, &b2hbLen);
      CHECKC(rv == CKR_OK && b2hbLen == 64 &&
             memcmp(b2hb, b2tc1, 64) == 0, "BLAKE2B-512-HMAC KAT");
      rv = f->C_VerifyInit(ssess, &b2hm, b2h);
      CHECKC(rv == CKR_OK, "BLAKE2B-512-HMAC VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "Hi There", 8, b2hb, b2hbLen);
      CHECKC(rv == CKR_OK, "BLAKE2B-512-HMAC verify ok");
      b2gm.mechanism = CKM_BLAKE2B_512_HMAC_GENERAL;
      b2gm.pParameter = &b2trunc;
      b2gm.ulParameterLen = sizeof(b2trunc);
      rv = f->C_SignInit(ssess, &b2gm, b2h);
      CHECKC(rv == CKR_OK, "BLAKE2B-512-HMAC-GENERAL SignInit ok");
      b2gLen = sizeof(b2g);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "Hi There", 8, b2g, &b2gLen);
      CHECKC(rv == CKR_OK && b2gLen == 32 &&
             memcmp(b2g, b2tc1, 32) == 0, "GENERAL truncation is the prefix");
    }
    /* BLAKE2B HMAC key types (PKCS#11 3.1 6.34.3, table 175: "generic
     * secret or CKK_BLAKE2B_256_HMAC"): a generic-secret key signs and
     * verifies BLAKE2B-256-HMAC (tag from Python hmac over
     * hashlib.blake2b(digest_size=32), key 32 x 0x0b, "Hi There"); an
     * AES key is outside the list and refuses KEY_TYPE_INCONSISTENT. */
    {
      static const CK_BYTE b2gs256[32] = {
        0xad, 0x64, 0x79, 0xe4, 0xa9, 0x5c, 0xb3, 0x42, 0x62, 0x6a,
        0x25, 0x6e, 0xc9, 0x75, 0x56, 0x7f, 0x51, 0xc9, 0x02, 0xf2,
        0xb8, 0x37, 0x1a, 0x58, 0x59, 0x93, 0x13, 0x68, 0x11, 0x15,
        0x74, 0x7c
      };
      CK_KEY_TYPE gskt = CKK_GENERIC_SECRET, aeskt = CKK_AES;
      CK_BYTE gsval[32], gstag[32];
      CK_ULONG gstagLen;
      CK_OBJECT_HANDLE gsh = 0, aesh = 0;
      CK_MECHANISM gsm;
      CK_ATTRIBUTE gstmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gskt, sizeof(gskt) },
        { CKA_VALUE, gsval, sizeof(gsval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE aestmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &aeskt, sizeof(aeskt) },
        { CKA_VALUE, gsval, sizeof(gsval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      memset(gsval, 0x0b, sizeof(gsval));
      rv = f->C_CreateObject(ssess, gstmpl, 6, &gsh);
      CHECKC(rv == CKR_OK && gsh != 0, "blake2b-key-type: generic secret imports");
      gsm.mechanism = CKM_BLAKE2B_256_HMAC;
      gsm.pParameter = NULL_PTR;
      gsm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &gsm, gsh);
      CHECKC(rv == CKR_OK, "blake2b-key-type: generic secret SignInit ok rv=0x%lx",
             (unsigned long)rv);
      gstagLen = sizeof(gstag);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "Hi There", 8, gstag, &gstagLen);
      CHECKC(rv == CKR_OK && gstagLen == 32 && memcmp(gstag, b2gs256, 32) == 0,
             "blake2b-key-type: generic secret tag matches the oracle");
      rv = f->C_VerifyInit(ssess, &gsm, gsh);
      CHECKC(rv == CKR_OK, "blake2b-key-type: generic secret VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "Hi There", 8, gstag, gstagLen);
      CHECKC(rv == CKR_OK, "blake2b-key-type: generic secret verify ok");
      rv = f->C_CreateObject(ssess, aestmpl, 6, &aesh);
      CHECKC(rv == CKR_OK && aesh != 0, "blake2b-key-type: AES key imports");
      rv = f->C_SignInit(ssess, &gsm, aesh);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "blake2b-key-type: AES key refused KEY_TYPE_INCONSISTENT rv=0x%lx",
             (unsigned long)rv);
      rv = f->C_VerifyInit(ssess, &gsm, aesh);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "blake2b-key-type: AES key verify refused KEY_TYPE_INCONSISTENT rv=0x%lx",
             (unsigned long)rv);
      if (gsh != 0) f->C_DestroyObject(ssess, gsh);
      if (aesh != 0) f->C_DestroyObject(ssess, aesh);
    }
    gm.mechanism = CKM_SHA256_HMAC_GENERAL;
    gm.pParameter = &gpar;
    gm.ulParameterLen = sizeof(gpar);
    rv = f->C_SignInit(ssess, &gm, hmkey);
    CHECKC(rv == CKR_OK, "HMAC-GENERAL SignInit ok");
    sigLen = sizeof(sig);
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "Hi There", 8, sig, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 16, "HMAC-GENERAL sign yields 16 bytes");
    rv = f->C_VerifyInit(ssess, &gm, hmkey);
    CHECKC(rv == CKR_OK, "HMAC-GENERAL VerifyInit ok");
    rv = f->C_Verify(ssess, (CK_BYTE_PTR) "Hi There", 8, sig, sigLen);
    CHECKC(rv == CKR_OK, "HMAC-GENERAL verify ok");
    gm.ulParameterLen = 0;
    rv = f->C_SignInit(ssess, &gm, hmkey);
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "HMAC-GENERAL empty params refused");
    /* DSA: paramgen(1024) -> keypair -> sign/verify + raw floor. */
    {
      CK_OBJECT_CLASS dpcls = CKO_DOMAIN_PARAMETERS;
      CK_KEY_TYPE dkt = CKK_DSA;
      CK_ULONG pbits = 1024;
      CK_OBJECT_HANDLE dparams = 0, dpub = 0, dpriv = 0;
      CK_BYTE pbuf[128], qbuf[32], gbuf[128];
      CK_MECHANISM dpgm, dsm, drm;
      CK_ATTRIBUTE pgtmpl[] = {
        { CKA_CLASS, &dpcls, sizeof(dpcls) },
        { CKA_KEY_TYPE, &dkt, sizeof(dkt) },
        { CKA_PRIME_BITS, &pbits, sizeof(pbits) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE pgshort[] = {
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE pget[3];
      CK_ULONG plen = 0, qlen = 0, glen = 0;
      int dsaOk = 0;
      CK_BYTE digest[20] = { 1 };
      CK_BYTE shortd[7] = { 0 };
      dpgm.mechanism = CKM_DSA_PARAMETER_GEN;
      dpgm.pParameter = NULL_PTR;
      dpgm.ulParameterLen = 0;
      rv = f->C_GenerateKey(ssess, &dpgm, pgshort, 1, &dparams);
      CHECKC(rv == CKR_TEMPLATE_INCOMPLETE,
             "DSA paramgen without prime bits is INCOMPLETE");
      rv = f->C_GenerateKey(ssess, &dpgm, pgtmpl, 4, &dparams);
      CHECKC(rv == CKR_OK && dparams != 0, "DSA params mint");
      /* Query the lengths the provider reports, then fill with exactly
       * those (a value's minimal encoding may be shorter than |p|). */
      memset(pbuf, 0xA5, sizeof(pbuf));
      memset(qbuf, 0xA5, sizeof(qbuf));
      memset(gbuf, 0xA5, sizeof(gbuf));
      pget[0].type = CKA_PRIME;
      pget[0].pValue = NULL_PTR;
      pget[0].ulValueLen = 0;
      pget[1].type = CKA_SUBPRIME;
      pget[1].pValue = NULL_PTR;
      pget[1].ulValueLen = 0;
      pget[2].type = CKA_BASE;
      pget[2].pValue = NULL_PTR;
      pget[2].ulValueLen = 0;
      rv = f->C_GetAttributeValue(ssess, dparams, pget, 3);
      plen = pget[0].ulValueLen;
      qlen = pget[1].ulValueLen;
      glen = pget[2].ulValueLen;
      CHECKC(rv == CKR_OK && plen >= 1 && plen <= sizeof(pbuf) &&
                 qlen >= 1 && qlen <= sizeof(qbuf) &&
                 glen >= 1 && glen <= sizeof(gbuf),
             "DSA params length query is sane");
      if (rv != CKR_OK || plen > sizeof(pbuf) || qlen > sizeof(qbuf) ||
          glen > sizeof(gbuf) || plen == 0 || qlen == 0 || glen == 0) {
        printf("crypto: diag: DSA length query rv=0x%lx p=%lu q=%lu g=%lu\n",
               (unsigned long) rv, (unsigned long) plen, (unsigned long) qlen,
               (unsigned long) glen);
        plen = qlen = glen = 0;
      }
      pget[0].pValue = pbuf;
      pget[0].ulValueLen = plen;
      pget[1].pValue = qbuf;
      pget[1].ulValueLen = qlen;
      pget[2].pValue = gbuf;
      pget[2].ulValueLen = glen;
      rv = f->C_GetAttributeValue(ssess, dparams, pget, 3);
      CHECKC(rv == CKR_OK && pget[0].ulValueLen == plen &&
                 pget[1].ulValueLen == qlen && pget[2].ulValueLen == glen,
             "DSA params fill returns the queried lengths");
      /* Value oracle (unsigned big-endian): p 1024-bit, q 160-bit,
       * 1 < g < p, independent of how many bytes each takes. */
      dsaOk = be_bitlen(pbuf, plen) == 1024 && be_bitlen(qbuf, qlen) == 160 &&
              be_bitlen(gbuf, glen) >= 2 && be_cmp(gbuf, glen, pbuf, plen) < 0;
      CHECKC(dsaOk, "DSA params are 1024/160-bit with 1 < g < p");
      if (!dsaOk || rv != CKR_OK) {
        printf("crypto: diag: DSA params rv=0x%lx lens p=%lu q=%lu g=%lu "
               "bits p=%u q=%u g=%u\n",
               (unsigned long) rv, (unsigned long) plen, (unsigned long) qlen,
               (unsigned long) glen, be_bitlen(pbuf, plen),
               be_bitlen(qbuf, qlen), be_bitlen(gbuf, glen));
        dump_hex("p", pbuf, plen);
        dump_hex("q", qbuf, qlen);
        dump_hex("g", gbuf, glen);
      }
      rv = dsa_pair_from_domain(f, ssess, pbuf, plen, qbuf, qlen, gbuf, glen,
                                &dpub, &dpriv);
      CHECKC(rv == CKR_OK && dpub != 0 && dpriv != 0, "DSA pair mints");
      if (rv != CKR_OK) {
        printf("crypto: diag: DSA pair rv=0x%lx forwarded lens p=%lu q=%lu "
               "g=%lu\n", (unsigned long) rv, (unsigned long) plen,
               (unsigned long) qlen, (unsigned long) glen);
        dump_hex("p", pbuf, plen);
        dump_hex("q", qbuf, qlen);
        dump_hex("g", gbuf, glen);
      }
      dsm.mechanism = CKM_DSA_SHA256;
      dsm.pParameter = NULL_PTR;
      dsm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &dsm, dpriv);
      CHECKC(rv == CKR_OK, "DSA SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "dsa-consumer", 12, sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 40, "DSA sign yields 40 bytes");
      rv = f->C_VerifyInit(ssess, &dsm, dpub);
      CHECKC(rv == CKR_OK, "DSA VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "dsa-consumer", 12, sig, sigLen);
      CHECKC(rv == CKR_OK, "DSA verify ok");
      rv = f->C_VerifyInit(ssess, &dsm, dpub);
      CHECKC(rv == CKR_OK, "DSA re-init for tamper");
      sig[sigLen - 1] ^= 0xFF;
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "dsa-consumer", 12, sig, sigLen);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "tampered DSA refused");
      drm.mechanism = CKM_DSA;
      drm.pParameter = NULL_PTR;
      drm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &drm, dpriv);
      CHECKC(rv == CKR_OK, "raw DSA SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, shortd, sizeof(shortd), sig, &sigLen);
      CHECKC(rv == CKR_DATA_LEN_RANGE, "raw DSA short digest refused");
      rv = f->C_SignInit(ssess, &drm, dpriv);
      CHECKC(rv == CKR_OK, "raw DSA re-init ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, digest, sizeof(digest), sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 40, "raw DSA signs 20 bytes");
      rv = f->C_VerifyInit(ssess, &drm, dpub);
      CHECKC(rv == CKR_OK, "raw DSA VerifyInit ok");
      rv = f->C_Verify(ssess, digest, sizeof(digest), sig, sigLen);
      CHECKC(rv == CKR_OK, "raw DSA verify ok");
    }
    /* DSA fixed-domain fixtures: a valid domain whose generator has a
     * SHORTER minimal encoding (127 < 128 bytes) must import, read back
     * with its true length, and mint a working pair; malformed domains
     * stay refused.  Deterministic -- the random paramgen path above only
     * hits a shorter g about 1 run in 256. */
    {
      CK_OBJECT_CLASS fpcls = CKO_DOMAIN_PARAMETERS;
      CK_KEY_TYPE fkt = CKK_DSA;
      CK_OBJECT_HANDLE fdp = 0, fpub = 0, fpriv = 0;
      CK_BYTE fp[128], fq[32], fg[128];
      CK_BYTE gpad[128], gtail[128], gone[1] = { 1 };
      CK_ATTRIBUTE fct[] = {
        { CKA_CLASS, &fpcls, sizeof(fpcls) },
        { CKA_KEY_TYPE, &fkt, sizeof(fkt) },
        { CKA_PRIME, (CK_VOID_PTR) kDsaP, sizeof(kDsaP) },
        { CKA_SUBPRIME, (CK_VOID_PTR) kDsaQ, sizeof(kDsaQ) },
        { CKA_BASE, (CK_VOID_PTR) kDsaG127, sizeof(kDsaG127) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE fget[3];
      memset(gpad, 0, sizeof(gpad));
      memcpy(gpad + 1, kDsaG127, sizeof(kDsaG127));
      memset(gtail, 0, sizeof(gtail));
      memcpy(gtail, kDsaG127, sizeof(kDsaG127)); /* g * 256: tail byte 0 */
      rv = f->C_CreateObject(ssess, fct, 6, &fdp);
      CHECKC(rv == CKR_OK && fdp != 0, "DSA fixture domain imports");
      memset(fp, 0xA5, sizeof(fp));
      memset(fq, 0xA5, sizeof(fq));
      memset(fg, 0xA5, sizeof(fg));
      fget[0].type = CKA_PRIME; fget[0].pValue = NULL_PTR; fget[0].ulValueLen = 0;
      fget[1].type = CKA_SUBPRIME; fget[1].pValue = NULL_PTR; fget[1].ulValueLen = 0;
      fget[2].type = CKA_BASE; fget[2].pValue = NULL_PTR; fget[2].ulValueLen = 0;
      rv = f->C_GetAttributeValue(ssess, fdp, fget, 3);
      CHECKC(rv == CKR_OK && fget[0].ulValueLen == 128 &&
                 fget[1].ulValueLen == 20 &&
                 fget[2].ulValueLen == sizeof(kDsaG127),
             "DSA fixture lengths are 128/20/127 (shorter generator)");
      if (rv != CKR_OK || fget[0].ulValueLen != 128 || fget[1].ulValueLen != 20 ||
          fget[2].ulValueLen != sizeof(kDsaG127)) {
        printf("crypto: diag: DSA fixture rv=0x%lx lens p=%lu q=%lu g=%lu\n",
               (unsigned long) rv, (unsigned long) fget[0].ulValueLen,
               (unsigned long) fget[1].ulValueLen,
               (unsigned long) fget[2].ulValueLen);
      }
      fget[0].pValue = fp;
      fget[1].pValue = fq;
      fget[2].pValue = fg;
      rv = f->C_GetAttributeValue(ssess, fdp, fget, 3);
      CHECKC(rv == CKR_OK && fget[0].ulValueLen == 128 &&
                 fget[1].ulValueLen == 20 &&
                 fget[2].ulValueLen == sizeof(kDsaG127) &&
                 memcmp(fp, kDsaP, 128) == 0 && memcmp(fq, kDsaQ, 20) == 0 &&
                 memcmp(fg, kDsaG127, sizeof(kDsaG127)) == 0,
             "DSA fixture reads back byte-exact at its true lengths");
      if (rv != CKR_OK || memcmp(fg, kDsaG127, sizeof(kDsaG127)) != 0) {
        printf("crypto: diag: DSA fixture fill rv=0x%lx\n", (unsigned long) rv);
        dump_hex("p", fp, fget[0].ulValueLen);
        dump_hex("q", fq, fget[1].ulValueLen);
        dump_hex("g", fg, fget[2].ulValueLen);
      }
      CHECKC(be_bitlen(kDsaP, 128) == 1024 && be_bitlen(kDsaQ, 20) == 160 &&
                 be_bitlen(kDsaG127, 127) == 1013 &&
                 be_cmp(kDsaG127, 127, kDsaP, 128) < 0,
             "DSA fixture oracle: 1024/160-bit, g shorter than p and < p");
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaQ, 20, kDsaG127,
                                sizeof(kDsaG127), &fpub, &fpriv);
      CHECKC(rv == CKR_OK && fpub != 0 && fpriv != 0,
             "DSA pair mints from the shorter-generator fixture");
      if (rv != CKR_OK) {
        printf("crypto: diag: DSA fixture pair rv=0x%lx (p=128 q=20 g=127)\n",
               (unsigned long) rv);
      } else {
        dsa_pair_roundtrip(f, ssess, fpub, fpriv, "fixture g127");
      }
      /* Leading zero on the generator is the same unsigned value. */
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaQ, 20, gpad,
                                sizeof(gpad), &fpub, &fpriv);
      CHECKC(rv == CKR_OK && fpub != 0 && fpriv != 0,
             "DSA pair mints from a leading-zero generator encoding");
      if (rv != CKR_OK) {
        printf("crypto: diag: DSA leading-zero g rv=0x%lx\n", (unsigned long) rv);
      } else {
        dsa_pair_roundtrip(f, ssess, fpub, fpriv, "fixture g128-padded");
      }
      /* Malformed-domain controls: each must be refused with no handles.
       * (Exact CKR for a semantically invalid domain is the provider's
       * choice; the oracle pins refusal, not the code, except the
       * structural empty-value case.) */
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaQ, 20, gone,
                                sizeof(gone), &fpub, &fpriv);
      CHECKC(rv != CKR_OK && fpub == 0 && fpriv == 0, "DSA g=1 domain refused");
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaQ, 20, kDsaP, 128,
                                &fpub, &fpriv);
      CHECKC(rv != CKR_OK && fpub == 0 && fpriv == 0, "DSA g=p domain refused");
      /* The old fixed-width forwarding: the 127-byte g followed by an
       * unfilled (zero) tail byte is the value g*256, NOT the domain's g. */
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaQ, 20, gtail, 128,
                                &fpub, &fpriv);
      CHECKC(rv != CKR_OK && fpub == 0 && fpriv == 0,
             "DSA g with an unfilled fixed-width tail refused");
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaQ, 20, kDsaG127, 0,
                                &fpub, &fpriv);
      CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID && fpub == 0 && fpriv == 0,
             "DSA empty generator is an invalid value");
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaP, 20, kDsaG127, 127,
                                &fpub, &fpriv);
      CHECKC(rv != CKR_OK && fpub == 0 && fpriv == 0,
             "DSA domain with q not dividing p-1 refused");
    }
    /* DH: two PKCS#3 pairs on ffdhe2048 agree both directions;
     * keygen without CKA_BASE is INCOMPLETE, derive without the
     * peer value is PARAM_INVALID. */
    {
      static const CK_BYTE ffdhe2048[256] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xad, 0xf8, 0x54, 0x58, 0xa2, 0xbb, 0x4a, 0x9a,
        0xaf, 0xdc, 0x56, 0x20, 0x27, 0x3d, 0x3c, 0xf1, 0xd8, 0xb9, 0xc5, 0x83, 0xce, 0x2d, 0x36, 0x95,
        0xa9, 0xe1, 0x36, 0x41, 0x14, 0x64, 0x33, 0xfb, 0xcc, 0x93, 0x9d, 0xce, 0x24, 0x9b, 0x3e, 0xf9,
        0x7d, 0x2f, 0xe3, 0x63, 0x63, 0x0c, 0x75, 0xd8, 0xf6, 0x81, 0xb2, 0x02, 0xae, 0xc4, 0x61, 0x7a,
        0xd3, 0xdf, 0x1e, 0xd5, 0xd5, 0xfd, 0x65, 0x61, 0x24, 0x33, 0xf5, 0x1f, 0x5f, 0x06, 0x6e, 0xd0,
        0x85, 0x63, 0x65, 0x55, 0x3d, 0xed, 0x1a, 0xf3, 0xb5, 0x57, 0x13, 0x5e, 0x7f, 0x57, 0xc9, 0x35,
        0x98, 0x4f, 0x0c, 0x70, 0xe0, 0xe6, 0x8b, 0x77, 0xe2, 0xa6, 0x89, 0xda, 0xf3, 0xef, 0xe8, 0x72,
        0x1d, 0xf1, 0x58, 0xa1, 0x36, 0xad, 0xe7, 0x35, 0x30, 0xac, 0xca, 0x4f, 0x48, 0x3a, 0x79, 0x7a,
        0xbc, 0x0a, 0xb1, 0x82, 0xb3, 0x24, 0xfb, 0x61, 0xd1, 0x08, 0xa9, 0x4b, 0xb2, 0xc8, 0xe3, 0xfb,
        0xb9, 0x6a, 0xda, 0xb7, 0x60, 0xd7, 0xf4, 0x68, 0x1d, 0x4f, 0x42, 0xa3, 0xde, 0x39, 0x4d, 0xf4,
        0xae, 0x56, 0xed, 0xe7, 0x63, 0x72, 0xbb, 0x19, 0x0b, 0x07, 0xa7, 0xc8, 0xee, 0x0a, 0x6d, 0x70,
        0x9e, 0x02, 0xfc, 0xe1, 0xcd, 0xf7, 0xe2, 0xec, 0xc0, 0x34, 0x04, 0xcd, 0x28, 0x34, 0x2f, 0x61,
        0x91, 0x72, 0xfe, 0x9c, 0xe9, 0x85, 0x83, 0xff, 0x8e, 0x4f, 0x12, 0x32, 0xee, 0xf2, 0x81, 0x83,
        0xc3, 0xfe, 0x3b, 0x1b, 0x4c, 0x6f, 0xad, 0x73, 0x3b, 0xb5, 0xfc, 0xbc, 0x2e, 0xc2, 0x20, 0x05,
        0xc5, 0x8e, 0xf1, 0x83, 0x7d, 0x16, 0x83, 0xb2, 0xc6, 0xf3, 0x4a, 0x26, 0xc1, 0xb2, 0xef, 0xfa,
        0x88, 0x6b, 0x42, 0x38, 0x61, 0x28, 0x5c, 0x97, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
      };
      static CK_BYTE dhg[1] = { 0x02 };
      CK_KEY_TYPE dhkt = CKK_DH, dhgenkt = CKK_GENERIC_SECRET;
      CK_OBJECT_CLASS dhseccls = CKO_SECRET_KEY;
      CK_ULONG dhvlen = 256;
      CK_OBJECT_HANDLE dhPubA = 0, dhPrivA = 0, dhPubB = 0, dhPrivB = 0;
      CK_OBJECT_HANDLE dhS1 = 0, dhS2 = 0, dhBad = 0;
      CK_MECHANISM dhkgm, dhdm;
      CK_ATTRIBUTE dhPubT[6], dhPrivT[4], dhShortT[5];
      CK_ATTRIBUTE dhDtmpl[] = {
        { CKA_CLASS, &dhseccls, sizeof(dhseccls) },
        { CKA_KEY_TYPE, &dhgenkt, sizeof(dhgenkt) },
        { CKA_VALUE_LEN, &dhvlen, sizeof(dhvlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
      };
      CK_BYTE dhYA[256], dhYB[256], dhSAB[256], dhSBA[256];
      CK_ULONG dhLenA = 0, dhLenB = 0, dhLenS1 = 0;
      CK_ATTRIBUTE dhGY[1], dhGS[1];
      dhPubT[0].type = CKA_CLASS;
      dhPubT[0].pValue = &pcls;
      dhPubT[0].ulValueLen = sizeof(pcls);
      dhPubT[1].type = CKA_KEY_TYPE;
      dhPubT[1].pValue = &dhkt;
      dhPubT[1].ulValueLen = sizeof(dhkt);
      dhPubT[2].type = CKA_PRIME;
      dhPubT[2].pValue = (CK_VOID_PTR) ffdhe2048;
      dhPubT[2].ulValueLen = sizeof(ffdhe2048);
      dhPubT[3].type = CKA_BASE;
      dhPubT[3].pValue = dhg;
      dhPubT[3].ulValueLen = sizeof(dhg);
      dhPubT[4].type = CKA_TOKEN;
      dhPubT[4].pValue = &bFalse;
      dhPubT[4].ulValueLen = sizeof(bFalse);
      dhPubT[5].type = CKA_DERIVE;
      dhPubT[5].pValue = &bTrue;
      dhPubT[5].ulValueLen = sizeof(bTrue);
      dhPrivT[0].type = CKA_CLASS;
      dhPrivT[0].pValue = &scls;
      dhPrivT[0].ulValueLen = sizeof(scls);
      dhPrivT[1].type = CKA_KEY_TYPE;
      dhPrivT[1].pValue = &dhkt;
      dhPrivT[1].ulValueLen = sizeof(dhkt);
      dhPrivT[2].type = CKA_TOKEN;
      dhPrivT[2].pValue = &bFalse;
      dhPrivT[2].ulValueLen = sizeof(bFalse);
      dhPrivT[3].type = CKA_DERIVE;
      dhPrivT[3].pValue = &bTrue;
      dhPrivT[3].ulValueLen = sizeof(bTrue);
      dhkgm.mechanism = CKM_DH_PKCS_KEY_PAIR_GEN;
      dhkgm.pParameter = NULL_PTR;
      dhkgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(ssess, &dhkgm, dhPubT, 6, dhPrivT, 4,
                                &dhPubA, &dhPrivA);
      CHECKC(rv == CKR_OK && dhPubA != 0 && dhPrivA != 0, "DH pair A mints");
      rv = f->C_GenerateKeyPair(ssess, &dhkgm, dhPubT, 6, dhPrivT, 4,
                                &dhPubB, &dhPrivB);
      CHECKC(rv == CKR_OK && dhPubB != 0 && dhPrivB != 0, "DH pair B mints");
      /* CKA_VALUE of a DH public key is an unsigned big integer: its
       * minimal encoding is shorter than 256 bytes whenever the top byte
       * is zero (about 1 pair in 128).  Read the returned lengths and
       * forward exactly those as the peer value. */
      memset(dhYA, 0xA5, sizeof(dhYA));
      memset(dhYB, 0xA5, sizeof(dhYB));
      dhGY[0].type = CKA_VALUE;
      dhGY[0].pValue = dhYA;
      dhGY[0].ulValueLen = sizeof(dhYA);
      rv = f->C_GetAttributeValue(ssess, dhPubA, dhGY, 1);
      dhLenA = dhGY[0].ulValueLen;
      CHECKC(rv == CKR_OK && dhLenA >= 1 && dhLenA <= 256 &&
                 be_bitlen(dhYA, dhLenA) >= 2,
             "DH pub A reads a valid public value");
      dhGY[0].pValue = dhYB;
      dhGY[0].ulValueLen = sizeof(dhYB);
      rv = f->C_GetAttributeValue(ssess, dhPubB, dhGY, 1);
      dhLenB = dhGY[0].ulValueLen;
      CHECKC(rv == CKR_OK && dhLenB >= 1 && dhLenB <= 256 &&
                 be_bitlen(dhYB, dhLenB) >= 2,
             "DH pub B reads a valid public value");
      if (dhLenA > 256 || dhLenB > 256 || dhLenA == 0 || dhLenB == 0) {
        printf("crypto: diag: DH pub lens A=%lu B=%lu rv=0x%lx\n",
               (unsigned long) dhLenA, (unsigned long) dhLenB, (unsigned long) rv);
        dhLenA = dhLenB = 256;
      }
      dhdm.mechanism = CKM_DH_PKCS_DERIVE;
      dhdm.pParameter = dhYB;
      dhdm.ulParameterLen = dhLenB;
      rv = f->C_DeriveKey(ssess, &dhdm, dhPrivA, dhDtmpl, 6, &dhS1);
      CHECKC(rv == CKR_OK && dhS1 != 0, "DH derive A->B ok");
      dhdm.pParameter = dhYA;
      dhdm.ulParameterLen = dhLenA;
      rv = f->C_DeriveKey(ssess, &dhdm, dhPrivB, dhDtmpl, 6, &dhS2);
      CHECKC(rv == CKR_OK && dhS2 != 0, "DH derive B->A ok");
      dhGS[0].type = CKA_VALUE;
      dhGS[0].pValue = dhSAB;
      dhGS[0].ulValueLen = sizeof(dhSAB);
      rv = f->C_GetAttributeValue(ssess, dhS1, dhGS, 1);
      dhLenS1 = dhGS[0].ulValueLen;
      CHECKC(rv == CKR_OK && dhLenS1 == 256, "DH secret reads 256 bytes");
      dhGS[0].pValue = dhSBA;
      dhGS[0].ulValueLen = sizeof(dhSBA);
      rv = f->C_GetAttributeValue(ssess, dhS2, dhGS, 1);
      CHECKC(rv == CKR_OK && dhGS[0].ulValueLen == 256 &&
                 memcmp(dhSAB, dhSBA, 256) == 0,
             "DH agreement commutes");
      if (rv != CKR_OK || dhGS[0].ulValueLen != 256 ||
          memcmp(dhSAB, dhSBA, 256) != 0) {
        printf("crypto: diag: DH rv=0x%lx pub lens A=%lu B=%lu secret lens "
               "%lu/%lu\n", (unsigned long) rv, (unsigned long) dhLenA,
               (unsigned long) dhLenB, (unsigned long) dhLenS1,
               (unsigned long) dhGS[0].ulValueLen);
        dump_hex("YA", dhYA, dhLenA);
        dump_hex("YB", dhYB, dhLenB);
        dump_hex("S(A,YB)", dhSAB, 256);
        dump_hex("S(B,YA)", dhSBA, 256);
      }
      /* Deterministic shorter-public fixture.  xA/xB are fixed 256-bit
       * private exponents with g = 2 over ffdhe2048, chosen offline
       * (Python pow(), seed 20261015) so that YA = 2^xA mod p is 255
       * bytes (2039 bits) and YB = 2^xB mod p is 255 bytes (2040 bits);
       * Z = YA^xB = YB^xA mod p is the independent expected secret. */
      {
        static const CK_BYTE xA[32] = {
        0xf9, 0xdc, 0xa8, 0xbc, 0x90, 0x15, 0x10, 0x10,
        0x1e, 0x29, 0x05, 0xaf, 0x97, 0x1e, 0x9d, 0x64,
        0xd9, 0x32, 0xe6, 0x68, 0xab, 0xd0, 0x8c, 0xf3,
        0x4b, 0x5c, 0x01, 0x3e, 0xeb, 0x0b, 0xd8, 0x8c
        };
        static const CK_BYTE yA255[255] = {
        0x73, 0x54, 0xf7, 0x1d, 0x79, 0x32, 0xb6, 0xdc,
        0xea, 0xc7, 0xe5, 0x28, 0x40, 0xea, 0x2f, 0x83,
        0x40, 0x8f, 0x45, 0x33, 0x7f, 0xbc, 0x2a, 0x3a,
        0xa3, 0x71, 0xbf, 0x20, 0x95, 0xdd, 0xe7, 0xdd,
        0x40, 0xb2, 0x01, 0xb1, 0x75, 0x77, 0xc7, 0x94,
        0x01, 0xd8, 0xca, 0x66, 0x07, 0x9d, 0x38, 0xc3,
        0x2a, 0xe1, 0xcc, 0x6f, 0xe6, 0xaf, 0x08, 0xe6,
        0x4e, 0x64, 0xeb, 0xc9, 0xcb, 0xea, 0x76, 0x73,
        0x89, 0x7b, 0xc9, 0x12, 0x71, 0x10, 0xbd, 0xc9,
        0xab, 0xa6, 0x8c, 0x9c, 0x86, 0x71, 0xf6, 0x8f,
        0xfc, 0x6e, 0x7e, 0xa3, 0x3b, 0x3e, 0x73, 0x39,
        0xe3, 0xdb, 0xa4, 0xe5, 0xa0, 0x41, 0x9f, 0x00,
        0x4e, 0x91, 0x12, 0xa9, 0xc0, 0xa0, 0xdd, 0x4d,
        0xb3, 0x2a, 0xab, 0xbd, 0xd0, 0xdb, 0x64, 0x5d,
        0x37, 0x8f, 0x47, 0x9c, 0x12, 0x00, 0x6e, 0x3e,
        0x10, 0xaf, 0xc7, 0xb6, 0x45, 0xc8, 0x92, 0x26,
        0xae, 0x3c, 0xcd, 0xe1, 0x10, 0x8c, 0x4d, 0x35,
        0x93, 0x62, 0x9c, 0xcd, 0x67, 0x04, 0x0b, 0xee,
        0x50, 0x04, 0xa3, 0x3e, 0x85, 0x42, 0x99, 0x2e,
        0xf0, 0xf3, 0x36, 0x36, 0xaf, 0x72, 0xcc, 0xf1,
        0x50, 0x11, 0x50, 0xad, 0x50, 0xad, 0xfe, 0x70,
        0xee, 0xc9, 0xc7, 0xe3, 0x3a, 0x15, 0x39, 0xc9,
        0x63, 0x3f, 0x2c, 0x2c, 0x33, 0x03, 0x45, 0x1c,
        0x59, 0x8a, 0x5d, 0x08, 0x42, 0x3b, 0xbd, 0xb6,
        0x0f, 0x9f, 0xf3, 0x17, 0x65, 0xef, 0x0d, 0xb1,
        0x58, 0xa4, 0xd0, 0xda, 0x70, 0xeb, 0x53, 0x4b,
        0x12, 0x01, 0x08, 0x0e, 0x09, 0x23, 0xb4, 0x34,
        0xd0, 0xf4, 0xbd, 0x80, 0x0d, 0x2e, 0xaf, 0xf2,
        0x0c, 0xb0, 0xc6, 0x45, 0x23, 0xb0, 0x6f, 0xa4,
        0xbe, 0xba, 0x96, 0xb4, 0x7d, 0x8a, 0x76, 0x9f,
        0x88, 0x4a, 0xdb, 0x52, 0x1a, 0x77, 0x90, 0x85,
        0x4a, 0xc9, 0x47, 0x0f, 0xdf, 0x5e, 0xae
        };
        static const CK_BYTE xB[32] = {
        0xf4, 0xdc, 0x30, 0xc7, 0x7b, 0x2c, 0xca, 0x08,
        0xb9, 0xb4, 0xd0, 0xa2, 0x38, 0x51, 0xe8, 0x39,
        0x67, 0xb1, 0x00, 0xa8, 0x94, 0x98, 0x48, 0xf9,
        0xf8, 0x8e, 0x97, 0xf0, 0x10, 0x94, 0x13, 0x6e
        };
        static const CK_BYTE yB255[255] = {
        0xb3, 0x34, 0xbf, 0x3e, 0x62, 0x95, 0xbc, 0xde,
        0x5a, 0x7e, 0xac, 0x27, 0x6a, 0x39, 0x0c, 0xf0,
        0xad, 0xf8, 0x01, 0x35, 0xc2, 0xba, 0xbc, 0xc6,
        0xfc, 0x7a, 0xeb, 0x09, 0x2a, 0xe4, 0x8e, 0x71,
        0x7b, 0xa1, 0x0d, 0xe2, 0xac, 0x5d, 0xd2, 0x07,
        0x5a, 0xcb, 0x27, 0x28, 0x18, 0x7e, 0x9d, 0xe8,
        0x49, 0x71, 0x19, 0x93, 0x56, 0x08, 0x55, 0x2c,
        0x6b, 0x35, 0x29, 0x28, 0xb2, 0x08, 0x6a, 0x51,
        0xde, 0xfc, 0x0c, 0x51, 0x0b, 0xf5, 0x63, 0xe7,
        0xae, 0xf1, 0x9e, 0xc7, 0xa1, 0xba, 0x29, 0xb9,
        0x0b, 0x0d, 0xba, 0x2b, 0xbc, 0x86, 0xd1, 0xee,
        0x7e, 0x0b, 0x51, 0xd8, 0x24, 0xfa, 0xcf, 0x5f,
        0xcb, 0xf7, 0x2a, 0x1f, 0xb0, 0x7b, 0x9f, 0xc2,
        0x8a, 0x8b, 0x42, 0xe3, 0x8d, 0x82, 0x78, 0x13,
        0xb8, 0x14, 0xfe, 0xfa, 0xae, 0xc9, 0x0f, 0x8f,
        0x99, 0x42, 0x9a, 0x3e, 0x71, 0x84, 0xa1, 0x5c,
        0xb8, 0xbc, 0x59, 0xd9, 0xf7, 0xe2, 0xa5, 0x54,
        0xf6, 0x17, 0x26, 0xa8, 0xbd, 0xf1, 0xa6, 0x27,
        0x2f, 0x14, 0x78, 0xcd, 0xc2, 0x4f, 0xc1, 0x33,
        0x05, 0x90, 0x09, 0x01, 0x54, 0x8f, 0xfd, 0x8d,
        0xd4, 0x54, 0x4b, 0x2a, 0x3f, 0x38, 0x2f, 0x8a,
        0x18, 0x41, 0x98, 0x58, 0x8c, 0x8c, 0xb1, 0xf6,
        0x7a, 0x42, 0xf4, 0x3c, 0x74, 0xb8, 0x59, 0x05,
        0x7f, 0x80, 0x48, 0x72, 0x53, 0x46, 0x84, 0x85,
        0x31, 0x53, 0xc1, 0x46, 0x6f, 0x99, 0x75, 0x94,
        0x8c, 0x78, 0x22, 0x8a, 0x34, 0x79, 0x07, 0x2b,
        0x17, 0x78, 0x3e, 0x10, 0x9a, 0xdc, 0x0b, 0x22,
        0x14, 0xad, 0x79, 0x5e, 0xe5, 0x64, 0xe5, 0xad,
        0x72, 0x1d, 0x99, 0x93, 0x6d, 0x10, 0x42, 0xbc,
        0x7d, 0x95, 0xc9, 0x47, 0x74, 0x4e, 0x13, 0xae,
        0x79, 0xc6, 0xed, 0x4f, 0xef, 0x3e, 0x64, 0xfb,
        0x21, 0xba, 0x22, 0xa6, 0xd8, 0x8b, 0x70
        };
        static const CK_BYTE zExp[256] = {
        0x42, 0xb8, 0x29, 0x49, 0x99, 0xd5, 0x38, 0x58,
        0x8b, 0x43, 0x5a, 0x6b, 0xc0, 0x8c, 0x58, 0xdf,
        0x87, 0x3f, 0x8a, 0xdb, 0x5e, 0x8e, 0x4d, 0x60,
        0x81, 0xb4, 0x1c, 0x39, 0xda, 0xe8, 0x76, 0x8f,
        0x58, 0xdf, 0x80, 0x4c, 0x78, 0xda, 0x0d, 0x01,
        0x52, 0xd6, 0x7d, 0xc6, 0xa7, 0xbc, 0x68, 0xeb,
        0x23, 0x19, 0xee, 0x59, 0xfa, 0x91, 0x48, 0x0a,
        0xe4, 0xdd, 0x7e, 0xfb, 0xf4, 0x56, 0xcc, 0xcf,
        0xcb, 0xd7, 0x53, 0xcb, 0x8c, 0x24, 0xcd, 0x68,
        0x74, 0x26, 0xb3, 0xde, 0xd2, 0x39, 0x19, 0xb8,
        0x79, 0xed, 0x68, 0x28, 0x3f, 0xce, 0x4c, 0x1e,
        0x72, 0xe7, 0x74, 0xda, 0xe3, 0xe5, 0x19, 0x9a,
        0x21, 0x66, 0x3a, 0x9d, 0xdd, 0xeb, 0xe0, 0xd3,
        0x02, 0x03, 0x25, 0xb3, 0x60, 0x26, 0x11, 0x2f,
        0x97, 0xbb, 0xb0, 0x2e, 0xd5, 0xfd, 0xb2, 0xee,
        0x3f, 0x2a, 0x06, 0x19, 0xe8, 0xb3, 0xd5, 0x8b,
        0xcf, 0xb8, 0xf9, 0x47, 0x61, 0x53, 0x11, 0x1a,
        0xa4, 0xc5, 0xbd, 0xbf, 0x48, 0xbf, 0x12, 0x1a,
        0x95, 0xf3, 0x60, 0xfe, 0x36, 0xf4, 0x9c, 0xdc,
        0x53, 0x6e, 0x5f, 0x43, 0xbc, 0x80, 0xb0, 0x50,
        0x74, 0xb0, 0x6e, 0x50, 0x0f, 0x93, 0x63, 0xc4,
        0xfe, 0x9f, 0xcc, 0xb2, 0x24, 0x74, 0x28, 0x61,
        0xe9, 0x9a, 0x3e, 0xf5, 0xe1, 0x8f, 0xaf, 0x88,
        0x09, 0x41, 0xe5, 0xb4, 0x66, 0x51, 0x2f, 0xf5,
        0x58, 0xf2, 0xbc, 0x93, 0xa2, 0x17, 0x52, 0x89,
        0x2c, 0xca, 0x58, 0xe5, 0x7f, 0x9e, 0xb0, 0xa2,
        0x87, 0x7e, 0x74, 0xc6, 0x14, 0x94, 0xf2, 0xef,
        0x4c, 0x82, 0x90, 0xee, 0xe8, 0x22, 0x8c, 0xd0,
        0xfa, 0xfe, 0x49, 0x62, 0x3a, 0xa4, 0xb9, 0x71,
        0xa4, 0x7e, 0x45, 0x05, 0xfc, 0x72, 0x1f, 0xf8,
        0x5b, 0xae, 0x5e, 0x77, 0x7c, 0x60, 0x29, 0x0f,
        0xaa, 0xf8, 0xe0, 0x05, 0x5f, 0x09, 0x76, 0x25
        };
        CK_OBJECT_CLASS fvcls = CKO_PRIVATE_KEY;
        CK_OBJECT_HANDLE fhA = 0, fhB = 0, fs1 = 0, fs2 = 0, fs3 = 0, fs4 = 0;
        CK_BYTE yA256[256], tailed[256], got[256];
        CK_ATTRIBUTE fvA[] = {
          { CKA_CLASS, &fvcls, sizeof(fvcls) },
          { CKA_KEY_TYPE, &dhkt, sizeof(dhkt) },
          { CKA_PRIME, (CK_VOID_PTR) ffdhe2048, sizeof(ffdhe2048) },
          { CKA_BASE, dhg, sizeof(dhg) },
          { CKA_VALUE, (CK_VOID_PTR) xA, sizeof(xA) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_DERIVE, &bTrue, sizeof(bTrue) }
        };
        CK_ATTRIBUTE fvB[7];
        CK_ATTRIBUTE fget[1];
        memcpy(fvB, fvA, sizeof(fvA));
        fvB[4].pValue = (CK_VOID_PTR) xB;
        memset(yA256, 0, sizeof(yA256));
        memcpy(yA256 + 1, yA255, sizeof(yA255));
        memset(tailed, 0xA5, sizeof(tailed));
        memcpy(tailed, yA255, sizeof(yA255));
        CHECKC(be_bitlen(yA255, 255) == 2039 && be_bitlen(yB255, 255) == 2040,
               "DH fixture publics are shorter than 256 bytes");
        rv = f->C_CreateObject(ssess, fvA, 7, &fhA);
        CHECKC(rv == CKR_OK && fhA != 0, "DH fixture private A imports");
        rv = f->C_CreateObject(ssess, fvB, 7, &fhB);
        CHECKC(rv == CKR_OK && fhB != 0, "DH fixture private B imports");
        fget[0].type = CKA_VALUE;
        dhdm.mechanism = CKM_DH_PKCS_DERIVE;
        /* peer = YB (255 bytes, true length) -> A. */
        dhdm.pParameter = (CK_VOID_PTR) yB255;
        dhdm.ulParameterLen = sizeof(yB255);
        rv = f->C_DeriveKey(ssess, &dhdm, fhA, dhDtmpl, 6, &fs1);
        CHECKC(rv == CKR_OK && fs1 != 0, "DH short-peer derive A ok");
        /* peer = YA (255 bytes) -> B. */
        dhdm.pParameter = (CK_VOID_PTR) yA255;
        dhdm.ulParameterLen = sizeof(yA255);
        rv = f->C_DeriveKey(ssess, &dhdm, fhB, dhDtmpl, 6, &fs2);
        CHECKC(rv == CKR_OK && fs2 != 0, "DH short-peer derive B ok");
        /* peer = YA with a leading zero byte (256 bytes): same value. */
        dhdm.pParameter = yA256;
        dhdm.ulParameterLen = sizeof(yA256);
        rv = f->C_DeriveKey(ssess, &dhdm, fhB, dhDtmpl, 6, &fs3);
        CHECKC(rv == CKR_OK && fs3 != 0, "DH leading-zero peer derive ok");
        fget[0].pValue = got; fget[0].ulValueLen = sizeof(got);
        rv = f->C_GetAttributeValue(ssess, fs1, fget, 1);
        CHECKC(rv == CKR_OK && fget[0].ulValueLen == 256 &&
                   memcmp(got, zExp, 256) == 0,
               "DH short-peer secret A equals independent expected");
        if (rv != CKR_OK || memcmp(got, zExp, 256) != 0) {
          printf("crypto: diag: DH fixture A rv=0x%lx len=%lu\n",
                 (unsigned long) rv, (unsigned long) fget[0].ulValueLen);
          dump_hex("got", got, fget[0].ulValueLen <= 256 ? fget[0].ulValueLen : 256);
          dump_hex("expected", zExp, 256);
        }
        fget[0].pValue = got; fget[0].ulValueLen = sizeof(got);
        rv = f->C_GetAttributeValue(ssess, fs2, fget, 1);
        CHECKC(rv == CKR_OK && fget[0].ulValueLen == 256 &&
                   memcmp(got, zExp, 256) == 0,
               "DH short-peer secret B equals independent expected");
        if (rv != CKR_OK || memcmp(got, zExp, 256) != 0) {
          printf("crypto: diag: DH fixture B rv=0x%lx len=%lu\n",
                 (unsigned long) rv, (unsigned long) fget[0].ulValueLen);
          dump_hex("got", got, fget[0].ulValueLen <= 256 ? fget[0].ulValueLen : 256);
          dump_hex("expected", zExp, 256);
        }
        fget[0].pValue = got; fget[0].ulValueLen = sizeof(got);
        rv = f->C_GetAttributeValue(ssess, fs3, fget, 1);
        CHECKC(rv == CKR_OK && fget[0].ulValueLen == 256 &&
                   memcmp(got, zExp, 256) == 0,
               "DH leading-zero peer gives the same secret");
        /* Control: the old fixed-width forwarding (255-byte YA followed
         * by an unfilled tail, length 256) is a DIFFERENT number; it must
         * not yield the agreed secret.  This is the failure shape of the
         * former oracle whenever a public value was shorter. */
        dhdm.pParameter = tailed;
        dhdm.ulParameterLen = sizeof(tailed);
        rv = f->C_DeriveKey(ssess, &dhdm, fhB, dhDtmpl, 6, &fs4);
        if (rv == CKR_OK) {
          fget[0].pValue = got; fget[0].ulValueLen = sizeof(got);
          rv = f->C_GetAttributeValue(ssess, fs4, fget, 1);
          CHECKC(rv == CKR_OK && memcmp(got, zExp, 256) != 0,
                 "DH peer with an unfilled fixed-width tail does not agree");
        } else {
          CHECKC(fs4 == 0, "DH peer with an unfilled fixed-width tail refused");
        }
      }
      dhdm.pParameter = NULL_PTR;
      dhdm.ulParameterLen = 0;
      rv = f->C_DeriveKey(ssess, &dhdm, dhPrivA, dhDtmpl, 6, &dhBad);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && dhBad == 0,
             "DH derive without peer refused typed");
      memcpy(dhShortT, dhPubT, sizeof(dhPubT[0]) * 3);
      memcpy(&dhShortT[3], &dhPubT[4], sizeof(dhPubT[0]) * 2);
      rv = f->C_GenerateKeyPair(ssess, &dhkgm, dhShortT, 5, dhPrivT, 4,
                                &dhBad, &dhS1);
      CHECKC(rv == CKR_TEMPLATE_INCOMPLETE, "DH keygen without base is INCOMPLETE");
    }
    /* EdDSA: Edwards keypair -> sign/verify. The struct is
     * optional (v3.2 Table 73: Ed25519 params Not Required; the
     * rc2 oracle registry marks param_required=False): NULL
     * serves pure. The shim maps CKM_EDDSA both
     * parameterless and as the eddsa shape, so both forms
     * forward transparently in both topologies (no
     * ECDSA-DER-style proxy branch needed). */
    {
      CK_KEY_TYPE ekt = CKK_EC_EDWARDS;
      CK_OBJECT_HANDLE epub = 0, epriv = 0;
      CK_BYTE edParams[] = { 0x06, 0x03, 0x2B, 0x65, 0x70 };
      CK_MECHANISM ekgm, esm, enm, ebm;
      CK_EDDSA_PARAMS epure, ebad;
      CK_ATTRIBUTE epubT[5];
      CK_ATTRIBUTE eprivT[4];
      CK_ATTRIBUTE eshortT[3];
      ekgm.mechanism = CKM_EC_EDWARDS_KEY_PAIR_GEN;
      ekgm.pParameter = NULL_PTR;
      ekgm.ulParameterLen = 0;
      eshortT[0].type = CKA_CLASS;
      eshortT[0].pValue = &pcls;
      eshortT[0].ulValueLen = sizeof(pcls);
      eshortT[1].type = CKA_KEY_TYPE;
      eshortT[1].pValue = &ekt;
      eshortT[1].ulValueLen = sizeof(ekt);
      eshortT[2].type = CKA_TOKEN;
      eshortT[2].pValue = &bFalse;
      eshortT[2].ulValueLen = sizeof(bFalse);
      eprivT[0].type = CKA_CLASS;
      eprivT[0].pValue = &scls;
      eprivT[0].ulValueLen = sizeof(scls);
      eprivT[1].type = CKA_KEY_TYPE;
      eprivT[1].pValue = &ekt;
      eprivT[1].ulValueLen = sizeof(ekt);
      eprivT[2].type = CKA_TOKEN;
      eprivT[2].pValue = &bFalse;
      eprivT[2].ulValueLen = sizeof(bFalse);
      eprivT[3].type = CKA_SIGN;
      eprivT[3].pValue = &bTrue;
      eprivT[3].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKeyPair(ssess, &ekgm, eshortT, 3, eprivT, 4,
                                &epub, &epriv);
      CHECKC(rv == CKR_TEMPLATE_INCOMPLETE,
             "Edwards keypair without EC_PARAMS is INCOMPLETE");
      epubT[0].type = CKA_CLASS;
      epubT[0].pValue = &pcls;
      epubT[0].ulValueLen = sizeof(pcls);
      epubT[1].type = CKA_KEY_TYPE;
      epubT[1].pValue = &ekt;
      epubT[1].ulValueLen = sizeof(ekt);
      epubT[2].type = CKA_EC_PARAMS;
      epubT[2].pValue = edParams;
      epubT[2].ulValueLen = sizeof(edParams);
      epubT[3].type = CKA_TOKEN;
      epubT[3].pValue = &bFalse;
      epubT[3].ulValueLen = sizeof(bFalse);
      epubT[4].type = CKA_VERIFY;
      epubT[4].pValue = &bTrue;
      epubT[4].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKeyPair(ssess, &ekgm, epubT, 5, eprivT, 4,
                                &epub, &epriv);
      CHECKC(rv == CKR_OK && epub != 0 && epriv != 0, "Edwards pair mints");
      epure.phFlag = CK_FALSE;
      epure.ulContextDataLen = 0;
      epure.pContextData = NULL_PTR;
      esm.mechanism = CKM_EDDSA;
      esm.pParameter = &epure;
      esm.ulParameterLen = sizeof(epure);
      enm.mechanism = CKM_EDDSA;
      enm.pParameter = NULL_PTR;
      enm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &esm, epriv);
      CHECKC(rv == CKR_OK, "EdDSA struct SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "eddsa-consumer", 14, sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 64, "EdDSA sign yields 64 bytes");
      rv = f->C_VerifyInit(ssess, &esm, epub);
      CHECKC(rv == CKR_OK, "EdDSA struct VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "eddsa-consumer", 14, sig, sigLen);
      CHECKC(rv == CKR_OK, "EdDSA struct verify ok");
      ebad.phFlag = CK_TRUE;
      ebad.ulContextDataLen = 0;
      ebad.pContextData = NULL_PTR;
      ebm.mechanism = CKM_EDDSA;
      ebm.pParameter = &ebad;
      ebm.ulParameterLen = sizeof(ebad);
      rv = f->C_SignInit(ssess, &ebm, epriv);
      /* PKCS#11 v3.1 section 5.1.6: an invalid mechanism parameter value
       * is CKR_MECHANISM_PARAM_INVALID. */
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
             "EdDSA prehash struct refused");
      rv = f->C_SignInit(ssess, &enm, epriv);
      CHECKC(rv == CKR_OK,
             "EdDSA NULL-params SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "eddsa-consumer", 14, sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 64,
             "EdDSA NULL-params sign yields 64 bytes");
      rv = f->C_VerifyInit(ssess, &enm, epub);
      CHECKC(rv == CKR_OK,
             "EdDSA NULL-params VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "eddsa-consumer", 14, sig, sigLen);
      CHECKC(rv == CKR_OK,
             "EdDSA NULL-params verify ok");
      /* Tamper under the struct params (sig holds 64 valid
       * bytes; re-init for tamper). */
      rv = f->C_VerifyInit(ssess, &esm, epub);
      CHECKC(rv == CKR_OK, "EdDSA re-init for tamper");
      sig[sigLen - 1] ^= 0xFF;
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "eddsa-consumer", 14, sig, sigLen);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "tampered EdDSA refused");
    }
    /* ML-DSA: keypair (the set rides the public template; the
     * mechanism takes no parameter) -> sign/verify. The struct
     * is OPTIONAL (PKCS #11 v3.2: absent means hedge-preferred,
     * empty context): NULL params serve - same as EdDSA.
     * Hedge 0/1/2 serve; anything else refuses
     * ARGUMENTS_BAD. */
    {
      CK_KEY_TYPE mkt = CKK_ML_DSA;
      CK_OBJECT_HANDLE mpub = 0, mpriv = 0;
      CK_OBJECT_HANDLE dpub = 0, dpriv = 0;
      CK_ULONG mset44 = CKP_ML_DSA_44;
      CK_ULONG msetBad = 7;
      CK_MECHANISM mkgm, mnm, msm, mcm, mdm, mbm;
      CK_SIGN_ADDITIONAL_CONTEXT mctx, mdet, mbad;
      CK_BYTE mctxBuf[] = { 'C', 'T', 'X' };
      CK_ATTRIBUTE mpubT[5];
      CK_ATTRIBUTE mprivT[4];
      CK_ATTRIBUTE mshortT[4];
      CK_BYTE msig[5000];
      CK_BYTE mdet1[5000];
      CK_ULONG msigLen;
      CK_ULONG mdetLen;
      mkgm.mechanism = CKM_ML_DSA_KEY_PAIR_GEN;
      mkgm.pParameter = NULL_PTR;
      mkgm.ulParameterLen = 0;
      mshortT[0].type = CKA_CLASS;
      mshortT[0].pValue = &pcls;
      mshortT[0].ulValueLen = sizeof(pcls);
      mshortT[1].type = CKA_KEY_TYPE;
      mshortT[1].pValue = &mkt;
      mshortT[1].ulValueLen = sizeof(mkt);
      mshortT[2].type = CKA_TOKEN;
      mshortT[2].pValue = &bFalse;
      mshortT[2].ulValueLen = sizeof(bFalse);
      mshortT[3].type = CKA_VERIFY;
      mshortT[3].pValue = &bTrue;
      mshortT[3].ulValueLen = sizeof(bTrue);
      mprivT[0].type = CKA_CLASS;
      mprivT[0].pValue = &scls;
      mprivT[0].ulValueLen = sizeof(scls);
      mprivT[1].type = CKA_KEY_TYPE;
      mprivT[1].pValue = &mkt;
      mprivT[1].ulValueLen = sizeof(mkt);
      mprivT[2].type = CKA_TOKEN;
      mprivT[2].pValue = &bFalse;
      mprivT[2].ulValueLen = sizeof(bFalse);
      mprivT[3].type = CKA_SIGN;
      mprivT[3].pValue = &bTrue;
      mprivT[3].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKeyPair(ssess, &mkgm, mshortT, 4, mprivT, 4,
                                &dpub, &dpriv);
      CHECKC(rv == CKR_OK && dpub != 0 && dpriv != 0,
             "ML-DSA pair mints without a set (default 65)");
      mpubT[0].type = CKA_CLASS;
      mpubT[0].pValue = &pcls;
      mpubT[0].ulValueLen = sizeof(pcls);
      mpubT[1].type = CKA_KEY_TYPE;
      mpubT[1].pValue = &mkt;
      mpubT[1].ulValueLen = sizeof(mkt);
      mpubT[2].type = CKA_PARAMETER_SET;
      mpubT[2].pValue = &mset44;
      mpubT[2].ulValueLen = sizeof(mset44);
      mpubT[3].type = CKA_TOKEN;
      mpubT[3].pValue = &bFalse;
      mpubT[3].ulValueLen = sizeof(bFalse);
      mpubT[4].type = CKA_VERIFY;
      mpubT[4].pValue = &bTrue;
      mpubT[4].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKeyPair(ssess, &mkgm, mpubT, 5, mprivT, 4,
                                &mpub, &mpriv);
      CHECKC(rv == CKR_OK && mpub != 0 && mpriv != 0, "ML-DSA-44 pair mints");
      mpubT[2].pValue = &msetBad;
      rv = f->C_GenerateKeyPair(ssess, &mkgm, mpubT, 5, mprivT, 4,
                                &dpub, &dpriv);
      CHECKC(rv == CKR_PARAMETER_SET_NOT_SUPPORTED,
             "ML-DSA keypair with unknown set is not supported");
      mnm.mechanism = CKM_ML_DSA;
      mnm.pParameter = NULL_PTR;
      mnm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &mnm, mpriv);
      CHECKC(rv == CKR_OK, "ML-DSA NULL-params SignInit ok");
      msigLen = sizeof(msig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, &msigLen);
      CHECKC(rv == CKR_OK && msigLen == 2420, "ML-DSA sign yields 2420 bytes");
      rv = f->C_VerifyInit(ssess, &mnm, mpub);
      CHECKC(rv == CKR_OK, "ML-DSA NULL-params VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, msigLen);
      CHECKC(rv == CKR_OK, "ML-DSA NULL-params verify ok");
      mctx.hedgeVariant = CKH_HEDGE_PREFERRED;
      mctx.pContext = mctxBuf;
      mctx.ulContextLen = sizeof(mctxBuf);
      msm.mechanism = CKM_ML_DSA;
      msm.pParameter = &mctx;
      msm.ulParameterLen = sizeof(mctx);
      rv = f->C_SignInit(ssess, &msm, mpriv);
      CHECKC(rv == CKR_OK, "ML-DSA context SignInit ok");
      msigLen = sizeof(msig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, &msigLen);
      CHECKC(rv == CKR_OK && msigLen == 2420, "ML-DSA context sign yields 2420 bytes");
      rv = f->C_VerifyInit(ssess, &msm, mpub);
      CHECKC(rv == CKR_OK, "ML-DSA context VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, msigLen);
      CHECKC(rv == CKR_OK, "ML-DSA context verify ok");
      rv = f->C_VerifyInit(ssess, &mnm, mpub);
      CHECKC(rv == CKR_OK, "ML-DSA re-init pure for separation");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, msigLen);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "context sig under pure refused");
      mdet.hedgeVariant = CKH_DETERMINISTIC_REQUIRED;
      mdet.pContext = NULL_PTR;
      mdet.ulContextLen = 0;
      mdm.mechanism = CKM_ML_DSA;
      mdm.pParameter = &mdet;
      mdm.ulParameterLen = sizeof(mdet);
      mcm.mechanism = CKM_ML_DSA;
      mcm.pParameter = &mdet;
      mcm.ulParameterLen = sizeof(mdet);
      rv = f->C_SignInit(ssess, &mdm, mpriv);
      CHECKC(rv == CKR_OK, "ML-DSA deterministic SignInit ok");
      mdetLen = sizeof(mdet1);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, mdet1, &mdetLen);
      CHECKC(rv == CKR_OK && mdetLen == 2420, "ML-DSA deterministic signs");
      rv = f->C_SignInit(ssess, &mdm, mpriv);
      CHECKC(rv == CKR_OK, "ML-DSA deterministic re-init ok");
      msigLen = sizeof(msig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, &msigLen);
      CHECKC(rv == CKR_OK && msigLen == mdetLen &&
                 memcmp(msig, mdet1, msigLen) == 0,
             "ML-DSA deterministic reproduces");
      rv = f->C_VerifyInit(ssess, &mcm, mpub);
      CHECKC(rv == CKR_OK, "ML-DSA deterministic VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, msigLen);
      CHECKC(rv == CKR_OK, "ML-DSA deterministic verify ok");
      mbad.hedgeVariant = 3;
      mbad.pContext = NULL_PTR;
      mbad.ulContextLen = 0;
      mbm.mechanism = CKM_ML_DSA;
      mbm.pParameter = &mbad;
      mbm.ulParameterLen = sizeof(mbad);
      rv = f->C_SignInit(ssess, &mbm, mpriv);
      /* PKCS#11 v3.1 section 5.1.6: an invalid mechanism parameter value
       * is CKR_MECHANISM_PARAM_INVALID. */
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "ML-DSA bad-hedge struct refused");
      /* Tamper under NULL params (msig still holds the 2420
       * deterministic-signed bytes; the refusal started no op). */
      rv = f->C_VerifyInit(ssess, &mnm, mpub);
      CHECKC(rv == CKR_OK, "ML-DSA re-init for tamper");
      msig[msigLen - 1] ^= 0xFF;
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, msigLen);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "tampered ML-DSA refused");
    }
    /* SLH-DSA: keypair (the set rides the public template; the
     * mechanism takes no parameter) -> sign/verify. Like ML-DSA
     * the context struct is OPTIONAL (absent means
     * hedge-preferred, empty context): NULL params serve pure.
     * Hedge 0/1/2 serve; anything else refuses
     * ARGUMENTS_BAD. Default set is 1 (SHA2-128s). */
    {
      CK_KEY_TYPE skt = CKK_SLH_DSA;
      CK_OBJECT_HANDLE spub = 0, spriv = 0;
      CK_OBJECT_HANDLE dpub = 0, dpriv = 0;
      CK_ULONG sset1 = CKP_SLH_DSA_SHA2_128S;
      CK_ULONG ssetBad = 13;
      CK_MECHANISM skgm, snm, ssm, scm, sdm, sbm;
      CK_SIGN_ADDITIONAL_CONTEXT sctx, sdet, sbad;
      CK_BYTE sctxBuf[] = { 'C', 'T', 'X' };
      CK_ATTRIBUTE spubT[5];
      CK_ATTRIBUTE sprivT[4];
      CK_ATTRIBUTE sshortT[4];
      CK_BYTE ssig[8000];
      CK_BYTE sdet1[8000];
      CK_ULONG ssigLen;
      CK_ULONG sdetLen;
      skgm.mechanism = CKM_SLH_DSA_KEY_PAIR_GEN;
      skgm.pParameter = NULL_PTR;
      skgm.ulParameterLen = 0;
      sshortT[0].type = CKA_CLASS;
      sshortT[0].pValue = &pcls;
      sshortT[0].ulValueLen = sizeof(pcls);
      sshortT[1].type = CKA_KEY_TYPE;
      sshortT[1].pValue = &skt;
      sshortT[1].ulValueLen = sizeof(skt);
      sshortT[2].type = CKA_TOKEN;
      sshortT[2].pValue = &bFalse;
      sshortT[2].ulValueLen = sizeof(bFalse);
      sshortT[3].type = CKA_VERIFY;
      sshortT[3].pValue = &bTrue;
      sshortT[3].ulValueLen = sizeof(bTrue);
      sprivT[0].type = CKA_CLASS;
      sprivT[0].pValue = &scls;
      sprivT[0].ulValueLen = sizeof(scls);
      sprivT[1].type = CKA_KEY_TYPE;
      sprivT[1].pValue = &skt;
      sprivT[1].ulValueLen = sizeof(skt);
      sprivT[2].type = CKA_TOKEN;
      sprivT[2].pValue = &bFalse;
      sprivT[2].ulValueLen = sizeof(bFalse);
      sprivT[3].type = CKA_SIGN;
      sprivT[3].pValue = &bTrue;
      sprivT[3].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKeyPair(ssess, &skgm, sshortT, 4, sprivT, 4,
                                &dpub, &dpriv);
      CHECKC(rv == CKR_OK && dpub != 0 && dpriv != 0,
             "SLH-DSA pair mints without a set (default SHA2-128s)");
      spubT[0].type = CKA_CLASS;
      spubT[0].pValue = &pcls;
      spubT[0].ulValueLen = sizeof(pcls);
      spubT[1].type = CKA_KEY_TYPE;
      spubT[1].pValue = &skt;
      spubT[1].ulValueLen = sizeof(skt);
      spubT[2].type = CKA_PARAMETER_SET;
      spubT[2].pValue = &sset1;
      spubT[2].ulValueLen = sizeof(sset1);
      spubT[3].type = CKA_TOKEN;
      spubT[3].pValue = &bFalse;
      spubT[3].ulValueLen = sizeof(bFalse);
      spubT[4].type = CKA_VERIFY;
      spubT[4].pValue = &bTrue;
      spubT[4].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKeyPair(ssess, &skgm, spubT, 5, sprivT, 4,
                                &spub, &spriv);
      CHECKC(rv == CKR_OK && spub != 0 && spriv != 0, "SLH-DSA-128s pair mints");
      spubT[2].pValue = &ssetBad;
      rv = f->C_GenerateKeyPair(ssess, &skgm, spubT, 5, sprivT, 4,
                                &dpub, &dpriv);
      CHECKC(rv == CKR_PARAMETER_SET_NOT_SUPPORTED,
             "SLH-DSA keypair with unknown set is not supported");
      snm.mechanism = CKM_SLH_DSA;
      snm.pParameter = NULL_PTR;
      snm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &snm, spriv);
      CHECKC(rv == CKR_OK, "SLH-DSA NULL-params SignInit ok");
      ssigLen = sizeof(ssig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, &ssigLen);
      CHECKC(rv == CKR_OK && ssigLen == 7856, "SLH-DSA sign yields 7856 bytes");
      rv = f->C_VerifyInit(ssess, &snm, spub);
      CHECKC(rv == CKR_OK, "SLH-DSA NULL-params VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, ssigLen);
      CHECKC(rv == CKR_OK, "SLH-DSA NULL-params verify ok");
      sctx.hedgeVariant = CKH_HEDGE_PREFERRED;
      sctx.pContext = sctxBuf;
      sctx.ulContextLen = sizeof(sctxBuf);
      ssm.mechanism = CKM_SLH_DSA;
      ssm.pParameter = &sctx;
      ssm.ulParameterLen = sizeof(sctx);
      rv = f->C_SignInit(ssess, &ssm, spriv);
      CHECKC(rv == CKR_OK, "SLH-DSA context SignInit ok");
      ssigLen = sizeof(ssig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, &ssigLen);
      CHECKC(rv == CKR_OK && ssigLen == 7856, "SLH-DSA context sign yields 7856 bytes");
      rv = f->C_VerifyInit(ssess, &ssm, spub);
      CHECKC(rv == CKR_OK, "SLH-DSA context VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, ssigLen);
      CHECKC(rv == CKR_OK, "SLH-DSA context verify ok");
      rv = f->C_VerifyInit(ssess, &snm, spub);
      CHECKC(rv == CKR_OK, "SLH-DSA re-init pure for separation");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, ssigLen);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "context sig under pure refused");
      sdet.hedgeVariant = CKH_DETERMINISTIC_REQUIRED;
      sdet.pContext = NULL_PTR;
      sdet.ulContextLen = 0;
      sdm.mechanism = CKM_SLH_DSA;
      sdm.pParameter = &sdet;
      sdm.ulParameterLen = sizeof(sdet);
      scm.mechanism = CKM_SLH_DSA;
      scm.pParameter = &sdet;
      scm.ulParameterLen = sizeof(sdet);
      rv = f->C_SignInit(ssess, &sdm, spriv);
      CHECKC(rv == CKR_OK, "SLH-DSA deterministic SignInit ok");
      sdetLen = sizeof(sdet1);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, sdet1, &sdetLen);
      CHECKC(rv == CKR_OK && sdetLen == 7856, "SLH-DSA deterministic signs");
      rv = f->C_SignInit(ssess, &sdm, spriv);
      CHECKC(rv == CKR_OK, "SLH-DSA deterministic re-init ok");
      ssigLen = sizeof(ssig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, &ssigLen);
      CHECKC(rv == CKR_OK && ssigLen == sdetLen &&
                 memcmp(ssig, sdet1, ssigLen) == 0,
             "SLH-DSA deterministic reproduces");
      rv = f->C_VerifyInit(ssess, &scm, spub);
      CHECKC(rv == CKR_OK, "SLH-DSA deterministic VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, ssigLen);
      CHECKC(rv == CKR_OK, "SLH-DSA deterministic verify ok");
      sbad.hedgeVariant = 3;
      sbad.pContext = NULL_PTR;
      sbad.ulContextLen = 0;
      sbm.mechanism = CKM_SLH_DSA;
      sbm.pParameter = &sbad;
      sbm.ulParameterLen = sizeof(sbad);
      rv = f->C_SignInit(ssess, &sbm, spriv);
      /* PKCS#11 v3.1 section 5.1.6: an invalid mechanism parameter value
       * is CKR_MECHANISM_PARAM_INVALID. */
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "SLH-DSA bad-hedge struct refused");
      /* Tamper under NULL params (ssig still holds the 7856
       * deterministic-signed bytes; the refusal started no op). */
      rv = f->C_VerifyInit(ssess, &snm, spub);
      CHECKC(rv == CKR_OK, "SLH-DSA re-init for tamper");
      ssig[ssigLen - 1] ^= 0xFF;
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, ssigLen);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "tampered SLH-DSA refused");
    }
    /* DES3-MAC: keygen (16/24 via CKA_VALUE_LEN) -> sign/verify.
     * The plain row emits the first 4 of the CBC-MAC block (the
     * spec half-block rule); the GENERAL row the requested
     * 1..8 prefix. Ragged input zero-pads. */
    {
      CK_KEY_TYPE dkt = CKK_DES3;
      CK_OBJECT_CLASS dcls = CKO_SECRET_KEY;
      CK_OBJECT_HANDLE dkey = 0, dkey2 = 0;
      CK_ULONG dvlen = 24;
      CK_MECHANISM dkgm, dnm, dgm, dbm;
      CK_ULONG dmacLen = 8;
      CK_ATTRIBUTE dktmpl[6];
      CK_BYTE dtag[8];
      CK_ULONG dtagLen;
      dkgm.mechanism = CKM_DES3_KEY_GEN;
      dkgm.pParameter = NULL_PTR;
      dkgm.ulParameterLen = 0;
      dktmpl[0].type = CKA_CLASS;
      dktmpl[0].pValue = &dcls;
      dktmpl[0].ulValueLen = sizeof(dcls);
      dktmpl[1].type = CKA_KEY_TYPE;
      dktmpl[1].pValue = &dkt;
      dktmpl[1].ulValueLen = sizeof(dkt);
      dktmpl[2].type = CKA_VALUE_LEN;
      dktmpl[2].pValue = &dvlen;
      dktmpl[2].ulValueLen = sizeof(dvlen);
      dktmpl[3].type = CKA_TOKEN;
      dktmpl[3].pValue = &bFalse;
      dktmpl[3].ulValueLen = sizeof(bFalse);
      dktmpl[4].type = CKA_SIGN;
      dktmpl[4].pValue = &bTrue;
      dktmpl[4].ulValueLen = sizeof(bTrue);
      dktmpl[5].type = CKA_VERIFY;
      dktmpl[5].pValue = &bTrue;
      dktmpl[5].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKey(ssess, &dkgm, dktmpl, 6, &dkey);
      CHECKC(rv == CKR_OK && dkey != 0, "DES3-24 keygen ok");
      dvlen = 16;
      rv = f->C_GenerateKey(ssess, &dkgm, dktmpl, 6, &dkey2);
      CHECKC(rv == CKR_OK && dkey2 != 0 && dkey2 != dkey, "DES3-16 keygen ok");
      dvlen = 32;
      dkey2 = 0;
      rv = f->C_GenerateKey(ssess, &dkgm, dktmpl, 6, &dkey2);
      CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID, "DES3-32 refused");
      dnm.mechanism = CKM_DES3_MAC;
      dnm.pParameter = NULL_PTR;
      dnm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &dnm, dkey);
      CHECKC(rv == CKR_OK, "DES3-MAC SignInit ok");
      dtagLen = sizeof(dtag);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "des3-mac-consumer-data!", 21, dtag, &dtagLen);
      CHECKC(rv == CKR_OK && dtagLen == 4, "DES3-MAC sign yields 4 bytes");
      rv = f->C_VerifyInit(ssess, &dnm, dkey);
      CHECKC(rv == CKR_OK, "DES3-MAC VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "des3-mac-consumer-data!", 21, dtag, dtagLen);
      CHECKC(rv == CKR_OK, "DES3-MAC verify ok");
      dgm.mechanism = CKM_DES3_MAC_GENERAL;
      dgm.pParameter = &dmacLen;
      dgm.ulParameterLen = sizeof(dmacLen);
      rv = f->C_SignInit(ssess, &dgm, dkey);
      CHECKC(rv == CKR_OK, "DES3-MAC-GENERAL SignInit ok");
      dtagLen = sizeof(dtag);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "des3-mac-consumer-data!", 21, dtag, &dtagLen);
      CHECKC(rv == CKR_OK && dtagLen == 8, "DES3-MAC-GENERAL sign yields 8 bytes");
      rv = f->C_VerifyInit(ssess, &dgm, dkey);
      CHECKC(rv == CKR_OK, "DES3-MAC-GENERAL VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "des3-mac-consumer-data!", 21, dtag, dtagLen);
      CHECKC(rv == CKR_OK, "DES3-MAC-GENERAL verify ok");
      dmacLen = 9;
      rv = f->C_SignInit(ssess, &dgm, dkey);
      /* PKCS#11 v3.1 section 5.1.6: invalid mechanism parameters are
       * CKR_MECHANISM_PARAM_INVALID (CKR_ARGUMENTS_BAD is generic). */
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "DES3-MAC-GENERAL length 9 refused");
      dbm.mechanism = CKM_DES3_MAC;
      dbm.pParameter = &dmacLen;
      dbm.ulParameterLen = sizeof(dmacLen);
      rv = f->C_SignInit(ssess, &dbm, dkey);
      if (!isProxy) {
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "DES3-MAC nonempty params refused");
      } else {
        /* Init params are forwarded to the backend, whose
         * MECHANISM_PARAM_INVALID (section 5.1.6) surfaces unchanged. */
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "proxied DES3-MAC nonempty params surfaces backend PARAM_INVALID");
      }
      rv = f->C_VerifyInit(ssess, &dnm, dkey);
      CHECKC(rv == CKR_OK, "DES3-MAC re-init for tamper");
      dtag[0] ^= 0xFF;
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "des3-mac-consumer-data!", 21, dtag, 4);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "tampered DES3-MAC refused");
    }
    rv = f->C_CloseSession(ssess);
    CHECKC(rv == CKR_OK, "sign session closes");
  }
  /* ---- encrypt/decrypt are real: AES-CBC-PAD and
   * AES-CBC one-shot and multipart on a real session, both
   * topologies ---- */
  {
    CK_SESSION_HANDLE esess = 0;
    CK_OBJECT_CLASS ckcls = CKO_SECRET_KEY;
    CK_KEY_TYPE akt = CKK_AES;
    CK_ULONG vlen = 32;
    CK_BBOOL bFalse = CK_FALSE;
    CK_BBOOL bTrue = CK_TRUE;
    CK_OBJECT_HANDLE ekey = 0;
    CK_BYTE iv[16];
    CK_BYTE ct[64];
    CK_BYTE pt[64];
    CK_ULONG ctLen;
    CK_ULONG ptLen;
    CK_ULONG partLen = 0;
    CK_MECHANISM em;
    CK_MECHANISM dm;
    CK_MECHANISM cm;
    memset(iv, 0xA5, sizeof(iv));
    rv = f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &esess);
    if (rv == CKR_SLOT_ID_INVALID) {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                              NULL_PTR, NULL_PTR, &esess);
      }
    }
    CHECKC(rv == CKR_OK && esess != 0, "crypt session opens");
    {
      CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_VALUE_LEN, &vlen, sizeof(vlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM kgm;
      kgm.mechanism = CKM_AES_KEY_GEN;
      kgm.pParameter = NULL_PTR;
      kgm.ulParameterLen = 0;
      rv = f->C_GenerateKey(esess, &kgm, tmpl, 6, &ekey);
      CHECKC(rv == CKR_OK && ekey != 0, "crypt AES-256 key mints");
    }
    em.mechanism = CKM_AES_CBC_PAD;
    em.pParameter = iv;
    em.ulParameterLen = sizeof(iv);
    dm.mechanism = CKM_AES_CBC_PAD;
    dm.pParameter = iv;
    dm.ulParameterLen = sizeof(iv);
    /* Encrypt one-shot + edges. */
    ctLen = sizeof(ct);
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, ct, &ctLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "encrypt without init is NOT_INITIALIZED");
    rv = f->C_EncryptInit(esess, NULL_PTR, ekey);
    CHECKC(rv == CKR_OK, "EncryptInit NULL mech with nothing active");
    {
      CK_MECHANISM noiv;
      noiv.mechanism = CKM_AES_CBC_PAD;
      noiv.pParameter = NULL_PTR;
      noiv.ulParameterLen = 0;
      rv = f->C_EncryptInit(esess, &noiv, ekey);
      /* PKCS#11 v3.1 section 5.1.6: invalid mechanism parameters are
       * CKR_MECHANISM_PARAM_INVALID (CKR_ARGUMENTS_BAD is generic). */
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "EncryptInit empty IV refused");
    }
    rv = f->C_EncryptInit(esess, &em, 9999);
    /* PKCS#11 v3.1 section 5.1.6: an unknown key handle at init is
     * CKR_KEY_HANDLE_INVALID (the init return lists carry it). */
    CHECKC(rv == CKR_KEY_HANDLE_INVALID, "EncryptInit bad key refused");
    rv = f->C_EncryptInit(esess, &em, ekey);
    CHECKC(rv == CKR_OK, "CBC-PAD EncryptInit ok");
    rv = f->C_EncryptInit(esess, &em, ekey);
    CHECKC(rv == CKR_OPERATION_ACTIVE, "second EncryptInit is ACTIVE");
    ctLen = 0;
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, NULL_PTR, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "encrypt size query reports 16");
    /* The query leaves the op live: the follow-up one-shot encrypts. */
    ctLen = sizeof(ct);
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, ct, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "one-shot after query yields 16 bytes");
    rv = f->C_EncryptInit(esess, &em, ekey);
    CHECKC(rv == CKR_OK, "re-init after one-shot");
    ctLen = 8;
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, ct, &ctLen);
    CHECKC(rv == CKR_BUFFER_TOO_SMALL && ctLen == 16,
           "short encrypt buffer reports 16");
    ctLen = sizeof(ct);
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, ct, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "one-shot encrypt yields 16 bytes");
    /* Decrypt one-shot + tamper. */
    ptLen = sizeof(pt);
    rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "decrypt without init is NOT_INITIALIZED");
    rv = f->C_DecryptInit(esess, &dm, ekey);
    CHECKC(rv == CKR_OK, "CBC-PAD DecryptInit ok");
    ptLen = sizeof(pt);
    rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 3 && memcmp(pt, "abc", 3) == 0,
           "one-shot decrypt recovers abc");
    /* Decrypt size query preserves the staged plaintext. */
    rv = f->C_DecryptInit(esess, &dm, ekey);
    CHECKC(rv == CKR_OK, "re-init for decrypt query");
    ptLen = 0;
    rv = f->C_Decrypt(esess, ct, ctLen, NULL_PTR, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 3, "decrypt size query reports 3");
    ptLen = sizeof(pt);
    rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 3 && memcmp(pt, "abc", 3) == 0,
           "one-shot after query recovers abc");
    /* Deterministic padding tamper.  Flipping a ciphertext byte
     * randomizes the whole last plaintext block, so the padding is still
     * valid about 1 time in 256.  Instead use CBC malleability: the
     * single plaintext block is "abc" + 13 x 0x0d, and P = D(C) xor IV,
     * so XOR-ing 0x0d into IV[15] turns the pad byte into 0x00, which is
     * never valid PKCS#7 padding (valid is 1..16). */
    {
      CK_BYTE badIv[16];
      CK_MECHANISM bdm;
      memcpy(badIv, iv, sizeof(badIv));
      badIv[15] ^= 0x0d;
      bdm = dm;
      bdm.pParameter = badIv;
      bdm.ulParameterLen = sizeof(badIv);
      rv = f->C_DecryptInit(esess, &bdm, ekey);
      CHECKC(rv == CKR_OK, "re-init for tamper");
      ptLen = sizeof(pt);
      rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
      CHECKC(rv == CKR_ENCRYPTED_DATA_INVALID, "tampered ciphertext refused");
      if (rv != CKR_ENCRYPTED_DATA_INVALID) {
        printf("crypto: diag: padding tamper rv=0x%lx ptLen=%lu\n",
               (unsigned long) rv, (unsigned long) ptLen);
      }
    }
    /* AES-XTS: import a 32-byte CKK_AES_XTS key, one-shot a 21-byte
     * data unit under the 16-byte tweak, roundtrip; short units
     * refused at the planner floor. */
    {
      CK_OBJECT_CLASS xtcls = CKO_SECRET_KEY;
      CK_KEY_TYPE xtkt = CKK_AES_XTS;
      CK_BYTE xtval[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
        0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf
      };
      CK_ATTRIBUTE xttmpl[] = {
        { CKA_CLASS, &xtcls, sizeof(xtcls) },
        { CKA_KEY_TYPE, &xtkt, sizeof(xtkt) },
        { CKA_VALUE, xtval, sizeof(xtval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_OBJECT_HANDLE xtkey = 0;
      CK_BYTE tweak[16] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
      };
      CK_MECHANISM xtm;
      CK_BYTE xtct[64], xtpt[64];
      CK_ULONG xtctLen, xtptLen;
      rv = f->C_CreateObject(esess, xttmpl, 6, &xtkey);
      CHECKC(rv == CKR_OK && xtkey != 0, "xts key imports");
      xtm.mechanism = CKM_AES_XTS;
      xtm.pParameter = tweak;
      xtm.ulParameterLen = sizeof(tweak);
      rv = f->C_EncryptInit(esess, &xtm, xtkey);
      CHECKC(rv == CKR_OK, "xts EncryptInit ok");
      xtctLen = sizeof(xtct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "twenty-one byte unit!", 21, xtct, &xtctLen);
      CHECKC(rv == CKR_OK && xtctLen == 21, "xts one-shot yields 21 bytes");
      rv = f->C_DecryptInit(esess, &xtm, xtkey);
      CHECKC(rv == CKR_OK, "xts DecryptInit ok");
      xtptLen = sizeof(xtpt);
      rv = f->C_Decrypt(esess, xtct, xtctLen, xtpt, &xtptLen);
      CHECKC(rv == CKR_OK && xtptLen == 21
             && memcmp(xtpt, "twenty-one byte unit!", 21) == 0,
             "xts decrypt recovers");
      rv = f->C_EncryptInit(esess, &xtm, xtkey);
      CHECKC(rv == CKR_OK, "xts re-init for short");
      xtctLen = sizeof(xtct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "short", 5, xtct, &xtctLen);
      CHECKC(rv == CKR_DATA_LEN_RANGE, "xts short unit refused");
    }
    /* Cipher-tail slice: ARIA-CBC-PAD pads unaligned input,
     * CAMELLIA-CTR streams it, AES-CBC-ENCRYPT_DATA derives from
     * it. */
    {
      CK_OBJECT_CLASS adcls = CKO_SECRET_KEY;
      CK_KEY_TYPE adkt = CKK_ARIA;
      CK_BYTE adval[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
      };
      CK_ATTRIBUTE adtmpl[] = {
        { CKA_CLASS, &adcls, sizeof(adcls) },
        { CKA_KEY_TYPE, &adkt, sizeof(adkt) },
        { CKA_VALUE, adval, sizeof(adval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_OBJECT_HANDLE adkey = 0;
      CK_BYTE adiv[16] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
      };
      CK_MECHANISM adm, ddm;
      CK_BYTE adct[32], adpt[32];
      CK_ULONG adctLen, adptLen;
      rv = f->C_CreateObject(esess, adtmpl, 6, &adkey);
      CHECKC(rv == CKR_OK && adkey != 0, "aria key imports");
      adm.mechanism = CKM_ARIA_CBC_PAD;
      adm.pParameter = adiv;
      adm.ulParameterLen = sizeof(adiv);
      ddm.mechanism = CKM_ARIA_CBC_PAD;
      ddm.pParameter = adiv;
      ddm.ulParameterLen = sizeof(adiv);
      rv = f->C_EncryptInit(esess, &adm, adkey);
      CHECKC(rv == CKR_OK, "aria-pad EncryptInit ok");
      adctLen = sizeof(adct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, adct, &adctLen);
      CHECKC(rv == CKR_OK && adctLen == 16, "aria-pad one-shot yields 16 bytes");
      rv = f->C_DecryptInit(esess, &ddm, adkey);
      CHECKC(rv == CKR_OK, "aria-pad DecryptInit ok");
      adptLen = sizeof(adpt);
      rv = f->C_Decrypt(esess, adct, adctLen, adpt, &adptLen);
      CHECKC(rv == CKR_OK && adptLen == 3 && memcmp(adpt, "abc", 3) == 0,
             "aria-pad decrypt recovers abc");
    }
    {
      CK_OBJECT_CLASS ctcls = CKO_SECRET_KEY;
      CK_KEY_TYPE ctkt = CKK_CAMELLIA;
      CK_BYTE ctval[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
      };
      CK_ATTRIBUTE cttmpl[] = {
        { CKA_CLASS, &ctcls, sizeof(ctcls) },
        { CKA_KEY_TYPE, &ctkt, sizeof(ctkt) },
        { CKA_VALUE, ctval, sizeof(ctval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_OBJECT_HANDLE ctkey = 0;
      CK_CAMELLIA_CTR_PARAMS ctpar;
      CK_MECHANISM ctm, dtm;
      CK_BYTE ctct[64], ctpt[64];
      CK_ULONG ctctLen, ctptLen;
      CK_BYTE cticb[16] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
      };
      rv = f->C_CreateObject(esess, cttmpl, 6, &ctkey);
      CHECKC(rv == CKR_OK && ctkey != 0, "camellia key imports");
      ctpar.ulCounterBits = 128;
      memcpy(ctpar.cb, cticb, sizeof(cticb));
      ctm.mechanism = CKM_CAMELLIA_CTR;
      ctm.pParameter = &ctpar;
      ctm.ulParameterLen = sizeof(ctpar);
      dtm.mechanism = CKM_CAMELLIA_CTR;
      dtm.pParameter = &ctpar;
      dtm.ulParameterLen = sizeof(ctpar);
      rv = f->C_EncryptInit(esess, &ctm, ctkey);
      CHECKC(rv == CKR_OK, "camellia-ctr EncryptInit ok");
      ctctLen = sizeof(ctct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "ragged stream input!!", 21, ctct, &ctctLen);
      CHECKC(rv == CKR_OK && ctctLen == 21, "camellia-ctr streams 21 bytes");
      rv = f->C_DecryptInit(esess, &dtm, ctkey);
      CHECKC(rv == CKR_OK, "camellia-ctr DecryptInit ok");
      ctptLen = sizeof(ctpt);
      rv = f->C_Decrypt(esess, ctct, ctctLen, ctpt, &ctptLen);
      CHECKC(rv == CKR_OK && ctptLen == 21
             && memcmp(ctpt, "ragged stream input!!", 21) == 0,
             "camellia-ctr decrypt recovers");
    }
    {
      CK_OBJECT_CLASS edcls = CKO_SECRET_KEY;
      CK_KEY_TYPE edkt = CKK_AES;
      CK_BYTE edval[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
      };
      CK_ATTRIBUTE edtmpl[] = {
        { CKA_CLASS, &edcls, sizeof(edcls) },
        { CKA_KEY_TYPE, &edkt, sizeof(edkt) },
        { CKA_VALUE, edval, sizeof(edval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_DERIVE, &bTrue, sizeof(bTrue) }
      };
      CK_OBJECT_HANDLE edkey = 0;
      CK_BYTE ediv[16] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
      };
      CK_BYTE eddata[32] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
        0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00
      };
      CK_AES_CBC_ENCRYPT_DATA_PARAMS edpar;
      CK_MECHANISM edm;
      CK_OBJECT_CLASS eddcls = CKO_SECRET_KEY;
      CK_KEY_TYPE eddkt = CKK_GENERIC_SECRET;
      CK_ULONG edlen = 32;
      CK_ATTRIBUTE eddtmpl[] = {
        { CKA_CLASS, &eddcls, sizeof(eddcls) },
        { CKA_KEY_TYPE, &eddkt, sizeof(eddkt) },
        { CKA_VALUE_LEN, &edlen, sizeof(edlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_SENSITIVE, &bFalse, sizeof(bFalse) }
      };
      CK_OBJECT_HANDLE edderived = 0;
      CK_BYTE edgot[32];
      CK_ATTRIBUTE edget[] = {
        { CKA_VALUE, edgot, sizeof(edgot) }
      };
      rv = f->C_CreateObject(esess, edtmpl, 5, &edkey);
      CHECKC(rv == CKR_OK && edkey != 0, "encrypt-data base imports");
      memcpy(edpar.iv, ediv, sizeof(ediv));
      edpar.pData = eddata;
      edpar.length = sizeof(eddata);
      edm.mechanism = CKM_AES_CBC_ENCRYPT_DATA;
      edm.pParameter = &edpar;
      edm.ulParameterLen = sizeof(edpar);
      rv = f->C_DeriveKey(esess, &edm, edkey, eddtmpl, 6, &edderived);
      CHECKC(rv == CKR_OK && edderived != 0, "encrypt-data derives");
      edget[0].ulValueLen = sizeof(edgot);
      rv = f->C_GetAttributeValue(esess, edderived, edget, 1);
      CHECKC(rv == CKR_OK && edget[0].ulValueLen == 32,
             "derived value spans the data width");
      /* Malformed frames fail closed (never accepted). */
      edpar.pData = NULL_PTR;
      edpar.length = sizeof(eddata);
      edderived = 0;
      rv = f->C_DeriveKey(esess, &edm, edkey, eddtmpl, 6, &edderived);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && edderived == 0,
             "null data with length refused");
      edpar.pData = eddata;
      edpar.length = 20;
      rv = f->C_DeriveKey(esess, &edm, edkey, eddtmpl, 6, &edderived);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && edderived == 0,
             "ragged data refused");
    }
    {
      CK_OBJECT_CLASS eecls = CKO_SECRET_KEY;
      CK_KEY_TYPE eekt = CKK_AES;
      CK_BYTE eeval[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
      };
      CK_ATTRIBUTE eetmpl[] = {
        { CKA_CLASS, &eecls, sizeof(eecls) },
        { CKA_KEY_TYPE, &eekt, sizeof(eekt) },
        { CKA_VALUE, eeval, sizeof(eeval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_DERIVE, &bTrue, sizeof(bTrue) }
      };
      CK_OBJECT_HANDLE eekey = 0;
      CK_BYTE eedata[32] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
        0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00
      };
      CK_KEY_DERIVATION_STRING_DATA eepar;
      CK_MECHANISM eem;
      CK_OBJECT_CLASS eedcls = CKO_SECRET_KEY;
      CK_KEY_TYPE eedkt = CKK_GENERIC_SECRET;
      CK_ULONG eelen = 32;
      CK_ATTRIBUTE eedtmpl[] = {
        { CKA_CLASS, &eedcls, sizeof(eedcls) },
        { CKA_KEY_TYPE, &eedkt, sizeof(eedkt) },
        { CKA_VALUE_LEN, &eelen, sizeof(eelen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_SENSITIVE, &bFalse, sizeof(bFalse) }
      };
      CK_OBJECT_HANDLE eederived = 0;
      CK_BYTE eegot[32];
      CK_ATTRIBUTE eeget[] = {
        { CKA_VALUE, eegot, sizeof(eegot) }
      };
      rv = f->C_CreateObject(esess, eetmpl, 5, &eekey);
      CHECKC(rv == CKR_OK && eekey != 0, "ecb base imports");
      eepar.pData = eedata;
      eepar.ulLen = sizeof(eedata);
      eem.mechanism = CKM_AES_ECB_ENCRYPT_DATA;
      eem.pParameter = &eepar;
      eem.ulParameterLen = sizeof(eepar);
      rv = f->C_DeriveKey(esess, &eem, eekey, eedtmpl, 6, &eederived);
      CHECKC(rv == CKR_OK && eederived != 0, "ecb derives");
      eeget[0].ulValueLen = sizeof(eegot);
      rv = f->C_GetAttributeValue(esess, eederived, eeget, 1);
      CHECKC(rv == CKR_OK && eeget[0].ulValueLen == 32,
             "ecb value spans the data width");
      eepar.pData = NULL_PTR;
      eepar.ulLen = sizeof(eedata);
      eederived = 0;
      rv = f->C_DeriveKey(esess, &eem, eekey, eedtmpl, 6, &eederived);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && eederived == 0,
             "ecb null data with length refused");
    }
    /* Multipart (sub-block updates buffer; final emits). */
    rv = f->C_EncryptUpdate(esess, (CK_BYTE_PTR) "a", 1, ct, &partLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "encrypt update without init refused");
    rv = f->C_EncryptFinal(esess, ct, &ctLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "encrypt final without init refused");
    rv = f->C_EncryptInit(esess, &em, ekey);
    CHECKC(rv == CKR_OK, "multipart encrypt init ok");
    partLen = sizeof(ct);
    rv = f->C_EncryptUpdate(esess, (CK_BYTE_PTR) "a", 1, ct, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "encrypt update buffers");
    partLen = sizeof(ct);
    rv = f->C_EncryptUpdate(esess, (CK_BYTE_PTR) "bc", 2, ct, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "encrypt update two buffers");
    ctLen = sizeof(ct);
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "d", 1, ct, &ctLen);
    CHECKC(rv == CKR_OPERATION_ACTIVE, "one-shot over buffered is ACTIVE");
    /* The refused one-shot terminates the op (spec: every error
     * other than BUFFER_TOO_SMALL terminates); a re-init follows. */
    ctLen = sizeof(ct);
    rv = f->C_EncryptFinal(esess, ct, &ctLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "final after refused one-shot is NOT_INITIALIZED");
    rv = f->C_EncryptInit(esess, &em, ekey);
    CHECKC(rv == CKR_OK, "re-init after termination ok");
    partLen = sizeof(ct);
    rv = f->C_EncryptUpdate(esess, (CK_BYTE_PTR) "abc", 3, ct, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "update after re-init buffers");
    ctLen = sizeof(ct);
    rv = f->C_EncryptFinal(esess, ct, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "encrypt final yields 16 bytes");
    /* Encrypt-final size query preserves the staged block. */
    rv = f->C_EncryptInit(esess, &em, ekey);
    CHECKC(rv == CKR_OK, "encrypt init for final-query");
    partLen = sizeof(ct);
    rv = f->C_EncryptUpdate(esess, (CK_BYTE_PTR) "abc", 3, ct, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "encrypt update for final-query buffers");
    ctLen = 0;
    rv = f->C_EncryptFinal(esess, NULL_PTR, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "encrypt final query reports 16");
    ctLen = sizeof(ct);
    rv = f->C_EncryptFinal(esess, ct, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "encrypt final after query yields 16 bytes");
    rv = f->C_DecryptUpdate(esess, ct, 8, pt, &partLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "decrypt update without init refused");
    rv = f->C_DecryptInit(esess, &dm, ekey);
    CHECKC(rv == CKR_OK, "multipart decrypt init ok");
    partLen = sizeof(pt);
    rv = f->C_DecryptUpdate(esess, ct, 8, pt, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "decrypt update buffers");
    partLen = sizeof(pt);
    rv = f->C_DecryptUpdate(esess, ct + 8, 8, pt, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "decrypt update two buffers");
    ptLen = sizeof(pt);
    rv = f->C_DecryptFinal(esess, pt, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 3 && memcmp(pt, "abc", 3) == 0,
           "decrypt final recovers abc");
    /* Decrypt-final size query preserves the staged plaintext. */
    rv = f->C_DecryptInit(esess, &dm, ekey);
    CHECKC(rv == CKR_OK, "decrypt init for final-query");
    partLen = sizeof(pt);
    rv = f->C_DecryptUpdate(esess, ct, 8, pt, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "decrypt update for final-query buffers");
    partLen = sizeof(pt);
    rv = f->C_DecryptUpdate(esess, ct + 8, 8, pt, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "decrypt update two for final-query buffers");
    ptLen = 0;
    rv = f->C_DecryptFinal(esess, NULL_PTR, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 3, "decrypt final query reports 3");
    ptLen = sizeof(pt);
    rv = f->C_DecryptFinal(esess, pt, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 3 && memcmp(pt, "abc", 3) == 0,
           "decrypt final after query recovers abc");
    /* Streaming updates: releasable blocks emit, the suffix retains,
     * queries and short buffers consume nothing. */
    {
      CK_BYTE longPt[48];
      CK_BYTE streamCt[64];
      CK_BYTE streamPt[64];
      CK_ULONG streamLen;
      CK_ULONG finalLen;
      memset(longPt, 0x41, sizeof(longPt));
      rv = f->C_EncryptInit(esess, &em, ekey);
      CHECKC(rv == CKR_OK, "stream encrypt init ok");
      streamLen = 0;
      rv = f->C_EncryptUpdate(esess, longPt, 17, NULL_PTR, &streamLen);
      CHECKC(rv == CKR_OK && streamLen == 16, "update query reports 16");
      streamLen = sizeof(streamCt);
      rv = f->C_EncryptUpdate(esess, longPt, 17, streamCt, &streamLen);
      CHECKC(rv == CKR_OK && streamLen == 16,
             "update streams 16 (query consumed nothing)");
      streamLen = 1;
      rv = f->C_EncryptUpdate(esess, longPt + 17, 31, streamCt + 16, &streamLen);
      CHECKC(rv == CKR_BUFFER_TOO_SMALL && streamLen == 32,
             "short update refuses with the streamable length");
      streamLen = sizeof(streamCt) - 16;
      rv = f->C_EncryptUpdate(esess, longPt + 17, 31, streamCt + 16, &streamLen);
      CHECKC(rv == CKR_OK && streamLen == 32,
             "retry after short streams 32 (consumed nothing)");
      finalLen = sizeof(streamCt) - 48;
      rv = f->C_EncryptFinal(esess, streamCt + 48, &finalLen);
      CHECKC(rv == CKR_OK && finalLen == 16, "stream final yields the pad block");
      rv = f->C_DecryptInit(esess, &dm, ekey);
      CHECKC(rv == CKR_OK, "stream decrypt init ok");
      ptLen = sizeof(streamPt);
      rv = f->C_Decrypt(esess, streamCt, 64, streamPt, &ptLen);
      CHECKC(rv == CKR_OK && ptLen == 48 && memcmp(streamPt, longPt, 48) == 0,
             "streamed ciphertext decrypts to 48 bytes");
      /* ECB drains fully yet stays multipart-started. */
      {
        CK_MECHANISM ecbm;
        ecbm.mechanism = CKM_AES_ECB;
        ecbm.pParameter = NULL_PTR;
        ecbm.ulParameterLen = 0;
        rv = f->C_EncryptInit(esess, &ecbm, ekey);
        CHECKC(rv == CKR_OK, "ECB init ok");
        streamLen = sizeof(streamCt);
        rv = f->C_EncryptUpdate(esess, (CK_BYTE_PTR) "0123456789ABCDEF", 16,
                                streamCt, &streamLen);
        CHECKC(rv == CKR_OK && streamLen == 16, "ECB update streams 16");
        ctLen = sizeof(ct);
        rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "x", 1, ct, &ctLen);
        CHECKC(rv == CKR_OPERATION_ACTIVE, "one-shot after drained update");
      }
    }
    /* Unpadded CBC: aligned round-trips, ragged refused. */
    cm.mechanism = CKM_AES_CBC;
    cm.pParameter = iv;
    cm.ulParameterLen = sizeof(iv);
    rv = f->C_EncryptInit(esess, &cm, ekey);
    CHECKC(rv == CKR_OK, "CBC EncryptInit ok");
    ctLen = sizeof(ct);
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "0123456789ABCDEF", 16, ct, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "CBC encrypt yields 16 bytes");
    rv = f->C_DecryptInit(esess, &cm, ekey);
    CHECKC(rv == CKR_OK, "CBC DecryptInit ok");
    ptLen = sizeof(pt);
    rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 16 &&
               memcmp(pt, "0123456789ABCDEF", 16) == 0,
           "CBC decrypt recovers 16 bytes");
    /* AES-GCM: tag-appended round-trip; tamper, short input, and the
     * provider-generated-IV shape fail closed. */
    {
      CK_BYTE giv[12] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
      CK_BYTE gaad[2] = { 'A', 'D' };
      CK_AES_GCM_PARAMS gp;
      CK_MECHANISM gm;
      gp.pIv = giv;
      gp.ulIvLen = sizeof(giv);
      gp.ulIvBits = sizeof(giv) * 8;
      gp.pAAD = gaad;
      gp.ulAADLen = sizeof(gaad);
      gp.ulTagBits = 128;
      gm.mechanism = CKM_AES_GCM;
      gm.pParameter = &gp;
      gm.ulParameterLen = sizeof(gp);
      rv = f->C_EncryptInit(esess, &gm, ekey);
      CHECKC(rv == CKR_OK, "GCM EncryptInit ok");
      ctLen = sizeof(ct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "hello!", 6, ct, &ctLen);
      CHECKC(rv == CKR_OK && ctLen == 22, "GCM encrypt appends 16-byte tag");
      rv = f->C_DecryptInit(esess, &gm, ekey);
      CHECKC(rv == CKR_OK, "GCM DecryptInit ok");
      ptLen = sizeof(pt);
      rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
      CHECKC(rv == CKR_OK && ptLen == 6 && memcmp(pt, "hello!", 6) == 0,
             "GCM decrypt recovers hello!");
      ct[ctLen - 1] ^= 0x01;
      rv = f->C_DecryptInit(esess, &gm, ekey);
      CHECKC(rv == CKR_OK, "GCM DecryptInit for tamper ok");
      ptLen = sizeof(pt);
      rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
      CHECKC(rv == CKR_ENCRYPTED_DATA_INVALID, "GCM tamper fails closed");
      ct[ctLen - 1] ^= 0x01;
      rv = f->C_DecryptInit(esess, &gm, ekey);
      CHECKC(rv == CKR_OK, "GCM DecryptInit for short ok");
      ptLen = sizeof(pt);
      rv = f->C_Decrypt(esess, ct, 4, pt, &ptLen);
      CHECKC(rv == CKR_ENCRYPTED_DATA_INVALID, "GCM short input fails closed");
      gp.ulIvLen = 0;
      gp.ulIvBits = 96;
      rv = f->C_EncryptInit(esess, &gm, ekey);
      /* PKCS#11 v3.1 section 5.1.6: invalid mechanism parameters are
       * CKR_MECHANISM_PARAM_INVALID (CKR_ARGUMENTS_BAD is generic). */
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "GCM generated-IV refused");
    }
    /* ChaCha20: keygen (exact-32) -> raw-stream KAT (RFC 8439
     * 2.4.2) -> Poly1305 AEAD KAT (RFC 8439 2.8.2) + tamper
     * closed. The full legs run in both topologies: the pinned
     * shim forwards both chacha shapes byte-intact (probed
     * direct==proxied on 0x1226), so no PARAM_INVALID branch. */
    {
      static const char csun[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
      static const CK_BYTE c20ct[114] = {
        0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba,
        0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81, 0xe9, 0x7e, 0x7a, 0xec,
        0x1d, 0x43, 0x60, 0xc2, 0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f,
        0xae, 0x0b, 0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab,
        0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57, 0x16, 0x39,
        0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab, 0x8f, 0x53, 0x0c, 0x35,
        0x9f, 0x08, 0x61, 0xd8, 0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d,
        0x6a, 0x61, 0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e,
        0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06, 0x81, 0x8c,
        0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36, 0x5a, 0xf9, 0x0b, 0xbf,
        0x74, 0xa3, 0x5b, 0xe6, 0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78,
        0x5e, 0x42, 0x87, 0x4d
      };
      static const CK_BYTE c20pct[114] = {
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86,
        0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51,
        0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee,
        0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12,
        0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71,
        0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
        0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
        0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85,
        0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0,
        0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce,
        0xc6, 0x4b, 0x61, 0x16
      };
      static const CK_BYTE c20tag[16] = {
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
        0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91
      };
      CK_OBJECT_CLASS ccls = CKO_SECRET_KEY;
      CK_KEY_TYPE ckt = CKK_CHACHA20;
      CK_BBOOL cFalse = CK_FALSE, cTrue = CK_TRUE;
      CK_ULONG cvlen = 32;
      CK_BYTE ckey[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
      };
      CK_BYTE pkey[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
      };
      CK_BYTE ctr1[4] = { 0x01, 0x00, 0x00, 0x00 };
      CK_BYTE ctr0[4] = { 0x00, 0x00, 0x00, 0x00 };
      CK_BYTE cnonce[12] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a,
        0x00, 0x00, 0x00, 0x00
      };
      CK_BYTE pnonce[12] = {
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43,
        0x44, 0x45, 0x46, 0x47
      };
      CK_BYTE paad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3,
        0xc4, 0xc5, 0xc6, 0xc7
      };
      CK_BYTE cct[130], cpt[130];
      CK_ULONG cctLen, cptLen;
      CK_OBJECT_HANDLE c20key = 0, c20pkey = 0, c20gkey = 0;
      CK_MECHANISM c20kg, c20m, c20pm;
      CK_CHACHA20_PARAMS c20p;
      CK_SALSA20_CHACHA20_POLY1305_PARAMS c20pp;
      CK_ATTRIBUTE ctmpl[] = {
        { CKA_CLASS, &ccls, sizeof(ccls) },
        { CKA_KEY_TYPE, &ckt, sizeof(ckt) },
        { CKA_VALUE, ckey, sizeof(ckey) },
        { CKA_TOKEN, &cFalse, sizeof(cFalse) },
        { CKA_ENCRYPT, &cTrue, sizeof(cTrue) },
        { CKA_DECRYPT, &cTrue, sizeof(cTrue) }
      };
      CK_ATTRIBUTE cptmpl[] = {
        { CKA_CLASS, &ccls, sizeof(ccls) },
        { CKA_KEY_TYPE, &ckt, sizeof(ckt) },
        { CKA_VALUE, pkey, sizeof(pkey) },
        { CKA_TOKEN, &cFalse, sizeof(cFalse) },
        { CKA_ENCRYPT, &cTrue, sizeof(cTrue) },
        { CKA_DECRYPT, &cTrue, sizeof(cTrue) }
      };
      CK_ATTRIBUTE cgtmpl[] = {
        { CKA_CLASS, &ccls, sizeof(ccls) },
        { CKA_KEY_TYPE, &ckt, sizeof(ckt) },
        { CKA_VALUE_LEN, &cvlen, sizeof(cvlen) },
        { CKA_TOKEN, &cFalse, sizeof(cFalse) },
        { CKA_ENCRYPT, &cTrue, sizeof(cTrue) },
        { CKA_DECRYPT, &cTrue, sizeof(cTrue) }
      };
      CK_ATTRIBUTE cgtmplNoLen[] = {
        { CKA_CLASS, &ccls, sizeof(ccls) },
        { CKA_KEY_TYPE, &ckt, sizeof(ckt) },
        { CKA_TOKEN, &cFalse, sizeof(cFalse) },
        { CKA_ENCRYPT, &cTrue, sizeof(cTrue) },
        { CKA_DECRYPT, &cTrue, sizeof(cTrue) }
      };
      CHECKC(sizeof(csun) - 1 == 114, "sunscreen vector is 114 bytes");
      c20kg.mechanism = CKM_CHACHA20_KEY_GEN;
      c20kg.pParameter = NULL_PTR;
      c20kg.ulParameterLen = 0;
      rv = f->C_GenerateKey(esess, &c20kg, cgtmpl, 6, &c20gkey);
      CHECKC(rv == CKR_OK && c20gkey != 0, "CHACHA20 keygen ok");
      cvlen = 16;
      c20gkey = 0;
      rv = f->C_GenerateKey(esess, &c20kg, cgtmpl, 6, &c20gkey);
      CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID,
             "CHACHA20 keygen off-width refused");
      cvlen = 32;
      rv = f->C_GenerateKey(esess, &c20kg, cgtmplNoLen, 5, &c20gkey);
      CHECKC(rv == CKR_TEMPLATE_INCOMPLETE,
             "CHACHA20 keygen missing length incomplete");
      rv = f->C_CreateObject(esess, ctmpl, 6, &c20key);
      CHECKC(rv == CKR_OK && c20key != 0, "CHACHA20 key imports");
      rv = f->C_CreateObject(esess, cptmpl, 6, &c20pkey);
      CHECKC(rv == CKR_OK && c20pkey != 0, "CHACHA20 poly key imports");
      c20p.pBlockCounter = ctr1;
      c20p.blockCounterBits = 32;
      c20p.pNonce = cnonce;
      c20p.ulNonceBits = 96;
      c20m.mechanism = CKM_CHACHA20;
      c20m.pParameter = &c20p;
      c20m.ulParameterLen = sizeof(c20p);
      rv = f->C_EncryptInit(esess, &c20m, c20key);
      CHECKC(rv == CKR_OK, "CHACHA20 EncryptInit ok");
      cctLen = sizeof(cct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) csun, 114, cct, &cctLen);
      CHECKC(rv == CKR_OK && cctLen == 114 &&
             memcmp(cct, c20ct, 114) == 0, "CHACHA20 RFC 2.4.2 KAT");
      rv = f->C_DecryptInit(esess, &c20m, c20key);
      CHECKC(rv == CKR_OK, "CHACHA20 DecryptInit ok");
      cptLen = sizeof(cpt);
      rv = f->C_Decrypt(esess, cct, cctLen, cpt, &cptLen);
      CHECKC(rv == CKR_OK && cptLen == 114 &&
             memcmp(cpt, csun, 114) == 0, "CHACHA20 decrypt recovers");
      c20p.pBlockCounter = ctr0;
      rv = f->C_EncryptInit(esess, &c20m, c20key);
      CHECKC(rv == CKR_OK, "CHACHA20 counter-0 init ok");
      cctLen = sizeof(cct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) csun, 114, cct, &cctLen);
      CHECKC(rv == CKR_OK && cctLen == 114 &&
             memcmp(cct, c20ct, 114) != 0,
             "CHACHA20 counter 0 differs");
      c20p.pBlockCounter = ctr1;
      c20pp.pNonce = pnonce;
      c20pp.ulNonceLen = 8 * sizeof(pnonce); /* bits, per the standard */
      c20pp.pAAD = paad;
      c20pp.ulAADLen = sizeof(paad);
      c20pm.mechanism = CKM_CHACHA20_POLY1305;
      c20pm.pParameter = &c20pp;
      c20pm.ulParameterLen = sizeof(c20pp);
      rv = f->C_EncryptInit(esess, &c20pm, c20pkey);
      CHECKC(rv == CKR_OK, "CHACHA20-POLY1305 EncryptInit ok");
      cctLen = sizeof(cct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) csun, 114, cct, &cctLen);
      CHECKC(rv == CKR_OK && cctLen == 130 &&
             memcmp(cct, c20pct, 114) == 0 &&
             memcmp(cct + 114, c20tag, 16) == 0,
             "CHACHA20-POLY1305 RFC 2.8.2 KAT");
      rv = f->C_DecryptInit(esess, &c20pm, c20pkey);
      CHECKC(rv == CKR_OK, "CHACHA20-POLY1305 DecryptInit ok");
      cptLen = sizeof(cpt);
      rv = f->C_Decrypt(esess, cct, cctLen, cpt, &cptLen);
      CHECKC(rv == CKR_OK && cptLen == 114 &&
             memcmp(cpt, csun, 114) == 0,
             "CHACHA20-POLY1305 decrypt recovers");
      c20pp.ulNonceLen = sizeof(pnonce);
      rv = f->C_EncryptInit(esess, &c20pm, c20pkey);
      CHECKC(rv == CKR_OK, "CHACHA20-POLY1305 byte-count nonce accepted");
      cptLen = sizeof(cpt);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) csun, 114, cpt, &cptLen);
      CHECKC(rv == CKR_OK && cptLen == 130 &&
             memcmp(cpt, c20pct, 114) == 0,
             "CHACHA20-POLY1305 byte-count nonce same bytes");
      c20pp.ulNonceLen = 16;
      rv = f->C_EncryptInit(esess, &c20pm, c20pkey);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
             "CHACHA20-POLY1305 other nonce length refused");
      c20pp.ulNonceLen = 8 * sizeof(pnonce);
      cct[cctLen - 1] ^= 0x01;
      rv = f->C_DecryptInit(esess, &c20pm, c20pkey);
      CHECKC(rv == CKR_OK, "CHACHA20-POLY1305 DecryptInit for tamper ok");
      cptLen = sizeof(cpt);
      rv = f->C_Decrypt(esess, cct, cctLen, cpt, &cptLen);
      CHECKC(rv == CKR_ENCRYPTED_DATA_INVALID,
             "CHACHA20-POLY1305 tamper fails closed");
    }
    /* Non-AES block ciphers route identically: an imported ARIA-256
     * key (typed CKK_ARIA, verbatim value) drives ARIA-256-CBC while
     * the AES key object is refused by the key-type matrix. Runs
     * before the ragged check: a length-range denial keeps the
     * slot (later updates can repair it), so ragged goes last. */
    {
      CK_OBJECT_CLASS acls = CKO_SECRET_KEY;
      CK_KEY_TYPE arkt = CKK_ARIA;
      CK_BBOOL aFalse = CK_FALSE, aTrue = CK_TRUE;
      CK_BYTE akey[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
      };
      CK_ATTRIBUTE itmpl[] = {
        { CKA_CLASS, &acls, sizeof(acls) },
        { CKA_KEY_TYPE, &arkt, sizeof(arkt) },
        { CKA_VALUE, akey, sizeof(akey) },
        { CKA_TOKEN, &aFalse, sizeof(aFalse) },
        { CKA_ENCRYPT, &aTrue, sizeof(aTrue) },
        { CKA_DECRYPT, &aTrue, sizeof(aTrue) }
      };
      CK_OBJECT_HANDLE ario = 0;
      CK_MECHANISM am;
      am.mechanism = CKM_ARIA_CBC;
      am.pParameter = iv;
      am.ulParameterLen = sizeof(iv);
      rv = f->C_CreateObject(esess, itmpl, 6, &ario);
      CHECKC(rv == CKR_OK && ario != 0, "ARIA key imports");
      rv = f->C_EncryptInit(esess, &am, ekey);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "ARIA-CBC EncryptInit with AES key refused");
      rv = f->C_EncryptInit(esess, &am, ario);
      CHECKC(rv == CKR_OK, "ARIA-CBC EncryptInit ok");
      ctLen = sizeof(ct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "0123456789ABCDEF", 16, ct,
                        &ctLen);
      CHECKC(rv == CKR_OK && ctLen == 16, "ARIA-CBC encrypt yields 16 bytes");
      rv = f->C_DecryptInit(esess, &am, ario);
      CHECKC(rv == CKR_OK, "ARIA-CBC DecryptInit ok");
      ptLen = sizeof(pt);
      rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
      CHECKC(rv == CKR_OK && ptLen == 16 &&
                 memcmp(pt, "0123456789ABCDEF", 16) == 0,
             "ARIA-CBC decrypt recovers 16 bytes");
    }
    rv = f->C_EncryptInit(esess, &cm, ekey);
    CHECKC(rv == CKR_OK, "re-init for ragged");
    ctLen = sizeof(ct);
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, ct, &ctLen);
    CHECKC(rv == CKR_DATA_LEN_RANGE, "ragged CBC encrypt refused");
    rv = f->C_CloseSession(esess);
    CHECKC(rv == CKR_OK, "crypt session closes");
  }
  /* ---- random is real: GenerateRandom yields
   * fresh bytes; SeedRandom mixes caller seed into the DRBG ---- */
  {
    CK_SESSION_HANDLE rsess = 0;
    CK_BYTE r1[32];
    CK_BYTE r2[32];
    CK_BYTE seed[16];
    rv = f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &rsess);
    if (rv == CKR_SLOT_ID_INVALID) {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                              NULL_PTR, NULL_PTR, &rsess);
      }
    }
    CHECKC(rv == CKR_OK && rsess != 0, "random session opens");
    rv = f->C_GenerateRandom(rsess, NULL_PTR, 32);
    CHECKC(rv == CKR_ARGUMENTS_BAD, "GenerateRandom NULL buffer refused");
    rv = f->C_GenerateRandom(9999, r1, 32);
    CHECKC(rv == CKR_SESSION_HANDLE_INVALID,
           "GenerateRandom bad session refused");
    rv = f->C_GenerateRandom(rsess, r1, 0);
    CHECKC(rv == CKR_OK, "GenerateRandom zero length ok");
    rv = f->C_GenerateRandom(rsess, r1, 32);
    CHECKC(rv == CKR_OK, "GenerateRandom 32 ok");
    rv = f->C_GenerateRandom(rsess, r2, 32);
    CHECKC(rv == CKR_OK && memcmp(r1, r2, 32) != 0, "two randoms differ");
    memset(seed, 0xA5, sizeof(seed));
    rv = f->C_SeedRandom(rsess, seed, sizeof(seed));
    CHECKC(rv == CKR_OK, "SeedRandom 16 ok");
    rv = f->C_GenerateRandom(rsess, r1, 32);
    CHECKC(rv == CKR_OK, "GenerateRandom 32 ok after seed");
    rv = f->C_GenerateRandom(rsess, r2, 32);
    CHECKC(rv == CKR_OK && memcmp(r1, r2, 32) != 0,
           "randoms differ after seed");
    rv = f->C_SeedRandom(rsess, NULL_PTR, 32);
    /* v0.2.0: the shim no longer normalizes NULL input bytes to
     * empty (a48b60b served a vacuous OK here); proxied refuses
     * ARGS_BAD exactly like direct (R5 rv evidence). */
    CHECKC(rv == CKR_ARGUMENTS_BAD, "SeedRandom NULL seed refused");
    rv = f->C_SeedRandom(9999, seed, sizeof(seed));
    CHECKC(rv == CKR_SESSION_HANDLE_INVALID,
           "SeedRandom bad session refused");
    rv = f->C_SeedRandom(rsess, seed, 0);
    CHECKC(rv == CKR_OK, "SeedRandom zero length ok");
    rv = f->C_SeedRandom(rsess, NULL_PTR, 0);
    CHECKC(rv == CKR_OK, "SeedRandom NULL zero length ok");
    /* Oversize lengths refuse before any allocation (the oracle's
     * 4 GiB probe OOM-killed the process pre-bound). 2 MiB real
     * buffers keep the pins safe in every revision. */
    {
      static const CK_ULONG big = 2 * 1024 * 1024;
      CK_BYTE_PTR gbuf = (CK_BYTE_PTR) malloc(big);
      CK_BYTE_PTR sbuf = (CK_BYTE_PTR) malloc(big);
      CHECKC(gbuf != NULL_PTR && sbuf != NULL_PTR, "oversize buffers allocate");
      if (gbuf != NULL_PTR && sbuf != NULL_PTR) {
        memset(sbuf, 0x5A, big);
        rv = f->C_GenerateRandom(rsess, gbuf, big);
        CHECKC(rv == CKR_DATA_LEN_RANGE,
               "GenerateRandom oversize refused before alloc");
        rv = f->C_SeedRandom(rsess, sbuf, big);
        CHECKC(rv == CKR_ARGUMENTS_BAD,
               "SeedRandom oversize refused before copy");
      }
      free(gbuf);
      free(sbuf);
    }
    rv = f->C_CloseSession(rsess);
    CHECKC(rv == CKR_OK, "random session closes");
  }
  /* ---- wrap/unwrap/derive are real: AES-CBC wrap
   * round-trip plus an HKDF-subset derive; non-HKDF derive
   * stays honestly unsupported ---- */
  {
    CK_SESSION_HANDLE wsess = 0;
    CK_OBJECT_CLASS ckcls = CKO_SECRET_KEY;
    CK_KEY_TYPE akt = CKK_AES;
    CK_KEY_TYPE gkt = CKK_GENERIC_SECRET;
    CK_ULONG vlen = 32;
    CK_ULONG tlen = 16;
    CK_ULONG dlen = 32;
    CK_ULONG hlen = 32;
    CK_BBOOL bFalse = CK_FALSE;
    CK_BBOOL bTrue = CK_TRUE;
    CK_OBJECT_HANDLE wrapKey = 0, targetKey = 0, sealedKey = 0;
    CK_OBJECT_HANDLE hkdfBase = 0;
    CK_OBJECT_HANDLE unwrapped = 0, derived = 0, derived2 = 0;
    CK_BYTE iv[16];
    CK_BYTE blob[64];
    CK_BYTE probe[64];
    CK_ULONG blobLen;
    CK_ULONG probeLen;
    CK_MECHANISM wm;
    CK_MECHANISM um;
    CK_MECHANISM dmpad;
    CK_MECHANISM dhkdf;
    CK_MECHANISM decdh;
    CK_HKDF_PARAMS hkdf;
    CK_BYTE infoA[] = { 'c', 't', 'x', 'A' };
    CK_BYTE infoB[] = { 'c', 't', 'x', 'B' };
    memset(iv, 0x1B, sizeof(iv));
    rv = f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &wsess);
    if (rv == CKR_SLOT_ID_INVALID) {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                              NULL_PTR, NULL_PTR, &wsess);
      }
    }
    CHECKC(rv == CKR_OK && wsess != 0, "wrap session opens");
    {
      CK_ATTRIBUTE wtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_VALUE_LEN, &vlen, sizeof(vlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) },
        { CKA_UNWRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE ttmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_VALUE_LEN, &tlen, sizeof(tlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) },
        /* Absent usage flags default true at keygen; the
         * no-WRAP-mark refusal leg needs an explicit false. */
        { CKA_WRAP, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE stmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_VALUE_LEN, &tlen, sizeof(tlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_DERIVE, &bTrue, sizeof(bTrue) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM kgm;
      kgm.mechanism = CKM_AES_KEY_GEN;
      kgm.pParameter = NULL_PTR;
      kgm.ulParameterLen = 0;
      rv = f->C_GenerateKey(wsess, &kgm, wtmpl, 6, &wrapKey);
      CHECKC(rv == CKR_OK && wrapKey != 0, "wrapping key mints");
      rv = f->C_GenerateKey(wsess, &kgm, ttmpl, 8, &targetKey);
      CHECKC(rv == CKR_OK && targetKey != 0, "wrap target mints");
      rv = f->C_GenerateKey(wsess, &kgm, stmpl, 6, &sealedKey);
      CHECKC(rv == CKR_OK && sealedKey != 0, "derive base mints");
      /* HKDF takes a hash-long generic-secret base (spec 6.62);
       * the sealed AES key keeps the wrap legs, a 32-byte generic
       * base feeds the SHA-256 HKDF legs. */
      {
        CK_KEY_TYPE gskt = CKK_GENERIC_SECRET;
        CK_MECHANISM gsgen;
        CK_ATTRIBUTE gtmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gskt, sizeof(gskt) },
          { CKA_VALUE_LEN, &hlen, sizeof(hlen) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_DERIVE, &bTrue, sizeof(bTrue) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        gsgen.mechanism = CKM_GENERIC_SECRET_KEY_GEN;
        gsgen.pParameter = NULL_PTR;
        gsgen.ulParameterLen = 0;
        rv = f->C_GenerateKey(wsess, &gsgen, gtmpl, 6, &hkdfBase);
        CHECKC(rv == CKR_OK && hkdfBase != 0, "HKDF base mints");
      }
    }
    wm.mechanism = CKM_AES_CBC;
    wm.pParameter = iv;
    wm.ulParameterLen = sizeof(iv);
    um.mechanism = CKM_AES_CBC;
    um.pParameter = iv;
    um.ulParameterLen = sizeof(iv);
    /* Wrap dialogue: query, short, full. */
    rv = f->C_WrapKey(wsess, NULL_PTR, wrapKey, targetKey, blob, &blobLen);
    CHECKC(rv == CKR_ARGUMENTS_BAD, "WrapKey NULL mech refused");
    dmpad.mechanism = CKM_AES_CTR;
    dmpad.pParameter = iv;
    dmpad.ulParameterLen = sizeof(iv);
    blobLen = sizeof(blob);
    rv = f->C_WrapKey(wsess, &dmpad, wrapKey, targetKey, blob, &blobLen);
    CHECKC(rv == CKR_MECHANISM_INVALID, "WrapKey CTR mech refused");
    blobLen = 0;
    rv = f->C_WrapKey(wsess, &wm, wrapKey, targetKey, NULL_PTR, &blobLen);
    CHECKC(rv == CKR_OK && blobLen == 16, "wrap size query reports 16");
    blobLen = 8;
    rv = f->C_WrapKey(wsess, &wm, wrapKey, targetKey, blob, &blobLen);
    CHECKC(rv == CKR_BUFFER_TOO_SMALL && blobLen == 16,
           "short wrap buffer reports 16");
    blobLen = sizeof(blob);
    rv = f->C_WrapKey(wsess, &wm, wrapKey, targetKey, blob, &blobLen);
    CHECKC(rv == CKR_OK && blobLen == 16, "wrap yields 16 bytes");
    probeLen = sizeof(probe);
    rv = f->C_WrapKey(wsess, &wm, targetKey, sealedKey, probe, &probeLen);
    CHECKC(rv == CKR_KEY_FUNCTION_NOT_PERMITTED,
           "wrap without WRAP mark refused");
    /* Wrap/unwrap with a non-AES key is a key-type refusal. */
    {
      static const CK_BYTE wp256oid[] = {
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
      };
      CK_OBJECT_CLASS wpubcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS wprvcls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE wekt = CKK_EC;
      CK_ATTRIBUTE wpubT[] = {
        { CKA_CLASS, &wpubcls, sizeof(wpubcls) },
        { CKA_KEY_TYPE, &wekt, sizeof(wekt) },
        { CKA_EC_PARAMS, (CK_VOID_PTR) wp256oid, sizeof(wp256oid) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE wprivT[] = {
        { CKA_CLASS, &wprvcls, sizeof(wprvcls) },
        { CKA_KEY_TYPE, &wekt, sizeof(wekt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) },
        { CKA_UNWRAP, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM wkgm;
      CK_OBJECT_HANDLE wecPub = 0, wecPriv = 0;
      wkgm.mechanism = CKM_EC_KEY_PAIR_GEN;
      wkgm.pParameter = NULL_PTR;
      wkgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(wsess, &wkgm, wpubT, 5, wprivT, 6,
                                &wecPub, &wecPriv);
      CHECKC(rv == CKR_OK && wecPub != 0 && wecPriv != 0,
             "wrap EC pair mints");
      probeLen = sizeof(probe);
      rv = f->C_WrapKey(wsess, &wm, wecPriv, targetKey, probe, &probeLen);
      CHECKC(rv == CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
             "wrap with EC key refused");
      {
        CK_OBJECT_HANDLE badw = 0;
        CK_ATTRIBUTE dwtmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &akt, sizeof(akt) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) }
        };
        rv = f->C_UnwrapKey(wsess, &um, wecPriv, blob, blobLen,
                            dwtmpl, 3, &badw);
        CHECKC(rv == CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
               "unwrap with EC key refused");
        CHECKC(badw == 0, "refused unwrap writes no handle");
      }
      /* Generic-secret import (the oracle's negotiated wrong-key
       * setup) refuses the same way. */
      {
        CK_BYTE gmat[32];
        CK_OBJECT_HANDLE genKey = 0;
        CK_ATTRIBUTE gtmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_WRAP, &bTrue, sizeof(bTrue) },
          { CKA_UNWRAP, &bTrue, sizeof(bTrue) },
          { CKA_VALUE, gmat, sizeof(gmat) }
        };
        memset(gmat, 0x42, sizeof(gmat));
        rv = f->C_CreateObject(wsess, gtmpl, 6, &genKey);
        CHECKC(rv == CKR_OK && genKey != 0, "generic key imports");
        probeLen = sizeof(probe);
        rv = f->C_WrapKey(wsess, &wm, genKey, targetKey, probe, &probeLen);
        CHECKC(rv == CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
               "wrap with generic key refused");
      }
    }
    /* Unwrap into a working key. */
    {
      CK_ATTRIBUTE dtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM noiv;
      noiv.mechanism = CKM_AES_CBC;
      noiv.pParameter = NULL_PTR;
      noiv.ulParameterLen = 0;
      rv = f->C_UnwrapKey(wsess, &noiv, wrapKey, blob, blobLen,
                          dtmpl, 6, &unwrapped);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "UnwrapKey empty IV refused");
      rv = f->C_UnwrapKey(wsess, &um, wrapKey, blob, blobLen,
                          dtmpl, 6, &unwrapped);
      CHECKC(rv == CKR_OK && unwrapped != 0 && unwrapped != targetKey,
             "unwrap mints a distinct key");
      {
        CK_MECHANISM cem;
        CK_BYTE ct[32];
        CK_BYTE pt[32];
        CK_ULONG ctl = sizeof(ct);
        CK_ULONG ptl = sizeof(pt);
        cem.mechanism = CKM_AES_CBC_PAD;
        cem.pParameter = iv;
        cem.ulParameterLen = sizeof(iv);
        rv = f->C_EncryptInit(wsess, &cem, unwrapped);
        CHECKC(rv == CKR_OK, "unwrapped key encrypts");
        rv = f->C_Encrypt(wsess, (CK_BYTE_PTR) "wrap-proved", 11, ct, &ctl);
        CHECKC(rv == CKR_OK && ctl == 16, "unwrapped encrypt yields 16");
        rv = f->C_DecryptInit(wsess, &cem, targetKey);
        CHECKC(rv == CKR_OK, "target key decrypts");
        rv = f->C_Decrypt(wsess, ct, ctl, pt, &ptl);
        CHECKC(rv == CKR_OK && ptl == 11 &&
                   memcmp(pt, "wrap-proved", 11) == 0,
               "target decrypts unwrapped-key ciphertext");
      }
      /* Zero padding carries no check: only the framing can refuse. */
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_UnwrapKey(wsess, &um, wrapKey, blob, blobLen - 1,
                            dtmpl, 6, &bad);
        CHECKC(rv == CKR_WRAPPED_KEY_LEN_RANGE, "ragged blob refused");
        CHECKC(bad == 0, "refused unwrap writes no handle");
      }
      /* The PKCS#7 form: 16 bytes wrap to 32, one data block then a
       * block of 16 x 0x10. XOR-ing 0x10 into the last byte of the
       * previous block turns the last pad byte into 0x00. */
      {
        CK_MECHANISM pm;
        CK_BYTE pblob[64];
        CK_ULONG plen = sizeof(pblob);
        CK_OBJECT_HANDLE got = 0, bad = 0;
        pm.mechanism = CKM_AES_CBC_PAD;
        pm.pParameter = iv;
        pm.ulParameterLen = sizeof(iv);
        rv = f->C_WrapKey(wsess, &pm, wrapKey, targetKey, pblob, &plen);
        CHECKC(rv == CKR_OK && plen == 32, "CBC_PAD wrap yields 32 bytes");
        rv = f->C_UnwrapKey(wsess, &pm, wrapKey, pblob, plen,
                            dtmpl, 6, &got);
        CHECKC(rv == CKR_OK && got != 0, "CBC_PAD unwrap mints a key");
        pblob[plen - 17] ^= 0x10;
        rv = f->C_UnwrapKey(wsess, &pm, wrapKey, pblob, plen,
                            dtmpl, 6, &bad);
        CHECKC(rv == CKR_WRAPPED_KEY_INVALID, "tampered blob refused");
        CHECKC(bad == 0, "tampered unwrap writes no handle");
      }
    }
    /* AES-KW wrap/unwrap: the 16-byte target wraps to 24 (+8 IV);
     * KWP agrees on block-aligned input and unwraps the same way. */
    {
      CK_ATTRIBUTE kwdtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM kwm;
      CK_MECHANISM kwum;
      CK_OBJECT_HANDLE kwUnwrapped = 0;
      CK_BYTE kwblob[64];
      CK_ULONG kwblobLen;
      kwm.mechanism = CKM_AES_KEY_WRAP;
      kwm.pParameter = NULL_PTR;
      kwm.ulParameterLen = 0;
      kwum = kwm;
      kwblobLen = 0;
      rv = f->C_WrapKey(wsess, &kwm, wrapKey, targetKey, NULL_PTR, &kwblobLen);
      CHECKC(rv == CKR_OK && kwblobLen == 24, "kw size query reports 24");
      kwblobLen = 16;
      rv = f->C_WrapKey(wsess, &kwm, wrapKey, targetKey, kwblob, &kwblobLen);
      CHECKC(rv == CKR_BUFFER_TOO_SMALL && kwblobLen == 24,
             "short kw buffer reports 24");
      kwblobLen = sizeof(kwblob);
      rv = f->C_WrapKey(wsess, &kwm, wrapKey, targetKey, kwblob, &kwblobLen);
      CHECKC(rv == CKR_OK && kwblobLen == 24, "kw wrap yields 24 bytes");
      rv = f->C_UnwrapKey(wsess, &kwum, wrapKey, kwblob, kwblobLen,
                          kwdtmpl, 6, &kwUnwrapped);
      CHECKC(rv == CKR_OK && kwUnwrapped != 0 && kwUnwrapped != targetKey,
             "kw unwrap mints a distinct key");
      kwblob[kwblobLen - 1] ^= 0xFF;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_UnwrapKey(wsess, &kwum, wrapKey, kwblob, kwblobLen,
                            kwdtmpl, 6, &bad);
        CHECKC(rv == CKR_WRAPPED_KEY_INVALID, "tampered kw blob refused");
        CHECKC(bad == 0, "refused kw unwrap writes no handle");
      }
      kwblob[kwblobLen - 1] ^= 0xFF;
    }
    /* AES-KWP object path: same 24-byte framing on aligned input. */
    {
      CK_ATTRIBUTE kwpdtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM kwpm;
      CK_OBJECT_HANDLE kwpUnwrapped = 0;
      CK_BYTE kwpblob[64];
      CK_ULONG kwpblobLen = sizeof(kwpblob);
      kwpm.mechanism = CKM_AES_KEY_WRAP_KWP;
      kwpm.pParameter = NULL_PTR;
      kwpm.ulParameterLen = 0;
      rv = f->C_WrapKey(wsess, &kwpm, wrapKey, targetKey, kwpblob, &kwpblobLen);
      CHECKC(rv == CKR_OK && kwpblobLen == 24, "kwp wrap yields 24 bytes");
      rv = f->C_UnwrapKey(wsess, &kwpm, wrapKey, kwpblob, kwpblobLen,
                          kwpdtmpl, 6, &kwpUnwrapped);
      CHECKC(rv == CKR_OK && kwpUnwrapped != 0 && kwpUnwrapped != targetKey,
             "kwp unwrap mints a distinct key");
    }
    /* The unwrapped length must suit the key type and the template. */
    {
      CK_KEY_TYPE gkt = CKK_GENERIC_SECRET;
      CK_ULONG len20 = 20, len24 = 24;
      CK_BYTE v20[20] = { 7 };
      CK_ATTRIBUTE src[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_VALUE, v20, sizeof(v20) }
      };
      CK_ATTRIBUTE dst[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_VALUE_LEN, &len24, sizeof(len24) }
      };
      CK_MECHANISM lm = { CKM_AES_KEY_WRAP_KWP, NULL_PTR, 0 };
      CK_OBJECT_HANDLE h20 = 0, out = 0;
      CK_BYTE lblob[64];
      CK_ULONG lblobLen = sizeof(lblob);
      rv = f->C_CreateObject(wsess, src, 5, &h20);
      CHECKC(rv == CKR_OK && h20 != 0, "20-byte secret imports");
      rv = f->C_WrapKey(wsess, &lm, wrapKey, h20, lblob, &lblobLen);
      CHECKC(rv == CKR_OK, "20-byte secret wraps");
      rv = f->C_UnwrapKey(wsess, &lm, wrapKey, lblob, lblobLen, dst, 4, &out);
      CHECKC(rv == CKR_WRAPPED_KEY_LEN_RANGE && out == 0,
             "CKA_VALUE_LEN 24 for 20 bytes refused");
      dst[1].pValue = &akt;
      rv = f->C_UnwrapKey(wsess, &lm, wrapKey, lblob, lblobLen, dst, 3, &out);
      CHECKC(rv == CKR_WRAPPED_KEY_LEN_RANGE && out == 0,
             "20 bytes as an AES key refused");
      dst[1].pValue = &gkt;
      dst[3].pValue = &len20;
      rv = f->C_UnwrapKey(wsess, &lm, wrapKey, lblob, lblobLen, dst, 4, &out);
      CHECKC(rv == CKR_OK && out != 0, "matching CKA_VALUE_LEN unwraps");
    }
    /* CKM_AES_KEY_WRAP takes keys of any length: a 20-byte secret is
     * padded with zeros and cut again, and so is the encoding of an EC
     * private key. */
    {
      CK_KEY_TYPE gkt = CKK_GENERIC_SECRET, eckt = CKK_EC;
      CK_OBJECT_CLASS prvc = CKO_PRIVATE_KEY;
      CK_ULONG len20 = 20;
      CK_BYTE v20[20] = { 7, 8, 9 };
      CK_BYTE back[20];
      CK_BYTE curve[] = { 0x06, 0x08, 0x2a, 0x86, 0x48,
                          0xce, 0x3d, 0x03, 0x01, 0x07 };
      CK_ATTRIBUTE src[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_VALUE, v20, sizeof(v20) }
      };
      CK_ATTRIBUTE dst[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_VALUE_LEN, &len20, sizeof(len20) }
      };
      CK_ATTRIBUTE want = { CKA_VALUE, back, sizeof(back) };
      CK_ATTRIBUTE epub[] = {
        { CKA_EC_PARAMS, curve, sizeof(curve) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE eprv[] = {
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE edst[] = {
        { CKA_CLASS, &prvc, sizeof(prvc) },
        { CKA_KEY_TYPE, &eckt, sizeof(eckt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_MECHANISM am = { CKM_AES_KEY_WRAP, NULL_PTR, 0 };
      CK_MECHANISM eg = { CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0 };
      CK_OBJECT_HANDLE h20 = 0, out = 0, pubh = 0, prvh = 0, prvo = 0;
      CK_BYTE ablob[256];
      CK_ULONG ablobLen = 0;
      rv = f->C_CreateObject(wsess, src, 5, &h20);
      CHECKC(rv == CKR_OK && h20 != 0, "kw: 20-byte secret imports");
      rv = f->C_WrapKey(wsess, &am, wrapKey, h20, NULL_PTR, &ablobLen);
      CHECKC(rv == CKR_OK && ablobLen == 32, "kw: 20 bytes wrap to 32");
      rv = f->C_WrapKey(wsess, &am, wrapKey, h20, ablob, &ablobLen);
      CHECKC(rv == CKR_OK && ablobLen == 32, "kw: 20-byte secret wraps");
      rv = f->C_UnwrapKey(wsess, &am, wrapKey, ablob, ablobLen, dst, 5, &out);
      CHECKC(rv == CKR_OK && out != 0, "kw: 20-byte secret unwraps");
      rv = f->C_GetAttributeValue(wsess, out, &want, 1);
      CHECKC(rv == CKR_OK && want.ulValueLen == 20 &&
                 memcmp(back, v20, 20) == 0,
             "kw: the unwrapped secret is the wrapped one");
      rv = f->C_GenerateKeyPair(wsess, &eg, epub, 2, eprv, 2, &pubh, &prvh);
      CHECKC(rv == CKR_OK && prvh != 0, "kw: EC pair mints");
      {
        CK_BBOOL wwt = CK_TRUE;
        CK_ATTRIBUTE q = { CKA_WRAP_WITH_TRUSTED, &wwt, sizeof(wwt) };
        rv = f->C_GetAttributeValue(wsess, prvh, &q, 1);
        CHECKC(rv == CKR_OK && wwt == CK_FALSE,
               "a private key answers CKA_WRAP_WITH_TRUSTED");
      }
      ablobLen = sizeof(ablob);
      rv = f->C_WrapKey(wsess, &am, wrapKey, prvh, ablob, &ablobLen);
      CHECKC(rv == CKR_OK && ablobLen % 8 == 0, "kw: EC private key wraps");
      rv = f->C_UnwrapKey(wsess, &am, wrapKey, ablob, ablobLen, edst, 3,
                          &prvo);
      CHECKC(rv == CKR_OK && prvo != 0, "kw: EC private key unwraps");
    }
    /* AES-KW-PKCS7 object path: the 16-byte target pads to 24 and
     * wraps to 32 (+8 IV) under a caller IV; unwrap under the same
     * IV mints a distinct key, under the default AIV fails closed.
     * The raw path round-trips 20 bytes to 32 and back. */
    {
      CK_ATTRIBUTE kw7dtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM kw7m;
      CK_MECHANISM kw7um;
      CK_MECHANISM kw7noiv;
      CK_BYTE kw7iv[8] = { 0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33 };
      CK_BYTE kw7iv4[4] = { 0x01, 0x02, 0x03, 0x04 };
      CK_OBJECT_HANDLE kw7Unwrapped = 0;
      CK_OBJECT_HANDLE kw7bad = 0;
      CK_BYTE kw7blob[64];
      CK_ULONG kw7blobLen = 0;
      kw7m.mechanism = CKM_AES_KEY_WRAP_PKCS7;
      kw7m.pParameter = kw7iv;
      kw7m.ulParameterLen = sizeof(kw7iv);
      kw7um = kw7m;
      rv = f->C_WrapKey(wsess, &kw7m, wrapKey, targetKey, NULL_PTR, &kw7blobLen);
      CHECKC(rv == CKR_OK && kw7blobLen == 32, "kw-pkcs7 size query reports 32");
      kw7m.pParameter = kw7iv4;
      kw7m.ulParameterLen = sizeof(kw7iv4);
      kw7blobLen = sizeof(kw7blob);
      rv = f->C_WrapKey(wsess, &kw7m, wrapKey, targetKey, kw7blob, &kw7blobLen);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "kw-pkcs7 ragged iv refused");
      kw7m.pParameter = kw7iv;
      kw7m.ulParameterLen = sizeof(kw7iv);
      kw7blobLen = sizeof(kw7blob);
      rv = f->C_WrapKey(wsess, &kw7m, wrapKey, targetKey, kw7blob, &kw7blobLen);
      CHECKC(rv == CKR_OK && kw7blobLen == 32, "kw-pkcs7 wrap yields 32 bytes");
      rv = f->C_UnwrapKey(wsess, &kw7um, wrapKey, kw7blob, kw7blobLen,
                          kw7dtmpl, 6, &kw7Unwrapped);
      CHECKC(rv == CKR_OK && kw7Unwrapped != 0 && kw7Unwrapped != targetKey,
             "kw-pkcs7 unwrap mints a distinct key");
      kw7noiv.mechanism = CKM_AES_KEY_WRAP_PKCS7;
      kw7noiv.pParameter = NULL_PTR;
      kw7noiv.ulParameterLen = 0;
      rv = f->C_UnwrapKey(wsess, &kw7noiv, wrapKey, kw7blob, kw7blobLen,
                          kw7dtmpl, 6, &kw7bad);
      CHECKC(rv == CKR_WRAPPED_KEY_INVALID, "kw-pkcs7 wrong iv fails closed");
      CHECKC(kw7bad == 0, "wrong-iv unwrap writes no handle");
      {
        CK_MECHANISM cem;
        CK_BYTE rawpt[20];
        CK_BYTE rawct[64];
        CK_BYTE rawback[64];
        CK_ULONG rawctl = sizeof(rawct);
        CK_ULONG rawbackl = sizeof(rawback);
        unsigned ui;
        for (ui = 0; ui < sizeof(rawpt); ui++) rawpt[ui] = (CK_BYTE)(0x40 + ui);
        cem.mechanism = CKM_AES_KEY_WRAP_PKCS7;
        cem.pParameter = NULL_PTR;
        cem.ulParameterLen = 0;
        rv = f->C_EncryptInit(wsess, &cem, targetKey);
        CHECKC(rv == CKR_OK, "kw-pkcs7 raw encrypt inits");
        rv = f->C_Encrypt(wsess, rawpt, sizeof(rawpt), rawct, &rawctl);
        CHECKC(rv == CKR_OK && rawctl == 32, "kw-pkcs7 raw encrypt yields 32");
        rv = f->C_DecryptInit(wsess, &cem, targetKey);
        CHECKC(rv == CKR_OK, "kw-pkcs7 raw decrypt inits");
        rv = f->C_Decrypt(wsess, rawct, rawctl, rawback, &rawbackl);
        CHECKC(rv == CKR_OK && rawbackl == 20 &&
                   memcmp(rawback, rawpt, 20) == 0,
               "kw-pkcs7 raw decrypt inverts");
      }
    }
    /* ECDH wrap compositions: the private EC key agrees against
     * an ephemeral transport pair, first ulAESKeyBits bits seal
     * the target under KWP. Plain P-256 blobs are 65+24, cofactor
     * 67+24 (OCTET framing), X25519 56 (32+24). Strength mismatch
     * fails closed; the X row refuses EC keys. The params ride the
     * true header struct (aes-bits-first field order). */
    {
      static const CK_BYTE cp256oid[] = {
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
      };
      CK_OBJECT_CLASS cpubcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS cprvcls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE cekt = CKK_EC;
      CK_ATTRIBUTE cpubT[] = {
        { CKA_CLASS, &cpubcls, sizeof(cpubcls) },
        { CKA_KEY_TYPE, &cekt, sizeof(cekt) },
        { CKA_EC_PARAMS, (CK_VOID_PTR) cp256oid, sizeof(cp256oid) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE cprivT[] = {
        { CKA_CLASS, &cprvcls, sizeof(cprvcls) },
        { CKA_KEY_TYPE, &cekt, sizeof(cekt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) },
        { CKA_UNWRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE cdtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_MECHANISM ckgm, cwm, cum, ccm, cxc;
      CK_ECDH_AES_KEY_WRAP_PARAMS cwp128, cwp256;
      CK_OBJECT_HANDLE cecPub = 0, cecPriv = 0, cUnwrapped = 0, cBad = 0;
      CK_BYTE cblob[256];
      CK_ULONG cblobLen = 0;
      ckgm.mechanism = CKM_EC_KEY_PAIR_GEN;
      ckgm.pParameter = NULL_PTR;
      ckgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(wsess, &ckgm, cpubT, 5, cprivT, 5,
                                &cecPub, &cecPriv);
      CHECKC(rv == CKR_OK && cecPub != 0 && cecPriv != 0,
             "comp EC pair mints");
      cwp128.ulAESKeyBits = 128;
      cwp128.kdf = CKD_NULL;
      cwp128.ulSharedDataLen = 0;
      cwp128.pSharedData = NULL_PTR;
      cwp256 = cwp128;
      cwp256.ulAESKeyBits = 256;
      cwm.mechanism = CKM_ECDH_AES_KEY_WRAP;
      cwm.pParameter = &cwp128;
      cwm.ulParameterLen = sizeof(cwp128);
      rv = f->C_WrapKey(wsess, &cwm, cecPub, targetKey, NULL_PTR, &cblobLen);
      CHECKC(rv == CKR_OK && cblobLen == 89, "comp plain size query reports 89");
      cblobLen = sizeof(cblob);
      rv = f->C_WrapKey(wsess, &cwm, cecPub, targetKey, cblob, &cblobLen);
      CHECKC(rv == CKR_OK && cblobLen == 89, "comp plain wrap yields 89");
      { CK_ULONG savedLen = cblobLen;
        cblobLen = sizeof(cblob);
        rv = f->C_WrapKey(wsess, &cwm, cecPriv, targetKey, cblob, &cblobLen);
        CHECKC(rv == CKR_WRAPPING_KEY_TYPE_INCONSISTENT, "comp private-half wrap refused");
        cblobLen = savedLen;
      }
      cum = cwm;
      rv = f->C_UnwrapKey(wsess, &cum, cecPriv, cblob, cblobLen,
                          cdtmpl, 3, &cUnwrapped);
      CHECKC(rv == CKR_OK && cUnwrapped != 0 && cUnwrapped != targetKey,
             "comp plain unwrap mints a distinct key");
      cum.pParameter = &cwp256;
      rv = f->C_UnwrapKey(wsess, &cum, cecPriv, cblob, cblobLen,
                          cdtmpl, 3, &cBad);
      CHECKC(rv == CKR_WRAPPED_KEY_INVALID, "comp cross-strength fails closed");
      CHECKC(cBad == 0, "cross-strength unwrap writes no handle");
      ccm.mechanism = CKM_ECDH_COF_AES_KEY_WRAP;
      ccm.pParameter = &cwp128;
      ccm.ulParameterLen = sizeof(cwp128);
      cblobLen = sizeof(cblob);
      rv = f->C_WrapKey(wsess, &ccm, cecPub, targetKey, cblob, &cblobLen);
      CHECKC(rv == CKR_OK && cblobLen == 91, "comp cof wrap yields 91");
      cUnwrapped = 0;
      rv = f->C_UnwrapKey(wsess, &ccm, cecPriv, cblob, cblobLen,
                          cdtmpl, 3, &cUnwrapped);
      CHECKC(rv == CKR_OK && cUnwrapped != 0, "comp cof unwrap mints");
      cxc.mechanism = CKM_ECDH_X_AES_KEY_WRAP;
      cxc.pParameter = &cwp128;
      cxc.ulParameterLen = sizeof(cwp128);
      cblobLen = sizeof(cblob);
      rv = f->C_WrapKey(wsess, &cxc, cecPub, targetKey, cblob, &cblobLen);
      CHECKC(rv == CKR_WRAPPING_KEY_TYPE_INCONSISTENT, "comp X over EC refused");
    }
    {
      CK_OBJECT_CLASS xpubcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS xprvcls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE xkt = CKK_EC_MONTGOMERY;
      CK_BYTE xcurve[] = { 'X', '2', '5', '5', '1', '9' };
      CK_ATTRIBUTE xpubT[] = {
        { CKA_CLASS, &xpubcls, sizeof(xpubcls) },
        { CKA_KEY_TYPE, &xkt, sizeof(xkt) },
        { CKA_EC_PARAMS, xcurve, sizeof(xcurve) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE xprivT[] = {
        { CKA_CLASS, &xprvcls, sizeof(xprvcls) },
        { CKA_KEY_TYPE, &xkt, sizeof(xkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) },
        { CKA_UNWRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE xdtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_MECHANISM xkgm, xwm;
      CK_ECDH_AES_KEY_WRAP_PARAMS xwp;
      CK_OBJECT_HANDLE xPub = 0, xPriv = 0, xUnwrapped = 0;
      CK_BYTE xblob[256];
      CK_ULONG xblobLen = sizeof(xblob);
      xkgm.mechanism = CKM_EC_MONTGOMERY_KEY_PAIR_GEN;
      xkgm.pParameter = NULL_PTR;
      xkgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(wsess, &xkgm, xpubT, 5, xprivT, 5,
                                &xPub, &xPriv);
      CHECKC(rv == CKR_OK && xPub != 0 && xPriv != 0,
             "comp Montgomery pair mints");
      xwp.ulAESKeyBits = 128;
      xwp.kdf = CKD_NULL;
      xwp.ulSharedDataLen = 0;
      xwp.pSharedData = NULL_PTR;
      xwm.mechanism = CKM_ECDH_X_AES_KEY_WRAP;
      xwm.pParameter = &xwp;
      xwm.ulParameterLen = sizeof(xwp);
      rv = f->C_WrapKey(wsess, &xwm, xPub, targetKey, xblob, &xblobLen);
      CHECKC(rv == CKR_OK && xblobLen == 56, "comp X wrap yields 56");
      rv = f->C_UnwrapKey(wsess, &xwm, xPriv, xblob, xblobLen,
                          xdtmpl, 3, &xUnwrapped);
      CHECKC(rv == CKR_OK && xUnwrapped != 0 && xUnwrapped != targetKey,
             "comp X unwrap mints a distinct key");
    }
    /* RSA composition: a random temp KEK at ulAESKeyBits,
     * OAEP-sealed under the recipient PUBLIC key, KWP-seals the
     * target. RSA-2048/SHA-256 blobs are 256+24. Wrap takes the
     * public half, unwrap the private; the OAEP frame rides a
     * nested struct (empty label here). Strength mismatch fails
     * closed; the private half refuses as a wrapping key. */
    {
      CK_OBJECT_CLASS rpubcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS rprvcls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE rkt = CKK_RSA;
      CK_ULONG rbits = 2048;
      CK_ATTRIBUTE rpubT[] = {
        { CKA_CLASS, &rpubcls, sizeof(rpubcls) },
        { CKA_KEY_TYPE, &rkt, sizeof(rkt) },
        { CKA_MODULUS_BITS, &rbits, sizeof(rbits) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE rprivT[] = {
        { CKA_CLASS, &rprvcls, sizeof(rprvcls) },
        { CKA_KEY_TYPE, &rkt, sizeof(rkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) },
        { CKA_UNWRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE rdtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_MECHANISM rkgm, rwm, rum;
      CK_RSA_PKCS_OAEP_PARAMS roaep;
      CK_RSA_AES_KEY_WRAP_PARAMS rwp;
      CK_OBJECT_HANDLE rPub = 0, rPriv = 0, rUnwrapped = 0;
      CK_BYTE rblob[512];
      CK_ULONG rblobLen = 0;
      rkgm.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;
      rkgm.pParameter = NULL_PTR;
      rkgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(wsess, &rkgm, rpubT, 5, rprivT, 5,
                                &rPub, &rPriv);
      CHECKC(rv == CKR_OK && rPub != 0 && rPriv != 0,
             "comp RSA pair mints");
      roaep.hashAlg = CKM_SHA256;
      roaep.mgf = CKG_MGF1_SHA256;
      roaep.source = CKZ_DATA_SPECIFIED;
      roaep.pSourceData = NULL_PTR;
      roaep.ulSourceDataLen = 0;
      rwp.ulAESKeyBits = 256;
      rwp.pOAEPParams = &roaep;
      rwm.mechanism = CKM_RSA_AES_KEY_WRAP;
      rwm.pParameter = &rwp;
      rwm.ulParameterLen = sizeof(rwp);
      rv = f->C_WrapKey(wsess, &rwm, rPub, targetKey, NULL_PTR, &rblobLen);
      CHECKC(rv == CKR_OK && rblobLen == 280, "comp RSA size query reports 280");
      rblobLen = sizeof(rblob);
      rv = f->C_WrapKey(wsess, &rwm, rPub, targetKey, rblob, &rblobLen);
      CHECKC(rv == CKR_OK && rblobLen == 280, "comp RSA wrap yields 280");
      { CK_ULONG savedLen = rblobLen;
        rblobLen = sizeof(rblob);
        rv = f->C_WrapKey(wsess, &rwm, rPriv, targetKey, rblob, &rblobLen);
        CHECKC(rv == CKR_WRAPPING_KEY_TYPE_INCONSISTENT, "comp RSA private-half wrap refused");
        rblobLen = savedLen;
      }
      rum = rwm;
      rv = f->C_UnwrapKey(wsess, &rum, rPriv, rblob, rblobLen,
                          rdtmpl, 3, &rUnwrapped);
      CHECKC(rv == CKR_OK && rUnwrapped != 0 && rUnwrapped != targetKey,
             "comp RSA unwrap mints a distinct key");
      rwp.ulAESKeyBits = 128;
      rv = f->C_UnwrapKey(wsess, &rum, rPriv, rblob, rblobLen,
                          rdtmpl, 3, &rUnwrapped);
      CHECKC(rv == CKR_GENERAL_ERROR, "comp RSA cross-strength fails closed");
    }
    /* Pub-from-priv: C_DeriveKey with no parameters derives a
     * public key from a private base, ignoring CKA_DERIVE (the
     * only row allowed to). RSA-2048 and P-256 halves re-export
     * byte-identical components; usage halves reflect across
     * the map; params, public bases, and class mismatches
     * refuse. */
    {
      CK_OBJECT_CLASS ppubcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS pprvcls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE pkt = CKK_RSA;
      CK_ULONG pbits = 2048;
      CK_ATTRIBUTE ppubT[] = {
        { CKA_CLASS, &ppubcls, sizeof(ppubcls) },
        { CKA_KEY_TYPE, &pkt, sizeof(pkt) },
        { CKA_MODULUS_BITS, &pbits, sizeof(pbits) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE pprivT[] = {
        { CKA_CLASS, &pprvcls, sizeof(pprvcls) },
        { CKA_KEY_TYPE, &pkt, sizeof(pkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DERIVE, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE pdtmpl[] = {
        { CKA_CLASS, &ppubcls, sizeof(ppubcls) },
        { CKA_KEY_TYPE, &pkt, sizeof(pkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_MECHANISM pkgm, pdm;
      CK_OBJECT_HANDLE pPub = 0, pPriv = 0, pDerived = 0;
      CK_BYTE pmod0[256], pmod1[256], pexp[8];
      CK_BBOOL penc = CK_FALSE;
      CK_ATTRIBUTE pget[1];
      pkgm.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;
      pkgm.pParameter = NULL_PTR;
      pkgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(wsess, &pkgm, ppubT, 4, pprivT, 5,
                                &pPub, &pPriv);
      CHECKC(rv == CKR_OK && pPub != 0 && pPriv != 0,
             "pubpriv RSA pair mints");
      pdm.mechanism = CKM_PUB_KEY_FROM_PRIV_KEY;
      pdm.pParameter = NULL_PTR;
      pdm.ulParameterLen = 0;
      rv = f->C_DeriveKey(wsess, &pdm, pPriv, pdtmpl, 3, &pDerived);
      CHECKC(rv == CKR_OK && pDerived != 0 && pDerived != pPub,
             "pubpriv RSA derive mints a distinct key");
      pget[0].type = CKA_MODULUS;
      pget[0].pValue = pmod0;
      pget[0].ulValueLen = sizeof(pmod0);
      rv = f->C_GetAttributeValue(wsess, pPub, pget, 1);
      CHECKC(rv == CKR_OK && pget[0].ulValueLen == 256,
             "pubpriv RSA original modulus reads");
      pget[0].pValue = pmod1;
      pget[0].ulValueLen = sizeof(pmod1);
      rv = f->C_GetAttributeValue(wsess, pDerived, pget, 1);
      CHECKC(rv == CKR_OK && pget[0].ulValueLen == 256 &&
                 memcmp(pmod0, pmod1, 256) == 0,
             "pubpriv RSA modulus matches");
      pget[0].type = CKA_PUBLIC_EXPONENT;
      pget[0].pValue = pexp;
      pget[0].ulValueLen = sizeof(pexp);
      rv = f->C_GetAttributeValue(wsess, pDerived, pget, 1);
      CHECKC(rv == CKR_OK && pget[0].ulValueLen == 3 && pexp[0] == 1 &&
                 pexp[1] == 0 && pexp[2] == 1,
             "pubpriv RSA exponent reads 65537");
      pget[0].type = CKA_ENCRYPT;
      pget[0].pValue = &penc;
      pget[0].ulValueLen = sizeof(penc);
      rv = f->C_GetAttributeValue(wsess, pDerived, pget, 1);
      CHECKC(rv == CKR_OK && penc == CK_TRUE,
             "pubpriv RSA encrypt reflects decrypt");
      pdm.pParameter = pmod0;
      pdm.ulParameterLen = 1;
      pDerived = 0;
      rv = f->C_DeriveKey(wsess, &pdm, pPriv, pdtmpl, 3, &pDerived);
      CHECKC(rv == CKR_ARGUMENTS_BAD && pDerived == 0,
             "pubpriv RSA params refused");
      pdm.pParameter = NULL_PTR;
      pdm.ulParameterLen = 0;
      rv = f->C_DeriveKey(wsess, &pdm, pPub, pdtmpl, 3, &pDerived);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "pubpriv RSA public base refused");
    }
    /* Pub-from-priv over P-256: the derived point equals the
     * minted half's, and the curve params copy from the base. */
    {
      static const CK_BYTE pp256oid[] = {
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
      };
      CK_OBJECT_CLASS qpubcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS qprvcls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE qkt = CKK_EC;
      CK_ATTRIBUTE qpubT[] = {
        { CKA_CLASS, &qpubcls, sizeof(qpubcls) },
        { CKA_KEY_TYPE, &qkt, sizeof(qkt) },
        { CKA_EC_PARAMS, (CK_VOID_PTR) pp256oid, sizeof(pp256oid) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE qprivT[] = {
        { CKA_CLASS, &qprvcls, sizeof(qprvcls) },
        { CKA_KEY_TYPE, &qkt, sizeof(qkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE qdtmpl[] = {
        { CKA_CLASS, &qpubcls, sizeof(qpubcls) },
        { CKA_KEY_TYPE, &qkt, sizeof(qkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_MECHANISM qkgm, qdm;
      CK_OBJECT_HANDLE qPub = 0, qPriv = 0, qDerived = 0;
      CK_BYTE qpt0[72], qpt1[72], qpar[12];
      CK_ATTRIBUTE qget[1];
      qkgm.mechanism = CKM_EC_KEY_PAIR_GEN;
      qkgm.pParameter = NULL_PTR;
      qkgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(wsess, &qkgm, qpubT, 4, qprivT, 3,
                                &qPub, &qPriv);
      CHECKC(rv == CKR_OK && qPub != 0 && qPriv != 0,
             "pubpriv EC pair mints");
      qdm.mechanism = CKM_PUB_KEY_FROM_PRIV_KEY;
      qdm.pParameter = NULL_PTR;
      qdm.ulParameterLen = 0;
      rv = f->C_DeriveKey(wsess, &qdm, qPriv, qdtmpl, 3, &qDerived);
      CHECKC(rv == CKR_OK && qDerived != 0 && qDerived != qPub,
             "pubpriv EC derive mints a distinct key");
      qget[0].type = CKA_EC_POINT;
      qget[0].pValue = qpt0;
      qget[0].ulValueLen = sizeof(qpt0);
      rv = f->C_GetAttributeValue(wsess, qPub, qget, 1);
      CHECKC(rv == CKR_OK && qget[0].ulValueLen == 67,
             "pubpriv EC original point reads");
      qget[0].pValue = qpt1;
      qget[0].ulValueLen = sizeof(qpt1);
      rv = f->C_GetAttributeValue(wsess, qDerived, qget, 1);
      CHECKC(rv == CKR_OK && qget[0].ulValueLen == 67 &&
                 memcmp(qpt0, qpt1, 67) == 0,
             "pubpriv EC point matches");
      qget[0].type = CKA_EC_PARAMS;
      qget[0].pValue = qpar;
      qget[0].ulValueLen = sizeof(qpar);
      rv = f->C_GetAttributeValue(wsess, qDerived, qget, 1);
      CHECKC(rv == CKR_OK && qget[0].ulValueLen == sizeof(pp256oid) &&
                 memcmp(qpar, pp256oid, sizeof(pp256oid)) == 0,
             "pubpriv EC params copy from base");
      {
        CK_ATTRIBUTE qfind[] = {
          { CKA_CLASS, &qpubcls, sizeof(qpubcls) },
          { CKA_KEY_TYPE, &qkt, sizeof(qkt) },
          { CKA_EC_PARAMS, (CK_VOID_PTR) pp256oid, sizeof(pp256oid) },
        };
        CK_OBJECT_HANDLE qfound[16];
        CK_ULONG qnfound = 16;
        CK_ULONG qi = 0;
        int qsawOrig = 0, qsawDerived = 0;
        rv = f->C_FindObjectsInit(wsess, qfind, 3);
        CHECKC(rv == CKR_OK, "pubpriv EC find init");
        rv = f->C_FindObjects(wsess, qfound, 16, &qnfound);
        CHECKC(rv == CKR_OK, "pubpriv EC find");
        for (qi = 0; qi < qnfound; qi++) {
          if (qfound[qi] == qPub) {
            qsawOrig = 1;
          }
          if (qfound[qi] == qDerived) {
            qsawDerived = 1;
          }
        }
        CHECKC(qsawOrig && qsawDerived, "pubpriv EC find hits both");
        rv = f->C_FindObjectsFinal(wsess);
        CHECKC(rv == CKR_OK, "pubpriv EC find final");
      }
    }
    /* HKDF derive: the PRF names a SHA-2 hash (SHA-1 through
     * SHA-512/224), expand-only and extract-and-expand served
     * with NULL/DATA salt. Malformed calls refuse ARGUMENTS_BAD;
     * well-formed but unserved profiles refuse
     * MECHANISM_PARAM_INVALID. */
    {
      CK_ATTRIBUTE ktmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_VALUE_LEN, &dlen, sizeof(dlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      CK_BYTE valA[32];
      CK_BYTE valB[32];
      CK_BYTE valE[32];
      CK_BYTE salt3[] = { 0x53, 0x41, 0x4C };
      CK_ATTRIBUTE get[1];
      dhkdf.mechanism = CKM_HKDF_DERIVE;
      dhkdf.pParameter = &hkdf;
      dhkdf.ulParameterLen = sizeof(hkdf);
      hkdf.bExtract = CK_FALSE;
      hkdf.bExpand = CK_TRUE;
      hkdf.prfHashMechanism = CKM_SHA256;
      hkdf.ulSaltType = CKF_HKDF_SALT_NULL;
      hkdf.pSalt = NULL_PTR;
      hkdf.ulSaltLen = 0;
      hkdf.hSaltKey = 0;
      hkdf.pInfo = infoA;
      hkdf.ulInfoLen = sizeof(infoA);
      rv = f->C_DeriveKey(wsess, NULL_PTR, sealedKey, ktmpl, 5, &derived);
      CHECKC(rv == CKR_ARGUMENTS_BAD, "DeriveKey NULL mech refused");
      rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &derived);
      CHECKC(rv == CKR_OK && derived != 0, "HKDF derive ok");
      /* Only generic-secret and HKDF keys feed HKDF (spec
       * 6.62.3): an HMAC base refuses, whatever its length. */
      {
        CK_KEY_TYPE hkt = CKK_SHA256_HMAC;
        CK_MECHANISM hgen;
        CK_OBJECT_HANDLE hmacBase = 0, hderived = 0;
        CK_ATTRIBUTE htmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &hkt, sizeof(hkt) },
          { CKA_VALUE_LEN, &hlen, sizeof(hlen) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_DERIVE, &bTrue, sizeof(bTrue) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        hgen.mechanism = CKM_SHA256_KEY_GEN;
        hgen.pParameter = NULL_PTR;
        hgen.ulParameterLen = 0;
        rv = f->C_GenerateKey(wsess, &hgen, htmpl, 6, &hmacBase);
        CHECKC(rv == CKR_OK && hmacBase != 0, "HKDF HMAC base mints");
        rv = f->C_DeriveKey(wsess, &dhkdf, hmacBase, ktmpl, 5, &hderived);
        CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT && hderived == 0,
               "HKDF refuses an HMAC base");
      }
      get[0].type = CKA_VALUE;
      get[0].pValue = valA;
      get[0].ulValueLen = sizeof(valA);
      rv = f->C_GetAttributeValue(wsess, derived, get, 1);
      CHECKC(rv == CKR_OK && get[0].ulValueLen == 32,
             "derived VALUE reads 32 bytes");
      hkdf.pInfo = infoB;
      hkdf.ulInfoLen = sizeof(infoB);
      rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &derived2);
      CHECKC(rv == CKR_OK && derived2 != 0 && derived2 != derived,
             "second info derives distinct key");
      get[0].type = CKA_VALUE;
      get[0].pValue = valB;
      get[0].ulValueLen = sizeof(valB);
      rv = f->C_GetAttributeValue(wsess, derived2, get, 1);
      CHECKC(rv == CKR_OK && memcmp(valA, valB, 32) != 0,
             "distinct infos derive distinct bytes");
      /* Extract-and-expand with DATA salt is served. */
      hkdf.bExtract = CK_TRUE;
      hkdf.ulSaltType = CKF_HKDF_SALT_DATA;
      hkdf.pSalt = salt3;
      hkdf.ulSaltLen = sizeof(salt3);
      {
        CK_OBJECT_HANDLE ext = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &ext);
        CHECKC(rv == CKR_OK && ext != 0, "extract-and-expand ok");
        get[0].type = CKA_VALUE;
        get[0].pValue = valE;
        get[0].ulValueLen = sizeof(valE);
        rv = f->C_GetAttributeValue(wsess, ext, get, 1);
        CHECKC(rv == CKR_OK && memcmp(valB, valE, 32) != 0,
               "extract changes the derived bytes");
      }
      /* Extract-and-expand against NULL salt (HashLen zeros). */
      hkdf.ulSaltType = CKF_HKDF_SALT_NULL;
      hkdf.pSalt = NULL_PTR;
      hkdf.ulSaltLen = 0;
      {
        CK_OBJECT_HANDLE ext0 = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &ext0);
        CHECKC(rv == CKR_OK && ext0 != 0, "extract with NULL salt ok");
      }
      /* A missing length defaults to the hash length (32). */
      {
        CK_ATTRIBUTE noLen[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_OBJECT_HANDLE def = 0;
        CK_BYTE valD[32];
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, noLen, 4, &def);
        CHECKC(rv == CKR_OK && def != 0, "missing length defaults ok");
        get[0].type = CKA_VALUE;
        get[0].pValue = valD;
        get[0].ulValueLen = sizeof(valD);
        rv = f->C_GetAttributeValue(wsess, def, get, 1);
        CHECKC(rv == CKR_OK && get[0].ulValueLen == 32,
               "defaulted VALUE reads 32 bytes");
      }
      /* The HMAC mechanism names the same PRF as its hash (Java,
       * GnuTLS); each pair runs over a base as long as its own
       * hash (§6.62.3). */
      hkdf.bExtract = CK_FALSE;
      {
        const CK_MECHANISM_TYPE pairs[][2] = {
          { CKM_SHA_1, CKM_SHA_1_HMAC },
          { CKM_SHA224, CKM_SHA224_HMAC },
          { CKM_SHA256, CKM_SHA256_HMAC },
          { CKM_SHA384, CKM_SHA384_HMAC },
          { CKM_SHA512, CKM_SHA512_HMAC },
          { CKM_SHA512_224, CKM_SHA512_224_HMAC },
          { CKM_SHA512_256, CKM_SHA512_256_HMAC }
        };
        const CK_ULONG widths[] = { 20, 28, 32, 48, 64, 28, 32 };
        CK_KEY_TYPE gskt = CKK_GENERIC_SECRET;
        CK_MECHANISM gsgen;
        size_t pi = 0;
        gsgen.mechanism = CKM_GENERIC_SECRET_KEY_GEN;
        gsgen.pParameter = NULL_PTR;
        gsgen.ulParameterLen = 0;
        for (pi = 0; pi < sizeof(pairs) / sizeof(pairs[0]); pi++) {
          CK_BYTE out[2][32];
          CK_OBJECT_HANDLE pbase = 0;
          CK_ULONG pw = widths[pi];
          CK_ATTRIBUTE ptmpl[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &gskt, sizeof(gskt) },
            { CKA_VALUE_LEN, &pw, sizeof(pw) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_DERIVE, &bTrue, sizeof(bTrue) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          int leg = 0;
          rv = f->C_GenerateKey(wsess, &gsgen, ptmpl, 6, &pbase);
          CHECKC(rv == CKR_OK && pbase != 0, "pair base mints");
          for (leg = 0; leg < 2; leg++) {
            CK_OBJECT_HANDLE h = 0;
            hkdf.prfHashMechanism = pairs[pi][leg];
            rv = f->C_DeriveKey(wsess, &dhkdf, pbase, ktmpl, 5, &h);
            CHECKC(rv == CKR_OK && h != 0, "HKDF hash and HMAC PRF served");
            get[0].type = CKA_VALUE;
            get[0].pValue = out[leg];
            get[0].ulValueLen = sizeof(out[leg]);
            rv = f->C_GetAttributeValue(wsess, h, get, 1);
            CHECKC(rv == CKR_OK && get[0].ulValueLen == 32, "PRF VALUE read");
          }
          CHECKC(memcmp(out[0], out[1], 32) == 0,
                 "HMAC PRF derives the bytes of its hash");
        }
      }
      hkdf.prfHashMechanism = CKM_SHA512;
      {
        CK_OBJECT_HANDLE h512 = 0, b512 = 0;
        CK_BYTE val512[32];
        CK_KEY_TYPE gskt = CKK_GENERIC_SECRET;
        CK_ULONG w64 = 64;
        CK_MECHANISM gsgen;
        CK_ATTRIBUTE btmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gskt, sizeof(gskt) },
          { CKA_VALUE_LEN, &w64, sizeof(w64) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_DERIVE, &bTrue, sizeof(bTrue) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        gsgen.mechanism = CKM_GENERIC_SECRET_KEY_GEN;
        gsgen.pParameter = NULL_PTR;
        gsgen.ulParameterLen = 0;
        rv = f->C_GenerateKey(wsess, &gsgen, btmpl, 6, &b512);
        CHECKC(rv == CKR_OK && b512 != 0, "SHA-512 base mints");
        rv = f->C_DeriveKey(wsess, &dhkdf, b512, ktmpl, 5, &h512);
        CHECKC(rv == CKR_OK && h512 != 0, "SHA-512 PRF served");
        get[0].type = CKA_VALUE;
        get[0].pValue = val512;
        get[0].ulValueLen = sizeof(val512);
        rv = f->C_GetAttributeValue(wsess, h512, get, 1);
        CHECKC(rv == CKR_OK && memcmp(valA, val512, 32) != 0,
               "SHA-512 derives distinct bytes");
      }
      hkdf.prfHashMechanism = CKM_SHA3_256;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "SHA-3 PRF refused typed");
        hkdf.prfHashMechanism = CKM_SHA3_256_HMAC;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "SHA-3 HMAC PRF refused");
        CHECKC(bad == 0, "refused derive writes no handle");
      }
      /* Extract-only gives a key as long as the hash. */
      hkdf.prfHashMechanism = CKM_SHA256;
      hkdf.bExtract = CK_TRUE;
      hkdf.bExpand = CK_FALSE;
      {
        CK_OBJECT_HANDLE prk = 0;
        CK_BYTE valP[64];
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &prk);
        CHECKC(rv == CKR_OK && prk != 0, "extract-only ok");
        get[0].type = CKA_VALUE;
        get[0].pValue = valP;
        get[0].ulValueLen = sizeof(valP);
        rv = f->C_GetAttributeValue(wsess, prk, get, 1);
        CHECKC(rv == CKR_OK && get[0].ulValueLen == 32,
               "extract-only VALUE reads 32 bytes");
      }
      /* Salt supplied as a key object is unserved. */
      hkdf.bExpand = CK_TRUE;
      hkdf.ulSaltType = CKF_HKDF_SALT_KEY;
      hkdf.hSaltKey = sealedKey;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "salt-key refused typed");
      }
      hkdf.hSaltKey = 0;
      /* Malformed calls stay ARGUMENTS_BAD. */
      hkdf.ulSaltType = CKF_HKDF_SALT_NULL;
      hkdf.bExtract = CK_FALSE;
      hkdf.bExpand = CK_FALSE;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &bad);
        CHECKC(rv == CKR_ARGUMENTS_BAD, "no stage selected refused");
      }
      hkdf.bExpand = CK_TRUE;
      /* The stage that does not run takes nothing from its fields. The
       * proxy checks them itself. */
      if (!isProxy) {
        CK_OBJECT_HANDLE part = 0;
        hkdf.pInfo = infoA;
        hkdf.ulInfoLen = sizeof(infoA);
        hkdf.ulSaltType = 0;
        hkdf.pSalt = NULL_PTR;
        hkdf.ulSaltLen = 3;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &part);
        CHECKC(rv == CKR_OK && part != 0, "expand ignores the salt fields");
        get[0].type = CKA_VALUE;
        get[0].pValue = valE;
        get[0].ulValueLen = sizeof(valE);
        rv = f->C_GetAttributeValue(wsess, part, get, 1);
        CHECKC(rv == CKR_OK && memcmp(valA, valE, 32) == 0,
               "expand gives the same key without a salt type");
        hkdf.bExtract = CK_TRUE;
        hkdf.bExpand = CK_FALSE;
        hkdf.ulSaltType = CKF_HKDF_SALT_NULL;
        hkdf.ulSaltLen = 0;
        hkdf.pInfo = NULL_PTR;
        part = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &part);
        CHECKC(rv == CKR_OK && part != 0, "extract ignores the info fields");
        hkdf.pInfo = infoB;
        hkdf.ulInfoLen = sizeof(infoB);
        hkdf.bExpand = CK_TRUE;
      }
      hkdf.bExtract = CK_TRUE;
      hkdf.ulSaltType = 0x99;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &bad);
        CHECKC(rv == CKR_ARGUMENTS_BAD, "unknown salt type refused");
      }
      hkdf.ulSaltType = CKF_HKDF_SALT_DATA;
      hkdf.pSalt = NULL_PTR;
      hkdf.ulSaltLen = 3;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &bad);
        /* The malformed call is refused in both topologies; the
         * backend's ARGUMENTS_BAD now surfaces unchanged through
         * the proxy (v0.2.0 refused shim-side with PARAM_INVALID). */
        if (!isProxy) {
          CHECKC(rv == CKR_ARGUMENTS_BAD, "NULL salt with length refused");
        } else {
          CHECKC(rv == CKR_ARGUMENTS_BAD && bad == 0,
                 "proxied NULL salt refused with backend ARGS_BAD");
        }
      }
      /* 11g HKDF-DATA: the same KDF with data-object outputs. */
      {
        CK_OBJECT_CLASS datcls = CKO_DATA;
        CK_ULONG datLen = 32;
        CK_ATTRIBUTE dattmpl[] = {
          { CKA_CLASS, &datcls, sizeof(datcls) },
          { CKA_VALUE_LEN, &datLen, sizeof(datLen) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        };
        CK_MECHANISM ddat;
        CK_OBJECT_HANDLE dobj = 0, bad = 0;
        CK_BYTE datVal[32];
        CK_OBJECT_CLASS gotcls = 0;
        CK_ATTRIBUTE gdat[] = { { CKA_VALUE, datVal, sizeof(datVal) } };
        CK_ATTRIBUTE gcls[] = { { CKA_CLASS, &gotcls, sizeof(gotcls) } };
        ddat.mechanism = CKM_HKDF_DATA;
        ddat.pParameter = &hkdf;
        ddat.ulParameterLen = sizeof(hkdf);
        hkdf.bExtract = CK_FALSE;
        hkdf.bExpand = CK_TRUE;
        hkdf.prfHashMechanism = CKM_SHA256;
        hkdf.ulSaltType = CKF_HKDF_SALT_NULL;
        hkdf.pSalt = NULL_PTR;
        hkdf.ulSaltLen = 0;
        hkdf.hSaltKey = 0;
        hkdf.pInfo = infoA;
        hkdf.ulInfoLen = sizeof(infoA);
        rv = f->C_DeriveKey(wsess, &ddat, hkdfBase, dattmpl, 3, &dobj);
        CHECKC(rv == CKR_OK && dobj != 0, "HKDF-DATA derive ok");
        rv = f->C_GetAttributeValue(wsess, dobj, gdat, 1);
        CHECKC(rv == CKR_OK && gdat[0].ulValueLen == 32,
               "HKDF-DATA value reads 32 bytes");
        rv = f->C_GetAttributeValue(wsess, dobj, gcls, 1);
        CHECKC(rv == CKR_OK && gotcls == CKO_DATA,
               "HKDF-DATA class reads DATA");
        /* The standard names the hash; pkcs11-check looks at that here. */
        hkdf.prfHashMechanism = CKM_SHA256_HMAC;
        rv = f->C_DeriveKey(wsess, &ddat, hkdfBase, dattmpl, 3, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && bad == 0,
               "HKDF-DATA with an HMAC PRF refused");
        hkdf.prfHashMechanism = CKM_SHA256;
        /* Key-class templates deny typed. */
        rv = f->C_DeriveKey(wsess, &ddat, hkdfBase, ktmpl, 5, &bad);
        CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT && bad == 0,
               "HKDF-DATA with key template refused typed");
      }
    /* PBKD2 keygen: the PARAMS2 struct carries the password
     * inline; the derived key matches RFC 6070. Malformed
     * selectors and counts refuse PARAM_INVALID; the length is
     * required, positive, and capped by the shared ceiling. */
      CK_MECHANISM gpbkd2;
      CK_PKCS5_PBKD2_PARAMS2 p2;
      CK_BYTE salt[] = { 's', 'a', 'l', 't' };
      CK_BYTE pwd[] = { 'p', 'a', 's', 's', 'w', 'o', 'r', 'd' };
      CK_BYTE rfc[20] = { 0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71,
                          0xf3, 0xa9, 0xb5, 0x24, 0xaf, 0x60, 0x12, 0x06,
                          0x2f, 0xe0, 0x37, 0xa6 };
      CK_BYTE got[20];
      CK_BYTE got2[20];
      CK_ULONG klen = 20;
      CK_ULONG zeroLen = 0;
      CK_ULONG bigLen = 8161;
      CK_ATTRIBUTE ptmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_VALUE_LEN, &klen, sizeof(klen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE pget[1];
      CK_OBJECT_HANDLE dk = 0, dk2 = 0;
      gpbkd2.mechanism = CKM_PKCS5_PBKD2;
      gpbkd2.pParameter = &p2;
      gpbkd2.ulParameterLen = sizeof(p2);
      p2.saltSource = CKZ_SALT_SPECIFIED;
      p2.pSaltSourceData = salt;
      p2.ulSaltSourceDataLen = sizeof(salt);
      p2.iterations = 1;
      p2.prf = CKP_PKCS5_PBKD2_HMAC_SHA1;
      p2.pPrfData = NULL_PTR;
      p2.ulPrfDataLen = 0;
      p2.pPassword = pwd;
      p2.ulPasswordLen = sizeof(pwd);
      rv = f->C_GenerateKey(wsess, &gpbkd2, ptmpl, 5, &dk);
      CHECKC(rv == CKR_OK && dk != 0, "PBKD2 keygen ok");
      pget[0].type = CKA_VALUE;
      pget[0].pValue = got;
      pget[0].ulValueLen = sizeof(got);
      rv = f->C_GetAttributeValue(wsess, dk, pget, 1);
      CHECKC(rv == CKR_OK && pget[0].ulValueLen == 20 &&
             memcmp(got, rfc, 20) == 0, "PBKD2 matches RFC 6070 c=1");
      rv = f->C_GenerateKey(wsess, &gpbkd2, ptmpl, 5, &dk2);
      CHECKC(rv == CKR_OK && dk2 != 0 && dk2 != dk,
             "second PBKD2 mints distinct key");
      pget[0].type = CKA_VALUE;
      pget[0].pValue = got2;
      pget[0].ulValueLen = sizeof(got2);
      rv = f->C_GetAttributeValue(wsess, dk2, pget, 1);
      CHECKC(rv == CKR_OK && memcmp(got, got2, 20) == 0,
             "PBKD2 material deterministic");
      p2.prf = 0;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_GenerateKey(wsess, &gpbkd2, ptmpl, 5, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "bad PRF refused typed");
        CHECKC(bad == 0, "refused PBKD2 writes no handle");
      }
      p2.prf = CKP_PKCS5_PBKD2_HMAC_GOSTR3411;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_GenerateKey(wsess, &gpbkd2, ptmpl, 5, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "GOST PRF refused typed");
      }
      p2.prf = CKP_PKCS5_PBKD2_HMAC_SHA1;
      p2.iterations = 0;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_GenerateKey(wsess, &gpbkd2, ptmpl, 5, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "zero iters refused");
      }
      p2.iterations = 1;
      {
        CK_ATTRIBUTE noLen[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_GenerateKey(wsess, &gpbkd2, noLen, 4, &bad);
        CHECKC(rv == CKR_TEMPLATE_INCOMPLETE, "missing length refused");
      }
      {
        CK_ATTRIBUTE zeroTmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
          { CKA_VALUE_LEN, &zeroLen, sizeof(zeroLen) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_GenerateKey(wsess, &gpbkd2, zeroTmpl, 5, &bad);
        CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID, "zero length refused");
      }
      {
        CK_ATTRIBUTE bigTmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
          { CKA_VALUE_LEN, &bigLen, sizeof(bigLen) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_GenerateKey(wsess, &gpbkd2, bigTmpl, 5, &bad);
        CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID, "over-ceiling refused");
      }
    /* PBE keygen: CK_PBE_PARAMS carries password/salt/iters;
     * the 8-byte IV lands in pInitVector and the key matches
     * the section 6.38 KAT (parity-adjusted). Fixed key type
     * and length per row; type/length/param violations refuse
     * typed with no writes. */
      {
        CK_MECHANISM gpbe;
        CK_PBE_PARAMS pp;
        CK_BYTE pbePw[] = { 'T', 'e', 's', 't', 'P', 'a', 's', 's', 'w', 'o',
                            'r', 'd', '1', '2', '3', '!' };
        CK_BYTE pbeSalt[] = { 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe };
        CK_BYTE pbeIv[8];
        CK_BYTE pbeWantIv[] = { 0xf7, 0xeb, 0x3b, 0x1c, 0x7d, 0x9c, 0xe2, 0xa0 };
        CK_BYTE pbeWant3[] = { 0x73, 0xb9, 0x3b, 0xb0, 0xf7, 0x97, 0xb5, 0x64,
                              0xf7, 0xd9, 0x02, 0x16, 0xb3, 0x7f, 0x0e, 0xe9,
                              0xe9, 0xbc, 0x80, 0x04, 0x02, 0x1f, 0xd3, 0x9d };
        CK_BYTE pbeWant2[] = { 0x73, 0xb9, 0x3b, 0xb0, 0xf7, 0x97, 0xb5, 0x64,
                              0xf7, 0xd9, 0x02, 0x16, 0xb3, 0x7f, 0x0e, 0xe9 };
        CK_BYTE pbeGot[24];
        CK_KEY_TYPE d3kt = CKK_DES3, d2kt = CKK_DES2;
        CK_ULONG len24 = 24, len16 = 16;
        CK_ATTRIBUTE t3[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &d3kt, sizeof(d3kt) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_ATTRIBUTE t2[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &d2kt, sizeof(d2kt) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_ATTRIBUTE t3len[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &d3kt, sizeof(d3kt) },
          { CKA_VALUE_LEN, &len16, sizeof(len16) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_ATTRIBUTE t2len[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &d2kt, sizeof(d2kt) },
          { CKA_VALUE_LEN, &len24, sizeof(len24) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_ATTRIBUTE pbeGet[1];
        CK_OBJECT_HANDLE k3 = 0, k2 = 0, bad = 0;
        gpbe.mechanism = CKM_PBE_SHA1_DES3_EDE_CBC;
        gpbe.pParameter = &pp;
        gpbe.ulParameterLen = sizeof(pp);
        pp.pInitVector = pbeIv;
        pp.pPassword = pbePw;
        pp.ulPasswordLen = sizeof(pbePw);
        pp.pSalt = pbeSalt;
        pp.ulSaltLen = sizeof(pbeSalt);
        pp.ulIteration = 1024;
        memset(pbeIv, 0, sizeof(pbeIv));
        rv = f->C_GenerateKey(wsess, &gpbe, t3, 4, &k3);
        CHECKC(rv == CKR_OK && k3 != 0, "PBE-DES3 keygen ok");
        /* v0.2.0: the shim writes the embedded OUT IV back
         * (a48b60b dropped it, buffer untouched); proxied IV is
         * KAT-exact like direct (R5 DBG evidence: bytes equal). */
        CHECKC(memcmp(pbeIv, pbeWantIv, 8) == 0, "PBE-DES3 IV matches KAT");
        pbeGet[0].type = CKA_VALUE;
        pbeGet[0].pValue = pbeGot;
        pbeGet[0].ulValueLen = sizeof(pbeGot);
        rv = f->C_GetAttributeValue(wsess, k3, pbeGet, 1);
        CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 24 &&
               memcmp(pbeGot, pbeWant3, 24) == 0, "PBE-DES3 key matches KAT");
        gpbe.mechanism = CKM_PBE_SHA1_DES2_EDE_CBC;
        memset(pbeIv, 0, sizeof(pbeIv));
        rv = f->C_GenerateKey(wsess, &gpbe, t2, 4, &k2);
        CHECKC(rv == CKR_OK && k2 != 0 && k2 != k3, "PBE-DES2 keygen ok");
        /* v0.2.0: OUT IV written back like direct (see DES3). */
        CHECKC(memcmp(pbeIv, pbeWantIv, 8) == 0, "PBE-DES2 IV matches KAT");
        pbeGet[0].type = CKA_VALUE;
        pbeGet[0].pValue = pbeGot;
        pbeGet[0].ulValueLen = sizeof(pbeGot);
        rv = f->C_GetAttributeValue(wsess, k2, pbeGet, 1);
        CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 16 &&
               memcmp(pbeGot, pbeWant2, 16) == 0, "PBE-DES2 key matches KAT");
        gpbe.mechanism = CKM_PBE_SHA1_DES3_EDE_CBC;
        rv = f->C_GenerateKey(wsess, &gpbe, t3len, 5, &bad);
        CHECKC(rv == CKR_TEMPLATE_INCONSISTENT && bad == 0,
               "PBE-DES3 wrong length refused typed");
        gpbe.mechanism = CKM_PBE_SHA1_DES2_EDE_CBC;
        rv = f->C_GenerateKey(wsess, &gpbe, t2len, 5, &bad);
        CHECKC(rv == CKR_TEMPLATE_INCONSISTENT && bad == 0,
               "PBE-DES2 wrong length refused typed");
        gpbe.mechanism = CKM_PBE_SHA1_DES3_EDE_CBC;
        pp.ulIteration = 0;
        memset(pbeIv, 0xA5, sizeof(pbeIv));
        rv = f->C_GenerateKey(wsess, &gpbe, t3, 4, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && bad == 0,
               "PBE zero iters refused typed");
        {
          CK_BYTE sent[8] = { 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5 };
          CHECKC(memcmp(pbeIv, sent, 8) == 0, "PBE refusal writes no IV");
        }
        pp.ulIteration = 1024;
        pp.pInitVector = NULL_PTR;
        rv = f->C_GenerateKey(wsess, &gpbe, t3, 4, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && bad == 0,
               "PBE null IV refused typed");
        pp.pInitVector = pbeIv;
        /* 11q SHA1 rows: CAST128/RC2 take raw KDF bytes plus the
         * IV; RC4 rows take raw bytes with a NULL IV and publish
         * handle-only. A present IV on an RC4 row refuses typed. */
        {
          CK_BYTE pbeWantRaw16[] = { 0x72, 0xb9, 0x3b, 0xb1, 0xf7, 0x96, 0xb4, 0x64,
                                     0xf6, 0xd8, 0x03, 0x17, 0xb2, 0x7e, 0x0f, 0xe8 };
          CK_BYTE pbeWantRaw5[] = { 0x72, 0xb9, 0x3b, 0xb1, 0xf7 };
          CK_KEY_TYPE c5kt = CKK_CAST128, r4kt = CKK_RC4, r2kt = CKK_RC2;
          CK_ULONG len5 = 5;
          CK_ATTRIBUTE t5[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &c5kt, sizeof(c5kt) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_ATTRIBUTE t6[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &r4kt, sizeof(r4kt) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_ATTRIBUTE ta[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &r2kt, sizeof(r2kt) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_ATTRIBUTE tb[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &r2kt, sizeof(r2kt) },
            { CKA_VALUE_LEN, &len5, sizeof(len5) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_OBJECT_HANDLE k5 = 0, k6 = 0, k7 = 0, ka = 0, kb = 0;
          gpbe.mechanism = CKM_PBE_SHA1_CAST128_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, t5, 4, &k5);
          CHECKC(rv == CKR_OK && k5 != 0, "PBE-CAST128 keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, pbeWantIv, 8) == 0, "PBE-CAST128 IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, k5, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 16 &&
                 memcmp(pbeGot, pbeWantRaw16, 16) == 0, "PBE-CAST128 key matches KAT");
          gpbe.mechanism = CKM_PBE_SHA1_RC4_128;
          pp.pInitVector = NULL_PTR;
          rv = f->C_GenerateKey(wsess, &gpbe, t6, 4, &k6);
          CHECKC(rv == CKR_OK && k6 != 0, "PBE-RC4-128 null-IV keygen ok");
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, k6, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 16 &&
                 memcmp(pbeGot, pbeWantRaw16, 16) == 0, "PBE-RC4-128 key matches KAT");
          gpbe.mechanism = CKM_PBE_SHA1_RC4_40;
          rv = f->C_GenerateKey(wsess, &gpbe, t6, 4, &k7);
          CHECKC(rv == CKR_OK && k7 != 0, "PBE-RC4-40 null-IV keygen ok");
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, k7, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 5 &&
                 memcmp(pbeGot, pbeWantRaw5, 5) == 0, "PBE-RC4-40 key matches KAT");
          /* RC4 needs no IV, so the pointer is ignored. */
          pp.pInitVector = pbeIv;
          memset(pbeIv, 0x5A, sizeof(pbeIv));
          {
            CK_OBJECT_HANDLE k8 = 0;
            rv = f->C_GenerateKey(wsess, &gpbe, t6, 4, &k8);
            CHECKC(rv == CKR_OK && k8 != 0, "PBE-RC4 with an IV pointer ok");
            CHECKC(pbeIv[0] == 0x5A && pbeIv[7] == 0x5A,
                   "PBE-RC4 writes no IV");
          }
          gpbe.mechanism = CKM_PBE_SHA1_RC2_128_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, ta, 4, &ka);
          CHECKC(rv == CKR_OK && ka != 0, "PBE-RC2-128 keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, pbeWantIv, 8) == 0, "PBE-RC2-128 IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, ka, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 16 &&
                 memcmp(pbeGot, pbeWantRaw16, 16) == 0, "PBE-RC2-128 key matches KAT");
          gpbe.mechanism = CKM_PBE_SHA1_RC2_40_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, tb, 5, &kb);
          CHECKC(rv == CKR_OK && kb != 0, "PBE-RC2-40 keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, pbeWantIv, 8) == 0, "PBE-RC2-40 IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, kb, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 5 &&
                 memcmp(pbeGot, pbeWantRaw5, 5) == 0, "PBE-RC2-40 key matches KAT");
          f->C_DestroyObject(wsess, k5);
          f->C_DestroyObject(wsess, k6);
          f->C_DestroyObject(wsess, k7);
          f->C_DestroyObject(wsess, ka);
          f->C_DestroyObject(wsess, kb);
        }
        /* 11q MD5 rows: the D-chain over MD5 (D1 is the provider
         * PBKDF1 root); DES takes parity-adjusted bytes, the CAST
         * rows raw bytes, each with its 8-byte IV. */
        {
          CK_BYTE md5DesKey[] = { 0xfe, 0xd5, 0x4f, 0x04, 0xef, 0xa4, 0x4a, 0x7a };
          CK_BYTE md5DesIv[] = { 0xf3, 0xa2, 0xad, 0xee, 0x8f, 0xa9, 0x8e, 0x67 };
          CK_BYTE md5CastKey[] = { 0xff, 0xd5, 0x4e, 0x05, 0xee };
          CK_BYTE md5CastIv[] = { 0xa4, 0x4b, 0x7b, 0xf3, 0xa2, 0xad, 0xee, 0x8f };
          CK_BYTE md5Cast3Key[] = { 0xff, 0xd5, 0x4e, 0x05, 0xee, 0xa4, 0x4b, 0x7b };
          CK_BYTE md5Cast3Iv[] = { 0xf3, 0xa2, 0xad, 0xee, 0x8f, 0xa9, 0x8e, 0x67 };
          CK_BYTE md5C128Key[] = { 0xff, 0xd5, 0x4e, 0x05, 0xee, 0xa4, 0x4b, 0x7b,
                                   0xf3, 0xa2, 0xad, 0xee, 0x8f, 0xa9, 0x8e, 0x67 };
          CK_BYTE md5C128Iv[] = { 0x69, 0xfb, 0xa8, 0xad, 0x29, 0x4f, 0xa2, 0x20 };
          CK_KEY_TYPE dkt = CKK_DES, ckt = CKK_CAST, c3kt = CKK_CAST3, c8kt = CKK_CAST128;
          CK_ULONG len5b = 5, len8 = 8, len16 = 16;
          CK_ATTRIBUTE td[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &dkt, sizeof(dkt) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_ATTRIBUTE tc[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &ckt, sizeof(ckt) },
            { CKA_VALUE_LEN, &len5b, sizeof(len5b) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_ATTRIBUTE t3[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &c3kt, sizeof(c3kt) },
            { CKA_VALUE_LEN, &len8, sizeof(len8) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_ATTRIBUTE t8[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &c8kt, sizeof(c8kt) },
            { CKA_VALUE_LEN, &len16, sizeof(len16) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_OBJECT_HANDLE kd = 0, kc = 0, k3c = 0, k8 = 0;
          gpbe.mechanism = CKM_PBE_MD5_DES_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, td, 4, &kd);
          CHECKC(rv == CKR_OK && kd != 0, "PBE-MD5-DES keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, md5DesIv, 8) == 0, "PBE-MD5-DES IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, kd, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 8 &&
                 memcmp(pbeGot, md5DesKey, 8) == 0, "PBE-MD5-DES key matches KAT");
          gpbe.mechanism = CKM_PBE_MD5_CAST_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, tc, 5, &kc);
          CHECKC(rv == CKR_OK && kc != 0, "PBE-MD5-CAST keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, md5CastIv, 8) == 0, "PBE-MD5-CAST IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, kc, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 5 &&
                 memcmp(pbeGot, md5CastKey, 5) == 0, "PBE-MD5-CAST key matches KAT");
          gpbe.mechanism = CKM_PBE_MD5_CAST3_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, t3, 5, &k3c);
          CHECKC(rv == CKR_OK && k3c != 0, "PBE-MD5-CAST3 keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, md5Cast3Iv, 8) == 0, "PBE-MD5-CAST3 IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, k3c, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 8 &&
                 memcmp(pbeGot, md5Cast3Key, 8) == 0, "PBE-MD5-CAST3 key matches KAT");
          gpbe.mechanism = CKM_PBE_MD5_CAST128_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, t8, 5, &k8);
          CHECKC(rv == CKR_OK && k8 != 0, "PBE-MD5-CAST128 keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, md5C128Iv, 8) == 0, "PBE-MD5-CAST128 IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, k8, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 16 &&
                 memcmp(pbeGot, md5C128Key, 16) == 0, "PBE-MD5-CAST128 key matches KAT");
          f->C_DestroyObject(wsess, kd);
          f->C_DestroyObject(wsess, kc);
          f->C_DestroyObject(wsess, k3c);
          f->C_DestroyObject(wsess, k8);
        }
        f->C_DestroyObject(wsess, k3);
        f->C_DestroyObject(wsess, k2);
      }
      /* (PBKD2 block ends: the ECDH legs below reuse ktmpl.) */
      decdh.mechanism = CKM_ECDH1_DERIVE;
      decdh.pParameter = NULL_PTR;
      decdh.ulParameterLen = 0;
      {
        CK_OBJECT_HANDLE bad = 0;
        /* ECDH is wired now: the AES wrap key refuses typed
         * (key-type check runs before parameter shape). */
        rv = f->C_DeriveKey(wsess, &decdh, sealedKey, ktmpl, 5, &bad);
        CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
               "ECDH with AES base refused typed");
        CHECKC(bad == 0, "refused ECDH derive writes no handle");
      }
    }
    rv = f->C_CloseSession(wsess);
    CHECKC(rv == CKR_OK, "wrap session closes");
  }
  /* ---- objects are real: create/get/copy/find/destroy ---- */
  {
    CK_OBJECT_CLASS klass = CKO_DATA;
    CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
    CK_OBJECT_HANDLE dataObj = 0, copyObj = 0, privObj = 0;
    CK_ATTRIBUTE tmpl[] = {
      { CKA_CLASS, &klass, sizeof(klass) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_PRIVATE, &no, sizeof(no) },
      { CKA_LABEL, "s2-data", 7 },
      { CKA_VALUE, "payload-1", 9 },
    };
    rv = f->C_CreateObject(sess, tmpl, 5, &dataObj);
    CHECKC(rv == CKR_OK && dataObj != 0, "CreateObject data ok");
    {
      CK_BYTE buf[64];
      CK_ATTRIBUTE g[] = {
        { CKA_LABEL, NULL_PTR, 0 },
        { CKA_VALUE, buf, sizeof(buf) },
      };
      rv = f->C_GetAttributeValue(sess, dataObj, g, 2);
      CHECKC(rv == CKR_OK && g[0].ulValueLen == 7 &&
                 g[1].ulValueLen == 9 && memcmp(buf, "payload-1", 9) == 0,
             "GetAttributeValue reads label+value");
      g[1].pValue = buf;
      g[1].ulValueLen = 4;
      rv = f->C_GetAttributeValue(sess, dataObj, &g[1], 1);
      CHECKC(rv == CKR_BUFFER_TOO_SMALL &&
                 g[1].ulValueLen == CK_UNAVAILABLE_INFORMATION,
             "short value buffer reports the unavailable sentinel");
    }
    {
      CK_ULONG bits = 0;
      CK_ATTRIBUTE g[] = { { CKA_MODULUS_BITS, &bits, sizeof(bits) } };
      rv = f->C_GetAttributeValue(sess, dataObj, g, 1);
      CHECKC(rv == CKR_ATTRIBUTE_TYPE_INVALID &&
                 g[0].ulValueLen == CK_UNAVAILABLE_INFORMATION,
             "missing attr type invalid, len -1");
    }
    {
      CK_BYTE buf[64];
      CK_ATTRIBUTE g[] = { { 0xFFFFFFFEUL, buf, sizeof(buf) } };
      rv = f->C_GetAttributeValue(sess, dataObj, g, 1);
      /* v0.2.0: the shim forwards unknown attr ids instead of
       * refusing them itself (a48b60b: ARGS_BAD, length kept);
       * proxied now reports ATTR_TYPE_INVALID + len -1 exactly
       * like direct (R5 rv evidence). */
      CHECKC(rv == CKR_ATTRIBUTE_TYPE_INVALID &&
                 g[0].ulValueLen == CK_UNAVAILABLE_INFORMATION,
             "unknown attr id invalid, len -1");
    }
    {
      CK_ATTRIBUTE ctmpl[] = { { CKA_LABEL, "s2-copy", 7 } };
      rv = f->C_CopyObject(sess, dataObj, ctmpl, 1, &copyObj);
      CHECKC(rv == CKR_OK && copyObj != 0 && copyObj != dataObj,
             "CopyObject ok, distinct handle");
    }
    {
      CK_BYTE buf[64];
      CK_ATTRIBUTE g[] = { { CKA_LABEL, buf, sizeof(buf) } };
      rv = f->C_GetAttributeValue(sess, copyObj, g, 1);
      CHECKC(rv == CKR_OK && g[0].ulValueLen == 7 &&
                 memcmp(buf, "s2-copy", 7) == 0,
             "copy carries the new label");
    }
    {
      CK_ATTRIBUTE ptmpl[] = {
        { CKA_CLASS, &klass, sizeof(klass) },
        { CKA_TOKEN, &no, sizeof(no) },
        { CKA_PRIVATE, &yes, sizeof(yes) },
        { CKA_LABEL, "s2-priv", 7 },
      };
      CK_BYTE buf[64];
      CK_ATTRIBUTE g[] = { { CKA_LABEL, buf, sizeof(buf) } };
      rv = f->C_CreateObject(sess, ptmpl, 4, &privObj);
      CHECKC(rv == CKR_USER_NOT_LOGGED_IN,
             "private create refused while logged out");
      rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
      CHECKC(rv == CKR_OK, "login mints private");
      rv = f->C_CreateObject(sess, ptmpl, 4, &privObj);
      CHECKC(rv == CKR_OK && privObj != 0, "private object created");
      rv = f->C_Logout(sess);
      CHECKC(rv == CKR_OK, "logout after private create");
      rv = f->C_GetAttributeValue(sess, privObj, g, 1);
      CHECKC(rv == CKR_OBJECT_HANDLE_INVALID,
             "private object unaddressable while logged out");
    }
    {
      CK_OBJECT_HANDLE found[8];
      CK_ULONG nfound = 0;
      CK_ATTRIBUTE match[] = { { CKA_LABEL, "s2-data", 7 } };
      rv = f->C_FindObjectsInit(sess, match, 1);
      CHECKC(rv == CKR_OK, "FindObjectsInit label ok");
      rv = f->C_FindObjectsInit(sess, match, 1);
      CHECKC(rv == CKR_OPERATION_ACTIVE, "double find-init active");
      nfound = 8;
      rv = f->C_FindObjects(sess, found, 8, &nfound);
      CHECKC(rv == CKR_OK && nfound == 1 && found[0] == dataObj,
             "find by label yields the object");
      nfound = 8;
      rv = f->C_FindObjects(sess, found, 8, &nfound);
      CHECKC(rv == CKR_OK && nfound == 0, "find cursor exhausts");
      rv = f->C_FindObjectsFinal(sess);
      CHECKC(rv == CKR_OK, "FindObjectsFinal ok");
      rv = f->C_FindObjectsFinal(sess);
      CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
             "double find-final uninitialized");
      nfound = 8;
      rv = f->C_FindObjects(sess, found, 8, &nfound);
      CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
             "find without init uninitialized");
    }
    {
      CK_OBJECT_HANDLE found[8];
      CK_ULONG nfound = 2;
      int sawData = 0, sawCopy = 0;
      CK_ULONG i = 0;
      rv = f->C_FindObjectsInit(sess, NULL_PTR, 0);
      CHECKC(rv == CKR_OK, "match-all find-init ok");
      rv = f->C_FindObjects(sess, found, 2, &nfound);
      CHECKC(rv == CKR_OK && nfound == 2, "match-all page one has two");
      for (i = 0; i < nfound; i++) {
        if (found[i] == dataObj) {
          sawData = 1;
        }
        if (found[i] == copyObj) {
          sawCopy = 1;
        }
      }
      nfound = 8;
      rv = f->C_FindObjects(sess, found, 8, &nfound);
      CHECKC(rv == CKR_OK && nfound == 4,
             "match-all page two has the profile objects");
      CHECKC(sawData && sawCopy, "match-all sees data+copy, not private");
      rv = f->C_FindObjectsFinal(sess);
      CHECKC(rv == CKR_OK, "match-all final ok");
    }
    {
      CK_OBJECT_HANDLE bad = 0;
      CK_ATTRIBUTE btmpl[] = {
        { CKA_CLASS, &klass, sizeof(klass) },
        { 0xFFFFFFFEUL, "x", 1 },
      };
      rv = f->C_CreateObject(sess, btmpl, 2, &bad);
      CHECKC(rv == CKR_ATTRIBUTE_TYPE_INVALID,
             "unknown template attr rejected");
    }
    {
      CK_OBJECT_HANDLE bad = 0;
      CK_ULONG wide = 1;
      CK_ATTRIBUTE btmpl[] = {
        { CKA_CLASS, &klass, sizeof(klass) },
        { CKA_TOKEN, &wide, sizeof(wide) },
      };
      rv = f->C_CreateObject(sess, btmpl, 2, &bad);
      CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID, "misshapen value rejected");
    }
    {
      CK_SESSION_HANDLE rosess = 0;
      CK_OBJECT_HANDLE bad = 0;
      rv = f->C_OpenSession(0, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR,
                            &rosess);
      if (rv == CKR_SLOT_ID_INVALID) {
        CK_SLOT_ID psl[8];
        CK_ULONG pn = 8;
        if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
          rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION, NULL_PTR,
                                NULL_PTR, &rosess);
        }
      }
      CHECKC(rv == CKR_OK && rosess != 0, "RO session for owner-dimension check");
      rv = f->C_CreateObject(rosess, tmpl, 5, &bad);
      CHECKC(rv == CKR_OK && bad != 0, "RO session-object create admitted");
      {
        CK_BBOOL yes = CK_TRUE;
        CK_ATTRIBUTE ttmpl[] = {
          { CKA_CLASS, &klass, sizeof(klass) },
          { CKA_TOKEN, &yes, sizeof(yes) },
          { CKA_PRIVATE, &no, sizeof(no) },
          { CKA_LABEL, "ro-tok", 6 },
          { CKA_VALUE, "payload-1", 9 },
        };
        CK_OBJECT_HANDLE tbad = 0;
        rv = f->C_CreateObject(rosess, ttmpl, 5, &tbad);
        CHECKC(rv == CKR_SESSION_READ_ONLY, "RO token-object create refused");
      }
      rv = f->C_CloseSession(rosess);
      CHECKC(rv == CKR_OK, "RO session closed");
    }
    /* ---- key import: RSA/EC component templates create keys ---- */
    {
      /* OpenSSL 4.0.2 vectors (shared with KeyImportSpec). */
      static const char hn[] =
      "bf249542389ea0de381c11c04c7777e6c56106165ec581cc378e6f9022cd2b4f"
      "efd66e575e7043004afef1e4916177cea097cef02d4f09de587d869840cd75ec"
      "a6adb70c19824f9a8a573c9ac337876cd2c490e6c5d69a686386009d54d13f1b"
      "1be0a71055f23717d81bdc060c29d0ec7a6d8280a677ab92d65c9b64981300e4"
      "a4eb60e4180189362c964ba3d55ca2db2d2998331ea0e87ab44d577fe8533717"
      "9f02cf8d71404b4f8bd99e4e3e636c45ceea91e7660165f35451ee15fd44b42a"
      "5eee7552aaccc25737be7f3d43542a43cc46b39fb127608c5a055327d339855e"
      "838995295160067a417cc8c3095ee012bf078da33c71becae36b9805c174f357";
      static const char he[] =
      "010001";
      static const char hd[] =
      "02147aaaa8fabcedbe219165e22478ac626079befb92b2fa0f1960886a8088b9"
      "f5765966b4fde16a1ae6d1a8b6eb9f1b4e0468e43f31f97daf167fef9f363d29"
      "7144e4558adf855092b47bfc83d1a7b51cf40ba449e9d9c34cb5f4181788b162"
      "f0f78db4854d934b91f6a25079ddbdf5722847ea70cff8e62a540152e3bec287"
      "3598079bf1965083cca686d500ab2867c43db553dd2894a3014fa30814f58966"
      "b7f91e71b9c6928f41d22587daa3a939b409b9aeac3765404b0b3a890000c2e3"
      "480d90950529f73df1340f69cc8be3c69def997524a3883cc618f51a81130842"
      "f094b95699d093acb3e8c59a9a65b968101f6220638265e398f8f65ba6363ca5";
      static const char hp[] =
      "f38edb79d7c425b930bee769f17aa3cc565f6e0a72b7fd0c734a0257960213f5"
      "c5c5d16887e80d0d8c9136daa855e26e38319f7cd5f454b875e9eff1c9a6dc88"
      "753a65d825d079d1fd9b8d1843e250793279877e1db7bd932b09473a1973ce71"
      "0f5179baf192a17052a66c5247205bdad49fb48938b6590d5f2154820337498b";
      static const char hq[] =
      "c8e8439d64764eaff4f6bf45bc56df3280d3c5aeedae00f0099f3d169db75f3a"
      "0105900eef944f120f0d49d63d623e07b6feafa043914bf8e4ae243a9f82b853"
      "dc1e347b262a250423d1f53f097cdce6677813a277f8eca15b5a61acb08bbdc2"
      "042a0457492f09488ab22936aa8e098798484a230f3c4d27294589d4c8a1bee5";
      static const char hdp[] =
      "17e28b9d804e6910a73a21819f3fd2ae684e05819acc76517140f1c7db1b2b0f"
      "f02c3d240e27f097c2903f1be4643fc765556079a295ca7528831f97cb99c488"
      "d14e3fcc99b0bf319bb85476ebb95700fbb5355765dcae07afb1c23d6d5f9100"
      "3f6b530fc53f06fbf7ef0032756d33f4dae32a96466c83812f321a9281743b8f";
      static const char hdq[] =
      "80b900096a02bb2bd5e1fa6f2ddae32ab28bfd0eb54e555f766ac673251e062f"
      "5dd43896b93de6e3852d586fa1e8be21a747cb32fdd7ac3b8e195d310a5e70c7"
      "9a32e8213734ad7ed78c807ba112955e325127136396e3d606780438e6ecc1e9"
      "fb4d0876fc76dc95d3f78e9c6dee8f80873b59f4d8a02436c124c2c8c8bb8959";
      static const char hqi[] =
      "3cefd2574cbb2056d55f71c3fe82090a9797c6c038d1ef045e0373081801f4e4"
      "68f7822b9580bcd21aac3c601a330ca745978cd01761cbccf29201086defab1f"
      "08ec5024b60b79ed839dbf43c9c35a07da5cf8163fc4c57a1e06b20378077dab"
      "fb54e39d56bf2a4d478187829ec00236001f1503a903482246a21aac1c04ae4f";
      static const char hscalar[] =
      "5bc5fc2e1cb344d11de202ea057cbfd5da5f9a9a54a83fda363e5742b044366c";
      static const char hpoint[] =
      "044104a113ffac941b89a293f5bb308496c60f74732c92b5724a97191ba3f76d"
      "afa9b00ba279852742b80f7e8bc51f7fd41b368d1c611c391a4abd0559ddf16b"
      "63ee01";      CK_OBJECT_CLASS prvcls = CKO_PRIVATE_KEY, pubcls = CKO_PUBLIC_KEY;
      CK_KEY_TYPE rsakt = CKK_RSA, eckt = CKK_EC;
      CK_BYTE n[256], e[8], d[256];
      CK_BYTE p[128], q[128], dp[128], dq[128], qi[128];
      CK_BYTE scalar[32], point[67];
      CK_BYTE rparams[] = {
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
      };
      CK_OBJECT_HANDLE rsaPriv = 0, rsaPub = 0, ecPriv = 0, ecPub = 0;
      CHECKC(hex_to_bytes(hn, n, sizeof(n)) == sizeof(n), "fixture n parses");
      CHECKC(hex_to_bytes(he, e, sizeof(e)) == 3, "fixture e parses");
      CHECKC(hex_to_bytes(hd, d, sizeof(d)) == sizeof(d), "fixture d parses");
      CHECKC(hex_to_bytes(hp, p, sizeof(p)) == sizeof(p), "fixture p parses");
      CHECKC(hex_to_bytes(hq, q, sizeof(q)) == sizeof(q), "fixture q parses");
      CHECKC(hex_to_bytes(hdp, dp, sizeof(dp)) == sizeof(dp), "fixture dp parses");
      CHECKC(hex_to_bytes(hdq, dq, sizeof(dq)) == sizeof(dq), "fixture dq parses");
      CHECKC(hex_to_bytes(hqi, qi, sizeof(qi)) == sizeof(qi), "fixture qi parses");
      CHECKC(hex_to_bytes(hscalar, scalar, sizeof(scalar)) == sizeof(scalar),
             "fixture scalar parses");
      CHECKC(hex_to_bytes(hpoint, point, sizeof(point)) == sizeof(point),
             "fixture point parses");
      {
        CK_ATTRIBUTE rtmpl[] = {
          { CKA_CLASS, &prvcls, sizeof(prvcls) },
          { CKA_KEY_TYPE, &rsakt, sizeof(rsakt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_SENSITIVE, &no, sizeof(no) },
          { CKA_EXTRACTABLE, &yes, sizeof(yes) },
          { CKA_MODULUS, n, sizeof(n) },
          { CKA_PUBLIC_EXPONENT, e, 3 },
          { CKA_PRIVATE_EXPONENT, d, sizeof(d) },
          { CKA_PRIME_1, p, sizeof(p) },
          { CKA_PRIME_2, q, sizeof(q) },
          { CKA_EXPONENT_1, dp, sizeof(dp) },
          { CKA_EXPONENT_2, dq, sizeof(dq) },
          { CKA_COEFFICIENT, qi, sizeof(qi) },
        };
        CK_ATTRIBUTE g[] = { { CKA_MODULUS, NULL_PTR, 0 } };
        CK_BYTE got[256];
        rv = f->C_CreateObject(sess, rtmpl, 13, &rsaPriv);
        CHECKC(rv == CKR_OK && rsaPriv != 0, "RSA private import ok");
        g[0].pValue = got;
        g[0].ulValueLen = sizeof(got);
        rv = f->C_GetAttributeValue(sess, rsaPriv, g, 1);
        CHECKC(rv == CKR_OK && g[0].ulValueLen == sizeof(n) &&
                   memcmp(got, n, sizeof(n)) == 0,
               "RSA modulus reads back");
      }
      {
        CK_ATTRIBUTE rtmpl[] = {
          { CKA_CLASS, &pubcls, sizeof(pubcls) },
          { CKA_KEY_TYPE, &rsakt, sizeof(rsakt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_MODULUS, n, sizeof(n) },
          { CKA_PUBLIC_EXPONENT, e, 3 },
        };
        rv = f->C_CreateObject(sess, rtmpl, 5, &rsaPub);
        CHECKC(rv == CKR_OK && rsaPub != 0, "RSA public import ok");
      }
      /* Native struct params: real CK_RSA_PKCS_PSS_PARAMS and
       * CK_RSA_PKCS_OAEP_PARAMS through the Init planners. */
      {
        CK_ATTRIBUTE pssPrivT[] = {
          { CKA_CLASS, &prvcls, sizeof(prvcls) },
          { CKA_KEY_TYPE, &rsakt, sizeof(rsakt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_SENSITIVE, &no, sizeof(no) },
          { CKA_EXTRACTABLE, &yes, sizeof(yes) },
          { CKA_SIGN, &yes, sizeof(yes) },
          { CKA_DECRYPT, &yes, sizeof(yes) },
          { CKA_DERIVE, &yes, sizeof(yes) },
          { CKA_MODULUS, n, sizeof(n) },
          { CKA_PUBLIC_EXPONENT, e, 3 },
          { CKA_PRIVATE_EXPONENT, d, sizeof(d) },
          { CKA_PRIME_1, p, sizeof(p) },
          { CKA_PRIME_2, q, sizeof(q) },
          { CKA_EXPONENT_1, dp, sizeof(dp) },
          { CKA_EXPONENT_2, dq, sizeof(dq) },
          { CKA_COEFFICIENT, qi, sizeof(qi) },
        };
        CK_ATTRIBUTE pssPubT[] = {
          { CKA_CLASS, &pubcls, sizeof(pubcls) },
          { CKA_KEY_TYPE, &rsakt, sizeof(rsakt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_VERIFY, &yes, sizeof(yes) },
          { CKA_ENCRYPT, &yes, sizeof(yes) },
          { CKA_MODULUS, n, sizeof(n) },
          { CKA_PUBLIC_EXPONENT, e, 3 },
        };
        CK_OBJECT_HANDLE pssPriv = 0, pssPub = 0;
        CK_RSA_PKCS_PSS_PARAMS pss;
        CK_RSA_PKCS_OAEP_PARAMS oaep;
        CK_MECHANISM sm, em;
        CK_BYTE psig[256], ctext[256], back[256];
        CK_ULONG psigLen, ctextLen, backLen;
        CK_BYTE labelL[] = { 'L' }, labelX[] = { 'X' };
        CK_BYTE msg[] = { 'a', 'b', 'c' };
        /* Deliberately not block-aligned (27 bytes): OAEP inputs
         * are length-bounded, never block-framed. */
        CK_BYTE plain[27] = { 'O','A','E','P',' ','p','a','r','a','m',
                              'e','t','e','r','-','f','i','d','e','l',
                              'i','t','y',' ','p','r','o' };
        CK_BYTE big[200] = { 0 };
        rv = f->C_CreateObject(sess, pssPrivT, 16, &pssPriv);
        CHECKC(rv == CKR_OK && pssPriv != 0, "PSS RSA private imports");
        rv = f->C_CreateObject(sess, pssPubT, 7, &pssPub);
        CHECKC(rv == CKR_OK && pssPub != 0, "PSS RSA public imports");
        pss.hashAlg = CKM_SHA256;
        pss.mgf = CKG_MGF1_SHA256;
        pss.sLen = 32;
        sm.mechanism = CKM_SHA256_RSA_PKCS_PSS;
        sm.pParameter = &pss;
        sm.ulParameterLen = sizeof(pss);
        rv = f->C_SignInit(sess, &sm, pssPriv);
        CHECKC(rv == CKR_OK, "PSS native-struct SignInit ok");
        psigLen = sizeof(psig);
        rv = f->C_Sign(sess, msg, sizeof(msg), psig, &psigLen);
        CHECKC(rv == CKR_OK && psigLen == 256, "PSS sign yields 256 bytes");
        rv = f->C_VerifyInit(sess, &sm, pssPub);
        CHECKC(rv == CKR_OK, "PSS native-struct VerifyInit ok");
        rv = f->C_Verify(sess, msg, sizeof(msg), psig, psigLen);
        CHECKC(rv == CKR_OK, "PSS verify of its own signature ok");
        pssRawChecks(f, sess, pssPriv, pssPub);
        ctrLimitChecks(f, sess);
        refusalCodeChecks(f, sess, pssPriv);
        oaep.hashAlg = CKM_SHA256;
        oaep.mgf = CKG_MGF1_SHA256;
        oaep.source = CKZ_DATA_SPECIFIED;
        oaep.pSourceData = NULL_PTR;
        oaep.ulSourceDataLen = 0;
        em.mechanism = CKM_RSA_PKCS_OAEP;
        em.pParameter = &oaep;
        em.ulParameterLen = sizeof(oaep);
        rv = f->C_EncryptInit(sess, &em, pssPub);
        CHECKC(rv == CKR_OK, "OAEP native-struct EncryptInit ok");
        ctextLen = sizeof(ctext);
        rv = f->C_Encrypt(sess, plain, sizeof(plain), ctext, &ctextLen);
        CHECKC(rv == CKR_OK && ctextLen == 256, "OAEP encrypt yields 256 bytes");
        rv = f->C_DecryptInit(sess, &em, pssPriv);
        CHECKC(rv == CKR_OK, "OAEP native-struct DecryptInit ok");
        backLen = sizeof(back);
        rv = f->C_Decrypt(sess, ctext, ctextLen, back, &backLen);
        CHECKC(rv == CKR_OK && backLen == sizeof(plain) &&
                   memcmp(back, plain, sizeof(plain)) == 0,
               "OAEP decrypt round-trips");
        /* Labeled OAEP: the same label round-trips, a wrong label
         * refuses (this leg proves the label pointer is chased). */
        oaep.pSourceData = labelL;
        oaep.ulSourceDataLen = sizeof(labelL);
        rv = f->C_EncryptInit(sess, &em, pssPub);
        CHECKC(rv == CKR_OK, "labeled OAEP EncryptInit ok");
        ctextLen = sizeof(ctext);
        rv = f->C_Encrypt(sess, plain, sizeof(plain), ctext, &ctextLen);
        CHECKC(rv == CKR_OK, "labeled OAEP encrypt ok");
        rv = f->C_DecryptInit(sess, &em, pssPriv);
        CHECKC(rv == CKR_OK, "labeled OAEP DecryptInit ok");
        backLen = sizeof(back);
        rv = f->C_Decrypt(sess, ctext, ctextLen, back, &backLen);
        CHECKC(rv == CKR_OK && backLen == sizeof(plain) &&
                   memcmp(back, plain, sizeof(plain)) == 0,
               "labeled OAEP decrypt round-trips");
        oaep.pSourceData = labelX;
        oaep.ulSourceDataLen = sizeof(labelX);
        rv = f->C_DecryptInit(sess, &em, pssPriv);
        CHECKC(rv == CKR_OK, "wrong-label OAEP DecryptInit ok");
        backLen = sizeof(back);
        rv = f->C_Decrypt(sess, ctext, ctextLen, back, &backLen);
        CHECKC(rv != CKR_OK, "wrong-label OAEP decrypt refuses");
        /* Over-long input refuses (backend k-2*hLen-2 bound:
         * 200 > 256-64-2). */
        oaep.pSourceData = NULL_PTR;
        oaep.ulSourceDataLen = 0;
        rv = f->C_EncryptInit(sess, &em, pssPub);
        CHECKC(rv == CKR_OK, "over-long OAEP EncryptInit ok");
        ctextLen = sizeof(ctext);
        rv = f->C_Encrypt(sess, big, sizeof(big), ctext, &ctextLen);
        CHECKC(rv != CKR_OK, "over-long OAEP encrypt refuses");
        /* ECDH + SHA-KDF derive through the opaque intake. */
        {
          CK_OBJECT_CLASS seccls = CKO_SECRET_KEY;
          CK_KEY_TYPE genkt = CKK_GENERIC_SECRET;
          CK_ULONG vlen = 32;
          CK_ATTRIBUTE ecBaseT[] = {
            { CKA_CLASS, &prvcls, sizeof(prvcls) },
            { CKA_KEY_TYPE, &eckt, sizeof(eckt) },
            { CKA_TOKEN, &no, sizeof(no) },
            { CKA_SENSITIVE, &no, sizeof(no) },
            { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            { CKA_DERIVE, &yes, sizeof(yes) },
            { CKA_EC_PARAMS, rparams, sizeof(rparams) },
            { CKA_VALUE, scalar, sizeof(scalar) },
          };
          CK_BYTE genval[32] = { 'b','a','s','e','-','m','a','t','e','r','i','a','l','!','!','!',
                                 '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f' };
          CK_ATTRIBUTE genBaseT[] = {
            { CKA_CLASS, &seccls, sizeof(seccls) },
            { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
            { CKA_TOKEN, &no, sizeof(no) },
            { CKA_DERIVE, &yes, sizeof(yes) },
            { CKA_VALUE, genval, sizeof(genval) },
          };
          CK_ATTRIBUTE dtmpl[] = {
            { CKA_CLASS, &seccls, sizeof(seccls) },
            { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
            { CKA_VALUE_LEN, &vlen, sizeof(vlen) },
            { CKA_TOKEN, &no, sizeof(no) },
            { CKA_SENSITIVE, &no, sizeof(no) },
            { CKA_EXTRACTABLE, &yes, sizeof(yes) },
          };
          CK_OBJECT_HANDLE ecBase = 0, genBase = 0;
          CK_OBJECT_HANDLE d1 = 0, d2 = 0, d3 = 0, d4 = 0, d5 = 0;
          CK_ECDH1_DERIVE_PARAMS ecdh;
          CK_MECHANISM dm, km, shm;
          CK_BYTE sec1[32], sec2[32], kd1[32], kd2[32], dgst[32];
          CK_ULONG secLen, secLen2, kdLen, kdLen2, dgstLen;
          CK_ATTRIBUTE gsec[] = { { CKA_VALUE, sec1, sizeof(sec1) } };
          CK_ATTRIBUTE gsec2[] = { { CKA_VALUE, sec2, sizeof(sec2) } };
          CK_ATTRIBUTE gkd[] = { { CKA_VALUE, kd1, sizeof(kd1) } };
          CK_ATTRIBUTE gkd2[] = { { CKA_VALUE, kd2, sizeof(kd2) } };
          CK_BYTE garbage[65] = { 0 };
          CK_MECHANISM badm;
          rv = f->C_CreateObject(sess, ecBaseT, 8, &ecBase);
          CHECKC(rv == CKR_OK && ecBase != 0, "ECDH base imports");
          /* The fixture point is DER-wrapped (04 41 || raw); the
           * peer travels as the raw 65-byte point. */
          ecdh.kdf = CKD_NULL;
          ecdh.ulSharedDataLen = 0;
          ecdh.pSharedData = NULL_PTR;
          ecdh.ulPublicDataLen = sizeof(point) - 2;
          ecdh.pPublicData = point + 2;
          dm.mechanism = CKM_ECDH1_DERIVE;
          dm.pParameter = &ecdh;
          dm.ulParameterLen = sizeof(ecdh);
          rv = f->C_DeriveKey(sess, &dm, ecBase, dtmpl, 6, &d1);
          CHECKC(rv == CKR_OK && d1 != 0, "ECDH derive ok");
          secLen = sizeof(sec1);
          gsec[0].ulValueLen = secLen;
          rv = f->C_GetAttributeValue(sess, d1, gsec, 1);
          CHECKC(rv == CKR_OK && gsec[0].ulValueLen == 32,
                 "ECDH secret reads 32 bytes");
          rv = f->C_DeriveKey(sess, &dm, ecBase, dtmpl, 6, &d2);
          CHECKC(rv == CKR_OK && d2 != 0, "ECDH derive replays");
          secLen2 = sizeof(sec2);
          gsec2[0].ulValueLen = secLen2;
          rv = f->C_GetAttributeValue(sess, d2, gsec2, 1);
          CHECKC(rv == CKR_OK && gsec2[0].ulValueLen == 32 &&
                     memcmp(sec1, sec2, 32) == 0,
                 "ECDH secret deterministic");
          /* Wrong-typed base refuses before params are examined. */
          badm.mechanism = CKM_ECDH1_DERIVE;
          badm.pParameter = garbage;
          badm.ulParameterLen = sizeof(garbage);
          rv = f->C_DeriveKey(sess, &badm, pssPriv, dtmpl, 6, &d3);
          if (!isProxy) {
            CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT && d3 == 0,
                   "ECDH with RSA base and garbage params refused typed");
          } else {
            /* Derive-path shape gate refuses the garbage params
             * before the key-type check runs: known divergence
             * (direct reports KEY_TYPE_INCONSISTENT). */
            CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && d3 == 0,
                   "proxied ECDH-RSA-garbage refused params-first");
          }
          rv = f->C_DeriveKey(sess, &dm, pssPriv, dtmpl, 6, &d3);
          CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT && d3 == 0,
                 "ECDH with RSA base and valid params refused typed");
          rv = f->C_DestroyObject(sess, d2);
          CHECKC(rv == CKR_OK, "second secret destroyed");
          km.mechanism = CKM_SHA3_256_KEY_DERIVE;
          km.pParameter = NULL_PTR;
          km.ulParameterLen = 0;
          rv = f->C_DeriveKey(sess, &km, d2, dtmpl, 6, &d4);
          CHECKC(rv == CKR_KEY_HANDLE_INVALID && d4 == 0,
                 "derive with destroyed base refused typed");
          rv = f->C_CreateObject(sess, genBaseT, 5, &genBase);
          CHECKC(rv == CKR_OK && genBase != 0, "KDF base imports");
          rv = f->C_DeriveKey(sess, &km, genBase, dtmpl, 6, &d3);
          CHECKC(rv == CKR_OK && d3 != 0, "SHA3-256 derive ok");
          kdLen = sizeof(kd1);
          gkd[0].ulValueLen = kdLen;
          rv = f->C_GetAttributeValue(sess, d3, gkd, 1);
          CHECKC(rv == CKR_OK && gkd[0].ulValueLen == 32,
                 "SHA3-256 derived value reads 32 bytes");
          rv = f->C_DeriveKey(sess, &km, genBase, dtmpl, 6, &d4);
          CHECKC(rv == CKR_OK && d4 != 0, "SHA3-256 derive replays");
          kdLen2 = sizeof(kd2);
          gkd2[0].ulValueLen = kdLen2;
          rv = f->C_GetAttributeValue(sess, d4, gkd2, 1);
          CHECKC(rv == CKR_OK && gkd2[0].ulValueLen == 32 &&
                     memcmp(kd1, kd2, 32) == 0,
                 "SHA3-256 derived value deterministic");
          rv = f->C_DeriveKey(sess, &km, ecBase, dtmpl, 6, &d5);
          CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT && d5 == 0,
                 "SHA3-256 derive with EC base refused typed");
          /* Token self-consistency: derived == Digest(base). */
          shm.mechanism = CKM_SHA3_256;
          shm.pParameter = NULL_PTR;
          shm.ulParameterLen = 0;
          rv = f->C_DigestInit(sess, &shm);
          CHECKC(rv == CKR_OK, "SHA3-256 DigestInit ok");
          dgstLen = sizeof(dgst);
          rv = f->C_Digest(sess, genval, sizeof(genval), dgst, &dgstLen);
          CHECKC(rv == CKR_OK && dgstLen == 32 && memcmp(dgst, kd1, 32) == 0,
                 "SHA3-256 derived equals token digest");
          /* 11g MD5-KD: digest-width derive through the opaque intake. */
          {
            CK_ULONG vlen16 = 16;
            CK_ATTRIBUTE mdtmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &vlen16, sizeof(vlen16) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_MECHANISM mdm;
            CK_OBJECT_HANDLE md1 = 0, md2 = 0;
            CK_BYTE mdv1[16], mdv2[16];
            CK_ATTRIBUTE gmd[] = { { CKA_VALUE, mdv1, sizeof(mdv1) } };
            CK_ATTRIBUTE gmd2[] = { { CKA_VALUE, mdv2, sizeof(mdv2) } };
            mdm.mechanism = CKM_MD5_KEY_DERIVATION;
            mdm.pParameter = NULL_PTR;
            mdm.ulParameterLen = 0;
            rv = f->C_DeriveKey(sess, &mdm, genBase, mdtmpl, 6, &md1);
            CHECKC(rv == CKR_OK && md1 != 0, "MD5 derive ok");
            rv = f->C_GetAttributeValue(sess, md1, gmd, 1);
            CHECKC(rv == CKR_OK && gmd[0].ulValueLen == 16,
                   "MD5 derived value reads 16 bytes");
            rv = f->C_DeriveKey(sess, &mdm, genBase, mdtmpl, 6, &md2);
            CHECKC(rv == CKR_OK && md2 != 0, "MD5 derive replays");
            rv = f->C_GetAttributeValue(sess, md2, gmd2, 1);
            CHECKC(rv == CKR_OK && memcmp(mdv1, mdv2, 16) == 0,
                   "MD5 derived value deterministic");
          }
          /* 11g SHAKE-KD: variable-length XOF derive; the length
           * rides the template, truncation is the prefix, and the
           * over-ceiling request refuses typed. */
          {
            CK_ULONG vlen64b = 64, vlenHuge = 65537;
            CK_ATTRIBUTE xtmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &vlen64b, sizeof(vlen64b) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_ATTRIBUTE xhuge[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &vlenHuge, sizeof(vlenHuge) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_MECHANISM xm;
            CK_OBJECT_HANDLE x1 = 0, x2 = 0, xbad = 0;
            CK_BYTE xv1[32], xv2[64];
            CK_ATTRIBUTE gx[] = { { CKA_VALUE, xv1, sizeof(xv1) } };
            CK_ATTRIBUTE gx2[] = { { CKA_VALUE, xv2, sizeof(xv2) } };
            xm.mechanism = CKM_SHAKE_128_KEY_DERIVATION;
            xm.pParameter = NULL_PTR;
            xm.ulParameterLen = 0;
            rv = f->C_DeriveKey(sess, &xm, genBase, dtmpl, 6, &x1);
            CHECKC(rv == CKR_OK && x1 != 0, "SHAKE-128 derive ok");
            rv = f->C_GetAttributeValue(sess, x1, gx, 1);
            CHECKC(rv == CKR_OK && gx[0].ulValueLen == 32,
                   "SHAKE-128 derived value reads 32 bytes");
            rv = f->C_DeriveKey(sess, &xm, genBase, xtmpl, 6, &x2);
            CHECKC(rv == CKR_OK && x2 != 0, "SHAKE-128 derive at 64 ok");
            rv = f->C_GetAttributeValue(sess, x2, gx2, 1);
            CHECKC(rv == CKR_OK && gx2[0].ulValueLen == 64 &&
                       memcmp(xv1, xv2, 32) == 0,
                   "SHAKE-128 truncation is the prefix");
            rv = f->C_DeriveKey(sess, &xm, genBase, xhuge, 6, &xbad);
            CHECKC(rv == CKR_KEY_SIZE_RANGE && xbad == 0,
                   "SHAKE-128 over-ceiling refused typed");
          }
          /* TLS-PRF: C-surface KAT (libcrypto-oracle bytes), replay,
           * and typed refusals. */
          {
            CK_BYTE ksec[48];
            CK_BYTE prf1[48], prf2[48];
            CK_ULONG prfLen, prfLen2, vlen48 = 48;
            CK_OBJECT_HANDLE prfBase = 0, pd1 = 0, pd2 = 0, pd3 = 0;
            CK_TLS_PRF_PARAMS prf;
            CK_MECHANISM pm, badpm;
            CK_BYTE label[] = "test label";
            CK_BYTE seed[] = "0123456789abcdef";
            CK_BYTE want[48] = {
              0x7b,0x98,0x6b,0x57,0xec,0xc5,0x57,0x5e,0x7a,0xc2,0x6a,0x43,
              0xf5,0x03,0xa3,0xb4,0xb2,0xd0,0x72,0x1c,0x16,0xa9,0x17,0x6f,
              0x2f,0x6d,0x6e,0xc4,0x26,0x29,0x49,0x04,0xa1,0x21,0x84,0x2a,
              0x6d,0x2c,0x1c,0x7a,0x1c,0xd0,0x0f,0xc0,0xf4,0x8e,0xd8,0xa8
            };
            CK_ATTRIBUTE prfBaseT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_VALUE, ksec, sizeof(ksec) },
            };
            CK_ATTRIBUTE ptmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &vlen48, sizeof(vlen48) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_ATTRIBUTE gprf[] = { { CKA_VALUE, prf1, sizeof(prf1) } };
            CK_ATTRIBUTE gprf2[] = { { CKA_VALUE, prf2, sizeof(prf2) } };
            int i;
            for (i = 0; i < 48; i++) ksec[i] = (CK_BYTE)i;
            rv = f->C_CreateObject(sess, prfBaseT, 5, &prfBase);
            CHECKC(rv == CKR_OK && prfBase != 0, "TLS-PRF base imports");
            prf.pSeed = seed;
            prf.ulSeedLen = sizeof(seed) - 1;
            prf.pLabel = label;
            prf.ulLabelLen = sizeof(label) - 1;
            prf.pOutput = NULL_PTR;
            prf.pulOutputLen = NULL_PTR;
            pm.mechanism = CKM_TLS_PRF;
            pm.pParameter = &prf;
            pm.ulParameterLen = sizeof(prf);
            rv = f->C_DeriveKey(sess, &pm, prfBase, ptmpl, 6, &pd1);
            CHECKC(rv == CKR_OK && pd1 != 0, "TLS-PRF derive ok");
            prfLen = sizeof(prf1);
            gprf[0].ulValueLen = prfLen;
            rv = f->C_GetAttributeValue(sess, pd1, gprf, 1);
            CHECKC(rv == CKR_OK && gprf[0].ulValueLen == 48 &&
                       memcmp(prf1, want, 48) == 0,
                   "TLS-PRF derived matches KAT bytes");
            rv = f->C_DeriveKey(sess, &pm, prfBase, ptmpl, 6, &pd2);
            CHECKC(rv == CKR_OK && pd2 != 0, "TLS-PRF derive replays");
            prfLen2 = sizeof(prf2);
            gprf2[0].ulValueLen = prfLen2;
            rv = f->C_GetAttributeValue(sess, pd2, gprf2, 1);
            CHECKC(rv == CKR_OK && gprf2[0].ulValueLen == 48 &&
                       memcmp(prf1, prf2, 48) == 0,
                   "TLS-PRF derived deterministic");
            rv = f->C_DeriveKey(sess, &pm, ecBase, ptmpl, 6, &pd3);
            CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT && pd3 == 0,
                   "TLS-PRF with EC base refused typed");
            badpm.mechanism = CKM_TLS_PRF;
            badpm.pParameter = garbage;
            badpm.ulParameterLen = sizeof(garbage);
            rv = f->C_DeriveKey(sess, &badpm, prfBase, ptmpl, 6, &pd3);
            if (!isProxy) {
              CHECKC(rv == CKR_ARGUMENTS_BAD && pd3 == 0,
                     "TLS-PRF with garbage params refused typed");
            } else {
              /* Derive-path shape gate fails closed on the zero
               * image: known divergence (direct reports
               * ARGUMENTS_BAD; v0.2.0 served an empty-params
               * derive via the NULL-on-miss contract). */
              CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && pd3 == 0,
                     "proxied zero-image params refused closed");
            }
            rv = f->C_DestroyObject(sess, pd2);
            CHECKC(rv == CKR_OK, "second TLS-PRF secret destroyed");
          }
          {
            /* SP 800-108 through the native KDF structs
             * (HMAC-SHA256 PRF, oracle-profile data params):
             * counter + feedback KAT bytes, replay
             * determinism, and typed refusals. */
            CK_BYTE kmat[32];
            CK_BYTE gotc[16], gotc2[16], gotf[16];
            CK_OBJECT_HANDLE kbase = 0, kd1 = 0, kd2 = 0, kd3 = 0;
            CK_SP800_108_COUNTER_FORMAT cf;
            CK_SP800_108_DKM_LENGTH_FORMAT dlf;
            CK_PRF_DATA_PARAM dps[5];
            CK_PRF_DATA_PARAM dpsFb[5];
            CK_SP800_108_KDF_PARAMS kp;
            CK_SP800_108_FEEDBACK_KDF_PARAMS fp;
            CK_MECHANISM km, fm, badkm;
            CK_BYTE slabel[] = "SP800-108 test label";
            CK_BYTE sctx[] = "SP800-108 test context";
            CK_BYTE ssep[] = { 0x00 };
            CK_BYTE siv[16];
            CK_BYTE wantc[16] = {
              0xca,0xff,0x7a,0x6a,0x35,0xca,0x9b,0x35,
              0xaf,0xcc,0x64,0xfa,0x65,0x8d,0x8b,0xc2
            };
            CK_BYTE wantf[16] = {
              0x6e,0x5e,0x3e,0x70,0x4d,0x68,0x2f,0x4c,
              0x42,0x06,0x81,0xf6,0x0d,0x46,0xda,0x54
            };
            CK_ULONG vlen16 = 16;
            CK_ATTRIBUTE kbaseT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_VALUE, kmat, sizeof(kmat) },
            };
            CK_ATTRIBUTE ktmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &vlen16, sizeof(vlen16) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_ATTRIBUTE gkc[] = { { CKA_VALUE, gotc, sizeof(gotc) } };
            CK_ATTRIBUTE gkc2[] = { { CKA_VALUE, gotc2, sizeof(gotc2) } };
            CK_ATTRIBUTE gkf[] = { { CKA_VALUE, gotf, sizeof(gotf) } };
            int i;
            for (i = 0; i < 32; i++) kmat[i] = (CK_BYTE)i;
            for (i = 0; i < 16; i++) siv[i] = (CK_BYTE)i;
            rv = f->C_CreateObject(sess, kbaseT, 5, &kbase);
            CHECKC(rv == CKR_OK && kbase != 0, "SP800 base imports");
            cf.bLittleEndian = CK_FALSE;
            cf.ulWidthInBits = 32;
            dlf.dkmLengthMethod = CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS;
            dlf.bLittleEndian = CK_FALSE;
            dlf.ulWidthInBits = 32;
            dps[0].type = CK_SP800_108_ITERATION_VARIABLE;
            dps[0].pValue = &cf;
            dps[0].ulValueLen = sizeof(cf);
            dps[1].type = CK_SP800_108_BYTE_ARRAY;
            dps[1].pValue = slabel;
            dps[1].ulValueLen = sizeof(slabel) - 1;
            dps[2].type = CK_SP800_108_BYTE_ARRAY;
            dps[2].pValue = ssep;
            dps[2].ulValueLen = sizeof(ssep);
            dps[3].type = CK_SP800_108_BYTE_ARRAY;
            dps[3].pValue = sctx;
            dps[3].ulValueLen = sizeof(sctx) - 1;
            dps[4].type = CK_SP800_108_DKM_LENGTH;
            dps[4].pValue = &dlf;
            dps[4].ulValueLen = sizeof(dlf);
            kp.prfType = CKM_SHA256_HMAC;
            kp.ulNumberOfDataParams = 5;
            kp.pDataParams = dps;
            kp.ulAdditionalDerivedKeys = 0;
            kp.pAdditionalDerivedKeys = NULL_PTR;
            km.mechanism = CKM_SP800_108_COUNTER_KDF;
            km.pParameter = &kp;
            km.ulParameterLen = sizeof(kp);
            rv = f->C_DeriveKey(sess, &km, kbase, ktmpl, 6, &kd1);
            CHECKC(rv == CKR_OK && kd1 != 0, "SP800 counter derive ok");
            gkc[0].ulValueLen = sizeof(gotc);
            rv = f->C_GetAttributeValue(sess, kd1, gkc, 1);
            CHECKC(rv == CKR_OK && gkc[0].ulValueLen == 16 &&
                       memcmp(gotc, wantc, 16) == 0,
                   "SP800 counter matches KAT bytes");
            rv = f->C_DeriveKey(sess, &km, kbase, ktmpl, 6, &kd2);
            CHECKC(rv == CKR_OK && kd2 != 0, "SP800 counter replays");
            gkc2[0].ulValueLen = sizeof(gotc2);
            rv = f->C_GetAttributeValue(sess, kd2, gkc2, 1);
            CHECKC(rv == CKR_OK && gkc2[0].ulValueLen == 16 &&
                       memcmp(gotc, gotc2, 16) == 0,
                   "SP800 counter deterministic");
            /* Feedback callers send the iteration variable as
             * NULL/0 (no counter in this mode). */
            dpsFb[0].type = CK_SP800_108_ITERATION_VARIABLE;
            dpsFb[0].pValue = NULL_PTR;
            dpsFb[0].ulValueLen = 0;
            for (i = 1; i < 5; i++) dpsFb[i] = dps[i];
            fp.prfType = CKM_SHA256_HMAC;
            fp.ulNumberOfDataParams = 5;
            fp.pDataParams = dpsFb;
            fp.ulIVLen = sizeof(siv);
            fp.pIV = siv;
            fp.ulAdditionalDerivedKeys = 0;
            fp.pAdditionalDerivedKeys = NULL_PTR;
            fm.mechanism = CKM_SP800_108_FEEDBACK_KDF;
            fm.pParameter = &fp;
            fm.ulParameterLen = sizeof(fp);
            rv = f->C_DeriveKey(sess, &fm, kbase, ktmpl, 6, &kd3);
            CHECKC(rv == CKR_OK && kd3 != 0, "SP800 feedback derive ok");
            gkf[0].ulValueLen = sizeof(gotf);
            rv = f->C_GetAttributeValue(sess, kd3, gkf, 1);
            CHECKC(rv == CKR_OK && gkf[0].ulValueLen == 16 &&
                       memcmp(gotf, wantf, 16) == 0,
                   "SP800 feedback matches KAT bytes");
            rv = f->C_DeriveKey(sess, &km, ecBase, ktmpl, 6, &kd3);
            CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
                   "SP800 with EC base refused typed");
            badkm.mechanism = CKM_SP800_108_COUNTER_KDF;
            badkm.pParameter = garbage;
            badkm.ulParameterLen = sizeof(garbage);
            rv = f->C_DeriveKey(sess, &badkm, kbase, ktmpl, 6, &kd3);
            CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                   "SP800 with garbage params refused typed");
            rv = f->C_DestroyObject(sess, kd2);
            CHECKC(rv == CKR_OK, "second SP800 secret destroyed");
          }
          {
            /* TLS-KDF through the native derive structs: the TLS
             * 1.0 master, TLS 1.2 master, extended master, and
             * free-label KDF (RFC 5705 context) shapes. Outputs
             * are the 16-byte prefixes of the committed KATs
             * (base 0..47, client random 0..31, server random
             * 32..63, session hash 0..31); plus replay
             * determinism and typed refusals. The DH legs share
             * these intakes (pinned in Haskell). */
            CK_BYTE tsec[48];
            CK_BYTE tcli[32], tsrv[32], tsess[32];
            CK_BYTE got10[16], got12[16], gotx[16], gotk[16], gotk2[16];
            CK_OBJECT_HANDLE tbase = 0, td1 = 0, td2 = 0, td3 = 0, td4 = 0, td5 = 0;
            CK_VERSION tver;
            CK_SSL3_MASTER_KEY_DERIVE_PARAMS m10;
            CK_TLS12_MASTER_KEY_DERIVE_PARAMS m12;
            CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS mx;
            CK_TLS_KDF_PARAMS mk;
            CK_MECHANISM mm10, mm12, mmx, mmk, badkm;
            CK_BYTE tlabel[] = "key expansion";
            CK_BYTE tctx[] = "context-info";
            CK_BYTE want10[16] = {
              0x53,0x93,0x91,0x82,0x8d,0x1d,0x13,0x16,
              0x78,0x64,0x61,0x80,0xc5,0xbd,0xa5,0xc9
            };
            CK_BYTE want12[16] = {
              0x2b,0x7c,0xcc,0xb6,0xd4,0x8a,0xdb,0x86,
              0x92,0xdf,0x64,0x0b,0x92,0x52,0x50,0x2f
            };
            CK_BYTE wantx[16] = {
              0xc3,0xd5,0xea,0x08,0xb4,0x72,0xcb,0xb6,
              0x7e,0x20,0x57,0x11,0xe5,0x00,0x66,0x47
            };
            CK_BYTE wantk[16] = {
              0x5c,0x01,0x25,0xc5,0xf2,0x81,0x48,0x8f,
              0x68,0x13,0x49,0x49,0x9f,0x25,0x2d,0xf0
            };
            CK_ULONG vlen16 = 16;
            CK_ATTRIBUTE tbaseT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_VALUE, tsec, sizeof(tsec) },
            };
            CK_ATTRIBUTE ttmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &vlen16, sizeof(vlen16) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_ATTRIBUTE gt10[] = { { CKA_VALUE, got10, sizeof(got10) } };
            CK_ATTRIBUTE gt12[] = { { CKA_VALUE, got12, sizeof(got12) } };
            CK_ATTRIBUTE gtx[] = { { CKA_VALUE, gotx, sizeof(gotx) } };
            CK_ATTRIBUTE gtk[] = { { CKA_VALUE, gotk, sizeof(gotk) } };
            CK_ATTRIBUTE gtk2[] = { { CKA_VALUE, gotk2, sizeof(gotk2) } };
            int i;
            for (i = 0; i < 48; i++) tsec[i] = (CK_BYTE)i;
            for (i = 0; i < 32; i++) tcli[i] = (CK_BYTE)i;
            for (i = 0; i < 32; i++) tsrv[i] = (CK_BYTE)(i + 32);
            for (i = 0; i < 32; i++) tsess[i] = (CK_BYTE)i;
            tver.major = 3;
            tver.minor = 3;
            rv = f->C_CreateObject(sess, tbaseT, 5, &tbase);
            CHECKC(rv == CKR_OK && tbase != 0, "TLS-KDF base imports");
            m10.RandomInfo.pClientRandom = tcli;
            m10.RandomInfo.ulClientRandomLen = sizeof(tcli);
            m10.RandomInfo.pServerRandom = tsrv;
            m10.RandomInfo.ulServerRandomLen = sizeof(tsrv);
            m10.pVersion = &tver;
            mm10.mechanism = CKM_TLS_MASTER_KEY_DERIVE;
            mm10.pParameter = &m10;
            mm10.ulParameterLen = sizeof(m10);
            rv = f->C_DeriveKey(sess, &mm10, tbase, ttmpl, 6, &td1);
            CHECKC(rv == CKR_OK && td1 != 0, "TLS 1.0 master derive ok");
            gt10[0].ulValueLen = sizeof(got10);
            rv = f->C_GetAttributeValue(sess, td1, gt10, 1);
            CHECKC(rv == CKR_OK && gt10[0].ulValueLen == 16 &&
                       memcmp(got10, want10, 16) == 0,
                   "TLS 1.0 master matches KAT bytes");
            m12.RandomInfo.pClientRandom = tcli;
            m12.RandomInfo.ulClientRandomLen = sizeof(tcli);
            m12.RandomInfo.pServerRandom = tsrv;
            m12.RandomInfo.ulServerRandomLen = sizeof(tsrv);
            m12.pVersion = &tver;
            m12.prfHashMechanism = CKM_SHA256;
            mm12.mechanism = CKM_TLS12_MASTER_KEY_DERIVE;
            mm12.pParameter = &m12;
            mm12.ulParameterLen = sizeof(m12);
            rv = f->C_DeriveKey(sess, &mm12, tbase, ttmpl, 6, &td2);
            CHECKC(rv == CKR_OK && td2 != 0, "TLS 1.2 master derive ok");
            gt12[0].ulValueLen = sizeof(got12);
            rv = f->C_GetAttributeValue(sess, td2, gt12, 1);
            CHECKC(rv == CKR_OK && gt12[0].ulValueLen == 16 &&
                       memcmp(got12, want12, 16) == 0,
                   "TLS 1.2 master matches KAT bytes");
            mx.prfHashMechanism = CKM_SHA256;
            mx.pSessionHash = tsess;
            mx.ulSessionHashLen = sizeof(tsess);
            mx.pVersion = &tver;
            mmx.mechanism = CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE;
            mmx.pParameter = &mx;
            mmx.ulParameterLen = sizeof(mx);
            rv = f->C_DeriveKey(sess, &mmx, tbase, ttmpl, 6, &td3);
            CHECKC(rv == CKR_OK && td3 != 0, "TLS extended master derive ok");
            gtx[0].ulValueLen = sizeof(gotx);
            rv = f->C_GetAttributeValue(sess, td3, gtx, 1);
            CHECKC(rv == CKR_OK && gtx[0].ulValueLen == 16 &&
                       memcmp(gotx, wantx, 16) == 0,
                   "TLS extended master matches KAT bytes");
            mk.prfMechanism = CKM_SHA256;
            mk.pLabel = tlabel;
            mk.ulLabelLength = sizeof(tlabel) - 1;
            mk.RandomInfo.pClientRandom = tcli;
            mk.RandomInfo.ulClientRandomLen = sizeof(tcli);
            mk.RandomInfo.pServerRandom = tsrv;
            mk.RandomInfo.ulServerRandomLen = sizeof(tsrv);
            mk.pContextData = tctx;
            mk.ulContextDataLength = sizeof(tctx) - 1;
            mmk.mechanism = CKM_TLS12_KDF;
            mmk.pParameter = &mk;
            mmk.ulParameterLen = sizeof(mk);
            rv = f->C_DeriveKey(sess, &mmk, tbase, ttmpl, 6, &td4);
            CHECKC(rv == CKR_OK && td4 != 0, "TLS KDF derive ok");
            gtk[0].ulValueLen = sizeof(gotk);
            rv = f->C_GetAttributeValue(sess, td4, gtk, 1);
            CHECKC(rv == CKR_OK && gtk[0].ulValueLen == 16 &&
                       memcmp(gotk, wantk, 16) == 0,
                   "TLS KDF matches KAT bytes");
            rv = f->C_DeriveKey(sess, &mmk, tbase, ttmpl, 6, &td5);
            CHECKC(rv == CKR_OK && td5 != 0, "TLS KDF derive replays");
            gtk2[0].ulValueLen = sizeof(gotk2);
            rv = f->C_GetAttributeValue(sess, td5, gtk2, 1);
            CHECKC(rv == CKR_OK && gtk2[0].ulValueLen == 16 &&
                       memcmp(gotk, gotk2, 16) == 0,
                   "TLS KDF derived deterministic");
            rv = f->C_DeriveKey(sess, &mmk, ecBase, ttmpl, 6, &td5);
            CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
                   "TLS KDF with EC base refused typed");
            badkm.mechanism = CKM_TLS12_KDF;
            badkm.pParameter = garbage;
            badkm.ulParameterLen = sizeof(garbage);
            rv = f->C_DeriveKey(sess, &badkm, tbase, ttmpl, 6, &td5);
            if (!isProxy) {
              CHECKC(rv == CKR_ARGUMENTS_BAD,
                     "TLS KDF with garbage params refused typed");
            } else {
              /* The shim sends the undersized image (65 < 72) as
               * unmodeled Raw bytes, which the daemon rejects at
               * the FFI boundary (proxy ffi_conversion.rs: the
               * Raw arm errors MECHANISM_PARAM_INVALID so stale
               * client pointers never dereference). */
              CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                     "proxied undersized TLS-KDF image refused at shim");
            }
            rv = f->C_DestroyObject(sess, td5);
            CHECKC(rv == CKR_OK, "second TLS-KDF secret destroyed");
          }
          {
            /* IKE through the native derive structs: prf+,
             * single-shot PRF (data-as-key order), IKEv1 PRF
             * with a keygxy handle, and the extended derive
             * with keygxy + extra data. Outputs are the 16-byte
             * prefixes of the committed KATs (base 0..31, aux
             * 32..63, Ni 16x01, Nr 16x02); plus replay
             * determinism and typed refusals. */
            CK_BYTE ksec[32], kaux[32], kni[16], knr[16], kseed[32];
            CK_BYTE kgot0[16], kgot1[32], kgot2[16], kgot3[16], kgot0b[16];
            CK_OBJECT_HANDLE kbase = 0, kauxh = 0, kd0 = 0, kd1 = 0, kd2 = 0, kd3 = 0, kd0b = 0;
            CK_IKE2_PRF_PLUS_DERIVE_PARAMS kplus;
            CK_IKE_PRF_DERIVE_PARAMS kprf;
            CK_IKE1_PRF_DERIVE_PARAMS kike1;
            CK_IKE1_EXTENDED_DERIVE_PARAMS kext;
            CK_MECHANISM km0, km1, km2, km3, kbad;
            CK_BYTE kwant0[16] = {
              0xe3,0x70,0x3e,0xe9,0x05,0x29,0x5e,0x6c,
              0x01,0x41,0xc9,0x8f,0x38,0x2e,0x17,0xe9
            };
            CK_BYTE kwant1[16] = {
              0x90,0x9b,0xe3,0x92,0x79,0xfe,0xc3,0xad,
              0x8b,0x16,0x54,0x6a,0x95,0x69,0x74,0xee
            };
            CK_BYTE kwant2[16] = {
              0x61,0x28,0x02,0xec,0xc3,0x78,0xea,0x82,
              0x89,0x8f,0x41,0x68,0x65,0xa5,0x1c,0x36
            };
            CK_BYTE kwant3[16] = {
              0x1c,0x81,0xc4,0xb9,0xc9,0x08,0x36,0x05,
              0x36,0x2e,0x98,0xbe,0xd8,0x9e,0x4e,0xef
            };
            CK_ULONG kvlen = 16;
            CK_ATTRIBUTE kbaseT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_VALUE, ksec, sizeof(ksec) },
            };
            CK_ATTRIBUTE kauxT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_VALUE, kaux, sizeof(kaux) },
            };
            CK_ATTRIBUTE kdtmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &kvlen, sizeof(kvlen) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_ATTRIBUTE kg0[] = { { CKA_VALUE, kgot0, sizeof(kgot0) } };
            CK_ATTRIBUTE kg1[] = { { CKA_VALUE, kgot1, sizeof(kgot1) } };
            CK_ATTRIBUTE kg2[] = { { CKA_VALUE, kgot2, sizeof(kgot2) } };
            CK_ATTRIBUTE kg3[] = { { CKA_VALUE, kgot3, sizeof(kgot3) } };
            CK_ATTRIBUTE kg0b[] = { { CKA_VALUE, kgot0b, sizeof(kgot0b) } };
            int ki;
            for (ki = 0; ki < 32; ki++) ksec[ki] = (CK_BYTE)ki;
            for (ki = 0; ki < 32; ki++) kaux[ki] = (CK_BYTE)(ki + 32);
            for (ki = 0; ki < 16; ki++) kni[ki] = 1;
            for (ki = 0; ki < 16; ki++) knr[ki] = 2;
            for (ki = 0; ki < 16; ki++) kseed[ki] = 1;
            for (ki = 0; ki < 16; ki++) kseed[ki + 16] = 2;
            rv = f->C_CreateObject(sess, kbaseT, 5, &kbase);
            CHECKC(rv == CKR_OK && kbase != 0, "IKE base imports");
            rv = f->C_CreateObject(sess, kauxT, 5, &kauxh);
            CHECKC(rv == CKR_OK && kauxh != 0, "IKE aux imports");
            kplus.prfMechanism = CKM_SHA256_HMAC;
            kplus.bHasSeedKey = CK_FALSE;
            kplus.hSeedKey = 0;
            kplus.pSeedData = kseed;
            kplus.ulSeedDataLen = sizeof(kseed);
            km0.mechanism = CKM_IKE2_PRF_PLUS_DERIVE;
            km0.pParameter = &kplus;
            km0.ulParameterLen = sizeof(kplus);
            rv = f->C_DeriveKey(sess, &km0, kbase, kdtmpl, 6, &kd0);
            CHECKC(rv == CKR_OK && kd0 != 0, "IKE prf+ derive ok");
            kg0[0].ulValueLen = sizeof(kgot0);
            rv = f->C_GetAttributeValue(sess, kd0, kg0, 1);
            CHECKC(rv == CKR_OK && kg0[0].ulValueLen == 16 &&
                       memcmp(kgot0, kwant0, 16) == 0,
                   "IKE prf+ matches KAT bytes");
            kprf.prfMechanism = CKM_SHA256_HMAC;
            kprf.bDataAsKey = CK_TRUE;
            kprf.bRekey = CK_FALSE;
            kprf.pNi = kni;
            kprf.ulNiLen = sizeof(kni);
            kprf.pNr = knr;
            kprf.ulNrLen = sizeof(knr);
            kprf.hNewKey = 0;
            km1.mechanism = CKM_IKE_PRF_DERIVE;
            km1.pParameter = &kprf;
            km1.ulParameterLen = sizeof(kprf);
            /* A short length refuses: IKE PRF output is one PRF output (#93). */
            rv = f->C_DeriveKey(sess, &km1, kbase, kdtmpl, 6, &kd1);
            CHECKC(rv == CKR_KEY_SIZE_RANGE, "IKE PRF short length refused");
            kvlen = 32;
            rv = f->C_DeriveKey(sess, &km1, kbase, kdtmpl, 6, &kd1);
            CHECKC(rv == CKR_OK && kd1 != 0, "IKE PRF derive ok");
            kg1[0].ulValueLen = sizeof(kgot1);
            rv = f->C_GetAttributeValue(sess, kd1, kg1, 1);
            CHECKC(rv == CKR_OK && kg1[0].ulValueLen == 32 &&
                       memcmp(kgot1, kwant1, 16) == 0,
                   "IKE PRF matches KAT bytes");
            kvlen = 16;
            /* The keygxy-carrying legs (IKEv1 PRF, extended)
             * run direct-only: the pinned proxy daemon
             * virtualizes object handles per client session
             * (context_manager.rs object_handles HandleMap)
             * and translates top-level handles, but the
             * param-embedded hKeygxy passes through
             * untranslated - the first proxied session
             * coincides (virtual == backend, rv OK) and every
             * later session fails KEY_HANDLE_INVALID
             * (nondeterministic by daemon state, so no stable
             * proxied expectation exists). Upstream gap, not a
             * backend refusal: direct derives both legs. */
            if (!isProxy) {
              kike1.prfMechanism = CKM_SHA256_HMAC;
              kike1.bHasPrevKey = CK_FALSE;
              kike1.hKeygxy = kauxh;
              kike1.hPrevKey = 0;
              kike1.pCKYi = kni;
              kike1.ulCKYiLen = sizeof(kni);
              kike1.pCKYr = knr;
              kike1.ulCKYrLen = sizeof(knr);
              kike1.keyNumber = 7;
              km2.mechanism = CKM_IKE1_PRF_DERIVE;
              km2.pParameter = &kike1;
              km2.ulParameterLen = sizeof(kike1);
              rv = f->C_DeriveKey(sess, &km2, kbase, kdtmpl, 6, &kd2);
              CHECKC(rv == CKR_OK && kd2 != 0, "IKEv1 PRF derive ok");
              kg2[0].ulValueLen = sizeof(kgot2);
              rv = f->C_GetAttributeValue(sess, kd2, kg2, 1);
              CHECKC(rv == CKR_OK && kg2[0].ulValueLen == 16 &&
                         memcmp(kgot2, kwant2, 16) == 0,
                     "IKEv1 PRF matches KAT bytes");
              kext.prfMechanism = CKM_SHA256_HMAC;
              kext.bHasKeygxy = CK_TRUE;
              kext.hKeygxy = kauxh;
              kext.pExtraData = kseed;
              kext.ulExtraDataLen = sizeof(kseed);
              km3.mechanism = CKM_IKE1_EXTENDED_DERIVE;
              km3.pParameter = &kext;
              km3.ulParameterLen = sizeof(kext);
              rv = f->C_DeriveKey(sess, &km3, kbase, kdtmpl, 6, &kd3);
              CHECKC(rv == CKR_OK && kd3 != 0, "IKE extended derive ok");
              kg3[0].ulValueLen = sizeof(kgot3);
              rv = f->C_GetAttributeValue(sess, kd3, kg3, 1);
              CHECKC(rv == CKR_OK && kg3[0].ulValueLen == 16 &&
                         memcmp(kgot3, kwant3, 16) == 0,
                     "IKE extended matches KAT bytes");
            } else {
              printf("crypto: skip: IKE keygxy legs need embedded-handle translation the pinned proxy lacks\n");
            }
            rv = f->C_DeriveKey(sess, &km0, kbase, kdtmpl, 6, &kd0b);
            CHECKC(rv == CKR_OK && kd0b != 0, "IKE prf+ derive replays");
            kg0b[0].ulValueLen = sizeof(kgot0b);
            rv = f->C_GetAttributeValue(sess, kd0b, kg0b, 1);
            CHECKC(rv == CKR_OK && kg0b[0].ulValueLen == 16 &&
                       memcmp(kgot0, kgot0b, 16) == 0,
                   "IKE prf+ derived deterministic");
            rv = f->C_DeriveKey(sess, &km0, ecBase, kdtmpl, 6, &kd0b);
            CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
                   "IKE prf+ with EC base refused typed");
            kbad.mechanism = CKM_IKE1_PRF_DERIVE;
            kbad.pParameter = garbage;
            kbad.ulParameterLen = sizeof(garbage);
            rv = f->C_DeriveKey(sess, &kbad, kbase, kdtmpl, 6, &kd0b);
            if (!isProxy) {
              CHECKC(rv == CKR_ARGUMENTS_BAD,
                     "IKE with garbage params refused typed");
            } else {
              /* The shim sends the undersized image (65 < 72) as
               * unmodeled Raw bytes, refused at the FFI boundary
               * (same Raw arm as the TLS-KDF leg above). */
              CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                     "proxied undersized IKE image refused at shim");
            }
            rv = f->C_DestroyObject(sess, kd0b);
            CHECKC(rv == CKR_OK, "replay IKE secret destroyed");
          }
          {
            /* Byte-op derives through the native params: the bare
             * second handle (concat-key), the string-data struct
             * (both concat-data directions + XOR), and the bare
             * bit offset (extract). Bases 0..31 / 32..63; data
             * 16x01; XOR data 32x0f. Outputs are exact bytes
             * (full and truncated), plus typed refusals. */
            CK_BYTE bsec[32], baux[32], bdat[16], bxor[32];
            CK_BYTE bgot0[64], bgot1[16], bgot2[16], bgot3[16], bgot4[2];
            CK_OBJECT_HANDLE bbase = 0, bauxh = 0, bd0 = 0, bd1 = 0, bd2 = 0, bd3 = 0, bd4 = 0;
            CK_KEY_DERIVATION_STRING_DATA bsd, bsx;
            CK_OBJECT_HANDLE bsecond;
            CK_ULONG boff0 = 0, boff4 = 4;
            CK_MECHANISM bm0, bm1, bm2, bm3, bm4;
            CK_BYTE bwant3[16] = {
              0x0f,0x0e,0x0d,0x0c,0x0b,0x0a,0x09,0x08,
              0x07,0x06,0x05,0x04,0x03,0x02,0x01,0x00
            };
            CK_BYTE bwant4[2] = { 0x00, 0x10 };
            CK_ULONG bv64 = 64, bv16 = 16, bv2 = 2;
            /* Explicitly readable bases: absent flags report
             * unextractable, which would refuse the readable
             * derive template below. */
            CK_ATTRIBUTE bbaseT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
              { CKA_VALUE, bsec, sizeof(bsec) },
            };
            CK_ATTRIBUTE bauxT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
              { CKA_VALUE, baux, sizeof(baux) },
            };
            CK_ATTRIBUTE bdtmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &bv64, sizeof(bv64) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_ATTRIBUTE bg0[] = { { CKA_VALUE, bgot0, sizeof(bgot0) } };
            CK_ATTRIBUTE bg1[] = { { CKA_VALUE, bgot1, sizeof(bgot1) } };
            CK_ATTRIBUTE bg2[] = { { CKA_VALUE, bgot2, sizeof(bgot2) } };
            CK_ATTRIBUTE bg3[] = { { CKA_VALUE, bgot3, sizeof(bgot3) } };
            CK_ATTRIBUTE bg4[] = { { CKA_VALUE, bgot4, sizeof(bgot4) } };
            int bi, bok0, bok1, bok2;
            for (bi = 0; bi < 32; bi++) bsec[bi] = (CK_BYTE)bi;
            for (bi = 0; bi < 32; bi++) baux[bi] = (CK_BYTE)(bi + 32);
            for (bi = 0; bi < 16; bi++) bdat[bi] = 1;
            for (bi = 0; bi < 32; bi++) bxor[bi] = 0x0f;
            rv = f->C_CreateObject(sess, bbaseT, 7, &bbase);
            CHECKC(rv == CKR_OK && bbase != 0, "byte-op base imports");
            rv = f->C_CreateObject(sess, bauxT, 7, &bauxh);
            CHECKC(rv == CKR_OK && bauxh != 0, "byte-op aux imports");
            bsecond = bauxh;
            if (!isProxy) {
              /* Direct-only: the pinned proxy daemon passes
               * param-embedded object handles through
               * untranslated (same HandleMap gap as the IKE
               * keygxy legs, cited there). */
              bm0.mechanism = CKM_CONCATENATE_BASE_AND_KEY;
              bm0.pParameter = &bsecond;
              bm0.ulParameterLen = sizeof(bsecond);
              rv = f->C_DeriveKey(sess, &bm0, bbase, bdtmpl, 6, &bd0);
              CHECKC(rv == CKR_OK && bd0 != 0, "concat-key derive ok");
              bg0[0].ulValueLen = sizeof(bgot0);
              rv = f->C_GetAttributeValue(sess, bd0, bg0, 1);
              bok0 = 1;
              for (bi = 0; bi < 64; bi++)
                if (bgot0[bi] != (CK_BYTE)bi) bok0 = 0;
              CHECKC(rv == CKR_OK && bg0[0].ulValueLen == 64 && bok0,
                     "concat-key matches bytes");
            } else {
              printf("crypto: skip: concat-key needs embedded-handle translation the pinned proxy lacks\n");
            }
            bsd.pData = bdat;
            bsd.ulLen = sizeof(bdat);
            bdtmpl[2].pValue = &bv16;
            bm1.mechanism = CKM_CONCATENATE_BASE_AND_DATA;
            bm1.pParameter = &bsd;
            bm1.ulParameterLen = sizeof(bsd);
            rv = f->C_DeriveKey(sess, &bm1, bbase, bdtmpl, 6, &bd1);
            CHECKC(rv == CKR_OK && bd1 != 0, "concat-data derive ok");
            bg1[0].ulValueLen = sizeof(bgot1);
            rv = f->C_GetAttributeValue(sess, bd1, bg1, 1);
            bok1 = 1;
            for (bi = 0; bi < 16; bi++)
              if (bgot1[bi] != (CK_BYTE)bi) bok1 = 0;
            CHECKC(rv == CKR_OK && bg1[0].ulValueLen == 16 && bok1,
                   "concat-data truncates to base prefix");
            bm2.mechanism = CKM_CONCATENATE_DATA_AND_BASE;
            bm2.pParameter = &bsd;
            bm2.ulParameterLen = sizeof(bsd);
            rv = f->C_DeriveKey(sess, &bm2, bbase, bdtmpl, 6, &bd2);
            CHECKC(rv == CKR_OK && bd2 != 0, "data-concat derive ok");
            bg2[0].ulValueLen = sizeof(bgot2);
            rv = f->C_GetAttributeValue(sess, bd2, bg2, 1);
            bok2 = 1;
            for (bi = 0; bi < 16; bi++)
              if (bgot2[bi] != 1) bok2 = 0;
            CHECKC(rv == CKR_OK && bg2[0].ulValueLen == 16 && bok2,
                   "data-concat truncates to data");
            bsx.pData = bxor;
            bsx.ulLen = sizeof(bxor);
            bm3.mechanism = CKM_XOR_BASE_AND_DATA;
            bm3.pParameter = &bsx;
            bm3.ulParameterLen = sizeof(bsx);
            rv = f->C_DeriveKey(sess, &bm3, bbase, bdtmpl, 6, &bd3);
            CHECKC(rv == CKR_OK && bd3 != 0, "xor derive ok");
            bg3[0].ulValueLen = sizeof(bgot3);
            rv = f->C_GetAttributeValue(sess, bd3, bg3, 1);
            CHECKC(rv == CKR_OK && bg3[0].ulValueLen == 16 &&
                       memcmp(bgot3, bwant3, 16) == 0,
                   "xor matches bytes");
            bm4.mechanism = CKM_EXTRACT_KEY_FROM_KEY;
            bm4.pParameter = &boff0;
            bm4.ulParameterLen = sizeof(boff0);
            rv = f->C_DeriveKey(sess, &bm4, bbase, bdtmpl, 6, &bd4);
            CHECKC(rv == CKR_OK && bd4 != 0, "extract derive ok");
            bdtmpl[2].pValue = &bv2;
            bm4.pParameter = &boff4;
            rv = f->C_DeriveKey(sess, &bm4, bbase, bdtmpl, 6, &bd4);
            CHECKC(rv == CKR_OK && bd4 != 0, "extract sub-byte derive ok");
            bg4[0].ulValueLen = sizeof(bgot4);
            rv = f->C_GetAttributeValue(sess, bd4, bg4, 1);
            CHECKC(rv == CKR_OK && bg4[0].ulValueLen == 2 &&
                       memcmp(bgot4, bwant4, 2) == 0,
                   "extract sub-byte matches bytes");
            bdtmpl[2].pValue = &bv16;
            bm1.pParameter = garbage;
            bm1.ulParameterLen = 8;
            rv = f->C_DeriveKey(sess, &bm1, bbase, bdtmpl, 6, &bd4);
            if (!isProxy) {
              CHECKC(rv == CKR_ARGUMENTS_BAD,
                     "concat-data with short params refused typed");
            } else {
              /* The shim sends the undersized image (8 < 16)
               * as unmodeled Raw bytes, refused at the FFI
               * boundary (an oversized image would read as a
               * struct prefix instead). */
              CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                     "proxied undersized byte-op image refused at shim");
            }
            rv = f->C_DestroyObject(sess, bd4);
            CHECKC(rv == CKR_OK, "byte-op secret destroyed");
            xor_unequal_legs(f, sess);
          }
        }
      }
      {
        /* TLS key-material trio + SP800 additional keys. PMS
         * bytes 0..47, client random 0..31, server random
         * 32..63 (the oracle's constants); expected blocks are
         * the oracle-cross-checked PRF outputs. */
        CK_BYTE kpms[48], kcr[32], ksr[32];
        CK_BYTE kivc[16], kivs[16];
        CK_BYTE kgot[20];
        int ki, kok;
        CK_OBJECT_HANDLE kbase = 0;
        CK_OBJECT_CLASS kseccls = CKO_SECRET_KEY;
        CK_KEY_TYPE kgenkt = CKK_GENERIC_SECRET;
        CK_OBJECT_HANDLE kcm = 0, ksm = 0, kck = 0, ksk = 0;
        CK_OBJECT_HANDLE kph = 0;
        CK_MECHANISM km;
        CK_ATTRIBUTE kbaseT[] = {
          { CKA_CLASS, &kseccls, sizeof(kseccls) },
          { CKA_KEY_TYPE, &kgenkt, sizeof(kgenkt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_DERIVE, &yes, sizeof(yes) },
          { CKA_SENSITIVE, &no, sizeof(no) },
          { CKA_EXTRACTABLE, &yes, sizeof(yes) },
          { CKA_VALUE, kpms, sizeof(kpms) },
        };
        CK_ATTRIBUTE kdtmpl[] = {
          { CKA_CLASS, &kseccls, sizeof(kseccls) },
          { CKA_KEY_TYPE, &kgenkt, sizeof(kgenkt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_SENSITIVE, &no, sizeof(no) },
          { CKA_EXTRACTABLE, &yes, sizeof(yes) },
        };
        CK_ATTRIBUTE kg[] = { { CKA_VALUE, kgot, sizeof(kgot) } };
        static const CK_BYTE k10ck[16] = { 0xf3, 0x77, 0x1f, 0x99, 0xcf, 0x91, 0x85, 0x87, 0x48, 0xdc, 0x50, 0xed, 0x54, 0x0e, 0xdc, 0x39 };
        static const CK_BYTE k10sk[16] = { 0xef, 0xb0, 0x6a, 0x25, 0x6d, 0xcd, 0x4d, 0x9f, 0xfd, 0xf8, 0x72, 0x98, 0xf7, 0x2c, 0xf7, 0x00 };
        static const CK_BYTE k10ivc[16] = { 0xf5, 0x58, 0x5f, 0x14, 0xe9, 0xdb, 0x80, 0xe3, 0xaf, 0x1a, 0x7c, 0xcc, 0x2c, 0x21, 0x8d, 0x42 };
        static const CK_BYTE k10ivs[16] = { 0xb3, 0x6a, 0xa1, 0xa7, 0x58, 0x44, 0x98, 0xf7, 0x5e, 0xda, 0xca, 0x5b, 0xf8, 0xf8, 0x63, 0x28 };
        static const CK_BYTE k12cm[20] = { 0xfb, 0xe0, 0xdb, 0xb7, 0x1e, 0x90, 0x97, 0xfc, 0xfe, 0x64, 0x43, 0x17, 0xa1, 0x6d, 0x33, 0x4f, 0xac, 0x72, 0x1a, 0x5f };
        static const CK_BYTE k12sm[20] = { 0x82, 0x27, 0x30, 0x46, 0x8a, 0x36, 0x6a, 0x4e, 0xf2, 0xf2, 0x20, 0x68, 0x48, 0x09, 0x2b, 0x65, 0xca, 0x8b, 0x00, 0xc3 };
        static const CK_BYTE k12ck[16] = { 0x56, 0x74, 0x2c, 0xd5, 0xba, 0xe7, 0x0e, 0xd8, 0xac, 0x35, 0xe7, 0x09, 0x45, 0xa5, 0x30, 0x33 };
        static const CK_BYTE k12ivc[16] = { 0x2f, 0x25, 0x84, 0x95, 0x5a, 0x68, 0xb8, 0x7c, 0x9d, 0x19, 0x8c, 0xe2, 0xc5, 0x5c, 0x20, 0x4f };
        static const CK_BYTE k12ivs[16] = { 0x05, 0x3d, 0xdd, 0xc6, 0xf5, 0xce, 0x4f, 0x96, 0xc2, 0x42, 0xe8, 0xbb, 0x75, 0x8c, 0xd5, 0xfa };
        static const CK_BYTE kSafeCk[16] = { 0xfb, 0xe0, 0xdb, 0xb7, 0x1e, 0x90, 0x97, 0xfc, 0xfe, 0x64, 0x43, 0x17, 0xa1, 0x6d, 0x33, 0x4f };
        static const CK_BYTE kSafeSk[16] = { 0xac, 0x72, 0x1a, 0x5f, 0x82, 0x27, 0x30, 0x46, 0x8a, 0x36, 0x6a, 0x4e, 0xf2, 0xf2, 0x20, 0x68 };
        for (ki = 0; ki < 48; ki++) kpms[ki] = (CK_BYTE)ki;
        for (ki = 0; ki < 32; ki++) kcr[ki] = (CK_BYTE)ki;
        for (ki = 0; ki < 32; ki++) ksr[ki] = (CK_BYTE)(ki + 32);
        rv = f->C_CreateObject(sess, kbaseT, 7, &kbase);
        CHECKC(rv == CKR_OK && kbase != 0, "keymat base imports");
        if (!isProxy) {
          CK_SSL3_RANDOM_DATA ri10 = { kcr, 32, ksr, 32 };
          CK_SSL3_KEY_MAT_OUT out10;
          CK_SSL3_KEY_MAT_PARAMS p10;
          memset(&out10, 0, sizeof(out10));
          out10.pIVClient = kivc;
          out10.pIVServer = kivs;
          p10.ulMacSizeInBits = 0;
          p10.ulKeySizeInBits = 128;
          p10.ulIVSizeInBits = 128;
          p10.bIsExport = CK_FALSE;
          p10.RandomInfo = ri10;
          p10.pReturnedKeyMaterial = &out10;
          km.mechanism = CKM_TLS_KEY_AND_MAC_DERIVE;
          km.pParameter = &p10;
          km.ulParameterLen = sizeof(p10);
          rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, NULL);
          CHECKC(rv == CKR_OK, "tls10 keymat derives with NULL phKey");
          CHECKC(out10.hClientKey != 0 && out10.hServerKey != 0, "tls10 keys returned");
          CHECKC(out10.hClientMacSecret == 0 && out10.hServerMacSecret == 0, "tls10 mac0 creates no macs");
          kck = out10.hClientKey;
          ksk = out10.hServerKey;
          kg[0].pValue = kgot;
          kg[0].ulValueLen = sizeof(kgot);
          rv = f->C_GetAttributeValue(sess, kck, kg, 1);
          kok = rv == CKR_OK && kg[0].ulValueLen == 16 && memcmp(kgot, k10ck, 16) == 0;
          CHECKC(kok, "tls10 client key matches KAT");
          kg[0].ulValueLen = sizeof(kgot);
          rv = f->C_GetAttributeValue(sess, ksk, kg, 1);
          kok = rv == CKR_OK && kg[0].ulValueLen == 16 && memcmp(kgot, k10sk, 16) == 0;
          CHECKC(kok, "tls10 server key matches KAT");
          CHECKC(memcmp(kivc, k10ivc, 16) == 0, "tls10 client IV matches KAT");
          CHECKC(memcmp(kivs, k10ivs, 16) == 0, "tls10 server IV matches KAT");
          /* A non-NULL phKey is accepted and zeroed (no
           * primary key exists for these rows). */
          kph = 99;
          memset(&out10, 0, sizeof(out10));
          out10.pIVClient = kivc;
          out10.pIVServer = kivs;
          rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, &kph);
          CHECKC(rv == CKR_OK && kph == 0, "tls10 non-NULL phKey zeroed");
          f->C_DestroyObject(sess, out10.hClientKey);
          f->C_DestroyObject(sess, out10.hServerKey);
          /* A template VALUE_LEN that is not the length of the
           * write keys refuses. */
          {
            CK_ULONG klen = 8;
            CK_ATTRIBUTE kbad[] = {
              { CKA_CLASS, &kseccls, sizeof(kseccls) },
              { CKA_KEY_TYPE, &kgenkt, sizeof(kgenkt) },
              { CKA_VALUE_LEN, &klen, sizeof(klen) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            memset(&out10, 0, sizeof(out10));
            out10.pIVClient = kivc;
            out10.pIVServer = kivs;
            rv = f->C_DeriveKey(sess, &km, kbase, kbad, 6, NULL);
            CHECKC(rv == CKR_TEMPLATE_INCONSISTENT, "keymat template length refused");
          }
          /* Protection differing from the base refuses (the
           * oracle's template-conflict leg). */
          {
            CK_ATTRIBUTE kconf[] = {
              { CKA_CLASS, &kseccls, sizeof(kseccls) },
              { CKA_KEY_TYPE, &kgenkt, sizeof(kgenkt) },
              { CKA_SENSITIVE, &yes, sizeof(yes) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
              { CKA_TOKEN, &no, sizeof(no) },
            };
            memset(&out10, 0, sizeof(out10));
            out10.pIVClient = kivc;
            out10.pIVServer = kivs;
            rv = f->C_DeriveKey(sess, &km, kbase, kconf, 5, NULL);
            CHECKC(rv == CKR_TEMPLATE_INCONSISTENT, "keymat protection conflict refused");
          }
          /* Export refuses typed. */
          p10.bIsExport = CK_TRUE;
          memset(&out10, 0, sizeof(out10));
          out10.pIVClient = kivc;
          out10.pIVServer = kivs;
          rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, NULL);
          CHECKC(rv == CKR_ARGUMENTS_BAD, "keymat export refused");
          rv = f->C_DestroyObject(sess, kck);
          CHECKC(rv == CKR_OK, "tls10 client key destroyed");
          rv = f->C_DestroyObject(sess, ksk);
          CHECKC(rv == CKR_OK, "tls10 server key destroyed");
          /* NSS says the length of the write keys in the
           * template of each key block. */
          {
            static const CK_MECHANISM_TYPE nm[] = {
              CKM_SSL3_KEY_AND_MAC_DERIVE, CKM_TLS_KEY_AND_MAC_DERIVE, CKM_TLS12_KEY_AND_MAC_DERIVE,
              CKM_TLS12_KEY_SAFE_DERIVE };
            static const struct { CK_KEY_TYPE type; CK_ULONG len, mac; } nk[] = {
              { CKK_AES, 16, 0 }, { CKK_AES, 32, 20 }, { CKK_DES3, 24, 20 } };
            size_t mi, ni;
            for (mi = 0; mi < sizeof(nm) / sizeof(nm[0]); mi++)
              for (ni = 0; ni < sizeof(nk) / sizeof(nk[0]); ni++) {
                CK_KEY_TYPE ntype = nk[ni].type;
                CK_ULONG nlen = nk[ni].len, got = 0;
                CK_ATTRIBUTE nt[] = {
                  { CKA_CLASS, &kseccls, sizeof(kseccls) },
                  { CKA_KEY_TYPE, &ntype, sizeof(ntype) },
                  { CKA_VALUE_LEN, &nlen, sizeof(nlen) },
                  { CKA_ENCRYPT, &yes, sizeof(yes) },
                };
                CK_ATTRIBUTE ng = { CKA_VALUE_LEN, &got, sizeof(got) };
                CK_TLS12_KEY_MAT_PARAMS np;
                memset(&np, 0, sizeof(np));
                memset(&out10, 0, sizeof(out10));
                np.ulMacSizeInBits = nk[ni].mac * 8;
                np.ulKeySizeInBits = nlen * 8;
                np.RandomInfo = ri10;
                np.pReturnedKeyMaterial = &out10;
                np.prfHashMechanism = CKM_SHA256;
                km.mechanism = nm[mi];
                km.pParameter = &np;
                km.ulParameterLen = mi < 2 ? sizeof(CK_SSL3_KEY_MAT_PARAMS) : sizeof(np);
                rv = f->C_DeriveKey(sess, &km, kbase, nt, 4, NULL);
                CHECKC(rv == CKR_OK, "keymat with the length of the write keys derives");
                if (rv != CKR_OK) continue;
                if (ntype == CKK_AES) {
                  rv = f->C_GetAttributeValue(sess, out10.hServerKey, &ng, 1);
                  CHECKC(rv == CKR_OK && got == nlen, "write key has the length");
                }
                if (nk[ni].mac) {
                  rv = f->C_GetAttributeValue(sess, out10.hServerMacSecret, &ng, 1);
                  CHECKC(rv == CKR_OK && got == nk[ni].mac, "mac secret keeps its own length");
                  f->C_DestroyObject(sess, out10.hClientMacSecret);
                  f->C_DestroyObject(sess, out10.hServerMacSecret);
                }
                f->C_DestroyObject(sess, out10.hClientKey);
                f->C_DestroyObject(sess, out10.hServerKey);
                nlen = 20;
                rv = f->C_DeriveKey(sess, &km, kbase, nt, 4, NULL);
                CHECKC(rv == CKR_TEMPLATE_INCONSISTENT, "keymat with the length of the mac refused");
              }
          }
        } else {
          /* The pinned shim models ssl3_key_mat for 0x3e1 /
           * 0x3e3 only: 0x376 has no entry (mechanism_
           * params_default.toml) and arrives as unmodeled
           * Raw, refused at the FFI boundary. The dummy
           * phKey is load-bearing: the shim rejects a NULL
           * phKey with ARGUMENTS_BAD before modeling
           * params, so only a non-NULL slot observes the
           * 0x71 refusal. */
          CK_SSL3_RANDOM_DATA ri10 = { kcr, 32, ksr, 32 };
          CK_SSL3_KEY_MAT_OUT out10;
          CK_SSL3_KEY_MAT_PARAMS p10;
          memset(&out10, 0, sizeof(out10));
          out10.pIVClient = kivc;
          out10.pIVServer = kivs;
          p10.ulMacSizeInBits = 0;
          p10.ulKeySizeInBits = 128;
          p10.ulIVSizeInBits = 128;
          p10.bIsExport = CK_FALSE;
          p10.RandomInfo = ri10;
          p10.pReturnedKeyMaterial = &out10;
          km.mechanism = CKM_TLS_KEY_AND_MAC_DERIVE;
          km.pParameter = &p10;
          km.ulParameterLen = sizeof(p10);
          kph = 0;
          rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, &kph);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "proxied tls10 keymat refused at shim");
        }
        {
          /* TLS 1.2 rows in both topologies: the shim models
           * the key-mat shape for 0x3e1/0x3e3. */
          CK_SSL3_RANDOM_DATA ri12 = { kcr, 32, ksr, 32 };
          CK_SSL3_KEY_MAT_OUT out12;
          CK_TLS12_KEY_MAT_PARAMS p12;
          memset(&out12, 0, sizeof(out12));
          out12.pIVClient = kivc;
          out12.pIVServer = kivs;
          p12.ulMacSizeInBits = 160;
          p12.ulKeySizeInBits = 128;
          p12.ulIVSizeInBits = 128;
          p12.bIsExport = CK_FALSE;
          p12.RandomInfo = ri12;
          p12.pReturnedKeyMaterial = &out12;
          p12.prfHashMechanism = CKM_SHA256;
          km.mechanism = CKM_TLS12_KEY_AND_MAC_DERIVE;
          km.pParameter = &p12;
          km.ulParameterLen = sizeof(p12);
          rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, isProxy ? &kph : NULL);
          CHECKC(rv == CKR_OK, "tls12 keymat derives");
          kcm = out12.hClientMacSecret;
          ksm = out12.hServerMacSecret;
          kck = out12.hClientKey;
          ksk = out12.hServerKey;
          CHECKC(kcm != 0 && ksm != 0 && kck != 0 && ksk != 0, "tls12 four keys returned");
          /* v0.2.0: OUT-struct embedded handles enter the
           * proxy's handle map (a48b60b left them unmapped,
           * reads 0x82); proxied reads + KATs match direct
           * (R5 rv evidence), IV checks hoisted from the old
           * proxied-only branch. */
          CHECKC(memcmp(kivc, k12ivc, 16) == 0, "tls12 client IV matches KAT");
          CHECKC(memcmp(kivs, k12ivs, 16) == 0, "tls12 server IV matches KAT");
          kg[0].pValue = kgot;
          kg[0].ulValueLen = sizeof(kgot);
          rv = f->C_GetAttributeValue(sess, kcm, kg, 1);
          kok = rv == CKR_OK && kg[0].ulValueLen == 20 && memcmp(kgot, k12cm, 20) == 0;
          CHECKC(kok, "tls12 client mac matches KAT");
          kg[0].ulValueLen = sizeof(kgot);
          rv = f->C_GetAttributeValue(sess, ksm, kg, 1);
          kok = rv == CKR_OK && kg[0].ulValueLen == 20 && memcmp(kgot, k12sm, 20) == 0;
          CHECKC(kok, "tls12 server mac matches KAT");
          kg[0].ulValueLen = sizeof(kgot);
          rv = f->C_GetAttributeValue(sess, kck, kg, 1);
          kok = rv == CKR_OK && kg[0].ulValueLen == 16 && memcmp(kgot, k12ck, 16) == 0;
          CHECKC(kok, "tls12 client key matches KAT");
          /* KEY_SAFE: same keys, no IVs produced. */
          {
            CK_SSL3_KEY_MAT_OUT outs;
            CK_TLS12_KEY_MAT_PARAMS ps;
            memset(&outs, 0, sizeof(outs));
            ps.ulMacSizeInBits = 0;
            ps.ulKeySizeInBits = 128;
            ps.ulIVSizeInBits = 0;
            ps.bIsExport = CK_FALSE;
            ps.RandomInfo = ri12;
            ps.pReturnedKeyMaterial = &outs;
            ps.prfHashMechanism = CKM_SHA256;
            km.mechanism = CKM_TLS12_KEY_SAFE_DERIVE;
            km.pParameter = &ps;
            km.ulParameterLen = sizeof(ps);
            rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, isProxy ? &kph : NULL);
            CHECKC(rv == CKR_OK, "key-safe derives");
            CHECKC(outs.hClientKey != 0 && outs.hServerKey != 0, "key-safe keys returned");
            /* v0.2.0: embedded handles mapped (see tls12). */
            kg[0].pValue = kgot;
            kg[0].ulValueLen = sizeof(kgot);
            rv = f->C_GetAttributeValue(sess, outs.hClientKey, kg, 1);
            kok = rv == CKR_OK && kg[0].ulValueLen == 16 && memcmp(kgot, kSafeCk, 16) == 0;
            CHECKC(kok, "key-safe client key matches KAT");
            kg[0].ulValueLen = sizeof(kgot);
            rv = f->C_GetAttributeValue(sess, outs.hServerKey, kg, 1);
            kok = rv == CKR_OK && kg[0].ulValueLen == 16 && memcmp(kgot, kSafeSk, 16) == 0;
            CHECKC(kok, "key-safe server key matches KAT");
            f->C_DestroyObject(sess, outs.hClientKey);
            f->C_DestroyObject(sess, outs.hServerKey);
          }
          /* KEY_SAFE with a nonzero IV size: the size is
           * ignored (v3.2 section 6.40.7) - the derive succeeds and
           * the IV buffers keep their sentinels. */
          {
            CK_BYTE ksivc[16], ksivs[16];
            CK_BYTE wantc[16], wants[16];
            CK_SSL3_KEY_MAT_OUT outs;
            CK_TLS12_KEY_MAT_PARAMS ps;
            memset(ksivc, 0xA5, sizeof(ksivc));
            memset(ksivs, 0x5A, sizeof(ksivs));
            memset(wantc, 0xA5, sizeof(wantc));
            memset(wants, 0x5A, sizeof(wants));
            memset(&outs, 0, sizeof(outs));
            outs.pIVClient = ksivc;
            outs.pIVServer = ksivs;
            ps.ulMacSizeInBits = 0;
            ps.ulKeySizeInBits = 128;
            ps.ulIVSizeInBits = 128;
            ps.bIsExport = CK_FALSE;
            ps.RandomInfo = ri12;
            ps.pReturnedKeyMaterial = &outs;
            ps.prfHashMechanism = CKM_SHA256;
            km.mechanism = CKM_TLS12_KEY_SAFE_DERIVE;
            km.pParameter = &ps;
            km.ulParameterLen = sizeof(ps);
            rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, isProxy ? &kph : NULL);
            CHECKC(rv == CKR_OK, "key-safe ignores iv size");
            CHECKC(outs.hClientKey != 0 && outs.hServerKey != 0, "key-safe iv128 keys returned");
            CHECKC(memcmp(ksivc, wantc, 16) == 0, "key-safe client IV untouched");
            CHECKC(memcmp(ksivs, wants, 16) == 0, "key-safe server IV untouched");
            if (!isProxy) {
              kg[0].pValue = kgot;
              kg[0].ulValueLen = sizeof(kgot);
              rv = f->C_GetAttributeValue(sess, outs.hClientKey, kg, 1);
              kok = rv == CKR_OK && kg[0].ulValueLen == 16 && memcmp(kgot, kSafeCk, 16) == 0;
              CHECKC(kok, "key-safe iv128 client key matches KAT");
              f->C_DestroyObject(sess, outs.hClientKey);
              f->C_DestroyObject(sess, outs.hServerKey);
            }
          }
          /* v0.2.0: embedded handles mapped (see tls12). */
          rv = f->C_DestroyObject(sess, kcm);
          CHECKC(rv == CKR_OK, "tls12 mac destroyed");
          f->C_DestroyObject(sess, ksm);
          f->C_DestroyObject(sess, kck);
          f->C_DestroyObject(sess, ksk);
        }
        {
          /* SSL3 quintet (11n): master rows derive KAT-exact in
           * both topologies (the shim models
           * ssl3_master_key_derive natively for 0x371/0x373);
           * keymat derives KAT-exact in both topologies (the
           * shim models ssl3_key_mat natively for 0x372):
           * direct with NULL phKey, proxied with a dummy
           * slot; v0.2.0 maps the OUT-struct embedded
           * handles (a48b60b left them unmapped, reads 0x82).
           * MACs sign KAT-exact in both topologies
           * (mac_general override, bit lengths; embedded
           * lists 0x380/0x381 under NULL params). */
          CK_BYTE spms[48], sdh[32], scr[28], ssr[28];
          CK_BYTE sgot[48], skgot[32];
          CK_OBJECT_CLASS sseccls = CKO_SECRET_KEY;
          CK_KEY_TYPE sgenkt = CKK_GENERIC_SECRET;
          CK_BBOOL syes = CK_TRUE, sno = CK_FALSE;
          CK_ULONG sv48 = 48;
          CK_VERSION sver;
          CK_OBJECT_HANDLE sbase = 0, sdhb = 0, smst = 0, smdh = 0;
          CK_MECHANISM smm;
          CK_SSL3_MASTER_KEY_DERIVE_PARAMS smp;
          CK_SSL3_RANDOM_DATA sri;
          CK_BYTE smwant[48] = {
            0xfa,0xf3,0xf2,0x03,0x43,0xe5,0x3b,0xd6,
            0xb6,0xd8,0x1b,0x36,0x42,0xa2,0xf7,0x8a,
            0x64,0xe1,0xb5,0x83,0x7a,0xac,0xe5,0xb9,
            0xce,0x41,0xe8,0xe1,0x4f,0xf1,0x14,0x0d,
            0x39,0x08,0xba,0xc0,0x2e,0x5a,0xfe,0x34,
            0x65,0x26,0x44,0xa9,0x0d,0xbb,0x5f,0x59
          };
          CK_BYTE smdhwant[48] = {
            0x15,0x9c,0xe4,0x6f,0xa9,0x01,0xe7,0x0e,
            0x79,0xd3,0x51,0x59,0x9f,0xd2,0x4c,0xdc,
            0x5e,0x98,0xc7,0xdb,0x79,0x21,0x97,0x2a,
            0xa8,0xc6,0x71,0x51,0x65,0x7a,0xa8,0x92,
            0x32,0xe3,0xb0,0x1d,0x3f,0xb0,0x95,0x84,
            0xbf,0xd6,0x78,0xb5,0x2b,0x31,0xe3,0x02
          };
          CK_ATTRIBUTE sbaseT[] = {
            { CKA_CLASS, &sseccls, sizeof(sseccls) },
            { CKA_KEY_TYPE, &sgenkt, sizeof(sgenkt) },
            { CKA_TOKEN, &sno, sizeof(sno) },
            { CKA_DERIVE, &syes, sizeof(syes) },
            { CKA_VALUE, spms, sizeof(spms) },
          };
          CK_ATTRIBUTE sdhT[] = {
            { CKA_CLASS, &sseccls, sizeof(sseccls) },
            { CKA_KEY_TYPE, &sgenkt, sizeof(sgenkt) },
            { CKA_TOKEN, &sno, sizeof(sno) },
            { CKA_DERIVE, &syes, sizeof(syes) },
            { CKA_VALUE, sdh, sizeof(sdh) },
          };
          CK_ATTRIBUTE smtmpl[] = {
            { CKA_CLASS, &sseccls, sizeof(sseccls) },
            { CKA_KEY_TYPE, &sgenkt, sizeof(sgenkt) },
            { CKA_VALUE_LEN, &sv48, sizeof(sv48) },
            { CKA_TOKEN, &sno, sizeof(sno) },
            { CKA_SENSITIVE, &sno, sizeof(sno) },
            { CKA_EXTRACTABLE, &syes, sizeof(syes) },
            { CKA_DERIVE, &syes, sizeof(syes) },
          };
          CK_ATTRIBUTE smget[] = { { CKA_VALUE, sgot, sizeof(sgot) } };
          int si;
          for (si = 0; si < 48; si++) spms[si] = (CK_BYTE)si;
          spms[0] = 0x03; spms[1] = 0x00;
          for (si = 0; si < 32; si++) sdh[si] = (CK_BYTE)si;
          for (si = 0; si < 28; si++) scr[si] = (CK_BYTE)si;
          for (si = 0; si < 28; si++) ssr[si] = (CK_BYTE)(si + 28);
          sver.major = 3; sver.minor = 0;
          rv = f->C_CreateObject(sess, sbaseT, 5, &sbase);
          CHECKC(rv == CKR_OK && sbase != 0, "ssl3 base imports");
          rv = f->C_CreateObject(sess, sdhT, 5, &sdhb);
          CHECKC(rv == CKR_OK && sdhb != 0, "ssl3 dh base imports");
          sri.pClientRandom = scr;
          sri.ulClientRandomLen = sizeof(scr);
          sri.pServerRandom = ssr;
          sri.ulServerRandomLen = sizeof(ssr);
          smp.RandomInfo = sri;
          smp.pVersion = &sver;
          smm.mechanism = CKM_SSL3_MASTER_KEY_DERIVE;
          smm.pParameter = &smp;
          smm.ulParameterLen = sizeof(smp);
          rv = f->C_DeriveKey(sess, &smm, sbase, smtmpl, 7, &smst);
          CHECKC(rv == CKR_OK && smst != 0, "ssl3 master derives");
          smget[0].ulValueLen = sizeof(sgot);
          rv = f->C_GetAttributeValue(sess, smst, smget, 1);
          CHECKC(rv == CKR_OK && smget[0].ulValueLen == 48 &&
                     memcmp(sgot, smwant, 48) == 0,
                 "ssl3 master matches KAT bytes");
          smp.pVersion = NULL;
          smm.mechanism = CKM_SSL3_MASTER_KEY_DERIVE_DH;
          rv = f->C_DeriveKey(sess, &smm, sdhb, smtmpl, 7, &smdh);
          CHECKC(rv == CKR_OK && smdh != 0, "ssl3 dh master derives");
          smget[0].ulValueLen = sizeof(sgot);
          rv = f->C_GetAttributeValue(sess, smdh, smget, 1);
          CHECKC(rv == CKR_OK && smget[0].ulValueLen == 48 &&
                     memcmp(sgot, smdhwant, 48) == 0,
                 "ssl3 dh master matches KAT bytes");
          f->C_DestroyObject(sess, smdh);
          {
            CK_BYTE scm[16] = {
              0x69,0x8e,0x32,0x65,0x82,0x53,0x26,0xfd,
              0xf5,0x74,0x44,0xe2,0xb1,0xe4,0x50,0x64
            };
            CK_BYTE ssm[16] = {
              0xcc,0xeb,0x12,0x67,0xb8,0x4f,0x81,0xe1,
              0x4a,0x1c,0xe6,0xc2,0xd9,0x69,0x60,0x31
            };
            CK_BYTE sck[16] = {
              0xf9,0xef,0xaf,0x9d,0x8e,0x27,0x95,0x5f,
              0x63,0x8b,0xda,0x4d,0x0d,0xf1,0xd6,0xab
            };
            CK_BYTE ssk[16] = {
              0x0e,0xca,0x6d,0xcc,0xab,0xd2,0x9f,0xdf,
              0xf2,0x01,0xda,0x98,0x98,0x70,0xbc,0xea
            };
            CK_BYTE svc[16] = {
              0x08,0x3e,0xa2,0xe0,0x73,0x85,0xc9,0x58,
              0x0f,0x7c,0xf0,0x1d,0xb3,0x5d,0x0a,0x20
            };
            CK_BYTE svs[16] = {
              0xe6,0x01,0x71,0x9a,0x5c,0x2a,0x08,0x8b,
              0xd3,0x47,0x84,0x36,0xd4,0x2f,0xe5,0x69
            };
            CK_BYTE skivc[16], skivs[16];
            CK_SSL3_KEY_MAT_OUT sout;
            CK_SSL3_KEY_MAT_PARAMS skp;
            CK_MECHANISM skm;
            CK_OBJECT_HANDLE skph = 0;
            CK_ATTRIBUTE skdtmpl[] = {
              { CKA_CLASS, &sseccls, sizeof(sseccls) },
              { CKA_KEY_TYPE, &sgenkt, sizeof(sgenkt) },
              { CKA_TOKEN, &sno, sizeof(sno) },
              { CKA_SENSITIVE, &sno, sizeof(sno) },
              { CKA_EXTRACTABLE, &syes, sizeof(syes) },
            };
            CK_ATTRIBUTE skg[] = { { CKA_VALUE, skgot, sizeof(skgot) } };
            int sok;
            memset(&sout, 0, sizeof(sout));
            sout.pIVClient = skivc;
            sout.pIVServer = skivs;
            skp.ulMacSizeInBits = 128;
            skp.ulKeySizeInBits = 128;
            skp.ulIVSizeInBits = 128;
            skp.bIsExport = CK_FALSE;
            skp.RandomInfo = sri;
            skp.pReturnedKeyMaterial = &sout;
            skm.mechanism = CKM_SSL3_KEY_AND_MAC_DERIVE;
            skm.pParameter = &skp;
            skm.ulParameterLen = sizeof(skp);
            rv = f->C_DeriveKey(sess, &skm, smst, skdtmpl, 5, isProxy ? &skph : NULL);
            CHECKC(rv == CKR_OK, "ssl3 keymat derives");
            CHECKC(sout.hClientMacSecret != 0 && sout.hServerMacSecret != 0 &&
                       sout.hClientKey != 0 && sout.hServerKey != 0,
                   "ssl3 four keys returned");
            /* v0.2.0: embedded handles mapped (see tls12). */
            skg[0].ulValueLen = sizeof(skgot);
            rv = f->C_GetAttributeValue(sess, sout.hClientMacSecret, skg, 1);
            sok = rv == CKR_OK && skg[0].ulValueLen == 16 &&
                  memcmp(skgot, scm, 16) == 0;
            CHECKC(sok, "ssl3 client mac matches KAT");
            skg[0].ulValueLen = sizeof(skgot);
            rv = f->C_GetAttributeValue(sess, sout.hServerMacSecret, skg, 1);
            sok = rv == CKR_OK && skg[0].ulValueLen == 16 &&
                  memcmp(skgot, ssm, 16) == 0;
            CHECKC(sok, "ssl3 server mac matches KAT");
            skg[0].ulValueLen = sizeof(skgot);
            rv = f->C_GetAttributeValue(sess, sout.hClientKey, skg, 1);
            sok = rv == CKR_OK && skg[0].ulValueLen == 16 &&
                  memcmp(skgot, sck, 16) == 0;
            CHECKC(sok, "ssl3 client key matches KAT");
            skg[0].ulValueLen = sizeof(skgot);
            rv = f->C_GetAttributeValue(sess, sout.hServerKey, skg, 1);
            sok = rv == CKR_OK && skg[0].ulValueLen == 16 &&
                  memcmp(skgot, ssk, 16) == 0;
            CHECKC(sok, "ssl3 server key matches KAT");
            CHECKC(memcmp(skivc, svc, 16) == 0, "ssl3 client IV matches KAT");
            CHECKC(memcmp(skivs, svs, 16) == 0, "ssl3 server IV matches KAT");
            f->C_DestroyObject(sess, sout.hClientMacSecret);
            f->C_DestroyObject(sess, sout.hServerMacSecret);
            f->C_DestroyObject(sess, sout.hClientKey);
            f->C_DestroyObject(sess, sout.hServerKey);
          }
          {
            CK_BYTE smkey[16], smmsg[] = "test handshake data";
            CK_ULONG smbits;
            CK_MECHANISM smec;
            CK_BYTE smout[20];
            CK_ULONG smoutlen;
            CK_BYTE smd5[16] = {
              0xf8,0xad,0xc4,0xaa,0x29,0x94,0xad,0x22,
              0x96,0xec,0x75,0x9d,0x1a,0x32,0x1b,0x0b
            };
            CK_BYTE smsha[20] = {
              0xd5,0x0a,0xea,0xde,0xf9,0xad,0x76,0x78,
              0x02,0x8f,0x41,0x88,0xd0,0x59,0x89,0xfc,
              0x86,0x9e,0x57,0xca
            };
            CK_OBJECT_HANDLE smkeyh = 0;
            CK_ATTRIBUTE smkeyT[] = {
              { CKA_CLASS, &sseccls, sizeof(sseccls) },
              { CKA_KEY_TYPE, &sgenkt, sizeof(sgenkt) },
              { CKA_TOKEN, &sno, sizeof(sno) },
              { CKA_SIGN, &syes, sizeof(syes) },
              { CKA_VERIFY, &syes, sizeof(syes) },
              { CKA_VALUE, smkey, sizeof(smkey) },
            };
            for (si = 0; si < 16; si++) smkey[si] = (CK_BYTE)si;
            rv = f->C_CreateObject(sess, smkeyT, 6, &smkeyh);
            CHECKC(rv == CKR_OK && smkeyh != 0, "ssl3 mac key imports");
            smbits = 8; /* bytes */
            smec.mechanism = CKM_SSL3_MD5_MAC;
            smec.pParameter = &smbits;
            smec.ulParameterLen = sizeof(smbits);
            rv = f->C_SignInit(sess, &smec, smkeyh);
            CHECKC(rv == CKR_OK, "ssl3 md5 init ok");
            smoutlen = sizeof(smout);
            rv = f->C_Sign(sess, smmsg, sizeof(smmsg) - 1, smout, &smoutlen);
            CHECKC(rv == CKR_OK && smoutlen == 8 && memcmp(smout, smd5, 8) == 0,
                   "ssl3 md5 matches KAT bytes");
            smec.mechanism = CKM_SSL3_SHA1_MAC;
            rv = f->C_SignInit(sess, &smec, smkeyh);
            CHECKC(rv == CKR_OK, "ssl3 sha1 init ok");
            smoutlen = sizeof(smout);
            rv = f->C_Sign(sess, smmsg, sizeof(smmsg) - 1, smout, &smoutlen);
            CHECKC(rv == CKR_OK && smoutlen == 8 && memcmp(smout, smsha, 8) == 0,
                   "ssl3 sha1 matches KAT bytes");
            f->C_DestroyObject(sess, smkeyh);
            {
              CK_KEY_TYPE smaes = CKK_AES;
              smkeyT[1].pValue = &smaes;
              smkeyh = 0;
              rv = f->C_CreateObject(sess, smkeyT, 6, &smkeyh);
              CHECKC(rv == CKR_OK && smkeyh != 0, "aes key with sign imports");
              smec.mechanism = CKM_SSL3_MD5_MAC;
              CHECKC(f->C_SignInit(sess, &smec, smkeyh) ==
                     CKR_KEY_TYPE_INCONSISTENT, "ssl3 md5 refuses an aes key");
              CHECKC(f->C_VerifyInit(sess, &smec, smkeyh) ==
                     CKR_KEY_TYPE_INCONSISTENT, "ssl3 md5 verify refuses an aes key");
              smec.mechanism = CKM_SSL3_SHA1_MAC;
              CHECKC(f->C_SignInit(sess, &smec, smkeyh) ==
                     CKR_KEY_TYPE_INCONSISTENT, "ssl3 sha1 refuses an aes key");
              CHECKC(f->C_VerifyInit(sess, &smec, smkeyh) ==
                     CKR_KEY_TYPE_INCONSISTENT, "ssl3 sha1 verify refuses an aes key");
              f->C_DestroyObject(sess, smkeyh);
              smkeyT[1].pValue = &sgenkt;
            }
          }
          f->C_DestroyObject(sess, sbase);
          f->C_DestroyObject(sess, sdhb);
          f->C_DestroyObject(sess, smst);
        }
        {
          /* 11o serve quintet, both topologies: RSA-X9.31 raw and
           * SHA-1 rows roundtrip over a generated RSA-2048 pair
           * (off-rule digest lengths refuse
           * CKR_MECHANISM_INVALID); Poly1305 tags KAT-exact;
           * DH-PKCS parameter generation lands readable domain
           * parameters; EC extra-bits keygen mints a signing
           * pair. */
          CK_OBJECT_CLASS opcls = CKO_PUBLIC_KEY;
          CK_OBJECT_CLASS oscls = CKO_PRIVATE_KEY;
          CK_OBJECT_CLASS ockcls = CKO_SECRET_KEY;
          CK_OBJECT_CLASS odcls = CKO_DOMAIN_PARAMETERS;
          CK_KEY_TYPE orkt = CKK_RSA;
          CK_KEY_TYPE oect = CKK_EC;
          CK_KEY_TYPE opkt = CKK_POLY1305;
          CK_KEY_TYPE odht = CKK_DH;
          CK_ULONG obits = 2048;
          CK_ULONG oprm = 1024;
          CK_ULONG osub = 160;
          CK_BBOOL oyes = CK_TRUE, ono = CK_FALSE;
          CK_OBJECT_HANDLE opub = 0, opriv = 0, omkey = 0, oparm = 0;
          CK_OBJECT_HANDLE oepub = 0, oepriv = 0;
          CK_MECHANISM omm;
          CK_ULONG osiglen;
          CK_BYTE osig[512];
          CK_BYTE odig[32];
          CK_BYTE odig28[28];
          CK_BYTE opmsg[] = "Poly1305 KAT message, second vector";
          CK_BYTE opkey[32] = {
            0x60,0xae,0x20,0xbd,0x93,0x02,0xae,0xa3,0x4c,0xaf,0xbc,0x62,0x00,0x11,0xe1,0x7b,
            0x77,0x74,0xe9,0x77,0x64,0xb9,0xbb,0x6e,0x03,0x5f,0xfb,0x2b,0x8b,0x63,0xbe,0x9f
          };
          CK_BYTE optag[16] = {
            0xf7,0x0a,0x35,0x0e,0xd7,0x94,0xa7,0xe0,0x66,0x0b,0xba,0x76,0x38,0xf5,0xa6,0xd2
          };
          CK_BYTE ogot[16];
          CK_ATTRIBUTE opubT[] = {
            { CKA_CLASS, &opcls, sizeof(opcls) },
            { CKA_KEY_TYPE, &orkt, sizeof(orkt) },
            { CKA_MODULUS_BITS, &obits, sizeof(obits) },
            { CKA_TOKEN, &ono, sizeof(ono) },
            { CKA_VERIFY, &oyes, sizeof(oyes) }
          };
          CK_ATTRIBUTE oprivT[] = {
            { CKA_CLASS, &oscls, sizeof(oscls) },
            { CKA_KEY_TYPE, &orkt, sizeof(orkt) },
            { CKA_TOKEN, &ono, sizeof(ono) },
            { CKA_SIGN, &oyes, sizeof(oyes) }
          };
          CK_ATTRIBUTE omkT[] = {
            { CKA_CLASS, &ockcls, sizeof(ockcls) },
            { CKA_KEY_TYPE, &opkt, sizeof(opkt) },
            { CKA_TOKEN, &ono, sizeof(ono) },
            { CKA_SIGN, &oyes, sizeof(oyes) },
            { CKA_VERIFY, &oyes, sizeof(oyes) },
            { CKA_VALUE, opkey, sizeof(opkey) }
          };
          CK_ATTRIBUTE oparT[] = {
            { CKA_CLASS, &odcls, sizeof(odcls) },
            { CKA_KEY_TYPE, &odht, sizeof(odht) },
            { CKA_PRIME_BITS, &oprm, sizeof(oprm) },
            { CKA_SUBPRIME_BITS, &osub, sizeof(osub) },
            { CKA_TOKEN, &ono, sizeof(ono) }
          };
          CK_BYTE oprime[128];
          CK_ATTRIBUTE oget[] = { { CKA_PRIME, oprime, sizeof(oprime) } };
          static const CK_BYTE op256[] = {
            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
          };
          CK_ATTRIBUTE oepubT[] = {
            { CKA_CLASS, &opcls, sizeof(opcls) },
            { CKA_KEY_TYPE, &oect, sizeof(oect) },
            { CKA_EC_PARAMS, (CK_VOID_PTR)op256, sizeof(op256) },
            { CKA_TOKEN, &ono, sizeof(ono) },
            { CKA_VERIFY, &oyes, sizeof(oyes) }
          };
          CK_ATTRIBUTE oeprivT[] = {
            { CKA_CLASS, &oscls, sizeof(oscls) },
            { CKA_KEY_TYPE, &oect, sizeof(oect) },
            { CKA_TOKEN, &ono, sizeof(ono) },
            { CKA_SIGN, &oyes, sizeof(oyes) }
          };
          int oi;
          for (oi = 0; oi < 32; oi++) odig[oi] = (CK_BYTE)(oi * 7 + 1);
          for (oi = 0; oi < 28; oi++) odig28[oi] = (CK_BYTE)oi;
          omm.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;
          omm.pParameter = NULL_PTR;
          omm.ulParameterLen = 0;
          rv = f->C_GenerateKeyPair(sess, &omm, opubT, 5, oprivT, 4, &opub, &opriv);
          CHECKC(rv == CKR_OK && opub != 0 && opriv != 0, "x931 RSA pair mints");
          omm.mechanism = CKM_RSA_X9_31;
          omm.pParameter = NULL_PTR;
          omm.ulParameterLen = 0;
          rv = f->C_SignInit(sess, &omm, opriv);
          CHECKC(rv == CKR_OK, "x931 raw init ok");
          osiglen = sizeof(osig);
          rv = f->C_Sign(sess, odig, sizeof(odig), osig, &osiglen);
          CHECKC(rv == CKR_OK && osiglen == 256, "x931 raw signs 256 bytes");
          rv = f->C_VerifyInit(sess, &omm, opub);
          CHECKC(rv == CKR_OK, "x931 raw verify-init ok");
          rv = f->C_Verify(sess, odig, sizeof(odig), osig, osiglen);
          CHECKC(rv == CKR_OK, "x931 raw roundtrips");
          osig[0] ^= 0x01;
          rv = f->C_VerifyInit(sess, &omm, opub);
          CHECKC(rv == CKR_OK, "x931 tampered verify-init ok");
          rv = f->C_Verify(sess, odig, sizeof(odig), osig, osiglen);
          CHECKC(rv == CKR_SIGNATURE_INVALID, "x931 tampered fails");
          osig[0] ^= 0x01;
          {
            /* The standard's input: digest plus hash identifier. */
            CK_BYTE otrail[33];
            CK_BYTE osig2[512];
            CK_ULONG osig2len = sizeof(osig2);
            memcpy(otrail, odig, sizeof(odig));
            otrail[32] = 0x34;
            rv = f->C_SignInit(sess, &omm, opriv);
            CHECKC(rv == CKR_OK, "x931 trailer init ok");
            rv = f->C_Sign(sess, otrail, sizeof(otrail), osig2, &osig2len);
            CHECKC(rv == CKR_OK && osig2len == osiglen &&
                   memcmp(osig, osig2, osiglen) == 0,
                   "x931 trailer form signs like the bare digest");
          }
          rv = f->C_SignInit(sess, &omm, opriv);
          CHECKC(rv == CKR_OK, "x931 28-byte init ok");
          osiglen = sizeof(osig);
          rv = f->C_Sign(sess, odig28, sizeof(odig28), osig, &osiglen);
          CHECKC(rv == CKR_DATA_LEN_RANGE, "x931 28-byte digest refused");
          {
            CK_BYTE obad[34];
            memset(obad, 0x42, sizeof(obad));
            rv = f->C_SignInit(sess, &omm, opriv);
            CHECKC(rv == CKR_OK, "x931 long input init ok");
            osiglen = sizeof(osig);
            rv = f->C_Sign(sess, obad, 34, osig, &osiglen);
            CHECKC(rv == CKR_DATA_LEN_RANGE, "x931 34-byte input refused");
            /* 32 digest bytes followed by another hash's identifier. */
            obad[32] = 0x33;
            rv = f->C_SignInit(sess, &omm, opriv);
            CHECKC(rv == CKR_OK, "x931 wrong identifier init ok");
            osiglen = sizeof(osig);
            rv = f->C_Sign(sess, obad, 33, osig, &osiglen);
            CHECKC(rv == CKR_DATA_INVALID, "x931 wrong identifier refused");
            rv = f->C_VerifyInit(sess, &omm, opub);
            CHECKC(rv == CKR_OK, "x931 wrong identifier verify-init ok");
            rv = f->C_Verify(sess, obad, 33, osig, 256);
            CHECKC(rv == CKR_DATA_INVALID,
                   "x931 wrong identifier refused on verify");
          }
          omm.mechanism = CKM_SHA1_RSA_X9_31;
          rv = f->C_SignInit(sess, &omm, opriv);
          CHECKC(rv == CKR_OK, "x931 sha1 init ok");
          osiglen = sizeof(osig);
          rv = f->C_Sign(sess, odig, sizeof(odig), osig, &osiglen);
          CHECKC(rv == CKR_OK && osiglen == 256, "x931 sha1 signs");
          rv = f->C_VerifyInit(sess, &omm, opub);
          CHECKC(rv == CKR_OK, "x931 sha1 verify-init ok");
          rv = f->C_Verify(sess, odig, sizeof(odig), osig, osiglen);
          CHECKC(rv == CKR_OK, "x931 sha1 roundtrips");
          rv = f->C_CreateObject(sess, omkT, 6, &omkey);
          CHECKC(rv == CKR_OK && omkey != 0, "poly1305 key imports");
          omm.mechanism = CKM_POLY1305; /* NULL params: P11C-009 pins accept */
          rv = f->C_SignInit(sess, &omm, omkey);
          CHECKC(rv == CKR_OK, "poly1305 init ok");
          osiglen = sizeof(osig);
          rv = f->C_Sign(sess, opmsg, sizeof(opmsg) - 1, osig, &osiglen);
          CHECKC(rv == CKR_OK && osiglen == 16 && memcmp(osig, optag, 16) == 0,
                 "poly1305 matches KAT bytes");
          rv = f->C_VerifyInit(sess, &omm, omkey);
          CHECKC(rv == CKR_OK, "poly1305 verify-init ok");
          rv = f->C_Verify(sess, opmsg, sizeof(opmsg) - 1, optag, 16);
          CHECKC(rv == CKR_OK, "poly1305 verifies KAT");
          ogot[0] = optag[0] ^ 0x01;
          memcpy(ogot + 1, optag + 1, 15);
          rv = f->C_VerifyInit(sess, &omm, omkey);
          CHECKC(rv == CKR_OK, "poly1305 tampered verify-init ok");
          rv = f->C_Verify(sess, opmsg, sizeof(opmsg) - 1, ogot, 16);
          CHECKC(rv == CKR_SIGNATURE_INVALID, "poly1305 tampered fails");
          omm.mechanism = CKM_DH_PKCS_PARAMETER_GEN;
          rv = f->C_GenerateKey(sess, &omm, oparT, 5, &oparm);
          CHECKC(rv == CKR_OK && oparm != 0, "dh-pkcs params mint");
          oget[0].ulValueLen = sizeof(oprime);
          rv = f->C_GetAttributeValue(sess, oparm, oget, 1);
          CHECKC(rv == CKR_OK && oget[0].ulValueLen == 128,
                 "dh-pkcs prime reads 128 bytes");
          omm.mechanism = CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS;
          rv = f->C_GenerateKeyPair(sess, &omm, oepubT, 5, oeprivT, 4, &oepub, &oepriv);
          CHECKC(rv == CKR_OK && oepub != 0 && oepriv != 0 && oepub != oepriv,
                 "ec extra-bits pair mints");
          omm.mechanism = CKM_ECDSA_SHA256;
          rv = f->C_SignInit(sess, &omm, oepriv);
          CHECKC(rv == CKR_OK, "ec extra-bits signs");
          osiglen = sizeof(osig);
          rv = f->C_Sign(sess, odig, sizeof(odig), osig, &osiglen);
          CHECKC(rv == CKR_OK && osiglen == 64, "ec extra-bits sig length");
          f->C_DestroyObject(sess, opub);
          f->C_DestroyObject(sess, opriv);
          f->C_DestroyObject(sess, omkey);
          f->C_DestroyObject(sess, oparm);
          f->C_DestroyObject(sess, oepub);
          f->C_DestroyObject(sess, oepriv);
        }
        {
          /* 11p legacy serve set, both topologies: RC2 rows through
           * the native CK_RC2_PARAMS / CK_RC2_CBC_PARAMS structs
           * (effective-bits word translated LE->canonical at the
           * FFI); DES-ECB FIPS anchor; RC4 RSA anchor; DES-CFB8
           * cross-checked pin; and the six CBC_PAD oracle vectors
           * (pad framing over the shared CBC specs). Bad RC2
           * effective bits and mistimed images refuse
           * CKR_MECHANISM_PARAM_INVALID at init (PKCS#11 v3.1
           * section 5.1.6: invalid mechanism parameters). */
          CK_OBJECT_CLASS qckcls = CKO_SECRET_KEY;
          CK_KEY_TYPE qdes = CKK_DES, qrc2 = CKK_RC2, qrc4 = CKK_RC4;
          CK_KEY_TYPE qcast = CKK_CAST128, qidea = CKK_IDEA;
          CK_KEY_TYPE qseed = CKK_SEED, qbf = CKK_BLOWFISH;
          CK_KEY_TYPE qc40 = CKK_CAST, qc80 = CKK_CAST3;
          CK_BBOOL qyes = CK_TRUE, qno = CK_FALSE;
          CK_OBJECT_HANDLE qdesF = 0, qdesP = 0, qrc2k = 0, qrc4k = 0;
          CK_OBJECT_HANDLE qcastk = 0, qideak = 0, qseedk = 0, qbfk = 0;
          CK_OBJECT_HANDLE qc40k = 0, qc80k = 0;
          CK_OBJECT_HANDLE qdesC = 0;
          CK_MECHANISM qm;
          CK_ULONG qlen;
          CK_BYTE qout[64];
          CK_BYTE qdesFipsK[8] = { 0x13,0x34,0x57,0x79,0x9b,0xbc,0xdf,0xf1 };
          CK_BYTE qdesFipsP[8] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef };
          CK_BYTE qdesFipsC[8] = { 0x85,0xe8,0x13,0x54,0x0f,0x0a,0xb4,0x05 };
          CK_BYTE qdesPadK[8] = { 0x54,0x0b,0x31,0x6b,0x5c,0xd4,0x17,0xe5 };
          CK_BYTE qdesPadI[8] = { 0x05,0x52,0xd6,0x68,0xd3,0x31,0x95,0x83 };
          CK_BYTE qdesPadP[15] = { 0xc6,0x87,0x00,0x7e,0xd5,0x97,0x2d,0xe9,
                                   0xe3,0x1b,0x5a,0xa7,0x74,0x53,0x68 };
          CK_BYTE qdesPadC[16] = { 0xcc,0xfe,0xc8,0xfe,0x28,0xd5,0x82,0x8e,
                                   0x52,0x34,0x0c,0x1a,0xa4,0x45,0xfc,0x61 };
          CK_BYTE qrc2K[16] = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
                                0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f };
          CK_BYTE qrc2I[8] = { 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08 };
          CK_BYTE qrc2EcbP[8] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef };
          CK_BYTE qrc2EcbC[8] = { 0xc1,0xde,0x66,0x97,0x2a,0x5e,0xfb,0x2b };
          CK_BYTE qrc2CbcP[16] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
                                   0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10 };
          CK_BYTE qrc2CbcC[16] = { 0x5d,0xc0,0x6d,0xb7,0xaf,0xa1,0x89,0x6a,
                                   0xa2,0xc2,0x6c,0x09,0x63,0x09,0xb4,0xbf };
          CK_BYTE qrc2PadP[9] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x00 };
          CK_BYTE qrc2PadC[16] = { 0x5d,0xc0,0x6d,0xb7,0xaf,0xa1,0x89,0x6a,
                                   0xd3,0x8f,0xbf,0xa9,0xfe,0x21,0x5a,0xb3 };
          CK_BYTE qrc4P[] = "Plaintext";
          CK_BYTE qrc4C[9] = { 0xbb,0xf3,0x16,0xe8,0xd9,0x40,0xaf,0x0a,0xd3 };
          CK_BYTE qcastK[16] = { 0x01,0x23,0x45,0x67,0x12,0x34,0x56,0x78,
                                 0x23,0x45,0x67,0x89,0x34,0x56,0x78,0x9a };
          CK_BYTE qcastI[8] = { 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08 };
          CK_BYTE qcastP[9] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x00 };
          CK_BYTE qcastC[16] = { 0xc5,0xaa,0x82,0xa2,0xa6,0xc9,0x7d,0x5c,
                                 0xe4,0x8c,0x18,0xe4,0xfb,0xda,0x3d,0x5d };
          CK_BYTE qideaK[16] = { 0x1f,0x8e,0x49,0x73,0x95,0x3f,0x3f,0xb0,
                                 0xbd,0x6b,0x16,0x66,0x2e,0x9a,0x3c,0x17 };
          CK_BYTE qideaI[8] = { 0x2f,0xe2,0xb3,0x33,0xce,0xda,0x8f,0x98 };
          CK_BYTE qideaP[15] = { 0x45,0xcf,0x12,0x96,0x4f,0xc8,0x24,0xab,
                                 0x76,0x61,0x6a,0xe2,0xf4,0xbf,0x08 };
          CK_BYTE qideaC[16] = { 0x2c,0xb1,0x0d,0x22,0xac,0x22,0xa3,0x75,
                                 0x55,0x03,0x2f,0x85,0xbc,0x5d,0x38,0x06 };
          CK_BYTE qseedK[16] = { 0x42,0x83,0x47,0xc5,0x86,0x3b,0xd4,0x34,
                                 0x8f,0x1e,0x9e,0x2f,0xec,0x80,0x85,0x13 };
          CK_BYTE qseedI[16] = { 0x86,0x22,0xf0,0x29,0x10,0x38,0xb9,0xf3,
                                 0x42,0x17,0x73,0x2a,0x92,0x69,0x7c,0x8e };
          CK_BYTE qseedP[15] = { 0xae,0x96,0xf5,0x5b,0xe2,0xbf,0x3c,0xae,
                                 0xef,0x84,0x8d,0xda,0x2e,0x20,0x0a };
          CK_BYTE qseedC[16] = { 0x19,0x9c,0xa4,0x2d,0xab,0x51,0x8b,0xf9,
                                 0xf9,0x60,0x5f,0x89,0x2c,0x3d,0x56,0x7a };
          CK_BYTE qc40K[5] = { 0x01,0x23,0x45,0x67,0x12 };
          CK_BYTE qc40EcbP[8] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef };
          CK_BYTE qc40EcbC[8] = { 0x7a,0xc8,0x16,0xd1,0x6e,0x9b,0x30,0x2e };
          CK_BYTE qc40I[8] = { 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08 };
          CK_BYTE qc40CbcP[16] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
                                   0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10 };
          CK_BYTE qc40CbcC[16] = { 0x43,0x60,0xa2,0xe6,0xae,0x5a,0x42,0x92,
                                   0xdb,0x4e,0xd4,0x77,0x76,0xa1,0x38,0x28 };
          CK_BYTE qc80K[10] = { 0x01,0x23,0x45,0x67,0x12,0x34,0x56,0x78,0x23,0x45 };
          CK_BYTE qc80EcbC[8] = { 0xeb,0x6a,0x71,0x1a,0x2c,0x02,0x27,0x1b };
          CK_BYTE qc80CbcC[16] = { 0x1f,0xad,0x40,0xc9,0x5b,0x8a,0x7e,0xa6,
                                   0x98,0xf2,0x76,0xf3,0x0c,0x2b,0x92,0x2a };
          CK_BYTE qbfK[8] = { 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00 };
          CK_BYTE qbfI[8] = { 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00 };
          CK_BYTE qbfP[7] = { 0x00,0x00,0x00,0x00,0x00,0x00,0x00 };
          CK_BYTE qbfC[8] = { 0x64,0xed,0x06,0x57,0x57,0x51,0x1f,0xa7 };
          CK_BYTE qcfbK[8] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef };
          CK_BYTE qcfbI[8] = { 0x12,0x34,0x56,0x78,0x90,0xab,0xcd,0xef };
          CK_BYTE qcfbP[8] = { 'N','o','w',' ','i','s',' ','t' };
          CK_BYTE qcfbC[8] = { 0xf3,0x1f,0xda,0x07,0x01,0x14,0x62,0xee };
          CK_RC2_CBC_PARAMS qrc2cb;
          CK_RC2_PARAMS qrc2ecb = 128;
          CK_RC2_CBC_PARAMS qrc2bad;
          CK_ATTRIBUTE qdesFT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qdes, sizeof(qdes) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qdesFipsK, sizeof(qdesFipsK) }
          };
          CK_ATTRIBUTE qdesPT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qdes, sizeof(qdes) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qdesPadK, sizeof(qdesPadK) }
          };
          CK_ATTRIBUTE qrc2T[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qrc2, sizeof(qrc2) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qrc2K, sizeof(qrc2K) }
          };
          CK_ATTRIBUTE qrc4T[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qrc4, sizeof(qrc4) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, "Key", 3 }
          };
          CK_ATTRIBUTE qcastT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qcast, sizeof(qcast) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qcastK, sizeof(qcastK) }
          };
          CK_ATTRIBUTE qideaT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qidea, sizeof(qidea) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qideaK, sizeof(qideaK) }
          };
          CK_ATTRIBUTE qc40T[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qc40, sizeof(qc40) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qc40K, sizeof(qc40K) }
          };
          /* The 80-bit RFC 2144 key: too long for CAST3. */
          CK_ATTRIBUTE qc80T[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qcast, sizeof(qcast) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qc80K, sizeof(qc80K) }
          };
          CK_ATTRIBUTE qseedT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qseed, sizeof(qseed) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qseedK, sizeof(qseedK) }
          };
          CK_ATTRIBUTE qbfT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qbf, sizeof(qbf) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qbfK, sizeof(qbfK) }
          };
          CK_ATTRIBUTE qcfbT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qdes, sizeof(qdes) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qcfbK, sizeof(qcfbK) }
          };
          rv = f->C_CreateObject(sess, qdesFT, 6, &qdesF);
          CHECKC(rv == CKR_OK && qdesF != 0, "des key imports");
          rv = f->C_CreateObject(sess, qdesPT, 6, &qdesP);
          CHECKC(rv == CKR_OK && qdesP != 0, "des pad key imports");
          rv = f->C_CreateObject(sess, qrc2T, 6, &qrc2k);
          CHECKC(rv == CKR_OK && qrc2k != 0, "rc2 key imports");
          rv = f->C_CreateObject(sess, qrc4T, 6, &qrc4k);
          CHECKC(rv == CKR_OK && qrc4k != 0, "rc4 key imports");
          rv = f->C_CreateObject(sess, qcastT, 6, &qcastk);
          CHECKC(rv == CKR_OK && qcastk != 0, "cast128 key imports");
          rv = f->C_CreateObject(sess, qc40T, 6, &qc40k);
          CHECKC(rv == CKR_OK && qc40k != 0, "cast key imports");
          rv = f->C_CreateObject(sess, qc80T, 6, &qc80k);
          CHECKC(rv == CKR_OK && qc80k != 0, "80-bit cast128 key imports");
          rv = f->C_CreateObject(sess, qideaT, 6, &qideak);
          CHECKC(rv == CKR_OK && qideak != 0, "idea key imports");
          rv = f->C_CreateObject(sess, qseedT, 6, &qseedk);
          CHECKC(rv == CKR_OK && qseedk != 0, "seed key imports");
          rv = f->C_CreateObject(sess, qbfT, 6, &qbfk);
          CHECKC(rv == CKR_OK && qbfk != 0, "blowfish key imports");
          rv = f->C_CreateObject(sess, qcfbT, 6, &qdesC);
          CHECKC(rv == CKR_OK && qdesC != 0, "des cfb key imports");
          qm.mechanism = CKM_DES_ECB;
          qm.pParameter = NULL_PTR;
          qm.ulParameterLen = 0;
          rv = f->C_EncryptInit(sess, &qm, qdesF);
          CHECKC(rv == CKR_OK, "des-ecb init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qdesFipsP, sizeof(qdesFipsP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 8 && memcmp(qout, qdesFipsC, 8) == 0,
                 "des-ecb FIPS KAT");
          qm.mechanism = CKM_DES_CBC_PAD;
          qm.pParameter = qdesPadI;
          qm.ulParameterLen = sizeof(qdesPadI);
          rv = f->C_EncryptInit(sess, &qm, qdesP);
          CHECKC(rv == CKR_OK, "des-cbc-pad init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qdesPadP, sizeof(qdesPadP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qdesPadC, 16) == 0,
                 "des-cbc-pad oracle KAT");
          rv = f->C_DecryptInit(sess, &qm, qdesP);
          CHECKC(rv == CKR_OK, "des-cbc-pad decrypt-init ok");
          qlen = sizeof(qout);
          rv = f->C_Decrypt(sess, qdesPadC, sizeof(qdesPadC), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 15 && memcmp(qout, qdesPadP, 15) == 0,
                 "des-cbc-pad decrypt recovers");
          qm.mechanism = CKM_DES_CFB8;
          qm.pParameter = qcfbI;
          qm.ulParameterLen = sizeof(qcfbI);
          rv = f->C_EncryptInit(sess, &qm, qdesC);
          CHECKC(rv == CKR_OK, "des-cfb8 init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qcfbP, sizeof(qcfbP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 8 && memcmp(qout, qcfbC, 8) == 0,
                 "des-cfb8 cross-checked KAT");
          qrc2cb.ulEffectiveBits = 128;
          memcpy(qrc2cb.iv, qrc2I, 8);
          qm.mechanism = CKM_RC2_CBC;
          qm.pParameter = &qrc2cb;
          qm.ulParameterLen = sizeof(qrc2cb);
          rv = f->C_EncryptInit(sess, &qm, qrc2k);
          CHECKC(rv == CKR_OK, "rc2-cbc init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qrc2CbcP, sizeof(qrc2CbcP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qrc2CbcC, 16) == 0,
                 "rc2-cbc oracle KAT");
          rv = f->C_DecryptInit(sess, &qm, qrc2k);
          CHECKC(rv == CKR_OK, "rc2-cbc decrypt-init ok");
          qlen = sizeof(qout);
          rv = f->C_Decrypt(sess, qrc2CbcC, sizeof(qrc2CbcC), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qrc2CbcP, 16) == 0,
                 "rc2-cbc decrypt recovers");
          qm.mechanism = CKM_RC2_ECB;
          qm.pParameter = &qrc2ecb;
          qm.ulParameterLen = sizeof(qrc2ecb);
          rv = f->C_EncryptInit(sess, &qm, qrc2k);
          CHECKC(rv == CKR_OK, "rc2-ecb init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qrc2EcbP, sizeof(qrc2EcbP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 8 && memcmp(qout, qrc2EcbC, 8) == 0,
                 "rc2-ecb oracle KAT");
          {
            /* Multi-part RC2 keeps its effective-bits parameter
             * across updates and matches the one-shot vectors. */
            struct {
              CK_MECHANISM_TYPE mech;
              void *param; CK_ULONG paramLen;
              const CK_BYTE *pt; CK_ULONG ptLen;
              const CK_BYTE *ct; CK_ULONG ctLen;
            } rc2[] = {
              { CKM_RC2_CBC, &qrc2cb, sizeof(qrc2cb),
                qrc2CbcP, sizeof(qrc2CbcP), qrc2CbcC, sizeof(qrc2CbcC) },
              { CKM_RC2_CBC_PAD, &qrc2cb, sizeof(qrc2cb),
                qrc2PadP, sizeof(qrc2PadP), qrc2PadC, sizeof(qrc2PadC) },
              { CKM_RC2_ECB, &qrc2ecb, sizeof(qrc2ecb),
                NULL, 16, NULL, 16 },
            };
            CK_BYTE twoP[16], twoC[16];
            size_t ri;
            memcpy(twoP, qrc2EcbP, 8);
            memcpy(twoP + 8, qrc2EcbP, 8);
            memcpy(twoC, qrc2EcbC, 8);
            memcpy(twoC + 8, qrc2EcbC, 8);
            rc2[2].pt = twoP;
            rc2[2].ct = twoC;
            for (ri = 0; ri < sizeof(rc2) / sizeof(rc2[0]); ri++) {
              int dec;
              for (dec = 0; dec < 2; dec++) {
                const CK_BYTE *in = dec ? rc2[ri].ct : rc2[ri].pt;
                const CK_BYTE *want = dec ? rc2[ri].pt : rc2[ri].ct;
                CK_ULONG inLen = dec ? rc2[ri].ctLen : rc2[ri].ptLen;
                CK_ULONG wantLen = dec ? rc2[ri].ptLen : rc2[ri].ctLen;
                CK_ULONG done = 0, off = 0, n;
                qm.mechanism = rc2[ri].mech;
                qm.pParameter = rc2[ri].param;
                qm.ulParameterLen = rc2[ri].paramLen;
                rv = dec ? f->C_DecryptInit(sess, &qm, qrc2k)
                         : f->C_EncryptInit(sess, &qm, qrc2k);
                CHECKC(rv == CKR_OK, "rc2 multipart init");
                while (off < inLen) {
                  CK_ULONG part = inLen - off < 8 ? inLen - off : 8;
                  n = sizeof(qout) - done;
                  rv = dec ? f->C_DecryptUpdate(sess, (CK_BYTE_PTR) in + off,
                                                part, qout + done, &n)
                           : f->C_EncryptUpdate(sess, (CK_BYTE_PTR) in + off,
                                                part, qout + done, &n);
                  CHECKC(rv == CKR_OK, "rc2 multipart update");
                  if (rv != CKR_OK) break;
                  off += part;
                  done += n;
                }
                if (rv != CKR_OK) continue;
                n = sizeof(qout) - done;
                rv = dec ? f->C_DecryptFinal(sess, qout + done, &n)
                         : f->C_EncryptFinal(sess, qout + done, &n);
                CHECKC(rv == CKR_OK && done + n == wantLen &&
                       memcmp(qout, want, wantLen) == 0,
                       "rc2 multipart matches one-shot");
              }
            }
          }
          qm.mechanism = CKM_RC2_CBC_PAD;
          qm.pParameter = &qrc2cb;
          qm.ulParameterLen = sizeof(qrc2cb);
          rv = f->C_EncryptInit(sess, &qm, qrc2k);
          CHECKC(rv == CKR_OK, "rc2-cbc-pad init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qrc2PadP, sizeof(qrc2PadP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qrc2PadC, 16) == 0,
                 "rc2-cbc-pad oracle KAT");
          qrc2bad.ulEffectiveBits = 0;
          memcpy(qrc2bad.iv, qrc2I, 8);
          qm.mechanism = CKM_RC2_CBC;
          qm.pParameter = &qrc2bad;
          qm.ulParameterLen = sizeof(qrc2bad);
          rv = f->C_EncryptInit(sess, &qm, qrc2k);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "rc2 zero bits refused");
          qm.pParameter = &qrc2ecb;
          qm.ulParameterLen = sizeof(qrc2ecb);
          rv = f->C_EncryptInit(sess, &qm, qrc2k);
          if (!isProxy) {
            CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "rc2-cbc word-only image refused");
          } else {
            /* Init params are forwarded to the backend, whose
             * MECHANISM_PARAM_INVALID (section 5.1.6) surfaces unchanged. */
            CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                   "proxied rc2-cbc word-only image surfaces backend PARAM_INVALID");
          }
          qm.mechanism = CKM_RC4;
          qm.pParameter = NULL_PTR;
          qm.ulParameterLen = 0;
          rv = f->C_EncryptInit(sess, &qm, qrc4k);
          CHECKC(rv == CKR_OK, "rc4 init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qrc4P, sizeof(qrc4P) - 1, qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 9 && memcmp(qout, qrc4C, 9) == 0,
                 "rc4 RSA KAT");
          qm.mechanism = CKM_CAST128_CBC_PAD;
          qm.pParameter = qcastI;
          qm.ulParameterLen = sizeof(qcastI);
          rv = f->C_EncryptInit(sess, &qm, qcastk);
          CHECKC(rv == CKR_OK, "cast128-cbc-pad init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qcastP, sizeof(qcastP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qcastC, 16) == 0,
                 "cast128-cbc-pad oracle KAT");
          /* 11r CAST/CAST3: RFC 2144 Appendix B ECB anchors plus
           * CBC vectors cross-checked against the pinned provider. */
          qm.mechanism = CKM_CAST_ECB;
          qm.pParameter = NULL_PTR;
          qm.ulParameterLen = 0;
          rv = f->C_EncryptInit(sess, &qm, qc40k);
          CHECKC(rv == CKR_OK, "cast-ecb init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qc40EcbP, sizeof(qc40EcbP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 8 && memcmp(qout, qc40EcbC, 8) == 0,
                 "cast-ecb RFC 2144 KAT");
          qm.mechanism = CKM_CAST_CBC;
          qm.pParameter = qc40I;
          qm.ulParameterLen = sizeof(qc40I);
          rv = f->C_EncryptInit(sess, &qm, qc40k);
          CHECKC(rv == CKR_OK, "cast-cbc init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qc40CbcP, sizeof(qc40CbcP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qc40CbcC, 16) == 0,
                 "cast-cbc provider KAT");
          qm.mechanism = CKM_CAST128_ECB;
          qm.pParameter = NULL_PTR;
          qm.ulParameterLen = 0;
          rv = f->C_EncryptInit(sess, &qm, qc80k);
          CHECKC(rv == CKR_OK, "cast128-ecb-80 init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qc40EcbP, sizeof(qc40EcbP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 8 && memcmp(qout, qc80EcbC, 8) == 0,
                 "cast128-ecb-80 RFC 2144 KAT");
          qm.mechanism = CKM_CAST128_CBC;
          qm.pParameter = qc40I;
          qm.ulParameterLen = sizeof(qc40I);
          rv = f->C_EncryptInit(sess, &qm, qc80k);
          CHECKC(rv == CKR_OK, "cast128-cbc-80 init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qc40CbcP, sizeof(qc40CbcP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qc80CbcC, 16) == 0,
                 "cast128-cbc-80 provider KAT");
          {
            /* The standard's key range: a generated 8-byte key
             * serves both families, a 1-byte one too; other lengths
             * are refused at init. */
            static const struct {
              CK_MECHANISM_TYPE gen, cbc;
              CK_ULONG len;
            } legs[] = { { CKM_CAST_KEY_GEN, CKM_CAST_CBC, 8 },
                         { CKM_CAST3_KEY_GEN, CKM_CAST3_CBC, 8 },
                         { CKM_CAST3_KEY_GEN, CKM_CAST3_CBC, 1 } };
            CK_BYTE wide[16] = { 0 };
            CK_OBJECT_HANDLE qwide = 0;
            CK_ATTRIBUTE wideT[] = {
              { CKA_CLASS, &qckcls, sizeof(qckcls) },
              { CKA_KEY_TYPE, &qc80, sizeof(qc80) },
              { CKA_TOKEN, &qno, sizeof(qno) },
              { CKA_VALUE, wide, sizeof(wide) },
              { CKA_ENCRYPT, &qyes, sizeof(qyes) },
              { CKA_DECRYPT, &qyes, sizeof(qyes) },
            };
            size_t li;
            qm.pParameter = qc40I;
            qm.ulParameterLen = sizeof(qc40I);
            for (li = 0; li < sizeof(legs) / sizeof(legs[0]); li++) {
              CK_OBJECT_HANDLE qg = 0;
              CK_ULONG glen = legs[li].len;
              CK_BYTE back[16];
              CK_ULONG backLen = sizeof(back);
              CK_ATTRIBUTE genT[] = {
                { CKA_VALUE_LEN, &glen, sizeof(glen) },
                { CKA_TOKEN, &qno, sizeof(qno) },
                { CKA_ENCRYPT, &qyes, sizeof(qyes) },
                { CKA_DECRYPT, &qyes, sizeof(qyes) },
              };
              qm.mechanism = legs[li].gen;
              qm.pParameter = NULL_PTR;
              qm.ulParameterLen = 0;
              rv = f->C_GenerateKey(sess, &qm, genT, 4, &qg);
              CHECKC(rv == CKR_OK && qg != 0, "cast keygen in range");
              qm.mechanism = legs[li].cbc;
              qm.pParameter = qc40I;
              qm.ulParameterLen = sizeof(qc40I);
              rv = f->C_EncryptInit(sess, &qm, qg);
              CHECKC(rv == CKR_OK, "cast generated key init");
              qlen = sizeof(qout);
              rv = f->C_Encrypt(sess, qc40CbcP, sizeof(qc40CbcP), qout, &qlen);
              CHECKC(rv == CKR_OK && qlen == 16, "cast generated key encrypts");
              rv = f->C_DecryptInit(sess, &qm, qg);
              CHECKC(rv == CKR_OK, "cast generated key decrypt init");
              rv = f->C_Decrypt(sess, qout, qlen, back, &backLen);
              CHECKC(rv == CKR_OK && backLen == 16 &&
                     memcmp(back, qc40CbcP, 16) == 0,
                     "cast generated key roundtrips");
              f->C_DestroyObject(sess, qg);
            }
            rv = f->C_CreateObject(sess, wideT, 6, &qwide);
            CHECKC(rv == CKR_OK && qwide != 0, "16-byte cast3 key imports");
            qm.mechanism = CKM_CAST3_CBC;
            rv = f->C_EncryptInit(sess, &qm, qwide);
            CHECKC(rv == CKR_KEY_SIZE_RANGE, "cast3 16-byte encrypt refused");
            rv = f->C_DecryptInit(sess, &qm, qwide);
            CHECKC(rv == CKR_KEY_SIZE_RANGE, "cast3 16-byte decrypt refused");
            f->C_DestroyObject(sess, qwide);
          }
          qm.mechanism = CKM_IDEA_CBC_PAD;
          qm.pParameter = qideaI;
          qm.ulParameterLen = sizeof(qideaI);
          rv = f->C_EncryptInit(sess, &qm, qideak);
          CHECKC(rv == CKR_OK, "idea-cbc-pad init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qideaP, sizeof(qideaP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qideaC, 16) == 0,
                 "idea-cbc-pad oracle KAT");
          qm.mechanism = CKM_SEED_CBC_PAD;
          qm.pParameter = qseedI;
          qm.ulParameterLen = sizeof(qseedI);
          rv = f->C_EncryptInit(sess, &qm, qseedk);
          CHECKC(rv == CKR_OK, "seed-cbc-pad init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qseedP, sizeof(qseedP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qseedC, 16) == 0,
                 "seed-cbc-pad oracle KAT");
          qm.mechanism = CKM_BLOWFISH_CBC_PAD;
          qm.pParameter = qbfI;
          qm.ulParameterLen = sizeof(qbfI);
          rv = f->C_EncryptInit(sess, &qm, qbfk);
          CHECKC(rv == CKR_OK, "blowfish-cbc-pad init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qbfP, sizeof(qbfP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 8 && memcmp(qout, qbfC, 8) == 0,
                 "blowfish-cbc-pad oracle KAT");
          f->C_DestroyObject(sess, qdesF);
          f->C_DestroyObject(sess, qdesP);
          f->C_DestroyObject(sess, qdesC);
          f->C_DestroyObject(sess, qrc2k);
          f->C_DestroyObject(sess, qrc4k);
          f->C_DestroyObject(sess, qcastk);
          f->C_DestroyObject(sess, qc40k);
          f->C_DestroyObject(sess, qc80k);
          f->C_DestroyObject(sess, qideak);
          f->C_DestroyObject(sess, qseedk);
          f->C_DestroyObject(sess, qbfk);
        }
        {
          /* SP800-108 counter with one additional key: the
           * primary and the additional handle both land,
           * each from its own PRF output. */
          CK_BYTE klabel[8] = { 'l', 'a', 'b', 'e', 'l', 0, 0, 0 };
          CK_SP800_108_KDF_PARAMS sp;
          CK_PRF_DATA_PARAM sdp[5];
          CK_SP800_108_COUNTER_FORMAT scf;
          CK_SP800_108_DKM_LENGTH_FORMAT sdf;
          CK_BYTE ssep = 0;
          CK_BYTE sctx[8] = { 'c', 'o', 'n', 't', 'e', 'x', 't', 'x' };
          CK_ATTRIBUTE sattr[6];
          CK_ULONG sclass = CKO_SECRET_KEY;
          CK_KEY_TYPE saes = CKK_AES;
          CK_ULONG svlen = 16;
          CK_DERIVED_KEY sdk;
          CK_OBJECT_HANDLE spri = 0, sadd = 0;
          CK_BYTE saddv[16];
          CK_ATTRIBUTE saddg[] = { { CKA_VALUE, saddv, sizeof(saddv) } };
          CK_ATTRIBUTE spri_t[] = {
            { CKA_CLASS, &kseccls, sizeof(kseccls) },
            { CKA_KEY_TYPE, &kgenkt, sizeof(kgenkt) },
            { CKA_VALUE_LEN, &svlen, sizeof(svlen) },
            { CKA_TOKEN, &no, sizeof(no) },
            { CKA_SENSITIVE, &no, sizeof(no) },
            { CKA_EXTRACTABLE, &yes, sizeof(yes) },
          };
          scf.bLittleEndian = CK_FALSE;
          scf.ulWidthInBits = 32;
          sdf.dkmLengthMethod = CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS;
          sdf.bLittleEndian = CK_FALSE;
          sdf.ulWidthInBits = 32;
          sdp[0].type = CK_SP800_108_ITERATION_VARIABLE;
          sdp[0].pValue = &scf;
          sdp[0].ulValueLen = sizeof(scf);
          sdp[1].type = CK_SP800_108_BYTE_ARRAY;
          sdp[1].pValue = klabel;
          sdp[1].ulValueLen = sizeof(klabel);
          sdp[2].type = CK_SP800_108_BYTE_ARRAY;
          sdp[2].pValue = &ssep;
          sdp[2].ulValueLen = sizeof(ssep);
          sdp[3].type = CK_SP800_108_BYTE_ARRAY;
          sdp[3].pValue = sctx;
          sdp[3].ulValueLen = sizeof(sctx);
          sdp[4].type = CK_SP800_108_DKM_LENGTH;
          sdp[4].pValue = &sdf;
          sdp[4].ulValueLen = sizeof(sdf);
          sp.prfType = CKM_SHA256_HMAC;
          sp.ulNumberOfDataParams = 5;
          sp.pDataParams = sdp;
          sp.ulAdditionalDerivedKeys = 1;
          sp.pAdditionalDerivedKeys = &sdk;
          sattr[0].type = CKA_CLASS;
          sattr[0].pValue = &sclass;
          sattr[0].ulValueLen = sizeof(sclass);
          sattr[1].type = CKA_KEY_TYPE;
          sattr[1].pValue = &saes;
          sattr[1].ulValueLen = sizeof(saes);
          sattr[2].type = CKA_VALUE_LEN;
          sattr[2].pValue = &svlen;
          sattr[2].ulValueLen = sizeof(svlen);
          sattr[3].type = CKA_SENSITIVE;
          sattr[3].pValue = &no;
          sattr[3].ulValueLen = sizeof(no);
          sattr[4].type = CKA_EXTRACTABLE;
          sattr[4].pValue = &yes;
          sattr[4].ulValueLen = sizeof(yes);
          sattr[5].type = CKA_TOKEN;
          sattr[5].pValue = &no;
          sattr[5].ulValueLen = sizeof(no);
          sdk.pTemplate = sattr;
          sdk.ulAttributeCount = 6;
          sdk.phKey = &sadd;
          km.mechanism = CKM_SP800_108_COUNTER_KDF;
          km.pParameter = &sp;
          km.ulParameterLen = sizeof(sp);
          rv = f->C_DeriveKey(sess, &km, kbase, spri_t, 6, &spri);
          CHECKC(rv == CKR_OK && spri != 0 && sadd != 0, "sp800 additional handle lands");
          saddg[0].ulValueLen = sizeof(saddv);
          rv = f->C_GetAttributeValue(sess, sadd, saddg, 1);
          kok = rv == CKR_OK && saddg[0].ulValueLen == 16;
          CHECKC(kok, "sp800 additional key reads 16 bytes");
          f->C_DestroyObject(sess, spri);
          f->C_DestroyObject(sess, sadd);
        }
        rv = f->C_DestroyObject(sess, kbase);
        CHECKC(rv == CKR_OK, "keymat base destroyed");
      }
      {
        CK_ATTRIBUTE ptmpl[] = {
          { CKA_CLASS, &prvcls, sizeof(prvcls) },
          { CKA_KEY_TYPE, &eckt, sizeof(eckt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_SENSITIVE, &no, sizeof(no) },
          { CKA_EXTRACTABLE, &yes, sizeof(yes) },
          { CKA_EC_PARAMS, rparams, sizeof(rparams) },
          { CKA_VALUE, scalar, sizeof(scalar) },
        };
        rv = f->C_CreateObject(sess, ptmpl, 7, &ecPriv);
        CHECKC(rv == CKR_OK && ecPriv != 0, "EC private import ok");
      }
      {
        CK_ATTRIBUTE ptmpl[] = {
          { CKA_CLASS, &pubcls, sizeof(pubcls) },
          { CKA_KEY_TYPE, &eckt, sizeof(eckt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_EC_PARAMS, rparams, sizeof(rparams) },
          { CKA_EC_POINT, point, sizeof(point) },
        };
        CK_ATTRIBUTE g[] = { { CKA_EC_POINT, NULL_PTR, 0 } };
        CK_BYTE got[67];
        rv = f->C_CreateObject(sess, ptmpl, 5, &ecPub);
        CHECKC(rv == CKR_OK && ecPub != 0, "EC public import ok");
        g[0].pValue = got;
        g[0].ulValueLen = sizeof(got);
        rv = f->C_GetAttributeValue(sess, ecPub, g, 1);
        CHECKC(rv == CKR_OK && g[0].ulValueLen == sizeof(point) &&
                   memcmp(got, point, sizeof(point)) == 0,
               "EC point reads back");
      }
      {
        CK_OBJECT_HANDLE bad = 0;
        CK_ATTRIBUTE btmpl[] = {
          { CKA_CLASS, &prvcls, sizeof(prvcls) },
          { CKA_KEY_TYPE, &rsakt, sizeof(rsakt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_MODULUS, n, sizeof(n) },
          { CKA_PUBLIC_EXPONENT, e, 3 },
        };
        rv = f->C_CreateObject(sess, btmpl, 5, &bad);
        CHECKC(rv == CKR_TEMPLATE_INCOMPLETE && bad == 0,
               "partial RSA import incomplete");
      }
      rv = f->C_DestroyObject(sess, rsaPriv);
      CHECKC(rv == CKR_OK, "imported RSA priv destroyed");
      rv = f->C_DestroyObject(sess, rsaPub);
      CHECKC(rv == CKR_OK, "imported RSA pub destroyed");
      rv = f->C_DestroyObject(sess, ecPriv);
      CHECKC(rv == CKR_OK, "imported EC priv destroyed");
      rv = f->C_DestroyObject(sess, ecPub);
      CHECKC(rv == CKR_OK, "imported EC pub destroyed");
    }

    rv = f->C_DestroyObject(sess, dataObj);
    CHECKC(rv == CKR_OK, "DestroyObject ok");
    rv = f->C_DestroyObject(sess, dataObj);
    CHECKC(rv == CKR_OBJECT_HANDLE_INVALID, "double destroy invalid");
    {
      CK_BYTE buf[64];
      CK_ATTRIBUTE g[] = { { CKA_LABEL, buf, sizeof(buf) } };
      rv = f->C_GetAttributeValue(sess, dataObj, g, 1);
      CHECKC(rv == CKR_OBJECT_HANDLE_INVALID, "destroyed object unreadable");
    }
    rv = f->C_DestroyObject(sess, copyObj);
    CHECKC(rv == CKR_OK, "copy destroyed");
    rv = f->C_DestroyObject(sess, privObj);
    CHECKC(rv == CKR_OBJECT_HANDLE_INVALID,
           "hidden object undestroyable while logged out");
  }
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
