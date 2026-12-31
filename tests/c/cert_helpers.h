/* tests/c/cert_helpers.h -- shared certificate-consumer helpers.
 *
 * consumer_certificates.c and consumer_certlink.c pasted the same
 * compact SHA-256 (FIPS 180-4) for the fixture pin. This header owns
 * it; both consumers include it and delete their copies. The
 * compression function (repeated three times inside each pasted copy)
 * is one static inline helper called three times; the arithmetic is
 * untouched.
 *
 * Oracle independence (enforced by the driver scripts' guards): this
 * header includes ONLY the pinned vendor pkcs11.h (via the including
 * TU, see below) and system headers, never provider-generated
 * artifacts. Include AFTER "pkcs11.h" (with the TU's CK_* defines).
 */
#ifndef HASKOKI_CERT_HELPERS_H
#define HASKOKI_CERT_HELPERS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static inline uint32_t cert_rotr32(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32 - n));
}

/* One SHA-256 compression round over a 64-byte block. */
static inline void cert_sha256_block(uint32_t h[8], const CK_BYTE blk[64],
                                     const uint32_t k[64]) {
  uint32_t w[64];
  uint32_t a;
  uint32_t b;
  uint32_t c;
  uint32_t d;
  uint32_t e;
  uint32_t f;
  uint32_t g;
  uint32_t hh;
  for (unsigned i = 0; i < 16; ++i)
    w[i] = ((uint32_t)blk[4 * i] << 24) | ((uint32_t)blk[4 * i + 1] << 16) |
      ((uint32_t)blk[4 * i + 2] << 8) | (uint32_t)blk[4 * i + 3];
  for (unsigned i = 16; i < 64; ++i) {
    uint32_t s0 = cert_rotr32(w[i - 15], 7) ^ cert_rotr32(w[i - 15], 18) ^
      (w[i - 15] >> 3);
    uint32_t s1 = cert_rotr32(w[i - 2], 17) ^ cert_rotr32(w[i - 2], 19) ^
      (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6];
  hh = h[7];
  for (unsigned i = 0; i < 64; ++i) {
    uint32_t s1 = cert_rotr32(e, 6) ^ cert_rotr32(e, 11) ^ cert_rotr32(e, 25);
    uint32_t ch = (e & f) ^ (~e & g);
    uint32_t t1 = hh + s1 + ch + k[i] + w[i];
    uint32_t s0 = cert_rotr32(a, 2) ^ cert_rotr32(a, 13) ^ cert_rotr32(a, 22);
    uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = s0 + mj;
    hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g;
  h[7] += hh;
}

/* Compact SHA-256 (FIPS 180-4) for the fixture pin and digest status. */
static inline void cert_sha256(const CK_BYTE *msg, size_t len,
                               CK_BYTE out[32]) {
  static const uint32_t k[64] = {0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL,
    0xe9b5dba5UL, 0x3956c25bUL, 0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL,
    0xd807aa98UL, 0x12835b01UL, 0x243185beUL, 0x550c7dc3UL, 0x72be5d74UL,
    0x80deb1feUL, 0x9bdc06a7UL, 0xc19bf174UL, 0xe49b69c1UL, 0xefbe4786UL,
    0x0fc19dc6UL, 0x240ca1ccUL, 0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL,
    0x76f988daUL, 0x983e5152UL, 0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL,
    0xc6e00bf3UL, 0xd5a79147UL, 0x06ca6351UL, 0x14292967UL, 0x27b70a85UL,
    0x2e1b2138UL, 0x4d2c6dfcUL, 0x53380d13UL, 0x650a7354UL, 0x766a0abbUL,
    0x81c2c92eUL, 0x92722c85UL, 0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL,
    0xc76c51a3UL, 0xd192e819UL, 0xd6990624UL, 0xf40e3585UL, 0x106aa070UL,
    0x19a4c116UL, 0x1e376c08UL, 0x2748774cUL, 0x34b0bcb5UL, 0x391c0cb3UL,
    0x4ed8aa4aUL, 0x5b9cca4fUL, 0x682e6ff3UL, 0x748f82eeUL, 0x78a5636fUL,
    0x84c87814UL, 0x8cc70208UL, 0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL,
    0xc67178f2UL};
  uint32_t h[8] = {0x6a09e667UL, 0xbb67ae85UL, 0x3c6ef372UL, 0xa54ff53aUL,
    0x510e527fUL, 0x9b05688cUL, 0x1f83d9abUL, 0x5be0cd19UL};
  size_t off = 0;
  uint64_t bitlen = (uint64_t)len * 8;
  CK_BYTE block[64];
  while (off + 64 <= len) {
    cert_sha256_block(h, msg + off, k);
    off += 64;
  }
  size_t rem = len - off;
  memset(block, 0, sizeof block);
  memcpy(block, msg + off, rem);
  block[rem] = 0x80;
  if (rem >= 56) {
    cert_sha256_block(h, block, k);
    memset(block, 0, sizeof block);
    for (unsigned i = 0; i < 8; ++i) block[56 + i] = (CK_BYTE)(bitlen >> (56 - 8 * i));
    cert_sha256_block(h, block, k);
  } else {
    for (unsigned i = 0; i < 8; ++i) block[56 + i] = (CK_BYTE)(bitlen >> (56 - 8 * i));
    cert_sha256_block(h, block, k);
  }
  for (unsigned i = 0; i < 8; ++i) {
    out[4 * i] = (CK_BYTE)(h[i] >> 24); out[4 * i + 1] = (CK_BYTE)(h[i] >> 16);
    out[4 * i + 2] = (CK_BYTE)(h[i] >> 8); out[4 * i + 3] = (CK_BYTE)h[i];
  }
}

#endif /* HASKOKI_CERT_HELPERS_H */
