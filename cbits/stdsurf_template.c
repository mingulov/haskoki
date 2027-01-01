/* cbits/stdsurf_template.c - template-frame packer.
 *
 * Caller CK_ATTRIBUTE arrays become the flat frames
 * Haskoki.FFI.Standard.parseTemplateFrame decodes (count:u64le, then
 * per attribute type:u64le, len:u64le, value:len bytes). Split from
 * cbits/standard_surface.c; behaviour unchanged.
 */

#include <stdlib.h>
#include <string.h>

#include "stdsurf_internal.h"

/* Frame sizing: 8-byte count header, 16 bytes of record headers
 * per attribute, values capped at 16 MiB each and in total. */
#define STD_VALUE_MAX 16777216UL
#define STD_FRAME_MAX (16777216UL + 8UL + 16UL * 64UL)

static void put_u64le(uint8_t *dst, uint64_t v) {
  int i;
  for (i = 0; i < 8; i++) {
    dst[i] = (uint8_t)((v >> (8 * i)) & 0xFFU);
  }
}

unsigned long haskoki_std_pack_template(const void *tmpl, unsigned long count,
                                        uint8_t **out, uint64_t *out_len) {
  const CK_ATTRIBUTE_PTR attrs = (const CK_ATTRIBUTE_PTR)tmpl;
  uint64_t total = 8;
  uint8_t *buf = NULL;
  uint8_t *p = NULL;
  unsigned long i = 0;
  if (out == NULL || out_len == NULL) {
    return CKR_ARGUMENTS_BAD;
  }
  *out = NULL;
  *out_len = 0;
  if (count > HASKOKI_STD_TEMPLATE_MAX_ATTRS) {
    return CKR_ARGUMENTS_BAD;
  }
  if (count > 0 && tmpl == NULL) {
    return CKR_ARGUMENTS_BAD;
  }
  for (i = 0; i < count; i++) {
    uint64_t vlen = 0;
    if (attrs[i].pValue == NULL_PTR && attrs[i].ulValueLen != 0) {
      return CKR_ARGUMENTS_BAD;
    }
    if (attrs[i].ulValueLen > STD_VALUE_MAX) {
      return CKR_ARGUMENTS_BAD;
    }
    vlen = (uint64_t)attrs[i].ulValueLen;
    if (total > (uint64_t)STD_FRAME_MAX - 16U - vlen) {
      return CKR_ARGUMENTS_BAD;
    }
    total += 16U + vlen;
  }
  buf = (uint8_t *)malloc((size_t)total);
  if (buf == NULL) {
    return CKR_HOST_MEMORY;
  }
  p = buf;
  put_u64le(p, (uint64_t)count);
  p += 8;
  for (i = 0; i < count; i++) {
    uint64_t vlen = (uint64_t)attrs[i].ulValueLen;
    put_u64le(p, (uint64_t)attrs[i].type);
    put_u64le(p + 8, vlen);
    if (vlen > 0) {
      memcpy(p + 16, attrs[i].pValue, (size_t)vlen);
    }
    p += 16 + vlen;
  }
  *out = buf;
  *out_len = total;
  return CKR_OK;
}
