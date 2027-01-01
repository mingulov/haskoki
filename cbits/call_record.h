/* cbits/call_record.h - the record of all calls, for cbits/exports.c. */
#ifndef HASKOKI_CALL_RECORD_H
#define HASKOKI_CALL_RECORD_H

#include <stdint.h>

/* One running call. */
typedef struct {
  int on;       /* 0: nothing is recorded */
  uint64_t in;  /* its number when it began */
  int64_t began; /* microseconds since 1970, only for the log */
} call_mark;

call_mark haskoki_call_begin(void);

/* Ends the call and gives rv back. The name must be the same pointer each
 * time. The shape has a letter per argument, which follow in order:
 *   n  a number (unsigned long)
 *   o  where a call that works puts a number (const unsigned long *)
 *   l  the same for a length, which CKR_BUFFER_TOO_SMALL gives too
 *   m  a mechanism (const void *, its type is the first word)
 *   p  any other pointer (const void *), of which only NULL is told */
unsigned long haskoki_call_end(const call_mark *mark, const char *name,
                               unsigned long rv, const char *shape, ...);

#endif
