/* cbits/caller_memory.h - is the memory there that a caller names?
 *
 * A wrong pointer is an error of the caller, and an error has a return
 * code: no call may end the process. Everything that follows a pointer of
 * the caller asks here first. The cost is one short system call per page.
 *
 * What nobody can see is a length that is too long for its buffer while
 * the memory after it is mapped too, or a callback that is other code.
 */
#ifndef HASKOKI_CALLER_MEMORY_H
#define HASKOKI_CALLER_MEMORY_H

#include <stdint.h>

/* The most bytes that one call takes. Longer input is refused for its
 * length, before anyone reads it. */
#define HSK_INPUT_MAX 16777216UL

/* Whether all bytes can be read, or written. NULL has no bytes. */
int haskoki_readable(const void *at, uint64_t size);
int haskoki_writable(void *at, uint64_t size);

/* Whether a callback points to code. What the code does is the caller's. */
int haskoki_callable(const void *function);

/* Whether a name can be read up to its end, or up to 32 bytes, which is
 * longer than every name that we know. */
int haskoki_readable_name(const void *name);

/* A mechanism type for the record, which looks at calls that went wrong
 * too. NULL if it is not there. */
static inline const unsigned long *word_at(const void *at) {
  return haskoki_readable(at, sizeof(unsigned long)) ? at : 0;
}

/* No such input: a length, and no memory for it. */
static inline int no_input(const void *at, unsigned long size) {
  return size > 0 && (at == 0 || (size <= HSK_INPUT_MAX && !haskoki_readable(at, size)));
}

/* No place for the value that p points to. */
#define NO_PLACE(p) (!haskoki_writable((p), sizeof *(p)))

/* No place for a length, or not as much room as the length says. NULL
 * asks for the length. */
static inline int no_output(void *at, unsigned long *size) {
  return NO_PLACE(size) || (at != 0 && !haskoki_writable(at, *size));
}

#endif
