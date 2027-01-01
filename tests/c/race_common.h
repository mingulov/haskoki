/* tests/c/race_common.h -- counters and knobs of the threaded race
 * drivers: illegal return values are counted, the first few printed.
 * Include after "pkcs11.h". */
#ifndef HASKOKI_RACE_COMMON_H
#define HASKOKI_RACE_COMMON_H

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>

static atomic_long g_bad = 0;
static atomic_long g_prints = 0;

static inline void note_bad(const char *what, CK_RV rv) {
  long n;
  atomic_fetch_add(&g_bad, 1);
  n = atomic_fetch_add(&g_prints, 1);
  if (n < 20) {
    printf("ILLEGAL %s: got 0x%lx\n", what, (unsigned long)rv);
    fflush(stdout);
  }
}

/* A positive count from the environment, else the default. */
static inline long env_long(const char *name, long dflt) {
  const char *v = getenv(name);
  char *end = NULL;
  long n;
  if (v == NULL || *v == '\0') {
    return dflt;
  }
  n = strtol(v, &end, 10);
  if (end == v || n <= 0 || n > 10000000L) {
    return dflt;
  }
  return n;
}

#endif /* HASKOKI_RACE_COMMON_H */
