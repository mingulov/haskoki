/* cbits/caller_memory.c - see cbits/caller_memory.h.
 *
 * The kernel reads and writes the memory of a process without a signal:
 * it answers EFAULT. Two calls do so and have no other effect:
 *
 *   rt_sigprocmask  with a mode that does not exist reads the new mask,
 *                   8 bytes, and then refuses the mode
 *   futex           FUTEX_WAKE_OP with "OR 0" writes 4 bytes that stay
 *                   as they are, atomically, and wakes nobody
 *
 * Both are everyday calls, which a sandbox does not forbid. An answer
 * other than EFAULT counts as "there". NULL, the first page and a length
 * past the last address are refused without a question: these are numbers,
 * and a word at NULL would mean "no mask".
 *
 * valgrind checks the arguments of system calls too. It would report each
 * question about a fresh buffer as an error of the client, so under
 * valgrind there are no questions: it names other false addresses itself.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "caller_memory.h"

#define STEP 4096UL /* no page is smaller */

static int can_read(uintptr_t at) {
  return syscall(SYS_rt_sigprocmask, -1, at & ~(uintptr_t)7, NULL, 8) == 0 || errno != EFAULT;
}

static int can_write(uintptr_t at) {
  static int nobody;
  return syscall(SYS_futex, &nobody, FUTEX_WAKE_OP_PRIVATE, 0, 0, at & ~(uintptr_t)3,
                 FUTEX_OP(FUTEX_OP_OR, 0, FUTEX_OP_CMP_EQ, 0)) >= 0 ||
         errno != EFAULT;
}

/* valgrind preloads a library of its own into each process it runs. */
static int under_valgrind(void) {
  static atomic_int known; /* 0 not asked, 1 no, 2 yes */
  int is = atomic_load_explicit(&known, memory_order_relaxed);
  if (is == 0) {
    const char *preloaded = getenv("LD_PRELOAD");
    is = preloaded != NULL && strstr(preloaded, "/vgpreload_") != NULL ? 2 : 1;
    atomic_store_explicit(&known, is, memory_order_relaxed);
  }
  return is == 2;
}

/* Every page can be read; the first and the last can also be written, if
 * that is asked. To write to more would take memory for a large buffer with
 * a short result. */
static int there(const void *p, uint64_t size, int (*at_the_ends)(uintptr_t)) {
  uintptr_t at = (uintptr_t)p, last = at + size - 1;
  int kept = errno, good;
  if (size == 0) return 1;
  if (at < STEP || last < at) return 0;
  if (under_valgrind()) return 1;
  good = at_the_ends(at) && (at / STEP == last / STEP || at_the_ends(last));
  /* A longer claim is good when its start and its end are. */
  if (size > HSK_INPUT_MAX) last = at + HSK_INPUT_MAX;
  for (at = (at | (STEP - 1)) + 1; good && at / STEP < last / STEP; at += STEP)
    good = can_read(at);
  errno = kept;
  return good;
}

int haskoki_readable(const void *p, uint64_t size) { return there(p, size, can_read); }

int haskoki_writable(void *p, uint64_t size) { return there(p, size, can_write); }

int haskoki_callable(const void *p) {
  uintptr_t at = (uintptr_t)p;
  unsigned long from, to;
  char line[512], rights[8];
  int kept = errno, good = 0, starts = 1;
  FILE *maps = fopen("/proc/self/maps", "re");
  if (maps == NULL) good = haskoki_readable(p, 1);
  while (maps != NULL && !good && fgets(line, sizeof line, maps) != NULL) {
    /* A long path comes in parts; only the first has the addresses. */
    if (starts && sscanf(line, "%lx-%lx %7s", &from, &to, rights) == 3)
      good = at >= from && at < to && rights[2] == 'x';
    starts = strchr(line, '\n') != NULL;
  }
  if (maps != NULL) (void)fclose(maps);
  errno = kept;
  return good;
}

int haskoki_readable_name(const void *p) {
  const char *name = p;
  int i;
  for (i = 0; i < 32; i++) {
    if ((i == 0 || (uintptr_t)(name + i) % STEP == 0) && !haskoki_readable(name + i, 1)) return 0;
    if (name[i] == 0) break;
  }
  return 1;
}
