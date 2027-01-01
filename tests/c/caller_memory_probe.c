/* tests/c/caller_memory_probe.c - cbits/caller_memory.c from source.
 *
 * A false address is refused. Under valgrind the kernel is not asked:
 * valgrind would report our questions as errors of the client, and it
 * names a false address itself. What is only a number (NULL, the first
 * page, an end past the last address) is refused there too.
 * scripts/test-consumers.sh builds and runs this.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include "caller_memory.h"

/* The library that valgrind puts into each process that it runs. */
#define TOOL "/usr/libexec/valgrind/vgpreload_memcheck-amd64-linux.so"

static int numbers_refused(void) {
  void *small = (void *)(uintptr_t)20, *top = (void *)(UINTPTR_MAX - 7);
  return !haskoki_readable(NULL, 8) && !haskoki_writable(NULL, 8) && !haskoki_readable(small, 8) &&
         !haskoki_writable(small, 8) && !haskoki_readable(top, 64) && !haskoki_writable(top, 64) &&
         haskoki_readable(NULL, 0) && haskoki_writable(NULL, 0);
}

/* A process asks once whether valgrind runs it: one child per leg. */
static int leg(const char *name, const char *preload, int want) {
  int status = 1;
  pid_t pid = fork();
  if (pid == 0) {
    void *nowhere = (void *)(uintptr_t)8192;
    int here = 0;
    if (preload != NULL) (void)setenv("LD_PRELOAD", preload, 1);
    else (void)unsetenv("LD_PRELOAD");
    _exit(haskoki_readable(nowhere, 8) == want && haskoki_writable(nowhere, 8) == want &&
                  haskoki_readable(&here, sizeof here) && haskoki_writable(&here, sizeof here) &&
                  numbers_refused()
              ? 0 : 1);
  }
  if (pid > 0) (void)waitpid(pid, &status, 0);
  printf("caller memory: %s: %s\n", status == 0 ? "ok" : "FAIL", name);
  return status != 0;
}

int main(void) {
  int failed = leg("a false address is refused", NULL, 0);
  failed += leg("another preloaded library changes nothing", "/usr/lib/libother.so", 0);
  failed += leg("under valgrind nothing is asked", TOOL, 1);
  return failed != 0;
}
