/* tests/c/rts_leg.h -- the verdict of one forked RTS leg. */
#ifndef HASKOKI_RTS_LEG_H
#define HASKOKI_RTS_LEG_H

#include <stdio.h>
#include <sys/types.h>
#include <sys/wait.h>

static inline void rts_await_leg(pid_t pid, const char *leg, int *failed) {
  int st = 0;
  while (waitpid(pid, &st, 0) < 0) {
  }
  if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
    printf("leg %s: PASS\n", leg);
  } else if (WIFEXITED(st)) {
    printf("leg %s: FAIL (exit %d)\n", leg, WEXITSTATUS(st));
    *failed = 1;
  } else if (WIFSIGNALED(st)) {
    printf("leg %s: FAIL (signal %d)\n", leg, WTERMSIG(st));
    *failed = 1;
  } else {
    printf("leg %s: FAIL (unknown wait status)\n", leg);
    *failed = 1;
  }
}

#endif /* HASKOKI_RTS_LEG_H */
