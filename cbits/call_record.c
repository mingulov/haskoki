/* cbits/call_record.c - the record of all calls.
 *
 * HASKOKI_CALLS=FILE counts the calls per function, return code and
 * mechanism; the counts go to the file at each C_Finalize and when the
 * process exits. HASKOKI_CALL_LOG=FILE gets a line for each call. Every
 * function of every table and the exported discovery functions come
 * through here, before anything else looks at the call (the wrappers in
 * cbits/call_wrappers.inc are generated), so refused calls and calls
 * before C_Initialize are in it. This is why the names come from the
 * environment: there is no configuration yet.
 *
 * A call takes a number when it begins and one when it ends, from one
 * counter per process. Calls of several threads overlap, so one number
 * would pretend an order. A number that is missing in the log belongs to
 * a call that never returned.
 *
 * A line is one write() to a file opened with O_APPEND, so several
 * processes can share the file. A fork child starts with empty counts.
 * Nothing that the caller passes is copied but numbers and mechanism
 * types: no PIN, key or data. A failure here never changes a call.
 */
#define _GNU_SOURCE
#include "call_record.h"
#include "caller_memory.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
#include "pkcs11.h"

#define BUCKETS 256u

typedef struct count {
  struct count *next;
  const char *name;
  unsigned long rv;
  unsigned long mechanism;
  int has_mechanism;
  uint64_t n;
} count;

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static int g_counts_fd = -1, g_log_fd = -1;
static _Atomic uint64_t g_number;

/* All below is under the lock. */
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static count *g_counts[BUCKETS];
static uint64_t g_calls; /* of this set */
static uint64_t g_lost;  /* of this set: counts and lines not kept */
static long g_set = 1;
static long g_pid;

static int64_t now_us(void) {
  struct timespec t;
  clock_gettime(CLOCK_REALTIME, &t);
  return (int64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

static int open_for(const char *variable) {
  const char *path = secure_getenv(variable);
  int fd;
  if (path == NULL || *path == 0) return -1;
  fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
  if (fd < 0)
    fprintf(stderr, "haskoki: cannot open %s (%s): %s\n", path, variable,
            strerror(errno));
  return fd;
}

static void write_line(int fd, const char *line, size_t len) {
  while (len > 0) {
    ssize_t n = write(fd, line, len);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      g_lost++;
      return;
    }
    line += n;
    len -= (size_t)n;
  }
}

static void drop_counts(void) {
  size_t i;
  for (i = 0; i < BUCKETS; i++)
    while (g_counts[i] != NULL) {
      count *c = g_counts[i];
      g_counts[i] = c->next;
      free(c);
    }
  g_calls = 0;
  g_lost = 0;
}

static void before_fork(void) { pthread_mutex_lock(&g_lock); }
static void after_fork(void) { pthread_mutex_unlock(&g_lock); }
static void in_child(void) {
  drop_counts();
  g_set = 1;
  g_pid = (long)getpid();
  atomic_store(&g_number, 0);
  pthread_mutex_unlock(&g_lock);
}

static void set_up(void) {
  g_counts_fd = open_for("HASKOKI_CALLS");
  g_log_fd = open_for("HASKOKI_CALL_LOG");
  g_pid = (long)getpid();
  if (g_counts_fd >= 0 || g_log_fd >= 0)
    (void)pthread_atfork(before_fork, after_fork, in_child);
}

/* A start without an end is a process that was killed or left by _exit():
 * the calls of that set are missing in the counts. */
static void write_start(void) {
  char line[160];
  int n = snprintf(line, sizeof line,
                   "{\"event\":\"start\",\"pid\":%ld,\"set\":%ld,\"t\":%lld}\n",
                   g_pid, g_set, (long long)now_us());
  write_line(g_counts_fd, line, (size_t)n);
}

static void write_end(const char *why) {
  char *text = NULL;
  size_t len = 0, i;
  const char *sep = "";
  FILE *out;
  if (g_calls == 0) return;
  out = g_counts_fd >= 0 ? open_memstream(&text, &len) : NULL;
  if (out != NULL) {
    fprintf(out,
            "{\"event\":\"end\",\"pid\":%ld,\"set\":%ld,\"t\":%lld,"
            "\"why\":\"%s\",\"calls\":%llu,\"lost\":%llu,\"counts\":[",
            g_pid, g_set, (long long)now_us(), why,
            (unsigned long long)g_calls, (unsigned long long)g_lost);
    for (i = 0; i < BUCKETS; i++) {
      const count *c;
      for (c = g_counts[i]; c != NULL; c = c->next) {
        fprintf(out, "%s{\"fn\":\"%s\",\"rv\":%lu,", sep, c->name, c->rv);
        if (c->has_mechanism) fprintf(out, "\"mechanism\":%lu,", c->mechanism);
        fprintf(out, "\"n\":%llu}", (unsigned long long)c->n);
        sep = ",";
      }
    }
    fputs("]}\n", out);
    if (fclose(out) == 0) write_line(g_counts_fd, text, len);
    free(text);
  }
  drop_counts();
  g_set++;
}

static void add_count(const char *name, unsigned long rv,
                      const unsigned long *mechanism) {
  unsigned long type = mechanism != NULL ? *mechanism : 0;
  int has = mechanism != NULL;
  size_t at = (((uintptr_t)name >> 2) ^ rv ^ (type * 31u)) % BUCKETS;
  count *c;
  for (c = g_counts[at]; c != NULL; c = c->next)
    if (c->name == name && c->rv == rv && c->mechanism == type &&
        c->has_mechanism == has) {
      c->n++;
      return;
    }
  c = malloc(sizeof *c);
  if (c == NULL) {
    g_lost++;
    return;
  }
  *c = (count){g_counts[at], name, rv, type, has, 1};
  g_counts[at] = c;
}

/* The line of one call. A call has at most 9 arguments of 40 bytes, so the
 * line is long enough. */
static void log_call(const call_mark *mark, const char *name, unsigned long rv,
                     const char *shape, va_list args) {
  char line[1024];
  size_t at;
  const char *sep = "";
  int64_t ended = now_us();
  uint64_t out = atomic_fetch_add(&g_number, 1);
  at = (size_t)snprintf(
      line, sizeof line,
      "{\"event\":\"call\",\"pid\":%ld,\"set\":%ld,\"tid\":%ld,\"in\":%llu,"
      "\"out\":%llu,\"t\":%lld,\"us\":%lld,\"fn\":\"%s\",\"args\":[",
      g_pid, g_set, (long)gettid(), (unsigned long long)mark->in,
      (unsigned long long)out, (long long)mark->began,
      (long long)(ended - mark->began), name);
  for (; *shape != 0; shape++) {
    char *to = line + at;
    size_t room = sizeof line - at;
    if (*shape == 'n') {
      at += (size_t)snprintf(to, room, "%s%lu", sep, va_arg(args, unsigned long));
    } else {
      const void *p = va_arg(args, const void *);
      if (*shape == 'm' && word_at(p) == NULL && p != NULL) p = NULL;
      if (p == NULL)
        at += (size_t)snprintf(to, room, "%snull", sep);
      else if (*shape == 'm')
        at += (size_t)snprintf(to, room, "%s{\"mechanism\":%lu}", sep,
                               *(const unsigned long *)p);
      else if (rv == CKR_OK ? *shape == 'o' || *shape == 'l'
                            : rv == CKR_BUFFER_TOO_SMALL && *shape == 'l')
        at += (size_t)snprintf(to, room, "%s%lu", sep,
                               *(const unsigned long *)p);
      else
        at += (size_t)snprintf(to, room, "%s\"ptr\"", sep);
    }
    sep = ",";
  }
  at += (size_t)snprintf(line + at, sizeof line - at, "],\"rv\":%lu}\n", rv);
  write_line(g_log_fd, line, at);
}

call_mark haskoki_call_begin(void) {
  call_mark mark = {0, 0, 0};
  (void)pthread_once(&g_once, set_up);
  if (g_counts_fd < 0 && g_log_fd < 0) return mark;
  mark.on = 1;
  if (g_log_fd >= 0) {
    mark.in = atomic_fetch_add(&g_number, 1);
    mark.began = now_us();
  }
  return mark;
}

unsigned long haskoki_call_end(const call_mark *mark, const char *name,
                               unsigned long rv, const char *shape, ...) {
  va_list args;
  int kept = errno;
  if (!mark->on) return rv;
  pthread_mutex_lock(&g_lock);
  if (g_calls++ == 0 && g_counts_fd >= 0) write_start();
  if (g_log_fd >= 0) {
    va_start(args, shape);
    log_call(mark, name, rv, shape, args);
    va_end(args);
  }
  if (g_counts_fd >= 0) {
    const unsigned long *mechanism = NULL;
    const char *c;
    va_start(args, shape);
    for (c = shape; *c != 0 && *c != 'm'; c++) {
      if (*c == 'n')
        (void)va_arg(args, unsigned long);
      else
        (void)va_arg(args, const void *);
    }
    if (*c == 'm') mechanism = word_at(va_arg(args, const void *));
    va_end(args);
    add_count(name, rv, mechanism);
  }
  if (rv == CKR_OK && strcmp(name, "C_Finalize") == 0) write_end("finalize");
  pthread_mutex_unlock(&g_lock);
  errno = kept;
  return rv;
}

__attribute__((destructor)) static void at_exit(void) {
  pthread_mutex_lock(&g_lock);
  write_end("exit");
  pthread_mutex_unlock(&g_lock);
}
