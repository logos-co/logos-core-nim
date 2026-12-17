/* The C test host (C1 plan §2.8; DECISIONS G1110-G1113, G1116, G1125): a
 * Module Host program written against include/lcn/member.h only, as a
 * Basecamp-style host program is. `cmember_host.nim` links it to the kit from
 * the tree under test, with the suite's memory manager and sanitizer.
 * `testing/modulehostbuild` returns it for LCN_TEST_HOST_FORM=c.
 *
 * Every member runs with LCN_MEMBER_RETURN (Fable's review §6, question 3), so
 * the C form covers the return at release, the plain host the exit.
 *
 * Switches, after the Runtime's own arguments (lcn_host_start reads those):
 *   --record=<file>        appends what the kit and the hooks gave, a line
 *                          each: "start sandbox=<lcn_member_fds_t.sandbox>",
 *                          "before_load <module> <suite> <digest hex> <path>",
 *                          "on_main <1 on the main thread, else 0>",
 *                          "status <member> <lcn_member_run's status>"
 *   --refuse-load=<why>    before_load refuses with <why>
 *   --main-loop            members run on threads of their own; run_on_main
 *                          runs each entry on the main thread
 *   --skip-sandbox         never calls lcn_member_sandbox, even under --sandbox
 *   --two-members=<carrier>,<listener>
 *                          a second member: its carrier connected to the
 *                          local socket <carrier>, its listener bound at
 *                          <listener> (empty: none)
 *
 * It ends with _exit(status): as the plain host, no exit handlers run (and a
 * sanitizer's leak check stays as the plain host's). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "lcn/member.h"

#ifdef LCN_TEST_STATIC_KIT
/* The kit is linked into this program, which has no Nim main (--noMain). */
extern void NimMain(void);
#endif

static const char *record_path;
static const char *refuse_reason;
static pthread_mutex_t record_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t main_thread;

static void record(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void record(const char *fmt, ...) {
  if (!record_path) return;
  pthread_mutex_lock(&record_lock);
  FILE *f = fopen(record_path, "a");
  if (f) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
  }
  pthread_mutex_unlock(&record_lock);
}

static int before_load(void *host_data, const char *module, const char *suite,
                       const uint8_t *digest, size_t digest_len, const char *path,
                       char *reason, size_t reason_cap) {
  (void)host_data;
  char hex[2 * 64 + 1] = "";
  for (size_t i = 0; i < digest_len && i < 64; i++)
    snprintf(hex + 2 * i, 3, "%02x", digest[i]);
  record("before_load %s %s %s %s", module, suite, digest_len ? hex : "-", path);
  if (!refuse_reason) return 0;
  snprintf(reason, reason_cap, "%s", refuse_reason);
  return 1;
}

/* --main-loop: one request at a time, as a toolkit's event loop runs them. */
typedef struct {
  void (*fn)(void *);
  void *arg;
  int done;
} main_call_t;

static pthread_mutex_t loop_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t loop_cond = PTHREAD_COND_INITIALIZER;
static main_call_t *pending;
static int members_left;

static void run_on_main(void *host_data, void (*fn)(void *), void *arg) {
  (void)host_data;
  main_call_t c = {fn, arg, 0};
  pthread_mutex_lock(&loop_lock);
  while (pending) pthread_cond_wait(&loop_cond, &loop_lock);
  pending = &c;
  pthread_cond_broadcast(&loop_cond);
  while (!c.done) pthread_cond_wait(&loop_cond, &loop_lock);
  pthread_mutex_unlock(&loop_lock);
}

static void main_loop(void) {
  pthread_mutex_lock(&loop_lock);
  for (;;) {
    while (!pending && members_left > 0) pthread_cond_wait(&loop_cond, &loop_lock);
    if (!pending) break;
    main_call_t *c = pending;
    pthread_mutex_unlock(&loop_lock);
    record("on_main %d", pthread_equal(pthread_self(), main_thread) ? 1 : 0);
    c->fn(c->arg);
    pthread_mutex_lock(&loop_lock);
    c->done = 1;
    pending = NULL;
    pthread_cond_broadcast(&loop_cond);
  }
  pthread_mutex_unlock(&loop_lock);
}

typedef struct {
  lcn_member_t *m;
  int index;
  int status;
} member_run_t;

static void *member_thread(void *p) {
  member_run_t *r = p;
  r->status = lcn_member_run(r->m);
  record("status %d %d", r->index, r->status);
  pthread_mutex_lock(&loop_lock);
  members_left--;
  pthread_cond_broadcast(&loop_cond);
  pthread_mutex_unlock(&loop_lock);
  return NULL;
}

static int connect_to(const char *path) {
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof a.sun_path) return -1;
  strcpy(a.sun_path, path);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int listen_at(const char *path) {
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof a.sun_path) return -1;
  strcpy(a.sun_path, path);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 16) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static void fail(const char *what, const char *err) {
  fprintf(stderr, "cmember_host: %s: %s\n", what, err);
  _exit(71);
}

int main(int argc, char **argv) {
#ifdef LCN_TEST_STATIC_KIT
  NimMain();
#endif
  main_thread = pthread_self();
  lcn_member_fds_t fds;
  memset(&fds, 0, sizeof fds);
  fds.size = sizeof fds;
  lcn_host_start(argc, argv, &fds);

  int main_loop_wanted = 0;
  int skip_sandbox = 0;
  const char *second = NULL;
  for (int i = 1; i < argc; i++) {
    if (strncmp(argv[i], "--record=", 9) == 0) record_path = argv[i] + 9;
    else if (strncmp(argv[i], "--refuse-load=", 14) == 0) refuse_reason = argv[i] + 14;
    else if (strcmp(argv[i], "--main-loop") == 0) main_loop_wanted = 1;
    else if (strcmp(argv[i], "--skip-sandbox") == 0) skip_sandbox = 1;
    else if (strncmp(argv[i], "--two-members=", 14) == 0) second = argv[i] + 14;
  }

  record("start sandbox=%d", fds.sandbox);

  lcn_member_hooks_t hooks;
  memset(&hooks, 0, sizeof hooks);
  hooks.size = sizeof hooks;
  hooks.flags = LCN_MEMBER_RETURN;
  hooks.before_load = before_load;
  if (main_loop_wanted) hooks.run_on_main = run_on_main;

  char err[512];
  member_run_t runs[2];
  int n = 0;
  runs[n].m = lcn_member_new(&fds, &hooks, err, sizeof err);
  if (!runs[n].m) fail("lcn_member_new", err);
  runs[n].index = n;
  n++;
  if (fds.sandbox && !skip_sandbox &&
      lcn_member_sandbox(runs[0].m, NULL, err, sizeof err) != 0)
    fprintf(stderr, "cmember_host: lcn_member_sandbox: %s\n", err); /* run ends it */

  if (second) {
    char buf[512];
    snprintf(buf, sizeof buf, "%s", second);
    char *comma = strchr(buf, ',');
    if (!comma) fail("--two-members", "no comma");
    *comma = '\0';
    lcn_member_fds_t f2;
    memset(&f2, 0, sizeof f2);
    f2.size = sizeof f2;
    f2.carrier = connect_to(buf);
    if (f2.carrier < 0) fail("--two-members", strerror(errno));
    f2.listener = comma[1] ? listen_at(comma + 1) : -1;
    if (comma[1] && f2.listener < 0) fail("--two-members listener", strerror(errno));
    f2.lock = -1;
    f2.system = -1;
    runs[n].m = lcn_member_new(&f2, &hooks, err, sizeof err);
    if (!runs[n].m) fail("lcn_member_new (second)", err);
    runs[n].index = n;
    n++;
  }

  int status = 0;
  if (!main_loop_wanted && n == 1) {
    status = lcn_member_run(runs[0].m);
    record("status 0 %d", status);
  } else {
    pthread_t t[2];
    members_left = n;
    for (int i = 0; i < n; i++)
      if (pthread_create(&t[i], NULL, member_thread, &runs[i]) != 0)
        fail("pthread_create", strerror(errno));
    main_loop();
    for (int i = 0; i < n; i++) {
      pthread_join(t[i], NULL);
      if (runs[i].status != 0) status = runs[i].status;
    }
  }
  for (int i = 0; i < n; i++) lcn_member_free(runs[i].m);
  _exit(status);
}
