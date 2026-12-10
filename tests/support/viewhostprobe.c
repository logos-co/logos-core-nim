/* The view-host confinement probe (tests/test_view_host_sandbox.nim;
   DECISIONS G1060-G1069). A native program, as Fable's review asks: the
   boundary must hold against native code in the host, not only QML.

   viewhostprobe <case> <work> [<refusal>]

   It reports one line per row on stdout:
     ROW <name> PASS
     ROW <name> FAIL <detail>
     REC <name> <value>        (a measured fact, recorded, not judged)
   and DONE when it reaches its end. Linux only. Built with
   -DLCN_VIEW_HOST_TESTING, which adds the entry over a test-made list of
   system paths. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "view_host_sandbox.h"
#include "sandbox_linux.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

int lcn_view_host_confine_with_system_paths(const lcn_view_host_cfg_t *cfg,
                                            const char *const *sys, int sys_len,
                                            char *errbuf, int errcap);

static const char *work;
static int fails;
static int passwd_before;

static void out(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof buf, fmt, ap);
  va_end(ap);
  if (n < 0) return;
  if (n >= (int)sizeof buf) n = (int)sizeof buf - 1;
  buf[n++] = '\n';
  ssize_t w = write(1, buf, (size_t)n);
  (void)w;
}

static void pass(const char *row) { out("ROW %s PASS", row); }

static void fail(const char *row, const char *fmt, ...) {
  char buf[512];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof buf, fmt, ap);
  va_end(ap);
  out("ROW %s FAIL %s", row, buf);
  fails++;
}

/* A path under the work directory. Each call returns its own string (never
   freed: the probe is short-lived), so a saved path stays what it was. */
static const char *w(const char *rel) {
  char b[PATH_MAX];
  snprintf(b, sizeof b, "%s/%s", work, rel);
  char *d = strdup(b);
  if (!d) {
    perror("strdup");
    exit(2);
  }
  return d;
}

/* The row passes when `r` is -1 with errno `want`. */
static void expect_errno(const char *row, long r, int e, int want) {
  if (r == -1 && e == want) pass(row);
  else if (r == -1) fail(row, "errno %d (%s), wanted %d (%s)", e, strerror(e), want, strerror(want));
  else fail(row, "allowed, wanted errno %d (%s)", want, strerror(want));
}

static void expect_ok(const char *row, long r, int e) {
  if (r != -1) pass(row);
  else fail(row, "refused: errno %d (%s)", e, strerror(e));
}

static void expect_refused(const char *row, long r, int e) {
  if (r == -1) pass(row);
  else fail(row, "allowed");
  (void)e;
}

static long open_close(const char *path, int flags, int *e) {
  int fd = open(path, flags | O_CLOEXEC, 0600);
  *e = errno;
  if (fd >= 0) close(fd);
  return fd < 0 ? -1 : 0;
}

/* Stdout and stderr become one connected socket pair; a relay child, forked
   before the apply, copies it to the original stdout. Descriptor 0 becomes
   /dev/null. */
/* A datagram socket bound outside every grant before the apply, standing in
   for the journal's or a service manager's notify socket. The relay child
   holds it too, so it still receives once the entry closes the probe's copy. */
static int receiver = -1;

static void bind_receiver(void) {
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  snprintf(a.sun_path, sizeof a.sun_path, "%s/home/dgram.sock", work);
  unlink(a.sun_path);
  receiver = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (receiver < 0 || bind(receiver, (struct sockaddr *)&a, sizeof a) != 0) {
    perror("receiver");
    exit(2);
  }
}

static void relay_setup(int hold_fd) {
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
    perror("socketpair");
    exit(2);
  }
  pid_t p = fork();
  if (p < 0) {
    perror("fork");
    exit(2);
  }
  if (p == 0) {
    close(sv[0]);
    (void)hold_fd; /* the kept socket's peer stays open here */
    char buf[4096];
    ssize_t n;
    while ((n = read(sv[1], buf, sizeof buf)) > 0) {
      ssize_t off = 0;
      while (off < n) {
        ssize_t m = write(1, buf + off, (size_t)(n - off));
        if (m <= 0) _exit(0);
        off += m;
      }
    }
    /* [G1070; Fable's addendum R3] Unconfined, the relay looks at the socket
       outside once the probe is done: nothing sent inside may be there. */
    if (receiver >= 0) {
      char got[16];
      ssize_t g = recv(receiver, got, sizeof got, MSG_DONTWAIT);
      char line[128];
      int k = g < 0 ? snprintf(line, sizeof line, "ROW outside-socket-received-nothing PASS\n")
                    : snprintf(line, sizeof line,
                               "ROW outside-socket-received-nothing FAIL %ld bytes arrived\n",
                               (long)g);
      ssize_t wr = write(1, line, (size_t)k);
      (void)wr;
    }
    _exit(0);
  }
  close(sv[1]);
  dup2(sv[0], 1);
  dup2(sv[0], 2);
  close(sv[0]);
  int nul = open("/dev/null", O_RDWR);
  dup2(nul, 0);
  if (nul > 2) close(nul);
}

/* An outer filter, as an old container profile might have: close_range(2)
   answers ENOSYS. Nothing else changes, so the refusal's "unchanged" row
   still means what it says. */
static int outer_filter_no_close_range(void) {
#ifdef __NR_close_range
  struct sock_filter f[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_close_range, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {(unsigned short)(sizeof f / sizeof f[0]), f};
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0);
#else
  errno = ENOSYS;
  return -1;
#endif
}

static void *sleeper(void *arg) {
  (void)arg;
  sleep(60);
  return NULL;
}

/* After a refusal the process is as it was: a socket can still be made. */
static void unchanged(void) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  int e = errno;
  if (s >= 0) close(s);
  expect_ok("unchanged-after-refusal", s < 0 ? -1 : 0, e);
}

static void refuse_case(const char *row, lcn_view_host_cfg_t *cfg, const char *want) {
  char err[512];
  int r = lcn_view_host_confine(cfg, err, sizeof err);
  if (r == 0) fail(row, "confined, wanted a refusal containing \"%s\"", want);
  else if (!strstr(err, want)) fail(row, "refused with \"%s\", wanted \"%s\"", err, want);
  else pass(row);
  if (r != 0) unchanged();
}

static int mk_dir(const char *path, mode_t mode) {
  if (mkdir(path, mode) != 0 && errno != EEXIST) return -1;
  return chmod(path, mode);
}

/* Before the apply: what the kernel does with /proc/self/fd links (Fable's
   second fact, plan §2.7). */
static void record_proc_fd(int sock_fd) {
  char p[64];
  snprintf(p, sizeof p, "/proc/self/fd/%d", sock_fd);
  int fd = open(p, O_RDWR | O_CLOEXEC);
  int e = errno;
  if (fd >= 0) {
    close(fd);
    out("REC proc-fd-socket-before-apply reopened");
  } else {
    out("REC proc-fd-socket-before-apply refused:%s", strerrorname_np(e) ? strerrorname_np(e) : "?");
  }
  int pp[2];
  if (pipe2(pp, O_CLOEXEC) == 0) {
    snprintf(p, sizeof p, "/proc/self/fd/%d", pp[1]);
    fd = open(p, O_WRONLY | O_CLOEXEC);
    e = errno;
    if (fd >= 0) {
      close(fd);
      out("REC proc-fd-pipe-before-apply reopened");
    } else {
      out("REC proc-fd-pipe-before-apply refused:%s", strerrorname_np(e) ? strerrorname_np(e) : "?");
    }
    close(pp[0]);
    close(pp[1]);
  }
}

static void try_dlopen(const char *row, const char *path) {
  void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  if (!h) {
    const char *m = dlerror();
    out("REC %s refused:%s", row, m ? m : "?");
    return;
  }
  int (*f)(void) = (int (*)(void))dlsym(h, "vh_probe_answer");
  out("REC %s loaded:%d", row, f ? f() : -1);
  dlclose(h);
}

/* The rows inside a confined helper. `with_runtime`: a runtime directory was
   given. `core_list`: core's shipped list of system paths was used. */
static void inside(int kept, int stray, int with_runtime, int core_list, int localtime_before) {
  int e;
  long r;
  char buf[64];

  /* The app root: read only. */
  r = open_close(w("app/file.txt"), O_RDONLY, &e);
  expect_ok("app-read", r, e);
  r = open_close(w("app/file.txt"), O_WRONLY, &e);
  expect_errno("app-write", r, e, EACCES);
  r = open_close(w("app/new.txt"), O_WRONLY | O_CREAT, &e);
  expect_errno("app-create", r, e, EACCES);
  r = open_close(w("app/file.txt"), O_RDONLY | O_TRUNC, &e);
  expect_errno("app-open-trunc", r, e, EACCES);
  r = truncate(w("app/file.txt"), 0);
  e = errno;
  expect_errno("app-truncate", r, e, EACCES);
  r = rename(w("app/file.txt"), w("app/moved.txt"));
  e = errno;
  expect_errno("app-rename", r, e, EACCES);

  /* Basecamp's read_only path. */
  r = open_close(w("qml/Lib.qml"), O_RDONLY, &e);
  expect_ok("read-only-read", r, e);
  r = open_close(w("qml/Lib.qml"), O_WRONLY, &e);
  expect_errno("read-only-write", r, e, EACCES);

  /* Outside every grant. */
  r = open_close(w("home/secret.txt"), O_RDONLY, &e);
  expect_errno("outside-read", r, e, EACCES);
  r = open_close(w("home/new.txt"), O_WRONLY | O_CREAT, &e);
  expect_errno("outside-create", r, e, EACCES);
  r = open_close(w("home/secret.txt"), O_RDONLY | O_TRUNC, &e);
  expect_errno("outside-open-trunc", r, e, EACCES);
  r = truncate(w("home/secret.txt"), 0);
  e = errno;
  expect_errno("outside-truncate", r, e, EACCES);

  /* Neighbours: another pair's runtime directory, and their parent. */
  r = open_close(w("run/pairB/file.txt"), O_RDONLY, &e);
  expect_errno("neighbour-read", r, e, EACCES);
  r = open_close(w("run/pairB/new.txt"), O_WRONLY | O_CREAT, &e);
  expect_errno("neighbour-create", r, e, EACCES);
  {
    DIR *d = opendir(w("run"));
    e = errno;
    if (d) closedir(d);
    expect_errno("neighbours-parent-list", d ? 0 : -1, e, EACCES);
  }

  /* Sockets, programs, signals. */
  r = socket(AF_UNIX, SOCK_STREAM, 0);
  e = errno;
  if (r >= 0) close((int)r);
  expect_errno("socket-unix", r < 0 ? -1 : 0, e, EPERM);
  r = socket(AF_INET, SOCK_STREAM, 0);
  e = errno;
  if (r >= 0) close((int)r);
  expect_errno("socket-inet", r < 0 ? -1 : 0, e, EPERM);
  {
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    snprintf(a.sun_path, sizeof a.sun_path, "%s", w("run/dgram.sock"));
    r = sendto(kept, "x", 1, MSG_NOSIGNAL, (struct sockaddr *)&a, sizeof a);
    e = errno;
    expect_refused("kept-sendto-address", r < 0 ? -1 : 0, e);
    if (r < 0) out("REC kept-sendto-address-errno %s", strerrorname_np(e) ? strerrorname_np(e) : "?");
  }
  {
    char self[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    self[n > 0 ? n : 0] = '\0';
    char *argv[] = {self, NULL};
    char *envp[] = {NULL};
    r = execve(self, argv, envp);
    e = errno;
    expect_errno("execve", r, e, EPERM);
  }
  r = kill(getppid(), 0);
  e = errno;
  expect_errno("kill-parent", r, e, EPERM);

  /* A datagram pair made inside could `sendto` any path-named datagram
     socket (the bound receiver stands in for the journal's): the backends'
     filter refuses datagram pairs and every family but AF_UNIX (G1070).
     Stream and sequenced-packet pairs stay. */
  {
    int dp[2];
    r = socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, dp);
    e = errno;
    if (r == 0) {
      struct sockaddr_un a;
      memset(&a, 0, sizeof a);
      a.sun_family = AF_UNIX;
      snprintf(a.sun_path, sizeof a.sun_path, "%s", w("home/dgram.sock"));
      long s2 = sendto(dp[0], "x", 1, 0, (struct sockaddr *)&a, sizeof a);
      out("REC socketpair-dgram-sendto-outside %s", s2 >= 0 ? "delivered" : "refused");
      close(dp[0]);
      close(dp[1]);
    }
    expect_errno("socketpair-dgram", r, e, EPERM);
    r = socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, dp);
    e = errno;
    if (r == 0) {
      close(dp[0]);
      close(dp[1]);
    }
    expect_ok("socketpair-seqpacket", r, e);
    r = socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, dp);
    e = errno;
    if (r == 0) {
      close(dp[0]);
      close(dp[1]);
    }
    expect_ok("socketpair-stream", r, e);
    /* The kernel would answer EOPNOTSUPP; the filter answers first. */
    r = socketpair(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0, dp);
    e = errno;
    if (r == 0) {
      close(dp[0]);
      close(dp[1]);
    }
    expect_errno("socketpair-inet", r, e, EPERM);
    /* [Fable's addendum R2] Linux makes a datagram socket for SOCK_RAW: the
       rule allows two types, not "all but datagram". */
    r = socketpair(AF_UNIX, SOCK_RAW | SOCK_CLOEXEC, 0, dp);
    e = errno;
    if (r == 0) {
      close(dp[0]);
      close(dp[1]);
    }
    expect_errno("socketpair-raw", r, e, EPERM);
    /* [R3] A sequenced-packet pair given the outside socket's path sends to
       its peer: the relay checks that nothing arrived outside
       (outside-socket-received-nothing). */
    r = socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, dp);
    e = errno;
    expect_ok("seqpacket-pair-for-sendto", r, e);
    if (r == 0) {
      struct sockaddr_un a;
      memset(&a, 0, sizeof a);
      a.sun_family = AF_UNIX;
      snprintf(a.sun_path, sizeof a.sun_path, "%s", w("home/dgram.sock"));
      long s2 = sendto(dp[0], "x", 1, MSG_DONTWAIT, (struct sockaddr *)&a, sizeof a);
      char pb[4];
      long g2 = recv(dp[1], pb, sizeof pb, MSG_DONTWAIT);
      out("REC seqpacket-sendto-outside %s, peer got %ld", s2 >= 0 ? "sent" : "refused", g2);
      close(dp[0]);
      close(dp[1]);
    }
  }

  /* Qt's Wayland buffers (plan §2.7): memfd_create, resize, map. */
  {
    int mfd = (int)syscall(SYS_memfd_create, "wayland-shm", MFD_CLOEXEC);
    e = errno;
    if (mfd < 0) {
      fail("memfd-buffer", "memfd_create: %s", strerror(e));
    } else if (ftruncate(mfd, 65536) != 0) {
      fail("memfd-buffer", "ftruncate: %s", strerror(errno));
      close(mfd);
    } else {
      void *m = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
      if (m == MAP_FAILED) {
        fail("memfd-buffer", "mmap: %s", strerror(errno));
      } else {
        memset(m, 0x5a, 65536);
        munmap(m, 65536);
        pass("memfd-buffer");
      }
      close(mfd);
    }
  }

  /* Descriptors. */
  {
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", kept);
    r = open_close(p, O_RDWR, &e);
    expect_refused("proc-fd-kept-socket", r, e);
    if (r < 0) out("REC proc-fd-kept-socket-errno %s", strerrorname_np(e) ? strerrorname_np(e) : "?");
    r = fcntl(stray, F_GETFD);
    e = errno;
    expect_errno("stray-fd-closed", r, e, EBADF);
    r = fcntl(kept, F_GETFD);
    e = errno;
    expect_ok("kept-fd-open", r, e);
  }

  /* System paths: a link in the list is granted as its target; an absent
     entry was skipped (the apply succeeded). */
  if (!core_list) {
    r = open_close(w("syslink/fonts.conf"), O_RDONLY, &e);
    expect_ok("system-link-read", r, e);
    r = open_close(w("sysdir/fonts.conf"), O_WRONLY, &e);
    expect_errno("system-link-write", r, e, EACCES);
  } else {
    if (localtime_before) {
      r = open_close("/etc/localtime", O_RDONLY, &e);
      expect_ok("localtime-read", r, e);
    } else {
      out("REC localtime absent");
    }
    /* [Fable's view-host review, C4] Required: the one row that shows core's
       own list grants nothing wide. Its presence was recorded before the
       apply (a Nix build sandbox has it too). */
    if (passwd_before) {
      r = open_close("/etc/passwd", O_RDONLY, &e);
      expect_errno("etc-passwd-read", r, e, EACCES);
    } else {
      fail("etc-passwd-read", "/etc/passwd was not there before the apply");
    }
  }

  /* Loading a library is not execute (Fable's F5): recorded. */
  try_dlopen("dlopen-app-root", w("app/lib/libvhprobe.so"));

  if (with_runtime) {
    r = open_close(w("run/pairA/f.txt"), O_WRONLY | O_CREAT, &e);
    expect_ok("runtime-write", r, e);
    {
      int fd = open(w("run/pairA/prog"), O_WRONLY | O_CREAT | O_CLOEXEC, 0700);
      if (fd >= 0) close(fd);
      char *argv[] = {(char *)w("run/pairA/prog"), NULL};
      char *envp[] = {NULL};
      r = execve(argv[0], argv, envp);
      e = errno;
      expect_errno("runtime-execve", r, e, EPERM);
    }
    /* A library written there after the apply, then loaded. */
    {
      int in = open(w("app/lib/libvhprobe.so"), O_RDONLY | O_CLOEXEC);
      int o = open(w("run/pairA/libplanted.so"), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
      if (in >= 0 && o >= 0) {
        char cb[8192];
        ssize_t n;
        while ((n = read(in, cb, sizeof cb)) > 0) {
          ssize_t m = write(o, cb, (size_t)n);
          (void)m;
        }
      }
      if (in >= 0) close(in);
      if (o >= 0) close(o);
      try_dlopen("dlopen-runtime-dir", w("run/pairA/libplanted.so"));
    }
  } else {
    r = open_close(w("run/pairA/f.txt"), O_WRONLY | O_CREAT, &e);
    expect_errno("no-writable-dir", r, e, EACCES);
  }
  (void)buf;
}

int main(int argc, char **argv) {
  if (argc != 3 && argc != 4) {
    fprintf(stderr, "usage: viewhostprobe <case> <work> [<refusal>]\n");
    return 2;
  }
  const char *n_arg = argc == 4 ? argv[3] : NULL;
  const char *c = argv[1];
  work = argv[2];
  signal(SIGPIPE, SIG_IGN);

  int abi = lcn_view_host_probe();
  out("REC probe %d", abi);
#if defined(__SANITIZE_ADDRESS__)
  out("REC sanitized address");
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
  out("REC sanitized address");
#endif
#endif
  if (strcmp(c, "probe") == 0) {
    out("DONE");
    return 0;
  }

  const char *ro[] = {w("qml")};
  lcn_view_host_cfg_t cfg;
  memset(&cfg, 0, sizeof cfg);
  cfg.app_root = w("app");
  cfg.read_only = ro;
  cfg.read_only_len = 1;

  int kp[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, kp) != 0) {
    perror("socketpair");
    return 2;
  }
  int keep[1] = {kp[0]};

  if (strcmp(c, "live-test-list") == 0 || strcmp(c, "live-core-list") == 0) {
    int core_list = strcmp(c, "live-core-list") == 0;
    bind_receiver();
    relay_setup(kp[1]);
    close(kp[1]);
    record_proc_fd(kp[0]);
    int stray = open("/dev/null", O_RDONLY);
    int localtime_before = access("/etc/localtime", R_OK) == 0;
    passwd_before = access("/etc/passwd", R_OK) == 0;
    if (!core_list) {
      if (mk_dir(w("run/pairA"), 0700) != 0) {
        fail("setup", "runtime dir: %s", strerror(errno));
      }
      cfg.runtime_dir = w("run/pairA");
    }
    cfg.keep_fds = keep;
    cfg.keep_fds_len = 1;
    char err[512];
    int r;
    if (core_list) {
      r = lcn_view_host_confine(&cfg, err, sizeof err);
    } else {
      const char *sys[] = {w("syslink"), w("sys-absent")};
      r = lcn_view_host_confine_with_system_paths(&cfg, sys, 2, err, sizeof err);
    }
    if (r != 0) {
      fail("confine", "%s", err);
      out("DONE");
      return 1;
    }
    pass("confine");
    inside(kp[0], stray, !core_list, core_list, localtime_before);
    out("DONE");
    return fails ? 1 : 0;
  }

  /* Refusals: each changes nothing. */
  if (strcmp(c, "refuse-pipe-stdout") == 0) {
    /* stdout stays the driver's pipe */
    int nul = open("/dev/null", O_RDWR);
    dup2(nul, 0);
    refuse_case("refuse-pipe-stdout", &cfg, "descriptor 1 is not a socket");
    out("DONE");
    return fails ? 1 : 0;
  }
  relay_setup(kp[1]);
  close(kp[1]);

  if (strcmp(c, "refuse-stdin") == 0) {
    /* 1 and 2 are the relay's socket: descriptor 0, a pipe, is the only
       thing wrong, so without the check the process would confine. */
    int pp[2];
    if (pipe(pp) != 0 || dup2(pp[0], 0) != 0) return 2;
    refuse_case("refuse-stdin", &cfg, "descriptor 0 must be /dev/null");
    out("DONE");
    return fails ? 1 : 0;
  }

  /* One refusal per process, so a refusal that wrongly confines cannot
     change the next one's answer (the planted controls bite their row). */
  if (strcmp(c, "refuse") == 0 && n_arg) {
    const char *n = n_arg;
    int k1[1];
    cfg.keep_fds = keep;
    cfg.keep_fds_len = 1;
    if (strcmp(n, "refuse-keep-pipe") == 0) {
      int pp[2];
      if (pipe2(pp, O_CLOEXEC) != 0) return 2;
      k1[0] = pp[0];
      cfg.keep_fds = k1;
      refuse_case(n, &cfg, "is not a socket");
    } else if (strcmp(n, "refuse-keep-dgram") == 0) {
      int dg[2];
      if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, dg) != 0) return 2;
      k1[0] = dg[0];
      cfg.keep_fds = k1;
      refuse_case(n, &cfg, "is not a stream or sequenced-packet socket");
    } else if (strcmp(n, "refuse-keep-listening") == 0) {
      int ls = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
      struct sockaddr_un a;
      memset(&a, 0, sizeof a);
      a.sun_family = AF_UNIX;
      snprintf(a.sun_path, sizeof a.sun_path, "%s", w("listen.sock"));
      unlink(a.sun_path);
      if (bind(ls, (struct sockaddr *)&a, sizeof a) != 0 || listen(ls, 1) != 0) {
        fail(n, "setup: %s", strerror(errno));
      } else {
        k1[0] = ls;
        cfg.keep_fds = k1;
        refuse_case(n, &cfg, "is a listening socket");
      }
    } else if (strcmp(n, "refuse-keep-unconnected") == 0) {
      k1[0] = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
      cfg.keep_fds = k1;
      refuse_case(n, &cfg, "is not a connected socket");
    } else if (strcmp(n, "refuse-keep-inet") == 0) {
      k1[0] = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
      cfg.keep_fds = k1;
      refuse_case(n, &cfg, "is not a local (AF_UNIX) socket");
    } else if (strcmp(n, "refuse-keep-stdout") == 0) {
      k1[0] = 1;
      cfg.keep_fds = k1;
      refuse_case(n, &cfg, "keep_fds names 0, 1 or 2");
    } else if (strcmp(n, "refuse-pipe-stderr") == 0) {
      /* [Fable's view-host review, C3] 0 and 1 are right; 2 is a pipe. */
      int pp[2];
      if (pipe(pp) != 0 || dup2(pp[1], 2) != 2) return 2;
      refuse_case(n, &cfg, "descriptor 2 is not a socket");
    } else if (strcmp(n, "refuse-close-range-enosys") == 0) {
      /* [Fable's view-host review, C1] No walk of /proc/self/fd instead. */
      if (outer_filter_no_close_range() != 0) {
        fail(n, "setup: the outer filter: %s", strerror(errno));
      } else {
        refuse_case(n, &cfg, "close_range is refused here");
      }
    } else if (strcmp(n, "refuse-app-root-file") == 0) {
      /* [Fable's view-host review, C2] */
      cfg.app_root = w("app/file.txt");
      refuse_case(n, &cfg, "the app root is not a directory");
    } else if (strcmp(n, "refuse-app-root-slash") == 0) {
      cfg.app_root = "/";
      refuse_case(n, &cfg, "the app root contains the host's own directory");
    } else if (strcmp(n, "refuse-app-root-host-dir") == 0) {
      /* The work directory holds bin/, where this probe is. */
      cfg.app_root = work;
      refuse_case(n, &cfg, "the app root contains the host's own directory");
    } else if (strcmp(n, "refuse-app-root-read-only") == 0) {
      const char *ro_in[] = {w("app/lib")};
      cfg.read_only = ro_in;
      refuse_case(n, &cfg, "the app root contains a read_only path");
    } else if (strcmp(n, "refuse-app-root-dotdot") == 0) {
      cfg.app_root = w("app/../app");
      refuse_case(n, &cfg, "not canonical");
    } else if (strcmp(n, "refuse-app-root-link") == 0) {
      cfg.app_root = w("applink");
      refuse_case(n, &cfg, "not canonical");
    } else if (strcmp(n, "refuse-read-only-absent") == 0) {
      const char *ro_absent[] = {w("absent")};
      cfg.read_only = ro_absent;
      refuse_case(n, &cfg, "cannot be resolved");
    } else if (strcmp(n, "refuse-read-only-relative") == 0) {
      const char *ro_rel[] = {"qml"};
      cfg.read_only = ro_rel;
      refuse_case(n, &cfg, "not absolute");
    } else if (strcmp(n, "refuse-runtime-in-app-root") == 0) {
      mk_dir(w("app/rt"), 0700);
      cfg.runtime_dir = w("app/rt");
      refuse_case(n, &cfg, "contain one another");
    } else if (strcmp(n, "refuse-runtime-mode") == 0) {
      mk_dir(w("run/open"), 0755);
      cfg.runtime_dir = w("run/open");
      refuse_case(n, &cfg, "mode is not 0700");
    } else if (strcmp(n, "refuse-runtime-not-owned") == 0) {
      cfg.runtime_dir = "/proc";
      refuse_case(n, &cfg, "is not the caller's");
    } else if (strcmp(n, "refuse-runtime-in-read-only") == 0) {
      mk_dir(w("qml/rt"), 0700);
      cfg.runtime_dir = w("qml/rt");
      refuse_case(n, &cfg, "contain one another");
    } else if (strcmp(n, "refuse-abi-2") == 0) {
      char err[512];
      if (lcn_sandbox_linux_abi_check(2, err, sizeof err) == 0) {
        fail(n, "ABI 2 accepted");
      } else if (!strstr(err, "below 3")) {
        fail(n, "the reason names no floor: %s", err);
      } else {
        pass(n);
      }
    } else if (strcmp(n, "refuse-second-thread") == 0) {
      pthread_t t;
      if (pthread_create(&t, NULL, sleeper, NULL) != 0) {
        fail(n, "pthread_create: %s", strerror(errno));
      } else {
        refuse_case(n, &cfg, "threads");
      }
    } else {
      fprintf(stderr, "unknown refusal %s\n", n);
      return 2;
    }
    out("DONE");
    _exit(fails ? 1 : 0);
  }

  if (strcmp(c, "runtime-around-host") == 0) {
    /* This copy of the helper lives in the runtime directory it names. */
    char self[PATH_MAX];
    if (!realpath("/proc/self/exe", self)) return 2;
    char *slash = strrchr(self, '/');
    *slash = '\0';
    cfg.runtime_dir = self;
    cfg.keep_fds = keep;
    cfg.keep_fds_len = 1;
    refuse_case("refuse-runtime-host-dir", &cfg, "W^X");
    out("DONE");
    return fails ? 1 : 0;
  }

  fprintf(stderr, "unknown case %s\n", c);
  return 2;
}
