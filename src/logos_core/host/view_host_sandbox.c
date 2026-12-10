/* View-host confinement (DECISIONS G1060-G1069): core's policy for
   Basecamp's out-of-process QML view host, over the backends' sandbox.

   In order, and any failure refuses (-1 and a reason):
   1. the Landlock ABI reaches the floor (G996);
   2. the process has one thread (Landlock binds the calling thread);
   3. the paths: present, absolute, canonical; the writable directory, when
      given, private and apart from every read and execute grant;
   4. the descriptors: 0 is /dev/null; 1, 2 and the kept ones are connected
      AF_UNIX stream or sequenced-packet sockets, not listening (G1062);
   5. every other descriptor is closed;
   6. core's system paths are resolved, the absent ones skipped (G1069);
   7. the view host's own filter (`socketpair` for stream and
      sequenced-packet pairs only, G1062), then `lcn_sandbox_linux_apply`
      with no network, no process spawn, the host's own directory read +
      execute (G1061).
   Steps 1-4 change nothing: a refusal there leaves the process as it was. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "view_host_sandbox.h"

#include <stdio.h>
#include <string.h>

#if defined(__linux__)

#include "sandbox_linux.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SO_DOMAIN
#define SO_DOMAIN 39
#endif
#ifndef __NR_close_range
#define __NR_close_range 436 /* the same on every architecture from 424 on */
#endif

/* [G1069] Core's system paths a view host reads: fonts and the time zone.
   Each is resolved (a link is granted as its target), and skipped when
   absent. The list comes from the measured run of the real host
   (tier5-plans/view-host-confinement-plan.md §2.8). Links inside a granted
   directory are not followed: fontconfig's rules in /etc/fonts/conf.d link
   into /usr/share/fontconfig/conf.avail (Debian, Ubuntu, Fedora; measured on
   Ubuntu 24.04), so that directory is listed itself. */
static const char *const lcn_vh_system_paths[] = {
    "/etc/fonts",
    "/usr/share/fontconfig",
    "/usr/share/fonts",
    "/usr/local/share/fonts",
    "/var/cache/fontconfig",
    "/etc/localtime",
    "/usr/share/zoneinfo",
};

#if defined(__x86_64__)
#define LCN_VH_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define LCN_VH_AUDIT_ARCH AUDIT_ARCH_AARCH64
#endif

#define LCN_VH_MAX_KEEP 64
#define LCN_VH_MAX_READ 64

static void vh_err(char *errbuf, int errcap, const char *msg) {
  if (errbuf && errcap > 0) snprintf(errbuf, (size_t)errcap, "%s", msg);
}

static void vh_err2(char *errbuf, int errcap, const char *msg, const char *what) {
  if (errbuf && errcap > 0) snprintf(errbuf, (size_t)errcap, "%s: %s", msg, what);
}

static void vh_errno(char *errbuf, int errcap, const char *msg, int e) {
  if (errbuf && errcap > 0) snprintf(errbuf, (size_t)errcap, "%s: %s", msg, strerror(e));
}

static void vh_errfd(char *errbuf, int errcap, int fd, const char *msg) {
  if (errbuf && errcap > 0) snprintf(errbuf, (size_t)errcap, "descriptor %d %s", fd, msg);
}

/* `inner` is `outer` or below it. */
static int vh_within(const char *inner, const char *outer) {
  size_t n = strlen(outer);
  if (n == 1 && outer[0] == '/') return 1;
  if (strncmp(inner, outer, n) != 0) return 0;
  return inner[n] == '\0' || inner[n] == '/';
}

static int vh_overlap(const char *a, const char *b) {
  return vh_within(a, b) || vh_within(b, a);
}

/* Absolute, its own canonical form, and present. */
static int vh_check_path(const char *path, const char *what, char *errbuf, int errcap) {
  if (!path || path[0] != '/') {
    vh_err2(errbuf, errcap, "a path is not absolute", what);
    return -1;
  }
  char resolved[PATH_MAX];
  if (!realpath(path, resolved)) {
    char msg[96];
    snprintf(msg, sizeof msg, "%s cannot be resolved", what);
    vh_errno(errbuf, errcap, msg, errno);
    return -1;
  }
  if (strcmp(resolved, path) != 0) {
    vh_err2(errbuf, errcap, "a path is not canonical (a symbolic link is on it, or . or ..)", what);
    return -1;
  }
  return 0;
}

static int vh_one_thread(char *errbuf, int errcap) {
  DIR *d = opendir("/proc/self/task");
  if (!d) {
    vh_errno(errbuf, errcap, "cannot list /proc/self/task", errno);
    return -1;
  }
  int n = 0;
  struct dirent *e;
  while ((e = readdir(d)) != NULL) {
    if (e->d_name[0] == '.') continue;
    n++;
  }
  closedir(d);
  if (n != 1) {
    char msg[128];
    snprintf(msg, sizeof msg,
             "the process has %d threads; confine it before any thread starts", n);
    vh_err(errbuf, errcap, msg);
    return -1;
  }
  return 0;
}

static int vh_check_null_fd0(char *errbuf, int errcap) {
  struct stat a, b;
  if (fstat(0, &a) != 0) {
    vh_err(errbuf, errcap, "descriptor 0 is not open; it must be /dev/null");
    return -1;
  }
  if (stat("/dev/null", &b) != 0) {
    vh_errno(errbuf, errcap, "cannot stat /dev/null", errno);
    return -1;
  }
  if (!S_ISCHR(a.st_mode) || a.st_rdev != b.st_rdev) {
    vh_err(errbuf, errcap, "descriptor 0 must be /dev/null");
    return -1;
  }
  return 0;
}

/* [G1062; Fable's F2] A connected AF_UNIX socket of type SOCK_STREAM or
   SOCK_SEQPACKET that is not listening. The filter has no rule for
   `sendto` with an address nor for `accept`: a datagram socket could send to
   any datagram socket the user may write, a listening one hands out
   connections. */
static int vh_check_socket(int fd, char *errbuf, int errcap) {
  struct stat st;
  if (fstat(fd, &st) != 0) {
    vh_errfd(errbuf, errcap, fd, "is not open");
    return -1;
  }
  if (!S_ISSOCK(st.st_mode)) {
    vh_errfd(errbuf, errcap, fd, "is not a socket");
    return -1;
  }
  int v = 0;
  socklen_t len = sizeof v;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &v, &len) != 0 || v != AF_UNIX) {
    vh_errfd(errbuf, errcap, fd, "is not a local (AF_UNIX) socket");
    return -1;
  }
  len = sizeof v;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &v, &len) != 0 ||
      (v != SOCK_STREAM && v != SOCK_SEQPACKET)) {
    vh_errfd(errbuf, errcap, fd, "is not a stream or sequenced-packet socket");
    return -1;
  }
  len = sizeof v;
  if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &v, &len) != 0 || v != 0) {
    vh_errfd(errbuf, errcap, fd, "is a listening socket");
    return -1;
  }
  struct sockaddr_storage peer;
  socklen_t plen = sizeof peer;
  if (getpeername(fd, (struct sockaddr *)&peer, &plen) != 0) {
    vh_errfd(errbuf, errcap, fd, "is not a connected socket");
    return -1;
  }
  return 0;
}

/* [G1062; found while building, 2026-12-10] The backends' filter leaves
   `socketpair` open (docs/PERMISSIONS.md), so a confined host could make a
   datagram pair and `sendto` any path-named datagram socket the user may
   write, which the descriptor check (Fable's F2) is there to prevent. For a
   view host, `socketpair` makes stream and sequenced-packet pairs only: a
   filter of the view host's own, stacked under the backends' one. Another
   architecture's numbers are left to the backends' filter, which refuses
   them. */
static int vh_socketpair_filter(char *errbuf, int errcap) {
#if defined(LCN_VH_AUDIT_ARCH) && defined(__NR_socketpair)
  struct sock_filter f[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, LCN_VH_AUDIT_ARCH, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socketpair, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
      /* The type, without SOCK_NONBLOCK and SOCK_CLOEXEC: the low 32 bits
         of the second argument (both architectures are little-endian). */
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
      BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xf),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SOCK_STREAM, 2, 0),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SOCK_SEQPACKET, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog;
  prog.len = (unsigned short)(sizeof f / sizeof f[0]);
  prog.filter = f;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    vh_errno(errbuf, errcap, "prctl(PR_SET_NO_NEW_PRIVS)", errno);
    return -1;
  }
  if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) != 0) {
    vh_errno(errbuf, errcap, "the view host's socketpair filter", errno);
    return -1;
  }
  return 0;
#else
  vh_err(errbuf, errcap, "no socketpair filter for this architecture");
  return -1;
#endif
}

static int vh_cmp_int(const void *a, const void *b) {
  int x = *(const int *)a, y = *(const int *)b;
  return (x > y) - (x < y);
}

static int vh_close_range(unsigned lo, unsigned hi) {
  if (lo > hi) return 0;
  if (syscall(__NR_close_range, lo, hi, 0U) == 0) return 0;
  if (errno != ENOSYS) return -1;
  /* No close_range: walk what is open. */
  DIR *d = opendir("/proc/self/fd");
  if (!d) return -1;
  int dfd = dirfd(d);
  int fds[1024];
  int n = 0;
  struct dirent *e;
  while ((e = readdir(d)) != NULL && n < 1024) {
    if (e->d_name[0] == '.') continue;
    long fd = strtol(e->d_name, NULL, 10);
    if (fd == dfd || fd < (long)lo || fd > (long)hi) continue;
    fds[n++] = (int)fd;
  }
  closedir(d);
  for (int i = 0; i < n; i++) close(fds[i]);
  return 0;
}

/* The checks and the apply, over a list of system paths. */
static int vh_confine(const lcn_view_host_cfg_t *cfg, const char *const *sys, int sys_len,
                      char *errbuf, int errcap) {
  if (errbuf && errcap > 0) errbuf[0] = '\0';
  if (!cfg) {
    vh_err(errbuf, errcap, "no configuration");
    return -1;
  }

  /* 1. The floor. */
  int abi = lcn_sandbox_linux_probe();
  if (lcn_sandbox_linux_abi_check(abi, errbuf, errcap) != 0) return -1;

  /* 2. One thread. */
  if (vh_one_thread(errbuf, errcap) != 0) return -1;

  /* 3. Paths. */
  if (!cfg->app_root) {
    vh_err(errbuf, errcap, "no app root");
    return -1;
  }
  if (vh_check_path(cfg->app_root, "the app root", errbuf, errcap) != 0) return -1;
  if (cfg->read_only_len < 0 || cfg->read_only_len > LCN_VH_MAX_READ ||
      (cfg->read_only_len > 0 && !cfg->read_only)) {
    vh_err(errbuf, errcap, "read_only has a bad length");
    return -1;
  }
  for (int i = 0; i < cfg->read_only_len; i++) {
    if (vh_check_path(cfg->read_only[i], "a read_only path", errbuf, errcap) != 0) return -1;
  }
  char self_exe[PATH_MAX];
  if (!realpath("/proc/self/exe", self_exe)) {
    vh_errno(errbuf, errcap, "cannot resolve /proc/self/exe", errno);
    return -1;
  }
  char host_dir[PATH_MAX];
  snprintf(host_dir, sizeof host_dir, "%s", self_exe);
  char *slash = strrchr(host_dir, '/');
  if (!slash) {
    vh_err(errbuf, errcap, "cannot find the host's directory");
    return -1;
  }
  if (slash == host_dir) slash[1] = '\0'; else *slash = '\0';
  if (cfg->runtime_dir) {
    const char *rd = cfg->runtime_dir;
    if (vh_check_path(rd, "the runtime directory", errbuf, errcap) != 0) return -1;
    struct stat st;
    if (lstat(rd, &st) != 0 || !S_ISDIR(st.st_mode)) {
      vh_err(errbuf, errcap, "the runtime directory is not a directory");
      return -1;
    }
    if (st.st_uid != geteuid()) {
      vh_err(errbuf, errcap, "the runtime directory is not the caller's");
      return -1;
    }
    if ((st.st_mode & 07777) != 0700) {
      vh_err(errbuf, errcap, "the runtime directory's mode is not 0700");
      return -1;
    }
    if (vh_overlap(rd, cfg->app_root)) {
      vh_err(errbuf, errcap, "the runtime directory and the app root contain one another");
      return -1;
    }
    for (int i = 0; i < cfg->read_only_len; i++) {
      if (vh_overlap(rd, cfg->read_only[i])) {
        vh_err(errbuf, errcap, "the runtime directory and a read_only path contain one another");
        return -1;
      }
    }
    if (vh_overlap(rd, host_dir) || vh_within(rd, "/nix/store")) {
      vh_err(errbuf, errcap,
             "the runtime directory and the host's directory contain one another (W^X)");
      return -1;
    }
  }

  /* 4. Descriptors. */
  if (cfg->keep_fds_len < 0 || cfg->keep_fds_len > LCN_VH_MAX_KEEP ||
      (cfg->keep_fds_len > 0 && !cfg->keep_fds)) {
    vh_err(errbuf, errcap, "keep_fds has a bad length");
    return -1;
  }
  int keep[LCN_VH_MAX_KEEP];
  for (int i = 0; i < cfg->keep_fds_len; i++) {
    keep[i] = cfg->keep_fds[i];
    if (keep[i] < 3) {
      vh_err(errbuf, errcap, "keep_fds names 0, 1 or 2, which are kept anyway");
      return -1;
    }
  }
  qsort(keep, (size_t)cfg->keep_fds_len, sizeof keep[0], vh_cmp_int);
  for (int i = 1; i < cfg->keep_fds_len; i++) {
    if (keep[i] == keep[i - 1]) {
      vh_err(errbuf, errcap, "keep_fds names a descriptor twice");
      return -1;
    }
  }
  if (vh_check_null_fd0(errbuf, errcap) != 0) return -1;
  if (vh_check_socket(1, errbuf, errcap) != 0) return -1;
  if (vh_check_socket(2, errbuf, errcap) != 0) return -1;
  for (int i = 0; i < cfg->keep_fds_len; i++) {
    if (vh_check_socket(keep[i], errbuf, errcap) != 0) return -1;
  }

  /* 5. Close every other descriptor. */
  unsigned lo = 3;
  for (int i = 0; i < cfg->keep_fds_len; i++) {
    if (vh_close_range(lo, (unsigned)keep[i] - 1U) != 0) {
      vh_errno(errbuf, errcap, "cannot close the descriptors not kept", errno);
      return -1;
    }
    lo = (unsigned)keep[i] + 1U;
  }
  if (vh_close_range(lo, ~0U) != 0) {
    vh_errno(errbuf, errcap, "cannot close the descriptors not kept", errno);
    return -1;
  }

  /* 6. Core's system paths, resolved; the absent ones skipped. */
  static char sys_real[LCN_VH_MAX_READ][PATH_MAX];
  char *fs_read[1 + 2 * LCN_VH_MAX_READ];
  int nread = 0;
  fs_read[nread++] = (char *)cfg->app_root;
  for (int i = 0; i < cfg->read_only_len; i++) fs_read[nread++] = (char *)cfg->read_only[i];
  if (sys_len < 0 || sys_len > LCN_VH_MAX_READ) {
    vh_err(errbuf, errcap, "too many system paths");
    return -1;
  }
  for (int i = 0; i < sys_len; i++) {
    if (!sys[i] || !realpath(sys[i], sys_real[i])) continue;
    int dup = 0;
    for (int j = 0; j < nread; j++) {
      if (strcmp(fs_read[j], sys_real[i]) == 0) dup = 1;
    }
    if (!dup) fs_read[nread++] = sys_real[i];
  }

  /* 7. Apply: the view host's socketpair filter, then the backends'
     sandbox, no network, no process spawn. */
  if (vh_socketpair_filter(errbuf, errcap) != 0) return -1;

  char *fs_write[1];
  lcn_sandbox_linux_cfg_t sc;
  memset(&sc, 0, sizeof sc);
  sc.artifact_path = self_exe;
  sc.state_dir = NULL;
  sc.fs_read = fs_read;
  sc.fs_read_len = nread;
  if (cfg->runtime_dir) {
    fs_write[0] = (char *)cfg->runtime_dir;
    sc.fs_write = fs_write;
    sc.fs_write_len = 1;
  }
  sc.process_spawn = 0;
  return lcn_sandbox_linux_apply(&sc, errbuf, errcap);
}

int lcn_view_host_probe(void) {
  int abi = lcn_sandbox_linux_probe();
  return abi >= LCN_SANDBOX_LINUX_MIN_ABI ? abi : 0;
}

int lcn_view_host_confine(const lcn_view_host_cfg_t *cfg, char *errbuf, int errcap) {
  return vh_confine(cfg, lcn_vh_system_paths,
                    (int)(sizeof lcn_vh_system_paths / sizeof lcn_vh_system_paths[0]),
                    errbuf, errcap);
}

#ifdef LCN_VIEW_HOST_TESTING
/* Test builds only (tests/support/viewhostprobe.c): the same entry over a
   list of system paths the test makes. `no-test-hooks` finds this marker in
   any deployed output built with the define. */
const char lcn_view_host_testing_marker[] = "LCN_TEST_HOOKS_BUILD";
int lcn_view_host_confine_with_system_paths(const lcn_view_host_cfg_t *cfg,
                                            const char *const *sys, int sys_len,
                                            char *errbuf, int errcap) {
  (void)lcn_view_host_testing_marker[0];
  return vh_confine(cfg, sys, sys_len, errbuf, errcap);
}
#endif

#else /* not Linux */

int lcn_view_host_probe(void) { return 0; }

int lcn_view_host_confine(const lcn_view_host_cfg_t *cfg, char *errbuf, int errcap) {
  (void)cfg;
  if (errbuf && errcap > 0) {
    snprintf(errbuf, (size_t)errcap,
             "view-host confinement is Linux-only in this cut (G1064)");
  }
  return -1;
}

#endif
