/* The sandbox entry's own checks and the closing of descriptors (C1 plan
   §2.9; DECISIONS G1117-G1119; docs/HOST-PROGRAM.md §9). Linux and macOS.

   `host/main.nim`'s `applyInitialSandbox` calls them after it read the
   `sandbox` message and before the platform's sandbox (`sandbox.applySandbox`):
   the checks first, which change nothing, then the closing, then the apply.
   The checks are those of `view_host_sandbox.c` steps 2 to 5, which this entry
   replaces once C2 adds the resource folder and the display (G1120). */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "member_sandbox.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__)
#include <dirent.h>
#include <sys/syscall.h>
#ifndef __NR_close_range
#define __NR_close_range 436 /* the same on every architecture from 424 on */
#endif
#elif defined(__APPLE__)
#include <libproc.h>
#include <mach/mach.h>
#include <sys/proc_info.h>
#endif

static void msb_err(char *errbuf, int errcap, const char *msg) {
  if (errbuf && errcap > 0) snprintf(errbuf, (size_t)errcap, "%s", msg);
}

static void msb_errno(char *errbuf, int errcap, const char *msg, int e) {
  if (errbuf && errcap > 0) snprintf(errbuf, (size_t)errcap, "%s: %s", msg, strerror(e));
}

static void msb_errfd(char *errbuf, int errcap, int fd, const char *msg) {
  if (errbuf && errcap > 0) snprintf(errbuf, (size_t)errcap, "kept descriptor %d %s", fd, msg);
}

/* [G1119] Landlock binds the calling thread: a thread started before the
   entry would run unconfined. On macOS Seatbelt covers the whole process, but
   a second thread could open descriptors while they are being closed. */
int lcn_msb_one_thread(char *errbuf, int errcap) {
  int n = 0;
#if defined(__linux__)
  DIR *d = opendir("/proc/self/task");
  if (!d) {
    msb_errno(errbuf, errcap, "cannot list /proc/self/task", errno);
    return -1;
  }
  struct dirent *e;
  while ((e = readdir(d)) != NULL) {
    if (e->d_name[0] == '.') continue;
    n++;
  }
  closedir(d);
#elif defined(__APPLE__)
  thread_act_array_t threads = NULL;
  mach_msg_type_number_t count = 0;
  kern_return_t kr = task_threads(mach_task_self(), &threads, &count);
  if (kr != KERN_SUCCESS) {
    msb_err(errbuf, errcap, "cannot count the process's threads (task_threads)");
    return -1;
  }
  for (mach_msg_type_number_t i = 0; i < count; i++) {
    mach_port_deallocate(mach_task_self(), threads[i]);
  }
  vm_deallocate(mach_task_self(), (vm_address_t)threads, count * sizeof threads[0]);
  n = (int)count;
#else
  msb_err(errbuf, errcap, "the sandbox entry runs on Linux and macOS only");
  return -1;
#endif
  if (n != 1) {
    char msg[160];
    snprintf(msg, sizeof msg,
             "the process has %d threads; call the sandbox entry before any thread starts", n);
    msb_err(errbuf, errcap, msg);
    return -1;
  }
  return 0;
}

int lcn_msb_check_read(int index, const char *path, char *errbuf, int errcap) {
  /* [LOADER l.633-635] The message reaches the Loader's error, which names no
     host path: the entry is named by its position in read_only, which the
     program knows (Fable's M2 code review, finding 2). */
  char msg[160];
  if (!path || path[0] != '/') {
    snprintf(msg, sizeof msg, "read_only[%d] is not absolute", index);
    msb_err(errbuf, errcap, msg);
    return -1;
  }
  if (path[1] == '\0') {
    snprintf(msg, sizeof msg, "read_only[%d] is /", index);
    msb_err(errbuf, errcap, msg);
    return -1;
  }
  if (strlen(path) >= PATH_MAX) {
    snprintf(msg, sizeof msg, "read_only[%d] is too long", index);
    msb_err(errbuf, errcap, msg);
    return -1;
  }
  char resolved[PATH_MAX];
  if (!realpath(path, resolved)) {
    snprintf(msg, sizeof msg, "read_only[%d] cannot be resolved", index);
    msb_errno(errbuf, errcap, msg, errno);
    return -1;
  }
  if (strcmp(resolved, path) != 0) {
    snprintf(msg, sizeof msg,
             "read_only[%d] is not canonical (a symbolic link is on it, or . or ..)", index);
    msb_err(errbuf, errcap, msg);
    return -1;
  }
  return 0;
}

/* [G1117; G1062, Fable's F2 there] A datagram socket could send to any
   datagram socket the user may write; a listening one hands out connections;
   an open file keeps the access it was opened with (files are granted as
   paths). */
int lcn_msb_check_keep(int fd, char *errbuf, int errcap) {
  struct stat st;
  if (fstat(fd, &st) != 0) {
    msb_errfd(errbuf, errcap, fd, "is not open");
    return -1;
  }
  if (!S_ISSOCK(st.st_mode)) {
    msb_errfd(errbuf, errcap, fd, "is not a socket");
    return -1;
  }
  struct sockaddr_storage self;
  socklen_t slen = sizeof self;
  memset(&self, 0, sizeof self);
  if (getsockname(fd, (struct sockaddr *)&self, &slen) != 0 || self.ss_family != AF_UNIX) {
    msb_errfd(errbuf, errcap, fd, "is not a local (AF_UNIX) socket");
    return -1;
  }
  int v = 0;
  socklen_t len = sizeof v;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &v, &len) != 0 ||
      (v != SOCK_STREAM && v != SOCK_SEQPACKET)) {
    msb_errfd(errbuf, errcap, fd, "is not a stream or sequenced-packet socket");
    return -1;
  }
#if defined(__APPLE__)
  /* macOS answers no getsockopt(SO_ACCEPTCONN) (ENOPROTOOPT, checked on macOS
     27.2): the socket's options as the kernel reports them for this process. */
  struct socket_fdinfo si;
  memset(&si, 0, sizeof si);
  if (proc_pidfdinfo(getpid(), fd, PROC_PIDFDSOCKETINFO, &si, (int)sizeof si) != (int)sizeof si) {
    msb_errfd(errbuf, errcap, fd, "cannot be read (proc_pidfdinfo)");
    return -1;
  }
  if (si.psi.soi_options & SO_ACCEPTCONN) {
    msb_errfd(errbuf, errcap, fd, "is a listening socket");
    return -1;
  }
#else
  v = 0;
  len = sizeof v;
  if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &v, &len) != 0 || v != 0) {
    msb_errfd(errbuf, errcap, fd, "is a listening socket");
    return -1;
  }
#endif
  struct sockaddr_storage peer;
  socklen_t plen = sizeof peer;
  if (getpeername(fd, (struct sockaddr *)&peer, &plen) != 0) {
    msb_errfd(errbuf, errcap, fd, "is not a connected socket");
    return -1;
  }
  return 0;
}

#if defined(__linux__)
/* [Fable's view-host review, C1] close_range(2) is in every kernel at the
   floor (Linux 5.9; the floor is 6.2, G996), so ENOSYS means an outer filter
   refuses it. The entry refuses then too: a walk of /proc/self/fd could not
   promise that every other descriptor is closed. */
static int msb_close_range(unsigned lo, unsigned hi) {
  if (lo > hi) return 0;
  return syscall(__NR_close_range, lo, hi, 0U) == 0 ? 0 : -1;
}
#endif

int lcn_msb_close_others(const int *keep, int n, char *errbuf, int errcap) {
  if (n < 0 || n > 4 * LCN_MSB_MAX || (n > 0 && !keep)) {
    msb_err(errbuf, errcap, "the kept descriptors have a bad length");
    return -1;
  }
  for (int i = 0; i < n; i++) {
    if (keep[i] < 3 || (i > 0 && keep[i] <= keep[i - 1])) {
      msb_err(errbuf, errcap, "the kept descriptors are not above 2, ascending and once each");
      return -1;
    }
  }
#if defined(__linux__)
  unsigned lo = 3;
  for (int i = 0; i < n; i++) {
    if (msb_close_range(lo, (unsigned)keep[i] - 1U) != 0) goto failed;
    lo = (unsigned)keep[i] + 1U;
  }
  if (msb_close_range(lo, ~0U) != 0) goto failed;
  return 0;
failed:
  if (errno == ENOSYS) {
    msb_err(errbuf, errcap,
            "close_range is refused here (an outer filter?), so the descriptors not kept "
            "cannot all be closed");
  } else {
    msb_errno(errbuf, errcap, "cannot close the descriptors not kept", errno);
  }
  return -1;
#elif defined(__APPLE__)
  /* macOS has no close_range: the process's own list, read once. One thread
     (lcn_msb_one_thread), so nothing opens a descriptor meanwhile. */
  pid_t self = getpid();
  int bytes = proc_pidinfo(self, PROC_PIDLISTFDS, 0, NULL, 0);
  if (bytes <= 0) {
    msb_errno(errbuf, errcap, "cannot list the process's descriptors", errno);
    return -1;
  }
  /* Room for more than the count it gave: the list is read again below. */
  size_t cap = (size_t)bytes + 16 * sizeof(struct proc_fdinfo);
  struct proc_fdinfo *fds = malloc(cap);
  if (!fds) {
    msb_err(errbuf, errcap, "cannot list the process's descriptors: out of memory");
    return -1;
  }
  bytes = proc_pidinfo(self, PROC_PIDLISTFDS, 0, fds, (int)cap);
  if (bytes <= 0) {
    int e = errno;
    free(fds);
    msb_errno(errbuf, errcap, "cannot list the process's descriptors", e);
    return -1;
  }
  int count = bytes / (int)sizeof(struct proc_fdinfo);
  for (int i = 0; i < count; i++) {
    int fd = fds[i].proc_fd;
    if (fd < 3) continue;
    int kept = 0;
    for (int j = 0; j < n; j++) {
      if (keep[j] == fd) {
        kept = 1;
        break;
      }
    }
    if (!kept && close(fd) != 0 && errno != EBADF) {
      int e = errno;
      free(fds);
      msb_errno(errbuf, errcap, "cannot close a descriptor not kept", e);
      return -1;
    }
  }
  free(fds);
  return 0;
#else
  msb_err(errbuf, errcap, "the sandbox entry runs on Linux and macOS only");
  return -1;
#endif
}
