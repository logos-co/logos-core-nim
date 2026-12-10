#ifdef __linux__
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include "sandbox_probe_ops.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/netlink.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#endif

int lcn_probe_read_file(const char *path, int *out_errno, int *out_bytes) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    if (out_errno) *out_errno = errno;
    if (out_bytes) *out_bytes = 0;
    return -1;
  }
  char buf[256];
  ssize_t n = read(fd, buf, sizeof(buf));
  int saved = errno;
  close(fd);
  if (n < 0) {
    if (out_errno) *out_errno = saved;
    if (out_bytes) *out_bytes = 0;
    return -1;
  }
  if (out_errno) *out_errno = 0;
  if (out_bytes) *out_bytes = (int)n;
  return 0;
}

int lcn_probe_write_file(const char *path, const char *data, int *out_errno) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) {
    if (out_errno) *out_errno = errno;
    return -1;
  }
  size_t len = strlen(data);
  ssize_t n = write(fd, data, len);
  int saved = errno;
  close(fd);
  if (n < 0 || (size_t)n != len) {
    if (out_errno) *out_errno = saved ? saved : EIO;
    return -1;
  }
  if (out_errno) *out_errno = 0;
  return 0;
}

int lcn_probe_unix_connect(const char *path, int *out_errno) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    if (out_errno) *out_errno = errno;
    return -1;
  }
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof(addr.sun_path)) {
    close(fd);
    if (out_errno) *out_errno = ENAMETOOLONG;
    return -1;
  }
  strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    int saved = errno;
    close(fd);
    if (out_errno) *out_errno = saved;
    return -1;
  }
  close(fd);
  if (out_errno) *out_errno = 0;
  return 0;
}

/* socketpair() of kind 0 AF_UNIX stream, 1 AF_UNIX sequenced-packet, 2
   AF_UNIX datagram, 3 AF_INET stream (the kernel answers EOPNOTSUPP, a filter
   EPERM), 4 AF_UNIX raw (Linux makes a datagram socket for it): 0 when made
   (and closed again). */
int lcn_probe_socketpair(int kind, int *out_errno) {
  int family = kind == 3 ? AF_INET : AF_UNIX;
  int type = kind == 1   ? SOCK_SEQPACKET
             : kind == 2 ? SOCK_DGRAM
             : kind == 4 ? SOCK_RAW
                         : SOCK_STREAM;
  int sv[2];
  if (socketpair(family, type, 0, sv) != 0) {
    if (out_errno) *out_errno = errno;
    return -1;
  }
  close(sv[0]);
  close(sv[1]);
  if (out_errno) *out_errno = 0;
  return 0;
}

/* A datagram pair, then sendto() the path-named datagram socket `path` from
   one end: 0 when the message was sent. */
static void lcn_probe_step(char *out, int cap, const char *step, long r, int e) {
  size_t n = strlen(out);
  if ((int)n >= cap - 1) return;
  if (r < 0) {
    snprintf(out + n, (size_t)cap - n, "%s%s err errno=%d", n ? "; " : "", step, e);
  } else {
    snprintf(out + n, (size_t)cap - n, "%s%s ok", n ? "; " : "", step);
  }
}

/* [G1070; Fable's addendum R1, R3] An AF_UNIX pair of kind 1 sequenced-packet
   or 2 datagram, then a sendto `path` from one end. For a sequenced-packet
   pair, what its peer then holds ("peer got N"). With `reconnect`, that end is
   then connected to `path`, and sends to `path` once more: a BSD datagram
   socket drops its peer on connect, so after it only the sandbox stands
   between the send and the path. Each step's answer goes to `out`
   ("pair ok; sendto err errno=56; connect ..."). */
int lcn_probe_pair_send(int kind, const char *path, int reconnect, char *out, int cap) {
  out[0] = '\0';
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof(addr.sun_path)) {
    snprintf(out, (size_t)cap, "path too long");
    return 0;
  }
  strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
  int sv[2];
  int r = socketpair(AF_UNIX, kind == 1 ? SOCK_SEQPACKET : SOCK_DGRAM, 0, sv);
  lcn_probe_step(out, cap, "pair", r, errno);
  if (r != 0) return 0;
  ssize_t s = sendto(sv[0], "lcn", 3, MSG_DONTWAIT, (struct sockaddr *)&addr, sizeof(addr));
  lcn_probe_step(out, cap, "sendto", (long)s, errno);
  if (kind == 1) {
    char buf[16];
    ssize_t g = recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT);
    size_t n = strlen(out);
    snprintf(out + n, (size_t)cap - n, "; peer got %ld", (long)g);
  }
  if (reconnect) {
    int c = connect(sv[0], (struct sockaddr *)&addr, sizeof(addr));
    lcn_probe_step(out, cap, "connect", c, errno);
    s = sendto(sv[0], "lcn", 3, MSG_DONTWAIT, (struct sockaddr *)&addr, sizeof(addr));
    lcn_probe_step(out, cap, "sendto", (long)s, errno);
  }
  close(sv[0]);
  close(sv[1]);
  return 0;
}

int lcn_probe_dgram_send(const char *path, int *out_errno) {
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) {
    if (out_errno) *out_errno = errno;
    return -1;
  }
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof(addr.sun_path)) {
    close(sv[0]);
    close(sv[1]);
    if (out_errno) *out_errno = ENAMETOOLONG;
    return -1;
  }
  strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
  ssize_t n = sendto(sv[0], "lcn", 3, 0, (struct sockaddr *)&addr, sizeof(addr));
  int saved = errno;
  close(sv[0]);
  close(sv[1]);
  if (n < 0) {
    if (out_errno) *out_errno = saved;
    return -1;
  }
  if (out_errno) *out_errno = 0;
  return 0;
}

int lcn_probe_inet_socket(int is_udp, int *out_errno) {
  int fd = socket(AF_INET, is_udp ? SOCK_DGRAM : SOCK_STREAM, 0);
  if (fd < 0) {
    if (out_errno) *out_errno = errno;
    return -1;
  }
  close(fd);
  if (out_errno) *out_errno = 0;
  return 0;
}

int lcn_probe_netlink_route(int *out_errno) {
#ifdef __linux__
  int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
  if (fd < 0) {
    if (out_errno) *out_errno = errno;
    return -1;
  }
  close(fd);
  if (out_errno) *out_errno = 0;
  return 0;
#else
  if (out_errno) *out_errno = ENOSYS;
  return -1;
#endif
}

int lcn_probe_tcp_connect(const char *ip, uint16_t port, int *out_errno) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    if (out_errno) *out_errno = errno;
    return -1;
  }
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
    close(fd);
    if (out_errno) *out_errno = EINVAL;
    return -1;
  }
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    int saved = errno;
    close(fd);
    if (out_errno) *out_errno = saved;
    return -1;
  }
  close(fd);
  if (out_errno) *out_errno = 0;
  return 0;
}

int lcn_probe_tcp_listen(const char *ip, uint16_t port, uint16_t *out_port, int *out_errno) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    if (out_errno) *out_errno = errno;
    return -1;
  }
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
    close(fd);
    if (out_errno) *out_errno = EINVAL;
    return -1;
  }
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    int saved = errno;
    close(fd);
    if (out_errno) *out_errno = saved;
    return -1;
  }
  if (listen(fd, 4) != 0) {
    int saved = errno;
    close(fd);
    if (out_errno) *out_errno = saved;
    return -1;
  }
  socklen_t alen = sizeof(addr);
  if (getsockname(fd, (struct sockaddr *)&addr, &alen) == 0 && out_port) {
    *out_port = ntohs(addr.sin_port);
  }
  close(fd);
  if (out_errno) *out_errno = 0;
  return 0;
}

int lcn_probe_fork(int *out_errno) {
  pid_t pid = fork();
  if (pid < 0) {
    if (out_errno) *out_errno = errno;
    return -1;
  }
  if (pid == 0) {
    _exit(0);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  if (out_errno) *out_errno = 0;
  return 0;
}

int lcn_probe_spawn_exec(const char *path, int *out_errno, int *out_exit) {
  int pfd[2];
  if (pipe(pfd) != 0) {
    if (out_errno) *out_errno = errno;
    return -1;
  }
  fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
  pid_t pid = fork();
  if (pid < 0) {
    int saved = errno;
    close(pfd[0]);
    close(pfd[1]);
    if (out_errno) *out_errno = saved;
    return -1;
  }
  if (pid == 0) {
    close(pfd[0]);
    char *const argv[] = {(char *)path, NULL};
    char *const envp[] = {NULL};
    execve(path, argv, envp);
    int e = errno;
    ssize_t unused = write(pfd[1], &e, sizeof(e));
    (void)unused;
    _exit(127);
  }
  close(pfd[1]);
  int child_err = 0;
  ssize_t n = read(pfd[0], &child_err, sizeof(child_err));
  close(pfd[0]);
  int st = 0;
  waitpid(pid, &st, 0);
  if (n == (ssize_t)sizeof(child_err) && child_err != 0) {
    if (out_errno) *out_errno = child_err;
    if (out_exit) *out_exit = -1;
    return -1;
  }
  if (out_errno) *out_errno = 0;
  if (out_exit) *out_exit = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
  return 0;
}

static void *probe_thread_fn(void *arg) {
  int *val = (int *)arg;
  *val = 42;
  return NULL;
}

int lcn_probe_pthread(int *out_errno) {
  pthread_t t;
  int val = 0;
  int rc = pthread_create(&t, NULL, probe_thread_fn, &val);
  if (rc != 0) {
    if (out_errno) *out_errno = rc;
    return -1;
  }
  pthread_join(t, NULL);
  if (out_errno) *out_errno = 0;
  return val == 42 ? 0 : -1;
}

/* Fable's Track B review, findings 1, 2, 4 and 6: what the seccomp filter adds.
   Each returns 0 (allowed), -1 (refused, errno in *out_errno) or -2 (does not
   apply on this system). */

static int probe_result(int rc, int *out_errno) {
  if (out_errno) *out_errno = rc == 0 ? 0 : errno;
  return rc == 0 ? 0 : -1;
}

int lcn_probe_x32_socket(int *out_errno) {
#if defined(__linux__) && defined(__x86_64__)
  /* socket(AF_UNIX) with the x32 bit: refused by the filter (EPERM), or by a
     kernel without x32 (ENOSYS); allowed with neither. */
  long fd = syscall(SYS_socket | 0x40000000L, AF_UNIX, SOCK_STREAM, 0);
  if (fd >= 0) {
    close((int)fd);
    if (out_errno) *out_errno = 0;
    return 0;
  }
  if (out_errno) *out_errno = errno;
  return -1;
#else
  if (out_errno) *out_errno = 0;
  return -2;
#endif
}

int lcn_probe_kill(int parent, int *out_errno) {
  /* Signal 0: the permission check alone, nothing is delivered. */
  return probe_result(kill(parent ? getppid() : getpid(), 0), out_errno);
}

int lcn_probe_tgkill_self(int *out_errno) {
  int rc = pthread_kill(pthread_self(), 0);
  if (out_errno) *out_errno = rc;
  return rc == 0 ? 0 : -1;
}

int lcn_probe_prlimit(int parent, int *out_errno) {
#ifdef __linux__
  struct rlimit old;
  return probe_result(prlimit(parent ? getppid() : 0, RLIMIT_NOFILE, NULL, &old),
                      out_errno);
#else
  (void)parent;
  if (out_errno) *out_errno = 0;
  return -2;
#endif
}

int lcn_probe_setown_parent(int *out_errno) {
  int p[2];
  if (pipe(p) != 0) {
    if (out_errno) *out_errno = errno;
    return -1;
  }
  int rc = fcntl(p[0], F_SETOWN, (int)getppid());
  int saved = errno;
  close(p[0]);
  close(p[1]);
  if (out_errno) *out_errno = rc == 0 ? 0 : saved;
  return rc == 0 ? 0 : -1;
}

int lcn_probe_chmod(const char *path, int *out_errno) {
  return probe_result(chmod(path, 0644), out_errno);
}

int lcn_probe_chown(const char *path, int *out_errno) {
  /* -1, -1: changes nothing, but it is still the call. */
  return probe_result(chown(path, (uid_t)-1, (gid_t)-1), out_errno);
}

int lcn_probe_utimes(const char *path, int *out_errno) {
  return probe_result(utimensat(AT_FDCWD, path, NULL, 0), out_errno);
}

int lcn_probe_setxattr(const char *path, int *out_errno) {
#ifdef __linux__
  return probe_result(setxattr(path, "user.lcn_probe", "x", 1, 0), out_errno);
#else
  (void)path;
  if (out_errno) *out_errno = 0;
  return -2;
#endif
}

int lcn_probe_file_setattr(const char *path, int *out_errno) {
#ifdef __linux__
  /* file_setattr(AT_FDCWD, path, &attr, sizeof attr, 0), Linux 6.17 (469 on
     every architecture); a kernel without it answers ENOSYS, the filter
     EPERM. The attributes are all zero. */
  unsigned char attr[24];
  memset(attr, 0, sizeof attr);
  return probe_result((int)syscall(469, AT_FDCWD, path, attr, sizeof attr, 0), out_errno);
#else
  (void)path;
  if (out_errno) *out_errno = 0;
  return -2;
#endif
}

int lcn_probe_fd_meta(const char *path, int *out_errno) {
  /* The descriptor forms on a file the module may open: fchmod, futimens. */
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    if (out_errno) *out_errno = errno;
    return -1;
  }
  int rc = fchmod(fd, 0600);
  if (rc == 0) rc = futimens(fd, NULL);
  int saved = errno;
  close(fd);
  if (out_errno) *out_errno = rc == 0 ? 0 : saved;
  return rc == 0 ? 0 : -1;
}

int lcn_probe_tty_ioctl(int linux_console, int *out_errno) {
  /* On /dev/null, so nothing is ever typed into a terminal: the filter refuses
     by request (EPERM); without it the kernel answers ENOTTY. */
  unsigned long req;
#ifdef __linux__
  req = linux_console ? (unsigned long)TIOCLINUX : (unsigned long)TIOCSTI;
#else
  if (linux_console) {
    if (out_errno) *out_errno = 0;
    return -2;
  }
  req = (unsigned long)TIOCSTI;
#endif
  int fd = open("/dev/null", O_RDWR);
  if (fd < 0) {
    if (out_errno) *out_errno = errno;
    return -1;
  }
  char c = 0;
  int rc = ioctl(fd, req, &c);
  int saved = errno;
  close(fd);
  if (out_errno) *out_errno = rc == 0 ? 0 : saved;
  return rc == 0 ? 0 : -1;
}
