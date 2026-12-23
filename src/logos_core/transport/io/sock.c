/* The POSIX system calls of the unix-stream transport (TRANSPORT §8.2), in C so
   that `struct sockaddr_un`, `struct ucred`, `struct stat` and the socket option
   constants have exactly the platform's layout. Every function returns a
   non-negative result or the negated errno; none keeps state. Every descriptor
   is created close-on-exec, and every socket non-blocking and, on Darwin and
   iOS, with SO_NOSIGPIPE: writes use MSG_NOSIGNAL elsewhere, so no write raises
   SIGPIPE whatever the process's disposition [IMPL]. A received socket whose
   other end has closed has the option from its maker (received_flags). */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#if TARGET_OS_OSX
#include <libproc.h>
#include <sys/proc_info.h>
#endif
#endif

typedef struct {
  uint64_t dev;
  uint64_t ino;
  uint32_t mode; /* type and permission bits */
  uint32_t uid;
} lcn_stat_t;

static int neg(void) { return errno > 0 ? -errno : -EIO; }

static void fill(lcn_stat_t *out, const struct stat *st) {
  out->dev = (uint64_t)st->st_dev;
  out->ino = (uint64_t)st->st_ino;
  out->mode = (uint32_t)st->st_mode;
  out->uid = (uint32_t)st->st_uid;
}

int lcn_sun_path_max(void) {
  /* The bytes of sun_path, its terminating NUL included. */
  return (int)sizeof(((struct sockaddr_un *)0)->sun_path);
}

static int fd_flags(int fd) {
  int fl = fcntl(fd, F_GETFL, 0);
  if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return neg();
  int fdf = fcntl(fd, F_GETFD, 0);
  if (fdf < 0 || fcntl(fd, F_SETFD, fdf | FD_CLOEXEC) < 0) return neg();
  return 0;
}

static int no_sigpipe(int fd) {
#ifdef SO_NOSIGPIPE
  int one = 1;
  if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one) < 0) return neg();
#else
  (void)fd;
#endif
  return 0;
}

static int set_flags(int fd) {
  int r = fd_flags(fd);
  return r < 0 ? r : no_sigpipe(fd);
}

static int hung_up(int fd) {
  /* Whether poll reports the socket shut down in both directions. */
  struct pollfd p = {fd, POLLIN, 0};
  int n;
  do {
    n = poll(&p, 1, 0);
  } while (n < 0 && errno == EINTR);
  return n == 1 && (p.revents & POLLHUP) != 0;
}

static int received_flags(int fd) {
  /* [IMPL] The flags of a descriptor another process passed. A socket whose
     other end closed before it was received is kept, unlike in lcn_accept: the
     peer may have written before it closed, and the receiver learns of the end
     by reading. Darwin and iOS refuse to set SO_NOSIGPIPE on such a socket (see
     lcn_accept). The option belongs to the socket, not to the descriptor, so it
     is there all the same when the maker set it, as every socket made in this
     file does; the Runtime passes no other. */
  int r = fd_flags(fd);
  if (r < 0) return r;
  r = no_sigpipe(fd);
  return r == -EINVAL && hung_up(fd) ? 0 : r;
}

int lcn_set_flags(int fd) { return set_flags(fd); }

int lcn_tcp_set(int fd, int which, int value) {
  /* [IMPL; G-TBD (b)] Sets one of sock.nim's TcpOption, by its position there.
     Times come in milliseconds; a system that counts in seconds gets them
     rounded up. -ENOPROTOOPT: this system has no such option. A connection that
     has ended needs none, and Darwin and iOS refuse it (see lcn_accept). */
  int level = IPPROTO_TCP;
  int name = -1;
  int unit = 1000;
  switch (which) {
  case 0:
    level = SOL_SOCKET;
    name = SO_KEEPALIVE;
    unit = 1;
    break;
  case 1:
#if defined(TCP_KEEPIDLE)
    name = TCP_KEEPIDLE;
#elif defined(TCP_KEEPALIVE) /* Darwin and iOS */
    name = TCP_KEEPALIVE;
#endif
    break;
  case 2:
#if defined(TCP_KEEPINTVL)
    name = TCP_KEEPINTVL;
#endif
    break;
  case 3:
#if defined(TCP_KEEPCNT)
    name = TCP_KEEPCNT;
#endif
    unit = 1;
    break;
  case 4:
#if defined(TCP_USER_TIMEOUT)
    name = TCP_USER_TIMEOUT;
    unit = 1;
#elif defined(TCP_RXT_CONNDROPTIME) /* Darwin and iOS */
    name = TCP_RXT_CONNDROPTIME;
#endif
    break;
  }
  if (name < 0) return -ENOPROTOOPT;
  int v = value / unit + (value % unit != 0);
  if (setsockopt(fd, level, name, &v, sizeof v) == 0) return 0;
  int r = neg();
  return r == -EINVAL && hung_up(fd) ? 0 : r;
}

int lcn_unix_socket(void) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return neg();
  int r = set_flags(fd);
  if (r < 0) {
    close(fd);
    return r;
  }
  return fd;
}

static int address(const char *path, struct sockaddr_un *a, socklen_t *len) {
  size_t n = strlen(path);
  if (n == 0 || n + 1 > sizeof a->sun_path) return -ENAMETOOLONG;
  memset(a, 0, sizeof *a);
  a->sun_family = AF_UNIX;
  memcpy(a->sun_path, path, n + 1);
  *len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n + 1);
#if defined(__APPLE__)
  a->sun_len = (unsigned char)*len;
#endif
  return 0;
}

int lcn_bind(int fd, const char *path) {
  /* bind(2) never replaces an existing object: any object at the path,
     a symbolic link included, gives EADDRINUSE (TRANSPORT §8.2). */
  struct sockaddr_un a;
  socklen_t len;
  int r = address(path, &a, &len);
  if (r < 0) return r;
  return bind(fd, (struct sockaddr *)&a, len) < 0 ? neg() : 0;
}

int lcn_listen(int fd, int backlog) { return listen(fd, backlog) < 0 ? neg() : 0; }

int lcn_connect(int fd, const char *path) {
  struct sockaddr_un a;
  socklen_t len;
  int r = address(path, &a, &len);
  if (r < 0) return r;
  for (;;) {
    if (connect(fd, (struct sockaddr *)&a, len) == 0) return 0;
    if (errno != EINTR) return neg();
  }
}

int lcn_connect_result(int fd) {
  /* The outcome of a connect that returned EINPROGRESS. */
  int e = 0;
  socklen_t n = sizeof e;
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &n) < 0) return neg();
  return -e;
}

int lcn_accept(int lfd) {
  /* [IMPL] A connection whose peer closed before it was accepted is closed
     and the next one taken. Only Darwin and iOS see one here: their kernel
     refuses every socket option, SO_NOSIGPIPE included, with EINVAL on a
     socket shut down in both directions, and poll then reports POLLHUP.
     Elsewhere such a socket is accepted and its first read is end of input.
     Nothing could be answered on it either way, so reporting it as an accept
     failure only logged noise. Every other failure, every other EINVAL
     among them, is still returned. */
  for (;;) {
    int fd = accept(lfd, NULL, NULL);
    if (fd >= 0) {
      int r = fd_flags(fd);
      if (r == 0) {
        r = no_sigpipe(fd);
        if (r == -EINVAL && hung_up(fd)) {
          close(fd);
          continue;
        }
      }
      if (r < 0) {
        close(fd);
        return r;
      }
      return fd;
    }
    if (errno != EINTR) return neg();
  }
}

long lcn_send(int fd, const void *p, size_t n) {
#ifdef MSG_NOSIGNAL
  const int flags = MSG_NOSIGNAL;
#else
  const int flags = 0; /* SO_NOSIGPIPE is set on the socket */
#endif
  for (;;) {
    ssize_t r = send(fd, p, n, flags);
    if (r >= 0) return (long)r;
    if (errno != EINTR) return neg();
  }
}

long lcn_recv(int fd, void *p, size_t n) {
  for (;;) {
    ssize_t r = recv(fd, p, n, 0);
    if (r >= 0) return (long)r;
    if (errno != EINTR) return neg();
  }
}

/* [Track B; B-C1; LOADER §5.4] Sends bytes [p, p+n) with one ancillary socket
   fd via SCM_RIGHTS on an AF_UNIX stream socket. Returns bytes sent (>0) or
   negated errno. On EAGAIN/EWOULDBLOCK nothing (neither bytes nor fd) was sent. */
long lcn_send_with_fd(int sock, const void *p, size_t n, int pass_fd) {
  if (n == 0 || pass_fd < 0) return -EINVAL;
  struct iovec iov;
  iov.iov_base = (void *)p;
  iov.iov_len = n;
  union {
    char buf[CMSG_SPACE(sizeof(int))];
    struct cmsghdr align;
  } cmsg_u;
  memset(&cmsg_u, 0, sizeof cmsg_u);
  struct msghdr msg;
  memset(&msg, 0, sizeof msg);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsg_u.buf;
  msg.msg_controllen = sizeof cmsg_u.buf;
  struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
  cm->cmsg_level = SOL_SOCKET;
  cm->cmsg_type = SCM_RIGHTS;
  cm->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(cm), &pass_fd, sizeof(int));
#ifdef MSG_NOSIGNAL
  const int flags = MSG_NOSIGNAL;
#else
  const int flags = 0;
#endif
  for (;;) {
    ssize_t r = sendmsg(sock, &msg, flags);
    if (r >= 0) return (long)r;
    if (errno != EINTR) return neg();
  }
}

/* [Track B; B-C1; Fix 6] Receives bytes into [p, p+n) and extracts any
   SCM_RIGHTS descriptors into fds_out[0..max_fds-1], writing the count to
   *nfds_out. Sets *ctrunc_out = 1 when MSG_CTRUNC occurred or an ancillary fd
   was dropped (e.g. RLIMIT_NOFILE or received_flags failure). Every received
   fd gets O_NONBLOCK, FD_CLOEXEC and SO_NOSIGPIPE; the last one cannot be set
   on a socket whose other end has closed (received_flags). */
long lcn_recv_with_fds(int sock, void *p, size_t n, int *fds_out, int max_fds,
                       int *nfds_out, int *ctrunc_out) {
  if (nfds_out) *nfds_out = 0;
  if (ctrunc_out) *ctrunc_out = 0;
  struct iovec iov;
  iov.iov_base = p;
  iov.iov_len = n;
  union {
    char buf[CMSG_SPACE(sizeof(int) * 8)];
    struct cmsghdr align;
  } cmsg_u;
  memset(&cmsg_u, 0, sizeof cmsg_u);
  struct msghdr msg;
  memset(&msg, 0, sizeof msg);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsg_u.buf;
  msg.msg_controllen = sizeof cmsg_u.buf;
#ifdef MSG_CMSG_CLOEXEC
  const int flags = MSG_CMSG_CLOEXEC;
#else
  const int flags = 0;
#endif
  ssize_t r;
  for (;;) {
    r = recvmsg(sock, &msg, flags);
    if (r >= 0) break;
    if (errno != EINTR) return neg();
  }
  int count = 0;
  int ctrunc = ((msg.msg_flags & MSG_CTRUNC) != 0) ? 1 : 0;
  for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL;
       cm = CMSG_NXTHDR(&msg, cm)) {
    if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
      size_t payload = 0;
      if (cm->cmsg_len >= CMSG_LEN(0)) {
        payload = cm->cmsg_len - CMSG_LEN(0);
      }
      int nf = (int)(payload / sizeof(int));
      const unsigned char *data = CMSG_DATA(cm);
      for (int i = 0; i < nf; i++) {
        int fd = -1;
        memcpy(&fd, data + (size_t)i * sizeof(int), sizeof(int));
        if (fd < 0) continue;
        if (fds_out && count < max_fds) {
          if (received_flags(fd) < 0) {
            close(fd);
            ctrunc = 1;
            continue;
          }
          fds_out[count++] = fd;
        } else {
          close(fd);
          ctrunc = 1;
        }
      }
    }
  }
  if (nfds_out) *nfds_out = count;
  if (ctrunc_out) *ctrunc_out = ctrunc;
  return (long)r;
}

int lcn_shutdown_write(int fd) { return shutdown(fd, SHUT_WR) < 0 ? neg() : 0; }

int lcn_close(int fd) { return close(fd) < 0 ? neg() : 0; }

/* A close-on-exec copy of fd: the I/O thread's own listener (DECISIONS I90). */
int lcn_dup_cloexec(int fd) {
  int r = fcntl(fd, F_DUPFD_CLOEXEC, 0);
  return r < 0 ? neg() : r;
}

int lcn_peercred(int fd, uint32_t *uid, uint32_t *gid, int32_t *pid) {
  /* TRANSPORT §8.2: SO_PEERCRED or getpeereid(). The pid is for diagnostics
     only; -1 when the platform does not report it. */
  *pid = -1;
#if defined(__linux__)
  struct ucred c;
  socklen_t n = sizeof c;
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &c, &n) < 0) return neg();
  if (n != sizeof c) return -EINVAL;
  *uid = (uint32_t)c.uid;
  *gid = (uint32_t)c.gid;
  *pid = (int32_t)c.pid;
  return 0;
#elif defined(__APPLE__)
  uid_t u;
  gid_t g;
  if (getpeereid(fd, &u, &g) < 0) return neg();
  *uid = (uint32_t)u;
  *gid = (uint32_t)g;
#if defined(LOCAL_PEERPID) && defined(SOL_LOCAL)
  pid_t p = -1;
  socklen_t n = sizeof p;
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &p, &n) == 0 && n == sizeof p)
    *pid = (int32_t)p;
#endif
  return 0;
#else
  (void)fd;
  (void)uid;
  (void)gid;
  return -ENOSYS;
#endif
}

int lcn_sock_info(int fd, int *type, int *domain, int *listening) {
  /* SO_TYPE, the address family and SO_ACCEPTCONN of a socket. */
  socklen_t n = sizeof *type;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, type, &n) < 0) return neg();
  struct sockaddr_storage ss;
  socklen_t sl = sizeof ss;
  memset(&ss, 0, sizeof ss);
  if (getsockname(fd, (struct sockaddr *)&ss, &sl) < 0) return neg();
  *domain = ss.ss_family;
#if defined(__APPLE__)
#if TARGET_OS_OSX
  /* Darwin's getsockopt has no SO_ACCEPTCONN; listen() sets that bit in the
     socket's options, which libproc reports. */
  struct socket_fdinfo si;
  memset(&si, 0, sizeof si);
  if (proc_pidfdinfo(getpid(), fd, PROC_PIDFDSOCKETINFO, &si, sizeof si) <
      (int)sizeof si)
    return neg();
  *listening = (si.psi.soi_options & SO_ACCEPTCONN) ? 1 : 0;
  return 0;
#else
  /* The other Apple systems, iOS among them: no supported way to read the
     listening state, so validation fails closed. lcn_unix_stream_profile
     answers 0 here, so the Runtime refuses local transport before it gets
     this far (TRANSPORT §8.2, l.1106; DECISIONS G904). */
  *listening = 0;
  return -ENOSYS;
#endif
#else
  n = sizeof *listening;
  if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, listening, &n) < 0) return neg();
  return 0;
#endif
}

int lcn_unix_stream_profile(void) {
  /* 1 where lcn_sock_info reads a listener's listening state, which the
     profile's validation needs (TRANSPORT §8.2, l.1106), else 0. Its branches
     are lcn_sock_info's, so the two cannot disagree on any Apple system
     (DECISIONS G904). */
#if defined(__APPLE__)
#if TARGET_OS_OSX
  return 1;
#else
  return 0;
#endif
#else
  return 1;
#endif
}

int lcn_sock_name(int fd, char *buf, int cap) {
  /* The path a unix socket is bound to, NUL-terminated in buf; its length. */
  struct sockaddr_un a;
  socklen_t n = sizeof a;
  memset(&a, 0, sizeof a);
  if (getsockname(fd, (struct sockaddr *)&a, &n) < 0) return neg();
  if (a.sun_family != AF_UNIX) return -EAFNOSUPPORT;
  size_t len = strnlen(a.sun_path, sizeof a.sun_path);
  if ((int)len + 1 > cap) return -ENAMETOOLONG;
  memcpy(buf, a.sun_path, len);
  buf[len] = 0;
  return (int)len;
}

int lcn_set_nonblock(int fd) {
  int fl = fcntl(fd, F_GETFL, 0);
  if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return neg();
  return 0;
}

int lcn_is_nonblock(int fd) {
  int fl = fcntl(fd, F_GETFL, 0);
  if (fl < 0) return neg();
  return (fl & O_NONBLOCK) != 0;
}

int lcn_fd_open(int fd) { return fcntl(fd, F_GETFD, 0) < 0 ? neg() : 0; }

uint32_t lcn_geteuid(void) { return (uint32_t)geteuid(); }

int lcn_open_dir(int dfd, const char *path) {
  /* A directory, never through a symbolic link at its last component. */
  int fd = openat(dfd < 0 ? AT_FDCWD : dfd, path,
                  O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  return fd < 0 ? neg() : fd;
}

int lcn_mkdirat(int dfd, const char *name, int mode) {
  return mkdirat(dfd, name, (mode_t)mode) < 0 ? neg() : 0;
}

int lcn_fchmod(int fd, int mode) { return fchmod(fd, (mode_t)mode) < 0 ? neg() : 0; }

int lcn_fchmodat(int dfd, const char *name, int mode) {
  /* Linux rejects AT_SYMLINK_NOFOLLOW here; the caller checks the object's
     type and identity with lcn_fstatat afterwards. */
  return fchmodat(dfd, name, (mode_t)mode, 0) < 0 ? neg() : 0;
}

int lcn_fstat(int fd, lcn_stat_t *out) {
  struct stat st;
  if (fstat(fd, &st) < 0) return neg();
  fill(out, &st);
  return 0;
}

int lcn_lstat(const char *path, lcn_stat_t *out) {
  struct stat st;
  if (lstat(path, &st) < 0) return neg();
  fill(out, &st);
  return 0;
}

int lcn_fstatat(int dfd, const char *name, lcn_stat_t *out) {
  struct stat st;
  if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) < 0) return neg();
  fill(out, &st);
  return 0;
}

int lcn_unlinkat(int dfd, const char *name, int dir) {
  return unlinkat(dfd, name, dir ? AT_REMOVEDIR : 0) < 0 ? neg() : 0;
}

int lcn_socketpair(int *fds) {
  int r = socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  if (r < 0) return neg();
  for (int i = 0; i < 2; i++) {
    int f = set_flags(fds[i]);
    if (f < 0) {
      close(fds[0]);
      close(fds[1]);
      return f;
    }
  }
  return 0;
}

/* Constants the Nim side compares against. */
int lcn_c_eagain(void) { return EAGAIN; }
int lcn_c_ewouldblock(void) { return EWOULDBLOCK; }
int lcn_c_einprogress(void) { return EINPROGRESS; }
int lcn_c_eaddrinuse(void) { return EADDRINUSE; }
int lcn_c_eexist(void) { return EEXIST; }
int lcn_c_enoent(void) { return ENOENT; }
int lcn_c_enametoolong(void) { return ENAMETOOLONG; }
int lcn_c_sock_stream(void) { return SOCK_STREAM; }
int lcn_c_af_unix(void) { return AF_UNIX; }
int lcn_c_s_ifmt(void) { return S_IFMT; }
int lcn_c_s_ifsock(void) { return S_IFSOCK; }
int lcn_c_s_ifdir(void) { return S_IFDIR; }
int lcn_c_s_iflnk(void) { return S_IFLNK; }
