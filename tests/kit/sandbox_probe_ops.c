#include "sandbox_probe_ops.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/netlink.h>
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
