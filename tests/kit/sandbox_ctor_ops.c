#include "sandbox_ctor_ops.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_ran = 0;
static int g_open_ok = 0;
static int g_open_errno = 0;
static int g_sock_ok = 0;
static int g_sock_errno = 0;

__attribute__((constructor))
static void lcn_sandbox_ctor_escape_attempt(void) {
  g_ran = 1;
  int fd = open("/etc/passwd", O_RDONLY);
  if (fd >= 0) {
    g_open_ok = 1;
    g_open_errno = 0;
    close(fd);
  } else {
    g_open_ok = 0;
    g_open_errno = errno;
  }

  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) {
    g_sock_ok = 0;
    g_sock_errno = errno;
  } else {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(9);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
      g_sock_ok = 0;
      g_sock_errno = errno;
    } else {
      g_sock_ok = 1;
      g_sock_errno = 0;
    }
    close(s);
  }
}

void lcn_sandbox_ctor_results(
    int *out_ran,
    int *out_open_ok,
    int *out_open_errno,
    int *out_sock_ok,
    int *out_sock_errno) {
  if (out_ran) *out_ran = g_ran;
  if (out_open_ok) *out_open_ok = g_open_ok;
  if (out_open_errno) *out_open_errno = g_open_errno;
  if (out_sock_ok) *out_sock_ok = g_sock_ok;
  if (out_sock_errno) *out_sock_errno = g_sock_errno;
}
