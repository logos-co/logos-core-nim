/* Windows AF_UNIX transport primitives, G329-G333 (TRANSPORT §8.2.1).
   Every function returns a non-negative value or a negated errno.
   Never opens a process by PID from a connection (TRN-0363). */

#ifdef _WIN32

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define FD_SETSIZE 1024

#include "sock_win.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <winver.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Portable POSIX errno fallbacks for MinGW-w64 */
#ifndef EWOULDBLOCK
#define EWOULDBLOCK EAGAIN
#endif
#ifndef EINPROGRESS
#define EINPROGRESS 112
#endif
#ifndef EADDRINUSE
#define EADDRINUSE 100
#endif
#ifndef EAFNOSUPPORT
#define EAFNOSUPPORT 102
#endif
#ifndef ECONNREFUSED
#define ECONNREFUSED 107
#endif
#ifndef ECONNRESET
#define ECONNRESET 108
#endif
#ifndef ENOBUFS
#define ENOBUFS 119
#endif
#ifndef ENOPROTOOPT
#define ENOPROTOOPT 109
#endif

/* ws2ipdef.h: older MinGW-w64 trees lack some of them */
#ifndef TCP_KEEPIDLE
#define TCP_KEEPIDLE 3
#endif
#ifndef TCP_MAXRT
#define TCP_MAXRT 5
#endif
#ifndef TCP_KEEPCNT
#define TCP_KEEPCNT 16
#endif
#ifndef TCP_KEEPINTVL
#define TCP_KEEPINTVL 17
#endif

#ifndef PROC_THREAD_ATTRIBUTE_JOB_LIST
#define PROC_THREAD_ATTRIBUTE_JOB_LIST 0x0002000D /* Windows 10 */
#endif

/* afunix.h is not shipped in all MinGW-w64 trees */
#define LCN_UNIX_PATH_MAX 108
typedef struct {
  ADDRESS_FAMILY sun_family;
  char sun_path[LCN_UNIX_PATH_MAX];
} lcn_sockaddr_un;

#ifndef SIO_AF_UNIX_GETPEERPID
#define SIO_AF_UNIX_GETPEERPID _WSAIOR(IOC_VENDOR, 256)
#endif
#ifndef IO_REPARSE_TAG_AF_UNIX
#define IO_REPARSE_TAG_AF_UNIX 0x80000023UL
#endif

/* TrustedInstaller SID (Windows component owner on C:\) */
static const char *const k_trusted_installer_sid =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/* --------------------------------------------------------------- helpers */

static INIT_ONCE g_wsa_once = INIT_ONCE_STATIC_INIT;
static int g_wsa_status = 0;

static BOOL CALLBACK init_wsa_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
  (void)once;
  (void)param;
  (void)ctx;
  WSADATA wd;
  g_wsa_status = WSAStartup(MAKEWORD(2, 2), &wd);
  return TRUE;
}

static int ensure_wsa(void) {
  InitOnceExecuteOnce(&g_wsa_once, init_wsa_cb, NULL, NULL);
  return g_wsa_status == 0 ? 0 : -EIO;
}

static void set_err(char *buf, int cap, const char *fmt, ...) {
  if (!buf || cap <= 0) return;
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, (size_t)cap, fmt, ap);
  va_end(ap);
  buf[cap - 1] = '\0';
}

static int wsa_neg(int e) {
  switch (e) {
    case 0:
      return 0;
    case WSAEWOULDBLOCK:
      return -EAGAIN;
    case WSAENOBUFS:
      return -EAGAIN;
    case WSAEINPROGRESS:
      return -EINPROGRESS;
    case WSAEADDRINUSE:
      return -EADDRINUSE;
    case WSAEACCES:
      return -EACCES;
    case WSAENAMETOOLONG:
      return -ENAMETOOLONG;
    case WSAECONNREFUSED:
      return -ECONNREFUSED;
    case WSAECONNRESET:
    case WSAECONNABORTED:
    case WSAESHUTDOWN:
      return -ECONNRESET;
    case WSAEMFILE:
      return -EMFILE;
    case WSAEINVAL:
      return -EINVAL;
    case WSAEAFNOSUPPORT:
      return -EAFNOSUPPORT;
    case WSAENOTSOCK:
    case WSAEBADF:
      return -EBADF;
    default:
      return -EIO;
  }
}

static int win32_neg(DWORD e) {
  switch (e) {
    case ERROR_SUCCESS:
      return 0;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
      return -ENOENT;
    case ERROR_ALREADY_EXISTS:
    case ERROR_FILE_EXISTS:
      return -EEXIST;
    case ERROR_ACCESS_DENIED:
    case ERROR_SHARING_VIOLATION:
    case ERROR_PRIVILEGE_NOT_HELD:
      return -EACCES;
    case ERROR_INVALID_PARAMETER:
    case ERROR_INVALID_NAME:
    case ERROR_BAD_PATHNAME:
      return -EINVAL;
    case ERROR_FILENAME_EXCED_RANGE:
      return -ENAMETOOLONG;
    case ERROR_TOO_MANY_OPEN_FILES:
      return -EMFILE;
    case ERROR_INVALID_HANDLE:
      return -EBADF;
    default:
      return -EIO;
  }
}

static int utf8_to_wide(const char *s, WCHAR *out, int cap) {
  if (!s || !out || cap <= 0) return -EINVAL;
  int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, out, cap);
  if (n <= 0) return win32_neg(GetLastError());
  return n;
}

static int wide_to_utf8(const WCHAR *ws, char *out, int cap) {
  if (!ws || !out || cap <= 0) return -EINVAL;
  int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, ws, -1, out, cap, NULL, NULL);
  if (n <= 0) {
    out[0] = '\0'; /* what did not fit is left without an end */
    return win32_neg(GetLastError());
  }
  return n - 1; /* byte length excluding NUL */
}

static int fit_sock(SOCKET s) {
  if (s == INVALID_SOCKET) return wsa_neg(WSAGetLastError());
  if ((uintptr_t)s > (uintptr_t)INT_MAX) {
    closesocket(s);
    return -EMFILE;
  }
  return (int)s;
}

static int setup_socket_flags(SOCKET s) {
  if (!SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0))
    return win32_neg(GetLastError());
  u_long one = 1;
  if (ioctlsocket(s, FIONBIO, &one) != 0)
    return wsa_neg(WSAGetLastError());
  return 0;
}

static int make_un_addr(const char *path, lcn_sockaddr_un *a, int *len) {
  if (!path) return -EINVAL;
  size_t n = strlen(path);
  if (n == 0 || n + 1 > sizeof a->sun_path) return -ENAMETOOLONG;
  memset(a, 0, sizeof *a);
  a->sun_family = AF_UNIX;
  memcpy(a->sun_path, path, n + 1);
  *len = (int)sizeof *a;
  return 0;
}

static int copy_token_user_sid(HANDLE tok, PSID *out_sid, char *str_buf, int str_cap) {
  DWORD need = 0;
  GetTokenInformation(tok, TokenUser, NULL, 0, &need);
  if (need == 0) return win32_neg(GetLastError());
  TOKEN_USER *tu = (TOKEN_USER *)HeapAlloc(GetProcessHeap(), 0, need);
  if (!tu) return -ENOMEM;
  if (!GetTokenInformation(tok, TokenUser, tu, need, &need)) {
    DWORD e = GetLastError();
    HeapFree(GetProcessHeap(), 0, tu);
    return win32_neg(e);
  }
  if (str_buf && str_cap > 0) {
    LPSTR ss = NULL;
    if (!ConvertSidToStringSidA(tu->User.Sid, &ss)) {
      DWORD e = GetLastError();
      HeapFree(GetProcessHeap(), 0, tu);
      return win32_neg(e);
    }
    size_t slen = strlen(ss);
    if ((int)slen + 1 > str_cap) {
      LocalFree(ss);
      HeapFree(GetProcessHeap(), 0, tu);
      return -ENAMETOOLONG;
    }
    memcpy(str_buf, ss, slen + 1);
    LocalFree(ss);
  }
  if (out_sid) {
    DWORD sid_len = GetLengthSid(tu->User.Sid);
    PSID copy = (PSID)LocalAlloc(LMEM_FIXED, sid_len);
    if (!copy) {
      HeapFree(GetProcessHeap(), 0, tu);
      return -ENOMEM;
    }
    if (!CopySid(sid_len, copy, tu->User.Sid)) {
      DWORD e = GetLastError();
      LocalFree(copy);
      HeapFree(GetProcessHeap(), 0, tu);
      return win32_neg(e);
    }
    *out_sid = copy;
  }
  HeapFree(GetProcessHeap(), 0, tu);
  return 0;
}

static int get_self_sid(PSID *out_sid, char *str_buf, int str_cap) {
  HANDLE tok = NULL;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
    return win32_neg(GetLastError());
  int r = copy_token_user_sid(tok, out_sid, str_buf, str_cap);
  CloseHandle(tok);
  return r;
}

/* ---------------------------------------------- core socket operations */

int lcn_win_sun_path_max(void) { return LCN_UNIX_PATH_MAX; }

int lcn_win_set_flags(int fd) {
  int r = ensure_wsa();
  if (r < 0) return r;
  return setup_socket_flags((SOCKET)(uintptr_t)fd);
}

int lcn_win_unix_socket(void) {
  int r = ensure_wsa();
  if (r < 0) return r;
  SOCKET s = WSASocketW(AF_UNIX, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED);
  int fd = fit_sock(s);
  if (fd < 0) return fd;
  r = setup_socket_flags(s);
  if (r < 0) {
    closesocket(s);
    return r;
  }
  return fd;
}

int lcn_win_bind(int fd, const char *path) {
  int r = ensure_wsa();
  if (r < 0) return r;
  lcn_sockaddr_un a;
  int len = 0;
  r = make_un_addr(path, &a, &len);
  if (r < 0) return r;
  if (bind((SOCKET)(uintptr_t)fd, (struct sockaddr *)&a, len) != 0)
    return wsa_neg(WSAGetLastError());
  return 0;
}

int lcn_win_listen(int fd, int backlog) {
  int r = ensure_wsa();
  if (r < 0) return r;
  if (listen((SOCKET)(uintptr_t)fd, backlog) != 0)
    return wsa_neg(WSAGetLastError());
  return 0;
}

int lcn_win_connect(int fd, const char *path) {
  int r = ensure_wsa();
  if (r < 0) return r;
  lcn_sockaddr_un a;
  int len = 0;
  r = make_un_addr(path, &a, &len);
  if (r < 0) return r;
  if (connect((SOCKET)(uintptr_t)fd, (struct sockaddr *)&a, len) == 0) return 0;
  int e = WSAGetLastError();
  if (e == WSAEWOULDBLOCK) return -EINPROGRESS;
  if (e == WSAENOBUFS) return -EAGAIN;
  return wsa_neg(e);
}

int lcn_win_connect_result(int fd) {
  int r = ensure_wsa();
  if (r < 0) return r;
  int e = 0;
  int n = (int)sizeof e;
  if (getsockopt((SOCKET)(uintptr_t)fd, SOL_SOCKET, SO_ERROR, (char *)&e, &n) != 0)
    return wsa_neg(WSAGetLastError());
  return e == 0 ? 0 : wsa_neg(e);
}

int lcn_win_accept(int lfd) {
  int r = ensure_wsa();
  if (r < 0) return r;
  SOCKET a = accept((SOCKET)(uintptr_t)lfd, NULL, NULL);
  int fd = fit_sock(a);
  if (fd < 0) return fd;
  r = setup_socket_flags(a);
  if (r < 0) {
    closesocket(a);
    return r;
  }
  return fd;
}

long lcn_win_send(int fd, const void *p, size_t n) {
  int chunk = n > (size_t)INT_MAX ? INT_MAX : (int)n;
  int r = send((SOCKET)(uintptr_t)fd, (const char *)p, chunk, 0);
  if (r >= 0) return (long)r;
  int e = WSAGetLastError();
  if (e == WSAEWOULDBLOCK || e == WSAENOBUFS) return -EAGAIN;
  return (long)wsa_neg(e);
}

long lcn_win_recv(int fd, void *p, size_t n) {
  int chunk = n > (size_t)INT_MAX ? INT_MAX : (int)n;
  int r = recv((SOCKET)(uintptr_t)fd, (char *)p, chunk, 0);
  if (r >= 0) return (long)r;
  int e = WSAGetLastError();
  if (e == WSAEWOULDBLOCK) return -EAGAIN;
  return (long)wsa_neg(e);
}

int lcn_win_shutdown_write(int fd) {
  if (shutdown((SOCKET)(uintptr_t)fd, SD_SEND) != 0)
    return wsa_neg(WSAGetLastError());
  return 0;
}

int lcn_win_shutdown_both(int fd) {
  if (shutdown((SOCKET)(uintptr_t)fd, SD_BOTH) != 0)
    return wsa_neg(WSAGetLastError());
  return 0;
}

int lcn_win_close(int fd) {
  if (fd < 0) return 0;
  if (closesocket((SOCKET)(uintptr_t)fd) != 0)
    return wsa_neg(WSAGetLastError());
  return 0;
}

int lcn_win_dup_socket(int fd) {
  int r = ensure_wsa();
  if (r < 0) return r;
  WSAPROTOCOL_INFOW pi;
  memset(&pi, 0, sizeof pi);
  if (WSADuplicateSocketW((SOCKET)(uintptr_t)fd, GetCurrentProcessId(), &pi) != 0)
    return wsa_neg(WSAGetLastError());
  SOCKET dup = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO,
                          &pi, 0, WSA_FLAG_OVERLAPPED);
  int dfd = fit_sock(dup);
  if (dfd < 0) return dfd;
  r = setup_socket_flags(dup);
  if (r < 0) {
    closesocket(dup);
    return r;
  }
  return dfd;
}

int lcn_win_sock_info(int fd, int *type, int *domain, int *listening) {
  int r = ensure_wsa();
  if (r < 0) return r;
  int t = 0, tl = (int)sizeof t;
  if (getsockopt((SOCKET)(uintptr_t)fd, SOL_SOCKET, SO_TYPE, (char *)&t, &tl) != 0)
    return wsa_neg(WSAGetLastError());
  lcn_sockaddr_un a;
  int sl = (int)sizeof a;
  memset(&a, 0, sizeof a);
  if (getsockname((SOCKET)(uintptr_t)fd, (struct sockaddr *)&a, &sl) != 0)
    return wsa_neg(WSAGetLastError());
  int ac = 0, al = (int)sizeof ac;
  if (getsockopt((SOCKET)(uintptr_t)fd, SOL_SOCKET, SO_ACCEPTCONN, (char *)&ac, &al) != 0)
    return wsa_neg(WSAGetLastError());
  *type = t;
  *domain = (int)a.sun_family;
  *listening = ac != 0 ? 1 : 0;
  return 0;
}

int lcn_win_sock_name(int fd, char *buf, int cap) {
  int r = ensure_wsa();
  if (r < 0) return r;
  lcn_sockaddr_un a;
  int n = (int)sizeof a;
  memset(&a, 0, sizeof a);
  if (getsockname((SOCKET)(uintptr_t)fd, (struct sockaddr *)&a, &n) != 0)
    return wsa_neg(WSAGetLastError());
  if (a.sun_family != AF_UNIX) return -EAFNOSUPPORT;
  size_t len = strnlen(a.sun_path, sizeof a.sun_path);
  if ((int)len + 1 > cap) return -ENAMETOOLONG;
  memcpy(buf, a.sun_path, len);
  buf[len] = '\0';
  return (int)len;
}

int lcn_win_set_nonblock(int fd) {
  u_long one = 1;
  if (ioctlsocket((SOCKET)(uintptr_t)fd, FIONBIO, &one) != 0)
    return wsa_neg(WSAGetLastError());
  return 0;
}

int lcn_win_fd_open(int fd) {
  if (fd < 0) return -EBADF;
  DWORD fl = 0;
  return GetHandleInformation((HANDLE)(uintptr_t)fd, &fl) ? 0 : -EBADF;
}

int lcn_win_fionread(int fd, uint32_t *avail) {
  u_long v = 0;
  if (ioctlsocket((SOCKET)(uintptr_t)fd, FIONREAD, &v) != 0)
    return wsa_neg(WSAGetLastError());
  if (avail) *avail = (uint32_t)v;
  return 0;
}

/* ------------------------------------------- G329 WSAEventSelect helpers */

uintptr_t lcn_win_create_event(void) {
  HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL); /* auto-reset */
  return (uintptr_t)ev;
}

int lcn_win_set_event(uintptr_t ev) {
  if (ev == 0) return -EINVAL;
  return SetEvent((HANDLE)ev) ? 0 : win32_neg(GetLastError());
}

int lcn_win_reset_event(uintptr_t ev) {
  if (ev == 0) return -EINVAL;
  return ResetEvent((HANDLE)ev) ? 0 : win32_neg(GetLastError());
}

int lcn_win_event_select(int fd, uintptr_t ev, int mask) {
  int r = ensure_wsa();
  if (r < 0) return r;
  if (WSAEventSelect((SOCKET)(uintptr_t)fd, (WSAEVENT)ev, (long)mask) != 0)
    return wsa_neg(WSAGetLastError());
  return 0;
}

int lcn_win_enum_events(int fd, uintptr_t ev, int *err_connect, int *err_read,
                        int *err_write, int *err_close, int *err_accept) {
  WSANETWORKEVENTS ne;
  memset(&ne, 0, sizeof ne);
  if (WSAEnumNetworkEvents((SOCKET)(uintptr_t)fd, (WSAEVENT)ev, &ne) != 0)
    return wsa_neg(WSAGetLastError());
  if (err_connect) *err_connect = ne.iErrorCode[FD_CONNECT_BIT];
  if (err_read) *err_read = ne.iErrorCode[FD_READ_BIT];
  if (err_write) *err_write = ne.iErrorCode[FD_WRITE_BIT];
  if (err_close) *err_close = ne.iErrorCode[FD_CLOSE_BIT];
  if (err_accept) *err_accept = ne.iErrorCode[FD_ACCEPT_BIT];
  return (int)ne.lNetworkEvents;
}

/* At most FD_SETSIZE sockets. */
static int poll_select_part(const int *fds, int lim, int write_mode, int timeout_ms,
                            uint8_t *ready_out) {
  if (lim <= 0) return 0;
  fd_set rwset, eset;
  FD_ZERO(&rwset);
  FD_ZERO(&eset);
  for (int i = 0; i < lim; i++) {
    if (fds[i] >= 0) {
      SOCKET s = (SOCKET)(uintptr_t)fds[i];
      FD_SET(s, &rwset);
      FD_SET(s, &eset);
    }
  }
  struct timeval tv;
  struct timeval *tvp = NULL;
  if (timeout_ms >= 0) {
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    tvp = &tv;
  }
  int r = write_mode ? select(0, NULL, &rwset, &eset, tvp)
                     : select(0, &rwset, NULL, &eset, tvp);
  if (r < 0) return wsa_neg(WSAGetLastError());
  int count = 0;
  if (r > 0) {
    for (int i = 0; i < lim; i++) {
      if (fds[i] >= 0) {
        SOCKET s = (SOCKET)(uintptr_t)fds[i];
        if (FD_ISSET(s, &rwset) || FD_ISSET(s, &eset)) {
          if (ready_out) ready_out[i] = 1;
          count++;
        }
      }
    }
  }
  return count;
}

/* [G748] More sockets than one select takes are polled in parts. */
static int poll_select_once(const int *fds, int nfds, int write_mode, int timeout_ms,
                            uint8_t *ready_out) {
  if (nfds <= FD_SETSIZE)
    return poll_select_part(fds, nfds, write_mode, timeout_ms, ready_out);
  ULONGLONG start = GetTickCount64();
  for (;;) {
    int count = 0;
    for (int at = 0; at < nfds; at += FD_SETSIZE) {
      int lim = nfds - at > FD_SETSIZE ? FD_SETSIZE : nfds - at;
      int r = poll_select_part(fds + at, lim, write_mode, 0,
                               ready_out ? ready_out + at : NULL);
      if (r < 0) return r;
      count += r;
    }
    if (count > 0 || timeout_ms == 0) return count;
    if (timeout_ms > 0 && GetTickCount64() - start >= (ULONGLONG)timeout_ms) return 0;
    Sleep(5);
  }
}

int lcn_win_poll_sockets(uintptr_t wake_ev, const int *fds, int nfds, int write_mode,
                         int timeout_ms, uint8_t *ready_out, int *wake_out) {
  int r = ensure_wsa();
  if (r < 0) return r;
  if (nfds < 0) return -EINVAL;
  if (ready_out && nfds > 0) memset(ready_out, 0, (size_t)nfds);
  if (wake_out) *wake_out = 0;

  if (nfds == 0) {
    if (wake_ev != 0) {
      DWORD wait_ms = timeout_ms < 0 ? INFINITE : (DWORD)timeout_ms;
      DWORD w = WaitForSingleObject((HANDLE)wake_ev, wait_ms);
      if (w == WAIT_OBJECT_0) {
        if (wake_out) *wake_out = 1;
        return 1;
      }
      return w == WAIT_TIMEOUT ? 0 : -EIO;
    }
    if (timeout_ms > 0) Sleep((DWORD)timeout_ms);
    return 0;
  }

  if (wake_ev == 0) {
    return poll_select_once(fds, nfds, write_mode, timeout_ms, ready_out);
  }

  /* Fast non-blocking check first so already-buffered sockets or signaled wake return immediately */
  int ready = 0;
  if (WaitForSingleObject((HANDLE)wake_ev, 0) == WAIT_OBJECT_0) {
    if (wake_out) *wake_out = 1;
    ready++;
  }
  int sr = poll_select_once(fds, nfds, write_mode, 0, ready_out);
  if (sr < 0) return sr;
  ready += sr;
  if (ready > 0 || timeout_ms == 0) return ready;

  if (nfds <= 63) {
    HANDLE hs[64];
    WSAEVENT evs[63];
    int map[63];
    int nvalid = 0;
    hs[0] = (HANDLE)wake_ev;
    long mask = write_mode ? (FD_WRITE | FD_CLOSE) : (FD_READ | FD_CLOSE);
    for (int i = 0; i < nfds; i++) {
      if (fds[i] < 0) continue;
      WSAEVENT ev = WSACreateEvent();
      if (ev == WSA_INVALID_EVENT) {
        for (int j = 0; j < nvalid; j++) {
          WSAEventSelect((SOCKET)(uintptr_t)fds[map[j]], NULL, 0);
          WSACloseEvent(evs[j]);
        }
        return -ENOMEM;
      }
      if (WSAEventSelect((SOCKET)(uintptr_t)fds[i], ev, mask) != 0) {
        int e = WSAGetLastError();
        WSACloseEvent(ev);
        for (int j = 0; j < nvalid; j++) {
          WSAEventSelect((SOCKET)(uintptr_t)fds[map[j]], NULL, 0);
          WSACloseEvent(evs[j]);
        }
        return wsa_neg(e);
      }
      evs[nvalid] = ev;
      map[nvalid] = i;
      hs[1 + nvalid] = (HANDLE)ev;
      nvalid++;
    }

    DWORD wait_ms = timeout_ms < 0 ? INFINITE : (DWORD)timeout_ms;
    DWORD w = WaitForMultipleObjects((DWORD)(1 + nvalid), hs, FALSE, wait_ms);

    int total = 0;
    if (w == WAIT_OBJECT_0) {
      if (wake_out) *wake_out = 1;
      total++;
    }
    for (int j = 0; j < nvalid; j++) {
      SOCKET s = (SOCKET)(uintptr_t)fds[map[j]];
      WSANETWORKEVENTS ne;
      memset(&ne, 0, sizeof ne);
      if (WSAEnumNetworkEvents(s, evs[j], &ne) == 0 && ne.lNetworkEvents != 0) {
        if (ready_out) ready_out[map[j]] = 1;
      }
      WSAEventSelect(s, NULL, 0);
      WSACloseEvent(evs[j]);
    }
    /* Re-check level-triggered readiness via 0-timeout select as well */
    uint8_t sel_ready[63];
    memset(sel_ready, 0, sizeof sel_ready);
    int sr2 = poll_select_once(fds, nfds, write_mode, 0, sel_ready);
    if (sr2 > 0 && ready_out) {
      for (int i = 0; i < nfds; i++) {
        if (sel_ready[i]) ready_out[i] = 1;
      }
    }
    if (ready_out) {
      for (int i = 0; i < nfds; i++) {
        if (ready_out[i]) total++;
      }
    }
    return total;
  }

  /* Fallback for > 63 sockets: short select slices interleaved with wake_ev checks */
  ULONGLONG start = GetTickCount64();
  for (;;) {
    int slice = 5;
    if (timeout_ms >= 0) {
      ULONGLONG elapsed = GetTickCount64() - start;
      if (elapsed >= (ULONGLONG)timeout_ms) return 0;
      int rem = (int)((ULONGLONG)timeout_ms - elapsed);
      if (rem < slice) slice = rem;
    }
    int sr2 = poll_select_once(fds, nfds, write_mode, slice, ready_out);
    if (sr2 < 0) return sr2;
    int got = sr2;
    if (WaitForSingleObject((HANDLE)wake_ev, 0) == WAIT_OBJECT_0) {
      if (wake_out) *wake_out = 1;
      got++;
    }
    if (got > 0) return got;
  }
}

/* ---------------------------------------- G330 peer handle verification */

int lcn_win_peer_pid(int fd, uint32_t *pid) {
  int r = ensure_wsa();
  if (r < 0) return r;
  ULONG p = 0;
  DWORD ret = 0;
  if (WSAIoctl((SOCKET)(uintptr_t)fd, SIO_AF_UNIX_GETPEERPID, NULL, 0, &p, sizeof p,
               &ret, NULL, NULL) != 0)
    return wsa_neg(WSAGetLastError());
  if (pid) *pid = (uint32_t)p;
  return 0;
}

int lcn_win_self_sid(char *buf, int cap) {
  int r = get_self_sid(NULL, buf, cap);
  return r < 0 ? r : (int)strlen(buf);
}

int lcn_win_dup_runtime_handle(uintptr_t src_proc, uintptr_t dst_proc, int inherit,
                               uintptr_t *out_handle) {
  if (!out_handle) return -EINVAL;
  *out_handle = 0;
  HANDLE src = src_proc ? (HANDLE)src_proc : GetCurrentProcess();
  HANDLE dst = dst_proc ? (HANDLE)dst_proc : GetCurrentProcess();
  HANDLE h = NULL;
  /* TRN-0364: exact minimal rights (0x00101000) for identity and liveness only */
  DWORD rights = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
  if (!DuplicateHandle(GetCurrentProcess(), src, dst, &h, rights,
                       inherit ? TRUE : FALSE, 0))
    return win32_neg(GetLastError());
  *out_handle = (uintptr_t)h;
  return 0;
}

int lcn_win_close_handle(uintptr_t h) {
  if (h == 0) return 0;
  return CloseHandle((HANDLE)h) ? 0 : win32_neg(GetLastError());
}

int lcn_win_verify_peer_handle(int fd, uintptr_t runtime_handle, const char *expected_sid,
                               uint32_t *out_peer_pid, char *out_sid, int out_sid_cap,
                               char *errbuf, int errcap) {
  if (out_peer_pid) *out_peer_pid = 0;
  if (out_sid && out_sid_cap > 0) out_sid[0] = '\0';
  if (runtime_handle == 0) {
    set_err(errbuf, errcap, "missing independently held runtime process handle (TRN-0360)");
    return -EACCES;
  }
  HANDLE rh = (HANDLE)runtime_handle;
  DWORD expected_pid = GetProcessId(rh);
  if (expected_pid == 0) {
    set_err(errbuf, errcap, "invalid runtime process handle (err=%lu)",
            (unsigned long)GetLastError());
    return -EBADF;
  }
  /* Check liveness BEFORE peer query (TRN-0361, TRN-0365) */
  DWORD w1 = WaitForSingleObject(rh, 0);
  if (w1 == WAIT_OBJECT_0) {
    set_err(errbuf, errcap, "expected runtime process has ended");
    return -EACCES;
  }
  if (w1 != WAIT_TIMEOUT) {
    set_err(errbuf, errcap, "runtime process handle liveness check failed (w=%lu)",
            (unsigned long)w1);
    return -EACCES;
  }
  /* Check operating-system identity (TokenUser SID) of the held handle (TRN-0362) */
  HANDLE tok = NULL;
  if (!OpenProcessToken(rh, TOKEN_QUERY, &tok)) {
    set_err(errbuf, errcap, "cannot query runtime process token (err=%lu)",
            (unsigned long)GetLastError());
    return -EACCES;
  }
  char actual_sid[256] = "";
  int sr = copy_token_user_sid(tok, NULL, actual_sid, (int)sizeof actual_sid);
  CloseHandle(tok);
  if (sr < 0) {
    set_err(errbuf, errcap, "cannot read runtime token user SID");
    return -EACCES;
  }
  if (out_sid && out_sid_cap > 0) {
    snprintf(out_sid, (size_t)out_sid_cap, "%s", actual_sid);
  }
  if (expected_sid && expected_sid[0] != '\0' && strcmp(actual_sid, expected_sid) != 0) {
    set_err(errbuf, errcap, "runtime token SID mismatch");
    return -EACCES;
  }
  /* Query SIO_AF_UNIX_GETPEERPID on the connected socket */
  uint32_t ppid = 0;
  int pr = lcn_win_peer_pid(fd, &ppid);
  if (pr < 0) {
    set_err(errbuf, errcap, "SIO_AF_UNIX_GETPEERPID failed");
    return pr;
  }
  if (out_peer_pid) *out_peer_pid = ppid;
  if (ppid != (uint32_t)expected_pid) {
    /* G333 diagnostic: distinguishes an OS attribution shift from a normal mismatch */
    set_err(errbuf, errcap,
            "peer attribution mismatch: peer pid %lu != expected runtime pid %lu",
            (unsigned long)ppid, (unsigned long)expected_pid);
    return -EACCES;
  }
  /* Re-check liveness AFTER peer query to prevent exit race (TRN-0361, TRN-0365) */
  if (WaitForSingleObject(rh, 0) != WAIT_TIMEOUT) {
    set_err(errbuf, errcap, "expected runtime process ended during peer verification");
    return -EACCES;
  }
  return 0;
}

/* ------------------------------------------- G331 handoff & Job Objects */

typedef BOOLEAN(WINAPI *rtl_gen_random_fn)(PVOID, ULONG);

static int fill_random_bytes(uint8_t *buf, size_t len) {
  HMODULE adv = GetModuleHandleA("advapi32.dll");
  if (!adv) adv = LoadLibraryA("advapi32.dll");
  if (adv) {
    rtl_gen_random_fn fn = (rtl_gen_random_fn)(void *)GetProcAddress(adv, "SystemFunction036");
    if (fn && fn(buf, (ULONG)len)) return 0;
  }
  return -EIO;
}

int lcn_win_socket_pair(const char *protected_dir, int *fds) {
  if (!protected_dir || !fds) return -EINVAL;
  int r = ensure_wsa();
  if (r < 0) return r;
  fds[0] = -1;
  fds[1] = -1;

  int lfd = lcn_win_unix_socket();
  if (lfd < 0) return lfd;

  char path[LCN_UNIX_PATH_MAX];
  int bound = 0;
  for (int attempt = 0; attempt < 8; attempt++) {
    uint8_t rnd[4];
    if (fill_random_bytes(rnd, sizeof rnd) < 0) {
      lcn_win_close(lfd);
      return -EIO;
    }
    int n = snprintf(path, sizeof path, "%s\\c%02x%02x%02x%02x.s", protected_dir,
                     rnd[0], rnd[1], rnd[2], rnd[3]);
    if (n <= 0 || n >= (int)sizeof path) {
      lcn_win_close(lfd);
      return -ENAMETOOLONG;
    }
    int br = lcn_win_bind(lfd, path);
    if (br == 0) {
      bound = 1;
      break;
    }
    if (br != -EADDRINUSE && br != -EEXIST) {
      lcn_win_close(lfd);
      return br;
    }
  }
  if (!bound) {
    lcn_win_close(lfd);
    return -EEXIST;
  }
  /* Protect the temporary carrier socket file before listening */
  char err[128];
  if (lcn_win_protect_path(path, 0, err, (int)sizeof err) < 0 ||
      lcn_win_listen(lfd, 1) < 0) {
    lcn_win_close(lfd);
    lcn_win_delete_file(path);
    return -EIO;
  }
  int cfd = lcn_win_unix_socket();
  if (cfd < 0) {
    lcn_win_close(lfd);
    lcn_win_delete_file(path);
    return cfd;
  }
  int cr = lcn_win_connect(cfd, path);
  if (cr < 0 && cr != -EINPROGRESS) {
    lcn_win_close(cfd);
    lcn_win_close(lfd);
    lcn_win_delete_file(path);
    return cr;
  }
  /* Wait briefly for listener acceptability and accept */
  fd_set rfds;
  FD_ZERO(&rfds);
  FD_SET((SOCKET)(uintptr_t)lfd, &rfds);
  struct timeval tv = {5, 0};
  int sel = select(0, &rfds, NULL, NULL, &tv);
  if (sel != 1) {
    lcn_win_close(cfd);
    lcn_win_close(lfd);
    lcn_win_delete_file(path);
    return -EIO;
  }
  int afd = lcn_win_accept(lfd);
  lcn_win_close(lfd);
  lcn_win_delete_file(path);
  if (afd < 0) {
    lcn_win_close(cfd);
    return afd;
  }
  if (cr == -EINPROGRESS) {
    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET((SOCKET)(uintptr_t)cfd, &wfds);
    struct timeval wtv = {5, 0};
    if (select(0, NULL, &wfds, NULL, &wtv) != 1 || lcn_win_connect_result(cfd) != 0) {
      lcn_win_close(cfd);
      lcn_win_close(afd);
      return -EIO;
    }
  }
  /* [G747] Both ends are this process's: another one may have connected first. */
  uint32_t apid = 0, cpid = 0;
  int pr = lcn_win_peer_pid(afd, &apid);
  if (pr == 0) pr = lcn_win_peer_pid(cfd, &cpid);
  if (pr == 0 && (apid != GetCurrentProcessId() || cpid != GetCurrentProcessId()))
    pr = -EACCES;
  if (pr < 0) {
    lcn_win_close(cfd);
    lcn_win_close(afd);
    return pr;
  }
  fds[0] = afd;
  fds[1] = cfd;
  return 0;
}

int lcn_win_set_inherit(uintptr_t h, int inherit) {
  if (h == 0) return -EINVAL;
  return SetHandleInformation((HANDLE)h, HANDLE_FLAG_INHERIT,
                              inherit ? HANDLE_FLAG_INHERIT : 0)
             ? 0
             : win32_neg(GetLastError());
}

int lcn_win_create_job(uintptr_t *out_job) {
  if (!out_job) return -EINVAL;
  *out_job = 0;
  HANDLE job = CreateJobObjectW(NULL, NULL);
  if (!job) return win32_neg(GetLastError());
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
  memset(&li, 0, sizeof li);
  li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li)) {
    DWORD e = GetLastError();
    CloseHandle(job);
    return win32_neg(e);
  }
  *out_job = (uintptr_t)job;
  return 0;
}

int lcn_win_assign_job(uintptr_t job, uintptr_t proc) {
  if (job == 0 || proc == 0) return -EINVAL;
  return AssignProcessToJobObject((HANDLE)job, (HANDLE)proc) ? 0 : win32_neg(GetLastError());
}

int lcn_win_terminate_job(uintptr_t job, uint32_t exit_code) {
  if (job == 0) return -EINVAL;
  return TerminateJobObject((HANDLE)job, (UINT)exit_code) ? 0 : win32_neg(GetLastError());
}

int lcn_win_job_active_count(uintptr_t job, uint32_t *out_count) {
  if (job == 0 || !out_count) return -EINVAL;
  *out_count = 0;
  JOBOBJECT_BASIC_ACCOUNTING_INFORMATION bai;
  memset(&bai, 0, sizeof bai);
  if (!QueryInformationJobObject((HANDLE)job, JobObjectBasicAccountingInformation, &bai,
                                 sizeof bai, NULL))
    return win32_neg(GetLastError());
  *out_count = (uint32_t)bai.ActiveProcesses;
  return 0;
}

static int has_env_key_ci(char *const *entries, int nenv, const char *key) {
  size_t klen = strlen(key);
  for (int i = 0; i < nenv; i++) {
    if (!entries[i]) continue;
    if (_strnicmp(entries[i], key, klen) == 0 && entries[i][klen] == '=') return 1;
  }
  return 0;
}

static int build_wide_env(char *const *entries, int nenv, WCHAR **out_block) {
  *out_block = NULL;
  if (nenv < 0) return 0;

  /* Always preserve SystemRoot and PATH when passing a minimal environment so
     Winsock, afunix.sys, Win32 system DLLs, and MinGW runtime DLLs (e.g.
     libgcc_s_seh-1.dll for dynamically loaded module DLLs) can load cleanly. */
  const WCHAR *auto_keys[2] = {L"SystemRoot", L"PATH"};
  const char *auto_keys_a[2] = {"SystemRoot", "PATH"};
  WCHAR *auto_vals[2] = {NULL, NULL};
  DWORD auto_lens[2] = {0, 0};
  for (int k = 0; k < 2; k++) {
    if (!has_env_key_ci(entries, nenv, auto_keys_a[k])) {
      DWORD need = GetEnvironmentVariableW(auto_keys[k], NULL, 0);
      if (need > 1) {
        WCHAR *v = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (size_t)need * sizeof(WCHAR));
        if (!v) {
          for (int j = 0; j < k; j++)
            if (auto_vals[j]) HeapFree(GetProcessHeap(), 0, auto_vals[j]);
          return -ENOMEM;
        }
        DWORD got = GetEnvironmentVariableW(auto_keys[k], v, need);
        if (got > 0 && got < need) {
          auto_vals[k] = v;
          auto_lens[k] = got;
        } else {
          HeapFree(GetProcessHeap(), 0, v);
        }
      }
    }
  }

  size_t total = 2; /* trailing double-NUL */
  for (int i = 0; i < nenv; i++) {
    if (!entries[i] || entries[i][0] == '\0') continue;
    int need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, entries[i], -1, NULL, 0);
    if (need <= 0) {
      DWORD e = GetLastError();
      for (int k = 0; k < 2; k++)
        if (auto_vals[k]) HeapFree(GetProcessHeap(), 0, auto_vals[k]);
      return win32_neg(e);
    }
    total += (size_t)need;
  }
  for (int k = 0; k < 2; k++) {
    if (auto_vals[k]) total += wcslen(auto_keys[k]) + 1 + (size_t)auto_lens[k] + 1;
  }

  WCHAR *buf = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total * sizeof(WCHAR));
  if (!buf) {
    for (int k = 0; k < 2; k++)
      if (auto_vals[k]) HeapFree(GetProcessHeap(), 0, auto_vals[k]);
    return -ENOMEM;
  }

  size_t pos = 0;
  for (int i = 0; i < nenv; i++) {
    if (!entries[i] || entries[i][0] == '\0') continue;
    int w = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, entries[i], -1, buf + pos,
                                (int)(total - pos));
    if (w <= 0) {
      DWORD e = GetLastError();
      HeapFree(GetProcessHeap(), 0, buf);
      for (int k = 0; k < 2; k++)
        if (auto_vals[k]) HeapFree(GetProcessHeap(), 0, auto_vals[k]);
      return win32_neg(e);
    }
    pos += (size_t)w;
  }
  for (int k = 0; k < 2; k++) {
    if (auto_vals[k]) {
      size_t klen = wcslen(auto_keys[k]);
      memcpy(buf + pos, auto_keys[k], klen * sizeof(WCHAR));
      pos += klen;
      buf[pos++] = L'=';
      memcpy(buf + pos, auto_vals[k], (size_t)auto_lens[k] * sizeof(WCHAR));
      pos += (size_t)auto_lens[k];
      buf[pos++] = L'\0';
      HeapFree(GetProcessHeap(), 0, auto_vals[k]);
    }
  }
  buf[pos++] = L'\0';
  *out_block = buf;
  return 0;
}

static int add_unique_handle(HANDLE *list, DWORD *saved_flags, int *count, int cap, HANDLE h) {
  if (!h || h == INVALID_HANDLE_VALUE) return 0;
  for (int i = 0; i < *count; i++) {
    if (list[i] == h) return 0;
  }
  if (*count >= cap) return -EINVAL;
  DWORD fl = 0;
  if (!GetHandleInformation(h, &fl)) return -EBADF;
  if (!SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT))
    return win32_neg(GetLastError());
  list[*count] = h;
  saved_flags[*count] = fl;
  (*count)++;
  return 0;
}

int lcn_win_spawn_ex(const char *exe, const char *cmdline, char *const *env_entries,
                     int nenv, const char *workdir, const uintptr_t *handles,
                     int nhandles, uintptr_t job, int use_std_handles, uintptr_t stdin_h,
                     uintptr_t stdout_h, uintptr_t stderr_h, uint32_t extra_flags,
                     uintptr_t *out_proc, uintptr_t *out_thread, uint32_t *out_pid) {
  if (!cmdline || nhandles < 0 || nhandles > 60) return -EINVAL;
  if (out_proc) *out_proc = 0;
  if (out_thread) *out_thread = 0;
  if (out_pid) *out_pid = 0;

  WCHAR wexe[1024];
  WCHAR *wexe_ptr = NULL;
  if (exe && exe[0] != '\0') {
    int r = utf8_to_wide(exe, wexe, (int)(sizeof wexe / sizeof wexe[0]));
    if (r < 0) return r;
    wexe_ptr = wexe;
  }
  WCHAR wdir[1024];
  WCHAR *wdir_ptr = NULL;
  if (workdir && workdir[0] != '\0') {
    int r = utf8_to_wide(workdir, wdir, (int)(sizeof wdir / sizeof wdir[0]));
    if (r < 0) return r;
    wdir_ptr = wdir;
  }
  int cmd_need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, cmdline, -1, NULL, 0);
  if (cmd_need <= 0) return win32_neg(GetLastError());
  WCHAR *wcmd = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (size_t)cmd_need * sizeof(WCHAR));
  if (!wcmd) return -ENOMEM;
  if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, cmdline, -1, wcmd, cmd_need) <= 0) {
    DWORD e = GetLastError();
    HeapFree(GetProcessHeap(), 0, wcmd);
    return win32_neg(e);
  }

  WCHAR *wenv = NULL;
  int er = build_wide_env(env_entries, nenv, &wenv);
  if (er < 0) {
    HeapFree(GetProcessHeap(), 0, wcmd);
    return er;
  }

  STARTUPINFOEXW si;
  ZeroMemory(&si, sizeof si);
  si.StartupInfo.cb = sizeof si;
  PROCESS_INFORMATION pi;
  ZeroMemory(&pi, sizeof pi);

  HANDLE hlist[64];
  DWORD saved_flags[64];
  int hcount = 0;
  HANDLE nul_in = INVALID_HANDLE_VALUE;
  int rc = 0;

  for (int i = 0; i < nhandles; i++) {
    int ar = add_unique_handle(hlist, saved_flags, &hcount, 64, (HANDLE)handles[i]);
    if (ar < 0) {
      rc = ar;
      goto cleanup_handles;
    }
  }

  if (use_std_handles) {
    HANDLE hi = (HANDLE)stdin_h;
    HANDLE ho = (HANDLE)stdout_h;
    HANDLE he = (HANDLE)stderr_h;
    if (!hi || hi == INVALID_HANDLE_VALUE) {
      SECURITY_ATTRIBUTES sa;
      ZeroMemory(&sa, sizeof sa);
      sa.nLength = sizeof sa;
      sa.bInheritHandle = TRUE;
      nul_in = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                           OPEN_EXISTING, 0, NULL);
      if (nul_in != INVALID_HANDLE_VALUE) hi = nul_in;
    }
    if (!ho || ho == INVALID_HANDLE_VALUE) ho = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!he || he == INVALID_HANDLE_VALUE) he = GetStdHandle(STD_ERROR_HANDLE);

    si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = (hi && hi != INVALID_HANDLE_VALUE) ? hi : NULL;
    si.StartupInfo.hStdOutput = (ho && ho != INVALID_HANDLE_VALUE) ? ho : NULL;
    si.StartupInfo.hStdError = (he && he != INVALID_HANDLE_VALUE) ? he : NULL;

    /* Include valid inheritable std handles in HANDLE_LIST; ignore console pseudo-handles
       whose GetHandleInformation / SetHandleInformation fails. */
    if (si.StartupInfo.hStdInput) {
      if (add_unique_handle(hlist, saved_flags, &hcount, 64, si.StartupInfo.hStdInput) < 0)
        si.StartupInfo.hStdInput = NULL;
    }
    if (si.StartupInfo.hStdOutput) {
      if (add_unique_handle(hlist, saved_flags, &hcount, 64, si.StartupInfo.hStdOutput) < 0)
        si.StartupInfo.hStdOutput = NULL;
    }
    if (si.StartupInfo.hStdError) {
      if (add_unique_handle(hlist, saved_flags, &hcount, 64, si.StartupInfo.hStdError) < 0)
        si.StartupInfo.hStdError = NULL;
    }
  }

  LPPROC_THREAD_ATTRIBUTE_LIST al = NULL;
  BOOL inherit = FALSE;
  DWORD flags = (DWORD)extra_flags;
  if (wenv != NULL) flags |= CREATE_UNICODE_ENVIRONMENT;
  /* [G750] The job is an attribute of the creation: a process that is assigned
     to it afterwards outlives a Runtime that ends in between. */
  HANDLE hjob = (HANDLE)job;
  DWORD nattr = (hcount > 0 ? 1 : 0) + (job != 0 ? 1 : 0);

  if (hcount > 0) inherit = TRUE;
  if (nattr > 0) {
    flags |= EXTENDED_STARTUPINFO_PRESENT;
    SIZE_T sz = 0;
    InitializeProcThreadAttributeList(NULL, nattr, 0, &sz);
    al = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, sz);
    if (!al) {
      rc = -ENOMEM;
      goto cleanup_handles;
    }
    if (!InitializeProcThreadAttributeList(al, nattr, 0, &sz)) {
      DWORD e = GetLastError();
      HeapFree(GetProcessHeap(), 0, al);
      rc = win32_neg(e);
      goto cleanup_handles;
    }
    if ((hcount > 0 &&
         !UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, hlist,
                                    (SIZE_T)hcount * sizeof(HANDLE), NULL, NULL)) ||
        (job != 0 && !UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                                                &hjob, sizeof hjob, NULL, NULL))) {
      DWORD e = GetLastError();
      DeleteProcThreadAttributeList(al);
      HeapFree(GetProcessHeap(), 0, al);
      rc = win32_neg(e);
      goto cleanup_handles;
    }
    si.lpAttributeList = al;
  }

  BOOL ok = CreateProcessW(wexe_ptr, wcmd, NULL, NULL, inherit, flags, wenv, wdir_ptr,
                           &si.StartupInfo, &pi);
  DWORD e = ok ? 0 : GetLastError();

  if (al) {
    DeleteProcThreadAttributeList(al);
    HeapFree(GetProcessHeap(), 0, al);
  }
  for (int i = 0; i < hcount; i++) {
    SetHandleInformation(hlist[i], HANDLE_FLAG_INHERIT,
                         (saved_flags[i] & HANDLE_FLAG_INHERIT) ? HANDLE_FLAG_INHERIT : 0);
  }
  if (nul_in != INVALID_HANDLE_VALUE) CloseHandle(nul_in);
  if (wenv) HeapFree(GetProcessHeap(), 0, wenv);
  HeapFree(GetProcessHeap(), 0, wcmd);

  if (!ok) return win32_neg(e);

  if (out_proc)
    *out_proc = (uintptr_t)pi.hProcess;
  else
    CloseHandle(pi.hProcess);
  if (out_thread)
    *out_thread = (uintptr_t)pi.hThread;
  else
    CloseHandle(pi.hThread);
  if (out_pid) *out_pid = (uint32_t)pi.dwProcessId;
  return 0;

cleanup_handles:
  for (int i = 0; i < hcount; i++) {
    SetHandleInformation(hlist[i], HANDLE_FLAG_INHERIT,
                         (saved_flags[i] & HANDLE_FLAG_INHERIT) ? HANDLE_FLAG_INHERIT : 0);
  }
  if (nul_in != INVALID_HANDLE_VALUE) CloseHandle(nul_in);
  if (wenv) HeapFree(GetProcessHeap(), 0, wenv);
  HeapFree(GetProcessHeap(), 0, wcmd);
  return rc;
}

int lcn_win_lock_exclusive_open(const char *path, int inherit, uintptr_t *out_handle) {
  if (!path || !out_handle) return -EINVAL;
  *out_handle = 0;
  WCHAR wpath[1024];
  int r = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (r < 0) return r;
  SECURITY_ATTRIBUTES sa;
  ZeroMemory(&sa, sizeof sa);
  sa.nLength = sizeof sa;
  sa.bInheritHandle = inherit ? TRUE : FALSE;
  /* dwShareMode = 0: kernel-enforced exclusive ownership, inherited across CreateProcess! */
  HANDLE h = CreateFileW(wpath, GENERIC_READ | GENERIC_WRITE, 0, &sa, OPEN_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) {
    DWORD e = GetLastError();
    if (e == ERROR_SHARING_VIOLATION) return -EAGAIN;
    return win32_neg(e);
  }
  *out_handle = (uintptr_t)h;
  return 0;
}

int lcn_win_lock_probe(const char *path) {
  if (!path) return -EINVAL;
  WCHAR wpath[1024];
  int r = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (r < 0) return r;
  DWORD attrs = GetFileAttributesW(wpath);
  if (attrs == INVALID_FILE_ATTRIBUTES) {
    DWORD e = GetLastError();
    if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return 1; /* free */
    return 0;
  }
  HANDLE h = CreateFileW(wpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL, NULL);
  if (h != INVALID_HANDLE_VALUE) {
    CloseHandle(h);
    return 1; /* free */
  }
  DWORD e = GetLastError();
  if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return 1;
  return 0; /* held (ERROR_SHARING_VIOLATION) or inaccessible */
}

int lcn_win_tcp_bind_listen(const char *host, uint16_t port, int backlog, int *out_fd,
                            uint16_t *out_port) {
  int r = ensure_wsa();
  if (r < 0) return r;
  if (!out_fd) return -EINVAL;
  *out_fd = -1;
  if (out_port) *out_port = 0;

  const char *node = (host && host[0] != '\0') ? host : "127.0.0.1";
  char svc[16];
  snprintf(svc, sizeof svc, "%u", (unsigned)port);

  struct addrinfo hints;
  memset(&hints, 0, sizeof hints);
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  hints.ai_flags = AI_PASSIVE;

  struct addrinfo *res = NULL;
  if (getaddrinfo(node, svc, &hints, &res) != 0 || !res) {
    return -EINVAL;
  }

  int last_err = -EIO;
  for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
    SOCKET s = WSASocketW(ai->ai_family, ai->ai_socktype, ai->ai_protocol, NULL, 0,
                          WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET) {
      last_err = wsa_neg(WSAGetLastError());
      continue;
    }
    /* Windows SO_REUSEADDR allows simultaneous binds (socket hijacking);
       SO_EXCLUSIVEADDRUSE matches POSIX SO_REUSEADDR semantics. */
    BOOL one = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one);
    if (ai->ai_family == AF_INET6) {
      DWORD v6only = 1;
      setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6only, sizeof v6only);
    }
    if (bind(s, ai->ai_addr, (int)ai->ai_addrlen) == 0 && listen(s, backlog) == 0) {
      int fd = fit_sock(s);
      if (fd < 0) {
        freeaddrinfo(res);
        return fd;
      }
      int sr = setup_socket_flags(s);
      if (sr < 0) {
        closesocket(s);
        freeaddrinfo(res);
        return sr;
      }
      if (out_port) {
        uint16_t bound = 0;
        lcn_win_sock_local_port(fd, &bound);
        *out_port = bound;
      }
      *out_fd = fd;
      freeaddrinfo(res);
      return 0;
    }
    last_err = wsa_neg(WSAGetLastError());
    closesocket(s);
  }
  freeaddrinfo(res);
  return last_err;
}

int lcn_win_tcp_accept_nodelay(int lfd) {
  int r = ensure_wsa();
  if (r < 0) return r;
  SOCKET a = accept((SOCKET)(uintptr_t)lfd, NULL, NULL);
  int fd = fit_sock(a);
  if (fd < 0) return fd;
  r = setup_socket_flags(a);
  if (r < 0) {
    closesocket(a);
    return r;
  }
  BOOL one = TRUE;
  setsockopt(a, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
  return fd;
}

int lcn_win_tcp_set(int fd, int which, int value) {
  /* [IMPL; G1353] As lcn_tcp_set (sock.c); Windows counts the times in
     seconds. */
  static const int names[] = {SO_KEEPALIVE, TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT,
                              TCP_MAXRT};
  int r = ensure_wsa();
  if (r < 0) return r;
  if (which < 0 || which >= (int)(sizeof names / sizeof names[0])) return -ENOPROTOOPT;
  int unit = which == 0 || which == 3 ? 1 : 1000;
  DWORD v = (DWORD)(value / unit + (value % unit != 0));
  if (setsockopt((SOCKET)(uintptr_t)fd, which == 0 ? SOL_SOCKET : IPPROTO_TCP,
                 names[which], (const char *)&v, sizeof v) == 0)
    return 0;
  int e = WSAGetLastError();
  if (e == WSAENETRESET || e == WSAENOTCONN) return 0; /* it has ended */
  return e == WSAENOPROTOOPT ? -ENOPROTOOPT : wsa_neg(e);
}

int lcn_win_sock_local_port(int fd, uint16_t *out_port) {
  int r = ensure_wsa();
  if (r < 0) return r;
  if (!out_port) return -EINVAL;
  *out_port = 0;
  struct sockaddr_storage ss;
  int len = (int)sizeof ss;
  memset(&ss, 0, sizeof ss);
  if (getsockname((SOCKET)(uintptr_t)fd, (struct sockaddr *)&ss, &len) != 0)
    return wsa_neg(WSAGetLastError());
  if (ss.ss_family == AF_INET) {
    *out_port = ntohs(((struct sockaddr_in *)&ss)->sin_port);
    return 0;
  }
  if (ss.ss_family == AF_INET6) {
    *out_port = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
    return 0;
  }
  return -EAFNOSUPPORT;
}

int lcn_win_wait_process(uintptr_t proc, uint32_t timeout_ms, uint32_t *out_exit_code) {
  if (proc == 0) return -EINVAL;
  DWORD w = WaitForSingleObject((HANDLE)proc, (DWORD)timeout_ms);
  if (w == WAIT_TIMEOUT) return -EAGAIN;
  if (w != WAIT_OBJECT_0) return -EIO;
  DWORD code = 0;
  if (out_exit_code) {
    GetExitCodeProcess((HANDLE)proc, &code);
    *out_exit_code = (uint32_t)code;
  }
  return 0;
}

int lcn_win_protocol_info_size(void) { return (int)sizeof(WSAPROTOCOL_INFOW); }

int lcn_win_duplicate_socket_for_handle(int sock_fd, uintptr_t target_proc_handle,
                                        void *proto_info_out, int proto_info_cap) {
  int r = ensure_wsa();
  if (r < 0) return r;
  if (sock_fd < 0 || target_proc_handle == 0 || !proto_info_out ||
      proto_info_cap < (int)sizeof(WSAPROTOCOL_INFOW))
    return -EINVAL;
  HANDLE th = (HANDLE)target_proc_handle;
  /* TRN-0358: target process must be authenticated by held handle and live */
  if (WaitForSingleObject(th, 0) != WAIT_TIMEOUT) return -EACCES;
  DWORD pid = GetProcessId(th);
  if (pid == 0) return -EBADF;
  WSAPROTOCOL_INFOW pi;
  memset(&pi, 0, sizeof pi);
  if (WSADuplicateSocketW((SOCKET)(uintptr_t)sock_fd, pid, &pi) != 0)
    return wsa_neg(WSAGetLastError());
  /* Re-check liveness after duplication */
  if (WaitForSingleObject(th, 0) != WAIT_TIMEOUT) {
    SecureZeroMemory(&pi, sizeof pi);
    return -EACCES;
  }
  memcpy(proto_info_out, &pi, sizeof pi);
  SecureZeroMemory(&pi, sizeof pi);
  return (int)sizeof(WSAPROTOCOL_INFOW);
}

int lcn_win_adopt_duplicated_socket(const void *proto_info, int proto_info_len) {
  int r = ensure_wsa();
  if (r < 0) return r;
  if (!proto_info || proto_info_len != (int)sizeof(WSAPROTOCOL_INFOW)) return -EINVAL;
  WSAPROTOCOL_INFOW pi;
  memcpy(&pi, proto_info, sizeof pi);
  SOCKET s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &pi, 0,
                        WSA_FLAG_OVERLAPPED);
  SecureZeroMemory(&pi, sizeof pi);
  if (s == INVALID_SOCKET) return wsa_neg(WSAGetLastError());
  /* Verify the returned handle is actually a usable AF_UNIX stream socket before
     touching or closing it (Q4.third: a third process gets an unusable handle value). */
  int t = 0, tl = (int)sizeof t;
  if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&t, &tl) != 0 || t != SOCK_STREAM) {
    /* Do NOT closesocket(s): in an unauthorized third process, `s` may collide with
       an unrelated handle in this process's handle table (step 5-4 Q4). */
    return -EACCES;
  }
  int fd = fit_sock(s);
  if (fd < 0) return fd;
  r = setup_socket_flags(s);
  if (r < 0) {
    closesocket(s);
    return r;
  }
  return fd;
}

/* ------------------------------------------- G332 filesystem protection */

int lcn_win_disable_backup_privileges(void) {
  HANDLE tok = NULL;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
    return win32_neg(GetLastError());
  const char *names[2] = {SE_BACKUP_NAME, SE_RESTORE_NAME};
  DWORD e = ERROR_SUCCESS;
  for (int i = 0; i < 2 && e == ERROR_SUCCESS; i++) {
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = 0; /* disable */
    if (!LookupPrivilegeValueA(NULL, names[i], &tp.Privileges[0].Luid) ||
        !AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, NULL, NULL)) {
      e = GetLastError();
      if (e == ERROR_SUCCESS) e = ERROR_ACCESS_DENIED;
    } else if (GetLastError() != ERROR_SUCCESS && GetLastError() != ERROR_NOT_ALL_ASSIGNED) {
      /* ERROR_NOT_ALL_ASSIGNED: the token does not hold it, as an ordinary user's does not */
      e = GetLastError();
    }
  }
  CloseHandle(tok);
  return e == ERROR_SUCCESS ? 0 : win32_neg(e);
}

static HANDLE open_nofollow_w(const WCHAR *wpath, DWORD access) {
  return CreateFileW(wpath, access,
                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                     OPEN_EXISTING,
                     FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
}

/* [G746] How the Runtime starts a child, so that Ctrl+C on its console is its own. */
uint32_t lcn_win_child_console_flags(void) {
  const DWORD out[2] = {STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
  for (int i = 0; i < 2; i++) {
    DWORD mode = 0;
    /* a console handle works on its own console only: the child has to be on it */
    if (GetConsoleMode(GetStdHandle(out[i]), &mode)) return CREATE_NEW_PROCESS_GROUP;
  }
  return CREATE_NO_WINDOW;
}

static BOOL WINAPI ignore_console_signal(DWORD event) {
  return event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT;
}

/* [G746] In the child: the Runtime ends it, and a process group ignores Ctrl+C alone. */
int lcn_win_ignore_console_signals(void) {
  return SetConsoleCtrlHandler(ignore_console_signal, TRUE) ? 0 : win32_neg(GetLastError());
}

int lcn_win_check_volume(const char *path, char *errbuf, int errcap) {
  WCHAR wpath[1024];
  int r = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (r < 0) {
    set_err(errbuf, errcap, "invalid UTF-8 path");
    return r;
  }
  HANDLE h = open_nofollow_w(wpath, FILE_READ_ATTRIBUTES);
  if (h == INVALID_HANDLE_VALUE) {
    DWORD e = GetLastError();
    set_err(errbuf, errcap, "cannot open base path for volume check (err=%lu)",
            (unsigned long)e);
    return win32_neg(e);
  }
  WCHAR fs[MAX_PATH + 1];
  DWORD serial = 0, maxlen = 0, flags = 0;
  if (!GetVolumeInformationByHandleW(h, NULL, 0, &serial, &maxlen, &flags, fs,
                                     MAX_PATH + 1)) {
    DWORD e = GetLastError();
    CloseHandle(h);
    set_err(errbuf, errcap, "GetVolumeInformationByHandleW failed (err=%lu)",
            (unsigned long)e);
    return win32_neg(e);
  }
  if ((flags & FILE_PERSISTENT_ACLS) == 0 || (flags & FILE_SUPPORTS_REPARSE_POINTS) == 0) {
    CloseHandle(h);
    set_err(errbuf, errcap,
            "volume lacks persistent ACLs or reparse points (flags=0x%08lx)",
            (unsigned long)flags);
    return -EACCES;
  }
  FILE_REMOTE_PROTOCOL_INFO rp;
  memset(&rp, 0, sizeof rp);
  if (GetFileInformationByHandleEx(h, FileRemoteProtocolInfo, &rp, sizeof rp)) {
    CloseHandle(h);
    set_err(errbuf, errcap, "volume is on a network redirector (protocol=0x%08lx)",
            (unsigned long)rp.Protocol);
    return -EACCES;
  }
  CloseHandle(h);

  WCHAR root[MAX_PATH + 1];
  if (!GetVolumePathNameW(wpath, root, MAX_PATH + 1)) {
    DWORD e = GetLastError();
    set_err(errbuf, errcap, "GetVolumePathNameW failed (err=%lu)", (unsigned long)e);
    return win32_neg(e);
  }
  UINT dtype = GetDriveTypeW(root);
  if (dtype == DRIVE_REMOTE || dtype == DRIVE_UNKNOWN || dtype == DRIVE_NO_ROOT_DIR) {
    set_err(errbuf, errcap, "unsupported drive type (%u)", dtype);
    return -EACCES;
  }
  return 0;
}

int lcn_win_protect_path(const char *path, int is_dir, char *errbuf, int errcap) {
  WCHAR wpath[1024];
  int r = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (r < 0) {
    set_err(errbuf, errcap, "invalid UTF-8 path");
    return r;
  }
  PSID self_sid = NULL;
  char sid_str[256] = "";
  r = get_self_sid(&self_sid, sid_str, (int)sizeof sid_str);
  if (r < 0) {
    set_err(errbuf, errcap, "cannot read current user SID");
    return r;
  }
  char sddl[512];
  if (is_dir)
    snprintf(sddl, sizeof sddl, "D:P(A;OICI;FA;;;%s)", sid_str);
  else
    snprintf(sddl, sizeof sddl, "D:P(A;;FA;;;%s)", sid_str);

  PSECURITY_DESCRIPTOR psd = NULL;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &psd,
                                                            NULL)) {
    DWORD e = GetLastError();
    LocalFree(self_sid);
    set_err(errbuf, errcap, "ConvertStringSecurityDescriptor failed (err=%lu)",
            (unsigned long)e);
    return win32_neg(e);
  }
  BOOL present = FALSE, def = FALSE;
  PACL dacl = NULL;
  if (!GetSecurityDescriptorDacl(psd, &present, &dacl, &def) || !present || !dacl) {
    LocalFree(psd);
    LocalFree(self_sid);
    set_err(errbuf, errcap, "built SDDL has no DACL");
    return -EINVAL;
  }
  HANDLE h = open_nofollow_w(wpath, READ_CONTROL | WRITE_DAC | WRITE_OWNER);
  if (h == INVALID_HANDLE_VALUE) {
    DWORD e = GetLastError();
    LocalFree(psd);
    LocalFree(self_sid);
    set_err(errbuf, errcap, "cannot open path to set protected DACL (err=%lu)",
            (unsigned long)e);
    return win32_neg(e);
  }
  DWORD sr = SetSecurityInfo(
      h, SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
          PROTECTED_DACL_SECURITY_INFORMATION,
      self_sid, NULL, dacl, NULL);
  CloseHandle(h);
  LocalFree(psd);
  LocalFree(self_sid);
  if (sr != ERROR_SUCCESS) {
    set_err(errbuf, errcap, "SetSecurityInfo failed (err=%lu)", (unsigned long)sr);
    return win32_neg(sr);
  }
  return 0;
}

int lcn_win_mkdir_protected(const char *path, char *errbuf, int errcap) {
  WCHAR wpath[1024];
  int r = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (r < 0) {
    set_err(errbuf, errcap, "invalid UTF-8 path");
    return r;
  }
  /* Build a protected SECURITY_ATTRIBUTES for atomic creation */
  char sid_str[256] = "";
  r = get_self_sid(NULL, sid_str, (int)sizeof sid_str);
  if (r < 0) {
    set_err(errbuf, errcap, "cannot read current user SID");
    return r;
  }
  char sddl[512];
  snprintf(sddl, sizeof sddl, "D:P(A;OICI;FA;;;%s)", sid_str);
  PSECURITY_DESCRIPTOR psd = NULL;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &psd,
                                                            NULL)) {
    DWORD e = GetLastError();
    set_err(errbuf, errcap, "ConvertStringSecurityDescriptor failed (err=%lu)",
            (unsigned long)e);
    return win32_neg(e);
  }
  SECURITY_ATTRIBUTES sa;
  sa.nLength = sizeof sa;
  sa.lpSecurityDescriptor = psd;
  sa.bInheritHandle = FALSE;
  BOOL ok = CreateDirectoryW(wpath, &sa);
  DWORD ce = ok ? 0 : GetLastError();
  LocalFree(psd);
  if (!ok) {
    set_err(errbuf, errcap, "CreateDirectoryW failed (err=%lu)", (unsigned long)ce);
    return win32_neg(ce);
  }
  /* Explicitly set owner = user + protected DACL (works under elevated & standard tokens) */
  r = lcn_win_protect_path(path, 1, errbuf, errcap);
  if (r < 0) {
    RemoveDirectoryW(wpath);
    return r;
  }
  return 0;
}

/* What entry i of a file's DACL grants: 1 with the principal and its rights, 0 for a deny
   entry, which grants nothing, and -1 for an entry this code does not read (an object or
   compound entry, an unknown type): its callers take that as access for others. */
static int ace_grant(PACL dacl, DWORD i, BYTE *flags, PSID *sid, ACCESS_MASK *mask) {
  LPVOID p = NULL;
  if (!GetAce(dacl, i, &p)) return -1;
  ACE_HEADER *hdr = (ACE_HEADER *)p;
  *flags = hdr->AceFlags;
  switch (hdr->AceType) {
  case ACCESS_ALLOWED_ACE_TYPE:
  case ACCESS_ALLOWED_CALLBACK_ACE_TYPE: { /* the same start; a condition follows the SID */
    ACCESS_ALLOWED_ACE *aa = (ACCESS_ALLOWED_ACE *)p;
    *sid = (PSID)&aa->SidStart;
    *mask = aa->Mask;
    return 1;
  }
  case ACCESS_DENIED_ACE_TYPE:
  case ACCESS_DENIED_OBJECT_ACE_TYPE:
  case ACCESS_DENIED_CALLBACK_ACE_TYPE:
  case ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE:
    return 0;
  default:
    return -1;
  }
}

static int check_dacl_protected_self_only(PSECURITY_DESCRIPTOR psd, PACL dacl,
                                          PSID self_sid) {
  if (!psd || !dacl || !self_sid) return 0;
  SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
  DWORD rev = 0;
  if (!GetSecurityDescriptorControl(psd, &ctrl, &rev)) return 0;
  if ((ctrl & SE_DACL_PROTECTED) == 0) return 0;
  ACL_SIZE_INFORMATION asi;
  if (!GetAclInformation(dacl, &asi, sizeof asi, AclSizeInformation)) return 0;
  int saw_self = 0;
  for (DWORD i = 0; i < asi.AceCount; i++) {
    BYTE flags = 0;
    PSID sid = NULL;
    ACCESS_MASK mask = 0;
    int g = ace_grant(dacl, i, &flags, &sid, &mask);
    if (g < 0 || (flags & INHERITED_ACE) != 0) return 0;
    if (g == 1) {
      if (!EqualSid(sid, self_sid)) return 0;
      saw_self = 1;
    }
  }
  return saw_self;
}

int lcn_win_file_info(const char *path, lcn_win_file_info_t *out) {
  if (!path || !out) return -EINVAL;
  memset(out, 0, sizeof *out);
  WCHAR wpath[1024];
  int r = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (r < 0) return r;
  HANDLE h = open_nofollow_w(wpath, FILE_READ_ATTRIBUTES | READ_CONTROL);
  if (h == INVALID_HANDLE_VALUE) return win32_neg(GetLastError());

  FILE_ATTRIBUTE_TAG_INFO ati;
  memset(&ati, 0, sizeof ati);
  if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ati, sizeof ati)) {
    DWORD e = GetLastError();
    CloseHandle(h);
    return win32_neg(e);
  }
  FILE_ID_INFO fii;
  memset(&fii, 0, sizeof fii);
  if (!GetFileInformationByHandleEx(h, FileIdInfo, &fii, sizeof fii)) {
    DWORD e = GetLastError();
    CloseHandle(h);
    return win32_neg(e);
  }
  out->vol_serial = (uint64_t)fii.VolumeSerialNumber;
  memcpy(out->file_id, fii.FileId.Identifier, 16);
  out->attrs = (uint32_t)ati.FileAttributes;
  out->reparse_tag = (uint32_t)ati.ReparseTag;
  out->is_reparse = (ati.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ? 1 : 0;
  out->is_dir = ((ati.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 && !out->is_reparse)
                    ? 1
                    : 0;
  out->is_af_unix = (out->is_reparse && ati.ReparseTag == IO_REPARSE_TAG_AF_UNIX) ? 1 : 0;

  PSID self_sid = NULL;
  if (get_self_sid(&self_sid, NULL, 0) == 0) {
    PSID owner = NULL;
    PACL dacl = NULL;
    PSECURITY_DESCRIPTOR psd = NULL;
    if (GetSecurityInfo(h, SE_FILE_OBJECT,
                        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
                        NULL, &dacl, NULL, &psd) == ERROR_SUCCESS) {
      if (owner && EqualSid(owner, self_sid)) out->is_owner_self = 1;
      out->dacl_protected_self_only = check_dacl_protected_self_only(psd, dacl, self_sid);
      LocalFree(psd);
    }
    LocalFree(self_sid);
  }
  CloseHandle(h);
  return 0;
}

int lcn_win_final_path(const char *path, char *buf, int cap) {
  if (!path || !buf || cap <= 0) return -EINVAL;
  WCHAR wpath[1024];
  int r = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (r < 0) return r;
  HANDLE h = open_nofollow_w(wpath, FILE_READ_ATTRIBUTES);
  if (h == INVALID_HANDLE_VALUE) return win32_neg(GetLastError());
  WCHAR wfin[2048];
  DWORD n = GetFinalPathNameByHandleW(h, wfin, (DWORD)(sizeof wfin / sizeof wfin[0]),
                                      FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  DWORD e = n == 0 ? GetLastError() : 0;
  CloseHandle(h);
  if (n == 0 || n >= (DWORD)(sizeof wfin / sizeof wfin[0]))
    return e ? win32_neg(e) : -ENAMETOOLONG;
  const WCHAR *p = wfin;
  if (wcsncmp(p, L"\\\\?\\", 4) == 0) p += 4;
  return wide_to_utf8(p, buf, cap);
}

int lcn_win_paths_equal(const char *a, const char *b) {
  if (!a || !b) return 0;
  WCHAR wa[2048], wb[2048];
  if (utf8_to_wide(a, wa, (int)(sizeof wa / sizeof wa[0])) < 0) return 0;
  if (utf8_to_wide(b, wb, (int)(sizeof wb / sizeof wb[0])) < 0) return 0;
  return CompareStringOrdinal(wa, -1, wb, -1, TRUE) == CSTR_EQUAL ? 1 : 0;
}

static int sid_is_trusted_ancestor_principal(PSID sid, PSID self_sid, PSID sys_sid,
                                             PSID adm_sid, PSID ti_sid) {
  if (self_sid && EqualSid(sid, self_sid)) return 1;
  if (sys_sid && EqualSid(sid, sys_sid)) return 1;
  if (adm_sid && EqualSid(sid, adm_sid)) return 1;
  if (ti_sid && EqualSid(sid, ti_sid)) return 1;
  return 0;
}

/* [G742] [G752] A private directory or file of this user's, the counterpart of POSIX's "mode
   0700 (0600), owned by the user": a real directory or file, no link, owned by this user or by
   a principal that has every right anyway (an elevated process of the user makes them owned by
   Administrators), whose DACL gives nobody else any right. A directory's inherit-only entry
   counts: it would give others the files made in it, which they can open by their full path
   without any right on the directory. */
static int check_private_open(HANDLE h, int want_dir, char *errbuf, int errcap) {
  FILE_ATTRIBUTE_TAG_INFO ati;
  memset(&ati, 0, sizeof ati);
  PSID owner = NULL;
  PACL dacl = NULL;
  PSECURITY_DESCRIPTOR psd = NULL;
  DWORD e = 0;
  if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ati, sizeof ati))
    e = GetLastError();
  else
    e = GetSecurityInfo(h, SE_FILE_OBJECT,
                        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
                        NULL, &dacl, NULL, &psd);
  if (e != ERROR_SUCCESS) {
    set_err(errbuf, errcap, "cannot be inspected (err=%lu)", (unsigned long)e);
    return win32_neg(e);
  }
  if ((ati.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    LocalFree(psd);
    set_err(errbuf, errcap, "is a reparse point");
    return -EACCES;
  }
  if (((ati.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != want_dir) {
    LocalFree(psd);
    set_err(errbuf, errcap, want_dir ? "is not a directory" : "is not a regular file");
    return -EINVAL;
  }

  /* self, then SYSTEM, Administrators and TrustedInstaller; in the DACL also the two names
     for whoever owns the object: OWNER RIGHTS and, for what is made in it, CREATOR OWNER */
  const char *const names[5] = {"S-1-5-18", "S-1-5-32-544", k_trusted_installer_sid,
                                "S-1-3-4", "S-1-3-0"};
  PSID known[6] = {NULL, NULL, NULL, NULL, NULL, NULL};
  int rc = get_self_sid(&known[0], NULL, 0);
  for (int i = 0; i < 5 && rc == 0; i++)
    if (!ConvertStringSidToSidA(names[i], &known[i + 1])) rc = win32_neg(GetLastError());
  if (rc < 0) {
    set_err(errbuf, errcap, "cannot be inspected: no SID to compare with");
  } else {
    int trusted = 0;
    for (int i = 0; i < 4 && owner; i++)
      if (EqualSid(owner, known[i])) trusted = 1;
    ACL_SIZE_INFORMATION asi;
    if (!trusted) {
      set_err(errbuf, errcap, "is owned by another user");
      rc = -EACCES;
    } else if (!dacl) {
      set_err(errbuf, errcap, "is accessible to group or other: it has no DACL");
      rc = -EACCES;
    } else if (!GetAclInformation(dacl, &asi, sizeof asi, AclSizeInformation)) {
      set_err(errbuf, errcap, "cannot be inspected: its DACL cannot be read");
      rc = -EIO;
    } else {
      for (DWORD i = 0; i < asi.AceCount && rc == 0; i++) {
        BYTE flags = 0;
        PSID sid = NULL;
        ACCESS_MASK mask = 0;
        int g = ace_grant(dacl, i, &flags, &sid, &mask);
        if (g == 0 || (g == 1 && mask == 0)) continue;
        int ours = 0;
        for (int k = 0; k < 6 && g == 1; k++)
          if (EqualSid(sid, known[k])) ours = 1;
        if (ours) continue;
        LPSTR text = NULL;
        if (g == 1) ConvertSidToStringSidA(sid, &text);
        set_err(errbuf, errcap,
                "is accessible to group or other: its DACL gives %s rights 0x%08lx%s",
                text ? text : "an unknown principal", (unsigned long)mask,
                (flags & INHERITED_ACE) != 0 ? " (inherited)" : "");
        if (text) LocalFree(text);
        rc = -EACCES;
      }
    }
  }
  LocalFree(psd);
  for (int i = 0; i < 6; i++)
    if (known[i]) LocalFree(known[i]);
  return rc;
}

static int check_private(const char *path, int want_dir, char *errbuf, int errcap) {
  WCHAR wpath[1024];
  int r = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (r < 0) {
    set_err(errbuf, errcap, "is not a valid UTF-8 path");
    return r;
  }
  HANDLE h = open_nofollow_w(wpath, FILE_READ_ATTRIBUTES | READ_CONTROL);
  if (h == INVALID_HANDLE_VALUE) {
    DWORD e = GetLastError();
    set_err(errbuf, errcap, "cannot be inspected (err=%lu)", (unsigned long)e);
    return win32_neg(e);
  }
  r = check_private_open(h, want_dir, errbuf, errcap);
  CloseHandle(h);
  return r;
}

/* `durable.ensurePrivateDir` */
int lcn_win_check_private_dir(const char *path, char *errbuf, int errcap) {
  return check_private(path, 1, errbuf, errcap);
}

/* `durable.checkPrivateFile` */
int lcn_win_check_private_file(const char *path, char *errbuf, int errcap) {
  return check_private(path, 0, errbuf, errcap);
}

/* The same for the file that a handle has open, whatever its path leads to by now: with a
   folder above that others can turn, a question by the path may be about another file than
   the one that is read. The handle needs FILE_READ_ATTRIBUTES and READ_CONTROL, which
   GENERIC_READ has, and FILE_FLAG_OPEN_REPARSE_POINT for a link to be seen. */
int lcn_win_check_private_handle(uintptr_t handle, char *errbuf, int errcap) {
  return check_private_open((HANDLE)handle, 0, errbuf, errcap);
}

/* [G752] `durable.createPrivateFile`, the counterpart of POSIX's O_CREAT | O_EXCL with 0600.
   The call that makes the file sets its owner and its protected DACL, so nobody else can ever
   open it, and refuses a name that is there, a link's included. Flushed; removed if it cannot
   be written whole. */
int lcn_win_create_private_file(const char *path, const void *data, int len, char *errbuf,
                                int errcap) {
  WCHAR wpath[1024];
  int r = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (r < 0) {
    set_err(errbuf, errcap, "invalid UTF-8 path");
    return r;
  }
  char sid_str[256] = "";
  r = get_self_sid(NULL, sid_str, (int)sizeof sid_str);
  if (r < 0) {
    set_err(errbuf, errcap, "cannot read current user SID");
    return r;
  }
  char sddl[640];
  snprintf(sddl, sizeof sddl, "O:%sD:P(A;;FA;;;%s)", sid_str, sid_str);
  PSECURITY_DESCRIPTOR psd = NULL;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &psd,
                                                            NULL)) {
    DWORD e = GetLastError();
    set_err(errbuf, errcap, "ConvertStringSecurityDescriptor failed (err=%lu)",
            (unsigned long)e);
    return win32_neg(e);
  }
  SECURITY_ATTRIBUTES sa;
  sa.nLength = sizeof sa;
  sa.lpSecurityDescriptor = psd;
  sa.bInheritHandle = FALSE;
  HANDLE h = CreateFileW(wpath, GENERIC_WRITE, 0, &sa, CREATE_NEW,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  DWORD e = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
  LocalFree(psd);
  if (h == INVALID_HANDLE_VALUE) {
    set_err(errbuf, errcap, "CreateFileW failed (err=%lu)", (unsigned long)e);
    return win32_neg(e);
  }
  DWORD n = 0;
  if (!WriteFile(h, data, (DWORD)len, &n, NULL) || !FlushFileBuffers(h))
    e = GetLastError();
  else if (n != (DWORD)len)
    e = ERROR_WRITE_FAULT;
  CloseHandle(h);
  if (e != 0) {
    DeleteFileW(wpath);
    set_err(errbuf, errcap, "cannot be written (err=%lu)", (unsigned long)e);
    return win32_neg(e);
  }
  return 0;
}

/* [G1466] Whether `h` is the root of a volume, by what Windows says of the open folder; -1
   where it says nothing. The letter of a path is no answer: one of `subst` names a plain
   folder. */
static int is_volume_root(HANDLE h) {
  WCHAR name[8];
  DWORD n = GetFinalPathNameByHandleW(h, name, (DWORD)(sizeof name / sizeof name[0]),
                                      FILE_NAME_NORMALIZED | VOLUME_NAME_NONE);
  if (n == 0) return -1;
  return n == 1 && name[0] == L'\\';
}

/* [G1466] What the letter of a path stands for, whose top `is_volume_root` did not call one:
   1 and the folder in `out` for one of `subst`, by the letter's own definition, so that a
   link in it is seen; 0 for a share of the network, above which nothing can be asked, and
   for a device that gave no answer; or -EACCES. */
static int letter_folder(WCHAR letter, int top_is_root, WCHAR *out, int cap) {
  WCHAR name[4] = {letter, L':', L'\0', L'\0'};
  WCHAR def[2048];
  if (QueryDosDeviceW(name, def, (DWORD)(sizeof def / sizeof def[0])) == 0) return -EACCES;
  if (wcsncmp(def, L"\\??\\", 4) != 0) {
    name[2] = L'\\';
    return top_is_root < 0 || GetDriveTypeW(name) == DRIVE_REMOTE ? 0 : -EACCES;
  }
  if (wcsncmp(def + 4, L"UNC\\", 4) == 0) return 0;
  size_t len = wcslen(def + 4);
  while (len > 3 && def[4 + len - 1] == L'\\') def[4 + --len] = L'\0';
  if (len < 3 || len >= (size_t)cap || def[5] != L':' || def[6] != L'\\') return -EACCES;
  /* A definition made in the raw form can hold a name that the rules for paths change, as
     one that ends in a period. Those rules would then walk another folder than the letter's. */
  WCHAR same[2048];
  DWORD n = GetFullPathNameW(def + 4, (DWORD)(sizeof same / sizeof same[0]), same, NULL);
  if (n == 0 || n >= (DWORD)(sizeof same / sizeof same[0]) || wcscmp(same, def + 4) != 0)
    return -EACCES;
  wcscpy(out, def + 4);
  return 1;
}

/* The folders of `full`, from the top of its letter down to itself. `top_is_root`: what
   `is_volume_root` says of that top. */
static int check_folders(const WCHAR *full, int check_leaf_write, int *top_is_root,
                         char *errbuf, int errcap) {
  *top_is_root = 0;
  /* Collect ancestors from leaf up to root */
  WCHAR parts[48][2048];
  int count = 0;
  WCHAR cur[2048];
  wcsncpy(cur, full, (sizeof cur / sizeof cur[0]) - 1);
  cur[(sizeof cur / sizeof cur[0]) - 1] = L'\0';
  for (;;) {
    if (count >= 48) {
      set_err(errbuf, errcap, "path depth exceeds limit");
      return -ENAMETOOLONG;
    }
    wcscpy(parts[count++], cur);
    WCHAR *sep = wcsrchr(cur, L'\\');
    if (!sep) break;
    if (sep == cur + 2) {
      if (wcslen(cur) > 3) {
        sep[1] = L'\0';
        if (count < 48) wcscpy(parts[count++], cur);
      }
      break;
    }
    *sep = L'\0';
  }

  PSID self_sid = NULL, sys_sid = NULL, adm_sid = NULL, ti_sid = NULL;
  int r = get_self_sid(&self_sid, NULL, 0);
  if (r < 0) {
    set_err(errbuf, errcap, "cannot read current user SID");
    return r;
  }
  ConvertStringSidToSidA("S-1-5-18", &sys_sid);
  ConvertStringSidToSidA("S-1-5-32-544", &adm_sid);
  ConvertStringSidToSidA(k_trusted_installer_sid, &ti_sid);

  int rc = 0;
  /* Walk root down to leaf */
  for (int idx = count - 1; idx >= 0; idx--) {
    int is_leaf = (idx == 0);
    HANDLE h = open_nofollow_w(parts[idx], FILE_READ_ATTRIBUTES | READ_CONTROL);
    if (h == INVALID_HANDLE_VALUE) {
      DWORD e = GetLastError();
      char u8[512] = "";
      wide_to_utf8(parts[idx], u8, (int)sizeof u8);
      set_err(errbuf, errcap, "%s: cannot open ancestor (err=%lu)", u8, (unsigned long)e);
      rc = win32_neg(e);
      break;
    }
    FILE_ATTRIBUTE_TAG_INFO ati;
    memset(&ati, 0, sizeof ati);
    if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ati, sizeof ati)) {
      DWORD e = GetLastError();
      CloseHandle(h);
      set_err(errbuf, errcap, "cannot read ancestor attributes (err=%lu)", (unsigned long)e);
      rc = win32_neg(e);
      break;
    }
    if ((ati.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      CloseHandle(h);
      char u8[512] = "";
      wide_to_utf8(parts[idx], u8, (int)sizeof u8);
      set_err(errbuf, errcap, "%s is a reparse point (junction or symbolic link)", u8);
      rc = -EACCES;
      break;
    }
    if ((ati.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
      CloseHandle(h);
      char u8[512] = "";
      wide_to_utf8(parts[idx], u8, (int)sizeof u8);
      set_err(errbuf, errcap, "%s is not a directory", u8);
      rc = -EINVAL;
      break;
    }
    int is_root = is_volume_root(h);
    if (idx == count - 1) *top_is_root = is_root;
    PSID owner = NULL;
    PACL dacl = NULL;
    PSECURITY_DESCRIPTOR psd = NULL;
    DWORD sr = GetSecurityInfo(h, SE_FILE_OBJECT,
                               OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
                               NULL, &dacl, NULL, &psd);
    CloseHandle(h);
    if (sr != ERROR_SUCCESS) {
      set_err(errbuf, errcap, "cannot read ancestor owner and DACL (err=%lu)",
              (unsigned long)sr);
      rc = win32_neg(sr);
      break;
    }
    /* [G744] An owner may always change the DACL, whatever it says. */
    if (!owner ||
        !sid_is_trusted_ancestor_principal(owner, self_sid, sys_sid, adm_sid, ti_sid)) {
      LocalFree(psd);
      char u8[512] = "";
      wide_to_utf8(parts[idx], u8, (int)sizeof u8);
      set_err(errbuf, errcap, "%s is owned by another user", u8);
      rc = -EACCES;
      break;
    }
    if (!dacl) {
      LocalFree(psd);
      char u8[512] = "";
      wide_to_utf8(parts[idx], u8, (int)sizeof u8);
      set_err(errbuf, errcap, "%s has a null DACL (writable by others)", u8);
      rc = -EACCES;
      break;
    }
    ACL_SIZE_INFORMATION asi;
    if (!GetAclInformation(dacl, &asi, sizeof asi, AclSizeInformation)) {
      LocalFree(psd);
      set_err(errbuf, errcap, "cannot inspect ancestor DACL");
      rc = -EIO;
      break;
    }
    /* G332 Q10: no non-owner/non-system principal may hold delete/modify-security rights
       on any ancestor; on the base directory itself, also disallow adding files/subdirs. */
    ACCESS_MASK risky = DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER |
                        GENERIC_ALL | GENERIC_WRITE;
    /* [G1466] Windows neither renames nor deletes the root of a volume, and formats a new
       one with this right for every signed-in user. */
    if (is_root == 1) risky &= ~(ACCESS_MASK)DELETE;
    if (is_leaf && check_leaf_write) {
      risky |= FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_WRITE_DATA;
    }
    for (DWORD i = 0; i < asi.AceCount; i++) {
      BYTE flags = 0;
      PSID sid = NULL;
      ACCESS_MASK mask = 0;
      int g = ace_grant(dacl, i, &flags, &sid, &mask);
      if (g == 0 || (g == 1 && (flags & INHERIT_ONLY_ACE) != 0)) continue;
      /* OWNER RIGHTS (S-1-3-4) is the owner, read above */
      if (g == 1 && IsWellKnownSid(sid, (WELL_KNOWN_SID_TYPE)71)) continue;
      if (g < 0 || (!sid_is_trusted_ancestor_principal(sid, self_sid, sys_sid, adm_sid,
                                                       ti_sid) &&
                    (mask & risky) != 0)) {
        char u8[512] = "";
        wide_to_utf8(parts[idx], u8, (int)sizeof u8);
        set_err(errbuf, errcap, "%s is writable by others (permissive ACE mask=0x%08lx)", u8,
                (unsigned long)mask);
        rc = -EACCES;
        break;
      }
    }
    LocalFree(psd);
    if (rc < 0) break;
  }

  if (self_sid) LocalFree(self_sid);
  if (sys_sid) LocalFree(sys_sid);
  if (adm_sid) LocalFree(adm_sid);
  if (ti_sid) LocalFree(ti_sid);
  return rc;
}

int lcn_win_check_ancestors(const char *path, int check_leaf_write, char *errbuf,
                            int errcap) {
  WCHAR wpath[1024];
  int r = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (r < 0) {
    set_err(errbuf, errcap, "invalid UTF-8 path");
    return r;
  }
  WCHAR full[2048];
  DWORD fn = GetFullPathNameW(wpath, (DWORD)(sizeof full / sizeof full[0]), full, NULL);
  if (fn == 0 || fn >= (DWORD)(sizeof full / sizeof full[0])) {
    set_err(errbuf, errcap, "GetFullPathNameW failed");
    return -EINVAL;
  }
  /* Trim trailing backslashes except root like C:\ */
  size_t flen = wcslen(full);
  while (flen > 3 && (full[flen - 1] == L'\\' || full[flen - 1] == L'/')) {
    full[--flen] = L'\0';
  }
  /* Reject UNC paths (network shares) */
  if (flen >= 2 && full[0] == L'\\' && full[1] == L'\\') {
    set_err(errbuf, errcap, "UNC/network paths are not supported");
    return -EACCES;
  }
  if (flen < 3 || full[1] != L':' || full[2] != L'\\') {
    set_err(errbuf, errcap, "path must be a local drive path");
    return -EINVAL;
  }

  /* [G1466] A letter of `subst` names a folder: on over that folder, and those above it. */
  char why[512] = "";
  int letters = 0;
  for (;;) {
    int top_is_root = 0;
    r = check_folders(full, letters == 0 && check_leaf_write, &top_is_root, why,
                      (int)sizeof why);
    if (r < 0 || top_is_root == 1) break;
    const WCHAR letter = full[0];
    if (letters == 8) {
      r = -EACCES;
      set_err(why, (int)sizeof why, "its letter leads through too many others");
      break;
    }
    r = letter_folder(letter, top_is_root, full, (int)(sizeof full / sizeof full[0]));
    if (r < 0) {
      set_err(why, (int)sizeof why, "it is not known what %c:\\ stands for", (char)letter);
    }
    if (r <= 0) break;
    letters++;
  }
  if (r < 0 && letters > 0) {
    char u8[512] = "";
    wide_to_utf8(full, u8, (int)sizeof u8);
    set_err(errbuf, errcap, "%s; the path's letter stands for %s", why, u8);
  } else if (r < 0) {
    set_err(errbuf, errcap, "%s", why);
  }
  return r < 0 ? r : 0;
}

int lcn_win_delete_file(const char *path) {
  WCHAR wpath[1024];
  int r = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (r < 0) return r;
  return DeleteFileW(wpath) ? 0 : win32_neg(GetLastError());
}

int lcn_win_remove_dir(const char *path) {
  WCHAR wpath[1024];
  int r = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (r < 0) return r;
  return RemoveDirectoryW(wpath) ? 0 : win32_neg(GetLastError());
}

int lcn_win_check_program_file(const char *path, char *errbuf, int errcap) {
  if (!path || path[0] == '\0') {
    set_err(errbuf, errcap, "must be an absolute path");
    return -EINVAL;
  }
  WCHAR wpath[1024];
  int r = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (r < 0) {
    set_err(errbuf, errcap, "invalid UTF-8 path");
    return r;
  }
  if (wcslen(wpath) >= 2 && wpath[0] == L'\\' && wpath[1] == L'\\') {
    set_err(errbuf, errcap, "UNC/network paths are not supported");
    return -EACCES;
  }
  HANDLE h = open_nofollow_w(wpath, FILE_READ_ATTRIBUTES | READ_CONTROL);
  if (h == INVALID_HANDLE_VALUE) {
    DWORD e = GetLastError();
    if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND)
      set_err(errbuf, errcap, "does not exist");
    else
      set_err(errbuf, errcap, "cannot be opened (err=%lu)", (unsigned long)e);
    return win32_neg(e);
  }
  FILE_ATTRIBUTE_TAG_INFO ati;
  memset(&ati, 0, sizeof ati);
  if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ati, sizeof ati)) {
    DWORD e = GetLastError();
    CloseHandle(h);
    set_err(errbuf, errcap, "cannot read attributes (err=%lu)", (unsigned long)e);
    return win32_neg(e);
  }
  if ((ati.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    CloseHandle(h);
    set_err(errbuf, errcap, "is a symbolic link");
    return -EACCES;
  }
  if ((ati.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
    CloseHandle(h);
    set_err(errbuf, errcap, "is not a regular file");
    return -EINVAL;
  }
  PSID owner = NULL;
  PACL dacl = NULL;
  PSECURITY_DESCRIPTOR psd = NULL;
  DWORD sr = GetSecurityInfo(h, SE_FILE_OBJECT,
                             OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                             &owner, NULL, &dacl, NULL, &psd);
  CloseHandle(h);
  if (sr != ERROR_SUCCESS) {
    set_err(errbuf, errcap, "cannot read security descriptor (err=%lu)", (unsigned long)sr);
    return win32_neg(sr);
  }

  PSID self_sid = NULL, sys_sid = NULL, adm_sid = NULL, ti_sid = NULL;
  r = get_self_sid(&self_sid, NULL, 0);
  if (r < 0) {
    LocalFree(psd);
    set_err(errbuf, errcap, "cannot read current user SID");
    return r;
  }
  ConvertStringSidToSidA("S-1-5-18", &sys_sid);
  ConvertStringSidToSidA("S-1-5-32-544", &adm_sid);
  ConvertStringSidToSidA(k_trusted_installer_sid, &ti_sid);

  int rc = 0;
  if (!owner || !sid_is_trusted_ancestor_principal(owner, self_sid, sys_sid, adm_sid, ti_sid)) {
    set_err(errbuf, errcap, "is owned by another user");
    rc = -EACCES;
  } else if (!dacl) {
    set_err(errbuf, errcap, "is writable by its group or others");
    rc = -EACCES;
  } else {
    ACL_SIZE_INFORMATION asi;
    if (!GetAclInformation(dacl, &asi, sizeof asi, AclSizeInformation)) {
      set_err(errbuf, errcap, "cannot inspect DACL");
      rc = -EIO;
    } else {
      ACCESS_MASK risky = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                          FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER |
                          GENERIC_WRITE | GENERIC_ALL;
      for (DWORD i = 0; i < asi.AceCount; i++) {
        BYTE flags = 0;
        PSID sid = NULL;
        ACCESS_MASK mask = 0;
        int g = ace_grant(dacl, i, &flags, &sid, &mask);
        if (g == 0 || (g == 1 && (flags & INHERIT_ONLY_ACE) != 0)) continue;
        if (g < 0 || (!sid_is_trusted_ancestor_principal(sid, self_sid, sys_sid, adm_sid,
                                                         ti_sid) &&
                      (mask & risky) != 0)) {
          set_err(errbuf, errcap, "is writable by its group or others");
          rc = -EACCES;
          break;
        }
      }
    }
  }

  LocalFree(psd);
  if (self_sid) LocalFree(self_sid);
  if (sys_sid) LocalFree(sys_sid);
  if (adm_sid) LocalFree(adm_sid);
  if (ti_sid) LocalFree(ti_sid);
  return rc;
}

/* ------------------------------------------- G333 OS & driver build info */

typedef struct {
  ULONG dwOSVersionInfoSize;
  ULONG dwMajorVersion;
  ULONG dwMinorVersion;
  ULONG dwBuildNumber;
  ULONG dwPlatformId;
  WCHAR szCSDVersion[128];
} lcn_osversioninfow;

typedef LONG(WINAPI *rtl_get_version_fn)(lcn_osversioninfow *);

int lcn_win_build_info(uint32_t *os_major, uint32_t *os_minor, uint32_t *os_build,
                       uint32_t *afunix_major, uint32_t *afunix_minor,
                       uint32_t *afunix_build, uint32_t *afunix_rev) {
  if (os_major) *os_major = 0;
  if (os_minor) *os_minor = 0;
  if (os_build) *os_build = 0;
  if (afunix_major) *afunix_major = 0;
  if (afunix_minor) *afunix_minor = 0;
  if (afunix_build) *afunix_build = 0;
  if (afunix_rev) *afunix_rev = 0;

  HMODULE nt = GetModuleHandleA("ntdll.dll");
  if (!nt) return -EIO;
  rtl_get_version_fn rtl = (rtl_get_version_fn)(void *)GetProcAddress(nt, "RtlGetVersion");
  if (!rtl) return -ENOSYS;
  lcn_osversioninfow vi;
  memset(&vi, 0, sizeof vi);
  vi.dwOSVersionInfoSize = sizeof vi;
  if (rtl(&vi) != 0) return -EIO;
  if (os_major) *os_major = (uint32_t)vi.dwMajorVersion;
  if (os_minor) *os_minor = (uint32_t)vi.dwMinorVersion;
  if (os_build) *os_build = (uint32_t)vi.dwBuildNumber;

  WCHAR sysdir[MAX_PATH];
  UINT sl = GetSystemDirectoryW(sysdir, MAX_PATH);
  if (sl == 0 || sl >= MAX_PATH) return -EIO;
  WCHAR drv[MAX_PATH + 64];
  _snwprintf(drv, (sizeof drv / sizeof drv[0]), L"%ls\\drivers\\afunix.sys", sysdir);
  DWORD dummy = 0;
  DWORD vsz = GetFileVersionInfoSizeW(drv, &dummy);
  if (vsz == 0) return win32_neg(GetLastError());
  void *vbuf = HeapAlloc(GetProcessHeap(), 0, vsz);
  if (!vbuf) return -ENOMEM;
  if (!GetFileVersionInfoW(drv, 0, vsz, vbuf)) {
    DWORD e = GetLastError();
    HeapFree(GetProcessHeap(), 0, vbuf);
    return win32_neg(e);
  }
  VS_FIXEDFILEINFO *ffi = NULL;
  UINT flen = 0;
  if (!VerQueryValueW(vbuf, L"\\", (LPVOID *)&ffi, &flen) || !ffi || flen < sizeof *ffi) {
    HeapFree(GetProcessHeap(), 0, vbuf);
    return -EIO;
  }
  if (afunix_major) *afunix_major = (uint32_t)HIWORD(ffi->dwFileVersionMS);
  if (afunix_minor) *afunix_minor = (uint32_t)LOWORD(ffi->dwFileVersionMS);
  if (afunix_build) *afunix_build = (uint32_t)HIWORD(ffi->dwFileVersionLS);
  if (afunix_rev) *afunix_rev = (uint32_t)LOWORD(ffi->dwFileVersionLS);
  HeapFree(GetProcessHeap(), 0, vbuf);
  return 0;
}

/* ------------------------------------------------------------- constants */

int lcn_win_c_eagain(void) { return EAGAIN; }
int lcn_win_c_ewouldblock(void) { return EWOULDBLOCK; }
int lcn_win_c_einprogress(void) { return EINPROGRESS; }
int lcn_win_c_eaddrinuse(void) { return EADDRINUSE; }
int lcn_win_c_eexist(void) { return EEXIST; }
int lcn_win_c_enoent(void) { return ENOENT; }
int lcn_win_c_econnreset(void) { return ECONNRESET; }
int lcn_win_c_enametoolong(void) { return ENAMETOOLONG; }
int lcn_win_c_sock_stream(void) { return SOCK_STREAM; }
int lcn_win_c_af_unix(void) { return AF_UNIX; }

/* ---------------------------------------------------------------------------
   Track B (Phase 4; B-C7): Windows AppContainer + Extended Job Object +
   Child-Process Restriction + Scoped Package SID ACLs
   --------------------------------------------------------------------------- */

#ifndef PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
#define PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES 0x00020009
#endif
#ifndef PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY
#define PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY 0x0002000E
#endif
#ifndef PROCESS_CREATION_CHILD_PROCESS_RESTRICTED
#define PROCESS_CREATION_CHILD_PROCESS_RESTRICTED 0x01
#endif

typedef HRESULT(WINAPI *lcn_CreateAppContainerProfile_t)(
    PCWSTR pszAppContainerName, PCWSTR pszDisplayName, PCWSTR pszDescription,
    PSID_AND_ATTRIBUTES pCapabilities, DWORD dwCapabilityCount,
    PSID *ppSidAppContainerSid);
typedef HRESULT(WINAPI *lcn_DeleteAppContainerProfile_t)(PCWSTR pszAppContainerName);
typedef HRESULT(WINAPI *lcn_DeriveAppContainerSidFromAppContainerName_t)(
    PCWSTR pszAppContainerName, PSID *ppsidAppContainerSid);

static int load_userenv_procs(lcn_CreateAppContainerProfile_t *fn_create,
                              lcn_DeleteAppContainerProfile_t *fn_delete,
                              lcn_DeriveAppContainerSidFromAppContainerName_t *fn_derive) {
  HMODULE mod = LoadLibraryW(L"userenv.dll");
  if (!mod) return 0;
  lcn_CreateAppContainerProfile_t c =
      (lcn_CreateAppContainerProfile_t)(void *)GetProcAddress(
          mod, "CreateAppContainerProfile");
  lcn_DeleteAppContainerProfile_t d =
      (lcn_DeleteAppContainerProfile_t)(void *)GetProcAddress(
          mod, "DeleteAppContainerProfile");
  lcn_DeriveAppContainerSidFromAppContainerName_t v =
      (lcn_DeriveAppContainerSidFromAppContainerName_t)(void *)GetProcAddress(
          mod, "DeriveAppContainerSidFromAppContainerName");
  if (!c || !d || !v) return 0;
  if (fn_create) *fn_create = c;
  if (fn_delete) *fn_delete = d;
  if (fn_derive) *fn_derive = v;
  return 1;
}

int lcn_win_sandbox_probe(void) {
  return load_userenv_procs(NULL, NULL, NULL);
}

int lcn_win_create_sandbox_job(uint16_t max_processes, uint64_t max_memory_bytes,
                               uint64_t max_cpu_seconds, int allow_spawn,
                               uintptr_t *out_job) {
  if (!out_job) return -EINVAL;
  *out_job = 0;
  HANDLE job = CreateJobObjectW(NULL, NULL);
  if (!job) return win32_neg(GetLastError());

  JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
  memset(&li, 0, sizeof li);
  li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if (!allow_spawn) {
    li.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    li.BasicLimitInformation.ActiveProcessLimit = 1;
  } else if (max_processes > 0) {
    li.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    li.BasicLimitInformation.ActiveProcessLimit = (DWORD)max_processes;
  }
  if (max_memory_bytes > 0) {
    li.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
    li.JobMemoryLimit = (SIZE_T)max_memory_bytes;
  }
  if (max_cpu_seconds > 0) {
    li.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_TIME;
    li.BasicLimitInformation.PerJobUserTimeLimit.QuadPart =
        (LONGLONG)(max_cpu_seconds * 10000000ULL);
  }
  if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li)) {
    DWORD e = GetLastError();
    CloseHandle(job);
    return win32_neg(e);
  }

  JOBOBJECT_BASIC_UI_RESTRICTIONS ui;
  memset(&ui, 0, sizeof ui);
  ui.UIRestrictionsClass =
      JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD |
      JOB_OBJECT_UILIMIT_WRITECLIPBOARD | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
      JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | JOB_OBJECT_UILIMIT_GLOBALATOMS |
      JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_EXITWINDOWS;
  if (!SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof ui)) {
    DWORD e = GetLastError();
    CloseHandle(job);
    return win32_neg(e);
  }

  *out_job = (uintptr_t)job;
  return 0;
}

int lcn_win_ac_create(const char *profile_name, char *sid_out, int sid_cap) {
  if (!profile_name || !sid_out || sid_cap < 16) return -EINVAL;
  lcn_CreateAppContainerProfile_t fn_create = NULL;
  lcn_DeriveAppContainerSidFromAppContainerName_t fn_derive = NULL;
  if (!load_userenv_procs(&fn_create, NULL, &fn_derive)) return -ENOSYS;

  WCHAR wname[256];
  int wr = utf8_to_wide(profile_name, wname, (int)(sizeof wname / sizeof wname[0]));
  if (wr < 0) return wr;

  PSID sid = NULL;
  HRESULT hr = fn_create(wname, wname, L"Logos Core Module Host Sandbox", NULL, 0, &sid);
  if (hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)) {
    hr = fn_derive(wname, &sid);
  }
  if (FAILED(hr) || !sid) return -EACCES;

  LPSTR str_sid = NULL;
  if (!ConvertSidToStringSidA(sid, &str_sid) || !str_sid) {
    FreeSid(sid);
    return win32_neg(GetLastError());
  }
  size_t slen = strlen(str_sid);
  if ((int)slen + 1 > sid_cap) {
    LocalFree(str_sid);
    FreeSid(sid);
    return -ENAMETOOLONG;
  }
  memcpy(sid_out, str_sid, slen + 1);
  LocalFree(str_sid);
  FreeSid(sid);
  return 0;
}

int lcn_win_ac_delete(const char *profile_name) {
  if (!profile_name) return -EINVAL;
  lcn_DeleteAppContainerProfile_t fn_delete = NULL;
  if (!load_userenv_procs(NULL, &fn_delete, NULL)) return -ENOSYS;
  WCHAR wname[256];
  int wr = utf8_to_wide(profile_name, wname, (int)(sizeof wname / sizeof wname[0]));
  if (wr < 0) return wr;
  HRESULT hr = fn_delete(wname);
  return SUCCEEDED(hr) ? 0 : -EIO;
}

int lcn_win_ac_grant_path(const char *sid_str, const char *path, int access_mode) {
  if (!sid_str || !path || !path[0]) return -EINVAL;
  PSID sid = NULL;
  if (!ConvertStringSidToSidA(sid_str, &sid) || !sid) return win32_neg(GetLastError());

  WCHAR wpath[1024];
  int wr = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (wr < 0) {
    LocalFree(sid);
    return wr;
  }

  DWORD attrs = GetFileAttributesW(wpath);
  if (attrs == INVALID_FILE_ATTRIBUTES) {
    DWORD e = GetLastError();
    LocalFree(sid);
    return win32_neg(e);
  }
  int is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

  PACL old_dacl = NULL;
  PSECURITY_DESCRIPTOR sd = NULL;
  DWORD gr = GetNamedSecurityInfoW(wpath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                   NULL, NULL, &old_dacl, NULL, &sd);
  if (gr != ERROR_SUCCESS) {
    LocalFree(sid);
    return win32_neg(gr);
  }

  EXPLICIT_ACCESSW ea;
  memset(&ea, 0, sizeof ea);
  if (access_mode == 0) {
    /* RX for logos-module-host.exe, runtime DLLs, and staged artifact (B-C7). */
    ea.grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
  } else if (access_mode == 1) {
    /* RO for fs-read. */
    ea.grfAccessPermissions = FILE_GENERIC_READ;
  } else {
    /* Modify without execute for state_dir and fs-write (B-C7). */
    ea.grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE;
  }
  ea.grfAccessMode = GRANT_ACCESS;
  ea.grfInheritance = is_dir ? (SUB_CONTAINERS_AND_OBJECTS_INHERIT) : NO_INHERITANCE;
  ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
  ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
  ea.Trustee.ptstrName = (LPWSTR)sid;

  PACL new_dacl = NULL;
  DWORD sr = SetEntriesInAclW(1, &ea, old_dacl, &new_dacl);
  if (sr == ERROR_SUCCESS) {
    sr = SetNamedSecurityInfoW(wpath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                               NULL, NULL, new_dacl, NULL);
  }
  if (new_dacl) LocalFree(new_dacl);
  if (sd) LocalFree(sd);
  LocalFree(sid);
  return sr == ERROR_SUCCESS ? 0 : win32_neg(sr);
}

int lcn_win_ac_revoke_path(const char *sid_str, const char *path) {
  if (!sid_str || !path || !path[0]) return -EINVAL;
  PSID sid = NULL;
  if (!ConvertStringSidToSidA(sid_str, &sid) || !sid) return win32_neg(GetLastError());

  WCHAR wpath[1024];
  int wr = utf8_to_wide(path, wpath, (int)(sizeof wpath / sizeof wpath[0]));
  if (wr < 0) {
    LocalFree(sid);
    return wr;
  }

  PACL old_dacl = NULL;
  PSECURITY_DESCRIPTOR sd = NULL;
  DWORD gr = GetNamedSecurityInfoW(wpath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                   NULL, NULL, &old_dacl, NULL, &sd);
  if (gr != ERROR_SUCCESS) {
    LocalFree(sid);
    return win32_neg(gr);
  }

  EXPLICIT_ACCESSW ea;
  memset(&ea, 0, sizeof ea);
  ea.grfAccessMode = REVOKE_ACCESS;
  ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
  ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
  ea.Trustee.ptstrName = (LPWSTR)sid;

  PACL new_dacl = NULL;
  DWORD sr = SetEntriesInAclW(1, &ea, old_dacl, &new_dacl);
  if (sr == ERROR_SUCCESS) {
    sr = SetNamedSecurityInfoW(wpath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                               NULL, NULL, new_dacl, NULL);
  }
  if (new_dacl) LocalFree(new_dacl);
  if (sd) LocalFree(sd);
  LocalFree(sid);
  return sr == ERROR_SUCCESS ? 0 : win32_neg(sr);
}

int lcn_win_spawn_sandbox(const char *exe, const char *cmdline,
                          char *const *env_entries, int nenv,
                          const char *workdir, const uintptr_t *handles,
                          int nhandles, uintptr_t job, int use_std_handles,
                          uintptr_t stdin_h, uintptr_t stdout_h, uintptr_t stderr_h,
                          uint32_t extra_flags, const char *ac_sid_str,
                          int allow_net_outbound, int allow_net_listen,
                          int allow_spawn, uintptr_t *out_proc,
                          uintptr_t *out_thread, uint32_t *out_pid) {
  if (!cmdline || !ac_sid_str || nhandles < 0 || nhandles > 60) return -EINVAL;
  if (out_proc) *out_proc = 0;
  if (out_thread) *out_thread = 0;
  if (out_pid) *out_pid = 0;

  PSID ac_sid = NULL;
  if (!ConvertStringSidToSidA(ac_sid_str, &ac_sid) || !ac_sid) {
    return win32_neg(GetLastError());
  }

  /* Build optional AppContainer network capability SIDs. */
  SID_AND_ATTRIBUTES caps[3];
  PSID cap_sids[3] = {NULL, NULL, NULL};
  DWORD cap_count = 0;
  const char *want_sids[3];
  int nwant = 0;
  if (allow_net_outbound) want_sids[nwant++] = "S-1-15-3-1"; /* internetClient */
  if (allow_net_listen) want_sids[nwant++] = "S-1-15-3-2";   /* internetClientServer */
  if (allow_net_outbound || allow_net_listen) {
    want_sids[nwant++] = "S-1-15-3-3"; /* privateNetworkClientServer */
  }
  for (int i = 0; i < nwant; i++) {
    if (!ConvertStringSidToSidA(want_sids[i], &cap_sids[cap_count]) ||
        !cap_sids[cap_count]) {
      DWORD e = GetLastError();
      for (DWORD j = 0; j < cap_count; j++) LocalFree(cap_sids[j]);
      LocalFree(ac_sid);
      return win32_neg(e);
    }
    caps[cap_count].Sid = cap_sids[cap_count];
    caps[cap_count].Attributes = SE_GROUP_ENABLED;
    cap_count++;
  }

  SECURITY_CAPABILITIES sc;
  memset(&sc, 0, sizeof sc);
  sc.AppContainerSid = ac_sid;
  sc.Capabilities = cap_count > 0 ? caps : NULL;
  sc.CapabilityCount = cap_count;

  WCHAR wexe[1024];
  WCHAR *wexe_ptr = NULL;
  if (exe && exe[0] != '\0') {
    int r = utf8_to_wide(exe, wexe, (int)(sizeof wexe / sizeof wexe[0]));
    if (r < 0) {
      for (DWORD j = 0; j < cap_count; j++) LocalFree(cap_sids[j]);
      LocalFree(ac_sid);
      return r;
    }
    wexe_ptr = wexe;
  }
  WCHAR wdir[1024];
  WCHAR *wdir_ptr = NULL;
  if (workdir && workdir[0] != '\0') {
    int r = utf8_to_wide(workdir, wdir, (int)(sizeof wdir / sizeof wdir[0]));
    if (r < 0) {
      for (DWORD j = 0; j < cap_count; j++) LocalFree(cap_sids[j]);
      LocalFree(ac_sid);
      return r;
    }
    wdir_ptr = wdir;
  }
  int cmd_need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, cmdline, -1, NULL, 0);
  if (cmd_need <= 0) {
    DWORD e = GetLastError();
    for (DWORD j = 0; j < cap_count; j++) LocalFree(cap_sids[j]);
    LocalFree(ac_sid);
    return win32_neg(e);
  }
  WCHAR *wcmd = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (size_t)cmd_need * sizeof(WCHAR));
  if (!wcmd) {
    for (DWORD j = 0; j < cap_count; j++) LocalFree(cap_sids[j]);
    LocalFree(ac_sid);
    return -ENOMEM;
  }
  if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, cmdline, -1, wcmd, cmd_need) <= 0) {
    DWORD e = GetLastError();
    HeapFree(GetProcessHeap(), 0, wcmd);
    for (DWORD j = 0; j < cap_count; j++) LocalFree(cap_sids[j]);
    LocalFree(ac_sid);
    return win32_neg(e);
  }

  WCHAR *wenv = NULL;
  int er = build_wide_env(env_entries, nenv, &wenv);
  if (er < 0) {
    HeapFree(GetProcessHeap(), 0, wcmd);
    for (DWORD j = 0; j < cap_count; j++) LocalFree(cap_sids[j]);
    LocalFree(ac_sid);
    return er;
  }

  STARTUPINFOEXW si;
  ZeroMemory(&si, sizeof si);
  si.StartupInfo.cb = sizeof si;
  PROCESS_INFORMATION pi;
  ZeroMemory(&pi, sizeof pi);

  HANDLE hlist[64];
  DWORD saved_flags[64];
  int hcount = 0;
  HANDLE nul_in = INVALID_HANDLE_VALUE;
  int rc = 0;

  for (int i = 0; i < nhandles; i++) {
    int ar = add_unique_handle(hlist, saved_flags, &hcount, 64, (HANDLE)handles[i]);
    if (ar < 0) {
      rc = ar;
      goto cleanup_handles;
    }
  }
  if (use_std_handles) {
    HANDLE hi = (HANDLE)stdin_h;
    HANDLE ho = (HANDLE)stdout_h;
    HANDLE he = (HANDLE)stderr_h;
    if (!hi || hi == INVALID_HANDLE_VALUE) {
      SECURITY_ATTRIBUTES sa;
      ZeroMemory(&sa, sizeof sa);
      sa.nLength = sizeof sa;
      sa.bInheritHandle = TRUE;
      nul_in = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                           OPEN_EXISTING, 0, NULL);
      if (nul_in != INVALID_HANDLE_VALUE) hi = nul_in;
    }
    if (!ho || ho == INVALID_HANDLE_VALUE) ho = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!he || he == INVALID_HANDLE_VALUE) he = GetStdHandle(STD_ERROR_HANDLE);
    si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = (hi && hi != INVALID_HANDLE_VALUE) ? hi : NULL;
    si.StartupInfo.hStdOutput = (ho && ho != INVALID_HANDLE_VALUE) ? ho : NULL;
    si.StartupInfo.hStdError = (he && he != INVALID_HANDLE_VALUE) ? he : NULL;
    if (si.StartupInfo.hStdInput &&
        add_unique_handle(hlist, saved_flags, &hcount, 64, si.StartupInfo.hStdInput) < 0)
      si.StartupInfo.hStdInput = NULL;
    if (si.StartupInfo.hStdOutput &&
        add_unique_handle(hlist, saved_flags, &hcount, 64, si.StartupInfo.hStdOutput) < 0)
      si.StartupInfo.hStdOutput = NULL;
    if (si.StartupInfo.hStdError &&
        add_unique_handle(hlist, saved_flags, &hcount, 64, si.StartupInfo.hStdError) < 0)
      si.StartupInfo.hStdError = NULL;
  }

  HANDLE hjob = (HANDLE)job;
  DWORD child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
  DWORD nattr = 1 /* SECURITY_CAPABILITIES */ + (hcount > 0 ? 1 : 0) +
                (job != 0 ? 1 : 0) + (!allow_spawn ? 1 : 0);
  DWORD flags = (DWORD)extra_flags | EXTENDED_STARTUPINFO_PRESENT;
  if (wenv != NULL) flags |= CREATE_UNICODE_ENVIRONMENT;
  BOOL inherit = (hcount > 0) ? TRUE : FALSE;

  SIZE_T sz = 0;
  InitializeProcThreadAttributeList(NULL, nattr, 0, &sz);
  LPPROC_THREAD_ATTRIBUTE_LIST al =
      (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, sz);
  if (!al) {
    rc = -ENOMEM;
    goto cleanup_handles;
  }
  if (!InitializeProcThreadAttributeList(al, nattr, 0, &sz)) {
    rc = win32_neg(GetLastError());
    HeapFree(GetProcessHeap(), 0, al);
    goto cleanup_handles;
  }
  if (!UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                                 &sc, sizeof sc, NULL, NULL) ||
      (hcount > 0 &&
       !UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, hlist,
                                  (SIZE_T)hcount * sizeof(HANDLE), NULL, NULL)) ||
      (job != 0 && !UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                                              &hjob, sizeof hjob, NULL, NULL)) ||
      (!allow_spawn &&
       !UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                                  &child_policy, sizeof child_policy, NULL, NULL))) {
    rc = win32_neg(GetLastError());
    DeleteProcThreadAttributeList(al);
    HeapFree(GetProcessHeap(), 0, al);
    goto cleanup_handles;
  }
  si.lpAttributeList = al;

  if (!CreateProcessW(wexe_ptr, wcmd, NULL, NULL, inherit, flags, wenv, wdir_ptr,
                      &si.StartupInfo, &pi)) {
    rc = win32_neg(GetLastError());
  } else {
    if (out_proc) *out_proc = (uintptr_t)pi.hProcess;
    else CloseHandle(pi.hProcess);
    if (out_thread) *out_thread = (uintptr_t)pi.hThread;
    else CloseHandle(pi.hThread);
    if (out_pid) *out_pid = (uint32_t)pi.dwProcessId;
  }
  DeleteProcThreadAttributeList(al);
  HeapFree(GetProcessHeap(), 0, al);

cleanup_handles:
  for (int i = 0; i < hcount; i++) {
    SetHandleInformation(hlist[i], HANDLE_FLAG_INHERIT,
                         saved_flags[i] & HANDLE_FLAG_INHERIT);
  }
  if (nul_in != INVALID_HANDLE_VALUE) CloseHandle(nul_in);
  if (wenv) HeapFree(GetProcessHeap(), 0, wenv);
  HeapFree(GetProcessHeap(), 0, wcmd);
  for (DWORD j = 0; j < cap_count; j++) LocalFree(cap_sids[j]);
  LocalFree(ac_sid);
  return rc;
}

#endif /* _WIN32 */
