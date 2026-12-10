#ifndef LCN_TEST_SANDBOX_PROBE_OPS_H
#define LCN_TEST_SANDBOX_PROBE_OPS_H

#include <stdint.h>

int lcn_probe_read_file(const char *path, int *out_errno, int *out_bytes);
int lcn_probe_write_file(const char *path, const char *data, int *out_errno);
int lcn_probe_unix_connect(const char *path, int *out_errno);
int lcn_probe_socketpair(int kind, int *out_errno);
int lcn_probe_dgram_send(const char *path, int *out_errno);
int lcn_probe_pair_send(int kind, const char *path, int reconnect, char *out, int cap);
int lcn_probe_inet_socket(int is_udp, int *out_errno);
int lcn_probe_netlink_route(int *out_errno);
int lcn_probe_tcp_connect(const char *ip, uint16_t port, int *out_errno);
int lcn_probe_tcp_listen(const char *ip, uint16_t port, uint16_t *out_port, int *out_errno);
int lcn_probe_fork(int *out_errno);
int lcn_probe_spawn_exec(const char *path, int *out_errno, int *out_exit);
int lcn_probe_pthread(int *out_errno);
int lcn_probe_x32_socket(int *out_errno);
int lcn_probe_kill(int parent, int *out_errno);
int lcn_probe_tgkill_self(int *out_errno);
int lcn_probe_prlimit(int parent, int *out_errno);
int lcn_probe_setown_parent(int *out_errno);
int lcn_probe_chmod(const char *path, int *out_errno);
int lcn_probe_chown(const char *path, int *out_errno);
int lcn_probe_utimes(const char *path, int *out_errno);
int lcn_probe_setxattr(const char *path, int *out_errno);
int lcn_probe_fd_meta(const char *path, int *out_errno);
int lcn_probe_tty_ioctl(int linux_console, int *out_errno);

#endif
