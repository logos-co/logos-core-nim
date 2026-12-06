#ifndef LCN_TEST_SANDBOX_PROBE_OPS_H
#define LCN_TEST_SANDBOX_PROBE_OPS_H

#include <stdint.h>

int lcn_probe_read_file(const char *path, int *out_errno, int *out_bytes);
int lcn_probe_write_file(const char *path, const char *data, int *out_errno);
int lcn_probe_unix_connect(const char *path, int *out_errno);
int lcn_probe_inet_socket(int is_udp, int *out_errno);
int lcn_probe_netlink_route(int *out_errno);
int lcn_probe_tcp_connect(const char *ip, uint16_t port, int *out_errno);
int lcn_probe_tcp_listen(const char *ip, uint16_t port, uint16_t *out_port, int *out_errno);
int lcn_probe_fork(int *out_errno);
int lcn_probe_spawn_exec(const char *path, int *out_errno, int *out_exit);
int lcn_probe_pthread(int *out_errno);

#endif
