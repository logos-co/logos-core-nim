/* Windows AF_UNIX transport primitives, G329-G333 (TRANSPORT §8.2.1).
   Single C header for all `lcn_win_*` symbols defined in `sock_win.c`.
   Imported solely by `sock.nim` (`tools/lint/cimports.py`). */

#ifndef LCN_SOCK_WIN_H
#define LCN_SOCK_WIN_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
  uint64_t vol_serial;
  uint8_t file_id[16];
  uint32_t attrs;
  uint32_t reparse_tag;
  int is_dir;
  int is_reparse;
  int is_af_unix;
  int is_owner_self;
  int dacl_protected_self_only;
} lcn_win_file_info_t;

/* Core AF_UNIX socket operations */
int lcn_win_sun_path_max(void);
int lcn_win_set_flags(int fd);
int lcn_win_unix_socket(void);
int lcn_win_bind(int fd, const char *path);
int lcn_win_listen(int fd, int backlog);
int lcn_win_connect(int fd, const char *path);
int lcn_win_connect_result(int fd);
int lcn_win_accept(int lfd);
long lcn_win_send(int fd, const void *p, size_t n);
long lcn_win_recv(int fd, void *p, size_t n);
int lcn_win_shutdown_write(int fd);
int lcn_win_shutdown_both(int fd);
int lcn_win_close(int fd);
int lcn_win_dup_socket(int fd);
int lcn_win_sock_info(int fd, int *type, int *domain, int *listening);
int lcn_win_sock_name(int fd, char *buf, int cap);
int lcn_win_set_nonblock(int fd);
int lcn_win_fd_open(int fd);
int lcn_win_fionread(int fd, uint32_t *avail);

/* G329: WSAEventSelect readiness helpers */
uintptr_t lcn_win_create_event(void);
int lcn_win_set_event(uintptr_t ev);
int lcn_win_reset_event(uintptr_t ev);
int lcn_win_event_select(int fd, uintptr_t ev, int mask);
int lcn_win_enum_events(int fd, uintptr_t ev, int *err_connect, int *err_read,
                        int *err_write, int *err_close, int *err_accept);
int lcn_win_poll_sockets(uintptr_t wake_ev, const int *fds, int nfds, int write_mode,
                         int timeout_ms, uint8_t *ready_out, int *wake_out);

/* G330: Peer verification via independently held process handle (NO OpenProcess) */
int lcn_win_peer_pid(int fd, uint32_t *pid);
int lcn_win_self_sid(char *buf, int cap);
int lcn_win_dup_runtime_handle(uintptr_t src_proc, uintptr_t dst_proc, int inherit,
                               uintptr_t *out_handle);
int lcn_win_close_handle(uintptr_t h);
int lcn_win_verify_peer_handle(int fd, uintptr_t runtime_handle, const char *expected_sid,
                               uint32_t *out_peer_pid, char *out_sid, int out_sid_cap,
                               char *errbuf, int errcap);

/* G331: Restricted handle inheritance, Job Objects, WSADuplicateSocketW, Q12 carrier */
int lcn_win_socket_pair(const char *protected_dir, int *fds);
int lcn_win_set_inherit(uintptr_t h, int inherit);
int lcn_win_create_job(uintptr_t *out_job);
int lcn_win_assign_job(uintptr_t job, uintptr_t proc);
int lcn_win_terminate_job(uintptr_t job, uint32_t exit_code);
int lcn_win_job_active_count(uintptr_t job, uint32_t *out_count);
int lcn_win_spawn_ex(const char *exe, const char *cmdline, char *const *env_entries,
                     int nenv, const char *workdir, const uintptr_t *handles,
                     int nhandles, uintptr_t job, int use_std_handles, uintptr_t stdin_h,
                     uintptr_t stdout_h, uintptr_t stderr_h, uint32_t extra_flags,
                     uintptr_t *out_proc, uintptr_t *out_thread, uint32_t *out_pid);
int lcn_win_wait_process(uintptr_t proc, uint32_t timeout_ms, uint32_t *out_exit_code);
int lcn_win_lock_exclusive_open(const char *path, int inherit, uintptr_t *out_handle);
int lcn_win_lock_probe(const char *path);
int lcn_win_check_program_file(const char *path, char *errbuf, int errcap);
int lcn_win_tcp_bind_listen(const char *host, uint16_t port, int backlog, int *out_fd,
                            uint16_t *out_port);
int lcn_win_tcp_accept_nodelay(int lfd);
int lcn_win_tcp_set(int fd, int which, int value);
int lcn_win_sock_local_port(int fd, uint16_t *out_port);
int lcn_win_protocol_info_size(void);
int lcn_win_duplicate_socket_for_handle(int sock_fd, uintptr_t target_proc_handle,
                                        void *proto_info_out, int proto_info_cap);
int lcn_win_adopt_duplicated_socket(const void *proto_info, int proto_info_len);

/* G332: Filesystem protection, volume checks, object identity, ancestor checks */
int lcn_win_disable_backup_privileges(void);
uint32_t lcn_win_child_console_flags(void);
int lcn_win_ignore_console_signals(void);
int lcn_win_check_volume(const char *path, char *errbuf, int errcap);
int lcn_win_mkdir_protected(const char *path, char *errbuf, int errcap);
int lcn_win_protect_path(const char *path, int is_dir, char *errbuf, int errcap);
int lcn_win_file_info(const char *path, lcn_win_file_info_t *out);
int lcn_win_check_private_dir(const char *path, char *errbuf, int errcap);
int lcn_win_check_private_file(const char *path, char *errbuf, int errcap);
int lcn_win_check_private_handle(uintptr_t handle, char *errbuf, int errcap);
int lcn_win_create_private_file(const char *path, const void *data, int len, char *errbuf,
                                int errcap);
int lcn_win_final_path(const char *path, char *buf, int cap);
int lcn_win_paths_equal(const char *a, const char *b);
int lcn_win_check_ancestors(const char *path, int check_leaf_write, char *errbuf,
                            int errcap);
int lcn_win_delete_file(const char *path);
int lcn_win_remove_dir(const char *path);

/* G333: OS build and afunix.sys driver version */
int lcn_win_build_info(uint32_t *os_major, uint32_t *os_minor, uint32_t *os_build,
                       uint32_t *afunix_major, uint32_t *afunix_minor,
                       uint32_t *afunix_build, uint32_t *afunix_rev);

/* Track B (Phase 4; B-C7): AppContainer + extended Job Object + child mitigation */
int lcn_win_sandbox_probe(void);
int lcn_win_create_sandbox_job(uint16_t max_processes, uint64_t max_memory_bytes,
                               uint64_t max_cpu_seconds, int allow_spawn,
                               uintptr_t *out_job);
int lcn_win_ac_create(const char *profile_name, char *sid_out, int sid_cap);
int lcn_win_ac_delete(const char *profile_name);
int lcn_win_ac_grant_path(const char *sid_str, const char *path, int access_mode);
int lcn_win_ac_revoke_path(const char *sid_str, const char *path);
int lcn_win_spawn_sandbox(const char *exe, const char *cmdline,
                          char *const *env_entries, int nenv,
                          const char *workdir, const uintptr_t *handles,
                          int nhandles, uintptr_t job, int use_std_handles,
                          uintptr_t stdin_h, uintptr_t stdout_h, uintptr_t stderr_h,
                          uint32_t extra_flags, const char *ac_sid_str,
                          int allow_net_outbound, int allow_net_listen,
                          int allow_spawn, uintptr_t *out_proc,
                          uintptr_t *out_thread, uint32_t *out_pid);

/* Constants */
int lcn_win_c_eagain(void);
int lcn_win_c_ewouldblock(void);
int lcn_win_c_einprogress(void);
int lcn_win_c_eaddrinuse(void);
int lcn_win_c_eexist(void);
int lcn_win_c_enoent(void);
int lcn_win_c_econnreset(void);
int lcn_win_c_enametoolong(void);
int lcn_win_c_sock_stream(void);
int lcn_win_c_af_unix(void);

#endif /* LCN_SOCK_WIN_H */
