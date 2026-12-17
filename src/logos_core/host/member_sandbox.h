/* The sandbox entry's own checks and the closing of descriptors (C1 plan
   §2.9; DECISIONS G1117-G1119; docs/HOST-PROGRAM.md §9). Linux and macOS.
   Single header imported only by `src/logos_core/host/entrysandbox.nim`
   (`cimports.py`). */

#ifndef LCN_MEMBER_SANDBOX_H
#define LCN_MEMBER_SANDBOX_H

/* [G1117] At most this many read-only paths and kept descriptors each. */
#define LCN_MSB_MAX 64

/* [G1119] 0 when the process has one thread; else -1 with the count in errbuf.
   Changes nothing. */
int lcn_msb_one_thread(char *errbuf, int errcap);

/* [G1117] 0 when `path` is absolute, its own canonical form, present and not
   `/`; else -1 with the reason in errbuf. Changes nothing. */
int lcn_msb_check_read(int index, const char *path, char *errbuf, int errcap);

/* [G1117] 0 when `fd` is a connected AF_UNIX stream or sequenced-packet
   socket that is not listening; else -1 with the reason in errbuf. Changes
   nothing. */
int lcn_msb_check_keep(int fd, char *errbuf, int errcap);

/* [G1118] Closes every descriptor but 0 to 2 and `keep` (`n` numbers above
   2, ascending, each once). Linux: close_range between them, refused when an
   outer filter refuses it (before anything is closed). macOS: the process's
   own list of descriptors. 0, or -1 with the reason in errbuf. */
int lcn_msb_close_others(const int *keep, int n, char *errbuf, int errcap);

#endif /* LCN_MEMBER_SANDBOX_H */
