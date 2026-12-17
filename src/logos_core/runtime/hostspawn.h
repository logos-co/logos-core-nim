/* The Module Host spawn's prototype (hostspawn.c; DECISIONS G264, G492, I147).

   hostspawn.c includes it, so the definition is checked against it, and
   hostsup.nim's one declaration takes it with `header:`, so every Nim call is
   compiled against this prototype instead of one Nim writes for itself. A call
   with the wrong arguments then fails to compile. */

#ifndef LCN_HOSTSPAWN_H
#define LCN_HOSTSPAWN_H

/* [G1123] What lcn_host_spawn returns when `disclaim` was asked for and the
   system has no responsibility_spawnattrs_setdisclaim: below every negated
   errno, and apart from SpawnNoPid (-100000, hostsup.nim). */
#define LCN_SPAWN_NO_DISCLAIM (-100001)

/* Starts `path` with `argv` and `envp`: `carrier` on fd 3, and `listener`,
   `lock` and `system` on fds 4, 5 and 6 when >= 0. `disclaim` [G1123]: 0, or
   1 to spawn the child responsible for itself (macOS; elsewhere ENOTSUP), or
   2, the same through a symbol that does not exist (the test seam of
   hostsup.nim's `failNextDisclaimLookup`). On success it returns 0 and writes
   the child's pid, also its process group, to `*pid_out`. On failure it
   returns a negated errno, or LCN_SPAWN_NO_DISCLAIM. */
int lcn_host_spawn(const char *path, char *const argv[], char *const envp[],
                   int carrier, int listener, int lock, int system,
                   int disclaim, int *pid_out);

#endif
