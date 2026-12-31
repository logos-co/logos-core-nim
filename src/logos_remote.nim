## `logos_remote`: the remote program (Tier 5 step 5-7a-2; DECISIONS G411;
## 5-7a plan §3.1). logosd starts it with a role and its own pid; run any
## other way it exits 2. 5-7a-2 builds the listener role
## (`logos_core/remote/listener.nim`); 5-7a-4 adds the target role.

from std/cmdline import commandLineParams
import logos_core/orconly
import logos_core/coredumps
import logos_core/remote/[listener, target]
import logos_core/utf8codepage

let args = commandLineParams()
guardCoreDumps("logos_remote", args) # [G795] before the snapshot and any key
if args.len > 0 and args[0] == RoleTarget:
  runTarget()
else:
  runRemote()
