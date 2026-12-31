## `logos-module-host`: the Module Host program (Tier 4b step 4b-3; DECISIONS
## G264; plan §2.2; Windows M12). A Module Loader starts it, one process per
## hosted realization; run any other way (or on an unqualified Windows build,
## G333) it exits 2. [G1125] It is the host kit with no hooks, statically
## linked (`host/main.runHost`); core dumps are settled first, inside
## `hostStart` (G795).

import logos_core/orconly
import logos_core/host/main
import logos_core/utf8codepage

runHost()
