## The marked-method refusal of the remote profiles (RUNTIME §9.3.12
## l.3149-3153, §4.2 l.1877; TRANSPORT §8.4 l.1315-1319; DECISIONS G277,
## G1354).
##
## A route whose permitted method scope includes a method with a payload that
## `_sensitive` marks is refused with `INVALID_PARAMS` without detail (l.1877),
## by `establish_route` and `renew_route` before a ticket is issued or a ready
## route published (l.3150), unless this Runtime has evidence that every
## participant on the path handles such payloads as INTERFACE §1.4.1 asks. No
## provider session is established for it either (TRANSPORT l.1315-1316).
##
## No profile gives that evidence by being selected, nor does an enrollment or
## an admission (l.3151; TRANSPORT l.1318-1319), and nothing in this revision
## carries it. The TLS library also keeps decrypted records in buffers it
## releases unerased (G327). So the profiles that may carry marked payloads are
## a list, `CarryMarked`, which is empty: a profile added to this Runtime is
## refused until it is put there.
##
## Its place in the order of checks (RUNTIME l.1824-1833; G171) is the third
## row of the precondition table, after the route decision has narrowed the
## scope and before readiness: for `establish_route` the key, the decisions,
## this check, readiness. The caller passes the route access the decision left
## (RG-6), so a scope that authority narrowed to unmarked methods passes.
##
## [G414; step 5-7a-3] The engine calls it for a `remote-transport` route in
## `establish_route` and `renew_route`, at a remote provider session's first
## Hello, of an enrolled Runtime and of an Open Admission consumer, and at its
## renewal; the source Runtime calls it before it dials (`remotesrc.nim`). For
## such a route it replaces the engine's `erases` check (G277): with no marked
## method in scope, no marked payload can reach the TLS processes.

{.push raises: [].}

import std/tables
import results
import logos_sdk_common/contracts/rc_types
import ./routes

const
  MarkedRemote* =
    "the route permits a marked method that the remote profile cannot carry"
    ## [SPEC RUNTIME l.1877] the message of the INVALID_PARAMS refusal
  CarryMarked: seq[string] = @[]
    ## [SPEC RUNTIME l.3150-3152; IMPL; G1354] The remote profiles whose paths
    ## are known to handle marked payloads as INTERFACE §1.4.1 asks: none.

func refusesMarked*(
    profile: string,
    access: LogosNSRuntimeControlRouteAccess,
    contract: SelectedContract,
): bool =
  ## [SPEC RUNTIME l.1877, l.3149-3153; TRANSPORT l.1315-1319] True when a
  ## route on `profile`, an unknown one included, with the permitted scope
  ## `access` (after authority narrowed it) would permit a method of `contract`
  ## whose request or response is marked.
  ## An absent method list permits every method of the contract and
  ## `logos.schema` (RUNTIME l.2935), which is never marked; an empty one permits none.
  ## The events lists do not matter: only method payloads are marked
  ## (INTERFACE §1.2.1).
  if profile in CarryMarked:
    return false
  for bare, side in contract.sensitive:
    if not (side.request or side.response) or bare notin contract.methods:
      continue
    if access.methods.isNone:
      return true
    let root = Opt.some(contract.methods.getOrDefault(bare))
    for item in access.methods.get:
      if toDigest(item) == root:
        return true
  false
