## Step 8b (DECISIONS I85): the decision cache (CA §8 l.883-893; plan §2.7).
##
## - Only Capability Authority allows with `valid_until` are kept (CAP-0119,
##   CAP-0120). `renew-route` and every `module_execution` decision bypass it
##   and are never stored (CA l.883, l.885; RUNTIME l.3090, l.3404).
## - The key is the binding generation and the exact `evaluate_request` bytes,
##   so the consumer, operation, target and scopes match by construction
##   (CA l.891); nothing crosses a generation (CAP-0347, CAP-0348).
## - A use needs the wall clock before `valid_until` and the engine clock's
##   monotonic reading before the deadline fixed at receipt, so a backward
##   wall-clock step never extends authority (RUN-0939, CAP-0342).
## - Invalidation: everything on `policy_changed`, binding or path loss, and
##   shutdown; the entries listing a grant on its revocation or expiry
##   (CAP-0171, CAP-0172, CAP-0184, CAP-0185); a retired instance's entries.
## - [IMPL] At most `MaxCachedDecisions` entries, the least recently used
##   dropped first. Nothing is persisted (CA l.905).

{.push raises: [].}

import std/[deques, sets, tables]
import results
import ./[authz, forwarded]

const
  MaxCachedDecisions* = 4096 ## [IMPL]
  MaxRetiredDecisionIds = MaxCachedDecisions * 2
    ## [IMPL] Bounded FIFO of expired decision ids so an in-flight `put` racing
    ## a wall-clock rollback cannot re-insert an already-expired decision.

type
  CacheEntry = object
    answer: AuthzAnswer
    validUntil: uint64
    monoDeadline: int64 ## monotonic nanoseconds
    used: uint64

  DecisionCache* = object
    entries: Table[seq[byte], CacheEntry]
    tick: uint64
    lastWallSeen: uint64
      ## [SPEC CA §5] Last wall-clock timestamp observed by this cache. Before
      ## moving `lastWallSeen` on any sample (including backward NTP steps),
      ## every cached decision whose `validUntil <= max(lastWallSeen, wallNow)`
      ## is permanently evicted and its `decisionId` retired so rollback never
      ## resurrects expired decisions, while fresh post-rollback decisions
      ## (`validUntil > wallNow`) continue to cache normally.
    retiredIds: HashSet[string]
    retiredOrder: Deque[string]

func cacheKey*(generation: uint64, request: openArray[byte]): seq[byte] =
  for i in 0 ..< 8:
    result.add(byte((generation shr (8 * i)) and 0xFF))
  result.add(request)

proc retire(c: var DecisionCache, id: string) {.inline.} =
  if id.len > 0 and id notin c.retiredIds:
    if c.retiredOrder.len >= MaxRetiredDecisionIds:
      c.retiredIds.excl(c.retiredOrder.popFirst())
    c.retiredIds.incl(id)
    c.retiredOrder.addLast(id)

func isRetired*(c: DecisionCache, id: string): bool =
  ## [SPEC CA l.643 at 513c8faa; G1434] The decision was seen at or past its end once, so it
  ## is over for good, whatever the clock says now.
  id in c.retiredIds

proc dropExpired(c: var DecisionCache, wallMark: uint64) {.inline.} =
  ## [SPEC CA §5] Permanently evict any cached decisions expired at `wallMark`
  ## and retire their decision ids.
  var gone: seq[(seq[byte], string)]
  for k, e in c.entries:
    if wallMark >= e.validUntil:
      gone.add((k, e.answer.decisionId))
  for (k, id) in gone:
    c.retire(id)
    c.entries.del(k)

proc observeWall(c: var DecisionCache, wallNow: uint64) {.inline.} =
  ## [SPEC CA §5] Evict everything expired at `max(lastWallSeen, wallNow)` and
  ## then track current `wallNow` so fresh post-rollback decisions cache cleanly.
  c.dropExpired(max(c.lastWallSeen, wallNow))
  c.lastWallSeen = wallNow

proc expire*(c: var DecisionCache, wallNow: uint64) =
  ## [SPEC CA §5] Latch expiry on wall clock sample so backward clock steps
  ## never resurrect previously expired decisions.
  c.observeWall(wallNow)

proc get*(
    c: var DecisionCache, key: seq[byte], wallNow: uint64, monoNow: int64
): Opt[AuthzAnswer] =
  c.observeWall(wallNow)
  c.entries.withValue(key, e):
    if wallNow < e.validUntil and monoNow < e.monoDeadline:
      inc c.tick
      e.used = c.tick
      return Opt.some(e.answer)
    c.retire(e.answer.decisionId)
  c.entries.del(key)
  Opt.none(AuthzAnswer)

proc put*(
    c: var DecisionCache,
    key: seq[byte],
    answer: AuthzAnswer,
    monoDeadline: int64,
    wallNow = Opt.none(uint64),
) =
  if wallNow.isSome:
    c.observeWall(wallNow.get)
  let currentWall = wallNow.get(c.lastWallSeen)
  if answer.validUntil.isNone or answer.validUntil.get <= currentWall:
    c.retire(answer.decisionId)
    return
  if answer.decisionId.len > 0 and answer.decisionId in c.retiredIds:
    return
  if key notin c.entries and c.entries.len >= MaxCachedDecisions:
    var oldest: seq[byte]
    var least = high(uint64)
    for k, e in c.entries:
      if e.used < least:
        least = e.used
        oldest = k
    c.entries.del(oldest)
  inc c.tick
  c.entries[key] = CacheEntry(
    answer: answer,
    validUntil: answer.validUntil.get,
    monoDeadline: monoDeadline,
    used: c.tick,
  )

proc clear*(c: var DecisionCache) =
  c.entries.clear()

template dropWhere(c: var DecisionCache, pred: untyped) =
  var gone: seq[seq[byte]]
  for k, e in c.entries:
    let a {.inject.} = e.answer
    if pred:
      gone.add(k)
  for k in gone:
    c.entries.del(k)

proc dropGrant*(c: var DecisionCache, grant: string) =
  ## [CAP-0185] The decisions that list `grant`.
  c.dropWhere(grant in a.grants)

proc dropInstance*(c: var DecisionCache, instance: string, provider = "") =
  ## Evicts an instance's cached decisions as consumer, target, or backing provider.
  c.dropWhere(
    a.request.consumer == instance or a.request.instance == instance or
      (provider.len > 0 and a.request.provider == provider)
  )

proc dropHostGroup*(c: var DecisionCache, groupName: string) =
  ## [AMEND RUNTIME §5.3] Evicts any cached decision referencing `groupName`.
  c.dropWhere(a.request.hostGroup == groupName)

proc dropForwardedNotIn*(c: var DecisionCache, activeRuntimes: HashSet[string]) =
  ## [SPEC RUNTIME §9.3.7; RDC-F4] Evicts cached decisions for forwarded
  ## consumers of peer Runtimes no longer actively enrolled, and outbound remote
  ## decisions targeting those Runtimes.
  c.dropWhere(
    (
      a.request.consumer.isForwarded and
      a.request.consumer.forwardedParts.runtime notin activeRuntimes
    ) or
      (a.request.targetRuntime.len > 0 and a.request.targetRuntime notin activeRuntimes)
  )

iterator consumers*(c: DecisionCache): string =
  ## Each cached decision's consumer.
  for e in c.entries.values:
    yield e.answer.request.consumer

func len*(c: DecisionCache): int =
  c.entries.len
