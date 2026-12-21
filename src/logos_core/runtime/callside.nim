## INTERFACE §2.5, §2.9.3, §5.1, §5.2: what the native bindings share
## (`bindings.nim`, `events.nim`, `invoke.nim`, `asynccall.nim`).
##
## Everything here lives on the shared heap or in a thread's own storage and
## holds plain values only, so any thread may use it under either memory
## manager: fixed-size text, failure statuses and response buffers, the
## construction input of a route handle (`SchemaBlob`) and this thread's copy of
## the contract it selects (`Selected`), the state behind a Runtime Control
## binding (`AttemptServices`), a route handle (`HandleState`) and an
## invocation context (`InvocationState`), and this thread's stack of active
## provider entries (`Frame`), which `current` reads.

{.push raises: [], gcsafe.}

import std/[atomics, locks, tables]
import results
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/base/[perthread, ptrset]
import logos_sdk_common/cbor/decode
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, outcome, payload, surface]
import ../transport/boundary
import ./[callcheck, plumbing]
import logos_sdk_common/abi/cstatus
import ./[entryframe, subend]

export callcheck, cstatus, entryframe

type
  SchemaBlob* = object
    ## The construction input `materialize_route` validated, shared by the
    ## handle, its subscriptions and its prepared calls, which may outlive it
    ## (RUNTIME l.827-831).
    refs: Atomic[int]
    root*: Digest
    len*: int
    data*: ptr UncheckedArray[byte]
    depth*: int ## [IF-02, I88] the engine's payload depth setting

  AttemptServices* = object
    ## One execution attempt's Runtime Control binding, publish callback and
    ## invocation-access state. Valid until the attempt's context has been
    ## destroyed.
    engine*: Engine
    instance*: FixedText
    attempt*: FixedText
    binding*: LogosRuntimeControlBinding
    host*: pointer
      ## [plan §2.6] a hosted attempt's `hostsup.Host`, whose requests use
      ## `binding`: the host frees these services with itself, after its last
      ## request
    subEnd*: SubscriptionEndSlot
      ## [SPEC INTERFACE §2.5 l.1476] the binding's `observe_subscription_end`
    contracts*: Atomic[ptr PublisherContract]
      ## [SPEC INTERFACE l.3351; DECISIONS I106] the publishing module's
      ## contracts, declared before `_MODULE_init` and immutable after

  PublisherContract* = object
    ## One contract a publishing module's call surface exposes (its primary or
    ## an implemented interface): the construction input its publications are
    ## checked under.
    blob*: ptr SchemaBlob
    next*: ptr PublisherContract

  CallbackState* = enum
    cbNone
    cbScheduled
    cbRunning
    cbDone
    cbSuppressed

  HandleState* = object
    ## One materialized route handle. Freed when its `release` and every
    ## terminal callback scheduled for it are done.
    engine*: Engine
    consumer*, attempt*, route*: FixedText
    root*: Digest
    blob*: ptr SchemaBlob
    generation*: uint64
      ## [G177] its own invocation-path generation (one per materialization)
    conn*: uint64
      ## [I90] a transported handle's link (`transported.nim`); 0: a direct one
    refs*: Atomic[int]
    lock*: Lock
    cond*: Cond
    cb*: CallbackState
    cbRunner*: int ## thread id currently running `observe_end` handler, or 0
    handler*: LogosRouteEndHandler
    userData*: pointer
    code*: CErrorCode
    subEnd*: SubscriptionEndSlot
      ## [SPEC INTERFACE §2.5 l.1476] the handle's `observe_subscription_end`

  InvocationState* = object
    ## The state behind one invocation context (INTERFACE §2.9.3): a
    ## synchronous provider entry's, on its caller's stack, or a deferred
    ## invocation's, on the shared heap (`guarded`), whose entries are counted
    ## so the state outlives every admitted one (l.2096-2100, l.2134-2136).
    context*: LogosInvocationContext
    engine*: Engine
    access*: pointer ## the provider's invocation-access state (`current`)
    ticket*: ptr CallTicket
    runtimeId*, consumer*, provider*, route*: FixedText
    generation*: uint64 ## the invocation path's generation (scoped events)
    conn*, requestId*: uint64
      ## [I90] a served invocation's session and Request: its scoped
      ## publications go to that connection (`events.scopedPublish`); 0: none
    blob*: ptr SchemaBlob ## borrowed: the selected contract
    guarded*: bool
    glock*: Lock
    entries*: int ## admitted entries still running (guarded only)
    released*: bool ## `execution_release` came
    finished*: bool ## the Runtime was told the invocation is idle
    owner*: pointer ## the deferred invocation this state belongs to
    system*: bool
      ## [SPEC INTERFACE l.2142; RUNTIME l.1568-1583; G163] the caller is the
      ## Runtime's protected path (an engine `evaluate`): a SYSTEM_SERVICE
      ## caller view with the Runtime id and no module view (I85)
    hasAdmission*: bool
      ## [SPEC INTERFACE §2.9.3; RUNTIME §4.1] the caller is an Open Admission
      ## caller (`LOGOS_CALLER_ADMISSION`)
    admissionTargetRuntime*: FixedText
    admissionId*: array[32, byte]

# Results ---------------------------------------------------------------------------

proc status*(e: EngineError): LogosResult =
  status(e.code, e.message)

func failureOf*(e: EngineError): InvocationFailure =
  InvocationFailure(code: e.code, message: Opt.some(e.message))

# Construction input and the selected contract ---------------------------------------

proc newBlob*(
    root: Digest, bytes: ptr UncheckedArray[uint8], len: int, depth = DefaultMaxDepth
): ptr SchemaBlob =
  result = createShared(SchemaBlob)
  result.root = root
  result.len = len
  result.depth = depth
  result.data = cast[ptr UncheckedArray[byte]](allocShared(max(len, 1)))
  for i in 0 ..< len:
    result.data[i] = bytes[i]
  result.refs.store(1)

proc retain*(b: ptr SchemaBlob): ptr SchemaBlob =
  discard b.refs.fetchAdd(1)
  b

proc drop*(b: ptr SchemaBlob) =
  if b != nil and b.refs.fetchSub(1) == 1:
    deallocShared(b.data)
    freeShared(b)

var
  selectedCache {.threadvar.}: Table[(Digest, int), Selected]
    ## by root and payload depth: one thread may serve engines set apart
  selectedHooked {.threadvar.}: bool

proc dropSelected() {.nimcall, gcsafe, raises: [].} =
  selectedCache = default(Table[(Digest, int), Selected])
  selectedHooked = false

proc hookSelected() =
  if not selectedHooked:
    selectedHooked = true
    onThreadRelease(dropSelected)

proc selectedOf*(b: ptr SchemaBlob): Result[Selected, string] =
  ## This thread's copy of the selected contract, rebuilt from the
  ## construction input `materialize_route` validated. Released with the
  ## thread's tables.
  hookSelected()
  let key = (b.root, b.depth)
  if key in selectedCache:
    try:
      return ok(selectedCache[key])
    except KeyError:
      discard
  let s = ?buildSelected(b.data.toOpenArray(0, b.len - 1), b.root, b.depth)
  selectedCache[key] = s
  ok(s)

proc declareContract*(
    s: ptr AttemptServices, root: Digest, schema: openArray[byte], depth: int
) =
  ## [SPEC INTERFACE l.3351; DECISIONS I106] One thread, before
  ## `_MODULE_init`: a contract of the publishing module. Each thread that
  ## publishes reads the list after it (`publishedBy`).
  if schema.len == 0:
    return
  let p = createShared(PublisherContract)
  p.blob = newBlob(
    root, cast[ptr UncheckedArray[uint8]](unsafeAddr schema[0]), schema.len, depth
  )
  p.next = s.contracts.load(moAcquire)
  s.contracts.store(p, moRelease)

proc freeContracts*(s: ptr AttemptServices) =
  ## With the services, once no publish can run.
  var p = s.contracts.exchange(nil, moAcquire)
  while p != nil:
    let next = p.next
    drop(p.blob)
    freeShared(p)
    p = next

proc publishedBy*(
    s: ptr AttemptServices, name: string, data: openArray[byte]
): Result[void, InvocationFailure] =
  ## [SPEC INTERFACE l.3351, l.1712-1717; DECISIONS I106] The publisher-side
  ## result: the event is declared by one of the publishing module's
  ## contracts (its primary or an implemented interface; `extends` adds none),
  ## and `data` is one value of that event's data type within the §5.3
  ## limits. Any other publication is INVALID_PARAMS, before any fan-out.
  ## Event identifiers are namespaced, so at most one contract declares it.
  var p = s.contracts.load(moAcquire)
  while p != nil:
    let sel = selectedOf(p.blob).valueOr:
      return err(failure(ecInvalidParams, "the publisher's contract cannot be loaded"))
    if sel.boundary.knowsEvent(name):
      discard sel.validator.checkEvent(name, data).valueOr:
        let f = toFailure(error)
        return err(failure(ecInvalidParams, f.message.get("the event data is invalid")))
      return ok()
    p = p.next
  err(failure(ecInvalidParams, name & " is not declared by the publisher's contracts"))

proc cacheSelected*(root: Digest, set: ContractSet, depth: int) =
  ## Keeps the set `materialize_route` just validated for this thread.
  hookSelected()
  if (root, depth) notin selectedCache:
    let s = buildSelected(set, root, depth)
    if s.isOk:
      selectedCache[(root, depth)] = s.get

# Route handles ------------------------------------------------------------------------

proc freeHandle*(h: ptr HandleState) =
  drop(h.blob)
  deinitCond(h.cond)
  deinitLock(h.lock)
  freeShared(h)

proc dropHandle*(h: ptr HandleState) =
  if h.refs.fetchSub(1) == 1:
    freeHandle(h)

# Live direct-mode route handle registry (shared C heap, refc/fresh-thread safe).
# Keyed on `route.state` (`ptr HandleState`), since `LogosRouteHandle` is copied by value.
var
  liveHandleLock: Lock
  liveHandles: RawPtrSet

initLock(liveHandleLock)

proc registerLiveHandle*(h: ptr HandleState) =
  withLock liveHandleLock:
    discard liveHandles.insert(cast[pointer](h))

proc evictLiveHandle*(h: ptr HandleState): bool =
  ## Removes a leaked handle from the live registry during `endServices`.
  ## Returns true if this call removed it (taking ownership of the consumer's ref).
  if h != nil:
    withLock liveHandleLock:
      return liveHandles.remove(cast[pointer](h))
  false

proc borrowLiveHandle*(
    route: ptr LogosRouteHandle, expectedVtable: pointer
): ptr HandleState =
  ## Validates `route` and atomically retains `h.refs` under the registry lock
  ## so a concurrent `release` cannot free `h` before this operation completes.
  if route == nil or route.vtable != expectedVtable or route.state == nil:
    return nil
  withLock liveHandleLock:
    if liveHandles.contains(route.state):
      let h = cast[ptr HandleState](route.state)
      discard h.refs.fetchAdd(1)
      return h
  nil

proc claimLiveHandle*(
    route: ptr LogosRouteHandle, expectedVtable: pointer
): ptr HandleState =
  ## Validates `route` and atomically removes it from the live registry on the
  ## first `release`; returns `nil` on null, invalid, or already-released handles.
  if route == nil or route.vtable != expectedVtable or route.state == nil:
    return nil
  withLock liveHandleLock:
    if liveHandles.remove(route.state):
      return cast[ptr HandleState](route.state)
  nil

var generations: Atomic[uint64]

proc nextGeneration*(): uint64 =
  ## [G177] A fresh invocation-path generation; never reused in this process.
  generations.fetchAdd(1) + 1

# Entry guards of a deferred invocation ------------------------------------------------

proc enterGuard*(s: ptr InvocationState): bool =
  ## [SPEC INTERFACE l.2096-2100, l.2134-2136] Admits one entry using a
  ## deferred invocation's state; false once `execution_release` came, which
  ## closes admission (l.2136-2137; I88), even while entries admitted before it
  ## still hold the state.
  if not s.guarded:
    return true
  withLock s.glock:
    if s.released or s.finished:
      return false
    inc s.entries
  true

proc leaveGuard*(s: ptr InvocationState) =
  ## One admitted entry returned. The last one after `execution_release` tells
  ## the Runtime thread the invocation is idle.
  if not s.guarded:
    return
  var idle = false
  withLock s.glock:
    dec s.entries
    if s.released and s.entries == 0 and not s.finished:
      s.finished = true
      idle = true
  if idle:
    s.engine.post(Msg(kind: mkDeferredIdle, target: s.owner))
