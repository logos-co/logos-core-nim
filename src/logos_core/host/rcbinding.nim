## The Module Host's Runtime Control binding, publish callback and invocation
## access (Tier 4b step 4b-3; DECISIONS G267, G271; plan §2.6) [IMPL]: what
## the host passes in `_MODULE_init`'s input. Every operation that depends on
## the Runtime is one lane-1 round trip; the Runtime runs it through the
## attempt's own direct binding (`runtime/hostsup.nim`), so values, errors,
## authority and transitions are the direct ones (RUNTIME RUN-0180).
##
## What cannot cross the carrier, null pointers and malformed structs, is
## checked here with the direct binding's own checks and messages before
## anything is sent, so a module sees the same statuses in either placement.
##
## - **Subscriptions** (G178, G225). The handler runs on a host event worker
##   (at most four), one delivery at a time per subscription as the Runtime
##   forwards them, and `rc_delivered` reports its return. The subscription id
##   is written before any handler of it runs (INTERFACE l.1394-1397): a
##   delivery that overtakes the subscribe reply waits for it. An unsubscribe
##   from a handler names the delivery in progress, which the Runtime runs it
##   beside, so it does not wait for its own frame.
## - **Prepared calls** (INTERFACE §2.9.1). Submit and cancel are sent in
##   order; the completion runs on a host completion worker with a response
##   owner of its own; release waits for a completion already received,
##   except from inside it (l.2041-2043).
## - **Publications** (RUNTIME §7.3; plan §2.7, part 4b-3.2). The payload
##   stays here: the Runtime names the subscriber sessions (`rc_publish`),
##   the payload is checked under each one's selected contract, the Runtime
##   admits each delivery (`rc_deliver`) and this host's loop writes the
##   Events (`endpoint.publishConn`).

{.push raises: [], gcsafe.}

import std/[atomics, locks, tables]
import results
import logos_sdk_common/abi/[checks, cstatus, types]
import logos_sdk_common/base/perthread
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/hash/hashinput
import ../runtime/[entryframe, firstfresh, hostio, subend]
import ../transport/io/api except decodeMessage
import ./[consumer, endpoint, selected, state, steptrace]

# Statuses ------------------------------------------------------------------------------

func codeOf(c: uint8): ErrorCode =
  if c > 0 and c <= uint8(high(ErrorCode)):
    ErrorCode(c)
  else:
    ecModule

proc statusOf(a: Answer): LogosResult =
  if a.failed:
    status(failureOf(a))
  else:
    LogosResult()

func bytesOf(p: ptr UncheckedArray[uint8], n: csize_t): seq[byte] =
  if p == nil:
    return @[]
  result = newSeq[byte](int(n))
  for i in 0 ..< int(n):
    result[i] = p[i]

func bytesOf(s: cstring): seq[byte] =
  let t = $s
  result = newSeq[byte](t.len)
  for i, c in t:
    result[i] = byte(c)

# Worker pools ----------------------------------------------------------------------------

const
  MaxEventWorkers = 4 ## [G178] handlers of one subscriber at once
  MaxCompletionWorkers = 64 ## [IMPL] as the Runtime's call workers

type
  Pool = object
    member: Member ## [G1110] whose callbacks it runs
    ch: Channel[seq[byte]]
    lock: Lock
    done: Cond ## signalled when `pending` reaches 0
    idle, count, max: int
    pending: int ## frames posted whose callback has not returned
    threads: array[MaxCompletionWorkers, Thread[ptr Pool]]
    run: proc(f: seq[byte]) {.nimcall, gcsafe, raises: [].}

  LocalSub = object
    local: uint64
    handler: LogosEventHandler
    userData: pointer
    outId: ptr LogosSubscriptionId
    ready: bool ## `*outId` is written
    failed: bool ## the subscribe failed: no delivery can come
    id: uint64
    next: ptr LocalSub

  RemoteHostBinding = object ## One `connect_remote` binding (G573).
    member: Member ## [G1110]
    handle: uint64
    subEnd: SubscriptionEndSlot
    reports: int ## [G712] event workers inside `subEnd`; under `subLock`
    next: ptr RemoteHostBinding

  CallPhase = enum
    hcOpen
    hcCompleting
    hcDone

  Retains = enum ## a method whose answer this host reads before the module (RUN-0174)
    rtNone = ""
    rtEstablish = "establish_route"
    rtRenew = "renew_route"

  HostCall = object
    member: Member ## [G1110]
    local: uint64
    complete: LogosAsyncCompleteFn
    userData: pointer
    retains: Retains
    phase: CallPhase
    received: bool ## its completion came
    completer: int
    next: ptr HostCall

  Owned = object ## A completion's response and diagnostics, released by its owner.
    response: ptr UncheckedArray[uint8]
    message: cstring
    detail: ptr UncheckedArray[uint8]

  BindingState = object
    ## [G1110] One member's Runtime Control binding, publish callback and
    ## invocation access.
    events, completions: ptr Pool
    subLock: Lock
    subCond: Cond
    subs: ptr LocalSub
    nextLocal: Atomic[uint64]
    bindingSubEnd: SubscriptionEndSlot
      ## [SPEC INTERFACE §2.5 l.1476] the binding's registration; a member has
      ## one instance and one binding
    remoteBindings: ptr RemoteHostBinding ## under `subLock`
    subsClosed: bool
      ## under `subLock`: [G1112] `_MODULE_destroy` returned, so no event
      ## handler or subscription-end report of the module's begins
    callLock: Lock
    callCond: Cond
    calls: ptr HostCall
    callsClosed: bool
      ## under `callLock`: [G1112] the same for a submitted call's completion
    nextCall: Atomic[uint64]
    binding: LogosRuntimeControlBinding ## `state`: the member's handle

var currentDelivery {.threadvar.}: uint64

template bs(): ptr BindingState =
  part(BindingState, mpBinding)

template events(): untyped =
  bs.events

template completions(): untyped =
  bs.completions

template subLock(): untyped =
  bs.subLock

template subCond(): untyped =
  bs.subCond

template subs(): untyped =
  bs.subs

template nextLocal(): untyped =
  bs.nextLocal

template bindingSubEnd(): untyped =
  bs.bindingSubEnd

template remoteBindings(): untyped =
  bs.remoteBindings

template callLock(): untyped =
  bs.callLock

template callCond(): untyped =
  bs.callCond

template calls(): untyped =
  bs.calls

template nextCall(): untyped =
  bs.nextCall

type FrameArgs = object
  p: ptr Pool
  f: ptr seq[byte]

proc runFrameAt(arg: pointer) =
  let a = cast[ptr FrameArgs](arg)
  memberScope(a.p.member) # [G1110] also on a handover thread (G466)
  a.p.run(a.f[])

when defined(lcnTestHooks):
  proc frameKey(f: seq[byte]): pointer
    ## [DECISIONS G466] The module callback a frame goes to, or nil.

proc poolLoop(p: ptr Pool) =
  enterMember(p.member)
  markHostThread()
  while true:
    var f: seq[byte]
    try:
      f = p.ch.recv()
    except Exception:
      return
    if f.len == 0:
      return
    withLock p.lock:
      dec p.idle
    # [DECISIONS G466] Under test hooks the first frame to each module callback
    # runs on a new thread.
    var a = FrameArgs(p: p, f: addr f)
    firstOnFreshThread(frameKey(f), runFrameAt, addr a, markHostThread)
    withLock p.lock:
      inc p.idle
      dec p.pending
      if p.pending == 0:
        broadcast(p.done)

proc poolMain(p: ptr Pool) {.thread.} =
  poolLoop(p)
  releasePerThread()

proc newPool(
    max: int, run: proc(f: seq[byte]) {.nimcall, gcsafe, raises: [].}
): ptr Pool =
  result = createShared(Pool)
  result.member = currentMember()
  result.ch.open()
  initLock(result.lock)
  initCond(result.done)
  result.max = max
  result.run = run

proc post(p: ptr Pool, f: seq[byte]) =
  ## Main thread: one callback frame; the pool grows while every worker is busy.
  var grow = false
  withLock p.lock:
    inc p.pending
    if p.idle == 0 and p.count < p.max:
      grow = true
      inc p.count
      inc p.idle
  if grow:
    try:
      createThread(p.threads[p.count - 1], poolMain, p)
    except Exception:
      carrierLost("a callback worker cannot start")
  try:
    p.ch.send(f)
  except Exception:
    carrierLost("a callback queue failed")

proc awaitIdle(p: ptr Pool) =
  withLock p.lock:
    while p.pending > 0:
      wait(p.done, p.lock)

proc stopPool(p: ptr Pool) =
  var n: int
  withLock p.lock:
    n = p.count
  for _ in 0 ..< n:
    try:
      p.ch.send(@[])
    except Exception:
      discard
  for i in 0 ..< n:
    try:
      joinThread(p.threads[i])
    except Exception:
      discard

# Subscriptions ---------------------------------------------------------------------------

proc findLocal(local: uint64): ptr LocalSub =
  ## Under `subLock`.
  var p = subs
  while p != nil:
    if p.local == local:
      return p
    p = p.next
  nil

proc unlink(s: ptr LocalSub) =
  ## Under `subLock`.
  var p = addr subs
  while p[] != nil:
    if p[] == s:
      p[] = s.next
      return
    p = addr p[].next

proc findRemote(handle: uint64): ptr RemoteHostBinding =
  ## Under `subLock`.
  var p = remoteBindings
  while p != nil:
    if p.handle == handle:
      return p
    p = p.next
  nil

proc reportRemoteEnd(handle, sub: uint64, code: uint8) =
  ## [SPEC INTERFACE l.1478-1484; G712] As for the host's own binding; a
  ## binding's release waits for a running report.
  var rb: ptr RemoteHostBinding
  withLock subLock:
    if not bs.subsClosed:
      rb = findRemote(handle)
    if rb != nil:
      inc rb.reports
  if rb == nil:
    return
  discard rb.subEnd.report(LogosSubscriptionId(sub), ErrorCode(code))
  withLock subLock:
    dec rb.reports
    broadcast(subCond)

proc runDelivery(f: seq[byte]) =
  ## An event worker: one entry, then `rc_delivered`; or one subscription-end
  ## report (`subscriptionEnded`).
  let m = decodeMessage(f).valueOr:
    carrierLost("a delivery does not decode")
  if m.kind == LcnCarrierMessageKind.lcn_Carrier_rc_subscription_ended:
    # [SPEC INTERFACE l.1478-1479, l.1484] Once, unless the release
    # suppressed it before it began.
    let e = m.arm_lcn_Carrier_rc_subscription_ended
    if e.remote.isSome:
      reportRemoteEnd(e.remote.get, e.sub, e.code)
      return
    var closed: bool
    withLock subLock:
      closed = bs.subsClosed
    if closed:
      return
    {.cast(gcsafe).}:
      discard bindingSubEnd.report(LogosSubscriptionId(e.sub), ErrorCode(e.code))
    return
  let d = m.arm_lcn_Carrier_rc_delivery
  # [IMPL] The record is read only under `subLock`, and the handler's end
  # takes it once more before `rc_delivered`. The Runtime answers an
  # unsubscribe only after that, so `rcUnsubscribeOp`, which unlinks and frees
  # the record under the lock, comes after the handler in this process too;
  # without the lock nothing here orders the two (TSan, N-2's CI fixes).
  var handler: LogosEventHandler = nil
  var userData: pointer = nil
  withLock subLock:
    var s = findLocal(d.local)
    while s != nil and not s.ready and not s.failed:
      wait(subCond, subLock)
    if s != nil and s.ready and not bs.subsClosed:
      # [G1112] After `_MODULE_destroy` the entry is only acknowledged.
      handler = s.handler
      userData = s.userData
  if handler != nil:
    currentDelivery = d.local
    handler(
      cstring(d.name),
      (
        if d.data.len == 0: nil
        else: cast[ptr UncheckedArray[uint8]](unsafeAddr d.data[0])
      ),
      csize_t(d.data.len),
      userData,
    )
    currentDelivery = 0
    withLock subLock:
      discard
  send(toMessage(LcnCarrierRcDelivered(local: d.local, seq: d.seq)))

# Prepared calls --------------------------------------------------------------------------

proc findCall(local: uint64): ptr HostCall =
  ## Under `callLock`.
  var p = calls
  while p != nil:
    if p.local == local:
      return p
    p = p.next
  nil

proc copyOut(b: openArray[byte]): ptr UncheckedArray[uint8] =
  result = cast[ptr UncheckedArray[uint8]](cMalloc(csize_t(max(b.len, 1))))
  for i, x in b:
    result[i] = x

proc ownedRelease(
    state: pointer
) {.cdecl, lcnNoNimHeap: "zeroes and frees C allocations only".} =
  let o = cast[ptr Owned](state)
  if o == nil:
    return
  cFree(o.response)
  cFree(o.message)
  cFree(o.detail)
  cFree(o)

proc runCompletion(f: seq[byte]) =
  ## A completion worker: the call's one completion callback.
  let m = decodeMessage(f).valueOr:
    carrierLost("a completion does not decode")
  let d = m.arm_lcn_Carrier_async_done
  var c: ptr HostCall
  withLock callLock:
    if not bs.callsClosed: # [G1112] none begins after `_MODULE_destroy`
      c = findCall(d.call)
    if c != nil:
      c.phase = hcCompleting
      c.completer = getThreadId()
  if c == nil:
    return
  let o = cast[ptr Owned](cMalloc(csize_t(sizeof(Owned))))
  o[] = Owned()
  var res = LogosResult()
  var response: ptr UncheckedArray[uint8] = nil
  var len: csize_t = 0
  if d.failure.isNone:
    let v = d.value.get(@[])
    # [RUN-0174; plan §2.8] As the synchronous call's: a prepared
    # `establish_route` or `renew_route` keeps the route's material here (Tier
    # 5 step N-2b: lcn_call establishes its routes this way).
    if c.retains != rtNone:
      retainFrom($c.retains, v)
    o.response = copyOut(v)
    response = o.response
    len = csize_t(v.len)
  else:
    let fl = d.failure.get
    res.code = CErrorCode(ord(codeOf(fl.code)))
    if fl.message.isSome:
      let t = clip(fl.message.get)
      o.message = cast[cstring](cMalloc(csize_t(t.len + 1)))
      for i, ch in t:
        o.message[i] = ch
      o.message[t.len] = '\0'
      res.message = o.message
    if fl.detail.isSome and codeOf(fl.code) == ecInvalidParams:
      o.detail = copyOut(fl.detail.get)
      res.detail = o.detail
      res.detailLen = csize_t(fl.detail.get.len)
  c.complete(
    c.userData, res, response, len, LogosResponseOwner(state: o, release: ownedRelease)
  )
  withLock callLock:
    c.phase = hcDone
    c.completer = 0
    broadcast(callCond)

when defined(lcnTestHooks):
  proc frameKey(f: seq[byte]): pointer =
    let m = decodeMessage(f).valueOr:
      return nil
    case m.kind
    of LcnCarrierMessageKind.lcn_Carrier_rc_subscription_ended:
      {.cast(gcsafe).}:
        result = bindingSubEnd.handlerKeyForTests
    of LcnCarrierMessageKind.lcn_Carrier_rc_delivery:
      let d = m.arm_lcn_Carrier_rc_delivery
      withLock subLock:
        let s = findLocal(d.local)
        if s != nil and s.ready:
          result = cast[pointer](s.handler)
    of LcnCarrierMessageKind.lcn_Carrier_async_done:
      let d = m.arm_lcn_Carrier_async_done
      withLock callLock:
        let c = findCall(d.call)
        if c != nil:
          result = cast[pointer](c.complete)
    else:
      result = nil

proc callOf(call: ptr LogosAsyncCall): ptr HostCall =
  if call == nil:
    nil
  else:
    cast[ptr HostCall](call.state)

proc submitOp(call: ptr LogosAsyncCall) {.cdecl.} =
  bindingEnter()
  let c = callOf(call)
  if c != nil:
    enterLive(c.member):
      return
    send(toMessage(LcnCarrierRcAsyncSubmit(call: c.local)))

proc cancelOp(call: ptr LogosAsyncCall) {.cdecl.} =
  bindingEnter()
  let c = callOf(call)
  if c != nil:
    enterLive(c.member):
      return
    send(toMessage(LcnCarrierRcAsyncCancel(call: c.local)))

proc releaseOp(call: ptr LogosAsyncCall) {.cdecl.} =
  ## [SPEC INTERFACE l.2038-2046] The Runtime cancels or discards the call and
  ## waits for its completion; a completion already received here is waited
  ## for too, except from inside it.
  bindingEnter()
  let c = callOf(call)
  if c == nil:
    return
  enterLive(c.member):
    return
  let id = nextId()
  discard request(toMessage(LcnCarrierRcAsyncRelease(id: id, call: c.local)), id)
  let me = getThreadId()
  withLock callLock:
    while c.phase == hcCompleting and c.completer != me:
      wait(callCond, callLock)
    var p = addr calls
    while p[] != nil:
      if p[] == c:
        p[] = c.next
        break
      p = addr p[].next
  freeShared(c)

var asyncVtable = LogosAsyncCallVtable(
  abiVersion: AsyncCallAbiVersion,
  structSize: csize_t(sizeof(LogosAsyncCallVtable)),
  submit: submitOp,
  cancel: cancelOp,
  release: releaseOp,
)

# The Runtime Control vtable --------------------------------------------------------------

proc bindingMember(b: ptr LogosRuntimeControlBinding): Member =
  ## [G1110] The live member whose local binding `b` is: its `state` is the
  ## member's handle. Nil once the member ended.
  if b == nil:
    return nil
  memberOf(b.state)

template enterBinding(b: ptr LogosRuntimeControlBinding) =
  ## A local binding entry's start, after its `bindingEnter()`: its member
  ## current until the entry returns; an ended member's binding refuses
  ## [G1110].
  let entered = bindingMember(b)
  if entered == nil:
    return status(ecNotReady, "the module instance is released")
  memberScope(entered)

proc rcCallOp(
    binding: ptr LogosRuntimeControlBinding,
    `method`: cstring,
    params: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    outBuf: ptr ptr UncheckedArray[uint8],
    outLen: ptr csize_t,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §5.2; RUNTIME §9] As `bindings.rcCallOp`.
  bindingEnter()
  enterBinding(binding)
  if outBuf == nil or outLen == nil:
    return status(ecInvalidParams, "null response outputs")
  outBuf[] = nil
  outLen[] = 0
  if `method` == nil or (params == nil and paramsLen != 0):
    return status(ecInvalidParams, "null method or request")
  let id = nextId()
  stepTrace("rc " & $`method` & " sent")
  let a = request(
    toMessage(
      LcnCarrierRcCall(
        id: id,
        `method`: bytesOf(`method`),
        params: bytesOf(params, paramsLen),
        runtime_thread: onHostThread(),
      )
    ),
    id,
  )
  stepTrace(
    "rc " & $`method` & " answered" & (
      if a.failed: " (failed " & $a.code & ")" else: ""
    )
  )
  if a.failed:
    return statusOf(a)
  # [RUN-0174; plan §2.8] A route's invocation material stays in the host.
  retainFrom($`method`, a.value)
  give(a.value, outBuf, outLen)

proc rcReleaseResponseOp(
    binding: ptr LogosRuntimeControlBinding,
    response: ptr UncheckedArray[uint8],
    responseLen: csize_t,
) {.cdecl, lcnNoNimHeap: "releaseGiven: zeroes and frees a C allocation".} =
  releaseGiven(response) # [DECISIONS G276]

proc rcSubscribeOp(
    binding: ptr LogosRuntimeControlBinding,
    eventName: cstring,
    handler: LogosEventHandler,
    userData: pointer,
    outId: ptr LogosSubscriptionId,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE l.3868; G178] As `rcevents.rcSubscribe`.
  bindingEnter()
  enterBinding(binding)
  if eventName == nil or handler.isNil or outId == nil:
    return status(ecInvalidParams, "a null event name, handler or subscription output")
  discard checkEventName(eventName).valueOr:
    return status(error)
  let s = createShared(LocalSub)
  s.local = nextLocal.fetchAdd(1) + 1
  s.handler = handler
  s.userData = userData
  s.outId = outId
  withLock subLock:
    s.next = subs
    subs = s
  let id = nextId()
  let a = request(
    toMessage(LcnCarrierRcSubscribe(id: id, event: bytesOf(eventName), local: s.local)),
    id,
  )
  withLock subLock:
    if a.failed:
      s.failed = true
      unlink(s)
    else:
      s.id = a.sub
      outId[] = LogosSubscriptionId(a.sub)
      s.ready = true
    broadcast(subCond)
  if a.failed:
    # [IMPL] A delivery cannot be waiting: none comes for a failed subscribe.
    freeShared(s)
    return statusOf(a)
  LogosResult()

proc rcUnsubscribeOp(
    binding: ptr LogosRuntimeControlBinding, id: LogosSubscriptionId
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE l.3868; G178] As `rcevents.rcUnsubscribe`.
  bindingEnter()
  enterBinding(binding)
  let rid = nextId()
  var u = LcnCarrierRcUnsubscribe(id: rid, sub: uint64(id))
  if currentDelivery != 0:
    u.in_handler = Opt.some(currentDelivery)
  let a = request(toMessage(u), rid)
  if a.failed:
    return statusOf(a)
  # No handler of it runs or begins now; its record goes (a handler of it on
  # this thread keeps its own copy of what it needs).
  var gone: ptr LocalSub
  withLock subLock:
    var p = subs
    while p != nil:
      if p.ready and p.id == uint64(id):
        gone = p
        unlink(p)
        break
      p = p.next
  if gone != nil and gone.local != currentDelivery:
    freeShared(gone)
  LogosResult()

proc rcMaterializeOp(
    binding: ptr LogosRuntimeControlBinding,
    routeId: cstring,
    expectedRoot: ptr ContractRoot,
    schema: ptr UncheckedArray[uint8],
    schemaLen: csize_t,
    outRoute: ptr LogosRouteHandle,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §5.2 l.3901-3924] A hosted consumer's handle
  ## (`consumer.nim`, part 4b-3.3).
  bindingEnter()
  enterBinding(binding)
  consumer.materialize(routeId, expectedRoot, schema, schemaLen, outRoute)

var remoteRcVtable: LogosRuntimeControlVtable

proc remoteOf(b: ptr LogosRuntimeControlBinding): ptr RemoteHostBinding =
  if b == nil or b.vtable != addr remoteRcVtable:
    return nil
  cast[ptr RemoteHostBinding](b.state)

proc remoteCallOp(
    binding: ptr LogosRuntimeControlBinding,
    `method`: cstring,
    params: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    outBuf: ptr ptr UncheckedArray[uint8],
    outLen: ptr csize_t,
): LogosResult {.cdecl.} =
  bindingEnter()
  if outBuf == nil or outLen == nil:
    return status(ecInvalidParams, "null response outputs")
  outBuf[] = nil
  outLen[] = 0
  if `method` == nil or (params == nil and paramsLen != 0):
    return status(ecInvalidParams, "null method or request")
  let rb = remoteOf(binding)
  if rb == nil:
    return status(ecNotReady, "the remote binding is released")
  enterLive(rb.member):
    return status(ecNotReady, "the remote binding is released")
  let id = nextId()
  let a = request(
    toMessage(
      LcnCarrierRcCall(
        id: id,
        `method`: bytesOf(`method`),
        params: bytesOf(params, paramsLen),
        runtime_thread: onHostThread(),
        remote: Opt.some(rb.handle),
      )
    ),
    id,
  )
  if a.failed:
    return statusOf(a)
  give(a.value, outBuf, outLen)

proc remoteSubscribeOp(
    binding: ptr LogosRuntimeControlBinding,
    eventName: cstring,
    handler: LogosEventHandler,
    userData: pointer,
    outId: ptr LogosSubscriptionId,
): LogosResult {.cdecl.} =
  bindingEnter()
  if eventName == nil or handler.isNil or outId == nil:
    return status(ecInvalidParams, "a null event name, handler or subscription output")
  discard checkEventName(eventName).valueOr:
    return status(error)
  let rb = remoteOf(binding)
  if rb == nil:
    return status(ecNotReady, "the remote binding is released")
  enterLive(rb.member):
    return status(ecNotReady, "the remote binding is released")
  let s = createShared(LocalSub)
  s.local = nextLocal.fetchAdd(1) + 1
  s.handler = handler
  s.userData = userData
  s.outId = outId
  withLock subLock:
    s.next = subs
    subs = s
  let id = nextId()
  let a = request(
    toMessage(
      LcnCarrierRcSubscribe(
        id: id, event: bytesOf(eventName), local: s.local, remote: Opt.some(rb.handle)
      )
    ),
    id,
  )
  withLock subLock:
    if a.failed:
      s.failed = true
      unlink(s)
    else:
      s.id = a.sub
      outId[] = LogosSubscriptionId(a.sub)
      s.ready = true
    broadcast(subCond)
  if a.failed:
    freeShared(s)
    return statusOf(a)
  LogosResult()

proc remoteUnsubscribeOp(
    binding: ptr LogosRuntimeControlBinding, id: LogosSubscriptionId
): LogosResult {.cdecl.} =
  bindingEnter()
  let rb = remoteOf(binding)
  if rb == nil:
    return status(ecNotReady, "the remote binding is released")
  enterLive(rb.member):
    return status(ecNotReady, "the remote binding is released")
  let rid = nextId()
  var u = LcnCarrierRcUnsubscribe(id: rid, sub: uint64(id), remote: Opt.some(rb.handle))
  if currentDelivery != 0:
    u.in_handler = Opt.some(currentDelivery)
  let a = request(toMessage(u), rid)
  if a.failed:
    return statusOf(a)
  var gone: ptr LocalSub
  withLock subLock:
    var p = subs
    while p != nil:
      if p.ready and p.id == uint64(id):
        gone = p
        unlink(p)
        break
      p = p.next
  if gone != nil and gone.local != currentDelivery:
    freeShared(gone)
  LogosResult()

proc remoteMaterializeOp(
    binding: ptr LogosRuntimeControlBinding,
    routeId: cstring,
    expectedRoot: ptr ContractRoot,
    schema: ptr UncheckedArray[uint8],
    schemaLen: csize_t,
    outRoute: ptr LogosRouteHandle,
): LogosResult {.cdecl.} =
  bindingEnter()
  let rb = remoteOf(binding)
  if rb == nil:
    if outRoute != nil:
      outRoute.vtable = nil
      outRoute.state = nil
    return status(ecNotReady, "the remote binding is released")
  enterLive(rb.member):
    if outRoute != nil:
      outRoute.vtable = nil
      outRoute.state = nil
    return status(ecNotReady, "the remote binding is released")
  consumer.materialize(
    routeId,
    expectedRoot,
    schema,
    schemaLen,
    outRoute,
    remoteHandle = Opt.some(rb.handle),
  )

proc remoteConnectRemoteOp(
    binding: ptr LogosRuntimeControlBinding,
    endpoint: ptr UncheckedArray[uint8],
    endpointLen: csize_t,
    expectedRoot: ptr ContractRoot,
    outBinding: ptr LogosRuntimeControlBinding,
    outAdmissionValidUntil: ptr uint64,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE l.3879-3881; IFC-0494] Only permitted on the local binding.
  bindingEnter()
  if outBinding != nil:
    outBinding.vtable = nil
    outBinding.state = nil
  status(
    ecInvalidParams,
    "connect_remote is only permitted on the local Runtime Control binding",
  )

proc remoteReleaseOp(binding: ptr LogosRuntimeControlBinding) {.cdecl.} =
  bindingEnter()
  let rb = remoteOf(binding)
  if rb == nil:
    return
  enterLive(rb.member):
    return
  rb.subEnd.suppress()
  let rid = nextId()
  discard request(toMessage(LcnCarrierRcReleaseRemote(id: rid, remote: rb.handle)), rid)
  withLock subLock:
    while rb.reports > 0:
      wait(subCond, subLock)
    var p = addr remoteBindings
    while p[] != nil:
      if p[] == rb:
        p[] = rb.next
        break
      p = addr p[].next
  binding.state = nil
  freeShared(rb)

proc remotePrepareCallOp(
    binding: ptr LogosRuntimeControlBinding,
    `method`: cstring,
    params: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    options: ptr LogosAsyncOptions,
    callbacks: ptr LogosAsyncCallbacks,
    outCall: ptr LogosAsyncCall,
): LogosResult {.cdecl.} =
  bindingEnter()
  if outCall == nil:
    return status(ecInvalidParams, "a null call output")
  if `method` == nil:
    return status(ecInvalidParams, "a null method")
  if params == nil and paramsLen != 0:
    return status(ecInvalidParams, "a null request")
  checkAsyncOptions(options).isOkOr:
    return status(error)
  checkAsyncCallbacks(callbacks).isOkOr:
    return status(error)
  let rb = remoteOf(binding)
  if rb == nil:
    return status(ecNotReady, "the remote binding is released")
  enterLive(rb.member):
    return status(ecNotReady, "the remote binding is released")
  let c = createShared(HostCall)
  c.member = currentMember()
  c.local = nextCall.fetchAdd(1) + 1
  c.complete = callbacks.complete
  c.userData = callbacks.userData
  c.retains = rtNone
  withLock callLock:
    c.next = calls
    calls = c
  let id = nextId()
  var p = LcnCarrierRcPrepare(
    id: id,
    call: c.local,
    `method`: bytesOf(`method`),
    params: bytesOf(params, paramsLen),
    remote: Opt.some(rb.handle),
  )
  if options.hasTimeout:
    p.timeout_ms = Opt.some(options.timeoutMs)
  let a = request(toMessage(p), id)
  if a.failed:
    withLock callLock:
      var q = addr calls
      while q[] != nil:
        if q[] == c:
          q[] = c.next
          break
        q = addr q[].next
    freeShared(c)
    return statusOf(a)
  outCall.vtable = addr asyncVtable
  outCall.state = c
  LogosResult()

proc remoteObserveSubscriptionEndOp(
    binding: ptr LogosRuntimeControlBinding,
    handler: LogosSubscriptionEndHandler,
    userData: pointer,
): LogosResult {.cdecl.} =
  bindingEnter()
  let rb = remoteOf(binding)
  if rb == nil:
    return status(ecNotReady, "the remote binding is released")
  enterLive(rb.member):
    return status(ecNotReady, "the remote binding is released")
  rb.subEnd.register(handler, userData)

remoteRcVtable = LogosRuntimeControlVtable(
  abiVersion: RuntimeControlVtableAbiVersion,
  structSize: csize_t(sizeof(LogosRuntimeControlVtable)),
  schemaRoot: rcSchema().root,
  call: remoteCallOp,
  releaseResponse: rcReleaseResponseOp,
  subscribe: remoteSubscribeOp,
  unsubscribe: remoteUnsubscribeOp,
  materializeRoute: remoteMaterializeOp,
  connectRemote: remoteConnectRemoteOp,
  release: remoteReleaseOp,
  prepareCall: remotePrepareCallOp,
  observeSubscriptionEnd: remoteObserveSubscriptionEndOp,
)

proc rcConnectRemoteOp(
    binding: ptr LogosRuntimeControlBinding,
    endpoint: ptr UncheckedArray[uint8],
    endpointLen: csize_t,
    expectedRoot: ptr ContractRoot,
    outBinding: ptr LogosRuntimeControlBinding,
    outAdmissionValidUntil: ptr uint64,
): LogosResult {.cdecl.} =
  ## As `bindings.rcConnectRemoteOp`: the input checks here, the rest by the
  ## Runtime.
  bindingEnter()
  enterBinding(binding)
  if outBinding != nil:
    outBinding.vtable = nil
    outBinding.state = nil
  checkConnectRemoteInput(endpoint, endpointLen, expectedRoot, outAdmissionValidUntil).isOkOr:
    return status(error)
  if outBinding == nil:
    return status(ecInvalidParams, "null binding output")
  var root = newSeq[byte](32)
  for i in 0 ..< 32:
    root[i] = expectedRoot[][i]
  let id = nextId()
  let a = request(
    toMessage(
      LcnCarrierRcConnectRemote(
        id: id, endpoint: bytesOf(endpoint, endpointLen), expected_root: root
      )
    ),
    id,
  )
  if a.failed:
    return statusOf(a)
  if not a.hasRemote:
    return status(ecModule, "connect_remote succeeded without a binding handle")
  let rb = createShared(RemoteHostBinding)
  rb.member = currentMember()
  rb.handle = a.remote
  withLock subLock:
    rb.next = remoteBindings
    remoteBindings = rb
  outBinding.vtable = addr remoteRcVtable
  outBinding.state = rb
  if a.validUntil > 0'u64:
    outAdmissionValidUntil[] = a.validUntil
  LogosResult()

proc rcReleaseOp(
    binding: ptr LogosRuntimeControlBinding
) {.cdecl, lcnNoNimHeap: "does nothing".} =
  ## [SPEC INTERFACE §5.2 l.3899] Borrowed; a release is ignored, as direct.
  discard

proc rcPrepareCallOp(
    binding: ptr LogosRuntimeControlBinding,
    `method`: cstring,
    params: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    options: ptr LogosAsyncOptions,
    callbacks: ptr LogosAsyncCallbacks,
    outCall: ptr LogosAsyncCall,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.9.1; RUNTIME §7.5] The checks `asynccall.prepare`
  ## makes first, then the Runtime prepares the call.
  bindingEnter()
  enterBinding(binding)
  if outCall == nil:
    return status(ecInvalidParams, "a null call output")
  if `method` == nil:
    return status(ecInvalidParams, "a null method")
  if params == nil and paramsLen != 0:
    return status(ecInvalidParams, "a null request")
  checkAsyncOptions(options).isOkOr:
    return status(error)
  checkAsyncCallbacks(callbacks).isOkOr:
    return status(error)
  let c = createShared(HostCall)
  c.member = currentMember()
  c.local = nextCall.fetchAdd(1) + 1
  c.complete = callbacks.complete
  c.userData = callbacks.userData
  case $`method`
  of "establish_route":
    c.retains = rtEstablish
  of "renew_route":
    c.retains = rtRenew
  else:
    discard
  withLock callLock:
    c.next = calls
    calls = c
  let id = nextId()
  var p = LcnCarrierRcPrepare(
    id: id,
    call: c.local,
    `method`: bytesOf(`method`),
    params: bytesOf(params, paramsLen),
  )
  if options.hasTimeout:
    p.timeout_ms = Opt.some(options.timeoutMs)
  let a = request(toMessage(p), id)
  if a.failed:
    withLock callLock:
      var q = addr calls
      while q[] != nil:
        if q[] == c:
          q[] = c.next
          break
        q = addr q[].next
    freeShared(c)
    return statusOf(a)
  outCall.vtable = addr asyncVtable
  outCall.state = c
  LogosResult()

proc rcObserveSubscriptionEndOp(
    binding: ptr LogosRuntimeControlBinding,
    handler: LogosSubscriptionEndHandler,
    userData: pointer,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.5 l.1476-1484] Kept in the host (`subend`).
  bindingEnter()
  enterBinding(binding)
  {.cast(gcsafe).}:
    bindingSubEnd.register(handler, userData)

var rcVtable = LogosRuntimeControlVtable(
  abiVersion: RuntimeControlVtableAbiVersion,
  structSize: csize_t(sizeof(LogosRuntimeControlVtable)),
  schemaRoot: rcSchema().root,
  call: rcCallOp,
  releaseResponse: rcReleaseResponseOp,
  subscribe: rcSubscribeOp,
  unsubscribe: rcUnsubscribeOp,
  materializeRoute: rcMaterializeOp,
  connectRemote: rcConnectRemoteOp,
  release: rcReleaseOp,
  prepareCall: rcPrepareCallOp,
  observeSubscriptionEnd: rcObserveSubscriptionEndOp,
)

# Publish and invocation access -------------------------------------------------------------

proc publishOp(
    userData: pointer,
    eventName: cstring,
    cborData: ptr UncheckedArray[uint8],
    cborDataLen: csize_t,
): CErrorCode {.cdecl.} =
  ## [SPEC RUNTIME §7.3 l.1140-1150; INTERFACE §5.2] An ordinary publication:
  ## delivered to each subscriber session whose selected contract takes the
  ## payload and whose delivery the Runtime admits; one that cannot be
  ## delivered is the Runtime's diagnostic for that session only. Returns once
  ## every admitted Event is taken by the loop.
  ## [SPEC INTERFACE l.3351; DECISIONS I106] The result, as
  ## `events.publishOp` gives it, decided here before the Runtime hears of the
  ## publication: INVALID_PARAMS for a malformed name, no payload, or an
  ## event the module's contracts do not declare or whose data is not a value
  ## of its type; LOGOS_OK otherwise. The Runtime records no refused one.
  bindingEnter()
  let entered = memberOf(userData) # [G1110] the member's handle
  if entered == nil:
    return CErrorCode(ord(ecNotReady))
  memberScope(entered)
  let name = checkEventName(eventName).valueOr:
    return CErrorCode(ord(ecInvalidParams))
  if cborData == nil or cborDataLen == 0:
    return CErrorCode(ord(ecInvalidParams))
  let data = bytesOf(cborData, cborDataLen)
  publishedBy(name, data).isOkOr:
    return CErrorCode(ord(ecInvalidParams))
  let id = nextId()
  let a = request(toMessage(LcnCarrierRcPublish(id: id, event: bytesOf(eventName))), id)
  if a.failed or a.targets.len == 0:
    # [IMPL] The Runtime checked the name again; its refusal of a name this
    # host took is no fault of the publication's.
    return CErrorCode(ord(ecOk))
  var checked: Table[Digest, ErrorCode]
  var conns: seq[uint64]
  var dropped: seq[LcnCarrierDropped]
  for (conn, contract) in a.targets:
    let root = digestOf(contract).valueOr:
      carrierLost("a publication target whose contract is not a digest")
    if root notin checked:
      checked[root] = block:
        let sel = selectedFor(root)
        if sel.isErr:
          ecModule
        else:
          let c = sel.get.checkEvent(name, data)
          if c.isErr: c.error.code else: ecOk
    let code = checked.getOrDefault(root, ecModule)
    if code == ecOk:
      conns.add(conn)
    else:
      dropped.add(LcnCarrierDropped(conn: conn, code: uint8(ord(code))))
  let id2 = nextId()
  let b = request(
    toMessage(LcnCarrierRcDeliver(id: id2, event: name, conns: conns, dropped: dropped)),
    id2,
  )
  if b.failed:
    return CErrorCode(ord(ecOk))
  for conn in b.admitted:
    if publishConn(conn, name, data) == sbStopped:
      break
  CErrorCode(ord(ecOk))

var accessState: int
  ## [SPEC INTERFACE §2.9.3] non-null; the access reads the calling thread's
  ## entry, whichever member's, so every member shares it

proc hostServices*(): (
  ptr LogosRuntimeControlBinding, LogosPublishFn, pointer, LogosInvocationAccess
) =
  ## The instance's Runtime Control binding, publish callback (with its user
  ## data) and invocation access.
  let m = currentMember()
  (
    addr bs.binding,
    publishOp,
    cast[pointer](m.handle), # [G1110] the publish callback's user data
    # [SPEC INTERFACE §2.9.3] The context of the provider entry running on
    # the calling thread (`endpoint.nim` makes it current), as direct.
    LogosInvocationAccess(state: addr accessState, current: entryframe.currentOp),
  )

# Startup and frames from the main thread -------------------------------------------------

proc initBinding*() =
  ## Main thread, at startup: the current member's binding [G1110].
  let m = currentMember()
  let b = createShared(BindingState)
  b.binding = LogosRuntimeControlBinding(vtable: addr rcVtable, state: m.handle)
  m.parts[mpBinding] = b
  initLock(subLock)
  initCond(subCond)
  initLock(callLock)
  initCond(callCond)
  events = newPool(MaxEventWorkers, runDelivery)
  completions = newPool(MaxCompletionWorkers, runCompletion)

proc delivered*(f: seq[byte]) =
  ## Main thread: an `rc_event`.
  events.post(f)

proc completed*(f: seq[byte]) =
  ## Main thread: an `async_done`.
  completions.post(f)

proc subscriptionEnded*(f: seq[byte], m: LcnCarrierRcSubscriptionEnded) =
  ## Main thread: an `rc_subscription_ended` [DECISIONS G225]. The Runtime
  ## sends every end; the host reports one only when its module's
  ## registration is installed now (P3 reading against INTERFACE l.1481), on
  ## an event worker, never on the registering thread.
  if m.code notin [uint8(ord(ecNotAuthorised)), uint8(ord(ecModule))]:
    carrierLost("a subscription end with another code")
  if m.remote.isSome:
    var owed = false
    withLock subLock:
      let rb = findRemote(m.remote.get)
      owed = rb != nil and rb.subEnd.owed
    if owed:
      events.post(f)
    return
  {.cast(gcsafe).}:
    if bindingSubEnd.owed:
      events.post(f)

proc suppressReports*() =
  ## Lifecycle thread, before `_MODULE_destroy` [SPEC INTERFACE l.1949-1954
  ## (M5)]: no subscription-end report of the binding begins from now on, and
  ## one running returns first.
  {.cast(gcsafe).}:
    bindingSubEnd.suppress()
  events.awaitIdle()

proc closeBindingCallouts*() =
  ## [G1112] Lifecycle thread, at the release, once `_MODULE_destroy` returned
  ## (or `_MODULE_init` failed without a context): no event handler,
  ## subscription-end report or completion of the binding begins after this.
  ## A delivery is still acknowledged (`rc_delivered`).
  withLock subLock:
    bs.subsClosed = true
  withLock callLock:
    bs.callsClosed = true

proc awaitCallbacks*() =
  ## Lifecycle thread, at the release, before `_MODULE_destroy` (DECISIONS
  ## G267; INTERFACE l.1434, l.1484, l.1955): every event handler and
  ## completion the Runtime handed over has returned, as the Runtime waits
  ## for a direct module's (`engine.releaseRealization`). The main thread keeps
  ## serving their Runtime Control calls meanwhile; a callback that never
  ## returns leaves the release to the stop deadline, which ends the host.
  ## The binding's subscription-end reports not begun are suppressed first
  ## (M5).
  suppressReports()
  completions.awaitIdle()
  awaitConsumer()

proc stopBinding*() =
  ## At a graceful exit: the workers are joined.
  events.stopPool()
  completions.stopPool()
