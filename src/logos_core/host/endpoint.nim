## A hosted provider's endpoint, in the Module Host (Tier 4b step 4b-3, part
## 4b-3.2; plan §2.7 [Rev R14, R16, R19]; DECISIONS G267, G273, G274) [IMPL].
##
## Payloads go between the consumer's process and this one directly; the
## Runtime stays on the control path (the owner's direct layout, 2026-11-14).
##
## - **The loop.** The host serves the listener the Runtime made and handed
##   over as fd 4 (RUN-0200, TRN-0184) with the transport loop the Runtime
##   runs for a direct provider, from the module's own primary contract. It
##   binds nothing (LDR-0146). `initialized` is sent only once the loop
##   listens; a listener that cannot be served ends the initialization
##   (TRN-0186). The loop frames each Request and resolves it under the
##   session's contract and access (METHOD_NOT_FOUND, NOT_AUTHORISED).
## - **The Runtime decides.** The loop's session events go to the Runtime on
##   lane 2 without any payload: it judges each Hello, admits each call
##   (`admit_verdict`), subscription and delivery, and keeps the sessions.
##   Its orders and verdicts reach the loop in the order given, through one
##   ordering thread that waits while the loop's output budget is full.
## - **Calls.** A Request's params stay here (`HostInv`). A refused one is
##   answered here, its params checked first when the refusal is NOT_READY
##   (RUNTIME l.1828, l.1832). An admitted one runs on a dispatch worker: its params are checked
##   under the session's selected contract (`selected.nim`, with the
##   Runtime's own `callcheck`), the provider runs with an invocation context
##   made from the verdict (its caller is the consumer the Runtime names), its
##   status is checked as on the direct path (INTERFACE l.3306-3311) and its response against
##   the schema, and the loop commits the Response. `logos.schema` is answered
##   by the loop from the selected contract once its request checks.
## - **Commit (K38 interim, G273).** Each Request has one Response: the
##   first of the host's own and the Runtime's (`io_respond`) to reach the
##   loop; a Cancel the loop committed, a closed session, or an order that
##   terminates the session (`io_terminate`, P5 Q3 (a)) ends it too, and a
##   CANCELLED the Runtime's cancel caused is not committed (P5 d4).
##   `call_ended` reports whether the host's success was committed, with the
##   request and response commitments only where the admission asks to retain
##   them (G274; IFC-0581). A deferred call (INTERFACE §2.9.2) reports once
##   its execution is released. The Runtime then releases the Request's slot,
##   as for an endpoint it serves.
## - **Scoped events.** `publish` on the invocation context asks the Runtime
##   about the destination (`scoped_check`), checks the payload here, asks for
##   the delivery (`scoped_admit`), has the loop write the Event and waits for
##   the verdict (`scoped_done`), so the Event is committed before the
##   Response, which waits for every publication still pending (R19).
## - **Release [R13].** No new connection is accepted, every admitted call
##   ends, the loop stops (closing its sessions), and only then is the
##   context destroyed.

{.push raises: [], gcsafe.}

import std/[atomics, locks, os, strutils]
import results
import logos_sdk_common/cbor
import logos_sdk_common/abi/[checks, cstatus, types]
import logos_sdk_common/base/[perthread, wipe]
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, outcome, surface]
import ../transport/io/api except decodeMessage
import ../transport/io/[loop, sock]
import ../runtime/[carrier, entryframe, hostio, native, servedroots]
import ./[dispatchcount, selected, state, steptrace]

const
  MaxDispatchWorkers = 64 ## [IMPL] as the Runtime's call workers
  MaxSystemWorkers = 4
    ## [IMPL; DECISIONS G504; PKG-0559] dedicated host workers for system-service
    ## calls and completions, outside the ordinary dispatch pool
  BusyStepMs = 1 ## [IMPL] between offers of a command the loop has no room for

type
  ServeState = enum
    ssNone
    ssWaiting
    ssListening
    ssFailed

  HostInv = object
    ## One dispatched Request, from the loop's report until it ends: its
    ## params and, once admitted, its invocation context and, for a deferred
    ## provider, its invocation, kept until execution is released.
    inv: LogosProviderInvocation ## first: the provider's pointer is this object's
    context: LogosInvocationContext
    member: Member ## [G1110] whose endpoint dispatched it
    conn, request: uint64 ## the loop's numbers
    introspection: bool
    methodName: cstring
    params: ptr UncheckedArray[uint8]
    paramsLen: int
    # Under `sv.lock`:
    admitted: bool
    answered: bool ## a Response is committed, or none can be any more
    committedOk: bool ## the host's own success was committed
    # Set before the call runs:
    call: uint64 ## the Runtime's number
    root: Digest ## the session's selected contract
    retainRequest, retainResponse: bool
    consumer: FixedText
    consumerRuntime: FixedText
      ## [G414] a forwarded consumer's Runtime, from the verdict; empty: this
      ## Runtime's (`sv.runtimeId`)
    system: bool
      ## [G492; RUNTIME l.835] admitted on a system-service session: the
      ## caller view is LOGOS_CALLER_SYSTEM_SERVICE, with no module
    hasAdmission: bool
      ## [SPEC RUNTIME §4.1] admitted with an Open Admission caller reference
    admissionTargetRuntime: FixedText
    admissionId: array[32, byte]
    requestRoot, responseRoot: Opt[PayloadCommitment]
    cancelled: Atomic[bool]
    deferred: bool
    lock: Lock
    entries: int
      ## deferred: `submit`, a completion, a context operation or `request_cancel`
    publishing: int ## scoped publications not yet answered
    completed, released, submitReturned, cancelKnown, cancelNotified: bool
    # Set once by `completeOp` before posting `jkComplete` (Piece (b), G504):
    completionOk: bool
    completionBytes: ptr UncheckedArray[uint8]
    completionLen: int
    completionCode: ErrorCode
    completionHasMsg: bool
    completionMsg: ptr UncheckedArray[uint8]
    completionMsgLen: int
    completionHasDetail: bool
    completionDetail: ptr UncheckedArray[uint8]
    completionDetailLen: int
    next: ptr HostInv

  JobKind = enum
    jkAdmit ## run an admitted call (`runAdmitted`)
    jkCancelHook ## run a deferred call's `request_cancel`
    jkComplete ## finish a deferred call off the module thread (Piece (b), G504)
    jkQuit ## [G1112] the worker ends (the kit's return mode)

  Job = object
    inv: int ## a `ptr HostInv`; the workers end with the process
    kind: JobKind

  PoolKind = enum
    pkCalls ## the Runtime's calls
    pkSystemCalls ## [DECISIONS G504; PKG-0559] system-service calls
    pkAfter
      ## [DECISIONS G732] completions and `request_cancel` of the Runtime's
      ## calls, which never wait for a worker inside provider code
    pkSystemAfter ## the same, of system-service calls

  DispatchPool = object
    member: Member ## [G1110]
    ch: Channel[Job]
    lock: Lock
    counts: DispatchCounts
      ## [DECISIONS I146] every job claimed at its post, under `lock`

  Served = object
    loop: Loop
    users: Atomic[int] ## [G1112] submits inside the loop now (`loopSubmit`)
    stopping: Atomic[bool] ## [G1112] `closeLoop` began: no submit enters
    lock: Lock
    cond: Cond
    serve: ServeState
    wanted, listened: int
      ## [G492] the listeners `serveEndpoint` submitted, and those listening
    system: bool ## [G492] the system-service listener (fd 6) is served too
    serveError: array[512, char]
    serveErrorLen: int
    stopped: bool ## `evStopped` came
    runtimeId: FixedText
    module: ptr LogosModuleContext
    dispatch: ModuleDispatchFn
    free: ModuleFreeFn
    asyncApi: ptr LogosAsyncProviderApi
    access: pointer ## the instance's invocation-access state
    calls: ptr HostInv ## under `lock`
    running: int ## admitted calls not yet ended, under `lock`
    orders: Channel[seq[byte]] ## lane-2 orders for the ordering thread
    submitter: Thread[Member]
    submitterMade: bool
      ## `submitter` was started (lifecycle thread): a failed serve may leave
      ## none to join
    pools: array[PoolKind, DispatchPool]
    threads: array[PoolKind, array[MaxDispatchWorkers, Thread[ptr DispatchPool]]]

  EndpointState = object ## [G1110] One member's endpoint.
    sv: ptr Served
      ## Set on the lifecycle thread; the threads `serveEndpoint` starts read it.
    lock: Lock ## of `stopAsked`, and of every change of `serving`
    serving: Atomic[ptr Served]
      ## [IMPL] `sv` from the moment its queue takes orders, for the main thread
      ## (`order`), which was running before it was set. Nothing else in this
      ## process orders the two, so the store releases and `order`'s load
      ## acquires. Nil before that, and again after a serve that failed. It stays
      ## set when a member that served has stopped: what still comes for it is
      ## queued, and nobody reads it.
    stopAsked: bool
      ## [IMPL-DECISION G1432] The Runtime ended the endpoint before the module
      ## served it: `serveEndpoint` puts that order first in the queue.

template ep(): ptr EndpointState =
  part(EndpointState, mpEndpoint)

template sv(): untyped =
  ep.sv

template serving(): untyped =
  ep.serving

# The loop -----------------------------------------------------------------------------

proc loopSubmit(cmd: var IoCommand): SubmitResult =
  ## [G1112] `trySubmit` on the member's loop, guarded as the Runtime's port
  ## (`runtime/tport.nim`): a call counts itself in `users` and checks
  ## `stopping` before it touches the loop, which `closeLoop` stops only once
  ## no call is inside. A module's own thread may publish until
  ## `_MODULE_destroy` returns, after `stopServing`.
  discard sv.users.fetchAdd(1)
  if sv.stopping.load or sv.loop == nil:
    discard sv.users.fetchSub(1)
    return sbStopped
  result = sv.loop.trySubmit(cmd)
  discard sv.users.fetchSub(1)

proc closeLoop() =
  ## [G1112] Lifecycle thread: stops the loop once no submit is inside; later
  ## ones get `sbStopped`, and a second close does nothing.
  if sv.stopping.exchange(true):
    return
  while sv.users.load > 0:
    sleep(1)
  if sv.loop != nil:
    sv.loop.stopTransport()
    sv.loop = nil

# Requests ------------------------------------------------------------------------------

proc copyOut(b: openArray[byte]): ptr UncheckedArray[uint8] =
  if b.len == 0:
    return nil
  result = cast[ptr UncheckedArray[uint8]](allocShared(b.len))
  copyMem(result, unsafeAddr b[0], b.len)

proc copyOutStr(s: string): ptr UncheckedArray[uint8] =
  if s.len == 0:
    return nil
  result = cast[ptr UncheckedArray[uint8]](allocShared(s.len))
  copyMem(result, unsafeAddr s[0], s.len)

proc shared(s: string): cstring =
  result = cast[cstring](allocShared0(s.len + 1))
  if s.len > 0:
    copyMem(result, unsafeAddr s[0], s.len)

proc paramsOf(d: ptr HostInv): seq[byte] =
  ## A copy of the params, which the caller wipes [DECISIONS G276].
  if d.params == nil:
    return
  result = newSeq[byte](d.paramsLen)
  copyMem(addr result[0], d.params, d.paramsLen)

proc findLocked(conn, request: uint64): ptr HostInv =
  var p = sv.calls
  while p != nil:
    if p.conn == conn and p.request == request:
      return p
    p = p.next
  nil

proc unlinkLocked(d: ptr HostInv) =
  var p = addr sv.calls
  while p[] != nil:
    if p[] == d:
      p[] = d.next
      return
    p = addr p[].next

proc freeInv(d: ptr HostInv) =
  if d.methodName != nil:
    deallocShared(d.methodName)
  freeWiped(d.params, d.paramsLen) # [DECISIONS G276]
  freeWiped(d.completionBytes, d.completionLen)
  freeWiped(d.completionMsg, d.completionMsgLen)
  freeWiped(d.completionDetail, d.completionDetailLen)
  deinitLock(d.lock)
  # [DECISIONS G276] Its commitments: a marked side's value root is the
  # payload's own (TRANSPORT §4.1); plain digests, zeroed in place.
  secureZero(addr d.requestRoot, sizeof(d.requestRoot))
  secureZero(addr d.responseRoot, sizeof(d.responseRoot))
  freeShared(d)

proc newInv(ev: IoEvent) =
  ## I/O thread: a Request the loop dispatched, kept until it ends.
  let d = createShared(HostInv)
  d.member = currentMember()
  initLock(d.lock)
  d.conn = ev.conn
  d.request = ev.requestId
  d.introspection = ev.introspection
  d.methodName = shared(ev.methodName)
  d.params = copyOut(ev.params)
  d.paramsLen = ev.params.len
  d.deferred = sv.asyncApi != nil
  withLock sv.lock:
    d.next = sv.calls
    sv.calls = d

proc endedBySession(conn: uint64, request: Opt[uint64]) =
  ## I/O thread: the loop committed CANCELLED to `request` (a Cancel), or the
  ## session closed (none): nothing more is committed for them. Those never
  ## admitted are dropped; the Runtime's verdict on one finds nothing.
  var gone: seq[ptr HostInv]
  withLock sv.lock:
    var p = sv.calls
    while p != nil:
      let next = p.next
      if p.conn == conn and (request.isNone or p.request == request.get):
        p.answered = true
        if not p.admitted:
          unlinkLocked(p)
          gone.add(p)
      p = next
  for d in gone:
    freeInv(d)

# Committing ----------------------------------------------------------------------------

proc commit(d: ptr HostInv, cmd: var IoCommand, success: bool) =
  ## [K38 interim] The Request's Response, unless one is committed already.
  ## A full output budget is waited for, holding nothing.
  while true:
    var busy = false
    withLock sv.lock:
      if d.answered:
        return
      let r = loopSubmit(cmd)
      if r == sbBusy:
        busy = true
      else:
        d.answered = true
        d.committedOk = success and r == sbOk
    if not busy:
      return
    sleep(BusyStepMs)

proc respond(
    d: ptr HostInv, r: var Result[seq[byte], InvocationFailure], workEnded: bool
) =
  ## [DECISIONS G276] The outcome moves into the command; what the loop did not
  ## take, and `r`, are wiped.
  let ok = r.isOk
  if not ok and r.error.code == ecCancelled and d.cancelled.load:
    # [SPEC RUNTIME l.1271; INTERFACE l.2024; P5 d4] The Runtime's cancel of a
    # call whose Request is still open is its route's or consumer's end (the
    # loop commits a consumer's Cancel itself): a CANCELLED that end caused
    # is not the caller's, so nothing is committed and the session's end
    # fails the Request TRANSPORT_ERROR at its consumer.
    withLock sv.lock:
      d.answered = true
    wipe(r)
    return
  var cmd = IoCommand(
    conn: d.conn,
    kind: IoCommandKind.cmdRespond,
    requestId: d.request,
    outcome:
      if ok:
        CallOutcome(ok: true, result: move r.get)
      else:
        CallOutcome(ok: false, failure: r.error),
    workEnded: workEnded,
    system: d.system,
  )
  d.commit(cmd, ok)
  wipe(cmd)
  wipe(r)

proc fail(d: ptr HostInv, f: InvocationFailure) =
  var r = Result[seq[byte], InvocationFailure].err(f)
  d.respond(r, workEnded = true)

proc ended(d: ptr HostInv) =
  ## An admitted call's last step: the Runtime learns what was committed and
  ## the release stops waiting for it.
  var m = LcnCarrierCallEnded(call: d.call)
  withLock sv.lock:
    m.succeeded = d.committedOk
    unlinkLocked(d)
  if d.retainRequest and d.requestRoot.isSome:
    m.request = Opt.some(toCarrier(d.requestRoot.get))
  if d.retainResponse and d.responseRoot.isSome:
    m.response = Opt.some(toCarrier(d.responseRoot.get))
  send(toMessage(m))
  freeInv(d)
  withLock sv.lock:
    dec sv.running
    broadcast(sv.cond)

# The invocation context -------------------------------------------------------------------

proc enter(d: ptr HostInv): bool =
  ## [SPEC INTERFACE l.2096-2100, l.2136-2137] A context operation of a deferred
  ## invocation is admitted until execution is released.
  if not d.deferred:
    return true
  withLock d.lock:
    if d.released:
      return false
    inc d.entries
  true

proc leave(d: ptr HostInv)

proc callerOp(
    invocation: ptr LogosInvocationContext, outCaller: ptr LogosCallerView
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.9.3; RUNTIME l.833-837] The route's consumer, as the
  ## Runtime named it in its verdict. [G492; RUNTIME l.835] On a
  ## system-service session, the system service, with no module.
  bindingEnter()
  if invocation == nil or outCaller == nil:
    return status(ecInvalidParams, "null caller output")
  let d = cast[ptr HostInv](invocation.state)
  enterLive(d.member):
    return status(ecNotReady, "the module instance is released")
  if not d.enter():
    return status(ecModule, "the invocation was released")
  outCaller[] =
    if d.system:
      LogosCallerView(
        kind: CallerSystemService,
        value: LogosCallerValue(systemService: sv.runtimeId.utf8View),
      )
    elif d.hasAdmission:
      LogosCallerView(
        kind: CallerAdmission,
        value: LogosCallerValue(
          admission: LogosCallerAdmission(
            targetRuntime: d.admissionTargetRuntime.utf8View, admissionId: d.admissionId
          )
        ),
      )
    else:
      LogosCallerView(
        kind: CallerModule,
        value: LogosCallerValue(
          module: LogosCallerModule(
            runtimeInstanceId:
              if ($d.consumerRuntime).len > 0:
                d.consumerRuntime.utf8View
              else:
                sv.runtimeId.utf8View,
            moduleInstanceId: d.consumer.utf8View,
          )
        ),
      )
  if d.deferred:
    d.leave()
  LogosResult()

proc isCancelledOp(invocation: ptr LogosInvocationContext): bool {.cdecl.} =
  ## [SPEC INTERFACE l.2102] Sticky, from `call_cancel`.
  bindingEnter()
  if invocation == nil:
    return false
  let d = cast[ptr HostInv](invocation.state)
  enterLive(d.member):
    return true
  if not d.enter():
    return true
  result = d.cancelled.load
  if d.deferred:
    d.leave()

proc submitWaiting(cmd: var IoCommand): SubmitResult =
  ## [SPEC TRANSPORT §5.2 l.794-795; D3 (a)] Waits while the output budget is
  ## full, with no finite bound; ends once the loop is stopping.
  while true:
    result = loopSubmit(cmd)
    if result != sbBusy:
      return
    sleep(BusyStepMs)

proc scopedPublish(
    d: ptr HostInv, eventName: cstring, data: openArray[byte]
): LogosResult =
  ## [SPEC INTERFACE l.2148-2161; RUNTIME §7.3.1] In a direct invocation's
  ## order (`events.scopedOverSession`): a malformed name or payload is
  ## INVALID_PARAMS; an event outside the selected contract, the route's
  ## scope or a revoked route NOT_AUTHORISED; a payload that is not a value of
  ## the event's type INVALID_PARAMS; a closed destination NOT_READY; then the
  ## session's verdict on the Event.
  let name = checkEventName(eventName).valueOr:
    return status(error)
  if data.len == 0:
    return status(ecInvalidParams, "an event payload is one CBOR map")
  let sel = selectedFor(d.root).valueOr:
    return status(ecModule, "the selected contract cannot be loaded")
  if not sel.boundary.knowsEvent(name):
    return status(ecNotAuthorised, name & " is not an event of the selected contract")
  var event = newSeq[byte](name.len)
  for i, c in name:
    event[i] = byte(c)
  let id = nextId()
  let first =
    request(toMessage(LcnCarrierScopedCheck(id: id, call: d.call, event: event)), id)
  if first.failed:
    return status(failureOf(first))
  let checked = sel.checkEvent(name, data)
  if checked.isErr:
    return status(checked.error)
  if not first.ready:
    return status(ecNotReady, "the invocation's destination is closed")
  let id2 = nextId()
  let admitted =
    request(toMessage(LcnCarrierScopedAdmit(id: id2, call: d.call, event: name)), id2)
  if admitted.failed:
    return status(failureOf(admitted))
  if not admitted.hasTag:
    return LogosResult() # the subscriber's own decisions skipped it
  var cmd = IoCommand(
    conn: d.conn,
    kind: IoCommandKind.cmdPublishScoped,
    pubRequest: d.request,
    pubTag: admitted.tag,
    event: name,
    data: @data,
    tooLarge: tlReport,
  )
  let sent = submitWaiting(cmd)
  let id3 = nextId()
  let verdict = request(
    toMessage(
      LcnCarrierScopedDone(
        id: id3, call: d.call, tag: admitted.tag, abandon: sent != sbOk
      )
    ),
    id3,
  )
  if verdict.failed:
    return status(failureOf(verdict))
  LogosResult()

proc publishOp(
    invocation: ptr LogosInvocationContext,
    eventName: cstring,
    data: ptr UncheckedArray[uint8],
    dataLen: csize_t,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE l.2148-2161] The invocation's scoped publication; its
  ## call's Response waits for it (R19).
  bindingEnter()
  if invocation == nil:
    return status(ecInvalidParams, "a null invocation context")
  if data == nil and dataLen > 0:
    return status(ecInvalidParams, "null event data with a length")
  let d = cast[ptr HostInv](invocation.state)
  enterLive(d.member):
    return status(ecNotReady, "the module instance is released")
  if not d.enter():
    return status(ecNotReady, "the invocation was released")
  withLock d.lock:
    inc d.publishing
  let bytes = (if data == nil: newSeq[byte]() else: view(data, dataLen))
  result = d.scopedPublish(eventName, bytes)
  withLock d.lock:
    dec d.publishing
  if d.deferred:
    d.leave()

var contextVtable = LogosInvocationContextVtable(
  abiVersion: InvocationContextAbiVersion,
  structSize: csize_t(sizeof(LogosInvocationContextVtable)),
  caller: callerOp,
  isCancelled: isCancelledOp,
  publish: publishOp,
)

# Calls ---------------------------------------------------------------------------------------

proc finished(d: ptr HostInv, outcome: sink Result[seq[byte], InvocationFailure]) =
  ## [SPEC RUNTIME §4.1 l.790-791; R19] The provider's result, checked against
  ## the schema, committed once its scoped publications are answered.
  var r = outcome
  if r.isOk:
    var trail: CallTrail
    let sel = selectedFor(d.root)
    let checked =
      if sel.isErr:
        Result[void, InvocationFailure].err(
          failure(ecModule, "the selected contract cannot be loaded")
        )
      else:
        sel.get.checkResponse($d.methodName, r.get, trail)
    if checked.isErr:
      wipe(r) # [DECISIONS G276]
      r = Result[seq[byte], InvocationFailure].err(checked.error)
    d.responseRoot = trail.response
  while true:
    var pending: int
    withLock d.lock:
      pending = d.publishing
    if pending == 0:
      break
    sleep(BusyStepMs)
  d.respond(r, workEnded = not d.deferred)

proc leave(d: ptr HostInv) =
  ## A deferred invocation's entry returned; the last one after its release
  ## ends it.
  var last = false
  withLock d.lock:
    dec d.entries
    last = d.entries == 0 and d.released
  if last:
    d.ended()

proc runSync(d: ptr HostInv) =
  ## [SPEC INTERFACE l.1969-1973] `_MODULE_dispatch` with the context current;
  ## the status checked as on the direct path (l.3306-3311, in this process),
  ## the buffer copied and freed at once.
  var buf: ptr UncheckedArray[uint8] = nil
  var len: csize_t = 0
  var f = Frame(context: addr d.context, access: sv.access)
  push(f)
  let r = sv.dispatch(
    sv.module, d.methodName, d.params, csize_t(d.paramsLen), addr buf, addr len
  )
  pop(f)
  # [DECISIONS G276] The provider's text and bytes are copied once, then the
  # copies are wiped where they end (`respond`); its buffer is its own to wipe.
  var outcome = block:
    var checked =
      checkOutcome(r, bufferShape(buf, len)).providerChecked(d.cancelled.load)
    if checked.isErr:
      if transfersBuffer(r, buf):
        sv.free(sv.module, buf)
      Result[seq[byte], InvocationFailure].err(takeFailure(checked))
    else:
      var bytes: seq[byte]
      if len <= csize_t(high(int)):
        bytes = view(buf, len)
      sv.free(sv.module, buf)
      if bytes.len == 0:
        Result[seq[byte], InvocationFailure].err(
          failure(ecModule, "the provider's response is too long")
        )
      else:
        Result[seq[byte], InvocationFailure].ok(move bytes)
  d.finished(move outcome)
  d.ended()

proc releaseOwner(o: LogosResponseOwner) =
  if not o.release.isNil:
    o.release(o.state)

proc post(system: bool, j: Job)

proc setCompletionFailure(d: ptr HostInv, f: var InvocationFailure) =
  d.completionOk = false
  d.completionCode = f.code
  if f.message.isSome:
    d.completionHasMsg = true
    d.completionMsg = copyOutStr(f.message.get)
    d.completionMsgLen = f.message.get.len
  if f.detail.isSome:
    d.completionHasDetail = true
    d.completionDetail = copyOut(f.detail.get)
    d.completionDetailLen = f.detail.get.len
  wipe(f) # [DECISIONS G276]

proc takeCompletion(d: ptr HostInv): Result[seq[byte], InvocationFailure] =
  if d.completionOk:
    var bytes = newSeq[byte](d.completionLen)
    if d.completionLen > 0 and d.completionBytes != nil:
      copyMem(addr bytes[0], d.completionBytes, d.completionLen)
    freeWiped(d.completionBytes, d.completionLen) # [DECISIONS G276]
    d.completionBytes = nil
    d.completionLen = 0
    return ok(move bytes)
  var f = InvocationFailure(code: d.completionCode)
  if d.completionHasMsg:
    var msg = newString(d.completionMsgLen)
    if d.completionMsgLen > 0 and d.completionMsg != nil:
      copyMem(addr msg[0], d.completionMsg, d.completionMsgLen)
    freeWiped(d.completionMsg, d.completionMsgLen) # [DECISIONS G276]
    d.completionMsg = nil
    d.completionMsgLen = 0
    f.message = Opt.some(move msg)
  if d.completionHasDetail:
    var det = newSeq[byte](d.completionDetailLen)
    if d.completionDetailLen > 0 and d.completionDetail != nil:
      copyMem(addr det[0], d.completionDetail, d.completionDetailLen)
    freeWiped(d.completionDetail, d.completionDetailLen) # [DECISIONS G276]
    d.completionDetail = nil
    d.completionDetailLen = 0
    f.detail = Opt.some(move det)
  err(move f)

proc runComplete(d: ptr HostInv) =
  ## Host worker: Piece (b) off the module thread [DECISIONS G504; PKG-0559].
  ## Checks the response against the schema, waits for any pending scoped
  ## publications, commits the Response, and leaves the invocation entry.
  var outcome = d.takeCompletion()
  d.finished(move outcome)
  d.leave()

proc completeOp(
    inv: ptr LogosProviderInvocation,
    res: LogosResult,
    response: ptr UncheckedArray[uint8],
    len: csize_t,
    owner: LogosResponseOwner,
) {.cdecl.} =
  ## [SPEC INTERFACE §2.9.2, l.2085-2094; DECISIONS G504; PKG-0559] The
  ## provider's one completion, from any thread. Copies the outcome bytes into
  ## shared memory, releases `owner`, and hands schema checking and output
  ## commit to a host worker so a stalled output budget never blocks the
  ## provider's thread.
  bindingEnter()
  if inv == nil:
    return
  let d = cast[ptr HostInv](inv)
  enterLive(d.member):
    releaseOwner(owner)
    return
  var first = false
  withLock d.lock:
    if not d.completed and not d.released:
      d.completed = true
      first = true
      inc d.entries
  if not first:
    releaseOwner(owner)
    return
  # [SPEC INTERFACE l.3306-3311] the invocation's own cancellation flag
  var checked = checkOutcome(res, completionShape(response, len, owner)).providerChecked(
      d.cancelled.load
    )
  if checked.isErr:
    if ownerValid(owner):
      releaseOwner(owner)
    var f = takeFailure(checked)
    d.setCompletionFailure(f)
  elif len > 0 and len <= csize_t(high(int)):
    let n = int(len)
    let p = cast[ptr UncheckedArray[uint8]](allocShared(n))
    copyMem(p, response, n)
    releaseOwner(owner)
    d.completionOk = true
    d.completionBytes = p
    d.completionLen = n
  else:
    releaseOwner(owner)
    var f = failure(ecModule, "the provider's response is too long")
    d.setCompletionFailure(f)
  post(d.system, Job(inv: cast[int](d), kind: jkComplete))

proc executionReleaseOp(inv: ptr LogosProviderInvocation) {.cdecl.} =
  ## [SPEC INTERFACE l.2096-2100] The provider is done with the invocation; a
  ## release before its completion fails the call.
  bindingEnter()
  if inv == nil:
    return
  let d = cast[ptr HostInv](inv)
  enterLive(d.member):
    return
  var early, last = false
  withLock d.lock:
    if d.released:
      return
    d.released = true
    early = not d.completed
    d.completed = true
    last = d.entries == 0
  if early:
    d.fail(
      failure(ecModule, "the provider released the invocation without completing it")
    )
  if last:
    d.ended()

proc hookDueLocked(d: ptr HostInv): bool =
  ## [SPEC INTERFACE l.2102-2109] One `request_cancel` once cancellation is
  ## known and `submit` returned, unless execution was released.
  if d.cancelKnown and d.submitReturned and not d.cancelNotified and not d.released and
      not sv.asyncApi.requestCancel.isNil:
    d.cancelNotified = true
    inc d.entries
    return true
  false

proc runCancelHook(d: ptr HostInv) =
  var f = Frame(context: addr d.context, access: sv.access)
  push(f)
  sv.asyncApi.requestCancel(sv.module, addr d.inv)
  pop(f)
  d.leave()

proc runDeferred(d: ptr HostInv) =
  ## [SPEC INTERFACE §2.9.2] `submit` with the context current (l.2125-2126).
  d.inv = LogosProviderInvocation(
    abiVersion: AsyncProviderAbiVersion,
    structSize: csize_t(sizeof(LogosProviderInvocation)),
    `method`: d.methodName,
    paramsCbor: d.params,
    paramsCborLen: csize_t(d.paramsLen),
    context: addr d.context,
    complete: completeOp,
    executionRelease: executionReleaseOp,
  )
  withLock d.lock:
    d.entries = 1 # `submit`
  var f = Frame(context: addr d.context, access: sv.access)
  push(f)
  sv.asyncApi.submit(sv.module, addr d.inv)
  pop(f)
  var hook = false
  withLock d.lock:
    d.submitReturned = true
    hook = d.hookDueLocked()
  if hook:
    d.runCancelHook()
  d.leave()

proc runAdmitted(d: ptr HostInv) =
  ## A dispatch worker: [plan §2.7 step 2; RUN-0815] the params checked under
  ## the session's selected contract, then the provider run, or `logos.schema`
  ## answered.
  var trail: CallTrail
  let sel = selectedFor(d.root)
  if sel.isErr:
    d.fail(failure(ecModule, "the selected contract cannot be loaded"))
    d.ended()
    return
  if d.introspection:
    # [SPEC INTERFACE §5.1; TRANSPORT §8.1; E3] The loop answers from the
    # selected contract; the record commits that answer.
    var params = d.paramsOf
    let r = introspect(sel.get, $d.methodName, params, schemaAnswer(d.root), trail)
    wipe(params)
    d.requestRoot = trail.request
    d.responseRoot = trail.response
    if r.isOk:
      var cmd = IoCommand(
        conn: d.conn, kind: IoCommandKind.cmdIntrospect, introspectId: d.request
      )
      d.commit(cmd, success = true)
    else:
      d.fail(r.error)
    d.ended()
    return
  var params = d.paramsOf
  let checked = checkRequest(sel.get, $d.methodName, params, trail)
  wipe(params)
  d.requestRoot = trail.request
  if checked.isErr:
    d.fail(checked.error)
    d.ended()
    return
  if sel.get.marked($d.methodName).request:
    wipe(checked.get) # [DECISIONS G276] validated; the provider reads the bytes
  d.context = LogosInvocationContext(vtable: addr contextVtable, state: d)
  if d.deferred:
    d.runDeferred()
  else:
    d.runSync()

proc poolLoop(p: ptr DispatchPool) =
  markHostThread()
  while true:
    var j: Job
    try:
      j = p.ch.recv()
    except Exception:
      return
    if j.kind == jkQuit:
      return
    let d = cast[ptr HostInv](j.inv)
    case j.kind
    of jkQuit:
      discard
    of jkAdmit:
      d.runAdmitted()
    of jkCancelHook:
      stepTrace("call " & $d.call & ": request_cancel runs")
      d.runCancelHook() # its entry was claimed when it was queued
    of jkComplete:
      d.runComplete() # its entry was claimed in `completeOp`
    # [DECISIONS I146] A job that waited with every worker busy is this
    # worker's next; otherwise it counts as idle.
    withLock p.lock:
      discard p.counts.finished()

proc poolMain(p: ptr DispatchPool) {.thread.} =
  enterMember(p.member)
  poolLoop(p)
  releasePerThread()

proc post(system: bool, j: Job) =
  ## Work for a dispatch worker; the pool grows while every worker is busy.
  ## [DECISIONS I146] The job is claimed here, under the lock: by an idle
  ## worker, by a new one whose thread index the claim takes, or at the cap
  ## as waiting for the next worker to finish. A worker that has not yet
  ## taken the job posted before it is no longer counted idle, and two posts
  ## never start the same thread.
  ## [DECISIONS G504; PKG-0559] System-service calls and completions have
  ## pools of their own, so stalled ordinary output waits never starve them.
  ## [SPEC INTERFACE l.2110 (IFC-0765); DECISIONS G732] So do completions
  ## and `request_cancel`, which need no ordinary provider-execution slot.
  let kind =
    if j.kind == jkAdmit:
      (if system: pkSystemCalls else: pkCalls)
    else:
      (if system: pkSystemAfter else: pkAfter)
  let p = addr sv.pools[kind]
  let cap = if system: MaxSystemWorkers else: MaxDispatchWorkers
  var claim: tuple[kind: DispatchClaim, index: int]
  withLock p.lock:
    claim = p.counts.claim(cap)
  if claim.kind == dcGrow:
    try:
      createThread(sv.threads[kind][claim.index], poolMain, p)
    except Exception:
      carrierLost("a dispatch worker cannot start")
  try:
    p.ch.send(j)
  except Exception:
    carrierLost("the dispatch queue failed")

# The Runtime's verdicts and orders ------------------------------------------------------

proc verdict(v: LcnCarrierAdmitVerdict) =
  ## Ordering thread: [plan §2.7 steps 2-4] the Runtime's decision on one
  ## dispatched Request.
  let root = digestOf(v.contract).valueOr:
    carrierLost("a verdict whose contract is not a digest")
  let hasAdmission = v.admission_target_runtime.isSome or v.admission_id.isSome
  if hasAdmission and (
    v.admission_target_runtime.isNone or v.admission_id.isNone or
    v.admission_id.get.len != 32
  ):
    carrierLost("an admission verdict with incomplete admission_reference")
  let callerKinds =
    (if v.consumer.isSome: 1 else: 0) + (if v.system.isSome: 1 else: 0) +
    (if hasAdmission: 1 else: 0)
  if v.failure.isNone and (v.call.isNone or callerKinds != 1):
    # [G492] Exactly one of consumer, system, or admission must be present.
    carrierLost(
      "an admission with no call, or not exactly one of consumer, system, and admission"
    )
  if v.consumer_runtime.isSome and v.consumer.isNone:
    carrierLost("a consumer Runtime with no consumer") # [G414]
  var d: ptr HostInv
  var answered = false
  withLock sv.lock:
    d = findLocked(v.conn, v.request)
    if d != nil and d.admitted:
      carrierLost("a second verdict on one Request")
    if d != nil:
      if v.failure.isSome:
        unlinkLocked(d)
        answered = d.answered
      else:
        d.admitted = true
        inc sv.running
  if v.failure.isSome:
    if d == nil:
      return # its session ended, or the Runtime answered it
    if not answered:
      # [SPEC RUNTIME l.1828, l.1832] A NOT_READY refusal is reported only once
      # the params validate.
      var params = d.paramsOf
      let f = notReadyAfter(
        selectedFor(root), $d.methodName, params, toInvocation(v.failure.get)
      )
      wipe(params)
      d.fail(f)
    freeInv(d)
    return
  if d == nil:
    # Answered or ended before the verdict: nothing runs.
    send(toMessage(LcnCarrierCallEnded(call: v.call.get, succeeded: false)))
    return
  d.call = v.call.get
  d.root = root
  if v.system.isSome:
    d.system = true
  elif hasAdmission:
    # [SPEC RUNTIME §9.3.9.1; INTERFACE §2.6] Gate LOGOS_CALLER_ADMISSION
    # delivery on the provider's validated `accepts_admission_reference: true`.
    if not selected.acceptsAdmissionReference():
      d.fail(
        failure(
          ecNotAuthorised,
          "the provider does not accept admission-scoped caller references",
        )
      )
      d.ended()
      return
    d.hasAdmission = true
    d.admissionTargetRuntime = fixed(v.admission_target_runtime.get)
    for i in 0 ..< 32:
      d.admissionId[i] = v.admission_id.get[i]
  else:
    d.consumer = fixed(v.consumer.get)
    if v.consumer_runtime.isSome:
      d.consumerRuntime = fixed(v.consumer_runtime.get)
  d.retainRequest = v.retain_request
  d.retainResponse = v.retain_response
  post(d.system, Job(inv: cast[int](d), kind: jkAdmit))

proc cancelCall(call: uint64) =
  ## Ordering thread: `call_cancel`. The flag is set here; a deferred call's
  ## `request_cancel` runs on a worker. One for a call no longer running is
  ## late and ignored.
  var hook: ptr HostInv
  withLock sv.lock:
    var p = sv.calls
    while p != nil:
      if p.admitted and p.call == call:
        p.cancelled.store(true)
        if p.deferred:
          withLock p.lock:
            p.cancelKnown = true
            if p.hookDueLocked():
              hook = p
        break
      p = p.next
  stepTrace("call_cancel " & $call & (if hook != nil: ": hook posted" else: ""))
  if hook != nil:
    post(hook.system, Job(inv: cast[int](hook), kind: jkCancelHook))

proc endedByTerminate(conn: uint64) =
  ## Ordering thread: [SPEC RUNTIME l.1212, l.1271; TRANSPORT l.979; P5 Q3 (a)]
  ## the session's termination is ordered, after which no Response reaches its
  ## consumer, who fails each admitted Request TRANSPORT_ERROR at the close;
  ## the Runtime answers none of them. Each admitted call on it is ended
  ## here, so a provider that returns later commits nothing and its call is
  ## not recorded as a success.
  withLock sv.lock:
    var p = sv.calls
    while p != nil:
      if p.conn == conn and p.admitted:
        p.answered = true
      p = p.next

proc runtimeAnswer(cmd: var IoCommand) =
  ## Ordering thread: [K38 interim] the Runtime's failure for a Request, which
  ## takes effect unless a Response is committed already. One never admitted
  ## ends here.
  var gone: ptr HostInv
  while true:
    var busy = false
    withLock sv.lock:
      let d = findLocked(cmd.conn, cmd.requestId)
      if d != nil and d.answered:
        return
      let r = loopSubmit(cmd)
      if r == sbBusy:
        busy = true
      elif d != nil:
        d.answered = true
        if not d.admitted:
          unlinkLocked(d)
          gone = d
    if not busy:
      break
    sleep(BusyStepMs)
  if gone != nil:
    freeInv(gone)

proc submitLoop() =
  ## The Runtime's orders and verdicts, applied in the order they came.
  while true:
    var f: seq[byte]
    try:
      f = sv.orders.recv()
    except Exception:
      return
    if f.len == 0:
      return
    let m = carrier.decodeMessage(f).valueOr:
      carrierLost("a lane-2 frame does not decode")
    case m.kind
    of LcnCarrierMessageKind.lcn_Carrier_admit_verdict:
      verdict(m.arm_lcn_Carrier_admit_verdict)
      continue
    of LcnCarrierMessageKind.lcn_Carrier_call_cancel:
      cancelCall(m.arm_lcn_Carrier_call_cancel.call)
      continue
    else:
      discard
    let c = toCommand(m).valueOr:
      carrierLost("a lane-2 order is malformed: " & error)
    if c.isNone:
      carrierLost("an unexpected lane-2 message: " & $m.kind)
    var cmd = c.get
    if cmd.kind == IoCommandKind.cmdRespond:
      runtimeAnswer(cmd)
      continue
    if cmd.kind == IoCommandKind.cmdTerminate and cmd.termPhase != tpBegin:
      endedByTerminate(cmd.conn)
    if cmd.kind == IoCommandKind.cmdStopServing and sv.system:
      # [G492] The Runtime stops both of a host's listeners together: its
      # provider instance left `ready`.
      var also =
        IoCommand(kind: IoCommandKind.cmdStopServing, stopEndpoint: HostSystemEndpoint)
      while loopSubmit(also) == sbBusy:
        sleep(BusyStepMs)
    if cmd.kind == IoCommandKind.cmdAdmit and cmd.verdict.kind == avEstablished:
      # [G394; synthesis §3] A session on an earlier contract takes its input
      # to the loop, which accepts the set at the first and keeps it
      # (`callee.boundaryFor`); the Runtime's verdict never carries one to a
      # host.
      cmd.verdict.earlier = earlierInputOf(cmd.verdict.binding.contract)
    while true:
      let r = loopSubmit(cmd)
      if r != sbBusy:
        break # `sbStopped`: the loop is ending, and its sessions with it
      sleep(BusyStepMs)

proc submitMain(m: Member) {.thread.} =
  enterMember(m)
  submitLoop()
  releasePerThread()

proc orderNotServing(f: seq[byte]): bool =
  ## Main thread: `f` came while nothing was served. False when serving began in
  ## the meantime: the queue takes `f` then.
  ##
  ## [IMPL-DECISION G1432] The Runtime made the endpoint before the module was
  ## loaded (RUN-0200), so it may end it at any time: the module is stopped while
  ## it starts, or its start failed. That is no error. It is noted under the lock
  ## under which `serveEndpoint` opens the queue, so no stop is lost between the
  ## two: a noted one is the queue's first, and each is applied as soon as the loop
  ## listens. Any other order needs a session, which only an endpoint that serves
  ## has: it ends this member, and no other member of a shared host.
  withLock ep.lock:
    if serving.load(moRelaxed) != nil:
      return false
    let m = carrier.decodeMessage(f)
    if m.isOk and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_io_stop_serving:
      ep.stopAsked = true
      return true
  memberCarrierLost("a lane-2 order for a module that serves nothing")
  true

proc order*(f: seq[byte]) =
  ## Main thread: one lane-2 order or verdict.
  if serving.load(moAcquire) == nil and orderNotServing(f):
    return
  try:
    sv.orders.send(f)
  except Exception:
    carrierLost("the order queue failed")

# The loop's events -------------------------------------------------------------------------

proc loopEvent(ev: sink IoEvent, ctx: pointer) {.nimcall, gcsafe, raises: [].} =
  ## I/O thread: the serve outcome is the host's; a dispatched Request's
  ## params stay here; every other event of the callee side goes to the
  ## Runtime as it came, with no payload. `ctx` is the member [G1110].
  memberScope(cast[Member](ctx))
  var ev = ev
  defer:
    wipe(ev) # [DECISIONS G276] the params are copied into the record
  case ev.kind
  of IoEventKind.evListening:
    withLock sv.lock:
      inc sv.listened
      if sv.serve == ssWaiting and sv.listened >= sv.wanted:
        sv.serve = ssListening
      broadcast(sv.cond)
  of IoEventKind.evServeFailed:
    withLock sv.lock:
      sv.serve = ssFailed
      let n = min(ev.serveError.len, sv.serveError.len)
      for i in 0 ..< n:
        sv.serveError[i] = ev.serveError[i]
      sv.serveErrorLen = n
      broadcast(sv.cond)
  of IoEventKind.evStopped:
    withLock sv.lock:
      sv.stopped = true
      broadcast(sv.cond)
  else:
    if ev.kind == IoEventKind.evDispatch:
      newInv(ev)
    elif ev.kind == IoEventKind.evStop:
      endedBySession(ev.conn, Opt.some(ev.stopId))
    elif ev.kind == IoEventKind.evClosed:
      endedBySession(ev.conn, Opt.none(uint64))
    let m = hostio.toMessage(ev)
    if m.isSome:
      send(m.get)

# Ordinary publications (lane 1, `rcbinding.nim`) ------------------------------------------

proc initEndpoint*() =
  ## Main thread, at startup: the current member's endpoint, serving nothing
  ## yet [G1110].
  let e = createShared(EndpointState)
  initLock(e.lock)
  currentMember().parts[mpEndpoint] = e

proc stopEndpointPools*() =
  ## [G1112] The kit's return mode, after `stopServing`: every dispatch worker
  ## ends and is joined.
  if sv == nil:
    return
  for kind in PoolKind:
    let p = addr sv.pools[kind]
    var n: int
    withLock p.lock:
      n = p.counts.count
    for _ in 0 ..< n:
      try:
        p.ch.send(Job(kind: jkQuit))
      except Exception:
        discard
    for i in 0 ..< n:
      joinThread(sv.threads[kind][i])

proc publishConn*(conn: uint64, name: string, data: seq[byte]): SubmitResult =
  ## [plan §2.7; E1; D3 (a), G165 (a)] An ordinary Event to one subscriber
  ## session the Runtime admitted: waits for the output budget with no finite
  ## bound; an Event over the subscriber's frame maximum closes it.
  if sv == nil:
    return sbStopped
  var cmd = IoCommand(
    conn: conn,
    kind: IoCommandKind.cmdPublishConn,
    event: name,
    data: data,
    tooLarge: tlClose,
  )
  submitWaiting(cmd)

# Serving ---------------------------------------------------------------------------------------

when defined(lcnTestHooks):
  import logos_sdk_common/base/testhooks
  testHooksMarker("host_endpoint")

  proc serveSeamForTests(at: string): bool =
    ## [IMPL] A test seam, `LCN_TEST_SERVE=<at>,<file>` (unset: none): when
    ## `serveEndpoint` comes to `at`, it creates `<file>` and waits until
    ## `<file>.go` exists, so that a case can bring an order at that moment (G1432;
    ## `test_module_host` H-29, H-30). True has the step fail: at `submit` the loop takes
    ## no listener, at `fail` it cannot serve it, at `thread` the order thread cannot start.
    let seam = getEnv("LCN_TEST_SERVE")
    if not seam.startsWith(at & ","):
      return false
    let marker = seam[at.len + 1 .. ^1]
    try:
      writeFile(marker, "")
    except IOError:
      discard
    while not fileExists(marker & ".go"):
      sleep(5)
    at in ["submit", "fail", "thread"]

proc notServing() =
  ## Lifecycle thread: the serve failed, and the queue has no reader.
  withLock ep.lock:
    serving.store(nil, moRelease)

proc serveEndpoint*(
    b: ref NativeBinding,
    context: ptr LogosModuleContext,
    access: pointer,
    module, path, runtimeId: string,
    transport: openArray[uint64],
    listener: cint,
    depth: int,
    system = Opt.none(tuple[path: string, listener: cint]),
): Result[void, string] =
  ## Lifecycle thread, after a successful `_MODULE_init`: the loop serves
  ## `listener` from the module's primary contract; returns once it listens.
  ## [TRN-0186] A listener that did not arrive is refused here.
  ## [G492; TRN-0330, TRN-0333] `system`: the marked Package Manager's
  ## system-service listener too, from the primary contract alone; the loop
  ## reports its Hellos as `HostSystemEndpoint`'s.
  ##
  ## [SPEC LOADER l.394-397 at 513c8faa; IMPL-DECISION G1432] An endpoint that the Runtime
  ## has ended already is served all the same, since a realization is active only once
  ## its host serves the listener. That order then ends it at once: from there on
  ## nothing listens, and the module's release follows.
  proc isListener(fd: cint): bool =
    var typ, domain, listening: cint
    sockInfo(fd, addr typ, addr domain, addr listening) == 0 and typ == SockStream and
      domain == AfUnix and listening != 0

  if not isListener(listener):
    return err("the listener is not a listening local stream socket")
  if system.isSome and not isListener(system.get.listener):
    return err("the system-service listener is not a listening local stream socket")
  let config = ?transportOf(transport)
  if runtimeId.len == 0 or runtimeId.len > TextCapacity:
    return err("the Runtime id is not valid")
  # [synthesis Q4; G394] The roots and the primary input the Runtime's own
  # endpoint takes (`servedroots`): an earlier contract is served, and its
  # input goes to the loop with each session that selects it (`submitLoop`).
  let served = ?servedContracts(b.contracts)
  # [DECISIONS I106] The contracts are kept already, before `_MODULE_init`
  # (`selected.keepProvider`).
  sv = createShared(Served)
  initLock(sv.lock)
  initCond(sv.cond)
  for p in sv.pools.mitems:
    p.member = currentMember()
    initLock(p.lock)
    p.ch.open()
  sv.orders.open()
  sv.runtimeId = fixed(runtimeId)
  sv.module = context
  sv.dispatch = b.dispatch
  sv.free = b.free
  sv.asyncApi = b.asyncApi
  sv.access = access
  sv.serve = ssWaiting
  sv.wanted = (if system.isSome: 2 else: 1)
  sv.system = system.isSome
  when defined(lcnTestHooks):
    discard serveSeamForTests("before")
  let stopServing = ?encode(toMessage(LcnCarrierIoStopServing()))
  withLock ep.lock:
    if ep.stopAsked:
      try:
        sv.orders.send(stopServing)
      except Exception:
        return err("the order queue failed")
    serving.store(sv, moRelease)
  when defined(lcnTestHooks):
    discard serveSeamForTests("begun")
  sv.loop = startTransport(config, loopEvent, cast[pointer](currentMember())).valueOr:
    notServing()
    return err(error)
  template giveUp(why: string) =
    ## The loop runs already, and may listen: it ends here, as the serve failed.
    notServing()
    closeLoop()
    return err(why)

  var cmd = IoCommand(
    kind: IoCommandKind.cmdServe,
    endpoint: HostEndpoint,
    listener: listener,
    served: CalleeEndpoint(endpoint: path, provider: module, contracts: served.roots),
    contract: served.primary,
  )
  if loopSubmit(cmd) != sbOk:
    giveUp("the transport loop did not take the listener")
  if system.isSome:
    var sys = IoCommand(
      kind: IoCommandKind.cmdServe,
      endpoint: HostSystemEndpoint,
      listener: system.get.listener,
      served: CalleeEndpoint(
        endpoint: system.get.path, provider: module, contracts: @[served.primary.root]
      ),
      contract: served.primary,
      serveSystem: true,
    )
    if loopSubmit(sys) != sbOk:
      giveUp("the transport loop did not take the system-service listener")
  when defined(lcnTestHooks):
    if serveSeamForTests("submit"):
      giveUp("the transport loop did not take the listener (a test)")
  var failed = ""
  withLock sv.lock:
    while sv.serve == ssWaiting:
      wait(sv.cond, sv.lock)
    if sv.serve == ssFailed:
      failed = newString(sv.serveErrorLen)
      for i in 0 ..< sv.serveErrorLen:
        failed[i] = sv.serveError[i]
  when defined(lcnTestHooks):
    if serveSeamForTests("fail"):
      failed = "a test asked for it"
  if failed.len > 0 or sv.serve != ssListening:
    giveUp("the listener cannot be served: " & failed)
  when defined(lcnTestHooks):
    if serveSeamForTests("thread"):
      giveUp("the order thread cannot start (a test)")
  try:
    createThread(sv.submitter, submitMain, currentMember())
  except Exception:
    giveUp("the order thread cannot start")
  sv.submitterMade = true
  ok()

proc stopServing*() =
  ## Lifecycle thread, at the release [R13]: no new connection, every
  ## admitted call ends, then the loop stops and its sessions close. Also in
  ## the return mode's teardown after a serve that failed: with no loop
  ## (`startTransport` failed) it does nothing, and an order thread never
  ## started is not joined.
  if sv == nil or sv.loop == nil or sv.stopping.load:
    return
  var cmd = IoCommand(kind: IoCommandKind.cmdStopServing, stopEndpoint: HostEndpoint)
  discard loopSubmit(cmd)
  if sv.system:
    var sys =
      IoCommand(kind: IoCommandKind.cmdStopServing, stopEndpoint: HostSystemEndpoint)
    discard loopSubmit(sys)
  withLock sv.lock:
    while sv.running > 0:
      wait(sv.cond, sv.lock)
  if sv.submitterMade:
    try:
      sv.orders.send(@[])
      joinThread(sv.submitter)
    except Exception:
      discard
  closeLoop() # [G1112] a second stop does nothing
  # [DECISIONS G276] Requests never admitted: their params go before the exit.
  var gone: seq[ptr HostInv]
  withLock sv.lock:
    var p = sv.calls
    while p != nil:
      gone.add(p)
      p = p.next
    sv.calls = nil
  for d in gone:
    freeInv(d)
