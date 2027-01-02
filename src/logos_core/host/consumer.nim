## A hosted consumer's route handles, in the Module Host (Tier 4b step 4b-3,
## part 4b-3.3; plan §2.8 [Rev R11, R15, R18]; DECISIONS G267) [IMPL].
##
## The owner's direct layout (2026-11-14): payloads go between this process
## and the provider's endpoint directly, and the Runtime stays on the control
## path. The handle's connection, its calls, subscriptions, prepared calls and
## end observer live here, and run 4b-2's caller half against the host's own
## transport loop; the Runtime decides every control step and keeps the
## handle's codes, its pin and its observer's registration (a hosted `Link`,
## `runtime/transported.nim`).
##
## - **Retained material (RUN-0174).** The binding's `establish_route` and
##   `renew_route` answers are read here before the module gets them as they
##   are: each route record with a local-transport `invocation` keeps
##   `{route → path, ticket}`, replacing an older one, whose ticket is wiped.
##   Nothing else of any answer is kept (RUN-0173, RUN-0175). The Runtime's
##   `route_ended` wipes a route's.
## - **Materialization (RUN-0177-RUN-0179).** After the direct binding's local
##   checks, the route's material is taken and the Runtime makes its §4.1
##   checks against its current state (`rc_materialize`, which says whether
##   there was material: none is NOT_AUTHORISED, K11). On a refusal the
##   material is put back, as the Runtime keeps a direct consumer's. Otherwise
##   the Runtime names the handle's link, the provider's peer uid (TRN-0187)
##   and module; the host's loop connects to the material's path, checks the
##   peer and sends the Hello with the ticket, which is wiped when the command
##   is built and in the command once it is queued (R18). The outcome goes to
##   the Runtime (`rc_link_result`), which answers as for a direct handle: a
##   peer that is not the expected identity fails the route first (K12, R15),
##   and a route that ended meanwhile gives its cause (K42).
## - **Operations.** Each call, subscribe, unsubscribe and `observe_end` is
##   admitted by the Runtime first (`rc_link_admit`), in a direct transported
##   handle's order (RUNTIME l.1261-1267); only then does it go on the
##   connection. A NOT_READY refusal validates the request first (RUNTIME
##   l.1828, l.1832). A
##   prepared call is admitted and sent from a worker once submitted; its
##   timeout, cancellation and first terminal decision are kept here as
##   `asynccall.nim` keeps them (INTERFACE l.2007-2046).
## - **Events (G178).** A subscription's Events are queued here and run on the
##   host's consumer workers, one handler at a time per subscription; each
##   Event's credit goes back once its handler returned (TRANSPORT l.790-801).
## - **Ends [R4, R11].** The Runtime's `route_ended` gives each of the route's
##   handles the route's cause and its first terminal cause; a revoked route
##   ends the calls still running, a sent one TRANSPORT_ERROR (RUNTIME
##   l.1271). The connection's own end is reported
##   (`rc_link_closed`), and the Runtime answers with the handle's first cause
##   (its route's when that came first, else TF-15's TRANSPORT_ERROR or the
##   provider's NOT_AUTHORISED). This replaces plan R11's `route_ended_ack`
##   and `route_cause`: the Runtime orders the two causes itself. An installed
##   observer runs once, on a worker, with the first cause.
## - **Release.** Subscriptions are abandoned, a running handler or observer on
##   another thread is waited for, the Runtime drops the pin and the
##   observer's registration (`rc_link_released`), and the connection closes
##   once no prepared call awaits its Response (IF l.1487).
## - **Per member (C1; DECISIONS G1110).** All of this is the current member's
##   (`ConsumerState`, `mpConsumer`), read through templates with the old
##   globals' names. Each member has its own copy of the route-handle vtable,
##   which names the member's handle: an entry finds its member from the
##   handle's vtable, checked against every member's copy before it is read,
##   so a released or foreign handle is still refused without reading it.

{.push raises: [], gcsafe.}

import std/[atomics, locks, monotimes, times]
from std/os import sleep
when defined(lcnTestHooks):
  from std/os import getEnv
import results
import logos_sdk_common/abi/[checks, cstatus, types]
import logos_sdk_common/base/[perthread, ptrset, wipe]
import logos_sdk_common/cbor/utf8
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, outcome, surface]
import ../transport/io/api except decodeMessage
import ../transport/io/loop
import ../transport/io/sock
import
  ../runtime/[callcheck, entryframe, firstfresh, hostio, subend],
  logos_sdk_common/contracts/rc_types
import ./[dispatchcount, state, steptrace]

const
  MaxWorkers = 16 ## [IMPL] consumer handlers, observers and completions at once
  TimerStepMs = 2 ## [IMPL] the longest wait between looks at prepared calls' deadlines
  BusyStepMs = 1

# Shared text and bytes ------------------------------------------------------------------

proc sharedText(s: string): cstring =
  result = cast[cstring](allocShared0(s.len + 1))
  for i, c in s:
    result[i] = c

proc sharedBytes(b: openArray[byte]): ptr UncheckedArray[uint8] =
  if b.len == 0:
    return nil
  result = cast[ptr UncheckedArray[uint8]](allocShared(b.len))
  copyMem(result, unsafeAddr b[0], b.len)

proc freeText(p: var cstring) =
  ## [DECISIONS G276] Zeroed, then released: a failure's text may be the
  ## provider's, and may quote a payload.
  if p != nil:
    secureZero(p, p.len)
    deallocShared(p)
    p = nil

proc freeBytes(p: var ptr UncheckedArray[uint8], n: int) =
  ## [DECISIONS G276] `n` bytes: zeroed, then released.
  if p != nil:
    freeWiped(p, n)
    p = nil

proc bytesOf(p: ptr UncheckedArray[uint8], n: int): seq[byte] =
  result = newSeq[byte](n)
  if n > 0:
    copyMem(addr result[0], p, n)

proc nameBytes(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i, c in s:
    result[i] = byte(c)

func codeOf(c: uint8): ErrorCode =
  errorCodeOf(c).get(ecModule)

func closedCodeOf(cause: CloseCause, code: ErrorCode): ErrorCode =
  ## [plan §2.6; TRANSPORT l.971-981; TF-15, G256; P3 ruling 5] As
  ## `transported.closedCode`: a session the provider terminated with
  ## ProtocolError NOT_AUTHORISED or NOT_READY reports that code; any other
  ## end is TRANSPORT_ERROR, never an inferred NOT_READY.
  if cause == ccPeerError and code in {ecNotAuthorised, ecNotReady}:
    code
  else:
    ecTransport

# Retained material (RUN-0174) ----------------------------------------------------------

type MaterialObj = object
  route: cstring
  path: cstring
  ticket: RouteTicket
  next: ptr MaterialObj

# Links ------------------------------------------------------------------------------------

type
  Outcome = object ## One wait's answer, filled by another thread under `cl`.
    done: bool
    ok: bool
    code: ErrorCode
    message: cstring ## nil: none
    detail: ptr UncheckedArray[uint8] ## nil: none
    detailLen: int
    recheck: bool ## the session refused the request locally as INVALID_PARAMS
    value: ptr UncheckedArray[uint8]
    valueLen: int

  CallWait = object
    tag: uint64
    o: ptr Outcome
    next: ptr CallWait

  QEvent = object
    name: cstring
    data: ptr UncheckedArray[uint8]
    len, credit: int
    next: ptr QEvent

  LSub = object
    id: uint64
    handler: LogosEventHandler
    userData: pointer
    outId: ptr LogosSubscriptionId
    active, paused, gone: bool
    ended: bool
      ## [SPEC TRANSPORT l.752-756; DECISIONS G225] the provider ended it:
      ## `unsubscribe` answers LOGOS_OK once
    pathEnded: bool
      ## [SPEC INTERFACE §2.5 l.1435, l.1486-1487] deactivated solely because
      ## the handle's invocation path ended while its route remained ready
    keep: bool ## gone, and its unsubscriber frees it, not its drain
    subscribing, unsubscribing: ptr Outcome
    head, tail: ptr QEvent
    draining: bool
    runner: int ## the thread running one of its handlers; 0: none
    next: ptr LSub

  LinkPhase = enum
    lpConnecting
    lpOpen
    lpClosed

  ObserverState = enum
    obNone
    obInstalled
    obScheduled
    obRunning
    obDone
    obSuppressed

  AsyncPhase = enum
    apPrepared
    apSubmitted
    apTerminal
    apCompleting
    apDone

  HAsync = object
    member: Member ## [G1110] its handle's member
    link: ptr HLink
    tag: uint64 ## on the link, once sent
    sent: bool
    methodName: cstring
    params: ptr UncheckedArray[uint8]
    paramsLen: int
    hasTimeout: bool
    timeoutMs: uint64
    deadline: MonoTime
    complete: LogosAsyncCompleteFn
    userData: pointer
    phase: AsyncPhase
    cancelledEarly: bool
    o: Outcome
    completer: int
    jobs: int ## queued or running jobs that hold it
    released: bool ## the module released it; the last job frees it
    next: ptr HAsync

  HLink = object
    num: uint64 ## the Runtime's number for this handle
    ioConn: uint64
      ## the loop's ConnId (`== num` for 1-to-1 links; shared across handles
      ## attached to the same live remote provider session, RUNTIME §4.1)
    route: cstring
    root: Digest
    schema: ptr UncheckedArray[uint8] ## the construction input, for rechecks
    schemaLen: int
    phase: LinkPhase
    connected, connectFailed: bool
    failCause: ConnectFailure
    failCode: ErrorCode
    closedKnown: bool ## the loop reported the connection's end
    closed: ErrorCode
    hasRouteCause: bool
    routeCause: ErrorCode
    hasFirst: bool ## the Runtime gave the handle's first terminal cause
    first: ErrorCode
    observer: LogosRouteEndHandler
    observerData: pointer
    obs: ObserverState
    subEnd: SubscriptionEndSlot ## [SPEC INTERFACE §2.5 l.1476] (`subend`)
    obsRunner: int
    held: bool ## returned to the module and not released
    remoteSrc: bool ## [SPEC RUNTIME §9.3.8] source-side remote route handle
    closeSent: bool
    calls: ptr CallWait
    subs: ptr LSub
    asyncs: ptr HAsync
    nextTag, nextSub: uint64
    refs: int ## the handle, each prepared call, each queued job
    next: ptr HLink

  JobKind = enum
    jkQuit
    jkDrain
    jkObserver
    jkComplete
    jkSubmit
    jkClosed
    jkSubEnd ## [G225] one subscription-end report (`subId`, `reason`)
    jkWarm ## [IMPL] load the carrier's schema on this worker (`ensureLoop`)

  Job = object
    kind: JobKind
    link: ptr HLink
    sub: ptr LSub
    call: ptr HAsync
    subId: uint64
    reason: ErrorCode

  Workers = object
    ch: Channel[Job]
    lock: Lock
    done: Cond
    counts: DispatchCounts ## [IMPL-DECISION I146, G1543]
    pending: int ## jobs posted and not ended
    threads: array[MaxWorkers, Thread[Member]]

  EarlyEnd = object
    ## [DECISIONS G953] A route's end the main thread read for a handle not
    ## yet in `links`: its `rc_materialize` was answered, and the module
    ## thread had not listed it yet. `materialize` takes it as it lists it.
    num: uint64
    code, first: ErrorCode
    next: ptr EarlyEnd

  ConsumerState = object ## [G1110] One member's consumer.
    cl: Lock ## every link, subscription and prepared call
    cc: Cond ## with `cl`: something a waiter waits for changed
    links: ptr HLink
    earlyEnds: ptr EarlyEnd
      ## under `cl`, newest first: route ends for handles not listed yet
    earlyCount: int ## under `cl`
    liveLinks: RawPtrSet
      ## under `cl`: live held `ptr HLink` handles (core hardening A/B/E)
    cloop: Loop ## the consumer's own transport loop, started on first use
    cusers: Atomic[int] ## [G1112] submits inside the loop now (`loopSubmit`)
    cstopping: Atomic[bool]
      ## [G1112] `stopConsumer` began: no submit enters, and no loop starts
    transportWords: ptr UncheckedArray[uint64]
    transportLen: int
    depth: int
    workers: ptr Workers
    timerOn: bool ## under `cl`
    timerMade: bool ## under `cl`: `timer` was started and not yet joined
    timerStop: bool ## under `cl`: the release ends the timer and arms no other
    calloutsClosed: bool
      ## under `cl`: [G1112] `_MODULE_destroy` returned, so no handler, observer,
      ## subscription-end report or completion of the module's begins
    timer: Thread[Member]
    sandboxBrokered: Atomic[bool]
      ## [Track B; B-C1] when true, route connections are brokered over CarrierFd
      ## instead of calling socket(AF_UNIX)/connect() inside the sandbox
    matLock: Lock
    materials: ptr MaterialObj ## under `matLock`
    nextCallTag, nextSubId: uint64 ## under `cl`: unique across shared `ioConn`s
    route: RouteVtableOf ## this member's copy of the route-handle vtable

  RouteVtableOf = object
    ## [G1110] A member's route-handle vtable: the vtable first, so a handle's
    ## `vtable` pointer is this object's.
    vtable: LogosRouteVtable
    handle: ptr MemberHandle

var routeVtables: PtrSet
  ## [G1110] Every member's `RouteVtableOf`: a handle's vtable is read only once
  ## it is found here. Never shrinks (a member's state outlives it).

routeVtables.init()

template cs(): ptr ConsumerState =
  part(ConsumerState, mpConsumer)

template cl(): untyped =
  cs.cl

template cc(): untyped =
  cs.cc

template links(): untyped =
  cs.links

template earlyEnds(): untyped =
  cs.earlyEnds

template earlyCount(): untyped =
  cs.earlyCount

template liveLinks(): untyped =
  cs.liveLinks

template cloop(): untyped =
  cs.cloop

template transportWords(): untyped =
  cs.transportWords

template transportLen(): untyped =
  cs.transportLen

template depth(): untyped =
  cs.depth

template workers(): untyped =
  cs.workers

template timerOn(): untyped =
  cs.timerOn

template timerMade(): untyped =
  cs.timerMade

template timerStop(): untyped =
  cs.timerStop

template timer(): untyped =
  cs.timer

template calloutsClosed(): untyped =
  cs.calloutsClosed

template sandboxBrokered(): untyped =
  cs.sandboxBrokered

# Retained material: keeping and taking -----------------------------------------------

template matLock(): untyped =
  cs.matLock

template materials(): untyped =
  cs.materials

proc burn(m: ptr MaterialObj) =
  zeroMem(addr m.ticket[0], m.ticket.len)
  freeText(m.route)
  freeText(m.path)
  freeShared(m)

proc unlinkMaterialLocked(route: string): ptr MaterialObj =
  var p = addr materials
  while p[] != nil:
    if $p[].route == route:
      let m = p[]
      p[] = m.next
      m.next = nil
      return m
    p = addr p[].next
  nil

proc keepMaterial(route, path: string, ticket: openArray[byte]) =
  if ticket.len != TicketBytes or route.len == 0 or path.len == 0:
    return
  let m = createShared(MaterialObj)
  m.route = sharedText(route)
  m.path = sharedText(path)
  for i in 0 ..< TicketBytes:
    m.ticket[i] = ticket[i]
  var old: ptr MaterialObj
  withLock matLock:
    old = unlinkMaterialLocked(route)
    m.next = materials
    materials = m
  if old != nil:
    burn(old) # [IMPL] the older unused ticket expires on its own

proc keep(rec: LogosNSRuntimeControlRouteRecord) =
  if rec.invocation.isNone:
    return
  let d = rec.invocation.get
  if d.kind == LogosNSRuntimeControlInvocationDescriptorKind.Case0:
    keepMaterial(rec.route, d.arm_0.path, d.arm_0.ticket)

proc retainFrom*(bare: string, response: openArray[byte]) =
  ## [SPEC RUNTIME l.893-896; RUN-0174; plan §2.8] A successful
  ## `establish_route` or `renew_route` answer, before the module gets it.
  case bare
  of "establish_route":
    let r = LogosNSRuntimeControlEstablishRouteResponse.decode(response)
    if r.isOk:
      for rec in r.get.routes:
        keep(rec)
  of "renew_route":
    let r = LogosNSRuntimeControlRenewRouteResponse.decode(response)
    if r.isOk:
      keep(r.get.route)
  else:
    discard

proc takeMaterial(route: string): ptr MaterialObj =
  withLock matLock:
    result = unlinkMaterialLocked(route)

proc putBack(m: ptr MaterialObj) =
  ## A refused materialization leaves the material as it was, unless a newer
  ## answer replaced it meanwhile.
  var newer = false
  withLock matLock:
    var p = materials
    while p != nil:
      if $p.route == $m.route:
        newer = true
        break
      p = p.next
    if not newer:
      m.next = materials
      materials = m
  if newer:
    burn(m)

proc dropMaterial(route: string) =
  let m = takeMaterial(route)
  if m != nil:
    burn(m)

# Workers --------------------------------------------------------------------------------

proc runJob(j: Job)

type JobAt = object
  member: Member
  job: ptr Job

proc runJobAt(p: pointer) =
  let a = cast[ptr JobAt](p)
  memberScope(a.member) # [G1110] also on a handover thread (G466)
  runJob(a.job[])

when defined(lcnTestHooks):
  proc jobKey(j: Job): pointer =
    ## [DECISIONS G466] The module callback the job runs, or nil: a closed
    ## connection's report and a submission run none.
    withLock cl:
      case j.kind
      of jkDrain:
        result = cast[pointer](j.sub.handler)
      of jkObserver:
        result = cast[pointer](j.link.observer)
      of jkSubEnd:
        result = j.link.subEnd.handlerKeyForTests
      of jkComplete:
        result = cast[pointer](j.call.complete)
      of jkClosed, jkSubmit, jkQuit, jkWarm:
        result = nil

proc workerMain(m: Member) {.thread.} =
  enterMember(m)
  markHostThread()
  while true:
    var j: Job
    try:
      j = workers.ch.recv()
    except Exception:
      break
    if j.kind == jkQuit:
      break
    # [DECISIONS G466] Under test hooks the first job to each module callback
    # runs on a new thread.
    var a = JobAt(member: m, job: addr j)
    firstOnFreshThread(jobKey(j), runJobAt, addr a, markHostThread)
    withLock workers.lock:
      discard workers.counts.finished()
      dec workers.pending
      if workers.pending == 0:
        broadcast(workers.done)
  releasePerThread()

proc post(j: Job) =
  ## Any thread: one job; the pool grows while every worker is busy. [IMPL-DECISION G1543]
  ## A worker counts as busy from the post on, not only once it has taken the job.
  var claim: tuple[kind: DispatchClaim, index: int]
  withLock workers.lock:
    inc workers.pending
    claim = workers.counts.claim(MaxWorkers)
  if claim.kind == dcGrow:
    try:
      createThread(workers.threads[claim.index], workerMain, currentMember())
    except Exception:
      carrierLost("a consumer worker cannot start")
  try:
    workers.ch.send(j)
  except Exception:
    carrierLost("the consumer's job queue failed")

proc retainLocked(l: ptr HLink) =
  inc l.refs

proc freeLink(l: ptr HLink) =
  freeText(l.route)
  freeBytes(l.schema, l.schemaLen)
  freeShared(l)

proc dropLocked(l: ptr HLink): bool =
  ## Under `cl`: one reference goes; true when it was the last, and `l` is
  ## unlinked (the caller frees it outside the lock).
  dec l.refs
  if l.refs > 0:
    return false
  var p = addr links
  while p[] != nil:
    if p[] == l:
      p[] = l.next
      break
    p = addr p[].next
  true

proc dropLink(l: ptr HLink) =
  var last: bool
  withLock cl:
    last = dropLocked(l)
  if last:
    freeLink(l)

proc findLocked(num: uint64): ptr HLink =
  var p = links
  while p != nil:
    if p.num == num:
      return p
    p = p.next
  nil

const MaxEarlyEnds = 64
  ## [IMPL] An end for a handle already released stays until this many newer
  ## ones push it out; one a materialization waits for is taken at once.

proc noteEarlyLocked(num: uint64, code, first: ErrorCode) =
  ## Under `cl`: [DECISIONS G953] the route of `num` ended before its handle
  ## was listed.
  let e = createShared(EarlyEnd)
  e.num = num
  e.code = code
  e.first = first
  e.next = earlyEnds
  earlyEnds = e
  inc earlyCount
  if earlyCount > MaxEarlyEnds:
    var p = earlyEnds
    while p.next.next != nil:
      p = p.next
    freeShared(p.next)
    p.next = nil
    dec earlyCount

proc takeEarlyLocked(l: ptr HLink) =
  ## Under `cl`, as `l` is listed: a route end read before it takes effect now.
  var p = addr earlyEnds
  while p[] != nil:
    let e = p[]
    if e.num == l.num:
      l.hasRouteCause = true
      l.routeCause = e.code
      l.hasFirst = true
      l.first = e.first
      p[] = e.next
      freeShared(e)
      dec earlyCount
      return
    p = addr e.next

# Commands ---------------------------------------------------------------------------------

proc loopSubmit(cmd: var IoCommand): SubmitResult =
  ## [G1112] `trySubmit` on the consumer's loop, guarded as the Runtime's port
  ## (`runtime/tport.nim`): a call counts itself in `cusers` and checks
  ## `cstopping` before it touches the loop, which `stopConsumer` stops only
  ## once no call is inside. A worker, or a module thread left after
  ## `_MODULE_destroy`, may still submit while the return mode stops it.
  discard cs.cusers.fetchAdd(1)
  if cs.cstopping.load or cloop == nil:
    discard cs.cusers.fetchSub(1)
    return sbStopped
  result = cloop.trySubmit(cmd)
  discard cs.cusers.fetchSub(1)

proc submitCmd(cmd: var IoCommand): SubmitResult =
  ## Waits while the loop's output budget is full; never on the I/O thread.
  while true:
    result = loopSubmit(cmd)
    if result != sbBusy:
      return
    sleep(BusyStepMs)

proc release(l: ptr HLink, credit: int) =
  ## [SPEC TRANSPORT l.790-801] An Event's bytes are done with.
  if credit > 0:
    var cmd =
      IoCommand(conn: l.ioConn, kind: IoCommandKind.cmdRelease, releaseBytes: credit)
    discard loopSubmit(cmd)

proc hasOtherActiveOnConnLocked(l: ptr HLink): bool =
  ## Under `cl`: whether another live handle or in-flight async call still uses `l.ioConn`.
  var p = links
  while p != nil:
    if p != l and p.ioConn == l.ioConn and (p.held or p.asyncs != nil):
      return true
    p = p.next
  false

proc closeLocked(l: ptr HLink) =
  ## Under `cl`: the connection goes, once no live handle or async call still
  ## shares `l.ioConn`.
  if hasOtherActiveOnConnLocked(l):
    return
  if l.phase != lpClosed and not l.closeSent and cloop != nil:
    var p = links
    while p != nil:
      if p.ioConn == l.ioConn:
        p.closeSent = true
      p = p.next
    var cmd = IoCommand(conn: l.ioConn, kind: IoCommandKind.cmdClose)
    discard loopSubmit(cmd)

# Outcomes ---------------------------------------------------------------------------------

proc newOutcome(): ptr Outcome =
  createShared(Outcome)

proc freeOutcome(o: ptr Outcome) =
  freeText(o.message)
  freeBytes(o.detail, o.detailLen)
  freeBytes(o.value, o.valueLen)
  freeShared(o)

proc setFailure(o: ptr Outcome, f: InvocationFailure) =
  ## [SPEC INTERFACE §5.1, §5.2] A failure as it came: its code, and its
  ## message and detail only when it has them, as a direct transported
  ## handle gives them (`transported.nim`).
  o.done = true
  o.ok = false
  o.code = f.code
  if f.message.isSome:
    # [DECISIONS G276] `clip` returns a copy of the provider's text: zeroed
    # once it is in the shared outcome, as in `runCompletion`.
    var t = clip(f.message.get)
    o.message = sharedText(t)
    wipe(t)
  if f.detail.isSome:
    o.detail = sharedBytes(f.detail.get)
    o.detailLen = f.detail.get.len

proc failLocked(o: ptr Outcome, f: InvocationFailure) =
  if o == nil or o.done:
    return
  o.setFailure(f)

proc failLocked(o: ptr Outcome, code: ErrorCode, message: string) =
  o.failLocked(InvocationFailure(code: code, message: Opt.some(message)))

proc succeedLocked(o: ptr Outcome, value: openArray[byte]) =
  if o == nil or o.done:
    return
  o.done = true
  o.ok = true
  o.value = sharedBytes(value)
  o.valueLen = value.len

proc waitFor(o: ptr Outcome) =
  withLock cl:
    while not o.done:
      wait(cc, cl)

template outcomeTrace(o: ptr Outcome): string =
  ## [core-pm-stop] a step trace's ending for an outcome
  (if o.ok: "" else: " (failed " & $o.code & ")")

template answerTrace(a: Answer): string =
  ## [core-pm-stop] a step trace's ending for an answer
  (if a.failed: " (failed " & $a.code & ")" else: "")

template tracedWait(what: string, cond: untyped) =
  ## Under `cl`: waits while `cond`; with `-d:lcnStepTrace`, a wait that
  ## happens at all is traced [IMPL; core-pm-stop].
  when defined(lcnStepTrace):
    if cond:
      stepTrace(what & ": wait begins")
      while cond:
        wait(cc, cl)
      stepTrace(what & ": wait ends")
  else:
    while cond:
      wait(cc, cl)

proc failureOf(o: ptr Outcome): InvocationFailure =
  ## A copy of the failure, which the caller wipes [DECISIONS G276].
  result = InvocationFailure(code: o.code)
  if o.message != nil:
    result.message = Opt.some($o.message)
  if o.detail != nil:
    result.detail = Opt.some(bytesOf(o.detail, o.detailLen))

# The Runtime's admission ------------------------------------------------------------------

proc admit(l: ptr HLink, op: uint8, name: string): Answer =
  ## [SPEC RUNTIME §4.1, l.1261-1267] One operation through the handle, before
  ## anything goes on its connection; the connection's end not reported yet
  ## goes with it.
  var closed = Opt.none(uint8)
  withLock cl:
    if l.closedKnown:
      closed = Opt.some(uint8(ord(l.closed)))
  let id = nextId()
  request(
    toMessage(
      LcnCarrierRcLinkAdmit(
        id: id,
        link: l.num,
        op: op,
        name: (if name.len > 0: Opt.some(nameBytes(name))
        else: Opt.none(seq[byte])),
        closed: closed,
      )
    ),
    id,
  )

proc recheck(
    l: ptr HLink, bare: string, params: openArray[byte], f: InvocationFailure
): InvocationFailure =
  ## [SPEC RUNTIME l.1828, l.1832; I90] A call refused NOT_READY is validated before
  ## readiness is reported, and one the session refused as INVALID_PARAMS
  ## gets its detail, under the route's selected contract.
  if f.code notin {ecNotReady, ecInvalidParams}:
    return f
  let sel = buildSelected(bytesOf(l.schema, l.schemaLen), l.root, depth)
  if sel.isErr:
    return f
  let r = checkRequest(sel.get, bare, params)
  if r.isErr:
    return r.error
  if sel.get.marked(bare).request:
    wipe(r.get) # [DECISIONS G276]
  f

# Ends ---------------------------------------------------------------------------------

proc scheduleObserverLocked(l: ptr HLink) =
  ## Under `cl`: an installed observer runs once, with the first cause.
  if l.obs == obInstalled and l.hasFirst:
    l.obs = obScheduled
    retainLocked(l)
    post(Job(kind: jkObserver, link: l))

proc decideLocked(c: ptr HAsync, f: InvocationFailure): bool =
  ## [SPEC INTERFACE l.2022-2030] The first terminal decision wins.
  if c.phase != apSubmitted:
    return false
  c.phase = apTerminal
  (addr c.o).setFailure(f)
  true

proc decideLocked(c: ptr HAsync, code: ErrorCode, message: string): bool =
  c.decideLocked(InvocationFailure(code: code, message: Opt.some(message)))

proc decideOkLocked(c: ptr HAsync, value: openArray[byte]): bool =
  if c.phase != apSubmitted:
    return false
  c.phase = apTerminal
  c.o.done = true
  c.o.ok = true
  c.o.value = sharedBytes(value)
  c.o.valueLen = value.len
  true

proc completeLater(c: ptr HAsync) =
  ## Never under `cl`.
  withLock cl:
    inc c.jobs
  post(Job(kind: jkComplete, call: c))

proc freeAsync(c: ptr HAsync) =
  freeText(c.methodName)
  freeBytes(c.params, c.paramsLen)
  freeText(c.o.message)
  freeBytes(c.o.detail, c.o.detailLen)
  freeBytes(c.o.value, c.o.valueLen)
  freeShared(c)

proc jobDone(c: ptr HAsync) =
  ## A job that held `c` ended; a released call goes with its last one, and
  ## its reference to the handle with it.
  let l = c.link
  var free = false
  var last = false
  withLock cl:
    dec c.jobs
    if c.released and c.jobs == 0:
      free = true
      last = dropLocked(l)
    broadcast(cc)
  if free:
    freeAsync(c)
  if last:
    freeLink(l)

proc endSubsLocked(l: ptr HLink, code: ErrorCode, pathLoss = false) =
  ## [SPEC INTERFACE l.1431-1435, l.1486-1487; TRANSPORT l.582-585] The handle's
  ## path ended: no handler begins from now on and undelivered Events go. When
  ## `pathLoss` is true (invocation path ended while route remained ready),
  ## active subscriptions are marked `pathEnded` so `unsubscribe` returns
  ## LOGOS_OK locally without firing `observe_subscription_end`.
  var p = addr l.subs
  while p[] != nil:
    let s = p[]
    if pathLoss and s.active:
      s.pathEnded = true
    s.active = false
    while s.head != nil:
      let e = s.head
      s.head = e.next
      release(l, e.credit)
      freeText(e.name)
      freeBytes(e.data, e.len)
      freeShared(e)
    s.tail = nil
    if s.unsubscribing != nil:
      s.unsubscribing.failLocked(code, "the handle's path ended")
      s.unsubscribing = nil
    if s.subscribing != nil:
      s.subscribing.failLocked(code, "the handle's path ended")
      s.subscribing = nil
      p[] = s.next
      if s.draining:
        s.gone = true
      else:
        freeShared(s)
      continue
    p = addr s.next

proc routeEnded*(m: LcnCarrierRouteEnded) =
  ## Main thread: [plan §2.8 steps 1-2] a route the consumer holds ended. Its
  ## retained ticket goes; each of its handles takes the route's cause, which
  ## its subscriptions end with, and its first terminal cause; a revoked or
  ## expired route ends the calls still running through them: a sent one
  ## TRANSPORT_ERROR (RUNTIME l.1271), one not yet sent the route's cause
  ## (l.1261).
  dropMaterial(m.route)
  let code = codeOf(m.code)
  var done: seq[ptr HAsync]
  withLock cl:
    for f in m.links:
      let l = findLocked(f.link)
      if l == nil:
        # [DECISIONS G953] Its materialization may not have listed it yet.
        noteEarlyLocked(f.link, code, codeOf(f.first))
        continue
      l.hasRouteCause = true
      l.routeCause = code
      if not l.hasFirst:
        l.hasFirst = true
        l.first = codeOf(f.first)
      endSubsLocked(l, code)
      if m.revoked:
        var c = l.asyncs
        while c != nil:
          let won =
            if c.sent:
              c.decideLocked(
                ecTransport, "the route ended before the call's result was accepted"
              )
            else:
              c.decideLocked(code, "the route was revoked")
          if won:
            done.add(c)
          c = c.next
      scheduleObserverLocked(l)
    broadcast(cc)
  for c in done:
    completeLater(c)

proc linkEnded*(m: LcnCarrierLinkEnded) =
  ## Main thread: [IMPL-DECISION G1522] the first terminal cause of a handle whose
  ## connection ended before. Its subscriptions ended with the connection.
  withLock cl:
    let l = findLocked(m.link)
    if l != nil:
      if not l.hasFirst:
        l.hasFirst = true
        l.first = codeOf(m.first)
      scheduleObserverLocked(l)

proc linkCut*(m: LcnCarrierLinkCut) =
  ## Main thread: [IMPL-DECISION G1521] the connection of a handle whose route has ended
  ## closes, and what waits on it ends with it (`onClosed`). Such a route is a local one,
  ## whose handles have a connection each; one that several share is never closed here.
  withLock cl:
    let l = findLocked(m.link)
    if l != nil and l.phase != lpClosed and not l.closeSent and cloop != nil and
        not hasOtherActiveOnConnLocked(l):
      l.closeSent = true
      var cmd = IoCommand(conn: l.ioConn, kind: IoCommandKind.cmdClose)
      discard loopSubmit(cmd)

proc reportClosed(l: ptr HLink) =
  ## A worker: [Rev R4] the connection's end goes to the Runtime, which
  ## answers with the handle's first terminal cause, or sends it later (G1522).
  var code: ErrorCode
  withLock cl:
    code = l.closed
  let id = nextId()
  let a = request(
    toMessage(LcnCarrierRcLinkClosed(id: id, link: l.num, code: uint8(ord(code)))), id
  )
  withLock cl:
    if not l.hasFirst and not a.failed and a.hasCode:
      l.hasFirst = true
      l.first = codeOf(a.code8)
    scheduleObserverLocked(l)
    broadcast(cc)

# The loop's events --------------------------------------------------------------------

proc onResponse(
    l: ptr HLink,
    tag: uint64,
    o: CallOutcome,
    local: bool,
    localCode: ErrorCode,
    localMsg: string,
): ptr HAsync =
  ## Under `cl`: a call's terminal outcome; the prepared call it decided, if
  ## any. [plan §2.6 step 3; SPEC RUNTIME l.1270-1271; P5 Q-r B2] A Request
  ## the session refused locally with NOT_READY is TRANSPORT_ERROR: the
  ## Runtime admitted it (`rc_link_admit`), so a cause that ended its
  ## connection since is no new operation's.
  var code = localCode
  if local and code == ecNotReady:
    code = ecTransport
  var p = addr l.calls
  while p[] != nil:
    let w = p[]
    if w.tag == tag:
      p[] = w.next
      if local:
        w.o.failLocked(code, localMsg)
        w.o.recheck = code == ecInvalidParams
      elif o.ok:
        w.o.succeedLocked(o.result)
      else:
        w.o.failLocked(o.failure)
      freeShared(w)
      return nil
    p = addr w.next
  var c = l.asyncs
  while c != nil:
    if c.sent and c.tag == tag:
      let won =
        if local:
          c.decideLocked(code, localMsg)
        elif o.ok:
          c.decideOkLocked(o.result)
        else:
          c.decideLocked(o.failure)
      if won:
        c.o.recheck = local and code == ecInvalidParams
        return c
      return nil
    c = c.next
  nil

proc onSubscription(l: ptr HLink, ev: IoEvent) =
  ## Under `cl`: [SPEC TRANSPORT §5.1; plan §2.7, Rev R6, R7] the provider's
  ## result for a Subscribe or an Unsubscribe.
  var p = addr l.subs
  while p[] != nil:
    let s = p[]
    if s.id != ev.subscriptionId:
      p = addr s.next
      continue
    let f = ev.subscriptionFailure
    if ev.subscriptionOp == MessageKind.mkSubscribe:
      let o = s.subscribing
      if o == nil:
        return
      s.subscribing = nil
      if f.isNone and not l.hasRouteCause and l.phase == lpOpen:
        # [SPEC INTERFACE l.1394-1397; Rev R7] The id is written, then the
        # subscription is active, before the subscriber returns.
        s.outId[] = LogosSubscriptionId(s.id)
        s.active = true
        o.done = true
        o.ok = true
        return
      p[] = s.next
      freeShared(s)
      if f.isSome:
        o.failLocked(f.get.code, f.get.message.get("the subscription was refused"))
      else:
        o.failLocked(
          (if l.hasRouteCause: l.routeCause else: ecTransport),
          "the handle's path ended",
        )
    else:
      let o = s.unsubscribing
      if o == nil:
        return
      s.unsubscribing = nil
      if f.isNone or s.ended:
        # [SPEC INTERFACE l.1486] As `engine.linkSubscription`: also when the
        # provider ended the subscription before the Unsubscribe was sent.
        s.active = false
        while s.head != nil:
          let e = s.head
          s.head = e.next
          release(l, e.credit)
          freeText(e.name)
          freeBytes(e.data, e.len)
          freeShared(e)
        s.tail = nil
        p[] = s.next
        s.gone = true
        s.keep = true # the unsubscriber frees it (`routeUnsubscribeOp`)
        o.done = true
        o.ok = true
        return
      s.paused = false
      o.failLocked(f.get.code, f.get.message.get("the unsubscription was refused"))
      if s.head != nil and s.active and not s.draining:
        s.draining = true
        retainLocked(l)
        post(Job(kind: jkDrain, link: l, sub: s))
    return

proc onSubscriptionEnd(l: ptr HLink, ev: IoEvent) =
  ## Under `cl`: [SPEC TRANSPORT l.752-756; INTERFACE l.1472-1482; DECISIONS
  ## G225] as `engine.linkSubscriptionEnd`: the provider ended an active
  ## subscription (the session checked it). No handler of it begins from now
  ## on, its queued Events go, and the handle reports the end on a host
  ## worker when a registration is installed now. An Unsubscribe still
  ## pending gets its result from the provider (l.755); otherwise the
  ## subscription stays on the handle, ended, so `unsubscribe` answers
  ## LOGOS_OK once.
  var s = l.subs
  while s != nil and s.id != ev.subscriptionId:
    s = s.next
  if s == nil or not s.active:
    return
  s.active = false
  s.ended = true
  while s.head != nil:
    let e = s.head
    s.head = e.next
    release(l, e.credit)
    freeText(e.name)
    freeBytes(e.data, e.len)
    freeShared(e)
  s.tail = nil
  if l.subEnd.owed:
    retainLocked(l)
    post(
      Job(
        kind: jkSubEnd,
        link: l,
        subId: s.id,
        reason:
          if ev.subscriptionFailure.isSome:
            ev.subscriptionFailure.get.code
          else:
            ecModule,
      )
    )

proc onEvent(l: ptr HLink, ev: sink IoEvent) =
  ## Under `cl`: [SPEC RUNTIME l.1105; plan §2.7] an Event, queued while its
  ## subscription is active (also while an Unsubscribe is pending, in case it
  ## fails); otherwise its bytes go back at once.
  var s = l.subs
  while s != nil and s.id != ev.eventSub:
    s = s.next
  if s == nil or not s.active or l.hasRouteCause:
    release(l, ev.credit)
    return
  let e = createShared(QEvent)
  e.name = sharedText(ev.eventName)
  e.data = sharedBytes(ev.eventData)
  e.len = ev.eventData.len
  e.credit = ev.credit
  if s.tail == nil:
    s.head = e
  else:
    s.tail.next = e
  s.tail = e
  if not s.paused and not s.draining:
    s.draining = true
    retainLocked(l)
    post(Job(kind: jkDrain, link: l, sub: s))

proc onClosed(l: ptr HLink, ev: IoEvent): seq[ptr HAsync] =
  ## Under `cl`: [plan §2.6, §2.8 step 5] the connection ended. Calls still
  ## awaiting it were answered TRANSPORT_ERROR by the loop first (T l.527).
  l.phase = lpClosed
  l.closedKnown = true
  l.closed = closedCodeOf(ev.cause, ev.code)
  while l.calls != nil:
    let w = l.calls
    l.calls = w.next
    w.o.failLocked(ecTransport, "the connection closed")
    freeShared(w)
  var c = l.asyncs
  while c != nil:
    if c.sent and c.decideLocked(ecTransport, "the connection closed"):
      result.add(c)
    c = c.next
  endSubsLocked(
    l, (if l.hasRouteCause: l.routeCause else: l.closed), pathLoss = not l.hasRouteCause
  )
  if l.held:
    retainLocked(l)
    post(Job(kind: jkClosed, link: l))

proc findForCallLocked(ioConn, tag: uint64): ptr HLink =
  var p = links
  while p != nil:
    if p.ioConn == ioConn:
      var w = p.calls
      while w != nil:
        if w.tag == tag:
          return p
        w = w.next
      var c = p.asyncs
      while c != nil:
        if c.sent and c.tag == tag:
          return p
        c = c.next
    p = p.next
  nil

proc findForSubLocked(ioConn, subId: uint64): ptr HLink =
  var p = links
  while p != nil:
    if p.ioConn == ioConn:
      var s = p.subs
      while s != nil:
        if s.id == subId:
          return p
        s = s.next
    p = p.next
  nil

proc consumerEvent(ev: sink IoEvent, ctx: pointer) {.nimcall, gcsafe, raises: [].} =
  ## I/O thread: one event of a handle's connection; never blocks. `ctx` is
  ## the member [G1110].
  memberScope(cast[Member](ctx))
  ## [DECISIONS G276] A Response's result is copied into its outcome: the
  ## event's is wiped, as is a failure's text.
  var ev = ev
  defer:
    wipe(ev)
  var done: seq[ptr HAsync]
  withLock cl:
    case ev.kind
    of IoEventKind.evConnected:
      let l = findLocked(ev.conn)
      if l != nil:
        l.connected = true
    of IoEventKind.evConnectFailed:
      let l = findLocked(ev.conn)
      if l != nil:
        l.connectFailed = true
        l.failCause = ev.failCause
        l.failCode = ev.failCode
        l.phase = lpClosed
    of IoEventKind.evResponse:
      let l = findForCallLocked(ev.conn, ev.tag)
      if l != nil:
        let c = l.onResponse(ev.tag, ev.outcome, false, ecOk, "")
        if c != nil:
          done.add(c)
    of IoEventKind.evLocalFailure:
      let l = findForCallLocked(ev.conn, ev.localTag)
      if l != nil:
        let c =
          l.onResponse(ev.localTag, CallOutcome(), true, ev.localCode, ev.localMsg)
        if c != nil:
          done.add(c)
    of IoEventKind.evClosed:
      # [SPEC RUNTIME §4.1 l.744] Loss of a shared remote provider session
      # terminates the invocation path of every bound handle sharing `ev.conn`.
      var p = links
      while p != nil:
        if p.ioConn == ev.conn:
          done.add(p.onClosed(ev))
        p = p.next
    of IoEventKind.evSubscription:
      let l = findForSubLocked(ev.conn, ev.subscriptionId)
      if l != nil:
        l.onSubscription(ev)
      elif ev.subscriptionOp == MessageKind.mkSubscribe and ev.subscriptionFailure.isNone:
        # [SPEC TRANSPORT §3.4 l.654; CORE3C-F4] The handle that started this
        # Subscribe was released before SubscriptionResult arrived while the
        # shared connection stays open: unsubscribe immediately now that the
        # Subscribe control operation has settled.
        var p = links
        while p != nil:
          if p.ioConn == ev.conn and p.phase == lpOpen and not p.closeSent:
            var ucmd = IoCommand(
              conn: ev.conn,
              kind: IoCommandKind.cmdUnsubscribe,
              subId: ev.subscriptionId,
            )
            discard loopSubmit(ucmd)
            break
          p = p.next
    of IoEventKind.evSubscriptionEnd:
      let l = findForSubLocked(ev.conn, ev.subscriptionId)
      if l != nil:
        l.onSubscriptionEnd(ev)
    of IoEventKind.evEvent:
      let l = findForSubLocked(ev.conn, ev.eventSub)
      if l == nil:
        var cmd = IoCommand(
          conn: ev.conn, kind: IoCommandKind.cmdRelease, releaseBytes: ev.credit
        )
        discard loopSubmit(cmd)
        return
      l.onEvent(ev)
    else:
      discard
    broadcast(cc)
  for c in done:
    completeLater(c)

# Jobs ------------------------------------------------------------------------------------

proc runDrain(l: ptr HLink, s: ptr LSub) =
  ## [G178; SPEC RUNTIME §9.3.8] One subscription's Events, in order, one
  ## handler at a time. On source-side remote routes (`l.remoteSrc`), each
  ## delivery verifies current `remote_use_scope` authority via `admit(5)`
  ## before popping `s.head`, holding events in order while invalidated or
  ## temporarily unavailable and resuming on fresh allow.
  let me = getThreadId()
  while true:
    var needGate = false
    withLock cl:
      if s.gone or not s.active or s.paused or l.hasRouteCause or s.head == nil:
        s.draining = false
        if s.gone and not s.keep:
          freeShared(s)
        broadcast(cc)
        return
      needGate = l.remoteSrc
    if needGate:
      let adm = l.admit(5'u8, "")
      if adm.failed:
        if adm.code == uint8(ord(ecNotAuthorised)):
          var stopNow = false
          withLock cl:
            stopNow =
              s.gone or not s.active or s.paused or l.hasRouteCause or s.head == nil or
              calloutsClosed
            if stopNow:
              s.draining = false
              if s.gone and not s.keep:
                freeShared(s)
              broadcast(cc)
          if stopNow:
            return
          # Temporary CA evaluation failure before valid_until: keep queued events
          # in order without popping and re-check until allow or route termination.
          sleep(25)
          continue
        withLock cl:
          s.draining = false
          if s.gone and not s.keep:
            freeShared(s)
          broadcast(cc)
        return
    var e: ptr QEvent
    var deliver = true
    withLock cl:
      if s.gone or not s.active or s.paused or l.hasRouteCause or s.head == nil:
        s.draining = false
        if s.gone and not s.keep:
          freeShared(s)
        broadcast(cc)
        return
      e = s.head
      s.head = e.next
      if s.head == nil:
        s.tail = nil
      # [G1112] After `_MODULE_destroy` an Event is dropped, wiped, unseen.
      deliver = not calloutsClosed
      if deliver:
        s.runner = me
    if deliver:
      s.handler(e.name, (if e.len == 0: nil else: e.data), csize_t(e.len), s.userData)
      withLock cl:
        s.runner = 0
        broadcast(cc)
    release(l, e.credit)
    freeText(e.name)
    freeBytes(e.data, e.len)
    freeShared(e)

proc runObserver(l: ptr HLink) =
  ## [SPEC INTERFACE l.1461] The handle's end handler, once, unless the
  ## release suppressed it.
  var run = false
  var code: ErrorCode
  withLock cl:
    if l.obs == obScheduled and calloutsClosed:
      l.obs = obSuppressed # [G1112] after `_MODULE_destroy`
    elif l.obs == obScheduled:
      l.obs = obRunning
      l.obsRunner = getThreadId()
      run = true
      code = l.first
  if run:
    l.observer(CErrorCode(ord(code)), l.observerData)
    withLock cl:
      l.obs = obDone
      l.obsRunner = 0
      broadcast(cc)

type Owned = object
  ## A completion's response, message and detail, released by its owner.
  response: ptr UncheckedArray[uint8]
  responseLen: int
  message: cstring
  detail: ptr UncheckedArray[uint8]
  detailLen: int

proc ownedRelease(
    state: pointer
) {.cdecl, lcnNoNimHeap: "zeroes and frees C allocations only".} =
  ## [DECISIONS G276] Each copy is zeroed, then freed.
  let o = cast[ptr Owned](state)
  if o == nil:
    return
  secureZero(o.response, o.responseLen)
  cFree(o.response)
  if o.message != nil:
    secureZero(o.message, o.message.len)
  cFree(o.message)
  secureZero(o.detail, o.detailLen)
  cFree(o.detail)
  cFree(o)

proc zeroOutcome(o: ptr Outcome)

proc runCompletion(c: ptr HAsync) =
  ## [SPEC INTERFACE l.2010-2015, l.2048-2056] The call's one completion; its
  ## response owner frees a copy of its own.
  var go = false
  withLock cl:
    if c.phase == apTerminal and calloutsClosed:
      # [G1112] After `_MODULE_destroy` the completion never runs; its outcome
      # is wiped (DECISIONS G276), and a module thread left in `releaseOp`
      # stops waiting for it.
      zeroOutcome(addr c.o)
      c.phase = apDone
      broadcast(cc)
    elif c.phase == apTerminal:
      c.phase = apCompleting
      c.completer = getThreadId()
      go = true
  if not go:
    return
  let o = cast[ptr Owned](cMalloc(csize_t(sizeof(Owned))))
  o[] = Owned()
  var res = LogosResult()
  var response: ptr UncheckedArray[uint8] = nil
  var len: csize_t = 0
  if c.o.ok:
    o.response = cast[ptr UncheckedArray[uint8]](cMalloc(csize_t(max(c.o.valueLen, 1))))
    o.responseLen = max(c.o.valueLen, 1)
    if c.o.valueLen > 0:
      copyMem(o.response, c.o.value, c.o.valueLen)
    response = o.response
    len = csize_t(c.o.valueLen)
  else:
    # [DECISIONS G276] The failure's copies are wiped once copied out.
    var f = failureOf(addr c.o)
    if c.o.recheck:
      var params = bytesOf(c.params, c.paramsLen)
      var g = c.link.recheck($c.methodName, params, f)
      wipe(params)
      wipe(f)
      f = move g
    res.code = CErrorCode(ord(f.code))
    if f.message.isSome:
      var t = clip(f.message.get)
      o.message = cast[cstring](cMalloc(csize_t(t.len + 1)))
      for i, ch in t:
        o.message[i] = ch
      o.message[t.len] = '\0'
      res.message = o.message
      wipe(t)
    # [SPEC INTERFACE §5.1] As `status` and the Runtime's completions
    # (`asynccall.nim`): an INVALID_PARAMS detail within the bound.
    if f.code == ecInvalidParams and f.detail.isSome and f.detail.get.len > 0 and
        f.detail.get.len <= MaxDetailBytes:
      let n = f.detail.get.len
      o.detail = cast[ptr UncheckedArray[uint8]](cMalloc(csize_t(n)))
      o.detailLen = n
      copyMem(o.detail, addr f.detail.get[0], n)
      res.detail = o.detail
      res.detailLen = csize_t(n)
    wipe(f)
  c.complete(
    c.userData, res, response, len, LogosResponseOwner(state: o, release: ownedRelease)
  )
  withLock cl:
    c.phase = apDone
    c.completer = 0
    broadcast(cc)

proc runSubmit(c: ptr HAsync) =
  ## [plan §2.6; I90] A submitted call through the handle: admitted as a
  ## synchronous one, then sent; its Response decides it.
  let l = c.link
  withLock cl:
    if c.phase != apSubmitted:
      return
  let bare = $c.methodName
  var params = bytesOf(c.params, c.paramsLen)
  defer:
    wipe(params) # [DECISIONS G276]
  let a = l.admit(0, bare)
  if a.failed:
    let f = l.recheck(bare, params, failureOf(a))
    var won: bool
    withLock cl:
      won = c.decideLocked(f)
    if won:
      completeLater(c)
    return
  var cmd: IoCommand
  withLock cl:
    if c.phase != apSubmitted:
      return
    inc cs.nextCallTag
    c.tag = cs.nextCallTag
    c.sent = true
    cmd = IoCommand(
      conn: l.ioConn,
      kind: IoCommandKind.cmdCall,
      tag: c.tag,
      methodName: bare,
      params: move params,
    )
  let sent = submitCmd(cmd)
  wipe(cmd) # [DECISIONS G276] not queued
  if sent != sbOk:
    var won: bool
    withLock cl:
      c.sent = false
      won = c.decideLocked(ecNotReady, "the transport is stopping")
    if won:
      completeLater(c)

proc runJob(j: Job) =
  case j.kind
  of jkDrain:
    runDrain(j.link, j.sub)
    dropLink(j.link)
  of jkObserver:
    runObserver(j.link)
    dropLink(j.link)
  of jkClosed:
    reportClosed(j.link)
    dropLink(j.link)
  of jkSubEnd:
    # [SPEC INTERFACE l.1478, l.1484] Once, unless the release suppressed it
    # first; a release waiting for it is woken.
    discard j.link.subEnd.report(LogosSubscriptionId(j.subId), j.reason)
    withLock cl:
      broadcast(cc)
    dropLink(j.link)
  of jkComplete:
    runCompletion(j.call)
    jobDone(j.call)
  of jkSubmit:
    runSubmit(j.call)
    jobDone(j.call)
  of jkQuit:
    discard
  of jkWarm:
    discard carrierSchema()

# Timeouts ----------------------------------------------------------------------------------

proc timerMain(m: Member) {.thread.} =
  ## [SPEC INTERFACE l.2016-2020] Measured from submission, monotonic.
  enterMember(m)
  while true:
    var done: seq[ptr HAsync]
    var cancels: seq[(uint64, uint64)]
    var any = false
    withLock cl:
      if timerStop:
        timerOn = false
        return
      let now = getMonoTime()
      var l = links
      while l != nil:
        var c = l.asyncs
        while c != nil:
          if c.phase == apSubmitted and c.hasTimeout:
            if now >= c.deadline:
              if c.decideLocked(ecTimeout, "the call timed out"):
                done.add(c)
                if c.sent and l.phase == lpOpen:
                  cancels.add((l.ioConn, c.tag))
            else:
              any = true
          c = c.next
        l = l.next
      if not any and done.len == 0:
        timerOn = false
        return
    for (num, tag) in cancels:
      var cmd = IoCommand(conn: num, kind: IoCommandKind.cmdCancel, callTag: tag)
      discard submitCmd(cmd)
    for c in done:
      completeLater(c)
    sleep(TimerStepMs)

proc armTimerLocked() =
  if timerOn or timerStop:
    return
  if timerMade:
    # The previous timer returned once it had nothing to watch: it is joined
    # (it needs `cl` no more).
    joinThread(timer)
  timerOn = true
  timerMade = true
  try:
    createThread(timer, timerMain, currentMember())
  except Exception:
    carrierLost("the consumer's timer cannot start")

# Prepared calls through a handle -----------------------------------------------------------

proc callOf(call: ptr LogosAsyncCall): ptr HAsync =
  if call == nil:
    nil
  else:
    cast[ptr HAsync](call.state)

proc submitOp(call: ptr LogosAsyncCall) {.cdecl.} =
  ## [SPEC INTERFACE l.2007-2020] Once; it only posts.
  bindingEnter()
  let c = callOf(call)
  if c == nil:
    return
  enterLive(c.member):
    return
  var post = false
  var decided = false
  withLock cl:
    if c.phase != apPrepared:
      return
    c.phase = apSubmitted
    if c.hasTimeout:
      let ms = int64(min(c.timeoutMs, uint64(high(int64) div 2_000_000)))
      c.deadline = getMonoTime() + initDuration(milliseconds = ms)
    if c.cancelledEarly:
      decided = c.decideLocked(ecCancelled, "the call was cancelled")
    elif c.hasTimeout and c.timeoutMs == 0:
      # [SPEC INTERFACE l.2017] Expires at once, without dispatch.
      decided = c.decideLocked(ecTimeout, "the call timed out")
    else:
      post = true
      inc c.jobs
      if c.hasTimeout:
        armTimerLocked()
  if decided:
    completeLater(c)
  elif post:
    post(Job(kind: jkSubmit, call: c))

proc cancelSent(c: ptr HAsync) =
  ## [IFC-0729; TRANSPORT §3.4] A sent call cancelled: Cancel on its link; its
  ## late Response is discarded.
  var cmd: IoCommand
  var go = false
  withLock cl:
    if c.sent and c.link.phase == lpOpen:
      cmd =
        IoCommand(conn: c.link.ioConn, kind: IoCommandKind.cmdCancel, callTag: c.tag)
      go = true
  if go:
    discard submitCmd(cmd)

proc cancelOp(call: ptr LogosAsyncCall) {.cdecl.} =
  ## [SPEC INTERFACE l.2022-2030] CANCELLED unless a terminal outcome exists;
  ## before submission it is recorded.
  bindingEnter()
  let c = callOf(call)
  if c == nil:
    return
  enterLive(c.member):
    return
  var won = false
  withLock cl:
    case c.phase
    of apPrepared:
      c.cancelledEarly = true
    of apSubmitted:
      won = c.decideLocked(ecCancelled, "the call was cancelled")
    else:
      discard
  if won:
    cancelSent(c)
    completeLater(c)

proc releaseOp(call: ptr LogosAsyncCall) {.cdecl.} =
  ## [SPEC INTERFACE l.2038-2046] An unsubmitted call is discarded; a submitted
  ## one is cancelled if it has no terminal outcome, and its completion is
  ## waited for, except from inside it.
  bindingEnter()
  let c = callOf(call)
  if c == nil:
    return
  enterLive(c.member):
    return
  let me = getThreadId()
  var won = false
  withLock cl:
    case c.phase
    of apPrepared:
      c.phase = apDone
    of apSubmitted:
      won = c.decideLocked(ecCancelled, "the call was released")
    else:
      discard
  if won:
    cancelSent(c)
    completeLater(c)
  let l = c.link
  var free = false
  var last = false
  withLock cl:
    while c.phase in {apTerminal, apCompleting} and c.completer != me:
      wait(cc, cl)
    var p = addr l.asyncs
    while p[] != nil:
      if p[] == c:
        p[] = c.next
        break
      p = addr p[].next
    # [Rev R5] A released handle's connection closes once no prepared call
    # awaits its Response.
    if not l.held and l.asyncs == nil:
      closeLocked(l)
    # A job still holding it (its own completion, when released from inside
    # it, or a submission still waiting for its admission) frees it last.
    c.released = true
    if c.jobs == 0:
      free = true
      last = dropLocked(l)
  if free:
    freeAsync(c)
  if last:
    freeLink(l)

var asyncVtable = LogosAsyncCallVtable(
  abiVersion: AsyncCallAbiVersion,
  structSize: csize_t(sizeof(LogosAsyncCallVtable)),
  submit: submitOp,
  cancel: cancelOp,
  release: releaseOp,
)

# The route handle's vtable ------------------------------------------------------------------

var routeVtable: LogosRouteVtable
  ## What each member's copy (`ConsumerState.route`) is made from.

proc routeMember(route: ptr LogosRouteHandle): Member =
  ## [G1110] The member whose handle `route` is, read only once its vtable is
  ## found among the members'; nil for any other handle, or once the member
  ## ended.
  if route == nil or route.vtable == nil or
      not routeVtables.contains(cast[pointer](route.vtable)):
    return nil
  memberOf(cast[ptr RouteVtableOf](route.vtable).handle)

proc borrowLiveLink(route: ptr LogosRouteHandle): ptr HLink =
  ## [core hardening A/E] Validates `route` and retains `l.refs` under `cl` so a
  ## concurrent `release` cannot free `l` while an operation is starting.
  ## Under the handle's member (`routeMember`), made current by the entry.
  if route == nil or currentMemberOrNil() == nil or
      route.vtable != (addr cs.route.vtable) or route.state == nil:
    return nil
  withLock cl:
    if liveLinks.contains(route.state):
      let l = cast[ptr HLink](route.state)
      retainLocked(l)
      return l
  nil

proc claimLiveLink(route: ptr LogosRouteHandle): ptr HLink =
  ## [core hardening A/E] Validates `route` and atomically removes `l` from
  ## `liveLinks` on the first `release`.
  if route == nil or currentMemberOrNil() == nil or
      route.vtable != (addr cs.route.vtable) or route.state == nil:
    return nil
  withLock cl:
    if liveLinks.remove(route.state):
      return cast[ptr HLink](route.state)
  nil

proc deadLink(op: string): LogosResult =
  writeDiagnostic(
    "[logos-core] route-handle misuse: " & op & " on released or invalid handle"
  )
  status(ecInvalidParams, "route handle is released or invalid")

proc routeCallOp(
    route: ptr LogosRouteHandle,
    `method`: cstring,
    params: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    outBuf: ptr ptr UncheckedArray[uint8],
    outLen: ptr csize_t,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §5.2; RUNTIME §4.1 l.1641; plan §2.6] As
  ## `bindings.routeCallOp` and `transported.linkCall`: admitted by the
  ## Runtime, sent on the handle's connection, answered by its Response.
  bindingEnter()
  memberScope(routeMember(route))
  if outBuf == nil or outLen == nil:
    return status(ecInvalidParams, "null response outputs")
  outBuf[] = nil
  outLen[] = 0
  if `method` == nil or params == nil or paramsLen == 0:
    return status(ecInvalidParams, "null method or empty request")
  let l = borrowLiveLink(route)
  if l == nil:
    return deadLink("call")
  defer:
    dropLink(l)
  let bare = $`method`
  # [DECISIONS G276] The request copies, the response copy and a failure's
  # text are zeroed once handed on, on every exit.
  var bytes = view(params, paramsLen)
  defer:
    wipe(bytes)
  let a = l.admit(0, bare)
  if a.failed:
    return status(l.recheck(bare, bytes, failureOf(a)))
  let o = newOutcome()
  let w = createShared(CallWait)
  w.o = o
  var cmd: IoCommand
  withLock cl:
    inc cs.nextCallTag
    w.tag = cs.nextCallTag
    w.next = l.calls
    l.calls = w
    cmd = IoCommand(
      conn: l.ioConn,
      kind: IoCommandKind.cmdCall,
      tag: w.tag,
      methodName: bare,
      params: bytes,
    )
  let sent = submitCmd(cmd)
  wipe(cmd)
  if sent != sbOk:
    withLock cl:
      var p = addr l.calls
      while p[] != nil:
        if p[] == w:
          p[] = w.next
          freeShared(w)
          break
        p = addr p[].next
      o.failLocked(ecNotReady, "the transport is stopping")
  stepTrace("call " & bare & " on link " & $l.num & ": result wait begins")
  waitFor(o)
  stepTrace(
    "call " & bare & " on link " & $l.num & ": result wait ends" & outcomeTrace(o)
  )
  if o.ok:
    var value = bytesOf(o.value, o.valueLen)
    result = give(value, outBuf, outLen)
    wipe(value)
  else:
    var f = failureOf(o)
    if o.recheck:
      var g = l.recheck(bare, bytes, f)
      wipe(f)
      f = move g
    result = status(f)
    wipe(f)
  freeOutcome(o)

proc routeReleaseResponseOp(
    route: ptr LogosRouteHandle, response: ptr UncheckedArray[uint8], len: csize_t
) {.cdecl, lcnNoNimHeap: "releaseGiven: zeroes and frees a C allocation".} =
  releaseGiven(response) # [DECISIONS G276]

when defined(lcnTestHooks):
  proc awaitRouteEndForTests(l: ptr HLink, variable: string) =
    ## [IMPL] A hosted test's seam, `LCN_TEST_SUBSCRIBE_AFTER_ROUTE_END` for a
    ## `subscribe`, `LCN_TEST_UNSUBSCRIBE_AFTER_ROUTE_END` for an `unsubscribe`
    ## (unset: none): the operation the Runtime admitted creates the file it
    ## names, then waits, before it lists or looks up its subscription, until
    ## its route has ended or its connection closed, so that a case can end the
    ## route inside that window (G1071; `test_hosted_routes` S-18d, S-18e). Read
    ## here, on the calling thread.
    let marker = getEnv(variable)
    if marker.len == 0:
      return
    try:
      writeFile(marker, "")
    except IOError:
      discard
    withLock cl:
      while not l.hasRouteCause and not l.closedKnown:
        wait(cc, cl)

proc routeSubscribeOp(
    route: ptr LogosRouteHandle,
    eventName: cstring,
    handler: LogosEventHandler,
    userData: pointer,
    outId: ptr LogosSubscriptionId,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.5 l.1384-1400; RUNTIME l.947-955; plan §2.7] As
  ## `events.linkSubscribe`: LOGOS_OK only after the provider's successful
  ## SubscriptionResult, with `*outId` written and the subscription active.
  bindingEnter()
  memberScope(routeMember(route))
  if handler.isNil or outId == nil:
    return status(ecInvalidParams, "a null handler or subscription output")
  let name = checkEventName(eventName).valueOr:
    return status(error)
  let l = borrowLiveLink(route)
  if l == nil:
    return deadLink("subscribe")
  defer:
    dropLink(l)
  stepTrace("subscribe " & name & " on link " & $l.num & ": admission wait begins")
  let a = l.admit(1, name)
  stepTrace(
    "subscribe " & name & " on link " & $l.num & ": admission wait ends" & answerTrace(
      a
    )
  )
  if a.failed:
    return status(failureOf(a))
  when defined(lcnTestHooks):
    awaitRouteEndForTests(l, "LCN_TEST_SUBSCRIBE_AFTER_ROUTE_END")
  let o = newOutcome()
  let s = createShared(LSub)
  s.handler = handler
  s.userData = userData
  s.outId = outId
  s.subscribing = o
  var cmd: IoCommand
  var listed = false
  withLock cl:
    if l.hasRouteCause:
      # [DECISIONS G1071] The route ended after the Runtime admitted this
      # Subscribe and before it is listed: `routeEnded` found nothing to fail.
      # It fails here with the route's cause, as a listed one does, and
      # nothing goes to the provider, which might never answer.
      o.failLocked(l.routeCause, "the handle's path ended")
    else:
      inc cs.nextSubId
      s.id = cs.nextSubId
      s.next = l.subs
      l.subs = s
      cmd = IoCommand(
        conn: l.ioConn, kind: IoCommandKind.cmdSubscribe, subId: s.id, subEvent: name
      )
      listed = true
  if not listed:
    freeShared(s)
  elif submitCmd(cmd) != sbOk:
    withLock cl:
      if s.subscribing != nil:
        var p = addr l.subs
        while p[] != nil:
          if p[] == s:
            p[] = s.next
            freeShared(s)
            break
          p = addr p[].next
        o.failLocked(ecNotReady, "the transport is stopping")
  stepTrace("subscribe " & name & " on link " & $l.num & ": result wait begins")
  waitFor(o)
  stepTrace(
    "subscribe " & name & " on link " & $l.num & ": result wait ends" & outcomeTrace(o)
  )
  result = (if o.ok: LogosResult() else: status(failureOf(o)))
  freeOutcome(o)

proc routeUnsubscribeOp(
    route: ptr LogosRouteHandle, id: LogosSubscriptionId
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.5 l.1416-1428; plan §2.7] As `events.linkUnsubscribe`:
  ## LOGOS_OK once the provider confirmed it, the subscription is inactive and
  ## no handler of it runs on another thread.
  bindingEnter()
  memberScope(routeMember(route))
  let l = borrowLiveLink(route)
  if l == nil:
    return deadLink("unsubscribe")
  defer:
    dropLink(l)
  let a = l.admit(2, "")
  if a.failed:
    return status(failureOf(a))
  when defined(lcnTestHooks):
    awaitRouteEndForTests(l, "LCN_TEST_UNSUBSCRIBE_AFTER_ROUTE_END")
  let o = newOutcome()
  var s: ptr LSub
  var ended = false
  var cause = Opt.none(ErrorCode)
  withLock cl:
    if l.hasRouteCause:
      # [DECISIONS G1071] The route ended after the Runtime admitted this
      # Unsubscribe: its code first, as the admission and a direct handle
      # answer it, not INVALID_PARAMS for a subscription the end deactivated.
      cause = Opt.some(l.routeCause)
    else:
      var p = addr l.subs
      while p[] != nil:
        let x = p[]
        if x.id == uint64(id) and (x.ended or x.pathEnded) and x.unsubscribing == nil:
          # [SPEC INTERFACE §2.5 l.1486-1487; G225] Binding-ended or deactivated
          # solely because the handle's invocation path ended while its route
          # remained ready: LOGOS_OK once locally without contacting provider.
          p[] = x.next
          x.gone = true
          x.keep = true
          s = x
          ended = true
          break
        if x.id == uint64(id) and x.active and not x.paused:
          s = x
          break
        p = addr x.next
      if s == nil and l.phase == lpClosed:
        cause = Opt.some(if l.hasFirst: l.first else: l.closed)
      if s != nil and not ended:
        s.paused = true
        s.unsubscribing = o
  if cause.isSome:
    freeOutcome(o)
    return status(cause.get, "the handle's path ended")
  if s == nil:
    freeOutcome(o)
    return status(ecInvalidParams, "no active subscription of this handle has that id")
  if not ended:
    var cmd = IoCommand(conn: l.ioConn, kind: IoCommandKind.cmdUnsubscribe, subId: s.id)
    if submitCmd(cmd) != sbOk:
      withLock cl:
        if s.unsubscribing == o:
          s.unsubscribing = nil
          s.paused = false
          o.failLocked(ecNotReady, "the transport is stopping")
    stepTrace("unsubscribe on link " & $l.num & ": result wait begins")
    waitFor(o)
    stepTrace("unsubscribe on link " & $l.num & ": result wait ends" & outcomeTrace(o))
  if ended or o.ok:
    # Gone from the handle: no handler of it runs on another thread when this
    # returns; one running on this thread keeps it until it returns.
    let me = getThreadId()
    var free = false
    withLock cl:
      while s.runner != 0 and s.runner != me:
        wait(cc, cl)
      if s.runner == me:
        s.keep = false # its drain frees it once this handler returned
      else:
        while s.draining:
          wait(cc, cl)
        free = true
    if free:
      freeShared(s)
    result = LogosResult()
  else:
    result = status(failureOf(o))
  freeOutcome(o)

proc routePrepareCallOp(
    route: ptr LogosRouteHandle,
    `method`: cstring,
    params: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    options: ptr LogosAsyncOptions,
    callbacks: ptr LogosAsyncCallbacks,
    outCall: ptr LogosAsyncCall,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.9.1 l.1991-2005, §5.2 l.3932-3942] As
  ## `asynccall.prepare`: copies what the call keeps and runs nothing; the
  ## admission is at submission. [Rev R5] It keeps the handle's connection.
  bindingEnter()
  memberScope(routeMember(route))
  if outCall == nil:
    return status(ecInvalidParams, "a null call output")
  if `method` == nil:
    return status(ecInvalidParams, "a null method")
  if params == nil or paramsLen == 0:
    return status(ecInvalidParams, "a null or empty request")
  checkAsyncOptions(options).isOkOr:
    return status(error)
  checkAsyncCallbacks(callbacks).isOkOr:
    return status(error)
  let l = borrowLiveLink(route)
  if l == nil:
    outCall.vtable = nil
    outCall.state = nil
    return deadLink("prepare_call")
  defer:
    dropLink(l)
  let c = createShared(HAsync)
  c.member = currentMember()
  c.link = l
  c.methodName = sharedText($`method`)
  c.params = sharedBytes(params.toOpenArray(0, int(paramsLen) - 1))
  c.paramsLen = int(paramsLen)
  c.hasTimeout = options.hasTimeout
  c.timeoutMs = options.timeoutMs
  c.complete = callbacks.complete
  c.userData = callbacks.userData
  withLock cl:
    retainLocked(l)
    c.next = l.asyncs
    l.asyncs = c
  outCall.vtable = addr asyncVtable
  outCall.state = c
  LogosResult()

proc routeObserveEndOp(
    route: ptr LogosRouteHandle, handler: LogosRouteEndHandler, userData: pointer
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.5 l.1442-1465] Installed in order with termination by
  ## the Runtime, which keeps the registration's capacity (I86); an already
  ## terminal handle returns its first cause and installs nothing.
  bindingEnter()
  memberScope(routeMember(route))
  if handler.isNil:
    return status(ecInvalidParams, "a null handler")
  let l = borrowLiveLink(route)
  if l == nil:
    return deadLink("observe_end")
  defer:
    dropLink(l)
  # The Runtime refuses a terminal handle with its first cause before a
  # second observer (INVALID_PARAMS), as for a direct handle.
  let a = l.admit(3, "")
  if a.failed:
    return status(failureOf(a))
  withLock cl:
    l.observer = handler
    l.observerData = userData
    l.obs = obInstalled
    # A cause the Runtime gave after it installed this one, which reached
    # this host before its answer did.
    scheduleObserverLocked(l)
  LogosResult()

proc routeReleaseOp(route: ptr LogosRouteHandle) {.cdecl.} =
  ## [SPEC INTERFACE §2.5 l.1461-1468, l.1484, l.1484-1487, §5.2 l.3895-3897]
  ## As `bindings.routeReleaseOp`: subscriptions abandoned, no callback or
  ## subscription-end report begins after the release, one running on another
  ## thread is waited for; the logical route and the calls prepared through
  ## the handle stay.
  bindingEnter()
  memberScope(routeMember(route))
  let l = claimLiveLink(route)
  if l == nil:
    writeDiagnostic(
      "[logos-core] route-handle misuse: release of already-released or invalid handle"
    )
    return
  when defined(lcnStepTrace):
    let num = l.num # the release's last line comes after the handle may be freed
  stepTrace("release link " & $l.num & " begins")
  let me = getThreadId()
  var abandon: seq[tuple[id: uint64, active: bool]]
  var gone: seq[ptr LSub]
  var selfEnd, selfSubEnd, selfEvent = false
  withLock cl:
    if not l.held:
      return
    l.held = false
    if l.obs == obScheduled or l.obs == obInstalled:
      l.obs = obSuppressed
    if l.obs == obRunning and l.obsRunner == me and me != 0:
      selfEnd = true
    tracedWait(
      "release link " & $l.num & ": its observer",
      l.obs == obRunning and l.obsRunner != me,
    )
    # [SPEC INTERFACE l.1484; G225] No subscription-end report begins after
    # this, and a running one on another thread is waited for.
    l.subEnd.suppress()
    if l.subEnd.runningOn(me):
      selfSubEnd = true
    tracedWait(
      "release link " & $l.num & ": its subscription-end report", l.subEnd.busyOther(me)
    )
    while l.subs != nil:
      let s = l.subs
      l.subs = s.next
      if (s.active or s.subscribing != nil) and l.phase == lpOpen:
        abandon.add((s.id, s.active and not s.paused))
      s.active = false
      while s.head != nil:
        let e = s.head
        s.head = e.next
        release(l, e.credit)
        freeText(e.name)
        freeBytes(e.data, e.len)
        freeShared(e)
      s.tail = nil
      if s.subscribing != nil:
        s.subscribing.failLocked(ecNotReady, "the handle was released")
        s.subscribing = nil
      if s.unsubscribing != nil:
        s.unsubscribing.failLocked(ecNotReady, "the handle was released")
        s.unsubscribing = nil
      gone.add(s)
    broadcast(cc)
  if selfEnd:
    writeDiagnostic(
      "[logos-core] route-handle misuse: route handle released from its own observe_end callback"
    )
  if selfSubEnd:
    writeDiagnostic(
      "[logos-core] route-handle misuse: route handle released from its own observe_subscription_end callback"
    )
  var sharedAlive = false
  withLock cl:
    sharedAlive = hasOtherActiveOnConnLocked(l)
  for item in abandon:
    var cmd = IoCommand(
      conn: l.ioConn, kind: IoCommandKind.cmdAbandonSubscription, subId: item.id
    )
    discard submitCmd(cmd)
    if sharedAlive and item.active:
      # [SPEC TRANSPORT §3.4 l.654] Stop provider delivery for the released
      # handle's active subscriptions while keeping the shared session open.
      # Pending Subscribes are unsubscribed in `evSubscription` once settled.
      var ucmd =
        IoCommand(conn: l.ioConn, kind: IoCommandKind.cmdUnsubscribe, subId: item.id)
      discard submitCmd(ucmd)
  withLock cl:
    for s in gone:
      if s.runner == me and me != 0:
        selfEvent = true
      tracedWait(
        "release link " & $l.num & ": a subscription's handler",
        s.runner != 0 and s.runner != me,
      )
      if s.draining:
        s.gone = true
      else:
        freeShared(s)
  if selfEvent:
    writeDiagnostic(
      "[logos-core] route-handle misuse: route handle released from its own event handler"
    )
  # [SPEC RUNTIME §4.1, §9.3.16; CORE3C-F2] Close `ioConn` (when no other
  # handle or async call holds it) BEFORE sending `rc_link_released` so
  # `hostedReleased` synchronously fences `sr.live` before `release()` returns.
  withLock cl:
    if l.asyncs == nil:
      closeLocked(l)
  let id = nextId()
  when defined(lcnStepTrace):
    stepTrace("release link " & $l.num & ": rc_link_released wait begins")
    let released = request(toMessage(LcnCarrierRcLinkReleased(id: id, link: l.num)), id)
    stepTrace(
      "release link " & $l.num & ": rc_link_released wait ends" & answerTrace(released)
    )
  else:
    discard request(toMessage(LcnCarrierRcLinkReleased(id: id, link: l.num)), id)
  var last = false
  withLock cl:
    last = dropLocked(l)
  if last:
    freeLink(l)
  when defined(lcnStepTrace):
    stepTrace("release link " & $num & " ends")

proc routeObserveSubscriptionEndOp(
    route: ptr LogosRouteHandle, handler: LogosSubscriptionEndHandler, userData: pointer
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.5 l.1476-1484] The handle's one registration, kept in
  ## the host, with `observe_end`'s rules: a null handler is INVALID_PARAMS, and
  ## a terminal handle returns its retained code from the Runtime and installs
  ## nothing (l.1459; DECISIONS I105).
  bindingEnter()
  memberScope(routeMember(route))
  if handler.isNil:
    return status(ecInvalidParams, "a null subscription-end handler")
  let l = borrowLiveLink(route)
  if l == nil:
    return deadLink("observe_subscription_end")
  defer:
    dropLink(l)
  let a = l.admit(4, "")
  if a.failed:
    return status(failureOf(a))
  l.subEnd.register(handler, userData)

routeVtable = LogosRouteVtable(
  abiVersion: RouteVtableAbiVersion,
  structSize: csize_t(sizeof(LogosRouteVtable)),
  call: routeCallOp,
  releaseResponse: routeReleaseResponseOp,
  subscribe: routeSubscribeOp,
  unsubscribe: routeUnsubscribeOp,
  release: routeReleaseOp,
  prepareCall: routePrepareCallOp,
  observeEnd: routeObserveEndOp,
  observeSubscriptionEnd: routeObserveSubscriptionEndOp,
)

# Materialization ------------------------------------------------------------------------------

proc ensureLoop(): Result[void, string] =
  ## Under `cl`: the consumer's own loop, with the Runtime's Transport limits.
  ## [G1112] None starts once the return mode stops the consumer.
  if cs.cstopping.load:
    return err("the module instance is released")
  if cloop != nil:
    return ok()
  if transportLen == 0:
    return err("the host has no Transport limits")
  var words = newSeq[uint64](transportLen)
  for i in 0 ..< transportLen:
    words[i] = transportWords[i]
  let config = ?transportOf(words)
  cloop = ?startTransport(config, consumerEvent, cast[pointer](currentMember()))
  # [IMPL; G1112] The carrier's schema loads once per thread (carrier_types),
  # on the first message the thread encodes. The first worker loads it here, as
  # a job of its own, outside any stop: the return mode's `stopConsumer` waits
  # for every job, and the close report of a route a stop ends is often the
  # consumer's first. Measured on S-18b's channel-23 stop (G260), that report's
  # first frame took 57 ms (orc) and 114 ms (refc) on the Mac and 277 ms under
  # ASan on Linux, and pushed the host's end past the stop deadline on CI's
  # runners. A worker counts as busy while it loads, and one the pool adds
  # later loads the schema only if its job needs it; so a report that goes to
  # a later worker (the first one busy at the drain) still pays for the load.
  post(Job(kind: jkWarm))
  ok()

proc materialize*(
    routeId: cstring,
    expectedRoot: ptr ContractRoot,
    schema: ptr UncheckedArray[uint8],
    schemaLen: csize_t,
    outRoute: ptr LogosRouteHandle,
    remoteHandle = Opt.none(uint64),
): LogosResult =
  ## [SPEC INTERFACE §5.2 l.3901-3924; RUNTIME §4.1] The direct binding's
  ## local checks (`bindings.rcMaterializeOp`), the Runtime's §4.1 checks,
  ## then this host's connection (module comment).
  if outRoute == nil:
    return status(ecInvalidParams, "null route output")
  outRoute.vtable = nil
  outRoute.state = nil
  checkMaterializeInput(routeId, expectedRoot, schema, schemaLen).isOkOr:
    return status(error)
  let id = $routeId
  if id.len == 0 or id.len > 128 or not isValidUtf8(id):
    return status(ecInvalidParams, "a route id has 1 to 128 UTF-8 bytes")
  let root: Digest = expectedRoot[]
  # [SPEC INTERFACE §5.2 l.3917-3918] Malformed or invalid construction input
  # is INVALID_PARAMS without detail.
  let input = view(schema, schemaLen)
  let set = acceptSchemaResponse(input, AcceptOptions(system: true)).valueOr:
    return status(ecInvalidParams, "invalid construction input: " & error)
  let m =
    if remoteHandle.isSome:
      nil
    else:
      takeMaterial(id)
  let rid = nextId()
  stepTrace("materialize " & id & ": rc_materialize sent")
  let a = request(
    toMessage(
      LcnCarrierRcMaterialize(
        id: rid,
        route: id,
        expected_root: @root,
        schema: @input,
        material: m != nil,
        remote: remoteHandle,
      )
    ),
    rid,
  )
  if a.failed:
    if m != nil:
      putBack(m)
    return status(failureOf(a))
  let remoteShared = a.hasSharedConn and a.sharedConn != 0
  let remoteLeg = a.hasPath and a.hasTicket
  if (not remoteShared and not remoteLeg and m == nil) or not a.hasLink:
    if m != nil:
      burn(m)
    carrierLost("a materialization the Runtime admitted without material")
  if remoteShared:
    if m != nil:
      burn(m)
    let l = createShared(HLink)
    l.num = a.link
    l.ioConn = a.sharedConn
    l.route = sharedText(id)
    l.root = root
    l.schema = sharedBytes(input)
    l.schemaLen = input.len
    l.remoteSrc = true
    l.refs = 1
    var attached = false
    withLock cl:
      while true:
        var connecting = false
        var p = links
        while p != nil:
          if p.ioConn == a.sharedConn and not p.closeSent:
            if p.phase == lpOpen:
              attached = true
              break
            elif p.phase == lpConnecting:
              connecting = true
          p = p.next
        if attached or not connecting:
          break
        wait(cc, cl)
      if attached:
        l.connected = true
        l.phase = lpOpen
        l.next = links
        links = l
        takeEarlyLocked(l)
      else:
        l.phase = lpClosed
    var report = LcnCarrierRcLinkResult(id: nextId(), link: l.num)
    if not attached:
      report.cause = Opt.some(uint8(ord(cfConnect)))
      report.code = Opt.some(uint8(ord(ecNotReady)))
    let b = request(toMessage(report), report.id)
    if b.failed:
      var last = false
      withLock cl:
        last = dropLocked(l)
      if last:
        freeLink(l)
      return status(failureOf(b))
    withLock cl:
      l.held = true
      discard liveLinks.insert(cast[pointer](l))
      if l.closedKnown:
        retainLocked(l)
        post(Job(kind: jkClosed, link: l))
    outRoute.vtable = addr cs.route.vtable
    outRoute.state = l
    return LogosResult()
  var legPath: string
  var legTicket: RouteTicket
  if remoteLeg:
    if m != nil:
      burn(m)
    if a.ticket.len != sizeof(RouteTicket):
      carrierLost("a remote materialization ticket has invalid length")
    legPath = a.path
    copyMem(addr legTicket[0], unsafeAddr a.ticket[0], sizeof(RouteTicket))
  else:
    legPath = $m.path
    legTicket = m.ticket
    burn(m)
  let l = createShared(HLink)
  l.num = a.link
  l.ioConn = a.link
  l.route = sharedText(id)
  l.root = root
  l.schema = sharedBytes(input)
  l.schemaLen = input.len
  l.remoteSrc = remoteLeg
  l.refs = 1
  var cmd: IoCommand
  var started: Result[void, string]
  var brokerFailed = false
  let expectedPeer =
    when defined(windows):
      PeerIdentity(
        uid: 0,
        runtimeHandle: hs.parentHandle,
        expectedSid:
          if a.uid == 0:
            $cast[cstring](addr hs.selfSid[0])
          else:
            "S-1-0-0",
      )
    else:
      PeerIdentity(uid: a.uid)
  var adoptedFd: cint = -1
  if sandboxBrokered.load:
    # [Track B; B-C1; LOADER §5.4] Ask the Runtime to connect to the authorized
    # provider endpoint for `l.num` and transfer the connected socket fd over
    # CarrierFd (SCM_RIGHTS on POSIX, WSADuplicateSocketW on Windows).
    let cid = nextId()
    let cr = request(toMessage(LcnCarrierConnectRoute(id: cid, link: l.num)), cid)
    if cr.failed:
      brokerFailed = true
    else:
      when defined(posix):
        adoptedFd = cr.passedFd
      elif defined(windows):
        if cr.protoInfo.len > 0:
          adoptedFd =
            winAdoptDuplicatedSocket(unsafeAddr cr.protoInfo[0], cint(cr.protoInfo.len))
      if adoptedFd < 0:
        brokerFailed = true
  withLock cl:
    if not brokerFailed:
      started = ensureLoop()
      if started.isOk:
        l.next = links
        links = l
        takeEarlyLocked(l)
        # [plan §2.8; R18] The ticket exists only transiently: wiped here and in
        # the command once it is queued.
        if sandboxBrokered.load:
          cmd = IoCommand(
            conn: l.num,
            kind: IoCommandKind.cmdAdoptCaller,
            adoptFd: adoptedFd,
            adoptExpected: expectedPeer,
            adoptModule: a.module,
            adoptTicket: legTicket,
            adoptSelected: ContractInput(root: root, schema: input, system: true),
            adoptFirstId: 0,
          )
        else:
          cmd = IoCommand(
            conn: l.num,
            kind: IoCommandKind.cmdConnect,
            path: legPath,
            expected: expectedPeer,
            module: a.module,
            ticket: legTicket,
            selected: ContractInput(root: root, schema: input, system: true),
            firstId: 0,
          )
  zeroMem(addr legTicket[0], sizeof(legTicket))
  var sent = sbStopped
  if not brokerFailed and started.isOk:
    sent = loopSubmit(cmd)
    # A queued command was moved, and reset with its ticket; one the loop did
    # not take still holds it.
    if cmd.kind == IoCommandKind.cmdConnect:
      zeroMem(addr cmd.ticket[0], cmd.ticket.len)
    elif cmd.kind == IoCommandKind.cmdAdoptCaller:
      zeroMem(addr cmd.adoptTicket[0], cmd.adoptTicket.len)
      if sent != sbOk and cmd.adoptFd >= 0:
        discard fdClose(cmd.adoptFd)
  elif adoptedFd >= 0:
    discard fdClose(adoptedFd)
  var report = LcnCarrierRcLinkResult(id: nextId(), link: l.num)
  if brokerFailed:
    report.cause = Opt.some(uint8(ord(cfConnect)))
    report.code = Opt.some(uint8(ord(ecTransport)))
    withLock cl:
      l.phase = lpClosed
  elif started.isErr or sent != sbOk:
    report.cause = Opt.some(uint8(ord(cfShutdown)))
    report.code = Opt.some(uint8(ord(ecNotReady)))
    withLock cl:
      l.phase = lpClosed
  else:
    stepTrace("materialize " & id & ": link " & $l.num & " connect wait begins")
    var ended = false
    withLock cl:
      # [DECISIONS G953; K42] The route's end ends the wait too: a provider
      # that never answers the Hello would hold the module thread until
      # `helloTimeout`, and with it anything queued behind this call, such as
      # a stop's cancel.
      while not l.connected and not l.connectFailed and not l.hasRouteCause:
        wait(cc, cl)
      if l.connected:
        l.phase = lpOpen
      elif l.connectFailed:
        report.cause = Opt.some(uint8(ord(l.failCause)))
        report.code = Opt.some(uint8(ord(l.failCode)))
      else:
        # The connection goes now. The Runtime answers the route's cause, which
        # it set before it sent the end; `cfHello` never fails a route.
        ended = true
        closeLocked(l)
        l.phase = lpClosed
        report.cause = Opt.some(uint8(ord(cfHello)))
        report.code = Opt.some(uint8(ord(l.routeCause)))
    stepTrace(
      "materialize " & id & ": link " & $l.num & " connect wait ends " & (
        if ended: "at the route's end"
        elif report.cause.isNone: "connected"
        else: "failed"
      )
    )
  let b = request(toMessage(report), report.id)
  stepTrace("materialize " & id & ": rc_link_result answered")
  if b.failed:
    var last = false
    withLock cl:
      closeLocked(l)
      last = dropLocked(l)
    if last:
      freeLink(l)
    return status(failureOf(b))
  withLock cl:
    l.held = true
    discard liveLinks.insert(cast[pointer](l))
    # The connection may have ended before the handle was returned.
    if l.closedKnown:
      retainLocked(l)
      post(Job(kind: jkClosed, link: l))
  if set.primary.root == root:
    discard # [IMPL] the selected contract is rebuilt on demand (`recheck`)
  outRoute.vtable = addr cs.route.vtable
  outRoute.state = l
  LogosResult()

# Startup and release ---------------------------------------------------------------------------

proc setConsumerSandboxBrokered*(on: bool) =
  ## [Track B; B-C1] Enables carrier-brokered route connections on a sandboxed
  ## host so it never invokes `socket(AF_UNIX)` or `connect()`.
  sandboxBrokered.store(on)

proc initConsumer*() =
  ## Main thread, at startup: the current member's consumer [G1110].
  let m = currentMember()
  let c = createShared(ConsumerState)
  c.route.vtable = routeVtable
  c.route.handle = m.handle
  discard routeVtables.insert(addr c.route)
  m.parts[mpConsumer] = c
  initLock(matLock)
  initLock(cl)
  initCond(cc)
  workers = createShared(Workers)
  workers.ch.open()
  initLock(workers.lock)
  initCond(workers.done)

proc setConsumerTransport*(transport: openArray[uint64], payloadDepth: int) =
  ## Lifecycle thread, before `_MODULE_init`: the Runtime's Transport limits,
  ## which the consumer's loop starts with on first use, and the payload depth
  ## its rechecks use.
  withLock cl:
    depth = payloadDepth
    if transport.len > 0 and transportWords == nil:
      transportWords =
        cast[ptr UncheckedArray[uint64]](allocShared(transport.len * sizeof(uint64)))
      for i, w in transport:
        transportWords[i] = w
      transportLen = transport.len

proc zeroOutcome(o: ptr Outcome) =
  if o == nil:
    return
  if o.message != nil:
    secureZero(o.message, o.message.len)
  secureZero(o.detail, o.detailLen)
  secureZero(o.value, o.valueLen)

proc stopConsumerTimer*() =
  ## Lifecycle thread, at the release, after `_MODULE_destroy` [DECISIONS I92]:
  ## the timer ends at its next look and is joined outside `cl`, which it
  ## takes to look. A timer that returned was joined only by the next arm, so
  ## the last one would outlive the release unjoined.
  var made = false
  withLock cl:
    timerStop = true
    made = timerMade
    timerMade = false
  if made:
    joinThread(timer)

proc reportLeakedHandles*() =
  ## [core hardening C] Lifecycle thread, right after clean `_MODULE_destroy`
  ## return: emit one diagnostic per route handle still held by the module.
  var leaked: seq[string]
  withLock cl:
    var l = links
    while l != nil:
      if l.held:
        l.held = false
        discard liveLinks.remove(cast[pointer](l))
        leaked.add(
          "[logos-core] leaked route handle at destroy: route=" & $l.route & " link=" &
            $l.num
        )
      l = l.next
  for msg in leaked:
    writeDiagnostic(msg)

proc wipeConsumer*() =
  ## Lifecycle thread, at the release, after `_MODULE_destroy` and before the
  ## exit [DECISIONS G276]: what the module will never release (prepared
  ## calls, their outcomes, waits never answered) is zeroed in place; the
  ## process ends next.
  withLock cl:
    var l = links
    while l != nil:
      var c = l.asyncs
      while c != nil:
        secureZero(c.params, c.paramsLen)
        zeroOutcome(addr c.o)
        c = c.next
      var w = l.calls
      while w != nil:
        zeroOutcome(w.o)
        w = w.next
      l = l.next

proc closeCallouts*() =
  ## [G1112] Lifecycle thread, at the release, once `_MODULE_destroy` returned:
  ## no handler, observer, subscription-end report or completion of the
  ## module's begins after this, though its routes can still bring Events
  ## until the consumer's loop stops (the plain host's exit follows at once,
  ## the return mode's teardown later). Events already queued are dropped,
  ## wiped (DECISIONS G276).
  withLock cl:
    calloutsClosed = true
    var l = links
    while l != nil:
      l.subEnd.suppress()
      if l.obs == obInstalled:
        l.obs = obSuppressed
      var s = l.subs
      while s != nil:
        var e = s.head
        while e != nil:
          let next = e.next
          # Under `cl`, as `routeReleaseOp` drops a queue: the link stays.
          release(l, e.credit)
          freeText(e.name)
          freeBytes(e.data, e.len)
          freeShared(e)
          e = next
        s.head = nil
        s.tail = nil
        s = s.next
      l = l.next
    broadcast(cc)

proc awaitConsumer*()

proc stopConsumer*() =
  ## [G1112] The kit's return mode, after the release: the consumer's loop
  ## stops, then every job left runs to its end (none runs module code), then
  ## the workers end and are joined, and its timer. A job may post another
  ## and grow the pool, so the workers are counted only once none is left.
  stopConsumerTimer()
  var lp: Loop
  withLock cl:
    # Under `cl`, so that `ensureLoop` starts no other.
    if not cs.cstopping.exchange(true):
      lp = cloop
  if lp != nil:
    while cs.cusers.load > 0:
      sleep(1)
    lp.stopTransport()
    withLock cl:
      cloop = nil
  if workers == nil:
    return
  awaitConsumer()
  var n: int
  withLock workers.lock:
    n = workers.counts.count
  for _ in 0 ..< n:
    try:
      workers.ch.send(Job(kind: jkQuit))
    except Exception:
      discard
  for i in 0 ..< n:
    joinThread(workers.threads[i])

proc awaitConsumer*() =
  ## Lifecycle thread, at the release, before `_MODULE_destroy`: every handler,
  ## observer and completion handed over has returned.
  if workers == nil:
    return
  withLock workers.lock:
    while workers.pending > 0:
      wait(workers.done, workers.lock)
