## Inbound remote Runtime Control (Tier 5 step 5-7a-2; DECISIONS G413; 5-7a
## plan §3.5, §3.9) [IMPL]: logosd's side of a remote Runtime Control
## connection that a `logos_remote` listener process accepted, authenticated
## against this start's trust snapshot and relays (`remotesup.nim`). No
## module payload crosses it: only Runtime Control, whose requests the engine
## serves for the forwarded consumer the connection is bound to.
##
## - **The Hello** (RUNTIME l.1685-1699, l.2741-2747). The peer is checked
##   again against the snapshot: an active `logos.remote.tls-tcp` record of
##   the Runtime the handshake authenticated, at the revision it presented
##   (§3.5). Then, in TRANSPORT §3.1's order: `module` must be
##   `logos_runtime_control`; `token` must be exactly one deterministic-CBOR
##   `logos.runtime.module_instance_address` whose `runtime_instance_id` is
##   that Runtime (a missing, empty, malformed, non-deterministic,
##   trailing-byte or ownership-mismatched one is the same NOT_AUTHORISED);
##   `schema` must be the Runtime Control contract (VERSION_MISMATCH). The
##   engine then admits the connection while its listener serves Runtime
##   Control (`rqRemoteHello`). Any failure is a ProtocolError and no session;
##   the response's token is empty.
## - **The session** is TRANSPORT's callee side (`session.CalleeConn`), with
##   the payload checks deferred: each Request is dispatched once its method
##   resolves, and its worker asks the method's authorization first, then
##   checks the commitment and schema, then invokes it (RUNTIME l.1835,
##   RUN-1124). Every invocation is bound to the connection's consumer.
## - **Subscriptions** (G413 lifted; RUN-0676, RUN-0677): forwarded to the
##   engine for the connection's authenticated consumer, with per-delivery
##   authority recheck and export filtering; events and subscription ends go
##   back to the connection over `LcnRchRcOut`, and all subscriptions are
##   cleaned up when the connection ends.
## - **A provider session** (G414; step 5-7a-3): a Hello whose `module` is
##   not `logos_runtime_control`, from a peer that passes the same snapshot
##   check, goes to the engine whole with the connection's channel binding
##   (`remoteRouteAdmit`), which redeems its ticket. Admitted, the process
##   gets the local leg in `hello_admit` and relays the payload itself:
##   nothing of the session reaches this side again but its end.
## - **Threads.** One session thread owns every connection's state and the
##   snapshot: the supervision thread only queues to it (`RemoteInbound`).
##   Workers, up to `MaxWorkers`, made as needed, run what calls into the
##   engine and may block: an admission, an invocation, an end. Answers go
##   to the one process run they are for (`RemoteSupervisor.post`).
##
## Closing (`stopRemote`, `freeRemote`) [IMPL-DECISION G799]: what has not begun is dropped
## first, then the supervisor stops, so nothing more arrives, then these threads are
## joined: a worker may still be in a call that waits for the supervisor. The memory of
## both sides goes last, after the engine's, which keeps the supervisor as its driver.

{.push raises: [], gcsafe.}

import std/[atomics, deques, sequtils, tables, typedthreads]
import results
import logos_sdk_common/base/[perthread, wipe]
import logos_sdk_common/cbor
import logos_sdk_common/iface/[accept, outcome, surface]
import logos_sdk_common/contracts/rc_types
import ../remote/carrier
import ../transport/[boundary, envelope, hello, limits, openproof, session]
import ../transport/tls/[params, trust]
import ./[forwarded, invoke, rcaddress, remotesup]
from ./plumbing import Engine, OpenNews, diagnoseOpen
from ./routing import RuntimeControlModule

const
  MaxWorkers = 8 ## [IMPL] the engine calls in flight at once
  RequestCost = 1024
    ## [IMPL; G1358] what a request counts beside its params: its job, its place in the
    ## session, its answer

type RcOutcome = outcome.Outcome ## (not `choice.Outcome`)

type
  InKind = enum
    ikFrame ## a relayed `hello_judge`, `rc_in` or `conn_closed`
    ikEnded ## a listener process run ended
    ikClose ## the engine ended these connections
    ikAdmitted ## an admission's answer
    ikOpenAdmitted ## [SPEC RUNTIME §9.3.9.1] an Open Admission Control Hello answer
    ikOpenRoutePrepped
      ## [SPEC TRANSPORT §8.4.3.4] Open Admission provider proof context ready
    ikRouteAdmitted ## [G414] a provider session's admission
    ikRouteRenewed ## [SPEC TRANSPORT §3.5] a provider session's SessionRenewal result
    ikDone ## an invocation's outcome
    ikSubResult ## [5-7b; G413 lifted] a subscribe's outcome
    ikUnsubResult ## [5-7b; G413 lifted] an unsubscribe's outcome
    ikEvent ## [5-7b; G413 lifted] an RC event for a remote subscription
    ikSubEnd ## [5-7b; G413 lifted] an RC subscription end for a remote subscription
    ikUpdateTrust ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7] live trust update
    ikStop

  Inbox = object
    kind: InKind
    key: seq[byte]
    run, conn, id: uint64
    controlRun, controlConn: uint64
    body: seq[byte]
    tokens: seq[string]
    token: string
    name: string ## ikEvent: qualified event name
    code: ErrorCode ## ikAdmitted, ikRouteAdmitted, ikSubEnd: ecOk once admitted
    path: string ## ikRouteAdmitted: the leg's endpoint (`body`: its Hello)
    ok: bool
      ## ikDone, ikSubResult, ikRouteRenewed: `response`/`expiresAt` holds the result; else `failure`
    expiresAt: uint64 ## ikRouteRenewed: effective successor wall expiry (Unix ms)
    response: seq[byte] ## ikDone: the encoded response value
    failure: InvocationFailure ## ikDone, ikSubResult
    closeConn: bool ## ikDone: the payload check ends the connection
    open: bool ## the job's `open`
    cost: int ## ikDone, ikSubResult, ikUnsubResult: the job's `cost`

  JobKind = enum
    jbAdmit
    jbOpenAdmit ## [SPEC RUNTIME §9.3.9.1] Open Admission Control Hello evaluation
    jbOpenRoutePrep
      ## [SPEC TRANSPORT §8.4.3.4] Open Admission provider proof context prep
    jbOpenRouteAdmit
      ## [SPEC TRANSPORT §8.4.3.4] Open Admission provider final admit + redeem
    jbRouteAdmit ## [G414] `consumer` is the peer Runtime, `params` the Hello
    jbRouteRenew
      ## [SPEC TRANSPORT §3.5] `token` is remote session id, `params` the 32-byte ticket
    jbCall
    jbSubscribe ## [5-7b; G413 lifted] `id` = subId, `methodName` = event name
    jbUnsubscribe ## [5-7b; G413 lifted] `id` = subId
    jbClosed
    jbStop

  Job = object
    kind: JobKind
    key: seq[byte]
    run, conn: uint64
    consumer, token: string
    id: uint64 ## jbCall: the Request's
    methodName: string
    params: seq[byte] ## jbCall: the Request's params, encoded (no ref crosses)
    commitment: PayloadCommitment
    channel: seq[byte] ## jbRouteAdmit: the connection's channel binding
    certDeadlineMs: Opt[uint64] ## jbRouteAdmit: TLS certificate `notAfter` (Unix ms)
    schemaOk: bool ## jbOpenRouteAdmit: Hello schema well-formed
    schemaRoot: Digest ## jbOpenRouteAdmit: Hello schema root
    cost: int ## what an Open Admission request holds here (`Conn.held`)
    open: bool ## for an Open Admission connection: `queue` holds it back

  ConnKey = (uint64, uint64) ## the process run, its connection number

  Conn = object
    key: seq[byte] ## the listener's address bytes
    route: bool
      ## [G414] a provider session: its process relays it to the leg; SessionRenewal
      ## frames are intercepted by `listener_core` and judged here (§3.5)
    openAdmission: bool
      ## [SPEC RUNTIME §9.3.9] true for an Open Admission Control or provider connection
    consumer: string ## the forwarded or Open Admission consumer id
    token: string ## the engine's admission; empty until admitted
    closed: seq[string]
      ## the admissions the engine ended that no connection had yet, while this
      ## one was being admitted: its own may be one of them
    response: seq[byte] ## the Hello response, sent once admitted
    admitted: bool
    ending: bool ## close_conn sent: what it still relays is dropped
    session: CalleeConn
    renewal: CalleeRenewal
      ## [SPEC TRANSPORT §3.5] provider session renewal state machine
    openProof: seq[byte] ## pending Open Admission provider proof (wiped after verify)
    openTicket: seq[byte]
      ## pending Open Admission provider raw ticket (wiped after handoff)
    openModule: string
    openSchemaOk: bool
    openSchema: Digest
    openChannel: seq[byte]
    openCertDeadlineMs: Opt[uint64]
    held: int
      ## Open Admission: what its requests hold here from their dispatch to
      ## their answer, each its params and `RequestCost`
    owesTaken: bool ## `rc_taken` waits until `held` is within `openPendingBytes` again

  PendingExport = object
    provKey: ConnKey
    controlRun: uint64
    admToken: string

  RemoteRcObj = object
    engine: Engine
    sup: RemoteSupervisor
    inbox: Channel[Inbox]
    jobs: Channel[Job]
    closing: Atomic[bool] ## [G799] what waits in `inbox` and `jobs` is dropped
    thread: Thread[ptr RemoteRcObj]
    workers: array[MaxWorkers, Thread[ptr RemoteRcObj]]
    spawned: int ## session thread only
    busy: int ## session thread only
    openBusy: int
      ## the jobs of Open Admission connections with the workers; session thread
      ## only
    openWaiting: Deque[Job]
      ## those that wait for one of the workers they may have; session thread only
    limits: TransportLimits

  RemoteRc* = ptr RemoteRcObj

proc rcBoundaryOf(): Boundary =
  let docs = rcDocuments()
  let set = acceptContractSet(docs[0], docs[1], docs[2], AcceptOptions(system: true))
  doAssert set.isOk, "the mirrored Runtime Control contract does not accept"
  let b = boundary(set.get, set.get.primary.root)
  doAssert b.isOk, "the Runtime Control contract gives no boundary"
  b.get

perThread(rcBoundary, Boundary, rcBoundaryOf())

func protocolError(code: ErrorCode): seq[byte] =
  ## [SPEC TRANSPORT §1.3, §2.3, §8.1] Without message or detail: it does not
  ## reveal which condition occurred.
  encodeCbor(
    toCbor(Message(kind: mkProtocolError, protocolError: InvocationFailure(code: code)))
  )

func refusal(code: ErrorCode): HelloFailure =
  failure(code, hrToken, NotAuthorisedMessage)

# The Hello ---------------------------------------------------------------------------

proc judge(
    trust: TrustSnapshot, h: LcnRchHelloJudge, limits: TransportLimits
): Result[string, HelloFailure] =
  ## The forwarded consumer the Hello binds, or why it is refused. [G414] An
  ## empty consumer: a provider session's Hello, which the engine judges.
  # [plan §3.5] The peer again, against this start's snapshot.
  if trust.isNil:
    return err(refusal(ecNotAuthorised))
  let rec = trust.record(h.runtime)
  if rec.isNone or rec.get.status != rsActive or rec.get.revision != h.revision:
    return err(refusal(ecNotAuthorised))
  let (hello, schemaOk) = ?readHello(h.hello, limits)
  # [SPEC RUNTIME l.2741-2742; TRANSPORT §3.1] module, token, schema.
  if hello.module != RuntimeControlModule:
    return ok("")
  # [SPEC RUNTIME l.1694-1699] One deterministic value, nothing after it,
  # owned by the authenticated Runtime.
  if hello.token.len == 0:
    return err(refusal(ecNotAuthorised))
  let a = LogosNSRuntimeModuleInstanceAddress.decode(hello.token).valueOr:
    return err(refusal(ecNotAuthorised))
  if a.runtime_instance_id != h.runtime:
    return err(refusal(ecNotAuthorised))
  let consumer = forwardedId(a.runtime_instance_id, a.module_instance_id)
  if consumer.len == 0:
    return err(refusal(ecNotAuthorised))
  if not schemaOk or hello.schema != rcBoundary().selected:
    return err(
      failure(ecVersionMismatch, hrSchema, "the Hello schema is not Runtime Control")
    )
  ok(consumer)

proc helloResponse(limits: TransportLimits): Result[seq[byte], EnvelopeError] =
  ## [SPEC RUNTIME l.1701] The response token is empty.
  encodeMessage(
    Message(
      kind: mkHello,
      hello:
        Hello(module: RuntimeControlModule, token: @[], schema: rcBoundary().selected),
    ),
    limits.payloadDepth,
    limits.peerFrameLimit,
  )

# Workers ---------------------------------------------------------------------------------

when defined(lcnTestHooks):
  from std/os import sleep

  var
    closeRouteDelayMs: Atomic[int]
    holdAdmitted: Atomic[bool]
    heldAdmitted: Atomic[int]
    mostHeld: Atomic[int]
    openWaiting: Atomic[int]
    holdSession: Atomic[bool]
    sessionDelayMs: Atomic[int]
    framesIn: Atomic[int]

  proc holdSessionForTests*(on: bool) =
    ## [G799] The session thread handles no message while this is on.
    holdSession.store(on)

  proc setSessionDelayForTests*(ms: int) =
    ## [G799] Each message waits `ms` on the session thread before it is handled, as
    ## on a loaded Runtime; 0 turns it off.
    sessionDelayMs.store(ms)

  proc framesInForTests*(): int =
    ## [G799] How many messages the remote side has sent the inbound Runtime Control.
    framesIn.load

  proc setCloseRouteDelayForTests*(ms: int) =
    ## [IMPL; G573] Each `close_route` a forwarded consumer sends here waits
    ## `ms` on its worker before its checks, as on a loaded Runtime; 0 turns it
    ## off.
    closeRouteDelayMs.store(ms)

  proc holdAdmittedForTests*(on: bool) =
    ## [IMPL] The engine's answer to a Hello waits on its worker while this is
    ## on, so that the engine can end the admission before the answer arrives.
    holdAdmitted.store(on)

  proc heldAdmittedForTests*(): int =
    ## The answers waiting.
    heldAdmitted.load

  proc mostHeldForTests*(): int =
    ## [IMPL; G1358] The most one Open Admission connection held here (`Conn.held`)
    ## since the last call.
    mostHeld.exchange(0)

  proc openWaitingForTests*(): int =
    ## [IMPL] The jobs of Open Admission connections that wait for a worker.
    openWaiting.load

  proc awaitAdmittedForTests() =
    heldAdmitted += 1
    while holdAdmitted.load:
      sleep(1)
    heldAdmitted -= 1

proc invoke(r: RemoteRc, j: var Job): Inbox =
  ## One Runtime Control Request of a forwarded consumer, in RUNTIME's order
  ## of checks (l.1824-1835).
  result =
    Inbox(kind: ikDone, open: j.open, run: j.run, conn: j.conn, id: j.id, cost: j.cost)
  let bare = j.methodName
  let marked = rcBoundary().marked(bare).request
  defer:
    if marked:
      wipe(j.params) # [DECISIONS G276]
  when defined(lcnTestHooks):
    let late = closeRouteDelayMs.load
    if late > 0 and bare == "close_route":
      sleep(late)
  let authorized = r.engine.rcAuthorizeMethod(j.consumer, j.token, bare)
  if authorized.isErr:
    result.failure = authorized.error
    return
  let decoded = decodeCbor(j.params)
  if decoded.isErr:
    result.failure = InvocationFailure(code: ecModule)
    return
  let request = envelope.Request(
    id: j.id, methodName: bare, params: decoded.get, commitment: j.commitment
  )
  defer:
    if marked:
      wipe(request.params)
  let checked = rcBoundary().checkRequestPayload(request)
  if checked.isErr:
    case checked.error.kind
    of rjClose:
      result.closeConn = true
      result.code = checked.error.failure.code
      return
    of rjRespond:
      result.failure = checked.error.failure
      return
    of rjOwner:
      discard # the schema failure: the invocation answers it, with its detail
  let res = r.engine.rcInvoke(j.consumer, j.token, bare, j.params, authorized = true)
  if res.isErr:
    result.failure = res.error
    return
  result.ok = true
  result.response = res.get

proc workerMain(r: RemoteRc) {.thread.} =
  while true:
    var j: Job
    try:
      j = r.jobs.recv()
    except Exception:
      return # [IMPL] the channel's hooks: not expected
    if j.kind != jbStop and r.closing.load:
      wipe(j.params)
      wipe(j.channel)
      continue
    case j.kind
    of jbStop:
      return
    of jbAdmit:
      let t = r.engine.remoteAdmit(j.key, j.consumer)
      when defined(lcnTestHooks):
        awaitAdmittedForTests()
      r.inbox.send(
        Inbox(
          kind: ikAdmitted,
          open: j.open,
          run: j.run,
          conn: j.conn,
          token: t.get(""),
          code: (if t.isOk: ecOk else: t.error.code),
        )
      )
    of jbOpenAdmit:
      let a =
        r.engine.openAdmissionAdmit(j.key, j.params, j.run, j.conn, j.certDeadlineMs)
      when defined(lcnTestHooks):
        awaitAdmittedForTests()
      r.inbox.send(
        Inbox(
          kind: ikOpenAdmitted,
          open: j.open,
          run: j.run,
          conn: j.conn,
          token: (if a.isOk: a.get.token else: ""),
          name: (if a.isOk: a.get.consumer else: ""),
          body: (if a.isOk: a.get.resultBytes else: newSeq[byte]()),
          code: (if a.isOk: ecOk else: a.error.code),
        )
      )
    of jbOpenRoutePrep:
      let p = r.engine.openRoutePrep(j.key, j.methodName, j.params, j.channel)
      wipe(j.params)
      wipe(j.channel)
      r.inbox.send(
        Inbox(
          kind: ikOpenRoutePrepped,
          open: j.open,
          run: j.run,
          conn: j.conn,
          ok: p.isOk,
          token: (if p.isOk: p.get.admissionToken else: ""),
          controlRun: (if p.isOk: p.get.controlRun else: 0'u64),
          controlConn: (if p.isOk: p.get.controlConnId else: 0'u64),
          body: (if p.isOk: p.get.ctxDigest else: newSeq[byte]()),
        )
      )
    of jbOpenRouteAdmit:
      let a = r.engine.openRouteAdmit(
        j.key, j.token, j.methodName, j.schemaOk, j.schemaRoot, j.params, j.channel,
        j.certDeadlineMs,
      )
      wipe(j.params)
      wipe(j.channel)
      r.inbox.send(
        Inbox(
          kind: ikRouteAdmitted,
          open: j.open,
          run: j.run,
          conn: j.conn,
          token: (if a.isOk: a.get.token else: ""),
          path: (if a.isOk: a.get.path else: ""),
          body: (if a.isOk: a.get.hello else: newSeq[byte]()),
          code: (if a.isOk: ecOk else: a.error.code),
        )
      )
    of jbRouteAdmit:
      let a = r.engine.remoteRouteAdmit(
        j.key, j.consumer, j.channel, j.params, j.certDeadlineMs
      )
      wipe(j.channel)
      wipe(j.params) # its ticket, spent or refused
      r.inbox.send(
        Inbox(
          kind: ikRouteAdmitted,
          open: j.open,
          run: j.run,
          conn: j.conn,
          token: (if a.isOk: a.get.token else: ""),
          path: (if a.isOk: a.get.path else: ""),
          body: (if a.isOk: a.get.hello else: newSeq[byte]()),
          code: (if a.isOk: ecOk else: a.error.code),
        )
      )
    of jbRouteRenew:
      let res = r.engine.remoteRouteRenew(j.key, j.token, j.params)
      wipe(j.params) # [SPEC TRANSPORT §8.1.1] raw ticket never retained
      r.inbox.send(
        Inbox(
          kind: ikRouteRenewed,
          open: j.open,
          run: j.run,
          conn: j.conn,
          ok: res.isOk,
          expiresAt: (if res.isOk: res.get else: 0'u64),
          failure: (if res.isErr: res.error else: InvocationFailure()),
        )
      )
    of jbClosed:
      r.engine.remoteClosed(j.token)
    of jbCall:
      r.inbox.send(r.invoke(j))
    of jbSubscribe:
      let res = r.engine.remoteRcSubscribe(j.consumer, j.token, j.id, j.methodName)
      r.inbox.send(
        Inbox(
          kind: ikSubResult,
          open: j.open,
          run: j.run,
          conn: j.conn,
          id: j.id,
          cost: j.cost,
          ok: res.isOk,
          failure: (if res.isErr: res.error else: InvocationFailure()),
        )
      )
    of jbUnsubscribe:
      r.engine.remoteRcUnsubscribe(j.consumer, j.token, j.id)
      r.inbox.send(
        Inbox(
          kind: ikUnsubResult,
          open: j.open,
          run: j.run,
          conn: j.conn,
          id: j.id,
          cost: j.cost,
        )
      )

# The session thread ------------------------------------------------------------------------

proc give(r: RemoteRc, j: sink Job) =
  ## A job for the workers; one more worker while all are busy.
  inc r.busy
  if r.busy > r.spawned and r.spawned < MaxWorkers:
    try:
      createThread(r.workers[r.spawned], workerMain, r)
      inc r.spawned
    except ResourceExhaustedError:
      discard # a busy worker takes it
  r.jobs.send(j)

proc queue(r: RemoteRc, j: sink Job) =
  ## [SPEC TRANSPORT §8.6; IMPL] A job, given to the workers at once unless it is
  ## for an Open Admission connection and those keep as many workers busy as
  ## they may (`openControlWorkers`). It then waits here. A worker is in the
  ## engine for as long as the Capability Authority evaluates: without this a
  ## few slow evaluations for strangers held up every enrolled Runtime.
  if j.open:
    if r.openBusy >= r.engine.limits.openControlWorkers:
      r.openWaiting.addLast(j)
      when defined(lcnTestHooks):
        openWaiting.store(r.openWaiting.len)
      return
    inc r.openBusy
  r.give(j)

proc served(r: RemoteRc, m: Inbox) =
  ## `m` is a worker's answer: the worker is free for the next job.
  dec r.busy
  if m.open:
    dec r.openBusy
    while r.openWaiting.len > 0 and r.openBusy < r.engine.limits.openControlWorkers:
      inc r.openBusy
      r.give(r.openWaiting.popFirst())
      when defined(lcnTestHooks):
        openWaiting.store(r.openWaiting.len)

proc forget(r: RemoteRc, k: ConnKey) =
  ## Connection `k` is gone: what waits here for it is not begun, so that
  ## connections that come and go leave nothing behind.
  if r.openWaiting.anyIt((it.run, it.conn) == k):
    var rest: Deque[Job]
    while r.openWaiting.len > 0:
      var j = r.openWaiting.popFirst()
      if (j.run, j.conn) == k:
        wipe(j.params) # a ticket
        wipe(j.channel)
      else:
        rest.addLast(move j)
    r.openWaiting = move rest
    when defined(lcnTestHooks):
      openWaiting.store(r.openWaiting.len)

proc send(r: RemoteRc, run: uint64, msgs: varargs[LcnRchMessage]) =
  r.sup.post(run, msgs)

proc endConn(r: RemoteRc, k: ConnKey, c: var Conn, last: openArray[byte]) =
  ## Ends a connection from this side: `last` sent first, if any.
  if c.ending:
    return
  c.ending = true
  if last.len > 0:
    r.send(k[0], toMessage(LcnRchRcOut(id: k[1], frame: @last)))
  r.send(k[0], toMessage(LcnRchCloseConn(id: k[1])))

proc hold(c: var Conn, params: int): int =
  ## Counts a request of an Open Admission connection as held here; what
  ## `letGo` takes off again. An enrolled Runtime's is not counted.
  if c.openAdmission:
    result = params + RequestCost
    c.held += result
    when defined(lcnTestHooks):
      if c.held > mostHeld.load: # the session thread alone
        mostHeld.store(c.held)

proc letGo(r: RemoteRc, k: ConnKey, c: var Conn, cost: int) =
  ## A request of `c` ended. The listener reads on once the rest is within the
  ## limit.
  c.held -= cost
  if c.owesTaken and c.held <= r.engine.limits.openPendingBytes:
    c.owesTaken = false
    if not c.ending:
      r.send(k[0], toMessage(LcnRchRcTaken(id: k[1])))

proc overtaken(r: RemoteRc, k: ConnKey, c: var Conn, token: string): bool =
  ## Whether the engine ended admission `token` before its answer came here
  ## (`ikClose` found no connection with it). The connection then ends, and is
  ## not answered as an admitted one.
  result = token in c.closed
  c.closed = @[]
  if result:
    c.token = token
    r.endConn(k, c, [])

proc act(r: RemoteRc, k: ConnKey, c: var Conn, acts: seq[CalleeAction]) =
  for a in acts:
    if c.ending:
      return
    case a.kind
    of caDispatch:
      if a.introspection:
        # [SPEC TRANSPORT §8.1] `logos.schema`: the Runtime Control contract's,
        # from its mirrored text.
        let v = schemaResponse(rcBoundary().contracts, rcBoundary().selected)
        let o =
          if v.isOk:
            RcOutcome(ok: true, response: v.get)
          else:
            RcOutcome(ok: false, failure: InvocationFailure(code: ecModule))
        let bytes = c.session.respond(a.request.id, o)
        if bytes.isSome:
          r.send(k[0], toMessage(LcnRchRcOut(id: k[1], frame: bytes.get)))
        r.act(k, c, c.session.workEnded(a.request.id))
      else:
        var params = encodeCbor(a.request.params)
        if c.session.marked(a.request.methodName).request:
          wipe(a.request.params) # [DECISIONS G276] encoded: the tree is done
        let cost = c.hold(params.len)
        r.queue(
          Job(
            kind: jbCall,
            run: k[0],
            conn: k[1],
            consumer: c.consumer,
            token: c.token,
            id: a.request.id,
            methodName: a.request.methodName,
            params: move params,
            commitment: a.request.commitment,
            cost: cost,
            open: c.openAdmission,
          )
        )
    of caSend:
      r.send(k[0], toMessage(LcnRchRcOut(id: k[1], frame: a.bytes)))
    of caStop:
      discard # its CANCELLED is committed; the invocation runs to its end
    of caSubscribe:
      # [5-7b; G413 lifted; RUN-0676, RUN-0677] Serve Runtime Control event
      # subscriptions to remote forwarded consumers via the engine.
      r.queue(
        Job(
          kind: jbSubscribe,
          run: k[0],
          conn: k[1],
          consumer: c.consumer,
          token: c.token,
          id: a.subId,
          methodName: a.event,
          cost: c.hold(0),
          open: c.openAdmission,
        )
      )
    of caUnsubscribe:
      r.queue(
        Job(
          kind: jbUnsubscribe,
          run: k[0],
          conn: k[1],
          consumer: c.consumer,
          token: c.token,
          id: a.id,
          cost: c.hold(0),
          open: c.openAdmission,
        )
      )
    of caSessionRenewal:
      var t = a.renewalTicket
      wipe(t)
      r.endConn(k, c, protocolError(ecInvalidParams))
    of caClose:
      r.endConn(k, c, a.close.send.get(newSeq[byte]()))

proc refuseOpen(
    r: RemoteRc, k: ConnKey, news: OpenNews, why: string, code: Opt[ErrorCode]
) =
  ## Refuses an Open Admission Hello this side judged. `why` is for the
  ## Runtime's observation (RUNTIME l.3427-3440): the caller gets `code` alone,
  ## or nothing.
  r.engine.diagnoseOpen(
    news,
    why,
    (
      if news == onHelloRefused: "Open Admission Hello refused: "
      else: "an Open Admission provider connection was refused: "
    ) & why,
  )
  r.send(
    k[0],
    toMessage(
      LcnRchHelloRefuse(
        id: k[1], response: (if code.isSome: protocolError(code.get) else: @[])
      )
    ),
  )

proc onFrame(
    r: RemoteRc,
    conns: var Table[ConnKey, Conn],
    pendingExports: var Table[uint64, PendingExport],
    trust: TrustSnapshot,
    m: Inbox,
) =
  let msg = carrier.decodeMessage(m.body).valueOr:
    return
  type K = LcnRchMessageKind
  case msg.kind
  of K.lcn_Rch_hello_judge:
    let h = msg.arm_lcn_Rch_hello_judge
    let k = (m.run, h.id)
    if isOpenListenerKey(m.key):
      # [SPEC TRANSPORT §3.1, §8.4.3; RUNTIME §9.3.9.1] Open Admission listener
      # (unauthenticated TLS client; exact ALPN "logos.remote.open.tls-tcp").
      let parsed = readHello(h.hello, r.limits)
      if parsed.isErr:
        let f = parsed.error
        r.refuseOpen(
          k,
          onHelloRefused,
          "malformed Hello",
          if f.peer:
            Opt.none(ErrorCode)
          else:
            Opt.some(f.code),
        )
        return
      let (hello, schemaOk) = parsed.get
      if hello.module == RuntimeControlModule:
        # Step 3b: token MUST be exact deterministic-CBOR export_reference BEFORE schema check.
        if hello.token.len == 0 or
            LogosNSRuntimeExportReference.decode(hello.token).isErr:
          r.refuseOpen(
            k, onHelloRefused, "malformed export_reference", Opt.some(ecNotAuthorised)
          )
          return
        # Step 3c: schema check BEFORE export validation.
        if not schemaOk or hello.schema != rcBoundary().selected:
          r.refuseOpen(
            k,
            onHelloRefused,
            "the Hello schema is not Runtime Control",
            Opt.some(ecVersionMismatch),
          )
          return
        conns[k] = Conn(key: m.key, openAdmission: true)
        r.queue(
          Job(
            kind: jbOpenAdmit,
            key: m.key,
            run: m.run,
            conn: h.id,
            params: hello.token,
            certDeadlineMs: h.cert_deadline_ms,
            open: true,
          )
        )
        return
      # Separate Open Admission provider connection: token MUST be open-provider-token.
      var tok = decodeOpenProviderToken(hello.token).valueOr:
        r.refuseOpen(
          k, onSessionRefused, "its token is malformed", Opt.some(ecNotAuthorised)
        )
        return
      conns[k] = Conn(
        key: m.key,
        route: true,
        openAdmission: true,
        openProof: tok.proof,
        openTicket: tok.ticket,
        openModule: hello.module,
        openSchemaOk: schemaOk,
        openSchema: hello.schema,
        openChannel: h.binding,
        openCertDeadlineMs: h.cert_deadline_ms,
      )
      r.queue(
        Job(
          kind: jbOpenRoutePrep,
          key: m.key,
          run: m.run,
          conn: h.id,
          methodName: hello.module,
          params: tok.ticket,
          channel: h.binding,
          open: true,
        )
      )
      return
    let consumer = judge(trust, h, r.limits)
    if consumer.isErr:
      let f = consumer.error
      r.send(
        m.run,
        toMessage(
          LcnRchHelloRefuse(
            id: h.id, response: (if f.peer: @[] else: protocolError(f.code))
          )
        ),
      )
      return
    if consumer.get.len == 0:
      # [G414] A provider session: the engine redeems its ticket.
      conns[k] = Conn(key: m.key, route: true)
      r.queue(
        Job(
          kind: jbRouteAdmit,
          key: m.key,
          run: m.run,
          conn: h.id,
          consumer: h.runtime,
          params: h.hello,
          channel: h.binding,
          certDeadlineMs: h.cert_deadline_ms,
        )
      )
      return
    let response = helloResponse(r.limits)
    if response.isErr:
      r.send(
        m.run, toMessage(LcnRchHelloRefuse(id: h.id, response: protocolError(ecModule)))
      )
      return
    conns[k] = Conn(key: m.key, consumer: consumer.get, response: response.get)
    r.queue(
      Job(kind: jbAdmit, key: m.key, run: m.run, conn: h.id, consumer: consumer.get)
    )
  of K.lcn_Rch_exported_key:
    # [SPEC TRANSPORT §8.4.3.4; PLAN-C3] Constant-time exporter proof verification
    # BEFORE ticket redemption! Proof mismatch fails Hello without consuming ticket.
    let ek = msg.arm_lcn_Rch_exported_key
    var pe: PendingExport
    if not pendingExports.pop(ek.id, pe):
      return
    let k = pe.provKey
    var proofMatched = false
    var found = false
    var admitJob: Job
    conns.withValue(k, c):
      found = true
      if not c.ending and ek.ok and ek.key.isSome and ek.key.get.len == 32 and
          constantTimeEq(c.openProof, ek.key.get):
        proofMatched = true
        admitJob = Job(
          kind: jbOpenRouteAdmit,
          key: c.key,
          run: k[0],
          conn: k[1],
          token: pe.admToken,
          methodName: c.openModule,
          schemaOk: c.openSchemaOk,
          schemaRoot: c.openSchema,
          params: c.openTicket,
          channel: c.openChannel,
          certDeadlineMs: c.openCertDeadlineMs,
          open: true,
        )
      wipe(c.openProof)
      wipe(c.openTicket)
      wipe(c.openChannel)
    if not found:
      return
    if proofMatched:
      r.queue(move admitJob)
    else:
      r.refuseOpen(
        k,
        onSessionRefused,
        if ek.ok:
          "the proof of its ticket does not match its Control connection"
        else:
          "its Control connection is gone",
        Opt.some(ecNotAuthorised),
      )
      conns.del(k)
  of K.lcn_Rch_rc_in:
    let x = msg.arm_lcn_Rch_rc_in
    let k = (m.run, x.id)
    # [SPEC TRANSPORT §8.6 (TRN-0378, TRN-0379); IMPL] An Open Admission
    # listener reads the connection's next frame once this one is answered with
    # `rc_taken`: a caller faster than the Runtime waits, and fills nothing.
    var taken = isOpenListenerKey(m.key)
    conns.withValue(k, c):
      if c.admitted and not c.ending:
        if c.route:
          # [SPEC TRANSPORT §3.5] Intercepted SessionRenewal / wrong-direction
          # SessionRenewalResult on an established remote provider session.
          let act = c.renewal.receive(x.frame, r.limits)
          case act.kind
          of rcaClose:
            r.endConn(k, c[], act.close.send.get(newSeq[byte]()))
          of rcaEvaluate:
            r.queue(
              Job(
                kind: jbRouteRenew,
                key: c.key,
                run: k[0],
                conn: k[1],
                token: c.token,
                params: act.ticket,
                open: c.openAdmission,
              )
            )
        else:
          r.act(k, c[], c.session.receive(x.frame))
      if c.held > r.engine.limits.openPendingBytes:
        c.owesTaken = true
        taken = false
    if taken:
      r.send(m.run, toMessage(LcnRchRcTaken(id: x.id)))
  of K.lcn_Rch_conn_closed:
    let k = (m.run, msg.arm_lcn_Rch_conn_closed.id)
    var c: Conn
    if conns.pop(k, c):
      wipe(c.openProof)
      wipe(c.openTicket)
      wipe(c.openChannel)
      r.forget(k)
      if c.route:
        c.renewal.close()
      else:
        c.session.lose()
      if c.token.len > 0:
        r.queue(Job(kind: jbClosed, token: c.token))
  else:
    discard

proc sessionMain(r: RemoteRc) {.thread.} =
  var conns: Table[ConnKey, Conn]
  var pendingExports: Table[uint64, PendingExport]
  var nextExportId = 0'u64
  var trust: TrustSnapshot = nil
  while true:
    var m: Inbox
    try:
      m = r.inbox.recv()
    except Exception:
      m = Inbox(kind: ikStop) # [IMPL] the channel's hooks: not expected
    when defined(lcnTestHooks):
      if m.kind != ikStop:
        while holdSession.load:
          sleep(1)
        if not r.closing.load:
          sleep(sessionDelayMs.load)
    if m.kind != ikStop and r.closing.load:
      wipe(m.body)
      wipe(m.response)
      continue
    case m.kind
    of ikStop:
      for _ in 0 ..< r.spawned:
        r.jobs.send(Job(kind: jbStop))
      for i in 0 ..< r.spawned:
        joinThread(r.workers[i])
      return
    of ikFrame:
      r.onFrame(conns, pendingExports, trust, m)
    of ikEnded:
      var goneExp: seq[uint64]
      for eid, pe in pendingExports:
        if pe.controlRun == m.run or pe.provKey[0] == m.run:
          goneExp.add(eid)
      for eid in goneExp:
        var pe: PendingExport
        if pendingExports.pop(eid, pe) and pe.provKey[0] != m.run:
          var pc: Conn
          if conns.pop(pe.provKey, pc):
            wipe(pc.openProof)
            wipe(pc.openTicket)
            wipe(pc.openChannel)
            r.refuseOpen(
              pe.provKey,
              onSessionRefused,
              "its Control connection is gone",
              Opt.some(ecNotAuthorised),
            )
      var gone: seq[ConnKey]
      for k in conns.keys:
        if k[0] == m.run:
          gone.add(k)
      for k in gone:
        var c: Conn
        if conns.pop(k, c):
          wipe(c.openProof)
          wipe(c.openTicket)
          wipe(c.openChannel)
          r.forget(k)
          if c.token.len > 0:
            r.queue(Job(kind: jbClosed, token: c.token))
    of ikClose:
      var unmet = m.tokens
      for k, c in conns.mpairs:
        if c.token.len > 0 and c.token in m.tokens:
          unmet.keepItIf(it != c.token)
          r.endConn(k, c, [])
      if unmet.len > 0:
        for c in conns.mvalues:
          if c.token.len == 0:
            c.closed.add(unmet)
    of ikAdmitted:
      r.served(m)
      let k = (m.run, m.conn)
      var found = false
      conns.withValue(k, c):
        found = true
        if m.code == ecOk and r.overtaken(k, c[], m.token):
          discard
        elif m.code == ecOk:
          c.token = m.token
          c.admitted = true
          c.session = calleeConn(rcBoundary(), r.limits, deferPayload = true)
          r.send(k[0], toMessage(LcnRchHelloAdmit(id: k[1], response: c.response)))
        else:
          r.send(
            k[0],
            toMessage(LcnRchHelloRefuse(id: k[1], response: protocolError(m.code))),
          )
      if found and m.code != ecOk:
        conns.del(k)
      elif not found and m.code == ecOk:
        # Ended while it was being admitted.
        r.queue(Job(kind: jbClosed, token: m.token))
    of ikOpenAdmitted:
      r.served(m)
      let k = (m.run, m.conn)
      var found = false
      var admitOk = false
      conns.withValue(k, c):
        found = true
        if m.code == ecOk and r.overtaken(k, c[], m.token):
          admitOk = true # it stays until its `conn_closed`
        elif m.code == ecOk:
          let resp = encodeMessage(
            Message(
              kind: mkHello,
              hello: Hello(
                module: RuntimeControlModule,
                token: m.body,
                schema: rcBoundary().selected,
              ),
            ),
            r.limits.payloadDepth,
            OpenFirstFrameLimit,
          )
          if resp.isOk:
            admitOk = true
            c.consumer = m.name
            c.token = m.token
            c.admitted = true
            c.session = calleeConn(rcBoundary(), r.limits, deferPayload = true)
            r.send(k[0], toMessage(LcnRchHelloAdmit(id: k[1], response: resp.get)))
          else:
            r.send(
              k[0],
              toMessage(
                LcnRchHelloRefuse(id: k[1], response: protocolError(ecNotAuthorised))
              ),
            )
            r.queue(Job(kind: jbClosed, token: m.token))
        else:
          # [SPEC RUNTIME §9.3.9; TRANSPORT §3.1] Uniform NOT_AUTHORISED with
          # NO message and NO detail on any post-export Open Admission refusal.
          r.send(
            k[0],
            toMessage(
              LcnRchHelloRefuse(id: k[1], response: protocolError(ecNotAuthorised))
            ),
          )
      if found and not admitOk:
        conns.del(k)
      elif not found and m.code == ecOk:
        r.queue(Job(kind: jbClosed, token: m.token))
    of ikOpenRoutePrepped:
      r.served(m)
      let k = (m.run, m.conn)
      var sentExport = false
      var found = false
      conns.withValue(k, c):
        found = true
        if m.ok and not c.ending and m.body.len == 32:
          inc nextExportId
          pendingExports[nextExportId] =
            PendingExport(provKey: k, controlRun: m.controlRun, admToken: m.token)
          r.send(
            m.controlRun,
            toMessage(
              LcnRchExportKey(id: nextExportId, conn_id: m.controlConn, context: m.body)
            ),
          )
          sentExport = true
        else:
          wipe(c.openProof)
          wipe(c.openTicket)
          wipe(c.openChannel)
          r.send(
            k[0],
            toMessage(
              LcnRchHelloRefuse(id: k[1], response: protocolError(ecNotAuthorised))
            ),
          )
      if found and not sentExport:
        conns.del(k)
    of ikRouteAdmitted:
      r.served(m)
      let k = (m.run, m.conn)
      var found = false
      conns.withValue(k, c):
        found = true
        if m.code == ecOk and r.overtaken(k, c[], m.token):
          discard
        elif m.code == ecOk:
          c.token = m.token
          c.admitted = true
          c.renewal = calleeRenewal(enabled = true)
          # [G414] `response` is what a leg that cannot be opened answers.
          r.send(
            k[0],
            toMessage(
              LcnRchHelloAdmit(
                id: k[1],
                response: protocolError(ecNotReady),
                leg: Opt.some(LcnRchLeg(path: m.path, hello: m.body)),
              )
            ),
          )
        else:
          r.send(
            k[0],
            toMessage(LcnRchHelloRefuse(id: k[1], response: protocolError(m.code))),
          )
      wipe(m.body) # [G414] the local ticket: the frame holds its copy
      if found and m.code != ecOk:
        conns.del(k)
      elif not found and m.code == ecOk:
        r.queue(Job(kind: jbClosed, token: m.token))
    of ikRouteRenewed:
      r.served(m)
      let k = (m.run, m.conn)
      conns.withValue(k, c):
        if not c.ending and c.route and c.admitted:
          let bytes =
            if m.ok:
              c.renewal.commitOk(m.expiresAt)
            else:
              let fail =
                if c.openAdmission and m.failure.code == ecNotAuthorised:
                  InvocationFailure(code: ecNotAuthorised)
                else:
                  m.failure
              c.renewal.commitErr(fail)
          if bytes.isSome:
            r.send(k[0], toMessage(LcnRchRcOut(id: k[1], frame: bytes.get)))
    of ikDone:
      r.served(m)
      let k = (m.run, m.conn)
      conns.withValue(k, c):
        r.letGo(k, c[], m.cost)
        if m.closeConn:
          r.endConn(k, c[], protocolError(m.code))
        else:
          var o = RcOutcome(ok: false, failure: m.failure)
          if m.ok:
            let v = decodeCbor(m.response)
            o =
              if v.isOk:
                RcOutcome(ok: true, response: v.get)
              else:
                RcOutcome(ok: false, failure: InvocationFailure(code: ecModule))
          let bytes = c.session.respond(m.id, o)
          if bytes.isSome and not c.ending:
            r.send(k[0], toMessage(LcnRchRcOut(id: k[1], frame: bytes.get)))
          r.act(k, c[], c.session.workEnded(m.id))
    of ikSubResult:
      r.served(m)
      let k = (m.run, m.conn)
      conns.withValue(k, c):
        r.letGo(k, c[], m.cost)
        if not c.ending:
          let fail =
            if m.ok:
              Opt.none(InvocationFailure)
            else:
              Opt.some(m.failure)
          let res = c.session.subscriptionResult(m.id, fail)
          if res.isSome:
            r.send(k[0], toMessage(LcnRchRcOut(id: k[1], frame: res.get)))
    of ikUnsubResult:
      r.served(m)
      let k = (m.run, m.conn)
      conns.withValue(k, c):
        r.letGo(k, c[], m.cost)
        if not c.ending:
          let res = c.session.subscriptionResult(m.id, Opt.none(InvocationFailure))
          if res.isSome:
            r.send(k[0], toMessage(LcnRchRcOut(id: k[1], frame: res.get)))
    of ikEvent:
      for k, c in conns.mpairs:
        if c.token == m.token and c.admitted and not c.ending and not c.route:
          let val = decodeCbor(m.body)
          if val.isOk:
            let pub = c.session.publish(m.id, val.get)
            if pub.isOk:
              r.send(k[0], toMessage(LcnRchRcOut(id: k[1], frame: pub.get)))
          break
    of ikSubEnd:
      for k, c in conns.mpairs:
        if c.token == m.token and c.admitted and not c.ending and not c.route:
          let ended = c.session.endSubscription(m.id)
          if ended.isSome:
            r.send(k[0], toMessage(LcnRchRcOut(id: k[1], frame: ended.get)))
          break
    of ikUpdateTrust:
      let upd = LcnRchMessage.decode(m.body)
      if upd.isOk and upd.get.kind == LcnRchMessageKind.lcn_Rch_snapshot:
        let parsed = snapshotOf(upd.get.arm_lcn_Rch_snapshot)
        if parsed.isOk:
          trust = parsed.get

# Inbound hooks (the supervision thread, or the engine's caller) -------------------------------

proc inFrame(
    data: pointer, key: seq[byte], run: uint64, body: seq[byte]
) {.nimcall, gcsafe, raises: [].} =
  cast[RemoteRc](data).inbox.send(Inbox(kind: ikFrame, key: key, run: run, body: body))
  when defined(lcnTestHooks):
    framesIn += 1

proc inEnded(
    data: pointer, key: seq[byte], run: uint64
) {.nimcall, gcsafe, raises: [].} =
  cast[RemoteRc](data).inbox.send(Inbox(kind: ikEnded, key: key, run: run))

proc inClose(data: pointer, tokens: seq[string]) {.nimcall, gcsafe, raises: [].} =
  cast[RemoteRc](data).inbox.send(Inbox(kind: ikClose, tokens: tokens))

proc inRcEvent(
    data: pointer, token: string, subId: uint64, event: string, bytes: seq[byte]
) {.nimcall, gcsafe, raises: [].} =
  cast[RemoteRc](data).inbox.send(
    Inbox(kind: ikEvent, token: token, id: subId, name: event, body: bytes)
  )

proc inRcSubEnd(
    data: pointer, token: string, subId: uint64, code: ErrorCode
) {.nimcall, gcsafe, raises: [].} =
  cast[RemoteRc](data).inbox.send(
    Inbox(kind: ikSubEnd, token: token, id: subId, code: code)
  )

# The handle ------------------------------------------------------------------------------

proc newRemoteRc*(e: Engine, sup: RemoteSupervisor, snapshot: seq[byte]): RemoteRc =
  ## Serves remote Runtime Control for the listeners `sup` runs, from the
  ## trust snapshot `snapshot` (one encoded `lcn.rch_snapshot`), and becomes
  ## `sup`'s inbound side. Nil when its thread cannot start.
  let r = createShared(RemoteRcObj)
  r.engine = e
  r.sup = sup
  r.limits = defaultLimits()
  r.inbox.open()
  r.jobs.open()
  r.inbox.send(Inbox(kind: ikUpdateTrust, body: snapshot))
  try:
    createThread(r.thread, sessionMain, r)
  except ResourceExhaustedError:
    r.inbox.close()
    r.jobs.close()
    {.cast(gcsafe).}:
      `=destroy`(r[]) # its channels are closed; nothing else shares it
    freeShared(r)
    return nil
  sup.setEngine(e) # [G571] failed handshakes, recorded where the Runtime's are
  sup.setInbound(
    RemoteInbound(
      data: r,
      frame: inFrame,
      ended: inEnded,
      close: inClose,
      rcEvent: inRcEvent,
      rcSubEnd: inRcSubEnd,
    )
  )
  r

proc drainClose[T](ch: var Channel[T]) =
  ## [IMPL; G798] Closes `ch` once whatever is still queued in it is destroyed:
  ## under ORC `send` moves a value into the channel's buffer and `close` frees
  ## that buffer without destroying it (as `loader/core` and `authority/core`
  ## close theirs).
  while true:
    try:
      let (ok, _) = ch.tryRecv()
      if not ok:
        break
    except Exception:
      break
  ch.close()

proc updateTrust*(r: RemoteRc, snapshot: seq[byte]) =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7] Replaces the inbound Hello verifier's
  ## trust snapshot on the session thread.
  if r != nil:
    r.inbox.send(Inbox(kind: ikUpdateTrust, body: snapshot))

proc stopRemote*(sup: RemoteSupervisor, rrc: RemoteRc) =
  ## [IMPL-DECISION G799] After the engine's shutdown and the source side's stop: ends the
  ## remote processes and joins every thread of both sides. Once; either may be nil.
  ##
  ## `sup` and `rrc` stay until `freeRemote`: the engine has `sup` as its driver, whose
  ## calls lead to `rrc`.
  if rrc != nil:
    # First, so that a backlog costs no time and nothing new begins while the
    # processes end.
    rrc.closing.store(true)
  # Before the workers are joined: one may wait for its answer.
  stopRemoteSupervisor(sup)
  if rrc != nil:
    rrc.inbox.send(Inbox(kind: ikStop))
    joinThread(rrc.thread)

proc freeRemote*(sup: RemoteSupervisor, rrc: RemoteRc) =
  ## [IMPL-DECISION G799] After `stopRemote`, once the engine is freed.
  if rrc != nil:
    # [IMPL; G798] A worker that ends a forwarded call after the session thread
    # read `ikStop` leaves its answer in the inbox.
    rrc.inbox.drainClose()
    rrc.jobs.drainClose()
    {.cast(gcsafe).}:
      `=destroy`(rrc[]) # its channels are closed; nothing else shares it
    freeShared(rrc)
  freeRemoteSupervisor(sup)

{.pop.}
