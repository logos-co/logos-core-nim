## RUNTIME §4.1, §6.2, §7.5; TRANSPORT §3.1, §4, §6, §8.1, §8.2; DECISIONS I90,
## G257: the provider half of transported local routes. The Runtime serves a
## direct provider at an endpoint of its own (G257, owner batch B decision 6):
## the provider's code runs in this process, on the engine's call workers,
## while its consumers reach it over `logos.local.unix-stream`.
##
## [Rev R11] This half never touches the engine's state, so 4b-3 can run it in a
## Module Host. On the Runtime thread it keeps:
## - the endpoints, one per provider realization, made lazily the first time a
##   transported route to that realization is established [IMPL];
## - the sessions, by accepted `ConnId`, each bound to the route its ticket
##   named, and the served invocations dispatched on it;
## - the orders the Runtime gives it (`EndpointOrders`): stop serving,
##   terminate, drain, close.
## The engine is its Session Authority in 4b-2: it judges Hellos (ticket store,
## state checks), admits calls, and ends sessions; it passes the results in.
## The served invocations themselves are `asynccall.AsyncCall`s with a session
## origin; this half holds them only as opaque `CallRef`s (`ports.nim`).
##
## [IMPL] Every command it submits is uncharged, so a Runtime-thread submit is
## never busy (`tport.submitOwner`).

{.push raises: [], gcsafe.}

import std/[monotimes, sets, tables]
import results
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/outcome
import ../transport/hello
import ../transport/io/[api, endpoint, sock]
import ./[ports, tport]

export results, ports

type
  EndpointState* = enum
    esServing ## `cmdServe` sent; accepting
    esStopped ## `cmdStopServing` sent: established sessions stay (§2.5)
    esFailed ## the I/O thread refused it (`evServeFailed`)

  ServedEndpoint* = ref object ## One endpoint of one provider realization.
    id*: EndpointId
    realization*: string ## the provider instance and its attempt
    instance*: string ## the provider instance
    provider*: string ## its provider record
    module*: string
    ep*: Endpoint
    callee*: CalleeEndpoint ## what a Hello is checked against
    state*: EndpointState
    listening*: bool
    sessions*: HashSet[ConnId]
    system*: bool
      ## [G492; TRN-0330] the system-service endpoint of a marked Package
      ## Manager: every session accepted here is a system-service session,
      ## judged against the system ticket store alone
    inProcess*: bool
      ## [G125 (b)] socketless virtual endpoint served via `cmdServeVirtual` +
      ## `cmdAdoptCallee` (anonymous `socketpair` legs, no filesystem socket)

  Session* = ref object
    ## One accepted connection, from its Hello verdict until `evClosed`.
    conn*: ConnId
    endpoint*: EndpointId
    route*: string ## the route its ticket named (TRANSPORT l.930-935)
    consumer*: string ## the ticket record's consumer, never the caller's word
    consumerAttempt*: string ## the attempt that established the route
    generation*: uint64 ## its own invocation-path generation (G177)
    endsAt*: Opt[int64]
      ## [Rev R1; TRN-0317] its bound decision's end on the engine's monotonic
      ## clock: the Runtime terminates it then, also after a renewal
    established*: bool ## `evEstablished` came
    draining*: bool ## [Rev R1] no new admission; closes once its calls end
    drainUntil*: Opt[MonoTime]
    ended*: bool ## terminate or close was ordered
    materialized*: bool
      ## [SPEC RUNTIME §9.3.16] true when this same-Runtime provider session was
      ## established via `materialize_route` (updated in place on `renew_route`)
    calls*: OrderedTable[uint64, CallRef]
      ## dispatched Requests not yet ended, by id: the served invocations
    subs*: OrderedTable[uint64, string]
      ## [plan §2.7, Rev R7] the active subscriptions, by id: recorded on the
      ## Runtime thread before the successful SubscriptionResult is sent
    system*: bool
      ## [G492; TRANSPORT l.1084] a system-service session: no consumer and
      ## no route; `binding` names the system-service binding it serves
    binding*: uint64

  Served* = ref object
    tport: TransportPorts
    base: string ## `runtime.endpoint_dir`
    limits*: TransportLimits ## for `acceptHello`
    nextEndpoint: EndpointId
    nextGeneration: uint64
    endpoints*: OrderedTable[EndpointId, ServedEndpoint]
    byRealization: Table[string, EndpointId]
    sessions*: OrderedTable[ConnId, Session]

proc newServed*(tport: TransportPorts, base: string): Served =
  Served(
    tport: tport,
    base: base,
    limits: tport.config.connLimits().get(defaultLimits()),
    nextGeneration: 1'u64 shl 40, # [IMPL] apart from handle generations
  )

func isServed*(conn: ConnId): bool =
  ## Accepted connections are the provider half's; lower ids are links.
  conn >= AcceptedConnBase

proc submit(sv: Served, cmd: sink IoCommand) =
  discard sv.tport.submitOwner(cmd)

# Endpoints ------------------------------------------------------------------------

proc endpointOf*(sv: Served, realization: string): ServedEndpoint =
  ## The serving endpoint of a provider realization, or nil.
  let id = sv.byRealization.getOrDefault(realization)
  result = sv.endpoints.getOrDefault(id)
  if result != nil and result.state != esServing:
    result = nil

proc openEndpoint*(
    sv: Served,
    realization, instance, provider, module: string,
    contracts: seq[Digest],
    primary: ContractInput,
): Result[ServedEndpoint, string] =
  ## [SPEC TRANSPORT §8.2; G58; plan §2.5] Creates and validates the endpoint
  ## on this thread, then hands a duplicate of its listener to the I/O thread.
  ## The socket is listening in the kernel before this returns, and `cmdServe`
  ## precedes any later `cmdConnect` in the loop's order, so a route can be
  ## returned `ready` at once (RUNTIME l.3014).
  let ep = createEndpoint(sv.base, module, sv.tport.config.listenBacklog).valueOr:
    return err("the endpoint cannot be created: " & error.msg)
  validateEndpoint(ep).isOkOr:
    discard removeEndpoint(ep)
    return err("the endpoint is not valid: " & error.msg)
  let fd = dupFd(ep.listener)
  if fd < 0:
    discard removeEndpoint(ep)
    return err("the listener cannot be duplicated")
  inc sv.nextEndpoint
  let e = ServedEndpoint(
    id: sv.nextEndpoint,
    realization: realization,
    instance: instance,
    provider: provider,
    module: module,
    ep: ep,
    callee: CalleeEndpoint(
      # [IMPL-DECISION G257] the Hello's `module` (TRANSPORT l.443): the
      # flat module name; the realization is bound by the endpoint itself
      endpoint: ep.path,
      provider: module,
      contracts: contracts,
    ),
    state: esServing,
  )
  let r = sv.tport.submitOwner(
    IoCommand(
      kind: cmdServe, endpoint: e.id, listener: fd, served: e.callee, contract: primary
    )
  )
  if r != sbOk:
    discard fdClose(fd)
    discard removeEndpoint(ep)
    return err("the transport is stopping")
  sv.endpoints[e.id] = e
  sv.byRealization[realization] = e.id
  ok(e)

proc openInProcessEndpoint*(
    sv: Served,
    realization, instance, provider, module: string,
    contracts: seq[Digest],
    primary: ContractInput,
): Result[ServedEndpoint, string] =
  ## [G125 (b)] Registers a socketless virtual served endpoint (`inproc:<id>`)
  ## on the I/O thread via `cmdServeVirtual` so in-process remote provider
  ## sessions can adopt anonymous `socketpair` legs without creating any
  ## filesystem unix-stream socket (works on iOS and Android SELinux shell).
  inc sv.nextEndpoint
  let id = sv.nextEndpoint
  let virtualPath = "inproc:" & $id
  let e = ServedEndpoint(
    id: id,
    realization: realization,
    instance: instance,
    provider: provider,
    module: module,
    ep: Endpoint(path: virtualPath, listener: -1),
    callee:
      CalleeEndpoint(endpoint: virtualPath, provider: module, contracts: contracts),
    state: esServing,
    inProcess: true,
  )
  let r = sv.tport.submitOwner(
    IoCommand(
      kind: cmdServeVirtual,
      endpoint: e.id,
      listener: -1,
      served: e.callee,
      contract: primary,
    )
  )
  if r != sbOk:
    return err("the transport is stopping")
  sv.endpoints[e.id] = e
  sv.byRealization[realization] = e.id
  ok(e)

proc openHosted*(
    sv: Served, id: EndpointId, realization, instance, provider, module: string
): Result[ServedEndpoint, string] =
  ## [SPEC LOADER §5.3; RUN-0200; G273] A hosted provider's endpoint, made and
  ## validated before its Module Host is spawned: the host gets a copy of the
  ## listener and serves it with its own loop; the Runtime keeps its copy and
  ## the path for validation and removal. Registered as serving, with no
  ## contract until its realization is adopted (`adoptHosted`), so no Hello
  ## passes before then.
  let ep = createEndpoint(sv.base, module, sv.tport.config.listenBacklog).valueOr:
    return err("the endpoint cannot be created: " & error.msg)
  validateEndpoint(ep).isOkOr:
    discard removeEndpoint(ep)
    return err("the endpoint is not valid: " & error.msg)
  let e = ServedEndpoint(
    id: id,
    realization: realization,
    instance: instance,
    provider: provider,
    module: module,
    ep: ep,
    callee: CalleeEndpoint(endpoint: ep.path, provider: module),
    state: esServing,
  )
  sv.endpoints[id] = e
  sv.byRealization[realization] = id
  ok(e)

proc openHostedSystem*(
    sv: Served, id: EndpointId, realization, instance, provider, module: string
): Result[ServedEndpoint, string] =
  ## [G492; TRANSPORT l.1063, l.1098, TRN-0182..0186] The marked Package
  ## Manager's system-service endpoint, made and validated before its host is
  ## spawned beside its provider endpoint: a fresh private directory and an
  ## exact path of its own [IMPL], the listener passed as fd 6. No Hello
  ## passes until the binding's creation (`engine.checkSystemBinding`) gives it
  ## the binding's contract.
  let ep = createEndpoint(sv.base, module, sv.tport.config.listenBacklog).valueOr:
    return err("the system-service endpoint cannot be created: " & error.msg)
  validateEndpoint(ep).isOkOr:
    discard removeEndpoint(ep)
    return err("the system-service endpoint is not valid: " & error.msg)
  let e = ServedEndpoint(
    id: id,
    realization: realization,
    instance: instance,
    provider: provider,
    module: module,
    ep: ep,
    callee: CalleeEndpoint(endpoint: ep.path, provider: module),
    state: esServing,
    system: true,
  )
  sv.endpoints[id] = e
  ok(e)

proc adoptHosted*(
    sv: Served, id: EndpointId, contracts: seq[Digest]
): Result[void, string] =
  ## [TRN-0185; RUN-0223] Before the provider is `ready`: the path is still
  ## the socket the Runtime made, and the endpoint takes the realization's
  ## contracts. The host already listens: it answered `initialized` only once
  ## its loop did (LDR-0083).
  let e = sv.endpoints.getOrDefault(id)
  if e.isNil or e.state != esServing:
    return err("the endpoint no longer serves")
  validateEndpoint(e.ep).isOkOr:
    return err(error.msg)
  e.callee.contracts = contracts
  e.listening = true
  ok()

proc maybeRemove(sv: Served, e: ServedEndpoint) =
  ## [SPEC RUNTIME l.1088] Removed once it no longer serves and its last
  ## session has closed.
  if e.state == esServing or e.sessions.len > 0:
    return
  sv.endpoints.del(e.id)
  if sv.byRealization.getOrDefault(e.realization) == e.id:
    sv.byRealization.del(e.realization)
  if not e.inProcess:
    discard removeEndpoint(e.ep)

proc listening*(sv: Served, id: EndpointId) =
  let e = sv.endpoints.getOrDefault(id)
  if e != nil:
    e.listening = true

proc serveFailed*(sv: Served, id: EndpointId): ServedEndpoint =
  ## `evServeFailed`: the endpoint is unusable; nil when unknown.
  result = sv.endpoints.getOrDefault(id)
  if result != nil and result.state == esServing:
    result.state = esFailed
    sv.maybeRemove(result)

proc stopServing*(sv: Served, id: EndpointId) =
  ## [plan §2.5] `EndpointOrders.stopServing`: no new connection; established
  ## sessions stay until their routes' ends close them.
  let e = sv.endpoints.getOrDefault(id)
  if e == nil or e.state != esServing:
    return
  e.state = esStopped
  sv.submit(IoCommand(kind: cmdStopServing, stopEndpoint: id))
  sv.maybeRemove(e)

proc stopServingAll*(sv: Served) =
  ## [SPEC RUNTIME l.3713-3716] Shutdown, step 1.
  var ids: seq[EndpointId]
  for id in sv.endpoints.keys:
    ids.add(id)
  for id in ids:
    sv.stopServing(id)

proc stopServingRealization*(sv: Served, instance: string) =
  ## [L3] The provider instance left `ready`: none of its endpoints serves.
  var ids: seq[EndpointId]
  for id, e in sv.endpoints:
    if e.instance == instance and e.state == esServing:
      ids.add(id)
  for id in ids:
    sv.stopServing(id)

proc removeAll*(sv: Served) =
  ## [plan §2.9] At close: every endpoint still present is removed; the I/O
  ## thread has stopped.
  for e in sv.endpoints.values:
    if not e.inProcess:
      discard removeEndpoint(e.ep)
  sv.endpoints.clear()
  sv.byRealization.clear()
  sv.sessions.clear()

# Hello ----------------------------------------------------------------------------

proc admitted*(
    sv: Served,
    conn: ConnId,
    e: ServedEndpoint,
    est: Established,
    consumerAttempt: string,
    earlier = Opt.none(ContractInput),
): Session =
  ## [plan §2.5 Hello steps 3-5] The Hello passed and its ticket was redeemed:
  ## the session is recorded at the verdict. Its end at its decision's expiry
  ## is the Runtime's timer (`endsAt`), so the I/O end timer is not armed.
  ## `earlier`: the selected earlier contract's input (G394), which the I/O
  ## thread accepts at the endpoint's first session on it.
  inc sv.nextGeneration
  result = Session(
    conn: conn,
    endpoint: e.id,
    route: est.binding.route,
    consumer: est.binding.consumer,
    consumerAttempt: consumerAttempt,
    generation: sv.nextGeneration,
    endsAt: est.binding.expires,
  )
  sv.sessions[conn] = result
  e.sessions.incl(conn)
  sv.submit(
    IoCommand(
      conn: conn,
      kind: cmdAdmit,
      verdict: AdmitVerdict(
        kind: avEstablished,
        response: est.response,
        binding: est.binding,
        endsIn: Opt.none(int64),
        earlier: earlier,
      ),
    )
  )

proc admittedSystem*(
    sv: Served, conn: ConnId, e: ServedEndpoint, est: SystemEstablished
): Session =
  ## [G492; TRN-0340..0345] A system-service Hello passed and its ticket was
  ## redeemed: the session serves the binding, with no consumer and no route
  ## (TRANSPORT l.1084). The loop enforces the binding's scope throughout:
  ## the methods it permits and no event (TRN-0344, TRN-0345).
  inc sv.nextGeneration
  result = Session(
    conn: conn,
    endpoint: e.id,
    generation: sv.nextGeneration,
    system: true,
    binding: est.binding.binding,
  )
  sv.sessions[conn] = result
  e.sessions.incl(conn)
  let b = est.binding
  sv.submit(
    IoCommand(
      conn: conn,
      kind: cmdAdmit,
      verdict: AdmitVerdict(
        kind: avEstablished,
        response: est.response,
        binding: RouteBinding(
          provider: b.provider,
          contract: b.contract,
          endpoint: b.endpoint,
          access: RouteAccess(
            methods: Opt.some(b.methods),
            publishEvents: Opt.some(b.events),
            subscribeEvents: Opt.some(b.events),
          ),
        ),
        endsIn: Opt.none(int64),
      ),
    )
  )

proc refused*(sv: Served, conn: ConnId, f: HelloFailure) =
  ## A Hello check failed: its code, unless the peer sent it.
  sv.submit(
    IoCommand(
      conn: conn,
      kind: cmdAdmit,
      verdict: AdmitVerdict(kind: avFailed, code: f.code, peer: f.peer),
    )
  )

proc unavailable*(sv: Served, conn: ConnId) =
  ## [SPEC TRANSPORT §3.1 step 3] The Hello was not evaluated: MODULE_ERROR,
  ## and its ticket stays live.
  sv.submit(
    IoCommand(conn: conn, kind: cmdAdmit, verdict: AdmitVerdict(kind: avUnavailable))
  )

proc established*(sv: Served, conn: ConnId) =
  let s = sv.sessions.getOrDefault(conn)
  if s != nil:
    s.established = true

# Served invocations ---------------------------------------------------------------

proc session*(sv: Served, conn: ConnId): Session =
  sv.sessions.getOrDefault(conn)

func subscribed*(s: Session, event: string): bool =
  ## [SPEC RUNTIME l.1159] The session has an active subscription to
  ## `event`: an ordinary publication of it is one Event to this connection.
  for e in s.subs.values:
    if e == event:
      return true
  false

proc addCall*(s: Session, requestId: uint64, call: CallRef) =
  s.calls[requestId] = call

proc respondFailure*(sv: Served, conn: ConnId, requestId: uint64, code: ErrorCode) =
  ## A Request answered with `code` before any served invocation exists; its
  ## work has ended.
  sv.submit(
    IoCommand(
      conn: conn,
      kind: cmdRespond,
      requestId: requestId,
      outcome: CallOutcome(ok: false, failure: InvocationFailure(code: code)),
      workEnded: true,
    )
  )

proc finishDrain(sv: Served, s: Session)

proc callEnded*(sv: Served, conn: ConnId, requestId: uint64) =
  ## [SPEC TRANSPORT §6, §8.6] Nothing of the served invocation runs any more:
  ## its slot is released (a no-op when its Response said so). [Rev R1] A
  ## draining session whose last served call ended finishes its termination
  ## (TRANSPORT l.977).
  sv.submit(IoCommand(conn: conn, kind: cmdWorkEnded, endedId: requestId))
  let s = sv.sessions.getOrDefault(conn)
  if s == nil:
    return
  s.calls.del(requestId)
  if s.draining and s.calls.len == 0:
    sv.finishDrain(s)

# Orders -----------------------------------------------------------------------------

proc terminate*(sv: Served, s: Session): seq[CallRef] =
  ## [plan §2.8 step 4] `EndpointOrders.terminate`: an authority end. The
  ## session terminates: ProtocolError NOT_AUTHORISED when writable, then close
  ## (TRANSPORT l.966-979). Its served invocations were decided before (a
  ## Request not yet admitted answered NOT_AUTHORISED, l.971; an admitted one
  ## left unanswered, which its consumer fails TRANSPORT_ERROR at the close,
  ## l.979, RUNTIME l.1271; P5 Q3 (a)). Returns them: they commit nothing any
  ## more. A draining session is raised to NOT_AUTHORISED (RUNTIME l.1267).
  if s.ended:
    return
  s.ended = true
  for c in s.calls.values:
    result.add(c)
  sv.submit(
    IoCommand(
      conn: s.conn, kind: cmdTerminate, termCode: ecNotAuthorised, termPhase: tpWhole
    )
  )

proc drain*(sv: Served, s: Session, deadline: MonoTime) =
  ## [Rev R1; SPEC TRANSPORT l.977] `EndpointOrders.drain`: a readiness end
  ## terminates with NOT_READY. The session stops admitting at once: a new
  ## Request gets response-err NOT_READY without dispatch, a Subscribe or
  ## Unsubscribe a failed result NOT_READY, and every subscription ends.
  ## In-flight Requests commit their own results (the permitted bounded
  ## completion, l.974; one the end's cancellation made CANCELLED is left
  ## unanswered, `invoke.endedByRoute`); once its last served call ended, or
  ## at `deadline`, ProtocolError NOT_READY and close.
  if s.ended or s.draining:
    return
  s.draining = true
  s.drainUntil = Opt.some(deadline)
  sv.submit(
    IoCommand(
      conn: s.conn, kind: cmdTerminate, termCode: ecNotReady, termPhase: tpBegin
    )
  )
  if s.calls.len == 0:
    sv.finishDrain(s)

proc finishDrain(sv: Served, s: Session) =
  ## [SPEC TRANSPORT l.977] The drain's end: ProtocolError NOT_READY (or
  ## NOT_AUTHORISED when an authority end raised it) and close.
  if s.ended:
    return
  s.ended = true
  sv.submit(
    IoCommand(
      conn: s.conn, kind: cmdTerminate, termCode: ecNotReady, termPhase: tpFinish
    )
  )

proc close*(sv: Served, s: Session) =
  ## `EndpointOrders.close`: at once, with no ProtocolError.
  if s.ended:
    return
  s.ended = true
  sv.submit(IoCommand(conn: s.conn, kind: cmdClose))

proc checkDrains*(sv: Served, now: MonoTime) =
  ## Draining sessions past their deadline close.
  var due: seq[Session]
  for s in sv.sessions.values:
    if s.draining and not s.ended and s.drainUntil.isSome and now >= s.drainUntil.get:
      due.add(s)
  for s in due:
    sv.finishDrain(s)

proc nextDrain*(sv: Served): Opt[MonoTime] =
  var t = Opt.none(MonoTime)
  for s in sv.sessions.values:
    if s.draining and not s.ended and s.drainUntil.isSome:
      if t.isNone or s.drainUntil.get < t.get:
        t = s.drainUntil
  t

proc closed*(sv: Served, conn: ConnId): Session =
  ## `evClosed` on a served connection: the session is gone (nil when it was
  ## never admitted). Its calls stay in the returned record for the Runtime;
  ## the endpoint goes once it no longer serves and has no session.
  var s: Session
  if not sv.sessions.pop(conn, s):
    return nil
  let e = sv.endpoints.getOrDefault(s.endpoint)
  if e != nil:
    e.sessions.excl(conn)
    sv.maybeRemove(e)
  s.ended = true
  s
