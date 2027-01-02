## What an anonymous caller can do to a Runtime: one that connects over Open
## Admission (RUNTIME §9.3.9; TRANSPORT §8.4.3), with no enrollment, each
## connection a new consumer. The engine is called as its remote side calls it
## (`invoke.nim`), without a listener process or TLS: the driver is a stand-in,
## and the fake Capability Authority decides, so that a case can make many
## admissions and hold an evaluation. `test_remote_open_admission.nim` has the
## same consumers over TLS.
##
## - marked methods: no remote profile's route permits one (RUNTIME l.3149;
##   TRANSPORT l.1315), at each of the target's four checks;
## - what the Runtime keeps for them, all of it within limits: once an admission
##   ended, its audit records and the records of its ended routes, for an
##   observer (RUNTIME §9.3.9.2 l.2990, l.3000; §9.3.14 l.3420);
## - how long it keeps an admission that nothing uses;
## - what it records of them: diagnostics and call records with limits of their
##   own, so that none of an enrolled Runtime or a local module goes for one;
## - how it evaluates their admissions again after a policy change;
## - what it asks the authority and tells others because of them.

when defined(posix) or defined(windows):
  import std/[atomics, os, sequtils, strutils, tables]
  from std/times import initDuration
  import chronos except milliseconds
  import unittest2
  import results
  import ./support/requirelog
  import logos_sdk_common/base/clock
  import logos_sdk_common/cbor
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/iface/[accept, outcome]
  import logos_sdk_common/testing/[repopaths, specdata]
  import logos_sdk/testing/fixtures/meter_impl
  import logos_sdk/testing/generated/meter_module_calls
  import
    ../src/logos_core/runtime/[
      authz, engine, forwarded, invoke, plumbing, rcaddress, remotemarked, remoterecords
    ]
  from ../src/logos_core/authority/audit import ofAdmission
  from ../src/logos_core/authority/facts import freeSharedFacts, newSharedFacts
  from ../src/logos_core/authority/logos_capability_authority_types import
    LogosNSCapabilityAuthorityEvaluateRequest, decode
  from ../src/logos_core/authority/scopes import AdmissionRoutePrefix, GrantStatusKind
  from ../src/logos_core/runtime/routes import selectContract, methodRoot
  from ../src/logos_core/remote/leg import LegTransport, openLeg, readLeg, writeLeg
  import ../src/logos_core/transport/[boundary, session]
  from ../src/logos_core/transport/hello import helloRequest
  when defined(windows):
    from ../src/logos_core/transport/io/winasync import closeWait
  import ../src/logos_core/transport/io/peercred
  import
    ../src/logos_core/testing/kit/vault_impl,
    ../src/logos_core/testing/generated/vault_module_calls
  import ../src/logos_core/testing/[kittree, shortdir, slowdown]
  import ./support/[fakeca, openprovider, roomytransport]

  const
    ThisRuntime = "5d2e8c71-3a4b-4e6f-9a1b-2c3d4e5f6a02"
    PeerRuntime = "0b6f3c3e-9d0f-4c1a-8f43-7a8f2b9b1a01" ## an enrolled one
    Peer = "m1" ## its consumer
    MeterModule = "meter_module"
    MeterChanged = "meter.changed_event" ## its event, `{value: uint64}`
    VaultModule = "vault_module"
    MeterId = "meter-1"
    VaultId = "vault-1"
    Ca = "ca"

  let
    work = scratchBase(repoRoot(1) / "build") / "remote-anonymous"
    shortBase = makeShortBase("lcnan", "/c999/12345678/logos_meter_module.sock")
    meterSet = acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet
    meterRoot = meterSet.primary.root
    meterB = boundary(meterSet, meterRoot).tryGet
    vaultSet = acceptContractSet(readFile(coreKitDir / "vault_module.cddl")).tryGet
    vaultRoot = vaultSet.primary.root
    vault = selectContract(
      ModuleBinding(module: VaultModule, primary: Opt.some(vaultSet.primary)),
      vaultRoot,
      vaultSet.context,
    ).get
    peekOnly = LogosNSRuntimeControlRouteAccess(
      methods: Opt.some(@[@(vault.methodRoot("peek").get)])
    )
    meterStatic = checkStaticRegistration(
      "meter", takingAdmissions(0, MeterModule, meterModuleStaticSymbols())
    ).tryGet
    vaultStatic = checkStaticRegistration(
      "vault", takingAdmissions(1, VaultModule, vaultModuleStaticSymbols())
    ).tryGet
  removeDir(work)
  createDir(work)

  # A module of this Runtime that watches its lists, as logosd's orchestrator ----------------

  const
    WatcherModule = "watcher_module"
    WatcherId = "watcher-1"

  var
    watcherRc: ptr LogosRuntimeControlBinding ## since its last init
    watcherTold: Atomic[int] ## the events it got
    watcherStays: Atomic[bool] ## while true, its destroy does not return

  proc watcherName(): cstring {.cdecl, gcsafe, raises: [].} =
    WatcherModule

  proc watcherInit(
      input: ptr LogosModuleInitInput, outCtx: ptr ptr LogosModuleContext
  ): LogosResult {.cdecl, gcsafe, raises: [].} =
    watcherRc = input.runtimeControl
    outCtx[] = cast[ptr LogosModuleContext](addr watcherTold)
    LogosResult()

  proc watcherDestroy(ctx: ptr LogosModuleContext) {.cdecl, gcsafe, raises: [].} =
    while watcherStays.load:
      os.sleep(5)

  proc watcherEvent(
      name: cstring, data: ptr UncheckedArray[uint8], len: csize_t, userData: pointer
  ) {.cdecl, gcsafe, raises: [].} =
    watcherTold += 1

  let watcherStatic = checkStaticRegistration(
    "watcher",
    [
      ("logos_watcher_module_MODULE_name", cast[pointer](watcherName)),
      ("logos_watcher_module_MODULE_init", cast[pointer](watcherInit)),
      ("logos_watcher_module_MODULE_destroy", cast[pointer](watcherDestroy)),
    ],
  ).tryGet

  # The remote side's stand-in ------------------------------------------------------------

  proc startHook(
      data: pointer, key: seq[byte], host: string, port: uint16
  ): Result[void, EngineError] {.nimcall, gcsafe, raises: [].} =
    ok()

  proc stopHook(data: pointer, key: seq[byte]) {.nimcall, gcsafe, raises: [].} =
    discard

  proc closeHook(data: pointer, tokens: seq[string]) {.nimcall, gcsafe, raises: [].} =
    discard

  var observed: Channel[seq[byte]] ## the events of the enrolled Runtime's observer
  observed.open()

  var ended: Channel[(uint64, ErrorCode)] ## and the ends of its subscriptions
  ended.open()

  proc subEndHook(
      data: pointer, token: string, subId: uint64, code: ErrorCode
  ) {.nimcall, gcsafe, raises: [].} =
    try:
      {.cast(gcsafe).}:
        ended.send((subId, code))
    except Exception:
      discard

  proc eventHook(
      data: pointer, token: string, subId: uint64, event: string, bytes: seq[byte]
  ) {.nimcall, gcsafe, raises: [].} =
    try:
      {.cast(gcsafe).}:
        observed.send(bytes)
    except Exception:
      discard

  # The Runtime ---------------------------------------------------------------------------

  func at(port: uint16, profile: string): LogosNSRuntimeRemoteListenerAddress =
    LogosNSRuntimeRemoteListenerAddress(
      kind:
        LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
      arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
        host: "127.0.0.1", port: port, profile: profile
      ),
    )

  let
    openAt = at(7001, RemoteOpenTlsTcp) ## the Open Admission listener
    mutualAt = at(7002, RemoteTlsTcp) ## the enrolled Runtimes'
    openKey = addressKey(openAt)
    mutualKey = addressKey(mutualAt)

  type
    Fx = ref object
      e: plumbing.Engine
      meterP, vaultP: string ## provider ids
      peer, peerToken: string
        ## the enrolled Runtime's consumer and its Runtime Control connection
      conns: uint64

    Admission = object
      token, consumer: string

  var
    cases = 0
    live: Fx ## until `finish`

  proc rc(
      f: Fx, consumer, token, bare: string, request: seq[byte]
  ): Result[seq[byte], InvocationFailure] =
    ## A Runtime Control call as the remote side makes it.
    f.e.rcInvoke(consumer, token, bare, request)

  proc newFx(tune: proc(c: var EngineConfig) = nil): Fx =
    ## A started Runtime: an Open Admission listener and a mutual one, the
    ## authority, and a meter and a vault that take Open Admission consumers,
    ## both exported through both listeners.
    inc cases
    resetFake()
    var cfg = defaultConfig(work / ("c" & $cases))
    cfg.runtimeInstanceId = ThisRuntime
    cfg.stopDeadline = initDuration(seconds = 10 * Slow)
    cfg.statics = @[meterStatic, vaultStatic, watcherStatic, fakeCaRegistration()]
    cfg.authority = Opt.some(
      AuthorityPolicy(instance: Ca, evaluationDeadline: initDuration(seconds = 60))
    )
    cfg.endpointDir = shortBase / ("c" & $cases)
    cfg.transport = Opt.some(roomyTransport())
    cfg.remote = Opt.some(
      RemoteSetup(
        listeners: @[
          LogosNSRuntimeControlRemoteListenerRecord(
            address: openAt, enabled: true, runtime_control_enabled: true
          ),
          LogosNSRuntimeControlRemoteListenerRecord(
            address: mutualAt, enabled: true, runtime_control_enabled: true
          ),
        ],
        driver: RemoteDriver(
          start: startHook,
          stop: stopHook,
          close: closeHook,
          rcEvent: eventHook,
          rcSubEnd: subEndHook,
        ),
      )
    )
    # A case makes more admissions in a second than the defaults let one listener.
    cfg.limits.openEvalRatePerSecPerListener = 10_000
    cfg.limits.openEvalRatePerSecTotal = 10_000
    if tune != nil:
      tune(cfg)
    let e = newEngine(cfg)
    result = Fx(e: e)
    live = result
    discard e.create(fakeCaRecord(), Ca).tryGet
    doAssert e.start(Ca).tryGet.state == msReady
    for (id, module, binding, root) in [
      (MeterId, MeterModule, "meter", meterRoot),
      (VaultId, VaultModule, "vault", vaultRoot),
    ]:
      let p = e.create(
        ModuleRecord(
          module: module,
          strategy: stDirectStatic,
          binding: binding,
          primaryContract: Opt.some(root),
        ),
        id,
      ).tryGet.providerId
      doAssert e.start(id).tryGet.state == msReady
      if id == MeterId:
        result.meterP = p
      else:
        result.vaultP = p
    result.peer = forwardedId(PeerRuntime, Peer)
    result.peerToken = e.remoteAdmit(mutualKey, result.peer).tryGet
    for listener in [openAt, mutualAt]:
      for p in [result.meterP, result.vaultP]:
        let r = result.rc(
          result.peer,
          result.peerToken,
          "set_provider_export",
          encode(
            LogosNSRuntimeControlSetProviderExportRequest(
              `export`: LogosNSRuntimeControlProviderExportRecord(
                listener: listener,
                provider: LogosNSRuntimeModuleProviderAddress(provider: p),
                enabled: true,
              )
            )
          ).tryGet,
        )
        doAssert r.isOk, $r.error

  proc finish(f: Fx) =
    release()
    f.e.shutdown()
    check f.e.close(initDuration(seconds = 10 * Slow))
    if live == f:
      live = nil

  template until(cond: untyped): bool =
    ## `cond` within a deadline that no passing run comes near.
    block:
      let deadline = Moment.now() + chronos.seconds(20 * Slow)
      while not (cond) and Moment.now() < deadline:
        os.sleep(5)
      cond

  proc leftover() =
    if live != nil:
      live.finish()

  proc exportOf(provider: string): seq[byte] =
    encode(LogosNSRuntimeExportReference(listener: openAt, provider: provider)).tryGet

  proc hello(f: Fx, provider: string): Result[Admission, EngineError] =
    ## An anonymous caller's Open Admission Hello for `provider`.
    inc f.conns
    let a = ?f.e.openAdmissionAdmit(openKey, exportOf(provider), 1, f.conns)
    ok(Admission(token: a.token, consumer: a.consumer))

  proc establish(
      f: Fx,
      a: Admission,
      key: string,
      provider = "",
      root = meterRoot,
      scope = LogosNSRuntimeControlRouteAccess(),
  ): Result[LogosNSRuntimeControlRouteRecord, InvocationFailure] =
    ## A route of admission `a`; of the meter without `provider`.
    let bytes = ?f.rc(
      a.consumer,
      a.token,
      "establish_route",
      encode(
        LogosNSRuntimeControlEstablishRouteRequest(
          request_key: key,
          contract: SchemaCommitment(schema_root: @root),
          cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
            kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
          ),
          provider: Opt.some(
            LogosNSRuntimeModuleProviderAddress(
              provider: (if provider.len > 0: provider else: f.meterP)
            )
          ),
          access: scope,
        )
      ).tryGet,
    )
    ok(LogosNSRuntimeControlEstablishRouteResponse.decode(bytes).tryGet.routes[0])

  proc renew(
      f: Fx, a: Admission, key, route: string
  ): Result[LogosNSRuntimeControlRouteRecord, InvocationFailure] =
    let bytes = ?f.rc(
      a.consumer,
      a.token,
      "renew_route",
      encode(LogosNSRuntimeControlRenewRouteRequest(request_key: key, route: route)).tryGet,
    )
    ok(LogosNSRuntimeControlRenewRouteResponse.decode(bytes).tryGet.route)

  func ticketOf(r: LogosNSRuntimeControlRouteRecord): seq[byte] =
    r.invocation.get.arm_1.ticket

  proc session(
      f: Fx, a: Admission, module: string, root: Digest, ticket: seq[byte]
  ): Result[RouteSessionAdmit, EngineError] =
    ## A provider connection's Hello, once its exporter proof checked.
    f.e.openRouteAdmit(
      openKey, a.token, module, true, root, ticket, newSeq[byte](32), Opt.none(uint64)
    )

  type Ask = object
    ## A Runtime Control request that may wait, on a thread of its own; with
    ## `conn`, a Hello.
    e: plumbing.Engine
    conn: uint64
    consumer, token, bare: string
    request, listener: seq[byte]
    done: Atomic[bool]
    ok: bool
    thread: Thread[ptr Ask]

  proc asking(x: ptr Ask) {.thread.} =
    x.ok =
      if x.conn > 0:
        x.e.openAdmissionAdmit(x.listener, x.request, 1, x.conn).isOk
      else:
        x.e.rcInvoke(x.consumer, x.token, x.bare, x.request).isOk
    x.done.store(true)

  proc ask(f: Fx, consumer, token, bare: string, request: seq[byte]): ptr Ask =
    result = createShared(Ask)
    result.e = f.e
    result.consumer = consumer
    result.token = token
    result.bare = bare
    result.request = request
    createThread(result.thread, asking, result)

  proc granted(x: ptr Ask): bool =
    ## Whether it succeeded, once it is answered.
    joinThread(x.thread)
    result = x.ok
    `=destroy`(x[])
    freeShared(x)

  proc askRenew(f: Fx, a: Admission, key, route: string): ptr Ask =
    f.ask(
      a.consumer,
      a.token,
      "renew_route",
      encode(LogosNSRuntimeControlRenewRouteRequest(request_key: key, route: route)).tryGet,
    )

  proc askHello(f: Fx, provider: string): ptr Ask =
    ## `hello` on a thread of its own.
    inc f.conns
    result = createShared(Ask)
    result.e = f.e
    result.listener = openKey
    result.request = exportOf(provider)
    result.conn = f.conns
    createThread(result.thread, asking, result)

  proc askList(f: Fx): ptr Ask =
    ## The enrolled Runtime's `list_routes`.
    f.ask(
      f.peer,
      f.peerToken,
      "list_routes",
      encode(LogosNSRuntimeControlListRoutesRequest()).tryGet,
    )

  proc listed(f: Fx): Table[string, (LogosNSRuntimeControlRouteStateKind, string)] =
    ## What the enrolled Runtime reads in `list_routes`: each route's state and
    ## its failure code.
    var cursor = Opt.none(string)
    while true:
      let page = LogosNSRuntimeControlListRoutesResponse.decode(
        f.rc(
          f.peer,
          f.peerToken,
          "list_routes",
          encode(LogosNSRuntimeControlListRoutesRequest(cursor: cursor)).tryGet,
        ).tryGet
      ).tryGet
      for r in page.routes:
        result[r.route] =
          (r.state.kind, (if r.failure.isSome: r.failure.get.code else: ""))
      cursor = page.next_cursor
      if cursor.isNone:
        return

  proc kept(f: Fx): OpenKept =
    ## What is held now. The records of dropped routes leave when the Runtime
    ## has no message left to handle, which may be after its answer to this.
    f.e.openKeptForTests

  proc hangUp(f: Fx, a: Admission) =
    ## The carrier's report: the Control connection is gone.
    f.e.remoteClosed(a.token)

  proc close(f: Fx, a: Admission, route: string) =
    check f.rc(
      a.consumer,
      a.token,
      "close_route",
      encode(LogosNSRuntimeControlCloseRouteRequest(route: route)).tryGet,
    ).isOk

  type Served = object
    ## A meter session of an admission: what its connection relays, spoken on
    ## the leg.
    leg: LegTransport
    c: CallerConn
    events: seq[uint64] ## the values of the events that came

  proc open(s: RouteSessionAdmit): Served =
    var mine = selfPeerIdentity().tryGet
    defer:
      closePeerIdentity(mine)
    result = Served(leg: (waitFor openLeg(s.path, mine)).tryGet, c: callerConn(meterB))
    doAssert waitFor result.leg.writeLeg(s.hello)
    doAssert (waitFor result.leg.readLeg(1'u32 shl 20)).isSome

  proc opened(f: Fx, a: Admission, key: string): Served =
    ## A new route of `a` to the meter and its session.
    f.session(a, MeterModule, meterRoot, f.establish(a, key).tryGet.ticketOf).tryGet.open

  proc take(k: var Served, withinMs = 20_000 * Slow): seq[CallerEvent] =
    ## What the next frame says; nothing when none comes in time, or the
    ## session closed.
    let next = k.leg.readLeg(1'u32 shl 20)
    if not (waitFor next.withTimeout(chronos.milliseconds(withinMs))):
      return @[]
    let frame = next.value
    if frame.isNone:
      return @[]
    result = k.c.receive(frame.get)
    for ev in result:
      if ev.kind == ceEvent:
        k.events.add(ev.data.entries[0].value.uint)

  proc send(k: var Served, channel: uint32): uint64 =
    let params = encode(MeterReadRequest(channel: channel)).tryGet
    let (id, bytes) = k.c.request("read", decodeCbor(params).tryGet).tryGet
    doAssert waitFor k.leg.writeLeg(bytes)
    id

  proc answerOf(k: var Served, id: uint64): Opt[ErrorCode] =
    ## The outcome of request `id`; none when the connection says no more.
    while true:
      let got = k.take()
      if got.len == 0:
        return Opt.none(ErrorCode)
      for ev in got:
        if ev.kind == ceResponse and ev.id == id:
          return Opt.some(if ev.outcome.ok: ecOk else: ev.outcome.failure.code)

  proc answered(k: var Served, id: uint64): bool =
    ## Whether request `id` succeeded.
    k.answerOf(id) == Opt.some(ecOk)

  proc read(k: var Served, channel: uint32): bool =
    k.answered(k.send(channel))

  proc subscribe(k: var Served, id: uint64): bool =
    doAssert waitFor k.leg.writeLeg(k.c.subscribe(id, MeterChanged).tryGet)
    while true:
      let got = k.take()
      if got.len == 0:
        return false
      for ev in got:
        if ev.kind == ceSubscription and ev.id == id:
          return ev.failure.isNone

  suite "run.remote_anonymous: marked methods (RUNTIME l.3149-3153; TRANSPORT l.1315-1319)":
    teardown:
      leftover()

    test "[RUN-1307] [TRN-0455] over Open Admission a route whose scope permits a marked method is INVALID_PARAMS at establish_route; one narrowed to unmarked methods is made and serves":
      let f = newFx()
      let a = f.hello(f.vaultP).tryGet
      let whole = f.establish(a, "k1", f.vaultP, vaultRoot)
      check whole.isErr
      if whole.isErr:
        check whole.error.code == ecInvalidParams
        check whole.error.message == Opt.some(MarkedRemote)
      check f.e.routes().len == 0
      let narrow = f.establish(a, "k2", f.vaultP, vaultRoot, peekOnly)
      check narrow.isOk
      if narrow.isOk:
        check f.session(a, VaultModule, vaultRoot, narrow.get.ticketOf).isOk
      f.finish()

    test "[RUN-1307] [TRN-0455] [TRN-0456] over Open Admission a route that permits a marked method is refused at renew_route, at a session's first Hello and at a session's renewal":
      let f = newFx()
      let a = f.hello(f.vaultP).tryGet
      let
        first = f.establish(a, "k1", f.vaultP, vaultRoot, peekOnly).tryGet
        second = f.establish(a, "k2", f.vaultP, vaultRoot, peekOnly).tryGet
      # A live session of the first route, on its leg to the provider.
      let s = f.session(a, VaultModule, vaultRoot, first.ticketOf).tryGet
      var mine = selfPeerIdentity().tryGet
      defer:
        closePeerIdentity(mine)
      let leg = (waitFor openLeg(s.path, mine)).tryGet
      check waitFor leg.writeLeg(s.hello)
      check (waitFor leg.readLeg(1'u32 shl 20)).isSome
      # Renewed while narrow: the premise of the refusals below.
      let
        fresh1 = f.renew(a, "k3", first.route).tryGet
        fresh2 = f.renew(a, "k4", first.route).tryGet
      check f.e.remoteRouteRenew(openKey, s.token, fresh1.ticketOf).isErr # replaced
      check f.e.remoteRouteRenew(openKey, s.token, fresh2.ticketOf).isOk
      let fresh3 = f.renew(a, "k5", first.route).tryGet
      # No request leaves a route with a marked method; the target checks again
      # wherever the route is used.
      f.e.widenRouteForTests(first.route)
      f.e.widenRouteForTests(second.route)
      let continued = f.e.remoteRouteRenew(openKey, s.token, fresh3.ticketOf)
      check continued.isErr
      if continued.isErr:
        check continued.error.code == ecNotAuthorised
      let opened = f.session(a, VaultModule, vaultRoot, second.ticketOf)
      check opened.isErr
      if opened.isErr:
        check opened.error.code == ecNotAuthorised
      let renewed = f.renew(a, "k6", first.route)
      check renewed.isErr
      if renewed.isErr:
        check renewed.error.code == ecInvalidParams
      waitFor leg.closeWait()
      f.finish()

  suite "run.remote_anonymous: what the Runtime keeps (RUNTIME §9.3.9.2 l.2990, l.3000; TRANSPORT §8.6)":
    teardown:
      leftover()

    proc busy(f: Fx, a: Admission) =
      ## What a consumer leaves behind: replay answers, an ended route, live
      ## ones, unused tickets, a session.
      let
        r1 = f.establish(a, "k1").tryGet
        r2 = f.establish(a, "k2").tryGet
        r3 = f.establish(a, "k3").tryGet
      f.close(a, r1.route)
      discard f.renew(a, "k4", r2.route).tryGet
      discard f.session(a, MeterModule, meterRoot, r3.ticketOf).tryGet

    test "[RUN-1299] what is left of an admission that ended is its audit records and its ended routes, however it ended: not one replay answer, ticket, session or cached decision of many":
      let f = newFx()
      let before = f.e.routes().len
      # Each caller hangs up before the next one comes.
      for i in 1 .. 60:
        let a = f.hello(f.meterP).tryGet
        f.busy(a)
        if i == 1:
          let k = f.kept
          check (k.admissions, k.connections, k.sessions) == (1, 1, 1)
          check (k.answers, k.live, k.ended, k.records) == (4, 2, 1, 3)
          check k.tickets >= 1
          check k.decisions > 0
        f.hangUp(a)
      check until(f.kept == OpenKept(records: 180))
      check f.e.routes().len == before + 180
      # Several at once, all ended by the authority's deadline and by the switch.
      var live: seq[Admission]
      for i in 1 .. 5:
        live.add(f.hello(f.meterP).tryGet)
        f.busy(live[^1])
      check f.e.setOpenAdmissionEnabled(false).isOk
      for a in live:
        f.hangUp(a)
      check until(f.kept == OpenKept(records: 195))
      check f.e.setOpenAdmissionEnabled(true).isOk
      let last = f.hello(f.meterP).tryGet
      f.busy(last)
      setScript(rule(vDeny, "admission"))
      check publish(PolicyChangedName, policyChanged(1, 2))
      check until(f.kept.admissions == 0)
      f.hangUp(last)
      check until(f.kept == OpenKept(records: 198))
      f.finish()

    test "[IMPL-DECISION G1370] what the Runtime answered strangers drops no answer it gave anyone else, and is limited by diagnostics_kept":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openDiagnosticsKept = 16
      )
      let r = f.establish(Admission(token: f.peerToken, consumer: f.peer), "k1").tryGet
      let others = f.e.answers().filterIt(not it.request.consumer.isAdmissionConsumer)
      check others.len > 0
      # Each caller is some answers; the ring for all others has 4,096 places.
      for i in 1 .. 20:
        discard f.hello("no-such-provider")
        let a = f.hello(f.meterP).tryGet
        f.busy(a)
        f.hangUp(a)
      let after = f.e.answers()
      check others.allIt(it in after)
      let theirs = after.filterIt(
        it.request.consumer.isAdmissionConsumer or
          it.request.route.startsWith(AdmissionRoutePrefix)
      )
      check theirs.len == 16
      # Both kinds together are in the order in which they were given.
      let last = f.renew(Admission(token: f.peerToken, consumer: f.peer), "k2", r.route)
      check last.isOk
      check not f.e.answers()[^1].request.consumer.isAdmissionConsumer
      f.finish()

    test "[RUN-0584] after an admission ended an observer reads in list_routes how each of its routes ended, with the cause; route_state_changed told it when, and the diagnostic of the admission's end names them":
      const ValidMs = 60_000
      var clk = newTestClock()
      defer:
        useClock(systemClock())
        clk.freeClock()
      let f = newFx(
        proc(c: var EngineConfig) =
          c.clock = clk
          useClock(clk)
      )
      proc events(): seq[LogosNSRuntimeControlRouteStateChangedEvent] =
        while true:
          let (ok, bytes) = observed.tryRecv()
          if not ok:
            break
          result.add(LogosNSRuntimeControlRouteStateChangedEvent.decode(bytes).tryGet)

      check f.e.remoteRcSubscribe(
        f.peer, f.peerToken, 1, "logos.runtime_control.route_state_changed_event"
      ).isOk
      for cause in ["authority-revoked", "authority-expired"]:
        checkpoint(cause)
        discard events()
        if cause == "authority-expired":
          setScript(allow("admission", validMs = ValidMs))
        let a = f.hello(f.meterP).tryGet
        let routes =
          @[f.establish(a, "k1").tryGet.route, f.establish(a, "k2").tryGet.route]
        # One that its caller closed before.
        let closed = f.establish(a, "k3").tryGet.route
        f.close(a, closed)
        if cause == "authority-expired":
          clk.advance(ValidMs)
          check until(f.kept.admissions == 0)
        f.hangUp(a)
        check until(f.kept.admissions == 0 and f.kept.live == 0)
        let seen = f.listed
        for r in routes:
          check seen.getOrDefault(r) ==
            (LogosNSRuntimeControlRouteStateKind.Revoked, cause)
        check seen.getOrDefault(closed, (LogosNSRuntimeControlRouteStateKind.Ready, "")) ==
          (LogosNSRuntimeControlRouteStateKind.Closed, "")
        var ended: seq[string]
        check until(
          block:
            for ev in events():
              if ev.new_state.kind == LogosNSRuntimeControlRouteStateKind.Revoked:
                ended.add(ev.route)
            ended.len >= 2
        )
        check ended.len == 2
        check routes.allIt(it in ended)
        let said = f.e.diagnostics().filterIt("Open Admission " & a.token & " " in it)
        check said.anyIt(
          "ended (" & cause in it and routes[0] in it and routes[1] in it
        )
      f.finish()

    test "[RUN-0584] [IMPL-DECISION G1355] the ended routes of all ended admissions have one limit, ended_routes_kept: the oldest goes first, and those of an enrolled Runtime and of a live admission stay":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openEndedRoutesKept = 5
      )
      let peer = Admission(token: f.peerToken, consumer: f.peer)
      let theirs = f.establish(peer, "peer").tryGet.route
      f.close(peer, theirs)
      let stays = f.hello(f.meterP).tryGet
      let its = f.establish(stays, "k1").tryGet.route
      f.close(stays, its)
      var routes: seq[string]
      for i in 1 .. 4:
        let a = f.hello(f.meterP).tryGet
        for k in ["k1", "k2"]:
          routes.add(f.establish(a, k).tryGet.route)
        # The first one before the admission ends, the other with it.
        f.close(a, routes[^2])
        f.hangUp(a)
      check until(f.kept.records == 6)
      let seen = f.listed
      for i, r in routes:
        checkpoint($i)
        check (r in seen) == (i >= 3)
      check seen.getOrDefault(routes[7]) ==
        (LogosNSRuntimeControlRouteStateKind.Revoked, "authority-revoked")
      check theirs in seen
      check its in seen
      # When that one ends its record is the newest.
      f.hangUp(stays)
      check until(f.kept == OpenKept(records: 5))
      let after = f.listed
      check routes[3] notin after
      check its in after
      check theirs in after
      f.finish()

    test "[RUN-0584] [IMPL-DECISION G1355] a route in which a call still runs when its admission ends is listed until the call returns, whatever else ends, and is the newest of those kept then":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openEndedRoutesKept = 1
      )
      let a = f.hello(f.meterP).tryGet
      let r = f.establish(a, "k1").tryGet
      var s = f.session(a, MeterModule, meterRoot, r.ticketOf).tryGet.open
      gate.store(true)
      defer:
        gate.store(false)
      discard s.send(19)
      check until(meter_impl.held.load == 1)
      f.hangUp(a)
      var others: seq[string]
      for i in 1 .. 3:
        let b = f.hello(f.meterP).tryGet
        others.add(f.establish(b, "k1").tryGet.route)
        f.hangUp(b)
      check until(f.kept.records == 2)
      let seen = f.listed
      check seen.getOrDefault(r.route) ==
        (LogosNSRuntimeControlRouteStateKind.Revoked, "authority-revoked")
      check others[2] in seen
      gate.store(false)
      check until(f.kept == OpenKept(records: 1))
      check r.route in f.listed
      waitFor s.leg.closeWait()
      f.finish()

    test "[RUN-1299] [TRN-0378] while it lives an admission has a limit of live routes, MODULE_ERROR at the next one, and one unused ticket for each":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openMaxRoutesPerAdmission = 3
      )
      let (a, b) = (f.hello(f.meterP).tryGet, f.hello(f.meterP).tryGet)
      var routes: seq[string]
      for i in 1 .. 3:
        routes.add(f.establish(a, "k" & $i).tryGet.route)
      let more = f.establish(a, "k4")
      check more.isErr
      if more.isErr:
        check more.error.code == ecModule
      # An answer kept is given again at the limit, and another admission has
      # its own.
      check f.establish(a, "k3").isOk
      check f.kept.live == 3
      check f.establish(b, "k1").isOk
      # A denial comes before the limit.
      setScript(rule(vDeny, "establish-route"))
      let denied = f.establish(a, "k5")
      check denied.isErr
      if denied.isErr:
        check denied.error.code == ecNotAuthorised
      setScript()
      f.close(a, routes[0])
      check f.establish(a, "k4").isOk
      check f.kept.live == 4
      # Renewing over and over leaves one ticket for the route, the last.
      let tickets = f.kept.tickets
      var last: LogosNSRuntimeControlRouteRecord
      for i in 1 .. 20:
        last = f.renew(a, "r" & $i, routes[1]).tryGet
      check f.kept.tickets == tickets
      check f.session(a, MeterModule, meterRoot, last.ticketOf).isOk
      f.finish()

    test "[RUN-1299] [TRN-0379] while admissions live their replay answers and ended routes have a limit each and one for all of them, and an enrolled Runtime's stay":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openKeptPerAdmission = 4
          c.limits.openKeptTotal = 10
          c.endedRoutes = 4096
      )
      let peer = Admission(token: f.peerToken, consumer: f.peer)
      let theirs = f.establish(peer, "peer").tryGet
      f.close(peer, theirs.route)
      proc churn(a: Admission, n: int): seq[string] =
        for i in 1 .. n:
          result.add(f.establish(a, "k" & $i).tryGet.route)
          f.close(a, result[^1])

      let a = f.hello(f.meterP).tryGet
      let of_a = churn(a, 20)
      check (f.kept.answers, f.kept.ended) == (4, 4)
      # Kept: the newest. A key whose answer went makes a new route.
      check f.establish(a, "k20").tryGet.route == of_a[19]
      check f.establish(a, "k1").tryGet.route notin of_a
      var all = @[a]
      for i in 1 .. 4:
        all.add(f.hello(f.meterP).tryGet)
        discard churn(all[^1], 20)
        check f.kept.answers <= 10
        check f.kept.ended <= 10
      check (f.kept.answers, f.kept.ended) == (10, 10)
      check f.e.routes().anyIt(it.route == theirs.route)
      check f.establish(peer, "peer").tryGet.route == theirs.route
      for x in all:
        f.hangUp(x)
      check until(f.kept.admissions == 0 and f.kept.live == 0)
      let left = f.kept
      check left == OpenKept(records: left.records)
      f.finish()

  suite "run.remote_anonymous: how long an admission lives (RUNTIME §9.3.9.2; CA §8)":
    const Hour = 3_600_000'i64
    var clk: Clock

    setup:
      clk = newTestClock()
    teardown:
      leftover()
      useClock(systemClock())
      clk.freeClock()

    proc timed(idleMs = 60_000): Fx =
      ## A Runtime on the test clock, whose authority admits for an hour.
      result = newFx(
        proc(c: var EngineConfig) =
          c.clock = clk
          c.limits.openIdleMs = idleMs
          useClock(clk)
      )
      setScript(allow(validMs = Hour))

    proc admissions(f: Fx): int =
      ## A look is a request, before which the Runtime thread checks its
      ## deadlines on the test clock.
      discard f.e.routes()
      f.e.openKeptForTests.admissions

    proc ended(f: Fx, a: Admission): seq[string] =
      f.e.diagnostics().filterIt(
        ("Open Admission " & a.token & " ") in it and "ended" in it
      )

    proc endOf(f: Fx, route: string): uint64 =
      for r in f.e.routes():
        if r.route == route:
          return r.expires_at.get(0)

    test "[RUN-1165] [RUN-1299] [IMPL-DECISION G1356] an admission with no Runtime Control request and no traffic on a session for idle_ms ends, and its routes before it as failed with route-timeout: one that asked for nothing, one whose only request made a route it never used, one whose session says nothing":
      let f = timed()
      let
        mute = f.hello(f.meterP).tryGet
        unused = f.hello(f.meterP).tryGet
        silent = f.hello(f.meterP).tryGet
      let route = f.establish(unused, "k1").tryGet.route
      let served = f.establish(silent, "k1").tryGet
      var session =
        f.session(silent, MeterModule, meterRoot, served.ticketOf).tryGet.open
      clk.advance(59_000)
      check f.admissions == 3
      clk.advance(1_500)
      check until(f.admissions == 0)
      for a in [mute, unused, silent]:
        f.e.remoteClosed(a.token) # the carrier's report: it closed them
      check until(f.e.openKeptForTests == OpenKept(records: 2))
      # Nobody withdrew their authority, and it had not expired.
      for r in [route, served.route]:
        check f.listed.getOrDefault(r) ==
          (LogosNSRuntimeControlRouteStateKind.Failed, "route-timeout")
      for a in [mute, unused, silent]:
        let line = f.ended(a)
        check line.len == 1
        check line.anyIt("ended (route-timeout: idle for 60000 ms)" in it)
      check f.ended(unused).anyIt(it.endsWith("with its routes " & route))
      # The session is told that the route is not ready, not that its caller is
      # not authorised (TRANSPORT l.1076).
      var told: seq[ErrorCode]
      for ev in session.take():
        if ev.kind == ceClose:
          told.add(ev.close.code)
      check told == @[ecNotReady]
      check f.establish(mute, "k1").isErr
      waitFor session.leg.closeWait()
      f.finish()

    test "[RUN-0584] [IMPL-DECISION G1399] an admission and its routes that end at one deadline end together, also when it passes while the Runtime looks at them: the diagnostic names each route, and list_routes shows it":
      for look in [cuPass, cuRoute]:
        checkpoint($look)
        let f = newFx(
          proc(c: var EngineConfig) =
            c.clock = clk
            c.limits.openIdleMs = 2 * int(Hour)
            # A live admission's ended routes: ended before it, one record would go.
            c.limits.openKeptPerAdmission = 1
            useClock(clk)
        )
        setScript(allow(validMs = Hour))
        let a = f.hello(f.meterP).tryGet
        let routes =
          @[f.establish(a, "k1").tryGet.route, f.establish(a, "k2").tryGet.route]
        setScript(rule(vStatus, "admission")) # no other decision comes
        clk.advance(Hour - 1)
        check f.admissions == 1
        stepClockForTests(look, 1)
        case look
        of cuPass:
          discard f.e.routes()
        else:
          discard f.renew(a, "k3", routes[0]) # either answer; it is about one route
        check until(f.admissions == 0)
        let line = f.ended(a)
        check line.len == 1 and
          line[0].endsWith(
            "ended (authority-expired), with its routes " & routes.join(", ")
          )
        let seen = f.listed
        for r in routes:
          check seen.getOrDefault(r) ==
            (LogosNSRuntimeControlRouteStateKind.Revoked, "authority-expired")
        f.hangUp(a)
        f.finish()

    test "[RUN-0938] [IMPL-DECISION G1450] an admission, its route and a session of it work under a valid_until that is centuries ahead":
      for far in [9_467_280_000_000'i64, high(int64)]:
        let f = newFx()
        setScript(allow(validMs = far))
        let a = f.hello(f.meterP).tryGet
        let route = f.establish(a, "k1").tryGet
        check route.expires_at.get(0) > uint64(far)
        var k = f.session(a, MeterModule, meterRoot, route.ticketOf).tryGet.open
        check k.read(1)
        waitFor k.leg.closeWait()
        f.hangUp(a)
        f.finish()

    test "[RUN-1299] [IMPL-DECISION G1356] use keeps an admission: a Runtime Control request, a call, an event, and a call that still runs; it ends idle_ms after the last of them, and use moves its authority's deadline by nothing":
      let f = timed()
      var
        asks = f.hello(f.meterP).tryGet
        calls = f.hello(f.meterP).tryGet
        hears = f.hello(f.meterP).tryGet
        waits = f.hello(f.meterP).tryGet
        speaks = f.hello(f.meterP).tryGet
      var
        calling = f.opened(calls, "k1")
        hearing = f.opened(hears, "k1")
        waiting = f.opened(waits, "k1")
        speaking = f.opened(speaks, "k1")
      let theirs = f.establish(asks, "k1").tryGet.route
      check hearing.subscribe(1)
      gate.store(true)
      defer:
        gate.store(false)
      let running = waiting.send(19)
      check until(meter_impl.held.load == 1)
      for i in 1 .. 5:
        clk.advance(45_000)
        check f.renew(asks, "r" & $i, theirs).isOk
        check calling.read(1)
        # `speaks` publishes the event `hears` receives.
        check speaking.read(15)
        check hearing.take().len > 0
        check f.admissions == 5
      check hearing.events == @[150'u64, 150, 150, 150, 150]
      gate.store(false)
      # Channel 19 answers with its caller's id, which is longer than a label
      # may be: the answer the call waited for is the kit's refusal of it.
      check waiting.answerOf(running) == Opt.some(ecModule)
      # A call's end counts when the Runtime hears of it, which can be after its
      # caller has the answer. The clock stands still until it heard of all.
      check until(f.e.asyncCallsForTests == 0)
      check f.admissions == 5
      clk.advance(59_000)
      check f.admissions == 5
      clk.advance(1_500)
      check until(f.admissions == 0)
      for k in [calling, hearing, waiting, speaking]:
        waitFor k.leg.closeWait()

      # Used every 45 s, it still ends when the authority said, if that says no more.
      let last = f.hello(f.meterP).tryGet
      setScript(rule(vStatus, "admission"), allow(validMs = Hour))
      var turns = 0
      while f.admissions == 1 and turns < 200:
        inc turns
        clk.advance(45_000)
        discard f.establish(last, "k" & $(turns mod 2))
      check turns == int(Hour div 45_000)
      check f.ended(last).anyIt("ended (authority-expired" in it)
      f.finish()

    test "[IMPL-DECISION G1356] without a setting an admission may be idle for five minutes":
      let f = timed(idleMs = 0)
      discard f.hello(f.meterP).tryGet
      clk.advance(299_000)
      check f.admissions == 1
      clk.advance(1_500)
      check until(f.admissions == 0)
      f.finish()

    # A fresh decision before the one in force ends. The evaluation deadline of these
    # cases is 60 s, so the next one is asked for a fifth of the validity ahead, and
    # 120 s at most.

    const Minutes = 60_000'i64

    proc lasting(tune: proc(c: var EngineConfig) = nil): Fx =
      ## A Runtime on the test clock where nothing ends for want of use.
      newFx(
        proc(c: var EngineConfig) =
          c.clock = clk
          c.limits.openIdleMs = 100 * int(Hour)
          useClock(clk)
          if tune != nil:
            tune(c)
      )

    proc decisions(f: Fx): int =
      ## How often the authority was asked whether to admit someone, once the
      ## Runtime has looked at its clock and nothing is being evaluated, nor begins
      ## when it looks again: what waited for a place begins at the end of the pass
      ## that took the answer, and a question may be answered before that end.
      result = -1
      while true:
        discard f.e.routes()
        check until(f.e.evaluationsForTests == 0)
        let now = received().countIt(it.what == "admission")
        if now == result:
          break
        result = now

    proc asked(a: Admission): int =
      ## The same about `a` alone: by its identifier, the end of its consumer's.
      let id = a.consumer[^64 ..^ 1]
      received().countIt(
        it.what == "admission" and id in it.request.mapIt(it.toHex(2).toLowerAscii).join
      )

    test "[CAP-0544] [CAP-0548] [IMPL-DECISION G1488] [IMPL-DECISION G1489] a session and its subscription under an admission go on over many decisions on it: every event comes once, the consumer and the route stay, and the route keeps its own end":
      let f = lasting()
      setScript(allow("admission", validMs = 10 * Minutes), allow(validMs = 2 * Hour))
      let a = f.hello(f.meterP).tryGet
      let route = f.establish(a, "k1").tryGet
      var k = f.session(a, MeterModule, meterRoot, route.ticketOf).tryGet.open
      check k.subscribe(1)
      let own = f.endOf(route.route)
      for i in 1 .. 6:
        clk.advance(8 * Minutes)
        check f.admissions == 1
        check until(f.decisions == i + 1)
        # Channel 15 publishes the event that the session itself receives.
        check k.read(15)
        while k.events.len < i and k.take().len > 0:
          discard
        check k.events.len == i
        check f.endOf(route.route) == own
      check f.ended(a).len == 0
      waitFor k.leg.closeWait()
      f.hangUp(a)
      f.finish()

    test "[CAP-0544] [IMPL-DECISION G1489] a quiet admission is decided again as well, a fifth of the validity ahead, and once for each decision":
      let f = lasting()
      setScript(allow(validMs = 5 * Minutes))
      discard f.hello(f.meterP).tryGet
      clk.advance(4 * Minutes - 1000)
      check f.admissions == 1
      check f.decisions == 1
      clk.advance(1000)
      for i in 2 .. 4:
        check f.admissions == 1
        check f.decisions == i
        for _ in 1 .. 5:
          check f.admissions == 1
        check f.decisions == i
        clk.advance(4 * Minutes)
      f.finish()

    test "[RUN-1300] [IMPL-DECISION G1489] a refresh that is denied ends the admission at once and its routes with it, whatever their own ends say; an allow that does not cover the admission is no decision":
      for verdict in [vDeny, vUncovered]:
        checkpoint($verdict)
        let f = lasting()
        setScript(allow("admission", validMs = 10 * Minutes), allow(validMs = Hour))
        let a = f.hello(f.meterP).tryGet
        let route = f.establish(a, "k1").tryGet.route
        setScript(rule(verdict, "admission"), allow(validMs = Hour))
        clk.advance(8 * Minutes)
        if verdict == vDeny:
          check until(f.admissions == 0)
          check f.ended(a).anyIt("ended (authority-revoked" in it)
          check f.listed.getOrDefault(route) ==
            (LogosNSRuntimeControlRouteStateKind.Revoked, "authority-revoked")
        else:
          check f.decisions >= 2
          check f.admissions == 1
        f.finish()

    test "[CAP-0544] [IMPL-DECISION G1489] once a shutdown has begun nobody is asked again: an admission whose refresh is out and one whose refresh comes due keep the decision in force until its own end, a late answer changes nothing, and the Runtime does not look again and again":
      let f = lasting(
        proc(c: var EngineConfig) =
          c.shutdownGrace = initDuration(seconds = 60 * Slow)
          # The admissions' providers stay until the watcher is gone.
          c.ordering = @[(Ca, WatcherId), (MeterId, WatcherId), (VaultId, WatcherId)]
      )
      discard f.e.create(
        ModuleRecord(
          module: WatcherModule, strategy: stDirectStatic, binding: "watcher"
        ),
        WatcherId,
      ).tryGet
      check f.e.start(WatcherId).tryGet.state == msReady
      setScript(allow("admission", validMs = 10 * Minutes), allow(validMs = Hour))
      let asked = f.hello(f.meterP).tryGet
      clk.advance(3 * Minutes)
      let due = f.hello(f.vaultP).tryGet
      setScript(rule(vHang, "admission"), allow(validMs = Hour))
      hold()
      clk.advance(5 * Minutes)
      check f.admissions == 2
      check until(hanging.load == 1)
      let questions = received().countIt(it.what == "admission")
      check questions == 3
      watcherStays.store(true)
      defer:
        watcherStays.store(false)
      f.e.requestShutdown()
      check until(f.e.view(WatcherId).tryGet.state == msStopping)
      check f.admissions == 2
      release()
      clk.advance(1 * Minutes)
      check f.admissions == 2
      check f.ended(asked).len == 0
      # The first one's decision ends; the other one's refresh would be due by now.
      clk.advance(2 * Minutes + 30_000)
      check f.admissions == 1
      check f.ended(asked).anyIt("ended (authority-expired" in it)
      check f.ended(due).len == 0
      let waits = f.e.waitsForTests
      os.sleep(300)
      let more = f.e.waitsForTests - waits
      checkpoint "passes in 300 ms: " & $more
      check more < 30
      clk.advance(2 * Minutes)
      check f.admissions == 0
      check f.ended(due).anyIt("ended (authority-expired" in it)
      check received().countIt(it.what == "admission") == questions
      check f.e.view(MeterId).tryGet.state == msReady
      watcherStays.store(false)
      f.finish()

    test "[CAP-0544] [RUN-1300] [IMPL-DECISION G1489] while a refresh gets no answer the admission goes on, is asked about again after half of what is left, and ends at its deadline; one answer in between is enough":
      for answered in [false, true]:
        checkpoint($answered)
        let f = lasting()
        setScript(allow("admission", validMs = 10 * Minutes), allow(validMs = Hour))
        let a = f.hello(f.meterP).tryGet
        let route = f.establish(a, "k1").tryGet.route
        setScript(rule(vStatus, "admission"), allow(validMs = Hour))
        clk.advance(8 * Minutes)
        check f.admissions == 1
        check f.decisions == 2
        clk.advance(1 * Minutes - 1000)
        check f.admissions == 1
        check f.decisions == 2
        if answered:
          setScript(allow(validMs = Hour))
        clk.advance(1000)
        check f.admissions == 1
        check f.decisions == 3
        check f.renew(a, "k2", route).isOk # nothing was blocked
        clk.advance(1 * Minutes)
        if answered:
          check f.admissions == 1
          check f.ended(a).len == 0
        else:
          check f.admissions == 0
          check f.ended(a).anyIt("ended (authority-expired" in it)
          check f.listed.getOrDefault(route) ==
            (LogosNSRuntimeControlRouteStateKind.Revoked, "authority-expired")
        f.finish()

    test "[CAP-0548] [IMPL-DECISION G1489] an allow that comes after the end of the decision before it brings nothing back":
      let f = lasting()
      setScript(allow("admission", validMs = 10 * Minutes), allow(validMs = Hour))
      let a = f.hello(f.meterP).tryGet
      let route = f.establish(a, "k1").tryGet.route
      setScript(rule(vHang, "admission"), allow(validMs = Hour))
      hold()
      clk.advance(8 * Minutes)
      check f.admissions == 1
      check until(hanging.load == 1)
      check f.renew(a, "k2", route).isOk # a refresh blocks nothing
      clk.advance(2 * Minutes)
      check f.admissions == 0
      check f.ended(a).anyIt("ended (authority-expired" in it)
      release()
      check f.decisions == 2
      check f.admissions == 0
      check f.renew(a, "k3", route).isErr
      f.finish()

    test "[CAP-0545] [CAP-0546] [IMPL-DECISION G1488] a fresh decision with an earlier end is the one in force, and one with the same end moves nothing, also when the wall clock was set back":
      block earlier:
        let f = lasting()
        setScript(allow(validMs = 10 * Minutes))
        let a = f.hello(f.meterP).tryGet
        setScript(allow("admission", validMs = 5_000))
        clk.advance(8 * Minutes)
        check f.admissions == 1
        check f.decisions == 2
        setScript(rule(vStatus, "admission"))
        clk.advance(4_999)
        check f.admissions == 1
        clk.advance(1)
        check f.admissions == 0
        check f.ended(a).anyIt("ended (authority-expired" in it)
        f.finish()
      block cutoff:
        # The authority admits until one moment, whatever it is asked.
        let f = lasting()
        setScript(allow(validMs = 10 * Minutes))
        let a = f.hello(f.meterP).tryGet
        var left = 2 * Minutes
        setScript(allow("admission", validMs = left))
        clk.advance(8 * Minutes)
        for i in 2 .. 5:
          check f.admissions == 1
          check f.decisions == i
          let next = left div 5
          setScript(allow("admission", validMs = next))
          clk.advance(int(left - next))
          left = next
        clk.advance(int(left))
        check f.admissions == 0
        check f.ended(a).anyIt("ended (authority-expired" in it)
        f.finish()
      block clockSetBack:
        let f = lasting()
        setScript(allow(validMs = 10 * Minutes))
        let a = f.hello(f.meterP).tryGet
        let wall = clk.wallMs
        clk.advance(8 * Minutes)
        # An hour earlier by the wall clock, the same end is an hour further.
        clk.setWall(wall + 8 * Minutes - Hour)
        setScript(allow("admission", validMs = Hour + 2 * Minutes))
        check f.admissions == 1
        check f.decisions == 2
        setScript(rule(vStatus, "admission"))
        clk.advance(2 * Minutes - 1)
        check f.admissions == 1
        clk.advance(1)
        check f.admissions == 0
        check f.ended(a).anyIt("ended (authority-expired" in it)
        f.finish()

    test "[CAP-0547] [IMPL-DECISION G1488] an allow that is over when it comes is no decision: a Hello with it is refused, and an admission keeps the end it had and is asked about again":
      let f = lasting()
      # The authority's clock is an hour behind, so its hour ends now.
      var behind = newTestClock(clk.wallMs - Hour)
      defer:
        useClock(clk)
        freeClock(behind)
      setScript(allow(validMs = 10 * Minutes))
      let a = f.hello(f.meterP).tryGet
      useClock(behind)
      setScript(allow("admission", validMs = Hour))
      check f.hello(f.meterP).isErr
      check f.admissions == 1
      behind.advance(8 * Minutes)
      clk.advance(8 * Minutes)
      check f.admissions == 1
      check f.decisions == 3
      clk.advance(1 * Minutes)
      check f.admissions == 1
      check f.decisions == 4
      clk.advance(1 * Minutes)
      check f.admissions == 0
      check f.ended(a).anyIt("ended (authority-expired" in it)
      f.finish()

    test "[CAP-0547] [RUN-0566] [IMPL-DECISION G1488] an allow without an end is no decision: it admits nobody, gives no route, and does not follow the one in force":
      let f = lasting()
      setScript(allow("admission", validMs = 0))
      check f.hello(f.meterP).isErr
      check f.admissions == 0
      setScript(allow("admission", validMs = 10 * Minutes), allow(validMs = 0))
      let a = f.hello(f.meterP).tryGet
      let route = f.establish(a, "k1")
      check route.isErr and route.error.code == ecNotAuthorised
      check f.admissions == 1
      setScript(allow("admission", validMs = 0))
      clk.advance(8 * Minutes)
      check f.admissions == 1
      check f.decisions >= 1
      clk.advance(2 * Minutes)
      check f.admissions == 0
      check f.ended(a).anyIt("ended (authority-expired" in it)
      f.finish()

    test "[CAP-0547] [CAP-0548] [IMPL-DECISION G1489] an answer counts by the time at which the Runtime takes it: with the admission over by then it brings nothing back, and with itself over by then it is none":
      block admissionOver:
        let f = lasting()
        setScript(allow("admission", validMs = 10 * Minutes))
        let a = f.hello(f.meterP).tryGet
        stepClockForTests(cuAnswer, int(2 * Minutes))
        clk.advance(8 * Minutes)
        check f.decisions == 2
        check f.admissions == 0
        check f.ended(a).anyIt("ended (authority-expired" in it)
        f.finish()
      block answerOver:
        let f = lasting()
        setScript(allow("admission", validMs = 10 * Minutes))
        let a = f.hello(f.meterP).tryGet
        setScript(allow("admission", validMs = 30_000))
        stepClockForTests(cuAnswer, 30_000)
        clk.advance(8 * Minutes)
        check f.decisions == 2
        check f.admissions == 1 # by the decision before, for 90 s more
        setScript(allow("admission", validMs = 10 * Minutes))
        clk.advance(1 * Minutes)
        check f.admissions == 1
        check f.decisions == 3
        clk.advance(1 * Minutes)
        check f.admissions == 1
        check f.ended(a).len == 0
        f.finish()

    test "[CAP-0525] [IMPL-DECISION G1489] a policy change while a refresh is out blocks the admission until it is decided under the new policy: neither the older answer nor one that fails lifts that":
      let f = lasting()
      setScript(allow("admission", validMs = 10 * Minutes), allow(validMs = Hour))
      let a = f.hello(f.meterP).tryGet
      let route = f.establish(a, "k1").tryGet.route
      setScript(rule(vHang, "admission"), allow(validMs = Hour))
      hold()
      clk.advance(8 * Minutes)
      check f.admissions == 1
      check until(hanging.load == 1)
      setScript(rule(vStatus, "admission"), allow(validMs = Hour))
      check publish(PolicyChangedName, policyChanged(1, 2))
      check f.renew(a, "k2", route).isErr
      release()
      check f.decisions >= 3
      check f.admissions == 1
      check f.renew(a, "k3", route).isErr
      setScript(allow(validMs = Hour))
      check f.renew(a, "k4", route).isOk
      check f.ended(a).len == 0
      f.finish()

    test "[CAP-0525] [CAP-0343] [IMPL-DECISION G1489] a refresh that was out at a policy change counts for nothing once the decision under the new policy is there: its answer is asked for again, and is neither a longer allow nor a denial":
      for older in [allow("admission", validMs = Hour), rule(vDeny, "admission")]:
        checkpoint $older.verdict
        let f = lasting()
        setScript(allow("admission", validMs = 10 * Minutes), allow(validMs = Hour))
        let a = f.hello(f.meterP).tryGet
        let route = f.establish(a, "k1").tryGet.route
        setScript(rule(vHang, "admission"), allow(validMs = Hour))
        hold()
        clk.advance(8 * Minutes)
        check f.admissions == 1
        check until(hanging.load == 1)
        setScript(allow("admission", validMs = 5 * Minutes), allow(validMs = Hour))
        check publish(PolicyChangedName, policyChanged(1, 2))
        check f.renew(a, "k2", route).isOk
        setScript(older, allow(validMs = Hour))
        release()
        check until(hanging.load == 0)
        check f.decisions == 4 # and the Runtime has every answer
        check f.admissions == 1
        check f.ended(a).len == 0
        # The one under the new policy is in force, and is refreshed before its end.
        setScript(rule(vStatus, "admission"), allow(validMs = Hour))
        clk.advance(5 * Minutes)
        check f.admissions == 0
        check f.ended(a).anyIt("ended (authority-expired" in it)
        f.finish()

    test "[CAP-0525] [IMPL-DECISION G1489] an admission that no decision was obtained for after a policy change is asked about again by the time also, and works again with an allow that nobody asked for":
      let f = lasting()
      setScript(allow("admission", validMs = 10 * Minutes), allow(validMs = Hour))
      let a = f.hello(f.meterP).tryGet
      let route = f.establish(a, "k1").tryGet.route
      setScript(rule(vStatus, "admission"), allow(validMs = Hour))
      check publish(PolicyChangedName, policyChanged(1, 2))
      check until(f.decisions == 2)
      setScript(allow(validMs = Hour))
      clk.advance(5 * Minutes)
      check f.admissions == 1
      check until(f.decisions == 3)
      let before = f.decisions
      check f.renew(a, "k2", route).isOk
      check f.decisions == before
      f.finish()

    test "[CAP-0548] [IMPL-DECISION G1489] an admission ends with the authority's binding while a refresh of it is out, and the answer changes nothing":
      let f = lasting()
      setScript(allow("admission", validMs = 10 * Minutes))
      let a = f.hello(f.meterP).tryGet
      setScript(rule(vHang, "admission"))
      hold()
      clk.advance(8 * Minutes)
      check f.admissions == 1
      check until(hanging.load == 1)
      var stopped: Atomic[bool]
      type Stop = object
        e: Engine
        done: ptr Atomic[bool]

      var th: Thread[Stop]
      createThread(
        th,
        proc(x: Stop) {.thread.} =
          discard x.e.stop(Ca)
          x.done[].store(true),
        Stop(e: f.e, done: addr stopped),
      )
      check until(f.admissions == 0)
      check f.ended(a).anyIt("ended (authority-revoked" in it)
      release()
      check until(stopped.load)
      joinThread(th)
      check f.admissions == 0
      f.finish()

    test "[RUN-1289] [IMPL-DECISION G1490] the refreshes of live admissions go before what strangers newly ask for: under a flood of Hellos every one of many is decided in time, and the limits hold":
      const Rate = 8
      let f = lasting(
        proc(c: var EngineConfig) =
          c.limits.openEvalRatePerSecPerListener = Rate
      )
      setScript(allow("admission", validMs = 100_000), allow(validMs = Hour))
      var all: seq[Admission]
      while all.len < 3 * Rate:
        if all.len mod Rate == 0:
          clk.advance(1_001)
        all.add(f.hello(f.meterP).tryGet)
      forget()
      clk.advance(85_000) # all are due: 20 s ahead
      var refused = 0
      for second in 1 .. 4:
        for _ in 1 .. 2 * Rate:
          let h = f.hello(f.meterP)
          if h.isErr:
            inc refused
          else:
            f.hangUp(h.get)
        check f.decisions <= second * Rate
        clk.advance(1_001)
      for a in all:
        check asked(a) == 1
      check refused > 0
      clk.advance(15_000)
      discard f.e.routes()
      for a in all:
        check f.ended(a).len == 0
      # With nothing due the next stranger has a place.
      check f.hello(f.meterP).isOk
      f.finish()

    test "[RUN-1289] [IMPL-DECISION G1490] a refresh waits when as many evaluations are out as may be, and is made as soon as one ends":
      let f = lasting(
        proc(c: var EngineConfig) =
          c.limits.openMaxEvalsPerListener = 1
          c.limits.openEvalWorkers = 3
      )
      setScript(allow("admission", validMs = 10 * Minutes))
      let all = [f.hello(f.meterP).tryGet, f.hello(f.meterP).tryGet]
      setScript(rule(vHang, "admission"))
      hold()
      clk.advance(8 * Minutes)
      check f.admissions == 2
      check until(hanging.load == 1)
      check f.admissions == 2
      os.sleep(100)
      check hanging.load == 1
      check f.hello(f.meterP).isErr
      release()
      # No request here: the Runtime begins it by itself.
      check until(received().countIt(it.what == "admission") == 4)
      check f.decisions == 4
      clk.advance(3 * Minutes)
      check f.admissions == 2
      for a in all:
        check f.ended(a).len == 0
      f.finish()

    test "[RUN-1289] [IMPL-DECISION G1490] of several refreshes that are due with room for one at a time, the one whose decision ends first goes first":
      let f = lasting(
        proc(c: var EngineConfig) =
          c.limits.openMaxEvalsPerListener = 1
      )
      var all: seq[Admission]
      for i in 0 .. 4:
        setScript(allow("admission", validMs = 10 * Minutes - int64(i) * 1_000))
        all.add(f.hello(f.meterP).tryGet)
      forget()
      setScript(allow("admission", validMs = 10 * Minutes))
      clk.advance(8 * Minutes + 1) # all are due: 120 s ahead at most
      check f.admissions == 5
      check until(received().countIt(it.what == "admission") == 5)
      var order: seq[int]
      for got in received():
        if got.what == "admission":
          let about = got.request.mapIt(it.toHex(2).toLowerAscii).join
          for i, a in all:
            if a.consumer[^64 ..^ 1] in about:
              order.add(i)
      check order == @[4, 3, 2, 1, 0]
      f.finish()

    test "[RUN-1289] [IMPL-DECISION G1490] a refresh that the rate has no room for is made when it has, though nothing else happens then":
      let f = lasting(
        proc(c: var EngineConfig) =
          c.limits.openEvalRatePerSecPerListener = 1
      )
      setScript(allow("admission", validMs = 10 * Minutes))
      let a = f.hello(f.meterP).tryGet
      clk.advance(1_001)
      let b = f.hello(f.meterP).tryGet
      forget()
      clk.advance(8 * Minutes) # both are due
      check f.admissions == 2
      check f.decisions == 1
      os.sleep(200) # what the end of that evaluation still rings is over
      clk.advance(1_001)
      # No request here: the Runtime wakes by itself.
      check until(received().countIt(it.what == "admission") == 2)
      check asked(a) == 1 and asked(b) == 1
      f.finish()

    test "[RUN-1289] [IMPL-DECISION G1490] of what waits for a worker a refresh goes before a Hello that came earlier":
      let f = lasting(
        proc(c: var EngineConfig) =
          c.limits.openEvalWorkers = 1
      )
      var all: seq[Admission]
      for validity in [10 * Minutes, 11 * Minutes]:
        setScript(allow("admission", validMs = validity))
        all.add(f.hello(f.meterP).tryGet)
      forget()
      setScript(rule(vHang, "admission"))
      hold()
      clk.advance(8 * Minutes)
      check f.admissions == 2
      check until(hanging.load == 1) # the first one's refresh has the worker
      let stranger = f.askHello(f.meterP)
      check until(f.e.evaluationsForTests == 2)
      clk.advance(1 * Minutes)
      check f.admissions == 2
      check until(f.e.evaluationsForTests == 3)
      release()
      check stranger.granted
      check f.decisions == 3
      var order: seq[int]
      for got in received():
        if got.what == "admission":
          let about = got.request.mapIt(it.toHex(2).toLowerAscii).join
          order.add(all.mapIt(it.consumer[^64 ..^ 1] in about).find(true))
      check order == @[0, 1, -1]
      f.finish()

    test "[RUN-1289] [IMPL-DECISION G1490] the place in the rate that a refresh due within the next second needs is kept for it: a Hello before that second has it, one within it is refused":
      let f = lasting(
        proc(c: var EngineConfig) =
          c.limits.openEvalRatePerSecPerListener = 1
      )
      setScript(allow("admission", validMs = 10 * Minutes))
      let a = f.hello(f.meterP).tryGet
      forget()
      clk.advance(8 * Minutes - 2_000)
      f.hangUp(f.hello(f.meterP).tryGet)
      clk.advance(1_100) # the rate has its place again, and the refresh is due in 900 ms
      check f.hello(f.meterP).isErr
      check asked(a) == 0
      clk.advance(900)
      check f.admissions == 1
      check until(asked(a) == 1)
      clk.advance(1_001)
      check f.hello(f.meterP).isOk
      f.finish()

    test "[IMPL-DECISION G1356] [IMPL-DECISION G1489] a refresh is no use of the admission: a quiet one still ends after idle_ms":
      let f = timed(idleMs = 4 * int(Minutes))
      setScript(allow(validMs = 1 * Minutes))
      let a = f.hello(f.meterP).tryGet
      for i in 1 .. 4:
        clk.advance(50_000)
        check f.admissions == 1
        check f.decisions == i + 1
      clk.advance(39_999)
      check f.admissions == 1
      clk.advance(1)
      check until(f.admissions == 0)
      check f.ended(a).anyIt("ended (route-timeout" in it)
      f.finish()

    test "[RUN-0938] [IMPL-DECISION G1488] an admission and its routes have ends of their own: a route with the shorter one ends alone, and one with the longer one lasts past the end of the admission's first decision":
      let f = lasting()
      setScript(
        allow("admission", validMs = 10 * Minutes), allow(validMs = 30 * Minutes)
      )
      let a = f.hello(f.meterP).tryGet
      let long = f.establish(a, "k1").tryGet
      check long.expires_at == Opt.some(uint64(clk.wallMs + 30 * Minutes))
      setScript(
        allow("admission", validMs = 10 * Minutes), allow(validMs = 4 * Minutes)
      )
      let short = f.establish(a, "k2").tryGet
      var k = f.session(a, MeterModule, meterRoot, long.ticketOf).tryGet.open
      clk.advance(4 * Minutes)
      check f.admissions == 1
      check until(
        f.listed.getOrDefault(short.route) ==
          (LogosNSRuntimeControlRouteStateKind.Revoked, "authority-expired")
      )
      clk.advance(4 * Minutes)
      check f.admissions == 1
      check f.decisions == 2
      clk.advance(5 * Minutes)
      check f.admissions == 1
      check f.listed.getOrDefault(long.route) ==
        (LogosNSRuntimeControlRouteStateKind.Ready, "")
      check k.read(1)
      waitFor k.leg.closeWait()
      f.finish()

    test "[IMPL-DECISION G1489] the first decision on an admission with a validity under ten evaluation deadlines is a line for the operator, the others are none":
      let f = lasting()
      setScript(allow(validMs = 5 * Minutes))
      for _ in 1 .. 3:
        discard f.hello(f.meterP).tryGet
      check f.e.diagnostics().countIt("decided for 300000 ms at a time" in it) == 1
      f.finish()

  suite "run.remote_anonymous: what the Runtime records (RUNTIME l.3420-3440)":
    var clk: Clock

    setup:
      clk = newTestClock()
    teardown:
      leftover()
      useClock(systemClock())
      clk.freeClock()

    proc onTestClock(tune: proc(c: var EngineConfig) = nil): Fx =
      newFx(
        proc(c: var EngineConfig) =
          c.clock = clk
          useClock(clk)
          if tune != nil:
            tune(c)
      )

    proc prep(f: Fx, ticket: seq[byte]): bool =
      ## A provider connection's Hello, before its proof is checked.
      f.e.openRoutePrep(openKey, MeterModule, ticket, newSeq[byte](32)).isOk

    proc settled(f: Fx): seq[string] =
      ## The diagnostics once the Runtime thread has looked at its clock.
      discard f.e.routes()
      f.e.diagnostics()

    test "[RUN-0584] [IMPL-DECISION G1357] whatever anonymous callers do, the diagnostics of enrolled Runtimes and local modules stay":
      let f = newFx()
      f.e.diagnose("a line about a local module")
      let before = f.e.diagnostics()
      for i in 1 .. 4_500:
        doAssert f.hello("no-such-provider").isErr
      for i in 1 .. 200:
        let a = f.hello(f.meterP).tryGet
        let r = f.establish(a, "k1").tryGet
        doAssert not f.prep(newSeq[byte](32))
        discard f.session(a, MeterModule, meterRoot, r.ticketOf).tryGet
        f.e.remoteClosed(a.token)
      let after = f.e.diagnostics()
      check before.len > 1
      for line in before:
        check line in after
      # Nor is an enrolled Runtime's next one counted among theirs.
      f.e.diagnose("another line")
      check f.e.diagnostics()[^1] == "another line"
      check f.e.diagnosticsAfter(0).overwritten == 0
      f.finish()

    test "[RUN-1325] [RUN-1326] [RUN-1327] [RUN-1328] after the first lines of an interval one line counts them, a refusal apart from an end, a denial from no decision, an exhausted limit from both, each with its cause":
      let f = onTestClock(
        proc(c: var EngineConfig) =
          c.limits.openDiagnosticLines = 3
          c.limits.openDiagnosticIntervalMs = 10_000
          c.limits.openMaxAssociationsTotal = 2
          c.limits.openMaxRoutesPerAdmission = 1
      )
      let start = f.e.diagnostics().len
      proc news(f: Fx): seq[string] =
        f.settled()[start .. ^1]

      for i in 1 .. 5:
        check f.hello("no-such-provider").isErr
      check f.news.len == 3
      for line in f.news:
        check line ==
          "Open Admission Hello refused: export or invocation listener is not enabled"
      setScript(rule(vDeny, "admission"))
      for i in 1 .. 4:
        check f.hello(f.meterP).isErr
      setScript(rule(vStatus, "admission"))
      for i in 1 .. 3:
        check f.hello(f.meterP).isErr
      setScript()
      let
        a = f.hello(f.meterP).tryGet
        b = f.hello(f.meterP).tryGet
      check f.hello(f.meterP).isErr
      discard f.establish(a, "k1").tryGet
      check f.establish(a, "k2").isErr
      for i in 1 .. 6:
        check not f.prep(newSeq[byte](32))
      f.e.remoteClosed(b.token)
      check f.news.len == 3
      clk.advance(10_000)
      check f.news.len == 4
      check f.news[^1] ==
        "Open Admission, counted over 10 s: 10 refused Hellos (" &
        "4: the Capability Authority denied the admission, " &
        "3: no decision of the Capability Authority on the admission was obtained, " &
        "2: export or invocation listener is not enabled, " &
        "1: Open Admission live association limit exceeded); 2 admissions; " &
        "1 ended admissions (1: authority-revoked: its connection closed); " &
        "1 failed route requests (1: the admission holds its limit of live routes); " &
        "6 refused provider connections (6: its ticket is unknown, used or revoked)"
      # The next interval has its own first lines, and counts from its start.
      for i in 1 .. 7:
        check f.hello("no-such-provider").isErr
      check f.news.len == 7
      clk.advance(9_000)
      check f.news.len == 7
      clk.advance(1_000)
      check f.news.len == 8
      check f.news[^1] ==
        "Open Admission, counted over 10 s: 4 refused Hellos (" &
        "4: export or invocation listener is not enabled)"
      # An interval without any leaves no line.
      clk.advance(10_000)
      check f.news.len == 8
      f.finish()

    test "[RUN-1326] [RUN-1328] [IMPL-DECISION G1357] one burst does not hide what comes later: the end of each later admission is a line of its own that names it, its routes and the cause, however little time passes without anything":
      let f = onTestClock(
        proc(c: var EngineConfig) =
          c.limits.openDiagnosticLines = 4
          c.limits.openDiagnosticIntervalMs = 10_000
      )
      for i in 1 .. 20:
        check f.hello("no-such-provider").isErr
      for i in 1 .. 5:
        checkpoint($i)
        clk.advance(10_000)
        check f.hello("no-such-provider").isErr
        let a = f.hello(f.meterP).tryGet
        let route = f.establish(a, "k1").tryGet.route
        f.hangUp(a)
        check f.settled.anyIt(
          it.startsWith("Open Admission " & a.token & " ") and
            "ended (authority-revoked: its connection closed)" in it and route in it
        )
      f.finish()

    test "[RUN-0584] [IMPL-DECISION G1357] a diagnostic that names an anonymous consumer's route is among theirs, its record kept or not; one of an enrolled Runtime's is not":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openDiagnosticLines = 1
          c.limits.openEndedRoutesKept = 1
      )
      var routes: seq[string]
      for i in 1 .. 2:
        let a = f.hello(f.meterP).tryGet
        routes.add(f.establish(a, "k1").tryGet.route)
        f.hangUp(a)
      let peer = Admission(token: f.peerToken, consumer: f.peer)
      let theirs = f.establish(peer, "k1").tryGet.route
      f.close(peer, theirs)
      check until(routes[0] notin f.listed)
      for r in [routes[0], routes[1], theirs]:
        f.e.diagnoseOpen(onSessionFault, "a fault", "a fault on " & r, route = r)
      # Their one line is long written: what is among theirs is counted.
      let said = f.e.diagnostics()
      check said.filterIt("a fault on" in it) == @["a fault on " & theirs]
      f.finish()

    test "[IMPL-DECISION G1357] their diagnostics drop one another only; a reader's cursor passes over both kinds in order and learns how many it missed":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openDiagnosticLines = 1000
          c.limits.openDiagnosticsKept = 16
      )
      let at = f.e.diagnosticsAfter(0).entries[^1].serial
      f.e.diagnose("first")
      for i in 1 .. 20:
        check f.hello("no-such-provider").isErr
      f.e.diagnose("last")
      let got = f.e.diagnosticsAfter(at)
      check got.entries.len == 18
      check got.overwritten == 4
      check got.entries[0].text == "first"
      check got.entries[^1].text == "last"
      for i in 1 ..< got.entries.len:
        check got.entries[i - 1].serial < got.entries[i].serial
      check f.e.diagnosticsAfter(got.entries[^1].serial) ==
        (entries: newSeq[Diagnostic](), overwritten: 0'u64)
      f.finish()

    test "[IMPL-DECISION G1357] the identifier of an anonymous consumer's route begins as no other's does: by it the authority knows whom an event's publication is for":
      let f = newFx()
      let theirs = f.establish(f.hello(f.meterP).tryGet, "k1").tryGet
      let enrolled =
        f.establish(Admission(token: f.peerToken, consumer: f.peer), "k1").tryGet
      check theirs.route.startsWith(AdmissionRoutePrefix)
      check not enrolled.route.startsWith(AdmissionRoutePrefix)
      f.finish()

    test "[CAP-0244] [IMPL-DECISION G1357] their call records have a ring of their own: any number of their calls drops none of an enrolled Runtime's":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.callRecords = 4
          c.admissionCallRecords = 2
      )
      var keep = allow("rc:list_routes")
      keep.retainRequest = true
      var call = allow("call", validMs = 0)
      call.retainRequest = true
      setScript(keep, call)
      for i in 1 .. 3:
        check f.rc(
          f.peer,
          f.peerToken,
          "list_routes",
          encode(LogosNSRuntimeControlListRoutesRequest()).tryGet,
        ).isOk
      let theirs = f.e.audit.records()
      check theirs.len == 3
      let a = f.hello(f.meterP).tryGet
      var s = f.opened(a, "k1")
      for i in 1 .. 9:
        check s.read(1)
      check until(f.e.audit.records().len == 5)
      check until(f.e.audit.records()[^1].index == theirs[^1].index + 9)
      let all = f.e.audit.records()
      check all[0 .. 2] == theirs
      check all.mapIt(it.index) ==
        theirs.mapIt(it.index) & @[theirs[^1].index + 8, theirs[^1].index + 9]
      for r in all:
        check f.e.audit.recordAt(r.index) == Opt.some(r.bytes)
      check f.e.audit.recordAt(theirs[^1].index + 1).isNone
      waitFor s.leg.closeWait()
      f.finish()

  suite "run.remote_anonymous: a policy change (CA §8; TRANSPORT §8.6)":
    teardown:
      leftover()

    test "[TRN-0379] [IMPL-DECISION G1359] however many admissions a policy change makes the Runtime evaluate again, the evaluations of an enrolled Runtime find room, and every admission is decided in the end":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openMaxAssociationsPerListener = 1_000
      )
      # More than the ordinary lane takes: its workers and its queue.
      var all: seq[Admission]
      for i in 1 .. EvalWorkers + EvalQueue + 40:
        all.add(f.hello(f.meterP).tryGet)
      setScript(rule(vHang, "admission"))
      hold()
      check publish(PolicyChangedName, policyChanged(1, 2))
      check until(hanging.load > 0)
      let theirs = f.askList()
      os.sleep(300)
      release()
      check theirs.granted
      for i, a in all:
        doAssert f.establish(a, "k1").isOk, $i
      check f.e.openKeptForTests.admissions == all.len
      f.finish()

    test "[IMPL-DECISION G1359] max_reevaluations admissions are evaluated again at once; what the others ask for meanwhile waits for their turn and is then served, and is no way past it":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openMaxReevals = 2
          c.limits.openEvalWorkers = 3 # more than are to be busy
      )
      var
        all: seq[Admission]
        routes: seq[string]
      for i in 1 .. 8:
        all.add(f.hello(f.meterP).tryGet)
        routes.add(f.establish(all[^1], "k1").tryGet.route)
      setScript(rule(vHang, "admission"))
      hold()
      check publish(PolicyChangedName, policyChanged(1, 2))
      check until(hanging.load == 2)
      var asks: seq[ptr Ask]
      for i, a in all:
        asks.add(f.askRenew(a, "k2", routes[i]))
      os.sleep(300)
      check hanging.load == 2
      for x in asks:
        check not x.done.load
      release()
      for x in asks:
        check x.granted
      f.finish()

    test "[IMPL-DECISION G1359] a route whose admission had its turn does not wait for its own: one that is used is evaluated then, past max_reevaluations":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openMaxReevals = 1
          c.limits.openEvalWorkers = 3
      )
      var sessions: seq[Served]
      for i in 1 .. 3:
        sessions.add(f.opened(f.hello(f.meterP).tryGet, "k1"))
      setScript(rule(vHang, "renew-route"))
      hold()
      check publish(PolicyChangedName, policyChanged(1, 2))
      # The admissions are decided, and one route has its turn.
      check until(hanging.load == 1)
      var calls: seq[uint64]
      for s in sessions.mitems:
        calls.add(s.send(1))
      check until(hanging.load == 3)
      release()
      for i, s in sessions.mpairs:
        check s.answered(calls[i])
        waitFor s.leg.closeWait()
      f.finish()

    test "[IMPL-DECISION G1359] a provider's publication does not wait behind the strangers in the queue: the admission of one that subscribed is evaluated then":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openMaxReevals = 1
          c.limits.openEvalWorkers = 3
      )
      let first = f.hello(f.meterP).tryGet
      let its = f.establish(first, "k1").tryGet.route
      var hearing = f.opened(f.hello(f.meterP).tryGet, "k1")
      check hearing.subscribe(1)
      # The enrolled Runtime's session, whose call makes the meter publish.
      let ticket = f.establish(Admission(token: f.peerToken, consumer: f.peer), "peer").tryGet.ticketOf
      var enrolled = f.e.remoteRouteAdmit(
        mutualKey,
        PeerRuntime,
        newSeq[byte](32),
        helloRequest(MeterModule, ticket, meterRoot).tryGet,
      ).tryGet.open
      # Neither admission is decided any more, and none is in the queue.
      setScript(rule(vStatus, "admission"))
      check publish(PolicyChangedName, policyChanged(1, 2))
      check f.renew(first, "k2", its).isErr
      check not hearing.read(1)
      # What the first asks for takes the one place there is.
      setScript(rule(vHang, "admission"))
      hold()
      let ask = f.askRenew(first, "k3", its)
      check until(hanging.load == 1)
      let call = enrolled.send(15)
      check until(hanging.load == 2)
      release()
      check ask.granted
      check enrolled.answered(call)
      check hearing.take().len > 0
      check hearing.events == @[150'u64]
      for s in [hearing, enrolled]:
        waitFor s.leg.closeWait()
      f.finish()

    test "[RUN-1300] an admission that waits for its turn still ends at its authority's deadline":
      var clk = newTestClock()
      defer:
        useClock(systemClock())
        clk.freeClock()
      let f = newFx(
        proc(c: var EngineConfig) =
          c.clock = clk
          c.limits.openMaxReevals = 1
          useClock(clk)
      )
      setScript(allow("admission", validMs = 60_000))
      var all: seq[Admission]
      for i in 1 .. 5:
        all.add(f.hello(f.meterP).tryGet)
      setScript(rule(vHang, "admission"))
      hold()
      check publish(PolicyChangedName, policyChanged(1, 2))
      check until(hanging.load == 1)
      clk.advance(59_000)
      discard f.e.routes()
      check f.e.openKeptForTests.admissions == 5
      clk.advance(1_500)
      discard f.e.routes()
      check f.e.openKeptForTests.admissions == 0
      for a in all:
        check f.e.diagnostics().anyIt(
          ("Open Admission " & a.token & " ") in it and "ended (authority-expired" in it
        )
      release()
      f.finish()

  suite "run.remote_anonymous: what others are told of their routes (RUNTIME l.3566-3573; CA §5, §8)":
    var told = 0 ## the `routes` hints the observer got

    setup:
      while observed.tryRecv().dataAvailable:
        discard
      while ended.tryRecv().dataAvailable:
        discard
      told = 0

    teardown:
      leftover()

    const
      Inventory = "logos.runtime_control.inventory_changed_event"
      ListRoutes = "rc:list_routes"

    proc hints(): int =
      ## The `routes` hints that came so far to the enrolled Runtime's observer.
      while true:
        let (ok, bytes) = observed.tryRecv()
        if not ok:
          return told
        let e = LogosNSRuntimeControlInventoryChangedEvent.decode(bytes).tryGet
        if e.collection.kind == LogosNSRuntimeControlInventoryCollectionKind.Routes:
          inc told

    proc asked(): int =
      ## How often the authority was asked whether that observer may use
      ## `list_routes`. A question reaches it on a thread of its own, perhaps
      ## after the strangers that it was asked for are gone.
      received().countIt(it.what == ListRoutes and it.consumer == Peer)

    proc watch(f: Fx) =
      check f.e.remoteRcSubscribe(f.peer, f.peerToken, 1, Inventory).isOk

    proc visit(f: Fx, provider = "") =
      ## A caller that comes, opens two routes, closes one and hangs up.
      let p = (if provider.len > 0: provider else: f.meterP)
      let a = f.hello(p).tryGet
      let root = (if p == f.vaultP: vaultRoot else: meterRoot)
      let scope = (if p == f.vaultP: peekOnly
      else: LogosNSRuntimeControlRouteAccess())
      let r = f.establish(a, "k1", p, root, scope).tryGet.route
      discard f.establish(a, "k2", p, root, scope).tryGet
      f.close(a, r)
      f.hangUp(a)

    proc settled(f: Fx): bool =
      until(f.kept.admissions == 0 and f.kept.live == 0)

    test "[RUN-0977] [RUN-0979] an enrolled Runtime's observer gets a hint for each change it may see, not one only":
      let f = newFx()
      f.watch()
      let own = Admission(token: f.peerToken, consumer: f.peer)
      let r = f.establish(own, "mine").tryGet.route
      check until(hints() == 1)
      f.close(own, r)
      check until(hints() == 2)
      f.finish()

    test "[RUN-0979] [RUN-0981] [CAP-0119] [IMPL-DECISION G1370] an observer that may not list routes is asked about once, however many routes strangers open and end; a grant or a policy change has it asked again, once, and the hint it is owed then comes":
      let f = newFx()
      setScript(rule(vDeny, ListRoutes, Peer))
      f.watch()
      for i in 1 .. 25:
        f.visit()
      check f.settled
      check until(asked() >= 1)
      check asked() == 1
      # A grant that leaves the deny as it is.
      check publish(
        GrantChangedName, grantChanged("g1", GrantStatusKind.Active, "x", ThisRuntime)
      )
      check until(asked() >= 2)
      f.visit()
      check f.settled
      check asked() == 2
      # A policy that leaves it, too.
      check publish(PolicyChangedName, policyChanged(1, 2))
      check until(asked() >= 3)
      f.visit()
      check f.settled
      check asked() == 3
      check hints() == 0
      # A grant that does not.
      setScript()
      check publish(
        GrantChangedName, grantChanged("g2", GrantStatusKind.Active, Peer, PeerRuntime)
      )
      check until(hints() >= 1)
      check asked() == 4
      # The allow is kept, so nothing is asked for the next ones.
      let before = hints()
      f.visit()
      check until(hints() > before)
      check asked() == 4
      f.finish()

    test "[RUN-0979] [RUN-0981] [IMPL-DECISION G1370] a module of this Runtime that may not list routes costs no evaluation for each stranger either, and what it may list it is told of":
      let f = newFx()
      const ListModules = "rc:list_modules"
      setScript(rule(vDeny, ListRoutes, WatcherId))
      discard f.e.create(
        ModuleRecord(
          module: WatcherModule, strategy: stDirectStatic, binding: "watcher"
        ),
        WatcherId,
      ).tryGet
      check f.e.start(WatcherId).tryGet.state == msReady
      watcherTold.store(0)
      var id: LogosSubscriptionId
      check int(
        watcherRc.vtable.subscribe(watcherRc, Inventory, watcherEvent, nil, addr id).code
      ) == ord(ecOk)
      for i in 1 .. 25:
        f.visit()
      check f.settled
      check until(received().anyIt(it.what == ListRoutes and it.consumer == WatcherId))
      check received().countIt(it.what == ListRoutes and it.consumer == WatcherId) == 1
      check watcherTold.load == 0
      discard f.e.create(
        ModuleRecord(
          module: MeterModule,
          strategy: stDirectStatic,
          binding: "meter",
          primaryContract: Opt.some(meterRoot),
        ),
        "meter-2",
      ).tryGet
      check until(watcherTold.load >= 1)
      check received().countIt(it.what == ListModules and it.consumer == WatcherId) >= 1
      f.finish()

    test "[IMPL-DECISION G1370] whatever strangers do, from the Hello to an event and the end, the authority is not asked for anyone else because of it, but for the providers they use":
      let f = newFx()
      setScript(rule(vDeny, ListRoutes, WatcherId))
      discard f.e.create(
        ModuleRecord(
          module: WatcherModule, strategy: stDirectStatic, binding: "watcher"
        ),
        WatcherId,
      ).tryGet
      check f.e.start(WatcherId).tryGet.state == msReady
      for event in [
        Inventory, "logos.runtime_control.route_state_changed_event",
        "logos.runtime_control.module_state_changed_event",
        "logos.runtime_control.execution_state_changed_event",
      ]:
        var id: LogosSubscriptionId
        check int(
          watcherRc.vtable.subscribe(
            watcherRc, cstring(event), watcherEvent, nil, addr id
          ).code
        ) == ord(ecOk)
        check f.e.remoteRcSubscribe(f.peer, f.peerToken, uint64(event.len), event).isOk
      proc others(): seq[string] =
        ## What the authority was asked and no stranger caused.
        for r in received():
          let q = LogosNSCapabilityAuthorityEvaluateRequest.decode(r.request)
          if q.isErr or not ofAdmission(q.get.consumer, q.get.scopes):
            result.add(r.consumer & " " & r.what)

      proc callers(n: int) =
        for i in 1 .. n:
          check f.hello("no-such-provider").isErr
          let a = f.hello(f.meterP).tryGet
          var s = f.opened(a, "k1")
          check s.subscribe(1)
          check s.read(1)
          let r = f.establish(a, "k2").tryGet.route
          discard f.renew(a, "k3", r).tryGet
          f.close(a, r)
          check f.renew(a, "k4", r).isErr
          waitFor s.leg.closeWait()
          f.hangUp(a)
        check f.settled
        check until(f.e.evaluationsForTests == 0) # so no question is on its way

      callers(3)
      # Both observers are asked about once. A worker's first decode takes some 10 ms,
      # so the second question may come after the strangers are gone.
      check until(others().countIt(it.endsWith(ListRoutes)) == 2)
      let before = others()
      callers(12)
      check others() == before
      f.finish()

    test "[RUN-0979] [IMPL-DECISION G1370] whatever else an answer depends on has it asked again as well: what the authority knows of instances, and the enrolled Runtimes":
      let facts = newSharedFacts(ThisRuntime)
      let f = newFx(
        proc(c: var EngineConfig) =
          c.facts = facts
      )
      setScript(rule(vDeny, ListRoutes, Peer))
      f.watch()
      for i in 1 .. 3:
        f.visit()
      check f.settled
      check until(asked() >= 1)
      check asked() == 1
      discard f.e.create(
        ModuleRecord(
          module: MeterModule,
          strategy: stDirectStatic,
          binding: "meter",
          primaryContract: Opt.some(meterRoot),
        ),
        "meter-2",
      ).tryGet
      check until(asked() >= 2)
      for i in 1 .. 3:
        f.visit()
      check f.settled
      check asked() == 2
      check f.e.updateRemoteEnrolled(@[PeerRuntime], @[]).isOk
      check until(asked() >= 3)
      for i in 1 .. 3:
        f.visit()
      check f.settled
      check asked() == 3
      f.finish()
      freeSharedFacts(facts)

    test "[RUN-0979] [RUN-0982] [IMPL-DECISION G1370] an observer that may list routes gets one hint for all that strangers do within hint_interval_ms, the last of it included":
      const Interval = 1500 * Slow
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openHintIntervalMs = Interval
      )
      f.watch()
      let began = Moment.now()
      proc turns(): int =
        int((Moment.now() - began).nanoseconds div (Interval * 1_000_000))

      for i in 1 .. 25:
        f.visit()
      check f.settled
      # The first change is told at once, the others in the turns that passed.
      check until(hints() >= 1)
      let first = hints()
      check first in 1 .. 1 + turns()
      # The last of it is told too, whether or not a turn has just passed.
      f.visit()
      check f.settled
      let most = 2 + turns()
      check until(hints() > first)
      os.sleep(2 * Interval)
      check hints() <= most
      check asked() == 1
      f.finish()

    test "[RUN-0982] [IMPL-DECISION G1370] a change that is not a stranger's is told at once":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openHintIntervalMs = 600_000
      )
      f.watch()
      f.visit()
      check f.settled
      check until(hints() == 1)
      f.visit()
      check f.settled
      os.sleep(100 * Slow)
      check hints() == 1
      discard
        f.establish(Admission(token: f.peerToken, consumer: f.peer), "mine").tryGet
      check until(hints() == 2)
      f.finish()

    test "[RUN-0982] [IMPL-DECISION G225] [IMPL-DECISION G1370] strangers cannot end an observer's subscription by the hints that wait for a decision":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.rcUnjudged = 8
      )
      setScript(rule(vHang, ListRoutes, Peer))
      hold()
      f.watch()
      for i in 1 .. 12:
        f.visit()
      check f.settled
      check until(hanging.load == 1)
      check hints() == 0
      release()
      check until(hints() >= 1)
      check not f.e.diagnostics().anyIt("Runtime Control subscription" in it)
      f.finish()

    test "[RUN-0977] [IMPL-DECISION G1370] a hint on which the authority gave no decision is asked about again, once in an interval, until it gives one":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openHintIntervalMs = 400 * Slow
      )
      setScript(rule(vError, ListRoutes, Peer))
      f.watch()
      let began = Moment.now()
      f.visit()
      check f.settled
      check until(asked() >= 3)
      let turns = int((Moment.now() - began).nanoseconds div (400 * Slow * 1_000_000))
      check asked() <= 2 + turns
      check hints() == 0
      setScript()
      check until(hints() == 1)
      f.finish()

    test "[RUN-0977] [IMPL-DECISION G1370] a change of the authority ends the wait after a failed decision":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openHintIntervalMs = 60_000 * Slow
      )
      setScript(rule(vError, ListRoutes, Peer))
      f.watch()
      f.visit()
      check f.settled
      check until(asked() == 1)
      setScript()
      check publish(PolicyChangedName, policyChanged(1, 2))
      check until(hints() == 1)
      f.finish()

    test "[RUN-0981] [RUN-0982] [IMPL-DECISION G1370] a hint for many of their routes keeps the one the observer may see, and gives none when it may see none":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.rcHintFacts = 8
          c.limits.openHintIntervalMs = 700 * Slow
      )
      setScript(
        fakeca.Rule(
          what: ListRoutes,
          consumer: Peer,
          verdict: vAllow,
          validMs: Everything,
          narrowControl: @[RcNarrow(providers: Opt.some(@[f.vaultP]))],
        )
      )
      f.watch()
      for i in 1 .. 12:
        f.visit()
      check f.settled
      os.sleep(1500 * Slow)
      check hints() == 0
      for i in 1 .. 25:
        f.visit()
        if i == 13:
          f.visit(f.vaultP)
      check until(hints() >= 1)
      check not f.e.diagnostics().anyIt("Runtime Control subscription" in it)
      f.finish()

    func only(xs: varargs[string]): Opt[seq[string]] =
      Opt.some(@xs)

    func narrowed(what: string, to: RcNarrow): fakeca.Rule =
      ## An allow for the observer that covers `to` and nothing else.
      fakeca.Rule(
        what: what,
        consumer: Peer,
        verdict: vAllow,
        validMs: Everything,
        narrowControl: @[to],
      )

    proc endedWith(code: ErrorCode): bool =
      ## Whether the observer's subscription ends, with `code`.
      if not until(ended.peek() > 0):
        return false
      ended.recv() == (1'u64, code)

    proc newMeter(f: Fx, id: string) =
      ## A change of the list of modules: no stranger's.
      discard f.e.create(
        ModuleRecord(
          module: MeterModule,
          strategy: stDirectStatic,
          binding: "meter",
          primaryContract: Opt.some(meterRoot),
        ),
        id,
      ).tryGet

    test "[RUN-0977] [RUN-0979] [IMPL-DECISION G1370] a change of theirs that need not wait takes the hint that does with it, so that what the observer may see is told at that turn":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openHintIntervalMs = 600_000
          c.limits.rcUnjudged = 1
      )
      setScript(
        rule(vHang, "rc:list_modules", Peer),
        narrowed(ListRoutes, RcNarrow(providers: only(f.vaultP))),
      )
      hold()
      f.watch()
      f.newMeter("meter-2")
      check until(hanging.load == 1)
      # The one place is taken, so this waits, and its next turn is put off.
      f.visit(f.vaultP)
      check f.settled
      release()
      check until(f.e.evaluationsForTests == 0) # what was decided is handled
      check hints() == 0
      f.visit()
      check until(hints() == 1)
      check not ended.tryRecv().dataAvailable
      f.finish()

    test "[RUN-0981] [IMPL-DECISION G178] [IMPL-DECISION G1370] with a rule that names single routes, a hint for more of theirs than it keeps ends the subscription when none of those kept is one, instead of saying nothing":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openHintIntervalMs = 600_000
      )
      check f.e.limits.rcHintFacts == 1_024
      setScript(narrowed(ListRoutes, RcNarrow(routes: only("route-elsewhere"))))
      f.watch()
      let own = Admission(token: f.peerToken, consumer: f.peer)
      # Two routes each. The first change is a hint of its own.
      for i in 1 .. 250:
        f.visit()
      check f.settled
      discard f.establish(own, "one").tryGet # sends what waits
      check until(asked() == 1)
      check f.settled
      check hints() == 0
      check not ended.tryRecv().dataAvailable
      for i in 1 .. 260:
        f.visit()
      check f.settled
      discard f.establish(own, "two").tryGet
      check endedWith(ecModule)
      check hints() == 0
      f.finish()

    test "[IMPL-DECISION G225] [IMPL-DECISION G1370] the end of the authority's binding ends the subscription, also when every hint of it waits after a deny: none waits for a new binding":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openHintIntervalMs = 600_000
      )
      setScript(
        rule(vDeny, ListRoutes, Peer),
        rule(vDeny, "rc:list_modules", Peer),
        rule(vDeny, "rc:list_host_groups", Peer),
      )
      f.watch()
      f.visit()
      f.newMeter("meter-2")
      check until(asked() == 1)
      check f.settled
      check not ended.tryRecv().dataAvailable
      check f.e.stop(Ca).isOk
      check endedWith(ecNotAuthorised)
      check hints() == 0
      f.finish()

    test "[RUN-0677] [RUN-0979] [RUN-0981] an enrolled Runtime's observer is told of a listener or an export only when the list method shows it that record":
      let f = newFx()
      const
        ListExports = "rc:list_provider_exports"
        ListListeners = "rc:list_remote_listeners"
      var toldOf: CountTable[string]
      proc news(collection: string): int =
        while true:
          let (ok, bytes) = observed.tryRecv()
          if not ok:
            return toldOf.getOrDefault(collection)
          toldOf.inc(
            $LogosNSRuntimeControlInventoryChangedEvent.decode(bytes).tryGet.collection.kind
          )

      proc shown(): seq[string] =
        ## The providers whose exports the list method shows the observer.
        let r = f.rc(
          f.peer,
          f.peerToken,
          "list_provider_exports",
          encode(LogosNSRuntimeControlListProviderExportsRequest()).tryGet,
        )
        if r.isErr:
          return
        for x in LogosNSRuntimeControlListProviderExportsResponse.decode(r.get).tryGet.exports:
          result.add(x.provider.provider)

      proc listeners(): int =
        let r = f.rc(
          f.peer,
          f.peerToken,
          "list_remote_listeners",
          encode(LogosNSRuntimeControlListRemoteListenersRequest()).tryGet,
        )
        if r.isErr:
          return
        LogosNSRuntimeControlListRemoteListenersResponse.decode(r.get).tryGet.listeners.len

      proc putExport(provider: string, enabled: bool) =
        check f.rc(
          f.peer,
          f.peerToken,
          "set_provider_export",
          encode(
            LogosNSRuntimeControlSetProviderExportRequest(
              `export`: LogosNSRuntimeControlProviderExportRecord(
                listener: openAt,
                provider: LogosNSRuntimeModuleProviderAddress(provider: provider),
                enabled: enabled,
              )
            )
          ).tryGet,
        ).isOk

      proc putListener(control: bool) =
        check f.rc(
          f.peer,
          f.peerToken,
          "set_remote_listener",
          encode(
            LogosNSRuntimeControlSetRemoteListenerRequest(
              listener: LogosNSRuntimeControlRemoteListenerRecord(
                address: openAt, enabled: true, runtime_control_enabled: control
              )
            )
          ).tryGet,
        ).isOk

      let (exports, places) = ("Provider_exports", "Remote_listeners")
      setScript(
        narrowed(ListExports, RcNarrow(providers: only(f.vaultP))),
        rule(vDeny, ListListeners, Peer),
      )
      f.watch()
      check shown() == @[f.vaultP, f.vaultP] # one for each listener
      check listeners() == 0
      putExport(f.meterP, false)
      putListener(false)
      putExport(f.vaultP, false)
      check until(news(exports) == 1)
      os.sleep(100 * Slow)
      check news(exports) == 1
      check news(places) == 0
      # The other way round.
      setScript(narrowed(ListExports, RcNarrow(providers: only("elsewhere"))))
      check publish(PolicyChangedName, policyChanged(1, 2))
      check until(listeners() == 2)
      check shown().len == 0
      let before = (news(exports), news(places))
      putExport(f.vaultP, true)
      putListener(true)
      check until(news(places) == before[1] + 1)
      os.sleep(100 * Slow)
      check news(exports) == before[0]
      f.finish()

  suite "run.remote_anonymous: slow evaluations (TRANSPORT §8.6)":
    teardown:
      leftover()

    proc manyAgain(f: Fx, n: int): seq[Admission] =
      ## `n` admissions that a policy change makes the Runtime evaluate again, by
      ## an authority that does not answer.
      for i in 1 .. n:
        result.add(f.hello(f.meterP).tryGet)
      setScript(rule(vHang, "admission"))
      hold()
      check publish(PolicyChangedName, policyChanged(1, 2))
      check until(hanging.load == 2)

    test "[TRN-0379] [IMPL-DECISION G1361] evaluations for strangers keep evaluation_workers of the lane's threads busy and no more: an enrolled Runtime's request is decided while all of theirs hang and the lane's length again waits; theirs are decided when the authority answers":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openMaxAssociationsPerListener = 1_000
          c.limits.openMaxReevals = 1_000
      )
      let all = f.manyAgain(EvalQueue)
      let theirs = f.askList()
      check until(theirs.done.load)
      check hanging.load == 2
      release()
      check theirs.granted
      for i, a in all:
        doAssert f.establish(a, "k1").isOk, $i
      f.finish()

    test "[IMPL-DECISION G1361] what waits for an admission that ended meanwhile is not evaluated any more, and the others that wait are":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openEvalWorkers = 1
      )
      let (a, b) = (f.hello(f.meterP).tryGet, f.hello(f.meterP).tryGet)
      let
        its = f.establish(a, "k1").tryGet.route
        other = f.establish(b, "k1").tryGet.route
      setScript(rule(vHang, "renew-route"))
      hold()
      var asks: seq[ptr Ask]
      for i in 1 .. 6:
        asks.add(f.askRenew(a, "r" & $i, its))
      check until(hanging.load == 1)
      os.sleep(300) # the others wait for the worker
      let last = f.askRenew(b, "r1", other)
      os.sleep(100)
      f.hangUp(a)
      check until(f.kept.admissions == 1)
      release()
      for x in asks:
        check not x.granted
      check last.granted
      # One of the six had begun.
      check received().countIt(it.what == "renew-route") == 2
      f.finish()

    test "[IMPL-DECISION G1361] an evaluation that waits has the deadline every evaluation has, and gives its place up then":
      let f = newFx(
        proc(c: var EngineConfig) =
          c.limits.openMaxAssociationsPerListener = 1_000
          c.limits.openMaxReevals = 1_000
          c.authority.get.evaluationDeadline = initDuration(seconds = 2 * Slow)
      )
      discard f.manyAgain(EvalQueue + 40)
      # Every place is taken, by evaluations whose operations have their answer
      # once the deadline is over: failures.
      os.sleep(2_500 * Slow)
      let x = f.askHello(f.meterP)
      os.sleep(300)
      check not x.done.load # it has a place, and waits for a worker
      release()
      check x.granted
      f.finish()
else:
  echo "run.remote_anonymous: no remote transport on this platform"
