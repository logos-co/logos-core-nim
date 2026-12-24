## What an anonymous caller can do to a Runtime: one that connects over Open
## Admission (RUNTIME §9.3.9; TRANSPORT §8.4.3), with no enrollment, each
## connection a new consumer. The engine is called as its remote side calls it
## (`invoke.nim`), without a listener process or TLS: the driver is a stand-in,
## and the fake Capability Authority decides, so that a case can make many
## admissions and hold an evaluation. `test_remote_open_admission.nim` has the
## same consumers over TLS.
##
## - marked methods: no remote profile's route permits one (RUNTIME l.3196;
##   TRANSPORT l.1315), at each of the target's four checks;
## - what the Runtime keeps for them: nothing but audit records once an
##   admission ended, and within limits before (RUNTIME §9.3.9.2 l.2990, l.3000);
## - how long it keeps an admission that nothing uses.

when defined(posix) or defined(windows):
  import std/[atomics, os, sequtils, strutils]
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
  from ../src/logos_core/runtime/routes import selectContract, methodRoot
  from ../src/logos_core/remote/leg import LegTransport, openLeg, readLeg, writeLeg
  import ../src/logos_core/transport/[boundary, session]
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
    cfg.statics = @[meterStatic, vaultStatic, fakeCaRegistration()]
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
          start: startHook, stop: stopHook, close: closeHook, rcEvent: eventHook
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

  suite "run.remote_anonymous: marked methods (RUNTIME l.3196-3201; TRANSPORT l.1315-1319)":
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

    test "[RUN-1299] nothing is left of an admission that ended but its audit records, however it ended: not one replay answer, ended route, ticket, session or cached decision of many":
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
      check until(f.kept == OpenKept())
      check f.e.routes().len == before
      # Several at once, all ended by the authority's deadline and by the switch.
      var live: seq[Admission]
      for i in 1 .. 5:
        live.add(f.hello(f.meterP).tryGet)
        f.busy(live[^1])
      f.e.setOpenAdmissionEnabled(false)
      for a in live:
        f.hangUp(a)
      check until(f.kept == OpenKept())
      f.e.setOpenAdmissionEnabled(true)
      let last = f.hello(f.meterP).tryGet
      f.busy(last)
      setScript(rule(vDeny, "admission"))
      check publish(PolicyChangedName, policyChanged(1, 2))
      check until(f.kept.admissions == 0)
      f.hangUp(last)
      check until(f.kept == OpenKept())
      f.finish()

    test "[RUN-0584] an observer learns the end of each route of an admission from route_state_changed, and its cause from the diagnostics, though the records go with the admission":
      let f = newFx()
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
          setScript(allow("admission", validMs = 500 * Slow))
        let a = f.hello(f.meterP).tryGet
        let routes =
          @[f.establish(a, "k1").tryGet.route, f.establish(a, "k2").tryGet.route]
        if cause == "authority-expired":
          check until(f.kept.admissions == 0)
        f.hangUp(a)
        check until(f.kept == OpenKept())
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

    test "[RUN-1299] a call that still runs when the admission ends keeps its route's record until it returns, and no longer":
      let f = newFx()
      let a = f.hello(f.meterP).tryGet
      let r = f.establish(a, "k1").tryGet
      let s = f.session(a, MeterModule, meterRoot, r.ticketOf).tryGet
      var mine = selfPeerIdentity().tryGet
      defer:
        closePeerIdentity(mine)
      let leg = (waitFor openLeg(s.path, mine)).tryGet
      check waitFor leg.writeLeg(s.hello)
      check (waitFor leg.readLeg(1'u32 shl 20)).isSome
      f.hangUp(a)
      waitFor leg.closeWait()
      check until(f.kept == OpenKept())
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
      check until(f.kept == OpenKept())
      f.finish()

  suite "run.remote_anonymous: an admission that nothing uses (RUNTIME §9.3.9.2 l.2990-2992)":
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

    test "[RUN-1299] [IMPL] an admission with no Runtime Control request and no traffic on a session for idle_ms is withdrawn: one that asked for nothing, one whose only request made a route it never used, one whose session says nothing":
      let f = timed()
      let
        mute = f.hello(f.meterP).tryGet
        unused = f.hello(f.meterP).tryGet
        silent = f.hello(f.meterP).tryGet
      let route = f.establish(unused, "k1").tryGet.route
      let session = f.opened(silent, "k1")
      clk.advance(59_000)
      check f.admissions == 3
      clk.advance(1_500)
      check until(f.admissions == 0)
      for a in [mute, unused, silent]:
        f.e.remoteClosed(a.token) # the carrier's report: it closed them
      check f.e.openKeptForTests == OpenKept()
      check route notin f.e.routes().mapIt(it.route)
      for a in [mute, unused, silent]:
        let line = f.ended(a)
        check line.len == 1
        # Withdrawn, not expired: the authority's deadline is far.
        check line.anyIt("authority-revoked: idle for 60000 ms" in it)
      check f.establish(mute, "k1").isErr
      waitFor session.leg.closeWait()
      f.finish()

    test "[RUN-1299] [IMPL] use keeps an admission: a Runtime Control request, a call, an event, and a call that still runs; it ends idle_ms after the last of them, and its authority's deadline is not moved":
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
      clk.advance(59_000)
      check f.admissions == 5
      # A call's end counts when the Runtime hears of it, a moment after its
      # answer came: more than idle_ms from there.
      clk.advance(61_000)
      check until(f.admissions == 0)
      for k in [calling, hearing, waiting, speaking]:
        waitFor k.leg.closeWait()

      # Used every 45 s, it still ends when the authority said.
      let last = f.hello(f.meterP).tryGet
      var turns = 0
      while f.admissions == 1 and turns < 200:
        inc turns
        clk.advance(45_000)
        discard f.establish(last, "k" & $(turns mod 2))
      check turns == int(Hour div 45_000)
      check f.ended(last).anyIt("ended (authority-expired" in it)
      f.finish()

    test "[IMPL] without a setting an admission may be idle for five minutes":
      let f = timed(idleMs = 0)
      discard f.hello(f.meterP).tryGet
      clk.advance(299_000)
      check f.admissions == 1
      clk.advance(1_500)
      check until(f.admissions == 0)
      f.finish()
else:
  echo "run.remote_anonymous: no remote transport on this platform"
