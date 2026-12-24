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
##   admission ended, and within limits before (RUNTIME §9.3.9.2 l.2990, l.3000).

when defined(posix) or defined(windows):
  import std/[os, sequtils, strutils]
  from std/times import initDuration
  import chronos except milliseconds
  import unittest2
  import results
  import ./support/requirelog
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
  from ../src/logos_core/remote/leg import openLeg, readLeg, writeLeg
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
    VaultModule = "vault_module"
    MeterId = "meter-1"
    VaultId = "vault-1"
    Ca = "ca"

  let
    work = scratchBase(repoRoot(1) / "build") / "remote-anonymous"
    shortBase = makeShortBase("lcnan", "/c999/12345678/logos_meter_module.sock")
    meterSet = acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet
    meterRoot = meterSet.primary.root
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
else:
  echo "run.remote_anonymous: no remote transport on this platform"
