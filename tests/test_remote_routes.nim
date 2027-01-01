## Remote routes on the target side (Tier 5 step 5-7a-3; DECISIONS G414, G415,
## G417; 5-7a plan §3.10-§3.12; LDR §5.4). In process: the test is the
## embedding host of a Runtime whose remote supervision runs `logos_remote`
## for one tls-tcp listener record, Runtime Control enabled on it, with the
## test's certificate and signer, and exports of the meter and vault providers
## through it. The fake Capability Authority is bound: only one decides a
## consumer of another Runtime (G415). An enrolled source Runtime, played by a
## carrier client (`logos_core/testing/tls_fixtures`), opens Runtime Control as its
## consumer `m1`, establishes a remote-transport route, and opens the provider
## session with the route's ticket on a connection of its own. The listener
## process relays that session to the provider's served endpoint (the local
## leg), where the Runtime judges it, and every call on it, as it judges a
## local session.
##
## - the route and its descriptor (RUNTIME l.2755-2766, l.2879-2904);
## - the provider session (TRANSPORT §8.1.1, §8.4.1): answered through the
##   leg, the forwarded consumer as the provider's caller, the ticket redeemed
##   once, by the route consumer's Runtime only, within its window, and the
##   session bound to the connection's tls-exporter value;
## - marked methods (l.1808, l.2939): INVALID_PARAMS before any ticket;
## - the ends (l.2966, l.3313-3315, l.3337-3340): an export or a listener
##   disable revokes the route and ends its session, expiry ends both, a
##   renewal gives a fresh ticket while the open session keeps its own;
## - the retained observation (l.3140-3156; G570): the Runtime's diagnostics
##   tell each refusal and each end apart, the decision records a deny from an
##   evaluation failure, and every refused ticket gets the one answer;
## - failed handshakes at the listener (l.3144; G571): each recorded by its
##   cause and the TLS verifier's step, folded per key, flushed at a stop, and
##   naming no peer; the fold and the `handshake_failed` report on their own.
##
## Waits that only bound a test scale with `Slow`.

when defined(posix) or defined(windows):
  import std/[algorithm, atomics, monotimes, os, sequtils, strutils]
  when defined(posix):
    import std/posix
  elif defined(windows):
    import ../src/logos_core/transport/io/sock except OsError
    from ../src/logos_core/transport/io/winasync import closeWait
  from std/times import initDuration, inMilliseconds, inSeconds
  import unittest2
  import logos_sdk_common/testing/repopaths
  import ./support/[freeports, requirelog]
  import logos_sdk_common/cbor
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/base/hex
  import logos_sdk_common/base/clock as baseclock
  import logos_sdk_common/iface/[accept, outcome]
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/pins
  import logos_sdk_common/testing/specdata, logos_sdk/testing/kitbuild
  import logos_sdk/testing/fixtures/meter_impl
  import logos_sdk/testing/generated/[meter_module_calls, meter_module_types]
  import ../src/logos_core/runtime/[engine, plumbing, remoterc, remotesup]
  from ../src/logos_core/runtime/authz import
    PolicyChangedName, AuthzAction, AuthzAnswer, AuthzOutcome
  from ../src/logos_core/runtime/forwarded import isForwarded, forwardedParts
  from ../src/logos_core/runtime/remoterecords import addressKey, isQuic
  from ../src/logos_core/runtime/rcaddress import RemoteTlsTcp, RemoteQuic
  from ../src/logos_core/runtime/host_config import
    decodeHostConfig, HostConfig, ConfigError
  from logos_sdk_common/abi/host import AppConfigFormat
  import ../src/logos_core/runtime/host_config_types
  from ../src/logos_core/runtime/routes import selectContract, methodRoot
  from ../src/logos_core/runtime/hostsup import nil # compiles hostspawn.c
  import ../src/logos_core/remote/[carrier, failfold]
  from ../src/logos_core/remote/leg import openLeg, readLeg, writeLeg
  import ../src/logos_core/transport/[boundary, envelope, hello]
  import ../src/logos_core/transport/io/[endpoint, peercred]
  from ../src/logos_core/transport/framing import MinFrameLimit, prefixOf
  from ../src/logos_core/transport/io/api import TransportConfig, defaultTransportConfig
  from ../src/logos_core/transport/io/sock import
    fdClose, setNonblock, sockRecv, sockSend, wouldBlock
  import ../src/logos_core/transport/session as tsession
  from ../src/logos_core/transport/tls/stream import setTlsWallOffsetMsForTests
  import
    ../src/logos_core/testing/kit/vault_impl,
    ../src/logos_core/testing/generated/vault_module_calls
  import ./support/fakeca
  import
    ../src/logos_core/testing/[
      kittree, modulehostbuild, remotebuild, sanitizerenv, shortdir, slowdown,
      tls_fixtures,
    ]
  when defined(linux):
    import ../src/logos_core/testing/corelimits

  type RcOutcome = outcome.Outcome ## (not `choice.Outcome`)

  const
    AnswerMs = 20_000 * Slow ## a Hello's or a call's answer
    GrantMs = 30_000
      ## an authority grant whose end a case brings about (`pass`); a ticket
      ## issued with it or after it lives longer (`MaxTicketLifetime`)
    EndMs = 5_000 * Slow ## a session's end reaches its connection
    RcModule = "logos_runtime_control"
    MeterModule = "meter_module"
    VaultModule = "vault_module"
    Consumer = "m1" ## the forwarded consumer's instance on the source Runtime
    MeterId = "meter-1"
    VaultId = "vault-1"
    Ca = "ca"

  let
    repo = repoRoot(1)
    work = scratchBase(repo / "build") / "remote-routes" / kitVariant
  removeDir(work)
  createDir(work)

  let
    srv = newParty(IdB) # this Runtime
    a = newParty(IdA) # the source Runtime
    c = newParty(IdC) # another enrolled Runtime
    snapshot = snapshotMessage(enrolled([a, c])).encode.get
    shortBase = makeShortBase("lcnrr", "/c999/12345678/logos_meter_module.sock")
    rExe = remoteProgram()
    hostProgram = moduleHostProgram()
    meterLib = buildKitLibrary("meter_impl.nim", "rrmeter")
    meterSet = acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet
    meterRoot = meterSet.primary.root
    meterB = boundary(meterSet, meterRoot).tryGet
    vaultSet = acceptContractSet(readFile(coreKitDir / "vault_module.cddl")).tryGet
    vaultRoot = vaultSet.primary.root
    meterStatic = checkStaticRegistration("meter", meterModuleStaticSymbols()).tryGet
    vaultStatic = checkStaticRegistration("vault", vaultModuleStaticSymbols()).tryGet

  proc rcBoundaryOf(): Boundary =
    let docs = rcDocuments()
    let set = acceptContractSet(docs[0], docs[1], docs[2], AcceptOptions(system: true))
      .expect("the Runtime Control contract")
    boundary(set, set.primary.root).expect("a Runtime Control boundary")

  let
    rcB = rcBoundaryOf()
    rcRoot = rcB.selected

  # The host's hooks ----------------------------------------------------------------------

  proc signHook(
      data: pointer, process: uint64, role: TlsRole, alg: uint16, input: seq[byte]
  ): SignResult {.nimcall, gcsafe, raises: [].} =
    ## As a key holder: the server role's CertificateVerify inputs only.
    if role != tlsServer or checkSignInput(role, alg, input).isErr:
      return refused()
    let key {.cursor.} = cast[MlDsa65Key](data)
    let sig = signMlDsa65(key, input)
    if sig.isErr:
      unavailable()
    else:
      signed(sig.get)

  proc noteHook(data: pointer, text: string) {.nimcall, gcsafe, raises: [].} =
    discard

  let hooks = RemoteHooks(
    certificate: srv.cert,
    sign: signHook,
    signData: cast[pointer](srv.key),
    note: noteHook,
  )

  var
    persistFails: Atomic[bool] ## [Q4] the test's exposure store refuses each write
    persistedOff, persistedRemoved: Atomic[int] ## the writes it took, by kind
    persistedByA: Atomic[int] ## of those, the ones naming a consumer of `a`

  proc persistHook(
      data: pointer,
      listener: seq[byte],
      provider: string,
      off: set[ExposureField],
      consumer: string,
  ): Result[void, string] {.nimcall, gcsafe, raises: [].} =
    ## [G412; Q4] As logosd's exposure store: takes what Runtime Control left
    ## off, or its removal, unless `persistFails`.
    if persistFails.load:
      return err("the test's exposure store refuses the write")
    if off.len > 0:
      discard persistedOff.fetchAdd(1)
    else:
      discard persistedRemoved.fetchAdd(1)
    if IdA in consumer:
      discard persistedByA.fetchAdd(1)
    ok()

  # The Runtime ---------------------------------------------------------------------------

  func tlsAt(port: uint16): LogosNSRuntimeRemoteListenerAddress =
    LogosNSRuntimeRemoteListenerAddress(
      kind:
        LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
      arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
        host: "127.0.0.1", port: port, profile: "logos.remote.tls-tcp"
      ),
    )

  func exportOf(
      port: uint16, provider: string, enabled = true
  ): LogosNSRuntimeControlProviderExportRecord =
    LogosNSRuntimeControlProviderExportRecord(
      listener: tlsAt(port),
      provider: LogosNSRuntimeModuleProviderAddress(provider: provider),
      enabled: enabled,
    )

  type Fx = ref object
    e: plumbing.Engine
    sup: RemoteSupervisor
    rrc: RemoteRc
    port: uint16
    other: uint16 ## a second listener exporting nothing; 0: none
    meterP, vaultP: string ## the provider ids `create` gave the meter and the vault
    clock: baseclock.Clock ## the engine's and the authority's

  func providerOf(f: Fx, instance: string): string =
    ## [SPEC RUNTIME l.2862-2871] The provider id of the meter's or the vault's
    ## instance; any other name as it is.
    if instance == MeterId:
      f.meterP
    elif instance == VaultId:
      f.vaultP
    else:
      instance

  var
    cases = 0
    live: Fx ## until `finish`

  proc meterRecord(hosted: bool): ModuleRecord =
    if hosted:
      var h: Blake3Hasher
      h.init()
      let bytes = readFile(meterLib)
      h.update(bytes.toOpenArrayByte(0, bytes.high))
      ModuleRecord(
        module: MeterModule,
        strategy: stHostedDynamic,
        placement: "process",
        artifact: ArtifactRecord(
          id: "meter", localPath: meterLib, hash: h.finish(), hashSuite: HashSuiteId
        ),
        primaryContract: Opt.some(meterRoot),
        stateAssignment: Opt.some("m"),
      )
    else:
      ModuleRecord(
        module: MeterModule,
        strategy: stDirectStatic,
        binding: "meter",
        primaryContract: Opt.some(meterRoot),
      )

  proc roomy(): TransportConfig =
    ## The defaults, with the Hello and admission deadlines at `AnswerMs` (as
    ## `test_hosted_routes`' `roomy`): no case here is about them, and a Hello
    ## to a hosted provider asks the Runtime about its ticket over the carrier,
    ## where a host thread's first carrier message loads the carrier's schema.
    ## With the default 10 s, G414's hosted case got TRANSPORT_ERROR under
    ## x86_64 msan in CI run 49964227192, most likely at that deadline.
    result = defaultTransportConfig()
    result.helloTimeout = int64(AnswerMs) * 1_000_000
    result.admissionTimeout = int64(AnswerMs) * 1_000_000

  proc startFx(
      hosted, other: bool,
      snap = snapshot,
      persist = false,
      rcSnap: seq[byte] = @[],
      clock = baseclock.systemClock(),
      tls = defaultTlsConfig(),
  ): Fx =
    ## A started Runtime: the listener serving, the authority, the meter
    ## (`hosted`: in a Module Host) and the vault ready, nothing exported yet
    ## (`newFx` exports); with `other`, a second listener, through which
    ## nothing is exported. `snap`: the trust snapshot of its start;
    ## `persist`: an exposure store (`persistHook`). `rcSnap`, when given: the
    ## snapshot the Hello is judged against, apart from the one the listener's
    ## process verifies handshakes with (a test-only split: logosd gives both
    ## the same). `clock`: the engine's and the authority's. `tls`: the
    ## listeners' limits.
    inc cases
    resetFake()
    persistFails.store(false)
    persistedOff.store(0)
    persistedRemoved.store(0)
    persistedByA.store(0)
    let port = freePort()
    let port2 = (if other: freePort() else: 0'u16)
    doAssert port2 != port
    var cfg = defaultConfig(work / ("c" & $cases))
    cfg.runtimeInstanceId = srv.id
    cfg.stopDeadline = initDuration(seconds = 10 * Slow)
    cfg.statics = @[meterStatic, vaultStatic, fakeCaRegistration()]
    cfg.authority = Opt.some(
      AuthorityPolicy(instance: Ca, evaluationDeadline: initDuration(seconds = 60))
    )
    cfg.endpointDir = shortBase / ("c" & $cases)
    cfg.transport = Opt.some(roomy())
    cfg.clock = clock
    useClock(clock)
    if hosted:
      cfg.stateRoot = Opt.some(cfg.workDir / "state")
      createDir(cfg.stateRoot.get / "m")
      cfg.moduleHost = Opt.some(hostProgram)
      cfg.moduleHostEnv = @SanitizerEnv
      cfg.shutdownGrace = initDuration(seconds = 10 * Slow)
    var h = hooks
    if persist:
      h.persist = persistHook
    let sup = newRemoteSupervisor(rExe, cfg.workDir, snap, h, tls = tls)
    doAssert sup != nil
    var ls = @[
      LogosNSRuntimeControlRemoteListenerRecord(
        address: tlsAt(port), enabled: true, runtime_control_enabled: true
      )
    ]
    if other:
      ls.add(
        LogosNSRuntimeControlRemoteListenerRecord(
          address: tlsAt(port2), enabled: true, runtime_control_enabled: false
        )
      )
    cfg.remote = Opt.some(RemoteSetup(listeners: ls, driver: sup.driver))
    let e = newEngine(cfg)
    let rrc = newRemoteRc(e, sup, (if rcSnap.len > 0: rcSnap else: snap))
    doAssert rrc != nil
    result = Fx(e: e, sup: sup, rrc: rrc, port: port, other: port2, clock: clock)
    live = result
    sup.startListener(addressKey(tlsAt(port)), "127.0.0.1", port).tryGet
    if other:
      sup.startListener(addressKey(tlsAt(port2)), "127.0.0.1", port2).tryGet
    discard e.create(fakeCaRecord(), Ca).tryGet
    doAssert e.start(Ca).tryGet.state == msReady
    result.meterP = e.create(meterRecord(hosted), MeterId).tryGet.providerId
    doAssert e.start(MeterId).tryGet.state == msReady
    result.vaultP = e.create(
      ModuleRecord(
        module: VaultModule,
        strategy: stDirectStatic,
        binding: "vault",
        primaryContract: Opt.some(vaultRoot),
      ),
      VaultId,
    ).tryGet.providerId
    doAssert e.start(VaultId).tryGet.state == msReady
    doAssert result.meterP.len > 0 and result.vaultP.len > 0

  proc finish(f: Fx) =
    ## As the embedding host ends: the engine's shutdown, the remote
    ## processes ended and reaped, the inbound side joined, the engine closed.
    f.e.shutdown()
    stopRemote(f.sup, f.rrc)
    check f.e.close(initDuration(seconds = 10 * Slow))
    freeRemote(f.sup, f.rrc)
    if live == f:
      live = nil

  proc leftover() =
    if live != nil:
      live.finish()

  # The source Runtime --------------------------------------------------------------------

  proc readWithin(s: TlsStream, ms: int): Result[Opt[seq[byte]], string] =
    ## The next frame; none once the connection ended; an error when nothing
    ## came within `ms`.
    let f = s.readFrame()
    if not waitFor f.withTimeout(milliseconds(ms)):
      f.cancelSoon()
      return err("no frame within " & $ms & " ms")
    let r = f.read()
    if r.isErr or r.get.isNone:
      return ok(Opt.none(seq[byte]))
    ok(Opt.some(r.get.get.body))

  type Ending = object
    ended: bool ## the connection ended within the wait
    code: Opt[ErrorCode] ## the ProtocolError's, when one came first

  proc endOf(s: TlsStream, ms = EndMs): Ending =
    ## Reads until the connection ends: a ProtocolError on the way is kept.
    defer:
      waitFor s.close()
    while true:
      let f = s.readWithin(ms)
      if f.isErr:
        return
      if f.get.isNone:
        result.ended = true
        return
      let m = envelope.decodeMessage(f.get.get)
      if m.isOk and m.get.kind == mkProtocolError:
        result.code = Opt.some(m.get.protocolError.code)

  proc dial(f: Fx, p = a, port = 0'u16): TlsStream =
    ## A connection from party `p` to the listener at `port` (0: the first).
    waitFor(
      connect(
        TlsTcpAddress(host: "127.0.0.1", port: (if port == 0: f.port else: port)),
        clientContext(p),
        pinnedCheck([srv]),
        keySigner(p.key, tlsClient),
        tls_fixtures.fastConfig(),
      )
    ).tryGet

  proc opened(s: TlsStream, hello: seq[byte], module: string, root: Digest): ErrorCode =
    ## Sends `hello` and reads the answer: ecOk for a Hello echoing `module`
    ## and `root` with an empty token, else the ProtocolError's code.
    ## Each failure says which it was, for a log to tell a late answer from an
    ## ended connection.
    if (waitFor s.writeFrame(hello)).isErr:
      checkpoint("the Hello was not written")
      return ecTransport
    let f = s.readWithin(AnswerMs)
    if f.isErr:
      checkpoint("no answer to the Hello: " & f.error)
      return ecTransport
    if f.get.isNone:
      checkpoint("the connection ended with the Hello unanswered")
      return ecTransport
    let r = acceptHelloResponse(Hello(module: module, schema: root), f.get.get)
    if r.isOk:
      return ecOk
    checkpoint("the Hello's answer: " & $r.error.code & ", " & r.error.msg)
    r.error.code

  proc refusal(s: TlsStream, hello: seq[byte]): (ErrorCode, string) =
    ## Sends `hello` and reads the answer: a ProtocolError's code and text,
    ## else (ecOk, "").
    if (waitFor s.writeFrame(hello)).isErr:
      return (ecTransport, "")
    let f = s.readWithin(AnswerMs)
    if f.isErr or f.get.isNone:
      return (ecTransport, "")
    let m = envelope.decodeMessage(f.get.get)
    if m.isOk and m.get.kind == mkProtocolError:
      return (m.get.protocolError.code, m.get.protocolError.message.get(""))
    (ecOk, "")

  type Conn = object
    s: TlsStream
    c: CallerConn

  proc call(k: var Conn, methodName: string, params: CborValue): RcOutcome =
    let q = k.c.request(methodName, params)
    doAssert q.isOk, "local: " & q.error.msg
    let (id, bytes) = q.get
    if (waitFor k.s.writeFrame(bytes)).isErr:
      return RcOutcome(ok: false, failure: InvocationFailure(code: ecTransport))
    while true:
      let f = k.s.readWithin(AnswerMs)
      if f.isErr:
        return RcOutcome(ok: false, failure: InvocationFailure(code: ecTimeout))
      if f.get.isNone:
        return RcOutcome(ok: false, failure: InvocationFailure(code: ecTransport))
      for ev in k.c.receive(f.get.get):
        if ev.kind == ceResponse and ev.id == id:
          return ev.outcome

  func code(o: RcOutcome): ErrorCode =
    if o.ok: ecOk else: o.failure.code

  proc rcOpen(f: Fx, instance = Consumer, port = 0'u16): Conn =
    ## Runtime Control as the forwarded consumer `instance` of `a`, at the
    ## listener at `port` (0: the first).
    let s = f.dial(port = port)
    let token =
      LogosNSRuntimeModuleInstanceAddress(
        runtime_instance_id: a.id, module_instance_id: instance
      ).encode.get
    doAssert opened(s, helloRequest(RcModule, token, rcRoot).tryGet, RcModule, rcRoot) ==
      ecOk
    Conn(s: s, c: callerConn(rcB))

  proc close(k: var Conn) =
    if k.s != nil:
      waitFor k.s.close()
      k.s = nil

  func everything(): LogosNSRuntimeControlRouteAccess =
    LogosNSRuntimeControlRouteAccess()

  proc establishOutcome(
      rc: var Conn,
      key: string,
      root = meterRoot,
      provider = MeterId,
      scope = everything(),
  ): RcOutcome =
    ## A route to `provider`, named by its instance (`providerOf`): the answer.
    rc.call(
      "establish_route",
      toCbor(
        LogosNSRuntimeControlEstablishRouteRequest(
          request_key: key,
          contract: SchemaCommitment(schema_root: @root),
          cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
            kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
          ),
          provider: Opt.some(
            LogosNSRuntimeModuleProviderAddress(provider: live.providerOf(provider))
          ),
          access: scope,
        )
      ),
    )

  proc routesOf(o: RcOutcome): seq[LogosNSRuntimeControlRouteRecord] =
    LogosNSRuntimeControlEstablishRouteResponse.decode(encodeCbor(o.response)).tryGet.routes

  proc establish(
      rc: var Conn,
      key: string,
      root = meterRoot,
      provider = MeterId,
      scope = everything(),
  ): (ErrorCode, seq[LogosNSRuntimeControlRouteRecord]) =
    ## A route to `provider`, named by its instance (`providerOf`).
    let o = rc.establishOutcome(key, root, provider, scope)
    if not o.ok:
      return (o.code, @[])
    (ecOk, o.routesOf)

  proc established(
      rc: var Conn,
      key: string,
      root = meterRoot,
      provider = MeterId,
      scope = everything(),
  ): seq[LogosNSRuntimeControlRouteRecord] =
    ## `establish` for a case whose premise is the route: a failure ends the
    ## case here (its teardown still runs), on every build, naming the
    ## answer's code and message, the Runtime's last decision and why no
    ## ticket was issued (which only its diagnostics say), not as an
    ## IndexDefect later.
    let o = rc.establishOutcome(key, root, provider, scope)
    if not o.ok:
      var last = ""
      let ans = live.e.answers()
      if ans.len > 0:
        last =
          "; the last decision: " & ans[^1].request.operation & " " & $ans[^1].outcome &
          " (" & ans[^1].reason & ")"
      for line in live.e.diagnostics():
        if "no ticket was issued" in line:
          last.add "; " & line
      raise newException(
        ValueError,
        "establish_route answered " & $o.failure.code & " (" & o.failure.message.get("") &
          ")" & last,
      )
    o.routesOf

  proc renew(
      rc: var Conn, key, route: string
  ): (ErrorCode, LogosNSRuntimeControlRouteRecord) =
    let o = rc.call(
      "renew_route",
      toCbor(LogosNSRuntimeControlRenewRouteRequest(request_key: key, route: route)),
    )
    if not o.ok:
      return (o.code, LogosNSRuntimeControlRouteRecord())
    (
      ecOk,
      LogosNSRuntimeControlRenewRouteResponse.decode(encodeCbor(o.response)).tryGet.route,
    )

  proc setExport(
      rc: var Conn, port: uint16, provider: string, enabled: bool
  ): ErrorCode =
    ## The export of `provider`, named by its instance (`providerOf`).
    rc.call(
      "set_provider_export",
      toCbor(
        LogosNSRuntimeControlSetProviderExportRequest(
          `export`: exportOf(port, live.providerOf(provider), enabled)
        )
      ),
    ).code

  proc newFx(
      hosted = false,
      exports = @[MeterId, VaultId],
      other = false,
      snap = snapshot,
      persist = false,
      rcSnap: seq[byte] = @[],
      clock = baseclock.systemClock(),
      tls = defaultTlsConfig(),
  ): Fx =
    ## `startFx`, with the instances `exports` exported through the first
    ## listener. A provider id is made at `create`, from a prefix random per
    ## engine start, so no export of it can be in the configuration the
    ## engine starts with: they are set through Runtime Control as the
    ## forwarded consumer, which the fake authority allows.
    result = startFx(hosted, other, snap, persist, rcSnap, clock, tls)
    if exports.len > 0:
      var rc = result.rcOpen()
      for p in exports:
        doAssert rc.setExport(result.port, p, true) == ecOk
      rc.close()

  proc setListener(rc: var Conn, port: uint16, enabled: bool): ErrorCode =
    rc.call(
      "set_remote_listener",
      toCbor(
        LogosNSRuntimeControlSetRemoteListenerRequest(
          listener: LogosNSRuntimeControlRemoteListenerRecord(
            address: tlsAt(port), enabled: enabled, runtime_control_enabled: true
          )
        )
      ),
    ).code

  func ticketOf(rec: LogosNSRuntimeControlRouteRecord): seq[byte] =
    rec.invocation.get.arm_1.ticket

  proc session(
      f: Fx,
      ticket: seq[byte],
      p = a,
      module = MeterModule,
      root = meterRoot,
      port = 0'u16,
  ): (ErrorCode, Conn) =
    ## A provider session opened with `ticket` from party `p`, at the
    ## listener at `port` (0: the first).
    let s = f.dial(p, port)
    let code = opened(s, helloRequest(module, ticket, root).tryGet, module, root)
    (code, Conn(s: s, c: callerConn(meterB)))

  proc read(k: var Conn, channel: uint64): RcOutcome =
    k.call("read", cborMap((cbor("channel"), cbor(channel))))

  proc reading(o: RcOutcome): MeterReadResponse =
    MeterReadResponse.decode(encodeCbor(o.response)).tryGet

  proc listRoutes(rc: var Conn): (ErrorCode, seq[LogosNSRuntimeControlRouteRecord]) =
    let o = rc.call("list_routes", toCbor(LogosNSRuntimeControlListRoutesRequest()))
    if not o.ok:
      return (o.code, @[])
    (
      ecOk,
      LogosNSRuntimeControlListRoutesResponse.decode(encodeCbor(o.response)).tryGet.routes,
    )

  proc narrowing(what: string, alternatives: varargs[RcNarrow]): Rule =
    Rule(what: what, verdict: vAllow, validMs: Everything, narrowControl: @alternatives)

  proc changePolicy(revision: uint64) =
    ## A new script takes effect: the cached decisions go.
    check publish(PolicyChangedName, policyChanged(revision - 1, revision))

  func only(s: varargs[string]): Opt[seq[string]] =
    Opt.some(@s)

  proc routeOf(
      e: plumbing.Engine, route: string
  ): Opt[LogosNSRuntimeControlRouteRecord] =
    for rec in e.routes():
      if rec.route == route:
        return Opt.some(rec)
    Opt.none(LogosNSRuntimeControlRouteRecord)

  proc waitUntil(cond: proc(): bool {.closure.}, ms = EndMs): bool =
    var waited = 0
    while waited < ms:
      if cond():
        return true
      sleep(20)
      waited += 20
    cond()

  proc waitedFor(what: string, cond: proc(): bool {.closure.}): bool =
    ## `waitUntil` for what needs megabytes to go through first, which takes seconds. It
    ## says how long that took: the limit is wide, so a slower Runtime shows only there.
    let t0 = getMonoTime()
    result = waitUntil(cond, AnswerMs)
    echo "    ", what, " after ", (getMonoTime() - t0).inMilliseconds, " ms"

  proc failureOf(e: plumbing.Engine, route: string): string =
    let r = e.routeOf(route)
    if r.isSome and r.get.failure.isSome: r.get.failure.get.code else: ""

  proc pass(f: Fx, ms: int) =
    ## `ms` pass on the test clock of `f`; the engine then looks at it.
    f.clock.advance(ms)
    discard f.e.routes()

  proc seen(f: Fx, text: string): bool =
    ## [G570] A line of the Runtime's diagnostics holds `text`.
    f.e.diagnostics().anyIt(text in it)

  proc logged(f: Fx, text: string): bool =
    ## `seen`, waiting for an end the Runtime records after the peer saw it.
    waitUntil(
      proc(): bool =
        f.seen(text)
    )

  proc acceptedFd(listener: cint): cint =
    ## The next connection to `listener`, not blocking.
    var fd: cint = -1
    discard waitUntil(
      proc(): bool =
        when defined(posix):
          # Not `sockAccept`: on Darwin it passes over a connection whose peer
          # has closed, and what such a one brought is asked here.
          fd = cint(posix.accept(SocketHandle(listener), nil, nil))
          fd >= 0 and setNonblock(fd) == 0
        else:
          fd = sockAccept(listener)
          fd >= 0
    )
    doAssert fd >= 0, "nobody connected"
    fd

  proc bytesFrom(fd: cint): seq[byte] =
    ## What `fd` brings until its end, or until nothing more comes for a while;
    ## closes it.
    var idle = 0
    while idle < 10:
      var b: array[64, byte]
      let n = sockRecv(fd, addr b[0], csize_t(b.len))
      if n > 0:
        for i in 0 ..< int(n):
          result.add(b[i])
        idle = 0
      elif n < 0 and wouldBlock(n):
        inc idle
        sleep(20)
      else:
        break
    discard fdClose(fd)

  proc acceptedBytes(listener: cint): seq[byte] =
    ## What the next connection to `listener` brings.
    bytesFrom(acceptedFd(listener))

  # Cases ---------------------------------------------------------------------------------

  suite "run.remote-routes: establishment and the descriptor (RUNTIME l.2755-2766, l.2879-2904)":
    teardown:
      leftover()

    test "[RUN-1309] [RUN-0534] [RUN-0537] [RUN-0545] [RUN-1306] [RUN-1263] [DECISIONS G414] a forwarded consumer's route is remote-transport: the descriptor names this Runtime, the provider and the listener with its profile, with a 32-byte ticket, and the route has expires_at":
      let f = newFx()
      var rc = f.rcOpen()
      let routes = rc.established("k1")
      check routes.len == 1
      let rec = routes[0]
      check rec.consumer.arm_logos_NS_runtime_Module_instance_address.runtime_instance_id ==
        a.id
      check rec.consumer.arm_logos_NS_runtime_Module_instance_address.module_instance_id ==
        Consumer
      check rec.target_provider.provider == f.meterP
      check rec.expires_at.isSome
      check rec.invocation.isSome
      let inv = rec.invocation.get
      check inv.kind == LogosNSRuntimeControlInvocationDescriptorKind.Case1
      let d = inv.arm_1
      check d.kind == "remote-transport"
      check d.runtime == srv.id
      check d.provider == f.meterP
      check d.ticket.len == 32
      let ep = d.endpoint.arm_logos_NS_runtime_Tls_tcp_runtime_address
      check ep.port == f.port
      check ep.profile == "logos.remote.tls-tcp"
      # [RUN-0545] The engine's records, as list_routes, carry no ticket.
      let listed = f.e.routeOf(rec.route)
      check listed.isSome and listed.get.invocation.isNone
      check listed.get.expires_at == rec.expires_at
      rc.close()
      f.finish()

    test "[RUN-0514] [RUN-0588] [DECISIONS G414] [DECISIONS G570] a provider with no enabled export is no candidate for a forwarded consumer, which the Runtime's record says":
      let f = newFx(exports = @[VaultId])
      var rc = f.rcOpen()
      let (code, routes) = rc.establish("k1")
      check code in {ecNotReady, ecNotAuthorised}
      check routes.len == 0
      check f.e.routes().len == 0
      check f.seen(
        "no remote route for " & Consumer & " of Runtime " & a.id &
          ": 1 provider(s) of the contract have no enabled export"
      )
      rc.close()
      f.finish()

    test "[RUN-0515] [DECISIONS G415] an enabled export authorizes no consumer: the authority's denial is NOT_AUTHORISED and makes no route":
      let f = newFx()
      setScript(rule(vDeny, "establish-route"))
      var rc = f.rcOpen()
      let (code, routes) = rc.establish("k1")
      check code == ecNotAuthorised
      check routes.len == 0
      check f.e.routes().len == 0
      rc.close()
      f.finish()

    test "[RUN-1307] [TRN-0455] [TRN-0456] a route whose scope permits a marked method is INVALID_PARAMS before any ticket; one narrowed to unmarked methods is made":
      let f = newFx()
      var rc = f.rcOpen()
      let (code, routes) = rc.establish("k1", vaultRoot, VaultId)
      check code == ecInvalidParams
      check routes.len == 0
      check f.e.routes().len == 0
      # `peek`'s method root, from the contract the engine selects for it.
      let vault = selectContract(
        ModuleBinding(module: VaultModule, primary: Opt.some(vaultSet.primary)),
        vaultRoot,
        vaultSet.context,
      ).get
      let peek = @(vault.methodRoot("peek").get)
      let (code2, routes2) = rc.establish(
        "k2",
        vaultRoot,
        VaultId,
        LogosNSRuntimeControlRouteAccess(methods: Opt.some(@[peek])),
      )
      check code2 == ecOk
      check routes2.len == 1
      rc.close()
      f.finish()

  suite "run.remote-routes: observation (CA l.303-306; RUNTIME l.2914-2919) [IMPL-DECISION G226]":
    teardown:
      leftover()

    test "[TXT-0362] [TXT-0363] [TXT-0365] [RUN-0545] [DECISIONS G417] a forwarded consumer's list_routes matches its remote route on the route's own facts, never on its consumer, and returns it whole, without its descriptor":
      let f = newFx()
      var rc = f.rcOpen()
      let routes = rc.established("k1")
      let route = routes[0].route
      proc listed(rc: var Conn): seq[string] =
        let (code, rs) = rc.listRoutes()
        check code == ecOk
        for r in rs:
          result.add(r.route)

      setScript(narrowing("rc:list_routes", RcNarrow(providers: only(f.meterP))))
      let (code, rs) = rc.listRoutes()
      check code == ecOk
      check rs.len == 1
      if rs.len == 1:
        check rs[0].route == route
        check rs[0].consumer.arm_logos_NS_runtime_Module_instance_address.runtime_instance_id ==
          a.id
        check rs[0].consumer.arm_logos_NS_runtime_Module_instance_address.module_instance_id ==
          Consumer
        check rs[0].target_provider.provider == f.meterP
        check rs[0].expires_at.isSome
        check rs[0].invocation.isNone
      setScript(narrowing("rc:list_routes", RcNarrow(instances: only(MeterId))))
      changePolicy(1)
      check rc.listed() == @[route]
      setScript(narrowing("rc:list_routes", RcNarrow(modules: only(MeterModule))))
      changePolicy(2)
      check rc.listed() == @[route]
      # The consumer is not a fact of the route record.
      setScript(narrowing("rc:list_routes", RcNarrow(instances: only(Consumer))))
      changePolicy(3)
      check rc.listed().len == 0
      rc.close()
      f.finish()

  suite "run.remote-routes: the provider session (TRANSPORT §8.1.1, §8.4.1; LDR §5.4)":
    teardown:
      leftover()

    for hosted in [false, true]:
      let where = if hosted: "a hosted provider" else: "a direct provider"
      test "[RUN-0511] [RUN-0519] [RUN-0520] [RUN-0521] [RUN-0522] [RUN-0525] [TRN-0207] [TRN-0208] [TRN-0213] [LDR-0055] [LDR-0056] [DECISIONS G414] " &
        where &
        " answers the session's Hello through the local leg and sees the forwarded consumer, of its own Runtime, as its caller":
        let f = newFx(hosted = hosted)
        var rc = f.rcOpen()
        let routes = rc.established("k1")
        let (opened, s) = f.session(routes[0].ticketOf)
        check opened == ecOk
        var k = s
        let r = k.read(18)
        check r.ok
        if r.ok:
          let who = r.reading
          check who.label == Consumer
          check who.reading.label == Opt.some(a.id)
        let plain = k.read(5)
        check plain.ok and plain.reading.reading.value == 50
        k.close()
        rc.close()
        f.finish()

    test "[RUN-0512] [RUN-0552] [TRN-0174] [TRN-0442] [TRN-0443] [TRN-0177] [TRN-0210] [TRN-0212] [TRN-0214] [TRN-0239] the ticket is redeemed once, by the route consumer's Runtime with the route's contract; a token that is no live ticket is refused":
      let f = newFx()
      var rc = f.rcOpen()
      let routes = rc.established("k1")
      let t = routes[0].ticketOf
      # A token that is no live ticket: refused before any dispatch.
      var junk = newSeq[byte](32)
      junk[0] = 1
      let (byJunk, sj) = f.session(junk)
      check byJunk == ecNotAuthorised
      var kj = sj
      check kj.s.endOf().ended
      # Another enrolled Runtime presenting it, or its consumer with another
      # contract: refused, and it stays live.
      let (byC, sc) = f.session(t, c)
      check byC == ecNotAuthorised
      var kc = sc
      check kc.s.endOf().ended
      let (wrong, sw) = f.session(t, root = vaultRoot)
      check wrong != ecOk
      var kw = sw
      check kw.s.endOf().ended
      let (first, s1) = f.session(t)
      check first == ecOk
      let (again, s2) = f.session(t)
      check again == ecNotAuthorised
      var k2 = s2
      check k2.s.endOf().ended
      var k1 = s1
      check k1.read(3).ok
      k1.close()
      rc.close()
      f.finish()

    test "[TRN-0211] [TRN-0213] [RUN-0539] a ticket presented at another listener of this Runtime is refused, and stays live for its own":
      let f = newFx(other = true)
      var rc = f.rcOpen()
      let routes = rc.established("k1")
      let t = routes[0].ticketOf
      let ep = routes[0].invocation.get.arm_1.endpoint
      check ep.arm_logos_NS_runtime_Tls_tcp_runtime_address.port == f.port
      let (there, s) = f.session(t, port = f.other)
      check there == ecNotAuthorised
      var k = s
      check k.s.endOf().ended
      let (here, s2) = f.session(t)
      check here == ecOk
      var k2 = s2
      check k2.read(4).ok
      k2.close()
      rc.close()
      f.finish()

    test "[TRN-0172] [RUN-1333] a ticket past its window is refused; a renewal's fresh ticket opens the session":
      let f = newFx()
      var rc = f.rcOpen()
      check f.e.setRemoteTicketLifeForTests(200).isOk
      let routes = rc.established("k1")
      sleep(400 * Slow)
      let (late, s) = f.session(routes[0].ticketOf)
      check late == ecNotAuthorised
      var k = s
      check k.s.endOf().ended
      check f.e.setRemoteTicketLifeForTests(0).isOk
      # A renewal's fresh ticket opens the session.
      let (rcode, renewed) = rc.renew("k2", routes[0].route)
      check rcode == ecOk
      let (ok2, s2) = f.session(renewed.ticketOf)
      check ok2 == ecOk
      var k2 = s2
      k2.close()
      rc.close()
      f.finish()

    test "[SPEC TRANSPORT §8.1.1] a ticket opens no session once a renewal replaced its decision; the route stays ready, and the renewal's ticket opens one":
      let f = newFx()
      var rc = f.rcOpen()
      let routes = rc.established("k1")
      let route = routes[0].route
      let (rcode, renewed) = rc.renew("k2", route)
      check rcode == ecOk
      check renewed.ticketOf != routes[0].ticketOf
      let (old, s) = f.session(routes[0].ticketOf)
      check old == ecNotAuthorised
      var k = s
      check k.s.endOf().ended
      check f.seen(" for route " & route & " was refused (hrState: its decision was ")
      let rec = f.e.routeOf(route)
      check rec.isSome and rec.get.failure.isNone
      let (now, s2) = f.session(renewed.ticketOf)
      check now == ecOk
      var k2 = s2
      check k2.read(4).ok
      k2.close()
      rc.close()
      f.finish()

    test "[RUN-0539] [RUN-0591] [TRN-0207] [TRN-0230] [DECISIONS G570] the session is bound to its connection's tls-exporter value, one session per connection, and its loss is recorded as such":
      let f = newFx()
      var rc = f.rcOpen()
      let routes = rc.established("k1")
      let route = routes[0].route
      let (code, s) = f.session(routes[0].ticketOf)
      check code == ecOk
      var k = s
      let mine = k.s.takeChannelBinding()
      check mine.isOk
      let held = f.e.remoteSessionsForTests(route)
      check held.len == 1
      if held.len == 1 and mine.isOk:
        check held[0] == mine.get
      k.close()
      check waitUntil(
        proc(): bool =
          f.e.remoteSessionsForTests(route).len == 0
      )
      # [G570] A connection's loss: the listener's report or the leg's close,
      # whichever reaches the Runtime first; never a route's end.
      let ended = " of route " & route & " ended: its "
      check f.seen(ended & "connection closed") or f.seen(ended & "local leg closed")
      check not f.seen(ended & "route ended")
      rc.close()
      f.finish()

    test "[RUN-0033] the Runtime decides what is remotely exportable: an enabled export of a provider whose realization it refused, or that it stopped, gives no route and admits no ticket; once the Runtime accepts a realization again, the same export serves it":
      let f = newFx()
      var rc = f.rcOpen()
      # The meter's code under a record that declares another contract: the
      # realization's handoff is refused, so the export reaches no provider.
      var bad = meterRecord(hosted = false)
      bad.primaryContract = Opt.some(vaultRoot)
      let refused = f.e.create(bad, "refused").tryGet
      check refused.providerId.len > 0
      check f.e.start("refused").tryGet.state == msError
      check rc.setExport(f.port, refused.providerId, true) == ecOk
      for root in [vaultRoot, meterRoot]:
        let (code, routes) =
          rc.establish("refused-" & $root[0], root, refused.providerId)
        check code != ecOk
        check routes.len == 0
      check f.e.routes().len == 0
      # A provider that was accepted, then stopped before its ticket is used.
      let routes = rc.established("k1")
      let t = routes[0].ticketOf
      check f.e.stop(MeterId).tryGet.state == msUnloaded
      let (late, s) = f.session(t)
      check late != ecOk
      var k = s
      k.close()
      let (stopped, none) = rc.establish("k2")
      check stopped != ecOk
      check none.len == 0
      # The export is as it was: only the Runtime's acceptance changed.
      check f.e.start(MeterId).tryGet.state == msReady
      let routes3 = rc.established("k3")
      let (opened3, s3) = f.session(routes3[0].ticketOf)
      check opened3 == ecOk
      var k3 = s3
      check k3.read(4).ok
      k3.close()
      rc.close()
      f.finish()

    test "[RUN-1154] the identity TLS authenticated is an input to enrollment and route policy and grants nothing itself: another enrolled Runtime can neither speak for the route's consumer nor use its ticket, and the consumer decided for is the authenticated Runtime's":
      let f = newFx()
      # Enrollment policy: a token naming a consumer of `a`, over a connection
      # that authenticated `c`.
      let token =
        LogosNSRuntimeModuleInstanceAddress(
          runtime_instance_id: a.id, module_instance_id: Consumer
        ).encode.get
      let other = f.dial(c)
      check other.refusal(helloRequest(RcModule, token, rcRoot).tryGet)[0] ==
        ecNotAuthorised
      check other.endOf().ended
      # Runtime and capability policy: the decision is asked for the consumer
      # of the Runtime its connection authenticated.
      var rc = f.rcOpen()
      let (code, routes) = rc.establish("k1")
      check code == ecOk
      let asked = f.e.answers().filterIt(it.request.action == AuthzAction.aaRoute)
      check asked.len > 0
      check asked.allIt(
        it.request.consumer.isForwarded and
          it.request.consumer.forwardedParts.runtime == a.id and
          it.request.consumer.forwardedParts.instance == Consumer
      )
      # Route policy: the ticket is good only from the Runtime it was made for,
      # whose session is bound to its own connection's exporter value.
      let t = routes[0].ticketOf
      let (byC, sc) = f.session(t, c)
      check byC == ecNotAuthorised
      var kc = sc
      kc.close()
      let (byA, sa) = f.session(t)
      check byA == ecOk
      var ka = sa
      let mine = ka.s.takeChannelBinding()
      check mine.isOk
      if mine.isOk:
        check f.e.remoteSessionsForTests(routes[0].route) == @[mine.get]
      ka.close()
      rc.close()
      f.finish()

    test "[TRN-0187] [TRN-0188] [TRN-0189] [TRN-0190] [IMPL-DECISION G740] a leg sends nothing to an endpoint whose peer is not the expected Runtime: it closes the connection and says it is a mismatch":
      let base = shortBase / "leg"
      createDir(base)
      check protectEndpointBase(base).isOk
      let ep = createEndpoint(base, MeterModule).tryGet
      defer:
        discard removeEndpoint(ep)
      # This process created the endpoint: it is the Runtime here.
      var mine = selfPeerIdentity().tryGet
      defer:
        closePeerIdentity(mine)
      let good = waitFor openLeg(ep.path, mine)
      check good.isOk
      if good.isOk:
        # Sent before the accept: the frame is in the backlogged connection.
        check waitFor good.get.writeLeg(@[1'u8, 2, 3])
        check ep.listener.acceptedBytes() == @(prefixOf(3)) & @[1'u8, 2, 3]
        waitFor good.get.closeWait()
      var others = @[mine]
      when defined(posix):
        others[0].uid = mine.uid + 1
      elif defined(windows):
        # [SPEC TRANSPORT §8.2.1] Another user's identity; no process reference.
        others[0].expectedSid = "S-1-5-18"
        others.add(mine)
        others[1].runtimeHandle = 0
      for other in others:
        let t = waitFor openLeg(ep.path, other)
        check t.isErr and t.error.mismatch
        check ep.listener.acceptedBytes() == newSeq[byte]()

    test "[TRN-0054] [TRN-0055] [TRN-0199] [DECISIONS G414] a leg answers a length over the limit with INVALID_PARAMS and reads nothing of the body":
      let base = shortBase / "legover"
      createDir(base)
      check protectEndpointBase(base).isOk
      let ep = createEndpoint(base, MeterModule).tryGet
      defer:
        discard removeEndpoint(ep)
      var mine = selfPeerIdentity().tryGet
      defer:
        closePeerIdentity(mine)
      let t = (waitFor openLeg(ep.path, mine)).tryGet
      let fd = ep.listener.acceptedFd()
      var prefix = prefixOf(MinFrameLimit + 1)
      check sockSend(fd, addr prefix[0], csize_t(prefix.len)) == prefix.len
      check (waitFor t.readLeg(uint32(MinFrameLimit))).isNone
      waitFor t.closeWait()
      let body = protocolErrorBody(ecInvalidParams)
      check fd.bytesFrom() == @(prefixOf(body.len)) & body

    test "[TRN-0054] [TRN-0055] [TRN-0199] the listener answers a length over the limit with INVALID_PARAMS and closes the connection: as its first frame, on a Runtime Control connection and on a provider session":
      let f = newFx()
      proc overLimit(s: TlsStream): Ending =
        check s.engine.writeApp(prefixOf(MinFrameLimit + 1)).isOk
        discard waitFor s.writeFrame(@[1'u8]) # sends the prefix too
        s.endOf()

      var rc = f.rcOpen()
      let routes = rc.established("k1")
      let (code, session) = f.session(routes[0].ticketOf)
      check code == ecOk
      for s in [f.dial(), session.s, rc.s]:
        let e = s.overLimit()
        check e.ended and e.code == Opt.some(ecInvalidParams)
      f.finish()

    test "[TRN-0190] [TRN-0191] [LDR-0055] [IMPL-DECISION G740] logos_remote answers a session TRANSPORT_ERROR when its local leg's endpoint is not the expected Runtime's: the leg's Hello is not sent, and the session ends with its ticket unused":
      putEnv("LCN_REMOTE_TEST_LEG_PEER", "other")
      defer:
        delEnv("LCN_REMOTE_TEST_LEG_PEER")
      let f = newFx()
      var rc = f.rcOpen()
      let routes = rc.established("k1")
      let route = routes[0].route
      let (code, s) = f.session(routes[0].ticketOf)
      check code == ecTransport
      var k = s
      check k.s.endOf().ended
      # The Runtime admitted it, and ended it with no leg at the provider's
      # endpoint, so the leg's ticket was revoked unused (`endRemoteSession`).
      check f.logged("of route " & route & " ended: its connection closed")
      check f.e.remoteSessionsForTests(route).len == 0
      check not f.seen("local leg closed")
      rc.close()
      f.finish()

  suite "run.remote-routes: the route's end (RUNTIME l.2966, l.3313-3315, l.3337-3340)":
    teardown:
      leftover()

    test "[RUN-0525] [RUN-0591] [RUN-0619] [RUN-0620] [TRN-0232] [DECISIONS G414] [DECISIONS G570] disabling the export revokes the route with export-disabled and ends its session NOT_AUTHORISED, for that end":
      let f = newFx()
      var rc = f.rcOpen()
      let routes = rc.established("k1")
      let route = routes[0].route
      let (code, s) = f.session(routes[0].ticketOf)
      check code == ecOk
      var k = s
      check k.read(1).ok
      check rc.setExport(f.port, MeterId, false) == ecOk
      let ending = k.s.endOf()
      check ending.ended
      check ending.code == Opt.some(ecNotAuthorised)
      check f.e.failureOf(route) == "export-disabled"
      check f.e.remoteSessionsForTests(route).len == 0
      check f.logged(
        " of route " & route & " ended: its route ended (revoked, export-disabled)"
      )
      rc.close()
      f.finish()

    test "[RUN-0619] [RUN-0620] [DECISIONS G414] disabling the listener revokes its routes with listener-disabled":
      let f = newFx()
      var rc = f.rcOpen()
      let routes = rc.established("k1")
      let route = routes[0].route
      discard rc.setListener(f.port, false) # its own connection ends with it
      check waitUntil(
        proc(): bool =
          f.e.failureOf(route) == "listener-disabled"
      )
      rc.close()
      f.finish()

    test "[RUN-0525] [RUN-0550] [RUN-0591] [RUN-1164] [TRN-0232] [DECISIONS G570] at expires_at the route is revoked with authority-expired and its session ends, for that end":
      var clk = newTestClock()
      defer:
        useClock(baseclock.systemClock())
        clk.freeClock()
      let f = newFx(clock = clk)
      defer:
        f.finish()
      setScript(allow("establish-route", validMs = GrantMs))
      var rc = f.rcOpen()
      defer:
        rc.close()
      let routes = rc.established("k1")
      let route = routes[0].route
      let (code, s) = f.session(routes[0].ticketOf)
      var k = s
      check code == ecOk
      check k.read(1).ok
      f.pass(GrantMs)
      let ending = k.s.endOf()
      check ending.ended
      check ending.code == Opt.some(ecNotAuthorised)
      check f.e.failureOf(route) == "authority-expired"
      check f.logged(" of route " & route & " ended: its route ended (")
      check f.seen("authority-expired)")

    test "[RUN-1333] a renewal gives a fresh ticket and expires_at; the open session keeps its own expiry":
      var clk = newTestClock()
      defer:
        useClock(baseclock.systemClock())
        clk.freeClock()
      let f = newFx(clock = clk)
      defer:
        f.finish()
      setScript(allow("establish-route", validMs = GrantMs))
      var rc = f.rcOpen()
      defer:
        rc.close()
      let routes = rc.established("k1")
      let route = routes[0].route
      let (code, s) = f.session(routes[0].ticketOf)
      check code == ecOk
      var k = s
      setScript(allow("renew-route", validMs = 600_000))
      let (rcode, renewed) = rc.renew("k2", route)
      require rcode == ecOk
      check renewed.ticketOf != routes[0].ticketOf
      check renewed.expires_at.isSome and
        renewed.expires_at.get > routes[0].expires_at.get
      # The first session ends at its own redemption's expiry...
      f.pass(GrantMs)
      let ending = k.s.endOf()
      check ending.ended
      # ...while the route stays ready and the renewed ticket opens another.
      let rec = f.e.routeOf(route)
      check rec.isSome and rec.get.failure.isNone
      let (ok2, s2) = f.session(renewed.ticketOf)
      check ok2 == ecOk
      var k2 = s2
      check k2.read(2).ok
      k2.close()

  suite "run.remote-routes: the retained observation (RUNTIME l.3140-3156; TRANSPORT l.993-997)":
    teardown:
      leftover()

    proc tryHello(f: Fx, ticket: seq[byte], p = a): (ErrorCode, string) =
      ## A provider session's Hello with `ticket` from party `p`, refused or
      ## not, then the connection's end.
      let s = f.dial(p)
      result = s.refusal(helloRequest(MeterModule, ticket, meterRoot).tryGet)
      discard s.endOf()

    test "[RUN-0585] [RUN-0586] [RUN-0590] [RUN-0594] [RUN-0597] [TRN-0166] [TRN-0167] [DECISIONS G417] [DECISIONS G570] every refused ticket gets the same NOT_AUTHORISED, with no message; the Runtime's record names its cause and the authenticated source Runtime, and no route it did not validate":
      let f = newFx()
      var rc = f.rcOpen()
      let routes = rc.established("k1")
      let t = routes[0].ticketOf
      var answers: seq[(ErrorCode, string)]
      let refused = "a remote session Hello from Runtime "
      # Invalid: not 32 bytes. Missing: no such ticket.
      answers.add(f.tryHello(t[0 .. 30]))
      check f.seen(refused & a.id & " was refused (hrTicket: malformed)")
      var junk = newSeq[byte](32)
      junk[0] = 1
      answers.add(f.tryHello(junk))
      check f.seen(refused & a.id & " was refused (hrTicket: unknown)")
      # Incorrectly bound: another enrolled Runtime presents it. The record
      # names that Runtime, which the handshake authenticated, and neither the
      # route nor its consumer, which this attempt did not validate
      # (l.3150-3154; RUN-0594).
      answers.add(f.tryHello(t, c))
      let bound = f.e.diagnostics().filterIt("(hrTicket: wrongly bound)" in it)
      check bound.len == 1
      if bound.len == 1:
        check bound[0] == refused & c.id & " was refused (hrTicket: wrongly bound)"
        check routes[0].route notin bound[0]
        check a.id notin bound[0]
        check (Consumer & " of Runtime") notin bound[0]
      # Replayed: the first redemption consumed it.
      let (first, s1) = f.session(t)
      check first == ecOk
      let unknownBefore = f.e.diagnostics().countIt(
          (refused & a.id & " was refused (hrTicket: unknown)") in it
        )
      answers.add(f.tryHello(t))
      check f.e.diagnostics().countIt(
        (refused & a.id & " was refused (hrTicket: unknown)") in it
      ) == unknownBefore + 1
      var k1 = s1
      k1.close()
      # Expired: refused as expired when found at lookup, then deleted; as
      # unknown once the Runtime's sweep took it first.
      check f.e.setRemoteTicketLifeForTests(200).isOk
      let short = rc.established("k2")
      check f.e.setRemoteTicketLifeForTests(0).isOk
      sleep(400 * Slow)
      answers.add(f.tryHello(short[0].ticketOf))
      check f.seen(refused & a.id & " was refused (hrTicket: expired)") or
        f.e.diagnostics().countIt(
          (refused & a.id & " was refused (hrTicket: unknown)") in it
        ) == unknownBefore + 2
      # Revoked: the export's disable revokes the route and deletes its ticket.
      let more = rc.established("k3")
      check rc.setExport(f.port, MeterId, false) == ecOk
      check waitUntil(
        proc(): bool =
          f.e.failureOf(more[0].route) == "export-disabled"
      )
      answers.add(f.tryHello(more[0].ticketOf))
      check answers.len == 6
      # [TRANSPORT l.993-997] One answer: the listener process relays a refused
      # Hello's code alone, without message or detail (`remoterc.protocolError`).
      for x in answers:
        check x == (ecNotAuthorised, "")
      # Never a ticket in the record, and a refusal names a route only past its
      # ticket's validation.
      let d = f.e.diagnostics()
      check not d.anyIt("was refused (hrTicket" in it and " for route " in it)
      for x in [t, short[0].ticketOf, more[0].ticketOf]:
        check not d.anyIt(toHex(x) in it.toLowerAscii)
      rc.close()
      f.finish()

    test "[RUN-0589] [RUN-0597] [DECISIONS G417] [DECISIONS G570] a forwarded consumer's route decision is kept as a deny or as an evaluation failure, naming that consumer and its Runtime":
      let f = newFx()
      setScript(rule(vDeny, "establish-route"))
      var rc = f.rcOpen()
      let (denied, _) = rc.establish("k1")
      check denied == ecNotAuthorised
      setScript(rule(vError, "establish-route"))
      changePolicy(1)
      let (failed, none) = rc.establish("k2")
      check failed != ecOk
      check none.len == 0
      let mine = f.e.answers().filterIt(
          it.request.consumer.isForwarded and
            it.request.consumer.forwardedParts.runtime == a.id and
            it.request.consumer.forwardedParts.instance == Consumer and
            it.request.action == AuthzAction.aaRoute
        )
      check mine.anyIt(it.outcome == AuthzOutcome.azDeny)
      check mine.anyIt(it.outcome == AuthzOutcome.azEvaluationFailed)
      check f.e.routes().len == 0
      rc.close()
      f.finish()

  # Failed handshakes (RUNTIME l.3144; G571) ----------------------------------------------

  let
    expired = newParty(
      "2f1e0d9c-8b7a-4695-a483-726150493a04",
      notBefore = nowPosix() - 2 * 86400,
      notAfter = nowPosix() - 86400,
    )
    revoked = newParty("3a2b1c0d-9e8f-4a7b-8c6d-5e4f3a2b1c05")
    stranger = newParty("4b3c2d1e-0f9a-4b8c-9d7e-6f5a4b3c2d06") # enrolled nowhere
    failSnapshot = snapshotMessage(
      snapshotOf(
        [a, c, expired],
        [
          activeRecord(a),
          activeRecord(c),
          activeRecord(expired),
          TrustRecord(runtime: revoked.id, revision: 2, status: rsRevoked),
        ],
      )
    ).encode.get

  func failure(cause: FailureCause, step = -1): HandshakeFailure =
    HandshakeFailure(
      cause: cause, step: (if step < 0: Opt.none(int) else: Opt.some(step))
    )

  proc failureLines(f: Fx): seq[string] =
    ## [G571] The first listener's failed-handshake lines.
    let head = "remote listener 127.0.0.1:" & $f.port & ": "
    for line in f.e.diagnostics():
      let i = line.find(head)
      if i >= 0:
        result.add(line[i .. ^1])

  proc linesOf(f: Fx, cause: FailureCause, step = -1): seq[uint64] =
    ## [G571] The counts of the lines for the fold key (cause, step), in order.
    let name = "127.0.0.1:" & $f.port
    let head = "remote listener " & name & ": "
    for line in f.failureLines():
      var n = 0'u64
      var j = head.len
      while j < line.len and line[j] in {'0' .. '9'}:
        n = n * 10 + uint64(ord(line[j]) - ord('0'))
        inc j
      if n > 0 and line == failedText(name, failure(cause, step), n):
        result.add(n)

  proc failedCount(f: Fx, cause: FailureCause, step = -1): uint64 =
    for n in f.linesOf(cause, step):
      result += n

  proc reaches(f: Fx, cause: FailureCause, step: int, n: uint64): bool =
    waitUntil(
      proc(): bool =
        f.failedCount(cause, step) >= n
    )

  proc refusedDial(f: Fx, ctx: TlsContext, signer: Signer): string {.discardable.} =
    ## A handshake the listener refuses, and what the peer is told. A TLS 1.3 client may
    ## finish its side first and learn of the refusal from the alert, so a stream is closed.
    let r = waitFor connect(
      TlsTcpAddress(host: "127.0.0.1", port: f.port),
      ctx,
      pinnedCheck([srv]),
      signer,
      tls_fixtures.fastConfig(),
    )
    if r.isErr:
      return r.error
    let f = r.get.readFrame()
    if waitFor f.withTimeout(milliseconds(EndMs)):
      if f.read().isErr:
        result = f.read().error
    waitFor r.get.close()

  proc tcpTo(f: Fx): StreamTransport =
    ## A plain TCP connection to the first listener.
    waitFor connect(initTAddress("127.0.0.1", Port(f.port)))

  proc readOne(t: StreamTransport): int =
    ## The bytes of one read; 0 once the listener closed the connection.
    var buf: array[64, byte]
    try:
      waitFor t.readOnce(addr buf[0], buf.len)
    except CatchableError:
      0

  proc endedWithin(t: StreamTransport, ms: int): bool =
    ## True once the listener closed the connection, within `ms`; false when the
    ## connection is still open then (or sent bytes, which a pending handshake's
    ## listener never does).
    var buf: array[64, byte]
    let f = t.readOnce(addr buf[0], buf.len)
    try:
      if not waitFor f.withTimeout(milliseconds(ms)):
        f.cancelSoon()
        return false
      f.read() == 0
    except CatchableError:
      true

  suite "run.remote-routes: failed handshakes at the listener (RUNTIME l.3144; TRANSPORT l.1237-1238) [IMPL-DECISION G571]":
    teardown:
      leftover()

    test "[RUN-0587] [DECISIONS G571] each failed handshake is recorded by its cause and the verifier's step, with no peer's identity, key, certificate or address, and the listener serves on":
      let f = newFx(exports = @[], snap = failSnapshot)
      # enrollment, step 3: a key no Runtime holds, and a revoked Runtime's
      f.refusedDial(clientContext(stranger), keySigner(stranger.key, tlsClient))
      check f.reaches(fcEnrollment, EnrollmentStep, 1)
      f.refusedDial(clientContext(revoked), keySigner(revoked.key, tlsClient))
      # authentication, step 6: an enrolled certificate past its notAfter. The peer's own
      # clock stands before that date, so it is the listener that ends the handshake. The
      # peer that sees the date itself has the next test.
      setTlsWallOffsetMsForTests(-2 * 86_400_000'i64 + 3_600_000)
      f.refusedDial(clientContext(expired), keySigner(expired.key, tlsClient))
      setTlsWallOffsetMsForTests(0)
      check f.reaches(fcAuthentication, 6, 1)
      # authentication, step 5: an enrolled key under a certificate that is not
      # the enrollment's anchor
      let notAnchor = newTlsContext(tlsClient, withCriticalExtension(a)).get
      f.refusedDial(notAnchor, keySigner(a.key, tlsClient))
      notAnchor.free()
      check f.reaches(fcAuthentication, 5, 1)
      # authentication, step 10: an enrolled certificate, the CertificateVerify
      # signed with another key
      f.refusedDial(clientContext(a), keySigner(c.key, tlsClient))
      check f.reaches(fcAuthentication, AfterCheckStep, 1)
      # authentication, step 0: no client certificate
      let bare = newTlsContextForTests(tlsClient, @[], withCertificate = false).get
      f.refusedDial(bare, keySigner(a.key, tlsClient))
      bare.free()
      check f.reaches(fcAuthentication, NoCertificateStep, 1)
      # tls: no TLS at all, as a scanner or a health check
      let t = f.tcpTo()
      let scanner = t.localAddress().port
      discard waitFor t.write("GET / HTTP/1.0\r\n\r\n")
      while t.readOne() > 0:
        discard
      waitFor t.closeWait()
      check f.reaches(fcTls, -1, 1)
      # The two refusals of one key reach the record, at once or at their
      # window's end.
      check f.reaches(fcEnrollment, EnrollmentStep, 2)
      # Nothing of a peer: no handshake that fails authenticates one, and an
      # address is no identity (TRANSPORT l.1254).
      let lines = f.failureLines()
      check lines.len >= 7
      for line in lines:
        check line.count("127.0.0.1") == 1
        check ":" & $scanner notin line
        for p in [a, c, expired, revoked, stranger]:
          check p.id notin line
          check toHex(p.spki) notin line.toLowerAscii
          check toHex(p.cert) notin line.toLowerAscii
        check "authenticated" notin line
      # No other effect: an enrolled peer still opens Runtime Control.
      var rc = f.rcOpen()
      rc.close()
      f.finish()

    test "[DECISIONS G571] a peer that closes right after it sent its certificate is counted once: by what is wrong with the certificate, or as tls if the listener learned of the close first":
      let f = newFx(exports = @[], snap = failSnapshot)
      const Peers = 5
      for _ in 1 .. Peers:
        # It sees itself that its certificate has expired, and closes.
        let told =
          f.refusedDial(clientContext(expired), keySigner(expired.key, tlsClient))
        check "certificate expired" in told
      proc counted(): uint64 =
        f.failedCount(fcAuthentication, 6) + f.failedCount(fcTls)

      check waitUntil(
        proc(): bool =
          counted() >= Peers,
        AnswerMs,
      )
      check counted() == Peers
      echo "    of ",
        Peers,
        " peers that closed at once, by the certificate: ",
        f.failedCount(fcAuthentication, 6),
        ", as tls: ",
        f.failedCount(fcTls)
      f.finish()

    test "[DECISIONS G571] a connection over the handshake bound is closed unread and recorded as over_bound; a burst of one key's failures is folded into at most two lines that count them all":
      let f = newFx(exports = @[])
      let bound = defaultTlsConfig().maxHandshakes
      var open: seq[StreamTransport]
      for i in 0 ..< bound:
        open.add(f.tcpTo()) # each a handshake in progress, accepted in order
      let over = f.tcpTo()
      check over.readOne() == 0 # closed, unread
      waitFor over.closeWait()
      check f.reaches(fcOverBound, -1, 1)
      check f.linesOf(fcOverBound) == @[1'u64]
      check f.linesOf(fcTls).len == 0
      # Every held handshake ends at once: one key's burst.
      for t in open:
        waitFor t.closeWait()
      check f.reaches(fcTls, -1, uint64(bound))
      let tls = f.linesOf(fcTls)
      check tls.len in 1 .. 2
      check tls[0] == 1
      check f.failedCount(fcTls) == uint64(bound)
      f.finish()

    test "[RUN-0587] [IMPL-DECISION G1433] what a stopping listener sent right before it ended is recorded, although the supervision thread looks for its end before it reads again":
      let f = newFx(exports = @[], snap = failSnapshot)
      defer:
        setReapPauseForTests(0)
      # The second is held for the end of its window, a second at least.
      f.refusedDial(clientContext(stranger), keySigner(stranger.key, tlsClient))
      f.refusedDial(clientContext(stranger), keySigner(stranger.key, tlsClient))
      setReapPauseForTests(200)
      var rc = f.rcOpen()
      discard rc.setListener(f.port, false)
      rc.close()
      check f.reaches(fcEnrollment, EnrollmentStep, 2)
      check f.failedCount(fcEnrollment, EnrollmentStep) == 2
      f.finish()

    test "[RUN-0587] [IMPL-DECISION G1433] a stopping listener's failures are recorded although a peer that reads nothing keeps it from ending in time; it is killed then, and that is said":
      # The default lets the closing last as long as the grace: chance decides then.
      var tls = defaultTlsConfig()
      tls.closeWaitMs = 20_000
      let f = newFx(exports = @[], snap = failSnapshot, other = true, tls = tls)
      var idle = f.rcOpen("m2")
      # The peer reads one answer and no more. It is sent more than the systems hold for
      # a connection, all of it before the stop: what it asks last needs a decision.
      proc ask(name: string) =
        let (_, bytes) = idle.c.request(name, cborMap()).tryGet
        check (waitFor idle.s.writeFrame(bytes)).isOk

      const UnderWay = 12 * 1024 * 1024
      ask("schema")
      let one = idle.s.readWithin(AnswerMs).tryGet.get.len
      for _ in 0 ..< UnderWay div one:
        ask("schema")
      let decided = f.e.answers().len
      ask("list_remote_listeners")
      check waitedFor(
        "the decision behind 12 MiB of answers",
        proc(): bool =
          f.e.answers().len > decided,
      )
      f.refusedDial(clientContext(stranger), keySigner(stranger.key, tlsClient))
      f.refusedDial(clientContext(stranger), keySigner(stranger.key, tlsClient))
      f.sup.stopListener(addressKey(tlsAt(f.port)))
      check f.reaches(fcEnrollment, EnrollmentStep, 2)
      check f.failedCount(fcEnrollment, EnrollmentStep) == 2
      check f.logged(overdueText("remote listener 127.0.0.1:" & $f.port))
      idle.close()
      f.finish()

    test "[IMPL-DECISION G1433] a listener's process that does not take its stop is killed after the grace, and the record says that failures may be missing from it":
      putEnv("LCN_REMOTE_TEST_WEDGE_MS", "60000")
      let f = newFx(exports = @[])
      delEnv("LCN_REMOTE_TEST_WEDGE_MS")
      sleep(500) # it stands still from 200 ms after it listened
      let text = overdueText("remote listener 127.0.0.1:" & $f.port)
      let t0 = getMonoTime()
      f.sup.stopListener(addressKey(tlsAt(f.port)))
      check f.logged(text)
      check (getMonoTime() - t0).inMilliseconds >= 2_000
      # It is gone: the next one serves, and nothing is said twice.
      check waitUntil(
        proc(): bool =
          f.sup.startListener(addressKey(tlsAt(f.port)), "127.0.0.1", f.port).isOk
      )
      check f.e.diagnostics().countIt(text in it) == 1
      f.finish()

    test "[IMPL-DECISION G1469] the time in which the supervision thread stood still does not count towards the 2 s that a stopped process has":
      # It stands still itself from 200 ms after it listened, and takes its stop after that.
      putEnv("LCN_REMOTE_TEST_WEDGE_MS", "3300")
      let f = newFx(exports = @[])
      delEnv("LCN_REMOTE_TEST_WEDGE_MS")
      defer:
        holdSupervisionForTests(false)
      sleep(500)
      f.sup.stopListener(addressKey(tlsAt(f.port)))
      sleep(200) # the stop is ordered
      holdSupervisionForTests(true)
      sleep(2_400)
      holdSupervisionForTests(false)
      check waitUntil(
        proc(): bool =
          f.sup.startListener(addressKey(tlsAt(f.port)), "127.0.0.1", f.port).isOk
      )
      check not f.seen(overdueText("remote listener 127.0.0.1:" & $f.port))
      f.finish()

    test "[IMPL-DECISION G1433] the last read of an ended listener's channel waits for nobody: not for another process that holds the channel, silent or writing; and a message cut off there is dropped, which is said":
      for left in ["half", "held", "written"]:
        when not defined(posix):
          if left != "half":
            continue
        checkpoint(left)
        putEnv("LCN_REMOTE_TEST_LEAVE", left)
        let f = newFx(exports = @[], snap = failSnapshot)
        delEnv("LCN_REMOTE_TEST_LEAVE")
        f.refusedDial(clientContext(stranger), keySigner(stranger.key, tlsClient))
        f.refusedDial(clientContext(stranger), keySigner(stranger.key, tlsClient))
        let t0 = getMonoTime()
        f.sup.stopListener(addressKey(tlsAt(f.port)))
        check f.reaches(fcEnrollment, EnrollmentStep, 2)
        check f.failedCount(fcEnrollment, EnrollmentStep) == 2
        # The process that was left there would stay for a minute.
        check waitUntil(
          proc(): bool =
            f.sup.startListener(addressKey(tlsAt(f.port)), "127.0.0.1", f.port).isOk
        )
        check (getMonoTime() - t0).inSeconds < 30
        let name = "remote listener 127.0.0.1:" & $f.port
        check f.seen(droppedText(name)) == (left != "held")
        check not f.seen(overdueText(name))
        f.finish()

    test "[RUN-0587] [IMPL-DECISION G1433] whoever was refused before the stop is in the record, also when the listener's process is held up right after it told the peer":
      putEnv("LCN_REMOTE_TEST_REFUSED_MS", "300")
      let f = newFx(exports = @[], snap = failSnapshot)
      delEnv("LCN_REMOTE_TEST_REFUSED_MS")
      f.refusedDial(clientContext(stranger), keySigner(stranger.key, tlsClient))
      f.refusedDial(clientContext(stranger), keySigner(stranger.key, tlsClient))
      f.sup.stopListener(addressKey(tlsAt(f.port)))
      check f.reaches(fcEnrollment, EnrollmentStep, 2)
      check f.failedCount(fcEnrollment, EnrollmentStep) == 2
      f.finish()

    test "[RUN-0587] [IMPL-DECISION G1433] a peer is refused at once and is sent the same while nobody reads the listener's full channel; the failures are recorded once somebody does":
      const Large = 1024 * 1024
      let f = newFx(exports = @[])
      proc sent(): seq[byte] =
        ## All that a peer with a broken ClientHello is sent until its connection ends. Such
        ## a refusal needs no signature, which the Runtime would give over that channel.
        let t = f.tcpTo()
        discard waitFor t.write("\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00")
        var buf: array[64, byte]
        while true:
          let r = t.readOnce(addr buf[0], buf.len)
          if not waitFor r.withTimeout(milliseconds(EndMs)):
            result.add(0xFF) # no end
            break
          let n =
            try:
              r.read()
            except CatchableError:
              0
          if n == 0:
            break
          result.add(buf.toOpenArray(0, n - 1))
        waitFor t.closeWait()

      let usual = sent()
      check usual.len > 0 and usual[0] == 21 # an alert record
      check f.reaches(fcTls, -1, 1)
      var rc = f.rcOpen()
      holdSupervisionForTests(true)
      defer:
        holdSupervisionForTests(false)
      # Its longest wait is 50 ms; and the first failure's window of a second ends, so that
      # the next one is told at once and not held.
      sleep(1_500)
      # Each frame goes on to the channel. When the last is written, the process has taken
      # all but what the systems keep for a connection, far more than they keep for a channel.
      for _ in 1 .. 24:
        check (waitFor rc.s.writeFrame(newSeq[byte](Large))).isOk
      for _ in 1 .. 2:
        check sent() == usual
      check f.failedCount(fcTls) == 1
      holdSupervisionForTests(false)
      check waitedFor(
        "the failures behind 24 MiB of frames",
        proc(): bool =
          f.failedCount(fcTls) >= 3,
      )
      check f.failedCount(fcTls) == 3
      rc.close()
      f.finish()

    test "[RUN-0587] [DECISIONS G571] a stopping listener sends the failures it held; a handshake its stop ended is not recorded":
      let f = newFx(exports = @[], snap = failSnapshot)
      f.refusedDial(clientContext(stranger), keySigner(stranger.key, tlsClient))
      f.refusedDial(clientContext(stranger), keySigner(stranger.key, tlsClient))
      var rc = f.rcOpen()
      # A handshake in progress at the stop: opened last, since it has its own
      # deadline, which the session above can outlast in a sanitized build.
      let t0 = getMonoTime()
      let pending = f.tcpTo()
      discard rc.setListener(f.port, false) # its own connection ends with it
      rc.close()
      let stopMs = (getMonoTime().ticks - t0.ticks) div 1_000_000
      # The stop ends the pending handshake's connection; the checks below that
      # no line came are made after it, not before a line its end could write.
      let ended = pending.endedWithin(10_000 * Slow)
      let endMs = (getMonoTime().ticks - t0.ticks) div 1_000_000
      require ended
      # [IMPL; G797] The premise: the stop ended the pending handshake,
      # not the handshake's own deadline. Ended at or over that deadline, the
      # test would race the timeout line and prove nothing. The case prints
      # why; a sanitized build, which a loaded host can make that slow, skips
      # it, and any other build fails it.
      let deadlineMs = defaultTlsConfig().handshakeTimeoutMs
      if endMs >= deadlineMs:
        echo "  premise failed: the pending handshake's connection ended ",
          endMs, " ms after it opened, at or over its own ", deadlineMs,
          " ms deadline; set_remote_listener was answered at ", stopMs, " ms"
        when Slow > 1:
          skip()
        else:
          fail()
      else:
        check f.reaches(fcEnrollment, EnrollmentStep, 2)
        check f.failedCount(fcEnrollment, EnrollmentStep) == 2
        check f.linesOf(fcTls).len == 0
        if f.linesOf(fcTimeout).len != 0:
          # [IMPL; G797] Two times from the pending handshake's open: until
          # `set_remote_listener` was answered and the session closed (the engine
          # answers at once; the listener stops later, on the supervision thread),
          # and until the timeout line was seen. Both at or over the handshake's
          # deadline: the call was slow. The first under it and the second over it:
          # the stop took effect late, after the engine. Both under it: the line is
          # not the pending handshake's.
          let seenMs = (getMonoTime().ticks - t0.ticks) div 1_000_000
          echo "  set_remote_listener answered and the session closed ",
            stopMs,
            " ms after the pending handshake opened; the timeout line seen at ",
            seenMs,
            " ms: ",
            f.failureLines()
        check f.linesOf(fcTimeout).len == 0
      waitFor pending.closeWait()
      f.finish()

  suite "run.remote-routes: what waits for a process's channel [IMPL-DECISION G1530]":
    const Piece = 8 * 1024 # what macOS takes at a time

    proc pattern(at, n: int): seq[byte] =
      ## `n` bytes of one long sequence, from its byte `at` on.
      result = newSeq[byte](n)
      for i in 0 ..< n:
        result[i] = byte((at + i) mod 251)

    proc take(q: var OutQueue, n, at: int, moved: var int): bool =
      ## The channel takes `n` bytes, and they are those of the sequence from `at` on. What
      ## is left was moved when it does not begin where the taken bytes end.
      let first = q.front
      let expected = pattern(at, n)
      result = equalMem(first, unsafeAddr expected[0], n)
      q.wrote(n)
      if q.len > 0 and cast[uint](q.front) != cast[uint](first) + uint(n):
        moved += q.len

    test "[IMPL-DECISION G1530] a long queue that leaves in small pieces copies no more bytes than it has":
      const Total = 12 * 1024 * 1024
      var q: OutQueue
      q.add(pattern(0, Total))
      var at, moved = 0
      var right = true
      while q.len > 0:
        let n = min(Piece, q.len)
        right = q.take(n, at, moved) and right
        at += n
      check right
      check at == Total
      check moved <= Total

    test "[IMPL-DECISION G1530] a queue that is never empty copies no more bytes than it gives, and keeps their order":
      const
        Backlog = 1024 * 1024
        Rounds = 2_000
      var q: OutQueue
      q.add(pattern(0, Backlog))
      var put = Backlog
      var at, moved = 0
      var right = true
      for i in 1 .. Rounds:
        # As much comes as goes, in frames of other lengths than the pieces.
        let frame =
          if i mod 2 == 0:
            Piece - 100
          else:
            Piece + 100
        q.add(pattern(put, frame))
        put += frame
        right = q.take(Piece, at, moved) and right
        at += Piece
        right = right and q.len == put - at
      check right
      check moved <= at
      # A process that starts again begins with an empty queue.
      q.clear()
      check q.len == 0
      q.add(pattern(7, 3))
      check q.take(3, 7, moved)
      check q.len == 0

  suite "run.remote-routes: the supervisor's end [IMPL-DECISION G799]":
    test "[IMPL-DECISION G799] whoever asks the supervisor while it stops, or after, is answered: nobody waits for ever":
      createDir(work / "g799")
      let sup = newRemoteSupervisor(
        rExe, work / "g799", snapshot, hooks, endpointDir = shortBase / "g799"
      )
      doAssert sup != nil
      type Asker = object
        sup: RemoteSupervisor
        key: byte
        asked, done: Atomic[bool]

      proc askMain(a: ptr Asker) {.thread.} =
        ## Asks for a listener at an address that is not this machine's, over and
        ## over, until the supervisor closes.
        while true:
          let r = a.sup.startListener(@[a.key], "192.0.2.1", 1)
          a.asked.store(true)
          if r.isErr and r.error.code == ecNotReady:
            break
        a.done.store(true)

      var
        askers: array[4, Asker]
        threads: array[4, Thread[ptr Asker]]
      for i in 0 ..< askers.len:
        askers[i].sup = sup
        askers[i].key = byte(i)
        createThread(threads[i], askMain, addr askers[i])
      let all = addr askers # a closure cannot capture the array itself

      proc each(done: bool): bool =
        for i in 0 ..< all[].len:
          let seen =
            if done:
              addr all[i].done
            else:
              addr all[i].asked
          if not seen[].load:
            return false
        true

      check waitUntil(
        proc(): bool =
          each(done = false)
      )
      stopRemoteSupervisor(sup)
      let answered = waitUntil(
        proc(): bool =
          each(done = true)
      )
      check answered
      if answered: # else they still use it
        joinThreads(threads)
        check sup.startListener(@[9'u8], "192.0.2.1", 1).error.code == ecNotReady
        check sup.acquireTarget(a.id).error.code == ecNotReady
        check sup.startFacadeProc("p", a.id).error.code == ecNotReady
        sup.post(1, [toMessage(LcnRchCloseConn(id: 1))])
        freeRemoteSupervisor(sup)

  suite "run.remote-routes: the supervisor's limits [IMPL-DECISION G1469]":
    proc goOnMain(ms: int) {.thread.} =
      sleep(ms)
      holdStartsForTests(false)

    test "[IMPL-DECISION G1469] a listener and a target that got ready while the supervision thread stood still, for longer than a start may take, are started":
      const LimitMs = 2_000 * Slow
      createDir(work / "g1469")
      let sup = newRemoteSupervisor(
        rExe,
        work / "g1469",
        snapshot,
        hooks,
        endpointDir = shortBase / "g1469",
        startTimeoutMs = LimitMs,
      )
      doAssert sup != nil
      let port = freePort()
      for what in ["listener", "target"]:
        checkpoint what
        var goOn: Thread[int]
        holdStartsForTests(true)
        createThread(goOn, goOnMain, LimitMs + 1_000)
        let t0 = getMonoTime()
        if what == "listener":
          check sup.startListener(addressKey(tlsAt(port)), "127.0.0.1", port).isOk
        else:
          check sup.acquireTarget(a.id).isOk
        check (getMonoTime() - t0).inMilliseconds > LimitMs # the premise
        joinThread(goOn)
      closeRemoteSupervisor(sup)

  when defined(linux):
    suite "run.remote-routes: the core dump switch (G795)":
      test "[IMPL] [IMPL-DECISION G795] the switch is passed to a listener's and a target's process: their command lines and limits with it off and on":
        let inherited = inheritedSettings()
        for allowed in [false, true]:
          let name = "g795-" & $allowed
          createDir(work / name)
          let sup = newRemoteSupervisor(
            rExe,
            work / name,
            snapshot,
            hooks,
            endpointDir = shortBase / "g795",
            allowCoreDumps = allowed,
          )
          doAssert sup != nil
          let port = freePort()
          sup.startListener(addressKey(tlsAt(port)), "127.0.0.1", port).tryGet
          discard sup.acquireTarget(a.id).tryGet
          var roles: seq[string]
          for pid in hostPids(rExe):
            let line = commandLine(pid)
            check line.len >= 2
            roles.add(line[1])
            var want = @["logos_remote", line[1], "--parent=" & $getCurrentProcessId()]
            if allowed:
              want.add("--allow-core-dumps")
              check coreSettings(pid).restored(inherited)
            else:
              check coreSettings(pid) == inherited.offUnder
            check line == want
          check sorted(roles) == @["listener", "target"]
          closeRemoteSupervisor(sup)

  suite "run.remote-routes: the failed-handshake fold and report (G571) [IMPL-DECISION G571]":
    test "[DECISIONS G571] a key's first failure is reported at once and the rest of its window at the window's end; the window doubles to 60 s while the key keeps failing, and is 1 s again after a quiet one":
      var fold: FailFold
      let k = failure(fcEnrollment, EnrollmentStep)
      # 50 failures in under a second: two reports, counting all 50.
      check fold.add(k, 0) == Opt.some(FoldReport(failure: k, count: 1))
      for i in 1 .. 49:
        check fold.add(k, int64(i) * 10).isNone
      check fold.due() == Opt.some(FoldWindowMs)
      check fold.tick(FoldWindowMs - 1).len == 0
      check fold.tick(FoldWindowMs) == @[FoldReport(failure: k, count: 49)]
      # While it keeps failing, each window twice the last, to 60 s.
      var now = FoldWindowMs
      var width = 2 * FoldWindowMs
      var widths: seq[int64]
      for round in 0 ..< 8:
        check fold.windowOf(k) == Opt.some(width)
        widths.add(width)
        check fold.add(k, now + 1).isNone
        now += width
        check fold.tick(now) == @[FoldReport(failure: k, count: 1)]
        width = min(width * 2, FoldWindowMaxMs)
      check widths == @[2_000'i64, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000]
      # A quiet window closes the key: its next failure is at once, in 1 s.
      now += fold.windowOf(k).get
      check fold.tick(now).len == 0
      check fold.windowOf(k).isNone
      check fold.due().isNone
      check fold.add(k, now + 5) == Opt.some(FoldReport(failure: k, count: 1))
      check fold.windowOf(k) == Opt.some(FoldWindowMs)

    test "[DECISIONS G571] keys are folded apart; a stop flushes what is held, in key order":
      var fold: FailFold
      let keys = [
        failure(fcAuthentication, 6),
        failure(fcAuthentication, NoCertificateStep),
        failure(fcEnrollment, EnrollmentStep),
        failure(fcTimeout),
        failure(fcTls),
        failure(fcLocal),
        failure(fcOverBound),
      ]
      for k in keys:
        check fold.add(k, 0).isSome # each its own key: each at once
      for i, k in keys:
        for n in 0 .. i:
          check fold.add(k, 10).isNone
      check fold.due() == Opt.some(FoldWindowMs)
      let flushed = fold.flush()
      check flushed.mapIt(it.failure) ==
        @[
          failure(fcAuthentication, NoCertificateStep),
          failure(fcAuthentication, 6),
          failure(fcEnrollment, EnrollmentStep),
          failure(fcTimeout),
          failure(fcTls),
          failure(fcLocal),
          failure(fcOverBound),
        ]
      check flushed.mapIt(it.count) == @[2'u64, 1, 3, 4, 5, 6, 7]
      check fold.due().isNone
      check fold.flush().len == 0

    test "[DECISIONS G571] a handshake_failed report carries its key and count; a count of 0, or a step its cause does not take, lacks or allows, is malformed, which ends the process":
      # The 16 keys of the bound: authentication with steps 0, 1, 2 and 4 to 10,
      # enrollment with 3, and the five causes without a step (including version_mismatch).
      var keys: seq[HandshakeFailure]
      for cause in FailureCause:
        for step in -1 .. 255:
          let k = failure(cause, step)
          if k.stepOk:
            keys.add(k)
      check keys.len == 16
      for k in keys:
        let back = carrier.decodeMessage(handshakeFailed(k, 7).encode.get).get
        check back.kind == LcnRchMessageKind.lcn_Rch_handshake_failed
        let r = failureOf(back.arm_lcn_Rch_handshake_failed)
        check r.isOk
        check r.get.failure == k
        check r.get.count == 7
      let saturated = carrier.decodeMessage(
        handshakeFailed(failure(fcTls), high(uint64)).encode.get
      ).get
      check failureOf(saturated.arm_lcn_Rch_handshake_failed).get.count == high(uint64)
      for (k, count) in [
        (failure(fcTls), 0'u64),
        (failure(fcTimeout, 1), 1'u64),
        (failure(fcOverBound, 0), 1'u64),
        (failure(fcAuthentication), 1'u64),
        (failure(fcAuthentication, EnrollmentStep), 1'u64),
        (failure(fcAuthentication, 11), 1'u64),
        (failure(fcAuthentication, 255), 1'u64),
        (failure(fcEnrollment), 1'u64),
        (failure(fcEnrollment, 4), 1'u64),
      ]:
        let m = carrier.decodeMessage(handshakeFailed(k, count).encode.get).get
        check failureOf(m.arm_lcn_Rch_handshake_failed).isErr
      check failedText("h:1", failure(fcEnrollment, 3), 1) ==
        "remote listener h:1: 1 TLS handshake failed (enrollment, step 3)"
      check failedText("h:1", failure(fcTimeout), 2) ==
        "remote listener h:1: 2 TLS handshakes failed (timeout)"
      check failedText("h:1", failure(fcOverBound), 1) ==
        "remote listener h:1: 1 connection closed unread over the handshake or connection bound"

  # Inbound Runtime Control and the records (RUNTIME l.1685-1705, l.2696-2767,
  # l.3156-3166, l.3289-3322; G412, G413, G415) --------------------------------------------
  # The units of core's remote layer whose evidence was the daemon's
  # test_remote_rc until this step (the owners' pending list), shown on this
  # Runtime in process: the inbound Hello and its token, the authorization
  # order, forwarded discovery and exports, and the listener and export
  # records with their errors.

  func rcAddress(
      port: uint16, profile = RemoteTlsTcp, serverName = ""
  ): LogosNSRuntimeRemoteListenerAddress =
    var t = LogosNSRuntimeTlsTcpRuntimeAddress(
      host: "127.0.0.1", port: port, profile: profile
    )
    if serverName.len > 0:
      t.server_name = Opt.some(serverName)
    LogosNSRuntimeRemoteListenerAddress(
      kind:
        LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
      arm_logos_NS_runtime_Tls_tcp_runtime_address: t,
    )

  func quicAddress(
      port: uint16, profile = RemoteQuic, serverName = ""
  ): LogosNSRuntimeRemoteListenerAddress =
    var q =
      LogosNSRuntimeQuicRuntimeAddress(host: "127.0.0.1", port: port, profile: profile)
    if serverName.len > 0:
      q.server_name = Opt.some(serverName)
    LogosNSRuntimeRemoteListenerAddress(
      kind:
        LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Quic_runtime_address,
      arm_logos_NS_runtime_Quic_runtime_address: q,
    )

  func tlsOf(
      a: LogosNSRuntimeRemoteListenerAddress
  ): LogosNSRuntimeTlsTcpRuntimeAddress =
    a.arm_logos_NS_runtime_Tls_tcp_runtime_address

  func quicOf(
      a: LogosNSRuntimeRemoteListenerAddress
  ): LogosNSRuntimeQuicRuntimeAddress =
    a.arm_logos_NS_runtime_Quic_runtime_address

  proc boundListener(): (cint, uint16) =
    ## A listening loopback socket and its port: what a bind at it then meets.
    when defined(posix):
      let fd = socket(posix.AF_INET, posix.SOCK_STREAM, 0)
      doAssert fd.cint >= 0
      var sa: Sockaddr_in
      sa.sin_family = TSa_Family(posix.AF_INET)
      sa.sin_addr.s_addr = htonl(0x7f000001'u32)
      doAssert bindSocket(fd, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa))) == 0
      doAssert listen(fd, 16) == 0
      var len = SockLen(sizeof(sa))
      doAssert getsockname(fd, cast[ptr SockAddr](addr sa), addr len) == 0
      (fd.cint, ntohs(sa.sin_port))
    elif defined(windows):
      var fd: cint = -1
      var port: uint16 = 0
      doAssert winTcpBindListen("127.0.0.1", 0, 16, addr fd, addr port) == 0
      (fd, port)

  proc closedWithin(s: TlsStream, ms = EndMs): bool =
    ## The connection ended within `ms`, with nothing more on it.
    defer:
      waitFor s.close()
    let f = s.readWithin(ms)
    f.isOk and f.get.isNone

  proc serves(f: Fx, port: uint16): bool =
    ## A TLS connection from `a` to `port` is accepted and stays up: a
    ## listener process serves the address.
    let r = waitFor connect(
      TlsTcpAddress(host: "127.0.0.1", port: port),
      clientContext(a),
      pinnedCheck([srv]),
      keySigner(a.key, tlsClient),
      tls_fixtures.fastConfig(),
    )
    if r.isErr:
      return false
    result = r.get.readWithin(300).isErr # nothing came, and it did not end
    waitFor r.get.close()

  proc tokenOf(runtime: string, instance = Consumer): seq[byte] =
    LogosNSRuntimeModuleInstanceAddress(
      runtime_instance_id: runtime, module_instance_id: instance
    ).encode.get(@[])

  proc helloOf(token: seq[byte], module = RcModule, schema = rcRoot): seq[byte] =
    helloRequest(module, token, schema).tryGet

  proc cborText(s: string): seq[byte] =
    ## A text string's deterministic encoding (under 256 bytes).
    if s.len < 24:
      result = @[byte(0x60 + s.len)]
    else:
      result = @[0x78'u8, byte(s.len)]
    for ch in s:
      result.add(byte(ch))

  proc swappedToken(runtime: string): seq[byte] =
    ## The address with its keys in the wrong order: well-formed CBOR, not
    ## deterministic.
    result = @[0xA2'u8]
    result.add(cborText("runtime_instance_id") & cborText(runtime))
    result.add(cborText("module_instance_id") & cborText(Consumer))

  proc longHeadToken(runtime: string): seq[byte] =
    ## The address with a text length in a longer head than it needs.
    result = @[0xA2'u8, 0x78, 18]
    for ch in "module_instance_id":
      result.add(byte(ch))
    result.add(cborText(Consumer))
    result.add(cborText("runtime_instance_id") & cborText(runtime))

  proc instanceToken(runtime, instance: string): seq[byte] =
    ## A deterministic address built here, past the encoder's own checks.
    result = @[0xA2'u8]
    result.add(cborText("module_instance_id") & cborText(instance))
    result.add(cborText("runtime_instance_id") & cborText(runtime))

  proc noTokenHello(): seq[byte] =
    ## A Hello without its `token` field.
    let v = toCbor(
      envelope.Message(
        kind: mkHello,
        hello: Hello(module: RcModule, token: tokenOf(a.id), schema: rcRoot),
      )
    )
    var entries: seq[CborEntry]
    for (k, x) in v.entries:
      if not (k.kind == ckText and k.text == "token"):
        entries.add((k, x))
    encodeCbor(cborMap(entries))

  proc empty(): CborValue =
    cborMap()

  proc recordRequest(
      address: LogosNSRuntimeRemoteListenerAddress, enabled = false, rcOn = false
  ): CborValue =
    toCbor(
      LogosNSRuntimeControlSetRemoteListenerRequest(
        listener: LogosNSRuntimeControlRemoteListenerRecord(
          address: address, enabled: enabled, runtime_control_enabled: rcOn
        )
      )
    )

  proc behindHello(port: uint16): seq[byte] =
    ## A Request for a listener record at `port`, sent right behind a Hello:
    ## it must never run when the Hello is refused.
    var conn = callerConn(rcB)
    conn.request("set_remote_listener", recordRequest(rcAddress(port))).tryGet[1]

  type Opened = object
    s: TlsStream
    code: ErrorCode ## ecOk: answered with a Hello
    answer: seq[byte] ## the answer's frame
    closed: bool ## after a refusal: the connection ended within `EndMs`

  proc openWith(
      f: Fx, body: seq[byte], after: openArray[seq[byte]] = [], port = 0'u16
  ): Opened =
    ## From `a`: sends the Hello `body` and `after` right behind it, then
    ## reads the answer, a Hello echoing the Runtime Control contract or a
    ## refusal.
    let s = f.dial(port = port)
    result.s = s
    if (waitFor s.writeFrame(body)).isErr:
      result.code = ecTransport
      waitFor s.close()
      return
    for x in after:
      discard waitFor s.writeFrame(x)
    let fr = s.readWithin(AnswerMs)
    if fr.isErr or fr.get.isNone:
      result.code = ecTransport
      result.closed = fr.isOk
      waitFor s.close()
      return
    result.answer = fr.get.get
    let r = acceptHelloResponse(Hello(module: RcModule, schema: rcRoot), result.answer)
    if r.isOk:
      result.code = ecOk
      return
    result.code = r.error.code
    result.closed = s.closedWithin()

  proc decoded[T](o: RcOutcome, _: typedesc[T]): T =
    check o.ok
    if o.ok:
      result = T.decode(encodeCbor(o.response)).tryGet

  func message(o: RcOutcome): string =
    if o.ok:
      ""
    else:
      o.failure.message.get("")

  type Raw = object
    code: ErrorCode ## the Response's, or the ProtocolError's
    protocol: bool ## a ProtocolError, after which the connection ends
    detail: bool ## the failed Response carries a detail

  proc rawCall(
      k: var Conn,
      id: uint64,
      methodName: string,
      params: CborValue,
      commitment: PayloadCommitment,
  ): Raw =
    ## A Request built here, past the caller's own checks: what a peer that
    ## does not check its params sends. Its ids are not the caller's, so it
    ## goes on a connection of its own (ids only increase, TRANSPORT §2.1).
    let bytes = envelope.encodeMessage(
      envelope.Message(
        kind: mkRequest,
        request: envelope.Request(
          id: id, methodName: methodName, params: params, commitment: commitment
        ),
      )
    ).tryGet
    if (waitFor k.s.writeFrame(bytes)).isErr:
      return Raw(code: ecTransport)
    let fr = k.s.readWithin(AnswerMs)
    if fr.isErr or fr.get.isNone:
      return Raw(code: ecTransport)
    let m = envelope.decodeMessage(fr.get.get).tryGet
    case m.kind
    of mkResponse:
      check m.response.id == id
      if m.response.ok:
        Raw(code: ecOk)
      else:
        Raw(code: m.response.failure.code, detail: m.response.failure.detail.isSome)
    of mkProtocolError:
      Raw(code: m.protocolError.code, protocol: true)
    else:
      Raw(code: ecModule)

  proc withAddressField(v: CborValue, key: string, x: CborValue): CborValue =
    ## A `set_remote_listener` request whose address gains the field `key`.
    result = v
    for (k, l) in v.entries:
      if k.text == "listener":
        for (k2, a) in l.entries:
          if k2.text == "address":
            a.entries.add((cbor(key), x))

  proc withoutAddressField(v: CborValue, key: string): CborValue =
    ## A `set_remote_listener` request whose address loses the field `key`.
    result = v
    for (k, l) in v.entries:
      if k.text == "listener":
        for (k2, a) in l.entries:
          if k2.text == "address":
            a.entries =
              a.entries.filterIt(not (it[0].kind == ckText and it[0].text == key))

  proc listeners(k: var Conn): seq[LogosNSRuntimeControlRemoteListenerRecord] =
    let o = k.call("list_remote_listeners", empty())
    check o.ok
    if o.ok:
      result = o.decoded(LogosNSRuntimeControlListRemoteListenersResponse).listeners

  proc cborEach[T](xs: seq[T]): seq[seq[byte]] =
    ## Each record's bytes, in the list's order.
    for x in xs:
      result.add(encodeCbor(toCbor(x)))

  proc listenerAt(
      k: var Conn, port: uint16
  ): Opt[LogosNSRuntimeControlRemoteListenerRecord] =
    for l in k.listeners:
      if not l.address.isQuic and l.address.tlsOf.port == port:
        return Opt.some(l)

  proc exportsOf(k: var Conn): seq[LogosNSRuntimeControlProviderExportRecord] =
    let o = k.call("list_provider_exports", empty())
    check o.ok
    if o.ok:
      result = o.decoded(LogosNSRuntimeControlListProviderExportsResponse).exports

  proc setRecord(
      k: var Conn,
      address: LogosNSRuntimeRemoteListenerAddress,
      enabled: bool,
      rcOn = false,
  ): RcOutcome =
    k.call("set_remote_listener", recordRequest(address, enabled, rcOn))

  proc exportTo(
      k: var Conn,
      address: LogosNSRuntimeRemoteListenerAddress,
      provider: string,
      enabled: bool,
      runtime = "",
  ): RcOutcome =
    ## `set_provider_export` for the provider id `provider`.
    var p = LogosNSRuntimeModuleProviderAddress(provider: provider)
    if runtime.len > 0:
      p.runtime_instance_id = Opt.some(runtime)
    k.call(
      "set_provider_export",
      toCbor(
        LogosNSRuntimeControlSetProviderExportRequest(
          `export`: LogosNSRuntimeControlProviderExportRecord(
            listener: address, provider: p, enabled: enabled
          )
        )
      ),
    )

  func forwardedBy(x: AuthzAnswer, runtime, instance: string): bool =
    ## The decision was asked for the forwarded consumer `instance` of
    ## `runtime`.
    x.request.consumer.isForwarded and
      x.request.consumer.forwardedParts.runtime == runtime and
      x.request.consumer.forwardedParts.instance == instance

  suite "run.remote-routes: inbound Runtime Control, the Hello (RUNTIME l.1685-1705, l.2741-2747) [IMPL-DECISION G413]":
    teardown:
      leftover()

    test "[RUN-0338] [RUN-0340] [RUN-0342] [RUN-0344] [CAP-0499] [IMPL-DECISION G413] the token is one deterministic consumer address of a module instance, owned by the authenticated Runtime: a missing, empty, malformed, non-deterministic or trailing-byte one, another Runtime's consumer, no module instance, or a route ticket is ProtocolError NOT_AUTHORISED with no session, and the Request behind it is never run":
      let f = newFx(exports = @[MeterId])
      var rc = f.rcOpen()
      let (made, routes) = rc.establish("k1")
      check made == ecOk and routes.len == 1
      let ticket = (if routes.len > 0: routes[0].ticketOf else: @[])
      let probe = freePort()
      let behind = behindHello(probe)
      var trailing = tokenOf(a.id)
      trailing.add(0x00'u8)
      let refused = [
        ("missing", noTokenHello()),
        ("empty", helloOf(@[])),
        ("not CBOR", helloOf(@[0xff'u8, 0x00])),
        ("a text, not an address", helloOf(cborText(Consumer))),
        (
          "an address missing its Runtime",
          helloOf(@[0xA1'u8] & cborText("module_instance_id") & cborText(Consumer)),
        ),
        ("keys out of order", helloOf(swappedToken(a.id))),
        ("a longer head", helloOf(longHeadToken(a.id))),
        ("trailing bytes", helloOf(trailing)),
        # [RUN-0338] The reference's Runtime must be the authenticated one.
        ("another enrolled Runtime's consumer", helloOf(tokenOf(c.id))),
        ("a consumer of this Runtime", helloOf(tokenOf(srv.id))),
        # [RUN-0344] No consumer reference without the module instance it
        # names: Runtime-to-Runtime coordination is not a consumer.
        ("no module instance", helloOf(instanceToken(a.id, ""))),
        (
          "an instance id over 128 bytes",
          helloOf(instanceToken(a.id, repeat('x', 129))),
        ),
        # A route ticket is no consumer reference.
        ("a route ticket", helloOf(ticket)),
      ]
      for (what, body) in refused:
        checkpoint(what)
        let o = f.openWith(body, after = [behind])
        check o.code == ecNotAuthorised
        # [RUN-0342] The answer is a ProtocolError, not a Hello with a token
        # (which the check of the answer also takes as NOT_AUTHORISED).
        let m = envelope.decodeMessage(o.answer)
        check m.isOk and m.get.kind == mkProtocolError and
          m.get.protocolError.code == ecNotAuthorised
        check o.closed
        waitFor o.s.close()
      # [RUN-0342] No refused Hello ran the Request sent behind it.
      check rc.listenerAt(probe).isNone
      # [RUN-0338] The token of `c`'s own consumer, from `c`: accepted.
      let s = f.dial(c)
      check opened(s, helloOf(tokenOf(c.id)), RcModule, rcRoot) == ecOk
      var mine = Conn(s: s, c: callerConn(rcB))
      let me =
        mine.call("get_self", empty()).decoded(LogosNSRuntimeControlGetSelfResponse)
      check me.consumer.runtime_instance_id == c.id
      mine.close()
      rc.close()
      f.finish()

    test "[RUN-0343] [RUN-0508] [RUN-0513] [TRN-0206] [IMPL-DECISION G413] the accepted Hello is answered with the Runtime Control endpoint and contract and an empty token, and grants nothing: each method is still authorized; another contract is VERSION_MISMATCH; the peer checks that answer and the endpoint's trust, the listener the peer's, and nothing is served without TLS":
      let f = newFx(exports = @[])
      # [RUN-0343, RUN-0513] The answer: the endpoint, the same contract, an
      # empty token.
      let o = f.openWith(helloOf(tokenOf(a.id)))
      check o.code == ecOk
      let m = envelope.decodeMessage(o.answer)
      check m.isOk and m.get.kind == mkHello
      if m.isOk and m.get.kind == mkHello:
        check m.get.hello.module == RcModule
        check m.get.hello.schema == rcRoot
        check m.get.hello.token.len == 0
      # [RUN-0508] The peer's own check of that answer: another endpoint or
      # contract than it asked for is not usable.
      var other = rcRoot
      other[0] = other[0] xor 1
      check acceptHelloResponse(Hello(module: RcModule, schema: other), o.answer).isErr
      check acceptHelloResponse(Hello(module: MeterModule, schema: rcRoot), o.answer).isErr
      # [RUN-0343, RUN-0508] The token is no grant: a method the authority
      # denies this consumer is NOT_AUTHORISED on the accepted session, which
      # serves on.
      setScript(rule(vDeny, "rc:list_remote_listeners"))
      var k = Conn(s: o.s, c: callerConn(rcB))
      check k.call("list_remote_listeners", empty()).code == ecNotAuthorised
      check k.call("list_provider_exports", empty()).code == ecOk
      k.close()
      check f.e.answers().anyIt(
        it.request.operation == "list_remote_listeners" and
          it.forwardedBy(a.id, Consumer) and it.outcome == AuthzOutcome.azDeny
      )
      # [RUN-0513] Another contract: VERSION_MISMATCH, and no session.
      let v = f.openWith(helloOf(tokenOf(a.id), schema = other))
      check v.code == ecVersionMismatch
      check v.closed
      waitFor v.s.close()
      # [RUN-0508] The peer's trust check of the endpoint: a Runtime it does
      # not expect there fails the handshake, before any Hello.
      let wrong = waitFor connect(
        TlsTcpAddress(host: "127.0.0.1", port: f.port),
        clientContext(a),
        pinnedCheck([c]),
        keySigner(a.key, tlsClient),
        tls_fixtures.fastConfig(),
      )
      check wrong.isErr
      if wrong.isOk:
        waitFor wrong.get.close()
      # The listener's trust check of the peer: an enrolled-nowhere Runtime's
      # handshake is refused.
      f.refusedDial(clientContext(stranger), keySigner(stranger.key, tlsClient))
      check f.reaches(fcEnrollment, EnrollmentStep, 1)
      # [TRN-0206] No unauthenticated carrier: a Hello sent without TLS is
      # never answered, and the connection is closed.
      let t = f.tcpTo()
      discard waitFor t.write(helloOf(tokenOf(a.id)))
      var got = 0
      while true:
        let n = t.readOne()
        if n <= 0:
          break
        got += n
      waitFor t.closeWait()
      check f.reaches(fcTls, -1, 1)
      # What came back, if anything, was the TLS alert of a refused handshake,
      # never a Hello.
      check got < 16
      f.finish()

    test "[RUN-0898] [RUN-0340] [IMPL-DECISION G413] get_self names the forwarded consumer with its own Runtime, not this one, and every decision on a connection is for that connection's consumer":
      let f = newFx(exports = @[])
      var r1 = f.rcOpen()
      var r2 = f.rcOpen("m2")
      let me =
        r1.call("get_self", empty()).decoded(LogosNSRuntimeControlGetSelfResponse)
      check me.consumer.runtime_instance_id == a.id
      check me.consumer.runtime_instance_id != srv.id
      check me.consumer.module_instance_id == Consumer
      let me2 =
        r2.call("get_self", empty()).decoded(LogosNSRuntimeControlGetSelfResponse)
      check me2.consumer.runtime_instance_id == a.id
      check me2.consumer.module_instance_id == "m2"
      # [RUN-0340] A rule for `m2` decides on `m2`'s connection only.
      setScript(rule(vDeny, "rc:list_remote_listeners", consumer = "m2"))
      check r1.call("list_remote_listeners", empty()).code == ecOk
      check r2.call("list_remote_listeners", empty()).code == ecNotAuthorised
      let asked =
        f.e.answers().filterIt(it.request.operation == "list_remote_listeners")
      check asked.anyIt(
        it.forwardedBy(a.id, Consumer) and it.outcome == AuthzOutcome.azAllow
      )
      check asked.anyIt(
        it.forwardedBy(a.id, "m2") and it.outcome == AuthzOutcome.azDeny
      )
      r2.close()
      r1.close()
      f.finish()

    test "[RUN-0338] [IMPL-DECISION G413] the forwarding check is made again at the Hello, against this start's trust snapshot: a Runtime with no record there, with a revoked record, or with an active record at another revision than its handshake presented is ProtocolError NOT_AUTHORISED with no session, and the Request behind it is never run":
      # [RUN-0338] The forwarding permission is the Runtime's active enrollment
      # (l.1678-1683; G413, G415): checked at the handshake by the listener's
      # process, and again by the Hello's judge (l.1695-1696). Here the
      # listener's process admits `a` (active at revision 1) and the judge is
      # given another snapshot, so the handshake passes and only the Hello's
      # own check refuses.
      let probe = freePort()
      let behind = behindHello(probe)
      let judged = [
        ("no record", snapshotOf([a, c], [activeRecord(c)])),
        (
          "a revoked record",
          snapshotOf(
            [a, c],
            [
              TrustRecord(runtime: a.id, revision: 1, status: rsRevoked),
              activeRecord(c),
            ],
          ),
        ),
        (
          "an active record at another revision",
          snapshotOf([a, c], [activeRecord(a, revision = 2), activeRecord(c)]),
        ),
      ]
      for (what, t) in judged:
        checkpoint(what)
        let f = newFx(exports = @[], rcSnap = snapshotMessage(t).encode.get)
        let o = f.openWith(helloOf(tokenOf(a.id)), after = [behind])
        check o.code == ecNotAuthorised
        let m = envelope.decodeMessage(o.answer)
        check m.isOk and m.get.kind == mkProtocolError and
          m.get.protocolError.message.isNone and m.get.protocolError.detail.isNone
        check o.closed
        waitFor o.s.close()
        # `c`, actively enrolled in both: accepted, and the Request sent behind
        # the refused Hello never ran.
        let s = f.dial(c)
        check opened(s, helloOf(tokenOf(c.id)), RcModule, rcRoot) == ecOk
        var mine = Conn(s: s, c: callerConn(rcB))
        check mine.listenerAt(probe).isNone
        mine.close()
        f.finish()

  suite "run.remote-routes: inbound Runtime Control, authorization (RUNTIME l.1685-1689, l.1824-1835, l.3164-3166) [IMPL-DECISION G413] [IMPL-DECISION G415]":
    teardown:
      leftover()

    test "[RUN-1124] [RUN-0338] [IMPL-DECISION G413] a method is authorized for the forwarded consumer, of its Runtime, before its payload is decoded or validated: denied, a bad payload is NOT_AUTHORISED and the session stays; allowed, the same payload is INVALID_PARAMS, and a commitment for another type closes the session":
      let f = newFx(exports = @[])
      setScript(rule(vDeny, "rc:list_remote_listeners"))
      var r = f.rcOpen()
      let bad = cborMap((cbor("limit"), cbor("ten")))
      let goodListeners = rcB.commitRequest("list_remote_listeners", empty()).tryGet
      let goodExports = rcB.commitRequest("list_provider_exports", empty()).tryGet
      # Denied before the payload: schema-invalid params, then a commitment
      # that names another type.
      check r.rawCall(1, "list_remote_listeners", bad, goodListeners).code ==
        ecNotAuthorised
      var wrong = goodListeners
      wrong.subtreeRoot[0] = wrong.subtreeRoot[0] xor 1
      let w = r.rawCall(2, "list_remote_listeners", empty(), wrong)
      check w.code == ecNotAuthorised and not w.protocol
      check r.rawCall(3, "no_such_method", empty(), goodListeners).code ==
        ecMethodNotFound
      # [RUN-0338] What was asked: this Runtime's policy, for the forwarded
      # consumer with its Runtime; the policy refused that Runtime's consumer.
      # A list method is authorized once, as an observation ([I86]).
      let asked =
        f.e.answers().filterIt(it.request.operation == "list_remote_listeners")
      check asked.len > 0
      check asked.allIt(
        it.request.action == AuthzAction.aaObserve and it.forwardedBy(a.id, Consumer) and
          it.outcome == AuthzOutcome.azDeny
      )
      # Allowed: the payload checks run.
      check r.rawCall(4, "list_provider_exports", bad, goodExports).code ==
        ecInvalidParams
      check r.rawCall(5, "list_provider_exports", empty(), goodExports).code == ecOk
      var wrong2 = goodExports
      wrong2.subtreeRoot[0] = wrong2.subtreeRoot[0] xor 1
      let w2 = r.rawCall(6, "list_provider_exports", empty(), wrong2)
      check w2.code == ecInvalidParams and w2.protocol
      check r.s.closedWithin()
      r.close()
      f.finish()

    test "[RUN-0598] [IMPL-DECISION G415] authority is not transitive: a forwarded consumer's stop of this Runtime's module instance is decided by this Runtime's policy for that consumer, never inferred from its own Runtime's; denied, it is NOT_AUTHORISED and the instance stays ready":
      let f = newFx(exports = @[])
      setScript(rule(vDeny, "rc:stop_module"))
      var r = f.rcOpen()
      let o = r.call(
        "stop_module",
        toCbor(
          LogosNSRuntimeControlStopModuleRequest(
            module: VaultModule, instance: Opt.some(VaultId)
          )
        ),
      )
      check o.code == ecNotAuthorised
      check f.e.view(VaultId).get.state == msReady
      let asked = f.e.answers().filterIt(it.request.operation == "stop_module")
      check asked.len > 0
      check asked.allIt(
        it.forwardedBy(a.id, Consumer) and it.outcome == AuthzOutcome.azDeny
      )
      r.close()
      f.finish()

  suite "run.remote-routes: forwarded discovery and exports (RUNTIME l.2732-2767, l.3305-3312, l.3319-3322)":
    teardown:
      leftover()

    test "[RUN-0092] [RUN-0516] [RUN-0517] [RUN-0618] [RUN-0985] [RUN-0986] [RUN-0510] [RUN-0595] [RUN-0622] [IMPL-DECISION G413] a provider is shown to a forwarded consumer only while an enabled export through an enabled listener names it, then listed as its list_modules scope admits and described as its discover allows, a discover deny leaving it listed; realization, registration and an allowed discover export nothing, and an allowed export activates no listener; an export of no listener record or of another Runtime's provider is INVALID_PARAMS without detail, of an unknown provider NOT_AUTHORISED; each export change is recorded with its consumer and the state it left":
      let f = newFx(exports = @[], other = true)
      var r = f.rcOpen()
      proc shown(r: var Conn): bool =
        let o = r.call("list_modules", empty())
        check o.ok
        if o.ok:
          for m in o.decoded(LogosNSRuntimeControlListModulesResponse).modules:
            if m.provider.isSome and m.provider.get.provider == f.meterP:
              return true

      proc described(r: var Conn): ErrorCode =
        r.call(
          "describe_provider",
          toCbor(
            LogosNSRuntimeControlDescribeProviderRequest(
              provider: LogosNSRuntimeModuleProviderAddress(provider: f.meterP)
            )
          ),
        ).code

      # [RUN-0622] Realizing the meter and the vault and registering their
      # providers made no export, and the listeners are the configuration's.
      check r.exportsOf.len == 0
      check r.listeners.len == 2
      # [RUN-0516, RUN-0517] Two enabled listeners and a discover the
      # authority allows, and no export: hidden.
      check not r.shown
      check r.described == ecNotAuthorised
      # [RUN-0618, RUN-0985] An export needs its listener's record and a
      # provider of this Runtime: [RUN-0986] semantic errors, without detail.
      for bad in [
        r.exportTo(tlsAt(freePort()), f.meterP, true),
        r.exportTo(tlsAt(f.port), f.meterP, true, runtime = c.id),
      ]:
        check bad.code == ecInvalidParams
        check not bad.ok and bad.failure.detail.isNone
      check r.exportTo(tlsAt(f.port), "p-unknown", true).code == ecNotAuthorised
      # Through a disabled listener's record: allowed, and still hidden.
      let off = freePort()
      check r.setRecord(tlsAt(off), false).code == ecOk
      check r.exportTo(tlsAt(off), f.meterP, true).code == ecOk
      check not r.shown
      check r.described == ecNotAuthorised
      # [RUN-0516] The allowed export activated nothing: its listener's record
      # is still disabled, and nothing serves at its address.
      let offRecord = r.listenerAt(off)
      check offRecord.isSome and not offRecord.get.enabled
      check not f.serves(off)
      # [RUN-0092] Through an enabled listener: shown.
      let e = r.exportTo(tlsAt(f.other), f.meterP, true)
      check e.code == ecOk
      if e.ok:
        let x = e.decoded(LogosNSRuntimeControlSetProviderExportResponse).`export`
        check x.provider.runtime_instance_id == Opt.some(srv.id) # [RUN-0510]
      check r.shown
      check r.described == ecOk # disclosed: the started meter is described
      # [RUN-0517] Still exported through an enabled listener, but the
      # authority denies its disclosure to this consumer: not described.
      setScript(rule(vDeny, "discover", consumer = Consumer))
      changePolicy(1)
      check r.described == ecNotAuthorised
      # [IMPL-DECISION G413] `list_modules` is Runtime Control observation,
      # not discovery: the discover deny leaves the meter listed...
      check r.shown
      # [RUN-0517] ...and its own scope, narrowed away from the meter, hides it.
      setScript(narrowing("rc:list_modules", RcNarrow(providers: only(f.vaultP))))
      changePolicy(2)
      check not r.shown
      setScript()
      changePolicy(3)
      check r.shown
      check r.described == ecOk
      # Disabled again: hidden.
      check r.exportTo(tlsAt(f.other), f.meterP, false).code == ecOk
      check not r.shown
      check r.described == ecNotAuthorised
      # [RUN-0595] Each export change through Runtime Control names its
      # authenticated consumer and the state it left.
      let exported = "provider export of " & f.meterP & " through tls-tcp 127.0.0.1:"
      let by =
        ", set by " & Consumer & " of Runtime " & a.id & " through Runtime Control"
      check f.seen(exported & $off & ": enabled true" & by)
      check f.seen(exported & $f.other & ": enabled true" & by)
      check f.seen(exported & $f.other & ": enabled false" & by)
      # [RUN-0622] Another instance realized, its provider registered: no
      # export or listener more.
      let exportsBefore = r.exportsOf.cborEach
      let listenersBefore = r.listeners.cborEach
      discard f.e.create(
        ModuleRecord(
          module: VaultModule,
          strategy: stDirectStatic,
          binding: "vault",
          primaryContract: Opt.some(vaultRoot),
        ),
        "vault-2",
      ).tryGet
      check f.e.start("vault-2").tryGet.state == msReady
      check r.exportsOf.cborEach == exportsBefore
      check r.listeners.cborEach == listenersBefore
      r.close()
      f.finish()

  suite "run.remote-routes: listener and export records (RUNTIME l.2713-2716, l.3156-3158, l.3289-3322) [IMPL-DECISION G412]":
    teardown:
      leftover()

    test "[RUN-0509] [RUN-0615] [RUN-0616] [RUN-0617] [RUN-0595] [RUN-0596] [IMPL-DECISION G412] two addresses serve one Runtime; turning Runtime Control off on a listener answers that change, then refuses later requests on every session there and new Hellos; disabling the listener stops new connections; each change through Runtime Control is recorded with its consumer and the state it left, the configuration's never as one":
      let f = newFx(exports = @[], other = true, persist = true)
      var r = f.rcOpen()
      # [RUN-0509] A second address of this Runtime, with Runtime Control
      # turned on there: both serve the same Runtime's records.
      check r.setRecord(tlsAt(f.other), true, rcOn = true).code == ecOk
      var r2 = f.rcOpen(port = f.other)
      check r2.listeners.cborEach == r.listeners.cborEach
      check r.listeners.len == 2
      var r3 = f.rcOpen("m2", port = f.other) # a bystander session there
      check r3.call("get_self", empty()).code == ecOk
      # [RUN-0616, RUN-0617] Runtime Control off at that address, asked on its
      # own session: the Runtime may finish that answer there (l.3303), and
      # here ends the session as it commits, so the answer is OK or the
      # connection's loss; either way the change is made, later requests on
      # that session, and on the other session there, are refused, and a new
      # Hello there is NOT_AUTHORISED.
      let rcOff = r2.setRecord(tlsAt(f.other), true, rcOn = false)
      check rcOff.code in {ecOk, ecTransport}
      let now = r.listenerAt(f.other)
      check now.isSome and now.get.enabled and not now.get.runtime_control_enabled
      check not r2.call("list_remote_listeners", empty()).ok
      check not r3.call("list_remote_listeners", empty()).ok
      r3.close()
      r2.close()
      let o = f.openWith(helloOf(tokenOf(a.id)), port = f.other)
      check o.code == ecNotAuthorised
      waitFor o.s.close()
      check f.serves(f.other) # the listener itself still serves
      # [RUN-0615] Disabled: no new connection at the address.
      check r.setRecord(tlsAt(f.other), false).code == ecOk
      check waitUntil(
        proc(): bool =
          not f.serves(f.other)
      )
      # [RUN-0595] Each change through Runtime Control names its
      # authenticated consumer and the state it left.
      let at = "remote listener tls-tcp 127.0.0.1:" & $f.other & ": "
      let by =
        ", set by " & Consumer & " of Runtime " & a.id & " through Runtime Control"
      check f.seen(at & "enabled true, runtime_control_enabled true" & by)
      check f.seen(at & "enabled true, runtime_control_enabled false" & by)
      check f.seen(at & "enabled false, runtime_control_enabled false" & by)
      # [RUN-0596] The configuration's records are never recorded as changes
      # through Runtime Control: no line for the first listener, and the
      # exposure store took only Runtime Control's changes, each naming its
      # consumer.
      check not f.seen("remote listener tls-tcp 127.0.0.1:" & $f.port & ":")
      check persistedOff.load == 2
      check persistedByA.load == persistedOff.load + persistedRemoved.load
      r.close()
      f.finish()

    test "[RUN-0502] [RUN-0984] [RUN-0986] [RUN-0987] [TRN-0206] [BCP-0028] [BCP-0036] [BCP-0063] [BCP-0109] [IMPL-DECISION G412] the records' errors: an address with path, or without host or port, is INVALID_PARAMS with its schema detail; server_name, and alpn for quic, are kept; an address contradicting or naming an unknown profile is INVALID_PARAMS without detail; a quic record is kept disabled, its enable MODULE_ERROR and nothing served in its place; a bind failure is TRANSPORT_ERROR; each failure leaves the records as they were":
      let f = newFx(exports = @[])
      var r = f.rcOpen()
      let before = r.listeners
      # [RUN-0984, RUN-0986, TRN-0206, BCP-0063] An address whose profile its
      # transport does not select or that names an unknown profile:
      # INVALID_PARAMS, without detail.
      for address in [
        rcAddress(freePort(), profile = RemoteQuic),
        rcAddress(freePort(), profile = "logos.remote.unknown"),
        quicAddress(freePort(), profile = RemoteTlsTcp),
      ]:
        let bad = r.setRecord(address, false)
        check bad.code == ecInvalidParams
        check not bad.ok and bad.failure.detail.isNone
      # [RUN-0502, RUN-0986] An address with `path`: refused by the
      # schema, with its detail, as an error Response; the session stays.
      var raw = f.rcOpen()
      for quic in [false, true]:
        let address = (if quic: quicAddress(freePort()) else: rcAddress(freePort()))
        let valid = recordRequest(address)
        let commitment = rcB.commitRequest("set_remote_listener", valid).tryGet
        let answer = raw.rawCall(
          uint64(1 + ord(quic)),
          "set_remote_listener",
          withAddressField(valid, "path", cbor("/tmp/x")),
          commitment,
        )
        check answer.code == ecInvalidParams
        check answer.detail
        check not answer.protocol
      # [RUN-0502] An address without `host` or without `port`: the
      # same.
      var id = 3'u64
      for quic in [false, true]:
        for missing in ["host", "port"]:
          checkpoint((if quic: "quic" else: "tls-tcp") & " without " & missing)
          let address = (if quic: quicAddress(freePort()) else: rcAddress(freePort()))
          let valid = recordRequest(address)
          let commitment = rcB.commitRequest("set_remote_listener", valid).tryGet
          let answer = raw.rawCall(
            id, "set_remote_listener", withoutAddressField(valid, missing), commitment
          )
          inc id
          check answer.code == ecInvalidParams
          check answer.detail
          check not answer.protocol
      raw.close()
      check r.listeners.cborEach == before.cborEach
      # [RUN-0502] `server_name` on a tls-tcp address: kept.
      let np = freePort()
      check r.setRecord(rcAddress(np, serverName = "peer.example"), false).code == ecOk
      let kept = r.listenerAt(np)
      check kept.isSome and
        kept.get.address.tlsOf.server_name == Opt.some("peer.example")
      # `server_name` on a quic address: kept, disabled.
      let qp = freePort()
      let q = quicAddress(qp, serverName = "peer.example")
      check r.setRecord(q, false).code == ecOk
      # [TRN-0206] Its enable: MODULE_ERROR, and nothing serves in its place.
      check r.setRecord(q, true).code == ecModule
      var quics = 0
      for l in r.listeners:
        if l.address.isQuic:
          inc quics
          check not l.enabled
          check l.address.quicOf.server_name == Opt.some("peer.example")
          check l.address.quicOf.profile == RemoteQuic
      check quics == 1
      check not f.serves(qp)
      let beforeBind = r.listeners
      check beforeBind.len == before.len + 2
      # [RUN-0987] A port another socket holds: TRANSPORT_ERROR, and the
      # records unchanged.
      let (held, hport) = boundListener()
      check r.setRecord(tlsAt(hport), true, rcOn = true).code == ecTransport
      check r.listeners.cborEach == beforeBind.cborEach
      when defined(posix):
        discard posix.close(held)
      elif defined(windows):
        discard fdClose(held)
      r.close()
      f.finish()

    test "[RUN-0988] [RUN-0989] [IMPL-DECISION G412] a disable whose record cannot be written: the listener is off for the run and the answer is MODULE_ERROR, which says it was not recorded; the Runtime serves on; once the write succeeds a repeat records it; an enable whose removal fails leaves the listener off":
      let f = newFx(exports = @[], other = true, persist = true)
      var r = f.rcOpen()
      check r.setRecord(tlsAt(f.other), true, rcOn = true).code == ecOk
      var r2 = f.rcOpen(port = f.other)
      persistFails.store(true)
      let o = r.setRecord(tlsAt(f.other), false)
      check o.code == ecModule
      check "not recorded" in o.message
      # [RUN-0989] A failed write is no readiness failure: the Runtime serves
      # on, here and on its other sessions.
      check r.call("get_self", empty()).code == ecOk
      check r.call("list_remote_listeners", empty()).code == ecOk
      check r2.s.closedWithin()
      r2.close()
      check waitUntil(
        proc(): bool =
          not f.serves(f.other)
      )
      let off = persistedOff.load
      persistFails.store(false)
      check r.setRecord(tlsAt(f.other), false).code == ecOk
      check persistedOff.load == off + 1
      # The enable must first remove the record, and that write fails: the
      # listener stays off.
      persistFails.store(true)
      check r.setRecord(tlsAt(f.other), true, rcOn = true).code == ecModule
      check not f.serves(f.other)
      persistFails.store(false)
      check r.setRecord(tlsAt(f.other), true, rcOn = true).code == ecOk
      check f.serves(f.other)
      r.close()
      f.finish()

    test "[RUN-0621] [IMPL-DECISION G412] the configuration's records are refused as Runtime Control refuses the same records: an address contradicting its profile, an export of no listener record or of another Runtime's provider; the same valid records are taken by both":
      let f = newFx(exports = @[])
      var r = f.rcOpen()
      proc configured(
          ls: seq[LogosNSRuntimeControlRemoteListenerRecord],
          es: seq[LogosNSRuntimeControlProviderExportRecord],
      ): Result[HostConfig, ConfigError] =
        ## A host configuration with these records, as the deployment's input.
        var lcs: seq[LcnRcRemoteListenerRecord]
        for l in ls:
          lcs.add(LcnRcRemoteListenerRecord.decode(l.encode.get).get)
        var ecs: seq[LcnRcProviderExportRecord]
        for e in es:
          ecs.add(LcnRcProviderExportRecord.decode(e.encode.get).get)
        let cfg = LcnAppConfig(
          runtime: LcnAppRuntime(
            work_dir: work / "config",
            store_dir: Opt.some(work / "config-store"),
            runtime_instance_id: Opt.some(srv.id),
          ),
          policy: LcnAppPolicy(),
          orchestration: "orch",
          modules: @[
            LcnAppModule(
              instance: "orch",
              module: "test_orchestrator",
              implementation: LcnAppImplementation(
                kind: LcnAppImplementationKind.Direct_static,
                arm_Direct_static:
                  LcnAppImplementationARDirectStaticMap(binding: "orchestrator"),
              ),
            )
          ],
          remote: Opt.some(
            LcnAppRemote(
              listeners: Opt.some(lcs),
              exports: Opt.some(ecs),
              snapshot: Opt.some(snapshot),
            )
          ),
        )
        decodeHostConfig(AppConfigFormat, encodeCbor(toCbor(cfg)))

      proc refuses(c: Result[HostConfig, ConfigError], fragment: string): bool =
        if c.isOk:
          checkpoint("the configuration was taken")
          return false
        checkpoint(c.error.message)
        fragment in c.error.message

      let p = freePort()
      let record = LogosNSRuntimeControlRemoteListenerRecord(
        address: tlsAt(p), enabled: false, runtime_control_enabled: false
      )
      var mismatched = record
      mismatched.address = rcAddress(p, profile = RemoteQuic)
      let theirs = LogosNSRuntimeControlProviderExportRecord(
        listener: tlsAt(p),
        provider: LogosNSRuntimeModuleProviderAddress(
          provider: f.meterP, runtime_instance_id: Opt.some(c.id)
        ),
        enabled: true,
      )
      var unlisted = theirs
      unlisted.listener = tlsAt(freePort())
      unlisted.provider.runtime_instance_id = Opt.none(string)
      var mine = theirs
      mine.provider.runtime_instance_id = Opt.none(string)
      # An address contradicting its profile.
      check r.setRecord(mismatched.address, false).code == ecInvalidParams
      check configured(@[mismatched], @[]).refuses(
        "profile its transport does not select"
      )
      # An export of no listener record.
      check r.exportTo(unlisted.listener, f.meterP, true).code == ecInvalidParams
      check configured(@[record], @[unlisted]).refuses("names no listener here")
      # An export of another Runtime's provider.
      check r.exportTo(tlsAt(p), f.meterP, true, runtime = c.id).code == ecInvalidParams
      check configured(@[record], @[theirs]).refuses("another Runtime's provider")
      # The valid records: taken by both.
      check configured(@[record], @[mine]).isOk
      check r.setRecord(tlsAt(p), false).code == ecOk
      check r.exportTo(tlsAt(p), f.meterP, true).code == ecOk
      r.close()
      f.finish()

  suite "run.remote-routes: Phase 3C established provider SessionRenewal (TRANSPORT §3.5; RUNTIME §9.3.16)":
    teardown:
      leftover()

    test "[TRN-0404] [TRN-0405] [TRN-0408] [TRN-0409] [TRN-0410] [TRN-0411] [TRN-0412] [TRN-0413] [TRN-0414] [TRN-0422] [TRN-0424] [TRN-0426] [TRN-0427] [TRN-0429] [TRN-0430] [TRN-0431] [TRN-0435] [TRN-0440] [TRN-0457] [TRN-0458] [TRN-0459] [RUN-1225] [RUN-1226] [RUN-1337] [RUN-1339] [RUN-1340] [RUN-1341] [RUN-1342] [TRANSPORT §3.5] [RUNTIME §9.3.16] target SessionRenewal extends live session past predecessor expiry, rejects replayed ticket preserving predecessor, narrows active subscriptions with NOT_AUTHORISED, and closes on wrong counter":
      var clk = newTestClock()
      defer:
        useClock(baseclock.systemClock())
        clk.freeClock()
      let f = newFx(clock = clk)
      defer:
        f.finish()
      setScript(
        allow("establish-route", validMs = GrantMs),
        allow("call", validMs = Everything),
        allow("subscribe-event", validMs = Everything),
      )
      var rc = f.rcOpen()
      defer:
        rc.close()
      let routes = rc.established("p3c-sr-1")
      let route = routes[0].route
      let (ok0, s0) = f.session(routes[0].ticketOf)
      require ok0 == ecOk
      var k = s0
      defer:
        k.close()

      # Subscribe to meter.changed_event on the live provider session.
      let subFrame = k.c.subscribe(1'u64, "meter.changed_event").tryGet
      require (waitFor k.s.writeFrame(subFrame)).isOk
      let subResRaw = k.s.readWithin(AnswerMs).tryGet
      require subResRaw.isSome
      let subEvs = k.c.receive(subResRaw.get)
      check subEvs.len == 1 and subEvs[0].kind == ceSubscription and
        subEvs[0].failure.isNone

      # Renew route with a much longer expiry and drive SessionRenewal (exchange=0, revision=0).
      setScript(
        allow("renew-route", validMs = 600_000),
        allow("call", validMs = Everything),
        allow("subscribe-event", validMs = Everything),
      )
      let (rcode1, ren1) = rc.renew("p3c-sr-r1", route)
      require rcode1 == ecOk
      let tk1 = ren1.ticketOf
      require tk1.len == 32
      let sr0 = encodeMessage(
        Message(
          kind: mkSessionRenewal,
          sessionRenewal: SessionRenewal(exchange: 0, revision: 0, ticket: tk1),
        )
      ).tryGet
      require (waitFor k.s.writeFrame(sr0)).isOk
      let res0Raw = k.s.readWithin(AnswerMs).tryGet
      require res0Raw.isSome
      let res0 = decodeMessage(res0Raw.get, defaultLimits().payloadDepth).tryGet
      check res0.kind == mkSessionRenewalResult
      check res0.sessionRenewalResult.ok
      check res0.sessionRenewalResult.exchange == 0'u64
      check res0.sessionRenewalResult.revision == 1'u64
      check res0.sessionRenewalResult.expiresAt > routes[0].expires_at.get
      f.pass(GrantMs)

      # Replaying the consumed ticket at exchange=1, revision=1 MUST be refused
      # with NOT_AUTHORISED (revision unchanged = 1) while preserving predecessor!
      let srReplay = encodeMessage(
        Message(
          kind: mkSessionRenewal,
          sessionRenewal: SessionRenewal(exchange: 1, revision: 1, ticket: tk1),
        )
      ).tryGet
      require (waitFor k.s.writeFrame(srReplay)).isOk
      let repRaw = k.s.readWithin(AnswerMs).tryGet
      require repRaw.isSome
      let repMsg = decodeMessage(repRaw.get, defaultLimits().payloadDepth).tryGet
      check repMsg.kind == mkSessionRenewalResult
      check not repMsg.sessionRenewalResult.ok
      check repMsg.sessionRenewalResult.exchange == 1'u64
      check repMsg.sessionRenewalResult.revision == 1'u64
      check repMsg.sessionRenewalResult.failure.code == ecNotAuthorised
      # Predecessor session is still alive after refusal!
      let rAlive = k.read(3)
      check rAlive.ok and rAlive.reading.reading.value == 30

      # Narrow authority: drop subscribe-event and call while allowing renew-route,
      # then send SessionRenewal (exchange=2, revision=1). Target MUST accept
      # renewal and immediately emit SubscriptionEnd { code: NOT_AUTHORISED },
      # and reject subsequent `read` with NOT_AUTHORISED!
      setScript(
        allow("renew-route", validMs = 600_000),
        Rule(what: "subscribe-event", verdict: vDeny, validMs: Everything),
        Rule(what: "call", verdict: vDeny, validMs: Everything),
      )
      check publish(PolicyChangedName, policyChanged(0, 1))
      let (rcode2, ren2) = rc.renew("p3c-sr-r2", route)
      require rcode2 == ecOk
      let sr2 = encodeMessage(
        Message(
          kind: mkSessionRenewal,
          sessionRenewal:
            SessionRenewal(exchange: 2, revision: 1, ticket: ren2.ticketOf),
        )
      ).tryGet
      require (waitFor k.s.writeFrame(sr2)).isOk
      # Read both SessionRenewalResult-ok and SubscriptionEnd(NOT_AUTHORISED)
      # (either ordering is valid since SubscriptionEnd is queued on the local leg).
      var sawOk = false
      var sawSubEnd = false
      for _ in 0 ..< 4:
        if sawOk and sawSubEnd:
          break
        let fRaw = k.s.readWithin(AnswerMs).tryGet
        if fRaw.isNone:
          break
        let dm = decodeMessage(fRaw.get, defaultLimits().payloadDepth).tryGet
        if dm.kind == mkSessionRenewalResult:
          check dm.sessionRenewalResult.ok
          check dm.sessionRenewalResult.exchange == 2'u64
          check dm.sessionRenewalResult.revision == 2'u64
          sawOk = true
        elif dm.kind == mkSubscriptionEnd:
          check dm.subscriptionEnd.id == 1'u64
          check dm.subscriptionEnd.failure.code == ecNotAuthorised
          sawSubEnd = true
      check sawOk
      check sawSubEnd
      # Subsequent call to dropped method is rejected with NOT_AUTHORISED.
      let rDropped = k.read(3)
      check not rDropped.ok and rDropped.code == ecNotAuthorised

      # Wrong exchange counter closes the session with ProtocolError(INVALID_PARAMS).
      let srBad = encodeMessage(
        Message(
          kind: mkSessionRenewal,
          sessionRenewal:
            SessionRenewal(exchange: 99, revision: 2, ticket: ren2.ticketOf),
        )
      ).tryGet
      require (waitFor k.s.writeFrame(srBad)).isOk
      let ending = k.s.endOf(AnswerMs)
      check ending.ended
      check ending.code == Opt.some(ecInvalidParams)

  freeContexts()
  for p in [srv, a, c, expired, revoked, stranger]:
    p.free()
