## Remote-module continuations, 3-Runtime chains, cycle/hop/enrollment checks,
## route-ID collision handling, and `connect_remote` pass-through
## (Tier 5 step 5-7b; DECISIONS G356, B7; RUNTIME §9.3.13, §9.3.14).

when defined(posix) or defined(windows):
  import std/[atomics, monotimes, os, sequtils, strutils, times]
  import unittest2
  import logos_sdk_common/testing/repopaths
  import ./support/requirelog
  import results
  import logos_sdk_common/abi/types
  import logos_sdk_common/cbor
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/hash/hashinput
  import logos_sdk_common/iface/[accept, outcome, surface]
  import logos_sdk_common/pins
  import logos_sdk_common/testing/specdata
  import logos_sdk/testing/fixtures/meter_impl
  import logos_sdk/testing/generated/[meter_module_calls, meter_module_types]
  import logos_sdk/testing/kitbuild
  import ../src/logos_core/authority/[facts, policy_types, provider]
  import ../src/logos_core/remote/carrier
  import
    ../src/logos_core/runtime/
      [authscopes, authz, bindings, engine, plumbing, remoterc, remotesrc, remotesup]
  from ../src/logos_core/runtime/rcaddress import RemoteOpenTlsTcp, RemoteTlsTcp
  from ../src/logos_core/runtime/remoterecords import addressKey
  import ./support/roomytransport
  import
    ../src/logos_core/testing/
      [modulehostbuild, remotebuild, sanitizerenv, shortdir, slowdown, tls_fixtures]
  import ./support/[freeports, ownbindings, remotepair, scriptedtarget]

  let
    repo = repoRoot(1)
    work = scratchBase(repo / "build") / "remote-continuations"
  removeDir(work)
  createDir(work)

  let
    shortBase = makeShortBase("lcnrc", "/c999/rtb/logos_remote_12345678.sock")
    partyA = newParty(IdA)
    partyB = newParty(IdB)
    partyC = newParty(IdC)
    probeLib = buildKitLibrary("probe_impl.nim", "rcprobe")

  proc digestOf(path: string): array[32, byte] =
    var h: Blake3Hasher
    h.init()
    let bytes = readFile(path)
    h.update(bytes.toOpenArrayByte(0, bytes.high))
    h.finish()

  let probeDigest = digestOf(probeLib)

  var caseNum = 0

  proc nextCaseDir(): (string, string) =
    inc caseNum
    let w = work / ("c" & $caseNum)
    let s = shortBase / ("c" & $caseNum)
    createDir(w)
    createDir(s)
    (w, s)

  proc chainSignHook(
      data: pointer, process: uint64, role: TlsRole, alg: uint16, input: seq[byte]
  ): SignResult {.nimcall, gcsafe, raises: [].} =
    if role notin {tlsServer, tlsClient} or checkSignInput(role, alg, input).isErr:
      return refused()
    let key {.cursor.} = cast[MlDsa65Key](data)
    let sig = signMlDsa65(key, input)
    if sig.isErr:
      unavailable()
    else:
      signed(sig.get)

  proc chainNoteHook(data: pointer, text: string) {.nimcall, gcsafe, raises: [].} =
    discard

  proc rcCall(
      rc: ptr LogosRuntimeControlBinding, meth: string, params: seq[byte]
  ): tuple[code: ErrorCode, bytes: seq[byte], msg: string] =
    var outBuf: ptr UncheckedArray[uint8]
    var outLen: csize_t
    let p =
      if params.len == 0:
        nil
      else:
        cast[ptr UncheckedArray[uint8]](unsafeAddr params[0])
    rc.through:
      let r = rc.vtable.call(
        rc, cstring(meth), p, csize_t(params.len), addr outBuf, addr outLen
      )
      result.code = ErrorCode(r.code)
      if r.message != nil:
        result.msg = $r.message
      if result.code == ecOk and outBuf != nil and outLen > 0:
        result.bytes = newSeq[byte](int(outLen))
        copyMem(addr result.bytes[0], outBuf, int(outLen))
        rc.vtable.releaseResponse(rc, outBuf, outLen)

  proc connectRem(
      rc: ptr LogosRuntimeControlBinding,
      runtimeId: string,
      port: uint16,
      rcRoot: Digest,
      outB: var LogosRuntimeControlBinding,
  ): tuple[code: ErrorCode, msg: string] =
    let ep = endpointBytes(runtimeId, port)
    var root = ContractRoot(rcRoot)
    let r = rc.vtable.connectRemote(
      rc,
      cast[ptr UncheckedArray[uint8]](unsafeAddr ep[0]),
      csize_t(ep.len),
      addr root,
      addr outB,
    )
    (ErrorCode(r.code), (if r.message == nil: "" else: $r.message))

  proc establishReq(
      rb: ptr LogosRuntimeControlBinding,
      key: string,
      root: Digest,
      provider = Opt.none(string),
      allRuntime = false,
  ): tuple[
    code: ErrorCode, resp: LogosNSRuntimeControlEstablishRouteResponse, msg: string
  ] =
    var req = LogosNSRuntimeControlEstablishRouteRequest(
      request_key: key,
      contract: SchemaCommitment(schema_root: @root),
      cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
        kind:
          if allRuntime:
            LogosNSRuntimeControlProviderRequirementCardinalityKind.All_runtime_visible
          else:
            LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
      ),
      access: LogosNSRuntimeControlRouteAccess(),
    )
    if provider.isSome:
      req.provider =
        Opt.some(rc_types.LogosNSRuntimeModuleProviderAddress(provider: provider.get))
    let t0 = getMonoTime()
    let r = rcCall(rb, "establish_route", encode(req).tryGet)
    if r.code != ecOk:
      # [IMPL; G797] which bound a failed establish met
      echo "  establish ",
        key,
        " via ",
        provider.get("-"),
        ": ",
        r.code,
        " ",
        r.msg,
        " after ",
        (getMonoTime() - t0).inMilliseconds,
        " ms"
      return (r.code, LogosNSRuntimeControlEstablishRouteResponse(), r.msg)
    let ms = (getMonoTime() - t0).inMilliseconds
    if ms >= 1_000:
      # [IMPL; G797] a slow success: how near it came to a bound
      echo "  establish ", key, " via ", provider.get("-"), ": OK after ", ms, " ms"
    (ecOk, LogosNSRuntimeControlEstablishRouteResponse.decode(r.bytes).tryGet, "")

  proc materializeOn(
      rb: ptr LogosRuntimeControlBinding,
      routeId: string,
      root: Digest,
      schema: seq[byte],
      outH: var LogosRouteHandle,
  ): tuple[code: ErrorCode, msg: string] =
    var cr = ContractRoot(root)
    let r = rb.vtable.materializeRoute(
      rb,
      cstring(routeId),
      addr cr,
      cast[ptr UncheckedArray[uint8]](unsafeAddr schema[0]),
      csize_t(schema.len),
      addr outH,
    )
    (ErrorCode(r.code), (if r.message == nil: "" else: $r.message))

  proc callRoute(
      h: ptr LogosRouteHandle, meth: string, params: seq[byte]
  ): tuple[code: ErrorCode, bytes: seq[byte], msg: string] =
    var outBuf: ptr UncheckedArray[uint8]
    var outLen: csize_t
    let p =
      if params.len == 0:
        nil
      else:
        cast[ptr UncheckedArray[uint8]](unsafeAddr params[0])
    let r =
      h.vtable.call(h, cstring(meth), p, csize_t(params.len), addr outBuf, addr outLen)
    result.code = ErrorCode(r.code)
    if r.message != nil:
      result.msg = $r.message
    if result.code == ecOk and outBuf != nil and outLen > 0:
      result.bytes = newSeq[byte](int(outLen))
      copyMem(addr result.bytes[0], outBuf, int(outLen))
      h.vtable.releaseResponse(h, outBuf, outLen)

  proc waitUntil(cond: proc(): bool {.gcsafe.}, ms = 5_000 * Slow): bool =
    let dl = getMonoTime() + initDuration(milliseconds = ms)
    while getMonoTime() < dl:
      if cond():
        return true
      sleep(10)
    cond()

  proc hexOf(bytes: openArray[byte]): string =
    const Hex = "0123456789abcdef"
    result = newString(bytes.len * 2)
    for i, b in bytes:
      result[i * 2] = Hex[int(b shr 4)]
      result[i * 2 + 1] = Hex[int(b and 0x0f)]

  proc unhexOf(s: string): seq[byte] =
    doAssert s.len mod 2 == 0
    result = newSeq[byte](s.len div 2)
    for i in 0 ..< result.len:
      result[i] = byte(parseHexInt(s[i * 2 .. i * 2 + 1]))

  proc noteProbe(cmd, line: string, t0: MonoTime) =
    ## [IMPL; G797] a probe answer other than OK, whole, or a slow OK
    ## (from 1 s, its first 80 characters), with the verb and how long it took:
    ## which bound it met, or how near it came
    let parts = line.splitWhitespace()
    let ms = (getMonoTime() - t0).inMilliseconds
    let failed = parts.len == 0 or parts[0] != $int(ecOk)
    if failed or ms >= 1_000:
      let words = cmd.splitWhitespace()
      echo "  probe ",
        words[0 .. min(1, words.high)].join(" "),
        ": ",
        (if failed: line else: line[0 ..< min(80, line.len)]),
        " after ",
        ms,
        " ms"

  type ProbeClient = object
    dir: string
    seqNo: int

  proc run(pc: var ProbeClient, cmd: string): string =
    inc pc.seqNo
    let c = pc.dir / ("cmd-" & $pc.seqNo)
    let tmp = c & ".tmp"
    let r = pc.dir / ("out-" & $pc.seqNo)
    writeFile(tmp, cmd & "\n")
    let t0 = getMonoTime()
    moveFile(tmp, c)
    doAssert waitUntil(
      proc(): bool =
        fileExists(r),
      # [IMPL] Longer than the Hello deadline (`roomytransport`): a late Hello
      # then answers with the Runtime's reason, not a probe timeout.
      RoomyHelloMs + 10_000 * Slow,
    ), "probe timed out on: " & cmd
    result = readFile(r).strip()
    noteProbe(cmd, result, t0)

  proc probeCode(line: string): ErrorCode =
    let parts = line.splitWhitespace()
    if parts.len >= 1:
      try:
        return ErrorCode(parseInt(parts[0]))
      except ValueError:
        discard
    ecModule

  proc probeValue(line: string): string =
    let parts = line.splitWhitespace()
    if parts.len >= 2:
      return parts[1]
    ""

  proc meterContract(): tuple[root: Digest, schema: seq[byte]] =
    let set = acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet
    (set.primary.root, encodeCbor(schemaResponse(set, set.primary.root).tryGet))

  proc rcContractRoot(): Digest =
    let docs = rcDocuments()
    acceptContractSet(docs[0], docs[1], docs[2], AcceptOptions(system: true)).tryGet.primary.root

  proc mkFacadeCfg(
      provider: string,
      targetRt: string,
      port: uint16,
      root: Digest,
      targetProvider = Opt.none(string),
      started = true,
  ): RemoteFacadeConfig =
    RemoteFacadeConfig(
      provider: provider,
      module: MeterModule,
      primaryContract: root,
      target: RemoteFacadeTarget(
        runtimeInstanceId: targetRt, address: tlsAt(port), provider: targetProvider
      ),
      started: started,
    )

  proc facadeStatus(
      rc: ptr LogosRuntimeControlBinding, provider: string
  ): tuple[state: LogosNSRuntimeControlStateKind, failure: string] =
    ## A facade's `state` and `failure` ("" if none), from `get_readiness`.
    let r = rcCall(
      rc,
      "get_readiness",
      encode(
        LogosNSRuntimeControlGetReadinessRequest(
          module: MeterModule,
          provider:
            Opt.some(rc_types.LogosNSRuntimeModuleProviderAddress(provider: provider)),
        )
      ).tryGet,
    )
    doAssert r.code == ecOk, "get_readiness: " & r.msg
    let resp = LogosNSRuntimeControlGetReadinessResponse.decode(r.bytes).tryGet
    (resp.state.kind, resp.failure.get(""))

  proc remoteProviderOf(
      rc: ptr LogosRuntimeControlBinding, provider: string
  ): Opt[string] =
    ## `remote.provider` in the facade's `list_modules` record.
    let r = rcCall(
      rc,
      "list_modules",
      encode(LogosNSRuntimeControlListModulesRequest(module: Opt.some(MeterModule))).tryGet,
    )
    doAssert r.code == ecOk, "list_modules: " & r.msg
    for rec in LogosNSRuntimeControlListModulesResponse.decode(r.bytes).tryGet.modules:
      if rec.provider.isSome and rec.provider.get.provider == provider:
        return rec.remote.get.provider
    Opt.none(string)

  proc setReady(e: plumbing.Engine, provider: string) =
    ## The facade as an earlier, successful refresh leaves it.
    discard e.call(
      plumbing.Request(
        kind: rqFacadeRefreshCommit,
        facadeRefresh: FacadeRefreshCommit(
          providerId: provider,
          configGen: e.facadeConfigGenForTests(provider),
          ready: true,
        ),
      )
    )

  # Direct static client for 3-Runtime chain (separate slot array from remotepair)
  type ChainClient = object
    rc: ptr LogosRuntimeControlBinding

  var
    chainClients: array[8, ChainClient]
    chainClientCount: int

  proc chName(): cstring {.cdecl, gcsafe, raises: [].} =
    ClientModule

  proc chInit(
      input: ptr LogosModuleInitInput, outCtx: ptr ptr LogosModuleContext
  ): LogosResult {.cdecl, gcsafe, raises: [].} =
    let idx = chainClientCount
    inc chainClientCount
    chainClients[idx].rc = input.runtimeControl
    bindingMade(input.runtimeControl)
    outCtx[] = cast[ptr LogosModuleContext](input.runtimeControl)
    LogosResult()

  proc chDestroy(ctx: ptr LogosModuleContext) {.cdecl, gcsafe, raises: [].} =
    bindingGone(cast[ptr LogosRuntimeControlBinding](ctx), waitMs = 100)

  proc chStaticReg(): StaticRegistration =
    checkStaticRegistration(
      "chclient",
      @[
        ("logos_client_module_MODULE_name", cast[pointer](chName)),
        ("logos_client_module_MODULE_init", cast[pointer](chInit)),
        ("logos_client_module_MODULE_destroy", cast[pointer](chDestroy)),
      ],
    ).tryGet

  # Honest 3-Runtime chain: A -> B (exported facade) -> C (real meter provider)
  type Chain3 = ref object
    rtA, rtB, rtC: plumbing.Engine
    supA, supB, supC: RemoteSupervisor
    rrcB, rrcC: RemoteRc
    rsrcA, rsrcB: RemoteSrc
    factsB, factsC: SharedFacts
    caDirB, caDirC: string
    portB, portC: uint16
    meterPC: string
    aRc, aRc2, bAdminRc: ptr LogosRuntimeControlBinding
    meterRoot, rcRoot: Digest
    meterSchema: seq[byte]

  proc buildMultiRuntimePolicy(
      allowedRuntimes: seq[string],
      meterRoot: Digest,
      hideFrom = "",
      hidden: seq[LcnApActionKind] = @[],
  ): seq[byte] =
    ## `hidden`: the actions on the meter contract denied to the first allowed
    ## Runtime's instance `hideFrom`.
    func bytesLess(a, b: seq[byte]): bool =
      for i in 0 ..< min(a.len, b.len):
        if a[i] != b[i]:
          return a[i] < b[i]
      a.len < b.len

    proc sortS(scopes: var seq[LcnApScope]) =
      var ord: seq[(seq[byte], int)]
      for i, s in scopes:
        ord.add((encode(s).tryGet, i))
      for i in 0 ..< ord.len:
        for j in i + 1 ..< ord.len:
          if bytesLess(ord[j][0], ord[i][0]):
            swap(ord[i], ord[j])
      var outS: seq[LcnApScope]
      for (_, idx) in ord:
        outS.add(scopes[idx])
      scopes = outS

    proc sortR(rules: var seq[LcnApRule]) =
      var ord: seq[(seq[byte], int)]
      for i, r in rules:
        ord.add((encode(r).tryGet, i))
      for i in 0 ..< ord.len:
        for j in i + 1 ..< ord.len:
          if bytesLess(ord[j][0], ord[i][0]):
            swap(ord[i], ord[j])
      var outR: seq[LcnApRule]
      for (_, idx) in ord:
        outR.add(rules[idx])
      rules = outR

    let actions = @[
      LcnApAction(kind: LcnApActionKind.Call),
      LcnApAction(kind: LcnApActionKind.Discover),
      LcnApAction(kind: LcnApActionKind.Renew_route),
      LcnApAction(kind: LcnApActionKind.Publish_event),
      LcnApAction(kind: LcnApActionKind.Establish_route),
      LcnApAction(kind: LcnApActionKind.Subscribe_event),
    ]
    var fwdScopes = @[
      LcnApScope(
        kind: LcnApScopeKind.lcn_Ap_runtime_control,
        arm_lcn_Ap_runtime_control: LcnApRuntimeControl(),
      ),
      LcnApScope(
        kind: LcnApScopeKind.lcn_Ap_provider_access,
        arm_lcn_Ap_provider_access: LcnApProviderAccess(
          contract: LcnApProviderAccessContractChoice(
            kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
            arm_logos_Schema_commitment: SchemaCommitment(schema_root: @meterRoot),
          ),
          actions: actions,
        ),
      ),
    ]
    sortS(fwdScopes)
    var localScopes = @[
      LcnApScope(
        kind: LcnApScopeKind.lcn_Ap_runtime_control,
        arm_lcn_Ap_runtime_control: LcnApRuntimeControl(),
      ),
      LcnApScope(
        kind: LcnApScopeKind.lcn_Ap_module_execution,
        arm_lcn_Ap_module_execution: LcnApModuleExecution(
          targets: LcnApSelector(),
          actions: @[
            LcnApModuleExecutionActionsLIChoice(
              kind: LcnApModuleExecutionActionsLIChoiceKind.Stop
            ),
            LcnApModuleExecutionActionsLIChoice(
              kind: LcnApModuleExecutionActionsLIChoiceKind.Start
            ),
          ],
        ),
      ),
      LcnApScope(
        kind: LcnApScopeKind.lcn_Ap_provider_access,
        arm_lcn_Ap_provider_access: LcnApProviderAccess(
          contract: LcnApProviderAccessContractChoice(
            kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
            arm_logos_Schema_commitment: SchemaCommitment(schema_root: @meterRoot),
          ),
          actions: actions,
        ),
      ),
    ]
    sortS(localScopes)
    var rules = @[
      LcnApRule(
        kind: LcnApRuleKind.lcn_Ap_allow,
        arm_lcn_Ap_allow: LcnApAllow(subject: LcnApSubject(), scopes: localScopes),
      )
    ]
    for rt in allowedRuntimes:
      rules.add(
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_allow,
          arm_lcn_Ap_allow: LcnApAllow(
            subject: LcnApSubject(runtimes: Opt.some(@[rt])), scopes: fwdScopes
          ),
        )
      )
    if hideFrom.len > 0:
      rules.add(
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_deny,
          arm_lcn_Ap_deny: LcnApDeny(
            subject: LcnApSubject(
              runtimes: Opt.some(@[allowedRuntimes[0]]),
              instances: Opt.some(@[hideFrom]),
            ),
            scopes: @[
              LcnApScope(
                kind: LcnApScopeKind.lcn_Ap_provider_access,
                arm_lcn_Ap_provider_access: LcnApProviderAccess(
                  contract: LcnApProviderAccessContractChoice(
                    kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
                    arm_logos_Schema_commitment:
                      SchemaCommitment(schema_root: @meterRoot),
                  ),
                  actions: hidden.mapIt(LcnApAction(kind: it)),
                ),
              )
            ],
            code: Opt.some(
              LcnApDenyCodeChoice(kind: LcnApDenyCodeChoiceKind.Consumer_denied)
            ),
          ),
        )
      )
    sortR(rules)
    encode(
      LcnAuthorityPolicy(
        source: "chain3-test", decision_validity_ms: Opt.some(600_000'u64), rules: rules
      )
    ).tryGet

  proc newChain3(
      w, s: string,
      withModuleHost = false,
      hideFrom = "",
      hidden: seq[LcnApActionKind] = @[],
  ): Chain3 =
    ## `hideFrom`: a second consumer of A, denied `hidden` at B.
    chainClientCount = 0
    # [IMPL; G797, G1200] as the pair: a refresh's calls wait at most 5 s, an
    # open 15 s and a handshake 10 s, each times `Slow`, which counts three at
    # most
    let chainRefreshCapMs = 5_000 * min(Slow, 3)
    let chainOpenTimeoutMs = 15_000 * min(Slow, 3)
    var chainTls = defaultTlsConfig()
    chainTls.handshakeTimeoutMs = 10_000 * min(Slow, 3)
    let rExe = remoteProgram()
    let (mRoot, mSchema) = meterContract()
    let rcRoot = rcContractRoot()
    let meterStatic =
      checkStaticRegistration("meter", meterModuleStaticSymbols()).tryGet
    let clStatic = chStaticReg()
    let caRec = ModuleRecord(
      module: AuthorityModule,
      strategy: stDirectStatic,
      binding: AuthorityModule,
      primaryContract: Opt.some(toDigest(caRoots().contract).tryGet),
      stateAssignment: Opt.some("ca"),
    )

    # --- Runtime C (owns real meter_module) ---
    let portC = freePort()
    let dirC = w / "rtC"
    createDir(dirC / "state" / "ca")
    let snapC = snapshotMessage(enrolled([partyA, partyB])).encode.get
    let supC = newRemoteSupervisor(
      rExe,
      dirC,
      snapC,
      RemoteHooks(
        certificate: partyC.cert,
        sign: chainSignHook,
        signData: cast[pointer](partyC.key),
        note: chainNoteHook,
      ),
      endpointDir = s / "rtc",
      tls = chainTls,
    )
    let factsC = newSharedFacts(partyC.id)
    wireAuthority(
      dirC / "state" / "ca",
      AuthorityWiring(
        policy: buildMultiRuntimePolicy(@[partyA.id, partyB.id], mRoot),
        runtimeId: partyC.id,
        facts: factsC,
        enrolled: @[partyA.id, partyB.id],
      ),
    ).tryGet
    var cfgC = defaultConfig(dirC)
    cfgC.runtimeInstanceId = partyC.id
    cfgC.stateRoot = Opt.some(dirC / "state")
    cfgC.endpointDir = s / "rtc"
    cfgC.transport = Opt.some(roomyTransport())
    cfgC.stopDeadline = initDuration(seconds = 10 * Slow)
    cfgC.statics = @[meterStatic, clStatic, caStaticRegistration()]
    cfgC.authority = Opt.some(
      AuthorityPolicy(
        instance: CaInstance, evaluationDeadline: initDuration(seconds = 60)
      )
    )
    cfgC.facts = factsC
    cfgC.remote = Opt.some(
      RemoteSetup(
        listeners: @[
          LogosNSRuntimeControlRemoteListenerRecord(
            address: tlsAt(portC), enabled: true, runtime_control_enabled: true
          )
        ],
        driver: supC.driver,
      )
    )
    let rtC = newEngine(cfgC)
    let rrcC = newRemoteRc(rtC, supC, snapC)
    supC.startListener(addressKey(tlsAt(portC)), "127.0.0.1", portC).tryGet
    discard rtC.create(caRec, CaInstance).tryGet
    doAssert rtC.start(CaInstance).tryGet.state == msReady
    let meterPC = rtC.create(
      ModuleRecord(
        module: MeterModule,
        strategy: stDirectStatic,
        binding: "meter",
        primaryContract: Opt.some(mRoot),
      ),
      MeterId,
    ).tryGet.providerId
    doAssert rtC.start(MeterId).tryGet.state == msReady
    let cAdminSlot = chainClientCount
    discard rtC.create(
      ModuleRecord(module: ClientModule, strategy: stDirectStatic, binding: "chclient"),
      "c-admin",
    ).tryGet
    doAssert rtC.start("c-admin").tryGet.state == msReady
    let cAdminRc = chainClients[cAdminSlot].rc
    let expC = encode(
      LogosNSRuntimeControlSetProviderExportRequest(
        `export`: LogosNSRuntimeControlProviderExportRecord(
          listener: tlsAt(portC),
          provider: rc_types.LogosNSRuntimeModuleProviderAddress(provider: meterPC),
          enabled: true,
        )
      )
    ).tryGet
    doAssert rcCall(cAdminRc, "set_provider_export", expC).code == ecOk

    # --- Runtime B (intermediary with exported, unexported, and stopped facades to C) ---
    let portB = freePort()
    let dirB = w / "rtB"
    createDir(dirB / "state" / "ca")
    let snapB = snapshotMessage(enrolled([partyA, partyC])).encode.get
    let supB = newRemoteSupervisor(
      rExe,
      dirB,
      snapB,
      RemoteHooks(
        certificate: partyB.cert,
        sign: chainSignHook,
        signData: cast[pointer](partyB.key),
        note: chainNoteHook,
      ),
      endpointDir = s / "rtb",
      tls = chainTls,
    )
    let factsB = newSharedFacts(partyB.id)
    wireAuthority(
      dirB / "state" / "ca",
      AuthorityWiring(
        policy: buildMultiRuntimePolicy(@[partyA.id], mRoot, hideFrom, hidden),
        runtimeId: partyB.id,
        facts: factsB,
        enrolled: @[partyA.id, partyC.id],
      ),
    ).tryGet
    let bFacades = @[
      mkFacadeCfg(
        "fac-to-c", partyC.id, portC, mRoot, Opt.some(meterPC), started = true
      ),
      mkFacadeCfg(
        "fac-unexp", partyC.id, portC, mRoot, Opt.some(meterPC), started = true
      ),
      mkFacadeCfg(
        "fac-stopped", partyC.id, portC, mRoot, Opt.some(meterPC), started = false
      ),
    ]
    var cfgB = defaultConfig(dirB)
    cfgB.runtimeInstanceId = partyB.id
    cfgB.stateRoot = Opt.some(dirB / "state")
    cfgB.endpointDir = s / "rtb"
    cfgB.transport = Opt.some(roomyTransport())
    cfgB.stopDeadline = initDuration(seconds = 10 * Slow)
    cfgB.statics = @[clStatic, caStaticRegistration()]
    cfgB.authority = Opt.some(
      AuthorityPolicy(
        instance: CaInstance, evaluationDeadline: initDuration(seconds = 60)
      )
    )
    cfgB.facts = factsB
    cfgB.remote = Opt.some(
      RemoteSetup(
        listeners: @[
          LogosNSRuntimeControlRemoteListenerRecord(
            address: tlsAt(portB), enabled: true, runtime_control_enabled: true
          )
        ],
        driver: supB.driver,
        facades: bFacades,
      )
    )
    let rtB = newEngine(cfgB)
    let rsrcB = newRemoteSrc(
      rtB,
      supB,
      partyB.id,
      @[partyA.id, partyC.id],
      refreshCapMs = chainRefreshCapMs,
      openTimeoutMs = chainOpenTimeoutMs,
    )
    rtB.remoteSrc = rsrcB
    rtB.remoteSrcHooks = makeRemoteSrcHooks()
    let rrcB = newRemoteRc(rtB, supB, snapB)
    supB.startListener(addressKey(tlsAt(portB)), "127.0.0.1", portB).tryGet
    for fc in bFacades:
      if fc.started:
        let t0 = getMonoTime()
        let runRes = supB.startFacadeProc(fc.provider, fc.target.runtimeInstanceId)
        let startMs = (getMonoTime() - t0).inMilliseconds
        if startMs >= 1_000:
          # how near the target's start came to its bound (G1200's process
          # start timeout, 10 s by default)
          echo "  facade ", fc.provider, " started after ", startMs, " ms"
        doAssert runRes.isOk, fc.provider & " did not start: " & runRes.error.message
        let act = rtB.activateConfiguredFacade(fc.provider, runRes.get)
        doAssert act.isOk, fc.provider & " was not activated: " & act.error.message
    discard rtB.create(caRec, CaInstance).tryGet
    doAssert rtB.start(CaInstance).tryGet.state == msReady
    let bAdminSlot = chainClientCount
    discard rtB.create(
      ModuleRecord(module: ClientModule, strategy: stDirectStatic, binding: "chclient"),
      "b-admin",
    ).tryGet
    doAssert rtB.start("b-admin").tryGet.state == msReady
    let bAdminRc = chainClients[bAdminSlot].rc
    for fp in ["fac-to-c", "fac-stopped"]:
      let expB = encode(
        LogosNSRuntimeControlSetProviderExportRequest(
          `export`: LogosNSRuntimeControlProviderExportRecord(
            listener: tlsAt(portB),
            provider: rc_types.LogosNSRuntimeModuleProviderAddress(provider: fp),
            enabled: true,
          )
        )
      ).tryGet
      doAssert rcCall(bAdminRc, "set_provider_export", expB).code == ecOk

    # --- Runtime A (consumer Runtime, enrolls B and C, facade pointing to B's fac-to-c) ---
    let dirA = w / "rtA"
    createDir(dirA / "state")
    let snapA = snapshotMessage(enrolled([partyB, partyC])).encode.get
    let supA = newRemoteSupervisor(
      rExe,
      dirA,
      snapA,
      RemoteHooks(
        certificate: partyA.cert,
        sign: chainSignHook,
        signData: cast[pointer](partyA.key),
        note: chainNoteHook,
      ),
      endpointDir = s / "rta",
      tls = chainTls,
    )
    let aFac = mkFacadeCfg(
      "fac-via-b", partyB.id, portB, mRoot, Opt.some("fac-to-c"), started = true
    )
    var cfgA = defaultConfig(dirA)
    cfgA.runtimeInstanceId = partyA.id
    cfgA.stateRoot = Opt.some(dirA / "state")
    cfgA.endpointDir = s / "rta"
    cfgA.transport = Opt.some(roomyTransport())
    cfgA.stopDeadline = initDuration(seconds = 10 * Slow)
    cfgA.statics = @[clStatic]
    if withModuleHost:
      cfgA.moduleHost = Opt.some(moduleHostProgram())
      cfgA.moduleHostEnv = @SanitizerEnv
    cfgA.remote = Opt.some(RemoteSetup(driver: supA.driver, facades: @[aFac]))
    let rtA = newEngine(cfgA)
    let rsrcA = newRemoteSrc(
      rtA,
      supA,
      partyA.id,
      @[partyB.id, partyC.id],
      refreshCapMs = chainRefreshCapMs,
      openTimeoutMs = chainOpenTimeoutMs,
    )
    rtA.remoteSrc = rsrcA
    rtA.remoteSrcHooks = makeRemoteSrcHooks()
    let aT0 = getMonoTime()
    let aRun = supA.startFacadeProc(aFac.provider, aFac.target.runtimeInstanceId).tryGet
    let aStartMs = (getMonoTime() - aT0).inMilliseconds
    if aStartMs >= 1_000:
      echo "  facade ", aFac.provider, " started after ", aStartMs, " ms"
    let aAct = rtA.activateConfiguredFacade(aFac.provider, aRun)
    doAssert aAct.isOk, aFac.provider & " was not activated: " & aAct.error.message
    let aSlot = chainClientCount
    discard rtA.create(
      ModuleRecord(module: ClientModule, strategy: stDirectStatic, binding: "chclient"),
      "c1",
    ).tryGet
    doAssert rtA.start("c1").tryGet.state == msReady
    var aRc2: ptr LogosRuntimeControlBinding
    if hideFrom.len > 0:
      let slot = chainClientCount
      discard rtA.create(
        ModuleRecord(
          module: ClientModule, strategy: stDirectStatic, binding: "chclient"
        ),
        hideFrom,
      ).tryGet
      doAssert rtA.start(hideFrom).tryGet.state == msReady
      aRc2 = chainClients[slot].rc

    Chain3(
      rtA: rtA,
      rtB: rtB,
      rtC: rtC,
      supA: supA,
      supB: supB,
      supC: supC,
      rrcB: rrcB,
      rrcC: rrcC,
      rsrcA: rsrcA,
      rsrcB: rsrcB,
      factsB: factsB,
      factsC: factsC,
      caDirB: dirB / "state" / "ca",
      caDirC: dirC / "state" / "ca",
      portB: portB,
      portC: portC,
      meterPC: meterPC,
      aRc: chainClients[aSlot].rc,
      aRc2: aRc2,
      bAdminRc: bAdminRc,
      meterRoot: mRoot,
      rcRoot: rcRoot,
      meterSchema: mSchema,
    )

  proc finish(c: Chain3) =
    if c == nil:
      return
    c.rtA.shutdown()
    stopRemoteSrc(c.rsrcA)
    stopRemote(c.supA, nil)
    discard c.rtA.close(initDuration(seconds = 10 * Slow))
    freeRemoteSrc(c.rsrcA)
    freeRemote(c.supA, nil)
    c.rtB.shutdown()
    stopRemoteSrc(c.rsrcB)
    stopRemote(c.supB, c.rrcB)
    discard c.rtB.close(initDuration(seconds = 10 * Slow))
    freeRemoteSrc(c.rsrcB)
    freeRemote(c.supB, c.rrcB)
    unwireAuthority(c.caDirB)
    freeSharedFacts(c.factsB)
    c.rtC.shutdown()
    stopRemote(c.supC, c.rrcC)
    discard c.rtC.close(initDuration(seconds = 10 * Slow))
    freeRemote(c.supC, c.rrcC)
    unwireAuthority(c.caDirC)
    freeSharedFacts(c.factsC)

  suite "run.remote_continuations: honest 3-Runtime chain (G356, TXT-0182..0188)":
    test "[RUN-0554] [RUN-0560] [RUN-1310] [RUN-1321] [RUN-1322] [RUN-1167] [TXT-0182] [TXT-0183] [TXT-0184] [TXT-0185] [TXT-0186] [TXT-0187] [TXT-0188] [IMPL-DECISION G356] transparent continuation resolution, final-provider independence, hosted materialization, and connect_remote pass-through":
      let (w, s) = nextCaseDir()
      let ch = newChain3(w, s, withModuleHost = true)
      defer:
        ch.finish()

      # 1) [RUN-0560, RUN-0561, TXT-0188] connect_remote to B returns continuation for exported
      #    started facade ONLY (never unexported or stopped), and module can follow it to C!
      var rbB: LogosRuntimeControlBinding
      require connectRem(ch.aRc, partyB.id, ch.portB, ch.rcRoot, rbB).code == ecOk
      defer:
        rbB.vtable.release(addr rbB)

      # Unexported facade is hidden (RUN-0560)
      check establishReq(addr rbB, "b-unexp", ch.meterRoot, Opt.some("fac-unexp")).code !=
        ecOk
      # Stopped exported facade is not ready / returns no continuation (RUN-0560)
      check establishReq(addr rbB, "b-stop", ch.meterRoot, Opt.some("fac-stopped")).code !=
        ecOk

      # Exported started facade returns exact continuation (RUN-0560, RUN-0561, TXT-0188)
      let bCont = establishReq(addr rbB, "b-exp", ch.meterRoot, Opt.some("fac-to-c"))
      require bCont.code == ecOk
      check bCont.resp.routes.len == 0
      require bCont.resp.continuations.len == 1
      let cont = bCont.resp.continuations[0]
      check cont.provider.runtime_instance_id == Opt.some(partyB.id)
      check cont.provider.provider == "fac-to-c"
      check cont.target.runtime.runtime_instance_id == Opt.some(partyC.id)
      check cont.target.provider == Opt.some(ch.meterPC)

      # [TXT-0188] Module follows continuation manually through connect_remote to C!
      var rbC: LogosRuntimeControlBinding
      require connectRem(ch.aRc, partyC.id, ch.portC, ch.rcRoot, rbC).code == ecOk
      defer:
        rbC.vtable.release(addr rbC)
      let cMan = establishReq(addr rbC, "c-man", ch.meterRoot, cont.target.provider)
      require cMan.code == ecOk
      require cMan.resp.routes.len == 1
      var hMan: LogosRouteHandle
      require materializeOn(
        addr rbC, cMan.resp.routes[0].route, ch.meterRoot, ch.meterSchema, hMan
      ).code == ecOk
      let rMan =
        callRoute(addr hMan, "read", encode(MeterReadRequest(channel: 5)).tryGet)
      require rMan.code == ecOk
      check MeterReadResponse.decode(rMan.bytes).tryGet.reading.value == 50
      hMan.vtable.release(addr hMan)

      # 2) [RUN-0554, RUN-0941, TXT-0182..0185] Transparent resolution on A's LOCAL RC binding!
      let estA = establishReq(ch.aRc, "a-cont-1", ch.meterRoot, Opt.some("fac-via-b"))
      require estA.code == ecOk
      check estA.resp.continuations.len == 0
      require estA.resp.routes.len == 1
      let rec = estA.resp.routes[0]
      check rec.route != cMan.resp.routes[0].route
        # [RUN-1167] distinct from already-held routes
      check rec.target_provider.runtime_instance_id == Opt.some(partyC.id)
      check rec.target_provider.provider == ch.meterPC
      check rec.invocation.isSome

      # Materialize on A's LOCAL RC binding and invoke C directly (TXT-0185)
      var hDirect: LogosRouteHandle
      require materializeOn(ch.aRc, rec.route, ch.meterRoot, ch.meterSchema, hDirect).code ==
        ecOk
      defer:
        hDirect.vtable.release(addr hDirect)
      let r6 =
        callRoute(addr hDirect, "read", encode(MeterReadRequest(channel: 6)).tryGet)
      require r6.code == ecOk
      check MeterReadResponse.decode(r6.bytes).tryGet.reading.value == 60

      # 3) Hosted consumer on A resolves continuation and materializes on its LOCAL RC binding!
      let stateDir = w / "rtA" / "state" / "hc"
      createDir(stateDir)
      writeFile(stateDir / "probe.cmd", "serve\n")
      let probeRec = ModuleRecord(
        module: "probe_module",
        strategy: stHostedDynamic,
        placement: "process",
        artifact: ArtifactRecord(
          id: "probe", localPath: probeLib, hash: probeDigest, hashSuite: HashSuiteId
        ),
        stateAssignment: Opt.some("hc"),
      )
      discard ch.rtA.create(probeRec, "hc").tryGet
      require ch.rtA.start("hc").tryGet.state == msReady
      var pc = ProbeClient(dir: stateDir)
      let hcEstReq = encode(
        LogosNSRuntimeControlEstablishRouteRequest(
          request_key: "hc-cont-1",
          contract: SchemaCommitment(schema_root: @(ch.meterRoot)),
          cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
            kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
          ),
          provider: Opt.some(
            rc_types.LogosNSRuntimeModuleProviderAddress(provider: "fac-via-b")
          ),
          access: LogosNSRuntimeControlRouteAccess(),
        )
      ).tryGet
      let hcEstOut = pc.run("rc establish_route " & hexOf(hcEstReq))
      require probeCode(hcEstOut) == ecOk
      let hcResp = LogosNSRuntimeControlEstablishRouteResponse.decode(
        unhexOf(probeValue(hcEstOut))
      ).tryGet
      require hcResp.routes.len == 1
      check hcResp.routes[0].target_provider.runtime_instance_id == Opt.some(partyC.id)
      require probeCode(
        pc.run(
          "materialize 0 " & hcResp.routes[0].route & " " & hexOf(ch.meterRoot) & " " &
            hexOf(ch.meterSchema)
        )
      ) == ecOk
      let hcCall =
        pc.run("call 0 read " & hexOf(encode(MeterReadRequest(channel: 8)).tryGet))
      require probeCode(hcCall) == ecOk
      check MeterReadResponse.decode(unhexOf(probeValue(hcCall))).tryGet.reading.value ==
        80
      check probeCode(pc.run("release 0")) == ecOk
      check ch.rtA.stop("hc").tryGet.state == msUnloaded

      # 4) [TXT-0186, TXT-0187] Stopping/withdrawing intermediate facades on BOTH B and A
      #    MUST NOT terminate the already-established continuation route A -> C!
      let stopFacB = encode(
        LogosNSRuntimeControlStopModuleRequest(
          module: MeterModule,
          provider:
            Opt.some(rc_types.LogosNSRuntimeModuleProviderAddress(provider: "fac-to-c")),
        )
      ).tryGet
      require rcCall(ch.bAdminRc, "stop_module", stopFacB).code == ecOk
      let stopFacA = encode(
        LogosNSRuntimeControlStopModuleRequest(
          module: MeterModule,
          provider: Opt.some(
            rc_types.LogosNSRuntimeModuleProviderAddress(provider: "fac-via-b")
          ),
        )
      ).tryGet
      require rcCall(ch.aRc, "stop_module", stopFacA).code == ecOk

      # Route to C STILL works, renews, and closes directly with C!
      let r11 =
        callRoute(addr hDirect, "read", encode(MeterReadRequest(channel: 11)).tryGet)
      require r11.code == ecOk
      check MeterReadResponse.decode(r11.bytes).tryGet.reading.value == 110
      let renC = rcCall(
        ch.aRc,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            route: rec.route, request_key: "ren-c1"
          )
        ).tryGet,
      )
      check renC.code == ecOk
      let clsC = rcCall(
        ch.aRc,
        "close_route",
        encode(LogosNSRuntimeControlCloseRouteRequest(route: rec.route)).tryGet,
      )
      check clsC.code == ecOk

    test "[RUN-0560] a forwarded consumer gets a continuation only for an exported facade that the Authority discloses to it: an unexported facade answers as an unknown one, and a hidden one as NOT_AUTHORISED":
      const
        Discover = LcnApActionKind.Discover
        Establish = LcnApActionKind.Establish_route
      for hidden in [@[Discover, Establish], @[Establish], @[Discover]]:
        checkpoint $hidden
        let (w, s) = nextCaseDir()
        let ch = newChain3(w, s, hideFrom = "c2", hidden = hidden)
        defer:
          ch.finish()
        proc ask(b: ptr LogosRuntimeControlBinding, what: string): auto =
          ## `what`: a provider, "" for none, "all" for every visible one.
          establishReq(
            b,
            "k-" & what,
            ch.meterRoot,
            (if what in ["", "all"]: Opt.none(string)
            else: Opt.some(what)),
            allRuntime = what == "all",
          )

        var b1, b2: LogosRuntimeControlBinding
        require connectRem(ch.aRc, partyB.id, ch.portB, ch.rcRoot, b1).code == ecOk
        defer:
          b1.vtable.release(addr b1)
        require connectRem(ch.aRc2, partyB.id, ch.portB, ch.rcRoot, b2).code == ecOk
        defer:
          b2.vtable.release(addr b2)
        for what in ["fac-to-c", "", "all"]:
          checkpoint "disclosed, " & what
          let r = ask(addr b1, what)
          check r.code == ecOk
          check r.resp.routes.len == 0
          require r.resp.continuations.len == 1
          check r.resp.continuations[0].provider.provider == "fac-to-c"
        # Not exported, or stopped: no more than an unknown provider's answer.
        let unknown = ask(addr b1, "fac-none")
        check unknown.code == ecNotReady
        for what in ["fac-unexp", "fac-stopped"]:
          checkpoint "undisclosed, " & what
          let r = ask(addr b1, what)
          check r.code == unknown.code
          check r.msg == unknown.msg
        # Hidden from this consumer of the same Runtime. A single request needs
        # no `discover` beside its route's decision [SPEC CA l.260].
        for what in (if Establish in hidden: @["fac-to-c", "", "all"]
        else: @["all"]):
          checkpoint "hidden, " & what
          let r = ask(addr b2, what)
          check r.code == ecNotAuthorised
          check r.resp.continuations.len == 0
          check "fac-to-c" notin r.msg and partyC.id notin r.msg
        if Discover in hidden:
          # [SPEC RUNTIME l.3053, l.3060] Without a `discover` allow there is no
          # answer that tells an unexported facade from an unknown one.
          for what in ["fac-none", "fac-unexp"]:
            checkpoint "no discover, " & what
            check ask(addr b2, what).code == ecNotAuthorised

  suite "run.remote_continuations: cycles, hop bounds, enrollment and route-ID collisions":
    test "[RUN-0562] continuation cycle and max_continuation_hops exhaustion fail resolution":
      let (w, s) = nextCaseDir()
      let (mRoot, _) = meterContract()
      let portCycB = freePort()
      let portCycC = freePort()
      # Wait: scripted targets allocate their own port, so use 2-hop chain + self-cycle:
      # Self/1-hop cycle: B returns continuation back to (B, "fac-cyc-b") which is already visited!
      var tB: ScriptedTarget
      let tC = startScriptedTarget(
        ScriptConfig(
          server: partyC,
          client: partyA,
          mode: smContinuation,
          providerName: MeterModule,
          providerRoot: mRoot,
          contRuntimeId: partyB.id,
          contPort: portCycB,
          contProvider: "fac-cyc-b",
          contFacadeProvider: "fac-cyc-c",
        )
      )
      defer:
        stopScriptedTarget(tC)
      # T1 (partyB) -> T2 (partyC, "fac-cyc-c") -> partyB ("fac-cyc-b", already in visited!)
      tB = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smContinuation,
          providerName: MeterModule,
          providerRoot: mRoot,
          contRuntimeId: partyC.id,
          contPort: tC.port,
          contProvider: "fac-cyc-c",
          contFacadeProvider: "fac-cyc-b",
        )
      )
      defer:
        stopScriptedTarget(tB)

      # Hop-bound exhaustion: maxContinuationHops = 2; T_hop1 -> T_hop2 -> T_hop3 -> T_hop4 (needs 3 hops!)
      let tHop3 = startScriptedTarget(
        ScriptConfig(
          server: partyC,
          client: partyA,
          mode: smContinuation,
          providerName: MeterModule,
          providerRoot: mRoot,
          contRuntimeId: partyC.id,
          contPort: portCycC,
          contProvider: "fac-hop4",
          contFacadeProvider: "fac-hop3",
        )
      )
      defer:
        stopScriptedTarget(tHop3)
      let tHop2 = startScriptedTarget(
        ScriptConfig(
          server: partyC,
          client: partyA,
          mode: smContinuation,
          providerName: MeterModule,
          providerRoot: mRoot,
          contRuntimeId: partyC.id,
          contPort: tHop3.port,
          contProvider: "fac-hop3",
          contFacadeProvider: "fac-hop2",
        )
      )
      defer:
        stopScriptedTarget(tHop2)
      let tHop1 = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smContinuation,
          providerName: MeterModule,
          providerRoot: mRoot,
          contRuntimeId: partyC.id,
          contPort: tHop2.port,
          contProvider: "fac-hop2",
          contFacadeProvider: "fac-hop1",
        )
      )
      defer:
        stopScriptedTarget(tHop1)

      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          srcEnrolled: @[partyB, partyC],
          srcMaxContinuationHops: 2,
          srcFacades: @[
            mkFacadeCfg(
              "fac-cycle",
              partyB.id,
              tB.port,
              mRoot,
              Opt.some("fac-cyc-b"),
              started = true,
            ),
            mkFacadeCfg(
              "fac-hops",
              partyB.id,
              tHop1.port,
              mRoot,
              Opt.some("fac-hop1"),
              started = true,
            ),
          ],
        ),
      )
      defer:
        p.finish()

      # Cycle detected -> NOT_READY (RUN-0562)
      let cycRes = establishReq(p.c1Rc, "k-cyc", mRoot, Opt.some("fac-cycle"))
      check cycRes.code == ecNotReady
      check "cycle" in cycRes.msg

      # Hop limit (1) exceeded -> NOT_READY (RUN-0562)
      let hopRes = establishReq(p.c1Rc, "k-hop", mRoot, Opt.some("fac-hops"))
      check hopRes.code == ecNotReady
      check "hop limit" in hopRes.msg

    test "[RUN-0605] [RUN-0609] [RUN-1176] [IMPL-DECISION G698] a facade whose final provider, behind a continuation, stops is no longer ready":
      let (w, s) = nextCaseDir()
      let ch = newChain3(w, s)
      defer:
        ch.finish()
      require establishReq(ch.aRc, "st-1", ch.meterRoot, Opt.some("fac-via-b")).code ==
        ecOk
      check facadeStatus(ch.aRc, "fac-via-b") ==
        (LogosNSRuntimeControlStateKind.Ready, "")
      require ch.rtC.stop(MeterId).tryGet.state == msUnloaded
      check establishReq(ch.aRc, "st-2", ch.meterRoot, Opt.some("fac-via-b")).code ==
        ecNotReady
      check facadeStatus(ch.aRc, "fac-via-b") ==
        (LogosNSRuntimeControlStateKind.Loaded, "remote-stopped")
      require ch.rtC.start(MeterId).tryGet.state == msReady
      check establishReq(ch.aRc, "st-3", ch.meterRoot, Opt.some("fac-via-b")).code ==
        ecOk
      check facadeStatus(ch.aRc, "fac-via-b") ==
        (LogosNSRuntimeControlStateKind.Ready, "")

    test "[RUN-0605] [RUN-0607] [RUN-0609] [RUN-1058] [RUN-1176] [IMPL-DECISION G698] every failure past a continuation is committed to the facade, with its classification":
      let (w, s) = nextCaseDir()
      let (mRoot, _) = meterContract()
      var otherRoot: Digest
      otherRoot[0] = 0x55'u8
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          srcEnrolled: @[partyB, partyC],
          srcMaxContinuationHops: 1,
          srcFacades: @[mkFacadeCfg("fac-hop", partyB.id, freePort(), mRoot)],
        ),
      )
      defer:
        p.finish()

      var n = 0

      proc refused(
          what: string,
          hop: ScriptConfig,
          code: ErrorCode,
          state: LogosNSRuntimeControlStateKind,
          failure: string,
          next = Opt.none(ScriptConfig),
          closed = 0,
          contacted = true,
      ) =
        ## `hop` is the first target's continuation, to the scripted target
        ## `next` if one is given, which is asked to close `closed` routes, or
        ## which nothing connects to.
        checkpoint(what)
        inc n
        var t2: ScriptedTarget
        var first = hop
        first.server = partyB
        first.client = partyA
        first.mode = smContinuation
        if next.isSome:
          var c = next.get
          c.server = partyC
          c.client = partyA
          c.providerName = MeterModule
          t2 = startScriptedTarget(c)
          first.contRuntimeId = partyC.id
          first.contPort = t2.port
          first.contProvider = "p-scripted"
        let t1 = startScriptedTarget(first)
        p.src.reconfigureFacadeForTests("fac-hop", partyB.id, t1.port)
        p.src.setReady("fac-hop")
        check facadeStatus(p.c1Rc, "fac-hop") ==
          (LogosNSRuntimeControlStateKind.Ready, "")
        check establishReq(p.c1Rc, "hop-" & $n, mRoot, Opt.some("fac-hop")).code == code
        check facadeStatus(p.c1Rc, "fac-hop") == (state, failure)
        check t2 == nil or t2.closeRequests.load == closed
        check contacted or t2.accepts.load == 0
        stopScriptedTarget(t1)
        stopScriptedTarget(t2)

      const
        Failed = LogosNSRuntimeControlStateKind.Error
        Loaded = LogosNSRuntimeControlStateKind.Loaded
        Ready = LogosNSRuntimeControlStateKind.Ready
      let dead = freePort()
      refused(
        "cycle",
        ScriptConfig(contRuntimeId: partyA.id, contPort: dead, contProvider: "fac-hop"),
        ecNotReady,
        Failed,
        "remote-unreachable",
      )
      refused(
        "unenrolled Runtime",
        ScriptConfig(
          contRuntimeId: "11111111-2222-4333-8444-555555555555",
          contPort: dead,
          contProvider: "p-scripted",
        ),
        ecNotAuthorised,
        Failed,
        "remote-unreachable",
      )
      refused(
        "unsupported address",
        ScriptConfig(
          contRuntimeId: partyC.id,
          contPort: dead,
          contProvider: "p-scripted",
          contQuic: true,
        ),
        ecNotReady,
        Failed,
        "remote-unreachable",
      )
      refused(
        "incomplete target",
        ScriptConfig(contRuntimeId: partyC.id, contPort: dead),
        ecTransport,
        Failed,
        "remote-state-unknown",
      )
      refused(
        "Open Admission address",
        ScriptConfig(contProfile: RemoteOpenTlsTcp),
        ecTransport,
        Failed,
        "remote-state-unknown",
        Opt.some(ScriptConfig(mode: smOkRc, providerRoot: mRoot)),
        contacted = false,
      )
      refused(
        "no connection",
        ScriptConfig(
          contRuntimeId: partyC.id, contPort: dead, contProvider: "p-scripted"
        ),
        ecNotReady,
        Failed,
        "remote-unreachable",
      )
      refused(
        "hop limit",
        ScriptConfig(),
        ecNotReady,
        Failed,
        "remote-unreachable",
        Opt.some(
          ScriptConfig(
            mode: smContinuation,
            contRuntimeId: partyC.id,
            contPort: dead,
            contProvider: "p-scripted-2",
          )
        ),
      )
      refused(
        "no answer",
        ScriptConfig(),
        ecNotReady,
        Failed,
        "remote-state-unknown",
        Opt.some(ScriptConfig(mode: smUnresponsiveRc)),
      )
      refused(
        "provider not ready",
        ScriptConfig(),
        ecNotReady,
        Loaded,
        "remote-not-ready",
        Opt.some(
          ScriptConfig(mode: smNotReadyState, providerRoot: mRoot, moduleState: Loaded)
        ),
      )
      refused(
        "provider failed",
        ScriptConfig(),
        ecNotReady,
        Failed,
        "remote-failed",
        Opt.some(
          ScriptConfig(mode: smNotReadyState, providerRoot: mRoot, moduleState: Failed)
        ),
      )
      refused(
        "another contract",
        ScriptConfig(),
        ecNotReady,
        Failed,
        "contract-mismatch",
        Opt.some(ScriptConfig(mode: smOkRc, providerRoot: otherRoot)),
        closed = 1,
      )
      refused(
        "another surface",
        ScriptConfig(),
        ecNotReady,
        Failed,
        "contract-mismatch",
        Opt.some(ScriptConfig(mode: smOkRc, providerRoot: mRoot, badSurface: true)),
        closed = 1,
      )
      refused(
        "a descriptor of another Runtime",
        ScriptConfig(),
        ecTransport,
        Failed,
        "remote-state-unknown",
        Opt.some(
          ScriptConfig(
            mode: smBadDescWrongRuntime, providerRoot: mRoot, wrongRuntimeId: partyB.id
          )
        ),
        closed = 1,
      )
      refused(
        "neither a route nor a continuation",
        ScriptConfig(),
        ecNotReady,
        Loaded,
        "remote-not-ready",
        Opt.some(ScriptConfig(mode: smNoResult)),
      )
      # [IMPL-DECISION G697] A refusal of this consumer is its own.
      refused(
        "consumer denied",
        ScriptConfig(),
        ecNotAuthorised,
        Ready,
        "",
        Opt.some(
          ScriptConfig(
            mode: smNotReadyState, refusal: ecNotAuthorised, moduleState: Ready
          )
        ),
      )

    test "[SPEC RUNTIME §9.3.13] an establish_route result over a connect_remote binding whose continuation names no provider or an Open Admission address is TRANSPORT_ERROR; one that meets the facade target requirements is the caller's":
      let (w, s) = nextCaseDir()
      let (mRoot, _) = meterContract()
      let p = newRemotePair(
        w, s, partyA, partyB, partyC, PairOpts(srcEnrolled: @[partyB, partyC])
      )
      defer:
        p.finish()
      for (what, provider, profile, code) in [
        ("no provider", "", RemoteTlsTcp, ecTransport),
        ("Open Admission", "p-next", RemoteOpenTlsTcp, ecTransport),
        ("Mutual Runtime Enrollment", "p-next", RemoteTlsTcp, ecOk),
      ]:
        checkpoint what
        let t = startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smContinuation,
            providerName: MeterModule,
            providerRoot: mRoot,
            contRuntimeId: partyC.id,
            contPort: freePort(),
            contProvider: provider,
            contProfile: profile,
          )
        )
        defer:
          stopScriptedTarget(t)
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, t.port, p.rcRoot, rb).code == ecOk
        defer:
          rb.vtable.release(addr rb)
        let est = establishReq(addr rb, "k-" & profile & provider, mRoot)
        check est.code == code
        check est.resp.continuations.len == (if code == ecOk: 1 else: 0)

    test "[RUN-0529] [RUN-1175] [IMPL-DECISION G698] after two continuations a facade keeps its own target's provider, and never another than the configured one":
      let (w, s) = nextCaseDir()
      let (mRoot, _) = meterContract()

      proc target(
          server: Party, mode: ScriptMode, names = "", next: ScriptedTarget = nil
      ): ScriptedTarget =
        ## Continues to `next`'s provider "p-next" from its own provider `names`.
        startScriptedTarget(
          ScriptConfig(
            server: server,
            client: partyA,
            mode: mode,
            providerName: MeterModule,
            providerRoot: mRoot,
            contFacadeProvider: names,
            contRuntimeId: (if server.id == partyB.id: partyC.id else: partyB.id),
            contPort: (if next == nil: 0'u16 else: next.port),
            contProvider: (if next == nil: "" else: "p-next-" & server.id),
          )
        )

      # The facade's target B continues to C, and C to a provider of B.
      let t3 = target(partyB, smOkRc)
      defer:
        stopScriptedTarget(t3)
      let t2 = target(partyC, smContinuation, "fac-c", t3)
      defer:
        stopScriptedTarget(t2)
      let t1 = target(partyB, smContinuation, "fac-b", t2)
      defer:
        stopScriptedTarget(t1)
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          srcEnrolled: @[partyB, partyC],
          srcFacades: @[
            mkFacadeCfg("fac-learns", partyB.id, t1.port, mRoot),
            mkFacadeCfg("fac-told", partyB.id, t1.port, mRoot, Opt.some("fac-b-told")),
          ],
        ),
      )
      defer:
        p.finish()

      check remoteProviderOf(p.c1Rc, "fac-learns").isNone
      for (key, selector) in [("two-1", ""), ("two-2", "fac-b")]:
        let est = establishReq(p.c1Rc, key, mRoot, Opt.some("fac-learns"))
        require est.code == ecOk
        check est.resp.routes[0].target_provider.runtime_instance_id ==
          Opt.some(partyB.id)
        check remoteProviderOf(p.c1Rc, "fac-learns") == Opt.some("fac-b")
        let seen = t1.seenEstablishes()
        require seen.len == 1
        check seen[0].provider == selector
        check t2.seenEstablishes().len == 1
      for key in ["two-3", "two-4"]:
        require establishReq(p.c1Rc, key, mRoot, Opt.some("fac-told")).code == ecOk
        check remoteProviderOf(p.c1Rc, "fac-told") == Opt.some("fac-b-told")
        let seen = t1.seenEstablishes()
        require seen.len == 1
        check seen[0].provider == "fac-b-told"

    test "[RUN-0868] a changed address served by another enrolled Runtime is refused at the handshake, and the established route is never taken there":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let (mRoot, _) = meterContract()
      let other = startScriptedTarget(
        ScriptConfig(
          server: partyC,
          client: partyA,
          mode: smGoodDescRejectSession,
          providerName: MeterModule,
          providerRoot: mRoot,
        )
      )
      defer:
        stopScriptedTarget(other)
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          srcEnrolled: @[partyB, partyC],
          srcFacades: @[mkFacadeCfg("fac-moved", partyB.id, dstPort, mRoot)],
        ),
      )
      defer:
        p.finish()
      let est = establishReq(p.c1Rc, "k1", mRoot, Opt.some("fac-moved"))
      require est.code == ecOk
      var h: LogosRouteHandle
      require materializeOn(p.c1Rc, est.resp.routes[0].route, mRoot, p.meterSchema, h).code ==
        ecOk
      defer:
        h.vtable.release(addr h)
      # The same target Runtime, at an address that another one serves.
      p.src.reconfigureFacadeForTests("fac-moved", partyB.id, other.port)
      let r = callRoute(addr h, "read", encode(MeterReadRequest(channel: 4)).tryGet)
      require r.code == ecOk
      check MeterReadResponse.decode(r.bytes).tryGet.reading.value == 40
      let after = establishReq(p.c1Rc, "k2", mRoot, Opt.some("fac-moved"))
      check after.code == ecNotAuthorised
      check after.resp.routes.len == 0
      # The facade's remote state could not be validated, so its route has failed
      # [SPEC RUNTIME l.3194]; neither went to the other Runtime.
      check callRoute(addr h, "read", encode(MeterReadRequest(channel: 4)).tryGet).code ==
        ecNotReady
      check other.hellos.load == 0
      check other.ticketOffers.load == 0

    test "[RUN-0868] [RUN-0936] [RUN-0937] unenrolled continuation target is refused and routing updates never retarget established routes":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let (mRoot, _) = meterContract()
      let tUnenrolled = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smContinuation,
          providerName: MeterModule,
          providerRoot: mRoot,
          contRuntimeId: partyC.id, # NOT enrolled in src!
          contPort: dstPort,
          contProvider: "p-untrusted",
        )
      )
      defer:
        stopScriptedTarget(tUnenrolled)

      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          srcEnrolled: @[partyB], # partyC is NOT enrolled!
          srcFacades: @[
            mkFacadeCfg(
              "fac-untrusted", partyB.id, tUnenrolled.port, mRoot, started = true
            ),
            mkFacadeCfg("fac-retarget", partyB.id, dstPort, mRoot, started = true),
          ],
        ),
      )
      defer:
        p.finish()

      # [RUN-0868, RUN-0937] Continuation to unenrolled Runtime C refused with NOT_AUTHORISED
      let unRes = establishReq(p.c1Rc, "k-unenr", mRoot, Opt.some("fac-untrusted"))
      check unRes.code == ecNotAuthorised

      # Establish a valid route through fac-retarget to B
      let est = establishReq(p.c1Rc, "k-rt1", mRoot, Opt.some("fac-retarget"))
      require est.code == ecOk
      var h: LogosRouteHandle
      require materializeOn(p.c1Rc, est.resp.routes[0].route, mRoot, p.meterSchema, h).code ==
        ecOk
      defer:
        h.vtable.release(addr h)
      let r1 = callRoute(addr h, "read", encode(MeterReadRequest(channel: 3)).tryGet)
      require r1.code == ecOk
      check MeterReadResponse.decode(r1.bytes).tryGet.reading.value == 30

      # [RUN-0868, RUN-0936, RUN-0937] Reconfigure fac-retarget to unenrolled partyC:
      # 1) Already-established route to B is NOT retargeted!
      # 2) Subsequent acquisition authenticates the new target and fails NOT_AUTHORISED!
      p.src.reconfigureFacadeForTests("fac-retarget", partyC.id, dstPort)
      let r2 = callRoute(addr h, "read", encode(MeterReadRequest(channel: 4)).tryGet)
      require r2.code == ecOk
      check MeterReadResponse.decode(r2.bytes).tryGet.reading.value == 40
      let estAfter = establishReq(p.c1Rc, "k-rt2", mRoot, Opt.some("fac-retarget"))
      check estAfter.code == ecNotAuthorised

    test "[RUN-1167] [IMPL-DECISION G698] a route-ID collision with an existing local or remote route fails that resolution with TRANSPORT_ERROR, is an omission from an all-runtime-visible request, and leaves no route open at its Runtime":
      let (w, s) = nextCaseDir()
      let (mRoot, _) = meterContract()

      # First establish a local route on src to learn its exact route id (route-1),
      # or pre-pick a deterministic remote route id returned by scriptedtarget!
      let t1 = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smOkRc,
          providerName: MeterModule,
          providerRoot: mRoot,
          routeId: "route-colliding-42",
        )
      )
      defer:
        stopScriptedTarget(t1)
      let t2 = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smOkRc,
          providerName: MeterModule,
          providerRoot: mRoot,
          routeId: "route-colliding-42",
        )
      )
      defer:
        stopScriptedTarget(t2)
      let t3 = startScriptedTarget(
        ScriptConfig(
          server: partyC,
          client: partyA,
          mode: smOkRc,
          providerName: MeterModule,
          providerRoot: mRoot,
          routeId: "route-colliding-42",
        )
      )
      defer:
        stopScriptedTarget(t3)

      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          srcEnrolled: @[partyB, partyC],
          srcWithLocalMeter: true,
          srcFacades: @[
            mkFacadeCfg("fac-r1", partyB.id, t1.port, mRoot, started = true),
            mkFacadeCfg("fac-r2", partyB.id, t2.port, mRoot, started = true),
            mkFacadeCfg("fac-r3", partyC.id, t3.port, mRoot, started = true),
          ],
        ),
      )
      defer:
        p.finish()

      # 1) Establish route-colliding-42 through fac-r1
      let first = establishReq(p.c1Rc, "k-col-1", mRoot, Opt.some("fac-r1"))
      require first.code == ecOk
      require first.resp.routes.len == 1
      check first.resp.routes[0].route == "route-colliding-42"

      # 2) [RUN-1167] Single resolution through fac-r2 returning the SAME route id -> TRANSPORT_ERROR
      let dupSingle = establishReq(p.c1Rc, "k-col-2", mRoot, Opt.some("fac-r2"))
      check dupSingle.code == ecTransport
      check dupSingle.resp.routes.len == 0

      # The same identifier at the same Runtime may be the route c1 holds: kept.
      check t2.closeRequests.load == 0

      # 3) [SPEC RUNTIME l.3029] An all-runtime-visible request follows its
      # omission and `partial` rules: the local provider's route is returned.
      let dupAll = establishReq(p.c1Rc, "k-col-3", mRoot, allRuntime = true)
      require dupAll.code == ecOk
      check dupAll.resp.partial
      require dupAll.resp.routes.len == 1
      check dupAll.resp.routes[0].target_provider.provider == p.localMeterP
      check t1.closeRequests.load == 0
      check t2.closeRequests.load == 0
      # Another Runtime's route of that identifier is nobody's: closed there.
      check t3.closeRequests.load == 1

      # 4) Collision with a LOCAL route id held by c1 -> TRANSPORT_ERROR
      let loc = establishReq(p.c1Rc, "k-loc-1", mRoot, Opt.some(p.localMeterP))
      require loc.code == ecOk
      require loc.resp.routes.len == 1
      let localRouteId = loc.resp.routes[0].route

      let tLocDup = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smOkRc,
          providerName: MeterModule,
          providerRoot: mRoot,
          routeId: localRouteId,
        )
      )
      defer:
        stopScriptedTarget(tLocDup)
      # Point fac-r2 to tLocDup via reconfigureFacadeForTests and verify local route-ID collision!
      p.src.reconfigureFacadeForTests("fac-r2", partyB.id, tLocDup.port)
      let dupLocal = establishReq(p.c1Rc, "k-col-4", mRoot, Opt.some("fac-r2"))
      check dupLocal.code == ecTransport
      check dupLocal.resp.routes.len == 0
      check tLocDup.closeRequests.load == 1

  for p in [partyA, partyB, partyC]:
    p.free()
