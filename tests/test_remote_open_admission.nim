## End-to-end Open Admission over PQ TLS 1.3 (`logos.remote.open.tls-tcp`,
## Phase 3D; RUNTIME §9.3.9; TRANSPORT §2.1, §3.1, §8.4.3; CA §3.6, §3.7, §8;
## PLAN-C1..PLAN-C5).
##
## Covers:
## 1. Full E2E Open Admission (same listener and separate Control vs Invocation
##    listeners exercising cross-process `LcnRchExportKey`/`LcnRchExportedKey`),
##    no client certificate, `LOGOS_CALLER_ADMISSION`
##    delivery, Call Evidence `admission_reference` consumer, `SessionRenewal`
##    (10/11), and `close_route`.
## 2. PLAN-C5 transport guards: 8 KiB pre-Hello first-frame cap (rejected before
##    reading payload), ALPN `"logos.remote.open.tls-tcp"` separation, and
##    continuous server `notAfter` expiry.
## 3. PLAN-C2 consumer check: rejects `share_control_connection: true` on
##    `logos.remote.open.tls-tcp` (while accepting `false`).
## 4. PLAN-C3 two-connection exporter proof before one-time ticket redemption:
##    corrupted proof fails with uniform `NOT_AUTHORISED` (no message/detail)
##    WITHOUT consuming the ticket; valid proof redeems the exact same ticket!
## 5. Uniform `NOT_AUTHORISED` (no message/detail) for non-opting provider
##    (`accepts_admission_reference == false`), denied `admission_scope`, and
##    concurrency/association limit; restricted Control surface (`get_self`,
##    `list_modules`, `describe_provider`, RC `subscribe`, `all-runtime-visible`,
##    wrong provider).
## 6. PLAN-C4 association sharing, conflicting-address `NOT_READY` with 0 network
##    accepts, Control keepalive after binding release, a CA §8 policy re-evaluation
##    that gives the admission its own new end, and exact revocation causes
##    (`authority-expired`, `export-disabled`, `listener-disabled`,
##    `authority-revoked`).

when defined(posix) or defined(windows):
  import
    std/[
      algorithm, atomics, locks, monotimes, os, sequtils, strutils, times, typedthreads
    ]
  when defined(posix):
    import chronos/selectors2
  elif defined(windows):
    import ../src/logos_core/transport/io/watch
  import chronos
  import unittest2
  import results
  import logos_sdk_common/abi/types
  from logos_sdk_common/base/clock as clocks import nil
  import logos_sdk_common/cbor
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/hash/hashinput
  import logos_sdk_common/iface/[accept, outcome, surface]
  from logos_sdk_common/pins import HashSuiteId
  import logos_sdk_common/testing/[repopaths, specdata]
  import logos_sdk/testing/generated/[meter_module_calls, meter_module_types]
  import logos_sdk/testing/fixtures/meter_impl
  import ../src/logos_core/authority/[facts, policy_types, provider, state_types]
  from ../src/logos_core/authority/writer import holdAuthorityWritesForTests
  from ../src/logos_core/authority/logos_capability_authority_types as ca_types import
    nil
  import ../src/logos_core/remote/carrier
  import
    ../src/logos_core/runtime/[
      authscopes, authz, bindings, engine, plumbing, rcaddress, remoterc, remoterecords,
      remotesrc, remotesup,
    ]
  import
    ../src/logos_core/transport/[envelope, framing, hello, limits, openproof, session]
  from ../src/logos_core/directstatic import InProcessRemote
  import ../src/logos_core/transport/tls
  import ../src/logos_core/transport/tls/stream as tlsstream
  import
    ../src/logos_core/testing/[
      kittree, modulehostbuild, remotebuild, sanitizerenv, shortdir, slowdown,
      tls_fixtures,
    ]
  import
    ./support/[
      heldsession, ownbindings, realend, remotepair, requirelog, rounds, roomytransport,
      runningclock, tcptimes,
    ]
  from ./support/fakeca import
    Verdict, allow, fakeCaRecord, fakeCaRegistration, forget, hanging, hold,
    policyChanged, publish, received, release, resetFake, rule, sawCancel, setScript,
    useClock
  import ./support/freeports
  from ./support/scriptedtarget import rcBoundaryForTarget, sendOkResponse
  from ./support/kitlease import
    KitLease, close, events, look, newKitLease, read, renew, route, told

  const
    SilentMs = 3_000 ## `newOpenPair`'s `srcInProcess`
    OpenMeterId = "open-meter-1"
    OpenMeterModule = "meter_module"

  let
    repo = repoRoot(1)
    work = scratchBase(repo / "build") / "remote-open-admission"
  removeDir(work)
  createDir(work)

  let
    shortBase = makeShortBase("lcnoa", "/c999/dst/logos_remote_12345678.sock")
    partyA = newParty(IdA)
    partyB = newParty(IdB)

  var caseNum = 0

  proc nextCaseDir(): (string, string) =
    inc caseNum
    let w = work / ("c" & $caseNum)
    let s = shortBase / ("c" & $caseNum)
    createDir(w)
    createDir(s)
    (w, s)

  # Direct static provider opting in with `accepts_admission_reference: true` -----------------

  type OpenMeterCtx = object
    invocation: LogosInvocationAccess
    publish: LogosPublishFn
    publishData: pointer

  var
    openMeterLock: Lock
    openMeterCalls: int
    openMeterLastKind: uint32
    openMeterLastRtBuf: array[64, char]
    openMeterLastRtLen: int
    openMeterLastAdmId: array[32, byte]
    openMeterSurfacePtr: ptr UncheckedArray[uint8]
    openMeterSurfaceLen: int
    openMeterHolds: Atomic[bool] ## a read of channel 14 does not return
    openMeterHeld: Atomic[int] ## how many reads of it came
    openMeterTop: Atomic[uint32] ## the highest channel that a read ran on

  initLock(openMeterLock)

  proc resetOpenMeterObs() =
    withLock openMeterLock:
      openMeterCalls = 0
      openMeterTop.store(0)
      openMeterLastKind = 0'u32
      openMeterLastRtLen = 0
      zeroMem(addr openMeterLastAdmId[0], 32)

  proc readOpenMeterObs(): tuple[
    calls: int, kind: uint32, runtime: string, admId: array[32, byte]
  ] =
    withLock openMeterLock:
      result.calls = openMeterCalls
      result.kind = openMeterLastKind
      result.runtime = newString(openMeterLastRtLen)
      if openMeterLastRtLen > 0:
        copyMem(addr result.runtime[0], addr openMeterLastRtBuf[0], openMeterLastRtLen)
      result.admId = openMeterLastAdmId

  proc initOpenMeterSurface() =
    # Take the canonical `meter_module` call surface and add
    # `accepts_admission_reference: true`.
    let syms = meterModuleStaticSymbols()
    type SurfaceFn = proc(outLen: ptr csize_t): ptr uint8 {.cdecl, gcsafe, raises: [].}
    var fn: SurfaceFn = nil
    for (name, p) in syms:
      if name == "logos_meter_module_MODULE_call_surface":
        fn = cast[SurfaceFn](p)
        break
    doAssert fn != nil
    var n: csize_t = 0
    let p = fn(addr n)
    var raw = newSeq[byte](int(n))
    copyMem(addr raw[0], p, int(n))
    var v = decodeCbor(raw).tryGet
    doAssert v.kind == ckMap
    v.entries.add((cbor("accepts_admission_reference"), cbor(true)))
    let enc = encodeCbor(v)
    openMeterSurfaceLen = enc.len
    openMeterSurfacePtr = cast[ptr UncheckedArray[uint8]](allocShared(max(enc.len, 1)))
    if enc.len > 0:
      copyMem(openMeterSurfacePtr, unsafeAddr enc[0], enc.len)

  initOpenMeterSurface()

  proc openMeterName(): cstring {.cdecl, gcsafe, raises: [].} =
    OpenMeterModule

  proc openMeterInit(
      input: ptr LogosModuleInitInput, outCtx: ptr ptr LogosModuleContext
  ): LogosResult {.cdecl, gcsafe, raises: [].} =
    let ctx = createShared(OpenMeterCtx)
    ctx.invocation = input.invocationAccess
    ctx.publish = input.publish
    ctx.publishData = input.publishUserData
    outCtx[] = cast[ptr LogosModuleContext](ctx)
    LogosResult()

  proc openMeterDestroy(ctx: ptr LogosModuleContext) {.cdecl, gcsafe, raises: [].} =
    if ctx != nil:
      freeShared(cast[ptr OpenMeterCtx](ctx))

  proc openMeterCallSurface(
      outLen: ptr csize_t
  ): ptr uint8 {.cdecl, gcsafe, raises: [].} =
    if outLen != nil:
      outLen[] = csize_t(openMeterSurfaceLen)
    cast[ptr uint8](openMeterSurfacePtr)

  proc openMeterFree(
      module: ptr LogosModuleContext, p: pointer
  ) {.cdecl, gcsafe, raises: [].} =
    if p != nil:
      deallocShared(p)

  proc openMeterDispatch(
      module: ptr LogosModuleContext,
      methodName: cstring,
      paramsCbor: ptr UncheckedArray[uint8],
      paramsLen: csize_t,
      outResponseCbor: ptr ptr UncheckedArray[uint8],
      outResponseLen: ptr csize_t,
  ): LogosResult {.cdecl, gcsafe, raises: [].} =
    let ctx = cast[ptr OpenMeterCtx](module)
    if ctx != nil and not ctx.invocation.current.isNil:
      let inv = ctx.invocation.current(ctx.invocation.state)
      if inv != nil and inv.vtable != nil and not inv.vtable.caller.isNil:
        var view: LogosCallerView
        let cr = inv.vtable.caller(inv, addr view)
        if cr.code == 0:
          withLock openMeterLock:
            inc openMeterCalls
            openMeterLastKind = view.kind
            if view.kind == CallerAdmission:
              let rtLen =
                min(int(view.value.admission.targetRuntime.len), openMeterLastRtBuf.len)
              openMeterLastRtLen = rtLen
              if rtLen > 0 and view.value.admission.targetRuntime.data != nil:
                copyMem(
                  addr openMeterLastRtBuf[0],
                  view.value.admission.targetRuntime.data,
                  rtLen,
                )
              openMeterLastAdmId = view.value.admission.admissionId
    if $methodName != "read":
      return LogosResult(code: CErrorCode(ecMethodNotFound))
    var reqBytes = newSeq[byte](int(paramsLen))
    if paramsLen > 0 and paramsCbor != nil:
      copyMem(addr reqBytes[0], paramsCbor, int(paramsLen))
    let req = MeterReadRequest.decode(reqBytes).valueOr:
      return LogosResult(code: CErrorCode(ecInvalidParams))
    withLock openMeterLock:
      openMeterTop.store(max(openMeterTop.load, req.channel))
    if req.channel == 14:
      openMeterHeld.atomicInc
      while openMeterHolds.load:
        sleep(2)
    if req.channel == 15 and ctx != nil and ctx.publish != nil:
      # As the kit's meter does: `meter.changed_event` with value 150.
      let event = encode(MeterChangedEvent(value: 150)).valueOr:
        return LogosResult(code: CErrorCode(ecModule))
      let published = ctx.publish(
        ctx.publishData,
        "meter.changed_event",
        cast[ptr UncheckedArray[uint8]](unsafeAddr event[0]),
        csize_t(event.len),
      )
      if published != 0:
        return LogosResult(code: published)
    let resp = MeterReadResponse(
      label: "open-" & $req.channel,
      reading: MeterReading(value: uint64(req.channel) * 100'u64),
    )
    let enc = encode(resp).valueOr:
      return LogosResult(code: CErrorCode(ecModule))
    let buf = cast[ptr UncheckedArray[uint8]](allocShared(max(enc.len, 1)))
    if enc.len > 0:
      copyMem(buf, unsafeAddr enc[0], enc.len)
    outResponseCbor[] = buf
    outResponseLen[] = csize_t(enc.len)
    LogosResult()

  proc openMeterStaticReg(): StaticRegistration =
    var syms = @[
      ("logos_meter_module_MODULE_name", cast[pointer](openMeterName)),
      ("logos_meter_module_MODULE_init", cast[pointer](openMeterInit)),
      ("logos_meter_module_MODULE_destroy", cast[pointer](openMeterDestroy)),
      ("logos_meter_module_MODULE_call_surface", cast[pointer](openMeterCallSurface)),
      ("logos_meter_module_MODULE_free", cast[pointer](openMeterFree)),
      ("logos_meter_module_MODULE_dispatch", cast[pointer](openMeterDispatch)),
    ]
    for (name, p) in meterModuleStaticSymbols():
      if name == "logos_meter_module_CALL_meter_Read":
        syms.add((name, p))
    checkStaticRegistration("open_meter", syms).tryGet

  proc caRecord(): ModuleRecord =
    ModuleRecord(
      module: AuthorityModule,
      strategy: stDirectStatic,
      binding: AuthorityModule,
      primaryContract: Opt.some(toDigest(caRoots().contract).tryGet),
      stateAssignment: Opt.some("ca"),
    )

  # Common helpers -----------------------------------------------------------------------------

  proc openTlsAt(
      port: uint16, host = "127.0.0.1", profile = RemoteOpenTlsTcp
  ): rc_types.LogosNSRuntimeRemoteListenerAddress =
    rc_types.LogosNSRuntimeRemoteListenerAddress(
      kind:
        rc_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
      arm_logos_NS_runtime_Tls_tcp_runtime_address: rc_types.LogosNSRuntimeTlsTcpRuntimeAddress(
        host: host, port: port, profile: profile
      ),
    )

  proc openApAddr(port: uint16, host = "127.0.0.1"): LcnApRemoteAddress =
    LcnApRemoteAddress(
      kind: LcnApRemoteAddressKind.Tls_tcp,
      arm_Tls_tcp:
        LcnApRemoteAddressARTlsTcpMap(host: host, port: port, profile: RemoteOpenTlsTcp),
    )

  proc openExportRef(
      invPort: uint16, provider: string, host = "127.0.0.1"
  ): rc_types.LogosNSRuntimeExportReference =
    rc_types.LogosNSRuntimeExportReference(
      listener: openTlsAt(invPort, host), provider: provider
    )

  proc openBindingBytes(
      targetRuntime: string,
      ctrlPort, invPort: uint16,
      provider: string,
      host = "127.0.0.1",
  ): seq[byte] =
    ca_types.encode(
      ca_types.LogosNSCapabilityAuthorityRemoteBindingInput(
        runtime_instance_id: targetRuntime,
        address: ca_types.LogosNSRuntimeRemoteListenerAddress(
          kind:
            ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
          arm_logos_NS_runtime_Tls_tcp_runtime_address: ca_types.LogosNSRuntimeTlsTcpRuntimeAddress(
            host: host, port: ctrlPort, profile: RemoteOpenTlsTcp
          ),
        ),
        admission: Opt.some(
          ca_types.LogosNSRuntimeExportReference(
            listener: ca_types.LogosNSRuntimeRemoteListenerAddress(
              kind:
                ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
              arm_logos_NS_runtime_Tls_tcp_runtime_address: ca_types.LogosNSRuntimeTlsTcpRuntimeAddress(
                host: host, port: invPort, profile: RemoteOpenTlsTcp
              ),
            ),
            provider: provider,
          )
        ),
      )
    ).tryGet

  proc openApBinding(
      targetRuntime: string,
      ctrlPort, invPort: uint16,
      provider: string,
      host = "127.0.0.1",
  ): LcnApRemoteBinding =
    LcnApRemoteBinding(
      runtime_instance_id: targetRuntime,
      address: openApAddr(ctrlPort, host),
      admission: Opt.some(
        LcnApExportReference(listener: openApAddr(invPort, host), provider: provider)
      ),
    )

  proc openTrustSnapshot(parties: openArray[Party]): TrustSnapshot =
    ## Trust snapshot trusting `parties` ONLY for `logos.remote.open.tls-tcp`
    ## (NO Mutual Enrollment records).
    var records: seq[TrustRecord]
    for p in parties:
      records.add(
        TrustRecord(
          runtime: p.id,
          profile: TlsOpenTcpProfile,
          revision: 1'u64,
          status: rsActive,
          anchor: p.anchorId,
          spkis: @[p.spki],
        )
      )
    snapshotOf(parties, records)

  proc emptyTrustSnapshot(): TrustSnapshot =
    ## Target Runtime snapshot with ZERO enrolled source Runtimes (proving Open
    ## Admission needs no client enrollment!).
    newTrustSnapshot(7, @[], @[]).tryGet

  proc signHook(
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

  proc noteHook(data: pointer, text: string) {.nimcall, gcsafe, raises: [].} =
    discard

  proc sortApScopes(scopes: var seq[LcnApScope]) =
    var order: seq[(seq[byte], int)]
    for i, s in scopes:
      order.add((encode(s).tryGet, i))
    for i in 0 ..< order.len:
      for j in i + 1 ..< order.len:
        var less = false
        let a = order[j][0]
        let b = order[i][0]
        var decided = false
        for k in 0 ..< min(a.len, b.len):
          if a[k] != b[k]:
            less = a[k] < b[k]
            decided = true
            break
        if not decided:
          less = a.len < b.len
        if less:
          swap(order[i], order[j])
    var sorted = newSeqOfCap[LcnApScope](scopes.len)
    for (_, idx) in order:
      sorted.add(scopes[idx])
    scopes = sorted

  proc sortApRules(rules: var seq[LcnApRule]) =
    var order: seq[(seq[byte], int)]
    for i, r in rules:
      order.add((encode(r).tryGet, i))
    for i in 0 ..< order.len:
      for j in i + 1 ..< order.len:
        var less = false
        let a = order[j][0]
        let b = order[i][0]
        var decided = false
        for k in 0 ..< min(a.len, b.len):
          if a[k] != b[k]:
            less = a[k] < b[k]
            decided = true
            break
        if not decided:
          less = a.len < b.len
        if less:
          swap(order[i], order[j])
    var sorted = newSeqOfCap[LcnApRule](rules.len)
    for (_, idx) in order:
      sorted.add(rules[idx])
    rules = sorted

  proc allProvActions(): seq[LcnApAction] =
    @[
      LcnApAction(kind: LcnApActionKind.Call),
      LcnApAction(kind: LcnApActionKind.Discover),
      LcnApAction(kind: LcnApActionKind.Renew_route),
      LcnApAction(kind: LcnApActionKind.Publish_event),
      LcnApAction(kind: LcnApActionKind.Establish_route),
      LcnApAction(kind: LcnApActionKind.Subscribe_event),
    ]

  proc buildOpenTargetPolicy(
      invPort: uint16,
      meterRoot: Digest,
      exports: seq[string],
      allowAdmission = true,
      allowProviderAccess = true,
      admissionValidityMs = 600_000'u64,
      decisionValidityMs = 600_000'u64,
      publisher = "",
  ): seq[byte] =
    ## `publisher`: the instance that may publish the meter's events.
    var rules: seq[LcnApRule]
    # Local admin rule for dst-admin (set_provider_export, set_remote_listener, etc.)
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
    ]
    sortApScopes(localScopes)
    rules.add(
      LcnApRule(
        kind: LcnApRuleKind.lcn_Ap_allow,
        arm_lcn_Ap_allow: LcnApAllow(subject: LcnApSubject(), scopes: localScopes),
      )
    )
    if allowAdmission:
      var admScopes: seq[LcnApScope]
      for prov in exports:
        admScopes.add(
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_admission,
            arm_lcn_Ap_admission: LcnApAdmission(
              `export`:
                LcnApExportReference(listener: openApAddr(invPort), provider: prov),
              validity_ms: Opt.some(admissionValidityMs),
            ),
          )
        )
      admScopes.add(
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_runtime_control,
          arm_lcn_Ap_runtime_control: LcnApRuntimeControl(),
        )
      )
      sortApScopes(admScopes)
      rules.add(
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_allow,
          arm_lcn_Ap_allow: LcnApAllow(
            subject: LcnApSubject(admission: Opt.some(true)), scopes: admScopes
          ),
        )
      )
    if allowProviderAccess:
      let provScope = LcnApScope(
        kind: LcnApScopeKind.lcn_Ap_provider_access,
        arm_lcn_Ap_provider_access: LcnApProviderAccess(
          contract: LcnApProviderAccessContractChoice(
            kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
            arm_logos_Schema_commitment: SchemaCommitment(schema_root: @meterRoot),
          ),
          actions: allProvActions(),
        ),
      )
      rules.add(
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_allow,
          arm_lcn_Ap_allow: LcnApAllow(
            subject: LcnApSubject(admission: Opt.some(true)),
            scopes: @[provScope],
            commitment: Opt.some(
              LcnApCommitment(
                request: Opt.some("retain-root"), response: Opt.some("retain-root")
              )
            ),
          ),
        )
      )
    if publisher.len > 0:
      rules.add(
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_allow,
          arm_lcn_Ap_allow: LcnApAllow(
            subject: LcnApSubject(instances: Opt.some(@[publisher])),
            scopes: @[
              LcnApScope(
                kind: LcnApScopeKind.lcn_Ap_provider_access,
                arm_lcn_Ap_provider_access: LcnApProviderAccess(
                  contract: LcnApProviderAccessContractChoice(
                    kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
                    arm_logos_Schema_commitment:
                      SchemaCommitment(schema_root: @meterRoot),
                  ),
                  actions: @[LcnApAction(kind: LcnApActionKind.Publish_event)],
                ),
              )
            ],
          ),
        )
      )
    sortApRules(rules)
    let pol = LcnAuthorityPolicy(
      source: "open-target",
      decision_validity_ms: Opt.some(decisionValidityMs),
      rules: rules,
    )
    encode(pol).tryGet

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

  proc nowWallMs(): uint64 =
    let t = getTime()
    uint64(t.toUnix) * 1000'u64 + uint64(t.nanosecond div 1_000_000)

  proc connectOpen(
      rc: ptr LogosRuntimeControlBinding,
      ep: seq[byte],
      rcRoot: Digest,
      outB: var LogosRuntimeControlBinding,
  ): tuple[code: ErrorCode, msg: string] =
    var root = ContractRoot(rcRoot)
    let r = rc.vtable.connectRemote(
      rc,
      cast[ptr UncheckedArray[uint8]](unsafeAddr ep[0]),
      csize_t(ep.len),
      addr root,
      addr outB,
    )
    (ErrorCode(r.code), (if r.message == nil: "" else: $r.message))

  proc callRouteRead(
      rh: ptr LogosRouteHandle, ch: uint32
  ): tuple[code: ErrorCode, label: string, val: uint64] =
    let params = encode(MeterReadRequest(channel: ch)).tryGet
    var outBuf: ptr UncheckedArray[uint8]
    var outLen: csize_t
    let r = rh.vtable.call(
      rh,
      "read",
      cast[ptr UncheckedArray[uint8]](unsafeAddr params[0]),
      csize_t(params.len),
      addr outBuf,
      addr outLen,
    )
    result.code = ErrorCode(r.code)
    if result.code == ecOk and outBuf != nil and outLen > 0:
      var bytes = newSeq[byte](int(outLen))
      copyMem(addr bytes[0], outBuf, int(outLen))
      rh.vtable.releaseResponse(rh, outBuf, outLen)
      let resp = MeterReadResponse.decode(bytes).tryGet
      result.label = resp.label
      result.val = resp.reading.value

  proc failureCodeOf(adminRc: ptr LogosRuntimeControlBinding, routeId: string): string =
    let req = encode(LogosNSRuntimeControlListRoutesRequest()).tryGet
    let r = adminRc.rcCall("list_routes", req)
    if r.code != ecOk:
      return ""
    let lr = LogosNSRuntimeControlListRoutesResponse.decode(r.bytes).valueOr:
      return ""
    for rec in lr.routes:
      if rec.route == routeId and rec.failure.isSome:
        return rec.failure.get.code
    ""

  proc onAuditedRouteEnd(
      code: CErrorCode, userData: pointer
  ) {.cdecl, gcsafe, raises: [].} =
    cast[ptr Atomic[int]](userData)[].store(int(code))

  proc waitUntil(pred: proc(): bool {.gcsafe.}, ms = 5000): bool =
    let dl = getMonoTime() + initDuration(milliseconds = ms * Slow)
    while getMonoTime() < dl:
      if pred():
        return true
      sleep(20)
    pred()

  # Open Admission Pair Fixture ---------------------------------------------------------------

  type
    CapturedRecords = object
      ch: Channel[seq[byte]]

    OpenPair = ref object
      dst, src: plumbing.Engine
      dstSup, srcSup: RemoteSupervisor
      dstRrc: RemoteRc
      srcRsrc: RemoteSrc
      dstFacts, srcFacts: SharedFacts
      dstCaDir, srcCaDir: string
      ctrlPort, invPort: uint16
      meterProv, nonOptProv: string
      rcRoot, meterRoot: Digest
      meterSchema: seq[byte]
      c1Rc, dstAdminRc: ptr LogosRuntimeControlBinding
      captured: ptr CapturedRecords

  proc captureSink(
      data: pointer, index: uint64, bytes: openArray[byte]
  ) {.nimcall, gcsafe, raises: [].} =
    let cap = cast[ptr CapturedRecords](data)
    try:
      cap.ch.send(@bytes)
    except Exception:
      discard

  proc newOpenPair(
      separateListeners = false,
      allowAdmission = true,
      admissionValidityMs = 600_000'u64,
      decisionValidityMs = 600_000'u64,
      openAssocLimit = 0,
      conflictCtrlPort: uint16 = 0,
      extraSrcBindings: seq[LcnApRemoteBinding] = @[],
      exportNonOpting = false,
      dstFakeCa = false,
      srcLimits: proc(l: var EngineLimits) = nil,
      mutualPort: uint16 = 0,
      publisher = "",
      openIdleMs = 0,
      dstAdmissionOff = false,
      srcFakeCa = false,
      withModuleHost = false,
      clock = clocks.systemClock(),
      target = partyB,
      srcInProcess = false,
  ): OpenPair =
    ## `dstFakeCa`: `support/fakeca` as the target's Capability Authority, whose
    ## evaluations a test can hold. `mutualPort`: the target also has a listener
    ## for enrolled Runtimes there, and `partyA` is one. `openIdleMs`: the
    ## target's limit, with a keep-alive probe on each connection every second.
    ## `dstAdmissionOff`: the target starts with Open Admission switched off.
    ## `srcFakeCa`: `support/fakeca` as the source's. `withModuleHost`: the source
    ## hosts modules. `clock`: both engines'. `target`: `partyB`'s Runtime, with
    ## another certificate. `srcInProcess`: the source's ends of its connections are
    ## sockets of this process, and either end finds a peer that no longer answers
    ## after `SilentMs`.
    resetClientSlots()
    resetOpenMeterObs()
    let (w, s) = nextCaseDir()
    let rExe = remoteProgram()
    let rcRoot = rcSchema().root
    let meterSet = acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet
    let meterRoot = meterSet.primary.root
    let mSchema = encodeCbor(schemaResponse(meterSet, meterRoot).tryGet)
    let ctrlPort = freePort()
    let invPort =
      if separateListeners:
        freePort()
      else:
        ctrlPort
    var pairTls = defaultTlsConfig()
    pairTls.handshakeTimeoutMs = 10_000 * Slow
    if openIdleMs > 0 or srcInProcess:
      pairTls.keepAliveIdleMs = 1_000
      pairTls.keepAliveIntervalMs = 1_000
    if srcInProcess:
      pairTls.keepAliveProbes = SilentMs div 1_000 - 1
      pairTls.unacknowledgedMs = SilentMs

    let openMeterStatic = openMeterStaticReg()
    let plainMeterStatic =
      checkStaticRegistration("plain_meter", meterModuleStaticSymbols()).tryGet
    let clientStatic = clientStaticReg()

    # --- Target Runtime B (Open Admission listener(s), ZERO enrolled clients!) ---
    let dstDir = w / "dst"
    createDir(dstDir / "state" / "ca")
    let dstTrust =
      if mutualPort > 0:
        enrolled([partyA])
      else:
        emptyTrustSnapshot()
    let dstSnap = snapshotMessage(dstTrust).encode.get
    let dstHooks = RemoteHooks(
      certificate: target.cert,
      sign: signHook,
      signData: cast[pointer](target.key),
      note: noteHook,
    )
    let dstSup = newRemoteSupervisor(
      rExe, dstDir, dstSnap, dstHooks, endpointDir = s / "dst", tls = pairTls
    )
    doAssert dstSup != nil
    let dstFacts = newSharedFacts(partyB.id)
    let dstCaDir = dstDir / "state" / "ca"

    var listeners = @[
      LogosNSRuntimeControlRemoteListenerRecord(
        address: openTlsAt(ctrlPort), enabled: true, runtime_control_enabled: true
      )
    ]
    if separateListeners:
      listeners.add(
        LogosNSRuntimeControlRemoteListenerRecord(
          address: openTlsAt(invPort), enabled: true, runtime_control_enabled: false
        )
      )
    if mutualPort > 0:
      listeners.add(
        LogosNSRuntimeControlRemoteListenerRecord(
          address: openTlsAt(mutualPort, profile = RemoteTlsTcp),
          enabled: true,
          runtime_control_enabled: true,
        )
      )

    let cap = createShared(CapturedRecords)
    cap.ch.open()

    var dstCfg = defaultConfig(dstDir)
    dstCfg.runtimeInstanceId = partyB.id
    dstCfg.clock = clock
    dstCfg.stateRoot = Opt.some(dstDir / "state")
    dstCfg.endpointDir = s / "dst"
    dstCfg.transport = Opt.some(roomyTransport())
    dstCfg.stopDeadline = initDuration(seconds = 10 * Slow)
    dstCfg.statics = @[
      openMeterStatic,
      plainMeterStatic,
      clientStatic,
      (if dstFakeCa: fakeCaRegistration() else: caStaticRegistration()),
    ]
    dstCfg.authority = Opt.some(
      AuthorityPolicy(
        instance: CaInstance, evaluationDeadline: initDuration(seconds = 60)
      )
    )
    dstCfg.facts = dstFacts
    dstCfg.callRecordSink = captureSink
    dstCfg.callRecordSinkData = cap
    dstCfg.openAdmissionOff = dstAdmissionOff
    if openAssocLimit > 0:
      dstCfg.limits.openMaxAssociationsPerListener = openAssocLimit
      dstCfg.limits.openMaxAssociationsTotal = openAssocLimit
    if openIdleMs > 0:
      dstCfg.limits.openIdleMs = openIdleMs
    dstCfg.remote = Opt.some(RemoteSetup(listeners: listeners, driver: dstSup.driver))
    let dst = newEngine(dstCfg)
    let dstRrc = newRemoteRc(dst, dstSup, dstSnap)
    doAssert dstRrc != nil
    dstSup.startListener(addressKey(openTlsAt(ctrlPort)), "127.0.0.1", ctrlPort).tryGet
    if separateListeners:
      dstSup.startListener(addressKey(openTlsAt(invPort)), "127.0.0.1", invPort).tryGet
    if mutualPort > 0:
      dstSup.startListener(
        addressKey(openTlsAt(mutualPort, profile = RemoteTlsTcp)),
        "127.0.0.1",
        mutualPort,
      ).tryGet

    # Create target provider records first so we know their runtime-assigned providerIds
    # before wiring the target CA policy.
    let meterProv = dst.create(
      ModuleRecord(
        module: OpenMeterModule,
        strategy: stDirectStatic,
        binding: "open_meter",
        primaryContract: Opt.some(meterRoot),
      ),
      OpenMeterId,
    ).tryGet.providerId

    var nonOptProv = ""
    if exportNonOpting:
      nonOptProv = dst.create(
        ModuleRecord(
          module: OpenMeterModule,
          strategy: stDirectStatic,
          binding: "plain_meter",
          primaryContract: Opt.some(meterRoot),
        ),
        MeterId,
      ).tryGet.providerId

    var allowedExports = @[meterProv]
    if exportNonOpting:
      allowedExports.add(nonOptProv)
    let dstPol = buildOpenTargetPolicy(
      invPort,
      meterRoot,
      allowedExports,
      allowAdmission = allowAdmission,
      admissionValidityMs = admissionValidityMs,
      decisionValidityMs = decisionValidityMs,
      publisher = publisher,
    )
    if not dstFakeCa:
      wireAuthority(
        dstCaDir, AuthorityWiring(policy: dstPol, runtimeId: partyB.id, facts: dstFacts)
      ).tryGet

    discard
      dst.create((if dstFakeCa: fakeCaRecord() else: caRecord()), CaInstance).tryGet
    let dstCaStart = dst.start(CaInstance).tryGet
    doAssert dstCaStart.state == msReady, "dst CA failed: " & $dstCaStart.failure

    let openStart = dst.start(OpenMeterId).tryGet
    doAssert openStart.state == msReady, "open_meter failed: " & $openStart.failure

    if exportNonOpting:
      doAssert dst.start(MeterId).tryGet.state == msReady

    discard dst.create(
      ModuleRecord(module: ClientModule, strategy: stDirectStatic, binding: "client"),
      "dst-admin",
    ).tryGet
    doAssert dst.start("dst-admin").tryGet.state == msReady
    let dstAdminRc = lastClientRc()

    for prov in (if exportNonOpting: @[meterProv, nonOptProv]
    else: @[meterProv]):
      let expReq = encode(
        LogosNSRuntimeControlSetProviderExportRequest(
          `export`: LogosNSRuntimeControlProviderExportRecord(
            listener: openTlsAt(invPort),
            provider: rc_types.LogosNSRuntimeModuleProviderAddress(provider: prov),
            enabled: true,
          )
        )
      ).tryGet
      let r = dstAdminRc.rcCall("set_provider_export", expReq)
      doAssert r.code == ecOk, "set_provider_export failed: " & $r.code

    # --- Source Runtime A (trusts B ONLY for `logos.remote.open.tls-tcp`) ---
    let srcDir = w / "src"
    createDir(srcDir / "state" / "ca")
    let srcSnap = snapshotMessage(openTrustSnapshot([target])).encode.get
    let srcHooks = RemoteHooks(
      certificate: partyA.cert,
      sign: signHook,
      signData: cast[pointer](partyA.key),
      note: noteHook,
    )
    var srcSup: RemoteSupervisor
    if srcInProcess:
      when InProcessRemote:
        srcSup = newInProcessRemoteSupervisor(srcSnap, srcHooks, pairTls)
    else:
      srcSup = newRemoteSupervisor(
        rExe, srcDir, srcSnap, srcHooks, endpointDir = s / "src", tls = pairTls
      )
    doAssert srcSup != nil
    let srcFacts = newSharedFacts(partyA.id)
    var srcBindings = @[openApBinding(partyB.id, ctrlPort, invPort, meterProv)]
    if conflictCtrlPort > 0:
      srcBindings.add(openApBinding(partyB.id, conflictCtrlPort, invPort, meterProv))
    if exportNonOpting:
      srcBindings.add(openApBinding(partyB.id, ctrlPort, invPort, nonOptProv))
    for eb in extraSrcBindings:
      srcBindings.add(eb)
    let srcPol = buildSourcePolicy(partyB.id, remoteUseBindings = srcBindings)
    let srcCaDir = srcDir / "state" / "ca"
    if not srcFakeCa:
      wireAuthority(
        srcCaDir, AuthorityWiring(policy: srcPol, runtimeId: partyA.id, facts: srcFacts)
      ).tryGet
    var srcCfg = defaultConfig(srcDir)
    srcCfg.runtimeInstanceId = partyA.id
    srcCfg.clock = clock
    srcCfg.stateRoot = Opt.some(srcDir / "state")
    srcCfg.endpointDir = s / "src"
    srcCfg.transport = Opt.some(roomyTransport())
    srcCfg.stopDeadline = initDuration(seconds = 10 * Slow)
    srcCfg.statics =
      @[clientStatic, (if srcFakeCa: fakeCaRegistration()
        else: caStaticRegistration())]
    if withModuleHost:
      srcCfg.moduleHost = Opt.some(moduleHostProgram())
      srcCfg.moduleHostEnv = @SanitizerEnv
    srcCfg.authority = Opt.some(
      AuthorityPolicy(
        instance: CaInstance, evaluationDeadline: initDuration(seconds = 60)
      )
    )
    srcCfg.facts = srcFacts
    srcCfg.remote = Opt.some(RemoteSetup(driver: srcSup.driver))
    if srcLimits != nil:
      srcLimits(srcCfg.limits)
    let src = newEngine(srcCfg)
    let srcRsrc =
      newRemoteSrc(src, srcSup, partyA.id, enrolled = @[], openTrusted = @[partyB.id])
    src.remoteSrc = srcRsrc
    src.remoteSrcHooks = makeRemoteSrcHooks()
    discard
      src.create((if srcFakeCa: fakeCaRecord() else: caRecord()), CaInstance).tryGet
    let srcCaStart = src.start(CaInstance).tryGet
    doAssert srcCaStart.state == msReady, "src CA failed: " & $srcCaStart.failure
    discard src.create(
      ModuleRecord(module: ClientModule, strategy: stDirectStatic, binding: "client"),
      "c1",
    ).tryGet
    doAssert src.start("c1").tryGet.state == msReady
    let c1Rc = lastClientRc()

    OpenPair(
      dst: dst,
      src: src,
      dstSup: dstSup,
      srcSup: srcSup,
      dstRrc: dstRrc,
      srcRsrc: srcRsrc,
      dstFacts: dstFacts,
      srcFacts: srcFacts,
      dstCaDir: dstCaDir,
      srcCaDir: srcCaDir,
      ctrlPort: ctrlPort,
      invPort: invPort,
      meterProv: meterProv,
      nonOptProv: nonOptProv,
      rcRoot: rcRoot,
      meterRoot: meterRoot,
      meterSchema: mSchema,
      c1Rc: c1Rc,
      dstAdminRc: dstAdminRc,
      captured: cap,
    )

  proc close(p: OpenPair) =
    if p == nil:
      return
    p.src.shutdown()
    stopRemoteSrc(p.srcRsrc)
    stopRemote(p.srcSup, nil)
    discard p.src.close(initDuration(seconds = 10 * Slow))
    freeRemoteSrc(p.srcRsrc)
    freeRemote(p.srcSup, nil)
    p.dst.shutdown()
    stopRemote(p.dstSup, p.dstRrc)
    discard p.dst.close(initDuration(seconds = 10 * Slow))
    freeRemote(p.dstSup, p.dstRrc)
    unwireAuthority(p.srcCaDir)
    unwireAuthority(p.dstCaDir)
    if p.srcFacts != nil:
      freeSharedFacts(p.srcFacts)
    if p.dstFacts != nil:
      freeSharedFacts(p.dstFacts)
    if p.captured != nil:
      while true:
        let (ok, _) = p.captured.ch.tryRecv()
        if not ok:
          break
      p.captured.ch.close()
      freeShared(p.captured)

  proc establishReq(
      p: OpenPair,
      provider, key: string,
      contract = p.meterRoot,
      access = LogosNSRuntimeControlRouteAccess(),
  ): seq[byte] =
    ## `establish_route` for `contract`, the meter's by default, of `provider`
    ## at the target.
    encode(
      LogosNSRuntimeControlEstablishRouteRequest(
        contract: SchemaCommitment(schema_root: @contract),
        cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
          kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
        ),
        provider: Opt.some(
          rc_types.LogosNSRuntimeModuleProviderAddress(
            runtime_instance_id: Opt.some(partyB.id), provider: provider
          )
        ),
        access: access,
        request_key: key,
      )
    ).tryGet

  proc openRoute(
      p: OpenPair,
      ep: seq[byte],
      provider, key: string,
      rb: var LogosRuntimeControlBinding,
  ): tuple[code: ErrorCode, msg, route: string] =
    ## `rb` to `ep` and a route to `provider` over it, or what refused one of them;
    ## `rb` is released then.
    (result.code, result.msg) = p.c1Rc.connectOpen(ep, p.rcRoot, rb)
    if result.code != ecOk:
      return
    let est = rcCall(addr rb, "establish_route", p.establishReq(provider, key))
    (result.code, result.msg) = (est.code, est.msg)
    if est.code == ecOk:
      result.route =
        LogosNSRuntimeControlEstablishRouteResponse.decode(est.bytes).tryGet.routes[0].route
    else:
      rb.vtable.release(addr rb)

  proc materializeCode(
      rb: var LogosRuntimeControlBinding,
      p: OpenPair,
      route: string,
      contract = p.meterRoot,
      schema = p.meterSchema,
  ): ErrorCode =
    ## `materialize_route` over `rb`, for the meter's contract by default; a
    ## handle it gives is released.
    var rh: LogosRouteHandle
    var root = ContractRoot(contract)
    result = ErrorCode(
      rb.vtable.materializeRoute(
        addr rb,
        cstring(route),
        addr root,
        cast[ptr UncheckedArray[uint8]](unsafeAddr schema[0]),
        csize_t(schema.len),
        addr rh,
      ).code
    )
    if rh.vtable != nil:
      rh.vtable.release(addr rh)

  # Raw mock Open Admission TLS server (for PLAN-C2 & PLAN-C4 counting tests) -----------------

  type
    OpenLie = enum
      ## What does not hold in a route record the mock server returns.
      olNone
      olConsumer ## `consumer`: another admission
      olModuleConsumer ## `consumer`: a module instance
      olProvider ## `target_provider`: not the admitted one, in `invocation` too
      olProviderRuntime ## `target_provider`: of another Runtime
      olDescRuntime ## `invocation`: at another Runtime
      olDescProvider ## `invocation`: of another provider
      olDescProfile ## `invocation`: a Mutual Runtime Enrollment endpoint
      olDescListener ## `invocation`: the listener, with an optional field added

    MockOpenServerCfg = object
      serverId: string
      serverKeyPkcs8: seq[byte]
      serverCert: seq[byte]
      shareControlConn: bool
      stallHello: bool

    MockOpenServerObj = object
      cfgChan: Channel[MockOpenServerCfg]
      port*: uint16
      ready: Atomic[bool]
      stopping: Atomic[bool]
      accepts*: Atomic[int]
      hellos*: Atomic[int]
      requests*: Atomic[int]
      lie*: Atomic[int] ## the `OpenLie` of the route records from now on
      breakConns*: Atomic[bool] ## from now on a Request ends its connection
      pumps: Atomic[int]
      th: Thread[ptr MockOpenServerObj]

    MockOpenServer = ptr MockOpenServerObj

  proc mockOpenRecord(
      w: MockOpenServerCfg,
      res: LogosNSRuntimeControlOpenAdmissionResult,
      routeId: string,
      root: seq[byte],
      access: LogosNSRuntimeControlRouteAccess,
      lie: OpenLie,
  ): LogosNSRuntimeControlRouteRecord =
    ## The route of admission `res`, with the access asked for, whatever it lists,
    ## and with what `lie` names wrong in it.
    const OtherRuntime = "11111111-2222-4333-8444-555555555555"
    var admission = res.admission
    if lie == olConsumer:
      admission.admission_id[0] = admission.admission_id[0] xor 0xFF'u8
    let consumer =
      if lie == olModuleConsumer:
        rc_types.LogosNSRuntimeConsumerReference(
          kind:
            rc_types.LogosNSRuntimeConsumerReferenceKind.logos_NS_runtime_Module_instance_address,
          arm_logos_NS_runtime_Module_instance_address: rc_types.LogosNSRuntimeModuleInstanceAddress(
            runtime_instance_id: IdA, module_instance_id: "c1"
          ),
        )
      else:
        rc_types.LogosNSRuntimeConsumerReference(
          kind:
            rc_types.LogosNSRuntimeConsumerReferenceKind.logos_NS_runtime_Admission_reference,
          arm_logos_NS_runtime_Admission_reference: admission,
        )
    let provider = if lie == olProvider: "another-provider" else: res.`export`.provider
    var endpoint = res.`export`.listener
    case lie
    of olDescProfile:
      endpoint.arm_logos_NS_runtime_Tls_tcp_runtime_address.profile = RemoteTlsTcp
    of olDescListener:
      endpoint.arm_logos_NS_runtime_Tls_tcp_runtime_address.server_name =
        Opt.some("example.test")
    else:
      discard
    LogosNSRuntimeControlRouteRecord(
      route: routeId,
      module: OpenMeterModule,
      consumer: consumer,
      target_provider: rc_types.LogosNSRuntimeModuleProviderAddress(
        runtime_instance_id:
          Opt.some(if lie == olProviderRuntime: OtherRuntime else: w.serverId),
        provider: provider,
      ),
      state:
        LogosNSRuntimeControlRouteState(kind: LogosNSRuntimeControlRouteStateKind.Ready),
      expected_contract: Opt.some(SchemaCommitment(schema_root: root)),
      access: access,
      expires_at: Opt.some(nowWallMs() + 600_000),
      invocation: Opt.some(
        LogosNSRuntimeControlInvocationDescriptor(
          kind: LogosNSRuntimeControlInvocationDescriptorKind.Case1,
          arm_1: LogosNSRuntimeControlInvocationDescriptorAR1Map(
            runtime: (if lie == olDescRuntime: OtherRuntime else: w.serverId),
            provider: (if lie == olDescProvider: "another-provider" else: provider),
            endpoint: endpoint,
            ticket: newSeq[byte](32),
          ),
        )
      ),
    )

  proc mockOpenServe(
      s: MockOpenServer,
      w: MockOpenServerCfg,
      st: tlsstream.TlsStream,
      res: LogosNSRuntimeControlOpenAdmissionResult,
  ) {.async.} =
    ## Answers `establish_route` over an admitted Control connection, and nothing
    ## else.
    let rcB = rcBoundaryForTarget()
    while not s.stopping.load:
      let next = await st.readFrame()
      if next.isErr or next.get.isNone:
        return
      let m = envelope.decodeMessage(next.get.get.body, defaultLimits().payloadDepth).valueOr:
        return
      if m.kind != mkRequest:
        continue
      let n = s.requests.fetchAdd(1) + 1
      if s.breakConns.load:
        return
      if m.request.methodName != "establish_route":
        continue
      let er = LogosNSRuntimeControlEstablishRouteRequest.decode(
        encodeCbor(m.request.params)
      ).valueOr:
        return
      let resp = LogosNSRuntimeControlEstablishRouteResponse(
        routes: @[
          mockOpenRecord(
            w,
            res,
            "open-route-" & $n,
            er.contract.schema_root,
            er.access,
            OpenLie(s.lie.load),
          )
        ]
      )
      await sendOkResponse(
        st, rcB, m.request.id, "establish_route", encode(resp).get(@[])
      )

  proc mockOpenHandleConn(
      s: MockOpenServer, w: MockOpenServerCfg, st: tlsstream.TlsStream
  ) {.async: (raises: []).} =
    discard s.pumps.fetchAdd(1)
    defer:
      await st.close()
      discard s.pumps.fetchSub(1)
    discard s.accepts.fetchAdd(1)
    let fRes =
      try:
        await st.readFrame()
      except CancelledError:
        return
    if fRes.isErr or fRes.get.isNone:
      return
    discard s.hellos.fetchAdd(1)
    if w.stallHello:
      while not s.stopping.load:
        try:
          await sleepAsync(chronos.milliseconds(20))
        except CancelledError:
          break
      return
    let h = readHello(fRes.get.get.body).valueOr:
      return
    let expRec = rc_types.LogosNSRuntimeExportReference.decode(h[0].token).valueOr:
      let pe = encodeMessage(
        Message(
          kind: mkProtocolError, protocolError: InvocationFailure(code: ecNotAuthorised)
        )
      ).valueOr:
        return
      try:
        discard await st.writeFrame(pe)
      except CancelledError:
        discard
      return
    var admId = newSeq[byte](32)
    for i in 0 ..< 32:
      admId[i] = byte(i + 1)
    let res = LogosNSRuntimeControlOpenAdmissionResult(
      admission: rc_types.LogosNSRuntimeAdmissionReference(
        target_runtime: w.serverId, admission_id: admId
      ),
      `export`: expRec,
      share_control_connection: w.shareControlConn,
    )
    let tok = encode(res).valueOr:
      return
    let resp = encodeMessage(
      Message(
        kind: mkHello,
        hello: Hello(module: h[0].module, token: tok, schema: h[0].schema),
      ),
      peerLimit = OpenFirstFrameLimit,
    ).valueOr:
      return
    try:
      discard await st.writeFrame(resp)
      await mockOpenServe(s, w, st, res)
    except CatchableError:
      discard

  proc mockOpenServerLoop(
      s: MockOpenServer, w: MockOpenServerCfg
  ) {.async: (raises: []).} =
    let key = fromPkcs8(w.serverKeyPkcs8).valueOr:
      s.ready.store(true)
      return
    defer:
      key.free()
    let ctx = newOpenServerTlsContext(w.serverCert, TlsOpenTcpProfile).valueOr:
      s.ready.store(true)
      return
    defer:
      ctx.free()
    var cfg = fastConfig()
    cfg.firstFrameLimit = OpenFirstFrameLimit
    let reg = tlsstream.newStreamRegistry()
    let handler: tlsstream.StreamHandler = proc(
        st: tlsstream.TlsStream
    ): Future[void] {.async: (raises: []), gcsafe.} =
      await mockOpenHandleConn(s, w, st)
    let srv = tlsstream.serve(
      "127.0.0.1", 0, ctx, nil, keySigner(key, tlsServer), cfg, handler, reg
    ).valueOr:
      s.ready.store(true)
      return
    s.port = srv.localPort()
    s.ready.store(true)
    while not s.stopping.load:
      try:
        await sleepAsync(chronos.milliseconds(20))
      except CancelledError:
        break
    await reg.closeAll()
    await srv.close()
    while s.pumps.load > 0:
      try:
        await sleepAsync(chronos.milliseconds(1))
      except CancelledError:
        break

  proc mockOpenServerThread(s: MockOpenServer) {.thread.} =
    block:
      let w = s.cfgChan.recv()
      waitFor mockOpenServerLoop(s, w)
      let disp = getThreadDispatcher()
      when defined(posix):
        discard disp.getIoHandler().close2()
      elif defined(windows):
        watchCloseDispatcher()
      disp.callbacks.clear()
      setThreadDispatcher(nil)
    GC_fullCollect()

  proc startMockOpenServer(
      p: Party, shareControlConn: bool, stallHello = false
  ): MockOpenServer =
    result = createShared(MockOpenServerObj)
    result.cfgChan.open()
    result.cfgChan.send(
      MockOpenServerCfg(
        serverId: p.id,
        serverKeyPkcs8: p.key.toPkcs8().tryGet,
        serverCert: p.cert,
        shareControlConn: shareControlConn,
        stallHello: stallHello,
      )
    )
    createThread(result.th, mockOpenServerThread, result)
    while not result.ready.load:
      sleep(5)

  proc stopMockOpenServer(s: MockOpenServer) =
    if s == nil:
      return
    s.stopping.store(true)
    joinThread(s.th)
    s.cfgChan.close()
    freeShared(s)

  # A `close_route` the mock server does not answer (N4) ---------------------------------------

  type
    SilentClose = enum ## How the `close_route` is made, and what ends it.
      scLocal = "on the local binding"
      scAssociation = "on the local binding, the remote one released"
      scSync = "on the remote binding"
      scAsync = "prepared, without a limit of its own"
      scSooner = "prepared, with a sooner limit"
      scCancelled = "prepared, and cancelled"
      scReleased = "on the remote binding, which is released meanwhile"
      scLost = "on the remote binding, whose connection is lost meanwhile"

    CloseArgs = object
      rc: ptr LogosRuntimeControlBinding
      route: cstring
      code: ptr Atomic[int] ## -1 until the call returned

  proc closeReq(route: string): seq[byte] =
    encode(LogosNSRuntimeControlCloseRouteRequest(route: route)).tryGet

  proc closeThread(a: CloseArgs) {.thread.} =
    a.code[].store(ord(rcCall(a.rc, "close_route", closeReq($a.route)).code))

  proc onCloseDone(
      userData: pointer,
      res: LogosResult,
      buf: ptr UncheckedArray[uint8],
      len: csize_t,
      owner: LogosResponseOwner,
  ) {.cdecl, gcsafe, raises: [].} =
    if owner.release != nil:
      owner.release(owner.state)
    cast[ptr Atomic[int]](userData)[].store(int(res.code))

  proc prepareCloseWith(
      rb: var LogosRuntimeControlBinding,
      params: seq[byte],
      call: var LogosAsyncCall,
      code: var Atomic[int],
      timeoutMs = 0,
  ): ErrorCode =
    ## `timeoutMs`: the caller's limit; 0: it sets none.
    var opts = LogosAsyncOptions(
      abiVersion: AsyncCallAbiVersion,
      structSize: csize_t(sizeof(LogosAsyncOptions)),
      hasTimeout: timeoutMs > 0,
      timeoutMs: uint64(timeoutMs),
    )
    var cbs = LogosAsyncCallbacks(
      abiVersion: AsyncCallAbiVersion,
      structSize: csize_t(sizeof(LogosAsyncCallbacks)),
      complete: onCloseDone,
      userData: addr code,
    )
    ErrorCode(
      rb.vtable.prepareCall(
        addr rb,
        "close_route",
        cast[ptr UncheckedArray[uint8]](unsafeAddr params[0]),
        csize_t(params.len),
        addr opts,
        addr cbs,
        addr call,
      ).code
    )

  proc prepareClose(
      rb: var LogosRuntimeControlBinding,
      route: string,
      call: var LogosAsyncCall,
      code: var Atomic[int],
      timeoutMs = 0,
  ) =
    doAssert prepareCloseWith(rb, closeReq(route), call, code, timeoutMs) == ecOk

  # Raw Open Admission client helper (runs on chronos to test wire-level guards) --------------

  proc dialOpenRaw(
      port: uint16, serverParty: Party, firstFrameLimit = OpenFirstFrameLimit
  ): Future[Result[tlsstream.TlsStream, string]] {.async: (raises: []).} =
    let ctx = newOpenClientTlsContext(TlsOpenTcpProfile).valueOr:
      return err(error)
    var cfg = fastConfig()
    cfg.firstFrameLimit = firstFrameLimit
    let address =
      TlsTcpAddress(host: "127.0.0.1", port: port, profile: TlsOpenTcpProfile)
    let s =
      try:
        await tlsstream.connect(address, ctx, expectCheck(serverParty), nil, cfg)
      except CancelledError:
        ctx.free()
        return err("cancelled")
    ctx.free()
    if s.isErr:
      return err(s.error)
    ok(s.get)

  proc sentOpenHello(p: OpenPair): tlsstream.TlsStream =
    ## A raw client's Control connection to the target, its Open Admission
    ## Hello sent and not answered yet.
    result = (waitFor dialOpenRaw(p.ctrlPort, partyB)).tryGet
    let exportBytes = encode(openExportRef(p.invPort, p.meterProv)).tryGet
    let hello = helloRequest(
      "logos_runtime_control", exportBytes, p.rcRoot, peerLimit = OpenFirstFrameLimit
    ).tryGet
    doAssert (waitFor result.writeFrame(hello)).isOk

  proc openAnswer(s: tlsstream.TlsStream): Opt[envelope.Message] =
    ## The message the target answers with; none once it ended the connection.
    let frame = (waitFor s.readFrame().wait(chronos.seconds(60 * Slow))).valueOr:
      return
    if frame.isSome:
      result =
        Opt.some(decodeMessage(frame.get.body, defaultLimits().payloadDepth).tryGet)

  proc openRawControlAndEstablish(
      ctrlPort, invPort: uint16,
      serverParty: Party,
      provider: string,
      rcRoot, meterRoot: Digest,
  ): Future[
      tuple[
        ctrl: tlsstream.TlsStream,
        admResult: LogosNSRuntimeControlOpenAdmissionResult,
        exportBytes: seq[byte],
        route: LogosNSRuntimeControlRouteRecord,
      ]
  ] {.async.} =
    let s = (await dialOpenRaw(ctrlPort, serverParty)).tryGet
    let expBytes = encode(openExportRef(invPort, provider)).tryGet
    let hReq = helloRequest(
      "logos_runtime_control", expBytes, rcRoot, peerLimit = OpenFirstFrameLimit
    ).tryGet
    doAssert (await s.writeFrame(hReq)).isOk
    let hRespFrame = (await s.readFrame()).tryGet.get
    let parsed = readHello(hRespFrame.body).tryGet
    let admRes = LogosNSRuntimeControlOpenAdmissionResult.decode(parsed[0].token).tryGet
    var conn = callerConn(
      block:
        let docs = rcDocuments()
        let set = acceptContractSet(
          docs[0], docs[1], docs[2], AcceptOptions(system: true)
        ).tryGet
        boundary(set, set.primary.root).tryGet
    )
    let estReq = encode(
      LogosNSRuntimeControlEstablishRouteRequest(
        contract: SchemaCommitment(schema_root: @meterRoot),
        cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
          kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
        ),
        provider: Opt.some(
          rc_types.LogosNSRuntimeModuleProviderAddress(
            runtime_instance_id: Opt.some(serverParty.id), provider: provider
          )
        ),
        access: LogosNSRuntimeControlRouteAccess(),
        request_key: "raw-oa-1",
      )
    ).tryGet
    let (_, frame) =
      session.request(conn, "establish_route", decodeCbor(estReq).tryGet).tryGet
    doAssert (await s.writeFrame(frame)).isOk
    let respFrame = (await s.readFrame()).tryGet.get
    let evs = conn.receive(respFrame.body)
    doAssert evs.len == 1 and evs[0].kind == ceResponse and evs[0].outcome.ok
    let estResp = LogosNSRuntimeControlEstablishRouteResponse.decode(
      encodeCbor(evs[0].outcome.response)
    ).tryGet
    doAssert estResp.routes.len == 1
    (s, admRes, expBytes, estResp.routes[0])

  # Test Suites --------------------------------------------------------------------------------

  suite "run.remote_open_admission: Phase 3D Open Admission over PQ TLS 1.3 (logos.remote.open.tls-tcp)":
    test "[BCP-0105] [TRN-0406] [TRN-0407] [TRN-0441] [TRN-0444] [TRN-0470] [TRN-0471] [TRN-0472] [TRN-0474] [TRN-0486] [CAP-0497] [CAP-0500] [CAP-0503] [CAP-0514] [RUN-1221] [RUN-1237] [RUN-1238] [RUN-1239] [RUN-1277] [RUN-1280] [RUN-1281] [RUN-1282] [RUN-1283] [RUN-1284] [RUN-1285] [RUN-1286] [RUN-1317] [RUN-1325] [RUN-1326] [RUN-1328] [SPEC RUNTIME §9.3.9] [SPEC TRANSPORT §8.4.3] [PLAN-C1..C5] E2E Open Admission (same listener + separate Control/Invocation listeners): no client cert, LOGOS_CALLER_ADMISSION, Call Evidence admission_reference, SessionRenewal, close_route":
      for separate in [false, true]:
        let p = newOpenPair(separateListeners = separate)
        defer:
          p.close()

        let ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
        var rb: LogosRuntimeControlBinding
        let connRes = p.c1Rc.connectOpen(ep, p.rcRoot, rb)
        if connRes.code != ecOk:
          echo "  connectOpen failed (separate=", separate, "): ", connRes
        require connRes.code == ecOk
        require rb.vtable != nil

        # Establish single route to admitted export provider
        let estReq = encode(
          LogosNSRuntimeControlEstablishRouteRequest(
            contract: SchemaCommitment(schema_root: @(p.meterRoot)),
            cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
              kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
            ),
            provider: Opt.some(
              rc_types.LogosNSRuntimeModuleProviderAddress(
                runtime_instance_id: Opt.some(partyB.id), provider: p.meterProv
              )
            ),
            access: LogosNSRuntimeControlRouteAccess(),
            request_key: "oa-e2e-1",
          )
        ).tryGet
        let estCall = rcCall(addr rb, "establish_route", estReq)
        if estCall.code != ecOk:
          echo "  establish_route failed: ", estCall.code, " ", estCall.msg
        require estCall.code == ecOk
        let estResp =
          LogosNSRuntimeControlEstablishRouteResponse.decode(estCall.bytes).tryGet
        check estResp.routes.len == 1
        check estResp.continuations.len == 0
        let rec = estResp.routes[0]
        check rec.invocation.isSome
        check rec.invocation.get.arm_1.endpoint.tlsTcp.profile == RemoteOpenTlsTcp
        check rec.invocation.get.arm_1.endpoint.tlsTcp.port == p.invPort

        # Materialize route -> separate exporter-bound provider connection -> call `read`
        var rh: LogosRouteHandle
        var mRoot = ContractRoot(p.meterRoot)
        let matRes = rb.vtable.materializeRoute(
          addr rb,
          cstring(rec.route),
          addr mRoot,
          cast[ptr UncheckedArray[uint8]](unsafeAddr p.meterSchema[0]),
          csize_t(p.meterSchema.len),
          addr rh,
        )
        require ErrorCode(matRes.code) == ecOk
        let readRes = callRouteRead(addr rh, 7)
        check readRes.code == ecOk
        check readRes.label == "open-7"
        check readRes.val == 700

        # Provider received LOGOS_CALLER_ADMISSION with owning target_runtime & 32B admission_id
        let obs = readOpenMeterObs()
        let obsAdmId = obs.admId
        check obs.calls == 1
        check obs.kind == CallerAdmission
        check obs.runtime == partyB.id
        var nonZero = false
        for b in obsAdmId:
          if b != 0'u8:
            nonZero = true
        check nonZero

        # Target Call Evidence records `consumer = admission_reference` matching provider view!
        let expectedRt = partyB.id
        var seenRecords: seq[seq[byte]]
        let foundEvidence = waitUntil(
          proc(): bool =
            while true:
              let (ok, raw) = p.captured.ch.tryRecv()
              if not ok:
                break
              seenRecords.add(raw)
            for raw in seenRecords:
              let ev = decodeCbor(raw).valueOr:
                continue
              let cOpt = ev.lookup("consumer")
              if cOpt.isSome and cOpt.get.kind == ckMap:
                let tr = cOpt.get.lookup("target_runtime")
                let aid = cOpt.get.lookup("admission_id")
                if tr.isSome and aid.isSome and tr.get.kind == ckText and
                    tr.get.text == expectedRt and aid.get.kind == ckBytes and
                    aid.get.bytes == @obsAdmId:
                  return true
            false,
          ms = 2000,
        )
        check foundEvidence

        # renew_route drives SessionRenewal (10/11) over the live Open Admission provider session!
        let renReq = encode(
          LogosNSRuntimeControlRenewRouteRequest(
            route: rec.route, request_key: "oa-renew-1"
          )
        ).tryGet
        let renCall = rcCall(addr rb, "renew_route", renReq)
        check renCall.code == ecOk
        let renResp =
          LogosNSRuntimeControlRenewRouteResponse.decode(renCall.bytes).tryGet
        check renResp.session.isSome
        check renResp.session.get.kind ==
          LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_continued
        let cont =
          renResp.session.get.arm_logos_NS_runtime_control_Renewal_session_continued
        check cont.revision == 1'u64
        check cont.expires_at > nowWallMs()
        check cont.valid_for_ms > 0'u64

        # Route still works after SessionRenewal!
        let readAfterRenew = callRouteRead(addr rh, 9)
        check readAfterRenew.code == ecOk
        check readAfterRenew.val == 900

        # close_route closes cleanly
        let closeReq =
          encode(LogosNSRuntimeControlCloseRouteRequest(route: rec.route)).tryGet
        check rcCall(addr rb, "close_route", closeReq).code == ecOk
        rh.vtable.release(addr rh)
        rb.vtable.release(addr rb)

    test "[TRN-0415] [SPEC TRANSPORT §2.1, §8.4.3] [PLAN-C5] 8 KiB pre-Hello first-frame cap (closed without reading payload), ALPN separation, and continuous server notAfter expiry":
      let p = newOpenPair()
      defer:
        p.close()

      # 1. Oversized (8193 B) pre-Hello first-frame length prefix MUST close immediately
      #    WITHOUT waiting for payload bytes (Planted Negative Control #1)!
      proc testOversizedFirstFrame(
          port: uint16, srvParty: Party
      ): Future[bool] {.async.} =
        let s = (await dialOpenRaw(port, srvParty, firstFrameLimit = MinFrameLimit)).valueOr:
          return false
        defer:
          await s.close()
        # Send ONLY the 4-byte length prefix for 8193 bytes plus 5 trailing bytes
        # (NOT 8193 bytes!) — a server that checks length > 8192 BEFORE reading
        # payload replies ProtocolError(INVALID_PARAMS) and closes immediately;
        # a server with the cap disabled stalls waiting for 8188 more bytes!
        if s.engine.writeApp(@(prefixOf(int(OpenFirstFrameLimit) + 1))).isErr:
          return false
        discard await s.writeFrame(@[0'u8])
        let first =
          try:
            await s.readFrame().wait(chronos.milliseconds(2000 * Slow))
          except AsyncTimeoutError:
            return false # Server stalled waiting for payload -> cap failed!
        if first.isErr:
          return true
        if first.get.isNone:
          return true
        let body = first.get.get.body
        let m = decodeMessage(body, defaultLimits().payloadDepth).valueOr:
          return false
        if m.kind != mkProtocolError or m.protocolError.code != ecInvalidParams:
          return false
        let fin =
          try:
            await s.readFrame().wait(chronos.milliseconds(2000 * Slow))
          except AsyncTimeoutError:
            return false
        fin.isErr or fin.get.isNone

      check waitFor testOversizedFirstFrame(p.ctrlPort, partyB)

      # 2. ALPN separation: Mutual Enrollment client (no ALPN) rejected by Open Admission listener!
      proc testWrongAlpn(
          port: uint16, srvParty, cliParty: Party
      ): Future[bool] {.async.} =
        let ctx = newTlsContext(tlsClient, cliParty.cert).tryGet
        defer:
          ctx.free()
        let address =
          TlsTcpAddress(host: "127.0.0.1", port: port, profile: TlsTcpProfile)
        let res =
          try:
            await tlsstream.connect(
              address,
              ctx,
              expectCheck(srvParty),
              keySigner(cliParty.key, tlsClient),
              fastConfig(),
            )
          except CancelledError:
            return false
        if res.isOk:
          await res.get.close()
          return false
        true

      check waitFor testWrongAlpn(p.ctrlPort, partyB, partyA)

      # 3. Continuous server `notAfter` expiry closes a live Open Admission stream!
      proc testServerNotAfterExpiry(ms: int): Future[Opt[bool]] {.async.} =
        ## None: with `ms` it came too soon.
        var life = realEnd(ms)
        life.begin()
        let shortParty =
          newParty(IdC, notBefore = nowPosix() - 60, notAfter = life.notAfter)
        defer:
          shortParty.free()
        let sCtx = newOpenServerTlsContext(shortParty.cert, TlsOpenTcpProfile).tryGet
        let cCtx = newOpenClientTlsContext(TlsOpenTcpProfile).tryGet
        defer:
          sCtx.free()
          cCtx.free()
        var cfg = fastConfig()
        cfg.firstFrameLimit = OpenFirstFrameLimit
        proc holdSrv(st: tlsstream.TlsStream) {.async: (raises: []).} =
          try:
            discard await st.readFrame()
          except CancelledError:
            discard
          await st.close()

        let lst = tlsstream.serve(
          "127.0.0.1", 0, sCtx, nil, keySigner(shortParty.key, tlsServer), cfg, holdSrv
        ).tryGet
        defer:
          await lst.close()
        let address = TlsTcpAddress(
          host: "127.0.0.1", port: lst.localPort(), profile: TlsOpenTcpProfile
        )
        let cliRes =
          try:
            await tlsstream.connect(address, cCtx, expectCheck(shortParty), nil, cfg)
          except CancelledError:
            return Opt.some(false)
        if life.tooSoon:
          if cliRes.isOk:
            await cliRes.get.close()
          return Opt.none(bool)
        if cliRes.isErr:
          return Opt.some(false)
        let cli = cliRes.get
        defer:
          await cli.close()
        # The continuous `notAfter` timer closes the live stream
        let r =
          try:
            await cli.readFrame().wait(chronos.milliseconds(ms + 5_000 * Slow))
          except AsyncTimeoutError:
            return Opt.some(false)
          except CancelledError:
            return Opt.some(false)
        Opt.some(r.isErr or r.get.isNone)

      var ms = 2_000
      var closed = Opt.none(bool)
      while closed.isNone:
        closed = waitFor testServerNotAfterExpiry(ms)
        ms *= 2
      check closed == Opt.some(true)

    test "[RUN-1290] [RUN-1291] [RUN-1292] [RUN-1294] [RUN-1295] [SPEC RUNTIME §9.3.9.1] [PLAN-C2] consumer rejects share_control_connection: true on logos.remote.open.tls-tcp and accepts false":
      let badSrv = startMockOpenServer(partyB, shareControlConn = true)
      let goodSrv = startMockOpenServer(partyB, shareControlConn = false)
      defer:
        stopMockOpenServer(badSrv)
        stopMockOpenServer(goodSrv)

      let p = newOpenPair(
        extraSrcBindings = @[
          openApBinding(partyB.id, badSrv.port, badSrv.port, OpenMeterId),
          openApBinding(partyB.id, goodSrv.port, goodSrv.port, OpenMeterId),
        ]
      )
      defer:
        p.close()

      # 1. Mock server replying with `share_control_connection: true` -> MUST be rejected
      #    (Planted Negative Control #2)!
      let badEp = openBindingBytes(partyB.id, badSrv.port, badSrv.port, OpenMeterId)
      var rbBad: LogosRuntimeControlBinding
      let badRes = p.c1Rc.connectOpen(badEp, p.rcRoot, rbBad)
      check badRes.code == ecNotAuthorised
      check rbBad.vtable == nil and rbBad.state == nil
      check badSrv.hellos.load >= 1

      # 2. Control sanity: identical mock server with `share_control_connection: false` succeeds!
      let goodEp = openBindingBytes(partyB.id, goodSrv.port, goodSrv.port, OpenMeterId)
      var rbGood: LogosRuntimeControlBinding
      let goodRes = p.c1Rc.connectOpen(goodEp, p.rcRoot, rbGood)
      check goodRes.code == ecOk
      check rbGood.vtable != nil
      rbGood.vtable.release(addr rbGood)

    test "[RUN-1307] [TRN-0455] [TRN-0456] over Open Admission the source Runtime refuses a route that permits a marked method before it dials the provider":
      let srv = startMockOpenServer(partyB, shareControlConn = false)
      defer:
        stopMockOpenServer(srv)
      let p = newOpenPair(
        extraSrcBindings = @[openApBinding(partyB.id, srv.port, srv.port, OpenMeterId)]
      )
      defer:
        p.close()
      let vaultSet =
        acceptContractSet(readFile(coreKitDir / "vault_module.cddl")).tryGet
      let vaultRoot = vaultSet.primary.root
      let schema = encodeCbor(schemaResponse(vaultSet, vaultRoot).tryGet)
      let ep = openBindingBytes(partyB.id, srv.port, srv.port, OpenMeterId)
      var rb: LogosRuntimeControlBinding
      require p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
      # This target publishes a ready route that permits all of the vault's
      # methods, three of them marked.
      let est =
        rcCall(addr rb, "establish_route", p.establishReq(OpenMeterId, "k1", vaultRoot))
      require est.code == ecOk
      let route =
        LogosNSRuntimeControlEstablishRouteResponse.decode(est.bytes).tryGet.routes[0].route
      let dialed = srv.accepts.load
      check rb.materializeCode(p, route, vaultRoot, schema) == ecInvalidParams
      check srv.accepts.load == dialed
      # [IMPL-DECISION G1425] A contract whose interface marks the method, and
      # which marks none itself: a route to it carries no method of the interface,
      # so the provider is dialed.
      const sealed =
        "_interface = \"seal\"\n_sensitive = [\"seal.open_request\"]\n\n" &
        "seal.open_request = {\n  key: bstr .size (1..32),\n}\nseal.open_response = {}\n"
      var hex = ""
      for b in acceptContractSet(sealed).tryGet.primary.root:
        hex.add(toHex(int(b), 2).toLowerAscii)
      let
        plainSet = acceptContractSet(
          "_module = \"plain\"\n_implements = [h'" & hex & "']\n\n" &
            "plain.look_request = {}\nplain.look_response = {}\n",
          [sealed],
        ).tryGet
        plainRoot = plainSet.primary.root
        second = rcCall(
          addr rb, "establish_route", p.establishReq(OpenMeterId, "k2", plainRoot)
        )
      require second.code == ecOk
      let plainRoute =
        LogosNSRuntimeControlEstablishRouteResponse.decode(second.bytes).tryGet.routes[
          0
        ].route
      check rb.materializeCode(
        p, plainRoute, plainRoot, encodeCbor(schemaResponse(plainSet, plainRoot).tryGet)
      ) != ecInvalidParams
      check srv.accepts.load > dialed
      # A target that lets a scope pass which names what the contract does not
      # define: the interface's marked method, or nothing that anyone declares. Its
      # provider is not dialed, and gets no ticket. It is for the contract's own
      # method, and for the well-known `logos.schema`.
      let
        model = acceptContractSet(sealed).tryGet.primary.model
        own = plainSet.primary.model
        common = plainSet.context.commonModel
      for (key, item, defined) in [
        ("k3", @(declarationRoot(model, model.find("seal.open").get)), false),
        ("k4", newSeq[byte](32), false),
        ("k5", @(declarationRoot(own, own.find("plain.look").get)), true),
        ("k6", @(declarationRoot(common, common.find("logos.schema").get)), true),
      ]:
        checkpoint key
        let
          before = srv.accepts.load
          listed = rcCall(
            addr rb,
            "establish_route",
            p.establishReq(
              OpenMeterId,
              key,
              plainRoot,
              LogosNSRuntimeControlRouteAccess(methods: Opt.some(@[item])),
            ),
          )
        require listed.code == ecOk
        let code = rb.materializeCode(
          p,
          LogosNSRuntimeControlEstablishRouteResponse.decode(listed.bytes).tryGet.routes[
            0
          ].route,
          plainRoot,
          encodeCbor(schemaResponse(plainSet, plainRoot).tryGet),
        )
        check (code == ecInvalidParams) != defined
        check (srv.accepts.load > before) == defined
      rb.vtable.release(addr rb)

    test "[TRN-0484] [TRN-0485] [SPEC TRANSPORT §8.4.3.4] [PLAN-C3] constant-time exporter proof verified BEFORE one-time route_ticket redemption (bad proof does not consume ticket; valid proof redeems it once)":
      let p = newOpenPair(separateListeners = true)
      defer:
        p.close()

      proc runProofTest(
          ctrlPort, invPort: uint16,
          srvParty: Party,
          provider: string,
          rcRoot, meterRoot: Digest,
      ): Future[
          tuple[
            badCode: ErrorCode,
            badMsgEmpty: bool,
            badDetailAbsent: bool,
            goodOk: bool,
            replayCode: ErrorCode,
          ]
      ] {.async.} =
        let (ctrl, admRes, expBytes, routeRec) = await openRawControlAndEstablish(
          ctrlPort, invPort, srvParty, provider, rcRoot, meterRoot
        )
        defer:
          await ctrl.close()
        let rawTicket = routeRec.invocation.get.arm_1.ticket
        let invProv = OpenMeterModule
        let admRefBytes = encode(admRes.admission).tryGet
        let accBytes = encode(routeRec.access).tryGet
        let tkDigest = blake3(rawTicket)

        # Helper to compute valid proof for a provider TLS stream
        proc proofFor(prov: tlsstream.TlsStream): seq[byte] =
          let cb = prov.takeChannelBinding().tryGet
          let ctxHash = openProviderProofContextDigest(
            admRefBytes, expBytes, routeRec.route, meterRoot, accBytes, tkDigest, cb
          ).tryGet
          ctrl.exportKeyingMaterial(
            OpenProviderExporterLabel, ctxHash, OpenProviderProofLen
          ).tryGet

        # Attempt 1: 1-bit corrupted proof with VALID ticket -> MUST return uniform
        # NOT_AUTHORISED (no message, no detail) WITHOUT consuming `rawTicket`!
        let p1 = (await dialOpenRaw(invPort, srvParty)).tryGet
        var badProof = proofFor(p1)
        badProof[0] = badProof[0] xor 0x01'u8
        let badTok = encodeOpenProviderToken(rawTicket, badProof).tryGet
        let badHello = helloRequest(
          invProv, badTok, meterRoot, peerLimit = OpenFirstFrameLimit
        ).tryGet
        doAssert (await p1.writeFrame(badHello)).isOk
        let r1 = (await p1.readFrame()).tryGet.get
        let m1 = decodeMessage(r1.body, defaultLimits().payloadDepth).tryGet
        doAssert m1.kind == mkProtocolError
        result.badCode = m1.protocolError.code
        result.badMsgEmpty = m1.protocolError.message.isNone
        result.badDetailAbsent = m1.protocolError.detail.isNone
        await p1.close()

        # Attempt 2: VALID proof with the EXACT SAME `rawTicket` -> MUST SUCCEED
        # (proving Attempt 1 did NOT consume the one-time ticket! Planted Negative Control #3)
        let p2 = (await dialOpenRaw(invPort, srvParty)).tryGet
        let goodProof = proofFor(p2)
        let goodTok = encodeOpenProviderToken(rawTicket, goodProof).tryGet
        let goodHello = helloRequest(
          invProv, goodTok, meterRoot, peerLimit = OpenFirstFrameLimit
        ).tryGet
        doAssert (await p2.writeFrame(goodHello)).isOk
        let r2 = (await p2.readFrame()).tryGet.get
        let parsed2 = readHello(r2.body)
        result.goodOk = parsed2.isOk and parsed2.get[0].token.len == 0
        await p2.close()

        # Attempt 3: Replaying the now-consumed ticket with a fresh valid proof -> NOT_AUTHORISED!
        let p3 = (await dialOpenRaw(invPort, srvParty)).tryGet
        let replayProof = proofFor(p3)
        let replayTok = encodeOpenProviderToken(rawTicket, replayProof).tryGet
        let replayHello = helloRequest(
          invProv, replayTok, meterRoot, peerLimit = OpenFirstFrameLimit
        ).tryGet
        doAssert (await p3.writeFrame(replayHello)).isOk
        let r3 = (await p3.readFrame()).tryGet.get
        let m3 = decodeMessage(r3.body, defaultLimits().payloadDepth).tryGet
        doAssert m3.kind == mkProtocolError
        result.replayCode = m3.protocolError.code
        await p3.close()

      let res = waitFor runProofTest(
        p.ctrlPort, p.invPort, partyB, p.meterProv, p.rcRoot, p.meterRoot
      )
      check res.badCode == ecNotAuthorised
      check res.badMsgEmpty
      check res.badDetailAbsent
      check res.goodOk
      check res.replayCode == ecNotAuthorised

    test "[SPEC TRANSPORT §8.1.1] an Open Admission ticket opens no session once a renewal replaced its decision; the renewal's ticket opens one":
      let p = newOpenPair(separateListeners = true)
      defer:
        p.close()

      proc helloOf(
          ctrl: tlsstream.TlsStream,
          invPort: uint16,
          srvParty: Party,
          admission, expBytes: seq[byte],
          rec: LogosNSRuntimeControlRouteRecord,
          meterRoot: Digest,
      ): Future[ErrorCode] {.async.} =
        ## What a provider Hello with `rec`'s ticket gets.
        let ticket = rec.invocation.get.arm_1.ticket
        let s = (await dialOpenRaw(invPort, srvParty)).tryGet
        let ctxHash = openProviderProofContextDigest(
          admission,
          expBytes,
          rec.route,
          meterRoot,
          encode(rec.access).tryGet,
          blake3(ticket),
          s.takeChannelBinding().tryGet,
        ).tryGet
        let proof = ctrl.exportKeyingMaterial(
          OpenProviderExporterLabel, ctxHash, OpenProviderProofLen
        ).tryGet
        let hello = helloRequest(
          OpenMeterModule,
          encodeOpenProviderToken(ticket, proof).tryGet,
          meterRoot,
          peerLimit = OpenFirstFrameLimit,
        ).tryGet
        doAssert (await s.writeFrame(hello)).isOk
        let m = decodeMessage(
          (await s.readFrame()).tryGet.get.body, defaultLimits().payloadDepth
        ).tryGet
        await s.close()
        if m.kind == mkProtocolError: m.protocolError.code else: ecOk

      proc run(
          ctrlPort, invPort: uint16,
          srvParty: Party,
          provider: string,
          rcRoot, meterRoot: Digest,
      ): Future[tuple[old, renewed: ErrorCode]] {.async.} =
        let (ctrl, admRes, expBytes, rec) = await openRawControlAndEstablish(
          ctrlPort, invPort, srvParty, provider, rcRoot, meterRoot
        )
        let docs = rcDocuments()
        let set = acceptContractSet(
          docs[0], docs[1], docs[2], AcceptOptions(system: true)
        ).tryGet
        var conn = callerConn(boundary(set, set.primary.root).tryGet, firstId = 100)
        let (_, frame) = session.request(
          conn,
          "renew_route",
          decodeCbor(
            encode(
              LogosNSRuntimeControlRenewRouteRequest(
                request_key: "raw-oa-renew", route: rec.route
              )
            ).tryGet
          ).tryGet,
        ).tryGet
        doAssert (await ctrl.writeFrame(frame)).isOk
        let evs = conn.receive((await ctrl.readFrame()).tryGet.get.body)
        doAssert evs.len == 1 and evs[0].kind == ceResponse and evs[0].outcome.ok
        let renewed = LogosNSRuntimeControlRenewRouteResponse.decode(
          encodeCbor(evs[0].outcome.response)
        ).tryGet.route
        let admission = encode(admRes.admission).tryGet
        result.old =
          await helloOf(ctrl, invPort, srvParty, admission, expBytes, rec, meterRoot)
        result.renewed = await helloOf(
          ctrl, invPort, srvParty, admission, expBytes, renewed, meterRoot
        )
        await ctrl.close()

      let res =
        waitFor run(p.ctrlPort, p.invPort, partyB, p.meterProv, p.rcRoot, p.meterRoot)
      check res.old == ecNotAuthorised
      check res.renewed == ecOk

    test "[TRN-0420] [TRN-0421] [CAP-0501] [CAP-0502] [RUN-1289] [RUN-1302] [SPEC RUNTIME §9.3.9] uniform NOT_AUTHORISED (no message/detail) for non-opting provider, denied admission_scope, concurrency cap, and restricted Control surface":
      # Part A: Non-opting provider (`accepts_admission_reference == false`),
      # concurrency cap (limit=1), and restricted Control surface (Planted Negative Control #4)!
      let p = newOpenPair(openAssocLimit = 1, exportNonOpting = true)
      defer:
        p.close()

      proc rawHelloError(
          port, invPort: uint16, srvParty: Party, provider: string, rcRoot: Digest
      ): Future[tuple[code: ErrorCode, noMsg: bool, noDetail: bool]] {.async.} =
        let s = (await dialOpenRaw(port, srvParty)).tryGet
        defer:
          await s.close()
        let expBytes = encode(openExportRef(invPort, provider)).tryGet
        let hReq = helloRequest(
          "logos_runtime_control", expBytes, rcRoot, peerLimit = OpenFirstFrameLimit
        ).tryGet
        doAssert (await s.writeFrame(hReq)).isOk
        let resp = (await s.readFrame()).tryGet.get
        let m = decodeMessage(resp.body, defaultLimits().payloadDepth).tryGet
        doAssert m.kind == mkProtocolError
        (
          m.protocolError.code, m.protocolError.message.isNone,
          m.protocolError.detail.isNone,
        )

      # 1. Non-opting provider (`plain_meter` has `accepts_admission_reference == false`)
      let nonOptErr =
        waitFor rawHelloError(p.ctrlPort, p.invPort, partyB, p.nonOptProv, p.rcRoot)
      check nonOptErr.code == ecNotAuthorised
      check nonOptErr.noMsg
      check nonOptErr.noDetail

      # 2. Admit 1 valid Open Admission Control association (hits openAssocLimit = 1)
      let ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
      var rb: LogosRuntimeControlBinding
      let cr1 = p.c1Rc.connectOpen(ep, p.rcRoot, rb)
      if cr1.code != ecOk:
        echo "  test5 connectOpen failed: ", cr1
      require cr1.code == ecOk

      # 3. Second concurrent Control association exceeds openAssocLimit=1 -> uniform NOT_AUTHORISED
      let capErr =
        waitFor rawHelloError(p.ctrlPort, p.invPort, partyB, p.meterProv, p.rcRoot)
      check capErr.code == ecNotAuthorised
      check capErr.noMsg
      check capErr.noDetail

      # 4. Restricted Control surface: ONLY establish_route / renew_route / close_route
      #    for the admitted export provider (`single` cardinality)!
      check rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecNotAuthorised
      check rcCall(addr rb, "list_modules", @[0xA0'u8]).code == ecNotAuthorised
      let descReq = encode(
        LogosNSRuntimeControlDescribeProviderRequest(
          provider: rc_types.LogosNSRuntimeModuleProviderAddress(
            runtime_instance_id: Opt.some(partyB.id), provider: p.meterProv
          )
        )
      ).tryGet
      check rcCall(addr rb, "describe_provider", descReq).code == ecNotAuthorised

      # RC subscribe rejected with NOT_AUTHORISED
      proc dummyEv(
          ev: cstring, data: ptr UncheckedArray[uint8], len: csize_t, ud: pointer
      ) {.cdecl, gcsafe, raises: [].} =
        discard

      var subId: LogosSubscriptionId
      let subRes =
        rb.vtable.subscribe(addr rb, "route_lifecycle", dummyEv, nil, addr subId)
      check ErrorCode(subRes.code) == ecNotAuthorised

      # establish_route with `all-runtime-visible` rejected with NOT_AUTHORISED
      let allCardReq = encode(
        LogosNSRuntimeControlEstablishRouteRequest(
          contract: SchemaCommitment(schema_root: @(p.meterRoot)),
          cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
            kind:
              LogosNSRuntimeControlProviderRequirementCardinalityKind.All_runtime_visible
          ),
          access: LogosNSRuntimeControlRouteAccess(),
          request_key: "oa-all-card",
        )
      ).tryGet
      check rcCall(addr rb, "establish_route", allCardReq).code == ecNotAuthorised

      # establish_route naming a different provider rejected with NOT_AUTHORISED
      let wrongProvReq = encode(
        LogosNSRuntimeControlEstablishRouteRequest(
          contract: SchemaCommitment(schema_root: @(p.meterRoot)),
          cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
            kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
          ),
          provider: Opt.some(
            rc_types.LogosNSRuntimeModuleProviderAddress(
              runtime_instance_id: Opt.some(partyB.id), provider: p.nonOptProv
            )
          ),
          access: LogosNSRuntimeControlRouteAccess(),
          request_key: "oa-wrong-prov",
        )
      ).tryGet
      check rcCall(addr rb, "establish_route", wrongProvReq).code == ecNotAuthorised
      rb.vtable.release(addr rb)

      # Part B: Denied `admission_scope` in CA -> identical uniform NOT_AUTHORISED (no msg/detail)
      let pDeny = newOpenPair(allowAdmission = false)
      defer:
        pDeny.close()
      let denyErr = waitFor rawHelloError(
        pDeny.ctrlPort, pDeny.invPort, partyB, pDeny.meterProv, pDeny.rcRoot
      )
      check denyErr.code == ecNotAuthorised
      check denyErr.noMsg
      check denyErr.noDetail

    test "[TRN-0378] [TRN-0420] [TRN-0421] [RUN-1295] an Open Admission Hello whose evaluation outlasts the verdict limit is refused NOT_AUTHORISED while the authority still works, and the allow that comes later leaves no admission":
      resetFake()
      putEnv("LCN_REMOTE_TEST_VERDICT_MS", $(1_000 * Slow))
      let p = newOpenPair(openAssocLimit = 1, dstFakeCa = true)
      delEnv("LCN_REMOTE_TEST_VERDICT_MS")
      defer:
        release()
        p.close()

      proc hello(): tlsstream.TlsStream =
        ## A Control connection that has sent its Hello.
        let s = (waitFor dialOpenRaw(p.ctrlPort, partyB)).tryGet
        let expBytes = encode(openExportRef(p.invPort, p.meterProv)).tryGet
        let hReq = helloRequest(
          "logos_runtime_control", expBytes, p.rcRoot, peerLimit = OpenFirstFrameLimit
        ).tryGet
        doAssert (waitFor s.writeFrame(hReq)).isOk
        s

      proc answer(s: tlsstream.TlsStream): Opt[Message] =
        ## What it is answered within 5 s; none: nothing.
        let f = s.readFrame()
        if not waitFor(f.withTimeout(chronos.milliseconds(5_000 * Slow))):
          return Opt.none(Message)
        let got = f.value
        if got.isErr or got.get.isNone:
          return Opt.none(Message)
        Opt.some(decodeMessage(got.get.get.body, defaultLimits().payloadDepth).tryGet)

      proc admissions(): int =
        p.dst.diagnostics().countIt("admitted for provider" in it)

      setScript(rule(vHang, "admission"))
      hold()
      let late = hello()
      # The limit can end first on a slow host; the evaluation is still made.
      check waitUntil(
        proc(): bool =
          hanging.load == 1
      )
      let refused = late.answer()
      check hanging.load == 1 # the authority still works on it
      check refused.isSome
      if refused.isSome:
        check refused.get.kind == mkProtocolError
        if refused.get.kind == mkProtocolError:
          check refused.get.protocolError == InvocationFailure(code: ecNotAuthorised)
      check admissions() == 0

      # The allow comes for a connection that is gone. Were its admission kept,
      # the limit of one association would refuse every later Hello.
      release()
      let decided = proc(): bool {.gcsafe.} =
        {.cast(gcsafe).}:
          admissions() == 1
      check waitUntil(decided)
      var admitted = false
      for _ in 0 ..< 50:
        let s = hello()
        let a = s.answer()
        admitted = a.isSome and a.get.kind == mkHello
        waitFor s.close()
        if admitted:
          break
        sleep(100)
      check admitted
      waitFor late.close()

    proc rcCaller(): CallerConn =
      ## The caller's side of a Runtime Control connection past its Hello.
      let docs = rcDocuments()
      let set =
        acceptContractSet(docs[0], docs[1], docs[2], AcceptOptions(system: true)).tryGet
      callerConn(boundary(set, set.primary.root).tryGet)

    test "[TRN-0378] [TRN-0379] the Runtime holds a caller's Runtime Control requests up to pending_request_bytes and the one that passes it, however fast they come; every one is answered, and small ones wait for nothing":
      const
        Size = 1024 * 1024
        Many = 12
      resetFake()
      let p = newOpenPair(dstFakeCa = true)
      defer:
        setCloseRouteDelayForTests(0)
        p.close()
      let s = p.sentOpenHello()
      check s.openAnswer().get.kind == mkHello
      var conn = rcCaller()
      proc ask(conn: var CallerConn, route: string, padding = 0): seq[byte] =
        ## A `close_route`; with `padding`, one whose route is longer than its
        ## schema allows, which no stranger checks before it sends it.
        proc params(route: string): CborValue =
          parseDiag("{\"route\": \"" & route & "\"}").tryGet

        let sent = session.request(conn, "close_route", params(route)).tryGet[1]
        if padding == 0:
          return sent
        var m = envelope.decodeMessage(sent, defaultLimits().payloadDepth).tryGet
        m.request.params = params("r".repeat(padding))
        envelope.encodeMessage(m).tryGet

      # Each takes a while on a worker, as on a loaded Runtime.
      setCloseRouteDelayForTests(200)
      discard mostHeldForTests()
      var writes: seq[Future[Result[void, string]].Raising([CancelledError])]
      for i in 1 .. Many:
        writes.add(s.writeFrame(conn.ask("r" & $i, padding = Size)))
      proc answers(n: int): seq[uint64] =
        while result.len < n:
          let frame = (waitFor s.readFrame().wait(chronos.seconds(60 * Slow))).valueOr:
            break
          if frame.isNone:
            break
          let m =
            envelope.decodeMessage(frame.get.body, defaultLimits().payloadDepth).tryGet
          doAssert m.kind == mkResponse
          if m.response.id notin result:
            result.add(m.response.id)

      check answers(Many).len == Many
      for w in writes:
        check (waitFor w).isOk
      check mostHeldForTests() in Size .. 64 * 1024 + Size + 2 * 1024

      # Within the limit they all run at once: a Cancel for one could be read.
      for i in 1 .. 20:
        check (waitFor s.writeFrame(conn.ask("r" & $i))).isOk
      check answers(20).len == 20
      check mostHeldForTests() > 10 * 1024
      waitFor s.close()

    test "[CAP-0523] [CAP-0525] [CAP-0527] [RUN-1278] [RUN-1279] [RUN-1287] [RUN-1297] [RUN-1298] [RUN-1299] [RUN-1300] [RUN-1329] [SPEC RUNTIME §9.3.9.2] [PLAN-C4] association sharing, conflicting-address NOT_READY with 0 accepts, Control keepalive after binding release, a re-evaluation with its own end, and exact revocation causes":
      # Part A: Sharing + Conflicting-address NOT_READY with 0 network accepts
      #         (Planted Negative Control #5) + Control keepalive after binding release!
      block:
        let conflictSrv = startMockOpenServer(partyB, shareControlConn = false)
        defer:
          stopMockOpenServer(conflictSrv)
        # Use openAssocLimit = 1 on target B: if the 2nd identical connect_remote
        # opened a second Control TLS connection, target B would reject it with
        # NOT_AUTHORISED! Its success proves association sharing on the same Control conn!
        let p = newOpenPair(openAssocLimit = 1, conflictCtrlPort = conflictSrv.port)
        defer:
          p.close()

        let ep1 = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
        let epConflict =
          openBindingBytes(partyB.id, conflictSrv.port, p.invPort, p.meterProv)
        var rb1, rb2, rbConflict: LogosRuntimeControlBinding

        let crA = p.c1Rc.connectOpen(ep1, p.rcRoot, rb1)
        if crA.code != ecOk:
          echo "  test6A connectOpen failed: ", crA
        require crA.code == ecOk
        # Identical (target, export, address) shares the single live Control association!
        require p.c1Rc.connectOpen(ep1, p.rcRoot, rb2).code == ecOk
        # Conflicting Control address for same (target, export) -> immediate NOT_READY
        # with ZERO network accepts on `conflictSrv` (Planted Negative Control #5)!
        let confRes = p.c1Rc.connectOpen(epConflict, p.rcRoot, rbConflict)
        check confRes.code == ecNotReady
        check rbConflict.vtable == nil and rbConflict.state == nil
        check conflictSrv.accepts.load == 0

        # Establish & materialize route on rb1, then release BOTH rb1 and rb2:
        # Control association MUST stay alive while the route is active!
        let estReq = encode(
          LogosNSRuntimeControlEstablishRouteRequest(
            contract: SchemaCommitment(schema_root: @(p.meterRoot)),
            cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
              kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
            ),
            provider: Opt.some(
              rc_types.LogosNSRuntimeModuleProviderAddress(
                runtime_instance_id: Opt.some(partyB.id), provider: p.meterProv
              )
            ),
            access: LogosNSRuntimeControlRouteAccess(),
            request_key: "oa-keepalive-1",
          )
        ).tryGet
        let estCall = rcCall(addr rb1, "establish_route", estReq)
        check estCall.code == ecOk
        let routeId =
          LogosNSRuntimeControlEstablishRouteResponse.decode(estCall.bytes).tryGet.routes[
            0
          ].route
        var rh: LogosRouteHandle
        var mRoot = ContractRoot(p.meterRoot)
        require ErrorCode(
          rb1.vtable.materializeRoute(
            addr rb1,
            cstring(routeId),
            addr mRoot,
            cast[ptr UncheckedArray[uint8]](unsafeAddr p.meterSchema[0]),
            csize_t(p.meterSchema.len),
            addr rh,
          ).code
        ) == ecOk
        # Release BOTH connect_remote bindings while route & provider session live!
        rb1.vtable.release(addr rb1)
        rb2.vtable.release(addr rb2)
        # Provider call STILL succeeds!
        check callRouteRead(addr rh, 3).code == ecOk
        # Forwarded renew_route on LOCAL RC STILL succeeds over the kept-alive Control conn!
        let renReq = encode(
          LogosNSRuntimeControlRenewRouteRequest(
            route: routeId, request_key: "oa-fwd-ren"
          )
        ).tryGet
        let renRes = p.c1Rc.rcCall("renew_route", renReq)
        check renRes.code == ecOk
        check callRouteRead(addr rh, 4).code == ecOk
        # Forwarded close_route on LOCAL RC succeeds and tears down cleanly
        let clsReq =
          encode(LogosNSRuntimeControlCloseRouteRequest(route: routeId)).tryGet
        check p.c1Rc.rcCall("close_route", clsReq).code == ecOk
        rh.vtable.release(addr rh)

      # Part B: [SPEC CA §8 l.1026-1034; IMPL-DECISION G1489] every fresh decision
      #         gives the admission its own end, also after a policy change.
      block:
        var life = realEnd((when defined(windows): 10_000 else: 2_500) * Slow)
        while true:
          let p = newOpenPair(admissionValidityMs = uint64(life.ms))
          defer:
            p.close()
          let ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
          var rb: LogosRuntimeControlBinding
          life.begin()
          let opened = p.openRoute(ep, p.meterProv, "oa-exp-1", rb)
          if life.tooSoon:
            if opened.code == ecOk:
              rb.vtable.release(addr rb)
            continue
          checkpoint opened.msg
          require opened.code == ecOk
          let firstEnd = nowWallMs() + uint64(life.ms) # or a moment before
          let ca = authorityFor(p.dstCaDir).get
          let longerPol = buildOpenTargetPolicy(
            p.invPort,
            p.meterRoot,
            @[p.meterProv],
            allowAdmission = true,
            admissionValidityMs = 600_000'u64,
            decisionValidityMs = 600_000'u64,
          )
          check ca.replacePolicy(longerPol).isOk
          while nowWallMs() < firstEnd + 200:
            sleep(20)
          check p.dstAdminRc.failureCodeOf(opened.route) == ""
          check rcCall(
            addr rb,
            "renew_route",
            encode(
              LogosNSRuntimeControlRenewRouteRequest(
                route: opened.route, request_key: "oa-exp-renew"
              )
            ).tryGet,
          ).code == ecOk
          rb.vtable.release(addr rb)
          break

      # Part C: Exact revocation causes `export-disabled`, `listener-disabled`,
      #         and `authority-revoked`!
      for causeKind in ["export-disabled", "listener-disabled", "authority-revoked"]:
        let p = newOpenPair()
        defer:
          p.close()
        let ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
        var rb: LogosRuntimeControlBinding
        require p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
        let estReq = encode(
          LogosNSRuntimeControlEstablishRouteRequest(
            contract: SchemaCommitment(schema_root: @(p.meterRoot)),
            cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
              kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
            ),
            provider: Opt.some(
              rc_types.LogosNSRuntimeModuleProviderAddress(
                runtime_instance_id: Opt.some(partyB.id), provider: p.meterProv
              )
            ),
            access: LogosNSRuntimeControlRouteAccess(),
            request_key: "oa-rev-" & causeKind,
          )
        ).tryGet
        let estCall = rcCall(addr rb, "establish_route", estReq)
        if estCall.code != ecOk:
          echo "  establish_route failed: ", estCall.code, " ", estCall.msg
        require estCall.code == ecOk
        let routeId =
          LogosNSRuntimeControlEstablishRouteResponse.decode(estCall.bytes).tryGet.routes[
            0
          ].route
        case causeKind
        of "export-disabled":
          let disExp = encode(
            LogosNSRuntimeControlSetProviderExportRequest(
              `export`: LogosNSRuntimeControlProviderExportRecord(
                listener: openTlsAt(p.invPort),
                provider:
                  rc_types.LogosNSRuntimeModuleProviderAddress(provider: p.meterProv),
                enabled: false,
              )
            )
          ).tryGet
          check p.dstAdminRc.rcCall("set_provider_export", disExp).code == ecOk
        of "listener-disabled":
          let disLst = encode(
            LogosNSRuntimeControlSetRemoteListenerRequest(
              listener: LogosNSRuntimeControlRemoteListenerRecord(
                address: openTlsAt(p.ctrlPort),
                enabled: false,
                runtime_control_enabled: false,
              )
            )
          ).tryGet
          check p.dstAdminRc.rcCall("set_remote_listener", disLst).code == ecOk
        of "authority-revoked":
          let ca = authorityFor(p.dstCaDir).get
          let denyPol = buildOpenTargetPolicy(
            p.invPort,
            p.meterRoot,
            @[p.meterProv],
            allowAdmission = false,
            allowProviderAccess = true,
          )
          check ca.replacePolicy(denyPol).isOk
        else:
          discard
        let expectedCause = causeKind
        check waitUntil(
          proc(): bool =
            p.dstAdminRc.failureCodeOf(routeId) == expectedCause,
          ms = 5000,
        )
        rb.vtable.release(addr rb)

    proc materializeRoute(
        rc: ptr LogosRuntimeControlBinding,
        routeId: string,
        root: Digest,
        schema: seq[byte],
        rh: var LogosRouteHandle,
    ): tuple[code: ErrorCode, msg: string] =
      var mRoot = ContractRoot(root)
      let r = rc.vtable.materializeRoute(
        rc,
        cstring(routeId),
        addr mRoot,
        cast[ptr UncheckedArray[uint8]](unsafeAddr schema[0]),
        csize_t(schema.len),
        addr rh,
      )
      (ErrorCode(r.code), (if r.message == nil: "" else: $r.message))

    test "[TRN-0378] [TRN-0379] an enrolled Runtime is admitted and served while more strangers than there are workers wait for an authority that does not answer them, and a Hello that waits is not evaluated any more once the Runtime knows that its connection is gone":
      resetFake()
      let mutualPort = freePort()
      putEnv("LCN_REMOTE_TEST_VERDICT_MS", $(3_000 * Slow))
      let p = newOpenPair(dstFakeCa = true, mutualPort = mutualPort)
      delEnv("LCN_REMOTE_TEST_VERDICT_MS")
      defer:
        release()
        p.close()
      setScript(rule(vHang, "admission"))
      hold()
      # `remoterc.nim` has eight workers for all connections, four of them for
      # strangers.
      var strangers: seq[tlsstream.TlsStream]
      for _ in 1 .. 12:
        strangers.add(p.sentOpenHello())
      check waitUntil(
        proc(): bool =
          hanging.load == 2
      )

      let s = (
        waitFor tlsstream.connect(
          TlsTcpAddress(host: "127.0.0.1", port: mutualPort, profile: TlsTcpProfile),
          clientContext(partyA),
          pinnedCheck([partyB]),
          keySigner(partyA.key, tlsClient),
          fastConfig(),
        )
      ).tryGet
      let who = encode(
        rc_types.LogosNSRuntimeModuleInstanceAddress(
          runtime_instance_id: partyA.id, module_instance_id: "c1"
        )
      ).tryGet
      let hello = helloRequest(
        "logos_runtime_control", who, p.rcRoot, peerLimit = MinFrameLimit
      ).tryGet
      check (waitFor s.writeFrame(hello)).isOk
      check s.openAnswer().get.kind == mkHello
      var conn = rcCaller()
      let request = session.request(conn, "list_routes", parseDiag("{}").tryGet).tryGet
      check (waitFor s.writeFrame(request[1])).isOk
      let answer = s.openAnswer().get
      check answer.kind == mkResponse
      check answer.response.ok
      check hanging.load == 2
      waitFor s.close()

      # No Hello waits longer than the verdict limit. Of the twelve only the four
      # that had a worker are decided after it. The listener's process refuses the
      # others before it tells the Runtime that they are gone; a worker that
      # became free in between would take one, so the authority is silent until
      # the Runtime has dropped them all.
      for x in strangers:
        check x.openAnswer().get.kind == mkProtocolError
        waitFor x.close()
      check waitUntil(
        proc(): bool =
          openWaitingForTests() == 0
      )
      release()
      let again = p.sentOpenHello()
      check again.openAnswer().get.kind == mkHello
      check p.dst.diagnostics().countIt("admitted for provider" in it) in 1 .. 5
      waitFor again.close()

    test "[RUN-0525] [CAP-0289] an event of the provider reaches a consumer without an enrollment that subscribed; with an empty publish_events list on its route, or without the provider's own publish-event rule, it subscribes all the same and no event arrives":
      type Heard = object
        count: Atomic[int]
        value: Atomic[uint64]

      proc onEvent(
          name: cstring,
          data: ptr UncheckedArray[uint8],
          len: csize_t,
          userData: pointer,
      ) {.cdecl, gcsafe, raises: [].} =
        let h = cast[ptr Heard](userData)
        let e = decode(MeterChangedEvent, data.toOpenArray(0, int(len) - 1))
        if e.isOk:
          h.value.store(e.get.value)
        h.count += 1

      for (publisher, listed, arrives) in [
        (OpenMeterId, true, true), (OpenMeterId, false, false), ("", true, false)
      ]:
        checkpoint("publisher " & publisher & ", listed " & $listed)
        let p = newOpenPair(publisher = publisher)
        defer:
          p.close()
        var rb: LogosRuntimeControlBinding
        require p.c1Rc.connectOpen(
          openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv), p.rcRoot, rb
        ).code == ecOk
        var access = LogosNSRuntimeControlRouteAccess()
        if not listed:
          access.publish_events = Opt.some(newSeq[seq[byte]]())
        let est = rcCall(
          addr rb, "establish_route", p.establishReq(p.meterProv, "k1", access = access)
        )
        require est.code == ecOk
        let route =
          LogosNSRuntimeControlEstablishRouteResponse.decode(est.bytes).tryGet.routes[0].route
        var rh: LogosRouteHandle
        require materializeRoute(addr rb, route, p.meterRoot, p.meterSchema, rh).code ==
          ecOk
        var heard: Heard
        var id: LogosSubscriptionId
        check ErrorCode(
          rh.vtable.subscribe(
            addr rh, "meter.changed_event", onEvent, addr heard, addr id
          ).code
        ) == ecOk
        for n in 1 .. 3:
          check callRouteRead(addr rh, 15).code == ecOk
        if arrives:
          let all = proc(): bool {.gcsafe.} =
            {.cast(gcsafe).}:
              heard.count.load == 3
          check waitUntil(all)
          check heard.value.load == 150
        else:
          # The provider published three times; a later answer came the same way.
          check callRouteRead(addr rh, 3).code == ecOk
          sleep(500 * Slow)
          check heard.count.load == 0
        check ErrorCode(rh.vtable.unsubscribe(addr rh, id).code) == ecOk
        rh.vtable.release(addr rh)
        rb.vtable.release(addr rb)

    test "[RUN-0567] [IMPL-DECISION G1425] a route whose access lists what its contract defines, a method of its own or logos.schema, is opened by the consumer's Runtime and served, and it carries no other method":
      let p = newOpenPair()
      defer:
        p.close()
      let
        meterSet = acceptSchemaResponse(p.meterSchema).tryGet
        own = meterSet.primary.model
        common = meterSet.context.commonModel
      var rb: LogosRuntimeControlBinding
      require p.c1Rc.connectOpen(
        openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv), p.rcRoot, rb
      ).code == ecOk
      for (key, item, reads) in [
        ("own", @(declarationRoot(own, own.find("meter.read").get)), true),
        ("schema", @(declarationRoot(common, common.find("logos.schema").get)), false),
      ]:
        checkpoint key
        let est = rcCall(
          addr rb,
          "establish_route",
          p.establishReq(
            p.meterProv,
            key,
            access = LogosNSRuntimeControlRouteAccess(methods: Opt.some(@[item])),
          ),
        )
        require est.code == ecOk
        let route =
          LogosNSRuntimeControlEstablishRouteResponse.decode(est.bytes).tryGet.routes[0].route
        var rh: LogosRouteHandle
        require materializeRoute(addr rb, route, p.meterRoot, p.meterSchema, rh).code ==
          ecOk
        check callRouteRead(addr rh, 7).code == (if reads: ecOk else: ecNotAuthorised)
        let empty = [0xA0'u8]
        var
          answer: ptr UncheckedArray[uint8]
          len: csize_t
        let r = rh.vtable.call(
          addr rh,
          "schema",
          cast[ptr UncheckedArray[uint8]](unsafeAddr empty[0]),
          1,
          addr answer,
          addr len,
        )
        check ErrorCode(r.code) == (if reads: ecNotAuthorised else: ecOk)
        if answer != nil:
          check @(answer.toOpenArray(0, int(len) - 1)) == p.meterSchema
          rh.vtable.releaseResponse(addr rh, answer, len)
        rh.vtable.release(addr rh)
      rb.vtable.release(addr rb)
    test "[RUN-1299] [TRN-0378] [TRN-0379] [TRN-0381] what this Runtime opens to others has a limit for each consumer and one for all: a connect_remote past either is MODULE_ERROR and contacts nobody, one being opened counts, and a place comes back with its end":
      let
        srv = startMockOpenServer(partyB, shareControlConn = false)
        stalled =
          startMockOpenServer(partyB, shareControlConn = false, stallHello = true)
      defer:
        stopMockOpenServer(srv)
        stopMockOpenServer(stalled)
      var binds = @[openApBinding(partyB.id, stalled.port, stalled.port, "prov-s")]
      for n in 1 .. 4:
        binds.add(openApBinding(partyB.id, srv.port, srv.port, "prov-" & $n))
      let p = newOpenPair(
        extraSrcBindings = binds,
        srcLimits = proc(l: var EngineLimits) =
          l.openMaxOutgoingPerConsumer = 2
          l.openMaxOutgoing = 3,
      )
      defer:
        p.close()
      discard p.src.create(
        ModuleRecord(module: ClientModule, strategy: stDirectStatic, binding: "client"),
        "c2",
      ).tryGet
      doAssert p.src.start("c2").tryGet.state == msReady
      let c2Rc = lastClientRc()

      proc dial(
          rc: ptr LogosRuntimeControlBinding, n: int, rb: var LogosRuntimeControlBinding
      ): tuple[code: ErrorCode, msg: string] =
        rc.connectOpen(
          openBindingBytes(partyB.id, srv.port, srv.port, "prov-" & $n), p.rcRoot, rb
        )

      type Stall = object
        rc: ptr LogosRuntimeControlBinding
        ep: seq[byte]
        root: Digest
        code: Atomic[int]

      proc stall(s: ptr Stall) {.thread.} =
        var rb: LogosRuntimeControlBinding
        let r = s.rc.connectOpen(s.ep, s.root, rb)
        if r.code == ecOk:
          rb.vtable.release(addr rb)
        s.code.store(ord(r.code))

      # One live and one whose Hello has no answer yet.
      var a1, a1too, a2, b1, b2: LogosRuntimeControlBinding
      check p.c1Rc.dial(1, a1).code == ecOk
      var pending = Stall(
        rc: p.c1Rc,
        ep: openBindingBytes(partyB.id, stalled.port, stalled.port, "prov-s"),
        root: p.rcRoot,
      )
      pending.code.store(-1)
      var th: Thread[ptr Stall]
      createThread(th, stall, addr pending)
      check waitUntil(
        proc(): bool =
          stalled.hellos.load == 1
      )
      let past = p.c1Rc.dial(2, a2)
      check past.code == ecModule
      check "of one consumer" in past.msg
      check a2.vtable == nil
      # Another binding to a target and export it has is no further association.
      check p.c1Rc.dial(1, a1too).code == ecOk
      a1too.vtable.release(addr a1too)

      # The other consumer has room, the Runtime for one more.
      check c2Rc.dial(1, b1).code == ecOk
      let full = c2Rc.dial(2, b2)
      check full.code == ecModule
      check "of this Runtime" in full.msg
      check srv.accepts.load == 2
      # The answer may come first.
      let noted = proc(): bool {.gcsafe.} =
        {.cast(gcsafe).}:
          p.src.diagnostics().countIt("limit of Open Admission associations of" in it) ==
            2
      check waitUntil(noted)

      # A released one leaves its place, and so does one that never opened.
      b1.vtable.release(addr b1)
      let room = proc(): bool {.gcsafe.} =
        {.cast(gcsafe).}:
          c2Rc.dial(2, b2).code == ecOk
      check waitUntil(room)
      stalled.stopping.store(true)
      joinThread(th)
      check pending.code.load == ord(ecTransport)
      check p.c1Rc.dial(2, a2).code == ecOk
      for rb in [addr a1, addr a2, addr b2]:
        rb.vtable.release(rb)

    test "[CORE3D-F1] TargetCore.armFold preserves openCtx after folded handshake failures so subsequent Open Admission succeeds":
      # Wrong-cert server presenting `partyC` while source trusts `partyB` ->
      # triggers two TLS verification failures within FailFold window, arming
      # `r.fold` on `TargetCore` for `partyB`.
      let partyC = newParty(IdC)
      defer:
        partyC.free()
      let wrongSrv = startMockOpenServer(partyC, shareControlConn = false)
      defer:
        stopMockOpenServer(wrongSrv)
      let p = newOpenPair()
      defer:
        p.close()
      # Source policy allows connecting to both wrongSrv.port and p.ctrlPort.
      let srcCa = authorityFor(p.srcCaDir).get
      let allowBothPol = buildSourcePolicy(
        partyB.id,
        remoteUseBindings = @[
          openApBinding(partyB.id, p.ctrlPort, p.invPort, p.meterProv),
          openApBinding(partyB.id, wrongSrv.port, p.invPort, p.meterProv),
        ],
      )
      check srcCa.replacePolicy(allowBothPol).isOk
      let badEp = openBindingBytes(partyB.id, wrongSrv.port, p.invPort, p.meterProv)
      for _ in 0 ..< 2:
        var rbBad: LogosRuntimeControlBinding
        let failRes = p.c1Rc.connectOpen(badEp, p.rcRoot, rbBad)
        check failRes.code != ecOk
      # Subsequent valid Open Admission on the SAME TargetCore MUST succeed (`ecOk`),
      # NOT fail with `ecModule` ("Open Admission TLS client context unavailable")!
      let goodEp = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
      var rb: LogosRuntimeControlBinding
      let okRes = p.c1Rc.connectOpen(goodEp, p.rcRoot, rb)
      require okRes.code == ecOk
      defer:
        rb.vtable.release(addr rb)
      let estReq = encode(
        LogosNSRuntimeControlEstablishRouteRequest(
          contract: SchemaCommitment(schema_root: @(p.meterRoot)),
          cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
            kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
          ),
          provider: Opt.some(
            rc_types.LogosNSRuntimeModuleProviderAddress(
              runtime_instance_id: Opt.some(partyB.id), provider: p.meterProv
            )
          ),
          access: LogosNSRuntimeControlRouteAccess(),
          request_key: "oa-f1-ok",
        )
      ).tryGet
      let estCall = rcCall(addr rb, "establish_route", estReq)
      require estCall.code == ecOk
      let routeId =
        LogosNSRuntimeControlEstablishRouteResponse.decode(estCall.bytes).tryGet.routes[
          0
        ].route
      var rh: LogosRouteHandle
      require materializeRoute(addr rb, routeId, p.meterRoot, p.meterSchema, rh).code ==
        ecOk
      defer:
        rh.vtable.release(addr rh)
      check callRouteRead(addr rh, 11).code == ecOk

    test "[CORE3D-F2] source remote_use_scope revocation tears down retained OpenAssoc after connect_remote binding release while holding an unmaterialized route":
      # Target allows at most 1 live Open Admission association (`openAssocLimit = 1`)
      # so closing the retained source Control TLS connection is directly observable
      # on the target as well as on the source.
      let p = newOpenPair(openAssocLimit = 1)
      defer:
        p.close()
      let ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
      var rb: LogosRuntimeControlBinding
      require p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
      let estReq = encode(
        LogosNSRuntimeControlEstablishRouteRequest(
          contract: SchemaCommitment(schema_root: @(p.meterRoot)),
          cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
            kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
          ),
          provider: Opt.some(
            rc_types.LogosNSRuntimeModuleProviderAddress(
              runtime_instance_id: Opt.some(partyB.id), provider: p.meterProv
            )
          ),
          access: LogosNSRuntimeControlRouteAccess(),
          request_key: "oa-f2-unmat",
        )
      ).tryGet
      let estCall = rcCall(addr rb, "establish_route", estReq)
      require estCall.code == ecOk
      let routeId =
        LogosNSRuntimeControlEstablishRouteResponse.decode(estCall.bytes).tryGet.routes[
          0
        ].route
      # Release connect_remote binding BEFORE materializing `routeId`!
      rb.vtable.release(addr rb)
      # Retained OpenAssoc stays alive before revocation (local renew_route succeeds).
      let renReq = encode(
        LogosNSRuntimeControlRenewRouteRequest(route: routeId, request_key: "oa-f2-ren")
      ).tryGet
      check p.c1Rc.rcCall("renew_route", renReq).code == ecOk

      # Now revoke source `remote_use_scope` policy while `a.bindingIds.len == 0`!
      let srcCa = authorityFor(p.srcCaDir).get
      check srcCa.replacePolicy(buildSourcePolicy(partyB.id, remoteUseBindings = @[])).isOk

      # Target MUST observe the retained Open Admission Control connection close
      # promptly (freeing the single concurrency slot so a raw Open Hello succeeds).
      proc rawOpenProbe(
          port, invPort: uint16, srvParty: Party, provider: string, rcRoot: Digest
      ): Future[bool] {.async.} =
        let s = (await dialOpenRaw(port, srvParty)).valueOr:
          return false
        defer:
          await s.close()
        let expBytes = encode(openExportRef(invPort, provider)).tryGet
        let hReq = helloRequest(
          "logos_runtime_control", expBytes, rcRoot, peerLimit = OpenFirstFrameLimit
        ).tryGet
        if (await s.writeFrame(hReq)).isErr:
          return false
        let resp = (await s.readFrame()).valueOr:
          return false
        if resp.isNone:
          return false
        readHello(resp.get.body).isOk

      let probeDl = getMonoTime() + initDuration(milliseconds = 5000 * Slow)
      var slotFreed = false
      while getMonoTime() < probeDl:
        if waitFor rawOpenProbe(p.ctrlPort, p.invPort, partyB, p.meterProv, p.rcRoot):
          slotFreed = true
          break
        sleep(50)
      check slotFreed
      # Subsequent renew_route fails NOT_AUTHORISED and close_route reports Revoked.
      let renAfter = encode(
        LogosNSRuntimeControlRenewRouteRequest(
          route: routeId, request_key: "oa-f2-ren2"
        )
      ).tryGet
      check p.c1Rc.rcCall("renew_route", renAfter).code == ecNotAuthorised
      let clsReq = encode(LogosNSRuntimeControlCloseRouteRequest(route: routeId)).tryGet
      let clsRes = p.c1Rc.rcCall("close_route", clsReq)
      require clsRes.code == ecOk
      let clsBody = LogosNSRuntimeControlCloseRouteResponse.decode(clsRes.bytes).tryGet
      check clsBody.state.kind == LogosNSRuntimeControlRouteStateKind.Revoked

    test "[SPEC RUNTIME §9.3.13] an establish_route result over Open Admission whose consumer, provider or descriptor is not the admitted one is TRANSPORT_ERROR: its route is not kept, and no endpoint it names is contacted":
      let srv = startMockOpenServer(partyB, shareControlConn = false)
      defer:
        stopMockOpenServer(srv)
      let p = newOpenPair(
        extraSrcBindings = @[openApBinding(partyB.id, srv.port, srv.port, OpenMeterId)]
      )
      defer:
        p.close()
      let ep = openBindingBytes(partyB.id, srv.port, srv.port, OpenMeterId)
      var rb: LogosRuntimeControlBinding
      require p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      for lie in OpenLie:
        checkpoint $lie
        srv.lie.store(ord(lie))
        let est =
          rcCall(addr rb, "establish_route", p.establishReq(OpenMeterId, "k-" & $lie))
        if lie == olNone:
          check est.code == ecOk
          continue
        check est.code == ecTransport
        check rb.materializeCode(p, "open-route-" & $srv.requests.load) ==
          ecNotAuthorised
      check srv.accepts.load == 1 # the Control connection

    test "[SPEC TRANSPORT §3.2] [SPEC RUNTIME §9.3.9.2] the loss of an Open Admission Control connection answers the call in flight on it with TRANSPORT_ERROR; its route ends revoked, and a later operation is NOT_AUTHORISED":
      for released in [false, true]:
        checkpoint "the binding is released first: " & $released
        let srv = startMockOpenServer(partyB, shareControlConn = false)
        defer:
          stopMockOpenServer(srv)
        let p = newOpenPair(
          extraSrcBindings =
            @[openApBinding(partyB.id, srv.port, srv.port, OpenMeterId)]
        )
        defer:
          p.close()
        let ep = openBindingBytes(partyB.id, srv.port, srv.port, OpenMeterId)
        var rb: LogosRuntimeControlBinding
        require p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
        let est =
          rcCall(addr rb, "establish_route", p.establishReq(OpenMeterId, "k-lost"))
        require est.code == ecOk
        const route = "open-route-1"
        if released:
          rb.vtable.release(addr rb)
        let rc =
          if released:
            p.c1Rc
          else:
            addr rb
        proc renew(key: string): ErrorCode =
          rcCall(
            rc,
            "renew_route",
            encode(
              LogosNSRuntimeControlRenewRouteRequest(route: route, request_key: key)
            ).tryGet,
          ).code

        srv.breakConns.store(true)
        check renew("k-in-flight") == ecTransport
        check srv.requests.load == 2 # it was sent
        check renew("k-later") == ecNotAuthorised
        if not released:
          check rb.materializeCode(p, route) == ecNotAuthorised
        let closed = p.c1Rc.rcCall(
          "close_route",
          encode(LogosNSRuntimeControlCloseRouteRequest(route: route)).tryGet,
        )
        require closed.code == ecOk
        check LogosNSRuntimeControlCloseRouteResponse.decode(closed.bytes).tryGet.state.kind ==
          LogosNSRuntimeControlRouteStateKind.Revoked
        check srv.requests.load == 2
        check srv.accepts.load == 1
        if not released:
          rb.vtable.release(addr rb)

    test "[RUN-1165] [SPEC RUNTIME §7.5, §9.3.9.2] what the consumer's Runtime sees when the target ends its idle admission, whose routes the target lists as failed with route-timeout: a later use is NOT_AUTHORISED, close_route says revoked, and the next connect_remote gets a new admission; TCP keep-alive is no use":
      # On Windows a session alone can take seconds to open.
      const idleMs = (when defined(windows): 10_000 else: 3_000) * Slow
      for released in [false, true]:
        checkpoint "the binding is released first: " & $released
        let p = newOpenPair(openIdleMs = idleMs)
        defer:
          p.close()
        let ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)

        proc open(
            rb: var LogosRuntimeControlBinding, rh: var LogosRouteHandle
        ): string =
          ## A connection, a route and a session over it.
          doAssert p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
          let est =
            rcCall(addr rb, "establish_route", p.establishReq(p.meterProv, "k-idle"))
          doAssert est.code == ecOk
          result =
            LogosNSRuntimeControlEstablishRouteResponse.decode(est.bytes).tryGet.routes[
              0
            ].route
          doAssert materializeRoute(addr rb, result, p.meterRoot, p.meterSchema, rh).code ==
            ecOk

        var
          rb: LogosRuntimeControlBinding
          rh: LogosRouteHandle
        let route = open(rb, rh)
        check callRouteRead(addr rh, 3).code == ecOk
        if released:
          rb.vtable.release(addr rb)
        check waitUntil(
          proc(): bool =
            p.dstAdminRc.failureCodeOf(route) == "route-timeout",
          ms = idleMs + 9_000,
        )
        # The loss of the connection arrives a moment later; until then a
        # request ends with the connection it was sent on.
        proc renew(key: string): ErrorCode =
          p.c1Rc.rcCall(
            "renew_route",
            encode(
              LogosNSRuntimeControlRenewRouteRequest(route: route, request_key: key)
            ).tryGet,
          ).code

        var
          n = 0
          seen: set[ErrorCode]
        check waitUntil(
          proc(): bool =
            inc n
            let code = renew("k-late-" & $n)
            seen.incl(code)
            code == ecNotAuthorised
        )
        check seen <= {ecTransport, ecNotAuthorised}
        # That answer does not wait for the route's end in the Runtime. Until then
        # its handle has only lost its connection: a call under way then, or made
        # before that end is known, has no cause for it if this Runtime closed the
        # connection itself [SPEC TRANSPORT §3.2; SPEC INTERFACE l.1457-1458]. None
        # succeeds.
        seen = {}
        check waitUntil(
          proc(): bool =
            let code = callRouteRead(addr rh, 3).code
            seen.incl(code)
            code == ecNotAuthorised
        )
        check seen <= {ecTransport, ecNotReady, ecNotAuthorised}
        let closed = p.c1Rc.rcCall(
          "close_route",
          encode(LogosNSRuntimeControlCloseRouteRequest(route: route)).tryGet,
        )
        require closed.code == ecOk
        check LogosNSRuntimeControlCloseRouteResponse.decode(closed.bytes).tryGet.state.kind ==
          LogosNSRuntimeControlRouteStateKind.Revoked
        rh.vtable.release(addr rh)
        if not released:
          rb.vtable.release(addr rb)
        var
          rb2: LogosRuntimeControlBinding
          rh2: LogosRouteHandle
        check open(rb2, rh2) != route
        check callRouteRead(addr rh2, 3).code == ecOk
        rh2.vtable.release(addr rh2)
        rb2.vtable.release(addr rb2)

    test "[SPEC INTERFACE l.2036] [IMPL-DECISION G1352] a close_route the target does not answer ends within 5 s, on every path, and ends the route here: nothing holds the association, and the next connect_remote opens a new connection":
      let srv = startMockOpenServer(partyB, shareControlConn = false)
      defer:
        stopMockOpenServer(srv)
      let p = newOpenPair(
        extraSrcBindings = @[openApBinding(partyB.id, srv.port, srv.port, OpenMeterId)]
      )
      defer:
        p.close()
      let ep = openBindingBytes(partyB.id, srv.port, srv.port, OpenMeterId)
      for how in SilentClose:
        checkpoint $how
        let conns = srv.accepts.load
        var rb: LogosRuntimeControlBinding
        require p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
        check srv.accepts.load == conns + 1
        let est =
          rcCall(addr rb, "establish_route", p.establishReq(OpenMeterId, "k-" & $how))
        require est.code == ecOk
        let route =
          LogosNSRuntimeControlEstablishRouteResponse.decode(est.bytes).tryGet.routes[0].route
        var bound = true
        proc unbind() =
          if bound:
            bound = false
            rb.vtable.release(addr rb)

        if how == scAssociation:
          unbind()
        let sent = srv.requests.load + 1
        srv.breakConns.store(how == scLost)
        var code: Atomic[int]
        code.store(-1)
        let began = getMonoTime()
        if how in {scAsync, scSooner, scCancelled}:
          var call: LogosAsyncCall
          prepareClose(rb, route, call, code, (if how == scSooner: 1_000 else: 0))
          call.vtable.submit(addr call)
          check waitUntil(
            proc(): bool =
              srv.requests.load == sent
          )
          if how == scCancelled:
            call.vtable.cancel(addr call)
          check waitUntil(
            proc(): bool =
              code.load != -1,
            10_000,
          )
          call.vtable.release(addr call)
        else:
          var th: Thread[CloseArgs]
          createThread(
            th,
            closeThread,
            CloseArgs(
              rc: (if how in {scLocal, scAssociation}: p.c1Rc
              else: addr rb),
              route: cstring(route),
              code: addr code,
            ),
          )
          check waitUntil(
            proc(): bool =
              srv.requests.load == sent
          )
          if how == scReleased:
            unbind()
          let ended = waitUntil(
            proc(): bool =
              code.load != -1,
            10_000,
          )
          check ended
          if not ended:
            # The next Request ends the connection, and the call with it.
            srv.breakConns.store(true)
            discard p.c1Rc.rcCall(
              "renew_route",
              encode(
                LogosNSRuntimeControlRenewRouteRequest(
                  route: route, request_key: "k-end-" & $how
                )
              ).tryGet,
            )
          joinThread(th)
        let took = (getMonoTime() - began).inMilliseconds
        srv.breakConns.store(false)
        # The outcome at the target is unknown, and the caller hears that.
        check ErrorCode(code.load) == (
          case how
          of scCancelled: ecCancelled
          of scReleased: ecNotReady
          of scLost: ecTransport
          else: ecTimeout
        )
        case how
        of scLocal, scAssociation, scSync, scAsync:
          check took >= 5_000
        else:
          check took < 5_000 * Slow
        unbind()
        # Neither the binding nor the route holds the association now.
        check waitUntil(
          proc(): bool =
            srv.pumps.load == 0
        )
        # [SPEC RUNTIME §7.5, §9.3.9.2] The lost connection ended the admission,
        # and that revoked the route. In every other case the route is closed.
        # Closing it again says which.
        if how == scLost:
          check waitUntil(
            proc(): bool =
              p.src.srcRouteForTests("c1", route).startsWith("revoked")
          )
          check p.c1Rc[].materializeCode(p, route) == ecNotAuthorised
        # [IMPL; G573] One line for the operator, with the route.
        let lines = p.src.diagnostics.filterIt(
          "close_route at the Runtime " in it and "\"" & route & "\"" in it
        )
        check lines.len == (if how == scLost: 0 else: 1)
        check lines.allIt(
          "1 route ended here not closed there (0 refused, 1 not answered)" in it
        )
        let again = p.c1Rc.rcCall("close_route", closeReq(route))
        check again.code == ecOk
        check LogosNSRuntimeControlCloseRouteResponse.decode(again.bytes).tryGet.state.kind ==
        (
          if how == scLost: LogosNSRuntimeControlRouteStateKind.Revoked
          else: LogosNSRuntimeControlRouteStateKind.Closed
        )
        check srv.requests.load == sent
      # The next connection of a consumer is a new one.
      let conns = srv.accepts.load
      var rb: LogosRuntimeControlBinding
      require p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
      check srv.accepts.load == conns + 1
      rb.vtable.release(addr rb)

    test "[SPEC TRANSPORT §8.4; RUNTIME §7.5, §9.3.9.2] [IMPL-DECISION G1352] an admission that ends while a close_route is under way ends its route revoked, whether the call or the admission ends first":
      # The certificate of the target ends the connection, and the admission with
      # it: the one end of an admission whose time the source knows. The time to
      # connect and to establish a route, longer on Windows, and then 3 s with the
      # call under way.
      var life = realEnd(3_000 + (when defined(windows): 10_000 else: 2_000) * Slow)
      while true:
        life.begin()
        let until = life.notAfter
        let target = newParty(IdB, notAfter = until)
        defer:
          target.free()
        let srv = startMockOpenServer(target, shareControlConn = false)
        defer:
          stopMockOpenServer(srv)
        let p = newOpenPair(
          extraSrcBindings =
            @[openApBinding(partyB.id, srv.port, srv.port, OpenMeterId)],
          target = target,
        )
        defer:
          p.close()
        let ep = openBindingBytes(partyB.id, srv.port, srv.port, OpenMeterId)
        var rb: LogosRuntimeControlBinding
        let opened = p.openRoute(ep, OpenMeterId, "k-expires", rb)
        if life.tooSoon:
          if opened.code == ecOk:
            rb.vtable.release(addr rb)
          continue
        checkpoint opened.msg
        require opened.code == ecOk
        let route = opened.route
        proc sleepUntil(second: int64) =
          while getTime().toUnix < second:
            sleep(1)

        sleepUntil(until - 3) # so that the call's own limit is not reached
        var code: Atomic[int]
        code.store(-1)
        var call: LogosAsyncCall
        prepareClose(rb, route, call, code)
        call.vtable.submit(addr call)
        check waitUntil(
          proc(): bool =
            srv.requests.load == 2
        )
        check code.load == -1
        sleepUntil(until)
        call.vtable.cancel(addr call)
        check waitUntil(
          proc(): bool =
            code.load != -1
        )
        call.vtable.release(addr call)
        check code.load in [ord(ecCancelled), ord(ecTransport)]
        check waitUntil(
          proc(): bool =
            p.src.srcRouteForTests("c1", route).startsWith("revoked")
        )
        check rb.materializeCode(p, route) == ecNotAuthorised
        let again = p.c1Rc.rcCall("close_route", closeReq(route))
        check again.code == ecOk
        check LogosNSRuntimeControlCloseRouteResponse.decode(again.bytes).tryGet.state.kind ==
          LogosNSRuntimeControlRouteStateKind.Revoked
        rb.vtable.release(addr rb)
        break

    test "[SPEC RUNTIME §9.3.9.2] [IMPL-DECISION G1352] a target that ends the admission while a close_route is under way ends its route revoked; a route whose close_route was given up before is closed already, and stays it":
      for givenUp in false .. true:
        checkpoint "the call is cancelled first: " & $givenUp
        let srv = startMockOpenServer(partyB, shareControlConn = false)
        defer:
          stopMockOpenServer(srv)
        let p = newOpenPair(
          extraSrcBindings =
            @[openApBinding(partyB.id, srv.port, srv.port, OpenMeterId)]
        )
        defer:
          p.close()
        let ep = openBindingBytes(partyB.id, srv.port, srv.port, OpenMeterId)
        var rb: LogosRuntimeControlBinding
        let opened = p.openRoute(ep, OpenMeterId, "k-withdrawn", rb)
        checkpoint opened.msg
        require opened.code == ecOk
        var code: Atomic[int]
        code.store(-1)
        var call: LogosAsyncCall
        prepareClose(rb, opened.route, call, code)
        call.vtable.submit(addr call)
        check waitUntil(
          proc(): bool =
            srv.requests.load == 2
        )
        check code.load == -1
        proc returned(): bool =
          code.load != -1

        if givenUp:
          call.vtable.cancel(addr call)
          check waitUntil(returned)
          check code.load == ord(ecCancelled)
          check rb.materializeCode(p, opened.route) == ecNotReady
        srv.stopping.store(true) # it closes the connection, and answers nothing
        check waitUntil(returned)
        call.vtable.release(addr call)
        if not givenUp:
          check code.load == ord(ecTransport)
        check waitUntil(
          proc(): bool =
            (addr rb).rcCall("get_self", @[0xA0'u8]).code != ecOk
        ) # the admission is over here too
        if not givenUp:
          check waitUntil(
            proc(): bool =
              p.src.srcRouteForTests("c1", opened.route).startsWith("revoked")
          )
        check rb.materializeCode(p, opened.route) ==
          (if givenUp: ecNotReady else: ecNotAuthorised)
        let again = p.c1Rc.rcCall("close_route", closeReq(opened.route))
        require again.code == ecOk
        check LogosNSRuntimeControlCloseRouteResponse.decode(again.bytes).tryGet.state.kind ==
        (
          if givenUp: LogosNSRuntimeControlRouteStateKind.Closed
          else: LogosNSRuntimeControlRouteStateKind.Revoked
        )
        rb.vtable.release(addr rb)

    test "[IMPL-DECISION G1352] a close_route that is no close_route request is refused before it is sent, so none waits without a limit":
      let srv = startMockOpenServer(partyB, shareControlConn = false)
      defer:
        stopMockOpenServer(srv)
      let p = newOpenPair(
        extraSrcBindings = @[openApBinding(partyB.id, srv.port, srv.port, OpenMeterId)]
      )
      defer:
        p.close()
      let ep = openBindingBytes(partyB.id, srv.port, srv.port, OpenMeterId)
      var rb: LogosRuntimeControlBinding
      require p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
      const EmptyMap = @[0xA0'u8]
      for rc in [p.c1Rc, addr rb]:
        check rcCall(rc, "close_route", EmptyMap).code == ecInvalidParams
      var code: Atomic[int]
      var call: LogosAsyncCall
      check prepareCloseWith(rb, EmptyMap, call, code) == ecInvalidParams
      check srv.requests.load == 0
      rb.vtable.release(addr rb)

    test "[IMPL-DECISION G1352] of two routes of one Open Admission association, an unanswered close_route ends its own: the other one, and the association, stay usable":
      let p = newOpenPair()
      defer:
        p.close()
      let ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
      var rb: LogosRuntimeControlBinding
      require p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
      var routes: array[2, string]
      var handles: array[2, LogosRouteHandle]
      for i in 0 .. 1:
        let est =
          rcCall(addr rb, "establish_route", p.establishReq(p.meterProv, "k-two-" & $i))
        require est.code == ecOk
        routes[i] =
          LogosNSRuntimeControlEstablishRouteResponse.decode(est.bytes).tryGet.routes[0].route
        require materializeRoute(
          addr rb, routes[i], p.meterRoot, p.meterSchema, handles[i]
        ).code == ecOk
        check callRouteRead(addr handles[i], 1).code == ecOk
      setCloseRouteDelayForTests(3_000 * Slow)
      defer:
        setCloseRouteDelayForTests(0)
      var code: Atomic[int]
      code.store(-1)
      var call: LogosAsyncCall
      prepareClose(rb, routes[0], call, code, 500)
      call.vtable.submit(addr call)
      check waitUntil(
        proc(): bool =
          code.load != -1
      )
      call.vtable.release(addr call)
      check ErrorCode(code.load) == ecTimeout
      setCloseRouteDelayForTests(0)
      # Here, and not by the target, which closes it only when the delay is over.
      check waitUntil(
        proc(): bool =
          callRouteRead(addr handles[0], 2).code == ecNotReady,
        1_500,
      )
      check rb.materializeCode(p, routes[0]) == ecNotReady
      check callRouteRead(addr handles[1], 3).code == ecOk
      # The association is still the one of the other route, without a binding too.
      rb.vtable.release(addr rb)
      check p.c1Rc.rcCall(
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            route: routes[1], request_key: "k-two-ren"
          )
        ).tryGet,
      ).code == ecOk
      check callRouteRead(addr handles[1], 4).code == ecOk
      for h in handles.mitems:
        h.vtable.release(addr h)

    test "[SPEC RUNTIME §9.3.9] two Open Admission Hellos evaluated at once where one more association may live: one is admitted, the other gets the uniform NOT_AUTHORISED and leaves neither an admission nor its place":
      resetFake()
      defer:
        resetFake()
      let p = newOpenPair(openAssocLimit = 1, dstFakeCa = true)
      defer:
        p.close()
      setScript(rule(vHang, "admission"))
      hold()
      let first = p.sentOpenHello()
      let second = p.sentOpenHello()
      check waitUntil(
        proc(): bool =
          hanging.load == 2
      )
      release()
      var admitted: seq[tlsstream.TlsStream]
      for s in [first, second]:
        let answer = s.openAnswer()
        check answer.isSome
        if answer.isNone:
          continue
        if answer.get.kind == mkHello:
          admitted.add(s)
        else:
          check answer.get.kind == mkProtocolError
          check answer.get.protocolError == InvocationFailure(code: ecNotAuthorised)
          waitFor s.close()
      check admitted.len == 1
      for s in admitted:
        waitFor s.close()
      # The place of the admitted one was the only one taken.
      check waitUntil(
        proc(): bool =
          {.cast(gcsafe).}:
            let s = p.sentOpenHello()
            let answer = s.openAnswer()
            waitFor s.close()
            answer.isSome and answer.get.kind == mkHello
      )

    test "[SPEC RUNTIME §9.3.9.2] an Open Admission withdrawn before its Hello is answered: the connection ends, and is not kept as an admitted one":
      let p = newOpenPair()
      defer:
        p.close()
      holdAdmittedForTests(true)
      defer:
        holdAdmittedForTests(false)
      let s = p.sentOpenHello()
      check waitUntil(
        proc(): bool =
          heldAdmittedForTests() == 1
      )
      check p.dst.setOpenAdmissionEnabled(false).isOk
      holdAdmittedForTests(false)
      let answer = s.openAnswer()
      check answer.isNone
      waitFor s.close()
      # The listener serves on.
      check p.dst.setOpenAdmissionEnabled(true).isOk
      let next = p.sentOpenHello()
      let served = next.openAnswer()
      check served.isSome and served.get.kind == mkHello
      waitFor next.close()

    test "[SPEC RUNTIME §9.3.9] a Runtime started with Open Admission switched off refuses the first Hello of an enabled listener; switched on, or started without, it admits":
      for off in [true, false]:
        checkpoint "started with the switch off: " & $off
        let p = newOpenPair(dstAdmissionOff = off)
        defer:
          p.close()
        check p.dst.openAdmissionEnabled() == not off
        let first = p.sentOpenHello()
        let answer = first.openAnswer()
        check answer.isSome
        if off:
          check answer.isSome and answer.get.kind == mkProtocolError and
            answer.get.protocolError == InvocationFailure(code: ecNotAuthorised)
          check p.dst.setOpenAdmissionEnabled(true).isOk
          let next = p.sentOpenHello()
          let served = next.openAnswer()
          check served.isSome and served.get.kind == mkHello
          waitFor next.close()
        else:
          check answer.isSome and answer.get.kind == mkHello
        waitFor first.close()

    test "[CORE3D-F3] [SPEC RUNTIME §9.3.9.2] once the target withdrew an Open Admission close_route returns Revoked, and materialize_route NOT_AUTHORISED before VERSION_MISMATCH":
      let p = newOpenPair()
      defer:
        p.close()
      let ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
      var rb: LogosRuntimeControlBinding
      let opened = p.openRoute(ep, p.meterProv, "oa-f3-withdrawn", rb)
      checkpoint opened.msg
      require opened.code == ecOk
      check p.dst.setOpenAdmissionEnabled(false).isOk
      check waitUntil(
        proc(): bool =
          p.src.srcRouteForTests("c1", opened.route).startsWith("revoked")
      )
      check p.dstAdminRc.failureCodeOf(opened.route) == "authority-revoked"
      var wrongRoot: Digest
      wrongRoot[0] = 0xAA'u8
      var rh: LogosRouteHandle
      check materializeRoute(addr rb, opened.route, wrongRoot, p.meterSchema, rh).code ==
        ecNotAuthorised
      let closed = p.c1Rc.rcCall("close_route", closeReq(opened.route))
      require closed.code == ecOk
      check LogosNSRuntimeControlCloseRouteResponse.decode(closed.bytes).tryGet.state.kind ==
        LogosNSRuntimeControlRouteStateKind.Revoked
      rb.vtable.release(addr rb)

    test "[CORE3D-F3] once the target's certificate ended an Open Admission close_route returns Revoked, materialize_route returns NOT_AUTHORISED before VERSION_MISMATCH, and untrusted connect_remote returns NOT_AUTHORISED before NOT_READY":
      # Part (a) & (b): Pre-tick expiry on `close_route` and `materialize_route`
      # A real pair whose target has a certificate that ends soon, spinning right to
      # its end, so that the source is asked before its next look at the clock.
      for subcase in ["close_route", "materialize_wrong_root"]:
        var life = realEnd((when defined(windows): 20_000 else: 6_000) * Slow)
        while true:
          life.begin()
          let until = life.notAfter
          let target = newParty(IdB, notAfter = until)
          defer:
            target.free()
          let p = newOpenPair(target = target)
          defer:
            p.close()
          let ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
          var rb: LogosRuntimeControlBinding
          let opened = p.openRoute(ep, p.meterProv, "oa-f3-" & subcase, rb)
          defer:
            if opened.code == ecOk:
              rb.vtable.release(addr rb)
          if life.tooSoon:
            continue
          checkpoint opened.msg
          require opened.code == ecOk
          while getTime().toUnix < until:
            sleep(1)
          if subcase == "close_route":
            let clsReq =
              encode(LogosNSRuntimeControlCloseRouteRequest(route: opened.route)).tryGet
            let clsRes = p.c1Rc.rcCall("close_route", clsReq)
            require clsRes.code == ecOk
            let clsBody =
              LogosNSRuntimeControlCloseRouteResponse.decode(clsRes.bytes).tryGet
            check clsBody.state.kind == LogosNSRuntimeControlRouteStateKind.Revoked
          else:
            var wrongRoot: Digest
            wrongRoot[0] = 0xAA'u8
            var rh: LogosRouteHandle
            let matRes =
              materializeRoute(addr rb, opened.route, wrongRoot, p.meterSchema, rh)
            check matRes.code == ecNotAuthorised
          # At the target the connection was lost, and no authority expired.
          check waitUntil(
            proc(): bool =
              p.dstAdminRc.failureCodeOf(opened.route) == "authority-revoked"
          )
          break

      # Part (c): Untrusted targetRuntime returns NOT_AUTHORISED BEFORE
      # conflicting-address NOT_READY even while an Open Admission dial is pending!
      block:
        let stallSrv =
          startMockOpenServer(partyB, shareControlConn = false, stallHello = true)
        defer:
          stopMockOpenServer(stallSrv)
        let conflictSrv = startMockOpenServer(partyB, shareControlConn = false)
        defer:
          stopMockOpenServer(conflictSrv)
        let p = newOpenPair()
        defer:
          p.close()
        let srcCa = authorityFor(p.srcCaDir).get
        let pol = buildSourcePolicy(
          partyB.id,
          remoteUseBindings = @[
            openApBinding(partyB.id, stallSrv.port, p.invPort, p.meterProv),
            openApBinding(partyB.id, conflictSrv.port, p.invPort, p.meterProv),
          ],
        )
        check srcCa.replacePolicy(pol).isOk

        type StallDialArg = object
          rc: ptr LogosRuntimeControlBinding
          epChan: ptr Channel[seq[byte]]
          root: Digest
          doneChan: ptr Channel[ErrorCode]

        proc stallDialWorker(arg: StallDialArg) {.thread.} =
          let ep = arg.epChan[].recv()
          var rbStall: LogosRuntimeControlBinding
          let r = arg.rc.connectOpen(ep, arg.root, rbStall)
          if r.code == ecOk:
            rbStall.vtable.release(addr rbStall)
          arg.doneChan[].send(r.code)

        var epCh: Channel[seq[byte]]
        var doneCh: Channel[ErrorCode]
        epCh.open()
        doneCh.open()
        epCh.send(openBindingBytes(partyB.id, stallSrv.port, p.invPort, p.meterProv))
        var th: Thread[StallDialArg]
        createThread(
          th,
          stallDialWorker,
          StallDialArg(
            rc: p.c1Rc, epChan: addr epCh, root: p.rcRoot, doneChan: addr doneCh
          ),
        )
        # Wait until the stalled Open Admission Hello has reached `stallSrv`
        # (so `key` is registered in `st.openPending` on the source Runtime!).
        let reached = waitUntil(
          proc(): bool =
            stallSrv.hellos.load >= 1,
          ms = 30_000,
        )
        require reached
        # Remove `partyB` from `st.openTrusted` while `key` is still in `st.openPending`.
        p.srcRsrc.updateTrust(@[], @[])
        # Conflicting Control address for now-untrusted `partyB` MUST return
        # `NOT_AUTHORISED` (trust check) ahead of `NOT_READY` (conflict check)!
        let confEp =
          openBindingBytes(partyB.id, conflictSrv.port, p.invPort, p.meterProv)
        var rbConf: LogosRuntimeControlBinding
        let confRes = p.c1Rc.connectOpen(confEp, p.rcRoot, rbConf)
        check confRes.code == ecNotAuthorised
        check conflictSrv.accepts.load == 0
        # Unblock stalled server so worker thread joins cleanly.
        stallSrv.stopping.store(true)
        discard doneCh.recv()
        joinThread(th)
        epCh.close()
        doneCh.close()

    test "[SPEC RUNTIME §9.3.9 l.2901-2904] [NC-P1-4] setOpenAdmissionEnabled(false) withdraws active Open Admission (authority-revoked) while Mutual Runtime Enrollment stays alive; re-enabling restores Open Admission":
      let p = newOpenPair(separateListeners = false)
      defer:
        p.close()

      # Also add a Mutual Runtime Enrollment (`logos.remote.tls-tcp`) listener on dst
      # and enroll partyA live so Open Admission and Mutual Enrollment coexist on dst!
      let mutPort = freePort()
      let mutAddr = rc_types.LogosNSRuntimeRemoteListenerAddress(
        kind:
          rc_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
        arm_logos_NS_runtime_Tls_tcp_runtime_address: rc_types.LogosNSRuntimeTlsTcpRuntimeAddress(
          host: "127.0.0.1", port: mutPort, profile: RemoteTlsTcp
        ),
      )
      let mutDstSnap = snapshotMessage(
        snapshotOf(
          [partyA],
          @[
            TrustRecord(
              runtime: partyA.id,
              profile: TlsTcpProfile,
              revision: 1'u64,
              status: rsActive,
              anchor: partyA.anchorId,
              spkis: @[partyA.spki],
            )
          ],
        )
      ).encode.get
      let mutSrcSnap = snapshotMessage(
        snapshotOf(
          [partyB],
          @[
            TrustRecord(
              runtime: partyB.id,
              profile: TlsOpenTcpProfile,
              revision: 1'u64,
              status: rsActive,
              anchor: partyB.anchorId,
              spkis: @[partyB.spki],
            ),
            TrustRecord(
              runtime: partyB.id,
              profile: TlsTcpProfile,
              revision: 1'u64,
              status: rsActive,
              anchor: partyB.anchorId,
              spkis: @[partyB.spki],
            ),
          ],
        )
      ).encode.get
      p.dstRrc.updateTrust(mutDstSnap)
      p.dstSup.updateTrust(mutDstSnap)
      p.srcRsrc.updateTrust(@[partyB.id], @[partyB.id])
      p.srcSup.updateTrust(mutSrcSnap)
      check updateEnrolledFor(p.dstCaDir, @[partyA.id]).isOk
      # Allow partyA forwarded consumer on dst CA and outbound Mutual connect_remote on src CA.
      var mutActs = @[
        LcnApAction(kind: LcnApActionKind.Discover),
        LcnApAction(kind: LcnApActionKind.Establish_route),
        LcnApAction(kind: LcnApActionKind.Renew_route),
        LcnApAction(kind: LcnApActionKind.Call),
      ]
      sortSet(mutActs)
      var mutScopes = @[
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_runtime_control,
          arm_lcn_Ap_runtime_control: LcnApRuntimeControl(),
        ),
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_provider_access,
          arm_lcn_Ap_provider_access: LcnApProviderAccess(
            contract: LcnApProviderAccessContractChoice(
              kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
              arm_logos_Schema_commitment: SchemaCommitment(schema_root: @(p.meterRoot)),
            ),
            actions: mutActs,
          ),
        ),
      ]
      sortSet(mutScopes)
      let dstAllowMut = LcnApRule(
        kind: LcnApRuleKind.lcn_Ap_allow,
        arm_lcn_Ap_allow: LcnApAllow(
          subject: LcnApSubject(runtimes: Opt.some(@[partyA.id])), scopes: mutScopes
        ),
      )
      let dstPolMut = block:
        let orig = LcnAuthorityPolicy.decode(
          buildOpenTargetPolicy(p.invPort, p.meterRoot, @[p.meterProv])
        ).tryGet
        var rules = orig.rules
        rules.add(dstAllowMut)
        sortSet(rules)
        LcnAuthorityPolicy(
          source: orig.source,
          decision_validity_ms: orig.decision_validity_ms,
          rules: rules,
        ).encode.tryGet
      check replacePolicyFor(p.dstCaDir, dstPolMut).isOk
      let mutBind = LcnApRemoteBinding(
        runtime_instance_id: partyB.id,
        address: LcnApRemoteAddress(
          kind: LcnApRemoteAddressKind.Tls_tcp,
          arm_Tls_tcp: LcnApRemoteAddressARTlsTcpMap(
            host: "127.0.0.1", port: mutPort, profile: RemoteTlsTcp
          ),
        ),
      )
      let srcPolMut = buildSourcePolicy(
        partyB.id,
        remoteUseBindings =
          @[openApBinding(partyB.id, p.ctrlPort, p.invPort, p.meterProv), mutBind],
      )
      check replacePolicyFor(p.srcCaDir, srcPolMut).isOk
      # Enable Mutual listener and export meterProv on it via dstAdminRc.
      let setMutLis = encode(
        LogosNSRuntimeControlSetRemoteListenerRequest(
          listener: LogosNSRuntimeControlRemoteListenerRecord(
            address: mutAddr, enabled: true, runtime_control_enabled: true
          )
        )
      ).tryGet
      require p.dstAdminRc.rcCall("set_remote_listener", setMutLis).code == ecOk
      let setMutExp = encode(
        LogosNSRuntimeControlSetProviderExportRequest(
          `export`: LogosNSRuntimeControlProviderExportRecord(
            listener: mutAddr,
            provider:
              rc_types.LogosNSRuntimeModuleProviderAddress(provider: p.meterProv),
            enabled: true,
          )
        )
      ).tryGet
      require p.dstAdminRc.rcCall("set_provider_export", setMutExp).code == ecOk

      # 1. Confirm Open Admission starts enabled.
      check p.dst.openAdmissionEnabled()

      # 2. Establish BOTH an Open Admission route AND a Mutual Enrollment route on dst.
      let epOpen = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
      var rbOpen: LogosRuntimeControlBinding
      require p.c1Rc.connectOpen(epOpen, p.rcRoot, rbOpen).code == ecOk
      defer:
        rbOpen.vtable.release(addr rbOpen)
      let estOpen = rcCall(
        addr rbOpen,
        "establish_route",
        encode(
          LogosNSRuntimeControlEstablishRouteRequest(
            contract: SchemaCommitment(schema_root: @(p.meterRoot)),
            cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
              kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
            ),
            provider: Opt.some(
              rc_types.LogosNSRuntimeModuleProviderAddress(
                runtime_instance_id: Opt.some(partyB.id), provider: p.meterProv
              )
            ),
            access: LogosNSRuntimeControlRouteAccess(),
            request_key: "oa-sw-1",
          )
        ).tryGet,
      )
      require estOpen.code == ecOk
      let openRouteId =
        LogosNSRuntimeControlEstablishRouteResponse.decode(estOpen.bytes).tryGet.routes[
          0
        ].route
      var rhOpen: LogosRouteHandle
      var mRoot = ContractRoot(p.meterRoot)
      require ErrorCode(
        rbOpen.vtable.materializeRoute(
          addr rbOpen,
          cstring(openRouteId),
          addr mRoot,
          cast[ptr UncheckedArray[uint8]](unsafeAddr p.meterSchema[0]),
          csize_t(p.meterSchema.len),
          addr rhOpen,
        ).code
      ) == ecOk
      defer:
        rhOpen.vtable.release(addr rhOpen)
      check callRouteRead(addr rhOpen, 3).code == ecOk

      let epMut = ca_types.encode(
        ca_types.LogosNSCapabilityAuthorityRemoteBindingInput(
          runtime_instance_id: partyB.id,
          address: ca_types.LogosNSRuntimeRemoteListenerAddress(
            kind:
              ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
            arm_logos_NS_runtime_Tls_tcp_runtime_address: ca_types.LogosNSRuntimeTlsTcpRuntimeAddress(
              host: "127.0.0.1", port: mutPort, profile: RemoteTlsTcp
            ),
          ),
        )
      ).tryGet
      var rbMut: LogosRuntimeControlBinding
      require p.c1Rc.connectOpen(epMut, p.rcRoot, rbMut).code == ecOk
      defer:
        rbMut.vtable.release(addr rbMut)
      let estMut = rcCall(
        addr rbMut,
        "establish_route",
        encode(
          LogosNSRuntimeControlEstablishRouteRequest(
            contract: SchemaCommitment(schema_root: @(p.meterRoot)),
            cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
              kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
            ),
            provider: Opt.some(
              rc_types.LogosNSRuntimeModuleProviderAddress(
                runtime_instance_id: Opt.some(partyB.id), provider: p.meterProv
              )
            ),
            access: LogosNSRuntimeControlRouteAccess(),
            request_key: "mut-sw-1",
          )
        ).tryGet,
      )
      checkpoint "estMut: " & $estMut.code & " " & estMut.msg
      require estMut.code == ecOk
      let mutRouteId =
        LogosNSRuntimeControlEstablishRouteResponse.decode(estMut.bytes).tryGet.routes[
          0
        ].route
      var rhMut: LogosRouteHandle
      require ErrorCode(
        rbMut.vtable.materializeRoute(
          addr rbMut,
          cstring(mutRouteId),
          addr mRoot,
          cast[ptr UncheckedArray[uint8]](unsafeAddr p.meterSchema[0]),
          csize_t(p.meterSchema.len),
          addr rhMut,
        ).code
      ) == ecOk
      defer:
        rhMut.vtable.release(addr rhMut)
      check callRouteRead(addr rhMut, 4).code == ecOk

      # 3. Disable Open Admission Runtime-wide (`NC-P1-4`):
      proc told(what: string): int =
        ## The target's diagnostics with `what` in them.
        p.dst.diagnostics().countIt(what in it)

      let admitted = told("admitted for provider")
      check p.dst.setOpenAdmissionEnabled(false).isOk
      check not p.dst.openAdmissionEnabled()
      # The target has withdrawn the admission when it answers.
      check p.dst.openKeptForTests().admissions == 0
      check told("ended (authority-revoked)") == 1

      # Active Open Admission route is withdrawn (`authority-revoked`) and fails calls!
      check waitUntil(
        proc(): bool =
          callRouteRead(addr rhOpen, 5).code != ecOk
      )
      # New Open Admission attempt is refused by the target! That route's failure
      # does not show that the consumer's Runtime knows of the loss of its
      # connection too. Until it does, it gives one more binding over that
      # connection, and nothing sent over the binding is granted.
      var
        n = 0
        given, granted: set[ErrorCode]
      check waitUntil(
        proc(): bool =
          {.cast(gcsafe).}:
            inc n
            var rb: LogosRuntimeControlBinding
            let code = p.c1Rc.connectOpen(epOpen, p.rcRoot, rb).code
            given.incl(code)
            if code == ecOk:
              let req = p.establishReq(p.meterProv, "oa-sw-off-" & $n)
              granted.incl(rcCall(addr rb, "establish_route", req).code)
              rb.vtable.release(addr rb)
            code == ecNotAuthorised
      )
      check given <= {ecOk, ecNotAuthorised}
      check granted <= {ecTransport, ecNotAuthorised}
      check told("Open Admission Hello refused: Open Admission is disabled") == 1
      check told("admitted for provider") == admitted

      # Mutual Runtime Enrollment route stays 100% alive and usable!
      check callRouteRead(addr rhMut, 6).code == ecOk

      # 4. Re-enable Open Admission -> new Open Admission succeeds again!
      check p.dst.setOpenAdmissionEnabled(true).isOk
      check p.dst.openAdmissionEnabled()
      var rbOpen3: LogosRuntimeControlBinding
      require p.c1Rc.connectOpen(epOpen, p.rcRoot, rbOpen3).code == ecOk
      check told("admitted for provider") == admitted + 1
      rbOpen3.vtable.release(addr rbOpen3)

    test "[SPEC RUNTIME §9.3.8, §9.3.9] [IMPL-DECISION G1395] under the real authority a runtime-control deny that names a Runtime reached over Open Admission, which has no enrollment, refuses connect_remote though the binding is allowed, and ends the association with its session when it arrives, also after the module released the binding":
      let p = newOpenPair(separateListeners = true, publisher = OpenMeterId)
      defer:
        p.close()
      proc denying(runtime: string): seq[byte] =
        buildSourcePolicy(
          partyB.id,
          remoteUseBindings =
            @[openApBinding(partyB.id, p.ctrlPort, p.invPort, p.meterProv)],
          denyRuntimes = @[runtime],
        )

      let
        authority = authorityFor(p.srcCaDir).get
        ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
      for released in [false, true]:
        checkpoint "binding released: " & $released
        # What is denied to another Runtime leaves this one as it was.
        require authority.replacePolicy(denying(IdC)).isOk
        var rb: LogosRuntimeControlBinding
        require p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
        let est = rcCall(
          addr rb, "establish_route", p.establishReq(p.meterProv, "k-deny-" & $released)
        )
        require est.code == ecOk
        let route =
          LogosNSRuntimeControlEstablishRouteResponse.decode(est.bytes).tryGet.routes[0].route
        let d = DirectHold()
        require materializeRoute(addr rb, route, p.meterRoot, p.meterSchema, d.handle).code ==
          ecOk
        let session = d.held("c1")
        if released:
          rb.vtable.release(addr rb)
        check session.call(15) == Opt.some(ecOk)
        check session.awaitEvents(1)

        require authority.replacePolicy(denying(partyB.id)).isOk
        check session.awaitEnd == Opt.some(ecNotAuthorised)
        check session.call(1) == Opt.some(ecNotAuthorised)
        # The association is gone at the target too, though the module still holds
        # its binding in one case.
        check waitUntil(
          proc(): bool =
            p.dst.openKeptForTests().connections == 0
        )
        let renewal = encode(
          LogosNSRuntimeControlRenewRouteRequest(
            route: route, request_key: "k-deny-renew-" & $released
          )
        ).tryGet
        check p.c1Rc.rcCall("renew_route", renewal).code == ecNotAuthorised
        if not released:
          check rcCall(addr rb, "list_routes", @[0xA0'u8]).code == ecNotAuthorised
          rb.vtable.release(addr rb)
        d.letGo()
        var other: LogosRuntimeControlBinding
        check p.c1Rc.connectOpen(ep, p.rcRoot, other).code == ecNotAuthorised
        check other.vtable == nil

    proc heldPair(
        withModuleHost = false, dstFakeCa = false, clock = clocks.systemClock()
    ): OpenPair =
      ## The target's own decisions outlast `heldCase`, and its admissions too, but
      ## with `dstFakeCa`: the script of the source's authority is the target's.
      newOpenPair(
        admissionValidityMs = 600_000,
        decisionValidityMs = 600_000,
        publisher = OpenMeterId,
        srcFakeCa = true,
        dstFakeCa = dstFakeCa,
        withModuleHost = withModuleHost,
        clock = clock,
      )

    test "[RUN-1299] [SPEC RUNTIME §9.3.9.2] [IMPL-DECISION G1353] [IMPL-DECISION G1489] a consumer's Runtime that vanishes without closing a connection, with a live subscription: though the authority would go on allowing it, the admission ends within the configured times at both ends, idle or with events under way, its route with it; nothing is asked about it any more, and a new connection is admitted":
      when not InProcessRemote:
        skip() # only Linux lets any user cut a path (`losePath`)
      else:
        const ValidMs = 2_000 * Slow ## of each decision on the admission
        for busy in [false, true]:
          checkpoint(if busy: "events under way" else: "idle")
          resetFake()
          defer:
            resetFake()
          # `busy`: the session has a connection of its own, whose data nothing limits.
          let p = newOpenPair(
            separateListeners = busy,
            publisher = OpenMeterId,
            srcFakeCa = true,
            dstFakeCa = true,
            srcInProcess = true,
          )
          defer:
            p.close()
          setScript(allow("admission", validMs = ValidMs))
          let ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)

          # At the target, a consumer of its own makes the provider publish.
          var near: LogosRouteHandle
          let local = p.dstAdminRc.rcCall(
            "establish_route", p.establishReq(p.meterProv, "k-near")
          )
          require local.code == ecOk
          require materializeRoute(
            p.dstAdminRc,
            LogosNSRuntimeControlEstablishRouteResponse.decode(local.bytes).tryGet.routes[
              0
            ].route,
            p.meterRoot,
            p.meterSchema,
            near,
          ).code == ecOk
          defer:
            near.vtable.release(addr near)

          var rb: LogosRuntimeControlBinding
          let opened = p.openRoute(ep, p.meterProv, "k-vanishes", rb)
          checkpoint opened.msg
          require opened.code == ecOk
          let route = opened.route
          let d = DirectHold()
          require materializeRoute(addr rb, route, p.meterRoot, p.meterSchema, d.handle).code ==
            ecOk
          rb.vtable.release(addr rb)
          let session = d.held("c1")
          defer:
            d.letGo()
          proc publishes(): bool =
            callRouteRead(addr near, 15).code == ecOk

          check publishes()
          check waitUntil(
            proc(): bool =
              {.cast(gcsafe).}:
                session.events() == 1
          )
          sleep(300) # what was sent is acknowledged
          let connections =
            tcpEnds(p.ctrlPort) & (if busy: tcpEnds(p.invPort) else: newSeq[TcpEnd]())
          check connections.len == 2 # Runtime Control's and the session's
          for c in connections:
            require losePath(c.fd)
          let began = getMonoTime()
          proc endedThere(): bool =
            p.dstAdminRc.failureCodeOf(route) == "authority-revoked"

          while not endedThere() and
              (getMonoTime() - began).inMilliseconds < SilentMs + 10_000 * Slow:
            if busy:
              check publishes() # its own consumers notice nothing
            sleep(50)
          check endedThere()
          check waitUntil(
            proc(): bool =
              {.cast(gcsafe).}:
                session.ended().isSome and
                  p.src.srcRouteForTests("c1", route).startsWith("revoked"),
            ms = SilentMs + 10_000,
          )
          check session.events() == 1

          # Its decision would have been due twice.
          forget()
          sleep(2 * ValidMs)
          check received().countIt(it.what == "admission") == 0
          let again = p.openRoute(ep, p.meterProv, "k-returns", rb)
          checkpoint again.msg
          require again.code == ecOk
          check again.route != route
          rb.vtable.release(addr rb)

    proc hostedProbe(p: OpenPair): HostedHold =
      ## The serving probe as `hp`, not started yet.
      let probe = buildKitLibrary("probe_impl.nim", "oaprobe")
      let library = readFile(probe)
      result = HostedHold(dir: p.srcCaDir.parentDir / "hp")
      createDir(result.dir)
      writeFile(result.dir / "probe.cmd", "serve\n")
      let rec = ModuleRecord(
        module: "probe_module",
        strategy: stHostedDynamic,
        placement: "process",
        artifact: ArtifactRecord(
          id: "probe",
          localPath: probe,
          hash: blake3(library.toOpenArrayByte(0, library.high)),
          hashSuite: HashSuiteId,
        ),
        stateAssignment: Opt.some("hp"),
      )
      discard p.src.create(rec, "hp").tryGet

    test "[SPEC RUNTIME §9.3.8] [IMPL-DECISION G1368] a session under Open Admission of a consumer in this process lives on over several remote-use decisions, each replaced in time, once after an evaluation that failed; it ends at once when the policy denies, and at the last decision's end when the authority gives no other":
      resetFake()
      defer:
        resetFake()
      let p = heldPair()
      defer:
        p.close()
      defer:
        release()
      var revision = 0'u64
      for how, n in heldRounds():
        checkpoint $how
        decideForOpening("c1")
        var rb: LogosRuntimeControlBinding
        require p.c1Rc.connectOpen(
          openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv), p.rcRoot, rb
        ).code == ecOk
        let est = rcCall(
          addr rb, "establish_route", p.establishReq(p.meterProv, "k-held-" & $n)
        )
        require est.code == ecOk
        let route =
          LogosNSRuntimeControlEstablishRouteResponse.decode(est.bytes).tryGet.routes[0].route
        let d = DirectHold()
        let made =
          materializeRoute(addr rb, route, p.meterRoot, p.meterSchema, d.handle)
        rb.vtable.release(addr rb)
        let recorded = proc(): string =
          p.src.srcRouteForTests("c1", route)
        if openedLate("c1", Opt.some(made.code), made.msg, recorded, revision):
          continue
        var session = d.held("c1")
        session.route = recorded
        session.settled = proc(): bool =
          settled(p.src, p.srcRsrc)
        session.revision = revision
        session.decisions = 2
        check heldCase(session, how) == newSeq[string]()
        revision = session.revision
        release()
        d.letGo()

    test "[RUN-1358] [RUN-1363] [RUN-1364] [CAP-0544] [CAP-0548] [IMPL-DECISION G1488] [IMPL-DECISION G1489] [IMPL-DECISION G1491] a session and its subscription under Open Admission live on over several decisions on both sides, the target's on the admission and the source's on the remote use, every event once: also when both ask once in vain, once get no answer, and have their wall clocks set back an hour; a refusal at either side ends it, and so does the end of the last decision at either; the session's own end is that of neither decision":
      resetFake()
      var running: RunningClock
      running.start()
      defer:
        useClock(clocks.systemClock())
        running.finish()
        resetFake()
      useClock(running.clock)
      let p = heldPair(dstFakeCa = true, clock = running.clock)
      defer:
        p.close()
        resetRemoteSrcWallOffsetMsForTests()
      defer:
        release()
      const Hour = 3_600_000
      var back = 0
      var revision = 0'u64
      for how, n in heldRounds({HeldEnd.low .. HeldEnd.high}):
        checkpoint $how
        decideForOpening("c1")
        var rb: LogosRuntimeControlBinding
        require p.c1Rc.connectOpen(
          openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv), p.rcRoot, rb
        ).code == ecOk
        let est = rcCall(
          addr rb, "establish_route", p.establishReq(p.meterProv, "k-both-" & $n)
        )
        require est.code == ecOk
        let route =
          LogosNSRuntimeControlEstablishRouteResponse.decode(est.bytes).tryGet.routes[0].route
        let d = DirectHold()
        let made =
          materializeRoute(addr rb, route, p.meterRoot, p.meterSchema, d.handle)
        # The association goes on with the route alone.
        rb.vtable.release(addr rb)
        let recorded = proc(): string =
          p.src.srcRouteForTests("c1", route)
        if openedLate("c1", Opt.some(made.code), made.msg, recorded, revision):
          continue
        var session = d.held("c1")
        session.route = recorded
        session.settled = proc(): bool =
          settled(p.src, p.srcRsrc)
        session.revision = revision
        session.decisions = 2
        session.admitted = proc(): int =
          p.dst.diagnostics().countIt("admitted for provider" in it)
        session.setBack = proc() =
          back -= Hour
          running.setBack(Hour)
          setRemoteSrcWallOffsetMsForTests(back)
        if how == HeldEnd.low:
          # The route's decision holds for ten minutes, and the two others not for
          # one hundredth of that where nothing is slow.
          let renewed = p.c1Rc.rcCall(
            "renew_route",
            encode(
              LogosNSRuntimeControlRenewRouteRequest(
                route: route, request_key: "k-both-renewed-" & $n
              )
            ).tryGet,
          )
          require renewed.code == ecOk
          let s =
            LogosNSRuntimeControlRenewRouteResponse.decode(renewed.bytes).tryGet.session
          require s.isSome
          require s.get.kind ==
            LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_continued
          check s.get.arm_logos_NS_runtime_control_Renewal_session_continued.valid_for_ms >
            300_000
        check heldCase(session, how) == newSeq[string]()
        revision = session.revision
        release()
        d.letGo()

    proc leaseLives(round: var Round, listens: bool) =
      ## A lease that only listens, or that calls too, over several decisions of `validMs`
      ## on both sides, until the target's authority refuses the next one.
      let ValidMs = round.validMs
      resetFake()
      defer:
        resetFake()
      let p = heldPair(dstFakeCa = true)
      defer:
        p.close()
      var l: KitLease
      defer:
        if l != nil:
          l.close()
      round.attempt(
        p.dst.expiredIn & (if l != nil: p.src.routeOver("c1", l.route) else: "")
      ):
        setScript(
          allow("remote-use", "c1", validMs = ValidMs),
          allow("admission", validMs = ValidMs),
        )
        l = newKitLease(
          p.c1Rc,
          openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv),
          ContractRoot(p.rcRoot),
          ContractRoot(p.meterRoot),
          p.meterSchema,
          rc_types.LogosNSRuntimeModuleProviderAddress(
            runtime_instance_id: Opt.some(partyB.id), provider: p.meterProv
          ),
        )
        proc asked(what: string): int =
          received().countIt(
            it.what == what and (what == "admission" or it.consumer == "c1")
          )

        forget()
        let route = l.route
        let start = getMonoTime()
        var calls = 0
        while (asked("admission") < 3 or asked("remote-use") < 6) and
            (getMonoTime() - start).inMilliseconds < 10 * ValidMs:
          if not listens or calls == 0 or asked("admission") >= calls:
            need l.read(15) == ecOk # the provider publishes one event
            inc calls
            if calls == 2:
              needCode l.renew(), ecOk
          else:
            needCode l.look(), ecOk
          sleep(ValidMs div 20)
        # Two addresses depend on the source's decisions, so two are due each time.
        need asked("admission") >= 3 and asked("remote-use") >= 6
        need waitUntil(
          proc(): bool =
            l.events() == calls
        )
        need l.route == route
        need l.told() == newSeq[string]()

        setScript(
          allow("remote-use", "c1", validMs = ValidMs), rule(vDeny, "admission")
        )
        need waitUntil(
          proc(): bool =
            (if listens: l.look() else: l.read(1)) == ecNotAuthorised,
          ValidMs + 5_000,
        )
        const Ended = @[
          "the subscription ended with NOT_AUTHORISED",
          "the lease ended with NOT_AUTHORISED",
        ]
        need waitUntil(
          proc(): bool =
            discard l.look()
            l.told().len >= Ended.len
        )
        for _ in 1 .. 5:
          needCode l.read(2), ecNotAuthorised
          needCode l.look(), ecNotAuthorised
          needCode l.renew(), ecNotAuthorised
        need l.told() == Ended
        need l.events() == calls
        need p.dst.diagnostics().countIt("admitted for provider" in it) == 1
        need p.dst.diagnostics().countIt("ended (authority-revoked" in it) == 1

    test "[RUN-1358] [RUN-1364] [CAP-0544] [CAP-0548] [IMPL-DECISION G1488] [IMPL-DECISION G1489] [IMPL-DECISION G1491] a module's route lease over connect_remote, with a live subscription: it outlives several decisions on both sides with one handle, every event once, and a renewal of its route; when the target's authority refuses the next one the subscription ends, then the lease, each once with NOT_AUTHORISED, also for a consumer that only listens":
      for listens in false .. true:
        checkpoint(if listens: "only listens" else: "calls")
        check inRounds(
          (when defined(windows): 8_000 else: 3_000),
          proc(round: var Round) =
            leaseLives(round, listens),
        ) == ""

    test "[CAP-0544] [IMPL-DECISION G1526] while the disk of the Capability Authority stands still, a live admission is decided again and goes on, and another consumer is admitted":
      const ValidMs = 3_000 * Slow
      let p = newOpenPair(admissionValidityMs = uint64(ValidMs))
      defer:
        holdAuthorityWritesForTests(false)
        p.close()
      let ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
      var rb: LogosRuntimeControlBinding
      let opened = p.openRoute(ep, p.meterProv, "k-stall", rb)
      checkpoint opened.msg
      require opened.code == ecOk
      var rh: LogosRouteHandle
      var root = ContractRoot(p.meterRoot)
      require ErrorCode(
        rb.vtable.materializeRoute(
          addr rb,
          cstring(opened.route),
          addr root,
          cast[ptr UncheckedArray[uint8]](unsafeAddr p.meterSchema[0]),
          csize_t(p.meterSchema.len),
          addr rh,
        ).code
      ) == ecOk
      check callRouteRead(addr rh, 1).code == ecOk
      holdAuthorityWritesForTests(true)
      for n in 1 .. 15: # over three times as long as a decision lasts
        sleep(ValidMs div 5)
        check callRouteRead(addr rh, uint32(1 + n)).code == ecOk
      check p.dst.diagnostics().countIt("ended (authority-expired" in it) == 0
      var other: LogosRuntimeControlBinding
      check p.c1Rc.connectOpen(ep, p.rcRoot, other).code == ecOk
      other.vtable.release(addr other)
      holdAuthorityWritesForTests(false)
      check callRouteRead(addr rh, 20).code == ecOk
      rh.vtable.release(addr rh)
      rb.vtable.release(addr rb)

    test "[SPEC CA l.1294, l.1305] [CAP-0548] [IMPL-DECISION G376] [IMPL-DECISION G1489] a Capability Authority that cannot store its audit records decides nothing: a live admission lasts to the end of its last decision and no longer, and once they can be stored a consumer is admitted again":
      const ValidMs = max(20_000, 8_000 * Slow)
      let p = newOpenPair(admissionValidityMs = uint64(ValidMs))
      defer:
        p.close()
      let ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
      let audit = p.dstCaDir / "audit"
      proc ends(): int =
        p.dst.diagnostics().countIt("ended (authority-expired" in it)

      proc admittedNow(): bool =
        var rb: LogosRuntimeControlBinding
        result = p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
        if result:
          rb.vtable.release(addr rb)

      proc nowMs(): uint64 =
        uint64(clocks.wallMs(clocks.systemClock()))

      proc decisions(): seq[uint64] =
        ## When the authority admitted the first consumer in its log, each time, as
        ## the stored records have it.
        var admitted: seq[tuple[at: uint64, id: seq[byte]]]
        for file in walkFiles(audit / "*.cbor"):
          let segment = readFile(file)
          for r in LcnAsSegment.decode(segment.toOpenArrayByte(0, segment.high)).tryGet.records:
            let a = AuditRecord.decode(r.record).tryGet
            if a.kind == AuditKind.Evaluate_allow and
                a.arm_Evaluate_allow.scopes.anyIt(
                  it.kind ==
                    LogosNSCapabilityAuthorityScopeKind.logos_NS_capability_authority_Admission_scope
                ):
              admitted.add(
                (
                  a.arm_Evaluate_allow.timestamp,
                  @(a.arm_Evaluate_allow.consumer.asAdmission.admission_id),
                )
              )
        admitted.sort(
          proc(a, b: tuple[at: uint64, id: seq[byte]]): int =
            cmp(a.at, b.at)
        )
        admitted.filterIt(it.id == admitted[0].id).mapIt(it.at)

      var rb: LogosRuntimeControlBinding
      let opened = p.openRoute(ep, p.meterProv, "k-audit", rb)
      checkpoint opened.msg
      require opened.code == ecOk
      var rh: LogosRouteHandle
      var root = ContractRoot(p.meterRoot)
      require ErrorCode(
        rb.vtable.materializeRoute(
          addr rb,
          cstring(opened.route),
          addr root,
          cast[ptr UncheckedArray[uint8]](unsafeAddr p.meterSchema[0]),
          csize_t(p.meterSchema.len),
          addr rh,
        ).code
      ) == ecOk
      # What the consumer's own Runtime says about the route's end, once it has one.
      var told: Atomic[int]
      told.store(-1)
      require ErrorCode(
        rh.vtable.observeEnd(addr rh, onAuditedRouteEnd, addr told).code
      ) == ecOk
      check callRouteRead(addr rh, 1).code == ecOk
      # It lives past its first decision while the records can be stored.
      sleep(ValidMs + ValidMs div 2)
      check callRouteRead(addr rh, 2).code == ecOk
      check ends() == 0
      moveDir(audit, audit & ".aside")
      writeFile(audit, "") # no folder: nothing can be written into it
      # Calls 20 ms apart until after its end, each with the moment before it and on a
      # channel of its own, so that the provider can say which of them ran.
      const FirstChannel = 1_000
      var calls: seq[tuple[at: uint64, code: ErrorCode]]
      proc callNow(): ErrorCode =
        let at = nowMs()
        result = callRouteRead(addr rh, uint32(FirstChannel + calls.len)).code
        calls.add((at, result))

      check waitUntil(
        proc(): bool =
          discard callNow()
          ends() == 1,
        3 * ValidMs div Slow, # `waitUntil` has the factor too
      )
      let seen = nowMs()
      check waitUntil(
        proc(): bool =
          discard callNow()
          told.load >= 0
      )
      let known = calls.len
      # The end is also measured on the monotonic clock, which can be a little ahead.
      const ClocksApartMs = 100
      for _ in 1 .. 10:
        sleep(ClocksApartMs div 5)
        discard callNow()
      rh.vtable.release(addr rh)
      rb.vtable.release(addr rb)
      check not admittedNow()
      removeFile(audit)
      moveDir(audit & ".aside", audit)
      check waitUntil(admittedNow)

      # [G376] A record counts as kept once the authority has it in memory. So a
      # decision after the break still counts if no write had failed before it. When
      # each was made is in the records, which could be stored again. The last of them
      # must be the one that counted. A rare red has no fault in it: an answer that is
      # on its way for longer than its question has, a tenth of the validity for the
      # first, is recorded, but the Runtime no longer takes it, and the admission ends
      # with the decision before.
      let ended = decisions().mapIt(it + uint64(ValidMs))
      require ended.len > 0
      let until = ended[^1]
      checkpoint "the end was seen at " & $seen & ", the recorded decisions end at " &
        $ended
      check seen + ClocksApartMs >= until
      check seen < until + 5_000 * Slow
      # What counts is the end of the last decision, however late anybody hears of
      # it: no call begun after it ran. Until its own Runtime ends the route, the
      # consumer may not know why a call failed [SPEC RUNTIME l.1274].
      let before = calls.countIt(it.at < until)
      check before < calls.len
      check calls[before ..^ 1].allIt(
        it.code == ecNotAuthorised or it.code == ecTransport
      )
      check int(openMeterTop.load) < FirstChannel + before
      # Once its Runtime has told of the handle's end, each call gets the code that the
      # observer got, or NOT_AUTHORISED when the route's own end is known there. The
      # observer's is NOT_AUTHORISED too, but for one order of closes (G1457).
      let after = calls[known ..^ 1].mapIt(it.code)
      let named = after.find(ecNotAuthorised)
      checkpoint "the observer got code " & $told.load & ", the calls after it " & $after
      check told.load in [int(ecNotAuthorised), int(ecTransport)]
      check after.allIt(it == ecNotAuthorised or int(it) == told.load)
      check named < 0 or after[named ..^ 1].allIt(it == ecNotAuthorised)
      # Up to then all went on, but for one that was under way at the end.
      let wellBefore = calls.countIt(it.at + ClocksApartMs < until)
      check wellBefore > 1
      check calls[0 ..< wellBefore - 1].allIt(it.code == ecOk)

    test "[IMPL-DECISION G1380] a close_route without an answer fails though the authority is silent about another consumer's Open Admission association, which only a route keeps":
      resetFake()
      defer:
        resetFake()
      let p = heldPair()
      defer:
        p.close()
      defer:
        release()
      setScript(allow("remote-use"))
      discard p.src.create(
        ModuleRecord(module: ClientModule, strategy: stDirectStatic, binding: "client"),
        "c2",
      ).tryGet
      doAssert p.src.start("c2").tryGet.state == msReady
      let ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
      var routes: array[2, string]
      var bindings: array[2, LogosRuntimeControlBinding]
      for i, rc in [p.c1Rc, lastClientRc()]:
        require rc.connectOpen(ep, p.rcRoot, bindings[i]).code == ecOk
        let est = rcCall(
          addr bindings[i],
          "establish_route",
          p.establishReq(p.meterProv, "k-silent-" & $i),
        )
        require est.code == ecOk
        routes[i] =
          LogosNSRuntimeControlEstablishRouteResponse.decode(est.bytes).tryGet.routes[0].route
      bindings[0].vtable.release(addr bindings[0])

      const CloseMs = 2_000 # the authority has a minute (`newOpenPair`)
      setCloseRouteDelayForTests(3 * CloseMs * Slow)
      defer:
        setCloseRouteDelayForTests(0)
      var code: Atomic[int]
      code.store(-1)
      var call: LogosAsyncCall
      prepareClose(bindings[1], routes[1], call, code, CloseMs)
      call.vtable.submit(addr call)
      setScript(rule(vHang, "remote-use", "c1"), allow("remote-use"))
      let cancelled = sawCancel.load # in the cases before
      hold()
      discard publish(
        PolicyChangedName, policyChanged(0, 1, Opt.some(newSeq[(string, string)]()))
      )
      check waitUntil(
        proc(): bool =
          hanging.load == 1
      )
      check code.load == -1
      check waitUntil(
        proc(): bool =
          code.load != -1,
        10_000,
      )
      check code.load == ord(ecTimeout)
      check sawCancel.load == cancelled # it is still asked
      call.vtable.release(addr call)
      bindings[1].vtable.release(addr bindings[1])

    test "[SPEC RUNTIME §9.3.8] [IMPL-DECISION G1368] a session under Open Admission of a hosted consumer lives on over several remote-use decisions, each replaced in time, once after an evaluation that failed; it ends at once when the policy denies, and at the last decision's end when the authority gives no other":
      resetFake()
      defer:
        resetFake()
      let p = heldPair(withModuleHost = true)
      defer:
        p.close()
      defer:
        release()
      let h = p.hostedProbe()
      require p.src.start("hp").tryGet.state == msReady
      var revision = 0'u64
      for how, n in heldRounds():
        checkpoint $how
        decideForOpening("hp")
        let (route, made, msg) = h.opened(
          n,
          openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv),
          p.rcRoot,
          p.establishReq(p.meterProv, "k-hosted-" & $n),
          p.meterRoot,
          p.meterSchema,
        )
        let recorded = proc(): string =
          p.src.srcRouteForTests("hp", route)
        if openedLate("hp", made, msg, recorded, revision):
          continue
        var session = h.held(n, "hp")
        session.route = recorded
        session.settled = proc(): bool =
          settled(p.src, p.srcRsrc)
        session.revision = revision
        session.decisions = 2
        check heldCase(session, how) == newSeq[string]()
        revision = session.revision
        release()
        h.letGo(n)
      decideShortly("hp")
      check p.src.stop("hp").tryGet.state == msUnloaded

    type
      RouteEnd = enum
        reUntrusted = "the target Runtime is not trusted any more"
        reWithdrawn =
          "the same, and its connection closes before the source hears of it"
        reClosed = "the consumer closes the route"
        reControl = "the target closes the admission's Control connection alone"
        reLost = "the provider session alone is lost"

      Aside = object ## What `asideMain` does for a consumer in this process.
        handle: ptr LogosRouteHandle ## reads channel 14 through it, or
        binding: ptr LogosRuntimeControlBinding ## closes a route over it
        request: seq[byte]
        code: ptr Atomic[int]

    proc asideMain(a: Aside) {.thread.} =
      a.code[].store(
        ord(
          if a.handle != nil:
            callRouteRead(a.handle, 14).code
          else:
            rcCall(a.binding, "close_route", a.request).code
        )
      )

    test "[SPEC RUNTIME §7.5, §9.3.9.2] [SPEC INTERFACE §2.5] [IMPL-DECISION G1457] a route that its own Runtime ends gives the handle that cause even if the connection's close is seen first, to the observer, a new call and unsubscribe, in this process and in a Module Host: NOT_AUTHORISED when the target is not trusted any more or the admission's Control connection is lost, NOT_READY when the consumer closes it; the loss of the provider session alone is TRANSPORT_ERROR, as is each call under way":
      for hosted in [false, true]:
        resetFake()
        let p = heldPair(withModuleHost = hosted)
        defer:
          openMeterHolds.store(false)
          setLateCloseMsForTests(0)
          setLateRoutesMsForTests(0)
          setLateTrustMsForTests(0)
          setLateLossMsForTests(0)
          p.close()
          resetFake()
        let
          consumer = if hosted: "hp" else: "c1"
          ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
          h =
            if hosted:
              p.hostedProbe()
            else:
              HostedHold()
        if hosted:
          require p.src.start("hp").tryGet.state == msReady
        for n, how in RouteEnd.toSeq:
          if hosted and how == reClosed:
            continue # it would need a second thread in the probe
          checkpoint consumer & ": " & $how
          let establish = p.establishReq(p.meterProv, "k-first-" & $n)
          let d = DirectHold()
          var
            rb: LogosRuntimeControlBinding
            route: string
            session: HeldSession
          if hosted:
            route = h.established(ep, p.rcRoot, establish)
            require h.materialized(n, route, p.meterRoot, p.meterSchema) ==
              Opt.some(ecOk)
            session = h.held(n, "hp")
          else:
            require p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
            let est = rcCall(addr rb, "establish_route", establish)
            require est.code == ecOk
            route =
              LogosNSRuntimeControlEstablishRouteResponse.decode(est.bytes).tryGet.routes[
                0
              ].route
            require materializeRoute(
              addr rb, route, p.meterRoot, p.meterSchema, d.handle
            ).code == ecOk
            session = d.held("c1")
          check session.call(15) == Opt.some(ecOk)
          check session.awaitEvents(1)

          var
            caller, closer: Thread[Aside]
            called, closed: Atomic[int]
          openMeterHeld.store(0)
          openMeterHolds.store(true)
          if hosted:
            h.callAside(n, 14)
          else:
            createThread(
              caller, asideMain, Aside(handle: addr d.handle, code: addr called)
            )
          if not waitUntil(
            proc(): bool =
              openMeterHeld.load == 1
          ):
            if hosted: # the call has ended before it reached the provider
              checkpoint "aside-out: " & h.run("aside-end")
            require openMeterHeld.load == 1
          # The source has handled all of the round before: no cause of it is left.
          require waitUntil(
            proc(): bool =
              {.cast(gcsafe).}:
                p.srcRsrc.routeEndsForTests == 0
          )
          # The Runtime's own record of the route ends only when this is 0 again.
          setLateCloseMsForTests(600_000)
          case how
          of reUntrusted:
            # The association's connection takes the session along, long before the
            # source gets to the route itself.
            setLateRoutesMsForTests(500)
            p.srcRsrc.updateTrust(@[], @[])
          of reWithdrawn:
            # As `runtimeUpdateRemoteTrust` tells them.
            setLateTrustMsForTests(500)
            p.srcRsrc.updateTrust(@[], @[])
            check p.src.updateRemoteEnrolled(@[], @[]).isOk
            p.srcSup.updateTrust(snapshotMessage(emptyTrustSnapshot()).encode.get)
          of reClosed:
            let request =
              encode(LogosNSRuntimeControlCloseRouteRequest(route: route)).tryGet
            createThread(
              closer,
              asideMain,
              Aside(binding: addr rb, request: request, code: addr closed),
            )
          of reControl:
            # The connecting process ends the session with it, long before the source
            # hears of either.
            setLateLossMsForTests(500)
            let token = p.dst.diagnostics().filterIt("admitted for provider" in it)[^1].split(
              "Open Admission "
            )[1].split(' ')[0]
            let driver = p.dstSup.driver
            driver.close(driver.data, @[token])
          of reLost:
            check p.dst.closeSessionsForTests(route).isOk
          let cause =
            case how
            of reUntrusted, reWithdrawn, reControl: ecNotAuthorised
            of reClosed: ecNotReady
            of reLost: ecTransport
          check session.awaitEnd == Opt.some(cause)
          check session.call(1) == Opt.some(cause)
          # [SPEC INTERFACE l.1486-1487] OK while only the path has ended: the source has
          # not heard of the end of the Control connection yet, and has the route ready.
          check session.unsubscribe() ==
            Opt.some(if how in {reLost, reControl}: ecOk else: cause)
          if hosted:
            check h.asideEnd() == Opt.some(ecTransport)
          else:
            joinThread(caller)
            check ErrorCode(called.load) == ecTransport
          let ended =
            case how
            of reUntrusted, reWithdrawn, reControl: "revoked authority-revoked"
            of reClosed: "closed"
            of reLost: "ready"
          if how == reWithdrawn: # the Runtime itself ended it, before the source
            check p.src.srcRouteForTests(consumer, route) == ended
          else:
            check p.src.srcRouteForTests(consumer, route) == "ready"
            if how != reControl: # when the source noted this one is not the case's
              check p.srcRsrc.routeEndsForTests == (if how == reLost: 0 else: 1)
          openMeterHolds.store(false)
          setLateCloseMsForTests(0)
          setLateRoutesMsForTests(0)
          setLateTrustMsForTests(0)
          setLateLossMsForTests(0)
          check waitUntil(
            proc(): bool =
              {.cast(gcsafe).}:
                p.src.srcRouteForTests(consumer, route) == ended and
                  p.srcRsrc.routeEndsForTests == 0
          )
          checkpoint "the route: " & p.src.srcRouteForTests(consumer, route)
          check session.ended() == Opt.some(cause)
          case how
          of reUntrusted:
            p.srcRsrc.updateTrust(@[], @[partyB.id])
          of reWithdrawn:
            # The trust is back, the route is not: the next round makes a new one.
            p.srcRsrc.updateTrust(@[], @[partyB.id])
            check p.src.updateRemoteEnrolled(@[], @[partyB.id]).isOk
            p.srcSup.updateTrust(
              snapshotMessage(openTrustSnapshot([partyB])).encode.get
            )
            check p.src.srcRouteForTests(consumer, route) == ended
          of reControl:
            discard
          of reClosed:
            joinThread(closer)
            check ErrorCode(closed.load) == ecOk
          of reLost:
            # [SPEC RUNTIME §9.3.9.2] The admission stands: the association renews
            # the route, and a new session carries a call.
            let renewal = encode(
              LogosNSRuntimeControlRenewRouteRequest(
                route: route, request_key: "k-first-renew"
              )
            ).tryGet
            let renewed =
              if hosted:
                h.answered("renew_route", renewal)
              else:
                rcCall(addr rb, "renew_route", renewal).bytes
            check LogosNSRuntimeControlRenewRouteResponse.decode(renewed).tryGet.route.invocation.isSome
            if hosted:
              require h.materialized(n + 1, route, p.meterRoot, p.meterSchema) ==
                Opt.some(ecOk)
              check h.held(n + 1, "hp").call(1) == Opt.some(ecOk)
              h.letGo(n + 1)
            else:
              let second = DirectHold()
              require materializeRoute(
                addr rb, route, p.meterRoot, p.meterSchema, second.handle
              ).code == ecOk
              check callRouteRead(addr second.handle, 1).code == ecOk
              second.letGo()
          if hosted:
            h.letGo(n)
            discard h.run("rrelease 0")
          else:
            d.letGo()
            rb.vtable.release(addr rb)
        if hosted:
          check p.src.stop("hp").tryGet.state == msUnloaded

    type LostReason = enum ## The session closes without a reason, and then
      lrLearned = "its Runtime learns in time that the admission ended"
      lrNoted = "the source knows it in time, and its Runtime has not been told"
      lrTooLate = "it learns of the admission's end too late"
      lrAlone = "nothing else ends"

    test "[SPEC RUNTIME §9.3.9.2, l.1274-1280] [SPEC INTERFACE l.1457-1465] [IMPL-DECISION G1522] a session under Open Admission that closes without a reason: a call and an unsubscribe are answered at once, an observer is still installed, and it is told once, that the admission ended if its Runtime learns it within half a second, else the loss of the connection, in this process and in a Module Host":
      for hosted in [false, true]:
        resetFake()
        let p = heldPair(withModuleHost = hosted)
        defer:
          openMeterHolds.store(false)
          loseCloseReasonsForTests(false)
          setFirstCauseWaitMsForTests(0)
          setLateCloseMsForTests(0)
          setLateLossMsForTests(0)
          p.close()
          resetFake()
        let
          consumer = if hosted: "hp" else: "c1"
          ep = openBindingBytes(partyB.id, p.ctrlPort, p.invPort, p.meterProv)
          h =
            if hosted:
              p.hostedProbe()
            else:
              HostedHold()
        if hosted:
          require p.src.start("hp").tryGet.state == msReady
        for n, how in LostReason.toSeq:
          checkpoint consumer & ": " & $how
          loseCloseReasonsForTests(true)
          let
            establish = p.establishReq(p.meterProv, "k-lost-" & $n)
            slot = 2 * n
            first = DirectHold()
            second = DirectHold() # on the same route; its observer comes late
          var
            rb: LogosRuntimeControlBinding
            route: string
            session: HeldSession
          if hosted:
            route = h.established(ep, p.rcRoot, establish)
            for i in [slot, slot + 1]:
              require h.materialized(i, route, p.meterRoot, p.meterSchema) ==
                Opt.some(ecOk)
            session = h.held(slot, "hp")
          else:
            require p.c1Rc.connectOpen(ep, p.rcRoot, rb).code == ecOk
            let est = rcCall(addr rb, "establish_route", establish)
            require est.code == ecOk
            route =
              LogosNSRuntimeControlEstablishRouteResponse.decode(est.bytes).tryGet.routes[
                0
              ].route
            for d in [first, second]:
              require materializeRoute(
                addr rb, route, p.meterRoot, p.meterSchema, d.handle
              ).code == ecOk
            session = first.held("c1")
          check session.call(15) == Opt.some(ecOk)
          check session.awaitEvents(1)

          # A call that the provider holds: its answer tells that the session closed.
          var
            caller: Thread[Aside]
            called: Atomic[int]
          openMeterHeld.store(0)
          openMeterHolds.store(true)
          if hosted:
            h.callAside(slot, 14)
          else:
            createThread(
              caller, asideMain, Aside(handle: addr first.handle, code: addr called)
            )
          require waitUntil(
            proc(): bool =
              openMeterHeld.load == 1
          )
          const Long = 600_000
          setLateLossMsForTests(Long)
          if how in {lrLearned, lrNoted}:
            setFirstCauseWaitMsForTests(
              if how == lrLearned:
                Long
              else:
                3_000 * Slow
            )
          if how == lrNoted:
            setLateCloseMsForTests(Long)
          let began = getMonoTime()
          if how == lrAlone:
            check p.dst.closeSessionsForTests(route).isOk
          else:
            let token = p.dst.diagnostics().filterIt("admitted for provider" in it)[^1].split(
              "Open Admission "
            )[1].split(' ')[0]
            let driver = p.dstSup.driver
            driver.close(driver.data, @[token])
          if hosted:
            check h.asideEnd() == Opt.some(ecTransport)
          else:
            joinThread(caller)
            check ErrorCode(called.load) == ecTransport
          openMeterHolds.store(false)

          var late = HeldSession()
          if how == lrLearned:
            check session.call(1) == Opt.some(ecTransport)
            check session.unsubscribe() == Opt.some(ecOk)
            late =
              if hosted:
                h.observed(slot + 1)
              else:
                second.observed()
            check session.ended().isNone and late.ended().isNone
          if how in {lrLearned, lrNoted}:
            # The call is answered before the Runtime knows that its connection closed.
            # In this process both handles have the same one.
            let waiting = if hosted: 2 else: 1
            check waitUntil(
              proc(): bool =
                {.cast(gcsafe).}:
                  p.src.causesAwaitedForTests == waiting
            )
            setLateLossMsForTests(0)
          let cause = if how in {lrLearned, lrNoted}: ecNotAuthorised else: ecTransport
          check session.awaitEnd == Opt.some(cause)
          if how == lrLearned:
            check late.awaitEnd == Opt.some(cause)
          else:
            check getMonoTime() - began >= initDuration(milliseconds = 500)
          if how == lrNoted:
            check p.src.srcRouteForTests(consumer, route) == "ready"
          setLateCloseMsForTests(0)
          setLateLossMsForTests(0)
          setFirstCauseWaitMsForTests(0)
          let ended = if how == lrAlone: "ready" else: "revoked authority-revoked"
          check waitUntil(
            proc(): bool =
              {.cast(gcsafe).}:
                p.src.srcRouteForTests(consumer, route) == ended
          )
          # A later cause does not replace what the observer was told; a new call has
          # the route's.
          check session.ended() == Opt.some(cause)
          check session.call(1) ==
            Opt.some(if how == lrAlone: ecTransport else: ecNotAuthorised)
          if hosted:
            h.letGo(slot)
            h.letGo(slot + 1)
            discard h.run("rrelease 0")
          else:
            first.letGo()
            second.letGo()
            rb.vtable.release(addr rb)
        if hosted:
          check p.src.stop("hp").tryGet.state == msUnloaded

  partyA.free()
  partyB.free()
  freeContexts()
