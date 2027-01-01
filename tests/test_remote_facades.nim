## Remote-module facades and remote Runtime Control event subscriptions
## (Tier 5 step 5-7b; DECISIONS G355, G413, B1, B4, B6; RUNTIME §8 l.1450,
## §9.3.10, §9.3.14, §9.3.17-§9.3.19).

when defined(posix) or defined(windows):
  import std/[atomics, locks, monotimes, os, sequtils, strutils, times]
  import unittest2
  import logos_sdk_common/testing/repopaths
  import ./support/requirelog
  import results
  import logos_sdk_common/abi/[host, types]
  import logos_sdk_common/cbor
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/hash/hashinput
  import logos_sdk_common/iface/[accept, outcome]
  import logos_sdk_common/pins
  import logos_sdk_common/testing/specdata
  import logos_sdk/testing/generated/[meter_module_calls, meter_module_types]
  import logos_sdk/testing/kitbuild
  import ../src/logos_core/remote/carrier
  import
    ../src/logos_core/runtime/
      [authz, engine, host_config, host_config_types, plumbing, remotesup]
  from ../src/logos_core/runtime/bindings import attemptOf
  from ../src/logos_core/transport/tls/params import DefaultHandshakeTimeoutMs
  from ../src/logos_core/runtime/callside import AttemptServices
  import ../src/logos_core/testing/[remotebuild, shortdir, slowdown, tls_fixtures]
  import
    ./support/[
      fakeca, freeports, openraces, ownbindings, remotepair, roomytransport,
      scriptedtarget,
    ]

  let
    repo = repoRoot(1)
    work = scratchBase(repo / "build") / "remote-facades"
  removeDir(work)
  createDir(work)

  let
    shortBase = makeShortBase("lcnrf", "/c999/src/logos_remote_12345678.sock")
    partyA = newParty(IdA)
    partyB = newParty(IdB)
    partyC = newParty(IdC)
    probeLib = buildKitLibrary("probe_impl.nim", "rfprobe")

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

  proc establishFacade(
      rb: ptr LogosRuntimeControlBinding,
      key: string,
      root: Digest,
      provider = Opt.none(string),
      allRuntime = false,
      access = LogosNSRuntimeControlRouteAccess(),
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
      access: access,
    )
    if provider.isSome:
      req.provider =
        Opt.some(LogosNSRuntimeModuleProviderAddress(provider: provider.get))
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

  proc getReadinessByProvider(
      rc: ptr LogosRuntimeControlBinding, module, provider: string
  ): tuple[
    code: ErrorCode, resp: LogosNSRuntimeControlGetReadinessResponse, msg: string
  ] =
    let req = encode(
      LogosNSRuntimeControlGetReadinessRequest(
        module: module,
        provider: Opt.some(LogosNSRuntimeModuleProviderAddress(provider: provider)),
      )
    ).tryGet
    let r = rcCall(rc, "get_readiness", req)
    if r.code != ecOk:
      return (r.code, LogosNSRuntimeControlGetReadinessResponse(), r.msg)
    (ecOk, LogosNSRuntimeControlGetReadinessResponse.decode(r.bytes).tryGet, "")

  proc listModulesFor(
      rc: ptr LogosRuntimeControlBinding,
      module = Opt.none(string),
      instance = Opt.none(string),
  ): tuple[code: ErrorCode, resp: LogosNSRuntimeControlListModulesResponse, msg: string] =
    let req = encode(
      LogosNSRuntimeControlListModulesRequest(module: module, instance: instance)
    ).tryGet
    let r = rcCall(rc, "list_modules", req)
    if r.code != ecOk:
      return (r.code, LogosNSRuntimeControlListModulesResponse(), r.msg)
    (ecOk, LogosNSRuntimeControlListModulesResponse.decode(r.bytes).tryGet, "")

  proc startFacadeRc(
      rc: ptr LogosRuntimeControlBinding,
      module: string,
      provider = Opt.none(string),
      expectedRev = Opt.none(uint64),
  ): tuple[code: ErrorCode, bytes: seq[byte], msg: string] =
    var req = LogosNSRuntimeControlStartModuleRequest(module: module)
    if provider.isSome:
      req.provider =
        Opt.some(LogosNSRuntimeModuleProviderAddress(provider: provider.get))
    req.expected_execution_revision = expectedRev
    rcCall(rc, "start_module", encode(req).tryGet)

  proc stopFacadeRc(
      rc: ptr LogosRuntimeControlBinding,
      module: string,
      provider = Opt.none(string),
      expectedRev = Opt.none(uint64),
  ): tuple[code: ErrorCode, bytes: seq[byte], msg: string] =
    var req = LogosNSRuntimeControlStopModuleRequest(module: module)
    if provider.isSome:
      req.provider =
        Opt.some(LogosNSRuntimeModuleProviderAddress(provider: provider.get))
    req.expected_execution_revision = expectedRev
    rcCall(rc, "stop_module", encode(req).tryGet)

  proc renewRoute(
      rb: ptr LogosRuntimeControlBinding, route, key: string
  ): tuple[code: ErrorCode, bytes: seq[byte], msg: string] =
    rcCall(
      rb,
      "renew_route",
      encode(LogosNSRuntimeControlRenewRouteRequest(route: route, request_key: key)).tryGet,
    )

  proc closeRoute(
      rb: ptr LogosRuntimeControlBinding, route: string
  ): tuple[code: ErrorCode, bytes: seq[byte], msg: string] =
    rcCall(
      rb,
      "close_route",
      encode(LogosNSRuntimeControlCloseRouteRequest(route: route)).tryGet,
    )

  proc routeStateAt(
      rb: ptr LogosRuntimeControlBinding, route: string
  ): Opt[LogosNSRuntimeControlRouteStateKind] {.gcsafe.} =
    ## `route` in `rb`'s `list_routes` answer.
    let r =
      rcCall(rb, "list_routes", encode(LogosNSRuntimeControlListRoutesRequest()).tryGet)
    if r.code != ecOk:
      return Opt.none(LogosNSRuntimeControlRouteStateKind)
    for rec in LogosNSRuntimeControlListRoutesResponse.decode(r.bytes).tryGet.routes:
      if rec.route == route:
        return Opt.some(rec.state.kind)
    Opt.none(LogosNSRuntimeControlRouteStateKind)

  proc waitUntil(cond: proc(): bool {.gcsafe.}, ms = 30_000 * Slow): bool =
    let dl = getMonoTime() + initDuration(milliseconds = ms)
    while getMonoTime() < dl:
      if cond():
        return true
      sleep(10)
    cond()

  proc meterContractRoot(): Digest =
    acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet.primary.root

  proc mkFacadeCfg(
      provider: string,
      targetRt: string,
      port: uint16,
      root: Digest,
      targetProvider = Opt.none(string),
      targetModule = Opt.none(string),
      started = true,
  ): RemoteFacadeConfig =
    RemoteFacadeConfig(
      provider: provider,
      module: MeterModule,
      primaryContract: root,
      target: RemoteFacadeTarget(
        runtimeInstanceId: targetRt,
        address: tlsAt(port),
        provider: targetProvider,
        module: targetModule,
      ),
      started: started,
    )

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

  type
    EstablishJob = object
      rc: ptr LogosRuntimeControlBinding
      root: Digest
      key, provider: string
      code: ptr Atomic[int]

    EstablishThread = object
      thread: Thread[EstablishJob]
      code: Atomic[int]

  proc establishOn(j: EstablishJob) {.thread.} =
    {.cast(gcsafe).}:
      let est = establishFacade(j.rc, j.key, j.root, Opt.some(j.provider))
      j.code[].store(ord(est.code))

  proc start(
      t: var EstablishThread,
      rc: ptr LogosRuntimeControlBinding,
      key: string,
      root: Digest,
      provider: string,
  ) =
    createThread(
      t.thread,
      establishOn,
      EstablishJob(rc: rc, root: root, key: key, provider: provider, code: addr t.code),
    )

  proc join(t: var EstablishThread): ErrorCode =
    joinThread(t.thread)
    ErrorCode(t.code.load)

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
    let t0 = getMonoTime()
    for attempt in 0 ..< 50:
      try:
        writeFile(tmp, cmd & "\n")
        moveFile(tmp, c)
        break
      except IOError, OSError:
        if attempt == 49:
          raise
        sleep(2)
    doAssert waitUntil(
      proc(): bool =
        fileExists(r),
      # [IMPL] Longer than the Hello deadline (`roomytransport`): a late Hello
      # then answers with the Runtime's reason, not a probe timeout.
      RoomyHelloMs + 10_000 * Slow,
    ), "probe timed out on: " & cmd
    for attempt in 0 ..< 50:
      try:
        result = readFile(r).strip()
        noteProbe(cmd, result, t0)
        return
      except IOError, OSError:
        if attempt == 49:
          raise
        sleep(2)
    ""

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

  # RC event subscription watcher (atomic counters for cross-thread safety)
  type RcEventWatch = object
    count: Atomic[int]
    meterEvents: Atomic[int]
    vaultEvents: Atomic[int]
    facadeEvents: Atomic[int]
    failures: Atomic[int] ## events with a failure's code
    reasons: Atomic[int] ## of these, the ones with words

  proc onRcEvent(
      name: cstring, data: ptr UncheckedArray[uint8], len: csize_t, userData: pointer
  ) {.cdecl, gcsafe, raises: [].} =
    let w = cast[ptr RcEventWatch](userData)
    discard w.count.fetchAdd(1)
    if data != nil and len > 0:
      var bytes = newSeq[byte](int(len))
      copyMem(addr bytes[0], data, int(len))
      let ev = LogosNSRuntimeControlModuleStateChangedEvent.decode(bytes)
      if ev.isOk:
        if ev.get.failure.isSome:
          if ev.get.reason.isSome:
            discard w.reasons.fetchAdd(1)
          discard w.failures.fetchAdd(1)
        if ev.get.module == MeterModule:
          discard w.meterEvents.fetchAdd(1)
          if ev.get.instance.isNone and ev.get.provider.isSome:
            discard w.facadeEvents.fetchAdd(1)
        elif ev.get.module == VaultModule:
          discard w.vaultEvents.fetchAdd(1)

  proc toCborFacadeApp(
      root: Digest,
      rtId = IdA,
      targetRt = IdB,
      provider = "fac-meter",
      extraField = "",
      freshness: Opt[uint32] = Opt.none(uint32),
      maxHops: Opt[uint8] = Opt.none(uint8),
      module = MeterModule,
      policy = LcnAppPolicy(),
      packageManager = Opt.none(string),
      timeout: tuple[name: string, ms: uint32] = ("", 0'u32),
      openLimit: tuple[name: string, value: uint64] = ("", 0'u64),
  ): seq[byte] =
    ## `timeout`: one of `remote`'s G1200 timeouts, by its field name;
    ## `openLimit`: `remote.open_admission` with this field alone.
    var fac = LcnAppRemoteFacade(
      provider: provider,
      module: module,
      primary_contract: host_config_types.SchemaCommitment(schema_root: @root),
      target: LcnAppRemoteFacadeTarget(
        runtime_instance_id: targetRt,
        address: LcnRtRemoteListenerAddress(
          kind: LcnRtRemoteListenerAddressKind.lcn_Rt_tls_tcp_runtime_address,
          arm_lcn_Rt_tls_tcp_runtime_address: LcnRtTlsTcpRuntimeAddress(
            host: "127.0.0.1", port: 4433, profile: "logos.remote.tls-tcp"
          ),
        ),
        provider: Opt.some("p-remote"),
      ),
      started: Opt.some(true),
    )
    let cfg = LcnAppConfig(
      runtime: LcnAppRuntime(
        work_dir: work / "cfg-w",
        store_dir: Opt.some(work / "cfg-store"),
        runtime_instance_id: Opt.some(rtId),
        remote_program: Opt.some(remoteProgram()),
      ),
      policy: policy,
      package_manager: packageManager,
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
          snapshot: Opt.some(snapshotMessage(enrolled([partyB])).encode.get),
          facades: Opt.some(@[fac]),
          facade_freshness_ms: freshness,
          max_continuation_hops: maxHops,
          facade_refresh_timeout_ms: (
            if timeout.name == "facade_refresh_timeout_ms": Opt.some(timeout.ms)
            else: Opt.none(uint32)
          ),
          handshake_timeout_ms: (
            if timeout.name == "handshake_timeout_ms": Opt.some(timeout.ms)
            else: Opt.none(uint32)
          ),
          open_timeout_ms: (
            if timeout.name == "open_timeout_ms": Opt.some(timeout.ms)
            else: Opt.none(uint32)
          ),
          process_start_timeout_ms: (
            if timeout.name == "process_start_timeout_ms": Opt.some(timeout.ms)
            else: Opt.none(uint32)
          ),
          keep_alive_idle_ms: (
            if timeout.name == "keep_alive_idle_ms": Opt.some(timeout.ms)
            else: Opt.none(uint32)
          ),
          keep_alive_interval_ms: (
            if timeout.name == "keep_alive_interval_ms": Opt.some(timeout.ms)
            else: Opt.none(uint32)
          ),
          keep_alive_probes: (
            if timeout.name == "keep_alive_probes": Opt.some(timeout.ms)
            else: Opt.none(uint32)
          ),
          unacknowledged_ms: (
            if timeout.name == "unacknowledged_ms": Opt.some(timeout.ms)
            else: Opt.none(uint32)
          ),
        )
      ),
    )
    var raw = encodeCbor(toCbor(cfg))
    if openLimit.name.len > 0:
      # `remote.open_admission` with this one field
      var v = decodeCbor(raw).tryGet
      for i in 0 ..< v.entries.len:
        if v.entries[i].key.kind == ckText and v.entries[i].key.text == "remote":
          v.entries[i].value.entries.add(
            (
              CborValue(kind: ckText, text: "open_admission"),
              CborValue(
                kind: ckMap,
                entries: @[
                  (
                    CborValue(kind: ckText, text: openLimit.name),
                    CborValue(kind: ckUint, uint: openLimit.value),
                  )
                ],
              ),
            )
          )
      raw = encodeCbor(v)
    if extraField.len == 0:
      return raw
    # Inject a forbidden local-realization key into the facade map (RUN-0286)
    var v = decodeCbor(raw).tryGet
    for i in 0 ..< v.entries.len:
      if v.entries[i].key.kind == ckText and v.entries[i].key.text == "remote":
        var rem = v.entries[i].value
        for j in 0 ..< rem.entries.len:
          if rem.entries[j].key.kind == ckText and rem.entries[j].key.text == "facades":
            var arr = rem.entries[j].value
            arr.items[0].entries.add(
              (
                CborValue(kind: ckText, text: extraField),
                CborValue(kind: ckText, text: "forbidden"),
              )
            )
            rem.entries[j].value = arr
        v.entries[i].value = rem
    encodeCbor(v)

  suite "run.remote_facades: configuration and record validation (RUN-0286)":
    test "[RUN-0286] [RUN-1303] [RUN-1304] facade host configuration accepts remote target only and rejects local realization fields and invalid bounds":
      let root = meterContractRoot()
      let okRes = parseHostConfig(AppConfigFormat, toCborFacadeApp(root))
      require okRes.isOk
      check okRes.get.remote.isSome
      check okRes.get.remote.get.facades.len == 1
      check okRes.get.remote.get.facades[0].provider == "fac-meter"
      check okRes.get.remote.get.facades[0].started
      check okRes.get.remote.get.facadeFreshnessMs == DefaultFacadeFreshnessMs
      check okRes.get.remote.get.maxContinuationHops == DefaultMaxContinuationHops

      # Forbidden local-realization fields rejected (RUN-0286)
      for forbidden in [
        "instance", "artifact", "binding", "state_assignment", "configuration",
        "implementation",
      ]:
        check parseHostConfig(
          AppConfigFormat, toCborFacadeApp(root, extraField = forbidden)
        ).isErr

      # Reserved provider id rejected
      check parseHostConfig(
        AppConfigFormat, toCborFacadeApp(root, provider = "logos_bad")
      ).isErr
      # Self runtime id rejected
      check parseHostConfig(
        AppConfigFormat, toCborFacadeApp(root, rtId = IdA, targetRt = IdA)
      ).isErr
      # Invalid UUIDv4 target rejected
      check parseHostConfig(
        AppConfigFormat, toCborFacadeApp(root, targetRt = "not-a-uuid")
      ).isErr
      # Out-of-range freshness and hop limits rejected
      check parseHostConfig(
        AppConfigFormat, toCborFacadeApp(root, freshness = Opt.some(0'u32))
      ).isErr
      # [G1200] 100 ms at least, as the 5-7b row records
      check parseHostConfig(
        AppConfigFormat, toCborFacadeApp(root, freshness = Opt.some(99'u32))
      ).isErr
      check parseHostConfig(
        AppConfigFormat, toCborFacadeApp(root, freshness = Opt.some(100'u32))
      ).isOk
      check parseHostConfig(
        AppConfigFormat, toCborFacadeApp(root, maxHops = Opt.some(0'u8))
      ).isErr
      check parseHostConfig(
        AppConfigFormat, toCborFacadeApp(root, maxHops = Opt.some(17'u8))
      ).isErr

    test "[IMPL-DECISION G797] [IMPL-DECISION G1200] the four remote timeouts: an absent field keeps its default, each end of its range is taken, and a value outside is refused with the range":
      let root = meterContractRoot()
      let d = parseHostConfig(AppConfigFormat, toCborFacadeApp(root))
      require d.isOk
      check d.get.remote.get.facadeRefreshTimeoutMs == DefaultFacadeRefreshTimeoutMs
      check d.get.remote.get.handshakeTimeoutMs == uint32(DefaultHandshakeTimeoutMs)
      check d.get.remote.get.openTimeoutMs == DefaultOpenTimeoutMs
      check d.get.remote.get.processStartTimeoutMs == DefaultProcessStartTimeoutMs
      proc taken(r: Result[HostConfig, ConfigError], name: string): uint32 =
        let rc = r.get.remote.get
        case name
        of "facade_refresh_timeout_ms": rc.facadeRefreshTimeoutMs
        of "handshake_timeout_ms": rc.handshakeTimeoutMs
        of "open_timeout_ms": rc.openTimeoutMs
        else: rc.processStartTimeoutMs

      for (name, lo, hi) in [
        (
          "facade_refresh_timeout_ms", MinFacadeRefreshTimeoutMs,
          MaxFacadeRefreshTimeoutMs,
        ),
        ("handshake_timeout_ms", MinHandshakeTimeoutMs, MaxHandshakeTimeoutMs),
        ("open_timeout_ms", MinOpenTimeoutMs, MaxOpenTimeoutMs),
        ("process_start_timeout_ms", MinProcessStartTimeoutMs, MaxProcessStartTimeoutMs),
      ]:
        checkpoint(name)
        for ms in [lo, hi]:
          let r = parseHostConfig(
            AppConfigFormat, toCborFacadeApp(root, timeout = (name, ms))
          )
          require r.isOk
          check r.taken(name) == ms
        let want = "remote." & name & " must be " & $lo & " to " & $hi & " milliseconds"
        for ms in [lo - 1, hi + 1]:
          let r = parseHostConfig(
            AppConfigFormat, toCborFacadeApp(root, timeout = (name, ms))
          )
          require r.isErr
          check want in r.error.message

    test "[IMPL-DECISION G1353] how a peer that no longer answers is noticed: an absent field keeps its default, each end of its range is taken, and a value outside is refused with the range":
      let root = meterContractRoot()
      proc taken(r: Result[HostConfig, ConfigError], name: string): uint32 =
        let rc = r.get.remote.get
        case name
        of "keep_alive_idle_ms": rc.keepAliveIdleMs
        of "keep_alive_interval_ms": rc.keepAliveIntervalMs
        of "keep_alive_probes": rc.keepAliveProbes
        else: rc.unacknowledgedMs

      let d = parseHostConfig(AppConfigFormat, toCborFacadeApp(root))
      require d.isOk
      for (name, absent, lo, hi) in [
        ("keep_alive_idle_ms", 15_000'u32, 1_000'u32, 600_000'u32),
        ("keep_alive_interval_ms", 5_000'u32, 1_000'u32, 600_000'u32),
        ("keep_alive_probes", 3'u32, 1'u32, 20'u32),
        ("unacknowledged_ms", 30_000'u32, 1_000'u32, 600_000'u32),
      ]:
        checkpoint(name)
        check d.taken(name) == absent
        for value in [lo, hi]:
          let r = parseHostConfig(
            AppConfigFormat, toCborFacadeApp(root, timeout = (name, value))
          )
          require r.isOk
          check r.taken(name) == value
        for value in [lo - 1, hi + 1]:
          let r = parseHostConfig(
            AppConfigFormat, toCborFacadeApp(root, timeout = (name, value))
          )
          require r.isErr
          check "remote." & name & " must be " & $lo & " to " & $hi in r.error.message

    test "[IMPL-DECISION G1355] remote.open_admission: every limit of Open Admission is a field of it; an absent one keeps its default, each end of its range is taken, and a value outside is refused with the range":
      let root = meterContractRoot()
      let d = parseHostConfig(AppConfigFormat, toCborFacadeApp(root))
      require d.isOk
      check d.get.remote.get.openLimits == EngineLimits()
      let defaults = effective(EngineLimits())
      for o in OpenLimit:
        checkpoint($o)
        let b = OpenLimitBounds[o]
        var limits = defaults
        check limits.open(o) == b.default
        check b.least <= b.default and b.default <= b.most
        for value in [b.least, b.most]:
          let r = parseHostConfig(
            AppConfigFormat, toCborFacadeApp(root, openLimit = ($o, uint64(value)))
          )
          require r.isOk
          var want = EngineLimits()
          want.open(o) = value
          check r.get.remote.get.openLimits == want
        for value in [b.least - 1, b.most + 1]:
          let r = parseHostConfig(
            AppConfigFormat, toCborFacadeApp(root, openLimit = ($o, uint64(value)))
          )
          require r.isErr
          check "remote.open_admission." & $o & " must be " & $b.least & " to " & $b.most in
            r.error.message
      # no other field
      check parseHostConfig(
        AppConfigFormat, toCborFacadeApp(root, openLimit = ("max_sessions", 1'u64))
      ).isErr

    test "[RUN-0019] no configuration binds a facade as a system service: the Capability Authority's and the Package Manager's marks name instances only, and a facade takes neither a system module's name nor the Module Loader's":
      let root = meterContractRoot()
      proc refusal(app: seq[byte]): string =
        let r = parseHostConfig(AppConfigFormat, app)
        if r.isErr: r.error.message else: ""

      check refusal(toCborFacadeApp(root, packageManager = Opt.some("fac-meter"))) ==
        "package_manager names no instance in modules"
      check refusal(
        toCborFacadeApp(
          root,
          policy = LcnAppPolicy(
            kind: LcnAppPolicyKind.Capability_authority,
            arm_Capability_authority: LcnAppPolicyARCapabilityAuthorityMap(
              authority: "fac-meter", policy: LcnAuthorityPolicy(source: "test")
            ),
          ),
        )
      ) == "policy.authority names no instance in modules"
      for name in [
        "logos_module_loader", "logos_capability_authority", "logos_package_manager"
      ]:
        check refusal(toCborFacadeApp(root, module = name)).len > 0
        check refusal(toCborFacadeApp(root, provider = name)) ==
          "remote.facades (" & name & "): provider id uses reserved logos_ prefix"

  suite "run.remote_facades: lifecycle, observation, refresh and hosted calls (G355)":
    test "[RUN-0529] [RUN-0530] [RUN-0603] [RUN-0604] [RUN-0628] [RUN-0935] [RUN-0992] [RUN-1175] [RUN-1043] [RUN-1044] [RUN-1048] [RUN-1050] facade record shape, lifecycle guards, and no execution intent":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let fCfg = mkFacadeCfg(
        "fac-meter",
        partyB.id,
        dstPort,
        root,
        targetModule = Opt.some(MeterModule),
        started = false,
      )
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          srcFacades: @[fCfg],
          srcWithLocalMeter: true,
          srcCaPolicy: Opt.some(
            buildSourcePolicy(
              partyB.id,
              allowRemoteRc = true,
              allowProviderRoots = @[root],
              targetPort = dstPort,
            )
          ),
        ),
      )
      defer:
        p.finish()

      # Initially stopped: msUnloaded, failure = none, omits instance/execution/state_assignment
      let r0 = getReadinessByProvider(p.c1Rc, MeterModule, "fac-meter")
      require r0.code == ecOk
      check r0.resp.state.kind == LogosNSRuntimeControlStateKind.Unloaded
      check r0.resp.failure.isNone
      check r0.resp.instance.isNone
      check r0.resp.provider.isSome
      check r0.resp.provider.get.runtime_instance_id == Opt.some(partyA.id)
      check r0.resp.provider.get.provider == "fac-meter"

      # list_modules includes facade when instance filter is absent, omits when instance filter is set
      let lmAll = listModulesFor(p.c1Rc, module = Opt.some(MeterModule))
      require lmAll.code == ecOk
      var foundFac = false
      for rec in lmAll.resp.modules:
        if rec.provider.isSome and rec.provider.get.provider == "fac-meter":
          foundFac = true
          check rec.provider.get.runtime_instance_id == Opt.some(partyA.id)
          check rec.instance.isNone
          check rec.execution.isNone
          check rec.state_assignment.isNone
          check rec.mode.kind == LogosNSRuntimeControlModeKind.Remote_transport
          check rec.remote.isSome
          check rec.remote.get.runtime.runtime_instance_id == Opt.some(partyB.id)
          check rec.remote.get.module == Opt.some(MeterModule)
          check rec.state.kind == LogosNSRuntimeControlStateKind.Unloaded
          check rec.failure.isNone
      check foundFac

      let lmInst = listModulesFor(
        p.c1Rc, module = Opt.some(MeterModule), instance = Opt.some("local-meter")
      )
      require lmInst.code == ecOk
      for rec in lmInst.resp.modules:
        check rec.provider.isNone or rec.provider.get.provider != "fac-meter"

      # [RUN-1044] Name-only start_module counts BOTH local instance AND facade -> ambiguous INVALID_PARAMS
      let ambig = startFacadeRc(p.c1Rc, MeterModule)
      check ambig.code == ecInvalidParams

      # [RUN-1043] expected_execution_revision on facade selected by provider -> INVALID_PARAMS
      let badRev =
        startFacadeRc(p.c1Rc, MeterModule, Opt.some("fac-meter"), Opt.some(1'u64))
      check badRev.code == ecInvalidParams

      # Start facade by provider selector
      let instCountBefore = p.src.list().len
      let stRes = startFacadeRc(p.c1Rc, MeterModule, Opt.some("fac-meter"))
      require stRes.code == ecOk

      # [RUN-1050] Starting/stopping a facade creates NO local execution intent / instance
      check p.src.list().len == instCountBefore
      for inst in p.src.list():
        check inst.instance != "fac-meter"
        check inst.providerId != "fac-meter"

      # describe_provider before refresh -> NOT_READY
      let descReq = encode(
        LogosNSRuntimeControlDescribeProviderRequest(
          provider: LogosNSRuntimeModuleProviderAddress(
            runtime_instance_id: Opt.some(partyA.id), provider: "fac-meter"
          )
        )
      ).tryGet
      check rcCall(p.c1Rc, "describe_provider", descReq).code == ecNotReady

      # Establish route through facade (note: c1 has NO connect_remote grant, only local provider_access!)
      let est = establishFacade(p.c1Rc, "fac-k1", root, Opt.some("fac-meter"))
      require est.code == ecOk
      require est.resp.routes.len == 1
      let routeId = est.resp.routes[0].route
      check est.resp.continuations.len == 0

      # [RUN-0529, RUN-0935, RUN-1175] Refresh populated remote.provider and preserved local provider id
      let lmAfter = listModulesFor(p.c1Rc, module = Opt.some(MeterModule))
      require lmAfter.code == ecOk
      var checkedAfter = false
      for rec in lmAfter.resp.modules:
        if rec.provider.isSome and rec.provider.get.provider == "fac-meter":
          checkedAfter = true
          check rec.state.kind == LogosNSRuntimeControlStateKind.Ready
          check rec.failure.isNone
          check rec.remote.isSome
          check rec.remote.get.provider == Opt.some(p.meterP)
          check rec.provider.get.runtime_instance_id == Opt.some(partyA.id)
      check checkedAfter

      # describe_provider after refresh returns valid call surface
      let dp = rcCall(p.c1Rc, "describe_provider", descReq)
      require dp.code == ecOk
      let dpr = LogosNSRuntimeControlDescribeProviderResponse.decode(dp.bytes).tryGet
      check dpr.surface.len > 0

      # Materialize on LOCAL RC binding and invoke meter.read + renew_route + close_route
      var h: LogosRouteHandle
      require materializeOn(p.c1Rc, routeId, root, p.meterSchema, h).code == ecOk
      defer:
        h.vtable.release(addr h)
      let readReq = encode(MeterReadRequest(channel: 7)).tryGet
      let readRes = callRoute(addr h, "read", readReq)
      require readRes.code == ecOk
      let reading = MeterReadResponse.decode(readRes.bytes).tryGet
      check reading.reading.value == 70

      let renRes = rcCall(
        p.c1Rc,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(route: routeId, request_key: "ren-1")
        ).tryGet,
      )
      check renRes.code == ecOk
      let clsRes = rcCall(
        p.c1Rc,
        "close_route",
        encode(LogosNSRuntimeControlCloseRouteRequest(route: routeId)).tryGet,
      )
      check clsRes.code == ecOk

      # Stop facade -> msUnloaded, failure = none (RUN-1048)
      require stopFacadeRc(p.c1Rc, MeterModule, Opt.some("fac-meter")).code == ecOk
      let rStop = getReadinessByProvider(p.c1Rc, MeterModule, "fac-meter")
      require rStop.code == ecOk
      check rStop.resp.state.kind == LogosNSRuntimeControlStateKind.Unloaded
      check rStop.resp.failure.isNone

    test "[RUN-1049] [IMPL-DECISION G697] a route that ended with its facade is never renewed or materialized again, and its Runtime closes it":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          srcFacades: @[mkFacadeCfg("fac-ended", partyB.id, dstPort, root)],
        ),
      )
      defer:
        p.finish()

      # 1) No connection to the target Runtime is open when the facade stops, so
      # that Runtime still holds the route ready.
      let est1 = establishFacade(p.c1Rc, "end-k1", root, Opt.some("fac-ended"))
      require est1.code == ecOk
      let route1 = est1.resp.routes[0].route
      var h1: LogosRouteHandle
      require materializeOn(p.c1Rc, route1, root, p.meterSchema, h1).code == ecOk
      let readReq = encode(MeterReadRequest(channel: 3)).tryGet
      check callRoute(addr h1, "read", readReq).code == ecOk
      require stopFacadeRc(p.c1Rc, MeterModule).code == ecOk
      check waitUntil(
        proc(): bool =
          callRoute(addr h1, "read", readReq).code != ecOk
      )
      h1.vtable.release(addr h1)
      check renewRoute(p.c1Rc, route1, "end-ren-1").code == ecNotReady
      var dead: LogosRouteHandle
      check materializeOn(p.c1Rc, route1, root, p.meterSchema, dead).code != ecOk
      # Starting the facade again does not bring the route back (l.3548).
      require startFacadeRc(p.c1Rc, MeterModule).code == ecOk
      check renewRoute(p.c1Rc, route1, "end-ren-2").code == ecNotReady
      check materializeOn(p.c1Rc, route1, root, p.meterSchema, dead).code != ecOk
      # Nor does the target's own answer to a renewal over a remote binding.
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      check routeStateAt(addr rb, route1) ==
        Opt.some(LogosNSRuntimeControlRouteStateKind.Ready)
      check renewRoute(addr rb, route1, "end-ren-3").code != ecOk
      check materializeOn(addr rb, route1, root, p.meterSchema, dead).code != ecOk
      check materializeOn(p.c1Rc, route1, root, p.meterSchema, dead).code != ecOk
      # [SPEC RUNTIME l.3350] Closing the ended route succeeds, leaves its state
      # alone, and closes it at its Runtime.
      let cls = closeRoute(p.c1Rc, route1)
      require cls.code == ecOk
      let clsResp = LogosNSRuntimeControlCloseRouteResponse.decode(cls.bytes).tryGet
      check clsResp.state.kind == LogosNSRuntimeControlRouteStateKind.Failed
      check routeStateAt(addr rb, route1) !=
        Opt.some(LogosNSRuntimeControlRouteStateKind.Ready)

      # 2) With one open, the target Runtime closes the route with the facade.
      let est2 = establishFacade(p.c1Rc, "end-k2", root, Opt.some("fac-ended"))
      require est2.code == ecOk
      let route2 = est2.resp.routes[0].route
      check routeStateAt(addr rb, route2) ==
        Opt.some(LogosNSRuntimeControlRouteStateKind.Ready)
      require stopFacadeRc(p.c1Rc, MeterModule).code == ecOk
      let rbp = addr rb
      check waitUntil(
        proc(): bool =
          routeStateAt(rbp, route2) !=
            Opt.some(LogosNSRuntimeControlRouteStateKind.Ready)
      )

    test "[RUN-1049] [SPEC RUNTIME l.3548] a remote route the Runtime thread ended is not set back to ready by a materialization":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          srcFacades: @[mkFacadeCfg("fac-term", partyB.id, dstPort, root)],
        ),
      )
      defer:
        p.finish()
      let est = establishFacade(p.c1Rc, "term-k1", root, Opt.some("fac-term"))
      require est.code == ecOk
      let route = est.resp.routes[0].route
      var h: LogosRouteHandle
      require materializeOn(p.c1Rc, route, root, p.meterSchema, h).code == ecOk
      h.vtable.release(addr h)
      # Only the Runtime thread's record ends: the source still holds it ready.
      discard p.src.call(
        plumbing.Request(
          kind: rqCloseRemoteRoute, origin: moduleOrigin("c1"), route: route
        )
      )
      check renewRoute(p.c1Rc, route, "term-ren").code == ecOk
      var h2: LogosRouteHandle
      check materializeOn(p.c1Rc, route, root, p.meterSchema, h2).code == ecNotReady

    test "[RUN-0944] [IMPL-DECISION G697] a facade's request keys are random, so a key this consumer already used at the target does not refuse it":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let stKeys = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smNotReadyState,
          providerName: MeterModule,
          providerRoot: root,
          moduleState: LogosNSRuntimeControlStateKind.Loaded,
        )
      )
      defer:
        stopScriptedTarget(stKeys)
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          srcFacades: @[
            mkFacadeCfg("fac-keys", partyB.id, stKeys.port, root),
            mkFacadeCfg("fac-used", partyB.id, dstPort, root),
          ],
        ),
      )
      defer:
        p.finish()

      # 128 random bits each, within the method's `tstr .size (1..128)`.
      for i in 0 ..< 3:
        check establishFacade(p.c1Rc, "keys-" & $i, root, Opt.some("fac-keys")).code ==
          ecNotReady
      let seen = stKeys.seenEstablishes()
      require seen.len == 3
      for i, e in seen:
        check e.key.len == len("fac-") + 32
        check e.key.startsWith("fac-")
        check e.key.allCharsInSet(Digits + {'a' .. 'z', '-'})
        for j in 0 ..< i:
          check e.key != seen[j].key

      # The keys a Runtime that counts from 1 would have used before a restart,
      # retained at the target for this same consumer and another request (l.3075).
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      for i in 1 .. 64:
        require establishFacade(addr rb, "fac-" & $i, root, Opt.some(p.meterP)).code ==
          ecOk
      check establishFacade(p.c1Rc, "used-1", root, Opt.some("fac-used")).code == ecOk

    test "[RUN-1045] [RUN-1046] [IMPL-DECISION G697] a route resolved for a facade that was reconfigured meanwhile is not returned, and is closed":
      let (w, s) = nextCaseDir()
      let root = meterContractRoot()
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smOkRc,
          providerName: MeterModule,
          providerRoot: root,
          routeId: "route-late",
        )
      )
      defer:
        stopScriptedTarget(st)
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(srcFacades: @[mkFacadeCfg("fac-late", partyB.id, st.port, root)]),
      )
      defer:
        p.finish()

      st.holdEstablish.store(true)
      var est: EstablishThread
      est.start(p.c1Rc, "late-1", root, "fac-late")
      check waitUntil(
        proc(): bool =
          st.held.load == 1
      )
      p.src.reconfigureFacadeForTests("fac-late", partyB.id, st.port)
      st.holdEstablish.store(false)
      check est.join == ecNotReady
      check renewRoute(p.c1Rc, "route-late", "late-ren").code != ecOk
      var h: LogosRouteHandle
      check materializeOn(p.c1Rc, "route-late", root, p.meterSchema, h).code ==
        ecNotReady
      check st.closeRequests.load == 1
      # The new configuration has no state yet.
      let r = getReadinessByProvider(p.c1Rc, MeterModule, "fac-late")
      require r.code == ecOk
      check r.resp.failure == Opt.some("remote-state-unknown")

    test "[RUN-0609] [RUN-1176] [IMPL-DECISION G697] of two refreshes of one facade, the target's later answer stands, whichever commits last":
      let (w, s) = nextCaseDir()
      let root = meterContractRoot()
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smOkRc,
          providerName: MeterModule,
          providerRoot: root,
          routeId: "route-older",
        )
      )
      defer:
        stopScriptedTarget(st)
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          withSecondConsumer: true,
          srcFacades: @[mkFacadeCfg("fac-order", partyB.id, st.port, root)],
        ),
      )
      defer:
        p.finish()

      proc checkStopped() =
        let r = getReadinessByProvider(p.c1Rc, MeterModule, "fac-order")
        require r.code == ecOk
        check r.resp.state.kind == LogosNSRuntimeControlStateKind.Loaded
        check r.resp.failure == Opt.some("remote-stopped")

      # c1 has its route answer and waits for the provider's description.
      st.holdDescribe.store(true)
      var older: EstablishThread
      older.start(p.c1Rc, "old-1", root, "fac-order")
      check waitUntil(
        proc(): bool =
          st.held.load == 1
      )
      # The provider stops, and c2's refresh learns it.
      st.stopped.store(true)
      check establishFacade(p.c2Rc, "new-1", root, Opt.some("fac-order")).code ==
        ecNotReady
      checkStopped()
      st.holdDescribe.store(false)
      check older.join == ecNotReady
      checkStopped()
      var h: LogosRouteHandle
      check materializeOn(p.c1Rc, "route-older", root, p.meterSchema, h).code ==
        ecNotReady

    test "[RUN-0605] [RUN-1058] [IMPL-DECISION G697] a consumer that stops during its own refresh leaves the facade and the other consumers' routes alone":
      let (w, s) = nextCaseDir()
      let root = meterContractRoot()
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smGoodDescRejectSession,
          providerName: MeterModule,
          providerRoot: root,
        )
      )
      defer:
        stopScriptedTarget(st)
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          withSecondConsumer: true,
          srcFacades: @[mkFacadeCfg("fac-left", partyB.id, st.port, root)],
        ),
      )
      defer:
        p.finish()

      let kept = establishFacade(p.c1Rc, "left-1", root, Opt.some("fac-left"))
      require kept.code == ecOk
      st.holdEstablish.store(true)
      var est: EstablishThread
      est.start(p.c2Rc, "left-2", root, "fac-left")
      check waitUntil(
        proc(): bool =
          st.held.load == 1
      )
      check p.src.stop("c2").tryGet.state == msUnloaded
      check est.join != ecOk
      st.holdEstablish.store(false)
      let r = getReadinessByProvider(p.c1Rc, MeterModule, "fac-left")
      require r.code == ecOk
      check r.resp.state.kind == LogosNSRuntimeControlStateKind.Ready
      check r.resp.failure.isNone
      # c1's route is live: a session is tried with its ticket.
      var h: LogosRouteHandle
      check materializeOn(p.c1Rc, kept.resp.routes[0].route, root, p.meterSchema, h).code ==
        ecNotAuthorised
      check st.ticketOffers.load == 1

    test "[SPEC RUNTIME §9.3.8, §9.3.13; CA §3.7] [IMPL-DECISION G1379] a session of a facade's route needs a decision for the Control address of the Runtime that returned the route, the facade's target or a continuation's, and one for its invocation address":
      resetFake()
      defer:
        resetFake()
      let (w, s) = nextCaseDir()
      let root = meterContractRoot()
      var cfg = ScriptConfig(
        server: partyB,
        client: partyA,
        mode: smProviderSession,
        providerName: MeterModule,
        providerRoot: root,
      )
      let target = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(target)
      let provider = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(provider)
      cfg.server = partyC
      let nextTarget = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(nextTarget)
      let nextProvider = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(nextProvider)
      let hop = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smContinuation,
          providerName: MeterModule,
          providerRoot: root,
          contRuntimeId: partyC.id,
          contPort: nextTarget.port,
          contProvider: MeterModule,
          contFacadeProvider: "fac-hop",
        )
      )
      defer:
        stopScriptedTarget(hop)
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          srcFakeCa: true,
          withSecondConsumer: true,
          srcEnrolled: @[partyB, partyC],
          srcFacades: @[
            mkFacadeCfg("fac-own", partyB.id, target.port, root),
            mkFacadeCfg("fac-next", partyB.id, hop.port, root, Opt.some("fac-hop")),
          ],
        ),
      )
      defer:
        p.finish()

      proc facadeOpener(
          consumer: string, rc: ptr LogosRuntimeControlBinding, facade: string
      ): Opener =
        ## The steps of `consumer`, whose facade needs no binding of its own.
        let h = new LogosRouteHandle
        let code = new ErrorCode
        Opener(
          consumer: consumer,
          provider: facade,
          connect: proc(port: uint16): Opt[ErrorCode] =
            Opt.some(ecOk),
          control: proc(meth: string, params: seq[byte]): Opt[ErrorCode] =
            Opt.some(rcCall(rc, meth, params).code),
          begin: proc(route: string) =
            h[] = LogosRouteHandle()
            code[] = materializeOn(rc, route, root, p.meterSchema, h[]).code,
          finish: proc(): Opt[ErrorCode] =
            Opt.some(code[]),
          call: proc(): tuple[code: Opt[ErrorCode], alive: bool] =
            let r =
              callRoute(addr h[], "read", encode(MeterReadRequest(channel: 1)).tryGet)
            (Opt.some(r.code), "scripted-provider-alive" in r.msg),
          letGo: proc() =
            h.vtable.release(addr h[]),
          leave: proc() =
            discard,
        )

      var own = OpenWorld(p: p, control: target, first: provider)
      var next = OpenWorld(p: p, control: nextTarget, first: nextProvider)
      for lost in [laControl, laInvocation]:
        checkpoint "the facade's own target; " & $lost
        check addressCase(own, facadeOpener("c1", p.c1Rc, "fac-own"), lost) ==
          newSeq[string]()
        checkpoint "the target of its continuation; " & $lost
        check addressCase(next, facadeOpener("c2", p.c2Rc, "fac-next"), lost) ==
          newSeq[string]()

    test "[RUN-1045] [RUN-1048] [IMPL-DECISION G697] a start accepted before a stop does not start the facade after it":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          srcFacades:
            @[mkFacadeCfg("fac-stopped", partyB.id, dstPort, root, started = false)],
        ),
      )
      defer:
        p.finish()

      proc stateNow(): LogosNSRuntimeControlStateKind =
        let r = getReadinessByProvider(p.c1Rc, MeterModule, "fac-stopped")
        doAssert r.code == ecOk
        r.resp.state.kind

      type StartJob = object
        rc: ptr LogosRuntimeControlBinding
        code: ptr Atomic[int]

      proc startOn(j: StartJob) {.thread.} =
        {.cast(gcsafe).}:
          j.code[].store(
            ord(startFacadeRc(j.rc, MeterModule, Opt.some("fac-stopped")).code)
          )

      proc startsDecided(): int =
        for a in p.src.answers:
          if a.request.operation == "start_module" and a.request.target == "fac-stopped":
            inc result

      # The start is accepted; its process work waits for the lock.
      acquire(p.src.remoteLock)
      var code: Atomic[int]
      var starter: Thread[StartJob]
      createThread(starter, startOn, StartJob(rc: p.c1Rc, code: addr code))
      check waitUntil(
        proc(): bool =
          startsDecided() == 1
      )
      check stopFacadeRc(p.c1Rc, MeterModule, Opt.some("fac-stopped")).code == ecOk
      release(p.src.remoteLock)
      joinThread(starter)
      require ErrorCode(code.load) == ecNotReady
      check stateNow() == LogosNSRuntimeControlStateKind.Unloaded
      check establishFacade(p.c1Rc, "sp-1", root, Opt.some("fac-stopped")).code ==
        ecNotReady

      # Of two starts with a stop between them, the later one starts it, and
      # the refused one leaves it running, whichever works first.
      acquire(p.src.remoteLock)
      var code2: Atomic[int]
      var starter2: Thread[StartJob]
      createThread(starter, startOn, StartJob(rc: p.c1Rc, code: addr code))
      check waitUntil(
        proc(): bool =
          startsDecided() == 2
      )
      check stopFacadeRc(p.c1Rc, MeterModule, Opt.some("fac-stopped")).code == ecOk
      createThread(starter2, startOn, StartJob(rc: p.c1Rc, code: addr code2))
      check waitUntil(
        proc(): bool =
          startsDecided() == 3
      )
      release(p.src.remoteLock)
      joinThread(starter)
      joinThread(starter2)
      check ErrorCode(code.load) == ecNotReady
      check ErrorCode(code2.load) == ecOk
      for i in 0 ..< 10:
        check establishFacade(p.c1Rc, "sp-3-" & $i, root, Opt.some("fac-stopped")).code ==
          ecOk
        sleep(20)
      check stateNow() == LogosNSRuntimeControlStateKind.Ready

    test "[RUN-1175] [IMPL-DECISION G697] a refresh by a consumer that may not read the provider's surface keeps the surface another consumer read":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          dstDenyDescribeTo: "c2",
          withSecondConsumer: true,
          srcFacades: @[mkFacadeCfg("fac-surf", partyB.id, dstPort, root)],
        ),
      )
      defer:
        p.finish()

      proc described(): tuple[code: ErrorCode, bytes: seq[byte], msg: string] =
        rcCall(
          p.c1Rc,
          "describe_provider",
          encode(
            LogosNSRuntimeControlDescribeProviderRequest(
              provider: LogosNSRuntimeModuleProviderAddress(provider: "fac-surf")
            )
          ).tryGet,
        )

      require establishFacade(p.c1Rc, "su-1", root, Opt.some("fac-surf")).code == ecOk
      let before = described()
      require before.code == ecOk
      require establishFacade(p.c2Rc, "su-2", root, Opt.some("fac-surf")).code == ecOk
      let after = described()
      check after.code == ecOk
      check after.bytes == before.bytes

    test "[RUN-0605] [RUN-1176] [IMPL-DECISION G698] a returned route whose contract or surface does not match the facade is closed at its Runtime":
      let (w, s) = nextCaseDir()
      let root = meterContractRoot()
      var otherRoot: Digest
      otherRoot[0] = 0x55'u8
      let stRoot = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smOkRc,
          providerName: MeterModule,
          providerRoot: otherRoot,
        )
      )
      defer:
        stopScriptedTarget(stRoot)
      let stSurface = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smOkRc,
          providerName: MeterModule,
          providerRoot: root,
          badSurface: true,
        )
      )
      defer:
        stopScriptedTarget(stSurface)
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          srcFacades: @[
            mkFacadeCfg("fac-root", partyB.id, stRoot.port, root),
            mkFacadeCfg("fac-surface", partyB.id, stSurface.port, root),
          ]
        ),
      )
      defer:
        p.finish()
      for (fac, st) in [("fac-root", stRoot), ("fac-surface", stSurface)]:
        check establishFacade(p.c1Rc, "un-" & fac, root, Opt.some(fac)).code ==
          ecNotReady
        let r = getReadinessByProvider(p.c1Rc, MeterModule, fac)
        require r.code == ecOk
        check r.resp.failure == Opt.some("contract-mismatch")
        check st.closeRequests.load == 1

    test "[SPEC RUNTIME l.3044] [RUN-1176] [IMPL-DECISION G697] a consumer with a narrower view at the target neither ends another consumer's route nor changes the provider its refresh learned":
      let (w, s) = nextCaseDir()
      let root = meterContractRoot()
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smGoodDescRejectSession,
          providerName: MeterModule,
          providerRoot: root,
        )
      )
      defer:
        stopScriptedTarget(st)
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          withSecondConsumer: true,
          srcFacades: @[mkFacadeCfg("fac-view", partyB.id, st.port, root)],
        ),
      )
      defer:
        p.finish()

      proc learned(): Opt[string] =
        let lm = listModulesFor(p.c1Rc, module = Opt.some(MeterModule))
        require lm.code == ecOk
        for rec in lm.resp.modules:
          if rec.provider.isSome and rec.provider.get.provider == "fac-view":
            return rec.remote.get.provider

      # An object: `check` leaks the tuple a nested proc returns (Nim, ARC/ORC).
      type Status = object
        state: LogosNSRuntimeControlStateKind
        failure: string

      proc status(): Status =
        let r = getReadinessByProvider(p.c1Rc, MeterModule, "fac-view")
        require r.code == ecOk
        Status(state: r.resp.state.kind, failure: r.resp.failure.get(""))

      const
        Ready = Status(state: LogosNSRuntimeControlStateKind.Ready)
        Unknown = Status(
          state: LogosNSRuntimeControlStateKind.Error, failure: "remote-state-unknown"
        )

      # The first refresh, without a selector: NOT_READY is c2's answer alone.
      st.hidden.store(true)
      check establishFacade(p.c2Rc, "vw-1", root, Opt.some("fac-view")).code ==
        ecNotReady
      check status() == Unknown
      st.hidden.store(false)
      let est = establishFacade(p.c1Rc, "vw-2", root, Opt.some("fac-view"))
      require est.code == ecOk
      check status() == Ready
      check learned() == Opt.some("p-scripted")
      discard st.seenEstablishes()

      # c2 may not see the provider c1's refresh learned. It is not asked for
      # another one, and both retry without changing the id.
      for i in 0 ..< 3:
        st.hidden.store(true)
        check establishFacade(p.c2Rc, "vw-3-" & $i, root, Opt.some("fac-view")).code ==
          ecNotAuthorised
        check status() == Ready
        check learned() == Opt.some("p-scripted")
        st.hidden.store(false)
        check establishFacade(p.c1Rc, "vw-4-" & $i, root, Opt.some("fac-view")).code ==
          ecOk
        check learned() == Opt.some("p-scripted")
      for e in st.seenEstablishes():
        check e.provider == "p-scripted"
      var h: LogosRouteHandle
      check materializeOn(p.c1Rc, est.resp.routes[0].route, root, p.meterSchema, h).code ==
        ecNotAuthorised
      check st.ticketOffers.load == 1

      # c2's refresh began before c1's learned the provider, and what it is
      # shown is another, stopped one.
      p.src.reconfigureFacadeForTests("fac-view", partyB.id, st.port)
      check learned().isNone
      st.hidden.store(true)
      st.otherStopped.store(true)
      st.holdList.store(true)
      var late: EstablishThread
      let held = st.held.load
      late.start(p.c2Rc, "vw-5", root, "fac-view")
      check waitUntil(
        proc(): bool =
          st.held.load == held + 1
      )
      st.hidden.store(false)
      let est2 = establishFacade(p.c1Rc, "vw-6", root, Opt.some("fac-view"))
      require est2.code == ecOk
      st.holdList.store(false)
      check late.join == ecNotReady
      check status() == Ready
      check learned() == Opt.some("p-scripted")
      check materializeOn(p.c1Rc, est2.resp.routes[0].route, root, p.meterSchema, h).code ==
        ecNotAuthorised
      check st.ticketOffers.load == 2

    test "[RUN-1049] [SPEC RUNTIME l.3121, l.2444] [IMPL-DECISION G697] a materialized route that ends with its facade is failed, with the cause":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          srcFacades: @[mkFacadeCfg("fac-cause", partyB.id, dstPort, root)],
        ),
      )
      defer:
        p.finish()

      proc endsWith(key, record: string, stop: proc()) =
        let est = establishFacade(p.c1Rc, key, root, Opt.some("fac-cause"))
        require est.code == ecOk
        let route = est.resp.routes[0].route
        var h: LogosRouteHandle
        require materializeOn(p.c1Rc, route, root, p.meterSchema, h).code == ecOk
        check p.src.srcRouteForTests("c1", route) == "ready"
        stop()
        let dl = getMonoTime() + initDuration(milliseconds = 5_000 * Slow)
        while p.src.srcRouteForTests("c1", route) == "ready" and getMonoTime() < dl:
          sleep(10)
        check p.src.srcRouteForTests("c1", route) == record
        h.vtable.release(addr h)

      proc stopFacade() =
        require stopFacadeRc(p.c1Rc, MeterModule).code == ecOk

      proc killFacade() =
        p.srcSup.killFacadeForTest("fac-cause")

      proc stopTarget() =
        require p.dst.stop(MeterId).tryGet.state == msUnloaded
        check establishFacade(p.c1Rc, "cs-4", root, Opt.some("fac-cause")).code ==
          ecNotReady

      endsWith("cs-1", "failed provider-unavailable", stopFacade)
      require startFacadeRc(p.c1Rc, MeterModule).code == ecOk
      endsWith("cs-2", "failed facade-failed", killFacade)
      require startFacadeRc(p.c1Rc, MeterModule).code == ecOk
      endsWith("cs-3", "failed remote-stopped", stopTarget)

    test "[RUN-1049] [SPEC RUNTIME l.3548] [IMPL-DECISION G697] a materialization that reaches the Runtime thread after its facade's end is refused":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          srcFacades: @[mkFacadeCfg("fac-late", partyB.id, dstPort, root)],
        ),
      )
      defer:
        p.finish()
      let est = establishFacade(p.c1Rc, "late-k1", root, Opt.some("fac-late"))
      require est.code == ecOk
      let route = est.resp.routes[0].route
      check p.src.srcRouteForTests("c1", route) == ""
      require stopFacadeRc(p.c1Rc, MeterModule).code == ecOk
      check p.src.srcRouteForTests("c1", route) == "failed provider-unavailable"
      # What `materializeRemote` sends once its session is open.
      let late = p.src.call(
        plumbing.Request(
          kind: rqMaterializeRemote,
          origin: moduleOrigin("c1"),
          attempt: attemptOf(cast[ptr AttemptServices](p.c1Rc.state)),
          route: route,
          root: root,
          rebuilt: true,
          hosted: true,
          module: MeterModule,
          accessBytes: encode(LogosNSRuntimeControlRouteAccess()).tryGet,
          payload: p.meterSchema,
        )
      )
      require late.error.isSome
      check late.error.get.code == ecNotReady
      check late.error.get.message == "the remote route is failed"

    test "[SPEC RUNTIME l.3086] [IMPL] the engine's records of a consumer's ended remote routes stay for its attempt and go with it":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          srcFacades: @[mkFacadeCfg("fac-gone", partyB.id, dstPort, root)],
        ),
      )
      defer:
        p.finish()
      var rc = p.c1Rc
      for attempt in 1 .. 2:
        checkpoint "attempt " & $attempt
        var routes: seq[string]
        for i in 1 .. 2:
          let est = establishFacade(
            rc, "gone-" & $attempt & "-" & $i, root, Opt.some("fac-gone")
          )
          require est.code == ecOk
          routes.add(est.resp.routes[0].route)
        # Only the first is materialized.
        var h: LogosRouteHandle
        require materializeOn(rc, routes[0], root, p.meterSchema, h).code == ecOk
        h.vtable.release(addr h)
        require stopFacadeRc(rc, MeterModule).code == ecOk
        for route in routes:
          check p.src.srcRouteForTests("c1", route) == "failed provider-unavailable"
        check p.src.srcRoutesForTests() == 2
        require p.src.stop("c1").tryGet.state == msUnloaded
        check p.src.srcRoutesForTests() == 0
        require p.src.start("c1").tryGet.state == msReady
        rc = lastClientRc()
        # The source actor refuses it from now on.
        check materializeOn(rc, routes[0], root, p.meterSchema, h).code == ecNotReady
        check p.src.srcRoutesForTests() == 0
        require startFacadeRc(rc, MeterModule).code == ecOk

    test "[RUN-0580] [RUN-0609] [SPEC RUNTIME l.2444] [IMPL-DECISION G697] a route that ended with its facade takes no further call once the stop or the refresh is answered, whatever an evaluation of connect_remote waits for":
      resetFake()
      defer:
        resetFake()
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          srcFakeCa: true,
          withSecondConsumer: true,
          srcFacades: @[mkFacadeCfg("fac-last", partyB.id, dstPort, root)],
        ),
      )
      defer:
        p.finish()
      # An open binding for c2: a policy change has c2 evaluated again on runJobs,
      # while c1's facade stop/refresh still evaluates c1's own remote_use_scope
      # (RUNTIME §9.3.8) and must end c1's route without waiting on c2's hanging job.
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c2Rc, partyB.id, dstPort, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      let read = encode(MeterReadRequest(channel: 4)).tryGet
      for n, record in ["failed provider-unavailable", "failed remote-stopped"]:
        checkpoint record
        let est = establishFacade(p.c1Rc, "lc-" & $n, root, Opt.some("fac-last"))
        require est.code == ecOk
        let route = est.resp.routes[0].route
        var h: LogosRouteHandle
        require materializeOn(p.c1Rc, route, root, p.meterSchema, h).code == ecOk
        check callRoute(addr h, "read", read).code == ecOk
        hold()
        setScript(rule(vHang, "remote-use", "c2"))
        check publish(
          PolicyChangedName,
          policyChanged(uint64(n), uint64(n + 1), Opt.some(newSeq[(string, string)]())),
        )
        check waitUntil(
          proc(): bool =
            hanging.load == 1
        )
        if n == 0:
          check stopFacadeRc(p.c1Rc, MeterModule).code == ecOk
        else:
          require p.dst.stop(MeterId).tryGet.state == msUnloaded
          check establishFacade(p.c1Rc, "lc-stopped", root, Opt.some("fac-last")).code ==
            ecNotReady
        check p.src.srcRouteForTests("c1", route) == record
        check callRoute(addr h, "read", read).code == ecNotReady
        fakeca.release()
        setScript()
        check waitUntil(
          proc(): bool =
            hanging.load == 0
        )
        h.vtable.release(addr h)
        if n == 0:
          require startFacadeRc(p.c1Rc, MeterModule).code == ecOk

    test "[SPEC RUNTIME l.1743, l.1755] [IMPL-DECISION G1520] a stop that is admitted while the start of a facade waits for its decision ends that start; the next one runs":
      resetFake()
      defer:
        resetFake()
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          srcFakeCa: true,
          withSecondConsumer: true,
          srcFacades:
            @[mkFacadeCfg("fac-waits", partyB.id, dstPort, root, started = false)],
        ),
      )
      defer:
        p.finish()

      type StartJob = object
        rc: ptr LogosRuntimeControlBinding
        code: ptr Atomic[int]

      proc startIt(j: StartJob) {.thread.} =
        {.cast(gcsafe).}:
          j.code[].store(ord(startFacadeRc(j.rc, MeterModule).code))

      for n, allowed in [true, false]:
        checkpoint $allowed
        # So the start's decision is not in the cache.
        check publish(PolicyChangedName, policyChanged(uint64(n), uint64(n + 1)))
        hold()
        setScript(
          rule((if allowed: vHang else: vHangDeny), "rc:start_module", consumer = "c1")
        )
        var code: Atomic[int]
        var starter: Thread[StartJob]
        createThread(starter, startIt, StartJob(rc: p.c1Rc, code: addr code))
        check waitUntil(
          proc(): bool =
            hanging.load == 1
        )
        check stopFacadeRc(p.c2Rc, MeterModule).code == ecOk
        fakeca.release()
        joinThread(starter)
        check ErrorCode(code.load) == (if allowed: ecNotReady else: ecNotAuthorised)
        let r = getReadinessByProvider(p.c1Rc, MeterModule, "fac-waits")
        check r.code == ecOk
        check r.resp.state.kind == LogosNSRuntimeControlStateKind.Unloaded
      setScript()
      check startFacadeRc(p.c1Rc, MeterModule).code == ecOk
      # Started: its target's state is not known before a refresh.
      let r = getReadinessByProvider(p.c1Rc, MeterModule, "fac-waits")
      check r.resp.state.kind == LogosNSRuntimeControlStateKind.Error
      check r.resp.failure == Opt.some("remote-state-unknown")

    test "[RUN-1048] [IMPL-DECISION G697] a stop that finishes after a later start leaves the started facade's process alone":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          srcFacades: @[mkFacadeCfg("fac-again", partyB.id, dstPort, root)],
        ),
      )
      defer:
        p.finish()

      proc stopOn(rc: ptr LogosRuntimeControlBinding) {.thread.} =
        {.cast(gcsafe).}:
          doAssert stopFacadeRc(rc, MeterModule, Opt.some("fac-again")).code == ecOk

      # The stop is committed; its process work waits for the lock a start holds.
      acquire(p.src.remoteLock)
      var stopper: Thread[ptr LogosRuntimeControlBinding]
      createThread(stopper, stopOn, p.c1Rc)
      check waitUntil(
        proc(): bool =
          let r = getReadinessByProvider(p.c1Rc, MeterModule, "fac-again")
          r.code == ecOk and r.resp.state.kind == LogosNSRuntimeControlStateKind.Unloaded
      )
      let run = p.srcSup.startFacadeProc("fac-again", partyB.id).tryGet
      require p.src.activateConfiguredFacade("fac-again", run).isOk
      let est = establishFacade(p.c1Rc, "ag-1", root, Opt.some("fac-again"))
      require est.code == ecOk
      var h: LogosRouteHandle
      require materializeOn(p.c1Rc, est.resp.routes[0].route, root, p.meterSchema, h).code ==
        ecOk
      defer:
        h.vtable.release(addr h)
      release(p.src.remoteLock)
      joinThread(stopper)
      for i in 0 ..< 25:
        check callRoute(addr h, "read", encode(MeterReadRequest(channel: 1)).tryGet).code ==
          ecOk
        sleep(20)
      let r = getReadinessByProvider(p.c1Rc, MeterModule, "fac-again")
      require r.code == ecOk
      check r.resp.state.kind == LogosNSRuntimeControlStateKind.Ready

    test "[RUN-0529] [RUN-1175] [IMPL-DECISION G697] a learned remote provider the target no longer lists is dropped, and another one is found":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          withSecondConsumer: true,
          dstPort: dstPort,
          dstAllowVault: true,
          srcFacades: @[mkFacadeCfg("fac-moves", partyB.id, dstPort, root)],
        ),
      )
      defer:
        p.finish()

      proc remoteProvider(rc = p.c1Rc): Opt[string] =
        let lm = listModulesFor(rc, module = Opt.some(MeterModule))
        require lm.code == ecOk
        for rec in lm.resp.modules:
          if rec.provider.isSome and rec.provider.get.provider == "fac-moves":
            return rec.remote.get.provider

      proc exported(provider: string, enabled: bool) =
        let req = LogosNSRuntimeControlSetProviderExportRequest(
          `export`: LogosNSRuntimeControlProviderExportRecord(
            listener: tlsAt(p.dstPort),
            provider: LogosNSRuntimeModuleProviderAddress(provider: provider),
            enabled: enabled,
          )
        )
        require rcCall(p.dstAdminRc, "set_provider_export", encode(req).tryGet).code ==
          ecOk

      check remoteProvider().isNone
      require establishFacade(p.c1Rc, "mv-1", root, Opt.some("fac-moves")).code == ecOk
      check remoteProvider() == Opt.some(p.meterP)

      let meter2 = p.dst.create(
        ModuleRecord(
          module: MeterModule,
          strategy: stDirectStatic,
          binding: "meter",
          primaryContract: Opt.some(root),
        ),
        "meter-2",
      ).tryGet.providerId
      require p.dst.start("meter-2").tryGet.state == msReady
      exported(meter2, true)
      exported(p.meterP, false)
      require establishFacade(p.c1Rc, "mv-2", root, Opt.some("fac-moves")).code == ecOk
      check remoteProvider() == Opt.some(meter2)

      # Nothing is left: the facade names no provider the target does not show.
      exported(meter2, false)
      check establishFacade(p.c1Rc, "mv-3", root, Opt.some("fac-moves")).code ==
        ecNotReady
      check remoteProvider().isNone
      exported(p.meterP, true)
      require establishFacade(p.c1Rc, "mv-4", root, Opt.some("fac-moves")).code == ecOk
      check remoteProvider() == Opt.some(p.meterP)

      # Only the consumer whose refresh learned it finds it gone, while it lives.
      exported(meter2, true)
      exported(p.meterP, false)
      check establishFacade(p.c2Rc, "mv-5", root, Opt.some("fac-moves")).code ==
        ecNotReady
      check remoteProvider() == Opt.some(p.meterP)
      require p.src.stop("c1").tryGet.state == msUnloaded
      require establishFacade(p.c2Rc, "mv-6", root, Opt.some("fac-moves")).code == ecOk
      check remoteProvider(p.c2Rc) == Opt.some(meter2)

    test "[RUN-1043] [RUN-1044] [RUN-1045] [RUN-1046] [RUN-1047] [RUN-1048] name-only facade selection with expected_execution_revision and stale refresh guards":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let fCfg = mkFacadeCfg("fac-only", partyB.id, dstPort, root, started = true)
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(dstPort: dstPort, dstAllowVault: true, srcFacades: @[fCfg]),
      )
      defer:
        p.finish()

      # [RUN-1043] Name-only selection of a single facade with expected_execution_revision -> INVALID_PARAMS
      check startFacadeRc(p.c1Rc, MeterModule, expectedRev = Opt.some(0'u64)).code ==
        ecInvalidParams
      check stopFacadeRc(p.c1Rc, MeterModule, expectedRev = Opt.some(0'u64)).code ==
        ecInvalidParams

      # Establish route so facade is ready and capture its configGen
      let est = establishFacade(p.c1Rc, "gen-k1", root, Opt.some("fac-only"))
      require est.code == ecOk
      let gen1 = p.src.facadeConfigGenForTests("fac-only")
      check gen1 > 0

      # [RUN-1045, RUN-1048, RUN-1049] Stop facade -> stale refresh from gen1 MUST NOT revive it
      require stopFacadeRc(p.c1Rc, MeterModule).code == ecOk
      discard p.src.call(
        plumbing.Request(
          kind: rqFacadeRefreshCommit,
          facadeRefresh:
            FacadeRefreshCommit(providerId: "fac-only", configGen: gen1, ready: true),
        )
      )
      let rStopped = getReadinessByProvider(p.c1Rc, MeterModule, "fac-only")
      require rStopped.code == ecOk
      check rStopped.resp.state.kind == LogosNSRuntimeControlStateKind.Unloaded
      check rStopped.resp.failure.isNone

      # Restart facade (bumps configGen) -> stale refresh from gen1 MUST be discarded (RUN-1045, RUN-1046)
      require startFacadeRc(p.c1Rc, MeterModule).code == ecOk
      let gen2 = p.src.facadeConfigGenForTests("fac-only")
      check gen2 > gen1
      discard p.src.call(
        plumbing.Request(
          kind: rqFacadeRefreshCommit,
          facadeRefresh:
            FacadeRefreshCommit(providerId: "fac-only", configGen: gen1, ready: true),
        )
      )
      let rStaleGen = getReadinessByProvider(p.c1Rc, MeterModule, "fac-only")
      require rStaleGen.code == ecOk
      check rStaleGen.resp.state.kind == LogosNSRuntimeControlStateKind.Error
      check rStaleGen.resp.failure == Opt.some("remote-state-unknown")

      # [RUN-1046, RUN-1047] Reconfigure target -> stale refresh from gen2 discarded
      p.src.reconfigureFacadeForTests("fac-only", partyC.id, dstPort)
      let gen3 = p.src.facadeConfigGenForTests("fac-only")
      check gen3 > gen2
      discard p.src.call(
        plumbing.Request(
          kind: rqFacadeRefreshCommit,
          facadeRefresh:
            FacadeRefreshCommit(providerId: "fac-only", configGen: gen2, ready: true),
        )
      )
      let rReconf = getReadinessByProvider(p.c1Rc, MeterModule, "fac-only")
      require rReconf.code == ecOk
      check rReconf.resp.state.kind == LogosNSRuntimeControlStateKind.Error

      # [RUN-1047] Remove facade -> stale refresh from gen3 MUST NOT recreate it
      p.src.removeFacadeForTests("fac-only")
      discard p.src.call(
        plumbing.Request(
          kind: rqFacadeRefreshCommit,
          facadeRefresh:
            FacadeRefreshCommit(providerId: "fac-only", configGen: gen3, ready: true),
        )
      )
      check getReadinessByProvider(p.c1Rc, MeterModule, "fac-only").code != ecOk

    test "[RUN-0600] [RUN-0601] [RUN-0605] [RUN-0607] [RUN-0608] [RUN-0609] [RUN-0610] [RUN-0611] [RUN-1054] [RUN-1058] [RUN-1059] [RUN-1061] [RUN-1062] [RUN-1174] [RUN-1176] [RUN-1190] [TXT-0205] [TXT-0206] [IMPL-DECISION G355] consumer-attributed refresh, no background polling, NL-07 failure matrix, freshness expiry, and crash recovery":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()

      # 1) Scripted targets for no-polling, consumer-attribution, timeout, loaded, error, mismatch
      let stUnresp = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smUnresponsiveRc,
          providerName: MeterModule,
          providerRoot: root,
        )
      )
      defer:
        stopScriptedTarget(stUnresp)
      let stLoaded = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smNotReadyState,
          providerName: MeterModule,
          providerRoot: root,
          moduleState: LogosNSRuntimeControlStateKind.Loaded,
          moduleReason: "warming up",
        )
      )
      defer:
        stopScriptedTarget(stLoaded)
      let stFailed = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smNotReadyState,
          providerName: MeterModule,
          providerRoot: root,
          moduleState: LogosNSRuntimeControlStateKind.Error,
          moduleReason: "crashed remotely",
        )
      )
      defer:
        stopScriptedTarget(stFailed)
      var wrongRoot: Digest
      wrongRoot[0] = 0x55'u8
      let stMismatch = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smNotReadyState,
          providerName: MeterModule,
          providerRoot: wrongRoot,
          moduleState: LogosNSRuntimeControlStateKind.Ready,
        )
      )
      defer:
        stopScriptedTarget(stMismatch)
      let deadPort = freePort()
      # A refresh's calls have this time too (`min(max(freshnessMs, 500), 5_000)`),
      # and what it learned is asked for within it: a loaded machine needs 5 s.
      # [G797] Scaled as the remote pair's cap is (`5_000 * min(Slow, 3)`): 5 s
      # in an unsanitized build, 15 s under the sanitizers. Core CI run
      # 47379137740 (ASan, shared runner) met the unscaled 5 s on the honest
      # facade's refresh: k-honest-1 NOT_READY after 10 390 ms.
      const freshnessMs = uint32(5_000 * min(Slow, 3))

      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          srcFacadeFreshnessMs: freshnessMs,
          srcFacades: @[
            mkFacadeCfg("fac-honest", partyB.id, dstPort, root, started = true),
            mkFacadeCfg("fac-unresp", partyB.id, stUnresp.port, root, started = true),
            mkFacadeCfg("fac-loaded", partyB.id, stLoaded.port, root, started = true),
            mkFacadeCfg("fac-failed", partyB.id, stFailed.port, root, started = true),
            mkFacadeCfg(
              "fac-mismatch", partyB.id, stMismatch.port, root, started = true
            ),
            mkFacadeCfg("fac-dead", partyB.id, deadPort, root, started = true),
          ],
        ),
      )
      defer:
        p.finish()

      # [RUN-0601] No background polling: zero connections opened before any consumer request!
      sleep(100)
      check stLoaded.accepts.load == 0
      check stUnresp.accepts.load == 0

      # [RUN-0611, RUN-1190, TXT-0206] Started before first refresh -> error + remote-state-unknown
      let rInit = getReadinessByProvider(p.c1Rc, MeterModule, "fac-honest")
      require rInit.code == ecOk
      check rInit.resp.state.kind == LogosNSRuntimeControlStateKind.Error
      check rInit.resp.failure == Opt.some("remote-state-unknown")

      # [RUN-0608, TXT-0205] remote-not-ready -> msLoaded + "remote-not-ready"
      check establishFacade(p.c1Rc, "k-loaded", root, Opt.some("fac-loaded")).code ==
        ecNotReady
      # [RUN-0600] The refresh's connection is the consumer's: its reference is
      # the Hello's token.
      check stLoaded.seenTokens() == @[referenceBytes(partyA.id, "c1")]
      let rLoaded = getReadinessByProvider(p.c1Rc, MeterModule, "fac-loaded")
      require rLoaded.code == ecOk
      check rLoaded.resp.state.kind == LogosNSRuntimeControlStateKind.Loaded
      check rLoaded.resp.failure == Opt.some("remote-not-ready")

      # [RUN-0608, TXT-0205] remote-failed -> msError + "remote-failed"
      check establishFacade(p.c1Rc, "k-failed", root, Opt.some("fac-failed")).code ==
        ecNotReady
      let rFailed = getReadinessByProvider(p.c1Rc, MeterModule, "fac-failed")
      require rFailed.code == ecOk
      check rFailed.resp.state.kind == LogosNSRuntimeControlStateKind.Error
      check rFailed.resp.failure == Opt.some("remote-failed")

      # [RUN-0608, RUN-1174, RUN-1176, TXT-0205] contract-mismatch -> msError + "contract-mismatch"
      check establishFacade(p.c1Rc, "k-mis", root, Opt.some("fac-mismatch")).code ==
        ecNotReady
      let rMis = getReadinessByProvider(p.c1Rc, MeterModule, "fac-mismatch")
      require rMis.code == ecOk
      check rMis.resp.state.kind == LogosNSRuntimeControlStateKind.Error
      check rMis.resp.failure == Opt.some("contract-mismatch")

      # [RUN-1054, RUN-1058, RUN-1062] Unresponsive timeout -> msError + "remote-state-unknown" (NOT remote-failed!)
      check establishFacade(p.c1Rc, "k-unresp", root, Opt.some("fac-unresp")).code ==
        ecNotReady
      let rUnresp = getReadinessByProvider(p.c1Rc, MeterModule, "fac-unresp")
      require rUnresp.code == ecOk
      check rUnresp.resp.state.kind == LogosNSRuntimeControlStateKind.Error
      check rUnresp.resp.failure == Opt.some("remote-state-unknown")

      # [RUN-0608, RUN-1176, TXT-0205] Unreachable remote -> msError + "remote-unreachable"
      check establishFacade(p.c1Rc, "k-dead", root, Opt.some("fac-dead")).code ==
        ecNotReady
      let rDead = getReadinessByProvider(p.c1Rc, MeterModule, "fac-dead")
      require rDead.code == ecOk
      check rDead.resp.state.kind == LogosNSRuntimeControlStateKind.Error
      check rDead.resp.failure == Opt.some("remote-unreachable")

      # Honest facade succeeds -> msReady, failure = none (RUN-1174)
      let estOk = establishFacade(p.c1Rc, "k-honest-1", root, Opt.some("fac-honest"))
      require estOk.code == ecOk
      let liveRouteId = estOk.resp.routes[0].route
      let rReady = getReadinessByProvider(p.c1Rc, MeterModule, "fac-honest")
      require rReady.code == ecOk
      check rReady.resp.state.kind == LogosNSRuntimeControlStateKind.Ready
      check rReady.resp.failure.isNone

      # [RUN-1061, RUN-1062, RUN-1190] Freshness TTL expiry -> error + remote-state-unknown
      sleep(int(freshnessMs) + 150)
      let rStale = getReadinessByProvider(p.c1Rc, MeterModule, "fac-honest")
      require rStale.code == ecOk
      check rStale.resp.state.kind == LogosNSRuntimeControlStateKind.Error
      check rStale.resp.failure == Opt.some("remote-state-unknown")

      # [RUN-0608, RUN-0609, RUN-0610, RUN-1176, TXT-0205] Stop remote meter -> msLoaded + remote-stopped, revokes existing route!
      require p.dst.stop(MeterId).tryGet.state == msUnloaded
      check establishFacade(p.c1Rc, "k-honest-stopped", root, Opt.some("fac-honest")).code ==
        ecNotReady
      let rRemStop = getReadinessByProvider(p.c1Rc, MeterModule, "fac-honest")
      require rRemStop.code == ecOk
      check rRemStop.resp.state.kind == LogosNSRuntimeControlStateKind.Loaded
      check rRemStop.resp.failure == Opt.some("remote-stopped")
      # Existing directly-backed route was terminated by refresh noticing unusable target!
      var hRevoked: LogosRouteHandle
      check materializeOn(p.c1Rc, liveRouteId, root, p.meterSchema, hRevoked).code !=
        ecOk

      # [RUN-1059] Restart remote meter -> fresh refresh restores msReady and clears failure!
      require p.dst.start(MeterId).tryGet.state == msReady
      let estRec = establishFacade(p.c1Rc, "k-honest-rec", root, Opt.some("fac-honest"))
      require estRec.code == ecOk
      let recRouteId = estRec.resp.routes[0].route
      let rRec = getReadinessByProvider(p.c1Rc, MeterModule, "fac-honest")
      require rRec.code == ecOk
      check rRec.resp.state.kind == LogosNSRuntimeControlStateKind.Ready
      check rRec.resp.failure.isNone

      # [RUN-0607, RUN-0608, RUN-0610] Unexpected facade target process crash -> msError + facade-failed, emits state event, revokes route!
      var watch: RcEventWatch
      var subId: LogosSubscriptionId
      require ErrorCode(
        p.c1Rc.vtable.subscribe(
          p.c1Rc,
          "logos.runtime_control.module_state_changed_event",
          onRcEvent,
          addr watch,
          addr subId,
        ).code
      ) == ecOk
      p.srcSup.killFacadeForTest("fac-honest")
      check waitUntil(
        proc(): bool =
          let r = getReadinessByProvider(p.c1Rc, MeterModule, "fac-honest")
          r.code == ecOk and r.resp.state.kind == LogosNSRuntimeControlStateKind.Error and
            r.resp.failure == Opt.some("facade-failed")
      )
      check waitUntil(
        proc(): bool =
          watch.facadeEvents.load >= 1
      )
      var hAfterCrash: LogosRouteHandle
      check materializeOn(p.c1Rc, recRouteId, root, p.meterSchema, hAfterCrash).code !=
        ecOk
      discard p.c1Rc.vtable.unsubscribe(p.c1Rc, subId)

      # Restart crashed facade -> recovers cleanly!
      require startFacadeRc(p.c1Rc, MeterModule, Opt.some("fac-honest")).code == ecOk
      check establishFacade(
        p.c1Rc, "k-honest-after-crash", root, Opt.some("fac-honest")
      ).code == ecOk

    test "[RUN-0600] each consumer's refresh of one facade goes over its own connection, whose Hello carries that consumer's reference":
      let (w, s) = nextCaseDir()
      let root = meterContractRoot()
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smNotReadyState,
          providerName: MeterModule,
          providerRoot: root,
          moduleState: LogosNSRuntimeControlStateKind.Loaded,
          moduleReason: "warming up",
        )
      )
      defer:
        stopScriptedTarget(st)
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          withSecondConsumer: true,
          srcFacades:
            @[mkFacadeCfg("fac-two", partyB.id, st.port, root, started = true)],
        ),
      )
      defer:
        p.finish()
      check st.accepts.load == 0
      for n, (rc, consumer) in [(p.c1Rc, "c1"), (p.c2Rc, "c2")]:
        checkpoint consumer
        check establishFacade(rc, "k1", root, Opt.some("fac-two")).code == ecNotReady
        check st.accepts.load == n + 1
        check st.seenTokens() == @[referenceBytes(partyA.id, consumer)]

    test "[RUN-0608] [IMPL-DECISION G697] a remote authority denial is the denied consumer's own: its call is NOT_AUTHORISED and the facade's state is unchanged":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstDenyMeter: true,
          dstAllowVault: true,
          srcFacades:
            @[mkFacadeCfg("fac-denied", partyB.id, dstPort, root, started = true)],
        ),
      )
      defer:
        p.finish()
      check establishFacade(p.c1Rc, "k-deny", root, Opt.some("fac-denied")).code ==
        ecNotAuthorised
      # Nothing was learned of the remote provider: its state is still unknown.
      let rd = getReadinessByProvider(p.c1Rc, MeterModule, "fac-denied")
      require rd.code == ecOk
      check rd.resp.state.kind == LogosNSRuntimeControlStateKind.Error
      check rd.resp.failure == Opt.some("remote-state-unknown")

    test "[RUN-0608] [RUN-0610] [IMPL-DECISION G697] one consumer's refusal ends no other consumer's route and leaves the facade ready":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          dstDenyMeterTo: "c1",
          withSecondConsumer: true,
          srcFacades: @[mkFacadeCfg("fac-shared", partyB.id, dstPort, root)],
        ),
      )
      defer:
        p.finish()

      let est = establishFacade(p.c2Rc, "sh-c2", root, Opt.some("fac-shared"))
      require est.code == ecOk
      let route = est.resp.routes[0].route
      var h: LogosRouteHandle
      require materializeOn(p.c2Rc, route, root, p.meterSchema, h).code == ecOk
      defer:
        h.vtable.release(addr h)

      proc checkShared(channel: uint16, key: string) =
        let r = getReadinessByProvider(p.c2Rc, MeterModule, "fac-shared")
        require r.code == ecOk
        check r.resp.state.kind == LogosNSRuntimeControlStateKind.Ready
        check r.resp.failure.isNone
        check callRoute(
          addr h, "read", encode(MeterReadRequest(channel: channel)).tryGet
        ).code == ecOk
        check renewRoute(p.c2Rc, route, key).code == ecOk

      checkShared(1, "sh-ren-0")
      # 1) The target's Capability Authority denies c1 (l.3063).
      check establishFacade(p.c1Rc, "sh-c1", root, Opt.some("fac-shared")).code ==
        ecNotAuthorised
      checkShared(2, "sh-ren-1")
      # 2) A request the target finds invalid.
      let bogus =
        LogosNSRuntimeControlRouteAccess(methods: Opt.some(@[newSeq[byte](32)]))
      check establishFacade(
        p.c2Rc, "sh-bad", root, Opt.some("fac-shared"), access = bogus
      ).code in {ecInvalidParams, ecNotAuthorised}
      checkShared(3, "sh-ren-2")

    test "hosted consumer materializes and invokes a facade route through its local Runtime Control binding":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let root = meterContractRoot()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort,
          dstAllowVault: true,
          withModuleHost: true,
          srcFacades:
            @[mkFacadeCfg("fac-hosted", partyB.id, dstPort, root, started = true)],
        ),
      )
      defer:
        p.finish()
      let stateDir = w / "src" / "state" / "hf"
      createDir(stateDir)
      writeFile(stateDir / "probe.cmd", "serve\n")
      let probeRec = ModuleRecord(
        module: "probe_module",
        strategy: stHostedDynamic,
        placement: "process",
        artifact: ArtifactRecord(
          id: "probe", localPath: probeLib, hash: probeDigest, hashSuite: HashSuiteId
        ),
        stateAssignment: Opt.some("hf"),
      )
      discard p.src.create(probeRec, "hf").tryGet
      require p.src.start("hf").tryGet.state == msReady

      var pc = ProbeClient(dir: stateDir)
      # Hosted consumer calls establish_route and materialize_route on its LOCAL RC binding
      let estReq = encode(
        LogosNSRuntimeControlEstablishRouteRequest(
          request_key: "hf-k1",
          contract: SchemaCommitment(schema_root: @root),
          cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
            kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
          ),
          provider:
            Opt.some(LogosNSRuntimeModuleProviderAddress(provider: "fac-hosted")),
          access: LogosNSRuntimeControlRouteAccess(),
        )
      ).tryGet
      let estOut = pc.run("rc establish_route " & hexOf(estReq))
      require probeCode(estOut) == ecOk
      let estResp = LogosNSRuntimeControlEstablishRouteResponse.decode(
        unhexOf(probeValue(estOut))
      ).tryGet
      require estResp.routes.len == 1
      let routeId = estResp.routes[0].route

      let matOut = pc.run(
        "materialize 0 " & routeId & " " & hexOf(root) & " " & hexOf(p.meterSchema)
      )
      require probeCode(matOut) == ecOk

      let readReq = encode(MeterReadRequest(channel: 9)).tryGet
      let callOut = pc.run("call 0 read " & hexOf(readReq))
      require probeCode(callOut) == ecOk
      let reading = MeterReadResponse.decode(unhexOf(probeValue(callOut))).tryGet
      check reading.reading.value == 90

      check probeCode(pc.run("release 0")) == ecOk
      check p.src.stop("hf").tryGet.state == msUnloaded

  suite "run.remote_facades: remote Runtime Control event subscriptions (RUN-0676, RUN-0677; G413 lifted)":
    test "[RUN-0676] [RUN-0677] [IMPL-DECISION G413] remote subscriber receives exported provider events, never sees unexported providers, and loses delivery when export is revoked":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstAllowVault: true,
          dstCustomExports: true,
          dstExportMeter: true,
          dstExportVault: false,
        ),
      )
      defer:
        p.finish()

      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)

      var watch: RcEventWatch
      var subId: LogosSubscriptionId
      require ErrorCode(
        rb.vtable.subscribe(
          addr rb,
          "logos.runtime_control.module_state_changed_event",
          onRcEvent,
          addr watch,
          addr subId,
        ).code
      ) == ecOk

      # [RUN-0677] Stopping/starting UNEXPORTED vault_module MUST NOT deliver any event
      require p.dst.stop(VaultId).tryGet.state == msUnloaded
      require p.dst.start(VaultId).tryGet.state == msReady
      sleep(150)
      check watch.vaultEvents.load == 0

      # [RUN-0676, RUN-0677] Stopping/starting EXPORTED meter_module delivers events!
      require p.dst.stop(MeterId).tryGet.state == msUnloaded
      check waitUntil(
        proc(): bool =
          watch.meterEvents.load >= 1
      )
      require p.dst.start(MeterId).tryGet.state == msReady
      check waitUntil(
        proc(): bool =
          watch.meterEvents.load >= 2
      )
      check watch.vaultEvents.load == 0

      # Disable export on meter_module -> subsequent state changes are hidden (RUN-0677)
      let disReq = encode(
        LogosNSRuntimeControlSetProviderExportRequest(
          `export`: LogosNSRuntimeControlProviderExportRecord(
            listener: tlsAt(p.dstPort),
            provider: LogosNSRuntimeModuleProviderAddress(provider: p.meterP),
            enabled: false,
          )
        )
      ).tryGet
      require rcCall(p.dstAdminRc, "set_provider_export", disReq).code == ecOk
      # Let any in-flight events from the pre-disable start settle before snapshotting.
      var prevCount = watch.meterEvents.load
      for _ in 0 ..< 20:
        sleep(max(500, 100 * Slow))
        let cur = watch.meterEvents.load
        if cur == prevCount:
          break
        prevCount = cur
      let countBefore = watch.meterEvents.load
      require p.dst.stop(MeterId).tryGet.state == msUnloaded
      require p.dst.start(MeterId).tryGet.state == msReady
      sleep(150 * Slow)
      check watch.meterEvents.load == countBefore

      # Clean unsubscribe works
      check ErrorCode(rb.vtable.unsubscribe(addr rb, subId).code) == ecOk

    test "[RUN-0870] [RUN-0871] [RUN-0872] [IMPL-DECISION G1464] why a library is not available is told to observers of its own Runtime; another Runtime gets the code alone, in the record, the readiness answer and the event":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(dstCustomExports: true, dstExportMeter: true),
      )
      defer:
        p.finish()
      const Broken = "meter-broken"
      let provider = p.dst.create(
        ModuleRecord(
          module: MeterModule,
          strategy: stDirectDynamic,
          artifact: ArtifactRecord(
            id: Broken, localPath: w / "no-such-library", hashSuite: HashSuiteId
          ),
          primaryContract: Opt.some(p.meterRoot),
        ),
        Broken,
      ).tryGet.providerId
      let expReq = encode(
        LogosNSRuntimeControlSetProviderExportRequest(
          `export`: LogosNSRuntimeControlProviderExportRecord(
            listener: tlsAt(p.dstPort),
            provider: LogosNSRuntimeModuleProviderAddress(provider: provider),
            enabled: true,
          )
        )
      ).tryGet
      require rcCall(p.dstAdminRc, "set_provider_export", expReq).code == ecOk
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)

      var watches: array[2, RcEventWatch] # the Runtime's own, the other one's
      var subs: array[2, LogosSubscriptionId]
      let observers = [p.dstAdminRc, addr rb]
      for i, rc in observers:
        require ErrorCode(
          rc.vtable.subscribe(
            rc,
            "logos.runtime_control.module_state_changed_event",
            onRcEvent,
            addr watches[i],
            addr subs[i],
          ).code
        ) == ecOk
      let started = p.dst.start(Broken).tryGet
      require started.state == msError
      const Code = "loader-artifact-unavailable"
      for i, rc in observers:
        checkpoint(if i == 0: "its own Runtime" else: "another Runtime")
        let words =
          if i == 0:
            Opt.some("the artifact cannot be read")
          else:
            Opt.none(string)
        let list = listModulesFor(rc, module = Opt.some(MeterModule))
        require list.code == ecOk
        let records = list.resp.modules.filterIt(
          it.provider.isSome and it.provider.get.provider == provider
        )
        require records.len == 1
        check records[0].failure == Opt.some(Code)
        check records[0].reason == words
        let ready = rcCall(
          rc,
          "get_readiness",
          encode(
            LogosNSRuntimeControlGetReadinessRequest(
              module: MeterModule, instance: Opt.some(Broken)
            )
          ).tryGet,
        )
        checkpoint(ready.msg)
        require ready.code == ecOk
        let answer =
          LogosNSRuntimeControlGetReadinessResponse.decode(ready.bytes).tryGet
        check answer.failure == Opt.some(Code)
        check answer.reason == words
        check waitUntil(
          proc(): bool =
            watches[i].failures.load >= 1
        )
        check watches[i].reasons.load == (if i == 0: watches[i].failures.load
        else: 0)
        check ErrorCode(rc.vtable.unsubscribe(rc, subs[i]).code) == ecOk

  for p in [partyA, partyB, partyC]:
    p.free()
