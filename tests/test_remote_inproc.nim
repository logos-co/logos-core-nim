## In-process remote transport for mobile / direct-static builds
## (DECISIONS G125 (b), G327, G340, G408, G409, G412, G575, G900; Carbon A-C1..A-C7).
##
## Runs end-to-end two- and three-Runtime tests over loopback `logos.remote.tls-tcp`
## strictly through the 6-function C Host Embedding API (`logos_runtime_create`..
## `logos_runtime_destroy`) with zero subprocesses and zero filesystem unix sockets,
## so the entire suite runs identically on desktop Linux/macOS, Android, and iOS.

when defined(posix):
  import
    std/[
      algorithm, atomics, locks, monotimes, os, posix, sequtils, strutils, tables, times
    ]
  import unittest2
  import results
  import logos_sdk_common/abi/[host, types]
  import logos_sdk_common/cbor
  import logos_sdk_common/contracts/rc_types
  from ../src/logos_core/authority/logos_capability_authority_types as ca_types import
    nil
  import logos_sdk_common/iface/[accept, outcome, surface]
  import logos_sdk_common/testing/[kitruntime, repopaths, specdata]
  import logos_sdk/testing/fixtures/meter_impl
  import logos_sdk/testing/generated/[meter_module_calls, meter_module_types]
  import ../src/logos_core/directstatic
  import ../src/logos_core/remote/[carrier, carrier_types]
  import
    ../src/logos_core/runtime/
      [engine, host, host_config, host_config_types, remotepersist]
  import ../src/logos_core/testing/tls_fixtures
  import ../src/logos_core/testing/slowdown
  from ../src/logos_core/runtime/bindings import
    bindingLegClosesForTests, resetBindingLegClosesForTests
  from ../src/logos_core/runtime/remotesrc import setLateTrustMsForTests
  import ../src/logos_core/testing/kit/vault_impl
  import ../src/logos_core/testing/generated/[vault_module_calls, vault_module_types]
  from ../src/logos_core/transport/tls/mldsa65 import toPkcs8
  from logos_sdk_common/codegen/describe import described
  from ../src/logos_core/authority/scopes import sortSet
  import ../src/logos_core/orchestration/remoteneeds
  import
    ./support/[
      bridgepolicy, closingrt, freeports, openprovider, ownbindings, requirelog,
      roomytransport, rounds, tcptimes,
    ]
  from logos_sdk_common/testing/hosttools import deviceTarget, skipWithout
  when not deviceTarget:
    # [G1200] the refresh cap's case only: the scripted target is built for the
    # host, never for a phone
    from ./support/scriptedtarget import
      ScriptConfig, ScriptMode, startScriptedTarget, stopScriptedTarget

  static:
    doAssert DirectStaticOnly and InProcessRemote,
      "test_remote_inproc builds with lcnDirectStaticOnly (InProcessRemote)"

  let
    repo = repoRoot(1)
    work = scratchBase(repo / "build") / "remote_inproc"
  removeDir(work)
  createDir(work)

  const
    OrchId = "orch"
    CaId = "ca"
    MeterId = "meter-1"
    VaultId = "vault-1"
    ClientModule = "inproc_client_module"
    MeterModule = "meter_module"
    VaultModule = "vault_module"
    CaModule = "logos_capability_authority"
    InventoryEvent = "logos.runtime_control.inventory_changed_event"
    ModuleStateEvent = "logos.runtime_control.module_state_changed_event"
    MeterChangedEventName = "meter.changed_event"

  # Static client module (gives each Runtime's orchestrator its RC binding) ----------------

  type ClientSlot = object
    rc: ptr LogosRuntimeControlBinding
    inited: Atomic[bool]

  var
    clientSlots: array[32, ClientSlot]
    clientCount: Atomic[int]

  proc clientName(): cstring {.cdecl, gcsafe, raises: [].} =
    ClientModule

  proc clientInit(
      input: ptr LogosModuleInitInput, outCtx: ptr ptr LogosModuleContext
  ): LogosResult {.cdecl, gcsafe, raises: [].} =
    let idx = clientCount.fetchAdd(1)
    doAssert idx < clientSlots.len
    clientSlots[idx].rc = input.runtimeControl
    clientSlots[idx].inited.store(true)
    # `resetClients` may forget the slot before the module's end.
    bindingMade(input.runtimeControl)
    outCtx[] = cast[ptr LogosModuleContext](input.runtimeControl)
    LogosResult()

  proc clientDestroy(ctx: ptr LogosModuleContext) {.cdecl, gcsafe, raises: [].} =
    bindingGone(cast[ptr LogosRuntimeControlBinding](ctx), waitMs = 100)

  proc clientStaticSymbols(): seq[(string, pointer)] =
    @[
      ("logos_" & ClientModule & "_MODULE_name", cast[pointer](clientName)),
      ("logos_" & ClientModule & "_MODULE_init", cast[pointer](clientInit)),
      ("logos_" & ClientModule & "_MODULE_destroy", cast[pointer](clientDestroy)),
    ]

  proc lastClientRc(): ptr LogosRuntimeControlBinding =
    let n = clientCount.load()
    doAssert n > 0
    clientSlots[n - 1].rc

  proc resetClients() =
    clientCount.store(0)
    for i in 0 ..< clientSlots.len:
      clientSlots[i].rc = nil
      clientSlots[i].inited.store(false)

  # Schema roots & fixtures (all embedded via staticRead so mobile builds need no repo files)

  const VaultCddl = staticRead("../src/logos_core/testing/kit/vault_module.cddl")

  let
    rcDocs = rcDocuments()
    rcSet = acceptContractSet(
      rcDocs[0], rcDocs[1], rcDocs[2], AcceptOptions(system: true)
    ).tryGet
    rcRoot = rcSet.primary.root
    meterSet = acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet
    meterRoot = meterSet.primary.root
    meterSchemaBytes = encodeCbor(schemaResponse(meterSet, meterRoot).tryGet)
    vaultSet = acceptContractSet(VaultCddl).tryGet
    vaultRoot = vaultSet.primary.root
    vaultSchemaBytes = encodeCbor(schemaResponse(vaultSet, vaultRoot).tryGet)

  # Helpers: ephemeral loopback port, private files, snapshots, policies -------------------

  proc silentListener(): tuple[fd: SocketHandle, port: uint16] =
    ## [G1200] A loopback TCP listener nobody accepts on: the kernel completes
    ## each connection's TCP handshake, and nothing is ever sent on it. Close
    ## `fd` when done.
    let fd = socket(posix.AF_INET, posix.SOCK_STREAM, 0)
    doAssert fd.cint >= 0
    var one: cint = 1
    discard setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, addr one, SockLen(sizeof(one)))
    var sa: Sockaddr_in
    sa.sin_family = TSa_Family(posix.AF_INET)
    sa.sin_port = posix.htons(0'u16)
    sa.sin_addr.s_addr = posix.htonl(0x7f000001'u32)
    doAssert bindSocket(fd, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa))) == 0
    doAssert posix.listen(fd, 16) == 0
    var ln = SockLen(sizeof(sa))
    doAssert getsockname(fd, cast[ptr SockAddr](addr sa), addr ln) == 0
    (fd, posix.ntohs(sa.sin_port))

  proc writeFileMode(path: string, data: openArray[byte], mode: Mode) =
    createDir(path.parentDir)
    if fileExists(path) or symlinkExists(path):
      removeFile(path)
    var f: File
    doAssert open(f, path, fmWrite)
    if data.len > 0:
      doAssert f.writeBytes(data, 0, data.len) == data.len
    f.close()
    doAssert chmod(cstring(path), mode) == 0

  proc writeKeyFile(
      dir: string, p: Party, name = "key.der", mode = Mode(0o600)
  ): string =
    result = dir / name
    let der = p.key.toPkcs8().tryGet
    writeFileMode(result, der, mode)

  proc writeCertFile(
      dir: string, p: Party, name = "cert.der", mode = Mode(0o644)
  ): string =
    result = dir / name
    writeFileMode(result, p.cert, mode)

  proc rcTlsAddr(port: uint16): LogosNSRuntimeRemoteListenerAddress =
    LogosNSRuntimeRemoteListenerAddress(
      kind:
        LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
      arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
        host: "127.0.0.1", port: port, profile: "logos.remote.tls-tcp"
      ),
    )

  proc cfgTlsAddr(port: uint16): LcnRtRemoteListenerAddress =
    LcnRtRemoteListenerAddress(
      kind: LcnRtRemoteListenerAddressKind.lcn_Rt_tls_tcp_runtime_address,
      arm_lcn_Rt_tls_tcp_runtime_address: LcnRtTlsTcpRuntimeAddress(
        host: "127.0.0.1", port: port, profile: "logos.remote.tls-tcp"
      ),
    )

  proc cfgListener(
      port: uint16, enabled = true, rcEnabled = true
  ): LcnRcRemoteListenerRecord =
    LcnRcRemoteListenerRecord(
      address: cfgTlsAddr(port), enabled: enabled, runtime_control_enabled: rcEnabled
    )

  proc cfgExport(
      port: uint16, provider: string, enabled = true
  ): LcnRcProviderExportRecord =
    LcnRcProviderExportRecord(
      listener: cfgTlsAddr(port),
      provider: LcnRtModuleProviderAddress(provider: provider),
      enabled: enabled,
    )

  proc endpointBytes(runtimeId: string, port: uint16): seq[byte] =
    ca_types.encode(
      ca_types.LogosNSCapabilityAuthorityRemoteBindingInput(
        runtime_instance_id: runtimeId,
        address: ca_types.LogosNSRuntimeRemoteListenerAddress(
          kind:
            ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
          arm_logos_NS_runtime_Tls_tcp_runtime_address: ca_types.LogosNSRuntimeTlsTcpRuntimeAddress(
            host: "127.0.0.1", port: port, profile: "logos.remote.tls-tcp"
          ),
        ),
      )
    ).tryGet

  proc buildSnapshot(
      parties: openArray[Party],
      snapshotRev = 1'u64,
      recRev = 1'u64,
      status = LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Active),
      overrideKeys: seq[seq[byte]] = @[],
  ): seq[byte] =
    var anchors: seq[LcnRchAnchor]
    var records: seq[LcnRchRecord]
    for p in parties:
      anchors.add(LcnRchAnchor(id: p.anchorId, certificate: p.cert))
      let ks =
        if overrideKeys.len > 0:
          overrideKeys
        else:
          @[p.spki]
      records.add(
        LcnRchRecord(
          runtime_instance_id: p.id,
          revision: recRev,
          status: status,
          anchor: Opt.some(p.anchorId),
          keys: ks,
        )
      )
    let msg = LcnRchMessage(
      kind: LcnRchMessageKind.lcn_Rch_snapshot,
      arm_lcn_Rch_snapshot:
        LcnRchSnapshot(revision: snapshotRev, anchors: anchors, records: records),
    )
    msg.encode().tryGet

  proc allProviderActions(): seq[LcnApAction] =
    @[
      LcnApAction(kind: LcnApActionKind.Call),
      LcnApAction(kind: LcnApActionKind.Discover),
      LcnApAction(kind: LcnApActionKind.Renew_route),
      LcnApAction(kind: LcnApActionKind.Publish_event),
      LcnApAction(kind: LcnApActionKind.Establish_route),
      LcnApAction(kind: LcnApActionKind.Subscribe_event),
    ]

  proc contractComm(root: Digest): LcnApProviderAccessContractChoice =
    LcnApProviderAccessContractChoice(
      kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
      arm_logos_Schema_commitment: SchemaCommitment(schema_root: @root),
    )

  func bytesLess(a, b: seq[byte]): bool =
    for i in 0 ..< min(a.len, b.len):
      if a[i] != b[i]:
        return a[i] < b[i]
    a.len < b.len

  proc sortScopes(scopes: var seq[LcnApScope]) =
    var order: seq[(seq[byte], int)]
    for i, s in scopes:
      order.add((encode(s).tryGet, i))
    for i in 0 ..< order.len:
      for j in i + 1 ..< order.len:
        if bytesLess(order[j][0], order[i][0]):
          swap(order[i], order[j])
    var sorted = newSeqOfCap[LcnApScope](scopes.len)
    for (_, idx) in order:
      sorted.add(scopes[idx])
    scopes = sorted

  proc sortRules(rules: var seq[LcnApRule]) =
    var order: seq[(seq[byte], int)]
    for i, r in rules:
      order.add((encode(r).tryGet, i))
    for i in 0 ..< order.len:
      for j in i + 1 ..< order.len:
        if bytesLess(order[j][0], order[i][0]):
          swap(order[i], order[j])
    var sorted = newSeqOfCap[LcnApRule](rules.len)
    for (_, idx) in order:
      sorted.add(rules[idx])
    rules = sorted

  proc inprocRemoteUseBinding(
      targetRuntimeId: string, port: uint16, host = "127.0.0.1"
  ): LcnApRemoteBinding =
    LcnApRemoteBinding(
      runtime_instance_id: targetRuntimeId,
      address: LcnApRemoteAddress(
        kind: LcnApRemoteAddressKind.Tls_tcp,
        arm_Tls_tcp: LcnApRemoteAddressARTlsTcpMap(
          profile: RemoteTlsTcpProfile, host: host, port: port
        ),
      ),
    )

  proc buildPolicy(
      peerRuntimes: seq[string],
      providerRoots: seq[Digest],
      remoteBindings: seq[tuple[runtimeId: string, port: uint16]] = @[],
  ): LcnAuthorityPolicy =
    var localScopes: seq[LcnApScope] = @[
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
        kind: LcnApScopeKind.lcn_Ap_runtime_control,
        arm_lcn_Ap_runtime_control: LcnApRuntimeControl(),
      ),
    ]
    for r in providerRoots:
      localScopes.add(
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_provider_access,
          arm_lcn_Ap_provider_access: LcnApProviderAccess(
            contract: contractComm(r), actions: allProviderActions()
          ),
        )
      )
    for rb in remoteBindings:
      localScopes.add(
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_remote_use,
          arm_lcn_Ap_remote_use:
            LcnApRemoteUse(binding: inprocRemoteUseBinding(rb.runtimeId, rb.port)),
        )
      )
    sortScopes(localScopes)
    var rules = @[
      LcnApRule(
        kind: LcnApRuleKind.lcn_Ap_allow,
        arm_lcn_Ap_allow: LcnApAllow(subject: LcnApSubject(), scopes: localScopes),
      )
    ]
    if peerRuntimes.len > 0:
      var peers = peerRuntimes
      peers.sort()
      var peerScopes: seq[LcnApScope] = @[
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_runtime_control,
          arm_lcn_Ap_runtime_control: LcnApRuntimeControl(),
        )
      ]
      for r in providerRoots:
        peerScopes.add(
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_provider_access,
            arm_lcn_Ap_provider_access: LcnApProviderAccess(
              contract: contractComm(r), actions: allProviderActions()
            ),
          )
        )
      sortScopes(peerScopes)
      rules.add(
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_allow,
          arm_lcn_Ap_allow: LcnApAllow(
            subject: LcnApSubject(runtimes: Opt.some(peers)), scopes: peerScopes
          ),
        )
      )
    sortRules(rules)
    LcnAuthorityPolicy(
      source: "test-inproc", decision_validity_ms: Opt.some(600_000'u64), rules: rules
    )

  proc staticModule(instance, module, binding: string): LcnAppModule =
    LcnAppModule(
      instance: instance,
      module: module,
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Direct_static,
        arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: binding),
      ),
    )

  proc makeRuntimeConfig(
      dir: string,
      selfParty: Party,
      snapshot: seq[byte],
      keyPath: string,
      policy: host_config_types.LcnAuthorityPolicy,
      listeners: seq[LcnRcRemoteListenerRecord] = @[],
      exports: seq[LcnRcProviderExportRecord] = @[],
      facades: seq[LcnAppRemoteFacade] = @[],
      withMeter = false,
      withVault = false,
      useSnapshotFile = false,
      useCertFile = false,
      maxHops = Opt.none(uint8),
      facadeBounds = false,
  ): LcnAppConfig =
    ## `facadeBounds`: [G797, G1200] a facade refresh's calls wait 5 s at most,
    ## and the open of a connection 15 s; a sanitized build on a slow host gets
    ## those times `Slow`, never more than three and four times.
    createDir(dir)
    var ca = staticModule(CaId, CaModule, CaModule)
    ca.state_assignment = Opt.some("ca-state")
    var mods = @[staticModule(OrchId, ClientModule, "client"), ca]
    if withMeter:
      var m = staticModule(MeterId, MeterModule, "meter")
      m.primary_contract = Opt.some(SchemaCommitment(schema_root: @meterRoot))
      mods.add(m)
    if withVault:
      var v = staticModule(VaultId, VaultModule, "vault")
      v.primary_contract = Opt.some(SchemaCommitment(schema_root: @vaultRoot))
      mods.add(v)
    var inProc = LcnAppRemoteInProcess(key_file: Opt.some(keyPath))
    if useCertFile:
      inProc.certificate_file = Opt.some(writeCertFile(dir, selfParty))
    else:
      inProc.certificate = Opt.some(selfParty.cert)
    var rem = LcnAppRemote(
      in_process: Opt.some(inProc),
      listeners: (
        if listeners.len > 0: Opt.some(listeners)
        else: Opt.none(seq[LcnRcRemoteListenerRecord])
      ),
      exports: (
        if exports.len > 0: Opt.some(exports)
        else: Opt.none(seq[LcnRcProviderExportRecord])
      ),
      facades:
        (if facades.len > 0: Opt.some(facades)
        else: Opt.none(seq[LcnAppRemoteFacade])),
      max_continuation_hops: maxHops,
    )
    if facadeBounds:
      rem.facade_refresh_timeout_ms = Opt.some(uint32(5_000 * min(Slow, 3)))
      rem.open_timeout_ms = Opt.some(uint32(15_000 * min(Slow, 4)))
    if useSnapshotFile:
      let sp = dir / "snapshot.cbor"
      writeFileMode(sp, snapshot, Mode(0o600))
      rem.snapshot_file = Opt.some(sp)
    else:
      rem.snapshot = Opt.some(snapshot)
    LcnAppConfig(
      runtime: LcnAppRuntime(
        work_dir: dir / "work",
        state_root: Opt.some(dir / "state"),
        store_dir: Opt.some(dir / "store"),
        runtime_instance_id: Opt.some(selfParty.id),
      ),
      policy: LcnAppPolicy(
        kind: LcnAppPolicyKind.Capability_authority,
        arm_Capability_authority: LcnAppPolicyARCapabilityAuthorityMap(
          authority: CaId, policy: policy, evaluation_deadline_ms: Opt.some(60_000'u32)
        ),
      ),
      orchestration: OrchId,
      modules: mods,
      # [IMPL] Its in-process legs run a Hello (`roomytransport`).
      transport:
        Opt.some(LcnAppTransport(hello_timeout_ms: Opt.some(uint32(RoomyHelloMs)))),
      remote: Opt.some(rem),
    )

  # Host Embedding API helpers (the 6 C ABI functions) -------------------------------------

  proc ec(r: LogosResult): ErrorCode =
    errorCode(int64(r.code)).get

  proc createRaw(
      c: LcnAppConfig, outRt: var ptr LogosRuntimeHandle
  ): tuple[code: ErrorCode, msg: string] =
    let bytes = c.encode().tryGet
    var cfg = LogosRuntimeConfig(
      abiVersion: RuntimeHostAbiVersion,
      structSize: csize_t(sizeof(LogosRuntimeConfig)),
      configurationFormat: AppConfigFormat,
      configuration: cast[ptr UncheckedArray[uint8]](unsafeAddr bytes[0]),
      configurationLen: csize_t(bytes.len),
    )
    let r = runtimeCreate(addr cfg, addr outRt)
    (r.ec, (if r.message == nil: "" else: $r.message))

  proc registerBinding(
      rt: ptr LogosRuntimeHandle, id: string, table: openArray[(string, pointer)]
  ): ErrorCode =
    var names: seq[string]
    for (n, _) in table:
      names.add(n)
    var syms = newSeq[LogosRuntimeNativeSymbol](table.len)
    for i in 0 ..< table.len:
      syms[i] = LogosRuntimeNativeSymbol(
        name: cstring(names[i]), address: cast[LogosRuntimeSymbolAddress](table[i][1])
      )
    var b = LogosRuntimeNativeBinding(
      abiVersion: RuntimeHostAbiVersion,
      structSize: csize_t(sizeof(LogosRuntimeNativeBinding)),
      binding: cstring(id),
      symbols: cast[ptr UncheckedArray[LogosRuntimeNativeSymbol]](addr syms[0]),
      symbolCount: csize_t(syms.len),
    )
    runtimeRegisterBinding(rt, addr b).ec

  proc startInProcRuntime(
      c: LcnAppConfig,
      withMeter = false,
      withVault = false,
      withBridge = false,
      meterTakesAll = false,
  ): tuple[rt: ptr LogosRuntimeHandle, rc: ptr LogosRuntimeControlBinding] =
    var rt: ptr LogosRuntimeHandle
    let cr = createRaw(c, rt)
    if cr.code != ecOk:
      echo "startInProcRuntime: runtimeCreate failed: ", cr.code, " ", cr.msg
      raise newException(ValueError, "runtimeCreate failed: " & $cr.code & " " & cr.msg)
    let r1 = registerBinding(rt, "client", clientStaticSymbols())
    if r1 != ecOk:
      echo "startInProcRuntime: register client failed: ", r1
      raise newException(ValueError, "register client failed: " & $r1)
    if withMeter:
      # `meterTakesAll`: it takes consumers under Open Admission
      let r2 =
        if meterTakesAll:
          registerBinding(
            rt, "meter", takingAdmissions(0, MeterModule, meterModuleStaticSymbols())
          )
        else:
          registerBinding(rt, "meter", meterModuleStaticSymbols())
      if r2 != ecOk:
        echo "startInProcRuntime: register meter failed: ", r2
        raise newException(ValueError, "register meter failed: " & $r2)
    if withVault:
      let r3 = registerBinding(rt, "vault", vaultModuleStaticSymbols())
      if r3 != ecOk:
        echo "startInProcRuntime: register vault failed: ", r3
        raise newException(ValueError, "register vault failed: " & $r3)
    if withBridge:
      # as the entry of `bridgeNeeds` names it: the binding is the module's name
      let r4 = registerBinding(rt, ClientModule, clientStaticSymbols())
      if r4 != ecOk:
        echo "startInProcRuntime: register bridge failed: ", r4
        raise newException(ValueError, "register bridge failed: " & $r4)
    let sr = runtimeStart(rt)
    if sr.ec != ecOk:
      let sm =
        if sr.message == nil:
          ""
        else:
          $sr.message
      raise newException(ValueError, "runtimeStart failed: " & $sr.ec & " " & sm)
    let rc = lastClientRc()
    # [RUNTIME l.1548-1566] Bootstrap starts orchestration first; orchestration starts
    # the Capability Authority under the derived bootstrap rules so it binds.
    let caReq = encode(
      LogosNSRuntimeControlStartModuleRequest(
        module: CaModule, instance: Opt.some(CaId)
      )
    ).tryGet
    var outBuf: ptr UncheckedArray[uint8]
    var outLen: csize_t
    let caRes = rc.vtable.call(
      rc,
      "start_module",
      cast[ptr UncheckedArray[uint8]](unsafeAddr caReq[0]),
      csize_t(caReq.len),
      addr outBuf,
      addr outLen,
    )
    if ErrorCode(caRes.code) != ecOk:
      let cm =
        if caRes.message == nil:
          ""
        else:
          $caRes.message
      raise newException(
        ValueError, "starting CA failed: " & $ErrorCode(caRes.code) & " " & cm
      )
    if outBuf != nil and outLen > 0:
      rc.vtable.releaseResponse(rc, outBuf, outLen)
    (rt, rc)

  proc stopAndDestroy(rt: ptr LogosRuntimeHandle) =
    if rt == nil:
      return
    let rr = runtimeRequestShutdown(rt)
    if rr.ec != ecOk:
      raise newException(ValueError, "requestShutdown failed: " & $rr.ec)
    let wr = runtimeWaitForShutdown(rt)
    if wr.ec != ecOk:
      raise newException(
        ValueError,
        "waitForShutdown failed: " & $wr.ec & " " &
          (if wr.message == nil: "" else: $wr.message),
      )
    let dr = runtimeDestroy(rt)
    if dr.ec != ecOk:
      raise newException(
        ValueError,
        "runtimeDestroy failed: " & $dr.ec & " " &
          (if dr.message == nil: "" else: $dr.message),
      )

  # RC & Route call helpers ----------------------------------------------------------------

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

  proc establishOn(
      rb: ptr LogosRuntimeControlBinding,
      key: string,
      root: Digest,
      provider = Opt.none(string),
      access = LogosNSRuntimeControlRouteAccess(),
  ): tuple[
    code: ErrorCode, resp: LogosNSRuntimeControlEstablishRouteResponse, msg: string
  ] =
    var req = LogosNSRuntimeControlEstablishRouteRequest(
      request_key: key,
      contract: SchemaCommitment(schema_root: @root),
      cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
        kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
      ),
      access: access,
    )
    if provider.isSome:
      req.provider =
        Opt.some(LogosNSRuntimeModuleProviderAddress(provider: provider.get))
    let t0 = getMonoTime()
    let r = rcCall(rb, "establish_route", encode(req).tryGet)
    let ms = (getMonoTime() - t0).inMilliseconds
    if r.code != ecOk:
      # [IMPL; G797] which bound a failed establish met
      echo "  establish ",
        key, " via ", provider.get("-"), ": ", r.code, " ", r.msg, " after ", ms, " ms"
      return (r.code, LogosNSRuntimeControlEstablishRouteResponse(), r.msg)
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

  proc startMod(rc: ptr LogosRuntimeControlBinding, module: string): ErrorCode =
    let req = encode(LogosNSRuntimeControlStartModuleRequest(module: module)).tryGet
    rcCall(rc, "start_module", req).code

  proc providerIdOf(rc: ptr LogosRuntimeControlBinding, instanceId: string): string =
    let r = rcCall(
      rc, "list_modules", encode(LogosNSRuntimeControlListModulesRequest()).tryGet
    )
    doAssert r.code == ecOk, "list_modules failed: " & $r.code & " " & r.msg
    let resp = LogosNSRuntimeControlListModulesResponse.decode(r.bytes).tryGet
    for m in resp.modules:
      if m.instance == Opt.some(instanceId) and m.provider.isSome:
        return m.provider.get.provider
    raise newException(ValueError, "provider id not found for instance " & instanceId)

  proc setExport(
      rc: ptr LogosRuntimeControlBinding, port: uint16, provider: string, enabled: bool
  ): ErrorCode =
    rcCall(
      rc,
      "set_provider_export",
      encode(
        LogosNSRuntimeControlSetProviderExportRequest(
          `export`: LogosNSRuntimeControlProviderExportRecord(
            listener: rcTlsAddr(port),
            provider: LogosNSRuntimeModuleProviderAddress(provider: provider),
            enabled: enabled,
          )
        )
      ).tryGet,
    ).code

  proc countOpenFds(): int =
    ## Counts open file descriptors via `/dev/fd` (macOS/iOS) or `/proc/self/fd` (Linux/Android).
    let dir =
      if dirExists("/proc/self/fd"):
        "/proc/self/fd"
      elif dirExists("/dev/fd"):
        "/dev/fd"
      else:
        ""
    if dir.len == 0:
      return -1
    var n = 0
    for _ in walkDir(dir):
      inc n
    n

  proc waitUntil(cond: proc(): bool, timeoutMs = 5_000 * Slow): bool =
    ## [G1008] The bound only limits how long a case waits for what will
    ## happen, so a sanitizer build gets `Slow` times as long.
    let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
    while getMonoTime() < deadline:
      if cond():
        return true
      sleep(15)
    cond()

  template must(cond: untyped, info = "") =
    if not (cond):
      let detail =
        if info.len > 0:
          " (" & info & ")"
        else:
          ""
      checkpoint("FAILED: " & astToStr(cond) & detail)
      check cond
      raise newException(ValueError, "FAILED: " & astToStr(cond) & detail)

  # Global event capture boxes (C callback safe) -------------------------------------------

  type EventCapture = object
    lock: Lock
    count: int
    lastValue: uint64

  var
    meterEvCap: EventCapture
    rcEvCap: EventCapture
  initLock(meterEvCap.lock)
  initLock(rcEvCap.lock)

  proc onMeterChanged(
      eventName: cstring,
      payload: ptr UncheckedArray[uint8],
      payloadLen: csize_t,
      userData: pointer,
  ) {.cdecl, gcsafe, raises: [].} =
    var bytes = newSeq[byte](int(payloadLen))
    if payloadLen > 0 and payload != nil:
      copyMem(addr bytes[0], payload, int(payloadLen))
    let dec = MeterChangedEvent.decode(bytes)
    withLock meterEvCap.lock:
      inc meterEvCap.count
      if dec.isOk:
        meterEvCap.lastValue = dec.get.value

  proc onRcEvent(
      eventName: cstring,
      payload: ptr UncheckedArray[uint8],
      payloadLen: csize_t,
      userData: pointer,
  ) {.cdecl, gcsafe, raises: [].} =
    withLock rcEvCap.lock:
      inc rcEvCap.count

  proc onHandleEnd(code: CErrorCode, userData: pointer) {.cdecl, gcsafe, raises: [].} =
    ## `userData`: the codes it was called with, joined; 0 before.
    let seen = cast[ptr Atomic[int]](userData)
    seen[].store(seen[].load * 1000 + int(code))

  # Reusable parties -----------------------------------------------------------------------

  let
    partyA = newParty(IdA)
    partyB = newParty(IdB)
    partyC = newParty(IdC)
    partyUnenrolled = newParty("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
    partyExpired = newParty(
      "11111111-2222-4333-8444-555555555555",
      notBefore = nowPosix() - 7200,
      notAfter = nowPosix() - 3600,
    )

  var caseSeq = 0
  proc caseDir(tag: string): string =
    inc caseSeq
    result = work / (tag & "-" & $caseSeq)
    createDir(result)

  # ========================================================================================
  # Suite 1: Config validation, credential & snapshot loading (A-C2, A-C4, G125 (b))
  # ========================================================================================

  suite "run.remote_inproc.config: host configuration, credentials, and A-C2/A-C4 validation":
    test "[G125 (b)] [A-C2] requires store_dir, canonical lowercase UUIDv4 runtime_instance_id, and capability-authority":
      let dir = caseDir("cfg-ac2")
      let keyPath = writeKeyFile(dir, partyA)
      let snap = buildSnapshot([partyB])
      let pol = buildPolicy(@[partyB.id], @[meterRoot])

      # Missing store_dir -> refused
      block:
        var cfg = makeRuntimeConfig(dir / "no-store", partyA, snap, keyPath, pol)
        cfg.runtime.store_dir = Opt.none(string)
        var rt: ptr LogosRuntimeHandle
        let r = createRaw(cfg, rt)
        check r.code == ecInvalidParams
        check "store_dir" in r.msg

      # Missing runtime_instance_id -> refused
      block:
        var cfg = makeRuntimeConfig(dir / "no-id", partyA, snap, keyPath, pol)
        cfg.runtime.runtime_instance_id = Opt.none(string)
        var rt: ptr LogosRuntimeHandle
        let r = createRaw(cfg, rt)
        check r.code == ecInvalidParams
        check "runtime_instance_id" in r.msg

      # Non-UUIDv4 runtime_instance_id (short name, uppercase, v1 UUID) -> refused
      for badId in [
        "rt-mobile-1", "0B6F3C3E-9D0F-4C1A-8F43-7A8F2B9B1A01",
        "0b6f3c3e-9d0f-1c1a-8f43-7a8f2b9b1a01",
      ]:
        var cfg = makeRuntimeConfig(dir / "bad-id", partyA, snap, keyPath, pol)
        cfg.runtime.runtime_instance_id = Opt.some(badId)
        var rt: ptr LogosRuntimeHandle
        let r = createRaw(cfg, rt)
        check r.code == ecInvalidParams

      # allow-all policy -> refused
      block:
        var cfg = makeRuntimeConfig(dir / "allow-all", partyA, snap, keyPath, pol)
        cfg.policy = LcnAppPolicy(kind: LcnAppPolicyKind.Allow_all)
        var rt: ptr LogosRuntimeHandle
        let r = createRaw(cfg, rt)
        check r.code == ecInvalidParams

      # Mutually exclusive with runtime.remote_program -> refused
      block:
        var cfg = makeRuntimeConfig(dir / "mut-excl", partyA, snap, keyPath, pol)
        cfg.runtime.remote_program = Opt.some("/nonexistent/logos_remote")
        var rt: ptr LogosRuntimeHandle
        let r = createRaw(cfg, rt)
        check r.code == ecInvalidParams

      # QUIC listener -> refused
      block:
        let quicAddr = LcnRtRemoteListenerAddress(
          kind: LcnRtRemoteListenerAddressKind.lcn_Rt_quic_runtime_address,
          arm_lcn_Rt_quic_runtime_address: LcnRtQuicRuntimeAddress(
            host: "127.0.0.1", port: 9443'u16, profile: "logos.remote.quic"
          ),
        )
        var cfg = makeRuntimeConfig(
          dir / "quic",
          partyA,
          snap,
          keyPath,
          pol,
          listeners = @[
            LcnRcRemoteListenerRecord(
              address: quicAddr, enabled: true, runtime_control_enabled: true
            )
          ],
        )
        var rt: ptr LogosRuntimeHandle
        let r = createRaw(cfg, rt)
        check r.code == ecInvalidParams

    test "[G125 (b)] [A-C4] snapshot_file, certificate_file, key_file mode 0600, symlink, and SPKI matching":
      let dir = caseDir("cfg-ac4")
      let snap = buildSnapshot([partyB])
      let pol = buildPolicy(@[partyB.id], @[meterRoot])
      let goodKey = writeKeyFile(dir, partyA, "good-key.der", Mode(0o600))
      let badModeKey = writeKeyFile(dir, partyA, "bad-key.der", Mode(0o644))
      let wrongKey = writeKeyFile(dir, partyB, "wrong-key.der", Mode(0o600))

      # key_file mode 0644 -> refused
      block:
        let cfg = makeRuntimeConfig(dir / "k-mode", partyA, snap, badModeKey, pol)
        var rt: ptr LogosRuntimeHandle
        check createRaw(cfg, rt).code == ecInvalidParams

      # key_file symlink -> refused
      block:
        let symKey = dir / "sym-key.der"
        createSymlink(goodKey, symKey)
        let cfg = makeRuntimeConfig(dir / "k-sym", partyA, snap, symKey, pol)
        var rt: ptr LogosRuntimeHandle
        check createRaw(cfg, rt).code == ecInvalidParams

      # key_file SPKI mismatch against certificate -> refused
      block:
        let cfg = makeRuntimeConfig(dir / "k-spki", partyA, snap, wrongKey, pol)
        var rt: ptr LogosRuntimeHandle
        check createRaw(cfg, rt).code == ecInvalidParams

      # snapshot_file mode 0644 -> refused (A-C4)
      block:
        let badSnap = dir / "bad-snap.cbor"
        writeFileMode(badSnap, snap, Mode(0o644))
        var cfg = makeRuntimeConfig(dir / "s-mode", partyA, snap, goodKey, pol)
        cfg.remote.get.snapshot = Opt.none(seq[byte])
        cfg.remote.get.snapshot_file = Opt.some(badSnap)
        var rt: ptr LogosRuntimeHandle
        check createRaw(cfg, rt).code == ecInvalidParams

      # snapshot_file symlink -> refused (A-C4)
      block:
        let goodSnap = dir / "good-snap.cbor"
        writeFileMode(goodSnap, snap, Mode(0o600))
        let symSnap = dir / "sym-snap.cbor"
        createSymlink(goodSnap, symSnap)
        var cfg = makeRuntimeConfig(dir / "s-sym", partyA, snap, goodKey, pol)
        cfg.remote.get.snapshot = Opt.none(seq[byte])
        cfg.remote.get.snapshot_file = Opt.some(symSnap)
        var rt: ptr LogosRuntimeHandle
        check createRaw(cfg, rt).code == ecInvalidParams

      # Both snapshot and snapshot_file -> refused
      block:
        let goodSnap = dir / "both-snap.cbor"
        writeFileMode(goodSnap, snap, Mode(0o600))
        var cfg = makeRuntimeConfig(dir / "s-both", partyA, snap, goodKey, pol)
        cfg.remote.get.snapshot_file = Opt.some(goodSnap)
        var rt: ptr LogosRuntimeHandle
        check createRaw(cfg, rt).code == ecInvalidParams

      # Both certificate and certificate_file -> refused
      block:
        let goodCert = writeCertFile(dir, partyA, "both-cert.der")
        var cfg = makeRuntimeConfig(dir / "c-both", partyA, snap, goodKey, pol)
        cfg.remote.get.in_process.get.certificate_file = Opt.some(goodCert)
        var rt: ptr LogosRuntimeHandle
        check createRaw(cfg, rt).code == ecInvalidParams

      # Valid snapshot_file (0600) + certificate_file + key_file (0600) -> starts cleanly!
      block:
        resetClients()
        let cfg = makeRuntimeConfig(
          dir / "valid-files",
          partyA,
          snap,
          goodKey,
          pol,
          useSnapshotFile = true,
          useCertFile = true,
        )
        let (rt, _) = startInProcRuntime(cfg)
        stopAndDestroy(rt)

  # ========================================================================================
  # Suite 2: Two in-process Runtimes over loopback TLS-TCP via Host Embedding API
  # ========================================================================================

  suite "run.remote_inproc.e2e: two direct_static Runtimes over loopback logos.remote.tls-tcp":
    test "[G125 (b)] [A-C3] connect_remote, remote RC, export filtering, establish/materialize/RPC/events/renew/close, and _sensitive refusal":
      resetClients()
      vaultReset()
      let dir = caseDir("e2e-pair")
      let portB = freePort()
      let keyA = writeKeyFile(dir / "a", partyA)
      let keyB = writeKeyFile(dir / "b", partyB)
      let snapA = buildSnapshot([partyB])
      let snapB = buildSnapshot([partyA])

      let polA = buildPolicy(@[], @[meterRoot, vaultRoot], @[(partyB.id, portB)])
      let polB = buildPolicy(@[partyA.id], @[meterRoot, vaultRoot])

      let cfgB = makeRuntimeConfig(
        dir / "b",
        partyB,
        snapB,
        keyB,
        polB,
        listeners = @[cfgListener(portB)],
        withMeter = true,
        withVault = true,
        useSnapshotFile = true,
        useCertFile = true,
      )
      let cfgA = makeRuntimeConfig(dir / "a", partyA, snapA, keyA, polA)

      let (rtB, rcB) = startInProcRuntime(cfgB, withMeter = true, withVault = true)
      defer:
        stopAndDestroy(rtB)
      let (rtA, rcA) = startInProcRuntime(cfgA)
      defer:
        stopAndDestroy(rtA)

      # Start meter and vault on B via B's local RC and export their provider IDs
      check startMod(rcB, MeterModule) == ecOk
      check startMod(rcB, VaultModule) == ecOk
      let meterProv = providerIdOf(rcB, MeterId)
      let vaultProv = providerIdOf(rcB, VaultId)
      check setExport(rcB, portB, meterProv, true) == ecOk
      check setExport(rcB, portB, vaultProv, true) == ecOk

      # Connect remotely from A to B
      var remRc: LogosRuntimeControlBinding
      let conn = connectRem(rcA, partyB.id, portB, remRc)
      must conn.code == ecOk, $conn.code & " " & conn.msg
      defer:
        remRc.vtable.release(addr remRc)

      # Remote RC: list_modules (export-filtered: exported providers meter & vault visible,
      # unexported provider ca hidden)
      let lm = rcCall(
        addr remRc,
        "list_modules",
        encode(LogosNSRuntimeControlListModulesRequest()).tryGet,
      )
      must lm.code == ecOk, $lm.code & " " & lm.msg
      let lmResp = LogosNSRuntimeControlListModulesResponse.decode(lm.bytes).tryGet
      var seenProviders: seq[string]
      for m in lmResp.modules:
        if m.provider.isSome:
          seenProviders.add(m.provider.get.provider)
      check meterProv in seenProviders
      check vaultProv in seenProviders
      check seenProviders.len == 2

      # Remote RC: describe_provider for exported meter
      let dp = rcCall(
        addr remRc,
        "describe_provider",
        encode(
          LogosNSRuntimeControlDescribeProviderRequest(
            provider: LogosNSRuntimeModuleProviderAddress(provider: meterProv)
          )
        ).tryGet,
      )
      must dp.code == ecOk, $dp.code & " " & dp.msg

      # Remote RC: list_remote_listeners
      let lrl = rcCall(
        addr remRc,
        "list_remote_listeners",
        encode(LogosNSRuntimeControlListRemoteListenersRequest()).tryGet,
      )
      must lrl.code == ecOk, $lrl.code & " " & lrl.msg
      let lrlResp =
        LogosNSRuntimeControlListRemoteListenersResponse.decode(lrl.bytes).tryGet
      check lrlResp.listeners.len == 1
      check lrlResp.listeners[0].enabled

      # Remote RC event subscription (module_state_changed_event on exported meter)
      withLock rcEvCap.lock:
        rcEvCap.count = 0
      var rcSubId: LogosSubscriptionId
      check ErrorCode(
        remRc.vtable.subscribe(
          addr remRc, ModuleStateEvent, onRcEvent, nil, addr rcSubId
        ).code
      ) == ecOk
      var invSubId: LogosSubscriptionId
      check ErrorCode(
        remRc.vtable.subscribe(
          addr remRc, InventoryEvent, onRcEvent, nil, addr invSubId
        ).code
      ) == ecOk
      check ErrorCode(remRc.vtable.unsubscribe(addr remRc, invSubId).code) == ecOk

      # Establish & materialize route to B's meter_module (anonymous socketpair + cmdAdoptCaller/Callee!)
      let est = establishOn(addr remRc, "req-meter-1", meterRoot, Opt.some(meterProv))
      must est.code == ecOk, $est.code & " " & est.msg
      must est.resp.routes.len == 1, "routes=" & $est.resp.routes.len
      let routeId = est.resp.routes[0].route

      var h: LogosRouteHandle
      let mat = materializeOn(addr remRc, routeId, meterRoot, meterSchemaBytes, h)
      must mat.code == ecOk, $mat.code & " " & mat.msg
      defer:
        h.vtable.release(addr h)

      # Provider RPC call (channel 18 echoes caller runtime/instance)
      let r1 =
        callRoute(addr h, "read", encode(MeterReadRequest(channel: 18'u32)).tryGet)
      must r1.code == ecOk, $r1.code & " " & r1.msg
      let mResp = MeterReadResponse.decode(r1.bytes).tryGet
      check mResp.label == OrchId
      check mResp.reading.label == Opt.some(partyA.id)

      # Provider event subscription (channel 15 publishes MeterChangedEvent(150))
      withLock meterEvCap.lock:
        meterEvCap.count = 0
        meterEvCap.lastValue = 0
      var evSubId: LogosSubscriptionId
      check ErrorCode(
        h.vtable.subscribe(
          addr h, MeterChangedEventName, onMeterChanged, nil, addr evSubId
        ).code
      ) == ecOk
      let rEv =
        callRoute(addr h, "read", encode(MeterReadRequest(channel: 15'u32)).tryGet)
      must rEv.code == ecOk, $rEv.code & " " & rEv.msg
      check waitUntil(
        proc(): bool =
          withLock meterEvCap.lock:
            result = meterEvCap.count >= 1 and meterEvCap.lastValue == 150'u64
      )
      check ErrorCode(h.vtable.unsubscribe(addr h, evSubId).code) == ecOk

      # Renew route
      let ren = rcCall(
        addr remRc,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(route: routeId, request_key: "ren-1")
        ).tryGet,
      )
      check ren.code == ecOk
      let rAfterRen =
        callRoute(addr h, "read", encode(MeterReadRequest(channel: 1'u32)).tryGet)
      check rAfterRen.code == ecOk

      # Close route -> subsequent call fails (A-C7 route revocation)
      let cls = rcCall(
        addr remRc,
        "close_route",
        encode(LogosNSRuntimeControlCloseRouteRequest(route: routeId)).tryGet,
      )
      check cls.code == ecOk
      check waitUntil(
        proc(): bool =
          callRoute(addr h, "read", encode(MeterReadRequest(channel: 1'u32)).tryGet).code !=
            ecOk
      )

      # _sensitive refusal (TRANSPORT §8.4 l.1188, remotemarked.refusesMarked):
      # Unscoped vault route (which would permit marked store/fetch/exchange) is refused
      # with INVALID_PARAMS; scoping access strictly to unmarked `peek` succeeds!
      let vEstMarked =
        establishOn(addr remRc, "req-vault-marked", vaultRoot, Opt.some(vaultProv))
      check vEstMarked.code == ecInvalidParams

      let vaultSelected = selectContract(
        ModuleBinding(module: VaultModule, primary: Opt.some(vaultSet.primary)),
        vaultRoot,
        vaultSet.context,
      ).get
      let vaultPeekRoot = @(vaultSelected.methodRoot("peek").get)
      let vEstPeek = establishOn(
        addr remRc,
        "req-vault-peek",
        vaultRoot,
        Opt.some(vaultProv),
        access = LogosNSRuntimeControlRouteAccess(methods: Opt.some(@[vaultPeekRoot])),
      )
      must vEstPeek.code == ecOk, $vEstPeek.code & " " & vEstPeek.msg
      var vh: LogosRouteHandle
      let vMat = materializeOn(
        addr remRc, vEstPeek.resp.routes[0].route, vaultRoot, vaultSchemaBytes, vh
      )
      must vMat.code == ecOk, $vMat.code & " " & vMat.msg
      defer:
        vh.vtable.release(addr vh)

      let peekR =
        callRoute(addr vh, "peek", encode(VaultPeekRequest(slot: 0'u32)).tryGet)
      check peekR.code == ecOk

      let storeR = callRoute(
        addr vh,
        "store",
        encode(
          VaultStoreRequest(
            slot: 0'u32, secret: @[byte 1, 2, 3, 4], note: Opt.some("secret-test")
          )
        ).tryGet,
      )
      check storeR.code != ecOk

      # Trigger an RC inventory event on exported meter (stop -> start) and verify delivery
      let stopM = rcCall(
        rcB,
        "stop_module",
        encode(LogosNSRuntimeControlStopModuleRequest(module: MeterModule)).tryGet,
      )
      check stopM.code == ecOk
      check waitUntil(
        proc(): bool =
          withLock rcEvCap.lock:
            result = rcEvCap.count >= 1
      )
      check ErrorCode(remRc.vtable.unsubscribe(addr remRc, rcSubId).code) == ecOk

    test "[G125 (b)] [G1000] a leg Hello refused after the hand-over leaves the leg's descriptor to the transport I/O thread (Fable's Track A finding 1)":
      # The engine hands the consumer's leg end to the transport I/O thread
      # (`cmdAdoptCaller`); the source side then refuses the leg's Hello (a
      # local ticket it never issued). The I/O thread closes the descriptor;
      # the binding must not close the same number again.
      resetClients()
      let dir = caseDir("leg-refused")
      let portB = freePort()
      let keyA = writeKeyFile(dir / "a", partyA)
      let keyB = writeKeyFile(dir / "b", partyB)
      let polA = buildPolicy(@[], @[meterRoot], @[(partyB.id, portB)])
      let polB = buildPolicy(@[partyA.id], @[meterRoot])
      let cfgB = makeRuntimeConfig(
        dir / "b",
        partyB,
        buildSnapshot([partyA]),
        keyB,
        polB,
        listeners = @[cfgListener(portB)],
        withMeter = true,
      )
      let cfgA =
        makeRuntimeConfig(dir / "a", partyA, buildSnapshot([partyB]), keyA, polA)
      let (rtB, rcB) = startInProcRuntime(cfgB, withMeter = true)
      defer:
        stopAndDestroy(rtB)
      let (rtA, rcA) = startInProcRuntime(cfgA)
      defer:
        stopAndDestroy(rtA)
      check startMod(rcB, MeterModule) == ecOk
      let meterProv = providerIdOf(rcB, MeterId)
      check setExport(rcB, portB, meterProv, true) == ecOk
      var remRc: LogosRuntimeControlBinding
      let conn = connectRem(rcA, partyB.id, portB, remRc)
      must conn.code == ecOk, $conn.code & " " & conn.msg
      defer:
        remRc.vtable.release(addr remRc)
      let est =
        establishOn(addr remRc, "req-leg-refused", meterRoot, Opt.some(meterProv))
      must est.code == ecOk, $est.code & " " & est.msg
      must est.resp.routes.len == 1, "routes=" & $est.resp.routes.len

      let before = countOpenFds()
      require before > 0
      resetBindingLegClosesForTests()
      check engineOf(rtA).spoilNextTicketForTests().isOk
      var refused: LogosRouteHandle
      let bad = materializeOn(
        addr remRc, est.resp.routes[0].route, meterRoot, meterSchemaBytes, refused
      )
      checkpoint("refused materialization: " & $bad.code & " " & bad.msg)
      check bad.code == ecNotAuthorised
      check refused.vtable == nil
      # The I/O thread owned the descriptor: the binding closed none.
      check bindingLegClosesForTests() == 0
      # Both ends of the leg are gone: nothing leaked.
      check waitUntil(
        proc(): bool =
          countOpenFds() <= before
      )

      # The process goes on: a new route materializes on a fresh leg and answers.
      let est2 = establishOn(addr remRc, "req-leg-ok", meterRoot, Opt.some(meterProv))
      must est2.code == ecOk, $est2.code & " " & est2.msg
      var h: LogosRouteHandle
      let mat = materializeOn(
        addr remRc, est2.resp.routes[0].route, meterRoot, meterSchemaBytes, h
      )
      must mat.code == ecOk, $mat.code & " " & mat.msg
      defer:
        h.vtable.release(addr h)
      let r1 =
        callRoute(addr h, "read", encode(MeterReadRequest(channel: 18'u32)).tryGet)
      check r1.code == ecOk
      check bindingLegClosesForTests() == 0

  # ========================================================================================
  # Suite 3: Remote facades and 3-Runtime multi-hop continuations
  # ========================================================================================

  suite "run.remote_inproc.facades: remote facades and 3-Runtime continuations":
    test "[G125 (b)] [G355] [G356] configured started remote facade and 3-Runtime A -> B -> C continuation":
      resetClients()
      # [IMPL; G797, G1200] as the remote pair: each Runtime's configuration
      # sets the refresh cap and the open timeout (`facadeBounds`)
      let dir = caseDir("facades-cont")
      let portB = freePort()
      let portC = freePort()
      let keyA = writeKeyFile(dir / "a", partyA)
      let keyB = writeKeyFile(dir / "b", partyB)
      let keyC = writeKeyFile(dir / "c", partyC)

      let snapA = buildSnapshot([partyB, partyC])
      let snapB = buildSnapshot([partyA, partyC])
      let snapC = buildSnapshot([partyA, partyB])

      let polA =
        buildPolicy(@[], @[meterRoot], @[(partyB.id, portB), (partyC.id, portC)])
      let polB = buildPolicy(@[partyA.id], @[meterRoot], @[(partyC.id, portC)])
      let polC = buildPolicy(@[partyA.id, partyB.id], @[meterRoot])

      # C: starts and exports meter-1
      let cfgC = makeRuntimeConfig(
        dir / "c",
        partyC,
        snapC,
        keyC,
        polC,
        listeners = @[cfgListener(portC)],
        withMeter = true,
        facadeBounds = true,
      )
      let (rtC, rcC) = startInProcRuntime(cfgC, withMeter = true)
      defer:
        stopAndDestroy(rtC)
      check startMod(rcC, MeterModule) == ecOk
      let cMeterProv = providerIdOf(rcC, MeterId)
      check setExport(rcC, portC, cMeterProv, true) == ecOk

      # B: runs a configured `started: true` facade `fac-meter-c` pointing to C's meter-1,
      # and exports `fac-meter-c` on B's listener so A gets a continuation to C!
      let facToC = LcnAppRemoteFacade(
        provider: "fac-meter-c",
        module: MeterModule,
        primary_contract: SchemaCommitment(schema_root: @meterRoot),
        target: LcnAppRemoteFacadeTarget(
          runtime_instance_id: partyC.id,
          address: cfgTlsAddr(portC),
          provider: Opt.some(cMeterProv),
        ),
        started: Opt.some(true),
      )
      let cfgB = makeRuntimeConfig(
        dir / "b",
        partyB,
        snapB,
        keyB,
        polB,
        listeners = @[cfgListener(portB)],
        exports = @[cfgExport(portB, "fac-meter-c")],
        facades = @[facToC],
        maxHops = Opt.some(4'u8),
        facadeBounds = true,
      )

      # A: also has a local configured facade `fac-via-b` pointing to B's exported `fac-meter-c`
      let facViaB = LcnAppRemoteFacade(
        provider: "fac-via-b",
        module: MeterModule,
        primary_contract: SchemaCommitment(schema_root: @meterRoot),
        target: LcnAppRemoteFacadeTarget(
          runtime_instance_id: partyB.id,
          address: cfgTlsAddr(portB),
          provider: Opt.some("fac-meter-c"),
        ),
        started: Opt.some(true),
      )
      let cfgA = makeRuntimeConfig(
        dir / "a",
        partyA,
        snapA,
        keyA,
        polA,
        facades = @[facViaB],
        maxHops = Opt.some(4'u8),
        facadeBounds = true,
      )

      let (rtB, rcB) = startInProcRuntime(cfgB)
      defer:
        stopAndDestroy(rtB)

      let (rtA, rcA) = startInProcRuntime(cfgA)
      defer:
        stopAndDestroy(rtA)

      # 1) Direct facade call from B -> C via B's local RC
      block:
        let estB = establishOn(rcB, "b-to-c", meterRoot, Opt.some("fac-meter-c"))
        require estB.code == ecOk
        require estB.resp.routes.len == 1
        var hB: LogosRouteHandle
        require materializeOn(
          rcB, estB.resp.routes[0].route, meterRoot, meterSchemaBytes, hB
        ).code == ecOk
        defer:
          hB.vtable.release(addr hB)
        let r =
          callRoute(addr hB, "read", encode(MeterReadRequest(channel: 18'u32)).tryGet)
        require r.code == ecOk
        check MeterReadResponse.decode(r.bytes).tryGet.reading.label ==
          Opt.some(partyB.id)

      # 2) Multi-hop continuation: A establishes to its local facade `fac-via-b`, which
      #    receives B's continuation to C and resolves it transparently to C!
      block:
        let estA = establishOn(rcA, "a-via-b-to-c", meterRoot, Opt.some("fac-via-b"))
        require estA.code == ecOk
        require estA.resp.routes.len == 1
        check estA.resp.continuations.len == 0
        var hA: LogosRouteHandle
        require materializeOn(
          rcA, estA.resp.routes[0].route, meterRoot, meterSchemaBytes, hA
        ).code == ecOk
        defer:
          hA.vtable.release(addr hA)
        let r =
          callRoute(addr hA, "read", encode(MeterReadRequest(channel: 18'u32)).tryGet)
        require r.code == ecOk
        check MeterReadResponse.decode(r.bytes).tryGet.reading.label ==
          Opt.some(partyA.id)

  # ========================================================================================
  # Suite 3b: The remote timeouts an in-process Runtime's configuration sets (G1200)
  # ========================================================================================

  proc withTimeouts(
      c: LcnAppConfig,
      refreshMs = Opt.none(uint32),
      handshakeMs = Opt.none(uint32),
      openMs = Opt.none(uint32),
  ): LcnAppConfig =
    ## `c` with the given `remote` timeouts set; the others stay absent.
    result = c
    var rem = result.remote.get
    rem.facade_refresh_timeout_ms = refreshMs
    rem.handshake_timeout_ms = handshakeMs
    rem.open_timeout_ms = openMs
    result.remote = Opt.some(rem)

  proc closedAfterMs(port: uint16, limitMs: int): int =
    ## [G1200] A loopback TCP connection to `port` that sends nothing: the
    ## milliseconds until the peer ends it, or -1 when it is still open after
    ## `limitMs`.
    let fd = socket(posix.AF_INET, posix.SOCK_STREAM, 0)
    doAssert fd.cint >= 0
    defer:
      discard posix.close(fd)
    var sa: Sockaddr_in
    sa.sin_family = TSa_Family(posix.AF_INET)
    sa.sin_port = posix.htons(port)
    sa.sin_addr.s_addr = posix.htonl(0x7f000001'u32)
    doAssert posix.connect(fd, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa))) == 0
    var tv: Timeval
    tv.tv_sec = posix.Time(limitMs div 1000)
    tv.tv_usec = typeof(tv.tv_usec)((limitMs mod 1000) * 1000)
    doAssert setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, addr tv, SockLen(sizeof(tv))) == 0
    let t0 = getMonoTime()
    var buf: array[256, byte]
    while true:
      let n = recv(fd, addr buf[0], buf.len, 0)
      if n > 0:
        continue
      if n < 0:
        let e = errno
        if e == EINTR:
          continue
        if e == EAGAIN or e == EWOULDBLOCK:
          return -1
      # the end of the stream, or a reset
      return int((getMonoTime() - t0).inMilliseconds)

  suite "run.remote_inproc.bounds: the remote timeouts of an in-process Runtime's configuration (G1200)":
    test "[IMPL-DECISION G1200] remote.handshake_timeout_ms reaches the in-process dial: a peer that never answers the TLS handshake ends connect_remote at the configured 1000 ms, and the answer names it":
      resetClients()
      let dir = caseDir("g1200-handshake")
      let silent = silentListener()
      defer:
        discard posix.close(silent.fd)
      let keyA = writeKeyFile(dir / "a", partyA)
      let polA = buildPolicy(@[], @[meterRoot], @[(partyB.id, silent.port)])
      let cfgA = makeRuntimeConfig(
          dir / "a", partyA, buildSnapshot([partyB]), keyA, polA
        )
        .withTimeouts(handshakeMs = Opt.some(1_000'u32))
      let (rtA, rcA) = startInProcRuntime(cfgA)
      defer:
        stopAndDestroy(rtA)
      var remRc: LogosRuntimeControlBinding
      let t0 = getMonoTime()
      let conn = connectRem(rcA, partyB.id, silent.port, remRc)
      let ms = (getMonoTime() - t0).inMilliseconds
      checkpoint(
        "connect_remote to a silent peer: " & $conn.code & " " & conn.msg & " after " &
          $ms & " ms"
      )
      echo "  connect_remote to a silent peer answered after ", ms, " ms"
      check conn.code == ecTransport
      # the configured value, not the 10 s default
      check "1000 ms" in conn.msg

    test "[IMPL-DECISION G1200] remote.open_timeout_ms reaches the Runtime's source: with the handshake at its 10 s default, an open whose peer never answers ends at the configured 1000 ms as the open's own timeout":
      resetClients()
      let dir = caseDir("g1200-open")
      let silent = silentListener()
      defer:
        discard posix.close(silent.fd)
      let keyA = writeKeyFile(dir / "a", partyA)
      let polA = buildPolicy(@[], @[meterRoot], @[(partyB.id, silent.port)])
      let cfgA = makeRuntimeConfig(
          dir / "a", partyA, buildSnapshot([partyB]), keyA, polA
        )
        .withTimeouts(openMs = Opt.some(1_000'u32))
      let (rtA, rcA) = startInProcRuntime(cfgA)
      defer:
        stopAndDestroy(rtA)
      var remRc: LogosRuntimeControlBinding
      let t0 = getMonoTime()
      let conn = connectRem(rcA, partyB.id, silent.port, remRc)
      let ms = (getMonoTime() - t0).inMilliseconds
      checkpoint(
        "connect_remote to a silent peer: " & $conn.code & " " & conn.msg & " after " &
          $ms & " ms"
      )
      echo "  connect_remote's open answered after ", ms, " ms"
      check conn.code == ecTransport
      # the open's deadline (remotesrc's `tickDeadlines`), not the handshake's
      check conn.msg == "timed out opening remote connection"

    test "[IMPL-DECISION G1200] remote.handshake_timeout_ms reaches the in-process listener: a connection that never starts its TLS handshake is ended at the configured 1000 ms, not at the 10 s default":
      resetClients()
      let dir = caseDir("g1200-listener")
      let portB = freePort()
      let keyB = writeKeyFile(dir / "b", partyB)
      let polB = buildPolicy(@[partyA.id], @[meterRoot])
      let cfgB = makeRuntimeConfig(
          dir / "b",
          partyB,
          buildSnapshot([partyA]),
          keyB,
          polB,
          listeners = @[cfgListener(portB)],
        )
        .withTimeouts(handshakeMs = Opt.some(1_000'u32))
      let (rtB, _) = startInProcRuntime(cfgB)
      defer:
        stopAndDestroy(rtB)
      let ms = closedAfterMs(portB, 10_000)
      checkpoint("a silent connection to the listener ended after " & $ms & " ms")
      echo "  the listener ended a silent connection after ", ms, " ms"
      # -1: still open at 10 s, the default's bound
      check ms >= 0
      check ms < 5_000

    test "[IMPL-DECISION G1353] remote.keep_alive_idle_ms, remote.keep_alive_interval_ms, remote.keep_alive_probes and remote.unacknowledged_ms reach the sockets of the in-process Open Admission listener":
      resetClients()
      let dir = caseDir("silent-peer")
      let portB = freePort()
      let keyB = writeKeyFile(dir / "b", partyB)
      var listener = cfgListener(portB)
      listener.address.arm_lcn_Rt_tls_tcp_runtime_address.profile = TlsOpenTcpProfile
      var cfgB = makeRuntimeConfig(
        dir / "b",
        partyB,
        buildSnapshot([partyA]),
        keyB,
        buildPolicy(@[partyA.id], @[meterRoot]),
        listeners = @[listener],
      )
      var rem = cfgB.remote.get
      rem.keep_alive_idle_ms = Opt.some(21_000'u32)
      rem.keep_alive_interval_ms = Opt.some(7_000'u32)
      rem.keep_alive_probes = Opt.some(4'u32)
      rem.unacknowledged_ms = Opt.some(44_000'u32)
      cfgB.remote = Opt.some(rem)
      let (rtB, _) = startInProcRuntime(cfgB)
      defer:
        stopAndDestroy(rtB)
      let ctx = newOpenClientTlsContext().tryGet
      defer:
        ctx.free()
      var dialled = fastConfig()
      dialled.alpn = TlsOpenTcpProfile
      dialled.firstFrameLimit = OpenFirstFrameLimit
      let s = (
        waitFor connect(
          TlsTcpAddress(host: "127.0.0.1", port: portB, profile: TlsOpenTcpProfile),
          ctx,
          expectCheck(partyB),
          nil,
          dialled,
        )
      ).tryGet
      defer:
        waitFor s.close()
      var ends = tcpEnds(portB)
      check ends.len == 2
      ends.keepItIf(it.accepted)
      let until = getMonoTime() + initDuration(seconds = 5 * Slow)
      while not timesOf(ends[0].fd).on and getMonoTime() < until:
        sleep(10) # the listener's thread sets them once the handshake is done
      check timesOf(ends[0].fd) == (true, 21, 7, 4, 0)

    test "[IMPL-DECISION G797] [IMPL-DECISION G1200] remote.facade_refresh_timeout_ms reaches a facade's refresh: at the default 30 s freshness, a call its Runtime Control peer takes and never answers ends at the configured 500 ms, well before the 5 s default":
      when deviceTarget:
        skipWithout "the scripted Runtime Control target, which is built for the host only"
      else:
        resetClients()
        let dir = caseDir("g1200-refresh")
        let st = startScriptedTarget(
          ScriptConfig(
            server: partyB, client: partyA, mode: ScriptMode.smUnresponsiveRc
          )
        )
        defer:
          stopScriptedTarget(st)
        let keyA = writeKeyFile(dir / "a", partyA)
        let polA = buildPolicy(@[], @[meterRoot], @[(partyB.id, st.port)])
        let fac = LcnAppRemoteFacade(
          provider: "fac-unresp",
          module: MeterModule,
          primary_contract: SchemaCommitment(schema_root: @meterRoot),
          target: LcnAppRemoteFacadeTarget(
            runtime_instance_id: partyB.id,
            address: cfgTlsAddr(st.port),
            provider: Opt.some("p-unresp"),
          ),
          started: Opt.some(true),
        )
        let cfgA = makeRuntimeConfig(
            dir / "a", partyA, buildSnapshot([partyB]), keyA, polA, facades = @[fac]
          )
          .withTimeouts(refreshMs = Opt.some(500'u32))
        let (rtA, rcA) = startInProcRuntime(cfgA)
        defer:
          stopAndDestroy(rtA)
        let t0 = getMonoTime()
        let est = establishOn(rcA, "k-unresp", meterRoot, Opt.some("fac-unresp"))
        let tEnd = getMonoTime()
        let ms = (tEnd - t0).inMilliseconds
        # the unanswered call alone, from its Request's arrival at the target to
        # the answer: the connect and the Hello before it are not the cap's, and
        # a sanitized build on a loaded host can take seconds for them
        let tReq = st.firstRequestTicks.load
        let callMs = (tEnd.ticks - tReq) div 1_000_000
        checkpoint(
          "establish through the unanswered facade: " & $est.code & " " & est.msg &
            " after " & $ms & " ms, its call " & $callMs & " ms"
        )
        echo "  the facade's refresh answered after ",
          ms, " ms, its call after ", callMs, " ms"
        check est.code == ecNotReady
        # the unanswered call's own deadline (`callSyncTimed`), not a refused
        # dial, which is NOT_READY too
        check est.msg == "timed out waiting for remote Runtime Control response"
        check tReq > 0
        # 500 ms configured; at the 5 s default the call alone takes 5 s
        check callMs < 2_500

  # ========================================================================================
  # Suite 4: Durable trust-mark continuity & exposure persistence (A-C1, G408, G412 Q4)
  # ========================================================================================

  suite "run.remote_inproc.persist: trust-mark rollback/conflict and exposure durability (A-C1)":
    test "[G125 (b)] [G408] [A-C1] rejects snapshot rollback, rejects same-revision conflict, and synthesizes conflicting enrollment":
      resetClients()
      let dir = caseDir("persist-trust")
      let bDir = dir / "b"
      let aDir = dir / "a"
      let portB = freePort()
      let keyB = writeKeyFile(bDir, partyB)
      let keyA = writeKeyFile(aDir, partyA)
      let polB = buildPolicy(@[partyA.id], @[meterRoot])
      let polA = buildPolicy(@[], @[meterRoot], @[(partyB.id, portB)])

      # 1) First start of B at snapshot revision 2 (enrolling partyA at recRev 2)
      let snapRev2 = buildSnapshot([partyA], snapshotRev = 2'u64, recRev = 2'u64)
      block:
        let cfg = makeRuntimeConfig(
          bDir, partyB, snapRev2, keyB, polB, listeners = @[cfgListener(portB)]
        )
        let (rt, _) = startInProcRuntime(cfg)
        check fileExists(bDir / "store" / RemoteTrustMarkName)
        stopAndDestroy(rt)

      # 2) Restart B with older snapshot revision 1 -> REJECTED!
      block:
        let snapRev1 = buildSnapshot([partyA], snapshotRev = 1'u64, recRev = 1'u64)
        let cfg = makeRuntimeConfig(bDir, partyB, snapRev1, keyB, polB)
        var rt: ptr LogosRuntimeHandle
        require createRaw(cfg, rt).code == ecOk
        require registerBinding(rt, "client", clientStaticSymbols()) == ecOk
        let sr = runtimeStart(rt)
        check sr.ec == ecInvalidParams
        stopAndDestroy(rt)

      # 3) Restart B with SAME snapshot revision 2 but conflicting content -> REJECTED!
      block:
        let snapRev2Conflict =
          buildSnapshot([partyC], snapshotRev = 2'u64, recRev = 2'u64)
        let cfg = makeRuntimeConfig(bDir, partyB, snapRev2Conflict, keyB, polB)
        var rt: ptr LogosRuntimeHandle
        require createRaw(cfg, rt).code == ecOk
        require registerBinding(rt, "client", clientStaticSymbols()) == ecOk
        let sr = runtimeStart(rt)
        check sr.ec == ecInvalidParams
        stopAndDestroy(rt)

      # 4) Restart B with HIGHER snapshot revision 3 carrying conflicting SPKI for partyA
      #    at partyA's SAME retained recRev 2 -> synthesizes `conflicting` status so A's TLS
      #    handshake is REJECTED!
      let snapRev3ConflictRec = buildSnapshot(
        [partyA], snapshotRev = 3'u64, recRev = 2'u64, overrideKeys = @[partyC.spki]
      )
      block:
        let cfgB = makeRuntimeConfig(
          bDir,
          partyB,
          snapRev3ConflictRec,
          keyB,
          polB,
          listeners = @[cfgListener(portB)],
        )
        let (rtB, _) = startInProcRuntime(cfgB)
        defer:
          stopAndDestroy(rtB)
        let cfgA = makeRuntimeConfig(aDir, partyA, buildSnapshot([partyB]), keyA, polA)
        let (rtA, rcA) = startInProcRuntime(cfgA)
        defer:
          stopAndDestroy(rtA)
        var remRc: LogosRuntimeControlBinding
        let conn = connectRem(rcA, partyB.id, portB, remRc)
        check conn.code == ecTransport

      # 5) Restart B a 2nd time with the SAME `snapRev3ConflictRec` (idempotent restart
      #    after synthesized `conflicting` record: must start cleanly and still reject A!)
      block:
        let cfgB = makeRuntimeConfig(
          bDir,
          partyB,
          snapRev3ConflictRec,
          keyB,
          polB,
          listeners = @[cfgListener(portB)],
        )
        let (rtB, _) = startInProcRuntime(cfgB)
        defer:
          stopAndDestroy(rtB)
        let cfgA = makeRuntimeConfig(aDir, partyA, buildSnapshot([partyB]), keyA, polA)
        let (rtA, rcA) = startInProcRuntime(cfgA)
        defer:
          stopAndDestroy(rtA)
        var remRc: LogosRuntimeControlBinding
        let conn = connectRem(rcA, partyB.id, portB, remRc)
        check conn.code == ecTransport

      # 6) Restart B keeping `snapshotRev = 3` (unchanged anchor-set revision) while
      #    bumping partyA's enrollment to `recRev = 3` (Active with partyA.spki):
      #    independent enrollment revision advances and A's TLS handshake succeeds!
      block:
        let snapRev3Resolved =
          buildSnapshot([partyA], snapshotRev = 3'u64, recRev = 3'u64)
        let cfgB = makeRuntimeConfig(
          bDir, partyB, snapRev3Resolved, keyB, polB, listeners = @[cfgListener(portB)]
        )
        let (rtB, _) = startInProcRuntime(cfgB)
        defer:
          stopAndDestroy(rtB)
        let cfgA = makeRuntimeConfig(aDir, partyA, buildSnapshot([partyB]), keyA, polA)
        let (rtA, rcA) = startInProcRuntime(cfgA)
        defer:
          stopAndDestroy(rtA)
        var remRc: LogosRuntimeControlBinding
        let conn = connectRem(rcA, partyB.id, portB, remRc)
        check conn.code == ecOk
        if conn.code == ecOk:
          remRc.vtable.release(addr remRc)

    test "[G125 (b)] [G412] [A-C1] remote-exposure.cbor persists listener and export disables across Runtime restarts":
      resetClients()
      let dir = caseDir("persist-exp")
      let bDir = dir / "b"
      let aDir = dir / "a"
      let portB = freePort()
      let keyB = writeKeyFile(bDir, partyB)
      let keyA = writeKeyFile(aDir, partyA)
      let polB = buildPolicy(@[partyA.id], @[meterRoot])
      let polA = buildPolicy(@[], @[meterRoot], @[(partyB.id, portB)])
      let rcBAddr = rcTlsAddr(portB)

      var meterProv = ""

      proc bCfg(withExport = false): LcnAppConfig =
        makeRuntimeConfig(
          bDir,
          partyB,
          buildSnapshot([partyA]),
          keyB,
          polB,
          listeners = @[cfgListener(portB)],
          exports = (if withExport: @[cfgExport(portB, meterProv)] else: @[]),
          withMeter = true,
        )

      # 1) Start B, discover meter's persisted provider id, and disable listener via Runtime Control
      block:
        let (rtB, rcB) = startInProcRuntime(bCfg(), withMeter = true)
        defer:
          stopAndDestroy(rtB)
        check startMod(rcB, MeterModule) == ecOk
        meterProv = providerIdOf(rcB, MeterId)
        let dis = rcCall(
          rcB,
          "set_remote_listener",
          encode(
            LogosNSRuntimeControlSetRemoteListenerRequest(
              listener: LogosNSRuntimeControlRemoteListenerRecord(
                address: rcBAddr, enabled: false, runtime_control_enabled: true
              )
            )
          ).tryGet,
        )
        check dis.code == ecOk
        check fileExists(bDir / "store" / RemoteExposureName)

      # 2) Restart B with SAME config (config still has enabled: true) -> listener stays disabled!
      block:
        let (rtB, rcB) = startInProcRuntime(bCfg(withExport = true), withMeter = true)
        defer:
          stopAndDestroy(rtB)
        let lrl = rcCall(
          rcB,
          "list_remote_listeners",
          encode(LogosNSRuntimeControlListRemoteListenersRequest()).tryGet,
        )
        require lrl.code == ecOk
        let resp =
          LogosNSRuntimeControlListRemoteListenersResponse.decode(lrl.bytes).tryGet
        require resp.listeners.len == 1
        check not resp.listeners[0].enabled
        # [G1008] Nothing listens: a connection is refused, not only the listing
        # changed.
        block:
          let (rtA, rcA) = startInProcRuntime(
            makeRuntimeConfig(aDir, partyA, buildSnapshot([partyB]), keyA, polA)
          )
          defer:
            stopAndDestroy(rtA)
          var remRc: LogosRuntimeControlBinding
          let refused = connectRem(rcA, partyB.id, portB, remRc)
          checkpoint(
            "connect to the disabled listener: " & $refused.code & " " & refused.msg
          )
          check refused.code == ecTransport
          if refused.code == ecOk:
            remRc.vtable.release(addr remRc)

        # Re-enable listener, then disable meter export
        check rcCall(
          rcB,
          "set_remote_listener",
          encode(
            LogosNSRuntimeControlSetRemoteListenerRequest(
              listener: LogosNSRuntimeControlRemoteListenerRecord(
                address: rcBAddr, enabled: true, runtime_control_enabled: true
              )
            )
          ).tryGet,
        ).code == ecOk
        check setExport(rcB, portB, meterProv, false) == ecOk

      # 3) Restart B again -> listener IS enabled, meter export STAYS disabled!
      block:
        let (rtB, rcB) = startInProcRuntime(bCfg(withExport = true), withMeter = true)
        defer:
          stopAndDestroy(rtB)
        check startMod(rcB, MeterModule) == ecOk
        let (rtA, rcA) = startInProcRuntime(
          makeRuntimeConfig(aDir, partyA, buildSnapshot([partyB]), keyA, polA)
        )
        defer:
          stopAndDestroy(rtA)
        var remRc: LogosRuntimeControlBinding
        require connectRem(rcA, partyB.id, portB, remRc).code == ecOk
        defer:
          remRc.vtable.release(addr remRc)
        # Exported meter was durably disabled, so A sees zero exported providers and cannot establish a route!
        let lm = rcCall(
          addr remRc,
          "list_modules",
          encode(LogosNSRuntimeControlListModulesRequest()).tryGet,
        )
        must lm.code == ecOk, $lm.code & " " & lm.msg
        let lmResp = LogosNSRuntimeControlListModulesResponse.decode(lm.bytes).tryGet
        var exportedProvs: seq[string]
        for m in lmResp.modules:
          if m.provider.isSome:
            exportedProvs.add(m.provider.get.provider)
        check exportedProvs.len == 0
        check establishOn(
          addr remRc, "after-exp-disable", meterRoot, Opt.some(meterProv)
        ).code != ecOk

    test "[G125 (b)] [G1002] a missing trust mark is a first start only in a new store, else refused until trust_reestablish_revision names the snapshot's revision (Fable's Track A finding 3)":
      resetClients()
      let dir = caseDir("persist-missing-mark")
      let bDir = dir / "b"
      let storeDir = bDir / "store"
      let markPath = storeDir / RemoteTrustMarkName
      let keyB = writeKeyFile(bDir, partyB)
      let polB = buildPolicy(@[partyA.id], @[meterRoot])
      let snap1 = buildSnapshot([partyA], snapshotRev = 1'u64, recRev = 1'u64)
      let snap2 = buildSnapshot([partyA], snapshotRev = 2'u64, recRev = 2'u64)

      proc withReestablish(c: LcnAppConfig, rev: uint64): LcnAppConfig =
        result = c
        var rem = result.remote.get
        var ip = rem.in_process.get
        ip.trust_reestablish_revision = Opt.some(rev)
        rem.in_process = Opt.some(ip)
        result.remote = Opt.some(rem)

      proc startRaw(
          c: LcnAppConfig, hook: BeforeStoreLockHook = nil
      ): tuple[code: ErrorCode, msg: string] =
        var rt: ptr LogosRuntimeHandle
        doAssert createRaw(c, rt).code == ecOk
        doAssert registerBinding(rt, "client", clientStaticSymbols()) == ecOk
        if hook != nil:
          setBeforeStoreLockForTests(rt, hook)
        let sr = runtimeStart(rt)
        result = (sr.ec, (if sr.message == nil: "" else: $sr.message))
        stopAndDestroy(rt)

      proc plantForeign(storeDir: string) {.nimcall, gcsafe, raises: [].} =
        # Another writer of the store, between the first plan and the lock.
        try:
          createDir(storeDir)
          discard chmod(cstring(storeDir), Mode(0o700))
          writeFile(storeDir / "foreign.cbor", "x")
        except CatchableError:
          discard

      # 1) A new store: the first start writes the mark.
      block:
        let (rt, _) =
          startInProcRuntime(makeRuntimeConfig(bDir, partyB, snap2, keyB, polB))
        stopAndDestroy(rt)
      check fileExists(markPath)

      # 2) The mark deleted from a store that is not new: refused, nothing written.
      removeFile(markPath)
      let lost = startRaw(makeRuntimeConfig(bDir, partyB, snap2, keyB, polB))
      checkpoint("lost mark: " & $lost.code & " " & lost.msg)
      check lost.code == ecInvalidParams
      check "is missing from a store that is not new" in lost.msg
      check "trust_reestablish_revision to its revision 2" in lost.msg
      check not fileExists(markPath)

      # 3) The field names revision 2, but an older snapshot (revision 1) is
      #    offered: refused, so a deleted mark cannot let an older snapshot in.
      let older = startRaw(
        makeRuntimeConfig(bDir, partyB, snap1, keyB, polB).withReestablish(2'u64)
      )
      checkpoint("older snapshot: " & $older.code & " " & older.msg)
      check older.code == ecInvalidParams
      check "trust_reestablish_revision is 2 but the snapshot's revision is 1" in
        older.msg
      check not fileExists(markPath)

      # 4) The field names the snapshot's revision: re-established, mark written.
      block:
        let (rt, _) = startInProcRuntime(
          makeRuntimeConfig(bDir, partyB, snap2, keyB, polB).withReestablish(2'u64)
        )
        stopAndDestroy(rt)
      check fileExists(markPath)
      let markAfter = readFile(markPath)

      # 4b) The field left set while the mark exists: refused, the mark kept.
      #     The field re-establishes a lost mark only, so a later loss cannot
      #     reuse it for another snapshot of that revision (G1005).
      let leftSet = startRaw(
        makeRuntimeConfig(bDir, partyB, snap2, keyB, polB).withReestablish(2'u64)
      )
      checkpoint("field left set: " & $leftSet.code & " " & leftSet.msg)
      check leftSet.code == ecInvalidParams
      check "trust_reestablish_revision is set but" in leftSet.msg
      check "re-establishes a lost mark only" in leftSet.msg
      check readFile(markPath) == markAfter

      # 5) The field removed: the mark rules apply again (revision 1 is a rollback).
      let rollback = startRaw(makeRuntimeConfig(bDir, partyB, snap1, keyB, polB))
      check rollback.code == ecInvalidParams
      check "rollback" in rollback.msg

      # 6) The whole store deleted is a new store: what option (a) accepts.
      removeDir(storeDir)
      block:
        let (rt, _) =
          startInProcRuntime(makeRuntimeConfig(bDir, partyB, snap1, keyB, polB))
        stopAndDestroy(rt)
      check fileExists(markPath)

      # 7) Judged under the store lock: the store looks new at the first plan,
      #    but another writer fills it before the lock. Refused.
      removeDir(storeDir)
      let raced =
        startRaw(makeRuntimeConfig(bDir, partyB, snap2, keyB, polB), plantForeign)
      checkpoint("raced: " & $raced.code & " " & raced.msg)
      check raced.code == ecInvalidParams
      check "is missing from a store that is not new" in raced.msg
      check not fileExists(markPath)

  # ========================================================================================
  # Suite 5: An app without a key and a certificate (DECISIONS G1540)
  # ========================================================================================

  proc withoutCredential(c: LcnAppConfig): LcnAppConfig =
    result = c
    result.remote.get.in_process = Opt.some(LcnAppRemoteInProcess())

  proc openAddr(port: uint16): LcnRtRemoteListenerAddress =
    result = cfgTlsAddr(port)
    result.arm_lcn_Rt_tls_tcp_runtime_address.profile = TlsOpenTcpProfile

  proc openAnd(open, mutual: openArray[Party], snapshotRev = 1'u64): seq[byte] =
    ## A trust snapshot: `open` trusted as targets under Open Admission, `mutual`
    ## enrolled.
    var
      anchors: seq[LcnRchAnchor]
      records: seq[LcnRchRecord]
      seen: seq[string]
    proc add(p: Party, profile: Opt[string]) =
      if p.anchorId notin seen:
        seen.add(p.anchorId)
        anchors.add(LcnRchAnchor(id: p.anchorId, certificate: p.cert))
      records.add(
        LcnRchRecord(
          runtime_instance_id: p.id,
          profile: profile,
          revision: 1,
          status: LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Active),
          anchor: Opt.some(p.anchorId),
          keys: @[p.spki],
        )
      )

    for p in open:
      add(p, Opt.some(TlsOpenTcpProfile))
    for p in mutual:
      add(p, Opt.none(string))
    LcnRchMessage(
      kind: LcnRchMessageKind.lcn_Rch_snapshot,
      arm_lcn_Rch_snapshot:
        LcnRchSnapshot(revision: snapshotRev, anchors: anchors, records: records),
    ).encode.tryGet

  proc apOpen(port: uint16): LcnApRemoteAddress =
    LcnApRemoteAddress(
      kind: LcnApRemoteAddressKind.Tls_tcp,
      arm_Tls_tcp: LcnApRemoteAddressARTlsTcpMap(
        profile: TlsOpenTcpProfile, host: "127.0.0.1", port: port
      ),
    )

  proc withRule(p: LcnAuthorityPolicy, r: LcnApRule): LcnAuthorityPolicy =
    result = p
    result.rules.add(r)
    sortRules(result.rules)

  proc allow(subject: LcnApSubject, scopes: seq[LcnApScope]): LcnApRule =
    var sorted = scopes
    sortScopes(sorted)
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(subject: subject, scopes: sorted),
    )

  type PublicProvider = object
    ## Runtime B: its meter for everyone at `open` (Runtime Control) and `legs`, and
    ## for the enrolled at `mutual`.
    rt: ptr LogosRuntimeHandle
    rc: ptr LogosRuntimeControlBinding
    open, legs, mutual: uint16
    provider: string

  proc publicProvider(dir: string): PublicProvider =
    result = PublicProvider(open: freePort(), legs: freePort(), mutual: freePort())
    let
      base = buildPolicy(@[partyA.id], @[meterRoot])
      cfg = makeRuntimeConfig(
        dir,
        partyB,
        buildSnapshot([partyA]),
        writeKeyFile(dir, partyB),
        base,
        listeners = @[
          LcnRcRemoteListenerRecord(
            address: openAddr(result.open), enabled: true, runtime_control_enabled: true
          ),
          LcnRcRemoteListenerRecord(
            address: openAddr(result.legs),
            enabled: true,
            runtime_control_enabled: false,
          ),
          cfgListener(result.mutual),
        ],
        withMeter = true,
      )
    (result.rt, result.rc) =
      startInProcRuntime(cfg, withMeter = true, meterTakesAll = true)
    doAssert startMod(result.rc, MeterModule) == ecOk
    result.provider = providerIdOf(result.rc, MeterId)
    doAssert setExport(result.rc, result.mutual, result.provider, true) == ecOk
    var at = rcTlsAddr(result.legs)
    at.arm_logos_NS_runtime_Tls_tcp_runtime_address.profile = TlsOpenTcpProfile
    let exported = rcCall(
      result.rc,
      "set_provider_export",
      encode(
        LogosNSRuntimeControlSetProviderExportRequest(
          `export`: LogosNSRuntimeControlProviderExportRecord(
            listener: at,
            provider: LogosNSRuntimeModuleProviderAddress(provider: result.provider),
            enabled: true,
          )
        )
      ).tryGet,
    )
    doAssert exported.code == ecOk, exported.msg
    let
      everyone = LcnApSubject(admission: Opt.some(true))
      policy = base.withRule(
        allow(
          everyone,
          @[
            LcnApScope(
              kind: LcnApScopeKind.lcn_Ap_admission,
              arm_lcn_Ap_admission: LcnApAdmission(
                `export`: LcnApExportReference(
                  listener: apOpen(result.legs), provider: result.provider
                ),
                validity_ms: Opt.some(600_000'u64),
              ),
            ),
            LcnApScope(
              kind: LcnApScopeKind.lcn_Ap_runtime_control,
              arm_lcn_Ap_runtime_control: LcnApRuntimeControl(),
            ),
            LcnApScope(
              kind: LcnApScopeKind.lcn_Ap_provider_access,
              arm_lcn_Ap_provider_access: LcnApProviderAccess(
                contract: contractComm(meterRoot), actions: allProviderActions()
              ),
            ),
          ],
        )
      )
    discard runtimeReplacePolicy(result.rt, encode(policy).tryGet).tryGet

  proc mayUse(b: PublicProvider): LcnAuthorityPolicy =
    ## The app's policy: both ways to B.
    buildPolicy(@[], @[meterRoot], @[(partyB.id, b.mutual)]).withRule(
      allow(
        LcnApSubject(),
        @[
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_remote_use,
            arm_lcn_Ap_remote_use: LcnApRemoteUse(
              binding: LcnApRemoteBinding(
                runtime_instance_id: partyB.id,
                address: apOpen(b.open),
                admission: Opt.some(
                  LcnApExportReference(listener: apOpen(b.legs), provider: b.provider)
                ),
              )
            ),
          )
        ],
      )
    )

  proc connectOpen(
      rc: ptr LogosRuntimeControlBinding,
      b: PublicProvider,
      outB: var LogosRuntimeControlBinding,
  ): tuple[code: ErrorCode, msg: string] =
    proc at(port: uint16): ca_types.LogosNSRuntimeRemoteListenerAddress =
      ca_types.LogosNSRuntimeRemoteListenerAddress(
        kind:
          ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
        arm_logos_NS_runtime_Tls_tcp_runtime_address: ca_types.LogosNSRuntimeTlsTcpRuntimeAddress(
          host: "127.0.0.1", port: port, profile: TlsOpenTcpProfile
        ),
      )

    let ep = ca_types.encode(
      ca_types.LogosNSCapabilityAuthorityRemoteBindingInput(
        runtime_instance_id: partyB.id,
        address: at(b.open),
        admission: Opt.some(
          ca_types.LogosNSRuntimeExportReference(
            listener: at(b.legs), provider: b.provider
          )
        ),
      )
    ).tryGet
    var root = ContractRoot(rcRoot)
    let r = rc.vtable.connectRemote(
      rc,
      cast[ptr UncheckedArray[uint8]](unsafeAddr ep[0]),
      csize_t(ep.len),
      addr root,
      addr outB,
    )
    (ErrorCode(r.code), (if r.message == nil: "" else: $r.message))

  proc readsOnce(rb: ptr LogosRuntimeControlBinding, key, provider: string): ErrorCode =
    ## A route over `rb`, its handle, and one call.
    let est = establishOn(rb, key, meterRoot, Opt.some(provider))
    if est.code != ecOk:
      return est.code
    var h: LogosRouteHandle
    let mat =
      materializeOn(rb, est.resp.routes[0].route, meterRoot, meterSchemaBytes, h)
    if mat.code != ecOk:
      echo "  materialize ", key, ": ", mat.code, " ", mat.msg
      return mat.code
    defer:
      h.vtable.release(addr h)
    callRoute(addr h, "read", encode(MeterReadRequest(channel: 1)).tryGet).code

  proc linesWith(rt: ptr LogosRuntimeHandle, part: string): int =
    for d in runtimeDiagnosticsAfter(rt, 0).entries:
      if part in $d:
        inc result

  suite "run.remote_inproc.nokey: an app that has no key and no certificate (DECISIONS G1540)":
    test "[IMPL-DECISION G1540] a key and its certificate come together or not at all; an enabled listener and a started facade are refused without them, and the error says what is missing":
      let
        dir = caseDir("nokey-config")
        key = writeKeyFile(dir, partyA)
        cert = writeCertFile(dir, partyA)
        snap = openAnd([partyB], [partyC])
        pol = buildPolicy(@[], @[meterRoot])
        facade = LcnAppRemoteFacade(
          provider: "fac-meter",
          module: MeterModule,
          primary_contract: SchemaCommitment(schema_root: @meterRoot),
          target: LcnAppRemoteFacadeTarget(
            runtime_instance_id: partyC.id, address: cfgTlsAddr(9443)
          ),
          started: Opt.some(true),
        )
      proc refusal(c: LcnAppConfig): string =
        ## Why `create` refuses `c`; "" where it does not.
        var rt: ptr LogosRuntimeHandle
        let r = createRaw(c, rt)
        if r.code == ecOk:
          check runtimeDestroy(rt).ec == ecOk
          return ""
        check r.code == ecInvalidParams
        r.msg

      proc config(
          inProc: LcnAppRemoteInProcess,
          listeners: seq[LcnRcRemoteListenerRecord] = @[],
          facades: seq[LcnAppRemoteFacade] = @[],
      ): LcnAppConfig =
        result = makeRuntimeConfig(
          dir / "a", partyA, snap, key, pol, listeners = listeners, facades = facades
        )
        result.remote.get.in_process = Opt.some(inProc)

      let
        none = LcnAppRemoteInProcess()
        whole = LcnAppRemoteInProcess(
          key_file: Opt.some(key), certificate: Opt.some(partyA.cert)
        )
      check refusal(config(none)) == ""
      check refusal(config(whole)) == ""
      # one of the two
      check "key_file requires exactly one of certificate and certificate_file" in
        refusal(config(LcnAppRemoteInProcess(key_file: Opt.some(key))))
      check "a certificate and no key_file" in
        refusal(config(LcnAppRemoteInProcess(certificate: Opt.some(partyA.cert))))
      check "a certificate and no key_file" in
        refusal(config(LcnAppRemoteInProcess(certificate_file: Opt.some(cert))))
      # what needs them
      for open in [false, true]:
        var listener = cfgListener(9443)
        if open:
          listener.address = openAddr(9443)
        let why = refusal(config(none, listeners = @[listener]))
        check "remote.listeners" in why and NeedsCredential in why
        check refusal(config(whole, listeners = @[listener])) == ""
        listener.enabled = false
        check refusal(config(none, listeners = @[listener])) == ""
      let why = refusal(config(none, facades = @[facade]))
      check "remote.facades (fac-meter)" in why and NeedsCredential in why
      check refusal(config(whole, facades = @[facade])) == ""
      var stopped = facade
      stopped.started = Opt.some(false)
      check refusal(config(none, facades = @[stopped])) == ""

    test "[SPEC TRANSPORT §8.4.3] [IMPL-DECISION G1540] without a key the app reaches a provider for everyone: connection, route, call; an enrolled target, a listener and a facade are refused, with what is missing, and nobody is contacted":
      resetClients()
      let
        dir = caseDir("nokey-live")
        b = publicProvider(dir / "b")
      defer:
        stopAndDestroy(b.rt)
      let silent = silentListener()
      defer:
        discard posix.close(silent.fd)
      var policy = b.mayUse()
      policy = policy.withRule(
        allow(
          LcnApSubject(),
          @[
            LcnApScope(
              kind: LcnApScopeKind.lcn_Ap_remote_use,
              arm_lcn_Ap_remote_use:
                LcnApRemoteUse(binding: inprocRemoteUseBinding(partyC.id, silent.port)),
            )
          ],
        )
      )
      let off = LcnRcRemoteListenerRecord(
        address: cfgTlsAddr(freePort()), enabled: false, runtime_control_enabled: false
      )
      var idle = LcnAppRemoteFacade(
        provider: "fac-meter",
        module: MeterModule,
        primary_contract: SchemaCommitment(schema_root: @meterRoot),
        target: LcnAppRemoteFacadeTarget(
          runtime_instance_id: partyC.id, address: cfgTlsAddr(silent.port)
        ),
      )
      let (rtA, rcA) = startInProcRuntime(
        makeRuntimeConfig(
          dir / "a",
          partyA,
          openAnd([partyB], [partyC]),
          "",
          policy,
          listeners = @[off],
          facades = @[idle],
        )
          .withoutCredential()
      )
      defer:
        stopAndDestroy(rtA)

      var open: LogosRuntimeControlBinding
      let conn = connectOpen(rcA, b, open)
      must conn.code == ecOk, $conn.code & " " & conn.msg
      check readsOnce(addr open, "nokey-1", b.provider) == ecOk
      open.vtable.release(addr open)

      # An enrolled Runtime, one that is not enrolled: the same answer, before the
      # trust check, and the enrolled one saw no connection.
      check posix.fcntl(silent.fd.cint, F_SETFL, O_NONBLOCK) == 0
      for (runtime, port) in [(partyC.id, silent.port), (partyB.id, b.mutual)]:
        var mutual: LogosRuntimeControlBinding
        let refused = connectRem(rcA, runtime, port, mutual)
        check refused.code == ecNotAuthorised
        check NeedsCredential in refused.msg
        check mutual.vtable == nil
      check posix.accept(silent.fd, nil, nil).cint < 0
      # One line for the operator; the second refusal is counted with it, for later.
      check waitUntil(
        proc(): bool =
          linesWith(rtA, ": no credential for consumer " & OrchId) == 1
      )

      # A listener turned on and a facade started while it runs
      let on = rcCall(
        rcA,
        "set_remote_listener",
        encode(
          LogosNSRuntimeControlSetRemoteListenerRequest(
            listener: LogosNSRuntimeControlRemoteListenerRecord(
              address: rcTlsAddr(off.address.arm_lcn_Rt_tls_tcp_runtime_address.port),
              enabled: true,
              runtime_control_enabled: true,
            )
          )
        ).tryGet,
      )
      check on.code == ecTransport
      check "a listener " & NeedsCredential in on.msg
      let started = rcCall(
        rcA,
        "start_module",
        encode(
          LogosNSRuntimeControlStartModuleRequest(
            module: MeterModule,
            provider:
              Opt.some(LogosNSRuntimeModuleProviderAddress(provider: "fac-meter")),
          )
        ).tryGet,
      )
      check started.code == ecTransport
      check "a facade " & NeedsCredential in started.msg

      # and what works still works
      let again = connectOpen(rcA, b, open)
      must again.code == ecOk, $again.code & " " & again.msg
      check readsOnce(addr open, "nokey-2", b.provider) == ecOk
      open.vtable.release(addr open)

    test "[IMPL-DECISION G1540] an app that gets a key later keeps its store and its Runtime id: the next start has both kinds of connection, and one without the key again has the first":
      resetClients()
      let
        dir = caseDir("nokey-later")
        b = publicProvider(dir / "b")
      defer:
        stopAndDestroy(b.rt)
      let
        aDir = dir / "a"
        key = writeKeyFile(dir, partyA)
        before = openAnd([partyB], [], snapshotRev = 1)
        after = openAnd([partyB], [partyB], snapshotRev = 2)
      for (round, withKey, snapshot) in [
        (1, false, before), (2, true, after), (3, false, after)
      ]:
        checkpoint("start " & $round)
        var cfg = makeRuntimeConfig(aDir, partyA, snapshot, key, b.mayUse())
        if not withKey:
          cfg = cfg.withoutCredential()
        let (rtA, rcA) = startInProcRuntime(cfg)
        defer:
          stopAndDestroy(rtA)
        var open, mutual: LogosRuntimeControlBinding
        let o = connectOpen(rcA, b, open)
        must o.code == ecOk, $o.code & " " & o.msg
        check readsOnce(addr open, "later-open-" & $round, b.provider) == ecOk
        open.vtable.release(addr open)
        let m = connectRem(rcA, partyB.id, b.mutual, mutual)
        check m.code == (if withKey: ecOk else: ecNotAuthorised)
        if m.code == ecOk:
          check readsOnce(addr mutual, "later-mutual-" & $round, b.provider) == ecOk
          mutual.vtable.release(addr mutual)

  # ========================================================================================
  # Suite 6: Live teardown (A-C7), peer rejection, G340 signal invariance, zero fd leaks (A-C6)
  # ========================================================================================

  suite "run.remote_inproc.security: A-C7 live teardown, peer rejection, G340 signals, and A-C6 fd stability":
    test "[G125 (b)] [A-C7] disabling export or listener immediately tears down active TLS streams and socketpair legs":
      resetClients()
      let dir = caseDir("ac7-teardown")
      let portB = freePort()
      let keyA = writeKeyFile(dir / "a", partyA)
      let keyB = writeKeyFile(dir / "b", partyB)
      let polA = buildPolicy(@[], @[meterRoot], @[(partyB.id, portB)])
      let polB = buildPolicy(@[partyA.id], @[meterRoot])
      let rcBAddr = rcTlsAddr(portB)

      let (rtB, rcB) = startInProcRuntime(
        makeRuntimeConfig(
          dir / "b",
          partyB,
          buildSnapshot([partyA]),
          keyB,
          polB,
          listeners = @[cfgListener(portB)],
          withMeter = true,
        ),
        withMeter = true,
      )
      defer:
        stopAndDestroy(rtB)
      check startMod(rcB, MeterModule) == ecOk
      let meterProv = providerIdOf(rcB, MeterId)
      check setExport(rcB, portB, meterProv, true) == ecOk

      let (rtA, rcA) = startInProcRuntime(
        makeRuntimeConfig(dir / "a", partyA, buildSnapshot([partyB]), keyA, polA)
      )
      defer:
        stopAndDestroy(rtA)

      # 1) Disable export while route is active -> route immediately breaks
      block:
        var remRc: LogosRuntimeControlBinding
        require connectRem(rcA, partyB.id, portB, remRc).code == ecOk
        defer:
          remRc.vtable.release(addr remRc)
        let est =
          establishOn(addr remRc, "teardown-exp", meterRoot, Opt.some(meterProv))
        require est.code == ecOk
        var h: LogosRouteHandle
        require materializeOn(
          addr remRc, est.resp.routes[0].route, meterRoot, meterSchemaBytes, h
        ).code == ecOk
        defer:
          h.vtable.release(addr h)
        require callRoute(
          addr h, "read", encode(MeterReadRequest(channel: 1'u32)).tryGet
        ).code == ecOk

        check setExport(rcB, portB, meterProv, false) == ecOk
        check waitUntil(
          proc(): bool =
            callRoute(addr h, "read", encode(MeterReadRequest(channel: 1'u32)).tryGet).code !=
              ecOk
        )

      # Re-enable export for listener disable test
      check setExport(rcB, portB, meterProv, true) == ecOk

      # 2) Disable listener while route & RC are active -> immediate teardown
      block:
        var remRc: LogosRuntimeControlBinding
        require connectRem(rcA, partyB.id, portB, remRc).code == ecOk
        defer:
          remRc.vtable.release(addr remRc)
        let est =
          establishOn(addr remRc, "teardown-lst", meterRoot, Opt.some(meterProv))
        require est.code == ecOk
        var h: LogosRouteHandle
        require materializeOn(
          addr remRc, est.resp.routes[0].route, meterRoot, meterSchemaBytes, h
        ).code == ecOk
        defer:
          h.vtable.release(addr h)
        require callRoute(
          addr h, "read", encode(MeterReadRequest(channel: 1'u32)).tryGet
        ).code == ecOk

        check rcCall(
          rcB,
          "set_remote_listener",
          encode(
            LogosNSRuntimeControlSetRemoteListenerRequest(
              listener: LogosNSRuntimeControlRemoteListenerRecord(
                address: rcBAddr, enabled: false, runtime_control_enabled: true
              )
            )
          ).tryGet,
        ).code == ecOk
        check waitUntil(
          proc(): bool =
            callRoute(addr h, "read", encode(MeterReadRequest(channel: 1'u32)).tryGet).code !=
              ecOk
        )

    test "[G125 (b)] rejects unenrolled, wrong-SPKI, and expired-certificate peers":
      resetClients()
      let dir = caseDir("peer-reject")
      let portB = freePort()
      let keyB = writeKeyFile(dir / "b", partyB)

      # B enrolls partyA with partyC's SPKI (wrong SPKI), partyExpired with its own SPKI,
      # and does NOT enroll partyUnenrolled.
      var snapB = LcnRchMessage(
        kind: LcnRchMessageKind.lcn_Rch_snapshot,
        arm_lcn_Rch_snapshot: LcnRchSnapshot(
          revision: 1'u64,
          anchors: @[
            LcnRchAnchor(id: partyA.anchorId, certificate: partyA.cert),
            LcnRchAnchor(id: partyExpired.anchorId, certificate: partyExpired.cert),
          ],
          records: @[
            LcnRchRecord(
              runtime_instance_id: partyA.id,
              revision: 1'u64,
              status:
                LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Active),
              anchor: Opt.some(partyA.anchorId),
              keys: @[partyC.spki], # wrong SPKI for partyA!
            ),
            LcnRchRecord(
              runtime_instance_id: partyExpired.id,
              revision: 1'u64,
              status:
                LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Active),
              anchor: Opt.some(partyExpired.anchorId),
              keys: @[partyExpired.spki],
            ),
          ],
        ),
      ).encode().tryGet

      let polB =
        buildPolicy(@[partyA.id, partyUnenrolled.id, partyExpired.id], @[meterRoot])
      let (rtB, _) = startInProcRuntime(
        makeRuntimeConfig(
          dir / "b", partyB, snapB, keyB, polB, listeners = @[cfgListener(portB)]
        )
      )
      defer:
        stopAndDestroy(rtB)

      for (tag, peer) in [
        ("unenrolled", partyUnenrolled),
        ("wrong-spki", partyA),
        ("expired", partyExpired),
      ]:
        let pDir = dir / tag
        let k = writeKeyFile(pDir, peer)
        let polP = buildPolicy(@[], @[meterRoot], @[(partyB.id, portB)])
        let (rtP, rcP) = startInProcRuntime(
          makeRuntimeConfig(pDir, peer, buildSnapshot([partyB]), k, polP)
        )
        defer:
          stopAndDestroy(rtP)
        var remRc: LogosRuntimeControlBinding
        let conn = connectRem(rcP, partyB.id, portB, remRc)
        # [SPEC TRANSPORT §8.4] Peer TLS alert maps to TRANSPORT_ERROR; own-cert
        # notAfter expiry at handshake completion maps to NOT_AUTHORISED.
        if tag == "expired":
          check conn.code in {ecNotAuthorised, ecTransport}
        else:
          check conn.code == ecTransport

    test "[G125 (b)] [G1008] a revoked enrollment is refused, inbound at the handshake and outbound before it, and the same peer active is accepted":
      resetClients()
      let dir = caseDir("revoked")
      let portB = freePort()
      let keyA = writeKeyFile(dir / "a", partyA)
      let keyB = writeKeyFile(dir / "b", partyB)
      let polB = buildPolicy(@[partyA.id], @[meterRoot])
      let polA = buildPolicy(@[], @[meterRoot], @[(partyB.id, portB)])
      proc revokedSnapshot(p: Party): seq[byte] =
        LcnRchMessage(
          kind: LcnRchMessageKind.lcn_Rch_snapshot,
          arm_lcn_Rch_snapshot: LcnRchSnapshot(
            revision: 1,
            anchors: @[LcnRchAnchor(id: p.anchorId, certificate: p.cert)],
            records: @[
              LcnRchRecord(
                runtime_instance_id: p.id,
                revision: 1,
                status:
                  LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Revoked),
                keys: @[],
              )
            ],
          ),
        ).encode().tryGet

      proc startB(sub: string, snapshot: seq[byte]): ptr LogosRuntimeHandle =
        startInProcRuntime(
          makeRuntimeConfig(
            dir / sub, partyB, snapshot, keyB, polB, listeners = @[cfgListener(portB)]
          )
        )[0]

      proc tryConnect(
          aSnapshot: seq[byte], aDir: string
      ): tuple[code: ErrorCode, msg: string] =
        let (rtA, rcA) = startInProcRuntime(
          makeRuntimeConfig(dir / aDir, partyA, aSnapshot, keyA, polA)
        )
        defer:
          stopAndDestroy(rtA)
        var remRc: LogosRuntimeControlBinding
        result = connectRem(rcA, partyB.id, portB, remRc)
        if result.code == ecOk:
          remRc.vtable.release(addr remRc)

      # Inbound: B holds A revoked, A holds B active. A revoked record holds no
      # key, so B finds A's key in no record and refuses it at the handshake's
      # key lookup, before any status is read (G1008: the verifier's `revoked`
      # branch is reached only outbound; the control TRin leaves this green).
      block:
        let rtB = startB("b-revoked", revokedSnapshot(partyA))
        defer:
          stopAndDestroy(rtB)
        let inbound = tryConnect(buildSnapshot([partyB]), "a-in")
        checkpoint("inbound, A revoked at B: " & $inbound.code & " " & inbound.msg)
        check inbound.code == ecTransport
      # Outbound: A holds B revoked; B, holding A active, would accept. A revoked
      # record permits no session (RUNTIME l.2655) and is not enrolled, so
      # `connect_remote` refuses it before any handshake (`remotesrc`'s
      # enrollment check), with the NOT_AUTHORISED it gives every Runtime that
      # is not enrolled (RUNTIME l.1682-1683, `bindings.nim`). The spec names
      # no code for this case: [IMPL].
      block:
        let rtB = startB("b-active", buildSnapshot([partyA]))
        defer:
          stopAndDestroy(rtB)
        let outbound = tryConnect(revokedSnapshot(partyB), "a-out")
        checkpoint("outbound, B revoked at A: " & $outbound.code & " " & outbound.msg)
        check outbound.code == ecNotAuthorised
        # Refused at enrollment, before the handshake: there the verifier's own
        # refusal (step 3, "is revoked") would read "peer check failed: ...".
        check outbound.msg == "not authorised"
        let accepted = tryConnect(buildSnapshot([partyB]), "a-ok")
        check accepted.code == ecOk

    test "[G125 (b)] [G340] [A-C6] preserves host SIGPIPE disposition and leaks zero file descriptors across repeated create/destroy cycles":
      proc querySigaction(
        sig: cint, act, oldact: ptr Sigaction
      ): cint {.importc: "sigaction", header: "<signal.h>".}

      var sigBefore: Sigaction
      doAssert querySigaction(SIGPIPE, nil, addr sigBefore) == 0

      let dir = caseDir("leak-sig")
      var fdsAfterFirst = -1
      var fdsAfterLast = -1

      for cycle in 1 .. 4:
        resetClients()
        let cDir = dir / ("cycle-" & $cycle)
        let portB = freePort()
        let keyA = writeKeyFile(cDir / "a", partyA)
        let keyB = writeKeyFile(cDir / "b", partyB)
        let polA = buildPolicy(@[], @[meterRoot], @[(partyB.id, portB)])
        let polB = buildPolicy(@[partyA.id], @[meterRoot])

        let (rtB, rcB) = startInProcRuntime(
          makeRuntimeConfig(
            cDir / "b",
            partyB,
            buildSnapshot([partyA]),
            keyB,
            polB,
            listeners = @[cfgListener(portB)],
            withMeter = true,
          ),
          withMeter = true,
        )
        check startMod(rcB, MeterModule) == ecOk
        let meterProv = providerIdOf(rcB, MeterId)
        check setExport(rcB, portB, meterProv, true) == ecOk

        let (rtA, rcA) = startInProcRuntime(
          makeRuntimeConfig(cDir / "a", partyA, buildSnapshot([partyB]), keyA, polA)
        )

        var remRc: LogosRuntimeControlBinding
        require connectRem(rcA, partyB.id, portB, remRc).code == ecOk
        let est = establishOn(addr remRc, "cycle-req", meterRoot, Opt.some(meterProv))
        require est.code == ecOk
        var h: LogosRouteHandle
        require materializeOn(
          addr remRc, est.resp.routes[0].route, meterRoot, meterSchemaBytes, h
        ).code == ecOk
        require callRoute(
          addr h, "read", encode(MeterReadRequest(channel: 1'u32)).tryGet
        ).code == ecOk
        h.vtable.release(addr h)
        remRc.vtable.release(addr remRc)

        stopAndDestroy(rtA)
        stopAndDestroy(rtB)

        let fds = countOpenFds()
        if cycle == 1:
          fdsAfterFirst = fds
        elif cycle == 4:
          fdsAfterLast = fds

      var sigAfter: Sigaction
      doAssert querySigaction(SIGPIPE, nil, addr sigAfter) == 0
      check sigAfter.sa_handler == sigBefore.sa_handler

      if fdsAfterFirst >= 0 and fdsAfterLast >= 0:
        check fdsAfterLast <= fdsAfterFirst + 2

    test "[G1001] destroy after request_shutdown, without wait_for_shutdown, closes the remote parts before it frees the engine (Fable's Track A finding 2)":
      # A host that calls `request_shutdown` and then `destroy` until it stops
      # answering NOT_READY never calls `wait_for_shutdown`. The remote parts
      # (B's listener and its in-process threads, A's source side and remote
      # Runtime Control) must be closed before the engine they use is freed.
      resetClients()
      let dir = caseDir("destroy-nowait")
      let portB = freePort()
      let keyA = writeKeyFile(dir / "a", partyA)
      let keyB = writeKeyFile(dir / "b", partyB)
      let polA = buildPolicy(@[], @[meterRoot], @[(partyB.id, portB)])
      let polB = buildPolicy(@[partyA.id], @[meterRoot])
      let (rtB, rcB) = startInProcRuntime(
        makeRuntimeConfig(
          dir / "b",
          partyB,
          buildSnapshot([partyA]),
          keyB,
          polB,
          listeners = @[cfgListener(portB)],
          withMeter = true,
        ),
        withMeter = true,
      )
      var destroyedB = false
      defer:
        if not destroyedB:
          stopAndDestroy(rtB)
      let (rtA, rcA) = startInProcRuntime(
        makeRuntimeConfig(dir / "a", partyA, buildSnapshot([partyB]), keyA, polA)
      )
      var destroyedA = false
      defer:
        if not destroyedA:
          stopAndDestroy(rtA)
      check startMod(rcB, MeterModule) == ecOk
      let meterProv = providerIdOf(rcB, MeterId)
      check setExport(rcB, portB, meterProv, true) == ecOk
      var remRc: LogosRuntimeControlBinding
      require connectRem(rcA, partyB.id, portB, remRc).code == ecOk
      let est = establishOn(addr remRc, "nowait-req", meterRoot, Opt.some(meterProv))
      require est.code == ecOk
      var h: LogosRouteHandle
      require materializeOn(
        addr remRc, est.resp.routes[0].route, meterRoot, meterSchemaBytes, h
      ).code == ecOk
      require callRoute(addr h, "read", encode(MeterReadRequest(channel: 1'u32)).tryGet).code ==
        ecOk

      proc destroyWithoutWait(
          rt: ptr LogosRuntimeHandle
      ): tuple[code: ErrorCode, tries: int] =
        check runtimeRequestShutdown(rt).ec == ecOk
        let deadline = getMonoTime() + initDuration(seconds = 30)
        while true:
          let r = runtimeDestroy(rt)
          inc result.tries
          result.code = r.ec
          if result.code != ecNotReady or getMonoTime() >= deadline:
            return
          sleep(2)

      let freedBefore = engineFreedBeforeRemoteForTests()
      # B first, with A's session and route to it still open.
      let dB = destroyWithoutWait(rtB)
      checkpoint("B: " & $dB.code & " after " & $dB.tries & " destroy call(s)")
      check dB.code == ecOk
      destroyedB = dB.code == ecOk
      h.vtable.release(addr h)
      remRc.vtable.release(addr remRc)
      let dA = destroyWithoutWait(rtA)
      checkpoint("A: " & $dA.code & " after " & $dA.tries & " destroy call(s)")
      check dA.code == ecOk
      destroyedA = dA.code == ecOk
      check engineFreedBeforeRemoteForTests() == freedBefore

    test "[IMPL-DECISION G799] a Runtime that closes while eight peers' Hellos wait: they cost it no time, two waits at once return once its remote side has stopped, and what still asks that side is refused":
      for waits in [2, 0]:
        resetClients()
        let dir = caseDir("busy-" & $waits)
        let portB = freePort()
        let (rtB, _) = startInProcRuntime(
          makeRuntimeConfig(
            dir / "b",
            partyB,
            buildSnapshot([partyA]),
            writeKeyFile(dir / "b", partyB),
            buildPolicy(@[partyA.id], @[meterRoot]),
            listeners = @[cfgListener(portB)],
          )
        )
        let c = rtB.closeBusy(portB, partyA, partyB, waits)
        checkpoint($c)
        check c.waiting >= 8
        check c.codes == newSeqWith(waits + 2, ecOk)
        check c.early == 0
        check c.unanswered == 0
        check c.tookMs < BacklogMs div 2
        for l in c.late:
          check l.endsWith(": the Runtime is closing")

    test "[IMPL-DECISION G799] a shutdown that overtakes start, before or after the engine has the source side: start is CANCELLED, and nothing of the remote side still runs when the engine goes":
      for at in StartGap:
        for whole in [true, false]:
          resetClients()
          let dir = caseDir("overtaken-" & $at & $whole)
          var rt: ptr LogosRuntimeHandle
          let made = createRaw(
            makeRuntimeConfig(
              dir / "b",
              partyB,
              buildSnapshot([partyA]),
              writeKeyFile(dir / "b", partyB),
              buildPolicy(@[partyA.id], @[meterRoot]),
              listeners = @[cfgListener(freePort())],
            ),
            rt,
          )
          check made.code == ecOk
          check registerBinding(rt, "client", clientStaticSymbols()) == ecOk
          let o = rt.startOvertaken(at, whole)
          checkpoint($at & " " & $whole & " " & $o)
          check [o.start, o.wait, o.destroy] == [ecCancelled, ecOk, ecOk]
          check o.left == 0

  suite "run.remote_inproc.phase3b: v2 fail-closed stores and live trust revocation":
    test "[SPEC TRANSPORT §8.4] [Owner A3] pre-513c8faa v1 remote-trust-mark and remote-exposure stores are rejected fail-closed":
      let dir = caseDir("v1-fail-closed")
      let storeDir = dir / "store"
      createDir(storeDir)
      let v1Mark = encodeCbor(
        cborMap(
          (cbor("format"), cbor("logos-core-nim.remote-trust-mark.v1")),
          (cbor("snapshot_revision"), cbor(1'u64)),
          (cbor("anchors"), cborArray()),
          (cbor("records"), cborArray()),
        )
      )
      writeFile(storeDir / RemoteTrustMarkName, v1Mark)
      let loadedMark =
        planTrustMark(storeDir, buildSnapshot([partyB]), storeNew = false)
      check loadedMark.isErr
      check "has unsupported format" in loadedMark.error

      let v1Exp = encodeCbor(
        cborMap(
          (cbor("format"), cbor("logos-core-nim.remote-exposure.v1")),
          (cbor("entries"), cborArray()),
        )
      )
      writeFile(storeDir / RemoteExposureName, v1Exp)
      let loadedExp = readExposureEntries(storeDir)
      check loadedExp.isErr
      check "has unsupported format" in loadedExp.error

    test "[SPEC TRANSPORT §8.4] [SPEC RUNTIME §9.3.7] live runtimeUpdateRemoteTrust preserves open sessions on pure revision bump and immediately terminates them on SPKI revocation":
      resetClients()
      let dir = caseDir("live-trust-revoke")
      let portB = freePort()
      let keyA = writeKeyFile(dir / "a", partyA)
      let keyB = writeKeyFile(dir / "b", partyB)
      let polA = buildPolicy(@[], @[meterRoot], @[(partyB.id, portB)])
      let polB = buildPolicy(@[partyA.id, partyC.id], @[meterRoot])

      let (rtB, rcB) = startInProcRuntime(
        makeRuntimeConfig(
          dir / "b",
          partyB,
          buildSnapshot([partyA, partyC], snapshotRev = 1, recRev = 1),
          keyB,
          polB,
          listeners = @[cfgListener(portB)],
          withMeter = true,
        ),
        withMeter = true,
      )
      defer:
        stopAndDestroy(rtB)
      require startMod(rcB, MeterModule) == ecOk
      let meterProv = providerIdOf(rcB, MeterId)
      require setExport(rcB, portB, meterProv, true) == ecOk

      let (rtA, rcA) = startInProcRuntime(
        makeRuntimeConfig(
          dir / "a",
          partyA,
          buildSnapshot([partyB], snapshotRev = 1, recRev = 1),
          keyA,
          polA,
        )
      )
      defer:
        stopAndDestroy(rtA)

      var remRc: LogosRuntimeControlBinding
      require connectRem(rcA, partyB.id, portB, remRc).code == ecOk
      defer:
        remRc.vtable.release(addr remRc)
      let est = establishOn(addr remRc, "live-k", meterRoot, Opt.some(meterProv))
      require est.code == ecOk
      var h: LogosRouteHandle
      require materializeOn(
        addr remRc, est.resp.routes[0].route, meterRoot, meterSchemaBytes, h
      ).code == ecOk
      defer:
        h.vtable.release(addr h)
      let readReq = encode(MeterReadRequest(channel: 1'u32)).tryGet
      check callRoute(addr h, "read", readReq).code == ecOk

      # 1. Pure revision bump (rev 1 -> rev 2, same SPKI & anchor): open RC + route survive!
      check runtimeUpdateRemoteTrust(
        rtB, buildSnapshot([partyA, partyC], snapshotRev = 2, recRev = 2)
      ).isOk
      check rcCall(addr remRc, "get_self", @[0xA0'u8]).code == ecOk
      check callRoute(addr h, "read", readReq).code == ecOk

      # 2. Revoke partyA's SPKI in live trust update (rev 2 -> rev 3):
      #    open connections for partyA are terminated immediately!
      let revokedSnap = LcnRchMessage(
        kind: LcnRchMessageKind.lcn_Rch_snapshot,
        arm_lcn_Rch_snapshot: LcnRchSnapshot(
          revision: 3,
          anchors: @[
            LcnRchAnchor(id: partyA.anchorId, certificate: partyA.cert),
            LcnRchAnchor(id: partyC.anchorId, certificate: partyC.cert),
          ],
          records: @[
            LcnRchRecord(
              runtime_instance_id: partyA.id,
              revision: 3,
              status:
                LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Revoked),
              keys: @[],
            ),
            LcnRchRecord(
              runtime_instance_id: partyC.id,
              revision: 2,
              status:
                LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Active),
              anchor: Opt.some(partyC.anchorId),
              keys: @[partyC.spki],
            ),
          ],
        ),
      ).encode().tryGet
      check runtimeUpdateRemoteTrust(rtB, revokedSnap).isOk

      # Wait for the closed TLS streams to propagate to A
      var rcClosed = false
      var routeClosed = false
      let deadline = getMonoTime() + initDuration(seconds = 5 * Slow)
      while getMonoTime() < deadline and (not rcClosed or not routeClosed):
        if not rcClosed:
          rcClosed = rcCall(addr remRc, "get_self", @[0xA0'u8]).code != ecOk
        if not routeClosed:
          routeClosed = callRoute(addr h, "read", readReq).code != ecOk
        if not rcClosed or not routeClosed:
          sleep(20)
      check rcClosed
      check routeClosed

      # Fresh connect_remote from A is refused at B's TLS handshake (bad_certificate)
      var remRc2: LogosRuntimeControlBinding
      let again = connectRem(rcA, partyB.id, portB, remRc2)
      check again.code in {ecNotAuthorised, ecTransport}
      check remRc2.vtable == nil

    test "[SPEC RUNTIME §9.3.7] [RDC-F4] [NC-P1-2] runtimeUpdateRemoteTrust enrolls new peer in CA live and revokes active inbound forwarded routes (authority-revoked)":
      resetClients()
      let dir = caseDir("rdc-f4-enrolled")
      let portB = freePort()
      let keyA = writeKeyFile(dir / "a", partyA)
      let keyB = writeKeyFile(dir / "b", partyB)
      # B starts with ONLY partyC enrolled (partyA is NOT enrolled yet!).
      let snapBInit = buildSnapshot([partyC], snapshotRev = 1, recRev = 1)
      let snapBWithA = buildSnapshot([partyA, partyC], snapshotRev = 2, recRev = 2)
      let polB = buildPolicy(@[partyA.id, partyC.id], @[meterRoot])
      let polA = buildPolicy(@[], @[meterRoot], @[(partyB.id, portB)])

      let (rtB, rcB) = startInProcRuntime(
        makeRuntimeConfig(
          dir / "b",
          partyB,
          snapBInit,
          keyB,
          polB,
          listeners = @[cfgListener(portB)],
          withMeter = true,
        ),
        withMeter = true,
      )
      defer:
        stopAndDestroy(rtB)
      require startMod(rcB, MeterModule) == ecOk
      let meterProv = providerIdOf(rcB, MeterId)
      require setExport(rcB, portB, meterProv, true) == ecOk

      let (rtA, rcA) = startInProcRuntime(
        makeRuntimeConfig(
          dir / "a",
          partyA,
          buildSnapshot([partyB], snapshotRev = 1, recRev = 1),
          keyA,
          polA,
        )
      )
      defer:
        stopAndDestroy(rtA)

      # 1. Before live enrollment: partyA cannot connect to B.
      var remRcBefore: LogosRuntimeControlBinding
      check connectRem(rcA, partyB.id, portB, remRcBefore).code != ecOk

      # 2. Live enrollment of partyA via runtimeUpdateRemoteTrust -> updates B's CA
      #    `enrolled` on the CA actor thread (RDC-F4 / NC-P1-2), so A connects,
      #    establishes route, and invokes `read` without restarting B!
      check runtimeUpdateRemoteTrust(rtB, snapBWithA).isOk
      var remRc: LogosRuntimeControlBinding
      let connRes = connectRem(rcA, partyB.id, portB, remRc)
      must connRes.code == ecOk, $connRes.code & " " & connRes.msg
      defer:
        remRc.vtable.release(addr remRc)
      let est = establishOn(addr remRc, "rdc-f4-k1", meterRoot, Opt.some(meterProv))
      must est.code == ecOk, $est.code & " " & est.msg
      let routeId = est.resp.routes[0].route
      var h: LogosRouteHandle
      require materializeOn(addr remRc, routeId, meterRoot, meterSchemaBytes, h).code ==
        ecOk
      defer:
        h.vtable.release(addr h)
      let readReq = encode(MeterReadRequest(channel: 1'u32)).tryGet
      check callRoute(addr h, "read", readReq).code == ecOk

      # 3. Live revocation of partyA via runtimeUpdateRemoteTrust -> B's engine
      #    immediately revokes the inbound route with `authority-revoked` (RDC-F4 /
      #    NC-P1-2) before closing the TLS connection!
      let revokedSnap = LcnRchMessage(
        kind: LcnRchMessageKind.lcn_Rch_snapshot,
        arm_lcn_Rch_snapshot: LcnRchSnapshot(
          revision: 3,
          anchors: @[
            LcnRchAnchor(id: partyA.anchorId, certificate: partyA.cert),
            LcnRchAnchor(id: partyC.anchorId, certificate: partyC.cert),
          ],
          records: @[
            LcnRchRecord(
              runtime_instance_id: partyA.id,
              revision: 3,
              status:
                LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Revoked),
              keys: @[],
            ),
            LcnRchRecord(
              runtime_instance_id: partyC.id,
              revision: 2,
              status:
                LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Active),
              anchor: Opt.some(partyC.anchorId),
              keys: @[partyC.spki],
            ),
          ],
        ),
      ).encode().tryGet
      check runtimeUpdateRemoteTrust(rtB, revokedSnap).isOk

      # Inspect B's inbound routes directly via B's local RC: routeId MUST be
      # `revoked` with failure `authority-revoked` (RDC-F4)!
      let lr = rcCall(
        rcB, "list_routes", encode(LogosNSRuntimeControlListRoutesRequest()).tryGet
      )
      require lr.code == ecOk
      let lrResp = LogosNSRuntimeControlListRoutesResponse.decode(lr.bytes).tryGet
      var foundRevoked = false
      for rec in lrResp.routes:
        if rec.route == routeId:
          check rec.state.kind == LogosNSRuntimeControlRouteStateKind.Revoked
          check rec.failure.isSome and rec.failure.get.code == "authority-revoked"
          foundRevoked = true
      check foundRevoked

      # Wait for the closed stream to propagate to A.
      check waitUntil(
        proc(): bool =
          callRoute(addr h, "read", readReq).code != ecOk
      )

    test "[SPEC RUNTIME §9.3.7] a trust update the authority does not take is reported, and in force everywhere else: the revoked peer's route, connection and next handshake end":
      resetClients()
      let dir = caseDir("trust-refused")
      let portB = freePort()
      let keyA = writeKeyFile(dir / "a", partyA)
      let keyB = writeKeyFile(dir / "b", partyB)
      let (rtB, rcB) = startInProcRuntime(
        makeRuntimeConfig(
          dir / "b",
          partyB,
          buildSnapshot([partyA], snapshotRev = 1, recRev = 1),
          keyB,
          buildPolicy(@[partyA.id], @[meterRoot]),
          listeners = @[cfgListener(portB)],
          withMeter = true,
        ),
        withMeter = true,
      )
      defer:
        stopAndDestroy(rtB)
      require startMod(rcB, MeterModule) == ecOk
      let meterProv = providerIdOf(rcB, MeterId)
      require setExport(rcB, portB, meterProv, true) == ecOk
      let (rtA, rcA) = startInProcRuntime(
        makeRuntimeConfig(
          dir / "a",
          partyA,
          buildSnapshot([partyB], snapshotRev = 1, recRev = 1),
          keyA,
          buildPolicy(@[], @[meterRoot], @[(partyB.id, portB)]),
        )
      )
      defer:
        stopAndDestroy(rtA)
      var remRc: LogosRuntimeControlBinding
      let connRes = connectRem(rcA, partyB.id, portB, remRc)
      must connRes.code == ecOk, $connRes.code & " " & connRes.msg
      defer:
        remRc.vtable.release(addr remRc)
      let est = establishOn(addr remRc, "refused-k1", meterRoot, Opt.some(meterProv))
      must est.code == ecOk, $est.code & " " & est.msg
      let routeId = est.resp.routes[0].route
      var h: LogosRouteHandle
      require materializeOn(addr remRc, routeId, meterRoot, meterSchemaBytes, h).code ==
        ecOk
      defer:
        h.vtable.release(addr h)
      let readReq = encode(MeterReadRequest(channel: 1'u32)).tryGet
      check callRoute(addr h, "read", readReq).code == ecOk

      let revokedSnap = LcnRchMessage(
        kind: LcnRchMessageKind.lcn_Rch_snapshot,
        arm_lcn_Rch_snapshot: LcnRchSnapshot(
          revision: 2,
          anchors: @[LcnRchAnchor(id: partyA.anchorId, certificate: partyA.cert)],
          records: @[
            LcnRchRecord(
              runtime_instance_id: partyA.id,
              revision: 2,
              status:
                LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Revoked),
              keys: @[],
            )
          ],
        ),
      ).encode().tryGet
      refuseEnrolledForTests(rtB, true)
      let told = runtimeUpdateRemoteTrust(rtB, revokedSnap)
      check told.isErr and told.error.code == ecNotReady

      # The engine: the inbound route is revoked before the call returned.
      let lr = rcCall(
        rcB, "list_routes", encode(LogosNSRuntimeControlListRoutesRequest()).tryGet
      )
      require lr.code == ecOk
      var state = Opt.none(LogosNSRuntimeControlRouteStateKind)
      for rec in LogosNSRuntimeControlListRoutesResponse.decode(lr.bytes).tryGet.routes:
        if rec.route == routeId:
          state = Opt.some(rec.state.kind)
      check state == Opt.some(LogosNSRuntimeControlRouteStateKind.Revoked)
      # The listener: the open connection ends, and no other one is accepted.
      check waitUntil(
        proc(): bool =
          rcCall(addr remRc, "get_self", @[0xA0'u8]).code != ecOk
      )
      check callRoute(addr h, "read", readReq).code != ecOk
      var again: LogosRuntimeControlBinding
      check connectRem(rcA, partyB.id, portB, again).code in
        {ecNotAuthorised, ecTransport}
      check again.vtable == nil

      # The same trust again, once the authority takes it, is no error.
      refuseEnrolledForTests(rtB, false)
      check runtimeUpdateRemoteTrust(rtB, revokedSnap).isOk

    test "[SPEC RUNTIME §7.5, §9.3.7, §9.3.8] [SPEC TRANSPORT §8.4] [SPEC INTERFACE §2.5] [IMPL-DECISION G1457] a newer record of an enrolled target leaves its route ready, also one without the key in use; the end of its enrollment gives the handle NOT_AUTHORISED, though the connection closes long before the source part hears of it, and the target's routes, opened or not, do not come back with the enrollment, a new one does":
      resetClients()
      let dir = caseDir("target-untrusted")
      let portB = freePort()
      let keyA = writeKeyFile(dir / "a", partyA)
      let keyB = writeKeyFile(dir / "b", partyB)
      let (rtB, rcB) = startInProcRuntime(
        makeRuntimeConfig(
          dir / "b",
          partyB,
          buildSnapshot([partyA], snapshotRev = 1, recRev = 1),
          keyB,
          buildPolicy(@[partyA.id], @[meterRoot]),
          listeners = @[cfgListener(portB)],
          withMeter = true,
        ),
        withMeter = true,
      )
      defer:
        stopAndDestroy(rtB)
      require startMod(rcB, MeterModule) == ecOk
      let meterProv = providerIdOf(rcB, MeterId)
      require setExport(rcB, portB, meterProv, true) == ecOk
      let (rtA, rcA) = startInProcRuntime(
        makeRuntimeConfig(
          dir / "a",
          partyA,
          buildSnapshot([partyB, partyC], snapshotRev = 1, recRev = 1),
          keyA,
          buildPolicy(@[], @[meterRoot], @[(partyB.id, portB)]),
        )
      )
      defer:
        stopAndDestroy(rtA)
      defer:
        setLateTrustMsForTests(0)
      var revision = 1'u64
      let trust = proc(parties: seq[Party], keys: seq[seq[byte]] = @[]): bool =
        inc revision
        runtimeUpdateRemoteTrust(
          rtA,
          buildSnapshot(
            parties, snapshotRev = revision, recRev = revision, overrideKeys = keys
          ),
        ).isOk
      let readReq = encode(MeterReadRequest(channel: 1'u32)).tryGet

      var first, again, last: LogosRuntimeControlBinding
      let connRes = connectRem(rcA, partyB.id, portB, first)
      must connRes.code == ecOk, $connRes.code & " " & connRes.msg
      defer:
        first.vtable.release(addr first)
      let est = establishOn(addr first, "untrusted-k1", meterRoot, Opt.some(meterProv))
      must est.code == ecOk, $est.code & " " & est.msg
      let routeId = est.resp.routes[0].route
      let est2 = establishOn(addr first, "untrusted-k2", meterRoot, Opt.some(meterProv))
      must est2.code == ecOk, $est2.code & " " & est2.msg
      let unopened = est2.resp.routes[0].route
      check unopened != routeId
      var h, h2, h3: LogosRouteHandle
      require materializeOn(addr first, routeId, meterRoot, meterSchemaBytes, h).code ==
        ecOk
      defer:
        h.vtable.release(addr h)
      check callRoute(addr h, "read", readReq).code == ecOk

      # 1. A newer active record. With the key in use the session goes on; without it
      #    the connection closes, and the route is renewed once the key is back.
      check trust(@[partyB], @[partyB.spki, partyC.spki])
      check callRoute(addr h, "read", readReq).code == ecOk
      check trust(@[partyB], @[partyC.spki])
      check waitUntil(
        proc(): bool =
          callRoute(addr h, "read", readReq).code != ecOk
      )
      check trust(@[partyB, partyC])
      let conn2 = connectRem(rcA, partyB.id, portB, again)
      must conn2.code == ecOk, $conn2.code & " " & conn2.msg
      defer:
        again.vtable.release(addr again)
      let renewed = rcCall(
        addr again,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            route: routeId, request_key: "untrusted-renew"
          )
        ).tryGet,
      )
      must renewed.code == ecOk, $renewed.code & " " & renewed.msg
      require materializeOn(addr again, routeId, meterRoot, meterSchemaBytes, h2).code ==
        ecOk
      defer:
        h2.vtable.release(addr h2)
      check callRoute(addr h2, "read", readReq).code == ecOk

      # 2. The enrollment ends.
      var
        seen: Atomic[int]
        sub: LogosSubscriptionId
      require ErrorCode(h2.vtable.observeEnd(addr h2, onHandleEnd, addr seen).code) ==
        ecOk
      require ErrorCode(
        h2.vtable.subscribe(
          addr h2, MeterChangedEventName, onMeterChanged, nil, addr sub
        ).code
      ) == ecOk
      setLateTrustMsForTests(500)
      check trust(@[partyC])
      check waitUntil(
        proc(): bool =
          seen.load != 0
      )
      check seen.load == ord(ecNotAuthorised)
      check callRoute(addr h2, "read", readReq).code == ecNotAuthorised
      check ErrorCode(h2.vtable.unsubscribe(addr h2, sub).code) == ecNotAuthorised

      # 3. It comes back, and none of the routes with it.
      check trust(@[partyB, partyC])
      setLateTrustMsForTests(0)
      let conn3 = connectRem(rcA, partyB.id, portB, last)
      must conn3.code == ecOk, $conn3.code & " " & conn3.msg
      defer:
        last.vtable.release(addr last)
      for ended in [routeId, unopened]:
        check materializeOn(addr last, ended, meterRoot, meterSchemaBytes, h3).code ==
          ecNotAuthorised
      let fresh = establishOn(addr last, "untrusted-k3", meterRoot, Opt.some(meterProv))
      must fresh.code == ecOk, $fresh.code & " " & fresh.msg
      require materializeOn(
        addr last, fresh.resp.routes[0].route, meterRoot, meterSchemaBytes, h3
      ).code == ecOk
      defer:
        h3.vtable.release(addr h3)
      check callRoute(addr h3, "read", readReq).code == ecOk
      check callRoute(addr h2, "read", readReq).code == ecNotAuthorised
      check seen.load == ord(ecNotAuthorised) # and only once
      check waitUntil(
        proc(): bool =
          remoteRouteEndsForTests(rtA) == 0
      )

  # ========================================================================================
  # Suite 8: What an app's bridge needs for a provider behind a facade (G1422, G1424)
  # ========================================================================================

  # The bridge is this file's client module on the entry `bridgeNeeds` returns, in the app's
  # Runtime (A), and its provider is B's. A's policy has the function's rules, B's has those
  # the function makes for B's operator, and B's addresses come from the provider file made
  # from B's own configuration. A case that shows what goes wrong edits the function's result.

  type
    BridgeCase = object
      bindings: seq[BridgeBinding]
      two: bool
        ## B's provider is exported through another listener than Runtime Control's
      serverName: string ## in the address of B's listener
      optional: bool ## B's operator adds the optional rules too
      validityMs: uint64
      edit: proc(n: var LcnAppBridge)
      beside: bool ## a second bridge in the app, with what the function gives for it
      facadeModule: string ## of the entry, where it is not the provider's module
      another: bool ## B exports a provider that the bridge has no binding for

    Bridged = object
      app, provider: ptr LogosRuntimeHandle
      bridge, beside: ptr LogosRuntimeControlBinding
      rules: seq[LcnApRule] ## of the app's Runtime
      bindings: seq[BridgeBinding]
      near, far: LcnAppConfig ## the app's Runtime's, and the provider's
      defaults: seq[LcnAppBridgeDefault] ## of the bridges
      through: LcnRtRemoteListenerAddress ## where its providers are exported
      ids: Table[string, string] ## of its providers, by instance

  const
    BridgeId = "bridge"
    BesideId = "bridge-2"
    Validity = 600_000'u64
  let
    farMeter = bound("meter=x,reach=facade", described(meterSet))
    farVault = bound("vault=x,reach=facade", described(vaultSet))

  proc startInst(
      rc: ptr LogosRuntimeControlBinding, module, instance: string
  ): ErrorCode =
    let req = LogosNSRuntimeControlStartModuleRequest(
      module: module, instance: Opt.some(instance)
    )
    rcCall(rc, "start_module", encode(req).tryGet).code

  proc addressOf(port: uint16, serverName: string): LcnRtRemoteListenerAddress =
    result = cfgTlsAddr(port)
    if serverName.len > 0:
      result.arm_lcn_Rt_tls_tcp_runtime_address.server_name = Opt.some(serverName)

  proc placeOf(b: BridgeBinding): tuple[module, instance: string] =
    if b.contract == vaultRoot:
      (VaultModule, VaultId)
    else:
      (MeterModule, MeterId)

  func nameOr(name, other: string): string =
    if name.len > 0: name else: other

  var lastControlPort = 0'u16 ## of B's Runtime Control listener in the latest `up`

  proc down(w: Bridged) =
    stopAndDestroy(w.app)
    stopAndDestroy(w.provider)

  proc startProvider(w: var Bridged) =
    ## B's Runtime with its providers, each exported under the id it has this time.
    let withVault = w.far.modules.anyIt(it.instance == VaultId)
    let (rt, rc) = startInProcRuntime(w.far, withMeter = true, withVault = withVault)
    w.provider = rt
    for (module, instance) in [(MeterModule, MeterId), (VaultModule, VaultId)]:
      if not w.far.modules.anyIt(it.instance == instance):
        continue
      need startInst(rc, module, instance) == ecOk, instance
      w.ids[instance] = providerIdOf(rc, instance)
      let exported = rcCall(
        rc,
        "set_provider_export",
        encode(
          LogosNSRuntimeControlSetProviderExportRequest(
            `export`: LogosNSRuntimeControlProviderExportRecord(
              listener:
                LogosNSRuntimeRemoteListenerAddress.fromCbor(toCbor(w.through)).tryGet,
              provider: LogosNSRuntimeModuleProviderAddress(provider: w.ids[instance]),
              enabled: true,
            )
          )
        ).tryGet,
      )
      need exported.code == ecOk, exported.msg

  proc startApp(w: var Bridged) =
    ## A's Runtime with its bridges.
    let (rt, orch) = startInProcRuntime(w.near, withBridge = true)
    w.app = rt
    for i, d in w.defaults:
      need startInst(orch, d.module, d.instance) == ecOk, d.instance
      let rc = lastClientRc()
      doAssert rc != orch
      if i == 0:
        w.bridge = rc
      else:
        w.beside = rc

  proc open(w: var Bridged, tag: string, c: BridgeCase) =
    ## Raises if something does not start; `down` closes what there is then.
    resetClients()
    let
      dir = caseDir(tag)
      controlPort = freePort()
      listenerPort =
        if c.two:
          freePort()
        else:
          controlPort
      control = addressOf(controlPort, c.serverName)
      through = addressOf(listenerPort, c.serverName)
      withVault = c.another or c.bindings.anyIt(it.contract == vaultRoot)
    lastControlPort = controlPort
    var listeners = @[
      LcnRcRemoteListenerRecord(
        address: control, enabled: true, runtime_control_enabled: true
      )
    ]
    if c.two:
      listeners.add(
        LcnRcRemoteListenerRecord(
          address: through, enabled: true, runtime_control_enabled: false
        )
      )
    sortSet(listeners)
    var providerConfig = makeRuntimeConfig(
      dir / "provider",
      partyB,
      buildSnapshot([partyA]),
      writeKeyFile(dir / "provider", partyB),
      policyOf(@[]), # until the rules for this Runtime's operator are made
      listeners = listeners,
      withMeter = true,
      withVault = withVault,
      facadeBounds = true,
    )

    var providers: seq[BridgeProvider]
    for b in c.bindings:
      let (module, instance) = placeOf(b)
      let file = providerOf(
        providerConfig,
        instance,
        listener = (if c.two: "127.0.0.1:" & $listenerPort else: ""),
      ).tryGet
      providers.add(facadeProvider(b.alias, c.facadeModule.nameOr(module), file))
    proc needsOf(instance: string): LcnAppBridge =
      bridgeNeeds(
        makeBridge(ClientModule, c.bindings, @[]).tryGet,
        BridgePlace(instance: instance, runtime: partyA.id, providers: providers),
      ).tryGet

    var needs = needsOf(BridgeId)
    if c.edit != nil:
      c.edit(needs)
    var bridges = @[needs]
    if c.beside:
      bridges.add(needsOf(BesideId))
    var facades: seq[LcnAppRemoteFacade]
    for b in c.bindings:
      let
        (there, _) = placeOf(b)
        module = c.facadeModule.nameOr(there)
      # The other Runtime's name of the module is in the target, from its own side.
      let target = needs.facades.get.filterIt(it.module == module)[0].target
      doAssert target.module == Opt.some(there)
      facades.add(
        LcnAppRemoteFacade(
          provider: "remote-" & b.alias,
          module: module,
          primary_contract: SchemaCommitment(schema_root: @(b.contract)),
          target: target,
          started: Opt.some(true),
        )
      )

    let validity = if c.validityMs > 0: c.validityMs else: Validity
    var operatorRules: seq[LcnApRule]
    for n in bridges:
      let asked = n.operators.get[0]
      doAssert asked.runtime_instance_id == partyB.id
      for r in asked.rules & (if c.optional: asked.optional else: @[]):
        # Two bridges ask for the same rule for the publisher; a policy has it once.
        if not operatorRules.anyIt(toCbor(it) == toCbor(r)):
          operatorRules.add(r)
    providerConfig.policy.arm_Capability_authority.policy = policyOf(
      operatorRules & orchestratorRule(OrchId, @[mayStart(@[MeterId, VaultId])], @[]),
      validity,
    )
    w.bindings = c.bindings
    w.far = providerConfig
    w.through = through
    w.startProvider()

    w.rules =
      bridges.mapIt(it.rules).concat &
      orchestratorRule(OrchId, @[], bridges.mapIt(it.orchestrator_scope))
    var appConfig = makeRuntimeConfig(
      dir / "app",
      partyA,
      buildSnapshot([partyB]),
      writeKeyFile(dir / "app", partyA),
      policyOf(w.rules, validity),
      facades = facades,
      facadeBounds = true,
    )
    appConfig.core_version = Opt.some(needs.core_version)
    for n in bridges:
      appConfig.modules.add(n.module)
    w.near = appConfig
    w.defaults = bridges.mapIt(it.orchestrator_default)
    w.startApp()
    withLock meterEvCap.lock:
      meterEvCap.count = 0

  proc up(tag: string, c: BridgeCase): Bridged =
    result.open(tag, c)

  func asks(b: BridgeBinding): LogosNSRuntimeControlRouteAccess =
    ## What the bridge's class asks for: exactly its file's lists, all three.
    LogosNSRuntimeControlRouteAccess(
      methods: Opt.some(b.methods.mapIt(@it)),
      publish_events: Opt.some(b.events.mapIt(@it)),
      subscribe_events: Opt.some(b.events.mapIt(@it)),
    )

  proc opens(
      rc: ptr LogosRuntimeControlBinding, b: BridgeBinding, key = "k"
  ): tuple[code: ErrorCode, route: string] =
    ## Again while the answer is NOT_READY, which a facade gives until its Runtime has
    ## reached the provider's; at once with any other.
    let until = getMonoTime() + initDuration(seconds = 20 * Slow)
    var n = 0
    while true:
      inc n
      let r = establishOn(rc, key & "-" & $n, b.contract, access = b.asks)
      if r.code == ecOk:
        return (r.code, r.resp.routes[0].route)
      if r.code != ecNotReady or getMonoTime() > until:
        return (r.code, "")
      sleep(250)

  proc opens(
      w: Bridged, b: BridgeBinding, key = "k"
  ): tuple[code: ErrorCode, route: string] =
    w.bridge.opens(b, key)

  proc handleOf(
      rc: ptr LogosRuntimeControlBinding,
      route: string,
      h: var LogosRouteHandle,
      b = farMeter,
  ): ErrorCode =
    let schema = if b.contract == vaultRoot: vaultSchemaBytes else: meterSchemaBytes
    materializeOn(rc, route, b.contract, schema, h).code

  proc handleOf(
      w: Bridged, route: string, h: var LogosRouteHandle, b = farMeter
  ): ErrorCode =
    w.bridge.handleOf(route, h, b)

  proc renews(rc: ptr LogosRuntimeControlBinding, route, key: string): ErrorCode =
    let req = LogosNSRuntimeControlRenewRouteRequest(route: route, request_key: key)
    rcCall(rc, "renew_route", encode(req).tryGet).code

  proc denyingRuntime(rules: seq[LcnApRule], instance, runtime: string): LcnApRule =
    ## A deny of every use of `runtime`, for the subject of `instance`'s own rule.
    let there = LcnApScope(
      kind: LcnApScopeKind.lcn_Ap_runtime_control,
      arm_lcn_Ap_runtime_control: LcnApRuntimeControl(runtimes: Opt.some(@[runtime])),
    )
    for r in rules:
      if r.isAllow and r.arm_lcn_Ap_allow.subject.instances == Opt.some(@[instance]):
        return r.denying(@[there])
    raiseAssert "no rule for " & instance

  proc reads(h: var LogosRouteHandle, channel = 1'u32): ErrorCode =
    callRoute(addr h, "read", encode(MeterReadRequest(channel: channel)).tryGet).code

  proc subscribes(h: var LogosRouteHandle): ErrorCode =
    var id: LogosSubscriptionId
    ErrorCode(
      h.vtable.subscribe(addr h, MeterChangedEventName, onMeterChanged, nil, addr id).code
    )

  proc eventsAre(n: int): bool =
    withLock meterEvCap.lock:
      result = meterEvCap.count >= n

  proc arrives(n: int): bool =
    waitUntil(
      proc(): bool =
        eventsAre(n)
    )

  const PublishingChannel = 15'u32

  proc names(r: LcnApRule, meth: string): bool =
    ## An allow rule whose first scope has the Runtime Control method `meth` alone.
    let xs = r.arm_lcn_Ap_allow.scopes[0].arm_lcn_Ap_runtime_control.methods.get
    xs.len == 1 and xs[0].kind == LcnApDeclKind.Tstr and xs[0].arm_Tstr == meth

  proc uses(n: LcnAppBridge): seq[LcnApScope] =
    n.rules.allowed.filterIt(it.kind == LcnApScopeKind.lcn_Ap_remote_use)

  proc listensFar(round: var Round) =
    ## A bridge renews its route twice in each validity; every decision, here and at the
    ## provider's Runtime, is valid as long.
    var
      w: Bridged
      h: LogosRouteHandle
      route: string
      former = 0'u64
        ## the route's end before its last renewal; the session's, until that reaches it
    round.attempt(
      engineOf(w.app).expiredIn & engineOf(w.provider).expiredIn &
        routeOver(engineOf(w.app), BridgeId, route) &
        expired("the route's end before its last renewal", former)
    ):
      w.open(
        "bridge-listens-" & $round.validMs,
        BridgeCase(
          bindings: @[farMeter],
          two: true,
          optional: true,
          validityMs: uint64(round.validMs),
        ),
      )
      let r = w.opens(farMeter)
      need r.code == ecOk, $r.code
      route = r.route
      needCode w.handleOf(route, h), ecOk
      w.bridge.keepFor(h)
      needCode h.subscribes, ecOk
      for i in 1 .. 5:
        sleep(round.validMs div 2)
        former = engineOf(w.app).srcRouteExpiryForTests(BridgeId, route)
        let n = w.bridge.renews(route, "ren-" & $i)
        need n == ecOk, "renewal " & $i & ": " & $n
        let read = callRoute(
          addr h, "read", encode(MeterReadRequest(channel: PublishingChannel)).tryGet
        )
        need read.code == ecOk, "read " & $i & ": " & $read.code & " " & read.msg
        need arrives(i)
    h.releaseKept()
    w.down()

  suite "app bridge: the rules for a provider behind a facade (DECISIONS G1422, G1424)":
    test "[IMPL-DECISION G1424] one address: a route, a call, an event, a renewal and the close, and no more; the optional rules are not needed":
      for optional in [false, true]:
        let w = up("bridge", BridgeCase(bindings: @[farMeter], optional: optional))
        defer:
          w.down()
        let r = w.opens(farMeter)
        require r.code == ecOk
        var h: LogosRouteHandle
        require w.handleOf(r.route, h) == ecOk
        let echoed =
          callRoute(addr h, "read", encode(MeterReadRequest(channel: 18'u32)).tryGet)
        require echoed.code == ecOk
        let caller = MeterReadResponse.decode(echoed.bytes).tryGet
        check caller.label == BridgeId
        check caller.reading.label == Opt.some(partyA.id)
        check h.subscribes == ecOk
        check h.reads(PublishingChannel) == ecOk
        check arrives(1)
        check rcCall(
          w.bridge,
          "renew_route",
          encode(
            LogosNSRuntimeControlRenewRouteRequest(route: r.route, request_key: "ren")
          ).tryGet,
        ).code == ecOk
        check h.reads == ecOk
        # A request without lists asks for everything, which no rule allows.
        check establishOn(w.bridge, "wide", meterRoot).code == ecNotAuthorised
        check rcCall(
          w.bridge,
          "list_modules",
          encode(LogosNSRuntimeControlListModulesRequest()).tryGet,
        ).code == ecNotAuthorised
        check rcCall(
          w.bridge,
          "close_route",
          encode(LogosNSRuntimeControlCloseRouteRequest(route: r.route)).tryGet,
        ).code == ecOk
        h.vtable.release(addr h)

    test "[IMPL-DECISION G1424] the bridge's own connection to the provider's Runtime: no Runtime Control event, and with the optional rules the description of its own provider alone, but a list of every module":
      for i in 0 .. 1:
        let denied = i == 0
        checkpoint("with the deny: " & $denied)
        let w = up(
          "bridge-control",
          BridgeCase(
            bindings: @[farMeter],
            optional: true,
            another: true,
            edit: proc(n: var LcnAppBridge) =
              var o = n.operators.get
              if not denied:
                o[0].rules.keepItIf(it.isAllow)
              # It may discover the other provider's contract too, so what refuses
              # that one's description is the rule's targets.
              o[0].rules = o[0].rules.withScopes(
                proc(s: LcnApScope): seq[LcnApScope] =
                  result = @[s]
                  if s.has(LcnApActionKind.Discover):
                    var other = s
                    other.arm_lcn_Ap_provider_access.contract.arm_logos_Schema_commitment =
                      SchemaCommitment(schema_root: @vaultRoot)
                    result.add(other)
              )
              n.operators = Opt.some(o),
          ),
        )
        defer:
          w.down()
        var there: LogosRuntimeControlBinding
        let c = w.bridge.connectRem(partyB.id, lastControlPort, there)
        require c.code == ecOk
        for event in [ModuleStateEvent, InventoryEvent]:
          var id: LogosSubscriptionId
          check ErrorCode(
            there.vtable.subscribe(addr there, cstring(event), onRcEvent, nil, addr id).code
          ) == (if denied: ecNotAuthorised else: ecOk)
        proc describes(instance: string): ErrorCode =
          let req = LogosNSRuntimeControlDescribeProviderRequest(
            provider: LogosNSRuntimeModuleProviderAddress(provider: w.ids[instance])
          )
          rcCall(addr there, "describe_provider", encode(req).tryGet).code

        check describes(MeterId) == ecOk
        check describes(VaultId) == ecNotAuthorised
        # A list cannot be held to one provider, which the operator is told.
        let listed = rcCall(
          addr there,
          "list_modules",
          encode(LogosNSRuntimeControlListModulesRequest()).tryGet,
        )
        require listed.code == ecOk
        check LogosNSRuntimeControlListModulesResponse
          .decode(listed.bytes).tryGet.modules
          .anyIt(it.instance == Opt.some(VaultId))
        there.vtable.release(addr there)

    test "[IMPL-DECISION G1424] two addresses: both are needed. Without the listener's the route opens and its handle is refused; without Runtime Control's there is no route":
      type Left = enum
        leftNone
        leftListener
        leftControl

      for left in Left:
        checkpoint($left)
        let w = up(
          "bridge-two",
          BridgeCase(
            bindings: @[farMeter],
            two: true,
            optional: true,
            edit: proc(n: var LcnAppBridge) =
              doAssert n.uses.len == 2
              if left == leftNone:
                return
              n.rules = n.rules.withScopes(
                proc(s: LcnApScope): seq[LcnApScope] =
                  let isUse = s.kind == LcnApScopeKind.lcn_Ap_remote_use
                  if isUse and
                      (
                        s.arm_lcn_Ap_remote_use.binding.address.arm_Tls_tcp.port ==
                        lastControlPort
                      ) == (left == leftControl):
                    @[]
                  else:
                    @[s]
              )
              doAssert(n.uses.len == 1),
          ),
        )
        defer:
          w.down()
        let r = w.opens(farMeter)
        if left == leftControl:
          check r.code == ecNotAuthorised
          continue
        require r.code == ecOk
        var h: LogosRouteHandle
        let m = w.handleOf(r.route, h)
        if left == leftListener:
          check m == ecNotAuthorised
          continue
        require m == ecOk
        check h.reads == ecOk
        check h.subscribes == ecOk
        check h.reads(PublishingChannel) == ecOk
        check arrives(1)
        h.vtable.release(addr h)

    test "[IMPL-DECISION G1424] what looks like the same rule and is not: runtime-control for the provider's Runtime, the host in another spelling, the provider by an instance, and beside it a deny of the address or of the provider's Runtime":
      let edits: seq[(string, proc(n: var LcnAppBridge))] = @[
        (
          "runtime-control with runtimes in place of remote-use",
          proc(n: var LcnAppBridge) =
            n.rules = n.rules.withScopes(
              proc(s: LcnApScope): seq[LcnApScope] =
                if s.kind == LcnApScopeKind.lcn_Ap_remote_use:
                  @[
                    LcnApScope(
                      kind: LcnApScopeKind.lcn_Ap_runtime_control,
                      arm_lcn_Ap_runtime_control:
                        LcnApRuntimeControl(runtimes: Opt.some(@[partyB.id])),
                    )
                  ]
                else:
                  @[s]
            ),
        ),
        (
          "localhost",
          proc(n: var LcnAppBridge) =
            n.rules = n.rules.withScopes(
              proc(s: LcnApScope): seq[LcnApScope] =
                var x = s
                if s.kind == LcnApScopeKind.lcn_Ap_remote_use:
                  x.arm_lcn_Ap_remote_use.binding.address.arm_Tls_tcp.host = "localhost"
                @[x]
            ),
        ),
        (
          "the facade's own id as an instance",
          proc(n: var LcnAppBridge) =
            n.rules =
              n.rules.naming(LcnApSelector(instances: Opt.some(@["remote-meter"]))),
        ),
        (
          "the provider's instance on its own Runtime",
          proc(n: var LcnAppBridge) =
            n.rules = n.rules.naming(LcnApSelector(instances: Opt.some(@[MeterId]))),
        ),
        (
          "a runtime-control deny for the provider's Runtime (G1395)",
          proc(n: var LcnAppBridge) =
            n.rules.add(n.rules.denyingRuntime(BridgeId, partyB.id)),
        ),
        (
          "a remote-use deny",
          proc(n: var LcnAppBridge) =
            for r in n.rules:
              if r.isAllow and
                  r.arm_lcn_Ap_allow.subject.instances == Opt.some(@[BridgeId]):
                n.rules.add(r.denying(n.uses))
                break
          ,
        ),
      ]
      for (what, edit) in edits:
        checkpoint(what)
        let w = up(
          "bridge-near", BridgeCase(bindings: @[farMeter], optional: true, edit: edit)
        )
        check w.opens(farMeter).code == ecNotAuthorised
        w.down()

    test "[IMPL-DECISION G1395] a runtime-control deny that names the provider's Runtime and arrives live ends the denied bridge's route through the facade and refuses it a new one; a bridge that the deny leaves out keeps its route and opens another through the same facade":
      let w = up(
        "bridge-denied",
        BridgeCase(bindings: @[farMeter], two: true, optional: true, beside: true),
      )
      defer:
        w.down()
      var
        routes: array[2, string]
        handles: array[2, LogosRouteHandle]
      for i, rc in [w.bridge, w.beside]:
        let r = rc.opens(farMeter)
        require r.code == ecOk
        routes[i] = r.route
        require rc.handleOf(r.route, handles[i]) == ecOk
        check handles[i].subscribes == ecOk
      check handles[1].reads(PublishingChannel) == ecOk
      check arrives(2) # one for each bridge

      let denied = policyOf(w.rules & w.rules.denyingRuntime(BridgeId, partyB.id))
      require runtimeReplacePolicy(w.app, encode(denied).tryGet).isOk
      check waitUntil(
        proc(): bool =
          handles[0].reads == ecNotAuthorised
      )
      check w.bridge.renews(routes[0], "late") == ecNotAuthorised
      check w.bridge.opens(farMeter, "again").code == ecNotAuthorised

      check handles[1].reads(PublishingChannel) == ecOk
      check arrives(3)
      # [IMPL] The denied bridge's subscription has ended: a time in which an event that
      # was sent has always arrived.
      sleep(1_500)
      check not eventsAre(4)
      check w.beside.renews(routes[1], "ren") == ecOk
      let more = w.beside.opens(farMeter, "more")
      require more.code == ecOk
      var h: LogosRouteHandle
      require w.beside.handleOf(more.route, h) == ecOk
      check h.reads == ecOk
      h.vtable.release(addr h)
      for h in handles.mitems:
        h.vtable.release(addr h)

    test "[IMPL-DECISION G1424] the provider's Runtime starts again: with the id it had its provider needs no optional rule; one with a new id is found again with list_modules, and without it only once the app's Runtime starts again too":
      type Again = enum
        sameId
        newIdListed
        newIdNotListed

      for i in 0 .. ord(high(Again)):
        let again = Again(i)
        checkpoint($again)
        var w = up(
          "bridge-again",
          BridgeCase(
            bindings: @[farMeter],
            optional: true,
            edit: proc(n: var LcnAppBridge) =
              var o = n.operators.get
              o[0].optional.keepItIf(
                case again
                of sameId:
                  false
                of newIdListed:
                  it.names("list_modules")
                of newIdNotListed:
                  it.names("describe_provider")
              )
              doAssert o[0].optional.len == (if again == sameId: 0 else: 1)
              n.operators = Opt.some(o),
          ),
        )
        defer:
          w.down()
        require w.opens(farMeter).code == ecOk
        let before = w.ids[MeterId]
        stopAndDestroy(w.provider)
        if again != sameId:
          # A provider's id is in its Runtime's store.
          removeDir(w.far.runtime.state_root.get)
          removeDir(w.far.runtime.store_dir.get)
        w.startProvider()
        check (w.ids[MeterId] == before) == (again == sameId)
        if again == newIdNotListed:
          for n in 1 .. 4:
            check establishOn(w.bridge, "lost-" & $n, meterRoot, access = farMeter.asks).code ==
              ecNotReady
            sleep(250)
          stopAndDestroy(w.app)
          w.startApp()
        let r = w.opens(farMeter, "again")
        require r.code == ecOk
        var h: LogosRouteHandle
        require w.handleOf(r.route, h) == ecOk
        check h.reads == ecOk
        h.vtable.release(addr h)

    test "[IMPL-DECISION G1424] the provider's Runtime decides for itself: without its publish rule no event arrives, with one scope for all its calls are refused, and without the route's scope there is no route":
      type Left = enum
        noPublish
        oneScope
        noRoute

      for left in Left:
        checkpoint($left)
        let w = up(
          "bridge-operator",
          BridgeCase(
            bindings: @[farMeter],
            optional: true,
            edit: proc(n: var LcnAppBridge) =
              var o = n.operators.get
              o[0].rules =
                case left
                of noPublish:
                  o[0].rules.without(LcnApActionKind.Publish_event)
                of oneScope:
                  o[0].rules.merged
                of noRoute:
                  o[0].rules.without(LcnApActionKind.Establish_route)
              n.operators = Opt.some(o),
          ),
        )
        defer:
          w.down()
        let r = w.opens(farMeter)
        if left == noRoute:
          check r.code == ecNotAuthorised
          continue
        require r.code == ecOk
        var h: LogosRouteHandle
        require w.handleOf(r.route, h) == ecOk
        if left == oneScope:
          check h.reads == ecNotAuthorised
          check h.subscribes == ecNotAuthorised
        else:
          check h.subscribes == ecOk
          check h.reads(PublishingChannel) == ecOk
          # [IMPL] Nothing says that no event will come, so this is a time in which one
          # that was sent has always arrived.
          sleep(1_500)
          check not eventsAre(1)
        h.vtable.release(addr h)

    test "[IMPL-DECISION G1424] the facade's module may have a name that no module of the app has":
      let w = up(
        "bridge-module", BridgeCase(bindings: @[farMeter], facadeModule: "far_meter")
      )
      defer:
        w.down()
      let r = w.opens(farMeter)
      require r.code == ecOk
      var h: LogosRouteHandle
      require w.handleOf(r.route, h) == ecOk
      check h.reads == ecOk
      h.vtable.release(addr h)

    test "[IMPL-DECISION G1424] a listener's server_name is part of its address: the rules carry it, and rules without it allow nothing":
      for i in 0 .. 1:
        let named = i == 0
        let w = up(
          "bridge-name",
          BridgeCase(
            bindings: @[farMeter],
            optional: true,
            serverName: "runtime.example",
            edit: proc(n: var LcnAppBridge) =
              if not named:
                n.rules = n.rules.withScopes(
                  proc(s: LcnApScope): seq[LcnApScope] =
                    var x = s
                    if s.kind == LcnApScopeKind.lcn_Ap_remote_use:
                      x.arm_lcn_Ap_remote_use.binding.address.arm_Tls_tcp.server_name =
                        Opt.none(string)
                    @[x]
                )
            ,
          ),
        )
        defer:
          w.down()
        let r = w.opens(farMeter)
        if not named:
          check r.code == ecNotAuthorised
          continue
        require r.code == ecOk
        var h: LogosRouteHandle
        require w.handleOf(r.route, h) == ecOk
        check h.reads == ecOk
        h.vtable.release(addr h)

    test "[IMPL-DECISION G1421] a contract with marked methods: its binding leaves them out and opens, beside another provider of the same Runtime":
      check farVault.methods.len == 1 # `peek`, the one that marks nothing
      let w = up("bridge-marked", BridgeCase(bindings: @[farMeter, farVault]))
      defer:
        w.down()
      let v = w.opens(farVault, "v")
      require v.code == ecOk
      var h: LogosRouteHandle
      require w.handleOf(v.route, h, farVault) == ecOk
      check callRoute(addr h, "peek", encode(VaultPeekRequest(slot: 0'u32)).tryGet).code ==
        ecOk
      let store = VaultStoreRequest(slot: 0'u32, secret: @[byte 1, 2, 3, 4])
      check callRoute(addr h, "store", encode(store).tryGet).code != ecOk
      h.vtable.release(addr h)
      let m = w.opens(farMeter, "m")
      require m.code == ecOk
      var g: LogosRouteHandle
      require w.handleOf(m.route, g) == ecOk
      check g.reads == ecOk
      g.vtable.release(addr g)

    test "[IMPL-DECISION G1424] a bridge that only listens through a facade keeps its handle and subscription over several validities":
      # [IMPL] 6 s at first, above the 5 s that the bridge's class supports.
      check inRounds(6_000, listensFar) == ""

  # ========================================================================================
  # Suite 9: What an app's module needs for a provider for everyone (G1539, G1542)
  # ========================================================================================

  # The provider's operator makes the file and the rules with `publicProvider`, the app's
  # developer the module's part with `remoteModule`, and nothing else is in the two
  # policies but each Runtime's rule for its orchestrator. The app has no key.

  const EveryoneModule = "relay-1" ## the app's module, this file's client

  type
    Everyone = object ## B's Runtime, with its meter for everyone
      rt: ptr LogosRuntimeHandle
      rc: ptr LogosRuntimeControlBinding
      offered: Offered
      config: LcnAppConfig
      through: uint16 ## the listener that the meter is exported through

    Reach = enum ## how far a module of the app comes
      atConnect
      atRoute
      atHandle
      atCall
      atSubscribe
      atEvent ## it is subscribed, and nothing arrives
      atNothing ## all of it works

    EveryoneEdit = object ## what a case takes out of the two policies
      what: string
      here, there: proc(rules: seq[LcnApRule]): seq[LcnApRule]
      fails: Reach

  let publicMeter = block:
    var d = described(meterSet)
    d.acceptsAdmissionReference = true
    d

  proc providersOwnRule(): LcnApRule =
    ## B's orchestrator starts and stops the meter.
    var runs = mayStart(@[MeterId])
    runs.arm_lcn_Ap_module_execution.actions.add(
      LcnApModuleExecutionActionsLIChoice(
        kind: LcnApModuleExecutionActionsLIChoiceKind.Stop
      )
    )
    sortSet(runs.arm_lcn_Ap_module_execution.actions)
    orchestratorRule(OrchId, @[runs], @[])

  proc allows(b: Everyone, rules: seq[LcnApRule]) =
    ## B's policy: `rules` and its orchestrator's.
    let policy = policyOf(rules & providersOwnRule())
    need runtimeReplacePolicy(b.rt, encode(policy).tryGet).isOk

  proc exports(b: Everyone, provider: string): ErrorCode =
    var at = rcTlsAddr(b.through)
    at.arm_logos_NS_runtime_Tls_tcp_runtime_address.profile = TlsOpenTcpProfile
    let request = LogosNSRuntimeControlSetProviderExportRequest(
      `export`: LogosNSRuntimeControlProviderExportRecord(
        listener: at,
        provider: LogosNSRuntimeModuleProviderAddress(provider: provider),
        enabled: true,
      )
    )
    rcCall(b.rc, "set_provider_export", encode(request).tryGet).code

  proc forEveryone(dir: string): Everyone =
    ## As an operator does it: start, learn the provider's id, export it, and then add
    ## the rules.
    let
      control = freePort()
      legs = freePort()
    var listeners = @[
      LcnRcRemoteListenerRecord(
        address: openAddr(control), enabled: true, runtime_control_enabled: true
      ),
      LcnRcRemoteListenerRecord(
        address: openAddr(legs), enabled: true, runtime_control_enabled: false
      ),
    ]
    sortSet(listeners)
    result.through = legs
    result.config = makeRuntimeConfig(
      dir,
      partyB,
      buildSnapshot([partyA]),
      writeKeyFile(dir, partyB),
      policyOf(@[providersOwnRule()]),
      listeners = listeners,
      withMeter = true,
    )
    (result.rt, result.rc) =
      startInProcRuntime(result.config, withMeter = true, meterTakesAll = true)
    need startInst(result.rc, MeterModule, MeterId) == ecOk, MeterId
    let provider = providerIdOf(result.rc, MeterId)
    need result.exports(provider) == ecOk, "export"
    result.offered = publicProvider(
      publicMeter,
      parseBind("provider=x").tryGet,
      PublicPlace(
        runtime: partyB.id,
        instance: MeterId,
        provider: provider,
        control: openAddress("127.0.0.1:" & $control).tryGet,
        listener: openAddress("127.0.0.1:" & $legs).tryGet,
        certificate: partyB.cert,
        revision: 1,
      ),
    ).tryGet
    result.allows(result.offered.rules)

  proc appFor(
      dir: string, b: Everyone, edit: proc(rules: seq[LcnApRule]): seq[LcnApRule] = nil
  ): tuple[
    rt: ptr LogosRuntimeHandle,
    module: ptr LogosRuntimeControlBinding,
    endpoint: seq[byte],
  ] =
    ## The app, from the operator's file alone.
    let
      file = readPublicProvider(encodeProvider(b.offered.file).tryGet).tryGet
      needs = remoteModule(file, EveryoneModule).tryGet
      rules =
        if edit == nil:
          needs.rules
        else:
          edit(needs.rules)
    var config = makeRuntimeConfig(
        dir,
        partyA,
        needs.snapshot,
        "",
        policyOf(rules & orchestratorRule(OrchId, @[mayStart(@[EveryoneModule])], @[])),
      )
      .withoutCredential()
    config.core_version = Opt.some(needs.core_version)
    config.modules.add(
      LcnAppModule(
        instance: EveryoneModule,
        module: ClientModule,
        implementation: LcnAppImplementation(
          kind: LcnAppImplementationKind.Direct_static,
          arm_Direct_static:
            LcnAppImplementationARDirectStaticMap(binding: ClientModule),
        ),
      )
    )
    let (rt, orch) = startInProcRuntime(config, withBridge = true)
    need startInst(orch, ClientModule, EveryoneModule) == ecOk, EveryoneModule
    let module = lastClientRc()
    doAssert module != orch
    (rt, module, needs.endpoint)

  proc connects(
      rc: ptr LogosRuntimeControlBinding,
      endpoint: seq[byte],
      outB: var LogosRuntimeControlBinding,
  ): tuple[code: ErrorCode, msg: string] =
    var root = ContractRoot(rcRoot)
    let r = rc.vtable.connectRemote(
      rc,
      cast[ptr UncheckedArray[uint8]](unsafeAddr endpoint[0]),
      csize_t(endpoint.len),
      addr root,
      addr outB,
    )
    (ErrorCode(r.code), (if r.message == nil: "" else: $r.message))

  proc offeredBinding(b: Everyone): BridgeBinding =
    ## What a module asks for: the file's own contract, methods and events.
    bindingOf(parseBind("provider=x,reach=open-admission").tryGet, publicMeter).tryGet.binding

  proc reaches(
      module: ptr LogosRuntimeControlBinding,
      endpoint: seq[byte],
      b: Everyone,
      key: string,
  ): tuple[at: Reach, code: ErrorCode, msg: string] =
    ## Connects, opens a route, calls, subscribes and waits for an event.
    withLock meterEvCap.lock:
      meterEvCap.count = 0
    var there: LogosRuntimeControlBinding
    let c = module.connects(endpoint, there)
    if c.code != ecOk:
      return (atConnect, c.code, c.msg)
    defer:
      there.vtable.release(addr there)
    let binding = b.offeredBinding
    let r = establishOn(addr there, key, binding.contract, access = binding.asks)
    if r.code != ecOk:
      return (atRoute, r.code, r.msg)
    var h: LogosRouteHandle
    let m = handleOf(addr there, r.resp.routes[0].route, h, binding)
    if m != ecOk:
      return (atHandle, m, "")
    defer:
      h.vtable.release(addr h)
    let read = h.reads
    if read != ecOk:
      return (atCall, read, "")
    let sub = h.subscribes
    if sub != ecOk:
      return (atSubscribe, sub, "")
    let asked = h.reads(PublishingChannel)
    if asked != ecOk:
      return (atEvent, asked, "the call that makes it")
    let until = getMonoTime() + initDuration(milliseconds = 3_000 * Slow)
    while not eventsAre(1):
      if getMonoTime() > until:
        return (atEvent, ecOk, "")
      sleep(20)
    (atNothing, ecOk, "")

  proc scopesWithout(
      drop: proc(s: LcnApScope): bool
  ): proc(rules: seq[LcnApRule]): seq[LcnApRule] =
    result = proc(rules: seq[LcnApRule]): seq[LcnApRule] =
      rules.withScopes(
        proc(s: LcnApScope): seq[LcnApScope] =
          if drop(s):
            @[]
          else:
            @[s]
      )

  suite "a module that uses a provider for everyone: its rules (DECISIONS G1539, G1540, G1542)":
    test "[IMPL-DECISION G1539] with the two files' rules alone, and no key: the connection, a route, a call, an event, a renewal and the close, and no more":
      resetClients()
      let dir = caseDir("everyone")
      let b = forEveryone(dir / "b")
      defer:
        stopAndDestroy(b.rt)
      let app = appFor(dir / "a", b)
      defer:
        stopAndDestroy(app.rt)
      withLock meterEvCap.lock:
        meterEvCap.count = 0

      var there: LogosRuntimeControlBinding
      let c = app.module.connects(app.endpoint, there)
      must c.code == ecOk, $c.code & " " & c.msg
      defer:
        there.vtable.release(addr there)
      let binding = b.offeredBinding
      let r = establishOn(addr there, "k-1", binding.contract, access = binding.asks)
      must r.code == ecOk, $r.code & " " & r.msg
      let route = r.resp.routes[0].route
      var h: LogosRouteHandle
      require handleOf(addr there, route, h, binding) == ecOk
      check h.reads == ecOk
      # The provider cannot learn who calls: this channel reads the caller, and the
      # module that asks gets an error.
      check h.reads(18'u32) == ecModule
      check h.subscribes == ecOk
      check h.reads(PublishingChannel) == ecOk
      check arrives(1)
      check renews(addr there, route, "ren-1") == ecOk
      check h.reads == ecOk

      # A request without lists asks for everything, which no rule allows.
      check establishOn(addr there, "wide", meterRoot).code == ecNotAuthorised
      for (name, request) in [
        ("list_modules", encode(LogosNSRuntimeControlListModulesRequest()).tryGet),
        (
          "describe_provider",
          encode(
            LogosNSRuntimeControlDescribeProviderRequest(
              provider:
                LogosNSRuntimeModuleProviderAddress(provider: b.offered.file.provider)
            )
          ).tryGet,
        ),
        (
          "stop_module",
          encode(
            LogosNSRuntimeControlStopModuleRequest(
              module: MeterModule, instance: Opt.some(MeterId)
            )
          ).tryGet,
        ),
      ]:
        checkpoint(name)
        check rcCall(addr there, name, request).code == ecNotAuthorised
      for event in [ModuleStateEvent, InventoryEvent]:
        var id: LogosSubscriptionId
        check ErrorCode(
          there.vtable.subscribe(addr there, cstring(event), onRcEvent, nil, addr id).code
        ) == ecNotAuthorised
      check rcCall(
        addr there,
        "close_route",
        encode(LogosNSRuntimeControlCloseRouteRequest(route: route)).tryGet,
      ).code == ecOk
      h.vtable.release(addr h)

    test "[IMPL-DECISION G1539] what fails without each of them":
      resetClients()
      let dir = caseDir("everyone-without")
      let b = forEveryone(dir / "b")
      defer:
        stopAndDestroy(b.rt)
      let cases = [
        EveryoneEdit(what: "nothing left out", fails: atNothing),
        EveryoneEdit(
          what: "the app's own rule",
          here: proc(rules: seq[LcnApRule]): seq[LcnApRule] =
            @[],
          fails: atConnect,
        ),
        EveryoneEdit(
          what: "admission",
          there: scopesWithout(
            proc(s: LcnApScope): bool =
              s.kind == LcnApScopeKind.lcn_Ap_admission
          ),
          fails: atConnect,
        ),
        EveryoneEdit(
          what: "the Runtime Control methods of a route",
          there: scopesWithout(
            proc(s: LcnApScope): bool =
              s.kind == LcnApScopeKind.lcn_Ap_runtime_control
          ),
          fails: atRoute,
        ),
        EveryoneEdit(
          what: "establish-route",
          there: scopesWithout(
            proc(s: LcnApScope): bool =
              s.has(LcnApActionKind.Establish_route)
          ),
          fails: atRoute,
        ),
        EveryoneEdit(
          what: "call",
          there: scopesWithout(
            proc(s: LcnApScope): bool =
              s.has(LcnApActionKind.Call)
          ),
          fails: atCall,
        ),
        EveryoneEdit(
          what: "subscribe-event",
          there: scopesWithout(
            proc(s: LcnApScope): bool =
              s.has(LcnApActionKind.Subscribe_event)
          ),
          fails: atSubscribe,
        ),
        EveryoneEdit(
          what: "publish-event",
          there: scopesWithout(
            proc(s: LcnApScope): bool =
              s.has(LcnApActionKind.Publish_event)
          ),
          fails: atEvent,
        ),
      ]
      for i, c in cases:
        checkpoint("without " & c.what)
        b.allows(
          if c.there == nil:
            b.offered.rules
          else:
            c.there(b.offered.rules)
        )
        let app = appFor(dir / ("a" & $i), b, c.here)
        let got = app.module.reaches(app.endpoint, b, "k-" & $i)
        stopAndDestroy(app.rt)
        checkpoint($got)
        check got.at == c.fails
        check got.code ==
          (if c.fails in {atEvent, atNothing}: ecOk else: ecNotAuthorised)

    test "[IMPL-DECISION G1539, G1541] what a module is told while the provider is away: stopped, its Runtime gone, its Runtime back without it; and the same file works again after each":
      resetClients()
      let dir = caseDir("everyone-away")
      var b = forEveryone(dir / "b")
      defer:
        stopAndDestroy(b.rt)
      let app = appFor(dir / "a", b)
      defer:
        stopAndDestroy(app.rt)
      proc told(key: string, at: Reach, code: ErrorCode) =
        checkpoint(key)
        let got = app.module.reaches(app.endpoint, b, key)
        checkpoint($got)
        check got.at == at
        check got.code == code

      told("running", atNothing, ecOk)
      let stop = LogosNSRuntimeControlStopModuleRequest(
        module: MeterModule, instance: Opt.some(MeterId)
      )
      require rcCall(b.rc, "stop_module", encode(stop).tryGet).code == ecOk
      # No rule lets everyone `discover`, and a caller who may open the route learns
      # that its provider is not there.
      told("stopped", atRoute, ecNotReady)
      require startInst(b.rc, MeterModule, MeterId) == ecOk
      told("started", atNothing, ecOk)

      stopAndDestroy(b.rt)
      b.rt = nil
      told("its Runtime gone", atConnect, ecTransport)
      (b.rt, b.rc) =
        startInProcRuntime(b.config, withMeter = true, meterTakesAll = true)
      b.allows(b.offered.rules)
      check b.exports(b.offered.file.provider) == ecOk
      # [SPEC RUNTIME §9.3.9] Nobody is admitted to a provider that is not there, and
      # the answer does not say so: it is the one for a missing rule.
      told("its Runtime back", atConnect, ecNotAuthorised)
      require startInst(b.rc, MeterModule, MeterId) == ecOk
      check providerIdOf(b.rc, MeterId) == b.offered.file.provider
      told("both back", atNothing, ecOk)

  for p in [partyA, partyB, partyC, partyUnenrolled, partyExpired]:
    p.free()
