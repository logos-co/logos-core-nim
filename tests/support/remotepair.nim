## Honest source + honest target Runtime pair for `test_remote_source.nim` and
## `test_hosted_routes.nim` (Step 5-7a-4; C8, H3).
##
## Spins up two embedded Runtimes in one process:
## - `src` (`IdA`): enrolls `dst` (`IdB`) (and optionally `c` = `IdC`); has a
##   `client_module` consumer (`c1`, and optional `c2`), optional real
##   Capability Authority (`srcCaPolicy`) or internal `AuthzPolicy` (`srcPolicy`),
##   and `RemoteSrc` + `RemoteSupervisor` for dialing `dst`.
## - `dst` (`IdB`): enrolls `src` (`IdA`); runs a `tls-tcp` listener with
##   Runtime Control enabled, exports `meter_module` (direct or hosted) and
##   `vault_module`, and binds the real built-in Capability Authority (G415).

when defined(posix) or defined(windows):
  import std/[atomics, monotimes, os, times]
  import results
  import logos_sdk_common/abi/types
  from logos_sdk_common/base/clock import nil
  import logos_sdk_common/cbor
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/hash/hashinput
  import logos_sdk_common/iface/[accept, outcome, surface]
  import logos_sdk_common/testing/specdata
  import logos_sdk/testing/fixtures/meter_impl
  import logos_sdk/testing/generated/[meter_module_calls, meter_module_types]
  import ../../src/logos_core/remote/carrier
  import ../../src/logos_core/authority/[facts, policy_types, provider]
  import ../../src/logos_core/authority/logos_capability_authority_types as ca_types
  import ../../src/logos_core/runtime/rcaddress
  import
    ../../src/logos_core/runtime/
      [authscopes, authz, bindings, engine, plumbing, remoterc, remotesrc, remotesup]
  from ../../src/logos_core/runtime/remoterecords import addressKey
  import ./[ownbindings, roomytransport]
  from ../../src/logos_core/runtime/hostsup import nil
  import
    ../../src/logos_core/testing/
      [kittree, modulehostbuild, remotebuild, sanitizerenv, slowdown, tls_fixtures]
  import
    ../../src/logos_core/testing/kit/vault_impl,
    ../../src/logos_core/testing/generated/vault_module_calls
  from ./fakeca import fakeCaRecord, fakeCaRegistration
  import ./[freeports, scriptedtarget]

  const
    MeterModule* = "meter_module"
    VaultModule* = "vault_module"
    ClientModule* = "client_module"
    CaInstance* = "ca"
    MeterId* = "meter-1"
    VaultId* = "vault-1"

  # Direct static client module (gives tests its RC binding!) ----------------------------------

  type ClientState = object
    rc*: ptr LogosRuntimeControlBinding
    inited*: Atomic[bool]

  var
    clientSlots: array[16, ClientState]
    clientCount: Atomic[int]
    clientDestroyWait*: ptr Atomic[bool]
      ## optional G575 test gate: wait until true in destroy

  proc clientName(): cstring {.cdecl, gcsafe, raises: [].} =
    ClientModule

  proc clientInit(
      input: ptr LogosModuleInitInput, outCtx: ptr ptr LogosModuleContext
  ): LogosResult {.cdecl, gcsafe, raises: [].} =
    let idx = clientCount.fetchAdd(1)
    doAssert idx < clientSlots.len
    clientSlots[idx].rc = input.runtimeControl
    clientSlots[idx].inited.store(true)
    # `resetClientSlots` may forget the slot before the module's end.
    bindingMade(input.runtimeControl)
    outCtx[] = cast[ptr LogosModuleContext](input.runtimeControl)
    LogosResult()

  proc clientDestroy(ctx: ptr LogosModuleContext) {.cdecl, gcsafe, raises: [].} =
    let gate = clientDestroyWait
    if gate != nil:
      while not gate[].load:
        sleep(10)
    bindingGone(cast[ptr LogosRuntimeControlBinding](ctx), waitMs = 100)

  proc clientStaticReg*(): StaticRegistration =
    let syms = @[
      ("logos_client_module_MODULE_name", cast[pointer](clientName)),
      ("logos_client_module_MODULE_init", cast[pointer](clientInit)),
      ("logos_client_module_MODULE_destroy", cast[pointer](clientDestroy)),
    ]
    checkStaticRegistration("client", syms).tryGet

  proc lastClientRc*(): ptr LogosRuntimeControlBinding =
    ## The binding of the client initialized last (a restarted one's new one).
    clientSlots[clientCount.load - 1].rc

  proc resetClientSlots*() =
    clientCount.store(0)
    for i in 0 ..< clientSlots.len:
      clientSlots[i].rc = nil
      clientSlots[i].inited.store(false)

  # Signer hook (supports both tlsServer and tlsClient!) ---------------------------------------

  proc pairSignHook(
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

  proc pairNoteHook(data: pointer, text: string) {.nimcall, gcsafe, raises: [].} =
    discard

  # Policy builders (deterministic CBOR `lcn.authority_policy`) --------------------------------

  proc allProviderActions(): seq[LcnApAction] =
    # Ascending by deterministic CBOR (length first, then bytes):
    # call(4), discover(8), renew-route(11), publish-event(13), establish-route(15), subscribe-event(15)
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
    # Lexicographic byte comparison (matches authority/policy.nim set order)
    for i in 0 ..< min(a.len, b.len):
      if a[i] != b[i]:
        return a[i] < b[i]
    a.len < b.len

  proc sortRules(rules: var seq[LcnApRule]) =
    # Sort ascending by deterministic-CBOR bytes (required by authority/policy.nim)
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

  proc buildTargetPolicy*(
      sourceRuntimeId: string,
      meterRoot, vaultRoot: Digest,
      denyMeter = false,
      allowVault = true,
      denyMeterTo = "",
      denyDescribeTo = "",
  ): seq[byte] =
    var scopes: seq[LcnApScope] = @[
      LcnApScope(
        kind: LcnApScopeKind.lcn_Ap_runtime_control,
        arm_lcn_Ap_runtime_control: LcnApRuntimeControl(),
      )
    ]
    if not denyMeter:
      scopes.add(
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_provider_access,
          arm_lcn_Ap_provider_access: LcnApProviderAccess(
            contract: contractComm(meterRoot), actions: allProviderActions()
          ),
        )
      )
    if allowVault:
      scopes.add(
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_provider_access,
          arm_lcn_Ap_provider_access: LcnApProviderAccess(
            contract: contractComm(vaultRoot), actions: allProviderActions()
          ),
        )
      )
    # Sort scopes by deterministic CBOR
    sortScopes(scopes)

    let allowFwd = LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(
        subject: LcnApSubject(runtimes: Opt.some(@[sourceRuntimeId])), scopes: scopes
      ),
    )
    var localExecScopes = @[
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
      LcnApScope(
        kind: LcnApScopeKind.lcn_Ap_provider_access,
        arm_lcn_Ap_provider_access: LcnApProviderAccess(
          contract: contractComm(meterRoot), actions: allProviderActions()
        ),
      ),
    ]
    sortScopes(localExecScopes)
    let allowLocalExec = LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(subject: LcnApSubject(), scopes: localExecScopes),
    )
    var rules = @[allowFwd, allowLocalExec]
    if denyMeter or denyMeterTo.len > 0:
      rules.add(
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_deny,
          arm_lcn_Ap_deny: LcnApDeny(
            subject: LcnApSubject(
              runtimes: Opt.some(@[sourceRuntimeId]),
              instances: (
                if denyMeterTo.len > 0: Opt.some(@[denyMeterTo])
                else: Opt.none(seq[string])
              ),
            ),
            scopes: @[
              LcnApScope(
                kind: LcnApScopeKind.lcn_Ap_provider_access,
                arm_lcn_Ap_provider_access: LcnApProviderAccess(
                  contract: contractComm(meterRoot), actions: allProviderActions()
                ),
              )
            ],
            code: Opt.some(
              LcnApDenyCodeChoice(kind: LcnApDenyCodeChoiceKind.Consumer_denied)
            ),
          ),
        )
      )
    if denyDescribeTo.len > 0:
      rules.add(
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_deny,
          arm_lcn_Ap_deny: LcnApDeny(
            subject: LcnApSubject(
              runtimes: Opt.some(@[sourceRuntimeId]),
              instances: Opt.some(@[denyDescribeTo]),
            ),
            scopes: @[
              LcnApScope(
                kind: LcnApScopeKind.lcn_Ap_runtime_control,
                arm_lcn_Ap_runtime_control: LcnApRuntimeControl(
                  methods: Opt.some(
                    @[
                      LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: "describe_provider")
                    ]
                  )
                ),
              )
            ],
            code: Opt.some(
              LcnApDenyCodeChoice(kind: LcnApDenyCodeChoiceKind.Consumer_denied)
            ),
          ),
        )
      )
    sortRules(rules)
    let pol = LcnAuthorityPolicy(
      source: "test-target", decision_validity_ms: Opt.some(600_000'u64), rules: rules
    )
    encode(pol).tryGet

  proc remoteUseBinding*(
      targetRuntimeId: string,
      port: uint16,
      host = "127.0.0.1",
      serverName = Opt.none(string),
      profile = "logos.remote.tls-tcp",
  ): LcnApRemoteBinding =
    LcnApRemoteBinding(
      runtime_instance_id: targetRuntimeId,
      address: LcnApRemoteAddress(
        kind: LcnApRemoteAddressKind.Tls_tcp,
        arm_Tls_tcp: LcnApRemoteAddressARTlsTcpMap(
          host: host, port: port, server_name: serverName, profile: profile
        ),
      ),
    )

  proc buildSourcePolicy*(
      targetRuntimeId: string,
      allowRemoteRc = true,
      denyProviderRoot = Opt.none(Digest),
      narrowRemoteRc = false,
      allowProviderRoots: seq[Digest] = @[],
      targetPort: uint16 = 0,
      remoteUseBindings: seq[LcnApRemoteBinding] = @[],
      remoteUseTtlMs = Opt.none(uint64),
      denyRuntimes: seq[string] = @[],
  ): seq[byte] =
    ## `denyRuntimes`: a rule denies the use of these Runtimes, whatever the
    ## bindings allowed.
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
    for pr in allowProviderRoots:
      localScopes.add(
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_provider_access,
          arm_lcn_Ap_provider_access: LcnApProviderAccess(
            contract: contractComm(pr), actions: allProviderActions()
          ),
        )
      )
    if allowRemoteRc and not narrowRemoteRc:
      if remoteUseBindings.len > 0:
        for b in remoteUseBindings:
          localScopes.add(
            LcnApScope(
              kind: LcnApScopeKind.lcn_Ap_remote_use,
              arm_lcn_Ap_remote_use: LcnApRemoteUse(binding: b),
            )
          )
      elif targetPort > 0:
        localScopes.add(
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_remote_use,
            arm_lcn_Ap_remote_use:
              LcnApRemoteUse(binding: remoteUseBinding(targetRuntimeId, targetPort)),
          )
        )
    elif allowRemoteRc and narrowRemoteRc and targetPort > 0:
      # Different port than the target: exact binding mismatch denies remote_use_scope.
      let wrongPort =
        if targetPort == 65535'u16:
          65534'u16
        else:
          targetPort + 1'u16
      localScopes.add(
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_remote_use,
          arm_lcn_Ap_remote_use:
            LcnApRemoteUse(binding: remoteUseBinding(targetRuntimeId, wrongPort)),
        )
      )
    sortScopes(localScopes)
    var rules = @[
      LcnApRule(
        kind: LcnApRuleKind.lcn_Ap_allow,
        arm_lcn_Ap_allow: LcnApAllow(subject: LcnApSubject(), scopes: localScopes),
      )
    ]
    if denyProviderRoot.isSome:
      rules.add(
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_deny,
          arm_lcn_Ap_deny: LcnApDeny(
            subject: LcnApSubject(),
            scopes: @[
              LcnApScope(
                kind: LcnApScopeKind.lcn_Ap_provider_access,
                arm_lcn_Ap_provider_access: LcnApProviderAccess(
                  contract: contractComm(denyProviderRoot.get),
                  actions: allProviderActions(),
                ),
              )
            ],
            code: Opt.some(
              LcnApDenyCodeChoice(kind: LcnApDenyCodeChoiceKind.Consumer_denied)
            ),
          ),
        )
      )
    if denyRuntimes.len > 0:
      rules.add(
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_deny,
          arm_lcn_Ap_deny: LcnApDeny(
            subject: LcnApSubject(),
            scopes: @[
              LcnApScope(
                kind: LcnApScopeKind.lcn_Ap_runtime_control,
                arm_lcn_Ap_runtime_control:
                  LcnApRuntimeControl(runtimes: Opt.some(denyRuntimes)),
              )
            ],
          ),
        )
      )
    sortRules(rules)
    let pol = LcnAuthorityPolicy(
      source: "test-source",
      decision_validity_ms: Opt.some(600_000'u64),
      remote_use_decision_ttl_ms: remoteUseTtlMs,
      rules: rules,
    )
    encode(pol).tryGet

  # Runtime pair fixture -----------------------------------------------------------------------

  type
    PairOpts* = object
      srcPolicy*: AuthzPolicy
      srcCaPolicy*: Opt[seq[byte]]
      srcFakeCa*: bool ## `support/fakeca` as the source's Capability Authority
      srcEventBound*: int ## [G710] 0: `newRemoteSrc`'s own
      srcEnrolled*: seq[Party] ## default: @[dst]
      srcStopDeadlineMs*: int
      srcOpenTimeoutMs*: int
      srcEvaluationDeadlineMs*: int ## with `srcFakeCa`; 0: a minute
      srcClock*: clock.Clock ## the source engine's
      srcFacades*: seq[RemoteFacadeConfig]
      srcFacadeFreshnessMs*: uint32
      srcMaxContinuationHops*: uint8
      srcWithLocalMeter*: bool
      dstPort*: uint16
      dstInvPort*: uint16
        ## the target exports its providers on a second listener there, which has no
        ## Runtime Control; 0: on `dstPort`
      dstDenyMeter*: bool
      dstDenyMeterTo*: string ## one consumer instance of the source
      dstDenyDescribeTo*: string ## the same, for `describe_provider`
      dstNotEnrolled*: bool
        ## the target enrolls the extra party's Runtime, and not the source's
      dstOtherPolicy*: bool
        ## its policy allows the extra party's consumers, and none of the source's
      dstAllowVault*: bool
      dstExportVault*: bool
      dstExportMeter*: bool
      dstCustomExports*: bool
      withSecondConsumer*: bool
      withModuleHost*: bool
      note*: RemoteNote ## takes what both supervisors note; nil: nobody does

    RemotePair* = ref object
      src*, dst*: plumbing.Engine
      srcSup*, dstSup*: RemoteSupervisor
      dstRrc*: RemoteRc
      srcRsrc*: RemoteSrc
      srcFacts*, dstFacts*: SharedFacts
      srcCaDir*, dstCaDir*: string
      srcParty*, dstParty*, extraParty*: Party
      dstPort*: uint16
      meterP*, vaultP*, localMeterP*: string
      c1Rc*, c2Rc*, dstAdminRc*: ptr LogosRuntimeControlBinding
      meterRoot*, vaultRoot*, rcRoot*: Digest
      meterSchema*, vaultSchema*: seq[byte]

  func tlsAt*(port: uint16): rc_types.LogosNSRuntimeRemoteListenerAddress =
    rc_types.LogosNSRuntimeRemoteListenerAddress(
      kind:
        rc_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
      arm_logos_NS_runtime_Tls_tcp_runtime_address: rc_types.LogosNSRuntimeTlsTcpRuntimeAddress(
        host: "127.0.0.1", port: port, profile: RemoteTlsTcp
      ),
    )

  proc endpointBytes*(runtimeId: string, port: uint16): seq[byte] =
    ca_types.encode(
      ca_types.LogosNSCapabilityAuthorityRemoteBindingInput(
        runtime_instance_id: runtimeId,
        address: ca_types.LogosNSRuntimeRemoteListenerAddress(
          kind:
            ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
          arm_logos_NS_runtime_Tls_tcp_runtime_address: ca_types.LogosNSRuntimeTlsTcpRuntimeAddress(
            host: "127.0.0.1", port: port, profile: RemoteTlsTcp
          ),
        ),
      )
    ).tryGet

  func referenceBytes*(runtimeId, consumer: string): seq[byte] =
    ## [SPEC RUNTIME l.1694] The deterministic CBOR of a module instance address,
    ## written out: its two keys, the shorter one first.
    proc text(s: string): seq[byte] =
      result =
        if s.len < 24:
          @[0x60'u8 + byte(s.len)]
        else:
          @[0x78'u8, byte(s.len)]
      for c in s:
        result.add(byte(c))

    @[0xA2'u8] & text("module_instance_id") & text(consumer) &
      text("runtime_instance_id") & text(runtimeId)

  proc caRecord(): ModuleRecord =
    ModuleRecord(
      module: AuthorityModule,
      strategy: stDirectStatic,
      binding: AuthorityModule,
      primaryContract: Opt.some(toDigest(caRoots().contract).tryGet),
      stateAssignment: Opt.some("ca"),
    )

  proc newRemotePair*(
      workDir, shortBase: string,
      srcParty, dstParty, extraParty: Party,
      opts = PairOpts(dstAllowVault: true),
  ): RemotePair =
    resetClientSlots()
    # [IMPL; G797, G1200] a facade refresh's calls wait 5 s at most, an open
    # 15 s and a handshake 10 s: a sanitized build on a slow host gets those
    # times `Slow`, never more than three times (four for the open; with
    # TSan's 10 an unanswered call would wait 30 s at the default freshness)
    let pairRefreshCapMs = 5_000 * min(Slow, 3)
    let pairOpenTimeoutMs =
      if opts.srcOpenTimeoutMs > 0:
        opts.srcOpenTimeoutMs
      else:
        15_000 * min(Slow, 4)
    let noteHook =
      if opts.note != nil:
        opts.note
      else:
        RemoteNote(pairNoteHook)
    var pairTls = defaultTlsConfig()
    pairTls.handshakeTimeoutMs = 10_000 * min(Slow, 3)
    let rExe = remoteProgram()
    let meterSet = acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet
    let meterRoot = meterSet.primary.root
    let meterSchema = encodeCbor(schemaResponse(meterSet, meterRoot).tryGet)
    let vaultSet = acceptContractSet(readFile(coreKitDir / "vault_module.cddl")).tryGet
    let vaultRoot = vaultSet.primary.root
    let vaultSchema = encodeCbor(schemaResponse(vaultSet, vaultRoot).tryGet)
    let rcDocs = rcDocuments()
    let rcSet = acceptContractSet(
      rcDocs[0], rcDocs[1], rcDocs[2], AcceptOptions(system: true)
    ).tryGet
    let rcRoot = rcSet.primary.root
    let meterStatic =
      checkStaticRegistration("meter", meterModuleStaticSymbols()).tryGet
    let vaultStatic =
      checkStaticRegistration("vault", vaultModuleStaticSymbols()).tryGet
    let clientStatic = clientStaticReg()

    # --- Target Runtime (IdB) ---
    let dstPort =
      if opts.dstPort > 0:
        opts.dstPort
      else:
        freePort()
    let invPort = if opts.dstInvPort > 0: opts.dstInvPort else: dstPort
    let dstDir = workDir / "dst"
    createDir(dstDir / "state" / "ca")
    let dstSnap = snapshotMessage(
      enrolled([if opts.dstNotEnrolled: extraParty else: srcParty])
    ).encode.get
    let dstHooks = RemoteHooks(
      certificate: dstParty.cert,
      sign: pairSignHook,
      signData: cast[pointer](dstParty.key),
      note: noteHook,
    )
    let dstSup = newRemoteSupervisor(
      rExe, dstDir, dstSnap, dstHooks, endpointDir = shortBase / "dst", tls = pairTls
    )
    doAssert dstSup != nil
    let dstFacts = newSharedFacts(dstParty.id)
    let dstPol = buildTargetPolicy(
      (if opts.dstOtherPolicy: extraParty.id else: srcParty.id),
      meterRoot,
      vaultRoot,
      denyMeter = opts.dstDenyMeter,
      allowVault = opts.dstAllowVault,
      denyMeterTo = opts.dstDenyMeterTo,
      denyDescribeTo = opts.dstDenyDescribeTo,
    )
    wireAuthority(
      dstDir / "state" / "ca",
      AuthorityWiring(
        policy: dstPol,
        runtimeId: dstParty.id,
        facts: dstFacts,
        enrolled:
          if opts.dstOtherPolicy:
            @[srcParty.id, extraParty.id]
          else:
            @[srcParty.id],
      ),
    ).tryGet
    var dstCfg = defaultConfig(dstDir)
    dstCfg.runtimeInstanceId = dstParty.id
    dstCfg.stateRoot = Opt.some(dstDir / "state")
    dstCfg.endpointDir = shortBase / "dst"
    dstCfg.transport = Opt.some(roomyTransport())
    dstCfg.stopDeadline = initDuration(seconds = 10 * Slow)
    dstCfg.statics = @[meterStatic, vaultStatic, clientStatic, caStaticRegistration()]
    dstCfg.authority = Opt.some(
      AuthorityPolicy(
        instance: CaInstance, evaluationDeadline: initDuration(seconds = 60)
      )
    )
    dstCfg.facts = dstFacts
    var listeners = @[
      LogosNSRuntimeControlRemoteListenerRecord(
        address: tlsAt(dstPort), enabled: true, runtime_control_enabled: true
      )
    ]
    if invPort != dstPort:
      listeners.add(
        LogosNSRuntimeControlRemoteListenerRecord(
          address: tlsAt(invPort), enabled: true, runtime_control_enabled: false
        )
      )
    dstCfg.remote = Opt.some(RemoteSetup(listeners: listeners, driver: dstSup.driver))
    let dst = newEngine(dstCfg)
    let dstRrc = newRemoteRc(dst, dstSup, dstSnap)
    doAssert dstRrc != nil
    dstSup.startListener(addressKey(tlsAt(dstPort)), "127.0.0.1", dstPort).tryGet
    if invPort != dstPort:
      dstSup.startListener(addressKey(tlsAt(invPort)), "127.0.0.1", invPort).tryGet
    discard dst.create(caRecord(), CaInstance).tryGet
    let caStart = dst.start(CaInstance).tryGet
    doAssert caStart.state == msReady, "dst CA failed: " & $caStart.failure
    let meterP = dst.create(
      ModuleRecord(
        module: MeterModule,
        strategy: stDirectStatic,
        binding: "meter",
        primaryContract: Opt.some(meterRoot),
      ),
      MeterId,
    ).tryGet.providerId
    doAssert dst.start(MeterId).tryGet.state == msReady
    let vaultP = dst.create(
      ModuleRecord(
        module: VaultModule,
        strategy: stDirectStatic,
        binding: "vault",
        primaryContract: Opt.some(vaultRoot),
      ),
      VaultId,
    ).tryGet.providerId
    doAssert dst.start(VaultId).tryGet.state == msReady
    # Export both meter and vault through invPort using a local admin consumer
    discard dst.create(
      ModuleRecord(module: ClientModule, strategy: stDirectStatic, binding: "client"),
      "dst-admin",
    ).tryGet
    doAssert dst.start("dst-admin").tryGet.state == msReady
    let dstAdminRc = clientSlots[0].rc
    var exportProvs: seq[string]
    if opts.dstCustomExports:
      if opts.dstExportMeter:
        exportProvs.add(meterP)
      if opts.dstExportVault:
        exportProvs.add(vaultP)
    else:
      exportProvs = @[meterP, vaultP]
    for prov in exportProvs:
      let expReq = encode(
        LogosNSRuntimeControlSetProviderExportRequest(
          `export`: LogosNSRuntimeControlProviderExportRecord(
            listener: tlsAt(invPort),
            provider: rc_types.LogosNSRuntimeModuleProviderAddress(provider: prov),
            enabled: true,
          )
        )
      ).tryGet
      var outBuf: ptr UncheckedArray[uint8]
      var outLen: csize_t
      let res = dstAdminRc.vtable.call(
        dstAdminRc,
        "set_provider_export",
        cast[ptr UncheckedArray[uint8]](unsafeAddr expReq[0]),
        csize_t(expReq.len),
        addr outBuf,
        addr outLen,
      )
      doAssert int64(res.code) == 0, "set_provider_export failed: " & $int64(res.code)
      if outBuf != nil:
        dstAdminRc.vtable.releaseResponse(dstAdminRc, outBuf, outLen)

    # --- Source Runtime (IdA) ---
    let srcDir = workDir / "src"
    createDir(srcDir / "state" / "ca")
    let srcParties =
      if opts.srcEnrolled.len > 0:
        opts.srcEnrolled
      else:
        @[dstParty]
    let srcSnap = snapshotMessage(enrolled(srcParties)).encode.get
    var srcEnrolledIds: seq[string]
    for p in srcParties:
      srcEnrolledIds.add(p.id)
    let srcHooks = RemoteHooks(
      certificate: srcParty.cert,
      sign: pairSignHook,
      signData: cast[pointer](srcParty.key),
      note: noteHook,
    )
    let srcSup = newRemoteSupervisor(
      rExe, srcDir, srcSnap, srcHooks, endpointDir = shortBase / "src", tls = pairTls
    )
    doAssert srcSup != nil
    var srcCfg = defaultConfig(srcDir)
    srcCfg.runtimeInstanceId = srcParty.id
    srcCfg.stateRoot = Opt.some(srcDir / "state")
    srcCfg.endpointDir = shortBase / "src"
    srcCfg.transport = Opt.some(roomyTransport())
    srcCfg.remote = Opt.some(
      RemoteSetup(
        driver: srcSup.driver,
        facades: opts.srcFacades,
        facadeFreshnessMs: opts.srcFacadeFreshnessMs,
        maxContinuationHops: opts.srcMaxContinuationHops,
      )
    )
    srcCfg.policy = opts.srcPolicy
    srcCfg.clock = opts.srcClock
    srcCfg.stopDeadline = initDuration(
      milliseconds =
        (if opts.srcStopDeadlineMs > 0: opts.srcStopDeadlineMs
        else: 10_000 * Slow)
    )
    srcCfg.statics = @[clientStatic]
    if opts.srcWithLocalMeter:
      srcCfg.statics.add(meterStatic)
    if opts.withModuleHost:
      srcCfg.moduleHost = Opt.some(moduleHostProgram())
      srcCfg.moduleHostEnv = @SanitizerEnv
    var srcFacts: SharedFacts = nil
    var srcCaDir = ""
    if opts.srcCaPolicy.isSome:
      srcCaDir = srcDir / "state" / "ca"
      srcFacts = newSharedFacts(srcParty.id)
      wireAuthority(
        srcCaDir,
        AuthorityWiring(
          policy: opts.srcCaPolicy.get,
          runtimeId: srcParty.id,
          facts: srcFacts,
          enrolled: srcEnrolledIds,
        ),
      ).tryGet
      srcCfg.statics.add(caStaticRegistration())
      srcCfg.authority = Opt.some(
        AuthorityPolicy(
          instance: CaInstance, evaluationDeadline: initDuration(seconds = 60)
        )
      )
      srcCfg.facts = srcFacts
    elif opts.srcFakeCa:
      srcCfg.statics.add(fakeCaRegistration())
      srcCfg.authority = Opt.some(
        AuthorityPolicy(
          instance: CaInstance,
          evaluationDeadline: initDuration(
            milliseconds = (
              if opts.srcEvaluationDeadlineMs > 0: opts.srcEvaluationDeadlineMs
              else: 60_000
            )
          ),
        )
      )
      srcFacts = newSharedFacts(srcParty.id)
      srcCfg.facts = srcFacts
    let src = newEngine(srcCfg)
    let srcRsrc =
      if opts.srcEventBound == 0:
        newRemoteSrc(
          src,
          srcSup,
          srcParty.id,
          srcEnrolledIds,
          refreshCapMs = pairRefreshCapMs,
          openTimeoutMs = pairOpenTimeoutMs,
        )
      else:
        newRemoteSrc(
          src,
          srcSup,
          srcParty.id,
          srcEnrolledIds,
          eventBound = opts.srcEventBound,
          refreshCapMs = pairRefreshCapMs,
          openTimeoutMs = pairOpenTimeoutMs,
        )
    src.remoteSrc = srcRsrc
    src.remoteSrcHooks = makeRemoteSrcHooks()
    for fc in opts.srcFacades:
      if fc.started:
        # [IMPL; G797] a facade the pair starts is started and active, or
        # the test ends here and says why, not later as a NOT_READY
        let t0 = getMonoTime()
        let runRes = srcSup.startFacadeProc(fc.provider, fc.target.runtimeInstanceId)
        let startMs = (getMonoTime() - t0).inMilliseconds
        if startMs >= 1_000:
          # how near the target's start came to its bound (G1200's process
          # start timeout, 10 s by default)
          echo "  facade ", fc.provider, " started after ", startMs, " ms"
        doAssert runRes.isOk, fc.provider & " did not start: " & runRes.error.message
        let act = src.activateConfiguredFacade(fc.provider, runRes.get)
        doAssert act.isOk, fc.provider & " was not activated: " & act.error.message
    if opts.srcCaPolicy.isSome or opts.srcFakeCa:
      discard src.create(
        (if opts.srcFakeCa: fakeCaRecord() else: caRecord()), CaInstance
      ).tryGet
      doAssert src.start(CaInstance).tryGet.state == msReady
    var localMeterP = ""
    if opts.srcWithLocalMeter:
      localMeterP = src.create(
        ModuleRecord(
          module: MeterModule,
          strategy: stDirectStatic,
          binding: "meter",
          primaryContract: Opt.some(meterRoot),
        ),
        "local-meter",
      ).tryGet.providerId
      doAssert src.start("local-meter").tryGet.state == msReady
    let c1Slot = clientCount.load
    discard src.create(
      ModuleRecord(module: ClientModule, strategy: stDirectStatic, binding: "client"),
      "c1",
    ).tryGet
    doAssert src.start("c1").tryGet.state == msReady
    let c1Rc = clientSlots[c1Slot].rc
    var c2Rc: ptr LogosRuntimeControlBinding = nil
    if opts.withSecondConsumer:
      let c2Slot = clientCount.load
      discard src.create(
        ModuleRecord(module: ClientModule, strategy: stDirectStatic, binding: "client"),
        "c2",
      ).tryGet
      doAssert src.start("c2").tryGet.state == msReady
      c2Rc = clientSlots[c2Slot].rc

    RemotePair(
      src: src,
      dst: dst,
      srcSup: srcSup,
      dstSup: dstSup,
      dstRrc: dstRrc,
      srcRsrc: srcRsrc,
      srcFacts: srcFacts,
      dstFacts: dstFacts,
      srcCaDir: srcCaDir,
      dstCaDir: dstDir / "state" / "ca",
      srcParty: srcParty,
      dstParty: dstParty,
      extraParty: extraParty,
      dstPort: dstPort,
      meterP: meterP,
      vaultP: vaultP,
      localMeterP: localMeterP,
      c1Rc: c1Rc,
      c2Rc: c2Rc,
      dstAdminRc: dstAdminRc,
      meterRoot: meterRoot,
      vaultRoot: vaultRoot,
      rcRoot: rcRoot,
      meterSchema: meterSchema,
      vaultSchema: vaultSchema,
    )

  proc settled*(src: plumbing.Engine, rsrc: RemoteSrc): bool =
    ## Whether the source `src` has acted on every change of its policy, and no
    ## evaluation of it runs or waits. One that a change overtakes is asked again,
    ## also when what needed it is gone by then. No clock tells: a worker that
    ## starts late asks late.
    #
    # The source part's once more: the end of one in the engine may have made it
    # ask between the two.
    rsrc.reevaluatedForTests and src.evaluationsForTests == 0 and
      rsrc.reevaluatedForTests

  proc finish*(p: RemotePair) =
    if p == nil:
      return
    p.src.shutdown()
    stopRemoteSrc(p.srcRsrc)
    stopRemote(p.srcSup, nil)
    discard p.src.close(initDuration(seconds = 10 * Slow))
    freeRemoteSrc(p.srcRsrc)
    freeRemote(p.srcSup, nil)
    if p.srcCaDir.len > 0:
      unwireAuthority(p.srcCaDir)
    if p.srcFacts != nil:
      freeSharedFacts(p.srcFacts)
    p.dst.shutdown()
    stopRemote(p.dstSup, p.dstRrc)
    discard p.dst.close(initDuration(seconds = 10 * Slow))
    freeRemote(p.dstSup, p.dstRrc)
    unwireAuthority(p.dstCaDir)
    freeSharedFacts(p.dstFacts)
