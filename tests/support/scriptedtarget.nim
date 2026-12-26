## Scripted TLS target for `test_remote_source.nim` (Step 5-7a-4; C8).
##
## Runs a `tls_fixtures` TLS server on a background thread with configurable
## scripted behaviors: honest/wrong/unenrolled TLS identity, malformed Hello
## responses, scripted `establish_route` descriptors (wrong runtime, unsupported
## profile, marked method in scope, valid descriptor with ticket counting), and
## unresponsive RC mode (for G575 stop deadline enforcement).

when defined(posix) or defined(windows):
  import std/[atomics, monotimes, os]
  when defined(posix):
    import std/posix
    import chronos/selectors2
  elif defined(windows):
    import ../../src/logos_core/transport/io/[sock, watch]
  import chronos
  import results
  import logos_sdk_common/cbor
  import logos_sdk_common/cbor/encode
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/hash/hashinput
  import logos_sdk_common/iface/[accept, outcome]
  import ../../src/logos_core/transport/[boundary, envelope, hello, limits]
  from ../../src/logos_core/transport/framing import MinFrameLimit, prefixOf
  import ../../src/logos_core/transport/tls
  import ../../src/logos_core/transport/tls/stream as tlsstream
  import ../../src/logos_core/testing/[slowdown, tls_fixtures]

  const FirstExpiryMs* = (when defined(windows): 15_000 else: 5_000) * min(Slow, 4)
    ## What a scripted route lives before its renewal, less what the target's
    ## clock in whole seconds rounds off: longer than establishing it, opening
    ## its session and asking for the renewal take together, which on a loaded
    ## Windows machine is several seconds. The cases wait for this end, and start
    ## again with a later one when those steps took more than half of it.

  type
    ScriptMode* = enum
      smOkRc ## accepts RC Hello and answers `get_self`
      smBadHelloModule ## HelloResponse names wrong module
      smBadHelloToken ## HelloResponse carries non-empty token
      smBadHelloRoot ## HelloResponse names wrong contract root
      smUnresponsiveRc ## completes RC Hello then never answers Requests (G575)
      smBadDescWrongRuntime ## establish_route returns descriptor naming wrong Runtime
      smBadDescQuic ## establish_route returns unsupported quic descriptor
      smBadDescMarked ## establish_route returns descriptor with marked method in scope
      smGoodDescRejectSession
        ## valid descriptor; rejects session Hello (counts ticket offers)
      smNotReadyState ## establish_route -> NOT_READY; list_modules returns `moduleState`
      smContinuation
        ## establish_route returns a route_continuation to `contRuntimeId`/`contPort`
      smNoResult ## establish_route returns neither a route nor a continuation
      smRenewWithSession ## renew_route illegally carries `session` (RUNTIME §9.3.16)
      smProviderSession ## accepts provider sessions and answers read + SessionRenewal

    RecordLie* = enum
      ## What does not hold in a route record the target returns.
      rlNone
      rlConsumer ## `consumer`: another module instance
      rlProviderRuntime ## `target_provider`: of another Runtime
      rlDescRuntime ## `invocation`: at another Runtime
      rlDescProvider ## `invocation`: of another provider
      rlDescProfile ## `invocation`: an Open Admission endpoint
      rlSecond ## `establish_route`: a second route, of another module instance
      rlPair ## `establish_route`: a second route that holds
      rlPartial ## `establish_route`: `partial`
      rlRoute ## `renew_route`: another route
      rlProvider ## another provider, in `invocation` too
      rlContract ## another contract
      rlAccess ## `renew_route`: a narrower access

    EstablishSeen* = tuple[key, provider: string]
      ## one `establish_route` Request: its key and its provider selector, or ""

    ScriptConfig* = object
      server*: Party ## identity presented in TLS handshake
      client*: Party ## client party accepted by pinnedCheck
      mode*: ScriptMode
      wrongRuntimeId*: string ## for smBadDescWrongRuntime
      providerName*: string ## provider module name in scripted descriptor
      providerRoot*: Digest ## expected_contract root in scripted descriptor
      providerAccess*: LogosNSRuntimeControlRouteAccess
      routeId*: string ## empty: another one for each `establish_route`
      descPort*: uint16 ## the descriptor's port; 0: this target's
      moduleState*: LogosNSRuntimeControlStateKind ## for smNotReadyState
      moduleReason*: string ## for smNotReadyState
      contRuntimeId*: string ## for smContinuation
      contPort*: uint16 ## for smContinuation
      contProvider*: string ## for smContinuation; empty: the target names none
      contFacadeProvider*: string ## for smContinuation
      contQuic*: bool ## for smContinuation: the target has a quic address
      contProfile*: string ## for smContinuation: the profile, if not Mutual's
      refusal*: ErrorCode ## for smNotReadyState: `establish_route`'s code, if not OK
      badSurface*: bool ## `describe_provider` gives a surface that is none
      replayed*: bool
        ## `establish_route` answers as a replay, without `invocation`, and
        ## `renew_route` with it
      expectSni*: string ## if non-empty, counts handshakes presenting this SNI

    WireConfig = object
      ## Value-only copy sent across `cfgChan` so no `P256Key` ref crosses
      ## threads (prevents ORC refcount data races when multiple scripted
      ## targets share a fixture `Party`).
      serverId: string
      serverKeyPkcs8: seq[byte]
      serverCert: seq[byte]
      clientId: string
      clientSpki: seq[byte]
      mode: ScriptMode
      wrongRuntimeId: string
      providerName: string
      providerRoot: Digest
      providerAccess: LogosNSRuntimeControlRouteAccess
      routeId: string
      descPort: uint16
      moduleState: LogosNSRuntimeControlStateKind
      moduleReason: string
      contRuntimeId: string
      contPort: uint16
      contProvider: string
      contFacadeProvider: string
      contQuic: bool
      contProfile: string
      refusal: ErrorCode
      badSurface: bool
      replayed: bool
      expectSni: string

    ScriptedTargetObj = object
      cfgChan: Channel[WireConfig]
      port*: uint16
      stopping: Atomic[bool]
      ready: Atomic[bool]
      accepts*: Atomic[int]
      sniMatches*: Atomic[int]
      hellos*: Atomic[int]
      rcRequests*: Atomic[int]
      ticketOffers*: Atomic[int]
      renewalRequests*: Atomic[int]
      renewalAction*: Atomic[int]
        ## for smProviderSession: 0=accept, 1=refuse(NOT_AUTHORISED), 2=stall, 3=bad refusal code
      nextExpiryOffsetMs*: Atomic[int64]
        ## if > 0, buildScriptedRecord uses nowPosix()*1000 + nextExpiryOffsetMs
      renewalTargetExpiryOffsetMs*: Atomic[int64]
        ## if > 0, smProviderSession SessionRenewalResult uses nowPosix()*1000 + this
      holdRenewalResult*: Atomic[bool]
      lie*: Atomic[int] ## the `RecordLie` of the route records from now on
      replayRenewals*: Atomic[bool]
        ## `renew_route` answers as a replay, without `invocation`
      tickets*: Atomic[int] ## the tickets returned; a ticket's first byte is its number
      ticketOffered*: Atomic[int] ## the number of the last one offered
      movedPort*: Atomic[int]
        ## if > 0, the port a descriptor names from now on, before `descPort`
      holdProvHello*: Atomic[bool]
        ## a provider session's Hello is answered once this is off
      endProvSession*: Atomic[bool]
        ## for smProviderSession: the provider sessions end while it is set
      refuseProvHello*: Atomic[bool]
        ## for smProviderSession: from now on a provider session's Hello is refused
      holdProvSubscribe*: Atomic[bool]
      provSubscribes*, provUnsubscribes*: Atomic[int]
      activeConns*: Atomic[int]
      closeRequests*: Atomic[int]
      holdEstablish*: Atomic[bool] ## `establish_route` is answered once this is off
      holdDescribe*: Atomic[bool] ## and so is `describe_provider`
      holdList*: Atomic[bool] ## and `list_modules`
      holdSelf*: Atomic[bool] ## and `get_self`
      holdHello*: Atomic[bool] ## and the Runtime Control Hello
      holdClose*: Atomic[bool] ## and `close_route`
      muteClose*: Atomic[bool] ## `close_route` gets no answer
      refusedWith*: Atomic[int]
        ## the code of the ProtocolError that answered the Hello response, or a
        ## length over the limit; -1: none
      cancels*: Atomic[int] ## in smUnresponsiveRc
      firstRequestTicks*: Atomic[int64]
        ## in smUnresponsiveRc: the monotonic time (`getMonoTime().ticks`) the
        ## first Request came at, 0 before one did (G1200)
      subscribes*, unsubscribes*: Atomic[int]
      emit*: Atomic[int] ## how many Events each subscription has had in all
      pumps: int
        ## on the server's thread: the spawned futures that have not ended
        ## (`pumpSpawned`, `endWhenTold`)
      endSubs*: Atomic[bool] ## from now on subscriptions are ended
      breakConns*: Atomic[bool] ## from now on a Request gets a malformed answer
      overLimit*: Atomic[bool]
        ## from now on a Request gets a length prefix over the limit
      hidden*: Atomic[bool]
        ## from now on the asking consumer may not see the provider: NOT_AUTHORISED
        ## where it is selected, and NOT_READY where none is
      otherStopped*: Atomic[bool]
        ## while hidden, `list_modules` shows another, stopped provider
      held*: Atomic[int] ## the Requests held so far
      stopped*: Atomic[bool]
        ## from now on the provider is `unloaded`, as for smNotReadyState
      establishCount: Atomic[int]
      establishes: Channel[EstablishSeen]
      tokens: Channel[seq[byte]] ## the token of each Runtime Control Hello
      thread: Thread[ptr ScriptedTargetObj]
      started: bool

    ScriptedTarget* = ptr ScriptedTargetObj

  proc freePort*(): uint16 =
    when defined(posix):
      let fd = socket(posix.AF_INET, posix.SOCK_STREAM, 0)
      doAssert fd.cint >= 0
      var sa: Sockaddr_in
      sa.sin_family = TSa_Family(posix.AF_INET)
      sa.sin_addr.s_addr = htonl(0x7f000001'u32)
      doAssert bindSocket(fd, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa))) == 0
      var slen = SockLen(sizeof(sa))
      doAssert getsockname(fd, cast[ptr SockAddr](addr sa), addr slen) == 0
      result = ntohs(sa.sin_port)
      discard posix.close(fd)
    elif defined(windows):
      var fd: cint = -1
      var port: uint16 = 0
      doAssert winTcpBindListen("127.0.0.1", 0, 1, addr fd, addr port) == 0
      result = port
      discard fdClose(fd)

  proc rcBoundaryForTarget*(): Boundary =
    let docs = rcDocuments()
    let set = acceptContractSet(docs[0], docs[1], docs[2], AcceptOptions(system: true))
      .expect("RC contract")
    boundary(set, set.primary.root).expect("RC boundary")

  const
    ScriptedProvider = "p-scripted"
    OtherProvider = "p-scripted-other"

  proc buildScriptedRecord(
      t: ScriptedTarget,
      cfg: WireConfig,
      routeId: string,
      who: LogosNSRuntimeModuleInstanceAddress,
      lie: RecordLie,
  ): LogosNSRuntimeControlRouteRecord =
    let descRuntime =
      if cfg.mode == smBadDescWrongRuntime:
        cfg.wrongRuntimeId
      elif lie == rlDescRuntime:
        cfg.clientId
      else:
        cfg.serverId
    let provider = if lie == rlProvider: OtherProvider else: ScriptedProvider
    var consumer = who
    if lie == rlConsumer:
      consumer.module_instance_id.add("-other")
    var root = @(cfg.providerRoot)
    if lie == rlContract:
      root[0] = root[0] xor 0xFF'u8
    var access = cfg.providerAccess
    if lie == rlAccess:
      access.methods = Opt.some(@[newSeq[byte](32)])
    let endpoint =
      if cfg.mode == smBadDescQuic:
        LogosNSRuntimeRemoteListenerAddress(
          kind:
            LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Quic_runtime_address,
          arm_logos_NS_runtime_Quic_runtime_address: LogosNSRuntimeQuicRuntimeAddress(
            host: "127.0.0.1", port: t.port, profile: "logos.remote.quic"
          ),
        )
      else:
        LogosNSRuntimeRemoteListenerAddress(
          kind:
            LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
          arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
            host: "127.0.0.1",
            port: (
              if t.movedPort.load > 0: uint16(t.movedPort.load)
              elif cfg.descPort > 0: cfg.descPort
              else: t.port
            ),
            profile: (
              if lie == rlDescProfile: "logos.remote.open.tls-tcp"
              else: "logos.remote.tls-tcp"
            ),
          ),
        )
    var tk = newSeq[byte](32)
    for i in 0 ..< tk.len:
      tk[i] = byte(i + 1)
    tk[0] = byte((t.tickets.fetchAdd(1) + 1) and 0xFF)
    let desc = LogosNSRuntimeControlInvocationDescriptorAR1Map(
      runtime: descRuntime,
      provider: (if lie == rlDescProvider: OtherProvider else: provider),
      endpoint: endpoint,
      ticket: tk,
    )
    LogosNSRuntimeControlRouteRecord(
      route: routeId,
      module: cfg.providerName,
      consumer: LogosNSRuntimeConsumerReference(
        kind:
          LogosNSRuntimeConsumerReferenceKind.logos_NS_runtime_Module_instance_address,
        arm_logos_NS_runtime_Module_instance_address: consumer,
      ),
      target_provider: LogosNSRuntimeModuleProviderAddress(
        runtime_instance_id:
          Opt.some(if lie == rlProviderRuntime: cfg.clientId else: cfg.serverId),
        provider: provider,
      ),
      state:
        LogosNSRuntimeControlRouteState(kind: LogosNSRuntimeControlRouteStateKind.Ready),
      access: access,
      expected_contract: Opt.some(SchemaCommitment(schema_root: root)),
      expires_at: Opt.some(
        uint64(
          nowPosix() * 1000 +
            (if t.nextExpiryOffsetMs.load > 0: t.nextExpiryOffsetMs.load else: 600_000)
        )
      ),
      invocation: Opt.some(
        LogosNSRuntimeControlInvocationDescriptor(
          kind: LogosNSRuntimeControlInvocationDescriptorKind.Case1, arm_1: desc
        )
      ),
    )

  proc buildScriptedEstablishResp(
      t: ScriptedTarget,
      cfg: WireConfig,
      routeId: string,
      who: LogosNSRuntimeModuleInstanceAddress,
  ): seq[byte] =
    let lie = RecordLie(t.lie.load)
    var resp = LogosNSRuntimeControlEstablishRouteResponse(
      routes: @[buildScriptedRecord(t, cfg, routeId, who, lie)]
    )
    if lie == rlSecond:
      resp.routes.add(buildScriptedRecord(t, cfg, routeId & "-2", who, rlConsumer))
    elif lie == rlPair:
      resp.routes.add(buildScriptedRecord(t, cfg, routeId & "-2", who, rlNone))
    elif lie == rlPartial:
      resp.partial = true
    if cfg.replayed:
      for rec in resp.routes.mitems:
        rec.invocation = Opt.none(LogosNSRuntimeControlInvocationDescriptor)
    encode(resp).get(@[])

  proc sendOkResponse*(
      s: TlsStream, rcB: Boundary, reqId: uint64, bare: string, respBytes: seq[byte]
  ): Future[void] {.async.} =
    let val = decodeCbor(respBytes).valueOr:
      return
    let comm = rcB.commitResponse(bare, val).valueOr:
      doAssert false, "scriptedtarget commitResponse(" & bare & ") failed: " & error.msg
      return
    let msg = encodeCbor(
      toCbor(
        Message(
          kind: mkResponse,
          response: Response(id: reqId, ok: true, resultMap: val, commitment: comm),
        )
      )
    )
    discard await s.writeFrame(msg)

  proc waitHeld(t: ScriptedTarget, on: ptr Atomic[bool]) {.async.} =
    if on[].load:
      discard t.held.fetchAdd(1)
      while on[].load and not t.stopping.load:
        await sleepAsync(milliseconds(5))

  proc endWhenTold(t: ScriptedTarget, s: TlsStream) {.async: (raises: []).} =
    inc t.pumps
    try:
      while not (t.endProvSession.load or t.stopping.load or s.isClosed):
        await sleepAsync(milliseconds(5))
    except CancelledError:
      discard
    if t.endProvSession.load:
      await s.close()
    dec t.pumps

  proc awaitRefusal(t: ScriptedTarget, s: TlsStream) {.async.} =
    ## The connection stays open until the source ends it.
    while not t.stopping.load:
      let f = await s.readFrame()
      if f.isErr or f.get.isNone:
        return
      let m = decodeMessage(f.get.get.body)
      if m.isOk and m.get.kind == mkProtocolError:
        t.refusedWith.store(ord(m.get.protocolError.code))

  proc badHello(t: ScriptedTarget, s: TlsStream, frame: seq[byte]) {.async.} =
    if (await s.writeFrame(frame)).isOk:
      await t.awaitRefusal(s)

  type EndedSubs = ref seq[uint64] ## ids a connection's Unsubscribes ended

  proc pump(
      t: ScriptedTarget, s: TlsStream, rcB: Boundary, sub: Subscribe, ended: EndedSubs
  ) {.async.} =
    ## The Events of one subscription, and its end. None follows the answer to
    ## its Unsubscribe [SPEC TRANSPORT l.567].
    let data = encode(
        LogosNSRuntimeControlInventoryChangedEvent(
          collection: LogosNSRuntimeControlInventoryCollection(
            kind: LogosNSRuntimeControlInventoryCollectionKind.Modules
          )
        )
      )
      .get(@[])
    let val = decodeCbor(data).valueOr:
      return
    let comm = rcB.commitEvent(sub.event, val).valueOr:
      doAssert false, "scriptedtarget commitEvent failed: " & error.msg
      return
    var sent = 0
    while not t.stopping.load and sub.id notin ended[]:
      if sent < t.emit.load:
        inc sent
        let w = await s.writeFrame(
          encodeCbor(
            toCbor(
              Message(
                kind: mkEvent,
                event: envelope.Event(
                  sub: sub.id, event: sub.event, data: val, commitment: comm
                ),
              )
            )
          )
        )
        if w.isErr:
          return
      elif t.endSubs.load:
        discard await s.writeFrame(
          encodeCbor(
            toCbor(
              Message(
                kind: mkSubscriptionEnd,
                subscriptionEnd: SubscriptionEnd(
                  id: sub.id, failure: InvocationFailure(code: ecNotAuthorised)
                ),
              )
            )
          )
        )
        return
      else:
        await sleepAsync(milliseconds(5))

  proc pumpSpawned(
      t: ScriptedTarget, s: TlsStream, rcB: Boundary, sub: Subscribe, ended: EndedSubs
  ) {.async: (raises: []).} =
    inc t.pumps
    try:
      await t.pump(s, rcB, sub, ended)
    except CatchableError:
      discard
    dec t.pumps

  proc handleConn(
      t: ScriptedTarget, cfg: WireConfig, s: TlsStream, rcB: Boundary
  ): Future[void] {.async.} =
    discard t.activeConns.fetchAdd(1)
    if cfg.expectSni.len > 0 and s.engine.serverNameSeen() == cfg.expectSni:
      discard t.sniMatches.fetchAdd(1)
    defer:
      discard t.activeConns.fetchSub(1)
      asyncSpawn s.close()
    let f = await s.readFrame()
    if f.isErr or f.get.isNone:
      return
    discard t.hellos.fetchAdd(1)
    let (h, _) = readHello(f.get.get.body).valueOr:
      return
    if h.module != "logos_runtime_control":
      # Provider session Hello: count every ticket offer even when refused!
      discard t.ticketOffers.fetchAdd(1)
      if h.token.len > 0:
        t.ticketOffered.store(int(h.token[0]))
      await t.waitHeld(addr t.holdProvHello)
      if cfg.mode == smProviderSession and not t.refuseProvHello.load:
        let okHello = helloRequest(h.module, @[], h.schema).valueOr:
          return
        if (await s.writeFrame(okHello)).isErr:
          return
        asyncSpawn t.endWhenTold(s)
        var nextRev = 0'u64
        while not t.stopping.load:
          let rf = await s.readFrame()
          if rf.isErr or rf.get.isNone:
            return
          let dm = decodeMessage(rf.get.get.body, defaultLimits().payloadDepth).valueOr:
            return
          case dm.kind
          of mkRequest:
            # Answer requests with a recognizable MODULE_ERROR so callers can
            # verify the provider session is alive before and after refusal.
            let errResp = encodeCbor(
              toCbor(
                Message(
                  kind: mkResponse,
                  response: Response(
                    id: dm.request.id,
                    ok: false,
                    failure: InvocationFailure(
                      code: ecModule, message: Opt.some("scripted-provider-alive")
                    ),
                  ),
                )
              )
            )
            discard await s.writeFrame(errResp)
          of mkSubscribe:
            discard t.provSubscribes.fetchAdd(1)
            await t.waitHeld(addr t.holdProvSubscribe)
            discard await s.writeFrame(
              encodeCbor(
                toCbor(
                  Message(
                    kind: mkSubscriptionResult,
                    subscriptionResult:
                      SubscriptionResult(id: dm.subscribe.id, operation: mkSubscribe),
                  )
                )
              )
            )
          of mkUnsubscribe:
            discard t.provUnsubscribes.fetchAdd(1)
            discard await s.writeFrame(
              encodeCbor(
                toCbor(
                  Message(
                    kind: mkSubscriptionResult,
                    subscriptionResult: SubscriptionResult(
                      id: dm.unsubscribe.id, operation: mkUnsubscribe
                    ),
                  )
                )
              )
            )
          of mkSessionRenewal:
            discard t.renewalRequests.fetchAdd(1)
            await t.waitHeld(addr t.holdRenewalResult)
            let ex = dm.sessionRenewal.exchange
            let act = t.renewalAction.load
            if act == 0:
              inc nextRev
              let off =
                if t.renewalTargetExpiryOffsetMs.load > 0:
                  t.renewalTargetExpiryOffsetMs.load
                elif t.nextExpiryOffsetMs.load > 0:
                  t.nextExpiryOffsetMs.load
                else:
                  600_000'i64
              let okFrame = encodeCbor(
                toCbor(
                  Message(
                    kind: mkSessionRenewalResult,
                    sessionRenewalResult: SessionRenewalResult(
                      exchange: ex,
                      revision: nextRev,
                      ok: true,
                      expiresAt: uint64(nowPosix() * 1000 + off),
                    ),
                  )
                )
              )
              discard await s.writeFrame(okFrame)
            elif act == 1:
              let errFrame = encodeCbor(
                toCbor(
                  Message(
                    kind: mkSessionRenewalResult,
                    sessionRenewalResult: SessionRenewalResult(
                      exchange: ex,
                      revision: nextRev,
                      ok: false,
                      failure: InvocationFailure(
                        code: ecNotAuthorised, message: Opt.some("scripted refusal")
                      ),
                    ),
                  )
                )
              )
              discard await s.writeFrame(errFrame)
            elif act == 2:
              # Stall intentionally so source times out and returns `unconfirmed`.
              discard
            elif act == 3:
              let badFrame = encodeCbor(
                toCbor(
                  Message(
                    kind: mkSessionRenewalResult,
                    sessionRenewalResult: SessionRenewalResult(
                      exchange: ex,
                      revision: nextRev,
                      ok: false,
                      failure: InvocationFailure(
                        code: ecTransport, message: Opt.some("illegal refusal code")
                      ),
                    ),
                  )
                )
              )
              discard await s.writeFrame(badFrame)
          of mkProtocolError:
            t.refusedWith.store(ord(dm.protocolError.code))
          else:
            discard
        return
      let errFrame = encodeCbor(
        toCbor(
          Message(
            kind: mkProtocolError,
            protocolError: InvocationFailure(
              code: ecNotAuthorised, message: Opt.some("scripted refusal")
            ),
          )
        )
      )
      await t.badHello(s, errFrame)
      return
    # RC Hello
    t.tokens.send(h.token)
    let who = LogosNSRuntimeModuleInstanceAddress.decode(h.token).valueOr:
      return
    await t.waitHeld(addr t.holdHello)
    case cfg.mode
    of smBadHelloModule:
      let bad = helloRequest("meter_module", @[], rcB.selected).valueOr:
        return
      await t.badHello(s, bad)
      return
    of smBadHelloToken:
      let bad = helloRequest("logos_runtime_control", @[0x01'u8], rcB.selected).valueOr:
        return
      await t.badHello(s, bad)
      return
    of smBadHelloRoot:
      var wrongRoot: Digest
      wrongRoot[0] = 0xAB'u8
      let bad = helloRequest("logos_runtime_control", @[], wrongRoot).valueOr:
        return
      await t.badHello(s, bad)
      return
    else:
      let okHello = helloRequest("logos_runtime_control", @[], rcB.selected).valueOr:
        return
      let w = await s.writeFrame(okHello)
      if w.isErr:
        return

    if cfg.mode == smUnresponsiveRc:
      while not t.stopping.load:
        let rf = await s.readFrame()
        if rf.isErr or rf.get.isNone:
          return
        discard t.rcRequests.fetchAdd(1)
        var none = 0'i64
        discard t.firstRequestTicks.compareExchange(none, getMonoTime().ticks)
        let dm = decodeMessage(rf.get.get.body, defaultLimits().payloadDepth)
        if dm.isOk and dm.get.kind == mkCancel:
          discard t.cancels.fetchAdd(1)
        # Intentionally never answer; keep connection open until client closes!
      return

    let ended = new EndedSubs
    while not t.stopping.load:
      let rf = await s.readFrame()
      if rf.isErr or rf.get.isNone:
        return
      discard t.rcRequests.fetchAdd(1)
      let dm = decodeMessage(rf.get.get.body, defaultLimits().payloadDepth).valueOr:
        return
      if dm.kind in {mkSubscribe, mkUnsubscribe}:
        let id = if dm.kind == mkSubscribe: dm.subscribe.id else: dm.unsubscribe.id
        if dm.kind == mkUnsubscribe:
          ended[].add(id)
        discard await s.writeFrame(
          encodeCbor(
            toCbor(
              Message(
                kind: mkSubscriptionResult,
                subscriptionResult: SubscriptionResult(id: id, operation: dm.kind),
              )
            )
          )
        )
        if dm.kind == mkSubscribe:
          discard t.subscribes.fetchAdd(1)
          asyncSpawn t.pumpSpawned(s, rcB, dm.subscribe, ended)
        else:
          discard t.unsubscribes.fetchAdd(1)
        continue
      if dm.kind != mkRequest:
        continue
      let req = dm.request
      if t.overLimit.load:
        discard s.engine.writeApp(prefixOf(MinFrameLimit + 1))
        # Sends the prefix too; the source reads no byte of a body.
        discard await s.writeFrame(@[0xA0'u8])
        await t.awaitRefusal(s)
        return
      if t.breakConns.load:
        discard await s.writeFrame(@[0xA0'u8])
        continue
      if req.methodName == "get_self":
        await t.waitHeld(addr t.holdSelf)
        let resp = encode(
          LogosNSRuntimeControlGetSelfResponse(
            consumer: LogosNSRuntimeModuleInstanceAddress(
              runtime_instance_id: cfg.clientId, module_instance_id: "c1"
            )
          )
        ).valueOr:
          return
        await sendOkResponse(s, rcB, req.id, "get_self", resp)
      elif req.methodName == "establish_route":
        let er = LogosNSRuntimeControlEstablishRouteRequest.decode(
          encodeCbor(req.params)
        ).valueOr:
          return
        let nth = t.establishCount.fetchAdd(1) + 1
        t.establishes.send(
          (
            key: er.request_key,
            provider: (if er.provider.isSome: er.provider.get.provider else: ""),
          )
        )
        let stopped = t.stopped.load
        let hidden = t.hidden.load
        await t.waitHeld(addr t.holdEstablish)
        if cfg.mode == smNotReadyState or stopped or hidden:
          let errResp = encodeCbor(
            toCbor(
              Message(
                kind: mkResponse,
                response: Response(
                  id: req.id,
                  ok: false,
                  failure: InvocationFailure(
                    code: (
                      if hidden and er.provider.isSome: ecNotAuthorised
                      elif cfg.refusal == ecOk: ecNotReady
                      else: cfg.refusal
                    ),
                    message: Opt.some(
                      if cfg.moduleReason.len > 0:
                        cfg.moduleReason
                      else:
                        "scripted not ready"
                    ),
                  ),
                ),
              )
            )
          )
          discard await s.writeFrame(errResp)
        elif cfg.mode == smContinuation:
          let fp =
            if cfg.contFacadeProvider.len > 0: cfg.contFacadeProvider else: "fac-hop"
          let address =
            if cfg.contQuic:
              LogosNSRuntimeControlRuntimeAddress(
                kind:
                  LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_Quic_runtime_address,
                arm_logos_NS_runtime_Quic_runtime_address: LogosNSRuntimeQuicRuntimeAddress(
                  host: "127.0.0.1", port: cfg.contPort, profile: "logos.remote.quic"
                ),
              )
            else:
              LogosNSRuntimeControlRuntimeAddress(
                kind:
                  LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
                arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
                  host: "127.0.0.1",
                  port: cfg.contPort,
                  profile: (
                    if cfg.contProfile.len > 0: cfg.contProfile
                    else: "logos.remote.tls-tcp"
                  ),
                ),
              )
          let cont = LogosNSRuntimeControlRouteContinuation(
            provider: LogosNSRuntimeModuleProviderAddress(
              runtime_instance_id: Opt.some(cfg.serverId), provider: fp
            ),
            target: LogosNSRuntimeControlRemoteProviderTarget(
              runtime: LogosNSRuntimeControlRuntimeEndpoint(
                runtime_instance_id: Opt.some(cfg.contRuntimeId), address: address
              ),
              provider: (
                if cfg.contProvider.len > 0: Opt.some(cfg.contProvider)
                else: Opt.none(string)
              ),
            ),
          )
          let resp = encode(
              LogosNSRuntimeControlEstablishRouteResponse(continuations: @[cont])
            )
            .get(@[])
          await sendOkResponse(s, rcB, req.id, "establish_route", resp)
        elif cfg.mode == smNoResult:
          let resp = encode(LogosNSRuntimeControlEstablishRouteResponse()).get(@[])
          await sendOkResponse(s, rcB, req.id, "establish_route", resp)
        else:
          var rid = cfg.routeId
          if rid.len == 0:
            rid = "route-scripted-" & $nth
          let resp = buildScriptedEstablishResp(t, cfg, rid, who)
          await sendOkResponse(s, rcB, req.id, "establish_route", resp)
      elif req.methodName == "renew_route" and (
        cfg.replayed or
        cfg.mode in {smGoodDescRejectSession, smRenewWithSession, smProviderSession}
      ):
        let rr = LogosNSRuntimeControlRenewRouteRequest.decode(encodeCbor(req.params)).valueOr:
          return
        let lie = RecordLie(t.lie.load)
        var renewResp = LogosNSRuntimeControlRenewRouteResponse(
          route: buildScriptedRecord(
            t, cfg, (if lie == rlRoute: rr.route & "-other" else: rr.route), who, lie
          )
        )
        if t.replayRenewals.load:
          renewResp.route.invocation =
            Opt.none(LogosNSRuntimeControlInvocationDescriptor)
        if cfg.mode == smRenewWithSession:
          renewResp.session = Opt.some(
            LogosNSRuntimeControlRenewalSessionOutcome(
              kind:
                LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_not_continued,
              arm_logos_NS_runtime_control_Renewal_session_not_continued: LogosNSRuntimeControlRenewalSessionNotContinued(
                outcome: "not-continued"
              ),
            )
          )
        let resp = encode(renewResp).get(@[])
        await sendOkResponse(s, rcB, req.id, "renew_route", resp)
      elif req.methodName == "close_route":
        discard t.closeRequests.fetchAdd(1)
        if t.muteClose.load:
          continue
        await t.waitHeld(addr t.holdClose)
        let cr = LogosNSRuntimeControlCloseRouteRequest.decode(encodeCbor(req.params)).valueOr:
          return
        let resp = encode(
            LogosNSRuntimeControlCloseRouteResponse(
              route: cr.route,
              state: LogosNSRuntimeControlRouteState(
                kind: LogosNSRuntimeControlRouteStateKind.Closed
              ),
            )
          )
          .get(@[])
        await sendOkResponse(s, rcB, req.id, "close_route", resp)
      elif req.methodName == "list_modules" and t.hidden.load:
        var resp = LogosNSRuntimeControlListModulesResponse()
        if t.otherStopped.load:
          resp.modules.add(
            LogosNSRuntimeControlModuleRecord(
              module: cfg.providerName,
              provider: Opt.some(
                LogosNSRuntimeModuleProviderAddress(
                  runtime_instance_id: Opt.some(cfg.serverId), provider: "p-other"
                )
              ),
              state: LogosNSRuntimeControlState(
                kind: LogosNSRuntimeControlStateKind.Unloaded
              ),
              mode:
                LogosNSRuntimeControlMode(kind: LogosNSRuntimeControlModeKind.Direct),
            )
          )
        await t.waitHeld(addr t.holdList)
        await sendOkResponse(s, rcB, req.id, "list_modules", encode(resp).get(@[]))
      elif req.methodName == "list_modules" and
          (cfg.mode == smNotReadyState or t.stopped.load):
        let rec = LogosNSRuntimeControlModuleRecord(
          module: (if cfg.providerName.len > 0: cfg.providerName else: "meter_module"),
          provider: Opt.some(
            LogosNSRuntimeModuleProviderAddress(
              runtime_instance_id: Opt.some(cfg.serverId), provider: ScriptedProvider
            )
          ),
          state: LogosNSRuntimeControlState(
            kind: (
              if t.stopped.load: LogosNSRuntimeControlStateKind.Unloaded
              else: cfg.moduleState
            )
          ),
          mode: LogosNSRuntimeControlMode(kind: LogosNSRuntimeControlModeKind.Direct),
          primary_contract: Opt.some(SchemaCommitment(schema_root: @(cfg.providerRoot))),
          reason: (
            if cfg.moduleReason.len > 0: Opt.some(cfg.moduleReason)
            else: Opt.none(string)
          ),
        )
        let resp =
          encode(LogosNSRuntimeControlListModulesResponse(modules: @[rec])).get(@[])
        await sendOkResponse(s, rcB, req.id, "list_modules", resp)
      elif req.methodName == "describe_provider" and cfg.badSurface:
        let resp = encode(
            LogosNSRuntimeControlDescribeProviderResponse(
              provider: LogosNSRuntimeModuleProviderAddress(
                runtime_instance_id: Opt.some(cfg.serverId), provider: ScriptedProvider
              ),
              surface: @[0xA0'u8],
            )
          )
          .get(@[])
        await sendOkResponse(s, rcB, req.id, "describe_provider", resp)
      else:
        if req.methodName == "describe_provider":
          await t.waitHeld(addr t.holdDescribe)
        let errResp = encodeCbor(
          toCbor(
            Message(
              kind: mkResponse,
              response: Response(
                id: req.id, ok: false, failure: InvocationFailure(code: ecNotAuthorised)
              ),
            )
          )
        )
        discard await s.writeFrame(errResp)

  proc runServer(t: ScriptedTarget, cfg: WireConfig) {.async.} =
    let serverKey = fromPkcs8(cfg.serverKeyPkcs8).valueOr:
      t.ready.store(true)
      return
    defer:
      serverKey.free()
    let ctx = newTlsContext(tlsServer, cfg.serverCert).valueOr:
      t.ready.store(true)
      return
    defer:
      ctx.free()
    let reg = newStreamRegistry()
    let signer = keySigner(serverKey, tlsServer)
    let peer = pinnedCheck([Party(id: cfg.clientId, spki: cfg.clientSpki)])
    let rcB = rcBoundaryForTarget()
    let handler: StreamHandler = proc(
        s: TlsStream
    ): Future[void] {.async: (raises: []), gcsafe.} =
      discard t.accepts.fetchAdd(1)
      try:
        await handleConn(t, cfg, s, rcB)
      except CatchableError:
        discard
    let srv = tlsstream.serve(
      "127.0.0.1", 0, ctx, peer, signer, fastConfig(5_000), handler, reg
    ).valueOr:
      t.ready.store(true)
      return
    t.port = srv.localPort
    t.ready.store(true)
    while not t.stopping.load:
      try:
        await sleepAsync(milliseconds(25))
      except CatchableError:
        break
    await reg.closeAll()
    await srv.close()
    while t.pumps > 0: # asleep since before `stopping`: a future left is a leak
      await sleepAsync(milliseconds(1))

  proc serverThread(t: ScriptedTarget) {.thread.} =
    let cfg = t.cfgChan.recv()
    try:
      waitFor runServer(t, cfg)
    except CatchableError:
      discard
    let disp = getThreadDispatcher()
    when defined(posix):
      discard disp.getIoHandler().close2()
    elif defined(windows):
      watchCloseDispatcher()
    disp.callbacks.clear()
    setThreadDispatcher(nil)

  proc startScriptedTarget*(cfg: ScriptConfig): ScriptedTarget =
    let wire = WireConfig(
      serverId: cfg.server.id,
      serverKeyPkcs8: cfg.server.key.toPkcs8().get,
      serverCert: cfg.server.cert,
      clientId: cfg.client.id,
      clientSpki: cfg.client.spki,
      mode: cfg.mode,
      wrongRuntimeId: cfg.wrongRuntimeId,
      providerName: cfg.providerName,
      providerRoot: cfg.providerRoot,
      providerAccess: cfg.providerAccess,
      routeId: cfg.routeId,
      descPort: cfg.descPort,
      moduleState: cfg.moduleState,
      moduleReason: cfg.moduleReason,
      contRuntimeId: cfg.contRuntimeId,
      contPort: cfg.contPort,
      contProvider: cfg.contProvider,
      contFacadeProvider: cfg.contFacadeProvider,
      contQuic: cfg.contQuic,
      contProfile: cfg.contProfile,
      refusal: cfg.refusal,
      badSurface: cfg.badSurface,
      replayed: cfg.replayed,
      expectSni: cfg.expectSni,
    )
    let t = createShared(ScriptedTargetObj)
    t.refusedWith.store(-1)
    t.cfgChan.open()
    t.establishes.open()
    t.tokens.open()
    t.cfgChan.send(wire)
    try:
      createThread(t.thread, serverThread, t)
      t.started = true
    except ResourceExhaustedError:
      t.ready.store(true)
    while not t.ready.load:
      sleep(5)
    # Its own port from the start: one picked first and listened on later can be
    # somebody else's by then.
    doAssert t.port != 0, "the scripted target does not listen"
    t

  proc stopScriptedTarget*(t: ScriptedTarget) =
    if t == nil:
      return
    t.stopping.store(true)
    if t.started:
      joinThread(t.thread)
      t.started = false
    t.cfgChan.close()
    while t.establishes.tryRecv()[0]:
      discard # a closed channel keeps what nobody read
    t.establishes.close()
    while t.tokens.tryRecv()[0]:
      discard
    t.tokens.close()
    freeShared(t)

  proc seenEstablishes*(t: ScriptedTarget): seq[EstablishSeen] =
    ## The `establish_route` Requests since the last call, in order.
    while true:
      let (some, e) = t.establishes.tryRecv()
      if not some:
        return
      result.add(e)

  proc seenTokens*(t: ScriptedTarget): seq[seq[byte]] =
    ## The tokens of the Runtime Control Hellos since the last call, in order.
    while true:
      let (some, k) = t.tokens.tryRecv()
      if not some:
        return
      result.add(k)
