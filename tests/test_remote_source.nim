## Remote routes on the source side (Step 5-7a-4; DECISIONS G416, G572, G574,
## G575; RUNTIME §4.4, §9.3; INTERFACE §5.2; TRANSPORT §8.1.1, §8.4.1).
##
## Covers both an honest two-Runtime pair (`support/remotepair.nim`, real built-in
## Capability Authority on target and optional real CA on source) and a scripted
## TLS target (`support/scriptedtarget.nim`) for adversarial Hello, peer identity,
## descriptor validation, ticket offer counting, marked-method refusal, dial-side
## handshake failure folding, and G575 stop-deadline enforcement.

when defined(posix) or defined(windows):
  import
    std/[algorithm, atomics, monotimes, os, sequtils, strutils, times, typedthreads]
  import unittest2
  import logos_sdk_common/testing/repopaths
  import ./support/requirelog
  import results
  import logos_sdk_common/abi/types
  from logos_sdk_common/base/clock import nil
  import logos_sdk_common/cbor
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/iface/[accept, outcome]
  import logos_sdk_common/testing/specdata
  import logos_sdk/testing/generated/[meter_module_calls, meter_module_types]
  from logos_sdk/testing/fixtures/meter_impl import nil
  import
    ../src/logos_core/runtime/
      [authz, engine, plumbing, remoterecords, remotesrc, remotesup]
  from ../src/logos_core/authority/provider import authorityFor
  from ../src/logos_core/authority/core import replacePolicy
  from ../src/logos_core/authority/scopes import GrantStatusKind
  from ../src/logos_core/runtime/remoterc import setCloseRouteDelayForTests
  import
    ../src/logos_core/testing/
      [modulehostbuild, remotebuild, shortdir, signals, slowdown, tls_fixtures]
  from ../src/logos_core/remote/failfold import FoldWindowMs
  from ../src/logos_core/transport/tls/params import FailureCause, HandshakeFailure
  import
    ./support/[
      fakeca, freeports, heldsession, openraces, ownbindings, realend, remotepair,
      scriptedtarget,
    ]
  when defined(windows):
    import ./support/winproc
  else:
    from std/posix import SIGKILL

  let
    repo = repoRoot(1)
    work = scratchBase(repo / "build") / "remote-source"
  removeDir(work)
  createDir(work)

  let
    shortBase = makeShortBase("lcnrs", "/c999/src/logos_remote_12345678.sock")
    partyA = newParty(IdA)
    partyB = newParty(IdB)
    partyC = newParty(IdC)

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

  proc connectBytes(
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

  proc connectRem(
      rc: ptr LogosRuntimeControlBinding,
      runtimeId: string,
      port: uint16,
      rcRoot: Digest,
      outB: var LogosRuntimeControlBinding,
  ): tuple[code: ErrorCode, msg: string] =
    rc.connectBytes(endpointBytes(runtimeId, port), rcRoot, outB)

  func noBinding(b: LogosRuntimeControlBinding): bool =
    ## [SPEC INTERFACE l.3887] What a failed `connect_remote` leaves.
    b.vtable == nil and b.state == nil

  proc selfOn(
      rb: ptr LogosRuntimeControlBinding
  ): tuple[code: ErrorCode, runtime, consumer: string] =
    ## `get_self`: the consumer the target serves the binding for.
    let r = rcCall(rb, "get_self", @[0xA0'u8])
    result.code = r.code
    if r.code == ecOk:
      let me = LogosNSRuntimeControlGetSelfResponse.decode(r.bytes).tryGet.consumer
      result.runtime = me.runtime_instance_id
      result.consumer = me.module_instance_id

  proc targetLines(p: RemotePair): seq[string] =
    ## [RUN-0587] The source's retained records of its failed handshakes.
    for line in p.src.diagnostics():
      let i = line.find("remote target: ")
      if i >= 0:
        result.add(line[i .. ^1])

  proc establishOn(
      rb: ptr LogosRuntimeControlBinding,
      key: string,
      root: Digest,
      provider: string,
      access = LogosNSRuntimeControlRouteAccess(),
  ): tuple[code: ErrorCode, routes: seq[LogosNSRuntimeControlRouteRecord], msg: string] =
    let req = encode(
      LogosNSRuntimeControlEstablishRouteRequest(
        request_key: key,
        contract: SchemaCommitment(schema_root: @root),
        cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
          kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
        ),
        provider: Opt.some(LogosNSRuntimeModuleProviderAddress(provider: provider)),
        access: access,
      )
    ).tryGet
    let r = rcCall(rb, "establish_route", req)
    if r.code != ecOk:
      return (r.code, @[], r.msg)
    let resp = LogosNSRuntimeControlEstablishRouteResponse.decode(r.bytes).tryGet
    (ecOk, resp.routes, "")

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

  template until(cond: untyped): bool =
    waitUntil(
      proc(): bool =
        cond
    )

  var
    asyncDoneFlag: Atomic[bool]
    asyncDoneCode: Atomic[int]
    evCount: Atomic[int]

  # [G1528] How many processes the supervisors saw end by `signalPid(_, SIGKILL)`.
  var errorEnds: Atomic[int]

  proc countErrorEnd(data: pointer, text: string) {.nimcall, gcsafe, raises: [].} =
    const how =
      when defined(windows):
        "exited with status -1073741510" # 0xC000013A
      else:
        "ended by signal 9"
    if how in text:
      discard errorEnds.fetchAdd(1)

  proc onAsyncDone(
      userData: pointer,
      res: LogosResult,
      buf: ptr UncheckedArray[uint8],
      len: csize_t,
      owner: LogosResponseOwner,
  ) {.cdecl, gcsafe, raises: [].} =
    asyncDoneCode.store(int(res.code))
    if owner.release != nil:
      owner.release(owner.state)
    asyncDoneFlag.store(true)

  proc onMeterEvent(
      name: cstring, data: ptr UncheckedArray[uint8], len: csize_t, userData: pointer
  ) {.cdecl, gcsafe, raises: [].} =
    discard evCount.fetchAdd(1)

  # Helpers for G575 unresponsive-target thread test
  type HangArgs = object
    rb: ptr LogosRuntimeControlBinding
    done: ptr Atomic[bool]
    code: ptr Atomic[int]

  proc hangThread(a: HangArgs) {.thread.} =
    let r = rcCall(a.rb, "get_self", @[0xA0'u8])
    a.code[].store(ord(r.code))
    a.done[].store(true)

  suite "run.remote_source: honest two-Runtime pair (G416, G572, G574)":
    test "[RUN-0043] [RUN-0044] [RUN-0337] [RUN-0341] [IFC-0493] [IFC-0494] [IFC-0498] connect_remote, establish, materialize, call, async RC, subscribe, and release leaving sessions open":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()

      var rb: LogosRuntimeControlBinding
      let cr = connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb)
      if cr.code != ecOk:
        echo "connectRem FAILED: code=", cr.code, " msg=", cr.msg
      require cr.code == ecOk
      require rb.vtable != nil

      # [IFC-0494] connect_remote on acquired remote binding -> INVALID_PARAMS
      var rb2: LogosRuntimeControlBinding
      let nested = connectRem(addr rb, partyB.id, p.dstPort, p.rcRoot, rb2)
      check nested.code == ecInvalidParams
      check rb2.vtable == nil

      # Async call on remote binding (`list_routes` or `get_readiness`)
      asyncDoneFlag.store(false)
      asyncDoneCode.store(-1)
      let empty = @[0xA0'u8]
      var opts = LogosAsyncOptions(
        abiVersion: AsyncCallAbiVersion, structSize: csize_t(sizeof(LogosAsyncOptions))
      )
      var cbs = LogosAsyncCallbacks(
        abiVersion: AsyncCallAbiVersion,
        structSize: csize_t(sizeof(LogosAsyncCallbacks)),
        complete: onAsyncDone,
      )
      var ac: LogosAsyncCall
      let pr = rb.vtable.prepareCall(
        addr rb,
        "list_routes",
        cast[ptr UncheckedArray[uint8]](unsafeAddr empty[0]),
        csize_t(empty.len),
        addr opts,
        addr cbs,
        addr ac,
      )
      check ErrorCode(pr.code) == ecOk
      ac.vtable.submit(addr ac)
      check waitUntil(
        proc(): bool =
          asyncDoneFlag.load
      )
      check ErrorCode(asyncDoneCode.load) == ecOk
      ac.vtable.release(addr ac)

      # Establish remote route to meter-1
      let est = establishOn(addr rb, "k1", p.meterRoot, p.meterP)
      check est.code == ecOk
      check est.routes.len == 1
      let routeId = est.routes[0].route
      check est.routes[0].consumer.arm_logos_NS_runtime_Module_instance_address.runtime_instance_id ==
        partyA.id
      check est.routes[0].consumer.arm_logos_NS_runtime_Module_instance_address.module_instance_id ==
        "c1"

      # Materialize through remote binding
      var h: LogosRouteHandle
      let mat = materializeOn(addr rb, routeId, p.meterRoot, p.meterSchema, h)
      if mat.code != ecOk:
        echo "materialize FAILED: code=", mat.code, " msg=", mat.msg
      require mat.code == ecOk
      require h.vtable != nil

      # [RUN-0341] Releasing the remote binding closes the RC
      # connection while leaving established routes and open sessions usable.
      rb.vtable.release(addr rb)

      # Call meter_module.read over the remote provider session
      let readReq = encode(MeterReadRequest(channel: 1)).tryGet
      let readRes = callRoute(addr h, "read", readReq)
      check readRes.code == ecOk
      let reading = MeterReadResponse.decode(readRes.bytes).tryGet
      check reading.label.len > 0

      # Subscribe to meter event over remote provider session (channel 15 publishes meter.changed_event)
      evCount.store(0)
      var subId: LogosSubscriptionId
      let sr =
        h.vtable.subscribe(addr h, "meter.changed_event", onMeterEvent, nil, addr subId)
      check ErrorCode(sr.code) == ecOk
      let pubReq = encode(MeterReadRequest(channel: 15)).tryGet
      let pubRes = callRoute(addr h, "read", pubReq)
      check pubRes.code == ecOk
      check waitUntil(
        proc(): bool =
          evCount.load >= 1
      )
      check ErrorCode(h.vtable.unsubscribe(addr h, subId).code) == ecOk

      h.vtable.release(addr h)

    test "[TRN-0239] [TRN-0422] [TRN-0437] [RUN-1125] [TXT-0163] single-use ticket local refusal, local renew_route/close_route forwarding via G572 once-only connection, and consumer isolation":
      setCloseCallMsForTests(5_000 * Slow) # its `close_route` is answered [G1352]
      defer:
        setCloseCallMsForTests(0)
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(dstAllowVault: true, withSecondConsumer: true),
      )
      defer:
        p.finish()

      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      let est = establishOn(addr rb, "k-once", p.meterRoot, p.meterP)
      check est.code == ecOk
      let routeId = est.routes[0].route

      # First materialize spends the one-time ticket and opens the shared session.
      var h1: LogosRouteHandle
      require materializeOn(addr rb, routeId, p.meterRoot, p.meterSchema, h1).code ==
        ecOk
      # [SPEC RUNTIME §4.1] Second materialize while h1 is live shares the live
      # remote provider session without spending another ticket.
      var h2: LogosRouteHandle
      require materializeOn(addr rb, routeId, p.meterRoot, p.meterSchema, h2).code ==
        ecOk
      let readReq = encode(MeterReadRequest(channel: 2)).tryGet
      check callRoute(addr h2, "read", readReq).code == ecOk
      # After releasing all handles (closing the shared session), materialize
      # with no live session and no unused ticket fails locally with NOT_READY.
      h1.vtable.release(addr h1)
      h2.vtable.release(addr h2)
      var hNoTicket: LogosRouteHandle
      check materializeOn(addr rb, routeId, p.meterRoot, p.meterSchema, hNoTicket).code ==
        ecNotReady

      # Release the remote binding so renew_route/close_route must use G572 once-only conn
      rb.vtable.release(addr rb)

      # [RUN-1125] c2 naming c1's remote route gets NOT_AUTHORISED
      let renOther = rcCall(
        p.c2Rc,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(request_key: "r-other", route: routeId)
        ).tryGet,
      )
      check renOther.code == ecNotAuthorised

      # [TXT-0163] [G572] c1 renews its remote route through its LOCAL binding
      let renOk = rcCall(
        p.c1Rc,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(request_key: "r-c1", route: routeId)
        ).tryGet,
      )
      check renOk.code == ecOk
      let renResp = LogosNSRuntimeControlRenewRouteResponse.decode(renOk.bytes).tryGet
      check renResp.session.isSome
      check renResp.session.get.kind ==
        LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_not_continued

      # Materializing the locally-renewed remote route through LOCAL binding succeeds!
      var h3: LogosRouteHandle
      require materializeOn(p.c1Rc, routeId, p.meterRoot, p.meterSchema, h3).code == ecOk
      let r3 = callRoute(addr h3, "read", readReq)
      check r3.code == ecOk

      # [G572] c1 closes its remote route through its LOCAL binding
      let clsOk = rcCall(
        p.c1Rc,
        "close_route",
        encode(LogosNSRuntimeControlCloseRouteRequest(route: routeId)).tryGet,
      )
      checkpoint("close_route said: " & clsOk.msg)
      check clsOk.code == ecOk

      # Subsequent call on h3 fails NOT_READY
      check callRoute(addr h3, "read", readReq).code == ecNotReady

      h3.vtable.release(addr h3)

    test "[SPEC RUNTIME l.3072-3081] an establish_route or renew_route replay over a remote binding returns its retained record, without `invocation`":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      let first = establishOn(addr rb, "k-replay", p.meterRoot, p.meterP)
      require first.code == ecOk
      check first.routes[0].invocation.isSome
      let again = establishOn(addr rb, "k-replay", p.meterRoot, p.meterP)
      require again.code == ecOk
      require again.routes.len == 1
      check again.routes[0].route == first.routes[0].route
      check again.routes[0].invocation.isNone
      # The replay took nothing from the route: its ticket is still there.
      let route = first.routes[0].route
      var h: LogosRouteHandle
      require materializeOn(addr rb, route, p.meterRoot, p.meterSchema, h).code == ecOk
      let readReq = encode(MeterReadRequest(channel: 1)).tryGet
      check callRoute(addr h, "read", readReq).code == ecOk
      h.vtable.release(addr h)
      # A replayed route gets its next descriptor through `renew_route` (l.3081),
      # whose own replay has none either.
      proc renewed(): LogosNSRuntimeControlRenewRouteResponse =
        let r = rcCall(
          addr rb,
          "renew_route",
          encode(
            LogosNSRuntimeControlRenewRouteRequest(request_key: "k-ren", route: route)
          ).tryGet,
        )
        check r.code == ecOk
        if r.code == ecOk:
          result = LogosNSRuntimeControlRenewRouteResponse.decode(r.bytes).tryGet

      check renewed().route.invocation.isSome
      check renewed().route.invocation.isNone
      require materializeOn(addr rb, route, p.meterRoot, p.meterSchema, h).code == ecOk
      check callRoute(addr h, "read", readReq).code == ecOk
      h.vtable.release(addr h)

    test "[SPEC RUNTIME l.3079-3082] a replayed route this Runtime has no record of is renewed for its next descriptor":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      # The first answer is lost with its connection: the target keeps the result.
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smGoodDescRejectSession,
          providerName: MeterModule,
          providerRoot: p.meterRoot,
          routeId: "route-replayed",
          replayed: true,
        )
      )
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      let est = establishOn(addr rb, "k-lost", p.meterRoot, "p-scripted")
      require est.code == ecOk
      check est.routes[0].invocation.isNone
      var h: LogosRouteHandle
      check materializeOn(addr rb, "route-replayed", p.meterRoot, p.meterSchema, h).code ==
        ecNotReady
      check st.ticketOffers.load == 0
      # Through the local binding: forwarded to the Runtime that owns the route.
      check rcCall(
        p.c1Rc,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            request_key: "k-lost-ren", route: "route-replayed"
          )
        ).tryGet,
      ).code == ecOk
      check materializeOn(addr rb, "route-replayed", p.meterRoot, p.meterSchema, h).code ==
        ecNotAuthorised
      check st.ticketOffers.load == 1

    test "[RUN-1093] [SPEC RUNTIME l.589, l.3342] a remote route its consumer's stop closed is not revived for the consumer's next attempt":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      let est = establishOn(addr rb, "k-stop", p.meterRoot, p.meterP)
      require est.code == ecOk
      let route = est.routes[0].route
      var h: LogosRouteHandle
      require materializeOn(addr rb, route, p.meterRoot, p.meterSchema, h).code == ecOk
      h.vtable.release(addr h)
      require p.src.stop("c1").tryGet.state == msUnloaded
      rb.vtable.release(addr rb)
      # [IMPL; G573] The Runtime that owns it answered the close, within the
      # consumer's stop deadline, before the consumer comes back: nothing was
      # given up or refused.
      check waitUntil(
        proc(): bool =
          p.srcRsrc.closesOpenForTests == 0,
        10_000 * Slow,
      )
      check p.src.diagnostics.allIt("close_route at the Runtime " notin it)
      require p.src.start("c1").tryGet.state == msReady
      let rc = lastClientRc()
      var rb2: LogosRuntimeControlBinding
      require connectRem(rc, partyB.id, p.dstPort, p.rcRoot, rb2).code == ecOk
      defer:
        rb2.vtable.release(addr rb2)

      # The stop closed it at the Runtime that owns it too.
      proc readyThere(): bool =
        let r = rcCall(
          addr rb2,
          "list_routes",
          encode(LogosNSRuntimeControlListRoutesRequest()).tryGet,
        )
        doAssert r.code == ecOk
        for rec in LogosNSRuntimeControlListRoutesResponse.decode(r.bytes).tryGet.routes:
          if rec.route == route and
              rec.state.kind == LogosNSRuntimeControlRouteStateKind.Ready:
            return true

      check not readyThere()
      check rcCall(
        addr rb2,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            request_key: "k-stop-ren", route: route
          )
        ).tryGet,
      ).code == ecNotReady
      # The same key is a replay: the retained record, and no live route (l.3082).
      let replayed = establishOn(addr rb2, "k-stop", p.meterRoot, p.meterP)
      require replayed.code == ecOk
      check replayed.routes[0].route == route
      check replayed.routes[0].invocation.isNone
      var h2: LogosRouteHandle
      check materializeOn(addr rb2, route, p.meterRoot, p.meterSchema, h2).code ==
        ecNotReady
      # A new key gives a new route.
      let est2 = establishOn(addr rb2, "k-stop-2", p.meterRoot, p.meterP)
      require est2.code == ecOk
      require materializeOn(
        addr rb2, est2.routes[0].route, p.meterRoot, p.meterSchema, h2
      ).code == ecOk
      h2.vtable.release(addr h2)

    proc readyAtOwner(p: RemotePair, route: string): bool =
      ## Whether the Runtime that owns `route` lists it `ready`.
      p.dst.routes.anyIt(
        it.route == route and it.state.kind == LogosNSRuntimeControlRouteStateKind.Ready
      )

    proc notClosedLine(route: string, refused, unanswered: int): string =
      ## [IMPL; G573] The source's record of a close of c1's that its owner,
      ## partyB, did not make.
      "close_route at the Runtime " & partyB.id & " for consumer c1: 1 route ended " &
        "here not closed there (" & $refused & " refused, " & $unanswered &
        " not answered): route \"" & route & "\" (text from " & partyB.id & ")"

    test "[IMPL-DECISION G573] a close the Runtime that owns the route answers after 2 s, within the consumer's stop deadline, lands while the consumer stays stopped":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      let est = establishOn(addr rb, "k-slow", p.meterRoot, p.meterP)
      require est.code == ecOk
      let route = est.routes[0].route
      check p.readyAtOwner(route)
      # Past `LastCallMs` and the target process's idle grace, both 2 s, and
      # well inside the pair's stop deadline (10 s × Slow).
      setCloseRouteDelayForTests(4_000)
      defer:
        setCloseRouteDelayForTests(0)
      require p.src.stop("c1").tryGet.state == msUnloaded
      rb.vtable.release(addr rb)
      # The stop did not wait for the answer.
      check p.srcRsrc.closesOpenForTests == 1
      check waitUntil(
        proc(): bool =
          p.srcRsrc.closesOpenForTests == 0,
        10_000 * Slow,
      )
      check p.src.diagnostics.allIt("close_route at the Runtime " notin it)
      check not p.readyAtOwner(route)
      check p.dst.routes.anyIt(it.route == route)

    test "[IMPL-DECISION G573] a close the Runtime that owns the route does not answer by the consumer's stop deadline is given up and recorded":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w, s, partyA, partyB, partyC, PairOpts(srcStopDeadlineMs: 3_000 * Slow)
      )
      defer:
        p.finish()
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      let est = establishOn(addr rb, "k-late", p.meterRoot, p.meterP)
      require est.code == ecOk
      let route = est.routes[0].route
      # Past the stop deadline, until which the connection is kept.
      setCloseRouteDelayForTests(3_000 * Slow + 3_000)
      defer:
        setCloseRouteDelayForTests(0)
      require p.src.stop("c1").tryGet.state == msUnloaded
      rb.vtable.release(addr rb)
      check waitUntil(
        proc(): bool =
          p.srcRsrc.closesOpenForTests == 0,
        10_000 * Slow,
      )
      # One line for the stop and that Runtime, with the route and no ticket.
      let lines = p.src.diagnostics.filterIt("close_route at the Runtime " in it)
      check lines.len == 1
      check lines.anyIt(it.endsWith(notClosedLine(route, 0, 1)))

    test "[RUN-0045] killing target process fails binding TRANSPORT_ERROR with no replay, failed binding releases cleanly, and fresh connect spawns a new target":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()

      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      check rcCall(addr rb, "list_routes", @[0xA0'u8]).code == ecOk

      # Kill the target process
      p.srcSup.killTargetForTest(partyB.id)

      # Next call on the dead binding fails TRANSPORT_ERROR
      check waitUntil(
        proc(): bool =
          rcCall(addr rb, "list_routes", @[0xA0'u8]).code == ecTransport
      )
      # Failed binding still releases cleanly once
      rb.vtable.release(addr rb)

      # Fresh connect_remote spawns a new target process and works
      var rbNew: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rbNew).code == ecOk
      check rcCall(addr rbNew, "list_routes", @[0xA0'u8]).code == ecOk
      rbNew.vtable.release(addr rbNew)

    test "[IMPL-DECISION G1528] a listener and a target that end with an error code, on Windows a closed console's, end nothing else: both Runtimes go on and connect again":
      let (w, s) = nextCaseDir()
      let others = hostPids(remoteProgram())
      let p = newRemotePair(
        w, s, partyA, partyB, partyC, PairOpts(dstAllowVault: true, note: countErrorEnd)
      )
      defer:
        p.finish()
      let provider = partyB.id
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, provider, p.dstPort, p.rcRoot, rb).code == ecOk
      check rcCall(addr rb, "list_routes", @[0xA0'u8]).code == ecOk
      errorEnds.store(0)
      let own = hostPids(remoteProgram()).filterIt(it notin others)
      check own.len == 2 # the target and the listener
      for pid in own:
        check signalPid(pid, SIGKILL) == 0 # on Windows its code is 0xC000013A
      check until(rcCall(addr rb, "list_routes", @[0xA0'u8]).code == ecTransport)
      rb.vtable.release(addr rb)
      # Both supervisors took the end and give its code as it is.
      check until(errorEnds.load == 2)
      # This works only once the listener was started again, after a pause, and
      # needs a new target.
      var again: LogosRuntimeControlBinding
      check waitUntil(
        proc(): bool =
          connectRem(p.c1Rc, provider, p.dstPort, p.rcRoot, again).code == ecOk,
        20_000 * Slow,
      )
      if again.vtable != nil:
        check rcCall(addr again, "list_routes", @[0xA0'u8]).code == ecOk
        again.vtable.release(addr again)

    test "[IMPL-DECISION G741] [IMPL-DECISION G745] [IMPL-DECISION G746] idle logos_remote processes, the target and the listener, wait for their events (no measurable CPU time), without SeBackup and SeRestore, and not on the console of a Runtime that writes elsewhere":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      check rcCall(addr rb, "list_routes", @[0xA0'u8]).code == ecOk
      let pids = hostPids(remoteProgram())
      check pids.len >= 2
      when defined(windows):
        var before: seq[int]
        for pid in pids:
          before.add(cpuMs(pid))
        sleep(2_000)
        for pid in pids:
          # [G745] An elevated token may hold them enabled: both roles drop them.
          check not privilegeEnabled(pid, "SeBackupPrivilege")
          check not privilegeEnabled(pid, "SeRestorePrivilege")
          # [G746] Nor are they on this console, unless the output goes there.
          check onThisConsole(pid) == writesToConsole()
        for i, pid in pids:
          let used = cpuMs(pid) - before[i]
          checkpoint("logos_remote " & $pid & " used " & $used & " ms of CPU in 2 s")
          check used < 500
      rb.vtable.release(addr rb)

    when defined(posix):
      test "[IMPL] a provider session whose materialization then fails ends at once, not at its local ticket's 60 s":
        let (w, s) = nextCaseDir()
        let p =
          newRemotePair(w, s, partyA, partyB, partyC, PairOpts(dstAllowVault: true))
        defer:
          p.finish()
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
        defer:
          rb.vtable.release(addr rb)
        let est = establishOn(addr rb, "k-left", p.meterRoot, p.meterP)
        require est.code == ecOk
        let route = est.routes[0].route
        # The target process serves its local leg; nothing finds it any more.
        var moved = 0
        for path in toSeq(walkDirRec(s / "src")):
          if path.endsWith(".sock"):
            moveFile(path, path & ".away")
            inc moved
        check moved > 0
        var h: LogosRouteHandle
        check materializeOn(addr rb, route, p.meterRoot, p.meterSchema, h).code != ecOk
        # The session was there, and its connection ended.
        check until(
          p.dst.diagnostics.anyIt((" of route " & route & " ended: its ") in it)
        )

    test "[RUN-0577] [RUN-0578] [RUN-1259] [RUN-1260] target denies meter while source allows -> refused with no route; target allow recorded":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w, s, partyA, partyB, partyC, PairOpts(dstDenyMeter: true, dstAllowVault: true)
      )
      defer:
        p.finish()

      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      let denied = establishOn(addr rb, "k-deny", p.meterRoot, p.meterP)
      check denied.code == ecNotAuthorised
      check denied.routes.len == 0
      rb.vtable.release(addr rb)

      # Target allows meter -> succeeds and target CA records allow decision
      let (w2, s2) = nextCaseDir()
      let p2 = newRemotePair(
        w2,
        s2,
        partyA,
        partyB,
        partyC,
        PairOpts(dstDenyMeter: false, dstAllowVault: true),
      )
      defer:
        p2.finish()
      var rb2: LogosRuntimeControlBinding
      require connectRem(p2.c1Rc, partyB.id, p2.dstPort, p2.rcRoot, rb2).code == ecOk
      let allowed = establishOn(addr rb2, "k-allow", p2.meterRoot, p2.meterP)
      check allowed.code == ecOk
      check allowed.routes.len == 1
      check allowed.routes[0].decision_id.isSome
      rb2.vtable.release(addr rb2)

    test "[SPEC RUNTIME §9.3.8] [PLAN-C1] source CA denies provider-access locally while allowing exact remote_use_scope; target allows -> succeeds; mismatched remote_use_scope binding is refused":
      let (w, s) = nextCaseDir()
      let dstPort = freePort()
      let meterSet = acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet
      let meterRoot = meterSet.primary.root
      let srcPol = buildSourcePolicy(
        partyB.id,
        allowRemoteRc = true,
        denyProviderRoot = Opt.some(meterRoot),
        targetPort = dstPort,
      )
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(dstPort: dstPort, srcCaPolicy: Opt.some(srcPol), dstAllowVault: true),
      )
      defer:
        p.finish()

      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      let est = establishOn(addr rb, "k-g574", p.meterRoot, p.meterP)
      check est.code == ecOk
      var h: LogosRouteHandle
      require materializeOn(addr rb, est.routes[0].route, p.meterRoot, p.meterSchema, h).code ==
        ecOk
      let readReq = encode(MeterReadRequest(channel: 3)).tryGet
      let res = callRoute(addr h, "read", readReq)
      check res.code == ecOk
      h.vtable.release(addr h)
      rb.vtable.release(addr rb)

      # Mismatched remote_use_scope binding (wrong port in policy) is refused by source
      let (w2, s2) = nextCaseDir()
      let dstPort2 = freePort()
      let narrowPol = buildSourcePolicy(
        partyB.id, allowRemoteRc = true, narrowRemoteRc = true, targetPort = dstPort2
      )
      let p2 = newRemotePair(
        w2,
        s2,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: dstPort2, srcCaPolicy: Opt.some(narrowPol), dstAllowVault: true
        ),
      )
      defer:
        p2.finish()
      var rbNarrow: LogosRuntimeControlBinding
      check connectRem(p2.c1Rc, partyB.id, p2.dstPort, p2.rcRoot, rbNarrow).code ==
        ecNotAuthorised
      check rbNarrow.vtable == nil

    test "[RUN-0113] stopping consumer invalidates its remote bindings":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      doAssert p.src.stop("c1").tryGet.state == msUnloaded
      check rcCall(addr rb, "list_routes", @[0xA0'u8]).code == ecNotReady
      rb.vtable.release(addr rb)

  suite "run.remote_source: scripted TLS target (RUN-0508, RUN-0532, RUN-0538, RUN-0587, TRN-0222, IFC-0497, G575)":
    test "[RUN-0508] [IFC-0497] [IFC-0502] [IFC-0994] [IFC-0995] [IFC-0996] [IFC-0997] [TRN-0277] a Hello response with another module, a token or another root fails connect_remote with Transport's own code, which goes back as a ProtocolError, with no binding and no open connection":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      # [SPEC TRANSPORT l.505-517] each check's own code
      for (mode, code) in [
        (smBadHelloModule, ecInvalidParams),
        (smBadHelloToken, ecNotAuthorised),
        (smBadHelloRoot, ecVersionMismatch),
      ]:
        checkpoint $mode
        let st =
          startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: mode))
        defer:
          stopScriptedTarget(st)
        var rb: LogosRuntimeControlBinding
        let cr = connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb)
        check cr.code == code
        check rb.noBinding
        check st.hellos.load == 1
        check until(st.activeConns.load == 0) # the target waits for the source to end it
        # [SPEC TRANSPORT l.513-517] The failure's code, then the close.
        check st.refusedWith.load == ord(code)

    test "[RUN-0508] [TRN-0222] [TRN-0445] [TRN-0446] [TRN-0447] [RUN-0044] [RUN-0587] [IFC-0502] another enrolled peer fails the handshake as NOT_AUTHORISED, recorded as an authentication failure of the dial; a closed port, an unenrolled Runtime and a denied connect_remote keep their own codes and are none":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          srcEnrolled: @[partyB, partyC],
          srcPolicy: denying(
            deny(
              action = Opt.some(aaRemoteUse),
              operation = "connect_remote",
              target = partyC.id,
            )
          ),
        ),
      )
      defer:
        p.finish()

      # Scripted target presents partyC while endpoint names partyB -> TLS peer auth mismatch
      # Authentication failure keeps NOT_AUTHORISED (not collapsed to TRANSPORT_ERROR).
      let stWrong =
        startScriptedTarget(ScriptConfig(server: partyC, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(stWrong)
      var rb: LogosRuntimeControlBinding
      let cr = connectRem(p.c1Rc, partyB.id, stWrong.port, p.rcRoot, rb)
      check cr.code == ecNotAuthorised
      check rb.noBinding
      # [RUN-0587] The dial's record: the verifier's step 4, the key of another
      # Runtime's enrollment; no peer is named.
      let wrongPeer = failedTargetText(
        HandshakeFailure(cause: fcAuthentication, step: Opt.some(4)), 1
      )
      check until(p.targetLines == @[wrongPeer])
      check stWrong.hellos.load == 0

      # Transport failure (unbound port) keeps TRANSPORT_ERROR.
      let closedPort = freePort()
      var rbClosed: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, closedPort, p.rcRoot, rbClosed).code ==
        ecTransport
      check rbClosed.noBinding

      # Source authority denies connect_remote to partyC -> NOT_AUTHORISED with 0 accepts!
      let stDenied =
        startScriptedTarget(ScriptConfig(server: partyC, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(stDenied)
      var rbD: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyC.id, stDenied.port, p.rcRoot, rbD).code ==
        ecNotAuthorised
      check rbD.noBinding
      check stDenied.accepts.load == 0

      # Unenrolled Runtime id -> NOT_AUTHORISED with 0 accepts!
      const UnenrolledId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
      var rbU: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, UnenrolledId, stDenied.port, p.rcRoot, rbU).code ==
        ecNotAuthorised
      check rbU.noBinding
      check stDenied.accepts.load == 0
      # Only the closed port was dialed besides: it has its own cause, and the
      # refusals here none.
      check until(p.targetLines.len == 2)
      check p.targetLines ==
        @[wrongPeer, failedTargetText(HandshakeFailure(cause: fcTls), 1)]

    test "[RUN-0587] [IMPL-DECISION G1433] what a target process sent right before it ended, idle, is recorded: every failed handshake of a dial is counted":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let wrong =
        startScriptedTarget(ScriptConfig(server: partyC, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(wrong)
      setReapPauseForTests(200)
      defer:
        setReapPauseForTests(0)
      proc counted(): int =
        for line in p.targetLines:
          var n = 0
          for ch in line["remote target: ".len .. ^1]:
            if ch notin {'0' .. '9'}:
              break
            n = 10 * n + ord(ch) - ord('0')
          result += n

      # The windows of one cause last 1, 2 and 4 seconds, while the process ends after two
      # idle ones: the last failure is held when it ends.
      const Pauses = [0, 1_300, 900, 1_000] ## before the second dial and each after it
      var dials = 1
      var rb: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, wrong.port, p.rcRoot, rb).code ==
        ecNotAuthorised
      for ms in Pauses:
        sleep(ms)
        check connectRem(p.c1Rc, partyB.id, wrong.port, p.rcRoot, rb).code ==
          ecNotAuthorised
        inc dials
      check until(counted() == dials)

    proc refusedLines(p: RemotePair): seq[string] =
      ## [RUN-0587] [RUN-0589] The source's records of the `connect_remote`s it refused.
      for line in p.src.diagnostics():
        let i = line.find("connect_remote to the Runtime ")
        if i >= 0:
          result.add(line[i .. ^1])

    test "[RUN-0587] [RUN-0589] a connect_remote this Runtime refuses itself leaves its own record: not enrolled, refused under a decision, and no decision obtained":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          srcEnrolled: @[partyB, partyC],
          srcPolicy: denying(
            deny(operation = "connect_remote", target = partyC.id),
            deny(
              operation = "connect_remote",
              target = partyB.id,
              outcome = azEvaluationFailed,
            ),
          ),
        ),
      )
      defer:
        p.finish()
      const To = "connect_remote to the Runtime "
      proc refusedAs(target: string): string =
        ## The new record, without what it says of the decision's id.
        let before = p.refusedLines.len
        var rb: LogosRuntimeControlBinding
        check connectRem(p.c1Rc, target, p.dstPort, p.rcRoot, rb).code == ecNotAuthorised
        check rb.noBinding
        require until(p.refusedLines.len == before + 1)
        result = p.refusedLines[^1]
        let asked = p.src.answers.filterIt(it.request.operation == "connect_remote")
        if asked.len > 0:
          result = result.replace(asked[^1].decisionId, "<id>")

      const Unenrolled = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
      check refusedAs(Unenrolled) == To & Unenrolled & ": not enrolled for consumer c1"
      check refusedAs(partyC.id) ==
        To & partyC.id & ": refused under decision <id> for consumer c1"
      check refusedAs(partyB.id) ==
        To & partyB.id &
        ": no authority decision could be obtained or validated (<id>) for consumer c1"

    test "[RUN-0589] a connect_remote refused for an invalid remote_use_scope decision names that decision":
      resetFake()
      defer:
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true))
      defer:
        p.finish()
      setScript(rule(vDeny, "remote-use", "c1"))
      var rb: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code ==
        ecNotAuthorised
      require until(p.refusedLines.len == 1)
      let asked = p.src.answers.filterIt(it.request.operation == "connect_remote")
      require asked.len == 1
      check p.refusedLines[0] ==
        "connect_remote to the Runtime " & partyB.id & ": refused under decision " &
        asked[0].decisionId & " for consumer c1"

    test "[RUN-0587] [RUN-0589] a module that asks for refused Runtimes in a loop does not flood the retained records, and each refusal is counted":
      const
        Asks = 300
        Denied = 50
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          srcEnrolled: @[partyB, partyC],
          srcPolicy: denying(deny(operation = "connect_remote", target = partyC.id)),
        ),
      )
      defer:
        p.finish()
      let t0 = getMonoTime()
      for i in 0 ..< Asks:
        var rb: LogosRuntimeControlBinding
        # Another id each time, and one that is none.
        let id =
          if i == Asks - 1:
            "line one\nline two"
          else:
            "aaaaaaaa-bbbb-4ccc-8ddd-" & align($i, 12, '0')
        check connectRem(p.c1Rc, id, p.dstPort, p.rcRoot, rb).code == ecNotAuthorised
      let t1 = getMonoTime()
      for i in 0 ..< Denied:
        var rb: LogosRuntimeControlBinding
        check connectRem(p.c1Rc, partyC.id, p.dstPort, p.rcRoot, rb).code ==
          ecNotAuthorised
      let t2 = getMonoTime()
      proc counted(kind, tail: string): seq[int] =
        ## What the lines of one kind stand for, in order.
        for line in p.refusedLines:
          if kind in line:
            let i = line.rfind(" (")
            if line.endsWith(" since the last such line" & tail):
              result.add(parseInt(line[i + 2 ..< line.len].split(' ')[0]))
            else:
              result.add(1)

      proc folds(kind, tail: string, asks: int, took: times.Duration) =
        ## A key's windows double from `FoldWindowMs` (G571), so the one open
        ## when its asks end, `took` after its first, ends less than
        ## `took + FoldWindowMs` after them: the wait covers that window on a
        ## slow host, with the usual margin.
        checkpoint kind
        let bound = int(took.inMilliseconds + FoldWindowMs) + 5_000 * Slow
        require waitUntil(
          proc(): bool =
            counted(kind, tail).foldl(a + b, 0) == asks,
          bound,
        )
        check counted(kind, tail).len in 2 .. 10 # one at once, then one per window

      folds(": not enrolled", ", of any Runtime)", Asks, t1 - t0)
      folds(partyC.id & ": refused under decision ", ")", Denied, t2 - t1)
      check p.refusedLines.anyIt(
        it.startsWith(
          "connect_remote to the Runtime (no Runtime id): not enrolled for consumer c1 ("
        )
      )

    test "[IFC-0989] [IFC-0990] [IFC-0991] [IFC-0992] [IFC-0993] [IFC-0502] [RUN-1267] [RUN-1268] [RUN-1269] an endpoint that is not one deterministic value naming another Runtime at a remote address is INVALID_PARAMS, with no binding and nothing dialed":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      let good = endpointBytes(partyB.id, st.port)
      require good[0] == 0xA2'u8
      let tls = LogosNSRuntimeControlRuntimeEndpoint.decode(good).tryGet.address
      let local = LogosNSRuntimeControlRuntimeAddress(
        kind:
          LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_control_Unix_stream_runtime_address,
        arm_logos_NS_runtime_control_Unix_stream_runtime_address:
          LogosNSRuntimeControlUnixStreamRuntimeAddress(path: "/tmp/rc.sock"),
      )
      for (name, bytes) in {
        "a byte after the value": good & @[0'u8],
        "two values": good & good,
        "a value cut short": good[0 ..< ^1],
        "the map's length in two bytes": @[0xB8'u8, 2] & good[1 .. ^1],
        "no Runtime": encode(LogosNSRuntimeControlRuntimeEndpoint(address: tls)).tryGet,
        "a local address": encode(
          LogosNSRuntimeControlRuntimeEndpoint(
            runtime_instance_id: Opt.some(partyB.id), address: local
          )
        ).tryGet,
        "the consumer's own Runtime": endpointBytes(partyA.id, st.port),
      }:
        checkpoint name
        var rb: LogosRuntimeControlBinding
        check connectBytes(p.c1Rc, bytes, p.rcRoot, rb).code == ecInvalidParams
        check rb.noBinding
      check st.accepts.load == 0
      var rb: LogosRuntimeControlBinding
      check connectBytes(p.c1Rc, good, p.rcRoot, rb).code == ecOk
      check st.accepts.load == 1
      rb.vtable.release(addr rb)

    test "[RUN-0339] [IFC-0498] the first Hello of each consumer's connection carries that consumer's reference as its token, byte for byte":
      let (w, s) = nextCaseDir()
      let p =
        newRemotePair(w, s, partyA, partyB, partyC, PairOpts(withSecondConsumer: true))
      defer:
        p.finish()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      var r1, r2: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, r1).code == ecOk
      check st.seenTokens() == @[referenceBytes(partyA.id, "c1")]
      check connectRem(p.c2Rc, partyB.id, st.port, p.rcRoot, r2).code == ecOk
      check st.seenTokens() == @[referenceBytes(partyA.id, "c2")]
      r1.vtable.release(addr r1)
      r2.vtable.release(addr r2)

    test "[RUN-1254] [RUN-1270] [RUN-1271] [RUN-1272] [CAP-0516] [CAP-0517] [CAP-0518] a target that does not enroll the source ends the connection; one whose policy allows its consumers nothing refuses what the acquired binding asks":
      block:
        # [DECISIONS G415] The enrollment is also the permission to forward.
        checkpoint "not enrolled"
        let (w, s) = nextCaseDir()
        let p =
          newRemotePair(w, s, partyA, partyB, partyC, PairOpts(dstNotEnrolled: true))
        defer:
          p.finish()
        var rb: LogosRuntimeControlBinding
        # In TLS 1.3 the target refuses after the source's handshake is done.
        check connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecTransport
        check rb.noBinding
        let refused = failedText(
          "127.0.0.1:" & $p.dstPort,
          HandshakeFailure(cause: fcEnrollment, step: Opt.some(3)),
          1,
        )
        check until(p.dst.diagnostics().anyIt(it.endsWith(refused)))
      block:
        checkpoint "allowed nothing"
        let (w, s) = nextCaseDir()
        let p = newRemotePair(
          w,
          s,
          partyA,
          partyB,
          partyC,
          PairOpts(dstAllowVault: true, dstOtherPolicy: true),
        )
        defer:
          p.finish()
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
        # [SPEC RUNTIME l.2483; DECISIONS G413] `get_self` needs no authority.
        check selfOn(addr rb) == (ecOk, partyA.id, "c1")
        for (m, params) in {
          "list_modules": @[0xA0'u8],
          "list_routes": @[0xA0'u8],
          "get_readiness":
            encode(LogosNSRuntimeControlGetReadinessRequest(module: MeterModule)).tryGet,
          "stop_module":
            encode(LogosNSRuntimeControlStopModuleRequest(module: MeterModule)).tryGet,
        }:
          checkpoint m
          check rcCall(addr rb, m, params).code == ecNotAuthorised
        let est = establishOn(addr rb, "k1", p.meterRoot, p.meterP)
        check est.code == ecNotAuthorised
        check est.routes.len == 0
        rb.vtable.release(addr rb)

    test "[IFC-0500] a binding keeps its target and its consumer: beside another target's, another consumer's and a new one's, and after the loss of its connection":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(srcEnrolled: @[partyB, partyC], withSecondConsumer: true),
      )
      defer:
        p.finish()
      let st =
        startScriptedTarget(ScriptConfig(server: partyC, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      var b1, b2, c1, again: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, b1).code == ecOk
      require connectRem(p.c1Rc, partyC.id, st.port, p.rcRoot, c1).code == ecOk
      require connectRem(p.c2Rc, partyB.id, p.dstPort, p.rcRoot, b2).code == ecOk
      for n in 1 .. 2:
        check selfOn(addr b1) == (ecOk, partyA.id, "c1")
        check selfOn(addr b2) == (ecOk, partyA.id, "c2")
        check st.rcRequests.load == n - 1 # none of them went to the other target
        check selfOn(addr c1).code == ecOk
        check st.rcRequests.load == n
      # The connections to B are lost: a new one changes nothing for the old.
      p.srcSup.killTargetForTest(partyB.id)
      check until(selfOn(addr b1).code == ecTransport)
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, again).code == ecOk
      check selfOn(addr again) == (ecOk, partyA.id, "c1")
      check selfOn(addr b1).code == ecTransport
      check selfOn(addr b2).code == ecTransport
      check selfOn(addr c1).code == ecOk
      check st.rcRequests.load == 3
      for b in [addr b1, addr b2, addr c1, addr again]:
        b.vtable.release(b)

    test "[TRN-0209] a route whose endpoint another enrolled Runtime serves is refused at the handshake: no Hello and no ticket reach it":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w, s, partyA, partyB, partyC, PairOpts(srcEnrolled: @[partyB, partyC])
      )
      defer:
        p.finish()
      let other = startScriptedTarget(
        ScriptConfig(server: partyC, client: partyA, mode: smGoodDescRejectSession)
      )
      defer:
        stopScriptedTarget(other)
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smGoodDescRejectSession,
          providerName: MeterModule,
          providerRoot: p.meterRoot,
          routeId: "route-elsewhere",
          descPort: other.port,
        )
      )
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      check establishOn(addr rb, "k1", p.meterRoot, "p-scripted").code == ecOk
      check p.targetLines.len == 0
      var h: LogosRouteHandle
      check materializeOn(addr rb, "route-elsewhere", p.meterRoot, p.meterSchema, h).code ==
        ecNotAuthorised
      check h.vtable == nil and h.state == nil
      check until(
        p.targetLines ==
          @[
            failedTargetText(
              HandshakeFailure(cause: fcAuthentication, step: Opt.some(4)), 1
            )
          ]
      )
      check other.hellos.load == 0
      check other.ticketOffers.load == 0
      check st.ticketOffers.load == 0
      rb.vtable.release(addr rb)

    test "[RUN-0532] [RUN-0538] [RUN-1311] [RUN-1312] [RUN-1313] [RUN-1314] [RUN-1315] [RUN-1316] [RUN-1318] [RUN-1319] [RUN-1320] [TRN-0437] scripted bad descriptors (wrong runtime, unsupported quic profile), marked scope local refusal (0 offers), and single-use ticket offer counter":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()

      # 1. Wrong runtime in descriptor -> TRANSPORT_ERROR (RUN-0532)
      block:
        let st = startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smBadDescWrongRuntime,
            wrongRuntimeId: partyC.id,
            providerName: MeterModule,
            providerRoot: p.meterRoot,
          )
        )
        defer:
          stopScriptedTarget(st)
        var rb: LogosRuntimeControlBinding
        check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        check establishOn(addr rb, "k-wr", p.meterRoot, "p-scripted").code == ecTransport
        rb.vtable.release(addr rb)

      # 2. Unsupported quic profile in descriptor -> TRANSPORT_ERROR (RUN-0538)
      block:
        let st = startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smBadDescQuic,
            providerName: MeterModule,
            providerRoot: p.meterRoot,
          )
        )
        defer:
          stopScriptedTarget(st)
        var rb: LogosRuntimeControlBinding
        check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        check establishOn(addr rb, "k-q", p.meterRoot, "p-scripted").code == ecTransport
        rb.vtable.release(addr rb)

      # 3. Marked method in scope (vault_module) -> refused locally with 0 ticket offers!
      block:
        let st = startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smBadDescMarked,
            providerName: VaultModule,
            providerRoot: p.vaultRoot,
            routeId: "route-marked-1",
          )
        )
        defer:
          stopScriptedTarget(st)
        var rb: LogosRuntimeControlBinding
        check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        let est = establishOn(addr rb, "k-m", p.vaultRoot, "p-scripted")
        check est.code == ecOk
        var h: LogosRouteHandle
        check materializeOn(addr rb, "route-marked-1", p.vaultRoot, p.vaultSchema, h).code ==
          ecInvalidParams
        check st.ticketOffers.load == 0
        rb.vtable.release(addr rb)

      # 4. Valid descriptor rejected by target -> ticket offered ONCE, retry refused locally (RUN-0535)
      block:
        let st = startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smGoodDescRejectSession,
            providerName: MeterModule,
            providerRoot: p.meterRoot,
            routeId: "route-once-1",
          )
        )
        defer:
          stopScriptedTarget(st)
        var rb: LogosRuntimeControlBinding
        check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        let est = establishOn(addr rb, "k-o", p.meterRoot, "p-scripted")
        check est.code == ecOk
        var h1, h2: LogosRouteHandle
        check materializeOn(addr rb, "route-once-1", p.meterRoot, p.meterSchema, h1).code ==
          ecNotAuthorised
        check st.ticketOffers.load == 1
        # The peer's own ProtocolError gets none back: the session only closes.
        check until(st.activeConns.load == 1)
        check st.refusedWith.load == -1
        check materializeOn(addr rb, "route-once-1", p.meterRoot, p.meterSchema, h2).code ==
          ecNotReady
        check st.ticketOffers.load == 1
        rb.vtable.release(addr rb)

    test "[IMPL-DECISION G575] unresponsive target synchronous RC call is bounded by consumer stop deadline":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w, s, partyA, partyB, partyC, PairOpts(srcStopDeadlineMs: 4_000 * Slow)
      )
      defer:
        p.finish()
      let st = startScriptedTarget(
        ScriptConfig(server: partyB, client: partyA, mode: smUnresponsiveRc)
      )
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      var done: Atomic[bool]
      var code: Atomic[int]
      done.store(false)
      code.store(-1)
      var thr: Thread[HangArgs]
      clientDestroyWait = addr done
      defer:
        clientDestroyWait = nil
      createThread(
        thr, hangThread, HangArgs(rb: addr rb, done: addr done, code: addr code)
      )
      check waitUntil(
        proc(): bool =
          st.rcRequests.load >= 1
      )
      # Stop c1 -> c1's destroy waits for hangThread; G575 enforces stop deadline
      # and unblocks the synchronous call with TRANSPORT_ERROR before teardown hangs.
      doAssert p.src.stop("c1").tryGet.state == msUnloaded
      check waitUntil(
        proc(): bool =
          done.load,
        ms = 5_000 * Slow,
      )
      joinThread(thr)
      check ErrorCode(code.load) == ecTransport
      rb.vtable.release(addr rb)

  # Prepared calls and callbacks of a `connect_remote` binding (G710 to G714) -----------------

  const InventoryEvent = "logos.runtime_control.inventory_changed_event"

  type
    Watch = object ## What one callback did; `hold` keeps it inside.
      begun, returned, code: Atomic[int]
      hold: Atomic[bool]

    OpKind = enum
      okUnsubscribe
      okReleaseBinding
      okReleaseCall
      okConnect

    OpArgs = object
      kind: OpKind
      rb: ptr LogosRuntimeControlBinding
      call: ptr LogosAsyncCall
      sub: LogosSubscriptionId
      port: uint16
      root: Digest
      code: ptr Atomic[int]
      done: ptr Atomic[bool]

  proc inside(w: ptr Watch) {.gcsafe, raises: [].} =
    discard w.begun.fetchAdd(1)
    while w.hold.load:
      sleep(2)
    discard w.returned.fetchAdd(1)

  proc onWatchedDone(
      userData: pointer,
      res: LogosResult,
      buf: ptr UncheckedArray[uint8],
      len: csize_t,
      owner: LogosResponseOwner,
  ) {.cdecl, gcsafe, raises: [].} =
    let w = cast[ptr Watch](userData)
    w.code.store(int(res.code))
    if owner.release != nil:
      owner.release(owner.state)
    w.inside()

  proc onWatchedEvent(
      name: cstring, data: ptr UncheckedArray[uint8], len: csize_t, userData: pointer
  ) {.cdecl, gcsafe, raises: [].} =
    cast[ptr Watch](userData).inside()

  proc onWatchedEnd(
      id: LogosSubscriptionId, reason: CErrorCode, userData: pointer
  ) {.cdecl, gcsafe, raises: [].} =
    let w = cast[ptr Watch](userData)
    w.code.store(int(reason))
    w.inside()

  const SentMs = 1_000
    ## A timeout that ends a call the target has already received, also on a
    ## loaded machine.

  proc prepareOn(
      rb: ptr LogosRuntimeControlBinding,
      w: var Watch,
      call: var LogosAsyncCall,
      timeoutMs = -1,
      meth = "get_self",
      params = @[0xA0'u8],
  ): ErrorCode =
    var opts = LogosAsyncOptions(
      abiVersion: AsyncCallAbiVersion,
      structSize: csize_t(sizeof(LogosAsyncOptions)),
      hasTimeout: timeoutMs >= 0,
      timeoutMs: uint64(max(timeoutMs, 0)),
    )
    var cbs = LogosAsyncCallbacks(
      abiVersion: AsyncCallAbiVersion,
      structSize: csize_t(sizeof(LogosAsyncCallbacks)),
      complete: onWatchedDone,
      userData: addr w,
    )
    let r = rb.vtable.prepareCall(
      rb,
      cstring(meth),
      cast[ptr UncheckedArray[uint8]](unsafeAddr params[0]),
      csize_t(params.len),
      addr opts,
      addr cbs,
      addr call,
    )
    ErrorCode(r.code)

  proc opThread(a: OpArgs) {.thread.} =
    case a.kind
    of okUnsubscribe:
      a.code[].store(int(a.rb.vtable.unsubscribe(a.rb, a.sub).code))
    of okReleaseBinding:
      a.rb.vtable.release(a.rb)
    of okReleaseCall:
      a.call.vtable.release(a.call)
    of okConnect:
      var rb: LogosRuntimeControlBinding
      a.code[].store(ord(connectRem(a.rb, IdB, a.port, a.root, rb).code))
    a.done[].store(true)

  proc waitsFor(args: OpArgs, w: var Watch) =
    ## The operation returns once the callback inside `w` has, and not before.
    var done: Atomic[bool]
    var a = args
    a.done = addr done
    var t: Thread[OpArgs]
    createThread(t, opThread, a)
    sleep(200 * Slow)
    check not done.load
    check w.returned.load < w.begun.load
    w.hold.store(false)
    joinThread(t)
    check done.load
    check w.returned.load == w.begun.load

  suite "run.remote_source: prepared calls and callbacks of a remote binding (G710)":
    test "[IFC-0733] [SPEC INTERFACE l.2010-2042] [IMPL-DECISION G710] a prepared call over a remote binding times out and is cancelled here, whatever the target does":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st = startScriptedTarget(
        ScriptConfig(server: partyB, client: partyA, mode: smUnresponsiveRc)
      )
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      block:
        checkpoint "a timeout"
        var d: Watch
        var call: LogosAsyncCall
        check prepareOn(addr rb, d, call, SentMs) == ecOk
        call.vtable.submit(addr call)
        check until(d.returned.load == 1)
        check ErrorCode(d.code.load) == ecTimeout
        check until(st.cancels.load == 1)
        call.vtable.cancel(addr call)
        call.vtable.release(addr call)
        check d.begun.load == 1
      block:
        checkpoint "a zero timeout"
        let before = st.rcRequests.load
        var d: Watch
        var call: LogosAsyncCall
        check prepareOn(addr rb, d, call, 0) == ecOk
        call.vtable.submit(addr call)
        check until(d.returned.load == 1)
        check ErrorCode(d.code.load) == ecTimeout
        call.vtable.release(addr call)
        sleep(50 * Slow)
        check st.rcRequests.load == before
      block:
        checkpoint "cancelled in flight"
        let before = st.rcRequests.load
        var d: Watch
        var call: LogosAsyncCall
        check prepareOn(addr rb, d, call) == ecOk
        call.vtable.submit(addr call)
        check until(st.rcRequests.load == before + 1)
        call.vtable.cancel(addr call)
        check until(d.returned.load == 1)
        check ErrorCode(d.code.load) == ecCancelled
        check until(st.cancels.load == 2)
        call.vtable.release(addr call)
        check d.begun.load == 1
      block:
        checkpoint "cancelled before it was submitted"
        let before = st.rcRequests.load
        var d: Watch
        var call: LogosAsyncCall
        check prepareOn(addr rb, d, call) == ecOk
        call.vtable.cancel(addr call)
        sleep(50 * Slow)
        check d.begun.load == 0
        call.vtable.submit(addr call)
        check until(d.returned.load == 1)
        check ErrorCode(d.code.load) == ecCancelled
        call.vtable.release(addr call)
        check st.rcRequests.load == before
      block:
        checkpoint "discarded"
        var d: Watch
        var call: LogosAsyncCall
        check prepareOn(addr rb, d, call) == ecOk
        call.vtable.release(addr call)
        sleep(50 * Slow)
        check d.begun.load == 0
      block:
        checkpoint "released in flight"
        var d: Watch
        var call: LogosAsyncCall
        check prepareOn(addr rb, d, call) == ecOk
        call.vtable.submit(addr call)
        call.vtable.release(addr call)
        check d.returned.load == 1
        check ErrorCode(d.code.load) == ecCancelled
      rb.vtable.release(addr rb)
      check until(st.activeConns.load == 0)

    test "[IFC-0726] [IFC-0728] [IMPL-DECISION G710] the first terminal decision of a prepared call over a remote binding is its only completion, whatever comes while it runs or after it":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      type First = enum
        fiCancel = "a cancellation"
        fiTimeout = "a timeout"
        fiResult = "a result"
        fiLoss = "the loss of the connection"

      for first in First:
        checkpoint $first
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        var d: Watch
        var call: LogosAsyncCall
        check prepareOn(addr rb, d, call, (if first == fiTimeout: SentMs else: -1)) ==
          ecOk
        d.hold.store(true)
        let held = st.held.load
        st.holdSelf.store(first != fiResult)
        call.vtable.submit(addr call)
        if first != fiResult:
          check until(st.held.load == held + 1)
        case first
        of fiCancel:
          call.vtable.cancel(addr call)
        of fiLoss:
          p.srcSup.killTargetForTest(partyB.id)
        of fiTimeout, fiResult:
          discard
        check until(d.begun.load == 1)
        # The callback runs. The other outcomes come now.
        st.holdSelf.store(false)
        sleep(50 * Slow)
        call.vtable.cancel(addr call)
        p.srcSup.killTargetForTest(partyB.id)
        check until(rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecTransport)
        sleep(50 * Slow)
        check d.begun.load == 1
        check d.returned.load == 0
        d.hold.store(false)
        call.vtable.release(addr call)
        check d.begun.load == 1
        check d.returned.load == 1
        check ErrorCode(d.code.load) == (
          case first
          of fiCancel: ecCancelled
          of fiTimeout: ecTimeout
          of fiResult: ecOk
          of fiLoss: ecTransport
        )
        rb.vtable.release(addr rb)
      checkpoint "a cancellation and a result that meet"
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      let began = getMonoTime()
      for _ in 1 .. 8:
        check selfOn(addr rb).code == ecOk
      let there = inNanoseconds(getMonoTime() - began) div 8
      for i in 0 ..< 180:
        # From at once to twice the time a call takes.
        var d: Watch
        var call: LogosAsyncCall
        check prepareOn(addr rb, d, call) == ecOk
        let cancelAt =
          getMonoTime() + initDuration(nanoseconds = there * (i mod 9) div 4)
        call.vtable.submit(addr call)
        while getMonoTime() < cancelAt:
          discard
        call.vtable.cancel(addr call)
        call.vtable.release(addr call)
        check d.begun.load == 1
        check d.returned.load == 1
        check ErrorCode(d.code.load) in {ecOk, ecCancelled}
      rb.vtable.release(addr rb)

    test "[SPEC INTERFACE l.2000-2005] [IMPL-DECISION G710] a prepared call outlives the release of its remote binding, and its connection ends with it":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      st.holdSelf.store(true)
      var d1, d2: Watch
      var c1, c2: LogosAsyncCall
      check prepareOn(addr rb, d1, c1) == ecOk
      check prepareOn(addr rb, d2, c2) == ecOk
      c1.vtable.submit(addr c1)
      check until(st.held.load == 1)
      rb.vtable.release(addr rb)
      st.holdSelf.store(false)
      check until(d1.returned.load == 1)
      check ErrorCode(d1.code.load) == ecOk
      c2.vtable.submit(addr c2)
      check until(d2.returned.load == 1)
      check ErrorCode(d2.code.load) == ecOk
      c1.vtable.release(addr c1)
      c2.vtable.release(addr c2)
      check until(st.activeConns.load == 0)

    test "[SPEC INTERFACE l.1416-1420, l.2038-2042, l.3893-3897] [IMPL-DECISION G711] unsubscribe and the release of a binding or a call wait for the callback that runs":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      var code: Atomic[int]
      var e1, e2, d: Watch
      var s1, s2: LogosSubscriptionId
      check ErrorCode(
        rb.vtable.subscribe(addr rb, InventoryEvent, onWatchedEvent, addr e1, addr s1).code
      ) == ecOk
      e1.hold.store(true)
      st.emit.store(3)
      check until(e1.begun.load == 1)
      waitsFor(OpArgs(kind: okUnsubscribe, rb: addr rb, sub: s1, code: addr code), e1)
      check ErrorCode(code.load) == ecOk
      sleep(50 * Slow)
      check e1.begun.load == 1 # the queued events are discarded
      st.emit.store(0)
      var call: LogosAsyncCall
      check prepareOn(addr rb, d, call) == ecOk
      d.hold.store(true)
      call.vtable.submit(addr call)
      check until(d.begun.load == 1)
      waitsFor(OpArgs(kind: okReleaseCall, call: addr call), d)
      check ErrorCode(
        rb.vtable.subscribe(addr rb, InventoryEvent, onWatchedEvent, addr e2, addr s2).code
      ) == ecOk
      e2.hold.store(true)
      st.emit.store(3)
      check until(e2.begun.load == 1)
      waitsFor(OpArgs(kind: okReleaseBinding, rb: addr rb), e2)
      sleep(50 * Slow)
      check e2.begun.load == 1

    test "[SPEC INTERFACE l.1471-1484] [IMPL-DECISION G710] [IMPL-DECISION G712] a handler that blocks delays neither another consumer nor its own completions; at its bound the subscription ends, once reported":
      let (w, s) = nextCaseDir()
      const Bound = 8
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(withSecondConsumer: true, srcEventBound: Bound),
      )
      defer:
        p.finish()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      var r1, r2: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, r1).code == ecOk
      check connectRem(p.c2Rc, partyB.id, st.port, p.rcRoot, r2).code == ecOk
      var e1, end1, end2, d1, d2, e2: Watch
      check ErrorCode(r1.vtable.observeSubscriptionEnd(addr r1, nil, nil).code) ==
        ecInvalidParams
      check ErrorCode(
        r1.vtable.observeSubscriptionEnd(addr r1, onWatchedEnd, addr end1).code
      ) == ecOk
      check ErrorCode(
        r1.vtable.observeSubscriptionEnd(addr r1, onWatchedEnd, addr end2).code
      ) == ecInvalidParams
      var s1, s2: LogosSubscriptionId
      check ErrorCode(
        r1.vtable.subscribe(addr r1, InventoryEvent, onWatchedEvent, addr e1, addr s1).code
      ) == ecOk
      e1.hold.store(true)
      st.emit.store(1)
      check until(e1.begun.load == 1)
      check ErrorCode(
        r2.vtable.subscribe(addr r2, InventoryEvent, onWatchedEvent, addr e2, addr s2).code
      ) == ecOk
      check until(e2.returned.load == 1)
      var c1, c2: LogosAsyncCall
      check prepareOn(addr r1, d1, c1) == ecOk
      check prepareOn(addr r2, d2, c2) == ecOk
      c1.vtable.submit(addr c1)
      c2.vtable.submit(addr c2)
      check until(d1.returned.load == 1 and d2.returned.load == 1)
      c1.vtable.release(addr c1)
      c2.vtable.release(addr c2)
      # One event runs and `Bound` wait: the next one ends it. The other
      # consumer's are sent one by one, so that its own bound plays no part.
      for n in 2 .. Bound + 4:
        st.emit.store(n)
        check until(e2.returned.load == n)
      check until(st.unsubscribes.load == 1)
      check end1.begun.load == 0
      e1.hold.store(false)
      check until(end1.returned.load == 1)
      check ErrorCode(end1.code.load) == ecModule
      check e1.begun.load == 1
      check end2.begun.load == 0
      check ErrorCode(r1.vtable.unsubscribe(addr r1, s1).code) == ecOk
      check ErrorCode(r1.vtable.unsubscribe(addr r1, s1).code) == ecInvalidParams
      r1.vtable.release(addr r1)
      r2.vtable.release(addr r2)

    test "[SPEC INTERFACE l.1474-1482] [IMPL-DECISION G712] a subscription the target or the loss of the connection ended is reported once, and its unsubscribe is LOGOS_OK":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      for lost in [false, true]:
        checkpoint $lost
        let st = startScriptedTarget(
          ScriptConfig(server: partyB, client: partyA, mode: smOkRc)
        )
        var rb: LogosRuntimeControlBinding
        check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        var e, ends: Watch
        var sub: LogosSubscriptionId
        check ErrorCode(
          rb.vtable.observeSubscriptionEnd(addr rb, onWatchedEnd, addr ends).code
        ) == ecOk
        check ErrorCode(
          rb.vtable.subscribe(addr rb, InventoryEvent, onWatchedEvent, addr e, addr sub).code
        ) == ecOk
        if lost:
          stopScriptedTarget(st)
        else:
          st.endSubs.store(true)
        check until(ends.returned.load == 1)
        check ErrorCode(ends.code.load) == (if lost: ecModule else: ecNotAuthorised)
        check ErrorCode(rb.vtable.unsubscribe(addr rb, sub).code) == ecOk
        rb.vtable.release(addr rb)
        check ends.begun.load == 1
        if not lost:
          stopScriptedTarget(st)

    test "[RUN-0045] [IMPL-DECISION G712] a connection lost with a call and a subscription in flight ends both, and nothing is replayed through the next binding":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      var old, next: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, old).code == ecOk
      var e, ends, d: Watch
      var sub: LogosSubscriptionId
      check ErrorCode(
        old.vtable.observeSubscriptionEnd(addr old, onWatchedEnd, addr ends).code
      ) == ecOk
      check ErrorCode(
        old.vtable.subscribe(addr old, InventoryEvent, onWatchedEvent, addr e, addr sub).code
      ) == ecOk
      st.holdSelf.store(true)
      var call: LogosAsyncCall
      check prepareOn(addr old, d, call) == ecOk
      call.vtable.submit(addr call)
      check until(st.held.load == 1)
      check st.rcRequests.load == 2 # the Subscribe and the Request
      p.srcSup.killTargetForTest(partyB.id)
      check until(d.returned.load == 1 and ends.returned.load == 1)
      check ErrorCode(d.code.load) == ecTransport
      check ErrorCode(ends.code.load) == ecModule
      st.holdSelf.store(false)
      check until(st.activeConns.load == 0)
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, next).code == ecOk
      st.emit.store(3)
      check selfOn(addr next).code == ecOk
      sleep(50 * Slow)
      check st.rcRequests.load == 3 # the new call alone
      check st.subscribes.load == 1
      check e.begun.load == 0
      check selfOn(addr old).code == ecTransport
      check d.begun.load == 1
      check ends.begun.load == 1
      call.vtable.release(addr call)
      old.vtable.release(addr old)
      next.vtable.release(addr next)

    test "[RUN-0341] [IMPL-DECISION G713] a binding whose target breaks the protocol closes its connection at once, not with its release":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      st.breakConns.store(true)
      check rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecTransport
      check until(st.activeConns.load == 0)
      rb.vtable.release(addr rb)

    test "[TRN-0055] [IMPL-DECISION G713] a target that sends a length over the limit gets INVALID_PARAMS and a closed connection, and the call in flight is TRANSPORT_ERROR":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      st.overLimit.store(true)
      check rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecTransport
      check until(st.activeConns.load == 0)
      check st.refusedWith.load == ord(ecInvalidParams)
      rb.vtable.release(addr rb)

    test "[IMPL-DECISION G575] [IMPL-DECISION G713] a dial ends with its consumer's stop, and a connection that opens after it is closed":
      let (w, s) = nextCaseDir()
      let p =
        newRemotePair(w, s, partyA, partyB, partyC, PairOpts(withSecondConsumer: true))
      defer:
        p.finish()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      # The second consumer keeps the target process.
      var r2: LogosRuntimeControlBinding
      check connectRem(p.c2Rc, partyB.id, st.port, p.rcRoot, r2).code == ecOk
      st.holdHello.store(true)
      var code: Atomic[int]
      var done: Atomic[bool]
      code.store(-1)
      clientDestroyWait = addr done
      defer:
        clientDestroyWait = nil
      var t: Thread[OpArgs]
      createThread(
        t,
        opThread,
        OpArgs(
          kind: okConnect,
          rb: p.c1Rc,
          port: st.port,
          root: p.rcRoot,
          code: addr code,
          done: addr done,
        ),
      )
      check until(st.held.load == 1)
      let began = getMonoTime()
      check p.src.stop("c1").tryGet.state == msUnloaded
      check getMonoTime() - began < initDuration(seconds = 4)
      joinThread(t)
      check ErrorCode(code.load) == ecNotReady
      st.holdHello.store(false)
      check until(st.activeConns.load == 1)
      r2.vtable.release(addr r2)

    test "[SPEC RUNTIME l.589-594, l.1698-1699] [IMPL-DECISION G573] the connection that asks for a stopped consumer's routes to be closed ends, whether that is answered or not":
      let (w, s) = nextCaseDir()
      # [IMPL; G573] One not answered ends at the consumer's stop deadline.
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(withSecondConsumer: true, srcStopDeadlineMs: 3_000 * Slow),
      )
      defer:
        p.finish()
      for (consumer, rc, mute) in [("c1", p.c1Rc, false), ("c2", p.c2Rc, true)]:
        checkpoint consumer
        let st = startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smGoodDescRejectSession,
            providerName: "meter_module",
            providerRoot: p.meterRoot,
          )
        )
        defer:
          stopScriptedTarget(st)
        st.muteClose.store(mute)
        var rb: LogosRuntimeControlBinding
        require connectRem(rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        check establishOn(addr rb, "k1", p.meterRoot, "p-scripted").code == ecOk
        check p.src.stop(consumer).tryGet.state == msUnloaded
        check until(st.closeRequests.load == 1)
        # Its binding is invalid at once; nothing else goes over the connection.
        check rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecNotReady
        rb.vtable.release(addr rb)
        check until(st.activeConns.load == 0)
        check st.rcRequests.load == 2

    test "[RUN-1167] [IMPL-DECISION G713] a route identifier held at one Runtime is refused from another, and stays where it was":
      setCloseCallMsForTests(5_000 * Slow) # its `close_route` is answered [G1352]
      defer:
        setCloseCallMsForTests(0)
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w, s, partyA, partyB, partyC, PairOpts(srcEnrolled: @[partyB, partyC])
      )
      defer:
        p.finish()
      proc target(server: Party, replayed: bool): ScriptedTarget =
        startScriptedTarget(
          ScriptConfig(
            server: server,
            client: partyA,
            mode: smGoodDescRejectSession,
            providerName: "meter_module",
            providerRoot: p.meterRoot,
            routeId: "route-same",
            replayed: replayed,
          )
        )

      let b = target(partyB, false)
      defer:
        stopScriptedTarget(b)
      var rb: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, b.port, p.rcRoot, rb).code == ecOk
      check establishOn(addr rb, "k1", p.meterRoot, "p-scripted").code == ecOk
      for replayed in [false, true]:
        checkpoint $replayed
        let c = target(partyC, replayed)
        defer:
          stopScriptedTarget(c)
        var rc: LogosRuntimeControlBinding
        check connectRem(p.c1Rc, partyC.id, c.port, p.rcRoot, rc).code == ecOk
        check establishOn(addr rc, "k1", p.meterRoot, "p-scripted").code == ecTransport
        rc.vtable.release(addr rc)
        # What is held is still the first Runtime's.
        let closing =
          encode(LogosNSRuntimeControlCloseRouteRequest(route: "route-same")).tryGet
        if replayed:
          check rcCall(p.c1Rc, "close_route", closing).code == ecOk
          check b.closeRequests.load == 1
          check c.closeRequests.load == 0
      rb.vtable.release(addr rb)

    test "[SPEC RUNTIME §9.3.13] an establish_route result that does not hold for its binding is TRANSPORT_ERROR: none of its routes is kept, and no endpoint it names is contacted":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()

      proc target(replayed: bool): ScriptedTarget =
        startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smProviderSession,
            providerName: MeterModule,
            providerRoot: p.meterRoot,
            replayed: replayed,
          )
        )

      let elsewhere = target(false)
      defer:
        stopScriptedTarget(elsewhere)
      for replayed in [false, true]:
        let st = target(replayed)
        defer:
          stopScriptedTarget(st)
        st.movedPort.store(int(elsewhere.port))
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        defer:
          rb.vtable.release(addr rb)
        var lies = @[
          rlConsumer, rlProviderRuntime, rlSecond, rlPair, rlPartial, rlProvider,
          rlContract,
        ]
        if not replayed:
          lies.add([rlDescRuntime, rlDescProvider, rlDescProfile])
        for i, lie in lies:
          checkpoint $lie & ", replayed: " & $replayed
          st.lie.store(ord(lie))
          check establishOn(addr rb, "k-" & $lie, p.meterRoot, "p-scripted").code ==
            ecTransport
          var h: LogosRouteHandle
          check materializeOn(
            addr rb, "route-scripted-" & $(i + 1), p.meterRoot, p.meterSchema, h
          ).code == ecNotAuthorised
          if h.vtable != nil:
            h.vtable.release(addr h)
        # Two providers are what another cardinality asks for, and any provider
        # is where none is named.
        for lie in [rlPair, rlPartial, rlProvider]:
          checkpoint $lie & " as asked, replayed: " & $replayed
          st.lie.store(ord(lie))
          let r = rcCall(
            addr rb,
            "establish_route",
            encode(
              LogosNSRuntimeControlEstablishRouteRequest(
                request_key: "k-asked-" & $lie,
                contract: SchemaCommitment(schema_root: @(p.meterRoot)),
                cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
                  kind:
                    LogosNSRuntimeControlProviderRequirementCardinalityKind.All_runtime_visible
                ),
              )
            ).tryGet,
          )
          check r.code == ecOk
          check LogosNSRuntimeControlEstablishRouteResponse.decode(r.bytes).tryGet.routes.len ==
            (if lie == rlPair: 2 else: 1)
      check elsewhere.accepts.load == 0

    test "[SPEC RUNTIME §9.3.13] an establish_route result without a route or a continuation is TRANSPORT_ERROR for a `single` request":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st = startScriptedTarget(
        ScriptConfig(server: partyB, client: partyA, mode: smNoResult)
      )
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      check establishOn(addr rb, "k-none", p.meterRoot, "p-scripted").code == ecTransport

    test "[SPEC RUNTIME §9.3.13, §9.3.16] a renew_route result of another route, consumer, provider, contract or access than the route held is TRANSPORT_ERROR and changes nothing of it: its own ticket still opens its session":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()

      proc target(): ScriptedTarget =
        startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smProviderSession,
            providerName: MeterModule,
            providerRoot: p.meterRoot,
            routeId: "r-held",
          )
        )

      let elsewhere = target()
      defer:
        stopScriptedTarget(elsewhere)
      let st = target()
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      let made = establishOn(addr rb, "k-held", p.meterRoot, "p-scripted")
      require made.code == ecOk
      var renewals = 0

      proc renew(rc: ptr LogosRuntimeControlBinding): ErrorCode =
        inc renewals
        rcCall(
          rc,
          "renew_route",
          encode(
            LogosNSRuntimeControlRenewRouteRequest(
              request_key: "k-renewal-" & $renewals, route: "r-held"
            )
          ).tryGet,
        ).code

      st.nextExpiryOffsetMs.store(900_000)
      for replayed in [false, true]:
        st.replayRenewals.store(replayed)
        var lies =
          @[rlRoute, rlConsumer, rlProviderRuntime, rlProvider, rlContract, rlAccess]
        if not replayed:
          lies.add([rlDescRuntime, rlDescProvider, rlDescProfile])
        for lie in lies:
          checkpoint $lie & ", replayed: " & $replayed
          st.lie.store(ord(lie))
          st.movedPort.store(int(elsewhere.port))
          check renew(addr rb) == ecTransport # over the binding it came through
          check renew(p.c1Rc) == ecTransport # forwarded by the consumer's Runtime
      st.replayRenewals.store(false)
      st.lie.store(ord(rlNone))
      st.movedPort.store(0)
      var h: LogosRouteHandle
      require materializeOn(addr rb, "r-held", p.meterRoot, p.meterSchema, h).code ==
        ecOk
      defer:
        h.vtable.release(addr h)
      check st.ticketOffers.load == 1
      check st.ticketOffered.load == 1 # `establish_route`'s, the first there was
      check p.src.srcRouteExpiryForTests("c1", "r-held") == made.routes[0].expires_at.get
      check elsewhere.accepts.load == 0

      # Nor does one continue the session.
      st.lie.store(ord(rlAccess))
      check renew(addr rb) == ecTransport
      check st.renewalRequests.load == 0
      st.lie.store(ord(rlNone))
      check renew(addr rb) == ecOk
      check st.renewalRequests.load == 1
      let r = callRoute(addr h, "read", encode(MeterReadRequest(channel: 1)).tryGet)
      check "scripted-provider-alive" in r.msg

      # A replay tells of an earlier renewal: the route keeps its own expiry.
      let expiry = p.src.srcRouteExpiryForTests("c1", "r-held")
      check expiry > made.routes[0].expires_at.get
      st.replayRenewals.store(true)
      st.nextExpiryOffsetMs.store(60_000)
      for rc in [addr rb, p.c1Rc]:
        check renew(rc) == ecOk
        check p.src.srcRouteExpiryForTests("c1", "r-held") == expiry

    test "[SPEC CA l.929-943] [IMPL-DECISION G574] after a policy or grant change, or the end of the trust in its consumer's signer, an open connect_remote binding is evaluated again before its next operation: kept, unusable until an evaluation allows it, or failed":
      resetFake()
      defer:
        resetRemoteSrcWallOffsetMsForTests()
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true))
      defer:
        p.finish()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      const
        Connect = "remote-use"
        ValidMs = 120_000
      proc asked(): int =
        received().countIt(it.what == Connect and it.consumer == "c1")

      var revision = 0'u64
      proc changed() =
        ## A policy change that affects no execution, processed: its evaluation
        ## was asked for.
        let before = asked()
        inc revision
        check publish(
          PolicyChangedName,
          policyChanged(revision - 1, revision, Opt.some(newSeq[(string, string)]())),
        )
        check until(asked() > before)

      template call(rb: LogosRuntimeControlBinding): ErrorCode =
        rcCall(addr rb, "get_self", @[0xA0'u8]).code

      for refusal in ["deny", "grant", "signer", "validity"]:
        checkpoint refusal
        st.emit.store(0)
        setScript()
        var rb: LogosRuntimeControlBinding
        if refusal == "grant":
          setScript(allow(Connect, "c1", grants = @["g1"]))
        elif refusal == "validity":
          setScript(allow(Connect, "c1", validMs = ValidMs))
        check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        if refusal == "validity":
          # [SPEC CA l.942] Its decision's end is as good as a notice.
          setScript(rule(vDeny, Connect, "c1"))
          setRemoteSrcWallOffsetMsForTests(ValidMs)
          check call(rb) == ecNotAuthorised
          check until(st.activeConns.load == 0)
          rb.vtable.release(addr rb)
          continue
        var e, ends, d: Watch
        var sub: LogosSubscriptionId
        check ErrorCode(
          rb.vtable.observeSubscriptionEnd(addr rb, onWatchedEnd, addr ends).code
        ) == ecOk
        check ErrorCode(
          rb.vtable.subscribe(addr rb, InventoryEvent, onWatchedEvent, addr e, addr sub).code
        ) == ecOk
        let before = asked()
        check call(rb) == ecOk
        check asked() == before
        changed()
        check call(rb) == ecOk
        st.emit.store(1)
        check until(e.returned.load == 1)
        # No decision: nothing goes through, and nothing is lost.
        setScript(rule(vError, Connect, "c1"))
        changed()
        check call(rb) == ecNotAuthorised
        st.emit.store(3)
        sleep(100 * Slow)
        check e.begun.load == 1
        check ends.begun.load == 0
        setScript(allow(Connect, "c1", grants = @["g1"]))
        check call(rb) == ecOk
        check until(e.returned.load == 3)
        # A refusal ends it, with the call in flight and the subscription.
        st.holdSelf.store(true)
        let held = st.held.load
        var c: LogosAsyncCall
        check prepareOn(addr rb, d, c) == ecOk
        c.vtable.submit(addr c)
        check until(st.held.load == held + 1)
        if refusal == "narrower":
          setScript(
            Rule(
              what: Connect,
              consumer: "c1",
              verdict: vAllow,
              validMs: Everything,
              narrowControl: @[RcNarrow(modules: Opt.some(@["meter_module"]))],
            )
          )
        else:
          setScript(rule(vDeny, Connect, "c1"))
        if refusal == "grant":
          check publish(
            GrantChangedName,
            grantChanged("g1", GrantStatusKind.Revoked, "c1", partyA.id),
          )
        elif refusal == "signer":
          check p.distrustSigner("c1")
        else:
          changed()
        check until(ends.returned.load == 1 and d.returned.load == 1)
        check ErrorCode(ends.code.load) == ecNotAuthorised
        check ErrorCode(d.code.load) == ecTransport
        st.holdSelf.store(false)
        check until(st.activeConns.load == 0)
        check call(rb) == ecNotAuthorised
        c.vtable.release(addr c)
        rb.vtable.release(addr rb)

    test "[RUN-1359] [RUN-1361] [RUN-1362] [RUN-1363] [CAP-0543] [IMPL-DECISION G1491] a connect_remote binding that carries nothing lives on over several remote-use decisions, each replaced in time: once after an evaluation that failed, once after an allow that was over when it came, once after no answer, and once with the wall clock set back an hour; its subscription hears every event once":
      resetFake()
      defer:
        resetRemoteSrcWallOffsetMsForTests()
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true))
      defer:
        p.finish()
      defer:
        release()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      const
        ShortMs = 3_000 * min(Slow, 4)
        # The next decision is asked for a fifth of this ahead. An evaluation
        # without an answer is given up after half of that, and the next comes half
        # of the rest later: it has a fortieth of this for its answer.
        LongMs = 10_000 * min(Slow, 4)
      type Turn = enum
        tnAllow
        tnError
        tnOver
        tnHang
        tnSetBack

      var steps: seq[(int64, string)] # what this thread did, and when

      proc script(r: Rule) =
        setScript(r)
        steps.add(
          (getMonoTime().ticks, "script: " & $r.verdict & " for " & $r.validMs & " ms")
        )

      proc decide(validMs: int) =
        script(allow("remote-use", "c1", validMs = validMs))

      proc answers(): seq[Answered] =
        answered().filterIt(it.what == "remote-use" and it.consumer == "c1")

      func allows(a: Answered): bool =
        a.verdict == vAllow and a.validMs > 0

      proc next(seen: int, fits: proc(a: Answered): bool {.gcsafe.}): bool =
        ## After the first `seen` answers there is one that `fits`. A slow machine
        ## may bring more: an evaluation that was given up is asked for again.
        waitUntil(
          proc(): bool =
            let all = answers()
            for i in seen ..< all.len:
              if fits(all[i]):
                return true
          ,
          LongMs + 10_000 * Slow,
        )

      proc allowed(a: Answered): bool =
        a.allows and not a.cancelled

      proc story(): string =
        ## Every question with its time and why it was asked, between the steps of this
        ## thread, for a red: how many there are depends on the machine.
        var lines = steps
        var why = "the connect"
        var early = 0'i64 # before this one the next question has no need
        let all = answers()
        for q in received():
          if q.what != "remote-use" or q.consumer != "c1":
            continue
          if q.ticks < early:
            why = "WITHOUT NEED, the last answer came in time"
          early = 0
          var line = "question, " & why & ": "
          let at = all.findIt(it.came == q.ticks)
          if at < 0:
            line.add("no answer yet")
            why = "after one without an answer"
          else:
            let a = all[at]
            line.add(
              $a.verdict & " for " & $a.validMs & " ms, took " &
                $((a.ended - a.came) div 1_000_000) & " ms"
            )
            if a.cancelled:
              line.add(", given up before that")
            why =
              if a.allowed:
                early = a.came + a.validMs * 500_000
                "the next decision"
              elif a.cancelled:
                "after one that was given up"
              else:
                "after one that failed"
          lines.add((q.ticks, line))
        result = "\n"
        for (ticks, what) in lines.sortedByIt(it[0]):
          result.add(
            "  " & $((ticks - lines[0][0]) div 1_000_000) & " ms: " & what & "\n"
          )

      decide(ShortMs)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      var e, ends: Watch
      var sub: LogosSubscriptionId
      check ErrorCode(
        rb.vtable.observeSubscriptionEnd(addr rb, onWatchedEnd, addr ends).code
      ) == ecOk
      check ErrorCode(
        rb.vtable.subscribe(addr rb, InventoryEvent, onWatchedEvent, addr e, addr sub).code
      ) == ecOk
      let accepts = st.accepts.load
      let began = getMonoTime()
      var events = 0
      for turn in [tnAllow, tnError, tnOver, tnHang, tnSetBack, tnAllow]:
        checkpoint $turn
        steps.add((getMonoTime().ticks, $turn))
        let seen = answers().len
        case turn
        of tnAllow:
          check next(seen, allowed)
        of tnError, tnOver:
          if turn == tnError:
            script(rule(vError, "remote-use", "c1"))
          else:
            decide(0)
          check next(
            seen,
            proc(a: Answered): bool =
              not a.allows,
          )
          let failed = answers().len
          decide(ShortMs)
          check next(failed, allowed)
        of tnHang:
          # This one is allowed for longer, and the next gets no answer.
          decide(LongMs)
          check next(
            seen,
            proc(a: Answered): bool =
              a.allowed and a.validMs == LongMs,
          )
          let cancelled = sawCancel.load
          hold()
          script(rule(vHang, "remote-use", "c1"))
          check waitUntil(
            proc(): bool =
              hanging.load > 0,
            LongMs + 10_000 * Slow,
          )
          let hung = answers().len
          decide(ShortMs)
          check next(hung, allowed)
          check sawCancel.load > cancelled
          release()
        of tnSetBack:
          setRemoteSrcWallOffsetMsForTests(-3_600_000)
          check next(seen, allowed)
        inc events
        st.emit.store(events)
        check until(e.returned.load == events)
        check ends.returned.load == 0
        check st.accepts.load == accepts
      # No decision that came in time was asked for twice, and the last is not the
      # first one's end.
      check asked("c1") >= 1 + 6 + 4
      let inOrder = answers().sortedByIt(it.came)
      for i in 1 ..< inOrder.len:
        let a = inOrder[i - 1]
        if a.allowed:
          checkpoint "question " & $(i + 1) & " of " & $inOrder.len
          check (inOrder[i].came - a.came) div 1_000_000 > a.validMs div 2
      check (getMonoTime() - began).inMilliseconds > 3 * ShortMs
      check rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecOk
      if testStatusIMPL == TestStatus.FAILED:
        echo story()

    test "[RUN-1359] [RUN-1360] [IMPL-DECISION G1491] a remote-use decision that ends with no other ends the Runtime Control subscriptions of its binding at once, NOT_AUTHORISED, however far the wall clock was set back; the binding carries nothing and waits for one last answer: with an allow it can be used again, and without one it is closed":
      resetFake()
      defer:
        resetRemoteSrcWallOffsetMsForTests()
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true))
      defer:
        p.finish()
      defer:
        release()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      const ValidMs = 3_000 * min(Slow, 4)
      for last in [vHang, vHangError, vHangDeny]:
        checkpoint $last
        resetRemoteSrcWallOffsetMsForTests()
        st.emit.store(0)
        let began = getMonoTime()
        setScript(allow("remote-use", "c1", validMs = ValidMs))
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        var e, ends: Watch
        var sub: LogosSubscriptionId
        check ErrorCode(
          rb.vtable.observeSubscriptionEnd(addr rb, onWatchedEnd, addr ends).code
        ) == ecOk
        check ErrorCode(
          rb.vtable.subscribe(addr rb, InventoryEvent, onWatchedEvent, addr e, addr sub).code
        ) == ecOk
        setRemoteSrcWallOffsetMsForTests(-3_600_000)
        # What it answers when `release` lets it: everything until then hangs.
        setScript(rule(last, "remote-use", "c1"))
        hold()
        check waitUntil(
          proc(): bool =
            ends.returned.load == 1,
          ValidMs + 10_000 * Slow,
        )
        check ErrorCode(ends.code.load) == ecNotAuthorised
        check (getMonoTime() - began).inMilliseconds >= ValidMs - 1
        check st.activeConns.load == 1
        st.emit.store(1)
        # The last question has the whole evaluation deadline, a minute here.
        check until(hanging.load > 0)
        sleep(200 * Slow)
        check e.begun.load == 0
        release()
        if last == vHang:
          check rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecOk
          var again: LogosSubscriptionId
          check ErrorCode(
            rb.vtable.subscribe(
              addr rb, InventoryEvent, onWatchedEvent, addr e, addr again
            ).code
          ) == ecOk
          check until(e.returned.load == 1)
          check ends.returned.load == 1
        else:
          check until(st.activeConns.load == 0)
          check rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecNotAuthorised
        rb.vtable.release(addr rb)
        check until(st.activeConns.load == 0)

    test "[RUN-1360] [IMPL-DECISION G1491] a remote-use decision that the wall clock ends while a question with little time is out still gets its last question, with the whole deadline: the binding can be used again after its allow":
      resetFake()
      defer:
        resetRemoteSrcWallOffsetMsForTests()
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true))
      defer:
        p.finish()
      defer:
        release()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)
      # Asked again after four fifths of it, and given up after half of the rest.
      const ValidMs = 5_000 * min(Slow, 4)
      setScript(allow("remote-use", "c1", validMs = ValidMs))
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      var e, ends: Watch
      var sub: LogosSubscriptionId
      check ErrorCode(
        rb.vtable.observeSubscriptionEnd(addr rb, onWatchedEnd, addr ends).code
      ) == ecOk
      check ErrorCode(
        rb.vtable.subscribe(addr rb, InventoryEvent, onWatchedEvent, addr e, addr sub).code
      ) == ecOk
      setScript(rule(vHang, "remote-use", "c1"))
      hold()
      check waitUntil(
        proc(): bool =
          hanging.load == 1,
        ValidMs + 10_000 * Slow,
      )
      let before = asked("c1")
      setRemoteSrcWallOffsetMsForTests(3_600_000)
      check until(ends.returned.load == 1)
      check ErrorCode(ends.code.load) == ecNotAuthorised
      setScript(allow("remote-use", "c1", validMs = 7_200_000))
      check rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecOk
      check asked("c1") == before + 1
      check st.activeConns.load == 1

    test "[SPEC PM §4.1; CA l.929-943] the end of the trust in a consumer's signer evaluates its open remote routes and connect_remote bindings again: kept with an allow, and an evaluation that began before it decides nothing":
      resetFake()
      defer:
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true))
      defer:
        p.finish()
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smProviderSession,
          providerName: MeterModule,
          providerRoot: p.meterRoot,
          routeId: "r-signed",
        )
      )
      defer:
        stopScriptedTarget(st)
      const Use = "remote-use"
      proc asked(): int =
        received().countIt(it.what == Use and it.consumer == "c1")

      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      require establishOn(addr rb, "k-signed", p.meterRoot, "p-scripted").code == ecOk
      var h: LogosRouteHandle
      require materializeOn(addr rb, "r-signed", p.meterRoot, p.meterSchema, h).code ==
        ecOk
      defer:
        h.vtable.release(addr h)
      template read(): untyped =
        callRoute(addr h, "read", encode(MeterReadRequest(channel: 1)).tryGet)

      let before = asked()
      check p.distrustSigner("c1")
      check until(asked() == before + 2)
      check rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecOk
      check "scripted-provider-alive" in read().msg

      setScript(rule(vHang, Use, "c1"))
      hold()
      discard publish(
        PolicyChangedName, policyChanged(0, 1, Opt.some(newSeq[(string, string)]()))
      )
      require until(hanging.load == 2)
      setScript(rule(vDeny, Use, "c1"))
      check p.distrustSigner("c1")
      release()
      check until(p.src.srcRouteForTests("c1", "r-signed").startsWith("revoked"))
      check read().code == ecNotAuthorised
      check until(rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecNotAuthorised)

    test "[SPEC PM §4.1; IMPL-DECISION G1350] a remote route that gets no decision after the end of the trust in its consumer's signer ends at once: an evaluation from before it does not count, and an allow since then ends the rule":
      for ending in ["ready", "under way", "failed before", "allowed since"]:
        checkpoint ending
        resetFake()
        defer:
          resetFake()
        let (w, s) = nextCaseDir()
        var opts = PairOpts(srcFakeCa: true)
        if ending == "failed before":
          opts.srcEvaluationDeadlineMs = 1_000 * Slow
        let p = newRemotePair(w, s, partyA, partyB, partyC, opts)
        defer:
          p.finish()
        let st = startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smProviderSession,
            providerName: MeterModule,
            providerRoot: p.meterRoot,
            routeId: "r-undecided",
          )
        )
        defer:
          stopScriptedTarget(st)
        const Use = "remote-use"
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        defer:
          rb.vtable.release(addr rb)
        require establishOn(addr rb, "k-undecided", p.meterRoot, "p-scripted").code ==
          ecOk
        let conns = st.activeConns.load
        var h: LogosRouteHandle
        require materializeOn(addr rb, "r-undecided", p.meterRoot, p.meterSchema, h).code ==
          ecOk
        defer:
          h.vtable.release(addr h)
        template read(): untyped =
          callRoute(addr h, "read", encode(MeterReadRequest(channel: 1)).tryGet)

        proc changed() =
          discard publish(
            PolicyChangedName, policyChanged(0, 1, Opt.some(newSeq[(string, string)]()))
          )

        proc asked(): int =
          received().countIt(it.what == Use and it.consumer == "c1")

        proc state(): string =
          p.src.srcRouteForTests("c1", "r-undecided")

        let cancelled = sawCancel.load
        if ending in ["under way", "failed before"]:
          setScript(rule(vHang, Use, "c1"))
          hold()
          changed()
          require until(hanging.load == 2)
        if ending in ["ready", "under way"]:
          setScript(rule(vError, Use, "c1"))
        else:
          setScript()
        check p.distrustSigner("c1")
        case ending
        of "ready", "under way":
          check until(state() == "revoked authority-revoked")
          check read().code == ecNotAuthorised
          check until(st.activeConns.load == conns)
        of "failed before":
          require until(sawCancel.load == cancelled + 2)
          check "scripted-provider-alive" in read().msg
        else:
          check "scripted-provider-alive" in read().msg
          setScript(rule(vError, Use, "c1"))
          let before = asked()
          changed()
          require until(asked() > before)
          check read().code == ecNotAuthorised
          check state() == "ready"
          setScript()
          check "scripted-provider-alive" in read().msg
        release()

    test "[IMPL-DECISION G574] an answered close_route completes while an evaluation of connect_remote still waits for its decision":
      setCloseCallMsForTests(5_000 * Slow) # its `close_route` is answered [G1352]
      defer:
        setCloseCallMsForTests(0)
      resetFake()
      defer:
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true))
      defer:
        p.finish()
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smGoodDescRejectSession,
          providerName: "meter_module",
          providerRoot: p.meterRoot,
          routeId: "route-late",
        )
      )
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      require establishOn(addr rb, "k1", p.meterRoot, "p-scripted").code == ecOk
      var d: Watch
      var c: LogosAsyncCall
      st.holdClose.store(true)
      require prepareOn(
        addr rb,
        d,
        c,
        meth = "close_route",
        params =
          encode(LogosNSRuntimeControlCloseRouteRequest(route: "route-late")).tryGet,
      ) == ecOk
      c.vtable.submit(addr c)
      check until(st.held.load == 1)
      # The change makes the source ask for its binding's next decision.
      setScript(rule(vHang, "remote-use", "c1"))
      hold()
      defer:
        release()
      check publish(
        PolicyChangedName, policyChanged(0, 1, Opt.some(newSeq[(string, string)]()))
      )
      check until(hanging.load == 1)
      st.holdClose.store(false)
      check until(d.returned.load == 1)
      check hanging.load == 1
      check ErrorCode(d.code.load) == ecOk
      release()
      c.vtable.release(addr c)
      rb.vtable.release(addr rb)

    test "[IMPL-DECISION G1352] a close_route a Mutual Runtime does not answer closes the route here: its handle and its session end, a second one is sent and says closed, and a route of another Runtime is left alone":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w, s, partyA, partyB, partyC, PairOpts(srcEnrolled: @[partyB, partyC])
      )
      defer:
        p.finish()
      proc target(server: Party, route: string): ScriptedTarget =
        startScriptedTarget(
          ScriptConfig(
            server: server,
            client: partyA,
            mode: smProviderSession,
            providerName: MeterModule,
            providerRoot: p.meterRoot,
            routeId: route,
          )
        )

      let b = target(partyB, "route-silent")
      defer:
        stopScriptedTarget(b)
      let c = target(partyC, "route-other")
      defer:
        stopScriptedTarget(c)
      var rb, rc: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, b.port, p.rcRoot, rb).code == ecOk
      require connectRem(p.c1Rc, partyC.id, c.port, p.rcRoot, rc).code == ecOk
      require establishOn(addr rb, "k1", p.meterRoot, "p-scripted").code == ecOk
      var h: LogosRouteHandle
      require materializeOn(addr rb, "route-silent", p.meterRoot, p.meterSchema, h).code ==
        ecOk
      let read = encode(MeterReadRequest(channel: 1)).tryGet
      check callRoute(addr h, "read", read).code == ecModule # the scripted answer
      check b.activeConns.load == 2
      let closing =
        encode(LogosNSRuntimeControlCloseRouteRequest(route: "route-silent")).tryGet
      proc closeOn(rb: ptr LogosRuntimeControlBinding): ErrorCode =
        var d: Watch
        var call: LogosAsyncCall
        doAssert prepareOn(rb, d, call, SentMs, "close_route", closing) == ecOk
        call.vtable.submit(addr call)
        check until(d.returned.load == 1)
        call.vtable.release(addr call)
        ErrorCode(d.code.load)

      b.muteClose.store(true)
      c.muteClose.store(true)
      # Another Runtime that is asked for it and is silent ends nothing.
      check closeOn(addr rc) == ecTimeout
      check c.closeRequests.load == 1
      check callRoute(addr h, "read", read).code == ecModule
      # [G1380] It fails when the route has ended everywhere here, and not before.
      setLateCloseMsForTests(300 * Slow)
      defer:
        setLateCloseMsForTests(0)
      check closeOn(addr rb) == ecTimeout
      check b.closeRequests.load == 1
      check p.src.srcRouteForTests("c1", "route-silent").startsWith("closed")
      check callRoute(addr h, "read", read).code == ecNotReady
      h.vtable.release(addr h)
      check until(b.activeConns.load == 1) # the Runtime Control connection
      check materializeOn(addr rb, "route-silent", p.meterRoot, p.meterSchema, h).code ==
        ecNotReady
      check p.src.diagnostics.countIt("close_route at the Runtime " in it) == 1
      b.muteClose.store(false)
      let again = rcCall(p.c1Rc, "close_route", closing)
      check again.code == ecOk
      check b.closeRequests.load == 2
      check LogosNSRuntimeControlCloseRouteResponse.decode(again.bytes).tryGet.state.kind ==
        LogosNSRuntimeControlRouteStateKind.Closed
      rb.vtable.release(addr rb)
      rc.vtable.release(addr rc)

    test "[IMPL-DECISION G714] what uses the remote side while the Runtime closes it is answered, and nothing of it is used after":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st = startScriptedTarget(
        ScriptConfig(server: partyB, client: partyA, mode: smUnresponsiveRc)
      )
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      var threads: array[4, Thread[HangArgs]]
      var done: array[4, Atomic[bool]]
      var code: array[4, Atomic[int]]
      for i in 0 ..< threads.len:
        createThread(
          threads[i],
          hangThread,
          HangArgs(rb: addr rb, done: addr done[i], code: addr code[i]),
        )
      check until(st.rcRequests.load == 4)
      stopRemoteSrc(p.srcRsrc)
      for i in 0 ..< threads.len:
        joinThread(threads[i])
        check ErrorCode(code[i].load) == ecNotReady
      var late: LogosRuntimeControlBinding
      check connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, late).code == ecNotReady
      check rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecNotReady
      rb.vtable.release(addr rb)

  suite "run.remote_source: Phase 3B strict connect_remote order and ongoing remote_use_scope (RUNTIME §9.3.8, PLAN-C1, Owner A4)":
    test "[SPEC RUNTIME §9.3.8] [SPEC INTERFACE §2.9.3] [PLAN-C1] 6-arg connect_remote enforces exact validation order 1..6 with zero network contact before Step 6":
      resetFake()
      defer:
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true))
      defer:
        p.finish()
      let st =
        startScriptedTarget(ScriptConfig(server: partyB, client: partyA, mode: smOkRc))
      defer:
        stopScriptedTarget(st)

      let wrongRoot = p.meterRoot # not Runtime Control
      let badCbor = @[0xFF'u8]
      let ownEp = endpointBytes(partyA.id, st.port)
      let quicEp = encodeCbor(
        cborMap(
          (cbor("runtime_instance_id"), cbor(partyB.id)),
          (
            cbor("address"),
            cborMap(
              (cbor("transport"), cbor("quic")),
              (cbor("profile"), cbor("logos.remote.quic")),
              (cbor("host"), cbor("127.0.0.1")),
              (cbor("port"), cbor(uint64(st.port))),
            ),
          ),
        )
      )
      let openQuicEp = encodeCbor(
        cborMap(
          (cbor("runtime_instance_id"), cbor(partyB.id)),
          (
            cbor("address"),
            cborMap(
              (cbor("transport"), cbor("quic")),
              (cbor("profile"), cbor("logos.remote.open.quic")),
              (cbor("host"), cbor("127.0.0.1")),
              (cbor("port"), cbor(uint64(st.port))),
            ),
          ),
        )
      )
      let openTlsEp = encodeCbor(
        cborMap(
          (cbor("runtime_instance_id"), cbor(partyB.id)),
          (
            cbor("address"),
            cborMap(
              (cbor("transport"), cbor("tls-tcp")),
              (cbor("profile"), cbor("logos.remote.open.tls-tcp")),
              (cbor("host"), cbor("127.0.0.1")),
              (cbor("port"), cbor(uint64(st.port))),
            ),
          ),
        )
      )
      let port0Ep = encodeCbor(
        cborMap(
          (cbor("runtime_instance_id"), cbor(partyB.id)),
          (
            cbor("address"),
            cborMap(
              (cbor("transport"), cbor("tls-tcp")),
              (cbor("profile"), cbor("logos.remote.tls-tcp")),
              (cbor("host"), cbor("127.0.0.1")),
              (cbor("port"), cbor(0'u64)),
            ),
          ),
        )
      )
      let badSniEp = encodeCbor(
        cborMap(
          (cbor("runtime_instance_id"), cbor(partyB.id)),
          (
            cbor("address"),
            cborMap(
              (cbor("transport"), cbor("tls-tcp")),
              (cbor("profile"), cbor("logos.remote.tls-tcp")),
              (cbor("host"), cbor("127.0.0.1")),
              (cbor("port"), cbor(uint64(st.port))),
              (cbor("server_name"), cbor("127.0.0.1")),
            ),
          ),
        )
      )
      let mreWithAdmissionEp = encodeCbor(
        cborMap(
          (cbor("runtime_instance_id"), cbor(partyB.id)),
          (
            cbor("address"),
            cborMap(
              (cbor("transport"), cbor("tls-tcp")),
              (cbor("profile"), cbor("logos.remote.tls-tcp")),
              (cbor("host"), cbor("127.0.0.1")),
              (cbor("port"), cbor(uint64(st.port))),
            ),
          ),
          (cbor("admission"), cborMap()),
        )
      )
      let validEp = endpointBytes(partyB.id, st.port)
      const UnenrolledId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
      let unenrolledEp = endpointBytes(UnenrolledId, st.port)

      # Deny remote_use_scope in CA so Steps 1-3 MUST beat Step 4 (NOT_AUTHORISED)
      setScript(rule(vDeny, "remote-use", "c1"))
      var rb: LogosRuntimeControlBinding
      # Step 1 beats Step 4 & Step 5
      check p.c1Rc.connectBytes(badCbor, wrongRoot, rb).code == ecInvalidParams
      check p.c1Rc.connectBytes(ownEp, wrongRoot, rb).code == ecInvalidParams
      # Step 2 (unsupported profiles: QUIC) beats Step 4 & Step 5
      check p.c1Rc.connectBytes(quicEp, wrongRoot, rb).code == ecVersionMismatch
      check p.c1Rc.connectBytes(openQuicEp, wrongRoot, rb).code == ecVersionMismatch
      # Step 3 (profile-specific input checks) beats Step 4 & Step 5
      check p.c1Rc.connectBytes(openTlsEp, wrongRoot, rb).code == ecInvalidParams
      check p.c1Rc.connectBytes(port0Ep, wrongRoot, rb).code == ecInvalidParams
      check p.c1Rc.connectBytes(badSniEp, wrongRoot, rb).code == ecInvalidParams
      check p.c1Rc.connectBytes(mreWithAdmissionEp, wrongRoot, rb).code ==
        ecInvalidParams
      # Step 4 (remote_use_scope deny) beats Step 5 (wrong expected_contract_root)
      check p.c1Rc.connectBytes(validEp, wrongRoot, rb).code == ecNotAuthorised
      check st.accepts.load == 0

      # Allow remote_use_scope in CA -> Step 5 (expected_contract_root) MUST beat
      # Step 6 (enrollment check AND network/DNS contact)!
      setScript()
      check p.c1Rc.connectBytes(unenrolledEp, wrongRoot, rb).code == ecVersionMismatch
      check p.c1Rc.connectBytes(validEp, wrongRoot, rb).code == ecVersionMismatch
      check st.accepts.load == 0

      # Step 6: valid RC root + allowed remote_use_scope + enrolled target -> connects!
      check p.c1Rc.connectBytes(validEp, p.rcRoot, rb).code == ecOk
      check st.accepts.load == 1
      rb.vtable.release(addr rb)

    test "[SPEC RUNTIME §9.3.8] [Owner A4] per-candidate invocation address remote_use_scope check runs before dialing without spending ticket, and surviving provider routes tear down on policy_changed and valid_until expiry":
      # Part A: per-candidate invocation address check before dialing
      block:
        let (w, s) = nextCaseDir()
        let stInv = startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smGoodDescRejectSession,
            providerName: "meter_module",
            providerRoot:
              acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet.primary.root,
            routeId: "r-inv-check",
          )
        )
        defer:
          stopScriptedTarget(stInv)
        let stRc = startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smGoodDescRejectSession,
            providerName: "meter_module",
            providerRoot:
              acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet.primary.root,
            routeId: "r-inv-check",
            descPort: stInv.port,
          )
        )
        defer:
          stopScriptedTarget(stRc)
        # Source CA policy allows RC binding (stRc.port) ONLY, NOT invocation binding (stInv.port)
        let srcPol =
          buildSourcePolicy(partyB.id, allowRemoteRc = true, targetPort = stRc.port)
        let p = newRemotePair(
          w,
          s,
          partyA,
          partyB,
          partyC,
          PairOpts(srcCaPolicy: Opt.some(srcPol), dstAllowVault: true),
        )
        defer:
          p.finish()
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, stRc.port, p.rcRoot, rb).code == ecOk
        defer:
          rb.vtable.release(addr rb)
        let est = establishOn(addr rb, "k-inv", p.meterRoot, "p-scripted")
        require est.code == ecOk
        var h: LogosRouteHandle
        # Invocation address stInv.port is denied by source CA -> NOT_AUTHORISED with ZERO accepts!
        check materializeOn(addr rb, "r-inv-check", p.meterRoot, p.meterSchema, h).code ==
          ecNotAuthorised
        check stInv.accepts.load == 0

      # Part B: surviving route after releasing RC binding is revoked with NOT_AUTHORISED
      # on policy_changed AND on valid_until expiry [CORE3B-F1]
      type EndBox = object
        fired: Atomic[int]
        code: Atomic[int]

      proc onRouteEndF1(
          code: CErrorCode, userData: pointer
      ) {.cdecl, gcsafe, raises: [].} =
        let b = cast[ptr EndBox](userData)
        b.code.store(int(code))
        discard b.fired.fetchAdd(1)

      for mode in ["policy_changed", "valid_until"]:
        checkpoint mode
        resetFake()
        const ValidMs = 120_000
        var moved = newTestClock(getTime().toUnix * 1000)
        useClock(moved)
        defer:
          useClock(clock.systemClock())
          freeClock(moved)
          resetFake()
        let (w, s) = nextCaseDir()
        let p = newRemotePair(
          w,
          s,
          partyA,
          partyB,
          partyC,
          PairOpts(srcFakeCa: true, dstAllowVault: true, srcClock: moved),
        )
        defer:
          p.finish()
        if mode == "valid_until":
          setScript(allow("remote-use", "c1", validMs = ValidMs))
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
        let est = establishOn(addr rb, "k-surv-" & mode, p.meterRoot, p.meterP)
        require est.code == ecOk
        var h: LogosRouteHandle
        require materializeOn(
          addr rb, est.routes[0].route, p.meterRoot, p.meterSchema, h
        ).code == ecOk
        defer:
          h.vtable.release(addr h)
        var endBox: EndBox
        require ErrorCode(h.vtable.observeEnd(addr h, onRouteEndF1, addr endBox).code) ==
          ecOk
        let readReq = encode(MeterReadRequest(channel: 1'u32)).tryGet
        require callRoute(addr h, "read", readReq).code == ecOk
        # Release the RC binding; route survives!
        rb.vtable.release(addr rb)
        require callRoute(addr h, "read", readReq).code == ecOk
        # Now revoke remote_use_scope!
        setScript(rule(vDeny, "remote-use", "c1"))
        if mode == "policy_changed":
          check publish(
            PolicyChangedName, policyChanged(0, 1, Opt.some(newSeq[(string, string)]()))
          )
        else:
          moved.advance(ValidMs)
          # The engine looks at its deadlines with this question.
          discard p.src.srcRouteForTests("c1", est.routes[0].route)
        check until(endBox.fired.load == 1)
        check ErrorCode(endBox.code.load) == ecNotAuthorised
        check callRoute(addr h, "read", readReq).code == ecNotAuthorised

    test "[SPEC RUNTIME §9.3.8] [CORE3B-F2] surviving materialized remote route gates calls, subscriptions, and incoming provider event delivery during invalidation, temporary authority failure, and revocation":
      type
        EventLog = object
          count: Atomic[int]
          values: array[16, Atomic[uint64]]

        EndWatch = object
          fired: Atomic[int]
          code: Atomic[int]

        RouteCallArgs = object
          h: ptr LogosRouteHandle
          channel: uint32
          done: ptr Atomic[bool]
          code: ptr Atomic[int]

      proc onLoggedEvent(
          name: cstring,
          data: ptr UncheckedArray[uint8],
          len: csize_t,
          userData: pointer,
      ) {.cdecl, gcsafe, raises: [].} =
        let log = cast[ptr EventLog](userData)
        var bytes = newSeq[byte](int(len))
        if len > 0:
          copyMem(addr bytes[0], data, int(len))
        let ev = MeterChangedEvent.decode(bytes)
        let idx = log.count.fetchAdd(1)
        if ev.isOk and idx < log.values.len:
          log.values[idx].store(ev.get.value)

      proc onRouteEndF2(
          code: CErrorCode, userData: pointer
      ) {.cdecl, gcsafe, raises: [].} =
        let w = cast[ptr EndWatch](userData)
        w.code.store(int(code))
        discard w.fired.fetchAdd(1)

      proc onSubEndF2(
          id: LogosSubscriptionId, reason: CErrorCode, userData: pointer
      ) {.cdecl, gcsafe, raises: [].} =
        let w = cast[ptr EndWatch](userData)
        w.code.store(int(reason))
        discard w.fired.fetchAdd(1)

      proc routeCallWorker(a: RouteCallArgs) {.thread.} =
        let req = encode(MeterReadRequest(channel: a.channel)).tryGet
        let res = callRoute(a.h, "read", req)
        a.code[].store(ord(res.code))
        a.done[].store(true)

      resetFake()
      meter_impl.gate.store(false)
      defer:
        meter_impl.gate.store(false)
        release()
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(srcFakeCa: true, dstAllowVault: true, withSecondConsumer: true),
      )
      defer:
        p.finish()

      # Establish and materialize surviving provider routes for c1 and c2
      var rb1, rb2: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb1).code == ecOk
      let est1 = establishOn(addr rb1, "k-f2-c1", p.meterRoot, p.meterP)
      require est1.code == ecOk
      var h1: LogosRouteHandle
      require materializeOn(
        addr rb1, est1.routes[0].route, p.meterRoot, p.meterSchema, h1
      ).code == ecOk
      defer:
        h1.vtable.release(addr h1)
      rb1.vtable.release(addr rb1)

      require connectRem(p.c2Rc, partyB.id, p.dstPort, p.rcRoot, rb2).code == ecOk
      let est2 = establishOn(addr rb2, "k-f2-c2", p.meterRoot, p.meterP)
      require est2.code == ecOk
      var h2: LogosRouteHandle
      require materializeOn(
        addr rb2, est2.routes[0].route, p.meterRoot, p.meterSchema, h2
      ).code == ecOk
      defer:
        h2.vtable.release(addr h2)
      rb2.vtable.release(addr rb2)

      var evLog: EventLog
      var routeEnd, subEnd: EndWatch
      var subId: LogosSubscriptionId
      require ErrorCode(h1.vtable.observeEnd(addr h1, onRouteEndF2, addr routeEnd).code) ==
        ecOk
      require ErrorCode(
        h1.vtable.observeSubscriptionEnd(addr h1, onSubEndF2, addr subEnd).code
      ) == ecOk
      require ErrorCode(
        h1.vtable.subscribe(
          addr h1, "meter.changed_event", onLoggedEvent, addr evLog, addr subId
        ).code
      ) == ecOk

      let readReq = encode(MeterReadRequest(channel: 1'u32)).tryGet
      let pub15 = encode(MeterReadRequest(channel: 15'u32)).tryGet
      let pub21 = encode(MeterReadRequest(channel: 21'u32)).tryGet
      # Baseline event delivery
      require callRoute(addr h2, "read", pub15).code == ecOk
      check until(evLog.count.load == 1)
      check evLog.values[0].load == 150'u64

      # 1) During async re-eval (vHang):
      #    - already-admitted in-flight call completes (RUNTIME §9.3.8 l.2842)
      #    - new calls park/block until fresh allow arrives
      #    - incoming provider event deliveries are blocked and queued in order
      meter_impl.gate.store(true)
      var inflightDone: Atomic[bool]
      var inflightCode: Atomic[int]
      var tInflight: Thread[RouteCallArgs]
      createThread(
        tInflight,
        routeCallWorker,
        RouteCallArgs(
          h: addr h1, channel: 19'u32, done: addr inflightDone, code: addr inflightCode
        ),
      )
      check until(meter_impl.held.load == 1)

      setScript(rule(vHang, "remote-use", "c1"))
      hold()
      check publish(
        PolicyChangedName, policyChanged(0, 1, Opt.some(newSeq[(string, string)]()))
      )
      check until(hanging.load == 1)

      # Release the provider gate: already-admitted in-flight call MUST complete!
      meter_impl.gate.store(false)
      joinThread(tInflight)
      check inflightDone.load
      check ErrorCode(inflightCode.load) == ecOk
      check hanging.load == 1

      # New call on h1 MUST park while vHang holds
      var parkedDone: Atomic[bool]
      var parkedCode: Atomic[int]
      var tParked: Thread[RouteCallArgs]
      createThread(
        tParked,
        routeCallWorker,
        RouteCallArgs(
          h: addr h1, channel: 1'u32, done: addr parkedDone, code: addr parkedCode
        ),
      )
      # Provider emits two distinct events (150, 210) while c1 is invalidated
      require callRoute(addr h2, "read", pub15).code == ecOk
      require callRoute(addr h2, "read", pub21).code == ecOk
      sleep(150 * Slow)
      check not parkedDone.load
      check evLog.count.load == 1 # zero deliveries while vHang holds!

      # Release vHang -> allow: parked call succeeds AND queued events deliver in order!
      release()
      joinThread(tParked)
      check parkedDone.load
      check ErrorCode(parkedCode.load) == ecOk
      check until(evLog.count.load == 3)
      check evLog.values[1].load == 150'u64
      check evLog.values[2].load == 210'u64

      # 2) Temporary authority unavailability (vError / AUTHORITY_UNAVAILABLE) before valid_until:
      #    - new ops fail NOT_AUTHORISED
      #    - queued events are NOT delivered, session stays alive
      #    - subsequent allow restores calls AND delivers held events in FIFO order
      let askedBeforeErr =
        received().countIt(it.what == "remote-use" and it.consumer == "c1")
      setScript(rule(vError, "remote-use", "c1"))
      check publish(
        PolicyChangedName, policyChanged(1, 2, Opt.some(newSeq[(string, string)]()))
      )
      check until(
        received().countIt(it.what == "remote-use" and it.consumer == "c1") >
          askedBeforeErr
      )
      # Wait briefly for srcReauthorized(avFailed) to settle
      check callRoute(addr h1, "read", readReq).code == ecNotAuthorised
      var subId2: LogosSubscriptionId
      check ErrorCode(
        h1.vtable.subscribe(
          addr h1, "meter.changed_event", onLoggedEvent, addr evLog, addr subId2
        ).code
      ) == ecNotAuthorised
      require callRoute(addr h2, "read", pub15).code == ecOk
      require callRoute(addr h2, "read", pub21).code == ecOk
      sleep(150 * Slow)
      check evLog.count.load == 3 # still held while authority unavailable!
      check routeEnd.fired.load == 0
      check subEnd.fired.load == 0

      # Authority recovers -> allow: next call succeeds AND held events deliver in order!
      setScript(allow("remote-use", "c1"))
      check callRoute(addr h1, "read", readReq).code == ecOk
      check until(evLog.count.load == 5)
      check evLog.values[3].load == 150'u64
      check evLog.values[4].load == 210'u64

      # 3) Explicit deny -> revokes route with NOT_AUTHORISED and ends subscriptions with it
      setScript(rule(vDeny, "remote-use", "c1"))
      check publish(
        PolicyChangedName, policyChanged(2, 3, Opt.some(newSeq[(string, string)]()))
      )
      check until(routeEnd.fired.load == 1)
      check ErrorCode(routeEnd.code.load) == ecNotAuthorised
      check callRoute(addr h1, "read", readReq).code == ecNotAuthorised
      check ErrorCode(h1.vtable.unsubscribe(addr h1, subId).code) == ecNotAuthorised

    test "[RUN-1273] [RUN-1274] [RUN-1275] [RUN-1276] [SPEC CA §3.7] [SPEC RUNTIME §9.3.8] [SPEC TRANSPORT §8.4.1] [CORE3B-F3] forwarded renew_route and close_route preserve address.server_name and exact remote_binding_input":
      setCloseCallMsForTests(5_000 * Slow) # its `close_route` is answered [G1352]
      defer:
        setCloseCallMsForTests(0)
      let (w, s) = nextCaseDir()
      const SniName = "peer.example"
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smGoodDescRejectSession,
          providerName: "meter_module",
          providerRoot:
            acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet.primary.root,
          routeId: "r-sni-fwd",
          expectSni: SniName,
        )
      )
      defer:
        stopScriptedTarget(st)
      let srcPol = buildSourcePolicy(
        partyB.id,
        allowRemoteRc = true,
        remoteUseBindings =
          @[remoteUseBinding(partyB.id, st.port, serverName = Opt.some(SniName))],
      )
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(srcCaPolicy: Opt.some(srcPol), dstAllowVault: true),
      )
      defer:
        p.finish()

      let sniEp = encodeCbor(
        cborMap(
          (cbor("runtime_instance_id"), cbor(partyB.id)),
          (
            cbor("address"),
            cborMap(
              (cbor("transport"), cbor("tls-tcp")),
              (cbor("profile"), cbor("logos.remote.tls-tcp")),
              (cbor("host"), cbor("127.0.0.1")),
              (cbor("port"), cbor(uint64(st.port))),
              (cbor("server_name"), cbor(SniName)),
            ),
          ),
        )
      )
      let noSniEp = endpointBytes(partyB.id, st.port)

      # Policy only authorizes `server_name: "peer.example"`: without server_name is denied
      var rbBad: LogosRuntimeControlBinding
      check p.c1Rc.connectBytes(noSniEp, p.rcRoot, rbBad).code == ecNotAuthorised
      check st.accepts.load == 0

      # Connect WITH server_name -> allowed + SNI sent
      var rb: LogosRuntimeControlBinding
      require p.c1Rc.connectBytes(sniEp, p.rcRoot, rb).code == ecOk
      check st.accepts.load == 1
      check st.sniMatches.load == 1
      let est = establishOn(addr rb, "k-sni", p.meterRoot, "p-scripted")
      require est.code == ecOk
      # Release RC binding so local renew_route/close_route MUST dial once-only RC conn
      rb.vtable.release(addr rb)
      check until(st.activeConns.load == 0)

      # Forwarded renew_route over once-only RC conn MUST preserve server_name & exact binding
      let renewReq = encode(
        LogosNSRuntimeControlRenewRouteRequest(
          route: "r-sni-fwd", request_key: "k-sni-renew"
        )
      ).tryGet
      check rcCall(p.c1Rc, "renew_route", renewReq).code == ecOk
      check st.accepts.load == 2
      check st.sniMatches.load == 2

      # Forwarded close_route over once-only RC conn MUST preserve server_name & exact binding
      let closeReq =
        encode(LogosNSRuntimeControlCloseRouteRequest(route: "r-sni-fwd")).tryGet
      check rcCall(p.c1Rc, "close_route", closeReq).code == ecOk
      check st.accepts.load == 3
      check st.sniMatches.load == 3
      check st.closeRequests.load == 1

      # Binding-reuse exactness: open binding WITHOUT server_name MUST NOT be reused
      # for a route established WITH server_name!
      let (w2, s2) = nextCaseDir()
      let st2 = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smGoodDescRejectSession,
          providerName: "meter_module",
          providerRoot: p.meterRoot,
          routeId: "r-sni-reuse",
          expectSni: SniName,
        )
      )
      defer:
        stopScriptedTarget(st2)
      let srcPol2 = buildSourcePolicy(
        partyB.id,
        allowRemoteRc = true,
        remoteUseBindings = @[
          remoteUseBinding(partyB.id, st2.port),
          remoteUseBinding(partyB.id, st2.port, serverName = Opt.some(SniName)),
        ],
      )
      let p2 = newRemotePair(
        w2,
        s2,
        partyA,
        partyB,
        partyC,
        PairOpts(srcCaPolicy: Opt.some(srcPol2), dstAllowVault: true),
      )
      defer:
        p2.finish()
      let sniEp2 = encodeCbor(
        cborMap(
          (cbor("runtime_instance_id"), cbor(partyB.id)),
          (
            cbor("address"),
            cborMap(
              (cbor("transport"), cbor("tls-tcp")),
              (cbor("profile"), cbor("logos.remote.tls-tcp")),
              (cbor("host"), cbor("127.0.0.1")),
              (cbor("port"), cbor(uint64(st2.port))),
              (cbor("server_name"), cbor(SniName)),
            ),
          ),
        )
      )
      let noSniEp2 = endpointBytes(partyB.id, st2.port)
      var rbSni: LogosRuntimeControlBinding
      require p2.c1Rc.connectBytes(sniEp2, p2.rcRoot, rbSni).code == ecOk
      require establishOn(addr rbSni, "k-sni2", p2.meterRoot, "p-scripted").code == ecOk
      rbSni.vtable.release(addr rbSni)
      check until(st2.activeConns.load == 0)
      check st2.sniMatches.load == 1
      # Open an unrelated binding WITHOUT server_name to the same target/port
      var rbPlain: LogosRuntimeControlBinding
      require p2.c1Rc.connectBytes(noSniEp2, p2.rcRoot, rbPlain).code == ecOk
      defer:
        rbPlain.vtable.release(addr rbPlain)
      check st2.accepts.load == 2
      check st2.sniMatches.load == 1
      # Forwarded renew_route MUST NOT reuse rbPlain; it must open a once-only SNI conn!
      let renewReq2 = encode(
        LogosNSRuntimeControlRenewRouteRequest(
          route: "r-sni-reuse", request_key: "k-sni-reuse-renew"
        )
      ).tryGet
      check rcCall(p2.c1Rc, "renew_route", renewReq2).code == ecOk
      check st2.accepts.load == 3
      check st2.sniMatches.load == 2

  suite "run.remote_source: Phase 3C shared sessions, SessionRenewal, path loss, and session-presence check (RUNTIME §4.1, §9.3.16; TRANSPORT §3.5)":
    test "[SPEC RUNTIME §4.1; INTERFACE §2.5] sequential and concurrent materialize_route share one remote provider session, and handle path loss fires observe_end (not observe_subscription_end) with local unsubscribe -> OK":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smProviderSession,
          providerName: MeterModule,
          providerRoot: p.meterRoot,
          routeId: "r-p3c-shared",
        )
      )
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      require establishOn(addr rb, "k-p3c-sh", p.meterRoot, "p-scripted").code == ecOk

      # Concurrent materialize_route from two threads MUST coalesce onto ONE
      # provider TLS session (ticketOffers == 1)!
      type MatArg = object
        rb: ptr LogosRuntimeControlBinding
        routeId: string
        root: Digest
        schema: seq[byte]
        code: ptr Atomic[int]
        h: ptr LogosRouteHandle

      proc matWorker(a: MatArg) {.thread.} =
        let r = materializeOn(a.rb, a.routeId, a.root, a.schema, a.h[])
        a.code[].store(ord(r.code))

      var h1, h2: LogosRouteHandle
      var c1, c2: Atomic[int]
      c1.store(-1)
      c2.store(-1)
      var t1, t2: Thread[MatArg]
      createThread(
        t1,
        matWorker,
        MatArg(
          rb: addr rb,
          routeId: "r-p3c-shared",
          root: p.meterRoot,
          schema: p.meterSchema,
          code: addr c1,
          h: addr h1,
        ),
      )
      createThread(
        t2,
        matWorker,
        MatArg(
          rb: addr rb,
          routeId: "r-p3c-shared",
          root: p.meterRoot,
          schema: p.meterSchema,
          code: addr c2,
          h: addr h2,
        ),
      )
      joinThread(t1)
      joinThread(t2)
      check c1.load == ord(ecOk)
      check c2.load == ord(ecOk)
      check st.ticketOffers.load == 1

      # Sequential 3rd materialize also shares the single session (still 1 offer!).
      var h3: LogosRouteHandle
      require materializeOn(addr rb, "r-p3c-shared", p.meterRoot, p.meterSchema, h3).code ==
        ecOk
      check st.ticketOffers.load == 1

      # Releasing h1 and h2 keeps h3 alive on the shared session.
      h1.vtable.release(addr h1)
      h2.vtable.release(addr h2)
      let readReq = encode(MeterReadRequest(channel: 1)).tryGet
      let rAlive = callRoute(addr h3, "read", readReq)
      check rAlive.code == ecModule and "scripted-provider-alive" in rAlive.msg

      # Test handle path loss while logical route stays ready:
      # Releasing the last handle synchronously fences sr.live (CORE3C-F2):
      # an immediate materialize_route returns NOT_READY without polling.
      h3.vtable.release(addr h3)
      var hNoTicket: LogosRouteHandle
      check materializeOn(
        addr rb, "r-p3c-shared", p.meterRoot, p.meterSchema, hNoTicket
      ).code == ecNotReady
      check st.ticketOffers.load == 1

    test "[IFC-0982] [IFC-0983] [TRN-0425] [TRN-0428] [TRN-0432] [TRN-0433] [TRN-0434] [TRN-0436] [RUN-1209] [RUN-1210] [RUN-1211] [RUN-1214] [RUN-1215] [RUN-1219] [RUN-1220] [RUN-1324] [RUN-1330] [RUN-1331] [RUN-1332] [RUN-1334] [RUN-1335] [RUN-1336] [RUN-1338] [RUN-1343] [RUN-1344] [RUN-1345] [RUN-1346] [RUN-1347] [RUN-1348] [SPEC RUNTIME §9.3.16; TRANSPORT §3.5] honest two-Runtime remote renew_route continues live session in place (revision 1 -> 2), omits invocation, keeps subscriptions alive, and handle path loss fires observe_end with local unsubscribe OK":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      let est = establishOn(addr rb, "k-p3c-cont", p.meterRoot, p.meterP)
      require est.code == ecOk
      let routeId = est.routes[0].route
      var h1, h2: LogosRouteHandle
      require materializeOn(addr rb, routeId, p.meterRoot, p.meterSchema, h1).code ==
        ecOk
      require materializeOn(addr rb, routeId, p.meterRoot, p.meterSchema, h2).code ==
        ecOk

      var evCount: Atomic[int]
      var endCount: Atomic[int]
      var subEndCount: Atomic[int]
      evCount.store(0)
      endCount.store(0)
      subEndCount.store(0)
      proc onEv(
          eventName: cstring,
          data: ptr UncheckedArray[uint8],
          len: csize_t,
          userData: pointer,
      ) {.cdecl, gcsafe, raises: [].} =
        cast[ptr Atomic[int]](userData)[].atomicInc

      proc onEnd(code: CErrorCode, userData: pointer) {.cdecl, gcsafe, raises: [].} =
        cast[ptr Atomic[int]](userData)[].atomicInc

      proc onSubEnd(
          id: LogosSubscriptionId, reason: CErrorCode, userData: pointer
      ) {.cdecl, gcsafe, raises: [].} =
        cast[ptr Atomic[int]](userData)[].atomicInc

      check ErrorCode(h1.vtable.observeEnd(addr h1, onEnd, addr endCount).code) == ecOk
      check ErrorCode(
        h1.vtable.observeSubscriptionEnd(addr h1, onSubEnd, addr subEndCount).code
      ) == ecOk
      var subId: LogosSubscriptionId
      check ErrorCode(
        h1.vtable.subscribe(
          addr h1, "meter.changed_event", onEv, addr evCount, addr subId
        ).code
      ) == ecOk
      let trigReq = encode(MeterReadRequest(channel: 15)).tryGet
      check callRoute(addr h2, "read", trigReq).code == ecOk
      check until(evCount.load == 1)

      # Renew remote route while live session is active -> SessionRenewal (10)/(11)
      # -> `session: { outcome: "continued", revision: 1, expires_at, valid_for_ms > 0 }`,
      # `route.invocation` omitted!
      let ren1 = rcCall(
        addr rb,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            request_key: "k-p3c-r1", route: routeId
          )
        ).tryGet,
      )
      require ren1.code == ecOk
      let resp1 = LogosNSRuntimeControlRenewRouteResponse.decode(ren1.bytes).tryGet
      check resp1.route.invocation.isNone
      require resp1.session.isSome
      check resp1.session.get.kind ==
        LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_continued
      let c1 = resp1.session.get.arm_logos_NS_runtime_control_Renewal_session_continued
      check c1.revision == 1'u64
      check c1.expires_at > 0'u64
      check c1.valid_for_ms > 0'u64

      # Replay of the same renew_route returns `unconfirmed` with `invocation` absent.
      let rep1 = rcCall(
        addr rb,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            request_key: "k-p3c-r1", route: routeId
          )
        ).tryGet,
      )
      require rep1.code == ecOk
      let repResp1 = LogosNSRuntimeControlRenewRouteResponse.decode(rep1.bytes).tryGet
      check repResp1.route.invocation.isNone
      require repResp1.session.isSome
      check repResp1.session.get.kind ==
        LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_unconfirmed

      # Second distinct renewal via local binding advances revision to 2!
      let ren2 = rcCall(
        p.c1Rc,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            request_key: "k-p3c-r2", route: routeId
          )
        ).tryGet,
      )
      require ren2.code == ecOk
      let resp2 = LogosNSRuntimeControlRenewRouteResponse.decode(ren2.bytes).tryGet
      check resp2.route.invocation.isNone
      require resp2.session.isSome
      check resp2.session.get.kind ==
        LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_continued
      check resp2.session.get.arm_logos_NS_runtime_control_Renewal_session_continued.revision ==
        2'u64

      # Active subscription on h1 survived both renewals uninterrupted!
      check callRoute(addr h2, "read", trigReq).code == ecOk
      check until(evCount.load == 2)
      check subEndCount.load == 0

      # Trigger handle path loss while logical route stays ready by stopping
      # the remote listener on target (closes TLS session without closing route!).
      p.dstSup.stopListener(addressKey(tlsAt(p.dstPort)))
      check until(endCount.load == 1)
      check subEndCount.load == 0
      # Local unsubscribe on the unreleased handle returns LOGOS_OK once!
      check ErrorCode(h1.vtable.unsubscribe(addr h1, subId).code) == ecOk
      h1.vtable.release(addr h1)
      h2.vtable.release(addr h2)

    test "[SPEC RUNTIME §9.3.16; TRANSPORT §3.5] scripted target inter-Runtime session-presence fails TRANSPORT_ERROR, refusal returns not-continued preserving predecessor, and stall returns unconfirmed":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w, s, partyA, partyB, partyC, PairOpts(srcOpenTimeoutMs: 2_000 * Slow)
      ) # it bounds the stall at the end, and each opening: over 0.5 s on Windows
      defer:
        p.finish()
      # 1. Inter-Runtime renew_route_response carrying `session` -> TRANSPORT_ERROR
      let stBad = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smRenewWithSession,
          providerName: MeterModule,
          providerRoot: p.meterRoot,
          routeId: "r-p3c-bad-sess",
        )
      )
      defer:
        stopScriptedTarget(stBad)
      var rbBad: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, stBad.port, p.rcRoot, rbBad).code == ecOk
      defer:
        rbBad.vtable.release(addr rbBad)
      require establishOn(addr rbBad, "k-bad-s", p.meterRoot, "p-scripted").code == ecOk
      let rBad = rcCall(
        addr rbBad,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            request_key: "k-bad-sr", route: "r-p3c-bad-sess"
          )
        ).tryGet,
      )
      check rBad.code == ecTransport
      check stBad.renewalRequests.load == 0

      # 2. Refused SessionRenewal -> `not-continued`, `invocation` absent,
      # AND predecessor session stays alive!
      let stProv = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smProviderSession,
          providerName: MeterModule,
          providerRoot: p.meterRoot,
          routeId: "r-p3c-refuse",
        )
      )
      defer:
        stopScriptedTarget(stProv)
      stProv.renewalAction.store(1) # refuse with NOT_AUTHORISED
      var rbProv: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, stProv.port, p.rcRoot, rbProv).code == ecOk
      defer:
        rbProv.vtable.release(addr rbProv)
      require establishOn(addr rbProv, "k-ref-s", p.meterRoot, "p-scripted").code == ecOk
      var h: LogosRouteHandle
      require materializeOn(addr rbProv, "r-p3c-refuse", p.meterRoot, p.meterSchema, h).code ==
        ecOk
      defer:
        h.vtable.release(addr h)
      let renRef = rcCall(
        addr rbProv,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            request_key: "k-ref-r1", route: "r-p3c-refuse"
          )
        ).tryGet,
      )
      require renRef.code == ecOk
      let respRef = LogosNSRuntimeControlRenewRouteResponse.decode(renRef.bytes).tryGet
      check respRef.route.invocation.isNone
      require respRef.session.isSome
      check respRef.session.get.kind ==
        LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_not_continued
      check stProv.renewalRequests.load == 1
      # Predecessor session is STILL alive after refusal!
      let readReq = encode(MeterReadRequest(channel: 1)).tryGet
      let afterRef = callRoute(addr h, "read", readReq)
      check afterRef.code == ecModule and "scripted-provider-alive" in afterRef.msg

      # 3. Stalled SessionRenewal -> timeout -> `unconfirmed`, `invocation` absent.
      stProv.renewalAction.store(2)
      let renStall = rcCall(
        addr rbProv,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            request_key: "k-ref-r2", route: "r-p3c-refuse"
          )
        ).tryGet,
      )
      require renStall.code == ecOk
      let respStall =
        LogosNSRuntimeControlRenewRouteResponse.decode(renStall.bytes).tryGet
      check respStall.route.invocation.isNone
      require respStall.session.isSome
      check respStall.session.get.kind ==
        LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_unconfirmed

    test "[SPEC RUNTIME §9.3.16; CORE3C-F1] non-continued renew_route extends logical srcRoutes expiry while predecessor link expires at original bound without revoking route":
      var life = realEnd(FirstExpiryMs)
      while true:
        let (w, s) = nextCaseDir()
        let p = newRemotePair(w, s, partyA, partyB, partyC)
        defer:
          p.finish()
        let st = startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smProviderSession,
            providerName: MeterModule,
            providerRoot: p.meterRoot,
            routeId: "r-p3c-f1",
          )
        )
        defer:
          stopScriptedTarget(st)
        # The route's first expiry is soon; renew_route extends the logical route to
        # T + 600s while SessionRenewal is refused (`not-continued`). The session must
        # be open, and the renewal answered, before the first expiry.
        st.nextExpiryOffsetMs.store(int64(life.ms))
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        defer:
          rb.vtable.release(addr rb)
        life.begin()
        let established =
          establishOn(addr rb, "k-f1-est", p.meterRoot, "p-scripted").code
        var h1: LogosRouteHandle
        let opened =
          materializeOn(addr rb, "r-p3c-f1", p.meterRoot, p.meterSchema, h1).code
        if life.tooSoon:
          if opened == ecOk:
            h1.vtable.release(addr h1)
          continue
        require established == ecOk
        require opened == ecOk
        var endCodeF1: Atomic[int]
        endCodeF1.store(-1)
        proc onEndF1(
            code: CErrorCode, userData: pointer
        ) {.cdecl, gcsafe, raises: [].} =
          cast[ptr Atomic[int]](userData)[].store(int(code))

        let observed =
          ErrorCode(h1.vtable.observeEnd(addr h1, onEndF1, addr endCodeF1).code)
        let readReq = encode(MeterReadRequest(channel: 1)).tryGet
        let beforeExp = callRoute(addr h1, "read", readReq)

        st.nextExpiryOffsetMs.store(600_000)
        st.renewalAction.store(1) # refuse SessionRenewal -> not-continued
        let ren1 = rcCall(
          addr rb,
          "renew_route",
          encode(
            LogosNSRuntimeControlRenewRouteRequest(
              request_key: "k-f1-r1", route: "r-p3c-f1"
            )
          ).tryGet,
        )
        if life.tooSoon:
          h1.vtable.release(addr h1)
          continue
        require observed == ecOk
        check beforeExp.code == ecModule and "scripted-provider-alive" in beforeExp.msg
        require ren1.code == ecOk
        let resp1 = LogosNSRuntimeControlRenewRouteResponse.decode(ren1.bytes).tryGet
        require resp1.session.isSome
        check resp1.session.get.kind ==
          LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_not_continued

        # Wait past predecessor session's first bound (well before T+600s logical
        # route expiry): h1 MUST stop accepting new calls with NOT_AUTHORISED,
        # observe_end MUST report NOT_AUTHORISED, and unsubscribe(unknownId) /
        # observe_end MUST also report NOT_AUTHORISED without revoking st.srcRoutes!
        check waitUntil(
          proc(): bool =
            endCodeF1.load >= 0,
          ms = life.ms + 5_000 * Slow,
        )
        check endCodeF1.load == ord(ecNotAuthorised)
        let afterExp = callRoute(addr h1, "read", readReq)
        check afterExp.code == ecNotAuthorised
        check ErrorCode(h1.vtable.unsubscribe(addr h1, LogosSubscriptionId(9999)).code) ==
          ecNotAuthorised
        check ErrorCode(h1.vtable.observeEnd(addr h1, onEndF1, addr endCodeF1).code) ==
          ecNotAuthorised
        h1.vtable.release(addr h1)

        # Logical route is still ready (extended to T+600s): fresh renew_route +
        # materialize_route MUST succeed and serve calls!
        let ren2 = rcCall(
          addr rb,
          "renew_route",
          encode(
            LogosNSRuntimeControlRenewRouteRequest(
              request_key: "k-f1-r2", route: "r-p3c-f1"
            )
          ).tryGet,
        )
        require ren2.code == ecOk
        let resp2 = LogosNSRuntimeControlRenewRouteResponse.decode(ren2.bytes).tryGet
        check resp2.route.invocation.isSome
        require resp2.session.isSome
        check resp2.session.get.kind ==
          LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_not_continued
        var h2: LogosRouteHandle
        require materializeOn(addr rb, "r-p3c-f1", p.meterRoot, p.meterSchema, h2).code ==
          ecOk
        defer:
          h2.vtable.release(addr h2)
        let onH2 = callRoute(addr h2, "read", readReq)
        check onH2.code == ecModule and "scripted-provider-alive" in onH2.msg
        break

    test "[SPEC RUNTIME §4.1, §9.3.16; CORE3C-F2] direct consumer release of last handle synchronously fences sr.live before immediate renew_route and materialize_route":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smProviderSession,
          providerName: MeterModule,
          providerRoot: p.meterRoot,
          routeId: "r-p3c-f2",
        )
      )
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      require establishOn(addr rb, "k-f2-est", p.meterRoot, "p-scripted").code == ecOk
      var h1: LogosRouteHandle
      require materializeOn(addr rb, "r-p3c-f2", p.meterRoot, p.meterSchema, h1).code ==
        ecOk
      check st.ticketOffers.load == 1
      # Release last handle -> immediate renew_route with NO sleep MUST see
      # sr.live fenced: zero SessionRenewal frames sent, fresh invocation kept!
      h1.vtable.release(addr h1)
      let ren = rcCall(
        addr rb,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            request_key: "k-f2-ren", route: "r-p3c-f2"
          )
        ).tryGet,
      )
      require ren.code == ecOk
      let resp = LogosNSRuntimeControlRenewRouteResponse.decode(ren.bytes).tryGet
      check st.renewalRequests.load == 0
      check resp.route.invocation.isSome
      require resp.session.isSome
      check resp.session.get.kind ==
        LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_not_continued
      # Immediate materialize_route using the unburned renewal ticket succeeds!
      var h2: LogosRouteHandle
      require materializeOn(addr rb, "r-p3c-f2", p.meterRoot, p.meterSchema, h2).code ==
        ecOk
      defer:
        h2.vtable.release(addr h2)
      check st.ticketOffers.load == 2
      let readReq = encode(MeterReadRequest(channel: 1)).tryGet
      let rAlive = callRoute(addr h2, "read", readReq)
      check rAlive.code == ecModule and "scripted-provider-alive" in rAlive.msg

    test "[SPEC RUNTIME §9.3.16; CORE3C-F3] backward wall-clock jump clamps valid_for_ms and monotonic deadline during SessionRenewal":
      # 1. Pure clamping unit checks
      let t0 = getMonoTime()
      let t1 = t0 + initDuration(milliseconds = 500)
      # Wall clock jumped backward 30 minutes (1_800_000 ms) on a 30_000 ms deadline:
      check clampedRemainingMs(
        1_030_000'u64, 1_000_000'u64 - 900_000'u64, 1_000_000'u64, t0, t1
      ) == 29_500'u64
      # Wall clock jumped forward past deadline -> 0
      check clampedRemainingMs(1_030_000'u64, 1_040_000'u64, 1_000_000'u64, t0, t1) ==
        0'u64

      # 2. Live E2E backward wall-clock jump during in-flight SessionRenewal
      # (non-CA / authUntil == none AND targetExpiresAt tighter than route.expires_at).
      when defined(lcnTestHooks):
        resetRemoteSrcWallOffsetMsForTests()
        defer:
          resetRemoteSrcWallOffsetMsForTests()
        let (w, s) = nextCaseDir()
        let p = newRemotePair(w, s, partyA, partyB, partyC)
        defer:
          p.finish()
        let st = startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smProviderSession,
            providerName: MeterModule,
            providerRoot: p.meterRoot,
            routeId: "r-p3c-f3",
          )
        )
        defer:
          stopScriptedTarget(st)
        st.nextExpiryOffsetMs.store(60_000'i64)
        st.renewalTargetExpiryOffsetMs.store(30_000'i64)
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        defer:
          rb.vtable.release(addr rb)
        require establishOn(addr rb, "k-f3-est", p.meterRoot, "p-scripted").code == ecOk
        var h1: LogosRouteHandle
        require materializeOn(addr rb, "r-p3c-f3", p.meterRoot, p.meterSchema, h1).code ==
          ecOk
        defer:
          h1.vtable.release(addr h1)

        st.holdRenewalResult.store(true)
        type RenArg = object
          rb: ptr LogosRuntimeControlBinding
          req: seq[byte]
          outCh: ptr Channel[seq[byte]]
          outCode: ptr Atomic[int]

        proc renWorker(a: RenArg) {.thread.} =
          let r = rcCall(a.rb, "renew_route", a.req)
          a.outCh[].send(r.bytes)
          a.outCode[].store(ord(r.code))

        var renCh: Channel[seq[byte]]
        renCh.open()
        defer:
          renCh.close()
        var renCode: Atomic[int]
        renCode.store(-1)
        let renReq = encode(
          LogosNSRuntimeControlRenewRouteRequest(
            request_key: "k-f3-r1", route: "r-p3c-f3"
          )
        ).tryGet
        var rt: Thread[RenArg]
        createThread(
          rt,
          renWorker,
          RenArg(rb: addr rb, req: renReq, outCh: addr renCh, outCode: addr renCode),
        )
        # Wait until SessionRenewal is in flight (startWallMs recorded at real time)
        require until(st.renewalRequests.load == 1)
        # Jump local wall clock BACKWARD by 30 minutes before SessionRenewalResult lands!
        setRemoteSrcWallOffsetMsForTests(-1_800_000'i64)
        st.holdRenewalResult.store(false)
        joinThread(rt)
        require renCode.load == ord(ecOk)
        let renBytes = renCh.recv()
        let resp = LogosNSRuntimeControlRenewRouteResponse.decode(renBytes).tryGet
        require resp.session.isSome
        check resp.session.get.kind ==
          LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_continued
        let cont =
          resp.session.get.arm_logos_NS_runtime_control_Renewal_session_continued
        check cont.revision == 1'u64
        check cont.valid_for_ms > 0'u64
        # Without backward-jump clamping, valid_for_ms would inflate to ~1_830_000 ms!
        check cont.valid_for_ms <= 35_000'u64

    test "[RUN-0938] [IMPL-DECISION G1450] a session opens and is renewed under an expires_at that its target puts centuries ahead, between certificates that last as long":
      # More than nanoseconds can count: the engine gets what is left as a length.
      # The certificates bound a session too, and those of the others last a year.
      const Year9999 = 253_402_300_799'i64 ## a `notAfter`, as in G1340's case
      let
        farA = newParty(IdA, notAfter = Year9999)
        farB = newParty(IdB, notAfter = Year9999)
      defer:
        farA.free()
        farB.free()
      for far in [9_467_280_000_000'i64, high(int64) div 2]:
        let (w, s) = nextCaseDir()
        let p = newRemotePair(w, s, farA, farB, partyC)
        defer:
          p.finish()
        let st = startScriptedTarget(
          ScriptConfig(
            server: farB,
            client: farA,
            mode: smProviderSession,
            providerName: MeterModule,
            providerRoot: p.meterRoot,
            routeId: "r-far",
          )
        )
        defer:
          stopScriptedTarget(st)
        st.nextExpiryOffsetMs.store(far)
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, farB.id, st.port, p.rcRoot, rb).code == ecOk
        defer:
          rb.vtable.release(addr rb)
        require establishOn(addr rb, "k-far", p.meterRoot, "p-scripted").code == ecOk
        var h: LogosRouteHandle
        require materializeOn(addr rb, "r-far", p.meterRoot, p.meterSchema, h).code ==
          ecOk
        defer:
          h.vtable.release(addr h)
        let readReq = encode(MeterReadRequest(channel: 1)).tryGet
        check "scripted-provider-alive" in callRoute(addr h, "read", readReq).msg
        let renewed = rcCall(
          addr rb,
          "renew_route",
          encode(
            LogosNSRuntimeControlRenewRouteRequest(
              request_key: "k-far-r", route: "r-far"
            )
          ).tryGet,
        )
        require renewed.code == ecOk
        let session =
          LogosNSRuntimeControlRenewRouteResponse.decode(renewed.bytes).tryGet.session
        require session.isSome and
          session.get.kind ==
          LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_continued
        check session.get.arm_logos_NS_runtime_control_Renewal_session_continued.valid_for_ms >=
          uint64(min(far, (Year9999 - nowPosix()) * 1000)) - 60_000
        check "scripted-provider-alive" in callRoute(addr h, "read", readReq).msg

    test "[SPEC TRANSPORT §3.4; CORE3C-F4] releasing a handle with a pending Subscribe on a shared remote session sends Unsubscribe once SubscriptionResult arrives":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smProviderSession,
          providerName: MeterModule,
          providerRoot: p.meterRoot,
          routeId: "r-p3c-f4",
        )
      )
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      require establishOn(addr rb, "k-f4-est", p.meterRoot, "p-scripted").code == ecOk
      var h1, h2: LogosRouteHandle
      require materializeOn(addr rb, "r-p3c-f4", p.meterRoot, p.meterSchema, h1).code ==
        ecOk
      require materializeOn(addr rb, "r-p3c-f4", p.meterRoot, p.meterSchema, h2).code ==
        ecOk
      defer:
        h2.vtable.release(addr h2)
      check st.ticketOffers.load == 1

      # Hold SubscriptionResult on the scripted provider while h1 subscribes.
      st.holdProvSubscribe.store(true)
      type SubArg = object
        h: ptr LogosRouteHandle
        code: ptr Atomic[int]

      proc dummyEv(
          eventName: cstring,
          data: ptr UncheckedArray[uint8],
          len: csize_t,
          userData: pointer,
      ) {.cdecl, gcsafe, raises: [].} =
        discard

      proc subWorker(a: SubArg) {.thread.} =
        var subId: LogosSubscriptionId
        let r =
          a.h.vtable.subscribe(a.h, "meter.changed_event", dummyEv, nil, addr subId)
        a.code[].store(ord(r.code))

      var subCode: Atomic[int]
      subCode.store(-1)
      var subThread: Thread[SubArg]
      createThread(subThread, subWorker, SubArg(h: addr h1, code: addr subCode))
      require until(st.provSubscribes.load == 1)
      # Release h1 while its Subscribe is STILL pending; h2 keeps the session open.
      h1.vtable.release(addr h1)
      joinThread(subThread)
      check subCode.load == ord(ecNotReady)
      # Now let SubscriptionResult(ok) arrive on the still-open shared session:
      # the source MUST immediately send Unsubscribe so the provider never leaks!
      st.holdProvSubscribe.store(false)
      check until(st.provUnsubscribes.load == 1)
      let readReq = encode(MeterReadRequest(channel: 1)).tryGet
      let onH2 = callRoute(addr h2, "read", readReq)
      check onH2.code == ecModule and "scripted-provider-alive" in onH2.msg

  suite "run.remote_source: what changes while a route is opened (RUNTIME §9.3.8, §9.3.13, §9.3.16; TRANSPORT §8.1.1)":
    type
      OpenArg = object
        rb: ptr LogosRuntimeControlBinding
        route: cstring
        root: Digest
        schema: ptr seq[byte]
        h: ptr LogosRouteHandle
        code: ptr Atomic[int]

      DirectOpening = ref object ## The state of `directOpener`'s steps.
        rb: LogosRuntimeControlBinding
        h: LogosRouteHandle
        route: string
        code: Atomic[int]
        thread: Thread[OpenArg]

    proc openWorker(a: OpenArg) {.thread.} =
      a.code[].store(ord(materializeOn(a.rb, $a.route, a.root, a.schema[], a.h[]).code))

    proc directOpener(p: RemotePair): Opener =
      ## The steps of `p`'s consumer c1, a module in this process.
      let d = DirectOpening()
      Opener(
        consumer: "c1",
        connect: proc(port: uint16): Opt[ErrorCode] =
          Opt.some(connectRem(p.c1Rc, partyB.id, port, p.rcRoot, d.rb).code),
        control: proc(meth: string, params: seq[byte]): Opt[ErrorCode] =
          Opt.some(rcCall(addr d.rb, meth, params).code),
        begin: proc(route: string) =
          d.route = route
          d.h = LogosRouteHandle()
          createThread(
            d.thread,
            openWorker,
            OpenArg(
              rb: addr d.rb,
              route: cstring(d.route),
              root: p.meterRoot,
              schema: addr p.meterSchema,
              h: addr d.h,
              code: addr d.code,
            ),
          ),
        finish: proc(): Opt[ErrorCode] =
          joinThread(d.thread)
          Opt.some(ErrorCode(d.code.load)),
        call: proc(): tuple[code: Opt[ErrorCode], alive: bool] =
          let r =
            callRoute(addr d.h, "read", encode(MeterReadRequest(channel: 1)).tryGet)
          (Opt.some(r.code), "scripted-provider-alive" in r.msg),
        letGo: proc() =
          d.h.vtable.release(addr d.h),
        leave: proc() =
          d.rb.vtable.release(addr d.rb),
      )

    test "[SPEC RUNTIME §9.3.8, §9.3.13, §9.3.16] whatever changes during any wait of a first materialize_route holds for the route before its first call, and only an address the authority allowed is contacted":
      resetFake()
      defer:
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true))
      defer:
        p.finish()
      let cfg = ScriptConfig(
        server: partyB,
        client: partyA,
        mode: smProviderSession,
        providerName: MeterModule,
        providerRoot: p.meterRoot,
      )
      let control = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(control)
      let first = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(first)
      let second = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(second)
      var world = OpenWorld(p: p, control: control, first: first, second: second)
      let o = directOpener(p)
      for change in OpenChange:
        for wait in OpenWait:
          checkpoint $change & " during " & $wait
          check openCase(world, o, wait, change) == newSeq[string]()

    test "[SPEC RUNTIME §9.3.8, §9.3.13; CA §3.7] [IMPL-DECISION G1379] a session needs a decision for its route's Control address and one for its invocation address: without either it carries no call, the refusal of either ends it, the first also after its binding was released, a renewal through another binding, also during the opening, puts that one's address in place of the first, and the decision that ends first bounds the route, but not a continued session":
      resetFake()
      defer:
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true))
      defer:
        p.finish()
      let cfg = ScriptConfig(
        server: partyB,
        client: partyA,
        mode: smProviderSession,
        providerName: MeterModule,
        providerRoot: p.meterRoot,
      )
      let control = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(control)
      let first = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(first)
      let second = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(second)
      var world = OpenWorld(p: p, control: control, first: first, second: second)
      let o = directOpener(p)
      for lost in LostAddress:
        checkpoint $lost
        check addressCase(world, o, lost) == newSeq[string]()
      for continued in [true, false]:
        checkpoint "continued: " & $continued
        check returnedCase(world, o, continued) == newSeq[string]()

      # The first of the two decisions to end bounds the route, and neither its
      # session (RUNTIME §9.3.16).
      proc renewOn(
          port: uint16, route: string
      ): LogosNSRuntimeControlRenewRouteResponse =
        var rb: LogosRuntimeControlBinding
        doAssert connectRem(p.c1Rc, partyB.id, port, p.rcRoot, rb).code == ecOk
        defer:
          rb.vtable.release(addr rb)
        let req = LogosNSRuntimeControlRenewRouteRequest(
          request_key: "k-" & route, route: route
        )
        let r = rcCall(addr rb, "renew_route", encode(req).tryGet)
        doAssert r.code == ecOk, r.msg
        result = LogosNSRuntimeControlRenewRouteResponse.decode(r.bytes).tryGet

      const ShortMs = 120_000
      for port in [control.port, first.port]:
        checkpoint "first to end: that of " &
          (if port == control.port: "Control" else: "the invocation")
        let route = "route-scripted-" & $(world.cases + 1)
        require openMoved(
          world,
          o,
          route,
          allow("remote-use", "c1", validMs = ShortMs, port = port),
          allow("remote-use", "c1"),
        ) == newSeq[string]()
        let ends = int64(p.src.srcRemoteUseForTests("c1", route))
        check ends - getTime().toUnix * 1000 in 1'i64 .. ShortMs + 1_000'i64
        let session = renewOn(control.port, route).session
        require session.isSome and
          session.get.kind ==
          LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_continued
        check session.get.arm_logos_NS_runtime_control_Renewal_session_continued.valid_for_ms >
          uint64(ShortMs)
        o.letGo()
        o.leave()

      # A renewal during the opening, before the engine has the route.
      let route = "route-scripted-" & $(world.cases + 1)
      second.movedPort.store(int(first.port))
      check decide(world, allow("remote-use", "c1")) == newSeq[string]()
      require o.connect(control.port) == Opt.some(ecOk)
      require establish(world, o, route) == Opt.some(ecOk)
      let pauses = openPausesForTests()
      pauseOpenForTests(osPopped)
      defer:
        pauseOpenForTests(osNone)
      o.begin(route)
      check until(openPausesForTests() > pauses)
      discard renewOn(second.port, route)
      pauseOpenForTests(osNone)
      require o.finish() == Opt.some(ecOk)
      check decide(
        world,
        rule(vDeny, "remote-use", "c1", port = control.port),
        allow("remote-use", "c1"),
      ) == newSeq[string]()
      check o.call().alive
      check refused(world, o, route, second.port) == newSeq[string]()
      o.letGo()
      o.leave()

    type LateReport = enum
      ## Of two renewals under way at once, the first one's report is held.
      lrPrepared = "a prepared one, which left the session as it was"
      lrPreparedSession = "a prepared one, which continues the session"
      lrSession = "a synchronous one, which continues the session"

    proc renewWorker(
        a:
          tuple[
            rb: ptr LogosRuntimeControlBinding, route: cstring, code: ptr Atomic[int]
          ]
    ) {.thread.} =
      let req = LogosNSRuntimeControlRenewRouteRequest(
        request_key: "late-" & $a.route, route: $a.route
      )
      a.code[].store(ord(rcCall(a.rb, "renew_route", encode(req).tryGet).code))

    test "[SPEC RUNTIME §9.3.8, §9.3.16] [IMPL-DECISION G1379] of two renewals of a route under way at once, through bindings to two Control addresses, the one that returned the route last names the address it depends on, also when the engine hears of the other one after it":
      resetFake()
      defer:
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true))
      defer:
        p.finish()
      let cfg = ScriptConfig(
        server: partyB,
        client: partyA,
        mode: smProviderSession,
        providerName: MeterModule,
        providerRoot: p.meterRoot,
      )
      let control = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(control)
      let first = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(first)
      let second = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(second)
      var world = OpenWorld(p: p, control: control, first: first, second: second)
      let o = directOpener(p)
      defer:
        release()
        pauseOpenForTests(osNone)
      for late in LateReport:
        checkpoint $late
        let route = "route-scripted-" & $(world.cases + 1)
        require openMoved(world, o, route) == newSeq[string]()
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, second.port, p.rcRoot, rb).code == ecOk

        # The first one returns the route through `second`, and the engine does
        # not hear of it yet.
        let pauses = openPausesForTests()
        second.movedPort.store(
          if late == lrPrepared:
            0
          else:
            int(first.port)
        )
        if late == lrPrepared:
          pauseOpenForTests(osReport)
        else:
          setScript(
            rule(vHang, "remote-use", "c1", port = second.port),
            allow("remote-use", "c1"),
          )
          hold()
        var
          watch: Watch
          call: LogosAsyncCall
          code: Atomic[int]
          thread: Thread[
            tuple[
              rb: ptr LogosRuntimeControlBinding, route: cstring, code: ptr Atomic[int]
            ]
          ]
        code.store(-1)
        if late == lrSession:
          createThread(thread, renewWorker, (addr rb, cstring(route), addr code))
        else:
          let req = LogosNSRuntimeControlRenewRouteRequest(
            request_key: "late-" & route, route: route
          )
          require prepareOn(
            addr rb, watch, call, meth = "renew_route", params = encode(req).tryGet
          ) == ecOk
          call.vtable.submit(addr call)
        check until(
          if late == lrPrepared:
            openPausesForTests() > pauses
          else:
            hanging.load == 1
        )

        # The other one returns it through `control` after that.
        control.movedPort.store(0)
        check o.control(
          "renew_route",
          encode(
            LogosNSRuntimeControlRenewRouteRequest(
              request_key: "last-" & route, route: route
            )
          ).tryGet,
        ) == Opt.some(ecOk)

        release()
        pauseOpenForTests(osNone)
        if late == lrSession:
          joinThread(thread)
        else:
          check until(watch.returned.load == 1)
          code.store(watch.code.load)
          call.vtable.release(addr call)
        check code.load == ord(ecOk)

        # What the first one's address is worth no longer matters.
        check decide(
          world,
          rule(vDeny, "remote-use", "c1", port = second.port),
          allow("remote-use", "c1"),
        ) == newSeq[string]()
        check o.call().alive
        check refused(world, o, route, control.port) == newSeq[string]()
        rb.vtable.release(addr rb)
        o.letGo()
        o.leave()

    test "[SPEC TRANSPORT §8.1.1; RUNTIME §9.3.16] a route renewed while its session is opened is opened with the renewal's ticket, since its Runtime refuses the older one":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let o = directOpener(p)
      require o.connect(p.dstPort) == Opt.some(ecOk)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      let made = establishOn(addr rb, "k-renewed", p.meterRoot, p.meterP)
      require made.code == ecOk
      let route = made.routes[0].route
      let pauses = openPausesForTests()
      pauseOpenForTests(osPopped)
      defer:
        pauseOpenForTests(osNone)
      o.begin(route)
      check until(openPausesForTests() > pauses)
      check rcCall(
        addr rb,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(request_key: "k-renewal", route: route)
        ).tryGet,
      ).code == ecOk
      pauseOpenForTests(osNone)
      check o.finish() == Opt.some(ecOk)
      check o.call().code == Opt.some(ecOk)
      check p.dst.diagnostics().countIt("its decision was replaced" in it) == 1
      o.letGo()
      o.leave()

    test "[SPEC TRANSPORT §8.1.1; RUNTIME §9.3.16] a refused session Hello leaves the route ready: its next renewal's ticket opens one":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smProviderSession,
          providerName: MeterModule,
          providerRoot: p.meterRoot,
          routeId: "r-refused",
        )
      )
      defer:
        stopScriptedTarget(st)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      require establishOn(addr rb, "k-refused", p.meterRoot, "p-scripted").code == ecOk
      st.refuseProvHello.store(true)
      var h: LogosRouteHandle
      check materializeOn(addr rb, "r-refused", p.meterRoot, p.meterSchema, h).code ==
        ecNotAuthorised
      # Its ticket is spent, and nothing but a renewal gives another.
      check materializeOn(addr rb, "r-refused", p.meterRoot, p.meterSchema, h).code ==
        ecNotReady
      check st.ticketOffers.load == 1
      st.refuseProvHello.store(false)
      check rcCall(
        addr rb,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            request_key: "k-refused-renewal", route: "r-refused"
          )
        ).tryGet,
      ).code == ecOk
      require materializeOn(addr rb, "r-refused", p.meterRoot, p.meterSchema, h).code ==
        ecOk
      defer:
        h.vtable.release(addr h)
      let r = callRoute(addr h, "read", encode(MeterReadRequest(channel: 1)).tryGet)
      check "scripted-provider-alive" in r.msg
      check st.ticketOffers.load == 2

    test "[SPEC CA l.922, l.927; RUNTIME §9.3.8] an opening whose decision the authority's change overtook contacts nobody before the new one: it goes on with an allow, ends with its route, its consumer or the Runtime, and one refused for want of a decision leaves the route and its ticket":
      setCloseCallMsForTests(5_000 * Slow) # its `close_route` is answered [G1352]
      defer:
        setCloseCallMsForTests(0)
      for ending in [
        "allow", "failure", "deadline", "route", "consumer", "shutdown",
        "shutdown before",
      ]:
        checkpoint ending
        resetFake()
        defer:
          resetFake()
        let (w, s) = nextCaseDir()
        var opts = PairOpts(srcFakeCa: true)
        if ending == "deadline":
          opts.srcEvaluationDeadlineMs = 1_000 * Slow
        let p = newRemotePair(w, s, partyA, partyB, partyC, opts)
        defer:
          p.finish()
        let st = startScriptedTarget(
          ScriptConfig(
            server: partyB,
            client: partyA,
            mode: smProviderSession,
            providerName: MeterModule,
            providerRoot: p.meterRoot,
            routeId: "r-waits",
          )
        )
        defer:
          stopScriptedTarget(st)
        let o = directOpener(p)
        require o.connect(st.port) == Opt.some(ecOk)
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
        defer:
          rb.vtable.release(addr rb)
        require establishOn(addr rb, "k-waits", p.meterRoot, "p-scripted").code == ecOk
        proc asked(): int =
          received().countIt(it.what == "remote-use" and it.consumer == "c1")

        let pauses = openPausesForTests()
        pauseOpenForTests(osPopped)
        defer:
          pauseOpenForTests(osNone)
        o.begin("r-waits")
        require until(openPausesForTests() > pauses)
        # The two bindings are evaluated first, and then the route.
        let before = asked()
        discard publish(
          PolicyChangedName, policyChanged(0, 1, Opt.some(newSeq[(string, string)]()))
        )
        require until(asked() == before + 2)
        case ending
        of "failure":
          setScript(rule(vError, "remote-use", "c1"))
        of "shutdown before":
          p.src.requestShutdown()
        else:
          setScript(rule(vHang, "remote-use", "c1"))
          hold()
        pauseOpenForTests(osNone)
        if ending notin ["failure", "shutdown before"]:
          check until(hanging.load == 1)
        check st.ticketOffers.load == 0
        case ending
        of "allow":
          release()
        of "route":
          check rcCall(
            addr rb,
            "close_route",
            encode(LogosNSRuntimeControlCloseRouteRequest(route: "r-waits")).tryGet,
          ).code == ecOk
        of "consumer":
          check p.src.stop("c1").tryGet.state == msUnloaded
        of "shutdown":
          p.src.requestShutdown()
        else:
          discard
        let code = o.finish()
        release()
        case ending
        of "allow":
          check code == Opt.some(ecOk)
          check o.call().alive
          check st.ticketOffers.load == 1
          o.letGo()
        of "failure", "deadline":
          check code == Opt.some(ecNotAuthorised)
          check st.ticketOffers.load == 0
          setScript()
          o.begin("r-waits")
          check o.finish() == Opt.some(ecOk)
          check o.call().alive
          check st.ticketOffers.load == 1
          o.letGo()
        else:
          check code == Opt.some(ecNotReady)
          check st.ticketOffers.load == 0
        o.leave()

    test "[SPEC CA §8; RUNTIME §9.3.8] an opening whose decision ran out before the engine had the route goes on with one more evaluation, and its session carries a call under that one":
      resetFake()
      defer:
        resetFake()
      const ValidMs = 1_000 * Slow
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true))
      defer:
        p.finish()
      let cfg = ScriptConfig(
        server: partyB,
        client: partyA,
        mode: smProviderSession,
        providerName: MeterModule,
        providerRoot: p.meterRoot,
        routeId: "r-late",
      )
      let control = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(control)
      # At an address of its own: the bindings' decision does not answer for it.
      let st = startScriptedTarget(cfg)
      defer:
        stopScriptedTarget(st)
      control.movedPort.store(int(st.port))
      let o = directOpener(p)
      require o.connect(control.port) == Opt.some(ecOk)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, control.port, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      require establishOn(addr rb, "k-late", p.meterRoot, "p-scripted").code == ecOk
      let ports = [control.port, st.port]
      proc asked(): seq[int] =
        for port in ports:
          result.add received().countIt(
            it.what == "remote-use" and it.consumer == "c1" and it.port == port
          )

      let pauses = openPausesForTests()
      setScript(allow("remote-use", "c1", validMs = ValidMs))
      pauseOpenForTests(osPopped)
      defer:
        pauseOpenForTests(osNone)
      o.begin("r-late")
      require until(openPausesForTests() > pauses)
      setScript()
      let before = asked()
      sleep(ValidMs + 100 * Slow)
      pauseOpenForTests(osNone)
      let code = o.finish()
      check code == Opt.some(ecOk)
      if code == Opt.some(ecOk):
        check o.call().alive
        o.letGo()
      # One more of each of its two addresses (G1379).
      let after = asked()
      check after == before.mapIt(it + 1)
      check st.ticketOffers.load == 1
      o.leave()

    test "[SPEC RUNTIME §4.1, §9.3.16] an opening whose session ended before it was bound takes nothing of the next one: its end answers no caller that waits for that one":
      let (w, s) = nextCaseDir()
      let p = newRemotePair(w, s, partyA, partyB, partyC)
      defer:
        p.finish()
      let st = startScriptedTarget(
        ScriptConfig(
          server: partyB,
          client: partyA,
          mode: smProviderSession,
          providerName: MeterModule,
          providerRoot: p.meterRoot,
          routeId: "r-claimed",
        )
      )
      defer:
        stopScriptedTarget(st)
      let first = directOpener(p)
      let next = directOpener(p)
      let waiting = directOpener(p)
      for o in [first, next, waiting]:
        require o.connect(st.port) == Opt.some(ecOk)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, st.port, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      require establishOn(addr rb, "k-claimed", p.meterRoot, "p-scripted").code == ecOk
      let pauses = openPausesForTests()
      pauseOpenForTests(osAttached)
      defer:
        pauseOpenForTests(osNone)
      first.begin("r-claimed")
      require until(openPausesForTests() > pauses)
      let ends = sessionEndsForTests()
      st.endProvSession.store(true)
      require until(sessionEndsForTests() > ends)
      st.endProvSession.store(false)
      check rcCall(
        addr rb,
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            request_key: "k-claimed-renewal", route: "r-claimed"
          )
        ).tryGet,
      ).code == ecOk
      st.holdProvHello.store(true)
      next.begin("r-claimed")
      require until(st.held.load == 1)
      let queues = openQueuesForTests()
      waiting.begin("r-claimed")
      require until(openQueuesForTests() > queues)
      pauseOpenForTests(osNone)
      check first.finish() == Opt.some(ecOk)
      st.holdProvHello.store(false)
      var opened = @[first]
      for o in [next, waiting]:
        let code = o.finish()
        check code == Opt.some(ecOk)
        if code == Opt.some(ecOk):
          check o.call().alive
          opened.add(o)
      check st.ticketOffers.load == 2
      for o in opened:
        o.letGo()
      for o in [first, next, waiting]:
        o.leave()

    proc openedRoute(
        p: RemotePair, key: string
    ): tuple[d: DirectHold, route: string, made: tuple[code: ErrorCode, msg: string]] =
      ## A handle of `c1` on a new route to the meter, whose binding to the
      ## target it released, the route, and what `c1` got for the handle.
      var rb: LogosRuntimeControlBinding
      doAssert connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      let est = establishOn(addr rb, key, p.meterRoot, p.meterP)
      doAssert est.code == ecOk, est.msg
      let d = DirectHold()
      let route = est.routes[0].route
      let made = materializeOn(addr rb, route, p.meterRoot, p.meterSchema, d.handle)
      rb.vtable.release(addr rb)
      (d, route, made)

    proc heldRoute(p: RemotePair, key: string): (DirectHold, string) =
      ## The same for a handle that must be given.
      let (d, route, made) = p.openedRoute(key)
      doAssert made.code == ecOk, made.msg
      (d, route)

    proc renewal(key, route: string): seq[byte] =
      encode(LogosNSRuntimeControlRenewRouteRequest(request_key: key, route: route)).tryGet

    test "[SPEC RUNTIME §9.3.8] [IMPL-DECISION G1395] under the real authority a runtime-control deny that names the target Runtime refuses connect_remote though every address is allowed, and ends what is open when it arrives: a binding at the Control address, and a session at the invocation address, also after the module released the binding":
      let (w, s) = nextCaseDir()
      let (control, invocation) = (freePort(), freePort())
      proc denying(runtime: string): seq[byte] =
        buildSourcePolicy(
          partyB.id,
          remoteUseBindings = @[
            remoteUseBinding(partyB.id, control),
            remoteUseBinding(partyB.id, invocation),
          ],
          denyRuntimes = @[runtime],
        )

      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          dstPort: control,
          dstInvPort: invocation,
          srcCaPolicy: Opt.some(denying(partyC.id)),
          dstAllowVault: true,
        ),
      )
      defer:
        p.finish()
      let authority = authorityFor(p.srcCaDir).get
      for released in [false, true]:
        checkpoint "binding released: " & $released
        # What is denied to another Runtime leaves this one as it was.
        require authority.replacePolicy(denying(partyC.id)).isOk
        var rb: LogosRuntimeControlBinding
        require connectRem(p.c1Rc, partyB.id, control, p.rcRoot, rb).code == ecOk
        let est = establishOn(addr rb, "k-deny-" & $released, p.meterRoot, p.meterP)
        require est.code == ecOk
        let route = est.routes[0]
        check route.invocation.get.arm_1.endpoint.tlsTcp.port == invocation
        let d = DirectHold()
        require materializeOn(
          addr rb, route.route, p.meterRoot, p.meterSchema, d.handle
        ).code == ecOk
        let session = d.held("c1")
        if released:
          rb.vtable.release(addr rb)
        check session.call(15) == Opt.some(ecOk)
        check session.awaitEvents(1)
        let ends = sessionEndsForTests()

        # The session depends on the decisions for both addresses, its invocation
        # address and that of Runtime Control, and the binding on the latter's.
        require authority.replacePolicy(denying(partyB.id)).isOk
        check session.awaitEnd == Opt.some(ecNotAuthorised)
        check until(sessionEndsForTests() == ends + 1)
        check session.call(1) == Opt.some(ecNotAuthorised)
        check until(p.src.srcRouteForTests("c1", route.route).startsWith("revoked"))
        if not released:
          check rcCall(addr rb, "list_routes", @[0xA0'u8]).code == ecNotAuthorised
          rb.vtable.release(addr rb)
        d.letGo()
        var other: LogosRuntimeControlBinding
        check connectRem(p.c1Rc, partyB.id, control, p.rcRoot, other).code ==
          ecNotAuthorised
        check other.noBinding

    test "[SPEC RUNTIME §9.3.8] [IMPL-DECISION G1368] a session of a consumer in this process lives on over several remote-use decisions, each replaced in time, once after an evaluation that failed; it ends at once when the policy denies, and at the last decision's end when the authority gives no other":
      resetFake()
      defer:
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true, dstAllowVault: true)
      )
      defer:
        p.finish()
      defer:
        release()
      var revision = 0'u64
      for how, n in heldRounds():
        checkpoint $how
        decideForOpening("c1")
        let (d, route, made) = p.openedRoute("k-held-" & $n)
        let recorded = proc(): string =
          p.src.srcRouteForTests("c1", route)
        if openedLate("c1", Opt.some(made.code), made.msg, recorded, revision):
          continue
        var session = d.held("c1")
        session.route = recorded
        session.settled = proc(): bool =
          settled(p.src, p.srcRsrc)
        session.revision = revision
        check heldCase(session, how) == newSeq[string]()
        revision = session.revision
        if how == heSilent and not heldUp():
          # The route waits for the answer, and can be used again with it.
          check recorded().startsWith("ready")
          decideShortly("c1")
          release()
          let again = rcCall(p.c1Rc, "renew_route", renewal("k-held-again", route))
          check again.code == ecOk
          check LogosNSRuntimeControlRenewRouteResponse.decode(again.bytes).tryGet.route.invocation.isSome
        else:
          check until(recorded().startsWith("revoked"))
        d.letGo()

    test "[SPEC RUNTIME §9.3.8] [IMPL-DECISION G1368] a session outlives an evaluation of its remote use that gets no answer, though the next decision is asked for no more than the evaluation deadline ahead of the end, as with the default settings":
      resetFake()
      const
        DeadlineMs = 20_000
        # The next decision is asked for a fifth of this ahead of the end, so this
        # long. The authority is silent for the first half of it, on the machine's
        # clock; the evaluation that comes half of the rest later must have its
        # answer in half of what is left then, 5 s: a loaded sanitized build can
        # need most of a second, and an answer after that time does not count.
        ValidMs = 5 * DeadlineMs
      var moved = newTestClock(getTime().toUnix * 1000)
      useClock(moved)
      defer:
        useClock(clock.systemClock())
        freeClock(moved)
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          srcFakeCa: true,
          dstAllowVault: true,
          srcClock: moved,
          srcEvaluationDeadlineMs: DeadlineMs,
        ),
      )
      defer:
        p.finish()
      defer:
        release()
      setScript(allow("remote-use", "c1", validMs = ValidMs))
      let (d, route) = p.heldRoute("k-unanswered")
      let session = d.held("c1")
      let ends = sessionEndsForTests()
      let validUntil = p.src.srcRemoteUseForTests("c1", route)
      let cancelled = sawCancel.load
      setScript(rule(vHang, "remote-use", "c1"))
      hold()
      moved.advance(int64(validUntil) - moved.wallMs - DeadlineMs)
      # The engine looks at its deadlines with each question.
      check p.src.srcRouteForTests("c1", route) == "ready"
      require until(hanging.load > 0)
      setScript(allow("remote-use", "c1", validMs = ValidMs))
      check waitUntil(
        proc(): bool =
          sawCancel.load > cancelled,
        ms = DeadlineMs * Slow,
      )
      check p.src.srcRouteForTests("c1", route) == "ready"
      moved.advance(DeadlineMs div 2)
      check p.src.srcRouteForTests("c1", route) == "ready"
      check until(p.src.srcRemoteUseForTests("c1", route) > validUntil)
      moved.advance(int64(validUntil) - moved.wallMs)
      check session.call(1) == Opt.some(ecOk)
      check sessionEndsForTests() == ends
      d.letGo()

    test "[SPEC RUNTIME §9.3.8] [IMPL-DECISION G1368] a route is asked for once more at its decision's end, with the whole evaluation deadline, when the evaluation ahead of the end had less than that and got no answer, whether the Runtime noticed the end before that evaluation's time was over or after":
      resetFake()
      const ValidMs = 120_000
      var moved = newTestClock(getTime().toUnix * 1000)
      useClock(moved)
      defer:
        useClock(clock.systemClock())
        freeClock(moved)
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(srcFakeCa: true, dstAllowVault: true, srcClock: moved),
      )
      defer:
        p.finish()
      defer:
        release()
      for noticed in [false, true]:
        checkpoint "noticed before: " & $noticed
        setScript(allow("remote-use", "c1", validMs = ValidMs))
        let (d, route) = p.heldRoute("k-last-" & $noticed)
        check d.held("c1").call(1) == Opt.some(ecOk)
        proc record(): string = # and the engine looks at its deadlines
          p.src.srcRouteForTests("c1", route)

        forget()
        setScript(rule(vHang, "remote-use", "c1"))
        hold()
        let cancels = sawCancel.load
        moved.advance(ValidMs - 1_000)
        require until(record() == "ready" and hanging.load > 0)
        moved.advance(1_000)
        if noticed:
          check record() == "ready"
        check until(sawCancel.load > cancels)
        check until(asked("c1") == 2)
        check record() == "ready"
        release()
        check until(hanging.load == 0)
        check record() == "ready"
        d.letGo()

    test "[SPEC RUNTIME §9.3.8] [IMPL-DECISION G1368] an authority that needs more than half of the evaluation deadline for every answer, and less than all of it, keeps a session over several decisions":
      resetFake()
      const
        DeadlineMs = (when defined(windows): 10_000 else: 5_000) * min(Slow, 2)
        # Above ten deadlines, which the time ahead of the end needs; the three
        # decisions end before the route does.
        ValidMs = 12 * DeadlineMs
      var moved = newTestClock(getTime().toUnix * 1000)
      useClock(moved)
      defer:
        useClock(clock.systemClock())
        freeClock(moved)
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          srcFakeCa: true,
          dstAllowVault: true,
          srcClock: moved,
          srcEvaluationDeadlineMs: DeadlineMs,
        ),
      )
      defer:
        p.finish()
      defer:
        release()
      setScript(allow("remote-use", "c1", validMs = ValidMs))
      let (d, route) = p.heldRoute("k-slow-authority")
      let session = d.held("c1")
      let ends = sessionEndsForTests()
      require p.src.srcRouteExpiryForTests("c1", route) >
        uint64(moved.wallMs + 4 * ValidMs)
      setScript(
        Rule(what: "remote-use", consumer: "c1", verdict: vHang, validMs: ValidMs)
      )
      for n in 1 .. 3:
        checkpoint "decision " & $n
        let validUntil = p.src.srcRemoteUseForTests("c1", route)
        hold()
        moved.advance(int64(validUntil) - moved.wallMs - 2 * DeadlineMs)
        while moved.wallMs < int64(validUntil) and hanging.load == 0:
          # The engine looks at its deadlines with each question.
          check p.src.srcRouteForTests("c1", route) == "ready"
          if not waitUntil(
            proc(): bool =
              hanging.load > 0,
            ms = 100,
          ):
            moved.advance(1_000)
        require hanging.load > 0
        sleep(DeadlineMs * 3 div 5) # what it needs for its answer
        release()
        check until(p.src.srcRemoteUseForTests("c1", route) > validUntil)
        moved.advance(max(int64(validUntil) - moved.wallMs, 0))
        check session.call(1) == Opt.some(ecOk)
      check sessionEndsForTests() == ends
      d.letGo()

    test "[SPEC RUNTIME §9.3.8] [IMPL-DECISION G1368] with the default settings an authority that no longer answers is asked four times ahead of a decision's end, first with the whole evaluation deadline, and none of these is taken for the route's last; one asked for just before the end is":
      const
        DeadlineMs = 5_000
        ValidMs = 300_000
      # The Runtime limits an evaluation by the machine's clock and counts what is
      # left by its own, which this moves at once. Where the machine took longer
      # for that than the evaluation has (78 ms in the end), the next one is due
      # sooner, and the attempt says nothing.
      var inTime = false
      for attempt in 1 .. 5:
        if inTime:
          break
        checkpoint "attempt " & $attempt
        resetFake()
        var moved = newTestClock(getTime().toUnix * 1000)
        useClock(moved)
        defer:
          useClock(clock.systemClock())
          freeClock(moved)
          resetFake()
        let (w, s) = nextCaseDir()
        let p = newRemotePair(
          w,
          s,
          partyA,
          partyB,
          partyC,
          PairOpts(
            srcFakeCa: true,
            dstAllowVault: true,
            srcClock: moved,
            srcEvaluationDeadlineMs: DeadlineMs,
          ),
        )
        defer:
          p.finish()
        defer:
          release()
        setScript(allow("remote-use", "c1", validMs = ValidMs))
        let (d, route) = p.heldRoute("k-four-times")
        let session = d.held("c1")
        proc record(): string = # and the engine looks at its deadlines
          p.src.srcRouteForTests("c1", route)

        let last = int64(p.src.srcRemoteUseForTests("c1", route))
        proc toEnd(ms: int64) = # the clock, to `ms` ahead of the decision's end
          moved.advance(last - ms - moved.wallMs)

        forget()
        setScript(rule(vHang, "remote-use", "c1"))
        var ahead = 2 * DeadlineMs
        inTime = true
        for n in 1 .. 4:
          checkpoint "evaluation " & $n
          hold()
          toEnd(ahead + 1)
          check session.call(1) == Opt.some(ecOk)
          check asked("c1") == n - 1
          let cancels = sawCancel.load
          let since = getMonoTime()
          toEnd(ahead)
          # The engine looks at the decision before it lets a call go.
          check session.call(1) == Opt.some(ecOk)
          toEnd(ahead div 2)
          if (getMonoTime() - since).inMilliseconds >= ahead div 2:
            inTime = false
            break
          check until(asked("c1") == n and hanging.load == 1)
          # It gets no answer for half of that time.
          check waitUntil(
            proc(): bool =
              sawCancel.load > cancels,
            ms = ahead div 2 + 5_000 * Slow,
          )
          check (getMonoTime() - since).inMilliseconds >= ahead div 2
          check session.call(1) == Opt.some(ecOk)
          release() # a worker of the engine each
          check until(hanging.load == 0)
          ahead = ahead div 4
        if inTime:
          hold()
          toEnd(ahead)
          check record() == "ready"
          check until(asked("c1") == 5 and hanging.load == 1)
          let cancels = sawCancel.load
          toEnd(0)
          check record() == "ready"
          check session.awaitEnd() == Opt.some(ecNotAuthorised)
          check asked("c1") == 5
          check waitUntil(
            proc(): bool =
              record() == "revoked authority-expired",
            ms = DeadlineMs + 5_000 * Slow,
          )
          check until(sawCancel.load == cancels + 1) # it sees that a moment later
        release()
        d.letGo()
      check inTime

    test "[SPEC RUNTIME §9.3.8] [IMPL-DECISION G1368] a consumer in this process gets no handle on a session whose remote-use decision ended while the handle connected: the session ends, and a new ticket opens another":
      resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true, dstAllowVault: true)
      )
      defer:
        p.finish()
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      let est = establishOn(addr rb, "k-connecting", p.meterRoot, p.meterP)
      require est.code == ecOk
      let route = est.routes[0].route
      let ends = sessionEndsForTests()
      check p.src.endConnectingForTests().isOk
      let d = DirectHold()
      check materializeOn(addr rb, route, p.meterRoot, p.meterSchema, d.handle).code ==
        ecNotAuthorised
      check until(sessionEndsForTests() == ends + 1)
      check p.src.srcRouteForTests("c1", route).startsWith("ready")
      check rcCall(addr rb, "renew_route", renewal("k-connecting-again", route)).code ==
        ecOk
      require materializeOn(addr rb, route, p.meterRoot, p.meterSchema, d.handle).code ==
        ecOk
      check d.held("c1").call(1) == Opt.some(ecOk)
      d.letGo()

    test "[SPEC RUNTIME §9.3.8] [IMPL-DECISION G1368] a route whose remote-use decision ends while a handle connects, with no Capability Authority left to give its last one, ends with that: the consumer gets no handle, and the session ends":
      resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true, dstAllowVault: true)
      )
      defer:
        p.finish()
      let o = directOpener(p)
      require o.connect(p.dstPort) == Opt.some(ecOk)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      let est = establishOn(addr rb, "k-no-authority", p.meterRoot, p.meterP)
      rb.vtable.release(addr rb)
      require est.code == ecOk
      let route = est.routes[0].route
      let ends = sessionEndsForTests()
      let pauses = openPausesForTests()
      pauseOpenForTests(osOpened)
      defer:
        pauseOpenForTests(osNone)
      o.begin(route)
      require until(openPausesForTests() > pauses)
      require p.src.stop(CaInstance).tryGet.state == msUnloaded
      check p.src.endConnectingForTests().isOk
      pauseOpenForTests(osNone)
      check o.finish() == Opt.some(ecNotAuthorised)
      check p.src.srcRouteForTests("c1", route) == "revoked authority-expired"
      check until(sessionEndsForTests() == ends + 1)
      o.leave()

    test "[SPEC CA §5] [IMPL-DECISION G1368] a remote-use decision whose valid_until the wall clock has passed carries no call of a session and no call of a remote binding, though the monotonic clock stood still":
      resetFake()
      const ValidMs = 120_000
      var frozen = newTestClock(getTime().toUnix * 1000)
      useClock(frozen)
      defer:
        useClock(clock.systemClock())
        freeClock(frozen)
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(srcFakeCa: true, dstAllowVault: true, srcClock: frozen),
      )
      defer:
        p.finish()
      defer:
        release()
        resetRemoteSrcWallOffsetMsForTests()
      setScript(allow("remote-use", "c1", validMs = ValidMs))
      let (d, route) = p.heldRoute("k-wall")
      let session = d.held("c1")
      check session.call(1) == Opt.some(ecOk)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      check rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecOk
      setScript(rule(vHang, "remote-use", "c1"))
      hold()
      frozen.setWall(frozen.wallMs + ValidMs)
      check session.call(1) == Opt.some(ecNotAuthorised)
      check session.awaitEnd() == Opt.some(ecNotAuthorised)
      check p.src.srcRouteForTests("c1", route).startsWith("ready")
      release()
      setScript(rule(vDeny, "remote-use", "c1"))
      setRemoteSrcWallOffsetMsForTests(ValidMs)
      check rcCall(addr rb, "get_self", @[0xA0'u8]).code == ecNotAuthorised
      d.letGo()

    test "[SPEC CA §5] [IMPL-DECISION G1368] once the wall clock has passed the valid_until of a remote-use decision, a session opened under it gets no handle, and the evaluation under way is the route's last, though the monotonic clock stood still":
      setCloseCallMsForTests(5_000 * Slow) # its `close_route` is answered [G1352]
      defer:
        setCloseCallMsForTests(0)
      resetFake()
      const ValidMs = 120_000
      var frozen = newTestClock(getTime().toUnix * 1000)
      useClock(frozen)
      defer:
        useClock(clock.systemClock())
        freeClock(frozen)
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(
          srcFakeCa: true,
          dstAllowVault: true,
          srcClock: frozen,
          srcEvaluationDeadlineMs: 1_000 * Slow,
        ),
      )
      defer:
        p.finish()
      defer:
        release()
      setScript(allow("remote-use", "c1", validMs = ValidMs))
      let o = directOpener(p)
      require o.connect(p.dstPort) == Opt.some(ecOk)
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      let est = establishOn(addr rb, "k-opening", p.meterRoot, p.meterP)
      rb.vtable.release(addr rb)
      require est.code == ecOk
      let opening = est.routes[0].route
      let pauses = openPausesForTests()
      pauseOpenForTests(osOpened)
      defer:
        pauseOpenForTests(osNone)
      o.begin(opening)
      require until(openPausesForTests() > pauses)
      frozen.setWall(frozen.wallMs + ValidMs)
      pauseOpenForTests(osNone)
      check o.finish() == Opt.some(ecNotAuthorised)
      check o.control(
        "close_route",
        encode(LogosNSRuntimeControlCloseRouteRequest(route: opening)).tryGet,
      ) == Opt.some(ecOk)
      o.leave()

      let (d, route) = p.heldRoute("k-under-way")
      check d.held("c1").call(1) == Opt.some(ecOk)
      forget()
      setScript(rule(vHang, "remote-use", "c1"))
      hold()
      discard publish(
        PolicyChangedName, policyChanged(0, 1, Opt.some(newSeq[(string, string)]()))
      )
      require until(hanging.load > 0)
      let cancels = sawCancel.load
      frozen.setWall(frozen.wallMs + ValidMs)
      # Its deadline, not a question of this test, is what the engine wakes for.
      check until(sawCancel.load > cancels)
      check until(p.src.srcRouteForTests("c1", route).startsWith("revoked"))
      check p.src.srcRouteForTests("c1", route) == "revoked authority-expired"
      check asked("c1") == 1
      d.letGo()

    test "[SPEC RUNTIME §9.3.8, §9.3.16] [IMPL-DECISION G1368] a continued session reports the validity of its renewed route, which no remote-use decision limits; its renewal asks for a fresh one, or goes by the one in force while that is new or no answer comes in time, and after a denial there is no session":
      resetFake()
      defer:
        resetFake()
      let (w, s) = nextCaseDir()
      const ExchangeMs = 15_000 * min(Slow, 4) ## what a renewal may take in all
      let p = newRemotePair(
        w,
        s,
        partyA,
        partyB,
        partyC,
        PairOpts(srcFakeCa: true, dstAllowVault: true, srcOpenTimeoutMs: ExchangeMs),
      )
      defer:
        p.finish()
      defer:
        release()
      const
        ValidMs = 60_000 * min(Slow, 4)
        Aged = ValidMs div 8 ## more than a tenth of it
        Within = (when defined(windows): 6_000 else: 2_000) * min(Slow, 4)
          ## for a renewal without its wait for the authority
        RouteMs = 600_000 ## what the target's authority gives a route
      setScript(allow("remote-use", "c1", validMs = ValidMs))
      let (d, route) = p.heldRoute("k-fresh")
      let session = d.held("c1")
      # Its own decision is good for all of the test: what `forget` leaves are
      # the evaluations for the session.
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)

      proc left(rb: ptr LogosRuntimeControlBinding, route, key: string): int =
        ## `valid_for_ms` of the session that a renewal continued; -1: it did not.
        let r = rcCall(rb, "renew_route", renewal(key, route))
        doAssert r.code == ecOk, r.msg
        let s = LogosNSRuntimeControlRenewRouteResponse.decode(r.bytes).tryGet.session
        doAssert s.isSome
        if s.get.kind !=
            LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_continued:
          return -1
        int(s.get.arm_logos_NS_runtime_control_Renewal_session_continued.valid_for_ms)

      sleep(Aged)
      forget()
      let fresh = left(addr rb, route, "k-1")
      check fresh in RouteMs - Within .. RouteMs
      check asked("c1") == 1
      let again = left(addr rb, route, "k-2")
      check again in RouteMs - Within .. RouteMs
      check asked("c1") == 1

      sleep(Aged)
      for n, verdict in [vError, vHang]:
        checkpoint $verdict
        setScript(rule(verdict, "remote-use", "c1"))
        hold()
        let began = getMonoTime()
        # Less the wait for the authority: half of the exchange's time at most.
        const Most = ExchangeMs div 2 + Within
        check left(addr rb, route, "k-3-" & $n) in RouteMs - Most .. RouteMs
        check (getMonoTime() - began).inMilliseconds < Most
        check asked("c1") == 2 + n
        release()
        check session.call(1) == Opt.some(ecOk)

      setScript(rule(vDeny, "remote-use", "c1"))
      check left(addr rb, route, "k-4") == -1
      check session.awaitEnd().isSome
      check session.call(1) != Opt.some(ecOk)
      d.letGo()

    test "[SPEC RUNTIME §9.3.8, §9.3.16] [IMPL-DECISION G1368] a prepared renew_route completes within its own time limit while the authority does not answer, and the session goes on":
      resetFake()
      defer:
        resetFake()
      let (w, s) = nextCaseDir()
      let p = newRemotePair(
        w, s, partyA, partyB, partyC, PairOpts(srcFakeCa: true, dstAllowVault: true)
      )
      defer:
        p.finish()
      defer:
        release()
      const
        ValidMs = 60_000 * min(Slow, 4)
        LimitMs = (when defined(windows): 8_000 else: 3_000) * min(Slow, 4)
      setScript(allow("remote-use", "c1", validMs = ValidMs))
      let (d, route) = p.heldRoute("k-limit")
      let session = d.held("c1")
      var rb: LogosRuntimeControlBinding
      require connectRem(p.c1Rc, partyB.id, p.dstPort, p.rcRoot, rb).code == ecOk
      defer:
        rb.vtable.release(addr rb)
      sleep(ValidMs div 8)
      setScript(rule(vHang, "remote-use", "c1"))
      hold()
      var
        done: Watch
        call: LogosAsyncCall
      require prepareOn(
        addr rb, done, call, LimitMs, "renew_route", renewal("k-limited", route)
      ) == ecOk
      call.vtable.submit(addr call)
      check until(done.returned.load == 1)
      check ErrorCode(done.code.load) == ecOk
      call.vtable.release(addr call)
      check hanging.load == 1
      release()
      check session.call(1) == Opt.some(ecOk)
      check session.ended().isNone
      d.letGo()

  for p in [partyA, partyB, partyC]:
    p.free()
