## INTERFACE §2.5, §2.9, §5.2; RUNTIME §3.4, §4.1, §6.4, §7.3, §7.5, §9.3: the
## native bindings the engine gives module code.
##
## Each execution attempt gets one Runtime Control binding, the engine's
## publish callback and one invocation-access closure (`AttemptServices`),
## passed in its initialization input. `materialize_route` makes route handles
## (`HandleState`). Both live on the shared heap and hold plain values only, so
## any thread may use them.
##
## Every operation runs on its caller's thread. What depends on Runtime-owned
## state (bindings, routes, subscriptions, authorization, provider readiness)
## is decided by one round trip to the Runtime thread, which orders it with
## every other change. What only needs the selected contract (validation,
## payload commitments, copies) stays on the caller's thread, which loads its
## own copy of the schemas it needs (`base/perthread`).
##
## The call paths are in `invoke.nim`, events in `events.nim`, Runtime
## Control subscriptions in `rcevents.nim`, asynchronous calls in
## `asynccall.nim`; this module wires them into the vtables.

{.push raises: [], gcsafe.}

import std/[atomics, locks, monotimes]
import results
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/base/[entrymarks, ptrset]
import logos_sdk_common/cbor/utf8
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, outcome, payload, surface]
import logos_sdk_common/contracts/rc_types
import ../authority/logos_capability_authority_types as ca_types
import
  ./[
    asynccall, callside, events, hostsup, invoke, plumbing, rcaddress, rcevents,
    rccallbacks, remotesrc, subend,
  ]
import ./transported
from ../transport/io/sock import fdClose
from ../transport/tls/params import checkServerName

export callside.AttemptServices

# The Runtime Control binding --------------------------------------------------------

proc servicesOf(b: ptr LogosRuntimeControlBinding): ptr AttemptServices =
  cast[ptr AttemptServices](b.state)

proc rcCallOp(
    binding: ptr LogosRuntimeControlBinding,
    `method`: cstring,
    params: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    outBuf: ptr ptr UncheckedArray[uint8],
    outLen: ptr csize_t,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §5.2; RUNTIME §9, §9.3]
  bindingEnter()
  if outBuf == nil or outLen == nil:
    return status(ecInvalidParams, "null response outputs")
  outBuf[] = nil
  outLen[] = 0
  if `method` == nil or (params == nil and paramsLen != 0):
    return status(ecInvalidParams, "null method or request")
  let s = servicesOf(binding)
  let bytes =
    if params == nil:
      newSeq[byte]()
    else:
      view(params, paramsLen)
  let r = rcInvoke(s.engine, $s.instance, $s.attempt, $`method`, bytes)
  if r.isErr:
    return status(r.error)
  give(r.get, outBuf, outLen)

proc rcReleaseResponseOp(
    binding: ptr LogosRuntimeControlBinding,
    response: ptr UncheckedArray[uint8],
    responseLen: csize_t,
) {.cdecl, lcnNoNimHeap: "releaseGiven: zeroes and frees a C allocation".} =
  releaseGiven(response) # [DECISIONS G276]

proc rcSubscribeOp(
    binding: ptr LogosRuntimeControlBinding,
    eventName: cstring,
    handler: LogosEventHandler,
    userData: pointer,
    outId: ptr LogosSubscriptionId,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE l.3868; G178] `rcevents.rcSubscribe`.
  bindingEnter()
  let s = servicesOf(binding)
  rcSubscribe(s.engine, $s.instance, $s.attempt, eventName, handler, userData, outId)

proc rcUnsubscribeOp(
    binding: ptr LogosRuntimeControlBinding, id: LogosSubscriptionId
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE l.3868; G178] `rcevents.rcUnsubscribe`.
  bindingEnter()
  let s = servicesOf(binding)
  rcUnsubscribe(s.engine, $s.instance, $s.attempt, id)

proc rcConnectRemoteOp(
    binding: ptr LogosRuntimeControlBinding,
    endpoint: ptr UncheckedArray[uint8],
    endpointLen: csize_t,
    expectedRoot: ptr ContractRoot,
    outBinding: ptr LogosRuntimeControlBinding,
    outAdmissionValidUntil: ptr uint64,
): LogosResult {.cdecl.} =
  bindingEnter()
  if outBinding != nil:
    outBinding.vtable = nil
    outBinding.state = nil
  checkConnectRemoteInput(endpoint, endpointLen, expectedRoot, outAdmissionValidUntil).isOkOr:
    return status(error)
  # [SPEC INTERFACE §5.2] Decoding and schema failures carry validation detail.
  let v = decodePayload(view(endpoint, endpointLen)).valueOr:
    return status(toFailure(error))
  ca_types
    .caSchema()
    .checkPath("logos.capability_authority.remote_binding_input", v).isOkOr:
    return status(
      InvocationFailure(
        code: ecInvalidParams,
        detail: Opt.some(invalidParamsDetail(iprSchemaMismatch, Opt.some(error))),
      )
    )
  if outBinding == nil:
    return status(ecInvalidParams, "null binding output")
  # [SPEC INTERFACE §5.2] For a schema-valid `remote_binding_input`, check in
  # exact order before source authorization:
  # 1. target == owning Runtime OR address.transport conflicts with a recognized
  #    address.profile -> INVALID_PARAMS without validation detail.
  # 2. address.profile is unknown or unsupported -> VERSION_MISMATCH.
  # 3. input violates selected profile's requirements (RUNTIME §9.3.8) ->
  #    INVALID_PARAMS without validation detail.
  let inp =
    ca_types.fromChecked(ca_types.LogosNSCapabilityAuthorityRemoteBindingInput, v)
  let s = servicesOf(binding)
  if inp.runtime_instance_id == s.engine.call(Request(kind: rqIdentity)).id:
    return status(ecInvalidParams, "the endpoint names this Runtime")
  if inp.address.transportConflicts:
    return status(
      ecInvalidParams, "the address does not match the profile its transport selects"
    )
  let profile = inp.address.profileOf
  if not isRecognizedProfile(profile) or not isSupportedProfile(profile):
    return status(ecVersionMismatch, "unsupported remote transport profile")
  if not isOpenAdmissionProfile(profile) and inp.admission.isSome:
    return status(
      ecInvalidParams, "admission is not permitted under Mutual Runtime Enrollment"
    )
  if isOpenAdmissionProfile(profile) and inp.admission.isNone:
    return status(ecInvalidParams, "admission is required under Open Admission")
  if inp.admission.isSome:
    let adm = inp.admission.get
    if adm.listener.transportConflicts:
      return status(
        ecInvalidParams,
        "admission listener does not match the profile its transport selects",
      )
    if adm.listener.profileOf != profile:
      return status(
        ecInvalidParams, "admission listener profile does not match address profile"
      )
    case adm.listener.kind
    of ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address:
      let la = adm.listener.arm_logos_NS_runtime_Tls_tcp_runtime_address
      if la.port == 0:
        return status(ecInvalidParams, "admission listener port 0 names no listener")
      if la.server_name.isSome and la.server_name.get.len > 0 and
          checkServerName(la.server_name.get).isErr:
        return status(
          ecInvalidParams, "admission listener server_name is not a valid DNS host name"
        )
    of ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Quic_runtime_address:
      let la = adm.listener.arm_logos_NS_runtime_Quic_runtime_address
      if la.port == 0:
        return status(ecInvalidParams, "admission listener port 0 names no listener")
      if la.server_name.isSome and la.server_name.get.len > 0 and
          checkServerName(la.server_name.get).isErr:
        return status(
          ecInvalidParams, "admission listener server_name is not a valid DNS host name"
        )
  var
    host: string
    port: uint16
    serverName: string
  case inp.address.kind
  of ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address:
    let a = inp.address.arm_logos_NS_runtime_Tls_tcp_runtime_address
    host = a.host
    port = uint16(a.port)
    serverName = a.server_name.get("")
  of ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Quic_runtime_address:
    let a = inp.address.arm_logos_NS_runtime_Quic_runtime_address
    host = a.host
    port = uint16(a.port)
    serverName = a.server_name.get("")
  if port == 0:
    return status(ecInvalidParams, "port 0 names no listener")
  if serverName.len > 0 and checkServerName(serverName).isErr:
    return status(ecInvalidParams, "server_name is not a valid DNS host name")
  let bindingBytes = view(endpoint, endpointLen)
  let root = Digest(expectedRoot[])
  if s.engine.remoteSrc == nil or s.engine.remoteSrcHooks.connectRemote == nil:
    # [SPEC RUNTIME §9.3.8; INTERFACE §5.2] Step 4: source remote_use_scope,
    # Step 5: expected_contract_root, Step 6: no enrolled Runtimes.
    let authRep = s.engine.call(
      Request(
        kind: rqConnectRemoteAuth,
        origin: moduleOrigin($s.instance),
        attempt: $s.attempt,
        instance: inp.runtime_instance_id,
        root: root,
        payload: bindingBytes,
      )
    )
    if authRep.error.isSome:
      return status(authRep.error.get)
    if root != rcSchema().root:
      return
        status(ecVersionMismatch, "the expected contract root is not Runtime Control")
    return status(ecNotAuthorised, "not authorised")
  s.engine.remoteSrcHooks.connectRemote(
    s.engine.remoteSrc,
    $s.instance,
    $s.attempt,
    inp.runtime_instance_id,
    host,
    port,
    serverName,
    profile,
    bindingBytes,
    root,
    outBinding,
    outAdmissionValidUntil,
  )

proc rcReleaseOp(
    binding: ptr LogosRuntimeControlBinding
) {.cdecl, lcnNoNimHeap: "does nothing".} =
  ## [SPEC INTERFACE §5.2 l.3899] The initialization input's binding is
  ## borrowed and never released by the module; a release is ignored [IMPL].
  discard

proc rcPrepareCallOp(
    binding: ptr LogosRuntimeControlBinding,
    `method`: cstring,
    params: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    options: ptr LogosAsyncOptions,
    callbacks: ptr LogosAsyncCallbacks,
    outCall: ptr LogosAsyncCall,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.9, §2.9.1; RUNTIME §7.5 l.1282-1293]
  bindingEnter()
  let s = servicesOf(binding)
  prepare(
    s.engine,
    rc = true,
    s.instance,
    s.attempt,
    FixedText(),
    0,
    nil,
    `method`,
    params,
    paramsLen,
    options,
    callbacks,
    outCall,
  )

# Route handles ------------------------------------------------------------------------

var routeVtable: LogosRouteVtable

proc deadHandle(op: string): LogosResult =
  writeDiagnostic(
    "[logos-core] route-handle misuse: " & op & " on released or invalid handle"
  )
  status(ecInvalidParams, "route handle is released or invalid")

proc routeCallOp(
    route: ptr LogosRouteHandle,
    `method`: cstring,
    params: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    outBuf: ptr ptr UncheckedArray[uint8],
    outLen: ptr csize_t,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §5.2; RUNTIME §4.1, §6.4, §7.5] (`invoke.nim`)
  bindingEnter()
  if outBuf == nil or outLen == nil:
    return status(ecInvalidParams, "null response outputs")
  outBuf[] = nil
  outLen[] = 0
  if `method` == nil or params == nil or paramsLen == 0:
    return status(ecInvalidParams, "null method or empty request")
  let h = borrowLiveHandle(route, addr routeVtable)
  if h == nil:
    return deadHandle("call")
  defer:
    dropHandle(h)
  # [DECISIONS G276] The request copy, the response and a failure's
  # diagnostics are zeroed once handed on, on every exit.
  var request = view(params, paramsLen)
  var r =
    if h.conn != 0:
      # [I90] A transported handle: the Request goes on its link.
      linkCall(h, $`method`, request)
    else:
      routeCall(h, $`method`, request)
  wipe(request)
  result =
    if r.isErr:
      status(r.error)
    else:
      give(r.get, outBuf, outLen)
  wipe(r)

proc routeReleaseResponseOp(
    route: ptr LogosRouteHandle, response: ptr UncheckedArray[uint8], len: csize_t
) {.cdecl, lcnNoNimHeap: "releaseGiven: zeroes and frees a C allocation".} =
  ## The Runtime's copy: the provider's buffer is long released. It is zeroed
  ## to the size it was given with, before it is freed [DECISIONS G276].
  releaseGiven(response)

proc routeSubscribeOp(
    route: ptr LogosRouteHandle,
    eventName: cstring,
    handler: LogosEventHandler,
    userData: pointer,
    outId: ptr LogosSubscriptionId,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.5; RUNTIME §4.4] (`events.nim`); [I90] through the
  ## handle's link when it is transported.
  bindingEnter()
  let h = borrowLiveHandle(route, addr routeVtable)
  if h == nil:
    return deadHandle("subscribe")
  defer:
    dropHandle(h)
  if h.conn != 0:
    return linkSubscribe(h, eventName, handler, userData, outId)
  subscribe(h, eventName, handler, userData, outId)

proc routeUnsubscribeOp(
    route: ptr LogosRouteHandle, id: LogosSubscriptionId
): LogosResult {.cdecl.} =
  bindingEnter()
  let h = borrowLiveHandle(route, addr routeVtable)
  if h == nil:
    return deadHandle("unsubscribe")
  defer:
    dropHandle(h)
  if h.conn != 0:
    return linkUnsubscribe(h, id)
  unsubscribe(h, id)

proc routePrepareCallOp(
    route: ptr LogosRouteHandle,
    `method`: cstring,
    params: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    options: ptr LogosAsyncOptions,
    callbacks: ptr LogosAsyncCallbacks,
    outCall: ptr LogosAsyncCall,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.9.1; RUNTIME §4.1 l.827-831] The call keeps the
  ## handle's consumer, route, path generation and contract (`asynccall.nim`).
  bindingEnter()
  let h = borrowLiveHandle(route, addr routeVtable)
  if h == nil:
    if outCall != nil:
      outCall.vtable = nil
      outCall.state = nil
    return deadHandle("prepare_call")
  defer:
    dropHandle(h)
  prepare(
    h.engine,
    rc = false,
    h.consumer,
    h.attempt,
    h.route,
    h.generation,
    h.blob,
    `method`,
    params,
    paramsLen,
    options,
    callbacks,
    outCall,
    link = h.conn,
  )

proc routeObserveEndOp(
    route: ptr LogosRouteHandle, handler: LogosRouteEndHandler, userData: pointer
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.5 l.1442-1465] Installation is ordered with
  ## termination on the Runtime thread; an already terminal handle returns its
  ## retained code and installs nothing.
  bindingEnter()
  if handler.isNil:
    return status(ecInvalidParams, "a null handler")
  let h = borrowLiveHandle(route, addr routeVtable)
  if h == nil:
    return deadHandle("observe_end")
  defer:
    dropHandle(h)
  let reply = h.engine.call(
    Request(
      kind: rqObserveEnd,
      origin: moduleOrigin($h.consumer),
      route: $h.route,
      handle: h,
      handler: handler,
      userData: userData,
    )
  )
  if reply.error.isSome:
    return status(reply.error.get)
  LogosResult()

proc routeReleaseOp(route: ptr LogosRouteHandle) {.cdecl.} =
  ## [SPEC INTERFACE §2.5 l.1461-1468, l.1484, l.1484-1487, §5.2 l.3895-3897,
  ## l.3926-3930] The handle's subscriptions are deactivated and no callback
  ## begins after release; a handler, terminal callback or subscription-end
  ## report already running on another thread is waited for (G225). The
  ## logical route and the calls prepared through the handle stay as they
  ## are.
  bindingEnter()
  let h = claimLiveHandle(route, addr routeVtable)
  if h == nil:
    writeDiagnostic(
      "[logos-core] route-handle misuse: release of already-released or invalid handle"
    )
    return
  let me = getThreadId()
  h.subEnd.suppress()
  let reply = h.engine.call(
    Request(
      kind: rqReleaseHandle,
      origin: moduleOrigin($h.consumer),
      route: $h.route,
      handle: h,
      generation: h.generation,
    )
  )
  quiesce(reply.subs)
  var selfEnd, selfSubEnd = false
  withLock h.lock:
    if h.cb == cbScheduled:
      h.cb = cbSuppressed
    if h.cb == cbRunning and h.cbRunner == me and me != 0:
      selfEnd = true
    if h.subEnd.runningOn(me):
      selfSubEnd = true
    while (h.cb == cbRunning and h.cbRunner != me) or h.subEnd.busyOther(me):
      wait(h.cond, h.lock)
  if selfEnd:
    writeDiagnostic(
      "[logos-core] route-handle misuse: route handle released from its own observe_end callback"
    )
  if selfSubEnd:
    writeDiagnostic(
      "[logos-core] route-handle misuse: route handle released from its own observe_subscription_end callback"
    )
  dropHandle(h)

proc routeObserveSubscriptionEndOp(
    route: ptr LogosRouteHandle, handler: LogosSubscriptionEndHandler, userData: pointer
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.5 l.1476-1484] The handle's one registration
  ## (`subend`), with `observe_end`'s rules: a null handler is INVALID_PARAMS,
  ## and a terminal handle returns its retained code and installs nothing
  ## (l.1459; DECISIONS I105).
  bindingEnter()
  if handler.isNil:
    return status(ecInvalidParams, "a null subscription-end handler")
  let h = borrowLiveHandle(route, addr routeVtable)
  if h == nil:
    return deadHandle("observe_subscription_end")
  defer:
    dropHandle(h)
  let reply = h.engine.call(
    Request(
      kind: rqSubEndAdmit, origin: moduleOrigin($h.consumer), route: $h.route, handle: h
    )
  )
  if reply.error.isSome:
    return status(reply.error.get)
  h.subEnd.register(handler, userData)

routeVtable = LogosRouteVtable(
  abiVersion: RouteVtableAbiVersion,
  structSize: csize_t(sizeof(LogosRouteVtable)),
  call: routeCallOp,
  releaseResponse: routeReleaseResponseOp,
  subscribe: routeSubscribeOp,
  unsubscribe: routeUnsubscribeOp,
  release: routeReleaseOp,
  prepareCall: routePrepareCallOp,
  observeEnd: routeObserveEndOp,
  observeSubscriptionEnd: routeObserveSubscriptionEndOp,
)

proc rcMaterializeOp(
    binding: ptr LogosRuntimeControlBinding,
    routeId: cstring,
    expectedRoot: ptr ContractRoot,
    schema: ptr UncheckedArray[uint8],
    schemaLen: csize_t,
    outRoute: ptr LogosRouteHandle,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §5.2 l.3901-3924; RUNTIME §4.1] Input and construction
  ## input are checked here; ownership, readiness and the recorded contract
  ## on the Runtime thread, which reports a root mismatch only after them.
  ## [G177] Each handle is its own invocation-path generation.
  bindingEnter()
  if outRoute == nil:
    return status(ecInvalidParams, "null route output")
  outRoute.vtable = nil
  outRoute.state = nil
  checkMaterializeInput(routeId, expectedRoot, schema, schemaLen).isOkOr:
    return status(error)
  let id = $routeId
  if id.len == 0 or id.len > 128 or not isValidUtf8(id):
    return status(ecInvalidParams, "a route id has 1 to 128 UTF-8 bytes")
  let root: Digest = expectedRoot[]
  # [SPEC INTERFACE §5.2 l.3917-3918] Malformed or invalid construction input
  # is INVALID_PARAMS without detail [IMPL: detail is only permitted].
  let set = acceptSchemaResponse(
    schema.toOpenArray(0, int(schemaLen) - 1), AcceptOptions(system: true)
  ).valueOr:
    return status(ecInvalidParams, "invalid construction input: " & error)
  let s = binding.servicesOf
  if s.engine.remoteSrc != nil and s.engine.remoteSrcHooks.materializeLocal != nil:
    let schemaCopy = view(schema, schemaLen)
    let rem = s.engine.remoteSrcHooks.materializeLocal(
      s.engine.remoteSrc, $s.instance, $s.attempt, id, root, schemaCopy, outRoute
    )
    if rem.isSome:
      return rem.get
  let h = createShared(HandleState)
  h.engine = s.engine
  h.consumer = s.instance
  h.attempt = s.attempt
  h.route = fixed(id)
  h.root = root
  h.blob = newBlob(root, schema, int(schemaLen), s.engine.payloadDepth)
  h.generation = nextGeneration()
  h.refs.store(1)
  initLock(h.lock)
  initCond(h.cond)
  let reply = s.engine.call(
    Request(
      kind: rqMaterialize,
      origin: moduleOrigin($s.instance),
      attempt: $s.attempt,
      route: id,
      root: root,
      rebuilt: set.primary.root == root,
      handle: h,
    )
  )
  if reply.error.isSome:
    freeHandle(h)
    return status(reply.error.get)
  h.conn = reply.conn
  if set.primary.root == root:
    cacheSelected(root, set, s.engine.payloadDepth)
  registerLiveHandle(h)
  outRoute.vtable = addr routeVtable
  outRoute.state = h
  LogosResult()

proc rcObserveSubscriptionEndOp(
    binding: ptr LogosRuntimeControlBinding,
    handler: LogosSubscriptionEndHandler,
    userData: pointer,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE §2.5 l.1476-1484] The binding's one registration (`subend`).
  bindingEnter()
  servicesOf(binding).subEnd.register(handler, userData)

var rcVtable = LogosRuntimeControlVtable(
  abiVersion: RuntimeControlVtableAbiVersion,
  structSize: csize_t(sizeof(LogosRuntimeControlVtable)),
  schemaRoot: rcSchema().root,
  call: rcCallOp,
  releaseResponse: rcReleaseResponseOp,
  subscribe: rcSubscribeOp,
  unsubscribe: rcUnsubscribeOp,
  materializeRoute: rcMaterializeOp,
  connectRemote: rcConnectRemoteOp,
  release: rcReleaseOp,
  prepareCall: rcPrepareCallOp,
  observeSubscriptionEnd: rcObserveSubscriptionEndOp,
)

# Remote Runtime Control bindings (C4, C5; IFC-0493..0500, 0502, 0941; G416, G572, G575) ----

type
  RemoteBindingState = object
    src: RemoteSrc
    engine: Engine
    bid: uint64
    gate: ptr CbGate ## [G710] its handlers and reports
    consumer: FixedText
    attempt: FixedText
    targetRuntime: FixedText

  RemoteAsyncState = object
    src: RemoteSrc
    aid: uint64
    gate: ptr CbGate ## [G710] its completion

var
  remoteRcVtable: LogosRuntimeControlVtable
  remoteAsyncVtable: LogosAsyncCallVtable

proc remoteStateOf(b: ptr LogosRuntimeControlBinding): ptr RemoteBindingState =
  if b == nil or b.vtable != addr remoteRcVtable:
    return nil
  cast[ptr RemoteBindingState](b.state)

when defined(lcnTestHooks):
  var legClosesForTests: Atomic[int]

  proc bindingLegClosesForTests*(): int =
    ## [G1000] Test hook: how many in-process leg descriptors a remote
    ## binding closed itself since the last reset.
    legClosesForTests.load

  proc resetBindingLegClosesForTests*() =
    legClosesForTests.store(0)

proc closeOwnLeg(opened: OpenedSession) =
  ## [G125 (b); G1000] Closes the in-process leg's descriptor while this
  ## binding still owns it: before the engine took the request, or when the
  ## engine's answer says it did not keep it (`Reply.legFdAdopted` false).
  ## Once the transport I/O thread adopted it, that thread closes it, once.
  if opened.hasLegFd and opened.legFd >= 0:
    when defined(lcnTestHooks):
      discard legClosesForTests.fetchAdd(1)
    discard fdClose(opened.legFd)

proc materializeRemoteHandle(
    engine: Engine,
    consumer, attempt, routeId: string,
    root: Digest,
    schema: openArray[byte],
    opened: OpenedSession,
    outRoute: ptr LogosRouteHandle,
): LogosResult =
  let src = cast[RemoteSrc](engine.remoteSrc)
  let set = acceptSchemaResponse(schema, AcceptOptions(system: true)).valueOr:
    if not opened.reused:
      closeOwnLeg(opened)
      src.cancelOpenSession(
        consumer,
        routeId,
        opened.run,
        opened.connId,
        ecInvalidParams,
        "invalid construction input: " & error,
      )
      src.closeSession(opened)
    return status(ecInvalidParams, "invalid construction input: " & error)
  let schemaPtr =
    if schema.len == 0:
      nil
    else:
      cast[ptr UncheckedArray[uint8]](unsafeAddr schema[0])
  let h = createShared(HandleState)
  h.engine = engine
  h.consumer = fixed(consumer)
  h.attempt = fixed(attempt)
  h.route = fixed(routeId)
  h.root = root
  h.blob = newBlob(root, schemaPtr, schema.len, engine.payloadDepth)
  h.generation = nextGeneration()
  h.refs.store(1)
  initLock(h.lock)
  initCond(h.cond)
  let reply = engine.call(
    Request(
      kind: rqMaterializeRemote,
      origin: moduleOrigin(consumer),
      attempt: attempt,
      route: routeId,
      root: root,
      rebuilt: set.primary.root == root,
      handle: h,
      sharedConn: (if opened.reused: opened.sharedConn else: 0'u64),
      module: opened.provider,
      legPath: opened.legPath,
      hasLegFd: (if opened.reused: false else: opened.hasLegFd),
      legFd: (if opened.reused: cint(-1) else: opened.legFd),
      localTicket: opened.localTicket,
      accessBytes: opened.accessBytes,
      expiresAt: opened.expiresAt,
      sessionExpiresAt: opened.sessionExpiresAt,
      sessionValidForMs: opened.sessionValidForMs,
      payload: @schema,
      remoteUseTarget: opened.remoteUseTarget,
      remoteUseBinding: opened.remoteUseBinding,
      remoteUseIssuedAt: opened.remoteUseIssuedAt,
      remoteUseUntil: opened.remoteUseUntil,
      remoteUseGrants: opened.remoteUseGrants,
    )
  )
  if reply.error.isSome:
    if not opened.reused:
      if not reply.legFdAdopted:
        closeOwnLeg(opened)
      src.cancelOpenSession(
        consumer, routeId, opened.run, opened.connId, reply.error.get.code,
        reply.error.get.message,
      )
      src.closeSession(opened)
    freeHandle(h)
    return status(reply.error.get)
  if not opened.reused:
    src.bindSessionConn(
      consumer, routeId, opened.run, opened.connId, reply.conn, hosted = false
    )
  h.conn = reply.conn
  if set.primary.root == root:
    cacheSelected(root, set, engine.payloadDepth)
  registerLiveHandle(h)
  outRoute.vtable = addr routeVtable
  outRoute.state = h
  LogosResult()

proc remoteAsyncSubmitOp(call: ptr LogosAsyncCall) {.cdecl.} =
  bindingEnter()
  if call == nil or call.state == nil:
    return
  let st = cast[ptr RemoteAsyncState](call.state)
  st.src.submitAsync(st.aid)

proc remoteAsyncCancelOp(call: ptr LogosAsyncCall) {.cdecl.} =
  bindingEnter()
  if call == nil or call.state == nil:
    return
  let st = cast[ptr RemoteAsyncState](call.state)
  st.src.cancelAsync(st.aid)

proc remoteAsyncReleaseOp(call: ptr LogosAsyncCall) {.cdecl.} =
  bindingEnter()
  if call == nil or call.state == nil:
    return
  let st = cast[ptr RemoteAsyncState](call.state)
  st.src.releaseAsync(st.aid, st.gate)
  call.state = nil
  freeShared(st)

remoteAsyncVtable = LogosAsyncCallVtable(
  abiVersion: AsyncCallAbiVersion,
  structSize: csize_t(sizeof(LogosAsyncCallVtable)),
  submit: remoteAsyncSubmitOp,
  cancel: remoteAsyncCancelOp,
  release: remoteAsyncReleaseOp,
)

proc remoteCallOp(
    binding: ptr LogosRuntimeControlBinding,
    `method`: cstring,
    params: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    outBuf: ptr ptr UncheckedArray[uint8],
    outLen: ptr csize_t,
): LogosResult {.cdecl.} =
  bindingEnter()
  if outBuf == nil or outLen == nil:
    return status(ecInvalidParams, "null response outputs")
  outBuf[] = nil
  outLen[] = 0
  if `method` == nil or (params == nil and paramsLen != 0):
    return status(ecInvalidParams, "null method or request")
  let st = remoteStateOf(binding)
  if st == nil:
    return status(ecNotReady, "the remote binding is released")
  let bytes =
    if params == nil:
      newSeq[byte]()
    else:
      view(params, paramsLen)
  let r = st.src.callSync(st.bid, $`method`, bytes)
  if r.isErr:
    return status(r.error)
  give(r.get, outBuf, outLen)

proc remoteReleaseResponseOp(
    binding: ptr LogosRuntimeControlBinding,
    response: ptr UncheckedArray[uint8],
    responseLen: csize_t,
) {.cdecl, lcnNoNimHeap: "releaseGiven: zeroes and frees a C allocation".} =
  releaseGiven(response)

proc remoteSubscribeOp(
    binding: ptr LogosRuntimeControlBinding,
    eventName: cstring,
    handler: LogosEventHandler,
    userData: pointer,
    outId: ptr LogosSubscriptionId,
): LogosResult {.cdecl.} =
  bindingEnter()
  if outId == nil or eventName == nil or handler.isNil:
    return status(ecInvalidParams, "null subscription argument")
  outId[] = 0
  let st = remoteStateOf(binding)
  if st == nil:
    return status(ecNotReady, "the remote binding is released")
  let r = st.src.subscribe(st.bid, $eventName, handler, userData)
  if r.isErr:
    return status(r.error)
  outId[] = r.get
  LogosResult()

proc remoteUnsubscribeOp(
    binding: ptr LogosRuntimeControlBinding, id: LogosSubscriptionId
): LogosResult {.cdecl.} =
  bindingEnter()
  let st = remoteStateOf(binding)
  if st == nil:
    return status(ecNotReady, "the remote binding is released")
  let r = st.src.unsubscribe(st.bid, id)
  if r.isErr:
    return status(r.error)
  LogosResult()

proc remoteMaterializeOp(
    binding: ptr LogosRuntimeControlBinding,
    routeId: cstring,
    expectedRoot: ptr ContractRoot,
    schema: ptr UncheckedArray[uint8],
    schemaLen: csize_t,
    outRoute: ptr LogosRouteHandle,
): LogosResult {.cdecl.} =
  bindingEnter()
  if outRoute == nil:
    return status(ecInvalidParams, "null route output")
  outRoute.vtable = nil
  outRoute.state = nil
  checkMaterializeInput(routeId, expectedRoot, schema, schemaLen).isOkOr:
    return status(error)
  let id = $routeId
  if id.len == 0 or id.len > 128 or not isValidUtf8(id):
    return status(ecInvalidParams, "a route id has 1 to 128 UTF-8 bytes")
  let st = remoteStateOf(binding)
  if st == nil:
    return status(ecNotReady, "the remote binding is released")
  let root = Digest(expectedRoot[])
  let schemaBytes = view(schema, schemaLen)
  let opened = st.src.openRouteSession(
    $st.consumer,
    $st.attempt,
    id,
    root,
    schemaBytes,
    $st.targetRuntime,
    fromLocal = false,
  ).valueOr:
    return status(error)
  materializeRemoteHandle(
    st.engine, $st.consumer, $st.attempt, id, root, schemaBytes, opened, outRoute
  )

proc remoteConnectRemoteOp(
    binding: ptr LogosRuntimeControlBinding,
    endpoint: ptr UncheckedArray[uint8],
    endpointLen: csize_t,
    expectedRoot: ptr ContractRoot,
    outBinding: ptr LogosRuntimeControlBinding,
    outAdmissionValidUntil: ptr uint64,
): LogosResult {.cdecl.} =
  ## [SPEC INTERFACE l.3879-3881; IFC-0494] `connect_remote` is permitted only
  ## on the local Runtime Control binding; on an acquired remote binding it
  ## always fails INVALID_PARAMS.
  bindingEnter()
  if outBinding != nil:
    outBinding.vtable = nil
    outBinding.state = nil
  status(
    ecInvalidParams,
    "connect_remote is only permitted on the local Runtime Control binding",
  )

proc remoteReleaseOp(binding: ptr LogosRuntimeControlBinding) {.cdecl.} =
  bindingEnter()
  let st = remoteStateOf(binding)
  if st == nil:
    return
  st.src.releaseBinding(st.bid, st.gate)
  binding.state = nil
  freeShared(st)

proc remotePrepareCallOp(
    binding: ptr LogosRuntimeControlBinding,
    `method`: cstring,
    params: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    options: ptr LogosAsyncOptions,
    callbacks: ptr LogosAsyncCallbacks,
    outCall: ptr LogosAsyncCall,
): LogosResult {.cdecl.} =
  bindingEnter()
  if outCall == nil:
    return status(ecInvalidParams, "a null call output")
  outCall.vtable = nil
  outCall.state = nil
  if `method` == nil or (params == nil and paramsLen != 0):
    return status(ecInvalidParams, "null method or request")
  checkAsyncOptions(options).isOkOr:
    return status(error)
  checkAsyncCallbacks(callbacks).isOkOr:
    return status(error)
  let st = remoteStateOf(binding)
  if st == nil:
    return status(ecNotReady, "the remote binding is released")
  let bytes =
    if params == nil:
      newSeq[byte]()
    else:
      view(params, paramsLen)
  let timeoutMs =
    if options.hasTimeout:
      Opt.some(options.timeoutMs)
    else:
      Opt.none(uint64)
  let call = st.src.prepareAsync(
    st.bid, $`method`, bytes, timeoutMs, callbacks.complete, callbacks.userData
  ).valueOr:
    return status(error)
  let ast = createShared(RemoteAsyncState)
  ast.src = st.src
  ast.aid = call.aid
  ast.gate = call.gate
  outCall.vtable = addr remoteAsyncVtable
  outCall.state = ast
  LogosResult()

proc remoteObserveSubscriptionEndOp(
    binding: ptr LogosRuntimeControlBinding,
    handler: LogosSubscriptionEndHandler,
    userData: pointer,
): LogosResult {.cdecl.} =
  bindingEnter()
  if handler.isNil:
    return status(ecInvalidParams, "a null subscription-end handler")
  let st = remoteStateOf(binding)
  if st == nil:
    return status(ecNotReady, "the remote binding is released")
  let r = st.src.observeSubEnd(st.bid, handler, userData)
  if r.isErr:
    return status(r.error)
  LogosResult()

remoteRcVtable = LogosRuntimeControlVtable(
  abiVersion: RuntimeControlVtableAbiVersion,
  structSize: csize_t(sizeof(LogosRuntimeControlVtable)),
  schemaRoot: rcSchema().root,
  call: remoteCallOp,
  releaseResponse: remoteReleaseResponseOp,
  subscribe: remoteSubscribeOp,
  unsubscribe: remoteUnsubscribeOp,
  materializeRoute: remoteMaterializeOp,
  connectRemote: remoteConnectRemoteOp,
  release: remoteReleaseOp,
  prepareCall: remotePrepareCallOp,
  observeSubscriptionEnd: remoteObserveSubscriptionEndOp,
)

# RemoteSrcHooks wiring for host.nim ---------------------------------------------------------

proc hookBeginStop(
    src: pointer, consumer, attempt: string, deadline: MonoTime
) {.nimcall, gcsafe, raises: [].} =
  cast[RemoteSrc](src).beginStop(consumer, attempt, deadline)

proc hookEndAttempt(
    src: pointer, consumer, attempt: string
) {.nimcall, gcsafe, raises: [].} =
  cast[RemoteSrc](src).endAttempt(consumer, attempt)

proc hookHasRoute(
    src: pointer, consumer, routeId: string
): bool {.nimcall, gcsafe, raises: [].} =
  cast[RemoteSrc](src).hasRoute(consumer, routeId)

proc hookForwardRouteOp(
    src: pointer, consumer, attempt, op: string, params: seq[byte], routeId: string
): Result[seq[byte], InvocationFailure] {.nimcall, gcsafe, raises: [].} =
  cast[RemoteSrc](src).forwardRouteOp(consumer, attempt, op, params, routeId)

proc hookConnectRemote(
    src: pointer,
    consumer, attempt, targetRuntime, host: string,
    port: uint16,
    serverName, profile: string,
    bindingBytes: seq[byte],
    expectedRoot: Digest,
    outBinding: ptr LogosRuntimeControlBinding,
    outAdmissionValidUntil: ptr uint64,
): LogosResult {.nimcall, gcsafe, raises: [].} =
  let r = cast[RemoteSrc](src)
  let opened = r.acquireBinding(
    consumer, attempt, targetRuntime, host, port, serverName, profile, bindingBytes,
    expectedRoot,
  ).valueOr:
    return status(error)
  let st = createShared(RemoteBindingState)
  st.src = r
  st.engine = r.engineOf
  st.bid = opened.bid
  st.gate = opened.gate
  st.consumer = fixed(consumer)
  st.attempt = fixed(attempt)
  st.targetRuntime = fixed(targetRuntime)
  outBinding.vtable = addr remoteRcVtable
  outBinding.state = st
  # Mutual Runtime Enrollment writes 0; Open Admission writes `valid_until > 0`.
  if outAdmissionValidUntil != nil:
    outAdmissionValidUntil[] = opened.validUntil
  LogosResult()

proc hookMaterializeLocal(
    src: pointer,
    consumer, attempt, routeId: string,
    expectedRoot: Digest,
    schema: seq[byte],
    outRoute: ptr LogosRouteHandle,
): Opt[LogosResult] {.nimcall, gcsafe, raises: [].} =
  let r = cast[RemoteSrc](src)
  if not r.hasLocalRenewableRoute(consumer, routeId):
    return Opt.none(LogosResult)
  let opened = r.openRouteSession(
    consumer, attempt, routeId, expectedRoot, schema, "", fromLocal = true
  ).valueOr:
    return Opt.some(status(error))
  Opt.some(
    materializeRemoteHandle(
      r.engineOf, consumer, attempt, routeId, expectedRoot, schema, opened, outRoute
    )
  )

proc hookMaterializeHosted(
    src: pointer,
    consumer, attempt, routeId: string,
    expectedRoot: Digest,
    schema: seq[byte],
    targetRuntime: string,
): Opt[Result[HostedRemoteMaterialize, EngineError]] {.nimcall, gcsafe, raises: [].} =
  let r = cast[RemoteSrc](src)
  let fromLocal = targetRuntime.len == 0
  if fromLocal and not r.hasLocalRenewableRoute(consumer, routeId):
    return Opt.none(Result[HostedRemoteMaterialize, EngineError])
  let opened = r.openRouteSession(
    consumer,
    attempt,
    routeId,
    expectedRoot,
    schema,
    targetRuntime,
    fromLocal = fromLocal,
  ).valueOr:
    return Opt.some(
      Result[HostedRemoteMaterialize, EngineError].err(
        engineError(
          error.code, error.message.get("remote route materialization failed")
        )
      )
    )
  let set = acceptSchemaResponse(schema, AcceptOptions(system: true)).valueOr:
    if not opened.reused:
      closeOwnLeg(opened)
      r.cancelOpenSession(
        consumer,
        routeId,
        opened.run,
        opened.connId,
        ecInvalidParams,
        "invalid construction input: " & error,
      )
      r.closeSession(opened)
    return Opt.some(
      Result[HostedRemoteMaterialize, EngineError].err(
        engineError(ecInvalidParams, "invalid construction input: " & error)
      )
    )
  let reply = r.engineOf.call(
    Request(
      kind: rqMaterializeRemote,
      origin: moduleOrigin(consumer),
      attempt: attempt,
      route: routeId,
      root: expectedRoot,
      rebuilt: set.primary.root == expectedRoot,
      hosted: true,
      sharedConn: (if opened.reused: opened.sharedConn else: 0'u64),
      module: opened.provider,
      legPath: opened.legPath,
      hasLegFd: (if opened.reused: false else: opened.hasLegFd),
      legFd: (if opened.reused: cint(-1) else: opened.legFd),
      localTicket: opened.localTicket,
      accessBytes: opened.accessBytes,
      expiresAt: opened.expiresAt,
      sessionExpiresAt: opened.sessionExpiresAt,
      sessionValidForMs: opened.sessionValidForMs,
      payload: schema,
      remoteUseTarget: opened.remoteUseTarget,
      remoteUseBinding: opened.remoteUseBinding,
      remoteUseIssuedAt: opened.remoteUseIssuedAt,
      remoteUseUntil: opened.remoteUseUntil,
      remoteUseGrants: opened.remoteUseGrants,
    )
  )
  if reply.error.isSome:
    if not opened.reused:
      if not reply.legFdAdopted:
        closeOwnLeg(opened)
      r.cancelOpenSession(
        consumer, routeId, opened.run, opened.connId, reply.error.get.code,
        reply.error.get.message,
      )
      r.closeSession(opened)
    return Opt.some(Result[HostedRemoteMaterialize, EngineError].err(reply.error.get))
  if not opened.reused:
    r.bindSessionConn(
      consumer, routeId, opened.run, opened.connId, reply.conn, hosted = true
    )
  Opt.some(
    Result[HostedRemoteMaterialize, EngineError].ok(
      HostedRemoteMaterialize(
        conn: reply.conn,
        sharedConn: (if opened.reused: opened.sharedConn else: 0'u64),
        uid: reply.uid,
        module: reply.module,
        path: opened.legPath,
        ticket: opened.localTicket,
      )
    )
  )

proc hookBindingTarget(
    binding: ptr LogosRuntimeControlBinding
): string {.nimcall, gcsafe, raises: [].} =
  let st = remoteStateOf(binding)
  if st == nil:
    ""
  else:
    $st.targetRuntime

proc hookEndFacadeRoutes(
    src: pointer, provider: string
): seq[tuple[consumer, route: string]] {.nimcall, gcsafe, raises: [].} =
  cast[RemoteSrc](src).endFacadeRoutes(provider)

proc hookAuthorityChanged(src: pointer) {.nimcall, gcsafe, raises: [].} =
  cast[RemoteSrc](src).authorityChanged()

proc hookRevokeRoute(
    src: pointer, consumer, routeId: string
) {.nimcall, gcsafe, raises: [].} =
  cast[RemoteSrc](src).revokeRoute(consumer, routeId)

proc hookLinkClosed(
    src: pointer, consumer, routeId: string, conn: uint64, closeRemote: bool
) {.nimcall, gcsafe, raises: [].} =
  cast[RemoteSrc](src).notifyLinkClosed(consumer, routeId, conn, closeRemote)

proc hookResolveFacades(
    src: pointer, work: FacadeEstablishWork
): FacadeResolveResult {.nimcall, gcsafe, raises: [].} =
  cast[RemoteSrc](src).resolveFacades(work)

proc makeRemoteSrcHooks*(): RemoteSrcHooks =
  RemoteSrcHooks(
    onBeginStop: hookBeginStop,
    onEndAttempt: hookEndAttempt,
    authorityChanged: hookAuthorityChanged,
    revokeRoute: hookRevokeRoute,
    linkClosed: hookLinkClosed,
    hasRoute: hookHasRoute,
    forwardRouteOp: hookForwardRouteOp,
    connectRemote: hookConnectRemote,
    materializeLocal: hookMaterializeLocal,
    materializeHosted: hookMaterializeHosted,
    bindingTarget: hookBindingTarget,
    endFacadeRoutes: hookEndFacadeRoutes,
    resolveFacades: hookResolveFacades,
  )

# What the engine uses ----------------------------------------------------------------

proc newAttemptServices*(e: Engine, instance, attempt: string): ptr AttemptServices =
  ## The Runtime Control binding, publish state and invocation-access state of
  ## one attempt.
  result = createShared(AttemptServices)
  result.engine = e
  result.instance = fixed(instance)
  result.attempt = fixed(attempt)
  result.binding = LogosRuntimeControlBinding(vtable: addr rcVtable, state: result)

proc adoptHost*(s: ptr AttemptServices, h: Host) =
  ## [plan §2.6] The attempt's Module Host; the services keep its reference.
  s.host = h

proc freeAttemptServices*(s: ptr AttemptServices) =
  ## Once the attempt's context is destroyed, or its initialization made none.
  ## A hosted attempt's go with its host, which may still be reaped.
  if s == nil:
    return
  # [SPEC INTERFACE l.1954] No subscription-end report of the binding begins
  # now; a direct binding's report jobs have all ended (`rcHandlers`, and no
  # job before `_MODULE_init` returned), and a hosted binding's ends go to
  # its host with no job (`engine.endRc`).
  s.subEnd.suppress()
  freeContracts(s)
  if s.host != nil:
    let h = cast[Host](s.host)
    s.host = nil
    h.freeWith(s)
    dropHost(h)
  else:
    freeShared(s)

func attemptOf*(s: ptr AttemptServices): string =
  $s.attempt

proc declareContractOp(
    publishUserData: pointer,
    root: ptr ContractRoot,
    schema: ptr UncheckedArray[uint8],
    schemaLen: csize_t,
) {.
    cdecl,
    lcnOwnRuntime: "the realizer calls it on its own thread, before _MODULE_init (I106)"
.} =
  ## [SPEC INTERFACE l.3351; DECISIONS I106] `InitServices.declareContract`:
  ## the realizer, before `_MODULE_init`.
  let s = cast[ptr AttemptServices](publishUserData)
  if s == nil or root == nil or schema == nil:
    return
  s.declareContract(
    Digest(root[]), schema.toOpenArray(0, int(schemaLen) - 1), s.engine.payloadDepth
  )

proc fill*(services: var InitServices, s: ptr AttemptServices) =
  ## [SPEC RUNTIME §7.4 l.1224-1241] The attempt's Runtime Control binding, the
  ## engine's publish callback and invocation access: every attempt gets the
  ## same non-null callback, with its own user data.
  services.runtimeControl = addr s.binding
  services.publish = publishOp
  services.publishUserData = s
  services.invocationAccess = LogosInvocationAccess(state: s, current: currentOp)
  services.declareContract = declareContractOp

func linkOf*(handle: pointer): uint64 =
  ## [I90] Runtime thread: a handle's link; 0 for a direct handle.
  cast[ptr HandleState](handle).conn

proc blobOfHandle*(handle: pointer): ptr SchemaBlob =
  cast[ptr HandleState](handle).blob

proc installEnd*(handle: pointer, handler: LogosRouteEndHandler, userData: pointer) =
  ## Runtime thread: the handle's one terminal observer.
  let h = cast[ptr HandleState](handle)
  withLock h.lock:
    h.handler = handler
    h.userData = userData

proc scheduleEnd*(handle: pointer, code: ErrorCode) =
  ## Runtime thread: the handle's path became terminal and a worker will run
  ## its observer (`runEnd`), which holds a reference until it is done.
  let h = cast[ptr HandleState](handle)
  discard h.refs.fetchAdd(1)
  withLock h.lock:
    h.code = CErrorCode(ord(code))
    h.cb = cbScheduled

proc runEnd*(handle: pointer) =
  ## Worker thread: the terminal callback, once, unless release suppressed it.
  let h = cast[ptr HandleState](handle)
  var run = false
  withLock h.lock:
    if h.cb == cbScheduled:
      h.cb = cbRunning
      h.cbRunner = getThreadId()
      run = true
  if run:
    h.handler(h.code, h.userData)
    withLock h.lock:
      h.cbRunner = 0
      h.cb = cbDone
      broadcast(h.cond)
  dropHandle(h)

when defined(lcnTestHooks):
  proc endKeyForTests*(handle: pointer): pointer =
    ## [DECISIONS G466] Test hook: the terminal callback `runEnd` runs.
    let h = cast[ptr HandleState](handle)
    withLock h.lock:
      result = cast[pointer](h.handler)
