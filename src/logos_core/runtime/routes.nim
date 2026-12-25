## RUNTIME §4.1-§4.3, §7.5, §9.3: direct routes as the Runtime thread keeps
## them.
##
## A route binds one consumer module instance to one selected provider and one
## exact selected contract, with a method and event access scope (§9.3
## `route_record`). This module holds the data and the pure checks; the engine
## orders every change to it on the Runtime thread.
##
## The selected contract is resolved from the provider's validated call
## surface (INTERFACE §2.6), and exposes the methods and events that its own
## document defines, whichever contract it is: a provider's interface is
## selected by a route of its own, never through the contract that implements
## it (RUNTIME l.878; DECISIONS G1425; the same rule as the Transport
## boundary, `transport/boundary.nim`). An access list item is the schema
## subtree root of a method or event declaration under that contract
## (COMMITMENT §9.2 `declarationRoot`); a method list may also hold the root of
## the pinned common schema's well-known `logos.schema` method (RUNTIME §9.3
## l.2926-2930).

{.push raises: [].}

import std/[deques, sets, tables]
import results
import logos_sdk_common/cbor
import logos_sdk_common/commitment
import logos_sdk_common/crypto/blake3
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, names, outcome]
import logos_sdk_common/contracts/rc_types, ./[forwarded, routing]

export rc_types, routing

const MaxRetainedKeys* = 4096
  ## [IMPL] successful route-operation results kept per consumer for
  ## `request_key` replay (§9.3 l.3072-3076); the oldest is dropped first, and
  ## a dropped key is evaluated afresh. An Open Admission consumer has the
  ## smaller limits of `EngineLimits` (`openKeptPerAdmission`, `openKeptTotal`).

type
  SelectedContract* = object
    ## The exact contract one route selects: what it exposes, by name, with
    ## each declaration's subtree root.
    root*: Digest
    module*: string ## the provider's runtime module name
    methods*: Table[string, Digest] ## bare method name -> declaration root
    events*: Table[string, Digest] ## event identifier -> declaration root
    wellKnown*: Table[string, Digest]
      ## the common schema's well-known methods (`schema`) -> declaration root
    sensitive*: Table[string, tuple[request, response: bool]]
      ## [SPEC INTERFACE §1.2.1] bare method name -> the payloads `_sensitive`
      ## marks; only methods with a marked payload

  RouteState* = enum
    ## [SPEC RUNTIME §9.3] `route_state`, the values a direct route takes:
    ## established routes are `ready` at once (§9.3 l.3047-3049).
    rtReady = "ready"
    rtClosed = "closed"
    rtFailed = "failed"
    rtRevoked = "revoked"

  RouteFailureCode* = enum
    ## [SPEC RUNTIME §9.3 l.2424-2442] `route_failure.code`.
    rfAuthorityDenied = "authority-denied"
    rfAuthorityEvaluationFailed = "authority-evaluation-failed"
    rfAuthorityExpired = "authority-expired"
    rfAuthorityRevoked = "authority-revoked"
    rfListenerDisabled = "listener-disabled"
    rfExportDisabled = "export-disabled"
    rfConsumerUnavailable = "consumer-unavailable"
    rfProviderUnavailable = "provider-unavailable"
    rfContractMismatch = "contract-mismatch"
    rfFacadeFailed = "facade-failed"
    rfRemoteUnreachable = "remote-unreachable"
    rfRemoteNotReady = "remote-not-ready"
    rfRemoteStopped = "remote-stopped"
    rfRemoteFailed = "remote-failed"
    rfTransportError = "transport-error"
    rfRouteTimeout = "route-timeout"
    rfOther = "other"

  RouteReauth* = enum
    ## [S8b-2 interim (TF-33), I85] Where a Capability Authority route stands
    ## after its decision was invalidated (CA l.895-899, l.931-936): it stays
    ## `ready` and is unusable for protected operations until a new
    ## `renew-route` decision allows it again (CAP-0174).
    raNone ## usable under its decision
    raNeeded ## invalidated by binding loss: re-authorized at its next use
    raQueued ## waiting for a re-authorization slot
    raPending ## a re-authorization is being evaluated
    raFailed ## the last one failed: unusable, tried again at its next use

  Pin* = object ## One unreleased handle of a route.
    handle*: pointer
    attempt*: string ## the execution attempt that materialized it

  Route* = ref object ## One route, owned by the Runtime thread.
    id*: string
    consumer*: string ## the consumer module instance
    provider*: string ## the selected provider record
    providerInstance*: string ## the local module instance behind it
    selected*: SelectedContract
    access*: LogosNSRuntimeControlRouteAccess ## as requested and validated
    state*: RouteState
    failure*: Opt[RouteFailureCode]
    endCode*: ErrorCode
      ## [SPEC RUNTIME §7.5] what a new operation through one of its handles
      ## gets once it is terminal: NOT_AUTHORISED for withdrawn or expired
      ## authority, otherwise NOT_READY; the first cause is kept
    decisionId*: string ## the provider-access decision (§9.3 `decision_id`)
    expiresAt*: Opt[uint64]
      ## [SPEC RUNTIME l.3060-3070; I85] a Capability Authority route allow's
      ## `valid_until`, wall-clock milliseconds; none under internal policy
    monoDeadline*: Opt[int64]
      ## [RUN-0939] the engine clock's monotonic nanoseconds at which it
      ## expires, fixed when `expiresAt` was set
    grants*: seq[string] ## the grants its decision used
    authority*: bool ## its decision came from the Capability Authority
    reauth*: RouteReauth
    reauthTry*: int ## advanced each time a re-authorization begins
    handles*: seq[pointer] ## handles observing its end (`observe_end`)
    calls*: seq[pointer] ## the tickets of calls admitted through it
    subs*: seq[pointer]
      ## the subscriptions of its unreleased handles, active or not, in
      ## creation order (INTERFACE §2.5); `events.nim` keeps their state
    nextSub*: uint64 ## the last subscription id issued on it
    pins*: seq[Pin]
      ## its unreleased handles; one whose attempt's context is destroyed no
      ## longer counts (INTERFACE l.1960-1962)
    pending*: int ## asynchronous calls submitted through it and still recorded
    mode*: RouteMode
      ## [IMPL-DECISION G254; I90] fixed at establishment; renewal keeps
      ## it (RUNTIME l.879)
    consumerAttempt*: string
      ## [I90] the consumer attempt that established it: served calls are
      ## admitted against it, there being no handle (plan §2.5)
    endpoint*: Opt[uint64] ## [G257] a transported route's served endpoint
    answer*: seq[byte]
      ## [G394; synthesis §3] when it selects an earlier contract: that
      ## contract's `logos.schema_response`, built at establishment and held
      ## here, never kept by the provider per entry; empty otherwise
    sessions*: seq[uint64] ## [I90] its sessions at that endpoint, by `ConnId`
    listener*: seq[byte]
      ## [G414] a remote-transport route's listener, as its address's bytes:
      ## the one its descriptor names; empty for any other route
    openAdmissionToken*: string
      ## [SPEC RUNTIME §9.3.9] non-empty for a target-side route established
      ## under an Open Admission Control association (`"remote-N"`)
    srcRev*: uint64
      ## Of a source-side remote route (`st.srcRoutes`): the state of it that
      ## `expiresAt` is of (`Request.routeRev`)
    srcTarget*: string
      ## Of a source-side remote route: the Runtime that owns it, and whether it
      ## is under Open Admission (`updateRemoteEnrolled`)
    srcOpen*: bool
    remoteUseTarget*: string
      ## [SPEC RUNTIME §9.3.8] For a source-side remote route (`st.srcRoutes`),
      ## the target Runtime id governed by ongoing `remote_use_scope`.
    remoteUseBinding*: seq[byte]
      ## [SPEC CA §3.7; RUNTIME §9.3.8] Exact deterministic-CBOR
      ## `remote_binding_input` for ongoing `remote_use_scope` verification: that
      ## of its invocation address.
    remoteUseControl*: seq[byte]
      ## [SPEC CA §3.7 l.488; G1379] As `remoteUseBinding`, of the Runtime Control
      ## address the route was returned through last. What the fields below say
      ## of one decision holds for both addresses together (`together`).
    remoteUseIssuedAt*: uint64
    remoteUseUntil*: Opt[uint64]
      ## [SPEC RUNTIME §9.3.8] The current `remote_use_scope` decision's validity.
    remoteUseMono*: Opt[int64]
      ## [SPEC RUNTIME §9.3.8; Owner A4] Monotonic nanoseconds deadline for the
      ## current `remote_use_scope` decision's `valid_until`.
    remoteUseRenewMono*: Opt[int64]
      ## Proactive re-evaluation deadline before `remoteUseMono`.
    remoteUseExpired*: bool
      ## True once `remoteUseMono` elapsed without a replacement allow.
    remoteUseHurried*: bool
      ## [IMPL; G1368] The latest evaluation was asked ahead of `remoteUseMono` and
      ## given less than the evaluation deadline: it is not the route's last.
    signerEnded*: bool
      ## [IMPL-DECISION G1350] The trust in its consumer's signer ended, and no
      ## `remote_use_scope` allow came since: a failed evaluation ends it.
    droppable*: bool ## ended and reachable through nothing: its record may be dropped
    dropped*: bool ## [IMPL] dropped: its id is unknown from then on

  Kept* = object
    ## [IMPL; G1355] What is kept for each consumer after its use, as names, the
    ## oldest first: replay answers by `request_key`, ended routes by id. An
    ## Open Admission consumer is new on every connection, so all of them
    ## together have a limit too (RUNTIME §9.3.9.2 l.2990).
    names: Table[string, Deque[string]]
    anonymous: int ## those of Open Admission consumers

  KeyEntry = object
    operation: string
    request: Digest ## of the request, which its sender may have made as long as a frame
    response: seq[byte]

  RequestKeys* = object
    ## [SPEC RUNTIME §9.3 l.3355-3366] `request_key` values, scoped to the
    ## verified consumer reference (this Runtime instance is the only one here).
    entries: Table[(string, string), KeyEntry]
    order: Kept

# The selected contract -------------------------------------------------------------

func wellKnownRoots*(ctx: SchemaContext): Table[string, Digest] =
  ## [SPEC INTERFACE §1.4; RUNTIME §9.3 l.2927-2928] The pinned common schema's
  ## well-known methods by bare name, with their declaration roots.
  for (name, kind, _) in ctx.common:
    if kind == dkMethod:
      let d = ctx.commonModel.find(name)
      if d.isSome:
        result[bareMethodName(name, ctx.commonModel.namespace)] =
          declarationRoot(ctx.commonModel, d.get)

func forgetNames*(s: var SelectedContract) =
  ## [IMPL; G1370] The contract of a stranger's route that ended: its root and
  ## its module stay, for observation.
  reset(s.methods)
  reset(s.events)
  reset(s.wellKnown)
  reset(s.sensitive)

func heldNames*(s: SelectedContract): int =
  s.methods.len + s.events.len + s.wellKnown.len + s.sensitive.len

func addContract(s: var SelectedContract, c: Contract) =
  for m in c.model.methods:
    let bare = bareMethodName(m.name, c.model.namespace)
    s.methods[bare] = declarationRoot(c.model, m)
    if m.sensitiveRequest or m.sensitiveResponse:
      s.sensitive[bare] = (m.sensitiveRequest, m.sensitiveResponse)
  for e in c.model.events:
    s.events[e.name] = declarationRoot(c.model, e)

func selectContract*(
    b: ModuleBinding, root: Digest, ctx: SchemaContext
): Opt[SelectedContract] =
  ## [SPEC RUNTIME §4.2, §9.3 l.2846-2848] The contract `root` selects on a
  ## provider with the validated binding `b`: its primary concrete contract,
  ## one implemented interface or one earlier contract it extends, else none.
  ## [SPEC RUNTIME l.411-420, l.878-886; IMPL-DECISION G1425] Only that
  ## contract's own methods and events: every decision about the route is asked
  ## under its root, so an interface's would pass by the rules on the interface.
  var s = SelectedContract(root: root, module: b.module, wellKnown: wellKnownRoots(ctx))
  if b.primary.isSome and b.primary.get.root == root:
    s.addContract(b.primary.get)
    return Opt.some(s)
  for i in b.interfaces:
    if i.root == root:
      s.addContract(i)
      return Opt.some(s)
  for e in b.extends:
    if e.root == root:
      # [SPEC RUNTIME §8 l.1347; INTERFACE §1.2 l.202; G1425] The same for an
      # earlier contract.
      s.addContract(e)
      return Opt.some(s)
  Opt.none(SelectedContract)

func selectContractFromSet*(
    set: ContractSet, root: Digest, module: string, ctx: SchemaContext
): SelectedContract =
  ## [G416] Builds a `SelectedContract` from the validated `logos.schema_response`
  ## of a remote route's materialization input: the selected contract is the
  ## set's primary, and the interfaces in it are no part of the route (G1425).
  result = SelectedContract(root: root, module: module, wellKnown: wellKnownRoots(ctx))
  result.addContract(set.primary)

func declaringInterface*(
    b: ModuleBinding, selected: Digest, name: string, event = false
): Opt[Digest] =
  ## [IMPL-DECISION G1425] The interface that declares the method (its bare name)
  ## or the event `name`, among those that the contract `selected` of the
  ## provider implements; none when `selected` is an interface itself.
  var c = b.primary
  if c.isNone or c.get.root != selected:
    c = Opt.none(Contract)
    for e in b.extends:
      if e.root == selected:
        c = Opt.some(e)
  if c.isNone:
    return Opt.none(Digest)
  for i in b.interfacesOf(c.get):
    if event:
      for e in i.model.events:
        if e.name == name:
          return Opt.some(i.root)
    else:
      for m in i.model.methods:
        if bareMethodName(m.name, i.model.namespace) == name:
          return Opt.some(i.root)
  Opt.none(Digest)

func methodRoot*(s: SelectedContract, bare: string): Opt[Digest] =
  ## The declaration root of a method the contract exposes, or of a
  ## well-known method.
  if bare in s.methods:
    return Opt.some(s.methods.getOrDefault(bare))
  if bare in s.wellKnown:
    return Opt.some(s.wellKnown.getOrDefault(bare))
  Opt.none(Digest)

func marked*(s: SelectedContract, bare: string): tuple[request, response: bool] =
  ## [SPEC INTERFACE §1.2.1] Which payloads of method `bare` are marked.
  s.sensitive.getOrDefault(bare)

func isWellKnown*(s: SelectedContract, bare: string): bool =
  bare notin s.methods and bare in s.wellKnown

func eventRoot*(s: SelectedContract, eventId: string): Opt[Digest] =
  ## The declaration root of an event the contract exposes.
  if eventId in s.events:
    return Opt.some(s.events.getOrDefault(eventId))
  Opt.none(Digest)

# Access scope ----------------------------------------------------------------------

func toDigest*(b: openArray[byte]): Opt[Digest] =
  if b.len != DigestLen:
    return Opt.none(Digest)
  var d: Digest
  for i, x in b:
    d[i] = x
  Opt.some(d)

func ascending(list: seq[seq[byte]]): bool =
  ## Strictly ascending by each item's Logos deterministic-CBOR bytes.
  for i in 1 ..< list.len:
    if cmpBytes(encodeCbor(cbor(list[i - 1])), encodeCbor(cbor(list[i]))) >= 0:
      return false
  true

func checkAccessOrder*(a: LogosNSRuntimeControlRouteAccess): Result[void, string] =
  ## [SPEC RUNTIME §9.3 l.2932-2933] Every present list strictly ascending,
  ## without duplicates; nothing is sorted or deduplicated for the caller.
  for (name, list) in [
    ("methods", a.methods),
    ("publish_events", a.publish_events),
    ("subscribe_events", a.subscribe_events),
  ]:
    if list.isSome and not ascending(list.get):
      return err("route_access." & name & " is not strictly ascending")
  ok()

func checkAccessRoots*(
    a: LogosNSRuntimeControlRouteAccess, s: SelectedContract
): Result[void, string] =
  ## [SPEC RUNTIME §4.3, §9.3 l.2929-2930] Every listed root is a declaration
  ## of the selected contract (a method list may also hold a well-known
  ## method's root).
  var methodRoots, eventRoots: HashSet[Digest]
  for r in s.methods.values:
    methodRoots.incl(r)
  for r in s.wellKnown.values:
    methodRoots.incl(r)
  for r in s.events.values:
    eventRoots.incl(r)
  if a.methods.isSome:
    for item in a.methods.get:
      let d = toDigest(item)
      if d.isNone or d.get notin methodRoots:
        return err("a method root is not a method of the selected contract")
  for list in [a.publish_events, a.subscribe_events]:
    if list.isSome:
      for item in list.get:
        let d = toDigest(item)
        if d.isNone or d.get notin eventRoots:
          return err("an event root is not an event of the selected contract")
  ok()

func allowsMethod*(r: Route, bare: string): bool =
  ## [SPEC RUNTIME §9.3 l.2935-2937] An absent list permits every method of the
  ## selected contract and the well-known `logos.schema`; an empty one none.
  let root = r.selected.methodRoot(bare)
  if root.isNone:
    return false
  if r.access.methods.isNone:
    return true
  for item in r.access.methods.get:
    if toDigest(item) == root:
      return true
  false

func listed(list: Opt[seq[seq[byte]]], root: Digest): bool =
  if list.isNone:
    return true
  for item in list.get:
    if toDigest(item) == Opt.some(root):
      return true
  false

func allowsPublish*(r: Route, eventId: string): bool =
  ## [SPEC RUNTIME §9.3 l.2923-2925] `publish_events` restricts what the
  ## provider may deliver on the route: absent permits every event of the
  ## selected contract, empty none.
  let root = r.selected.eventRoot(eventId)
  root.isSome and listed(r.access.publish_events, root.get)

func allowsSubscribe*(r: Route, eventId: string): bool =
  ## [SPEC RUNTIME §9.3 l.2935-2938] `subscribe_events` restricts what the
  ## consumer may subscribe to and receive.
  let root = r.selected.eventRoot(eventId)
  root.isSome and listed(r.access.subscribe_events, root.get)

# Route state -----------------------------------------------------------------------

func isTerminal*(r: Route): bool =
  r.state != rtReady

func reachable*(r: Route): bool =
  ## [SPEC RUNTIME §7.5 l.1266] Whether something can still reach the record
  ## by its route: an unreleased handle, a handle observing its end, an
  ## admitted call, or a submitted call. A handle's subscriptions go with it.
  ##
  ## [IMPL; G1370] `settle` (engine.nim) drops a stranger's method and event names
  ## once this is false. An operation looks for its name before it asks whether the
  ## route has ended, so whatever may still start one for a stranger is counted
  ## here: otherwise it is told METHOD_NOT_FOUND, not the route's end. A call that
  ## a module has prepared and not submitted is not counted: its route keeps the
  ## names.
  r.pins.len > 0 or r.handles.len > 0 or r.calls.len > 0 or r.pending > 0 or
    r.sessions.len > 0

func terminate*(r: Route, state: RouteState, failure: Opt[RouteFailureCode]) =
  ## [SPEC RUNTIME §7.5, §9.3 l.3122-3123] The route takes no new calls. Only
  ## the first terminal transition counts.
  if r.isTerminal:
    return
  r.state = state
  r.failure = failure
  r.endCode =
    if state == rtRevoked or (
      failure.isSome and
      failure.get in {
        rfAuthorityDenied, rfAuthorityEvaluationFailed, rfAuthorityExpired,
        rfAuthorityRevoked,
      }
    ): ecNotAuthorised else: ecNotReady

func routeState*(s: RouteState): LogosNSRuntimeControlRouteState =
  LogosNSRuntimeControlRouteState(
    kind:
      case s
      of rtReady: LogosNSRuntimeControlRouteStateKind.Ready
      of rtClosed: LogosNSRuntimeControlRouteStateKind.Closed
      of rtFailed: LogosNSRuntimeControlRouteStateKind.Failed
      of rtRevoked: LogosNSRuntimeControlRouteStateKind.Revoked
  )

func schemaCommitmentOf*(root: Digest): SchemaCommitment =
  SchemaCommitment(schema_root: @root)

func record*(r: Route, runtimeId: string): LogosNSRuntimeControlRouteRecord =
  ## [SPEC RUNTIME §9.3] The route as Runtime Control exposes it. A direct
  ## route never carries `invocation` (l.3329). Internal policy has no
  ## validity end, so no `expires_at` (l.2893-2895); a Capability Authority
  ## route carries its allow's `valid_until` (l.3060-3070; RUN-0938). [G414]
  ## A remote route always has one (l.2895), its decision's or the fixed one
  ## (`remoteroutes.RemoteRouteValidityMs`).
  let consumerVal =
    if r.consumer.isAdmissionConsumer:
      let ap = admissionConsumerParts(r.consumer)
      LogosNSRuntimeConsumerReference(
        kind: LogosNSRuntimeConsumerReferenceKind.logos_NS_runtime_Admission_reference,
        arm_logos_NS_runtime_Admission_reference: LogosNSRuntimeAdmissionReference(
          target_runtime: ap.targetRuntime, admission_id: ap.admissionId
        ),
      )
    else:
      LogosNSRuntimeConsumerReference(
        kind:
          LogosNSRuntimeConsumerReferenceKind.logos_NS_runtime_Module_instance_address,
        arm_logos_NS_runtime_Module_instance_address: LogosNSRuntimeModuleInstanceAddress(
          runtime_instance_id: consumerParts(runtimeId, r.consumer).runtime,
          module_instance_id: consumerParts(runtimeId, r.consumer).instance,
        ),
      )
  result = LogosNSRuntimeControlRouteRecord(
    route: r.id,
    consumer: consumerVal,
    target_provider: LogosNSRuntimeModuleProviderAddress(
      provider: r.provider, runtime_instance_id: Opt.some(runtimeId)
    ),
    module: r.selected.module,
    instance: Opt.some(r.providerInstance),
    expected_contract: Opt.some(schemaCommitmentOf(r.selected.root)),
    access: r.access,
    state: routeState(r.state),
  )
  if r.decisionId.len > 0:
    result.decision_id = Opt.some(r.decisionId)
  result.expires_at = r.expiresAt
  if r.state in {rtFailed, rtRevoked} and r.failure.isSome:
    # [SPEC RUNTIME §9.3 l.2444, l.2448] `failed` and `revoked` carry
    # `failure`; an explicit closure has none.
    result.failure = Opt.some(LogosNSRuntimeControlRouteFailure(code: $r.failure.get))

# What is kept per consumer ---------------------------------------------------------

func len*(k: Kept, consumer: string): int =
  k.names.getOrDefault(consumer).len

func anonymous*(k: Kept): int =
  ## What is kept for all Open Admission consumers together.
  k.anonymous

proc dropOldest(k: var Kept, consumer: string): Opt[string] =
  var emptied = false
  k.names.withValue(consumer, q):
    if q[].len > 0:
      result = Opt.some(q[].popFirst())
      if consumer.isAdmissionConsumer:
        dec k.anonymous
    emptied = q[].len == 0
  if emptied:
    k.names.del(consumer)

func anonymousWithMost(k: Kept): string =
  var most = 0
  for c, q in k.names:
    if q.len > most and c.isAdmissionConsumer:
      most = q.len
      result = c

proc keep*(
    k: var Kept, consumer, name: string, each: int, anonymousTotal = high(int)
): seq[(string, string)] =
  ## [IMPL; G1355] `name` becomes `consumer`'s newest. Returns what is no longer kept,
  ## with its consumer: that consumer's oldest past `each`, `name` itself when
  ## `each` is 0; and past `anonymousTotal`, of the Open Admission consumers,
  ## the oldest of the one that has the most, so one that fills the total
  ## loses its own first.
  k.names.mgetOrPut(consumer, initDeque[string]()).addLast(name)
  if consumer.isAdmissionConsumer:
    inc k.anonymous
  while k.len(consumer) > max(each, 0):
    result.add((consumer, k.dropOldest(consumer).get))
  while k.anonymous > max(anonymousTotal, 0):
    let c = k.anonymousWithMost
    result.add((c, k.dropOldest(c).get))

proc forget*(k: var Kept, consumer: string): seq[string] =
  ## Nothing is kept for `consumer` any more; returns what was.
  while k.len(consumer) > 0:
    result.add(k.dropOldest(consumer).get)

# request_key replay ----------------------------------------------------------------

func replay*(
    k: RequestKeys, consumer, key, operation: string, request: openArray[byte]
): Result[Opt[seq[byte]], string] =
  ## [SPEC RUNTIME §9.3 l.3072-3079, l.1807] The retained result for a reused
  ## key and the same request; an error for a reused key with other fields or
  ## another operation; none for a key with no retained result.
  let e = k.entries.getOrDefault((consumer, key))
  if e.operation.len == 0:
    return ok(Opt.none(seq[byte]))
  if e.operation != operation or e.request != blake3(request):
    return err("the request_key was used for a different request")
  ok(Opt.some(e.response))

proc retain*(
    k: var RequestKeys,
    consumer, key, operation: string,
    request, response: seq[byte],
    each = MaxRetainedKeys,
    anonymousTotal = high(int),
) =
  ## Keeps a successful result for replay, within `Kept.keep`'s limits.
  let known = (consumer, key) in k.entries
  k.entries[(consumer, key)] =
    KeyEntry(operation: operation, request: blake3(request), response: response)
  if not known:
    for gone in k.order.keep(consumer, key, each, anonymousTotal):
      k.entries.del(gone)

proc forget*(k: var RequestKeys, consumer: string) =
  ## [SPEC RUNTIME l.3356] An admission ended: its consumer cannot come back, a
  ## fresh admission having a distinct replay scope.
  for key in k.order.forget(consumer):
    k.entries.del((consumer, key))

func len*(k: RequestKeys, consumer: string): int =
  k.order.len(consumer)

func anonymous*(k: RequestKeys): int =
  k.order.anonymous
