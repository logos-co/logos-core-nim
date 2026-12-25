## The reference orchestration module's preparation service (DECISIONS
## G562-G565; RUNTIME l.3738-3740): the methods a deployment names to be called
## before a stop and before a shutdown, their checks, the order of a phase, and
## one call over a route.
##
## - **Entries** (`Preparation`) are deployment input. Nothing in a contract
##   marks a preparation method (RUNTIME l.3739), so the orchestrator learns one
##   only from them. The requester passes them with each request (P7,
##   `orchestration.nim`); the module's own configuration does not hold them,
##   so its schema, and every retained store's binding of it, stays as it was.
## - **Checks** (`validatePreparations`): exactly one of `module` and
##   `instance`, each named at most once, the instance's entry winning over its
##   module's (`entryFor`); a request that decodes as one deterministic CBOR
##   value; an `undo` whose method differs from the preparation's; deadlines of
##   1 to 600000 ms; the Module Loader refused (policy rule 1). The
##   orchestrator's own instance is never prepared: the worker leaves it out.
## - **The order** (`Schedule`): a pure function of outcomes. A member starts
##   once every member it waits for has an outcome; edges through instances
##   that are not members are followed through, so an instance with no
##   preparation passes at once.
## - **One call** (`openPreparation`, `prepareRouteCall`, `closePreparation`),
##   on the worker thread: the instance's record (`list_modules`), its
##   provider's surface (`describe_provider`) projected to the selected
##   contract (IF l.3905), a route with exactly that method's access, its
##   materialization, one asynchronous call with the entry's deadline, then the
##   call and handle released and the route closed. Nothing is kept between
##   requests: a preparation is rare [IMPL].
## - **Payloads** (plan §3.7): the request is configuration the deployment
##   wrote; the response is released unread and never logged; a method whose
##   payloads are marked is refused, since a marked payload obliges every
##   holder to erase its copies (INTERFACE §1.4.1).
##
## A route's end needs no `observe_end` registration here: one call uses each
## handle, and the call's own completion reports the end (INTERFACE l.1442-1443).

{.push raises: [], gcsafe.}

import std/[algorithm, sets, strutils, sysrand, tables]
import results
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/cbor
import logos_sdk_common/commitment
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, provider, surface]
import logos_sdk/kit/rcclient
import ../loader/contract

export results

const
  MaxPreparations* = 4096 ## [IMPL] entries in one request
  MaxPrepModuleBytes* = 64
  MaxPrepInstanceBytes* = 128
  MaxPrepMethodBytes* = 128
  MaxPrepRequestBytes* = 65536
  MaxPrepDeadlineMs* = 600_000'i64
  DefaultPrepareGraceMs* = 30_000'i64
    ## [IMPL-DECISION G563] the bound of a shutdown's preparation phase
  MaxPrepareGraceMs* = 600_000'i64
  QuiesceLimitMs* = 60_000'i64
    ## [IMPL-DECISION G563] quiescing ends this long after a phase's report
  HandoffMs* = 1_000'i64
    ## [IMPL-DECISION G565] what a request's caller waits beyond its bound
  MaxPrepInFlight* = 16 ## [IMPL] preparation calls at once, apart from lifecycle calls
  PrepKeyPrefix* = "lprep-" ## [IMPL] `request_key`: this and 32 hex digits
  MarkedText* =
    "the method's payloads are marked, and a preparation request is deployment configuration"

type
  PreparationUndo* = object ## [IMPL-DECISION G564] what undoes a preparation
    methodName*: string ## the bare method name
    request*: seq[byte] ## deterministic CBOR; empty: the empty map
    deadlineMs*: int64

  Preparation* = object ## [IMPL-DECISION G562] one deployment entry
    module*: string ## every instance of this module; or
    instance*: string ## this instance, whose entry wins over its module's
    methodName*: string ## the bare method name
    contract*: seq[byte] ## a 32-byte schema root; empty: the primary contract
    request*: seq[byte] ## deterministic CBOR; empty: the empty map
    deadlineMs*: int64 ## the call's own deadline
    undo*: Opt[PreparationUndo]

  PreparationOutcomeKind* = enum
    poPrepared = "prepared" ## the method answered OK
    poFailed = "failed" ## refused, invalid, failed, or a grant missing
    poTimedOut = "timed-out" ## cancelled at its deadline or at the bound
    poNotReady = "not-ready" ## the instance was not `ready`: no call
    poNotApplicable = "not-applicable" ## nothing is configured, or nothing to undo

  PreparationOutcome* = object
    instance*, methodName*: string
    kind*: PreparationOutcomeKind
    code*: ErrorCode ## for `poFailed`
    note*: string ## why, when the code alone does not say
    elapsedMs*: int64

  PreparationReport* = object
    available*: bool
      ## false: no operational reference orchestrator answered for that Runtime
    outcomes*: seq[PreparationOutcome]

# Checks ---------------------------------------------------------------------------------

func entryName*(e: Preparation): string =
  if e.instance.len > 0:
    "instance " & e.instance
  else:
    "module " & e.module

proc checkRequest(b: openArray[byte], what: string): Result[void, string] =
  if b.len == 0:
    return ok()
  if b.len > MaxPrepRequestBytes:
    return err(what & " is longer than 65536 bytes")
  let v = decodeCbor(b)
  if v.isErr:
    return err(what & " is not one deterministic CBOR value")
  ok()

proc checkMethod(name, what: string): Result[void, string] =
  if name.len < 1 or name.len > MaxPrepMethodBytes:
    return err(what & " must be 1 to 128 bytes")
  ok()

proc checkDeadline(ms: int64, what: string): Result[void, string] =
  if ms < 1 or ms > MaxPrepDeadlineMs:
    return err(what & " must be 1 to 600000 milliseconds")
  ok()

proc validatePreparations*(entries: openArray[Preparation]): Result[void, string] =
  ## [IMPL-DECISION G562] The checks a requester's entries pass; the first
  ## rule they break otherwise.
  if entries.len > MaxPreparations:
    return err("preparations has more than 4096 entries")
  var modules = initHashSet[string]()
  var instances = initHashSet[string]()
  for e in entries:
    let hasModule = e.module.len > 0
    let hasInstance = e.instance.len > 0
    if hasModule == hasInstance:
      return err("a preparation names exactly one of module and instance")
    if hasModule:
      if e.module.len > MaxPrepModuleBytes:
        return err("a preparation's module must be 1 to 64 bytes")
      if modules.containsOrIncl(e.module):
        return err("preparations name module " & e.module & " twice")
      if e.module == LoaderModuleName:
        return err("preparations name the reserved Module Loader")
    else:
      if e.instance.len > MaxPrepInstanceBytes:
        return err("a preparation's instance must be 1 to 128 bytes")
      if instances.containsOrIncl(e.instance):
        return err("preparations name instance " & e.instance & " twice")
      if e.instance == LoaderInstanceId:
        return err("preparations name the reserved Module Loader")
    let who = "the preparation of " & e.entryName
    ?checkMethod(e.methodName, who & ": method")
    if e.contract.len != 0 and e.contract.len != DigestLen:
      return err(who & ": contract must be a 32-byte schema root")
    ?checkRequest(e.request, who & ": request")
    ?checkDeadline(e.deadlineMs, who & ": deadline_ms")
    if e.undo.isSome:
      let u = e.undo.get
      ?checkMethod(u.methodName, who & ": undo method")
      if u.methodName == e.methodName:
        return err(who & ": undo names the preparation's own method")
      ?checkRequest(u.request, who & ": undo request")
      ?checkDeadline(u.deadlineMs, who & ": undo deadline_ms")
  ok()

proc validatePrepareGrace*(ms: int64): Result[void, string] =
  if ms < 1 or ms > MaxPrepareGraceMs:
    return err("prepare_grace_ms must be 1 to 600000 milliseconds")
  ok()

func entryFor*(
    entries: openArray[Preparation], module, instance: string
): Opt[Preparation] =
  ## [IMPL-DECISION G562] The instance's entry, else its module's.
  var byModule = Opt.none(Preparation)
  for e in entries:
    if e.instance.len > 0 and e.instance == instance:
      return Opt.some(e)
    if e.module.len > 0 and e.module == module and byModule.isNone:
      byModule = Opt.some(e)
  byModule

func requestBytes*(b: seq[byte]): seq[byte] =
  ## An absent request is the empty map.
  if b.len == 0:
    @[0xA0'u8]
  else:
    b

# Handing a request to the worker ---------------------------------------------------------
#
# Nothing the garbage collector owns crosses threads: a request's entries and a
# phase's outcomes travel as bytes in shared memory, in this private layout.

proc putInt*(b: var seq[byte], x: int64) =
  for i in 0 ..< 8:
    b.add(byte((uint64(x) shr (8 * i)) and 0xff))

proc putBytes*(b: var seq[byte], x: openArray[byte]) =
  b.putInt(int64(x.len))
  b.add(x)

proc putText*(b: var seq[byte], s: string) =
  b.putBytes(s.toOpenArrayByte(0, s.high))

type Reader* = object
  data: seq[byte]
  pos: int

func reader*(data: seq[byte]): Reader =
  Reader(data: data)

proc getInt*(r: var Reader): Result[int64, string] =
  if r.pos + 8 > r.data.len:
    return err("truncated")
  var x = 0'u64
  for i in 0 ..< 8:
    x = x or (uint64(r.data[r.pos + i]) shl (8 * i))
  r.pos += 8
  ok(cast[int64](x))

proc getBytes*(r: var Reader): Result[seq[byte], string] =
  let n = ?r.getInt()
  if n < 0 or r.pos + int(n) > r.data.len:
    return err("truncated")
  result = ok(r.data[r.pos ..< r.pos + int(n)])
  r.pos += int(n)

proc getText*(r: var Reader): Result[string, string] =
  let b = ?r.getBytes()
  var s = newString(b.len)
  for i, x in b:
    s[i] = char(x)
  ok(s)

func atEnd*(r: Reader): bool =
  r.pos == r.data.len

proc packPreparations*(b: var seq[byte], entries: openArray[Preparation]) =
  b.putInt(int64(entries.len))
  for e in entries:
    b.putText(e.module)
    b.putText(e.instance)
    b.putText(e.methodName)
    b.putBytes(e.contract)
    b.putBytes(e.request)
    b.putInt(e.deadlineMs)
    if e.undo.isSome:
      b.putInt(1)
      b.putText(e.undo.get.methodName)
      b.putBytes(e.undo.get.request)
      b.putInt(e.undo.get.deadlineMs)
    else:
      b.putInt(0)

proc unpackPreparations*(r: var Reader): Result[seq[Preparation], string] =
  let n = ?r.getInt()
  if n < 0 or n > MaxPreparations:
    return err("too many entries")
  var s: seq[Preparation]
  for _ in 0 ..< n:
    let module = ?r.getText()
    let instance = ?r.getText()
    let methodName = ?r.getText()
    let contract = ?r.getBytes()
    let request = ?r.getBytes()
    let deadlineMs = ?r.getInt()
    var e = Preparation(
      module: module,
      instance: instance,
      methodName: methodName,
      contract: contract,
      request: request,
      deadlineMs: deadlineMs,
    )
    if (?r.getInt()) == 1:
      let undoMethod = ?r.getText()
      let undoRequest = ?r.getBytes()
      let undoDeadline = ?r.getInt()
      e.undo = Opt.some(
        PreparationUndo(
          methodName: undoMethod, request: undoRequest, deadlineMs: undoDeadline
        )
      )
    s.add(e)
  ok(s)

proc packOutcomes*(b: var seq[byte], outcomes: openArray[PreparationOutcome]) =
  b.putInt(int64(outcomes.len))
  for o in outcomes:
    b.putText(o.instance)
    b.putText(o.methodName)
    b.putInt(int64(ord(o.kind)))
    b.putInt(int64(ord(o.code)))
    b.putText(o.note)
    b.putInt(o.elapsedMs)

proc unpackOutcomes*(r: var Reader): Result[seq[PreparationOutcome], string] =
  let n = ?r.getInt()
  if n < 0 or n > 1_000_000:
    return err("too many outcomes")
  var s: seq[PreparationOutcome]
  for _ in 0 ..< n:
    let instance = ?r.getText()
    let methodName = ?r.getText()
    let k = ?r.getInt()
    let c = ?r.getInt()
    if k < int64(ord(low(PreparationOutcomeKind))) or
        k > int64(ord(high(PreparationOutcomeKind))):
      return err("an unknown outcome")
    let code = errorCode(c).valueOr:
      return err("an unknown code")
    let note = ?r.getText()
    let elapsedMs = ?r.getInt()
    s.add(
      PreparationOutcome(
        instance: instance,
        methodName: methodName,
        kind: PreparationOutcomeKind(k),
        code: code,
        note: note,
        elapsedMs: elapsedMs,
      )
    )
  ok(s)

proc packReport*(
    planned: openArray[(string, string)], outcomes: openArray[PreparationOutcome]
): seq[byte] =
  ## What a request's callers read: the members planned (instance and method)
  ## and the outcomes settled so far. A planned member with no outcome when its
  ## caller's bound passes is `timed-out`.
  result.putInt(int64(planned.len))
  for (instance, methodName) in planned:
    result.putText(instance)
    result.putText(methodName)
  result.packOutcomes(outcomes)

proc unpackReport*(
    data: seq[byte]
): Result[(seq[(string, string)], seq[PreparationOutcome]), string] =
  var r = reader(data)
  let n = ?r.getInt()
  if n < 0 or n > 1_000_000:
    return err("too many members")
  var planned: seq[(string, string)]
  for _ in 0 ..< n:
    let instance = ?r.getText()
    let methodName = ?r.getText()
    planned.add((instance, methodName))
  let outcomes = ?r.unpackOutcomes()
  if not r.atEnd:
    return err("trailing bytes")
  ok((planned, outcomes))

# The order of a phase ---------------------------------------------------------------------

type Schedule* = object
  ## [IMPL-DECISION G563] Which members may start: those every member they wait
  ## for has settled. Pure, so the order is tested without threads.
  members*: seq[string] ## in a stable order
  before: Table[string, seq[string]] ## the members whose outcome comes first
  started, settled: HashSet[string]

func newSchedule*(
    members: openArray[string], edges: Table[string, seq[string]]
): Schedule =
  ## `edges[x]` are the instances whose preparation comes before x's: for a
  ## shutdown, x's dependents (the direction of RUNTIME l.3718); for the undo
  ## of a phase, its prerequisites. An edge to an instance that is not a member
  ## is followed through it, so a member waits for the nearest members beyond.
  let set = members.toHashSet
  result.members = @members
  for m in members:
    var seen = initHashSet[string]()
    var stack = edges.getOrDefault(m)
    var near: seq[string]
    while stack.len > 0:
      let n = stack.pop()
      if n == m or seen.containsOrIncl(n):
        continue
      if n in set:
        near.add(n)
      else:
        for k in edges.getOrDefault(n):
          stack.add(k)
    near.sort()
    result.before[m] = near

func waitsFor*(s: Schedule, member: string): seq[string] =
  s.before.getOrDefault(member)

func startable*(s: Schedule, room: int): seq[string] =
  ## Up to `room` members that may start now, in the schedule's order.
  for m in s.members:
    if result.len >= room:
      break
    if m in s.started:
      continue
    var free = true
    for b in s.before.getOrDefault(m):
      if b notin s.settled:
        free = false
        break
    if free:
      result.add(m)

func markStarted*(s: var Schedule, member: string) =
  s.started.incl(member)

func markSettled*(s: var Schedule, member: string) =
  s.started.incl(member)
  s.settled.incl(member)

func isSettled*(s: Schedule, member: string): bool =
  member in s.settled

func unstarted*(s: Schedule): seq[string] =
  for m in s.members:
    if m notin s.started:
      result.add(m)

func finished*(s: Schedule): bool =
  s.settled.len == s.members.len

func squeeze*(deadlineMs, nowMs, boundAtMs: int64): int64 =
  ## [IMPL-DECISION G563] A call's deadline, cut to what is left of the bound;
  ## zero or less when nothing is left.
  min(deadlineMs, boundAtMs - nowMs)

# One call over a route -------------------------------------------------------------------

type
  Refusal* = object ## Why no call was made.
    kind*: PreparationOutcomeKind ## `poFailed` or `poNotReady`
    code*: ErrorCode
    note*: string

  OpenedCall* = object ## A materialized route for one call, the worker's.
    routeId*: string
    route*: LogosRouteHandle
    open*: bool ## the handle is materialized and not yet released

func refusal(kind: PreparationOutcomeKind, code: ErrorCode, note: string): Refusal =
  Refusal(kind: kind, code: code, note: note)

func failed(code: ErrorCode, note: string): Refusal =
  refusal(poFailed, code, note)

func rcRefusal(what: string, f: RcFailure): Refusal =
  failed(f.code, what & ": " & $f)

func contractViews(b: ModuleBinding): seq[Digest] =
  ## [SPEC RUNTIME l.90-91] Every exact contract view: the primary, the
  ## interfaces and the earlier contracts the provider extends.
  if b.primary.isSome:
    result.add(b.primary.get.root)
  for i in b.interfaces:
    result.add(i.root)
  for e in b.extends:
    result.add(e.root)

proc requestKey(): string =
  ## `lprep-` and 32 hex digits from the OS's randomness.
  var b: array[16, byte]
  if not urandom(b):
    for i in 0 ..< 16:
      b[i] = byte(i) # [IMPL] no randomness: the route is still single-use
  const hex = "0123456789abcdef"
  result = PrepKeyPrefix
  for x in b:
    result.add hex[int(x shr 4)]
    result.add hex[int(x and 0xf)]

proc methodRoot*(set: ContractSet, methodName: string): Result[Digest, string] =
  ## [IMPL-DECISION G562] The declaration root of the method a preparation
  ## calls, in the contract projected for it. It is refused when the contract
  ## has no such method, when a payload of the method is marked (`MarkedText`:
  ## a preparation request is deployment configuration), or when the method
  ## names no declaration. `test_orchestration` checks the marked refusal on a
  ## contract of its own. No fixture a Runtime serves can reach it in a refc
  ## build, which refuses every route to a contract that marks a payload
  ## (DECISIONS G277).
  ## [IMPL-DECISION G1425] A method of an interface that the contract implements
  ## is refused too: a route to the contract does not carry it, and a route to
  ## the interface is one that the deployment has to name, here and in its rules.
  let m = findMethod(callSurface(set), methodName).valueOr:
    return err("no such method")
  if m.contract != set.primary.root:
    var root = ""
    for b in m.contract:
      root.add(toHex(int(b), 2).toLowerAscii)
    return err(
      "the method belongs to the interface " & root &
        ", which a route to this contract does not carry: name it as the " &
        "preparation's contract"
    )
  if m.sensitiveRequest or m.sensitiveResponse:
    return err(MarkedText)
  let docs = set.documents
  if m.doc < 0 or m.doc >= docs.len:
    return err("the method names no document")
  let model = docs[m.doc].model
  let decl = model.find(m.name).valueOr:
    return err("the method is not declared")
  ok(declarationRoot(model, decl))

proc openPreparation*(
    rc: ptr LogosRuntimeControlBinding,
    module, instance, methodName: string,
    contract: openArray[byte],
): Result[OpenedCall, Refusal] =
  ## [IMPL-DECISION G562; RUNTIME §9.3; INTERFACE l.3901-3911] The steps before
  ## a preparation's call, each synchronous on the worker thread: the
  ## instance's record, its provider's surface projected to the selected
  ## contract, the method checked, a route to exactly that method, and its
  ## materialization.
  # [IMPL] The record from `list_modules`, filtered to the instance: it
  # carries the provider's address, which this engine's `get_readiness`
  # answer leaves out.
  let listed = call(
    rc,
    "list_modules",
    LogosNSRuntimeControlListModulesRequest(
      module: Opt.some(module), instance: Opt.some(instance), limit: Opt.some(1'u16)
    ),
    LogosNSRuntimeControlListModulesResponse,
  ).valueOr:
    return err(rcRefusal("list_modules", error))
  if listed.modules.len == 0 or listed.modules[0].instance.isNone or
      listed.modules[0].instance.get != instance:
    return err(refusal(poNotReady, ecNotReady, "the instance is not listed"))
  let rd = listed.modules[0]
  if rd.state.kind != LogosNSRuntimeControlStateKind.Ready:
    return err(refusal(poNotReady, ecNotReady, "the instance is not ready"))
  if rd.provider.isNone:
    return err(failed(ecModule, "the instance has no local provider"))
  let address = rd.provider.get
  let d = call(
    rc,
    "describe_provider",
    LogosNSRuntimeControlDescribeProviderRequest(provider: address),
    LogosNSRuntimeControlDescribeProviderResponse,
  ).valueOr:
    return err(rcRefusal("describe_provider", error))
  let opts = AcceptOptions(system: module.startsWith("logos_"))
  let binding = acceptCallSurfaceDescriptor(d.surface, module, opts).valueOr:
    return err(failed(ecModule, "the call surface does not validate: " & error))
  var selected: Digest
  if contract.len == DigestLen:
    for i in 0 ..< DigestLen:
      selected[i] = contract[i]
    if selected notin binding.contractViews:
      return err(failed(ecModule, "the provider has no such contract"))
  elif binding.primary.isSome:
    selected = binding.primary.get.root
  else:
    return err(failed(ecModule, "the provider has no primary contract: name one"))
  let view = schemaResponse(binding, selected).valueOr:
    return err(failed(ecModule, error))
  let schema = encodeCbor(view)
  let set = acceptSchemaResponse(schema, selected, opts).valueOr:
    return err(failed(ecModule, "the projected contract does not validate: " & error))
  let root = methodRoot(set, methodName).valueOr:
    return err(failed(ecModule, error))
  let est = call(
    rc,
    "establish_route",
    LogosNSRuntimeControlEstablishRouteRequest(
      request_key: requestKey(),
      contract: SchemaCommitment(schema_root: @selected),
      cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
        kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
      ),
      provider: Opt.some(address),
      access: LogosNSRuntimeControlRouteAccess(methods: Opt.some(@[@root])),
    ),
    LogosNSRuntimeControlEstablishRouteResponse,
  ).valueOr:
    return err(rcRefusal("establish_route", error))
  # [SPEC RUNTIME l.3019-3020] The module-facing response: no continuations,
  # ready routes only.
  if est.continuations.len > 0 or est.routes.len != 1 or
      est.routes[0].state.kind != LogosNSRuntimeControlRouteStateKind.Ready:
    for rec in est.routes:
      discard call(
        rc,
        "close_route",
        LogosNSRuntimeControlCloseRouteRequest(route: rec.route),
        LogosNSRuntimeControlCloseRouteResponse,
      )
    return err(failed(ecModule, "establish_route did not return one ready route"))
  var opened = OpenedCall(routeId: est.routes[0].route)
  var expected = selected
  let r = rc.vtable.materializeRoute(
    rc,
    cstring(opened.routeId),
    addr expected,
    cast[ptr UncheckedArray[uint8]](unsafeAddr schema[0]),
    csize_t(schema.len),
    addr opened.route,
  )
  let st = readStatus(r)
  let shape = (if st.isErr: st else: checkRoute(addr opened.route))
  if shape.isErr:
    let code = (if st.isErr: st.error.code else: ecModule)
    # [IMPL; DECISIONS G951] The Runtime's message, or why its answer was
    # refused: it tells a Hello's deadline from a lost peer. The note reaches
    # the diagnostic line and the report the embedding host reads (both in
    # this process), never a status.
    var note = "materialize_route failed"
    let why = shape.error.message.get(shape.error.reason)
    if why.len > 0:
      note.add(": " & why)
    discard call(
      rc,
      "close_route",
      LogosNSRuntimeControlCloseRouteRequest(route: opened.routeId),
      LogosNSRuntimeControlCloseRouteResponse,
    )
    return err(failed(code, note))
  opened.open = true
  ok(opened)

proc prepareRouteCall*(
    o: var OpenedCall,
    bare: string,
    params: openArray[byte],
    complete: Entered[LogosAsyncCompleteFn],
    userData: pointer,
    outCall: var LogosAsyncCall,
    timeoutMs: uint64,
): Result[void, RcFailure] =
  ## [SPEC INTERFACE §2.9.1] The route's one asynchronous call, prepared and
  ## not yet submitted, with its deadline counted from submission (l.2020). As
  ## `rcclient.prepareBytes`, for a route handle.
  outCall = LogosAsyncCall()
  var options = LogosAsyncOptions(
    abiVersion: AsyncCallAbiVersion,
    structSize: csize_t(sizeof(LogosAsyncOptions)),
    hasTimeout: timeoutMs > 0,
    timeoutMs: timeoutMs,
  )
  var callbacks = LogosAsyncCallbacks(
    abiVersion: AsyncCallAbiVersion,
    structSize: csize_t(sizeof(LogosAsyncCallbacks)),
    complete: complete.fn,
    userData: userData,
  )
  let r = o.route.vtable.prepareCall(
    addr o.route,
    cstring(bare),
    cast[ptr UncheckedArray[uint8]](unsafeAddr params[0]),
    csize_t(params.len),
    addr options,
    addr callbacks,
    addr outCall,
  )
  let shaped = checkOutcome(r, handleShape(outCall.vtable, outCall.state))
  if shaped.isErr:
    if int64(r.code) == 0 and outCall.vtable != nil and outCall.state != nil and
        checkAsyncCall(addr outCall).isOk:
      outCall.vtable.release(addr outCall)
    outCall = LogosAsyncCall()
    let f = shaped.error
    return err(rcFailure(f.code, if f.message.isSome: f.message.get else: f.reason))
  checkAsyncCall(addr outCall).isOkOr:
    outCall = LogosAsyncCall()
    return err(rcFailure(error.code, error.reason))
  ok()

proc closePreparation*(
    rc: ptr LogosRuntimeControlBinding, o: var OpenedCall, close = true
) =
  ## The handle released (after its call), then, with `close`, the route
  ## closed. A refused close changes nothing: the route ends with its consumer
  ## at the latest.
  if o.open:
    o.route.vtable.release(addr o.route)
    o.open = false
  if close and o.routeId.len > 0:
    discard call(
      rc,
      "close_route",
      LogosNSRuntimeControlCloseRouteRequest(route: o.routeId),
      LogosNSRuntimeControlCloseRouteResponse,
    )
    o.routeId = ""

func outcomeOf*(code: ErrorCode): PreparationOutcomeKind =
  ## A completed call's outcome.
  case code
  of ecOk: poPrepared
  of ecTimeout, ecCancelled: poTimedOut
  else: poFailed

func line*(o: PreparationOutcome, undo = false): string =
  ## [IMPL-DECISION G562] One diagnostic line: instance, method, outcome, code,
  ## duration.
  result =
    (if undo: "undo " else: "preparation ") & o.instance & " " & o.methodName & ": " &
    $o.kind
  if o.kind == poFailed:
    result.add(" " & $o.code)
  if o.note.len > 0:
    result.add(" (" & o.note & ")")
  result.add(" in " & $o.elapsedMs & " ms")

{.pop.}
