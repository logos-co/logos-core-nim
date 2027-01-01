## The rules an app's bridge needs, in one Runtime with this library's own Capability
## Authority, started through the Host Embedding API (DECISIONS G1422; docs/APP-BRIDGE.md).
## The bridge is routefixture's consumer module, on the entry that `bridgeNeeds` returns,
## and it asks for what the class generated from the same file asks for: exactly the
## file's lists. Every policy is made from the function's output (`support/bridgepolicy`).

import std/[atomics, monotimes, os, sequtils, strutils, times]
import unittest2
import logos_sdk_common/abi/types
import logos_sdk_common/base/wipe
import logos_sdk_common/cbor
import logos_sdk_common/codegen/describe
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, outcome, surface]
import logos_sdk_common/testing/[kitruntime, repopaths]
import logos_sdk/testing/kitbuild
import logos_sdk/testing/fixtures/[ledger_impl, meter_impl]
import logos_sdk/testing/generated/[ledger_module_calls, meter_module_calls]
import ../src/logos_core/runtime/[engine, host, host_config_types]
import ../src/logos_core/version
import ./support/[bridgepolicy, ownbindings, rounds]

let
  repo = repoRoot(1)
  work =
    scratchBase(repo / "build") / ("bridge_rules" & $getCurrentProcessId()) / kitVariant
removeDir(work)
createDir(work)

include ./support/routefixture

const
  Orch = "orch"
  Ca = "ca"
  Bridge1 = "bridge"
  CaModule = "logos_capability_authority"

# Deployments --------------------------------------------------------------------------

type
  Site = object ## One provider's instance in the app's Runtime.
    instance, module: string
    contract: Digest
    late: bool ## created and started by the test

  World = object
    rt: ptr LogosRuntimeHandle
    e: Engine
    bridge: ptr LogosRuntimeControlBinding

let
  meterDescription = descriptionIn("meter_module.lcnbd")
  ledgerDescription = descriptionIn("ledger_module.lcnbd")
  meterSite = Site(instance: "meter-1", module: "meter_module", contract: meterRoot)
  ledgerRoot = ledgerDescription.primary.get.root
  ledgerSite = Site(instance: "ledger-1", module: "ledger_module", contract: ledgerRoot)
  ledgerSchema =
    encodeCbor(schemaResponse(ledgerDescription.contractSet.tryGet, ledgerRoot).tryGet)

proc staticEntry(instance, module: string): LcnAppModule =
  LcnAppModule(
    instance: instance,
    module: module,
    implementation: LcnAppImplementation(
      kind: LcnAppImplementationKind.Direct_static,
      arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: module),
    ),
  )

proc needsOf(
    bindings: seq[BridgeBinding],
    providers: seq[BridgeProvider],
    runtimeControl: seq[string] = @[],
): LcnAppBridge =
  ## What the app's tool returns, through the file's own bytes. The bridge's module name
  ## is that of routefixture's consumer.
  let file =
    encodeBridge(makeBridge("client_module", bindings, runtimeControl).tryGet).tryGet
  bridgeNeeds(
    readBridge(file).tryGet, BridgePlace(instance: Bridge1, providers: providers)
  ).tryGet

proc ec(r: LogosResult): ErrorCode =
  errorCode(int64(r.code)).get

proc create(c: LcnAppConfig, rt: var ptr LogosRuntimeHandle): (ErrorCode, string) =
  let bytes = c.encode.tryGet
  var cfg = LogosRuntimeConfig(
    abiVersion: RuntimeHostAbiVersion,
    structSize: csize_t(sizeof(LogosRuntimeConfig)),
    configurationFormat: AppConfigFormat,
    configuration: cast[ptr UncheckedArray[uint8]](unsafeAddr bytes[0]),
    configurationLen: csize_t(bytes.len),
  )
  let r = runtimeCreate(addr cfg, addr rt)
  (
    r.ec,
    if r.message == nil:
      ""
    else:
      $r.message,
  )

proc register(
    rt: ptr LogosRuntimeHandle, id: string, table: seq[(string, pointer)]
): ErrorCode =
  var symbols: seq[LogosRuntimeNativeSymbol]
  for i in 0 ..< table.len:
    symbols.add(
      LogosRuntimeNativeSymbol(
        name: cstring(table[i][0]),
        address: cast[LogosRuntimeSymbolAddress](table[i][1]),
      )
    )
  var b = LogosRuntimeNativeBinding(
    abiVersion: RuntimeHostAbiVersion,
    structSize: csize_t(sizeof(LogosRuntimeNativeBinding)),
    binding: cstring(id),
    symbols: cast[ptr UncheckedArray[LogosRuntimeNativeSymbol]](addr symbols[0]),
    symbolCount: csize_t(symbols.len),
  )
  runtimeRegisterBinding(rt, addr b).ec

var worlds = 0

proc configured(
    needs: LcnAppBridge, sites: seq[Site], validityMs: uint64
): LcnAppConfig =
  ## An app's configuration: its own entries, and each of the bridge's needs in its place.
  inc worlds
  let dir = work / ("w" & $worlds)
  var ca = staticEntry(Ca, CaModule)
  ca.state_assignment = Opt.some("ca-state")
  var modules = @[staticEntry(Orch, "client_module"), ca, needs.module]
  for s in sites:
    var m = staticEntry(s.instance, s.module)
    m.primary_contract = Opt.some(SchemaCommitment(schema_root: @(s.contract)))
    if s.module == RelayModule:
      m.implements = Opt.some(@[SchemaCommitment(schema_root: @pulseRoot)])
      m.extends =
        Opt.some(@[relayA1Root, relayA2Root].mapIt(SchemaCommitment(schema_root: @it)))
    if not s.late:
      modules.add(m)
  let own =
    if sites.len > 0:
      @[mayStart(sites.mapIt(it.instance))]
    else:
      @[]
  LcnAppConfig(
    core_version: Opt.some(needs.core_version),
    runtime: LcnAppRuntime(
      work_dir: dir / "w",
      state_root: Opt.some(dir / "state"),
      store_dir: Opt.some(dir / "store"),
    ),
    policy: LcnAppPolicy(
      kind: LcnAppPolicyKind.Capability_authority,
      arm_Capability_authority: LcnAppPolicyARCapabilityAuthorityMap(
        authority: Ca,
        policy: policyOf(
          needs.rules & orchestratorRule(Orch, own, @[needs.orchestrator_scope]),
          validityMs,
        ),
        # A generous evaluation deadline, so a loaded sanitizer host does not fail closed.
        evaluation_deadline_ms: Opt.some(60_000'u32),
      ),
    ),
    orchestration: Orch,
    modules: modules,
  )

proc latestClient(): ptr LogosRuntimeControlBinding =
  cast[ptr LogosRuntimeControlBinding](clients[(clientInits.load - 1) mod MaxClients].load)

proc open(w: var World, needs: LcnAppBridge, sites: seq[Site], validityMs: uint64) =
  ## Raises `Wrong` if a module does not start; `down` closes what there is then.
  let (code, message) = configured(needs, sites, validityMs).create(w.rt)
  doAssert code == ecOk, message
  doAssert w.rt.register("client_module", clientTable()) == ecOk
  doAssert w.rt.register("meter_module", meterModuleStaticSymbols()) == ecOk
  doAssert w.rt.register("ledger_module", ledgerModuleStaticSymbols()) == ecOk
  doAssert w.rt.register(RelayModule, relayTable()) == ecOk
  let s = runtimeStart(w.rt)
  doAssert s.ec == ecOk, (if s.message == nil: "" else: $s.message)
  w.e = engineOf(w.rt)
  let orch = latestClient()

  proc start(module, instance: string) =
    let r = orch.lifecycle("start_module", module, Opt.some(instance))
    need r.code == ecOk, instance & ": " & $r.code & " " & r.message

  start(CaModule, Ca)
  for s in sites:
    if not s.late:
      start(s.module, s.instance)
  # As the orchestrator would, from the entry the needs hold for its defaults.
  let d = needs.orchestrator_default
  start(d.module, d.instance)
  w.bridge = latestClient()
  doAssert w.bridge != orch

proc world(needs: LcnAppBridge, sites: seq[Site]): World =
  result.open(needs, sites, 600_000)

proc down(w: World) =
  check runtimeRequestShutdown(w.rt).ec == ecOk
  check runtimeWaitForShutdown(w.rt).ec == ecOk
  check runtimeDestroy(w.rt).ec == ecOk

# The bridge's calls -------------------------------------------------------------------

func asks(b: BridgeBinding): LogosNSRuntimeControlRouteAccess =
  ## The access a bridge's request names: exactly the file's lists, all three.
  func list(xs: seq[Digest]): Opt[seq[seq[byte]]] =
    Opt.some(xs.mapIt(@it))

  LogosNSRuntimeControlRouteAccess(
    methods: list(b.methods),
    publish_events: list(b.events),
    subscribe_events: list(b.events),
  )

var keys = 0

proc opens(
    w: World, b: BridgeBinding, scope = Opt.none(LogosNSRuntimeControlRouteAccess)
): RcResult =
  inc keys
  result = w.bridge.establish("key-" & $keys, b.contract, scope = scope.get(b.asks))
  checkpoint("establish_route: " & $result.code & " " & result.message)

proc handleOf(
    w: World, r: RcResult, b: BridgeBinding, schema = meterSchema
): LogosRouteHandle =
  let (code, h) = w.bridge.materialize(r.routesOf.routes[0].route, b.contract, schema)
  check code == ecOk
  h

var arrived: Atomic[int]

proc onAny(
    name: cstring, data: ptr UncheckedArray[uint8], len: csize_t, userData: pointer
) {.cdecl, gcsafe, raises: [].} =
  arrived.atomicInc

proc subscribes(h: var LogosRouteHandle, event: string): ErrorCode =
  arrived.store(0)
  var id: LogosSubscriptionId
  toResult(h.vtable.subscribe(addr h, cstring(event), onAny, nil, addr id)).code

proc arrive(n: int): bool =
  waitUntil(
    proc(): bool =
      arrived.load >= n
  )

proc noneArrives(): bool =
  ## [IMPL] Nothing says that no event will come, so this is a time in which one that
  ## was sent has always arrived.
  sleep(1_500)
  arrived.load == 0

proc codeOf(h: var LogosRouteHandle, channel = 1'u32): ErrorCode =
  let r = h.read(channel)
  if r.isOk: ecOk else: r.error.code

const
  Changed = "meter.changed_event"
  Publishing = 15'u32 ## the meter's channel that publishes its event

let
  meterAll = bound("meter=x", meterDescription)
  atMeter = @[localProvider("meter", meterSite.instance)]

proc meterNeeds(): LcnAppBridge =
  needsOf(@[meterAll], atMeter)

proc listens(round: var Round) =
  ## A bridge renews its route twice in each validity, and in the end no more.
  var
    w: World
    h: LogosRouteHandle
    over: EndSeen
    route: string
    last = high(uint64) ## the route's end, as last told
  round.attempt(w.e.expiredIn & expired("the route", last)):
    w.open(meterNeeds(), @[meterSite], uint64(round.validMs))
    let r = w.opens(meterAll)
    need r.code == ecOk, r.message
    route = r.routesOf.routes[0].route
    last = r.routesOf.routes[0].expires_at.get
    let (code, made) = w.bridge.materialize(route, meterAll.contract, meterSchema)
    need code == ecOk, $code
    h = made
    w.bridge.keepFor(h)
    needCode h.observe(addr over), ecOk
    needCode h.subscribes(Changed), ecOk
    for i in 1 .. 5:
      sleep(round.validMs div 2)
      let n = w.bridge.renew("renewal-" & $i, route)
      need n.code == ecOk, "renewal " & $i & ": " & $n.code & " " & n.message
      let until = LogosNSRuntimeControlRenewRouteResponse.decode(n.response).tryGet.route.expires_at.get
      need until > last
      last = until
      needCode h.codeOf(Publishing), ecOk
      need arrive(i)
    need over.count.load == 0
  if round.wrong.len == 0:
    round.attempt(w.e.expiredIn):
      need waitUntil(
        proc(): bool =
          over.count.load == 1,
        seconds = round.validMs div 1_000 + 10 * Slow,
      )
      need h.codeOf != ecOk
      need w.bridge.renew("late", route).code != ecOk
  h.releaseKept()
  w.down()

suite "app bridge: the rules in one Runtime (DECISIONS G1422)":
  test "the bridge's rules allow its route, a call, an event, a renewal and the close, and no more":
    let w = world(meterNeeds(), @[meterSite])
    let r = w.opens(meterAll)
    check r.code == ecOk
    var h = w.handleOf(r, meterAll)
    check h.codeOf == ecOk
    check h.subscribes(Changed) == ecOk
    check h.codeOf(Publishing) == ecOk
    check arrive(1)
    let route = r.routesOf.routes[0].route
    check w.bridge.renew("renewal", route).code == ecOk
    # A list the request leaves out asks for everything, which the rules do not allow.
    check w.opens(meterAll, Opt.some(access())).code == ecNotAuthorised
    var noPublishList = meterAll.asks
    noPublishList.publish_events = Opt.none(seq[seq[byte]])
    check w.opens(meterAll, Opt.some(noPublishList)).code == ecNotAuthorised
    # Asking for less is allowed.
    var less = meterAll.asks
    less.publish_events = Opt.some(newSeq[seq[byte]]())
    less.subscribe_events = Opt.some(newSeq[seq[byte]]())
    check w.opens(meterAll, Opt.some(less)).code == ecOk
    # A Runtime Control method that the file does not name.
    let list = encode(LogosNSRuntimeControlListModulesRequest()).tryGet
    check rcCall(w.bridge, "list_modules", list).code == ecNotAuthorised
    check w.bridge.close(route).code == ecOk
    h.release()
    w.down()

  test "a Runtime Control method that the file names works, and another does not":
    let w = world(needsOf(@[meterAll], atMeter, @["list_modules"]), @[meterSite])
    let list = encode(LogosNSRuntimeControlListModulesRequest()).tryGet
    check rcCall(w.bridge, "list_modules", list).code == ecOk
    let routes = encode(LogosNSRuntimeControlListRoutesRequest()).tryGet
    check rcCall(w.bridge, "list_routes", routes).code == ecNotAuthorised
    check w.opens(meterAll).code == ecOk
    w.down()

  test "no Runtime Control event: the deny refuses each, and without it the methods' allow rule permits them all":
    for denied in [true, false]:
      var needs = meterNeeds()
      if not denied:
        needs.rules = needs.rules.filterIt(it.isAllow)
        check needs.rules.len == meterNeeds().rules.len - 1
      let w = world(needs, @[meterSite])
      for event in ["module_state_changed", "inventory_changed"]:
        var id: LogosSubscriptionId
        let r = w.bridge.vtable.subscribe(
          w.bridge,
          cstring("logos.runtime_control." & event & "_event"),
          onAny,
          nil,
          addr id,
        )
        check toResult(r).code == (if denied: ecNotAuthorised else: ecOk)
        if not denied:
          check toResult(w.bridge.vtable.unsubscribe(w.bridge, id)).code == ecOk
      check w.opens(meterAll).code == ecOk
      w.down()

  test "scopes 2 to 4 as one: the route opens, and each call and subscription is refused":
    var needs = meterNeeds()
    needs.rules = needs.rules.merged
    check needs.encode != meterNeeds().encode
    let w = world(needs, @[meterSite])
    let r = w.opens(meterAll)
    check r.code == ecOk
    var h = w.handleOf(r, meterAll)
    check h.codeOf == ecNotAuthorised
    check h.subscribes(Changed) == ecNotAuthorised
    h.release()
    w.down()

  test "one method fewer in the rules than in the request: the route is refused":
    var needs = meterNeeds()
    needs.rules = needs.rules.withScopes(
      proc(s: LcnApScope): seq[LcnApScope] =
        if s.has(LcnApActionKind.Establish_route):
          var x = s
          var lists = x.arm_lcn_Ap_provider_access.access.get
          lists.methods = Opt.some(newSeq[LcnApDecl]())
          x.arm_lcn_Ap_provider_access.access = Opt.some(lists)
          @[x]
        else:
          @[s]
    )
    let w = world(needs, @[meterSite])
    check w.opens(meterAll).code == ecNotAuthorised
    w.down()

  test "a binding with events only subscribes, and cannot call":
    let events = bound("meter=x,methods=", meterDescription)
    check events.methods.len == 0
    let w = world(needsOf(@[events], atMeter), @[meterSite])
    let r = w.opens(events)
    check r.code == ecOk
    var h = w.handleOf(r, events)
    check h.subscribes(Changed) == ecOk
    check h.codeOf == ecNotAuthorised
    # A request for the contract's method is refused as a whole.
    check w.opens(meterAll).code == ecNotAuthorised
    h.release()
    w.down()

  test "a binding with methods only calls, and cannot subscribe":
    let methods = bound("meter=x,events=", meterDescription)
    check methods.events.len == 0
    let w = world(needsOf(@[methods], atMeter), @[meterSite])
    let r = w.opens(methods)
    check r.code == ecOk
    var h = w.handleOf(r, methods)
    check h.codeOf == ecOk
    check h.subscribes(Changed) == ecNotAuthorised
    check w.opens(meterAll).code == ecNotAuthorised
    h.release()
    w.down()

  test "without the provider's own rule every answer is OK and no event arrives; a second such rule does no harm":
    for left in [false, true]:
      var needs = meterNeeds()
      if left:
        needs.rules = needs.rules.without(LcnApActionKind.Publish_event)
      else:
        # The provider's rule once more, under another subject.
        needs.rules = needs.rules.edited(
          proc(r: LcnApRule): seq[LcnApRule] =
            result = @[r]
            if r.isAllow and
                r.arm_lcn_Ap_allow.scopes[0].has(LcnApActionKind.Publish_event):
              var twin = r
              twin.arm_lcn_Ap_allow.subject =
                LcnApSubject(modules: Opt.some(@["meter_module"]))
              result.add(twin)
        )
        check needs.rules.len == meterNeeds().rules.len + 1
      let w = world(needs, @[meterSite])
      let r = w.opens(meterAll)
      check r.code == ecOk
      var h = w.handleOf(r, meterAll)
      check h.subscribes(Changed) == ecOk
      check h.codeOf(Publishing) == ecOk
      if left:
        check noneArrives()
      else:
        check arrive(1)
      h.release()
      w.down()

  test "without the publish events in the route's scope the request is refused, and a request without them gets no event":
    var needs = meterNeeds()
    needs.rules = needs.rules.withScopes(
      proc(s: LcnApScope): seq[LcnApScope] =
        if s.has(LcnApActionKind.Establish_route):
          var x = s
          var lists = x.arm_lcn_Ap_provider_access.access.get
          lists.publish_events = Opt.some(newSeq[LcnApDecl]())
          x.arm_lcn_Ap_provider_access.access = Opt.some(lists)
          @[x]
        else:
          @[s]
    )
    let w = world(needs, @[meterSite])
    check w.opens(meterAll).code == ecNotAuthorised
    var quiet = meterAll.asks
    quiet.publish_events = Opt.some(newSeq[seq[byte]]())
    let r = w.opens(meterAll, Opt.some(quiet))
    check r.code == ecOk
    var h = w.handleOf(r, meterAll)
    check h.subscribes(Changed) == ecOk
    check h.codeOf(Publishing) == ecOk
    check noneArrives()
    h.release()
    w.down()

  test "a provider that is created later is NOT_READY until it runs; without the discover scope it looks refused":
    var later = meterSite
    later.late = true
    for discover in [true, false]:
      var needs = meterNeeds()
      if not discover:
        needs.rules = needs.rules.without(LcnApActionKind.Discover)
      let w = world(needs, @[later])
      check w.opens(meterAll).code == (if discover: ecNotReady else: ecNotAuthorised)
      var record = meter()
      record.binding = "meter_module"
      check w.e.create(record, later.instance).isOk
      check w.opens(meterAll).code == ecNotReady
      check w.e.start(later.instance).isOk
      check w.opens(meterAll).code == ecOk
      w.down()

  test "of two providers of one contract the bridge gets the one its rules name":
    var other = meterSite
    other.instance = "meter-2"
    let w = world(
      needsOf(@[meterAll], @[localProvider("meter", "meter-2")]), @[meterSite, other]
    )
    let r = w.opens(meterAll)
    check r.code == ecOk
    check r.routesOf.routes[0].target_provider.provider ==
      w.e.view("meter-2").tryGet.providerId
    w.down()

  test "two bindings, one narrowed: each has its own lists":
    let post = bound("ledger=x,methods=post", ledgerDescription)
    let needs =
      needsOf(@[meterAll, post], atMeter & localProvider("ledger", ledgerSite.instance))
    let w = world(needs, @[meterSite, ledgerSite])
    let r = w.opens(meterAll)
    check r.code == ecOk
    var h = w.handleOf(r, meterAll)
    check h.codeOf == ecOk
    let l = w.opens(post)
    when ChannelsMove:
      check l.code == ecOk
      var g = w.handleOf(l, post, ledgerSchema)
      check g.subscribes("ledger.posted_event") == ecOk
      check invoke(addr g, LedgerPostRequest(key: "k", amount: 3)).isOk
      check arrive(1)
      let probe = invoke(addr g, LedgerProbeRequest(channel: 1))
      check probe.isErr and probe.error.code == ecNotAuthorised
      g.release()
    else:
      # [DECISIONS G277] The ledger has marked payloads, and a refc build refuses their routes.
      check l.code == ecModule and l.message == MarkedUnsupported
    # The whole contract, though the meter's binding has all of its own.
    check w.opens(bound("ledger=x", ledgerDescription)).code == ecNotAuthorised
    h.release()
    w.down()

  test "the provider's contract extends the bridge's: the rules name the bridge's, and the events arrive":
    let
      earlier = bound(
        "relay=x",
        described(acceptContractSet(relayA1Doc, [PulseDoc], [], AcceptOptions()).tryGet),
      )
      relaySite = Site(instance: "relay-1", module: RelayModule, contract: relayRoot)
      needs = needsOf(@[earlier], @[localProvider("relay", relaySite.instance)])
    check earlier.contract == relayA1Root and relayA1Root != relayRoot
    let w = world(needs, @[relaySite])
    let r = w.opens(earlier)
    check r.code == ecOk
    var h = w.handleOf(r, earlier, relaySchema(relayA1Root))
    check h.raw("read", encodeCbor(cborMap((cbor("channel"), cbor(1'u64))))).code == ecOk
    # A method of the interface that the contract implements is not in it (G1425).
    check h.raw("ping", encodeCbor(cborMap())).code == ecMethodNotFound
    check h.subscribes(ChangedDecl) == ecOk
    check relayPublish(ChangedDecl, 4) == CErrorCode(ord(ecOk))
    check arrive(1)
    h.release()
    w.down()

    # The provider's rule with the provider's own contract, which a rule written by
    # hand easily names: the publication is allowed for no route of the bridge.
    var wrong = needs
    wrong.rules = wrong.rules.withScopes(
      proc(s: LcnApScope): seq[LcnApScope] =
        var x = s
        if s.has(LcnApActionKind.Publish_event):
          x.arm_lcn_Ap_provider_access.contract.arm_logos_Schema_commitment =
            SchemaCommitment(schema_root: @relayRoot)
        @[x]
    )
    let v = world(wrong, @[relaySite])
    let q = v.opens(earlier)
    check q.code == ecOk
    var g = v.handleOf(q, earlier, relaySchema(relayA1Root))
    check g.subscribes(ChangedDecl) == ecOk
    discard relayPublish(ChangedDecl, 4)
    check noneArrives()
    g.release()
    v.down()

  test "[IMPL-DECISION G1425] an interface of the provider is a binding of its own, with its own rules; without it the interface is refused":
    let
      relay = bound(
        "relay=x",
        described(acceptContractSet(relayA1Doc, [PulseDoc], [], AcceptOptions()).tryGet),
      )
      pulse = bound("pulse=x", described(acceptContractSet(PulseDoc).tryGet))
      relaySite = Site(instance: "relay-1", module: RelayModule, contract: relayRoot)
      own = localProvider("relay", relaySite.instance)
    check pulse.contract == pulseRoot
    for both in [true, false]:
      checkpoint $both
      let needs =
        if both:
          needsOf(@[relay, pulse], @[own, localProvider("pulse", relaySite.instance)])
        else:
          needsOf(@[relay], @[own])
      let w = world(needs, @[relaySite])
      check w.opens(relay).code == ecOk
      let r = w.opens(pulse)
      check r.code == (if both: ecOk else: ecNotAuthorised)
      if r.code == ecOk:
        var h = w.handleOf(r, pulse, relaySchema(pulseRoot))
        check h.raw("ping", encodeCbor(cborMap())).code == ecOk
        h.release()
      w.down()

  test "a bridge that only listens keeps its handle and subscription over many validities, and loses both when nobody renews":
    # [IMPL] 6 s at first, above the 5 s that the bridge's class supports.
    check inRounds(6_000, listens) == ""

  test "without renew-route the route opens and its renewal is refused":
    var needs = meterNeeds()
    needs.rules = needs.rules.withScopes(
      proc(s: LcnApScope): seq[LcnApScope] =
        var x = s
        if s.has(LcnApActionKind.Establish_route):
          x.arm_lcn_Ap_provider_access.actions.keepItIf(
            it.kind != LcnApActionKind.Renew_route
          )
        @[x]
    )
    let w = world(needs, @[meterSite])
    let r = w.opens(meterAll)
    check r.code == ecOk
    check w.bridge.renew("renewal", r.routesOf.routes[0].route).code == ecNotAuthorised
    w.down()

  test "[IMPL-DECISION G1423] rules made for another version are refused at create, before anything starts":
    var needs = meterNeeds()
    check needs.core_version == CoreVersion
    needs.core_version = "0.6.3"
    var rt: ptr LogosRuntimeHandle
    let (code, message) = configured(needs, @[meterSite], 600_000).create(rt)
    check code == ecInvalidParams
    check "0.6.3" in message and CoreVersion in message
    check rt == nil
