## A route carries the contract it selected and nothing else (RUNTIME l.411-420,
## l.878-886; TRANSPORT l.1054-1069; DECISIONS G1425): what a provider's interface
## declares is reached by a route to the interface, under the rules on it, and
## never through the module's own contract, which implements it.
##
## The real Capability Authority decides, by a policy each case writes. The
## provider is the relay module (`support/relayfixture`), whose own contract and
## one earlier contract implement the interface `pulse`. Every case runs for four
## consumers: a module of this Runtime over a direct route and over local
## transport, a consumer of an enrolled Runtime, and one without an enrollment
## (Open Admission). The two remote ones are driven as `test_remote_anonymous`
## does it, without a listener process or TLS, and their side of the session knows
## the interface's names under the module's contract, as a Runtime before G1425
## did: so what refuses a call is this Runtime.
##
## A second provider, the notice module (`support/noticefixture`), implements
## `alert`, which has an event, `seal`, which marks a payload, and enough others for
## a module to ask for more interfaces than the diagnostic names (`spareDocs`).

import std/[atomics, monotimes, os, sequtils, strutils, times, typedthreads]
import chronos except milliseconds, seconds, minutes, hours
import unittest2
import logos_sdk_common/testing/repopaths
import ./support/requirelog
from ../src/logos_core/authority/facts import
  SharedFacts, freeSharedFacts, newSharedFacts
import ../src/logos_core/authority/policy_types
from ../src/logos_core/authority/provider import
  AuthorityWiring, caStaticRegistration, unwireAuthority, wireAuthority
from ../src/logos_core/authority/scopes import sortSet
from ../src/logos_core/runtime/authscopes import AuthorityModule, caRoots
import
  ../src/logos_core/runtime/[bindings, engine, forwarded, invoke, plumbing, rcaddress]
import
  ../src/logos_core/runtime/[native, realizer, remotemarked, remoterecords, routing]
from ../src/logos_core/remote/leg import LegTransport, openLeg, readLeg, writeLeg
import ../src/logos_core/transport/[boundary, session]
from ../src/logos_core/transport/hello import helloRequest
when defined(windows):
  from ../src/logos_core/transport/io/winasync import closeWait
import ../src/logos_core/transport/io/peercred
import ../src/logos_core/testing/shortdir
import logos_sdk_common/abi/types
import logos_sdk_common/base/hex
from logos_sdk_common/base/wipe import ChannelsMove
import logos_sdk_common/cbor
import logos_sdk_common/codegen/common_types
import logos_sdk_common/commitment
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, cmap, outcome, provider, surface]
import logos_sdk_common/testing/kitruntime
import logos_sdk/testing/fixtures/meter_impl
import logos_sdk/testing/generated/meter_module_calls
import ./support/[noticefixture, openprovider]

let
  repo = repoRoot(1)
  work = scratchBase(repo / "build") / "interface-routes"
removeDir(work)
createDir(work)

include ./support/routefixture

const
  ThisRuntime = "5d2e8c71-3a4b-4e6f-9a1b-2c3d4e5f6a02"
  PeerRuntime = "0b6f3c3e-9d0f-4c1a-8f43-7a8f2b9b1a01" ## an enrolled one
  Ca = "ca"
  Client = "client-1"
  Relay = "relay-1"
  Notice = "notice-1"

let
  relayOpen = checkStaticRegistration(
    "relay", takingAdmissions(0, RelayModule, relayTable())
  ).tryGet
  noticeOpen = checkStaticRegistration(
    "notice", takingAdmissions(1, NoticeModule, noticeTable())
  ).tryGet
  shortBase = makeShortBase("lcnir", "/c99/12345678/logos_notice_module.sock")

# Who asks, and the policy ---------------------------------------------------------------

type
  Who = enum
    direct = "a module over a direct route"
    transported = "a module over local transport"
    enrolled = "a consumer of an enrolled Runtime"
    stranger = "a consumer without an enrollment"

  Rule = enum ## on the interface, beside the allow on the module's contract
    unruled = "no rule on the interface"
    allowed = "an allow on the interface"
    denied = "the same allow, and a deny on the interface"

  World = object
    e: Engine
    who: Who
    caDir: string
    facts: SharedFacts
    rc: ptr LogosRuntimeControlBinding ## the module's
    consumer, token: string ## a remote consumer's
    providers: array[2, string] ## the relay's id and the notice module's

func at(port: uint16, profile: string): LogosNSRuntimeRemoteListenerAddress =
  LogosNSRuntimeRemoteListenerAddress(
    kind:
      LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
    arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
      host: "127.0.0.1", port: port, profile: profile
    ),
  )

let
  openAt = at(7001, RemoteOpenTlsTcp)
  mutualAt = at(7002, RemoteTlsTcp)

func action(k: LcnApActionKind): LcnApAction =
  LcnApAction(kind: k)

proc access(root: Digest, actions: varargs[LcnApActionKind]): LcnApScope =
  ## Provider access to the contract `root` at any provider, with no method list.
  var list = actions.mapIt(action(it))
  sortSet(list)
  LcnApScope(
    kind: LcnApScopeKind.lcn_Ap_provider_access,
    arm_lcn_Ap_provider_access: LcnApProviderAccess(
      contract: LcnApProviderAccessContractChoice(
        kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
        arm_logos_Schema_commitment: SchemaCommitment(schema_root: @root),
      ),
      actions: list,
    ),
  )

proc everything(root: Digest): LcnApScope =
  access(
    root, LcnApActionKind.Discover, LcnApActionKind.Establish_route,
    LcnApActionKind.Renew_route, LcnApActionKind.Call, LcnApActionKind.Subscribe_event,
  )

func subjectOf(who: Who): LcnApSubject =
  case who
  of direct, transported:
    LcnApSubject(instances: Opt.some(@[Client]))
  of enrolled:
    LcnApSubject(runtimes: Opt.some(@[PeerRuntime]))
  of stranger:
    LcnApSubject(admission: Opt.some(true))

proc allowing(s: LcnApSubject, scopes: seq[LcnApScope]): LcnApRule =
  var list = scopes
  sortSet(list)
  LcnApRule(
    kind: LcnApRuleKind.lcn_Ap_allow,
    arm_lcn_Ap_allow: LcnApAllow(subject: s, scopes: list),
  )

proc policyFor(
    who: Who, own, iface: Digest, rule: Rule, providers: openArray[string]
): seq[byte] =
  ## `who` may do everything with the contract `own`, without a method list, and
  ## with `iface` what `rule` says. The providers may publish.
  let control = LcnApScope(
    kind: LcnApScopeKind.lcn_Ap_runtime_control,
    arm_lcn_Ap_runtime_control: LcnApRuntimeControl(),
  )
  var
    scopes = @[everything(own)]
    rules = @[
      allowing(LcnApSubject(instances: Opt.some(@[Client])), @[control]),
      allowing(
        LcnApSubject(instances: Opt.some(@[Relay, Notice])),
        @[own, iface].mapIt(access(it, LcnApActionKind.Publish_event)),
      ),
    ]
  if rule != unruled:
    scopes.add(everything(iface))
  if who in {enrolled, stranger}:
    scopes.add(control)
  if who == stranger:
    for p in providers:
      scopes.add(
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_admission,
          arm_lcn_Ap_admission: LcnApAdmission(
            `export`: LcnApExportReference(
              listener: LcnApRemoteAddress(
                kind: LcnApRemoteAddressKind.Tls_tcp,
                arm_Tls_tcp: LcnApRemoteAddressARTlsTcpMap(
                  profile: RemoteOpenTlsTcp, host: "127.0.0.1", port: 7001
                ),
              ),
              provider: p,
            ),
            validity_ms: Opt.some(600_000'u64),
          ),
        )
      )
  rules.add(allowing(who.subjectOf, scopes))
  if rule == denied:
    rules.add(
      LcnApRule(
        kind: LcnApRuleKind.lcn_Ap_deny,
        arm_lcn_Ap_deny: LcnApDeny(subject: who.subjectOf, scopes: @[everything(iface)]),
      )
    )
  sortSet(rules)
  encode(
    LcnAuthorityPolicy(
      source: "interface-routes",
      decision_validity_ms: Opt.some(600_000'u64),
      rules: rules,
    )
  ).tryGet

# The Runtime and its consumer ---------------------------------------------------------------

proc startHook(
    data: pointer, key: seq[byte], host: string, port: uint16
): Result[void, EngineError] {.nimcall, gcsafe, raises: [].} =
  ok()

proc stopHook(data: pointer, key: seq[byte]) {.nimcall, gcsafe, raises: [].} =
  discard

proc closeHook(data: pointer, tokens: seq[string]) {.nimcall, gcsafe, raises: [].} =
  discard

proc world(who: Who, own, iface: Digest, rule: Rule): World =
  var cfg = config()
  cfg.runtimeInstanceId = ThisRuntime
  cfg.statics.add([relayOpen, noticeOpen, caStaticRegistration()])
  cfg.stateRoot = Opt.some(cfg.workDir / "state")
  result.who = who
  result.caDir = cfg.stateRoot.get / "ca"
  createDir(result.caDir)
  result.facts = newSharedFacts(ThisRuntime)
  cfg.facts = result.facts
  cfg.authority = Opt.some(
    AuthorityPolicy(instance: Ca, evaluationDeadline: initDuration(seconds = 60))
  )
  cfg.endpointDir = shortBase / ("e" & $engines)
  if who == transported:
    cfg.routing = @[RelayModule, NoticeModule].mapIt(
      RoutingRule(callee: it, mode: rmLocalTransport)
    )
  cfg.remote = Opt.some(
    RemoteSetup(
      listeners: @[openAt, mutualAt].mapIt(
        LogosNSRuntimeControlRemoteListenerRecord(
          address: it, enabled: true, runtime_control_enabled: true
        )
      ),
      driver: RemoteDriver(start: startHook, stop: stopHook, close: closeHook),
    )
  )
  result.e = newEngine(cfg)
  live = result.e
  for i, (r, id) in [(relayRecord(), Relay), (noticeRecord(), Notice)]:
    result.providers[i] = result.e.create(r, id).tryGet.providerId
  wireAuthority(
    result.caDir,
    AuthorityWiring(
      policy: policyFor(who, own, iface, rule, result.providers),
      runtimeId: ThisRuntime,
      facts: result.facts,
      enrolled: @[PeerRuntime],
    ),
  ).tryGet
  discard result.e.create(
    ModuleRecord(
      module: AuthorityModule,
      strategy: stDirectStatic,
      binding: AuthorityModule,
      primaryContract: Opt.some(toDigest(caRoots().contract).tryGet),
      stateAssignment: Opt.some("ca"),
    ),
    Ca,
  ).tryGet
  for id in [Ca, Relay, Notice]:
    let v = result.e.start(id).tryGet
    doAssert v.state == msReady, id & ": " & $v.failure
  let (_, rc) = result.e.startClient(Client)
  result.rc = rc
  for l in [openAt, mutualAt]:
    for p in result.providers:
      let done = rcCall(
        rc,
        "set_provider_export",
        encode(
          LogosNSRuntimeControlSetProviderExportRequest(
            `export`: LogosNSRuntimeControlProviderExportRecord(
              listener: l,
              provider: LogosNSRuntimeModuleProviderAddress(provider: p),
              enabled: true,
            )
          )
        ).tryGet,
      )
      doAssert done.code == ecOk, done.message

proc down(w: World) =
  w.e.finish()
  unwireAuthority(w.caDir)
  freeSharedFacts(w.facts)

proc enter(w: var World, provider: string) =
  ## The Hello of a remote consumer's Runtime Control connection.
  case w.who
  of direct, transported:
    discard
  of enrolled:
    w.consumer = forwardedId(PeerRuntime, "m1")
    w.token = w.e.remoteAdmit(addressKey(mutualAt), w.consumer).tryGet
  of stranger:
    let a = w.e.openAdmissionAdmit(
      addressKey(openAt),
      encode(LogosNSRuntimeExportReference(listener: openAt, provider: provider)).tryGet,
      1,
      1,
    ).tryGet
    w.consumer = a.consumer
    w.token = a.token

proc routeTo(
    w: World, key, provider: string, root: Digest, scope = access()
): Result[LogosNSRuntimeControlRouteRecord, InvocationFailure] =
  let req = establishReq(key, root, false, Opt.some(providerAddress(provider)), scope)
  let bytes =
    if w.who in {direct, transported}:
      let r = rcCall(w.rc, "establish_route", req)
      if r.code != ecOk:
        return err(InvocationFailure(code: r.code, message: Opt.some(r.message)))
      r.response
    else:
      ?w.e.rcInvoke(w.consumer, w.token, "establish_route", req)
  ok(LogosNSRuntimeControlEstablishRouteResponse.decode(bytes).tryGet.routes[0])

proc codeOf[T](r: Result[T, InvocationFailure]): ErrorCode =
  if r.isOk: ecOk else: r.error.code

type Session = object ## a consumer's end of one route
  local: bool
  h: LogosRouteHandle
  leg: LegTransport
  c: CallerConn

proc open(
    w: World, r: LogosNSRuntimeControlRouteRecord, module: string, b: ModuleBinding
): Session =
  ## `r` materialized; for a remote consumer the session its Runtime opens, whose
  ## boundary also knows the interfaces' names, as one before G1425 did.
  let
    root = toDigest(r.expected_contract.get.schema_root).get
    schema = encodeCbor(schemaResponse(b, root).tryGet)
  if w.who in {direct, transported}:
    let (code, h) = w.rc.materialize(r.route, root, schema)
    doAssert code == ecOk
    return Session(local: true, h: h)
  let ticket = r.invocation.get.arm_1.ticket
  let s =
    if w.who == enrolled:
      w.e
        .remoteRouteAdmit(
          addressKey(mutualAt),
          PeerRuntime,
          newSeq[byte](32),
          helloRequest(module, ticket, root).tryGet,
        )
        .expect("a session")
    else:
      w.e
        .openRouteAdmit(
          addressKey(openAt), w.token, module, true, root, ticket, newSeq[byte](32)
        )
        .expect("a session")
  let set = acceptSchemaResponse(schema, root).tryGet
  var wide = boundary(set, root).tryGet
  wide.surface = set.callSurface
  var mine = selfPeerIdentity().tryGet
  defer:
    closePeerIdentity(mine)
  result = Session(leg: (waitFor openLeg(s.path, mine)).tryGet, c: callerConn(wide))
  doAssert waitFor result.leg.writeLeg(s.hello)
  doAssert (waitFor result.leg.readLeg(1'u32 shl 20)).isSome

proc events(s: var Session): seq[CallerEvent] =
  ## What the next frame says; nothing when none comes, or the session closed.
  let next = s.leg.readLeg(1'u32 shl 20)
  if not (waitFor next.withTimeout(chronos.milliseconds(20_000 * Slow))):
    return @[]
  let frame = next.value
  if frame.isSome:
    result = s.c.receive(frame.get)

proc call(s: var Session, name: string, params = cborMap()): ErrorCode =
  if s.local:
    return s.h.raw(name, encodeCbor(params)).code
  let (id, bytes) = s.c.request(name, params).tryGet
  doAssert waitFor s.leg.writeLeg(bytes)
  while true:
    let got = s.events()
    doAssert got.len > 0, "the session said no more"
    for ev in got:
      if ev.kind == ceResponse and ev.id == id:
        return (if ev.outcome.ok: ecOk else: ev.outcome.failure.code)

var heard: Atomic[int] ## events that reached a local handler

proc onRaised(
    name: cstring, data: ptr UncheckedArray[uint8], len: csize_t, userData: pointer
) {.cdecl, gcsafe, raises: [].} =
  heard.atomicInc

proc subscribe(s: var Session, event: string): ErrorCode =
  if s.local:
    var id: LogosSubscriptionId
    return errorCode(
      int64(s.h.vtable.subscribe(addr s.h, cstring(event), onRaised, nil, addr id).code)
    ).get
  doAssert waitFor s.leg.writeLeg(s.c.subscribe(1, event).tryGet)
  while true:
    let got = s.events()
    doAssert got.len > 0, "the session said no more"
    for ev in got:
      if ev.kind == ceSubscription and ev.id == 1:
        return (if ev.failure.isNone: ecOk else: ev.failure.get.code)

proc hears(s: var Session): bool =
  ## Whether an event comes to the subscription `subscribe` made.
  if s.local:
    return waitUntil(
      proc(): bool =
        heard.load > 0
    )
  while true:
    let got = s.events()
    if got.len == 0:
      return false
    if got.anyIt(it.kind == ceEvent):
      return true

proc close(s: var Session) =
  if s.local:
    s.h.release()
  else:
    waitFor s.leg.closeWait()

func onlyMethod(root: Digest): LogosNSRuntimeControlRouteAccess =
  LogosNSRuntimeControlRouteAccess(methods: Opt.some(@[@root]))

let
  channel1 = cborMap((cbor("channel"), cbor(1'u64)))
  pulse = acceptContractSet(PulseDoc).tryGet.primary
  pingRoot = declarationRoot(pulse.model, pulse.model.methods[0])

func lines(w: World, about: Digest): seq[string] =
  ## The diagnostics that name the contract `about`.
  {.cast(noSideEffect).}:
    w.e.diagnostics.filterIt(toHex(about) in it)

suite "run.interface_routes: a rule on an interface holds however its provider is reached (RUNTIME l.411-420, l.878-886; TRANSPORT l.1054-1069)":
  teardown:
    leftover()

  for who in Who:
    for (label, own) in [("its own", relayRoot), ("an earlier", relayA1Root)]:
      for rule in Rule:
        test "[TRN-0160] [IMPL-DECISION G1425] " & $who & ", " & label & " contract, " &
          $rule &
          ": the route to the contract does not carry the interface's method, which runs only on a route to the interface, and there only when a rule allows it":
          var w = world(who, own, pulseRoot, rule)
          w.enter(w.providers[0])
          var s = w.open(
            w.routeTo("own", w.providers[0], own).expect("a route"),
            RelayModule,
            relayBinding(),
          )
          relayCalls.store(0)
          check s.call("read", channel1) == ecOk
          check relayCalls.load == 1
          check s.call("ping") == ecMethodNotFound
          check relayCalls.load == 1
          s.close()
          # A scope that lists the interface's method is none of this contract's.
          check w.routeTo("listed", w.providers[0], own, onlyMethod(pingRoot)).codeOf ==
            ecInvalidParams
          let other = w.routeTo("interface", w.providers[0], pulseRoot)
          if rule == allowed:
            check other.codeOf == ecOk
            var i = w.open(other.expect("a route"), RelayModule, relayBinding())
            check i.call("ping") == ecOk
            check relayCalls.load == 2
            i.close()
          else:
            check other.codeOf == ecNotAuthorised
          w.down()

    test "[TRN-0112] [IMPL-DECISION G1425] " & $who &
      ": an interface's event is subscribed to on a route to the interface, and not on one to the module's contract":
      var w = world(who, noticeRoot, alertRoot, allowed)
      w.enter(w.providers[1])
      var s = w.open(
        w.routeTo("own", w.providers[1], noticeRoot).expect("a route"),
        NoticeModule,
        notice,
      )
      check s.subscribe(RaisedEvent) == ecNotAuthorised
      check s.call("clear") == ecMethodNotFound
      var i = w.open(
        w.routeTo("interface", w.providers[1], alertRoot).expect("a route"),
        NoticeModule,
        notice,
      )
      check i.call("clear") == ecOk
      heard.store(0)
      check i.subscribe(RaisedEvent) == ecOk
      check raiseAlert(3) == CErrorCode(ord(ecOk))
      check i.hears()
      i.close()
      s.close()
      w.down()

    test "[RUN-0567] [IMPL-DECISION G1425] " & $who &
      ": a route asked for without an access list has none in its record, which the authority allowed, and one with a list has that list":
      # So a consumer's Runtime that refuses a list with a name from outside the
      # contract refuses no route whose consumer listed nothing.
      var w = world(who, noticeRoot, sealRoot, allowed)
      w.enter(w.providers[1])
      check w.routeTo("open", w.providers[1], noticeRoot).expect("a route").access ==
        LogosNSRuntimeControlRouteAccess()
      let model = notice.primary.get.model
      let list = onlyMethod(declarationRoot(model, model.methods[0]))
      check w
        .routeTo("listed", w.providers[1], noticeRoot, list)
        .expect("a route").access == list
      w.down()

  for who in [direct, transported]:
    test "[IMPL-DECISION G1425] [IMPL-DECISION G277] " & $who &
      ": a method that an interface marks leaves the route to the module's contract as it is, in a refc build too, which refuses the interface's":
      var w = world(who, noticeRoot, sealRoot, allowed)
      var s = w.open(
        w.routeTo("own", w.providers[1], noticeRoot).expect("a route"),
        NoticeModule,
        notice,
      )
      noticeCalls.store(0)
      check s.call("status") == ecOk
      check s.call("take") == ecMethodNotFound
      check noticeCalls.load == 1
      s.close()
      let r = w.routeTo("interface", w.providers[1], sealRoot)
      when ChannelsMove:
        var i = w.open(r.expect("a route"), NoticeModule, notice)
        check i.call("take") == ecOk
        i.close()
      else:
        check r.codeOf == ecModule
      w.down()

  for who in [enrolled, stranger]:
    test "[TRN-0455] [RUN-1307] [IMPL-DECISION G1425] " & $who &
      ": a method that an interface marks refuses the routes that carry it, the interface's, and not the route to the module's contract":
      var w = world(who, noticeRoot, sealRoot, allowed)
      w.enter(w.providers[1])
      let r = w.routeTo("own", w.providers[1], noticeRoot)
      check r.codeOf == ecOk
      if r.isOk:
        var s = w.open(r.get, NoticeModule, notice)
        noticeCalls.store(0)
        check s.call("status") == ecOk
        check s.call("take") == ecMethodNotFound
        check noticeCalls.load == 1
        s.close()
      check w.routeTo("interface", w.providers[1], sealRoot).codeOf == ecInvalidParams
      w.down()

suite "run.interface_routes: why an interface's name was refused":
  teardown:
    leftover()

  for who in [direct, transported]:
    test "[IMPL-DECISION G1425] " & $who &
      ": one diagnostic names the consumer, the method or event and the interface that needs a route; not again for the same interface, and none for a name that nothing declares":
      var w = world(who, noticeRoot, alertRoot, unruled)
      var s = w.open(
        w.routeTo("own", w.providers[1], noticeRoot).expect("a route"),
        NoticeModule,
        notice,
      )
      check s.call("no_such_method") == ecMethodNotFound
      check w.e.diagnostics.allIt("no_such_method" notin it)
      check w.lines(alertRoot).len == 0
      check s.subscribe(RaisedEvent) == ecNotAuthorised
      check w.lines(alertRoot) ==
        @[
          Client & " was refused " & RaisedEvent & " on a route to " & Notice &
            ": it belongs to the interface " & toHex(alertRoot) &
            ", which needs a route of its own and a rule that allows it"
        ]
      for _ in 1 .. 3:
        check s.call("clear") == ecMethodNotFound
      check w.lines(alertRoot).len == 1
      # Another interface has its own line.
      check w.lines(sealRoot).len == 0
      for _ in 1 .. 3:
        check s.call("take") == ecMethodNotFound
      check w.lines(sealRoot).len == 1
      s.close()
      w.down()

    test "[IMPL-DECISION G1425] " & $who &
      ": a module that asks for one interface after the other gets eight diagnostics, however often it asks":
      var w = world(who, noticeRoot, alertRoot, unruled)
      var s = w.open(
        w.routeTo("own", w.providers[1], noticeRoot).expect("a route"),
        NoticeModule,
        notice,
      )
      for _ in 1 .. 2:
        for i in 0 ..< spareDocs.len:
          check s.call("hit" & $i) == ecMethodNotFound
        check s.call("clear") == ecMethodNotFound
        check s.call("take") == ecMethodNotFound
      check w.e.diagnostics.countIt("belongs to the interface" in it) == 8
      check w.lines(alertRoot).len == 0
      s.close()
      w.down()

  for who in [enrolled, stranger]:
    test "[IMPL-DECISION G1425] " & $who & ": writes no such diagnostic":
      var w = world(who, noticeRoot, alertRoot, unruled)
      w.enter(w.providers[1])
      var s = w.open(
        w.routeTo("own", w.providers[1], noticeRoot).expect("a route"),
        NoticeModule,
        notice,
      )
      check s.call("clear") == ecMethodNotFound
      check s.subscribe(RaisedEvent) == ecNotAuthorised
      check w.lines(alertRoot).len == 0
      s.close()
      w.down()
