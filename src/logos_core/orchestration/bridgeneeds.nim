## What an app's configuration needs for its bridge, the module through which an
## app that contains the Runtime calls other modules (DECISIONS G1422, G1424;
## docs/APP-BRIDGE.md) [IMPL].
##
## The bridge's code and the rules that permit its calls must name the same
## methods and events, so both are made from one file, `<module>.bridge`
## (`logos_sdk_common/codegen/bridge`). This is the rules' half: `bridgeNeeds`
## makes them in the policy's own types, with the bridge's entries for the
## configuration. `lcn-app-config` prints the same for an app that is not
## written in Nim.
##
## [IMPL-DECISION G1422] For one binding, with contract C, methods M, events E
## and its provider P, in this order below:
## 1. the bridge's Runtime Control methods;
## 2. `establish-route` and `renew-route` of C on P, with the lists M, E and E:
##    exactly what the bridge asks for. An empty list allows none, and a missing
##    one would allow any;
## 3. `call` of C on P, with M alone;
## 4. `subscribe-event` of C on P, with E alone. The authority compares every
##    list of a request, so one scope for 2 to 4 refuses each call and each
##    subscription;
## 5. `discover` of C, naming no provider: without it a provider that does not
##    exist yet is NOT_AUTHORISED, like a refusal, and not NOT_READY;
## 6. a deny of every Runtime Control event: an allow of 1's methods covers the
##    events too, about every module, and no allow says "and no event";
## 7. for P itself, `publish-event` of C with E: without it no event arrives, and
##    neither side sees an error.

{.push raises: [].}

import std/[algorithm, sequtils, strutils]
import results
import logos_sdk_common/cbor
import logos_sdk_common/codegen/[bridge, common_types]
import logos_sdk_common/codegen/descnames
from logos_sdk_common/iface/names import checkModuleName
from ../authority/policy import isRuntimeIdV4
from ../authority/scopes import sortSet
import ../runtime/host_config_types
from ../runtime/rcaddress import isOpenAdmissionProfile
import ../version

export results, bridge

const
  AppBridgeFormat* = "logos-core-nim.app-bridge.v1"
  AppProviderFormat* = "logos-core-nim.app-provider.v1"

type
  BridgeProvider* = object ## Where one binding's provider is.
    alias*: string
    case facade*: bool
    of false:
      instance*: string ## its instance in the app's Runtime
    of true:
      module*: string ## the module of the app's `remote.facades` entry
      provider*: LcnAppProvider ## the provider's file, from its Runtime's side

  BridgePlace* = object ## What only the app knows.
    instance*: string ## the bridge's
    runtime*: string
      ## the app's Runtime's `runtime_instance_id`, for the rules of another
      ## Runtime: needed with a facade
    providers*: seq[BridgeProvider] ## one for each binding

func localProvider*(alias, instance: string): BridgeProvider =
  BridgeProvider(alias: alias, facade: false, instance: instance)

func facadeProvider*(alias, module: string, p: LcnAppProvider): BridgeProvider =
  BridgeProvider(alias: alias, facade: true, module: module, provider: p)

# Scopes ----------------------------------------------------------------------------

func commitment(b: BridgeBinding): SchemaCommitment =
  SchemaCommitment(schema_root: @(b.contract))

proc asSet[T](xs: seq[T]): seq[T] =
  ## `xs` as the policy format's sets are: strictly ascending by encoding.
  var
    sorted = xs
    last: seq[byte]
  sortSet(sorted)
  for x in sorted:
    let e = encodeCbor(toCbor(x))
    if e != last:
      result.add(x)
    last = e

func roots(xs: seq[Digest]): Opt[seq[LcnApDecl]] =
  ## The list of these declarations; `readBridge` has checked its order, which
  ## is that of their encodings too, all being 32 bytes long.
  Opt.some(xs.mapIt(LcnApDecl(kind: LcnApDeclKind.Bstr, arm_Bstr: @it)))

proc access(
    b: BridgeBinding,
    actions: seq[LcnApActionKind],
    providers = Opt.none(LcnApSelector),
    lists = Opt.none(LcnApAccess),
): LcnApScope =
  LcnApScope(
    kind: LcnApScopeKind.lcn_Ap_provider_access,
    arm_lcn_Ap_provider_access: LcnApProviderAccess(
      contract: LcnApProviderAccessContractChoice(
        kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
        arm_logos_Schema_commitment: b.commitment,
      ),
      actions: asSet(actions.mapIt(LcnApAction(kind: it))),
      providers: providers,
      access: lists,
    ),
  )

proc bindingScopes(b: BridgeBinding, provider: LcnApSelector): seq[LcnApScope] =
  ## Scopes 2 to 5 of `b`, whose provider the rules know as `provider`.
  let p = Opt.some(provider)
  result.add(
    b.access(
      @[LcnApActionKind.Establish_route, LcnApActionKind.Renew_route],
      p,
      Opt.some(
        LcnApAccess(
          methods: roots(b.methods),
          publish_events: roots(b.events),
          subscribe_events: roots(b.events),
        )
      ),
    )
  )
  if b.methods.len > 0:
    result.add(
      b.access(
        @[LcnApActionKind.Call], p, Opt.some(LcnApAccess(methods: roots(b.methods)))
      )
    )
  if b.events.len > 0:
    result.add(
      b.access(
        @[LcnApActionKind.Subscribe_event],
        p,
        Opt.some(LcnApAccess(subscribe_events: roots(b.events))),
      )
    )
  result.add(b.access(@[LcnApActionKind.Discover]))

proc runtimeControl(
    methods: openArray[string], targets = Opt.none(LcnApSelector)
): LcnApScope =
  LcnApScope(
    kind: LcnApScopeKind.lcn_Ap_runtime_control,
    arm_lcn_Ap_runtime_control: LcnApRuntimeControl(
      methods: Opt.some(
        asSet(methods.mapIt(LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: it)))
      ),
      targets: targets,
    ),
  )

func remoteUse(runtime: string, address: LcnApRemoteAddress): LcnApScope =
  LcnApScope(
    kind: LcnApScopeKind.lcn_Ap_remote_use,
    arm_lcn_Ap_remote_use: LcnApRemoteUse(
      binding: LcnApRemoteBinding(runtime_instance_id: runtime, address: address)
    ),
  )

proc allow(subject: LcnApSubject, scopes: seq[LcnApScope]): LcnApRule =
  LcnApRule(
    kind: LcnApRuleKind.lcn_Ap_allow,
    arm_lcn_Ap_allow: LcnApAllow(subject: subject, scopes: asSet(scopes)),
  )

proc noControlEvent(subject: LcnApSubject): LcnApRule =
  ## Rule 6 for a bridge. A pattern with an empty method list and no event list
  ## matches each request for an event and none for a method (G701).
  LcnApRule(
    kind: LcnApRuleKind.lcn_Ap_deny,
    arm_lcn_Ap_deny: LcnApDeny(subject: subject, scopes: @[runtimeControl([])]),
  )

proc publishes(b: BridgeBinding, instance: string): seq[LcnApRule] =
  ## Rule 7 of `b`, whose provider is `instance` in the policy's own Runtime.
  ## The contract is the route's, which is the binding's own, also where the
  ## provider's is a later one that extends it.
  if b.events.len > 0:
    result.add(
      allow(
        LcnApSubject(instances: Opt.some(@[instance])),
        @[
          b.access(
            @[LcnApActionKind.Publish_event],
            lists = Opt.some(LcnApAccess(publish_events: roots(b.events))),
          )
        ],
      )
    )

# The bridge's needs ----------------------------------------------------------------

func checkInstance(what, id: string): Result[void, string] =
  if id.len notin 1 .. 128:
    return err(what & " is not an instance id of 1 to 128 bytes")
  ok()

proc encodeProvider*(p: LcnAppProvider): Result[seq[byte], string]

proc check(b: Bridge, at: BridgePlace): Result[void, string] =
  ?checkBridge(b)
  ?checkInstance("the bridge's instance", at.instance)
  for i, p in at.providers:
    if not b.bindings.anyIt(it.alias == p.alias):
      return err("the bridge " & b.module & " has no binding " & shown(p.alias))
    if at.providers[0 ..< i].anyIt(it.alias == p.alias):
      return err("the binding " & p.alias & " has two providers")
  for x in b.bindings:
    template refuse(why: string) =
      return err("the binding " & x.alias & ": " & why)

    let given = at.providers.filterIt(it.alias == x.alias)
    case x.reach
    of reachOpenAdmission:
      # [IMPL-DECISION G1422] Its rules name an admission, which exists only
      # after the app's Runtime connects.
      refuse("this version makes no rules for the reach open-admission")
    of reachLocal:
      if given.len == 0 or given[0].facade:
        refuse("its reach is local, so it needs its provider's instance")
      checkInstance("its provider's instance", given[0].instance).isOkOr:
        refuse(error)
    of reachFacade:
      if given.len == 0 or not given[0].facade:
        refuse("its reach is facade, so it needs the facade's module and provider file")
      checkModuleName(given[0].module).isOkOr:
        refuse("its facade's module: " & error)
      encodeProvider(given[0].provider).isOkOr:
        refuse("its provider file: " & error)
      if not isRuntimeIdV4(at.runtime):
        refuse(
          "the rules of its provider's Runtime name the app's, so the app's " &
            "runtime_instance_id is needed, a lowercase UUID version 4"
        )
      if given[0].provider.runtime_instance_id == at.runtime:
        refuse("its provider file is of the app's own Runtime")
      # One entry of remote.facades has one target, and its module names it here.
      for p in at.providers:
        if p.facade and p.module == given[0].module and
            p.provider.encode != given[0].provider.encode:
          refuse(
            "its facade's module " & given[0].module & " is that of the binding " &
              p.alias & " too, with another provider file: name each facade apart"
          )
  if b.runtimeControl.len > 0:
    let known = ?runtimeControlMethods()
    for m in b.runtimeControl:
      if m notin known:
        return err("this version's Runtime Control has no method " & shown(m))
  ok()

type Asked = object ## What one other Runtime's operator is asked for.
  runtime: string
  instances: seq[string] ## the providers
  scopes: seq[LcnApScope] ## the bridge's
  publishers: seq[LcnApRule] ## the providers'

proc bridgeNeeds*(b: Bridge, at: BridgePlace): Result[LcnAppBridge, string] =
  ## [IMPL-DECISION G1422] The rules and entries that let the bridge `b` make
  ## its calls from an app's configuration, and no others.
  ?check(b, at)
  var
    scopes = @[runtimeControl(@BridgeRouteMethods & b.runtimeControl)]
    rules: seq[LcnApRule]
    asked: seq[Asked]
    requires: seq[LcnAppRequirement]
    facades: seq[LcnAppBridgeFacade]
  for x in b.bindings:
    requires.add(
      LcnAppRequirement(
        contract: x.commitment,
        cardinality: LcnAppRequirementCardinalityChoice(
          kind: LcnAppRequirementCardinalityChoiceKind.Single
        ),
      )
    )
    let p = at.providers.filterIt(it.alias == x.alias)[0]
    if not p.facade:
      scopes.add(x.bindingScopes(LcnApSelector(instances: Opt.some(@[p.instance]))))
      rules.add(x.publishes(p.instance))
      continue
    # [IMPL-DECISION G1424] The app's Runtime knows a facade by its module
    # alone. It asks its authority about each address it connects to: that of
    # the provider's Runtime Control, and that of the listener the route names.
    scopes.add(x.bindingScopes(LcnApSelector(modules: Opt.some(@[p.module]))))
    let there = p.provider.runtime_instance_id
    for address in [p.provider.control, p.provider.listener]:
      scopes.add(remoteUse(there, address))
    let target = ?LcnRtRemoteListenerAddress.fromCbor(toCbor(p.provider.control))
    facades.add(
      LcnAppBridgeFacade(
        module: p.module,
        target: LcnAppRemoteFacadeTarget(
          runtime_instance_id: there, address: target, module: p.provider.module
        ),
      )
    )
    # The provider's Runtime decides for itself, about the app's instance.
    var i = asked.mapIt(it.runtime).find(there)
    if i < 0:
      i = asked.len
      asked.add(Asked(runtime: there, scopes: @[runtimeControl(BridgeRouteMethods)]))
    asked[i].scopes.add(
      x.bindingScopes(LcnApSelector(instances: Opt.some(@[p.provider.instance])))
    )
    asked[i].publishers.add(x.publishes(p.provider.instance))
    if p.provider.instance notin asked[i].instances:
      asked[i].instances.add(p.provider.instance)
      sortSet(asked[i].instances)
  let here = LcnApSubject(instances: Opt.some(@[at.instance]))
  rules.add(@[allow(here, scopes), noControlEvent(here)])
  asked.sort(
    proc(x, y: Asked): int =
      cmp(x.runtime, y.runtime)
  )
  let caller =
    LcnApSubject(runtimes: Opt.some(@[at.runtime]), instances: Opt.some(@[at.instance]))
  let operators = asked.mapIt(
    LcnAppBridgeOperator(
      runtime_instance_id: it.runtime,
      rules: asSet(@[allow(caller, it.scopes), noControlEvent(caller)] & it.publishers),
      # [IMPL-DECISION G1424] What the app's Runtime calls by itself for a facade.
      # One rule each, so that an operator can give the first alone: only that one
      # can be held to the providers, since a list method names no target
      # (docs/AUTHORITY-POLICY.md, `runtime-control`).
      optional: asSet(
        @[
          allow(
            caller,
            @[
              runtimeControl(
                ["describe_provider"],
                Opt.some(LcnApSelector(instances: Opt.some(it.instances))),
              )
            ],
          ),
          allow(caller, @[runtimeControl(["list_modules"])]),
        ]
      ),
    )
  )
  let needs = LcnAppBridge(
    core_version: CoreVersion,
    core_revision:
      if CoreRevision.len > 0:
        Opt.some(CoreRevision)
      else:
        Opt.none(string),
    module: LcnAppModule(
      instance: at.instance,
      module: b.module,
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Direct_static,
        arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: b.module),
      ),
      requires: Opt.some(requires),
    ),
    rules: asSet(rules),
    orchestrator_default: LcnAppBridgeDefault(module: b.module, instance: at.instance),
    orchestrator_scope: LcnApScope(
      kind: LcnApScopeKind.lcn_Ap_module_execution,
      arm_lcn_Ap_module_execution: LcnApModuleExecution(
        targets: LcnApSelector(instances: Opt.some(@[at.instance])),
        actions: @[
          LcnApModuleExecutionActionsLIChoice(
            kind: LcnApModuleExecutionActionsLIChoiceKind.Start
          )
        ],
        modes: Opt.some(
          @[
            LcnApModuleExecutionModesLIChoice(
              kind: LcnApModuleExecutionModesLIChoiceKind.Direct
            )
          ]
        ),
      ),
    ),
    facades:
      if facades.len > 0:
        Opt.some(asSet(facades))
      else:
        Opt.none(seq[LcnAppBridgeFacade]),
    operators:
      if operators.len > 0:
        Opt.some(operators)
      else:
        Opt.none(seq[LcnAppBridgeOperator]),
  )
  discard ?needs.encode()
  ok(needs)

# The provider's file ---------------------------------------------------------------

func parts(a: LcnApRemoteAddress): tuple[host: string, port: uint16, profile: string] =
  case a.kind
  of LcnApRemoteAddressKind.Tls_tcp:
    (a.arm_Tls_tcp.host, a.arm_Tls_tcp.port, a.arm_Tls_tcp.profile)
  of LcnApRemoteAddressKind.Quic:
    (a.arm_Quic.host, a.arm_Quic.port, a.arm_Quic.profile)

func hostPort*(a: LcnApRemoteAddress): string =
  ## `HOST:PORT`, as the options of `lcn-app-config provider` name a listener.
  let p = a.parts
  p.host & ":" & $p.port

proc encodeProvider*(p: LcnAppProvider): Result[seq[byte], string] =
  ## [IMPL-DECISION G1424] The provider file of `p`, checked.
  if not isRuntimeIdV4(p.runtime_instance_id):
    return err("the runtime_instance_id is not a lowercase UUID version 4")
  for a in [p.control, p.listener]:
    if isOpenAdmissionProfile(a.parts.profile):
      return
        err("the address " & a.hostPort & " is of Open Admission, which no facade uses")
  if p.module.isSome:
    checkModuleName(p.module.get).isOkOr:
      return err("the module: " & error)
  p.encode()

proc readProvider*(data: openArray[byte]): Result[LcnAppProvider, string] =
  ## [IMPL-DECISION G1424] The provider file `data`.
  let v = decodeCbor(data).valueOr:
    return err("not a provider file: " & $error)
  let format = v.lookup("format")
  if v.kind != ckMap or format.isNone or format.get.kind != ckText or
      format.get.text != AppProviderFormat:
    return err("not a provider file of format " & AppProviderFormat)
  let p = ?LcnAppProvider.fromCbor(v)
  discard ?encodeProvider(p)
  ok(p)

proc pick(
    what, option: string, among: seq[LcnApRemoteAddress], wanted: string
): Result[LcnApRemoteAddress, string] =
  ## The address `wanted` names, else the only one there is. It is always the
  ## configuration's own value, never one that was typed: the rules must repeat
  ## an address byte for byte, its profile and server name included.
  let names = among.mapIt(it.hostPort).join(", ")
  if among.len == 0:
    return err("the configuration has no enabled listener " & what)
  let hits = among.filterIt(wanted.len == 0 or it.hostPort == wanted)
  if hits.len == 1:
    return ok(hits[0])
  if hits.len == 0:
    return
      err(shown(wanted) & " is no enabled listener " & what & "; there is " & names)
  err(
    (
      if wanted.len == 0: "several enabled listeners " & what
      else: "several of the enabled listeners " & what & " are at " & wanted
    ) & ": " & names & (if wanted.len == 0: "; name one with " & option
    else: "")
  )

proc providerOf*(
    c: LcnAppConfig, instance: string, listener = "", control = ""
): Result[LcnAppProvider, string] =
  ## [IMPL-DECISION G1424] The provider file for `instance` of the Runtime that
  ## `c` configures, made on that Runtime's side. Which listener an instance is
  ## exported through is not in a configuration, since a provider's id exists
  ## only once the Runtime runs. So with several listeners, `listener` names one
  ## as `HOST:PORT`, and `control` does the same for Runtime Control's. Without
  ## `control` it is the same listener, if that one serves Runtime Control.
  ?checkInstance("the provider's instance", instance)
  if c.runtime.runtime_instance_id.isNone:
    return err("the configuration has no runtime.runtime_instance_id")
  var all, withControl: seq[LcnApRemoteAddress]
  if c.remote.isSome:
    for l in c.remote.get.listeners.get(@[]):
      let a = ?LcnApRemoteAddress.fromCbor(toCbor(l.address))
      if l.enabled and not isOpenAdmissionProfile(a.parts.profile):
        all.add(a)
        if l.runtime_control_enabled:
          withControl.add(a)
  let through = ?pick("for enrolled Runtimes", "--listener:HOST:PORT", all, listener)
  var target = through
  if control.len > 0 or not withControl.anyIt(toCbor(it) == toCbor(through)):
    target = ?pick(
      "with Runtime Control for enrolled Runtimes", "--control:HOST:PORT", withControl,
      control,
    )
  var module = Opt.none(string)
  for m in c.modules:
    if m.instance == instance:
      module = Opt.some(m.module)
  let p = LcnAppProvider(
    runtime_instance_id: c.runtime.runtime_instance_id.get,
    instance: instance,
    module: module,
    control: target,
    listener: through,
  )
  discard ?encodeProvider(p)
  ok(p)

{.pop.}
