## Step 8b (DECISIONS I85): from an engine `AuthzRequest` to a Capability
## Authority `evaluate_request`, and the checks of a decision against the
## request it answers.
##
## Requests (CA §3, §5; RUNTIME §9):
## - The consumer is the module instance whose operation it is: the engine is
##   never one (CAP-0011, CAP-0013, CAP-0014, RUN-0324, RUN-0858; BCP-0073).
## - One request is one operation: exactly one non-permission scope, naming
##   only the action being evaluated (CAP-0096, CAP-0097; 8a's G207 shape). A
##   `stop_module` is two requests decided together: its Runtime Control scope
##   and its `module_execution` `stop` scope (CA l.331).
## - Every array the Runtime builds is a set in deterministic-CBOR order
##   (CAP-0022 to CAP-0024), and every provider address carries the Runtime id
##   (CAP-0038, CAP-0039). Contract commitments and declaration roots are the
##   resolved ones; the Runtime Control and Capability Authority roots are
##   recomputed from the mirrored contracts (CAP-0089, CAP-0090).
## - [IMPL] A Runtime Control scope carries every selector the operation
##   determines (`modules` and `instances` for an instance target, `providers`
##   for a provider target, `routes` for a route), so a grant on any one of
##   them covers it (CA l.122-134). 8a's policy matcher then needs
##   Runtime Control rules that target `modules` or nothing.
## - No `commitment` is sent: the Runtime adds no retention of its own.
## - [TF-32 interim; G217 amended; I93] Under a selected permission profile
##   the execution decision carries one permission scope per saved setting
##   beside its execution scope (CA l.341); without one, the execution scope
##   alone.
##
## Decisions (CA §5, l.546-565), checked off the Runtime thread. Every failure
## is an evaluation failure, never a deny (CAP-0118, CAP-0260, CAP-0261,
## RUN-0327): the consumer and the requested scopes match the request; every
## received set is ordered; the allow and deny arms carry only their fields;
## `valid_until` follows `issued_at`; every allowed scope is covered by a
## requested one and every requested scope covers an allowed one (8a's
## `covers`, alternatives never combined; a permission scope contained
## through its definition in the selected profile, CAP-0021); nothing allowed
## lacks an enforcement point here (placements, a mode other than direct,
## and permission scopes the selected profile does not define with an active
## point; CAP-0084, CAP-0068); and an allow that
## keeps a route usable has `valid_until` (CAP-0049, RUN-0566; S8b-2 interim,
## TF-33).

{.push raises: [].}

import std/[strutils, tables]
import results
import logos_sdk_common/cbor
import logos_sdk_common/codegen/common_types
import ../authority/scopes
import ../sandbox
from logos_sdk_common/contracts/rc_types import LogosNSRuntimeControlRouteAccess, decode
import ./[authz, forwarded]

type
  EvaluateRequest* = LogosNSCapabilityAuthorityEvaluateRequest
  EvaluateResponse* = LogosNSCapabilityAuthorityEvaluateResponse
  GrantChanged* = LogosNSCapabilityAuthorityGrantChangedEvent

func codeText(s: string): string =
  ## A generated enum name (`Not_granted`) as its CDDL text (`not-granted`).
  s.toLowerAscii.replace('_', '-')

proc address*(runtimeId, instance: string): Address =
  Address(runtime_instance_id: runtimeId, module_instance_id: instance)

proc consumerAddress*(runtimeId, consumer: string): Address =
  ## [G413, G415] The consumer `consumer` of this Runtime (`runtimeId`) as an
  ## address: a forwarded consumer's names its own Runtime (`forwarded.nim`).
  let p = consumerParts(runtimeId, consumer)
  Address(runtime_instance_id: p.runtime, module_instance_id: p.instance)

proc consumerRef*(runtimeId, consumer: string): ConsumerRef =
  ## [SPEC CA §2; RUNTIME §9.3.9] Maps an engine consumer id to its exact
  ## `logos.runtime.consumer_reference` (`admission_reference` for Open
  ## Admission, `module_instance_address` otherwise).
  if consumer.isAdmissionConsumer:
    let p = admissionConsumerParts(consumer)
    toConsumer(
      AdmissionRef(target_runtime: p.targetRuntime, admission_id: p.admissionId)
    )
  else:
    toConsumer(consumerAddress(runtimeId, consumer))

proc providerAddress(runtimeId, provider: string): ProviderAddress =
  ProviderAddress(provider: provider, runtime_instance_id: Opt.some(runtimeId))

proc routeAccess(bytes: openArray[byte]): Result[Opt[RouteAccess], string] =
  if bytes.len == 0:
    return ok(Opt.none(RouteAccess))
  let a = LogosNSRuntimeControlRouteAccess.decode(bytes).valueOr:
    return err("the route access does not decode: " & error)
  ok(
    Opt.some(
      RouteAccess(
        methods: a.methods,
        publish_events: a.publish_events,
        subscribe_events: a.subscribe_events,
      )
    )
  )

proc controlScope(q: AuthzRequest, runtimeId: string): Result[Scope, string] =
  var s: RuntimeControlScope
  if q.action == aaRuntimeControl and q.targetRuntime.len > 0:
    # [G574] Outbound connect_remote (and G572 once-only forward): unconstrained
    # runtime-control scope for the target Runtime and expected contract root.
    let commitment =
      if q.contract.len == 32:
        SchemaCommitment(schema_root: q.contract)
      else:
        rcContract()
    return
      ok(toScope(RuntimeControlScope(runtime: q.targetRuntime, contract: commitment)))
  if q.action == aaObserveEvent:
    # [G161 extension (TF-09); I86] The event's own entry and no method (an
    # empty method list permits none, CA l.129); a subscription asks without
    # selectors and the allow is applied to each subject (`observe.admits`).
    if q.operation notin rcContractInfo().events:
      return err("no Runtime Control event " & q.operation)
    s = RuntimeControlScope(
      runtime: runtimeId,
      contract: rcContract(),
      methods: Opt.some(newSeq[Root]()),
      events: Opt.some(@[rcEventRoot(q.operation)]),
    )
  else:
    if q.operation notin rcContractInfo().methods:
      return err("no Runtime Control method " & q.operation)
    s = RuntimeControlScope(
      runtime: runtimeId,
      contract: rcContract(),
      methods: Opt.some(@[rcMethodRoot(q.operation)]),
    )
  case q.action
  of aaRuntimeControl:
    if q.route.len > 0:
      s.routes = Opt.some(@[q.route])
  else:
    if q.providerSelector:
      s.providers = Opt.some(@[providerAddress(runtimeId, q.provider)])
    else:
      if q.module.len > 0:
        s.modules = Opt.some(@[q.module])
      if q.instance.len > 0:
        s.instances = Opt.some(@[q.instance])
  ok(toScope(s))

proc executionScope(
    q: AuthzRequest, runtimeId: string, action: MeActionKind
): Result[Scope, string] =
  if q.module.len == 0 or q.instance.len == 0:
    return err("an execution request names no module instance")
  var me = ModuleExecutionScope(
    runtime: runtimeId,
    module: q.module,
    instance: Opt.some(q.instance),
    actions: @[MeAction(kind: action)],
    modes: Opt.some(
      @[
        ExecMode(
          kind: (if q.hosted: ExecModeKind.Local_transport else: ExecModeKind.Direct)
        )
      ]
    ),
    # [SPEC CA l.320-321; plan §2.11; G272; Track B] A hosted execution names
    # its exact placement (`process` or `sandbox`), which needs `local-transport`.
    placements: (
      if q.hosted:
        let pk =
          case q.placement
          of "sandbox": PlacementKind.Sandbox
          of "container": PlacementKind.Container
          else: PlacementKind.Process
        Opt.some(@[Placement(kind: pk)])
      else:
        Opt.none(seq[Placement])
    ),
  )
  # [5-8; PKG-0346, PKG-0512] Package-backed execution carries verified package,
  # version, and artifact id into ModuleExecutionScope.
  if q.package.len > 0:
    me.package = Opt.some(q.package)
    if q.version.len > 0:
      me.version = Opt.some(q.version)
    if q.artifact.len > 0:
      me.artifact = Opt.some(q.artifact)
  # [AMEND CA §3.3, RUNTIME §5.3] Group-hosted execution names its host group;
  # only permitted with hosted_dynamic + process placement.
  if q.hostGroup.len > 0:
    if not q.hosted or (q.placement.len > 0 and q.placement != "process"):
      return err("host_groups requires hosted_dynamic process placement")
    me.host_groups = Opt.some(@[q.hostGroup])
  ok(toScope(me))

proc accessScope(q: AuthzRequest, runtimeId: string): Result[Scope, string] =
  if q.contract.len != 32:
    return err("a provider-access request names no contract")
  var s = ProviderAccessScope(contract: SchemaCommitment(schema_root: q.contract))
  template one(action: PaActionKind) =
    s.actions = @[PaAction(kind: action)]

  template routed() =
    if q.provider.len == 0 or q.route.len == 0:
      return err("a routed request names no provider or route")
    s.providers = Opt.some(@[providerAddress(runtimeId, q.provider)])
    s.routes = Opt.some(@[q.route])

  template declared(): seq[seq[byte]] =
    if q.declaration.len != 32:
      return err("a routed request names no declaration")
    @[q.declaration]

  case q.action
  of aaRoute:
    case q.operation
    of "establish_route":
      one(PaActionKind.Establish_route)
    of "renew_route":
      one(PaActionKind.Renew_route)
    else:
      return err("no route action for " & q.operation)
    routed()
    s.access = ?routeAccess(q.access)
  of aaCall:
    one(PaActionKind.Call)
    routed()
    s.access = Opt.some(RouteAccess(methods: Opt.some(declared())))
  of aaPublishEvent:
    one(PaActionKind.Publish_event)
    routed()
    s.access = Opt.some(RouteAccess(publish_events: Opt.some(declared())))
  of aaSubscribeEvent:
    one(PaActionKind.Subscribe_event)
    routed()
    s.access = Opt.some(RouteAccess(subscribe_events: Opt.some(declared())))
  of aaDiscover:
    one(PaActionKind.Discover)
  else:
    return err("no provider-access scope for " & $q.action)
  ok(toScope(s))

proc remoteUseScope(q: AuthzRequest): Result[Scope, string] =
  ## [SPEC CA §3.7; RUNTIME §9.3.8; PLAN-C1] Exact `remote_use_scope` built
  ## from the canonical deterministic-CBOR `remote_binding_input`.
  if q.binding.len == 0:
    return err("a remote-use request carries no binding input")
  let inp = LogosNSCapabilityAuthorityRemoteBindingInput.decode(q.binding).valueOr:
    return err("the remote-use binding input does not decode: " & error)
  ok(toScope(RemoteUseScope(binding: inp)))

proc admissionScope(q: AuthzRequest): Result[Scope, string] =
  ## [SPEC CA §3.6; RUNTIME §9.3.9.1; PLAN-C1] Exact `admission_scope` built
  ## from the canonical deterministic-CBOR `logos.runtime.export_reference`.
  if q.binding.len == 0:
    return err("an admission request carries no export_reference")
  let exp = LogosNSRuntimeExportReference.decode(q.binding).valueOr:
    return err("the admission export_reference does not decode: " & error)
  ok(toScope(AdmissionScope(`export`: exp)))

proc remoteTrustScope(q: AuthzRequest): Result[Scope, string] =
  ## [SPEC CA §3.4] The record's exact key and the one action.
  let kind =
    case q.operation
    of "provision":
      RtActionKind.Provision
    of "refresh":
      RtActionKind.Refresh
    of "revoke":
      RtActionKind.Revoke
    else:
      return err("no remote trust action " & q.operation)
  if q.targetRuntime.len == 0 or q.profile.len == 0:
    return err("a remote-trust request names no record")
  ok(
    toScope(
      RemoteTrustScope(
        remote_runtime: q.targetRuntime,
        profile: q.profile,
        actions: @[RtAction(kind: kind)],
      )
    )
  )

proc evaluateRequest*(
    q: AuthzRequest, runtimeId: string
): Result[EvaluateRequest, string] =
  ## [SPEC CA §5; plan §2.5] The one `evaluate_request` for `q`.
  if q.consumer.len == 0:
    return err("the host is never a consumer")
  var scope =
    case q.action
    of aaRuntimeControl, aaLifecycle, aaObserve, aaObserveEvent:
      ?controlScope(q, runtimeId)
    of aaExecute:
      ?executionScope(q, runtimeId, MeActionKind.Start)
    of aaStop:
      ?executionScope(q, runtimeId, MeActionKind.Stop)
    of aaRoute, aaCall, aaPublishEvent, aaSubscribeEvent, aaDiscover:
      ?accessScope(q, runtimeId)
    of aaRemoteUse:
      ?remoteUseScope(q)
    of aaAdmission:
      ?admissionScope(q)
    of aaRemoteTrust:
      ?remoteTrustScope(q)
  var scopes = @[scope]
  if q.action == aaExecute:
    # [TF-32 interim; G217 amended] One permission scope per saved setting.
    for p in q.permissions:
      scopes.add(
        toScope(PermissionScope(permission: p.permission, constraints: p.constraints))
      )
  canonicalOrder(scopes)
  ok(
    EvaluateRequest(
      consumer: consumerRef(runtimeId, q.consumer),
      scopes: scopes,
      execution_renewal:
        if q.renewal and q.action == aaExecute:
          Opt.some(true)
        else:
          Opt.none(bool),
    )
  )

proc encodeRequest*(q: AuthzRequest, runtimeId: string): Result[seq[byte], string] =
  encode(?evaluateRequest(q, runtimeId))

proc enforcedScope*(q: AuthzRequest, runtimeId: string): Result[seq[byte], string] =
  ## [SPEC CA l.1219-1232; I85] The enforced scope of a call `q` authorizes, as
  ## deterministic CBOR: its one request scope, which already names one route,
  ## one provider, the selected contract and one method (a Runtime Control
  ## call: the Runtime, the contract, one method and the selectors the
  ## operation determines, no `events`), so the allowed scope that admitted it
  ## covers it whole and adds no narrowing (`fits`, CAP-0115).
  let r = ?evaluateRequest(q, runtimeId)
  if r.scopes.len != 1:
    return err("a call has exactly one scope")
  ok(enc(r.scopes[0]))

# Decisions ----------------------------------------------------------------------------

func failed(reason: string, errorCode = ""): EvalResult =
  EvalResult(verdict: evFailed, reason: reason, errorCode: errorCode)

proc sameScopes(a, b: openArray[Scope]): bool =
  if a.len != b.len:
    return false
  for i in 0 ..< a.len:
    if enc(a[i]) != enc(b[i]):
      return false
  true

proc keepsRoute(scopes: openArray[Scope]): bool =
  for s in scopes:
    if s.kind == skProvider and (
      s.pa.hasAction(PaActionKind.Establish_route) or
      s.pa.hasAction(PaActionKind.Renew_route)
    ):
      return true
  false

proc remoteUseOnly(scopes: openArray[Scope]): bool =
  scopes.len > 0 and scopes.len == 1 and scopes[0].kind == skRemoteUse

proc admissionOnly(scopes: openArray[Scope]): bool =
  scopes.len > 0 and scopes.len == 1 and scopes[0].kind == skAdmission

proc requestPlacement(scopes: openArray[Scope]): string =
  for s in scopes:
    if s.kind == skExecution and s.me.placements.isSome and s.me.placements.get.len == 1:
      case s.me.placements.get[0].kind
      of PlacementKind.Sandbox:
        return "sandbox"
      of PlacementKind.Process:
        return "process"
      of PlacementKind.Container:
        return "container"
  ""

proc enforceable(s: Scope, profile: PermissionProfile, reqPlacement = ""): bool =
  ## [SPEC CA l.411; CAP-0084, CAP-0068; Q2] What this Runtime can enforce for
  ## `reqPlacement`. Under `sandbox`, only `epOperatingSystem` permissions whose
  ## constraints are enforceable on this platform are admitted (`host-ambient`
  ## is rejected). Under `direct` or `process`, only `epRuntimeAdmission`
  ## permissions are admitted (`epOperatingSystem` is rejected).
  case s.kind
  of skPermission:
    if not profile.activeInFor(s.pm.permission, reqPlacement):
      return false
    if reqPlacement == "sandbox":
      return checkSandboxEnforceable(
        @[PermissionSetting(permission: s.pm.permission, constraints: s.pm.constraints)]
      ).isOk
    true
  of skRemoteUse, skAdmission, skRemoteTrust:
    # A remote trust change is enforced by the host that applies it, which asks
    # first (`host.runtimeAuthorizeRemoteTrust`).
    true
  of skExecution:
    # [plan §2.11; G272; Track B] `direct`, `local-transport` with `process`,
    # and `local-transport` with `sandbox` when the OS sandbox probe succeeded;
    # `container` (and `sandbox` when unsupported) stays unenforceable.
    var hostedOnly = false
    if s.me.placements.isSome:
      for p in s.me.placements.get:
        case p.kind
        of PlacementKind.Process:
          discard
        of PlacementKind.Sandbox:
          if not sandboxSupported():
            return false
        else:
          return false
      hostedOnly = true
    if s.me.modes.isSome:
      for m in s.me.modes.get:
        if m.kind == ExecModeKind.Local_transport and not hostedOnly:
          return false
    if s.me.host_groups.isSome:
      when not (defined(posix) or defined(windows)):
        return false
      if s.me.placements.isNone or s.me.placements.get.len != 1 or
          s.me.placements.get[0].kind != PlacementKind.Process:
        return false
    true
  else:
    true

proc checkDecision*(
    request: EvaluateRequest, d: Decision, localRuntime: string, profile = NoProfile
): Result[void, string] =
  ## [SPEC CA l.546-565; plan §2.6] The checks of one decision against the
  ## request it answers.
  if enc(d.consumer) != enc(request.consumer):
    return err("the decision names another consumer") # CAP-0112, RUN-0325
  if not sameScopes(d.requested_scopes, request.scopes):
    return err("the decision answers other scopes") # CAP-0112
  checkScopeSet(d.requested_scopes).isOkOr:
    return err("the requested scopes are not a set") # CAP-0025
  if d.allowed_scopes.isSome:
    if not isSet(d.allowed_scopes.get):
      return err("the allowed scopes are not a set")
    for s in d.allowed_scopes.get:
      checkScope(s).isOkOr:
        return err("an allowed scope has an array that is not a set")
  if d.grant_ids.isSome and not isSet(d.grant_ids.get):
    return err("the grant ids are not a set")
  case d.result.kind
  of LogosNSCapabilityAuthorityDecisionResultKind.Allow:
    # [SPEC CA l.548-552; CAP-0108, CAP-0110]
    if d.allowed_scopes.isNone or d.denial.isSome:
      return err("an allow without allowed scopes or with a denial")
  of LogosNSCapabilityAuthorityDecisionResultKind.Deny:
    # [SPEC CA l.547; CAP-0109]
    if d.denial.isNone or d.allowed_scopes.isSome or d.valid_until.isSome or
        d.grant_ids.isSome or d.commitment.isSome:
      return err("a deny without a denial or with allow fields")
  if d.valid_until.isSome and d.valid_until.get <= d.issued_at:
    return err("valid_until does not follow issued_at") # CAP-0111
  if d.allowed_scopes.isSome:
    let allowed = d.allowed_scopes.get
    let reqPl = requestPlacement(request.scopes)
    for a in allowed:
      # [SPEC CA l.557-559; CAP-0113, CAP-0116, CAP-0117]
      var covered = false
      for q in request.scopes:
        if covers(q, a, localRuntime, profile):
          covered = true
          break
      if not covered:
        return err("an allowed scope is not covered by a requested scope")
      if not enforceable(a, profile, reqPl):
        return err("an allowed scope has no enforcement point here") # CAP-0118
    for q in request.scopes:
      # [CAP-0114]
      var any = false
      for a in allowed:
        if covers(q, a, localRuntime, profile):
          any = true
      if not any:
        return err("a requested scope covers no allowed scope")
    if keepsRoute(request.scopes) and d.valid_until.isNone:
      # [SPEC CA l.284; RUNTIME l.3066-3070; S8b-2 interim (TF-33)]
      return err("a route allow without valid_until")
    if remoteUseOnly(request.scopes):
      # [SPEC CA §3.7; PLAN-C1; Owner A4] remote_use_scope-only decisions MUST
      # omit commitment and MUST carry valid_until for ongoing enforcement.
      if d.commitment.isSome:
        return err("a remote_use_scope-only allow must omit commitment")
      if d.valid_until.isNone:
        return err("a remote_use_scope allow without valid_until")
    if admissionOnly(request.scopes):
      # [SPEC CA §3.6; PLAN-C1] admission_scope allow MUST carry finite valid_until.
      if d.valid_until.isNone:
        return err("an admission_scope allow without valid_until")
  ok()

proc readDecision*(
    request: EvaluateRequest,
    response: openArray[byte],
    localRuntime: string,
    profile = NoProfile,
): EvalResult =
  ## [SPEC RUNTIME l.1646-1653; CA §5, §7] The verdict one `evaluate`
  ## response gives: an `error` arm or anything malformed is an evaluation
  ## failure (RUN-0329, CAP-0098), never a deny.
  let r = EvaluateResponse.decode(response).valueOr:
    return failed("the evaluate response does not decode: " & error)
  case r.kind
  of LogosNSCapabilityAuthorityEvaluateResponseKind.Map_error:
    let e = r.arm_Map_error.error
    return failed("the authority answered an error", codeText($e.code.kind))
  of LogosNSCapabilityAuthorityEvaluateResponseKind.Map_decision:
    discard
  let d = r.arm_Map_decision.decision
  checkDecision(request, d, localRuntime, profile).isOkOr:
    return failed("a malformed decision: " & error)
  var verdict =
    if d.result.kind == LogosNSCapabilityAuthorityDecisionResultKind.Allow:
      evAllow
    else:
      evDeny
  if verdict == evAllow and d.allowed_scopes.isSome and request.scopes.len == 1 and
      request.scopes[0].kind == skControl and
      request.scopes[0].rc.runtime != localRuntime:
    # [G574; Fable §11.1 item 2] The source requests unconstrained outbound
    # runtime-control access and never asks again during the binding's life;
    # treat any narrowed allow as a refusal.
    for a in d.allowed_scopes.get:
      if a.kind == skControl and (
        a.rc.methods.isSome or a.rc.events.isSome or a.rc.instances.isSome or
        a.rc.providers.isSome or a.rc.modules.isSome or a.rc.routes.isSome
      ):
        verdict = evDeny
        break
  result = EvalResult(
    verdict: verdict,
    decisionId: d.decision_id,
    policyRevision: d.policy_revision,
    issuedAt: d.issued_at,
    validUntil: d.valid_until,
    grants: d.grant_ids.get(@[]),
  )
  if d.commitment.isSome:
    result.retainRequest = d.commitment.get.request.isSome
    result.retainResponse = d.commitment.get.response.isSome
  if d.denial.isSome:
    result.denialCode = codeText($d.denial.get.code.kind)
  if d.allowed_scopes.isSome:
    for a in d.allowed_scopes.get:
      result.allowed.add(enc(a))

# Enforcement (Runtime thread) -----------------------------------------------------------

proc allowedScopes*(x: AuthzAnswer): seq[Scope] =
  for b in x.allowed:
    let s = Scope.decode(b)
    if s.isOk:
      result.add(s.get)

proc fits*(
    x: AuthzAnswer, request: EvaluateRequest, localRuntime: string, profile = NoProfile
): bool =
  ## [SPEC CA l.557-559; CAP-0115] The operation fits one allowed scope whole:
  ## alternatives are never combined. [IMPL-DECISION G282] A requested
  ## permission scope fits an allowed one of the same name it contains: a
  ## narrowed permission scope is accepted, and installed narrowed.
  let allowed = x.allowedScopes
  for q in request.scopes:
    var any = false
    for a in allowed:
      if q.kind == skPermission:
        if covers(q, a, localRuntime, profile):
          any = true
      elif covers(a, q, localRuntime):
        any = true
    if not any:
      return false
  true

proc fitsSoloExecution*(
    x: AuthzAnswer, request: openArray[byte], localRuntime: string, profile = NoProfile
): bool =
  ## [AMEND CA §3, RUNTIME §5.3; C3-C3] For a narrowed `Allow` answering a
  ## group-hosted `aaExecute` request: returns true iff `allowed_scopes` covers
  ## the exact same request with ONLY `host_groups` removed from its
  ## `module-execution` scope (instance, modes, placements, package/version/
  ## artifact, and every permission scope all intact).
  if x.outcome != azAllow:
    return false
  let r = EvaluateRequest.decode(request).valueOr:
    return false
  var soloReq = r
  var hadGroup = false
  for s in soloReq.scopes.mitems:
    if s.kind == skExecution and s.me.host_groups.isSome:
      s.me.host_groups = Opt.none(seq[string])
      hadGroup = true
  if not hadGroup:
    return false
  x.fits(soloReq, localRuntime, profile)

proc allowedAccess*(
    x: AuthzAnswer, request: EvaluateRequest, localRuntime: string
): Opt[Opt[RouteAccess]] =
  ## [SPEC RUNTIME l.3068-3070; CA l.283-287; RUN-0567, CAP-0051] For an
  ## establish-route allow: the access of the allowed scope that fits the
  ## operation in everything but its access, which becomes the route's; none
  ## when no allowed scope fits.
  if request.scopes.len != 1 or request.scopes[0].kind != skProvider:
    return Opt.none(Opt[RouteAccess])
  let q = request.scopes[0]
  for a in x.allowedScopes:
    if a.kind != skProvider:
      continue
    var widened = a
    widened.pa.access = q.pa.access
    if covers(widened, q, localRuntime) and accessCovers(q.pa.access, a.pa.access):
      return Opt.some(a.pa.access)
  Opt.none(Opt[RouteAccess])

proc allowedProviders*(
    x: AuthzAnswer, request: EvaluateRequest, localRuntime: string
): Opt[Opt[seq[string]]] =
  ## [SPEC CA l.249; CAP-0041] For a discover allow: the providers it
  ## discloses (none inside: unconstrained); none when no allowed scope fits
  ## the operation in everything but its providers.
  if request.scopes.len != 1 or request.scopes[0].kind != skProvider:
    return Opt.none(Opt[seq[string]])
  let q = request.scopes[0]
  for a in x.allowedScopes:
    if a.kind != skProvider:
      continue
    var widened = a
    widened.pa.providers = q.pa.providers
    if covers(widened, q, localRuntime):
      if a.pa.providers.isNone:
        return Opt.some(Opt.none(seq[string]))
      var ids: seq[string]
      for p in a.pa.providers.get:
        if p.runtime_instance_id.isNone or p.runtime_instance_id.get == localRuntime:
          ids.add(p.provider)
      return Opt.some(Opt.some(ids))
  Opt.none(Opt[seq[string]])

func toRcAccess*(a: Opt[RouteAccess]): LogosNSRuntimeControlRouteAccess =
  if a.isNone:
    return LogosNSRuntimeControlRouteAccess()
  LogosNSRuntimeControlRouteAccess(
    methods: a.get.methods,
    publish_events: a.get.publish_events,
    subscribe_events: a.get.subscribe_events,
  )

# The engine's view (plain values only) ---------------------------------------------------

proc narrowedFor*(
    x: AuthzAnswer, request: openArray[byte], localRuntime: string, profile = NoProfile
): bool =
  ## [CAP-0115, CAP-0051] Whether an allow excludes the operation it answered:
  ## an establish-route allow may narrow the access, which becomes the
  ## route's, and a discover allow the providers, which filter the
  ## candidates; any other narrowing excludes it.
  if x.outcome != azAllow:
    return false
  if x.request.filters:
    # [I86] An observation of many subjects: the narrowing filters them
    # (`observe.admits`); every allowed scope is already covered by the
    # requested one (`checkDecision`).
    return false
  let r = EvaluateRequest.decode(request).valueOr:
    return true
  case x.request.action
  of aaRoute:
    if x.request.operation == "establish_route":
      x.allowedAccess(r, localRuntime).isNone
    else:
      not x.fits(r, localRuntime)
  of aaDiscover:
    x.allowedProviders(r, localRuntime).isNone
  else:
    not x.fits(r, localRuntime, profile)

proc installedOf*(x: AuthzAnswer): seq[PermissionSetting] =
  ## [IMPL-DECISION G282] The permission scopes an execution allow installs:
  ## a Capability Authority allow's allowed permission scopes, each possibly
  ## narrower than asked; any other source allows what was asked, the saved
  ## settings at admission (RUNTIME l.1593 for the derived rules). Ascending
  ## by name.
  if x.source != psAuthority:
    return x.request.permissions
  for s in x.allowedScopes:
    if s.kind == skPermission:
      result.add(
        PermissionSetting(permission: s.pm.permission, constraints: s.pm.constraints)
      )
  for i in 1 ..< result.len:
    var j = i
    while j > 0 and result[j].permission < result[j - 1].permission:
      swap(result[j], result[j - 1])
      dec j

proc keepsInstalled*(
    x: AuthzAnswer, installed: openArray[PermissionSetting], profile: PermissionProfile
): bool =
  ## [I93; plan §2.6] A renewal's allow keeps what admission installed: each
  ## installed setting is contained in an allowed permission scope of its
  ## name. Otherwise it narrowed the execution and ends it (`eeDenied`, re-pin
  ## P4c M9).
  if x.source != psAuthority:
    return true
  let allowed = x.allowedScopes
  for s in installed:
    var kept = false
    for a in allowed:
      if a.kind == skPermission and a.pm.permission == s.permission and
          profile.contained(s.permission, s.constraints, a.pm.constraints):
        kept = true
        break
    if not kept:
      return false
  true

proc routeAccessOf*(
    x: AuthzAnswer, request: openArray[byte], localRuntime: string
): Opt[LogosNSRuntimeControlRouteAccess] =
  ## [RUN-0567] The access an establish-route allow gives the route.
  let r = EvaluateRequest.decode(request).valueOr:
    return Opt.none(LogosNSRuntimeControlRouteAccess)
  let a = x.allowedAccess(r, localRuntime)
  if a.isNone:
    return Opt.none(LogosNSRuntimeControlRouteAccess)
  Opt.some(toRcAccess(a.get))

proc providersOf*(
    x: AuthzAnswer, request: openArray[byte], localRuntime: string
): Opt[seq[string]] =
  ## [CAP-0041] The providers a discover allow discloses; none: every one.
  let r = EvaluateRequest.decode(request).valueOr:
    return Opt.some(newSeq[string]())
  let p = x.allowedProviders(r, localRuntime)
  if p.isNone:
    return Opt.some(newSeq[string]())
  p.get

const AuthorityModule* = "logos_capability_authority"
  ## [SPEC CA l.145] The Capability Authority's module name; the test suites
  ## check it against the name generated from the mirrored contract.

proc caRoots*(): tuple[contract, evaluate, grantChanged, policyChanged: seq[byte]] =
  ## [SPEC RUNTIME l.1568-1583; CAP-0089] The pinned Capability Authority
  ## contract and the declaration roots the binding needs, recomputed from the
  ## mirrored contract.
  (
    caContract().schema_root,
    caMethodRoot("evaluate"),
    caEventRoot("grant_changed"),
    caEventRoot("policy_changed"),
  )

type
  NoticeKind* = enum
    nkGrant
    nkPolicy

  Notice* = object
    kind*: NoticeKind
    grant*: string ## nkGrant
    ended*: bool ## nkGrant: the grant is revoked or expired
    expired*: bool ## nkGrant: expired rather than revoked
    previous*, revision*: uint64 ## nkPolicy
    affected*: Opt[seq[string]]
      ## nkPolicy: the local instances `affected_executions` lists; none when
      ## the event omits it
    foreign*: bool ## nkPolicy: `affected_executions` names another Runtime

proc readNotice*(
    name: string, payload: openArray[byte], localRuntime: string
): Result[Notice, string] =
  ## [SPEC CA §8 l.910-928] One `grant_changed` or `policy_changed` payload.
  if name == GrantChangedName:
    let e = GrantChanged.decode(payload).valueOr:
      return err("a grant_changed payload does not decode: " & error)
    let k = e.grant.status.kind
    return ok(
      Notice(
        kind: nkGrant,
        grant: e.grant.grant_id,
        ended: k != GrantStatusKind.Active,
        expired: k == GrantStatusKind.Expired,
      )
    )
  if name == PolicyChangedName:
    let e = LogosNSCapabilityAuthorityPolicyChangedEvent.decode(payload).valueOr:
      return err("a policy_changed payload does not decode: " & error)
    var n = Notice(
      kind: nkPolicy, previous: e.previous_policy_revision, revision: e.policy_revision
    )
    if e.affected_executions.isSome:
      var ids: seq[string]
      for a in e.affected_executions.get:
        if a.runtime_instance_id == localRuntime:
          ids.add(a.module_instance_id)
        else:
          n.foreign = true
      n.affected = Opt.some(ids)
    return ok(n)
  err("not a notice: " & name)
