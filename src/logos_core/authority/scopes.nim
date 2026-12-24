## Authority scopes: form, locality, containment and the pinned contracts
## (CA §3, §5; DECISIONS I84, G205, G207).
##
## Step 8b reuses all of this to build requests and check decisions.
##
## - **Form** (`checkScopeSet`, `checkShape`): every set-valued array is
##   strictly ascending by its elements' deterministic-CBOR bytes with no
##   duplicates (CA l.135-140), and every `actions`, `uses`, `scopes`,
##   `providers`, `routes`, `modules`, `instances`, `modes`, `placements`
##   array is non-empty (l.133-134). Method and event root lists may be empty:
##   an empty one permits none of that kind (l.129). Nothing is ever sorted
##   (CAP-0025). A failure is `invalid-request` (G205, TL-04 interim).
## - **Containment** (`covers`): required identity fields equal, constrained
##   lists of the narrower scope subsets of the broader one, absent optional
##   identities and lists unconstrained (l.122-130). An omitted provider
##   runtime id means the local Runtime, for comparison only (l.231-234). A
##   permission scope is contained through its definition in the selected
##   profile (CAP-0021; DECISIONS I93); with no profile it never is.
## - **Permissions** (`validateScopes`): a name the profile does not define is
##   `unknown-permission`, constraints that do not conform `invalid-constraints`
##   (CA l.384-388; G205 amended). A permission scope is evaluated only beside a
##   `module-execution` `start` (G207 amended, K47).
## - **The contracts.** The Capability Authority and Runtime Control
##   commitments and declaration roots are computed from the mirrored spec
##   text (`caDocuments`, `rcDocuments`), never typed in (CAP-0089, CAP-0090).

{.push raises: [].}

import std/[algorithm, strutils, tables]
import results
import logos_sdk_common/cbor
import logos_sdk_common/commitment
import logos_sdk_common/iface/[accept, names]
import ./logos_capability_authority_types
from logos_sdk_common/contracts/rc_types import rcDocuments
import logos_sdk_common/base/perthread
import ../permissions

export results, logos_capability_authority_types, permissions

type
  Scope* = LogosNSCapabilityAuthorityScope
  ScopeKind* = LogosNSCapabilityAuthorityScopeKind
  ProviderAccessScope* = LogosNSCapabilityAuthorityProviderAccessScope
  RuntimeControlScope* = LogosNSCapabilityAuthorityRuntimeControlScope
  ModuleExecutionScope* = LogosNSCapabilityAuthorityModuleExecutionScope
  RemoteTrustScope* = LogosNSCapabilityAuthorityRemoteTrustScope
  RemoteBindingInput* = LogosNSCapabilityAuthorityRemoteBindingInput
  RemoteUseScope* = LogosNSCapabilityAuthorityRemoteUseScope
  AdmissionScope* = LogosNSCapabilityAuthorityAdmissionScope
  PermissionScope* = LogosNSCapabilityAuthorityPermissionScope
  RouteAccess* = LogosNSCapabilityAuthorityRouteAccess
  PaAction* = LogosNSCapabilityAuthorityProviderAccessScopeActionsLIChoice
  PaActionKind* = LogosNSCapabilityAuthorityProviderAccessScopeActionsLIChoiceKind
  MeAction* = LogosNSCapabilityAuthorityModuleExecutionScopeActionsLIChoice
  MeActionKind* = LogosNSCapabilityAuthorityModuleExecutionScopeActionsLIChoiceKind
  RtAction* = LogosNSCapabilityAuthorityRemoteTrustScopeActionsLIChoice
  RtActionKind* = LogosNSCapabilityAuthorityRemoteTrustScopeActionsLIChoiceKind
  ExecMode* = LogosNSCapabilityAuthorityExecutionMode
  ExecModeKind* = LogosNSCapabilityAuthorityExecutionModeKind
  Placement* = LogosNSCapabilityAuthorityHostedPlacement
  PlacementKind* = LogosNSCapabilityAuthorityHostedPlacementKind
  Address* = LogosNSRuntimeModuleInstanceAddress
  AdmissionRef* = LogosNSRuntimeAdmissionReference
  ConsumerRef* = LogosNSRuntimeConsumerReference
  ConsumerRefKind* = LogosNSRuntimeConsumerReferenceKind
  ExportRef* = LogosNSRuntimeExportReference
  RemoteListenerAddress* = LogosNSRuntimeRemoteListenerAddress
  RemoteListenerAddressKind* = LogosNSRuntimeRemoteListenerAddressKind
  ProviderAddress* = LogosNSRuntimeModuleProviderAddress
  Grant* = LogosNSCapabilityAuthorityGrant
  GrantStatusKind* = LogosNSCapabilityAuthorityGrantStatusKind
  Decision* = LogosNSCapabilityAuthorityDecision
  Denial* = LogosNSCapabilityAuthorityDenial
  DenialKind* = LogosNSCapabilityAuthorityDenialCodeKind
  AuditRecord* = LogosNSCapabilityAuthorityAuditRecord
  AuditKind* = LogosNSCapabilityAuthorityAuditRecordKind
  CommitmentRequirements* = LogosNSCapabilityAuthorityCommitmentRequirements
  PolicyChangedEvent* = LogosNSCapabilityAuthorityPolicyChangedEvent
  CaCode* = LogosNSCapabilityAuthorityErrorCodeKind
  Root* = seq[byte] ## a 32-byte declaration root

  CaError* = object
    code*: CaCode
    detail*: string ## for diagnostics only; never sent (CAP-0154)

  ContractInfo* = object
    commitment*: SchemaCommitment
    methods*: Table[string, Root] ## by bare method name
    events*: Table[string, Root] ## by bare event name, without `_event`

const
  MaxScopesBytes* = 4_194_304
    ## [SPEC CA l.1199] The deterministic-CBOR encoding of the `scopes` array of
    ## an evaluation or grant request, at most; larger is `invalid-request`.
  AdmissionRoutePrefix* = "route-open-"
    ## [IMPL; G1357] How this core's Runtime begins the identifier of a route that an
    ## Open Admission consumer holds (RUNTIME l.3350: it allocates each before
    ## the evaluation), and no other's. An evaluation that such a consumer causes
    ## without being its `consumer` is known by it (`audit.ofAdmission`).
  skProvider* = ScopeKind.logos_NS_capability_authority_Provider_access_scope
  skControl* = ScopeKind.logos_NS_capability_authority_Runtime_control_scope
  skExecution* = ScopeKind.logos_NS_capability_authority_Module_execution_scope
  skRemoteTrust* = ScopeKind.logos_NS_capability_authority_Remote_trust_scope
  skRemoteUse* = ScopeKind.logos_NS_capability_authority_Remote_use_scope
  skAdmission* = ScopeKind.logos_NS_capability_authority_Admission_scope
  skPermission* = ScopeKind.logos_NS_capability_authority_Permission_scope

template pa*(s: Scope): untyped =
  s.arm_logos_NS_capability_authority_Provider_access_scope

template rc*(s: Scope): untyped =
  s.arm_logos_NS_capability_authority_Runtime_control_scope

template me*(s: Scope): untyped =
  s.arm_logos_NS_capability_authority_Module_execution_scope

template rt*(s: Scope): untyped =
  s.arm_logos_NS_capability_authority_Remote_trust_scope

template ru*(s: Scope): untyped =
  s.arm_logos_NS_capability_authority_Remote_use_scope

template adm*(s: Scope): untyped =
  s.arm_logos_NS_capability_authority_Admission_scope

template pm*(s: Scope): untyped =
  s.arm_logos_NS_capability_authority_Permission_scope

func toConsumer*(a: Address): ConsumerRef =
  ConsumerRef(
    kind: ConsumerRefKind.logos_NS_runtime_Module_instance_address,
    arm_logos_NS_runtime_Module_instance_address: a,
  )

func toConsumer*(a: AdmissionRef): ConsumerRef =
  ConsumerRef(
    kind: ConsumerRefKind.logos_NS_runtime_Admission_reference,
    arm_logos_NS_runtime_Admission_reference: a,
  )

func isModule*(c: ConsumerRef): bool =
  c.kind == ConsumerRefKind.logos_NS_runtime_Module_instance_address

func isAdmission*(c: ConsumerRef): bool =
  c.kind == ConsumerRefKind.logos_NS_runtime_Admission_reference

template asModule*(c: ConsumerRef): untyped =
  c.arm_logos_NS_runtime_Module_instance_address

template asAdmission*(c: ConsumerRef): untyped =
  c.arm_logos_NS_runtime_Admission_reference

func sameConsumer*(a, b: ConsumerRef): bool =
  if a.kind != b.kind:
    return false
  if a.isModule:
    a.asModule == b.asModule
  else:
    a.asAdmission == b.asAdmission

func toScope*(x: ProviderAccessScope): Scope =
  Scope(kind: skProvider, arm_logos_NS_capability_authority_Provider_access_scope: x)

func toScope*(x: RuntimeControlScope): Scope =
  Scope(kind: skControl, arm_logos_NS_capability_authority_Runtime_control_scope: x)

func toScope*(x: ModuleExecutionScope): Scope =
  Scope(kind: skExecution, arm_logos_NS_capability_authority_Module_execution_scope: x)

func toScope*(x: RemoteTrustScope): Scope =
  Scope(kind: skRemoteTrust, arm_logos_NS_capability_authority_Remote_trust_scope: x)

func toScope*(x: RemoteUseScope): Scope =
  Scope(kind: skRemoteUse, arm_logos_NS_capability_authority_Remote_use_scope: x)

func toScope*(x: AdmissionScope): Scope =
  Scope(kind: skAdmission, arm_logos_NS_capability_authority_Admission_scope: x)

func toScope*(x: PermissionScope): Scope =
  Scope(kind: skPermission, arm_logos_NS_capability_authority_Permission_scope: x)

func caError*(code: CaCode, detail = ""): CaError =
  CaError(code: code, detail: detail)

func invalid(detail: string): CaError =
  caError(CaCode.Invalid_request, detail)

# Encodings and sets -----------------------------------------------------------------

proc enc*[T](x: T): seq[byte] =
  ## The deterministic-CBOR bytes of one set element.
  when T is string:
    encodeCbor(cbor(x))
  elif T is seq[byte]:
    encodeCbor(cbor(x))
  else:
    encodeCbor(toCbor(x))

proc isSet*[T](xs: openArray[T]): bool =
  ## [SPEC CA l.135-138] Strictly ascending by deterministic-CBOR bytes.
  var prev: seq[byte]
  for i in 0 ..< xs.len:
    let e = enc(xs[i])
    if i > 0 and cmpBytes(prev, e) >= 0:
      return false
    prev = e
  true

proc sortSet*[T](xs: var seq[T]) =
  ## For request builders only: a received value is never sorted (CAP-0025).
  var keyed: seq[(seq[byte], int)]
  for i, x in xs:
    keyed.add((enc(x), i))
  keyed.sort(
    proc(a, b: (seq[byte], int)): int =
      cmpBytes(a[0], b[0])
  )
  var sorted: seq[T]
  for (_, i) in keyed:
    sorted.add xs[i]
  xs = sorted

proc checkList[T](
    xs: Opt[seq[T]], nonEmpty: bool, what: string
): Result[void, CaError] =
  if xs.isSome:
    if nonEmpty and xs.get.len == 0:
      return err(invalid("empty " & what))
    if not isSet(xs.get):
      return err(invalid(what & " is not a set"))
  ok()

proc checkList[T](xs: seq[T], nonEmpty: bool, what: string): Result[void, CaError] =
  checkList(Opt.some(xs), nonEmpty, what)

# The pinned contracts ---------------------------------------------------------------

func eventName*(name: string): string =
  ## An event's name without the `_event` suffix of its declaration
  ## (INTERFACE §1.2): `grant_changed` for `grant_changed_event`.
  if name.endsWith("_event"):
    name[0 ..< name.len - "_event".len]
  else:
    name

proc loadContract(docs: (string, seq[string], seq[string])): ContractInfo =
  let set = acceptContractSet(docs[0], docs[1], docs[2], AcceptOptions(system: true))
  doAssert set.isOk, "a mirrored system contract does not accept: " & set.error
  let c = set.get.primary
  result.commitment = SchemaCommitment(schema_root: @(c.root))
  for m in c.model.methods:
    result.methods[bareMethodName(m.name, c.model.namespace)] =
      @(declarationRoot(c.model, m))
  for e in c.model.events:
    result.events[eventName(bareMethodName(e.name, c.model.namespace))] =
      @(declarationRoot(c.model, e))

perThread(caInfo, ContractInfo, loadContract(caDocuments()))
perThread(rcInfo, ContractInfo, loadContract(rcDocuments()))

proc caContractInfo*(): lent ContractInfo =
  caInfo()

proc rcContractInfo*(): lent ContractInfo =
  rcInfo()

proc caContract*(): SchemaCommitment =
  ## The Capability Authority contract (CA §11), from its mirrored text.
  caInfo().commitment

proc rcContract*(): SchemaCommitment =
  ## The Runtime Control contract (RUNTIME §9.3), from its mirrored text.
  rcInfo().commitment

proc caMethodRoot*(name: string): Root =
  doAssert name in caInfo().methods, "no Capability Authority method " & name
  caInfo().methods.getOrDefault(name)

proc caEventRoot*(name: string): Root =
  doAssert name in caInfo().events, "no Capability Authority event " & name
  caInfo().events.getOrDefault(name)

proc rcMethodRoot*(name: string): Root =
  doAssert name in rcInfo().methods, "no Runtime Control method " & name
  rcInfo().methods.getOrDefault(name)

proc rcEventRoot*(name: string): Root =
  doAssert name in rcInfo().events, "no Runtime Control event " & name
  rcInfo().events.getOrDefault(name)

# Restricted coverage (CAP-0248, CAP-0356; CA l.924, l.1419-1420) ------------------------

proc restrictedEvents(): seq[Root] =
  @[caEventRoot("grant_changed"), caEventRoot("policy_changed")]

proc containsAny(xs: Opt[seq[seq[byte]]], roots: openArray[Root]): bool =
  if xs.isSome:
    for x in xs.get:
      if x in roots:
        return true
  false

func hasAction*(s: ProviderAccessScope, a: PaActionKind): bool =
  for x in s.actions:
    if x.kind == a:
      return true
  false

proc isRestrictedOperation*(s: Scope): bool =
  ## A `subscribe-event` on the CA contract for `grant_changed` or
  ## `policy_changed`: only the protected engine path carries those (§0.1 U7;
  ## CA l.1423). No rule or grant contains one, so it is never allowed; its
  ## denial code is the table's (G377). `evaluate` is not among them: an
  ## ordinary consumer evaluates for itself under a rule or grant naming it
  ## (CA l.1421; G378, `namesEvaluate`).
  if s.kind != skProvider or s.pa.contract != caContract() or s.pa.access.isNone:
    return false
  s.pa.hasAction(PaActionKind.Subscribe_event) and
    s.pa.access.get.subscribe_events.containsAny(restrictedEvents())

proc namesRestricted*(s: Scope): bool =
  ## A provider-access scope on the CA contract that names `grant_changed` or
  ## `policy_changed` explicitly: refused for issuance and in policy rules
  ## (§0.1 U7).
  if s.kind != skProvider or s.pa.contract != caContract() or s.pa.access.isNone:
    return false
  s.pa.access.get.subscribe_events.containsAny(restrictedEvents())

proc listsEvaluate*(a: Opt[RouteAccess]): bool =
  ## An `access` whose method list names `evaluate`'s declaration root. An
  ## absent `access` or method list is unconstrained and does not name it.
  a.isSome and a.get.methods.containsAny([caMethodRoot("evaluate")])

proc namesEvaluate*(s: Scope): bool =
  ## [G378; SPEC CA l.1419-1421] A provider-access scope on the CA contract
  ## whose method list names `evaluate`. Only a rule, grant or issue rule
  ## that names it too contains it; the Runtime and the deny path keep the
  ## plain containment, so a broad deny still matches it.
  s.kind == skProvider and s.pa.contract == caContract() and s.pa.access.listsEvaluate

# Form -------------------------------------------------------------------------------

proc checkAccess(a: Opt[RouteAccess]): Result[void, CaError] =
  if a.isSome:
    ?checkList(a.get.methods, false, "access.methods")
    ?checkList(a.get.publish_events, false, "access.publish_events")
    ?checkList(a.get.subscribe_events, false, "access.subscribe_events")
  ok()

proc checkScope*(s: Scope): Result[void, CaError] =
  ## [SPEC CA l.133-140] The set-valued arrays of one scope.
  case s.kind
  of skProvider:
    ?checkList(s.pa.actions, true, "actions")
    ?checkList(s.pa.providers, true, "providers")
    ?checkList(s.pa.routes, true, "routes")
    ?checkAccess(s.pa.access)
  of skControl:
    ?checkList(s.rc.methods, false, "methods")
    ?checkList(s.rc.events, false, "events")
    ?checkList(s.rc.modules, true, "modules")
    ?checkList(s.rc.instances, true, "instances")
    ?checkList(s.rc.providers, true, "providers")
    ?checkList(s.rc.routes, true, "routes")
  of skExecution:
    ?checkList(s.me.actions, true, "actions")
    ?checkList(s.me.modes, true, "modes")
    ?checkList(s.me.placements, true, "placements")
    ?checkList(s.me.host_groups, true, "host_groups")
    if s.me.host_groups.isSome:
      # [AMEND CA §3.3; CAP-A002; Rule 10] host_groups requires local-transport + process
      if s.me.modes.isNone or s.me.modes.get.len != 1 or
          s.me.modes.get[0].kind != ExecModeKind.Local_transport:
        return err(invalid("host_groups requires modes [\"local-transport\"]"))
      if s.me.placements.isNone or s.me.placements.get.len != 1 or
          s.me.placements.get[0].kind != PlacementKind.Process:
        return err(invalid("host_groups requires placements [\"process\"]"))
  of skRemoteTrust:
    ?checkList(s.rt.actions, true, "actions")
  of skRemoteUse, skAdmission, skPermission:
    discard
  ok()

func arrayHeadLen(n: int): int =
  ## The bytes of a definite-length CBOR array head for `n` elements.
  if n < 24:
    1
  elif n < 256:
    2
  elif n < 65_536:
    3
  else:
    5

proc checkScopeSet*(
    scopes: openArray[Scope], maxBytes = high(int)
): Result[void, CaError] =
  ## [SPEC CA l.128-138] A non-empty scope set, and every array in it; with
  ## `maxBytes`, an encoded array of at most that many bytes (CA l.1199), from
  ## the encodings the set check makes anyway.
  if scopes.len == 0:
    return err(invalid("empty scopes"))
  var size = arrayHeadLen(scopes.len)
  var ordered = true
  var prev: seq[byte]
  for i in 0 ..< scopes.len:
    let e = enc(scopes[i])
    size += e.len
    if i > 0 and cmpBytes(prev, e) >= 0:
      ordered = false
    prev = e
  if size > maxBytes:
    return err(invalid("scopes over " & $maxBytes & " encoded bytes"))
  if not ordered:
    return err(invalid("scopes is not a set"))
  for s in scopes:
    ?checkScope(s)
  ok()

func addressProfile*(a: RemoteListenerAddress): string =
  case a.kind
  of RemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address:
    a.arm_logos_NS_runtime_Tls_tcp_runtime_address.profile
  of RemoteListenerAddressKind.logos_NS_runtime_Quic_runtime_address:
    a.arm_logos_NS_runtime_Quic_runtime_address.profile

func addressTransportMatchesProfile*(a: RemoteListenerAddress): bool =
  ## [SPEC RUNTIME §9.3.8; INTERFACE §2.5; PLAN-C1] A recognized profile must
  ## match the address transport (`tls-tcp` vs `quic`).
  let p = a.addressProfile
  case a.kind
  of RemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address:
    p notin ["logos.remote.quic", "logos.remote.open.quic"]
  of RemoteListenerAddressKind.logos_NS_runtime_Quic_runtime_address:
    p notin ["logos.remote.tls-tcp", "logos.remote.open.tls-tcp"]

func isOpenAdmissionProfile*(p: string): bool =
  p in ["logos.remote.open.tls-tcp", "logos.remote.open.quic"]

func isMutualEnrollmentProfile*(p: string): bool =
  p in ["logos.remote.tls-tcp", "logos.remote.quic"]

proc checkRemoteBinding*(b: RemoteBindingInput): Result[void, CaError] =
  ## [SPEC CA §3.7; RUNTIME §9.3.8; PLAN-C1]
  if not b.address.addressTransportMatchesProfile:
    return err(invalid("address.transport conflicts with address.profile"))
  let prof = b.address.addressProfile
  if prof.isMutualEnrollmentProfile:
    if b.admission.isSome:
      return err(invalid("admission must be absent for Mutual Runtime Enrollment"))
  elif prof.isOpenAdmissionProfile:
    if b.admission.isNone:
      return err(invalid("admission is required for Open Admission"))
    let adm = b.admission.get
    if not adm.listener.addressTransportMatchesProfile:
      return err(invalid("admission.listener.transport conflicts with profile"))
    if adm.listener.addressProfile != prof:
      return err(invalid("admission.listener.profile must equal address.profile"))
  elif b.admission.isSome:
    let adm = b.admission.get
    if not adm.listener.addressTransportMatchesProfile or
        adm.listener.addressProfile != prof:
      return err(invalid("admission.listener.profile must equal address.profile"))
  ok()

proc checkShape*(s: Scope): Result[void, CaError] =
  ## [SPEC CA l.296, l.319-323, §3.6, §3.7] Rules within one scope.
  case s.kind
  of skExecution:
    let m = s.me
    if m.version.isSome and m.package.isNone:
      return err(invalid("version without package"))
    if m.artifact.isSome and m.package.isNone:
      return err(invalid("artifact without package"))
    if m.placements.isSome:
      # placements require local-transport, and direct execution omits them
      # (l.320-321): every listed mode is local-transport.
      if m.modes.isNone:
        return err(invalid("placements without local-transport"))
      for x in m.modes.get:
        if x.kind != ExecModeKind.Local_transport:
          return err(invalid("placements with direct execution"))
    if m.host_groups.isSome:
      # [AMEND CA §3.3] host_groups requires local-transport and placements == ["process"].
      if m.modes.isNone:
        return err(invalid("host_groups without local-transport"))
      for x in m.modes.get:
        if x.kind != ExecModeKind.Local_transport:
          return err(invalid("host_groups with direct execution"))
      if m.placements.isNone or m.placements.get.len != 1 or
          m.placements.get[0].kind != PlacementKind.Process:
        return err(invalid("host_groups requires placements [\"process\"]"))
  of skControl:
    # [G574] Local Runtime Control must name this Runtime's pinned RC contract;
    # remote Runtime Control (`checkLocality`) carries the caller's expected root.
    if s.rc.contract.schema_root.len != 32:
      return err(invalid("not a 32-byte contract root"))
  of skRemoteUse:
    ?checkRemoteBinding(s.ru.binding)
  of skAdmission:
    if not s.adm.export.listener.addressTransportMatchesProfile:
      return err(invalid("export.listener.transport conflicts with profile"))
  else:
    discard
  ok()

func isForeign(p: ProviderAddress, local: string): bool =
  p.runtime_instance_id.isSome and p.runtime_instance_id.get != local

proc checkLocality*(
    s: Scope, localRuntime: string, enrolled: openArray[string] = @[]
): Result[void, CaError] =
  ## [SPEC CA l.231-234, §3.4, §3.6, §3.7; G205, G574]
  let unsupported = caError(CaCode.Unsupported_scope)
  case s.kind
  of skRemoteTrust:
    if s.rt.remote_runtime == localRuntime:
      return err(invalid("remote_trust_scope cannot name owning Runtime"))
  of skRemoteUse:
    if s.ru.binding.runtime_instance_id == localRuntime:
      return err(invalid("remote_use_scope cannot name owning Runtime"))
  of skAdmission:
    discard
  of skControl:
    if s.rc.runtime != localRuntime:
      if s.rc.runtime notin enrolled:
        return err(unsupported)
      if s.rc.providers.isSome:
        return err(unsupported)
    else:
      if s.rc.contract != rcContract():
        return err(invalid("not the Runtime Control contract"))
      if s.rc.providers.isSome:
        for p in s.rc.providers.get:
          if p.isForeign(localRuntime):
            return err(unsupported)
  of skExecution:
    if s.me.runtime != localRuntime:
      return err(unsupported)
  of skProvider:
    if s.pa.providers.isSome:
      for p in s.pa.providers.get:
        if p.isForeign(localRuntime):
          return err(unsupported)
  of skPermission:
    discard
  ok()

proc checkEvaluateShape*(
    scopes: openArray[Scope], maxScopes: int
): Result[void, CaError] =
  ## [IMPL] The rules for one evaluated operation (CA l.475-479; G207 interim,
  ## "TL-04, extended", amended by I93): exactly one non-permission scope, one
  ## action per action-bearing scope, and for a call, publication or
  ## subscription one route and the one declaration being checked (l.281-282).
  ## Permission scopes stand only beside a `module-execution` `start` (CA
  ## l.341, l.347-349, l.481; K47): a form rule, with and without a profile.
  if scopes.len > maxScopes:
    return err(invalid("too many scopes"))
  var operations = 0
  var permissions = 0
  var op = -1
  for i, s in scopes:
    if s.kind != skPermission:
      inc operations
      op = i
    else:
      inc permissions
  if operations != 1:
    return err(invalid("not exactly one operation"))
  if permissions > 0:
    let o = scopes[op]
    if o.kind != skExecution or o.me.actions.len != 1 or
        o.me.actions[0].kind != MeActionKind.Start:
      return err(invalid("a permission scope beside an operation other than a start"))
  for s in scopes:
    case s.kind
    of skProvider:
      let p = s.pa
      if p.actions.len != 1:
        return err(invalid("not exactly one action"))
      let a = p.actions[0].kind
      if a in
          {PaActionKind.Call, PaActionKind.Publish_event, PaActionKind.Subscribe_event}:
        if p.routes.isNone or p.routes.get.len != 1:
          return err(invalid("not exactly one route"))
        if p.access.isNone:
          return err(invalid("no access"))
        let acc = p.access.get
        let (one, others) =
          case a
          of PaActionKind.Call:
            (acc.methods, @[acc.publish_events, acc.subscribe_events])
          of PaActionKind.Publish_event:
            (acc.publish_events, @[acc.methods, acc.subscribe_events])
          else:
            (acc.subscribe_events, @[acc.methods, acc.publish_events])
        if one.isNone or one.get.len != 1:
          return err(invalid("not exactly one declaration"))
        for o in others:
          if o.isSome and o.get.len != 0:
            return err(invalid("a declaration of another kind"))
        if a == PaActionKind.Publish_event and
            (p.providers.isNone or p.providers.get.len != 1):
          return err(invalid("not exactly one publishing provider"))
    of skExecution:
      if s.me.actions.len != 1:
        return err(invalid("not exactly one action"))
    of skRemoteTrust:
      if s.rt.actions.len != 1:
        return err(invalid("not exactly one action"))
    of skAdmission:
      if scopes.len != 1:
        return err(invalid("admission_scope must be evaluated alone"))
    else:
      discard
  ok()

proc validateScopes*(
    scopes: openArray[Scope],
    localRuntime: string,
    maxScopes: int,
    evaluating: bool,
    profile = NoProfile,
    enrolled: openArray[string] = @[],
): Result[void, CaError] =
  ## The payload checks of `evaluate` and `issue_grant`, phase by phase across
  ## all scopes, the first failure in array order within a phase (G205,
  ## amended by I93): form (`invalid-request`), locality
  ## (`unsupported-scope`), then permission scopes: every name first
  ## (`unknown-permission`, CAP-0073), then every constraints value
  ## (`invalid-constraints`, CAP-0074), both through `profile` (CA l.384-388).
  ## Form includes the bound on the encoded array (`MaxScopesBytes`, CA
  ## l.1199); `maxScopes` stays an admission bound beside it (l.1203).
  if scopes.len > maxScopes:
    return err(invalid("too many scopes"))
  ?checkScopeSet(scopes, MaxScopesBytes)
  for s in scopes:
    if not evaluating and s.kind == skAdmission:
      # [SPEC CA §3.6; PLAN-C1] An admission scope is not valid in a grant.
      return err(invalid("admission_scope is not valid in a grant"))
    ?checkShape(s)
  if evaluating:
    ?checkEvaluateShape(scopes, maxScopes)
  for s in scopes:
    ?checkLocality(s, localRuntime, enrolled)
  for s in scopes:
    if s.kind == skPermission and not profile.defines(s.pm.permission):
      return err(caError(CaCode.Unknown_permission))
  for s in scopes:
    if s.kind == skPermission and
        profile.validate(s.pm.permission, s.pm.constraints).isErr:
      return err(caError(CaCode.Invalid_constraints))
  ok()

proc canonicalOrder*(scopes: var seq[Scope]) =
  ## Puts every set-valued array of `scopes`, and `scopes` itself, in set
  ## order. For request builders: never applied to a received value.
  for s in scopes.mitems:
    case s.kind
    of skProvider:
      sortSet(s.pa.actions)
      if s.pa.providers.isSome:
        var x = s.pa.providers.get
        sortSet(x)
        s.pa.providers = Opt.some(x)
      if s.pa.routes.isSome:
        var x = s.pa.routes.get
        sortSet(x)
        s.pa.routes = Opt.some(x)
      if s.pa.access.isSome:
        var a = s.pa.access.get
        for l in [addr a.methods, addr a.publish_events, addr a.subscribe_events]:
          if l[].isSome:
            var x = l[].get
            sortSet(x)
            l[] = Opt.some(x)
        s.pa.access = Opt.some(a)
    of skControl:
      for l in [addr s.rc.methods, addr s.rc.events]:
        if l[].isSome:
          var x = l[].get
          sortSet(x)
          l[] = Opt.some(x)
      for l in [addr s.rc.modules, addr s.rc.instances, addr s.rc.routes]:
        if l[].isSome:
          var x = l[].get
          sortSet(x)
          l[] = Opt.some(x)
      if s.rc.providers.isSome:
        var x = s.rc.providers.get
        sortSet(x)
        s.rc.providers = Opt.some(x)
    of skExecution:
      sortSet(s.me.actions)
      if s.me.modes.isSome:
        var x = s.me.modes.get
        sortSet(x)
        s.me.modes = Opt.some(x)
      if s.me.placements.isSome:
        var x = s.me.placements.get
        sortSet(x)
        s.me.placements = Opt.some(x)
      if s.me.host_groups.isSome:
        var x = s.me.host_groups.get
        sortSet(x)
        s.me.host_groups = Opt.some(x)
    of skRemoteTrust:
      sortSet(s.rt.actions)
    of skRemoteUse, skAdmission, skPermission:
      discard
  sortSet(scopes)

# Containment (CA l.122-130) ---------------------------------------------------------

func local(p: ProviderAddress, localRuntime: string): (string, string) =
  (p.runtime_instance_id.get(localRuntime), p.provider)

func subsetOf[T](narrow, broad: openArray[T]): bool =
  for x in narrow:
    if x notin broad:
      return false
  true

func kindsSubset[T](narrow, broad: openArray[T]): bool =
  for x in narrow:
    var found = false
    for y in broad:
      if y.kind == x.kind:
        found = true
        break
    if not found:
      return false
  true

func listCovers[T](broad, narrow: Opt[seq[T]]): bool =
  ## An absent broader list is unconstrained; a present one needs a present
  ## narrower list that is a subset.
  if broad.isNone:
    true
  elif narrow.isNone:
    false
  else:
    subsetOf(narrow.get, broad.get)

func providersCover(
    broad, narrow: Opt[seq[ProviderAddress]], localRuntime: string
): bool =
  if broad.isNone:
    return true
  if narrow.isNone:
    return false
  var b: seq[(string, string)]
  for p in broad.get:
    b.add p.local(localRuntime)
  for p in narrow.get:
    if p.local(localRuntime) notin b:
      return false
  true

func identityCovers[T](broad, narrow: Opt[T]): bool =
  broad.isNone or (narrow.isSome and narrow.get == broad.get)

func accessCovers*(broad, narrow: Opt[RouteAccess]): bool =
  ## [SPEC CA l.129-131] A broader `access` needs a narrower one, with the
  ## Runtime's absent-list and empty-list semantics.
  if broad.isNone:
    return true
  if narrow.isNone:
    return false
  let b = broad.get
  let n = narrow.get
  listCovers(b.methods, n.methods) and listCovers(b.publish_events, n.publish_events) and
    listCovers(b.subscribe_events, n.subscribe_events)

func hostGroupsCover*(broad, narrow: Opt[seq[string]]): bool =
  ## [AMEND CA §3] Absent `host_groups` is the empty set (permits NO host
  ## group); a listed group also permits realization in a Module Host of its
  ## own (`narrow.isNone` is always covered).
  if narrow.isNone:
    true
  elif broad.isNone:
    false
  else:
    subsetOf(narrow.get, broad.get)

proc covers*(broader, narrower: Scope, localRuntime: string): bool =
  ## [SPEC CA l.122-130] Whether `narrower` is equal to or narrower than
  ## `broader`. A permission scope never covers here: its containment is its
  ## definition's, through a profile (the overload below).
  if broader.kind != narrower.kind:
    return false
  case broader.kind
  of skProvider:
    let b = broader.pa
    let n = narrower.pa
    b.contract == n.contract and kindsSubset(n.actions, b.actions) and
      providersCover(b.providers, n.providers, localRuntime) and
      listCovers(b.routes, n.routes) and accessCovers(b.access, n.access)
  of skControl:
    let b = broader.rc
    let n = narrower.rc
    b.runtime == n.runtime and b.contract == n.contract and
      listCovers(b.methods, n.methods) and listCovers(b.events, n.events) and
      listCovers(b.modules, n.modules) and listCovers(b.instances, n.instances) and
      providersCover(b.providers, n.providers, localRuntime) and
      listCovers(b.routes, n.routes)
  of skExecution:
    let b = broader.me
    let n = narrower.me
    var modesOk = true
    if b.modes.isSome:
      modesOk = n.modes.isSome and kindsSubset(n.modes.get, b.modes.get)
    var placementsOk = true
    if b.placements.isSome:
      placementsOk =
        n.placements.isSome and kindsSubset(n.placements.get, b.placements.get)
    b.runtime == n.runtime and b.module == n.module and
      identityCovers(b.instance, n.instance) and kindsSubset(n.actions, b.actions) and
      modesOk and placementsOk and hostGroupsCover(b.host_groups, n.host_groups) and
      identityCovers(b.package, n.package) and identityCovers(b.version, n.version) and
      identityCovers(b.artifact, n.artifact)
  of skRemoteTrust:
    let b = broader.rt
    let n = narrower.rt
    b.remote_runtime == n.remote_runtime and b.profile == n.profile and
      kindsSubset(n.actions, b.actions)
  of skRemoteUse:
    # [SPEC CA §3.7; PLAN-C1] Containment is exact deterministic-CBOR equality of `binding`.
    encodeCbor(toCbor(broader.ru.binding)) == encodeCbor(toCbor(narrower.ru.binding))
  of skAdmission:
    # [SPEC CA §3.6; PLAN-C1] Exact export match.
    encodeCbor(toCbor(broader.adm.export)) == encodeCbor(toCbor(narrower.adm.export))
  of skPermission:
    false

proc covers*(
    broader, narrower: Scope, localRuntime: string, profile: PermissionProfile
): bool =
  ## `covers`, with a permission scope contained through its definition in
  ## `profile` (CA l.132; CAP-0021): the same name, and the narrower
  ## constraints equal to or narrower than the broader ones.
  if broader.kind == skPermission and narrower.kind == skPermission:
    broader.pm.permission == narrower.pm.permission and
      profile.contained(
        narrower.pm.permission, narrower.pm.constraints, broader.pm.constraints
      )
  else:
    covers(broader, narrower, localRuntime)

func actionsMeet[T](requested, held: openArray[T]): bool =
  for x in requested:
    for y in held:
      if y.kind == x.kind:
        return true
  false

func coversAction*(held, requested: Scope): bool =
  ## [SPEC CA l.792-793] Whether a grant's scope `held` covers the action of
  ## `requested`: the same kind and action, whatever constraints, methods or
  ## events either carries. The action of a runtime-control scope is its Runtime
  ## and contract, of a permission scope its name; of the other kinds, the
  ## action alone, so the contract or module named is not part of it (G377,
  ## P6 Q-r A6). Of a scope with several actions, any one.
  if held.kind != requested.kind:
    return false
  case held.kind
  of skProvider:
    actionsMeet(requested.pa.actions, held.pa.actions)
  of skControl:
    held.rc.runtime == requested.rc.runtime and held.rc.contract == requested.rc.contract
  of skExecution:
    actionsMeet(requested.me.actions, held.me.actions)
  of skRemoteTrust:
    actionsMeet(requested.rt.actions, held.rt.actions)
  of skRemoteUse:
    # [SPEC CA §7 l.872] For remote-use scope, the action is remote use.
    true
  of skAdmission:
    # [SPEC CA §7 l.873] For admission scope, the action is admission.
    true
  of skPermission:
    held.pm.permission == requested.pm.permission

proc coversEach*(
    broader, narrower: openArray[Scope],
    localRuntime: string,
    profile: PermissionProfile,
): bool =
  ## [G207 amended] Every scope of `narrower` is covered by some scope of
  ## `broader`: one grant covering a whole request.
  for n in narrower:
    var found = false
    for b in broader:
      if covers(b, n, localRuntime, profile):
        found = true
        break
    if not found:
      return false
  true

proc coversAlternatives*(
    broader: openArray[Scope], narrower: Scope, localRuntime: string
): bool =
  ## [SPEC CA l.557-559] Runtime Control scopes that differ only in their
  ## subject selectors are alternatives: `narrower` must fit one of them whole.
  ## Selector fields from different alternatives are never combined.
  for b in broader:
    if covers(b, narrower, localRuntime):
      return true
  false
