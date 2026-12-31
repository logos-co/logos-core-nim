## RUNTIME §9 authority policy: one authorizer interface at every check point
## the spec names [G52].
##
## Every check builds an `AuthzRequest` with the operation, the authenticated
## consumer and the target, and gets an allow or deny answer with a decision
## identifier and the scope it covered. The engine keeps the most recent
## answers, so allow and deny enforcement can be explained (RUNTIME
## l.1661-1663), and keeps an evaluation failure apart from an explicit deny
## (l.1650-1653).
##
## Where an answer comes from is its `PolicySource` (step 8b, DECISIONS I85):
## - `psInternal`: the host configuration's `allow-all`, which RUNTIME permits
##   for a local trusted deployment (l.1547), optionally with rules that
##   deny or fail matching requests, so the tests reach every NOT_AUTHORISED
##   path. A policy is data, not code: it is handed to the Runtime thread like
##   any other input.
## - `psBootstrap`, `psRecovery`: the derived rules of protected input while
##   no Capability Authority binding exists (`engine.nim`, RUNTIME l.1548-1566,
##   l.1590-1596).
## - `psAuthority`: a Capability Authority decision (`authbinding.nim`). Its
##   denial and error codes are retained and never branched on (TL-04).
##
## This module holds the values and the internal authorizer. The engine
## decides which source answers a request.

{.push raises: [].}

import std/[deques, monotimes, strutils]
import results
import ./forwarded
from ../authority/scopes import AdmissionRoutePrefix
from ../permissions import PermissionSetting

export results

const
  MaxRetainedAnswers* = 4096
    ## [IMPL] answers kept for observation; older ones are dropped first
  GrantChangedName* = "logos.capability_authority.grant_changed_event"
    ## [SPEC CA §8] the notices the Runtime receives on its protected path
  PolicyChangedName* = "logos.capability_authority.policy_changed_event"

type
  AuthzAction* = enum
    ## The kinds of check (RUNTIME l.1629-1639, l.674, l.1641).
    aaRuntimeControl = "runtime-control" ## a Runtime Control method
    aaLifecycle = "lifecycle" ## starting, stopping or controlling a module
    aaExecute = "execute" ## execution authorization before realization (§3.6)
    aaRoute = "route" ## establishing, renewing or revoking a route
    aaCall = "call" ## an ordinary provider method call
    aaPublishEvent = "publish-event"
      ## [G175] delivering a publisher's event on one subscriber route: the
      ## consumer is the publisher, the target the subscriber (CA l.238-247)
    aaSubscribeEvent = "subscribe-event"
      ## [G175] a subscriber activating or receiving an event on its route
    aaDiscover = "discover" ## disclosing a provider set
    aaObserve = "observe" ## observing Runtime-owned state
    aaObserveEvent = "observe-event"
      ## [G161 extension (TF-09); I86] observing Runtime-owned state through
      ## a Runtime Control event: `operation` is its bare name without
      ## `_event`, the consumer the subscriber
    aaStop = "stop"
      ## [SPEC CA l.331] the `module_execution` `stop` constraint of a
      ## `stop_module`, decided with that request's `aaLifecycle`
    aaRemoteUse = "remote-use"
      ## [SPEC CA §3.7; RUNTIME §9.3.8; PLAN-C1] outbound remote acquisition
      ## and ongoing use of a `remote_binding_input`
    aaAdmission = "admission"
      ## [SPEC CA §3.6; RUNTIME §9.3.9.1; PLAN-C1] target-side Open Admission
      ## evaluation (`admission_scope` for an `admission_reference` consumer)
    aaRemoteTrust = "remote-trust"
      ## [SPEC CA §3.4; RUNTIME §9] one change to a remote trust record that a
      ## module asks the host for: `operation` is `provision`, `refresh` or
      ## `revoke`, `targetRuntime` and `profile` are the record's key

  PolicySource* = enum
    psInternal = "internal" ## host config `allow-all`, or the test rules
    psBootstrap = "bootstrap"
      ## the derived rules of protected input before the first binding
    psRecovery = "recovery" ## the same rules after a binding loss, when enabled
    psAuthority = "authority" ## a Capability Authority decision
    psBoundary = "boundary"
      ## [S8b-1 interim (TF-31)] the Runtime's own check of a routed call to a
      ## Capability Authority method, after the call was authorized

  AuthzRequest* = object
    action*: AuthzAction
    operation*: string
      ## the Runtime Control method, or the method or event name, such as
      ## `start_module`
    consumer*: string ## the authenticated consumer instance; empty for the host
    target*: string ## the target instance, provider or route
    module*: string ## the target's module name, when known
    route*: string ## the route the request concerns, when there is one
    instance*: string
      ## the target module instance, when the target is one (lifecycle,
      ## observation, execution)
    provider*: string ## the provider record, when the request concerns one
    targetRuntime*: string
      ## [SPEC RUNTIME §9.3.8] outbound `connect_remote` / remote-use target
      ## Runtime id; empty for local Runtime Control. `aaRemoteTrust`: the
      ## record's Runtime
    profile*: string ## `aaRemoteTrust`: the record's transport profile
    binding*: seq[byte]
      ## [SPEC CA §3.7; PLAN-C1] canonical deterministic-CBOR
      ## `logos.capability_authority.remote_binding_input` for `aaRemoteUse`
    contract*: seq[byte] ## the selected or requested contract root, when any
    declaration*: seq[byte] ## the method or event declaration root, when any
    access*: seq[byte]
      ## the requested route access as deterministic CBOR
      ## (`logos.runtime_control.route_access`); empty when unconstrained
    providerSelector*: bool
      ## a lifecycle or observation request that selects by provider address
    renewal*: bool
      ## [SPEC CA §5.1 l.569-570] an execution decision asked again for an
      ## execution that is already running (`execution_renewal`)
    present*: bool
      ## [G1477] an execution decision asked again for a running member of a host group,
      ## because a start wants to join it: an ordinary evaluation for the authority too.
      ## [SPEC CA §5.1] What a start asks for has no part in the renewals' reserve
    decideBy*: Opt[MonoTime]
      ## [IMPL; G1368] when the asker needs the answer, if that is before the
      ## evaluation deadline
    refresh*: bool
      ## [IMPL-DECISION G1490] a fresh decision on a live Open Admission: for the
      ## authority a question as any other, and here before those of new strangers
    delivery*: bool
      ## [IMPL; G1361] a subscriber's authority to receive one event, asked as it is
      ## published: the publishing thread waits for the answer
    hosted*: bool
      ## [SPEC CA l.320-321; plan §2.11; G272] an execution in a Module Host:
      ## mode `local-transport` with `placement` (`process` or `sandbox`);
      ## false: `direct`
    placement*: string
      ## [Track B] exact hosted placement (`"process"` or `"sandbox"`); empty
      ## with `hosted == true` defaults to `"process"` for callers that set
      ## `hosted` alone
    hostGroup*: string
      ## [AMEND CA §3, RUNTIME §5.3] target host-group name for group-hosted
      ## `aaExecute`/`aaStop`; empty for solo or direct execution
    groupDefRev*: uint64
      ## [AMEND RUNTIME §5.3; C3-C2] SharedGroupRegistry revision at request
      ## construction; ensures pre-change decisions never authorize post-change
      ## hosts and lets `executeDecided` detect in-flight definition changes
    package*: string
      ## [5-8; PKG-0346, PKG-0512] package name for package-backed `aaExecute`
    version*: string
      ## [5-8; PKG-0346, PKG-0512] exact package version for package-backed `aaExecute`
    artifact*: string
      ## [5-8; PKG-0346, PKG-0512] artifact id for package-backed `aaExecute`
    permissions*: seq[PermissionSetting]
      ## [TF-32 interim; G217 amended; I93] an execution request under a
      ## selected permission profile: the instance's saved settings at
      ## admission, one permission scope each; empty without a profile
    filters*: bool
      ## [IMPL; G161 extension, I86] an observation of many subjects (a list
      ## method, a Runtime Control event): it names no subject, and a
      ## narrowed allow filters the subjects it observes instead of excluding
      ## the operation (RUNTIME l.3231, CA l.557-559)
    fresh*: bool
      ## [SPEC RUNTIME §9.3.8; Owner A4] Bypass decision cache when proactively
      ## renewing or re-evaluating an ongoing `remote_use_scope` decision.

  AuthzOutcome* = enum
    azAllow = "allow"
    azDeny = "deny" ## an explicit deny result from policy
    azEvaluationFailed = "evaluation-failed" ## no valid decision was obtained
    azRefused = "refused"
      ## [S8b-1 interim (TF-31)] refused at the invocation boundary: neither a
      ## deny nor an evaluation failure (RUNTIME l.1650-1653)

  AuthzAnswer* = object
    decisionId*: string
    outcome*: AuthzOutcome
    source*: PolicySource
    scope*: string ## what the decision covered
    request*: AuthzRequest
    policyRevision*: uint64 ## psAuthority only
    issuedAt*: uint64 ## psAuthority only: wall-clock milliseconds
    validUntil*: Opt[uint64] ## psAuthority only: wall-clock milliseconds
    grants*: seq[string] ## psAuthority only: the grants the decision used
    retainRequest*, retainResponse*: bool ## the decision's `commitment`
    allowed*: seq[seq[byte]]
      ## psAuthority allows: each of `allowed_scopes` as deterministic CBOR,
      ## for enforcement and call records
    narrowed*: bool
      ## [IMPL] an allow whose narrowing excludes the operation: refused as
      ## NOT_AUTHORISED, neither a deny nor an evaluation failure (CAP-0115)
    denialCode*: string ## retained only (TL-04)
    errorCode*: string ## retained only (TL-04)
    reason*: string ## why an evaluation failed, for diagnostics only
    takenAt*: tuple[gen, invalidations: uint64]
      ## [G1434] the authority when the engine took this answer: its binding
      ## generation and the invalidations processed by then

  EvalVerdict* = enum
    evFailed ## no valid decision (`error` arm, dispatch failure, malformed)
    evAllow
    evDeny

  EvalResult* = object
    ## What an evaluation worker read from one `evaluate` and checked against
    ## its request (`authbinding.nim`); plain values only.
    verdict*: EvalVerdict
    decisionId*: string
    policyRevision*: uint64
    issuedAt*: uint64
    validUntil*: Opt[uint64]
    grants*: seq[string]
    retainRequest*, retainResponse*: bool
    allowed*: seq[seq[byte]]
    denialCode*, errorCode*, reason*: string

  AuthzRule* = object
    ## Matches a request when every non-empty field is equal; `action` matches
    ## when it is absent or equal.
    action*: Opt[AuthzAction]
    operation*: string
    consumer*: string
    target*: string
    module*: string
    route*: string
    contract*: seq[byte]
      ## [IMPL] the request's contract root; a test denies one contract view
      ## of a provider by it (re-pin P8b)
    hostGroup*: string
      ## [AMEND CA §3] optional host-group filter for internal test policy rules
    outcome*: AuthzOutcome ## what a matching request gets

  AuthzPolicy* = object ## Allow-all, except what the first matching rule says.
    rules*: seq[AuthzRule]

  Authorizer* = object
    policy: AuthzPolicy
    prefix: string
    issued: uint64
    answers: array[bool, Deque[(uint64, AuthzAnswer)]]
      ## the newest answers with their numbers; `true`: what strangers asked for
    retained: uint64 ## answers retained since the start
    openAnswers: int ## how many of the strangers' are kept

const MaxLeftMs = uint64(high(int64) div 2_000_000)
  ## [IMPL; G1450] About 146 years, half of what the monotonic clock can count: a
  ## deadline this far away still leaves room to compute with it.

func monoIn*(leftMs: uint64, monoNow: int64): int64 =
  ## [IMPL; G1450] The monotonic clock, now `monoNow`, in `leftMs` milliseconds.
  monoNow + int64(min(leftMs, MaxLeftMs)) * 1_000_000

func monoEnd*(until, wallNow: uint64, monoNow: int64, atMost = high(uint64)): int64 =
  ## [SPEC CA §5; G1450] When the monotonic clock, now `monoNow`, reaches the end
  ## `until` of a decision, `atMost` milliseconds from now: `monoNow` itself for
  ## one that has passed. A `valid_until` is any uint64, and may be judged by
  ## another reading than this one. Read the wall clock first: then the deadline
  ## is not before that end.
  let left =
    if until > wallNow:
      min(until - wallNow, atMost)
    else:
      0'u64
  monoIn(left, monoNow)

const AskAgainNs* = 50_000_000'i64
  ## [IMPL; G1368] A failed or unanswered evaluation ahead of a decision's end is
  ## not asked for again this short before it, which bounds how often it is.

func askAheadMs*(leftMs, evaluationMs: int64): int64 =
  ## [IMPL; G1368, G1489] How long before the end of a decision that lasts
  ## `leftMs` more the next one is asked for: twice the evaluation deadline, so
  ## that the first evaluation has all of it, but a fifth at most.
  min(leftMs div 5, 2 * evaluationMs)

func askAgainNs*(leftNs: int64): Opt[int64] =
  ## [IMPL; G1368] After how long an evaluation that failed is asked for again,
  ## `leftNs` before the decision's end: half of that; none when it is near.
  if leftNs >= AskAgainNs:
    Opt.some(leftNs div 2)
  else:
    Opt.none(int64)

func hurriedNs*(leftNs, evaluationNs: int64): Opt[int64] =
  ## [IMPL; G1368] The time of an evaluation asked for `leftNs` before the end of
  ## the decision that it replaces, when it is less than the whole deadline: half
  ## of what is left, so that one without an answer does not decide the end.
  if leftNs >= AskAgainNs and leftNs div 2 < evaluationNs:
    Opt.some(leftNs div 2)
  else:
    Opt.none(int64)

func allowAll*(): AuthzPolicy =
  AuthzPolicy()

func denying*(rules: varargs[AuthzRule]): AuthzPolicy =
  ## The test authorizer: allow-all except the given rules.
  AuthzPolicy(rules: @rules)

when defined(lcnTestHooks):
  func replacePolicy*(a: var Authorizer, policy: AuthzPolicy) =
    ## A test hook: the rules that decide from now on.
    a.policy = policy

func deny*(
    action = Opt.none(AuthzAction),
    operation = "",
    consumer = "",
    target = "",
    module = "",
    route = "",
    outcome = azDeny,
    contract: seq[byte] = @[],
    hostGroup = "",
): AuthzRule =
  AuthzRule(
    action: action,
    operation: operation,
    consumer: consumer,
    target: target,
    module: module,
    route: route,
    contract: contract,
    hostGroup: hostGroup,
    outcome: outcome,
  )

func initAuthorizer*(
    policy: AuthzPolicy, prefix: string, openAnswers = MaxRetainedAnswers
): Authorizer =
  ## [IMPL] Decision ids are `d-<prefix>-<n>`: the engine's random prefix keeps
  ## every run's ids apart from every earlier run's (CA l.540-542; I82).
  ## `openAnswers`: how many answers to Open Admission consumers are kept.
  Authorizer(policy: policy, prefix: prefix, openAnswers: openAnswers)

func ofStranger(q: AuthzRequest): bool =
  ## [IMPL; G1370] Whether an Open Admission consumer causes the question: it is
  ## the consumer, or an event goes to its route.
  q.consumer.isAdmissionConsumer or q.route.startsWith(AdmissionRoutePrefix)

func matches(r: AuthzRule, q: AuthzRequest): bool =
  (r.action.isNone or r.action.get == q.action) and
    (r.operation.len == 0 or r.operation == q.operation) and
    (r.consumer.len == 0 or r.consumer == q.consumer) and
    (r.target.len == 0 or r.target == q.target) and
    (r.module.len == 0 or r.module == q.module) and
    (r.route.len == 0 or r.route == q.route) and
    (r.contract.len == 0 or r.contract == q.contract) and
    (r.hostGroup.len == 0 or r.hostGroup == q.hostGroup)

func scopeOf*(q: AuthzRequest): string =
  ## [IMPL] An internal decision covers exactly the one request it answered.
  $q.action & ":" & q.operation & ":" & q.consumer & ">" & q.target

func hexOf(b: openArray[byte]): string =
  const digits = "0123456789abcdef"
  for x in b:
    result.add(digits[int(x shr 4)])
    result.add(digits[int(x and 0x0F)])

func key*(q: AuthzRequest): string =
  ## [IMPL] One operation's decisions are matched again by this key when its
  ## handler runs another pass (`engine.decide`).
  $q.action & "\x1F" & q.operation & "\x1F" & q.consumer & "\x1F" & q.target & "\x1F" &
    q.targetRuntime & "\x1F" & hexOf(q.binding) & "\x1F" & q.module & "\x1F" & q.route &
    "\x1F" & q.instance & "\x1F" & q.provider & "\x1F" & hexOf(q.contract) & "\x1F" &
    hexOf(q.declaration) & "\x1F" & hexOf(q.access) & "\x1F" & $q.providerSelector &
    "\x1F" & $q.renewal & "\x1F" & $q.filters & "\x1F" & q.package & "\x1F" & q.version &
    "\x1F" & q.artifact & "\x1F" & q.placement & "\x1F" & q.hostGroup & "\x1F" &
    $q.groupDefRev & "\x1F" & q.profile

proc retain*(a: var Authorizer, answer: AuthzAnswer) =
  ## Keeps one answer for observation, the oldest dropped first. [G1370] What
  ## strangers asked for is apart, so that it drops no answer to anyone else.
  let stranger = answer.request.ofStranger
  while a.answers[stranger].len >= (if stranger: a.openAnswers else: MaxRetainedAnswers):
    # Nim 2.2.14 leaks the result of a call that is alone in a `while`.
    discard a.answers[stranger].popFirst()
  inc a.retained
  a.answers[stranger].addLast((a.retained, answer))

proc nextId*(a: var Authorizer): string =
  ## A fresh internal decision id.
  inc a.issued
  "d-" & a.prefix & "-" & $a.issued

proc issue*(
    a: var Authorizer,
    q: AuthzRequest,
    outcome: AuthzOutcome,
    source: PolicySource,
    reason = "",
): AuthzAnswer =
  ## An answer the Runtime makes itself (internal, bootstrap or recovery
  ## policy, or an evaluation that could not take place), with an internal
  ## decision id, retained.
  result = AuthzAnswer(
    decisionId: a.nextId(),
    outcome: outcome,
    source: source,
    scope: q.scopeOf,
    request: q,
    reason: reason,
  )
  a.retain(result)

proc decide*(a: var Authorizer, q: AuthzRequest): AuthzAnswer =
  ## The internal policy's answer: allow, unless a rule matches.
  var outcome = azAllow
  for r in a.policy.rules:
    if r.matches(q):
      outcome = r.outcome
      break
  a.issue(q, outcome, psInternal)

func permits*(a: Authorizer, q: AuthzRequest): bool =
  ## [IMPL; I86] What the internal policy would answer `q`, without issuing
  ## or retaining an answer: how an internal allow of an observation without
  ## a subject is applied to each subject it observes.
  for r in a.policy.rules:
    if r.matches(q):
      return r.outcome == azAllow
  true

func answers*(a: Authorizer): seq[AuthzAnswer] =
  ## Both kinds, the oldest first.
  var i, j = 0
  while i < a.answers[false].len or j < a.answers[true].len:
    if j == a.answers[true].len or
        (i < a.answers[false].len and a.answers[false][i][0] < a.answers[true][j][0]):
      result.add(a.answers[false][i][1])
      inc i
    else:
      result.add(a.answers[true][j][1])
      inc j

func allows*(x: AuthzAnswer): bool =
  ## The operation may proceed: an allow that does not exclude it.
  x.outcome == azAllow and not x.narrowed

func together*(xs: openArray[AuthzAnswer]): AuthzAnswer =
  ## [SPEC CA §3.7 l.488; G1379] What several decisions, each of
  ## which must allow, say as one: a refusal if there is one, else that one is
  ## missing, else the allow that ends first, under the grants of all.
  for x in xs:
    if x.outcome in {azAllow, azDeny} and not x.allows:
      return x
  for x in xs:
    if not x.allows:
      return x
  result = xs[0]
  for i in 1 .. xs.high:
    let grants = result.grants & xs[i].grants
    if xs[i].validUntil.isSome and
        (result.validUntil.isNone or xs[i].validUntil.get < result.validUntil.get):
      result = xs[i]
    result.grants = grants
