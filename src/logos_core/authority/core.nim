## The Capability Authority: one thread that owns all of its state [IMPL]
## (CA §2-§10; DECISIONS I84, G205-G207, G377).
##
## - **Threading.** Requests and replies are plain values over channels, so no
##   garbage-collected memory crosses threads under ORC or refc. Requests from
##   the Runtime (`SYSTEM_SERVICE` callers and this module's administrative
##   entries) go to the engine inbox, which is drained first on every wake-up;
##   module requests go to a bounded module inbox, one at a time between checks
##   of the engine inbox, so ordinary traffic cannot hold back engine
##   evaluation (CAP-0382). A full module inbox refuses the request
##   (`authority-unavailable`) before evaluation: an admission failure, not
##   audited (CA l.1203-1205).
## - **Giving up** (D5). A module caller waits at most `moduleTimeoutMs`, and
##   any caller stops when cancelled. A request the CA thread has not claimed is
##   withdrawn (dropped unprocessed, no record) and answered
##   `authority-unavailable`; a claimed one is waited for, so a caller is never
##   told `authority-unavailable` about a change that commits.
## - **Writing** is another thread's (`writer.nim`; G1526). For its audit records and
##   what retention removes the CA thread does not wait. For a grant or a policy it does:
##   those are on the disk before they count.
## - **The CA thread never waits on the Runtime thread.** Facts come from
##   `SharedFacts` under its own lock, and engine notifications go through the
##   sink, which step 8b handles without waiting on the CA.
## - **The order of checks** is §2.14 of the step 8a plan (G205, settled in
##   part by CA l.783-794 and l.810): caller, admission, form, locality,
##   permission, availability, the issuer check (`issue_grant`), resolution,
##   visibility, policy, state. Among denials, the first in the table's order
##   (l.794; G377).

{.push raises: [].}

import
  std/[
    algorithm, atomics, deques, hashes, heapqueue, locks, monotimes, sets, tables, times
  ]
import results
import logos_sdk_common/base/clock
import ../runtime/bell
import ./[audit, cursor, facts, grants, ids, policy, scopes, state_types, writer]

export results, clock, facts, scopes, policy

type
  AuthorityLimits* = object ## [IMPL] Every bound, settable by tests.
    maxScopes*: int = 64 ## scopes in one request
    moduleQueue*: int = 1024 ## queued module requests
    maxGrants*: int = 16_384 ## retained grants
    maxWatches*: int = 64 ## live `watch_changes` in all
    watchesPerConsumer*: int = 8
    watchQueue*: int = 256 ## notifications queued per watch
    cursorLifetimeMs*: uint64 = 600_000
    responseBudget*: int = 15 * 1024 * 1024 ## encoded bytes per list or query response
    maxUnwritten*: int = 4_096
      ## audit records not yet durable before evaluation fails closed; at a
      ## quarter of it those of Open Admission consumers are written at once
      ## (`writeAdmissions`), and at half of it these consumers' evaluations are
      ## refused (`strangersFull`)
    moduleTimeoutMs*: int = 30_000
    segmentRecords*: int = 256
    flushMs*: int64 = 1_000
    policyRecords*: int = 64 ## retained policy-change records
    groupedExecutions*: int = 4_096
      ## [IMPL; G1367] `GroupedExecution`s remembered; past it a policy change
      ## that takes a host group away ends every execution
    listDefault*: int = 100
    listMax*: int = 1_000
    queryMax*: int = 1_000

  GroupedExecution* = tuple[instance: string, groups: seq[string]]
    ## An execution allowed in one of the host groups `groups`.

  AuthorityEventKind* = enum
    aeGrantChanged
    aePolicyChanged

  AuthorityEvent* = object
    case kind*: AuthorityEventKind
    of aeGrantChanged:
      grant*: Grant
    of aePolicyChanged:
      policy*: PolicyChangedEvent

  AuthoritySink* = object
    ## The engine notification path (§2.11). `notify` runs on the CA thread,
    ## inside the transition, after the new state is active and before the
    ## reply. `false` means the path is lost: every later evaluation then fails
    ## `authority-unavailable` until the instance restarts.
    env*: pointer
    notify*:
      proc(env: pointer, ev: sink AuthorityEvent): bool {.nimcall, gcsafe, raises: [].}

  AuthorityNotes* = object
    ## [IMPL; G1526] Where a line for the operator goes; nil: nowhere. From the CA thread.
    env*: pointer
    say*: proc(env: pointer, text: string, warn: bool) {.nimcall, gcsafe, raises: [].}

  CallerKind* = enum
    ckNone
    ckModule
    ckSystem

  CallerInfo* = object
    ## Who invoked the method, from the invocation context (INTERFACE §2.9.3),
    ## never from a payload (CAP-0146, CAP-0147).
    kind*: CallerKind
    address*: Address ## for a module caller

  CancelFn* = proc(): bool {.nimcall, gcsafe, raises: [].}

  WatchShared* = object
    ## One `watch_changes` (G82): the changes admitted for its consumer, as
    ## encoded `observed_change` payloads, sent by the CA thread and taken by
    ## the watch body on the invocation's thread. Freed by `unwatch` once the
    ## CA thread has let go of it.
    ch: Channel[seq[byte]]
    bell: Bell
    overflow: Atomic[bool] ## a change did not fit (CAP-0382, CAP-0383)
    ended: Atomic[bool] ## the authority closed; the CA thread let go

  Watch* = ptr WatchShared

  AuthorityConfig* = object
    stateDir*: string
    policy*: seq[byte] ## an `lcn.authority_policy` value
    runtimeId*: string
    profile*: ProfileSource
      ## the selected permission profile (DECISIONS I93), built on the CA
      ## thread; nil: none, and every permission is unknown
    facts*: SharedFacts
    enrolled*: seq[string]
      ## [G415] the Runtimes with an active `logos.remote.tls-tcp` enrollment
      ## in the trust snapshot of this start (RUNTIME l.1678-1683): their
      ## forwarded consumers are known (CA l.77-78); empty without remote
      ## transport, when every consumer is local
    clock*: Clock
    limits*: AuthorityLimits
    sink*: AuthoritySink
    notes*: AuthorityNotes
    entropy*: EntropyFn

  EvaluateRequest* = LogosNSCapabilityAuthorityEvaluateRequest
  EvaluateResponse* = LogosNSCapabilityAuthorityEvaluateResponse
  IssueGrantRequest* = LogosNSCapabilityAuthorityIssueGrantRequest
  IssueGrantResponse* = LogosNSCapabilityAuthorityIssueGrantResponse
  RevokeGrantRequest* = LogosNSCapabilityAuthorityRevokeGrantRequest
  RevokeGrantResponse* = LogosNSCapabilityAuthorityRevokeGrantResponse
  GetGrantRequest* = LogosNSCapabilityAuthorityGetGrantRequest
  GetGrantResponse* = LogosNSCapabilityAuthorityGetGrantResponse
  ListGrantsRequest* = LogosNSCapabilityAuthorityListGrantsRequest
  ListGrantsResponse* = LogosNSCapabilityAuthorityListGrantsResponse
  QueryAuditRequest* = LogosNSCapabilityAuthorityQueryAuditRequest
  QueryAuditResponse* = LogosNSCapabilityAuthorityQueryAuditResponse
  WatchChangesRequest* = LogosNSCapabilityAuthorityWatchChangesRequest
  WatchChangesResponse* = LogosNSCapabilityAuthorityWatchChangesResponse

  RequestKind = enum
    rqEvaluate
    rqIssue
    rqRevoke
    rqGet
    rqList
    rqQuery
    rqIssueProtected
    rqRevokeProtected
    rqReplacePolicy
    rqUpdateEnrolled
    rqTick
    rqFlush
    rqInject
    rqWatch
    rqUnwatch

  Request = object
    slot: ptr ReplySlot
    caller: CallerInfo
    case kind: RequestKind
    of rqEvaluate:
      evaluate: EvaluateRequest
    of rqIssue:
      issue: IssueGrantRequest
    of rqRevoke:
      revoke: RevokeGrantRequest
    of rqGet:
      get: GetGrantRequest
    of rqList:
      list: ListGrantsRequest
    of rqQuery:
      query: QueryAuditRequest
    of rqIssueProtected:
      pSource: string
      pTarget: Address
      pScopes: seq[Scope]
      pExpires: Opt[uint64]
      pCommitment: Opt[CommitmentRequirements]
    of rqRevokeProtected:
      rSource: string
      rGrant: string
      rReason: Opt[string]
    of rqReplacePolicy:
      policyBytes: seq[byte]
    of rqUpdateEnrolled:
      enrolledIds: seq[string]
    of rqTick, rqFlush:
      discard
    of rqInject:
      failAfter, failNext: int
      failAll: bool
      failRecords: bool
    of rqWatch:
      watchConsumer: Address
    of rqUnwatch:
      watch: Watch

  Reply = object
    case kind: RequestKind
    of rqEvaluate:
      evaluated: EvaluateResponse
    of rqIssue:
      issued: IssueGrantResponse
    of rqRevoke:
      revoked: RevokeGrantResponse
    of rqGet:
      got: GetGrantResponse
    of rqList:
      listed: ListGrantsResponse
    of rqQuery:
      queried: QueryAuditResponse
    of rqIssueProtected, rqRevokeProtected:
      protected: Result[Grant, CaError]
    of rqReplacePolicy:
      replaced: Result[uint64, string]
    of rqWatch:
      watched: Result[Watch, CaCode]
    of rqFlush:
      encodedHeld: int
    of rqTick, rqInject, rqUnwatch, rqUpdateEnrolled:
      discard

  ReplySlot = object
    ## One reply channel, reused call after call and closed only after the CA
    ## thread is joined (the late-signal hazard `runtime/plumbing.nim`'s
    ## `ReplySlot` describes).
    ch: Channel[Reply]
    bell: Bell
    state: Atomic[int] ## 0 queued, 1 claimed by the CA thread, 2 withdrawn
    nextFree: ptr ReplySlot
    nextAll: ptr ReplySlot

  AuthorityShared* = object
    engineInbox: Channel[Request]
    moduleInbox: Channel[Request]
    bell: Bell
    admitLock: Lock
    closed: bool ## under `admitLock`
    slotLock: Lock
    freeSlots: ptr ReplySlot
    allSlots: ptr ReplySlot
    thread: Thread[ptr AuthorityShared]
    start: Channel[AuthorityConfig]
    started: Channel[string]
    revision: Atomic[uint64]
    watching: Atomic[int] ## live watches, for tests
    jobs: Atomic[int] ## that the writer was given, for tests
    moduleTimeoutMs: int
    stateDir: cstring
    nextOpen: ptr AuthorityShared ## the registry of open authorities

  Authority* = ptr AuthorityShared

const
  StallMs = 3_000'i64
  ErrorText: array[CaCode, string] = [
    "the capability authority is unavailable", "the grant is not active",
    "no such grant", "internal error", "the constraints are invalid",
    "the request is invalid", "not authorised", "unknown permission",
    "unsupported scope",
  ]
  DenialText: array[DenialKind, string] = [
    "approval is required", "the consumer is denied", "the grant has expired",
    "the grant has been revoked", "not granted", "the scope is denied",
    "the target is denied",
  ]

# Values -----------------------------------------------------------------------------

func errorCode(c: CaCode): LogosNSCapabilityAuthorityErrorCode =
  LogosNSCapabilityAuthorityErrorCode(kind: c)

func errorValue(c: CaCode): LogosNSCapabilityAuthorityError =
  LogosNSCapabilityAuthorityError(code: errorCode(c), message: Opt.some(ErrorText[c]))

func denialValue(k: DenialKind): Denial =
  Denial(
    code: LogosNSCapabilityAuthorityDenialCode(kind: k),
    message: Opt.some(DenialText[k]),
  )

func evaluateError(c: CaCode): EvaluateResponse =
  EvaluateResponse(
    kind: LogosNSCapabilityAuthorityEvaluateResponseKind.Map_error,
    arm_Map_error:
      LogosNSCapabilityAuthorityEvaluateResponseARMapErrorMap(error: errorValue(c)),
  )

func evaluateDecision(d: Decision): EvaluateResponse =
  EvaluateResponse(
    kind: LogosNSCapabilityAuthorityEvaluateResponseKind.Map_decision,
    arm_Map_decision:
      LogosNSCapabilityAuthorityEvaluateResponseARMapDecisionMap(decision: d),
  )

func issueError(c: CaCode): IssueGrantResponse =
  IssueGrantResponse(
    kind: LogosNSCapabilityAuthorityIssueGrantResponseKind.Map_error,
    arm_Map_error:
      LogosNSCapabilityAuthorityIssueGrantResponseARMapErrorMap(error: errorValue(c)),
  )

func issueDenial(k: DenialKind): IssueGrantResponse =
  IssueGrantResponse(
    kind: LogosNSCapabilityAuthorityIssueGrantResponseKind.Map_denial,
    arm_Map_denial:
      LogosNSCapabilityAuthorityIssueGrantResponseARMapDenialMap(denial: denialValue(k)),
  )

func issueGrantValue(g: Grant): IssueGrantResponse =
  IssueGrantResponse(
    kind: LogosNSCapabilityAuthorityIssueGrantResponseKind.Map_grant,
    arm_Map_grant: LogosNSCapabilityAuthorityIssueGrantResponseARMapGrantMap(grant: g),
  )

func revokeError(c: CaCode): RevokeGrantResponse =
  RevokeGrantResponse(
    kind: LogosNSCapabilityAuthorityRevokeGrantResponseKind.Map_error,
    arm_Map_error:
      LogosNSCapabilityAuthorityRevokeGrantResponseARMapErrorMap(error: errorValue(c)),
  )

func revokeGrantValue(g: Grant): RevokeGrantResponse =
  RevokeGrantResponse(
    kind: LogosNSCapabilityAuthorityRevokeGrantResponseKind.Map_grant,
    arm_Map_grant: LogosNSCapabilityAuthorityRevokeGrantResponseARMapGrantMap(grant: g),
  )

func getError(c: CaCode): GetGrantResponse =
  GetGrantResponse(
    kind: LogosNSCapabilityAuthorityGetGrantResponseKind.Map_error,
    arm_Map_error:
      LogosNSCapabilityAuthorityGetGrantResponseARMapErrorMap(error: errorValue(c)),
  )

func getGrantValue(g: Grant): GetGrantResponse =
  GetGrantResponse(
    kind: LogosNSCapabilityAuthorityGetGrantResponseKind.Map_grant,
    arm_Map_grant: LogosNSCapabilityAuthorityGetGrantResponseARMapGrantMap(grant: g),
  )

func listError(c: CaCode): ListGrantsResponse =
  ListGrantsResponse(
    kind: LogosNSCapabilityAuthorityListGrantsResponseKind.Map_error,
    arm_Map_error:
      LogosNSCapabilityAuthorityListGrantsResponseARMapErrorMap(error: errorValue(c)),
  )

func queryError(c: CaCode): QueryAuditResponse =
  QueryAuditResponse(
    kind: LogosNSCapabilityAuthorityQueryAuditResponseKind.Map_error,
    arm_Map_error:
      LogosNSCapabilityAuthorityQueryAuditResponseARMapErrorMap(error: errorValue(c)),
  )

func auditOf(x: LogosNSCapabilityAuthorityAuditRecordAREvaluateAllowMap): AuditRecord =
  AuditRecord(kind: AuditKind.Evaluate_allow, arm_Evaluate_allow: x)

func auditOf(x: LogosNSCapabilityAuthorityAuditRecordAREvaluateDenyMap): AuditRecord =
  AuditRecord(kind: AuditKind.Evaluate_deny, arm_Evaluate_deny: x)

func auditOf(
    x: LogosNSCapabilityAuthorityAuditRecordAREvaluateFailureMap
): AuditRecord =
  AuditRecord(kind: AuditKind.Evaluate_failure, arm_Evaluate_failure: x)

func auditOf(
    x: LogosNSCapabilityAuthorityAuditRecordARIssueGrantSuccessMap
): AuditRecord =
  AuditRecord(kind: AuditKind.Issue_grant_success, arm_Issue_grant_success: x)

func auditOf(x: LogosNSCapabilityAuthorityAuditRecordARIssueGrantDenyMap): AuditRecord =
  AuditRecord(kind: AuditKind.Issue_grant_deny, arm_Issue_grant_deny: x)

func auditOf(
    x: LogosNSCapabilityAuthorityAuditRecordARIssueGrantFailureMap
): AuditRecord =
  AuditRecord(kind: AuditKind.Issue_grant_failure, arm_Issue_grant_failure: x)

func auditOf(
    x: LogosNSCapabilityAuthorityAuditRecordARRevokeGrantSuccessMap
): AuditRecord =
  AuditRecord(kind: AuditKind.Revoke_grant_success, arm_Revoke_grant_success: x)

func auditOf(
    x: LogosNSCapabilityAuthorityAuditRecordARRevokeGrantFailureMap
): AuditRecord =
  AuditRecord(kind: AuditKind.Revoke_grant_failure, arm_Revoke_grant_failure: x)

func auditOf(
    x: LogosNSCapabilityAuthorityAuditRecordARGrantExpiredSuccessMap
): AuditRecord =
  AuditRecord(kind: AuditKind.Grant_expired_success, arm_Grant_expired_success: x)

func auditOf(
    x: LogosNSCapabilityAuthorityAuditRecordARPolicyChangeSuccessMap
): AuditRecord =
  AuditRecord(kind: AuditKind.Policy_change_success, arm_Policy_change_success: x)

func union(a, b: Opt[CommitmentRequirements]): Opt[CommitmentRequirements] =
  ## [SPEC CA l.469-470] An allow decision keeps every retention requirement
  ## of the request and its support.
  var r = CommitmentRequirements()
  for c in [a, b]:
    if c.isSome:
      if c.get.request.isSome:
        r.request = c.get.request
      if c.get.response.isSome:
        r.response = c.get.response
  if r.request.isNone and r.response.isNone:
    Opt.none(CommitmentRequirements)
  else:
    Opt.some(r)

# State files ------------------------------------------------------------------------

func toAs(f: FactsSnapshot): LcnAsFacts =
  LcnAsFacts(
    instance: f.instance,
    runtime: (if f.runtime.len > 0: Opt.some(f.runtime)
    else: Opt.none(string)),
    module: (if f.module.len > 0: Opt.some(f.module)
    else: Opt.none(string)),
    signer: f.signer,
    package: f.package,
    admission: (if f.admission: Opt.some(true) else: Opt.none(bool)),
  )

func fromAs(f: LcnAsFacts): FactsSnapshot =
  FactsSnapshot(
    instance: f.instance,
    runtime: f.runtime.get(""),
    module: f.module.get(""),
    signer: f.signer,
    package: f.package,
    admission: f.admission.get(false),
  )

func toAs(r: StoredRecord): LcnAsRecord =
  var subject = Opt.none(LcnAsFacts)
  if r.subject.isSome:
    subject = Opt.some(toAs(r.subject.get))
  LcnAsRecord(seq: r.seq, record: r.bytes, subject: subject)

proc fromAs(r: LcnAsRecord): Result[StoredRecord, string] =
  let rec = ?decode(AuditRecord, r.record)
  var subject = Opt.none(FactsSnapshot)
  if r.subject.isSome:
    subject = Opt.some(fromAs(r.subject.get))
  ok(
    StoredRecord(
      seq: r.seq, record: rec, bytes: r.record, size: r.record.len, subject: subject
    )
  )

proc toAs(rs: openArray[StoredRecord]): seq[LcnAsRecord] =
  for r in rs:
    result.add toAs(r)

# The CA thread's state --------------------------------------------------------------

type WatchEntry = object
  w: Watch
  consumer: Address

type
  OutKind = enum
    okSegments
    okFloor ## `meta.cbor` for its floors, then the segments that retention dropped
    okGrant ## the document of a grant whose time is over, or that was owed
    okGrantRemoval
    okAwaited ## the authority waits for this one (`await`)

  SegmentMark = object ## A segment whose file will hold its first `records` records.
    ofAdmissions: bool
    first: uint64
    records: int

  Out = object ## A job that is with the writer.
    case kind: OutKind
    of okSegments:
      marks: seq[SegmentMark]
    of okFloor, okAwaited:
      discard
    of okGrant, okGrantRemoval:
      grant: string

type Ca = object
  sh: ptr AuthorityShared
  cfg: AuthorityConfig
  view: FactsView
  profile: PermissionProfile ## this thread's value of `cfg.profile`
  policy: Policy
  revision: uint64
  changedAt: uint64
  ids: IdAllocator
  cursorKey: CursorKey
  store: Store ## its lock; after the open the writer does all writing
  writer: Writer
  outs: Deque[Out] ## what the writer has, in its order
  segmentsOut, floorOut: bool ## at most one job of each
  answeredAt: int64
    ## monotonic ns: the writer's last answer, or when it was last given work
  stallSaid: bool ## that it stands still
  stallDue: int64 ## monotonic ns: not said again before
  awaiting: bool ## [G1526] `await` waits, so no job may be built from memory
  awaited: Done ## what it waited for
  grants: GrantTable
  log: AuditLog ## of every consumer but those of Open Admission
  admissionLog: AuditLog ## of Open Admission consumers
  policyRecords: seq[StoredRecord]
  grouped: Opt[HashSet[GroupedExecution]]
    ## Every execution in a host group this instance ever allowed, so every one
    ## that can be authorized now: an authorization ends with the Authority
    ## binding that gave it. None once there were too many to remember.
  auditFloor: uint64 ## `log`'s segments before it are gone
  admissionFloor: uint64 ## the same for `admissionLog`
  nextSeq: uint64
  sinkLost: bool
  pendingGrants: OrderedSet[string] ## grant documents to rewrite
  pendingRemovals: OrderedSet[string] ## grant documents to remove
  metaPending: bool
  removedSegments: seq[uint64] ## dropped, and their files are not gone yet
  flushDue: Opt[int64] ## monotonic ns
  retryDue: int64 ## monotonic ns: when what a degraded CA owes is tried again
  watches: seq[WatchEntry]
  failRecords: bool ## tests: no audit record can be made while set
  segmentsFailing: bool ## the last write of segments failed (`auditFailing`)
  grantsOut: int ## changes of grants' documents that are with the writer
  highWaterNow: uint64
    ## [SPEC CA §6] Last observed wall-clock timestamp; before moving on any
    ## sample (including backward clock steps), `now()` latches every active
    ## grant with `expires_at <= max(highWaterNow, raw)` to `Expired` permanently
    ## and then updates `highWaterNow = raw` so fresh post-rollback grants are
    ## not prematurely expired against a pre-rollback peak.
  latchedExpiries: seq[string]
    ## [SPEC CA §6] Grant ids latched to `Expired` by `now()` / `open()` that
    ## still need `aeGrantChanged` notification and `grant_expired` audit
    ## recording in `processTimers()`, independent of min-heap order after rollback.

proc grantDoc(e: GrantEntry): Result[LcnAsGrant, string] =
  let grant = ?encode(e.grant)
  ok(LcnAsGrant(grant: grant, target: toAs(e.targetFacts), records: toAs(e.records)))

func degraded(ca: Ca): bool =
  ## [§2.13] A change of a grant's document failed, and is owed.
  ca.pendingGrants.len > 0 or ca.pendingRemovals.len > 0

func auditFailing(ca: Ca): bool =
  ## [G376] The last write of audit state failed: evaluation fails closed until one
  ## succeeds.
  ca.segmentsFailing or ca.metaPending

proc hand(ca: var Ca, o: sink Out, steps: sink seq[Step]) =
  if o.kind in {okGrant, okGrantRemoval}:
    inc ca.grantsOut
  if ca.outs.len == 0:
    ca.answeredAt = ca.cfg.clock.monoNs
  ca.outs.addLast(o)
  ca.writer.hand(steps)
  ca.sh.jobs += 1

proc owe(ca: var Ca) =
  ## Unwritten audit state has its time, if it has none yet.
  if ca.flushDue.isNone:
    ca.flushDue = Opt.some(ca.cfg.clock.monoNs + ca.cfg.limits.flushMs * 1_000_000)

proc owesGrants(ca: var Ca) =
  ## It is tried again after `flushMs`, and before the next grant is issued or revoked.
  ca.retryDue = ca.cfg.clock.monoNs + ca.cfg.limits.flushMs * 1_000_000

proc handGrant(ca: var Ca, e: GrantEntry) =
  ## [G1526] Without waiting: the grant is in this state in memory already, and a grant
  ## whose time is over counts as expired while its document is pending (CA l.812, l.813).
  let gid = e.grant.grant_id
  let doc = grantDoc(e)
  let step =
    if doc.isOk:
      grantWrite(gid, doc.get)
    else:
      Result[Step, string].err("")
  if step.isErr: # [IMPL] cannot happen: what is kept matches its schema
    ca.pendingGrants.incl gid
    ca.owesGrants()
    return
  ca.hand(Out(kind: okGrant, grant: gid), @[step.get])

proc handGrantRemoval(ca: var Ca, gid: string) =
  ca.hand(Out(kind: okGrantRemoval, grant: gid), @[grantRemoval(gid)])

proc latchExpiredGrants(ca: var Ca, mark: uint64) =
  ## [SPEC CA §6] Once an active grant reaches `mark >= expires_at`, latch its
  ## status to `Expired` permanently (in memory and on disk) and queue it for
  ## `processTimers()` notification/audit so a subsequent backward wall-clock
  ## adjustment can never resurrect it.
  var expiredIds: seq[string]
  for gid in ca.grants.ids:
    let e = ca.grants.byId.getOrDefault(gid)
    if e.grant.status.kind == GrantStatusKind.Active and e.grant.expires_at.isSome and
        mark >= e.grant.expires_at.get:
      expiredIds.add(gid)
  for gid in expiredIds:
    var e = ca.grants.byId.getOrDefault(gid)
    e.grant.status = statusValue(GrantStatusKind.Expired)
    ca.grants.byId[gid] = e
    if not e.expiryRecorded and gid notin ca.latchedExpiries:
      ca.latchedExpiries.add(gid)
    ca.handGrant(e)

proc rawWallNow(ca: Ca): uint64 =
  let ms = ca.cfg.clock.wallMs
  if ms < 0:
    0'u64
  else:
    uint64(ms)

proc now(ca: var Ca): uint64 =
  ## [SPEC CA §6] Sample current wall clock, first latching any active grants
  ## that reached `expires_at <= max(highWaterNow, raw)` so no call site can
  ## open a pre-timer resurrection window, then updating `highWaterNow = raw`
  ## so fresh post-rollback grants expire only at their own `expires_at`.
  let raw = ca.rawWallNow()
  ca.latchExpiredGrants(max(ca.highWaterNow, raw))
  ca.highWaterNow = raw
  raw

func runtimeId(ca: Ca): string =
  ca.cfg.runtimeId

proc limits(ca: Ca): lent AuthorityLimits =
  ca.cfg.limits

proc metaDoc(ca: Ca): LcnAsMeta =
  LcnAsMeta(
    runtime_instance_id: ca.runtimeId,
    contract: caContract().schema_root,
    policy: LcnAsPolicy(
      digest: ca.policy.digest, revision: ca.revision, changed_at: ca.changedAt
    ),
    audit_floor: ca.auditFloor,
    policy_records: toAs(ca.policyRecords),
    clock_hwm: Opt.some(ca.highWaterNow),
    admission_floor:
      if ca.admissionFloor > 0:
        Opt.some(ca.admissionFloor)
      else:
        Opt.none(uint64),
  )

proc newRecord(
    ca: var Ca, r: AuditRecord, subject: Opt[FactsSnapshot]
): Result[StoredRecord, string] =
  if ca.failRecords:
    return err("injected")
  let bytes = ?encodeRecord(r)
  result = ok(
    StoredRecord(
      seq: ca.nextSeq, record: r, bytes: bytes, size: bytes.len, subject: subject
    )
  )
  inc ca.nextSeq

proc unwritten(ca: Ca): int =
  ## Segment records not yet durable.
  ca.log.unwritten + ca.admissionLog.unwritten

func backlogFull(ca: Ca): bool =
  ## [G376] Whether one more evaluation record could not be acknowledged.
  ca.unwritten >= ca.limits.maxUnwritten

proc dropOver(log: var AuditLog, bound: uint64, floor: var uint64): seq[uint64] =
  ## [G376] The segments `bound` no longer keeps, written ones only: an
  ## acknowledged record is never dropped before it is on disk.
  while log.overBound(int(bound)) and
      log.segments.peekFirst.written == log.segments.peekFirst.records.len:
    result.add(log.dropOldest().first)
  if result.len > 0:
    floor = log.segments.peekFirst.first

proc handFloor(ca: var Ca) =
  ## The floors first, then the files below them: a segment that is gone is below the
  ## floor on the disk, whatever the job comes to.
  let meta = metaWrite(ca.metaDoc).valueOr: # [IMPL] cannot happen, as above
    ca.metaPending = true
    ca.owe()
    return
  var steps = @[meta]
  for first in ca.removedSegments:
    steps.add(segmentRemoval(first))
  ca.floorOut = true
  ca.hand(Out(kind: okFloor), steps)

proc enforceRetention(ca: var Ca) =
  ## [SPEC CA l.1202; §0.1 U6] At most `policy.audit.records` segment records,
  ## across all consumers but those of Open Admission, and at most
  ## `policy.audit.admission_records` of these; the oldest whole segment goes
  ## first. [G376] While writes fail the backlog bound is reached instead.
  ## [G1526] One job at a time, and none while the authority waits for another: its
  ## `meta.cbor` would hold a policy that is not decided yet, or the one before it.
  if ca.awaiting or ca.floorOut:
    return
  let dropped =
    dropOver(ca.log, ca.policy.auditRecords, ca.auditFloor) &
    dropOver(ca.admissionLog, ca.policy.admissionRecords, ca.admissionFloor)
  if dropped.len > 0:
    ca.removedSegments.add(dropped)
    ca.handFloor()

proc handSegments(ca: var Ca) =
  ## Every segment with unwritten records, in one job. What is added to them meanwhile
  ## goes with the next one.
  if ca.awaiting or ca.segmentsOut:
    return
  var
    marks: seq[SegmentMark]
    steps: seq[Step]
  for ofAdmissions in [false, true]:
    let log =
      if ofAdmissions:
        addr ca.admissionLog
      else:
        addr ca.log
    for i in 0 ..< log[].segments.len:
      let n = log[].segments[i].records.len
      if log[].segments[i].written == n:
        continue
      let first = log[].segments[i].first
      let seg = LcnAsSegment(first: first, records: toAs(log[].segments[i].records))
      let step = segmentWrite(seg).valueOr: # [IMPL] cannot happen, as above
        ca.segmentsFailing = true
        ca.owe()
        return
      steps.add(step)
      marks.add(SegmentMark(ofAdmissions: ofAdmissions, first: first, records: n))
  if steps.len > 0:
    ca.segmentsOut = true
    ca.hand(Out(kind: okSegments, marks: marks), steps)

proc say(ca: Ca, text: string, warn: bool) =
  if ca.cfg.notes.say != nil:
    ca.cfg.notes.say(ca.cfg.notes.env, text, warn)

func seconds(ns: int64): string =
  $(ns div 1_000_000_000) & " s"

proc noteStall(ca: var Ca) =
  ## [IMPL] One line when the disk has not answered for `StallMs`, at most one a minute,
  ## and one when it answers again.
  let now = ca.cfg.clock.monoNs
  if ca.outs.len == 0 or ca.stallSaid or now < ca.stallDue or
      now - ca.answeredAt < StallMs * 1_000_000:
    return
  ca.stallSaid = true
  ca.stallDue = now + 60_000_000_000
  ca.say(
    "the disk has not answered the capability authority for " &
      seconds(now - ca.answeredAt) & ": " & $ca.unwritten &
      " audit records wait to be written, and evaluation stops at " &
      $ca.cfg.limits.maxUnwritten,
    warn = true,
  )

proc took(ca: var Ca, d: Done) =
  ## The writer's answer to the oldest job that is with it. Starts nothing.
  let now = ca.cfg.clock.monoNs
  if ca.stallSaid:
    ca.stallSaid = false
    ca.say(
      "the disk answers the capability authority again, after " &
        seconds(now - ca.answeredAt),
      warn = false,
    )
  ca.answeredAt = now
  let o = ca.outs.popFirst()
  case o.kind
  of okSegments:
    ca.segmentsOut = false
    for i in 0 ..< d.made:
      let m = o.marks[i]
      let log =
        if m.ofAdmissions:
          addr ca.admissionLog
        else:
          addr ca.log
      for s in log[].segments.mitems:
        if s.first == m.first:
          s.written = m.records
          s.letGo(ca.cfg.limits.segmentRecords)
          break
    ca.segmentsFailing = not d.isGood
    if ca.segmentsFailing:
      ca.owe()
  of okFloor:
    ca.floorOut = false
    ca.metaPending = d.made == 0
    if ca.metaPending:
      ca.owe()
    else:
      # A file that could not be removed goes with a later floor, and last, so that it
      # keeps none behind it. It is below this one, so an open skips it.
      for _ in 1 ..< d.made:
        ca.removedSegments.delete(0)
      if not d.isGood:
        let first = ca.removedSegments[0]
        ca.removedSegments.delete(0)
        ca.removedSegments.add(first)
  of okGrant:
    dec ca.grantsOut
    if d.isGood or o.grant notin ca.grants:
      ca.pendingGrants.excl o.grant
    else:
      ca.pendingGrants.incl o.grant
      ca.owesGrants()
  of okGrantRemoval:
    dec ca.grantsOut
    if d.isGood:
      ca.pendingRemovals.excl o.grant
    else:
      ca.pendingRemovals.incl o.grant
      ca.owesGrants()
  of okAwaited:
    ca.awaited = d

proc settle(ca: var Ca) =
  ## Waits for every job that is with the writer. The bell is rung for each answer, and
  ## for requests: the loop looks for those again when this has returned.
  while ca.outs.len > 0:
    let d = ca.writer.tryNext
    if d.isSome:
      ca.took(d.get)
    else:
      ca.noteStall()
      ca.sh.bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = 500)))

proc await(ca: var Ca, step: Step): bool =
  ## [G1526] Waits until `step` is on the disk, or failed. What was handed over before it
  ## is answered first. Its caller changes no file in any other way meanwhile.
  ca.awaiting = true
  ca.hand(Out(kind: okAwaited), @[step])
  ca.settle()
  ca.awaiting = false
  ca.awaited.isGood

proc awaitGrant(ca: var Ca, e: GrantEntry): bool =
  ## The document of a grant, before its change takes effect.
  let doc = grantDoc(e)
  if doc.isOk:
    let step = grantWrite(e.grant.grant_id, doc.get)
    if step.isOk:
      return ca.await(step.get)
  false

proc collect(ca: var Ca) =
  ## Takes the answers that are there, and starts what they make due.
  while ca.outs.len > 0:
    let d = ca.writer.tryNext
    if d.isNone:
      break
    ca.took(d.get)
  ca.noteStall()
  ca.enforceRetention()

proc writeDue(ca: var Ca) =
  ## The audit flush, once `flushMs` has passed. While the job before it is out, it waits
  ## for that one's answer.
  if ca.segmentsOut or ca.flushDue.isNone or ca.cfg.clock.monoNs < ca.flushDue.get:
    return
  ca.flushDue = Opt.none(int64)
  ca.handSegments()
  if ca.metaPending and not ca.floorOut:
    ca.handFloor()

proc flush(ca: var Ca) =
  ## Writes all that is owed, and waits for it.
  ca.settle()
  ca.handSegments()
  ca.settle()
  ca.enforceRetention()
  if ca.metaPending and not ca.floorOut:
    ca.handFloor()
  ca.settle()
  if ca.unwritten == 0 and not ca.metaPending:
    ca.flushDue = Opt.none(int64)

proc writeAdmissions(ca: var Ca) =
  ## [IMPL; G1357] Writes what is owed once the records of Open Admission consumers
  ## are a quarter of the backlog, before their time has come: however many
  ## evaluations strangers cause within `flushMs`, they leave the others room.
  if not ca.auditFailing and
      ca.admissionLog.unwritten >= max(ca.limits.maxUnwritten div 4, 1):
    ca.handSegments()

proc strangersFull(ca: Ca): bool =
  ## [G1526] Half of the backlog waits for the disk and is of Open Admission consumers. A
  ## disk that stands still then closes evaluation for them alone.
  ca.admissionLog.unwritten >= max(ca.limits.maxUnwritten div 2, 1)

proc recordBehind(
    ca: var Ca, r: AuditRecord, subject: Opt[FactsSnapshot], bounded = false
): bool {.discardable.} =
  ## A record written behind (U6), flushed once `flushMs` has passed. [G376;
  ## SPEC CA l.1207-1208] An evaluation's record is acknowledged when it is
  ## appended here while the backlog has room for it (`bounded`;
  ## `backlogFull`); past that nothing is appended (l.1212) and the caller
  ## fails closed. False also when the record cannot be made.
  let admission = r.ofAdmission
  if bounded and ca.backlogFull:
    return false
  let sr = ca.newRecord(r, subject).valueOr:
    return
      false # [IMPL] only under `failRecords`: every record built here matches its schema
  if admission:
    ca.admissionLog.add(sr, ca.limits.segmentRecords)
  else:
    ca.log.add(sr, ca.limits.segmentRecords)
  ca.owe()
  ca.enforceRetention()
  true

proc retryPending(ca: var Ca) =
  ## Tries again every change of a grant's document that is owed, without waiting. Not
  ## while such changes are with the writer: their answers may be the ones it is for.
  if ca.grantsOut > 0:
    return
  ca.owesGrants()
  for id in ca.pendingRemovals:
    ca.handGrantRemoval(id)
  var gone: seq[string]
  for id in ca.pendingGrants:
    if id in ca.grants:
      ca.handGrant(ca.grants.byId.getOrDefault(id))
    else:
      gone.add(id)
  for id in gone:
    ca.pendingGrants.excl(id)

proc writable(ca: var Ca): bool =
  ## Before a mutating operation: a degraded CA first writes what it owes, and waits.
  if ca.degraded:
    ca.settle()
    ca.retryPending()
    ca.settle()
  not ca.degraded

# Events -----------------------------------------------------------------------------

proc serveWatchers(ca: var Ca, ev: AuthorityEvent) {.gcsafe.}

proc emit(ca: var Ca, ev: AuthorityEvent) =
  ## [§2.11] The engine path first, then the watchers.
  if ca.cfg.sink.notify == nil:
    ca.sinkLost = true
  elif not ca.cfg.sink.notify(ca.cfg.sink.env, ev):
    ca.sinkLost = true
  ca.serveWatchers(ev)

# Facts ------------------------------------------------------------------------------

proc refreshFacts(ca: var Ca) =
  ca.view.refresh(ca.cfg.facts)

proc lookupAddress(ca: Ca, a: Address): FactsLookup =
  if not ca.view.available:
    FactsLookup(kind: flUnavailable)
  elif a.runtime_instance_id != ca.runtimeId:
    FactsLookup(kind: flUnknown)
  else:
    ca.view.lookup(a.module_instance_id)

type Known = object
  ## [G415] What the authority knows of an address: a local instance's facts,
  ## or a forwarded consumer's instance id and Runtime.
  case kind: FactsLookupKind
  of flFound:
    facts: FactsSnapshot
  else:
    discard

proc known(ca: Ca, a: Address): Known =
  ## [SPEC CA l.76-78; G415] A local address resolves by the facts table. A
  ## consumer of another Runtime resolves only while that Runtime is actively
  ## enrolled, without checking that the instance exists (l.77): its facts
  ## are its instance id and Runtime. Any other address is unknown
  ## (`invalid-request`, l.76).
  if not ca.view.available:
    return Known(kind: flUnavailable)
  if a.runtime_instance_id == ca.runtimeId:
    let f = ca.view.lookup(a.module_instance_id)
    if f.kind == flFound:
      return Known(kind: flFound, facts: snapshot(f.instance, f.facts))
    return Known(kind: f.kind)
  if a.runtime_instance_id in ca.cfg.enrolled and a.module_instance_id.len in 1 .. 128:
    return Known(
      kind: flFound, facts: forwarded(a.module_instance_id, a.runtime_instance_id)
    )
  Known(kind: flUnknown)

func failure(k: Known): CaCode =
  if k.kind == flUnavailable: CaCode.Authority_unavailable else: CaCode.Invalid_request

proc subjectOf(ca: var Ca, a: Address): Opt[FactsSnapshot] =
  ## [IMPL] The subject of a record made before, or without, the consumer's
  ## facts: the facts as they read now, else the instance id alone for a local
  ## address. An instance-only snapshot matches no subject that names modules,
  ## signers or packages, so an unread fact never widens visibility. A
  ## forwarded consumer's is its instance id and Runtime (G415).
  ca.refreshFacts()
  let f = ca.known(a)
  if f.kind == flFound:
    Opt.some(f.facts)
  elif a.runtime_instance_id == ca.runtimeId and a.module_instance_id.len in 1 .. 128:
    # (the bounds of `lcn.as_facts.instance`: a snapshot must always encode)
    Opt.some(FactsSnapshot(instance: a.module_instance_id))
  else:
    Opt.none(FactsSnapshot)

proc subjectOf(ca: var Ca, c: ConsumerRef): Opt[FactsSnapshot] =
  if c.isAdmission:
    let adm = c.asAdmission
    if adm.admission_id.len == 32:
      return Opt.some(admissionFacts(adm.target_runtime, adm.admission_id))
    return Opt.none(FactsSnapshot)
  ca.subjectOf(c.asModule)

proc knownConsumer(ca: Ca, c: ConsumerRef): Known =
  ## [SPEC CA §2, §3.6] Resolves a `consumer_reference`: module instance address
  ## via `known(Address)`, or `admission_reference` when `target_runtime ==
  ## ca.runtimeId` and `admission_id` is 32 bytes.
  if c.isAdmission:
    if not ca.view.available:
      return Known(kind: flUnavailable)
    let adm = c.asAdmission
    if adm.target_runtime == ca.runtimeId and adm.admission_id.len == 32:
      return Known(
        kind: flFound, facts: admissionFacts(adm.target_runtime, adm.admission_id)
      )
    return Known(kind: flUnknown)
  ca.known(c.asModule)

proc resolveScopes(ca: Ca, scopes: openArray[Scope]): Result[void, CaError] =
  ## [SPEC CA l.76, l.453] Every referenced instance and provider is
  ## Runtime-known, and a module execution's module, package and version are
  ## its instance's own: `invalid-request` otherwise.
  let bad = caError(CaCode.Invalid_request, "unresolved")
  for s in scopes:
    case s.kind
    of skProvider:
      if s.pa.providers.isSome:
        for p in s.pa.providers.get:
          if ca.view.backing(p.provider).kind != flFound:
            return err(bad)
    of skControl:
      if s.rc.runtime != ca.runtimeId:
        if s.rc.instances.isSome or s.rc.providers.isSome:
          return err(bad)
      else:
        if s.rc.instances.isSome:
          for i in s.rc.instances.get:
            if ca.view.lookup(i).kind != flFound:
              return err(bad)
        if s.rc.providers.isSome:
          for p in s.rc.providers.get:
            if ca.view.backing(p.provider).kind != flFound:
              return err(bad)
    of skExecution:
      if s.me.instance.isSome:
        let f = ca.view.lookup(s.me.instance.get)
        if f.kind != flFound or f.facts.module != s.me.module:
          return err(bad)
        if s.me.package.isSome and f.facts.package != s.me.package:
          return err(bad)
        if s.me.version.isSome and f.facts.version != s.me.version:
          return err(bad)
    else:
      discard
  ok()

# evaluate (§5) ----------------------------------------------------------------------

proc newDecisionId(ca: var Ca): Opt[string] =
  let id = ca.ids.nextId('d')
  if id.isNone or id.get in ca.log.decisionIds or id.get in ca.admissionLog.decisionIds:
    return Opt.none(string)
  id

proc coversAnAction(
    ca: Ca,
    consumerFacts: FactsSnapshot,
    consumer: ConsumerRef,
    scopes: openArray[Scope],
    now: uint64,
): bool =
  ## [SPEC CA l.792-793; G377] Whether an allow rule matching the consumer, or
  ## an active grant targeting it, covers the action of a requested scope:
  ## same kind and action, whatever its targets, constraints, methods or events.
  for r in ca.policy.rules:
    if r.kind == rkAllow and r.subject.matches(consumerFacts) and
        r.allow.coversAnAction(scopes, ca.runtimeId):
      return true
  if consumer.isModule:
    let mAddr = consumer.asModule
    for gid in ca.grants.ids:
      let e = ca.grants.byId.getOrDefault(gid)
      if e.grant.target != mAddr or e.grant.status(now) != GrantStatusKind.Active:
        continue
      for held in e.grant.scopes:
        for s in scopes:
          if held.coversAction(s):
            return true
  false

# `evaluate` for an ordinary consumer (CA l.1416-1421; G378, G379) -------------------

proc patternNamesEvaluate(p: Pattern): bool =
  p.kind == pkProvider and p.contract == caContract() and p.access.listsEvaluate

proc allowContains(
    ps: openArray[Pattern],
    r: Scope,
    view: FactsView,
    profile: PermissionProfile,
    localRuntime: string,
    possible = false,
): bool =
  ## [G378; SPEC CA l.1419-1420; CAP-0248] Containment for an allow or an
  ## issue rule: a scope naming `evaluate` only by a pattern naming it too, so
  ## an absent `access` or method list never contains it. Local to the
  ## authority: `patternContains`, which the deny path shares, is unchanged,
  ## so a broad deny still matches a call of `evaluate`.
  for p in ps:
    if p.patternContains(r, view, profile, localRuntime, possible = possible) and
        (not r.namesEvaluate or p.patternNamesEvaluate):
      return true
  false

proc allowContainsEach(
    ps: openArray[Pattern],
    rs: openArray[Scope],
    view: FactsView,
    profile: PermissionProfile,
    localRuntime: string,
    possible = false,
): bool =
  ## `allowContains` for every scope of `rs`: one rule covering a whole
  ## request (G207 amended).
  for r in rs:
    if not ps.allowContains(r, view, profile, localRuntime, possible):
      return false
  true

proc grantCoversEach(
    held, requested: openArray[Scope], localRuntime: string, profile: PermissionProfile
): bool =
  ## [G378] `coversEach` for a grant, with a scope naming `evaluate` covered
  ## only by a held scope naming it too. `covers`, which the Runtime shares, is
  ## unchanged.
  for n in requested:
    var found = false
    for b in held:
      if covers(b, n, localRuntime, profile) and (
        not n.namesEvaluate or b.namesEvaluate
      ):
        found = true
        break
    if not found:
      return false
  true

proc mayEvaluate(
    ca: Ca, caller: Address, callerFacts: FactsSnapshot, now: uint64
): bool =
  ## [G378; SPEC CA l.1419-1421] A module evaluates only under an allow rule
  ## for it, or an active grant to it, that names a `call` of `evaluate` on
  ## the CA contract, whatever providers it names, and while no deny rule for
  ## it could match that call. The authority checks this itself: under the
  ## internal `allow-all` policy the Runtime never asks it about the route
  ## call (`runtime/authz.nim`), and over a transport nothing else does.
  for r in ca.policy.rules:
    if not r.subject.matches(callerFacts):
      continue
    if r.kind == rkDeny:
      for p in r.deny:
        if p.kind == pkProvider and p.contract == caContract() and
            PaActionKind.Call in p.paActions and
            (p.access.isNone or p.access.get.methods.isNone or p.access.listsEvaluate):
          return false
  for r in ca.policy.rules:
    if r.kind == rkAllow and r.subject.matches(callerFacts):
      for p in r.allow:
        if p.patternNamesEvaluate and PaActionKind.Call in p.paActions:
          return true
  for gid in ca.grants.ids:
    let e = ca.grants.byId.getOrDefault(gid)
    if e.grant.target != caller or e.grant.status(now) != GrantStatusKind.Active:
      continue
    for s in e.grant.scopes:
      if s.namesEvaluate and s.pa.hasAction(PaActionKind.Call):
        return true
  false

proc ownTargets(ca: Ca, caller: Address, scopes: openArray[Scope]): bool =
  ## [G379, an interim on TF-61] A module caller's scopes name no instance and
  ## no provider but its own, so its answers tell it nothing of other
  ## instances. Instance ids are compared before any lookup: an unknown
  ## instance and another module's take one path. A provider is the caller's
  ## own when the instance backing it is; an unknown provider answers as
  ## another module's. An execution scope names the caller's own instance.
  ## The `modules` and `routes` selectors are not resolved (`resolveScopes`),
  ## so they stay as they are.
  let own = caller.module_instance_id
  template ownProvider(p: ProviderAddress): bool =
    let b = ca.view.backing(p.provider)
    b.kind == flFound and b.instance == own

  for s in scopes:
    case s.kind
    of skProvider:
      if s.pa.providers.isSome:
        for p in s.pa.providers.get:
          if not ownProvider(p):
            return false
    of skControl:
      if s.rc.instances.isSome:
        for i in s.rc.instances.get:
          if i != own:
            return false
      if s.rc.providers.isSome:
        for p in s.rc.providers.get:
          if not ownProvider(p):
            return false
    of skExecution:
      if s.me.instance.isNone or s.me.instance.get != own:
        return false
    else:
      discard
  true

proc noteGrouped(ca: var Ca, op: Scope) =
  ## `op`, the operation of a request (it has one), is allowed (`Ca.grouped`).
  if op.kind != skExecution or op.me.host_groups.get(newSeq[string]()).len == 0 or
      ca.grouped.isNone:
    return
  if op.me.instance.isSome:
    let x: GroupedExecution = (op.me.instance.get, op.me.host_groups.get)
    if x in ca.grouped.get:
      return
    if ca.grouped.get.len < ca.limits.groupedExecutions:
      ca.grouped.get.incl(x)
      return
  ca.grouped = Opt.none(HashSet[GroupedExecution])

proc doEvaluate(
    ca: var Ca, caller: CallerInfo, req: EvaluateRequest
): EvaluateResponse =
  let now = ca.now
  case caller.kind
  of ckSystem:
    discard
  of ckModule:
    # [SPEC CA §2, l.1421; G378] An ordinary consumer evaluates only for itself
    # (never for an admission_reference or another instance), never with
    # `execution_renewal` (the Runtime's, RUNTIME §9), and only under a rule or
    # grant naming `evaluate`. Not audited: refused before evaluation begins.
    if not req.consumer.isModule or req.consumer.asModule != caller.address or
        req.execution_renewal.isSome:
      return evaluateError(CaCode.Not_authorised)
    ca.refreshFacts()
    let own = ca.lookupAddress(caller.address)
    if own.kind == flUnavailable:
      return evaluateError(CaCode.Authority_unavailable)
    if own.kind != flFound or
        not ca.mayEvaluate(caller.address, snapshot(own.instance, own.facts), now):
      return evaluateError(CaCode.Not_authorised)
  of ckNone:
    return evaluateError(CaCode.Not_authorised)
  if ofAdmission(req.consumer, req.scopes):
    ca.writeAdmissions()
    if ca.strangersFull:
      # [SPEC CA l.1301; G1526] Refused before evaluation begins, by a limit of the queue:
      # an admission failure, which has no record.
      return evaluateError(CaCode.Authority_unavailable)
  var validated = false
  var subject = Opt.none(FactsSnapshot)

  template fail(failed: CaCode): untyped =
    var failScopes = Opt.none(seq[Scope])
    if validated and failed in {CaCode.Authority_unavailable, CaCode.Internal_error}:
      failScopes = Opt.some(req.scopes)
    # [SPEC CA l.1211-1212; G376] Attempted always; absent only past the
    # backlog bound, which storage failure fills. Never changes the answer.
    ca.recordBehind(
      auditOf(
        LogosNSCapabilityAuthorityAuditRecordAREvaluateFailureMap(
          timestamp: now,
          consumer: req.consumer,
          error: errorCode(failed),
          scopes: failScopes,
        )
      ),
      (if subject.isSome: subject else: ca.subjectOf(req.consumer)),
      bounded = true,
    )
    return evaluateError(failed)

  let form = validateScopes(
    req.scopes,
    ca.runtimeId,
    ca.limits.maxScopes,
    evaluating = true,
    ca.profile,
    ca.cfg.enrolled,
  )
  if form.isErr:
    fail(form.error.code)
  var op = req.scopes[0]
  for s in req.scopes:
    if s.kind != skPermission:
      op = s
  # [SPEC CA §3.6; PLAN-C1] admission_scope requires admission_reference consumer
  # with target_runtime == owning Runtime (through Runtime's system-service binding).
  if op.kind == skAdmission:
    if not req.consumer.isAdmission or
        req.consumer.asAdmission.target_runtime != ca.runtimeId or
        req.consumer.asAdmission.admission_id.len != 32:
      fail(CaCode.Invalid_request)
  # [SPEC CA §3.7; PLAN-C1] When an evaluation covers only remote_use_scope,
  # its request and decision MUST omit `commitment`.
  let remoteUseOnly = req.scopes.len == 1 and op.kind == skRemoteUse
  if remoteUseOnly and req.commitment.isSome:
    fail(CaCode.Invalid_request)
  validated = true
  ca.refreshFacts()
  # [G376] No decision while the backlog is full or a write of audit state is
  # failing: its record could not be acknowledged, or would only add to what
  # a crash loses.
  if not ca.view.available or ca.sinkLost or ca.auditFailing or ca.backlogFull:
    fail(CaCode.Authority_unavailable)
  # [G415; CA §2] Resolve local, forwarded, or admission consumer.
  let cf = ca.knownConsumer(req.consumer)
  if cf.kind != flFound:
    fail(cf.failure)
  let consumerFacts = cf.facts
  subject = Opt.some(consumerFacts)
  # [G379] A module's scopes are checked against its own ids first, so an
  # unresolved target and another module's answer alike. The failure record
  # carries no scopes.
  if caller.kind == ckModule and not ca.ownTargets(caller.address, req.scopes):
    fail(CaCode.Invalid_request)
  if ca.resolveScopes(req.scopes).isErr:
    fail(CaCode.Invalid_request)
  if op.kind == skProvider and op.pa.actions[0].kind == PaActionKind.Publish_event:
    # [SPEC CA l.245; CAP-0288] The publisher is the consumer.
    let b = ca.view.backing(op.pa.providers.get[0].provider)
    if req.consumer.isAdmission or b.kind != flFound or b.instance != cf.facts.instance:
      fail(CaCode.Invalid_request)
  let id = ca.newDecisionId().valueOr:
    fail(CaCode.Authority_unavailable)

  var d = Decision(
    decision_id: id,
    policy_revision: ca.revision,
    consumer: req.consumer,
    requested_scopes: req.scopes,
    issued_at: now,
  )

  template deny(denied: DenialKind): untyped =
    d.result = LogosNSCapabilityAuthorityDecisionResult(
      kind: LogosNSCapabilityAuthorityDecisionResultKind.Deny
    )
    d.denial = Opt.some(denialValue(denied))
    # [SPEC CA l.1207, l.1214; G376] No decision before its record is
    # acknowledged.
    if not ca.recordBehind(
      auditOf(
        LogosNSCapabilityAuthorityAuditRecordAREvaluateDenyMap(
          timestamp: now,
          consumer: req.consumer,
          decision_id: id,
          scopes: req.scopes,
          denial: d.denial.get,
        )
      ),
      subject,
      bounded = true,
    ):
      fail(CaCode.Authority_unavailable)
    return evaluateDecision(d)

  template allow(
      allowGrant: Opt[string],
      allowUntil: uint64,
      allowCommitment: Opt[CommitmentRequirements],
  ): untyped =
    d.result = LogosNSCapabilityAuthorityDecisionResult(
      kind: LogosNSCapabilityAuthorityDecisionResultKind.Allow
    )
    d.allowed_scopes = Opt.some(req.scopes)
    d.valid_until = Opt.some(allowUntil)
    if allowGrant.isSome:
      d.grant_ids = Opt.some(@[allowGrant.get])
    d.commitment = allowCommitment
    ca.noteGrouped(op)
    if not ca.recordBehind(
      auditOf(
        LogosNSCapabilityAuthorityAuditRecordAREvaluateAllowMap(
          timestamp: now, consumer: req.consumer, decision_id: id, scopes: req.scopes
        )
      ),
      subject,
      bounded = true,
    ):
      fail(CaCode.Authority_unavailable)
    return evaluateDecision(d)

  # [SPEC CA l.783-794; G377] The first applicable denial in the order of the
  # table. 1: explicit denials (l.783-784). Deny overrides allow and every
  # grant; among the deny rules that match, `consumer-denied` comes before
  # `target-denied` (l.794), not the first rule found.
  var explicit = Opt.none(DenialKind)
  for r in ca.policy.rules:
    if r.kind != rkDeny or not r.subject.matches(consumerFacts):
      continue
    for s in req.scopes:
      if r.deny.containsAny(s, ca.view, ca.profile, ca.runtimeId, deny = true):
        if r.code == DenialKind.Consumer_denied:
          deny(DenialKind.Consumer_denied)
        explicit = Opt.some(r.code)
  if explicit.isSome:
    deny(explicit.get)
  # [SPEC CA l.109; CAP-0278; G727] A deny rule that names signers could match
  # once a missing signer is known: no decision without that fact.
  for r in ca.policy.rules:
    if r.kind != rkDeny or not r.subject.matches(consumerFacts, possible = true):
      continue
    for s in req.scopes:
      if r.deny.containsAny(
        s, ca.view, ca.profile, ca.runtimeId, deny = true, possible = true
      ):
        fail(CaCode.Authority_unavailable)
  # [G207, amended by I93] Allow when one rule, or one active grant, contains
  # every requested scope. Permission scopes name no target (CA l.212-216):
  # they are tied to the start only by standing beside its scope in one rule
  # or grant (l.481). No rule or grant contains a restricted operation
  # (l.1423): it goes on to the codes of steps 5 and 6. A call of `evaluate`
  # is contained only by one naming it (G378).
  let restricted = op.isRestrictedOperation
  var byRule = false
  var commitment = req.commitment
  var admTtl = Opt.none(uint64)
  for r in ca.policy.rules:
    if not restricted and r.kind == rkAllow and r.subject.matches(consumerFacts) and
        r.allow.allowContainsEach(req.scopes, ca.view, ca.profile, ca.runtimeId):
      byRule = true
      if not remoteUseOnly:
        commitment = union(commitment, r.commitment)
      if op.kind == skAdmission:
        for pat in r.allow:
          if pat.kind == pkAdmission and
              pat.patternContains(op, ca.view, ca.profile, ca.runtimeId):
            let ttl = pat.admValidityMs.get(ca.policy.validityMs)
            if admTtl.isNone or ttl > admTtl.get:
              admTtl = Opt.some(ttl)
  if byRule:
    let ttl =
      if remoteUseOnly:
        ca.policy.remoteUseValidityMs
      elif op.kind == skAdmission:
        admTtl.get(ca.policy.validityMs)
      else:
        ca.policy.validityMs
    let finalCommit =
      if remoteUseOnly:
        Opt.none(CommitmentRequirements)
      else:
        commitment
    allow(Opt.none(string), now + ttl, finalCommit)
  # [SPEC CA l.1436-1437] A grant whose target is the consumer (never for admission).
  var best = Opt.none(string)
  var revoked, expired = false
  if req.consumer.isModule and not restricted:
    let consumerAddr = req.consumer.asModule
    for gid in ca.grants.ids:
      let e = ca.grants.byId.getOrDefault(gid)
      if e.grant.target != consumerAddr:
        continue
      if not grantCoversEach(e.grant.scopes, req.scopes, ca.runtimeId, ca.profile):
        continue
      case e.grant.status(now)
      of GrantStatusKind.Revoked:
        revoked = true
      of GrantStatusKind.Expired:
        expired = true
      of GrantStatusKind.Active:
        if best.isNone:
          best = Opt.some(gid)
        else:
          let b = ca.grants.byId.getOrDefault(best.get).grant.expires_at
          let x = e.grant.expires_at
          # no expiry first, else the latest; ids ascend, so ties keep the lower
          if b.isSome and (x.isNone or x.get > b.get):
            best = Opt.some(gid)
  if best.isSome:
    let g = ca.grants.byId.getOrDefault(best.get).grant
    var until =
      now + (if remoteUseOnly: ca.policy.remoteUseValidityMs else: ca.policy.validityMs)
    if g.expires_at.isSome:
      until = min(until, g.expires_at.get)
    let finalCommit =
      if remoteUseOnly:
        Opt.none(CommitmentRequirements)
      else:
        union(commitment, g.commitment)
    allow(best, until, finalCommit)
  # [SPEC CA l.109; CAP-0278; G727] Nor is the request denied while an allow
  # rule could contain it once a missing signer is known.
  for r in ca.policy.rules:
    if not restricted and r.kind == rkAllow and
        r.subject.matches(consumerFacts, possible = true) and
        r.allow.allowContainsEach(
          req.scopes, ca.view, ca.profile, ca.runtimeId, possible = true
        ):
      fail(CaCode.Authority_unavailable)
  # 2 and 3: a lapsed grant that alone contains the whole request (l.785-786
  # under G207: "together with" has no case while one holder must allow;
  # TL-04). A revoked one comes first.
  if revoked:
    deny(DenialKind.Grant_revoked)
  if expired:
    deny(DenialKind.Grant_expired)
  # 4: `approval-required` is never produced (no approval step). 5: active
  # policy covers the action of a requested scope (l.788, l.792-793).
  if ca.coversAnAction(consumerFacts, req.consumer, req.scopes, now):
    deny(DenialKind.Scope_denied)
  # 6.
  deny(DenialKind.Not_granted)

# issue_grant (§6) -------------------------------------------------------------------

proc makeRoom(ca: var Ca): bool =
  ## [§2.9] At most `maxGrants`: the oldest terminal grant goes, document and
  ## all. False when every retained grant is active.
  let now = ca.now
  while ca.grants.len >= ca.limits.maxGrants:
    let victim = ca.grants.oldestTerminal(now).valueOr:
      return false
    ca.handGrantRemoval(victim)
    ca.pendingGrants.excl victim
    ca.grants.remove(victim)
  true

proc commitIssue(
    ca: var Ca,
    issuer: LogosNSCapabilityAuthorityGrantIssuer,
    consumer: Opt[Address],
    target: Address,
    targetFacts: FactsSnapshot,
    scopes: seq[Scope],
    expiresAt: Opt[uint64],
    commitment: Opt[CommitmentRequirements],
    subject: Opt[FactsSnapshot],
): Result[Grant, CaCode] =
  ## Ids, capacity, the durable document, the expiry re-check, then the effect
  ## and the event.
  let now = ca.now
  let gid = ca.ids.nextId('g').valueOr:
    return err(CaCode.Authority_unavailable)
  if gid in ca.grants:
    return err(CaCode.Authority_unavailable)
  if not ca.makeRoom():
    return err(CaCode.Authority_unavailable)
  let g = Grant(
    grant_id: gid,
    issuer: issuer,
    target: target,
    scopes: scopes,
    issued_at: now,
    expires_at: expiresAt,
    status: statusValue(GrantStatusKind.Active),
    commitment: commitment,
  )
  let rec = ca.newRecord(
    auditOf(
      LogosNSCapabilityAuthorityAuditRecordARIssueGrantSuccessMap(
        timestamp: now,
        consumer: consumer,
        target: target,
        grant_id: gid,
        scopes: scopes,
      )
    ),
    subject,
  ).valueOr:
    return err(CaCode.Internal_error)
  let e = GrantEntry(grant: g, targetFacts: targetFacts, records: @[rec])
  if not ca.awaitGrant(e):
    return err(CaCode.Authority_unavailable)
  if expiresAt.isSome and ca.now >= expiresAt.get:
    # [SPEC CA l.714; §0.1 D7] It expired while it was written.
    ca.handGrantRemoval(gid)
    return err(CaCode.Invalid_request)
  ca.grants.put(e)
  ca.emit(AuthorityEvent(kind: aeGrantChanged, grant: g))
  ok(g)

proc issuePermits(
    ca: Ca,
    r: Rule,
    callerFacts: FactsSnapshot,
    req: IssueGrantRequest,
    targetFacts: FactsSnapshot,
    now: uint64,
    possible = false,
): bool =
  ## Whether the rule `r` lets the caller, `req.consumer`, issue what `req` asks; with
  ## `possible`, whether it could once a missing signer is known (G727).
  if r.kind != rkIssue or not r.subject.matches(callerFacts, possible):
    return false
  if not r.issueTargets.targetMatches(
    req.consumer, req.target, targetFacts, Opt.none(Address), possible = possible
  ):
    return false
  for s in req.scopes:
    if s.namesRestricted or
        not r.issue.allowContains(s, ca.view, ca.profile, ca.runtimeId, possible):
      return false
  r.maxValidityMs.isNone or
    (req.expires_at.isSome and req.expires_at.get - now <= r.maxValidityMs.get)

proc doIssue(
    ca: var Ca, caller: CallerInfo, req: IssueGrantRequest
): IssueGrantResponse =
  if caller.kind != ckModule or req.consumer != caller.address:
    return issueError(CaCode.Not_authorised)
  let now = ca.now
  var validated = false
  var subject = Opt.none(FactsSnapshot)

  template fail(failed: CaCode): untyped =
    var failScopes = Opt.none(seq[Scope])
    if validated and failed in {CaCode.Authority_unavailable, CaCode.Internal_error}:
      failScopes = Opt.some(req.scopes)
    ca.recordBehind(
      auditOf(
        LogosNSCapabilityAuthorityAuditRecordARIssueGrantFailureMap(
          timestamp: now,
          consumer: req.consumer,
          target: req.target,
          error: errorCode(failed),
          scopes: failScopes,
        )
      ),
      (if subject.isSome: subject else: ca.subjectOf(req.consumer)),
    )
    return issueError(failed)

  template deny(denied: DenialKind): untyped =
    ca.recordBehind(
      auditOf(
        LogosNSCapabilityAuthorityAuditRecordARIssueGrantDenyMap(
          timestamp: now,
          consumer: req.consumer,
          target: req.target,
          scopes: req.scopes,
          denial: denialValue(denied),
        )
      ),
      subject,
    )
    return issueDenial(denied)

  let form = validateScopes(
    req.scopes,
    ca.runtimeId,
    ca.limits.maxScopes,
    evaluating = false,
    ca.profile,
    ca.cfg.enrolled,
  )
  if form.isErr and form.error.code == CaCode.Invalid_request:
    fail(CaCode.Invalid_request)
  if req.expires_at.isSome and req.expires_at.get <= now:
    fail(CaCode.Invalid_request) # [SPEC CA l.714]
  if form.isErr:
    fail(form.error.code)
  validated = true
  ca.refreshFacts()
  if not ca.view.available or ca.sinkLost or not ca.writable:
    fail(CaCode.Authority_unavailable)
  if ca.grants.len >= ca.limits.maxGrants and ca.grants.oldestTerminal(now).isNone:
    fail(CaCode.Authority_unavailable)
  let cf = ca.lookupAddress(req.consumer)
  if cf.kind != flFound:
    fail(
      if cf.kind == flUnavailable:
        CaCode.Authority_unavailable
      else:
        CaCode.Invalid_request
    )
  let callerFacts = snapshot(cf.instance, cf.facts)
  subject = Opt.some(callerFacts)
  # [§0.1 U3] The issuer check comes before any target is resolved. [G377;
  # SPEC CA l.789] No issue rule for the caller covers any action.
  if not ca.policy.hasIssuer(callerFacts):
    deny(DenialKind.Not_granted)
  # [SPEC CA l.76-78; G415] A target on an actively enrolled Runtime resolves
  # without checking that its instance exists; on any other Runtime it does
  # not resolve (`invalid-request`). The grant supports authority only for a
  # consumer accepted under the forwarding rules (l.78): the Runtime asks
  # about a forwarded consumer only once it accepted it.
  let tf = ca.known(req.target)
  if tf.kind != flFound:
    fail(tf.failure)
  let targetFacts = tf.facts
  if ca.resolveScopes(req.scopes).isErr:
    fail(CaCode.Invalid_request)
  # [G377; SPEC CA l.1423] No issue rule contains a restricted operation: it is
  # mapped like any other scope below. A scope naming `evaluate` is contained
  # only by a pattern naming it (G378).
  var granted = false
  for r in ca.policy.rules:
    if ca.issuePermits(r, callerFacts, req, targetFacts, now):
      granted = true
      break
  if not granted:
    # [SPEC CA l.109; CAP-0278; G727] as `doEvaluate`
    for r in ca.policy.rules:
      if ca.issuePermits(r, callerFacts, req, targetFacts, now, possible = true):
        fail(CaCode.Authority_unavailable)
    # [G377, under UF-53; SPEC CA l.788-789, l.792] An issue rule for the
    # caller covers a requested action, whatever its targets: scope-denied
    # (another target, a method, a constraint or `max_validity_ms` exceeds it).
    deny(
      if ca.policy.issueCoversAction(callerFacts, req.scopes, ca.runtimeId):
        DenialKind.Scope_denied
      else:
        DenialKind.Not_granted
    )
  let issuer = LogosNSCapabilityAuthorityGrantIssuer(
    kind: LogosNSCapabilityAuthorityGrantIssuerKind.Module,
    arm_Module: LogosNSCapabilityAuthorityGrantIssuerARModuleMap(module: caller.address),
  )
  let g = ca.commitIssue(
    issuer,
    Opt.some(req.consumer),
    req.target,
    targetFacts,
    req.scopes,
    req.expires_at,
    req.commitment,
    subject,
  ).valueOr:
    fail(error)
  issueGrantValue(g)

proc doIssueProtected(
    ca: var Ca,
    source: string,
    target: Address,
    scopes: seq[Scope],
    expiresAt: Opt[uint64],
    commitment: Opt[CommitmentRequirements],
): Result[Grant, CaError] =
  ## [SPEC CA l.688, l.1192] Issuance by the protected policy path: no
  ## consumer, no rule. Its failures name no consumer, so only its success is
  ## audited.
  let now = ca.now
  if not validSource(source):
    return err(caError(CaCode.Invalid_request, "source"))
  ?validateScopes(
    scopes,
    ca.runtimeId,
    ca.limits.maxScopes,
    evaluating = false,
    ca.profile,
    ca.cfg.enrolled,
  )
  if expiresAt.isSome and expiresAt.get <= now:
    return err(caError(CaCode.Invalid_request, "expires_at"))
  ca.refreshFacts()
  if not ca.view.available or ca.sinkLost or not ca.writable:
    return err(caError(CaCode.Authority_unavailable))
  let tf = ca.known(target)
  if tf.kind != flFound:
    return err(caError(tf.failure))
  ?ca.resolveScopes(scopes)
  for s in scopes:
    if s.namesRestricted:
      return err(caError(CaCode.Invalid_request, "restricted"))
  let targetFacts = tf.facts
  let issuer = LogosNSCapabilityAuthorityGrantIssuer(
    kind: LogosNSCapabilityAuthorityGrantIssuerKind.Protected_policy,
    arm_Protected_policy:
      LogosNSCapabilityAuthorityGrantIssuerARProtectedPolicyMap(source: source),
  )
  ca
    .commitIssue(
      issuer,
      Opt.none(Address),
      target,
      targetFacts,
      scopes,
      expiresAt,
      commitment,
      Opt.some(targetFacts),
    )
    .mapErr(
      proc(c: CaCode): CaError =
        caError(c)
    )

# revoke_grant (§6) ------------------------------------------------------------------

proc revokeEntry(
    ca: var Ca,
    gid: string,
    consumer: Opt[Address],
    reason: Opt[string],
    subject: Opt[FactsSnapshot],
): Result[Grant, CaCode] =
  ## The state step of a visible, revocable grant.
  let now = ca.now
  var e = ca.grants.byId.getOrDefault(gid)
  case e.grant.status(now)
  of GrantStatusKind.Expired:
    return err(CaCode.Grant_not_active) # [SPEC CA l.737]
  of GrantStatusKind.Revoked:
    # [SPEC CA l.736, l.811; G206] Idempotent: the current record, and no
    # second grant-revocation audit record.
    return ok(e.grant.current(now))
  of GrantStatusKind.Active:
    if not ca.writable:
      return err(CaCode.Authority_unavailable)
    var next = e
    next.grant.status = statusValue(GrantStatusKind.Revoked)
    next.grant.revoked_at = Opt.some(now)
    next.grant.revocation_reason = reason
    let rec = ca.newRecord(
      auditOf(
        LogosNSCapabilityAuthorityAuditRecordARRevokeGrantSuccessMap(
          timestamp: now, consumer: consumer, target: e.grant.target, grant_id: gid
        )
      ),
      subject,
    ).valueOr:
      return err(CaCode.Internal_error)
    next.records.add rec
    if not ca.awaitGrant(next):
      return err(CaCode.Authority_unavailable)
    ca.grants.put(next)
    ca.emit(AuthorityEvent(kind: aeGrantChanged, grant: next.grant))
    ok(next.grant)

proc doRevoke(
    ca: var Ca, caller: CallerInfo, req: RevokeGrantRequest
): RevokeGrantResponse =
  if caller.kind != ckModule or req.consumer != caller.address:
    return revokeError(CaCode.Not_authorised)
  let now = ca.now
  var subject = Opt.none(FactsSnapshot)
  var failTarget = Opt.none(Address)

  template fail(failed: CaCode): untyped =
    ca.recordBehind(
      auditOf(
        LogosNSCapabilityAuthorityAuditRecordARRevokeGrantFailureMap(
          timestamp: now,
          consumer: req.consumer,
          target: failTarget,
          grant_id: req.grant_id,
          error: errorCode(failed),
        )
      ),
      (if subject.isSome: subject else: ca.subjectOf(req.consumer)),
    )
    return revokeError(failed)

  ca.refreshFacts()
  if not ca.view.available:
    fail(CaCode.Authority_unavailable)
  let cf = ca.lookupAddress(req.consumer)
  if cf.kind != flFound:
    # A retired caller cannot act; nothing to record about it.
    return revokeError(
      if cf.kind == flUnavailable:
        CaCode.Authority_unavailable
      else:
        CaCode.Not_authorised
    )
  let callerFacts = snapshot(cf.instance, cf.facts)
  subject = Opt.some(callerFacts)
  if req.grant_id notin ca.grants:
    fail(CaCode.Grant_not_found)
  let e = ca.grants.byId.getOrDefault(req.grant_id)
  let issuer = e.grant.issuerModule
  if not ca.policy.canSeeGrant(
    caller.address, callerFacts, e.grant.target, e.targetFacts, issuer
  ):
    fail(CaCode.Grant_not_found) # [SPEC CA l.1435] hidden reads as unknown
  failTarget = Opt.some(e.grant.target)
  if not ca.policy.canRevoke(
    caller.address, callerFacts, e.grant.target, e.targetFacts, issuer
  ):
    fail(CaCode.Not_authorised)
  let g = ca.revokeEntry(req.grant_id, Opt.some(req.consumer), req.reason, subject).valueOr:
    fail(error)
  revokeGrantValue(g)

proc doRevokeProtected(
    ca: var Ca, source, gid: string, reason: Opt[string]
): Result[Grant, CaError] =
  if not validSource(source):
    return err(caError(CaCode.Invalid_request, "source"))
  if gid notin ca.grants:
    return err(caError(CaCode.Grant_not_found))
  let e = ca.grants.byId.getOrDefault(gid)
  ca.revokeEntry(gid, Opt.none(Address), reason, Opt.some(e.targetFacts)).mapErr(
    proc(c: CaCode): CaError =
      caError(c)
  )

# get_grant, list_grants (§6, G51) ---------------------------------------------------

proc readerFacts(
    ca: var Ca, caller: CallerInfo, consumer: Address
): Result[FactsSnapshot, CaCode] =
  ## The caller checks and availability of the read methods.
  if caller.kind != ckModule or consumer != caller.address:
    return err(CaCode.Not_authorised)
  ca.refreshFacts()
  let cf = ca.lookupAddress(consumer)
  case cf.kind
  of flUnavailable:
    err(CaCode.Authority_unavailable)
  of flUnknown:
    err(CaCode.Not_authorised)
  of flFound:
    ok(snapshot(cf.instance, cf.facts))

proc visible(ca: Ca, caller: Address, callerFacts: FactsSnapshot, e: GrantEntry): bool =
  ca.policy.canSeeGrant(
    caller, callerFacts, e.grant.target, e.targetFacts, e.grant.issuerModule
  )

# Watches ----------------------------------------------------------------------------

proc offer(w: Watch, payload: seq[byte]) =
  ## [CAP-0382] Never blocks the CA thread: a change that does not fit marks
  ## the watch overflowed, and its body ends it (CAP-0383).
  if not w.overflow.load(moAcquire):
    var sent = false
    try:
      sent = w.ch.trySend(payload)
    except Exception:
      sent = false
    if not sent:
      w.overflow.store(true, moRelease)
  w.bell.ring()

proc serveWatchers(ca: var Ca, ev: AuthorityEvent) {.gcsafe.} =
  ## [SPEC CA §8.1; CAP-0372 to CAP-0374, CAP-0377 to CAP-0379] Each change, on
  ## the CA thread inside its transition, to every watch whose consumer may see
  ## it under the current policy and facts. One payload, encoded once, goes to
  ## all of them: equivalent watches get identical bytes and no watch id
  ## (CAP-0370, CAP-0371). A consumer the facts no longer know gets nothing.
  if ca.watches.len == 0:
    return
  ca.refreshFacts()
  case ev.kind
  of aeGrantChanged:
    if ev.grant.grant_id notin ca.grants:
      return
    let e = ca.grants.byId.getOrDefault(ev.grant.grant_id)
    let payload = encode(
      LogosNSCapabilityAuthorityObservedChangeEvent(
        kind: LogosNSCapabilityAuthorityObservedChangeEventKind.Map_grant,
        arm_Map_grant:
          LogosNSCapabilityAuthorityObservedChangeEventARMapGrantMap(grant: ev.grant),
      )
    ).valueOr:
      return
    for x in ca.watches:
      let f = ca.lookupAddress(x.consumer)
      if f.kind == flFound and ca.visible(x.consumer, snapshot(f.instance, f.facts), e):
        x.w.offer(payload)
  of aePolicyChanged:
    # [CAP-0379; l.867] Only to `policy_changes` inspectors, and never with
    # `affected_executions`.
    let payload = encode(
      LogosNSCapabilityAuthorityObservedChangeEvent(
        kind:
          LogosNSCapabilityAuthorityObservedChangeEventKind.Map_changed_at_policy_revision_previous_policy_revision,
        arm_Map_changed_at_policy_revision_previous_policy_revision: LogosNSCapabilityAuthorityObservedChangeEventARMapChangedAtPolicyRevisionPreviousPolicyRevisionMap(
          changed_at: ev.policy.changed_at,
          previous_policy_revision: ev.policy.previous_policy_revision,
          policy_revision: ev.policy.policy_revision,
        ),
      )
    ).valueOr:
      return
    for x in ca.watches:
      let f = ca.lookupAddress(x.consumer)
      if f.kind == flFound and
          ca.policy.inspectsPolicyChanges(snapshot(f.instance, f.facts)):
        x.w.offer(payload)

proc doWatch(ca: var Ca, caller: CallerInfo, consumer: Address): Result[Watch, CaCode] =
  ## [SPEC CA §8.1] A module caller watching as itself (CAP-0364), within
  ## 64 watches and 8 per consumer [IMPL] (CAP-0380, CAP-0383). Not audited:
  ## a watch changes nothing.
  discard ?ca.readerFacts(caller, consumer)
  var mine = 0
  for x in ca.watches:
    if x.consumer == consumer:
      inc mine
  if ca.watches.len >= ca.limits.maxWatches or mine >= ca.limits.watchesPerConsumer:
    return err(CaCode.Authority_unavailable)
  let w = createShared(WatchShared)
  w.ch.open(ca.limits.watchQueue)
  w.bell = newBell()
  ca.watches.add WatchEntry(w: w, consumer: consumer)
  ca.sh.watching.store(ca.watches.len, moRelease)
  ok(w)

proc doUnwatch(ca: var Ca, w: Watch) =
  for i in 0 ..< ca.watches.len:
    if ca.watches[i].w == w:
      ca.watches.delete(i)
      break
  ca.sh.watching.store(ca.watches.len, moRelease)

proc endWatches(ca: var Ca) =
  ## At close: every watch body returns `{}`. The CA thread lets go of each
  ## watch when it sets `ended`, after its last ring.
  for x in ca.watches:
    x.w.bell.ring()
    x.w.ended.store(true, moRelease)
  ca.watches.setLen(0)
  ca.sh.watching.store(0, moRelease)

proc doGet(ca: var Ca, caller: CallerInfo, req: GetGrantRequest): GetGrantResponse =
  let cf = ca.readerFacts(caller, req.consumer).valueOr:
    return getError(error)
  let now = ca.now
  if req.grant_id notin ca.grants:
    return getError(CaCode.Grant_not_found)
  let e = ca.grants.byId.getOrDefault(req.grant_id)
  if not ca.visible(caller.address, cf, e):
    return getError(CaCode.Grant_not_found)
  getGrantValue(e.grant.current(now))

proc doList(
    ca: var Ca, caller: CallerInfo, req: ListGrantsRequest
): ListGrantsResponse =
  if caller.kind != ckModule or req.consumer != caller.address:
    return listError(CaCode.Not_authorised)
  let now = ca.now
  let limit = int(req.limit.get(uint16(ca.limits.listDefault)))
  if limit < 1 or limit > ca.limits.listMax:
    return listError(CaCode.Invalid_request)
  var status = Opt.none(GrantStatusKind)
  if req.status.isSome:
    status = Opt.some(req.status.get.kind)
  let q = CursorQuery(
    consumer: req.consumer, target: req.target, status: status, limit: uint64(limit)
  )
  var start = 0
  if req.cursor.isSome:
    let c = readCursor(ca.cursorKey, q, req.cursor.get, now, ca.limits.cursorLifetimeMs).valueOr:
      return listError(CaCode.Invalid_request)
    start = ca.grants.firstAfter(c.lastId)
  let cf = ca.readerFacts(caller, req.consumer).valueOr:
    return listError(error)
  var listed: seq[Grant]
  var budget = 0
  var more = false
  for i in start ..< ca.grants.ids.len:
    let e = ca.grants.byId.getOrDefault(ca.grants.ids[i])
    if req.target.isSome and e.grant.target != req.target.get:
      continue
    if status.isSome and e.grant.status(now) != status.get:
      continue
    if not ca.visible(caller.address, cf, e):
      continue
    let g = e.grant.current(now)
    let size = encode(g).get(@[]).len
    if listed.len >= limit or
        (listed.len > 0 and budget + size > ca.limits.responseBudget):
      more = true
      break
    listed.add g
    budget += size
  var r = LogosNSCapabilityAuthorityListGrantsResponseARMapGrantsMap(grants: listed)
  if more:
    r.next_cursor = Opt.some(
      makeCursor(
        ca.cursorKey, q, CursorState(lastId: listed[^1].grant_id, issuedMs: now)
      )
    )
  ListGrantsResponse(
    kind: LogosNSCapabilityAuthorityListGrantsResponseKind.Map_grants, arm_Map_grants: r
  )

# query_audit (§9, G51, G52) ---------------------------------------------------------

proc doQuery(
    ca: var Ca, caller: CallerInfo, req: QueryAuditRequest
): QueryAuditResponse =
  if caller.kind != ckModule or req.consumer != caller.address:
    return queryError(CaCode.Not_authorised)
  if req.since.isSome and req.until.isSome and req.since.get > req.until.get:
    return queryError(CaCode.Invalid_request) # [SPEC CA l.1162]
  let cf = ca.readerFacts(caller, req.consumer).valueOr:
    return queryError(error)
  let q = AuditQuery(
    recordConsumer: req.record_consumer,
    target: req.target,
    decisionId: req.decision_id,
    grantId: req.grant_id,
    since: req.since,
    until: req.until,
  )
  var found: seq[StoredRecord]
  proc consider(ca: Ca, r: StoredRecord, found: var seq[StoredRecord]) =
    if not q.selects(r.record):
      return
    var issued = false
    let gid = r.record.grantId
    if gid.isSome and gid.get in ca.grants:
      let im = ca.grants.byId.getOrDefault(gid.get).grant.issuerModule
      issued = im.isSome and im.get == caller.address
    if ca.policy.canSeeRecord(
      caller.address,
      cf,
      r.subject,
      r.record.consumer,
      r.record.target,
      issued,
      r.record.kind == AuditKind.Policy_change_success,
    ):
      found.add r

  for s in ca.log.segments:
    for r in s.records:
      ca.consider(r, found)
  for s in ca.admissionLog.segments:
    for r in s.records:
      ca.consider(r, found)
  for _, e in ca.grants.byId:
    for r in e.records:
      ca.consider(r, found)
  for r in ca.policyRecords:
    ca.consider(r, found)
  found.newestFirst()
  var records: seq[AuditRecord]
  var budget = 0
  for r in found:
    if records.len >= ca.limits.queryMax or
        (records.len > 0 and budget + r.size > ca.limits.responseBudget):
      break
    records.add r.record
    budget += r.size
  QueryAuditResponse(
    kind: LogosNSCapabilityAuthorityQueryAuditResponseKind.Map_records,
    arm_Map_records:
      LogosNSCapabilityAuthorityQueryAuditResponseARMapRecordsMap(records: records),
  )

# Policy replacement (§2.5) ----------------------------------------------------------

proc addPolicyRecord(ca: var Ca, at: uint64): Result[void, string] =
  let r = ?ca.newRecord(
    auditOf(
      LogosNSCapabilityAuthorityAuditRecordARPolicyChangeSuccessMap(timestamp: at)
    ),
    Opt.none(FactsSnapshot),
  )
  ca.policyRecords.add r
  while ca.policyRecords.len > ca.limits.policyRecords:
    ca.policyRecords.delete(0)
  ok()

type
  ExecPatProj = object
    execTargets: Subject
    meActions: set[MeActionKind]
    modes: Opt[set[ExecModeKind]]
    placements: Opt[set[PlacementKind]]
    hostGroups: Opt[seq[string]]

  PermPatProj = object
    permission: string
    constraints: Opt[seq[byte]]

  ExecProjRule = object
    ## [SPEC CA §8 l.945-960; RDC-F1] Canonical execution-relevant projection of
    ## one `rkAllow` or `rkDeny` rule.
    kind: RuleKind
    subject: Subject
    commitment: Opt[CommitmentRequirements]
    code: DenialKind
    moduleExecPatterns: seq[ExecPatProj]
    permPatterns: seq[PermPatProj]

proc projectExecRules(p: Policy): seq[ExecProjRule] =
  for r in p.rules:
    case r.kind
    of rkAllow:
      var execs: seq[ExecPatProj]
      var perms: seq[PermPatProj]
      for pat in r.allow:
        if pat.kind == pkExecution:
          execs.add(
            ExecPatProj(
              execTargets: pat.execTargets,
              meActions: pat.meActions,
              modes: pat.modes,
              placements: pat.placements,
              hostGroups: pat.hostGroups,
            )
          )
        elif pat.kind == pkPermission:
          perms.add(
            PermPatProj(permission: pat.permission, constraints: pat.constraints)
          )
      if execs.len == 0:
        # [G207] An allow rule without `module-execution` cannot authorize an
        # execution.
        continue
      let pr = ExecProjRule(
        kind: rkAllow,
        subject: r.subject,
        commitment: union(Opt.none(CommitmentRequirements), r.commitment),
        code: DenialKind.Consumer_denied,
        moduleExecPatterns: execs,
        permPatterns: perms,
      )
      if pr notin result:
        result.add(pr)
    of rkDeny:
      var execs: seq[ExecPatProj]
      var perms: seq[PermPatProj]
      for pat in r.deny:
        if pat.kind == pkExecution:
          execs.add(
            ExecPatProj(
              execTargets: pat.execTargets,
              meActions: pat.meActions,
              modes: pat.modes,
              placements: pat.placements,
              hostGroups: pat.hostGroups,
            )
          )
        elif pat.kind == pkPermission:
          perms.add(
            PermPatProj(permission: pat.permission, constraints: pat.constraints)
          )
      if execs.len == 0 and perms.len == 0:
        continue
      let pr = ExecProjRule(
        kind: rkDeny,
        subject: r.subject,
        commitment: Opt.none(CommitmentRequirements),
        code: r.code,
        moduleExecPatterns: execs,
        permPatterns: perms,
      )
      if pr notin result:
        result.add(pr)
    of rkIssue, rkRevoke, rkInspect:
      discard

proc cmpCborBytes(a, b: openArray[byte]): int =
  for i in 0 ..< min(a.len, b.len):
    if a[i] != b[i]:
      return cmp(a[i], b[i])
  cmp(a.len, b.len)

func passes[T](narrow, broad: Opt[seq[T]]): bool =
  ## A filter list: absent, it lets everything through.
  if broad.isNone:
    return true
  if narrow.isNone:
    return false
  for x in narrow.get:
    if x notin broad.get:
      return false
  true

func passes[T](narrow, broad: Opt[set[T]]): bool =
  broad.isNone or (narrow.isSome and narrow.get <= broad.get)

func instancesOnly(s: Subject): bool =
  s.instances.isSome and s.instances.get.len > 0 and s.modules.isNone and
    s.signers.isNone and s.packages.isNone

func within(narrow, broad: ExecPatProj): bool =
  ## [SPEC CA §3 l.122-130, §8 l.946] Whether an allow rule's pattern `broad`
  ## contains every execution scope that `narrow` contains, whatever the facts
  ## of its target are: condition by condition of `policy.patternContains`,
  ## where each one tests the scope alone. False is only "not shown".
  let (n, b) = (narrow.execTargets, broad.execTargets)
  if n.runtimes != b.runtimes or n.admission != b.admission:
    return false
  if n.modules.isSome and n.instances.isNone and
      (b.modules.isNone or b.instances.isSome or b.signers.isSome or b.packages.isSome):
    # A scope that names a module and no instance is contained by a pattern
    # that names modules only.
    return false
  passes(n.instances, b.instances) and passes(n.modules, b.modules) and
    passes(n.signers, b.signers) and passes(n.packages, b.packages) and
    narrow.meActions <= broad.meActions and passes(narrow.modes, broad.modes) and
    passes(narrow.placements, broad.placements) and
    hostGroupsCover(broad.hostGroups, narrow.hostGroups)

func holds(rules: seq[ExecProjRule], r: ExecProjRule, pat: ExecPatProj): bool =
  ## Whether one allow rule of `rules` allows every request that `r` allows by
  ## `pat`: for the same consumers, with the same permissions beside the
  ## execution scope (G207: one rule holds the whole request) and with the same
  ## retention requirements.
  for o in rules:
    if o.kind == rkAllow and o.subject == r.subject and o.permPatterns == r.permPatterns and
        o.commitment == r.commitment:
      for p in o.moduleExecPatterns:
        if pat.within(p):
          return true
  false

func addUnheld(
    ids: var HashSet[string],
    rules: seq[ExecProjRule],
    r: ExecProjRule,
    grouped: Opt[HashSet[GroupedExecution]],
): bool =
  ## Adds the targets of the allow rule `r` for which `rules` are not shown to
  ## allow the same; false when they cannot be listed. A pattern with host
  ## groups allows executions in them, which are all in `grouped` when it is
  ## known, and executions in no group.
  for pat in r.moduleExecPatterns:
    if rules.holds(r, pat):
      continue
    var one = pat
    if pat.hostGroups.isSome and grouped.isSome:
      for x in grouped.get:
        if pat.execTargets.instances.get(@[x.instance]).contains(x.instance) and
            hostGroupsCover(pat.hostGroups, Opt.some(x.groups)):
          one.execTargets.instances = Opt.some(@[x.instance])
          one.hostGroups = Opt.some(x.groups)
          if not rules.holds(r, one):
            ids.incl(x.instance)
      one = pat
      one.hostGroups = Opt.none(seq[string])
      if rules.holds(r, one):
        continue
    if not pat.execTargets.instancesOnly:
      return false
    for id in pat.execTargets.instances.get:
      one.execTargets.instances = Opt.some(@[id])
      if not rules.holds(r, one):
        ids.incl(id)
  true

proc computeAffectedExecutions*(
    oldPolicy, newPolicy: Policy,
    runtimeId: string,
    grouped = Opt.none(HashSet[GroupedExecution]),
): Opt[seq[Address]] =
  ## [SPEC CA §8 l.945-960; RDC-F1; G1367] Computes a provably complete
  ## `affected_executions` set for a live policy transition, or returns
  ## `Opt.none` (fail closed) whenever completeness cannot be proved.
  ##
  ## The proof for a target left out: the validity is not shorter; no deny rule
  ## that could name it was added or removed; each request the old policy
  ## allowed for it by some rule is allowed by a new rule with the same
  ## subject, permission patterns and retention requirements (`holds`); and no
  ## new rule adds a retention requirement to what is already allowed. What a
  ## grant allowed stays allowed: no transition touches a grant, and an allow
  ## rule that now covers the same request asks for no more than the consumer
  ## did, unless it carries a requirement, which the last condition catches. An
  ## added allow rule or pattern without a requirement ends nothing.
  ##
  ## `grouped`: every execution in a host group that can be authorized, from the
  ## authority's own decisions (l.947: nothing a caller says stands for it).
  ## With it, a host group taken from a rule for every target ends the
  ## executions in that group, not all of them.
  if newPolicy.validityMs < oldPolicy.validityMs:
    return Opt.none(seq[Address])
  let oldProj = projectExecRules(oldPolicy)
  let newProj = projectExecRules(newPolicy)
  var ids = initHashSet[string]()
  for added in [false, true]:
    let (these, others) =
      if added:
        (newProj, oldProj)
      else:
        (oldProj, newProj)
    for pr in these:
      if pr in others:
        continue
      if pr.kind == rkAllow:
        if added and pr.commitment.isNone:
          continue
        if not ids.addUnheld(others, pr, grouped):
          return Opt.none(seq[Address])
        continue
      # [RDC-F1] `lcn.ap_permission` has no target selector; a permission deny
      # can affect any running execution -> fail closed.
      if pr.permPatterns.len > 0 or pr.moduleExecPatterns.len == 0:
        return Opt.none(seq[Address])
      for pat in pr.moduleExecPatterns:
        if not pat.execTargets.instancesOnly:
          return Opt.none(seq[Address])
        for id in pat.execTargets.instances.get:
          ids.incl(id)
  var entries: seq[(seq[byte], Address)]
  for id in ids:
    let a = Address(runtime_instance_id: runtimeId, module_instance_id: id)
    let encoded = encode(a).valueOr:
      return Opt.none(seq[Address])
    entries.add((encoded, a))
  entries.sort(
    proc(x, y: (seq[byte], Address)): int =
      cmpCborBytes(x[0], y[0])
  )
  var affected = newSeqOfCap[Address](entries.len)
  for (_, a) in entries:
    affected.add(a)
  Opt.some(affected)

proc doReplacePolicy(ca: var Ca, bytes: seq[byte]): Result[uint64, string] =
  ## [SPEC CA l.855-874, l.910, l.945-960; §0.1 U4; RDC-F1] A changed policy
  ## takes effect when this returns, after it is durable; an unchanged digest
  ## is a no-op. Emits a provably complete `affected_executions` set on
  ## `policy_changed`, or omits it fail-closed when completeness cannot be proved.
  let p = ?loadPolicy(bytes, ca.profile, ca.runtimeId)
  if p.digest == ca.policy.digest:
    return ok(ca.revision)
  let now = ca.now
  let saved = (ca.policy, ca.revision, ca.changedAt, ca.policyRecords, ca.nextSeq)
  let affected = computeAffectedExecutions(saved[0], p, ca.runtimeId, ca.grouped)
  let previous = ca.revision
  ca.policy = p
  ca.revision = previous + 1
  ca.changedAt = now
  var written = ca.addPolicyRecord(now)
  if written.isOk:
    # [G1526] Nothing else is built from this memory until the answer is there (`await`).
    let meta = metaWrite(ca.metaDoc)
    if meta.isErr or not ca.await(meta.get):
      written = Result[void, string].err(
        "authority-unavailable: the policy change could not be written"
      )
  if written.isErr:
    (ca.policy, ca.revision, ca.changedAt, ca.policyRecords, ca.nextSeq) = saved
    return err(written.error)
  ca.metaPending = false
  ca.sh.revision.store(ca.revision, moRelease)
  ca.emit(
    AuthorityEvent(
      kind: aePolicyChanged,
      policy: PolicyChangedEvent(
        changed_at: now,
        previous_policy_revision: previous,
        policy_revision: ca.revision,
        affected_executions: affected,
      ),
    )
  )
  ok(ca.revision)

# Timers -----------------------------------------------------------------------------

proc finalizeExpiry(ca: var Ca, gid: string, now: uint64) =
  if gid notin ca.grants:
    return
  var e = ca.grants.byId.getOrDefault(gid)
  if e.grant.status.kind == GrantStatusKind.Revoked or e.expiryRecorded or
      e.grant.expires_at.isNone:
    return
  let at = e.grant.expires_at.get
  e.grant.status = statusValue(GrantStatusKind.Expired)
  if not e.expiryEmitted:
    e.expiryEmitted = true
    ca.grants.byId[gid] = e
    ca.emit(AuthorityEvent(kind: aeGrantChanged, grant: e.grant.current(now)))
  let rec = ca.newRecord(
    auditOf(
      LogosNSCapabilityAuthorityAuditRecordARGrantExpiredSuccessMap(
        timestamp: at, target: e.grant.target, grant_id: gid
      )
    ),
    Opt.some(e.targetFacts),
  )
  if rec.isOk:
    e.records.add rec.get
    e.expiryRecorded = true
  ca.grants.byId[gid] = e
  ca.handGrant(e)

proc processTimers(ca: var Ca, retries = false) =
  ## Expiry transitions (§0.1 D8: the event does not wait for the write), the
  ## audit flush, and the retries of a degraded CA, those of a tick at once.
  let now = ca.now
  if ca.latchedExpiries.len > 0:
    let latched = move ca.latchedExpiries
    for gid in latched:
      ca.finalizeExpiry(gid, now)
  while ca.grants.expiry.len > 0 and ca.grants.expiry[0][0] <= now:
    let (at, gid) = ca.grants.expiry.pop()
    if gid notin ca.grants:
      continue
    let e = ca.grants.byId.getOrDefault(gid)
    if e.grant.expires_at != Opt.some(at):
      continue
    ca.finalizeExpiry(gid, now)
  ca.writeDue()
  if ca.degraded and (retries or ca.cfg.clock.monoNs >= ca.retryDue):
    ca.retryPending()

proc nextWake(ca: var Ca): Opt[MonoTime] =
  ## At most a second away; sooner for a due expiry or flush.
  var ms = 1_000'i64
  if ca.latchedExpiries.len > 0:
    ms = 1
  else:
    let ne = ca.grants.nextExpiry
    if ne.isSome:
      let now = int64(ca.now)
      if ca.latchedExpiries.len > 0:
        ms = 1
      else:
        ms = min(ms, max(int64(ne.get) - now, 1))
  if ca.flushDue.isSome and not ca.segmentsOut: # its answer rings the bell
    ms = min(ms, max((ca.flushDue.get - ca.cfg.clock.monoNs) div 1_000_000, 1))
  Opt.some(getMonoTime() + initDuration(milliseconds = ms))

# Opening ----------------------------------------------------------------------------

proc open(
    ca: var Ca, sh: ptr AuthorityShared, cfg: AuthorityConfig
): Result[void, string] =
  ca.sh = sh
  ca.cfg = cfg
  ca.grouped = Opt.some(initHashSet[GroupedExecution]())
  ca.profile = build(cfg.profile)
  ca.policy = ?loadPolicy(cfg.policy, ca.profile, cfg.runtimeId)
  let entropy = if cfg.entropy == nil: systemEntropy else: cfg.entropy
  ca.ids = ?newIdAllocator(entropy)
  if not entropy(ca.cursorKey):
    return err("no protected entropy for the cursor key")
  ca.store = ?openStore(cfg.stateDir)
  let loaded = ca.store.load().valueOr:
    ca.store.close()
    return err(error)

  template refuse(msg: string): untyped =
    ca.store.close()
    return err(msg)

  let now = ca.rawWallNow()
  var hwm = now
  var maxSeq = 0'u64
  var any = false
  template seen(s: uint64) =
    if not any or s > maxSeq:
      maxSeq = s
    any = true

  if loaded.meta.isSome:
    let m = loaded.meta.get
    if m.runtime_instance_id != cfg.runtimeId:
      refuse("the authority state belongs to Runtime " & m.runtime_instance_id)
    if m.contract != caContract().schema_root:
      refuse(
        "the authority state was written for another Capability Authority contract"
      )
    if m.clock_hwm.isSome and m.clock_hwm.get > hwm:
      hwm = m.clock_hwm.get
    ca.auditFloor = m.audit_floor
    ca.admissionFloor = m.admission_floor.get(0)
    for r in m.policy_records:
      let sr = fromAs(r).valueOr:
        refuse("meta.cbor: " & error)
      seen(sr.seq)
      ca.policyRecords.add sr
  var latchedOnOpen: seq[GrantEntry]
  for d in loaded.grants:
    let g = decode(Grant, d.grant).valueOr:
      refuse("a grant document: " & error)
    if g.grant_id in ca.grants:
      refuse("grant " & g.grant_id & " is stored twice")
    var e = GrantEntry(grant: g, targetFacts: fromAs(d.target))
    for r in d.records:
      let sr = fromAs(r).valueOr:
        refuse("grant " & g.grant_id & ": " & error)
      seen(sr.seq)
      if sr.record.kind == AuditKind.Grant_expired_success:
        e.expiryRecorded = true
        e.expiryEmitted = true
      e.records.add sr
    if e.grant.status.kind == GrantStatusKind.Active and e.grant.expires_at.isSome and
        e.grant.issued_at <= hwm and hwm >= e.grant.expires_at.get:
      e.grant.status = statusValue(GrantStatusKind.Expired)
      latchedOnOpen.add(e)
    if e.grant.status.kind == GrantStatusKind.Expired and not e.expiryRecorded:
      if e.grant.grant_id notin ca.latchedExpiries:
        ca.latchedExpiries.add(e.grant.grant_id)
    if e.grant.status(now) == GrantStatusKind.Active:
      # [IMPL; I93] An active grant naming a permission the selected profile
      # does not define, or constraints that no longer conform, fails the open
      # closed: it could otherwise never be evaluated as issued. A terminal
      # grant allows nothing and stays as history.
      for sc in g.scopes:
        if sc.kind == skPermission and
            ca.profile.validate(sc.pm.permission, sc.pm.constraints).isErr:
          refuse(
            "grant " & g.grant_id & " names the permission " & sc.pm.permission &
              ", which the selected profile does not define as it was issued"
          )
    ca.grants.put(e)
  for e in latchedOnOpen:
    let doc = grantDoc(e)
    let step =
      if doc.isOk:
        grantWrite(e.grant.grant_id, doc.get)
      else:
        Result[Step, string].err(doc.error)
    if step.isErr or ca.store.perform(step.get).isErr:
      refuse("grant " & e.grant.grant_id & ": cannot persist latched expiry")
  ca.highWaterNow = now
  var segs = loaded.segments
  segs.sort(
    proc(a, b: LcnAsSegment): int =
      cmp(a.first, b.first)
  )
  for s in segs:
    # A segment holds the records of one log. State written before there were
    # two may mix them: such a segment stays with `log`, whose bound drops it.
    var records: seq[StoredRecord]
    var admission = s.records.len > 0
    for r in s.records:
      let sr = fromAs(r).valueOr:
        refuse("an audit segment: " & error)
      records.add(sr)
      if not sr.record.ofAdmission:
        admission = false
    if s.first < (if admission: ca.admissionFloor else: ca.auditFloor):
      # A process that ended, or a removal that failed, left it. It goes with the next
      # floor.
      ca.removedSegments.add(s.first)
      continue
    let log = (if admission: addr ca.admissionLog else: addr ca.log)
    for sr in records:
      seen(sr.seq)
      log[].add(sr, ca.limits.segmentRecords)
    if log[].segments.len > 0:
      log[].segments.peekLast.written = log[].segments.peekLast.records.len
      log[].segments.peekLast.letGo(ca.limits.segmentRecords)
  # Not below a floor: one may name a segment that never came to the disk, and what an
  # open finds below it counts as gone.
  ca.nextSeq = max(ca.auditFloor, ca.admissionFloor)
  if any:
    ca.nextSeq = max(ca.nextSeq, maxSeq + 1)
  # The policy (§2.5): kept with an equal digest, else the next revision.
  if loaded.meta.isNone:
    ca.revision = 1
    ca.changedAt = now
  else:
    let m = loaded.meta.get
    if m.policy.digest == ca.policy.digest:
      ca.revision = m.policy.revision
      ca.changedAt = m.policy.changed_at
    else:
      ca.revision = m.policy.revision + 1
      ca.changedAt = now
      let r = ca.addPolicyRecord(now)
      if r.isErr:
        refuse(r.error)
  let meta = metaWrite(ca.metaDoc).valueOr:
    refuse(error)
  ca.store.perform(meta).isOkOr:
    refuse(error)
  ca.writer = startWriter(ca.store.dir, sh.bell).valueOr:
    refuse(error)
  ca.enforceRetention()
  sh.revision.store(ca.revision, moRelease)
  ok()

# The loop ---------------------------------------------------------------------------

proc giveSlot(sh: ptr AuthorityShared, slot: ptr ReplySlot) =
  withLock sh.slotLock:
    slot.nextFree = sh.freeSlots
    sh.freeSlots = slot

proc answer(slot: ptr ReplySlot, r: sink Reply) =
  try:
    slot.ch.send(r)
  except Exception:
    discard # [IMPL] cannot happen for these value-only messages
  slot.bell.ring()

proc handle(ca: var Ca, q: sink Request) =
  var expected = 0
  if not q.slot.state.compareExchange(expected, 1, moAcquireRelease):
    # Withdrawn by its caller (D5): dropped unprocessed, no record.
    ca.sh.giveSlot(q.slot)
    return
  let r =
    case q.kind
    of rqEvaluate:
      Reply(kind: rqEvaluate, evaluated: ca.doEvaluate(q.caller, q.evaluate))
    of rqIssue:
      Reply(kind: rqIssue, issued: ca.doIssue(q.caller, q.issue))
    of rqRevoke:
      Reply(kind: rqRevoke, revoked: ca.doRevoke(q.caller, q.revoke))
    of rqGet:
      Reply(kind: rqGet, got: ca.doGet(q.caller, q.get))
    of rqList:
      Reply(kind: rqList, listed: ca.doList(q.caller, q.list))
    of rqQuery:
      Reply(kind: rqQuery, queried: ca.doQuery(q.caller, q.query))
    of rqIssueProtected:
      Reply(
        kind: rqIssueProtected,
        protected: ca.doIssueProtected(
          q.pSource, q.pTarget, q.pScopes, q.pExpires, q.pCommitment
        ),
      )
    of rqRevokeProtected:
      Reply(
        kind: rqRevokeProtected,
        protected: ca.doRevokeProtected(q.rSource, q.rGrant, q.rReason),
      )
    of rqReplacePolicy:
      Reply(kind: rqReplacePolicy, replaced: ca.doReplacePolicy(q.policyBytes))
    of rqUpdateEnrolled:
      ca.cfg.enrolled = q.enrolledIds
      Reply(kind: rqUpdateEnrolled)
    of rqTick:
      ca.processTimers(retries = true)
      ca.settle()
      ca.enforceRetention()
      Reply(kind: rqTick)
    of rqFlush:
      ca.flush()
      Reply(
        kind: rqFlush, encodedHeld: ca.log.encodedHeld + ca.admissionLog.encodedHeld
      )
    of rqInject:
      ca.settle()
      ca.writer.failForTests(q.failAfter, q.failNext, q.failAll)
      ca.failRecords = q.failRecords
      Reply(kind: rqInject)
    of rqWatch:
      Reply(kind: rqWatch, watched: ca.doWatch(q.caller, q.watchConsumer))
    of rqUnwatch:
      ca.doUnwatch(q.watch)
      Reply(kind: rqUnwatch)
  q.slot.answer(r)

proc tryTake(ch: var Channel[Request]): Opt[Request] =
  try:
    let (ok, q) = ch.tryRecv()
    if ok:
      return Opt.some(q)
  except Exception:
    discard
  Opt.none(Request)

proc run(ca: var Ca) =
  let sh = ca.sh
  while true:
    template writes() =
      # [G1526] Answers before each request, and a flush that is due also while requests
      # come without a pause: the bounds count what waits for the disk, not for this loop.
      ca.collect()
      ca.writeDue()

    var worked = true
    while worked:
      worked = false
      while true:
        writes()
        let q = sh.engineInbox.tryTake()
        if q.isNone:
          break
        ca.handle(q.get)
        worked = true
      let q = sh.moduleInbox.tryTake()
      if q.isSome:
        ca.handle(q.get)
        worked = true
    ca.processTimers()
    var closing: bool
    withLock sh.admitLock:
      closing = sh.closed
    if closing:
      # Nothing is admitted any more: answer what is queued, then stop.
      var left = true
      while left:
        left = false
        for ch in [addr sh.engineInbox, addr sh.moduleInbox]:
          writes()
          let q = ch[].tryTake()
          if q.isSome:
            ca.handle(q.get)
            left = true
      break
    sh.bell.wait(ca.nextWake)

proc shutdown(ca: var Ca) =
  discard ca.now
  ca.endWatches()
  ca.flush()
  if ca.writable and not ca.auditFailing:
    let meta = metaWrite(ca.metaDoc)
    if meta.isOk:
      discard ca.await(meta.get)
  ca.writer.stop()
  ca.store.close()

proc caMain(sh: ptr AuthorityShared) {.thread.} =
  var cfg: AuthorityConfig
  try:
    cfg = sh.start.recv()
  except Exception:
    return
  var ca: Ca
  let r = ca.open(sh, cfg)
  try:
    sh.started.send(if r.isOk: "" else: r.error)
  except Exception:
    discard
  if r.isOk:
    ca.run()
    ca.shutdown()

# The registry of open authorities ---------------------------------------------------

var registryLock: Lock
var registry: ptr AuthorityShared
initLock(registryLock)

proc authorityFor*(stateDir: string): Opt[Authority] =
  ## The authority open on `stateDir`, if any.
  withLock registryLock:
    var a = registry
    while a != nil:
      if $a.stateDir == stateDir:
        return Opt.some(a)
      a = a.nextOpen
  Opt.none(Authority)

proc register(a: Authority) =
  withLock registryLock:
    a.nextOpen = registry
    registry = a

proc unregister(a: Authority) =
  withLock registryLock:
    var p = addr registry
    while p[] != nil:
      if p[] == a:
        p[] = a.nextOpen
        break
      p = addr p[].nextOpen

# The public API ---------------------------------------------------------------------

proc drainClose[T](ch: var Channel[T]) =
  ## [IMPL] Closes `ch` once whatever is still queued in it is destroyed: under
  ## ORC `send` moves a value into the channel's buffer and `close` frees that
  ## buffer without destroying it.
  while true:
    try:
      let (ok, _) = ch.tryRecv()
      if not ok:
        break
    except Exception:
      break
  ch.close()

proc freeShared(a: Authority) =
  var slot = a.allSlots
  while slot != nil:
    let next = slot.nextAll
    slot.ch.drainClose()
    freeBell(slot.bell)
    deallocShared(slot)
    slot = next
  a.engineInbox.drainClose()
  a.moduleInbox.drainClose()
  a.start.drainClose()
  a.started.drainClose()
  freeBell(a.bell)
  deinitLock(a.admitLock)
  deinitLock(a.slotLock)
  deallocShared(a.stateDir)
  deallocShared(a)

proc openAuthority*(cfg: AuthorityConfig): Result[Authority, string] =
  ## Opens the state in `cfg.stateDir`, loads and verifies the policy and
  ## starts the CA thread. Fails, leaving the files unchanged, for state of
  ## another Runtime or contract, an undecodable file, a bad policy, a held
  ## lock, or no entropy.
  if authorityFor(cfg.stateDir).isSome:
    return err("the authority state is in use")
  let a = cast[Authority](allocShared0(sizeof(AuthorityShared)))
  a.engineInbox.open()
  a.moduleInbox.open(cfg.limits.moduleQueue)
  a.start.open()
  a.started.open()
  a.bell = newBell()
  initLock(a.admitLock)
  initLock(a.slotLock)
  a.moduleTimeoutMs = cfg.limits.moduleTimeoutMs
  a.stateDir = cast[cstring](allocShared0(cfg.stateDir.len + 1))
  if cfg.stateDir.len > 0:
    copyMem(a.stateDir, unsafeAddr cfg.stateDir[0], cfg.stateDir.len)
  var started: string
  try:
    a.start.send(cfg)
    createThread(a.thread, caMain, a)
    started = a.started.recv()
  except Exception as e:
    started = "cannot start the capability authority: " & e.msg
  if started.len > 0:
    try:
      joinThread(a.thread)
    except Exception:
      discard
    a.freeShared()
    return err(started)
  a.register()
  ok(a)

proc closeAuthority*(a: Authority) =
  ## Refuses new requests, answers the queued ones, flushes audit and stops
  ## the thread.
  withLock a.admitLock:
    a.closed = true
  a.bell.ring()
  try:
    joinThread(a.thread)
  except Exception:
    discard
  a.unregister()
  a.freeShared()

proc isClosed*(a: Authority): bool =
  withLock a.admitLock:
    result = a.closed

proc takeSlot(a: Authority): ptr ReplySlot =
  withLock a.slotLock:
    result = a.freeSlots
    if result != nil:
      a.freeSlots = result.nextFree
    else:
      result = createShared(ReplySlot)
      result.ch.open()
      result.bell = newBell()
      result.nextAll = a.allSlots
      a.allSlots = result

proc submit(
    a: Authority, q: sink Request, engine: bool, cancelled: CancelFn
): Opt[Reply] =
  ## Admits `q` and waits for its reply; none when it was not admitted or was
  ## withdrawn unclaimed (D5).
  let slot = a.takeSlot()
  slot.state.store(0, moRelease)
  q.slot = slot
  var admitted = false
  withLock a.admitLock:
    if not a.closed:
      try:
        if engine:
          a.engineInbox.send(q)
          admitted = true
        else:
          admitted = a.moduleInbox.trySend(q)
      except Exception:
        admitted = false
  if not admitted:
    a.giveSlot(slot)
    return Opt.none(Reply)
  a.bell.ring()
  let deadline =
    if engine:
      Opt.none(MonoTime)
    else:
      Opt.some(getMonoTime() + initDuration(milliseconds = a.moduleTimeoutMs))
  while true:
    try:
      let (ok, r) = slot.ch.tryRecv()
      if ok:
        a.giveSlot(slot)
        return Opt.some(r)
    except Exception:
      discard
    let late = deadline.isSome and getMonoTime() >= deadline.get
    if late or (cancelled != nil and cancelled()):
      var expected = 0
      if slot.state.compareExchange(expected, 2, moAcquireRelease):
        return Opt.none(Reply) # the CA thread gives the slot back
      try:
        let r = slot.ch.recv() # claimed: its reply always comes
        a.giveSlot(slot)
        return Opt.some(r)
      except Exception:
        return Opt.none(Reply)
    var wake = getMonoTime() + initDuration(milliseconds = 50)
    if deadline.isSome and deadline.get < wake:
      wake = deadline.get
    slot.bell.wait(Opt.some(wake))

func isEngine(caller: CallerInfo): bool =
  caller.kind == ckSystem

proc evaluate*(
    a: Authority, caller: CallerInfo, req: EvaluateRequest, cancelled: CancelFn = nil
): EvaluateResponse =
  let r = a.submit(
    Request(kind: rqEvaluate, caller: caller, evaluate: req), caller.isEngine, cancelled
  )
  if r.isNone:
    return evaluateError(CaCode.Authority_unavailable)
  r.get.evaluated

proc evaluateEngine*(a: Authority, req: EvaluateRequest): Result[Decision, CaError] =
  ## TEST-ONLY (C14): `evaluate` as Runtime's protected caller. Step 8b calls
  ## `evaluate` through the module's dispatch entry instead.
  let r = a.evaluate(CallerInfo(kind: ckSystem), req)
  case r.kind
  of LogosNSCapabilityAuthorityEvaluateResponseKind.Map_decision:
    ok(r.arm_Map_decision.decision)
  of LogosNSCapabilityAuthorityEvaluateResponseKind.Map_error:
    err(caError(r.arm_Map_error.error.code.kind))

proc issueGrant*(
    a: Authority, caller: CallerInfo, req: IssueGrantRequest, cancelled: CancelFn = nil
): IssueGrantResponse =
  let r = a.submit(
    Request(kind: rqIssue, caller: caller, issue: req), caller.isEngine, cancelled
  )
  if r.isNone:
    return issueError(CaCode.Authority_unavailable)
  r.get.issued

proc revokeGrant*(
    a: Authority, caller: CallerInfo, req: RevokeGrantRequest, cancelled: CancelFn = nil
): RevokeGrantResponse =
  let r = a.submit(
    Request(kind: rqRevoke, caller: caller, revoke: req), caller.isEngine, cancelled
  )
  if r.isNone:
    return revokeError(CaCode.Authority_unavailable)
  r.get.revoked

proc getGrant*(
    a: Authority, caller: CallerInfo, req: GetGrantRequest, cancelled: CancelFn = nil
): GetGrantResponse =
  let r =
    a.submit(Request(kind: rqGet, caller: caller, get: req), caller.isEngine, cancelled)
  if r.isNone:
    return getError(CaCode.Authority_unavailable)
  r.get.got

proc listGrants*(
    a: Authority, caller: CallerInfo, req: ListGrantsRequest, cancelled: CancelFn = nil
): ListGrantsResponse =
  let r = a.submit(
    Request(kind: rqList, caller: caller, list: req), caller.isEngine, cancelled
  )
  if r.isNone:
    return listError(CaCode.Authority_unavailable)
  r.get.listed

proc queryAudit*(
    a: Authority, caller: CallerInfo, req: QueryAuditRequest, cancelled: CancelFn = nil
): QueryAuditResponse =
  let r = a.submit(
    Request(kind: rqQuery, caller: caller, query: req), caller.isEngine, cancelled
  )
  if r.isNone:
    return queryError(CaCode.Authority_unavailable)
  r.get.queried

proc issueProtected*(
    a: Authority,
    source: string,
    target: Address,
    scopes: seq[Scope],
    expiresAt: Opt[uint64] = Opt.none(uint64),
    commitment: Opt[CommitmentRequirements] = Opt.none(CommitmentRequirements),
): Result[Grant, CaError] =
  ## [SPEC CA l.688] Issuance by the protected policy path (`source`), for
  ## the deployment's own grants: no consumer and no `issue` rule.
  let r = a.submit(
    Request(
      kind: rqIssueProtected,
      pSource: source,
      pTarget: target,
      pScopes: scopes,
      pExpires: expiresAt,
      pCommitment: commitment,
    ),
    true,
    nil,
  )
  if r.isNone:
    return err(caError(CaCode.Authority_unavailable))
  r.get.protected

proc revokeProtected*(
    a: Authority, source, grantId: string, reason = Opt.none(string)
): Result[Grant, CaError] =
  let r = a.submit(
    Request(kind: rqRevokeProtected, rSource: source, rGrant: grantId, rReason: reason),
    true,
    nil,
  )
  if r.isNone:
    return err(caError(CaCode.Authority_unavailable))
  r.get.protected

proc replacePolicy*(a: Authority, policy: openArray[byte]): Result[uint64, string] =
  ## Nim-only administration (§2.5): the new revision, effective when this
  ## returns. An unchanged digest changes nothing (§0.1 U4).
  let r = a.submit(Request(kind: rqReplacePolicy, policyBytes: @policy), true, nil)
  if r.isNone:
    return err("authority-unavailable")
  r.get.replaced

proc updateEnrolled*(a: Authority, enrolled: seq[string]): Result[void, string] =
  ## [SPEC RUNTIME §9.3.7; RDC-F4] Updates the actively enrolled remote peer
  ## Runtimes on the CA actor thread (TSan-safe serialization).
  let r = a.submit(Request(kind: rqUpdateEnrolled, enrolledIds: enrolled), true, nil)
  if r.isNone:
    return err("authority-unavailable")
  ok()

func watchEnded*(): WatchChangesResponse =
  ## `{}`: the watch ended by cancellation or close (CAP-0368).
  WatchChangesResponse(kind: LogosNSCapabilityAuthorityWatchChangesResponseKind.Map)

func watchError*(c: CaCode): WatchChangesResponse =
  WatchChangesResponse(
    kind: LogosNSCapabilityAuthorityWatchChangesResponseKind.Map_error,
    arm_Map_error:
      LogosNSCapabilityAuthorityWatchChangesResponseARMapErrorMap(error: errorValue(c)),
  )

proc watch*(
    a: Authority, caller: CallerInfo, consumer: Address
): Result[Watch, CaCode] =
  ## [SPEC CA §8.1] Registers a watch for `consumer`; the caller then takes
  ## its changes and must `unwatch` it.
  let r = a.submit(
    Request(kind: rqWatch, caller: caller, watchConsumer: consumer),
    caller.isEngine,
    nil,
  )
  if r.isNone:
    return err(CaCode.Authority_unavailable)
  r.get.watched

proc freeWatch(w: Watch) =
  w.ch.drainClose()
  freeBell(w.bell)
  deallocShared(w)

proc unwatch*(a: Authority, w: Watch) =
  ## Ends `w` and frees it, once the CA thread has let go: at once when the
  ## authority is open, else when its close reaches the watch. A watch the
  ## close already ended is freed without touching `a`, which may be gone; an
  ## `unwatch` never runs concurrently with `closeAuthority` (the provider's
  ## destroy follows every invocation).
  if not w.ended.load(moAcquire):
    let r = a.submit(Request(kind: rqUnwatch, watch: w), true, nil)
    if r.isNone:
      while not w.ended.load(moAcquire):
        w.bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = 50)))
  freeWatch(w)

proc watchCount*(a: Authority): int =
  ## Tests: the live watches.
  a.watching.load(moAcquire)

proc queuedRequests*(a: Authority): tuple[engine, module: int] =
  ## Tests: requests admitted and not yet taken by the CA thread.
  (a.engineInbox.peek(), a.moduleInbox.peek())

proc isEnded*(w: Watch): bool =
  w.ended.load(moAcquire)

proc overflowed*(w: Watch): bool =
  w.overflow.load(moAcquire)

proc nextChange*(w: Watch): Opt[seq[byte]] =
  ## The next admitted change's `observed_change` payload, if one is queued.
  try:
    let (ok, payload) = w.ch.tryRecv()
    if ok:
      return Opt.some(payload)
  except Exception:
    discard
  Opt.none(seq[byte])

proc waitChange*(w: Watch, deadline: MonoTime) =
  ## Until a change is offered, the watch ends, or `deadline`.
  w.bell.wait(Opt.some(deadline))

proc policyRevision*(a: Authority): uint64 =
  a.revision.load(moAcquire)

proc writeJobs*(a: Authority): int =
  ## Tests: the jobs that the writing thread was given so far.
  a.jobs.load

proc tick*(a: Authority) =
  ## Runs the timers now, and waits for the writes that are out: for tests with a frozen
  ## clock.
  discard a.submit(Request(kind: rqTick), true, nil)

proc flushAudit*(a: Authority): int {.discardable.} =
  ## Writes what is owed. The bytes of encoded evaluation records held then.
  let r = a.submit(Request(kind: rqFlush), true, nil)
  if r.isSome: r.get.encodedHeld else: 0

proc injectWriteFailures*(
    a: Authority, next = 0, all = false, records = false, after = 0
) =
  ## Tests: after `after` more writes the next `next` fail, or all of them while `all`;
  ## while `records`, no audit record can be made (`internal-error`, CA l.808).
  discard a.submit(
    Request(
      kind: rqInject,
      failAfter: after,
      failNext: next,
      failAll: all,
      failRecords: records,
    ),
    true,
    nil,
  )
