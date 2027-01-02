## Source-side remote Runtime Control and remote routes (Tier 5 step 5-7a-4;
## DECISIONS G416, G572, G574, G575; 5-7a plan §3.12, §3.13) [IMPL].
##
## Owns the Runtime's outbound side of `connect_remote` bindings, remote route
## descriptors and tickets, remote provider session materialization (`open_session`
## -> target process local leg), forwarded `renew_route`/`close_route` (including
## G572's post-release once-only connection), and G575 stop-deadline cancellation.
##
## Thread ownership (`--mm:refc` and `--mm:orc` safe): all mutable GC state
## (`bindings`, `byConn`, `openWaiters`, `routes`, `asyncs`, `enrolled`) lives
## exclusively on one dedicated actor thread (`actorMain`), reached via
## `Channel[SrcMsg]` and answered via pooled `Channel[SrcReply]` slots (closed
## only after `actorMain` joins). Module callbacks run on their consumer's own
## lanes (`rccallbacks.nim`, G710), engine calls the actor cannot make itself on
## `engineMain`. No GC-managed value ever crosses thread heaps outside Nim's
## `Channel` deep-copy boundary.
##
## No module payload crosses this module or the control channel: provider
## sessions go directly between the consumer (direct or Module Host) and the
## target process's unix-stream local leg (`remotesup.nim`, `remote/target.nim`).

{.push raises: [], gcsafe.}

import
  std/[
    atomics, locks, monotimes, os, sequtils, sets, strutils, sysrand, tables, times,
    typedthreads,
  ]
import results
import logos_sdk_common/abi/types
import logos_sdk_common/base/[perthread, wipe]
from logos_sdk_common/base/logtext import supplied
import logos_sdk_common/cbor
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, outcome, payload, provider, surface]
from ../authority/logos_capability_authority_types as ca_types import nil
import ../remote/[carrier, failfold]
import ../transport/[boundary, envelope, hello, limits, openproof, session]
from ../transport/tls/params import OpenFirstFrameLimit
from ../transport/tls/trust import isRuntimeId
from ../transport/io/sock import fdClose
import
  ./[plumbing, rcaddress, rccallbacks, remotemarked, remoterecords, remotesup, routes]
from ./authz import askAgainNs, askAheadMs, hurriedNs
from ./routing import RuntimeControlModule

type RcOutcome = outcome.Outcome

const
  NotEnrolled = "enrollment" ## in a `RefusalKey`: no Runtime is in that key
  NoCredential = "credential" ## [G1540] likewise
  OfAnyRuntime = [NotEnrolled, NoCredential]
  StopPollMs = 5 ## [IMPL] poll interval while deadlines are active
  LaneStopMs = 2_000 ## [IMPL] for running callbacks when the Runtime closes
  LastCallMs = 2_000
    ## [IMPL; G573] for the answers of `closeAtTarget`'s calls on a connection
    ## whose binding is gone, at least: until the consumer's stop deadline when
    ## it stops (`keepForLast`)
  CloseCallMs = 5_000
    ## [IMPL; G1352] for the answer of a `close_route` that a caller waits
    ## for, at most: the caller's own limit counts if it is sooner

when defined(lcnTestHooks):
  import logos_sdk_common/base/testhooks

  testHooksMarker("remotesrc")

  var wallOffsetMsForTests: Atomic[int64]

  proc setRemoteSrcWallOffsetMsForTests*(ms: int64) =
    wallOffsetMsForTests.store(ms, moRelease)

  proc resetRemoteSrcWallOffsetMsForTests*() =
    wallOffsetMsForTests.store(0'i64, moRelease)

  type OpenStage* = enum
    ## Where `openRouteSession` is between two of its waits.
    osNone
    osDecided ## the evaluation answered; before the ticket is taken
    osPopped ## the ticket is taken; before the engine hears of the opening
    osOpened ## the session is recorded; before it is materialized
    osAttached ## it has its local leg; before it is bound
    osReport
      ## no stage of an opening: a prepared `renew_route` answered; before the
      ## engine hears of the route's state

  var
    openPauseForTests: Atomic[int]
    openPausedForTests: Atomic[int]
    openQueuedForTests: Atomic[int]
    sessionsEndedForTests: Atomic[int]
    lateCloseMsForTests: Atomic[int]
    lateRoutesMsForTests: Atomic[int]
    lateTrustMsForTests: Atomic[int]
    lateLossMsForTests: Atomic[int]
    closeCallMsForTests: Atomic[int]

  proc setLateCloseMsForTests*(ms: int) =
    ## The engine hears this much later that a route ended here.
    lateCloseMsForTests.store(ms, moRelease)

  proc setLateRoutesMsForTests*(ms: int) =
    ## An association's routes end this much later than its connection closes.
    lateRoutesMsForTests.store(ms, moRelease)

  proc setLateTrustMsForTests*(ms: int) =
    ## This part comes this much later to a change of trust, and to each route the
    ## engine ended.
    lateTrustMsForTests.store(ms, moRelease)

  proc setLateLossMsForTests*(ms: int) =
    ## This part comes this much later to the end of an Open Admission's connection;
    ## a shorter time counts for one that it holds already.
    lateLossMsForTests.store(ms, moRelease)

  proc setCloseCallMsForTests*(ms: int) =
    ## [G1352] A `close_route` sent from now on waits this long for its answer
    ## instead of `CloseCallMs`; 0: `CloseCallMs`. A sanitizer on a loaded machine
    ## needs longer for one that is answered.
    closeCallMsForTests.store(ms, moRelease)

  proc pauseOpenForTests*(at: OpenStage) =
    ## The openings that reach `at` from now on stay there until this is called
    ## again, with `osNone` to let them go on.
    openPauseForTests.store(ord(at), moRelease)

  proc openPausesForTests*(): int =
    ## How many openings stayed at a stage so far.
    openPausedForTests.load(moAcquire)

  proc openQueuesForTests*(): int =
    ## How many callers waited for another one's opening so far.
    openQueuedForTests.load(moAcquire)

  proc sessionEndsForTests*(): int =
    ## How many provider sessions ended here so far.
    sessionsEndedForTests.load(moAcquire)

  proc atOpenStage(s: OpenStage) =
    if openPauseForTests.load(moAcquire) == ord(s):
      discard openPausedForTests.fetchAdd(1, moAcquireRelease)
      while openPauseForTests.load(moAcquire) == ord(s):
        sleep(1)

type
  BindingPhase = enum
    bpOpen
    bpStopping ## G575: admission closed, in-flight calls cancelled
    bpFailed ## connection lost / target crashed / G575 deadline expired
    bpReleased ## released by module or attempt teardown

  FailCause = enum
    ## [SPEC RUNTIME l.3177, l.3604; G697] What a failed call or connection
    ## shows, apart from its code.
    flRemote ## the target's answer, or what became of the way to it
    flTimedOut ## no answer within the time given
    flOwn
      ## this Runtime's own end of it (the consumer stops, the binding was
      ## released, the Runtime closes): nothing of the target

  CallError = object
    failure: InvocationFailure
    cause: FailCause

  SrcReply = object
    ok: bool
    cause: FailCause
    code: ErrorCode
    msg: string
    bytes: seq[byte]
    bytesB: seq[byte]
    bytesC: seq[byte]
    bytesD: seq[byte]
    failure: InvocationFailure
    u64: uint64
    u64b: uint64
    u64c: uint64
    sharedConn: uint64
    flag: bool
    textA: string
    textB: string
    textC: string
    textD: string
    textE: string
    textF: string
    list: seq[string]
    port: uint16
    root: Digest
    access: LogosNSRuntimeControlRouteAccess
    expiresAt: Opt[uint64]
    sessionExpiresAt: Opt[uint64]
    sessionValidForMs: Opt[uint64]
    rev: uint64 ## the route's `rev`
    opening: uint64 ## the claim of an opening
    decideBy: MonoTime ## `decideBy` of a renewal
    again: bool
      ## the route or the authority changed since the caller looked: it starts over
    gate: ptr CbGate ## a reference the caller drops

  PendingCall = ref object
    id: uint64 ## Transport request id on `CallerConn`
    done: bool
    binding: RemoteBindingObj
      ## non-nil for binding calls; nil for direct OpenAssoc calls
    asyncId: Opt[uint64] ## a prepared call's entry; none: `reply` waits
    cancelled: bool
    closing: bool ## `closeAtTarget`'s: not cancelled at the consumer's stop
    route: string
      ## [IMPL; G573, G1352] the route a `close_route` names, the consumer's
      ## or a closing call's; empty for any other call
    deadline: Opt[MonoTime]
      ## [5-7b] optional timeout for facade refresh RPCs; a `close_route`'s
      ## (`closeDeadline`)
    reply: ptr Channel[SrcReply]

  PendingSub = ref object
    id: uint64
    done: bool
    ok: bool
    binding: RemoteBindingObj
    gate: ptr CbGate
    handler: LogosEventHandler
    userData: pointer
    reply: ptr Channel[SrcReply]

  OpenAssocKey = tuple[consumer, attempt, targetRuntime: string, exportBytes: seq[byte]]

  OpenAssoc = ref object
    ## [SPEC RUNTIME §9.3.9.2; PLAN-C4] One live Open Admission Control
    ## association shared across all `connect_remote` bindings and active routes
    ## for `(consumer, attempt, targetRuntime, exportBytes)`.
    id: uint64
    key: OpenAssocKey
    consumer: string
    attempt: string
    targetRuntime: string
    targetKey: string
    host: string
    port: uint16
    serverName: string
    bindingBytes: seq[byte]
    exportBytes: seq[byte]
    exportRec: LogosNSRuntimeExportReference
    admissionRefBytes: seq[byte]
    admissionId: seq[byte]
    certDeadlineMs: Opt[uint64]
      ## [SPEC RUNTIME §9.3.9.2] The only date this Runtime knows of the
      ## association: how long the admission lasts is the target's alone, which
      ## closes the connection when it ends.
    expectedRoot: Digest
    run: uint64
    connId: uint64
    conn: CallerConn
    connOpen: bool
    targetHeld: bool
    closed: bool
    exempt: bool
      ## [CORE3D-F2] source `remote_use_scope` state while `bindingIds.len == 0`
    authSeq: uint64
    authUntil: Opt[uint64]
    authRenewMono: Opt[MonoTime]
    authDeadlineMono: Opt[MonoTime]
    authExpired: bool
    authAsked: bool
    authHurried: bool ## as a binding's
    nextSubId: uint64
    bindingIds: HashSet[uint64]
    activeRouteIds: HashSet[string]
    calls: Table[uint64, PendingCall]
    subs: Table[uint64, PendingSub]

  RemoteBindingObj = ref object
    id: uint64
    consumer: string
    attempt: string
    targetRuntime: string
    targetKey: string ## [5-7b] key passed to acquireTarget/releaseTarget
    host: string
    port: uint16
    serverName: string
    profile: string
    bindingBytes: seq[byte]
      ## [SPEC CA §3.7; RUNTIME §9.3.8] canonical `remote_binding_input`
    expectedRoot: Digest
    run: uint64
    connId: uint64
    conn: CallerConn
    openAssoc: OpenAssoc ## non-nil for `logos.remote.open.tls-tcp` bindings
    connOpen: bool ## the target process still has the connection
    targetHeld: bool ## one use of the target process
    phase: BindingPhase
    released: bool
      ## [SPEC INTERFACE l.2000-2005; G710] given back by its consumer; the
      ## connection stays for the prepared calls that hold it
    holds: int ## prepared calls without a completion
    failCode: ErrorCode
    failMsg: string
    failCause: FailCause
    calls: Table[uint64, PendingCall]
    subs: Table[uint64, PendingSub]
    ended: Table[uint64, ptr CbGate] ## the subscriptions the binding ended
    nextSubId: uint64
    gate: ptr CbGate ## every handler and report of the binding
    subEndHandler: LogosSubscriptionEndHandler
    subEndData: pointer
    stopDeadline: Opt[MonoTime]
    once: bool
    exempt: bool ## exempt from ongoing `remote_use_scope` re-evaluation
    authSeq: uint64 ## [RUNTIME §9.3.8] authority change its decision is as new as
    authUntil: Opt[uint64] ## its decision's `valid_until` (wall ms)
    authRenewMono: Opt[MonoTime] ## proactive re-eval before `valid_until`
    authDeadlineMono: Opt[MonoTime] ## monotonic `valid_until` deadline
    authExpired: bool ## true once `authDeadlineMono` elapsed without fresh allow
    authAsked: bool ## it is being evaluated again
    authHurried: bool ## with less than the whole deadline (`hurriedNs`)
    held: seq[SrcMsg] ## operations that wait for that
    heldEvents: seq[tuple[sub: uint64, name: string, data: seq[byte]]]

  OpenWaiter = ref object
    consumer, attempt: string
    binding: RemoteBindingObj ## what `rc_opened` makes; nil for a session
    openKey: Opt[OpenAssocKey]
    exportBytes: seq[byte]
    sharedWaiters: seq[tuple[binding: RemoteBindingObj, reply: ptr Channel[SrcReply]]]
    deadline: MonoTime
    cause: FailCause ## what its expiry shows
    reply: ptr Channel[SrcReply]

  PendingSessionRenewal = ref object
    route: RemoteSourceRoute
    routeId: string
    consumer: string
    attempt: string
    targetRuntime: string
    exchange: uint64
    baseResp: LogosNSRuntimeControlRenewRouteResponse
    startWallMs: uint64
    startMono: MonoTime
    deadline: MonoTime
    abandoned: bool
    asyncId: Opt[uint64]
    reply: ptr Channel[SrcReply]

  LiveRemoteSession = ref object
    run: uint64
    connId: uint64
    tportConn: uint64
    hosted: bool
    open: bool
    renewal: CallerRenewal
    invBindingBytes: seq[byte]
    certDeadlineMs: Opt[uint64]
    certObservedWallMs: uint64
    certObservedMono: MonoTime
    lastRenewStartWallMs: uint64
    lastRenewStartMono: MonoTime
    lastTargetObsWallMs: uint64
    lastTargetObsMono: MonoTime
    expiresAtWallMs: Opt[uint64]
    expiresAtMono: Opt[MonoTime]
    opening: uint64 ## the claim it was opened under
    pendingRenewal: PendingSessionRenewal

  PoppedState = object
    ## The state of a route its ticket was taken in: what the session it opens
    ## is bound to, whatever a renewal makes of the route meanwhile.
    rev: uint64
    binding: seq[byte]
    expiresAt: Opt[uint64]
    expiresObservedWallMs: uint64
    expiresObservedMono: MonoTime

  RemoteSourceRoute* = ref object
    routeId*: string
    consumer*: string
    consumerAttempt*: string
    targetRuntime*: string
    targetRcHost*: string
    targetRcPort*: uint16
    targetRcServerName*: string
    targetRcProfile*: string
    targetRcRoot*: Digest
    rcBindingBytes*: seq[byte]
      ## [SPEC RUNTIME §9.3.8, CA §3.7 l.488; G1379] canonical
      ## `remote_binding_input` for the Runtime Control address it was returned
      ## through last: its sessions depend on this decision too
    provider*: string
    selectedContract*: Digest
    access*: LogosNSRuntimeControlRouteAccess
    expiresAt*: Opt[uint64]
    expiresObservedWallMs*: uint64
    expiresObservedMono*: MonoTime
    descHost*: string
    descPort*: uint16
    descServerName*: string
    descProfile*: string
    descProvider*: string
    descRuntime*: string
    invBindingBytes*: seq[byte]
      ## [SPEC RUNTIME §9.3.8] canonical `remote_binding_input` for the route's
      ## provider invocation address
    ticket*: seq[byte] ## one-time; wiped on pop or route end
    ticketSpent*: bool
    establishedViaLocalRenew*: bool
    localMaterializable*: bool ## [5-7b] facade / continuation-resolved route
    facadeProvider*: string ## [5-7b] non-empty ONLY for directly-backed facade routes
    targetKey*: string
      ## [5-7b] facade target process key; empty for continuation/connect_remote
    openAssocId*: uint64
      ## [SPEC RUNTIME §9.3.9.2] non-zero for Open Admission routes: owning `OpenAssoc.id`
    openExportBytes*: seq[byte]
    rev*: uint64
      ## Which state of the route this is: raised with every replacement of its
      ## record. What a step read before a wait holds while it is unchanged.
    state*: RouteState
    sessions*: seq[tuple[run, connId: uint64]]
    live*: LiveRemoteSession
    opening*: uint64
      ## Whose opening of a session is under way, 0 for none: every claim has a
      ## number of its own, and what ends it names it.
    popped: PoppedState ## of the last ticket taken
    openWaiters*: seq[ptr Channel[SrcReply]]

  OpenedSession* = object
    reused*: bool
    sharedConn*: uint64
    legPath*: string
    hasLegFd*: bool
    legFd*: cint
    localTicket*: seq[byte]
    provider*: string
    accessBytes*: seq[byte]
    expiresAt*: Opt[uint64] ## the route's, in its state `routeRev`
    routeRev*: uint64
    sessionExpiresAt*: Opt[uint64]
    sessionValidForMs*: Opt[uint64]
    run*: uint64
    connId*: uint64
    opening*: uint64 ## the claim it was opened under

  AsyncEntry = ref object
    ## [SPEC INTERFACE §2.9.1; G710] One prepared call. The actor thread orders
    ## its outcomes: the first one decides.
    id: uint64
    binding: RemoteBindingObj
    bare: string
    params: seq[byte]
    timeoutMs: Opt[uint64]
    complete: LogosAsyncCompleteFn
    userData: pointer
    gate: ptr CbGate
    submitted: bool
    cancelled: bool ## before it was submitted
    decided: bool
    posted: bool ## its completion was handed over
    released: bool
    reqId: Opt[uint64]
    route: string ## the route a sent `close_route` names; empty for any other call
    deadline: Opt[MonoTime]
    limit: Opt[MonoTime]
      ## the end of the caller's own time, which stays when the call is decided
    response: seq[byte] ## a closed route's, until the engine closed it too
    failure: Opt[InvocationFailure] ## in place of it, for an unanswered `close_route`

  LaneKind = enum
    lkEvents
    lkCompletions

  EngineJob = object
    ## What only another thread than the actor and the Runtime thread may ask
    ## the engine: to close a route, evaluate a binding again, update logical
    ## route expiry, or install a confirmed async remote SessionRenewal.
    stop: bool
    renewSession: bool
    updateRouteExpiry: bool
    closeCode: ErrorCode
    consumer, attempt, route: string
    asyncId: uint64 ## the call whose completion waits for it; 0: none
    bid, openAssocId, authSeq: uint64
    run, connId, revision, targetExpiresAt: uint64
    expiresAt: Opt[uint64]
    routeRev: uint64 ## the state of the route `expiresAt` is of
    target: string
    root: Digest
    bindingBytes: seq[byte]
    control: seq[byte] ## the route's `rcBindingBytes`, for its renewal or expiry
    respBytes: seq[byte]
    decideBy: MonoTime ## `decideBy` of a renewal, and of one with `hurried`
    hurried: bool ## a binding's or an association's evaluation ends at `decideBy`
    reply: ptr Channel[SrcReply] ## who gets `answer` once the route is closed
    answer: SrcReply

  AuthVerdict = enum ## What an evaluation says of a binding's scope (G574).
    avFailed ## no decision
    avAllow
    avRefuse ## a deny, or an allow narrower than the scope

  SrcMsgKind = enum
    smInit
    smStop
    smOutboundFrame
    smOutboundEnded
    smCheckEnroll
    smCheckOpenAssoc
    smCallOpenAssoc
    smOpenRcWait
    smOpenSessionWait
    smRouteClosed
    smBindingTarget
    smBindingConsumer
    smCallSync
    smIntercept
    smPrepareAsync
    smSubmitAsync
    smCancelAsync
    smReleaseAsync
    smSubscribe
    smUnsubscribe
    smObserveSubEnd
    smReleaseBinding
    smPeekRouteForSession
    smPopRouteForSession
    smRecordSession
    smBindSessionConn
    smCancelOpenSession
    smLinkClosed
    smInstallRenewal
    smCompleteAsyncRenew
    smHasRoute
    smHasLocalRenewableRoute
    smLookupForward
    smBeginStop
    smEndAttempt
    smCallSyncTimed
    smEndFacadeRoutes
    smRetainResolvedRoute
    smAuthorityChanged
    smReauthorized
    smRevokeRoute
    smUpdateTrust
    smRefused

  SrcMsg = object
    kind: SrcMsgKind
    reply: ptr Channel[SrcReply]
    u64: uint64
    u64b: uint64
    u64c: uint64
    port: uint16
    flag: bool
    textA: string
    textB: string
    textC: string
    textD: string
    textE: string
    textF: string
    textG: string
    list: seq[string]
    listB: seq[string]
    bytesA: seq[byte]
    bytesB: seq[byte]
    bytesC: seq[byte]
    bytesD: seq[byte]
    bytesE: seq[byte]
    bytesF: seq[byte]
    root: Digest
    deadline: MonoTime
    complete: LogosAsyncCompleteFn
    eventFn: LogosEventHandler
    subEndFn: LogosSubscriptionEndHandler
    userData: pointer
    exempt: bool
    authSeq: uint64
    rev: uint64
    opening: uint64
    authIssuedAt: uint64
    authUntil: Opt[uint64]
    verdict: AuthVerdict

  LastCalls = object
    ## [IMPL; G573] The `closeAtTarget` calls that a connection stays for
    ## (`keepForLast`), and the use of its target process it holds meanwhile.
    calls: seq[tuple[id: uint64, route: string]]
    until: MonoTime
    consumer, attempt, targetRuntime, targetKey: string
    targetHeld: bool

  CloseKey = (string, string, string)
    ## (consumer, attempt, target Runtime): the closes of one stop at one Runtime

  CloseTally = object
    ## [IMPL; G573] `closeAtTarget`'s calls of one `CloseKey`, until each has
    ## an outcome: the Runtime closed the route, refused, or did not answer.
    open: int ## without an outcome yet
    notClosed: seq[string] ## the routes refused or not answered
    refused: int
    refusal: ErrorCode ## the last refusal's

  ActorState = object
    localRuntimeId: string
    enrolled: seq[string]
    openTrusted: seq[string]
    nextBindingId: uint64
    nextOpenAssocId: uint64
    nextConnId: uint64
    nextAsyncId: uint64
    bindings: Table[uint64, RemoteBindingObj]
    byConn: Table[(uint64, uint64), RemoteBindingObj]
    openAssocs: Table[OpenAssocKey, OpenAssoc]
    openAssocsById: Table[uint64, OpenAssoc]
    openByConn: Table[(uint64, uint64), OpenAssoc]
    openPending: Table[OpenAssocKey, (uint64, uint64)]
    lastCalls: Table[(uint64, uint64), LastCalls] ## connections without a binding
    openWaiters: Table[(uint64, uint64), OpenWaiter]
    sessionRunByConn: Table[(uint64, uint64), string] ## (run, connId) -> targetRuntime
    sessionByConn: Table[(uint64, uint64), RemoteSourceRoute]
    routes: Table[(string, string), RemoteSourceRoute] ## (consumer, routeId)
    routeRev: uint64 ## the last `RemoteSourceRoute.rev` given
    openings: uint64 ## the last `RemoteSourceRoute.opening` given
    asyncs: Table[uint64, AsyncEntry]
    lanes: Table[(string, string), array[LaneKind, ptr CbLane]]
      ## [G710] by (consumer, attempt)
    authSeq: uint64 ## [G574] authority changes heard of
    stopping: Table[(string, string), MonoTime]
      ## [G575] attempts whose consumer stops, and until when: they open only
      ## what a forwarded `close_route` or `renew_route` needs, and no longer
    refused: Fold[RefusalKey] ## [RUN-0587, RUN-0589] `connect_remote` refusals held
    refusedLast: Table[RefusalKey, string] ## the last one held, per key
    closes: Table[CloseKey, CloseTally] ## [IMPL; G573] closes without an outcome
    closingDown: bool ## `smStop` ran: no close is recorded from then on

  RefusalKey = (string, string)
    ## (consumer, what refused it: `NotEnrolled`, or a kind and the Runtime)

  SrcReplySlot = object
    ch: Channel[SrcReply]
    nextFree: ptr SrcReplySlot
    nextAll: ptr SrcReplySlot

  ClosedConnNode = object
    conn: uint64
    closeRemote: bool
    next: ptr ClosedConnNode

  RouteEndNode = object ## [G1457] A route that ended here (`noteRouteEnd`).
    consumer, route: cstring
    code: ErrorCode
    next: ptr RouteEndNode

  RemoteSrcObj = object
    engine: Engine
    sup: RemoteSupervisor
    localRuntimeIdBuf: ptr UncheckedArray[char]
    localRuntimeIdLen: int
    authSeqAtomic: Atomic[uint64]
    inbox: Channel[SrcMsg]
    engineJobs: Channel[EngineJob] ## evaluations, one after the other
    closeJobs: Channel[EngineJob] ## closes, which no evaluation holds up
    stopped: ptr CbLane ## stopped lanes not reaped; the actor thread's
    eventBound: int ## [G710] events waiting for one subscription's handler
    refreshCapMs: int
      ## [IMPL; G797, G1200] the most each call of a facade's refresh waits
    openTimeoutMs: int
      ## [IMPL; G1200] bound waiting for a target's `open_rc` / `open_session`
    slotLock: Lock
    freeSlots: ptr SrcReplySlot
    allSlots: ptr SrcReplySlot
    closedLock: Lock
    closedConns: ptr ClosedConnNode
    endedLock: Lock
    endedRoutes: ptr RouteEndNode
    actorThread: Thread[ptr RemoteSrcObj]
    engineThread, closeThread: Thread[ptr RemoteSrcObj]
    actorStarted: bool
    engineStarted: bool
    closing: Atomic[bool]
    users: Atomic[int] ## threads inside an operation
    closesOpen: Atomic[int]
      ## [IMPL; G573] `closeAtTarget`'s calls without an outcome; written by
      ## the actor thread only
    when defined(lcnTestHooks):
      changesSeenForTests: Atomic[uint64] ## of the authority, acted on
      reevaluationsForTests: Atomic[int] ## asked for, their answers not acted on

  RemoteSrc* = ptr RemoteSrcObj

proc rcBoundaryOf(): Boundary =
  let docs = rcDocuments()
  let set = acceptContractSet(docs[0], docs[1], docs[2], AcceptOptions(system: true))
  doAssert set.isOk, "the mirrored Runtime Control contract does not accept"
  let b = boundary(set.get, set.get.primary.root)
  doAssert b.isOk, "the Runtime Control contract gives no boundary"
  b.get

perThread(srcRcBoundary, Boundary, rcBoundaryOf())

proc answer(rep: var ptr Channel[SrcReply], ans: sink SrcReply) =
  if rep != nil:
    rep[].send(ans)
    rep = nil

proc takeSlot(r: RemoteSrc): ptr SrcReplySlot =
  withLock r.slotLock:
    result = r.freeSlots
    if result != nil:
      r.freeSlots = result.nextFree
    else:
      result = createShared(SrcReplySlot)
      result.ch.open()
      result.nextAll = r.allSlots
      r.allSlots = result

proc giveSlot(r: RemoteSrc, slot: ptr SrcReplySlot) =
  withLock r.slotLock:
    slot.nextFree = r.freeSlots
    r.freeSlots = slot

proc closeSlots(r: RemoteSrc) =
  ## Closes and frees every reply channel: only after `actorThread` has been
  ## joined, so no `send` can still be signaling its condvar.
  var slot = r.allSlots
  while slot != nil:
    let next = slot.nextAll
    while slot.ch.tryRecv()[0]:
      discard
    slot.ch.close()
    freeShared(slot)
    slot = next
  r.allSlots = nil
  r.freeSlots = nil

proc refusal(code: ErrorCode, msg: string, cause = flRemote): SrcReply =
  SrcReply(
    ok: false,
    cause: cause,
    code: code,
    msg: msg,
    failure: InvocationFailure(code: code, message: Opt.some(msg)),
  )

proc closingRefusal(): SrcReply =
  refusal(ecNotReady, "the Runtime is closing", flOwn)

proc enter(r: RemoteSrc): bool =
  ## [G714] Counts the calling thread as inside an operation, which
  ## `stopRemoteSrc` waits for; false once it closes.
  if r == nil:
    return false
  discard r.users.fetchAdd(1)
  if r.closing.load:
    discard r.users.fetchSub(1)
    return false
  true

proc leave(r: RemoteSrc) =
  discard r.users.fetchSub(1)

proc ask(r: RemoteSrc, m: sink SrcMsg): SrcReply =
  if not r.enter():
    # The tickets an opening's message carries.
    wipe(m.bytesA)
    wipe(m.bytesB)
    wipe(m.bytesF)
    return closingRefusal()
  defer:
    r.leave()
  let slot = r.takeSlot()
  m.reply = addr slot.ch
  r.inbox.send(m)
  result = slot.ch.recv()
  r.giveSlot(slot)

proc tell(r: RemoteSrc, m: sink SrcMsg) =
  ## A message without an answer.
  if r.enter():
    r.inbox.send(m)
    r.leave()

proc postEngine(r: RemoteSrc, j: sink EngineJob) =
  if r.engineStarted:
    if j.bid != 0 or j.openAssocId != 0 or j.renewSession or j.updateRouteExpiry:
      r.engineJobs.send(j)
    else:
      r.closeJobs.send(j)

proc markConnClosed(r: RemoteSrc, conn: uint64, closeRemote: bool) =
  if r == nil or conn == 0:
    return
  withLock r.closedLock:
    var cur = r.closedConns
    while cur != nil:
      if cur.conn == conn:
        cur.closeRemote = cur.closeRemote or closeRemote
        return
      cur = cur.next
    let node = createShared(ClosedConnNode)
    node.conn = conn
    node.closeRemote = closeRemote
    node.next = r.closedConns
    r.closedConns = node

proc takeClosedConn(r: RemoteSrc, conn: uint64, closeRemote: var bool): bool =
  if r == nil or conn == 0:
    return false
  withLock r.closedLock:
    var p = addr r.closedConns
    while p[] != nil:
      let cur = p[]
      if cur.conn == conn:
        closeRemote = cur.closeRemote
        p[] = cur.next
        freeShared(cur)
        return true
      p = addr cur.next
  false

proc forgetClosedConn(r: RemoteSrc, conn: uint64) =
  var ignored = false
  discard r.takeClosedConn(conn, ignored)

proc freeClosedConns(r: RemoteSrc) =
  withLock r.closedLock:
    var cur = r.closedConns
    while cur != nil:
      let next = cur.next
      freeShared(cur)
      cur = next
    r.closedConns = nil

proc sharedText(s: string): cstring =
  let p = cast[cstring](allocShared0(s.len + 1))
  if s.len > 0:
    copyMem(p, unsafeAddr s[0], s.len)
  p

proc free(node: ptr RouteEndNode) =
  deallocShared(node.consumer)
  deallocShared(node.route)
  freeShared(node)

proc noteRouteEnd(r: RemoteSrc, consumer, route: string, code: ErrorCode) =
  ## [IMPL-DECISION G1457] The route ended here with `code`, and its sessions are
  ## about to close. The engine can see that before it is told of the end, so it
  ## finds the cause here (`routeEndCause`) until then (`closeEngineRoute`).
  let node = createShared(RouteEndNode)
  node.consumer = sharedText(consumer)
  node.route = sharedText(route)
  node.code = code
  withLock r.endedLock:
    node.next = r.endedRoutes
    r.endedRoutes = node

proc routeEndCause*(r: RemoteSrc, consumer, route: string): Opt[ErrorCode] =
  ## The code of `noteRouteEnd`, for the Runtime thread; none for a route that
  ## did not end here, or whose end the engine knows.
  withLock r.endedLock:
    var cur = r.endedRoutes
    while cur != nil:
      if cur.consumer == cstring(consumer) and cur.route == cstring(route):
        result = Opt.some(cur.code)
        break
      cur = cur.next

proc forgetRouteEnd(r: RemoteSrc, consumer, route: string) =
  withLock r.endedLock:
    var p = addr r.endedRoutes
    while p[] != nil:
      let cur = p[]
      if cur.consumer == cstring(consumer) and cur.route == cstring(route):
        p[] = cur.next
        free(cur)
      else:
        p = addr cur.next

proc freeRouteEnds(r: RemoteSrc) =
  withLock r.endedLock:
    while r.endedRoutes != nil:
      let cur = r.endedRoutes
      r.endedRoutes = cur.next
      free(cur)

proc closeEngineRoute(
    r: RemoteSrc, consumer, attempt, routeId: string, code: ErrorCode
) =
  ## Ends the engine's record of a route that ended here, on the caller's thread.
  when defined(lcnTestHooks):
    let began = getMonoTime()
    while getMonoTime() - began <
        initDuration(milliseconds = lateCloseMsForTests.load(moAcquire)):
      sleep(1)
  if r.engine != nil:
    discard r.engine.call(
      plumbing.Request(
        kind: rqCloseRemoteRoute,
        origin: moduleOrigin(consumer),
        attempt: attempt,
        route: routeId,
        code: code,
      )
    )
  r.forgetRouteEnd(consumer, routeId)

proc encodeBindingInput*(
    runtimeId, host: string, port: uint16, serverName = "", profile = RemoteTlsTcp
): seq[byte] =
  ## [SPEC CA §3.7; RUNTIME §9.3.8; PLAN-C1] Encodes one canonical
  ## deterministic-CBOR `logos.capability_authority.remote_binding_input`
  ## for Mutual Runtime Enrollment (`admission` omitted).
  let sn =
    if serverName.len > 0:
      Opt.some(serverName)
    else:
      Opt.none(string)
  let addrVal =
    if profile in [RemoteQuic, RemoteOpenQuic]:
      ca_types.LogosNSRuntimeRemoteListenerAddress(
        kind:
          ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Quic_runtime_address,
        arm_logos_NS_runtime_Quic_runtime_address: ca_types.LogosNSRuntimeQuicRuntimeAddress(
          host: host, port: port, server_name: sn, profile: profile
        ),
      )
    else:
      ca_types.LogosNSRuntimeRemoteListenerAddress(
        kind:
          ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
        arm_logos_NS_runtime_Tls_tcp_runtime_address: ca_types.LogosNSRuntimeTlsTcpRuntimeAddress(
          host: host, port: port, server_name: sn, profile: profile
        ),
      )
  ca_types
    .encode(
      ca_types.LogosNSCapabilityAuthorityRemoteBindingInput(
        runtime_instance_id: runtimeId, address: addrVal
      )
    )
    .get(@[])

proc nowWallMs(): uint64 =
  let t = getTime()
  let s = t.toUnix()
  let base =
    if s <= 0:
      0'i64
    else:
      s * 1000'i64 + int64(t.nanosecond div 1_000_000)
  when defined(lcnTestHooks):
    let shifted = base + wallOffsetMsForTests.load(moAcquire)
    if shifted <= 0:
      return 0'u64
    uint64(shifted)
  else:
    if base <= 0:
      return 0'u64
    uint64(base)

func clampedRemainingMs*(
    deadlineWallMs, nowWallMs, observedWallMs: uint64, observedMono, nowMono: MonoTime
): uint64 =
  ## [SPEC RUNTIME §9.3.16; CORE3C-F3] Remaining validity in ms clamped
  ## against both the current wall clock and monotonic elapsed time since
  ## `deadlineWallMs` was observed at `(observedWallMs, observedMono)`.
  if deadlineWallMs <= nowWallMs or deadlineWallMs <= observedWallMs:
    return 0'u64
  let wallRem = deadlineWallMs - nowWallMs
  let initRem = deadlineWallMs - observedWallMs
  let elapsedNs =
    if nowMono > observedMono:
      nowMono.ticks - observedMono.ticks
    else:
      0'i64
  let elapsedMs = uint64(elapsedNs div 1_000_000'i64)
  let monoRem =
    if initRem > elapsedMs:
      initRem - elapsedMs
    else:
      0'u64
  min(wallRem, monoRem)

func monoRemainingMs(deadline: Opt[MonoTime], nowMono: MonoTime): Opt[uint64] =
  if deadline.isNone:
    return Opt.none(uint64)
  if deadline.get <= nowMono:
    return Opt.some(0'u64)
  Opt.some(uint64((deadline.get.ticks - nowMono.ticks) div 1_000_000'i64))

proc authDeadlines(
    r: RemoteSrc, issuedAt: uint64, until: Opt[uint64]
): tuple[renew: Opt[MonoTime], deadline: Opt[MonoTime]] =
  ## [SPEC RUNTIME §9.3.8; Owner A4] Computes monotonic renewal and hard-expiry
  ## deadlines from `(issuedAt, validUntil)`: remaining lifetime is clamped to
  ## `[0, until - issuedAt]` so wall-clock rollback cannot extend a decision
  ## past its validity duration and cached decisions never re-arm a full TTL.
  if until.isNone:
    return (Opt.none(MonoTime), Opt.none(MonoTime))
  let nowW = nowWallMs()
  let maxTtl =
    if until.get > issuedAt:
      until.get - issuedAt
    else:
      0'u64
  let remU =
    if until.get > nowW:
      min(until.get - nowW, maxTtl)
    else:
      0'u64
  let remMs = int64(min(remU, uint64(high(int64) div 2_000_000)))
  let nowM = getMonoTime()
  let dl = nowM + initDuration(milliseconds = remMs)
  if remMs <= 0:
    return (Opt.none(MonoTime), Opt.some(dl))
  let ahead = askAheadMs(remMs, r.engine.evaluationDeadline.inMilliseconds)
  let ren = nowM + initDuration(milliseconds = max(remMs - ahead, 1'i64))
  (Opt.some(ren), Opt.some(dl))

proc randomBytes(n: int): Result[seq[byte], string] =
  var buf = newSeq[byte](n)
  if not urandom(buf):
    return err("the OS CSPRNG failed")
  ok(buf)

proc randomTicket32(): Result[seq[byte], string] =
  randomBytes(32)

func toErrorCode(v: uint8): ErrorCode =
  if int(v) <= ord(high(ErrorCode)):
    ErrorCode(v)
  else:
    ecTransport

proc authorize(
    r: RemoteSrc,
    consumer, attempt, targetRuntime: string,
    expectedRoot: Digest,
    bindingBytes: seq[byte],
    control: seq[byte] = @[],
    fresh = false,
    route = "",
    decideBy = Opt.none(MonoTime),
): tuple[
  verdict: AuthVerdict,
  issuedAt: uint64,
  until: Opt[uint64],
  grants: seq[string],
  error: EngineError,
  by: Opt[string],
  seq: uint64,
  inForce: bool,
] =
  ## [SPEC CA §3.7; RUNTIME §9.3.8; PLAN-C1] One evaluation of the consumer's
  ## `remote_use_scope` for exact `bindingBytes`. The outcome decides, never a
  ## code. For a route, `control` is the address it was returned through: both must
  ## be allowed, and the answer is that of both together [G1379].
  ## `by` is the evaluation's decision; none when nothing was evaluated.
  ## `seq`: the authority changes it is known to be as new as. With `route`,
  ## for a successor of that route's session [G1368]: `inForce` when the answer
  ## is the decision the engine has for it already, which it is while that has
  ## nearly its full validity, or when no other comes by `decideBy`.
  result.seq = r.authSeqAtomic.load(moAcquire)
  let rep = r.engine.call(
    plumbing.Request(
      kind: rqConnectRemoteAuth,
      origin: moduleOrigin(consumer),
      attempt: attempt,
      instance: targetRuntime,
      root: expectedRoot,
      payload: bindingBytes,
      remoteUseControl: control,
      rebuilt: fresh,
      route: route,
      decideBy: decideBy,
    )
  )
  let decided = rep.answers.len == 1
  if decided:
    result.by = Opt.some(rep.answers[0].decisionId)
  if rep.error.isSome:
    result.error = rep.error.get
    if decided and rep.answers[0].outcome in {azAllow, azDeny}:
      result.verdict = avRefuse
  else:
    result.verdict = avAllow
    if decided:
      result.issuedAt = rep.answers[0].issuedAt
      result.until = rep.answers[0].validUntil
      result.grants = rep.answers[0].grants
    elif rep.remoteUseUntil.isSome:
      result.inForce = true
      result.issuedAt = rep.remoteUseIssuedAt
      result.until = rep.remoteUseUntil

func shown(runtime: string): string =
  ## A Runtime named by a module or a peer, for a diagnostic: the contract lets
  ## the id be any text.
  if isRuntimeId(runtime): runtime else: "(no Runtime id)"

proc noteRefused(r: RemoteSrc, consumer, targetRuntime, what, how: string) =
  ## [SPEC RUNTIME l.3140-3155] A `connect_remote` this Runtime refuses itself,
  ## kept for its observation: an enrollment failure (RUN-0587, l.3144), and a
  ## refusal under a decision apart from no decision (RUN-0589, l.3146). The
  ## Runtime is the one the consumer asked for. Refusals of the same consumer
  ## and kind are folded (`failfold.nim`), since a module may ask in a loop: all
  ## that are not enrolled together, and all for want of a credential; the others
  ## per Runtime, of which there are no more than are enrolled.
  r.tell(
    SrcMsg(
      kind: smRefused,
      textA: consumer,
      textB: (if what in OfAnyRuntime: what
      else: what & " " & targetRuntime),
      textC:
        "connect_remote to the Runtime " & shown(targetRuntime) & ": " & how &
        " for consumer " & consumer,
    )
  )

proc noteFull(r: RemoteSrc, consumer, targetRuntime: string, ans: SrcReply) =
  ## [SPEC RUNTIME l.3427-3440 (RUN-1326)] A dial refused at a limit
  ## (`outgoingRefusal`) is observed as that, apart from a refusal under a
  ## decision and from no decision.
  if ans.flag:
    r.noteRefused(consumer, targetRuntime, "limit", ans.msg)

proc runJobs(r: RemoteSrc, jobs: var Channel[EngineJob]) =
  while true:
    let j = jobs.recv()
    if j.stop:
      return
    if j.renewSession:
      let a = r.authorize(
        j.consumer,
        j.attempt,
        j.target,
        j.root,
        j.bindingBytes,
        j.control,
        fresh = true,
        route = j.route,
        decideBy = Opt.some(j.decideBy),
      )
      let inst = r.ask(
        SrcMsg(
          kind: smInstallRenewal,
          u64: j.run,
          u64b: j.connId,
          u64c: j.revision,
          textA: j.consumer,
          textB: j.route,
          bytesA: j.respBytes,
          authSeq: j.targetExpiresAt,
          authIssuedAt: a.issuedAt,
          authUntil: a.until,
          verdict: a.verdict,
        )
      )
      if inst.ok and inst.flag and r.engine != nil:
        discard r.engine.call(
          plumbing.Request(
            kind: rqUpdateSrcRoute,
            origin: moduleOrigin(j.consumer),
            attempt: j.attempt,
            route: j.route,
            conn: inst.sharedConn,
            expiresAt: inst.expiresAt,
            routeRev: inst.rev,
            sessionContinued: true,
            sessionExpiresAt: inst.sessionExpiresAt,
            sessionValidForMs: inst.sessionValidForMs,
            remoteUseTarget: j.target,
            remoteUseBinding:
              (if a.inForce or inst.bytesC != j.control: @[]
              else: j.bindingBytes),
            remoteUseControl: inst.bytesC,
            remoteUseIssuedAt: a.issuedAt,
            remoteUseUntil: a.until,
            remoteUseGrants: a.grants,
            authSeq: a.seq,
          )
        )
      elif inst.ok and inst.expiresAt.isSome and r.engine != nil:
        discard r.engine.call(
          plumbing.Request(
            kind: rqUpdateSrcRoute,
            origin: moduleOrigin(j.consumer),
            attempt: j.attempt,
            route: j.route,
            expiresAt: inst.expiresAt,
            routeRev: inst.rev,
            remoteUseControl: inst.bytesC,
            sessionContinued: false,
          )
        )
      r.tell(
        SrcMsg(
          kind: smCompleteAsyncRenew,
          u64: j.asyncId,
          flag: inst.ok,
          bytesA: inst.bytes,
          textA: inst.msg,
        )
      )
      continue
    if j.updateRouteExpiry:
      when defined(lcnTestHooks):
        atOpenStage(osReport)
      if j.expiresAt.isSome and r.engine != nil:
        discard r.engine.call(
          plumbing.Request(
            kind: rqUpdateSrcRoute,
            origin: moduleOrigin(j.consumer),
            attempt: j.attempt,
            route: j.route,
            expiresAt: j.expiresAt,
            routeRev: j.routeRev,
            remoteUseControl: j.control,
            sessionContinued: false,
          )
        )
      if j.asyncId != 0:
        r.tell(
          SrcMsg(
            kind: smCompleteAsyncRenew, u64: j.asyncId, flag: true, bytesA: j.respBytes
          )
        )
      continue
    if j.bid != 0 or j.openAssocId != 0:
      let a = r.authorize(
        j.consumer,
        j.attempt,
        j.target,
        j.root,
        j.bindingBytes,
        fresh = true,
        decideBy = (if j.hurried: Opt.some(j.decideBy) else: Opt.none(MonoTime)),
      )
      r.tell(
        SrcMsg(
          kind: smReauthorized,
          u64: j.bid,
          u64b: j.openAssocId,
          authSeq: j.authSeq,
          authIssuedAt: a.issuedAt,
          authUntil: a.until,
          verdict: a.verdict,
        )
      )
      continue
    let closeCode = if j.closeCode != ecOk: j.closeCode else: ecNotReady
    r.closeEngineRoute(j.consumer, j.attempt, j.route, closeCode)
    if j.asyncId != 0:
      r.tell(SrcMsg(kind: smRouteClosed, u64: j.asyncId))
    var waiting = j.reply
    answer(waiting, j.answer)

proc engineMain(r: RemoteSrc) {.thread.} =
  r.runJobs(r.engineJobs)

proc closeMain(r: RemoteSrc) {.thread.} =
  r.runJobs(r.closeJobs)

# Route descriptor validation (pure) ---------------------------------------------------------

func inconsistent(why: string): InvocationFailure =
  ## [SPEC RUNTIME §9.3.13, §9.3.16] What a Runtime returned does not hold.
  InvocationFailure(code: ecTransport, message: Opt.some(why))

func checkRemoteDescriptor(
    rec: LogosNSRuntimeControlRouteRecord,
    expectedTargetRuntime: string,
    expectedProfile = RemoteTlsTcp,
): Result[
    tuple[
      host: string,
      port: uint16,
      serverName: string,
      profile: string,
      provider: string,
      runtime: string,
      ticket: seq[byte],
      contract: Digest,
      expiresAt: uint64,
    ],
    InvocationFailure,
] =
  ## [SPEC RUNTIME l.2879-2904, §9.3.13; RUN-0532, RUN-0538] Validate the remote
  ## invocation descriptor before returning the route to the consumer: one that
  ## does not hold is TRANSPORT_ERROR.
  if rec.invocation.isNone:
    return err(inconsistent("remote route record has no invocation descriptor"))
  let inv = rec.invocation.get
  if inv.kind != LogosNSRuntimeControlInvocationDescriptorKind.Case1:
    return
      err(inconsistent("remote route descriptor is not a remote-transport descriptor"))
  let d = inv.arm_1
  if d.runtime != expectedTargetRuntime:
    return err(inconsistent("remote route descriptor names another Runtime"))
  if d.provider != rec.target_provider.provider:
    return err(inconsistent("remote route descriptor names another provider"))
  if d.endpoint.isQuic:
    return err(inconsistent("remote route descriptor selects an unsupported profile"))
  let t = d.endpoint.tlsTcp
  if t.profile != expectedProfile:
    return err(inconsistent("remote route descriptor has a mismatching profile"))
  if d.ticket.len == 0:
    return err(inconsistent("remote route descriptor has an empty ticket"))
  if rec.expected_contract.isNone:
    return err(inconsistent("remote route record has no expected_contract"))
  let root = toDigest(rec.expected_contract.get.schema_root).valueOr:
    return err(inconsistent("remote route expected_contract root is not 32 bytes"))
  if rec.expires_at.isNone:
    return err(inconsistent("remote route record has no expires_at"))
  ok(
    (
      t.host,
      uint16(t.port),
      t.server_name.get(""),
      t.profile,
      rec.module,
      d.runtime,
      d.ticket,
      root,
      rec.expires_at.get,
    )
  )

proc wipeTicket(rec: var LogosNSRuntimeControlRouteRecord) =
  ## The ticket of a decoded record; the consumer's response keeps its own.
  if rec.invocation.isSome and
      rec.invocation.get.kind == LogosNSRuntimeControlInvocationDescriptorKind.Case1:
    wipe(rec.invocation.get.arm_1.ticket)

proc encodeCallFrame(
    b: RemoteBindingObj, bare: string, params: openArray[byte]
): Result[tuple[id: uint64, frame: seq[byte]], InvocationFailure] =
  let val = decodePayload(params).valueOr:
    return err(toFailure(error))
  let sent =
    if b.openAssoc != nil:
      session.request(b.openAssoc.conn, bare, val)
    else:
      session.request(b.conn, bare, val)
  if sent.isErr:
    return
      err(InvocationFailure(code: sent.error.code, message: Opt.some(sent.error.msg)))
  ok((sent.get[0], sent.get[1]))

proc encodeAssocCallFrame(
    a: OpenAssoc, bare: string, params: openArray[byte]
): Result[tuple[id: uint64, frame: seq[byte]], InvocationFailure] =
  let val = decodePayload(params).valueOr:
    return err(toFailure(error))
  let sent = session.request(a.conn, bare, val).valueOr:
    return err(InvocationFailure(code: error.code, message: Opt.some(error.msg)))
  ok((sent[0], sent[1]))

proc closedRoute(bare: string, params: seq[byte]): string =
  ## The route a `close_route` request names; empty for any other call, and for
  ## a request that does not decode.
  if bare == "close_route":
    let req = LogosNSRuntimeControlCloseRouteRequest.decode(params)
    if req.isOk:
      result = req.get.route

proc closeDeadline(caller: Opt[MonoTime]): Opt[MonoTime] =
  ## [SPEC INTERFACE l.2036; IMPL; G1352] When a `close_route` sent now ends
  ## TIMEOUT: at the caller's limit, or at this Runtime's own if that is sooner.
  var ms = CloseCallMs
  when defined(lcnTestHooks):
    let asked = closeCallMsForTests.load(moAcquire)
    if asked > 0:
      ms = asked
  let own = getMonoTime() + initDuration(milliseconds = ms)
  Opt.some(
    if caller.isSome:
      min(caller.get, own)
    else:
      own
  )

const AssocCertOver = "the certificate of the Open Admission connection expired"

proc openAssocOver(a: OpenAssoc): bool =
  ## Whether the association carries nothing any more: closed, or the target's
  ## certificate is at its deadline [SPEC TRANSPORT §8.4].
  a == nil or a.closed or
    (a.certDeadlineMs.isSome and nowWallMs() >= a.certDeadlineMs.get)

proc reauthorizeOpenAssoc(r: RemoteSrc, st: var ActorState, a: OpenAssoc)

proc closeOpenAssoc(
  r: RemoteSrc,
  st: var ActorState,
  a: OpenAssoc,
  code: ErrorCode,
  msg: string,
  cause = flRemote,
  closeRemote = true,
  releaseTarget = true,
)

proc outgoingRefusal(r: RemoteSrc, st: ActorState, consumer: string): Opt[SrcReply] =
  ## [SPEC TRANSPORT §8.6 (TRN-0378, TRN-0381); IMPL] The refusal of one more
  ## Open Admission association for `consumer`, if a limit is reached: those live
  ## and those being opened count alike. Exhaustion is MODULE_ERROR (RUNTIME
  ## l.3593; INTERFACE l.2009). `flag` tells `openRcConn` that it is this one.
  let limits = r.engine.limits
  var all, its = 0
  for a in st.openAssocsById.values:
    inc all
    if a.consumer == consumer:
      inc its
  for k in st.openPending.keys:
    inc all
    if k.consumer == consumer:
      inc its
  let whose =
    if its >= limits.openMaxOutgoingPerConsumer:
      "one consumer"
    elif all >= limits.openMaxOutgoing:
      "this Runtime"
    else:
      return Opt.none(SrcReply)
  var full = refusal(
    ecModule,
    "the limit of Open Admission associations of " & whose & " is reached",
    flOwn,
  )
  full.flag = true
  Opt.some(full)

proc maybeCloseOpenAssoc(r: RemoteSrc, st: var ActorState, a: OpenAssoc) =
  if a == nil or a.closed:
    return
  if a.bindingIds.len == 0 and a.activeRouteIds.len == 0 and a.calls.len == 0:
    r.closeOpenAssoc(
      st, a, ecNotReady, "the Open Admission Control association closed", flOwn
    )

proc attachOpenBinding(st: var ActorState, a: OpenAssoc, b: RemoteBindingObj): uint64 =
  inc st.nextBindingId
  b.id = st.nextBindingId
  b.gate = newGate()
  b.openAssoc = a
  b.run = a.run
  b.connId = a.connId
  b.connOpen = true
  b.targetHeld = false # owned by `OpenAssoc`
  if not b.exempt:
    a.exempt = false
    if b.authSeq >= a.authSeq:
      a.authSeq = b.authSeq
      a.authUntil = b.authUntil
      a.authRenewMono = b.authRenewMono
      a.authDeadlineMono = b.authDeadlineMono
      a.authExpired = false
  st.bindings[b.id] = b
  a.bindingIds.incl(b.id)
  b.id

# Actor-thread state operations (actorThread ONLY) -------------------------------------------

proc laneOf(st: var ActorState, consumer, attempt: string, kind: LaneKind): ptr CbLane =
  ## The attempt's lane, made when first needed; nil when it cannot start.
  let k = (consumer, attempt)
  var lanes = st.lanes.getOrDefault(k)
  if lanes[kind] == nil:
    lanes[kind] = newLane()
    if lanes[kind] != nil:
      st.lanes[k] = lanes
  lanes[kind]

proc reapLanes(r: RemoteSrc) =
  var left: ptr CbLane = nil
  while r.stopped != nil:
    let l = r.stopped
    r.stopped = l.next
    if not l.reap():
      l.next = left
      left = l
  r.stopped = left

proc stopLanes(r: RemoteSrc, st: var ActorState, consumer, attempt: string) =
  let k = (consumer, attempt)
  if k notin st.lanes:
    return
  for l in st.lanes.getOrDefault(k):
    if l != nil:
      l.stop()
      l.next = r.stopped
      r.stopped = l
  st.lanes.del(k)

proc settleLanes(r: RemoteSrc, st: var ActorState, consumer, attempt: string) =
  ## The lanes go with the attempt's last binding and prepared call.
  r.reapLanes()
  if (consumer, attempt) notin st.lanes:
    return
  for b in st.bindings.values:
    if b.consumer == consumer and b.attempt == attempt:
      return
  for a in st.asyncs.values:
    if a.binding.consumer == consumer and a.binding.attempt == attempt:
      return
  r.stopLanes(st, consumer, attempt)

proc dropConn(r: RemoteSrc, st: var ActorState, b: RemoteBindingObj) =
  ## [RUN-0341; A4] The target process closes the connection too, once.
  if b.connOpen:
    b.connOpen = false
    r.sup.post(b.run, [toMessage(LcnRchCloseConn(id: b.connId))])
  st.byConn.del((b.run, b.connId))

proc closeSent(r: RemoteSrc, st: var ActorState, k: CloseKey) =
  ## [IMPL; G573] One more of `closeAtTarget`'s calls for `k`.
  st.closes.mgetOrPut(k, CloseTally()).open.inc
  discard r.closesOpen.fetchAdd(1)

proc closeEnded(
    r: RemoteSrc,
    st: var ActorState,
    k: CloseKey,
    route: string,
    closed: bool,
    refusal = Opt.none(ErrorCode),
) =
  ## [IMPL; G573] One of `closeAtTarget`'s calls for `k` has its outcome:
  ## `closed`, refused (`refusal`), or no answer. Once all of `k`'s have one,
  ## the routes that Runtime did not close are recorded, in one line for that
  ## stop and that Runtime: each stays ready there until its expiry. Nothing
  ## is recorded once the Runtime closes (`smStop`), and never a ticket. The
  ## route identifier is that Runtime's text (I95).
  var line = ""
  var found, done = false
  st.closes.withValue(k, t):
    found = true
    dec t.open
    if not closed:
      t.notClosed.add(route)
      if refusal.isSome:
        inc t.refused
        t.refusal = refusal.get
    if t.open <= 0:
      done = true
      let n = t.notClosed.len
      if n > 0 and not st.closingDown:
        line =
          "close_route at the Runtime " & shown(k[2]) & " for consumer " & k[0] & ": " &
          $n & (if n == 1: " route" else: " routes") & " ended here not closed there (" &
          $t.refused & " refused" &
          (if t.refused > 0: ", the last " & $t.refusal else: "") & ", " &
          $(n - t.refused) & " not answered): route " &
          supplied(t.notClosed[0], shown(k[2])) &
          (if n > 1: " and " & $(n - 1) & " more" else: "")
  if done:
    st.closes.del(k)
  if line.len > 0:
    r.engine.diagnose(line)
  if found:
    discard r.closesOpen.fetchSub(1)

proc keepForLast(st: var ActorState, b: RemoteBindingObj) =
  ## [IMPL; G573] A Runtime that sees a connection end may refuse a call it has
  ## just read there. So the connection outlives its binding, out of the
  ## consumer's reach, until `closeAtTarget`'s calls are answered: until the
  ## consumer's stop deadline when it stops, and for `LastCallMs` at least. It
  ## holds the binding's use of the target process meanwhile, which would
  ## otherwise stop it after its idle grace (`remotesup.TargetIdleGrace`).
  if not b.connOpen:
    return
  var calls: seq[tuple[id: uint64, route: string]]
  for pc in b.calls.values:
    if pc.closing and not pc.done:
      calls.add((pc.id, pc.route))
  if calls.len == 0:
    return
  for c in calls:
    b.calls.del(c.id)
  var until = getMonoTime() + initDuration(milliseconds = LastCallMs)
  if b.stopDeadline.isSome and b.stopDeadline.get > until:
    until = b.stopDeadline.get
  b.connOpen = false
  st.lastCalls[(b.run, b.connId)] = LastCalls(
    calls: calls,
    until: until,
    consumer: b.consumer,
    attempt: b.attempt,
    targetRuntime: b.targetRuntime,
    targetKey: b.targetKey,
    targetHeld: b.targetHeld,
  )
  b.targetHeld = false

proc endLast(
    r: RemoteSrc,
    st: var ActorState,
    k: (uint64, uint64),
    closeConn = true,
    release = true,
) =
  ## [IMPL; G573] A connection `keepForLast` kept ends: this side closes it
  ## unless it ended (`closeConn`), and its use of the target process goes
  ## unless the process is gone (`release`). A call it still has is not
  ## answered.
  var l: LastCalls
  if not st.lastCalls.pop(k, l):
    return
  for c in l.calls:
    r.closeEnded(st, (l.consumer, l.attempt, l.targetRuntime), c.route, closed = false)
  if closeConn:
    r.sup.post(k[0], [toMessage(LcnRchCloseConn(id: k[1]))])
  if release and l.targetHeld:
    r.sup.releaseTarget(l.targetRuntime, k[0], key = l.targetKey)

proc onLastFrame(
    r: RemoteSrc, st: var ActorState, k: (uint64, uint64), frame: openArray[byte]
) =
  ## A frame on a connection kept by `keepForLast`: whether it answers one of
  ## those calls, and whether the route was closed or the request refused.
  var m = decodeMessage(frame, defaultLimits().payloadDepth)
  if m.isErr:
    r.endLast(st, k) # what does not decode ends it too
    return
  if m.get.kind != mkResponse:
    return
  let id = m.get.response.id
  let closed = m.get.response.ok
  var refusal = Opt.none(ErrorCode)
  if closed:
    wipe(m.get.response.resultMap)
  else:
    refusal = Opt.some(m.get.response.failure.code)
    wipe(m.get.response.failure)
  var key: CloseKey
  var route = ""
  var found, answered = false
  st.lastCalls.withValue(k, l):
    for i, c in l.calls:
      if c.id == id:
        found = true
        route = c.route
        key = (l.consumer, l.attempt, l.targetRuntime)
        l.calls.delete(i)
        break
    answered = l.calls.len == 0
  if found:
    r.closeEnded(st, key, route, closed, refusal)
  if answered:
    r.endLast(st, k)

proc authOver(deadline: Opt[MonoTime], until: Opt[uint64]): bool =
  ## [SPEC CA §5 l.642] Whether a decision is over, by whichever clock says so
  ## first: the monotonic one may stand still while the machine sleeps.
  (deadline.isSome and getMonoTime() >= deadline.get) or
    (until.isSome and nowWallMs() >= until.get)

proc dropBinding(r: RemoteSrc, st: var ActorState, b: RemoteBindingObj) =
  ## Nothing of the binding is left: its connection, its use of the target
  ## process and its record go. For Open Admission bindings, the shared Control
  ## association stays alive while any sibling binding or active route remains.
  b.phase = bpReleased
  let assoc = b.openAssoc
  if assoc != nil:
    b.openAssoc = nil
    b.connOpen = false
    assoc.bindingIds.excl(b.id)
    for reqId in toSeq(b.calls.keys):
      assoc.calls.del(reqId)
    for subId in toSeq(b.subs.keys):
      assoc.subs.del(subId)
  else:
    st.keepForLast(b)
    discard b.conn.close()
    r.dropConn(st, b)
    if b.targetHeld:
      b.targetHeld = false
      r.sup.releaseTarget(b.targetRuntime, b.run, key = b.targetKey)
  for ps in b.subs.values:
    drop(ps.gate)
  b.subs.clear()
  for g in b.ended.values:
    drop(g)
  b.ended.clear()
  drop(b.gate)
  b.gate = nil
  st.bindings.del(b.id)
  if assoc != nil:
    r.maybeCloseOpenAssoc(st, assoc)
    if not assoc.closed and assoc.bindingIds.len == 0 and not assoc.exempt:
      if assoc.authSeq != st.authSeq or authOver(
        assoc.authDeadlineMono, assoc.authUntil
      ):
        r.reauthorizeOpenAssoc(st, assoc)
  r.settleLanes(st, b.consumer, b.attempt)

proc unhold(r: RemoteSrc, st: var ActorState, b: RemoteBindingObj) =
  dec b.holds
  if b.released and b.holds == 0 and b.phase != bpReleased:
    r.dropBinding(st, b)

proc forget(r: RemoteSrc, st: var ActorState, a: AsyncEntry) =
  ## A released call whose completion, if it owes one, was handed over.
  st.asyncs.del(a.id)
  drop(a.gate)
  a.gate = nil
  r.settleLanes(st, a.binding.consumer, a.binding.attempt)

proc decide(a: AsyncEntry): bool =
  ## [SPEC INTERFACE l.2019-2021] Whether this outcome is the call's first.
  result = not a.decided
  a.decided = true
  a.deadline = Opt.none(MonoTime)
  if result and a.reqId.isSome:
    a.binding.calls.del(a.reqId.get)

proc complete(
    r: RemoteSrc,
    st: var ActorState,
    a: AsyncEntry,
    outcome: Result[seq[byte], InvocationFailure],
) =
  ## Hands the decided call's one completion over.
  a.posted = true
  let b = a.binding
  let l = st.laneOf(b.consumer, b.attempt, lkCompletions)
  if l == nil:
    a.gate.shut() # [IMPL] no thread is left to run it on
  else:
    var j = CbJob(
      kind: ckComplete,
      gate: a.gate,
      complete: a.complete,
      userData: a.userData,
      ok: outcome.isOk,
    )
    if outcome.isOk:
      j.bytes = outcome.get
    else:
      j.failure = outcome.error
    l.post(j)
  r.unhold(st, b)
  if a.released:
    r.forget(st, a)

proc giveUp(r: RemoteSrc, a: OpenAssoc, reqId: uint64) =
  a.calls.del(reqId)
  let frame = a.conn.cancel(reqId)
  discard a.conn.abandon(reqId)
  if frame.isSome and a.connOpen and not a.closed:
    r.sup.post(a.run, [toMessage(LcnRchRcOut(id: a.connId, frame: frame.get))])

proc giveUp(r: RemoteSrc, b: RemoteBindingObj, reqId: uint64) =
  ## [SPEC TRANSPORT §3.4, §6; INTERFACE l.2031-2034] The target is asked to
  ## cancel, and its late answer is still correlated.
  if b.openAssoc != nil:
    r.giveUp(b.openAssoc, reqId)
    return
  let frame = b.conn.cancel(reqId)
  discard b.conn.abandon(reqId)
  if frame.isSome and b.connOpen:
    r.sup.post(b.run, [toMessage(LcnRchRcOut(id: b.connId, frame: frame.get))])

proc closeUnanswered(
  r: RemoteSrc,
  st: var ActorState,
  consumer, targetRuntime, route: string,
  then: sink EngineJob,
): bool

proc failCall(
    r: RemoteSrc,
    st: var ActorState,
    consumer, targetRuntime: string,
    pc: PendingCall,
    ans: SrcReply,
) =
  ## Ends a synchronous call that got no answer. An unanswered `close_route`
  ## returns when the route has ended everywhere here (`closeUnanswered`).
  if r.closeUnanswered(
    st, consumer, targetRuntime, pc.route, EngineJob(reply: pc.reply, answer: ans)
  ):
    pc.reply = nil
  else:
    answer(pc.reply, ans)

proc endCall(
    r: RemoteSrc, st: var ActorState, a: AsyncEntry, code: ErrorCode, why: string
) =
  ## [SPEC INTERFACE l.2022-2030] A cancellation, a timeout or a binding
  ## failure, unless the call already has an outcome. Nothing waits for the
  ## target.
  if not a.decide():
    return
  if a.reqId.isSome and a.binding.phase in {bpOpen, bpStopping}:
    r.giveUp(a.binding, a.reqId.get)
  let failure = InvocationFailure(code: code, message: Opt.some(why))
  a.failure = Opt.some(failure)
  if not r.closeUnanswered(
    st, a.binding.consumer, a.binding.targetRuntime, a.route, EngineJob(asyncId: a.id)
  ):
    r.complete(st, a, Result[seq[byte], InvocationFailure].err(failure))

proc endSub(
    r: RemoteSrc, st: var ActorState, b: RemoteBindingObj, id: uint64, code: ErrorCode
) =
  ## [SPEC INTERFACE l.1474-1481] The binding ends an active subscription: no
  ## handler begins from now on, and the registration, if there is one, hears
  ## of it once.
  let ps = b.subs.getOrDefault(id)
  if ps == nil:
    return
  b.subs.del(id)
  ps.gate.shut()
  b.ended[id] = ps.gate
  if b.subEndHandler.isNil:
    return
  let l = st.laneOf(b.consumer, b.attempt, lkEvents)
  if l != nil:
    l.post(
      CbJob(
        kind: ckSubEnd,
        gate: b.gate,
        subEndFn: b.subEndHandler,
        userData: b.subEndData,
        subId: LogosSubscriptionId(id),
        code: code,
      )
    )

proc handleMsg(r: RemoteSrc, st: var ActorState, m: var SrcMsg): bool

proc settleHeld(
    r: RemoteSrc, st: var ActorState, b: RemoteBindingObj, refused: Opt[SrcReply]
) =
  ## The operations that waited for the binding's evaluation run, or are
  ## refused.
  var held = move b.held
  b.held.setLen(0)
  for m in held.mitems:
    if refused.isNone:
      discard r.handleMsg(st, m)
    elif m.kind == smSubmitAsync:
      let a = st.asyncs.getOrDefault(m.u64)
      if a != nil:
        r.endCall(st, a, refused.get.code, refused.get.msg)
    else:
      answer(m.reply, refused.get)

proc hurriedBy(r: RemoteSrc, deadline: Opt[MonoTime], expired: bool): Opt[MonoTime] =
  ## [IMPL; G1368, G1491] When an evaluation asked for now is given up, so that
  ## another one can follow before the decision in force ends at `deadline`; none:
  ## it has the whole evaluation deadline.
  if deadline.isNone or expired:
    return Opt.none(MonoTime)
  let now = getMonoTime()
  let time = hurriedNs(
    (deadline.get - now).inNanoseconds, r.engine.evaluationDeadline.inNanoseconds
  )
  if time.isSome:
    Opt.some(now + initDuration(nanoseconds = time.get))
  else:
    Opt.none(MonoTime)

proc askAgainAt(renew, deadline: Opt[MonoTime]): Opt[MonoTime] =
  ## [IMPL; G1368, G1491] After an evaluation without an answer: when the next is
  ## asked for, unless one is due already (`renew`).
  if renew.isSome or deadline.isNone:
    return renew
  let now = getMonoTime()
  let again = askAgainNs((deadline.get - now).inNanoseconds)
  if again.isSome:
    Opt.some(now + initDuration(nanoseconds = again.get))
  else:
    Opt.none(MonoTime)

proc endSubsOf(r: RemoteSrc, st: var ActorState, b: RemoteBindingObj) =
  ## [SPEC RUNTIME §9.3.8 l.2851; IMPL-DECISION G1491] The remote-use decision
  ## under the binding ended without a replacement: its subscriptions end
  ## `NOT_AUTHORISED`, now and not when the authority has answered. The binding
  ## itself carries nothing, and waits for that answer.
  b.heldEvents.setLen(0)
  var subs: seq[PendingSub]
  for ps in b.subs.values:
    subs.add(ps)
  for ps in subs:
    let oa = b.openAssoc
    let fr =
      if oa != nil:
        oa.conn.unsubscribe(ps.id)
      else:
        b.conn.unsubscribe(ps.id)
    if fr.isOk:
      let (run, conn) =
        if oa != nil:
          (oa.run, oa.connId)
        else:
          (b.run, b.connId)
      r.sup.post(run, [toMessage(LcnRchRcOut(id: conn, frame: fr.get))])
    if oa != nil:
      oa.subs.del(ps.id)
    if ps.done:
      r.endSub(st, b, ps.id, ecNotAuthorised)
    else:
      ps.done = true
      b.subs.del(ps.id)
      drop(ps.gate)
      answer(ps.reply, refusal(ecNotAuthorised, "not authorised", flOwn))

proc current(st: ActorState, b: RemoteBindingObj): bool =
  ## [SPEC CA l.928-931, l.942; RUNTIME §9.3.8] Whether the decision under the
  ## binding is as new as the last change heard of, and still valid.
  b.exempt or (
    b.authSeq == st.authSeq and not b.authExpired and
    not authOver(b.authDeadlineMono, b.authUntil)
  )

proc reauthorizeOpenAssoc(r: RemoteSrc, st: var ActorState, a: OpenAssoc) =
  ## [SPEC RUNTIME §9.3.8, §9.3.9.2; CA §8; CORE3D-F2] Re-evaluates source
  ## `remote_use_scope` for a retained Open Admission Control association whose
  ## `connect_remote` binding handles have all been released (`bindingIds.len == 0`).
  if a.authAsked or a.closed or a.exempt or not r.engineStarted:
    return
  let by = r.hurriedBy(a.authDeadlineMono, a.authExpired)
  a.authAsked = true
  a.authHurried = by.isSome
  when defined(lcnTestHooks):
    r.reevaluationsForTests += 1
  r.postEngine(
    EngineJob(
      hurried: by.isSome,
      decideBy: by.get(MonoTime()),
      openAssocId: a.id,
      authSeq: st.authSeq,
      consumer: a.consumer,
      attempt: a.attempt,
      target: a.targetRuntime,
      root: a.expectedRoot,
      bindingBytes: a.bindingBytes,
    )
  )

proc reauthorize(r: RemoteSrc, st: var ActorState, b: RemoteBindingObj) =
  ## [SPEC CA l.931-941; RUNTIME §9.3.8] Asks for a new `remote_use_scope`
  ## decision for `b.bindingBytes`; `smReauthorized` brings it. One at a time.
  if b.authAsked or b.phase != bpOpen:
    return
  if not r.engineStarted:
    r.settleHeld(
      st, b, Opt.some(refusal(ecModule, "no thread is left to ask for a decision"))
    )
    return
  let by = r.hurriedBy(b.authDeadlineMono, b.authExpired)
  b.authAsked = true
  b.authHurried = by.isSome
  when defined(lcnTestHooks):
    r.reevaluationsForTests += 1
  r.postEngine(
    EngineJob(
      hurried: by.isSome,
      decideBy: by.get(MonoTime()),
      bid: b.id,
      authSeq: st.authSeq,
      consumer: b.consumer,
      attempt: b.attempt,
      target: b.targetRuntime,
      root: b.expectedRoot,
      bindingBytes: b.bindingBytes,
    )
  )

proc waitsForAuthority(
    r: RemoteSrc, st: var ActorState, b: RemoteBindingObj, m: var SrcMsg
): bool =
  ## Whether protected operation `m` was put aside until the binding's decision
  ## is current again.
  if b.phase != bpOpen or st.current(b):
    return false
  b.held.add(move m)
  r.reauthorize(st, b)
  true

proc postEvent(
    r: RemoteSrc,
    st: var ActorState,
    b: RemoteBindingObj,
    ps: PendingSub,
    name: string,
    data: sink seq[byte],
) =
  let l = st.laneOf(b.consumer, b.attempt, lkEvents)
  if l != nil:
    l.post(
      CbJob(
        kind: ckEvent,
        gate: ps.gate,
        outer: b.gate,
        eventFn: ps.handler,
        userData: ps.userData,
        eventName: name,
        bytes: data,
      )
    )

proc failBinding(
    r: RemoteSrc,
    st: var ActorState,
    b: RemoteBindingObj,
    code: ErrorCode,
    msg: string,
    cause = flRemote,
    began = code,
    ended = ecModule,
) =
  ## `code` for the operations from now on, `began` for the calls in flight,
  ## `ended` for the subscriptions.
  if b.phase in {bpFailed, bpReleased}:
    return
  b.phase = bpFailed
  b.failCode = code
  b.failMsg = msg
  b.failCause = cause
  if b.openAssoc != nil:
    for reqId in toSeq(b.calls.keys):
      b.openAssoc.calls.del(reqId)
    for subId in toSeq(b.subs.keys):
      b.openAssoc.subs.del(subId)
    b.connOpen = false
  else:
    discard b.conn.close()
    r.dropConn(st, b)
  inc b.holds # it outlives the calls completed here
  b.heldEvents.setLen(0)
  r.settleHeld(st, b, Opt.some(refusal(code, msg, cause)))
  var calls: seq[PendingCall]
  for pc in b.calls.values:
    calls.add(pc)
  b.calls.clear()
  for pc in calls:
    if pc.done:
      continue
    pc.done = true
    if pc.closing:
      # [IMPL; G573] Given up: at the stop deadline, or the connection ended.
      r.closeEnded(st, (b.consumer, b.attempt, b.targetRuntime), pc.route, false)
    elif pc.asyncId.isSome:
      let a = st.asyncs.getOrDefault(pc.asyncId.get)
      if a != nil:
        r.endCall(st, a, began, msg)
    else:
      r.failCall(st, b.consumer, b.targetRuntime, pc, refusal(began, msg, cause))
  var subs: seq[PendingSub]
  for ps in b.subs.values:
    subs.add(ps)
  for ps in subs:
    if ps.done:
      r.endSub(st, b, ps.id, ended)
    else:
      ps.done = true
      b.subs.del(ps.id)
      drop(ps.gate)
      answer(ps.reply, refusal(code, msg))
  r.unhold(st, b)

func endedFailure(sr: RemoteSourceRoute): InvocationFailure =
  ## [SPEC RUNTIME §7.5, l.1810] A closed or failed route answers NOT_READY, a
  ## revoked one NOT_AUTHORISED.
  InvocationFailure(
    code: (if sr.state == rtRevoked: ecNotAuthorised else: ecNotReady),
    message: Opt.some("the remote route is " & $sr.state),
  )

func continuedOutcome(
    revision, expiresAt, validForMs: uint64
): LogosNSRuntimeControlRenewalSessionOutcome =
  LogosNSRuntimeControlRenewalSessionOutcome(
    kind:
      LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_continued,
    arm_logos_NS_runtime_control_Renewal_session_continued: LogosNSRuntimeControlRenewalSessionContinued(
      outcome: "continued",
      revision: revision,
      expires_at: expiresAt,
      valid_for_ms: validForMs,
    ),
  )

func notContinuedOutcome(): LogosNSRuntimeControlRenewalSessionOutcome =
  LogosNSRuntimeControlRenewalSessionOutcome(
    kind:
      LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_not_continued,
    arm_logos_NS_runtime_control_Renewal_session_not_continued:
      LogosNSRuntimeControlRenewalSessionNotContinued(outcome: "not-continued"),
  )

func unconfirmedOutcome(): LogosNSRuntimeControlRenewalSessionOutcome =
  LogosNSRuntimeControlRenewalSessionOutcome(
    kind:
      LogosNSRuntimeControlRenewalSessionOutcomeKind.logos_NS_runtime_control_Renewal_session_unconfirmed,
    arm_logos_NS_runtime_control_Renewal_session_unconfirmed:
      LogosNSRuntimeControlRenewalSessionUnconfirmed(outcome: "unconfirmed"),
  )

proc encodeRenewOutcome(
    resp: LogosNSRuntimeControlRenewRouteResponse,
    outcome: LogosNSRuntimeControlRenewalSessionOutcome,
): Result[seq[byte], InvocationFailure] =
  var copyResp = resp
  copyResp.session = Opt.some(outcome)
  let enc = encode(copyResp).valueOr:
    return err(
      InvocationFailure(
        code: ecModule,
        message: Opt.some("cannot encode renew_route response: " & error),
      )
    )
  ok(enc)

proc wakeOpenWaiters(sr: RemoteSourceRoute, ans: SrcReply) =
  if sr == nil or sr.openWaiters.len == 0:
    return
  var waiters = move sr.openWaiters
  sr.openWaiters.setLen(0)
  for w in waiters.mitems:
    answer(w, ans)

proc completePendingRenewal(
    r: RemoteSrc,
    st: var ActorState,
    p: PendingSessionRenewal,
    outcome: LogosNSRuntimeControlRenewalSessionOutcome,
) =
  if p == nil or p.abandoned:
    return
  let enc = encodeRenewOutcome(p.baseResp, outcome)
  if p.reply != nil:
    if enc.isOk:
      answer(
        p.reply,
        SrcReply(
          ok: true,
          bytes: enc.get,
          textA: p.routeId,
          bytesC: p.route.rcBindingBytes,
          expiresAt: p.route.expiresAt,
          rev: p.route.rev,
        ),
      )
    else:
      answer(p.reply, SrcReply(ok: false, failure: enc.error))
  elif p.asyncId.isSome:
    let a = st.asyncs.getOrDefault(p.asyncId.get)
    if a != nil and not a.posted:
      if enc.isOk and p.route.expiresAt.isSome and r.engineStarted:
        r.postEngine(
          EngineJob(
            updateRouteExpiry: true,
            consumer: p.consumer,
            attempt: p.attempt,
            route: p.routeId,
            asyncId: p.asyncId.get,
            expiresAt: p.route.expiresAt,
            routeRev: p.route.rev,
            control: p.route.rcBindingBytes,
            respBytes: enc.get,
          )
        )
      else:
        r.complete(st, a, enc)

proc decideBy(
    st: ActorState, p: PendingSessionRenewal, live: LiveRemoteSession
): MonoTime =
  ## [IMPL; G1368] Until when the successor the provider accepted waits for a
  ## fresh `remote_use_scope` decision: half of what is left of the exchange's
  ## time, of the consumer's own and of the predecessor's, so that it is
  ## installed and reported within them.
  var by = p.deadline
  if live.expiresAtMono.isSome:
    by = min(by, live.expiresAtMono.get)
  if p.asyncId.isSome:
    let a = st.asyncs.getOrDefault(p.asyncId.get)
    if a != nil and a.limit.isSome:
      by = min(by, a.limit.get)
  let now = getMonoTime()
  now + initDuration(nanoseconds = max(inNanoseconds(by - now), 0'i64) div 2)

proc closeLiveSession(
    r: RemoteSrc, st: var ActorState, sr: RemoteSourceRoute, closeRemote = true
) =
  if sr == nil:
    return
  let live = sr.live
  if live != nil:
    sr.live = nil
    live.open = false
    live.renewal.close()
    st.sessionByConn.del((live.run, live.connId))
    if closeRemote:
      r.sup.post(live.run, [toMessage(LcnRchCloseConn(id: live.connId))])
    let p = live.pendingRenewal
    live.pendingRenewal = nil
    if p != nil and not p.abandoned:
      r.completePendingRenewal(st, p, unconfirmedOutcome())
    when defined(lcnTestHooks):
      discard sessionsEndedForTests.fetchAdd(1, moAcquireRelease)
  if sr.opening != 0 and
      (sr.state != rtReady or live != nil and live.opening == sr.opening):
    sr.opening = 0
    let f =
      if sr.state != rtReady:
        sr.endedFailure
      else:
        InvocationFailure(
          code: ecNotReady, message: Opt.some("the remote provider session closed")
        )
    wakeOpenWaiters(sr, SrcReply(ok: false, code: f.code, failure: f))

proc noteRouteEnd(r: RemoteSrc, sr: RemoteSourceRoute, state: RouteState) =
  if r.engineStarted:
    r.noteRouteEnd(
      sr.consumer, sr.routeId, (if state == rtRevoked: ecNotAuthorised else: ecNotReady)
    )

proc endRoute(
    r: RemoteSrc,
    st: var ActorState,
    sr: RemoteSourceRoute,
    state: RouteState,
    known = false, ## the engine began it, or the caller noted it
) =
  ## The route ends here in `state`: its ticket is wiped, and its provider
  ## sessions close. The engine sees none of those closes before the cause if the
  ## end is `known`. Else the caller tells it afterwards (`closeEngineRoute`).
  sr.state = state
  if not known:
    r.noteRouteEnd(sr, state)
  sr.ticketSpent = true
  wipe(sr.ticket)
  r.closeLiveSession(st, sr, closeRemote = true)
  for (srun, sconn) in sr.sessions:
    r.sup.post(srun, [toMessage(LcnRchCloseConn(id: sconn))])
  sr.sessions.setLen(0)

proc leaveAssoc(r: RemoteSrc, st: var ActorState, sr: RemoteSourceRoute) =
  ## The Open Admission association of an ended route is not kept for it any more.
  if sr.openAssocId != 0:
    let a = st.openAssocsById.getOrDefault(sr.openAssocId)
    if a != nil:
      a.activeRouteIds.excl(sr.routeId)
      r.maybeCloseOpenAssoc(st, a)

proc closeUnanswered(
    r: RemoteSrc,
    st: var ActorState,
    consumer, targetRuntime, route: string,
    then: sink EngineJob,
): bool =
  ## [IMPL; G1352] A `close_route` for `route` was sent and ended without an
  ## answer: whether its Runtime closed it is unknown, and the call fails with
  ## what ended it. The route ends here, as its consumer asked and as after a
  ## success, in both records, so that nothing here is kept or given out again
  ## for it. A Runtime ends only its own routes. [G1380] The call fails once the
  ## engine has closed its record too: true, and `then` says whom to tell then.
  ## False: nothing ended that the caller has to wait for.
  let sr = st.routes.getOrDefault((consumer, route))
  if sr == nil or sr.state != rtReady or sr.targetRuntime != targetRuntime:
    return false
  if sr.openAssocId != 0 and
      st.openAssocsById.getOrDefault(sr.openAssocId).openAssocOver():
    # [SPEC RUNTIME §7.5, §9.3.9.2] Its admission ended, and that ends the route:
    # `closeOpenAssoc` does it, which is under way or comes with the next tick.
    return false
  r.endRoute(st, sr, rtClosed)
  let k: CloseKey = (consumer, sr.consumerAttempt, targetRuntime)
  r.closeSent(st, k)
  r.closeEnded(st, k, route, closed = false)
  if r.engineStarted:
    var job = then
    job.consumer = consumer
    job.attempt = sr.consumerAttempt
    job.route = route
    job.closeCode = ecNotReady
    r.postEngine(job)
    result = true
  r.leaveAssoc(st, sr)

proc fenceLiveIfClosed(r: RemoteSrc, st: var ActorState, sr: RemoteSourceRoute) =
  ## [SPEC RUNTIME §4.1, §9.3.16; CORE3C-F2] Synchronously fences `sr.live` if
  ## `engine.nim` has already released/closed `sr.live.tportConn` before the
  ## async `smLinkClosed` message was dequeued by `actorMain`.
  if sr == nil or sr.live == nil or sr.live.tportConn == 0:
    return
  var closeRem = false
  if r.takeClosedConn(sr.live.tportConn, closeRem):
    r.closeLiveSession(st, sr, closeRemote = closeRem)

proc liveBoundsElapsed(live: LiveRemoteSession): bool =
  if live == nil or not live.open:
    return true
  let wallNow = nowWallMs()
  let monoNow = getMonoTime()
  if live.expiresAtMono.isSome and monoNow >= live.expiresAtMono.get:
    return true
  if live.expiresAtWallMs.isSome and wallNow >= live.expiresAtWallMs.get:
    return true
  if live.certDeadlineMs.isSome and wallNow >= live.certDeadlineMs.get:
    return true
  false

proc closeOpenAssoc(
    r: RemoteSrc,
    st: var ActorState,
    a: OpenAssoc,
    code: ErrorCode,
    msg: string,
    cause = flRemote,
    closeRemote = true,
    releaseTarget = true,
) =
  ## [SPEC RUNTIME §9.3.9.2; PLAN-C4] Tears down an Open Admission Control
  ## association, failing all attached bindings and revoking/closing all
  ## dependent routes and provider sessions. `code` is for the operations from
  ## now on and the routes' end; a call in flight loses its connection, so an
  ## association that is no longer authorised answers it TRANSPORT_ERROR
  ## [SPEC TRANSPORT §3.2], as a lost one does.
  if a == nil or a.closed:
    return
  let
    began = if code == ecNotAuthorised: ecTransport else: code
    ended = if code == ecNotAuthorised: rtRevoked else: rtFailed
  a.closed = true
  st.openAssocs.del(a.key)
  st.openAssocsById.del(a.id)
  st.openByConn.del((a.run, a.connId))
  # [IMPL-DECISION G1457] Before the connection closes: the provider sessions of
  # its routes close with it (`remote/target_core.closeConn`), and the engine can
  # see that before the routes end below.
  var ending: seq[RemoteSourceRoute]
  for routeId in a.activeRouteIds:
    let sr = st.routes.getOrDefault((a.consumer, routeId))
    if sr != nil and sr.state == rtReady:
      r.noteRouteEnd(sr, ended)
      ending.add(sr)
  discard a.conn.close()
  if a.connOpen:
    a.connOpen = false
    if closeRemote:
      r.sup.post(a.run, [toMessage(LcnRchCloseConn(id: a.connId))])
  if a.targetHeld:
    a.targetHeld = false
    if releaseTarget:
      r.sup.releaseTarget(a.targetRuntime, a.run, key = a.targetKey)
  when defined(lcnTestHooks):
    sleep(lateRoutesMsForTests.load(moAcquire))
  var directCalls: seq[PendingCall]
  for pc in a.calls.values:
    if pc.binding == nil and not pc.done:
      directCalls.add(pc)
  for pc in directCalls:
    pc.done = true
    a.calls.del(pc.id)
    if pc.closing:
      r.closeEnded(st, (a.consumer, a.attempt, a.targetRuntime), pc.route, false)
    else:
      r.failCall(st, a.consumer, a.targetRuntime, pc, refusal(began, msg, cause))
  for bid in toSeq(a.bindingIds):
    let b = st.bindings.getOrDefault(bid)
    if b != nil:
      r.failBinding(st, b, code, msg, cause, began = began)
  for sr in ending:
    if sr.state == rtReady:
      r.endRoute(st, sr, ended, known = true)
    if r.engineStarted: # each of them: this takes its note back
      r.postEngine(
        EngineJob(
          consumer: a.consumer,
          attempt: a.attempt,
          route: sr.routeId,
          closeCode: (if code == ecNotAuthorised: ecNotAuthorised else: ecNotReady),
        )
      )
  a.activeRouteIds.clear()

proc intercept(
  r: RemoteSrc,
  st: var ActorState,
  b:
    tuple[
      consumer, attempt, targetRuntime, host, serverName: string,
      port: uint16,
      root: Digest,
      bindingBytes: seq[byte],
      openAssocId: uint64,
    ],
  bare: string,
  reqBytes, respBytes: seq[byte],
  viaLocalRenew: bool,
  syncReply: var ptr Channel[SrcReply],
  asyncId = Opt.none(uint64),
): SrcReply

proc handleAsyncResponse(
    r: RemoteSrc,
    st: var ActorState,
    a: AsyncEntry,
    outcome: Result[seq[byte], InvocationFailure],
) =
  if not a.decide():
    return
  if outcome.isErr:
    r.complete(st, a, outcome)
    return
  let b = a.binding
  var nilReply: ptr Channel[SrcReply] = nil
  let kept = r.intercept(
    st,
    (
      b.consumer,
      b.attempt,
      b.targetRuntime,
      b.host,
      b.serverName,
      b.port,
      b.expectedRoot,
      b.bindingBytes,
      (if b.openAssoc != nil: b.openAssoc.id else: 0'u64),
    ),
    a.bare,
    a.params,
    outcome.get,
    viaLocalRenew = false,
    syncReply = nilReply,
    asyncId = Opt.some(a.id),
  )
  if not kept.ok:
    r.complete(st, a, Result[seq[byte], InvocationFailure].err(kept.failure))
  elif kept.u64 == 1'u64:
    # Deferred: SessionRenewal exchange in flight on live provider session.
    discard
  elif kept.flag and r.engineStarted:
    # The engine closes its own record of the route before the completion.
    a.response = outcome.get
    r.postEngine(
      EngineJob(
        consumer: b.consumer, attempt: b.attempt, route: kept.textA, asyncId: a.id
      )
    )
  elif a.bare == "renew_route" and kept.expiresAt.isSome and kept.textA.len > 0 and
      r.engineStarted:
    r.postEngine(
      EngineJob(
        updateRouteExpiry: true,
        consumer: b.consumer,
        attempt: b.attempt,
        route: kept.textA,
        asyncId: a.id,
        expiresAt: kept.expiresAt,
        routeRev: kept.rev,
        control: kept.bytesC,
        respBytes: (if kept.bytes.len > 0: kept.bytes else: outcome.get),
      )
    )
  elif kept.bytes.len > 0:
    r.complete(st, a, Result[seq[byte], InvocationFailure].ok(kept.bytes))
  else:
    r.complete(st, a, outcome)

proc handleRcFrame(
    r: RemoteSrc, st: var ActorState, b: RemoteBindingObj, frame: seq[byte]
) =
  let events = b.conn.receive(frame)
  for ev in events:
    case ev.kind
    of ceResponse:
      let pc = b.calls.getOrDefault(ev.id)
      if pc != nil and not pc.done:
        pc.done = true
        b.calls.del(ev.id)
        if pc.closing:
          # [IMPL; G573] Its answer is only recorded: nobody waits for it.
          r.closeEnded(
            st,
            (b.consumer, b.attempt, b.targetRuntime),
            pc.route,
            ev.outcome.ok,
            (
              if ev.outcome.ok:
                Opt.none(ErrorCode)
              else:
                Opt.some(ev.outcome.failure.code)
            ),
          )
        elif pc.asyncId.isSome:
          let a = st.asyncs.getOrDefault(pc.asyncId.get)
          if a != nil:
            r.handleAsyncResponse(
              st,
              a,
              if ev.outcome.ok:
                Result[seq[byte], InvocationFailure].ok(encodeCbor(ev.outcome.response))
              else:
                Result[seq[byte], InvocationFailure].err(ev.outcome.failure),
            )
        elif ev.outcome.ok:
          answer(
            pc.reply,
            SrcReply(
              ok: true,
              bytes: encodeCbor(ev.outcome.response),
              bytesB: b.bindingBytes,
              textA: b.consumer,
              textB: b.attempt,
              textC: b.targetRuntime,
              textD: b.host,
              textE: b.serverName,
              u64c: (if b.openAssoc != nil: b.openAssoc.id else: 0'u64),
              port: b.port,
              root: b.expectedRoot,
            ),
          )
        else:
          let f = ev.outcome.failure
          answer(
            pc.reply,
            SrcReply(
              ok: false,
              # The answer to this Runtime's own Cancel.
              cause: (if pc.cancelled: flOwn else: flRemote),
              code: f.code,
              msg: f.message.get(""),
              failure: f,
            ),
          )
    of ceSubscription:
      let ps = b.subs.getOrDefault(ev.id)
      if ps != nil and not ps.done:
        ps.done = true
        ps.ok = ev.failure.isNone
        if ev.failure.isSome:
          let f = ev.failure.get
          b.subs.del(ev.id)
          drop(ps.gate)
          answer(
            ps.reply,
            SrcReply(ok: false, code: f.code, msg: f.message.get(""), failure: f),
          )
        else:
          answer(ps.reply, SrcReply(ok: true, u64: ev.id))
    of ceEvent:
      let ps = b.subs.getOrDefault(ev.id)
      if ps != nil and ps.done and ps.ok:
        if ps.gate.admitEvent(r.eventBound):
          let data = encodeCbor(ev.data)
          if st.current(b):
            r.postEvent(st, b, ps, ev.event, data)
          else:
            # [SPEC CA l.931-933] A delivery is a protected operation.
            b.heldEvents.add((ev.id, ev.event, data))
            r.reauthorize(st, b)
        else:
          # [SPEC INTERFACE l.1471-1481; G710] Its pending deliveries reached
          # their bound: no event is dropped from a subscription that goes on.
          let fr = b.conn.unsubscribe(ev.id)
          if fr.isOk:
            r.sup.post(b.run, [toMessage(LcnRchRcOut(id: b.connId, frame: fr.get))])
          r.endSub(st, b, ev.id, ecModule)
    of ceSubscriptionEnd:
      let code =
        if ev.failure.isSome and ev.failure.get.code == ecNotAuthorised:
          ecNotAuthorised
        else:
          ecModule
      r.endSub(st, b, ev.id, code)
    of ceSessionRenewalResult:
      discard
    of ceClose:
      r.failBinding(st, b, ecTransport, "the remote Runtime Control connection closed")

proc handleAssocFrame(
    r: RemoteSrc, st: var ActorState, a: OpenAssoc, frame: seq[byte]
) =
  let events = a.conn.receive(frame)
  for ev in events:
    case ev.kind
    of ceResponse:
      let pc = a.calls.getOrDefault(ev.id)
      if pc != nil and not pc.done:
        pc.done = true
        a.calls.del(ev.id)
        let b = pc.binding
        if b != nil:
          b.calls.del(ev.id)
        if pc.closing:
          r.closeEnded(
            st,
            (a.consumer, a.attempt, a.targetRuntime),
            pc.route,
            ev.outcome.ok,
            (
              if ev.outcome.ok:
                Opt.none(ErrorCode)
              else:
                Opt.some(ev.outcome.failure.code)
            ),
          )
        elif pc.asyncId.isSome:
          let ae = st.asyncs.getOrDefault(pc.asyncId.get)
          if ae != nil:
            r.handleAsyncResponse(
              st,
              ae,
              if ev.outcome.ok:
                Result[seq[byte], InvocationFailure].ok(encodeCbor(ev.outcome.response))
              else:
                Result[seq[byte], InvocationFailure].err(ev.outcome.failure),
            )
        elif ev.outcome.ok:
          answer(
            pc.reply,
            SrcReply(
              ok: true,
              bytes: encodeCbor(ev.outcome.response),
              bytesB: a.bindingBytes,
              textA: a.consumer,
              textB: a.attempt,
              textC: a.targetRuntime,
              textD: a.host,
              textE: a.serverName,
              u64c: a.id,
              port: a.port,
              root: a.expectedRoot,
            ),
          )
        else:
          let f = ev.outcome.failure
          answer(
            pc.reply,
            SrcReply(
              ok: false,
              cause: (if pc.cancelled: flOwn else: flRemote),
              code: f.code,
              msg: f.message.get(""),
              failure: f,
            ),
          )
        r.maybeCloseOpenAssoc(st, a)
    of ceSubscription:
      let ps = a.subs.getOrDefault(ev.id)
      if ps != nil and not ps.done:
        ps.done = true
        ps.ok = ev.failure.isNone
        if ev.failure.isSome:
          let f = ev.failure.get
          a.subs.del(ev.id)
          if ps.binding != nil:
            ps.binding.subs.del(ev.id)
          drop(ps.gate)
          answer(
            ps.reply,
            SrcReply(ok: false, code: f.code, msg: f.message.get(""), failure: f),
          )
        else:
          answer(ps.reply, SrcReply(ok: true, u64: ev.id))
    of ceEvent:
      let ps = a.subs.getOrDefault(ev.id)
      if ps != nil and ps.done and ps.ok and ps.binding != nil:
        let b = ps.binding
        if ps.gate.admitEvent(r.eventBound):
          let data = encodeCbor(ev.data)
          if st.current(b):
            r.postEvent(st, b, ps, ev.event, data)
          else:
            b.heldEvents.add((ev.id, ev.event, data))
            r.reauthorize(st, b)
        else:
          let fr = a.conn.unsubscribe(ev.id)
          if fr.isOk:
            r.sup.post(a.run, [toMessage(LcnRchRcOut(id: a.connId, frame: fr.get))])
          a.subs.del(ev.id)
          r.endSub(st, b, ev.id, ecModule)
    of ceSubscriptionEnd:
      let ps = a.subs.getOrDefault(ev.id)
      if ps != nil and ps.binding != nil:
        let code =
          if ev.failure.isSome and ev.failure.get.code == ecNotAuthorised:
            ecNotAuthorised
          else:
            ecModule
        a.subs.del(ev.id)
        r.endSub(st, ps.binding, ev.id, code)
    of ceSessionRenewalResult:
      discard
    of ceClose:
      r.closeOpenAssoc(
        st, a, ecNotAuthorised, "the remote Open Admission Control connection closed"
      )

proc closeAtTarget(r: RemoteSrc, st: var ActorState, sr: RemoteSourceRoute) =
  ## [SPEC RUNTIME l.3121-3123, l.3202-3204; G697] Asks the Runtime that owns
  ## `sr`, which ended here with its facade or its consumer's realization, to
  ## close it as well, over a connection this consumer already has there.
  ## [IMPL] No connection is opened for it and nobody waits: without one, the
  ## route ends there at its expiry or with the consumer's own `close_route`.
  if sr.openAssocId != 0:
    let a = st.openAssocsById.getOrDefault(sr.openAssocId)
    if a != nil and not a.closed and a.connOpen:
      let params = encode(LogosNSRuntimeControlCloseRouteRequest(route: sr.routeId)).valueOr:
        return
      let (id, frame) = encodeAssocCallFrame(a, "close_route", params).valueOr:
        return
      a.calls[id] = PendingCall(id: id, closing: true, route: sr.routeId)
      r.closeSent(st, (a.consumer, a.attempt, a.targetRuntime))
      r.sup.post(a.run, [toMessage(LcnRchRcOut(id: a.connId, frame: frame))])
    return
  for b in st.bindings.values:
    if b.phase == bpOpen and not b.released and b.consumer == sr.consumer and
        b.attempt == sr.consumerAttempt and b.targetRuntime == sr.targetRuntime and
        (sr.rcBindingBytes.len == 0 or b.bindingBytes == sr.rcBindingBytes):
      let params = encode(LogosNSRuntimeControlCloseRouteRequest(route: sr.routeId)).valueOr:
        return
      let (id, frame) = encodeCallFrame(b, "close_route", params).valueOr:
        return
      b.calls[id] = PendingCall(id: id, binding: b, closing: true, route: sr.routeId)
      r.closeSent(st, (b.consumer, b.attempt, b.targetRuntime))
      r.sup.post(b.run, [toMessage(LcnRchRcOut(id: b.connId, frame: frame))])
      return

proc endAttemptRoutes(
    r: RemoteSrc, st: var ActorState, consumer, attempt: string, state: RouteState
) =
  ## [SPEC RUNTIME l.589-591, l.3342; G573; IMPL until the spec says] The stop
  ## of a route's consumer closes it, and an unexpected end fails it, here as
  ## in the engine: the record stays, ended, so that no later attempt sets the
  ## route back. Its Runtime is asked to close it, before l.594 invalidates the
  ## consumer's connections there; best effort. A record whose route has
  ## expired, which its Runtime cannot renew, is dropped.
  let now = uint64(getTime().toUnix) * 1000
  var expired: seq[(string, string)]
  for k, sr in st.routes:
    if sr.consumer == consumer and sr.state != rtReady and sr.expiresAt.isSome and
        sr.expiresAt.get < now:
      expired.add(k)
  for k in expired:
    st.routes.del(k)
  for sr in st.routes.values:
    if sr.consumer == consumer and sr.consumerAttempt == attempt and sr.state == rtReady:
      r.endRoute(st, sr, state, known = true)
      r.closeAtTarget(st, sr)
      r.leaveAssoc(st, sr)

func otherRuntimes(): InvocationFailure =
  ## [RUN-1167] A route identifier this consumer holds at another Runtime: the
  ## record held stays as it is, and the new one is not returned.
  InvocationFailure(
    code: ecTransport,
    message: Opt.some("the route identifier is already held at another Runtime"),
  )

proc nextRev(st: var ActorState): uint64 =
  inc st.routeRev
  st.routeRev

proc checkReturned(
    st: ActorState,
    consumer, targetRuntime: string,
    rec: LogosNSRuntimeControlRouteRecord,
    openAssoc: OpenAssoc,
): Result[void, InvocationFailure] =
  ## [SPEC RUNTIME §9.3.9.3, §9.3.13, §9.3.16] What must hold of a returned
  ## route before anything of it is kept and any endpoint it names is used: its
  ## consumer is the reference verified for the binding, its provider and its
  ## descriptor are the responding Runtime's, under Open Admission the admitted
  ## export's, and a route already held here is still the same one.
  let held = st.routes.getOrDefault((consumer, rec.route))
  if held != nil and held.targetRuntime != targetRuntime:
    return err(otherRuntimes())
  if held != nil and held.state != rtReady and rec.invocation.isSome:
    # [SPEC RUNTIME l.3094, l.3342, l.3548; RUN-1049] A route that ended here
    # stays ended, whatever the Runtime that owns it still answers.
    return err(held.endedFailure)
  let sameConsumer =
    case rec.consumer.kind
    of LogosNSRuntimeConsumerReferenceKind.logos_NS_runtime_Module_instance_address:
      let a = rec.consumer.arm_logos_NS_runtime_Module_instance_address
      openAssoc == nil and a.runtime_instance_id == st.localRuntimeId and
        a.module_instance_id == consumer
    of LogosNSRuntimeConsumerReferenceKind.logos_NS_runtime_Admission_reference:
      let a = rec.consumer.arm_logos_NS_runtime_Admission_reference
      openAssoc != nil and a.target_runtime == targetRuntime and
        a.admission_id == openAssoc.admissionId
  if not sameConsumer:
    return err(inconsistent("remote route names another consumer"))
  if rec.target_provider.runtime_instance_id.get(targetRuntime) != targetRuntime:
    return err(inconsistent("remote route names a provider of another Runtime"))
  if openAssoc != nil and rec.target_provider.provider != openAssoc.exportRec.provider:
    return err(inconsistent("Open Admission route names another provider"))
  if held != nil:
    let root =
      if rec.expected_contract.isSome:
        toDigest(rec.expected_contract.get.schema_root)
      else:
        Opt.none(Digest)
    let heldAccess = encode(held.access).get(newSeq[byte]())
    if rec.target_provider.provider != held.provider or
        root != Opt.some(held.selectedContract) or
        encode(rec.access).get(newSeq[byte]()) != heldAccess or
        held.openAssocId != (if openAssoc != nil: openAssoc.id else: 0'u64):
      return
        err(inconsistent("remote route differs from the one held under its identifier"))
  if rec.invocation.isSome:
    var v = ?checkRemoteDescriptor(
      rec, targetRuntime, (if openAssoc != nil: RemoteOpenTlsTcp else: RemoteTlsTcp)
    )
    wipe(v.ticket)
    if openAssoc != nil and
        addressKey(rec.invocation.get.arm_1.endpoint) !=
        addressKey(openAssoc.exportRec.listener):
      return err(
        inconsistent(
          "Open Admission route invocation listener does not match admitted export"
        )
      )
  ok()

func checkContinuation(
    c: LogosNSRuntimeControlRouteContinuation
): Result[void, InvocationFailure] =
  ## [SPEC RUNTIME §9.3.10, §9.3.13] A continuation's target names its Runtime
  ## and its provider, and its address uses Mutual Runtime Enrollment. A result
  ## with another is refused, and that target is not contacted.
  if c.target.runtime.runtime_instance_id.isNone or c.target.provider.isNone:
    return err(inconsistent("continuation target is incomplete"))
  let a = remoteAddress(c.target.runtime.address)
  if a.isNone or a.get.mismatching or isOpenAdmissionProfile(profileOf(a.get)):
    return err(
      inconsistent("continuation target address does not use Mutual Runtime Enrollment")
    )
  ok()

func checkAnswered(
    req: LogosNSRuntimeControlEstablishRouteRequest,
    routes: seq[LogosNSRuntimeControlRouteRecord],
    continuations: int,
    partial: bool,
): Result[void, InvocationFailure] =
  ## [SPEC RUNTIME §9.3.13] An `establish_route` result answers its request: one
  ## route or one continuation for `single`, and every route of the contract and,
  ## where the request names one, of the provider asked for.
  if req.cardinality.kind ==
      LogosNSRuntimeControlProviderRequirementCardinalityKind.Single and
      (routes.len + continuations != 1 or partial):
    return err(inconsistent("establish_route did not return one route for `single`"))
  for rec in routes:
    if rec.expected_contract.isSome and
        rec.expected_contract.get.schema_root != req.contract.schema_root:
      return err(inconsistent("remote route is of another contract than requested"))
    if req.provider.isSome and rec.target_provider.provider != req.provider.get.provider:
      return err(inconsistent("remote route names another provider than requested"))
  ok()

proc retainRoute(
    st: var ActorState,
    consumer, attempt, targetRuntime, rcHost, rcServerName: string,
    rcPort: uint16,
    rcRoot: Digest,
    rcBindingBytes: seq[byte],
    rec: LogosNSRuntimeControlRouteRecord,
    viaLocalRenew: bool,
    openAssoc: OpenAssoc = nil,
): Result[void, InvocationFailure] =
  ?st.checkReturned(consumer, targetRuntime, rec, openAssoc)
  let expectedProfile = if openAssoc != nil: RemoteOpenTlsTcp else: RemoteTlsTcp
  var v = ?checkRemoteDescriptor(rec, targetRuntime, expectedProfile)
  let invBinding =
    if openAssoc != nil:
      openAssoc.bindingBytes
    else:
      encodeBindingInput(v.runtime, v.host, v.port, v.serverName, v.profile)
  let rcBinding =
    if rcBindingBytes.len > 0:
      rcBindingBytes
    else:
      encodeBindingInput(targetRuntime, rcHost, rcPort, rcServerName, expectedProfile)
  let k = (consumer, rec.route)
  let existing = st.routes.getOrDefault(k)
  let obsWall = nowWallMs()
  let obsMono = getMonoTime()
  if existing != nil:
    wipe(existing.ticket)
    existing.rev = st.nextRev()
    existing.targetRcHost = rcHost
    existing.targetRcPort = rcPort
    existing.targetRcServerName = rcServerName
    existing.targetRcProfile = expectedProfile
    existing.targetRcRoot = rcRoot
    existing.rcBindingBytes = rcBinding
    existing.provider = rec.target_provider.provider
    existing.selectedContract = v.contract
    existing.access = rec.access
    existing.expiresAt = Opt.some(v.expiresAt)
    existing.expiresObservedWallMs = obsWall
    existing.expiresObservedMono = obsMono
    existing.descHost = v.host
    existing.descPort = v.port
    existing.descServerName = v.serverName
    existing.descProfile = v.profile
    existing.descProvider = v.provider
    existing.descRuntime = v.runtime
    existing.invBindingBytes = invBinding
    existing.ticket = move v.ticket
    existing.ticketSpent = false
    if openAssoc != nil:
      existing.openAssocId = openAssoc.id
      existing.openExportBytes = openAssoc.exportBytes
      openAssoc.activeRouteIds.incl(rec.route)
    if viaLocalRenew:
      existing.establishedViaLocalRenew = true
  else:
    st.routes[k] = RemoteSourceRoute(
      routeId: rec.route,
      consumer: consumer,
      consumerAttempt: attempt,
      targetRuntime: targetRuntime,
      targetRcHost: rcHost,
      targetRcPort: rcPort,
      targetRcServerName: rcServerName,
      targetRcProfile: expectedProfile,
      targetRcRoot: rcRoot,
      rcBindingBytes: rcBinding,
      provider: rec.target_provider.provider,
      selectedContract: v.contract,
      access: rec.access,
      expiresAt: Opt.some(v.expiresAt),
      expiresObservedWallMs: obsWall,
      expiresObservedMono: obsMono,
      descHost: v.host,
      descPort: v.port,
      descServerName: v.serverName,
      descProfile: v.profile,
      descProvider: v.provider,
      descRuntime: v.runtime,
      invBindingBytes: invBinding,
      ticket: move v.ticket,
      ticketSpent: false,
      establishedViaLocalRenew: viaLocalRenew,
      openAssocId: (if openAssoc != nil: openAssoc.id else: 0'u64),
      openExportBytes: (if openAssoc != nil: openAssoc.exportBytes
      else: @[]),
      rev: st.nextRev(),
      state: rtReady,
    )
    if openAssoc != nil:
      openAssoc.activeRouteIds.incl(rec.route)
  ok()

proc keepReplayed(
    st: var ActorState,
    consumer, attempt, targetRuntime, rcHost, rcServerName: string,
    rcPort: uint16,
    rcRoot: Digest,
    rcBindingBytes: seq[byte],
    rec: LogosNSRuntimeControlRouteRecord,
    openAssoc: OpenAssoc = nil,
): Result[void, InvocationFailure] =
  ## [SPEC RUNTIME l.3079-3082; G573] A replayed record omits `invocation`. The
  ## consumer gets it as it is. A route held here stays as it is, an ended one
  ## ended; one not held is kept without a ticket, so that `renew_route` can be
  ## forwarded for its next descriptor.
  ?st.checkReturned(consumer, targetRuntime, rec, openAssoc)
  let k = (consumer, rec.route)
  if k in st.routes or rec.expected_contract.isNone:
    return ok()
  let root = toDigest(rec.expected_contract.get.schema_root).valueOr:
    return ok()
  let profile = if openAssoc != nil: RemoteOpenTlsTcp else: RemoteTlsTcp
  let rcBinding =
    if rcBindingBytes.len > 0:
      rcBindingBytes
    else:
      encodeBindingInput(targetRuntime, rcHost, rcPort, rcServerName, profile)
  st.routes[k] = RemoteSourceRoute(
    routeId: rec.route,
    consumer: consumer,
    consumerAttempt: attempt,
    targetRuntime: targetRuntime,
    targetRcHost: rcHost,
    targetRcPort: rcPort,
    targetRcServerName: rcServerName,
    targetRcProfile: profile,
    targetRcRoot: rcRoot,
    rcBindingBytes: rcBinding,
    provider: rec.target_provider.provider,
    selectedContract: root,
    access: rec.access,
    expiresAt: rec.expires_at,
    expiresObservedWallMs: nowWallMs(),
    expiresObservedMono: getMonoTime(),
    descProvider: rec.module,
    descRuntime: targetRuntime,
    ticketSpent: true,
    openAssocId: (if openAssoc != nil: openAssoc.id else: 0'u64),
    openExportBytes: (if openAssoc != nil: openAssoc.exportBytes
    else: @[]),
    rev: st.nextRev(),
    state: rtReady,
  )
  if openAssoc != nil:
    openAssoc.activeRouteIds.incl(rec.route)
  ok()

proc intercept(
    r: RemoteSrc,
    st: var ActorState,
    b:
      tuple[
        consumer, attempt, targetRuntime, host, serverName: string,
        port: uint16,
        root: Digest,
        bindingBytes: seq[byte],
        openAssocId: uint64,
      ],
    bare: string,
    reqBytes, respBytes: seq[byte],
    viaLocalRenew: bool,
    syncReply: var ptr Channel[SrcReply],
    asyncId = Opt.none(uint64),
): SrcReply =
  ## What a response of `establish_route`, `renew_route` or `close_route` says
  ## of the consumer's routes is kept before the consumer gets it. `flag`: the
  ## engine's record of route `textA` closes too.
  let openAssoc =
    if b.openAssocId != 0:
      st.openAssocsById.getOrDefault(b.openAssocId)
    else:
      nil
  var routes: seq[LogosNSRuntimeControlRouteRecord]
  defer:
    for rec in routes.mitems:
      rec.wipeTicket()
  case bare
  of "establish_route":
    var resp = LogosNSRuntimeControlEstablishRouteResponse.decode(respBytes).valueOr:
      return SrcReply(ok: true)
    if b.openAssocId != 0:
      if openAssoc == nil or openAssoc.openAssocOver():
        for rec in resp.routes.mitems:
          rec.wipeTicket()
        return SrcReply(
          ok: false,
          failure: InvocationFailure(
            code: ecNotAuthorised,
            message: Opt.some("Open Admission is no longer active"),
          ),
        )
      if resp.continuations.len > 0:
        for rec in resp.routes.mitems:
          rec.wipeTicket()
        return SrcReply(
          ok: false,
          failure: InvocationFailure(
            code: ecTransport,
            message:
              Opt.some("Open Admission establish_route must not return continuations"),
          ),
        )
    routes = move resp.routes
    let req = LogosNSRuntimeControlEstablishRouteRequest.decode(reqBytes).valueOr:
      return SrcReply(
        ok: false, failure: InvocationFailure(code: ecModule, message: Opt.some(error))
      )
    let answers = checkAnswered(req, routes, resp.continuations.len, resp.partial)
    if answers.isErr:
      return SrcReply(ok: false, failure: answers.error)
    for c in resp.continuations:
      let holds = checkContinuation(c)
      if holds.isErr:
        return SrcReply(ok: false, failure: holds.error)
    # All of them first: a result with one that does not hold keeps none.
    var seen = initHashSet[string]()
    for rec in routes:
      let holds =
        if seen.containsOrIncl(rec.route):
          Result[void, InvocationFailure].err(
            inconsistent("establish_route returned a route twice")
          )
        else:
          st.checkReturned(b.consumer, b.targetRuntime, rec, openAssoc)
      if holds.isErr:
        return SrcReply(ok: false, failure: holds.error)
  of "renew_route":
    var resp = LogosNSRuntimeControlRenewRouteResponse.decode(respBytes).valueOr:
      return SrcReply(ok: true)
    # [SPEC RUNTIME §9.3.16] An inter-Runtime renew_route_response MUST omit
    # `session`; receiving `session` fails with TRANSPORT_ERROR without
    # starting a session-renewal exchange.
    if resp.session.isSome:
      resp.route.wipeTicket()
      return SrcReply(
        ok: false,
        failure: InvocationFailure(
          code: ecTransport,
          message: Opt.some("inter-Runtime renew_route_response must omit session"),
        ),
      )
    let prev = st.routes.getOrDefault((b.consumer, resp.route.route))
    let assocId =
      if b.openAssocId == 0 and prev != nil: prev.openAssocId else: b.openAssocId
    let renewAssoc = st.openAssocsById.getOrDefault(assocId)
    let req = LogosNSRuntimeControlRenewRouteRequest.decode(reqBytes)
    let holds =
      if assocId != 0 and (renewAssoc == nil or renewAssoc.openAssocOver()):
        Result[void, InvocationFailure].err(
          InvocationFailure(
            code: ecNotAuthorised,
            message: Opt.some("Open Admission is no longer active"),
          )
        )
      elif req.isErr or req.get.route != resp.route.route:
        Result[void, InvocationFailure].err(
          inconsistent("renew_route returned another route")
        )
      else:
        st.checkReturned(b.consumer, b.targetRuntime, resp.route, renewAssoc)
    if holds.isErr:
      resp.route.wipeTicket()
      return SrcReply(ok: false, failure: holds.error)
    if resp.route.state.kind != LogosNSRuntimeControlRouteStateKind.Ready:
      return SrcReply(ok: true)
    if resp.route.invocation.isNone:
      # Replay: retain/check route, return `session: { outcome: "unconfirmed" }`.
      let kept = st.keepReplayed(
        b.consumer,
        b.attempt,
        b.targetRuntime,
        b.host,
        b.serverName,
        b.port,
        b.root,
        b.bindingBytes,
        resp.route,
        openAssoc = renewAssoc,
      )
      if kept.isErr:
        return SrcReply(ok: false, failure: kept.error)
      let enc = encodeRenewOutcome(resp, unconfirmedOutcome()).valueOr:
        return SrcReply(ok: false, failure: error)
      let held = st.routes.getOrDefault((b.consumer, resp.route.route))
      return SrcReply(
        ok: true,
        bytes: enc,
        textA: resp.route.route,
        bytesC: (if held != nil: held.rcBindingBytes else: @[]),
        # The replayed record may be older than the state of the route held.
        expiresAt: (if held != nil: held.expiresAt else: resp.route.expires_at),
        rev: (if held != nil: held.rev else: 0'u64),
      )
    let kept = st.retainRoute(
      b.consumer,
      b.attempt,
      b.targetRuntime,
      b.host,
      b.serverName,
      b.port,
      b.root,
      b.bindingBytes,
      resp.route,
      viaLocalRenew,
      openAssoc = renewAssoc,
    )
    if kept.isErr:
      resp.route.wipeTicket()
      return SrcReply(ok: false, failure: kept.error)
    let sr = st.routes.getOrDefault((b.consumer, resp.route.route))
    r.fenceLiveIfClosed(st, sr)
    if sr != nil and sr.live != nil and sr.live.open and sr.live.tportConn != 0 and
        sr.live.pendingRenewal == nil and not sr.live.liveBoundsElapsed() and
        sr.live.renewal.canStart() and sr.live.invBindingBytes == sr.invBindingBytes and
        sr.ticket.len == 32 and not sr.ticketSpent:
      # [SPEC RUNTIME §9.3.16; TRANSPORT §3.5] Reserve the fresh ticket for
      # this live session, strip `invocation`, and drive SessionRenewal (10).
      var tk = move sr.ticket
      sr.ticket.setLen(0)
      sr.ticketSpent = true
      resp.route.wipeTicket()
      resp.route.invocation = Opt.none(LogosNSRuntimeControlInvocationDescriptor)
      let exch = sr.live.renewal.exchange
      let started = sr.live.renewal.start(tk)
      wipe(tk)
      if started.isErr:
        let enc = encodeRenewOutcome(resp, notContinuedOutcome()).valueOr:
          return SrcReply(ok: false, failure: error)
        return SrcReply(
          ok: true,
          bytes: enc,
          textA: resp.route.route,
          bytesC: sr.rcBindingBytes,
          expiresAt: resp.route.expires_at,
          rev: sr.rev,
        )
      let frame = started.get
      let startMono = getMonoTime()
      let pending = PendingSessionRenewal(
        route: sr,
        routeId: sr.routeId,
        consumer: b.consumer,
        attempt: b.attempt,
        targetRuntime: b.targetRuntime,
        exchange: exch,
        baseResp: resp,
        startWallMs: nowWallMs(),
        startMono: startMono,
        deadline: startMono + times.initDuration(milliseconds = r.openTimeoutMs),
        asyncId: asyncId,
        reply: syncReply,
      )
      syncReply = nil
      sr.live.pendingRenewal = pending
      r.sup.post(
        sr.live.run, [toMessage(LcnRchRcOut(id: sr.live.connId, frame: frame))]
      )
      return SrcReply(ok: true, u64: 1'u64)
    # No eligible live session (or exchange already pending / counter at max):
    # return `not-continued` keeping fresh `invocation` in `resp.route`.
    let enc = encodeRenewOutcome(resp, notContinuedOutcome()).valueOr:
      resp.route.wipeTicket()
      return SrcReply(ok: false, failure: error)
    resp.route.wipeTicket()
    return SrcReply(
      ok: true,
      bytes: enc,
      textA: resp.route.route,
      bytesC: (if sr != nil: sr.rcBindingBytes else: @[]),
      expiresAt: resp.route.expires_at,
      rev: (if sr != nil: sr.rev else: 0'u64),
    )
  of "close_route":
    let req = LogosNSRuntimeControlCloseRouteRequest.decode(reqBytes).valueOr:
      return SrcReply(ok: true)
    let sr = st.routes.getOrDefault((b.consumer, req.route))
    # [SPEC RUNTIME l.3350] Closing a terminal route changes nothing.
    if sr != nil and sr.state == rtReady:
      r.endRoute(st, sr, rtClosed)
      r.leaveAssoc(st, sr)
    return SrcReply(ok: true, flag: true, textA: req.route)
  else:
    discard
  for rec in routes:
    if rec.state.kind != LogosNSRuntimeControlRouteStateKind.Ready:
      continue
    let kept =
      if rec.invocation.isNone:
        st.keepReplayed(
          b.consumer,
          b.attempt,
          b.targetRuntime,
          b.host,
          b.serverName,
          b.port,
          b.root,
          b.bindingBytes,
          rec,
          openAssoc = openAssoc,
        )
      else:
        st.retainRoute(
          b.consumer,
          b.attempt,
          b.targetRuntime,
          b.host,
          b.serverName,
          b.port,
          b.root,
          b.bindingBytes,
          rec,
          viaLocalRenew,
          openAssoc = openAssoc,
        )
    if kept.isErr:
      return SrcReply(ok: false, failure: kept.error)
  SrcReply(ok: true)

proc nowMs(): int64 =
  getMonoTime().ticks div 1_000_000

proc reportRefused(
    r: RemoteSrc, st: var ActorState, held: openArray[(RefusalKey, uint64)]
) =
  ## The refusals a window held: how many, and the last of them in full.
  for (k, count) in held:
    var last = ""
    discard st.refusedLast.pop(k, last)
    r.engine.diagnose(
      last & " (" & $count & " since the last such line" &
        (if k[1] in OfAnyRuntime: ", of any Runtime)" else: ")")
    )

proc hasActiveDeadlines(st: ActorState): bool =
  if st.openWaiters.len > 0 or st.lastCalls.len > 0 or st.refused.due.isSome or
      st.openAssocsById.len > 0:
    return true
  for b in st.bindings.values:
    if b.phase in {bpOpen, bpStopping} and b.stopDeadline.isSome:
      return true
    if b.phase == bpOpen and not b.exempt and
        (b.authRenewMono.isSome or b.authDeadlineMono.isSome):
      return true
    for pc in b.calls.values:
      if not pc.done and pc.deadline.isSome:
        return true
  for a in st.asyncs.values:
    if a.deadline.isSome:
      return true
  for sr in st.routes.values:
    if sr.live != nil and sr.live.open and
        (sr.live.pendingRenewal != nil or sr.live.expiresAtMono.isSome):
      return true
  false

proc endWaiter(
    r: RemoteSrc, st: var ActorState, k: (uint64, uint64), ans: sink SrcReply
) =
  ## Nobody waits for connection `k` any more: one that opens late is closed
  ## (`lateOpen`).
  let w = st.openWaiters.getOrDefault(k)
  if w != nil:
    st.openWaiters.del(k)
    if w.openKey.isSome and st.openPending.getOrDefault(w.openKey.get) == k:
      st.openPending.del(w.openKey.get)
    for sw in w.sharedWaiters.mitems:
      answer(sw.reply, ans)
    w.sharedWaiters.setLen(0)
    answer(w.reply, ans)

proc lateOpen(r: RemoteSrc, k: (uint64, uint64)) =
  ## [RUN-0341; G575] A connection whose waiter gave up is closed as it opens:
  ## the target process knows it only then.
  r.sup.post(k[0], [toMessage(LcnRchCloseConn(id: k[1]))])

proc tickDeadlines(r: RemoteSrc, st: var ActorState) =
  let now = getMonoTime()
  if st.openWaiters.len > 0:
    var expired: seq[(uint64, uint64)]
    for k, w in st.openWaiters:
      if now >= w.deadline:
        expired.add(k)
    for k in expired:
      let cause = st.openWaiters.getOrDefault(k).cause
      r.endWaiter(
        st, k, refusal(ecTransport, "timed out opening remote connection", cause)
      )
  var unanswered: seq[(uint64, uint64)]
  for k, l in st.lastCalls:
    if now >= l.until:
      unanswered.add(k)
  for k in unanswered:
    r.endLast(st, k)
  var late: seq[AsyncEntry]
  for a in st.asyncs.values:
    if a.deadline.isSome and now >= a.deadline.get:
      late.add(a)
  for a in late:
    r.endCall(st, a, ecTimeout, "the call timed out")
  var timedOut: seq[tuple[pc: PendingCall, a: OpenAssoc]]
  for b in st.bindings.values:
    for pc in b.calls.values:
      if not pc.done and pc.deadline.isSome and now >= pc.deadline.get:
        timedOut.add((pc, nil))
  for a in st.openAssocsById.values:
    for pc in a.calls.values:
      if pc.binding == nil and not pc.done and pc.deadline.isSome and
          now >= pc.deadline.get:
        timedOut.add((pc, a))
  for (pc, a) in timedOut:
    if pc.done:
      continue
    pc.done = true
    let timeout = refusal(
      ecTimeout, "timed out waiting for remote Runtime Control response", flTimedOut
    )
    if a != nil:
      r.giveUp(a, pc.id)
      r.failCall(st, a.consumer, a.targetRuntime, pc, timeout)
    else:
      let b = pc.binding
      b.calls.del(pc.id)
      r.giveUp(b, pc.id)
      r.failCall(st, b.consumer, b.targetRuntime, pc, timeout)
    r.maybeCloseOpenAssoc(st, a)
  var stopped: seq[RemoteBindingObj]
  for b in st.bindings.values:
    if b.phase in {bpOpen, bpStopping} and b.stopDeadline.isSome and
        now >= b.stopDeadline.get:
      stopped.add(b)
    elif b.phase == bpOpen and not b.exempt:
      if b.authExpired or authOver(b.authDeadlineMono, b.authUntil):
        if not b.authExpired:
          b.authExpired = true
          b.authRenewMono = Opt.none(MonoTime)
          r.endSubsOf(st, b)
          if not b.authAsked:
            r.reauthorize(st, b)
        elif not b.authAsked:
          r.failBinding(
            st,
            b,
            ecNotAuthorised,
            "not authorised",
            flOwn,
            began = ecTransport,
            ended = ecNotAuthorised,
          )
      elif b.authRenewMono.isSome and now >= b.authRenewMono.get and not b.authAsked:
        b.authRenewMono = Opt.none(MonoTime)
        r.reauthorize(st, b)
  for b in stopped:
    r.failBinding(
      st, b, ecTransport, "the remote call exceeded the instance stop deadline (G575)",
      flOwn,
    )
  var expiredSessions: seq[RemoteSourceRoute]
  for sr in st.routes.values:
    if sr.live == nil or not sr.live.open:
      continue
    let p = sr.live.pendingRenewal
    if p != nil and not p.abandoned and now >= p.deadline:
      # [SPEC TRANSPORT §3.5 l.681-683; RUNTIME §9.3.16] Local caller stopped
      # waiting; mark abandoned (keeping renewal.inFlight true) and report
      # `unconfirmed`. Late success closes the session on arrival.
      r.completePendingRenewal(st, p, unconfirmedOutcome())
      p.abandoned = true
    if sr.live.expiresAtMono.isSome and now >= sr.live.expiresAtMono.get:
      expiredSessions.add(sr)
  for sr in expiredSessions:
    r.closeLiveSession(st, sr, closeRemote = true)
  var expiredAssocs: seq[tuple[a: OpenAssoc, msg: string]]
  for a in st.openAssocsById.values:
    if a.openAssocOver():
      expiredAssocs.add((a, AssocCertOver))
    elif not a.closed and a.bindingIds.len == 0 and not a.exempt:
      # [SPEC RUNTIME §9.3.8, §9.3.9.2; CA §8; CORE3D-F2] Re-evaluate and tear
      # down retained Open Admission associations when source `remote_use_scope`
      # reaches its renew/expiry deadline after all binding handles are released.
      if a.authExpired or authOver(a.authDeadlineMono, a.authUntil):
        if not a.authExpired:
          a.authExpired = true
          a.authRenewMono = Opt.none(MonoTime)
          if not a.authAsked:
            r.reauthorizeOpenAssoc(st, a)
        elif not a.authAsked:
          expiredAssocs.add((a, "not authorised"))
      elif a.authRenewMono.isSome and now >= a.authRenewMono.get and not a.authAsked:
        a.authRenewMono = Opt.none(MonoTime)
        r.reauthorizeOpenAssoc(st, a)
  for item in expiredAssocs:
    r.closeOpenAssoc(st, item.a, ecNotAuthorised, item.msg, flOwn)
  r.reportRefused(st, st.refused.ended(nowMs()))

proc notUsable(b: RemoteBindingObj): Opt[SrcReply] =
  ## Why binding `b` admits no new operation; none: it does.
  if b == nil or b.released or b.phase == bpReleased:
    return Opt.some(refusal(ecNotReady, "the remote binding is released", flOwn))
  case b.phase
  of bpStopping:
    Opt.some(refusal(ecNotReady, "the consumer is stopping", flOwn))
  of bpFailed:
    Opt.some(refusal(b.failCode, b.failMsg, b.failCause))
  else:
    Opt.none(SrcReply)

proc endDials(r: RemoteSrc, st: var ActorState, consumer, attempt, why: string) =
  var dials: seq[(uint64, uint64)]
  for k, w in st.openWaiters:
    if w.consumer == consumer and w.attempt == attempt:
      dials.add(k)
  for k in dials:
    r.endWaiter(st, k, refusal(ecNotReady, why, flOwn))

proc endBindings(r: RemoteSrc, st: var ActorState, consumer, attempt, why: string) =
  ## [SPEC RUNTIME l.594; INTERFACE l.1960-1962, l.3898-3900] The execution
  ## envelope of `attempt` ended: none of its bindings and prepared calls
  ## remains, and no callback of them begins. Who gives one back later still
  ## waits for a running callback through its gate.
  r.endDials(st, consumer, attempt, why)
  var calls: seq[AsyncEntry]
  for a in st.asyncs.values:
    if a.binding.consumer == consumer and a.binding.attempt == attempt:
      calls.add(a)
  for a in calls:
    a.gate.shut()
    discard a.decide()
    st.asyncs.del(a.id)
    drop(a.gate)
    a.gate = nil
  var bindings: seq[RemoteBindingObj]
  for b in st.bindings.values:
    if b.consumer == consumer and b.attempt == attempt:
      bindings.add(b)
  for b in bindings:
    b.gate.shut()
    for ps in b.subs.values:
      ps.gate.shut()
    st.keepForLast(b)
    r.failBinding(st, b, ecNotReady, why, flOwn)
    r.dropBinding(st, b)
  var assocs: seq[OpenAssoc]
  for a in st.openAssocsById.values:
    if a.consumer == consumer and a.attempt == attempt:
      assocs.add(a)
  for a in assocs:
    r.closeOpenAssoc(st, a, ecNotReady, why, flOwn)

proc handleMsg(r: RemoteSrc, st: var ActorState, m: var SrcMsg): bool =
  ## Processes one `SrcMsg`. Returns `false` on `smStop`.
  case m.kind
  of smInit:
    st.localRuntimeId = m.textA
    st.enrolled = m.list
    st.openTrusted = m.listB
  of smStop:
    st.closingDown = true # [IMPL; G573] the closes still open are not recorded
    for w in st.openWaiters.values:
      for sw in w.sharedWaiters.mitems:
        answer(sw.reply, closingRefusal())
      w.sharedWaiters.setLen(0)
      answer(w.reply, closingRefusal())
    st.openWaiters.clear()
    st.openPending.clear()
    for a in toSeq(st.openAssocsById.values):
      r.closeOpenAssoc(st, a, ecNotReady, "the Runtime is closing", flOwn)
    var ended: seq[(string, string)]
    for b in st.bindings.values:
      if (b.consumer, b.attempt) notin ended:
        ended.add((b.consumer, b.attempt))
    for (consumer, attempt) in ended:
      r.endBindings(st, consumer, attempt, "the Runtime is closing")
    for k in toSeq(st.lastCalls.keys):
      r.endLast(st, k)
    st.closes.clear()
    r.closesOpen.store(0)
    for sr in st.routes.values:
      wipe(sr.ticket)
      if sr.live != nil:
        sr.live.open = false
        sr.live.renewal.close()
        if sr.live.pendingRenewal != nil and sr.live.pendingRenewal.reply != nil:
          answer(sr.live.pendingRenewal.reply, closingRefusal())
        sr.live.pendingRenewal = nil
        sr.live = nil
      sr.opening = 0
      wakeOpenWaiters(sr, closingRefusal())
    st.routes.clear()
    st.sessionRunByConn.clear()
    st.sessionByConn.clear()
    r.reportRefused(st, st.refused.rest)
    return false
  of smOutboundFrame:
    let run = m.u64
    let decoded = carrier.decodeMessage(m.bytesA).valueOr:
      return true
    type K = LcnRchMessageKind
    case decoded.kind
    of K.lcn_Rch_rc_opened:
      let rcOpened = decoded.arm_lcn_Rch_rc_opened
      let k = (run, rcOpened.id)
      let w = st.openWaiters.getOrDefault(k)
      if w == nil or w.binding == nil:
        r.lateOpen(k)
        return true
      # The binding is there before anything else of the connection is read.
      st.openWaiters.del(k)
      if w.openKey.isSome and st.openPending.getOrDefault(w.openKey.get) == k:
        st.openPending.del(w.openKey.get)
      let b = w.binding
      if b.profile == RemoteOpenTlsTcp:
        # [SPEC RUNTIME §9.3.9.2; PLAN-C2] Validate `open_admission_result`:
        # exact target_runtime, exact export, and
        # `share_control_connection == false` on `logos.remote.open.tls-tcp`.
        let admRes = validateOpenAdmissionResult(
          rcOpened.token.get(@[]), b.targetRuntime, w.exportBytes, RemoteOpenTlsTcp
        )
        let expRecRes = LogosNSRuntimeExportReference.decode(w.exportBytes)
        if admRes.isErr or expRecRes.isErr:
          r.sup.post(run, [toMessage(LcnRchCloseConn(id: rcOpened.id))])
          let errMsg =
            if admRes.isErr: admRes.error else: "invalid Open Admission export reference"
          let failAns = refusal(ecNotAuthorised, errMsg, flRemote)
          for sw in w.sharedWaiters.mitems:
            answer(sw.reply, failAns)
          w.sharedWaiters.setLen(0)
          answer(w.reply, failAns)
          return true
        let res = admRes.get
        let admRefBytes = encode(res.admission).valueOr:
          r.sup.post(run, [toMessage(LcnRchCloseConn(id: rcOpened.id))])
          let failAns = refusal(ecModule, "cannot encode admission_reference", flOwn)
          for sw in w.sharedWaiters.mitems:
            answer(sw.reply, failAns)
          w.sharedWaiters.setLen(0)
          answer(w.reply, failAns)
          return true
        if rcOpened.cert_deadline_ms.isSome and
            rcOpened.cert_deadline_ms.get <= nowWallMs():
          r.sup.post(run, [toMessage(LcnRchCloseConn(id: rcOpened.id))])
          let failAns = refusal(ecNotAuthorised, "server certificate expired", flRemote)
          for sw in w.sharedWaiters.mitems:
            answer(sw.reply, failAns)
          w.sharedWaiters.setLen(0)
          answer(w.reply, failAns)
          return true
        inc st.nextOpenAssocId
        let assoc = OpenAssoc(
          id: st.nextOpenAssocId,
          key: w.openKey.get,
          consumer: b.consumer,
          attempt: b.attempt,
          targetRuntime: b.targetRuntime,
          targetKey: b.targetKey,
          host: b.host,
          port: b.port,
          serverName: b.serverName,
          bindingBytes: b.bindingBytes,
          exportBytes: w.exportBytes,
          exportRec: expRecRes.get,
          admissionRefBytes: admRefBytes,
          admissionId: res.admission.admission_id,
          certDeadlineMs: rcOpened.cert_deadline_ms,
          expectedRoot: b.expectedRoot,
          run: run,
          connId: rcOpened.id,
          conn: callerConn(srcRcBoundary()),
          connOpen: true,
          targetHeld: true,
          exempt: b.exempt,
          authSeq: b.authSeq,
          authUntil: b.authUntil,
          authRenewMono: b.authRenewMono,
          authDeadlineMono: b.authDeadlineMono,
        )
        st.openAssocs[assoc.key] = assoc
        st.openAssocsById[assoc.id] = assoc
        st.openByConn[k] = assoc
        let bid = st.attachOpenBinding(assoc, b)
        answer(
          w.reply,
          SrcReply(ok: true, u64: bid, gate: (if b.once: nil else: retain(b.gate))),
        )
        for sw in w.sharedWaiters.mitems:
          let sbid = st.attachOpenBinding(assoc, sw.binding)
          answer(
            sw.reply,
            SrcReply(
              ok: true,
              flag: true,
              u64: sbid,
              u64c: 1'u64,
              gate: retain(sw.binding.gate),
            ),
          )
        w.sharedWaiters.setLen(0)
        return true
      inc st.nextBindingId
      b.id = st.nextBindingId
      b.gate = newGate()
      b.connOpen = true
      b.targetHeld = true
      st.bindings[b.id] = b
      st.byConn[k] = b
      answer(
        w.reply,
        SrcReply(ok: true, u64: b.id, gate: (if b.once: nil else: retain(b.gate))),
      )
    of K.lcn_Rch_session_ready:
      let sready = decoded.arm_lcn_Rch_session_ready
      let k = (run, sready.id)
      if st.openWaiters.getOrDefault(k) == nil:
        r.lateOpen(k)
      else:
        r.endWaiter(
          st, k, SrcReply(ok: true, u64: k[1], expiresAt: sready.cert_deadline_ms)
        )
    of K.lcn_Rch_open_failed:
      let f = decoded.arm_lcn_Rch_open_failed
      # The target process's TIMEOUT: the peer authenticated and did not
      # answer its Hello in time. The consumer's code is TRANSPORT_ERROR.
      let timedOut = toErrorCode(f.code) == ecTimeout
      r.endWaiter(
        st,
        (run, f.id),
        refusal(
          (if timedOut: ecTransport else: toErrorCode(f.code)),
          f.message,
          (if timedOut: flTimedOut else: flRemote),
        ),
      )
    of K.lcn_Rch_rc_in:
      let x = decoded.arm_lcn_Rch_rc_in
      let b = st.byConn.getOrDefault((run, x.id))
      if b != nil:
        r.handleRcFrame(st, b, x.frame)
      elif (run, x.id) in st.openByConn:
        r.handleAssocFrame(st, st.openByConn.getOrDefault((run, x.id)), x.frame)
      elif (run, x.id) in st.lastCalls:
        r.onLastFrame(st, (run, x.id), x.frame)
      else:
        let sr = st.sessionByConn.getOrDefault((run, x.id))
        r.fenceLiveIfClosed(st, sr)
        if sr != nil and sr.live != nil and sr.live.open and sr.live.run == run and
            sr.live.connId == x.id:
          let act = sr.live.renewal.receive(x.frame, defaultLimits())
          case act.kind
          of rceClose:
            if act.close.send.isSome:
              r.sup.post(
                run, [toMessage(LcnRchRcOut(id: x.id, frame: act.close.send.get))]
              )
            r.closeLiveSession(st, sr, closeRemote = true)
          of rceRefused:
            # [SPEC TRANSPORT §3.5] Refusal preserves the predecessor session.
            let p = sr.live.pendingRenewal
            sr.live.pendingRenewal = nil
            if p != nil and not p.abandoned:
              r.completePendingRenewal(st, p, notContinuedOutcome())
          of rceOk:
            let p = sr.live.pendingRenewal
            sr.live.pendingRenewal = nil
            if p == nil or p.abandoned:
              # [SPEC TRANSPORT §3.5 l.683] Late success after caller abandoned:
              # MUST close session so caller and callee cannot diverge.
              r.closeLiveSession(st, sr, closeRemote = true)
            else:
              sr.live.lastRenewStartWallMs = p.startWallMs
              sr.live.lastRenewStartMono = p.startMono
              sr.live.lastTargetObsWallMs = nowWallMs()
              sr.live.lastTargetObsMono = getMonoTime()
              let baseBytes = encode(p.baseResp).valueOr:
                r.closeLiveSession(st, sr, closeRemote = true)
                r.completePendingRenewal(st, p, notContinuedOutcome())
                return true
              let decideBy = st.decideBy(p, sr.live)
              if p.reply != nil:
                answer(
                  p.reply,
                  SrcReply(
                    ok: true,
                    flag: true,
                    u64: sr.live.run,
                    u64b: sr.live.connId,
                    sharedConn: act.revision,
                    expiresAt: Opt.some(act.expiresAt),
                    textA: sr.routeId,
                    textB: sr.descRuntime,
                    root: sr.targetRcRoot,
                    bytes: baseBytes,
                    bytesB: sr.live.invBindingBytes,
                    bytesC: sr.rcBindingBytes,
                    decideBy: decideBy,
                  ),
                )
              elif p.asyncId.isSome:
                if r.engineStarted:
                  r.postEngine(
                    EngineJob(
                      renewSession: true,
                      consumer: p.consumer,
                      attempt: p.attempt,
                      route: p.routeId,
                      asyncId: p.asyncId.get,
                      target: sr.descRuntime,
                      root: sr.targetRcRoot,
                      bindingBytes: sr.live.invBindingBytes,
                      control: sr.rcBindingBytes,
                      run: sr.live.run,
                      connId: sr.live.connId,
                      revision: act.revision,
                      targetExpiresAt: act.expiresAt,
                      respBytes: baseBytes,
                      decideBy: decideBy,
                    )
                  )
                else:
                  r.closeLiveSession(st, sr, closeRemote = true)
                  r.completePendingRenewal(st, p, notContinuedOutcome())
    of K.lcn_Rch_conn_closed:
      let id = decoded.arm_lcn_Rch_conn_closed.id
      let k = (run, id)
      r.endWaiter(st, k, refusal(ecTransport, "the remote connection closed"))
      r.endLast(st, k, closeConn = false)
      let b = st.byConn.getOrDefault(k)
      if b != nil:
        b.connOpen = false
        r.failBinding(st, b, ecTransport, "the remote Runtime Control connection ended")
      let a = st.openByConn.getOrDefault(k)
      if a != nil:
        when defined(lcnTestHooks):
          let began = getMonoTime()
          while getMonoTime() - began <
              initDuration(milliseconds = lateLossMsForTests.load(moAcquire)):
            sleep(1)
        a.connOpen = false
        r.closeOpenAssoc(
          st,
          a,
          ecNotAuthorised,
          "the remote Open Admission Control connection ended",
          closeRemote = false,
        )
      let sr = st.sessionByConn.getOrDefault(k)
      if sr != nil:
        st.sessionByConn.del(k)
        if sr.live != nil and sr.live.run == run and sr.live.connId == id:
          r.closeLiveSession(st, sr, closeRemote = false)
      if k in st.sessionRunByConn:
        let relTarget = st.sessionRunByConn.getOrDefault(k)
        st.sessionRunByConn.del(k)
        if relTarget.len > 0:
          r.sup.releaseTarget(relTarget, run, key = relTarget)
    else:
      discard
  of smOutboundEnded:
    let run = m.u64
    var wkeys: seq[(uint64, uint64)]
    for k in st.openWaiters.keys:
      if k[0] == run:
        wkeys.add(k)
    for k in wkeys:
      r.endWaiter(st, k, refusal(ecTransport, "the target process ended"))
    var victims: seq[RemoteBindingObj]
    for k, b in st.byConn:
      if k[0] == run:
        victims.add(b)
    for b in victims:
      b.connOpen = false
      r.failBinding(st, b, ecTransport, "the target process ended")
    var assocVictims: seq[OpenAssoc]
    for k, a in st.openByConn:
      if k[0] == run:
        assocVictims.add(a)
    for a in assocVictims:
      a.connOpen = false
      r.closeOpenAssoc(
        st,
        a,
        ecNotAuthorised,
        "the target process ended",
        closeRemote = false,
        releaseTarget = false,
      )
    var lasts: seq[(uint64, uint64)]
    for k in st.lastCalls.keys:
      if k[0] == run:
        lasts.add(k)
    for k in lasts:
      r.endLast(st, k, closeConn = false, release = false) # the process is gone
    var skeys: seq[(uint64, uint64)]
    for k in st.sessionRunByConn.keys:
      if k[0] == run:
        skeys.add(k)
    for k in skeys:
      st.sessionRunByConn.del(k)
    var liveVictims: seq[RemoteSourceRoute]
    for k, sr in st.sessionByConn:
      if k[0] == run:
        liveVictims.add(sr)
    for sr in liveVictims:
      if sr.live != nil and sr.live.run == run:
        r.closeLiveSession(st, sr, closeRemote = false)
  of smCheckEnroll:
    let okEnr =
      if m.textB == RemoteOpenTlsTcp:
        m.textA in st.openTrusted
      else:
        m.textA in st.enrolled
    answer(m.reply, SrcReply(ok: okEnr, textA: st.localRuntimeId, u64: st.authSeq))
  of smCheckOpenAssoc:
    # [SPEC RUNTIME §9.3.9.2; PLAN-C4] Check for an active or pending Open
    # Admission Control association for `(consumer, attempt, targetRuntime,
    # exportBytes)` BEFORE any network contact:
    # - Different Control address -> immediate `NOT_READY` without dialing!
    # - Same Control address -> share the live association without a second dial!
    let consumer = m.textA
    let attempt = m.textB
    let targetRuntime = m.textC
    let key: OpenAssocKey = (consumer, attempt, targetRuntime, m.bytesA)
    let stopping = (consumer, attempt) in st.stopping
    if stopping:
      answer(m.reply, refusal(ecNotReady, "the consumer is stopping", flOwn))
      return true
    if targetRuntime notin st.openTrusted:
      # [SPEC RUNTIME §9.3.9.2; CORE3D-F3(c)] Trust authorization precedes
      # conflicting-address `NOT_READY`.
      answer(m.reply, refusal(ecNotAuthorised, "not authorised", flOwn))
      return true
    let existing = st.openAssocs.getOrDefault(key)
    if existing != nil:
      if existing.openAssocOver():
        r.closeOpenAssoc(st, existing, ecNotAuthorised, AssocCertOver, flOwn)
      elif existing.bindingBytes != m.bytesB:
        answer(
          m.reply,
          refusal(
            ecNotReady,
            "an Open Admission association for this target and export is already active at another Control address",
            flOwn,
          ),
        )
        return true
      else:
        let (authRen, authDl) = r.authDeadlines(m.authIssuedAt, m.authUntil)
        let b = RemoteBindingObj(
          consumer: consumer,
          attempt: attempt,
          targetRuntime: targetRuntime,
          targetKey: existing.targetKey,
          host: existing.host,
          port: existing.port,
          serverName: existing.serverName,
          profile: RemoteOpenTlsTcp,
          bindingBytes: m.bytesB,
          expectedRoot: m.root,
          phase: bpOpen,
          once: false,
          exempt: m.exempt,
          authSeq: m.authSeq,
          authUntil: m.authUntil,
          authRenewMono: authRen,
          authDeadlineMono: authDl,
        )
        let bid = st.attachOpenBinding(existing, b)
        answer(m.reply, SrcReply(ok: true, flag: true, u64: bid, gate: retain(b.gate)))
        return true
    if key in st.openPending:
      let pk = st.openPending.getOrDefault(key)
      let pw = st.openWaiters.getOrDefault(pk)
      if pw != nil and pw.binding != nil:
        if pw.binding.bindingBytes != m.bytesB:
          answer(
            m.reply,
            refusal(
              ecNotReady,
              "an Open Admission association for this target and export is already opening at another Control address",
              flOwn,
            ),
          )
          return true
        let (authRen, authDl) = r.authDeadlines(m.authIssuedAt, m.authUntil)
        let b = RemoteBindingObj(
          consumer: consumer,
          attempt: attempt,
          targetRuntime: targetRuntime,
          targetKey: pw.binding.targetKey,
          host: m.textD,
          port: m.port,
          serverName: m.textF,
          profile: RemoteOpenTlsTcp,
          bindingBytes: m.bytesB,
          expectedRoot: m.root,
          phase: bpOpen,
          once: false,
          exempt: m.exempt,
          authSeq: m.authSeq,
          authUntil: m.authUntil,
          authRenewMono: authRen,
          authDeadlineMono: authDl,
        )
        pw.sharedWaiters.add((b, m.reply))
        m.reply = nil
        return true
    let full = r.outgoingRefusal(st, consumer)
    if full.isSome:
      # Before a target process is started for the dial.
      answer(m.reply, full.get)
      return true
    answer(m.reply, SrcReply(ok: true, flag: false))
  of smCallOpenAssoc:
    # [SPEC RUNTIME §9.3.9.2] Forward `renew_route` / `close_route` directly over
    # a live Open Admission Control association even if the consumer already
    # released its `connect_remote` binding handle.
    let a = st.openAssocsById.getOrDefault(m.u64)
    if a == nil or a.closed or a.openAssocOver():
      if a != nil and not a.closed:
        r.closeOpenAssoc(st, a, ecNotAuthorised, AssocCertOver, flOwn)
      answer(
        m.reply,
        refusal(
          ecNotAuthorised, "the Open Admission Control association is no longer active",
          flOwn,
        ),
      )
      return true
    let enc = encodeAssocCallFrame(a, m.textA, m.bytesA)
    if enc.isErr:
      let f = enc.error
      answer(
        m.reply, SrcReply(ok: false, code: f.code, msg: f.message.get(""), failure: f)
      )
      return true
    let (reqId, frame) = enc.get
    let pc =
      PendingCall(id: reqId, route: closedRoute(m.textA, m.bytesA), reply: m.reply)
    if pc.route.len > 0:
      pc.deadline = closeDeadline(pc.deadline)
    m.reply = nil
    a.calls[reqId] = pc
    r.sup.post(a.run, [toMessage(LcnRchRcOut(id: a.connId, frame: frame))])
  of smRefused:
    let k: RefusalKey = (m.textA, m.textB)
    if st.refused.hold(k, nowMs()):
      st.refusedLast[k] = m.textC
    else:
      r.engine.diagnose(m.textC)
  of smOpenRcWait:
    let run = m.u64
    let until = st.stopping.getOrDefault((m.textB, m.textC))
    let stopping = (m.textB, m.textC) in st.stopping
    if stopping and not m.flag:
      answer(m.reply, refusal(ecNotReady, "the consumer is stopping", flOwn))
      return true
    let prof = if m.textG.len > 0: m.textG else: RemoteTlsTcp
    let (authRen, authDl) = r.authDeadlines(m.authIssuedAt, m.authUntil)
    var openKeyOpt = Opt.none(OpenAssocKey)
    if prof == RemoteOpenTlsTcp:
      # Atomic re-check on actor thread to close concurrent dial race.
      let key: OpenAssocKey = (m.textB, m.textC, m.textD, m.bytesC)
      let existing = st.openAssocs.getOrDefault(key)
      if existing != nil:
        if existing.openAssocOver():
          r.closeOpenAssoc(st, existing, ecNotAuthorised, AssocCertOver, flOwn)
        elif existing.bindingBytes != m.bytesB:
          answer(
            m.reply,
            refusal(
              ecNotReady,
              "an Open Admission association for this target and export is already active at another Control address",
              flOwn,
            ),
          )
          return true
        else:
          let b = RemoteBindingObj(
            consumer: m.textB,
            attempt: m.textC,
            targetRuntime: m.textD,
            targetKey: existing.targetKey,
            host: existing.host,
            port: existing.port,
            serverName: existing.serverName,
            profile: RemoteOpenTlsTcp,
            bindingBytes: m.bytesB,
            expectedRoot: m.root,
            phase: bpOpen,
            once: m.flag,
            exempt: m.exempt,
            authSeq: m.authSeq,
            authUntil: m.authUntil,
            authRenewMono: authRen,
            authDeadlineMono: authDl,
          )
          let bid = st.attachOpenBinding(existing, b)
          answer(
            m.reply,
            SrcReply(
              ok: true,
              flag: true,
              u64: bid,
              u64c: 1'u64,
              gate: (if b.once: nil else: retain(b.gate)),
            ),
          )
          return true
      if key in st.openPending:
        let pk = st.openPending.getOrDefault(key)
        let pw = st.openWaiters.getOrDefault(pk)
        if pw != nil and pw.binding != nil:
          if pw.binding.bindingBytes != m.bytesB:
            answer(
              m.reply,
              refusal(
                ecNotReady,
                "an Open Admission association for this target and export is already opening at another Control address",
                flOwn,
              ),
            )
            return true
          let b = RemoteBindingObj(
            consumer: m.textB,
            attempt: m.textC,
            targetRuntime: m.textD,
            targetKey: pw.binding.targetKey,
            host: m.textA,
            port: m.port,
            serverName: m.textF,
            profile: RemoteOpenTlsTcp,
            bindingBytes: m.bytesB,
            expectedRoot: m.root,
            phase: bpOpen,
            once: m.flag,
            exempt: m.exempt,
            authSeq: m.authSeq,
            authUntil: m.authUntil,
            authRenewMono: authRen,
            authDeadlineMono: authDl,
          )
          pw.sharedWaiters.add((b, m.reply))
          m.reply = nil
          return true
      # Others may have dialed since `smCheckOpenAssoc`.
      let full = r.outgoingRefusal(st, m.textB)
      if full.isSome:
        answer(m.reply, full.get)
        return true
      openKeyOpt = Opt.some(key)
    inc st.nextConnId
    let connId = st.nextConnId
    let deadline = getMonoTime() + times.initDuration(milliseconds = r.openTimeoutMs)
    st.openWaiters[(run, connId)] = OpenWaiter(
      consumer: m.textB,
      attempt: m.textC,
      openKey: openKeyOpt,
      exportBytes: m.bytesC,
      binding: RemoteBindingObj(
        consumer: m.textB,
        attempt: m.textC,
        targetRuntime: m.textD,
        targetKey: (if m.textE.len > 0: m.textE else: m.textD),
        host: m.textA,
        port: m.port,
        serverName: m.textF,
        profile: prof,
        bindingBytes: m.bytesB,
        expectedRoot: m.root,
        run: run,
        connId: connId,
        conn: callerConn(srcRcBoundary()),
        phase: bpOpen,
        once: m.flag,
        exempt: m.exempt,
        authSeq: m.authSeq,
        authUntil: m.authUntil,
        authRenewMono: authRen,
        authDeadlineMono: authDl,
        stopDeadline: (if stopping: Opt.some(until) else: Opt.none(MonoTime)),
      ),
      deadline: (if stopping: min(until, deadline) else: deadline),
      cause: (if stopping: flOwn else: flTimedOut),
      reply: m.reply,
    )
    if openKeyOpt.isSome:
      st.openPending[openKeyOpt.get] = (run, connId)
    m.reply = nil
    r.sup.post(
      run,
      [
        toMessage(
          LcnRchOpenRc(
            id: connId,
            host: m.textA,
            port: m.port,
            server_name: (if m.textF.len > 0: Opt.some(m.textF)
            else: Opt.none(string)),
            expected_root: @(m.root),
            hello: m.bytesA,
            once: m.flag,
            profile:
              (if prof == RemoteOpenTlsTcp: Opt.some(prof)
              else: Opt.none(string)),
            expected_export: (
              if prof == RemoteOpenTlsTcp: Opt.some(m.bytesC)
              else: Opt.none(seq[byte])
            ),
          )
        )
      ],
    )
  of smOpenSessionWait:
    let run = m.u64
    if (m.textC, m.textD) in st.stopping:
      wipe(m.bytesA)
      wipe(m.bytesB)
      wipe(m.bytesF)
      answer(m.reply, refusal(ecNotReady, "the consumer is stopping", flOwn))
      return true
    inc st.nextConnId
    let connId = st.nextConnId
    st.openWaiters[(run, connId)] = OpenWaiter(
      consumer: m.textC,
      attempt: m.textD,
      cause: flTimedOut,
      deadline: getMonoTime() + times.initDuration(milliseconds = r.openTimeoutMs),
      reply: m.reply,
    )
    m.reply = nil
    let isOpen = m.textF == RemoteOpenTlsTcp
    var openProofOpt = Opt.none(LcnRchOpenProof)
    if isOpen:
      openProofOpt = Opt.some(
        LcnRchOpenProof(
          admission: move m.bytesC,
          export_ref: move m.bytesD,
          route: m.textG,
          access: move m.bytesE,
          raw_ticket: move m.bytesF,
        )
      )
    var msgs = [
      toMessage(
        LcnRchOpenSession(
          id: connId,
          host: m.textA,
          port: m.port,
          server_name: (if m.textE.len > 0: Opt.some(m.textE)
          else: Opt.none(string)),
          provider: m.textB,
          expected_root: @(m.root),
          hello: move m.bytesA,
          local_ticket: move m.bytesB,
          profile: (if isOpen: Opt.some(RemoteOpenTlsTcp) else: Opt.none(string)),
          control_conn_id: (if isOpen: Opt.some(m.u64b) else: Opt.none(uint64)),
          open_proof: move openProofOpt,
        )
      )
    ]
    r.sup.post(run, msgs)
    # [G414] The frame holds its copy.
    wipe(msgs[0].arm_lcn_Rch_open_session.hello)
    wipe(msgs[0].arm_lcn_Rch_open_session.local_ticket)
    if msgs[0].arm_lcn_Rch_open_session.open_proof.isSome:
      wipe(msgs[0].arm_lcn_Rch_open_session.open_proof.get.raw_ticket)
  of smRouteClosed:
    let a = st.asyncs.getOrDefault(m.u64)
    if a != nil and not a.posted:
      if a.failure.isSome:
        r.complete(st, a, Result[seq[byte], InvocationFailure].err(a.failure.get))
      else:
        r.complete(st, a, Result[seq[byte], InvocationFailure].ok(a.response))
  of smBindingTarget:
    let b = st.bindings.getOrDefault(m.u64)
    answer(
      m.reply, SrcReply(ok: b != nil, textA: (if b != nil: b.targetRuntime else: ""))
    )
  of smBindingConsumer:
    let b = st.bindings.getOrDefault(m.u64)
    answer(
      m.reply,
      SrcReply(
        ok: b != nil,
        textA: (if b != nil: b.consumer else: ""),
        textB: (if b != nil: b.attempt else: ""),
      ),
    )
  of smCallSync, smCallSyncTimed:
    let b = st.bindings.getOrDefault(m.u64)
    let no = b.notUsable
    if no.isSome:
      answer(m.reply, no.get)
      return true
    if r.waitsForAuthority(st, b, m):
      return true
    let enc = encodeCallFrame(b, m.textA, m.bytesA)
    if enc.isErr:
      let f = enc.error
      answer(
        m.reply, SrcReply(ok: false, code: f.code, msg: f.message.get(""), failure: f)
      )
      return true
    let (reqId, frame) = enc.get
    let dl =
      if m.kind == smCallSyncTimed:
        Opt.some(m.deadline)
      else:
        Opt.none(MonoTime)
    let pc = PendingCall(
      id: reqId,
      binding: b,
      route: closedRoute(m.textA, m.bytesA),
      deadline: dl,
      reply: m.reply,
    )
    if pc.route.len > 0:
      pc.deadline = closeDeadline(dl)
    m.reply = nil
    b.calls[reqId] = pc
    if b.openAssoc != nil:
      b.openAssoc.calls[reqId] = pc
      r.sup.post(
        b.openAssoc.run, [toMessage(LcnRchRcOut(id: b.openAssoc.connId, frame: frame))]
      )
    else:
      r.sup.post(b.run, [toMessage(LcnRchRcOut(id: b.connId, frame: frame))])
  of smIntercept:
    let res = r.intercept(
      st,
      (m.textA, m.textB, m.textC, m.textD, m.textF, m.port, m.root, m.bytesC, m.u64c),
      m.textE,
      m.bytesA,
      m.bytesB,
      m.flag,
      syncReply = m.reply,
    )
    if m.reply != nil:
      answer(m.reply, res)
  of smPrepareAsync:
    let b = st.bindings.getOrDefault(m.u64)
    let no = b.notUsable
    if no.isSome:
      answer(m.reply, no.get)
      return true
    let val = decodePayload(m.bytesA).valueOr:
      answer(m.reply, SrcReply(ok: false, failure: toFailure(error)))
      return true
    let check = srcRcBoundary().commitRequest(m.textA, val)
    if check.isErr:
      answer(m.reply, SrcReply(ok: false, failure: check.error.failure))
      return true
    if st.laneOf(b.consumer, b.attempt, lkCompletions) == nil:
      answer(m.reply, refusal(ecModule, "no capacity for another asynchronous call"))
      return true
    inc st.nextAsyncId
    let aid = st.nextAsyncId
    let a = AsyncEntry(
      id: aid,
      binding: b,
      bare: m.textA,
      params: m.bytesA,
      timeoutMs: (if m.flag: Opt.some(m.u64b) else: Opt.none(uint64)),
      complete: m.complete,
      userData: m.userData,
      gate: newGate(),
    )
    st.asyncs[aid] = a
    inc b.holds
    answer(m.reply, SrcReply(ok: true, u64: aid, gate: retain(a.gate)))
  of smSubmitAsync:
    # `flag`: it waited for its binding's evaluation.
    let a = st.asyncs.getOrDefault(m.u64)
    if a == nil or a.decided or (a.submitted and not m.flag):
      return true
    a.submitted = true
    let b = a.binding
    if a.cancelled:
      r.endCall(st, a, ecCancelled, "the call was cancelled")
      return true
    if a.timeoutMs == Opt.some(0'u64):
      # [SPEC INTERFACE l.2017] Expires at once, without dispatch.
      r.endCall(st, a, ecTimeout, "the call timed out")
      return true
    if b.phase != bpOpen:
      r.endCall(
        st,
        a,
        (if b.phase == bpFailed: b.failCode else: ecNotReady),
        "the remote binding is not open",
      )
      return true
    if a.timeoutMs.isSome:
      let ms = int64(min(a.timeoutMs.get, uint64(high(int64) div 2_000_000)))
      a.deadline = Opt.some(m.deadline + initDuration(milliseconds = ms))
      a.limit = a.deadline
    m.flag = true
    if r.waitsForAuthority(st, b, m):
      return true
    let (reqId, fr) = encodeCallFrame(b, a.bare, a.params).valueOr:
      r.endCall(st, a, error.code, error.message.get(""))
      return true
    a.reqId = Opt.some(reqId)
    a.route = closedRoute(a.bare, a.params)
    if a.route.len > 0:
      a.deadline = closeDeadline(a.deadline)
    let pc = PendingCall(id: reqId, binding: b, asyncId: Opt.some(a.id))
    b.calls[reqId] = pc
    if b.openAssoc != nil:
      b.openAssoc.calls[reqId] = pc
      r.sup.post(
        b.openAssoc.run, [toMessage(LcnRchRcOut(id: b.openAssoc.connId, frame: fr))]
      )
    else:
      r.sup.post(b.run, [toMessage(LcnRchRcOut(id: b.connId, frame: fr))])
  of smCancelAsync:
    let a = st.asyncs.getOrDefault(m.u64)
    if a != nil:
      if a.submitted:
        r.endCall(st, a, ecCancelled, "the call was cancelled")
      else:
        a.cancelled = true
  of smReleaseAsync:
    # [SPEC INTERFACE l.2038-2042] The caller waits for a submitted call's
    # completion through the gate; an unsubmitted one is discarded.
    let a = st.asyncs.getOrDefault(m.u64)
    if a != nil and a.submitted:
      r.endCall(st, a, ecCancelled, "the call was released")
      a.released = true
      if a.posted:
        r.forget(st, a)
    elif a != nil:
      a.gate.shut()
      discard a.decide()
      r.unhold(st, a.binding)
      r.forget(st, a)
    answer(m.reply, SrcReply(ok: true))
  of smSubscribe:
    let b = st.bindings.getOrDefault(m.u64)
    let no = b.notUsable
    if no.isSome:
      answer(m.reply, no.get)
      return true
    if r.waitsForAuthority(st, b, m):
      return true
    if st.laneOf(b.consumer, b.attempt, lkEvents) == nil:
      answer(m.reply, refusal(ecModule, "no capacity for another subscription"))
      return true
    if b.openAssoc != nil:
      let oa = b.openAssoc
      inc oa.nextSubId
      let subId = oa.nextSubId
      let fr = oa.conn.subscribe(subId, m.textA).valueOr:
        let f = InvocationFailure(code: error.code, message: Opt.some(error.msg))
        answer(m.reply, SrcReply(ok: false, failure: f))
        return true
      let ps = PendingSub(
        id: subId,
        binding: b,
        gate: newGate(),
        handler: m.eventFn,
        userData: m.userData,
        reply: m.reply,
      )
      b.subs[subId] = ps
      oa.subs[subId] = ps
      m.reply = nil
      r.sup.post(oa.run, [toMessage(LcnRchRcOut(id: oa.connId, frame: fr))])
    else:
      inc b.nextSubId
      let subId = b.nextSubId
      let fr = b.conn.subscribe(subId, m.textA).valueOr:
        let f = InvocationFailure(code: error.code, message: Opt.some(error.msg))
        answer(m.reply, SrcReply(ok: false, failure: f))
        return true
      b.subs[subId] = PendingSub(
        id: subId,
        binding: b,
        gate: newGate(),
        handler: m.eventFn,
        userData: m.userData,
        reply: m.reply,
      )
      m.reply = nil
      r.sup.post(b.run, [toMessage(LcnRchRcOut(id: b.connId, frame: fr))])
  of smUnsubscribe:
    let b = st.bindings.getOrDefault(m.u64)
    if b == nil or b.released:
      answer(m.reply, refusal(ecNotReady, "the remote binding is released", flOwn))
      return true
    var over: ptr CbGate
    if b.ended.pop(m.u64b, over):
      # [SPEC INTERFACE l.1482] The binding ended it; its handler may still run.
      answer(m.reply, SrcReply(ok: true, gate: over))
      return true
    if b.phase == bpFailed:
      answer(m.reply, refusal(b.failCode, b.failMsg, b.failCause))
      return true
    let fr =
      if b.openAssoc != nil:
        b.openAssoc.conn.unsubscribe(m.u64b)
      else:
        b.conn.unsubscribe(m.u64b)
    if fr.isErr:
      let f = InvocationFailure(code: fr.error.code, message: Opt.some(fr.error.msg))
      answer(m.reply, SrcReply(ok: false, failure: f))
      return true
    if b.openAssoc != nil:
      b.openAssoc.subs.del(m.u64b)
      r.sup.post(
        b.openAssoc.run, [toMessage(LcnRchRcOut(id: b.openAssoc.connId, frame: fr.get))]
      )
    else:
      r.sup.post(b.run, [toMessage(LcnRchRcOut(id: b.connId, frame: fr.get))])
    # [SPEC INTERFACE l.1416-1420] No handler begins from now on; the caller
    # waits for a running one, and its reference is the actor's.
    var gate: ptr CbGate = nil
    let ps = b.subs.getOrDefault(m.u64b)
    if ps != nil:
      b.subs.del(m.u64b)
      ps.gate.shut()
      gate = ps.gate
    answer(m.reply, SrcReply(ok: true, gate: gate))
  of smObserveSubEnd:
    let b = st.bindings.getOrDefault(m.u64)
    if b == nil or b.released:
      answer(m.reply, refusal(ecNotReady, "the remote binding is released", flOwn))
      return true
    if not b.subEndHandler.isNil:
      # [SPEC INTERFACE l.1477] One registration.
      answer(
        m.reply,
        refusal(ecInvalidParams, "a subscription-end handler is already registered"),
      )
      return true
    if st.laneOf(b.consumer, b.attempt, lkEvents) == nil:
      answer(m.reply, refusal(ecModule, "no capacity for a subscription-end handler"))
      return true
    b.subEndHandler = m.subEndFn
    b.subEndData = m.userData
    answer(m.reply, SrcReply(ok: true))
  of smReleaseBinding:
    let b = st.bindings.getOrDefault(m.u64)
    if b != nil and not b.released:
      b.released = true
      inc b.holds # it outlives the calls ended here
      b.gate.shut()
      b.heldEvents.setLen(0)
      var submitted: seq[SrcMsg]
      for h in b.held.mitems:
        if h.kind == smSubmitAsync:
          submitted.add(move h)
        else:
          answer(h.reply, refusal(ecNotReady, "the remote binding was released", flOwn))
      b.held = move submitted
      var sync: seq[PendingCall]
      for pc in b.calls.values:
        if pc.asyncId.isNone and not pc.done and not pc.closing:
          sync.add(pc)
      for pc in sync:
        if pc.done:
          continue
        pc.done = true
        b.calls.del(pc.id)
        if b.phase in {bpOpen, bpStopping}:
          r.giveUp(b, pc.id)
        r.failCall(
          st,
          b.consumer,
          b.targetRuntime,
          pc,
          refusal(ecNotReady, "the remote binding was released", flOwn),
        )
      for ps in b.subs.values:
        ps.gate.shut()
        if b.openAssoc != nil:
          discard b.openAssoc.conn.abandonSubscription(ps.id)
          b.openAssoc.subs.del(ps.id)
        else:
          discard b.conn.abandonSubscription(ps.id)
        if not ps.done:
          ps.done = true
          answer(
            ps.reply, refusal(ecNotReady, "the remote binding was released", flOwn)
          )
      r.unhold(st, b)
    answer(m.reply, SrcReply(ok: true))
  of smPeekRouteForSession, smPopRouteForSession:
    let consumer = m.textA
    let routeId = m.textB
    let targetRuntime = m.textC
    let fromLocal = m.flag
    let expectedRoot = m.root
    let set = acceptSchemaResponse(m.bytesA, AcceptOptions(system: true)).valueOr:
      let f = InvocationFailure(
        code: ecInvalidParams, message: Opt.some("invalid construction input: " & error)
      )
      answer(m.reply, SrcReply(ok: false, failure: f))
      return true
    let sr = st.routes.getOrDefault((consumer, routeId))
    if sr == nil or sr.consumer != consumer:
      answer(
        m.reply,
        SrcReply(
          ok: false,
          failure: InvocationFailure(
            code: ecNotAuthorised, message: Opt.some("not authorised")
          ),
        ),
      )
      return true
    if fromLocal:
      if not (sr.establishedViaLocalRenew or sr.localMaterializable):
        answer(
          m.reply,
          SrcReply(
            ok: false,
            failure: InvocationFailure(
              code: ecNotAuthorised, message: Opt.some("not authorised")
            ),
          ),
        )
        return true
    else:
      if sr.targetRuntime != targetRuntime:
        answer(
          m.reply,
          SrcReply(
            ok: false,
            failure: InvocationFailure(
              code: ecNotAuthorised, message: Opt.some("not authorised")
            ),
          ),
        )
        return true
    # [SPEC RUNTIME §9.3.9.2; CORE3D-F3(b)] Check pre-tick Open Admission expiry
    # BEFORE `sr.state != rtReady` / `expectedRoot` / `refusesMarked` so an
    # expired Open Admission always revokes the route and returns
    # `NOT_AUTHORISED` ahead of `VERSION_MISMATCH`.
    var openAssoc: OpenAssoc = nil
    if sr.openAssocId != 0:
      openAssoc = st.openAssocsById.getOrDefault(sr.openAssocId)
      if openAssoc != nil and openAssoc.openAssocOver():
        if not openAssoc.closed:
          r.closeOpenAssoc(st, openAssoc, ecNotAuthorised, AssocCertOver, flOwn)
        openAssoc = nil
      elif sr.state == rtReady and openAssoc == nil:
        sr.state = rtRevoked
        sr.ticketSpent = true
        wipe(sr.ticket)
    if sr.state != rtReady:
      answer(
        m.reply,
        SrcReply(
          ok: false,
          failure: InvocationFailure(
            code: (if sr.state == rtRevoked: ecNotAuthorised else: ecNotReady),
            message: Opt.some("the remote route is " & $sr.state),
          ),
        ),
      )
      return true
    if sr.selectedContract != expectedRoot or set.primary.root != expectedRoot:
      answer(
        m.reply,
        SrcReply(
          ok: false,
          failure: InvocationFailure(
            code: ecVersionMismatch,
            message: Opt.some("the expected contract root is not the route's contract"),
          ),
        ),
      )
      return true
    # [SPEC RUNTIME l.3136-3138, l.3148-3154; TRANSPORT l.1315-1319; G1425]
    # Before a session is opened and the ticket offered, for a target that let
    # it pass: a scope that lists what the route's contract does not define (a
    # method of an interface it implements, say), or that permits a marked one.
    let sel = selectContractFromSet(set, expectedRoot, sr.descProvider, set.context)
    let routeProfile = if sr.descProfile.len > 0: sr.descProfile else: RemoteTlsTcp
    let outside = checkAccessRoots(sr.access, sel)
    if outside.isErr or refusesMarked(routeProfile, sr.access, sel):
      answer(
        m.reply,
        SrcReply(
          ok: false,
          failure: InvocationFailure(
            code: ecInvalidParams,
            message: Opt.some(if outside.isErr: outside.error else: MarkedRemote),
          ),
        ),
      )
      return true
    # [SPEC RUNTIME §4.1 l.741-752] Reuse an existing live remote provider
    # session for `(consumer, route)`, coalesce concurrent opens, or fail with
    # `NOT_READY` without sending a Hello if neither a live session nor an
    # unused ticket is available.
    r.fenceLiveIfClosed(st, sr)
    let hasLive = sr.live != nil and sr.live.open and not sr.live.liveBoundsElapsed()
    if not hasLive and sr.opening == 0 and (sr.ticketSpent or sr.ticket.len == 0):
      answer(
        m.reply,
        SrcReply(
          ok: false,
          failure: InvocationFailure(
            code: ecNotReady,
            message: Opt.some(
              "the remote route has no live session and no unused ticket; renew_route issues one"
            ),
          ),
        ),
      )
      return true
    # [SPEC RUNTIME §9.3.8] The invocation binding of the session this caller
    # gets: the live one's, the one being opened's, or the candidate's.
    let invBinding =
      if hasLive and sr.live.invBindingBytes.len > 0:
        sr.live.invBindingBytes
      elif sr.opening != 0:
        sr.popped.binding
      elif sr.invBindingBytes.len > 0:
        sr.invBindingBytes
      else:
        encodeBindingInput(
          sr.descRuntime, sr.descHost, sr.descPort, sr.descServerName, routeProfile
        )
    if m.kind == smPeekRouteForSession:
      # Returned for the per-address `remote_use_scope` check BEFORE spending
      # the ticket or dialing.
      answer(
        m.reply,
        SrcReply(
          ok: true,
          bytes: invBinding,
          bytesC: sr.rcBindingBytes,
          textA: sr.descRuntime,
          rev: sr.rev,
          root: sr.targetRcRoot,
        ),
      )
      return true
    if m.rev != sr.rev or m.bytesB != invBinding or
        m.authSeq != r.authSeqAtomic.load(moAcquire):
      # [SPEC RUNTIME §9.3.8, §9.3.13] The decision is not of this address, of
      # this state of the route or of the authority's present state: nothing is
      # claimed, and the ticket stays unspent.
      answer(
        m.reply,
        SrcReply(
          ok: false,
          again: true,
          failure: InvocationFailure(
            code: ecNotReady, message: Opt.some("the remote route changed")
          ),
        ),
      )
      return true
    if hasLive and sr.live.tportConn != 0:
      answer(
        m.reply,
        SrcReply(
          ok: true,
          flag: true,
          u64: sr.live.run,
          u64b: sr.live.connId,
          sharedConn: sr.live.tportConn,
          textB: sr.descProvider,
          access: sr.access,
          expiresAt: sr.expiresAt,
          rev: sr.rev,
          sessionExpiresAt: sr.live.expiresAtWallMs,
          sessionValidForMs: monoRemainingMs(sr.live.expiresAtMono, getMonoTime()),
        ),
      )
      return true
    if sr.opening != 0 or hasLive:
      # Coalesce concurrent `materialize_route` calls onto the single live
      # session once the first opener binds `tportConn`.
      sr.openWaiters.add(m.reply)
      m.reply = nil
      when defined(lcnTestHooks):
        discard openQueuedForTests.fetchAdd(1, moAcquireRelease)
      return true
    inc st.openings
    sr.opening = st.openings
    sr.popped = PoppedState(
      rev: sr.rev,
      binding: invBinding,
      expiresAt: sr.expiresAt,
      expiresObservedWallMs: sr.expiresObservedWallMs,
      expiresObservedMono: sr.expiresObservedMono,
    )
    var tk = move sr.ticket
    sr.ticket.setLen(0)
    sr.ticketSpent = true
    answer(
      m.reply,
      SrcReply(
        ok: true,
        flag: false,
        bytes: move tk,
        bytesC: (if openAssoc != nil: openAssoc.admissionRefBytes
        else: @[]),
        bytesD: (if openAssoc != nil: openAssoc.exportBytes else: @[]),
        u64: (if openAssoc != nil: openAssoc.run else: 0'u64),
        u64b: (if openAssoc != nil: openAssoc.connId else: 0'u64),
        textA: sr.descHost,
        textB: sr.descProvider,
        textC: sr.targetRuntime,
        textD: sr.targetKey,
        textF: routeProfile,
        port: sr.descPort,
        access: sr.access,
        expiresAt: sr.expiresAt,
        rev: sr.rev,
        opening: sr.opening,
        list: @[sr.descServerName],
      ),
    )
  of smRecordSession:
    st.sessionRunByConn[(m.u64, m.u64b)] = (if m.textD.len > 0: m.textD else: m.textC)
    let sr = st.routes.getOrDefault((m.textA, m.textB))
    if sr != nil and sr.state != rtReady:
      # [RUN-1049] The route ended while its session was being opened.
      r.sup.post(m.u64, [toMessage(LcnRchCloseConn(id: m.u64b))])
      sr.opening = 0
      let f = sr.endedFailure
      wakeOpenWaiters(sr, SrcReply(ok: false, code: f.code, failure: f))
      answer(m.reply, SrcReply(ok: false, flag: true, code: f.code, failure: f))
      return true
    if sr != nil and sr.opening != m.opening:
      # The route this session was opened for is gone, and another has its place.
      r.sup.post(m.u64, [toMessage(LcnRchCloseConn(id: m.u64b))])
      let f = InvocationFailure(
        code: ecNotReady, message: Opt.some("the remote route was replaced")
      )
      answer(m.reply, SrcReply(ok: false, code: f.code, failure: f))
      return true
    var sessWall = Opt.none(uint64)
    var sessValid = Opt.none(uint64)
    if sr != nil:
      let wNow = nowWallMs()
      let mNow = getMonoTime()
      let certDl =
        if m.u64c != 0:
          Opt.some(m.u64c)
        else:
          Opt.none(uint64)
      # [SPEC RUNTIME §9.3.16] The expiry its ticket came with: a renewal since
      # continues a session only through a `SessionRenewal` on it. The
      # `remote_use_scope` decision is no part of it: replaced in time, it keeps
      # the session, and the engine ends it when it is not (§9.3.8; G1368). Nor
      # is the admission's: the target ends that, and closes the association.
      var effWall = sr.popped.expiresAt
      if certDl.isSome:
        effWall =
          if effWall.isSome:
            Opt.some(min(effWall.get, certDl.get))
          else:
            certDl
      var effMono = Opt.none(MonoTime)
      var remOpt = Opt.none(uint64)
      if effWall.isSome:
        # [SPEC RUNTIME §9.3.16; CORE3C-F3] Clamp remaining monotonic validity
        # against every contributing wall-clock observation point so backward
        # wall-clock jumps cannot extend session validity.
        var rem =
          if effWall.get > wNow:
            effWall.get - wNow
          else:
            0'u64
        if sr.popped.expiresAt.isSome:
          rem = min(
            rem,
            clampedRemainingMs(
              sr.popped.expiresAt.get, wNow, sr.popped.expiresObservedWallMs,
              sr.popped.expiresObservedMono, mNow,
            ),
          )
        if certDl.isSome:
          rem = min(rem, clampedRemainingMs(certDl.get, wNow, wNow, mNow, mNow))
        remOpt = Opt.some(rem)
        let remMs = int64(min(rem, uint64(high(int64) div 2_000_000)))
        effMono = Opt.some(mNow + initDuration(milliseconds = remMs))
      sessWall = effWall
      sessValid = remOpt
      let live = LiveRemoteSession(
        run: m.u64,
        connId: m.u64b,
        open: true,
        renewal: callerRenewal(enabled = true),
        invBindingBytes: sr.popped.binding,
        certDeadlineMs: certDl,
        certObservedWallMs: wNow,
        certObservedMono: mNow,
        expiresAtWallMs: effWall,
        expiresAtMono: effMono,
        opening: m.opening,
      )
      sr.live = live
      st.sessionByConn[(m.u64, m.u64b)] = sr
      sr.sessions.add((m.u64, m.u64b))
    answer(
      m.reply,
      SrcReply(
        ok: true,
        bytesC: (if sr != nil: sr.rcBindingBytes else: @[]),
        expiresAt: (if sr != nil: sr.expiresAt else: Opt.none(uint64)),
        rev: (if sr != nil: sr.rev else: 0'u64),
        sessionExpiresAt: sessWall,
        sessionValidForMs: sessValid,
      ),
    )
  of smBindSessionConn:
    let sr = st.routes.getOrDefault((m.textA, m.textB))
    if sr != nil and sr.opening == m.opening:
      sr.opening = 0
      var closedEarlyRem = false
      if r.takeClosedConn(m.u64c, closedEarlyRem):
        if sr.live != nil and sr.live.opening == m.opening:
          r.closeLiveSession(st, sr, closeRemote = closedEarlyRem)
        let f = InvocationFailure(
          code: ecNotReady,
          message: Opt.some("the remote provider session closed before binding"),
        )
        wakeOpenWaiters(sr, SrcReply(ok: false, code: f.code, failure: f))
      elif sr.live != nil and sr.live.open and sr.live.opening == m.opening:
        sr.live.tportConn = m.u64c
        sr.live.hosted = m.flag
        wakeOpenWaiters(
          sr,
          SrcReply(
            ok: true,
            flag: true,
            u64: sr.live.run,
            u64b: sr.live.connId,
            sharedConn: m.u64c,
            textB: sr.descProvider,
            access: sr.access,
            expiresAt: sr.expiresAt,
            rev: sr.rev,
            sessionExpiresAt: sr.live.expiresAtWallMs,
            sessionValidForMs: monoRemainingMs(sr.live.expiresAtMono, getMonoTime()),
          ),
        )
      else:
        let f = InvocationFailure(
          code: ecNotReady,
          message: Opt.some("the remote provider session closed before binding"),
        )
        wakeOpenWaiters(sr, SrcReply(ok: false, code: f.code, failure: f))
    answer(m.reply, SrcReply(ok: true))
  of smCancelOpenSession:
    let sr = st.routes.getOrDefault((m.textA, m.textB))
    let claimed = sr != nil and sr.opening == m.opening
    # [SPEC RUNTIME §9.3.16; TRANSPORT §8.1.1] A renewal since the ticket was
    # taken left another one, and its Runtime refuses the older.
    let again =
      claimed and sr.state == rtReady and sr.rev != sr.popped.rev and not sr.ticketSpent
    if claimed:
      sr.opening = 0
      if m.bytesA.len > 0 and sr.state == rtReady and sr.rev == sr.popped.rev:
        # [SPEC TRANSPORT §8.1.1] A ticket nobody was offered is unused.
        sr.ticket = move m.bytesA
        sr.ticketSpent = false
      if sr.live != nil and sr.live.opening == m.opening:
        r.closeLiveSession(st, sr, closeRemote = false)
      let code =
        if m.u64c != 0:
          toErrorCode(uint8(m.u64c))
        else:
          ecNotReady
      let msg = if m.textC.len > 0: m.textC else: "remote session open failed"
      wakeOpenWaiters(
        sr,
        SrcReply(
          ok: false,
          again: again,
          code: code,
          msg: msg,
          failure: InvocationFailure(code: code, message: Opt.some(msg)),
        ),
      )
    wipe(m.bytesA)
    if sr != nil and sr.state != rtReady:
      let f = sr.endedFailure
      answer(m.reply, SrcReply(ok: true, flag: true, code: f.code))
    else:
      answer(m.reply, SrcReply(ok: true, again: again))
  of smLinkClosed:
    r.forgetClosedConn(m.u64)
    let sr = st.routes.getOrDefault((m.textA, m.textB))
    if sr != nil and sr.live != nil and sr.live.tportConn == m.u64:
      r.closeLiveSession(st, sr, closeRemote = m.flag)
  of smInstallRenewal:
    # [SPEC RUNTIME §9.3.16; TRANSPORT §3.5; CORE3C-F3] Finalize local
    # installation of a target-accepted SessionRenewalResult on
    # `(consumer, route, run, connId)` with backward wall-clock rollback clamping.
    let sr = st.routes.getOrDefault((m.textA, m.textB))
    r.fenceLiveIfClosed(st, sr)
    let baseResp = LogosNSRuntimeControlRenewRouteResponse.decode(m.bytesA).valueOr:
      if sr != nil and sr.live != nil and sr.live.run == m.u64 and
          sr.live.connId == m.u64b:
        r.closeLiveSession(st, sr, closeRemote = true)
      answer(m.reply, refusal(ecModule, "cannot decode renew_route base response"))
      return true
    let wallNow = nowWallMs()
    let monoNow = getMonoTime()
    let targetExpiresAt = m.authSeq
    var canInstall =
      sr != nil and sr.state == rtReady and sr.live != nil and sr.live.open and
      sr.live.run == m.u64 and sr.live.connId == m.u64b and
      not sr.live.liveBoundsElapsed() and m.verdict == avAllow
    if sr != nil and sr.openAssocId != 0 and
        st.openAssocsById.getOrDefault(sr.openAssocId).openAssocOver():
      canInstall = false
    if m.authUntil.isSome and
        (m.authUntil.get <= wallNow or m.authUntil.get <= m.authIssuedAt):
      # [SPEC RUNTIME §9.3.8] The remote-use decision is a condition of the
      # successor, and no limit of its validity (§9.3.16): the engine enforces its
      # end for the route.
      canInstall = false
    var effWallMs = targetExpiresAt
    var validForMs = 0'u64
    var effMono: MonoTime
    if canInstall:
      if sr.expiresAt.isSome:
        effWallMs = min(effWallMs, sr.expiresAt.get)
      if sr.live.certDeadlineMs.isSome:
        effWallMs = min(effWallMs, sr.live.certDeadlineMs.get)
      if effWallMs <= wallNow:
        canInstall = false
      else:
        validForMs = effWallMs - wallNow
        validForMs = min(
          validForMs,
          clampedRemainingMs(
            targetExpiresAt, wallNow, sr.live.lastTargetObsWallMs,
            sr.live.lastTargetObsMono, monoNow,
          ),
        )
        validForMs = min(
          validForMs,
          clampedRemainingMs(
            targetExpiresAt, wallNow, sr.live.lastRenewStartWallMs,
            sr.live.lastRenewStartMono, monoNow,
          ),
        )
        if sr.expiresAt.isSome:
          validForMs = min(
            validForMs,
            clampedRemainingMs(
              sr.expiresAt.get, wallNow, sr.expiresObservedWallMs,
              sr.expiresObservedMono, monoNow,
            ),
          )
        if sr.live.certDeadlineMs.isSome:
          validForMs = min(
            validForMs,
            clampedRemainingMs(
              sr.live.certDeadlineMs.get, wallNow, sr.live.certObservedWallMs,
              sr.live.certObservedMono, monoNow,
            ),
          )
        if validForMs == 0'u64:
          canInstall = false
        else:
          let remMs = int64(min(validForMs, uint64(high(int64) div 2_000_000)))
          effMono = monoNow + initDuration(milliseconds = remMs)
    if not canInstall:
      # [SPEC RUNTIME §9.3.16; TRANSPORT §3.5] Installation failed after
      # provider success: MUST close the provider session and report
      # `not-continued` (`invocation` absent).
      if sr != nil and sr.live != nil and sr.live.run == m.u64 and
          sr.live.connId == m.u64b:
        r.closeLiveSession(st, sr, closeRemote = true)
      let enc = encodeRenewOutcome(baseResp, notContinuedOutcome()).valueOr:
        answer(m.reply, SrcReply(ok: false, failure: error))
        return true
      answer(
        m.reply,
        SrcReply(
          ok: true,
          flag: false,
          bytes: enc,
          bytesC: (if sr != nil: sr.rcBindingBytes else: @[]),
          expiresAt: (if sr != nil: sr.expiresAt else: Opt.none(uint64)),
          rev: (if sr != nil: sr.rev else: 0'u64),
        ),
      )
      return true
    sr.live.expiresAtWallMs = Opt.some(effWallMs)
    sr.live.expiresAtMono = Opt.some(effMono)
    let enc = encodeRenewOutcome(
      baseResp, continuedOutcome(m.u64c, effWallMs, validForMs)
    ).valueOr:
      r.closeLiveSession(st, sr, closeRemote = true)
      answer(m.reply, SrcReply(ok: false, failure: error))
      return true
    answer(
      m.reply,
      SrcReply(
        ok: true,
        flag: true,
        bytes: enc,
        bytesC: sr.rcBindingBytes,
        sharedConn: sr.live.tportConn,
        expiresAt: sr.expiresAt,
        rev: sr.rev,
        sessionExpiresAt: Opt.some(effWallMs),
        sessionValidForMs: Opt.some(validForMs),
      ),
    )
  of smCompleteAsyncRenew:
    let a = st.asyncs.getOrDefault(m.u64)
    if a != nil and not a.posted:
      if m.flag:
        r.complete(st, a, Result[seq[byte], InvocationFailure].ok(m.bytesA))
      else:
        r.complete(
          st,
          a,
          Result[seq[byte], InvocationFailure].err(
            InvocationFailure(code: ecModule, message: Opt.some(m.textA))
          ),
        )
  of smHasRoute:
    answer(m.reply, SrcReply(ok: (m.textA, m.textB) in st.routes))
  of smHasLocalRenewableRoute:
    let sr = st.routes.getOrDefault((m.textA, m.textB))
    answer(
      m.reply,
      SrcReply(
        ok: sr != nil and (sr.establishedViaLocalRenew or sr.localMaterializable)
      ),
    )
  of smLookupForward:
    let consumer = m.textA
    let attempt = m.textB
    let routeId = m.textC
    let op = m.textD
    let sr = st.routes.getOrDefault((consumer, routeId))
    if sr == nil or sr.consumer != consumer:
      answer(
        m.reply,
        SrcReply(
          ok: false,
          failure: InvocationFailure(
            code: ecNotAuthorised, message: Opt.some("not authorised")
          ),
        ),
      )
      return true
    if sr.state != rtReady and op == "renew_route":
      # [SPEC RUNTIME l.3094, l.3342; RUN-1049] Nothing is sent: the Runtime
      # that owns the route may still hold it ready.
      let f = sr.endedFailure
      answer(m.reply, SrcReply(ok: false, code: f.code, failure: f))
      return true
    var openBid = 0'u64
    for bid, b in st.bindings:
      if b.consumer == consumer and b.attempt == attempt and not b.released and
          b.targetRuntime == sr.targetRuntime and b.phase == bpOpen and not b.once and
          (sr.rcBindingBytes.len == 0 or b.bindingBytes == sr.rcBindingBytes):
        openBid = bid
        break
    var liveOpenAssocId = 0'u64
    var openAssocDead = false
    if sr.openAssocId != 0:
      let oa = st.openAssocsById.getOrDefault(sr.openAssocId)
      if oa != nil and not oa.openAssocOver():
        liveOpenAssocId = oa.id
      else:
        # [SPEC RUNTIME §7.5, §9.3.9.2, §9.3.16; CORE3D-F3(a)] Pre-tick expiry
        # ends the association as authority revocation (`rtRevoked`), never
        # overwriting with `rtClosed`.
        if oa != nil and not oa.closed:
          r.closeOpenAssoc(st, oa, ecNotAuthorised, AssocCertOver, flOwn)
        openAssocDead = true
        if op == "renew_route":
          answer(
            m.reply,
            SrcReply(
              ok: false,
              code: ecNotAuthorised,
              failure: InvocationFailure(
                code: ecNotAuthorised,
                message: Opt.some("the Open Admission association is no longer active"),
              ),
            ),
          )
          return true
        if op == "close_route" and sr.state == rtReady:
          sr.state = rtRevoked
          sr.ticketSpent = true
          wipe(sr.ticket)
          r.closeLiveSession(st, sr, closeRemote = true)
    answer(
      m.reply,
      SrcReply(
        ok: true,
        u64: openBid,
        u64b: uint64(ord(sr.state)),
        u64c: (if openAssocDead: 1'u64 else: 0'u64),
        sharedConn: liveOpenAssocId,
        textA: sr.targetRuntime,
        textB: sr.targetRcHost,
        textC: (if sr.state == rtReady: sr.targetKey else: ""),
          # an ended facade route's process may be gone with its facade
        textE: sr.targetRcServerName,
        textF: sr.targetRcProfile,
        bytesB: sr.rcBindingBytes,
        flag: sr.localMaterializable,
        port: sr.targetRcPort,
        root: sr.targetRcRoot,
      ),
    )
  of smBeginStop:
    let consumer = m.textA
    let attempt = m.textB
    let effective = m.deadline
    r.endAttemptRoutes(st, consumer, attempt, rtClosed)
    # [G575] Nor does a dial outlive the stop.
    st.stopping[(consumer, attempt)] = effective
    r.endDials(st, consumer, attempt, "the consumer is stopping")
    var stopping: seq[RemoteBindingObj]
    for b in st.bindings.values:
      if b.consumer == consumer and b.attempt == attempt and b.phase == bpOpen:
        b.phase = bpStopping
        b.stopDeadline = Opt.some(effective)
        stopping.add(b)
        for reqId, pc in b.calls:
          if not pc.done and not pc.cancelled and not pc.closing:
            pc.cancelled = true
            let fr =
              if b.openAssoc != nil:
                b.openAssoc.conn.cancel(reqId)
              else:
                b.conn.cancel(reqId)
            if fr.isSome:
              if b.openAssoc != nil:
                r.sup.post(
                  b.openAssoc.run,
                  [toMessage(LcnRchRcOut(id: b.openAssoc.connId, frame: fr.get))],
                )
              else:
                r.sup.post(b.run, [toMessage(LcnRchRcOut(id: b.connId, frame: fr.get))])
    for b in stopping:
      r.settleHeld(
        st, b, Opt.some(refusal(ecNotReady, "the consumer is stopping", flOwn))
      )
    answer(m.reply, SrcReply(ok: true))
  of smAuthorityChanged:
    # [SPEC CA l.920-922, l.931-943; RUNTIME §9.3.8, §9.3.9.2; Owner A4; CORE3D-F2]
    # Re-evaluate all open RC bindings AND retained Open Admission associations
    # whose binding handles have been released; materialized remote routes are
    # re-evaluated and gated in `engine.nim` (`st.srcRoutes`) directly.
    inc st.authSeq
    for b in st.bindings.values:
      if not b.exempt:
        r.reauthorize(st, b)
    for a in st.openAssocsById.values:
      if not a.closed and a.bindingIds.len == 0 and not a.exempt:
        r.reauthorizeOpenAssoc(st, a)
  of smReauthorized:
    if m.u64 == 0 and m.u64b != 0:
      let a = st.openAssocsById.getOrDefault(m.u64b)
      if a == nil or a.closed:
        return true
      a.authAsked = false
      case m.verdict
      of avAllow:
        a.authSeq = m.authSeq
        a.authUntil = m.authUntil
        let (ren, dl) = r.authDeadlines(m.authIssuedAt, m.authUntil)
        a.authRenewMono = ren
        a.authDeadlineMono = dl
        a.authExpired = false
        if a.authSeq != st.authSeq and a.bindingIds.len == 0 and not a.exempt:
          r.reauthorizeOpenAssoc(st, a)
      of avRefuse:
        r.closeOpenAssoc(st, a, ecNotAuthorised, "not authorised", flOwn)
      of avFailed:
        if not a.authExpired:
          a.authRenewMono = askAgainAt(a.authRenewMono, a.authDeadlineMono)
        elif a.authHurried:
          r.reauthorizeOpenAssoc(st, a) # the last one has the whole deadline
        else:
          r.closeOpenAssoc(st, a, ecNotAuthorised, "not authorised", flOwn)
      return true
    let b = st.bindings.getOrDefault(m.u64)
    if b == nil or b.phase != bpOpen:
      return true
    b.authAsked = false
    case m.verdict
    of avAllow:
      b.authSeq = m.authSeq
      b.authUntil = m.authUntil
      let (ren, dl) = r.authDeadlines(m.authIssuedAt, m.authUntil)
      b.authRenewMono = ren
      b.authDeadlineMono = dl
      b.authExpired = false
      if b.openAssoc != nil and not b.openAssoc.closed and
          b.authSeq >= b.openAssoc.authSeq:
        b.openAssoc.authSeq = b.authSeq
        b.openAssoc.authUntil = b.authUntil
        b.openAssoc.authRenewMono = ren
        b.openAssoc.authDeadlineMono = dl
        b.openAssoc.authExpired = false
      if not st.current(b):
        r.reauthorize(st, b)
        return true
      let events = move b.heldEvents
      b.heldEvents.setLen(0)
      for e in events:
        let ps = b.subs.getOrDefault(e.sub)
        if ps != nil and ps.ok:
          r.postEvent(st, b, ps, e.name, e.data)
      r.settleHeld(st, b, Opt.none(SrcReply))
    of avRefuse:
      # [SPEC CA l.940, l.943; INTERFACE l.1474-1476] The calls in flight have
      # no outcome; the subscriptions end.
      if b.openAssoc != nil:
        r.closeOpenAssoc(st, b.openAssoc, ecNotAuthorised, "not authorised", flOwn)
      else:
        r.failBinding(
          st,
          b,
          ecNotAuthorised,
          "not authorised",
          flOwn,
          began = ecTransport,
          ended = ecNotAuthorised,
        )
    of avFailed:
      if b.authExpired and b.authHurried:
        r.reauthorize(st, b) # the last one has the whole deadline
      elif b.authExpired:
        # [SPEC RUNTIME §9.3.8] valid_until elapsed without replacement.
        if b.openAssoc != nil:
          r.closeOpenAssoc(st, b.openAssoc, ecNotAuthorised, "not authorised", flOwn)
        else:
          r.failBinding(
            st,
            b,
            ecNotAuthorised,
            "not authorised",
            flOwn,
            began = ecTransport,
            ended = ecNotAuthorised,
          )
      else:
        # [SPEC CA l.941] No failure withdraws or extends anything. One after a
        # change of the authority leaves it unusable until a later evaluation
        # allows it: the next operation or event asks for one, or the time does
        # [G1491].
        b.authRenewMono = askAgainAt(b.authRenewMono, b.authDeadlineMono)
        r.settleHeld(st, b, Opt.some(refusal(ecNotAuthorised, "not authorised", flOwn)))
  of smRevokeRoute:
    # [CORE3B-F1/F2] Called from `engine.nim:revokeSrcRoute` AFTER `endSrcRoute`
    # has already latched `rtRevoked`/`NOT_AUTHORISED` on the Runtime thread.
    when defined(lcnTestHooks):
      sleep(lateTrustMsForTests.load(moAcquire))
    let sr = st.routes.getOrDefault((m.textA, m.textB))
    if sr != nil and sr.state == rtReady:
      r.endRoute(st, sr, rtRevoked, known = true)
      r.leaveAssoc(st, sr)
  of smUpdateTrust:
    # [SPEC TRANSPORT §8.4; RUNTIME §9.3.7] Update active enrolled & Open
    # Admission trusted Runtime sets, close Open Admission associations whose
    # target Runtime is no longer actively trusted, and end the routes of a
    # target that is not enrolled any more.
    when defined(lcnTestHooks):
      sleep(lateTrustMsForTests.load(moAcquire))
    st.enrolled = m.list
    st.openTrusted = m.listB
    var untrusted: seq[OpenAssoc]
    for a in st.openAssocsById.values:
      if a.targetRuntime notin st.openTrusted:
        untrusted.add(a)
    for a in untrusted:
      r.closeOpenAssoc(
        st, a, ecNotAuthorised, "the target Runtime is no longer trusted", flOwn
      )
    # [IMPL-DECISION G1457] Every ready route of such a target, also one that the
    # engine ends by itself: it does not know those that were never opened.
    var withdrawn: seq[RemoteSourceRoute]
    for sr in st.routes.values:
      if sr.state == rtReady and sr.openAssocId == 0 and
          sr.targetRuntime notin st.enrolled:
        withdrawn.add(sr)
    for sr in withdrawn:
      r.endRoute(st, sr, rtRevoked)
      if r.engineStarted:
        r.postEngine(
          EngineJob(
            consumer: sr.consumer,
            attempt: sr.consumerAttempt,
            route: sr.routeId,
            closeCode: ecNotAuthorised,
          )
        )
  of smEndAttempt:
    let consumer = m.textA
    let attempt = m.textB
    # A stop closed them in `smBeginStop`.
    r.endAttemptRoutes(st, consumer, attempt, rtFailed)
    st.stopping.del((consumer, attempt))
    r.endBindings(st, consumer, attempt, "the consumer attempt ended")
    answer(m.reply, SrcReply(ok: true))
  of smEndFacadeRoutes:
    # [5-7b; RUN-0610, TXT-0187] End ONLY remote routes directly backed by
    # facade `m.textA`. Continuation-resolved routes have `facadeProvider == ""`
    # and are never touched.
    let prov = m.textA
    var closed: seq[string]
    for sr in st.routes.values:
      if sr.facadeProvider == prov and sr.state == rtReady:
        r.endRoute(st, sr, rtFailed, known = true)
        r.closeAtTarget(st, sr)
        closed.add(sr.consumer & "\x1F" & sr.routeId)
    answer(m.reply, SrcReply(ok: true, list: closed))
  of smRetainResolvedRoute:
    # [5-7b; RUN-1167, TXT-0182..0187] Retain a facade- or continuation-resolved
    # route for `consumer`, failing with TRANSPORT_ERROR if `rec.route` collides
    # with any route the consumer already holds (local or remote).
    let consumer = m.textA
    let attempt = m.textB
    let targetRuntime = m.textC
    let rcHost = m.textD
    let facadeProvider = m.textE
    let targetKey = m.textF
    let rcServerName = m.textG
    let rcPort = m.port
    let rcRoot = m.root
    var rec = LogosNSRuntimeControlRouteRecord.decode(m.bytesA).valueOr:
      answer(
        m.reply,
        SrcReply(
          ok: false,
          failure: InvocationFailure(
            code: ecModule, message: Opt.some("cannot decode resolved route record")
          ),
        ),
      )
      return true
    defer:
      wipe(m.bytesA)
      rec.wipeTicket()
    # [RUN-1167] Check collision against both local routes (`m.list`) and
    # already-held remote routes (`st.routes`).
    let held = st.routes.getOrDefault((consumer, rec.route))
    if rec.route in m.list or held != nil:
      answer(
        m.reply,
        SrcReply(
          ok: false,
          cause: flOwn,
          flag: held != nil and held.targetRuntime == targetRuntime,
          code: ecTransport,
          failure: InvocationFailure(
            code: ecTransport,
            message: Opt.some(
              "resolved route identifier collides with an existing route held by consumer"
            ),
          ),
        ),
      )
      return true
    let holds = st.checkReturned(consumer, targetRuntime, rec, nil)
    if holds.isErr:
      answer(m.reply, SrcReply(ok: false, failure: holds.error))
      return true
    var v = checkRemoteDescriptor(rec, targetRuntime).valueOr:
      answer(m.reply, SrcReply(ok: false, failure: error))
      return true
    let invBinding =
      encodeBindingInput(v.runtime, v.host, v.port, v.serverName, v.profile)
    let rcBinding = encodeBindingInput(targetRuntime, rcHost, rcPort, rcServerName)
    st.routes[(consumer, rec.route)] = RemoteSourceRoute(
      routeId: rec.route,
      consumer: consumer,
      consumerAttempt: attempt,
      targetRuntime: targetRuntime,
      targetRcHost: rcHost,
      targetRcPort: rcPort,
      targetRcServerName: rcServerName,
      targetRcProfile: RemoteTlsTcp,
      targetRcRoot: rcRoot,
      rcBindingBytes: rcBinding,
      provider: rec.target_provider.provider,
      selectedContract: v.contract,
      access: rec.access,
      expiresAt: Opt.some(v.expiresAt),
      expiresObservedWallMs: nowWallMs(),
      expiresObservedMono: getMonoTime(),
      descHost: v.host,
      descPort: v.port,
      descServerName: v.serverName,
      descProfile: v.profile,
      descProvider: v.provider,
      descRuntime: v.runtime,
      invBindingBytes: invBinding,
      ticket: move v.ticket,
      ticketSpent: false,
      localMaterializable: true,
      facadeProvider: facadeProvider,
      targetKey: targetKey,
      rev: st.nextRev(),
      state: rtReady,
    )
    answer(m.reply, SrcReply(ok: true))
  true

proc handleNext(r: RemoteSrc, st: var ActorState, m: var SrcMsg): bool =
  when defined(lcnTestHooks):
    let kind = m.kind
  result = r.handleMsg(st, m)
  when defined(lcnTestHooks):
    # After it, so that what it asked for is counted already.
    case kind
    of smAuthorityChanged:
      r.changesSeenForTests += 1
    of smReauthorized:
      r.reevaluationsForTests -= 1
    else:
      discard

proc actorMain(r: RemoteSrc) {.thread.} =
  defer:
    releasePerThread()
  var st: ActorState
  while true:
    if st.hasActiveDeadlines():
      var (got, m) = r.inbox.tryRecv()
      if got:
        if not r.handleNext(st, m):
          return
      else:
        sleep(StopPollMs)
      r.tickDeadlines(st)
    else:
      var m = r.inbox.recv()
      if not r.handleNext(st, m):
        return

# Outbound callbacks from RemoteSupervisor (supervision thread: NEVER block) -----------------

proc onOutboundFrame(
    data: pointer, runtime: string, run: uint64, body: seq[byte]
) {.nimcall, gcsafe, raises: [].} =
  let r = cast[RemoteSrc](data)
  r.tell(SrcMsg(kind: smOutboundFrame, u64: run, textA: runtime, bytesA: body))

proc onOutboundEnded(
    data: pointer, runtime: string, run: uint64
) {.nimcall, gcsafe, raises: [].} =
  let r = cast[RemoteSrc](data)
  r.tell(SrcMsg(kind: smOutboundEnded, u64: run, textA: runtime))

# Interception & connection open helpers (caller thread) -------------------------------------

proc interceptRcResponse(
    r: RemoteSrc,
    consumer, attempt, targetRuntime, rcHost: string,
    rcPort: uint16,
    rcRoot: Digest,
    bare: string,
    reqBytes: openArray[byte],
    respBytes: seq[byte],
    viaLocalRenew = false,
    rcServerName = "",
    rcBindingBytes: seq[byte] = @[],
    openAssocId = 0'u64,
): Result[seq[byte], InvocationFailure] =
  if bare notin ["establish_route", "renew_route", "close_route"]:
    return ok(respBytes)
  let ans = r.ask(
    SrcMsg(
      kind: smIntercept,
      u64c: openAssocId,
      textA: consumer,
      textB: attempt,
      textC: targetRuntime,
      textD: rcHost,
      textE: bare,
      textF: rcServerName,
      port: rcPort,
      root: rcRoot,
      flag: viaLocalRenew,
      bytesA: @reqBytes,
      bytesB: respBytes,
      bytesC: rcBindingBytes,
    )
  )
  if not ans.ok:
    return err(ans.failure)
  if ans.flag and bare == "renew_route":
    let auth = r.authorize(
      consumer,
      attempt,
      ans.textB,
      ans.root,
      ans.bytesB,
      ans.bytesC,
      fresh = true,
      route = ans.textA,
      decideBy = Opt.some(ans.decideBy),
    )
    let inst = r.ask(
      SrcMsg(
        kind: smInstallRenewal,
        u64: ans.u64,
        u64b: ans.u64b,
        u64c: ans.sharedConn,
        textA: consumer,
        textB: ans.textA,
        bytesA: ans.bytes,
        authSeq: ans.expiresAt.get(0'u64),
        authIssuedAt: auth.issuedAt,
        authUntil: auth.until,
        verdict: auth.verdict,
      )
    )
    if not inst.ok:
      return err(inst.failure)
    if inst.flag and r.engine != nil:
      discard r.engine.call(
        plumbing.Request(
          kind: rqUpdateSrcRoute,
          origin: moduleOrigin(consumer),
          attempt: attempt,
          route: ans.textA,
          conn: inst.sharedConn,
          expiresAt: inst.expiresAt,
          routeRev: inst.rev,
          sessionContinued: true,
          sessionExpiresAt: inst.sessionExpiresAt,
          sessionValidForMs: inst.sessionValidForMs,
          remoteUseTarget: ans.textB,
          remoteUseBinding:
            (if auth.inForce or inst.bytesC != ans.bytesC: @[]
            else: ans.bytesB),
          remoteUseControl: inst.bytesC,
          remoteUseIssuedAt: auth.issuedAt,
          remoteUseUntil: auth.until,
          remoteUseGrants: auth.grants,
          authSeq: auth.seq,
        )
      )
    elif inst.expiresAt.isSome and r.engine != nil:
      discard r.engine.call(
        plumbing.Request(
          kind: rqUpdateSrcRoute,
          origin: moduleOrigin(consumer),
          attempt: attempt,
          route: ans.textA,
          expiresAt: inst.expiresAt,
          routeRev: inst.rev,
          remoteUseControl: inst.bytesC,
          sessionContinued: false,
        )
      )
    return ok(inst.bytes)
  if bare == "renew_route" and ans.expiresAt.isSome and ans.textA.len > 0 and
      r.engine != nil:
    discard r.engine.call(
      plumbing.Request(
        kind: rqUpdateSrcRoute,
        origin: moduleOrigin(consumer),
        attempt: attempt,
        route: ans.textA,
        expiresAt: ans.expiresAt,
        routeRev: ans.rev,
        remoteUseControl: ans.bytesC,
        sessionContinued: false,
      )
    )
  if ans.flag and bare == "close_route":
    r.closeEngineRoute(consumer, attempt, ans.textA, ecNotReady)
  if ans.bytes.len > 0:
    return ok(ans.bytes)
  ok(respBytes)

func callError(code: ErrorCode, msg: string, cause = flRemote): CallError =
  CallError(
    failure: InvocationFailure(code: code, message: Opt.some(msg)), cause: cause
  )

proc openRcConn(
    r: RemoteSrc,
    consumer, attempt, targetRuntime, host: string,
    port: uint16,
    expectedRoot: Digest,
    once: bool,
    serverName = "",
    profile = RemoteTlsTcp,
    bindingBytes: seq[byte] = @[],
    targetKey = "",
    skipLocalAuth = false,
): Result[tuple[bid: uint64, gate: ptr CbGate], CallError] =
  ## [SPEC RUNTIME §9.3.8, §9.3.9.2; INTERFACE §5.2; PLAN-C1..C5] Enforces strict order:
  ## Step 4: Source CA `remote_use_scope` (`NOT_AUTHORISED`)
  ## Step 5: `expected_contract_root` (`VERSION_MISMATCH`) BEFORE enrollment/DNS/network
  ## Step 5.5 (Open Admission): share live association or fail `NOT_READY` on conflict
  ##          WITHOUT contacting any remote endpoint (`PLAN-C4`)
  ## Step 6: Trust check (`NOT_AUTHORISED`) -> acquire target -> dial PQ TLS + Hello.
  let canonBinding =
    if bindingBytes.len > 0:
      bindingBytes
    else:
      encodeBindingInput(targetRuntime, host, port, serverName, profile)
  let seqBefore = r.authSeqAtomic.load(moAcquire)
  var authIssuedAt = 0'u64
  var authUntil: Opt[uint64]
  if not skipLocalAuth:
    let auth = r.authorize(consumer, attempt, targetRuntime, expectedRoot, canonBinding)
    if auth.verdict != avAllow:
      if auth.by.isSome:
        if auth.verdict == avRefuse:
          r.noteRefused(
            consumer, targetRuntime, "decision", "refused under decision " & auth.by.get
          )
        else:
          r.noteRefused(
            consumer,
            targetRuntime,
            "evaluation",
            "no authority decision could be obtained or validated (" & auth.by.get & ")",
          )
      return err(callError(auth.error.code, auth.error.message, flOwn))
    authIssuedAt = auth.issuedAt
    authUntil = auth.until
  # Step 5: expected_contract_root check BEFORE enrollment, DNS, or network contact.
  if expectedRoot != srcRcBoundary().selected:
    return err(
      callError(
        ecVersionMismatch, "the expected contract root is not Runtime Control", flOwn
      )
    )
  if not isSupportedProfile(profile):
    return err(
      callError(
        ecVersionMismatch, "unsupported remote transport profile " & profile, flOwn
      )
    )
  var exportBytes: seq[byte]
  if profile == RemoteOpenTlsTcp:
    let decInp = ca_types.decode(
      ca_types.LogosNSCapabilityAuthorityRemoteBindingInput, canonBinding
    ).valueOr:
      return
        err(callError(ecInvalidParams, "cannot decode remote_binding_input", flOwn))
    if decInp.admission.isNone:
      return err(
        callError(ecInvalidParams, "admission is required under Open Admission", flOwn)
      )
    exportBytes = ca_types.encode(decInp.admission.get).valueOr:
      return err(callError(ecModule, "cannot encode export_reference", flOwn))
  if profile != RemoteOpenTlsTcp and r.sup.lacksCredential():
    # [SPEC TRANSPORT §8.4; IMPL-DECISION G1540] Without a private key nothing proves
    # who this Runtime is. Asked before the trust check, so that the answer, which
    # names what is missing, says nothing about the target.
    if not skipLocalAuth:
      r.noteRefused(consumer, targetRuntime, NoCredential, "no credential")
    return err(
      callError(
        ecNotAuthorised,
        "a connection under Mutual Runtime Enrollment " & NeedsCredential,
        flOwn,
      )
    )
  # Step 6: trust check BEFORE Open Admission conflict check (`CORE3D-F3(c)`)
  # and BEFORE target acquisition / dialing.
  let enr = r.ask(SrcMsg(kind: smCheckEnroll, textA: targetRuntime, textB: profile))
  if not enr.ok:
    if enr.cause != flOwn and not skipLocalAuth:
      r.noteRefused(consumer, targetRuntime, NotEnrolled, "not enrolled")
    return err(callError(ecNotAuthorised, "not authorised", enr.cause))
  if profile == RemoteOpenTlsTcp:
    # [SPEC RUNTIME §9.3.9.2; PLAN-C4] Check association sharing / conflict
    # BEFORE any network contact or target acquisition!
    let pre = r.ask(
      SrcMsg(
        kind: smCheckOpenAssoc,
        textA: consumer,
        textB: attempt,
        textC: targetRuntime,
        textD: host,
        textF: serverName,
        port: port,
        root: expectedRoot,
        bytesA: exportBytes,
        bytesB: canonBinding,
        exempt: skipLocalAuth,
        authSeq: seqBefore,
        authIssuedAt: authIssuedAt,
        authUntil: authUntil,
      )
    )
    if not pre.ok:
      r.noteFull(consumer, targetRuntime, pre)
      return err(callError(pre.code, pre.msg, pre.cause))
    if pre.flag:
      return ok((pre.u64, pre.gate))
  let localRuntimeId = enr.textA
  let acq = r.sup.acquireTarget(targetRuntime, key = targetKey).valueOr:
    # NOT_READY is the supervisor's own close.
    return err(
      callError(
        error.code, error.message, (if error.code == ecNotReady: flOwn else: flRemote)
      )
    )
  let (run, _) = acq
  let token =
    if profile == RemoteOpenTlsTcp:
      exportBytes
    else:
      encode(
        LogosNSRuntimeModuleInstanceAddress(
          runtime_instance_id: localRuntimeId, module_instance_id: consumer
        )
      ).valueOr:
        r.sup.releaseTarget(targetRuntime, run, key = targetKey)
        return err(callError(ecModule, "cannot encode consumer token", flOwn))
  let peerLim = if profile == RemoteOpenTlsTcp: OpenFirstFrameLimit else: MinFrameLimit
  let hello = helloRequest(RuntimeControlModule, token, expectedRoot, peerLim).valueOr:
    r.sup.releaseTarget(targetRuntime, run, key = targetKey)
    return err(callError(ecModule, "cannot encode remote Hello", flOwn))
  let opened = r.ask(
    SrcMsg(
      kind: smOpenRcWait,
      u64: run,
      textA: host,
      textB: consumer,
      textC: attempt,
      textD: targetRuntime,
      textE: targetKey,
      textF: serverName,
      textG: profile,
      port: port,
      root: expectedRoot,
      bytesA: hello,
      bytesB: canonBinding,
      bytesC: exportBytes,
      flag: once,
      exempt: skipLocalAuth,
      authSeq: seqBefore,
      authIssuedAt: authIssuedAt,
      authUntil: authUntil,
    )
  )
  if not opened.ok:
    r.sup.releaseTarget(targetRuntime, run, key = targetKey)
    r.noteFull(consumer, targetRuntime, opened)
    return err(callError(opened.code, opened.msg, opened.cause))
  if opened.u64c == 1'u64:
    # Shared an already-open or concurrently-opened OpenAssoc: release extra handle.
    r.sup.releaseTarget(targetRuntime, run, key = targetKey)
  ok((opened.u64, opened.gate))

# Public API ---------------------------------------------------------------------------------

proc acquireBinding*(
    r: RemoteSrc,
    consumer, attempt, targetRuntime, host: string,
    port: uint16,
    serverName, profile: string,
    bindingBytes: seq[byte],
    expectedRoot: Digest,
): Result[tuple[bid: uint64, gate: ptr CbGate], InvocationFailure] =
  ## `gate` is the caller's, until `releaseBinding`.
  if not r.enter():
    return err(closingRefusal().failure)
  defer:
    r.leave()
  let opened = r.openRcConn(
    consumer,
    attempt,
    targetRuntime,
    host,
    port,
    expectedRoot,
    once = false,
    serverName = serverName,
    profile = profile,
    bindingBytes = bindingBytes,
  ).valueOr:
    return err(error.failure)
  ok(opened)

proc bindingTarget*(r: RemoteSrc, bid: uint64): string =
  if r == nil:
    return ""
  r.ask(SrcMsg(kind: smBindingTarget, u64: bid)).textA

func engineOf*(r: RemoteSrc): Engine =
  if r == nil: nil else: r.engine

proc bindingConsumer*(r: RemoteSrc, bid: uint64): tuple[consumer, attempt: string] =
  if r == nil:
    return ("", "")
  let ans = r.ask(SrcMsg(kind: smBindingConsumer, u64: bid))
  (ans.textA, ans.textB)

proc callOnBinding(
    r: RemoteSrc,
    bid: uint64,
    bare: string,
    params: openArray[byte],
    viaLocalRenew = false,
): Result[seq[byte], InvocationFailure] =
  let ans = r.ask(SrcMsg(kind: smCallSync, u64: bid, textA: bare, bytesA: @params))
  if not ans.ok:
    return err(ans.failure)
  r.interceptRcResponse(
    ans.textA,
    ans.textB,
    ans.textC,
    ans.textD,
    ans.port,
    ans.root,
    bare,
    params,
    ans.bytes,
    viaLocalRenew = viaLocalRenew,
    rcServerName = ans.textE,
    rcBindingBytes = ans.bytesB,
    openAssocId = ans.u64c,
  )

proc callSync*(
    r: RemoteSrc, bid: uint64, bare: string, params: openArray[byte]
): Result[seq[byte], InvocationFailure] =
  r.callOnBinding(bid, bare, params, viaLocalRenew = false)

proc prepareAsync*(
    r: RemoteSrc,
    bid: uint64,
    bare: string,
    params: seq[byte],
    timeoutMs: Opt[uint64],
    complete: LogosAsyncCompleteFn,
    userData: pointer,
): Result[tuple[aid: uint64, gate: ptr CbGate], InvocationFailure] =
  ## `gate` is the caller's, until `releaseAsync`.
  let ans = r.ask(
    SrcMsg(
      kind: smPrepareAsync,
      u64: bid,
      u64b: timeoutMs.get(0),
      flag: timeoutMs.isSome,
      textA: bare,
      bytesA: params,
      complete: complete,
      userData: userData,
    )
  )
  if not ans.ok:
    return err(ans.failure)
  ok((ans.u64, ans.gate))

proc submitAsync*(r: RemoteSrc, aid: uint64) =
  ## The caller's timeout runs from here [SPEC INTERFACE l.2016].
  r.tell(SrcMsg(kind: smSubmitAsync, u64: aid, deadline: getMonoTime()))

proc cancelAsync*(r: RemoteSrc, aid: uint64) =
  r.tell(SrcMsg(kind: smCancelAsync, u64: aid))

proc releaseAsync*(r: RemoteSrc, aid: uint64, gate: ptr CbGate) =
  ## [SPEC INTERFACE l.2038-2044] Discards an unsubmitted call; a submitted one
  ## is cancelled if it has no outcome, and its completion callback is waited
  ## for, never the target.
  discard r.ask(SrcMsg(kind: smReleaseAsync, u64: aid))
  gate.awaitSettled()
  drop(gate)

proc subscribe*(
    r: RemoteSrc,
    bid: uint64,
    event: string,
    handler: LogosEventHandler,
    userData: pointer,
): Result[LogosSubscriptionId, InvocationFailure] =
  let ans = r.ask(
    SrcMsg(
      kind: smSubscribe, u64: bid, textA: event, eventFn: handler, userData: userData
    )
  )
  if not ans.ok:
    return err(ans.failure)
  ok(LogosSubscriptionId(ans.u64))

proc unsubscribe*(
    r: RemoteSrc, bid: uint64, subId: LogosSubscriptionId
): Result[void, InvocationFailure] =
  ## [SPEC INTERFACE l.1416-1427] Once no handler of it runs or can begin; from
  ## inside its own handler, without waiting for that one.
  let ans = r.ask(SrcMsg(kind: smUnsubscribe, u64: bid, u64b: uint64(subId)))
  if not ans.ok:
    return err(ans.failure)
  if ans.gate != nil:
    ans.gate.quiesce()
    drop(ans.gate)
  ok()

proc observeSubEnd*(
    r: RemoteSrc, bid: uint64, handler: LogosSubscriptionEndHandler, userData: pointer
): Result[void, InvocationFailure] =
  let ans = r.ask(
    SrcMsg(kind: smObserveSubEnd, u64: bid, subEndFn: handler, userData: userData)
  )
  if not ans.ok:
    return err(ans.failure)
  ok()

proc releaseBinding*(r: RemoteSrc, bid: uint64, gate: ptr CbGate = nil) =
  ## [SPEC INTERFACE l.3891-3897; RUN-0341] Closes the RC connection, leaving
  ## established routes and provider sessions open. No handler or report of the
  ## binding runs after this returns; a prepared call goes on (l.2004).
  discard r.ask(SrcMsg(kind: smReleaseBinding, u64: bid))
  if gate != nil:
    gate.shut()
    gate.quiesce()
    drop(gate)

# Materializing remote routes (C5; RUN-0532, RUN-0535, RUN-0538, TRN-0209/0222/0231) ---------

const OpenTries = 8
  ## [IMPL; G1345] How often one `materialize_route` starts over because the
  ## route or the authority changed under it (the engine's `MaxPasses`).

proc openRouteOnce(
    r: RemoteSrc,
    consumer, attempt, routeId: string,
    expectedRoot: Digest,
    schema: openArray[byte],
    targetRuntime: string,
    fromLocal: bool,
    again: var bool,
): Result[OpenedSession, InvocationFailure] =
  ## One try of `openRouteSession`. What it reads of the route before a wait is
  ## checked again after it; `again`: it had changed, and nothing is left of
  ## this try.
  # [SPEC RUNTIME §9.3.8] Check per-candidate invocation address `remote_use_scope`
  # BEFORE popping the one-time ticket or dialing the remote provider address!
  let peek = r.ask(
    SrcMsg(
      kind: smPeekRouteForSession,
      textA: consumer,
      textB: routeId,
      textC: targetRuntime,
      flag: fromLocal,
      root: expectedRoot,
      bytesA: @schema,
    )
  )
  if not peek.ok:
    return err(peek.failure)
  # The route's Runtime Control address must be allowed as well [G1379].
  let auth =
    r.authorize(consumer, attempt, peek.textA, peek.root, peek.bytes, peek.bytesC)
  if auth.verdict != avAllow:
    return err(
      InvocationFailure(
        code: auth.error.code,
        message: Opt.some(
          if auth.error.message.len > 0: auth.error.message else: "not authorised"
        ),
      )
    )
  when defined(lcnTestHooks):
    atOpenStage(osDecided)
  var pop = r.ask(
    SrcMsg(
      kind: smPopRouteForSession,
      textA: consumer,
      textB: routeId,
      textC: targetRuntime,
      flag: fromLocal,
      root: expectedRoot,
      bytesA: @schema,
      bytesB: peek.bytes,
      rev: peek.rev,
      authSeq: auth.seq,
    )
  )
  if not pop.ok:
    again = pop.again
    return err(pop.failure)
  when defined(lcnTestHooks):
    if not pop.flag:
      atOpenStage(osPopped)
  if pop.flag:
    # [SPEC RUNTIME §4.1 l.742-744] Reusing an existing live remote provider
    # session for `(consumer, route)`: no second dial or Hello.
    let accBytes = encode(pop.access).get(newSeq[byte]())
    return ok(
      OpenedSession(
        reused: true,
        sharedConn: pop.sharedConn,
        provider: pop.textB,
        accessBytes: accBytes,
        expiresAt: pop.expiresAt,
        routeRev: pop.rev,
        sessionExpiresAt: pop.sessionExpiresAt,
        sessionValidForMs: pop.sessionValidForMs,
        run: pop.u64,
        connId: pop.u64b,
      )
    )
  var openingClaimed = true
  var failCode = ecNotReady
  var failMsg = "remote session open failed"
  var ticket = move pop.bytes
  var offered = false
  defer:
    wipe(ticket)
  defer:
    if openingClaimed:
      let left = r.ask(
        SrcMsg(
          kind: smCancelOpenSession,
          opening: pop.opening,
          u64c: uint64(ord(failCode)),
          textA: consumer,
          textB: routeId,
          textC: failMsg,
          bytesA: (if offered: @[] else: ticket),
        )
      )
      again = left.again
      if left.flag:
        # Its end may have passed the engine before the route was entered there.
        r.closeEngineRoute(consumer, attempt, routeId, left.code)
  let host = pop.textA
  let provider = pop.textB
  let rt = pop.textC
  let targetKey = pop.textD
  let serverName =
    if pop.list.len > 0:
      pop.list[0]
    else:
      ""
  let port = pop.port
  let access = pop.access
  let routeProfile = if pop.textF.len > 0: pop.textF else: RemoteTlsTcp
  let isOpen = routeProfile == RemoteOpenTlsTcp
  let openControlRun = pop.u64
  let openControlConnId = pop.u64b
  let openAdmRefBytes = move pop.bytesC
  let openExpBytes = move pop.bytesD
  # [SPEC RUNTIME §9.3.8] The Runtime knows the route before it is dialed: what
  # the authority changes from here on applies to it before its first call.
  let entered = r.engine.call(
    plumbing.Request(
      kind: rqEnterSrcRoute,
      origin: moduleOrigin(consumer),
      attempt: attempt,
      route: routeId,
      module: provider,
      root: expectedRoot,
      expiresAt: pop.expiresAt,
      routeRev: pop.rev,
      remoteUseTarget: peek.textA,
      remoteOpen: isOpen,
      remoteUseBinding: peek.bytes,
      remoteUseControl: peek.bytesC,
      remoteUseIssuedAt: auth.issuedAt,
      remoteUseUntil: auth.until,
      remoteUseGrants: auth.grants,
      authSeq: auth.seq,
    )
  )
  if entered.error.isSome:
    failCode = entered.error.get.code
    failMsg = entered.error.get.message
    return err(InvocationFailure(code: failCode, message: Opt.some(failMsg)))
  let acq = r.sup.acquireTarget(rt, key = targetKey).valueOr:
    failCode = error.code
    failMsg = error.message
    return err(InvocationFailure(code: error.code, message: Opt.some(error.message)))
  let (run, legPath) = acq
  if isOpen and run != openControlRun:
    r.sup.releaseTarget(rt, run, key = targetKey)
    failCode = ecNotAuthorised
    failMsg = "the Open Admission Control association is no longer active"
    return err(InvocationFailure(code: ecNotAuthorised, message: Opt.some(failMsg)))
  var localTicket = randomTicket32().valueOr:
    r.sup.releaseTarget(rt, run, key = targetKey)
    failCode = ecModule
    failMsg = error
    return err(InvocationFailure(code: ecModule, message: Opt.some(error)))
  var hello: seq[byte]
  var accessBytes: seq[byte]
  var rawTicketCopy: seq[byte]
  if isOpen:
    accessBytes = encode(access).valueOr:
      wipe(localTicket)
      r.sup.releaseTarget(rt, run, key = targetKey)
      failCode = ecModule
      failMsg = "cannot encode route access"
      return err(InvocationFailure(code: ecModule, message: Opt.some(failMsg)))
    rawTicketCopy = @ticket
  else:
    hello = helloRequest(provider, ticket, expectedRoot).valueOr:
      wipe(localTicket)
      r.sup.releaseTarget(rt, run, key = targetKey)
      failCode = ecModule
      failMsg = "cannot encode remote Hello"
      return err(
        InvocationFailure(
          code: ecModule, message: Opt.some("cannot encode remote Hello")
        )
      )
  offered = true
  let opened = r.ask(
    SrcMsg(
      kind: smOpenSessionWait,
      u64: run,
      u64b: openControlConnId,
      textA: host,
      textB: provider,
      textC: consumer,
      textD: attempt,
      textE: serverName,
      textF: routeProfile,
      textG: routeId,
      port: port,
      root: expectedRoot,
      bytesA: move hello,
      bytesB: localTicket,
      bytesC: openAdmRefBytes,
      bytesD: openExpBytes,
      bytesE: accessBytes,
      bytesF: move rawTicketCopy,
    )
  )
  if not opened.ok:
    wipe(localTicket)
    r.sup.releaseTarget(rt, run, key = targetKey)
    failCode = opened.code
    failMsg = opened.msg
    return err(InvocationFailure(code: opened.code, message: Opt.some(opened.msg)))
  let connId = opened.u64
  var hasLegFd = false
  var legFd: cint = -1
  if r.sup.isInProcess:
    legFd = r.sup.takeSessionFd(run, connId)
    if legFd < 0:
      wipe(localTicket)
      r.sup.post(run, [toMessage(LcnRchCloseConn(id: connId))])
      r.sup.releaseTarget(rt, run, key = targetKey)
      failCode = ecTransport
      failMsg = "in-process local leg descriptor unavailable"
      return err(
        InvocationFailure(
          code: ecTransport,
          message: Opt.some("in-process local leg descriptor unavailable"),
        )
      )
    hasLegFd = true
  let recorded = r.ask(
    SrcMsg(
      kind: smRecordSession,
      u64: run,
      u64b: connId,
      u64c: opened.expiresAt.get(0'u64),
      textA: consumer,
      textB: routeId,
      textC: rt,
      textD: targetKey,
      opening: pop.opening,
    )
  )
  if not recorded.ok:
    if hasLegFd and legFd >= 0:
      discard fdClose(legFd)
    wipe(localTicket)
    openingClaimed = false # smRecordSession already cleared opening & woke waiters
    if recorded.flag:
      r.closeEngineRoute(consumer, attempt, routeId, recorded.code)
    return err(recorded.failure)
  if recorded.bytesC != peek.bytesC:
    # [G1379] A renewal since the peek returned the route through another Runtime
    # Control address, which it may have reported before the engine had the route.
    discard r.engine.call(
      plumbing.Request(
        kind: rqUpdateSrcRoute,
        origin: moduleOrigin(consumer),
        attempt: attempt,
        route: routeId,
        expiresAt: recorded.expiresAt,
        routeRev: recorded.rev,
        remoteUseControl: recorded.bytesC,
      )
    )
  let accBytes = encode(access).get(newSeq[byte]())
  openingClaimed = false
  when defined(lcnTestHooks):
    atOpenStage(osOpened)
  ok(
    OpenedSession(
      reused: false,
      sharedConn: 0'u64,
      legPath: legPath,
      hasLegFd: hasLegFd,
      legFd: legFd,
      localTicket: move localTicket,
      provider: provider,
      accessBytes: accBytes,
      expiresAt: recorded.expiresAt,
      routeRev: recorded.rev,
      sessionExpiresAt: recorded.sessionExpiresAt,
      sessionValidForMs: recorded.sessionValidForMs,
      run: run,
      connId: connId,
      opening: pop.opening,
    )
  )

proc openRouteSession*(
    r: RemoteSrc,
    consumer, attempt, routeId: string,
    expectedRoot: Digest,
    schema: openArray[byte],
    targetRuntime: string,
    fromLocal: bool,
): Result[OpenedSession, InvocationFailure] =
  ## A provider session of the route: the live one, or one opened with its
  ## ticket at the address the consumer is authorized to use now.
  if not r.enter():
    return err(closingRefusal().failure)
  defer:
    r.leave()
  for _ in 0 ..< OpenTries:
    var again = false
    let opened = r.openRouteOnce(
      consumer, attempt, routeId, expectedRoot, schema, targetRuntime, fromLocal, again
    )
    if not again:
      return opened
  err(
    InvocationFailure(
      code: ecNotReady,
      message: Opt.some("the remote route changed at every attempt to open it"),
    )
  )

proc bindSessionConn*(
    r: RemoteSrc, consumer, routeId: string, opening, tportConn: uint64, hosted = false
) =
  ## [SPEC RUNTIME §4.1 l.742-744] Publishes the local transport connection id
  ## for the newly opened shared remote provider session and wakes any
  ## concurrent `materialize_route` waiters.
  when defined(lcnTestHooks):
    atOpenStage(osAttached)
  if r != nil and r.enter():
    discard r.ask(
      SrcMsg(
        kind: smBindSessionConn,
        opening: opening,
        u64c: tportConn,
        flag: hosted,
        textA: consumer,
        textB: routeId,
      )
    )
    r.leave()

proc cancelOpenSession*(
    r: RemoteSrc,
    consumer, routeId: string,
    opening: uint64,
    code = ecNotReady,
    msg = "remote session open failed",
) =
  ## Ends the claim `opening` and wakes any coalesced `materialize_route` waiters
  ## when its opener fails before `bindSessionConn`.
  if r != nil and r.enter():
    discard r.ask(
      SrcMsg(
        kind: smCancelOpenSession,
        opening: opening,
        u64c: uint64(ord(code)),
        textA: consumer,
        textB: routeId,
        textC: msg,
      )
    )
    r.leave()

proc closeSession*(r: RemoteSrc, opened: OpenedSession) =
  ## The session gets no handle: it ends now, not when its local ticket expires.
  if opened.reused:
    return
  if r.enter():
    r.sup.post(opened.run, [toMessage(LcnRchCloseConn(id: opened.connId))])
    r.leave()

# Forwarded renew_route / close_route on local binding (RUN-1125, TXT-0163, G572) ------------

proc hasRoute*(r: RemoteSrc, consumer, routeId: string): bool =
  if r == nil or r.closing.load:
    return false
  r.ask(SrcMsg(kind: smHasRoute, textA: consumer, textB: routeId)).ok

proc hasLocalRenewableRoute*(r: RemoteSrc, consumer, routeId: string): bool =
  if r == nil or r.closing.load:
    return false
  r.ask(SrcMsg(kind: smHasLocalRenewableRoute, textA: consumer, textB: routeId)).ok

proc forwardOver(
    r: RemoteSrc, lu: SrcReply, consumer, attempt, op: string, params: seq[byte]
): Result[seq[byte], InvocationFailure] =
  ## `op` over the connection `smLookupForward` found, or over a new one.
  let openBid = lu.u64
  if openBid != 0:
    return r.callOnBinding(openBid, op, params, viaLocalRenew = (op == "renew_route"))
  if lu.sharedConn != 0:
    # [SPEC RUNTIME §9.3.9.2] Open Admission route whose consumer already
    # released its `connect_remote` binding handle: forward over the live
    # Control association directly (re-checking `remote_use_scope` first).
    let auth = r.authorize(consumer, attempt, lu.textA, lu.root, lu.bytesB)
    if auth.verdict != avAllow:
      return err(
        InvocationFailure(
          code: auth.error.code,
          message: Opt.some(
            if auth.error.message.len > 0: auth.error.message else: "not authorised"
          ),
        )
      )
    let ans = r.ask(
      SrcMsg(kind: smCallOpenAssoc, u64: lu.sharedConn, textA: op, bytesA: params)
    )
    if not ans.ok:
      return err(ans.failure)
    return r.interceptRcResponse(
      ans.textA,
      ans.textB,
      ans.textC,
      ans.textD,
      ans.port,
      ans.root,
      op,
      params,
      ans.bytes,
      viaLocalRenew = (op == "renew_route"),
      rcServerName = ans.textE,
      rcBindingBytes = ans.bytesB,
      openAssocId = ans.u64c,
    )
  if lu.u64c == 1'u64:
    # Dead Open Admission association on `close_route`: route already closed locally.
    return ok(newSeq[byte]())
  let targetRuntime = lu.textA
  let host = lu.textB
  let targetKey = lu.textC
  let serverName = lu.textE
  let bindingBytes = lu.bytesB
  let port = lu.port
  let rcRoot = lu.root
  # [SPEC RUNTIME §9.3.8; G572; CORE3B-F3] No open binding: open a once-only RC
  # connection for this consumer, preserving `server_name` and exact
  # `remote_binding_input` for `remote_use_scope` and TLS SNI.
  let opened = r.openRcConn(
    consumer,
    attempt,
    targetRuntime,
    host,
    port,
    rcRoot,
    once = true,
    serverName = serverName,
    bindingBytes = bindingBytes,
    targetKey = targetKey,
    skipLocalAuth = false,
  ).valueOr:
    return err(error.failure)
  let bid = opened.bid
  defer:
    r.releaseBinding(bid)
  r.callOnBinding(bid, op, params, viaLocalRenew = (op == "renew_route"))

proc forwardRouteOp*(
    r: RemoteSrc, consumer, attempt, op: string, params: seq[byte], routeId: string
): Result[seq[byte], InvocationFailure] =
  ## [SPEC RUNTIME l.1836-1837; RUN-1125, TXT-0163; G572] Forward renew_route
  ## or close_route on the local binding for one of `consumer`'s own remote
  ## routes. Does not authorize the method itself; uses an open binding if one
  ## exists, otherwise G572's once-only connection (re-asking G574 authority,
  ## no retry on failure). A route that ended here is not renewed (RUN-1049);
  ## closing it asks the owning Runtime too, and succeeds whatever that answers,
  ## with the state the route has here (l.3350).
  if not r.enter():
    return err(closingRefusal().failure)
  defer:
    r.leave()
  let lu = r.ask(
    SrcMsg(
      kind: smLookupForward, textA: consumer, textB: attempt, textC: routeId, textD: op
    )
  )
  if not lu.ok:
    return err(lu.failure)
  let forwarded = r.forwardOver(lu, consumer, attempt, op, params)
  let state = RouteState(lu.u64b)
  if state == rtReady and lu.u64c == 0'u64:
    return forwarded
  if lu.u64c == 1'u64:
    r.closeEngineRoute(
      consumer,
      attempt,
      routeId,
      (if state == rtRevoked: ecNotAuthorised else: ecNotReady),
    )
  let closed = encode(
    LogosNSRuntimeControlCloseRouteResponse(route: routeId, state: routeState(state))
  ).valueOr:
    return err(
      InvocationFailure(
        code: ecModule, message: Opt.some("the response cannot be encoded")
      )
    )
  ok(closed)

# Facade refresh, continuation resolution & route teardown (5-7b) ---------------------------

proc nextFacadeKey(): Result[string, InvocationFailure] =
  ## [SPEC RUNTIME l.3056, l.3072-3076; l.2026 (1 to 128 bytes); G697] A
  ## `request_key` of its own for each request: 128 random bits, because the
  ## target keeps a consumer's keys across this Runtime's restarts.
  let raw = randomBytes(16).valueOr:
    return err(InvocationFailure(code: ecModule, message: Opt.some(error)))
  var key = "fac-"
  for b in raw:
    key.add(toHex(int(b), 2).toLowerAscii)
  ok(key)

proc endFacadeRoutes*(
    r: RemoteSrc, provider: string
): seq[tuple[consumer, route: string]] =
  ## [5-7b; RUN-0610, TXT-0187] Terminates remote routes directly backed by
  ## facade `provider` (never continuation-resolved routes). Safe to call from
  ## the Runtime thread, which ends its own records of the routes named.
  if r == nil or r.closing.load:
    return
  for entry in r.ask(SrcMsg(kind: smEndFacadeRoutes, textA: provider)).list:
    let parts = entry.split('\x1F')
    if parts.len == 2:
      result.add((parts[0], parts[1]))

proc commitFacadeRefresh(e: Engine, c: FacadeRefreshCommit): bool {.discardable.} =
  ## Whether the facade is usable after it: not when the facade was stopped,
  ## reconfigured or removed since the refresh began, or is known unusable.
  e != nil and
    e.call(plumbing.Request(kind: rqFacadeRefreshCommit, facadeRefresh: c)).ready

proc openOnceFacadeRc(
    r: RemoteSrc,
    consumer, attempt, targetRuntime, host: string,
    port: uint16,
    serverName: string,
    rcRoot: Digest,
    targetKey: string,
): Result[uint64, CallError] =
  ## [SPEC RUNTIME §9.3.8] Under Mutual Runtime Enrollment, facade resolution
  ## and continuation hops MUST enforce `remote_use_scope` for the original
  ## consumer and that hop's target Runtime and Control address.
  let opened = ?r.openRcConn(
    consumer,
    attempt,
    targetRuntime,
    host,
    port,
    rcRoot,
    once = true,
    serverName = serverName,
    targetKey = targetKey,
    skipLocalAuth = false,
  )
  ok(opened.bid)

proc callSyncTimed(
    r: RemoteSrc, bid: uint64, bare: string, params: seq[byte], timeoutMs: int
): Result[seq[byte], CallError] =
  let dl = getMonoTime() + initDuration(milliseconds = timeoutMs)
  let ans = r.ask(
    SrcMsg(kind: smCallSyncTimed, u64: bid, textA: bare, bytesA: params, deadline: dl)
  )
  if not ans.ok:
    return err(CallError(failure: ans.failure, cause: ans.cause))
  ok(ans.bytes)

proc commitFailure(
    r: RemoteSrc,
    t: FacadeEstablishTarget,
    code: string,
    reason: Opt[string],
    forgot = Opt.none(string),
    unselected = false,
    shownOf = Opt.none(string),
) =
  commitFacadeRefresh(
    r.engine,
    FacadeRefreshCommit(
      providerId: t.providerId,
      configGen: t.configGen,
      ready: false,
      failureCode: code,
      reason: reason,
      forgot: forgot,
      unselected: unselected,
      shownOf: shownOf,
      observedNs: getMonoTime().ticks,
    ),
  )

proc unresolved(
    r: RemoteSrc, t: FacadeEstablishTarget, failureCode, why: string, code = ecNotReady
): InvocationFailure =
  ## [RUN-0605, RUN-0609, RUN-1176] The facade is not usable now for any
  ## consumer: its state says so before the caller is answered.
  r.commitFailure(t, failureCode, Opt.some(why))
  InvocationFailure(code: code, message: Opt.some(why))

type Probe = object
  code: string ## the facade classification the answer gives
  reason: Opt[string]
  shown: bool
    ## the answer itself shows the provider unusable; not where the consumer
    ## may not see it, or it is ready
  missing: bool ## the answer does not list it
  own: bool ## this Runtime ended the query
  provider: Opt[string] ## whose record shows it

proc probeRemoteReadiness(
    r: RemoteSrc,
    bid: uint64,
    provider: Opt[string],
    modName: string,
    contract: Digest,
    timeoutMs: int,
): Probe =
  ## [5-7b; RUN-0607, RUN-0608, RUN-1054, RUN-1058, RUN-1176; TXT-0205, TXT-0206]
  ## Queries the remote target over the consumer's authenticated RC connection
  ## to classify why `establish_route` was refused. Without `provider` a ready
  ## one among those the consumer sees is preferred.
  let listReq =
    encode(LogosNSRuntimeControlListModulesRequest(module: Opt.some(modName))).get(@[])
  let lr = r.callSyncTimed(bid, "list_modules", listReq, timeoutMs)
  if lr.isErr:
    let f = lr.error.failure
    let lost = f.code in {ecTimeout, ecTransport}
    return Probe(
      code: (if lost: "remote-state-unknown" else: "remote-not-ready"),
      reason: f.message,
      shown: lost and lr.error.cause != flOwn,
      own: lr.error.cause == flOwn,
    )
  let resp = LogosNSRuntimeControlListModulesResponse.decode(lr.get).valueOr:
    return Probe(
      code: "remote-state-unknown",
      reason: Opt.some("malformed remote list_modules response"),
      shown: true,
    )
  var matched = Opt.none(LogosNSRuntimeControlModuleRecord)
  for rec in resp.modules:
    if provider.isSome:
      if rec.provider.isSome and rec.provider.get.provider == provider.get:
        matched = Opt.some(rec)
        break
    elif matched.isNone or rec.state.kind == LogosNSRuntimeControlStateKind.Ready:
      matched = Opt.some(rec)
  if matched.isNone:
    # [SPEC RUNTIME l.2437-2438, l.3232; G697] An empty list is no evidence of a
    # stop: what the consumer may not see is omitted.
    return Probe(
      code: "remote-not-ready",
      reason: Opt.some("target module is not available on remote Runtime"),
      missing: true,
    )
  let rec = matched.get
  result = Probe(reason: rec.reason, shown: true)
  if rec.provider.isSome:
    result.provider = Opt.some(rec.provider.get.provider)
  case rec.state.kind
  of LogosNSRuntimeControlStateKind.Unloaded, LogosNSRuntimeControlStateKind.Stopping:
    result.code = "remote-stopped"
  of LogosNSRuntimeControlStateKind.Loaded:
    result.code = "remote-not-ready"
  of LogosNSRuntimeControlStateKind.Error:
    result.code = "remote-failed"
  of LogosNSRuntimeControlStateKind.Ready:
    var hasContract = false
    if rec.primary_contract.isSome and
        toDigest(rec.primary_contract.get.schema_root) == Opt.some(contract):
      hasContract = true
    if not hasContract and rec.implements.isSome:
      for cmt in rec.implements.get:
        if toDigest(cmt.schema_root) == Opt.some(contract):
          hasContract = true
          break
    if not hasContract and rec.extends.isSome:
      for cmt in rec.extends.get:
        if toDigest(cmt.schema_root) == Opt.some(contract):
          hasContract = true
          break
    if not hasContract:
      result.code = "contract-mismatch"
      result.reason =
        Opt.some("remote provider does not satisfy the facade's expected contract")
    else:
      result.code = "remote-not-ready"
      result.reason = Opt.some("remote provider is not ready for routing")
      result.shown = false

proc noteRefusal(
    r: RemoteSrc, t: FacadeEstablishTarget, consumer, runtime, how: string
) =
  ## [SPEC RUNTIME l.3140-3152; G697] Kept for this Runtime's observation only:
  ## the consumer's own refusal is in no facade state.
  r.engine.diagnose(
    "the target Runtime " & runtime & " of facade " & t.providerId & ": " & how &
      " for consumer " & consumer
  )

proc establishRefused(
    r: RemoteSrc,
    bid: uint64,
    t: FacadeEstablishTarget,
    consumer, runtime: string,
    provider: Opt[string],
    modName: string,
    contract: Digest,
    error: CallError,
    timeoutMs: int,
    forgot = Opt.none(string),
): InvocationFailure =
  ## The failure `establish_route` gave at the facade's target, or at a
  ## continuation's: what it says of the facade is committed, and the caller's
  ## own failure is returned. `provider` is the request's selector.
  let e = error.failure
  if error.cause == flOwn:
    # [RUN-1058; G697] This Runtime ended the call: it shows nothing.
    return InvocationFailure(code: ecNotReady, message: e.message)
  if e.code in {ecTimeout, ecTransport}:
    # [RUN-1054, RUN-1058] Timeout or lost remote observation MUST NOT assert
    # failure of the remote realization; `remote-state-unknown` reports it.
    r.commitFailure(t, "remote-state-unknown", e.message)
    return InvocationFailure(
      code: ecNotReady, message: Opt.some(e.message.get("remote state unknown"))
    )
  if e.code in {ecNotAuthorised, ecInvalidParams}:
    # [SPEC RUNTIME l.3050, l.3063, l.3202-3204; G697] The target judged this
    # consumer or its request, not the provider: only the caller gets the
    # refusal. The facade and the other consumers' routes stay as they are.
    r.noteRefusal(t, consumer, runtime, "establish_route " & $e.code)
    return InvocationFailure(code: e.code, message: e.message)
  let probe = r.probeRemoteReadiness(bid, provider, modName, contract, timeoutMs)
  if probe.own:
    discard
  elif probe.shown or (e.code == ecNotReady and provider.isSome):
    # [SPEC RUNTIME l.3044, l.3063; G697] NOT_READY is about the provider a
    # request selects. Without a selector it says only that no provider this
    # consumer may get is ready, and any other code says nothing of it: only
    # what the probe shows is committed.
    r.commitFailure(
      t,
      probe.code,
      probe.reason,
      forgot,
      unselected = provider.isNone,
      shownOf = probe.provider,
    )
  elif forgot.isSome:
    r.commitFailure(t, "", Opt.none(string), forgot)
  InvocationFailure(
    code: ecNotReady,
    message: Opt.some(probe.reason.get("remote facade provider is not ready")),
  )

proc connectRefused(
    r: RemoteSrc, t: FacadeEstablishTarget, consumer, runtime: string, error: CallError
): InvocationFailure =
  ## The facade's target, or a continuation's, could not be connected to.
  let e = error.failure
  if error.cause != flOwn:
    let msg = e.message.get("")
    r.commitFailure(
      t,
      (if error.cause == flTimedOut: "remote-state-unknown" else: "remote-unreachable"),
      Opt.some(if msg.len > 0: msg else: "remote Runtime unreachable"),
    )
    if e.code == ecNotAuthorised:
      r.noteRefusal(t, consumer, runtime, "authentication failed")
  InvocationFailure(
    code: (if e.code == ecNotAuthorised: ecNotAuthorised else: ecNotReady),
    message: e.message,
  )

proc fetchRemoteSurface(
    r: RemoteSrc,
    bid: uint64,
    targetRuntime, remoteProvider, modName: string,
    contract: Digest,
    timeoutMs: int,
): tuple[mismatch: bool, surface: seq[byte], contracts: seq[Digest]] =
  let req = encode(
      LogosNSRuntimeControlDescribeProviderRequest(
        provider: LogosNSRuntimeModuleProviderAddress(
          runtime_instance_id: Opt.some(targetRuntime), provider: remoteProvider
        )
      )
    )
    .get(@[])
  let dr = r.callSyncTimed(bid, "describe_provider", req, timeoutMs)
  if dr.isErr:
    return (false, @[], @[])
  let resp = LogosNSRuntimeControlDescribeProviderResponse.decode(dr.get).valueOr:
    return (false, @[], @[])
  let binding = acceptCallSurfaceDescriptor(
    resp.surface, modName, AcceptOptions(system: false)
  ).valueOr:
    return (true, @[], @[])
  var roots: seq[Digest]
  if binding.primary.isSome:
    roots.add(binding.primary.get.root)
  for iface in binding.interfaces:
    roots.add(iface.root)
  for ext in binding.extends:
    roots.add(ext.root)
  if contract notin roots:
    return (true, @[], @[])
  (false, resp.surface, roots)

proc closeUnreturned(r: RemoteSrc, bid: uint64, route: string, timeoutMs: int) =
  ## Asks the Runtime that owns `route` to close it, over the connection that
  ## established it; best effort.
  let params = encode(LogosNSRuntimeControlCloseRouteRequest(route: route)).valueOr:
    return
  discard r.callSyncTimed(bid, "close_route", params, timeoutMs)

proc retainResolved(
    r: RemoteSrc,
    bid: uint64,
    work: FacadeEstablishWork,
    t: FacadeEstablishTarget,
    targetRuntime, rcHost, rcServerName: string,
    rcPort: uint16,
    rcRoot: Digest,
    facadeProvider, targetKey: string,
    rec: LogosNSRuntimeControlRouteRecord,
    refreshed: FacadeRefreshCommit,
    timeoutMs: int,
): Result[void, InvocationFailure] =
  ## Retains the route and commits what its resolution found of the facade.
  var recBytes = encode(rec).valueOr:
    return err(
      InvocationFailure(
        code: ecModule, message: Opt.some("cannot encode resolved route record")
      )
    )
  let ans = r.ask(
    SrcMsg(
      kind: smRetainResolvedRoute,
      textA: work.consumer,
      textB: work.attempt,
      textC: targetRuntime,
      textD: rcHost,
      textE: facadeProvider,
      textF: targetKey,
      textG: rcServerName,
      port: rcPort,
      root: rcRoot,
      list: work.existingLocalRoutes,
      bytesA: move recBytes,
    )
  )
  if not ans.ok:
    if ans.cause != flOwn:
      # [RUN-0605] The Runtime's route is not one this consumer can use. A
      # collision with one it holds says nothing of the facade.
      r.commitFailure(t, "remote-state-unknown", ans.failure.message)
    if not ans.flag:
      # [G698; IMPL] The consumer never gets this route, so nobody else would
      # close it at its Runtime. One it already holds there under the same
      # identifier is its own, and stays.
      r.closeUnreturned(bid, rec.route, timeoutMs)
    return err(ans.failure)
  if commitFacadeRefresh(r.engine, refreshed):
    return ok()
  # [SPEC RUNTIME l.3543-3549; RUN-1045, RUN-1046; G697] The resolution belongs
  # to a facade that is no longer the one it began with: no route comes of it.
  let closeReq = encode(LogosNSRuntimeControlCloseRouteRequest(route: rec.route))
  if closeReq.isOk:
    discard r.interceptRcResponse(
      work.consumer,
      work.attempt,
      targetRuntime,
      rcHost,
      rcPort,
      rcRoot,
      "close_route",
      closeReq.get,
      @[],
      rcServerName = rcServerName,
    )
  r.closeUnreturned(bid, rec.route, timeoutMs)
  err(
    InvocationFailure(
      code: ecNotReady, message: Opt.some("the facade changed while it was resolved")
    )
  )

proc localRuntimeIdStr(r: RemoteSrc): string =
  if r.localRuntimeIdLen <= 0 or r.localRuntimeIdBuf == nil:
    return ""
  result = newString(r.localRuntimeIdLen)
  copyMem(addr result[0], r.localRuntimeIdBuf, r.localRuntimeIdLen)

proc resolveOneFacade(
    r: RemoteSrc, work: FacadeEstablishWork, t: FacadeEstablishTarget
): Result[LogosNSRuntimeControlRouteRecord, InvocationFailure] =
  ## [5-7b; B6, B7; RUN-0554, RUN-0562, RUN-0600, RUN-0607..0611, RUN-0868,
  ## RUN-0937, RUN-1045..1049, RUN-1054, RUN-1058, RUN-1059, RUN-1167,
  ## RUN-1174..1176; TXT-0182..0187]
  # [IMPL; G797, G1200] Each call of the refresh waits at most the cap
  # (`remote.facade_refresh_timeout_ms`, 5 s by default), whatever the facade
  # freshness.
  let refreshTimeoutMs = min(max(int(work.freshnessMs), 500), r.refreshCapMs)
  let rcRoot = srcRcBoundary().selected
  let localRuntimeId = r.localRuntimeIdStr()
  if t.targetAddress.isQuic:
    return err(
      r.unresolved(t, "remote-unreachable", "quic remote transport is not supported")
    )
  let tcp = t.targetAddress.tlsTcp
  let fKey = facadeTargetKey(t.providerId)
  let bidRes = r.openOnceFacadeRc(
    work.consumer,
    work.attempt,
    t.targetRuntime,
    tcp.host,
    uint16(tcp.port),
    tcp.server_name.get(""),
    rcRoot,
    fKey,
  )
  if bidRes.isErr:
    return err(r.connectRefused(t, work.consumer, t.targetRuntime, bidRes.error))
  let bid = bidRes.get
  var released = false
  defer:
    if not released:
      r.releaseBinding(bid)
  let estKey = ?nextFacadeKey()
  var estReq = LogosNSRuntimeControlEstablishRouteRequest(
    contract: SchemaCommitment(schema_root: @(work.contract)),
    cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
      kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
    ),
    access: t.narrowedAccess,
    request_key: estKey,
  )
  if t.targetProvider.isSome:
    estReq.provider = Opt.some(
      LogosNSRuntimeModuleProviderAddress(
        runtime_instance_id: Opt.some(t.targetRuntime), provider: t.targetProvider.get
      )
    )
  var estBytes = encode(estReq).valueOr:
    return err(
      InvocationFailure(
        code: ecModule,
        message: Opt.some("cannot encode remote establish_route request"),
      )
    )
  var estAns = r.callSyncTimed(bid, "establish_route", estBytes, refreshTimeoutMs)
  let modName = t.targetModule.get(t.module)
  var forgot = Opt.none(string)
  if estAns.isErr and t.mayForget and estAns.error.cause != flOwn and
      estAns.error.failure.code in {ecNotAuthorised, ecNotReady} and
      r.probeRemoteReadiness(
        bid, t.targetProvider, modName, work.contract, refreshTimeoutMs
      ).missing:
    # [RUN-0529, RUN-1175; G697] The selector was an earlier answer's, not
    # configuration, and the target no longer lists it to the consumer whose
    # refresh learned it: asked once more without it, under a key of its own.
    forgot = t.targetProvider
    estReq.provider = Opt.none(LogosNSRuntimeModuleProviderAddress)
    estReq.request_key = ?nextFacadeKey()
    estBytes = encode(estReq).valueOr:
      return err(
        InvocationFailure(
          code: ecModule,
          message: Opt.some("cannot encode remote establish_route request"),
        )
      )
    estAns = r.callSyncTimed(bid, "establish_route", estBytes, refreshTimeoutMs)
  if estAns.isErr:
    return err(
      r.establishRefused(
        bid,
        t,
        work.consumer,
        t.targetRuntime,
        (if forgot.isSome: Opt.none(string) else: t.targetProvider),
        modName,
        work.contract,
        estAns.error,
        refreshTimeoutMs,
        forgot,
      )
    )
  let resp = LogosNSRuntimeControlEstablishRouteResponse.decode(estAns.get).valueOr:
    return err(
      r.unresolved(
        t, "remote-state-unknown", "malformed remote establish_route response", ecModule
      )
    )
  if resp.routes.len > 0:
    let observedNs = getMonoTime().ticks
    let rec = resp.routes[0]
    let contractOk =
      rec.expected_contract.isSome and
      toDigest(rec.expected_contract.get.schema_root) == Opt.some(work.contract) and
      (t.targetModule.isNone or rec.module == t.targetModule.get)
    if not contractOk:
      # [G698] No consumer gets this route; nobody else would close it there.
      r.closeUnreturned(bid, rec.route, refreshTimeoutMs)
      return err(
        r.unresolved(
          t, "contract-mismatch", "remote route contract does not match facade"
        )
      )
    let surf = r.fetchRemoteSurface(
      bid, t.targetRuntime, rec.target_provider.provider, rec.module, work.contract,
      refreshTimeoutMs,
    )
    if surf.mismatch:
      r.closeUnreturned(bid, rec.route, refreshTimeoutMs)
      return err(
        r.unresolved(
          t, "contract-mismatch",
          "remote provider surface does not satisfy selected contract",
        )
      )
    ?r.retainResolved(
      bid,
      work,
      t,
      t.targetRuntime,
      tcp.host,
      tcp.server_name.get(""),
      uint16(tcp.port),
      rcRoot,
      t.providerId,
      fKey,
      rec,
      FacadeRefreshCommit(
        providerId: t.providerId,
        consumer: work.consumer,
        configGen: t.configGen,
        ready: true,
        remoteProvider: Opt.some(rec.target_provider.provider),
        forgot: forgot,
        surface: surf.surface,
        surfaceContracts: surf.contracts,
        observedNs: observedNs,
      ),
      refreshTimeoutMs,
    )
    return ok(rec)
  if resp.continuations.len == 0:
    return err(
      r.unresolved(
        t, "remote-not-ready",
        "remote Runtime returned neither a route nor a continuation",
      )
    )
  # [5-7b; B7; RUN-0554, RUN-0562, RUN-0868, RUN-0937, RUN-0941, RUN-1167,
  # TXT-0182..0187] Follow continuations within `work.maxHops`, with cycle
  # detection and enrollment authentication at every hop.
  r.releaseBinding(bid)
  released = true
  var visited = initHashSet[(string, string)]()
  visited.incl((localRuntimeId, t.providerId))
  if t.targetProvider.isSome:
    visited.incl((t.targetRuntime, t.targetProvider.get))
  var curConts = resp.continuations
  # [RUN-0529, RUN-1175] The provider the facade's own target exposes: the
  # later continuations name providers of other Runtimes.
  let first = resp.continuations[0].provider
  let firstProvider =
    if first.runtime_instance_id.get(t.targetRuntime) == t.targetRuntime:
      Opt.some(first.provider)
    else:
      Opt.none(string)
  var hops = 0
  while curConts.len > 0:
    for c in curConts:
      let holds = checkContinuation(c)
      if holds.isErr:
        return err(
          r.unresolved(
            t, "remote-state-unknown", holds.error.message.get(""), holds.error.code
          )
        )
    inc hops
    if hops > int(work.maxHops):
      # [SPEC RUNTIME l.3058, l.3194; IMPL] No path to the provider within the
      # bounds, as for a cycle, an address or a Runtime this one cannot use.
      return
        err(r.unresolved(t, "remote-unreachable", "continuation hop limit exceeded"))
    let cont = curConts[0]
    let nextRt = cont.target.runtime.runtime_instance_id.get
    let nextProv = cont.target.provider.get
    let nextAddrOpt = remoteAddress(cont.target.runtime.address)
    if nextAddrOpt.isNone or nextAddrOpt.get.isQuic:
      return err(
        r.unresolved(
          t, "remote-unreachable", "continuation target address is unsupported"
        )
      )
    if (nextRt, nextProv) in visited:
      return err(r.unresolved(t, "remote-unreachable", "continuation cycle detected"))
    visited.incl((nextRt, nextProv))
    let nextTcp = nextAddrOpt.get.tlsTcp
    # [TXT-0186, TXT-0187; RUNTIME §9.3.8] Open directly to `nextRt` using
    # `nextRt`'s own target process (targetKey = ""), verifying `remote_use_scope`
    # and enrollment for this hop.
    let hopBid = r.openOnceFacadeRc(
      work.consumer,
      work.attempt,
      nextRt,
      nextTcp.host,
      uint16(nextTcp.port),
      nextTcp.server_name.get(""),
      rcRoot,
      "",
    ).valueOr:
      return err(r.connectRefused(t, work.consumer, nextRt, error))
    defer:
      r.releaseBinding(hopBid)
    let hopKey = ?nextFacadeKey()
    let hopReq = encode(
      LogosNSRuntimeControlEstablishRouteRequest(
        contract: SchemaCommitment(schema_root: @(work.contract)),
        cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
          kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
        ),
        provider: Opt.some(
          LogosNSRuntimeModuleProviderAddress(
            runtime_instance_id: Opt.some(nextRt), provider: nextProv
          )
        ),
        access: t.narrowedAccess,
        request_key: hopKey,
      )
    ).valueOr:
      return err(
        InvocationFailure(
          code: ecModule,
          message: Opt.some("cannot encode continuation establish_route"),
        )
      )
    let hopAns = r.callSyncTimed(hopBid, "establish_route", hopReq, refreshTimeoutMs)
    if hopAns.isErr:
      return err(
        r.establishRefused(
          hopBid,
          t,
          work.consumer,
          nextRt,
          Opt.some(nextProv),
          cont.target.module.get(t.targetModule.get(t.module)),
          work.contract,
          hopAns.error,
          refreshTimeoutMs,
        )
      )
    let hopResp = LogosNSRuntimeControlEstablishRouteResponse.decode(hopAns.get).valueOr:
      return err(
        r.unresolved(
          t, "remote-state-unknown", "malformed continuation establish_route", ecModule
        )
      )
    if hopResp.routes.len > 0:
      let observedNs = getMonoTime().ticks
      let rec = hopResp.routes[0]
      if rec.expected_contract.isNone or
          toDigest(rec.expected_contract.get.schema_root) != Opt.some(work.contract):
        r.closeUnreturned(hopBid, rec.route, refreshTimeoutMs)
        return err(
          r.unresolved(t, "contract-mismatch", "continuation route contract mismatch")
        )
      let surf = r.fetchRemoteSurface(
        hopBid, nextRt, rec.target_provider.provider, rec.module, work.contract,
        refreshTimeoutMs,
      )
      if surf.mismatch:
        r.closeUnreturned(hopBid, rec.route, refreshTimeoutMs)
        return err(
          r.unresolved(
            t, "contract-mismatch",
            "remote provider surface does not satisfy selected contract",
          )
        )
      # [TXT-0186, TXT-0187] Retain with `facadeProvider = ""` and `targetKey = ""`
      # so stopping or removing any traversed intermediate facade never ends it!
      ?r.retainResolved(
        hopBid,
        work,
        t,
        nextRt,
        nextTcp.host,
        nextTcp.server_name.get(""),
        uint16(nextTcp.port),
        rcRoot,
        "",
        "",
        rec,
        FacadeRefreshCommit(
          providerId: t.providerId,
          consumer: work.consumer,
          configGen: t.configGen,
          ready: true,
          remoteProvider: firstProvider,
          forgot: forgot,
          surface: surf.surface,
          surfaceContracts: surf.contracts,
          observedNs: observedNs,
        ),
        refreshTimeoutMs,
      )
      return ok(rec)
    elif hopResp.continuations.len > 0:
      curConts = hopResp.continuations
    else:
      return err(
        r.unresolved(
          t, "remote-not-ready",
          "continuation returned neither a route nor a continuation",
        )
      )
  err(InvocationFailure(code: ecNotReady, message: Opt.some("continuation unresolved")))

proc resolveFacades*(r: RemoteSrc, work: FacadeEstablishWork): FacadeResolveResult =
  ## [5-7b] Refreshes and resolves authorized facade candidates (and any
  ## continuations) for a local consumer off the Runtime thread.
  if not r.enter():
    return FacadeResolveResult(ok: false, failure: closingRefusal().failure)
  defer:
    r.leave()
  var routes: seq[LogosNSRuntimeControlRouteRecord]
  var omitted = work.omitted
  var lastErr = Opt.none(InvocationFailure)
  for t in work.targets:
    let res = r.resolveOneFacade(work, t)
    if res.isOk:
      routes.add(res.get)
      if not work.all:
        return FacadeResolveResult(ok: true, routes: routes, partial: false)
    else:
      # [SPEC RUNTIME l.3026-3029; RUN-1167; G698] A route-ID collision fails
      # that resolution with TRANSPORT_ERROR: the answer to a single request,
      # an omission from an `all-runtime-visible` one.
      omitted = true
      lastErr = Opt.some(res.error)
  if routes.len == 0 and work.localRoutes.len == 0:
    return FacadeResolveResult(
      ok: false,
      failure: lastErr.get(
        InvocationFailure(
          code: ecNotReady, message: Opt.some("no selected provider is ready")
        )
      ),
    )
  FacadeResolveResult(ok: true, routes: routes, partial: work.all and omitted)

# G575 stop deadline & RUN-0113 attempt teardown ---------------------------------------------

proc beginStop*(r: RemoteSrc, consumer, attempt: string, deadline: MonoTime) =
  ## [DECISIONS G575; G260] Close admission on remote bindings of `(consumer,
  ## attempt)` immediately, cancel all in-flight calls and notify the target,
  ## and enforce a deadline inside `deadline` so synchronous calls fail
  ## TRANSPORT_ERROR before `_MODULE_destroy` hits `cleanup-timeout`.
  if r == nil or r.closing.load:
    return
  discard r.ask(
    SrcMsg(
      kind: smBeginStop, textA: consumer, textB: attempt, deadline: insideStop(deadline)
    )
  )

proc authorityChanged*(r: RemoteSrc): uint64 =
  ## [SPEC CA l.893-899, l.929-943; RUNTIME §9.3.8] The Runtime processed a
  ## policy or grant change, or lost its authority: re-evaluate every live
  ## binding. How many of them there were, for `Request.authSeq`.
  if r != nil:
    result = r.authSeqAtomic.fetchAdd(1, moRelease) + 1
    r.tell(SrcMsg(kind: smAuthorityChanged))

proc revokeRoute*(r: RemoteSrc, consumer, routeId: string) =
  ## [SPEC RUNTIME §9.3.8; CORE3B-F1/F2] Called by `engine.nim` after `endSrcRoute`
  ## commits `rtRevoked`/`NOT_AUTHORISED` on the Runtime thread: closes the
  ## remote TLS session legs and marks the source record revoked.
  if r != nil:
    r.tell(SrcMsg(kind: smRevokeRoute, textA: consumer, textB: routeId))

proc notifyLinkClosed*(
    r: RemoteSrc, consumer, routeId: string, conn: uint64, closeRemote = true
) =
  ## [SPEC RUNTIME §4.1, §9.3.16; CORE3C-F2] Called by `engine.nim` when a
  ## direct or hosted remote link closes/releases so `sr.live` is fenced
  ## synchronously BEFORE `release()` / `observe_end` returns, without blocking
  ## the Runtime thread on `RemoteSrc`'s actor inbox.
  if r != nil:
    r.markConnClosed(conn, closeRemote)
    r.tell(
      SrcMsg(
        kind: smLinkClosed,
        u64: conn,
        flag: closeRemote,
        textA: consumer,
        textB: routeId,
      )
    )

proc updateTrust*(r: RemoteSrc, enrolled: seq[string], openTrusted: seq[string] = @[]) =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7] Updates the source actor's sets of
  ## active enrolled and Open Admission trusted remote Runtimes after a live trust update.
  if r != nil:
    r.tell(SrcMsg(kind: smUpdateTrust, list: enrolled, listB: openTrusted))

proc endAttempt*(r: RemoteSrc, consumer, attempt: string) =
  ## [SPEC RUNTIME l.585; RUN-0113] Destroy/detach invalidates every remote
  ## binding of that attempt and wipes unused tickets.
  if r == nil or r.closing.load:
    return
  discard r.ask(SrcMsg(kind: smEndAttempt, textA: consumer, textB: attempt))

when defined(lcnTestHooks):
  proc closesOpenForTests*(r: RemoteSrc): int =
    ## [IMPL; G573] `closeAtTarget`'s calls still without an outcome: answered,
    ## refused or given up. Its record, if any, is written before it drops.
    r.closesOpen.load

  proc routeEndsForTests*(r: RemoteSrc): int =
    ## The ended routes whose cause the engine can still ask for (G1457).
    withLock r.endedLock:
      var cur = r.endedRoutes
      while cur != nil:
        inc result
        cur = cur.next

  proc authorityChangesForTests*(r: RemoteSrc): uint64 =
    ## [G574] How many changes of the authority `r` has heard of.
    r.authSeqAtomic.load(moAcquire)

  proc reevaluatedForTests*(r: RemoteSrc): bool =
    ## [G574] `r` has acted on each of them, and waits for no evaluation of a
    ## binding or an association that one of them made it ask for, also when what
    ## needed it is gone by now.
    let changes = r.authorityChangesForTests
    r.changesSeenForTests.load == changes and r.reevaluationsForTests.load == 0

# Lifecycle ----------------------------------------------------------------------------------

proc newRemoteSrc*(
    e: Engine,
    sup: RemoteSupervisor,
    localRuntimeId: string,
    enrolled: seq[string],
    openTrusted: seq[string] = @[],
    eventBound = 256,
    refreshCapMs = int(DefaultFacadeRefreshTimeoutMs),
    openTimeoutMs = int(DefaultOpenTimeoutMs),
): RemoteSrc =
  ## `eventBound`: [G710] as `EngineLimits.rcQueue` (G178). `refreshCapMs`:
  ## the most each call of a facade's refresh waits; `openTimeoutMs`: the
  ## bound waiting for a target's `open_rc` / `open_session` (both G1200, from
  ## the host configuration's `remote`).
  if sup == nil:
    return nil
  let r = createShared(RemoteSrcObj)
  r.engine = e
  r.sup = sup
  if localRuntimeId.len > 0:
    r.localRuntimeIdBuf =
      cast[ptr UncheckedArray[char]](allocShared(localRuntimeId.len))
    copyMem(r.localRuntimeIdBuf, unsafeAddr localRuntimeId[0], localRuntimeId.len)
    r.localRuntimeIdLen = localRuntimeId.len
  r.eventBound = max(eventBound, 2)
  r.refreshCapMs = refreshCapMs
  r.openTimeoutMs = openTimeoutMs
  initLock(r.slotLock)
  initLock(r.closedLock)
  initLock(r.endedLock)
  r.inbox.open()
  r.engineJobs.open()
  r.closeJobs.open()
  r.inbox.send(
    SrcMsg(kind: smInit, textA: localRuntimeId, list: enrolled, listB: openTrusted)
  )
  try:
    createThread(r.engineThread, engineMain, r)
    try:
      createThread(r.closeThread, closeMain, r)
      r.engineStarted = true
    except ResourceExhaustedError:
      r.engineJobs.send(EngineJob(stop: true))
      joinThread(r.engineThread)
  except ResourceExhaustedError:
    discard
  try:
    createThread(r.actorThread, actorMain, r)
    r.actorStarted = true
  except ResourceExhaustedError:
    r.actorStarted = false
  sup.setEngine(e)
  sup.setOutbound(
    RemoteOutbound(data: r, frame: onOutboundFrame, ended: onOutboundEnded)
  )
  r

proc refuseRest(r: RemoteSrc) =
  ## Every message the ended actor did not read is answered.
  while true:
    var (got, m) = r.inbox.tryRecv()
    if not got:
      return
    answer(m.reply, closingRefusal())

proc stopRemoteSrc*(r: RemoteSrc) =
  ## [G714] Ends every binding, call and wait while the supervisor still runs:
  ## nothing uses it after this. `r` itself stays, and refuses, until
  ## `freeRemoteSrc`. A module callback that never returns is not waited for.
  if r == nil or r.closing.exchange(true):
    return
  if r.actorStarted:
    r.inbox.send(SrcMsg(kind: smStop))
    joinThread(r.actorThread)
    r.actorStarted = false
  while r.users.load > 0:
    r.refuseRest()
    sleep(1)
  r.refuseRest()
  if r.engineStarted:
    r.engineJobs.send(EngineJob(stop: true))
    r.closeJobs.send(EngineJob(stop: true))
    joinThread(r.engineThread)
    joinThread(r.closeThread)
    r.engineStarted = false
  let until = getMonoTime() + initDuration(milliseconds = LaneStopMs)
  r.reapLanes()
  while r.stopped != nil and getMonoTime() < until:
    sleep(1)
    r.reapLanes()

proc freeRemoteSrc*(r: RemoteSrc) =
  ## After `stopRemoteSrc` and the engine's end: nobody holds `r` any more. A
  ## lane whose callback has not returned keeps it.
  if r == nil:
    return
  r.reapLanes()
  if r.stopped != nil:
    return
  r.inbox.close()
  r.engineJobs.close()
  r.closeJobs.close()
  r.closeSlots()
  r.freeClosedConns()
  r.freeRouteEnds()
  deinitLock(r.endedLock)
  deinitLock(r.closedLock)
  deinitLock(r.slotLock)
  if r.localRuntimeIdBuf != nil:
    deallocShared(r.localRuntimeIdBuf)
    r.localRuntimeIdBuf = nil
    r.localRuntimeIdLen = 0
  freeShared(r)

{.pop.}
