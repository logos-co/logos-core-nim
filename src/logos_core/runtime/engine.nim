## RUNTIME §3, §8, §9.1, §9.3, §10: the module-instance registry and its
## lifecycle, for direct realization.
##
## [IMPL] Threads. One Runtime thread owns every record, the realizer and the
## authorizer, and applies every mutation, so the mutations on one target have
## one total order (§9.1): the order the Runtime thread takes them in. Callers
## on any thread send requests through a channel and wait for the reply, which
## the Runtime thread sends once the operation has reached its result.
##
## Module code never runs on the Runtime thread: binding (the platform loader,
## `_MODULE_name()`, `_MODULE_call_surface()`), `_MODULE_init()` and
## `_MODULE_destroy()` run on a pool of worker threads, because a module may
## call Runtime Control from them and the Runtime thread must stay free to
## answer it. A worker that never returns holds only its own thread.
##
## Messages carry values only (no `ref`), so they move between threads under
## ORC and are deep-copied under refc. The bell wakes the Runtime thread for a
## message or for its next deadline.
##
## [IMPL] Deadlines [G61, revised by A18]. A startup deadline (120 s by
## default) for every realization: it starts when the execution attempt is
## accepted and covers binding, `_MODULE_init()` and the readiness checks. On
## expiry the instance enters `error` with `startup-timeout`, and the attempt
## can no longer make it ready (§3.4 l.628-632). [G61, amended 2026-11-14] The
## Module Loader's start has its own (`loaderStartupDeadline`, 120 s by
## default), from the open through its binding checks; at its expiry the open
## fails. Module code still running is never interrupted, destroyed or
## unloaded: a valid context it returns later is destroyed through the
## realizer, and until then cleanup is unresolved, so `start` is NOT_READY
## (l.578). An explicit stop has a stop deadline (10 s) from the moment the
## instance enters `stopping`, and shutdown a shutdown grace (10 s); past
## either, the cleanup failure is recorded: the instance enters `error` with
## `cleanup-timeout` (§10.2 l.3699-3705,
## l.3741-3742). A direct realization is never force-released (l.3705): its
## cleanup goes on and `start` is NOT_READY until it ends (§3.4 l.578). Its
## end does not by itself leave `error` (l.573), and the classification stays
## (§9.3 l.3611); a later stop then makes the instance `unloaded` at once.
##
## [IMPL] Runtime Control and direct routes (step 3). Each execution attempt
## gets its own Runtime Control binding and invocation access
## (`bindings.nim`); every operation through them that depends on Runtime-owned
## state is one request to the Runtime thread, ordered with every lifecycle
## change. A route call is admitted there (route, scope, per-call decision) and
## joins its provider's in-flight count; the provider code then runs on the
## caller's thread. A provider that leaves `ready` fails its routes at once,
## and its `_MODULE_destroy` waits until its in-flight count is zero. A
## consumer's routes close when it is stopped and fail when it fails (§3.4
## l.589-591).
##
## [IMPL] Route retention (§9.3 l.3086, l.3135: a deployment concern). An
## ended route keeps its record while anything can still reach it by its id:
## an unreleased handle of a live consumer attempt (§7.5 l.1266), an admitted
## call, or a submitted asynchronous call. After that it is droppable, and
## each consumer keeps its newest `endedRoutes` droppable records (4096 by
## default), dropping the oldest first. A dropped id is unknown: renew, close
## and materialize get NOT_AUTHORISED, as for an id that never existed
## (l.3060-3061, l.3094); a `request_key` replay still returns its retained
## result (l.3079-3082). An Open Admission consumer keeps fewer of both
## (`openKeptPerAdmission`, `openKeptTotal`). Once its admission ended its
## results are gone, and its records stay for observation, with those of all
## other ended admissions: the newest `openEndedRoutesKept` of them.
##
## [SPEC RUNTIME l.1824-1833] The order of checks for a Runtime Control
## request: the method (1); the caller's association and the method's own
## authority where it names no target from the payload (2); the payload (3);
## the target's authority and non-disclosure (4); the expected revision (5);
## the precondition table's rows in order (6); readiness, including whether
## the caller's binding is still current (`originReady`; 7), which every
## success passes, a replay or a join included; last the contract root (8).
## Under a Capability Authority a shutting-down Runtime answers NOT_READY at
## the first decision that needs an evaluation (G171: a check that cannot be
## evaluated is not a failure that applies).
##
## [IMPL] Events and asynchronous calls (step 4). Subscriptions are activated,
## deactivated and admitted here, one handler invocation at a time; the
## handlers run on the publishing thread (`events.nim`). An asynchronous call
## is registered here at submission, with its deadline, and runs on a pool of
## call workers apart from the lifecycle workers (`asynccall.nim`); its
## completion callback, and a deferred provider's `request_cancel`, run on a
## lifecycle worker. A route that ends deactivates its subscriptions and marks
## the invocations admitted through it cancelled; an admitted call that the
## end ends is TRANSPORT_ERROR (RUNTIME l.1271; `endByRoute`,
## `invoke.endedByRoute`). A realization that ends suppresses the completion
## callbacks of its calls that have not begun.
##
## [IMPL] The host (step 5, `host.nim`). `bootstrap` creates the configured
## instances and answers once the orchestration instance is `ready` or its
## start failed (`checkBootstrap`; RUNTIME l.3939-3940). Shutdown can be accepted without
## waiting and waited for without initiating it; every waiter gets the one
## result (G60). `tryClose` refuses while module code runs on a worker and
## leaves the Runtime thread running, so it can be tried again.
##
## [IMPL] Persistent Runtime state (step 6, `store.nim`; DECISIONS I82). With
## a `storeDir` the engine keeps one snapshot of the Runtime-owned persistent
## state, rewritten on the Runtime thread at every commit before the change is
## exposed (RUNTIME l.3369). A commit that accepts an operation (`accept`:
## intent, an attempt, a creation, a retirement, a refreshed record) is written
## first and rolled back, MODULE_ERROR, when the write fails. `ready` is
## written first too; while its write fails the instance stays `loaded` and
## the write is retried every second until the startup deadline. Any other
## commit (`commit`: stopping, unloaded, error, a refused execution, a stop's
## intent cancellation) withdraws at once, then writes, then exposes; when the
## write fails nothing is exposed: observers keep the last written view, and a
## reply that would carry the view is MODULE_ERROR. The write is retried every
## second, at every commit and before every lifecycle request; the first that
## succeeds exposes every change held back (U6 option (b); l.3371). Without a
## `storeDir` nothing is written and every commit is exposed at once.
##
## [IMPL-DECISION G1397] During a shutdown the changes that `commit` records in
## one pass of the Runtime thread share one write, at the end of the pass or
## after `SharedWriteBound` (`writeShared`). Until then they are not exposed: not
## to observers, and an answer that would carry one waits as well. Then each is
## exposed on its own, in the order of the commits.
##
## [IMPL-DECISION G1431] So do they outside a shutdown, and there the changes that
## permit something share that write too: a start, the decision about it and the
## Loader's answer that makes an instance `ready` are put aside (`putAside`) and
## handled together at the end of the pass (`passEnd`). Until then the instance is as if
## the message had not come. What such a change permits begins after the write.
##
## Not yet built: the other Runtime Control methods, Runtime Control
## subscriptions (G178), remote Runtimes, and persistence of routes.

{.push raises: [].}

import
  std/[
    algorithm, atomics, deques, locks, monotimes, sequtils, sets, strutils, sysrand,
    tables, times, typedthreads,
  ]
from std/os import
  sleep, `/`, createDir, dirExists, fileExists, setFilePermissions, FilePermission,
  walkDir, PathComponent
import results
import logos_sdk_common/abi/types
from logos_sdk_common/abi/checks import AbiFailure
import logos_sdk_common/base/[entrymarks, perthread, ptrset, testhooks, wipe]
from logos_sdk_common/base/logtext import oneLine, supplied
import logos_sdk_common/cbor/[decode, utf8]
import logos_sdk_common/commitment
from logos_sdk_common/crypto/blake3 import blake3
from ../durable import syncDir
from ./protinput import removeProtectedInput, MaxProtectedInputBytes
import logos_sdk_common/iface/[accept, names, outcome, surface]
from logos_sdk_common/iface/provider import matchesContracts
import logos_sdk_common/contracts/rc_arms
import ../loader/contract
from ../loader/provider import
  LoaderWiring, wireLoader, unwireLoader, loaderStaticRegistration
from ../transport/io/api import
  IoEvent, IoEventKind, IoSink, IoCommand, IoCommandKind, TransportConfig,
  defaultTransportConfig, ContractInput, EndpointId, ConnId, CallOutcome,
  ConnectFailure, PeerIdentity, SubmitResult, PublishFailure, wipe
when defined(lcnTestHooks):
  from ../transport/io/api import AcceptedConnBase
from ../transport/envelope import MessageKind
from ../transport/session import PublishErrorKind
from ../transport/ticket import
  MaxTicketLifetime, RouteTicket, TicketStore, issue, revoke, validate, redeem
from ../transport/hello import
  acceptHello, acceptRemoteHello, HelloCheck, HelloFailure, HelloReason, RouteBinding,
  NotAuthorisedMessage, acceptSystemHello, SystemBinding, SystemHelloCheck,
  SystemPurpose, helloRequest, readHello
from ../transport/openproof import openProviderProofContextDigest
from ../pm/contractset import pmContractSet
import ../package/semver
from ../package/trustdoc import
  decodeTrust, acceptedSigning, TrustInput, authorizesKey, authorizesPackage, PublicKey,
  PublicKeyBytes
from ../authority/policy import isRuntimeIdV4
from ../authority/scopes import AdmissionRoutePrefix
from ./configcheck import checkValue
from ../transport/io/endpoint import checkEndpointBase, protectEndpointBase
from ../transport/io/sock import fdClose, unixStreamSupported
from ./tport import
  newTransportPorts, freeTransportPorts, ensureStarted, closeTransport, releaseOwner,
  closing, submit, submitOwner, newConnId, started, setHosted, expectedPeer
from ../permissions import
  PermissionProfile, PermissionSetting, NoProfile, build, selected, checkProfile,
  checkSettings, checkOrder, checkDefined, activeIn, activeInFor, missing, missingFor,
  contained, Display, HostAmbient, ProfileV3, isNormalizedAbsPath, pathSubpath
import ../sandbox
import
  ./[
    asynccall, authbinding, authscopes, bell, bindings, callside, dcache, events,
    execauth, facades, firstfresh, forwarded, handoffcheck, hostlock, hostsup,
    inventory, invoke, loaderbinding, observe, openlog, plumbing, rcaddress, rcevents,
    remotemarked, remoterecords, remoteroutes, served, servedroots, sessionauth,
    settings, sidetable, statexfer, store, subend, sysbind, transported,
  ]

export plumbing
export invoke.setOpenAdmissionEnabled, invoke.openAdmissionEnabled

testHooksMarker("engine")

type
  # Runtime-thread state ---------------------------------------------------------
  AttemptPhase = enum
    apBind
    apInit
    apRealize ## [I89] `realize` sent to the bound Module Loader, not yet answered
    apReadyPending
      ## [IMPL] the realization is made and checked; `ready` waits for its
      ## write (I82)
    apCleanup ## the context made by the attempt is being destroyed
    apDone

  RealizationStatus = enum
    ## [SPEC RUNTIME l.3395-3399] `get_execution_summary`'s `realization`
    rsAbsent
    rsCurrent
    rsUnknown

  Attempt = ref object
    id: int
    token: string
    inst: Inst
    deadline: MonoTime
    phase: AttemptPhase
    request: RealizeRequest
    handoff: InitHandoff
    cancelled: bool ## an explicit stop or shutdown was ordered after it
    initUntil: Opt[MonoTime]
      ## [G1436] stopped while its Module Host realizes it: when that host is ended;
      ## none before the stop, and once it was ended
    initEnded: bool ## [G1436] that time was over, and its host was ended for it
    expired: bool ## the startup deadline passed
    failed: bool ## the attempt failed or a failure was reported
    provides: bool ## its realization exposes a provider view once `ready`
    waiters: seq[Waiter]
    services: ptr AttemptServices
      ## its Runtime Control binding and invocation access, until the
      ## realization it made takes them over or its outcome is final
    initSeen: bool
      ## [G225] its `_MODULE_init` returned a context the Runtime took
      ## (`adoptRealization`); until then the ends of its binding's
      ## subscriptions wait in `ends`
    ends: seq[(uint64, ErrorCode)]
    firstSolo: bool
      ## [G1431] the first one in a Module Host of its own: `soloHosted` was written
      ## with its acceptance
    selected: Opt[ValueRecord]
      ## [I87] the configuration record selected before the attempt was
      ## accepted, borrowed from the instance's state until `beginAttempt`
      ## snapshots it
    ticket: ptr CallTicket
      ## [I89] its `realize` call's, marked cancelled when the attempt is
      ## cancelled or expires, so the Loader stops before `_MODULE_init`
    hostedEndpoint: EndpointId
      ## [RUN-0200; G273] a hosted provider's endpoint, made before its host
      ## was spawned; 0: none
    hostedPath: string
      ## the path of `hostedEndpoint` as made, which its Loader record names
      ## even after shutdown stopped it serving (RUNTIME l.3713-3716)
    systemEndpoint: EndpointId
      ## [G492] the marked Package Manager's system-service endpoint, made
      ## beside `hostedEndpoint`; 0: none
    hostGroup: Opt[string]
      ## [AMEND LOADER §6.1, RUNTIME §5.3; D32] the host group this attempt
      ## targets; none for solo or direct realizations
    groupDefRev: uint64
      ## [AMEND RUNTIME §5.3; C3-C2] group registry revision this attempt was
      ## authorized under; 0 when solo
    groupDefSnapshot: HostGroupDef
      ## [AMEND RUNTIME §5.3] creation-time snapshot recorded if this attempt
      ## creates a new GroupHost
    groupControls: seq[PermissionSetting]
      ## [AMEND RUNTIME §9.3.10] fixed creation-time controls of the group
    decidedAgain: int
      ## [G1477] how often this start was decided again because its group's definition
      ## changed before the Loader looked at it
    groupLockName: string
      ## [AMEND RUNTIME §9.3; C3-C7] `grp-<uuid>.lock` basename persisted before
      ## spawn/join

  Waiter = object
    reply: ReplyChannel
    origin: string ## the module instance waiting, empty for the host

  ApplyRun = ref object
    ## [SPEC CONFIG §8; LOADER §8, §11; I87] One live configuration
    ## application in flight, until its hook has returned.
    job: int
    reply: ReplyChannel ## answered once the outcome is established
    valueRevision: uint64 ## the attempted record's (G236)
    input: Blob ## its `configuration_input`, kept until the hook returns
    deadline: MonoTime ## [G61, fourth deadline]
    expired: bool
      ## the deadline passed first: the outcome is indeterminate and already
      ## answered, and the hook's result is ignored (CFG-0139)
    hostKill: Opt[MonoTime]
      ## [G269; plan R9] after expiry, for a hosted realization: when the
      ## Runtime ends the Module Host whose hook has still not returned

  StopWaiter = object
    reply: ReplyChannel
    origin: string

  OwedAnswer = object
    ## [G1397] What a caller gets once the change its answer shows is written.
    reply: ReplyChannel
    given: Reply

  Accepted = proc(refused: Opt[EngineError]) {.closure, gcsafe, raises: [].}
    ## [G1431] What an accepting change permits, or what its refusal asks for.

  Aside = proc() {.closure, gcsafe, raises: [].}
    ## [G1431] A message put aside until the end of the pass.

  OutcomeTurn = enum
    ## [IMPL-DECISION G1431] The order in which what follows from accepting changes
    ## happens, whichever write held them: the attempts begin first, then what is `ready`
    ## now takes its place, and the starts, which look at the other instances when they
    ## ask for their decisions, are last. So nothing is judged while an instance's
    ## accepted change is written but has not begun.
    otAttempt
    otReady
    otOther

  WaitingChange = object ## [G1397] A change that waits for a shared state write.
    inst: Inst
    view: InstanceView ## as that change left the instance
    stored: Opt[StoredInstance]
      ## [G1431] the same for the store, outside a shutdown: what a write takes that
      ## comes before the next change of the instance
    accepts: Accepted
      ## [G1431] nil for a change that only follows (`commit`); otherwise a failed write
      ## takes the instance back to `saved`
    saved: Saved

  Inst = ref object
    id: string
    place: uint64
      ## [G1435] in the inventory, which is in this order; taken when it enters
    record: ModuleRecord
    state: ModuleState
    failure: Opt[Failure]
    revision: uint64
    intent: Intent
    intentRevision: uint64
    intentOrigin: Origin
    startReceipt: Opt[StartReceipt]
      ## [SPEC RUNTIME §9.3] keyed start receipt atomically tied to `requested` intent
    attempt: Attempt ## the attempt in progress or being cleaned, if any
    realization: RealizationView ## the live realization, if any
    teardown: int ## the destroy job for `realization`, if any
    tokens: HashSet[string] ## every attempt token issued for the instance
    current: string ## the token of the realization that is current
    provider: bool
    keepIntent: bool ## the stop in progress is a shutdown stop
    stoppedAt: uint64
      ## [G1520] `OpCtx.came` of the latest stop that was asked for and admitted
    stopWaiters: seq[StopWaiter]
    stopDeadline: Opt[MonoTime]
      ## [G61] while `stopping` after an explicit stop: when its cleanup failure
      ## is recorded
    providerId: string ## its provider record, when its record expects a contract
    services: ptr AttemptServices ## those of `realization`
    hostedEndpoint: EndpointId
      ## [G273] the endpoint its Module Host serves for `realization`; 0: none
    systemEndpoint: EndpointId
      ## [G492] the system-service endpoint its Module Host serves for
      ## `realization`; 0: none
    inflight: int
      ## route calls admitted into `realization` and not yet left, deferred
      ## invocations included until they are idle (INTERFACE l.2114-2117)
    releasePending: bool ## `realization` is released once `inflight` is zero
    orchestration: bool ## [G53] the instance the bootstrap input names
    created: bool ## made by `create_module`, not named by the host
    configured: bool ## named by the host configuration at bootstrap
    mismatched: bool
      ## [SPEC RUNTIME l.1319-1322; M14] a retained `direct_static` instance
      ## this run's registration does not supply with its retained facts
      ## (`staticMismatches`): never realized in this run
    pending: bool ## [IMPL] a committed change not yet written, so not yet exposed (I82)
    interfaceNotes: seq[Digest]
      ## [G1425] the interfaces `noteInterface` wrote a line about for this consumer
    shown: InstanceView ## the view last exposed, which observers see while `pending`
    awaitsWrite: bool
      ## [G1397] its changes wait for a shared write (`State.waiting`), which has
      ## not failed: they are `pending` only until that write
    accepting: bool
      ## [G1431] one of them is an accepting change: what comes next for the instance
      ## waits for its outcome
    toBegin: bool
      ## [G1431] such a change is written, or refused, and its outcome comes next
      ## (`State.outcomes`)
    turns: int ## [G1431] the lifecycle requests for it that are put aside
    owedAnswers: seq[OwedAnswer] ## [G1397] given after that write, or refused
    pendingExec: PendingExec
      ## [I85] an accepted start or recovery waiting for its execution decision
    exec: Opt[ExecAuth]
      ## [I85] the execution authorization of the attempt or realization in
      ## progress (`execauth.nim`)
    execSerial: int ## advanced whenever `exec` is replaced or ended
    renewalHold: bool
      ## [SPEC RUNTIME l.3731 (RUN-1199)] its stop began while it ran under an
      ## ending execution authorization: while that stop is `stopping` its
      ## realization is not yet released, so the authority stays held for it
    enforced: Opt[Failure]
      ## [G168 extended] the classification an authority stop in progress
      ## leaves on `unloaded`
    surface: seq[byte]
      ## [SPEC RUNTIME l.505; I86] the call surface validated at its last
      ## bind, kept for `describe_provider` after the realization ends
    surfaceContracts: seq[Digest]
      ## the exact contracts of `surface`: the primary, its interfaces, then
      ## the earlier contracts it extends (`servedroots.servedRoots`)
    acceptsAdmissionReference: bool
      ## [SPEC INTERFACE §2.6; RUNTIME §9.3.9.1] true iff the validated call
      ## surface declares `accepts_admission_reference: true`
    schemas: Table[Digest, seq[byte]]
      ## [SPEC RUNTIME §2.4 l.407-409] by contract root: the deterministic
      ## `logos.schema_response` of the primary and of each interface of
      ## `surface`, built from its exact documents (DECISIONS I88). An earlier
      ## contract's is built when used and held by the route (G394).
    realized: RealizationStatus
      ## [IMPL-DECISION G227 (TL-08)] the realization status as of its last
      ## commit
    rcSubs: seq[RcRec]
      ## [G178] the Runtime Control subscriptions it holds, until it
      ## unsubscribes them or the binding they were made through ends
    rcAttempt: string ## [G178] the binding its subscription ids count for
    rcNext: uint64 ## [G178] the last subscription id that binding gave
    rcHandlers: int
      ## [G178] handlers of its subscriptions admitted and not yet returned:
      ## its realization is released, and a context it made destroyed, only
      ## once none is left (INTERFACE l.1434, l.1955)
    heldAttempt: Attempt ## [G178] an attempt whose context waits for `rcHandlers`
    heldContext: ptr LogosModuleContext
    seen: bool ## [G178] its creation was exposed to observers
    seenState: ModuleState ## [G178] the state last exposed to observers
    config: ConfigState
      ## [I87] its configuration state, while `record.configuration` names a
      ## binding (`configurable`); owned here
    apply: ApplyRun
      ## [I87] the live configuration application in flight; its realization
    packagePin: Opt[PackagePin]
      ## [5-8 D1/D2] exact package pin for package-backed instances
    packageSelection: Opt[RetainedPackageSelection]
      ## [5-8 D2] retained handoff facts once resolved; none before first handoff
    activeSigner: Opt[LogosNSRuntimeControlExecutionSelectionSignerMap]
      ## [PKG-0423; PKG-0424; RUN-0996; G726] the signer the attribute source
      ## has: what the last handoff of this run verified, none before it and
      ## after a refused one. `packageSelection` keeps the original accepted
      ## signer for `get_execution_summary`, provenance only (RUNTIME l.3387;
      ## owner row 38, G692)
    neverStarted: bool ## [G1504] it `keepsState` and no start of it was ever accepted
    stateFloor: Opt[string]
      ## [G1504] the highest version whose start was accepted on the state moved into it
    pendingProvisioned: Opt[seq[byte]]
      ## [5-8 D1(a)] configured `provisioned_configuration` for a pending
      ## package-backed instance, validated when first handoff resolves
      ## is not released before the hook returns (LDR-0136, CFG-0138)
    when defined(lcnTestHooks):
      tableState: ModuleState
        ## [RUN-1091] the state of the last commit, for the lifecycle table
        ## check (`tableCheck`)
    prevHost: bool
      ## [G275; plan R6] restored after an unclean end with its restart lock
      ## still held: a Module Host of the previous run may still be running,
      ## so its realization is `unknown` and it is not started until the lock
      ## can be taken
    settings: SettingsState
      ## [I93] its permission settings while a profile is selected (its `prm`
      ## side record); unused without one (G229)
    reconciling: bool
      ## [I93; G281] a settings reconciliation stop is in progress: settled
      ## through `releaseWaiters`
    installed: Opt[seq[PermissionSetting]]
      ## [IMPL-DECISION G282] the permission scopes the current attempt's or
      ## realization's admission allowed, set at its accepting commit; none
      ## without a profile (`get_execution_permissions`)
    activeHostGroup: Opt[string]
      ## [AMEND RUNTIME §5.3; C3-C2] host group of the current attempt or live
      ## realization; none when solo/unloaded
    lastHostGroup: Opt[string]
      ## [IMPL-DECISION G1248; D2-C4] host group that most recently owned this
      ## instance (set on group admission, cleared on solo admission or group
      ## eviction/removal; preserved across failure/stop so `managedInstances`
      ## disambiguates group members from `allow_solo_fallback` solo instances)
    activeGroupDefRev: uint64
      ## [AMEND RUNTIME §5.3] revision of `activeHostGroup` when admitted
    forcedForPeer: bool
      ## [AMEND RUNTIME §9.3.19; C3-C4] true if Runtime requested forced release
      ## of this bystander solely to terminate its group host for another member
    formerGroupHosts: seq[GroupHost]
      ## [AMEND RUNTIME §9.3; C3-C7] retained GroupHost refs from this run;
      ## pruned once `isGroupGone(g)` is true
    groupLocks: seq[string]
      ## [AMEND RUNTIME §9.3; C3-C7] persisted `grp-<uuid>.lock` basenames;
      ## pruned only on confirmed end or `lockExistsAndFree` on recovery
    groupHosted: bool
      ## [C3-C7] true once this instance has ever been realized in a host group
    soloHosted: bool
      ## [C3-C7] true once this instance has ever been realized in a solo host

  Saved = object ## What an accepting commit rolls back when its write fails.
    record: ModuleRecord
    state: ModuleState
    failure: Opt[Failure]
    revision: uint64
    intent: Intent
    intentRevision: uint64
    intentOrigin: Origin
    startReceipt: Opt[StartReceipt]
    current: string
    provider: bool
    pending: bool
    soloHosted: bool
    neverStarted: bool

  InvKind = LogosNSRuntimeControlInventoryCollectionKind

  RcBlob = ref object
    ## [G178] One event value, encoded once for every subscription it reaches.
    name: string ## the fully qualified event name
    bytes: seq[byte]

  AuthorityAt = tuple[gen, invalidations, issued, facts: uint64]
    ## [G1370] How often each thing changed that an answer of the authority
    ## depends on, apart from the question (`State.authorityAt`).

  RcEntry = ref object
    ## [G178] One event, or one inventory hint, on its way to one subscription.
    blob: RcBlob
    subject: Subject ## what the event concerns
    hint: bool
    collection: InvKind
    facts: seq[Subject]
      ## a hint: its affected subjects, once it is judged those that its
      ## decisions admitted (RUNTIME l.3277-3279), retained so a removal can
      ## still be judged (l.3278)
    keys: HashSet[string]
    overflowed: bool ## [G178 (D2)] an affected subject was not retained
    strangers: int ## [G1370] how many of `facts` are routes of strangers
    routesLeft: bool
      ## [G1370] of a stranger's route not retained its provider is, as a
      ## subject without a route
    turn: bool ## [G1370] a hint in the strangers' turn (`RcRec.turns`)
    askedAt: AuthorityAt ## when its decisions were asked for
    gen, invalidations: uint64 ## the binding and invalidations it was judged under
    validUntil: Opt[uint64] ## the earliest end of the decisions it was judged by
    stale: bool ## a pending hint holds subjects judged under other conditions

  RcRec = ref object
    ## [G178, 5-7b] The Runtime thread's record of one Runtime Control subscription.
    sub: pointer
      ## its `rcevents.RcSub`, with the reference this record holds; nil if `remote`
    id: uint64
    attempt: string ## the binding or remote connection token it was made through
    subscriber: string
    event: RcEvent
    remote: bool ## [5-7b; G413 lifted] remote forwarded RC subscription
    remoteDraining: bool ## [5-7b] waiting on async re-evaluation for remote delivery
    active: bool
    queue: Deque[RcEntry] ## judged and admitted, in committed order
    unjudged: Deque[RcEntry] ## waiting for their decisions, in committed order
    judging: bool ## the head of `unjudged` waits for an evaluation
    hints: array[InvKind, RcEntry] ## the pending hint per collection, while queued
    held: array[InvKind, RcEntry]
      ## [G1370] per collection the one hint that is not judged yet: for what
      ## strangers did since their last turn, or since the authority refused
      ## the list method
    turns: array[InvKind, Opt[int64]]
      ## [G1370] when strangers' changes have their next turn (`monoNow`)
    inTurn: array[InvKind, bool] ## a hint of such a turn waits for its decisions
    refused: array[InvKind, Opt[AuthorityAt]]
      ## [G1370] the authority as it was when it denied the list method
    failed: array[InvKind, int]
      ## [G1370] evaluations of the list method in a row that gave no decision
    scheduled: bool ## waiting for a worker slot, or being drained
    running: bool ## a drain of it is dispatched
    served: int ## the entries this drain has served
    gone: bool ## unsubscribed or its binding ended: freed once no drain holds it

  AsyncRec = ref object
    ## One submitted asynchronous call, from submission until nothing of it
    ## runs any more; it holds one reference to the call.
    call: pointer
    rc: bool
    consumer: string
    attempt: string
    route: string
    deadline: Opt[MonoTime]
    ticket: ptr CallTicket ## once admitted into a provider
    provider: string ## the provider instance it was admitted into
    deferred: pointer ## the deferred invocation, until it is idle
    cancelled: bool ## its invocation was marked cancelled
    terminal: bool ## the Runtime thread knows its terminal outcome
    executing: bool ## a call worker has it
    order: int ## [I88] its place among dispatched calls
    completing: bool ## its completion job is dispatched
    session: bool
      ## [I90] a served invocation of a transported route: its outcome is a
      ## Response on `conn`, never a completion callback
    system: bool
      ## [G492] a served invocation on a system-service session: it runs on
      ## the binding's own worker, never refused for the shared pool
    conn: uint64
    requestId: uint64
    linkTag: uint64
      ## [I90] a call through a transported handle: its tag on the link, once
      ## sent

  OpCtx = ref object
    ## [IMPL] One request while its handler obtains its decisions (I85). A
    ## handler obtains every decision before its first mutation; when one
    ## needs an evaluation the request is parked and its handler runs again
    ## once the evaluations answer, finding the decisions made so far here.
    ## Whoever makes one the running operation again drops first what does not hold
    ## any more (`dropStale`, G1434): `decide` itself does not look.
    q: Request
    decided: Table[string, AuthzAnswer]
    reserved: Table[string, string]
      ## by provider: the route ids `establish_route` allocated (l.3067)
    passes: int
    waited: Table[string, int]
      ## by route: the re-authorization it waited for (`routeAuthorized`)
    came: uint64 ## [G1520] its place among all requests, by arrival

  Then = proc(answers: seq[AuthzAnswer]) {.closure, gcsafe, raises: [].}
  Abort = proc() {.closure, gcsafe, raises: [].}

  Pending = ref object
    ## Decisions some evaluations are still to give (`decideDetached`).
    id: int
    reqs: seq[AuthzRequest]
    answers: seq[AuthzAnswer]
    filled: seq[bool]
    remaining: int
    rounds: int ## [G1434] how often some answers were asked for again
    whole: bool
      ## [G1477] a start's: if one answer does not hold, its asker asks for all of them
      ## again, by the definition of the host group as it is then (`askAgain`)
    deadline: MonoTime ## [IMPL] the evaluation deadline
    then: Then
    abort: Abort ## shutdown: the operation is answered NOT_READY
    done: bool

  Eval = ref object ## One `evaluate` on the evaluation lane.
    id: int
    gen: uint64 ## the binding generation it was dispatched under
    pending: Pending
    index: int
    bytes: seq[byte] ## the encoded `evaluate_request`
    authority: Inst ## the instance whose in-flight count it holds
    ticket: ptr CallTicket
    seqAt: uint64 ## the invalidation sequence at dispatch
    retries: int
    cacheable: bool
    abandoned: bool ## its answer was given without it
    renewal: bool ## on the renewal lane
    open: bool ## for an Open Admission consumer (`openEvalBusy`)

  WaitingEval = object
    ## An evaluation for an Open Admission consumer that is not begun: there is
    ## no `Eval` for it yet, and nothing holds the authority for it.
    pending: Pending
    index: int
    bytes: seq[byte]
    cacheable: bool
    retries: int

  MemberAnswer = object
    ## [AMEND RUNTIME §5.3; G1477] What the authority said of a present member of a host
    ## group when a module asked to join that only the changed definition admits.
    inst: Inst
    token: string ## the member's attempt or realization that was asked about
    allowed: bool ## a fresh allow that covers the group; else no answer came
    answer: AuthzAnswer

  PendingExec = ref object
    ## [SPEC RUNTIME §3.6 step 3; plan §2.9] An accepted start or recovery
    ## waiting for its Package Manager handoff or execution decision; the
    ## instance stays as it was.
    waiters: seq[Waiter]
    joined: seq[OpCtx] ## later starts that join while it can still succeed
    cancelled: bool
    settingsRevision: uint64
      ## [I93] the settings revision its request carries: a replacement saved
      ## meanwhile makes the answer stale
    handoffId: uint64
      ## [5-8 D2] active `requestHandoff` handle while waiting for fresh handoff; 0: none
    hostGroup: string
      ## [AMEND RUNTIME §5.3] target host group name if this pending start aims
      ## at a host group; empty for solo/direct
    groupDefRev: uint64
      ## [AMEND RUNTIME §5.3; C3-C2] registry revision when `aaExecute` was built
    groupDefSnapshot: HostGroupDef
      ## [AMEND RUNTIME §5.3] definition snapshot from `decideExec`
    allowSoloFallback: bool
      ## [AMEND RUNTIME §5.3; C3-C3] copied from `groupDefSnapshot.allowSoloFallback`
    soloFallbackTried: bool
      ## [C3-C3] true once one solo `aaExecute` re-evaluation was issued after `azDeny`
    reqBytes: seq[byte]
      ## [C3-C3] encoded `evaluate_request` bytes of the group-hosted `aaExecute`
      ## for exact `fitsSoloExecution` verification on narrowed `Allow`
    present: seq[MemberAnswer]
      ## [G1477] the group's present members, asked together with this start
    askedAt: tuple[gen, invalidations: uint64]
      ## [G1477] the authority when they were asked
    decidedAgain: int ## [G1477] `Attempt.decidedAgain`, and rounds that went stale

  HandoffVerified = proc(verdict: HandoffVerdict) {.closure, gcsafe, raises: [].}

  PendingCreate = ref object
    ## [5-8 D1(a2)/(b)] A `create_module` request waiting for a fresh PM handoff,
    ## then for its verification (G730).
    id: uint64 ## its key in `pendingCreates`: the handoff request's handle
    handoffId: uint64 ## the same while that request is active, else 0
    q: Request
    joined: seq[ReplyChannel] ## duplicate-key requests waiting on the same handoff
    consumerId: string
    module: string
    requestKey: string
    pin: PackagePin
    persistentState: bool
    placement: string
    cancelled: bool
    upgrade: seq[UpgradeRequest]
      ## [G1505] not a `create_module`: the host moves this retired instance's state into
      ## the new one. No consumer and no request key

  LoaderCallKind = enum
    lcCapabilities ## the binding check's `list_capabilities`
    lcRealize
    lcRelease
    lcApply
    lcStatus
      ## [plan §2.9] `get_status` after a `realize` (`attempt`) or a `release`
      ## (`realization`) whose invocation failed
    lcConfirm
      ## [plan §2.12] for the protected mechanism's confirmation: a release
      ## (`realization`), or `get_status` when the id was never learnt

  LoaderCall = object ## What one Module Loader call in flight is for.
    kind: LoaderCallKind
    inst: Inst ## the instance it acts on (not lcCapabilities)
    attempt: Attempt ## lcRealize, and lcStatus after a `realize`
    realization: string ## lcStatus after a `release`, lcConfirm
    ticket: ptr CallTicket
    host: Host
      ## [G360] lcRealize of a hosted attempt: the call's own reference to
      ## the attempt's Module Host, which the Loader spawns, given back at the
      ## reply, so a host resolved while the call is out stays valid for it
    force: bool ## [AMEND LOADER §9; C3-C5] lcRelease: true when sent with `force: true`

  LoaderLink = object
    ## [SPEC RUNTIME l.1554-1583; plan §2.6, §2.10] The Module Loader instance
    ## and the Runtime's system-service binding to it.
    inst: Inst ## the instance `LoaderInstanceId`, established at open
    bound: bool ## [SPEC RUNTIME l.1570] the binding is valid
    token: string ## the realization the binding checked
    capabilities: Capabilities
    checking: bool ## the binding's `list_capabilities` is out
    checked: string ## the realization that call checks
    deadline: MonoTime
      ## [IMPL-DECISION G61, amended 2026-11-14] the Loader's startup
      ## deadline: its attempt's, and its binding checks' while the open waits
    wired: pointer ## the key of the Loader's protected wiring; nil when none
    configure: ReplyChannel
      ## the open, answered once the Loader is bound or cannot start
    cannotStart: Opt[string] ## why the open fails, once known
    cannotStartCode: ErrorCode
      ## [SPEC RUNTIME l.3939, l.3955] its code: TIMEOUT for the Loader's
      ## startup deadline, MODULE_ERROR otherwise
    calls: Table[int, LoaderCall] ## by job id
    issued: HashSet[string] ## [plan §2.8] every realization id this Loader gave
    lost: bool
      ## [SPEC RUNTIME l.3675-3689; plan §2.11 (G246, RT-05 interim)] its
      ## record is `error`: it reported its failure or gave an invalid
      ## response. Never undone in this process.
    termination: seq[string]
      ## [IMPL-DECISION G249] the instances whose cleanup needs the host
      ## process to end; empty unless the Loader was lost owning them
    when defined(lcnTestHooks):
      confirm: ReplyChannel ## [plan §2.12] `confirmTerminationForTests`, waiting
      confirmSent: bool ## its releases were sent
      confirming: int ## its releases in flight

  PubWait = ref object
    ## [I90; plan §2.7, E2] One invocation-scoped publication on a session,
    ## from its admission until its publisher has the verdict.
    conn: ConnId
    route: string
    done: bool ## the verdict came (`evPublishResult`, or the session closed)
    failure: Opt[InvocationFailure] ## the verdict; none: committed
    reply: ReplyChannel ## the publisher, once it waits

  OpenAdmission = ref object
    ## [SPEC RUNTIME §9.3.9; CA §3.6, §8; PLAN-C1..C4] One live Open Admission
    ## Control association on the target Runtime.
    token: string ## RemoteConn token ("remote-N")
    controlRun: uint64 ## Control listener process/inproc run id
    controlConnId: uint64 ## Control connection id within `controlRun`
    admissionId: array[32, byte] ## unpredictable CSPRNG 32-byte admission_id
    consumer: string ## `admissionConsumerId(runtimeId, admissionId)`
    receivingListener: seq[byte] ## listener key that accepted the Control conn
    exportListener: seq[byte] ## invocation listener key (`export.listener`)
    exportBytes: seq[byte] ## canonical deterministic-CBOR `export_reference`
    exportRec: LogosNSRuntimeExportReference
    provider: string ## admitted `export.provider`
    providerInstance: string ## owning local module instance id
    decisionId: string
    authorityGen: uint64 ## CA binding generation under which admission was granted
    validUntilWallMs: uint64 ## the CA `valid_until` of the decision in force
    monoDeadline: int64 ## its end by the monotonic clock, which nobody sets back
    refreshMono: int64
      ## [SPEC CA §8 l.1026; G1489] monotonic ns: when a fresh decision is asked for;
      ## `high(int64)`: not any more, the end is near
    refreshTry: int ## the refresh whose answer counts
    refreshing: bool ## it is out, and blocks nothing (`reauth` does)
    refreshWaits: bool ## it is due, and the limits have no room (`openRefreshAgain`)
    lastUsed: int64
      ## [IMPL; G1356] monotonic ns: its last Runtime Control request, or traffic on a
      ## session of one of its routes (`used`)
    reauth: RouteReauth
    reauthTry: int
    closed: bool

  RemoteConn = ref object
    ## [SPEC RUNTIME l.1691-1697; G413] One admitted remote Runtime Control
    ## connection: bound to one forwarded consumer (or Open Admission consumer),
    ## whose stand-in `inst` is the caller of every Runtime Control invocation on it.
    inst: Inst
    key: seq[byte] ## the listener's address bytes
    openAdmission: OpenAdmission ## nil for Mutual Runtime Enrollment
    closed: bool
      ## its listener was disabled or stopped serving Runtime Control: the
      ## connection is being closed, and a call still on it is NOT_READY

  SrcWaiterKind = enum
    swLinkCall
    swLinkAsync
    swOp

  SrcWaiter = object
    kind: SrcWaiterKind
    waitedTry: int
    req: Request
    asyncRec: AsyncRec
    asyncCall: ptr AsyncCall
    op: OpCtx

  State = ref object
    shared: ptr Shared
    cfg: EngineConfig
    realizer: Realizer
    authorizer: Authorizer
    instances: OrderedTable[string, Inst]
    places: uint64 ## [G1435] the latest `Inst.place`
    arrivals: uint64 ## [G1520] the latest `OpCtx.came`
    attempts: Table[int, Attempt] ## by job id (bind and init jobs)
    teardowns: Table[int, Inst] ## by job id (destroy jobs)
    applies: Table[int, Inst] ## [I87] by job id (apply jobs)
    nextJob: int
    busy: int ## jobs dispatched and not yet answered
    jobClock: MonoTime
      ## [I88] the last time a lifecycle job finished, a worker was spawned or
      ## the queue stopped being empty
    serial: uint64
    changes: seq[StateChange]
    prefix: string
    created: int
    shuttingDown: bool
    shutdownDeadline: MonoTime
    shutdownWaiters: seq[ReplyChannel]
    shutdownDone: bool
    shutdownResult: Opt[EngineError] ## [G60] set when shutdown completes
    completedShutdown: bool
      ## [IMPL-DECISION G357] shutdown completed in this run: every snapshot
      ## written from then on carries the completed-shutdown record. False
      ## at open, whatever the snapshot read says, so the first write drops it.
    bootstrapped: bool ## a bootstrap was requested
    bootstrapReply: ReplyChannel ## the bootstrap waiting for its outcome
    bootChan: Channel[Reply]
      ## [SPEC RUNTIME l.3939-3940, l.3955; P5 §0.4 item 4] the answer the
      ## bootstrap's own start or recovery of orchestration got, on the
      ## Runtime thread only (open while `bootOpen`)
    bootOpen: bool
    bootAnswer: Opt[Reply] ## what `bootChan` delivered
    bootAttempted: bool ## an attempt of orchestration was accepted in this run
    bootCause: Opt[FailureKind]
      ## the l.3613 cause that refused that request in this run, if any
    orchestrator: Inst ## the orchestration instance, once bootstrapped
    done: bool ## `close` asked the Runtime thread to leave
    runtimeId: string
    ctx: SchemaContext ## the pinned context, for the well-known methods
    routes: OrderedTable[string, Route]
      ## every route not yet compacted away, in creation order [IMPL]
    srcRoutes: Table[(string, string), Route]
      ## [G416] source-side remote routes keyed by (consumer, routeId); kept
      ## out of `routes` so `list_routes` and local compaction never see them
    ended: Kept ## per consumer: its droppable route records, oldest first
    endedOpen: Deque[string]
      ## the same of all Open Admissions that ended, together: at most
      ## `openEndedRoutesKept`
    dropped: int ## dropped records still in `routes`
    keys: RequestKeys
    routeCount: int
    providerCount: int
    asyncCalls: Table[pointer, AsyncRec] ## by call
    callBusy: int ## call jobs dispatched and not yet answered
    callClock: MonoTime ## [I88] the same for the call pool
    callOrder: int ## [I88] calls dispatched so far
    callTakenSeen: int ## [G242 revised] `Shared.callTaken` when last read
    callMoved: MonoTime
      ## [G242 revised] the last time a call worker was seen to take a job, or
      ## one finished
    when defined(lcnTestHooks):
      takeSeenAt: int64
        ## [G242 revised] `Shared.takeAtForTests` when the Runtime last saw
        ## `callTaken` move
    liveAttempts: HashSet[string]
      ## attempt tokens whose bindings are valid: from acceptance until the
      ## context they made is destroyed, or their outcome is final
    diagnostics: Deque[Diagnostic]
    openDiagnostics: Deque[Diagnostic]
      ## [IMPL; G1357] those about consumers without an enrollment, who cause them at
      ## will: they drop one another only
    openLog: OpenLog ## which of them are lines of their own, and the count
    diagnosed: uint64
      ## [I95 amended 2026-11-16] diagnostics recorded since start, of both kinds
    store: Store ## [IMPL] the persistent state; in memory without `storeDir`
    epoch: uint64 ## the revision epoch of this start (I82)
    budget: uint64 ## `revisionBudget`
    storeFailed: bool ## the last write failed: changes are held back
    held: seq[Inst]
      ## [G1397] those with a change held back, in the order of each one's last
    waiting: seq[WaitingChange]
      ## [G1397] the changes that the next shared write covers, as committed
    storedAs: Opt[StoredInstance]
      ## [G1431] what the write that runs takes for this instance (`writeEarlier`)
    writeOwed: bool ## [G1397] a shared write is due: for `waiting`, or pruned locks
    writeOwedSince: MonoTime ## or since when the oldest message is put aside
    inPass: bool ## [G1431] the Runtime thread handles its messages (`runtimeLoop`)
    aside: seq[Aside] ## [G1431] the messages put aside in this pass, as they came
    together: bool ## [G1431] accepting changes are being gathered for one write
    outcomes: array[
      OutcomeTurn, seq[tuple[inst: Inst, accepts: Accepted, refused: Opt[EngineError]]]
    ] ## [G1431] of the accepting changes written or refused, not yet acted on
    asideGroups: HashSet[string]
      ## [G1431] the host groups that one of the gathered starts joins
    when defined(lcnTestHooks):
      stored: Table[string, StoredInstance] ## [G1431] as the last write left them
    shutdownWrites: int ## [G1397] state writes since the shutdown began
    shutdownWriteTime: Duration ## how long they took together
    nextStoreTry: MonoTime
    nextLockTry: MonoTime ## [G275] when the held restart locks are tried again
    tombstones: OrderedTable[string, Opt[string]]
      ## retired host-assigned instance ids, plus retired Runtime-assigned
      ## (`create_module`) ids that held a state assignment, with the state
      ## assignment each keeps reserved (RUNTIME l.3447, l.3452)
    leftLocks: Table[string, seq[string]]
      ## [G1430] by retired id: the restart locks, as basenames, of its Module Hosts
      ## that were not confirmed ended when it was retired
    kept: Table[string, RetiredFacts]
      ## [G1504] by retired id: what its state is, for one that `keepsState`
    retirements: uint64 ## [G1504] the last `retiredSeq` given
    purged: Table[string, uint64]
      ## [G1524] by retired id: when the host's offline purge removed its state, Unix
      ## seconds
    purgedNames: OrderedTable[string, uint64]
      ## [G1524] the same by state assignment, for one that no instance had
    saidMissing: HashSet[string]
      ## [G1427] the restart locks, as basenames, whose missing file a diagnostic of
      ## this run has named
    createKeys: seq[CreateKey] ## `create_module` key associations
    xfers: Table[string, XferRecord]
      ## [I96] the `xfer` records of live transfer targets: the sweep reads
      ## them, and a target whose directory is missing is not realized
    assignments: int ## state assignments `create_module` gave (`s-<prefix>-<n>`)
    clock: Clock ## [I85] decision validity
    timed: HashSet[string] ## ready routes with an `expires_at`
    tickets: TicketStore[RouteBinding]
      ## [SPEC TRANSPORT §8.1.1; I90] the live route tickets, in memory only
    sv: Served ## [G257; I90] the provider half of transported routes
    links: Table[uint64, Link]
      ## [I90] the caller half: one link per transported handle, by `ConnId`
    material: Table[string, Material]
      ## [I90; plan §2.4] by route: the latest live answer's unused material
    materializedTickets: HashSet[Digest]
      ## [SPEC RUNTIME §9.3.16] digests of same-Runtime tickets presented by
      ## direct `materialize_route` (`connectLink`), so `hello` marks those
      ## provider sessions `materialized = true` for in-place `renew_route`
    hostedMatPending: Table[string, int]
      ## [SPEC RUNTIME §9.3.16] pending hosted `materialize_route` local-transport
      ## connections per route, so `hello` marks them `materialized = true`
    linkSubs: Table[pointer, (ConnId, uint64)]
      ## [I90; plan §2.7] a transported subscription's `SubState`: its link and
      ## id, while the link holds it
    linkHandling: Table[pointer, string]
      ## [I90] a transported subscription whose handler was handed an Event and
      ## has not returned: the consumer instance it counts in (`rcHandlers`)
    pubWaits: Table[uint64, PubWait] ## [I90; E2] by `pubTag`
    causeDue: Deque[Link]
      ## [G1522] by `causeUntil`; one that has its cause has none, and goes at the next look
    cuts: seq[Link] ## [G1521] those with a `cutAt`
    nextPubTag: uint64
    sysTickets: TicketStore[SystemBinding]
      ## [SPEC TRANSPORT §8.1.2; G492; TRN-0331] the live system-service
      ## tickets, a store apart from `tickets`
    sysb: SysBinding ## [G492] the system-service binding, if any
    nextSysBinding: uint64
    nextHandoff: uint64
    sysNote: string ## the realization whose binding refusal was diagnosed
    sysRoot: Opt[Digest] ## the pinned Package Manager contract's root, once built
    sysConns: HashSet[ConnId] ## the engine's client connections to it
    runtimePins:
      Table[string, tuple[pin: PackagePin, persistentState: bool, placement: string]]
      ## [5-8 D1(b); G1139; D1-C1] protected runtime pins set by in-process host
      ## (`rqSetPackagePin`); affects only subsequent `create_module` calls (RUNTIME l.3490)
    verifying: Table[int, HandoffVerified]
      ## [G730] by job: handoffs the handoff worker is verifying
    pendingCreates: Table[uint64, PendingCreate]
      ## [5-8 D1(a2)/(b)] `create_module` calls parked on a PM handoff
    when defined(lcnTestHooks):
      connectFault: Opt[ConnectFailure]
        ## [plan §4.1] the next materialization fails with this cause
      spoilTicket: bool
        ## [plan §4.1] the next materialization's Hello carries a ticket the
        ## provider never issued
      endConnecting: bool
        ## [G1368] the next remote handle to connect finds its route's remote-use
        ## decision over
      holdHellos: bool
        ## [core-pm-stop] a Hello on any endpoint but a system one waits,
        ## unjudged, until the hold ends: a provider that never answers
      heldHellos: seq[IoEvent] ## [core-pm-stop] the Hellos waiting, in order
      boundOffForTests: bool
        ## [G1397] a write owed now comes at the end of its pass, however long that is
      erasureMissing: set[RouteMode]
        ## [4b-3b plan §2.6] path kinds to treat as without erasure
      remoteTicketLife: int64
        ## [5-7a-3] a remote ticket's lifetime in nanoseconds, below the
        ## store's 60 s; 0: the store's own
      sysRefuseHellos: bool ## [5-6a-2] every Hello on a system endpoint is refused
      sysConnectFault: Opt[ConnectFailure]
        ## [5-6a-2] the next Hello of the engine's client fails with this cause
      sysLastTicket: seq[byte] ## [5-6a-2] the last ticket the client was given
      sysSent: int ## [5-6a-2] the Requests the engine sent on the binding
      sysOutcomes: Table[uint64, (CallOutcome, int)]
        ## [5-6a-2] by handle: the outcome, and its place among those resumed
    caRoot: Opt[Digest] ## the pinned Capability Authority contract root
    profile: PermissionProfile
      ## [I93] the selected permission profile, this thread's copy; no name:
      ## none (G229)
    unsettled: HashSet[string]
      ## [I93] instances whose settlement was not written: held back,
      ## `pending`, until `nextSettleTry`
    nextSettleTry: MonoTime
    op: OpCtx ## the request being handled
    pendings: Table[int, Pending]
    nextPending: int
    evals: Table[int, Eval] ## by job id
    nextEval: int
    evalBusy: int ## ordinary-lane evaluations dispatched and not yet answered
    openEvalBusy: int
      ## of these, the ones for Open Admission consumers: at most
      ## `openEvalWorkers`
    openEvalQueue: Deque[WaitingEval] ## what else they need decided, at most `EvalQueue`
    renewBusy: int ## renewal-lane evaluations dispatched and not yet answered
    gen: uint64 ## [CAP-0344] the binding generation
    caInst: Inst ## the bound Capability Authority instance, if any
    boundToken: string ## the realization the binding checked
    everBound: bool ## a binding existed: the derived rules are recovery rules
    bindNote: string ## the realization whose binding refusal was diagnosed
    cache: DecisionCache
    groupRegistry: SharedGroupRegistry
      ## [AMEND LOADER §6.1, RUNTIME §5.3; D32] shared versioned host-group
      ## definitions visible to both Runtime and Module Loader
    liveGroupCreationDefs: Table[uint, HostGroupDef]
      ## [AMEND RUNTIME §5.3; G1477] keyed by `cast[uint](GroupHost)`: the definition
      ## that each live GroupHost was created with, or the one under which it last took a
      ## module that the former one did not admit. Every member of the host has an
      ## authorization evaluated at this definition's revision or later.
    hostGroupEventHook: HostGroupEventHook
      ## [IMPL-DECISION G1248] non-blocking in-process host-group lifecycle hook
    hostGroupEventData: pointer
    notifiedGroupEnds: HashSet[uint64]
      ## [IMPL-DECISION G1248] `GroupHost` generations already delivered to
      ## `hostGroupEventHook` as `hgeHostEnded` (at most once per generation)
    policyRevision: uint64 ## of the last `policy_changed` processed
    invalidations: uint64 ## processed invalidations, in order
    revokedGrants: seq[(uint64, string)]
      ## (invalidation, grant) for the revocations and expiries processed while
      ## an evaluation was outstanding (CAP-0343)
    signersEnded: uint64
      ## the last invalidation that ended the trust in an instance's signer
    reauthQueue: Deque[string] ## routes waiting for a re-authorization slot
    reauthBusy: int ## route re-authorizations being evaluated
    reauthWaiters: Table[string, seq[OpCtx]]
      ## by route: operations parked on its re-authorization
    srcReauthQueue: Deque[(string, string)]
      ## [RUNTIME §9.3.8; CORE3B-F2] materialized remote routes queued for re-auth
    srcReauthWaiters: Table[(string, string), seq[SrcWaiter]]
      ## by (consumer, routeId): operations parked on remote_use_scope re-auth
    srcAuthSeq: uint64
      ## the authority changes `remotesrc` was told of: a `remote_use_scope`
      ## decision of another `Request.authSeq` is not of the present authority
    trusted: Opt[tuple[enrolled, open: HashSet[string]]]
      ## the Runtimes trusted since the last live trust change; none before one
    srcTimed: HashSet[(string, string)]
      ## ready source-side remote routes with a `remote_use_scope` validity end
    srcProactive: HashSet[(string, string)]
      ## source-side remote routes with a proactive pre-expiry renewal in flight
    limits: EngineLimits ## [I86] `cfg.limits` with the defaults filled in
    snapshots: Snapshots ## [I86] the list snapshots (`inventory.nim`)
    endRegs: CountTable[string]
      ## [I86] per consumer instance: its `observe_end` registrations
    endRegsTotal: int
    stepCommitted: HashSet[string]
      ## [IMPL-DECISION G227] the instances committed during the current step
    rcSubs: OrderedTable[pointer, RcRec]
      ## [G178] every local Runtime Control subscription held, by its shared state
    remoteRcSubs: Table[(string, uint64), RcRec]
      ## [5-7b; G413 lifted] remote forwarded RC subscriptions by (connToken, subId)
    facades: OrderedTable[string, Facade]
      ## [5-7b; B4] remote-module facade provider records, strictly separate from
      ## `instances` and `store.nim`
    retiredFacades: HashSet[string]
      ## [SPEC RUNTIME §9.3.9 l.2953; RDC-F5] tombstones of removed facade
      ## provider ids so neither `create_module` nor a later `runtimeAddFacade`
      ## can reassign them to an unrelated record
    acceptedPackageTrust: Opt[TrustInput]
      ## [SPEC PM §4.1; RDC-F3] latest accepted package trust input pushed by
      ## `runtimeInvalidatePackageTrust`, checked on late-resolving handoffs
    facadeFreshnessMs: uint32
      ## [5-7b; RUN-1061] freshness window for reflected facade state
    maxContinuationHops: uint8
      ## [5-7b; RUN-0562] max continuation hops followed for local consumers
    rcByEvent: array[RcEvent, seq[RcRec]] ## [G178] the active ones, in creation order
    rcReady: Deque[RcRec]
      ## [G178] subscriptions with entries, waiting for a worker slot of their
      ## subscriber
    rcRunning: CountTable[string] ## [G178] per subscriber: its drains dispatched
    rcBusy: int ## [G178] event-worker jobs dispatched and not yet ended
    reports: Table[int, (string, pointer)]
      ## [G225] subscription-end reports dispatched and not ended, by number:
      ## the instance each counts in (`rcHandlers`) and the route handle it
      ## holds a reference to (nil for a direct binding's; a hosted binding's
      ## ends go to its host with no job, `endRc`)
    rcHints: array[InvKind, RcBlob] ## [G178] the hint values, encoded once
    heldHints: int ## [G1370] the `RcRec.held` there are
    heldDue: Opt[int64] ## when the first of them has its turn (`monoNow`)
    heldAt: AuthorityAt ## the authority when they were last looked at
    grantsIssued: uint64
      ## [G1370] grants issued under any binding: they end no decision
      ## (CAP-0171), but one may allow what was denied
    side: SideTable ## [D14; C-10] the private handoffs to and from the Loader
    ldr: LoaderLink ## [I89] the Module Loader and its binding
    remote: RemoteRecords ## [G412] the remote listener and export records
    remoteAvailable: bool
      ## [G298, G412] a listener can be enabled: remote transport is
      ## configured (`RemoteDriver.start`)
    remoteConns: Table[string, RemoteConn]
      ## [G413] the admitted remote Runtime Control connections, by token
    remoteNext: uint64 ## [G413] the last token number given
    remoteSessions: Table[string, RemoteSession]
      ## [G414] the remote provider sessions, by token ("rs-N"), from their
      ## ticket's redemption until their connection or leg ends
    openAdmissionDisabled: bool
      ## [SPEC RUNTIME §9.3.9] Runtime-wide Open Admission switch (false = enabled)
    openAdmissions: Table[string, OpenAdmission]
      ## [SPEC RUNTIME §9.3.9] live Open Admission Control associations by token
    openAdmissionIds: HashSet[array[32, byte]]
      ## live 32-byte CSPRNG `admission_id` values for collision prevention
    openEvalsInFlightTotal: int
    openEvalsInFlightPerListener: Table[seq[byte], int]
    openEvalTimestampsTotal: Deque[int64]
    openEvalTimestampsPerListener: Table[seq[byte], Deque[int64]]
    openReauthWaiters: Table[string, seq[OpCtx]]
    openReauthQueue: Deque[tuple[token, route: string]]
      ## the admissions and, with `route`, their routes that wait to be evaluated
      ## again (`raQueued`)
    openReauthBusy: int
      ## those being evaluated again; the next of the queue begins under
      ## `openMaxReevals`
    openReauthPumping: bool ## `pumpOpenReauth` runs: an answer came at once
    openRefreshQueue: Deque[WaitingEval]
      ## [G1490] the refreshes of live admissions that wait for a worker: before
      ## `openEvalQueue`, and no more than may be out at once
    openRefreshAgain: int64
      ## when the rate has room again for a refresh that waits (`refreshWaits`)
    openRefreshPumping: bool ## `pumpRefreshes` runs: an answer came at once
    openShortNoted: bool ## a short validity of admissions was diagnosed

const
  MaxPasses = 8 ## [IMPL] handler passes per operation; more is an evaluation failure
  MaxInterfaceNotes = 8 ## [IMPL; G1425] lines `noteInterface` writes for an instance
  ReauthBatch = 64
    ## [IMPL; S8b-2 interim] route re-authorizations evaluated at once after
    ## a notice, the rest queued, so they never fill the ordinary lane's queue
  NotPersisted = "the execution state could not be persisted"
  ConfigNotPersisted = "the configuration state could not be persisted"
  SettingsNotPersisted = "the permission settings could not be persisted"
  SettingsRetry = initDuration(seconds = 1)
    ## [IMPL; I93] a settings status change whose write failed is tried again
    ## after this long, held back meanwhile
  StoreRetry = initDuration(seconds = 1)
  SharedWriteBound = initDuration(milliseconds = 100)
    ## [IMPL; G1397] how long a change may wait for the write it shares while the
    ## Runtime thread still has messages to handle
  RevisionMask = 0xFFFF_FFFF'u64

when defined(lcnTestHooks):
  const HoldLimitForTests = initDuration(minutes = 1)
    ## How long a test hook holds the Runtime thread at most, and so how much longer
    ## a write owed meanwhile may wait (G1397).

func hosted(x: Inst): bool =
  ## [R28; 4b-4 plan §2.15] The instance's strategy and placement, read from
  ## its accepted record: a Module Host realizes it.
  x.record.strategy == stHostedDynamic

func hostIn(s: ptr AttemptServices): Host =
  if s.isNil:
    nil
  else:
    cast[Host](s.host)

func hostOf(x: Inst): Host =
  ## [plan §2.9] The Module Host of `x`'s realization, or of its attempt.
  result = hostIn(x.services)
  if result.isNil and x.attempt != nil:
    result = hostIn(x.attempt.services)

proc endHost(x: Inst, reason: string) =
  ## [SPEC RUNTIME l.633, l.3699; G269; AMEND RUNTIME §10.2; C3-C4] The
  ## Runtime's protected supervision ends `x`'s Module Host; the classification
  ## already recorded stays [R7 (d)]. For a host-group member, terminates the
  ## shared GroupHost with `x`'s host as `offender` (`byRuntime = true` only for
  ## `x`; peer bystanders receive `endedBecauseOfPeer = true`).
  let h = x.hostOf
  if h != nil:
    let g = h.hostGroup
    if g != nil:
      g.terminateGroup(reason, offender = h, byRuntime = true)
    else:
      h.terminate(reason, byRuntime = true)

const PrevHost = "a Module Host of the previous run may still be running"

proc workerLoop(s: ptr Shared) =
  while true:
    var job: Job
    try:
      job = s.jobs.recv()
    except Exception:
      return
    case job.kind
    of jkQuit:
      return
    of jkBind:
      s.post(Msg(kind: mkBound, job: job.id, bound: runBind(job.spec)))
    of jkInit:
      let (res, ctx) = initModule(job.init, job.input)
      s.post(Msg(kind: mkInitialized, job: job.id, res: res, context: ctx))
    of jkDestroy:
      job.destroy(job.context)
      s.post(Msg(kind: mkDestroyed, job: job.id))
    of jkObserveEnd:
      # [DECISIONS G466] Under test hooks the first to each callback is on a
      # new thread.
      firstOnFreshThread(
        endKeyForTests(job.handle), runEnd, job.handle, markRuntimeThread
      )
      s.post(Msg(kind: mkJobDone, job: job.id))
    of jkComplete:
      firstOnFreshThread(
        completeKeyForTests(job.call), runComplete, job.call, markRuntimeThread
      )
      s.post(Msg(kind: mkCompleted, job: job.id, target: job.call))
    of jkRequestCancel:
      runRequestCancel(job.deferred)
      s.post(Msg(kind: mkJobDone, job: job.id))
    of jkApply:
      # [SPEC LOADER §8; INTERFACE §2.6] The one hook call; provider calls
      # keep running on the call workers (IFC-0270).
      let res = job.apply(job.applyContext, job.applyData, csize_t(job.applyLen))
      s.post(Msg(kind: mkApplied, job: job.id, res: res))
    of jkLoader:
      # [SPEC RUNTIME l.1568-1583; plan §2.6, §2.8] One Loader method with a
      # SYSTEM_SERVICE context; the response is read and checked here.
      let j = job.loader
      if s.loaderLost.load(moAcquire) and not j.confirming:
        # [SPEC RUNTIME l.1573; plan §2.11 step 1] The binding is invalid: a
        # queued call is answered without reaching the Loader.
        let failure = InvocationFailure(
          code: ecModule, message: Opt.some("the Module Loader has failed")
        )
        s.post(
          Msg(
            kind: mkLoaderReply,
            job: job.id,
            loaderReply: LoaderReply(kind: lrFailed, invocation: failure),
          )
        )
        continue
      var fail, lose, garble, stall = false
      when defined(lcnTestHooks):
        # [D27 revised; plan §2.12] The faults a test selected for this method.
        let f = s.faults.takeFaults(j.meth)
        fail = j.meth in f.failInvocation
        lose = j.meth in f.loseReply
        garble = j.meth in f.garble
        stall = j.meth in f.stall
        if j.meth in f.hold:
          s.faults.stallHere()
      const injected =
        InvocationFailure(code: ecModule, message: Opt.some("an injected failure"))
      var res =
        if fail:
          Result[seq[byte], InvocationFailure].err(injected)
        else:
          systemCall(
            s,
            j.dispatch,
            j.free,
            j.context,
            j.access,
            j.ticket,
            j.runtimeId,
            $j.meth,
            j.request,
          )
      if lose:
        res = Result[seq[byte], InvocationFailure].err(injected)
      elif garble and res.isOk:
        res = Result[seq[byte], InvocationFailure].ok(@[0xff'u8])
      when defined(lcnTestHooks):
        if stall:
          s.faults.stallHere()
      let reply = readReply(j.meth, j.instance, j.realization, res)
      s.post(Msg(kind: mkLoaderReply, job: job.id, loaderReply: reply))
      when defined(lcnTestHooks):
        if j.meth == lmRelease:
          s.releasesForTests += 1

proc workerMain(s: ptr Shared) {.thread.} =
  markRuntimeThread()
  workerLoop(s)
  releasePerThread() # after the loop's locals are gone

proc activation(s: ptr Shared, job: CallJob) =
  ## [plan §2.7, Rev R7] Call worker: a Subscribe a session received is
  ## decided on the Runtime thread (`servedActivate`), which records it on the
  ## session before it answers; only then is its SubscriptionResult sent, so a
  ## publication that follows the caller's LOGOS_OK finds it.
  let r =
    s.call(Request(kind: rqActivate, conn: job.conn, subId: job.subId, bare: job.event))
  var f = Opt.none(InvocationFailure)
  if r.error.isSome:
    f = Opt.some(failureOf(r.error.get))
  discard s.tport.submit(
    IoCommand(
      conn: job.conn,
      kind: IoCommandKind.cmdSubscriptionResult,
      subId: job.subId,
      subFailure: f,
    )
  )

when defined(lcnTestHooks):
  type OpenKept* = object
    ## What the Runtime holds for Open Admission consumers (`openKeptForTests`).
    admissions*: int ## live ones
    connections*: int ## their Runtime Control connections
    sessions*: int ## remote provider sessions, of enrolled Runtimes too
    waiters*: int ## operations waiting for an admission's evaluation
    answers*: int ## replay answers
    live*: int ## routes that have not ended
    records*: int ## route records, ended and dropped ones included
    ended*: int ## ended records kept
    tickets*: int ## unused route tickets
    decisions*: int ## cached decisions
    names*: int ## methods and events of contracts that ended routes still hold

  func asText(k: OpenKept): string =
    for n in k.fields:
      result.add($n & " ")

  func toOpenKept(s: string): OpenKept =
    let parts = s.splitWhitespace
    var i = 0
    for n in result.fields:
      n =
        try:
          parseInt(parts[i])
        except ValueError:
          -1
      inc i

  proc noteTakeForTests(s: ptr Shared) =
    ## [G242 revised] The take's time, kept if it is the latest: workers race.
    let t = getMonoTime().ticks
    var seen = s.takeAtForTests.load
    while seen < t and not s.takeAtForTests.compareExchangeWeak(seen, t):
      discard

proc callWorkerLoop(s: ptr Shared) =
  while true:
    var job: CallJob
    try:
      job = s.calls.recv()
    except Exception:
      return
    if job.kind == cjQuit:
      return
    # [G242 revised] Inside a job from here until its completion message is
    # sent, a refused call it only discards included.
    s.callInJob += 1
    s.callTaken += 1
    when defined(lcnTestHooks):
      s.noteTakeForTests()
    case job.kind
    of cjQuit:
      discard
    of cjRun:
      runCall(job.call)
      s.post(Msg(kind: mkCallJobDone, target: job.call))
    of cjActivate:
      activation(s, job)
      s.post(Msg(kind: mkCallJobDone, target: nil))
    s.callInJob -= 1

when defined(lcnTestHooks):
  var
    lateCallWorker: Atomic[int] ## its index + 1; 0: none
    lateCallWorkerMs: Atomic[int]
    lateCallWorkerArmed: Atomic[bool]

  proc setLateCallWorkerForTests*(index, ms: int) =
    ## [G242 revised] The call worker spawned as the `index`-th one, counted
    ## from 0, waits `ms` before it takes its first job, as one a loaded host
    ## starts late, or with a negative `ms` until this is called again; a
    ## negative `index` turns it off. The next call worker to start after that
    ## spawn waits.
    lateCallWorkerMs.store(ms)
    lateCallWorker.store(max(index + 1, 0))

  proc refusedCallsForTests*(e: Engine): seq[tuple[at, take: int64]] =
    ## [G242 revised] Each queued call refused so far, from either bound (the
    ## first eight): when, and the latest call worker's take the Runtime had
    ## seen then, in `MonoTime` ticks (ns). The take may be earlier than the
    ## last one the Runtime saw, never later.
    let n = min(e.refusalsForTests.load, e.refusedAtForTests.len)
    for i in 0 ..< n:
      result.add((e.refusedAtForTests[i].load, e.refusedTakeForTests[i].load))

  proc armLateCallWorker(s: ptr Shared) =
    if lateCallWorker.load == s.callSpawned + 1:
      lateCallWorkerArmed.store(true)

proc callWorkerMain(s: ptr Shared) {.thread.} =
  markRuntimeThread()
  when defined(lcnTestHooks):
    if lateCallWorkerArmed.exchange(false):
      let ms = lateCallWorkerMs.load
      if ms >= 0:
        sleep(ms)
      else:
        while lateCallWorkerMs.load < 0:
          sleep(1)
  callWorkerLoop(s)
  releasePerThread()

proc dispatch(st: State, job: sink Job) =
  inc st.busy
  let s = st.shared
  if st.busy > s.spawned and s.spawned < MaxWorkers:
    try:
      createThread(s.workers[s.spawned], workerMain, s)
      inc s.spawned
    except ResourceExhaustedError:
      discard # the job waits for a busy worker
  if st.busy == s.spawned + 1:
    st.jobClock = getMonoTime() # [I88] the queue was empty until now
  try:
    s.jobs.send(job)
  except Exception:
    discard

proc nextJobId(st: State): int =
  inc st.nextJob
  st.nextJob

proc sendCallJob(st: State, job: sink CallJob) =
  ## A call worker for one job; spawned on demand.
  inc st.callBusy
  let s = st.shared
  if st.callBusy > s.callSpawned and s.callSpawned < MaxCallWorkers:
    try:
      when defined(lcnTestHooks):
        armLateCallWorker(s)
      createThread(s.callWorkers[s.callSpawned], callWorkerMain, s)
      inc s.callSpawned
    except ResourceExhaustedError:
      discard # the job waits for a busy call worker
  if st.callBusy == s.callSpawned + 1:
    st.callClock = getMonoTime() # [I88] the queue was empty until now
    st.callMoved = st.callClock
  try:
    s.calls.send(job)
  except Exception:
    discard

proc dispatchCall(st: State, a: AsyncRec) =
  ## A call worker for one submitted call.
  inc st.callOrder
  a.order = st.callOrder
  a.executing = true
  st.sendCallJob(CallJob(kind: cjRun, call: a.call))

proc overflow(st: State, calls: bool) =
  ## [IMPL; I88, deviation 5] One more worker beyond the pool's first 64.
  let s = st.shared
  try:
    if calls:
      when defined(lcnTestHooks):
        armLateCallWorker(s)
      createThread(s.callWorkers[s.callSpawned], callWorkerMain, s)
      inc s.callSpawned
    else:
      createThread(s.workers[s.spawned], workerMain, s)
      inc s.spawned
  except ResourceExhaustedError:
    discard # tried again after the next delay

proc diagnose(st: State, text: string, warn = false) =
  ## [SPEC RUNTIME l.1149] Kept for observation, the oldest dropped first.
  ## [I95 amended 2026-11-16] Each is one line and numbered from the start, so
  ## a reader drains them with a cursor and learns how many it missed.
  if st.diagnostics.len >= MaxDiagnostics:
    st.diagnostics.popFirst()
  inc st.diagnosed
  st.diagnostics.addLast(
    Diagnostic(serial: st.diagnosed, warn: warn, text: oneLine(text))
  )

proc monoNow(st: State): int64 {.gcsafe.}

proc keepOpenDiagnostic(st: State, text: string, warn: bool) =
  while st.openDiagnostics.len >= st.limits.openDiagnosticsKept:
    # Nim 2.2.14 leaks the result of a call that is alone in a `while`.
    discard st.openDiagnostics.popFirst()
  inc st.diagnosed
  st.openDiagnostics.addLast(
    Diagnostic(serial: st.diagnosed, warn: warn, text: oneLine(text))
  )

func openInterval(st: State): int64 =
  int64(st.limits.openDiagnosticIntervalMs) * 1_000_000

proc endOpenInterval(st: State) =
  ## Writes the count of an interval that ended (`openlog.nim`).
  let line = st.openLog.ended(st.monoNow)
  if line.isSome:
    st.keepOpenDiagnostic(line.get.text, line.get.warn)

proc diagnoseOpen(
    st: State, news: OpenNews, cause, text: string, count = 1'u64, warn = false
) =
  ## [IMPL; G1357; SPEC RUNTIME l.3427-3440] `diagnose` for what a consumer without
  ## an enrollment (Open Admission) caused: a line of its own, or counted under
  ## `news` and `cause`, which is the Runtime's own words.
  st.endOpenInterval()
  if st.openLog.note(
    news, cause, count, st.monoNow, st.openInterval, st.limits.openDiagnosticLines, warn
  ):
    st.keepOpenDiagnostic(text, warn)

proc diagnoseOf(
    st: State, consumer: string, news: OpenNews, cause, text: string, warn = false
) =
  ## `diagnose` for what `consumer` caused, whoever it is.
  if consumer.isAdmissionConsumer:
    st.diagnoseOpen(news, cause, text, warn = warn)
  else:
    st.diagnose(text, warn)

func digestText(d: openArray[byte]): string =
  ## A digest's lowercase hex, for a diagnostic line.
  for b in d:
    result.add(toHex(int(b), 2).toLowerAscii)

proc noteInterface(st: State, r: Route, name: string, event = false) =
  ## [IMPL-DECISION G1425] Why the method or event `name`, which the contract of
  ## `r` does not define, was refused, when an interface which that contract
  ## implements declares it: it needs a route to the interface, and a rule on it.
  ## One line for an interface, at most `MaxInterfaceNotes` for a module instance,
  ## so that no module fills the log, and only for a declared name, so nothing that
  ## a caller made up is in it. A consumer in another Runtime has no instance here
  ## and writes none: such a name ends at its session's boundary.
  let c = st.instances.getOrDefault(r.consumer)
  if c.isNil or c.interfaceNotes.len >= MaxInterfaceNotes:
    return
  let p = st.instances.getOrDefault(r.providerInstance)
  if p.isNil or p.realization.isNil:
    return
  let i = p.realization.contracts.declaringInterface(r.selected.root, name, event)
  if i.isNone or i.get in c.interfaceNotes:
    return
  c.interfaceNotes.add(i.get)
  st.diagnose(
    r.consumer & " was refused " & name & " on a route to " & p.id &
      ": it belongs to the interface " & digestText(i.get) &
      ", which needs a route of its own and a rule that allows it"
  )

func moduleText(f: Failure): bool =
  ## [I95 amended 2026-11-16, G796] Whether `f`'s reason is text a module gave
  ## (its report, the Loader's error message), not the Runtime's own. Of the
  ## `initialization-failed` ones only the Module Loader's reaches a
  ## diagnostic, and the bootstrap mechanism wrote it; what a module's
  ## `_MODULE_init` said is `initFailed`'s.
  f.kind in {fkReportedByModule, fkLoader}

func diagnosticReason(f: Failure, by: string): string =
  ## `f`'s reason in a diagnostic: a module's text quoted, cut and attributed
  ## to `by`, the instance that gave it (`logtext.supplied`; BCP l.558).
  if f.moduleText:
    supplied(f.reason, by)
  else:
    f.reason

proc initFailed(st: State, x: Inst, f: AbiFailure) =
  ## [IMPL-DECISION G796] What `x`'s failed `_MODULE_init` said, for the host's
  ## log and nothing else: the failure's `reason` and every Runtime Control
  ## answer keep the Runtime's own words (RUNTIME l.1794-1796). A message is the
  ## module's and is attributed to it. `reason` is the status check's, when what
  ## the module returned broke the contract; a hosted module's process made that
  ## check, so it is that process's word and attributed too (BCP l.558).
  var said = "the initialization of " & x.id & " failed: " & $f.code
  if f.message.isSome and f.message.get.len > 0:
    said.add(": " & supplied(f.message.get, x.id))
  if f.reason.len > 0:
    let hosted = x.record.strategy == stHostedDynamic
    said.add(": " & (if hosted: supplied(f.reason, x.id) else: f.reason))
  st.diagnose(said)

# Observation --------------------------------------------------------------------

func view(x: Inst): InstanceView =
  result = InstanceView(
    instance: x.id,
    module: x.record.module,
    state: x.state,
    failure: x.failure,
    execution: ExecutionState(revision: x.revision, intent: x.intent),
    stateAssignment: x.record.stateAssignment,
    primaryContract: x.record.primaryContract,
    implements: x.record.implements,
    extends: x.record.extends,
    provider: x.provider,
    providerId: x.providerId,
    attempt: x.current,
    orchestration: x.orchestration,
  )
  if x.intent == inRequested:
    result.execution.intentRevision = Opt.some(x.intentRevision)
    result.intentOrigin = x.intentOrigin
    result.startReceipt = x.startReceipt

func exposed(x: Inst): InstanceView =
  ## [IMPL] What observers see: the last view written to the store while a
  ## later change is held back (I82).
  if x.pending: x.shown else: x.view

var
  rcCaptures {.threadvar.}: Table[pointer, CallCapture]
    ## [SPEC CA l.1219-1220; I85] Runtime thread: the applied Runtime Control
    ## call decisions that require a call record, by their call's reply
    ## channel, until that call is answered (`captureRc`).
  rcCapturesHooked {.threadvar.}: bool

proc dropRcCaptures() {.nimcall, gcsafe, raises: [].} =
  ## [IMPL] Nim never destroys thread-local storage: the table's storage stays
  ## allocated after its last entry is answered, so the thread's release
  ## frees it (`base/perthread`).
  rcCaptures = default(Table[pointer, CallCapture])
  rcCapturesHooked = false

proc keepCapture(reply: pointer, c: CallCapture) =
  if not rcCapturesHooked:
    rcCapturesHooked = true
    onThreadRelease(dropRcCaptures)
  rcCaptures[reply] = c

proc forgetCapture(reply: pointer) =
  ## [G1431] The decision that `captureRc` noted for this call is not the one applied.
  if rcCaptures.len > 0:
    rcCaptures.del(reply)

proc answer(r: ReplyChannel, reply: sink Reply) =
  if r != nil:
    var reply = reply
    if rcCaptures.len > 0:
      var c: CallCapture
      if rcCaptures.pop(cast[pointer](r), c):
        reply.capture = c
    try:
      r[].send(reply)
    except Exception:
      discard

proc answerError(r: ReplyChannel, code: ErrorCode, message: string) =
  # `ecOk` is the parked marker, never an answer: one would read as success.
  let code = if code == ecOk: ecModule else: code
  r.answer(Reply(error: Opt.some(engineError(code, message))))

proc failConnecting(l: Link, code: ErrorCode, message: string) =
  ## [G125 (b); G1000] Answers the materialization still connecting on `l`
  ## with an error, once. Its answer carries whether the transport I/O thread
  ## owns the in-process leg's descriptor (`Link.legAdopted`): that thread
  ## closes it, and the binding must not close the same number again.
  let reply = l.connecting
  if reply == nil:
    return
  l.connecting = nil
  let code = if code == ecOk: ecModule else: code
  reply.answer(
    Reply(error: Opt.some(engineError(code, message)), legFdAdopted: l.legAdopted)
  )

proc answerTyped(r: ReplyChannel, code: RcErrorCode, current = Opt.none(uint64)) =
  ## [SPEC RUNTIME l.1818-1822; re-pin P4a] A typed outcome: the caller's
  ## thread encodes the method's error arm as a successful response
  ## (`invoke.rcInvoke`); the engine API returns it as an error whose `typed`
  ## is set.
  r.answer(Reply(error: Opt.some(typedError(code, current))))

proc answerWritten(r: ReplyChannel, x: Inst, given: Reply) =
  ## `given`, which tells of a change of `x`; MODULE_ERROR while that change is not
  ## written (I82; RUNTIME l.3300). [G1397] An answer exposes the state as an
  ## event does: while the change waits for a shared write, the answer waits too.
  if x.awaitsWrite:
    x.owedAnswers.add(OwedAnswer(reply: r, given: given))
  elif x.pending:
    r.answerError(ecModule, NotPersisted)
  else:
    r.answer(given)

proc answerView(r: ReplyChannel, x: Inst) =
  ## The state an operation reached.
  r.answerWritten(x, Reply(view: x.view))

# Runtime Control events (step 7b; DECISIONS I86) ----------------------------------
#
# [IMPL-DECISION G178 (TF-22)] The Runtime thread's side of `rcevents.nim`.
# Each committed change is fanned out where it becomes observable (`expose`,
# `endRoute`, route membership and record changes, `retireInst`), one entry
# per active subscription to its event. Entries are judged against the
# subscriber's authority in committed order (`judgeRc`): at once when no
# evaluation is needed, otherwise one evaluation at a time, through
# `decideDetached`. An admitted entry joins the subscription's queue and a
# refused one is dropped, so only what the subscriber may observe counts
# toward its bound (D3). An `inventory_changed` subscription keeps one pending
# hint per collection with the affected subjects its decisions admitted (D2).
# Event workers drain the queues, at most `rcWorkersPerSubscriber` per
# subscriber at a time (C1); each entry is admitted again just before its
# handler runs (`deliverRc`), with fresh decisions when the ones it was judged
# by may have changed (G161). What strangers do (consumers of Open Admission) is
# judged at most once per `openHintIntervalMs` for each subscription, and while
# the list method is denied nothing is judged until the authority changed
# (`offerHint`; G1370).

proc offerRc(st: State, rec: RcRec, e: RcEntry) {.gcsafe.}
proc offerHint(
  st: State, rec: RcRec, blob: RcBlob, collection: InvKind, subject: Subject
) {.gcsafe.}

proc observedRc(st: State, x: Inst, v: InstanceView) {.gcsafe.}

proc deactivateRc(st: State, rec: RcRec) =
  ## Nothing is judged, queued or admitted for it again.
  if not rec.active:
    return
  rec.active = false
  if not rec.remote and rec.sub != nil:
    deactivate(rcSubOf(rec.sub))
  rec.queue.clear()
  rec.unjudged.clear()
  for k in InvKind:
    rec.hints[k] = nil
    if rec.held[k] != nil:
      rec.held[k] = nil
      dec st.heldHints
  let i = st.rcByEvent[rec.event].find(rec)
  if i >= 0:
    st.rcByEvent[rec.event].delete(i)

proc dispatchReport(
  st: State,
  subscriber: string,
  owner: pointer,
  onHandle: bool,
  id: uint64,
  reason: ErrorCode,
) {.gcsafe.}

proc rcBinding(st: State, rec: RcRec): ptr AttemptServices =
  ## The Runtime Control binding `rec` was made through, while it exists: the
  ## realization's, or its attempt's before the realization takes it over.
  let x = st.instances.getOrDefault(rec.subscriber)
  if x.isNil:
    return nil
  if x.services != nil and x.current == rec.attempt:
    return x.services
  if x.attempt != nil and x.attempt.token == rec.attempt:
    return x.attempt.services
  nil

proc endRc(st: State, rec: RcRec, reason: ErrorCode) =
  ## [SPEC INTERFACE l.1472-1481; DECISIONS G225; 5-7b] The Runtime ends an
  ## active subscription: nothing of it is judged, queued or delivered again,
  ## and its binding reports it once with `reason` when a registration is
  ## installed now. `unsubscribe` of it stays LOGOS_OK once.
  if not rec.active:
    return
  st.deactivateRc(rec)
  if rec.remote:
    if st.cfg.remote.isSome and st.cfg.remote.get.driver.rcSubEnd != nil:
      let d = st.cfg.remote.get.driver
      d.rcSubEnd(d.data, rec.attempt, rec.id, reason)
    return
  let s = st.rcBinding(rec)
  if s.isNil or not s.subEnd.owed:
    return
  if s.host != nil:
    # [G225] A hosted binding: the end goes to the host now, from this thread
    # and with no job, and the host reports it when its module's registration
    # is installed as it reads it (P3 reading against l.1481), during
    # `_MODULE_init` too. The host suppresses and waits before its destroys.
    forwardSubscriptionEnd(cast[Host](s.host), rec.id, reason)
    return
  let a = st.instances.getOrDefault(rec.subscriber).attempt
  if a != nil and a.services == s and not a.initSeen:
    # [G225; SPEC INTERFACE l.1954] A direct binding: an end while
    # `_MODULE_init` runs, decided owed above, is reported once it returned a
    # context the Runtime took (`adoptRealization`): no report job holds the
    # binding of an attempt whose context the Module Loader may destroy, or
    # whose binding a failure frees. An attempt that fails first reports none
    # (a reading: a failed initialization has no destroy to suppress at).
    a.ends.add((rec.id, reason))
  else:
    st.dispatchReport(rec.subscriber, s, false, rec.id, reason)

proc loseRc(st: State, rec: RcRec, why: string) =
  ## [DECISIONS G225; SPEC INTERFACE l.1479] One of the Runtime's bounds
  ## ends the subscription: MODULE_ERROR, with a diagnostic. The subscriber
  ## resynchronizes by query (RUNTIME l.3284, l.3286).
  if rec.active:
    st.diagnose(
      "Runtime Control subscription " & $rec.id & " of " & rec.subscriber & " lost: " &
        why & " (G225)"
    )
    st.endRc(rec, ecModule)

proc freeRc(st: State, rec: RcRec) =
  if rec.remote:
    st.remoteRcSubs.del((rec.attempt, rec.id))
  else:
    st.rcSubs.del(rec.sub)
    drop(rcSubOf(rec.sub))

proc removeRc(st: State, rec: RcRec) =
  ## Unsubscribed, or its binding ended: the record goes once no drain holds
  ## it.
  st.deactivateRc(rec)
  if rec.gone:
    return
  rec.gone = true
  if rec.remote:
    let c = st.remoteConns.getOrDefault(rec.attempt)
    if c != nil:
      let i = c.inst.rcSubs.find(rec)
      if i >= 0:
        c.inst.rcSubs.delete(i)
    st.freeRc(rec)
    return
  let x = st.instances.getOrDefault(rec.subscriber)
  if x != nil:
    let i = x.rcSubs.find(rec)
    if i >= 0:
      x.rcSubs.delete(i)
  if not rec.running:
    st.freeRc(rec)

proc clearRemoteRcSubs(st: State, token: string) =
  ## [5-7b; G413 lifted] Removes every remote RC subscription owned by remote
  ## connection `token`.
  let c = st.remoteConns.getOrDefault(token)
  if c.isNil:
    return
  var gone = c.inst.rcSubs
  for rec in gone:
    st.removeRc(rec)

proc endRcSubs(st: State, x: Inst) =
  ## [G178] The commit that takes `x` out of `loaded`/`ready` ends every
  ## subscription it holds before that commit is exposed, so `x` never
  ## receives the event of its own `stopping`. The records stay until
  ## `unsubscribe` or the end of their binding.
  for rec in x.rcSubs:
    st.deactivateRc(rec)

proc freeRcAttempt(st: State, x: Inst, token: string) =
  ## [IMPL] The subscriptions a binding's module never unsubscribed go with
  ## the binding.
  if x.isNil:
    return
  var gone: seq[RcRec]
  for rec in x.rcSubs:
    if rec.attempt == token:
      gone.add(rec)
  for rec in gone:
    st.removeRc(rec)

proc sendRcJob(st: State, job: sink RcJob) =
  ## One job for an event worker, counted in `rcBusy` until it ends; a worker
  ## is spawned on demand.
  inc st.rcBusy
  let s = st.shared
  if st.rcBusy > s.rcSpawned and s.rcSpawned < MaxEventWorkers:
    try:
      createThread(s.rcWorkers[s.rcSpawned], rcWorkerMain, s)
      inc s.rcSpawned
    except ResourceExhaustedError:
      discard # the job waits for a busy event worker
  try:
    s.rcJobs.send(job)
  except Exception:
    discard

proc dispatchRc(st: State, rec: RcRec) =
  ## One drain of `rec` for an event worker; the job holds its own reference.
  retain(rcSubOf(rec.sub))
  st.sendRcJob(RcJob(kind: rjDrain, sub: rec.sub))

proc dispatchReport(
    st: State,
    subscriber: string,
    owner: pointer,
    onHandle: bool,
    id: uint64,
    reason: ErrorCode,
) {.gcsafe.} =
  ## [SPEC INTERFACE l.1478-1481; DECISIONS G225] One report of a
  ## binding-ended subscription, whose slot had a registration installed when
  ## it ended, on an event worker (`rcevents.runReport`): never inline and
  ## never on the Runtime thread. It counts toward the subscriber as an event
  ## handler does (`rcHandlers`), so the release or destroy of its realization
  ## waits for it; a route handle's job holds a reference to the handle. A
  ## binding's job is a direct binding's (a hosted one's ends go with no job).
  let x = st.instances.getOrDefault(subscriber)
  if x != nil:
    inc x.rcHandlers
  if onHandle:
    discard cast[ptr HandleState](owner).refs.fetchAdd(1)
  let n = st.nextJobId()
  st.reports[n] = ((if x.isNil: "" else: subscriber), (if onHandle: owner else: nil))
  st.sendRcJob(
    RcJob(
      kind: rjSubEnd,
      report: n,
      owner: owner,
      onHandle: onHandle,
      subId: id,
      reason: reason,
    )
  )

proc reportOnHandle(
    st: State, consumer: string, handle: pointer, id: uint64, reason: ErrorCode
) =
  ## [SPEC INTERFACE l.1476-1481] A route handle's subscription ended: its
  ## handle reports it when a registration is installed now (`subend.owed`).
  if handle != nil and cast[ptr HandleState](handle).subEnd.owed:
    st.dispatchReport(consumer, handle, true, id, reason)

proc pumpRc(st: State) =
  ## [G178 (C1 point 3)] A subscription with entries gets a drain while its
  ## subscriber has fewer than `rcWorkersPerSubscriber`; the others wait in
  ## order, so two blocked subscribers cannot hold the whole pool.
  var waiting: Deque[RcRec]
  while st.rcReady.len > 0:
    let rec = st.rcReady.popFirst()
    if not rec.active or rec.gone or rec.queue.len == 0:
      rec.scheduled = false
    elif st.rcRunning.getOrDefault(rec.subscriber) >= st.limits.rcWorkersPerSubscriber:
      waiting.addLast(rec)
    else:
      st.rcRunning.inc(rec.subscriber)
      rec.running = true
      rec.served = 0
      st.dispatchRc(rec)
  st.rcReady = move waiting

proc drainRemoteRc(st: State, rec: RcRec) {.gcsafe.}

proc scheduleRc(st: State, rec: RcRec) =
  if rec.remote:
    st.drainRemoteRc(rec)
    return
  if not rec.scheduled and rec.active and rec.queue.len > 0:
    rec.scheduled = true
    st.rcReady.addLast(rec)
    st.pumpRc()

proc enqueueRc(st: State, rec: RcRec, e: RcEntry) =
  ## [G178, G225] An admitted entry; one more than `rcQueue` loses the
  ## subscription.
  if rec.queue.len >= st.limits.rcQueue:
    st.loseRc(rec, "its handler fell behind")
    return
  rec.queue.addLast(e)
  st.scheduleRc(rec)

proc publishRc(
    st: State,
    event: RcEvent,
    subject: Subject,
    bytes: seq[byte],
    toPeer: seq[byte] = @[],
) =
  ## [C29; G178] One committed change, `subject` its observed facts (G226),
  ## to every active subscription of `event`. `toPeer`, when given, goes to another
  ## Runtime's subscriptions in place of `bytes` [G1464].
  if st.rcByEvent[event].len == 0:
    return
  let blob = RcBlob(name: event.qualified, bytes: bytes)
  let peers =
    if toPeer.len > 0:
      RcBlob(name: event.qualified, bytes: toPeer)
    else:
      blob
  # A copy: refc shares a `let` seq, and a loss in the loop removes from it.
  var subs = st.rcByEvent[event]
  for rec in subs:
    st.offerRc(rec, RcEntry(blob: (if rec.remote: peers else: blob), subject: subject))

proc hintRc(st: State, collection: InvKind, subject: Subject) =
  ## [SPEC RUNTIME l.3273-3279; G178 (D2)] A membership or record change of
  ## one record in `collection`, `subject` the facts its list method judges.
  if st.rcByEvent[reInventory].len == 0:
    return
  if st.rcHints[collection].isNil:
    st.rcHints[collection] = RcBlob(
      name: reInventory.qualified,
      bytes: encode(
          LogosNSRuntimeControlInventoryChangedEvent(
            collection: LogosNSRuntimeControlInventoryCollection(kind: collection)
          )
        )
        .get(newSeq[byte]()),
    )
  let blob = st.rcHints[collection]
  # A copy: refc shares a `let` seq, and a loss in the loop removes from it.
  var subs = st.rcByEvent[reInventory]
  for rec in subs:
    st.offerHint(rec, blob, collection, subject)

func recordSubject(r: Route): Subject =
  ## [G226] What a route record exposes: its route, provider module, provider
  ## instance and target provider; never its consumer.
  routeSubject(r.id, r.selected.module, r.providerInstance, r.provider)

proc routeEndedRc(st: State, r: Route, before: RouteState) =
  ## [SPEC RUNTIME l.3123, l.3586-3589; G226] A route's end: its
  ## `route_state_changed` with the target's module and provider, no
  ## `reason` (route, module and provider are its facts), then a `routes`
  ## hint.
  if st.rcByEvent[reRouteState].len > 0:
    let provider = LogosNSRuntimeModuleProviderAddress(
      provider: r.provider, runtime_instance_id: Opt.some(st.runtimeId)
    )
    st.publishRc(
      reRouteState,
      routeSubject(r.id, r.selected.module, "", r.provider),
      encode(
        LogosNSRuntimeControlRouteStateChangedEvent(
          route: r.id,
          module: Opt.some(r.selected.module),
          provider: Opt.some(provider),
          old_state: routeState(before),
          new_state: routeState(r.state),
        )
      )
        .get(newSeq[byte]()),
    )
  st.hintRc(InvKind.Routes, recordSubject(r))

proc routeChangedRc(st: State, r: Route, decision: string, expires: Opt[uint64]) =
  ## [SPEC RUNTIME l.3275-3276] A renewal or re-authorization that changed
  ## the record's `decision_id` or `expires_at` is a record change; one that
  ## changed neither produces no hint (RUN-0978).
  if r.decisionId != decision or r.expiresAt != expires:
    st.hintRc(InvKind.Routes, recordSubject(r))

# Asynchronous calls ---------------------------------------------------------------

proc newTicket(): ptr CallTicket =
  result = createShared(CallTicket)
  initLock(result.lock)

proc freeTicket(t: ptr CallTicket) =
  deinitLock(t.lock)
  freeShared(t)

proc cancelInvocation(st: State, a: AsyncRec) =
  ## [SPEC INTERFACE l.2060-2061, l.2102-2109] Sticky; a deferred invocation
  ## gets its `request_cancel` once that is due.
  if a.cancelled:
    return
  a.cancelled = true
  if a.ticket != nil:
    a.ticket.cancelled.store(true)
  if a.deferred != nil and cancelKnown(a.deferred):
    st.dispatch(Job(id: st.nextJobId(), kind: jkRequestCancel, deferred: a.deferred))

proc route(st: State, id: string): Route =
  ## The record of route `id`, or nil when it is unknown or dropped.
  result = st.routes.getOrDefault(id)
  if result != nil and result.dropped:
    result = nil

func liveAdmission(st: State, consumer: string): bool =
  ## Whether the Open Admission consumer `consumer`'s admission still lives.
  let id = admissionConsumerParts(consumer).admissionId
  if id.len != 32:
    return false
  var key: array[32, byte]
  for i in 0 ..< 32:
    key[i] = id[i]
  key in st.openAdmissionIds

proc dropRoute(st: State, id: string) =
  ## The ended route `id` is unknown from now on.
  let old = st.routes.getOrDefault(id)
  if old != nil and not old.dropped:
    old.dropped = true
    inc st.dropped
    # [SPEC RUNTIME l.3275, l.3278] A membership change, judged by the facts
    # retained with it.
    st.hintRc(InvKind.Routes, recordSubject(old))

proc keepEndedOpen(st: State, id: string) =
  ## [SPEC RUNTIME l.3420-3426 (RUN-0584)] The ended route `id` of an admission
  ## that ended: `list_routes` shows it, with its failure code, as long as it is
  ## among the newest `openEndedRoutesKept` of all such admissions. The oldest
  ## goes first, whoever's it was.
  st.endedOpen.addLast(id)
  while st.endedOpen.len > st.limits.openEndedRoutesKept:
    st.dropRoute(st.endedOpen.popFirst())

proc settle(st: State, r: Route) =
  ## [IMPL] An ended route that nothing reaches any more joins its consumer's
  ## droppable records; past `endedRoutes` of them, the oldest is dropped. An
  ## Open Admission consumer keeps fewer (`openKeptPerAdmission`), and once its
  ## admission ended its records are among those of all ended admissions.
  if r == nil or r.droppable or not r.isTerminal or r.reachable:
    return
  r.droppable = true
  # Nobody asks for the contract any more, and it may be large; `list_routes`
  # shows its root (`routes.record`).
  reset(r.answer)
  if r.consumer.isAdmissionConsumer:
    # [G1370] A stranger's calls come over its sessions, and the route counts
    # both. A module may still submit a call that it prepared on a handle it has
    # released (RUN-0809): the names decide what that call is told.
    r.selected.forgetNames()
  if r.consumer.isAdmissionConsumer and not st.liveAdmission(r.consumer):
    st.keepEndedOpen(r.id)
    return
  let each =
    if r.consumer.isAdmissionConsumer:
      min(st.cfg.endedRoutes, st.limits.openKeptPerAdmission)
    else:
      st.cfg.endedRoutes
  for (_, id) in st.ended.keep(r.consumer, r.id, each, st.limits.openKeptTotal):
    st.dropRoute(id)

proc retainAnswer(
    st: State, consumer, key, operation: string, request, response: seq[byte]
) =
  ## Keeps a route operation's result for `request_key` replay, with the smaller
  ## limits of an Open Admission consumer for one.
  if consumer.isAdmissionConsumer:
    st.keys.retain(
      consumer, key, operation, request, response, st.limits.openKeptPerAdmission,
      st.limits.openKeptTotal,
    )
  else:
    st.keys.retain(consumer, key, operation, request, response)

proc compactRoutes(st: State) =
  ## Dropped records leave the creation-ordered table in batches, once they
  ## are an eighth of it, so each drop costs amortized constant time.
  if st.dropped > 0 and st.dropped * 8 >= st.routes.len:
    var kept = initOrderedTable[string, Route]()
    for id, r in st.routes:
      if not r.dropped:
        kept[id] = r
    st.routes = move kept
    st.dropped = 0

proc linkRoute(st: State, l: Link): Route {.inline.} =
  ## [G416] Resolves a link's route: local `st.routes` or source-side remote
  ## `st.srcRoutes`.
  if l.isNil:
    nil
  elif l.remoteSrc:
    st.srcRoutes.getOrDefault((l.consumer, l.route))
  else:
    st.route(l.route)

proc used(st: State, adm: OpenAdmission) =
  ## [IMPL; G1356] A Runtime Control request of `adm`, or traffic on one of its
  ## sessions: it is not idle.
  if adm != nil and not adm.closed:
    adm.lastUsed = st.monoNow

proc usedRoute(st: State, r: Route) =
  ## [IMPL; G1356] `used`, for traffic on a session of route `r`.
  if r != nil and r.openAdmissionToken.len > 0:
    st.used(st.openAdmissions.getOrDefault(r.openAdmissionToken))

func idleEnd(st: State, adm: OpenAdmission): int64 =
  ## When `adm` ends if nothing uses it before (`openIdleMs`).
  adm.lastUsed + int64(st.limits.openIdleMs) * 1_000_000

proc maybeForget(st: State, a: AsyncRec) =
  ## The record goes, with its reference to the call, once nothing of the
  ## call runs any more.
  if a.terminal and not a.executing and not a.completing and a.deferred == nil:
    st.asyncCalls.del(a.call)
    dropCall(asyncOf(a.call))
    if a.session:
      # [SPEC TRANSPORT §6, §8.6] Nothing of it runs any more: its slot goes.
      st.sv.callEnded(a.conn, a.requestId)
    if not a.rc:
      let r = st.route(a.route)
      if r != nil:
        dec r.pending
        if a.session:
          st.usedRoute(r)
        st.settle(r)
      else:
        let sr = st.srcRoutes.getOrDefault((a.consumer, a.route))
        if sr != nil and sr.pending > 0:
          dec sr.pending

proc asyncTerminal(st: State, a: AsyncRec, cancel = true) =
  ## The call's terminal outcome is decided: its invocation-scoped destination
  ## closes (RUNTIME l.1200); a cancellation, a timeout or an end also cancels
  ## the invocation, unless `cancel` is false because the caller marks it
  ## later (`endByRoute`); the completion callback runs on a worker while the
  ## consumer's realization lasts, and is suppressed after it [IMPL].
  if a.terminal:
    return
  a.terminal = true
  a.deadline = Opt.none(MonoTime)
  let c = asyncOf(a.call)
  if a.ticket != nil:
    a.ticket.closed.store(true)
  if a.session:
    # [I90; plan §2.5] No callback: a decision no worker answered is the
    # Runtime's to answer (an end, a refused queue). [IMPL; I91] Answered
    # before the invocation is marked cancelled: a hosted call's cancel goes
    # to its host behind this answer (`hostcall`), so a provider that returns
    # because it was cancelled cannot commit its own Response first.
    let f = c.unsentFailure()
    if f.isSome:
      discard st.shared.tport.submitOwner(
        IoCommand(
          conn: a.conn,
          kind: IoCommandKind.cmdRespond,
          requestId: a.requestId,
          outcome: f.get,
          workEnded: false,
        )
      )
  if c.callEnd != okResult:
    if cancel:
      st.cancelInvocation(a)
    if a.linkTag != 0 and c.callEnd in {okCancelled, okTimeout}:
      # [IFC-0729; TRANSPORT §3.4] A sent call cancelled or timed out: Cancel
      # on its link; its late Response is discarded (`linkResponse`).
      let l = st.links.getOrDefault(c.link)
      if l != nil and l.state == lkOpen and a.linkTag in l.asyncs:
        discard st.shared.tport.submitOwner(
          IoCommand(conn: l.conn, kind: IoCommandKind.cmdCancel, callTag: a.linkTag)
        )
  if a.session:
    c.suppress()
  elif a.attempt in st.liveAttempts:
    a.completing = true
    st.dispatch(Job(id: st.nextJobId(), kind: jkComplete, call: a.call))
  else:
    c.suppress()
  st.maybeForget(a)

proc endCall(
    st: State, a: AsyncRec, f: InvocationFailure, kind: CallEnd, cancel = true
) =
  ## A terminal decision the Runtime thread makes: a timeout, or the end of
  ## the call's route or of a realization.
  if not a.terminal and asyncOf(a.call).decide(f, kind):
    st.asyncTerminal(a, cancel)

func admitted(a: AsyncRec): bool =
  ## [P5 d2] Admitted into a provider, direct or served: its ticket, or once
  ## the ticket went with the call's leaving, the provider's name it keeps.
  a.ticket != nil or a.provider.len > 0

proc endUnanswered(st: State, a: AsyncRec, f: InvocationFailure, cancel = true) =
  ## [SPEC RUNTIME l.1271; TRANSPORT l.979; P5 Q3 (a)] An end decides the
  ## call. A served one's Request is left unanswered: the session's end fails
  ## it TRANSPORT_ERROR at its consumer, which a Response could not do (a
  ## provider's own NOT_AUTHORISED is legitimate).
  if a.session:
    markSent(asyncOf(a.call))
  st.endCall(a, f, okEnded, cancel)

proc endByRoute(st: State, a: AsyncRec) =
  ## [SPEC RUNTIME l.1261, l.1271; TRANSPORT l.971; P5 d2] A revoked or
  ## expired route ends its asynchronous calls at once, by three facts: one
  ## admitted into a provider, or sent on a link (`linkTag`), completes
  ## TRANSPORT_ERROR; one not yet admitted is a new operation and gets
  ## NOT_AUTHORISED, which a served one is answered with (l.971).
  ##
  ## [IMPL; I91] It marks nothing cancelled: `endRoute` and `sessionExpired`
  ## do, once they have ordered the sessions' ends. Under P5 Q3 (a) no
  ## Runtime answer goes before a hosted call's cancel any more, so the
  ## terminate order must: a provider that returns because it was cancelled
  ## then finds its Request ended at the host (`host/endpoint`).
  if a.admitted or a.linkTag != 0:
    st.endUnanswered(a, routeEndedResult(), cancel = false)
  else:
    st.endCall(a, revokedResult(), okEnded, cancel = false)

proc refuseQueuedCall(st: State, stalled = false) =
  ## [IMPL; I88, deviation 5] The oldest call no call worker has begun is
  ## decided MODULE_ERROR (INTERFACE l.1998, a capacity limit, by analogy);
  ## its completion is an ordinary completion job (l.2010). [G242 revised]
  ## `stalled`: the long bound's refusal, while a call worker takes no job.
  var waiting: seq[AsyncRec]
  for a in st.asyncCalls.values:
    if a.executing and not a.terminal and not a.system:
      # [G492] the binding's own worker is outside the shared pool
      waiting.add(a)
  waiting.sort(
    proc(x, y: AsyncRec): int =
      cmp(x.order, y.order)
  )
  for a in waiting:
    if asyncOf(a.call).refuseQueued(failure(ecModule, "no call worker is available")):
      when defined(lcnTestHooks):
        let s = st.shared
        let n = s.refusalsForTests.load
        if n < s.refusedAtForTests.len:
          s.refusedAtForTests[n].store(getMonoTime().ticks)
          s.refusedTakeForTests[n].store(st.takeSeenAt)
        s.refusalsForTests.store(n + 1)
      let why =
        if stalled:
          "a call worker did not take a queued call"
        else:
          "every call worker is busy"
      st.diagnoseOf(
        a.consumer,
        onSessionFault,
        "a queued call was refused: " & why,
        "a queued call was refused: " & why,
      )
      st.asyncTerminal(a)
      return

const CallStallFactor = 10
  ## [IMPL; G242 revised] The long bound, in `refuseDelay`s (10 s by default).

proc checkStarvation(st: State, now: MonoTime) =
  ## [IMPL; I88, deviation 5] A pool whose queue is not empty while every
  ## worker is busy and none has finished for `starvationDelay` gets one more
  ## worker, up to 64 beyond its first 64: nested calls and completions that
  ## each wait for the next one, from any thread, keep moving. Past the call
  ## pool's bound, after `refuseDelay`, the oldest queued call is refused;
  ## lifecycle jobs are never refused, so 128 that each wait for work queued
  ## behind them can still stall.
  ##
  ## [G242 revised] A refusal needs every call worker inside a job
  ## (`callInJob`): while one spawned worker is not running one, the call
  ## pool is not starved for a refusal and its clock starts again. Otherwise
  ## a worker that a loaded host starts late lets the oldest queued call, the
  ## one it is about to take, be refused, and one refusal more each
  ## `refuseDelay`, until every queued call is refused while that worker has
  ## none. A worker that never takes a job would then leave queued calls with
  ## no answer, so once no call worker has taken or finished a job for
  ## `CallStallFactor` × `refuseDelay`, the oldest is refused anyway, one each
  ## such period. Spawning still counts a spawned worker busy, in both pools:
  ## an early spawn only adds a worker, and a worker that never starts below
  ## the bound is covered by the next one.
  let s = st.shared
  if st.busy > s.spawned and s.spawned < MaxWorkers + MaxNestedWorkers and
      now - st.jobClock >= st.limits.starvationDelay:
    st.overflow(calls = false)
    st.jobClock = now
  if st.callBusy > s.callSpawned:
    if s.callSpawned < MaxCallWorkers + MaxNestedCallWorkers:
      if now - st.callClock >= st.limits.starvationDelay:
        st.overflow(calls = true)
        st.callClock = now
        st.callMoved = now
    else:
      when defined(lcnTestHooks):
        # Read before `callTaken`, and a take is stamped after it is counted:
        # a take stamped here is one the Runtime sees, though one it sees may
        # not be stamped yet.
        let takeAt = s.takeAtForTests.load
      let taken = s.callTaken.load
      if taken != st.callTakenSeen:
        st.callTakenSeen = taken
        st.callMoved = now
        when defined(lcnTestHooks):
          st.takeSeenAt = takeAt
      if s.callInJob.load < s.callSpawned:
        st.callClock = now
        if now - st.callMoved >= st.limits.refuseDelay * CallStallFactor:
          st.refuseQueuedCall(stalled = true)
          st.callMoved = now
      elif now - st.callClock >= st.limits.refuseDelay:
        st.refuseQueuedCall()
        st.callClock = now

proc starvationDeadline(st: State): Opt[MonoTime] =
  let s = st.shared
  var t = Opt.none(MonoTime)
  if st.busy > s.spawned and s.spawned < MaxWorkers + MaxNestedWorkers:
    t = Opt.some(st.jobClock + st.limits.starvationDelay)
  if st.callBusy > s.callSpawned:
    let d =
      st.callClock + (
        if s.callSpawned < MaxCallWorkers + MaxNestedCallWorkers:
          st.limits.starvationDelay
        else:
          st.limits.refuseDelay
      )
    if t.isNone or d < t.get:
      t = Opt.some(d)
  t

proc records(st: State): seq[AsyncRec] =
  for a in st.asyncCalls.values:
    result.add(a)

proc linksEnded(st: State, r: Route, remoteSrc = false) {.gcsafe.}
proc closeLink(st: State, l: Link) {.gcsafe.}
proc keepMaterial(st: State, r: Route, path: string, t: RouteTicket) {.gcsafe.}
proc linksOfAttemptEnded(st: State, token: string) {.gcsafe.}
proc endDirect(
  st: State, r: Route, s: ptr SubState, reason = ecNotAuthorised
) {.gcsafe.}

proc endServed(st: State, s: Session, event: string) {.gcsafe.}
proc linkSubscribeRefusal(
  st: State, l: Link, r: Route, q: Request
): Opt[EngineError] {.gcsafe.}

proc schemaBlob(st: State, r: Route): ptr SchemaBlob {.gcsafe.}

proc endServices(
    st: State, s: ptr AttemptServices, instance: string, reportLeaked = false
) =
  ## The realization an attempt made is gone, or the attempt made none: its
  ## bindings are invalid. Its calls are cancelled and their completions not
  ## yet begun suppressed; calls admitted into it as a provider and still
  ## without an outcome end TRANSPORT_ERROR, since their routes fail with it
  ## (RUNTIME l.1271), a served one unanswered (`endUnanswered`).
  if s == nil:
    return
  let token = attemptOf(s)
  let direct = s.host == nil
  st.liveAttempts.excl(token)
  st.linksOfAttemptEnded(token)
  if st.shared.remoteSrc != nil and st.shared.remoteSrcHooks.onEndAttempt != nil:
    st.shared.remoteSrcHooks.onEndAttempt(st.shared.remoteSrc, instance, token)
  # [SPEC RUNTIME l.594; I86] Its list snapshots go with its binding, and so
  # do the Runtime Control subscriptions its module never unsubscribed.
  st.snapshots.endAttempt(token)
  st.freeRcAttempt(st.instances.getOrDefault(instance), token)
  # [SPEC INTERFACE l.1960-1962] None of the attempt's handles remains valid.
  for r in st.srcRoutes.values:
    if r.consumer == instance and r.pins.len > 0:
      var kept: seq[Pin]
      for p in r.pins:
        if p.attempt != token:
          kept.add(p)
        elif direct and p.handle != nil:
          let h = cast[ptr HandleState](p.handle)
          if evictLiveHandle(h):
            h.subEnd.suppress()
            withLock h.lock:
              if h.cb == cbScheduled:
                h.cb = cbSuppressed
            if reportLeaked:
              let msg =
                "[logos-core] leaked route handle at destroy: instance=" & instance &
                " route=" & r.id & " generation=" & $h.generation
              writeDiagnostic(msg)
              st.diagnose(msg, warn = true)
            dropHandle(h)
      r.pins = kept
  for r in st.routes.values:
    if r.consumer == instance and r.pins.len > 0:
      var kept: seq[Pin]
      for p in r.pins:
        if p.attempt != token:
          kept.add(p)
        elif direct and p.handle != nil:
          # [core hardening C] Evict leaked direct handles from the live registry
          # and drop the consumer's leaked ref (never cast a hosted pin's handle,
          # which is a `Link` ref).
          let h = cast[ptr HandleState](p.handle)
          if evictLiveHandle(h):
            h.subEnd.suppress()
            withLock h.lock:
              if h.cb == cbScheduled:
                h.cb = cbSuppressed
            if reportLeaked:
              let msg =
                "[logos-core] leaked route handle at destroy: instance=" & instance &
                " route=" & r.id & " generation=" & $h.generation
              writeDiagnostic(msg)
              st.diagnose(msg, warn = true)
            dropHandle(h)
      r.pins = kept
      st.settle(r)
  for a in st.records:
    if a.attempt == token:
      st.cancelInvocation(a)
      if a.terminal:
        asyncOf(a.call).suppress()
      else:
        st.endCall(a, failure(ecNotReady, "the consumer's realization ended"), okEnded)
    elif a.provider == instance and not a.terminal:
      st.endUnanswered(a, failure(ecTransport, "the provider's realization ended"))
  # [IMPL] The consumer's ended remote routes go with its attempt. Until then a
  # record refuses a materialization that is past the source actor
  # (`materializeRemote`, from the current attempt alone); from now on the actor
  # refuses the route itself. [SPEC RUNTIME l.3086] Identity needs no tombstone.
  let x = st.instances.getOrDefault(instance)
  if x.isNil or x.current.len == 0 or x.current == token:
    var gone: seq[(string, string)]
    for k, r in st.srcRoutes:
      if r.consumer == instance and r.isTerminal and not r.reachable:
        gone.add(k)
    for k in gone:
      st.srcRoutes.del(k)

proc endRegsGone(st: State, consumer: string, n: int) =
  ## [I86] `n` of the consumer's `observe_end` registrations fired or were
  ## released.
  if n <= 0:
    return
  let left = st.endRegs.getOrDefault(consumer) - n
  if left > 0:
    st.endRegs[consumer] = left
  else:
    st.endRegs.del(consumer)
  st.endRegsTotal = max(st.endRegsTotal - n, 0)

proc newStopDeadline(st: State, x: Inst): MonoTime =
  ## [G61, revised by A18; IMPL-DECISION G561] The stop deadline of a stop of
  ## `x` that starts now: its instance's figure, else its module's, else
  ## `stop_deadline_ms`.
  getMonoTime() + st.cfg.stopDeadlineFor(x.id, x.record.module)

proc stopDeadlineOf(st: State, instance: string): MonoTime =
  ## The stop deadline of `instance`. The route's end runs inside the commit
  ## that made it `stopping`, before `stopInstance` sets the deadline, so the
  ## deadline is the one it is about to get.
  let x = st.instances.getOrDefault(instance)
  if x == nil:
    getMonoTime() + st.cfg.stopDeadline
  elif x.stopDeadline.isSome:
    x.stopDeadline.get
  else:
    st.newStopDeadline(x)

proc routeEnd(st: State, r: Route): RouteEnd =
  ## [G260] Which row of `ports.EndPolicies` the end of `r` is. Called inside
  ## the commit that ended it, while the instance that caused the end is in
  ## the state it entered.
  if r.endCode == ecNotAuthorised:
    return if r.failure == Opt.some(rfAuthorityExpired): reExpired else: reRevoked
  if r.failure == Opt.some(rfTransportError):
    return reTransport
  if r.failure == Opt.some(rfOther):
    return reNoSession # [I90] no ticket could be issued at its establishment
  if st.shuttingDown:
    return reShutdown
  if r.failure == Opt.some(rfProviderUnavailable):
    let p = st.instances.getOrDefault(r.providerInstance)
    return if p != nil and p.state == msError: reProviderFailure else: reProviderStop
  if r.failure == Opt.some(rfConsumerUnavailable):
    return reConsumerFailure
  if r.failure in [Opt.some(rfListenerDisabled), Opt.some(rfExportDisabled)]:
    # [SPEC RUNTIME l.3313-3315; G414] Revoked through the ordinary rules: its
    # sessions end as at an authority end.
    return reRevoked
  if r.consumer.isRemoteConsumer:
    # [G414; RUNTIME §9.3.9] A remote consumer never stops here: it closed the
    # route, or its admission's idle time ended it (TRANSPORT l.1076).
    return reCloseRoute
  let c = st.instances.getOrDefault(r.consumer)
  if c != nil and c.state in {msLoaded, msReady}: reCloseRoute else: reConsumerStop

proc drainDeadline(st: State, r: Route, bound: DrainBound): MonoTime =
  ## [G260; Rev R1] How long a session of `r` may still answer what it
  ## admitted (`ports.DrainBound`).
  case bound
  of dbNone:
    getMonoTime()
  of dbProviderStop:
    st.stopDeadlineOf(r.providerInstance)
  of dbConsumerStop:
    # The consumer's threads are inside these calls, and its `_MODULE_destroy`
    # may join them (INTERFACE l.1957-1958).
    insideStop(st.stopDeadlineOf(r.consumer))
  of dbShutdownGrace:
    st.shutdownDeadline
  of dbFromEnd:
    # [IMPL] No instance stops: `stop_deadline_ms` from the end.
    getMonoTime() + st.cfg.stopDeadline
  of dbCleanup:
    # [IMPL-DECISION G561] The failed instance's cleanup: its own figure.
    let failed =
      if r.failure == Opt.some(rfConsumerUnavailable):
        r.consumer
      else:
        r.providerInstance
    let x = st.instances.getOrDefault(failed)
    if x == nil:
      getMonoTime() + st.cfg.stopDeadline
    else:
      st.newStopDeadline(x)

proc closeRemote(st: State, tokens: seq[string]) =
  ## [G413, G414] The listener processes end these connections (a remote
  ## session's leg with it), through the remote driver; returns at once.
  let d = st.shared.remote
  if tokens.len > 0 and d.close != nil:
    d.close(d.data, tokens)

func endOfRoute(r: Route): string =
  ## [SPEC RUNTIME l.3148-3149; G570] A remote session's end by its route's:
  ## its state and failure code, which tell expiry from revocation and from a
  ## listener or export disable.
  let code =
    if r.failure.isSome:
      ", " & $r.failure.get
    else:
      ""
  "its route ended (" & $r.state & code & ")"

proc endRemoteSession(st: State, rs: RemoteSession, why: string, close: bool) =
  ## [SPEC TRANSPORT l.1274-1277; G414, G417] A remote provider session ends:
  ## its leg closes if the provider endpoint still has it, its channel
  ## binding is dropped, and with `close` its connection is ordered closed:
  ## only for a session with no leg, whose connection nothing else closes.
  ## Logged without its ticket or binding (RUNTIME l.2919).
  if rs.ended:
    return
  rs.ended = true
  st.remoteSessions.del(rs.token)
  wipe(rs.channel)
  if rs.leg.isSome:
    let s = st.sv.session(ConnId(rs.leg.get))
    if s != nil and not s.ended:
      st.sv.close(s)
  else:
    # [SPEC TRANSPORT §8.1.1] The leg's unused local ticket goes with it.
    let token = rs.token
    discard st.tickets.revoke(
      proc(b: RouteBinding): bool =
        b.leg == token
    )
  if close:
    st.closeRemote(@[rs.token])
  let text = "remote session " & rs.token & " of route " & rs.route & " ended: " & why
  if rs.binding.openAdmissionToken.len > 0:
    st.diagnoseOpen(onSessionEnded, why, text)
  else:
    st.diagnose(text)

const CutAfterDrain = initDuration(milliseconds = 500) ## [IMPL-DECISION G1521]

func inMargin(drained, deadline: MonoTime): MonoTime =
  ## [IMPL-DECISION G1521] The middle of the margin between the two (`insideStop`).
  drained + initDuration(nanoseconds = max(inNanoseconds(deadline - drained), 0) div 2)

proc cutTime(st: State, r: Route, bound: DrainBound, drained: MonoTime): Opt[MonoTime] =
  ## [IMPL-DECISION G1521; G260] When the consumer's side of an ended route closes its
  ## connection itself: after `drained`, the bound of the drain, which the provider's side
  ## keeps as long as it runs. At a consumer's stop that is half of the margin that its
  ## module has left. An authority end has no drain, so `drained` is the end itself. None
  ## where the process of the provider is ended at the bound (its stop, a shutdown).
  case bound
  of dbConsumerStop:
    Opt.some(inMargin(drained, st.stopDeadlineOf(r.consumer)))
  of dbFromEnd, dbCleanup, dbNone:
    Opt.some(drained + CutAfterDrain)
  of dbProviderStop, dbShutdownGrace:
    Opt.none(MonoTime)

proc cutLater(st: State, r: Route, bound: DrainBound, drained: MonoTime) =
  ## [IMPL-DECISION G1521] Not for a route of another Runtime: its source ends its
  ## connections at the same margin (G575).
  let at = st.cutTime(r, bound, drained)
  if r.mode != rmLocalTransport or at.isNone:
    return
  for l in st.links.values:
    if l.route == r.id and l.consumer == r.consumer and not l.remoteSrc and
        l.state != lkClosed and l.cutAt.isNone:
      l.cutAt = at
      st.cuts.add(l)

proc cutWithStop(st: State, x: Inst) =
  ## [IMPL-DECISION G1521; G260] `x` stops, with its deadline set. A route that had ended
  ## before, by `close_route` or with its provider, gave its calls a time that can reach
  ## beyond that deadline, or none at all. Now they end at the latest as they do where the
  ## stop itself ends the route.
  let
    deadline = x.stopDeadline.get
    at = inMargin(insideStop(deadline), deadline)
  for l in st.links.values:
    if l.consumer != x.id or l.remoteSrc or l.state == lkClosed:
      continue
    let r = st.routes.getOrDefault(l.route)
    if r.isNil or r.mode != rmLocalTransport:
      continue
    if l.cutAt.isNone:
      st.cuts.add(l)
    elif l.cutAt.get <= at:
      continue
    l.cutAt = Opt.some(at)

proc cutLinks(st: State, now: MonoTime) =
  ## [IMPL-DECISION G1521] The due ones. The calls that wait on such a connection get
  ## TRANSPORT_ERROR, as at any other end of it (TRANSPORT l.596).
  if not st.cuts.anyIt(it.cutAt.get <= now):
    return
  var due: seq[Link]
  st.cuts.keepItIf:
    if it.cutAt.get <= now:
      due.add(it)
      false
    else:
      true
  for l in due:
    if l.state == lkClosed or st.links.getOrDefault(l.conn) != l:
      continue
    if not l.hosted:
      st.closeLink(l)
    elif l.host != nil:
      notify(cast[Host](l.host), toMessage(LcnCarrierLinkCut(link: l.conn)))

proc endTransported(st: State, r: Route) =
  ## [plan §2.8 steps 1 and 4; owner batch B 7; G260] A transported route
  ## ended: its tickets are revoked, then each of its sessions is ordered as
  ## the end's row of `ports.EndPolicies` says. An authority end terminates:
  ## `endRoute` answered the Requests not yet admitted NOT_AUTHORISED and left
  ## the admitted ones unanswered, then ProtocolError NOT_AUTHORISED and close,
  ## at which the consumer fails those TRANSPORT_ERROR (TRANSPORT l.966-979;
  ## RUNTIME l.1271; P5 Q3 (a)). An end that leaves no usable session closes at
  ## once. A readiness end drains: no new admission, what was admitted answers
  ## until the bound, then ProtocolError NOT_READY and close (TRANSPORT l.977; K13).
  discard st.tickets.revokeRoute(r.id)
  if r.mode == rmRemoteTransport:
    # [G414] A remote session with no leg yet has nothing to order: its
    # connection is closed. One with a leg ends with it, as below, so what
    # the leg's end sends reaches the peer first.
    var waiting: seq[RemoteSession]
    for rs in st.remoteSessions.values:
      if rs.route == r.id and rs.leg.isNone:
        waiting.add(rs)
    for rs in waiting:
      st.endRemoteSession(rs, endOfRoute(r), close = true)
  let policy = EndPolicies[st.routeEnd(r)]
  let deadline = st.drainDeadline(r, policy.bound)
  if policy.order != soClose: # that one has no provider's side any more
    st.cutLater(r, policy.bound, deadline)
  if r.sessions.len == 0:
    return
  for conn in r.sessions:
    let s = st.sv.session(conn)
    if s.isNil:
      continue
    case policy.order
    of soTerminate:
      for c in st.sv.terminate(s):
        markSent(asyncOf(c))
    of soClose:
      st.sv.close(s)
    of soDrain:
      st.sv.drain(s, deadline)

when defined(lcnTestHooks):
  var cancelMarkDelayMs: Atomic[int]

  proc setCancelMarkDelayForTests*(ms: int) =
    ## Once a route's or a session's end has decided its admitted calls, and
    ## again once it has marked them cancelled, the Runtime thread waits `ms`
    ## before it goes on; 0 turns it off. A cancel forwarded to a hosted
    ## provider meanwhile must not overtake what the end ordered.
    cancelMarkDelayMs.store(ms)

  proc endOrderPause(calls: int) =
    let late = cancelMarkDelayMs.load
    if late > 0 and calls > 0:
      sleep(late)

proc endRoute(st: State, r: Route, state: RouteState, failure: Opt[RouteFailureCode]) =
  ## [SPEC RUNTIME §7.5, §9.3 l.3123; INTERFACE §2.5] The route takes no
  ## new calls, its subscriptions are deactivated, and each handle observing
  ## it gets its terminal callback once, on a worker. The invocations admitted
  ## through it are marked cancelled (INTERFACE l.2060-2061) and learn its end
  ## cause under their ticket's lock (RUNTIME l.1212). A revoked or expired
  ## route ends its asynchronous calls at once (`endByRoute`: an admitted one
  ## TRANSPORT_ERROR, l.1271); a closed or failed one lets them complete
  ## (`invoke.endedByRoute`).
  if r.isTerminal:
    return
  let before = r.state
  r.terminate(state, failure)
  st.routeEndedRc(r, before)
  st.linksEnded(r)
  if state == rtRevoked and r.calls.len > 0:
    # [SPEC CA l.947-948; CAP-0193, CAP-0194; I85] Provider code already
    # running cannot be interrupted: its invocation is marked cancelled, no
    # response is committed through the route, and the limitation is kept.
    st.diagnoseOf(
      r.consumer,
      onSessionFault,
      "calls still running when the route's authority was withdrawn",
      $r.calls.len & " admitted call(s) were still running in provider " & r.provider &
        " when route " & r.id &
        "'s authority was withdrawn; their invocations are marked cancelled and commit no response",
    )
  for t in r.calls:
    let ticket = cast[ptr CallTicket](t)
    withLock ticket.lock:
      ticket.endCode = ord(r.endCode)
  for p in r.subs:
    deactivate(subOf(p))
  # [IMPL; I91] What the Runtime answers and orders for the route's calls goes
  # out before any of them is marked cancelled: a hosted provider's host gets
  # its call's cancel behind the session's terminate (`hostcall`), which ends
  # the host's own invocations (`host/endpoint`), so a provider that returns
  # because it was cancelled cannot commit its own Response through a revoked
  # route (RUNTIME l.1212; TRANSPORT l.966-979).
  if r.state == rtRevoked:
    for a in st.records:
      if not a.rc and a.route == r.id and not a.terminal:
        st.endByRoute(a)
  when defined(lcnTestHooks):
    endOrderPause(r.calls.len)
  if r.mode in {rmLocalTransport, rmRemoteTransport}:
    st.endTransported(r)
  for t in r.calls:
    cast[ptr CallTicket](t).cancelled.store(true)
  for a in st.records:
    if not a.rc and a.route == r.id:
      st.cancelInvocation(a)
  when defined(lcnTestHooks):
    endOrderPause(r.calls.len)
  for h in r.handles:
    scheduleEnd(h, r.endCode)
    st.dispatch(Job(id: st.nextJobId(), kind: jkObserveEnd, handle: h))
  st.endRegsGone(r.consumer, r.handles.len)
  r.handles.setLen(0)
  st.settle(r)

proc releaseSrcReauthWaiters(st: State, r: Route) {.gcsafe.}

proc endSrcRoute(
    st: State, r: Route, state: RouteState, failure: Opt[RouteFailureCode]
) =
  ## [G416] Terminates a source-side remote route in `st.srcRoutes` without
  ## touching local `st.routes` / `list_routes` / `st.ended`.
  if r.isNil or r.isTerminal:
    return
  r.terminate(state, failure)
  let k = (r.consumer, r.id)
  st.srcTimed.excl(k)
  st.srcProactive.excl(k)
  st.linksEnded(r, remoteSrc = true)
  for h in r.handles:
    scheduleEnd(h, r.endCode)
    st.dispatch(Job(id: st.nextJobId(), kind: jkObserveEnd, handle: h))
  st.endRegsGone(r.consumer, r.handles.len)
  r.handles.setLen(0)
  st.releaseSrcReauthWaiters(r)

proc endFacadeRoutes(st: State, provider: string, failure: RouteFailureCode) =
  ## [SPEC RUNTIME l.3121-3122, l.2444; RUN-0580, RUN-0610; G697] The routes
  ## directly backed by facade `provider` fail with the cause, in the source
  ## actor and here, before what ended them is answered: no later call is
  ## admitted on them, and the end of their connections is not their cause.
  if st.shared.remoteSrc == nil or st.shared.remoteSrcHooks.endFacadeRoutes == nil:
    return
  for x in st.shared.remoteSrcHooks.endFacadeRoutes(st.shared.remoteSrc, provider):
    if x notin st.srcRoutes:
      # [SPEC RUNTIME l.3548 (RUN-1049)] Its first materialization may be past
      # the source actor and not here yet (`materializeRemote`).
      st.srcRoutes[x] =
        Route(id: x.route, consumer: x.consumer, mode: rmLocalTransport, state: rtReady)
    st.endSrcRoute(st.srcRoutes.getOrDefault(x), rtFailed, Opt.some(failure))

proc routesFollow(st: State, x: Inst) =
  ## [SPEC RUNTIME §3.4 l.589-591, §9.3 l.3121] A provider that is no longer
  ## `ready` fails its routes; a consumer that is no longer live closes its
  ## routes during any stop (explicit, enforcement, reconciliation or
  ## shutdown; RUN-1093) and fails them when it enters `error`.
  if x.state != msReady:
    # [plan §2.5] Its endpoints take no new connection (L3).
    st.sv.stopServingRealization(x.id)
  if x.state notin {msLoaded, msReady}:
    for r in st.srcRoutes.values:
      if not r.isTerminal and r.consumer == x.id:
        if x.state == msError:
          st.endSrcRoute(r, rtFailed, Opt.some(rfConsumerUnavailable))
        else:
          st.endSrcRoute(r, rtClosed, Opt.none(RouteFailureCode))
  for r in st.routes.values:
    if r.isTerminal:
      continue
    if r.providerInstance == x.id and x.state != msReady:
      st.endRoute(r, rtFailed, Opt.some(rfProviderUnavailable))
    elif r.consumer == x.id and x.state notin {msLoaded, msReady}:
      if x.state == msError:
        st.endRoute(r, rtFailed, Opt.some(rfConsumerUnavailable))
      else:
        st.endRoute(r, rtClosed, Opt.none(RouteFailureCode))

proc releaseCallers(st: State, x: Inst) =
  ## [IMPL] Runtime Control calls of `x` still waiting for another instance
  ## (`start_module`, `stop_module`) end with NOT_READY once its binding is
  ## invalidated (§3.4 l.594-596), so its threads can return.
  for y in st.instances.values:
    let pe = y.pendingExec
    if pe != nil:
      var waiting: seq[Waiter]
      for w in pe.waiters:
        if w.origin == x.id:
          w.reply.answerError(ecNotReady, "the Runtime Control binding is invalidated")
        else:
          waiting.add(w)
      pe.waiters = waiting
      var joined: seq[OpCtx]
      for op in pe.joined:
        if not op.q.origin.host and op.q.origin.instance == x.id:
          op.q.reply.answerError(
            ecNotReady, "the Runtime Control binding is invalidated"
          )
        else:
          joined.add(op)
      pe.joined = joined
    if y.attempt != nil:
      var kept: seq[Waiter]
      for w in y.attempt.waiters:
        if w.origin == x.id:
          w.reply.answerError(ecNotReady, "the Runtime Control binding is invalidated")
        else:
          kept.add(w)
      y.attempt.waiters = kept
    var kept: seq[StopWaiter]
    for w in y.stopWaiters:
      if w.origin == x.id:
        w.reply.answerError(ecNotReady, "the Runtime Control binding is invalidated")
      else:
        kept.add(w)
    y.stopWaiters = kept

# Commits --------------------------------------------------------------------------

func storedForm(x: Inst): StoredInstance =
  ## `x` as the store keeps it.
  result = StoredInstance(
    instance: x.id,
    providerId: x.providerId,
    created: x.created,
    record: x.record,
    state: x.state,
    failure: x.failure,
    revision: x.revision,
    intent: x.intent,
    packagePin: x.packagePin,
    packageSelection: x.packageSelection,
    groupLocks: x.groupLocks,
    groupHosted: x.groupHosted,
    soloHosted: x.soloHosted,
    neverStarted: x.neverStarted,
    stateFloor: x.stateFloor,
  )
  if x.intent == inRequested:
    result.intentRevision = x.intentRevision
    result.origin = x.intentOrigin
    result.startReceipt = x.startReceipt
  if x.state == msStopping:
    # [G357] so a stop completed at the next open keeps it (l.3613)
    result.enforced = x.enforced

func factsOfRetired(st: State, id: string): Opt[RetiredFacts] =
  if id in st.kept:
    Opt.some(st.kept.getOrDefault(id))
  else:
    Opt.none(RetiredFacts)

proc assignmentInUse(st: State, assignment: string, skip = ""): Opt[string] {.gcsafe.}

proc snapshot(st: State): Snapshot =
  ## The persistent state as it is now (store.cddl).
  result = Snapshot(
    runtimeInstanceId: st.runtimeId,
    epoch: st.epoch,
    completedShutdown: st.completedShutdown,
    retirements: st.retirements,
  )
  for x in st.instances.values:
    if st.storedAs.isSome and st.storedAs.get.instance == x.id:
      result.instances.add(st.storedAs.get)
    else:
      result.instances.add(x.storedForm)
  for id, assignment in st.tombstones:
    result.retired.add(
      RetiredId(
        instance: id,
        stateAssignment: assignment,
        hostLocks: st.leftLocks.getOrDefault(id),
        facts: st.factsOfRetired(id),
        purgedAt:
          if id in st.purged:
            Opt.some(st.purged.getOrDefault(id))
          else:
            Opt.none(uint64),
      )
    )
  for assignment, at in st.purgedNames:
    # [G1524] An entry goes when an instance takes its name.
    if st.assignmentInUse(assignment).isNone:
      result.purged.add(PurgedName(assignment: assignment, purgedAt: at))
  result.createKeys = st.createKeys

when defined(lcnTestHooks):
  proc checkStoredForTests(st: State, snap: Snapshot, isWritten: bool) =
    ## [G1431] In every test: outside a shutdown each execution revision is on the disk
    ## by itself, so a write takes an instance on by one revision at most, and none away
    ## whose change still waits. Not so after a write that failed: the next one covers what
    ## was held back (I82).
    if isWritten and not st.shuttingDown and not st.storeFailed:
      for c in st.waiting:
        doAssert st.instances.getOrDefault(c.inst.id) == c.inst,
          "one write takes " & c.inst.id & " away and its last change with it"
      for s in snap.instances:
        let before = st.stored.getOrDefault(s.instance, s).revision
        doAssert s.revision <= before + 1,
          "one write takes " & s.instance & " from revision " & $before & " to " &
            $s.revision
    if isWritten:
      st.stored.clear()
      for s in snap.instances:
        st.stored[s.instance] = s

  proc checkOwnedForTests(st: State, x: Inst, a: Attempt) =
    ## [SPEC RUNTIME l.3945 at 513c8faa] In every test: the store names what must be cleaned
    ## up after the attempt `a`, before its realization is requested.
    if not st.store.isPersistent:
      return
    let s = st.stored.getOrDefault(x.id)
    var owned = s.instance == x.id and s.state == msLoaded and s.revision == x.revision
    if x.record.strategy == stHostedDynamic and st.shared.hosts != nil:
      owned =
        owned and
        (if a.hostGroup.isSome: a.groupLockName in s.groupLocks
        else: s.soloHosted)
    doAssert owned, "the realization of " & x.id & " is requested before it is stored"
    st.shared.ownedSeenForTests += 1

proc persist(st: State): Result[void, string] =
  if not st.store.isPersistent:
    return ok()
  let began = getMonoTime()
  let snap = st.snapshot()
  result = st.store.write(snap)
  when defined(lcnTestHooks):
    st.checkStoredForTests(snap, result.isOk)
  inc st.shutdownWrites
  st.shutdownWriteTime += getMonoTime() - began

proc settleWaiting(st: State, isWritten: bool) {.gcsafe.}
proc beforeAccepted(st: State, x: Inst) {.gcsafe.}
proc afterAccepted(st: State, x: Inst) {.gcsafe.}
proc restore(x: Inst, s: Saved) {.gcsafe.}

proc storeFailure(st: State, error: string) =
  ## [IMPL] Changes are held back until a write succeeds (I82).
  if not st.storeFailed:
    st.diagnose(NotPersisted & ": " & error, warn = true)
  st.storeFailed = true
  st.nextStoreTry = getMonoTime() + StoreRetry
  st.settleWaiting(isWritten = false)

when defined(lcnTestHooks):
  var exposedTo: File

  proc logExposedForTests*(path: string) =
    ## [G1431] From now on each change is a line of `path` at the moment when it is
    ## exposed, for a test that ends the process at any point. Before the first engine.
    doAssert exposedTo.open(path, fmAppend)

  proc noteExposedForTests(v: InstanceView) =
    if exposedTo != nil:
      try:
        exposedTo.write(
          v.instance & " " & $v.execution.revision & " " & $ord(v.state) & "\n"
        )
        exposedTo.flushFile()
      except IOError:
        discard

proc expose(st: State, x: Inst, v: InstanceView) =
  ## The change that left `x` as `v` joins the ordered log (§9.1 l.1748).
  when defined(lcnTestHooks):
    noteExposedForTests(v)
  # [G1397] A later change of `x` may still wait for its own turn.
  x.pending = v.execution.revision != x.revision
  if st.store.isPersistent:
    x.shown = v
  inc st.serial
  if st.changes.len >= MaxRetainedChanges:
    st.changes.delete(0)
  st.changes.add(StateChange(serial: st.serial, view: v))
  # [C19; G178] The one point where a committed change becomes observable.
  st.observedRc(x, v)

proc holdBack(st: State, x: Inst) =
  ## [I82; G1397] A failed write left `x`'s change unexposed. The next exposure of
  ## `x` shows it as its last change left it, so that one gives it its place.
  let i = st.held.find(x)
  if i >= 0:
    st.held.delete(i)
  st.held.add(x)

proc settleWaiting(st: State, isWritten: bool) =
  ## [G1397] A state write succeeded or failed, for the changes that waited for
  ## one: whichever write it was, as each holds the whole state. Written, they are
  ## exposed one by one, in the order of their commits, and the answers put aside
  ## are given. Otherwise they are held back as after any failed write, and those
  ## answers are MODULE_ERROR (I82). [G1431] A change that accepts is undone then, not
  ## held back. What it permits, or its refusal, follows in `actOnOutcomes`.
  st.writeOwed = false
  let waiting = move st.waiting
  when defined(lcnTestHooks):
    if isWritten and waiting.len > st.shared.mostSharedForTests.load:
      st.shared.mostSharedForTests.store(waiting.len)
  if not isWritten:
    # [G1431] The latest first, so that each is as it was before all of them.
    for i in countdown(waiting.high, 0):
      if waiting[i].accepts != nil:
        waiting[i].inst.restore(waiting[i].saved)
  for c in waiting:
    c.inst.awaitsWrite = false
    c.inst.accepting = false
    if not isWritten and c.accepts == nil:
      st.holdBack(c.inst)
  if isWritten:
    for c in waiting:
      if c.accepts == nil:
        st.expose(c.inst, c.view)
      else:
        st.beforeAccepted(c.inst)
        st.expose(c.inst, c.view)
        st.afterAccepted(c.inst)
  let refused =
    if isWritten:
      Opt.none(EngineError)
    else:
      Opt.some(engineError(ecModule, NotPersisted))
  for c in waiting:
    if c.accepts != nil:
      c.inst.toBegin = true
      let turn =
        case c.view.state
        of msLoaded: otAttempt
        of msReady: otReady
        of msUnloaded, msStopping, msError: otOther
      st.outcomes[turn].add((c.inst, c.accepts, refused))
  for c in waiting:
    let owed = move c.inst.owedAnswers
    for a in owed:
      if isWritten:
        a.reply.answer(a.given)
      else:
        a.reply.answerError(ecModule, NotPersisted)

proc written(st: State, x: Inst) =
  ## A write succeeded: every change held back is exposed, one entry per
  ## instance, in the order of the commits, then those that waited for a shared
  ## write, then `x`'s own (nil: none).
  if st.storeFailed:
    st.storeFailed = false
    st.diagnose("the execution state is persisted again")
    let held = move st.held
    for y in held:
      # Not one that this write retires (RUN-1012).
      if y.pending and not y.awaitsWrite and y != x and
          st.instances.getOrDefault(y.id) == y:
        st.expose(y, y.view)
  st.settleWaiting(isWritten = true)
  if x != nil and x.pending:
    st.expose(x, x.view)

func sharesWrites(st: State): bool =
  ## [IMPL-DECISION G1397, G1431] Whether the changes committed in one pass of the
  ## Runtime thread share one state write: always, but for what happens before the first
  ## pass and after a completed shutdown.
  st.inPass and not st.shutdownDone and st.store.isPersistent

func putsAside(st: State): bool =
  ## [IMPL-DECISION G1431] Whether a message that permits something waits for the end of
  ## the pass. Never in a shutdown, which starts nothing.
  st.sharesWrites and not st.shuttingDown and not st.together

proc owedFromNow(st: State) =
  ## The bound (`SharedWriteBound`) runs from the oldest change or message that waits.
  if st.writeOwed or st.aside.len > 0:
    return
  st.writeOwedSince = getMonoTime()
  when defined(lcnTestHooks):
    if st.boundOffForTests:
      st.writeOwedSince = st.writeOwedSince + HoldLimitForTests

proc oweWrite(st: State) =
  st.owedFromNow()
  st.writeOwed = true

proc putAside(st: State, message: Aside) =
  ## [IMPL-DECISION G1431] `message` is handled at the end of the pass, with the others
  ## put aside and in the order they came. It must judge everything again then: other
  ## messages are handled first.
  st.owedFromNow()
  st.aside.add(message)

func isTaking(x: Inst): bool =
  ## [G1431] `ready` is written and exposed, and its own turn, in which it takes the
  ## attempt's services, comes next.
  x.state == msReady and x.services.isNil and x.attempt != nil

func isAccepting(x: Inst): bool =
  ## [G1431] An accepting change of `x` waits for its write, or for what follows from it.
  x.accepting or x.toBegin

func awaitsTurn(st: State, x: Inst): bool =
  ## [IMPL-DECISION G1431] Whether a lifecycle request for `x` cannot be handled yet: an
  ## earlier one is put aside, or what it did is not written. So the requests for one
  ## instance keep their order: a stop never overtakes the start before it.
  x.isAccepting or (x.turns > 0 and st.putsAside)

func ranOut(a: AuthzAnswer, wall: uint64): bool =
  ## [CAP-0260, CAP-0342] The decision's validity has ended.
  a.validUntil.isSome and wall >= a.validUntil.get

proc wallNow(st: State): uint64 {.gcsafe.}

func taken(st: State, a: AuthzAnswer): AuthzAnswer =
  ## [G1434] `a` as the engine takes it now (`holds`).
  result = a
  result.takenAt = (st.gen, st.invalidations)

proc holds(st: State, a: AuthzAnswer): bool =
  ## [IMPL-DECISION G1434; SPEC CA l.642, l.643, l.927 at 513c8faa] Whether an answer that
  ## waited since it was `taken` may still be used: neither the authority nor its answers
  ## changed meanwhile (CAP-0343), and its validity has not ended (CAP-0342), also not
  ## before the clock was set back.
  a.takenAt == (st.gen, st.invalidations) and not a.ranOut(st.wallNow) and
    not st.cache.isRetired(a.decisionId)

proc dropStale(st: State, op: OpCtx) =
  ## [IMPL-DECISION G1431, G1434; SPEC CA l.1308 at 513c8faa] An operation is about to run
  ## again. Of the decisions it has, those that do not hold any more are dropped, and are
  ## asked for again when it needs them. The call's record names none of them.
  var stale: seq[string]
  for key, a in op.decided:
    if not st.holds(a):
      stale.add(key)
  if stale.len == 0:
    return
  for key in stale:
    op.decided.del(key)
  forgetCapture(cast[pointer](op.q.reply))

proc takeTurn(st: State, x: Inst, handler: Aside) =
  ## [IMPL-DECISION G1431] A lifecycle request for `x` is put aside: `handler` handles it
  ## from the top, with the decisions that the operation has and that still hold then.
  let op = st.op
  inc x.turns
  st.putAside(
    proc() =
      dec x.turns
      if op != nil:
        st.dropStale(op)
      let other = st.op
      st.op = op
      handler()
      st.op = other
  )

proc enters(st: State, x: Inst) =
  ## Into the inventory, as its last.
  inc st.places
  x.place = st.places
  st.instances[x.id] = x

proc writeShared(st: State) =
  ## [G1397] The state write of a pass, if one is due.
  if not st.writeOwed:
    return
  let w = st.persist()
  if w.isOk:
    st.written(nil)
  elif st.waiting.len > 0:
    st.storeFailure(w.error)
  else:
    st.writeOwed = false # only pruned locks, as `locksPruned` alone

proc writeEarlier(st: State, x: Inst): bool =
  ## [IMPL-DECISION G1431; SPEC RUNTIME l.3668 at 513c8faa] `x` changes again while its
  ## change before waits for a write. Outside a shutdown that one is written first, with `x`
  ## as it left it, so that each revision is on the disk with its own state. True when that
  ## was done.
  if not x.awaitsWrite or st.shuttingDown:
    return false
  for i in countdown(st.waiting.high, 0):
    if st.waiting[i].inst == x:
      st.storedAs = st.waiting[i].stored
      break
  st.writeShared()
  st.storedAs.reset()
  not st.storeFailed

proc locksPruned(st: State) =
  ## Group locks left the record of an instance: written, now or with what else
  ## this pass changed [G1397]. Nobody waits for it, so a failure is not reported.
  if st.sharesWrites:
    st.oweWrite()
  else:
    discard st.persist()

proc retryStore(st: State) =
  ## [IMPL] While writes fail: every second, and before every lifecycle
  ## request.
  if not st.storeFailed:
    return
  let w = st.persist()
  if w.isErr:
    st.storeFailure(w.error)
  else:
    st.written(nil)

when defined(lcnTestHooks):
  import std/exitprocs

  const LifecycleTable = [
    # [SPEC RUNTIME §3.4 l.517-526] the ten transitions; RUN-1091: no other.
    (msUnloaded, msLoaded),
    (msLoaded, msReady),
    (msLoaded, msError),
    (msLoaded, msStopping),
    (msReady, msStopping),
    (msReady, msError),
    (msStopping, msUnloaded),
    (msStopping, msError),
    (msError, msLoaded),
    (msError, msStopping),
  ]

  var
    offTable: Atomic[int] ## commits whose pair is outside the table
    firstOffTable: Atomic[int] ## the first such pair: from * 8 + to + 1

  proc lifecycleOffTableForTests*(): int =
    ## [RUN-1091] How many commits in this process made a transition the
    ## lifecycle table does not list; every test binary exits 1 when any did.
    offTable.load

  proc offTableReport() {.
      noconv, lcnOwnRuntime: "an exit procedure: the exiting thread"
  .} =
    let n = offTable.load
    if n > 0:
      let f = firstOffTable.load - 1
      try:
        stderr.writeLine(
          "[RUN-1091] " & $n &
            " commit(s) made a transition outside the lifecycle table; the first: " &
            $ModuleState(f div 8) & " -> " & $ModuleState(f mod 8)
        )
      except IOError:
        discard
      setProgramResult(1)

  addExitProc(offTableReport)

  proc tableCheck(st: State, x: Inst) =
    ## [RUN-1091; P5a §1.5] Every committed state change is a row of the
    ## table. A commit with no state change, and `accept`'s rollback, are not
    ## transitions; restore is not one of a live instance (Q-r A5).
    if x.state == x.tableState:
      return
    if (x.tableState, x.state) notin LifecycleTable:
      discard offTable.fetchAdd(1)
      var none = 0
      discard
        firstOffTable.compareExchange(none, ord(x.tableState) * 8 + ord(x.state) + 1)
      st.diagnose(
        "[RUN-1091] " & x.id & ": " & $x.tableState & " -> " & $x.state &
          " is not in the lifecycle table",
        warn = true,
      )
    x.tableState = x.state

proc commit(st: State, x: Inst) =
  ## Records one committed change that follows from an operation, a failure
  ## or cleanup: the execution revision advances (§9.3 l.3368-3369), the
  ## routes that depend on the instance follow it and its callers are
  ## released, at once (withdrawal never waits for a write, l.3371); then the
  ## store is written, then the change is exposed. When the write fails the
  ## change is held back (I82). [G1397, G1431] The write is the one that all changes of
  ## the pass share (`writeShared`).
  inc x.revision
  st.stepCommitted.incl(x.id)
  when defined(lcnTestHooks):
    st.tableCheck(x)
  if x.state != msStopping:
    x.stopDeadline = Opt.none(MonoTime)
  x.pending = true
  st.routesFollow(x)
  if x.state notin {msLoaded, msReady}:
    st.releaseCallers(x)
    st.endRcSubs(x)
  if st.sharesWrites:
    when defined(lcnTestHooks):
      doAssert not x.accepting, "a change of " & x.id & " follows one not yet accepted"
    discard st.writeEarlier(x)
    st.waiting.add(
      WaitingChange(
        inst: x,
        view: x.view,
        stored:
          if st.shuttingDown:
            Opt.none(StoredInstance)
          else:
            Opt.some(x.storedForm),
      )
    )
    x.awaitsWrite = true
    st.oweWrite()
    return
  let w = st.persist()
  if w.isErr:
    st.storeFailure(w.error)
    st.holdBack(x)
    return
  st.written(x)

func save(x: Inst): Saved =
  Saved(
    record: x.record,
    state: x.state,
    failure: x.failure,
    revision: x.revision,
    intent: x.intent,
    intentRevision: x.intentRevision,
    intentOrigin: x.intentOrigin,
    startReceipt: x.startReceipt,
    current: x.current,
    provider: x.provider,
    pending: x.pending,
    soloHosted: x.soloHosted,
    neverStarted: x.neverStarted,
  )

proc restore(x: Inst, s: Saved) =
  x.record = s.record
  x.state = s.state
  x.failure = s.failure
  x.revision = s.revision
  x.intent = s.intent
  x.intentRevision = s.intentRevision
  x.intentOrigin = s.intentOrigin
  x.startReceipt = s.startReceipt
  x.current = s.current
  x.provider = s.provider
  x.pending = s.pending
  x.soloHosted = s.soloHosted
  x.neverStarted = s.neverStarted

const Exhausted = "the execution revision is exhausted"

func exhausted(st: State, revision: uint64): bool =
  ## [SPEC RUNTIME l.3371; IMPL] This start's accepting commits for the
  ## instance reached the budget (I82).
  (revision and RevisionMask) >= st.budget

proc beforeAccepted(st: State, x: Inst) =
  ## An accepting change is written and about to be exposed.
  st.stepCommitted.incl(x.id)
  when defined(lcnTestHooks):
    st.tableCheck(x)
  if x.state != msStopping:
    x.stopDeadline = Opt.none(MonoTime)
  if x.state notin {msLoaded, msReady}:
    st.endRcSubs(x) # [G178] before the change is exposed

proc afterAccepted(st: State, x: Inst) =
  ## It is exposed.
  st.routesFollow(x)
  if x.state notin {msLoaded, msReady}:
    st.releaseCallers(x)

proc accept(st: State, x: Inst, saved: Saved, exempt = false): Opt[EngineError] =
  ## [SPEC RUNTIME §9.3 l.3369, l.3371; IMPL] Records a change that accepts an
  ## operation: written before it is exposed and before anything it permits
  ## happens. When the revision is exhausted (unless `exempt`) or the write
  ## fails, `x` is as it was (`saved`) and the error is returned (I82).
  if not exempt and st.exhausted(saved.revision):
    x.restore(saved)
    return Opt.some(engineError(ecModule, Exhausted))
  inc x.revision
  x.pending = true
  var saved = saved
  if st.writeEarlier(x):
    saved.pending = false
  let w = st.persist()
  if w.isErr:
    x.restore(saved)
    st.storeFailure(w.error)
    return Opt.some(engineError(ecModule, NotPersisted))
  st.beforeAccepted(x)
  st.written(x)
  st.afterAccepted(x)
  Opt.none(EngineError)

proc acceptThen(st: State, x: Inst, saved: Saved, exempt: bool, accepts: Accepted) =
  ## [IMPL-DECISION G1431; SPEC RUNTIME l.3668, l.3670 at 513c8faa] `accept`, and then
  ## `accepts` with its refusal, if any. While changes are gathered (`together`) both come after the
  ## write that they share: nothing that this change permits happens before, and the
  ## caller does nothing more.
  if not st.together:
    accepts(st.accept(x, saved, exempt))
    return
  if not exempt and st.exhausted(saved.revision):
    x.restore(saved)
    accepts(Opt.some(engineError(ecModule, Exhausted)))
    return
  inc x.revision
  x.pending = true
  var saved = saved
  if st.writeEarlier(x):
    saved.pending = false
  x.awaitsWrite = true
  x.accepting = true
  st.waiting.add(WaitingChange(inst: x, view: x.view, accepts: accepts, saved: saved))
  st.oweWrite()

func hasOutcomes(st: State): bool =
  for turn in OutcomeTurn:
    if st.outcomes[turn].len > 0:
      return true

proc actOnOutcomes(st: State) =
  ## [G1431] After a shared write: what each accepting change permits begins, or its
  ## refusal is answered, in the order of `OutcomeTurn`. One of them may call this again,
  ## for those after it.
  while true:
    var turn = otAttempt
    while st.outcomes[turn].len == 0:
      if turn == high(OutcomeTurn):
        return
      inc turn
    let (x, accepts, refused) = st.outcomes[turn][0]
    st.outcomes[turn].delete(0)
    x.toBegin = false
    when defined(lcnTestHooks):
      if turn == otOther:
        for y in st.instances.values:
          doAssert not (y.toBegin and y.state in {msLoaded, msReady}),
            "[G1431] " & x.id & " is judged before " & y.id & " has begun"
    accepts(refused)

proc writeGathered(st: State) =
  ## [G1431] The write that the gathered changes share, and what follows from it.
  st.together = false
  st.asideGroups.clear()
  st.writeShared()
  st.actOnOutcomes()

proc dropGathered(st: State, why: EngineError) =
  ## [IMPL-DECISION G1435] Not written after all: each gathered change is undone as after
  ## a failed write, and is told `why`. Nothing of them is on the disk or was exposed.
  st.together = false
  st.asideGroups.clear()
  st.writeOwed = false
  let waiting = move st.waiting
  var gathered: seq[WaitingChange]
  for c in waiting:
    if c.accepts == nil:
      st.waiting.add(c) # follows from something else, and is written with the next
      st.writeOwed = true
    else:
      gathered.add(c)
  for i in countdown(gathered.high, 0):
    gathered[i].inst.restore(gathered[i].saved)
  for c in gathered:
    c.inst.awaitsWrite = false
    c.inst.accepting = false
  for c in gathered:
    c.accepts(Opt.some(why))

# Module configuration (step 9; DECISIONS I87) --------------------------------------

func configurable(x: Inst): bool =
  ## [SPEC CONFIG §2] Its declaration has a configuration-schema binding.
  x.record.configuration.isSome

func addressOf(st: State, id: string): LogosNSRuntimeModuleInstanceAddress =
  ## [G413] A forwarded consumer's names its own Runtime.
  let p = consumerParts(st.runtimeId, id)
  LogosNSRuntimeModuleInstanceAddress(
    runtime_instance_id: p.runtime, module_instance_id: p.instance
  )

proc publishConfig(st: State, x: Inst) =
  ## [SPEC CONFIG l.335-342; C29] After every committed revision change, in
  ## revision order: the summary, never a value (CFG-0106, CFG-0108).
  if st.rcByEvent[reConfigurationState].len == 0:
    return
  st.publishRc(
    reConfigurationState,
    instanceSubject(x.record.module, x.id),
    encode(
      LogosNSRuntimeControlConfigurationStateChangedEvent(
        target: st.addressOf(x.id), state: summary(x.config)
      )
    )
      .get(newSeq[byte]()),
  )

proc persistConfig(st: State, x: Inst, next: ConfigState): Opt[EngineError] =
  ## [SPEC CONFIG §3 l.94; I87] A revision change of `x`'s configuration:
  ## written to its `cfg` side record before it is exposed, then taken and
  ## published. On a failed write nothing changes: MODULE_ERROR.
  if x.awaitsWrite:
    st.writeShared() # [G1431] a change of the instance before it is exposed before it
  let bytes = configBytes(next).valueOr:
    return Opt.some(engineError(ecModule, "the configuration state cannot be encoded"))
  st.store.putSide(ConfigSide, x.id, bytes).isOkOr:
    st.diagnose("the configuration of " & x.id & " was not written: " & error)
    return Opt.some(engineError(ecModule, ConfigNotPersisted))
  x.config.adopt(next)
  st.publishConfig(x)
  Opt.none(EngineError)

# Permission settings (DECISIONS I93) ----------------------------------------------

func profiled(st: State): bool =
  ## [I93; G279] A permission profile is selected; without one, settings keep
  ## the constant form (G229).
  st.profile.selected

proc publishSettings(st: State, x: Inst) =
  ## [SPEC RUNTIME l.2531-2532; RUN-0482] After every committed settings
  ## change, in commit order; delivery is authorized per subscriber and
  ## target as every Runtime Control event's is.
  if st.rcByEvent[rePermissionSettings].len == 0:
    return
  st.publishRc(
    rePermissionSettings,
    instanceSubject(x.record.module, x.id),
    encode(
      LogosNSRuntimeControlPermissionSettingsChangedEvent(
        target: st.addressOf(x.id), state: x.settings.toRc
      )
    )
      .get(newSeq[byte]()),
  )

proc persistSettings(st: State, x: Inst, next: SettingsState): Opt[EngineError] =
  ## [SPEC RUNTIME l.2514; I93] A settings change of `x`: written to its `prm`
  ## side record before it is exposed (RUN-0477), then taken and published.
  ## On a failed write nothing changes: MODULE_ERROR.
  if x.awaitsWrite:
    st.writeShared() # [G1431] as in `persistConfig`
  let bytes = prmBytes(next).valueOr:
    return Opt.some(engineError(ecModule, "the permission settings cannot be encoded"))
  st.store.putSide(PrmSide, x.id, bytes).isOkOr:
    st.diagnose("the permission settings of " & x.id & " were not written: " & error)
    return Opt.some(engineError(ecModule, SettingsNotPersisted))
  x.settings = next
  st.publishSettings(x)
  Opt.none(EngineError)

func overran(x: Inst): bool =
  ## [SPEC RUNTIME l.575, l.3702, l.3732; P5a §1.1] `cleanup-timeout` is
  ## recorded: on a stop still in progress past its deadline (`stopping`), or
  ## on `error` (a store an earlier build wrote, G357).
  x.state in {msStopping, msError} and x.failure.isSome and
    x.failure.get.kind == fkCleanupTimeout

func forcedEnd(st: State, x: Inst): bool =
  ## [IMPL-DECISION G285 amended; G269; 4b-4 plan R25] The Runtime's supervision
  ## ends `x`'s Module Host by force, in the same engine turn as what it
  ## follows, and its realization stays until that end is confirmed: past
  ## the stop deadline or the shutdown grace (`cleanup-timeout`), or after
  ## the Module Loader's loss (`loaderLost` ends every host it owned).
  if not x.hosted or x.hostOf.isNil:
    return false
  if x.overran:
    return true
  x.realization != nil and x.realization.lost and st.ldr.lost

func remainsOf(st: State, x: Inst): Remains =
  ## [G281, G285] What is left of `x`'s realization: none; one whose stop or
  ## cleanup can still establish absence; or one that may persist with the
  ## access it was admitted with (its stop deadline passed, its cleanup
  ## failed, or its Loader was lost). [4b-4 plan R25, R26] A hosted one whose
  ## host the Runtime ends by force can still establish absence: the forced
  ## end does (RUNTIME l.633, l.3683; owner batch C 13), so it is not one
  ## that may persist. Nor is a hosted instance whose Module Host of the
  ## previous run may still run (G275; owner batch C 11): nothing is known
  ## until its restart lock is taken. A hosted end that schedules no forced
  ## end (a cleanup failure, a lost answer while the Loader stays bound) may
  ## persist, as a direct one does.
  if x.prevHost:
    return rmRunning
  if x.attempt.isNil and x.realization.isNil and x.teardown == 0:
    return rmNone
  if st.forcedEnd(x):
    return rmRunning
  if x.realization != nil and x.realization.lost:
    return rmOverrun
  if x.overran or (
    x.state == msError and x.failure.isSome and x.failure.get.kind == fkCleanupFailed
  ):
    return rmOverrun
  rmRunning

proc settleSettings(st: State, x: Inst) =
  ## [SPEC RUNTIME l.2519, l.2528; G281, G285; plan §2.5] `pending` settings
  ## settle once no realization remains (`applied`, or `failed` for an
  ## inactive definition) or once one may persist past its deadline
  ## (`failed`; the instance keeps its classification). Written before it is
  ## published; a failed write holds it back, still `pending`, and it is
  ## tried again (`retrySettlements`). A `failed` result on an `unloaded`
  ## instance sets its `failure` to `permission-enforcement-failed` (R7).
  if not st.profiled or x.settings.application != saPending:
    return
  let to = x.settings.settled(st.remainsOf(x), st.profile, x.record.placement).valueOr:
    return
  st.writeShared() # [G1397] what settles them is exposed before they are
  var next = x.settings
  next.application = to
  if st.persistSettings(x, next).isSome:
    if st.unsettled.len == 0:
      st.nextSettleTry = getMonoTime() + SettingsRetry
    st.unsettled.incl(x.id)
    return
  st.unsettled.excl(x.id)
  x.reconciling = false
  if to == saFailed and x.state == msUnloaded:
    x.failure = Opt.some(Failure(kind: fkPermissionEnforcementFailed))
    st.commit(x)

proc retrySettlements(st: State, now: MonoTime) =
  if st.unsettled.len == 0 or now < st.nextSettleTry:
    return
  var due: seq[Inst]
  for id in st.unsettled:
    let x = st.instances.getOrDefault(id)
    if x != nil:
      due.add(x)
  st.unsettled.clear()
  for x in due:
    st.settleSettings(x)

proc settingsRefusal(st: State, x: Inst): Opt[EngineError] =
  ## [IMPL-DECISION G284 (S4b4-1; extends G168); CA l.360; RUNTIME l.2465,
  ## l.2519; plan §2.6] Before an execution decision is asked: `failed`
  ## settings, or `applied` ones lacking a minimum permission of the profile,
  ## refuse the start or recovery NOT_AUTHORISED, the state unchanged, intent
  ## and origin kept, `failure` naming why. No authority decision exists for
  ## it (R l.1661); a diagnostic line explains it. `pending` cannot be reached
  ## here (R5): NOT_READY. The Loader never comes here: its protected
  ## construction is its authorization (G253).
  if not st.profiled:
    return Opt.none(EngineError)
  var kind: FailureKind
  case x.settings.application
  of saPending:
    return
      Opt.some(engineError(ecNotReady, "the permission settings are being reconciled"))
  of saFailed:
    kind = fkPermissionEnforcementFailed
    st.diagnose("the permission settings of " & x.id & " failed: its start is refused")
  of saApplied:
    if st.profile.inactive(x.settings.permissions, x.record.placement):
      kind = fkPermissionEnforcementFailed
      st.diagnose(
        "the permission settings of " & x.id & " are not enforceable for placement " &
          (if x.record.placement.len > 0: x.record.placement else: "direct") &
          ": its start is refused"
      )
    else:
      let lacking = st.profile.missingFor(x.settings.permissions, x.record.placement)
      if lacking.len == 0:
        return Opt.none(EngineError)
      kind = fkAuthorityDenied
      st.diagnose(
        "the permission settings of " & x.id & " lack " & lacking.join(", ") &
          ": its start is refused"
      )
  if x.failure.isNone or x.failure.get.kind != kind:
    x.failure = Opt.some(Failure(kind: kind))
    st.commit(x)
  Opt.some(engineError(ecNotAuthorised, "execution is not authorised"))

proc initialFor(
    st: State, module, id: string, packageBacked = false, placement = ""
): seq[PermissionSetting] =
  ## [SPEC RUNTIME l.2468-2470; G110, G253, G1139; 5-8 D4; D1-C1] A new
  ## instance's protected initial settings: the Loader's construction gives the
  ## profile's minimum; else the entry naming the instance, else its module's
  ## entry, else for a non-sandbox package-backed instance
  ## `defaultPackagePermissions` when configured, else none. Sandboxed
  ## package-backed instances start with empty default-deny settings even when
  ## `defaultPackagePermissions` carries `host-ambient`.
  if id == LoaderInstanceId:
    return st.profile.minimum
  var byModule = Opt.none(seq[PermissionSetting])
  for e in st.cfg.initialSettings:
    if e.module != module:
      continue
    if e.instance == id:
      return e.permissions
    if e.instance.len == 0:
      byModule = Opt.some(e.permissions)
  if byModule.isSome:
    return byModule.get
  if packageBacked and placement != "sandbox" and st.cfg.defaultPackagePermissions.isSome:
    return st.cfg.defaultPackagePermissions.get
  newSeq[PermissionSetting]()

proc endAttempted(x: Inst) =
  ## [SPEC CONFIG §6 l.241-246 (CFG-0074, CFG-0075)] The attempt can no
  ## longer promote its snapshot: it is dropped and nothing else changes. A
  ## live application's snapshot ends with its own outcome.
  if x.configurable and x.config.attempted.isSome and x.apply.isNil:
    x.config.adopt(x.config.withoutAttempt)

proc releaseConfigs(st: State) =
  ## The engine ends: every configuration state's blobs are dropped.
  for x in st.instances.values:
    x.config.release()

# Lifecycle ----------------------------------------------------------------------

proc releaseWaiters(st: State, x: Inst) =
  ## Stop requests wait for `unloaded`. [I93; R11] Every path that ends an
  ## attempt, a realization or a teardown, or records that one overran,
  ## passes here once the end is recorded: pending permission settings settle
  ## (`settleSettings`, reading only `remainsOf`). Hosted ends come here too
  ## (4b-3's `hostEnded`). Calling it again, or on an end that settles
  ## nothing, is harmless.
  if x.state in {msUnloaded, msError}:
    for w in x.stopWaiters:
      w.reply.answerView(x)
    x.stopWaiters.setLen(0)
  st.settleSettings(x)

proc takeEnforced(x: Inst): Opt[Failure] =
  ## [G168 extended (I85)] What a stop reaching `unloaded` leaves as
  ## `failure`: the classification of an authority stop, once; none for any
  ## other stop (RUNTIME l.3611).
  result = x.enforced
  x.enforced = Opt.none(Failure)

proc completeStop(st: State, x: Inst) =
  ## [SPEC RUNTIME l.576, l.3611, l.3613] A stop whose cleanup completed,
  ## past its deadline or not: `unloaded`, committed. Its failure is the
  ## classification an enforcement stop leaves (`takeEnforced`); for a
  ## reconciliation stop whose settings settled `failed` at its overrun,
  ## `permission-enforcement-failed` (C4; settled on a `stopping` instance,
  ## `settleSettings` could not set it); otherwise none.
  x.state = msUnloaded
  x.failure = x.takeEnforced()
  if x.failure.isNone and x.intent == inRequested and st.profiled and
      x.settings.application == saFailed:
    x.failure = Opt.some(Failure(kind: fkPermissionEnforcementFailed))
  x.current = ""
  st.commit(x)

proc overrunNote(st: State, x: Inst): string =
  ## [IMPL; core-pm-stop] What still held `x` when its stop deadline passed:
  ## the calls still inside it, how many of them were marked cancelled and
  ## how many cancels reached its Module Host (`hostcall`), its Runtime
  ## Control handlers still running, and its own route handles still
  ## connecting (G953: a hosted one is listed from its admission, a direct one
  ## while its materialization waits). Counts only.
  var calls, cancelled, sent, connecting = 0
  for r in st.routes.values:
    if r.providerInstance == x.id:
      for t in r.calls:
        let ticket = cast[ptr CallTicket](t)
        inc calls
        if ticket.cancelled.load:
          inc cancelled
        if ticket.cancelSent.load:
          inc sent
  for l in st.links.values:
    if l.consumer == x.id and l.state == lkConnecting:
      inc connecting
  "the stop deadline of " & x.id & " passed with " & $calls &
    " call(s) still inside it (" & $cancelled & " marked cancelled, " & $sent &
    " cancel(s) sent to its Module Host), " & $x.rcHandlers &
    " Runtime Control handler(s) running and " & $connecting &
    " of its own route handle(s) still connecting"

proc recordOverrun(st: State, x: Inst, reason: string) =
  ## [SPEC RUNTIME l.575-577, l.3702, l.3732; P5a §1.1, §1.4] A stop past its
  ## deadline, or still `stopping` when the shutdown grace ends: the instance
  ## stays `stopping` and reports `cleanup-timeout` until the stop completes
  ## (`unloaded`, l.576) or its cleanup fails (`error`, l.577); nothing still
  ## in use is released. The revision advances (l.3368) and the stop waiters
  ## get the `stopping` view (G173); pending settings settle, as at any
  ## overrun (`releaseWaiters`, G285). Forced cleanup is requested: a hosted
  ## instance's Module Host is ended (l.3723); a direct one is named in the
  ## shutdown result (Q-r D4). An enforcement stop's classification is kept
  ## for its completion (l.3613; G168's replacing clause is gone).
  x.failure = Opt.some(Failure(kind: fkCleanupTimeout, reason: reason))
  x.stopDeadline = Opt.none(MonoTime)
  st.commit(x)
  for w in x.stopWaiters:
    w.reply.answerView(x)
  x.stopWaiters.setLen(0)
  st.releaseWaiters(x)
  x.endHost(reason)

func isLoader(st: State, x: Inst): bool =
  not st.ldr.inst.isNil and x == st.ldr.inst

proc cannotStart(st: State, why: string, said = "", code = ecModule) =
  ## `said`: `why` as a diagnostic gives it, when it holds a module's text.
  ## `code`: what the open answers [SPEC RUNTIME l.3939, l.3955].
  if st.ldr.cannotStart.isNone:
    st.ldr.cannotStart = Opt.some(why)
    st.ldr.cannotStartCode = code
    st.diagnose("the Module Loader cannot start: " & (if said.len > 0: said else: why))

proc unwire(st: State) =
  ## The Loader's protected wiring ends after its `_MODULE_destroy` returned,
  ## or when its attempt ended without a realization.
  if st.ldr.wired != nil:
    unwireLoader(st.ldr.wired)
    st.ldr.wired = nil

proc finishAttempt(st: State, a: Attempt, reportLeaked = false) =
  ## The attempt has nothing left to clean: its outcome is final.
  let x = a.inst
  a.phase = apDone
  if a.hostedEndpoint != 0 and x.hostedEndpoint != a.hostedEndpoint:
    # [RUN-0228] An endpoint no realization took is removed.
    st.sv.stopServing(a.hostedEndpoint)
  if a.systemEndpoint != 0 and x.systemEndpoint != a.systemEndpoint:
    st.sv.stopServing(a.systemEndpoint) # [G492] so is its system-service endpoint
  if x.attempt == a or x.attempt.isNil:
    x.endAttempted()
  if a.request.configuration.isSome:
    # [I87] `_MODULE_init` has returned, or was never called.
    drop(a.request.configuration.get.input)
    a.request.configuration = Opt.none(ConfigurationHandoff)
  st.endServices(a.services, x.id, reportLeaked = reportLeaked)
  freeAttemptServices(a.services)
  a.services = nil
  for w in a.waiters:
    w.reply.answerView(x)
  a.waiters.setLen(0)
  if x.attempt == a:
    x.attempt = nil
  if x.realization.isNil and x.attempt.isNil:
    x.activeHostGroup = Opt.none(string)
    x.activeGroupDefRev = 0
  if st.isLoader(x) and x.realization.isNil:
    st.unwire()
  if a.cancelled and x.state == msStopping:
    # [SPEC RUNTIME §3.4 l.576] A completed stop, past its deadline or not:
    # `unloaded`, failure cleared (an enforcement stop's classification kept).
    st.completeStop(x)
  st.releaseWaiters(x)

proc failAttempt(st: State, a: Attempt, f: Failure, cause = Opt.none(AbiFailure)) =
  ## [SPEC RUNTIME §3.4, §10.2] The attempt cannot make the instance ready.
  ## Unless a stop already owns the outcome, the instance enters `error` now.
  ## `cause`: what a failed `_MODULE_init` said, for the host's log [G796].
  let x = a.inst
  if a.cancelled or a.expired or a.failed:
    return
  a.failed = true
  x.endAttempted()
  x.state = msError
  x.failure = Opt.some(f)
  if f.kind == fkLoader and
      f.loader in
      {lecArtifactUnavailable, lecArtifactIntegrityFailed, lecRealizationFailed} and
      f.reason.len > 0:
    # [IMPL-DECISION G505] The bytes the record expected, for the host's log: after an
    # adoption it says why the new library did not start. The reason stays internal.
    # [G505 widened, Fable's Track B fixes review finding 8] A failed realization's
    # reason too (LOADER l.633: diagnostic text only): a sandbox start check, a
    # lockdown failure or a Module Host that was not created is otherwise
    # `loader-realization-failed` with no word of why. [IMPL-DECISION G1464] And a
    # library that is not there or that the platform refuses.
    let by = (if st.ldr.inst.isNil: LoaderModuleName else: st.ldr.inst.id)
    st.diagnose(
      "the realization of " & x.id & " failed: " & f.classification & ": " &
        f.diagnosticReason(by)
    )
  if f.kind == fkInitializationFailed and cause.isSome:
    st.initFailed(x, cause.get)
  x.exec = Opt.none(ExecAuth)
  inc x.execSerial
  x.provider = false
  st.commit(x)
  for w in a.waiters:
    w.reply.answerView(x)
  a.waiters.setLen(0)

proc destroyContext(st: State, a: Attempt, ctx: ptr LogosModuleContext) =
  ## A context the attempt made that must not become ready.
  a.phase = apCleanup
  let x = a.inst
  if a.services != nil:
    # [SPEC INTERFACE l.1949-1954 (M5)] No report of the initialization
    # binding begins from now on; a running one counts in `rcHandlers`.
    a.services.subEnd.suppress()
  if x.rcHandlers > 0:
    # [G178; INTERFACE l.1955] Its Runtime Control handlers return first.
    x.heldAttempt = a
    x.heldContext = ctx
    return
  let id = st.nextJobId()
  st.attempts[id] = a
  st.dispatch(
    Job(id: id, kind: jkDestroy, destroy: a.handoff.binding.destroy, context: ctx)
  )

# The Module Loader ---------------------------------------------------------------

proc loaderRefusal(st: State, meth: LoaderMethod): Opt[string] =
  ## [SPEC RUNTIME l.1570-1573 (RUN-0853, RUN-0854); plan §2.6] Each call
  ## checks the binding first: bound, the Loader `ready` with the realization
  ## the binding checked. During shutdown only `release` and `get_status`
  ## pass (RUN-1076).
  let l = st.ldr.inst
  if not st.ldr.bound or l.isNil or l.state != msReady or l.realization.isNil or
      l.current != st.ldr.token:
    return Opt.some("the Module Loader is not bound")
  if st.shuttingDown and meth notin {lmRelease, lmGetStatus}:
    return Opt.some("the Runtime is shutting down")
  Opt.none(string)

proc callLoader(
    st: State,
    call: LoaderCall,
    meth: LoaderMethod,
    request: sink seq[byte],
    instance = "",
    realization = Opt.none(string),
    confirming = false,
): int =
  ## [SPEC RUNTIME l.1568-1583; plan §2.6] One Loader method on a lifecycle
  ## worker through the Loader realization's generic dispatch, with a
  ## SYSTEM_SERVICE context; no module consumer is fabricated (RUN-0858).
  ## The Loader's in-flight count holds its realization until the reply.
  ## Returns the job id. `confirming`: a release for the confirmation after
  ## loss (plan §2.12), which a lost binding does not stop.
  let l = st.ldr.inst
  let r = l.realization
  var c = call
  if c.ticket.isNil:
    c.ticket = newTicket()
  let id = st.nextJobId()
  st.ldr.calls[id] = c
  inc l.inflight
  st.dispatch(
    Job(
      id: id,
      kind: jkLoader,
      loader: LoaderJob(
        meth: meth,
        request: request,
        instance: instance,
        realization: realization,
        dispatch: r.dispatch,
        free: r.free,
        context: r.context,
        access: l.services,
        ticket: c.ticket,
        runtimeId: st.runtimeId,
        confirming: confirming,
      ),
    )
  )
  id

func systemBinding(st: State, id: string, rec: ModuleRecord): bool =
  ## [IMPL] A static registration marked as a system module's (the Capability
  ## Authority's) has its call surface accepted as such. [G490] So has the
  ## hosted instance the host configuration's `package_manager` marks.
  if rec.strategy == stDirectStatic:
    for reg in st.cfg.statics:
      if reg.binding == rec.binding:
        return reg.system
  if rec.strategy == stHostedDynamic and st.cfg.packageManager.isSome and
      st.cfg.packageManager.get == id:
    return true
  false

func classify(e: LoaderError, phase: Opt[FailedPhase]): Failure =
  ## [SPEC RUNTIME §9.3 l.3602-3610; plan §2.7] A typed Loader error is
  ## `loader-<code>`, except `realization-failed` with the failed phase
  ## `init`, which is `initialization-failed` (l.1488; S4b1-2 (b),
  ## owner batch A 3). The Loader's message is diagnostics only (I88).
  if e.code == lecRealizationFailed and phase == Opt.some(fpInit):
    Failure(kind: fkInitializationFailed, reason: e.message)
  else:
    Failure(kind: fkLoader, loader: e.code, reason: e.message, internal: true)

proc loaderLost(st: State, f: Failure) {.gcsafe.}
proc hostGone(st: State, x: Inst) {.gcsafe.}

proc loaderInvalid(st: State, reason: string) =
  ## [SPEC RUNTIME l.3686-3687 (TXT-0308, TXT-0309); IMPL-DECISION G252
  ## narrowed, G360 (the TF-57 interim)] A response that breaks the contract
  ## or the engine's checks is a failed Loader operation. While the Loader's
  ## instance stays `ready` that is temporary service unavailability, not a
  ## Loader failure: it is diagnosed here, and each caller takes the path a
  ## failed invocation of the same operation takes (`get_status` for
  ## `realize` and `release`, an unresolved answer for `get_status`, an
  ## indeterminate outcome for `apply_configuration`).
  st.diagnose("the Module Loader gave an invalid response: " & reason)

func ownedBy(x: Inst, st: State): bool =
  ## The instance has a realization, or one being made, by the Loader.
  (x.realization != nil and x.realization.mechanism == mLoader) or
    (x.attempt != nil and x.attempt.phase == apRealize)

proc loaderOwns(st: State): bool =
  ## [SPEC RUNTIME l.3729; plan §2.10 (K5, R3)] The Loader owns a
  ## realization: active, failed, being made or released, or unresolved.
  for y in st.instances.values:
    if not st.isLoader(y) and y.ownedBy(st):
      return true
  false

proc loaderMissing(st: State, x: Inst): Opt[string] =
  ## [SPEC RUNTIME l.3678-3679 (RUN-0702); plan §2.10 (K4)] A start or
  ## recovery that needs the Loader while it is not bound; or of the Loader
  ## itself, which only the Runtime's bootstrap establishes.
  if st.isLoader(x):
    return Opt.some("the Module Loader is established only by the Runtime's bootstrap")
  if st.ldr.lost:
    # [SPEC RUNTIME l.3676 (K4); plan §2.11 step 7] Until a host restart.
    return Opt.some("the Module Loader has failed")
  if not st.ldr.bound:
    return Opt.some("the Module Loader is not available")
  Opt.none(string)

proc controlsCovered(
    profile: PermissionProfile,
    saved: openArray[PermissionSetting],
    controls: openArray[PermissionSetting],
): bool =
  ## [AMEND RUNTIME §5.3, §9.3.10] True iff every setting in `controls` is
  ## present in `saved` and `controls[i]` is equal to or narrower than `saved`.
  for c in controls:
    var matched = false
    for s in saved:
      if s.permission == c.permission:
        if profile.contained(c.permission, c.constraints, s.constraints):
          matched = true
        break
    if not matched:
      return false
  true

func sameControls(a, b: openArray[PermissionSetting]): bool =
  if a.len != b.len:
    return false
  for i in 0 ..< a.len:
    if a[i].permission != b[i].permission or a[i].constraints != b[i].constraints:
      return false
  true

func signerKeyOf(x: Inst): seq[byte] =
  if x.activeSigner.isSome:
    x.activeSigner.get.public_key
  else:
    @[]

func forbiddenGroupModules(st: State): HashSet[string] =
  result.incl(LoaderModuleName)
  result.incl(AuthorityModule)
  result.incl("logos_package_manager")
  if st.orchestrator != nil:
    result.incl(st.orchestrator.record.module)
  if st.cfg.authority.isSome:
    let ca = st.instances.getOrDefault(st.cfg.authority.get.instance)
    if ca != nil:
      result.incl(ca.record.module)
  if st.cfg.packageManager.isSome:
    let pm = st.instances.getOrDefault(st.cfg.packageManager.get)
    if pm != nil:
      result.incl(pm.record.module)

proc resolveTargetGroup(st: State, x: Inst): Opt[HostGroupDef] =
  ## [AMEND LOADER §6.1, RUNTIME §5.3; Rules 9, 10; C3-R2, C3-R3] Resolves the
  ## admitting host group for `x`, if any. Only `hosted_dynamic` with
  ## `placement == "process"` non-system, non-orchestration instances may join
  ## a host group.
  if st.groupRegistry.isNil or st.shared.hosts == nil:
    return Opt.none(HostGroupDef)
  if x.record.strategy != stHostedDynamic or x.record.placement != "process":
    return Opt.none(HostGroupDef)
  if st.isLoader(x) or x.orchestration or x.record.module == AuthorityModule or
      (st.cfg.authority.isSome and st.cfg.authority.get.instance == x.id) or
      (st.cfg.packageManager.isSome and st.cfg.packageManager.get == x.id) or
      x.record.module in st.forbiddenGroupModules():
    return Opt.none(HostGroupDef)
  let snap = st.groupRegistry.snapshot()
  if snap.groups.len == 0:
    return Opt.none(HostGroupDef)
  let packageBacked = x.packagePin.isSome
  let signerKey = signerKeyOf(x)
  let artifactHash = @(x.record.artifact.hash)
  snap.findAdmittingGroup(x.record.module, packageBacked, signerKey, artifactHash)

proc liveGroupFor(st: State, groupName: string): GroupHost =
  ## Returns the live, non-gone GroupHost currently serving `groupName`, or nil.
  for y in st.instances.values:
    if y.realization != nil and y.realization.hostGroup.isSome and
        y.realization.hostGroup.get == groupName and y.realization.groupHost != nil:
      let g = cast[GroupHost](y.realization.groupHost)
      if not isGroupGone(g):
        return g
  nil

func sameHost(a, b: HostGroupDef): bool =
  ## [AMEND RUNTIME §5.3; G1477] Both definitions make the same Module Host. A change of
  ## the controls, or [IMPL] of the program, applies only to hosts created after it.
  a.program == b.program and sameControls(a.controls, b.controls)

proc admits(def: HostGroupDef, x: Inst): bool =
  def.admitsMember(
    x.record.module, x.packagePin.isSome, signerKeyOf(x), @(x.record.artifact.hash)
  )

proc presentMembers(st: State, name: string, besides: Inst): seq[Inst] =
  ## [AMEND RUNTIME §5.3; G1477] Every member of host group `name` but `besides`: the
  ## ready ones, those whose start was accepted, and those that are not gone yet.
  for y in st.instances.values:
    if y != besides and (
      (y.activeHostGroup.isSome and y.activeHostGroup.get == name) or (
        y.realization != nil and y.realization.hostGroup.isSome and
        y.realization.hostGroup.get == name
      )
    ) and (
      y.state in {msLoaded, msReady, msStopping} or y.attempt != nil or y.teardown != 0 or
      y.realization != nil
    ):
      result.add(y)

proc standingDef(st: State, name: string, besides: Inst): Opt[HostGroupDef] =
  ## [G1477] The oldest definition that the present members of `name` stand on: the live
  ## host's recorded one, or that of a start on its way. None when there is no member.
  let g = st.liveGroupFor(name)
  if g != nil and cast[uint](g) in st.liveGroupCreationDefs:
    result = Opt.some(st.liveGroupCreationDefs.getOrDefault(cast[uint](g)))
  for y in st.presentMembers(name, besides):
    if y.attempt != nil and y.attempt.hostGroup.isSome and
        y.attempt.hostGroup.get == name and
        (result.isNone or y.attempt.groupDefSnapshot.revision < result.get.revision):
      result = Opt.some(y.attempt.groupDefSnapshot)

func stuck(y: Inst): bool =
  ## [G1477] `y` runs no more and stays in its Module Host for as long as that lives: its
  ## cleanup failed, nobody can say what became of it, or its forced release waits for
  ## the other members.
  y.realization != nil and y.teardown == 0 and
    (y.realization.unresolved or y.realization.pendingForceRelease)

proc groupRefusal(st: State, x: Inst, cur: HostGroupDef): Opt[string] =
  ## [AMEND RUNTIME §5.3; G1477] Why `x` cannot join the host group `cur` as its members
  ## are now, before anybody is asked.
  let standing = st.standingDef(cur.name, x)
  if standing.isNone:
    return Opt.none(string)
  let predates =
    "running Module Host for host group " & cur.name &
    " predates the group's current definition"
  if not standing.get.sameHost(cur):
    return Opt.some(predates)
  if not standing.get.admits(x):
    # A member that is still in the process and that nobody can be asked about.
    for y in st.presentMembers(cur.name, x):
      if y.stuck:
        return Opt.some(predates & ", and its member " & y.id & " cannot leave it")
      if y.state notin {msLoaded, msReady} or y.exec.isNone:
        result = Opt.some("a member of host group " & cur.name & " is stopping")

proc unconfirmed(st: State, locks: openArray[string]): seq[string] =
  ## The locks of `locks`, basenames, that are held, or whose file is missing: neither
  ## says that the Module Host has ended.
  for lk in locks:
    if not lockExistsAndFree(groupLockPath(st.cfg.workDir, lk)):
      result.add(lk)

proc sayLockMissing(st: State, whose, name: string) =
  ## [IMPL-DECISION G1427] A start goes on when the lock file of an earlier host is
  ## gone; whoever cleaned `hosts/` reads here what the start cannot see. Once for each
  ## loss: a group's name stays on the list, and its file away.
  let path = groupLockPath(st.cfg.workDir, name)
  if fileExists(path):
    st.saidMissing.excl(name)
  elif not st.saidMissing.containsOrIncl(name):
    st.diagnose(
      "the restart lock file " & whose & " is missing: " & path &
        ". If a Module Host of an earlier run still runs, this start does not see it. " &
        "What to do: HOST-CONFIG.md, \"A restart lock file that is missing\""
    )

proc dropCreationDef(st: State, key: uint) =
  ## The definition that the group host `key` was made with goes with the last instance
  ## that holds the host: the address may be another host's later.
  for y in st.instances.values:
    if y.realization != nil and cast[uint](y.realization.groupHost) == key:
      return
    for g in y.formerGroupHosts:
      if cast[uint](g) == key:
        return
  st.liveGroupCreationDefs.del(key)

proc pruneGroupHosts(st: State, x: Inst): bool =
  ## [C3-C7] Drops confirmed former GroupHosts and prunes their persisted
  ## `grp-<uuid>.lock` basenames from `x.groupLocks`. Returns true if
  ## `x.groupLocks` changed.
  var kept: seq[GroupHost]
  var confirmedLocks: HashSet[string]
  var droppedKeys: seq[uint]
  for g in x.formerGroupHosts:
    if isGroupGone(g):
      let ln = groupLockName(g)
      if ln.len > 0:
        confirmedLocks.incl(ln)
      droppedKeys.add(cast[uint](g))
      dropGroup(g)
    else:
      kept.add(g)
  x.formerGroupHosts = kept
  for k in droppedKeys:
    st.dropCreationDef(k)
  if confirmedLocks.len == 0:
    return false
  var nextLocks: seq[string]
  for lk in x.groupLocks:
    if lk in confirmedLocks:
      result = true
    else:
      nextLocks.add(lk)
  if result:
    x.groupLocks = nextLocks

func hasUnconfirmedGroupHost(x: Inst): bool =
  if x.realization != nil and x.realization.groupHost != nil and
      not isGroupGone(cast[GroupHost](x.realization.groupHost)):
    return true
  for g in x.formerGroupHosts:
    if not isGroupGone(g):
      return true
  false

proc releaseRealization(st: State, x: Inst, force = false) =
  ## [SPEC RUNTIME §10.2 step 4; AMEND RUNTIME §10.2] Graceful (or forced)
  ## release through the realizer: one `_MODULE_destroy` on a worker, then the
  ## record is gone.
  let r = x.realization
  if r.isNil or x.teardown != 0:
    return
  if x.services != nil:
    # [SPEC INTERFACE l.1949-1954 (M5)] No report of the initialization
    # binding begins from now on; a running one counts in `rcHandlers`, which
    # `_MODULE_destroy` waits for below.
    x.services.subEnd.suppress()
  if x.attempt != nil and x.attempt.services != nil:
    # [M5; G225] So for the binding of the attempt that made the realization,
    # when it has not handed it over yet (`adoptRealization` failing).
    x.attempt.services.subEnd.suppress()
  let bypassWait = force and r.mechanism == mLoader and r.hostGroup.isSome
  if not bypassWait and (x.inflight > 0 or x.rcHandlers > 0 or x.apply != nil):
    # [IMPL] Calls already inside the provider finish first (§3.4 l.588), and
    # so do its Runtime Control handlers [G178] (INTERFACE l.1434, l.1955)
    # and a live configuration application [I87] (LOADER §11 (LDR-0136);
    # CONFIG l.277 (CFG-0137, CFG-0138)).
    x.releasePending = true
    return
  x.releasePending = false
  if r.mechanism == mLoader:
    # [SPEC LOADER §9; plan §2.6] Through the Loader. A realization whose
    # owner was lost or whose answer was unresolved is never released here.
    if r.unresolved:
      return
    let refused = st.loaderRefusal(lmRelease)
    if refused.isSome:
      r.unresolved = true
      st.diagnose("the realization of " & x.id & " cannot be released: " & refused.get)
      return
    r.pendingForceRelease = false
    x.teardown = st.callLoader(
      LoaderCall(kind: lcRelease, inst: x, force: force),
      lmRelease,
      releaseBytes(x.id, r.id, force = force),
      instance = x.id,
      realization = Opt.some(r.id),
    )
    return
  let t = st.realizer.beginRelease(r.id, x.id).valueOr:
    x.realization = nil
    return
  if t.isNone:
    discard st.realizer.finishRelease(x.id)
    x.realization = nil
    return
  let id = st.nextJobId()
  x.teardown = id
  st.teardowns[id] = x
  st.dispatch(
    Job(id: id, kind: jkDestroy, destroy: t.get.destroy, context: t.get.context)
  )

proc retryPendingForceReleases(st: State, groupName: string) =
  ## [AMEND RUNTIME §10.2; C3-C5] Repeats any pending forced release in
  ## `groupName` once another member of that group finishes releasing.
  if groupName.len == 0:
    return
  var toRetry: seq[Inst]
  for z in st.instances.values:
    if z.realization != nil and z.realization.pendingForceRelease and
        z.realization.hostGroup.isSome and z.realization.hostGroup.get == groupName and
        z.teardown == 0:
      toRetry.add(z)
  for z in toRetry:
    st.releaseRealization(z, force = true)

# Loader loss and lost answers ------------------------------------------------------

const LostAnswer = "the Module Loader's answer was lost and could not be resolved"

proc teardownDone(st: State, x: Inst) {.gcsafe.}
proc cleanupFailed(st: State, x: Inst, reason: string) {.gcsafe.}
func erases(st: State, mode: RouteMode): bool =
  ## [DECISIONS G277, G1503] Whether the participants of a path of this kind
  ## erase marked payloads: the Runtime and its served endpoint do on every
  ## local kind. A remote kind, when one exists, starts without. No define or
  ## configuration turns the refusal off; the test hook only adds kinds to
  ## refuse. A Module Host is one of the participants: it erases at its own
  ## sites (`host/endpoint`, `host/consumer`), so a hosted end does not change
  ## the answer.
  result = mode in {rmDirect, rmLocalTransport}
  when defined(lcnTestHooks):
    if mode in st.erasureMissing:
      result = false

when defined(lcnTestHooks):
  proc confirmStep(st: State) {.gcsafe.}

func lostView(st: State, id: string): RealizationView =
  RealizationView(
    mechanism: mLoader, id: id, issuer: st.ldr.token, unresolved: true, lost: true
  )

proc orphan(st: State, x: Inst, reason: string) =
  ## [SPEC RUNTIME l.578, l.3682-3689 (RUN-1067-RUN-1069); plan §2.9 (R5),
  ## §2.11 step 3] Nobody can say whether `x`'s realization, or the one its
  ## attempt was making, still exists: `error` with `other`, cleanup
  ## ownership kept (summary `unknown`, RUN-1067), intent and origin kept,
  ## nothing released by anyone (RUN-1068), and the bindings its module code
  ## may still use kept.
  if x.realization.isNil:
    x.realization = st.lostView("")
  x.realization.unresolved = true
  x.realization.lost = true
  x.teardown = 0
  x.releasePending = false
  x.state = msError
  x.failure = Opt.some(Failure(kind: fkOther, reason: reason))
  x.enforced = Opt.none(Failure)
  x.exec = Opt.none(ExecAuth)
  inc x.execSerial
  x.provider = false
  let run = x.apply
  if run != nil:
    # [SPEC CONFIG §8 l.274-277] Its outcome is unknown; the request bytes
    # are the Loader's own copy, so the input goes now.
    x.apply = nil
    st.applies.del(run.job)
    drop(run.input)
    if not run.expired:
      x.config.adopt(x.config.withoutAttempt)
      run.reply.answerError(
        ecModule, "the configuration application failed: its outcome is unknown"
      )
  let a = x.attempt
  if a != nil:
    a.failed = true
    if a.services != nil and x.services.isNil:
      x.services = a.services
      a.services = nil
    st.finishAttempt(a)
  st.commit(x)
  st.releaseWaiters(x)

proc loaderLost(st: State, f: Failure) =
  ## [SPEC RUNTIME l.1573, l.3675-3689; plan §2.11 (RT-05 interim;
  ## IMPL-DECISION G246, G249)] The Module Loader has failed, in one step:
  ## its record is `error` and the binding invalid, so queued calls get an
  ## invocation failure. Owning nothing, it is released as any failed
  ## instance and the Runtime realizes nothing more until a host restart
  ## (K4). Otherwise every realization it owns, or was making, is orphaned,
  ## neither it nor they are released, and the host must end its process
  ## (S4b1-1 (a), owner batch A 6).
  let l = st.ldr.inst
  if l.isNil or st.ldr.lost:
    return
  st.ldr.lost = true
  st.ldr.bound = false
  st.shared.loaderLost.store(true, moRelease)
  var why = f.classification
  if f.reason.len > 0:
    why.add(": " & f.diagnosticReason(l.id))
  st.diagnose("the Module Loader has failed: " & why)
  l.state = msError
  l.failure = Opt.some(f)
  l.enforced = Opt.none(Failure)
  l.exec = Opt.none(ExecAuth)
  inc l.execSerial
  l.provider = false
  st.commit(l)
  st.releaseWaiters(l)
  var owned: seq[Inst]
  var affected: seq[string]
  for x in st.instances.values:
    if not st.isLoader(x) and x.ownedBy(st):
      owned.add(x)
      if x.hostOf.isNil:
        affected.add(x.id)
  for x in owned:
    st.orphan(x, "its Module Loader failed")
  for x in owned:
    # [SPEC RUNTIME l.3683-3685; plan §2.9] A hosted one's envelope is its
    # Module Host, which the Runtime's own supervision ends; its cleanup
    # resolves once that end is confirmed (`hostEnded`), never by a Loader.
    # [P5 §0.4 item 2; IMPL-DECISION G360] It resolves now when that end
    # already reached the Runtime (an end `hostEnded` returned early for:
    # a `realize` or `release` outstanding, an orderly or Runtime-caused
    # end), or when the host was never spawned, so none of its code runs.
    let h = x.hostOf
    if h.isNil:
      continue
    let g = h.hostGroup
    if g != nil:
      g.terminateGroup("its Module Loader failed", offender = h, byRuntime = true)
      if h.endHandled or isGroupConfirmed(g):
        st.hostGone(x)
    elif h.endHandled or h.terminate("its Module Loader failed", byRuntime = true):
      st.hostGone(x)
  if affected.len == 0:
    # [plan §2.11 step 2] After the calls in flight return, and once no
    # host of a realization it owned remains.
    if not st.loaderOwns():
      st.releaseRealization(l)
    return
  # [SPEC RUNTIME l.3685; IMPL-DECISION G249 (R19)] Termination required.
  st.ldr.termination = affected
  st.diagnose(
    "termination required: the host process must end to clean " & affected.join(", ")
  )
  if st.cfg.onTerminationRequired != nil:
    st.cfg.onTerminationRequired(st.cfg.terminationData, affected)

proc resolve(st: State, c: LoaderCall) =
  ## [SPEC RUNTIME l.3655; plan §2.9] A `realize` or `release` whose
  ## invocation failed: `get_status` says whether its realization exists.
  ## While it is out the instance still counts as owned by the Loader.
  let x = c.inst
  let refused = st.loaderRefusal(lmGetStatus)
  if refused.isSome:
    st.diagnose("the realization of " & x.id & " cannot be resolved: " & refused.get)
    st.orphan(x, LostAnswer)
    return
  let id = st.callLoader(
    c,
    lmGetStatus,
    statusBytes(
      x.id,
      if c.attempt.isNil:
        Opt.some(c.realization)
      else:
        Opt.none(string),
    ),
    instance = x.id,
    realization =
      if c.attempt.isNil:
        Opt.some(c.realization)
      else:
        Opt.none(string),
  )
  if c.attempt.isNil:
    x.teardown = id

proc resolved(st: State, c: LoaderCall, reply: LoaderReply) =
  ## [SPEC RUNTIME l.3655; plan §2.9; IMPL-DECISION G252] What `get_status`
  ## answered. Not found: nothing was made (`realize`) or absence
  ## (`release`). Found: the engine owns it, so it is released (`realize`)
  ## or kept `current` with `cleanup-failed` (`release`). Another invocation
  ## failure, or an invalid response (G360: the Loader stays bound), leaves
  ## the question unresolved with this one instance (R5): it stays `error`
  ## with its cleanup unresolved in this process, as the TF-57 interim
  ## records. A "not found" from a `ready` Loader is authoritative.
  let x = c.inst
  let notFound = reply.kind == lrError and reply.error.code == lecRealizationNotFound
  let found = reply.kind in {lrActive, lrFailedRecord}
  if not (notFound or found or reply.kind == lrFailed):
    st.loaderInvalid(
      if reply.kind == lrInvalid:
        reply.reason
      else:
        "get_status answered " & $reply.kind
    )
    st.orphan(x, LostAnswer)
    return
  if reply.kind == lrFailed:
    st.diagnose(
      "the status call for " & x.id & " failed with " & $reply.invocation.code
    )
    st.orphan(x, LostAnswer)
    return
  let a = c.attempt
  if a.isNil:
    if notFound:
      st.teardownDone(x)
    else:
      st.cleanupFailed(x, "the release call failed")
    return
  if notFound:
    st.failAttempt(a, Failure(kind: fkOther, reason: "the realize call failed"))
    st.finishAttempt(a)
    return
  let rec = reply.record
  if rec.realization in st.ldr.issued:
    # An unresolvable answer, never a second issue of the id.
    st.loaderInvalid("a realization id was given twice")
    st.orphan(x, LostAnswer)
    return
  st.ldr.issued.incl(rec.realization)
  x.realization = RealizationView(
    mechanism: mLoader,
    id: rec.realization,
    issuer: st.ldr.token,
    failed: reply.kind == lrFailedRecord,
    failure: rec.failure,
  )
  st.failAttempt(a, Failure(kind: fkOther, reason: "the realize call failed"))
  a.phase = apCleanup
  st.releaseRealization(x)

proc lateReply(st: State, c: LoaderCall, reply: LoaderReply) =
  ## [plan §2.11 step 3] A reply after the Loader was lost changes nothing it
  ## orphaned: a `realize` that made something gives the unresolved
  ## realization its id, never used.
  if c.kind == lcRealize:
    let x = c.inst
    discard st.side.withdrawInbound(x.id)
    c.attempt.ticket = nil
    if reply.kind in {lrActive, lrFailedRecord} and x.realization != nil and
        x.realization.lost and x.realization.id.len == 0:
      x.realization.id = reply.record.realization

proc bootstrapFailure(e: LoaderError): Failure =
  ## [SPEC RUNTIME §9.3 l.3605-3611] The bootstrap mechanism's errors while
  ## it realizes the Module Loader instance: `_MODULE_init()` failing is
  ## `initialization-failed`. The mechanism is implementation-local, not a
  ## Module Loader (RUNTIME l.203; G57), so its other errors are no "typed
  ## Module Loader error" (l.3607): they are `other`, with the realizer's code
  ## and message kept for diagnostics only (I88).
  if e.code == lecRealizationFailed and e.cause.isSome:
    Failure(kind: fkInitializationFailed, reason: e.message)
  else:
    Failure(
      kind: fkOther, reason: "realizer " & $e.code & ": " & e.message, internal: true
    )

func references(
    rec: ModuleRecord
): tuple[primary: Opt[Digest], interfaces, extends: seq[Digest]] =
  ## [SPEC INTERFACE §2.6 l.1717; RUNTIME §8 l.1340-1343, l.1349; DECISIONS
  ## G393] The contract references a record supplies, as `matchesContracts`
  ## compares them with the validated descriptor. R l.1349 lets an input omit
  ## `primary_contract`, `implements` or both, and IF l.1717 requires the
  ## supplied references to match exactly; the owner's answer to TF-62
  ## (2026-11-20, "strict"): once a record supplies any reference, an omitted
  ## primary is none and an omitted `implements` or `extends` is empty, each
  ## compared. A record that supplies none never reaches here
  ## (`checkContracts`).
  (rec.primaryContract, rec.implements, rec.extends)

proc checkContracts(x: Inst, r: RealizationView): Result[bool, string] =
  ## [SPEC RUNTIME §3.3, §3.6] The expected contracts against the validated
  ## call surface. Returns whether the instance exposes a provider view.
  let rec = x.record
  if rec.primaryContract.isNone and rec.implements.len == 0:
    # [SPEC RUNTIME §8 l.1350-1351] No declared contract: no provider record,
    # whatever the module exports. A record with `extends` names one too
    # (`checkRecord`, G394 r11).
    return ok(false)
  if not r.provider:
    return err("the module exposes no call surface")
  # [SPEC INTERFACE §2.6 l.1717; RUNTIME §8 l.1342-1346; G393] Each set the
  # record supplies, an omitted one as none or empty, equals the validated
  # descriptor's: the primary root, and the implemented and extended roots as
  # sets. The descriptor was accepted on this thread, its `extends` entries
  # each related to the contract it describes (`acceptCallSurfaceDescriptor`),
  # so no claim the provider does not validate makes a provider path
  # (RUN-0265, RUN-1104).
  let b = r.contracts
  let s = references(rec)
  if not b.matchesContracts(s.primary, s.interfaces, s.extends):
    let own =
      if b.primary.isSome:
        Opt.some(b.primary.get.root)
      else:
        Opt.none(Digest)
    return err(
      if s.primary.isNone and own.isSome:
        # [G393] An omitted primary is none.
        "the expected contracts name no primary contract, but the module has one"
      elif s.primary != own:
        "the primary contract differs from the expected one"
      elif not b.matchesContracts(own, s.interfaces, b.extends.mapIt(it.root)):
        "the implemented interface contracts differ from the expected ones"
      else:
        "the extended contracts differ from the expected ones"
    )
  ok(true)

proc promote(st: State, a: Attempt) {.gcsafe.}
proc checkBinding(st: State) {.gcsafe.}
proc checkSystemBinding(st: State) {.gcsafe.}
proc sysAdmit(st: State, q: Request) {.gcsafe.}
when defined(lcnTestHooks):
  proc sysTestHook(st: State, q: Request) {.gcsafe.}

proc withdrawOpenAdmission(
  st: State, adm: OpenAdmission, cause: RouteFailureCode, closeConn = true, why = ""
) {.gcsafe.}

proc withdrawOpenAdmissionsForProvider(
  st: State, provider: string, cause: RouteFailureCode
) {.gcsafe.}

proc withdrawOpenAdmissionsForListener(
  st: State, key: openArray[byte], cause: RouteFailureCode, rcOnly = false
) {.gcsafe.}

proc withdrawOpenAdmissionsForExport(
  st: State, key: openArray[byte], provider: string, cause: RouteFailureCode
) {.gcsafe.}

proc reauthOpenAdmissions(st: State) {.gcsafe.}
proc expireOpenAdmissionIfDue(st: State, adm: OpenAdmission) {.gcsafe.}
proc expireOpenAdmissions(st: State, wallNow: uint64, monoNow: int64) {.gcsafe.}
proc startOpenAdmissionReauth(st: State, adm: OpenAdmission) {.gcsafe.}
proc openAdmissionAuthorized(st: State, adm: OpenAdmission): Opt[EngineError] {.gcsafe.}

proc adoptRealization(st: State, a: Attempt, r: RealizationView) =
  ## [SPEC RUNTIME §3.4, l.505; LOADER l.481-489] A realization made for
  ## the attempt, by either mechanism: its validated surface for
  ## `describe_provider` (kept after the realization ends; I86), then the
  ## checks before `ready`.
  let x = a.inst
  x.realization = r
  # [G225] The ends held while `_MODULE_init` ran are reported now; a failure
  # below releases the realization, which suppresses them first.
  a.initSeen = true
  if a.services != nil:
    for (id, reason) in a.ends:
      st.dispatchReport(x.id, a.services, false, id, reason)
  a.ends.setLen(0)
  if r.provider:
    x.surface = r.callSurface
    x.surfaceContracts = r.contracts.servedRoots
    x.acceptsAdmissionReference = r.contracts.acceptsAdmissionReference
    if not x.acceptsAdmissionReference and x.providerId.len > 0:
      st.withdrawOpenAdmissionsForProvider(x.providerId, rfAuthorityRevoked)
    # [SPEC RUNTIME §2.4 l.407-409] `logos.schema` answers from these, never
    # from a consumer's construction input. [G394; synthesis §3] An earlier
    # contract's answer is not stored per entry: the realization keeps the
    # binding, and a route that selects one builds it (`earlierAnswer`).
    x.schemas.clear()
    for root in x.surfaceContracts:
      if r.contracts.isEarlier(root):
        continue
      let v = schemaResponse(r.contracts, root)
      if v.isOk:
        x.schemas[root] = encodeCbor(v.get)
  if not (a.cancelled or a.expired or a.failed) and getMonoTime() >= a.deadline:
    # [SPEC RUNTIME §3.4 l.628-633] The deadline passed before the Runtime
    # thread's next check: the attempt can no longer make the instance ready,
    # however soon after it the realization arrived.
    st.failAttempt(
      a, Failure(kind: fkStartupTimeout, reason: "the startup deadline passed")
    )
    a.expired = true
  if a.cancelled or a.expired or a.failed:
    # [SPEC RUNTIME §3.4 l.632] A valid context after expiry, a stop or a
    # reported failure is cleaned through the mechanism that made it.
    a.phase = apCleanup
    st.releaseRealization(x)
    return
  let provider = x.checkContracts(r).valueOr:
    st.failAttempt(a, Failure(kind: fkInitializationFailed, reason: error))
    a.phase = apCleanup
    st.releaseRealization(x)
    return
  if a.hostedEndpoint != 0:
    # [TRN-0185; RUN-0223, RUN-0224] Before `ready`: the path is still the
    # socket the Runtime made, and the endpoint takes the realization's
    # contracts; its host listens already.
    st.sv.adoptHosted(a.hostedEndpoint, x.surfaceContracts).isOkOr:
      st.diagnose("the endpoint of " & x.id & " is not valid: " & error)
      st.failAttempt(
        a, Failure(kind: fkOther, reason: "the provider's endpoint is not valid")
      )
      a.phase = apCleanup
      st.releaseRealization(x)
      return
  if a.systemEndpoint != 0:
    # [G492; TRN-0185, TRN-0186] The system-service endpoint is validated as
    # the provider's is, before `ready`, with no contract: a Hello on it is
    # judged against the binding alone (`sysHello`). One that is not valid
    # fails the placement as the provider's does, with no fallback.
    st.sv.adoptHosted(a.systemEndpoint, @[]).isOkOr:
      st.diagnose("the system-service endpoint of " & x.id & " is not valid: " & error)
      st.failAttempt(
        a,
        Failure(
          kind: fkOther, reason: "the provider's system-service endpoint is not valid"
        ),
      )
      a.phase = apCleanup
      st.releaseRealization(x)
      return
  # Both taken only once both are valid: `finishAttempt` stops an untaken one.
  if a.hostedEndpoint != 0:
    x.hostedEndpoint = a.hostedEndpoint
  if a.systemEndpoint != 0:
    x.systemEndpoint = a.systemEndpoint
  # [SPEC RUNTIME §3.4] Every lifecycle and realization check succeeded.
  a.provides = provider
  st.promote(a)

proc initialized(st: State, a: Attempt, res: LogosResult, ctx: ptr LogosModuleContext) =
  ## The bootstrap mechanism's `_MODULE_init` returned (the Loader's own).
  var orphan: ptr LogosModuleContext
  let made = st.realizer.completeInit(a.handoff, res, ctx, orphan)
  if made.isErr:
    st.failAttempt(a, bootstrapFailure(made.error), made.error.cause)
    if orphan != nil:
      st.destroyContext(a, orphan)
    else:
      st.finishAttempt(a)
    return
  st.adoptRealization(a, viewOf(made.get))

proc openHostChannelsForReady(st: State, x: Inst) {.gcsafe.}

proc promote(st: State, a: Attempt) {.gcsafe.} =
  ## [SPEC RUNTIME §3.4, l.3369; IMPL] `ready`, written before it is exposed.
  ## While the write fails the instance stays `loaded`, its realization made,
  ## and the write is tried again every second until the startup deadline
  ## (`checkDeadlines`; I82).
  let x = a.inst
  if x.configurable and x.config.attempted.isSome:
    # [SPEC CONFIG §6 l.236-239 (CFG-0072, CFG-0073); I87 C3] The snapshot
    # becomes current, written before `ready` is: a separate accepting write.
    # When it fails nothing changes and the attempt fails with `other`.
    let next = x.config.promoted
    if next.revision == x.config.revision:
      x.config.adopt(next)
    else:
      let refused = st.persistConfig(x, next)
      if refused.isSome:
        st.failAttempt(a, Failure(kind: fkOther, reason: ConfigNotPersisted))
        a.phase = apCleanup
        st.releaseRealization(x)
        return
  let saved = x.save
  x.provider = a.provides
  x.state = msReady
  st.acceptThen(
    x,
    saved,
    exempt = true,
    proc(refused: Opt[EngineError]) =
      if refused.isSome:
        a.phase = apReadyPending
        return
      x.services = a.services
      a.services = nil
      # [G1129-G1131; C2-C2] Both endpoints must be post-`initialized` (`Ready`)
      # before any `lcn.carrier_channel_open` frame is sent.
      st.openHostChannelsForReady(x)
      # [SPEC RUNTIME l.1595-1596] A Capability Authority is bound before its
      # start is answered.
      st.checkBinding()
      st.checkSystemBinding()
      st.finishAttempt(a),
  )

proc abandon(st: State, a: Attempt) =
  ## [IMPL] An attempt whose `ready` was never written can no longer make the
  ## instance ready (a stop, a reported failure, its deadline): the
  ## realization it made is released through the realizer, as one made after
  ## the deadline (§3.4 l.632).
  if a.phase == apReadyPending:
    a.phase = apCleanup
    st.releaseRealization(a.inst)

proc beginInit(st: State, a: Attempt, b: ref NativeBinding) =
  if a.cancelled or a.expired or a.failed:
    st.finishAttempt(a)
    return
  let h = st.realizer.prepareInit(a.request, b).valueOr:
    st.failAttempt(a, bootstrapFailure(error))
    st.finishAttempt(a)
    return
  a.handoff = h
  a.phase = apInit
  let id = st.nextJobId()
  st.attempts[id] = a
  st.dispatch(Job(id: id, kind: jkInit, init: b.init, input: addr h.input))

proc bound(st: State, a: Attempt, res: sink BindResult) =
  let b = st.realizer.storeBinding(res)
  if b.isErr:
    st.failAttempt(a, bootstrapFailure(b.error))
    st.finishAttempt(a)
    return
  st.beginInit(a, b.get)

type Prerequisites = enum
  prReady ## every prerequisite is `ready`
  prWaiting ## each one not `ready` is `loaded` with its accepted attempt
  prBlocked ## one is missing, or neither `ready` nor in an attempt

proc prerequisites(st: State, x: Inst): Prerequisites =
  ## [SPEC RUNTIME §3.7, §10.1; l.3613] What the lifecycle ordering says of
  ## `x`'s start. [P5 reading C3] "An execution attempt in progress" is an
  ## accepted one (`loaded`); a start waiting for its execution decision is
  ## not.
  result = prReady
  for (pre, dep) in st.cfg.ordering:
    if dep == x.id:
      let p = st.instances.getOrDefault(pre)
      if p.isNil or (
        p.state != msReady and
        # [G1431] While its acceptance is being written, its attempt is to come.
        (p.state != msLoaded or (p.attempt.isNil and not p.isAccepting))
      ):
        return prBlocked
      if p.state != msReady:
        result = prWaiting

proc blockedBy(st: State, x: Inst, kind: FailureKind, reason = "") =
  ## [SPEC RUNTIME l.3611, l.3613; P5 §0.3 item 3; 5-8 D7] A start or recovery
  ## refused for a cause of l.3613 records that cause (with optional diagnostic
  ## `reason`): it replaces the one recorded (a later failure supplies the
  ## current cause), committed only when it changes, so orchestration's
  ## repeated probes publish nothing new (l.3368 still holds: a change is a new
  ## revision).
  if x.orchestration and st.bootstrapReply != nil:
    # [SPEC RUNTIME l.3955; P5 §3.3] What refused the bootstrap's request.
    st.bootCause = Opt.some(kind)
  if x.failure.isNone or x.failure.get.kind != kind or x.failure.get.reason != reason:
    x.failure = Opt.some(Failure(kind: kind, reason: reason))
    st.commit(x)

proc prerequisiteRefusal(st: State, x: Inst, p: Prerequisites) =
  ## [SPEC RUNTIME l.3613; P5 §2.2] A start or recovery the ordering refuses:
  ## `prerequisite-unavailable` on an `unloaded` instance when a prerequisite
  ## blocks it; nothing while every unready one is in an accepted attempt
  ## (reading C3), and nothing on an `error` one, whose cause stays (l.3612;
  ## orchestration's rule 4d does not recover it meanwhile, G287).
  if p == prBlocked and x.state == msUnloaded:
    st.blockedBy(x, fkPrerequisiteUnavailable)

proc followPrerequisites(st: State) =
  ## [SPEC RUNTIME l.3613; P5 Q2 ruling, §0.3 item 1] The `unloaded`
  ## failure is kept current for the ordering even when nobody asks: after a
  ## step that committed a state or an intent, an `unloaded` instance with
  ## `requested` intent, no recorded cause and a blocking prerequisite gets
  ## `prerequisite-unavailable`. It fills and never replaces, so an
  ## enforcement stop's classification, a settings refusal, a missing
  ## configuration or a mismatch stays (and no cause alternates with a
  ## probe's), and it does not run once shutdown is accepted, since shutdown
  ## stops dependents first and keeps their intent. It runs before
  ## `followRealizations`, so its commits are that step's. [IMPL-DECISION G359]
  ## Like every l.3613 cause it clears at the next accepted attempt or a
  ## completed explicit stop (l.3611).
  if st.stepCommitted.len == 0 or st.shuttingDown or st.cfg.ordering.len == 0:
    return
  for x in st.instances.values:
    if x.state == msUnloaded and x.intent == inRequested and x.failure.isNone and
        x.pendingExec.isNil and st.prerequisites(x) == prBlocked:
      x.failure = Opt.some(Failure(kind: fkPrerequisiteUnavailable))
      st.commit(x)

# Authority (step 8b; DECISIONS I85) ------------------------------------------------------
#
# [IMPL] Every check point builds its `AuthzRequest`s and asks `decide`. An
# answer comes from the operation's decisions so far, the internal policy, the
# derived bootstrap or recovery rules, the decision cache, or a new
# evaluation on the evaluation lane. An operation whose answer needs an
# evaluation is parked: its handler returns without answering and runs again,
# from the top, once every evaluation answered (at most `MaxPasses` passes).
# This is safe because every handler obtains all its decisions before its
# first mutation. A start or recovery, which mutates intent before execution
# authorization (RUNTIME l.3512), waits in `PendingExec` instead
# (`decideDetached`).

proc handle(st: State, q: Request) {.gcsafe.}
proc beginAttempt(st: State, a: Attempt) {.gcsafe.}
proc requestHandoff(
  st: State, package, version, module: string, deadline: MonoTime, resume: HandoffResume
): uint64 {.gcsafe.}

proc withdrawHandoff(st: State, id: uint64) {.gcsafe.}
proc stopInstance(
  st: State,
  x: Inst,
  reply: ReplyChannel,
  keepIntent: bool,
  origin = "",
  enforcement = false,
) {.gcsafe.}

proc reauthRoutes(st: State, grant: string) {.gcsafe.}
proc invalidateRoutes(st: State) {.gcsafe.}

func authorityMode(st: State): bool =
  st.cfg.authority.isSome

func moduleOf(x: Inst): string =
  if x.isNil: "" else: x.record.module

proc wallNow(st: State): uint64 =
  uint64(max(st.clock.wallMs, 0))

proc monoNow(st: State): int64 =
  st.clock.monoNs

proc clocks(st: State): (uint64, int64) =
  ## [G1399] One reading of the wall and the monotonic clock, for an Open
  ## Admission and its routes: with the same `valid_until`, read twice, it could
  ## pass in between, for the routes alone. The monotonic clock first: a deadline
  ## that `monoEnd` set, by the wall clock's reading first, passes no earlier than
  ## that clock reaches the end.
  let mono = st.monoNow
  (st.wallNow, mono)

when defined(lcnTestHooks):
  type ClockUse* = enum
    cuPass ## `expireRoutes`: the Open Admissions, then every route
    cuRoute ## `expireIfDue`: a route's admission, then the route
    cuDecision ## `evaluated`: a decision, then how long the cache has it
    cuAnswer ## `judge`: the deadlines, then the answer about an Open Admission

  var clockSteps: array[ClockUse, Atomic[int]]

  proc stepClockForTests*(use: ClockUse, ms: int) =
    ## The test clock moves on by `ms`, once, in the middle of the next such use
    ## of a reading.
    clockSteps[use].store(ms)

  proc stepClock(st: State, use: ClockUse) =
    let ms = clockSteps[use].exchange(0)
    if ms > 0:
      st.clock.advance(ms)

func evaluationDeadlineOf(cfg: EngineConfig): Duration =
  let d = cfg.authority.get(AuthorityPolicy()).evaluationDeadline
  if d <= initDuration(): DefaultEvaluationDeadline else: d

proc evaluationDeadline(st: State): Duration =
  st.cfg.evaluationDeadlineOf

proc derivedRule(st: State, q: AuthzRequest): bool =
  ## [SPEC RUNTIME l.1548-1566, l.1590-1596; plan §2.13] The rules protected
  ## input derives while no binding exists: orchestration may start, recover,
  ## stop and observe the authority instance, which executes with
  ## orchestration as its origin. Before the first binding they are bootstrap
  ## policy; after a loss, recovery policy, and only when the host
  ## configuration enables it (RUN-0860 to RUN-0863). Nothing else, and never
  ## the authority acting for itself (RUN-0701).
  let a = st.cfg.authority.get
  if st.everBound and not a.recovery:
    return false
  let o = st.orchestrator
  if o.isNil or q.consumer != o.id or q.providerSelector or q.instance != a.instance:
    return false
  case q.action
  of aaLifecycle:
    q.operation in ["start_module", "recover_module", "stop_module"]
  of aaObserve:
    q.operation == "get_readiness"
  of aaExecute, aaStop:
    true
  else:
    false

proc failure(st: State, q: AuthzRequest, reason: string): AuthzAnswer =
  ## [SPEC RUNTIME l.1650-1653; CAP-0153] No valid decision was obtained:
  ## retained as an evaluation failure, never as a deny.
  st.authorizer.issue(q, azEvaluationFailed, psAuthority, reason)

proc immediate(st: State, q: AuthzRequest): Opt[AuthzAnswer] =
  ## The answer that needs no evaluation, if there is one.
  if q.consumer.isRemoteConsumer and (not st.authorityMode or st.caInst.isNil):
    # [SPEC RUNTIME l.1690, §9.3.9.1; G415, owner item O1 (i): fail closed] A
    # remote consumer (Mutual Enrollment or Open Admission) is decided only by a
    # bound Capability Authority: never by internal policy or derived rules.
    return Opt.some(st.failure(q, "a remote consumer needs a Capability Authority"))
  if not st.authorityMode:
    return Opt.some(st.authorizer.decide(q))
  if q.consumer.len == 0:
    # [SPEC RUNTIME l.1553, l.1605; RUN-0858] The host's protected input; the
    # engine is never a consumer.
    return Opt.some(st.authorizer.issue(q, azAllow, psBootstrap))
  if st.caInst.isNil:
    if st.derivedRule(q):
      return Opt.some(
        st.authorizer.issue(q, azAllow, (if st.everBound: psRecovery else: psBootstrap))
      )
    # [SPEC RUNTIME l.236-248, l.1590-1596, l.3675-3680; RUN-0050, RUN-0051,
    # RUN-0859; CAP-0260] Nothing falls back to less constrained behaviour.
    return Opt.some(st.failure(q, "no Capability Authority binding"))
  Opt.none(AuthzAnswer)

func bypassesCache(q: AuthzRequest): bool =
  ## [SPEC CA l.883, l.885; RUNTIME l.3090, l.3404, §9.3.8; I85] Each needs a new
  ## evaluation and is never stored.
  q.fresh or q.action in {aaExecute, aaStop} or
    (q.action == aaRoute and q.operation == "renew_route")

proc known(st: State, q: AuthzRequest, bytes: var seq[byte]): Opt[AuthzAnswer] =
  ## The answer to `q` that needs no evaluation, from the cache too, if there is one;
  ## else `bytes` is the request to evaluate.
  result = st.immediate(q)
  if result.isSome:
    return
  bytes = encodeRequest(q, st.runtimeId).valueOr:
    return Opt.some(st.failure(q, "the request cannot be expressed: " & error))
  if not q.bypassesCache:
    result = st.cache.get(cacheKey(st.gen, bytes), st.wallNow, st.monoNow)

proc startEval(
  st: State, p: Pending, i: int, bytes: seq[byte], cacheable: bool, retries = 0
) {.gcsafe.}

func renewalOnly(p: Pending): bool =
  ## Every request of `p` is an execution renewal.
  result = true
  for q in p.reqs:
    if not q.renewal:
      return false

proc fill(st: State, p: Pending, i: int, answer: AuthzAnswer) {.gcsafe.}

proc askStale(st: State, p: Pending, last: int): bool =
  ## [IMPL-DECISION G1434; SPEC CA l.927 at 513c8faa] Every answer is in. The others waited
  ## for the `last` one, which was judged as it came (G1450): those that do not hold any
  ## more are asked for again, and this is true. It ends: after `MaxPasses` rounds, or at
  ## the evaluation deadline, which stays that of the first round, each of them is an
  ## evaluation failure instead.
  if p.whole:
    return false
  var stale: seq[int]
  for i, a in p.answers:
    if i != last and not st.holds(a):
      stale.add(i)
  if stale.len == 0:
    return false
  inc p.rounds
  let refused =
    if st.shuttingDown and not p.renewalOnly:
      "the Runtime is shutting down"
    elif getMonoTime() >= p.deadline:
      "the evaluation deadline passed"
    elif p.rounds >= MaxPasses:
      "the decisions kept going stale"
    else:
      ""
  if refused.len > 0:
    for i in stale:
      p.answers[i] = st.taken(st.failure(p.reqs[i], refused))
    return false
  for i in stale:
    p.filled[i] = false
  p.remaining = stale.len
  for i in stale:
    var bytes: seq[byte]
    let answer = st.known(p.reqs[i], bytes)
    if answer.isSome:
      st.fill(p, i, answer.get)
    else:
      st.startEval(p, i, bytes, not p.reqs[i].bypassesCache)
  true

proc fill(st: State, p: Pending, i: int, answer: AuthzAnswer) =
  if p.done or p.filled[i]:
    return
  p.answers[i] = st.taken(answer)
  p.filled[i] = true
  dec p.remaining
  if p.remaining == 0 and not st.askStale(p, i):
    p.done = true
    st.pendings.del(p.id)
    p.then(p.answers)

proc dispatchEval(st: State, job: sink EvalJob, renewal: bool) =
  let s = st.shared
  if renewal:
    inc st.renewBusy
    if not s.renewSpawned:
      try:
        createThread(s.renewWorker, renewWorkerMain, s)
        s.renewSpawned = true
      except ResourceExhaustedError:
        discard # [IMPL] the renewal waits; its deadline fails it closed
    try:
      s.renewals.send(job)
    except Exception:
      discard
    return
  inc st.evalBusy
  if st.evalBusy > s.evalSpawned and s.evalSpawned < EvalWorkers:
    try:
      createThread(s.evalWorkers[s.evalSpawned], evalWorkerMain, s)
      inc s.evalSpawned
    except ResourceExhaustedError:
      discard # the evaluation waits for a busy worker
  try:
    s.evals.send(job)
  except Exception:
    discard

func answered(w: WaitingEval): bool =
  ## Whether its operation has its answer without it: a deadline passed, the
  ## binding was lost, or the Runtime shuts down.
  w.pending.done or w.pending.filled[w.index]

proc dropAnswered(waiting: var Deque[WaitingEval]) =
  for _ in 0 ..< waiting.len:
    let w = waiting.popFirst()
    if not w.answered:
      waiting.addLast(w)

proc startEval(
    st: State, p: Pending, i: int, bytes: seq[byte], cacheable: bool, retries = 0
) =
  ## [plan §2.4] One `evaluate` on the ordinary lane, or on the renewal lane
  ## for an execution renewal (CA §5.1). The authority's in-flight count
  ## holds its realization until the evaluation returns.
  let q = p.reqs[i]
  let ca = st.caInst
  if ca.isNil or ca.state != msReady or ca.current != st.boundToken or
      ca.realization.isNil or ca.services.isNil:
    # [CAP-0344] The binding is being lost; nothing is admitted under it.
    st.fill(p, i, st.failure(q, "no Capability Authority binding"))
    return
  # Not one asked for an event's publisher, which waits for it and has others to
  # deliver to: each publishing thread asks for one at a time.
  # Nor a member of a host group, whose answer another start waits for [G1477].
  let open =
    not q.renewal and not q.present and not q.delivery and q.consumer.isAdmissionConsumer
  if open and st.openEvalBusy >= st.limits.openEvalWorkers:
    # [SPEC TRANSPORT §8.6; IMPL] They keep some of the lane's workers busy, not
    # all: what waits, waits apart, and takes no one else's place.
    let w = WaitingEval(
      pending: p, index: i, bytes: bytes, cacheable: cacheable, retries: retries
    )
    if q.refresh:
      # [IMPL-DECISION G1490] What strangers newly ask for ends no live admission.
      st.openRefreshQueue.dropAnswered()
      st.openRefreshQueue.addLast(w)
      return
    if st.openEvalQueue.len >= EvalQueue:
      st.openEvalQueue.dropAnswered()
    if st.openEvalQueue.len >= EvalQueue:
      st.fill(p, i, st.failure(q, "the evaluation queue is full"))
    else:
      st.openEvalQueue.addLast(w)
    return
  if not q.renewal and st.evalBusy >= EvalWorkers + EvalQueue:
    # [IMPL] An admission failure before evaluation begins. [CA §5.1
    # l.584-587] Ordinary saturation never takes the renewal lane's place;
    # there is at most one renewal per running instance (`MaxInstances`).
    st.fill(p, i, st.failure(q, "the evaluation queue is full"))
    return
  inc st.nextEval
  let e = Eval(
    id: st.nextEval,
    gen: st.gen,
    pending: p,
    index: i,
    bytes: bytes,
    authority: ca,
    ticket: newTicket(),
    seqAt: st.invalidations,
    retries: retries,
    cacheable: cacheable,
    renewal: q.renewal,
    open: open,
  )
  if open:
    inc st.openEvalBusy
  st.evals[e.id] = e
  inc ca.inflight
  let r = ca.realization
  st.dispatchEval(
    EvalJob(
      kind: ejRun,
      id: e.id,
      request: bytes,
      dispatch: r.dispatch,
      free: r.free,
      context: r.context,
      access: ca.services,
      ticket: e.ticket,
      runtimeId: st.runtimeId,
      profile: st.cfg.permissions,
    ),
    e.renewal,
  )

proc decideDetached(
    st: State, reqs: seq[AuthzRequest], then: Then, abort: Abort = nil, whole = false
) =
  ## [IMPL; C21] Decides `reqs` together, evaluating the ones that need it in
  ## parallel. `then` gets every answer, in order, on the Runtime thread: at
  ## once when none needs an evaluation, and all of them hold then (`askStale`),
  ## but for those of a `whole`. After shutdown is accepted no
  ## evaluation begins and `abort` runs instead (I85), except an execution
  ## renewal while the binding holds ([SPEC RUNTIME l.3731 (RUN-1199,
  ## TXT-0314)]; I85 amended).
  let p = Pending(
    reqs: reqs,
    answers: newSeq[AuthzAnswer](reqs.len),
    filled: newSeq[bool](reqs.len),
    remaining: reqs.len,
    whole: whole,
    then: then,
    abort: abort,
  )
  var toEval: seq[(int, seq[byte], bool)]
  for i, q in reqs:
    var bytes: seq[byte]
    let answer = st.known(q, bytes)
    if answer.isSome:
      p.answers[i] = st.taken(answer.get)
      p.filled[i] = true
      dec p.remaining
    else:
      toEval.add((i, bytes, not q.bypassesCache))
  if p.remaining == 0:
    p.done = true
    then(p.answers)
    return
  var renewals = st.caInst != nil
  for q in reqs:
    if not q.renewal:
      renewals = false
  if st.shuttingDown and not renewals:
    p.done = true
    if abort != nil:
      abort()
    else:
      for (i, _, _) in toEval:
        p.answers[i] = st.failure(reqs[i], "the Runtime is shutting down")
      then(p.answers)
    return
  inc st.nextPending
  p.id = st.nextPending
  p.deadline = getMonoTime() + st.evaluationDeadline
  for q in reqs:
    if q.decideBy.isSome:
      p.deadline = min(p.deadline, q.decideBy.get)
  st.pendings[p.id] = p
  for (i, bytes, cacheable) in toEval:
    st.startEval(p, i, bytes, cacheable)

type DecideCtx = ref object
  sync, completed, aborted: bool

# Judging Runtime Control events (G161 extension, G178) ------------------------------

proc admits(st: State, a: AuthzAnswer, operation: string, s: Subject): bool {.gcsafe.}

func listOperation(k: InvKind): string =
  case k
  of InvKind.Routes:
    $rmListRoutes
  of InvKind.Remote_listeners:
    $rmListRemoteListeners
  of InvKind.Provider_exports:
    $rmListProviderExports
  else:
    $rmListModules

func subjectKey(s: Subject): string =
  s.module & "\x1F" & s.instance & "\x1F" & s.provider & "\x1F" & s.route

func rcRequests(rec: RcRec, e: RcEntry): seq[AuthzRequest] =
  ## [G161 extension (TF-09)] The event's own decision, asked without a
  ## subject (its allow is applied to each); a hint also needs the list
  ## method's (RUNTIME l.3277), the one that method itself asks.
  result.add(
    AuthzRequest(
      action: aaObserveEvent,
      operation: $rec.event,
      consumer: rec.subscriber,
      filters: true,
    )
  )
  if e.hint:
    result.add(
      AuthzRequest(
        action: aaObserve,
        operation: listOperation(e.collection),
        consumer: rec.subscriber,
        filters: true,
      )
    )

proc rcAdmits(st: State, s: Subject, answers: seq[AuthzAnswer]): bool =
  ## Every decision admits the subject `s` (CA l.557-559; G226).
  for a in answers:
    if not st.admits(a, a.request.operation, s):
      return false
  true

proc judgedBy(st: State, e: RcEntry, answers: seq[AuthzAnswer]) =
  e.gen = st.gen
  e.invalidations = st.invalidations
  e.validUntil = Opt.none(uint64)
  for a in answers:
    if a.validUntil.isSome and
        (e.validUntil.isNone or a.validUntil.get < e.validUntil.get):
      e.validUntil = a.validUntil

func ofStranger(s: Subject): bool =
  ## [IMPL; G1357] A route of an Open Admission consumer, by its identifier.
  s.route.startsWith(AdmissionRoutePrefix)

proc keep(e: RcEntry, s: Subject, most: int) =
  ## [G178 (D2)] The hint `e` retains `s`, with at most `most` distinct
  ## subjects; past them it is marked overflowed. [G1370] Strangers' routes have
  ## half of the places. Of a further one the subject without its route stays, by
  ## which every decision that names no single route judges it as well, so that
  ## strangers never crowd out what an observer may see.
  var s = s
  if subjectKey(s) in e.keys:
    return
  let stranger = s.ofStranger
  if stranger and e.strangers >= max(most div 2, 1):
    e.routesLeft = true
    s.route = ""
    if subjectKey(s) in e.keys:
      return
  if e.keys.len >= most:
    e.overflowed = true
    return
  if stranger:
    inc e.strangers
  e.keys.incl(subjectKey(s))
  e.facts.add(s)

proc addFacts(st: State, rec: RcRec, e: RcEntry, admitted: seq[Subject]) =
  ## [G178 (D2)] The admitted subjects of the judged hint `e` join its
  ## collection's pending hint; the first ones make it, one queue entry.
  var p = rec.hints[e.collection]
  let first = p.isNil
  if first:
    p = RcEntry(
      blob: e.blob,
      hint: true,
      collection: e.collection,
      gen: e.gen,
      invalidations: e.invalidations,
      validUntil: e.validUntil,
    )
    rec.hints[e.collection] = p
  else:
    if p.gen != e.gen or p.invalidations != e.invalidations:
      p.stale = true
    if e.validUntil.isSome and
        (p.validUntil.isNone or e.validUntil.get < p.validUntil.get):
      p.validUntil = e.validUntil
  for s in admitted:
    p.keep(s, st.limits.rcHintFacts)
  p.overflowed = p.overflowed or e.overflowed
  p.routesLeft = p.routesLeft or e.routesLeft
  if first:
    # Last: a remote subscriber's queue is drained at once, and the hint is
    # judged by the subjects it has (RUNTIME l.3568-3571).
    st.enqueueRc(rec, p)

proc mayBeOwed(e: RcEntry, answers: seq[AuthzAnswer]): bool =
  ## [G178 (D2), G225] The hint `e`, none of whose retained subjects is
  ## admitted, may still be owed for one that is not retained. Nothing is owed
  ## under a deny. [G1370] A stranger's route is not retained only if its
  ## provider is, so just an allow that names single routes could tell the two
  ## apart.
  for a in answers:
    if a.outcome == azDeny:
      return false
  if e.overflowed:
    return true
  if e.routesLeft:
    for a in answers:
      if a.namesRoutes:
        return true

proc eventRefused(answers: seq[AuthzAnswer]): bool =
  ## [P3 ruling R6; SPEC INTERFACE l.1479] The event's own decision is no
  ## allow of any scope (a deny, a refusal, a failed evaluation): authority
  ## to receive the event has ended or cannot be established. A filtered
  ## allow only filters subjects (`rcAdmits`).
  answers.len > 0 and answers[0].outcome != azAllow

proc remoteExportAllowsSubject(
    st: State, event: RcEvent, collection: InvKind, hint: bool, s: Subject
): bool =
  ## [5-7b; RUN-0677] Export filter for remote forwarded RC event subscribers:
  ## never reveal unexported local providers or unrelated inventory.
  if event == reModuleState or (hint and collection == InvKind.Modules):
    if s.provider.len > 0:
      return st.remote.exportedThroughEnabled(s.provider)
    if s.instance.len > 0:
      let y = st.instances.getOrDefault(s.instance)
      return
        y != nil and y.providerId.len > 0 and
        st.remote.exportedThroughEnabled(y.providerId)
    return false
  if event == reRouteState or (hint and collection == InvKind.Routes):
    return s.provider.len > 0 and st.remote.exportedThroughEnabled(s.provider)
  true

proc remoteExportAdmitsEntry(st: State, rec: RcRec, e: RcEntry): bool =
  if not e.hint:
    return st.remoteExportAllowsSubject(rec.event, e.collection, false, e.subject)
  for s in e.facts:
    if st.remoteExportAllowsSubject(rec.event, e.collection, true, s):
      return true
  false

proc authorityAt(st: State): AuthorityAt =
  ## [G1370; SPEC CA §2, §8] What an answer of the authority depends on besides
  ## the question: its policy and its grants (each change is a notice; what ends
  ## a decision counts in `invalidations`, as an enrolment and a host group do),
  ## the attribute source (every write is a new version: instances with their
  ## modules, signers and packages, providers, facades) and the binding, whose
  ## loss is the loss of the notices. Time alone turns no deny into an allow: a
  ## grant has an end and no beginning, and no rule has either.
  (
    st.gen,
    st.invalidations,
    st.grantsIssued,
    (if st.cfg.facts.isNil: 0'u64 else: st.cfg.facts.version),
  )

proc hintDue(st: State, rec: RcRec, k: InvKind, factor = 1'i64) =
  ## [G1370] The next turn of `rec`'s held hint is `factor` intervals from now.
  let due = st.monoNow + int64(st.limits.openHintIntervalMs) * 1_000_000 * factor
  rec.turns[k] = Opt.some(due)
  if rec.held[k] != nil and (st.heldDue.isNone or due < st.heldDue.get):
    st.heldDue = Opt.some(due)

proc holdAgain(st: State, rec: RcRec, e: RcEntry) =
  ## [G1370] The hint `e` is asked about again after an interval, joined with
  ## what comes until then: no decision was obtained, or the authority changed
  ## while it was denied. Each failure in a row doubles the interval, up to 256
  ## times: some last until an operator acts (a rule that needs a signer nobody
  ## knows), and each is a record. A change of the authority ends the wait
  ## (`checkHeldHints`).
  let k = e.collection
  if rec.held[k].isNil:
    rec.held[k] = RcEntry(blob: e.blob, hint: true, collection: k)
    inc st.heldHints
  let h = rec.held[k]
  for s in e.facts:
    h.keep(s, st.limits.rcHintFacts)
  h.overflowed = h.overflowed or e.overflowed
  h.routesLeft = h.routesLeft or e.routesLeft
  h.askedAt = e.askedAt
  if e.askedAt != st.authorityAt:
    rec.failed[k] = 0
  st.hintDue(rec, k, 1'i64 shl min(rec.failed[k], 8))
  inc rec.failed[k]

proc judged(st: State, rec: RcRec, e: RcEntry, answers: seq[AuthzAnswer]) =
  ## [G178 (D3)] Admitted, the entry joins the queue or its pending hint; a
  ## subject the decisions do not admit is dropped. [G225] An event decision
  ## that does not allow ends the subscription with NOT_AUTHORISED.
  if not rec.active:
    return
  if eventRefused(answers):
    st.endRc(rec, ecNotAuthorised)
    return
  st.judgedBy(e, answers)
  if not e.hint:
    if rec.remote and
        not st.remoteExportAllowsSubject(rec.event, e.collection, false, e.subject):
      return
    if st.rcAdmits(e.subject, answers):
      st.enqueueRc(rec, e)
    return
  let list = answers[^1]
  if list.outcome == azDeny and list.source == psAuthority:
    # [G1370] The question names no subject: the deny is about every record of
    # the collection, as `list_routes` itself would be refused.
    rec.refused[e.collection] = Opt.some(e.askedAt)
    rec.failed[e.collection] = 0
    if e.askedAt != st.authorityAt:
      st.holdAgain(rec, e)
    return
  if list.outcome == azEvaluationFailed:
    st.holdAgain(rec, e)
    return
  if rec.failed[e.collection] > 0:
    rec.failed[e.collection] = 0
    st.hintDue(rec, e.collection)
  var admitted: seq[Subject]
  for s in e.facts:
    if (
      not rec.remote or st.remoteExportAllowsSubject(rec.event, e.collection, true, s)
    ) and st.rcAdmits(s, answers):
      admitted.add(s)
  if admitted.len > 0:
    st.addFacts(rec, e, admitted)
  elif e.mayBeOwed(answers):
    st.loseRc(rec, "a hint it may be owed names only subjects it did not retain")

proc turnOver(st: State, rec: RcRec, e: RcEntry) =
  ## [G1370] The hint `e` of the strangers' turn has its decisions: what waits
  ## behind it is looked at again.
  if e.turn:
    rec.inTurn[e.collection] = false
    if rec.held[e.collection] != nil:
      st.heldDue = Opt.some(st.monoNow)

proc judgeRc(st: State, rec: RcRec) {.gcsafe.} =
  ## [G178 (D3); C21] The unjudged entries in order, one decision at a time:
  ## an answer that needs no evaluation is used at once, so the list only
  ## holds entries behind an evaluation, and a later entry never overtakes
  ## one parked on its decision.
  while rec.active and not rec.judging and rec.unjudged.len > 0:
    let e = rec.unjudged.peekFirst()
    rec.judging = true
    e.askedAt = st.authorityAt
    let ctx = DecideCtx(sync: true)
    st.decideDetached(
      rcRequests(rec, e),
      proc(answers: seq[AuthzAnswer]) =
        rec.judging = false
        ctx.completed = true
        if rec.unjudged.len > 0 and rec.unjudged.peekFirst() == e:
          discard rec.unjudged.popFirst()
          st.turnOver(rec, e)
          st.judged(rec, e, answers)
        if not ctx.sync:
          st.judgeRc(rec)
      ,
      proc() =
        # [I85] Shutdown: no evaluation begins; the entry is dropped.
        rec.judging = false
        ctx.completed = true
        if rec.unjudged.len > 0 and rec.unjudged.peekFirst() == e:
          discard rec.unjudged.popFirst()
          st.turnOver(rec, e)
        if not ctx.sync:
          st.judgeRc(rec)
      ,
    )
    ctx.sync = false
    if not ctx.completed:
      return

proc offerRc(st: State, rec: RcRec, e: RcEntry) {.gcsafe.} =
  ## [G178 (D3), G225] One fanned-out entry; one more than `rcUnjudged`
  ## waiting for decisions loses the subscription.
  if not rec.active:
    return
  if rec.unjudged.len >= st.limits.rcUnjudged:
    st.loseRc(rec, "the decisions on its events fell behind")
    return
  rec.unjudged.addLast(e)
  st.judgeRc(rec)

proc mayAsk(st: State, rec: RcRec, k: InvKind): bool =
  ## [G1370] The authority did not deny the list method, or changed since.
  rec.refused[k].isNone or rec.refused[k].get != st.authorityAt

proc takeTurn(st: State, rec: RcRec, e: RcEntry) =
  ## [G1370] The one hint for what strangers did until now goes to be judged.
  e.turn = true
  rec.inTurn[e.collection] = true
  rec.turns[e.collection] =
    Opt.some(st.monoNow + int64(st.limits.openHintIntervalMs) * 1_000_000)
  st.offerRc(rec, e)

proc offerHint(
    st: State, rec: RcRec, blob: RcBlob, collection: InvKind, subject: Subject
) =
  ## [SPEC RUNTIME l.3566-3573; G178 (D2), G1370] A change of one record, for one
  ## subscription. Hints may be joined, and authority is due before one is
  ## committed; so it is judged later, joined with what else comes until then:
  ##
  ## - after a deny of the list method, once the authority changed. The deny is
  ##   not used again (CA §5: it has no `valid_until`): the hint waits for a
  ##   decision of its own;
  ## - a stranger's, at the strangers' next turn. A turn takes one place in
  ##   `unjudged`, and waits while there is none, so strangers never cost anyone
  ##   a subscription.
  ##
  ## A change that need not wait takes what waits along: a hint of its own would
  ## go first each time, and tell nothing of what the held one has.
  if not rec.active:
    return
  let stranger = subject.ofStranger
  let wait =
    not st.mayAsk(rec, collection) or (
      stranger and (
        rec.inTurn[collection] or st.monoNow < rec.turns[collection].get(low(int64)) or
        rec.unjudged.len >= st.limits.rcUnjudged
      )
    )
  var e = rec.held[collection]
  if e.isNil:
    e = RcEntry(blob: blob, hint: true, collection: collection)
    if wait:
      rec.held[collection] = e
      inc st.heldHints
  elif not wait:
    rec.held[collection] = nil
    dec st.heldHints
  e.keep(subject, st.limits.rcHintFacts)
  if wait:
    let due = rec.turns[collection].get(st.monoNow)
    if st.mayAsk(rec, collection) and (st.heldDue.isNone or due < st.heldDue.get):
      st.heldDue = Opt.some(due)
  elif stranger:
    st.takeTurn(rec, e)
  else:
    st.offerRc(rec, e)

proc checkHeldHints(st: State) =
  ## [G1370] The hints that waited for their turn, or for a change of the
  ## authority.
  if st.heldHints == 0:
    return
  let
    now = st.monoNow
    at = st.authorityAt
  if at == st.heldAt and (st.heldDue.isNone or now < st.heldDue.get):
    return
  st.heldAt = at
  st.heldDue = Opt.none(int64)
  var next = Opt.none(int64)
  # A copy: a loss in the loop removes from it.
  var subs = st.rcByEvent[reInventory]
  for rec in subs:
    for k in InvKind:
      let e = rec.held[k]
      # What waits for the authority, or for the decisions on the turn before,
      # is looked at when that is over.
      if e.isNil or not st.mayAsk(rec, k) or rec.inTurn[k]:
        continue
      var due = rec.turns[k].get(now)
      if rec.failed[k] > 0 and e.askedAt != at:
        rec.failed[k] = 0
        due = now
      if due <= now and rec.unjudged.len >= st.limits.rcUnjudged:
        due = now + int64(st.limits.openHintIntervalMs) * 1_000_000
      if due > now:
        if next.isNone or due < next.get:
          next = Opt.some(due)
        continue
      rec.held[k] = nil
      dec st.heldHints
      st.takeTurn(rec, e)
  if next.isSome and (st.heldDue.isNone or next.get < st.heldDue.get):
    st.heldDue = next

proc rerun(st: State, op: OpCtx, come: seq[(string, AuthzAnswer)] = @[]) =
  ## The parked operation's handler again, with the answers that have just `come`, by the
  ## keys they were asked by, and of those it had the ones that still hold [G1434].
  inc op.passes
  st.dropStale(op)
  for (key, a) in come:
    op.decided[key] = a
  let saved = st.op
  st.op = op
  st.handle(op.q)
  st.op = saved

proc captureOf(st: State, q: AuthzRequest, a: AuthzAnswer): CallCapture =
  ## [SPEC CA l.1219-1224; CAP-0389 to CAP-0392] The snapshot of an applied
  ## call decision: its own id (a cached decision's too), the enforced call
  ## scope and its retention; empty when it requires no record.
  if not a.allows or not (a.retainRequest or a.retainResponse):
    return CallCapture()
  let scope = enforcedScope(q, st.runtimeId).valueOr:
    return CallCapture()
  if q.consumer.isAdmissionConsumer:
    let parts = admissionConsumerParts(q.consumer)
    return CallCapture(
      decisionId: a.decisionId,
      scope: scope,
      retainRequest: a.retainRequest,
      retainResponse: a.retainResponse,
      runtimeId: st.runtimeId,
      admissionTargetRuntime: parts.targetRuntime,
      admissionId: parts.admissionId,
    )
  CallCapture(
    decisionId: a.decisionId,
    scope: scope,
    retainRequest: a.retainRequest,
    retainResponse: a.retainResponse,
    runtimeId: st.runtimeId,
    consumer: q.consumer,
  )

proc captureRc(st: State, reqs: openArray[AuthzRequest], answers: seq[AuthzAnswer]) =
  ## [SPEC CA l.1228-1232; CAP-0209] The decision applied to a Runtime Control
  ## call is the one over its Runtime Control scope (a `stop_module`'s
  ## execution decision is not); its capture goes back with the call's reply
  ## (`answer`), and the caller records the call after its outcome.
  let q = st.op.q
  let bare = (if q.kind in {rqRc, rqConfigCommit}: $q.rc.m
  else: q.bare)
  for i, r in reqs:
    if r.action in {aaRuntimeControl, aaLifecycle, aaObserve} and r.operation == bare:
      let c = st.captureOf(r, answers[i])
      if c.retains:
        keepCapture(cast[pointer](q.reply), c)

proc shuttingDownReply(q: Request) =
  q.reply.answerError(ecNotReady, "the Runtime is shutting down")

proc decide(st: State, reqs: openArray[AuthzRequest]): Opt[seq[AuthzAnswer]] =
  ## [IMPL] The answers to `reqs`, or none when the operation is parked (its
  ## handler returns and runs again once its evaluations answer) or was
  ## answered NOT_READY because shutdown closed admission.
  var op = st.op
  if op.isNil:
    op = OpCtx() # [IMPL] no request to run again: a parked answer is dropped
  var todo: seq[AuthzRequest]
  for q in reqs:
    if q.key notin op.decided:
      var dup = false
      for t in todo:
        if t.key == q.key:
          dup = true
      if not dup:
        todo.add(q)
  if todo.len > 0:
    if op.passes >= MaxPasses:
      for q in todo:
        op.decided[q.key] =
          st.taken(st.failure(q, "the operation took too many passes"))
    else:
      let ctx = DecideCtx(sync: true)
      let operation = op
      let asked = todo
      st.decideDetached(
        asked,
        proc(got: seq[AuthzAnswer]) =
          var come: seq[(string, AuthzAnswer)]
          for j, a in got:
            come.add((asked[j].key, a))
          ctx.completed = true
          if not ctx.sync:
            st.rerun(operation, come)
            return
          for (key, a) in come:
            operation.decided[key] = a,
        proc() =
          ctx.aborted = true
          if not ctx.sync:
            shuttingDownReply(operation.q)
        ,
      )
      ctx.sync = false
      if ctx.aborted:
        shuttingDownReply(op.q)
        return Opt.none(seq[AuthzAnswer])
      if not ctx.completed:
        return Opt.none(seq[AuthzAnswer])
  var answers: seq[AuthzAnswer]
  for q in reqs:
    answers.add(op.decided.getOrDefault(q.key))
  if st.op != nil and st.op.q.kind in {rqRc, rqRcPrecheck, rqConfigCommit}:
    st.captureRc(reqs, answers)
  Opt.some(answers)

const Parked = EngineError(code: ecOk, message: "parked")
  ## [IMPL] what a check gives when its operation was parked or answered

func parked(e: EngineError): bool =
  e.code == ecOk and e.typed.isNone

proc answerFailure(q: Request, e: EngineError) =
  if e.isTyped:
    q.reply.answer(Reply(error: Opt.some(e)))
  elif not e.parked:
    q.reply.answerError(e.code, e.message)

func notAuthorised(): EngineError =
  engineError(ecNotAuthorised, "not authorised")

proc check(st: State, reqs: varargs[AuthzRequest]): Opt[EngineError] =
  ## [SPEC RUNTIME l.1646-1653; TL-04] None when every request is allowed;
  ## otherwise NOT_AUTHORISED, the same for a deny, an evaluation failure and
  ## an allow that excludes the operation (the code is only retained), or
  ## `Parked`.
  let d = st.decide(@reqs).valueOr:
    return Opt.some(Parked)
  for a in d:
    if not a.allows:
      return Opt.some(notAuthorised())
  Opt.none(EngineError)

template require(st: State, q: Request, reqs: varargs[AuthzRequest]) =
  let refused = st.check(reqs)
  if refused.isSome:
    q.answerFailure(refused.get)
    return

proc requestBytes(st: State, q: AuthzRequest): seq[byte] =
  encodeRequest(q, st.runtimeId).get(newSeq[byte]())

# Execution authorization over time (CA §8 l.854-892; plan §2.9, §2.10) ---------------

func executing(x: Inst): bool =
  ## An attempt or realization running under an authorization that ends.
  x.state in {msLoaded, msReady} and x.exec.isSome and x.exec.get.ends

func failureKind(e: ExecEnding): FailureKind =
  case e
  of eeExpired: fkAuthorityExpired
  of eeRevoked: fkAuthorityRevoked
  of eeDenied: fkAuthorityDenied
  of eeNone, eeFailed: fkAuthorityEvaluationFailed

proc stopForAuthority(st: State, x: Inst, kind: FailureKind) =
  ## [SPEC RUNTIME §10.1 l.3663-3666; CA l.880; plan §2.10] An ended execution
  ## authorization stops the instance at once, without waiting for a
  ## re-evaluation or a renewal answer (CAP-0349): its Runtime Control binding
  ## and admissions into it end as it enters `stopping` (RUN-0904), its
  ## routes follow (G170), its cleanup asks no stop grant (CAP-0291), and
  ## intent and origin stay (RUN-1066). It ends `unloaded` with `failure` set
  ## to `kind`, or `error` with `cleanup-timeout` when the stop deadline
  ## passes [G168 extended]. Orchestration resumes it with `recover_module`
  ## (RUN-0696); the engine never restarts it (RUN-0693).
  if x.state notin {msLoaded, msReady}:
    return
  st.diagnose("the execution authorization of " & x.id & " ended: " & $kind)
  if st.isLoader(x) and st.loaderOwns():
    # [SPEC RUNTIME l.3686 (TXT-0308); IMPL-DECISION G360, G253] The Module
    # Loader leaving `ready` while it owns realizations has failed: an
    # enforcement stop counts as its realization ending. What it owns is
    # orphaned and termination arranged (`loaderLost`), never a release
    # through a Loader that is stopping.
    st.loaderLost(Failure(kind: kind))
    return
  x.enforced = Opt.some(Failure(kind: kind))
  st.stopInstance(x, nil, keepIntent = true, enforcement = true)

proc endExecution(st: State, x: Inst, ending: ExecEnding) =
  if ending != eeNone:
    st.stopForAuthority(x, ending.failureKind)

proc execRenewed(st: State, x: Inst, serial: int, a: AuthzAnswer) =
  ## [SPEC CA l.881-888; plan §2.9] A renewal's answer, unless the
  ## authorization it renews has ended meanwhile.
  if x.execSerial != serial or not x.executing:
    return
  var a = a
  if a.outcome == azAllow and x.installed.isSome and
      not a.keepsInstalled(x.installed.get, st.profile):
    # [I93; plan §2.6] A renewal narrowing an installed permission ends the
    # authorization, as a narrowed execution does.
    a.narrowed = true
  let (wall, mono) = (st.wallNow, st.monoNow)
  st.endExecution(x, x.exec.get.renewed(a, st.gen, wall, mono))

proc renewExecution(st: State, x: Inst) =
  ## [SPEC CA §5.1 l.569-571, l.881-882; CAP-0304, CAP-0311] Before the
  ## validity end: the same decision for the same retained consumer, target
  ## and scopes, with `execution_renewal`, on the renewal lane. The field is
  ## set only here, while the authorization is valid.
  x.exec.get.renewing = true
  let serial = x.execSerial
  var q = x.exec.get.request
  q.renewal = true
  st.decideDetached(
    @[q],
    proc(got: seq[AuthzAnswer]) =
      st.execRenewed(x, serial, got[0]),
    proc() =
      # [I85 amended] Not begun during shutdown (no binding): the validity
      # end still applies, and a later renewal falls due.
      if x.execSerial == serial and x.executing:
        x.exec.get.renewing = false
    ,
  )

proc checkExecutions(st: State) =
  ## [SPEC CA l.883-884; CAP-0342, CAP-0352] A validity end reached on either
  ## clock stops the instance as `authority-expired`, with no grace; a
  ## renewal is asked for when it is due, during shutdown too [SPEC RUNTIME
  ## l.3731 (RUN-1199); I85 amended].
  var due: seq[Inst]
  for x in st.instances.values:
    if x.executing:
      due.add(x)
  for x in due:
    if not x.executing:
      continue
    if x.exec.get.expired(st.wallNow, st.monoNow):
      st.stopForAuthority(x, fkAuthorityExpired)
    elif x.exec.get.renewalDue(st.monoNow):
      st.renewExecution(x)

proc nextExecution(st: State): Opt[MonoTime] =
  ## When the Runtime thread next looks at an execution authorization, on the
  ## real monotonic clock.
  var t = Opt.none(int64)
  for x in st.instances.values:
    if x.executing:
      let ev = x.exec.get.nextEvent # renewals during shutdown too (RUN-1199)
      if ev.isSome and (t.isNone or ev.get < t.get):
        t = ev
  if t.isNone:
    return Opt.none(MonoTime)
  Opt.some(getMonoTime() + initDuration(nanoseconds = max(t.get - st.monoNow, 0)))

type Ending =
  proc(id: string, x: var ExecAuth): ExecEnding {.closure, gcsafe, raises: [].}

proc endExecutions(st: State, ending: Ending) =
  ## Each running execution's authorization through `ending`; those it ends
  ## are stopped once every one has been looked at.
  var hit: seq[(Inst, ExecEnding)]
  for x in st.instances.values:
    if x.executing:
      let e = ending(x.id, x.exec.get)
      if e != eeNone:
        hit.add((x, e))
  for (x, e) in hit:
    st.endExecution(x, e)

# The binding -----------------------------------------------------------------------------

proc bindingRefusal(st: State, x: Inst): string =
  ## [SPEC RUNTIME l.1568-1583: RUN-0314 to RUN-0317; CA §1: CAP-0003,
  ## CAP-0005, CAP-0006] A local instance realized in direct mode (every
  ## realization here is), `ready`, whose primary contract is the pinned
  ## Capability Authority contract, with a generic dispatch through which
  ## `evaluate`, `grant_changed` and `policy_changed` resolve. Empty when
  ## bindable.
  if x.realization.isNil or x.services.isNil:
    return "it has no realization"
  if x.providerId.len == 0:
    # [SPEC RUNTIME l.156-164, l.1563; I88] A system service provider is a
    # provider backed by its instance: a record that declares no contract
    # has no provider record (l.1349-1350), so it is not bound.
    return "it has no provider record"
  let roots = caRoots()
  let root = toDigest(roots.contract)
  let b = x.realization
  if b.dispatch.isNil:
    return "it has no generic dispatch"
  let primary = b.contracts.primary
  # [RUN-0316; G393] The realization's primary is checked here too; a ready
  # record with a provider record states it (`checkContracts`).
  if root.isNone or
      (x.record.primaryContract.isSome and x.record.primaryContract != root) or
      primary.isNone or primary.get.root != root.get:
    return "its primary contract is not the pinned Capability Authority contract"
  let sel = selectContract(b.contracts, root.get, st.ctx)
  if sel.isNone or sel.get.methodRoot("evaluate") != toDigest(roots.evaluate):
    return "evaluate does not resolve"
  if sel.get.eventRoot(GrantChangedName) != toDigest(roots.grantChanged) or
      sel.get.eventRoot(PolicyChangedName) != toDigest(roots.policyChanged):
    return "its notifications do not resolve"
  ""

proc failOutstanding(st: State, reason: string, shutdown = false) =
  ## Every outstanding evaluation is abandoned: its invocation is marked
  ## cancelled and its late result discarded. Its operation gets an
  ## evaluation failure, or at shutdown its `abort`. [SPEC RUNTIME l.3731;
  ## I85 amended] At shutdown an execution renewal in flight is spared, both
  ## its evaluation and its operation: the authority stays usable for it.
  var ps: seq[Pending]
  for p in st.pendings.values:
    if not (shutdown and p.renewalOnly):
      ps.add(p)
  for e in st.evals.values:
    if shutdown and e.pending != nil and e.pending.renewalOnly:
      continue
    e.abandoned = true
    e.ticket.cancelled.store(true)
  for p in ps:
    if p.done:
      continue
    if shutdown and p.abort != nil:
      p.done = true
      st.pendings.del(p.id)
      p.abort()
    else:
      for i in 0 ..< p.reqs.len:
        if not p.filled[i]:
          st.fill(p, i, st.failure(p.reqs[i], reason))

proc loseBinding(st: State, reason: string, orderly = false) =
  ## [SPEC CA §8 l.852-858, l.898-904; plan §2.3] In one step: admission
  ## under the old generation closes (CAP-0344, CAP-0346), parked evaluations
  ## are answered as evaluation failures and their late results discarded,
  ## and the cache is cleared (CAP-0172, CAP-0345). [I85 amended] Shutdown is
  ## not binding loss: parked operations were answered NOT_READY when it was
  ## accepted, and the release shutdown initiates once the authority's hold
  ## ends (`orderly`) leaves no execution it must end. A real loss during
  ## shutdown, while the authority is held for renewals (RUN-1199), still
  ## ends the executions it authorized and fails a renewal spared at
  ## shutdown.
  if st.caInst.isNil:
    return
  st.caInst = nil
  st.boundToken = ""
  inc st.gen
  st.cache.clear()
  if orderly:
    return
  st.diagnose("the Capability Authority binding is lost: " & reason)
  st.failOutstanding("the Capability Authority binding was lost")
  # [SPEC CA l.854; plan §2.13; I85] Every execution it authorized ends,
  # classified `authority-evaluation-failed`; bootstrap- and
  # recovery-authorized ones (orchestration, the authority) keep running.
  st.endExecutions(
    proc(id: string, x: var ExecAuth): ExecEnding =
      eeFailed
  )
  st.invalidateRoutes()

proc checkBinding(st: State) {.gcsafe.} =
  ## [SPEC RUNTIME l.1568-1583, l.1595-1596; plan §2.3] After every step: the
  ## binding is lost when its instance leaves `ready` or its realization
  ## changes, and established, with a fresh generation and its notification
  ## path, once the configured instance is `ready`, exposed and passes the
  ## checks, before any later request is handled. The host configuration
  ## authorizes it, never the candidate (RUN-0307, RUN-0308; CAP-0008).
  if not st.authorityMode:
    return
  let id = st.cfg.authority.get.instance
  let x = st.instances.getOrDefault(id)
  if st.caInst != nil and (
    x != st.caInst or x.state != msReady or x.current != st.boundToken or
    x.realization.isNil
  ):
    st.loseBinding(
      "the authority instance is " & (if x.isNil: "retired" else: $x.state),
      orderly =
        st.shuttingDown and x == st.caInst and x.state == msStopping and
        x.enforced.isNone,
    )
  if st.caInst.isNil and not st.shuttingDown and x != nil and x.state == msReady and
      not x.pending and not x.isTaking:
    let refused = st.bindingRefusal(x)
    if refused.len == 0:
      inc st.gen # [CAP-0344] fresh for each establishment
      st.caInst = x
      st.boundToken = x.current
      st.everBound = true
      st.bindNote = ""
      # [RUN-0855] An equal revision under a new binding gives no continuity.
      st.policyRevision = 0
      st.revokedGrants.setLen(0)
    elif st.bindNote != x.current:
      st.bindNote = x.current
      st.diagnose("the authority instance " & x.id & " is not bound: " & refused)

# Evaluation results ----------------------------------------------------------------------

proc isStale(st: State, e: Eval, res: EvalResult): bool =
  ## [CAP-0343] A result made before a notice processed since its dispatch.
  if res.policyRevision < st.policyRevision or st.signersEnded > e.seqAt:
    return true
  for (n, g) in st.revokedGrants:
    if n > e.seqAt and g in res.grants:
      return true
  false

proc pumpOpenEvals(st: State) =
  ## Begins the evaluations for Open Admission consumers there is room for, the
  ## refreshes of live admissions first [G1490].
  while st.openRefreshQueue.len + st.openEvalQueue.len > 0 and
      st.openEvalBusy < st.limits.openEvalWorkers:
    let w =
      if st.openRefreshQueue.len > 0:
        st.openRefreshQueue.popFirst()
      else:
        st.openEvalQueue.popFirst()
    if w.answered:
      continue
    let q = w.pending.reqs[w.index]
    if q.action != aaAdmission and not st.liveAdmission(q.consumer):
      # Its admission ended while it waited. (What is asked about an admission
      # itself may be its Hello's, which is not live yet.)
      st.fill(w.pending, w.index, st.failure(q, "its admission ended"))
    else:
      st.startEval(w.pending, w.index, w.bytes, w.cacheable, w.retries)

proc evaluated(st: State, id: int, res: EvalResult) =
  ## [plan §2.4] One evaluation's verdict on the Runtime thread: dropped when
  ## abandoned (a deadline, a lost binding, shutdown), evaluated again when a
  ## notice made it stale, an evaluation failure when it expired before use
  ## (CAP-0260), otherwise retained, cached when eligible, and given to its
  ## operation.
  var e: Eval
  if not st.evals.pop(id, e):
    return
  if e.renewal:
    dec st.renewBusy
  else:
    dec st.evalBusy
  if e.open:
    dec st.openEvalBusy
  defer:
    st.pumpOpenEvals()
  freeTicket(e.ticket)
  let ca = e.authority
  dec ca.inflight
  if ca.inflight == 0 and ca.releasePending:
    st.releaseRealization(ca)
  let p = e.pending
  if e.abandoned or e.gen != st.gen or p.done or p.filled[e.index]:
    return
  let q = p.reqs[e.index]
  if res.verdict != evFailed and st.isStale(e, res):
    if e.retries + 1 >= MaxPasses:
      st.fill(p, e.index, st.failure(q, "the decisions kept going stale"))
    else:
      st.startEval(p, e.index, e.bytes, e.cacheable, e.retries + 1)
    return
  var a = AuthzAnswer(source: psAuthority, scope: q.scopeOf, request: q)
  let (wall, mono) = st.clocks
  case res.verdict
  of evFailed:
    a.decisionId = st.authorizer.nextId()
    a.outcome = azEvaluationFailed
    a.errorCode = res.errorCode
    a.reason = res.reason
  of evAllow, evDeny:
    a.decisionId = res.decisionId
    a.outcome = (if res.verdict == evAllow: azAllow else: azDeny)
    a.policyRevision = res.policyRevision
    a.issuedAt = res.issuedAt
    a.validUntil = res.validUntil
    a.grants = res.grants
    a.retainRequest = res.retainRequest
    a.retainResponse = res.retainResponse
    a.allowed = res.allowed
    a.denialCode = res.denialCode
    if res.validUntil.isSome and wall >= res.validUntil.get:
      # [CAP-0260, CAP-0342] expired before it could be used
      st.cache.expire(wall)
      a.outcome = azEvaluationFailed
      a.reason = "the decision expired before it was used"
    elif a.outcome == azAllow:
      a.narrowed = a.narrowedFor(e.bytes, st.runtimeId, st.profile)
  when defined(lcnTestHooks):
    st.stepClock(cuDecision)
  st.authorizer.retain(a)
  if a.outcome == azAllow and not a.narrowed and a.validUntil.isSome and e.cacheable and
      (not q.consumer.isAdmissionConsumer or st.liveAdmission(q.consumer)):
    # By the reading that judged it, so the monotonic clock was read first: the
    # entry may be over some nanoseconds before the decision is.
    st.cache.put(
      cacheKey(e.gen, e.bytes), a, monoEnd(a.validUntil.get, wall, mono), Opt.some(wall)
    )
  st.fill(p, e.index, a)

proc checkEvaluations(st: State, now: MonoTime) =
  ## [IMPL] The evaluation deadline: the operation gets an evaluation failure
  ## and the hung `evaluate`'s invocation is marked cancelled; its late
  ## result is discarded.
  var due: seq[Pending]
  for p in st.pendings.values:
    if not p.done and now >= p.deadline:
      due.add(p)
  for p in due:
    for e in st.evals.values:
      if e.pending == p:
        e.abandoned = true
        e.ticket.cancelled.store(true)
    for i in 0 ..< p.reqs.len:
      if not p.filled[i]:
        st.fill(p, i, st.failure(p.reqs[i], "the evaluation deadline passed"))

# Notifications ---------------------------------------------------------------------------

proc pathLoss(st: State, reason: string) =
  ## [SPEC CA §8 l.893-897; CAP-0177, CAP-0183] The notification path is
  ## lost: binding loss, then [IMPL] a new binding at once when the authority
  ## is still ready, with a fresh generation and nothing carried over.
  st.loseBinding("the notification path is lost: " & reason)
  st.checkBinding()
  st.checkSystemBinding()

proc grantEnded(st: State, grant: string, expired: bool) =
  ## [SPEC CA l.884-891, l.943; CAP-0185, CAP-0170] A revoked or expired
  ## grant: the decisions listing it are no longer used, and the executions
  ## whose authorization used it end.
  inc st.invalidations
  if st.evals.len == 0:
    st.revokedGrants.setLen(0)
  else:
    var oldest = high(uint64)
    for e in st.evals.values:
      oldest = min(oldest, e.seqAt)
    st.revokedGrants.keepItIf(it[0] > oldest)
    st.revokedGrants.add((st.invalidations, grant))
  st.cache.dropGrant(grant)
  st.endExecutions(
    proc(id: string, x: var ExecAuth): ExecEnding =
      x.onGrantEnded(grant, expired)
  )
  st.reauthRoutes(grant)

proc policyChanged(st: State, n: Notice) =
  ## [SPEC CA l.871-876, l.920; CAP-0184, CAP-0166 to CAP-0169] The cache
  ## is cleared and every execution authorization not kept by the retention
  ## rule ends as revoked (`execauth.onPolicyChange`).
  inc st.invalidations
  st.policyRevision = max(st.policyRevision, n.revision)
  st.cache.clear()
  let gen = st.gen
  st.endExecutions(
    proc(id: string, x: var ExecAuth): ExecEnding =
      x.onPolicyChange(n, id, gen)
  )
  st.reauthRoutes("")

proc notice(st: State, q: Request) =
  ## [SPEC CA §8 l.910-928; RUNTIME l.1576-1583; plan §2.8] A notice from the
  ## publishing thread, in order with every admission (CAP-0341). Under
  ## internal policy it is an ordinary publication (`admitted` false).
  ## Otherwise it is consumed: one not from the bound authority's current
  ## realization is ignored; one that does not read is notification-path
  ## loss. Issuance invalidates nothing (CAP-0171).
  if not st.authorityMode:
    q.reply.answer(Reply())
    return
  q.reply.answer(Reply(admitted: true))
  let x = st.caInst
  if x.isNil or q.origin.instance != x.id or q.attempt != st.boundToken:
    st.diagnose(
      "a " & q.bare & " notice from " & q.origin.instance &
        ", which is not the bound authority, was ignored"
    )
    return
  if q.payload.len == 0:
    st.pathLoss("a notice was dropped")
    return
  let n = readNotice(q.bare, q.payload, st.runtimeId).valueOr:
    st.pathLoss(error)
    return
  case n.kind
  of nkGrant:
    if n.ended:
      st.grantEnded(n.grant, n.expired)
    else:
      inc st.grantsIssued
  of nkPolicy:
    st.policyChanged(n)

# Facts -------------------------------------------------------------------------------------

func signerOf(
    sel: RetainedPackageSelection
): LogosNSRuntimeControlExecutionSelectionSignerMap =
  LogosNSRuntimeControlExecutionSelectionSignerMap(
    profile: sel.signerProfile, public_key: sel.signerPublicKey
  )

proc putFacts(st: State, x: Inst, refresh = false) =
  ## [G47; C11; PKG-0423; RUN-0996; R l.3384-3390] The attribute source learns
  ## an instance before it is exposed. For package-backed instances,
  ## `selection.package` is populated from creation, and `selection.signer` is
  ## `x.activeSigner`: never the retained selection's, which is provenance and
  ## not current trust (PM l.411, PKG-0424; G726). A change of it with
  ## `refresh` invalidates the cached decisions for `x`.
  let f = st.cfg.facts
  if f == nil:
    return
  var instFacts = InstanceFacts(module: x.record.module)
  if x.packagePin.isSome:
    let pin = x.packagePin.get
    type P =
      LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicPlacementChoiceKind

    let placement =
      case x.record.placement
      of "sandbox": P.Sandbox
      of "container": P.Container
      else: P.Process
    instFacts.selection = Opt.some(
      ExecutionSelection(
        implementation: LogosNSRuntimeControlExecutionSelectionImplementationChoice(
          kind:
            LogosNSRuntimeControlExecutionSelectionImplementationChoiceKind.Hosted_dynamic,
          arm_Hosted_dynamic: LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicMap(
            placement: LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicPlacementChoice(
              kind: placement
            )
          ),
        ),
        package: Opt.some(
          LogosNSRuntimeControlExecutionSelectionPackageMap(
            package: pin.package, version: pin.version
          )
        ),
        signer: x.activeSigner,
      )
    )
    let changed = updateInstanceSelection(f, x.id, instFacts).valueOr:
      st.diagnose("the attribute source refused instance " & x.id & ": " & error)
      if refresh:
        st.cache.dropInstance(x.id, x.providerId)
        inc st.invalidations
      return
    if refresh and changed:
      st.cache.dropInstance(x.id, x.providerId)
      inc st.invalidations
  else:
    putInstance(f, x.id, instFacts).isOkOr:
      st.diagnose("the attribute source refused instance " & x.id & ": " & error)
      return
  if x.providerId.len > 0:
    putProvider(f, x.providerId, x.id).isOkOr:
      st.diagnose(
        "the attribute source refused provider " & x.providerId & ": " & error
      )

proc dropFacts(st: State, x: Inst) =
  let f = st.cfg.facts
  if f != nil:
    if x.providerId.len > 0:
      discard removeProvider(f, x.providerId)
    removeInstance(f, x.id).isOkOr:
      st.diagnose("the attribute source kept instance " & x.id & ": " & error)
  st.cache.dropInstance(x.id, x.providerId)

# Routes under authority ------------------------------------------------------------------

func expired(r: Route, wallNow: uint64, monoNow: int64): bool =
  ## [SPEC RUNTIME l.2940-2946; RUN-0939] At `expires_at` by the wall
  ## clock or by the monotonic deadline fixed when it was set.
  r.expiresAt.isSome and (
    wallNow >= r.expiresAt.get or
    (r.monoDeadline.isSome and monoNow >= r.monoDeadline.get)
  )

func over(adm: OpenAdmission, wallNow: uint64, monoNow: int64): bool =
  ## At the authority's deadline, by either clock.
  wallNow >= adm.validUntilWallMs or monoNow >= adm.monoDeadline

proc expireIfDue(st: State, r: Route) =
  ## [TL-03 interim (G218)] An expired route is `revoked` with
  ## `authority-expired`: its handles and observers get NOT_AUTHORISED
  ## (RUN-0550, CAP-0050, RUN-0836) and it cannot be renewed (l.3094).
  if r == nil or r.isTerminal:
    return
  let (wall, mono) = st.clocks
  if r.openAdmissionToken.len > 0:
    # Its admission first: that end names the routes that went with it.
    let adm = st.openAdmissions.getOrDefault(r.openAdmissionToken)
    if adm != nil and adm.over(wall, mono):
      st.withdrawOpenAdmission(adm, rfAuthorityExpired)
    when defined(lcnTestHooks):
      st.stepClock(cuRoute)
  if not r.isTerminal and r.expired(wall, mono):
    st.endRoute(r, rtRevoked, Opt.some(rfAuthorityExpired))

func remoteUseOver(r: Route, wallNow: uint64, monoNow: int64): bool =
  ## [SPEC CA §5 l.642; RUNTIME §9.3.8] Whether the remote route's
  ## `remote_use_scope` decision is over, by whichever clock says so first: the
  ## monotonic one may stand still while the machine sleeps.
  (r.remoteUseMono.isSome and monoNow >= r.remoteUseMono.get) or
    (r.remoteUseUntil.isSome and wallNow >= r.remoteUseUntil.get)

proc srcExpireIfDue(st: State, r: Route) {.gcsafe.}

proc expireRoutes(st: State) =
  let (wall, mono) = st.clocks
  st.expireOpenAdmissions(wall, mono)
  when defined(lcnTestHooks):
    st.stepClock(cuPass)
  var due: seq[Route]
  var gone: seq[string]
  for id in st.timed:
    let r = st.routes.getOrDefault(id)
    if r.isNil or r.isTerminal:
      gone.add(id)
    elif r.expired(wall, mono):
      due.add(r)
      gone.add(id)
  for id in gone:
    st.timed.excl(id)
  for r in due:
    st.endRoute(r, rtRevoked, Opt.some(rfAuthorityExpired))
  var srcDue: seq[Route]
  var srcGone: seq[(string, string)]
  for k in st.srcTimed:
    let r = st.srcRoutes.getOrDefault(k)
    if r.isNil or r.isTerminal or
        (r.remoteUseMono.isNone and r.remoteUseRenewMono.isNone):
      srcGone.add(k)
    elif (r.remoteUseRenewMono.isSome and st.monoNow >= r.remoteUseRenewMono.get) or (
      r.remoteUseOver(st.wallNow, st.monoNow) and
      (not r.remoteUseExpired or r.reauth != raPending)
    ):
      srcDue.add(r)
  for k in srcGone:
    st.srcTimed.excl(k)
  for r in srcDue:
    st.srcExpireIfDue(r)
  st.endOpenInterval()

proc setValidity(st: State, r: Route, a: AuthzAnswer) =
  ## [SPEC RUNTIME l.3066-3070; RUN-0938] A Capability Authority route allow
  ## sets `expires_at` to its `valid_until`. [SPEC RUNTIME l.2893-2895; G414]
  ## A remote route always has one: without the authority's, the decision is
  ## valid for `RemoteRouteValidityMs` from now [IMPL; plan §3.10], and it
  ## ends as any other (`authority-expired`). Nothing shortens the
  ## authority's (l.2894). Only a decision with no validity end reaches the
  ## default, which a route decision of the Capability Authority, the one
  ## decider of a forwarded consumer (G415), never is (l.3068, RUN-0566).
  r.decisionId = a.decisionId
  r.grants = a.grants
  r.authority = a.source == psAuthority
  if a.source == psAuthority and a.validUntil.isSome:
    let (wall, mono) = (st.wallNow, st.monoNow)
    r.expiresAt = a.validUntil
    r.monoDeadline = Opt.some(monoEnd(a.validUntil.get, wall, mono))
    st.timed.incl(r.id)
  elif r.mode == rmRemoteTransport:
    r.expiresAt = Opt.some(st.wallNow + RemoteRouteValidityMs)
    r.monoDeadline = Opt.some(st.monoNow + int64(RemoteRouteValidityMs) * 1_000_000)
    st.timed.incl(r.id)
  else:
    r.expiresAt = Opt.none(uint64)
    r.monoDeadline = Opt.none(int64)

func refreshDue(st: State, adm: OpenAdmission): int64 =
  ## When this thread must look at the next decision on `adm`; `high(int64)`: an
  ## answer comes first, or none is asked for any more, as once a shutdown has
  ## begun (`pumpRefreshes`).
  if st.shuttingDown or adm.refreshing or adm.reauth in {raQueued, raPending}:
    high(int64)
  elif adm.refreshWaits:
    st.openRefreshAgain
  else:
    adm.refreshMono

proc nextExpiry(st: State): Opt[MonoTime] =
  ## When the Runtime thread next checks route validity, on the real
  ## monotonic clock.
  var t = Opt.none(MonoTime)
  for id in st.timed:
    let r = st.routes.getOrDefault(id)
    if r != nil and r.monoDeadline.isSome:
      let d =
        getMonoTime() +
        initDuration(nanoseconds = max(r.monoDeadline.get - st.monoNow, 0))
      if t.isNone or d < t.get:
        t = Opt.some(d)
  for k in st.srcTimed:
    let r = st.srcRoutes.getOrDefault(k)
    if r != nil and not r.isTerminal:
      if r.remoteUseRenewMono.isSome:
        let d =
          getMonoTime() +
          initDuration(nanoseconds = max(r.remoteUseRenewMono.get - st.monoNow, 0))
        if t.isNone or d < t.get:
          t = Opt.some(d)
      if r.remoteUseMono.isSome and (not r.remoteUseExpired or r.reauth != raPending):
        let d =
          getMonoTime() +
          initDuration(nanoseconds = max(r.remoteUseMono.get - st.monoNow, 0))
        if t.isNone or d < t.get:
          t = Opt.some(d)
  for adm in st.openAdmissions.values:
    if not adm.closed:
      let d =
        getMonoTime() +
        initDuration(
          nanoseconds = max(
            min([adm.monoDeadline, st.idleEnd(adm), st.refreshDue(adm)]) - st.monoNow, 0
          )
        )
      if t.isNone or d < t.get:
        t = Opt.some(d)
  let counted = st.openLog.due
  if counted.isSome:
    let d = getMonoTime() + initDuration(nanoseconds = max(counted.get - st.monoNow, 0))
    if t.isNone or d < t.get:
      t = Opt.some(d)
  t

# Execution authorization (RUNTIME §3.6 step 3; plan §2.9) ------------------------------

proc answerExec(pe: PendingExec, code: ErrorCode, message: string) =
  for w in pe.waiters:
    w.reply.answerError(code, message)
  pe.waiters.setLen(0)
  for op in pe.joined:
    op.q.reply.answerError(code, message)
  pe.joined.setLen(0)

proc cancelExec(st: State, x: Inst, pe: PendingExec) =
  ## [I85; 5-8] Shutdown was accepted while the PM handoff or execution decision
  ## was pending: the start and every start that joined it are NOT_READY; intent
  ## stays.
  let hold = pe # keep an owning ref under ORC across `x.pendingExec = nil`
  if hold.cancelled:
    return
  hold.cancelled = true
  let hid = hold.handoffId
  hold.handoffId = 0
  if x.pendingExec == hold:
    x.pendingExec = nil
  if hid != 0:
    st.withdrawHandoff(hid)
  hold.answerExec(ecNotReady, "the Runtime is shutting down")

proc selectConfig(st: State, x: Inst, pe: PendingExec): Opt[Opt[ValueRecord]] =
  ## [SPEC CONFIG §3 l.123-126, §4 l.142-145; I87 C6, C17] For an otherwise
  ## authorized startup attempt, before it is accepted: the staged record,
  ## else the current one. [SPEC RUNTIME l.3613, l.3611; G162 changed] None,
  ## or an ineligible one (reading C6), is NOT_READY with
  ## `configuration-missing`: intent stays `requested`, nothing is accepted,
  ## and the cause replaces the one recorded, on an `error` instance too
  ## (P5 §0.3 item 3: as a denial or a settings refusal does; G291 reads it
  ## as resumable). A staged record whose promotion could not advance the
  ## revision is MODULE_ERROR [G234]. For the orchestration instance at
  ## bootstrap either fails the bootstrap with MODULE_ERROR [SPEC RUNTIME
  ## l.3955: an other failure; TF-25 point 4]. Returns none once the start is
  ## answered.
  if not x.configurable:
    return Opt.some(Opt.none(ValueRecord))
  var refusal: EngineError
  case x.config.select
  of selStaged:
    if x.config.canAdvance:
      return Opt.some(x.config.staged)
    refusal = engineError(ecModule, "the configuration revision is exhausted")
  of selCurrent:
    return Opt.some(x.config.current)
  of selNone, selIneligible:
    refusal =
      engineError(ecNotReady, "the module instance has no eligible configuration value")
    st.blockedBy(x, fkConfigurationMissing)
  if x.orchestration and st.bootstrapReply != nil:
    st.bootstrapReply.answerError(
      ecModule, "the orchestration instance cannot start: " & refusal.message
    )
    st.bootstrapReply = nil
  pe.answerExec(refusal.code, refusal.message)
  Opt.none(Opt[ValueRecord])

proc decideExec(st: State, x: Inst, pe: PendingExec) {.gcsafe.}

proc membersAnswered(st: State, pe: PendingExec, answers: openArray[AuthzAnswer]) =
  ## [AMEND RUNTIME §5.3, §10.2; G1477] The fresh authorizations of the present members,
  ## in the order of `pe.present`. A member that the authority no longer lets into the
  ## group stops, whatever the others' answers are and whatever becomes of the start that
  ## made us ask. No answer is not a no: that member goes on under the authorization it
  ## has, and the start is refused.
  for i in 0 ..< pe.present.len:
    let y = pe.present[i].inst
    if y.current != pe.present[i].token or y.state notin {msLoaded, msReady}:
      continue
    let a = answers[i]
    if a.outcome in {azEvaluationFailed, azRefused}:
      continue
    if a.allows and (
      y.installed.isNone or a.keepsInstalled(y.installed.get, st.profile)
    ):
      pe.present[i].allowed = true
      pe.present[i].answer = a
    else:
      st.stopForAuthority(y, fkAuthorityRevoked)

proc askAgain(st: State, x: Inst, pe: PendingExec) =
  ## [AMEND RUNTIME §5.3; CAP-0343; G1477] One of the answers came before a change of the
  ## authority or of the definition, and another after it: none of them is used.
  if pe.cancelled or x.pendingExec != pe:
    return
  inc pe.decidedAgain
  if pe.decidedAgain >= MaxPasses:
    let why =
      if pe.present.len > 0:
        "the decisions on the members of its host group kept going stale"
      else:
        "the execution decision kept going stale"
    x.pendingExec = nil
    st.blockedBy(x, fkOther, why)
    pe.answerExec(ecNotReady, why)
    return
  pe.soloFallbackTried = false
  st.decideExec(x, pe)

proc moveGroup(st: State, x: Inst, pe: PendingExec, cur: HostGroupDef) =
  ## [AMEND RUNTIME §5.3; G1477] `x`, which only `cur` admits, joins: the group stands on
  ## `cur` from now on, and every member on its fresh authorization.
  let g = st.liveGroupFor(cur.name)
  if g != nil:
    st.liveGroupCreationDefs[cast[uint](g)] = cur
  let (wall, mono) = (st.wallNow, st.monoNow)
  for y in st.presentMembers(cur.name, x):
    y.activeGroupDefRev = cur.revision
    if y.attempt != nil:
      y.attempt.groupDefRev = cur.revision
      y.attempt.groupDefSnapshot = cur
    for m in pe.present:
      if m.inst == y and m.token == y.current and m.allowed:
        discard y.exec.get.renewed(m.answer, st.gen, wall, mono)
        # A renewal that was asked before the change no longer counts.
        inc y.execSerial
    # What a later renewal asks for. Each has one: `groupRefusal` let nobody join beside a
    # present member without an authorization, and nothing waited since.
    y.exec.get.request.groupDefRev = cur.revision

proc beginAccepted(
  st: State,
  x: Inst,
  pe: PendingExec,
  at: Attempt,
  effectiveAnswer: AuthzAnswer,
  useGroup, newcomer: bool,
) {.gcsafe.}

proc executeDecided(st: State, x: Inst, pe: PendingExec, a: AuthzAnswer) {.gcsafe.} =
  ## [SPEC RUNTIME §3.6, §9.3; C17; AMEND RUNTIME §5.3; C3-C2, C3-C3] The
  ## execution decision for an accepted start or recovery.
  if pe.cancelled or x.pendingExec != pe:
    return
  if x.isAccepting or (st.putsAside and a.allows) or
      (st.together and pe.hostGroup in st.asideGroups):
    # [IMPL-DECISION G1431] Its turn is at the end of the pass. The answers, those about
    # the group's present members too, are used only if they would still be given then
    # (CAP-0260, CAP-0342, CAP-0343).
    st.putAside(
      proc() =
        if st.shuttingDown:
          st.cancelExec(x, pe)
        elif not st.holds(a) or pe.present.anyIt(it.allowed and not st.holds(it.answer)):
          st.askAgain(x, pe)
        else:
          st.executeDecided(x, pe, a)
    )
    return
  x.pendingExec = nil
  if st.profiled and x.settings.revision != pe.settingsRevision:
    # [IMPL; I93] A replacement was saved while the decision was pending: the
    # answer is for other settings. The precheck and the evaluation run again
    # for the same waiters and joined starts.
    st.decideExec(x, pe)
    return
  var effectiveAnswer = a
  var useGroup = pe.hostGroup.len > 0
  var newcomer = false ## only the current definition admits `x`, not the members'
  if useGroup and not effectiveAnswer.allows:
    # [AMEND CA §3, RUNTIME §5.3; C3-C3] Solo fallback when allowed by the
    # group's definition:
    # 1. Narrowed `Allow` whose `allowed_scopes` exactly covers solo execution
    #    (host_groups removed, all other fields and permissions intact).
    # 2. `azDeny` (never `azEvaluationFailed`) -> one solo `aaExecute`
    #    re-evaluation so built-in CA audits and checks module-wide denies.
    if pe.allowSoloFallback and effectiveAnswer.outcome == azAllow and
        effectiveAnswer.narrowed and pe.reqBytes.len > 0 and
        fitsSoloExecution(effectiveAnswer, pe.reqBytes, st.runtimeId, st.profile):
      useGroup = false
      pe.hostGroup = ""
      pe.groupDefRev = 0
      effectiveAnswer.narrowed = false
      effectiveAnswer.request.hostGroup = ""
      effectiveAnswer.request.groupDefRev = 0
    elif pe.allowSoloFallback and effectiveAnswer.outcome == azDeny and
        not pe.soloFallbackTried:
      pe.soloFallbackTried = true
      pe.hostGroup = ""
      pe.groupDefRev = 0
      pe.allowSoloFallback = false
      pe.reqBytes.setLen(0)
      st.decideExec(x, pe)
      return
  if not effectiveAnswer.allows:
    # [G168 interim; AMEND RUNTIME §5.3 Rule 4] NOT_AUTHORISED; the state stays,
    # the failure records why (naming the host group when a group start was
    # denied) and intent stays `requested` with its origin.
    let denyMsg =
      if pe.hostGroup.len > 0:
        "execution in host group " & pe.hostGroup & " is not authorised"
      else:
        "execution is not authorised"
    x.failure = Opt.some(
      Failure(
        kind: (
          if effectiveAnswer.outcome == azEvaluationFailed: fkAuthorityEvaluationFailed
          else: fkAuthorityDenied
        ),
        reason: (if pe.hostGroup.len > 0: denyMsg else: ""),
      )
    )
    st.commit(x)
    for w in pe.waiters:
      w.reply.answerError(ecNotAuthorised, denyMsg)
    let joined = pe.joined
    pe.joined.setLen(0)
    for op in joined:
      st.rerun(op)
    return
  if useGroup:
    # [AMEND RUNTIME §5.3; C3-C2] Re-verify on the Runtime thread after async
    # CA evaluation: group definition revision, membership, running GroupHost
    # creationDef compatibility, and controls coverage must still hold.
    let snap = st.groupRegistry.snapshot()
    let curOpt = snap.findGroup(pe.hostGroup)
    if curOpt.isNone or curOpt.get.revision != pe.groupDefRev:
      pe.soloFallbackTried = false
      st.decideExec(x, pe)
      return
    let cur = curOpt.get
    if not cur.admitsMember(
      x.record.module, x.packagePin.isSome, signerKeyOf(x), @(x.record.artifact.hash)
    ):
      pe.soloFallbackTried = false
      st.decideExec(x, pe)
      return
    var refused = st.groupRefusal(x, cur)
    let standing = st.standingDef(cur.name, x)
    newcomer = standing.isSome and not standing.get.admits(x)
    if newcomer and refused.isNone:
      # [AMEND RUNTIME §5.3; G1477] Every present member needs an authorization
      # evaluated at the current definition.
      for y in st.presentMembers(cur.name, x):
        if y.activeGroupDefRev == cur.revision:
          continue
        var asked = false
        for m in pe.present:
          if m.inst == y and m.token == y.current:
            asked = true
            if not m.allowed:
              refused = Opt.some(
                "the authorization of a member of host group " & cur.name &
                  " could not be asked for again"
              )
        if not asked:
          x.pendingExec = pe
          st.askAgain(x, pe)
          return
    if refused.isSome:
      st.blockedBy(x, fkOther, refused.get)
      pe.answerExec(ecNotReady, refused.get)
      return
    if st.profiled:
      if not controlsCovered(st.profile, x.settings.permissions, cur.controls) or
          not controlsCovered(st.profile, effectiveAnswer.installedOf, cur.controls):
        x.failure = Opt.some(
          Failure(
            kind: fkPermissionEnforcementFailed,
            reason:
              "permission settings do not cover host group " & cur.name & " controls",
          )
        )
        st.commit(x)
        pe.answerExec(
          ecNotAuthorised,
          "permission settings do not cover host group " & cur.name & " controls",
        )
        return
  if x.state notin {msUnloaded, msError} or x.attempt != nil or x.teardown != 0 or
      x.realization != nil or x.intent != inRequested:
    pe.answerExec(ecNotReady, "the module instance can no longer start")
    return
  let ordering = st.prerequisites(x)
  if ordering != prReady:
    st.prerequisiteRefusal(x, ordering)
    pe.answerExec(ecNotReady, "the module instance can no longer start")
    return
  let selected = st.selectConfig(x, pe).valueOr:
    return
  if x.mismatched:
    # [SPEC RUNTIME l.1321-1322, l.3607; M14; P5 §0.3 item 1] Last of the
    # causes, before any Loader call, so never a `loader-` classification.
    st.blockedBy(x, fkStaticBindingMismatch)
    pe.answerExec(
      ecNotReady,
      "the static binding registered does not match the instance's retained declaration",
    )
    return
  # The attempt is accepted: `loaded`, failure cleared (§9.3 l.3611), written
  # before the attempt begins (l.3369).
  var waiters = pe.waiters
  for op in pe.joined:
    waiters.add(Waiter(reply: op.q.reply, origin: op.q.origin.instance))
  let saved = x.save
  let id = st.nextJobId()
  let at = Attempt(
    id: id,
    token: "a-" & st.prefix & "-" & $id,
    inst: x,
    deadline: getMonoTime() + st.cfg.startupDeadline,
    waiters: waiters,
    selected: selected,
    decidedAgain: pe.decidedAgain,
  )
  if useGroup:
    at.hostGroup = Opt.some(pe.hostGroup)
    at.groupDefRev = pe.groupDefRev
    at.groupDefSnapshot = pe.groupDefSnapshot
    at.groupControls = pe.groupDefSnapshot.controls
    if st.together:
      # [G1431] The next one that joins it is judged by what this one makes of it.
      st.asideGroups.incl(pe.hostGroup)
  elif x.record.strategy == stHostedDynamic and st.shared.hosts != nil and
      not x.soloHosted:
    # [IMPL-DECISION G1431] Written with the acceptance, so before its host starts.
    x.soloHosted = true
    at.firstSolo = true
  x.current = at.token
  x.state = msLoaded
  x.failure = Opt.none(Failure)
  x.enforced = Opt.none(Failure)
  x.provider = false
  let answer = effectiveAnswer
  st.acceptThen(
    x,
    saved,
    exempt = false,
    proc(refused: Opt[EngineError]) =
      if refused.isSome:
        for w in waiters:
          w.reply.answerError(refused.get.code, refused.get.message)
        return
      st.beginAccepted(x, pe, at, answer, useGroup, newcomer),
  )

proc beginAccepted(
    st: State,
    x: Inst,
    pe: PendingExec,
    at: Attempt,
    effectiveAnswer: AuthzAnswer,
    useGroup, newcomer: bool,
) =
  ## The accepted attempt `at` begins: its acceptance is written.
  if useGroup:
    if newcomer:
      st.moveGroup(x, pe, pe.groupDefSnapshot)
    x.activeHostGroup = Opt.some(pe.hostGroup)
    x.lastHostGroup = Opt.some(pe.hostGroup)
    x.activeGroupDefRev = pe.groupDefRev
  else:
    x.activeHostGroup = Opt.none(string)
    x.lastHostGroup = Opt.none(string)
    x.activeGroupDefRev = 0
  # [SPEC CA §8 l.854-892; plan §2.9] The authorization the attempt runs
  # under, with its validity end and renewal time.
  let (wall, mono) = (st.wallNow, st.monoNow)
  x.exec = Opt.some(authorization(effectiveAnswer, st.gen, wall, mono))
  inc x.execSerial
  # [IMPL-DECISION G282; AMEND RUNTIME §9.3.10] What this realization's
  # admission installed: for a host-group member under a profile, the group's
  # fixed creation-time controls; for a solo or direct realization, the
  # admission's installed scopes.
  x.installed =
    if st.profiled:
      if useGroup:
        Opt.some(at.groupControls)
      else:
        Opt.some(effectiveAnswer.installedOf)
    else:
      Opt.none(seq[PermissionSetting])
  st.beginAttempt(at)

proc handoffWorkerLoop(s: ptr Shared) =
  ## [G730] One handoff at a time, in the order they came.
  while true:
    var job: HandoffJob
    try:
      job = s.handoffs.recv()
    except Exception:
      return
    if job.quit:
      return
    var m = Msg(job: job.id, kind: mkHandoffVerified)
    let verdict = verifyHandoff(
      job.outcome, job.pin, job.module, job.placement, job.stateAssignment,
      job.provisioned, s.payloadDepth,
    )
    if verdict.isOk:
      m.verified.handoff.add(verdict.get)
    else:
      m.verified.failure = verdict.error
    s.post(move m)

proc handoffWorkerMain(s: ptr Shared) {.thread.} =
  markRuntimeThread()
  handoffWorkerLoop(s)
  releasePerThread()

proc verifyDetached(st: State, job: sink HandoffJob, then: HandoffVerified) =
  ## [IMPL-DECISION G730] Decodes and verifies one handoff response on the
  ## handoff worker, started with the first one, and gives `then` the verdict on
  ## this thread, once. An outcome that carries no response has nothing to
  ## decode and is answered at once.
  let s = st.shared
  if not job.outcome.ok:
    then(
      verifyHandoff(
        job.outcome, job.pin, job.module, job.placement, job.stateAssignment,
        job.provisioned, s.payloadDepth,
      )
    )
    return
  if not s.handoffSpawned:
    try:
      createThread(s.handoffWorker, handoffWorkerMain, s)
      s.handoffSpawned = true
    except ResourceExhaustedError:
      then(
        HandoffVerdict.err(
          HandoffFailure(kind: hfNotReady, reason: "no thread to verify the handoff")
        )
      )
      return
  job.id = st.nextJobId()
  st.verifying[job.id] = then
  try:
    s.handoffs.send(job)
  except Exception:
    st.verifying.del(job.id)
    then(
      HandoffVerdict.err(
        HandoffFailure(kind: hfNotReady, reason: "the handoff cannot be verified")
      )
    )

proc handoffVerified(st: State, job: int, note: HandoffNote) =
  var then: HandoffVerified
  if st.verifying.pop(job, then):
    then(
      if note.handoff.len == 1:
        HandoffVerdict.ok(note.handoff[0])
      else:
        HandoffVerdict.err(note.failure)
    )

func signerAccepted(
    trust: TrustInput,
    pkg: string,
    sig: LogosNSRuntimeControlExecutionSelectionSignerMap,
): bool =
  ## [SPEC PM §4.1; RDC-F3] Whether `trust` authorizes `sig.public_key` for `pkg`.
  if sig.public_key.len != PublicKeyBytes:
    return false
  var pk: PublicKey
  copyMem(addr pk[0], unsafeAddr sig.public_key[0], PublicKeyBytes)
  trust.authorizesKey(pk, pkg)

proc handoffResolved(
    st: State, x: Inst, pe: PendingExec, verdict: HandoffVerdict
) {.gcsafe.} =
  ## [5-8 D2 / TF-44, D7; owner row 38] Handles the fresh Package Manager
  ## handoff response, verified off this thread (G730), before every start,
  ## restart, and recovery of a package-backed instance. What ended the wait
  ## meanwhile (a stop, shutdown) cleared `pendingExec`.
  if pe.cancelled or x.pendingExec != pe:
    return
  if x.state notin {msUnloaded, msError} or x.attempt != nil or x.teardown != 0 or
      x.realization != nil or x.intent != inRequested:
    x.pendingExec = nil
    pe.answerExec(ecNotReady, "the module instance can no longer start")
    return
  proc failHandoff(reason: string) =
    # [PKG-0423; PKG-0424; G726] No handoff stands: an earlier one's signer is
    # not current trust.
    if x.activeSigner.isSome:
      x.activeSigner = Opt.none(LogosNSRuntimeControlExecutionSelectionSignerMap)
      st.putFacts(x, refresh = true)
    x.pendingExec = nil
    st.diagnose("instance " & x.id & ": " & reason)
    st.blockedBy(x, fkPrerequisiteUnavailable, reason)
    pe.answerExec(ecNotReady, reason)

  let vh = verdict.valueOr:
    failHandoff(error.reason)
    return
  if st.acceptedPackageTrust.isSome and
      not signerAccepted(
        st.acceptedPackageTrust.get, vh.selection.package, signerOf(vh.selection)
      ):
    failHandoff("the package signer is no longer trusted")
    return

  let firstResolution = x.packageSelection.isNone
  if firstResolution:
    # First handoff for a configured form (a) package-backed instance: resolve
    # record, providerId, configuration side record, and selection atomically.
    let oldRec = x.record
    let oldProv = x.providerId
    let oldSel = x.packageSelection
    let oldSigner = x.activeSigner
    var cfgWritten = false
    if vh.record.primaryContract.isSome or vh.record.implements.len > 0:
      inc st.providerCount
      var pid = "p-" & st.prefix & "-" & $st.providerCount
      while pid in st.facades or pid in st.retiredFacades:
        inc st.providerCount
        pid = "p-" & st.prefix & "-" & $st.providerCount
      for y in st.instances.values:
        if y.providerId == pid:
          failHandoff("a fresh provider id collided")
          return
      x.providerId = pid
    if vh.configuration.isSome:
      var cfgState = initialState(vh.configuration.get)
      if not cfgState.admissible:
        cfgState.release()
        x.providerId = oldProv
        failHandoff(
          "the configuration state would not fit a get_configuration response"
        )
        return
      let bytes = configBytes(cfgState).valueOr:
        cfgState.release()
        x.providerId = oldProv
        failHandoff("the configuration state cannot be encoded")
        return
      st.store.putSide(ConfigSide, x.id, bytes).isOkOr:
        st.diagnose("the configuration of " & x.id & " was not written: " & error)
        cfgState.release()
        x.providerId = oldProv
        failHandoff(ConfigNotPersisted)
        return
      x.config = cfgState
      cfgWritten = true
    x.record = vh.record
    x.packageSelection = Opt.some(vh.selection)
    x.activeSigner = Opt.some(signerOf(vh.selection))
    let w = st.persist()
    if w.isErr:
      x.record = oldRec
      x.packageSelection = oldSel
      x.activeSigner = oldSigner
      x.providerId = oldProv
      if cfgWritten:
        discard st.store.deleteSide(ConfigSide, x.id)
        x.config.release()
      st.storeFailure(w.error)
      failHandoff(NotPersisted)
      return
    st.written(nil)
    x.pendingProvisioned = Opt.none(seq[byte])
    st.putFacts(x, refresh = true)
  else:
    # Subsequent start / restart / recovery (D2 / TF-44): exact match required
    # on package, version, manifest_commitment, artifact.id/hash/hash_suite,
    # and declaration facts. Only local_path and signer (under equal commitment)
    # may differ; retained `packageSelection` keeps the original accepted signer
    # for `get_execution_summary` (owner row 38, G692), while `activeSigner`
    # updates `SharedFacts` before admission so signer-based policy sees the
    # rotated signer and invalidates cached decisions (PKG-0423, RUN-0996).
    matchesRetainedHandoff(x.record, x.packageSelection.get, vh.record, vh.selection).isOkOr:
      failHandoff(error)
      return
    if vh.record.artifact.localPath != x.record.artifact.localPath:
      let oldPath = x.record.artifact.localPath
      x.record.artifact.localPath = vh.record.artifact.localPath
      let w = st.persist()
      if w.isErr:
        x.record.artifact.localPath = oldPath
        st.storeFailure(w.error)
        failHandoff(NotPersisted)
        return
      st.written(nil)
    let nextSigner = signerOf(vh.selection)
    if x.activeSigner.isNone or x.activeSigner.get.profile != nextSigner.profile or
        x.activeSigner.get.public_key != nextSigner.public_key:
      x.activeSigner = Opt.some(nextSigner)
      st.putFacts(x, refresh = true)
  st.decideExec(x, pe)

proc startWithHandoff(st: State, x: Inst, pe: PendingExec) {.gcsafe.} =
  ## [5-8 D2 / TF-44] Requests a fresh authenticated Package Manager handoff
  ## before execution authorization and realization.
  x.pendingExec = pe
  let pin = x.packagePin.get
  var resumedSync = false
  let hid = st.requestHandoff(
    pin.package,
    pin.version,
    x.record.module,
    getMonoTime() + st.cfg.startupDeadline,
    proc(outcome: CallOutcome) {.closure, gcsafe, raises: [].} =
      resumedSync = true
      pe.handoffId = 0
      if pe.cancelled or x.pendingExec != pe:
        return
      st.verifyDetached(
        HandoffJob(
          outcome: outcome,
          pin: pin,
          module: x.record.module,
          # [G992; Track B] The declared placement, which the first
          # resolution's record keeps (a configured `sandbox_package` entry).
          placement: x.record.placement,
          stateAssignment: x.record.stateAssignment,
          provisioned:
            if x.packageSelection.isNone:
              x.pendingProvisioned
            else:
              Opt.none(seq[byte]),
        ),
        proc(verdict: HandoffVerdict) =
          st.handoffResolved(x, pe, verdict),
      ),
  )
  if not resumedSync and not pe.cancelled and x.pendingExec == pe:
    pe.handoffId = hid

proc execute(st: State, x: Inst, reply: ReplyChannel, origin: string) {.gcsafe.} =
  ## [SPEC RUNTIME §3.6, §9.3] What `start` and `recover` share once intent is
  ## `requested`, in one order of the causes of l.3613 (P5 §0.3 item 1):
  ## prerequisites, Package Manager handoff (for package-backed instances, 5-8
  ## D2), execution authorization for the retained origin (the settings first,
  ## pending meanwhile, `PendingExec`), configuration, the static binding, then
  ## the accepting commit and the attempt (`beginAttempt`).
  let ordering = st.prerequisites(x)
  if ordering != prReady:
    # [SPEC RUNTIME §3.7, §10.1] A dependent waits for every prerequisite.
    st.prerequisiteRefusal(x, ordering)
    reply.answerError(ecNotReady, "a lifecycle prerequisite is not ready")
    return
  let pe = PendingExec(waiters: @[Waiter(reply: reply, origin: origin)])
  if x.packagePin.isSome:
    st.startWithHandoff(x, pe)
  else:
    st.decideExec(x, pe)

proc decideExec(st: State, x: Inst, pe: PendingExec) =
  ## [SPEC RUNTIME §3.6 step 3; AMEND RUNTIME §5.3] Execution authorization, for
  ## the retained origin, before any artifact code runs. [IMPL-DECISION G284]
  ## Under a selected profile the saved settings are checked first; [TF-32
  ## interim; G217 amended] the request then carries one permission scope per
  ## saved setting.
  let refused = st.settingsRefusal(x)
  if refused.isSome:
    if x.pendingExec == pe:
      x.pendingExec = nil
    pe.answerExec(refused.get.code, refused.get.message)
    return
  pe.settingsRevision = x.settings.revision
  pe.hostGroup = ""
  pe.groupDefRev = 0
  pe.allowSoloFallback = false
  pe.reqBytes.setLen(0)
  pe.present.setLen(0)
  if not pe.soloFallbackTried:
    let grpOpt = st.resolveTargetGroup(x)
    if grpOpt.isSome:
      let gdef = grpOpt.get
      let refusal = st.groupRefusal(x, gdef)
      if refusal.isSome:
        if x.pendingExec == pe:
          x.pendingExec = nil
        st.blockedBy(x, fkOther, refusal.get)
        pe.answerExec(ecNotReady, refusal.get)
        return
      if st.profiled and
          not controlsCovered(st.profile, x.settings.permissions, gdef.controls):
        if x.pendingExec == pe:
          x.pendingExec = nil
        x.failure = Opt.some(
          Failure(
            kind: fkPermissionEnforcementFailed,
            reason:
              "permission settings do not cover host group " & gdef.name & " controls",
          )
        )
        st.commit(x)
        pe.answerExec(
          ecNotAuthorised,
          "permission settings do not cover host group " & gdef.name & " controls",
        )
        return
      pe.hostGroup = gdef.name
      pe.groupDefRev = gdef.revision
      pe.groupDefSnapshot = gdef
      pe.allowSoloFallback = gdef.allowSoloFallback
      let standing = st.standingDef(gdef.name, x)
      if standing.isSome and not standing.get.admits(x):
        # [AMEND RUNTIME §5.3; G1477] Only the changed definition admits `x`: every
        # present member is asked about again, together with it, but for one that was
        # let in under this definition already.
        for y in st.presentMembers(gdef.name, x):
          if y.activeGroupDefRev != gdef.revision:
            pe.present.add(MemberAnswer(inst: y, token: y.current))
  x.pendingExec = pe
  var q = AuthzRequest(
    action: aaExecute,
    operation: "execute",
    consumer: (if x.intentOrigin.host: "" else: x.intentOrigin.instance),
    target: x.id,
    instance: x.id,
    module: x.record.module,
    hosted: x.hosted, # [plan §2.11; Track B] `local-transport` with exact placement
    placement: x.record.placement,
    hostGroup: pe.hostGroup,
    groupDefRev: pe.groupDefRev,
    permissions:
      if st.profiled:
        x.settings.permissions
      else:
        newSeq[PermissionSetting](),
  )
  if x.packageSelection.isSome:
    # [5-8; PKG-0346, PKG-0512] Pass verified package, version, and artifact id
    # into ModuleExecutionScope for execution authorization.
    let sel = x.packageSelection.get
    q.package = sel.package
    q.version = sel.version
    q.artifact = x.record.artifact.id
  if pe.hostGroup.len > 0 and st.authorityMode and q.consumer.len > 0:
    let enc = encodeRequest(q, st.runtimeId)
    if enc.isOk:
      pe.reqBytes = enc.get
  var reqs = @[q]
  for m in pe.present:
    var mq = m.inst.exec.get.request
    mq.present = true
    mq.groupDefRev = pe.groupDefRev
    reqs.add(mq)
  pe.askedAt = (st.gen, st.invalidations)
  st.decideDetached(
    reqs,
    proc(got: seq[AuthzAnswer]) =
      if pe.present.len == 0:
        st.executeDecided(x, pe, got[0])
        return
      # A single answer is judged as it comes (`isStale`, `takeEval`); these wait for each
      # other.
      if pe.askedAt != (st.gen, st.invalidations):
        st.askAgain(x, pe)
        return
      var answers = got
      for a in answers.mitems:
        if a.outcome == azAllow and a.validUntil.isSome and
            st.wallNow >= a.validUntil.get:
          # [CAP-0260, CAP-0342] expired before it could be used: no answer
          a.outcome = azEvaluationFailed
          a.reason = "the decision expired before it was used"
      st.membersAnswered(pe, answers.toOpenArray(1, answers.high))
      st.executeDecided(x, pe, answers[0]),
    proc() =
      st.cancelExec(x, pe),
    whole = true,
  )

func joinable(st: State, x: Inst): bool =
  ## [I85] A start or recovery is waiting for its execution decision.
  let pe = x.pendingExec
  not (pe.isNil or pe.cancelled or st.op.isNil)

proc joinExec(st: State, x: Inst): bool =
  ## [I85] A start or recovery while one is waiting for its execution
  ## decision joins it: answered with its attempt's outcome, or taken again
  ## from the top when the decision refuses.
  if not st.joinable(x):
    return false
  x.pendingExec.joined.add(st.op)
  true

proc staleExecution(x: Inst, reply: ReplyChannel): EngineError =
  ## [SPEC RUNTIME l.1818-1819] A stale expected execution revision. While the
  ## write of a committed transition is held back (I82), the revision held is
  ## not yet written: MODULE_ERROR then, as `answerView` answers (row 7; re-pin
  ## P4 §0.2). [G1397] While that write is only due, `reply` gets its answer after
  ## it, and `Parked` says so.
  let stale = typedError(recStaleRevision, Opt.some(x.revision))
  if x.awaitsWrite:
    x.owedAnswers.add(OwedAnswer(reply: reply, given: Reply(error: Opt.some(stale))))
    Parked
  elif x.pending:
    engineError(ecModule, NotPersisted)
  else:
    stale

proc lookup(st: State, q: Request, operation: string): Result[Inst, EngineError] =
  ## [SPEC RUNTIME §9.3 l.3528-3529] For a module consumer, an unknown target
  ## and a refused one are the same NOT_AUTHORISED; a module-name mismatch is
  ## INVALID_PARAMS only after authorization (l.3530-3531). [I85] Under the
  ## Capability Authority an unknown target is refused without an evaluation,
  ## which could not name it (CA l.76), and `stop_module` also needs the
  ## `module_execution` `stop` constraint (CA l.331), decided with it.
  let x = st.instances.getOrDefault(q.instance)
  if not q.origin.host:
    if x.isNil and st.authorityMode:
      return err(notAuthorised())
    var reqs = @[
      AuthzRequest(
        action: aaLifecycle,
        operation: operation,
        consumer: q.origin.instance,
        target: q.instance,
        instance: q.instance,
        module: x.moduleOf,
      )
    ]
    if operation == "stop_module" and st.authorityMode:
      var sq = AuthzRequest(
        action: aaStop,
        operation: "stop",
        consumer: q.origin.instance,
        target: x.id,
        instance: x.id,
        module: x.record.module,
        hosted: x.hosted,
        placement: x.record.placement,
        hostGroup: x.activeHostGroup.get(""),
      )
      if x.packageSelection.isSome:
        let sel = x.packageSelection.get
        sq.package = sel.package
        sq.version = sel.version
        sq.artifact = x.record.artifact.id
      reqs.add(sq)
    let refused = st.check(reqs)
    if refused.isSome:
      return err(refused.get)
    if x.isNil:
      return err(notAuthorised())
  if x.isNil:
    return err(engineError(ecInvalidParams, "unknown module instance"))
  if q.module.len > 0 and q.module != x.record.module:
    return err(engineError(ecInvalidParams, "the module name does not match"))
  if q.expectedRevision.isSome and q.expectedRevision.get != x.revision:
    # [SPEC RUNTIME §9.1 l.1727-1728] compared atomically with acceptance
    return err(x.staleExecution(q.reply))
  ok(x)

proc originReady(st: State, q: Request): Opt[EngineError] =
  ## [SPEC RUNTIME §3.4 l.594-596, §10.2; l.1832, step 7] Checked after the
  ## table's rows, before a success: a Runtime Control binding that is
  ## invalidated, or a Runtime that is shutting down, is NOT_READY. A request
  ## that comes through no binding (the host API) has only the second.
  if q.attempt.len > 0 and q.origin.instance.isRemoteConsumer:
    # [G413; RUNTIME §9.3.9] A remote connection whose listener no longer serves
    # Runtime Control (or whose Open Admission ended) is closing.
    let c = st.remoteConns.getOrDefault(q.attempt)
    if c.isNil or c.closed or not st.remote.servesRc(c.key):
      return Opt.some(
        engineError(ecNotReady, "the remote Runtime Control connection is closing")
      )
    if c.openAdmission != nil:
      let adm = c.openAdmission
      if adm.closed or st.wallNow >= adm.validUntilWallMs or
          st.monoNow >= adm.monoDeadline or
          not st.remote.usableExport(adm.exportListener, adm.provider):
        return
          Opt.some(engineError(ecNotReady, "the Open Admission association has ended"))
  elif q.attempt.len > 0:
    let x = st.instances.getOrDefault(q.origin.instance)
    if x.isNil or q.attempt != x.current or x.state notin {msLoaded, msReady}:
      return
        Opt.some(engineError(ecNotReady, "the Runtime Control binding is invalidated"))
  if st.shuttingDown:
    return Opt.some(engineError(ecNotReady, "the Runtime is shutting down"))
  Opt.none(EngineError)

template requireReady(st: State, q: Request) =
  let notReady = st.originReady(q)
  if notReady.isSome:
    q.reply.answerError(notReady.get.code, notReady.get.message)
    return

proc start(st: State, q: Request) {.gcsafe.} =
  ## [SPEC RUNTIME §9.1, §9.3 start_module; §3.6] Replies once the attempt
  ## is ready or failed, or once its deadline passed. [SPEC RUNTIME
  ## l.1826-1833] The target and the revision (`lookup`, steps 4 and 5), the
  ## table's rows in order (step 6), then readiness (step 7), which every
  ## success passes, a view or a join included.
  ## [IMPL-DECISION G1520; SPEC RUNTIME l.1743, l.1751, l.1755-1757] A stop that came after
  ## it and was admitted while it waited for a decision ended it: it is answered as a start
  ## that the stop found accepted (I85), with what there is now.
  let x = st.lookup(q, "start_module").valueOr:
    q.answerFailure(error)
    return
  if st.awaitsTurn(x):
    st.takeTurn(
      x,
      proc() =
        st.start(q),
    )
    return
  if q.kind == rqRc and x.stoppedAt > st.op.came:
    st.requireReady(q)
    q.reply.answerView(x)
    return
  case x.state
  of msLoaded, msReady:
    st.requireReady(q)
    q.reply.answerView(x) # §9.1 l.1732: no new realization, intent unchanged
    return
  of msStopping:
    q.reply.answerError(ecNotReady, "the module instance is stopping")
    return
  of msError:
    if x.attempt != nil or x.teardown != 0 or x.realization != nil:
      # [SPEC RUNTIME §3.4 l.578-579] intent and origin unchanged
      q.reply.answerError(ecNotReady, "cleanup of the previous realization is pending")
      return
  of msUnloaded:
    discard
  if x.prevHost:
    # [G275; SPEC RUNTIME l.578] Its earlier execution envelope may still run.
    q.reply.answerError(ecNotReady, PrevHost)
    return
  let missing = st.loaderMissing(x)
  if missing.isSome:
    q.reply.answerError(ecNotReady, missing.get)
    return
  if st.joinable(x):
    st.requireReady(q)
    discard st.joinExec(x)
    return
  if st.exhausted(x.revision):
    # [SPEC RUNTIME l.1812, row 7; re-pin P4 R1] in row order, before readiness
    q.reply.answerError(ecModule, Exhausted)
    return
  st.requireReady(q)
  if st.putsAside:
    st.takeTurn(
      x,
      proc() =
        st.start(q),
    )
    return
  # [SPEC RUNTIME §9.3 l.3512-3515] Acceptance establishes `requested` intent
  # with this origin, before execution authorization or startup.
  let saved = x.save
  x.intent = inRequested
  x.neverStarted = false # [G1504]
  x.intentOrigin = q.origin
  x.intentRevision = x.revision + 1
  if q.requestKey.isSome and not q.origin.host:
    x.startReceipt =
      Opt.some(StartReceipt(consumer: q.origin.instance, key: q.requestKey.get))
  else:
    x.startReceipt = Opt.none(StartReceipt)
  let op = st.op
  st.acceptThen(
    x,
    saved,
    exempt = false,
    proc(refused: Opt[EngineError]) =
      if refused.isSome:
        q.reply.answerError(refused.get.code, refused.get.message)
        return
      let other = st.op
      st.op = op
      st.execute(x, q.reply, q.origin.instance)
      st.op = other,
  )

proc transferredMissing(st: State, x: Inst): Opt[string] {.gcsafe.}
proc completeMove(st: State, x: Inst): Result[bool, string] {.gcsafe.}

func resourceFolderOf(st: State, x: Inst): Opt[string] =
  ## [IMPL-DECISION G1133] The packaged resource folder `x`'s sandbox gets
  ## read-only (no execute): the entry naming the instance (with its module),
  ## else its module's (set at run time too via `runtimeSetResourceFolder`),
  ## else none.
  let m = x.record.module
  let (module, path) = st.cfg.resourceFolders.byInstance.getOrDefault(x.id)
  if path.len > 0 and module == m:
    return Opt.some(path)
  let modular = st.cfg.resourceFolders.byModule.getOrDefault(m)
  if modular.len > 0:
    return Opt.some(modular)
  Opt.none(string)

func initiatorHasDisplay(x: Inst): bool =
  ## [G1131; C2-C5] Checks `x`'s installed realization permission snapshot
  ## (`x.installed`, never mutable `x.settings`): `sandbox` requires
  ## `logos-core-nim.display`, `process` requires `logos-core-nim.host-ambient`.
  if x.installed.isNone:
    return false
  let need =
    if x.record.placement == "sandbox":
      Display
    elif x.record.placement == "process":
      HostAmbient
    else:
      return false
  for s in x.installed.get:
    if s.permission == need:
      return true
  false

proc openHostChannelsForReady(st: State, x: Inst) {.gcsafe.} =
  ## [G1129-G1131; C2-C2, C2-C5] Symmetric pairing on `(Ready I, Ready T)`:
  ## only hosted realizations (`stHostedDynamic` with a live `Host`) that have
  ## completed `initialized` (`msReady`) participate; direct realizations never
  ## match. Deduplicates per `(channel, initiatorId, targetId)` in deterministic
  ## order, taking the stricter `requireDisplay` if multiple rules match.
  if st.cfg.hostChannels.len == 0 or st.shared.hosts == nil:
    return
  if x.isNil or x.state != msReady or x.record.strategy != stHostedDynamic or
      x.services == nil or x.services.host == nil:
    return
  var peerIds: seq[string]
  for id, y in st.instances:
    if y != nil and y != x and y.state == msReady and
        y.record.strategy == stHostedDynamic and y.services != nil and
        y.services.host != nil:
      peerIds.add(id)
  if peerIds.len == 0:
    return
  peerIds.sort()
  type ChanPair = tuple[name, initId, targetId: string]
  var pairs = initTable[ChanPair, bool]() # key -> requireDisplay (ORed)
  var pairOrder: seq[ChanPair]
  template addPair(name: string, initInst, targetInst: Inst, reqDisp: bool) =
    let key: ChanPair = (name, initInst.id, targetInst.id)
    if key in pairs:
      if reqDisp:
        pairs[key] = true
    else:
      pairs[key] = reqDisp
      pairOrder.add(key)

  for rule in st.cfg.hostChannels:
    let xIsInit =
      rule.module == x.record.module and
      (rule.instance.isNone or rule.instance.get == x.id)
    let xIsTarget =
      rule.targetModule == x.record.module and
      (rule.targetInstance.isNone or rule.targetInstance.get == x.id)
    if xIsInit:
      for pid in peerIds:
        let y = st.instances.getOrDefault(pid)
        if y != nil and rule.targetModule == y.record.module and
            (rule.targetInstance.isNone or rule.targetInstance.get == y.id):
          addPair(rule.name, x, y, rule.requireDisplay)
    if xIsTarget:
      for pid in peerIds:
        let y = st.instances.getOrDefault(pid)
        if y != nil and rule.module == y.record.module and
            (rule.instance.isNone or rule.instance.get == y.id):
          addPair(rule.name, y, x, rule.requireDisplay)

  for key in pairOrder:
    let reqDisp = pairs.getOrDefault(key)
    let initInst = st.instances.getOrDefault(key.initId)
    let targetInst = st.instances.getOrDefault(key.targetId)
    if initInst.isNil or targetInst.isNil or initInst.services == nil or
        targetInst.services == nil or initInst.services.host == nil or
        targetInst.services.host == nil:
      continue
    if reqDisp and not initiatorHasDisplay(initInst):
      continue
    let r = openHostChannel(
      cast[Host](initInst.services.host),
      cast[Host](targetInst.services.host),
      key.name,
      initInst.record.module,
      initInst.id,
      targetInst.record.module,
      targetInst.id,
    )
    if r.isErr:
      st.diagnose(
        "host channel " & key.name & " (" & initInst.id & " -> " & targetInst.id & "): " &
          r.error
      )

func hostProgramOf(st: State, x: Inst): Opt[string] =
  ## [IMPL-DECISION G1122] The host program `x`'s Module Host runs: the
  ## assignment naming the instance (with its module), else its module's (set
  ## at run time too, G1126), else none (`module_host`).
  let m = x.record.module
  let (module, program) = st.cfg.hostAssignments.byInstance.getOrDefault(x.id)
  if program.len > 0 and module == m:
    return Opt.some(program)
  let modular = st.cfg.hostAssignments.byModule.getOrDefault(m)
  if modular.len > 0:
    return Opt.some(modular)
  Opt.none(string)

func hostProgramIndex(st: State, name: string): int =
  ## [G1121] Its index in the supervisor (`addProgram`'s order); -1: none.
  for i, p in st.cfg.hostPrograms:
    if p.name == name:
      return i
  -1

proc realizeThroughLoader(st: State, a: Attempt) =
  ## [SPEC LOADER §6; RUNTIME l.1554, l.3678-3679; plan §2.6] Every instance
  ## but the Loader: its private handoffs into the side table (D14), then
  ## `realize` with the accepted record's descriptor.
  let x = a.inst
  template fail(why: string) =
    st.failAttempt(a, Failure(kind: fkOther, reason: why))
    st.finishAttempt(a)
    return

  let refused = st.loaderRefusal(lmRealize)
  if refused.isSome:
    fail(refused.get)
  st.completeMove(x).isOkOr:
    # [IMPL-DECISION G1506] The system's words name paths: they are the operator's.
    st.diagnose("the state transfer to " & x.id & " cannot be completed: " & error)
    fail("the state moved to this instance is not in place yet")
  let missing = st.transferredMissing(x)
  if missing.isSome:
    st.diagnose(missing.get)
    fail("the state directory of a transfer target is missing")
  let bytes = realizeBytes(a.request).valueOr:
    st.diagnose("the realize request of " & x.id & " cannot be encoded: " & error)
    fail("the realize request cannot be encoded")
  let s = a.request.services
  var host: pointer = nil
  var sandboxDigest: array[64, char]
  var sandboxDigestLen = 0
  var groupProgramIdx = -1
  var groupLockBuf: array[128, char]
  var groupLockLen = 0
  if x.record.strategy == stHostedDynamic and st.shared.hosts != nil:
    let inGroup = a.hostGroup.isSome
    let program =
      if inGroup:
        a.groupDefSnapshot.program
      else:
        st.hostProgramOf(x)
    if program.isNone and st.cfg.requireHostAssignment and x.packagePin.isSome and
        x.record.placement == "process":
      # [IMPL-DECISION G1127] A package-backed instance in a process of its own
      # runs only the host program an assignment names. The Runtime refuses
      # before it calls the Loader, so this is `other`, never `loader-…`
      # (RUNTIME l.3607-3608; Fable's M2 code review, finding 1).
      let why =
        "module " & x.record.module &
        " is package-backed and has no host program assignment " &
        "(require_host_assignment)"
      st.diagnose("the start of " & x.id & " is refused: " & why)
      fail(why)
    let programIndex =
      if program.isSome:
        st.hostProgramIndex(program.get)
      else:
        -1
    if program.isSome and programIndex < 0:
      # [G1121] A configuration read from bytes, or `runtimeSetHostProgram`,
      # never names an undefined program; an `EngineConfig` built in code can,
      # and that never means `module_host` (Fable's M2 code review, finding 5).
      let why = "host program " & program.get & " is not one host_programs defines"
      st.diagnose("the start of " & x.id & " is refused: " & why)
      fail(why)
    groupProgramIdx = programIndex
    var lock = InvalidHostLock
    if inGroup:
      # [AMEND RUNTIME §9.3; C3-C7] Group members share `grp-<uuid>.lock` on fd 5;
      # persist the lock filename BEFORE spawning/joining the GroupHost.
      let gName = a.hostGroup.get
      let existing = activeGroupLockName(cast[HostSupervisor](st.shared.hosts), gName)
      let lockName =
        if existing.isSome:
          existing.get
        else:
          newGroupLockName()
      if existing.isNone and not makeGroupLock(st.cfg.workDir, lockName):
        # [IMPL-DECISION G1427] Before its name is stored: an attempt that ends before
        # the group's host has the lock leaves a file that is free, not one that is
        # missing and refuses every later transfer.
        st.diagnose(
          "the restart lock of the host group of " & x.id & " cannot be made: " &
            groupLockPath(st.cfg.workDir, lockName)
        )
        fail("the Module Host restart lock cannot be made")
      a.groupLockName = lockName
      let hadLocks = x.groupLocks
      let hadHosted = x.groupHosted
      # An earlier attempt that never had a host left a name: its file is free, and the
      # list would grow with each attempt.
      x.groupLocks = st.unconfirmed(hadLocks)
      for lk in x.groupLocks:
        st.sayLockMissing("of a host group of " & x.id, lk)
      if lockName notin x.groupLocks:
        x.groupLocks.add(lockName)
      x.groupHosted = true
      let w = st.persist()
      if w.isErr:
        x.groupLocks = hadLocks
        x.groupHosted = hadHosted
        st.storeFailure(w.error)
        fail(NotPersisted)
      st.written(nil)
      groupLockLen = min(lockName.len, groupLockBuf.len)
      for i in 0 ..< groupLockLen:
        groupLockBuf[i] = lockName[i]
    else:
      if a.firstSolo:
        discard # written with the acceptance [G1431]
      elif x.soloHosted:
        st.sayLockMissing("of " & x.id, lockName(x.id))
      else:
        x.soloHosted = true
        let w = st.persist()
        if w.isErr:
          x.soloHosted = false
          st.storeFailure(w.error)
          fail(NotPersisted)
        st.written(nil)
      # [plan §2.6 step 3; G265] The carrier of the attempt's Module Host, whose
      # every lane-1 request is the attempt's own binding's. The attempt's
      # services hold the reference and outlive the host's last request.
      # [G275] The instance's restart lock goes to the host.
      let (taken, gotLock) = takeHostLock(st.cfg.workDir, x.id)
      case taken
      of loTaken:
        lock = gotLock
      of loHeld:
        st.diagnose("the restart lock of " & x.id & " is held: " & PrevHost)
        fail("a Module Host of an earlier realization may still be running")
      of loFailed:
        st.diagnose("the restart lock of " & x.id & " cannot be taken")
        fail("the Module Host restart lock cannot be taken")
    let h = newHost(
      cast[HostSupervisor](st.shared.hosts),
      s.runtimeControl,
      s.publish,
      s.publishUserData,
      st.shared.payloadDepth,
      lock,
    ).valueOr:
      if isValid(lock):
        closeLock(lock)
      st.diagnose("the Module Host carrier of " & x.id & " cannot be made: " & error)
      fail("the Module Host carrier cannot be made")
    a.services.adoptHost(h)
    h.forwardSubscriptionEnds()
    host = h
    if not inGroup and programIndex >= 0:
      h.setProgram(programIndex) # [G1121]
    if x.record.placement == "sandbox" and sandboxSupported() and
        not sandboxPolicyDroppedForTests():
      # [Track B; G280 option (a) for `sandbox`, G990; B-C3, B-C5] Compile OS
      # sandbox policy from the installed permission snapshot and attach as a
      # private handoff onto `h`; never in public Loader descriptors. When
      # `not sandboxSupported()` (the same once-probed answer the Loader
      # advertised from), the Loader refuses the unadvertised placement with
      # `unsupported-strategy`; should the two ever differ, the Loader's start
      # fails a `sandbox` placement whose host carries no policy (Fable's
      # finding 3, `loader/hosted.nim`).
      let installed =
        if x.installed.isSome:
          x.installed.get
        else:
          newSeq[PermissionSetting]()
      var excluded = @[st.cfg.workDir, st.cfg.endpointDir]
      if st.cfg.storeDir.isSome:
        excluded.add(st.cfg.storeDir.get)
      let stateRootPath = st.cfg.stateRoot.get("")
      var pmStateDir = ""
      if st.cfg.packageManager.isSome and stateRootPath.len > 0:
        let pmInst = st.instances.getOrDefault(st.cfg.packageManager.get)
        if not pmInst.isNil and pmInst.record.stateAssignment.isSome:
          pmStateDir = stateRootPath / pmInst.record.stateAssignment.get
      let instStateDir =
        if x.record.stateAssignment.isSome and st.cfg.stateRoot.isSome:
          st.cfg.stateRoot.get / x.record.stateAssignment.get
        else:
          ""
      let resDir = st.resourceFolderOf(x).get("")
      let pol = compileSandboxPolicy(
        installed,
        excluded,
        stateDir = instStateDir,
        resourceDir = resDir,
        stateRoot = stateRootPath,
        allowedPmStateDir = pmStateDir,
      ).valueOr:
        st.diagnose("the sandbox policy of " & x.id & " cannot be enforced: " & error)
        fail("the OS sandbox policy cannot be enforced")
      h.setSandbox(pol).isOkOr:
        st.diagnose("the sandbox handoff of " & x.id & " cannot be set: " & error)
        fail("the OS sandbox handoff cannot be set")
      let sd = sandboxSnapshotDigest(installed, pol.resourceDir)
      sandboxDigestLen = min(sd.len, sandboxDigest.len)
      for i in 0 ..< sandboxDigestLen:
        sandboxDigest[i] = sd[i]
    if st.cfg.packageManager.isSome and st.cfg.packageManager.get == x.id:
      # [G490] The marked Package Manager's host accepts its reserved name.
      h.setSystem()
    # [plan §2.8; part 4b-3.3] Every host's own loop connects its consumer's
    # handles with the Runtime's Transport limits.
    h.setTransport(st.shared.tport.config).isOkOr:
      st.diagnose("the Module Host of " & x.id & " cannot be set up: " & error)
      fail("the Module Host's transport limits cannot be handed over")
    if x.providerId.len > 0:
      # [SPEC LOADER §5.3; RUN-0200, RUN-0223; G273] A hosted provider's
      # endpoint is made and validated before its host is spawned; the host
      # gets the listener as fd 4 and serves it.
      let id = hostedEndpoint(h.index)
      let e = st.sv.openHosted(
        id, x.id & "/" & x.current, x.id, x.providerId, x.record.module
      ).valueOr:
        st.diagnose("the endpoint of " & x.id & " cannot be made: " & error)
        fail("the provider's endpoint cannot be made")
      a.hostedEndpoint = id
      a.hostedPath = e.ep.path
      h.setEndpoint(e.ep.listener, e.ep.path, st.runtimeId, st.shared.tport.config).isOkOr:
        st.diagnose("the endpoint of " & x.id & " cannot be handed over: " & error)
        fail("the provider's endpoint cannot be handed over")
      if st.cfg.packageManager.isSome and st.cfg.packageManager.get == x.id:
        # [G492; TRANSPORT l.1063, l.1098; TRN-0182..0186] The marked Package
        # Manager's system-service endpoint: made, validated and listening
        # before the spawn, the host's fd 6, which it serves beside fd 4.
        let sid = hostedSystemEndpoint(h.index)
        let se = st.sv.openHostedSystem(
          sid, x.id & "/" & x.current, x.id, x.providerId, x.record.module
        ).valueOr:
          st.diagnose(
            "the system-service endpoint of " & x.id & " cannot be made: " & error
          )
          fail("the system-service endpoint cannot be made")
        a.systemEndpoint = sid
        h.setSystemEndpoint(se.ep.listener, se.ep.path).isOkOr:
          st.diagnose(
            "the system-service endpoint of " & x.id & " cannot be handed over: " & error
          )
          fail("the system-service endpoint cannot be handed over")
  # [G400] The instance's protected realization input, if it has one.
  let (protectedBytes, protectedLen) = st.side.protectedOf(x.id)
  st.side.putInbound(
    x.id,
    InboundHandoff(
      runtimeControl: s.runtimeControl,
      publish: s.publish,
      publishUserData: s.publishUserData,
      invocationAccess: s.invocationAccess,
      declareContract: cast[pointer](s.declareContract),
      host: host,
      protectedInput: protectedBytes,
      protectedInputLen: protectedLen,
      sandboxDigest: sandboxDigest,
      sandboxDigestLen: sandboxDigestLen,
      groupDefRev: a.groupDefRev,
      groupProgramIdx: groupProgramIdx,
      groupLockName: groupLockBuf,
      groupLockNameLen: groupLockLen,
    ),
  ).isOkOr:
    st.diagnose("the private handoff of " & x.id & " cannot be placed: " & error)
    fail("the private handoff cannot be placed")
  when defined(lcnTestHooks):
    st.checkOwnedForTests(x, a)
  a.phase = apRealize
  a.ticket = newTicket()
  let held = cast[Host](host)
  if held != nil:
    retain(held)
  discard st.callLoader(
    LoaderCall(kind: lcRealize, inst: x, attempt: a, ticket: a.ticket, host: held),
    lmRealize,
    bytes,
    instance = x.id,
  )

proc beginAttempt(st: State, a: Attempt) {.gcsafe.} =
  ## [SPEC RUNTIME §3.6 steps 4-6] An accepted attempt: its token becomes
  ## live, its Runtime Control binding and invocation access are made, the
  ## configuration record selected before acceptance is snapshotted, and the
  ## bound Module Loader realizes it; the Loader itself is realized by the
  ## bootstrap mechanism (BOOTSTRAP l.292-293).
  let x = a.inst
  let id = a.id
  if x.orchestration and st.bootstrapReply != nil:
    st.bootAttempted = true # [SPEC RUNTIME l.3939] its outcome is startup's
  x.tokens.incl(a.token)
  var services = InitServices()
  a.services = newAttemptServices(st.shared, x.id, a.token)
  services.fill(a.services)
  st.liveAttempts.incl(a.token)
  a.request = RealizeRequest(
    moduleInstance: x.id,
    descriptor: x.record.descriptor,
    state: x.record.stateAssignment,
    services: services,
    hostGroup: a.hostGroup,
    groupDefRev: a.groupDefRev,
  )
  if a.selected.isSome:
    # [SPEC CONFIG §6 l.223-227 (CFG-0063, CFG-0064); LOADER l.300-302] The
    # attempt's immutable snapshot, delivered as one `configuration_input`.
    let r = a.selected.get
    a.selected = Opt.none(ValueRecord)
    x.config.adopt(x.config.withAttempt(r))
    a.request.configuration = Opt.some(
      ConfigurationHandoff(
        input: newBlob(encodeInput(r)),
        live: x.config.binding.live,
        commitment: r.commitment,
        valueRevision: r.valueRevision,
      )
    )
  x.attempt = a
  if not st.isLoader(x):
    st.realizeThroughLoader(a)
    return
  # [plan §2.4] The Loader's protected wiring, keyed by the address of the
  # Runtime Control binding this attempt was given: engine-owned, unique per
  # attempt, never a value a module supplies.
  st.unwire()
  let key = cast[pointer](services.runtimeControl)
  wireLoader(
    key,
    LoaderWiring(
      statics: st.cfg.statics,
      workDir: st.cfg.workDir,
      stateRoot: st.cfg.stateRoot,
      side: st.side,
      hosted: st.shared.hosts != nil,
      maxPayloadDepth: st.shared.payloadDepth,
      groupRegistry: st.groupRegistry,
    ),
  ).isOkOr:
    st.failAttempt(
      a, Failure(kind: fkOther, reason: "the Module Loader cannot be wired")
    )
    st.diagnose("the Module Loader cannot be wired: " & error)
    st.finishAttempt(a)
    return
  st.ldr.wired = key
  let step = st.realizer.begin(a.request).valueOr:
    st.failAttempt(a, bootstrapFailure(error))
    st.finishAttempt(a)
    return
  case step.kind
  of skLive:
    st.failAttempt(a, Failure(kind: fkOther, reason: "a stale realization remains"))
    st.finishAttempt(a)
  of skBind:
    a.phase = apBind
    st.attempts[id] = a
    st.dispatch(Job(id: id, kind: jkBind, spec: step.spec))
  of skInit:
    st.beginInit(a, step.binding)
  of skHosted:
    # The bootstrap realizer has no hosted driver: `begin` refuses first.
    st.failAttempt(a, Failure(kind: fkOther, reason: "the Module Loader is not hosted"))
    st.finishAttempt(a)

proc limitInit(st: State, x: Inst) =
  ## [SPEC RUNTIME l.628-633 of 513c8faa; IMPL-DECISION G1436] `x` is stopped while its
  ## Module Host still realizes it: that shortens the startup deadline of the attempt. Its
  ## `_MODULE_init` gets a short time to return, so that a module that is nearly done ends
  ## with its `_MODULE_destroy`. It counts from the order of the stop. At a shutdown that
  ## is one moment for every module, so they do not queue behind each other.
  let a = x.attempt
  if a.isNil or a.phase != apRealize or a.initUntil.isSome or not x.hosted:
    return
  let now = getMonoTime()
  let (began, limit) =
    if st.shuttingDown:
      (st.shutdownDeadline - st.cfg.shutdownGrace, st.cfg.shutdownGrace)
    elif x.stopDeadline.isSome:
      (now, x.stopDeadline.get - now)
    else:
      (now, st.cfg.stopDeadline)
  let time =
    if st.cfg.cancelledStart > DurationZero:
      # The rest is for the end of the host, which completes the stop.
      min(st.cfg.cancelledStart, limit * 4 div 5)
    else:
      min(DefaultCancelledStart, limit div 5)
  a.initUntil = Opt.some(began + time)

proc initOver(x: Inst, now: MonoTime): bool =
  ## [G1436] The time of `limitInit` is over for `x`, and its host still realizes it.
  let a = x.attempt
  a != nil and a.phase == apRealize and a.initUntil.isSome and now >= a.initUntil.get

proc endHungInit(st: State, x: Inst, now: MonoTime) =
  ## [SPEC RUNTIME l.633 of 6cac8335; G269; IMPL-DECISION G1436] Ends the Module Host of
  ## an initialization that did not return in time: no context is live, so no
  ## `_MODULE_destroy` is owed. The Loader's `realize` then fails and the stop completes.
  ## A shared host is ended only when nobody else is in it: a neighbour that runs, or
  ## that is released right now, is not taken along. Until then, and while the Loader has
  ## no host for `x` yet, it is looked at again (`nextDeadline`).
  ## Every member whose time is over ends with it, and is named. One that did not join
  ## yet has nothing to end: the Loader looks at the cancellation before it joins [G1437].
  if not x.initOver(now) or x.hostOf.isNil:
    return
  let g = x.hostOf.hostGroup
  if x.attempt.hostGroup.isSome and g.isNil:
    return
  var over = @[x]
  if x.attempt.hostGroup.isSome:
    for y in st.presentMembers(x.attempt.hostGroup.get, x):
      if not y.initOver(now):
        return
      if y.hostOf != nil and y.hostOf.hostGroup == g:
        over.add(y)
  for y in over:
    let a = y.attempt
    a.initUntil = Opt.none(MonoTime)
    a.initEnded = true
    let ran =
      $(now - (a.deadline - st.cfg.startupDeadline)).inMilliseconds &
      " ms after its start began"
    st.diagnose(
      if y.hostOf.initSent:
        "the initialization of " & y.id &
          " did not return after its stop; its Module Host is ended " & ran
      else:
        # The Loader prepares its host still, and gives that up once it is told.
        "the start of " & y.id & " was stopped before its module was loaded; it ends " &
          ran
    )
  x.endHost("its initialization did not return after its stop")

proc stopInstance(
    st: State,
    x: Inst,
    reply: ReplyChannel,
    keepIntent: bool,
    origin = "",
    enforcement = false,
) =
  ## [SPEC RUNTIME §3.4, §9.1, §10.2] Moves `x` toward `unloaded`; replies
  ## once it is there, or once the stop deadline passes and the instance is
  ## `stopping` with `cleanup-timeout` (l.575; `recordOverrun`). [I85] A start or recovery waiting
  ## for its execution decision is cancelled: it and the starts that joined
  ## it get the view after the stop, or NOT_READY at shutdown. An
  ## `enforcement` stop (`stopForAuthority`) keeps intent, as a shutdown stop
  ## does, and has the stop deadline of an explicit one.
  if x.accepting or st.hasOutcomes:
    # [G1431] A stop ends what has begun: accepted changes are written, and begin, first.
    st.writeShared()
    st.actOnOutcomes()
  if x.state != msStopping:
    # Read before the authorization ends; a later stop of a `stopping` one
    # keeps what its first stop recorded.
    x.renewalHold = x.executing
  x.exec = Opt.none(ExecAuth)
  inc x.execSerial
  if not keepIntent:
    # [SPEC RUNTIME l.3611] An explicit stop clears the classification.
    x.enforced = Opt.none(Failure)
  let pe = x.pendingExec
  if pe != nil:
    pe.cancelled = true
    let hid = pe.handoffId
    pe.handoffId = 0
    x.pendingExec = nil
    if hid != 0:
      st.withdrawHandoff(hid)
  defer:
    if pe != nil:
      if keepIntent:
        pe.answerExec(ecNotReady, "the Runtime is shutting down")
      else:
        for w in pe.waiters:
          w.reply.answerView(x)
        for op in pe.joined:
          op.q.reply.answerView(x)
  if not keepIntent and x.intent != inStopped:
    # [SPEC RUNTIME §9.1 l.1735] An explicit stop cancels retained intent.
    x.intent = inStopped
    x.startReceipt = Opt.none(StartReceipt)
    st.commit(x)
  if not keepIntent and x.state == msUnloaded and x.failure.isSome:
    # [SPEC RUNTIME l.3611, l.3618; I85] It completes at once, so the
    # classification an authority refusal or stop left is cleared.
    x.failure = Opt.none(Failure)
    st.commit(x)
  case x.state
  of msUnloaded, msStopping:
    reply.answerView(x)
    return
  of msLoaded:
    # [SPEC RUNTIME §9.1 l.1737-1738] The incomplete start can no longer make
    # the instance ready; its outcome is cleaned, then `unloaded`.
    let a = x.attempt
    a.cancelled = true
    if a.ticket != nil:
      a.ticket.cancelled.store(true) # the Loader stops before `_MODULE_init`
    x.endAttempted()
    x.state = msStopping
    st.commit(x)
    for w in a.waiters:
      w.reply.answerView(x)
    a.waiters.setLen(0)
    st.abandon(a)
  of msReady:
    x.state = msStopping
    x.provider = false
    st.commit(x)
    st.releaseRealization(x)
  of msError:
    # [SPEC RUNTIME l.526, RUN-1110; P5a M10] Every stop of an `error`
    # instance goes through `stopping`; its failure stays until the stop
    # completes (l.3611). A lost or unresolved realization is not released
    # again: the stop completes when its host's end is confirmed
    # (`hostGone`), or at the next open after a completed shutdown (G357).
    if x.attempt != nil:
      x.attempt.cancelled = true
      if x.attempt.ticket != nil:
        x.attempt.ticket.cancelled.store(true)
      x.state = msStopping
      st.commit(x)
    else:
      # Nothing to clean too (Q-r B10): `stopping`, then `unloaded` below.
      x.state = msStopping
      st.commit(x)
  if x.state == msStopping and x.teardown == 0 and x.attempt.isNil and
      x.realization.isNil:
    st.completeStop(x)
  if x.state == msUnloaded:
    reply.answerView(x)
    return
  if not keepIntent or enforcement:
    # [G61, revised by A18] The drain deadline of an explicit stop starts
    # when the instance enters `stopping`; shutdown has its own grace. Its
    # figure is the instance's own (IMPL-DECISION G561).
    x.stopDeadline = Opt.some(st.newStopDeadline(x))
    st.cutWithStop(x)
  st.limitInit(x)
  if st.shared.remoteSrc != nil and st.shared.remoteSrcHooks.onBeginStop != nil:
    # [DECISIONS G575] Close admission on this consumer's remote Runtime
    # Control bindings at once, cancel in-flight calls, and bound them by
    # the stop deadline.
    let dl =
      if x.stopDeadline.isSome:
        x.stopDeadline.get
      elif st.shuttingDown:
        st.shutdownDeadline
      else:
        st.newStopDeadline(x)
    if x.current.len > 0:
      st.shared.remoteSrcHooks.onBeginStop(st.shared.remoteSrc, x.id, x.current, dl)
    if x.attempt != nil and x.attempt.token.len > 0 and x.attempt.token != x.current:
      st.shared.remoteSrcHooks.onBeginStop(
        st.shared.remoteSrc, x.id, x.attempt.token, dl
      )
  if reply != nil:
    x.stopWaiters.add(StopWaiter(reply: reply, origin: origin))

proc stop(st: State, q: Request) {.gcsafe.} =
  ## [SPEC RUNTIME §9.1, §9.3 stop_module; l.1826-1833] The target and the
  ## revision, the Loader's row, then readiness.
  let x = st.lookup(q, "stop_module").valueOr:
    q.answerFailure(error)
    return
  if st.awaitsTurn(x):
    st.takeTurn(
      x,
      proc() =
        st.stop(q),
    )
    return
  if st.isLoader(x) and st.loaderOwns():
    # [plan §2.10 (K5, decision 5); RUNTIME l.3428-3434 by analogy] Not while
    # it owns a realization; owning none, it is stopped as any instance and
    # the binding ends (l.3678-3679).
    q.reply.answerError(ecNotReady, "the Module Loader still owns realizations")
    return
  st.requireReady(q)
  # [G1520] Whatever it finds: a stop ends the request in every state (l.1755).
  x.stoppedAt = max(x.stoppedAt, st.op.came)
  if q.kind == rqRc:
    # [SPEC RUNTIME l.3551-3556] Success means the stop is accepted and the
    # instance is `stopping` or `unloaded`; completion is reported through
    # `module_state_changed_event` and `get_readiness`. An instance in `error`
    # whose realization was lost answers `stopping` too (G173; P5a M10). [IMPL; re-pin P4 R8]
    # The engine API's stop still answers at `unloaded`.
    st.stopInstance(x, nil, keepIntent = false)
    q.reply.answerView(x)
    return
  st.stopInstance(x, q.reply, keepIntent = false, q.origin.instance)

proc withdrawRequest(st: State, q: Request) =
  ## [IMPL-DECISION G1499; SPEC RUNTIME §9.1] Stops `instance`, as `stop_module` does, if
  ## its start is requested and nobody works on it: it has the revision that the caller
  ## read, and no start or recovery of it waits for its turn, its write, its package or
  ## its decision. One that has begun is `loaded`. All of that is judged here, in one turn
  ## of the Runtime thread: outside, an accepted start looks like a request left lying
  ## until it is `loaded`, and its revision is the one that a caller reads.
  let x = st.instances.getOrDefault(q.instance)
  if x.isNil:
    q.reply.answerError(ecInvalidParams, "unknown module instance")
    return
  if st.shuttingDown:
    q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    return
  let lies =
    x.intent == inRequested and x.state in {msUnloaded, msError} and
    q.expectedRevision == Opt.some(x.revision) and x.pendingExec.isNil and
    not st.awaitsTurn(x)
  if not lies:
    q.reply.answer(Reply(withdrawn: false))
    return
  st.stopInstance(x, nil, keepIntent = false)
  q.reply.answerWritten(x, Reply(withdrawn: true))

proc recover(st: State, q: Request) {.gcsafe.} =
  ## [SPEC RUNTIME §9.3 recover_module, l.3402-3409; §10.1] A new attempt for
  ## retained `requested` intent, its origin and its record unchanged, once
  ## the earlier realization is cleaned. Execution is authorized for the
  ## retained origin, not the requester (l.3405). Answers as `start` does.
  ## [SPEC RUNTIME l.1826-1833] Authority, the module name and the revision
  ## (`lookup`), the table's rows in order, then readiness before the join
  ## or the new attempt.
  if q.expectedRevision.isNone:
    q.reply.answerError(ecInvalidParams, "an expected execution revision is required")
    return
  let x = st.lookup(q, "recover_module").valueOr:
    q.answerFailure(error)
    return
  if st.awaitsTurn(x):
    st.takeTurn(
      x,
      proc() =
        st.recover(q),
    )
    return
  if x.intent != inRequested:
    # [SPEC RUNTIME l.3403, l.1809] after an explicit stop (l.3652) or before
    # any start
    q.reply.answerError(ecNotReady, "the execution intent is not requested")
    return
  if x.state notin {msUnloaded, msError}:
    q.reply.answerError(ecNotReady, "the module instance is " & $x.state)
    return
  if x.attempt != nil or x.teardown != 0 or x.realization != nil:
    # [SPEC RUNTIME l.3403; G20] cleanup of the earlier realization first
    q.reply.answerError(ecNotReady, "cleanup of the previous realization is pending")
    return
  if x.prevHost:
    q.reply.answerError(ecNotReady, PrevHost) # [G275]
    return
  let missing = st.loaderMissing(x)
  if missing.isSome:
    q.reply.answerError(ecNotReady, missing.get)
    return
  if st.joinable(x):
    st.requireReady(q)
    discard st.joinExec(x)
    return
  if st.exhausted(x.revision):
    q.reply.answerError(ecModule, Exhausted) # row 7, in row order (R1)
    return
  st.requireReady(q)
  st.execute(x, q.reply, q.origin.instance)

proc reportFailure(st: State, q: Request, success = Reply()) =
  ## [SPEC RUNTIME §9.3 report_failure] Authorized by the realization-bound
  ## association alone; the reply does not wait for cleanup.
  let x = st.instances.getOrDefault(q.instance)
  if x.isNil or q.attempt notin x.tokens:
    q.reply.answerError(ecNotAuthorised, "no realization-bound association")
    return
  if q.attempt != x.current or x.state notin {msLoaded, msReady}:
    q.reply.answerError(ecNotReady, "the realization is not current")
    return
  let f = Failure(kind: fkReportedByModule, reason: q.reason)
  if st.isLoader(x) and x.state == msReady:
    # [SPEC RUNTIME l.3675-3689; plan §2.11] The Loader's own report: it has
    # failed (RT-05 interim).
    st.loaderLost(f)
    q.reply.answer(success)
    return
  if x.state == msLoaded:
    # [SPEC RUNTIME §9.3 l.3472] A report during initialization keeps that
    # realization from becoming ready.
    let a = x.attempt
    st.failAttempt(a, f)
    st.abandon(a)
  else:
    x.state = msError
    x.failure = Opt.some(f)
    x.provider = false
    st.commit(x)
    st.releaseRealization(x)
  q.reply.answer(success)

proc known(st: State, id: string): bool =
  ## [SPEC RUNTIME §9.2 l.2559-2560] An address that is or was in use here.
  id in st.instances or id in st.tombstones

proc assignmentInUse(st: State, assignment: string, skip = ""): Opt[string] =
  ## [SPEC RUNTIME §8 l.1383, §9.3 l.3452] The instance, live or retired, that
  ## holds `assignment`.
  for y in st.instances.values:
    if y.id != skip and y.record.stateAssignment.isSome and
        y.record.stateAssignment.get == assignment:
      return Opt.some(y.id)
  for id, a in st.tombstones:
    if a == Opt.some(assignment):
      return Opt.some(id)
  Opt.none(string)

type RetireUndo = object
  ## What `retireMutation` changed, to put back when its write fails.
  ## [G1435] Only its own: several retirements may share one write.
  inst: Inst
  keys: seq[(int, CreateKey)] ## its `create_module` keys, and where each was
  tombstone: bool

func keepsState(x: Inst): bool =
  keepsState(x.created, x.record, x.packageSelection)

func higherVersion(a, b: string): string =
  ## [SPEC PM §11] By precedence. Both were checked when they were accepted.
  if parseSemVer(a).get(SemVer()) < parseSemVer(b).get(SemVer()): b else: a

func stateFloorNow(x: Inst): Opt[string] =
  ## [IMPL-DECISION G1504] The highest version whose start was accepted on the state of
  ## `x`, one that `keepsState`; none when none was. An accepted start counts although its
  ## code may never have run: what ran cannot be told apart from it after an unclean end.
  if x.neverStarted:
    return x.stateFloor
  let own = x.packageSelection.get.version
  Opt.some(
    if x.stateFloor.isSome:
      higherVersion(own, x.stateFloor.get)
    else:
      own
  )

func hadSoloHost(y: Inst): bool =
  ## Whether a Module Host of `y`'s own may have run, so that its restart lock has to
  ## say that none is left. [IMPL-DECISION G1427] An instance that never accepted a
  ## start had none: its stored intent says so.
  y.record.strategy == stHostedDynamic and (not y.groupHosted or y.soloHosted) and
    (y.intent != inUninitialized or y.soloHosted)

proc retireMutation(st: State, y: Inst): RetireUndo =
  ## [SPEC RUNTIME l.3450-3453, l.3460] The in-memory part of a retirement,
  ## before its one durable write: the instance and its provider record leave
  ## the inventory, a host-assigned id (or a `create_module` id that holds a
  ## state assignment) is kept as a tombstone with the state assignment it
  ## reserves, and its `create_module` keys are dropped (RUN-1028). Nothing is
  ## transferred: a state transfer (I96) migrates the preserved storage
  ## afterwards, under its own entry. [G1431] A change of the instance that waits for its
  ## write is written first, as before any other change of it.
  discard st.writeEarlier(y)
  result = RetireUndo(
    inst: y, tombstone: not isRuntimeForm(y.id) or y.record.stateAssignment.isSome
  )
  for i, k in st.createKeys:
    if k.instance == y.id:
      result.keys.add((i, k))
  st.instances.del(y.id)
  if result.tombstone:
    # [IMPL] A Runtime-assigned name without a state assignment never comes
    # back and reserves no directory (I82, C-3); one with a state assignment
    # keeps its tombstone so the assignment stays reserved (l.3452) and
    # remains transferable (`state_transfers`) or purgeable (`stateadmin`).
    st.tombstones[y.id] = y.record.stateAssignment
    if y.record.stateAssignment.isSome:
      # [IMPL-DECISION G1430] What a transfer of this state has to ask later, when the
      # instance is gone: a host group may run on without this member, and what a
      # module forked holds the lock longer than its Module Host lives.
      var locks = y.groupLocks
      if y.hadSoloHost:
        locks.add(lockName(y.id))
      locks = st.unconfirmed(locks)
      if locks.len > 0:
        st.leftLocks[y.id] = locks
    if y.keepsState:
      # [IMPL-DECISION G1504; SPEC RUNTIME l.3762] "the metadata needed for its separately
      # authorized … migration": what `upgradeInstance` checks before it moves this state.
      inc st.retirements
      st.kept[y.id] = RetiredFacts(
        module: y.record.module,
        selection: y.packageSelection.get,
        floor: y.stateFloorNow,
        retiredSeq: st.retirements,
        retiredAt: uint64(max(getTime().toUnix, 0)),
      )
  st.createKeys.keepItIf(it.instance != y.id)

proc undoRetire(st: State, u: RetireUndo) =
  ## The write failed: what `retireMutation` changed is as it was, the instance in its old
  ## place. After two undone retirements the keys may stand in another order; nothing goes
  ## by it.
  var
    all: OrderedTable[string, Inst]
    isBack = false
  for id, x in st.instances:
    if not isBack and x.place > u.inst.place:
      all[u.inst.id] = u.inst
      isBack = true
    all[id] = x
  if not isBack:
    all[u.inst.id] = u.inst
  st.instances = all
  for (i, k) in u.keys:
    st.createKeys.insert(k, min(i, st.createKeys.len))
  if u.tombstone:
    st.tombstones.del(u.inst.id)
    st.leftLocks.del(u.inst.id)
    if u.inst.id in st.kept:
      st.kept.del(u.inst.id)
      dec st.retirements

proc initPermSettings(st: State, x: Inst, id: string, pkg: bool) =
  x.settings = initialSettings(
    st.initialFor(
      x.record.module, id, packageBacked = pkg, placement = x.record.placement
    ),
    st.profile,
    x.record.placement,
  )
  if x.settings.application == saFailed:
    x.failure = Opt.some(Failure(kind: fkPermissionEnforcementFailed))

proc freshInstanceId(st: State): Result[string, EngineError] =
  ## [SPEC RUNTIME §9.2 l.2557-2560; IMPL] The random prefix keeps a fresh
  ## address apart from every earlier one; a collision fails closed.
  inc st.created
  let id = "m-" & st.prefix & "-" & $st.created
  if st.known(id):
    return err(engineError(ecModule, "a fresh instance id collided"))
  ok(id)

proc makesLock(st: State, id: string): bool =
  ## [IMPL-DECISION G1427, G1435] The restart lock file of the new instance `id` is made.
  ## Its name is on the disk before the state names the instance.
  if not st.store.gathers:
    return makeHostLock(st.cfg.workDir, id)
  let dirs = makeHostLockFile(st.cfg.workDir, id)
  if dirs.isSome:
    st.store.flushBefore(dirs.get)
  dirs.isSome

proc createInst(
    st: State,
    record: ModuleRecord,
    instance: string,
    origin: Origin,
    created = false,
    key = Opt.none(CreateKey),
    configuration = Opt.none(AcceptedConfiguration),
    retiring: Inst = nil,
    packagePin = Opt.none(PackagePin),
    packageSelection = Opt.none(RetainedPackageSelection),
    pendingProvisioned = Opt.none(seq[byte]),
    stateFloor = Opt.none(string),
    followUp: Accepted = nil,
): Result[Inst, EngineError] =
  ## A local module-instance record: `unloaded`, intent `uninitialized`
  ## (§9.3 l.3492), written before it is exposed. Records come from the host
  ## or, through `create_module`, from its declarations (G55); `key` is that
  ## request's key association, written with the record (l.3496-3497). A
  ## configurable record comes with its accepted declaration, whose state
  ## (`initialState`) is written to its side record first (I87 C2).
  ## [I96] `retiring`, a state transfer's live source, is retired in the same
  ## write (`retireMutation`; the caller then runs `retireCommitted`); on a
  ## failed write both are undone.
  ## [G1505] `followUp` is called with the outcome of that write, after this
  ## proc's own part of it; never when the instance is refused before the write.
  ## [G1435] While the store gathers, the records and the lock file go to the disk with
  ## that write, just before it.
  if st.shuttingDown:
    return err(engineError(ecNotReady, "the Runtime is shutting down"))
  if not origin.host and not created:
    return err(engineError(ecNotAuthorised, "not authorised"))
  checkRecord(record).isOkOr:
    return err(engineError(ecInvalidParams, error))
  if instance != LoaderInstanceId and namesLoader(instance, record):
    # [IMPL-DECISION G246] The reserved module and binding are the Loader's.
    return
      err(engineError(ecInvalidParams, "the record names the reserved Module Loader"))
  if not st.groupRegistry.isNil and (
    (st.cfg.authority.isSome and st.cfg.authority.get.instance == instance) or
    (st.cfg.packageManager.isSome and st.cfg.packageManager.get == instance)
  ):
    # [AMEND RUNTIME §5.3; C3-R3] A system service provider MUST NOT be a member
    # of any host group.
    let snap = st.groupRegistry.snapshot()
    for g in snap.groups:
      for gm in g.members:
        if gm.module == record.module:
          return err(
            engineError(
              ecInvalidParams,
              "host_groups " & g.name & ": system service provider module " &
                record.module & " cannot be a group member",
            )
          )
  if record.configuration.isSome != configuration.isSome or
      (configuration.isSome and configuration.get.digest != record.configuration.get):
    # [SPEC RUNTIME §8 l.1308-1309 (RUN-0259)] Only an accepted declaration
    # gives a record its binding.
    return err(
      engineError(
        ecInvalidParams,
        "the record does not name the accepted configuration declaration",
      )
    )
  var id = instance
  if id.len == 0:
    id = ?st.freshInstanceId()
  elif id.len > MaxInstanceIdBytes or not isValidUtf8(id):
    return
      err(engineError(ecInvalidParams, "an instance id must have 1 to 128 UTF-8 bytes"))
  elif id in st.tombstones:
    # [SPEC RUNTIME §9.3 l.3447] A retired address never comes back.
    return err(engineError(ecInvalidParams, "the instance id was retired"))
  if id in st.instances:
    return err(engineError(ecInvalidParams, "the instance id is already in use"))
  if record.stateAssignment.isSome:
    # [SPEC RUNTIME §8 l.1383] no shared state assignment by default; a
    # retired instance keeps its own reserved (l.3452)
    if st.assignmentInUse(record.stateAssignment.get).isSome:
      return err(engineError(ecInvalidParams, "the state assignment is in use"))
  let effectivePin = if packagePin.isSome: packagePin else: record.pendingPackage
  let initSigner =
    if packageSelection.isSome:
      Opt.some(signerOf(packageSelection.get))
    else:
      Opt.none(LogosNSRuntimeControlExecutionSelectionSignerMap)
  let x = Inst(
    id: id,
    record: record,
    state: msUnloaded,
    intent: inUninitialized,
    revision: st.epoch shl 32,
    created: created,
    packagePin: effectivePin,
    packageSelection: packageSelection,
    activeSigner: initSigner,
    pendingProvisioned: pendingProvisioned,
    neverStarted: keepsState(created, record, packageSelection),
    stateFloor: stateFloor,
  )
  if record.primaryContract.isSome or record.implements.len > 0:
    # [SPEC RUNTIME §9.3 l.2799-2806] Its provider record, kept across stop,
    # start and restart [IMPL: one per instance].
    inc st.providerCount
    x.providerId = "p-" & st.prefix & "-" & $st.providerCount
    while x.providerId in st.facades or x.providerId in st.retiredFacades:
      inc st.providerCount
      x.providerId = "p-" & st.prefix & "-" & $st.providerCount
    for y in st.instances.values:
      if y.providerId == x.providerId:
        return err(engineError(ecModule, "a fresh provider id collided"))
  if record.strategy == stHostedDynamic and st.cfg.workDir.len > 0 and
      not st.makesLock(id):
    # [IMPL-DECISION G1427] Before the commit, so that a restart lock that is missing
    # later always was lost, also for an instance that never ran. Without a module host
    # too: a start is accepted there, and a later run may have one.
    st.diagnose(
      "the restart lock of " & id & " cannot be made: " & lockPath(st.cfg.workDir, id)
    )
    return err(engineError(ecModule, "the Module Host restart lock cannot be made"))
  if configuration.isSome:
    # [SPEC CONFIG §4 l.139-142; G141] Its state, with the provisioned value
    # or the default staged; the side record before the snapshot names it
    # (C2: a crash in between leaves a record `reapSides` removes).
    x.config = initialState(configuration.get)
    if not x.config.admissible:
      x.config.release()
      return err(
        engineError(
          ecModule, "the configuration state would not fit a get_configuration response"
        )
      )
    let bytes = configBytes(x.config).valueOr:
      x.config.release()
      return err(engineError(ecModule, "the configuration state cannot be encoded"))
    st.store.putSide(ConfigSide, id, bytes).isOkOr:
      st.diagnose("the configuration of " & id & " was not written: " & error)
      x.config.release()
      return err(engineError(ecModule, ConfigNotPersisted))
  if st.profiled:
    # [SPEC RUNTIME l.2468-2470; I93 (R17)] Its permission settings, written
    # before the snapshot names it, as its configuration is: the protected
    # provisioning, else revision 1 with none (G281). Never from
    # `requested_permissions` (RUN-0894).
    st.initPermSettings(x, id, effectivePin.isSome)
    let written = block:
      let bytes = prmBytes(x.settings)
      if bytes.isErr:
        Result[void, string].err(bytes.error)
      else:
        st.store.putSide(PrmSide, id, bytes.get)
    if written.isErr:
      st.diagnose(
        "the permission settings of " & id & " were not written: " & written.error
      )
      if configuration.isSome:
        discard st.store.deleteSide(ConfigSide, id)
        x.config.release()
      return err(engineError(ecModule, SettingsNotPersisted))
  st.enters(x)
  if key.isSome:
    var k = key.get
    k.instance = id
    st.createKeys.add(k)
  # [G47; C11] The attribute source knows it before anything can name it.
  st.putFacts(x)
  var undo: Opt[RetireUndo]
  if retiring != nil:
    # [SPEC RUNTIME l.3413; I96] The deployment's stop and the source's
    # retirement, in the write that creates its replacement. Its intent goes
    # with its record, so no intent revision is owed (l.3368).
    undo = Opt.some(st.retireMutation(retiring))
  var failed = Opt.none(EngineError)
  let hasKey = key.isSome
  st.acceptThen(
    x,
    x.save,
    exempt = false,
    proc(refused: Opt[EngineError]) =
      if refused.isSome:
        failed = refused
        if undo.isSome:
          st.undoRetire(undo.get)
        st.instances.del(id)
        st.dropFacts(x)
        if hasKey:
          st.createKeys.setLen(st.createKeys.len - 1)
        if x.configurable:
          discard st.store.deleteSide(ConfigSide, id)
          x.config.release()
        if st.profiled:
          discard st.store.deleteSide(PrmSide, id)
      elif x.configurable and x.config.revision > 0:
        # [SPEC CONFIG l.335-336] The source's staging, after the creation.
        st.publishConfig(x)
      if followUp != nil:
        followUp(refused)
    ,
  )
  # [G1431] While changes are gathered (`bootstrap`) the outcome is not known yet.
  if failed.isSome:
    return err(failed.get)
  ok(x)

proc create(st: State, q: Request) =
  let x = st.createInst(q.record, q.instance, q.origin, configuration = q.configuration).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  q.reply.answerView(x)

# Shutdown -----------------------------------------------------------------------

proc authorityHeld(st: State): bool =
  ## [SPEC RUNTIME l.3731 (RUN-1199, TXT-0314); P5 §0.4 item 1; I85 amended]
  ## The bound authority stays usable for execution renewal while an
  ## execution it authorized still runs, and until a realization whose stop
  ## began while it ran is released or its cleanup failure recorded (no
  ## longer `stopping`; at expiry `releasable` passes this by, l.3732), other
  ## than one of the authority's own ordering prerequisites, direct or not:
  ## the ordering releases those after it, so holding it for them would never
  ## end.
  if not st.authorityMode or st.caInst.isNil:
    return false
  let ca = st.cfg.authority.get.instance
  var before: seq[string]
  var todo = @[ca]
  while todo.len > 0:
    let id = todo.pop()
    for (pre, dep) in st.cfg.ordering:
      if dep == id and pre notin before:
        before.add(pre)
        todo.add(pre)
  for x in st.instances.values:
    if x.id != ca and x.id notin before and
        (x.executing or (x.renewalHold and x.state == msStopping)):
      return true
  false

proc releasable(st: State, x: Inst, expiry = false): bool =
  ## [SPEC RUNTIME §10.2, l.3729, l.3732] Whether shutdown initiates `x`'s
  ## release: not one already initiated or done, nor the Loader's while it
  ## owns a realization or runs a call (R3; a lost one only as §2.11 says),
  ## nor the authority's while it is held for renewals (l.3731; not at
  ## `expiry`, where every cleanup still running is a recorded failure,
  ## l.3732), nor an orphaned realization's (§2.11 step 4: nothing releases
  ## it), nor an `error` instance's with nothing left.
  if x.state in {msUnloaded, msStopping}:
    return false
  if st.isLoader(x) and (st.loaderOwns() or x.inflight > 0 or st.ldr.lost):
    return false
  if not expiry and st.authorityMode and x.id == st.cfg.authority.get.instance and
      st.authorityHeld():
    return false
  if x.realization != nil and x.realization.lost:
    return false
  not (
    x.state == msError and x.attempt.isNil and x.teardown == 0 and x.realization.isNil
  )

proc shutdownOrder(st: State): seq[Inst] =
  ## Reverse creation order.
  for x in st.instances.values:
    result.insert(x, 0)

proc shutdownStep(st: State) =
  ## [SPEC RUNTIME §10.2 step 3] Releases dependents before prerequisites, in
  ## reverse creation order otherwise; execution intent is preserved.
  let now = getMonoTime()
  var progress = true
  while progress:
    progress = false
    for x in st.shutdownOrder():
      if not st.releasable(x):
        continue
      var dependentLive = false
      for (pre, dep) in st.cfg.ordering:
        if pre == x.id:
          let d = st.instances.getOrDefault(dep)
          # [G1436] A start that only waits for the end of its host needs nothing any more:
          # it has no context, so no `_MODULE_destroy` that might use `x`. And a shared
          # host that `x` is in is ended for it only once `x` is released.
          if not d.isNil and d.state notin {msUnloaded, msError} and not d.initOver(now):
            dependentLive = true
      if not dependentLive:
        st.stopInstance(x, nil, keepIntent = true)
        progress = true

proc shutdownOutcome(st: State): Opt[EngineError] =
  ## [G60, made precise] Shutdown completed with every realization released,
  ## or with some cleanup unresolved or failed: an attempt or a release still
  ## outstanding, `cleanup-timeout` or `cleanup-failed`. The second is
  ## MODULE_ERROR, naming the instances.
  var unresolved, forced: seq[string]
  for x in st.instances.values:
    let failed =
      x.failure.isSome and x.failure.get.kind in {fkCleanupTimeout, fkCleanupFailed}
    if failed or x.attempt != nil or x.teardown != 0 or x.realization != nil:
      unresolved.add(x.id)
    if x.state == msStopping and not x.hosted:
      forced.add(x.id)
  if unresolved.len == 0:
    return Opt.none(EngineError)
  var message =
    "shutdown completed with cleanup unresolved or failed: " & unresolved.join(", ")
  if forced.len > 0:
    # [SPEC RUNTIME l.3732; Q-r D4] Forced cleanup of a direct realization
    # still `stopping` is requested of the host: it shares this process.
    message.add(
      "; forced cleanup of " & forced.join(", ") &
        " is requested: the host process must end"
    )
  if st.ldr.termination.len > 0:
    # [IMPL-DECISION G249; plan §2.11 step 6] S4b1-1 (a): a C host learns here.
    message.add("; the Module Loader failed: the host process must end")
  if st.shutdownWrites > 0:
    # [G1397] The Runtime thread writes the state itself: a slow store shows as
    # modules that did not stop in time.
    let ran = getMonoTime() - (st.shutdownDeadline - st.cfg.shutdownGrace)
    message.add(
      "; " & $st.shutdownWrites & " state write(s) took " &
        $st.shutdownWriteTime.inMilliseconds & " of its " & $ran.inMilliseconds & " ms"
    )
  Opt.some(engineError(ecModule, message))

proc shutdownComplete(st: State): bool =
  let keepLoader = st.loaderOwns() or (st.ldr.inst != nil and st.ldr.inst.inflight > 0)
  for x in st.instances.values:
    if st.isLoader(x) and x.state == msReady and keepLoader:
      # [plan §2.10 (R3)] Shutdown completes with the failure; the Loader
      # stays, narrowed to `release` and `get_status`.
      continue
    if x.state in {msLoaded, msReady, msStopping} or x.apply != nil:
      # [I87] An application in flight is waited for as a call is.
      return false
    if st.isLoader(x) and x.teardown != 0:
      # [G60 extended; I91] A lost Loader's own release, begun once it owns
      # nothing (plan §2.11), stays `error` and is never stopped here; it is
      # waited for as any release in progress is, the grace bounding it.
      return false
  if st.busy + st.callBusy + st.evalBusy + st.renewBusy + st.rcBusy > 0 and
      st.shutdownOutcome().isNone:
    # [SPEC RUNTIME §13.2, §13.4] A clean shutdown (`LOGOS_OK`) waits for
    # in-flight worker bookkeeping (such as an event worker's final
    # `rqRcDeliver` / `rqLinkNext` drain) to clear before declaring itself
    # complete, so an immediate `logos_runtime_destroy` does not fail with
    # NOT_READY ("module code is still running"). When an instance already has
    # unresolved cleanup (`shutdownOutcome().isSome`), shutdown completes with
    # MODULE_ERROR as before and `destroy` stays refused while module code
    # runs (RUN-0733, RUN-0734, RUN-0761).
    return false
  true

proc finishShutdown(st: State) =
  ## [IMPL] The Runtime thread keeps running after shutdown: it refuses new
  ## lifecycle requests and still cleans contexts that module code returns
  ## late, until `close`. Every waiter gets the one stored result (RUN-0760).
  ## [IMPL] A state that could not be written is tried once more; if it still
  ## fails the result is MODULE_ERROR (G60 extended; I82). [IMPL-DECISION
  ## G357] That write carries the completed-shutdown record, and so does every
  ## later one in this run; if it fails, the next open sees an unclean end.
  st.shutdownResult = st.shutdownOutcome()
  st.completedShutdown = true
  let w = st.persist()
  if w.isErr:
    st.storeFailure(w.error)
  else:
    st.written(nil)
  if st.storeFailed:
    var message = NotPersisted
    if st.shutdownResult.isSome:
      message = st.shutdownResult.get.message & "; " & message
    st.shutdownResult = Opt.some(engineError(ecModule, message))
  let counted = st.openLog.rest(st.monoNow)
  if counted.isSome:
    st.keepOpenDiagnostic(counted.get.text, counted.get.warn)
  st.shutdownDone = true
  st.shared.shutdownCompleted.store(true, moRelease) # [G1001]
  for w in st.shutdownWaiters:
    w.answer(Reply(error: st.shutdownResult))
  st.shutdownWaiters.setLen(0)

proc beginShutdown(st: State) =
  ## [SPEC RUNTIME §10.2] Admission closes first; one sequence for every
  ## accepted request.
  if not st.shuttingDown:
    st.shuttingDown = true
    st.shutdownDeadline = getMonoTime() + st.cfg.shutdownGrace
    st.shutdownWrites = 0
    st.shutdownWriteTime = DurationZero
    # [I85] No evaluation begins after this: parked operations and pending
    # executions are NOT_READY and the cache is cleared. The binding is not
    # lost by it.
    st.failOutstanding("the Runtime is shutting down", shutdown = true)
    # [5-8] Cancel any pending starts waiting on a PM handoff and any parked
    # package-backed `create_module` requests.
    for y in st.instances.values:
      let pe = y.pendingExec
      if pe != nil:
        st.cancelExec(y, pe)
    var pcs: seq[PendingCreate]
    for pc in st.pendingCreates.values:
      pcs.add(pc)
    st.pendingCreates.clear()
    for pc in pcs:
      if pc.cancelled:
        continue
      pc.cancelled = true
      let hid = pc.handoffId
      pc.handoffId = 0
      if hid != 0:
        st.withdrawHandoff(hid)
      pc.q.reply.answerError(ecNotReady, "the Runtime is shutting down")
      for r in pc.joined:
        r.answerError(ecNotReady, "the Runtime is shutting down")
      pc.joined.setLen(0)
    st.cache.clear()
    # [SPEC RUNTIME l.3713-3716; plan §2.9] No endpoint takes a new
    # connection; established sessions drain as their routes end.
    st.sv.stopServingAll()
  st.shutdownStep()
  if st.shutdownComplete():
    st.finishShutdown()

# Runtime Control ----------------------------------------------------------------

proc answerEncoded(r: ReplyChannel, bytes: Result[seq[byte], string]) =
  if bytes.isErr:
    r.answerError(ecModule, "the response cannot be encoded")
  else:
    r.answer(Reply(bytes: bytes.get))

proc caller(st: State, q: Request): Result[Inst, EngineError] =
  ## [SPEC RUNTIME §9.3 l.2481-2488] The module consumer a binding
  ## authenticates; none is NOT_AUTHORISED. Whether the binding is still
  ## usable is checked after the method's authorization (`originReady`).
  ## [SPEC RUNTIME l.1691-1697; G413] A forwarded consumer is the one its
  ## remote Runtime Control connection was admitted for.
  if q.origin.instance.isRemoteConsumer:
    let c = st.remoteConns.getOrDefault(q.attempt)
    if c.isNil or c.inst.id != q.origin.instance:
      return err(engineError(ecNotAuthorised, "no authenticated module consumer"))
    st.used(c.openAdmission)
    return ok(c.inst)
  let x = st.instances.getOrDefault(q.origin.instance)
  if x.isNil or q.attempt notin x.tokens:
    return err(engineError(ecNotAuthorised, "no authenticated module consumer"))
  ok(x)

func listRequest(st: State, x: Inst, operation: string): AuthzRequest =
  ## [G161 extension (TF-09); I86] A list method is authorized once, without
  ## a subject; the allow is applied to each record (`admits`).
  AuthzRequest(action: aaObserve, operation: operation, consumer: x.id, filters: true)

proc rcPrecheck(st: State, q: Request) =
  ## [SPEC RUNTIME l.1827-1828, steps 2 and 3] Before a Runtime Control
  ## request whose payload failed validation is answered INVALID_PARAMS: the
  ## caller's association, and the method's authority where it names no
  ## target from the payload.
  let x = st.caller(q).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  if x.id.isAdmissionConsumer:
    # [SPEC RUNTIME §9.3.9.3] Open Admission Control permits ONLY establish_route,
    # renew_route, and close_route; all other methods (including get_self) fail
    # with NOT_AUTHORISED.
    if q.bare notin [$rmEstablishRoute, $rmRenewRoute, $rmCloseRoute]:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
  if q.bare in [$rmEstablishRoute, $rmShutdownRuntime, $rmSetRemoteListener]:
    st.require(
      q, AuthzRequest(action: aaRuntimeControl, operation: q.bare, consumer: x.id)
    )
  elif q.bare in
      [$rmListModules, $rmListRoutes, $rmListRemoteListeners, $rmListProviderExports]:
    st.require(q, st.listRequest(x, q.bare))
  q.reply.answer(Reply())

type
  LifecycleTargetKind = enum
    ltInstance
    ltFacade

  LifecycleTarget = object
    case kind: LifecycleTargetKind
    of ltInstance:
      instance: string
    of ltFacade:
      facade: Facade

proc emitFacadeState(st: State, f: Facade) =
  ## [5-7b; RUN-0607, RUN-0608, RUN-0992] Emits `module_state_changed_event`
  ## (with local `provider` and no `instance`) and `inventory_changed` hint
  ## whenever a facade's observable state or failure transitions.
  let (curState, curFail, curReason) = facadeState(f, st.monoNow, st.facadeFreshnessMs)
  let subj = instanceSubject(f.module, "", f.providerId)
  if (curState != f.seenState or curFail != f.seenFailure) and
      st.rcByEvent[reModuleState].len > 0:
    let ev = facadeStateChangedEvent(
      f, st.runtimeId, f.seenState, curState, curFail, curReason
    )
    st.publishRc(reModuleState, subj, encode(ev).get(newSeq[byte]()))
  f.seenState = curState
  f.seenFailure = curFail
  st.hintRc(InvKind.Modules, subj)

proc facadeLifecycleResponse(
    st: State, m: RcMethod, f: Facade
): Result[seq[byte], string] =
  let (curState, _, _) = facadeState(f, st.monoNow, st.facadeFreshnessMs)
  let pAddr = facadeProviderAddress(f, st.runtimeId)
  if m == rmStartModule:
    encode(
      LogosNSRuntimeControlStartModuleResponse.accepted(
        LogosNSRuntimeControlStartModuleResponseARMapModuleStateMap(
          module: f.module, provider: Opt.some(pAddr), state: rcStateOf(curState)
        )
      )
    )
  else:
    encode(
      LogosNSRuntimeControlStopModuleResponse.accepted(
        LogosNSRuntimeControlStopModuleResponseARMapModuleStateMap(
          module: f.module, provider: Opt.some(pAddr), state: rcStateOf(curState)
        )
      )
    )

proc selectLifecycle(
    st: State,
    x: Inst,
    operation, module: string,
    instance: Opt[string],
    provider: Opt[LogosNSRuntimeModuleProviderAddress],
    expected: Opt[uint64],
): Result[LifecycleTarget, EngineError] =
  ## [SPEC RUNTIME §9.3 l.3523-3543; 5-7b; RUN-1043, RUN-1044] The local
  ## instance or remote-module facade a Runtime Control `start_module`,
  ## `stop_module`, or `get_readiness` request selects.
  if instance.isSome and provider.isSome:
    return err(engineError(ecInvalidParams, "both selectors are present"))
  let action = if operation == $rmGetReadiness: aaObserve else: aaLifecycle
  if provider.isSome:
    if expected.isSome:
      return err(engineError(ecInvalidParams, "a facade has no execution revision"))
    let p = provider.get
    if p.runtime_instance_id.isSome and p.runtime_instance_id.get != st.runtimeId:
      return err(engineError(ecInvalidParams, "the provider names another Runtime"))
    let fac = st.facades.getOrDefault(p.provider)
    if fac != nil:
      let refused = st.check(
        AuthzRequest(
          action: action,
          operation: operation,
          consumer: x.id,
          target: p.provider,
          provider: p.provider,
          providerSelector: true,
          module: fac.module,
        )
      )
      if refused.isSome:
        return err(refused.get)
      if module != fac.module:
        return err(engineError(ecInvalidParams, "the module name does not match"))
      if expected.isSome:
        return err(engineError(ecInvalidParams, "a facade has no execution revision"))
      return ok(LifecycleTarget(kind: ltFacade, facade: fac))
    var owner: Inst
    for y in st.instances.values:
      if y.providerId.len > 0 and y.providerId == p.provider:
        owner = y
    if owner.isNil and st.authorityMode:
      return err(notAuthorised())
    let refused = st.check(
      AuthzRequest(
        action: action,
        operation: operation,
        consumer: x.id,
        target: p.provider,
        provider: p.provider,
        providerSelector: true,
        module: owner.moduleOf,
      )
    )
    if refused.isSome:
      return err(refused.get)
    if owner.isNil:
      return err(notAuthorised())
    return err(
      engineError(ecInvalidParams, "the provider selector names a local implementation")
    )
  if instance.isSome:
    return ok(LifecycleTarget(kind: ltInstance, instance: instance.get))
  # [SPEC RUNTIME §9.3 l.3533-3538; RUN-1044] Observation authority over the
  # whole name scope comes first, whatever the number of matches; both local
  # instances and facades are counted together.
  let refused = st.check(
    AuthzRequest(
      action: aaObserve, operation: operation, consumer: x.id, module: module
    )
  )
  if refused.isSome:
    return err(refused.get)
  var instMatches: seq[string]
  for y in st.instances.values:
    if y.record.module == module:
      instMatches.add(y.id)
  var facadeMatches: seq[Facade]
  for f in st.facades.values:
    if f.module == module:
      facadeMatches.add(f)
  if instMatches.len + facadeMatches.len != 1:
    return err(
      engineError(ecInvalidParams, "the module name does not select exactly one target")
    )
  if facadeMatches.len == 1:
    let f = facadeMatches[0]
    if expected.isSome:
      # [RUN-1043] After an authorized selection of a facade by module name,
      # `expected_execution_revision` produces INVALID_PARAMS without detail.
      return err(engineError(ecInvalidParams, "a facade has no execution revision"))
    return ok(LifecycleTarget(kind: ltFacade, facade: f))
  ok(LifecycleTarget(kind: ltInstance, instance: instMatches[0]))

const FacadeStopped = "the facade was stopped"

proc lifecycleCall(st: State, q: Request, x: Inst) =
  ## `start_module` and `stop_module` through the step 2 paths (for local
  ## instances) or facade lifecycle (for remote-module facades).
  var r = q
  # [IMPL] Field by field: Nim 2.2.14 builds a tuple's copy of an `Opt` by
  # resetting a temporary it never initialized (`=wasMoved` reads its
  # discriminator), which UBSan reports.
  let start = q.rc.m == rmStartModule
  let operation = if start: "start_module" else: "stop_module"
  let module = if start: q.rc.start.module else: q.rc.stop.module
  let instance = if start: q.rc.start.instance else: q.rc.stop.instance
  let provider = if start: q.rc.start.provider else: q.rc.stop.provider
  let expected =
    if start:
      q.rc.start.expected_execution_revision
    else:
      q.rc.stop.expected_execution_revision
  if start and q.rc.start.request_key.isSome:
    # [SPEC RUNTIME §9.3 l.3816] A `start_module` carrying `request_key` MUST
    # supply `instance` and `expected_execution_revision` and omit `provider`;
    # otherwise return INVALID_PARAMS without structured detail.
    if instance.isNone or expected.isNone or provider.isSome:
      q.answerFailure(
        engineError(
          ecInvalidParams,
          "a keyed start_module requires instance and expected_execution_revision and must omit provider",
        )
      )
      return
  let target = st.selectLifecycle(x, operation, module, instance, provider, expected).valueOr:
    q.answerFailure(error)
    return
  case target.kind
  of ltInstance:
    r.instance = target.instance
    r.module = module
    r.expectedRevision = expected
    if start:
      r.requestKey = q.rc.start.request_key
      st.start(r)
    else:
      st.stop(r)
  of ltFacade:
    let f = target.facade
    st.require(
      q,
      AuthzRequest(
        action: aaLifecycle,
        operation: operation,
        consumer: x.id,
        target: f.providerId,
        provider: f.providerId,
        providerSelector: true,
        module: f.module,
      ),
    )
    st.requireReady(q)
    if start:
      if not st.remoteAvailable:
        q.reply.answerError(ecModule, NoRemoteTransport)
        return
      if f.stoppedAt > st.op.came:
        # [IMPL-DECISION G1520] It waited for its decision meanwhile.
        q.reply.answerError(ecNotReady, FacadeStopped)
        return
      if f.localStarted and not f.procFailed and f.procRun != 0:
        q.reply.answerEncoded(st.facadeLifecycleResponse(rmStartModule, f))
        return
      q.reply.answer(
        Reply(
          remote: RemoteWork(
            pending: true,
            facadeWork: fwStart,
            provider: f.providerId,
            facadeTargetRuntime: f.target.runtimeInstanceId,
            facadeStops: f.stops,
          )
        )
      )
    else:
      # [RUN-1045..1050, TXT-0187] Stopping a facade increments configGen to
      # invalidate any in-flight refresh, clears reflected state, creates no
      # execution intent, and ends ONLY directly-backed routes (never
      # continuation-resolved routes).
      let wasRunning = f.localStarted or f.procRun != 0
      inc f.configGen
      inc f.stops
      f.stoppedAt = max(f.stoppedAt, st.op.came)
      f.localStarted = false
      f.procFailed = false
      f.procFailReason = Opt.none(string)
      f.procRun = 0
      f.reflected = ReflectedState()
      st.endFacadeRoutes(f.providerId, rfProviderUnavailable)
      st.emitFacadeState(f)
      let bytes = st.facadeLifecycleResponse(rmStopModule, f).valueOr:
        q.reply.answerError(ecModule, "the response cannot be encoded")
        return
      var w = RemoteWork()
      if wasRunning:
        w.facadeWork = fwStop
        w.provider = f.providerId
      q.reply.answer(Reply(bytes: bytes, remote: w))

proc facadeLifecycleCommit(st: State, q: Request) =
  ## [5-7b; RUN-1045..1050] Phase 2 of facade `start_module` after the
  ## dedicated target process reached `target_ready`. For a `stop_module`, which
  ## phase 1 committed: whether its process is still to be stopped (`pending`).
  if q.rc.m == rmStopModule:
    let f = st.facades.getOrDefault(q.module)
    q.reply.answer(Reply(pending: f.isNil or not f.localStarted))
    return
  discard st.caller(q).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  st.requireReady(q)
  let f = st.facades.getOrDefault(q.module)
  if f.isNil:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if f.stops != q.facadeStops:
    # [SPEC RUNTIME l.3543-3548; G697] A stop accepted after phase 1 stands:
    # starting the facade again takes a later start.
    q.reply.answerError(ecNotReady, FacadeStopped)
    return
  inc f.configGen
  f.localStarted = true
  f.procFailed = false
  f.procFailReason = Opt.none(string)
  f.procRun = q.facadeRun
  f.reflected = ReflectedState()
  st.emitFacadeState(f)
  q.reply.answerEncoded(st.facadeLifecycleResponse(rmStartModule, f))

proc facadeActivate(st: State, q: Request) =
  ## [5-7b; RUN-1050] Activates a configured `started: true` facade at
  ## bootstrap without creating any local execution intent.
  let f = st.facades.getOrDefault(q.module)
  if f.isNil:
    q.reply.answerError(ecInvalidParams, "unknown facade")
    return
  inc f.configGen
  f.localStarted = true
  f.procFailed = false
  f.procFailReason = Opt.none(string)
  f.procRun = q.facadeRun
  f.reflected = ReflectedState()
  let (curState, curFail, _) = facadeState(f, st.monoNow, st.facadeFreshnessMs)
  f.seenState = curState
  f.seenFailure = curFail
  q.reply.answer(Reply())

proc facadeProcEnded(st: State, provider: string, run: uint64, how: string) =
  ## [5-7b; RUN-0607, RUN-0608, RUN-0610] Unexpected exit of a started facade's
  ## dedicated `logos_remote target` process marks `facade-failed` (`msError`),
  ## emits `module_state_changed_event`, and terminates directly-backed routes.
  let f = st.facades.getOrDefault(provider)
  if f.isNil or not f.localStarted or f.procRun != run:
    return
  f.procFailed = true
  f.procFailReason = Opt.some("facade process " & how)
  f.procRun = 0
  st.endFacadeRoutes(f.providerId, rfFacadeFailed)
  st.emitFacadeState(f)

func rcState(s: ModuleState): LogosNSRuntimeControlState =
  LogosNSRuntimeControlState(
    kind:
      case s
      of msUnloaded: LogosNSRuntimeControlStateKind.Unloaded
      of msLoaded: LogosNSRuntimeControlStateKind.Loaded
      of msReady: LogosNSRuntimeControlStateKind.Ready
      of msStopping: LogosNSRuntimeControlStateKind.Stopping
      of msError: LogosNSRuntimeControlStateKind.Error
  )

func rcExecution(v: InstanceView): LogosNSRuntimeControlExecutionState =
  LogosNSRuntimeControlExecutionState(
    revision: v.execution.revision,
    intent: LogosNSRuntimeControlExecutionStateIntentChoice(
      kind:
        case v.execution.intent
        of inUninitialized:
          LogosNSRuntimeControlExecutionStateIntentChoiceKind.Uninitialized
        of inRequested:
          LogosNSRuntimeControlExecutionStateIntentChoiceKind.Requested
        of inStopped:
          LogosNSRuntimeControlExecutionStateIntentChoiceKind.Stopped
    ),
    intent_revision: v.execution.intentRevision,
  )

proc observedRc(st: State, x: Inst, v: InstanceView) {.gcsafe.} =
  ## [SPEC RUNTIME l.3373, l.3578-3579, l.3275; G178] What one exposure of
  ## `x`, as `v`, produces, in this order: `module_state_changed` from the state last
  ## exposed to the new one, with the new state's failure and never
  ## `provider` (l.3360); `execution_state_changed`; a `modules` hint. Changes
  ## held back by a failed write collapse into this one exposure. The first
  ## exposure, the instance's creation, produces only the hint (C7).
  let subject = instanceSubject(v.module, v.instance)
  if x.seen:
    if v.state != x.seenState and st.rcByEvent[reModuleState].len > 0:
      var ev = LogosNSRuntimeControlModuleStateChangedEvent(
        module: v.module,
        instance: Opt.some(v.instance),
        old_state: rcState(x.seenState),
        new_state: rcState(v.state),
      )
      var toPeer: seq[byte]
      if v.failure.isSome:
        ev.failure = Opt.some(v.failure.get.classification)
        ev.reason = disclosedReason(v.failure.get, toPeer = true)
        toPeer = encode(ev).get(newSeq[byte]())
        ev.reason = disclosedReason(v.failure.get, toPeer = false)
      st.publishRc(reModuleState, subject, encode(ev).get(newSeq[byte]()), toPeer)
    if st.rcByEvent[reExecutionState].len > 0:
      st.publishRc(
        reExecutionState,
        subject,
        encode(
          LogosNSRuntimeControlExecutionStateChangedEvent(
            execution: rcExecution(v), instance: v.instance, module: v.module
          )
        )
          .get(newSeq[byte]()),
      )
  x.seen = true
  x.seenState = v.state
  st.hintRc(InvKind.Modules, instanceSubject(v.module, v.instance, x.providerId))

proc readiness(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME §9.3 get_readiness, l.3523-3543, l.3358-3360; 5-7b] The
  ## selected local instance's or remote-module facade's lifecycle state.
  let req = q.rc.readiness
  let target = st.selectLifecycle(
    x, $rmGetReadiness, req.module, req.instance, req.provider, Opt.none(uint64)
  ).valueOr:
    q.answerFailure(error)
    return
  case target.kind
  of ltFacade:
    let f = target.facade
    st.require(
      q,
      AuthzRequest(
        action: aaObserve,
        operation: $rmGetReadiness,
        consumer: x.id,
        target: f.providerId,
        provider: f.providerId,
        providerSelector: true,
        module: f.module,
      ),
    )
    if req.module != f.module:
      q.reply.answerError(ecInvalidParams, "the module name does not match")
      return
    st.requireReady(q)
    let resp =
      facadeReadinessResponse(f, st.runtimeId, st.monoNow, st.facadeFreshnessMs)
    q.reply.answerEncoded(encode(resp))
  of ltInstance:
    let y = st.instances.getOrDefault(target.instance)
    if y.isNil and st.authorityMode:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
    st.require(
      q,
      AuthzRequest(
        action: aaObserve,
        operation: $rmGetReadiness,
        consumer: x.id,
        target: target.instance,
        instance: target.instance,
        module: y.moduleOf,
      ),
    )
    if y.isNil:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
    if req.module != y.record.module:
      q.reply.answerError(ecInvalidParams, "the module name does not match")
      return
    st.requireReady(q)
    let v = y.exposed
    var response = LogosNSRuntimeControlGetReadinessResponse(
      module: v.module,
      instance: Opt.some(v.instance),
      execution: Opt.some(rcExecution(v)),
      state: rcState(v.state),
    )
    if v.failure.isSome:
      response.failure = Opt.some(v.failure.get.classification)
      response.reason = disclosedReason(v.failure.get, toPeer = x.id.isForwarded)
    q.reply.answerEncoded(encode(response))

proc rcRecover(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME §9.3 recover_module] Through Runtime Control: `x` requests,
  ## the retained origin's execution authority decides (`recover`).
  let req = q.rc.recover
  var r = q
  r.instance = req.instance
  r.module = req.module
  r.expectedRevision = Opt.some(req.expected_execution_revision)
  st.recover(r)

proc retireCommitted(st: State, y: Inst) =
  ## [SPEC RUNTIME l.3442, l.3451] After the retirement's write: its change-log
  ## entries, its configuration and permission settings records go; its
  ## `xfer` record stays with the tombstone (l.3453; I96).
  # [SPEC RUNTIME l.3442] Nothing later publishes a change of the retired
  # record (RUN-1012).
  st.changes.keepItIf(it.view.instance != y.id)
  if y.configurable:
    # [I87 C7] After the commit point; a crash before this leaves a record
    # `reapSides` removes at the next open.
    st.store.deleteSide(ConfigSide, y.id).isOkOr:
      st.diagnose("the configuration of retired " & y.id & " was not removed: " & error)
    y.config.release()
  if st.profiled:
    # [SPEC RUNTIME l.3451; RUN-0923; I93] Its settings go with it; a crash
    # before this leaves a record `reapSides` removes.
    st.store.deleteSide(PrmSide, y.id).isOkOr:
      st.diagnose(
        "the permission settings of retired " & y.id & " were not removed: " & error
      )
  st.unsettled.excl(y.id)
  st.xfers.del(y.id)
  # Its group may run on; nothing else gives back what the instance held of the host.
  for g in y.formerGroupHosts:
    dropGroup(g)
    st.dropCreationDef(cast[uint](g))
  y.formerGroupHosts.setLen(0)
  if st.cfg.stateRoot.isSome and y.record.stateAssignment.isSome:
    # [IMPL-DECISION G400] The state directory stays (DEPLOYMENT §19); a copy
    # of a protected realization input does not.
    removeProtectedInput(dirOf(st.cfg.stateRoot.get, y.record.stateAssignment.get)).isOkOr:
      st.diagnose(
        "the protected input of retired " & y.id & " was not removed: " & error
      )
  # [SPEC RUNTIME l.3275, l.3278] A membership change, judged by the retained
  # facts of the record that left.
  st.hintRc(InvKind.Modules, instanceSubject(y.record.module, y.id, y.providerId))
  if y.providerId.len > 0:
    st.withdrawOpenAdmissionsForProvider(y.providerId, rfAuthorityRevoked)
  if st.cfg.onRetire != nil:
    st.cfg.onRetire(st.cfg.retireData, y.id)

proc retireInst(st: State, y: Inst): Result[void, string] =
  ## [SPEC RUNTIME l.3450-3453, l.3460] One durable write before the answer
  ## (`retireMutation`); on a failed write nothing changes. The state
  ## directory, packages, grants and history stay; nothing is transferred.
  let u = st.retireMutation(y)
  let w = st.persist()
  if w.isErr:
    st.undoRetire(u)
    return err(w.error)
  st.written(nil)
  st.retireCommitted(y)
  ok()

proc ownsNothing(st: State, y: Inst): bool =
  ## [SPEC RUNTIME l.3428-3431] What the Runtime owns for `y`, not its state
  ## alone: no attempt, realization or destroy job, no call or deferred
  ## invocation in it, no stop waiting on it, no execution decision pending,
  ## no Module Host of an earlier run that may hold it (G275), and no
  ## asynchronous call it makes or serves.
  if y.state notin {msUnloaded, msError} or y.attempt != nil or y.teardown != 0 or
      y.realization != nil or y.inflight > 0 or y.stopWaiters.len > 0 or
      y.pendingExec != nil or y.prevHost:
    return false
  for a in st.asyncCalls.values:
    if a.provider == y.id or a.consumer == y.id:
      return false
  true

proc retire(st: State, q: Request, x: Inst) {.gcsafe.} =
  ## [SPEC RUNTIME §9.3 retire_module, l.3421-3460] Removes a stopped
  ## instance's record for good. [SPEC RUNTIME l.1826-1833] The target's
  ## Runtime and this method's own authority (l.3422; step 4), the revision
  ## (5), the absence of every realization, cleanup, call and dependency
  ## (the table's rows, 6), then readiness (7).
  let req = q.rc.retire
  if req.target.runtime_instance_id != st.runtimeId:
    # [G194 interim (TF-30 point 1)] INVALID_PARAMS without detail, as l.3526
    # answers a provider address on another Runtime.
    q.reply.answerError(ecInvalidParams, "the target names another Runtime")
    return
  let id = req.target.module_instance_id
  let y = st.instances.getOrDefault(id)
  # [SPEC RUNTIME l.3422, l.3426] Authorized on its own; an unknown target
  # and a refused one are the same.
  if y.isNil and st.authorityMode:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  st.require(
    q,
    AuthzRequest(
      action: aaLifecycle,
      operation: $rmRetireModule,
      consumer: x.id,
      target: id,
      instance: id,
      module: y.moduleOf,
    ),
  )
  if y.isNil:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if st.awaitsTurn(y):
    st.takeTurn(
      y,
      proc() =
        st.retire(q, x),
    )
    return
  if req.expected_execution_revision != y.revision:
    # [SPEC RUNTIME l.3424-3425] no mutation
    q.answerFailure(y.staleExecution(q.reply))
    return
  if not st.ownsNothing(y):
    q.reply.answerError(ecNotReady, "the module instance still has a realization")
    return
  if y.intent == inRequested:
    q.reply.answerError(ecNotReady, "the execution intent is requested")
    return
  for z in st.instances.values:
    # [SPEC RUNTIME l.3433-3435] Retained intent that names it as origin;
    # stopped or replaced intent does not count (l.3443).
    if z != y and z.intent == inRequested and not z.intentOrigin.host and
        z.intentOrigin.instance == y.id:
      q.reply.answerError(
        ecNotReady, "the module instance is the origin of retained execution intent"
      )
      return
  if st.isLoader(y):
    # [SPEC RUNTIME l.3431, l.3437; plan §2.10] The Runtime's bootstrap
    # (protected deployment input) depends on it.
    q.reply.answerError(ecNotReady, "the Runtime's bootstrap names the Module Loader")
    return
  if y.configured:
    # [SPEC RUNTIME l.3446-3447] The host configuration still names it.
    q.reply.answerError(ecNotReady, "the host configuration names the module instance")
    return
  st.requireReady(q)
  st.retireInst(y).isOkOr:
    st.storeFailure(error)
    q.reply.answerError(ecModule, NotPersisted)
    return
  st.dropFacts(y)
  # [SPEC RUNTIME l.3456] The retirement stands whether or not the answer
  # arrives.
  q.reply.answerEncoded(
    encode(
      LogosNSRuntimeControlRetireModuleResponse.accepted(
        LogosNSRuntimeControlRetireModuleResponseARMapMap()
      )
    )
  )

type TransferRefusal = tuple[code: ErrorCode, why: string]
  ## Why the state of an instance cannot be moved or copied now.

func what(pc: PendingCreate): string =
  if pc.upgrade.len > 0: "the upgrade of" else: "create_module"

func createRequest(consumer, module: string): AuthzRequest =
  ## The decision a `create_module` of `module` by `consumer` needs.
  AuthzRequest(
    action: aaLifecycle, operation: $rmCreateModule, consumer: consumer, module: module
  )

proc transferSource(
  st: State, source: string
): Result[string, TransferRefusal] {.gcsafe.}

proc owedTo(st: State, source: string): Opt[string] {.gcsafe.}
proc sourceQuiescent(
  st: State, source: string
): Result[void, TransferRefusal] {.gcsafe.}

proc answerRefusal(r: ReplyChannel, refusal: StateRefusal, why: string, to = "") =
  ## [IMPL-DECISION G1505] A rule of `upgradeInstance` refuses this state.
  r.answer(
    Reply(
      error: Opt.some(engineError(ecInvalidParams, why)),
      refusal: Opt.some(refusal),
      replacement: to,
    )
  )

proc upgradeSource(
    st: State, r: ReplyChannel, u: UpgradeRequest
): Opt[tuple[assignment: string, facts: RetiredFacts]] =
  ## [IMPL-DECISION G1505] The state that `u` names, if it may go to its package now. If
  ## not, `r` has the answer: nothing was changed. The package's key is not known yet:
  ## `upgradeResolved` has it.
  template refuse(refusal: StateRefusal, why: string, to = "") =
    r.answerRefusal(refusal, why, to)
    return Opt.none(tuple[assignment: string, facts: RetiredFacts])

  template fail(code: ErrorCode, why: string) =
    r.answerError(code, why)
    return Opt.none(tuple[assignment: string, facts: RetiredFacts])

  if u.source in st.instances:
    fail(ecInvalidParams, "the source of the state is a live instance")
  if u.source notin st.tombstones:
    fail(ecInvalidParams, "the source of the state is unknown")
  if u.source in st.purged:
    # [G1524] Its facts went with it.
    refuse(srNoState, "the state of " & u.source & " was purged")
  let facts = st.factsOfRetired(u.source).valueOr:
    refuse(srNoFacts, "nothing is known of the state of " & u.source)
  if facts.module != u.module:
    fail(ecInvalidParams, "the state of " & u.source & " is not one of " & u.module)
  let to = st.owedTo(u.source)
  if to.isSome:
    refuse(
      srBeingMoved, "the state of " & u.source & " is still owed to " & to.get, to.get
    )
  let assignment = st.transferSource(u.source).valueOr:
    st.diagnose("the state of " & u.source & " cannot be moved: " & error.why)
    refuse(srNoState, "the state of " & u.source & " is no longer there")
  let refusal =
    facts.stateRefusal(u.pin.package, u.pin.version, facts.selection.signerPublicKey)
  if refusal.isSome:
    refuse(
      refusal.get,
      case refusal.get
      of srOtherPackage:
        "the state is of package " & facts.selection.package
      else:
        "version " & facts.floor.get("") & " was started on the state",
    )
  st.sourceQuiescent(u.source).isOkOr:
    st.diagnose("the state of " & u.source & " cannot be moved: " & error.why)
    fail(error.code, "the state of " & u.source & " may still be in use")
  Opt.some((assignment, facts))

proc upgradeResolved(st: State, pc: PendingCreate, vh: VerifiedHandoff) =
  ## [SPEC RUNTIME l.3762, l.3726-3729; IMPL-DECISION G1505] The commit turn of
  ## `upgradeInstance`: the source is judged again, the handoff is the pinned one, and then
  ## one write makes the new instance, which so owns the state. Its record of the move is
  ## written before, under an id that nothing names until then; the open drops such a record
  ## (`reapSides`). The rename comes after: while it is owed, `transferredMissing` keeps the
  ## new instance from an empty start, and each start of it, and each open, makes it.
  when defined(lcnTestHooks):
    doAssert not st.together, "[G1505] the move is committed in a turn of its own"
  let
    u = pc.upgrade[0]
    root = st.cfg.stateRoot.get
    source = st.upgradeSource(pc.q.reply, u).valueOr:
      return
  # `requireSigner` is the state's own key or another one that the owner accepted. Naming
  # another one does not forbid the state's own.
  if vh.selection.signerProfile != PackageSigningProfileId or
      vh.selection.signerPublicKey notin
      [u.requireSigner, source.facts.selection.signerPublicKey]:
    pc.q.reply.answerRefusal(srOtherPublisher, "the package has another signer")
    return
  if vh.selection.manifestCommitment.valueRoot != u.expectedRoot:
    pc.q.reply.answerError(
      ecInvalidParams, "the installed package is not the one with the expected manifest"
    )
    return
  let id = st.freshInstanceId().valueOr:
    pc.q.reply.answerError(error.code, error.message)
    return
  inc st.assignments
  let assignment = "s-" & st.prefix & "-" & $st.assignments
  if entryKind(dirOf(root, assignment)) != ekMissing:
    pc.q.reply.answerError(ecModule, "a fresh state assignment has a directory")
    return
  let rec = XferRecord(
    source: u.source,
    sourceAssignment: source.assignment,
    mode: tmMove,
    epoch: st.epoch,
    at: uint64(max(getTime().toUnix, 0)),
  )
  let bytes = xferBytes(rec).valueOr:
    pc.q.reply.answerError(ecModule, "the record of the move cannot be encoded")
    return
  st.store.putSide(XferSide, id, bytes).isOkOr:
    st.diagnose("the transfer record of " & id & " was not written: " & error)
    pc.q.reply.answerError(ecModule, "the record of the move could not be persisted")
    return
  var record = vh.record
  record.stateAssignment = Opt.some(assignment)
  var answered = false
  let made = st.createInst(
    record,
    id,
    hostOrigin(),
    created = true,
    configuration = vh.configuration,
    packagePin = Opt.some(pc.pin),
    packageSelection = Opt.some(vh.selection),
    stateFloor = source.facts.floor,
    followUp = proc(refused: Opt[EngineError]) =
      answered = true
      if refused.isSome:
        discard st.store.deleteSide(XferSide, id)
        pc.q.reply.answerError(refused.get.code, refused.get.message)
        return
      # From here on the state is the new instance's, whatever else happens.
      st.xfers[id] = rec
      let moved = moveDir(root, rec.sourceAssignment, assignment)
      if moved.isErr:
        st.diagnose("the state transfer to " & id & " is not complete: " & moved.error)
      else:
        st.diagnose(
          "state transfer: " & u.source & " (" & rec.sourceAssignment & ") to " & id &
            " (" & assignment & "), move, by an upgrade of " & u.module
        )
      pc.q.reply.answer(
        Reply(upgraded: Upgraded(instance: id, directoryOwed: moved.isErr))
      ),
  )
  if made.isErr and not answered:
    discard st.store.deleteSide(XferSide, id)
    pc.q.reply.answerError(made.error.code, made.error.message)

proc createHandoffResolved(
    st: State, pc: PendingCreate, authorised: bool, verdict: HandoffVerdict
) {.gcsafe.} =
  ## [5-8 D1(a2)/(b), D7] Completes a package-backed `create_module` once the
  ## Package Manager handoff has returned, is verified (G730), and the creation
  ## is decided again (G731). Any PM unavailability, refusal, or validation
  ## failure answers `declaration-unavailable` without creating or retaining
  ## anything (RUNTIME l.1822, l.3487), to an authorized caller; every other
  ## one gets NOT_AUTHORISED (l.3488).
  st.pendingCreates.del(pc.id)
  if pc.cancelled:
    return
  proc answerAllError(code: ErrorCode, msg: string) =
    pc.q.reply.answerError(code, msg)
    for r in pc.joined:
      r.answerError(code, msg)
    pc.joined.setLen(0)

  proc answerAllTyped(code: RcErrorCode) =
    pc.q.reply.answerTyped(code)
    for r in pc.joined:
      r.answerTyped(code)
    pc.joined.setLen(0)

  proc answerAllEncoded(bytes: Result[seq[byte], string]) =
    pc.q.reply.answerEncoded(bytes)
    for r in pc.joined:
      r.answerEncoded(bytes)
    pc.joined.setLen(0)

  if st.shuttingDown:
    answerAllError(ecNotReady, "the Runtime is shutting down")
    return
  if not authorised:
    answerAllError(ecNotAuthorised, "not authorised")
    return
  if st.instances.len >= MaxInstances:
    answerAllError(ecModule, "the Runtime holds as many instances as it can")
    return
  if pc.persistentState and st.cfg.stateRoot.isNone:
    answerAllError(ecModule, "persistent_state needs state_root")
    return
  let vh = verdict.valueOr:
    st.diagnose(pc.what & " " & pc.module & ": " & error.reason)
    answerAllTyped(recDeclarationUnavailable)
    return
  if st.acceptedPackageTrust.isSome and
      not signerAccepted(
        st.acceptedPackageTrust.get, vh.selection.package, signerOf(vh.selection)
      ):
    st.diagnose(pc.what & " " & pc.module & ": the package signer is no longer trusted")
    answerAllTyped(recDeclarationUnavailable)
    return
  if pc.upgrade.len > 0:
    st.upgradeResolved(pc, vh)
    return
  var record = vh.record
  if pc.persistentState:
    # Taken here, not for the verification: several creates may be in one.
    inc st.assignments
    record.stateAssignment = Opt.some("s-" & st.prefix & "-" & $st.assignments)
  let y = st.createInst(
    record,
    "",
    pc.q.origin,
    created = true,
    key = Opt.some(
      CreateKey(consumer: pc.consumerId, key: pc.requestKey, module: pc.module)
    ),
    configuration = vh.configuration,
    packagePin = Opt.some(pc.pin),
    packageSelection = Opt.some(vh.selection),
  ).valueOr:
    answerAllError(error.code, error.message)
    return
  answerAllEncoded(
    encode(
      LogosNSRuntimeControlCreateModuleResponse.accepted(
        LogosNSRuntimeControlCreateModuleResponseARMapInstanceModuleMap(
          module: y.record.module, instance: y.id
        )
      )
    )
  )

proc createVerified(st: State, pc: PendingCreate, verdict: HandoffVerdict) =
  ## [SPEC CA l.931-933; IMPL-DECISION G731] The creation was decided before the
  ## wait for the handoff, and a policy, grant or validity may have ended since.
  ## It is decided again before the record is made: from the cache while the
  ## decision still holds. Shutdown meanwhile is NOT_READY, also for a creation
  ## that is not in `pendingCreates` because its handoff failed at once.
  if pc.cancelled:
    return
  if pc.upgrade.len > 0:
    # [IMPL-DECISION G1505] The host's own: whoever may call it is the host's to say.
    st.createHandoffResolved(pc, authorised = true, verdict)
    return
  st.decideDetached(
    @[createRequest(pc.consumerId, pc.module)],
    proc(got: seq[AuthzAnswer]) =
      st.createHandoffResolved(pc, got[0].allows, verdict),
    proc() =
      st.createHandoffResolved(pc, authorised = false, verdict),
  )

proc awaitHandoff(st: State, pc: PendingCreate) =
  ## `pc` goes on with the Package Manager's handoff of its pin, once it is verified.
  var resumedSync = false
  let hid = st.requestHandoff(
    pc.pin.package,
    pc.pin.version,
    pc.module,
    getMonoTime() + st.cfg.startupDeadline,
    proc(outcome: CallOutcome) {.closure, gcsafe, raises: [].} =
      resumedSync = true
      pc.handoffId = 0
      if pc.cancelled:
        return
      st.verifyDetached(
        HandoffJob(
          outcome: outcome, pin: pc.pin, module: pc.module, placement: pc.placement
        ),
        proc(verdict: HandoffVerdict) =
          st.createVerified(pc, verdict),
      ),
  )
  if not resumedSync and not pc.cancelled:
    pc.id = hid
    pc.handoffId = hid
    st.pendingCreates[hid] = pc

proc upgradeInstance(st: State, q: Request) =
  ## [SPEC RUNTIME l.3762, l.3726-3729; IMPL-DECISION G1505] The state of a retired
  ## instance goes to a new instance of its module on `pin`. What can be judged now is, so
  ## that a hopeless request asks nothing of the Package Manager; all of it is judged again
  ## with the verified handoff (`upgradeResolved`).
  let u = q.upgrade[0]
  if st.shuttingDown:
    q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    return
  if not st.store.isPersistent or st.cfg.stateRoot.isNone:
    q.reply.answerError(ecInvalidParams, "an upgrade needs a store and a state root")
    return
  let shape =
    if checkModuleName(u.module, system = false).isErr:
      "not a module's name"
    elif checkPackagePin(u.pin).isErr:
      "not a package pin"
    elif u.placement notin ["process", "sandbox"]:
      "placement must be \"process\" or \"sandbox\""
    elif u.placement == "sandbox" and not sandboxSupported():
      "sandbox placement is not supported on this platform"
    else:
      ""
  if shape.len > 0:
    q.reply.answerError(ecInvalidParams, shape)
    return
  st.requireReady(q)
  if st.instances.len >= MaxInstances:
    q.reply.answerError(ecModule, "the Runtime holds as many instances as it can")
    return
  if st.upgradeSource(q.reply, u).isNone:
    return
  st.awaitHandoff(
    PendingCreate(
      q: q,
      module: u.module,
      pin: u.pin,
      persistentState: true,
      placement: u.placement,
      upgrade: @[u],
    )
  )

proc retiredStates(st: State, module: string): seq[RetiredState] =
  ## [IMPL-DECISION G1505] In the order of the retirements; `present` is the caller's to
  ## find out, off this thread.
  if st.cfg.stateRoot.isNone:
    return
  let root = st.cfg.stateRoot.get
  for id, assignment in st.tombstones:
    let facts = st.factsOfRetired(id)
    if assignment.isNone or
        (module.len > 0 and (facts.isNone or facts.get.module != module)):
      continue
    result.add(
      RetiredState(
        instance: id,
        facts: facts,
        dir: dirOf(root, assignment.get),
        movingTo: st.owedTo(id),
      )
    )

func instanceFacts(x: Inst): StateFacts =
  result.module = x.record.module
  result.created = x.created
  if x.keepsState:
    result.facts = Opt.some(
      RetiredFacts(
        module: x.record.module,
        selection: x.packageSelection.get,
        floor: x.stateFloorNow,
      )
    )

proc createModule(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME §9.3 create_module, l.3480-3503] A fresh instance from the
  ## one accepted declaration for `module` (G55) or a protected runtime package
  ## pin (5-8 D1(b)), once per request key.
  ## [SPEC RUNTIME l.1826-1833] Authority (step 4), a key reused for another
  ## module (row 2), readiness (step 7), then the replay, or
  ## `declaration-unavailable` after the table (l.1822; reading R2), the
  ## resource bound and the creation.
  let req = q.rc.createModule
  st.require(q, createRequest(x.id, req.module))
  # [SPEC RUNTIME l.3496-3500] The key's scope is this method, this consumer
  # and this Runtime; the Runtime thread serializes requests, so one key
  # creates one instance (RUN-0663).
  for k in st.createKeys:
    if k.consumer == x.id and k.key == req.request_key:
      if k.module != req.module:
        q.reply.answerError(
          ecInvalidParams, "the request key was used for another module"
        )
      else:
        st.requireReady(q)
        q.reply.answerEncoded(
          encode(
            LogosNSRuntimeControlCreateModuleResponse.accepted(
              LogosNSRuntimeControlCreateModuleResponseARMapInstanceModuleMap(
                module: k.module, instance: k.instance
              )
            )
          )
        )
      return
  for pc in st.pendingCreates.values:
    if not pc.cancelled and pc.consumerId == x.id and pc.requestKey == req.request_key:
      if pc.module != req.module:
        q.reply.answerError(
          ecInvalidParams, "the request key was used for another module"
        )
      else:
        st.requireReady(q)
        pc.joined.add(q.reply)
      return
  st.requireReady(q)
  var found = false
  var d: ModuleDeclaration
  for c in st.cfg.declarations:
    if c.record.module == req.module:
      d = c
      found = true
  var pinFound = false
  var pin: PackagePin
  var pinPersistent = false
  var pinPlacement = "process"
  if found and d.record.pendingPackage.isSome:
    pinFound = true
    pin = d.record.pendingPackage.get
    pinPersistent = d.persistentState
    pinPlacement = d.record.placement
  elif not found and req.module in st.runtimePins:
    let rp = st.runtimePins.getOrDefault(req.module)
    pinFound = true
    pin = rp.pin
    pinPersistent = rp.persistentState
    pinPlacement = rp.placement
  if not found and not pinFound:
    # [SPEC RUNTIME l.1822, l.3487; G195 replaced] No selectable declaration:
    # `declaration-unavailable`, to a caller authorized to create `module`
    # (the `require` above answered any other NOT_AUTHORISED, TXT-0198).
    # Nothing is created or retained, so a replay is evaluated afresh.
    q.reply.answerTyped(recDeclarationUnavailable)
    return
  if st.instances.len >= MaxInstances:
    # [SPEC RUNTIME l.3300-3301; BCP l.375] a resource bound, not readiness
    q.reply.answerError(ecModule, "the Runtime holds as many instances as it can")
    return
  if pinFound:
    # [5-8 D1(a2), D1(b), D7; G1139] Request authenticated PM handoff before creating
    # the instance.
    if pinPersistent and st.cfg.stateRoot.isNone:
      q.reply.answerError(ecModule, "persistent_state needs state_root")
      return
    let pc = PendingCreate(
      q: q,
      consumerId: x.id,
      module: req.module,
      requestKey: req.request_key,
      pin: pin,
      persistentState: pinPersistent,
      placement: pinPlacement,
    )
    st.awaitHandoff(pc)
    return
  var record = d.record
  if d.persistentState:
    # [SPEC RUNTIME §8 l.1383] its own fresh state assignment
    inc st.assignments
    record.stateAssignment = Opt.some("s-" & st.prefix & "-" & $st.assignments)
  let y = st.createInst(
    record,
    "",
    q.origin,
    created = true,
    key = Opt.some(CreateKey(consumer: x.id, key: req.request_key, module: req.module)),
    configuration = d.configuration,
  ).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  q.reply.answerEncoded(
    encode(
      LogosNSRuntimeControlCreateModuleResponse.accepted(
        LogosNSRuntimeControlCreateModuleResponseARMapInstanceModuleMap(
          module: y.record.module, instance: y.id
        )
      )
    )
  )

proc newRouteId(st: State, open: bool): string =
  ## [IMPL] Never reused by this engine; the random prefix keeps engines apart
  ## (§9.3 l.3076-3079). `open`: for an Open Admission consumer. No other
  ## route's identifier begins so: `prefix` is hexadecimal digits.
  inc st.routeCount
  (if open: AdmissionRoutePrefix else: "route-") & st.prefix & "-" & $st.routeCount

func expects(y: Inst, root: Digest): bool =
  ## The instance's record expects `root` as its primary contract, an
  ## implemented interface or an earlier contract it extends. [SPEC RUNTIME
  ## l.1368; synthesis Q6] A requirement matches every provider that exposes
  ## a validated view with the root: under the exact match a bound
  ## provider's validated views are the sets its record states, so the
  ## record's sets are the candidates before and after its bind (G394).
  (y.record.primaryContract.isSome and y.record.primaryContract.get == root) or
    root in y.record.implements or root in y.record.extends

func routable(y: Inst): bool =
  ## A ready provider that a route can select now.
  y.state == msReady and y.provider and not y.realization.isNil

proc accessBytes(a: LogosNSRuntimeControlRouteAccess): seq[byte] =
  ## A route access as an `AuthzRequest` carries it: empty when it
  ## constrains nothing.
  if a.methods.isNone and a.publish_events.isNone and a.subscribe_events.isNone:
    return @[]
  encode(a).get(newSeq[byte]())

func answerOf(r: Route, p: Inst): seq[byte] =
  ## [SPEC RUNTIME §2.4 l.407-409; INTERFACE §5.1] The schema answer of the
  ## route's selected contract: an earlier contract's is the route's own
  ## (G394); the others are the provider's, kept at its bind.
  if r.answer.len > 0:
    r.answer
  elif p.isNil:
    newSeq[byte]()
  else:
    p.schemas.getOrDefault(r.selected.root)

proc servedEndpoint(st: State, y: Inst): Result[ServedEndpoint, string] =
  ## [G257; plan §2.5] The endpoint serving provider `y`'s current
  ## realization, created on first need.
  let key = y.id & "/" & y.current
  let e = st.sv.endpointOf(key)
  if e != nil:
    return ok(e)
  if y.hosted:
    # [G273] Only its Module Host serves it.
    return err("the Module Host's endpoint does not serve")
  if not st.shared.tport.started:
    return err("the transport is not running")
  # [synthesis Q4; G394] The roots and the primary input a Module Host's
  # endpoint takes too (`servedroots`): an earlier contract is served, and
  # its input comes with each session that selects it (`hello`).
  let served = ?servedContracts(y.realization.contracts)
  let inProcOnly =
    st.cfg.remote.isSome and st.cfg.remote.get.driver.inProcess and
    not anyTransported(st.cfg.routing) and st.shared.hosts == nil
  if inProcOnly:
    return st.sv.openInProcessEndpoint(
      key, y.id, y.providerId, y.record.module, served.roots, served.primary
    )
  st.sv.openEndpoint(
    key, y.id, y.providerId, y.record.module, served.roots, served.primary
  )

proc issueTicket(
    st: State, r: Route
): Result[tuple[path: string, ticket: RouteTicket], string] =
  ## [SPEC TRANSPORT §8.1.1; plan §2.4] A fresh ticket for transported route
  ## `r`, bound to its endpoint.
  let e = st.sv.endpoints.getOrDefault(r.endpoint.get(0))
  if e.isNil or e.state != esServing:
    return err("the route's endpoint no longer serves")
  let t = ?st.tickets.issueFor(r, e.callee.endpoint, e.module, st.monoNow)
  ok((path: e.ep.path, ticket: t))

proc issueRemoteTicket(
    st: State, r: Route
): Result[
    tuple[address: LogosNSRuntimeRemoteListenerAddress, ticket: RouteTicket], string
] =
  ## [SPEC TRANSPORT §8.1.1, §8.4; RUNTIME l.2879-2904; G414] A fresh remote
  ## ticket for `r`: bound to its listener and to the consumer's Runtime,
  ## which must present it there, with the listener's address. Its endpoint
  ## must still serve, or no session could follow.
  let l = st.remote.listener(r.listener)
  if l.isNone:
    return err("the route's listener has no record")
  let e = st.sv.endpoints.getOrDefault(r.endpoint.get(0))
  if e.isNil or e.state != esServing:
    return err("the route's endpoint no longer serves")
  var until = r.monoDeadline.get(high(int64))
  when defined(lcnTestHooks):
    if st.remoteTicketLife > 0:
      until = min(until, st.monoNow + st.remoteTicketLife)
  let b =
    if r.openAdmissionToken.len > 0:
      remoteOpenBindingOf(r, r.listener, r.openAdmissionToken)
    else:
      remoteBindingOf(r, r.listener, r.consumer.forwardedParts.runtime)
  let t = ?st.tickets.issue(b, st.monoNow, until)
  ok((address: l.get.record.address, ticket: t))

type
  RouteCandidateKind = enum
    rcInst
    rcFacade

  RouteCandidate = object
    kind: RouteCandidateKind
    inst: Inst
    facade: Facade
    providerId: string
    module: string
    routable: bool

proc parseFacadeFailure(code: string): Opt[FacadeFailure] =
  for f in FacadeFailure:
    if $f == code:
      return Opt.some(f)
  Opt.none(FacadeFailure)

proc mayForget(st: State, f: Facade, consumer: string): bool =
  ## [SPEC RUNTIME l.3044, l.3050; G697] Whether `consumer`'s refresh may find
  ## that the target lists the provider `f` learned no longer: only the
  ## consumer whose refresh learned it, whose view showed it once, or any
  ## consumer when that one is no longer live.
  if f.target.provider.isSome or f.reflected.remoteProvider.isNone:
    return false
  if f.reflected.learnedBy == consumer:
    return true
  let x = st.instances.getOrDefault(f.reflected.learnedBy)
  x.isNil or x.state notin {msLoaded, msReady}

proc facadeRefreshCommit(st: State, q: Request) =
  ## [5-7b; RUN-0609, RUN-0610, RUN-1045..1049, RUN-1059, RUN-1174..1176]
  ## Commits a consumer-attributed facade refresh result ONLY when the facade
  ## record still exists, is locally started, and its `configGen` matches the
  ## generation under which the refresh began. The answer is `ready` while the
  ## facade is usable as that generation.
  let c = q.facadeRefresh
  let f = st.facades.getOrDefault(c.providerId)
  if f.isNil or not f.localStarted or f.procFailed or f.configGen != c.configGen:
    q.reply.answer(Reply())
    return
  if c.forgot.isSome and f.reflected.remoteProvider == c.forgot:
    f.forgetProvider()
  if not c.ready and c.failureCode.len == 0:
    # [SPEC RUNTIME l.3044, l.3063, l.3177; G697] The answer shows no state.
    q.reply.answer(Reply(ready: f.reflected.ready))
    return
  if not c.ready and c.unselected and f.reflected.remoteProvider.isSome and
      c.shownOf != f.reflected.remoteProvider:
    # [SPEC RUNTIME l.3044; G697] The refresh named no provider, and another
    # consumer's learned one meanwhile: what it shows is another provider's.
    q.reply.answer(Reply(ready: f.reflected.ready))
    return
  if c.observedNs != 0 and c.observedNs < f.reflected.observedNs:
    # [SPEC RUNTIME l.3194-3195; RUN-1176; G697] Two refreshes of one
    # generation: the target's later answer stands, whichever commits last.
    q.reply.answer(Reply(ready: f.reflected.ready))
    return
  let known = f.reflected.remoteProvider
  let provider = if c.remoteProvider.isSome: c.remoteProvider else: known
  var surface = c.surface
  var surfaceContracts = c.surfaceContracts
  if surface.len == 0 and provider == known and c.failureCode != $ffContractMismatch:
    # [RUN-1175; G697] This refresh read no surface (its consumer may not, or
    # nothing answered): the one another read of the same provider stays.
    surface = f.reflected.surface
    surfaceContracts = f.reflected.surfaceContracts
  # Read before: under refc the constructor below empties `f.reflected` first.
  let learnedBy = if provider == known: f.reflected.learnedBy else: c.consumer
  f.reflected = ReflectedState(
    valid: true,
    ready: c.ready,
    failure:
      (if c.ready: Opt.none(FacadeFailure) else: parseFacadeFailure(c.failureCode)),
    reason: c.reason,
    refreshedAtNs: st.monoNow,
    observedNs: c.observedNs,
    remoteProvider: provider,
    learnedBy: learnedBy,
    surface: surface,
    surfaceContracts: surfaceContracts,
  )
  if not c.ready:
    # [RUN-0610, RUN-1176] Terminate existing directly-backed routes when fresh
    # reflection shows the target became unusable.
    st.endFacadeRoutes(
      f.providerId, toRouteFailureCode(f.reflected.failure.get(ffRemoteStateUnknown))
    )
  st.emitFacadeState(f)
  q.reply.answer(Reply(ready: c.ready))

proc facadeEstablishRetain(st: State, q: Request) =
  ## [5-7b] Retains the redacted `establish_route` response for `request_key`
  ## replay after off-Runtime-thread facade/continuation resolution completes.
  st.retainAnswer(q.origin.instance, q.bare, "establish_route", q.payload, q.hello)
  q.reply.answer(Reply())

proc withinContract(
    st: State,
    c: RouteCandidate,
    q: AuthzRequest,
    a: AuthzAnswer,
    asked: LogosNSRuntimeControlRouteAccess,
    root: Digest,
): AuthzAnswer =
  ## [SPEC CA l.307-308, l.637-638; IMPL-DECISION G1425] `a`, or an evaluation
  ## failure in its place when the access it allows names a root that the route's
  ## contract does not define: such a decision is malformed. A request that asks for
  ## such a root itself is left to the check of the request.
  if a.allows and a.source == psAuthority and c.kind == rcInst and c.inst.routable:
    let
      sel = selectContract(c.inst.realization.contracts, root, st.ctx)
      access = routeAccessOf(a, st.requestBytes(q), st.runtimeId)
    if sel.isSome and access.isSome and checkAccessRoots(asked, sel.get).isOk:
      let within = checkAccessRoots(access.get, sel.get)
      if within.isErr:
        return st.failure(q, "the decision is malformed: " & within.error)
  a

proc establish(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME §4.2, §9.3 l.2986-3089; 5-7b] Local direct/transported
  ## routes and remote-module facades for consumer `x`.
  ## [SPEC RUNTIME l.2755-2766, l.2879-2904, l.2939; G414, 5-7b] For a
  ## forwarded consumer, remote-transport routes to exported local providers
  ## and continuations (`RUN-0554`, `RUN-0560`, `RUN-0561`) for exported
  ## remote-module facades.
  const op = "establish_route"
  let req = q.rc.establish
  let isOpen = x.id.isAdmissionConsumer
  let remote = x.id.isRemoteConsumer
  var openAdm: OpenAdmission = nil
  if isOpen:
    openAdm = st.openAdmissions.getOrDefault(q.attempt)
    if openAdm.isNil or openAdm.closed:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
    st.expireOpenAdmissionIfDue(openAdm)
    if openAdm.closed:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
    let admRefused = st.openAdmissionAuthorized(openAdm)
    if admRefused.isSome:
      q.answerFailure(admRefused.get)
      return
  # [SPEC RUNTIME l.1540, l.3041] The method itself; no provider access yet.
  st.require(q, AuthzRequest(action: aaRuntimeControl, operation: op, consumer: x.id))
  checkAccessOrder(req.access).isOkOr:
    q.reply.answerError(ecInvalidParams, error)
    return
  let all =
    req.cardinality.kind ==
    LogosNSRuntimeControlProviderRequirementCardinalityKind.All_runtime_visible
  if isOpen:
    # [SPEC RUNTIME §9.3.9.3] Open Admission establish_route requires `single`
    # cardinality and selects ONLY the admitted provider and listener.
    if all:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
    if req.provider.isSome:
      if (
        req.provider.get.runtime_instance_id.isSome and
        req.provider.get.runtime_instance_id.get != st.runtimeId
      ) or req.provider.get.provider != openAdm.provider:
        q.reply.answerError(ecNotAuthorised, "not authorised")
        return
    let pInst = st.instances.getOrDefault(openAdm.providerInstance)
    if pInst.isNil or pInst.providerId != openAdm.provider or
        not pInst.acceptsAdmissionReference:
      st.withdrawOpenAdmission(openAdm, rfAuthorityRevoked)
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
  if all and req.provider.isSome:
    q.reply.answerError(
      ecInvalidParams, "a provider selector requires single cardinality"
    )
    return
  let root = toDigest(req.contract.schema_root).valueOr:
    q.reply.answerError(ecInvalidParams, "the contract root is not 32 bytes")
    return
  let l = st.ldr.inst
  if toDigest(loaderRoots().contract) == Opt.some(root) or
      (req.provider.isSome and l != nil and req.provider.get.provider == l.providerId):
    # [IMPL-DECISION G251 (S4b1-3, owner batch A 4)] No route reaches the
    # Module Loader, whatever the policy, and no decision is asked: only the
    # Runtime's binding calls it (RUNTIME l.159; CA l.353; LOADER l.80,
    # l.426). The Loader serves only a SYSTEM_SERVICE caller as well.
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if req.provider.isSome and req.provider.get.runtime_instance_id.isSome and
      req.provider.get.runtime_instance_id.get != st.runtimeId:
    # [IMPL] No remote Runtime is reachable: an unknown target.
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  # [SPEC RUNTIME l.1826-1833; re-pin P4 R4] The key (row 2) after the target
  # checks of step 4 and before the route decision and discovery, which are
  # the operation: a replay answers its retained result, behind readiness,
  # without a new decision (l.3072).
  let replayed = st.keys.replay(x.id, req.request_key, op, q.rc.request).valueOr:
    q.reply.answerError(ecInvalidParams, error)
    return
  if replayed.isSome:
    st.requireReady(q)
    q.reply.answer(Reply(bytes: replayed.get))
    return
  let contract = @root
  let access = accessBytes(req.access)
  let discover =
    AuthzRequest(action: aaDiscover, operation: op, consumer: x.id, contract: contract)
  var shown = Opt.none(seq[string])
  if all:
    let d = st.decide([discover]).valueOr:
      return
    if not d[0].allows:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
    if d[0].source == psAuthority:
      # [SPEC CA l.293; CAP-0041] A discover allow may disclose fewer
      # providers; the others are not candidates.
      shown = providersOf(d[0], st.requestBytes(discover), st.runtimeId)
  # [SPEC RUNTIME §9.3 l.2988-3008; 5-7b] Candidates: local provider records
  # and remote-module facades expecting `root`, in creation/config order.
  var candidates: seq[RouteCandidate]
  var unexported = 0
  for y in st.instances.values:
    if y.providerId.len == 0 or not y.expects(root) or st.isLoader(y):
      continue
    if req.provider.isSome and y.providerId != req.provider.get.provider:
      continue
    if isOpen and y.providerId != openAdm.provider:
      continue
    if shown.isSome and y.providerId notin shown.get:
      continue
    if isOpen:
      if not y.acceptsAdmissionReference or
          not st.remote.usableExport(openAdm.exportListener, y.providerId):
        inc unexported
        continue
    elif remote and st.remote.routeListener(y.providerId).isNone:
      # [SPEC RUNTIME l.2755-2766] An unexported provider is no candidate for
      # a forwarded consumer: not disclosed, and no decision is asked for it.
      inc unexported
      continue
    candidates.add(
      RouteCandidate(
        kind: rcInst,
        inst: y,
        providerId: y.providerId,
        module: y.record.module,
        routable: y.routable,
      )
    )
  if not isOpen:
    for f in st.facades.values:
      if not facadeExpects(f, root):
        continue
      if req.provider.isSome and f.providerId != req.provider.get.provider:
        continue
      if shown.isSome and f.providerId notin shown.get:
        continue
      if remote and st.remote.routeListener(f.providerId).isNone:
        # [RUN-0560] An unexported facade is never disclosed to a forwarded consumer.
        inc unexported
        continue
      let fRoutable =
        if remote:
          f.localStarted and not f.procFailed and
            facadeContinuation(f, st.runtimeId).isSome
        else:
          f.localStarted and not f.procFailed
      candidates.add(
        RouteCandidate(
          kind: rcFacade,
          facade: f,
          providerId: f.providerId,
          module: f.module,
          routable: fRoutable,
        )
      )
  if remote and candidates.len == 0 and unexported > 0:
    # [SPEC RUNTIME l.3140-3145; G570] Kept for this Runtime's observation
    # only: the answer below discloses nothing.
    st.diagnoseOf(
      x.id,
      onRouteFailed,
      "no enabled export through an enabled listener",
      "no remote route for " & consumerLabel(st.runtimeId, x.id) & ": " & $unexported &
        " provider(s) of the contract have no enabled export through an enabled listener",
    )
  if not all and candidates.len > 1:
    # [SPEC RUNTIME l.1423-1424; re-pin P4c M7, RG-11] Ready/routable first.
    var ordered: seq[RouteCandidate]
    for c in candidates:
      if c.routable:
        ordered.add(c)
    for c in candidates:
      if not c.routable:
        ordered.add(c)
    candidates = ordered
  var reqs: seq[AuthzRequest]
  for c in candidates:
    # [SPEC RUNTIME l.3067] The identifier is allocated before evaluation,
    # once per operation whatever its passes (I85).
    var id = ""
    if st.op != nil:
      id = st.op.reserved.getOrDefault(c.providerId)
    if id.len == 0:
      id = st.newRouteId(x.id.isAdmissionConsumer)
      if st.op != nil:
        st.op.reserved[c.providerId] = id
    reqs.add(
      AuthzRequest(
        action: aaRoute,
        operation: op,
        consumer: x.id,
        target: c.providerId,
        provider: c.providerId,
        route: id,
        module: c.module,
        contract: contract,
        access: access,
      )
    )
  let answers = st.decide(reqs).valueOr:
    return
  var
    allowed: seq[(RouteCandidate, AuthzRequest, AuthzAnswer)]
    omitted = false
    made: seq[(Route, AuthzAnswer)]
    continuations: seq[LogosNSRuntimeControlRouteContinuation]
    facadeTargets: seq[FacadeEstablishTarget]
  for i, c in candidates:
    let answer = st.withinContract(c, reqs[i], answers[i], req.access, root)
    if answer.allows:
      allowed.add((c, reqs[i], answer))
      if not all:
        # [M7] The first allowed candidate.
        break
    else:
      omitted = true
  if allowed.len == 0:
    var discoverable = candidates.len == 0
    if discoverable and not all:
      let d = st.decide([discover]).valueOr:
        return
      discoverable = d[0].allows
    if not discoverable:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
  if remote:
    for (c, rq, ans) in allowed:
      if c.kind != rcInst or not c.inst.routable:
        continue
      let y = c.inst
      let sel = selectContract(y.realization.contracts, root, st.ctx)
      let l =
        if isOpen:
          st.remote.listener(openAdm.exportListener)
        else:
          st.remote.routeListener(y.providerId)
      if sel.isNone or l.isNone:
        continue
      var scope = req.access
      if ans.source == psAuthority:
        let narrowed = routeAccessOf(ans, st.requestBytes(rq), st.runtimeId)
        if narrowed.isSome:
          scope = narrowed.get
      if refusesMarked(profileOf(l.get.record.address), scope, sel.get):
        q.reply.answerError(ecInvalidParams, MarkedRemote)
        return
  st.requireReady(q)
  for (c, rq, ans) in allowed:
    if c.kind == rcFacade:
      let f = c.facade
      if not f.localStarted or f.procFailed:
        omitted = true
        continue
      if remote:
        # [RUN-0554, RUN-0560, RUN-0561] Emit continuation for exported facade.
        if st.remote.routeListener(f.providerId).isNone:
          omitted = true
          continue
        let cont = facadeContinuation(f, st.runtimeId)
        if cont.isNone:
          omitted = true
          continue
        continuations.add(cont.get)
        continue
      var routeAccess = req.access
      if ans.source == psAuthority:
        let narrowed = routeAccessOf(ans, st.requestBytes(rq), st.runtimeId)
        if narrowed.isSome:
          routeAccess = narrowed.get
      facadeTargets.add(
        FacadeEstablishTarget(
          providerId: f.providerId,
          configGen: f.configGen,
          module: f.module,
          targetRuntime: f.target.runtimeInstanceId,
          targetAddress: f.target.address,
          targetProvider: facadeRemoteProvider(f),
          mayForget: st.mayForget(f, x.id),
          targetModule: f.target.module,
          primaryContract: f.primaryContract,
          implements: f.implements,
          extends: f.extends,
          narrowedAccess: routeAccess,
        )
      )
      continue
    let y = c.inst
    let sel =
      if y.routable:
        selectContract(y.realization.contracts, root, st.ctx)
      else:
        Opt.none(SelectedContract)
    if sel.isNone:
      omitted = true
      continue
    var answer: seq[byte]
    if y.realization.contracts.isEarlier(root):
      let input = earlierInput(y.realization.contracts, root).valueOr:
        st.diagnoseOf(
          x.id,
          onRouteFailed,
          "the provider's earlier contract is not usable",
          "no route to " & y.providerId & " was made: " & error,
        )
        omitted = true
        continue
      answer = input.schema
    checkAccessRoots(req.access, sel.get).isOkOr:
      q.reply.answerError(ecInvalidParams, error)
      return
    let ends = RouteEnds(
      consumerModule: x.record.module,
      providerModule: y.record.module,
      consumerHosted: x.hosted,
      providerHosted: y.hosted,
    )
    let mode =
      if remote:
        rmRemoteTransport
      else:
        selectMode(st.cfg.routing, ends)
    var listener: seq[byte]
    if isOpen:
      if not st.remote.usableExport(openAdm.exportListener, y.providerId):
        omitted = true
        continue
      listener = openAdm.exportListener
    elif remote:
      let l = st.remote.routeListener(y.providerId)
      if l.isNone:
        omitted = true
        continue
      listener = l.get.key
    if not remote and sel.get.sensitive.len > 0 and not st.erases(mode):
      q.reply.answerError(ecModule, MarkedUnsupported)
      return
    var routeAccess = req.access
    if ans.source == psAuthority:
      let narrowed = routeAccessOf(ans, st.requestBytes(rq), st.runtimeId)
      if narrowed.isSome:
        routeAccess = narrowed.get
    let conflict = (if remote: Opt.none(string) else: hostedConflict(mode, ends))
    if conflict.isSome:
      st.diagnose("no route to " & y.providerId & " was made: " & conflict.get)
      if all:
        omitted = true
        continue
      q.reply.answerError(ecNotReady, conflict.get)
      return
    var endpoint = Opt.none(uint64)
    if mode in {rmLocalTransport, rmRemoteTransport}:
      let ep = st.servedEndpoint(y)
      if ep.isErr:
        st.diagnoseOf(
          x.id,
          onRouteFailed,
          "the provider's endpoint cannot be served",
          "no transported route to " & y.providerId & " was made: " & ep.error,
        )
        if all:
          omitted = true
          continue
        q.reply.answerError(ecModule, "the provider's endpoint cannot be served")
        return
      endpoint = Opt.some(ep.get.id)
    made.add(
      (
        Route(
          id: rq.route,
          consumer: x.id,
          provider: y.providerId,
          providerInstance: y.id,
          selected: sel.get,
          access: routeAccess,
          state: rtReady,
          mode: mode,
          consumerAttempt: x.current,
          endpoint: endpoint,
          answer: answer,
          listener: listener,
          openAdmissionToken: (if isOpen: openAdm.token else: ""),
        ),
        ans,
      )
    )
  if made.len == 0 and continuations.len == 0 and facadeTargets.len == 0:
    q.reply.answerError(ecNotReady, "no selected provider is ready")
    return
  if isOpen:
    # [SPEC RUNTIME §9.3.9.2 l.2990; TRANSPORT §8.6; IMPL] After the decision
    # and readiness, whose failures come first (l.1935).
    var live = 0
    for r in st.routes.values:
      if not r.isTerminal and r.openAdmissionToken == openAdm.token:
        inc live
    if live + made.len > st.limits.openMaxRoutesPerAdmission:
      st.diagnoseOpen(
        onRouteFailed,
        "the admission holds its limit of live routes",
        "no route for Open Admission " & openAdm.token &
          ": it holds its limit of live routes",
      )
      q.reply.answerError(ecModule, "the admission holds its limit of live routes")
      return
  var response = LogosNSRuntimeControlEstablishRouteResponse(
    partial: all and omitted, continuations: continuations
  )
  var redacted = response
  var issueFailed = false
  for (r, ans) in made:
    st.routes[r.id] = r
    st.setValidity(r, ans)
    let rec = r.record(st.runtimeId)
    redacted.routes.add(rec)
    if r.mode == rmLocalTransport:
      let t = st.issueTicket(r)
      if t.isErr:
        st.diagnoseOf(
          x.id,
          onRouteFailed,
          "no ticket could be issued",
          "no ticket was issued for route " & r.id & ": " & t.error,
        )
        issueFailed = true
      else:
        response.routes.add(rec.live(t.get.path, t.get.ticket))
        if not x.hosted:
          st.keepMaterial(r, t.get.path, t.get.ticket)
    elif r.mode == rmRemoteTransport:
      let t = st.issueRemoteTicket(r)
      if t.isErr:
        st.diagnoseOf(
          x.id,
          onRouteFailed,
          "no ticket could be issued",
          "no ticket was issued for route " & r.id & ": " & t.error,
        )
        issueFailed = true
      else:
        response.routes.add(rec.liveRemote(t.get.address, st.runtimeId, t.get.ticket))
    else:
      response.routes.add(rec)
    st.hintRc(InvKind.Routes, recordSubject(r))
  if issueFailed:
    for (r, _) in made:
      st.endRoute(r, rtFailed, Opt.some(rfOther))
    q.reply.answerError(ecModule, "a route ticket cannot be issued")
    return
  if facadeTargets.len > 0:
    # [5-7b] Hand off consumer-attributed facade refresh & continuation
    # resolution off the Runtime thread (`invoke.nim` -> `remotesrc.resolveFacades`).
    var existingLocal: seq[string]
    for r in st.routes.values:
      if not r.dropped and r.consumer == x.id:
        existingLocal.add(r.id)
    q.reply.answer(
      Reply(
        facadeEstablish: FacadeEstablishWork(
          active: true,
          consumer: x.id,
          attempt: q.attempt,
          contract: root,
          all: all,
          omitted: omitted,
          requestKey: req.request_key,
          reqBytes: q.rc.request,
          maxHops: st.maxContinuationHops,
          freshnessMs: st.facadeFreshnessMs,
          localRoutes: response.routes,
          localRedacted: redacted.routes,
          existingLocalRoutes: existingLocal,
          targets: facadeTargets,
        )
      )
    )
    return
  let bytes = encode(response).valueOr:
    q.reply.answerError(ecModule, "the response cannot be encoded")
    return
  let kept = encode(redacted).valueOr:
    q.reply.answerError(ecModule, "the response cannot be encoded")
    return
  st.retainAnswer(x.id, req.request_key, op, q.rc.request, kept)
  q.reply.answer(Reply(bytes: bytes))

# Route re-authorization (CA l.895-899, l.931-944; S8b-2 interim, TF-33) ----------------

proc reauthRequest(r: Route): AuthzRequest =
  ## The `renew-route` decision for the route as it is bound: its id, provider
  ## and access (CA l.277-286).
  AuthzRequest(
    action: aaRoute,
    operation: "renew_route",
    consumer: r.consumer,
    target: r.provider,
    provider: r.provider,
    route: r.id,
    module: r.selected.module,
    contract: @(r.selected.root),
    access: accessBytes(r.access),
  )

proc releaseReauthWaiters(st: State, r: Route) =
  ## The operations parked on `r` run again and look at it afresh.
  var waiting: seq[OpCtx]
  if st.reauthWaiters.pop(r.id, waiting):
    for op in waiting:
      st.rerun(op)

proc shorten(st: State, r: Route, a: AuthzAnswer) =
  ## [S8b-2 interim] A re-authorization never extends `expires_at`; an
  ## earlier `valid_until` shortens it.
  if a.validUntil.isNone or (r.expiresAt.isSome and r.expiresAt.get <= a.validUntil.get):
    return
  r.expiresAt = a.validUntil
  let (wall, mono) = (st.wallNow, st.monoNow)
  let d = monoEnd(a.validUntil.get, wall, mono)
  if r.monoDeadline.isNone or d < r.monoDeadline.get:
    r.monoDeadline = Opt.some(d)
  st.timed.incl(r.id)

proc pumpReauth(st: State) {.gcsafe.}
proc pumpOpenReauth(st: State) {.gcsafe.}

proc reauthSlots(st: State, r: Route): var int =
  ## The count `r`'s re-authorization is in: an admission's routes have their
  ## own (`openReauthBusy`).
  if r.openAdmissionToken.len > 0:
    result = st.openReauthBusy
  else:
    result = st.reauthBusy

proc reauthorized(st: State, r: Route, attempt: int, a: AuthzAnswer) =
  ## [SPEC CA l.937-941; CAP-0189, CAP-0433; S8b-2 interim] An allow covering
  ## the bound access makes the route usable again with the new decision; a
  ## deny, or an allow narrower than the bound scope, revokes it with
  ## `authority-denied` (l.940; re-pin P4c M9); an evaluation failure leaves
  ## it `ready` and unusable (l.941; CAP-0174). TL-04: the outcome decides,
  ## never a code.
  dec st.reauthSlots(r)
  if r.reauthTry == attempt and r.reauth == raPending and not r.isTerminal:
    if a.allows:
      let (decision, expires) = (r.decisionId, r.expiresAt)
      r.decisionId = a.decisionId
      r.grants = a.grants
      st.shorten(r, a)
      r.reauth = raNone
      st.routeChangedRc(r, decision, expires)
    else:
      case a.outcome
      of azAllow, azDeny:
        st.endRoute(r, rtRevoked, Opt.some(rfAuthorityDenied))
      of azEvaluationFailed, azRefused:
        r.reauth = raFailed
  st.pumpReauth()
  st.pumpOpenReauth()
  st.releaseReauthWaiters(r)

proc startReauth(st: State, r: Route) =
  inc r.reauthTry
  r.reauth = raPending
  inc st.reauthSlots(r)
  let attempt = r.reauthTry
  st.decideDetached(
    @[reauthRequest(r)],
    proc(got: seq[AuthzAnswer]) =
      st.reauthorized(r, attempt, got[0]),
    proc() =
      # [I85] Shutdown: nothing more is admitted on it.
      dec st.reauthSlots(r)
      r.reauth = raNeeded
      var waiting: seq[OpCtx]
      if st.reauthWaiters.pop(r.id, waiting):
        for op in waiting:
          shuttingDownReply(op.q)
    ,
  )

proc expireLinkSessionIfDue(st: State, l: Link): bool {.gcsafe.}
proc linkCall(st: State, q: var Request, waitedTry = -1) {.gcsafe.}
proc linkSubmit(st: State, a: AsyncRec, c: ptr AsyncCall, waitedTry = -1) {.gcsafe.}
proc dispatchLinkDrain(st: State, ls: LinkSub) {.gcsafe.}

proc setSrcRemoteUseValidity(
    st: State, r: Route, issuedAt: uint64, until: Opt[uint64]
) =
  ## [SPEC RUNTIME §9.3.8; Owner A4] Sets monotonic renewal and expiry deadlines
  ## for a materialized remote route's `remote_use_scope` decision.
  let k = (r.consumer, r.id)
  r.remoteUseIssuedAt = issuedAt
  r.remoteUseUntil = until
  r.remoteUseExpired = false
  if until.isNone:
    r.remoteUseMono = Opt.none(int64)
    r.remoteUseRenewMono = Opt.none(int64)
    st.srcTimed.excl(k)
    return
  let maxTtl =
    if until.get > issuedAt:
      until.get - issuedAt
    else:
      0'u64
  let (wall, mono) = (st.wallNow, st.monoNow)
  r.remoteUseMono = Opt.some(monoEnd(until.get, wall, mono, atMost = maxTtl))
  let remMs = (r.remoteUseMono.get - mono) div 1_000_000
  if remMs <= 0:
    r.remoteUseRenewMono = Opt.none(int64)
  else:
    let ahead = askAheadMs(remMs, st.evaluationDeadline.inMilliseconds)
    r.remoteUseRenewMono = Opt.some(mono + max(remMs - ahead, 1'i64) * 1_000_000)
  st.srcTimed.incl(k)

func srcReauthRequests(r: Route): seq[AuthzRequest] =
  ## One for each address the route depends on [G1379].
  var q = AuthzRequest(
    action: aaRemoteUse,
    operation: "connect_remote",
    consumer: r.consumer,
    target: r.remoteUseTarget,
    targetRuntime: r.remoteUseTarget,
    binding: r.remoteUseBinding,
    contract: @(r.selected.root),
    fresh: true,
  )
  result.add(q)
  if r.remoteUseControl.len > 0 and r.remoteUseControl != r.remoteUseBinding:
    q.binding = r.remoteUseControl
    result.add(q)

proc releaseSrcReauthWaiters(st: State, r: Route) =
  var waiting: seq[SrcWaiter]
  if st.srcReauthWaiters.pop((r.consumer, r.id), waiting):
    for w in waiting.mitems:
      case w.kind
      of swLinkCall:
        st.linkCall(w.req, waitedTry = w.waitedTry)
      of swLinkAsync:
        if not w.asyncRec.terminal:
          st.linkSubmit(w.asyncRec, w.asyncCall, waitedTry = w.waitedTry)
        dropCall(w.asyncCall)
      of swOp:
        st.rerun(w.op)

proc abortSrcReauthWaiters(st: State, r: Route) =
  var waiting: seq[SrcWaiter]
  if st.srcReauthWaiters.pop((r.consumer, r.id), waiting):
    for w in waiting.mitems:
      case w.kind
      of swLinkCall:
        shuttingDownReply(w.req)
        wipe(w.req.payload)
      of swLinkAsync:
        if not w.asyncRec.terminal:
          st.endCall(
            w.asyncRec, failure(ecNotReady, "the Runtime is shutting down"), okResult
          )
        dropCall(w.asyncCall)
      of swOp:
        shuttingDownReply(w.op.q)

proc revokeSrcRoute(st: State, r: Route, failure = rfAuthorityDenied) =
  ## [SPEC RUNTIME §9.3.8; CORE3B-F1/F2] Commits `rtRevoked`/`NOT_AUTHORISED`
  ## on the Runtime thread FIRST, then tells `remotesrc` to close remote TLS
  ## session legs so `evClosed` can never latch `TRANSPORT_ERROR` first.
  if r.isNil or r.isTerminal:
    return
  st.endSrcRoute(r, rtRevoked, Opt.some(failure))
  if st.shared.remoteSrc != nil and st.shared.remoteSrcHooks.revokeRoute != nil:
    st.shared.remoteSrcHooks.revokeRoute(st.shared.remoteSrc, r.consumer, r.id)

proc resumeSrcLinkDrains(st: State, r: Route) =
  ## Resumes direct transported event drains held during `remote_use_scope`
  ## re-evaluation once a fresh allow arrives.
  for l in st.links.values:
    if l.remoteSrc and not l.hosted and l.route == r.id and l.consumer == r.consumer and
        l.routeCause.isNone:
      for ls in l.subs.values:
        if ls.active and not ls.paused and ls.queue.len > 0 and not ls.draining:
          st.dispatchLinkDrain(ls)

proc srcReauthorized(st: State, r: Route, attempt: int, a: AuthzAnswer) =
  ## [SPEC RUNTIME §9.3.8; CA l.937-941; CORE3B-F2] Settles one
  ## `remote_use_scope` re-evaluation for a materialized remote route.
  dec st.reauthBusy
  let k = (r.consumer, r.id)
  st.srcProactive.excl(k)
  if r.reauthTry == attempt and not r.isTerminal and r.reauth in {raPending, raNone}:
    if a.allows:
      r.decisionId = a.decisionId
      r.grants = a.grants
      st.setSrcRemoteUseValidity(r, a.issuedAt, a.validUntil)
      r.reauth = raNone
      r.signerEnded = false
    else:
      case a.outcome
      of azAllow, azDeny:
        st.revokeSrcRoute(r, rfAuthorityDenied)
      of azEvaluationFailed, azRefused:
        if r.signerEnded:
          st.revokeSrcRoute(r, rfAuthorityRevoked)
        elif r.remoteUseExpired or
            (r.remoteUseOver(st.wallNow, st.monoNow) and not r.remoteUseHurried):
          st.revokeSrcRoute(r, rfAuthorityExpired)
        else:
          if r.reauth == raPending:
            # [SPEC RUNTIME §9.3.8] Temporary authority unavailability before
            # `valid_until`: keep session & queued events alive; fail new ops
            # with NOT_AUTHORISED; retry on next op/event.
            r.reauth = raFailed
          if r.remoteUseMono.isSome and r.remoteUseRenewMono.isNone:
            # [IMPL; G1368] The session ends with the decision, so one failure
            # must not decide it.
            let mono = st.monoNow
            let again = askAgainNs(r.remoteUseMono.get - mono)
            if again.isSome:
              r.remoteUseRenewMono = Opt.some(mono + again.get)
  st.pumpReauth()
  st.releaseSrcReauthWaiters(r)
  if not r.isTerminal and r.reauth == raNone:
    st.resumeSrcLinkDrains(r)

proc startSrcReauth(st: State, r: Route, blockOps = true) =
  inc r.reauthTry
  if blockOps:
    r.reauth = raPending
    st.srcProactive.excl((r.consumer, r.id))
  inc st.reauthBusy
  let attempt = r.reauthTry
  var reqs = srcReauthRequests(r)
  r.remoteUseHurried = false
  if r.remoteUseMono.isSome and not r.remoteUseExpired and not r.signerEnded:
    # [IMPL; G1368] One that gets no answer must not decide the session's end
    # either: it has half of what is left, and is then asked again as a failed one
    # (`srcReauthorized`).
    let time =
      hurriedNs(r.remoteUseMono.get - st.monoNow, st.evaluationDeadline.inNanoseconds)
    if time.isSome:
      let by = getMonoTime() + initDuration(nanoseconds = time.get)
      for q in reqs.mitems:
        q.decideBy = Opt.some(by)
      r.remoteUseHurried = true
  st.decideDetached(
    reqs,
    proc(got: seq[AuthzAnswer]) =
      st.srcReauthorized(r, attempt, got.together),
    proc() =
      dec st.reauthBusy
      st.srcProactive.excl((r.consumer, r.id))
      r.reauth = raNeeded
      st.abortSrcReauthWaiters(r),
  )

proc endSrcSessions(st: State, r: Route) =
  ## [SPEC RUNTIME §9.3.8 l.2841; G1368] The provider sessions of a remote route
  ## whose decision ran out without a replacement end NOT_AUTHORISED, now and
  ## not when the authority has answered. One whose handle still connects ends
  ## when it has connected (`linkConnected`).
  var open: seq[Link]
  for l in st.links.values:
    if l.remoteSrc and l.route == r.id and l.consumer == r.consumer and
        l.state != lkClosed:
      l.sessionMonoDeadline = Opt.some(st.monoNow)
      if l.state == lkOpen:
        open.add(l)
  for l in open:
    discard st.expireLinkSessionIfDue(l)

proc srcExpireIfDue(st: State, r: Route) =
  ## What is due of the route's `remote_use_scope` decision: a new evaluation
  ## ahead of its end; at the end, that of its sessions and a last evaluation,
  ## on which the route itself depends: the one under way, unless it has less
  ## than the evaluation deadline.
  if r.isNil or r.isTerminal or not r.authority or r.remoteUseBinding.len == 0:
    return
  let k = (r.consumer, r.id)
  if r.remoteUseExpired or r.remoteUseOver(st.wallNow, st.monoNow):
    r.remoteUseRenewMono = Opt.none(int64)
    if not r.remoteUseExpired:
      r.remoteUseExpired = true
      st.endSrcSessions(r)
      if k in st.srcProactive and not r.remoteUseHurried:
        r.reauth = raPending
      elif r.reauth != raPending or r.remoteUseHurried:
        st.startSrcReauth(r, blockOps = true)
    elif r.reauth != raPending:
      st.revokeSrcRoute(r, rfAuthorityExpired)
  elif r.remoteUseRenewMono.isSome and st.monoNow >= r.remoteUseRenewMono.get:
    r.remoteUseRenewMono = Opt.none(int64)
    if r.reauth == raNone and k notin st.srcProactive:
      st.srcProactive.incl(k)
      st.startSrcReauth(r, blockOps = false)
    elif r.reauth in {raNeeded, raFailed}:
      st.startSrcReauth(r, blockOps = true)

proc srcRouteCallGate(st: State, r: Route, waitedTry: int): Opt[EngineError] =
  ## [SPEC RUNTIME §9.3.8; CORE3B-F2] Gates `linkCall` and `linkSubmit` on a
  ## materialized remote route while `remote_use_scope` is invalidated or due.
  if not r.authority or r.remoteUseBinding.len == 0 or r.isTerminal:
    return Opt.none(EngineError)
  st.srcExpireIfDue(r)
  if r.isTerminal:
    return Opt.some(engineError(r.endCode, "the route is " & $r.state))
  if r.reauth == raNone:
    return Opt.none(EngineError)
  if r.reauth == raFailed and waitedTry == r.reauthTry:
    return Opt.some(notAuthorised())
  if r.reauth in {raNeeded, raFailed, raQueued}:
    st.startSrcReauth(r, blockOps = true)
  if r.isTerminal:
    return Opt.some(engineError(r.endCode, "the route is " & $r.state))
  case r.reauth
  of raNone:
    Opt.none(EngineError)
  of raPending:
    Opt.some(Parked)
  else:
    Opt.some(notAuthorised())

proc srcRouteOpAuthorized(st: State, r: Route): Opt[EngineError] =
  ## [SPEC RUNTIME §9.3.8; CORE3B-F2] Gates `OpCtx`-backed requests
  ## (`linkSubscribe`, `hostedAdmit` call/subscribe/event-delivery) on a
  ## materialized remote route.
  if not r.authority or r.remoteUseBinding.len == 0 or r.isTerminal:
    return Opt.none(EngineError)
  st.srcExpireIfDue(r)
  if r.isTerminal:
    return Opt.some(engineError(r.endCode, "the route is " & $r.state))
  if r.reauth == raNone:
    return Opt.none(EngineError)
  let op = st.op
  let wk = "src:" & r.consumer & "\x1F" & r.id
  if op.isNil or op.passes >= MaxPasses or
      (r.reauth == raFailed and op.waited.getOrDefault(wk, -1) == r.reauthTry):
    return Opt.some(notAuthorised())
  if r.reauth in {raNeeded, raFailed, raQueued}:
    st.startSrcReauth(r, blockOps = true)
  if r.isTerminal:
    return Opt.some(engineError(r.endCode, "the route is " & $r.state))
  case r.reauth
  of raNone:
    Opt.none(EngineError)
  of raPending:
    op.waited[wk] = r.reauthTry
    st.srcReauthWaiters.mgetOrPut((r.consumer, r.id), @[]).add(
      SrcWaiter(kind: swOp, waitedTry: r.reauthTry, op: op)
    )
    Opt.some(Parked)
  else:
    Opt.some(notAuthorised())

template requireSrcRouteOp(st: State, q: Request, r: Route) =
  let srcRefused = st.srcRouteOpAuthorized(r)
  if srcRefused.isSome:
    q.answerFailure(srcRefused.get)
    return

proc srcRouteBlocksEvent(st: State, r: Route): bool =
  ## [SPEC RUNTIME §9.3.8; CORE3B-F2] True while a materialized remote route
  ## may not deliver queued events (`reauth` pending/needed/failed or revoked).
  ## Triggers re-evaluation on arrival when `raNeeded`/`raFailed`/`raQueued`.
  if r.isNil or not r.authority or r.remoteUseBinding.len == 0:
    return false
  if r.isTerminal:
    return true
  st.srcExpireIfDue(r)
  if r.isTerminal:
    return true
  if r.reauth == raNone:
    return false
  if r.reauth in {raNeeded, raFailed, raQueued}:
    st.startSrcReauth(r, blockOps = true)
  r.isTerminal or r.reauth != raNone

proc pumpReauth(st: State) =
  while st.reauthBusy < ReauthBatch and st.reauthQueue.len > 0:
    let r = st.routes.getOrDefault(st.reauthQueue.popFirst())
    if r != nil and r.reauth == raQueued and not r.isTerminal:
      st.startReauth(r)
  while st.reauthBusy < ReauthBatch and st.srcReauthQueue.len > 0:
    let k = st.srcReauthQueue.popFirst()
    let r = st.srcRoutes.getOrDefault(k)
    if r != nil and r.reauth == raQueued and not r.isTerminal:
      st.startSrcReauth(r, blockOps = true)

proc remoteAuthorityChanged(st: State) =
  ## [G574] The `connect_remote` bindings depend on the authority as routes do;
  ## `remotesrc` evaluates them again.
  if st.shared.remoteSrc != nil and st.shared.remoteSrcHooks.authorityChanged != nil:
    st.srcAuthSeq = st.shared.remoteSrcHooks.authorityChanged(st.shared.remoteSrc)

proc queueSrcReauth(st: State, k: (string, string), r: Route) =
  if k in st.srcProactive:
    r.reauth = raPending
  elif r.reauth notin {raQueued, raPending}:
    r.reauth = raQueued
    st.srcReauthQueue.addLast(k)

proc reauthRoutes(st: State, grant: string) =
  ## [SPEC CA l.931-944; CAP-0188, CAP-0359; S8b-2 interim (TF-33)] After a
  ## `policy_changed` (`grant` empty) or the revocation or expiry of a grant
  ## its decision used, every dependent ready route is re-authorized at once,
  ## eagerly, a bounded number at a time; meanwhile it is unusable and the
  ## operations on it park (CAP-0174). One being evaluated already gives a
  ## stale result, evaluated again (CAP-0343). [IMPL; G1359] The routes of Open
  ## Admission wait in a queue of their own, behind the admissions.
  var theirs: seq[Route]
  for r in st.routes.values:
    if r.authority and not r.isTerminal and r.reauth notin {raQueued, raPending} and
        (grant.len == 0 or grant in r.grants):
      r.reauth = raQueued
      if r.openAdmissionToken.len > 0:
        theirs.add(r)
      else:
        st.reauthQueue.addLast(r.id)
  for k, r in st.srcRoutes:
    if r.authority and r.remoteUseBinding.len > 0 and not r.isTerminal and
        (grant.len == 0 or grant in r.grants):
      st.queueSrcReauth(k, r)
  if grant.len == 0:
    st.reauthOpenAdmissions()
  for r in theirs:
    st.openReauthQueue.addLast((r.openAdmissionToken, r.id))
  st.pumpReauth()
  st.pumpOpenReauth()
  st.remoteAuthorityChanged()

proc invalidateRoutes(st: State) =
  ## [SPEC CA l.895-899; CAP-0173, CAP-0174] Binding loss: every route the
  ## authority decided is unusable until it is re-authorized, at its next use
  ## under a new binding; nothing is evaluated now.
  ## [SPEC CA §8 l.935] Withdraw every Open Admission established under the lost
  ## authority binding generation (`authority-revoked`).
  st.reauthQueue.clear()
  st.openReauthQueue.clear()
  st.srcReauthQueue.clear()
  st.srcProactive.clear()
  var goneAdms: seq[OpenAdmission]
  for adm in st.openAdmissions.values:
    if not adm.closed:
      goneAdms.add(adm)
  for adm in goneAdms:
    st.withdrawOpenAdmission(adm, rfAuthorityRevoked)
  for r in st.routes.values:
    if r.authority and not r.isTerminal:
      r.reauth = raNeeded
  for r in st.srcRoutes.values:
    if r.authority and r.remoteUseBinding.len > 0 and not r.isTerminal:
      r.reauth = raNeeded
  st.remoteAuthorityChanged()

proc routeAuthorized(st: State, r: Route): Opt[EngineError] =
  ## [SPEC CA l.895-899, l.931-936; CAP-0173, CAP-0174, CAP-0188] None when
  ## `r` may carry a protected operation. A route waiting for its
  ## re-authorization parks the operation (`Parked`) until it answers; one
  ## that needs it, or whose last one failed, is re-authorized now. An
  ## operation that already waited for the re-authorization that failed, or
  ## has no passes left, is NOT_AUTHORISED. [IMPL; G1359] A route of an Open Admission
  ## that is still queued is re-authorized now as well, once its admission had
  ## its turn: `openMaxReevals` bounds the admissions, and what bounds the
  ## evaluations of routes that are asked for is `openEvalWorkers`.
  if r.openAdmissionToken.len > 0 and not r.isTerminal:
    let adm = st.openAdmissions.getOrDefault(r.openAdmissionToken)
    let admRefused = st.openAdmissionAuthorized(adm)
    if admRefused.isSome:
      return admRefused
  if not r.authority or r.isTerminal or r.reauth == raNone:
    return Opt.none(EngineError)
  let op = st.op
  if op.isNil or op.passes >= MaxPasses or
      (r.reauth == raFailed and op.waited.getOrDefault(r.id, -1) == r.reauthTry):
    return Opt.some(notAuthorised())
  if r.reauth in {raNeeded, raFailed, raQueued}:
    st.startReauth(r)
  if r.isTerminal:
    return Opt.some(notAuthorised())
  case r.reauth
  of raNone:
    Opt.none(EngineError)
  of raPending:
    op.waited[r.id] = r.reauthTry
    st.reauthWaiters.mgetOrPut(r.id, @[]).add(op)
    Opt.some(Parked)
  else:
    Opt.some(notAuthorised())

template requireRoute(st: State, q: Request, r: Route) =
  let refused = st.routeAuthorized(r)
  if refused.isSome:
    q.answerFailure(refused.get)
    return

proc renew(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME §9.3 l.3089-3097, l.3331-3344] A new authority check for
  ## an existing ready route. An allow replaces the decision and, from the
  ## Capability Authority, `expires_at`, and makes a route waiting for its
  ## re-authorization usable again; a deny makes the route unusable [G170
  ## interim (TF-17)], and so does a narrowed allow, both with
  ## `authority-denied` [SPEC CA l.940; re-pin P4c M9; G170, I85]; an
  ## explicit withdrawal stays `authority-revoked` (RUNTIME l.2429).
  ## [S8b-2 interim] An evaluation failure is what it
  ## is for the Runtime's own re-authorization: the route stays `ready` and
  ## unusable until a later decision allows it.
  const op = "renew_route"
  let req = q.rc.renew
  let isOpen = x.id.isAdmissionConsumer
  var openAdm: OpenAdmission = nil
  if isOpen:
    openAdm = st.openAdmissions.getOrDefault(q.attempt)
    if openAdm.isNil or openAdm.closed:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
    st.expireOpenAdmissionIfDue(openAdm)
    if openAdm.closed:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
    let admRefused = st.openAdmissionAuthorized(openAdm)
    if admRefused.isSome:
      q.answerFailure(admRefused.get)
      return
  st.require(
    q,
    AuthzRequest(
      action: aaRuntimeControl,
      operation: op,
      consumer: x.id,
      target: req.route,
      route: req.route,
    ),
  )
  # [SPEC RUNTIME l.1826-1833; re-pin P4 R4, R7] The same request replayed,
  # behind readiness (a dropped route's replay keeps working, l.3074); then
  # the route's ownership (step 4), a key reused with other fields (row 2),
  # a closed or failed route (row 5), the decision, and readiness (step 7).
  let replayed = st.keys.replay(x.id, req.request_key, op, q.rc.request)
  if replayed.isOk and replayed.get.isSome:
    st.requireReady(q)
    q.reply.answer(Reply(bytes: replayed.get.get))
    return
  let r = st.route(req.route)
  if r.isNil or r.consumer != x.id or (isOpen and r.openAdmissionToken != openAdm.token):
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if isOpen:
    let pInst = st.instances.getOrDefault(openAdm.providerInstance)
    if pInst.isNil or pInst.providerId != openAdm.provider or
        not pInst.acceptsAdmissionReference:
      st.withdrawOpenAdmission(openAdm, rfAuthorityRevoked)
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
  if replayed.isErr:
    q.reply.answerError(ecInvalidParams, replayed.error)
    return
  if r.state in {rtClosed, rtFailed}:
    # [SPEC RUNTIME l.1810, row 5] before the decision: a renewal that would
    # be denied answers NOT_READY too (reading R4)
    q.reply.answerError(ecNotReady, "the route is " & $r.state)
    return
  st.expireIfDue(r)
  if r.state == rtRevoked and r.endCode == ecNotAuthorised:
    # [SPEC RUNTIME §7.5 l.1267] A known authorization failure comes first;
    # an expired route cannot be renewed (l.3094; TL-03 interim).
    q.reply.answerError(ecNotAuthorised, "the route is " & $r.state)
    return
  let d = st.decide(
    [
      AuthzRequest(
        action: aaRoute,
        operation: op,
        consumer: x.id,
        target: r.provider,
        provider: r.provider,
        route: r.id,
        module: r.selected.module,
        contract: @(r.selected.root),
        access: accessBytes(r.access),
      )
    ]
  ).valueOr:
    return
  let ans = d[0]
  if not ans.allows:
    # [G170 interim (TF-17)] No call is served under a decision a later check
    # withdrew (CA l.931-936); a terminal route keeps its first end. TL-04:
    # the outcome, never its code, picks the failure; a narrowed allow is
    # `authority-denied` as a deny is (CA l.940; re-pin P4c M9).
    case ans.outcome
    of azAllow, azDeny:
      st.endRoute(r, rtRevoked, Opt.some(rfAuthorityDenied))
    of azEvaluationFailed, azRefused:
      if r.authority and not r.isTerminal:
        inc r.reauthTry
        r.reauth = raFailed
        st.releaseReauthWaiters(r)
      elif not r.authority:
        st.endRoute(r, rtRevoked, Opt.some(rfAuthorityEvaluationFailed))
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if r.mode == rmRemoteTransport:
    # [SPEC RUNTIME l.2939; G171 row 3; G414] After the decision, before
    # readiness and any ticket.
    let l = st.remote.listener(r.listener)
    if l.isSome and refusesMarked(profileOf(l.get.record.address), r.access, r.selected):
      q.reply.answerError(ecInvalidParams, MarkedRemote)
      return
  # [SPEC RUNTIME §9.3.16] For same-Runtime in-place renewal, evaluate active
  # event subscriptions BEFORE committing/issuing tickets so `st.decide` can
  # park cleanly without mutating state twice; any newly-disallowed
  # subscription is terminated immediately with NOT_AUTHORISED while still-
  # allowed subscriptions continue uninterrupted.
  var activeEvents: seq[string]
  var subAns: seq[AuthzAnswer]
  if r.mode in {rmDirect, rmLocalTransport}:
    var seenEvents: HashSet[string]
    for p in r.subs:
      let sub = subOf(p)
      if sub != nil:
        let evName = $sub.event
        if evName notin seenEvents:
          seenEvents.incl(evName)
          activeEvents.add(evName)
    for conn in r.sessions:
      let s = st.sv.session(conn)
      if s != nil and s.materialized and not s.ended and not s.draining:
        for evName in s.subs.values:
          if evName notin seenEvents:
            seenEvents.incl(evName)
            activeEvents.add(evName)
    if activeEvents.len > 0:
      var subReqs: seq[AuthzRequest]
      for evName in activeEvents:
        let decl = r.selected.eventRoot(evName)
        let declBytes =
          if decl.isSome:
            @(decl.get)
          else:
            newSeq[byte]()
        subReqs.add(
          AuthzRequest(
            action: aaSubscribeEvent,
            operation: evName,
            consumer: r.consumer,
            target: r.provider,
            provider: r.provider,
            route: r.id,
            module: r.selected.module,
            contract: @(r.selected.root),
            declaration: declBytes,
            fresh: true,
          )
        )
      subAns = st.decide(subReqs).valueOr:
        return
  st.requireReady(q)
  if r.isTerminal:
    # [SPEC RUNTIME l.3342-3343] Revoked: by its cause (§7.5).
    q.reply.answerError(
      (if r.state == rtRevoked: r.endCode else: ecNotReady), "the route is " & $r.state
    )
    return
  let (decision, expires) = (r.decisionId, r.expiresAt)
  st.setValidity(r, ans)
  st.routeChangedRc(r, decision, expires)
  if r.reauth != raNone:
    inc r.reauthTry # a re-authorization still out no longer applies
    r.reauth = raNone
    st.releaseReauthWaiters(r)
  if r.mode in {rmDirect, rmLocalTransport}:
    # [SPEC RUNTIME §9.3.16 l.3586-3590] Apply renewed authorization in place to
    # live `materialize_route` handles and their provider sessions whose
    # currently bound authorization is still valid, without replacing either.
    # Sessions established independently of `materialize_route` keep their
    # predecessor bound (e.g. P-11c).
    if r.mode == rmLocalTransport:
      let mono = st.monoNow
      for conn in r.sessions:
        let s = st.sv.session(conn)
        if s != nil and s.materialized and not s.ended and not s.draining and
            (s.endsAt.isNone or mono < s.endsAt.get):
          s.endsAt = r.monoDeadline
    # Immediately enforce narrowed event authority on active subscriptions.
    var disallowed: HashSet[string]
    for i, evName in activeEvents:
      if not r.allowsSubscribe(evName) or (i < subAns.len and not subAns[i].allows):
        disallowed.incl(evName)
    if disallowed.len > 0:
      var dropDirect: seq[ptr SubState]
      for p in r.subs:
        let sub = subOf(p)
        if sub != nil and $sub.event in disallowed:
          dropDirect.add(sub)
      for sub in dropDirect:
        st.endDirect(r, sub, ecNotAuthorised)
      for conn in r.sessions:
        let s = st.sv.session(conn)
        if s != nil and s.materialized and not s.ended and not s.draining:
          for evName in disallowed:
            st.endServed(s, evName)
  let rec = r.record(st.runtimeId)
  var answer = rec
  if r.mode == rmLocalTransport:
    # [SPEC RUNTIME l.3341; plan §2.4] A fresh ticket; the earlier unused one
    # expires on its own [IMPL].
    let t = st.issueTicket(r).valueOr:
      st.diagnoseOf(
        x.id,
        onRouteFailed,
        "no ticket could be issued",
        "no ticket was issued for route " & r.id & ": " & error,
      )
      q.reply.answerError(ecModule, "a route ticket cannot be issued")
      return
    answer = rec.live(t.path, t.ticket)
    if not x.hosted:
      # [plan §2.8; RUN-0174] A hosted consumer's host retains it.
      st.keepMaterial(r, t.path, t.ticket)
  elif r.mode == rmRemoteTransport:
    # [SPEC RUNTIME l.3337-3340; G414] A fresh ticket and descriptor; a session
    # established before keeps its own decision and expiry (its binding).
    if isOpen:
      # [SPEC TRANSPORT §8.6; IMPL] One unused ticket per route. An earlier one
      # is bound to the decision this renewal replaced, so it opens nothing.
      let route = r.id
      discard st.tickets.revoke(
        proc(b: RouteBinding): bool =
          b.route == route and b.leg.len == 0
      )
    let t = st.issueRemoteTicket(r).valueOr:
      st.diagnoseOf(
        x.id,
        onRouteFailed,
        "no ticket could be issued",
        "no ticket was issued for route " & r.id & ": " & error,
      )
      q.reply.answerError(ecModule, "a route ticket cannot be issued")
      return
    answer = rec.liveRemote(t.address, st.runtimeId, t.ticket)
  let bytes = encode(LogosNSRuntimeControlRenewRouteResponse(route: answer)).valueOr:
    q.reply.answerError(ecModule, "the response cannot be encoded")
    return
  let kept = encode(LogosNSRuntimeControlRenewRouteResponse(route: rec)).valueOr:
    q.reply.answerError(ecModule, "the response cannot be encoded")
    return
  st.retainAnswer(x.id, req.request_key, op, q.rc.request, kept)
  q.reply.answer(Reply(bytes: bytes))

proc closeRoute(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME §9.3 l.3346-3354] One decision for the method on that
  ## route decides for its own consumer and for any other.
  let req = q.rc.close
  st.require(
    q,
    AuthzRequest(
      action: aaRuntimeControl,
      operation: "close_route",
      consumer: x.id,
      target: req.route,
      route: req.route,
    ),
  )
  let r = st.route(req.route)
  if r.isNil:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if x.id.isAdmissionConsumer and r.openAdmissionToken != q.attempt:
    # [SPEC RUNTIME §9.3.9.3] close_route under Open Admission applies ONLY to
    # routes established under that admission.
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  st.requireReady(q)
  # [G170 interim (TF-17)] A terminal route keeps its state and is reported as
  # it is.
  st.endRoute(r, rtClosed, Opt.none(RouteFailureCode))
  q.reply.answerEncoded(
    encode(
      LogosNSRuntimeControlCloseRouteResponse(route: r.id, state: routeState(r.state))
    )
  )

# Observation (step 7; DECISIONS I86) ----------------------------------------------

proc realizationStatus(x: Inst): RealizationStatus =
  ## [SPEC RUNTIME l.3395-3399] `current` while the Runtime owns a realization
  ## for the instance, one retained for cleanup within its deadline included;
  ## `unknown` while a Loader bind is unresolved (static bindings resolve
  ## inside the accepting step) or a bind, `_MODULE_init` or cleanup has
  ## outlived its deadline (G180); `absent` otherwise, after a restart too.
  if x.prevHost:
    # [G275; SPEC RUNTIME l.3398] A host of the previous run may hold it.
    return rsUnknown
  let a = x.attempt
  if a != nil and a.phase == apRealize:
    # [plan §2.6] A `realize` not yet answered: whether a realization exists
    # is not known until it is.
    return rsUnknown
  if x.realization != nil and x.realization.unresolved:
    # [SPEC RUNTIME l.3398] cleanup ownership kept, its outcome unknown
    return rsUnknown
  if a != nil and a.phase in {apBind, apInit}:
    if a.phase == apBind or a.expired:
      return rsUnknown
    return rsCurrent
  if x.realization != nil or x.teardown != 0 or
      (a != nil and a.phase in {apReadyPending, apCleanup}):
    if x.overran:
      return rsUnknown
    return rsCurrent
  rsAbsent

proc followRealizations(st: State) =
  ## [IMPL-DECISION G227 (TL-08)] After every step on the Runtime thread: an
  ## instance whose realization status moved without a commit of its own in
  ## that step is committed (its revision advances, it is written and
  ## exposed), so the change is observable (RUNTIME l.3368, l.3373). A guarded
  ## request prepared before it then carries a stale revision (l.1728,
  ## l.1819).
  for x in st.instances.values:
    let now = x.realizationStatus
    if x.id in st.stepCommitted:
      x.realized = now
    elif now != x.realized:
      x.realized = now
      st.commit(x)
  st.stepCommitted.clear()

func rcRealization(
    s: RealizationStatus
): LogosNSRuntimeControlGetExecutionSummaryResponseRealizationChoice =
  LogosNSRuntimeControlGetExecutionSummaryResponseRealizationChoice(
    kind:
      case s
      of rsAbsent:
        LogosNSRuntimeControlGetExecutionSummaryResponseRealizationChoiceKind.Absent
      of rsCurrent:
        LogosNSRuntimeControlGetExecutionSummaryResponseRealizationChoiceKind.Current
      of rsUnknown:
        LogosNSRuntimeControlGetExecutionSummaryResponseRealizationChoiceKind.Unknown
  )

proc admits(st: State, a: AuthzAnswer, operation: string, s: Subject): bool {.gcsafe.} =
  ## [G161 extension, G226 interim (TF-09, TF-34)] Whether the allow of an
  ## observation without a subject admits the subject `s`.
  if not a.allows:
    return false
  case a.source
  of psAuthority:
    let exact =
      if a.request.action == aaObserveEvent:
        eventScope(a.request.operation, s, st.runtimeId)
      else:
        methodScope(operation, s, st.runtimeId)
    a.admitsScope(exact, st.runtimeId)
  of psInternal:
    st.authorizer.permits(subjectRequest(a.request, s))
  of psBootstrap, psRecovery:
    true
  of psBoundary:
    false

func providerOf(st: State, provider: string): LogosNSRuntimeModuleProviderAddress =
  LogosNSRuntimeModuleProviderAddress(
    provider: provider, runtime_instance_id: Opt.some(st.runtimeId)
  )

proc moduleRecord(
    st: State, y: Inst, toPeer: bool
): (LogosNSRuntimeControlModuleRecord, Subject) =
  ## [SPEC RUNTIME l.3358, l.3264-3271; RUN-0627] A local instance's record:
  ## its state, execution and failure from one committed view; `provider`
  ## when it has a provider record (keyed by it); never `remote`. `toPeer`: another
  ## Runtime reads it [G1464].
  let v = y.exposed
  var r = LogosNSRuntimeControlModuleRecord(
    module: v.module,
    instance: Opt.some(v.instance),
    execution: Opt.some(rcExecution(v)),
    state: rcState(v.state),
    mode: LogosNSRuntimeControlMode(kind: LogosNSRuntimeControlModeKind.Direct),
    state_assignment: v.stateAssignment,
  )
  if y.providerId.len > 0:
    r.provider = Opt.some(st.providerOf(y.providerId))
  if v.primaryContract.isSome:
    r.primary_contract = Opt.some(schemaCommitmentOf(v.primaryContract.get))
  if v.implements.len > 0:
    var cs: seq[SchemaCommitment]
    for c in v.implements:
      cs.add(schemaCommitmentOf(c))
    r.implements = Opt.some(cs)
  if v.extends.len > 0:
    # [SPEC RUNTIME l.1966; G394 r13] From the record, as `implements`.
    var cs: seq[SchemaCommitment]
    for c in v.extends:
      cs.add(schemaCommitmentOf(c))
    r.extends = Opt.some(cs)
  if v.failure.isSome:
    r.failure = Opt.some(v.failure.get.classification)
    r.reason = disclosedReason(v.failure.get, toPeer)
  (r, instanceSubject(v.module, v.instance, y.providerId))

proc listAuthority(
    st: State, q: Request, x: Inst, operation: string
): Opt[AuthzAnswer] =
  ## The list method's own decision; none when the request was parked or
  ## answered NOT_AUTHORISED.
  let d = st.decide([st.listRequest(x, operation)]).valueOr:
    return Opt.none(AuthzAnswer)
  if not d[0].allows:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return Opt.none(AuthzAnswer)
  Opt.some(d[0])

proc listLimit(q: Request, limit: Opt[uint16]): Opt[int] =
  ## [SPEC RUNTIME l.3237-3238; RUN-0954, RUN-0955]
  if limit.isNone:
    return Opt.some(DefaultListLimit)
  let n = int(limit.get)
  if n < 1 or n > MaxListLimit:
    q.reply.answerError(ecInvalidParams, "the limit is out of range")
    return Opt.none(int)
  Opt.some(n)

const BadCursor = "the cursor is not valid"
  ## [SPEC RUNTIME l.3249] one message for every refused cursor

proc answerPage(
    st: State,
    q: Request,
    snap: ListSnapshot,
    first: int,
    a: AuthzAnswer,
    retained: bool,
) =
  ## [SPEC RUNTIME l.3237-3260] One page of `snap` under the current decision
  ## `a`. A first page that continues retains its snapshot, or fails
  ## MODULE_ERROR rather than return a page without a continuation.
  let operation = $snap.kind
  let p = snap.page(
    first,
    st.limits.listResponseBytes,
    proc(s: Subject): bool =
      st.admits(a, operation, s),
  ).valueOr:
    if retained:
      st.snapshots.drop(snap)
    q.reply.answerError(ecModule, "a visible record does not fit in a response")
    return
  var next = Opt.none(string)
  if p.next.isSome:
    if not retained:
      st.snapshots.retain(snap, getMonoTime()).isOkOr:
        q.reply.answerError(ecModule, "the list snapshot cannot be retained: " & error)
        return
    next = Opt.some(st.snapshots.issue(snap, p.next.get))
  case snap.kind
  of lkModules:
    var r = LogosNSRuntimeControlListModulesResponse(next_cursor: next)
    for i in p.picked:
      r.modules.add(snap.modules[i])
    q.reply.answerEncoded(encode(r))
  of lkRoutes:
    var r = LogosNSRuntimeControlListRoutesResponse(next_cursor: next)
    for i in p.picked:
      r.routes.add(snap.routes[i])
    q.reply.answerEncoded(encode(r))
  of lkListeners:
    var r = LogosNSRuntimeControlListRemoteListenersResponse(next_cursor: next)
    for i in p.picked:
      r.listeners.add(snap.listeners[i])
    q.reply.answerEncoded(encode(r))
  of lkExports:
    var r = LogosNSRuntimeControlListProviderExportsResponse(next_cursor: next)
    for i in p.picked:
      r.exports.add(snap.exports[i])
    q.reply.answerEncoded(encode(r))

proc continueList(
    st: State,
    q: Request,
    x: Inst,
    kind: ListKind,
    filters: string,
    limit: int,
    cursor: string,
    a: AuthzAnswer,
) =
  ## [SPEC RUNTIME l.3244-3250] After the method's authority: the cursor
  ## (INVALID_PARAMS without detail, one message), readiness, the page.
  let found = st.snapshots.resolve(cursor, x.id, kind, filters, limit, getMonoTime())
  if found.isNone:
    q.reply.answerError(ecInvalidParams, BadCursor)
    return
  st.requireReady(q)
  let (snap, position) = found.get
  st.answerPage(q, snap, position, a, retained = true)

func optKey(v: Opt[string]): string =
  if v.isSome:
    "1" & v.get
  else:
    "0"

proc listModules(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME §9.3 l.3213-3217, l.3230-3271] Every local instance the
  ## caller may observe, instance-keyed records first, from one snapshot.
  let req = q.rc.listModules
  let a = st.listAuthority(q, x, $rmListModules).valueOr:
    return
  let limit = listLimit(q, req.limit).valueOr:
    return
  let filters = optKey(req.module) & "\x1F" & optKey(req.instance)
  if req.cursor.isSome:
    st.continueList(q, x, lkModules, filters, limit, req.cursor.get, a)
    return
  st.requireReady(q)
  var keyed: seq[(int, string, LogosNSRuntimeControlModuleRecord, Subject)]
  for y in st.instances.values:
    # [SPEC RUNTIME l.3234; RUN-0953] Both filters match; they grant nothing.
    if req.module.isSome and y.record.module != req.module.get:
      continue
    if req.instance.isSome and y.id != req.instance.get:
      continue
    if x.id.isForwarded and y.providerId.len > 0 and
        not st.remote.exportedThroughEnabled(y.providerId):
      # [IMPL; G413] by analogy with RUNTIME l.2765-2767: forwarded listing
      # keeps only providers with an enabled export through an enabled listener.
      continue
    let (r, subject) = st.moduleRecord(y, toPeer = x.id.isForwarded)
    if not st.admits(a, $rmListModules, subject):
      continue
    # [SPEC RUNTIME l.3265-3269] Instance keys before provider keys, each by
    # its identifier's bytes; every provider key names this Runtime.
    if y.providerId.len > 0:
      keyed.add((1, y.providerId, r, subject))
    else:
      keyed.add((0, y.id, r, subject))
  # [5-7b; RUN-0603, RUN-0604, RUN-0628, RUN-0992] Remote-module facades have
  # no local `instance`, so they appear only when `req.instance.isNone`,
  # export-filtered for forwarded callers, provider-keyed after instances.
  if req.instance.isNone:
    for f in st.facades.values:
      if req.module.isSome and f.module != req.module.get:
        continue
      if x.id.isForwarded and not st.remote.exportedThroughEnabled(f.providerId):
        continue
      let subject = instanceSubject(f.module, "", f.providerId)
      if not st.admits(a, $rmListModules, subject):
        continue
      let r = facadeModuleRecord(f, st.runtimeId, st.monoNow, st.facadeFreshnessMs)
      keyed.add((1, f.providerId, r, subject))
  keyed.sort(
    proc(p, o: (int, string, LogosNSRuntimeControlModuleRecord, Subject)): int =
      result = cmp(p[0], o[0])
      if result == 0:
        result = cmp(p[1], o[1])
  )
  let snap = ListSnapshot(
    consumer: x.id, attempt: q.attempt, kind: lkModules, filters: filters, limit: limit
  )
  for (_, _, r, subject) in keyed:
    let size = encode(r).get(newSeq[byte]()).len
    snap.modules.add(r)
    snap.subjects.add(subject)
    snap.sizes.add(size)
    snap.bytes += size + subject.factBytes
  st.answerPage(q, snap, 0, a, retained = false)

proc listRoutes(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME §9.3 l.3219-3223, l.3230-3271] Every route record the
  ## caller may observe, ended ones still kept included, by route id, without
  ## `invocation`.
  let req = q.rc.listRoutes
  let a = st.listAuthority(q, x, $rmListRoutes).valueOr:
    return
  let limit = listLimit(q, req.limit).valueOr:
    return
  # [IMPL; D4] The provider filter is compared after normalization: an
  # omitted Runtime id is this Runtime; another Runtime's matches nothing.
  var provider = Opt.none(string)
  var foreign = false
  if req.provider.isSome:
    let p = req.provider.get
    let runtime = p.runtime_instance_id.get(st.runtimeId)
    foreign = runtime != st.runtimeId
    provider = Opt.some(runtime & "\x1F" & p.provider)
  let filters = optKey(req.module) & "\x1F" & optKey(provider)
  if req.cursor.isSome:
    st.continueList(q, x, lkRoutes, filters, limit, req.cursor.get, a)
    return
  st.requireReady(q)
  var picked: seq[Route]
  if not foreign:
    for r in st.routes.values:
      if r.dropped:
        continue
      if req.module.isSome and r.selected.module != req.module.get:
        continue
      if req.provider.isSome and r.provider != req.provider.get.provider:
        continue
      if not st.admits(
        a,
        $rmListRoutes,
        routeSubject(r.id, r.selected.module, r.providerInstance, r.provider),
      ):
        continue
      picked.add(r)
  picked.sort(
    proc(p, o: Route): int =
      cmp(p.id, o.id)
  )
  let snap = ListSnapshot(
    consumer: x.id, attempt: q.attempt, kind: lkRoutes, filters: filters, limit: limit
  )
  for r in picked:
    let rec = r.record(st.runtimeId)
    let subject = routeSubject(r.id, r.selected.module, r.providerInstance, r.provider)
    let size = encode(rec).get(newSeq[byte]()).len
    snap.routes.add(rec)
    snap.subjects.add(subject)
    snap.sizes.add(size)
    snap.bytes += size + subject.factBytes
  st.answerPage(q, snap, 0, a, retained = false)

proc localTarget(
    st: State,
    q: Request,
    x: Inst,
    target: LogosNSRuntimeModuleInstanceAddress,
    action: AuthzAction,
    operation: string,
): Opt[Inst] =
  ## [G194 order; IMPL-DECISION G228 (TF-30 point 1)] A target instance on
  ## another Runtime is INVALID_PARAMS without detail; an unknown and a
  ## refused target are the same NOT_AUTHORISED; then readiness.
  if target.runtime_instance_id != st.runtimeId:
    q.reply.answerError(ecInvalidParams, "the target names another Runtime")
    return Opt.none(Inst)
  let id = target.module_instance_id
  let y = st.instances.getOrDefault(id)
  if y.isNil and st.authorityMode:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return Opt.none(Inst)
  let refused = st.check(
    AuthzRequest(
      action: action,
      operation: operation,
      consumer: x.id,
      target: id,
      instance: id,
      module: y.moduleOf,
    )
  )
  if refused.isSome:
    q.answerFailure(refused.get)
    return Opt.none(Inst)
  if y.isNil:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return Opt.none(Inst)
  Opt.some(y)

proc getStartReceipt(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME §9.3 get_start_receipt, l.3822-3825] Read-only observation
  ## of an exact local instance requiring current method and target
  ## authorization. Returns `intent_revision` from one committed snapshot iff
  ## the currently retained intent was established by a keyed start from the
  ## authenticated caller with the supplied key; otherwise an empty map.
  let y = st.localTarget(q, x, q.rc.startReceipt.target, aaObserve, $rmGetStartReceipt).valueOr:
    return
  st.requireReady(q)
  let v = y.exposed
  var r = LogosNSRuntimeControlGetStartReceiptResponse()
  if v.execution.intent == inRequested and v.startReceipt.isSome:
    let sr = v.startReceipt.get
    if sr.consumer == x.id and sr.key == q.rc.startReceipt.request_key:
      r.intent_revision = v.execution.intentRevision
  q.reply.answerEncoded(encode(r))

proc summary(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME §9.3 get_execution_summary, l.3378-3400] Authorized for
  ## the target on its own; state, execution and failure from one committed
  ## view; the realization as the Runtime owns it now.
  let y = st.localTarget(q, x, q.rc.summary.target, aaObserve, $rmGetExecutionSummary).valueOr:
    return
  st.requireReady(q)
  let v = y.exposed
  type
    C = LogosNSRuntimeControlExecutionSelectionImplementationChoice
    K = LogosNSRuntimeControlExecutionSelectionImplementationChoiceKind

  let implementation =
    if st.isLoader(y):
      C(kind: K.Implementation_specific)
    else:
      case y.record.strategy
      of stDirectStatic:
        C(kind: K.Direct_static)
      of stDirectDynamic:
        C(kind: K.Direct_dynamic)
      of stHostedDynamic:
        # [SPEC RUNTIME l.3388-3393; plan §2.6] with the record's placement.
        type P =
          LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicPlacementChoiceKind

        let placement =
          case y.record.placement
          of "sandbox": P.Sandbox
          of "container": P.Container
          else: P.Process
        let isSharedHost =
          (y.realization != nil and y.realization.hostGroup.isSome) or
          (y.attempt != nil and y.attempt.hostGroup.isSome)
        var hd = LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicMap(
          placement: LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicPlacementChoice(
            kind: placement
          )
        )
        if isSharedHost:
          hd.shared_host = Opt.some(true)
        C(kind: K.Hosted_dynamic, arm_Hosted_dynamic: hd)
  var sel = LogosNSRuntimeControlExecutionSelection(implementation: implementation)
  if y.packageSelection.isSome:
    # [SPEC RUNTIME l.3384-3388; RUN-0637, RUN-0994, RUN-0995; 5-8 D2]
    # Package-backed instances report both the accepted package identity and
    # retained signer once resolved from an authenticated PM handoff.
    let ps = y.packageSelection.get
    sel.package = Opt.some(
      LogosNSRuntimeControlExecutionSelectionPackageMap(
        package: ps.package, version: ps.version
      )
    )
    sel.signer = Opt.some(
      LogosNSRuntimeControlExecutionSelectionSignerMap(
        profile: ps.signerProfile, public_key: ps.signerPublicKey
      )
    )
  var r = LogosNSRuntimeControlGetExecutionSummaryResponse(
    target: LogosNSRuntimeModuleInstanceAddress(
      runtime_instance_id: st.runtimeId, module_instance_id: y.id
    ),
    state: rcState(v.state),
    execution: rcExecution(v),
    realization: rcRealization(y.realizationStatus),
    # [SPEC RUNTIME l.3384 (RUN-1184; P5 claims it); plan §2.7] The strategy the
    # Module Loader realizes the instance with; the Loader itself, realized
    # by the bootstrap mechanism, is `implementation-specific` (G57). Non-package
    # instances report no `package` or `signer` (RUN-0637, RUN-0994); no path,
    # configuration, credential or invocation descriptor (RUN-0642).
    selection: Opt.some(sel),
  )
  if v.failure.isSome:
    r.failure = Opt.some(v.failure.get.classification)
  q.reply.answerEncoded(encode(r))

func exportSubject(e: ExportEntry): Subject =
  ## [SPEC RUNTIME l.3237-3238] What an export record exposes: its provider,
  ## with the facts of the instance that owned it when it was set.
  instanceSubject(e.module, e.instance, e.provider)

proc remoteList(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME l.3225-3227, l.3230-3271; G412] `list_remote_listeners`
  ## and `list_provider_exports`: authorized like every list method, then the
  ## limit, the cursor, readiness and a page of one snapshot. Listeners are
  ## ordered by their address's deterministic-CBOR bytes, exports by those of
  ## their listener's, then the provider (every one this Runtime's). A
  ## listener is a Runtime-wide record (no subject facts); an export is judged
  ## by its provider's.
  let operation = $q.rc.m
  let a = st.listAuthority(q, x, operation).valueOr:
    return
  let listeners = q.rc.m == rmListRemoteListeners
  let (limitIn, cursor) =
    if listeners:
      (q.rc.listListeners.limit, q.rc.listListeners.cursor)
    else:
      (q.rc.listExports.limit, q.rc.listExports.cursor)
  let limit = listLimit(q, limitIn).valueOr:
    return
  let kind = (if listeners: lkListeners else: lkExports)
  # [IMPL; D4] The filters compared after normalization: the listener by its
  # address's bytes, an omitted provider Runtime as this one; another
  # Runtime's provider matches nothing.
  var listenerKey = Opt.none(seq[byte])
  var provider = Opt.none(string)
  var foreign = false
  if not listeners:
    let f = q.rc.listExports
    if f.listener.isSome:
      listenerKey = Opt.some(addressKey(f.listener.get))
    if f.provider.isSome:
      let p = f.provider.get
      let runtime = p.runtime_instance_id.get(st.runtimeId)
      foreign = runtime != st.runtimeId
      provider = Opt.some(runtime & "\x1F" & p.provider)
  let filters =
    if listeners:
      ""
    else:
      (
        if listenerKey.isSome:
          "1" & listenerKey.get.mapIt(char(it)).join
        else:
          "0"
      ) & "\x1F" & optKey(provider)
  if cursor.isSome:
    st.continueList(q, x, kind, filters, limit, cursor.get, a)
    return
  st.requireReady(q)
  let snap = ListSnapshot(
    consumer: x.id, attempt: q.attempt, kind: kind, filters: filters, limit: limit
  )
  if listeners:
    for e in st.remote.listenerOrder:
      let subject = Subject()
      if not st.admits(a, operation, subject):
        continue
      let size = encode(e.record).get(newSeq[byte]()).len
      snap.listeners.add(e.record)
      snap.subjects.add(subject)
      snap.sizes.add(size)
      snap.bytes += size + subject.factBytes
  elif not foreign:
    let f = q.rc.listExports
    for e in st.remote.exportOrder:
      if listenerKey.isSome and e.listener != listenerKey.get:
        continue
      if f.provider.isSome and e.provider != f.provider.get.provider:
        continue
      let subject = e.exportSubject
      if not st.admits(a, operation, subject):
        continue
      let size = encode(e.record).get(newSeq[byte]()).len
      snap.exports.add(e.record)
      snap.subjects.add(subject)
      snap.sizes.add(size)
      snap.bytes += size + subject.factBytes
  st.answerPage(q, snap, 0, a, retained = false)

func consumerText(st: State, x: Inst): string =
  ## [SPEC RUNTIME l.3156-3158] The consumer a change is attributed to; a
  ## forwarded one with its Runtime (G413).
  consumerLabel(st.runtimeId, x.id)

proc revokeExposed(
    st: State, key: openArray[byte], provider: string, cause: RouteFailureCode
) =
  ## [SPEC RUNTIME l.3313-3315; G414] A disabled listener (`provider` empty)
  ## or export revokes the ready remote routes that depend on it; their
  ## sessions end with them.
  var due: seq[Route]
  for r in st.routes.values:
    if r.mode == rmRemoteTransport and not r.isTerminal and r.listener == @key and
        (provider.len == 0 or r.provider == provider):
      due.add(r)
  for r in due:
    st.endRoute(r, rtRevoked, Opt.some(cause))

proc commitListener(
    st: State, r: LogosNSRuntimeControlRemoteListenerRecord, consumer: string
): seq[string] =
  ## [G412] Assigns a listener record through Runtime Control. A changed
  ## record, or a new one, is audited with its origin and hinted (RUNTIME
  ## l.3156-3158, l.3274-3276); an unchanged one keeps its origin. Disabling
  ## a listener stops new connections at it (its process ends, `RemoteWork`),
  ## and turning off its Runtime Control stops new requests on its sessions
  ## (checked at each request). [G413] Either ends its remote Runtime Control
  ## connections: marked closing here, so a call still on one is NOT_READY,
  ## and their tokens returned for the driver to close.
  let key = addressKey(r.address)
  let cur = st.remote.listener(key)
  if cur.isSome and sameListener(cur.get.record, r):
    return
  st.remote.putListener(r, roRc, consumer)
  if not (r.enabled and r.runtime_control_enabled):
    var tokensToClear: seq[string]
    for token, c in st.remoteConns:
      if c.key == key and not c.closed:
        c.closed = true
        result.add(token)
        tokensToClear.add(token)
    for token in tokensToClear:
      st.clearRemoteRcSubs(token)
    st.withdrawOpenAdmissionsForListener(key, rfListenerDisabled, rcOnly = r.enabled)
  if not r.enabled:
    st.revokeExposed(key, "", rfListenerDisabled)
  st.diagnose(
    "remote listener " & addressText(r.address) & ": " & stateText(r) & ", set by " &
      consumer & " through " & $roRc
  )
  st.hintRc(InvKind.Remote_listeners, Subject())

proc commitExport(
    st: State,
    r: LogosNSRuntimeControlProviderExportRecord,
    module, instance, consumer: string,
) =
  ## [G412, 5-7b] As `commitListener`, for an export of a local provider or
  ## remote-module facade.
  let key = addressKey(r.listener)
  let cur = st.remote.exportOf(key, r.provider.provider)
  if cur.isSome and cur.get.record.enabled == r.enabled:
    return
  st.remote.putExport(r, roRc, consumer, module, instance)
  if not r.enabled:
    st.withdrawOpenAdmissionsForExport(key, r.provider.provider, rfExportDisabled)
    st.revokeExposed(key, r.provider.provider, rfExportDisabled)
  let e = st.remote.exportOf(key, r.provider.provider).get
  st.diagnose(
    "provider export of " & r.provider.provider & " through " & addressText(r.listener) &
      ": enabled " & $r.enabled & ", set by " & consumer & " through " & $roRc
  )
  st.hintRc(InvKind.Provider_exports, e.exportSubject)

proc exportOwnerInfo(
    st: State, provider: string
): tuple[found: bool, module, instance: string] =
  for y in st.instances.values:
    if y.providerId.len > 0 and y.providerId == provider:
      return (true, y.record.module, y.id)
  let fac = st.facades.getOrDefault(provider)
  if fac != nil:
    return (true, fac.module, "")
  (false, "", "")

proc setExport(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME l.3289-3312, l.3292-3300; G412, 5-7b] `set_provider_export`.
  ## Supports both local providers and remote-module facades (for continuations).
  let req = q.rc.setExport.export
  let p = req.provider
  if p.runtime_instance_id.isSome and p.runtime_instance_id.get != st.runtimeId:
    q.reply.answerError(ecInvalidParams, "the provider names another Runtime")
    return
  let owner = st.exportOwnerInfo(p.provider)
  if not owner.found and st.authorityMode:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  st.require(
    q,
    AuthzRequest(
      action: aaRuntimeControl,
      operation: $rmSetProviderExport,
      consumer: x.id,
      target: p.provider,
      provider: p.provider,
      providerSelector: true,
      module: owner.module,
    ),
  )
  if not owner.found:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  # [SPEC RUNTIME l.1831-1832] A failure of the method's own conditions comes
  # before readiness.
  if badAddress(req.listener):
    q.reply.answerError(ecInvalidParams, "the export record is not valid")
    return
  let key = addressKey(req.listener)
  if st.remote.listener(key).isNone:
    q.reply.answerError(ecInvalidParams, "the export names no remote listener record")
    return
  st.requireReady(q)
  let cur = st.remote.exportOf(key, p.provider)
  let wasOn = cur.isSome and cur.get.record.enabled
  var w = RemoteWork(
    key: key,
    persist: true,
    provider: p.provider,
    off: (if req.enabled: {} else: {efEnabled}),
    consumer: st.consumerText(x),
  )
  if req.enabled and not wasOn:
    w.pending = true
    q.reply.answer(Reply(remote: w))
    return
  st.commitExport(req, owner.module, owner.instance, w.consumer)
  var r = req
  r.provider = st.remote.normalized(p)
  let bytes = encode(LogosNSRuntimeControlSetProviderExportResponse(`export`: r))
  if bytes.isErr:
    q.reply.answerError(ecModule, "the response cannot be encoded")
    return
  q.reply.answer(Reply(bytes: bytes.get, remote: w))

proc setListener(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME l.2769-2770, l.3289-3306; G412, G298 re-decided]
  ## `set_remote_listener`: authorized, then an address that contradicts its
  ## profile is INVALID_PARAMS without detail (l.3295-3298), then readiness.
  ## A record exists for every valid address once set, disabled or not; only
  ## enabling can fail for want of remote transport (a `quic` address, or no
  ## remote program here): MODULE_ERROR, the state unchanged (l.3293).
  ## Turning anything on is done on the call's thread before the commit (the
  ## retained disable removed, the listener process started and listening:
  ## l.3291-3292), then committed (`rqRemoteCommit`). A disable commits here
  ## first, then its process ends and the fields left off are recorded (Q4).
  st.require(
    q,
    AuthzRequest(
      action: aaRuntimeControl, operation: $rmSetRemoteListener, consumer: x.id
    ),
  )
  let want = q.rc.setListener.listener
  if badAddress(want.address):
    q.reply.answerError(ecInvalidParams, "the listener record is not valid")
    return
  st.requireReady(q)
  let key = addressKey(want.address)
  let cur = st.remote.listener(key)
  let before =
    if cur.isSome:
      cur.get.record
    else:
      defaultListener(want.address)
  let enabling = want.enabled and not before.enabled
  if enabling:
    let refusal = enableRefusal(want.address, st.remoteAvailable)
    if refusal.isSome:
      q.reply.answerError(ecModule, refusal.get)
      return
  var w = RemoteWork(key: key, persist: true, consumer: st.consumerText(x))
  if not want.enabled:
    w.off.incl(efEnabled)
  if not want.runtime_control_enabled:
    w.off.incl(efRuntimeControl)
  if enabling or (want.runtime_control_enabled and not before.runtime_control_enabled):
    w.pending = true
    w.start = enabling
    if enabling:
      let t = want.address.tlsTcp
      w.host = t.host
      w.port = uint16(t.port)
    q.reply.answer(Reply(remote: w))
    return
  w.close = st.commitListener(want, w.consumer)
  w.stop = before.enabled and not want.enabled
  let bytes = encode(LogosNSRuntimeControlSetRemoteListenerResponse(listener: want))
  if bytes.isErr:
    q.reply.answerError(ecModule, "the response cannot be encoded")
    return
  q.reply.answer(Reply(bytes: bytes.get, remote: w))

proc remoteCommit(st: State, q: Request) =
  ## [G412] Phase 3 of a remote record change that turned something on: the
  ## call's thread did its work (the retained disable removed, the listener
  ## started) under the engine's remote lock, so no other change came
  ## between. The consumer must still hold its binding and the Runtime be
  ## ready; the call's own authorization was phase 1's.
  let x = st.caller(q).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  st.requireReady(q)
  case q.rc.m
  of rmSetRemoteListener:
    let r = q.rc.setListener.listener
    discard st.commitListener(r, st.consumerText(x)) # it turns something on
    q.reply.answerEncoded(
      encode(LogosNSRuntimeControlSetRemoteListenerResponse(listener: r))
    )
  of rmSetProviderExport:
    let req = q.rc.setExport.export
    let owner = st.exportOwnerInfo(req.provider.provider)
    if not owner.found:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
    st.commitExport(req, owner.module, owner.instance, st.consumerText(x))
    var r = req
    r.provider = st.remote.normalized(req.provider)
    q.reply.answerEncoded(
      encode(LogosNSRuntimeControlSetProviderExportResponse(`export`: r))
    )
  else:
    q.reply.answerError(ecInvalidParams, "not a remote record change")

proc releaseOpenReauthWaiters(st: State, token: string) =
  var waiting: seq[OpCtx]
  if st.openReauthWaiters.pop(token, waiting):
    for op in waiting:
      st.rerun(op)

proc withdrawOpenAdmission(
    st: State, adm: OpenAdmission, cause: RouteFailureCode, closeConn = true, why = ""
) =
  ## [SPEC RUNTIME §9.3.9.2; PLAN-C4] Atomically ends an Open Admission:
  ## invalidates unredeemed tickets, revokes dependent routes with exact `cause`
  ## (`authority-expired`, `listener-disabled`, `export-disabled`, `authority-revoked`),
  ## closes dependent provider sessions, and closes the Control association.
  ## `why` says more than the cause, in the diagnostic.
  ## [SPEC RUNTIME l.2564, l.3229 (RUN-1165)] `route-timeout` is the idle time's:
  ## it ends the routes first, `failed` and not withdrawn, so that the admission
  ## that ends then has none for l.3050-3052 to give another cause.
  if adm.isNil or adm.closed:
    return
  adm.closed = true
  st.openAdmissions.del(adm.token)
  st.openAdmissionIds.excl(adm.admissionId)
  let tok = adm.token
  discard st.tickets.revoke(
    proc(b: RouteBinding): bool =
      b.openAdmissionToken == tok
  )
  # [SPEC RUNTIME l.3000, l.3420-3426, l.3441-3443] The records of its ended
  # routes stay for observation, those it ended before first; one in which a
  # call still runs joins them when that call returns (`settle`).
  for id in st.ended.forget(adm.consumer):
    st.keepEndedOpen(id)
  var depRoutes: seq[Route]
  for r in st.routes.values:
    if not r.isTerminal and r.openAdmissionToken == tok:
      depRoutes.add(r)
  let state = if cause == rfRouteTimeout: rtFailed else: rtRevoked
  for r in depRoutes:
    st.endRoute(r, state, Opt.some(cause))
  # [IMPL; G1355] Every admission is a new consumer, so the replay answers and cached
  # decisions of this one can never be used again.
  st.keys.forget(adm.consumer)
  st.cache.dropInstance(adm.consumer)
  let c = st.remoteConns.getOrDefault(tok)
  if c != nil:
    c.closed = true
  st.clearRemoteRcSubs(tok)
  if closeConn:
    st.closeRemote(@[tok])
  st.releaseOpenReauthWaiters(tok)
  let ended = $cause & (if why.len > 0: ": " & why else: "")
  st.diagnoseOpen(
    onEnded,
    ended,
    "Open Admission " & tok & " for provider " & adm.provider & " ended (" & ended & ")" &
    (
      if depRoutes.len > 0:
        ", with its routes " & depRoutes.mapIt(it.id).join(", ")
      else: ""
    ),
  )

proc withdrawOpenAdmissionsForProvider(
    st: State, provider: string, cause: RouteFailureCode
) =
  var victims: seq[OpenAdmission]
  for adm in st.openAdmissions.values:
    if not adm.closed and adm.provider == provider:
      victims.add(adm)
  for adm in victims:
    st.withdrawOpenAdmission(adm, cause)

proc withdrawOpenAdmissionsForListener(
    st: State, key: openArray[byte], cause: RouteFailureCode, rcOnly = false
) =
  var victims: seq[OpenAdmission]
  for adm in st.openAdmissions.values:
    if not adm.closed:
      if adm.receivingListener == @key or (not rcOnly and adm.exportListener == @key):
        victims.add(adm)
  for adm in victims:
    st.withdrawOpenAdmission(adm, cause)

proc withdrawOpenAdmissionsForExport(
    st: State, key: openArray[byte], provider: string, cause: RouteFailureCode
) =
  var victims: seq[OpenAdmission]
  for adm in st.openAdmissions.values:
    if not adm.closed and adm.exportListener == @key and adm.provider == provider:
      victims.add(adm)
  for adm in victims:
    st.withdrawOpenAdmission(adm, cause)

proc expireOpenAdmissionIfDue(st: State, adm: OpenAdmission) =
  if adm != nil and adm.over(st.wallNow, st.monoNow):
    st.withdrawOpenAdmission(adm, rfAuthorityExpired)

proc pumpRefreshes(st: State, monoNow: int64) {.gcsafe.}

proc expireOpenAdmissions(st: State, wallNow: uint64, monoNow: int64) =
  ## [SPEC RUNTIME §9.3.9.2 l.2990-2992] The admissions that end now: at the
  ## authority's deadline, and [IMPL; G1356] with `route-timeout` those that
  ## nothing used for `openIdleMs`. A connection that only stays open holds a place among
  ## the live associations (`openMaxAssociationsTotal`) that others then do
  ## not get. This ends the cheapest way to hold one, and no more: a caller
  ## that sends a request now and then keeps its place until its authority
  ## ends. A call that still runs is use.
  var due: seq[(OpenAdmission, bool)]
  for adm in st.openAdmissions.values:
    if not adm.closed:
      if adm.over(wallNow, monoNow):
        due.add((adm, false))
      elif monoNow >= st.idleEnd(adm):
        due.add((adm, true))
  var running: HashSet[string]
  if due.anyIt(it[1]):
    for r in st.routes.values:
      if r.openAdmissionToken.len > 0 and r.pending > 0:
        running.incl(r.openAdmissionToken)
  for (adm, idle) in due:
    if not idle:
      st.withdrawOpenAdmission(adm, rfAuthorityExpired)
    elif adm.token in running:
      st.used(adm)
    else:
      st.withdrawOpenAdmission(
        adm, rfRouteTimeout, why = "idle for " & $st.limits.openIdleMs & " ms"
      )
  st.pumpRefreshes(monoNow)

proc pumpOpenReauth(st: State) =
  ## Begins the re-evaluations there is room for. One that ends at once calls
  ## this again, and leaves the next to the caller's loop.
  if st.openReauthPumping:
    return
  st.openReauthPumping = true
  while st.openReauthBusy < st.limits.openMaxReevals and st.openReauthQueue.len > 0:
    let next = st.openReauthQueue.popFirst()
    if next.route.len > 0:
      # Gone with its admission, when that was refused meanwhile.
      let r = st.routes.getOrDefault(next.route)
      if r != nil and r.reauth == raQueued and not r.isTerminal:
        st.startReauth(r)
      continue
    let adm = st.openAdmissions.getOrDefault(next.token)
    if adm != nil and not adm.closed and adm.reauth == raQueued:
      st.startOpenAdmissionReauth(adm)
  st.openReauthPumping = false

proc queueOpenReauth(st: State, adm: OpenAdmission) =
  ## `adm` is evaluated again when its turn comes; blocked until then. The answer
  ## to a refresh asked for before counts for nothing.
  inc adm.refreshTry
  adm.refreshing = false
  adm.refreshWaits = false
  adm.reauth = raQueued
  st.openReauthQueue.addLast((adm.token, ""))

proc installDecision(
    st: State, adm: OpenAdmission, a: AuthzAnswer, wall: uint64, mono: int64
): bool =
  ## [SPEC CA §8 l.1026-1034; IMPL-DECISION G1488, G1489] The allow `a`, valid until
  ## its `valid_until`, is the decision in force from here on, with its own end:
  ## later or earlier than the one before. False: it is over already. One with the
  ## same end confirms the decision in force, and its end by the monotonic clock
  ## stays the earlier of the two.
  let until = a.validUntil.get
  var ends = monoEnd(until, wall, mono, atMost = until - a.issuedAt)
  if until == adm.validUntilWallMs:
    ends = min(ends, adm.monoDeadline)
  if until <= wall or ends <= mono:
    return false
  adm.decisionId = a.decisionId
  adm.validUntilWallMs = until
  adm.monoDeadline = ends
  adm.refreshWaits = false
  adm.refreshMono = high(int64)
  let deadline = st.evaluationDeadline.inMilliseconds
  if ends - mono >= AskAgainNs:
    let left = (ends - mono) div 1_000_000
    adm.refreshMono = mono + max(left - askAheadMs(left, deadline), 1) * 1_000_000
  if not st.openShortNoted and until - a.issuedAt < 10 * uint64(deadline):
    st.openShortNoted = true
    st.diagnose(
      "admissions without an enrollment are decided for " & $(until - a.issuedAt) &
        " ms at a time: with less than " & $(10 * deadline) &
        " ms, ten evaluation deadlines, a refresh has less than a whole one to be answered in"
    )
  true

proc admissionRequest(adm: OpenAdmission, decideBy = Opt.none(MonoTime)): AuthzRequest =
  AuthzRequest(
    action: aaAdmission,
    operation: "admission",
    consumer: adm.consumer,
    binding: adm.exportBytes,
    fresh: true,
    decideBy: decideBy,
  )

proc hurriedBy(st: State, adm: OpenAdmission): Opt[MonoTime] =
  ## [IMPL; G1489] When a question on `adm` asked now is given up, so that another
  ## can follow before its decision ends.
  let time =
    hurriedNs(adm.monoDeadline - st.monoNow, st.evaluationDeadline.inNanoseconds)
  if time.isSome:
    Opt.some(getMonoTime() + initDuration(nanoseconds = time.get))
  else:
    Opt.none(MonoTime)

proc judge(st: State, adm: OpenAdmission, a: AuthzAnswer): bool =
  ## [SPEC CA §8 l.1026-1040; IMPL-DECISION G1489] What the fresh answer `a` does to
  ## the live admission `adm`: an allow is installed, which is true; a deny, or an
  ## allow of less, withdraws it; no answer changes nothing, and is asked for again
  ## while the decision in force lasts. Nothing that comes after its end counts.
  when defined(lcnTestHooks):
    st.stepClock(cuAnswer)
  let (wall, mono) = st.clocks
  if adm.over(wall, mono):
    st.withdrawOpenAdmission(adm, rfAuthorityExpired)
    return false
  if a.allows and a.source == psAuthority and a.validUntil.isSome and
      a.validUntil.get > a.issuedAt:
    if st.installDecision(adm, a, wall, mono):
      return true
  elif a.outcome in {azAllow, azDeny}:
    st.withdrawOpenAdmission(adm, rfAuthorityRevoked)
    return false
  let again = askAgainNs(adm.monoDeadline - mono)
  adm.refreshMono =
    if again.isSome:
      mono + again.get
    else:
      high(int64)
  false

proc startOpenAdmissionReauth(st: State, adm: OpenAdmission) =
  ## [SPEC CA §8; PLAN-C1] Re-evaluates `admission_scope` under the SAME CA
  ## binding generation, admission_reference, and export, after the policy changed:
  ## until an allow is there, the admission permits nothing.
  if adm.isNil or adm.closed:
    return
  if not st.authorityMode or st.caInst.isNil or st.gen != adm.authorityGen:
    st.withdrawOpenAdmission(adm, rfAuthorityRevoked)
    return
  inc adm.reauthTry
  adm.reauth = raPending
  inc st.openReauthBusy
  let attempt = adm.reauthTry
  let gen = adm.authorityGen
  st.decideDetached(
    @[adm.admissionRequest(st.hurriedBy(adm))],
    proc(got: seq[AuthzAnswer]) =
      dec st.openReauthBusy
      defer:
        st.pumpOpenReauth()
      if adm.closed or adm.reauthTry != attempt or adm.reauth != raPending:
        st.releaseOpenReauthWaiters(adm.token)
        return
      if st.gen != gen:
        st.withdrawOpenAdmission(adm, rfAuthorityRevoked)
        return
      let allowed = st.judge(adm, got[0])
      if not adm.closed:
        adm.reauth = if allowed: raNone else: raFailed
        st.releaseOpenReauthWaiters(adm.token)
    ,
    proc() =
      # Shutdown. What still waits goes the same way: nothing begins any more.
      dec st.openReauthBusy
      if not adm.closed:
        st.withdrawOpenAdmission(adm, rfAuthorityRevoked)
      st.pumpOpenReauth(),
  )

type OpenEvalPlaces = tuple[listener, total: int]
  ## Places among the evaluations for one listener, and among all of them.

proc dropBefore(times: var Deque[int64], start: int64) =
  while times.len > 0 and times.peekFirst < start:
    discard times.popFirst()

proc openEvalRefusal(
    st: State, key: seq[byte], mono: int64, soon, now: OpenEvalPlaces = (0, 0)
): tuple[why: string, again: int64] =
  ## [SPEC RUNTIME §9.3.9.1 l.2974, §9.3.9.2 l.3000] Which limit on the evaluations
  ## for the listener `key` has no room for one more, and when it may have again;
  ## none is an empty `why`. Kept for others are `soon` places of the rate and `now`
  ## places of those out at once.
  const Second = 1_000_000_000'i64
  result.again = high(int64)
  st.openEvalTimestampsTotal.dropBefore(mono - Second)
  if st.openEvalTimestampsTotal.len + soon.total >= st.limits.openEvalRatePerSecTotal:
    result.why = "aggregate Open Admission evaluation rate limit exceeded"
    if st.openEvalTimestampsTotal.len > 0:
      result.again = st.openEvalTimestampsTotal.peekFirst + Second + 1
    return
  st.openEvalTimestampsPerListener.withValue(key, times):
    times[].dropBefore(mono - Second)
    if times[].len + soon.listener >= st.limits.openEvalRatePerSecPerListener:
      result.why = "per-listener Open Admission evaluation rate limit exceeded"
      if times[].len > 0:
        result.again = times[].peekFirst + Second + 1
      return
  do:
    if soon.listener >= st.limits.openEvalRatePerSecPerListener:
      result.why = "per-listener Open Admission evaluation rate limit exceeded"
      return
  if st.openEvalsInFlightTotal + now.total >= st.limits.openMaxEvalsTotal or
      st.openEvalsInFlightPerListener.getOrDefault(key) + now.listener >=
      st.limits.openMaxEvalsPerListener:
    result.why = "Open Admission outstanding evaluation concurrency limit exceeded"

proc takeOpenEval(st: State, key: seq[byte], mono: int64) =
  ## One evaluation for the listener `key` begins at `mono`.
  st.openEvalTimestampsTotal.addLast(mono)
  st.openEvalTimestampsPerListener.mgetOrPut(key, initDeque[int64]()).addLast(mono)
  inc st.openEvalsInFlightTotal
  st.openEvalsInFlightPerListener.mgetOrPut(key, 0).inc

proc leaveOpenEval(st: State, key: seq[byte]) =
  ## One evaluation for the listener `key` has ended.
  if st.openEvalsInFlightTotal > 0:
    dec st.openEvalsInFlightTotal
  let n = st.openEvalsInFlightPerListener.getOrDefault(key)
  if n > 1:
    st.openEvalsInFlightPerListener[key] = n - 1
  else:
    st.openEvalsInFlightPerListener.del(key)

proc startRefresh(st: State, adm: OpenAdmission, mono: int64) =
  ## [SPEC CA §8 l.1026; IMPL-DECISION G1489] Asks for a fresh decision on `adm` while
  ## the one in force goes on, which nothing waits for.
  if not st.authorityMode or st.caInst.isNil or st.gen != adm.authorityGen:
    st.withdrawOpenAdmission(adm, rfAuthorityRevoked)
    return
  inc adm.refreshTry
  adm.refreshing = true
  adm.refreshWaits = false
  let (attempt, gen, key) = (adm.refreshTry, adm.authorityGen, adm.receivingListener)
  st.takeOpenEval(key, mono)
  var request = adm.admissionRequest(st.hurriedBy(adm))
  request.refresh = true
  st.decideDetached(
    @[request],
    proc(got: seq[AuthzAnswer]) =
      st.leaveOpenEval(key)
      if not adm.closed and adm.refreshTry == attempt:
        adm.refreshing = false
        if st.gen != gen:
          st.withdrawOpenAdmission(adm, rfAuthorityRevoked)
        else:
          discard st.judge(adm, got[0])
    ,
    proc() =
      # Shutdown: nothing waited for this answer, and the decision in force holds
      # until its own end.
      st.leaveOpenEval(key),
  )

proc pumpRefreshes(st: State, monoNow: int64) =
  ## [IMPL-DECISION G1489, G1490] Begins the refreshes that are due and have room
  ## under the limits that a Hello has too, the decision that ends first before the
  ## others. The next pass begins what waits for one of them to end.
  if st.openRefreshPumping or st.shuttingDown:
    return
  var due: seq[OpenAdmission]
  for adm in st.openAdmissions.values:
    if not adm.closed and not adm.refreshing and adm.reauth notin {raQueued, raPending} and
        adm.refreshMono <= monoNow:
      due.add(adm)
  if due.len == 0:
    return
  st.openRefreshPumping = true
  st.openRefreshAgain = high(int64)
  due.sort(
    proc(a, b: OpenAdmission): int =
      cmp(a.monoDeadline, b.monoDeadline)
  )
  for adm in due:
    if adm.closed:
      continue
    if adm.reauth != raNone:
      # Blocked, and its last question got no answer: this one is not quiet.
      st.queueOpenReauth(adm)
      continue
    let refusal = st.openEvalRefusal(adm.receivingListener, monoNow)
    if refusal.why.len == 0:
      st.startRefresh(adm, monoNow)
    else:
      adm.refreshWaits = true
      st.openRefreshAgain = min(st.openRefreshAgain, refusal.again)
  st.openRefreshPumping = false
  st.pumpOpenReauth()

proc refreshesDue(st: State, key: seq[byte], by: int64, most: int): OpenEvalPlaces =
  ## [IMPL-DECISION G1490] The places that refreshes due until `by` need, of one
  ## listener no more than the `most` it can get.
  var each: Table[seq[byte], int]
  for adm in st.openAdmissions.values:
    if not adm.closed and not adm.refreshing and adm.reauth == raNone and
        adm.refreshMono <= by:
      each.mgetOrPut(adm.receivingListener, 0).inc
  for k, n in each:
    result.total += min(n, most)
  result.listener = min(each.getOrDefault(key), most)

proc reauthOpenAdmissions(st: State) =
  ## [SPEC CA §8] After a `policy_changed` every live admission is evaluated
  ## again, a bounded number at a time as routes are (`reauthRoutes`), so that
  ## however many strangers are connected the ordinary lane keeps room for
  ## enrolled Runtimes and local modules. Until its turn has come an admission
  ## permits nothing. One being evaluated already gives a stale result, which
  ## is evaluated again (CAP-0343).
  for adm in st.openAdmissions.values:
    if not adm.closed and adm.reauth notin {raQueued, raPending}:
      st.queueOpenReauth(adm)

proc openAdmissionAuthorized(st: State, adm: OpenAdmission): Opt[EngineError] =
  if adm.isNil or adm.closed:
    return Opt.some(notAuthorised())
  st.expireOpenAdmissionIfDue(adm)
  if adm.closed:
    return Opt.some(notAuthorised())
  if adm.reauth == raNone:
    return Opt.none(EngineError)
  let op = st.op
  let waitKey = "open:" & adm.token
  if op.isNil or op.passes >= MaxPasses or
      (adm.reauth == raFailed and op.waited.getOrDefault(waitKey, -1) == adm.reauthTry):
    return Opt.some(notAuthorised())
  if op.q.kind == rqDeliverConn:
    # [IMPL; G1359] A provider publishes, and has others to deliver to: it does not wait
    # for the turns of other strangers. It asks about one subscriber at a time,
    # and what it asks still needs one of `openEvalWorkers`.
    if adm.reauth in {raNeeded, raFailed, raQueued}:
      st.startOpenAdmissionReauth(adm)
  elif adm.reauth in {raNeeded, raFailed}:
    # In its turn too: what strangers ask for is no way past the others.
    st.queueOpenReauth(adm)
    st.pumpOpenReauth()
  if adm.closed:
    return Opt.some(notAuthorised())
  case adm.reauth
  of raNone:
    Opt.none(EngineError)
  of raPending, raQueued:
    # The evaluation it waits for: one still queued is the next one.
    op.waited[waitKey] = adm.reauthTry + int(adm.reauth == raQueued)
    st.openReauthWaiters.mgetOrPut(adm.token, @[]).add(op)
    Opt.some(Parked)
  else:
    Opt.some(notAuthorised())

proc openAdmissionHello(st: State, q: Request) =
  ## [SPEC RUNTIME §9.3.9, §9.3.9.1; TRANSPORT §3.1, §8.4.3; PLAN-C1, PLAN-C2]
  ## Validates the requested export, enforces per-listener and aggregate rate,
  ## concurrency, and association limits, reserves an unpredictable 32-byte
  ## CSPRNG `admission_id`, evaluates CA `admission_scope`, and returns
  ## `open_admission_result` with `share_control_connection: false` ALWAYS.
  ## Every post-export refusal produces uniform `NOT_AUTHORISED`.
  let recvKey = q.payload
  let exportBytes = q.hello

  proc releaseEvalSlot() =
    if st.op != nil and st.op.reserved.getOrDefault("open_eval_slot") == "1":
      st.op.reserved["open_eval_slot"] = "0"
      st.leaveOpenEval(recvKey)

  proc refuse(why: string) =
    releaseEvalSlot()
    st.diagnoseOpen(onHelloRefused, why, "Open Admission Hello refused: " & why)
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)

  proc associationsFull(): bool =
    var liveOnListener = 0
    for a in st.openAdmissions.values:
      if not a.closed and a.receivingListener == recvKey:
        inc liveOnListener
    st.openAdmissions.len >= st.limits.openMaxAssociationsTotal or
      liveOnListener >= st.limits.openMaxAssociationsPerListener

  if st.shuttingDown or st.openAdmissionDisabled:
    refuse("Open Admission is disabled or Runtime is shutting down")
    return
  if not st.authorityMode or st.caInst.isNil:
    refuse("no bound Capability Authority")
    return
  let recvEntry = st.remote.listener(recvKey)
  if recvEntry.isNone or not st.remote.servesRc(recvKey) or
      profileOf(recvEntry.get.record.address) != RemoteOpenTlsTcp:
    refuse("receiving listener does not serve Open Admission Runtime Control")
    return
  let exportRec = LogosNSRuntimeExportReference.decode(exportBytes).valueOr:
    refuse("malformed export_reference")
    return
  if profileOf(exportRec.listener) != RemoteOpenTlsTcp:
    refuse("export listener profile is not logos.remote.open.tls-tcp")
    return
  let exportKey = addressKey(exportRec.listener)
  if not st.remote.enabledListener(exportKey) or
      not st.remote.usableExport(exportKey, exportRec.provider):
    refuse("export or invocation listener is not enabled")
    return
  # Target provider must be a local module instance (NOT facade, NOT Loader)
  # declaring `accepts_admission_reference: true`.
  var providerInst: Inst = nil
  for y in st.instances.values:
    if y.providerId.len > 0 and y.providerId == exportRec.provider and not st.isLoader(
      y
    ):
      providerInst = y
      break
  if providerInst.isNil or not providerInst.acceptsAdmissionReference:
    refuse("provider does not exist locally or lacks accepts_admission_reference: true")
    return

  # Enforce finite rate, concurrency, and association limits (first pass only).
  let firstPass =
    st.op == nil or st.op.reserved.getOrDefault("open_eval_checked") != "1"
  if firstPass:
    # [IMPL-DECISION G1490] The refreshes of live admissions go first: those that are
    # due begin now, and the places for those of the next second are kept.
    let nowNs = st.monoNow
    st.pumpRefreshes(nowNs)
    let refusal = st.openEvalRefusal(
      recvKey,
      nowNs,
      soon = st.refreshesDue(
        recvKey, nowNs + 1_000_000_000, st.limits.openEvalRatePerSecPerListener
      ),
      now = st.refreshesDue(recvKey, nowNs, st.limits.openMaxEvalsPerListener),
    )
    if refusal.why.len > 0:
      refuse(refusal.why)
      return
    if associationsFull():
      refuse("Open Admission live association limit exceeded")
      return
    st.takeOpenEval(recvKey, nowNs)
    if st.op != nil:
      st.op.reserved["open_eval_checked"] = "1"
      st.op.reserved["open_eval_slot"] = "1"

  # Reserve an unpredictable CSPRNG 32-byte admission_id (preserved across async pass).
  var consumer =
    if st.op != nil:
      st.op.reserved.getOrDefault("open_adm_consumer")
    else:
      ""
  var admId: array[32, byte]
  if consumer.len == 0:
    var gotId = false
    for _ in 0 ..< 8:
      if not urandom(admId):
        refuse("CSPRNG failure generating admission_id")
        return
      if admId notin st.openAdmissionIds:
        gotId = true
        break
    if not gotId:
      refuse("could not allocate unique admission_id")
      return
    consumer = admissionConsumerId(st.runtimeId, admId)
    if consumer.len == 0:
      refuse("cannot construct admission consumer id")
      return
    if st.op != nil:
      st.op.reserved["open_adm_consumer"] = consumer
  else:
    let parts = admissionConsumerParts(consumer)
    if parts.admissionId.len != 32:
      refuse("invalid reserved admission_id")
      return
    for i in 0 ..< 32:
      admId[i] = parts.admissionId[i]

  let decided = st.decide(
    [
      AuthzRequest(
        action: aaAdmission,
        operation: "admission",
        consumer: consumer,
        binding: exportBytes,
        fresh: true,
      )
    ]
  ).valueOr:
    return
  releaseEvalSlot()
  let ans = decided[0]
  # [SPEC RUNTIME l.3436 (RUN-1327)] A denial is told from no decision.
  case ans.outcome
  of azDeny:
    refuse("the Capability Authority denied the admission")
    return
  of azEvaluationFailed, azRefused:
    refuse("no decision of the Capability Authority on the admission was obtained")
    return
  of azAllow:
    discard
  if not ans.allows or ans.source != psAuthority or ans.validUntil.isNone or
      ans.validUntil.get <= ans.issuedAt or ans.validUntil.get <= st.wallNow:
    refuse("the decision of the Capability Authority on the admission is not valid")
    return
  # Re-verify all preconditions after async CA evaluation.
  if st.shuttingDown or st.openAdmissionDisabled or st.caInst.isNil or
      not st.remote.servesRc(recvKey) or
      not st.remote.usableExport(exportKey, exportRec.provider) or
      not providerInst.acceptsAdmissionReference or admId in st.openAdmissionIds:
    refuse("Open Admission preconditions changed during evaluation")
    return
  if associationsFull():
    # Others evaluated beside this one may have taken the last place.
    refuse("Open Admission live association limit exceeded")
    return
  let adm = OpenAdmission(
    controlRun: q.controlRun,
    controlConnId: q.controlConnId,
    admissionId: admId,
    consumer: consumer,
    receivingListener: recvKey,
    exportListener: exportKey,
    exportBytes: exportBytes,
    exportRec: exportRec,
    provider: exportRec.provider,
    providerInstance: providerInst.id,
    authorityGen: st.gen,
    reauth: raNone,
  )
  let (wall, mono) = (st.wallNow, st.monoNow)
  if not st.installDecision(adm, ans, wall, mono):
    refuse("admission_scope decision already expired")
    return
  let resObj = LogosNSRuntimeControlOpenAdmissionResult(
    admission: LogosNSRuntimeAdmissionReference(
      target_runtime: st.runtimeId, admission_id: @admId
    ),
    `export`: exportRec,
    # [SPEC RUNTIME §9.3.9.1; TRANSPORT §8.4.3.1; PLAN-C2] ALWAYS false on
    # `logos.remote.open.tls-tcp` (true is valid ONLY for `logos.remote.open.quic`).
    share_control_connection: false,
  )
  let resBytes = encode(resObj).valueOr:
    refuse("cannot encode open_admission_result")
    return
  inc st.remoteNext
  let token = "remote-" & $st.remoteNext
  adm.token = token
  adm.lastUsed = st.monoNow
  st.openAdmissions[token] = adm
  st.openAdmissionIds.incl(admId)
  st.remoteConns[token] = RemoteConn(
    inst: Inst(id: consumer, state: msReady), key: recvKey, openAdmission: adm
  )
  st.diagnoseOpen(
    onAdmitted,
    "",
    "Open Admission " & token & " admitted for provider " & adm.provider &
      " valid_until=" & $adm.validUntilWallMs,
  )
  q.reply.answer(Reply(id: token, name: consumer, bytes: resBytes))

const
  # [SPEC RUNTIME l.3427-3440 (RUN-1325, RUN-1328)] Why an Open Admission
  # provider connection was refused, in its diagnostic; the caller learns none.
  OpenOff = "Open Admission is disabled or Runtime is shutting down"
  TicketElsewhere =
    "its ticket is bound to another listener, provider or kind of consumer"
  AdmissionEnded = "its admission ended or is being evaluated again"
  RouteGone = "its route ended or is being evaluated again"

func ticketFault(f: TicketFailure): string =
  case f
  of tfMalformed: "its ticket is malformed"
  of tfUnknown: "its ticket is unknown, used or revoked"
  of tfExpired: "its ticket expired"

proc openRoutePrep(st: State, q: Request) =
  ## [SPEC TRANSPORT §8.4.3.4; PLAN-C3] Validates an Open Admission provider
  ## Hello ticket WITHOUT consuming it and builds the 32-byte
  ## `BLAKE3-256(cbor(open-provider-proof-context))` digest plus the live
  ## Control listener `(controlRun, controlConnId)`.
  proc refuse(why: string) =
    # The proof of its ticket is not checked yet, so nothing it names is said.
    st.diagnoseOpen(
      onSessionRefused, why, "an Open Admission provider connection was refused: " & why
    )
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)

  if st.shuttingDown or st.openAdmissionDisabled:
    refuse(OpenOff)
    return
  let key = q.payload
  let validated = st.tickets.validate(q.hello, st.monoNow)
  if validated.isErr:
    refuse(ticketFault(validated.error))
    return
  let tb = validated.get
  if tb.openAdmissionToken.len == 0 or tb.endpoint != listenerEndpoint(key) or
      tb.provider != q.module:
    refuse(TicketElsewhere)
    return
  let adm = st.openAdmissions.getOrDefault(tb.openAdmissionToken)
  if adm.isNil or adm.closed:
    refuse(AdmissionEnded)
    return
  st.expireOpenAdmissionIfDue(adm)
  if adm.closed or adm.reauth != raNone:
    refuse(AdmissionEnded)
    return
  let r = st.route(tb.route)
  if r.isNil or r.mode != rmRemoteTransport or r.listener != key or
      r.openAdmissionToken != adm.token:
    refuse(RouteGone)
    return
  st.expireIfDue(r)
  if r.state != rtReady or r.reauth != raNone:
    refuse(RouteGone)
    return
  let admRefBytes = encode(
    LogosNSRuntimeAdmissionReference(
      target_runtime: st.runtimeId, admission_id: @(adm.admissionId)
    )
  ).valueOr:
    refuse("the proof cannot be built")
    return
  let routeAccessBytes = encode(r.access).valueOr:
    refuse("the proof cannot be built")
    return
  let ctxDigest = openProviderProofContextDigest(
    admRefBytes,
    adm.exportBytes,
    r.id,
    r.selected.root,
    routeAccessBytes,
    blake3(q.hello),
    q.channel,
  ).valueOr:
    refuse("the proof cannot be built")
    return
  q.reply.answer(
    Reply(
      id: adm.token,
      bytes: @ctxDigest,
      controlRun: adm.controlRun,
      controlConnId: adm.controlConnId,
    )
  )

proc openRouteAdmit(st: State, q: Request) =
  ## [SPEC TRANSPORT §3.1, §8.1.1, §8.4.3.4; PLAN-C3] Runs AFTER constant-time
  ## exporter proof verification succeeded: checks Hello `schema` (`VERSION_MISMATCH`
  ## without consuming ticket), rechecks live admission, route, export, and
  ## `accepts_admission_reference`, atomically redeems the ticket, and mints the leg.
  proc refuse(why: string, route = "", code = ecNotAuthorised) =
    st.diagnoseOpen(
      onSessionRefused,
      why,
      "an Open Admission provider connection" &
        (if route.len > 0: " for route " & route else: "") & " was refused: " & why,
    )
    q.reply.answerError(
      code,
      if code == ecVersionMismatch:
        "the Hello schema is not the selected contract"
      else:
        NotAuthorisedMessage,
    )

  if st.shuttingDown or st.openAdmissionDisabled:
    refuse(OpenOff)
    return
  let key = q.payload
  let validated = st.tickets.validate(q.hello, st.monoNow)
  if validated.isErr:
    refuse(ticketFault(validated.error))
    return
  let tb = validated.get
  if tb.openAdmissionToken.len == 0 or tb.openAdmissionToken != q.attempt or
      tb.endpoint != listenerEndpoint(key) or tb.provider != q.module:
    refuse(TicketElsewhere)
    return
  # [SPEC TRANSPORT §3.1] Schema check comes AFTER token/proof check and BEFORE
  # atomic redemption; schema mismatch fails VERSION_MISMATCH without consuming ticket!
  if not q.rebuilt or q.root != tb.contract:
    refuse("the Hello schema is not the selected contract", tb.route, ecVersionMismatch)
    return
  let adm = st.openAdmissions.getOrDefault(tb.openAdmissionToken)
  if adm.isNil or adm.closed:
    refuse(AdmissionEnded, tb.route)
    return
  st.expireOpenAdmissionIfDue(adm)
  if adm.closed or adm.reauth != raNone:
    refuse(AdmissionEnded, tb.route)
    return
  let r = st.route(tb.route)
  if r.isNil or r.mode != rmRemoteTransport or r.listener != key or
      r.openAdmissionToken != adm.token:
    refuse(RouteGone, tb.route)
    return
  st.expireIfDue(r)
  if r.state != rtReady or r.reauth != raNone or
      (st.authorityMode and tb.decision != r.decisionId):
    refuse(RouteGone, r.id)
    return
  let l = st.remote.listener(key)
  if l.isNone or not st.remote.enabledListener(key) or
      not st.remote.usableExport(key, r.provider):
    refuse("its export or its listener is disabled", r.id)
    return
  if refusesMarked(profileOf(l.get.record.address), r.access, r.selected):
    refuse("no remote profile carries its marked payload", r.id)
    return
  let p = st.instances.getOrDefault(r.providerInstance)
  let target = st.sv.endpoints.getOrDefault(r.endpoint.get(0))
  if p.isNil or p.state != msReady or not p.acceptsAdmissionReference or target.isNil or
      target.state != esServing or p.id & "/" & p.current != target.realization:
    refuse("the provider is not ready", r.id)
    return
  if tb.expires.isNone or tb.validUntil.get(0) <= 0:
    # The admission's end is none of a session's (l.3115): it needs its route's.
    refuse("its route has no end", r.id)
    return
  let redeemed = st.tickets.redeem(q.hello, st.monoNow)
  if redeemed.isErr:
    refuse(ticketFault(redeemed.error), r.id)
    return
  inc st.remoteNext
  let token = "rs-" & $st.remoteNext
  let b = redeemed.get
  let leg = legBindingOf(b, target.callee.endpoint, target.module, token)
  let t = st.tickets.issue(leg, st.monoNow, tb.expires.get)
  var hello = Opt.none(seq[byte])
  if t.isOk:
    let h = helloRequest(target.module, t.get, b.contract)
    if h.isOk:
      hello = Opt.some(h.get)
  if hello.isNone:
    discard st.tickets.revoke(
      proc(x: RouteBinding): bool =
        x.leg == token
    )
    st.diagnoseOpen(
      onSessionRefused,
      "no local leg could be made",
      "no local leg could be made for Open Admission session of route " & r.id,
    )
    q.reply.answerError(ecModule, "the provider's endpoint cannot be reached")
    return
  st.remoteSessions[token] = RemoteSession(
    token: token,
    route: r.id,
    key: key,
    binding: b,
    channel: q.channel,
    certDeadlineMs: q.certDeadlineMs,
    expiresAtWallMs: Opt.some(uint64(tb.validUntil.get)),
  )
  st.used(adm)
  st.diagnoseOpen(
    onSession,
    "",
    "Open Admission remote session " & token & " of route " & r.id & " admitted for " &
      consumerLabel(st.runtimeId, b.consumer),
  )
  q.reply.answer(Reply(id: token, bytes: hello.get, legPath: target.ep.path))

proc startTransportFor(s: ptr Shared, cfg: EngineConfig): Opt[EngineError] {.gcsafe.}

proc setOpenAdmissionEnabled(st: State, q: Request) =
  ## [SPEC RUNTIME §9.3.9] Runtime-wide Open Admission switch. Turning it off
  ## immediately blocks new admissions and withdraws existing ones with
  ## `authority-revoked`. A Runtime shutting down admits nothing and answers
  ## NOT_READY, so nobody takes a switch without effect for one in force.
  if st.shuttingDown:
    shuttingDownReply(q)
    return
  st.openAdmissionDisabled = not q.rebuilt
  if st.openAdmissionDisabled:
    var victims: seq[OpenAdmission]
    for adm in st.openAdmissions.values:
      if not adm.closed:
        victims.add(adm)
    for adm in victims:
      st.withdrawOpenAdmission(adm, rfAuthorityRevoked)
  q.reply.answer(Reply())

func trusts(st: State, r: Route): bool =
  ## Whether the owner of the source-side remote route `r` is still trusted.
  if st.trusted.isNone:
    true
  elif r.srcOpen:
    r.srcTarget in st.trusted.get.open
  else:
    r.srcTarget in st.trusted.get.enrolled

proc updateRemoteEnrolled(st: State, q: Request) =
  ## [SPEC RUNTIME §9.3.7 l.2738; RDC-F4] Updates the engine after live remote
  ## trust enrollment changes: increments `invalidations`, evicts cached
  ## decisions for revoked forwarded consumers, revokes active inbound routes
  ## (`authority-revoked`), and clears remote RC subscriptions/connections for
  ## revoked peer Runtimes. [IMPL-DECISION G1457] It revokes the source-side
  ## routes of a target that is not trusted any more as well, before the caller
  ## has their connections closed.
  var activeSet = initHashSet[string]()
  for id in q.enrolledRuntimes:
    activeSet.incl(id)
  inc st.invalidations
  st.cache.dropForwardedNotIn(activeSet)
  var revokedRoutes: seq[Route]
  for r in st.routes.values:
    if not r.isTerminal and r.consumer.isForwarded and
        r.consumer.forwardedParts.runtime notin activeSet:
      revokedRoutes.add(r)
  for r in revokedRoutes:
    st.endRoute(r, rtRevoked, Opt.some(rfAuthorityRevoked))
  var revokedConns: seq[string]
  for token, conn in st.remoteConns.pairs:
    if conn.inst.id.isForwarded and conn.inst.id.forwardedParts.runtime notin activeSet:
      revokedConns.add(token)
  for token in revokedConns:
    st.clearRemoteRcSubs(token)
    st.remoteConns.del(token)
  if revokedConns.len > 0:
    st.closeRemote(revokedConns)
  st.trusted = Opt.some((enrolled: activeSet, open: q.openTrusted.toHashSet))
  var untrusted: seq[Route]
  for r in st.srcRoutes.values:
    if not r.isTerminal and not st.trusts(r):
      untrusted.add(r)
  for r in untrusted:
    st.revokeSrcRoute(r, rfAuthorityRevoked)
  q.reply.answer(Reply())

proc invalidatePackageTrust(st: State, q: Request) =
  ## [SPEC PM §4.1 l.407-410; AMEND RUNTIME §5.3 l.337; G726; RDC-F3]
  ## Clears `activeSigner` for every local package-backed instance whose
  ## `(package, activeSigner)` is no longer accepted by `q.payload`, aborts
  ## in-flight handoffs for withdrawn signers/packages, stops unadmitted `[D32]`
  ## grouped members with `fkAuthorityRevoked`, and re-evaluates signer-dependent
  ## executions and routes under updated `SharedFacts`. Remote routes are queued
  ## for it, unusable until it answers, and `connect_remote` bindings are
  ## evaluated again before their next operation (G1350).
  if st.shuttingDown:
    q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    return
  let doc = decodeTrust(q.payload).valueOr:
    q.reply.answerError(ecInvalidParams, "package trust does not decode: " & error)
    return
  let trust = acceptedSigning(doc).valueOr:
    q.reply.answerError(ecInvalidParams, "package trust does not check: " & error)
    return
  st.acceptedPackageTrust = Opt.some(trust)
  # Abort in-flight start/recovery handoffs for packages with no accepted anchor
  # or whose current signer was withdrawn.
  for x in st.instances.values:
    let pe = x.pendingExec
    if pe != nil and not pe.cancelled and x.packagePin.isSome:
      let pkg = x.packagePin.get.package
      let pkgDead = not trust.authorizesPackage(pkg)
      let sigDead =
        x.activeSigner.isSome and not signerAccepted(trust, pkg, x.activeSigner.get)
      if pkgDead or sigDead:
        pe.cancelled = true
        let hid = pe.handoffId
        pe.handoffId = 0
        x.pendingExec = nil
        if hid != 0:
          st.withdrawHandoff(hid)
        st.blockedBy(x, fkPrerequisiteUnavailable, "package trust was withdrawn")
        pe.answerExec(ecNotReady, "package trust was withdrawn")
  # Abort in-flight package-backed `create_module` handoffs for packages with no
  # accepted anchor.
  var deadCreates: seq[PendingCreate]
  for pc in st.pendingCreates.values:
    if not pc.cancelled and not trust.authorizesPackage(pc.pin.package):
      deadCreates.add(pc)
  for pc in deadCreates:
    st.pendingCreates.del(pc.id)
    pc.cancelled = true
    let hid = pc.handoffId
    pc.handoffId = 0
    if hid != 0:
      st.withdrawHandoff(hid)
    pc.q.reply.answerTyped(recDeclarationUnavailable)
    for r in pc.joined:
      r.answerTyped(recDeclarationUnavailable)
    pc.joined.setLen(0)
  # Identify package-backed instances whose activeSigner is no longer authorized.
  var affected: seq[Inst]
  var affectedIds = initHashSet[string]()
  for x in st.instances.values:
    if x.packagePin.isSome and x.activeSigner.isSome and
        not signerAccepted(trust, x.packagePin.get.package, x.activeSigner.get):
      affected.add(x)
      affectedIds.incl(x.id)
  if affected.len == 0:
    q.reply.answer(Reply())
    return
  # [CAP-0343] An evaluation under way may have read a signer that ends here.
  inc st.invalidations
  st.signersEnded = st.invalidations
  for x in affected:
    x.activeSigner = Opt.none(LogosNSRuntimeControlExecutionSelectionSignerMap)
    st.putFacts(x, refresh = true)
    # [AMEND RUNTIME §5.3 l.337; D32] Re-check host-group admission with
    # cleared `signerKeyOf(x)` (`@[]`); stop unadmitted live/starting members.
    if not st.groupRegistry.isNil:
      let snap = st.groupRegistry.snapshot()
      if x.lastHostGroup.isSome:
        let defOpt = snap.findGroup(x.lastHostGroup.get)
        if defOpt.isNone or
            not defOpt.get.admitsMember(
              x.record.module, true, signerKeyOf(x), @(x.record.artifact.hash)
            ):
          x.lastHostGroup = Opt.none(string)
      if x.activeHostGroup.isSome:
        let defOpt = snap.findGroup(x.activeHostGroup.get)
        if defOpt.isNone or
            not defOpt.get.admitsMember(
              x.record.module, true, signerKeyOf(x), @(x.record.artifact.hash)
            ):
          if x.state in {msLoaded, msReady}:
            st.stopForAuthority(x, fkAuthorityRevoked)
  # Re-evaluate active CA executions and routes involving affected instances.
  # Instances/routes authorized without relying on the withdrawn signer stay
  # running; those depending on the withdrawn signer (denied or unresolved
  # signer -> `authority-unavailable`) are immediately revoked/stopped.
  var execTargets: seq[(Inst, int)]
  var routeTargets: seq[(Route, int)]
  var underWay: seq[Route] ## remote routes that are being evaluated already
  var reqs: seq[AuthzRequest]
  for x in affected:
    if x.state in {msLoaded, msReady} and x.executing:
      execTargets.add((x, x.execSerial))
      var eq = x.exec.get.request
      eq.renewal = true
      reqs.add(eq)
  for r in st.routes.values:
    if r.authority and not r.isTerminal and
        (r.consumer in affectedIds or r.providerInstance in affectedIds):
      inc r.reauthTry
      r.reauth = raPending
      routeTargets.add((r, r.reauthTry))
      reqs.add(reauthRequest(r))
  for k, r in st.srcRoutes:
    if r.authority and r.remoteUseBinding.len > 0 and not r.isTerminal and
        r.consumer in affectedIds:
      r.signerEnded = true
      if r.reauth == raPending or k in st.srcProactive:
        underWay.add(r)
      else:
        st.queueSrcReauth(k, r)
  for r in underWay:
    # As for the local routes, only an evaluation from now on counts: one from
    # before may fail for another reason than the signer.
    if not r.isTerminal:
      st.startSrcReauth(r)
  st.pumpReauth()
  st.remoteAuthorityChanged()
  if reqs.len == 0:
    q.reply.answer(Reply())
    return
  let replyCh = q.reply
  st.decideDetached(
    reqs,
    proc(got: seq[AuthzAnswer]) =
      var idx = 0
      for (x, serial) in execTargets:
        let a = got[idx]
        inc idx
        if x.execSerial != serial or not x.executing:
          continue
        let keep =
          a.outcome == azAllow and not a.narrowed and
          (x.installed.isNone or a.keepsInstalled(x.installed.get, st.profile))
        if keep:
          let (wall, mono) = (st.wallNow, st.monoNow)
          discard x.exec.get.renewed(a, st.gen, wall, mono)
        else:
          st.stopForAuthority(x, fkAuthorityRevoked)
      for (r, attempt) in routeTargets:
        let a = got[idx]
        inc idx
        if r.isTerminal or r.reauthTry != attempt:
          continue
        if a.allows:
          let (decision, expires) = (r.decisionId, r.expiresAt)
          r.decisionId = a.decisionId
          r.grants = a.grants
          st.shorten(r, a)
          r.reauth = raNone
          st.routeChangedRc(r, decision, expires)
        else:
          st.endRoute(r, rtRevoked, Opt.some(rfAuthorityRevoked))
        st.releaseReauthWaiters(r)
      replyCh.answer(Reply()),
    proc() =
      for (r, attempt) in routeTargets:
        if not r.isTerminal and r.reauthTry == attempt:
          r.reauth = raNeeded
        var waiting: seq[OpCtx]
        if st.reauthWaiters.pop(r.id, waiting):
          for op in waiting:
            shuttingDownReply(op.q)
      replyCh.answerError(ecNotReady, "the Runtime is shutting down"),
  )

proc removeFacadeCore(st: State, provider: string, tombstone: bool): bool =
  ## [SPEC RUNTIME §9.3.9 l.2953, §9.3.10; RDC-F5] Removes facade `provider`,
  ## cleans `SharedFacts`, `st.remote.exports`, and `st.cache`, ends backed
  ## routes, emits `inventory_changed`, and optionally tombstones `provider`
  ## against unrelated reuse.
  let f = st.facades.getOrDefault(provider)
  if f.isNil:
    return false
  st.facades.del(provider)
  if tombstone:
    st.retiredFacades.incl(provider)
  if not st.cfg.facts.isNil:
    discard st.cfg.facts.removeFacade(provider)
  var deadExports: seq[(seq[byte], string)]
  for k, ex in st.remote.exports.pairs:
    if ex.provider == provider:
      deadExports.add(k)
  for k in deadExports:
    st.remote.exports.del(k)
  st.endFacadeRoutes(provider, rfProviderUnavailable)
  var localRoutes: seq[Route]
  for r in st.routes.values:
    if not r.isTerminal and r.provider == provider:
      localRoutes.add(r)
  for r in localRoutes:
    st.endRoute(r, rtFailed, Opt.some(rfProviderUnavailable))
  st.cache.dropInstance("", provider)
  inc st.invalidations
  st.hintRc(InvKind.Modules, instanceSubject(f.module, "", f.providerId))
  true

proc addFacade(st: State, q: Request) =
  ## [SPEC RUNTIME §9.3.10 l.3020-3077; RDC-F5] Validates and registers a
  ## remote-module facade live. Enforces Mutual Runtime Enrollment
  ## (`logos.remote.tls-tcp`, rejecting Open Admission) and collision/tombstone
  ## guards.
  if st.shuttingDown:
    q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    return
  let fc = q.facadeConfig[0]
  if fc.provider.len < 1 or fc.provider.len > MaxInstanceIdBytes or
      not isValidUtf8(fc.provider):
    q.reply.answerError(
      ecInvalidParams, "facade provider id must have 1 to 128 UTF-8 bytes"
    )
    return
  if fc.provider.startsWith("logos_"):
    q.reply.answerError(
      ecInvalidParams, "facade provider id uses reserved logos_ prefix"
    )
    return
  if isRuntimeForm(fc.provider):
    q.reply.answerError(
      ecInvalidParams, "facade provider id uses a Runtime-assigned name form"
    )
    return
  if fc.provider in st.facades:
    q.reply.answerError(
      ecInvalidParams, "facade provider " & fc.provider & " already exists"
    )
    return
  if fc.provider in st.retiredFacades:
    q.reply.answerError(
      ecInvalidParams,
      "facade provider " & fc.provider & " was retired and cannot be reused",
    )
    return
  if fc.provider in st.instances or fc.provider in st.tombstones or
      fc.provider == LoaderInstanceId:
    q.reply.answerError(
      ecInvalidParams,
      "facade provider " & fc.provider & " collides with a local instance",
    )
    return
  for y in st.instances.values:
    if y.providerId == fc.provider:
      q.reply.answerError(
        ecInvalidParams,
        "facade provider " & fc.provider & " collides with local provider of instance " &
          y.id,
      )
      return
  checkModuleName(fc.module, system = false).isOkOr:
    q.reply.answerError(ecInvalidParams, "facade module: " & error)
    return
  if not isRuntimeIdV4(fc.target.runtimeInstanceId):
    q.reply.answerError(
      ecInvalidParams, "facade target.runtime_instance_id must be a lowercase UUIDv4"
    )
    return
  if fc.target.runtimeInstanceId == st.runtimeId:
    q.reply.answerError(
      ecInvalidParams, "facade target.runtime_instance_id must not be this Runtime"
    )
    return
  if badAddress(fc.target.address):
    q.reply.answerError(
      ecInvalidParams, "facade target.address profile does not match its transport"
    )
    return
  if fc.target.address.profileOf != RemoteTlsTcp:
    q.reply.answerError(
      ecInvalidParams,
      "remote-module facade requires Mutual Runtime Enrollment (" & RemoteTlsTcp &
        "), not " & fc.target.address.profileOf,
    )
    return
  if fc.target.module.isSome:
    checkModuleName(fc.target.module.get, system = false).isOkOr:
      q.reply.answerError(ecInvalidParams, "facade target.module: " & error)
      return
  var seenContracts = initHashSet[Digest]()
  for d in fc.implements & fc.extends:
    if d in seenContracts:
      q.reply.answerError(
        ecInvalidParams, "facade implements/extends schema commitment repeats"
      )
      return
    seenContracts.incl(d)
  if fc.started and not st.remoteAvailable:
    q.reply.answerError(ecModule, "remote transport is not supported by this Runtime")
    return
  st.facades[fc.provider] = newFacade(fc)
  if not st.cfg.facts.isNil:
    discard st.cfg.facts.putFacade(fc.provider, fc.module)
  for k, ex in st.remote.exports.mpairs:
    if ex.provider == fc.provider and ex.module.len == 0:
      ex.module = fc.module
  st.hintRc(InvKind.Modules, instanceSubject(fc.module, "", fc.provider))
  q.reply.answer(Reply())

proc removeFacade(st: State, q: Request) =
  if st.shuttingDown:
    q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    return
  if not st.removeFacadeCore(q.module, tombstone = q.rebuilt):
    q.reply.answerError(ecInvalidParams, "unknown remote facade: " & q.module)
    return
  q.reply.answer(Reply())

proc setRouting(st: State, q: Request) =
  ## [SPEC RUNTIME §4.2.1 l.909; RDC-F5] Replaces routing rules for subsequent
  ## route establishments only; never retargets existing routes or handles.
  if st.shuttingDown:
    q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    return
  checkRules(q.routingRules, unixStreamSupported()).isOkOr:
    q.reply.answerError(ecInvalidParams, "routing: " & error)
    return
  var hosted = initHashSet[string]()
  for x in st.instances.values:
    if x.record.strategy == stHostedDynamic:
      hosted.incl(x.record.module)
  for d in st.cfg.declarations:
    if d.record.strategy == stHostedDynamic:
      hosted.incl(d.record.module)
  var hostedList: seq[string]
  for m in hosted:
    hostedList.add(m)
  checkHostedRules(q.routingRules, hostedList).isOkOr:
    q.reply.answerError(ecInvalidParams, "routing: " & error)
    return
  if anyTransported(q.routingRules) and not st.shared.tport.started:
    var nextCfg = st.cfg
    nextCfg.routing = q.routingRules
    let failed = startTransportFor(st.shared, nextCfg)
    if failed.isSome:
      q.reply.answerError(failed.get.code, failed.get.message)
      return
  st.cfg.routing = q.routingRules
  q.reply.answer(Reply())

proc setOrdering(st: State, q: Request) =
  ## [SPEC RUNTIME §3.7; RDC-F5] Replaces lifecycle ordering rules after
  ## enforcing system-instance guards and verifying acyclicity against current
  ## `st.instances` (preserving `authorityHeld` ordering).
  if st.shuttingDown:
    q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    return
  var
    indegree = initTable[string, int]()
    next = initTable[string, seq[string]]()
    seenPairs = initHashSet[(string, string)]()
  for (pre, dep) in q.orderingPairs:
    if pre notin st.instances or dep notin st.instances:
      q.reply.answerError(
        ecInvalidParams, "an ordering constraint names an unknown instance"
      )
      return
    if pre == dep:
      q.reply.answerError(
        ecInvalidParams, "an ordering constraint names one instance twice"
      )
      return
    if seenPairs.containsOrIncl((pre, dep)):
      q.reply.answerError(
        ecInvalidParams, "ordering lists " & pre & " before " & dep & " twice"
      )
      return
    if dep == LoaderInstanceId:
      q.reply.answerError(
        ecInvalidParams, "the Module Loader cannot be an ordering dependent"
      )
      return
    if not st.orchestrator.isNil and dep == st.orchestrator.id:
      q.reply.answerError(
        ecInvalidParams, "the orchestration instance cannot be an ordering dependent"
      )
      return
    if st.authorityMode and dep == st.cfg.authority.get.instance:
      q.reply.answerError(
        ecInvalidParams, "the Capability Authority cannot be an ordering dependent"
      )
      return
    next.mgetOrPut(pre, @[]).add(dep)
    indegree.mgetOrPut(dep, 0).inc
  var ready: seq[string]
  for id in st.instances.keys:
    if indegree.getOrDefault(id) == 0:
      ready.add(id)
  var seen = 0
  while ready.len > 0:
    let id = ready.pop()
    inc seen
    for d in next.getOrDefault(id):
      let left = indegree.getOrDefault(d) - 1
      indegree[d] = left
      if left == 0:
        ready.add(d)
  if seen != st.instances.len:
    q.reply.answerError(ecInvalidParams, "the ordering constraints form a cycle")
    return
  st.cfg.ordering = q.orderingPairs
  q.reply.answer(Reply())

proc setStopDeadline(st: State, q: Request) =
  ## [SPEC RUNTIME §10.2; RDC-F5] Updates default, module, or instance stop
  ## deadline for subsequent explicit and enforcement stops; enforces
  ## system-instance guards and never alters an already-stopping instance.
  if st.shuttingDown:
    q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    return
  if q.module.len > 0 and q.instance.len > 0:
    q.reply.answerError(ecInvalidParams, "stop deadline names both module and instance")
    return
  if q.stopDeadlineMs.isSome and
      (q.stopDeadlineMs.get < 1'u64 or q.stopDeadlineMs.get > 3_600_000'u64):
    q.reply.answerError(
      ecInvalidParams, "stop deadline must be between 1 and 3600000 ms"
    )
    return
  if q.module.len == 0 and q.instance.len == 0:
    if q.stopDeadlineMs.isNone:
      q.reply.answerError(ecInvalidParams, "default stop deadline cannot be cleared")
      return
    st.cfg.stopDeadline = initDuration(milliseconds = int64(q.stopDeadlineMs.get))
  elif q.module.len > 0:
    if q.module == LoaderModuleName or q.module == AuthorityModule:
      q.reply.answerError(
        ecInvalidParams,
        "stop_deadlines cannot target reserved system module " & q.module,
      )
      return
    if q.stopDeadlineMs.isSome:
      st.cfg.stopDeadlines.byModule[q.module] =
        initDuration(milliseconds = int64(q.stopDeadlineMs.get))
    else:
      st.cfg.stopDeadlines.byModule.del(q.module)
  else:
    if q.instance == LoaderInstanceId or
        (not st.orchestrator.isNil and q.instance == st.orchestrator.id) or
        (st.authorityMode and q.instance == st.cfg.authority.get.instance):
      q.reply.answerError(
        ecInvalidParams, "stop_deadlines cannot target system instance " & q.instance
      )
      return
    if q.stopDeadlineMs.isSome:
      if q.instance notin st.instances:
        q.reply.answerError(
          ecInvalidParams, "stop_deadlines names unknown instance " & q.instance
        )
        return
      st.cfg.stopDeadlines.byInstance[q.instance] =
        initDuration(milliseconds = int64(q.stopDeadlineMs.get))
    else:
      st.cfg.stopDeadlines.byInstance.del(q.instance)
  q.reply.answer(Reply())

proc registerDeclaration(st: State, q: Request) =
  ## [SPEC CFG §7 l.256-260; RUNTIME §9.3.6; RDC-F5] Registers a new non-package
  ## declaration for subsequent `create_module` calls; strictly rejects mutating
  ## any existing declaration.
  if st.shuttingDown:
    q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    return
  var d = ModuleDeclaration(
    record: q.record, configuration: q.configuration, persistentState: q.persistentState
  )
  if d.record.pendingPackage.isSome:
    q.reply.answerError(
      ecInvalidParams,
      "runtimeRegisterDeclaration only accepts non-package declarations",
    )
    return
  checkRecord(d.record).isOkOr:
    q.reply.answerError(ecInvalidParams, "declaration: " & error)
    return
  if d.record.module == LoaderModuleName or d.record.binding == LoaderBindingId or
      d.record.module == AuthorityModule or d.record.module.startsWith("logos_"):
    q.reply.answerError(
      ecInvalidParams,
      "declaration " & d.record.module & " names a reserved system module",
    )
    return
  if d.record.strategy == stDirectStatic:
    var foundStatic = false
    for reg in st.cfg.statics:
      if reg.binding == d.record.binding:
        foundStatic = true
        break
    if not foundStatic:
      q.reply.answerError(
        ecInvalidParams,
        "declaration " & d.record.module & " names unregistered static binding " &
          d.record.binding,
      )
      return
  if d.record.strategy == stHostedDynamic:
    if st.shared.hosts == nil:
      q.reply.answerError(
        ecInvalidParams,
        "declaration " & d.record.module & ": hosted_dynamic requires module_host",
      )
      return
    checkHostedRules(st.cfg.routing, @[d.record.module]).isOkOr:
      q.reply.answerError(
        ecInvalidParams, "declaration " & d.record.module & ": " & error
      )
      return
  if d.persistentState and st.cfg.stateRoot.isNone:
    q.reply.answerError(
      ecInvalidParams,
      "declaration " & d.record.module & ": persistent_state needs state_root",
    )
    return
  if d.configuration.isSome:
    d.record.configuration = Opt.some(d.configuration.get.digest)
  elif d.record.configuration.isSome:
    q.reply.answerError(
      ecInvalidParams,
      "declaration " & d.record.module &
        ": configuration digest without accepted declaration",
    )
    return
  for ex in st.cfg.declarations:
    if ex.record.module == d.record.module:
      if ex == d:
        q.reply.answer(Reply())
        return
      q.reply.answerError(
        ecInvalidParams,
        "declaration for module " & d.record.module &
          " already exists and cannot be mutated",
      )
      return
  st.cfg.declarations.add(d)
  q.reply.answer(Reply())

proc provisionConfig(st: State, x: Inst, value: openArray[byte]): Opt[EngineError] =
  ## [SPEC CONFIG §4 l.141; G141, G1366] A protected provisioning input accepted
  ## while `x` exists: a complete staged-value mutation, written before it
  ## counts. It is not promoted, whatever the running realization was told in
  ## another way: the current value is the one a startup or an
  ## `apply_configuration` applied (§3 l.106), and a staged one changes no
  ## running behavior (l.120). The next startup selects it and promotes it once
  ## ready (§6), also after a crash. The value accepted last is not staged again
  ## while it is still what the next startup would use; after a Runtime Control
  ## replacement it is.
  let b = x.config.binding
  let root = checkValue(
    b.digest, b.document, b.root, b.commitment.subtreeRoot, value,
    st.shared.payloadDepth,
  ).valueOr:
    return Opt.some(
      engineError(
        ecInvalidParams,
        "instance " & x.id & ": the configuration is not a complete value of " & b.root,
      )
    )
  let next =
    case x.config.select
    of selStaged:
      x.config.staged
    of selCurrent:
      x.config.current
    of selNone, selIneligible:
      Opt.none(ValueRecord)
  if x.config.lastProvisioned == Opt.some(root) and next.isSome and
      next.get.valueRoot == root:
    return Opt.none(EngineError)
  if not x.config.canMutate:
    return Opt.some(
      engineError(
        ecModule, "the configuration revision of instance " & x.id & " is exhausted"
      )
    )
  let blob = newBlob(value)
  defer:
    drop(blob)
  var staged = x.config.withStaged(blob, root, pvProtectedProvisioning)
  staged.lastProvisioned = Opt.some(root)
  if not staged.admissible:
    return Opt.some(
      engineError(
        ecModule,
        "the provisioned configuration of instance " & x.id &
          " would not fit a get_configuration response",
      )
    )
  st.persistConfig(x, staged)

proc updateProvisionedConfig(st: State, q: Request) =
  ## The host's own update of a provisioned configuration. `instance` empty:
  ## the orchestration instance's, after `runtimeUpdateOrchestration` told the
  ## running one its new settings (RDC-F5; nothing to keep when it has no
  ## configuration), while S5's denial of `update_configuration` stays. Any
  ## other instance is one the host configuration declares: what Runtime
  ## Control created keeps to Runtime Control's own operations.
  if st.shuttingDown:
    q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    return
  var x = st.orchestrator
  if q.instance.len == 0:
    if x.isNil or not x.configurable:
      q.reply.answer(Reply())
      return
  else:
    let named = st.instances.getOrDefault(q.instance)
    let refusal =
      if named.isNil or not named.configured:
        "is not an instance of the host configuration"
      elif named == x:
        "is the orchestration instance, whose settings have their own update"
      elif named.mismatched:
        "is retained under another declaration"
      elif not named.configurable:
        "has no configuration"
      else:
        ""
    if refusal.len > 0:
      q.reply.answerError(ecInvalidParams, q.instance & " " & refusal)
      return
    x = named
  let failed = st.provisionConfig(x, q.payload)
  if failed.isSome:
    q.reply.answerError(failed.get.code, failed.get.message)
    return
  q.reply.answer(Reply())

proc remoteHello(st: State, q: Request) =
  ## [SPEC RUNTIME l.1691-1699, l.2738-2747; G413] Admits a remote Runtime
  ## Control connection whose Hello the remote judge checked (the peer, the
  ## token's ownership): bound to the forwarded consumer `origin` while its
  ## listener (`payload`) is enabled and serves Runtime Control. Anything
  ## else is NOT_AUTHORISED; a Runtime shutting down is NOT_READY.
  let consumer = q.origin.instance
  if not consumer.isForwarded or not st.remote.servesRc(q.payload):
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if st.shuttingDown:
    q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    return
  inc st.remoteNext
  let token = "remote-" & $st.remoteNext
  st.remoteConns[token] =
    RemoteConn(inst: Inst(id: consumer, state: msReady), key: q.payload)
  q.reply.answer(Reply(id: token))

proc remoteClosed(st: State, q: Request) =
  ## [G413, 5-7b] A remote Runtime Control connection ended: its consumer binds
  ## nothing more and its remote RC subscriptions are cleaned up. [G414] A
  ## remote provider session's connection ended: the session ends, and its leg
  ## with it (TRANSPORT l.1276-1277).
  let rs = st.remoteSessions.getOrDefault(q.attempt)
  if rs != nil:
    st.endRemoteSession(rs, "its connection closed", close = false)
  else:
    let adm = st.openAdmissions.getOrDefault(q.attempt)
    if adm != nil:
      let cause =
        if st.wallNow >= adm.validUntilWallMs or st.monoNow >= adm.monoDeadline:
          rfAuthorityExpired
        else:
          rfAuthorityRevoked
      st.withdrawOpenAdmission(
        adm,
        cause,
        closeConn = false,
        why = (if cause == rfAuthorityRevoked: "its connection closed" else: ""),
      )
    st.clearRemoteRcSubs(q.attempt)
    st.remoteConns.del(q.attempt)
  q.reply.answer(Reply())

proc remoteRouteHello(st: State, q: Request) =
  ## [SPEC RUNTIME l.2771-2787; TRANSPORT §8.1.1 l.1030-1047, §8.4
  ## l.1192-1199, l.1270-1274; LDR §5.4; G414, G417] A provider session's
  ## Hello, relayed by the listener process at `payload` from the Runtime it
  ## authenticated (`instance`). `acceptRemoteHello` judges it in TRANSPORT
  ## §3.1's order against the listener and that source Runtime; before the
  ## ticket is redeemed the route must be ready and usable, all three
  ## conditions must still hold (the listener enabled, the export enabled, the
  ## decision), its scope must permit no marked method, and the provider's
  ## endpoint must serve. The redemption binds the session to the
  ## connection's channel binding; then a local ticket for the provider's
  ## endpoint is minted for the leg, under the same decision and expiry.
  let key = q.payload
  if st.shuttingDown:
    q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    return
  var target: ServedEndpoint
  var routeId = ""
  var judged = ""
    ## [SPEC RUNTIME l.3151-3154; G570] the route of a ticket that validated
    ## for this listener and Runtime: only then may a refusal name it
  let check: HelloCheck = proc(b: RouteBinding): Result[void, HelloFailure] =
    judged = b.route
    let r = st.route(b.route)
    if r != nil:
      st.expireIfDue(r)
    # [G570] Which condition failed, for this Runtime's record only: the
    # answer is the one NOT_AUTHORISED (TRANSPORT l.993-997).
    var cause = ""
    if r == nil or r.mode != rmRemoteTransport or r.listener != key or
        r.consumer.forwardedParts.runtime != q.instance:
      cause = "no such route"
    elif r.state != rtReady:
      cause =
        "the route is " & $r.state &
        (if r.failure.isSome: " (" & $r.failure.get & ")" else: "")
    elif r.reauth != raNone:
      cause = "the route awaits reauthorization"
    elif st.authorityMode and b.decision != r.decisionId:
      # [SPEC TRANSPORT §8.1.1] As at a renewal: a ticket is good for the
      # decision it was issued under only.
      cause = "its decision was replaced"
    var l = Opt.none(ListenerEntry)
    if cause.len == 0:
      l = st.remote.listener(key)
      if l.isNone or not st.remote.enabledListener(key):
        cause = "the listener is disabled"
      elif not st.remote.usableExport(key, r.provider):
        cause = "the provider is not exported"
    if cause.len == 0 and
        refusesMarked(profileOf(l.get.record.address), r.access, r.selected):
      cause = "the route's scope permits a marked method"
    if cause.len == 0:
      let p = st.instances.getOrDefault(r.providerInstance)
      target = st.sv.endpoints.getOrDefault(r.endpoint.get(0))
      if not (
        p != nil and p.state == msReady and target != nil and target.state == esServing and
        p.id & "/" & p.current == target.realization
      ):
        cause = "the provider is not serving"
    if cause.len > 0:
      return err(
        HelloFailure(
          code: ecNotAuthorised,
          reason: HelloReason.hrState,
          msg: NotAuthorisedMessage,
          cause: cause,
        )
      )
    routeId = r.id
    ok()
  let est = acceptRemoteHello(
    listenerEndpoint(key),
    q.instance,
    st.tickets,
    q.hello,
    st.monoNow,
    st.sv.limits,
    check,
  )
  if est.isErr:
    # [SPEC RUNTIME l.3140-3154; G417, G570] The cause and the authenticated
    # source Runtime; the route only once its ticket validated here. Never the
    # ticket (l.2919). The answer is the failure's own code and text.
    let e = est.error
    st.diagnose(
      "a remote session Hello from Runtime " & q.instance &
        (if judged.len > 0: " for route " & judged else: "") & " was refused (" &
        $e.reason & (if e.cause.len > 0: ": " & e.cause else: "") & ")"
    )
    q.reply.answerError(e.code, e.msg)
    return
  inc st.remoteNext
  let token = "rs-" & $st.remoteNext
  let b = est.get.binding
  let leg = legBindingOf(b, target.callee.endpoint, target.module, token)
  let t = st.tickets.issue(leg, st.monoNow, leg.expires.get(high(int64)))
  var hello = Opt.none(seq[byte])
  if t.isOk:
    let h = helloRequest(target.module, t.get, b.contract)
    if h.isOk:
      hello = Opt.some(h.get)
  if hello.isNone:
    # [IMPL] The remote ticket is spent: the consumer renews for another.
    discard st.tickets.revoke(
      proc(x: RouteBinding): bool =
        x.leg == token
    )
    st.diagnose("no local leg could be made for a session of route " & routeId)
    q.reply.answerError(ecModule, "the provider's endpoint cannot be reached")
    return
  let wallExp =
    if b.validUntil.isSome and b.validUntil.get > 0:
      Opt.some(uint64(b.validUntil.get))
    else:
      Opt.none(uint64)
  st.remoteSessions[token] = RemoteSession(
    token: token,
    route: routeId,
    key: key,
    binding: b,
    channel: q.channel,
    certDeadlineMs: q.certDeadlineMs,
    expiresAtWallMs: wallExp,
  )
  st.diagnose(
    "remote session " & token & " of route " & routeId & " admitted for " &
      consumerLabel(st.runtimeId, b.consumer)
  )
  q.reply.answer(Reply(id: token, bytes: hello.get, legPath: target.ep.path))

func validateRemoteRenewalBinding*(
    rs: RemoteSession, tb: RouteBinding, key: openArray[byte]
): bool =
  ## [SPEC TRANSPORT §3.5, §8.1.1; RUNTIME §9.3.16] Parameterized binding check
  ## for established remote provider SessionRenewal tickets. Phase 3D Open
  ## Admission extends this single hook to verify admission/export binding.
  if rs == nil or rs.key != key:
    return false
  if tb.route != rs.route or tb.consumer != rs.binding.consumer or
      tb.provider != rs.binding.provider or tb.contract != rs.binding.contract or
      tb.endpoint != listenerEndpoint(rs.key) or
      tb.sourceRuntime != rs.binding.sourceRuntime or
      tb.openAdmissionToken != rs.binding.openAdmissionToken or
      tb.access != rs.binding.access:
    return false
  true

proc remoteRouteRenew(st: State, q: Request) =
  ## [SPEC TRANSPORT §3.5, §8.1.1; RUNTIME §9.3.16] Target-side SessionRenewal
  ## on an established remote provider session: validates predecessor bounds,
  ## ticket constraints, route/listener/export/provider readiness, computes
  ## capped wall + monotonic successor expiry, evaluates active subscriptions,
  ## atomically consumes the ticket, replaces session authorization, and
  ## immediately ends any newly-disallowed active subscriptions with
  ## SubscriptionEnd(NOT_AUTHORISED). On refusal, preserves the predecessor
  ## session intact up to its original bound.
  if st.shuttingDown:
    q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    return
  let rs = st.remoteSessions.getOrDefault(q.attempt)
  if rs == nil or rs.ended or rs.key != q.payload:
    q.reply.answerError(ecNotReady, "the remote provider session is not active")
    return
  let s =
    if rs.leg.isSome:
      st.sv.session(ConnId(rs.leg.get))
    else:
      nil
  if s == nil or s.ended or s.draining:
    q.reply.answerError(ecNotReady, "the provider session is closing")
    return
  let monoNow = st.monoNow
  let wallNow = st.wallNow
  # [SPEC RUNTIME §9.3.16 l.3612] Must replace strictly before predecessor
  # expiry on both wall and monotonic clocks, and before TLS cert deadline.
  if (s.endsAt.isSome and monoNow >= s.endsAt.get) or
      (rs.expiresAtWallMs.isSome and wallNow >= rs.expiresAtWallMs.get) or
      (rs.certDeadlineMs.isSome and wallNow >= rs.certDeadlineMs.get):
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
    return
  # [SPEC TRANSPORT §8.1.1 l.1131] Look up ticket without consuming it first.
  let validated = st.tickets.validate(q.hello, monoNow)
  if validated.isErr:
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
    return
  let tb = validated.get
  if not validateRemoteRenewalBinding(rs, tb, q.payload):
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
    return
  var openAdm: OpenAdmission = nil
  if rs.binding.openAdmissionToken.len > 0:
    if st.openAdmissionDisabled:
      q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
      return
    openAdm = st.openAdmissions.getOrDefault(rs.binding.openAdmissionToken)
    if openAdm.isNil or openAdm.closed:
      q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
      return
    st.expireOpenAdmissionIfDue(openAdm)
    if openAdm.closed or openAdm.reauth != raNone:
      q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
      return
  let r = st.route(rs.route)
  if r == nil or r.mode != rmRemoteTransport or r.listener != rs.key:
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
    return
  st.expireIfDue(r)
  if r.state != rtReady:
    let code =
      if r.state == rtRevoked and r.endCode == ecNotAuthorised:
        ecNotAuthorised
      else:
        ecNotReady
    q.reply.answerError(code, "the route is " & $r.state)
    return
  if r.reauth == raFailed:
    q.reply.answerError(ecModule, "route authority is indeterminate")
    return
  if r.reauth != raNone:
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
    return
  let l = st.remote.listener(rs.key)
  if l.isNone or not st.remote.enabledListener(rs.key) or
      not st.remote.usableExport(rs.key, r.provider):
    q.reply.answerError(ecNotReady, "the remote listener or export is not enabled")
    return
  if refusesMarked(profileOf(l.get.record.address), r.access, r.selected):
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
    return
  let p = st.instances.getOrDefault(r.providerInstance)
  let target = st.sv.endpoints.getOrDefault(r.endpoint.get(0))
  if p == nil or p.state != msReady or target == nil or target.state != esServing or
      p.id & "/" & p.current != target.realization:
    q.reply.answerError(ecNotReady, "the provider is not serving")
    return
  if openAdm != nil and not p.acceptsAdmissionReference:
    st.withdrawOpenAdmission(openAdm, rfAuthorityRevoked)
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
    return
  if st.authorityMode and tb.decision != r.decisionId:
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
    return
  # [SPEC RUNTIME §9.3.16 l.3612-3619] Effective successor wall expiry &
  # monotonic bound (no overflow, no elapsed bound, capped by cert notAfter).
  if tb.validUntil.isNone or tb.validUntil.get <= 0:
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
    return
  var succWallMs = uint64(tb.validUntil.get)
  if r.expiresAt.isSome:
    succWallMs = min(succWallMs, r.expiresAt.get)
  if rs.certDeadlineMs.isSome:
    succWallMs = min(succWallMs, rs.certDeadlineMs.get)
  if succWallMs <= wallNow:
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
    return
  let remWallMs = succWallMs - wallNow
  let maxMs = uint64(high(int64) - monoNow) div 1_000_000'u64
  if remWallMs > maxMs:
    q.reply.answerError(ecModule, "successor validity interval overflows")
    return
  var succMono = monoNow + int64(remWallMs) * 1_000_000'i64
  if tb.expires.isSome:
    succMono = min(succMono, tb.expires.get)
  if r.monoDeadline.isSome:
    succMono = min(succMono, r.monoDeadline.get)
  if succMono <= monoNow:
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
    return
  # Evaluate active subscriptions BEFORE atomic ticket redemption so async CA
  # evaluation can park `st.op` without double-consuming the ticket.
  var activeEvents: seq[string]
  var seenEvents: HashSet[string]
  for evName in s.subs.values:
    if evName notin seenEvents:
      seenEvents.incl(evName)
      activeEvents.add(evName)
  var subAns: seq[AuthzAnswer]
  if activeEvents.len > 0:
    var subReqs: seq[AuthzRequest]
    for evName in activeEvents:
      let decl = r.selected.eventRoot(evName)
      let declBytes =
        if decl.isSome:
          @(decl.get)
        else:
          newSeq[byte]()
      subReqs.add(
        AuthzRequest(
          action: aaSubscribeEvent,
          operation: evName,
          consumer: r.consumer,
          target: r.provider,
          provider: r.provider,
          route: r.id,
          module: r.selected.module,
          contract: @(r.selected.root),
          declaration: declBytes,
          fresh: true,
        )
      )
    subAns = st.decide(subReqs).valueOr:
      return
  # [SPEC TRANSPORT §8.1.1 l.1139-1144] Atomic ticket consumption & replacement.
  let nowMono2 = st.monoNow
  let nowWall2 = st.wallNow
  if rs.ended or s.ended or s.draining or r.state != rtReady:
    q.reply.answerError(ecNotReady, "the session or route is no longer ready")
    return
  if (s.endsAt.isSome and nowMono2 >= s.endsAt.get) or
      (rs.expiresAtWallMs.isSome and nowWall2 >= rs.expiresAtWallMs.get) or
      (rs.certDeadlineMs.isSome and nowWall2 >= rs.certDeadlineMs.get) or
      nowWall2 >= succWallMs or nowMono2 >= succMono:
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
    return
  let redeemed = st.tickets.redeem(q.hello, nowMono2)
  if redeemed.isErr:
    q.reply.answerError(ecNotAuthorised, NotAuthorisedMessage)
    return
  rs.binding = redeemed.get
  rs.expiresAtWallMs = Opt.some(succWallMs)
  s.endsAt = Opt.some(succMono)
  # Immediately enforce narrowed event authority on active subscriptions.
  for i, evName in activeEvents:
    if not r.allowsSubscribe(evName) or (i < subAns.len and not subAns[i].allows):
      st.endServed(s, evName)
  q.reply.answer(Reply(generation: succWallMs))

proc describeProvider(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME §2.4 l.422-432; CA l.251-255] The exact call surface
  ## validated at the provider's last bind. Order: a foreign Runtime id
  ## (INVALID_PARAMS, RUN-0091); the provider and the method's authority over
  ## it (one non-revealing NOT_AUTHORISED, RUN-0093); a `discover` decision
  ## for each exact contract (CAP-0042, CAP-0043), asked before readiness so a
  ## caller without them never learns whether it was bound (RUNTIME
  ## l.1267-1268); then readiness: never bound is NOT_READY (l.624).
  ## [SPEC RUNTIME l.2765-2767; G413] A forwarded consumer discovers only a
  ## provider with an enabled export through an enabled listener: any other
  ## is the same NOT_AUTHORISED as an unknown one.
  let p = q.rc.describe.provider
  if p.runtime_instance_id.isSome and p.runtime_instance_id.get != st.runtimeId:
    q.reply.answerError(ecInvalidParams, "the provider names another Runtime")
    return
  # [IMPL] An initializer: without one, the `nil` below is a plain store under
  # ORC and the provider's instance keeps the reference the loop gave `owner`
  # (nim-lang/Nim#26725; upstream ISSUES.md 131).
  var owner: Inst = nil
  for y in st.instances.values:
    if y.providerId.len > 0 and y.providerId == p.provider:
      owner = y
  var fac: Facade = st.facades.getOrDefault(p.provider)
  if x.id.isForwarded and not st.remote.exportedThroughEnabled(p.provider):
    owner = nil
    fac = nil
  if owner.isNil and fac.isNil and st.authorityMode:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  let targetModule = if fac != nil: fac.module else: owner.moduleOf
  st.require(
    q,
    AuthzRequest(
      action: aaObserve,
      operation: $rmDescribeProvider,
      consumer: x.id,
      target: p.provider,
      provider: p.provider,
      providerSelector: true,
      module: targetModule,
    ),
  )
  if owner.isNil and fac.isNil:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if fac != nil:
    let contracts =
      if fac.reflected.surfaceContracts.len > 0:
        fac.reflected.surfaceContracts
      else:
        facadeAllContracts(fac)
    var reqs: seq[AuthzRequest]
    for c in contracts:
      reqs.add(
        AuthzRequest(
          action: aaDiscover,
          operation: $rmDescribeProvider,
          consumer: x.id,
          target: p.provider,
          provider: p.provider,
          module: fac.module,
          contract: @c,
        )
      )
    let d = st.decide(reqs).valueOr:
      return
    for i, a in d:
      if not a.allows:
        q.reply.answerError(ecNotAuthorised, "not authorised")
        return
      if a.source == psAuthority:
        let shown = providersOf(a, st.requestBytes(reqs[i]), st.runtimeId)
        if shown.isSome and p.provider notin shown.get:
          q.reply.answerError(ecNotAuthorised, "not authorised")
          return
    st.requireReady(q)
    let (fst, _, _) = facadeState(fac, st.monoNow, st.facadeFreshnessMs)
    if fst != msReady or fac.reflected.surface.len == 0:
      q.reply.answerError(
        ecNotReady, "the facade provider has no fresh validated surface"
      )
      return
    q.reply.answerEncoded(
      encode(
        LogosNSRuntimeControlDescribeProviderResponse(
          provider: st.providerOf(p.provider), surface: fac.reflected.surface
        )
      )
    )
    return
  # Before any bind, the contracts its record expects (the surface it can be
  # bound with); after, the exact contracts of the validated surface.
  var contracts = owner.surfaceContracts
  if owner.surface.len == 0:
    contracts.setLen(0)
    if owner.record.primaryContract.isSome:
      contracts.add(owner.record.primaryContract.get)
    for c in owner.record.implements:
      contracts.add(c)
    # [SPEC CA l.293-305; G394 r15] One `discover` decision per earlier view
    # too: a consumer whose rules name only the current contract is refused
    # once the provider states one.
    for c in owner.record.extends:
      contracts.add(c)
  var reqs: seq[AuthzRequest]
  for c in contracts:
    reqs.add(
      AuthzRequest(
        action: aaDiscover,
        operation: $rmDescribeProvider,
        consumer: x.id,
        target: p.provider,
        provider: p.provider,
        module: owner.record.module,
        contract: @c,
      )
    )
  let d = st.decide(reqs).valueOr:
    return
  for i, a in d:
    if not a.allows:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
    if a.source == psAuthority:
      # [SPEC CA l.293] A discover allow may disclose fewer providers.
      let shown = providersOf(a, st.requestBytes(reqs[i]), st.runtimeId)
      if shown.isSome and p.provider notin shown.get:
        q.reply.answerError(ecNotAuthorised, "not authorised")
        return
  st.requireReady(q)
  if owner.surface.len == 0:
    q.reply.answerError(ecNotReady, "the provider has not been bound")
    return
  q.reply.answerEncoded(
    encode(
      LogosNSRuntimeControlDescribeProviderResponse(
        provider: st.providerOf(p.provider), surface: owner.surface
      )
    )
  )

proc settingsAnswer(st: State, q: Request, y: Inst, update: bool) =
  let address = st.addressOf(y.id)
  if update:
    q.reply.answerEncoded(
      encode(
        LogosNSRuntimeControlUpdatePermissionSettingsResponse.accepted(
          LogosNSRuntimeControlUpdatePermissionSettingsResponseARMapStateTargetMap(
            target: address, state: y.settings.toRc
          )
        )
      )
    )
  else:
    q.reply.answerEncoded(
      encode(
        LogosNSRuntimeControlGetPermissionSettingsResponse(
          target: address, state: y.settings.toRc
        )
      )
    )

proc profiledSettings(st: State, q: Request, x: Inst) =
  ## [SPEC RUNTIME §9.3 l.2450-2532; I93; plan §2.4; l.1826-1833] Under a
  ## selected profile, in this order: an unordered or repeated array
  ## (INVALID_PARAMS without detail, RUN-1141; step 3, reading R3); the
  ## caller and the target (`localTarget`: authority over the exact target,
  ## RUN-0473; another Runtime's target INVALID_PARAMS without detail, G228,
  ## RUN-0910); for a read, readiness. For an update: a setting the profile
  ## does not define or admit (INVALID_PARAMS without detail, RUN-0892), the
  ## revision (RUN-0474), the bound Loader (NOT_READY, G253 (K37)),
  ## readiness, a repeat (RUN-0475), and a new replacement: saved, published
  ## and reconciled (G281, G285), all before the reply (RUN-0477). Intent,
  ## its origin and the execution revision are not touched (RUN-0481); a
  ## failed replacement of an `unloaded` instance sets its `failure` (R7), an
  ## execution change.
  let update = q.rc.m == rmUpdatePermissionSettings
  let target = if update: q.rc.updateSettings.target else: q.rc.getSettings.target
  let xs =
    if update:
      fromRc(q.rc.updateSettings.permissions)
    else:
      @[]
  if checkOrder(xs).isErr:
    q.reply.answerError(ecInvalidParams, "the permission settings are not valid")
    return
  let y = st.localTarget(
    q, x, target, (if update: aaLifecycle else: aaObserve), $q.rc.m
  ).valueOr:
    return
  if not update:
    st.requireReady(q)
    st.settingsAnswer(q, y, update)
    return
  let req = q.rc.updateSettings
  if st.profile.checkDefined(xs).isErr:
    q.reply.answerError(ecInvalidParams, "the permission settings are not valid")
    return
  if req.expected_revision != y.settings.revision:
    # [SPEC RUNTIME l.1818-1819] settings write before they are adopted, so the
    # revision held is the one written
    q.reply.answerTyped(recStaleRevision, Opt.some(y.settings.revision))
    return
  if st.isLoader(y) and st.ldr.bound:
    # [IMPL-DECISION G253 (K37)] Reconciliation would stop it, which is
    # refused while it is bound (decision 5).
    q.reply.answerError(
      ecNotReady,
      "the Module Loader's permission settings cannot change while it is bound",
    )
    return
  st.requireReady(q)
  if y.settings.repeats(xs):
    st.settingsAnswer(q, y, update)
    return
  var next = y.settings.replaced(xs, st.remainsOf(y), st.profile, y.record.placement)
  if y.activeHostGroup.isSome and y.installed.isSome and next.application == saPending:
    # [AMEND RUNTIME §9.3.10; HG-13] For a running group member: widening (or
    # keeping coverage of) the group's fixed creation-time controls does not
    # widen the host and does not require stopping the member; narrowing below
    # the group's controls reconciles by stopping only this member.
    if controlsCovered(st.profile, xs, y.installed.get) and
        not st.profile.inactive(xs, y.record.placement) and
        st.profile.missingFor(xs, y.record.placement).len == 0:
      next.application = saApplied
  let failed = st.persistSettings(y, next)
  if failed.isSome:
    q.reply.answerError(failed.get.code, failed.get.message)
    return
  case next.application
  of saPending:
    # [SPEC RUNTIME l.2518 (RUN-1142); RUN-0914, RUN-1066; G281] Stop the
    # realization: a running realization is stopped as an enforcement stop with
    # no classification, intent and origin kept, asking no stop grant (CA
    # l.334-335); a stop or cleanup already running is awaited. The engine
    # never restarts it (RUN-0915).
    y.reconciling = true
    if y.state in {msLoaded, msReady}:
      st.stopInstance(y, nil, keepIntent = true, enforcement = true)
    st.settleSettings(y)
  of saFailed:
    if y.state == msUnloaded:
      y.failure = Opt.some(Failure(kind: fkPermissionEnforcementFailed))
      st.commit(y)
  of saApplied:
    discard
  st.settingsAnswer(q, y, update)

proc permissionSettings(st: State, q: Request, x: Inst) =
  ## [IMPL-DECISION G229] The constant form RUNTIME l.2462 and l.2468 give
  ## when no permission profile is selected: every local instance has
  ## revision 1, no permission and `applied` (l.2472: it grants nothing); a
  ## replacement naming any permission names an unknown definition
  ## (INVALID_PARAMS without detail, l.2462); an empty replacement at revision
  ## 1 gives the existing state (l.2512). Nothing is stored. Under a profile:
  ## `profiledSettings`.
  if st.profiled:
    st.profiledSettings(q, x)
    return
  let update = q.rc.m == rmUpdatePermissionSettings
  let target = if update: q.rc.updateSettings.target else: q.rc.getSettings.target
  if update and checkOrder(fromRc(q.rc.updateSettings.permissions)).isErr:
    # [SPEC RUNTIME l.2461; l.1828] step 3, before the target
    q.reply.answerError(ecInvalidParams, "the permission settings are not valid")
    return
  let y = st.localTarget(
    q, x, target, (if update: aaLifecycle else: aaObserve), $q.rc.m
  ).valueOr:
    return
  if update:
    let req = q.rc.updateSettings
    if req.permissions.len > 0:
      q.reply.answerError(
        ecInvalidParams, "no permission definition is known to this Runtime"
      )
      return
    if req.expected_revision != 1:
      # a constant profile's settings stay at revision 1
      q.reply.answerTyped(recStaleRevision, Opt.some(1'u64))
      return
  st.requireReady(q)
  let state = LogosNSRuntimeControlPermissionSettingsState(
    revision: 1,
    application: LogosNSRuntimeControlPermissionSettingsStateApplicationChoice(
      kind: LogosNSRuntimeControlPermissionSettingsStateApplicationChoiceKind.Applied
    ),
  )
  let address = LogosNSRuntimeModuleInstanceAddress(
    runtime_instance_id: st.runtimeId, module_instance_id: y.id
  )
  if update:
    q.reply.answerEncoded(
      encode(
        LogosNSRuntimeControlUpdatePermissionSettingsResponse.accepted(
          LogosNSRuntimeControlUpdatePermissionSettingsResponseARMapStateTargetMap(
            target: address, state: state
          )
        )
      )
    )
  else:
    q.reply.answerEncoded(
      encode(
        LogosNSRuntimeControlGetPermissionSettingsResponse(
          target: address, state: state
        )
      )
    )

# Module configuration operations (CONFIG §5; DECISIONS I87) ------------------------
#
# [SPEC RUNTIME l.1824-1833; CONFIG l.203, l.303-305] Each operation checks,
# in order: the caller's association; a target on another Runtime
# (INVALID_PARAMS, G228); the method's own authority over the exact target,
# an unknown target answered as a refused one (CFG-0057); CONFIG's table rows
# in their order, the revision after the first; for a mutation, frame size
# (CONFIG l.198) and revision headroom (RUNTIME l.1812, row 7); readiness;
# the write.

proc configTarget(
    st: State,
    q: Request,
    x: Inst,
    target: LogosNSRuntimeModuleInstanceAddress,
    action: AuthzAction,
): Opt[Inst] =
  ## [SPEC RUNTIME l.1829] The target (step 4); each caller tests readiness
  ## after its own rows (l.1832).
  let y = st.localTarget(q, x, target, action, $q.rc.m).valueOr:
    return Opt.none(Inst)
  Opt.some(y)

func noBinding(): EngineError =
  ## [SPEC CONFIG §5 l.194 (CFG-0006)] without detail
  engineError(ecInvalidParams, "the module instance has no configuration binding")

proc updateRefusal(
    y: Inst,
    expectedRevision: uint64,
    expected: LogosNSModuleConfigurationSchemaCommitment,
): Opt[EngineError] =
  ## [SPEC CONFIG §5 l.192-195] Row 1 (no binding), the revision check
  ## (`stale-revision`), and row 2 (schema commitment), in order, without detail.
  if not y.configurable:
    return Opt.some(noBinding())
  if expectedRevision != y.config.revision:
    # [G19; CFG-0059; RUNTIME l.1818-1819] configuration writes before it adopts
    return Opt.some(typedError(recStaleRevision, Opt.some(y.config.revision)))
  let c = fromRc(expected)
  if c.isErr or c.get != y.config.binding.commitment:
    # [G21, revised B2]
    return Opt.some(
      engineError(
        ecVersionMismatch, "the expected schema commitment is not the accepted one"
      )
    )
  Opt.none(EngineError)

proc commitConfig(st: State, q: Request, y: Inst, next: ConfigState) =
  ## A Runtime Control mutation: frame size (CONFIG §5's last row, l.198,
  ## INVALID_PARAMS without detail), headroom (RUNTIME l.1812, row 7, before
  ## readiness, l.1831-1832), readiness, the write, then the commit and its
  ## event; answered with the state.
  if not next.admissible:
    q.reply.answerError(
      ecInvalidParams,
      "the configuration state would not fit a get_configuration response",
    )
    return
  if not y.config.canMutate:
    q.reply.answerError(ecModule, "the configuration revision is exhausted")
    return
  st.requireReady(q)
  let refused = st.persistConfig(y, next)
  if refused.isSome:
    q.reply.answerError(refused.get.code, refused.get.message)
    return
  q.reply.answer(Reply(config: retained(y.config)))

proc configSummary(st: State, q: Request, x: Inst) =
  ## [SPEC CONFIG §5 l.176-177] Metadata only (CFG-0058); without a binding,
  ## `{state_revision: 0}` [G235 interim (TL-09)].
  let y = st.configTarget(q, x, q.rc.cfgTarget, aaObserve).valueOr:
    return
  st.requireReady(q)
  let state = (if y.configurable: summary(y.config) else: summaryWithout())
  q.reply.answerEncoded(
    encode(
      LogosNSRuntimeControlGetConfigurationSummaryResponse(
        target: st.addressOf(y.id), state: state
      )
    )
  )

proc configRead(st: State, q: Request, x: Inst) =
  ## [SPEC CONFIG §5 l.174-175, l.178-179] `get_configuration_schema` and
  ## `get_configuration`: one snapshot, whose blobs the caller's thread
  ## encodes and drops (CFG-0061).
  let y = st.configTarget(q, x, q.rc.cfgTarget, aaObserve).valueOr:
    return
  if not y.configurable:
    q.reply.answerError(noBinding().code, noBinding().message)
    return
  st.requireReady(q)
  q.reply.answer(Reply(config: retained(y.config)))

proc configUpdate(st: State, q: Request, x: Inst) =
  ## [SPEC CONFIG §5 l.180-216] Row 1, the revision check, and row 2 here. A
  ## `stage` ends phase 1 with
  ## the binding and the decisions' conditions: its value is validated on
  ## the caller's thread, then committed by `configCommit` (I87 §2.7), which
  ## tests readiness after every row, so phase 1 does not. A `discard` is one
  ## step; with nothing staged it changes nothing (l.210).
  let u = q.rc.cfgUpdate
  let y = st.configTarget(q, x, u.target, aaLifecycle).valueOr:
    return
  let refused = y.updateRefusal(u.expectedRevision, u.expectedCommitment)
  if refused.isSome:
    q.answerFailure(refused.get)
    return
  if u.stage:
    var r = Reply(
      config: retained(y.config), generation: st.gen, invalidations: st.invalidations
    )
    if st.op != nil:
      for a in st.op.decided.values:
        r.answers.add(a)
    q.reply.answer(r)
    return
  if y.config.staged.isNone:
    st.requireReady(q)
    q.reply.answer(Reply(config: retained(y.config)))
    return
  st.commitConfig(q, y, y.config.discarded)

proc configCommit(st: State, q: Request) =
  ## [SPEC CONFIG §5; I87 §2.7 step 3; C31] Phase 2 of a `stage`. Phase 1's
  ## decisions are used again while they hold (same binding, no
  ## invalidation since, none past its end), else decided again; then every
  ## check runs again, so a mutation ordered in between makes this request
  ## stale. A value that is not one of the root carries its detail only to a
  ## caller that also holds `get_configuration_schema` authority over the
  ## target (CONFIG l.172, l.205).
  let x = st.caller(q).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  let u = q.rc.cfgUpdate
  if st.op != nil and st.op.passes == 0 and u.gen == st.gen and
      u.invalidations == st.invalidations:
    let now = st.wallNow
    var held = true
    for a in u.answers:
      if a.validUntil.isSome and now >= a.validUntil.get:
        held = false
    if held:
      for a in u.answers:
        st.op.decided[a.request.key] = a
  let y = st.configTarget(q, x, u.target, aaLifecycle).valueOr:
    return
  let refused = y.updateRefusal(u.expectedRevision, u.expectedCommitment)
  if refused.isSome:
    q.answerFailure(refused.get)
    return
  if u.mismatch:
    let d = st.decide(
      @[
        AuthzRequest(
          action: aaObserve,
          operation: $rmGetConfigurationSchema,
          consumer: x.id,
          target: y.id,
          instance: y.id,
          module: y.record.module,
        )
      ]
    ).valueOr:
      return
    q.reply.answer(
      Reply(
        error: Opt.some(
          engineError(
            ecInvalidParams, "the configuration value is not one of its schema"
          )
        ),
        schemaAllowed: d[0].allows,
      )
    )
    return
  st.commitConfig(
    q, y, y.config.withStaged(u.value, u.valueRoot, pvRuntimeControlUpdate)
  )

# Live reconfiguration (CONFIG §8; I87 step 9b) -----------------------------------

func applyDeadline(st: State): Duration =
  ## [IMPL-DECISION G61, fourth deadline]
  if st.cfg.applyDeadline == default(Duration):
    DefaultApplyDeadline
  else:
    st.cfg.applyDeadline

proc applyRefusal(y: Inst, expectedRevision: uint64): Opt[EngineError] =
  ## [SPEC CONFIG §8 l.299-306 (CFG-0093, CFG-0141, TXT-0418)] The first row
  ## of CONFIG §5's table, the revision, then §8's rows in order: a held
  ## realization whose binding is absent or not live is l.299's first row,
  ## before NOT_READY; an instance with no realization, or only a failed or
  ## lost one, is NOT_READY, having none to read (G171). INVALID_PARAMS
  ## carries no detail (CFG-0143). Nothing is invoked or changed on a refusal
  ## (CFG-0142). The Loader (row 6) and the revision's headroom (row 7,
  ## `canAdvance`) follow in `configApply` (RUNTIME l.1811-1812, l.1831).
  template refuse(code: ErrorCode, text: string) =
    return Opt.some(engineError(code, text))

  if not y.configurable:
    return Opt.some(noBinding())
  if expectedRevision != y.config.revision:
    # [RUNTIME l.1818-1819]
    return Opt.some(typedError(recStaleRevision, Opt.some(y.config.revision)))
  if y.config.staged.isNone:
    refuse(ecInvalidParams, "no configuration value is staged")
  if not y.config.binding.live:
    # [CFG-0090] a startup-only instance
    refuse(
      ecInvalidParams, "the configuration binding does not declare live reconfiguration"
    )
  let r = y.realization
  let held = r != nil and not (r.failed or r.lost or r.unresolved)
  if held and (not r.live or r.initCommitment.isNone):
    refuse(ecInvalidParams, "the realization has no live configuration binding")
  if y.state != msReady or not held:
    refuse(ecNotReady, "the module instance is not ready")
  if y.apply != nil:
    # [CFG-0095] at most one attempt per instance
    refuse(ecNotReady, "a configuration is already being applied")
  if not commitmentsAgree(
    y.config.binding.commitment, y.config.staged.get.commitment, r.initCommitment.get
  ):
    # [SPEC CONFIG l.301, l.258 (TXT-0416)] Only restored or inconsistent
    # state can differ while a binding is fixed for its instance (CONFIG §7);
    # the rule still applies to it.
    refuse(ecVersionMismatch, "the configuration schema commitments differ")
  Opt.none(EngineError)

proc configApply(st: State, q: Request, x: Inst) =
  ## [SPEC CONFIG §8 l.281-330; LOADER §8, §11] `apply_configuration`: the
  ## staged record is snapshotted as the attempted one (l.301-302) and its
  ## `configuration_input` handed to `_MODULE_apply_configuration` on a
  ## lifecycle worker (CFG-0092), under the apply deadline. The caller is
  ## answered once the outcome is established (`applied`, `applyExpired`).
  let r = q.rc.cfgApply
  let y = st.configTarget(q, x, r.target, aaLifecycle).valueOr:
    return
  let refused = y.applyRefusal(r.expected_state_revision)
  if refused.isSome:
    q.answerFailure(refused.get)
    return
  let staged = y.config.staged.get
  let rz = y.realization
  if rz.mechanism == mLoader:
    # [SPEC RUNTIME l.1811, row 6] the Loader, a required system service
    let refused = st.loaderRefusal(lmApplyConfiguration)
    if refused.isSome:
      q.reply.answerError(ecNotReady, refused.get)
      return
  if not y.config.canAdvance:
    # [SPEC RUNTIME l.1812, row 7] its promotion could not advance the
    # revision; the one-step headroom is [IMPL] (G234)
    q.reply.answerError(ecModule, "the configuration revision is exhausted")
    return
  st.requireReady(q)
  if rz.mechanism == mLoader:
    # [SPEC LOADER §8; plan §2.6] Through the Loader, which runs the hook on
    # the worker that calls it.
    let input = newBlob(encodeInput(staged))
    let bytes = applyBytes(y.id, rz.id, input.bytesOf).valueOr:
      drop(input)
      st.diagnose("the apply request of " & y.id & " cannot be encoded: " & error)
      q.reply.answerError(ecModule, "the configuration cannot be applied")
      return
    y.config.adopt(y.config.withAttempt(staged))
    y.apply = ApplyRun(
      reply: q.reply,
      valueRevision: staged.valueRevision,
      input: input,
      deadline: getMonoTime() + st.applyDeadline,
    )
    let id = st.callLoader(
      LoaderCall(kind: lcApply, inst: y),
      lmApplyConfiguration,
      bytes,
      instance = y.id,
      realization = Opt.some(rz.id),
    )
    y.apply.job = id
    st.applies[id] = y
    return
  let hook = st.realizer.beginApply(y.realization.id, y.id).valueOr:
    # [IMPL] The preconditions make the Loader's refusals unreachable.
    q.reply.answerError(ecModule, "the configuration cannot be applied")
    return
  y.config.adopt(y.config.withAttempt(staged))
  let input = newBlob(encodeInput(staged))
  let id = st.nextJobId()
  y.apply = ApplyRun(
    job: id,
    reply: q.reply,
    valueRevision: staged.valueRevision,
    input: input,
    deadline: getMonoTime() + st.applyDeadline,
  )
  st.applies[id] = y
  st.dispatch(
    Job(
      id: id,
      kind: jkApply,
      apply: hook.apply,
      applyContext: hook.context,
      applyData: cast[ptr UncheckedArray[uint8]](input.address),
      applyLen: input.len,
    )
  )

proc applyFailed(st: State, x: Inst, f: Failure) =
  ## [SPEC CONFIG §8 l.319-321 (CFG-0101, CFG-0148)] An application whose
  ## outcome is indeterminate, or whose success could not be recorded:
  ## `error`, no further provider work, the realization released once the
  ## hook has returned. A later cause replaces an earlier one (RUNTIME
  ## l.3611). [SPEC CONFIG l.327-329; G237 settled] During a stop nothing
  ## changes: the stop continues, and the caller already has MODULE_ERROR.
  case x.state
  of msReady:
    x.state = msError
    x.failure = Opt.some(f)
    x.provider = false
    st.commit(x)
    st.releaseRealization(x)
  of msStopping:
    discard
  of msError:
    x.failure = Opt.some(f)
    st.commit(x)
  of msUnloaded, msLoaded:
    discard

proc applyExpired(st: State, x: Inst) =
  ## [SPEC CONFIG §8 l.274-277 (CFG-0136, CFG-0137)] No valid result before
  ## the apply deadline: the outcome is indeterminate, not a rejection. The
  ## caller gets MODULE_ERROR now, nothing is promoted, the hook's result is
  ## ignored when it comes (CFG-0139), and the context stays owned until then.
  let run = x.apply
  run.expired = true
  if x.hostOf != nil:
    # [G269; plan R9; CONFIG l.277] The hook may run on: the release waits for
    # it, for a stop deadline from now; then the Runtime ends the host. The
    # deadline is the instance's own figure (IMPL-DECISION G561).
    run.hostKill = Opt.some(st.newStopDeadline(x))
  x.config.adopt(x.config.withoutAttempt)
  run.reply.answerError(
    ecModule, "the configuration was not applied in time: its outcome is unknown"
  )
  st.applyFailed(
    x, Failure(kind: fkConfigurationIndeterminate, reason: "the apply deadline passed")
  )

proc applyDone(
  st: State, x: Inst, run: ApplyRun, outcome: Result[void, LoaderError]
) {.gcsafe.}

proc applied(st: State, job: int, res: LogosResult) =
  ## [SPEC CONFIG §8 l.312-330; LOADER §8] The hook returned. Unless its
  ## deadline already passed: success promotes the attempted record, written
  ## before it is exposed, and answers its value revision (CONFIG l.315;
  ## G236), without any lifecycle change (CFG-0103), whatever the
  ## instance's state, a stop included (CFG-0140); a valid rejection changes
  ## nothing and is the `configuration-rejected` error arm, its status not
  ## forwarded (CFG-0156, CFG-0146; RUNTIME l.1821, produced only here); an
  ## invalid result is indeterminate (CFG-0147, direct mode).
  ## Then a release waiting for the hook goes on.
  var x: Inst
  if not st.applies.pop(job, x):
    return
  let run = x.apply
  x.apply = nil
  st.applyDone(
    x, run, st.realizer.completeApply(x.id, res, established = not run.expired)
  )

proc appliedThroughLoader(st: State, job: int, reply: LoaderReply) =
  ## [SPEC LOADER §8, §11; plan §2.6] `apply_configuration` returned through
  ## the Loader: `succeeded`, `configuration-rejected`, or a failed record
  ## (the outcome is indeterminate: `configuration-indeterminate`, the more
  ## specific Runtime classification, RUNTIME l.3607).
  var x: Inst
  if not st.applies.pop(job, x):
    return
  let run = x.apply
  x.apply = nil
  var outcome = Result[void, LoaderError].ok()
  case reply.kind
  of lrSucceeded:
    discard
  of lrError:
    outcome.err(reply.error)
  of lrFailedRecord:
    if x.realization != nil:
      x.realization.failed = true
      x.realization.failure = reply.record.failure
    outcome.err(loaderError(lecRealizationFailed, "the outcome is indeterminate"))
  of lrFailed:
    outcome.err(loaderError(lecRealizationFailed, "the apply call failed"))
  of lrInvalid, lrActive, lrCapabilities, lrNone:
    # [SPEC RUNTIME l.3687; G360] A failed operation of a `ready` Loader: the
    # application's outcome is indeterminate, as for a failed invocation.
    st.loaderInvalid(
      if reply.kind == lrInvalid:
        reply.reason
      else:
        "apply_configuration answered " & $reply.kind
    )
    outcome.err(loaderError(lecRealizationFailed, "the apply call failed"))
  st.applyDone(x, run, outcome)

proc applyDone(
    st: State, x: Inst, run: ApplyRun, outcome: Result[void, LoaderError]
) {.gcsafe.} =
  ## The hook's outcome, by either mechanism.
  drop(run.input)
  if not run.expired:
    if outcome.isOk:
      let next = x.config.promoted
      let refused =
        if next.revision == x.config.revision:
          x.config.adopt(next)
          Opt.none(EngineError)
        else:
          st.persistConfig(x, next)
      if refused.isSome:
        # [I87] The module runs a value the Runtime could not record.
        x.config.adopt(x.config.withoutAttempt)
        run.reply.answerError(ecModule, ConfigNotPersisted)
        st.applyFailed(x, Failure(kind: fkOther, reason: ConfigNotPersisted))
      else:
        run.reply.answerEncoded(
          encode(
            LogosNSRuntimeControlApplyConfigurationResponse.accepted(
              LogosNSRuntimeControlApplyConfigurationResponseARMapAppliedValueRevisionStateRevisionTargetMap(
                target: st.addressOf(x.id),
                state_revision: x.config.revision,
                applied_value_revision: run.valueRevision,
              )
            )
          )
        )
    elif outcome.error.code == lecConfigurationRejected:
      x.config.adopt(x.config.withoutAttempt)
      run.reply.answerTyped(recConfigurationRejected)
    else:
      x.config.adopt(x.config.withoutAttempt)
      run.reply.answerError(
        ecModule, "the configuration application failed: its outcome is unknown"
      )
      st.applyFailed(
        x,
        Failure(
          kind: fkConfigurationIndeterminate,
          reason: "apply_configuration returned an invalid result",
        ),
      )
  if x.releasePending and x.inflight == 0 and x.rcHandlers == 0:
    st.releaseRealization(x)

proc rc(st: State, q: Request) =
  ## [SPEC RUNTIME §9, §9.3] One Runtime Control method through a module's
  ## binding.
  let x = st.caller(q).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  if x.id.isAdmissionConsumer:
    # [SPEC RUNTIME §9.3.9.3] On an Open Admission Control association, ONLY
    # establish_route, renew_route, and close_route are authorized; get_self and
    # all other RC methods MUST fail with NOT_AUTHORISED.
    if q.rc.m notin {rmEstablishRoute, rmRenewRoute, rmCloseRoute}:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
  if x.id.isForwarded:
    case q.rc.m
    of rmGetExecutionPermissions, rmReportFailure:
      # [SPEC RUNTIME l.2491-2496, l.3462-3467] Realization-bound: a remote
      # Runtime's binding gives no association with a local realization.
      q.reply.answerError(ecNotAuthorised, "no authenticated module realization")
      return
    else:
      discard
  case q.rc.m
  of rmGetSelf:
    # [SPEC RUNTIME §9.3 l.2481-2488] Caller-bound: no policy grant. [l.2485;
    # G413] A forwarded consumer's address names its own Runtime.
    st.requireReady(q)
    q.reply.answerEncoded(
      encode(LogosNSRuntimeControlGetSelfResponse(consumer: st.addressOf(x.id)))
    )
  of rmGetExecutionPermissions:
    # [SPEC RUNTIME §9.3 l.2490-2502] Caller-bound. [IMPL-DECISION G282] The
    # snapshot the caller's own realization was admitted with (RUN-0906,
    # RUN-0907, RUN-0909); without a profile nothing is installed:
    # `unavailable` (RUN-0908).
    st.requireReady(q)
    type K = LogosNSRuntimeControlGetExecutionPermissionsResponseKind
    if x.installed.isSome:
      q.reply.answerEncoded(
        encode(
          LogosNSRuntimeControlGetExecutionPermissionsResponse(
            kind: K.Available,
            arm_Available: LogosNSRuntimeControlGetExecutionPermissionsResponseARAvailableMap(
              permissions: x.installed.get.toRc
            ),
          )
        )
      )
    else:
      q.reply.answerEncoded(
        encode(
          LogosNSRuntimeControlGetExecutionPermissionsResponse(kind: K.Unavailable)
        )
      )
  of rmReportFailure:
    st.requireReady(q)
    let response = encode(LogosNSRuntimeControlReportFailureResponse()).valueOr:
      q.reply.answerError(ecModule, "the response cannot be encoded")
      return
    var r = q
    r.instance = x.id
    r.reason = q.rc.report.reason.get("")
    st.reportFailure(r, Reply(bytes: response))
  of rmStartModule, rmStopModule:
    st.lifecycleCall(q, x)
  of rmGetReadiness:
    st.readiness(q, x)
  of rmRecoverModule:
    st.rcRecover(q, x)
  of rmRetireModule:
    st.retire(q, x)
  of rmCreateModule:
    st.createModule(q, x)
  of rmListModules:
    st.listModules(q, x)
  of rmListRoutes:
    st.listRoutes(q, x)
  of rmGetExecutionSummary:
    st.summary(q, x)
  of rmGetStartReceipt:
    st.getStartReceipt(q, x)
  of rmDescribeProvider:
    st.describeProvider(q, x)
  of rmGetPermissionSettings, rmUpdatePermissionSettings:
    st.permissionSettings(q, x)
  of rmEstablishRoute:
    st.establish(q, x)
  of rmRenewRoute:
    st.renew(q, x)
  of rmCloseRoute:
    st.closeRoute(q, x)
  of rmGetConfigurationSummary:
    st.configSummary(q, x)
  of rmGetConfigurationSchema, rmGetConfiguration:
    st.configRead(q, x)
  of rmUpdateConfiguration:
    st.configUpdate(q, x)
  of rmApplyConfiguration:
    st.configApply(q, x)
  of rmListRemoteListeners, rmListProviderExports:
    st.remoteList(q, x)
  of rmSetProviderExport:
    st.setExport(q, x)
  of rmSetRemoteListener:
    st.setListener(q, x)
  of rmShutdownRuntime:
    # [SPEC RUNTIME §9.3 l.3562-3567] Runtime-wide; the response acknowledges
    # acceptance and is attempted before teardown.
    st.require(
      q,
      AuthzRequest(
        action: aaRuntimeControl, operation: "shutdown_runtime", consumer: x.id
      ),
    )
    st.requireReady(q)
    q.reply.answerEncoded(encode(LogosNSRuntimeControlShutdownRuntimeResponse()))
    st.beginShutdown()

# Bootstrap ----------------------------------------------------------------------

func startupFailure(f: Failure): Reply =
  ## [SPEC RUNTIME l.3939, l.3955] A failure of orchestration in this run:
  ## TIMEOUT for its startup deadline (§3.4), NOT_AUTHORISED for a denial, a
  ## failed evaluation or a settings refusal (the shared code of l.3955;
  ## I93, G284), MODULE_ERROR otherwise, with the classification. Never the
  ## code `_MODULE_init` returned, and never VERSION_MISMATCH, which §13 keeps
  ## for its own structures (l.3952).
  if f.kind in
      {fkAuthorityDenied, fkAuthorityEvaluationFailed, fkPermissionEnforcementFailed}:
    return Reply(
      error: Opt.some(
        engineError(
          ecNotAuthorised, "starting the orchestration instance is not authorised"
        )
      )
    )
  var message = "the orchestration instance failed to start: " & f.classification
  if f.reason.len > 0 and not f.internal:
    message.add(": " & f.reason)
  Reply(
    error: Opt.some(
      engineError(if f.kind == fkStartupTimeout: ecTimeout else: ecModule, message)
    )
  )

proc checkBootstrap(st: State) =
  ## [SPEC RUNTIME l.3838, l.3939-3940, l.3955; P5 §0.4 item 4, §3.3]
  ## Answers the bootstrap once its outcome is decided, in this one place,
  ## and only from an outcome of this run: a shutdown accepted before the
  ## orchestration instance's `ready` was committed is CANCELLED (RUN-0759)
  ## and stays so whatever the attempt does next (RUN-1202); `ready` is OK;
  ## an attempt accepted in this run that failed gives `startupFailure`; a
  ## refusal of the bootstrap's own request for a cause of l.3613 is an
  ## "other failure" (l.3955), MODULE_ERROR with that classification, and
  ## any other refusal gives its own code (NOT_AUTHORISED for a denial, a
  ## failed evaluation or a settings refusal; NOT_READY for one that sets no
  ## failure, such as a held restart lock or pending settings), so startup
  ## never waits on a refused request. A retained failure never answers. A
  ## failed bootstrap stops nothing.
  if st.bootstrapReply == nil:
    return
  let x = st.orchestrator
  if x.awaitsWrite and not st.shuttingDown:
    return # [G1431] its outcome is not written yet; the next pass is at once
  if st.bootOpen and st.bootAnswer.isNone:
    let (got, r) = st.bootChan.tryRecv()
    if got:
      st.bootAnswer = Opt.some(r)
  var outcome: Opt[Reply]
  if st.shuttingDown:
    outcome = Opt.some(
      Reply(
        error: Opt.some(
          engineError(ecCancelled, "shutdown was requested before bootstrap completed")
        )
      )
    )
  elif x.state == msReady:
    outcome = Opt.some(
      if x.pending:
        Reply(error: Opt.some(engineError(ecModule, NotPersisted)))
      else:
        Reply(view: x.view)
    )
  elif st.bootAttempted and x.state in {msError, msUnloaded} and x.failure.isSome:
    outcome = Opt.some(startupFailure(x.failure.get))
  elif st.bootAnswer.isSome and st.bootAnswer.get.error.isSome:
    let e = st.bootAnswer.get.error.get
    outcome = Opt.some(
      if e.code == ecNotAuthorised:
        startupFailure(x.failure.get(Failure(kind: fkAuthorityDenied)))
      elif st.bootCause.isSome:
        startupFailure(Failure(kind: st.bootCause.get))
      else:
        Reply(
          error: Opt.some(
            engineError(e.code, "the orchestration instance cannot start: " & e.message)
          )
        )
    )
  if outcome.isSome:
    st.bootstrapReply.answer(outcome.get)
    st.bootstrapReply = nil

proc reprovision(st: State, configured: seq[BootstrapInstance]): Opt[EngineError] =
  ## [SPEC CONFIG §4 l.142; G141] A retained instance's provisioned value is
  ## staged again, as `protected-provisioning`, only when its value root
  ## differs from the last one accepted for it; a value removed from the
  ## host configuration leaves that root as it was. Every one is checked
  ## (frame size [G233], revision headroom [G234]: MODULE_ERROR naming the
  ## instance) before any is staged. A mismatched instance is left out: the
  ## configured value belongs to other declaration facts (M14).
  var todo: seq[(Inst, ConfigState, Blob)]
  template unwind() =
    for (_, _, blob) in todo:
      drop(blob)

  for b in configured:
    let x = st.instances.getOrDefault(b.instance)
    if x.isNil or x.mismatched:
      continue
    var provBytes: seq[byte]
    var provRoot: Digest
    var haveProv = false
    if b.record.pendingPackage.isSome:
      if x.packageSelection.isNone or b.pendingProvisioned.isNone:
        continue
      if not x.configurable:
        unwind()
        return Opt.some(
          engineError(
            ecInvalidParams,
            "instance " & x.id &
              ": provisioned_configuration supplied for a package module without configuration",
          )
        )
      provBytes = b.pendingProvisioned.get
      let checked = checkValue(
        x.config.binding.digest, x.config.binding.document, x.config.binding.root,
        x.config.binding.commitment.subtreeRoot, provBytes, st.shared.payloadDepth,
      )
      if checked.isErr:
        unwind()
        return Opt.some(
          engineError(
            ecInvalidParams,
            "instance " & x.id &
              ": provisioned_configuration is not a complete value of " &
              x.config.binding.root,
          )
        )
      provRoot = checked.get
      haveProv = true
    else:
      if not x.configurable or b.configuration.isNone:
        continue
      let p = b.configuration.get.provisioned
      if p.isNone:
        continue
      provBytes = p.get.bytes
      provRoot = p.get.valueRoot
      haveProv = true
    if not haveProv or x.config.lastProvisioned == Opt.some(provRoot):
      continue
    if not x.config.canMutate:
      unwind()
      return Opt.some(
        engineError(
          ecModule, "the configuration revision of instance " & x.id & " is exhausted"
        )
      )
    let blob = newBlob(provBytes)
    var next = x.config.withStaged(blob, provRoot, pvProtectedProvisioning)
    next.lastProvisioned = Opt.some(provRoot)
    todo.add((x, next, blob))
    if not next.admissible:
      unwind()
      return Opt.some(
        engineError(
          ecModule,
          "the provisioned configuration of instance " & x.id &
            " would not fit a get_configuration response",
        )
      )
  var failed = Opt.none(EngineError)
  for (x, next, blob) in todo:
    if failed.isNone:
      failed = st.persistConfig(x, next)
    drop(blob)
  failed

func registered(st: State): HashSet[string] =
  for reg in st.cfg.statics:
    result.incl(reg.binding)

proc reconcile(st: State, configured: seq[BootstrapInstance]): Opt[EngineError] =
  ## [IMPL-DECISION G160 (TF-08)] The configured instances against the
  ## retained ones, all checked before any is changed. A retired id is
  ## refused (l.3447). A retained id is the same logical instance while its
  ## declaration facts are equal (the record without `local_path` and
  ## permission reasons, `store.factBytes`). When they differ: a retained
  ## `direct_static` instance is not refused but mismatched
  ## (`staticMismatches`; SPEC RUNTIME l.1319-1322 settle the static path);
  ## any other is refused, naming it, and the host names a new id (the
  ## interim, P5 reading B4: l.1319-1322 name static bindings only).
  ## [IMPL-DECISION G505] Except an instance the host lists in
  ## `artifact_adoption` whose facts differ only in the artifact's hash
  ## (`store.adoptionBytes`): `bootstrap`'s equal-facts write adopts it.
  ## [IMPL-DECISION S4 changed] A configured instance not yet retained that
  ## names a static binding never registered is refused here, as the host
  ## did before the store was open; a retained one is mismatched instead
  ## (l.1321). A configured state assignment that another instance, live or
  ## retired, holds is refused (l.1383, l.3452).
  let registered = st.registered
  for b in configured:
    if namesLoader(b.instance, b.record):
      # [IMPL-DECISION G246] Only the Runtime's bootstrap names the Loader.
      return Opt.some(
        engineError(
          ecInvalidParams,
          "instance " & b.instance & " names the reserved Module Loader",
        )
      )
    if b.instance in st.tombstones:
      return Opt.some(
        engineError(ecInvalidParams, "instance " & b.instance & " was retired")
      )
    let x = st.instances.getOrDefault(b.instance)
    if x.isNil:
      if b.record.strategy == stDirectStatic and b.record.binding notin registered:
        return Opt.some(
          engineError(
            ecInvalidParams,
            "module instance " & b.instance & " names static binding " & b.record.binding &
              ", which is not registered",
          )
        )
    elif b.record.pendingPackage.isSome or x.packagePin.isSome:
      # [5-8; G92, RUN-0997, RUN-1000] Package-backed instances keep their exact
      # package pin, module, and state_assignment across restarts; changing a
      # pin requires a replacement instance (+ state_transfers), and
      # artifact_adoption (G505) never applies to package-backed instances.
      if b.instance in st.cfg.artifactAdoption:
        return Opt.some(
          engineError(
            ecInvalidParams,
            "artifact_adoption cannot name package-backed instance " & b.instance &
              " (G505)",
          )
        )
      if b.record.pendingPackage.isNone:
        return Opt.some(
          engineError(
            ecInvalidParams,
            "instance " & b.instance &
              " is package-backed and cannot change to a non-package declaration",
          )
        )
      if x.packagePin.isNone:
        return Opt.some(
          engineError(
            ecInvalidParams,
            "instance " & b.instance &
              " is not package-backed and cannot change to a package-backed declaration",
          )
        )
      if x.packagePin.get != b.record.pendingPackage.get:
        return Opt.some(
          engineError(
            ecInvalidParams,
            "the configured package pin of instance " & b.instance &
              " differs from the retained pin; use a replacement instance",
          )
        )
      if x.record.module != b.record.module:
        return Opt.some(
          engineError(
            ecInvalidParams,
            "the configured module of instance " & b.instance &
              " differs from the retained one",
          )
        )
      if x.record.stateAssignment != b.record.stateAssignment:
        return Opt.some(
          engineError(
            ecInvalidParams,
            "the configured state_assignment of instance " & b.instance &
              " differs from the retained one",
          )
        )
    elif x.record.strategy != stDirectStatic and
        factBytes(x.record) != factBytes(b.record):
      let differs =
        "the configured declaration of instance " & b.instance &
        " differs from the retained one"
      if b.instance notin st.cfg.artifactAdoption:
        return Opt.some(engineError(ecInvalidParams, differs))
      if adoptionBytes(x.record) != adoptionBytes(b.record) or
          x.record.artifact.hashSuite != b.record.artifact.hashSuite:
        # [IMPL-DECISION G505] A listed instance takes a new hash only; any
        # other changed fact is refused as before, saying so. The suite is
        # compared on its own: the stored form names the one suite there is.
        if x.record.artifact.id != b.record.artifact.id:
          return Opt.some(
            engineError(
              ecInvalidParams,
              differs & ": the configured artifact id is " & b.record.artifact.id &
                ", the retained one " & x.record.artifact.id,
            )
          )
        return Opt.some(
          engineError(
            ecInvalidParams,
            differs &
              " beyond its artifact hash; this session cannot be upgraded in place (G505)",
          )
        )
      # [IMPL-DECISION G505] Equal but for the hash: adopted by bootstrap's
      # equal-facts write below, before anything runs.
    if b.record.stateAssignment.isSome:
      let holder = st.assignmentInUse(b.record.stateAssignment.get, b.instance)
      if holder.isSome:
        return Opt.some(
          engineError(
            ecInvalidParams,
            "the state assignment of instance " & b.instance & " is held by " &
              holder.get,
          )
        )
  Opt.none(EngineError)

proc declaredFacts(
    st: State, x: Inst, named: Table[string, ModuleRecord]
): Opt[seq[byte]] =
  ## [P5 §0.3 item 4; Fable condition 4] Where a retained static instance's
  ## declaration facts come from in this run: a configured instance's from
  ## its configured record; a `create_module` instance's from its module's
  ## declaration (the last one naming it, as `createModule` selects), with
  ## the instance's own state assignment, provided the declaration still
  ## gives it one exactly when it has one. None otherwise: an instance the
  ## configuration no longer names, or whose declaration is gone (reading B5).
  if x.id in named:
    return Opt.some(factBytes(named.getOrDefault(x.id)))
  if not x.created:
    return Opt.none(seq[byte])
  var found = Opt.none(ModuleDeclaration)
  for d in st.cfg.declarations:
    if d.record.module == x.record.module:
      found = Opt.some(d)
  if found.isNone or found.get.persistentState != x.record.stateAssignment.isSome:
    return Opt.none(seq[byte])
  var r = found.get.record
  r.stateAssignment = x.record.stateAssignment
  Opt.some(factBytes(r))

proc staticMismatches(st: State, configured: seq[BootstrapInstance]) =
  ## [SPEC RUNTIME l.1319-1321; M14] Before this run realizes anything: a
  ## retained `direct_static` instance is realizable only while this run's
  ## registration supplies its binding id, for its module, and its declaration
  ## facts (`declaredFacts`) equal its retained record's. Otherwise it is
  ## mismatched for the whole run: its retained record is kept (no adoption,
  ## no reprovisioning) and every start or recovery is refused with
  ## `static-binding-mismatch` (`executeDecided`). The Loader's record is
  ## construction input this start re-establishes (l.1554, l.1557), so these
  ## lines do not reach it (a reading; S4's row). Nothing is committed here.
  var bindings: Table[string, string]
  for reg in st.cfg.statics:
    bindings[reg.binding] = reg.module
  var named: Table[string, ModuleRecord]
  for b in configured:
    named[b.instance] = b.record
  for x in st.instances.values:
    if x.id == LoaderInstanceId or x.record.strategy != stDirectStatic:
      continue
    let facts = st.declaredFacts(x, named)
    x.mismatched =
      bindings.getOrDefault(x.record.binding, "") != x.record.module or facts.isNone or
      facts.get != factBytes(x.record)

# State transfer (Tier 4b step 4b-7; DECISIONS I96) ---------------------------------

func transferError(code: ErrorCode, t: StateTransfer, why: string): EngineError =
  engineError(code, "state transfer " & t.source & " to " & t.target & ": " & why)

proc completeMove(st: State, x: Inst): Result[bool, string] =
  ## [I96; IMPL-DECISION G1506] The rename that a committed move into `x` still owes: its
  ## directory is missing, and the source's is there. True when it was made now.
  if st.cfg.stateRoot.isNone or x.id notin st.xfers or x.record.stateAssignment.isNone:
    return ok(false)
  let
    root = st.cfg.stateRoot.get
    rec = st.xfers.getOrDefault(x.id)
    assignment = x.record.stateAssignment.get
  if rec.mode != tmMove or entryKind(dirOf(root, assignment)) != ekMissing or
      entryKind(dirOf(root, rec.sourceAssignment)) notin {ekDir, ekLinkToDir}:
    return ok(false)
  ?moveDir(root, rec.sourceAssignment, assignment)
  st.diagnose("completed the state transfer to " & x.id)
  ok(true)

func hasPurge(st: State, assignment: string): bool =
  ## [G1524] The state says that the directory of `assignment` was purged.
  for id, a in st.tombstones:
    if a == Opt.some(assignment):
      return id in st.purged
  assignment in st.purgedNames

proc sweepTransfers(st: State): Opt[EngineError] =
  ## [IMPL-DECISION I96; plan §2.6] Before anything of this start: a transfer
  ## an earlier start committed whose rename was not made is completed. Only
  ## live targets are swept: a retired target's directory may be gone for
  ## good (moved on, or purged). A target whose directory and source are both
  ## missing is reported and left; nothing realizes it until its directory
  ## exists again (`transferredMissing`, BCP l.410).
  if not st.store.isPersistent or st.cfg.stateRoot.isNone:
    return Opt.none(EngineError)
  let root = st.cfg.stateRoot.get
  for id, rec in st.xfers:
    let x = st.instances.getOrDefault(id)
    if x.isNil or x.record.stateAssignment.isNone:
      continue
    let assignment = x.record.stateAssignment.get
    if entryKind(dirOf(root, assignment)) != ekMissing:
      continue
    case rec.mode
    of tmMove:
      # The commit happened, so the rename is owed.
      let made = st.completeMove(x)
      if made.isErr:
        let why = "the state transfer to " & id & " cannot be completed: " & made.error
        if not x.created:
          return Opt.some(engineError(ecModule, why))
        # [IMPL-DECISION G1506] An app's instance (`upgradeInstance`): the Runtime comes up
        # without it, and each start of it tries again (`realizeThroughLoader`).
        st.diagnose(why)
        continue
      if made.get:
        continue
    of tmCopy:
      let staging = stagingName(assignment)
      if entryKind(dirOf(root, staging)) == ekDir:
        # The commit came after the whole copy was flushed: it is complete.
        moveDir(root, staging, assignment).isOkOr:
          return Opt.some(
            engineError(
              ecModule, "the state transfer to " & id & " cannot be completed: " & error
            )
          )
        st.diagnose("completed the state transfer to " & id)
        continue
    st.diagnose(
      "the state directory of " & id & " is missing: " & dirOf(root, assignment) &
        "; it is not realized until the directory exists"
    )
  when defined(posix) or defined(windows):
    # [I96; plan §2.6 step 2] What no committed transfer owes: an uncommitted
    # copy's staging, an interrupted purge. `+` is never an assignment's.
    var reserved: seq[string] = @[]
    try:
      for f in walkDir(root, relative = true):
        if isReserved(f.path):
          reserved.add(f.path)
    except CatchableError as e:
      return Opt.some(engineError(ecModule, "the state root cannot be read: " & e.msg))
    for name in reserved:
      if name.purgingOf.isSome:
        # [IMPL-DECISION G1524] One that the state does not have was not made.
        let
          assignment = name.purgingOf.get
          dir = dirOf(root, assignment)
          left = settlePurge(root, assignment, st.hasPurge(assignment)).valueOr:
            return Opt.some(
              engineError(
                ecModule,
                "the interrupted purge of " & dir & " cannot be settled: " & error,
              )
            )
        st.diagnose(
          case left
          of plRemoved:
            "finished the purge of " & dir
          of plPutBack:
            "put " & dir & " back: its purge was interrupted before it was recorded"
          of plBoth:
            "an interrupted purge left " & dirOf(root, name) & ", and " & dir &
              " is there again: remove the one that is not needed"
        )
        continue
      removeTree(root, name).isOkOr:
        return Opt.some(
          engineError(
            ecModule,
            "an unfinished state transfer or purge cannot be removed: " & error,
          )
        )
      st.diagnose("removed an unfinished state transfer or purge: " & dirOf(root, name))
  Opt.none(EngineError)

proc transferredMissing(st: State, x: Inst): Opt[string] =
  ## [I96; owner's condition 2 (batch F item 21); BCP l.410] A transfer
  ## target whose state directory is missing: realizing it would make an
  ## empty one (`realizer.stateDirFor`) and silently drop the state it was
  ## given.
  if x.id notin st.xfers or st.cfg.stateRoot.isNone or x.record.stateAssignment.isNone:
    return Opt.none(string)
  let dir = dirOf(st.cfg.stateRoot.get, x.record.stateAssignment.get)
  if entryKind(dir) in {ekDir, ekLinkToDir}:
    return Opt.none(string)
  Opt.some("the state transferred to " & x.id & " is missing: " & dir)

proc transferSource(st: State, source: string): Result[string, TransferRefusal] =
  ## Checks 5 and 6 of `checkTransfers`: the state assignment of `source`, a live
  ## or retired instance, whose directory is there.
  let y = st.instances.getOrDefault(source)
  var assignment = Opt.none(string)
  if y != nil:
    assignment = y.record.stateAssignment
  elif source in st.tombstones:
    assignment = st.tombstones.getOrDefault(source)
  if assignment.isNone:
    return err(
      (ecInvalidParams, "the transfer source is unknown or kept no state assignment")
    )
  let dir = dirOf(st.cfg.stateRoot.get, assignment.get)
  if entryKind(dir) notin {ekDir, ekLinkToDir}:
    return err((ecInvalidParams, "the transfer source has no state directory: " & dir))
  ok(assignment.get)

proc owedTo(st: State, source: string): Opt[string] =
  ## [IMPL-DECISION G1505] The live instance that the state of the retired `source` was
  ## moved to, while its directory still waits for that.
  let root = st.cfg.stateRoot.get
  for id, rec in st.xfers:
    if rec.source == source and rec.mode == tmMove:
      let x = st.instances.getOrDefault(id)
      if x != nil and x.record.stateAssignment.isSome and
          entryKind(dirOf(root, x.record.stateAssignment.get)) == ekMissing and
          entryKind(dirOf(root, rec.sourceAssignment)) in {ekDir, ekLinkToDir}:
        return Opt.some(id)
  Opt.none(string)

proc sourceQuiescent(st: State, source: string): Result[void, TransferRefusal] =
  ## [SPEC RUNTIME l.3413, l.3428-3435; IMPL-DECISION I96, G275, G1430] Checks 8, 8a
  ## and 9 of `checkTransfers`: nothing may use the state of `source`, a live or
  ## retired instance, any more.
  let y = st.instances.getOrDefault(source)
  if y != nil:
    discard st.pruneGroupHosts(y)
    if y.hasUnconfirmedGroupHost:
      # [AMEND RUNTIME §9.3; Rule 11; C3-C7] State transfer MUST NOT occur
      # while the source's shared Module Host is still running.
      return
        err((ecNotReady, "the transfer source's shared Module Host has not yet ended"))
    when defined(posix) or defined(windows):
      if y.hadSoloHost and not fileExists(lockPath(st.cfg.workDir, y.id)):
        # 8a [owner's condition 1; G275; C3-C7] An absent restart lock is no
        # evidence that no solo host of an earlier run holds the state (an
        # edited work_dir, a cleaned hosts/). Group-only instances use
        # `y.groupLocks` below instead.
        return err(
          (
            ecNotReady,
            "the transfer source is hosted and its restart lock is missing, so its host's end cannot be confirmed: " &
              lockPath(st.cfg.workDir, y.id),
          )
        )
      if y.groupLocks.len > 0:
        # [AMEND RUNTIME §9.3; C3-C7] Unconfirmed `grp-<uuid>.lock` entries
        # (e.g., across an unclean restart): prune ONLY when the file exists
        # AND exclusive non-blocking flock succeeds (`lockExistsAndFree`).
        var stillLocked: seq[string]
        for lk in y.groupLocks:
          let p = groupLockPath(st.cfg.workDir, lk)
          if not lockExistsAndFree(p):
            stillLocked.add(p)
        if stillLocked.len > 0:
          return err(
            (
              ecNotReady,
              "a shared Module Host that ran the transfer source, of this run or an earlier one, may still hold its state (or its lock file is missing): " &
                stillLocked[0],
            )
          )
        y.groupLocks.setLen(0)
    if y.prevHost:
      # 8 [G275; SPEC RUNTIME l.2568, l.912] The source's Module Host of an
      # earlier run may still run: its holder is found by the lock file.
      return err(
        (
          ecNotReady,
          "a Module Host of an earlier run may still hold the transfer source's state: " &
            lockPath(st.cfg.workDir, y.id),
        )
      )
    if not st.ownsNothing(y) or y.realizationStatus != rsAbsent:
      # 8 [SPEC RUNTIME l.3413, l.3397, l.3428-3431]
      return
        err((ecNotReady, "the transfer source still has a realization or its cleanup"))
    for z in st.instances.values:
      # 9 [SPEC RUNTIME l.3433-3435]
      if z != y and z.intent == inRequested and not z.intentOrigin.host and
          z.intentOrigin.instance == y.id:
        return err(
          (ecNotReady, "the transfer source is the origin of retained execution intent")
        )
  else:
    let to = st.owedTo(source)
    if to.isSome:
      # [IMPL-DECISION G1505] Without this a second move would take the directory from
      # the instance that it is promised to, and past the checks of `upgradeInstance`.
      return err((ecNotReady, "the state of " & source & " is still owed to " & to.get))
    when defined(posix) or defined(windows):
      # [IMPL-DECISION G1430] 8 and 8a for a retired source: its record is gone, and
      # its tombstone names the locks that nobody saw free. A tombstone that an older
      # core wrote names none; its own lock still decides when it is held.
      var left = st.unconfirmed(st.leftLocks.getOrDefault(source))
      if left.len == 0 and not lockFree(st.cfg.workDir, source):
        left.add(lockName(source))
      if left.len > 0:
        let path = groupLockPath(st.cfg.workDir, left[0])
        return err(
          (
            ecNotReady,
            if fileExists(path):
              "a Module Host of an earlier run may still hold the retired transfer source's state: " &
                path
            else:
              "the retired transfer source was hosted and a restart lock is missing, so its host's end cannot be confirmed: " &
                path,
          )
        )
  ok()

proc checkTransfers(
    st: State, configured: seq[BootstrapInstance], transfers: seq[StateTransfer]
): Result[seq[bool], EngineError] =
  ## [SPEC RUNTIME l.3411-3418, l.3428-3435; IMPL-DECISION I96, G305-G307]
  ## Every entry, before anything changes (plan §2.4). Returns, per entry,
  ## whether it is still to apply (false: an earlier start applied it). The
  ## codes are a deployment action's: INVALID_PARAMS for input, NOT_READY for
  ## a source that may still be in use, MODULE_ERROR for what cannot be done.
  var todo: seq[bool]
  var copyBytes = 0'u64 ## of every `copy` entry still to apply
  var free = Opt.none(uint64)
  if transfers.len == 0:
    return ok(todo)
  if not st.store.isPersistent or st.cfg.stateRoot.isNone:
    # 1
    return
      err(engineError(ecInvalidParams, "state transfers need a store and a state root"))
  let root = st.cfg.stateRoot.get
  var listed = initTable[string, ModuleRecord]()
  for b in configured:
    listed[b.instance] = b.record
  var sources, targets: HashSet[string]
  for t in transfers:
    # 2: shape, as `logos_runtime_create` checks it, for engine-level hosts too
    if t.source == t.target or t.source in listed or t.target notin listed or
        listed.getOrDefault(t.target).stateAssignment.isNone or t.source in sources or
        t.target in targets or t.source == LoaderInstanceId or
        t.target == LoaderInstanceId or
        (st.authorityMode and t.target == st.cfg.authority.get.instance) or
        (t.maxBytes != 0 and t.mode != tmCopy):
      return err(transferError(ecInvalidParams, t, "the entry is not a valid transfer"))
    sources.incl(t.source)
    targets.incl(t.target)
  for t in transfers:
    let target = st.instances.getOrDefault(t.target)
    if target != nil:
      # 3: an applied entry is satisfied; anything else known is not new
      if t.target in st.xfers and st.xfers.getOrDefault(t.target).source == t.source:
        todo.add(false)
        continue
      return err(
        transferError(
          ecInvalidParams,
          t,
          "a transfer populates only a new instance, and " & t.target & " is known",
        )
      )
    if t.target in st.tombstones:
      # 4
      return
        err(transferError(ecInvalidParams, t, "instance " & t.target & " was retired"))
    # 5, 6
    let source = st.transferSource(t.source).valueOr:
      return err(transferError(error.code, t, error.why))
    let from_dir = dirOf(root, source)
    # 7: never a merge into what is there
    let to_dir = dirOf(root, listed.getOrDefault(t.target).stateAssignment.get)
    if entryKind(to_dir) != ekMissing:
      return err(
        transferError(
          ecInvalidParams,
          t,
          "the replacement's state directory already exists: " & to_dir,
        )
      )
    # 8, 8a, 9
    st.sourceQuiescent(t.source).isOkOr:
      return err(transferError(error.code, t, error.why))
    if t.mode == tmCopy:
      when not (defined(posix) or defined(windows)):
        # 11 [IMPL]
        return err(transferError(ecModule, t, "copy is not supported on this platform"))
      else:
        # 10 [BCP l.375; I96] measured, metadata only, before anything
        # is written: content is the entry's (INVALID_PARAMS), a bound or the
        # space the deployment's (MODULE_ERROR)
        let limit = (if t.maxBytes == 0: DefaultTransferBytes else: t.maxBytes)
        let size = measureTree(from_dir, limit).valueOr:
          return err(
            transferError(
              (if error.kind == tfContent: ecInvalidParams else: ecModule),
              t,
              error.message,
            )
          )
        copyBytes += size.bytes
        if free.isNone:
          let n = freeBytes(root).valueOr:
            return err(transferError(ecModule, t, error))
          free = Opt.some(n)
        if free.get < copyBytes + FreeSpaceMargin:
          return err(
            transferError(
              ecModule,
              t,
              "the state root's file system has " & $free.get &
                " bytes free, and the copies need " & $copyBytes & " and " &
                $FreeSpaceMargin & " more",
            )
          )
    todo.add(true)
  ok(todo)

type Moves = ref object ## [G1435] What the state transfers of one bootstrap left to do.
  made: bool ## a directory was renamed: the state root is to be flushed
  failed: Opt[EngineError] ## the first rename that could not be made

proc applyTransfer(
    st: State, t: StateTransfer, b: BootstrapInstance, moves: Moves
): Opt[EngineError] =
  ## One entry of `applyTransfers`.
  let root = st.cfg.stateRoot.get
  let y = st.instances.getOrDefault(t.source)
  let fromAssignment =
    if y != nil:
      y.record.stateAssignment.get
    else:
      st.tombstones.getOrDefault(t.source).get
  let toAssignment = b.record.stateAssignment.get
  # `copy`: the whole tree is staged and flushed before the commit, so a
  # committed copy is always complete (`sweepTransfers`).
  let staging = stagingName(toAssignment)
  var size = TreeSize()
  proc unstage() =
    if t.mode == tmCopy:
      removeTree(root, staging).isOkOr:
        st.diagnose("the staging copy for " & t.target & " was not removed: " & error)

  if t.mode == tmCopy:
    if entryKind(dirOf(root, staging)) != ekMissing:
      removeTree(root, staging).isOkOr:
        return Opt.some(transferError(ecModule, t, error))
    let limit = (if t.maxBytes == 0: DefaultTransferBytes else: t.maxBytes)
    size = copyTree(dirOf(root, fromAssignment), dirOf(root, staging), limit).valueOr:
      let why = error.message
      unstage()
      return Opt.some(transferError(ecModule, t, why))
    syncDir(root).isOkOr:
      unstage()
      return Opt.some(transferError(ecModule, t, error))
  let rec = XferRecord(
    source: t.source,
    sourceAssignment: fromAssignment,
    mode: t.mode,
    bytes: size.bytes,
    files: size.files,
    epoch: st.epoch,
    at: uint64(max(getTime().toUnix, 0)),
  )
  let bytes = xferBytes(rec).valueOr:
    unstage()
    return Opt.some(transferError(ecModule, t, "its record cannot be encoded"))
  st.store.putSide(XferSide, t.target, bytes).isOkOr:
    st.diagnose("the transfer record of " & t.target & " was not written: " & error)
    unstage()
    return Opt.some(transferError(ecModule, t, "its record could not be persisted"))
  proc undone() =
    discard st.store.deleteSide(XferSide, t.target)
    unstage()

  var isUndone = false
  st.createInst(
    b.record,
    t.target,
    hostOrigin(),
    configuration = b.configuration,
    retiring = y,
    packagePin = b.record.pendingPackage,
    pendingProvisioned = b.pendingProvisioned,
    followUp = proc(refused: Opt[EngineError]) =
      ## [G1435] Whoever made the write that commits it: the rename hangs on that.
      if refused.isSome:
        undone()
        isUndone = true
        return
      if y != nil:
        st.retireCommitted(y)
        st.dropFacts(y)
      st.xfers[t.target] = rec
      let moved =
        case t.mode
        of tmMove:
          renameDir(root, fromAssignment, toAssignment)
        of tmCopy:
          renameDir(root, staging, toAssignment)
      if moved.isErr:
        st.diagnose(
          "the state transfer to " & t.target & " is not complete: " & moved.error
        )
        if moves.failed.isNone:
          moves.failed = Opt.some(transferError(ecModule, t, moved.error))
        return
      moves.made = true
      st.diagnose(
        "state transfer: " & t.source & " (" & fromAssignment & ") to " & t.target & " (" &
          toAssignment & "), " & (
          case t.mode
          of tmMove:
            "move"
          of tmCopy:
            "copy, " & $size.bytes & " bytes in " & $size.files & " files"
        )
      ),
  ).isOkOr:
    if not isUndone:
      undone()
    return Opt.some(error)
  Opt.none(EngineError)

proc applyTransfers(
    st: State,
    configured: seq[BootstrapInstance],
    transfers: seq[StateTransfer],
    todo: seq[bool],
    moves: Moves,
): Opt[EngineError] =
  ## [SPEC RUNTIME l.3411-3418; IMPL-DECISION I96, G1435; plan §2.5] Each entry still to
  ## apply, in order: for `copy`, the source's tree copied into its staging directory and
  ## flushed (F1: through this process, one zeroed buffer); the target's `xfer` record;
  ## the change that creates the target (`unloaded`, `uninitialized`, its own fresh
  ## assignment) and retires a live source. One write commits them all with the other
  ## instances of this bootstrap, or none; the renames follow it (the source's directory,
  ## or the staging one). A failure before the commit leaves nothing; after it, the next
  ## start completes what is missing (`sweepTransfers`).
  for i, t in transfers:
    if not todo[i]:
      continue
    for b in configured:
      if b.instance == t.target:
        let failed = st.applyTransfer(t, b, moves)
        if failed.isSome:
          return failed
  Opt.none(EngineError)

proc takeConfigured(st: State, x: Inst, saved: Saved, said: string, refresh = false) =
  ## The bootstrap changed the retained record of `x` to what the host configures. What is
  ## `said` about it is said once it is written; a refused write leaves the record as it was.
  st.acceptThen(
    x,
    saved,
    exempt = true,
    proc(refused: Opt[EngineError]) =
      if refused.isNone:
        if refresh:
          st.putFacts(x, refresh = true)
        if said.len > 0:
          st.diagnose(said)
    ,
  )

proc bootstrap(st: State, q: Request) =
  ## [SPEC RUNTIME l.178-183, l.1553, §13.2] Bootstrap policy is in place (the
  ## authorizer exists before this request). Completes the state transfers an
  ## earlier start committed (`sweepTransfers`), reconciles the configured
  ## instances with the retained ones (`reconcile`), checks and applies this
  ## start's state transfers around `reprovision` (I96), creates the new ones in
  ## configuration order with their protected identity and the host's origin,
  ## records the orchestration role, and re-establishes that one instance
  ## [G191 interim (TF-26)]: retained `requested` intent with the host's
  ## origin is resumed through the recovery path, intent, origin and intent
  ## revision kept (l.3404); otherwise the ordinary start path establishes
  ## `requested` intent with the host's protected-input origin, with a
  ## diagnostic when it replaces retained intent (l.1553, l.3670). Either
  ## path authorizes execution, applies the startup deadline, binds, runs
  ## `_MODULE_init` with its Runtime Control binding and checks the
  ## contracts. No other instance is started (l.3631).
  if st.bootstrapped:
    q.reply.answerError(ecNotReady, "the Runtime has already been bootstrapped")
    return
  st.bootstrapped = true
  if st.shuttingDown:
    q.reply.answerError(
      ecCancelled, "shutdown was requested before bootstrap completed"
    )
    return
  var named = false
  for b in q.bootstrap:
    if b.instance == q.instance:
      named = true
  if not named:
    q.reply.answerError(ecInvalidParams, "no orchestration instance was configured")
    return
  if st.authorityMode and st.cfg.authority.get.instance == q.instance:
    # [SPEC RUNTIME l.1550; C8] The authority is never the orchestration
    # instance: the derived rules would let it start itself (RUN-0701).
    q.reply.answerError(
      ecInvalidParams, "the orchestration instance cannot be the Capability Authority"
    )
    return
  let unswept = st.sweepTransfers()
  if unswept.isSome:
    q.reply.answerError(unswept.get.code, unswept.get.message)
    return
  let refused = st.reconcile(q.bootstrap)
  if refused.isSome:
    q.reply.answerError(refused.get.code, refused.get.message)
    return
  st.staticMismatches(q.bootstrap)
  let todo = st.checkTransfers(q.bootstrap, q.transfers).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  let unprovisioned = st.reprovision(q.bootstrap)
  if unprovisioned.isSome:
    q.reply.answerError(unprovisioned.get.code, unprovisioned.get.message)
    return
  # [IMPL-DECISION G1431, G1435] The instances transferred, made and updated here share one
  # write, and their records the flushes before it: all of them or none. If one of them is
  # refused, or the write fails, the bootstrap is refused and the store is as it was.
  st.writeShared() # what waited before is no part of it
  st.together = st.putsAside
  st.store.gather(st.together)
  let moves = Moves()
  var
    taken: seq[Inst]
    role: Inst
  template refuse(e: EngineError) =
    let why = e
    st.dropGathered(why)
    st.store.gather(false)
    q.reply.answerError(why.code, why.message)
    return

  proc writeTaken(): bool =
    ## They are the host's once they are written.
    let gathered = st.waiting.len > 0
    st.writeGathered()
    st.store.gather(false)
    if gathered and st.storeFailed:
      return false
    for x in taken:
      x.configured = true
    if role != nil:
      role.orchestration = true
      st.orchestrator = role
    true

  if q.transfers.len > 0:
    let failed = st.applyTransfers(q.bootstrap, q.transfers, todo, moves)
    if failed.isSome:
      refuse(failed.get)
  for b in q.bootstrap:
    var x = st.instances.getOrDefault(b.instance)
    if x.isNil:
      x = st.createInst(
        b.record,
        b.instance,
        hostOrigin(),
        configuration = b.configuration,
        packagePin = b.record.pendingPackage,
        pendingProvisioned = b.pendingProvisioned,
      ).valueOr:
        refuse(error)
    elif b.record.pendingPackage.isSome:
      # [5-8] Retain resolved record/selection if already resolved; update
      # pendingProvisioned if not yet resolved.
      if x.packageSelection.isNone:
        x.pendingProvisioned = b.pendingProvisioned
      if x.record.placement != b.record.placement:
        # [IMPL-DECISION G992; Track B] The configured placement is the
        # instance's, before anything runs: `reconcile` compares the pin, the
        # module and the state assignment only. A record that the handoff
        # check saved as `process` for a `sandbox_package` entry (before
        # G992's fix) takes `sandbox` here, and the next handoff carries it,
        # so `matchesRetainedHandoff` compares equal facts.
        let was = x.record.placement
        let saved = x.save
        x.record.placement = b.record.placement
        st.takeConfigured(
          x,
          saved,
          "instance " & b.instance & " takes its configured placement " &
            b.record.placement & " in place of the retained " & was,
          refresh = true,
        )
    elif not x.mismatched and recordBytes(x.record) != recordBytes(b.record):
      # [IMPL-DECISION G160] Equal facts: the retained record takes the
      # configured artifact path and permission reasons. A mismatched one
      # keeps its retained record (l.1319). [IMPL-DECISION G505] An instance
      # the host lists in `artifact_adoption` takes a new artifact hash in the
      # same write (`reconcile` refused any other change), before the Loader
      # stages the bytes and before anything runs.
      let was = x.record.artifact.hash
      let saved = x.save
      x.record = b.record
      st.takeConfigured(
        x,
        saved,
        if was != b.record.artifact.hash:
          "instance " & b.instance & " adopted artifact " & b.record.artifact.id &
            " with digest " & digestText(b.record.artifact.hash) & " in place of " &
            digestText(was)
        else:
          "",
      )
    taken.add(x)
    if b.instance == q.instance:
      if not st.groupRegistry.isNil:
        let snap = st.groupRegistry.snapshot()
        for g in snap.groups:
          for gm in g.members:
            if gm.module == x.record.module:
              refuse(
                engineError(
                  ecInvalidParams,
                  "host_groups " & g.name & ": orchestration module " & x.record.module &
                    " cannot be a group member",
                )
              )
      role = x
  if not writeTaken():
    q.reply.answerError(ecModule, NotPersisted)
    return
  if moves.made:
    # Nothing hangs on this flush: a rename that a power cut undoes is made again by the
    # next start.
    syncDir(st.cfg.stateRoot.get).isOkOr:
      if moves.failed.isNone:
        moves.failed = Opt.some(engineError(ecModule, "state transfers: " & error))
  if moves.failed.isSome:
    q.reply.answerError(moves.failed.get.code, moves.failed.get.message)
    return
  for y in st.instances.values:
    if y.mismatched and y.state == msUnloaded and y.intent == inRequested:
      # [SPEC RUNTIME l.1322] It remains `unloaded` with the classification.
      # An `error` one keeps its cause until a recovery is refused (l.3612).
      st.blockedBy(y, fkStaticBindingMismatch)
  let x = st.orchestrator
  st.bootstrapReply = q.reply
  # [P5 §0.4 item 4] The request's own answer is kept for `checkBootstrap`.
  st.bootChan.open()
  st.bootOpen = true
  let own = addr st.bootChan
  if x.intent == inRequested and x.intentOrigin.host:
    st.recover(
      Request(
        kind: rqRecover,
        instance: x.id,
        origin: hostOrigin(),
        expectedRevision: Opt.some(x.revision),
        reply: own,
      )
    )
  else:
    if x.intent == inStopped:
      st.diagnose("startup re-established orchestration whose intent was stopped")
    elif x.intent == inRequested:
      st.diagnose(
        "startup re-established orchestration whose intent was requested by " &
          x.intentOrigin.instance
      )
    st.start(Request(kind: rqStart, instance: x.id, origin: hostOrigin(), reply: own))
  if st.storeFailed and x.attempt.isNil and x.state notin {msLoaded, msReady} and
      st.bootstrapReply != nil:
    # [IMPL] The accepting write failed (I82).
    st.bootstrapReply.answerError(ecModule, NotPersisted)
    st.bootstrapReply = nil
  st.checkBootstrap()

# The Module Loader instance --------------------------------------------------------

proc loaderRecord(): ModuleRecord =
  ## [IMPL-DECISION G246] The Loader instance's record: module and static
  ## binding `logos_module_loader`, primary contract the pinned Module Loader
  ## contract (so its provider record exists, RUN-0016), no state assignment.
  ModuleRecord(
    module: LoaderModuleName,
    strategy: stDirectStatic,
    binding: LoaderBindingId,
    primaryContract: toDigest(loaderRoots().contract),
  )

proc provisionBootstrapSettings(st: State, x: Inst) =
  ## [SPEC RUNTIME l.2465, l.2470, l.2476; plan §2.6 step 3 (R9);
  ## IMPL-DECISION G253] The protected construction supplies the Loader's
  ## permission settings: the selected profile's minimum, saved by
  ## `createInst` (or restored, `restoreSettings`) before the instance is
  ## first exposed. Its realization installs them: its construction is its
  ## authorization (CA l.339), so no decision narrows them. [G229] Without a
  ## profile nothing is installed.
  x.installed =
    if st.profiled:
      Opt.some(st.profile.minimum)
    else:
      Opt.none(seq[PermissionSetting])

proc establishLoader(st: State) =
  ## [SPEC RUNTIME l.1548-1554, l.1583, l.1600; BOOTSTRAP l.292-293; plan §2.6
  ## steps 1-4] Before the open is answered: the Loader instance, created or
  ## retained and re-established as G191 does for orchestration (a retained
  ## `requested` intent of the host is resumed; any other is replaced, with a
  ## diagnostic), authorized by the protected construction itself (no
  ## decision and no `execute` check, CA l.339 [IMPL-DECISION G253]), then
  ## realized by the bootstrap mechanism under its own startup deadline
  ## [IMPL-DECISION G61, amended 2026-11-14], which runs from here through
  ## its binding checks.
  let rec = loaderRecord()
  var x = st.instances.getOrDefault(LoaderInstanceId)
  if x.isNil:
    x = st.createInst(rec, LoaderInstanceId, hostOrigin()).valueOr:
      st.cannotStart(error.message)
      return
  elif recordBytes(x.record) != recordBytes(rec):
    let saved = x.save
    x.record = rec
    if st.accept(x, saved, exempt = true).isSome:
      st.cannotStart(NotPersisted)
      return
  x.configured = true
  st.ldr.inst = x
  st.provisionBootstrapSettings(x)
  let saved = x.save
  if not (x.intent == inRequested and x.intentOrigin.host):
    if x.intent == inStopped:
      st.diagnose("startup re-established the Module Loader whose intent was stopped")
    elif x.intent == inRequested:
      st.diagnose(
        "startup re-established the Module Loader whose intent was requested by " &
          x.intentOrigin.instance
      )
    x.intent = inRequested
    x.intentOrigin = hostOrigin()
    x.intentRevision = x.revision + 1
    x.startReceipt = Opt.none(StartReceipt)
  st.ldr.deadline = getMonoTime() + st.cfg.loaderStartupDeadline
  let id = st.nextJobId()
  let at = Attempt(
    id: id, token: "a-" & st.prefix & "-" & $id, inst: x, deadline: st.ldr.deadline
  )
  x.current = at.token
  x.state = msLoaded
  x.failure = Opt.none(Failure)
  x.enforced = Opt.none(Failure)
  x.provider = false
  let refused = st.accept(x, saved)
  if refused.isSome:
    st.cannotStart(refused.get.message)
    return
  st.beginAttempt(at)

# Transported route handles: the caller half (4b-2b; DECISIONS I90) ---------------

proc dropMaterial(st: State, route: string) =
  ## [plan §2.4, Rev R9 (c)] The consumer's material for `route`, zeroed.
  var m: Material
  if st.material.pop(route, m):
    m.burn()

proc keepMaterial(st: State, r: Route, path: string, t: RouteTicket) {.gcsafe.} =
  ## [plan §2.4] A live answer's material; it replaces an older one, whose
  ## ticket is left to expire [IMPL].
  st.dropMaterial(r.id)
  st.material[r.id] = Material(
    path: path,
    ticket: t,
    expires: min(r.monoDeadline.get(high(int64)), st.monoNow + MaxTicketLifetime),
  )

proc releaseCredit(st: State, l: Link, credit: int) =
  ## [SPEC TRANSPORT l.790-801] The I/O thread holds an Event's bytes until
  ## the owner is done with them; a closed connection's go with it.
  if credit > 0 and l.state == lkOpen and not l.closeSent:
    discard st.shared.tport.submitOwner(
      IoCommand(conn: l.conn, kind: IoCommandKind.cmdRelease, releaseBytes: credit)
    )

proc dropLinkSub(st: State, l: Link, ls: LinkSub) =
  ## The link's reference to a subscription goes, with its queued Events.
  while ls.queue.len > 0:
    st.releaseCredit(l, ls.queue.popFirst().credit)
  st.linkSubs.del(ls.sub)
  drop(subOf(ls.sub))

proc dropLinkSubs(st: State, l: Link) =
  ## [plan §2.9] Every subscription the link still holds: inactive already.
  for ls in l.subs.values:
    deactivate(subOf(ls.sub))
    st.dropLinkSub(l, ls)
  l.subs.clear()

proc endLinkSubs(st: State, l: Link, code: ErrorCode, pathLoss = false) =
  ## [SPEC INTERFACE l.1431-1435, l.1486-1487; TRANSPORT l.582-585; plan §2.7]
  ## The handle's path ended (its route, its connection or its consumer): no
  ## handler begins from now on and undelivered Events go. When `pathLoss` is
  ## true (the invocation path ended while the route remained ready), active
  ## subscriptions are marked `pathEnded` so `unsubscribe` on the unreleased
  ## handle returns LOGOS_OK locally without contacting the provider, and
  ## `observe_subscription_end` does NOT fire. A Subscribe still waiting fails
  ## with `code`; an Unsubscribe still waiting gets `code` and its subscription
  ## stays, inactive, until the handle is released, which waits for a handler
  ## still running (TRN-0290).
  var failed: seq[uint64]
  for ls in l.subs.values:
    deactivate(subOf(ls.sub))
    if pathLoss and ls.active:
      ls.pathEnded = true
    ls.active = false
    while ls.queue.len > 0:
      st.releaseCredit(l, ls.queue.popFirst().credit)
    if ls.subscribing != nil:
      ls.subscribing.answerError(code, "the handle's path ended")
      ls.subscribing = nil
      failed.add(ls.id)
    if ls.unsubscribing != nil:
      ls.unsubscribing.answerError(code, "the handle's path ended")
      ls.unsubscribing = nil
  for id in failed:
    var ls: LinkSub
    if l.subs.pop(id, ls):
      st.dropLinkSub(l, ls)

proc closeLink(st: State, l: Link) =
  ## [Rev R5] The link's connection goes: `cmdClose`, once. [plan §2.8] A
  ## hosted link's connection is its host's, which closes it itself.
  if l.hosted:
    return
  if l.state != lkClosed and not l.closeSent:
    l.closeSent = true
    if l.remoteSrc and st.shared.remoteSrc != nil and
        st.shared.remoteSrcHooks.linkClosed != nil:
      st.shared.remoteSrcHooks.linkClosed(
        st.shared.remoteSrc, l.consumer, l.route, uint64(l.conn), true
      )
    discard
      st.shared.tport.submitOwner(IoCommand(conn: l.conn, kind: IoCommandKind.cmdClose))

proc settleLink(st: State, l: Link) =
  ## [Rev R5] A link nothing keeps closes; a closed one nothing keeps goes.
  if l.idle:
    if l.state == lkClosed:
      st.dropLinkSubs(l)
      st.links.del(l.conn)
    else:
      st.closeLink(l)

proc dropHosted(st: State, l: Link) =
  ## [plan §2.8] A hosted link goes: its host's reference with it.
  st.links.del(l.conn)
  l.state = lkClosed
  if l.host != nil:
    dropHost(cast[Host](l.host))
    l.host = nil

proc hostedFired(st: State, l: Link) =
  ## [INTERFACE l.1454-1458; I86] A hosted handle's first terminal cause is
  ## known: an installed observer runs in its host, and its registration goes.
  if l.observing and l.observed.isSome:
    l.observing = false
    st.endRegsGone(l.consumer, 1)

proc linkObserved(st: State, l: Link) =
  ## [Rev R4; INTERFACE l.1454-1458; RUNTIME §4.1] The handle's path ended
  ## before its route: every live handle sharing `l` with an installed observer
  ## gets the first cause once.
  let r = st.linkRoute(l)
  if r.isNil:
    return
  var targets: seq[pointer]
  if l.handles.len > 0:
    targets = l.handles
  elif l.handle != nil:
    targets = @[l.handle]
  var fired = 0
  for h in targets:
    let i = r.handles.find(h)
    if i >= 0:
      r.handles.del(i)
      scheduleEnd(h, l.observed.get)
      st.dispatch(Job(id: st.nextJobId(), kind: jkObserveEnd, handle: h))
      inc fired
  if fired > 0:
    st.endRegsGone(r.consumer, fired)

proc linkConnectFailed(st: State, ev: IoEvent) =
  ## [plan §2.6 step 8; G259] No handle: the materialization's code, from the
  ## cause (`connectOutcome`), or the route's own if it ended meanwhile (K42).
  ## [K12, Rev R2] A peer that is not the expected identity fails the route
  ## with `transport-error`, which revokes its tickets, before the
  ## materialization is answered.
  let l = st.links.getOrDefault(ev.conn)
  if l.isNil:
    return
  if l.hosted:
    st.dropHosted(l)
  else:
    st.links.del(ev.conn)
  l.state = lkClosed
  let cause = l.routeCause
  let (code, failed) = connectOutcome(ev.failCause, ev.failCode)
  let r = st.linkRoute(l)
  if failed and r != nil and not r.isTerminal:
    st.diagnose(
      "route " & r.id &
        ": peer identity mismatch: the peer at its endpoint is not the expected identity; the route fails with transport-error"
    )
    if l.remoteSrc:
      st.endSrcRoute(r, rtFailed, Opt.some(rfTransportError))
    else:
      st.endRoute(r, rtFailed, Opt.some(rfTransportError))
  if l.connecting != nil:
    # [IMPL] With the I/O thread's reason, a fixed text (the close cause, such
    # as `ccHelloTimeout` or `ccPeerClosed`, or a system error), which tells a
    # deadline from a loss; a hosted consumer's host reports none.
    # [DECISIONS G953] A route that ended meanwhile is the answer's cause, and
    # its words: the connection's own failure followed from that end (a Hello
    # on an ended route is refused, and a host stops waiting at it).
    var msg = "the route's handle could not be connected"
    if cause.isSome:
      msg = "the route ended while its handle connected"
    elif ev.failMsg.len > 0:
      msg.add(": " & ev.failMsg)
    l.failConnecting(cause.get(code), msg)

proc connectLink(st: State, q: Request, r: Route) =
  ## [plan §2.6 steps 2-6; G258] A transported handle: the route's material,
  ## taken by move, opens one connection whose Hello redeems its ticket, and
  ## the reply waits for the outcome (`linkConnected`, `linkConnectFailed`),
  ## bounded by the Hello deadline. Without material, because the ticket was
  ## used or the answer was a replay, which carries none (G255), the handle is
  ## NOT_AUTHORISED and nothing is connected: `renew_route` issues a fresh
  ## ticket (K11).
  var m: Material
  if not st.material.pop(r.id, m):
    q.reply.answerError(
      ecNotAuthorised, "the route has no unused ticket; renew_route issues one"
    )
    return
  let e = st.sv.endpoints.getOrDefault(r.endpoint.get(0))
  if e.isNil:
    m.burn()
    q.reply.answerError(ecNotReady, "the provider's endpoint is gone")
    return
  let h = cast[ptr HandleState](q.handle)
  var schema = newSeq[byte](h.blob.len)
  for i in 0 ..< h.blob.len:
    schema[i] = h.blob.data[i]
  let conn = st.shared.tport.newConnId()
  let l = Link(
    conn: conn,
    route: r.id,
    consumer: r.consumer,
    attempt: q.attempt,
    handle: q.handle,
    generation: h.generation,
    state: lkConnecting,
    connecting: q.reply,
  )
  st.links[conn] = l
  when defined(lcnTestHooks):
    if st.connectFault.isSome:
      m.burn()
      let cause = st.connectFault.get
      st.connectFault = Opt.none(ConnectFailure)
      st.linkConnectFailed(
        IoEvent(
          conn: conn,
          kind: IoEventKind.evConnectFailed,
          failCode: ecTransport,
          failCause: cause,
          failMsg: "injected by the test",
        )
      )
      return
  var cmd = IoCommand(
    conn: conn,
    kind: IoCommandKind.cmdConnect,
    path: m.path,
    expected: st.shared.tport.expectedPeer(),
    module: e.module,
    ticket: m.ticket,
    selected: ContractInput(root: h.root, schema: schema, system: true),
    firstId: 0,
  )
  let ticketDigest = blake3(m.ticket)
  m.burn()
  when defined(lcnTestHooks):
    if st.spoilTicket:
      st.spoilTicket = false
      cmd.ticket[0] = cmd.ticket[0] xor 0xFF
  let sent = st.shared.tport.submitOwner(cmd)
  zeroMem(addr cmd.ticket[0], cmd.ticket.len)
  if sent != SubmitResult.sbOk:
    st.links.del(conn)
    q.reply.answerError(ecNotReady, "the transport is stopping")
  else:
    st.materializedTickets.incl(ticketDigest)

proc linkConnected(st: State, conn: ConnId) =
  ## [plan §2.6 step 7; RUN-0800, RUN-0802] The provider holds the session
  ## before the handle is returned. [Rev R4; K42] A route that ended while
  ## the link connected gives its cause, and the connection closes.
  let l = st.links.getOrDefault(conn)
  if l.isNil or l.state != lkConnecting:
    return
  let r = st.linkRoute(l)
  when defined(lcnTestHooks):
    if st.endConnecting and l.remoteSrc and r != nil:
      st.endConnecting = false
      r.remoteUseMono = Opt.some(st.monoNow)
  st.srcExpireIfDue(r)
  if l.state != lkConnecting:
    return # the route ended with that, and answered this handle (`linksEnded`)
  l.state = lkOpen
  if l.routeCause.isSome or r.isNil or r.isTerminal:
    let code = l.routeCause.get(if r.isNil: ecNotAuthorised else: r.endCode)
    l.failConnecting(code, "the route ended while its handle connected")
    if l.hosted:
      st.dropHosted(l)
    else:
      st.closeLink(l)
    return
  if st.expireLinkSessionIfDue(l):
    # [SPEC RUNTIME §9.3.8 l.2841, §9.3.16; G1368] The same for a session that
    # ended meanwhile, with its own bound or its route's remote-use decision.
    l.failConnecting(ecNotAuthorised, "the session ended while its handle connected")
    if l.hosted:
      st.dropHosted(l)
    return
  l.held = true
  r.pins.add(Pin(handle: l.handle, attempt: l.attempt))
  let reply = l.connecting
  l.connecting = nil
  reply.answer(Reply(conn: conn, legFdAdopted: l.legAdopted))

proc monoDeadlineFromValidMs(st: State, validForMs: Opt[uint64]): Opt[int64] =
  if validForMs.isNone:
    return Opt.none(int64)
  Opt.some(monoIn(validForMs.get, st.monoNow))

proc expireSrcRouteWallIfDue(st: State, r: Route) =
  ## [SPEC RUNTIME §9.3.16; CORE3C-F1] Expires a logical source-side remote
  ## route via `revokeSrcRoute` (never local `endRoute`) when its own logical
  ## `expiresAt` / `monoDeadline` has elapsed; its sessions, when its
  ## `remote_use_scope` decision has.
  if r != nil and not r.isTerminal and r.expired(st.wallNow, st.monoNow):
    st.revokeSrcRoute(r, rfAuthorityExpired)
  st.srcExpireIfDue(r)

proc linkSessionExpired(st: State, l: Link): bool =
  ## [SPEC RUNTIME §9.3.16; TRANSPORT §3.5; CORE3C-F1] Whether a remote link's
  ## own verified session wall or monotonic bound has elapsed.
  l != nil and l.remoteSrc and (
    (l.sessionExpiresAt.isSome and st.wallNow >= l.sessionExpiresAt.get) or
    (l.sessionMonoDeadline.isSome and st.monoNow >= l.sessionMonoDeadline.get)
  )

proc hostedClosed(st: State, l: Link, code: ErrorCode) {.gcsafe.}

proc expireLinkSessionIfDue(st: State, l: Link): bool =
  ## [SPEC RUNTIME §9.3.16; TRANSPORT §3.5; CORE3C-F1] Enforces an unrenewed
  ## remote provider session's predecessor bound independently of the logical
  ## route's `expiresAt`: closes/marks that session ended with NOT_AUTHORISED
  ## without revoking `st.srcRoutes`.
  if not st.linkSessionExpired(l):
    return false
  if l.hosted:
    st.hostedClosed(l, ecNotAuthorised)
  else:
    if l.state != lkClosed:
      st.endLinkSubs(l, ecNotAuthorised, pathLoss = l.routeCause.isNone)
      if (l.held or l.handles.len > 0) and l.observe(ecNotAuthorised):
        st.linkObserved(l)
      st.closeLink(l)
  true

proc linkAdmits(
    st: State, l: Link, r: Route, consumer, attempt, bare: string
): Opt[EngineError] =
  ## [SPEC RUNTIME §4.1, l.1261-1267; plan §2.6 step 1] A new call through a
  ## transported handle, in the order of a direct call's admission up to the
  ## per-call decision, which the provider side makes (l.1641): the method
  ## and the route's scope, then the route's end cause or the closed
  ## connection's, then the consumer's liveness.
  template refuse(code: ErrorCode, message: string): untyped =
    return Opt.some(engineError(code, message))

  if l.isNil or r.isNil or r.consumer != consumer or l.route != r.id:
    refuse(ecNotAuthorised, "not authorised")
  if l.remoteSrc:
    st.expireSrcRouteWallIfDue(r)
  else:
    st.expireIfDue(r)
  if r.selected.methodRoot(bare).isNone:
    st.noteInterface(r, bare)
    refuse(ecMethodNotFound, "unknown method " & bare)
  if not r.allowsMethod(bare):
    refuse(ecNotAuthorised, "the method is outside the route's access")
  if r.isTerminal:
    refuse(r.endCode, "the route is " & $r.state)
  if l.remoteSrc and st.expireLinkSessionIfDue(l):
    refuse(ecNotAuthorised, "the remote provider session's authorization has expired")
  let code = l.newCallCode
  if code.isSome:
    refuse(code.get, "the handle's connection has ended")
  let x = st.instances.getOrDefault(r.consumer)
  if x.isNil or attempt != x.current or x.state notin {msLoaded, msReady} or
      st.shuttingDown:
    refuse(ecNotReady, "the consumer is not live")
  Opt.none(EngineError)

proc linkCall(st: State, q: var Request, waitedTry = -1) =
  ## [plan §2.6; I90] A synchronous call through a transported handle: sent on
  ## its link once admitted; the reply waits for the Response.
  ## [DECISIONS G276] The payload moves into the command, or is wiped.
  var parked = false
  defer:
    if not parked:
      wipe(q.payload)
  let l = st.links.getOrDefault(q.conn)
  let r = st.linkRoute(l)
  let refused = st.linkAdmits(l, r, q.origin.instance, q.attempt, q.bare)
  if refused.isSome:
    q.reply.answerError(refused.get.code, refused.get.message)
    return
  if l.remoteSrc:
    let gate = st.srcRouteCallGate(r, waitedTry)
    if gate.isSome:
      if gate.get.parked:
        parked = true
        st.srcReauthWaiters.mgetOrPut((r.consumer, r.id), @[]).add(
          SrcWaiter(kind: swLinkCall, waitedTry: r.reauthTry, req: move q)
        )
      else:
        q.reply.answerError(gate.get.code, gate.get.message)
      return
  let tag = l.takeTag()
  l.calls[tag] = q.reply
  let sent = st.shared.tport.submitOwner(
    IoCommand(
      conn: l.conn,
      kind: IoCommandKind.cmdCall,
      tag: tag,
      methodName: q.bare,
      params: move q.payload,
    )
  )
  if sent != SubmitResult.sbOk:
    l.calls.del(tag)
    q.reply.answerError(ecNotReady, "the transport is stopping")

proc linkSubmit(st: State, a: AsyncRec, c: ptr AsyncCall, waitedTry = -1) =
  ## [plan §2.6; I90] An asynchronous call through a transported handle: the
  ## Runtime thread admits it as `linkCall` does and sends it itself; no call
  ## worker is involved. Its Response decides it (`linkResponse`); until then
  ## it holds its link (IF l.1487, l.2001-2004).
  let bare = c.methodOf
  let l = st.links.getOrDefault(c.link)
  let r = st.linkRoute(l)
  let refused = st.linkAdmits(l, r, a.consumer, a.attempt, bare)
  if refused.isSome:
    var params = c.paramsOf
    st.endCall(a, notReadyAfter(c.blobOf, bare, params, refused.get), okResult)
    wipe(params) # [DECISIONS G276]
    if l != nil:
      st.settleLink(l)
    return
  if l.remoteSrc:
    let gate = st.srcRouteCallGate(r, waitedTry)
    if gate.isSome:
      if gate.get.parked:
        retainCall(c)
        st.srcReauthWaiters.mgetOrPut((r.consumer, r.id), @[]).add(
          SrcWaiter(
            kind: swLinkAsync, waitedTry: r.reauthTry, asyncRec: a, asyncCall: c
          )
        )
      else:
        var params = c.paramsOf
        st.endCall(a, notReadyAfter(c.blobOf, bare, params, gate.get), okResult)
        wipe(params)
        if l != nil:
          st.settleLink(l)
      return
  let tag = l.takeTag()
  retainCall(c)
  l.asyncs[tag] = a.call
  a.linkTag = tag
  let sent = st.shared.tport.submitOwner(
    IoCommand(
      conn: l.conn,
      kind: IoCommandKind.cmdCall,
      tag: tag,
      methodName: bare,
      params: c.paramsOf,
    )
  )
  if sent != SubmitResult.sbOk:
    l.asyncs.del(tag)
    dropCall(c)
    st.endCall(a, failure(ecNotReady, "the transport is stopping"), okResult)

proc linkDecide(st: State, p: pointer, r: sink Result[seq[byte], InvocationFailure]) =
  ## An asynchronous call's Response, or its failure: its outcome unless one
  ## was decided (a cancellation, a timeout); the link's reference goes.
  ## [DECISIONS G276] `r` is wiped once decided on: the call keeps its own
  ## copy, and a late one is dropped.
  var r = r
  let c = asyncOf(p)
  if c.decide(r, okResult):
    let a = st.asyncCalls.getOrDefault(p)
    if a != nil:
      st.asyncTerminal(a)
  wipe(r)
  dropCall(c)

proc linkResponse(st: State, conn: ConnId, tag: uint64, o: sink CallOutcome) =
  ## [SPEC TRANSPORT §3.2, §3.4] A call's terminal outcome on a link,
  ## including the synthetic TRANSPORT_ERROR of a lost connection (l.527). A
  ## late Response after Cancel finds its call decided and is discarded.
  ## [DECISIONS G276] What is not handed on is wiped.
  var o = o
  defer:
    wipe(o)
  let l = st.links.getOrDefault(conn)
  if l.isNil:
    return
  var reply: ReplyChannel
  var p: pointer
  if l.calls.pop(tag, reply):
    if o.ok:
      reply.answer(Reply(bytes: move o.result))
    else:
      reply.answer(Reply(failure: Opt.some(o.failure)))
  elif l.asyncs.pop(tag, p):
    if o.ok:
      st.linkDecide(p, Result[seq[byte], InvocationFailure].ok(move o.result))
    else:
      st.linkDecide(p, Result[seq[byte], InvocationFailure].err(o.failure))
  st.settleLink(l)

proc linkLocalFailure(st: State, ev: IoEvent) =
  ## [plan §2.6 step 3] A Request the caller session refused: nothing was
  ## sent. [SPEC RUNTIME l.1270-1271; P5 Q-r B2] A connection already ending
  ## or gone is TRANSPORT_ERROR: `linkAdmits` admitted the call, so a cause
  ## that ended it since is no new operation's. An INVALID_PARAMS gets its
  ## validation detail from the selected contract.
  let l = st.links.getOrDefault(ev.conn)
  if l.isNil:
    st.diagnose("transport: " & ev.localMsg)
    return
  var code = ev.localCode
  if code == ecNotReady:
    code = ecTransport
  let f = InvocationFailure(code: code, message: Opt.some(ev.localMsg))
  var reply: ReplyChannel
  var p: pointer
  if l.calls.pop(ev.localTag, reply):
    reply.answer(Reply(failure: Opt.some(f), recheck: code == ecInvalidParams))
  elif l.asyncs.pop(ev.localTag, p):
    let c = asyncOf(p)
    var g = f
    if code == ecInvalidParams:
      let sel = selectedOf(c.blobOf)
      if sel.isOk:
        var params = c.paramsOf
        let v = checkRequest(sel.get, c.methodOf, params)
        wipe(params) # [DECISIONS G276]
        if v.isErr:
          g = v.error
        elif sel.get.marked(c.methodOf).request:
          wipe(v.get)
    st.linkDecide(p, Result[seq[byte], InvocationFailure].err(g))
  else:
    st.diagnose("transport: " & ev.localMsg)
  st.settleLink(l)

proc closeCode(st: State, l: Link, code: ErrorCode): ErrorCode =
  ## What `l` ends with now that its connection closed with `code`: its route's
  ## cause, if the route ended first. [IMPL-DECISION G1457] The remote source ends
  ## some routes itself and closes their sessions before it can tell this thread,
  ## so `l` takes the cause from it, as from `linksEnded` (RUNTIME l.1276, l.3006;
  ## INTERFACE l.1457-1460). Else a remote session past its bound is a known end.
  if l.remoteSrc and l.routeCause.isNone and st.shared.remoteSrc != nil and
      st.shared.remoteSrcHooks.routeEndCause != nil:
    l.routeCause =
      st.shared.remoteSrcHooks.routeEndCause(st.shared.remoteSrc, l.consumer, l.route)
  if l.routeCause.isSome:
    l.routeCause.get
  elif l.remoteSrc and st.linkSessionExpired(l):
    ecNotAuthorised
  else:
    code

const FirstCauseWait = initDuration(milliseconds = 500) ## [IMPL-DECISION G1522]

when defined(lcnTestHooks):
  var
    firstCauseWaitMs: Atomic[int]
    reasonsLost: Atomic[bool]

  proc setFirstCauseWaitMsForTests*(ms: int) =
    ## Test hook [G1522]: for `FirstCauseWait`; 0 restores it.
    firstCauseWaitMs.store(ms)

  proc loseCloseReasonsForTests*(on: bool) =
    ## Test hook [G1522]: a remote session's end comes without the reason that its
    ## provider gave, as if the frame had been lost on its way.
    reasonsLost.store(on)

proc mayLearnCause(st: State, l: Link, code: ErrorCode): bool =
  ## [IMPL-DECISION G1522; SPEC RUNTIME §9.3.9.2, l.1274-1280; INTERFACE l.1457-1465]
  ## `l` closed and nobody knows why. Under Open Admission the admission may have ended,
  ## whose news comes by another connection. Its observer is told once, so it is not
  ## told yet: `linksEnded` gives the cause, or `causeOver` ends the wait. New operations
  ## and subscriptions do not wait.
  let r = st.linkRoute(l)
  if code != ecTransport or not l.remoteSrc or l.observed.isSome or l.routeCause.isSome or
      r.isNil or r.isTerminal or not r.srcOpen or st.shuttingDown:
    return false
  var wait = FirstCauseWait
  when defined(lcnTestHooks):
    if firstCauseWaitMs.load > 0:
      wait = initDuration(milliseconds = firstCauseWaitMs.load)
  l.causeUntil = Opt.some(getMonoTime() + wait)
  st.causeDue.addLast(l)
  true

proc linkClosed(st: State, ev: IoEvent) =
  ## [plan §2.6, §2.8 step 5; Rev R4] The link's connection ended. Calls still
  ## awaiting it were answered TRANSPORT_ERROR by the I/O thread first (T
  ## l.527). Unless the route ended first, the handle's first cause is the
  ## connection's (`closedCode`: TF-15, G256); the route stays as it is (R
  ## l.3335), and `renew_route` with a new materialization gives a working
  ## handle.
  let l = st.links.getOrDefault(ev.conn)
  if l.isNil:
    return
  l.state = lkClosed
  if l.remoteSrc and st.shared.remoteSrc != nil and
      st.shared.remoteSrcHooks.linkClosed != nil:
    st.shared.remoteSrcHooks.linkClosed(
      st.shared.remoteSrc, l.consumer, l.route, uint64(l.conn), true
    )
  for reply in l.calls.values:
    reply.answer(Reply(failure: Opt.some(InvocationFailure(code: ecTransport))))
  l.calls.clear()
  var held: seq[pointer]
  for p in l.asyncs.values:
    held.add(p)
  l.asyncs.clear()
  for p in held:
    st.linkDecide(
      p,
      Result[seq[byte], InvocationFailure].err(
        failure(ecTransport, "the connection closed")
      ),
    )
  # [SPEC TRANSPORT l.582-585, §3.2; INTERFACE §2.5 l.1435, l.1486-1487]
  # Its subscriptions deactivate with it; if the route itself remains ready,
  # `pathLoss = true` lets local `unsubscribe` return LOGOS_OK without firing
  # `observe_subscription_end`.
  var closed = closedCode(ev.cause, ev.code)
  when defined(lcnTestHooks):
    if l.remoteSrc and reasonsLost.load:
      closed = ecTransport
  let code = st.closeCode(l, closed)
  st.endLinkSubs(l, code, pathLoss = l.routeCause.isNone)
  if (l.held or l.handles.len > 0) and not st.mayLearnCause(l, code) and l.observe(code):
    st.linkObserved(l)
  st.settleLink(l)

proc linksEnded(st: State, r: Route, remoteSrc = false) {.gcsafe.} =
  ## [plan §2.8 steps 1-2; K13] The caller half first: each of the route's
  ## links learns the route's cause, which new operations report from now on,
  ## and takes it as its first cause unless the connection ended before; the
  ## route's unused material goes with its tickets.
  if not remoteSrc:
    st.dropMaterial(r.id)
  var firsts: seq[LcnCarrierLinkFirst]
  var connecting: seq[Link]
  for l in st.links.values:
    if l.route == r.id and l.consumer == r.consumer and l.remoteSrc == remoteSrc:
      l.routeCause = Opt.some(r.endCode)
      discard l.observe(r.endCode)
      st.endLinkSubs(l, r.endCode)
      if l.hosted:
        st.hostedFired(l)
        firsts.add(
          LcnCarrierLinkFirst(
            link: l.conn, first: uint8(ord(l.observed.get(r.endCode)))
          )
        )
      elif l.connecting != nil:
        connecting.add(l)
  for l in connecting:
    # [DECISIONS G953; K42] A materialization still connecting answers the
    # route's cause now, not at its Hello or `helloTimeout`, and its connection
    # closes. Its late connect event is ignored (`linkConnected`: not
    # connecting); a late failure or close only drops the link.
    l.failConnecting(r.endCode, "the route ended while its handle connected")
    st.closeLink(l)
    l.state = lkClosed
  let x = st.instances.getOrDefault(r.consumer)
  if x != nil and x.hosted and x.hostOf != nil:
    # [plan §2.8; part 4b-3.3] The consumer's host learns the route's cause,
    # which its handles' subscriptions end with and each observer gets when
    # it is the handle's first, and wipes the route's retained ticket; queued,
    # never a write from this thread.
    notify(
      x.hostOf,
      toMessage(
        LcnCarrierRouteEnded(
          route: r.id,
          code: uint8(ord(r.endCode)),
          revoked: r.state == rtRevoked,
          links: firsts,
        )
      ),
    )

proc linksOfAttemptEnded(st: State, token: string) {.gcsafe.} =
  ## [SPEC INTERFACE l.1960-1962] None of the attempt's handles remains valid:
  ## their links close; a materialization still connecting is NOT_READY.
  var mine: seq[Link]
  for l in st.links.values:
    if l.attempt == token:
      mine.add(l)
  for l in mine:
    if l.connecting != nil:
      l.failConnecting(ecNotReady, "the consumer's realization ended")
    st.endLinkSubs(l, ecNotReady)
    l.held = false
    if l.hosted:
      # [plan §2.8] Its host is ending: its registration goes with the link.
      if l.observing:
        l.observing = false
        st.endRegsGone(l.consumer, 1)
      st.dropHosted(l)
    else:
      st.closeLink(l)

proc linksStopped(st: State) =
  ## [plan §2.9] The Runtime thread leaves: nothing still parked on a link
  ## waits for an event that no longer comes.
  for l in st.links.values:
    if l.connecting != nil:
      l.failConnecting(ecNotReady, "the Runtime stopped")
    for reply in l.calls.values:
      reply.answerError(ecNotReady, "the Runtime stopped")
    for p in l.asyncs.values:
      dropCall(asyncOf(p))
    for ls in l.subs.values:
      if ls.subscribing != nil:
        ls.subscribing.answerError(ecNotReady, "the Runtime stopped")
      if ls.unsubscribing != nil:
        ls.unsubscribing.answerError(ecNotReady, "the Runtime stopped")
    l.state = lkClosed
    st.dropLinkSubs(l)
    if l.host != nil:
      dropHost(cast[Host](l.host))
      l.host = nil
  st.links.clear()
  for w in st.pubWaits.values:
    if w.reply != nil:
      w.reply.answerError(ecNotReady, "the Runtime stopped")
  st.pubWaits.clear()
  for m in st.material.mvalues:
    m.burn()
  st.material.clear()
  for waiting in st.srcReauthWaiters.mvalues:
    for w in waiting.mitems:
      case w.kind
      of swLinkCall:
        w.req.reply.answerError(ecNotReady, "the Runtime stopped")
        wipe(w.req.payload)
      of swLinkAsync:
        dropCall(w.asyncCall)
      of swOp:
        w.op.q.reply.answerError(ecNotReady, "the Runtime stopped")
  st.srcReauthWaiters.clear()

# A hosted consumer's route handles (4b-3.3) ------------------------------------

proc hostedMaterialize(st: State, q: Request, r: Route) =
  ## [plan §2.8; RUN-0177-RUN-0179; part 4b-3.3] After the §4.1 checks against
  ## the Runtime's current state, a hosted consumer's handle is a hosted link:
  ## the host connects with the invocation material it retained (RUN-0174), to
  ## the peer identity and module given here (TRN-0187). Without material the
  ## handle is NOT_AUTHORISED and nothing is connected (K11), as for a direct
  ## consumer; a route a hosted end has is local-transport (G272).
  if r.mode != rmLocalTransport:
    q.reply.answerError(ecNotReady, "a hosted consumer's route is not local-transport")
    return
  if not q.material:
    q.reply.answerError(
      ecNotAuthorised, "the route has no unused ticket; renew_route issues one"
    )
    return
  let e = st.sv.endpoints.getOrDefault(r.endpoint.get(0))
  let x = st.instances.getOrDefault(r.consumer)
  let h = (if x.isNil: nil else: x.hostOf)
  if e.isNil or h.isNil:
    q.reply.answerError(ecNotReady, "the provider's endpoint is gone")
    return
  retain(h)
  let l = Link(
    conn: st.shared.tport.newConnId(),
    route: r.id,
    consumer: r.consumer,
    attempt: q.attempt,
    generation: nextGeneration(),
    state: lkConnecting,
    hosted: true,
    host: h,
    targetPath: e.ep.path,
  )
  l.handle = cast[pointer](l) # its pin's identity, never dereferenced
  st.links[l.conn] = l
  st.hostedMatPending[r.id] = st.hostedMatPending.getOrDefault(r.id) + 1
  var uid = st.shared.tport.euid
  when defined(lcnTestHooks):
    if st.connectFault == Opt.some(cfPeerMismatch):
      # The host's own peer check meets an identity other than the one given.
      st.connectFault = Opt.none(ConnectFailure)
      uid = uid xor 1
  q.reply.answer(Reply(conn: l.conn, uid: uid, module: e.module))

proc hostedLink(st: State, q: Request): Link =
  ## The hosted link `q` names, when the calling attempt made it.
  let l = st.links.getOrDefault(q.conn)
  if l.isNil or not l.hosted or l.attempt != q.attempt or l.consumer != q.origin.instance:
    return nil
  l

proc hostedConnectPath(st: State, q: Request) =
  ## [Track B; B-C1; LOADER §5.4] Verifies that `q.conn` is a currently
  ## connecting hosted link belonging to `q`'s consumer attempt and that its
  ## route is still active (`rtReady`), then yields `l.targetPath` exactly once
  ## so the Runtime's proxy worker can connect and transfer the socket fd.
  let l = st.hostedLink(q)
  if l.isNil or l.state != lkConnecting or l.brokered or l.targetPath.len == 0:
    q.reply.answerError(ecNotAuthorised, "no authorized route link to connect")
    return
  let r = st.routes.getOrDefault(l.route)
  if r.isNil or r.state != rtReady:
    q.reply.answerError(ecNotAuthorised, "the route is no longer active")
    return
  l.brokered = true
  q.reply.answer(Reply(legPath: l.targetPath))

proc hostedResult(st: State, q: Request) =
  ## [plan §2.8; RUN-0800, RUN-0802; K12, Rev R15] The host's connection
  ## completed its Hello, or failed: answered as a direct handle's
  ## (`linkConnected`, `linkConnectFailed`), so a peer that is not the
  ## expected identity fails the route before the materialization is answered.
  let l = st.hostedLink(q)
  if l.isNil or l.state != lkConnecting:
    q.reply.answerError(ecNotReady, "the consumer's realization ended")
    return
  l.connecting = q.reply
  if not q.connectFailed:
    st.linkConnected(l.conn)
    return
  if not l.remoteSrc:
    let pending = st.hostedMatPending.getOrDefault(l.route)
    if pending > 1:
      st.hostedMatPending[l.route] = pending - 1
    elif pending == 1:
      st.hostedMatPending.del(l.route)
  let cause =
    if q.failCause <= uint8(ord(high(ConnectFailure))):
      ConnectFailure(q.failCause)
    else:
      cfConnect
  # [IMPL] The host reports the cause, not the I/O thread's text: the cause's
  # words tell a deadline or a loss from a refusal.
  let why =
    case cause
    of cfCapacity: "too many outbound connections"
    of cfConnect: "the endpoint could not be connected to"
    of cfPeerMismatch: "the peer is not the expected identity"
    of cfHello: "the Hello exchange failed or timed out"
    of cfContract: "the selected contract's construction input is invalid"
    of cfUnsupported: "this platform has no unix-stream profile"
    of cfShutdown: "the host's transport is stopping"
  st.linkConnectFailed(
    IoEvent(
      conn: l.conn,
      kind: IoEventKind.evConnectFailed,
      failCode: q.code,
      failCause: cause,
      failMsg: "reported by the consumer's Module Host: " & why,
    )
  )

proc hostedClosed(st: State, l: Link, code: ErrorCode) =
  ## [plan §2.6, §2.8 step 5; Rev R4; CORE3C-R2-F1] The host's connection for
  ## `l` ended with `code` (TF-15, G256): unless the route ended first, that is
  ## the handle's first cause (`closeCode`).
  if l.state == lkClosed:
    return
  var closed = code
  when defined(lcnTestHooks):
    if l.remoteSrc and reasonsLost.load:
      closed = ecTransport
  let effCode = st.closeCode(l, closed)
  l.state = lkClosed
  if l.remoteSrc and st.shared.remoteSrc != nil and
      st.shared.remoteSrcHooks.linkClosed != nil:
    let ioConn =
      if l.sharedConn != 0:
        l.sharedConn
      else:
        uint64(l.conn)
    st.shared.remoteSrcHooks.linkClosed(
      st.shared.remoteSrc, l.consumer, l.route, ioConn, true
    )
  if l.held and not st.mayLearnCause(l, effCode):
    discard l.observe(effCode)
  st.hostedFired(l)

proc causeOver(st: State, l: Link) =
  ## [IMPL-DECISION G1522] The wait of `mayLearnCause` is over. Without a cause by now
  ## `l` ended by the loss of its connection, for good.
  l.causeUntil = Opt.none(MonoTime)
  if st.links.getOrDefault(l.conn) != l or not l.observe(st.closeCode(l, ecTransport)):
    return # released, or told by the end of its route
  if not l.hosted:
    st.linkObserved(l)
  else:
    st.hostedFired(l)
    if l.host != nil:
      notify(
        cast[Host](l.host),
        toMessage(LcnCarrierLinkEnded(link: l.conn, first: uint8(ord(l.observed.get)))),
      )

proc hostedAdmit(st: State, q: Request) =
  ## [SPEC RUNTIME §4.1, l.1261-1267; INTERFACE §2.5; plan §2.8] One
  ## operation through a hosted handle, decided as a direct transported
  ## handle's before anything goes on its connection: a call (`linkAdmits`),
  ## a subscribe, an unsubscribe, an observer's installation (`observeEnd`).
  let l = st.hostedLink(q)
  let r = st.linkRoute(l)
  if l.isNil or r.isNil:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if q.closed.isSome:
    st.hostedClosed(l, q.closed.get)
  case q.op
  of 0:
    let refused = st.linkAdmits(l, r, q.origin.instance, q.attempt, q.bare)
    if refused.isSome:
      q.reply.answerError(refused.get.code, refused.get.message)
      return
    if l.remoteSrc:
      st.requireSrcRouteOp(q, r)
  of 1:
    let refused = st.linkSubscribeRefusal(l, r, q)
    if refused.isSome:
      q.reply.answerError(refused.get.code, refused.get.message)
      return
    if l.remoteSrc:
      st.requireSrcRouteOp(q, r)
  of 5:
    # [SPEC RUNTIME §9.3.8; CORE3B-F2; CORE3C-F1] Hosted remote event-delivery
    # gate: checks logical route expiry, per-session verified bound, and
    # `remote_use_scope`.
    if l.remoteSrc:
      st.expireSrcRouteWallIfDue(r)
    if r.isTerminal:
      q.reply.answerError(r.endCode, "the route is " & $r.state)
      return
    if l.remoteSrc and st.expireLinkSessionIfDue(l):
      q.reply.answerError(
        ecNotAuthorised, "the remote provider session's authorization has expired"
      )
      return
    let code = l.newCallCode
    if code.isSome:
      q.reply.answerError(code.get, "the handle's connection has ended")
      return
    if l.remoteSrc:
      st.requireSrcRouteOp(q, r)
  of 2:
    if l.remoteSrc:
      st.expireSrcRouteWallIfDue(r)
      discard st.expireLinkSessionIfDue(l)
    if r.isTerminal:
      q.reply.answerError(r.endCode, "the route is " & $r.state)
      return
    if l.routeCause.isSome:
      q.reply.answerError(l.routeCause.get, "the route has ended")
      return
    # [SPEC INTERFACE §2.5 l.1486-1487] When the handle's invocation path ended
    # while the route remains ready (`l.state == lkClosed`), allow the host to
    # answer LOGOS_OK locally for subscriptions deactivated by that path loss
    # (and `l.first` / `l.closed` for unknown IDs).
  of 4:
    # [SPEC INTERFACE l.1459, l.1477; DECISIONS I105] A subscription-end
    # registration: refused as `observe_end` would be on a terminal handle;
    # the registration is the host's.
    if l.remoteSrc:
      st.expireSrcRouteWallIfDue(r)
      discard st.expireLinkSessionIfDue(l)
    if l.observed.isSome:
      q.reply.answerError(l.observed.get, "the handle's path has ended")
      return
    if r.isTerminal:
      q.reply.answerError(r.endCode, "the route is " & $r.state)
      return
  of 3:
    if l.remoteSrc:
      st.expireSrcRouteWallIfDue(r)
      discard st.expireLinkSessionIfDue(l)
    if l.observed.isSome:
      q.reply.answerError(l.observed.get, "the handle's path has ended")
      return
    if r.isTerminal:
      q.reply.answerError(r.endCode, "the route is " & $r.state)
      return
    if l.observing:
      q.reply.answerError(ecInvalidParams, "an observer is already installed")
      return
    if st.endRegs.getOrDefault(r.consumer) >= st.limits.endRegsPerConsumer or
        st.endRegsTotal >= st.limits.endRegsTotal:
      # [SPEC INTERFACE l.1451-1452; IFC-0660; I86]
      q.reply.answerError(ecModule, "no local registration capacity")
      return
    l.observing = true
    st.endRegs.inc(r.consumer)
    inc st.endRegsTotal
  else:
    q.reply.answerError(ecModule, "an unknown handle operation")
    return
  q.reply.answer(Reply())

proc hostedClosedReport(st: State, q: Request) =
  ## The host's report of its connection's end; the reply is the handle's
  ## first terminal cause, if it is known. Else it follows (G1522).
  let l = st.hostedLink(q)
  if l.isNil:
    q.reply.answer(Reply(first: q.code))
    return
  st.hostedClosed(l, q.code)
  if l.observed.isNone and l.causeUntil.isSome:
    q.reply.answer(Reply(firstFollows: true))
    return
  q.reply.answer(Reply(first: l.observed.get(st.closeCode(l, q.code))))

proc hostedReleased(st: State, q: Request) =
  ## [SPEC INTERFACE §5.2 l.3926-3928] A hosted handle was released: its pin
  ## and its observer's registration go with its link.
  let l = st.hostedLink(q)
  if l.isNil:
    q.reply.answer(Reply())
    return
  let r = st.linkRoute(l)
  if l.observing:
    l.observing = false
    st.endRegsGone(l.consumer, 1)
  l.held = false
  st.dropHosted(l)
  if l.remoteSrc and st.shared.remoteSrc != nil and
      st.shared.remoteSrcHooks.linkClosed != nil:
    let ioConn =
      if l.sharedConn != 0:
        l.sharedConn
      else:
        uint64(l.conn)
    var stillShared = false
    for p in st.links.values:
      if p.hosted and p.remoteSrc and p.state != lkClosed:
        let pIo =
          if p.sharedConn != 0:
            p.sharedConn
          else:
            uint64(p.conn)
        if pIo == ioConn:
          stillShared = true
          break
    if not stillShared:
      # [SPEC RUNTIME §4.1, §9.3.16; CORE3C-F2] Synchronously fence `sr.live`
      # before `release()` returns; `closeRemote = false` lets the host finish
      # any lingering async call on `ioConn` while preventing new attachments
      # or SessionRenewal ticket burn on the released session.
      st.shared.remoteSrcHooks.linkClosed(
        st.shared.remoteSrc, l.consumer, l.route, ioConn, false
      )
  if r != nil:
    for j, p in r.pins:
      if p.handle == l.handle:
        r.pins.delete(j)
        break
    if not l.remoteSrc:
      st.settle(r)
  q.reply.answer(Reply())

# Route handles ------------------------------------------------------------------

proc remoteUseInForce(st: State, q: Request, consumer: string): Opt[Reply] =
  ## [SPEC RUNTIME §9.3.8; G1368] The validity of the decision under
  ## which the route `q` names is used, when it is for the addresses `q` names and
  ## nothing has put it in doubt: never more than what either clock leaves.
  let r = st.srcRoutes.getOrDefault((consumer, q.route))
  let (wall, mono) = st.clocks
  if r.isNil or r.isTerminal or not r.authority or r.reauth != raNone or r.signerEnded or
      r.remoteUseTarget != q.instance or r.remoteUseBinding != q.payload or
      r.remoteUseControl != q.remoteUseControl or r.remoteUseUntil.isNone or
      r.remoteUseMono.isNone or r.remoteUseExpired or r.remoteUseOver(wall, mono):
    return Opt.none(Reply)
  let left =
    min(r.remoteUseUntil.get - wall, uint64(r.remoteUseMono.get - mono) div 1_000_000)
  Opt.some(
    Reply(remoteUseIssuedAt: r.remoteUseIssuedAt, remoteUseUntil: Opt.some(wall + left))
  )

func nearlyFull(inForce: Reply, wallNow: uint64): bool =
  ## [IMPL; G1368] No more than a tenth of the decision's validity has passed.
  let until = inForce.remoteUseUntil.get(0)
  until > wallNow and until > inForce.remoteUseIssuedAt and
    (until - wallNow) >= (until - inForce.remoteUseIssuedAt) div 10 * 9

proc connectRemoteAuth(st: State, q: Request) =
  ## [SPEC CA §3.7; RUNTIME §9.3.8; PLAN-C1] Checks the consumer's attempt and
  ## evaluates one exact `remote_use_scope` for `q.payload` (canonical
  ## `remote_binding_input`) targeting `q.instance`, and for a route one for
  ## `q.remoteUseControl` too, if that is another address [G1379]. The decision,
  ## or both as one (`together`), is in `answers`.
  ## With `q.route`, for a successor of that route's session [G1368]: the
  ## decision in force is the answer, in `remoteUseUntil`, while it has nearly
  ## its full validity, and when none comes by `q.decideBy`.
  let x = st.caller(q).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  let renews = q.route.len > 0
  if renews and (st.op.isNil or st.op.passes == 0):
    let inForce = st.remoteUseInForce(q, x.id)
    if inForce.isSome and inForce.get.nearlyFull(st.wallNow):
      q.reply.answer(inForce.get)
      return
  var reqs = @[
    AuthzRequest(
      action: aaRemoteUse,
      operation: "connect_remote",
      consumer: x.id,
      target: q.instance,
      targetRuntime: q.instance,
      binding: q.payload,
      contract: @(q.root),
      fresh: q.rebuilt,
      decideBy: q.decideBy,
    )
  ]
  if q.remoteUseControl.len > 0 and q.remoteUseControl != q.payload:
    reqs.add(reqs[0])
    reqs[1].binding = q.remoteUseControl
  let answers = st.decide(reqs).valueOr:
    return
  let d = answers.together
  if renews and d.outcome in {azEvaluationFailed, azRefused}:
    # [SPEC RUNTIME §9.3.8 l.2840] No answer withdraws nothing.
    let inForce = st.remoteUseInForce(q, x.id)
    if inForce.isSome:
      q.reply.answer(inForce.get)
      return
  if not d.allows:
    q.reply.answer(Reply(error: Opt.some(notAuthorised()), answers: @[d]))
    return
  st.requireReady(q)
  q.reply.answer(Reply(answers: @[d]))

proc authorizeRemoteTrust(st: State, q: Request) =
  ## [SPEC CA §3.4; RUNTIME l.1733; G1363] The decisions on remote trust changes
  ## that a running module of this Runtime asked the host for. The host is no
  ## consumer, so one must be named.
  let x = st.instances.getOrDefault(q.instance)
  if x.isNil or x.state notin {msLoaded, msReady}:
    q.reply.answerError(ecInvalidParams, "no running module instance " & q.instance)
    return
  for r in q.authz:
    if r.targetRuntime == st.runtimeId:
      q.reply.answerError(
        ecInvalidParams, "a remote trust record cannot name this Runtime"
      )
      return
  let d = st.decide(q.authz).valueOr:
    return
  for a in d:
    if a.outcome == azEvaluationFailed:
      q.reply.answerError(ecNotReady, "the authority gave no decision: " & a.reason)
      return
    if not a.allows:
      q.reply.answerError(ecNotAuthorised, "not authorised")
      return
  q.reply.answer(Reply())

proc adoptSrcExpiry(r: Route, q: Request) =
  ## [SPEC RUNTIME §9.3.16] The route's expiry as of the newest state of it that
  ## was reported here: an opening may still bring the one from before a renewal.
  if q.expiresAt.isSome and q.routeRev >= r.srcRev:
    r.srcRev = q.routeRev
    r.expiresAt = q.expiresAt

proc adoptSrcRemoteUse(st: State, r: Route, q: Request) =
  ## [SPEC RUNTIME §9.3.8] The `remote_use_scope` decision `q` brings. One taken
  ## before the authority changed again authorizes nothing: a route without
  ## another decision for these addresses is evaluated anew before its first use,
  ## and any other stays as the change left it. Without a decision [G1379]: a
  ## route that came back through another Runtime Control address depends on that
  ## one from here on, and is evaluated for it at once. A report from before the
  ## newest one (`adoptSrcExpiry`) does not bring an earlier Control address back,
  ## and its decision does not serve for the later one.
  if not st.authorityMode:
    return
  let control =
    if r.authority and q.routeRev < r.srcRev: r.remoteUseControl else: q.remoteUseControl
  if q.remoteUseBinding.len == 0:
    if r.authority and control.len > 0 and control != r.remoteUseControl:
      r.remoteUseControl = control
      if r.reauth notin {raQueued, raNeeded}:
        st.startSrcReauth(r)
    return
  let k = (r.consumer, r.id)
  let current = q.authSeq == st.srcAuthSeq and control == q.remoteUseControl
  let first =
    not r.authority or r.remoteUseBinding != q.remoteUseBinding or
    r.remoteUseControl != control or r.remoteUseTarget != q.remoteUseTarget
  if first:
    inc r.reauthTry # an evaluation under way is of another address
    st.srcProactive.excl(k)
    r.authority = true
    r.remoteUseTarget = q.remoteUseTarget
    r.remoteUseBinding = q.remoteUseBinding
    r.remoteUseControl = control
  if first or current:
    r.grants = q.remoteUseGrants
    st.setSrcRemoteUseValidity(r, q.remoteUseIssuedAt, q.remoteUseUntil)
  if current:
    r.reauth = raNone
    r.signerEnded = false
    st.releaseSrcReauthWaiters(r)
    st.resumeSrcLinkDrains(r)
  elif first:
    r.reauth = raQueued
    st.srcReauthQueue.addLast(k)
    st.pumpReauth()

proc enterSrcRoute(st: State, q: Request) =
  ## [SPEC RUNTIME §9.3.8] The source-side record of a remote route whose
  ## session is about to be opened: a policy change, a revocation or its end
  ## finds it from here on. Nothing can use it before `materializeRemote`.
  ## [SPEC CA l.922, l.927; RUNTIME §9.3.13] This admits the dial, so a decision
  ## that is overtaken or has run out already waits here for the next one.
  let x = st.caller(q).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  let k = (x.id, q.route)
  var r = st.srcRoutes.getOrDefault(k)
  if r.isNil:
    r = Route(
      id: q.route,
      consumer: x.id,
      provider: q.module,
      selected: SelectedContract(root: q.root),
      state: rtReady,
      mode: rmLocalTransport,
      consumerAttempt: q.attempt,
      srcTarget: q.remoteUseTarget,
      srcOpen: q.remoteOpen,
    )
    st.srcRoutes[k] = r
  if not st.trusts(r):
    st.revokeSrcRoute(r, rfAuthorityRevoked)
  if not r.isTerminal:
    r.adoptSrcExpiry(q)
    if not r.authority or st.op.isNil or st.op.passes == 0:
      # Not again after the wait: it would undo the decision waited for.
      st.adoptSrcRemoteUse(r, q)
  if r.isTerminal:
    # [SPEC RUNTIME l.3342, l.3548; RUN-1049] An ended route is never set back
    # to ready; its handles and links ended with it.
    q.reply.answerError(r.endCode, "the remote route is " & $r.state)
    return
  st.requireReady(q)
  st.requireSrcRouteOp(q, r)
  q.reply.answer(Reply())

proc materializeRemote(st: State, q: Request) =
  ## [G416, G573, G125 (b)] Attaches a link to a source-side remote route that
  ## `enterSrcRoute` recorded: it either connects a direct local-leg `Link` to
  ## the target process's unix socket, adopts a pre-connected in-process
  ## `socketpair` fd (`cmdAdoptCaller`), or creates a hosted `Link` returning
  ## `(conn, uid, module)` so the Module Host connects directly to the target
  ## process. What the route is allowed is not its business.
  var adoptedFd: cint = if q.hasLegFd: q.legFd else: -1
  template failAdopted(code: ErrorCode, msg: string) =
    if adoptedFd >= 0:
      discard fdClose(adoptedFd)
      adoptedFd = -1
    q.reply.answer(
      Reply(error: Opt.some(engineError(code, msg)), legFdAdopted: q.hasLegFd)
    )

  let x = st.caller(q).valueOr:
    failAdopted(error.code, error.message)
    return
  let notReady = st.originReady(q)
  if notReady.isSome:
    failAdopted(notReady.get.code, notReady.get.message)
    return
  let set = acceptSchemaResponse(q.payload, AcceptOptions(system: true)).valueOr:
    failAdopted(ecInvalidParams, "invalid construction input: " & error)
    return
  if set.primary.root != q.root or not q.rebuilt:
    failAdopted(
      ecVersionMismatch, "the expected contract root is not the route's contract"
    )
    return
  let access = LogosNSRuntimeControlRouteAccess.decode(q.accessBytes).valueOr:
    failAdopted(ecModule, "cannot decode remote route access")
    return
  let r = st.srcRoutes.getOrDefault((x.id, q.route))
  if r.isNil:
    failAdopted(ecNotReady, "the remote route is not open")
    return
  st.srcExpireIfDue(r)
  if r.isTerminal:
    failAdopted(r.endCode, "the remote route is " & $r.state)
    return
  if r.remoteUseExpired:
    # [SPEC RUNTIME §9.3.8 l.2841] Since the session was opened (G1368).
    failAdopted(ecNotAuthorised, "the remote-use decision has expired")
    return
  r.provider = q.module
  r.selected = selectContractFromSet(set, q.root, q.module, st.ctx)
  r.access = access
  r.consumerAttempt = q.attempt
  r.adoptSrcExpiry(q)
  if q.hosted:
    if q.hasLegFd:
      failAdopted(
        ecModule, "in-process remote transport supports direct consumers only"
      )
      return
    let h = x.hostOf
    if h.isNil:
      failAdopted(ecNotReady, "the consumer's Module Host is gone")
      return
    retain(h)
    var sessWall = if q.sessionExpiresAt.isSome: q.sessionExpiresAt else: q.expiresAt
    var sessMono = st.monoDeadlineFromValidMs(q.sessionValidForMs)
    if q.sharedConn != 0:
      let ex = st.links.getOrDefault(ConnId(q.sharedConn))
      if ex != nil and ex.remoteSrc and ex.hosted:
        if ex.sessionExpiresAt.isSome:
          sessWall = ex.sessionExpiresAt
        if ex.sessionMonoDeadline.isSome:
          sessMono = ex.sessionMonoDeadline
    let l = Link(
      conn: st.shared.tport.newConnId(),
      sharedConn: q.sharedConn,
      route: r.id,
      consumer: r.consumer,
      attempt: q.attempt,
      generation: nextGeneration(),
      state: lkConnecting,
      hosted: true,
      host: h,
      remoteSrc: true,
      sessionExpiresAt: sessWall,
      sessionMonoDeadline: sessMono,
    )
    l.handle = cast[pointer](l)
    st.links[l.conn] = l
    q.reply.answer(
      Reply(
        conn: l.conn,
        uid: st.shared.tport.euid,
        module: q.module,
        legFdAdopted: q.hasLegFd,
      )
    )
    return
  let h = cast[ptr HandleState](q.handle)
  if q.sharedConn != 0:
    # [SPEC RUNTIME §4.1 l.742-744] Attach this handle to the existing live
    # shared remote provider session without opening a second connection or
    # consuming another ticket.
    let existing = st.links.getOrDefault(q.sharedConn)
    if existing.isNil or not existing.remoteSrc or existing.hosted or
        existing.state != lkOpen or existing.closeSent or existing.route != r.id or
        existing.consumer != r.consumer or existing.attempt != q.attempt or
        existing.routeCause.isSome or st.linkSessionExpired(existing):
      failAdopted(ecNotReady, "the shared remote provider session is no longer open")
      return
    existing.handles.add(q.handle)
    existing.held = true
    r.pins.add(Pin(handle: q.handle, attempt: q.attempt))
    q.reply.answer(Reply(conn: existing.conn, legFdAdopted: q.hasLegFd))
    return
  let conn = st.shared.tport.newConnId()
  let l = Link(
    conn: conn,
    route: r.id,
    consumer: r.consumer,
    attempt: q.attempt,
    handle: q.handle,
    handles: @[q.handle],
    generation: h.generation,
    state: lkConnecting,
    connecting: q.reply,
    remoteSrc: true,
    sessionExpiresAt:
      (if q.sessionExpiresAt.isSome: q.sessionExpiresAt else: q.expiresAt),
    sessionMonoDeadline: st.monoDeadlineFromValidMs(q.sessionValidForMs),
  )
  st.links[conn] = l
  if q.localTicket.len != sizeof(RouteTicket):
    st.links.del(conn)
    failAdopted(ecModule, "invalid local ticket length")
    return
  var rt: RouteTicket
  copyMem(addr rt[0], unsafeAddr q.localTicket[0], sizeof(RouteTicket))
  when defined(lcnTestHooks):
    if st.spoilTicket:
      # [plan §4.1; G1000] The leg's Hello carries a local ticket the
      # source side never issued, so the Hello is refused after hand-over.
      st.spoilTicket = false
      rt[0] = rt[0] xor 0xFF
  var sent: SubmitResult
  if q.hasLegFd:
    var cmd = IoCommand(
      conn: conn,
      kind: IoCommandKind.cmdAdoptCaller,
      adoptFd: adoptedFd,
      adoptSelfPeer: true,
      adoptModule: q.module,
      adoptTicket: rt,
      adoptSelected: ContractInput(root: h.root, schema: q.payload, system: true),
      adoptFirstId: 0,
    )
    zeroMem(addr rt[0], sizeof(rt))
    sent = st.shared.tport.submitOwner(cmd)
    zeroMem(addr cmd.adoptTicket[0], sizeof(cmd.adoptTicket))
    if sent == SubmitResult.sbOk:
      adoptedFd = -1 # owned by the transport I/O thread from here
      l.legAdopted = true # [G1000] and every answer on `l.connecting` says so
  else:
    var cmd = IoCommand(
      conn: conn,
      kind: IoCommandKind.cmdConnect,
      path: q.legPath,
      expected: st.shared.tport.expectedPeer(),
      module: q.module,
      ticket: rt,
      selected: ContractInput(root: h.root, schema: q.payload, system: true),
      firstId: 0,
    )
    zeroMem(addr rt[0], sizeof(rt))
    sent = st.shared.tport.submitOwner(cmd)
    zeroMem(addr cmd.ticket[0], sizeof(cmd.ticket))
  if sent != SubmitResult.sbOk:
    st.links.del(conn)
    failAdopted(ecNotReady, "the transport is stopping")

proc updateSrcRoute(st: State, q: Request) =
  ## [SPEC RUNTIME §9.3.16; CORE3C-F1] Updates the source-side remote route's
  ## logical wall expiry on every successful `renew_route`, while updating a
  ## live `Link`'s own verified session bounds (`sessionExpiresAt`,
  ## `sessionMonoDeadline`) ONLY when `SessionRenewal` installed `continued`.
  let k = (q.origin.instance, q.route)
  let r = st.srcRoutes.getOrDefault(k)
  if r != nil and not r.isTerminal:
    r.adoptSrcExpiry(q)
    st.adoptSrcRemoteUse(r, q)
    if q.sessionContinued:
      let newMono = st.monoDeadlineFromValidMs(q.sessionValidForMs)
      for l in st.links.values:
        if l.remoteSrc and l.consumer == q.origin.instance and l.route == q.route and
            l.state != lkClosed and not l.closeSent:
          let matchConn =
            q.conn == 0 or uint64(l.conn) == q.conn or l.sharedConn == q.conn
          if matchConn:
            if q.sessionExpiresAt.isSome:
              l.sessionExpiresAt = q.sessionExpiresAt
            if newMono.isSome:
              l.sessionMonoDeadline = newMono
  q.reply.answer(Reply())

proc closeRemoteRoute(st: State, q: Request) =
  ## [G416; RUNTIME §9.3.8; CORE3B-F1] Marks a source-side remote route closed
  ## (or revoked when `q.code == ecNotAuthorised`) and ends its links.
  let k = (q.origin.instance, q.route)
  var r = st.srcRoutes.getOrDefault(k)
  if q.code == ecNotAuthorised:
    if r.isNil:
      r = Route(
        id: q.route, consumer: q.origin.instance, mode: rmLocalTransport, state: rtReady
      )
      st.srcRoutes[k] = r
    if not r.isTerminal:
      st.endSrcRoute(r, rtRevoked, Opt.some(rfAuthorityRevoked))
  elif r != nil and not r.isTerminal:
    st.endSrcRoute(r, rtClosed, Opt.none(RouteFailureCode))
  q.reply.answer(Reply())

proc materialize(st: State, q: Request) =
  ## [SPEC INTERFACE §5.2 l.3911-3921] Ownership and non-disclosure first,
  ## then authorization and readiness (§7.5), then the contract root [IMPL:
  ## readiness before the root].
  let x = st.caller(q).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  let r = st.route(q.route)
  if r.isNil or r.consumer != x.id:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  st.expireIfDue(r)
  if not st.authorityMode:
    # [SPEC RUNTIME §4.3 l.917-918] The caller's access to the selected
    # provider is verified before a handle is returned [IMPL: one route
    # decision]. [I85] Under the Capability Authority the route's own allow
    # and its validity are that verification: CA has no materialize action.
    st.require(
      q,
      AuthzRequest(
        action: aaRoute,
        operation: "materialize_route",
        consumer: x.id,
        target: r.provider,
        route: r.id,
        module: r.selected.module,
      ),
    )
  if r.isTerminal and r.endCode == ecNotAuthorised:
    q.reply.answerError(ecNotAuthorised, "the route is " & $r.state)
    return
  st.requireRoute(q, r)
  st.requireReady(q)
  if r.isTerminal:
    q.reply.answerError(r.endCode, "the route is " & $r.state)
    return
  if r.selected.root != q.root or not q.rebuilt:
    q.reply.answerError(
      ecVersionMismatch, "the expected contract root is not the route's contract"
    )
    return
  if q.hosted:
    st.hostedMaterialize(q, r)
    return
  if r.mode == rmLocalTransport:
    st.connectLink(q, r)
    return
  r.pins.add(Pin(handle: q.handle, attempt: q.attempt))
  q.reply.answer(Reply())

proc isAuthorityContract(st: State, sel: SelectedContract): bool =
  ## [SPEC CA l.89-92] Whether a route selects the pinned Capability Authority
  ## contract. [IMPL] Its root is computed only for a contract that could be
  ## it.
  if "evaluate" notin sel.methods:
    return false
  if st.caRoot.isNone:
    st.caRoot = toDigest(caRoots().contract)
  st.caRoot == Opt.some(sel.root)

proc refusal(st: State, q: Request) =
  ## [S8b-1 interim (TF-31); RUNTIME l.1650-1653] A routed call to a
  ## Capability Authority method refused at the invocation boundary is kept
  ## among the retained answers as its own kind.
  let r = st.route(q.route)
  discard st.authorizer.issue(
    AuthzRequest(
      action: aaCall,
      operation: q.bare,
      consumer: q.origin.instance,
      target: (if r.isNil: "" else: r.provider),
      provider: (if r.isNil: "" else: r.provider),
      route: q.route,
      module: (if r.isNil: "" else: r.selected.module),
    ),
    azRefused,
    psBoundary,
    q.reason,
  )
  q.reply.answer(Reply())

proc consumerLive(st: State, r: Route, attempt: string): bool =
  ## Whether the consumer of `r` that `attempt` names is live: a local
  ## instance at that attempt, loaded or ready; [G414] for a forwarded
  ## consumer, the remote session `attempt` of `r`, not ended.
  if r.consumer.isRemoteConsumer:
    let rs = st.remoteSessions.getOrDefault(attempt)
    return rs != nil and rs.route == r.id and not rs.ended
  let x = st.instances.getOrDefault(r.consumer)
  x != nil and x.current == attempt and x.state in {msLoaded, msReady}

proc admit(st: State, q: Request) =
  ## [SPEC RUNTIME §4.1, §6.4, §7.5, l.1641] Step 1 of a direct route call
  ## (`bindings.nim`): the method and its scope, then authorization, then
  ## readiness, so a known authorization failure takes precedence (l.1267).
  let r = st.route(q.route)
  if r.isNil or r.consumer != q.origin.instance:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  st.expireIfDue(r)
  let declaration = r.selected.methodRoot(q.bare)
  if declaration.isNone:
    st.noteInterface(r, q.bare)
    q.reply.answerError(ecMethodNotFound, "unknown method " & q.bare)
    return
  if not r.allowsMethod(q.bare):
    q.reply.answerError(ecNotAuthorised, "the method is outside the route's access")
    return
  if r.isTerminal and r.endCode == ecNotAuthorised:
    q.reply.answerError(ecNotAuthorised, "the route is " & $r.state)
    return
  st.requireRoute(q, r)
  let callReq = AuthzRequest(
    action: aaCall,
    operation: q.bare,
    consumer: r.consumer,
    target: r.provider,
    provider: r.provider,
    route: r.id,
    module: r.selected.module,
    contract: @(r.selected.root),
    declaration: @(declaration.get),
  )
  st.require(q, callReq)
  if r.isTerminal:
    q.reply.answerError(r.endCode, "the route is " & $r.state)
    return
  # [SPEC CA l.1219-1220] The applied call decision, captured with its
  # retention at admission.
  let capture = st.captureOf(callReq, st.op.decided.getOrDefault(callReq.key))
  let marked = r.selected.marked(q.bare)
  if (capture.retainRequest and marked.request) or
      (capture.retainResponse and marked.response):
    # [SPEC INTERFACE l.375-377; CA l.471] A retention requirement on a
    # marked payload refuses the call before dispatch, per side: an
    # enforcement failure, retained as a refusal [IMPL].
    discard st.authorizer.issue(callReq, azRefused, psBoundary, "sensitive-retention")
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if not st.consumerLive(r, q.attempt) or st.shuttingDown:
    q.reply.answerError(ecNotReady, "the consumer is not live")
    return
  if r.selected.isWellKnown(q.bare):
    # [SPEC INTERFACE l.3224-3225; RUNTIME l.405-406] The boundary answers;
    # no provider code runs and no invocation context is made current. [SPEC
    # RUNTIME l.407-409, l.486] It answers from the provider's validated
    # surface; a provider never bound has none [IMPL: NOT_READY, as
    # `describe_provider` (l.624)] (DECISIONS I88).
    let p = st.instances.getOrDefault(r.providerInstance)
    if p.isNil or p.surface.len == 0:
      q.reply.answerError(ecNotReady, "the provider has not been bound")
      return
    q.reply.answer(
      Reply(
        admission:
          Admission(introspection: true, capture: capture, schema: r.answerOf(p))
      )
    )
    return
  let p = st.instances.getOrDefault(r.providerInstance)
  if p.isNil or p.state != msReady or p.realization.isNil or p.services.isNil:
    q.reply.answerError(ecNotReady, "the provider is not ready")
    return
  inc p.inflight
  let ticket = newTicket()
  ticket.id = uint64(st.nextJobId()) # [P3 F1] a queued scoped delivery's name for it
  r.calls.add(ticket)
  if q.call != nil:
    let a = st.asyncCalls.getOrDefault(q.call)
    if a != nil:
      a.ticket = ticket
      a.provider = p.id
      if a.cancelled:
        ticket.cancelled.store(true)
      if a.terminal:
        ticket.closed.store(true)
  let b = p.realization
  var host: pointer = nil
  if p.hosted and p.hostOf != nil:
    # [G273] The call runs in the provider's Module Host; the reference is
    # the call's until it ends.
    host = p.hostOf
    retain(cast[Host](host))
  var adm = Admission(
    host: host,
    dispatch: b.dispatch,
    free: b.free,
    context: b.context,
    access: p.services,
    provider: p.id,
    route: r.id,
    ticket: ticket,
    runtimeId: consumerParts(st.runtimeId, r.consumer).runtime,
    consumer: r.consumer,
    asyncApi: b.asyncApi,
    authority: st.isAuthorityContract(r.selected),
    capture: capture,
    acceptsAdmissionReference: p.acceptsAdmissionReference,
  )
  if r.consumer.isAdmissionConsumer:
    let ap = admissionConsumerParts(r.consumer)
    adm.hasAdmission = true
    adm.admissionTargetRuntime = ap.targetRuntime
    for i in 0 ..< min(32, ap.admissionId.len):
      adm.admissionId[i] = ap.admissionId[i]
  q.reply.answer(Reply(admission: adm))

proc observeEnd(st: State, q: Request) =
  ## [SPEC INTERFACE §2.5 l.1445-1459] Installed in order with termination.
  let l = st.links.getOrDefault(linkOf(q.handle))
  let r = (if l != nil: st.linkRoute(l) else: st.route(q.route))
  if r.isNil:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if l != nil and l.remoteSrc:
    st.expireSrcRouteWallIfDue(r)
    discard st.expireLinkSessionIfDue(l)
  if l != nil and l.observed.isSome:
    # [Rev R4] The first terminal cause, the connection's or the route's.
    q.reply.answerError(l.observed.get, "the handle's path has ended")
    return
  if r.isTerminal:
    q.reply.answerError(r.endCode, "the route is " & $r.state)
    return
  if q.handle in r.handles:
    q.reply.answerError(ecInvalidParams, "an observer is already installed")
    return
  if st.endRegs.getOrDefault(r.consumer) >= st.limits.endRegsPerConsumer or
      st.endRegsTotal >= st.limits.endRegsTotal:
    # [SPEC INTERFACE l.1451-1452; IFC-0660; I86] Nothing is installed or
    # retained, and the existing registrations stay as they are.
    q.reply.answerError(ecModule, "no local registration capacity")
    return
  installEnd(q.handle, q.handler, q.userData)
  r.handles.add(q.handle)
  st.endRegs.inc(r.consumer)
  inc st.endRegsTotal
  q.reply.answer(Reply())

proc subEndAdmit(st: State, q: Request) =
  ## [SPEC INTERFACE §2.5 l.1459, l.1477; DECISIONS I105] A subscription-end
  ## registration on a terminal route handle returns the code `observe_end`
  ## would, and nothing is installed. The registration itself is the handle's
  ## (`subend`); the Runtime keeps nothing of it.
  let l = st.links.getOrDefault(linkOf(q.handle))
  let r = (if l != nil: st.linkRoute(l) else: st.route(q.route))
  if r.isNil:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if l != nil and l.remoteSrc:
    st.expireSrcRouteWallIfDue(r)
    discard st.expireLinkSessionIfDue(l)
  if l != nil and l.observed.isSome:
    q.reply.answerError(l.observed.get, "the handle's path has ended")
    return
  if r.isTerminal:
    q.reply.answerError(r.endCode, "the route is " & $r.state)
    return
  q.reply.answer(Reply())

proc releaseHandle(st: State, q: Request) =
  ## No terminal callback is scheduled for the handle after this, and its
  ## subscriptions are inactive; they go back to the releasing thread, which
  ## waits for their handlers (INTERFACE l.1434, l.3926-3928).
  let l = st.links.getOrDefault(linkOf(q.handle))
  let r = (if l != nil: st.linkRoute(l) else: st.route(q.route))
  var gone: seq[pointer]
  if not r.isNil:
    let i = r.handles.find(q.handle)
    if i >= 0:
      r.handles.del(i)
      st.endRegsGone(r.consumer, 1)
    for j, p in r.pins:
      if p.handle == q.handle:
        r.pins.delete(j)
        break
    var kept: seq[pointer]
    for p in r.subs:
      if subOf(p).generation == q.generation:
        deactivate(subOf(p))
        gone.add(p)
      else:
        kept.add(p)
    r.subs = kept
    if l.isNil or not l.remoteSrc:
      st.settle(r)
  if l != nil:
    if l.remoteSrc and l.handles.len > 0:
      # [SPEC RUNTIME §4.1 l.742-744] Multiple handles may share one live remote
      # provider session: release ONLY this handle's subscriptions and pin;
      # close the shared connection only once the last handle is released.
      let idx = l.handles.find(q.handle)
      if idx >= 0:
        l.handles.del(idx)
      let stillShared = l.handles.len > 0
      var dropIds: seq[uint64]
      for id, ls in l.subs:
        if ls.ownerHandle == q.handle or ls.generation == q.generation:
          dropIds.add(id)
      for id in dropIds:
        var ls: LinkSub
        if l.subs.pop(id, ls):
          deactivate(subOf(ls.sub))
          while ls.queue.len > 0:
            st.releaseCredit(l, ls.queue.popFirst().credit)
          st.linkSubs.del(ls.sub)
          if (ls.active or ls.subscribing != nil) and l.state == lkOpen and
              not l.closeSent:
            discard st.shared.tport.submitOwner(
              IoCommand(
                conn: l.conn, kind: IoCommandKind.cmdAbandonSubscription, subId: ls.id
              )
            )
            if stillShared and ls.active and not ls.paused:
              # [SPEC TRANSPORT §3.4 l.654; CORE3C-F4] Stop provider delivery on
              # the still-open shared session for the released handle's active
              # subscription. Pending Subscribes are unsubscribed in
              # `linkSubscription` once their Subscribe result settles.
              discard st.shared.tport.submitOwner(
                IoCommand(
                  conn: l.conn, kind: IoCommandKind.cmdUnsubscribe, subId: ls.id
                )
              )
          if ls.subscribing != nil:
            ls.subscribing.answerError(ecNotReady, "the handle was released")
            drop(subOf(ls.sub))
            continue
          if ls.unsubscribing != nil:
            ls.unsubscribing.answerError(ecNotReady, "the handle was released")
          gone.add(ls.sub)
      if not stillShared:
        l.held = false
        st.settleLink(l)
    else:
      # [SPEC TRANSPORT l.582-585; TRN-0290] Its subscriptions are abandoned:
      # their Events are no longer delivered, and they go back to the releasing
      # thread, which waits for a handler still running.
      for ls in l.subs.values:
        deactivate(subOf(ls.sub))
        while ls.queue.len > 0:
          st.releaseCredit(l, ls.queue.popFirst().credit)
        st.linkSubs.del(ls.sub)
        if (ls.active or ls.subscribing != nil) and l.state == lkOpen and not l.closeSent:
          discard st.shared.tport.submitOwner(
            IoCommand(
              conn: l.conn, kind: IoCommandKind.cmdAbandonSubscription, subId: ls.id
            )
          )
        if ls.subscribing != nil:
          ls.subscribing.answerError(ecNotReady, "the handle was released")
          drop(subOf(ls.sub))
          continue
        if ls.unsubscribing != nil:
          ls.unsubscribing.answerError(ecNotReady, "the handle was released")
        gone.add(ls.sub)
      l.subs.clear()
      # [Rev R5] The handle's reference goes; the connection closes once no
      # asynchronous call prepared on it awaits its Response (IF l.1487).
      l.held = false
      st.settleLink(l)
  q.reply.answer(Reply(subs: gone))

# Events -----------------------------------------------------------------------------

proc subscribe(st: State, q: Request) =
  ## [SPEC INTERFACE §2.5 l.1384-1400; RUNTIME §4.4 l.947-952, §7.5; G175]
  ## Ownership, then the event under the selected contract and the route's
  ## subscribe scope, a revoked route and the subscribe-event decision
  ## (NOT_AUTHORISED), then readiness. The id is written before activation.
  let r = st.route(q.route)
  if r.isNil or r.consumer != q.origin.instance:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  st.expireIfDue(r)
  let declaration = r.selected.eventRoot(q.bare)
  if declaration.isNone:
    st.noteInterface(r, q.bare, event = true)
    q.reply.answerError(
      ecNotAuthorised, q.bare & " is not an event of the selected contract"
    )
    return
  if q.bare in [GrantChangedName, PolicyChangedName] and
      st.isAuthorityContract(r.selected):
    # [SPEC RUNTIME l.1576-1583; RUN-0856, RUN-0857] The Capability
    # Authority's notices reach the Runtime on its protected path only, never
    # through an ordinary subscription, whatever scope a grant gives, and
    # whatever the policy kind: an instance that is not bound is no exception.
    q.reply.answerError(ecNotAuthorised, "the authority's notices are protected")
    return
  if not r.allowsSubscribe(q.bare):
    q.reply.answerError(ecNotAuthorised, "the event is outside the route's access")
    return
  if r.isTerminal and r.endCode == ecNotAuthorised:
    q.reply.answerError(ecNotAuthorised, "the route is " & $r.state)
    return
  st.requireRoute(q, r)
  st.require(
    q,
    AuthzRequest(
      action: aaSubscribeEvent,
      operation: q.bare,
      consumer: r.consumer,
      target: r.provider,
      provider: r.provider,
      route: r.id,
      module: r.selected.module,
      contract: @(r.selected.root),
      declaration: @(declaration.get),
    ),
  )
  if r.isTerminal:
    q.reply.answerError(r.endCode, "the route is " & $r.state)
    return
  let x = st.instances.getOrDefault(r.consumer)
  if x.isNil or q.attempt != x.current or x.state notin {msLoaded, msReady} or
      st.shuttingDown:
    q.reply.answerError(ecNotReady, "the consumer is not live")
    return
  inc r.nextSub
  q.outId[] = r.nextSub
  let s = subOf(q.handle)
  retain(s)
  activate(s, r.nextSub, st.limits.eventQueue, st.limits.eventQueueBytes)
  r.subs.add(q.handle)
  q.reply.answer(Reply())

proc markEnded(st: State, r: Route, s: ptr SubState, reason: ErrorCode) =
  ## [SPEC RUNTIME l.947-951 (RUN-1095); INTERFACE l.1469-1482; DECISIONS
  ## G175, G176, G225] The Runtime ends a subscription while its route stays
  ## ready. No handler of it begins from now on and its queue goes; its
  ## handle reports the end, and `unsubscribe` of it answers LOGOS_OK once.
  ## The handle is the route's pinned one with the subscription's path
  ## generation.
  deactivate(s)
  s.ended = true
  for p in r.pins:
    if cast[ptr HandleState](p.handle).generation == s.generation:
      st.reportOnHandle(r.consumer, p.handle, s.id, reason)
      break

proc endAtBound(st: State, r: Route, s: ptr SubState) =
  ## [SPEC INTERFACE l.1472-1473, l.1479; DECISIONS G176; P3 §10.2] A
  ## publisher found the subscription's delivery queue at its bound and
  ## deactivated it there: it ends with MODULE_ERROR and a diagnostic, once.
  if s.ended or not s.atBound:
    return
  st.diagnose(
    "subscription " & $s.id & " to " & s.eventName & " on route " & r.id &
      " ended: its delivery queue reached " & $st.limits.eventQueue & " deliveries or " &
      $st.limits.eventQueueBytes & " bytes (G176)"
  )
  st.markEnded(r, s, ecModule)

proc unsubscribe(st: State, q: Request) =
  ## [SPEC INTERFACE §2.5 l.1416-1428; RUNTIME §7.5 l.1259-1267] An ended
  ## route answers with its code first; an id that names no active
  ## subscription of this handle is INVALID_PARAMS (TRANSPORT l.731 through
  ## RUNTIME l.941-945) and changes nothing. [SPEC INTERFACE l.1482; G225]
  ## One the Runtime ended answers LOGOS_OK once (`endDirect`). [P3 §12.1]
  ## So does one a publisher deactivated at its queue's bound before the
  ## Runtime thread heard of it: the binding ended it first, so this ends and
  ## reports it as the bound would have (`endAtBound`).
  let r = st.route(q.route)
  if r.isNil or r.consumer != q.origin.instance:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if r.isTerminal:
    q.reply.answerError(r.endCode, "the route is " & $r.state)
    return
  for i, p in r.subs:
    let s = subOf(p)
    if s.id == q.subId and s.generation == q.generation and
        (s.isActive or s.ended or s.atBound):
      st.endAtBound(r, s)
      deactivate(s)
      r.subs.delete(i)
      q.reply.answer(Reply(subs: @[p]))
      return
  q.reply.answerError(
    ecInvalidParams, "no active subscription of this handle has that id"
  )

proc candidates(st: State, q: Request) =
  ## [SPEC RUNTIME §7.3] The active subscriptions to `q.bare` on the ready
  ## routes of a ready publisher's current realization, in route and then
  ## subscription creation order [IMPL].
  var r = Reply()
  let x = st.instances.getOrDefault(q.origin.instance)
  if not x.isNil and q.attempt == x.current and x.state == msReady:
    for route in st.routes.values:
      if route.providerInstance != x.id or route.isTerminal:
        continue
      for p in route.subs:
        let s = subOf(p)
        if s.eventName == q.bare and s.isActive:
          retain(s)
          r.subs.add(p)
      if route.mode in {rmLocalTransport, rmRemoteTransport}:
        # [SPEC RUNTIME l.1159; plan §2.7; G414] Each transported session (local
        # or remote) with an active subscription to the event gets its own Event.
        for conn in route.sessions:
          let s = st.sv.session(conn)
          if s != nil and not s.ended and not s.draining and s.subscribed(q.bare):
            r.targets.add(
              PublishTarget(conn: conn, route: route.id, blob: st.schemaBlob(route))
            )
  q.reply.answer(r)

proc scoped(st: State, q: Request) =
  ## [SPEC RUNTIME §7.3.1 l.1173-1192; INTERFACE l.2154-2158] The destination
  ## of one invocation: the active subscriptions to `q.bare` on its route and
  ## path generation. An event outside `publish_events` or a revoked route is
  ## NOT_AUTHORISED; `ready` says whether the destination is open.
  let r = st.route(q.route)
  if r.isNil:
    q.reply.answerError(ecNotReady, "the invocation's destination is closed")
    return
  if not r.allowsPublish(q.bare):
    q.reply.answerError(ecNotAuthorised, "the event is outside the route's access")
    return
  if r.isTerminal and r.endCode == ecNotAuthorised:
    q.reply.answerError(ecNotAuthorised, "the route is " & $r.state)
    return
  var reply = Reply(
    ready:
      not r.isTerminal and q.ticket != nil and not q.ticket.cancelled.load and
      not q.ticket.closed.load
  )
  if reply.ready:
    for p in r.subs:
      let s = subOf(p)
      if s.generation == q.generation and s.eventName == q.bare and s.isActive:
        retain(s)
        reply.subs.add(p)
  q.reply.answer(reply)

proc endDirect(st: State, r: Route, s: ptr SubState, reason = ecNotAuthorised) =
  ## [SPEC RUNTIME l.947-951 (RUN-1095); G175] The consumer's authority to
  ## receive the event ended (NOT_AUTHORISED) while the route stays ready
  ## (`markEnded`). [P3 §12.1] One a publisher already deactivated at its
  ## queue's bound is not active: its first cause, MODULE_ERROR, stays.
  if not s.isActive:
    return
  st.markEnded(r, s, reason)

proc queueBound(st: State, q: Request) =
  ## [SPEC INTERFACE l.1472-1473, l.1479; DECISIONS G176] The publisher's
  ## word that it found the bound: the end (`endAtBound`), unless the route
  ## ended or the subscription left it first (an `unsubscribe` in between
  ## ended it itself, P3 §12.1).
  let s = subOf(q.handle)
  let r = st.route(s.routeId)
  if r != nil and not r.isTerminal and q.handle in r.subs:
    st.endAtBound(r, s)
  q.reply.answer(Reply())

proc deliver(st: State, q: Request) =
  ## [SPEC RUNTIME l.1152-1154, l.1194-1202; CA l.1003-1005; G175] The admission
  ## of one handler invocation, decided afresh for each: the subscription is
  ## active, the route ready, the consumer live, both access scopes hold, and
  ## the publish-event and subscribe-event decisions allow it. An ordinary
  ## publication skips what fails; an invocation-scoped one stops on a revoked
  ## route or a denied publish-event decision (NOT_AUTHORISED) or a closed
  ## destination (NOT_READY), and skips what only concerns the subscriber.
  ## [G175 amended] When the subscriber's authority to receive the event
  ## cannot be established (a failed re-authorization of the route, or a
  ## subscribe-event decision that is not an allow covering the event), the
  ## subscription ends (`endDirect`).
  let s = subOf(q.handle)
  let r = st.route(s.routeId)
  let name = q.bare
  template skip() =
    q.reply.answer(Reply())
    return

  template stop(code: ErrorCode, message: string) =
    q.reply.answerError(code, message)
    return

  if r.isNil:
    skip()
  st.expireIfDue(r)
  if q.scoped:
    if r.isTerminal and r.endCode == ecNotAuthorised:
      stop(ecNotAuthorised, "the route is " & $r.state)
    # [P3 F1] The call by its number: one that left its provider (its ticket
    # freed) is a closed destination.
    var t: ptr CallTicket
    if q.callId != 0:
      for c in r.calls:
        if cast[ptr CallTicket](c).id == q.callId:
          t = cast[ptr CallTicket](c)
          break
    if r.isTerminal or t == nil or t.cancelled.load or t.closed.load:
      stop(ecNotReady, "the invocation's destination is closed")
    if not r.allowsPublish(name):
      stop(ecNotAuthorised, "the event is outside the route's access")
  else:
    let x = st.instances.getOrDefault(q.origin.instance)
    if x.isNil or q.attempt != x.current or x.state != msReady or
        r.providerInstance != x.id or r.isTerminal or not r.allowsPublish(name):
      skip()
  if not s.isActive:
    skip()
  let c = st.instances.getOrDefault(r.consumer)
  if c.isNil or c.state notin {msLoaded, msReady} or not r.allowsSubscribe(name):
    skip()
  # [CAP-0174, CAP-0188] A new delivery commitment waits for the route's
  # re-authorization, and is not made when it fails; the subscription ends
  # (G175 amended).
  let refused = st.routeAuthorized(r)
  if refused.isSome:
    if refused.get.parked:
      return
    st.endDirect(r, s)
    if q.scoped:
      stop(ecNotAuthorised, "the route is not authorised")
    skip()
  let contract = @(r.selected.root)
  let declaration = @(r.selected.eventRoot(name).get)
  let published = st.decide(
    [
      AuthzRequest(
        action: aaPublishEvent,
        operation: name,
        consumer: r.providerInstance,
        target: r.consumer,
        provider: r.provider,
        route: r.id,
        module: r.selected.module,
        contract: contract,
        declaration: declaration,
      )
    ]
  ).valueOr:
    return
  if not published[0].allows:
    if q.scoped:
      stop(ecNotAuthorised, "the publication is not authorised")
    skip()
  let received = st.decide(
    [
      AuthzRequest(
        action: aaSubscribeEvent,
        operation: name,
        consumer: r.consumer,
        target: r.provider,
        provider: r.provider,
        route: r.id,
        module: r.selected.module,
        contract: contract,
        declaration: declaration,
      )
    ]
  ).valueOr:
    return
  if not received[0].allows:
    # [SPEC RUNTIME l.947-951; INTERFACE l.1479; G175 amended (P3 ruling 1);
    # CA l.913-915; CAP-0191] A deny, a failed evaluation, a refusal or a
    # narrowed allow that excludes the event: authority to receive it ended
    # or can no longer be established, so the subscription ends.
    st.endDirect(r, s)
    skip()
  q.reply.answer(Reply(admitted: true))

# Transported events (4b-2c; DECISIONS I90) ------------------------------------------

proc dispatchLinkDrain(st: State, ls: LinkSub) =
  ## [plan §2.7; G178] One drain of a transported subscription on an event
  ## worker, spawned on demand; the job holds its own reference.
  ls.draining = true
  ls.served = 0
  retain(subOf(ls.sub))
  st.sendRcJob(RcJob(kind: rjLinkDrain, sub: ls.sub))

func deliverable(ls: LinkSub): bool =
  ls.active and not ls.paused and ls.queue.len > 0

proc linkConsumer(st: State, l: Link): Inst =
  ## The consumer instance a transported Event's handler may run in, if live.
  let x = st.instances.getOrDefault(l.consumer)
  if x != nil and x.current == l.attempt and x.state in {msLoaded, msReady}: x else: nil

proc linkSubscribeRefusal(
    st: State, l: Link, r: Route, q: Request
): Opt[EngineError] {.gcsafe.} =
  ## [SPEC INTERFACE §2.5 l.1384-1400; RUNTIME §4.4 l.947-955; plan §2.7] A
  ## transported handle's `subscribe` checks: a direct one's local checks
  ## (ownership, the event under the selected contract and the route's
  ## subscribe scope, the route's end), then the handle's code and the
  ## consumer's liveness, with no wire traffic when one fails.
  template refuse(code: ErrorCode, message: string): untyped =
    return Opt.some(engineError(code, message))

  if l.isNil or r.isNil or r.consumer != q.origin.instance or l.route != r.id:
    refuse(ecNotAuthorised, "not authorised")
  if l.remoteSrc:
    st.expireSrcRouteWallIfDue(r)
  else:
    st.expireIfDue(r)
  if r.selected.eventRoot(q.bare).isNone:
    st.noteInterface(r, q.bare, event = true)
    refuse(ecNotAuthorised, q.bare & " is not an event of the selected contract")
  if q.bare in [GrantChangedName, PolicyChangedName] and
      st.isAuthorityContract(r.selected):
    refuse(ecNotAuthorised, "the authority's notices are protected")
  if not r.allowsSubscribe(q.bare):
    refuse(ecNotAuthorised, "the event is outside the route's access")
  if r.isTerminal:
    refuse(r.endCode, "the route is " & $r.state)
  if l.remoteSrc and st.expireLinkSessionIfDue(l):
    refuse(ecNotAuthorised, "the remote provider session's authorization has expired")
  let code = l.newCallCode
  if code.isSome:
    refuse(code.get, "the handle's connection has ended")
  let x = st.instances.getOrDefault(r.consumer)
  if x.isNil or q.attempt != x.current or x.state notin {msLoaded, msReady} or
      st.shuttingDown:
    refuse(ecNotReady, "the consumer is not live")
  Opt.none(EngineError)

proc linkSubscribe(st: State, q: Request) =
  ## [plan §2.7] A transported handle's `subscribe`, once its checks pass
  ## (`linkSubscribeRefusal`): the provider decides the activation (G175).
  ## The reply waits for the SubscriptionResult [Rev R6] (RUN-0192).
  let l = st.links.getOrDefault(q.conn)
  let r = st.linkRoute(l)
  let refused = st.linkSubscribeRefusal(l, r, q)
  if refused.isSome:
    q.reply.answerError(refused.get.code, refused.get.message)
    return
  if l.remoteSrc:
    st.requireSrcRouteOp(q, r)
  inc l.nextSub
  let ls = LinkSub(
    id: l.nextSub,
    sub: q.handle,
    ownerHandle: (if q.call != nil: q.call else: l.handle),
    generation: q.generation,
    event: q.bare,
    subscribing: q.reply,
    outId: q.outId,
  )
  retain(subOf(q.handle))
  l.subs[ls.id] = ls
  st.linkSubs[q.handle] = (l.conn, ls.id)
  let sent = st.shared.tport.submitOwner(
    IoCommand(
      conn: l.conn, kind: IoCommandKind.cmdSubscribe, subId: ls.id, subEvent: q.bare
    )
  )
  if sent != SubmitResult.sbOk:
    l.subs.del(ls.id)
    st.dropLinkSub(l, ls)
    q.reply.answerError(ecNotReady, "the transport is stopping")

proc linkUnsubscribe(st: State, q: Request) =
  ## [SPEC INTERFACE §2.5 l.1416-1428; plan §2.7] An ended route answers with
  ## its code first, as on a direct handle, then an ended connection with the
  ## handle's (G22); an id that names no active subscription of the handle is
  ## INVALID_PARAMS. Otherwise no handler of it begins from now on, and the
  ## reply waits for the provider's result: on success the subscription goes
  ## back to the caller, which waits for a handler still running on another
  ## thread (not its own, for a handler that unsubscribes itself); on failure
  ## it resumes, unchanged.
  let l = st.links.getOrDefault(q.conn)
  let r = st.linkRoute(l)
  if l.isNil or r.isNil or r.consumer != q.origin.instance or l.route != r.id:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  if l.remoteSrc:
    st.expireSrcRouteWallIfDue(r)
    discard st.expireLinkSessionIfDue(l)
  if r.isTerminal:
    q.reply.answerError(r.endCode, "the route is " & $r.state)
    return
  let ls = l.subs.getOrDefault(q.subId)
  let owns = ls != nil and (ls.generation == 0 or ls.generation == q.generation)
  if owns and (ls.ended or ls.pathEnded) and ls.unsubscribing.isNil:
    # [SPEC INTERFACE §2.5 l.1486-1487; G225] Binding-ended or deactivated
    # solely by handle path loss while route remains ready: LOGOS_OK once
    # locally without contacting the provider, waiting for any active handler.
    l.subs.del(ls.id)
    st.linkSubs.del(ls.sub)
    q.reply.answer(Reply(subs: @[ls.sub]))
    return
  let code = l.newCallCode
  if code.isSome:
    q.reply.answerError(code.get, "the handle's connection has ended")
    return
  if not owns or not ls.active or ls.paused:
    q.reply.answerError(
      ecInvalidParams, "no active subscription of this handle has that id"
    )
    return
  ls.paused = true
  ls.unsubscribing = q.reply
  let sent = st.shared.tport.submitOwner(
    IoCommand(conn: l.conn, kind: IoCommandKind.cmdUnsubscribe, subId: ls.id)
  )
  if sent != SubmitResult.sbOk:
    ls.paused = false
    ls.unsubscribing = nil
    q.reply.answerError(ecNotReady, "the transport is stopping")

proc linkSubscription(st: State, ev: IoEvent) =
  ## [SPEC TRANSPORT §5.1; plan §2.7, Rev R6, R7] The provider's result for a
  ## Subscribe or an Unsubscribe of a link.
  let l = st.links.getOrDefault(ev.conn)
  if l.isNil:
    return
  let ls = l.subs.getOrDefault(ev.subscriptionId)
  if ls.isNil:
    if ev.subscriptionOp == MessageKind.mkSubscribe and ev.subscriptionFailure.isNone and
        l.state == lkOpen and not l.closeSent:
      # [SPEC TRANSPORT §3.4 l.654; CORE3C-F4] The handle that started this
      # Subscribe was released before SubscriptionResult arrived while the
      # shared connection stays open: unsubscribe immediately now that the
      # Subscribe control operation has settled.
      discard st.shared.tport.submitOwner(
        IoCommand(
          conn: l.conn, kind: IoCommandKind.cmdUnsubscribe, subId: ev.subscriptionId
        )
      )
    return
  let f = ev.subscriptionFailure
  if ev.subscriptionOp == MessageKind.mkSubscribe:
    let reply = ls.subscribing
    if reply.isNil:
      return
    ls.subscribing = nil
    if f.isNone and l.routeCause.isNone and l.state == lkOpen:
      # [SPEC INTERFACE l.1394-1397; Rev R7] The id is written, then the
      # subscription is active, before the subscriber returns: an Event that
      # follows on the wire is queued, not dropped.
      ls.outId[] = ls.id
      activate(subOf(ls.sub), ls.id)
      ls.active = true
      reply.answer(Reply())
      return
    l.subs.del(ls.id)
    st.dropLinkSub(l, ls)
    if f.isSome:
      reply.answerError(f.get.code, f.get.message.get("the subscription was refused"))
    else:
      reply.answerError(l.routeCause.get(ecTransport), "the handle's path ended")
  else:
    let reply = ls.unsubscribing
    if reply.isNil:
      return
    ls.unsubscribing = nil
    if f.isNone or ls.ended:
      # [SPEC INTERFACE l.1486] Also when the provider ended the subscription
      # before the Unsubscribe was sent, so that the session refused it.
      deactivate(subOf(ls.sub))
      ls.active = false
      l.subs.del(ls.id)
      while ls.queue.len > 0:
        st.releaseCredit(l, ls.queue.popFirst().credit)
      st.linkSubs.del(ls.sub)
      # The link's reference goes to the caller, which drops it once no
      # handler of the subscription runs on another thread.
      reply.answer(Reply(subs: @[ls.sub]))
      return
    ls.paused = false
    reply.answerError(f.get.code, f.get.message.get("the unsubscription was refused"))
    if ls.deliverable and not ls.draining:
      st.dispatchLinkDrain(ls)

proc linkSubscriptionEnd(st: State, ev: IoEvent) =
  ## [SPEC TRANSPORT l.752-756; INTERFACE l.1472-1482; DECISIONS G225] The
  ## provider ended an active subscription of a link (the session checked
  ## it): no handler of it begins from now on, its queued Events go, and its
  ## handle reports the end with the session's reason. An Unsubscribe still
  ## pending gets its result from the provider (l.755). The subscription
  ## stays with the link, ended, so `unsubscribe` answers LOGOS_OK once.
  let l = st.links.getOrDefault(ev.conn)
  if l.isNil:
    return
  let ls = l.subs.getOrDefault(ev.subscriptionId)
  if ls.isNil or not ls.active:
    return
  deactivate(subOf(ls.sub))
  ls.active = false
  ls.ended = true
  while ls.queue.len > 0:
    st.releaseCredit(l, ls.queue.popFirst().credit)
  let reason =
    if ev.subscriptionFailure.isSome:
      ev.subscriptionFailure.get.code
    else:
      ecNotAuthorised
  let targetHandle = if ls.ownerHandle != nil: ls.ownerHandle else: l.handle
  st.reportOnHandle(l.consumer, targetHandle, ls.id, reason)

proc linkEvent(st: State, ev: sink IoEvent) =
  ## [SPEC RUNTIME l.1105; TRANSPORT §5.2, l.790-801; plan §2.7] An Event for
  ## a subscription of a link: queued, in commitment order, while the
  ## subscription is active (also while an Unsubscribe is pending, in case it
  ## fails); otherwise its bytes are released at once.
  let l = st.links.getOrDefault(ev.conn)
  if l.isNil:
    return
  let ls = l.subs.getOrDefault(ev.eventSub)
  if ls.isNil or not ls.active:
    st.releaseCredit(l, ev.credit)
    return
  let r = st.linkRoute(l)
  if l.remoteSrc:
    if r != nil:
      st.expireSrcRouteWallIfDue(r)
    if (r != nil and r.isTerminal) or st.expireLinkSessionIfDue(l):
      st.releaseCredit(l, ev.credit)
      return
  ls.queue.addLast(
    QueuedEvent(name: move ev.eventName, data: move ev.eventData, credit: ev.credit)
  )
  let blocked = l.remoteSrc and r != nil and st.srcRouteBlocksEvent(r)
  if not ls.paused and not ls.draining and not blocked:
    st.dispatchLinkDrain(ls)

proc linkNext(st: State, q: Request) =
  ## [G178; plan §2.7] An event worker draining a transported subscription
  ## releases the credit of the Event its handler finished and asks for the
  ## next. One is admitted while the subscription is active and not paused,
  ## its path open and its consumer live; the handler then counts toward the
  ## consumer until it returns (`rcHandled`). The drain ends with the queue,
  ## the subscription or its quota (`rcDrainQuota`), and starts again behind
  ## the others when Events are left.
  let key = st.linkSubs.getOrDefault(q.handle, (ConnId(0), 0'u64))
  let l = st.links.getOrDefault(key[0])
  let ls = (if l.isNil: nil else: l.subs.getOrDefault(key[1]))
  if l != nil:
    st.releaseCredit(l, q.credit)
  let x = (if l.isNil: nil else: st.linkConsumer(l))
  let r = (if l.isNil: nil else: st.linkRoute(l))
  var expiredRemote = false
  if l != nil and l.remoteSrc:
    if r != nil:
      st.expireSrcRouteWallIfDue(r)
    if (r != nil and r.isTerminal) or st.expireLinkSessionIfDue(l):
      expiredRemote = true
  let blocked =
    expiredRemote or
    (l != nil and l.remoteSrc and r != nil and st.srcRouteBlocksEvent(r))
  if ls.isNil or ls.sub != q.handle or not q.gated or not ls.deliverable or
      ls.served >= st.limits.rcDrainQuota or x.isNil or l.routeCause.isSome or blocked:
    dec st.rcBusy
    q.reply.answer(Reply(drained: true))
    if ls != nil and ls.sub == q.handle:
      ls.draining = false
      ls.served = 0
      if q.gated and ls.deliverable and x != nil and l.routeCause.isNone and not blocked:
        st.dispatchLinkDrain(ls)
    if st.shuttingDown and not st.shutdownDone and st.shutdownComplete():
      st.finishShutdown()
    return
  inc ls.served
  let e = ls.queue.popFirst()
  inc x.rcHandlers
  st.linkHandling[q.handle] = l.consumer
  q.reply.answer(Reply(admitted: true, name: e.name, bytes: e.data, credit: e.credit))

proc subscriptionResult(
    st: State, conn: ConnId, id: uint64, f: Opt[InvocationFailure]
) =
  discard st.shared.tport.submitOwner(
    IoCommand(
      conn: conn, kind: IoCommandKind.cmdSubscriptionResult, subId: id, subFailure: f
    )
  )

proc servedSubscribe(st: State, ev: IoEvent) =
  ## [plan §2.7; G175] A Subscribe a session received, after the session's
  ## own checks (the selected contract, the route's subscribe scope): its
  ## activation is decided on a call worker (`activation`), which may wait for
  ## an evaluation.
  let s = st.sv.session(ev.conn)
  if s != nil and s.system:
    # [TRN-0344, TRN-0345] No event is in the binding's scope.
    st.subscriptionResult(
      ev.conn,
      ev.subscribeId,
      Opt.some(
        failure(ecNotAuthorised, "no event is in the system-service binding's scope")
      ),
    )
    return
  if s.isNil or s.ended or s.draining:
    let r = (if s.isNil: nil else: st.route(s.route))
    st.subscriptionResult(
      ev.conn,
      ev.subscribeId,
      Opt.some(
        failure(
          (if r != nil and r.isTerminal: r.endCode else: ecNotReady),
          "the session is closing",
        )
      ),
    )
    return
  st.usedRoute(st.route(s.route))
  st.sendCallJob(
    CallJob(
      kind: cjActivate, conn: ev.conn, subId: ev.subscribeId, event: ev.subscribeEvent
    )
  )

proc servedActivate(st: State, q: Request) =
  ## [SPEC RUNTIME §4.4 l.947-955, §7.5; G175 (TF-24); plan §2.7, Rev R7,
  ## R9 (a)] The activation of a Subscribe on a session, in a direct
  ## subscription's order: the event under the selected contract and the
  ## route's subscribe scope, the route's end, its re-authorization and the
  ## subscribe-event decision (an explicit deny is NOT_AUTHORISED), then the
  ## provider and the consumer live. Recorded on the session before the
  ## answer, so the SubscriptionResult is sent only once a publication finds
  ## it.
  let s = st.sv.session(q.conn)
  let r = (if s.isNil: nil else: st.route(s.route))
  if s.isNil or r.isNil or s.ended or s.draining:
    q.reply.answerError(
      (if r != nil and r.isTerminal: r.endCode else: ecNotReady),
      "the session is closing",
    )
    return
  st.expireIfDue(r)
  let declaration = r.selected.eventRoot(q.bare)
  if declaration.isNone:
    q.reply.answerError(
      ecNotAuthorised, q.bare & " is not an event of the selected contract"
    )
    return
  if q.bare in [GrantChangedName, PolicyChangedName] and
      st.isAuthorityContract(r.selected):
    q.reply.answerError(ecNotAuthorised, "the authority's notices are protected")
    return
  if not r.allowsSubscribe(q.bare):
    q.reply.answerError(ecNotAuthorised, "the event is outside the route's access")
    return
  if r.isTerminal and r.endCode == ecNotAuthorised:
    q.reply.answerError(ecNotAuthorised, "the route is " & $r.state)
    return
  st.requireRoute(q, r)
  st.require(
    q,
    AuthzRequest(
      action: aaSubscribeEvent,
      operation: q.bare,
      consumer: r.consumer,
      target: r.provider,
      provider: r.provider,
      route: r.id,
      module: r.selected.module,
      contract: @(r.selected.root),
      declaration: @(declaration.get),
    ),
  )
  if r.isTerminal:
    q.reply.answerError(r.endCode, "the route is " & $r.state)
    return
  let p = st.instances.getOrDefault(r.providerInstance)
  if p.isNil or p.state != msReady or not st.consumerLive(r, s.consumerAttempt) or
      st.shuttingDown or s.ended or s.draining:
    q.reply.answerError(ecNotReady, "the provider or the consumer is not live")
    return
  s.subs[q.subId] = q.bare
  q.reply.answer(Reply())

proc servedUnsubscribe(st: State, ev: IoEvent) =
  ## [SPEC TRANSPORT §5.1] The session checked the id: the subscription ends.
  let s = st.sv.session(ev.conn)
  if s != nil:
    s.subs.del(ev.subscribeId)
    st.usedRoute(st.route(s.route))
  st.subscriptionResult(ev.conn, ev.subscribeId, Opt.none(InvocationFailure))

proc endServed(st: State, s: Session, event: string) =
  ## [SPEC TRANSPORT l.750-756 (TRN-0392); RUNTIME l.947-951 (RUN-1095);
  ## DECISIONS G175] The consumer's authority to receive `event` ended while
  ## the route stays ready: each subscription of the session to it ends, by
  ## its id, through the session's own output order (`cmdEndSubscription`),
  ## so the Events committed for it before stay delivered and none follows.
  ## The same path carries a hosted provider's session to its host's loop.
  var ids: seq[uint64]
  for id, name in s.subs:
    if name == event:
      ids.add(id)
  for id in ids:
    s.subs.del(id)
    discard st.shared.tport.submitOwner(
      IoCommand(conn: s.conn, kind: IoCommandKind.cmdEndSubscription, subId: id)
    )

proc deliverConn(st: State, q: Request) =
  ## [SPEC RUNTIME l.1152-1154, l.1194-1202; G175; plan §2.7] The admission
  ## of one Event to one transported subscriber connection, decided afresh
  ## as a direct handler invocation is (`deliver`): the session open, the
  ## route ready, both access scopes, the consumer live, the route's
  ## re-authorization and both event decisions. [G175 amended] When the
  ## subscriber's authority to receive the event cannot be established, the
  ## session's subscriptions to it end (`endServed`) and the Event is not
  ## sent. A scoped publication stops on an authority end or a denied
  ## publish-event decision (NOT_AUTHORISED) and on a closed destination
  ## (NOT_READY); once admitted, its verdict is awaited by tag (E2).
  let r = st.route(q.route)
  let s = st.sv.session(q.conn)
  let name = q.bare
  template skip() =
    q.reply.answer(Reply())
    return

  template stop(code: ErrorCode, message: string) =
    q.reply.answerError(code, message)
    return

  if r.isNil:
    if q.scoped:
      stop(ecNotReady, "the invocation's destination is closed")
    skip()
  st.expireIfDue(r)
  if q.scoped:
    if r.isTerminal and r.endCode == ecNotAuthorised:
      stop(ecNotAuthorised, "the route is " & $r.state)
    if r.isTerminal or s.isNil or s.ended or q.ticket == nil or q.ticket.cancelled.load or
        q.ticket.closed.load:
      stop(ecNotReady, "the invocation's destination is closed")
    if not r.allowsPublish(name):
      stop(ecNotAuthorised, "the event is outside the route's access")
  else:
    let x = st.instances.getOrDefault(q.origin.instance)
    if x.isNil or q.attempt != x.current or x.state != msReady or
        r.providerInstance != x.id or r.isTerminal or not r.allowsPublish(name) or
        s.isNil or s.ended or s.draining or not s.subscribed(name):
      skip()
  let live =
    if r.consumer.isRemoteConsumer:
      s != nil and st.consumerLive(r, s.consumerAttempt)
    else:
      let c = st.instances.getOrDefault(r.consumer)
      c != nil and c.state in {msLoaded, msReady}
  if not live or not r.allowsSubscribe(name):
    skip()
  let refused = st.routeAuthorized(r)
  if refused.isSome:
    if refused.get.parked:
      return
    if s != nil:
      st.endServed(s, name)
    if q.scoped:
      stop(ecNotAuthorised, "the route is not authorised")
    skip()
  let contract = @(r.selected.root)
  let declaration = @(r.selected.eventRoot(name).get)
  let published = st.decide(
    [
      AuthzRequest(
        action: aaPublishEvent,
        operation: name,
        consumer: r.providerInstance,
        target: r.consumer,
        provider: r.provider,
        route: r.id,
        module: r.selected.module,
        contract: contract,
        declaration: declaration,
      )
    ]
  ).valueOr:
    return
  if not published[0].allows:
    if q.scoped:
      stop(ecNotAuthorised, "the publication is not authorised")
    skip()
  let received = st.decide(
    [
      AuthzRequest(
        action: aaSubscribeEvent,
        delivery: true,
        operation: name,
        consumer: r.consumer,
        target: r.provider,
        provider: r.provider,
        route: r.id,
        module: r.selected.module,
        contract: contract,
        declaration: declaration,
      )
    ]
  ).valueOr:
    return
  if not received[0].allows:
    # [G175 amended (P3 ruling 1)] As `deliver`: the subscriptions end.
    if s != nil:
      st.endServed(s, name)
    skip()
  st.usedRoute(r)
  var reply = Reply(admitted: true)
  if q.scoped:
    inc st.nextPubTag
    reply.pubTag = st.nextPubTag
    st.pubWaits[reply.pubTag] = PubWait(conn: q.conn, route: r.id)
  q.reply.answer(reply)

proc scopedConn(st: State, q: Request) =
  ## [SPEC RUNTIME §7.3.1 l.1173-1192; INTERFACE l.2154-2158] A served
  ## invocation's destination, before its payload is validated, as `scoped`
  ## judges a direct one's: an event outside `publish_events` or a revoked
  ## route is NOT_AUTHORISED; `ready` says whether the session and the
  ## invocation's destination are open.
  let r = st.route(q.route)
  if r.isNil:
    q.reply.answerError(ecNotReady, "the invocation's destination is closed")
    return
  if not r.allowsPublish(q.bare):
    q.reply.answerError(ecNotAuthorised, "the event is outside the route's access")
    return
  if r.isTerminal and r.endCode == ecNotAuthorised:
    q.reply.answerError(ecNotAuthorised, "the route is " & $r.state)
    return
  let s = st.sv.session(q.conn)
  q.reply.answer(
    Reply(
      ready:
        not r.isTerminal and s != nil and not s.ended and q.ticket != nil and
        not q.ticket.cancelled.load and not q.ticket.closed.load
    )
  )

proc publishFailure(st: State, route: string, f: PublishFailure): InvocationFailure =
  ## [SPEC INTERFACE l.2150-2158; plan §2.7, Rev R17] The code of a scoped
  ## publication the session did not commit: a closed destination or
  ## connection is NOT_READY, or NOT_AUTHORISED after an authority end; a
  ## terminating session its termination code (TRANSPORT §8.1); an oversized
  ## Event MODULE_ERROR; the others I54's mapping.
  let r = st.route(route)
  let authorityEnd = r != nil and r.isTerminal and r.endCode == ecNotAuthorised
  case f.kind
  of peNoDestination, peClosed:
    failure(
      (if authorityEnd: ecNotAuthorised else: ecNotReady),
      "the invocation's destination is closed",
    )
  of peEnded:
    failure(f.code, "the route's access ended")
  else:
    InvocationFailure(code: f.code, message: Opt.some(f.msg))

proc verdict(w: PubWait): Reply =
  if w.failure.isNone:
    Reply()
  else:
    Reply(
      error: Opt.some(
        engineError(w.failure.get.code, w.failure.get.message.get("not published"))
      )
    )

proc publishResult(st: State, ev: IoEvent) =
  ## [E2; plan §2.7] The session's verdict on a scoped publication.
  let w = st.pubWaits.getOrDefault(ev.pubResultTag)
  if w.isNil or w.done:
    return
  w.done = true
  if ev.pubResultFailure.isSome:
    w.failure = Opt.some(st.publishFailure(w.route, ev.pubResultFailure.get))
  if w.reply != nil:
    w.reply.answer(w.verdict)
    st.pubWaits.del(ev.pubResultTag)

proc publishVerdict(st: State, q: Request) =
  ## [E2] The publisher waits for its verdict, which may have come already.
  let w = st.pubWaits.getOrDefault(q.pubTag)
  if w.isNil:
    q.reply.answerError(ecNotReady, "the invocation's destination is closed")
    return
  if q.abandon:
    st.pubWaits.del(q.pubTag)
    q.reply.answerError(ecNotReady, "the transport is stopping")
    return
  if w.done:
    q.reply.answer(w.verdict)
    st.pubWaits.del(q.pubTag)
    return
  w.reply = q.reply

proc publicationsClosed(st: State, conn: ConnId) =
  ## [Rev R17] A session closed with scoped publications awaiting their
  ## verdict: each is a closed destination.
  var done: seq[uint64]
  for tag, w in st.pubWaits:
    if w.conn == conn and not w.done:
      w.done = true
      w.failure = Opt.some(
        st.publishFailure(
          w.route, PublishFailure(kind: peClosed, code: ecNotReady, msg: "")
        )
      )
      if w.reply != nil:
        w.reply.answer(w.verdict)
        done.add(tag)
  for tag in done:
    st.pubWaits.del(tag)

# Runtime Control subscriptions (step 7b; DECISIONS I86) --------------------------------

proc subscribeRc(st: State, q: Request) =
  ## [SPEC INTERFACE §2.5 l.1384-1400, l.3868; G178; G175 extended (TF-24)]
  ## Association, then the name (not a Runtime Control event: NOT_AUTHORISED,
  ## TRANSPORT l.719 by analogy), then the event's decision without a
  ## subject (a denial is NOT_AUTHORISED; a narrowed allow filters what is
  ## delivered), then readiness (NOT_READY), then capacity (MODULE_ERROR).
  ## The id is written, then the subscription is active.
  let x = st.caller(q).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  let event = rcEventOf(q.bare).valueOr:
    q.reply.answerError(ecNotAuthorised, q.bare & " is not a Runtime Control event")
    return
  st.require(
    q,
    AuthzRequest(
      action: aaObserveEvent, operation: $event, consumer: x.id, filters: true
    ),
  )
  st.requireReady(q)
  if x.rcSubs.len >= st.limits.rcSubsPerSubscriber or
      st.rcSubs.len + st.remoteRcSubs.len >= st.limits.rcSubsTotal:
    q.reply.answerError(ecModule, "no Runtime Control subscription capacity")
    return
  if x.rcAttempt != q.attempt:
    x.rcAttempt = q.attempt
    x.rcNext = 0
  inc x.rcNext
  q.outId[] = x.rcNext
  let s = rcSubOf(q.handle)
  retain(s)
  activate(s, x.rcNext)
  let rec = RcRec(
    sub: q.handle,
    id: x.rcNext,
    attempt: q.attempt,
    subscriber: x.id,
    event: event,
    active: true,
  )
  st.rcSubs[q.handle] = rec
  x.rcSubs.add(rec)
  st.rcByEvent[event].add(rec)
  q.reply.answer(Reply())

proc unsubscribeRc(st: State, q: Request) =
  ## [SPEC INTERFACE §2.5 l.1416-1428, l.1960; RUNTIME l.587; G178, G225]
  ## Ownership discharge: no authority or readiness check, so it works while
  ## stopping and inside `_MODULE_destroy`. A subscription of this binding the
  ## Runtime already ended is LOGOS_OK too; an id it never gave, or one
  ## already unsubscribed, is INVALID_PARAMS and changes nothing.
  let x = st.caller(q).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  var found: RcRec
  for rec in x.rcSubs:
    if rec.attempt == q.attempt and rec.id == q.subId:
      found = rec
      break
  if found.isNil:
    q.reply.answerError(ecInvalidParams, "no subscription of this binding has that id")
    return
  let p = found.sub
  retain(rcSubOf(p)) # the caller's, for its wait
  st.removeRc(found)
  q.reply.answer(Reply(subs: @[p]))

proc remoteLive(st: State, rec: RcRec): bool =
  if not rec.active or rec.gone:
    return false
  let c = st.remoteConns.getOrDefault(rec.attempt)
  c != nil and not c.closed and c.inst.id == rec.subscriber

proc remoteRcSubscribe(st: State, q: Request) =
  ## [5-7b; G413 lifted; RUN-0676, RUN-0677] Subscribes a remote forwarded
  ## consumer to a Runtime Control event on its admitted connection.
  let x = st.caller(q).valueOr:
    q.reply.answerError(error.code, error.message)
    return
  if x.id.isAdmissionConsumer:
    # [SPEC RUNTIME §9.3.9.3] All Runtime Control subscriptions are forbidden on
    # Open Admission Control associations (`NOT_AUTHORISED`).
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  let event = rcEventOf(q.bare).valueOr:
    q.reply.answerError(ecNotAuthorised, q.bare & " is not a Runtime Control event")
    return
  st.require(
    q,
    AuthzRequest(
      action: aaObserveEvent, operation: $event, consumer: x.id, filters: true
    ),
  )
  st.requireReady(q)
  let c = st.remoteConns.getOrDefault(q.attempt)
  if c.isNil or c.closed:
    q.reply.answerError(ecNotReady, "the remote Runtime Control connection ended")
    return
  if (q.attempt, uint64(q.subId)) in st.remoteRcSubs:
    q.reply.answerError(ecInvalidParams, "duplicate subscription id")
    return
  if x.rcSubs.len >= st.limits.rcSubsPerSubscriber or
      st.rcSubs.len + st.remoteRcSubs.len >= st.limits.rcSubsTotal:
    q.reply.answerError(ecModule, "no Runtime Control subscription capacity")
    return
  let rec = RcRec(
    id: uint64(q.subId),
    attempt: q.attempt,
    subscriber: x.id,
    event: event,
    remote: true,
    active: true,
  )
  st.remoteRcSubs[(q.attempt, uint64(q.subId))] = rec
  x.rcSubs.add(rec)
  st.rcByEvent[event].add(rec)
  q.reply.answer(Reply())

proc remoteRcUnsubscribe(st: State, q: Request) =
  ## [5-7b; G413 lifted] Unsubscribes a remote forwarded consumer's RC event
  ## subscription.
  let rec = st.remoteRcSubs.getOrDefault((q.attempt, uint64(q.subId)))
  if rec != nil:
    st.removeRc(rec)
  q.reply.answer(Reply())

proc rcLive(st: State, rec: RcRec): Inst =
  ## The subscriber, while the subscription is active and the binding it was
  ## made through current and `loaded` or `ready`; nil otherwise.
  let x = st.instances.getOrDefault(rec.subscriber)
  if rec.active and x != nil and x.current == rec.attempt and
      x.state in {msLoaded, msReady}: x else: nil

proc endDrain(st: State, rec: RcRec) =
  ## The drain is over: the subscription goes behind the others when it has
  ## more, and a waiting one may take the slot.
  rec.running = false
  rec.scheduled = false
  dec st.rcBusy
  let left = st.rcRunning.getOrDefault(rec.subscriber) - 1
  if left > 0:
    st.rcRunning[rec.subscriber] = left
  else:
    st.rcRunning.del(rec.subscriber)
  if rec.gone:
    st.freeRc(rec)
  else:
    st.scheduleRc(rec)
  st.pumpRc()

proc fresh(st: State, e: RcEntry): bool =
  ## [G161] The decisions `e` was judged by still hold: the same binding, no
  ## invalidation since, none past its `valid_until`.
  not e.stale and e.gen == st.gen and e.invalidations == st.invalidations and
    (e.validUntil.isNone or st.wallNow < e.validUntil.get)

proc deliverable(st: State, rec: RcRec, e: RcEntry, answers: seq[AuthzAnswer]): bool =
  ## [SPEC RUNTIME l.3362, l.3277-3279] An event: current authority admits
  ## its subject. A hint: it admits at least one retained subject. A hint
  ## with none admitted that may be owed for one it dropped (`mayBeOwed`): the
  ## subscription is lost instead of silent [G178 (D2), G225].
  if not e.hint:
    return st.rcAdmits(e.subject, answers)
  for s in e.facts:
    if st.rcAdmits(s, answers):
      return true
  if e.mayBeOwed(answers):
    st.loseRc(rec, "a hint it may be owed names only subjects it did not retain")
  false

proc handOver(x: Inst, e: RcEntry, reply: ReplyChannel) =
  ## Admitted: the handler counts toward its subscriber until it returns. A
  ## hosted subscriber's (`hostsup.forwardEvent`) uses the records of its Module
  ## Host, which `hostGone` and a failed attempt let go of without waiting for
  ## `rcHandlers`: it has a reference of its own.
  inc x.rcHandlers
  let h = x.hostOf
  if h != nil:
    retain(h)
  reply.answer(
    Reply(
      admitted: true, name: e.blob.name, bytes: e.blob.bytes, host: cast[pointer](h)
    )
  )

proc drainRemoteRc(st: State, rec: RcRec) {.gcsafe.} =
  ## [5-7b; G413 lifted; RUN-0676, RUN-0677] Delivers queued Runtime Control
  ## events to a remote forwarded subscriber with per-delivery authority
  ## recheck and export filtering.
  while rec.active and not rec.gone and not rec.remoteDraining and rec.queue.len > 0:
    if not st.remoteLive(rec):
      rec.queue.clear()
      return
    let e = rec.queue.popFirst()
    if e.hint and rec.hints[e.collection] == e:
      rec.hints[e.collection] = nil
    if st.fresh(e):
      if st.remoteExportAdmitsEntry(rec, e) and st.cfg.remote.isSome and
          st.cfg.remote.get.driver.rcEvent != nil:
        let d = st.cfg.remote.get.driver
        d.rcEvent(d.data, rec.attempt, rec.id, e.blob.name, e.blob.bytes)
      continue
    rec.remoteDraining = true
    st.decideDetached(
      rcRequests(rec, e),
      proc(answers: seq[AuthzAnswer]) =
        rec.remoteDraining = false
        if st.remoteLive(rec):
          if eventRefused(answers):
            st.endRc(rec, ecNotAuthorised)
          elif st.deliverable(rec, e, answers) and st.remoteExportAdmitsEntry(rec, e) and
              st.cfg.remote.isSome and st.cfg.remote.get.driver.rcEvent != nil:
            let d = st.cfg.remote.get.driver
            d.rcEvent(d.data, rec.attempt, rec.id, e.blob.name, e.blob.bytes)
          if rec.active and rec.queue.len > 0:
            st.drainRemoteRc(rec)
      ,
      proc() =
        rec.remoteDraining = false,
    )
    return

proc deliverRc(st: State, q: Request) =
  ## [G178; SPEC RUNTIME l.3362, l.3277] An event worker draining a
  ## subscription asks for its next entry. It is admitted when the
  ## subscription is active, its binding current and live, and current
  ## authority admits it: judged again when the decisions it was judged by may
  ## have changed (G161). An entry not admitted is dropped and the worker asks
  ## again; an event decision that no longer allows ends the subscription
  ## (`eventRefused`, G225). The drain ends with the queue, the subscription
  ## or its quota (`rcDrainQuota`).
  let rec = st.rcSubs.getOrDefault(q.handle)
  if rec.isNil:
    q.reply.answer(Reply(drained: true))
    return
  if not q.gated or not rec.active or rec.queue.len == 0 or
      rec.served >= st.limits.rcDrainQuota:
    st.endDrain(rec)
    q.reply.answer(Reply(drained: true))
    if st.shuttingDown and not st.shutdownDone and st.shutdownComplete():
      st.finishShutdown()
    return
  inc rec.served
  let e = rec.queue.popFirst()
  if e.hint and rec.hints[e.collection] == e:
    rec.hints[e.collection] = nil
  let x = st.rcLive(rec)
  if x.isNil:
    q.reply.answer(Reply())
    return
  if st.fresh(e):
    handOver(x, e, q.reply)
    return
  let reply = q.reply
  st.decideDetached(
    rcRequests(rec, e),
    proc(answers: seq[AuthzAnswer]) =
      let y = st.rcLive(rec)
      if y != nil and eventRefused(answers):
        st.endRc(rec, ecNotAuthorised)
        reply.answer(Reply())
      elif y != nil and st.deliverable(rec, e, answers):
        handOver(y, e, reply)
      else:
        reply.answer(Reply()),
    proc() =
      reply.answer(Reply()),
  )

proc handlerReturned(st: State, subscriber: string) {.gcsafe.}

proc rcHandled(st: State, p: pointer) =
  ## [G178] A handler returned: a release or destroy of its subscriber's
  ## realization waiting for it may go on. [I90] So for a transported
  ## subscription's handler (`linkNext`).
  var subscriber: string
  let rec = st.rcSubs.getOrDefault(p)
  if rec != nil:
    subscriber = rec.subscriber
  elif not st.linkHandling.pop(p, subscriber):
    return
  st.handlerReturned(subscriber)

proc reportDone(st: State, n: int) =
  ## [G225] A subscription-end report job ended: it no longer counts toward
  ## its subscriber, and the reference to a handle goes.
  var held: (string, pointer)
  if not st.reports.pop(n, held):
    return
  dec st.rcBusy
  if held[1] != nil:
    dropHandle(cast[ptr HandleState](held[1]))
  st.handlerReturned(held[0])

proc handlerReturned(st: State, subscriber: string) {.gcsafe.} =
  ## A handler or report counted toward `subscriber` returned: a release or
  ## destroy of its realization waiting for it may go on.
  let x = st.instances.getOrDefault(subscriber)
  if x.isNil or x.rcHandlers == 0:
    return
  dec x.rcHandlers
  if x.rcHandlers == 0:
    if x.heldAttempt != nil:
      let (a, ctx) = (x.heldAttempt, x.heldContext)
      x.heldAttempt = nil
      x.heldContext = nil
      st.destroyContext(a, ctx)
    if x.releasePending and x.inflight == 0:
      st.releaseRealization(x)

# The Runtime thread ---------------------------------------------------------------

when defined(lcnTestHooks):
  proc hello(st: State, ev: IoEvent) {.gcsafe.}

  template holdForTests(done: untyped) =
    ## Until `done`, or `HoldLimitForTests`, so that a test ends with its own checks.
    let last = getMonoTime() + HoldLimitForTests
    while not done and getMonoTime() < last:
      sleep(1)

  proc transportHook(st: State, q: Request) =
    ## [4b-2 plan §4.1] `closeSessionsForTests`: the provider side closes every
    ## session of route `q.route` at once, so its handles lose their
    ## connections with no known cause. `failNextConnectForTests`: the next
    ## materialization fails with cause `q.generation` instead of connecting.
    ## `spoilNextTicketForTests`: the next materialization's Hello carries a
    ## ticket the provider never issued, which its Hello rejects.
    ## `endConnectingForTests`: the remote-use decision of the next remote
    ## handle's route is over by the clock just before that handle has connected.
    ## `setStartupDeadlineForTests`: attempts that begin from now on have
    ## `q.generation` milliseconds; the caller keeps it above the authority's
    ## evaluation deadline (C34(a)), as the configuration would.
    ## `holdHellosForTests`: Hellos wait unjudged while the hold is on; its end
    ## judges the ones still open, in order. `occupyForTests`: the Runtime
    ## thread does nothing else for `q.generation` milliseconds.
    ## `shutdownInOnePassForTests`: it does nothing else until that hook's
    ## messages are all there, or until `q.generation` releases have ended.
    ## `evaluationsForTests`: how many run, or wait for one that does.
    case q.reason
    of "evaluations":
      let n =
        st.evals.len + st.openEvalQueue.len + st.openRefreshQueue.len +
        st.reauthQueue.len + st.srcReauthQueue.len + st.openReauthQueue.len
      q.reply.answer(Reply(generation: uint64(n)))
    of "occupy":
      sleep(int(q.generation))
      q.reply.answer(Reply())
    of "bound-again":
      st.boundOffForTests = false # after `inOnePassForTests`
    of "at-turns":
      let then = cast[proc() {.nimcall, gcsafe, raises: [].}](uint(q.generation))
      st.putAside(
        proc() =
          then()
      )
    of "until-posted":
      holdForTests(st.shared.onePassForTests.load)
      # The write that this pass will owe comes at its end alone, also when the
      # pass takes longer than the bound (G1397).
      st.boundOffForTests = true
    of "until-released":
      let n = int(q.generation)
      let began = getMonoTime()
      # Always longer than that bound, as on a slow machine: a write in between
      # shows on each one.
      holdForTests(
        st.shared.releasesForTests.load >= n and
          getMonoTime() - began >= SharedWriteBound
      )
      st.boundOffForTests = false
    of "hold-hellos":
      st.holdHellos = q.generation != 0
      if not st.holdHellos:
        let held = move st.heldHellos
        for ev in held:
          st.hello(ev)
      q.reply.answer(Reply())
    of "held-hellos":
      q.reply.answer(Reply(generation: uint64(st.heldHellos.len)))
    of "close-sessions":
      let r = st.route(q.route)
      if r != nil:
        for conn in r.sessions:
          let s = st.sv.session(conn)
          if s != nil:
            st.sv.close(s)
      q.reply.answer(Reply())
    of "connect-fault":
      st.connectFault = Opt.some(ConnectFailure(q.generation))
      q.reply.answer(Reply())
    of "spoil-ticket":
      st.spoilTicket = true
      q.reply.answer(Reply())
    of "end-connecting":
      st.endConnecting = true
      q.reply.answer(Reply())
    of "erasure-missing":
      # [4b-3b plan §2.6] The route modes to treat as without erasure, as a
      # bit set in `q.generation`.
      st.erasureMissing = {}
      for m in RouteMode:
        if (q.generation and (1'u64 shl ord(m))) != 0:
          st.erasureMissing.incl(m)
      q.reply.answer(Reply())
    of "startup-deadline":
      st.cfg.startupDeadline = initDuration(milliseconds = int64(q.generation))
      q.reply.answer(Reply())
    of "shutdown-deadline":
      # `shutdownDeadlineForTests`: the drain deadline, 0 before shutdown.
      q.reply.answer(
        Reply(
          generation:
            if st.shuttingDown:
              uint64(st.shutdownDeadline.ticks)
            else:
              0
        )
      )
    of "policy":
      # `setPolicyForTests`: the internal authorizer's rules from now on.
      st.authorizer.replacePolicy(q.config.policy)
      q.reply.answer(Reply())
    of "lose-rc":
      # [G225] `loseRcForTests`: `q.instance`'s active Runtime Control
      # subscription `q.generation`, or every one for 0, is lost, as one past
      # a bound is.
      let x = st.instances.getOrDefault(q.instance)
      if x != nil:
        for rec in x.rcSubs:
          if rec.active and q.generation in [0'u64, rec.id]:
            st.loseRc(rec, "a test ended it")
      q.reply.answer(Reply())
    of "hosted-endpoint":
      # [4b-3 plan §4.3 P-1, P-5] The path of `q.instance`'s hosted endpoint,
      # adopted or not yet.
      let x = st.instances.getOrDefault(q.instance)
      let id =
        if x.isNil:
          EndpointId(0)
        elif x.hostedEndpoint == 0 and x.attempt != nil:
          x.attempt.hostedEndpoint # not adopted yet
        else:
          x.hostedEndpoint
      let e = st.sv.endpoints.getOrDefault(id)
      q.reply.answer(Reply(id: (if e.isNil: "" else: e.ep.path)))
    of "ticket-life":
      # [G414; 5-7a-3] `setRemoteTicketLifeForTests`: remote route tickets
      # issued from now on live at most `q.generation` ms; 0: the default.
      st.remoteTicketLife = int64(q.generation) * 1_000_000
      q.reply.answer(Reply())
    of "causes-awaited":
      # `causesAwaitedForTests`
      q.reply.answer(
        Reply(generation: uint64(st.causeDue.countIt(it.causeUntil.isSome)))
      )
    of "open-kept":
      # `openKeptForTests`: what the Runtime holds for Open Admission consumers.
      var n: OpenKept
      n.answers = st.keys.anonymous
      n.ended = st.ended.anonymous
      for r in st.routes.values:
        if r.consumer.isAdmissionConsumer:
          inc n.records
          if not r.isTerminal:
            inc n.live
          else:
            n.names += r.selected.heldNames
      for b in st.tickets.bindings:
        if b.openAdmissionToken.len > 0:
          inc n.tickets
      for d in st.cache.consumers:
        if d.isAdmissionConsumer:
          inc n.decisions
      for c in st.remoteConns.values:
        if not c.openAdmission.isNil:
          inc n.connections
      n.admissions = st.openAdmissions.len
      n.sessions = st.remoteSessions.len
      for w in st.openReauthWaiters.values:
        n.waiters += w.len
      q.reply.answer(Reply(id: n.asText))
    of "route-widen":
      # `widenRouteForTests`: route `q.route` permits its whole contract.
      let r = st.route(q.route)
      if r != nil:
        r.access = LogosNSRuntimeControlRouteAccess()
      q.reply.answer(Reply())
    of "remote-sessions":
      # [G414; 5-7a-3] `remoteSessionsForTests`: route `q.route`'s live
      # remote provider sessions' channel bindings, in admission order (the
      # tokens' numbers).
      var live: seq[(string, seq[byte])]
      for t, rs in st.remoteSessions:
        if rs.route == q.route and not rs.ended:
          live.add((t, rs.channel))
      live.sort(
        proc(a, b: (string, seq[byte])): int =
          if a[0].len != b[0].len:
            cmp(a[0].len, b[0].len)
          else:
            cmp(a[0], b[0])
      )
      var r = Reply(generation: uint64(live.len))
      for x in live:
        r.bytes.add(x[1])
      q.reply.answer(r)
    of "facade-gen":
      # [5-7b] `facadeConfigGenForTests`: current configGen of facade `q.instance`.
      let f = st.facades.getOrDefault(q.instance)
      q.reply.answer(Reply(generation: (if f.isNil: 0'u64 else: f.configGen)))
    of "facade-reconfig":
      # [5-7b; RUN-1046, RUN-1047, RUN-0936] `reconfigureFacadeForTests`: bumps
      # `configGen`, updates target runtime/port, and clears reflected state.
      let f = st.facades.getOrDefault(q.instance)
      if not f.isNil:
        inc f.configGen
        f.target.runtimeInstanceId = q.route
        if q.generation > 0:
          f.target.address = LogosNSRuntimeRemoteListenerAddress(
            kind:
              LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
            arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
              host: "127.0.0.1",
              port: uint16(q.generation),
              profile: "logos.remote.tls-tcp",
            ),
          )
        f.reflected = ReflectedState()
        st.emitFacadeState(f)
      q.reply.answer(Reply())
    of "src-route":
      # [G697] `srcRouteForTests`: the state and failure of a remote route,
      # `srcRouteExpiryForTests`: its wall expiry, and `srcRemoteUseForTests`:
      # that of its remote-use decision.
      let r = st.srcRoutes.getOrDefault((q.instance, q.route))
      var text = ""
      if r != nil:
        text = $r.state
        if r.failure.isSome:
          text.add(" " & $r.failure.get)
      q.reply.answer(
        Reply(
          id: text,
          generation: (if r.isNil: 0'u64 else: r.expiresAt.get(0)),
          remoteUseUntil: (if r.isNil: Opt.none(uint64) else: r.remoteUseUntil),
        )
      )
    of "src-routes":
      q.reply.answer(Reply(conn: uint64(st.srcRoutes.len))) # `srcRoutesForTests`
    of "package-signed":
      # `setPackageSignerForTests`: `q.instance` as if a handoff had verified
      # package `q.module`, signed with key `q.payload`.
      let x = st.instances.getOrDefault(q.instance)
      if not x.isNil:
        x.packagePin = Opt.some(PackagePin(package: q.module, version: "1.0.0"))
        x.activeSigner = Opt.some(
          LogosNSRuntimeControlExecutionSelectionSignerMap(public_key: q.payload)
        )
        if st.cfg.facts != nil:
          # The facts it was created with have no package, for all its life.
          discard st.cfg.facts.removeInstance(x.id)
          st.putFacts(x)
      q.reply.answer(Reply())
    of "facade-remove":
      # [5-7b; RUN-1047] `removeFacadeForTests`: removes facade record and ends
      # directly-backed routes (never continuation-resolved routes).
      discard st.removeFacadeCore(q.instance, tombstone = true)
      q.reply.answer(Reply())
    else:
      q.reply.answerError(ecInvalidParams, "unknown transport hook")

proc handle(st: State, q: Request) {.gcsafe.} =
  if q.kind in {
    rqCreate, rqStart, rqStop, rqReportFailure, rqRecover, rqBootstrap, rqRc,
    rqConfigCommit,
  }:
    # [IMPL] A lifecycle request first tries a write that failed (I82).
    st.retryStore()
  case q.kind
  of rqConfigure:
    discard
  of rqConfirmTermination:
    when defined(lcnTestHooks):
      st.ldr.confirm = q.reply
      st.confirmStep()
    else:
      q.reply.answerError(ecInvalidParams, "not a test build")
  of rqTransportHook:
    when defined(lcnTestHooks):
      if q.reason == "module-host":
        # [plan §2.3] The test's handle on an instance's Module Host.
        var r = Reply()
        let x = st.instances.getOrDefault(q.instance)
        if x != nil and x.hostOf != nil:
          retain(x.hostOf)
          r.subs = @[cast[pointer](x.hostOf)]
        q.reply.answer(r)
      elif q.reason == "realization":
        # [plan §2.3] The instance's realization status, for a case where no
        # client can ask any more (its Loader is lost).
        let x = st.instances.getOrDefault(q.instance)
        q.reply.answer(Reply(id: (if x.isNil: "" else: $x.realizationStatus)))
      elif q.reason == "force-release":
        let x = st.instances.getOrDefault(q.instance)
        if x.isNil or x.realization.isNil:
          q.reply.answerError(ecNotReady, "no active realization to force release")
        else:
          st.releaseRealization(x, force = true)
          q.reply.answer(Reply())
      elif q.reason == "break-member-carrier":
        let x = st.instances.getOrDefault(q.instance)
        if x.isNil or x.hostOf.isNil:
          q.reply.answerError(ecNotReady, "no active Module Host")
        else:
          breakMemberCarrierForTests(x.hostOf)
          q.reply.answer(Reply())
      elif q.reason == "stray-order":
        let x = st.instances.getOrDefault(q.instance)
        if x.isNil or x.hostOf.isNil:
          q.reply.answerError(ecNotReady, "no active Module Host")
        else:
          let conn = hostedConn(x.hostOf.index, AcceptedConnBase)
          discard st.shared.tport.submitOwner(
            IoCommand(conn: conn.get, kind: IoCommandKind.cmdClose)
          )
          q.reply.answer(Reply())
      elif q.reason == "group-pid":
        let x = st.instances.getOrDefault(q.instance)
        let g = (if x != nil and x.hostOf != nil: x.hostOf.hostGroup else: nil)
        q.reply.answer(Reply(id: (if g != nil: $groupPid(g) else: "")))
      elif q.reason == "group-lock":
        let x = st.instances.getOrDefault(q.instance)
        let g = (if x != nil and x.hostOf != nil: x.hostOf.hostGroup else: nil)
        q.reply.answer(Reply(id: (if g != nil: groupLockName(g) else: "")))
      elif q.reason.startsWith("sys-"):
        st.sysTestHook(q)
      else:
        st.transportHook(q)
    else:
      q.reply.answerError(ecInvalidParams, "not a test build")
  of rqActivate:
    st.servedActivate(q)
  of rqLinkSubscribe:
    st.linkSubscribe(q)
  of rqLinkUnsubscribe:
    st.linkUnsubscribe(q)
  of rqLinkNext:
    st.linkNext(q)
  of rqDeliverConn:
    st.deliverConn(q)
  of rqScopedConn:
    st.scopedConn(q)
  of rqPublishVerdict:
    st.publishVerdict(q)
  of rqSetPackagePin:
    if st.shuttingDown:
      q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    else:
      let modOk = checkModuleName(q.module, system = false)
      if modOk.isErr:
        q.reply.answerError(ecInvalidParams, modOk.error)
      else:
        let pinOk = checkPackagePin(q.packagePin)
        if pinOk.isErr:
          q.reply.answerError(ecInvalidParams, pinOk.error)
        elif q.pinPlacement notin ["process", "sandbox"]:
          q.reply.answerError(
            ecInvalidParams, "placement must be \"process\" or \"sandbox\""
          )
        elif q.pinPlacement == "sandbox" and not sandboxSupported():
          q.reply.answerError(
            ecInvalidParams, "sandbox placement is not supported on this platform"
          )
        elif q.persistentState and st.cfg.stateRoot.isNone:
          q.reply.answerError(ecInvalidParams, "persistent_state needs state_root")
        else:
          st.runtimePins[q.module] = (
            pin: q.packagePin,
            persistentState: q.persistentState,
            placement: q.pinPlacement,
          )
          q.reply.answer(Reply())
  of rqClearPackagePin:
    st.runtimePins.del(q.module)
    q.reply.answer(Reply())
  of rqSetHostProgram:
    # [IMPL-DECISION G1126] The module-wide assignment, for hosts started from
    # now on; a running host keeps its program. Nothing is written.
    let modOk = checkModuleName(q.module, system = false)
    if st.shuttingDown:
      q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    elif modOk.isErr:
      q.reply.answerError(ecInvalidParams, modOk.error)
    elif q.module == LoaderModuleName:
      q.reply.answerError(ecInvalidParams, "the Module Loader runs no host program")
    elif q.hostProgram.isNone:
      st.cfg.hostAssignments.byModule.del(q.module)
      q.reply.answer(Reply())
    elif st.hostProgramIndex(q.hostProgram.get) < 0:
      q.reply.answerError(
        ecInvalidParams, "host_programs does not define program " & q.hostProgram.get
      )
    else:
      st.cfg.hostAssignments.byModule[q.module] = q.hostProgram.get
      q.reply.answer(Reply())
  of rqSetHostChannel:
    # [G1132; C2-C5] Serialized on the Engine actor thread; module-wide only,
    # takes effect on subsequent Ready transitions (does not retroactively push
    # to already-running pairs).
    let r = q.channelRule
    let initOk = checkModuleName(r.module, system = false)
    let tgtOk = checkModuleName(r.targetModule, system = false)
    when not defined(posix):
      q.reply.answerError(ecInvalidParams, "host_channels is only supported on POSIX")
    else:
      if st.shuttingDown:
        q.reply.answerError(ecNotReady, "the Runtime is shutting down")
      elif st.shared.hosts == nil:
        q.reply.answerError(ecInvalidParams, "host_channels needs module_host")
      elif not isValidHostChannelName(r.name):
        q.reply.answerError(
          ecInvalidParams, "host channel name must be 1..64 bytes matching [a-z0-9._-]"
        )
      elif initOk.isErr:
        q.reply.answerError(ecInvalidParams, initOk.error)
      elif tgtOk.isErr:
        q.reply.answerError(ecInvalidParams, tgtOk.error)
      elif r.module == LoaderModuleName or r.targetModule == LoaderModuleName or
          (r.targetInstance.isSome and r.targetInstance.get == LoaderInstanceId):
        q.reply.answerError(
          ecInvalidParams, "host_channels cannot name the Module Loader"
        )
      elif r.module == r.targetModule and r.targetInstance.isNone:
        q.reply.answerError(
          ecInvalidParams, "host_channels cannot connect a module to itself"
        )
      elif r.requireDisplay and st.profile.name != ProfileV3:
        q.reply.answerError(
          ecInvalidParams, "require_display requires permissions.profile " & ProfileV3
        )
      else:
        var clean: HostChannelRule
        clean.name = r.name
        clean.module = r.module
        clean.targetModule = r.targetModule
        if r.targetInstance.isSome:
          clean.targetInstance = Opt.some(r.targetInstance.get)
        clean.requireDisplay = r.requireDisplay
        var replaced = false
        for i in 0 ..< st.cfg.hostChannels.len:
          let ex = st.cfg.hostChannels[i]
          if ex.instance.isNone and ex.name == clean.name and ex.module == clean.module and
              ex.targetModule == clean.targetModule and
              ex.targetInstance == clean.targetInstance:
            st.cfg.hostChannels[i] = clean
            replaced = true
            break
        if not replaced:
          st.cfg.hostChannels.add(clean)
        q.reply.answer(Reply())
  of rqRemoveHostChannel:
    # [G1132; C2-C5] Removes module-wide channel rules matching `(name, module)`
    # without touching configured instance-specific rules.
    if st.shuttingDown:
      q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    elif not isValidHostChannelName(q.channelName) or q.module.len == 0:
      q.reply.answerError(ecInvalidParams, "valid channel name and module are required")
    else:
      var kept: seq[HostChannelRule]
      for ex in st.cfg.hostChannels:
        if ex.instance.isNone and ex.name == q.channelName and ex.module == q.module:
          continue
        kept.add(ex)
      st.cfg.hostChannels = kept
      q.reply.answer(Reply())
  of rqSetResourceFolder:
    # [G1133; C2-C3, C2-C5] Module-wide read-only resource folder for future
    # sandboxed starts; instance-specific config entries stay untouched.
    let modOk = checkModuleName(q.module, system = false)
    if st.shuttingDown:
      q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    elif modOk.isErr:
      q.reply.answerError(ecInvalidParams, modOk.error)
    elif q.module == LoaderModuleName:
      q.reply.answerError(ecInvalidParams, "the Module Loader has no resource folder")
    elif q.resourceFolder.isNone:
      st.cfg.resourceFolders.byModule.del(q.module)
      q.reply.answer(Reply())
    else:
      let p = q.resourceFolder.get
      var protectedDirs = @[st.cfg.workDir, st.cfg.endpointDir]
      if st.cfg.storeDir.isSome:
        protectedDirs.add(st.cfg.storeDir.get)
      let stateRootPath = st.cfg.stateRoot.get("")
      var pmStateDir = ""
      if st.cfg.packageManager.isSome and stateRootPath.len > 0:
        let pmInst = st.instances.getOrDefault(st.cfg.packageManager.get)
        if not pmInst.isNil and pmInst.record.stateAssignment.isSome:
          pmStateDir = stateRootPath / pmInst.record.stateAssignment.get
      let vr = validateResourceFolder(
        p, protectedDirs, stateRoot = stateRootPath, allowedPmStateDir = pmStateDir
      )
      if vr.isErr:
        q.reply.answerError(ecInvalidParams, vr.error)
      else:
        st.cfg.resourceFolders.byModule[q.module] = vr.get
        q.reply.answer(Reply())
  of rqUpdateHostGroup:
    # [AMEND RUNTIME §5.3, §10.2; D32; Rules 6, 8, 9, 10] Validates and upserts
    # a host-group definition, invalidates cached execution decisions for the
    # group, and triggers an enforcement stop (`authority-revoked`, intent kept)
    # on any live/starting member no longer admitted by the updated definition.
    when not (defined(posix) or defined(windows)):
      q.reply.answerError(
        ecInvalidParams, "host_groups is only supported on POSIX and Windows hosts"
      )
    else:
      if st.shuttingDown:
        q.reply.answerError(ecNotReady, "the Runtime is shutting down")
      elif st.shared.hosts == nil:
        q.reply.answerError(ecInvalidParams, "host_groups requires module_host")
      else:
        var progNames = initHashSet[string]()
        for p in st.cfg.hostPrograms:
          progNames.incl(p.name)
        let forbidden = st.forbiddenGroupModules()
        var def = q.hostGroupDef
        let vr = validateHostGroupDef(def, st.profile, true, progNames, forbidden)
        if vr.isErr:
          q.reply.answerError(ecInvalidParams, vr.error)
        else:
          def = vr.get
          let snap = st.groupRegistry.snapshot()
          var allDefs: seq[HostGroupDef]
          for g in snap.groups:
            if g.name != def.name:
              allDefs.add(g)
          allDefs.add(def)
          let ur = checkCrossGroupUniqueness(allDefs)
          if ur.isErr:
            q.reply.answerError(ecInvalidParams, ur.error)
          else:
            let revRes = st.groupRegistry.upsertGroup(def)
            if revRes.isErr:
              q.reply.answerError(ecInvalidParams, revRes.error)
            else:
              st.cache.dropHostGroup(def.name)
              inc st.invalidations
              var toStop: seq[Inst]
              for x in st.instances.values:
                let inGrp =
                  (x.activeHostGroup.isSome and x.activeHostGroup.get == def.name) or
                  (x.lastHostGroup.isSome and x.lastHostGroup.get == def.name)
                if inGrp:
                  let stillAdmitted = def.admitsMember(
                    x.record.module,
                    x.packagePin.isSome,
                    signerKeyOf(x),
                    @(x.record.artifact.hash),
                  )
                  if not stillAdmitted:
                    if x.lastHostGroup.isSome and x.lastHostGroup.get == def.name:
                      x.lastHostGroup = Opt.none(string)
                    if x.activeHostGroup.isSome and x.activeHostGroup.get == def.name and
                        x.state in {msLoaded, msReady}:
                      toStop.add(x)
              for x in toStop:
                st.stopForAuthority(x, fkAuthorityRevoked)
              q.reply.answer(Reply(groupRev: revRes.get))
  of rqRemoveHostGroup:
    # [AMEND RUNTIME §5.3, §10.2; D32; Rule 8] Removes a host-group definition,
    # invalidates cached decisions, and stops every live/starting member with
    # `authority-revoked` (intent and origin kept).
    if st.shuttingDown:
      q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    elif q.hostGroupName.len == 0 or q.hostGroupName.len > MaxHostGroupNameBytes:
      q.reply.answerError(ecInvalidParams, "invalid host group name")
    else:
      let revRes = st.groupRegistry.removeGroup(q.hostGroupName)
      if revRes.isErr:
        q.reply.answerError(ecInvalidParams, revRes.error)
      else:
        st.cache.dropHostGroup(q.hostGroupName)
        inc st.invalidations
        var toStop: seq[Inst]
        for x in st.instances.values:
          if x.lastHostGroup.isSome and x.lastHostGroup.get == q.hostGroupName:
            x.lastHostGroup = Opt.none(string)
          if x.activeHostGroup.isSome and x.activeHostGroup.get == q.hostGroupName and
              x.state in {msLoaded, msReady}:
            toStop.add(x)
        for x in toStop:
          st.stopForAuthority(x, fkAuthorityRevoked)
        q.reply.answer(Reply(groupRev: revRes.get))
  of rqHostGroupStatus:
    # [IMPL-DECISION G1248; D2-C4] Authoritative host-group live status &
    # per-instance `managedInstances` for trusted in-process hosts.
    if q.hostGroupName.len == 0 or q.hostGroupName.len > MaxHostGroupNameBytes:
      q.reply.answerError(ecInvalidParams, "invalid host group name")
    elif st.groupRegistry.isNil:
      q.reply.answerError(ecInvalidParams, "unknown host group: " & q.hostGroupName)
    else:
      let snap = st.groupRegistry.snapshot()
      let defOpt = snap.findGroup(q.hostGroupName)
      let liveG = st.liveGroupFor(q.hostGroupName)
      var status = HostGroupLiveStatus(name: q.hostGroupName)
      if defOpt.isSome:
        status.definitionRevision = defOpt.get.revision
      if liveG != nil:
        status.hostAlive = true
        status.hostGeneration = groupGeneration(liveG)
        status.hostPid = int(groupPid(liveG))
        let gKey = cast[uint](liveG)
        if gKey in st.liveGroupCreationDefs:
          let standing = st.liveGroupCreationDefs.getOrDefault(gKey)
          status.standingRevision = standing.revision
          if defOpt.isSome and defOpt.get.revision != standing.revision:
            status.needsNewHost = not standing.sameHost(defOpt.get)
            for y in st.presentMembers(q.hostGroupName, nil):
              if y.stuck:
                status.needsNewHost = true
      var memberList: seq[HostGroupMemberStatus]
      var managedSet = initHashSet[string]()
      for x in st.instances.values:
        let isActive =
          (x.activeHostGroup.isSome and x.activeHostGroup.get == q.hostGroupName) or (
            x.realization != nil and x.realization.hostGroup.isSome and
            x.realization.hostGroup.get == q.hostGroupName
          )
        if isActive:
          memberList.add(
            HostGroupMemberStatus(
              instance: x.id,
              module: x.record.module,
              state: x.state,
              realizationLive: x.realization != nil,
              pendingForce: x.realization != nil and x.realization.pendingForceRelease,
            )
          )
          managedSet.incl(x.id)
        elif x.lastHostGroup.isSome and x.lastHostGroup.get == q.hostGroupName:
          managedSet.incl(x.id)
        elif x.lastHostGroup.isNone and x.activeHostGroup.isNone and x.groupHosted:
          # [D2-C4] After a daemon restart before `x` has run in this epoch:
          # disambiguate persisted group-hosted instances from solo-fallback ones.
          let targetOpt = st.resolveTargetGroup(x)
          if targetOpt.isSome and targetOpt.get.name == q.hostGroupName:
            managedSet.incl(x.id)
      if defOpt.isNone and not status.hostAlive and memberList.len == 0 and
          managedSet.len == 0:
        q.reply.answerError(ecInvalidParams, "unknown host group: " & q.hostGroupName)
      else:
        memberList.sort(
          proc(a, b: HostGroupMemberStatus): int =
            cmp(a.instance, b.instance)
        )
        var managedList: seq[string]
        for id in managedSet:
          managedList.add(id)
        managedList.sort()
        status.members = memberList
        status.managedInstances = managedList
        q.reply.answer(Reply(groupStatus: status))
  of rqWithdrawRequest:
    st.withdrawRequest(q)
  of rqForceStopHostGroup:
    # [IMPL-DECISION G1248; D2-C2] Operator-requested force stop of a host group:
    # mark every live/starting member `inStopped` (`keepIntent = false`), clear
    # peer-fault flags, ensure Loader release is active, and terminate the shared
    # GroupHost with `operatorGroupStop = true` so every member ends cleanly in
    # `msUnloaded` (never `msError`). Caller awaits confirmed OS reap off-thread.
    if q.hostGroupName.len == 0 or q.hostGroupName.len > MaxHostGroupNameBytes:
      q.reply.answerError(ecInvalidParams, "invalid host group name")
    elif st.shuttingDown:
      q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    else:
      let liveG = st.liveGroupFor(q.hostGroupName)
      var affected: seq[Inst]
      for x in st.instances.values:
        let inLiveG =
          (
            liveG != nil and x.realization != nil and
            x.realization.groupHost == cast[pointer](liveG)
          ) or (x.activeHostGroup.isSome and x.activeHostGroup.get == q.hostGroupName) or
          (
            x.realization != nil and x.realization.hostGroup.isSome and
            x.realization.hostGroup.get == q.hostGroupName
          )
        if inLiveG:
          affected.add(x)
      for x in affected:
        x.forcedForPeer = false
        x.enforced = Opt.none(Failure)
        st.stopInstance(x, nil, keepIntent = false)
        if x.state == msStopping and x.realization != nil and x.teardown == 0:
          st.releaseRealization(x, force = true)
      if liveG != nil:
        retainGroup(liveG)
        terminateGroup(
          liveG,
          "operator force-stopped host group " & q.hostGroupName,
          offender = nil,
          byRuntime = true,
          operatorGroupStop = true,
        )
        q.reply.answer(Reply(groupStopped: true, groupHostPtr: cast[pointer](liveG)))
      else:
        q.reply.answer(Reply(groupStopped: false))
  of rqSetHostGroupHook:
    # [IMPL-DECISION G1248] Sets or clears the in-process host-group lifecycle hook.
    st.hostGroupEventHook = q.hostGroupEventHook
    st.hostGroupEventData = q.hostGroupEventData
    q.reply.answer(Reply())
  of rqInstanceHandoff:
    let x = st.instances.getOrDefault(q.instance)
    if x.isNil:
      q.reply.answerError(ecNotReady, "unknown module instance")
    elif x.packagePin.isNone:
      q.reply.answerError(ecInvalidParams, "instance is not package-backed")
    else:
      let pin = x.packagePin.get
      var info = InstanceHandoffInfo(
        instance: x.id,
        module: x.record.module,
        providerId: x.providerId,
        package: pin.package,
        version: pin.version,
        placement: x.record.placement,
      )
      if x.packageSelection.isSome:
        let sel = x.packageSelection.get
        info.resolved = true
        info.manifestCommitment = sel.manifestCommitment
        info.signerProfile = sel.signerProfile
        info.signerPublicKey = sel.signerPublicKey
        info.primaryContract = x.record.primaryContract
        info.implements = x.record.implements
        info.extends = x.record.extends
        info.requestedPermissions = x.record.requestedPermissions
      q.reply.answer(Reply(handoff: Opt.some(info)))
  of rqUpgradeInstance:
    st.upgradeInstance(q)
  of rqReplacementOf:
    # [G1505] `st.xfers` has live targets only.
    var found = ""
    for id, rec in st.xfers:
      if rec.source == q.instance and rec.mode == tmMove:
        found = id
    q.reply.answer(Reply(replacement: found))
  of rqRetiredStates:
    q.reply.answer(Reply(states: st.retiredStates(q.module)))
  of rqInstanceFacts:
    let x = st.instances.getOrDefault(q.instance)
    if x.isNil:
      q.reply.answerError(ecInvalidParams, "unknown module instance")
    else:
      q.reply.answer(Reply(facts: @[x.instanceFacts]))
  of rqReplaceProtected:
    # [G965] Replace an instance's protected realization input strictly
    # while it is unloaded with no active transition or stop in flight.
    if st.shuttingDown:
      q.reply.answerError(ecNotReady, "the Runtime is shutting down")
    elif q.payload.len == 0 or q.payload.len > MaxProtectedInputBytes:
      q.reply.answerError(
        ecInvalidParams,
        "the protected input has 1 to " & $MaxProtectedInputBytes & " bytes",
      )
    else:
      let x = st.instances.getOrDefault(q.instance)
      if x.isNil:
        q.reply.answerError(ecNotReady, "unknown module instance")
      elif x.record.stateAssignment.isNone:
        q.reply.answerError(
          ecInvalidParams, "the module instance has no state_assignment"
        )
      elif x.state != msUnloaded or x.attempt != nil or x.teardown != 0 or
          x.realization != nil or x.inflight > 0 or x.stopWaiters.len > 0 or
          x.pendingExec != nil or x.reconciling or x.pending or x.prevHost:
        q.reply.answerError(
          ecNotReady,
          "protected input can only be replaced while the module instance is unloaded",
        )
      else:
        let rep = st.side.replaceProtected(x.id, q.payload)
        if rep.isErr:
          q.reply.answerError(ecNotReady, rep.error)
        else:
          q.reply.answer(Reply())
  of rqCreate:
    st.create(q)
  of rqStart:
    st.start(q)
  of rqRecover:
    st.recover(q)
  of rqStop:
    st.stop(q)
  of rqReportFailure:
    st.reportFailure(q)
  of rqView:
    let x = st.instances.getOrDefault(q.instance)
    if x.isNil:
      q.reply.answerError(ecInvalidParams, "unknown module instance")
    else:
      q.reply.answer(Reply(view: x.exposed))
  of rqRefusal:
    st.refusal(q)
  of rqStopForAuthority:
    let x = st.instances.getOrDefault(q.instance)
    if x.isNil:
      q.reply.answerError(ecInvalidParams, "unknown module instance")
    elif q.ending notin AuthorityEndings:
      q.reply.answerError(ecInvalidParams, "not an authority classification")
    else:
      st.stopForAuthority(x, q.ending)
      st.writeShared() # [G1431] the answer shows what it did
      q.reply.answer(Reply(view: x.exposed))
  of rqList:
    var r = Reply()
    for x in st.instances.values:
      r.views.add(x.exposed)
    q.reply.answer(r)
  of rqAnswers:
    q.reply.answer(Reply(answers: st.authorizer.answers))
  of rqChanges:
    q.reply.answer(Reply(changes: st.changes))
  of rqShutdown:
    # [SPEC RUNTIME §10.2] One engine-owned sequence; admission closes first.
    if st.shutdownDone:
      q.reply.answer(Reply(error: st.shutdownResult))
      return
    st.shutdownWaiters.add(q.reply)
    st.beginShutdown()
  of rqRequestShutdown:
    # [SPEC RUNTIME §13.2] Accepted here; the sequence continues on the
    # Runtime thread, whoever waits (RUN-0726). A repeat joins it (RUN-0727).
    q.reply.answer(Reply())
    if not st.shuttingDown:
      st.beginShutdown()
  of rqAwaitShutdown:
    # [SPEC RUNTIME §13.2] Never initiates shutdown (RUN-0728).
    if st.shutdownDone:
      q.reply.answer(Reply(error: st.shutdownResult))
    else:
      st.shutdownWaiters.add(q.reply)
  of rqBootstrap:
    st.bootstrap(q)
  of rqTerminate:
    # `close`: only after shutdown, and only while no worker or call worker is
    # inside module code that may still report here. A refusal leaves the
    # Runtime thread running, so `close` can be tried again.
    if not st.shutdownDone:
      q.reply.answerError(ecNotReady, "the Runtime has not shut down")
      return
    if st.busy + st.callBusy + st.evalBusy + st.renewBusy + st.rcBusy > 0:
      q.reply.answerError(ecNotReady, "module code is still running")
      return
    if st.ldr.termination.len > 0:
      # [SPEC RUNTIME l.3704, l.3946 (RUN-1072); IMPL-DECISION G249] Module
      # code of the orphaned realizations may still reach what `close` frees.
      q.reply.answerError(
        ecNotReady, "the Module Loader failed: the host process must end"
      )
      return
    if st.ldr.inst != nil and st.ldr.inst.realization != nil:
      # [SPEC RUNTIME l.3946; plan §2.10 (R3)] The Loader is released only
      # once it owns no realization: until then its code may still run.
      q.reply.answerError(ecNotReady, "module code is still running")
      return
    st.done = true
    q.reply.answer(Reply())
  of rqRcPrecheck:
    st.rcPrecheck(q)
  of rqRc:
    st.rc(q)
  of rqConfigCommit:
    st.configCommit(q)
  of rqRemoteCommit:
    st.remoteCommit(q)
  of rqRemoteHello:
    st.remoteHello(q)
  of rqRemoteClosed:
    st.remoteClosed(q)
  of rqRemoteRouteHello:
    st.remoteRouteHello(q)
  of rqRemoteRouteRenew:
    st.remoteRouteRenew(q)
  of rqOpenAdmissionHello:
    st.openAdmissionHello(q)
  of rqOpenRoutePrep:
    st.openRoutePrep(q)
  of rqOpenRouteAdmit:
    st.openRouteAdmit(q)
  of rqSetOpenAdmissionEnabled:
    st.setOpenAdmissionEnabled(q)
  of rqOpenAdmissionEnabled:
    q.reply.answer(Reply(ready: not st.openAdmissionDisabled))
  of rqAttachRemoteSrc:
    # [IMPL-DECISION G799] On this thread, which reads both, also when a shutdown
    # is requested while `start` is still at work. A stop before this has nobody to
    # tell: the source side knows only the attempts that used it, nothing can use it
    # before this, and besides the Module Loader no instance has had an attempt.
    when defined(lcnTestHooks):
      for x in st.instances.values:
        doAssert x.tokens.len == 0 or st.isLoader(x),
          "[G799] " & x.id & " had an execution attempt before the source side came"
    if st.shuttingDown:
      shuttingDownReply(q)
    else:
      st.shared.remoteSrcHooks = q.remoteSrcHooks[]
      st.shared.remoteSrc = q.remoteSrc
      q.reply.answer(Reply())
  of rqUpdateRemoteEnrolled:
    st.updateRemoteEnrolled(q)
  of rqAuthorizeRemoteTrust:
    st.authorizeRemoteTrust(q)
  of rqInvalidatePackageTrust:
    st.invalidatePackageTrust(q)
  of rqAddFacade:
    st.addFacade(q)
  of rqRemoveFacade:
    st.removeFacade(q)
  of rqSetRouting:
    st.setRouting(q)
  of rqSetOrdering:
    st.setOrdering(q)
  of rqSetStopDeadline:
    st.setStopDeadline(q)
  of rqRegisterDeclaration:
    st.registerDeclaration(q)
  of rqUpdateProvisionedConfig:
    st.updateProvisionedConfig(q)
  of rqConnectRemoteAuth:
    st.connectRemoteAuth(q)
  of rqEnterSrcRoute:
    st.enterSrcRoute(q)
  of rqMaterializeRemote:
    st.materializeRemote(q)
  of rqUpdateSrcRoute:
    st.updateSrcRoute(q)
  of rqCloseRemoteRoute:
    st.closeRemoteRoute(q)
  of rqMaterialize:
    st.materialize(q)
  of rqLinkCall:
    raiseAssert "a link call is handled before its decisions (`handle(Msg)`)"
  of rqAdmit:
    st.admit(q)
  of rqSysAdmit:
    st.sysAdmit(q)
  of rqObserveEnd:
    st.observeEnd(q)
  of rqSubEndAdmit:
    st.subEndAdmit(q)
  of rqReleaseHandle:
    st.releaseHandle(q)
  of rqHostedResult:
    st.hostedResult(q)
  of rqHostedConnectPath:
    st.hostedConnectPath(q)
  of rqHostedAdmit:
    st.hostedAdmit(q)
  of rqHostedClosed:
    st.hostedClosedReport(q)
  of rqHostedReleased:
    st.hostedReleased(q)
  of rqIdentity:
    q.reply.answer(Reply(id: st.runtimeId))
  of rqCleanup:
    let x = st.instances.getOrDefault(q.instance)
    q.reply.answer(
      Reply(
        pending:
          not x.isNil and x.state in {msUnloaded, msStopping, msError} and (
            x.attempt != nil or x.teardown != 0 or x.realization != nil or x.prevHost
              # [G275]
          )
      )
    )
  of rqSubscribe:
    st.subscribe(q)
  of rqUnsubscribe:
    st.unsubscribe(q)
  of rqCandidates:
    st.candidates(q)
  of rqScoped:
    st.scoped(q)
  of rqDeliver:
    st.deliver(q)
  of rqQueueBound:
    st.queueBound(q)
  of rqRcSubscribe:
    st.subscribeRc(q)
  of rqRcUnsubscribe:
    st.unsubscribeRc(q)
  of rqRcDeliver:
    st.deliverRc(q)
  of rqFacadeLifecycleCommit:
    st.facadeLifecycleCommit(q)
  of rqFacadeActivate:
    st.facadeActivate(q)
  of rqRemoteRcSubscribe:
    st.remoteRcSubscribe(q)
  of rqRemoteRcUnsubscribe:
    st.remoteRcUnsubscribe(q)
  of rqFacadeRefreshCommit:
    st.facadeRefreshCommit(q)
  of rqFacadeEstablishRetain:
    st.facadeEstablishRetain(q)
  of rqDiagnostics:
    # [I95 amended 2026-11-16] Those after the cursor, and how many after it
    # the ring dropped.
    var r = Reply()
    st.endOpenInterval()
    if q.cursor < st.diagnosed:
      # Both kinds, in the order they were recorded.
      for d in st.diagnostics:
        if d.serial > q.cursor:
          r.diagnostics.add(d)
      for d in st.openDiagnostics:
        if d.serial > q.cursor:
          r.diagnostics.add(d)
      r.diagnostics.sort(
        proc(a, b: Diagnostic): int =
          cmp(a.serial, b.serial)
      )
      r.overwritten = st.diagnosed - q.cursor - uint64(r.diagnostics.len)
    q.reply.answer(r)
  of rqAuthorityNotice:
    st.notice(q)
  of rqAuthorityState:
    q.reply.answer(Reply(bound: st.caInst != nil, generation: st.gen))
  of rqRoutes:
    st.expireRoutes()
    var r = Reply()
    for x in st.routes.values:
      if not x.dropped:
        r.routes.add(x.record(st.runtimeId))
    q.reply.answer(r)

proc teardownDone(st: State, x: Inst) =
  ## [SPEC RUNTIME §10.2 step 4; AMEND RUNTIME §10.2; C3-C5] The realization is
  ## gone, absence established.
  let hg =
    if x.realization != nil:
      x.realization.hostGroup
    else:
      Opt.none(string)
  x.teardown = 0
  x.realization = nil
  x.activeHostGroup = Opt.none(string)
  x.activeGroupDefRev = 0
  x.forcedForPeer = false
  if st.pruneGroupHosts(x):
    st.locksPruned()
  if st.isLoader(x):
    st.unwire() # after the Loader's `_MODULE_destroy` returned
  st.endServices(x.services, x.id, reportLeaked = true)
  freeAttemptServices(x.services)
  x.services = nil
  let a = x.attempt
  if a != nil and a.phase == apCleanup:
    st.finishAttempt(a)
  elif x.state == msStopping:
    # [SPEC RUNTIME l.576] The stop completes, past its deadline or not.
    st.completeStop(x)
    st.releaseWaiters(x)
  else:
    # [I93; R11] An `error` realization's release completed: its pending
    # settings may settle.
    st.releaseWaiters(x)
  if hg.isSome:
    st.retryPendingForceReleases(hg.get)

proc destroyed(st: State, job: int) =
  if job in st.teardowns:
    var x: Inst
    discard st.teardowns.pop(job, x)
    discard st.realizer.finishRelease(x.id)
    st.teardownDone(x)
  elif job in st.attempts:
    var a: Attempt
    discard st.attempts.pop(job, a)
    st.finishAttempt(a, reportLeaked = true)

proc cleanupFailed(st: State, x: Inst, reason: string) =
  ## [SPEC RUNTIME l.573-578, §10.2 step 6] Absence could not be established:
  ## the realization stays `current` and is never used or released again;
  ## start and recovery are NOT_READY.
  x.teardown = 0
  if x.realization != nil:
    x.realization.unresolved = true
  x.state = msError
  x.failure = Opt.some(Failure(kind: fkCleanupFailed, reason: reason))
  x.enforced = Opt.none(Failure)
  st.commit(x)
  st.releaseWaiters(x) # [I93; R11] its pending settings fail (G285)
  let a = x.attempt
  if a != nil and a.phase == apCleanup:
    st.finishAttempt(a)

proc releasedThroughLoader(st: State, x: Inst, reply: LoaderReply, force = false) =
  ## [SPEC LOADER §9; AMEND RUNTIME §10.2; C3-C5; plan §2.6] `release` returned.
  ## `succeeded` is absence; for a forced host-group release (`force = true`),
  ## `lrFailedRecord` means the Loader recorded the member as pending force
  ## release until peers release (retain realization and retry when a peer
  ## finishes); any other failed record is a cleanup failure.
  case reply.kind
  of lrSucceeded:
    st.teardownDone(x)
  of lrFailedRecord:
    if force and x.realization != nil and x.realization.hostGroup.isSome:
      x.teardown = 0
      x.realization.failed = true
      x.realization.pendingForceRelease = true
      st.diagnose(
        "forced release of " & x.id & " in host group " & x.realization.hostGroup.get &
          " is pending peer releases"
      )
      return
    st.cleanupFailed(x, "the Module Loader could not establish absence")
  of lrFailed, lrError, lrInvalid, lrActive, lrCapabilities, lrNone:
    if reply.kind == lrFailed:
      st.diagnose(
        "the release call for " & x.id & " failed with " & $reply.invocation.code
      )
    else:
      st.loaderInvalid(
        if reply.kind == lrInvalid:
          reply.reason
        else:
          "release answered " & $reply.kind
      )
    let r = x.realization
    st.resolve(LoaderCall(kind: lcStatus, inst: x, realization: r.id))

# Module Host ends (Tier 4b step 4b-3; DECISIONS G268-G270) -------------------------

proc hostFailed(st: State, x: Inst, f: Failure) =
  ## [G268, G270] `x`'s Module Host ended by itself while its realization was
  ## live: `error` with `host-terminated` (a later cause replaces an earlier
  ## one, RUNTIME l.3611), its routes failed and its callers released in the
  ## same step (`commit`; RUN-0812, RUN-0813), a live configuration
  ## application in flight answered MODULE_ERROR (K9, owner batch C 12), and
  ## the Loader's failed record released (LOADER l.496-498; RUNTIME l.632).
  ## Intent is kept and nothing restarts the host (LOADER l.105).
  let run = x.apply
  if run != nil:
    # The Loader's answer to the application finds nothing to complete.
    x.apply = nil
    st.applies.del(run.job)
    drop(run.input)
    if not run.expired:
      x.config.adopt(x.config.withoutAttempt)
      run.reply.answerError(
        ecModule, "the configuration application failed: the Module Host ended"
      )
  let failedGrp = x.activeHostGroup
  var failedGen = 0'u64
  if x.realization != nil and x.realization.groupHost != nil:
    failedGen = groupGeneration(cast[GroupHost](x.realization.groupHost))
  if x.realization != nil:
    x.realization.failed = true
  x.state = msError
  x.failure = Opt.some(f)
  x.enforced = Opt.none(Failure)
  x.exec = Opt.none(ExecAuth)
  inc x.execSerial
  if failedGrp.isSome and st.hostGroupEventHook != nil:
    st.hostGroupEventHook(
      st.hostGroupEventData, hgeMemberFailed, failedGrp.get, failedGen, true
    )
  x.provider = false
  st.commit(x)
  st.releaseRealization(x)
  st.releaseWaiters(x)

proc servedClosed(st: State, conn: ConnId) {.gcsafe.}

proc hostGone(st: State, x: Inst) =
  ## [SPEC RUNTIME l.3683-3684, l.576, l.3606; plan §2.9; P5 Q5, Q6] The
  ## confirmed end of the Module Host of a realization whose cleanup was
  ## ordered before, and which nothing will release (its Loader was lost, or
  ## its cleanup failed or went unanswered): absent now. An `error` instance
  ## stays `error` (l.573); a `stopping` one completes its stop (l.576).
  ## P5c's `loaderLost` calls it for a host already gone.
  let hg =
    if x.realization != nil:
      x.realization.hostGroup
    else:
      Opt.none(string)
  x.realization = nil
  x.teardown = 0
  x.activeHostGroup = Opt.none(string)
  x.activeGroupDefRev = 0
  x.forcedForPeer = false
  if st.pruneGroupHosts(x):
    st.locksPruned()
  st.endServices(x.services, x.id)
  freeAttemptServices(x.services)
  x.services = nil
  if x.state == msStopping and x.attempt.isNil:
    st.completeStop(x)
  st.releaseWaiters(x)
  let l = st.ldr.inst
  if st.ldr.lost and l != nil and not st.loaderOwns():
    st.releaseRealization(l)
  if hg.isSome:
    st.retryPendingForceReleases(hg.get)

proc hostEnded(st: State, h: Host, e: HostEndNote) =
  ## [R27; plan §2.9; G268] Every end of a Module Host reaches the Runtime
  ## thread here, before the Loader reports anything that follows from it
  ## (`hostsup.confirm`), and goes on through the existing paths. Which
  ## classification it gets [R7]:
  ## - after a terminal lane-0 message (`init_failed`, `fatal`, `released`)
  ##   the Loader's answer decides (c);
  ## - an end the Runtime caused (a deadline, its Loader's loss) keeps the
  ##   classification already recorded (d);
  ## - any other end is `host-terminated`, its reason the carrier's failure
  ##   when that came first (e; S4b3-1);
  ## - while a release is outstanding, the end belongs to that release, which
  ##   then succeeds (LOADER l.571, l.587).
  ##
  ## [RUN-0228; G273] Its sessions ended with it, and the endpoint it served
  ## stops serving: it is removed once they are closed (RUNTIME l.1088).
  ##
  ## [P5 §0.4 item 2; IMPL-DECISION G360] The end is recorded on the host at
  ## every end: a Loader that fails later resolves the instance at once
  ## (`loaderLost`), and the lost branch below stays idempotent when that
  ## came first, since the instance no longer uses the host.
  h.noteEnd()
  let ep = hostedEndpoint(h.index)
  let sep = hostedSystemEndpoint(h.index) # [G492] its system-service endpoint, if any
  var conns: seq[ConnId]
  for conn, s in st.sv.sessions:
    if s.endpoint == ep or s.endpoint == sep:
      conns.add(conn)
  for conn in conns:
    st.servedClosed(conn)
  st.sv.stopServing(ep)
  st.sv.stopServing(sep)
  var x: Inst = nil
  for y in st.instances.values:
    if y.hostOf == h:
      x = y
      break
  if e.orderly and not e.byRuntime and not e.clean:
    # [IMPL-DECISION G567] An orderly end with a nonzero status is a log line
    # only: the Loader's answer still decides (R7 (c)), and a completed stop
    # stays completed (RUNTIME l.576). An end the Runtime caused has its own
    # line. Under the sanitizers a leak report at exit makes it expected.
    st.diagnose(
      (if x.isNil: "a Module Host" else: "the Module Host of " & x.id) &
        " ended after its last message with " & e.how
    )
  if e.groupGen > 0 and not e.memberAlone and e.groupGen notin st.notifiedGroupEnds:
    # [IMPL-DECISION G1248] Deliver `hgeHostEnded` at most once per GroupHost
    # generation on the Runtime thread (`unexpected == true` unless orderly or
    # operator `runtimeForceStopHostGroup`).
    st.notifiedGroupEnds.incl(e.groupGen)
    if st.hostGroupEventHook != nil:
      let groupUnexpected = not e.orderly and not e.operatorStopped
      st.hostGroupEventHook(
        st.hostGroupEventData, hgeHostEnded, e.groupName, e.groupGen, groupUnexpected
      )
  if x.isNil:
    var prunedAny = false
    for y in st.instances.values:
      if st.pruneGroupHosts(y):
        prunedAny = true
    if prunedAny:
      st.locksPruned()
    return # nothing uses the host any more
  block:
    var prunedAny = false
    for y in st.instances.values:
      if st.pruneGroupHosts(y):
        prunedAny = true
    if prunedAny:
      st.locksPruned()
  let a = x.attempt
  if e.memberAlone:
    # [AMEND RUNTIME §9.3.19, §10.2; Rule 5] This member's carrier ended while
    # its shared Module Host continued running: classify as `other` (NOT
    # `host-terminated`) and stop only this member; peers continue running.
    let fAlone = Failure(
      kind: fkOther,
      reason: (
        if e.lost.len > 0: e.lost
        else: "member carrier lost while shared Module Host continued"
      ),
    )
    if e.orderly and a != nil and a.phase == apRealize:
      # [IMPL-DECISION G1436; R7 (c)] It said why before it ended, as with
      # `hello_refused`: the Loader's `realize` fails with that, as for a host of its own.
      return
    st.diagnose("the member carrier of " & x.id & " ended alone: " & fAlone.reason)
    if a != nil and a.phase == apRealize:
      st.failAttempt(a, fAlone)
      return
    if a != nil and a.phase == apReadyPending:
      st.failAttempt(a, fAlone)
      st.abandon(a)
      return
    if x.state in {msLoaded, msReady}:
      x.enforced = Opt.some(fAlone)
      st.stopInstance(x, nil, keepIntent = true, enforcement = true)
    return
  let hung = e.endedBecauseOfPeer and a != nil and a.phase == apRealize and a.initEnded
    ## [G1436] Its own time was over too, as `endHungInit` has said.
  let peerEnded = not hung and (e.endedBecauseOfPeer or x.forcedForPeer)
  let unexpected = not hung and (peerEnded or (not e.orderly and not e.byRuntime))
  let f = Failure(
    kind: fkHostTerminated,
    reason: (
      if e.lost.len > 0: e.lost
      elif peerEnded: "the shared Module Host ended because of another member"
      else: "the Module Host ended unexpectedly"
    ),
  )
  if e.lost.len > 0 and not hung:
    st.diagnose("the Module Host of " & x.id & " ended: " & e.lost & " (" & e.how & ")")
  elif unexpected:
    st.diagnose("the Module Host of " & x.id & " ended unexpectedly (" & e.how & ")")
  if x.realization != nil and (x.realization.lost or x.realization.unresolved):
    st.hostGone(x)
    return
  if a != nil and a.phase == apRealize:
    # The Loader's `realize` answers once the end is confirmed; an attempt
    # already failed, expired or stopped keeps its outcome.
    if unexpected:
      st.failAttempt(a, f)
    return
  if peerEnded and x.realization != nil:
    # [AMEND RUNTIME §9.3.19; C3-C4] Bystander whose shared Module Host Runtime
    # ended because of another member classifies as `host-terminated` and keeps
    # its execution intent and origin even if release was already in flight.
    st.hostFailed(x, f)
    return
  if not unexpected or x.teardown != 0:
    return
  if a != nil and a.phase == apReadyPending:
    st.failAttempt(a, f)
    st.abandon(a)
    return
  if x.realization != nil:
    st.hostFailed(x, f)

proc lockAsked(st: State, h: Host) =
  ## [AMEND RUNTIME §9.3; IMPL-DECISION G1525] The start of `h`'s member joined another
  ## Module Host than the one whose lock its own start stored, and waits before the
  ## member's initialization. "Stored" leaves only after a write that has the name. The
  ## first name stays: a host that had it may have run the member before, and
  ## `unconfirmed` takes it out once its file is free.
  var x: Inst
  for y in st.instances.values:
    if y.attempt != nil and hostIn(y.attempt.services) == h:
      x = y
      break
  if x.isNil or x.attempt.cancelled or x.attempt.expired or x.attempt.failed:
    h.answerLock(stored = false)
    return
  let name = groupLockName(h.hostGroup)
  if name.len == 0:
    # Its host ended meanwhile: `init` fails, and the start with it.
    h.answerLock(stored = true)
    return
  let isNew = name notin x.groupLocks
  if isNew or st.storeFailed:
    if isNew:
      x.groupLocks.add(name)
    let w = st.persist()
    if w.isErr:
      # As when the first name is not stored, and not as at the end of a start, where the
      # module runs already: nothing of it is loaded, so the start fails.
      if isNew:
        x.groupLocks.setLen(x.groupLocks.high)
      st.storeFailure(w.error)
      h.answerLock(stored = false)
      return
    st.written(nil)
  h.answerLock(stored = true)

proc overtaken(a: Attempt, phase: Opt[FailedPhase]): bool =
  ## [AMEND RUNTIME §5.3; G1477] The Loader refused `a` because its group's definition
  ## changed after the start was accepted. Only the Loader knows: a module may also fail by
  ## itself while the definition changes.
  phase == Opt.some(fpGroupMoved) and a.hostGroup.isSome and not a.cancelled and
    not a.expired and not a.failed and a.inst.state == msLoaded and
    a.decidedAgain + 1 < MaxPasses

proc startAgain(st: State, a: Attempt, waiters: sink seq[Waiter]) =
  ## [G1477] The ended attempt `a` is followed by another one, decided from the top, for
  ## its `waiters`: they get the answer of that one. [SPEC RUNTIME §3.4] `x` is in
  ## `error` in between, as after any attempt that failed, and nothing is left to clean.
  let x = a.inst
  let pe = PendingExec(waiters: waiters, decidedAgain: a.decidedAgain + 1)
  st.finishAttempt(a)
  if x.state != msError or x.attempt != nil or x.pendingExec != nil or
      x.intent != inRequested:
    pe.answerExec(ecNotReady, "the module instance can no longer start")
    return
  st.diagnose(
    "host group " & a.hostGroup.get & " changed while " & x.id &
      " was starting: its start is decided again"
  )
  if x.packagePin.isSome:
    st.startWithHandoff(x, pe)
  else:
    st.decideExec(x, pe)

proc realized(st: State, a: Attempt, reply: LoaderReply) =
  ## [SPEC LOADER §6, §7; RUNTIME §3.4; plan §2.6-§2.8] `realize` returned:
  ## the inbound entry is withdrawn with the phase the Loader wrote in it; an
  ## active record takes its outbound handoff and is checked as the
  ## bootstrap mechanism's is (`adoptRealization`).
  let x = a.inst
  let said = st.side.initFailure(x.id)
  let phase = st.side.withdrawInbound(x.id)
  a.ticket = nil
  template invalid(why: string) =
    # [SPEC RUNTIME l.3687; G360] A failed operation of a `ready` Loader, not
    # a Loader failure: as for a failed invocation, `get_status` says whether
    # anything was made. A realization the answer named was not issued, so a
    # status record naming it is taken and released (`resolved`).
    st.loaderInvalid(why)
    st.resolve(LoaderCall(kind: lcStatus, inst: x, attempt: a))
    return

  case reply.kind
  of lrActive:
    let rec = reply.record
    let handoff = st.side.outbound(rec.realization)
    if rec.realization in st.ldr.issued:
      invalid("a realization id was given twice")
    if handoff.isNone:
      invalid("an active realization has no handoff")
    var contracts: ModuleBinding
    if rec.callSurface.isSome:
      contracts = acceptSurface(
        rec.callSurface.get, x.record.module, st.systemBinding(x.id, x.record)
      ).valueOr:
        invalid("the call surface of " & x.id & " is not acceptable: " & error)
    st.ldr.issued.incl(rec.realization)
    let h = handoff.get
    let v = RealizationView(
      mechanism: mLoader,
      id: rec.realization,
      issuer: st.ldr.token,
      provider: rec.callSurface.isSome,
      callSurface: rec.callSurface.get(@[]),
      contracts: contracts,
      declaresEvents: h.declaresEvents,
      dispatch: h.dispatch,
      free: h.free,
      asyncApi: h.asyncApi,
      context: h.context,
      hostGroup: a.hostGroup,
      groupHost: h.groupHost,
    )
    if h.groupHost != nil:
      let g = cast[GroupHost](h.groupHost)
      var alreadyTracked = false
      for fg in x.formerGroupHosts:
        if fg == g:
          alreadyTracked = true
          break
      if not alreadyTracked:
        retainGroup(g)
        x.formerGroupHosts.add(g)
      let gKey = cast[uint](g)
      if gKey notin st.liveGroupCreationDefs or
          a.groupDefSnapshot.revision <
          st.liveGroupCreationDefs.getOrDefault(gKey).revision:
        # [G1477] The oldest that a member stands on: two starts that one host serves
        # may answer in the other order.
        st.liveGroupCreationDefs[gKey] = a.groupDefSnapshot
      let actualLock = groupLockName(g)
      if actualLock.len > 0 and actualLock notin x.groupLocks:
        x.groupLocks.add(actualLock)
        # A write that fails is tried again until one succeeds (I82).
        let w = st.persist()
        if w.isErr:
          st.storeFailure(w.error)
        else:
          st.written(nil)
    if a.request.configuration.isSome:
      let c = a.request.configuration.get
      v.live = c.live
      v.initCommitment = Opt.some(c.commitment)
    st.adoptRealization(a, v)
  of lrError:
    if a.overtaken(phase):
      # [G1477] Taken out first: `failAttempt` answers those that it finds.
      let waiters = move(a.waiters)
      a.waiters = @[]
      # What it was started under is void since the change (RUN-A007): no fault of the
      # module, which a supervisor would count.
      st.failAttempt(
        a,
        Failure(
          kind: fkAuthorityRevoked,
          reason: "its host group's definition changed before it was placed",
        ),
      )
      st.startAgain(a, waiters)
    else:
      st.failAttempt(a, classify(reply.error, phase), said)
      st.finishAttempt(a)
  of lrFailedRecord:
    # [plan §2.5] Defensive: the engine never sends `realize` for an instance
    # whose realization it holds. The record is kept `current` and released.
    let rec = reply.record
    if rec.realization in st.ldr.issued:
      invalid("a realization id was given twice")
    st.ldr.issued.incl(rec.realization)
    x.realization = RealizationView(
      mechanism: mLoader,
      id: rec.realization,
      issuer: st.ldr.token,
      failed: true,
      failure: rec.failure,
    )
    st.failAttempt(
      a,
      classify(
        rec.failure.get(loaderError(lecRealizationFailed, "")), Opt.none(FailedPhase)
      ),
    )
    a.phase = apCleanup
    st.releaseRealization(x)
  of lrFailed:
    # [SPEC LOADER l.630-631; RUNTIME l.3655; plan §2.9] An invocation
    # failure is not a Loader error: `get_status` says whether anything was
    # made. [IMPL-DECISION G1437] CANCELLED is what a stop asked for: nothing failed.
    if not (a.cancelled and reply.invocation.code == ecCancelled):
      st.diagnose(
        "the realize call for " & x.id & " failed with " & $reply.invocation.code
      )
    st.resolve(LoaderCall(kind: lcStatus, inst: x, attempt: a))
  of lrInvalid, lrSucceeded, lrCapabilities, lrNone:
    invalid(
      if reply.kind == lrInvalid:
        reply.reason
      else:
        "realize answered " & $reply.kind
    )

func failureText(f: Failure): string =
  ## A failure as the open's MODULE_ERROR names it: its classification, then
  ## its reason unless internal.
  result = f.classification
  if f.reason.len > 0 and not f.internal:
    result.add(": " & f.reason)

proc loaderCheckExpired(st: State) =
  ## [IMPL-DECISION G61, amended 2026-11-14; SPEC RUNTIME l.628-629] The
  ## Loader's startup deadline passed during its binding checks, which the
  ## deadline covers: the binding is never made, the record is `error` with
  ## `startup-timeout`, and the open fails TIMEOUT (l.3955) once the
  ## realization is released (`answerConfigure`; a call inside it returns
  ## first, l.588).
  let l = st.ldr.inst
  let f = Failure(kind: fkStartupTimeout, reason: "the startup deadline passed")
  l.state = msError
  l.failure = Opt.some(f)
  l.enforced = Opt.none(Failure)
  l.exec = Opt.none(ExecAuth)
  inc l.execSerial
  l.provider = false
  st.commit(l)
  st.releaseWaiters(l)
  # [SPEC RUNTIME l.3955; P5 §0.4 item 4] The Loader is already `ready`, so
  # this is an other failure, whose shared code is TIMEOUT.
  st.cannotStart(f.failureText, code = ecTimeout)

proc answerConfigure(st: State) =
  ## [plan §2.6 step 6] The open is answered once the Loader is bound, or
  ## once it cannot start and nothing it started is left running.
  if st.ldr.configure.isNil:
    return
  if st.ldr.cannotStart.isNone:
    st.ldr.configure.answer(Reply())
    st.ldr.configure = nil
    return
  let l = st.ldr.inst
  if l != nil and (l.attempt != nil or l.teardown != 0 or l.realization != nil):
    if l.realization != nil and l.teardown == 0 and l.attempt.isNil:
      st.releaseRealization(l)
    return
  if st.busy > 0:
    return
  st.ldr.configure.answer(
    Reply(
      error: Opt.some(
        engineError(
          st.ldr.cannotStartCode,
          "the Module Loader cannot start: " & st.ldr.cannotStart.get,
        )
      )
    )
  )
  st.ldr.configure = nil
  st.done = true

proc loaderChecked(st: State, reply: LoaderReply) =
  ## [SPEC RUNTIME l.1561-1566 (RUN-0313-RUN-0317); plan §2.6 step 5] The
  ## binding's last check: the path is usable, `list_capabilities` succeeds
  ## and names at least one strategy.
  st.ldr.checking = false
  let l = st.ldr.inst
  if st.ldr.configure != nil and st.ldr.cannotStart.isNone and l.state == msReady and
      l.current == st.ldr.checked and getMonoTime() >= st.ldr.deadline:
    # [SPEC RUNTIME l.628-629] It answered after the deadline, before the
    # Runtime thread's next check: too late all the same.
    st.loaderCheckExpired()
    return
  let c = reply.capabilities
  if reply.kind != lrCapabilities or
      not (c.directStatic or c.directDynamic or c.hostedPlacements.len > 0):
    st.cannotStart("list_capabilities did not name a strategy")
    return
  if l.state != msReady or l.current != st.ldr.checked:
    return # the realization it checked is gone
  st.ldr.bound = true
  st.ldr.token = l.current
  st.ldr.capabilities = c

proc loaderBindingRefusal(st: State, l: Inst): string =
  ## [SPEC RUNTIME l.1561-1565] A local instance (every one here is), `ready`,
  ## whose validated call surface's primary contract is the pinned Module
  ## Loader contract. Empty when bindable.
  let r = l.realization
  if r.isNil or r.dispatch.isNil:
    return "it has no generic dispatch"
  let root = toDigest(loaderRoots().contract)
  let primary = r.contracts.primary
  if root.isNone or primary.isNone or primary.get.root != root.get:
    return "its primary contract is not the pinned Module Loader contract"
  ""

proc checkLoader(st: State) =
  ## [SPEC RUNTIME l.1554-1573; plan §2.6, §2.10] After every step: the
  ## binding follows the Loader instance (invalid once it is not `ready` or
  ## its realization changed, l.1573); a Loader `ready` and unbound is
  ## checked; the open is answered; during shutdown, a Loader that owns
  ## nothing and runs no call is released.
  let l = st.ldr.inst
  if l.isNil:
    return
  if st.ldr.bound and (l.state != msReady or l.current != st.ldr.token):
    st.ldr.bound = false
  if st.ldr.configure != nil:
    if st.ldr.cannotStart.isNone and not st.ldr.bound and not st.ldr.checking:
      if l.state == msReady and l.realization != nil:
        let refused = st.loaderBindingRefusal(l)
        if getMonoTime() >= st.ldr.deadline:
          # [IMPL-DECISION G61, amended 2026-11-14] The binding checks run
          # under the Loader's startup deadline too.
          st.loaderCheckExpired()
        elif refused.len > 0:
          st.cannotStart(refused)
        else:
          st.ldr.checking = true
          st.ldr.checked = l.current
          discard st.callLoader(
            LoaderCall(kind: lcCapabilities), lmListCapabilities, capabilitiesBytes()
          )
      elif l.attempt.isNil and l.state notin {msLoaded, msReady}:
        let f = l.failure.get(Failure(kind: fkOther))
        var said = f.classification
        if f.reason.len > 0 and not f.internal:
          said.add(": " & f.diagnosticReason(l.id))
        # [SPEC RUNTIME l.3939] Its attempt of this run failed: TIMEOUT when
        # its startup deadline passed.
        st.cannotStart(
          f.failureText,
          said,
          code = (if f.kind == fkStartupTimeout: ecTimeout else: ecModule),
        )
    if st.ldr.bound or st.ldr.cannotStart.isSome:
      st.answerConfigure()
  elif st.shuttingDown and l.state == msReady and not st.loaderOwns() and l.inflight == 0 and
      l.teardown == 0:
    var others = false
    for y in st.instances.values:
      if not st.isLoader(y) and
          (y.state in {msLoaded, msStopping} or y.attempt != nil or y.teardown != 0):
        others = true
    if not others:
      # [plan §2.10 (R3)] A late reply left the Loader owning nothing.
      st.stopInstance(l, nil, keepIntent = true)

when defined(lcnTestHooks):
  proc confirmCall(st: State, x: Inst, realization: string) =
    ## One call of the confirmation: a release, or `get_status` without an id.
    inc st.ldr.confirming
    if realization.len > 0:
      discard st.callLoader(
        LoaderCall(kind: lcConfirm, inst: x, realization: realization),
        lmRelease,
        releaseBytes(x.id, realization),
        instance = x.id,
        realization = Opt.some(realization),
        confirming = true,
      )
    else:
      discard st.callLoader(
        LoaderCall(kind: lcConfirm, inst: x),
        lmGetStatus,
        statusBytes(x.id),
        instance = x.id,
        confirming = true,
      )

  proc confirmStep(st: State) =
    ## [D27 revised; plan §2.12] The protected mechanism's confirmation in a
    ## test process. Once no Loader call is in flight, every unresolved
    ## realization (orphaned, or left by a cleanup failure) is released
    ## through the Loader directly (an injected failure left it working),
    ## found by `get_status` when its id was never learnt; once those
    ## returned they are absent (their instances stay `error`, R l.573) and a
    ## lost Loader is released, so the engine can close.
    let q = st.ldr.confirm
    if q.isNil:
      return
    let l = st.ldr.inst
    if not st.ldr.confirmSent:
      if l.inflight > 0:
        return
      st.ldr.confirmSent = true
      var pending: seq[(Inst, string)]
      for x in st.instances.values:
        let r = x.realization
        if not st.isLoader(x) and r != nil and r.unresolved:
          pending.add((x, r.id))
      for (x, id) in pending:
        st.confirmCall(x, id)
    if st.ldr.confirming > 0:
      return
    var gone: seq[Inst]
    for x in st.instances.values:
      if not st.isLoader(x) and x.realization != nil and x.realization.unresolved:
        gone.add(x)
    for x in gone:
      st.teardownDone(x)
    st.ldr.termination.setLen(0)
    st.ldr.confirm = nil
    st.ldr.confirmSent = false
    if st.ldr.lost and l.realization != nil:
      st.releaseRealization(l)
    q.answer(Reply())

proc loaderReplied(st: State, job: int, reply: sink LoaderReply) =
  ## A Module Loader call returned; its in-flight count is given back.
  var call: LoaderCall
  if not st.ldr.calls.pop(job, call):
    return
  freeTicket(call.ticket)
  defer:
    if call.host != nil:
      dropHost(call.host)
  let l = st.ldr.inst
  dec l.inflight
  if st.ldr.lost and call.kind in {lcRealize, lcRelease, lcApply, lcStatus}:
    if call.kind == lcApply:
      var x: Inst
      discard st.applies.pop(job, x) # orphaned: already answered
    st.lateReply(call, reply)
  else:
    case call.kind
    of lcCapabilities:
      st.loaderChecked(reply)
    of lcRealize:
      st.realized(call.attempt, reply)
    of lcRelease:
      st.releasedThroughLoader(call.inst, reply, call.force)
    of lcApply:
      st.appliedThroughLoader(job, reply)
    of lcStatus:
      st.resolved(call, reply)
    of lcConfirm:
      when defined(lcnTestHooks):
        dec st.ldr.confirming
        if call.realization.len == 0:
          if reply.kind in {lrActive, lrFailedRecord}:
            st.confirmCall(call.inst, reply.record.realization)
        elif reply.kind != lrSucceeded:
          st.diagnose(
            "the confirmation could not release " & call.realization & ": " & $reply.kind
          )
  if l.releasePending and l.inflight == 0 and l.rcHandlers == 0:
    st.releaseRealization(l)
  when defined(lcnTestHooks):
    st.confirmStep()

proc callLeft(st: State, provider, route: string, ticket: ptr CallTicket) =
  ## An admitted call has left its provider: its ticket goes, and a provider
  ## being stopped is released once none is left.
  let r = st.route(route)
  if r != nil:
    let i = r.calls.find(ticket)
    if i >= 0:
      r.calls.del(i)
    st.settle(r)
  for a in st.asyncCalls.values:
    if a.ticket == ticket:
      a.ticket = nil
  if ticket != nil:
    freeTicket(ticket)
  let p = st.instances.getOrDefault(provider)
  if p != nil:
    dec p.inflight
    if p.inflight == 0 and p.releasePending:
      st.releaseRealization(p)

proc asyncEvent(st: State, m: Msg) =
  case m.event
  of aeSubmit:
    let c = asyncOf(m.target)
    let a = AsyncRec(
      call: m.target,
      rc: c.rc,
      consumer: $c.consumer,
      attempt: $c.attempt,
      route: $c.route,
      deadline: c.deadline,
    )
    st.asyncCalls[m.target] = a
    if not a.rc:
      let r = st.route(a.route)
      if r != nil:
        inc r.pending
    if c.link != 0:
      let l = st.links.getOrDefault(c.link)
      if l != nil:
        dec l.prepared
    if c.isTerminal:
      st.asyncTerminal(a)
      let l = st.links.getOrDefault(c.link)
      if l != nil:
        st.settleLink(l)
    elif c.link != 0:
      st.linkSubmit(a, c)
    else:
      st.dispatchCall(a)
  of aeLinkHold, aeLinkDrop:
    let l = st.links.getOrDefault(cast[uint64](m.extra))
    if l != nil:
      if m.event == aeLinkHold:
        inc l.prepared
      else:
        dec l.prepared
        st.settleLink(l)
  of aeTerminal:
    let a = st.asyncCalls.getOrDefault(m.target)
    if a != nil:
      st.asyncTerminal(a)
  of aeDeferred:
    let a = st.asyncCalls.getOrDefault(m.target)
    if a != nil:
      a.deferred = m.extra
      if a.cancelled and cancelKnown(m.extra):
        st.dispatch(Job(id: st.nextJobId(), kind: jkRequestCancel, deferred: m.extra))
  of aeHook:
    st.dispatch(Job(id: st.nextJobId(), kind: jkRequestCancel, deferred: m.extra))

proc settle(st: State) =
  ## After every message and deadline: shutdown progress, then the bootstrap's
  ## outcome, so a `ready` committed by one message is answered before a
  ## shutdown accepted by the next. The authority and Loader bindings follow
  ## every step.
  st.checkBinding()
  st.checkSystemBinding()
  st.checkLoader()
  if st.shuttingDown and not st.shutdownDone:
    st.shutdownStep()
    if st.shutdownComplete():
      st.finishShutdown()
  st.checkBootstrap()

# The system-service binding (Tier 5 step 5-6a-2; DECISIONS G492, G493) -------------------

proc sysWorkerLoop(s: ptr Shared) =
  ## [G492] The binding's own worker: the provider side of its sessions' calls,
  ## one at a time, outside the shared call workers, so a full pool never
  ## refuses the handoff (G242).
  while true:
    var job: CallJob
    try:
      job = s.sysCalls.recv()
    except Exception:
      return
    if job.kind != cjRun:
      return
    runCall(job.call)
    s.post(Msg(kind: mkSysCallDone, target: job.call))

proc sysWorkerMain(s: ptr Shared) {.thread.} =
  markRuntimeThread()
  sysWorkerLoop(s)
  releasePerThread()

proc dispatchSysCall(st: State, a: AsyncRec) =
  ## [G492] To the binding's own worker, started with the first such call.
  let s = st.shared
  a.executing = true
  if not s.sysSpawned:
    try:
      createThread(s.sysWorker, sysWorkerMain, s)
      s.sysSpawned = true
    except ResourceExhaustedError:
      discard # the call waits; its session or its caller's deadline ends it
  try:
    s.sysCalls.send(CallJob(kind: cjRun, call: a.call))
  except Exception:
    discard

proc sysContract(st: State): Opt[Digest] =
  ## [G492] The pinned Package Manager contract's root, built once from the
  ## mirrored documents (`pm/contractset`): data, never a typed constant.
  if st.sysRoot.isNone:
    let c = pmContractSet()
    if c.isOk:
      st.sysRoot = Opt.some(c.get.primary.root)
  st.sysRoot

proc systemRefusal(st: State, x: Inst): string =
  ## [SPEC RUNTIME l.1561-1566: RUN-0313..0317; G492] A local provider backed
  ## by the instance, `ready`, whose primary contract is the pinned Package
  ## Manager contract, through which `get_runtime_handoff` resolves, with a
  ## system-service endpoint that serves. Empty when bindable. The usable
  ## path's last check is the first Hello (RUN-0318).
  if x.realization.isNil or x.services.isNil:
    return "it has no realization"
  if x.providerId.len == 0:
    return "it has no provider record"
  let root = st.sysContract()
  if root.isNone:
    return "the pinned Package Manager contract cannot be built"
  let b = x.realization
  let primary = b.contracts.primary
  if (x.record.primaryContract.isSome and x.record.primaryContract != root) or
      primary.isNone or primary.get.root != root.get:
    return "its primary contract is not the pinned Package Manager contract"
  let sel = selectContract(b.contracts, root.get, st.ctx)
  if sel.isNone or sel.get.methodRoot(HandoffMethod).isNone:
    return "get_runtime_handoff does not resolve"
  if root.get notin x.schemas:
    return "its contract has no construction input"
  if not x.hosted or x.systemEndpoint == 0:
    return "it has no system-service endpoint"
  let e = st.sv.endpoints.getOrDefault(x.systemEndpoint)
  if e.isNil or e.state != esServing or not e.listening:
    return "its system-service endpoint does not serve"
  ""

proc resumeHandoff(st: State, r: HandoffRequest, outcome: CallOutcome) =
  ## Each request resumes exactly once.
  if r.resume != nil:
    let f = r.resume
    r.resume = nil
    when defined(lcnTestHooks):
      st.sysOutcomes[r.id] = (outcome, st.sysOutcomes.len + 1)
    f(outcome)

proc sysRevoke(st: State, b: SysBinding): int =
  ## [TRN-0191; RUN-0854] The binding's unredeemed tickets go.
  let id = b.id
  st.sysTickets.revoke(
    proc(r: SystemBinding): bool {.gcsafe, raises: [].} =
      r.binding == id
  )

proc sysFailed(st: State, b: SysBinding, why: string) =
  ## [G492, rulings 2 and 3] A Hello of the engine's client failed: its ticket
  ## is deleted at once, so it is refused like any unknown one if presented
  ## later (TRANSPORT l.1113, TRN-0191); one log line with the reason the
  ## Runtime saw; the next Hello 1 s later, doubling to 30 s, while the
  ## binding stays valid. The instance's readiness is its own.
  b.conn = 0
  b.connecting = false
  discard st.sysRevoke(b)
  if not b.live:
    return
  let now = st.monoNow
  let at = b.failed(now)
  st.diagnose(
    "the system-service binding of " & b.instance & ": Hello attempt " & $b.failures &
      " failed (" & why & "); the next in " & $((at - now) div 1_000_000_000) & " s"
  )

func connectCause(ev: IoEvent): string =
  case ev.failCause
  of ConnectFailure.cfPeerMismatch: "the peer check failed"
  of ConnectFailure.cfHello: "the Hello was refused or timed out"
  of ConnectFailure.cfConnect: "a connect error"
  of ConnectFailure.cfCapacity: "no connection capacity"
  of ConnectFailure.cfContract: "the contract input was refused"
  of ConnectFailure.cfUnsupported: "the path is not supported"
  of ConnectFailure.cfShutdown: "the transport is stopping"

proc sysConnectFailed(st: State, ev: IoEvent) =
  st.sysConns.excl(ev.conn)
  let b = st.sysb
  if b.isNil or b.conn != ev.conn:
    return
  var why = connectCause(ev)
  if ev.failMsg.len > 0:
    why.add(": " & ev.failMsg)
  st.sysFailed(b, why)

proc sysConnect(st: State, b: SysBinding) =
  ## [TRN-0336..0339; RUN-0318] One Hello of the engine's own client: a fresh
  ## ticket, issued only while the binding is authorized, never reused and
  ## never for a route (TRN-0337), expiring at most 60 s after issuance
  ## (TRN-0336); given only to this Hello inside the engine (TRN-0338), which
  ## the I/O thread writes after its §8.2 peer check (TRN-0339). No result,
  ## log or record carries it (RUN-0852).
  if not b.live or b.connecting or b.conn != 0:
    return
  b.retryAt = Opt.none(int64)
  let rec = SystemBinding(
    runtime: st.runtimeId,
    binding: b.id,
    realization: b.realization,
    provider: b.provider,
    contract: b.contract,
    endpoint: b.path,
    methods: @[b.methodRoot],
    events: @[],
    purpose: spSystemService,
  )
  var t = st.sysTickets.issue(rec, st.monoNow, high(int64)).valueOr:
    st.sysFailed(b, "no ticket could be issued: " & error)
    return
  let conn = st.shared.tport.newConnId()
  b.conn = conn
  b.connecting = true
  st.sysConns.incl(conn)
  when defined(lcnTestHooks):
    st.sysLastTicket = @t
    if st.sysConnectFault.isSome:
      # [plan §10.2, ruling 2] As if the I/O thread's peer check failed:
      # nothing is sent, and the attempt's ticket goes at once.
      let cause = st.sysConnectFault.get
      st.sysConnectFault = Opt.none(ConnectFailure)
      zeroMem(addr t[0], t.len)
      st.sysConnectFailed(
        IoEvent(
          conn: conn,
          kind: IoEventKind.evConnectFailed,
          failCode: ecTransport,
          failCause: cause,
          failMsg: "injected by the test",
        )
      )
      return
  var cmd = IoCommand(
    conn: conn,
    kind: IoCommandKind.cmdConnect,
    path: b.path,
    expected: st.shared.tport.expectedPeer(),
    module: b.provider,
    ticket: t,
    selected: ContractInput(root: b.contract, schema: b.schema, system: true),
    firstId: 0,
  )
  zeroMem(addr t[0], t.len)
  let sent = st.shared.tport.submitOwner(cmd)
  zeroMem(addr cmd.ticket[0], cmd.ticket.len)
  if sent != SubmitResult.sbOk:
    st.sysConns.excl(conn)
    st.sysFailed(b, "the transport is stopping")

proc sysSendNext(st: State, b: SysBinding) =
  ## [G492, ruling 1] One Request in flight on the session: the first parked
  ## one still waiting is sent once the session is established. A lost
  ## session is made again on next use while the binding stays valid [IMPL].
  if not b.live or b.inflight != nil:
    return
  let now = st.monoNow
  while b.parked.len > 0 and b.sendable and b.inflight.isNil:
    let r = b.parked.popFirst()
    if now >= r.deadline:
      st.resumeHandoff(r, failedWith(ecTimeout, "the handoff request timed out"))
      continue
    inc b.nextTag
    r.tag = b.nextTag
    let sent = st.shared.tport.submitOwner(
      IoCommand(
        conn: b.conn,
        kind: IoCommandKind.cmdCall,
        tag: r.tag,
        methodName: HandoffMethod,
        params: r.params,
      )
    )
    if sent != SubmitResult.sbOk:
      st.resumeHandoff(r, failedWith(ecNotReady, "the transport is stopping"))
      continue
    b.inflight = r
    when defined(lcnTestHooks):
      inc st.sysSent
  if b.parked.len > 0 and b.conn == 0 and not b.connecting and b.retryAt.isNone:
    st.sysConnect(b)

proc sysConnected(st: State, conn: ConnId) =
  ## [RUN-0318, RUN-0319] The first Hello succeeded: the binding is ready, and
  ## its parked requests go one at a time.
  let b = st.sysb
  if b.isNil or b.conn != conn or not b.connecting:
    st.sysConns.excl(conn)
    discard
      st.shared.tport.submitOwner(IoCommand(conn: conn, kind: IoCommandKind.cmdClose))
    return
  let first = b.state == bsPending
  b.succeeded()
  if first:
    st.diagnose("the system-service binding of " & b.instance & " is ready")
  st.sysSendNext(b)

proc sysResponse(st: State, conn: ConnId, tag: uint64, outcome: sink CallOutcome) =
  ## [G492, ruling 1 step 4] The reply, checked against the method's schema and
  ## commitment by the I/O thread as for any route: the Runtime thread decodes
  ## nothing and resumes the request with it. A cancelled one's late Response
  ## is discarded (TRANSPORT §3.4).
  let b = st.sysb
  if b.isNil or b.conn != conn or b.inflight.isNil or b.inflight.tag != tag:
    return
  let r = b.inflight
  b.inflight = nil
  st.resumeHandoff(r, outcome)
  st.sysSendNext(b)

proc sysClosed(st: State, ev: IoEvent) =
  ## [G492, ruling 3] The engine's session ended. The binding stays valid: the
  ## one in flight fails TRANSPORT_ERROR, and the session is made again on
  ## next use; a Hello that then fails is handled as the first.
  st.sysConns.excl(ev.conn)
  let b = st.sysb
  if b.isNil or b.conn != ev.conn:
    return
  if b.connecting:
    st.sysFailed(b, "the connection closed during the Hello")
    return
  b.conn = 0
  if b.inflight != nil:
    let r = b.inflight
    b.inflight = nil
    st.resumeHandoff(r, failedWith(ecTransport, "the system-service session was lost"))
  if b.live:
    st.diagnose(
      "the system-service binding of " & b.instance &
        ": its session was lost; it is made again on next use"
    )
    st.sysSendNext(b)

proc requestHandoff(
    st: State,
    package, version, module: string,
    deadline: MonoTime,
    resume: HandoffResume,
): uint64 =
  ## [G492; plan §4.6 steps 1-3] The engine's form, with no futures: the
  ## request is parked and resumes once, on this thread, with the outcome:
  ## - `NOT_READY` at once with no valid binding, or after 10 s (or its own
  ##   deadline, if sooner) while the binding is pending (RUN-0319);
  ## - `MODULE_ERROR` at once with one in flight and 64 parked (ruling 1);
  ## - `TIMEOUT` at its own deadline, parked or in flight, and `CANCELLED`
  ##   when withdrawn (`withdrawHandoff`): a parked one is never sent, the one
  ##   in flight is cancelled on the session and the next one sent (2a).
  ## Returns its handle. Not reachable through Runtime Control or any route.
  inc st.nextHandoff
  let id = st.nextHandoff
  let r = HandoffRequest(id: id, resume: resume)
  let b = st.sysb
  if not b.live:
    st.resumeHandoff(
      r,
      failedWith(
        ecNotReady, "the Package Manager's system-service binding is not established"
      ),
    )
    return id
  if b.full:
    st.resumeHandoff(
      r, failedWith(ecModule, "the Package Manager's handoff queue is full")
    )
    return id
  let now = st.monoNow
  r.parkedAt = now
  r.deadline = now + max((deadline - getMonoTime()).inNanoseconds, 0'i64)
  r.params = encodeCbor(
    cborMap(
      (cbor("module"), cbor(module)),
      (
        cbor("package"),
        cborMap((cbor("package"), cbor(package)), (cbor("version"), cbor(version))),
      ),
    )
  )
  b.parked.addLast(r)
  st.sysSendNext(b)
  id

proc withdrawHandoff(st: State, id: uint64) =
  ## [G492, ruling 1 point 2a] The requester gave up (5-8: an abandoned start).
  let b = st.sysb
  if b.isNil:
    return
  if b.inflight != nil and b.inflight.id == id:
    let r = b.inflight
    b.inflight = nil
    discard st.shared.tport.submitOwner(
      IoCommand(conn: b.conn, kind: IoCommandKind.cmdCancel, callTag: r.tag)
    )
    st.resumeHandoff(r, failedWith(ecCancelled, "the handoff request was withdrawn"))
    st.sysSendNext(b)
    return
  let r = b.take(id)
  if r != nil:
    st.resumeHandoff(r, failedWith(ecCancelled, "the handoff request was withdrawn"))

proc checkSystem(st: State) =
  ## The binding's timers, on the engine's monotonic clock: the next Hello, the
  ## one in flight past its deadline (Cancel, then the next), and the parked
  ## ones whose wait ended (`waitEnd`), which are never sent.
  let b = st.sysb
  if not b.live:
    return
  let now = st.monoNow
  if b.retryAt.isSome and now >= b.retryAt.get:
    b.retryAt = Opt.none(int64)
    st.sysConnect(b)
  if b.inflight != nil and now >= b.inflight.deadline:
    let r = b.inflight
    b.inflight = nil
    discard st.shared.tport.submitOwner(
      IoCommand(conn: b.conn, kind: IoCommandKind.cmdCancel, callTag: r.tag)
    )
    st.resumeHandoff(r, failedWith(ecTimeout, "the handoff request timed out"))
  var gone: seq[HandoffRequest]
  for r in b.parked:
    if now >= b.waitEnd(r):
      gone.add(r)
  for r in gone:
    discard b.take(r.id)
    st.resumeHandoff(
      r,
      if now >= r.deadline:
        failedWith(ecTimeout, "the handoff request timed out")
      else:
        failedWith(
          ecNotReady, "the Package Manager's system-service binding is not ready"
        ),
    )
  st.sysSendNext(b)

proc nextSystem(st: State): Opt[int64] =
  ## The next of those, on the engine's monotonic clock.
  let b = st.sysb
  if not b.live:
    return
  var t = b.retryAt
  template consider(ns: int64) =
    if t.isNone or ns < t.get:
      t = Opt.some(ns)

  if b.inflight != nil:
    consider(b.inflight.deadline)
  for r in b.parked:
    consider(b.waitEnd(r))
  t

proc invalidateSystem(st: State, b: SysBinding, why: string) =
  ## [SPEC RUNTIME l.1572-1575; RUN-0854, RUN-0855; G492] In this order: the
  ## binding is invalid; its unredeemed tickets are deleted; admission on its
  ## sessions stops (`sysDispatch`, `sysAdmit` check it); its sessions end
  ## under §8.1's bounded rules, a readiness end draining what was admitted;
  ## the engine's own session closes; its parked and in-flight requests fail
  ## NOT_READY. Nothing is tried again: a restart's realization binds anew
  ## after its own checks (RUN-0700).
  b.state = bsInvalid
  b.retryAt = Opt.none(int64)
  discard st.sysRevoke(b)
  var sessions: seq[Session]
  for s in st.sv.sessions.values:
    if s.system and s.binding == b.id and not s.ended and not s.draining:
      sessions.add(s)
  let x = st.instances.getOrDefault(b.instance)
  for s in sessions:
    if st.shuttingDown:
      st.sv.drain(s, st.shutdownDeadline)
    elif x != nil and x.state == msStopping:
      st.sv.drain(s, st.stopDeadlineOf(x.id))
    else:
      st.sv.close(s)
  if b.conn != 0:
    discard
      st.shared.tport.submitOwner(IoCommand(conn: b.conn, kind: IoCommandKind.cmdClose))
    b.conn = 0
    b.connecting = false
  var waiting: seq[HandoffRequest]
  if b.inflight != nil:
    waiting.add(b.inflight)
    b.inflight = nil
  while b.parked.len > 0:
    waiting.add(b.parked.popFirst())
  for r in waiting:
    st.resumeHandoff(
      r, failedWith(ecNotReady, "the Package Manager's system-service binding ended")
    )
  st.diagnose("the system-service binding of " & b.instance & " ended: " & why)

proc checkSystemBinding(st: State) =
  ## [SPEC RUNTIME l.1561-1575, l.3675, l.3838-3839; G492, G493] After every
  ## step, as `checkBinding` for the Authority: the binding ends when its
  ## instance leaves `ready`, its realization changes or shutdown begins; one
  ## is made, `pending`, once the marked instance is `ready` and passes the
  ## checks, and its first Hello begins. Bootstrap policy authorizes it (the
  ## host configuration's mark, G490), never active policy [IMPL]. Startup
  ## does not wait for it: orchestration starts the instance, so the binding
  ## is made after orchestration is ready (l.3839; G493).
  if st.cfg.packageManager.isNone:
    return
  let x = st.instances.getOrDefault(st.cfg.packageManager.get)
  let b = st.sysb
  if b.live and (
    x.isNil or x.state != msReady or x.current != b.attempt or x.realization.isNil or
    st.shuttingDown
  ):
    st.invalidateSystem(
      b,
      if x.isNil:
        "the instance was retired"
      elif st.shuttingDown:
        "the Runtime is shutting down"
      elif x.current != b.attempt:
        "its realization was replaced"
      else:
        "the instance is " & $x.state,
    )
  if st.shuttingDown or x.isNil or x.state != msReady or x.isTaking or
      (st.sysb != nil and st.sysb.attempt == x.current):
    return
  let refused = st.systemRefusal(x)
  if refused.len > 0:
    if st.sysNote != x.current:
      st.sysNote = x.current
      st.diagnose("the system-service binding of " & x.id & " is not made: " & refused)
    return
  let e = st.sv.endpoints.getOrDefault(x.systemEndpoint)
  let root = st.sysContract().get
  let sel = selectContract(x.realization.contracts, root, st.ctx).get
  inc st.nextSysBinding
  let nb = SysBinding(
    id: st.nextSysBinding,
    responsibility: "the runtime handoff (RUNTIME l.1310)",
    instance: x.id,
    attempt: x.current,
    endpoint: e.id,
    path: e.ep.path,
    provider: x.record.module,
    contract: root,
    schema: x.schemas.getOrDefault(root),
    methodRoot: sel.methodRoot(HandoffMethod).get,
    state: bsPending,
  )
  # [TRN-0349] The system-service endpoint serves the binding's contract alone.
  e.callee.contracts = @[root]
  st.sysb = nb
  st.sysConnect(nb)

proc sysHello(st: State, ev: IoEvent, e: ServedEndpoint) =
  ## [SPEC TRANSPORT §8.1.2; TRN-0330..0343] A Hello the system-service
  ## listener accepted: judged against the system ticket store alone, never
  ## the route store (TRN-0331, TRN-0332). The stored binding must be the
  ## current one for this session, module, contract and realization, checked
  ## here before the atomic redemption, ordered with invalidation on this
  ## thread (TRN-0340, TRN-0341).
  when defined(lcnTestHooks):
    if st.sysRefuseHellos:
      # [plan §10.2, ruling 3] Every Hello on fd 6 is refused.
      st.sv.refused(
        ev.conn,
        HelloFailure(
          code: ecNotAuthorised, reason: HelloReason.hrState, msg: NotAuthorisedMessage
        ),
      )
      return
  let check: SystemHelloCheck = proc(
      r: SystemBinding
  ): Result[void, HelloFailure] {.gcsafe, raises: [].} =
    let b = st.sysb
    let x = st.instances.getOrDefault(e.instance)
    let ok =
      b.live and r.binding == b.id and r.runtime == st.runtimeId and
      r.realization == b.realization and e.realization == b.realization and
      e.id == b.endpoint and r.methods == @[b.methodRoot] and r.events.len == 0 and
      x != nil and x.state == msReady and x.current == b.attempt
    if not ok:
      st.diagnose(
        "a Hello with a live system-service ticket failed the Runtime's state checks"
      )
      return err(
        HelloFailure(
          code: ecNotAuthorised, reason: HelloReason.hrState, msg: NotAuthorisedMessage
        )
      )
    ok()
  let est = acceptSystemHello(
    e.callee, st.sysTickets, ev.frame, st.monoNow, st.sv.limits, check
  )
  if est.isErr:
    st.sv.refused(ev.conn, est.error)
    return
  discard st.sv.admittedSystem(ev.conn, e, est.get)

proc sysDispatch(st: State, ev: IoEvent, s: Session) =
  ## [TRN-0344, TRN-0345; RUN-0853] A Request on a system-service session:
  ## the binding valid and the method in its scope, else NOT_AUTHORISED and
  ## nothing dispatched; then admitted (`sysAdmit`) and run in the provider's
  ## Module Host on the binding's own worker. No consumer, route or engine
  ## authority is made (TRANSPORT l.1084).
  let b = st.sysb
  if s.ended or s.draining:
    st.sv.respondFailure(ev.conn, ev.requestId, ecNotReady)
    return
  if not b.live or s.binding != b.id or ev.methodName != HandoffMethod or
      ev.introspection:
    st.sv.respondFailure(ev.conn, ev.requestId, ecNotAuthorised)
    return
  let blob = newBlob(
    b.contract,
    cast[ptr UncheckedArray[uint8]](if b.schema.len > 0:
      unsafeAddr b.schema[0]
    else:
      nil),
    b.schema.len,
    st.shared.payloadDepth,
  )
  let c = newSessionCall(
    st.shared,
    "",
    fixed(""),
    fixed(""),
    s.generation,
    blob,
    ev.methodName,
    ev.params,
    ev.conn,
    ev.requestId,
  )
  c.system = true
  let a = AsyncRec(
    call: c, session: true, system: true, conn: ev.conn, requestId: ev.requestId
  )
  st.asyncCalls[c] = a
  s.addCall(ev.requestId, c)
  st.dispatchSysCall(a)

proc sysAdmit(st: State, q: Request) =
  ## [TRN-0344, TRN-0345; RUN-0853] The admission of a call on a
  ## system-service session, ordered here with invalidation: the binding
  ## valid, the method in its scope, its provider realization current and
  ## `ready`. The caller view is the system service's (RUNTIME l.835).
  let a = st.asyncCalls.getOrDefault(q.call)
  let s = (if a.isNil: nil else: st.sv.session(a.conn))
  let b = st.sysb
  if a.isNil or s.isNil or not s.system or s.ended or not b.live or s.binding != b.id or
      q.bare != HandoffMethod:
    q.reply.answerError(ecNotAuthorised, "not authorised")
    return
  let p = st.instances.getOrDefault(b.instance)
  if p.isNil or p.state != msReady or p.current != b.attempt or p.realization.isNil or
      p.services.isNil or st.shuttingDown:
    q.reply.answerError(ecNotReady, "the provider is not ready")
    return
  inc p.inflight
  let ticket = newTicket()
  ticket.id = uint64(st.nextJobId())
  a.ticket = ticket
  a.provider = p.id
  if a.cancelled:
    ticket.cancelled.store(true)
  if a.terminal:
    ticket.closed.store(true)
  var host: pointer = nil
  if p.hostOf != nil:
    host = p.hostOf
    retain(cast[Host](host))
  let r = p.realization
  q.reply.answer(
    Reply(
      admission: Admission(
        host: host,
        dispatch: r.dispatch,
        free: r.free,
        context: r.context,
        access: p.services,
        provider: p.id,
        ticket: ticket,
        runtimeId: st.runtimeId,
        asyncApi: r.asyncApi,
        acceptsAdmissionReference: p.acceptsAdmissionReference,
      )
    )
  )

proc sysLocalFailure(st: State, ev: IoEvent) =
  ## A command on the engine's session refused before anything was sent.
  let b = st.sysb
  if b.isNil or b.conn != ev.conn or b.inflight.isNil or b.inflight.tag != ev.localTag:
    return
  let r = b.inflight
  b.inflight = nil
  st.resumeHandoff(r, failedWith(ev.localCode, ev.localMsg))
  st.sysSendNext(b)

when defined(lcnTestHooks):
  proc sysTestHook(st: State, q: Request) =
    ## [plan §10.2] `test_system_binding`'s hooks (`systemBindingForTests` and
    ## the others below).
    let b = st.sysb
    case q.reason
    of "sys-state":
      var r = Reply()
      if b != nil:
        r.id = $b.state
        r.generation = uint64(b.failures)
        r.name = b.path
        r.pending = b.conn != 0 and not b.connecting
      q.reply.answer(r)
    of "sys-refuse":
      st.sysRefuseHellos = q.generation != 0
      q.reply.answer(Reply())
    of "sys-fault":
      st.sysConnectFault = Opt.some(ConnectFailure(q.generation))
      q.reply.answer(Reply())
    of "sys-ticket":
      q.reply.answer(Reply(bytes: st.sysLastTicket))
    of "sys-issue":
      # A live ticket of the current binding, with the system-service purpose
      # unless `generation` is 1, which issues one without it.
      if not b.live:
        q.reply.answerError(ecNotReady, "no binding")
        return
      let rec = SystemBinding(
        runtime: st.runtimeId,
        binding: b.id,
        realization: b.realization,
        provider: b.provider,
        contract: b.contract,
        endpoint: b.path,
        methods: @[b.methodRoot],
        purpose: (if q.generation == 1: spNone else: spSystemService),
      )
      let t = st.sysTickets.issue(rec, st.monoNow, high(int64)).valueOr:
        q.reply.answerError(ecModule, error)
        return
      q.reply.answer(Reply(bytes: @t))
    of "sys-handoff":
      let reply = q.reply
      let id = st.requestHandoff(
        q.instance,
        q.route,
        q.module,
        getMonoTime() + initDuration(milliseconds = int64(q.generation)),
        proc(o: CallOutcome) {.closure, gcsafe, raises: [].} =
          discard,
      )
      reply.answer(Reply(generation: id))
    of "sys-outcome":
      var r = Reply(pending: true)
      st.sysOutcomes.withValue(q.generation, done):
        let o = done[0]
        r.pending = false
        r.invalidations = uint64(done[1]) # its place among those resumed
        if o.ok:
          r.id = "ok"
          r.bytes = o.result
        else:
          r.id = "failed"
          r.generation = uint64(ord(o.failure.code))
          r.name = o.failure.message.get("")
      q.reply.answer(r)
    of "sys-withdraw":
      st.withdrawHandoff(q.generation)
      q.reply.answer(Reply())
    of "sys-close":
      # The provider side closes every system-service session at once.
      var gone: seq[Session]
      for s in st.sv.sessions.values:
        if s.system and not s.ended:
          gone.add(s)
      for s in gone:
        st.sv.close(s)
      q.reply.answer(Reply(generation: uint64(gone.len)))
    of "sys-sent":
      q.reply.answer(Reply(generation: uint64(st.sysSent)))
    else:
      q.reply.answerError(ecInvalidParams, "unknown transport hook")

proc hello(st: State, ev: IoEvent) {.gcsafe.} =
  ## [SPEC TRANSPORT §3.1, §8.1; plan §2.5] `SessionAuthority.hello`: the
  ## Hello checks against the endpoint, then [Rev R9 (e)] the state behind
  ## the binding, then the atomic redemption. The state checks should never
  ## fail, since every route end revokes its tickets first; a failure is
  ## NOT_AUTHORISED (TRANSPORT l.996-997) and consumes nothing.
  let e = st.sv.endpoints.getOrDefault(ev.helloEndpoint)
  if e != nil and e.system:
    st.sysHello(ev, e)
    return
  if e.isNil:
    st.sv.refused(
      ev.conn,
      HelloFailure(
        code: ecNotAuthorised, reason: HelloReason.hrTicket, msg: NotAuthorisedMessage
      ),
    )
    return
  var attempt = ""
  let check: HelloCheck = proc(b: RouteBinding): Result[void, HelloFailure] =
    let r = st.route(b.route)
    var ok =
      r != nil and r.state == rtReady and r.mode in {
        rmLocalTransport, rmRemoteTransport
      } and r.endpoint == Opt.some(e.id)
    if ok:
      let p = st.instances.getOrDefault(r.providerInstance)
      ok = p != nil and p.state == msReady and p.id & "/" & p.current == e.realization
    if ok and r.mode == rmRemoteTransport:
      # [LDR §5.4; G414] A local leg: its ticket names the remote session it
      # serves, which has none yet.
      let rs = st.remoteSessions.getOrDefault(b.leg)
      ok = rs != nil and rs.route == r.id and not rs.ended and rs.leg.isNone
    elif ok:
      let x = st.instances.getOrDefault(r.consumer)
      ok =
        b.leg.len == 0 and x != nil and x.current == r.consumerAttempt and
        x.state in {msLoaded, msReady}
    if not ok:
      st.diagnoseOf(
        b.consumer,
        onSessionRefused,
        "its route or provider changed",
        "a Hello with a live ticket for route " & b.route &
          " failed the Runtime's state checks",
      )
      return err(
        HelloFailure(
          code: ecNotAuthorised, reason: HelloReason.hrState, msg: NotAuthorisedMessage
        )
      )
    attempt = (if r.mode == rmRemoteTransport: b.leg else: r.consumerAttempt)
    ok()
  let est = acceptHello(e.callee, st.tickets, ev.frame, st.monoNow, st.sv.limits, check)
  if est.isErr:
    st.sv.refused(ev.conn, est.error)
    return
  let r = st.route(est.get.binding.route)
  var earlier = Opt.none(ContractInput)
  if r.answer.len > 0:
    # [synthesis §3; G394] The endpoint accepts an earlier contract's set when
    # the first session selects it, from the input the route holds. A Module
    # Host's endpoint takes its own (`host/endpoint.nim`).
    let p = st.instances.getOrDefault(r.providerInstance)
    if p != nil and not p.hosted:
      earlier = Opt.some(
        ContractInput(
          root: r.selected.root,
          schema: r.answer,
          system: systemModule(r.selected.module),
        )
      )
  let sess = st.sv.admitted(ev.conn, e, est.get, attempt, earlier)
  if r.mode == rmLocalTransport:
    let parsedHello = readHello(ev.frame, st.sv.limits)
    if parsedHello.isOk:
      let d = blake3(parsedHello.get[0].token)
      if d in st.materializedTickets:
        st.materializedTickets.excl(d)
        sess.materialized = true
    if not sess.materialized:
      let pending = st.hostedMatPending.getOrDefault(r.id)
      if pending > 0:
        if pending > 1:
          st.hostedMatPending[r.id] = pending - 1
        else:
          st.hostedMatPending.del(r.id)
        sess.materialized = true
  r.sessions.add(ev.conn)
  if r.mode == rmRemoteTransport:
    st.remoteSessions.getOrDefault(attempt).leg = Opt.some(uint64(ev.conn))

proc schemaBlob(st: State, r: Route): ptr SchemaBlob {.gcsafe.} =
  ## [plan §2.5] The provider's construction input for the route's selected
  ## contract (its validated surface), for a served invocation's checks.
  let schema = r.answerOf(st.instances.getOrDefault(r.providerInstance))
  newBlob(
    r.selected.root,
    cast[ptr UncheckedArray[uint8]](if schema.len > 0:
      unsafeAddr schema[0]
    else:
      nil),
    schema.len,
    st.shared.payloadDepth,
  )

proc servedDispatch(st: State, ev: IoEvent) =
  ## [plan §2.5] One served invocation per dispatched Request, admitted and
  ## run on a call worker as a direct asynchronous call is (`asynccall.nim`).
  let s = st.sv.session(ev.conn)
  if s != nil and s.system:
    st.sysDispatch(ev, s)
    return
  let r = (if s.isNil: nil else: st.route(s.route))
  if s.isNil or r.isNil or s.ended:
    st.sv.respondFailure(ev.conn, ev.requestId, ecNotReady)
    return
  let c = newSessionCall(
    st.shared,
    s.consumer,
    fixed(s.consumerAttempt),
    fixed(s.route),
    s.generation,
    st.schemaBlob(r),
    ev.methodName,
    ev.params,
    ev.conn,
    ev.requestId,
  )
  let a = AsyncRec(
    call: c,
    consumer: s.consumer,
    route: s.route,
    session: true,
    conn: ev.conn,
    requestId: ev.requestId,
  )
  st.asyncCalls[c] = a
  inc r.pending
  st.usedRoute(r)
  s.addCall(ev.requestId, c)
  st.dispatchCall(a)

proc servedStop(st: State, conn: ConnId, id: uint64) =
  ## [SPEC TRANSPORT l.854-856, l.872-874] The session committed CANCELLED:
  ## the served invocation is cancelled and answers nothing more.
  let s = st.sv.session(conn)
  if s.isNil:
    return
  let c = s.calls.getOrDefault(id)
  let a = st.asyncCalls.getOrDefault(c)
  if a.isNil:
    return
  markSent(asyncOf(c))
  st.cancelInvocation(a)
  st.endCall(a, failure(ecCancelled, "the call was cancelled"), okCancelled)

proc servedClosed(st: State, conn: ConnId) {.gcsafe.} =
  ## [plan §2.5] `SessionAuthority.sessionEnded`: each served invocation still
  ## listed is cancelled and answers nothing; its work leaves the in-flight
  ## count as it ends, and its worker writes its record (CA l.1237). The
  ## route stays as it is (RUNTIME l.3335).
  st.publicationsClosed(conn)
  let s = st.sv.closed(conn)
  if s.isNil:
    return
  s.subs.clear()
  for c in s.calls.values:
    let a = st.asyncCalls.getOrDefault(c)
    if a.isNil:
      continue
    markSent(asyncOf(c))
    st.cancelInvocation(a)
    st.endCall(a, failure(ecCancelled, "the session closed"), okCancelled)
  let r = st.routes.getOrDefault(s.route)
  if r != nil:
    let i = r.sessions.find(conn)
    if i >= 0:
      r.sessions.del(i)
    st.settle(r)
  let rs = st.remoteSessions.getOrDefault(s.consumerAttempt)
  if rs != nil and rs.leg == Opt.some(uint64(conn)):
    # [SPEC TRANSPORT l.1275; G414] The connection closes with its session:
    # the listener process's relay closes it once it has passed on the leg's
    # last frame (`remote/leg.nim`). A `close_conn` here could overtake that
    # frame (a ProtocolError) on its way through the leg. [G570] A leg its
    # route's end closed ends the session for that end.
    let why =
      if r != nil and r.state != rtReady:
        endOfRoute(r)
      else:
        "its local leg closed"
    st.endRemoteSession(rs, why, close = false)

proc endpointFailed(st: State, id: EndpointId, why: string) =
  ## [SPEC RUNTIME l.2440; plan §2.5] The I/O thread could not serve the
  ## endpoint: every transported route to it fails with `transport-error`.
  let e = st.sv.serveFailed(id)
  if e.isNil:
    return
  st.diagnose("the endpoint of " & e.provider & " cannot be served: " & why)
  for r in st.routes.values:
    if not r.isTerminal and r.endpoint == Opt.some(id):
      st.endRoute(r, rtFailed, Opt.some(rfTransportError))

proc servedBy(st: State, conn: ConnId): string =
  ## [I95 amended 2026-11-16; BCP l.558] Who supplied text an event of served
  ## connection `conn` carries: the I/O loop serving its provider, which is a
  ## Module Host's for a hosted provider (G273).
  let s = st.sv.session(conn)
  if s != nil:
    let r = st.route(s.route)
    if r != nil:
      return "the transport serving " & r.provider
  "the transport serving connection " & $conn

proc servedConsumer(st: State, conn: ConnId): string =
  ## The consumer of the route served connection `conn` belongs to, if any.
  let s = st.sv.session(conn)
  if s != nil:
    let r = st.route(s.route)
    if r != nil:
      return r.consumer

proc ioEvent(st: State, ev: sink IoEvent) =
  ## [I90; plan §2.1] An event of the transport I/O thread. Accepted
  ## connections are the provider half's; outbound ones are links (4b-2b).
  ## [DECISIONS G276] A dispatched Request's params are copied into its call:
  ## the event's are wiped, as is any payload an event kept.
  var ev = ev
  defer:
    wipe(ev)
  case ev.kind
  of IoEventKind.evListening:
    st.sv.listening(ev.listening)
  of IoEventKind.evServeFailed:
    st.endpointFailed(ev.failedEndpoint, ev.serveError)
  of IoEventKind.evHello:
    when defined(lcnTestHooks):
      if st.holdHellos:
        let e = st.sv.endpoints.getOrDefault(ev.helloEndpoint)
        if e.isNil or not e.system:
          st.heldHellos.add(ev)
          return
    st.hello(ev)
  of IoEventKind.evEstablished:
    st.sv.established(ev.conn)
  of IoEventKind.evDispatch:
    st.servedDispatch(ev)
  of IoEventKind.evStop:
    st.servedStop(ev.conn, ev.stopId)
  of IoEventKind.evClosed:
    when defined(lcnTestHooks):
      # A held Hello's connection closed: nothing is left to judge.
      st.heldHellos.keepItIf(it.conn != ev.conn)
    if isServed(ev.conn):
      st.servedClosed(ev.conn)
    elif ev.conn in st.sysConns:
      st.sysClosed(ev)
    else:
      st.linkClosed(ev)
  of IoEventKind.evConnected:
    if ev.conn in st.sysConns:
      st.sysConnected(ev.conn)
    else:
      st.linkConnected(ev.conn)
  of IoEventKind.evConnectFailed:
    if ev.conn in st.sysConns:
      st.sysConnectFailed(ev)
    else:
      st.linkConnectFailed(ev)
  of IoEventKind.evResponse:
    if ev.conn in st.sysConns:
      st.sysResponse(ev.conn, ev.tag, move ev.outcome)
    else:
      st.linkResponse(ev.conn, ev.tag, move ev.outcome)
  of IoEventKind.evSubscribe:
    st.servedSubscribe(ev)
  of IoEventKind.evUnsubscribe:
    st.servedUnsubscribe(ev)
  of IoEventKind.evSubscription:
    st.linkSubscription(ev)
  of IoEventKind.evSubscriptionEnd:
    st.linkSubscriptionEnd(ev)
  of IoEventKind.evEvent:
    st.linkEvent(ev)
  of IoEventKind.evPublishResult:
    st.publishResult(ev)
  of IoEventKind.evPublishFailed:
    # [SPEC RUNTIME §7.3 l.1148-1150] A failure for one subscriber route does
    # not change the publisher's result: it is recorded and the event dropped
    # for that route (G165: an oversized one closed that connection).
    st.diagnoseOf(
      st.servedConsumer(ev.conn),
      onSessionFault,
      "a publication was not delivered",
      "a publication of " & ev.pubFailEvent & " was not delivered on connection " &
        $ev.conn & ": " & supplied(ev.pubFailMsg, st.servedBy(ev.conn)),
    )
  of IoEventKind.evLocalFailure:
    if isServed(ev.conn):
      st.diagnoseOf(
        st.servedConsumer(ev.conn),
        onSessionFault,
        "a failure of the transport",
        "transport: " & supplied(ev.localMsg, st.servedBy(ev.conn)),
      )
    elif ev.conn in st.sysConns:
      st.sysLocalFailure(ev)
    else:
      st.linkLocalFailure(ev)
  else:
    discard

proc makesReady(st: State, m: Msg): bool =
  ## [G1431] The Module Loader's answer that an instance is realized, for an attempt that
  ## is still wanted: what remains is `ready`. Any other answer is a failure or starts a
  ## cleanup, which waits for nothing.
  if m.kind != mkLoaderReply or m.loaderReply.kind != lrActive or st.ldr.lost or
      m.job notin st.ldr.calls:
    return false
  let call = st.ldr.calls.getOrDefault(m.job)
  call.kind == lcRealize and not call.attempt.isNil and
    not (call.attempt.cancelled or call.attempt.expired or call.attempt.failed)

proc handle(st: State, m: sink Msg) {.gcsafe.} =
  var m = m
  if st.putsAside and st.makesReady(m):
    let later = move m
    st.putAside(
      proc() =
        st.handle(later)
    )
    return
  case m.kind
  of mkRequest:
    if m.request.kind == rqLinkCall:
      # [DECISIONS G276] A link call needs no decisions (the provider side
      # authorizes): its payload moves into the I/O command, copied nowhere.
      st.linkCall(m.request)
      return
    # [I85] The request's decisions stay with it while it is parked.
    let saved = st.op
    inc st.arrivals
    st.op = OpCtx(q: m.request, came: st.arrivals)
    st.handle(m.request)
    st.op = saved
    st.checkBinding()
    st.checkSystemBinding()
    st.checkBootstrap()
    return
  of mkBound, mkInitialized, mkDestroyed, mkJobDone, mkCompleted, mkApplied,
      mkLoaderReply:
    dec st.busy
    st.jobClock = getMonoTime()
  of mkCallDone, mkDiagnostic, mkAsync, mkCallJobDone, mkDeferredIdle, mkEvaluated,
      mkRcHandled, mkIo, mkHostEnded, mkLockAsked, mkSubEndDone, mkSysCallDone,
      mkHandoffVerified, mkFacadeProcEnded:
    discard
  case m.kind
  of mkBound:
    var a: Attempt
    if st.attempts.pop(m.job, a):
      st.bound(a, move m.bound)
  of mkInitialized:
    var a: Attempt
    if st.attempts.pop(m.job, a):
      st.initialized(a, m.res, m.context)
  of mkDestroyed:
    st.destroyed(m.job)
  of mkCallDone:
    st.callLeft(m.provider, m.route, m.ticket)
  of mkDiagnostic:
    # The identifier says whose route it is, its record kept or not (`newRouteId`).
    if m.open or m.ofRoute.startsWith(AdmissionRoutePrefix):
      st.diagnoseOpen(m.news, m.cause, m.text, m.times, m.warn)
    else:
      st.diagnose(m.text, m.warn)
  of mkAsync:
    st.asyncEvent(m)
  of mkCallJobDone:
    dec st.callBusy
    st.callClock = getMonoTime()
    st.callMoved = st.callClock
    let a = st.asyncCalls.getOrDefault(m.target)
    if a != nil:
      a.executing = false
      st.maybeForget(a)
  of mkSysCallDone:
    let a = st.asyncCalls.getOrDefault(m.target)
    if a != nil:
      a.executing = false
      st.maybeForget(a)
  of mkCompleted:
    let a = st.asyncCalls.getOrDefault(m.target)
    if a != nil:
      a.completing = false
      st.maybeForget(a)
  of mkDeferredIdle:
    var owner: AsyncRec
    for a in st.asyncCalls.values:
      if a.deferred == m.target:
        owner = a
    let (provider, route, ticket) = finishDeferred(m.target)
    st.callLeft(provider, route, ticket)
    if owner != nil:
      owner.deferred = nil
      st.maybeForget(owner)
  of mkEvaluated:
    st.evaluated(m.job, m.evaluated)
  of mkRcHandled:
    st.rcHandled(m.target)
  of mkSubEndDone:
    st.reportDone(m.job)
  of mkApplied:
    st.applied(m.job, m.res)
  of mkLoaderReply:
    st.loaderReplied(m.job, move m.loaderReply)
  of mkIo:
    st.ioEvent(move m.io)
  of mkHostEnded:
    let h = cast[Host](m.host)
    st.hostEnded(h, m.hostEnd)
    dropHost(h) # the message's
  of mkLockAsked:
    let h = cast[Host](m.host)
    st.lockAsked(h)
    dropHost(h) # the message's
  of mkFacadeProcEnded:
    st.facadeProcEnded(m.facadeProvider, m.facadeRun, m.facadeHow)
  of mkHandoffVerified:
    st.handoffVerified(m.job, m.verified)
  of mkRequest, mkJobDone:
    discard
  st.settle()

proc sessionExpired(st: State, s: Session) =
  ## [Rev R1; TRN-0317; TRANSPORT l.966-979] A session ends with the decision
  ## it was bound to, also after its route was renewed, in `endRoute`'s order:
  ## its served invocations learn the end under their ticket's lock and end
  ## (`endByRoute`: an admitted one unanswered, TRANSPORT_ERROR at its
  ## consumer, RUNTIME l.1271), the session terminates, and only then are they
  ## marked cancelled. The route stays as it is, and a later session gets the
  ## renewed decision.
  var calls: seq[CallRef] # ending one may drop it from the session
  for c in s.calls.values:
    calls.add(c)
  for c in calls:
    let a = st.asyncCalls.getOrDefault(c)
    if a != nil and a.ticket != nil:
      withLock a.ticket.lock:
        a.ticket.endCode = ord(ecNotAuthorised)
  for c in calls:
    let a = st.asyncCalls.getOrDefault(c)
    if a != nil and not a.terminal:
      st.endByRoute(a)
  when defined(lcnTestHooks):
    endOrderPause(calls.len)
  for c in st.sv.terminate(s):
    markSent(asyncOf(c))
  for c in calls:
    let a = st.asyncCalls.getOrDefault(c)
    if a != nil:
      st.cancelInvocation(a)
  when defined(lcnTestHooks):
    endOrderPause(calls.len)

proc checkTransported(st: State, now: MonoTime) =
  ## [Rev R17] Expired tickets are deleted (TRANSPORT l.945, l.1043); sessions
  ## past their decision terminate; draining sessions past their deadline
  ## close.
  let mono = st.monoNow
  st.tickets.sweep(mono)
  var spent: seq[string]
  for id, m in st.material:
    if mono >= m.expires:
      spent.add(id)
  for id in spent:
    st.dropMaterial(id)
  var due: seq[Session]
  for s in st.sv.sessions.values:
    if not s.ended and s.endsAt.isSome and mono >= s.endsAt.get:
      due.add(s)
  for s in due:
    st.sessionExpired(s)
  st.sv.checkDrains(now)
  while st.causeDue.len > 0 and st.causeDue.peekFirst.causeUntil.get(now) <= now:
    st.causeOver(st.causeDue.popFirst)
  st.cutLinks(now)

proc nextTransported(st: State): Opt[MonoTime] =
  ## The next of those, on the real monotonic clock.
  var t = st.sv.nextDrain()
  if st.causeDue.len > 0:
    let d = st.causeDue.peekFirst.causeUntil.get(getMonoTime())
    if t.isNone or d < t.get:
      t = Opt.some(d)
  for l in st.cuts:
    if t.isNone or l.cutAt.get < t.get:
      t = l.cutAt
  template monoAt(ns: int64): MonoTime =
    getMonoTime() + initDuration(nanoseconds = max(ns - st.monoNow, 0))

  var first = st.tickets.nextExpiry()
  for s in st.sv.sessions.values:
    if not s.ended and s.endsAt.isSome:
      if first.isNone or s.endsAt.get < first.get:
        first = s.endsAt
  if first.isSome:
    let d = monoAt(first.get)
    if t.isNone or d < t.get:
      t = Opt.some(d)
  t

proc retryLocks(st: State, now: MonoTime) =
  ## [G275; plan R6] Once a restart lock held after an unclean end can be
  ## taken, the earlier host is gone: the realization is `absent`, committed.
  ## [G357; SPEC RUNTIME l.3637] A stop a completed shutdown left `stopping`
  ## completes then (`unloaded`). [G275 amended; 4b-4 plan R26] Its
  ## `pending` permission settings then settle, published after that commit.
  st.nextLockTry = now + initDuration(seconds = 1)
  var freed: seq[Inst]
  for x in st.instances.values:
    var pruned = st.pruneGroupHosts(x)
    if x.prevHost:
      let soloFree =
        (not x.groupHosted or x.soloHosted) and lockFree(st.cfg.workDir, x.id)
      let soloOk = (not x.soloHosted and x.groupHosted) or soloFree
      var allGroupLocksFree = true
      var keptGroupLocks: seq[string]
      for lk in x.groupLocks:
        if lockExistsAndFree(groupLockPath(st.cfg.workDir, lk)):
          pruned = true
        else:
          # As at the opening, a name whose file is missing stays, and holds nobody.
          if fileExists(groupLockPath(st.cfg.workDir, lk)):
            allGroupLocksFree = false
          keptGroupLocks.add(lk)
      if pruned:
        x.groupLocks = keptGroupLocks
      if soloOk and allGroupLocksFree and not x.hasUnconfirmedGroupHost:
        x.prevHost = false
        if x.state == msStopping:
          st.completeStop(x)
        else:
          st.commit(x)
        freed.add(x)
      elif pruned:
        st.locksPruned()
    elif pruned:
      st.locksPruned()
  for x in freed:
    st.settleSettings(x)

proc checkDeadlines(st: State) =
  var now = getMonoTime()
  if st.storeFailed and now >= st.nextStoreTry:
    st.retryStore()
    now = getMonoTime()
  if now >= st.nextLockTry:
    st.retryLocks(now)
  st.checkEvaluations(now)
  st.checkStarvation(now)
  st.snapshots.reclaim(now)
  st.expireRoutes()
  st.checkTransported(now)
  st.checkSystem()
  st.checkExecutions()
  st.retrySettlements(now)
  for a in st.records:
    if not a.terminal and a.deadline.isSome and now >= a.deadline.get:
      # [SPEC INTERFACE l.2016-2027] TIMEOUT, without waiting for the provider.
      st.endCall(a, failure(ecTimeout, "the call timed out"), okTimeout)
  if st.ldr.configure != nil and st.ldr.checking and st.ldr.cannotStart.isNone and
      now >= st.ldr.deadline:
    st.loaderCheckExpired()
  var hungLeft = false
    ## [G1436] an initialization is over its time, its host still there
  for x in st.instances.values:
    let a = x.attempt
    if a != nil and a.phase in {apBind, apInit, apRealize} and not a.expired and
        not a.cancelled and not a.failed and now >= a.deadline:
      # [SPEC RUNTIME §3.4 l.628-633] The attempt can no longer make the
      # instance ready; the module code still running is not interrupted.
      st.failAttempt(
        a, Failure(kind: fkStartupTimeout, reason: "the startup deadline passed")
      )
      a.expired = true
      if a.ticket != nil:
        a.ticket.cancelled.store(true)
      if a.phase == apRealize:
        # [SPEC RUNTIME l.633; G269] A Module Host still initializing is ended
        # at once; the Loader's `realize` then fails and nothing remains.
        x.endHost("the startup deadline passed")
    st.endHungInit(x, now)
    hungLeft = hungLeft or x.initOver(now)
    if a != nil and a.phase == apReadyPending:
      if now >= a.deadline:
        st.failAttempt(
          a, Failure(kind: fkStartupTimeout, reason: "the startup deadline passed")
        )
        a.expired = true
        st.abandon(a)
      elif not st.storeFailed or now >= st.nextStoreTry:
        # [IMPL] `ready` is written again (I82).
        st.promote(a)
    let run = x.apply
    if run != nil and not run.expired and now >= run.deadline:
      st.applyExpired(x)
    if run != nil and run.hostKill.isSome and now >= run.hostKill.get:
      run.hostKill = Opt.none(MonoTime)
      x.endHost("the configuration hook did not return in time") # [G269]
    if x.state == msStopping and x.stopDeadline.isSome and now >= x.stopDeadline.get:
      # [SPEC RUNTIME l.575-577; G61 replaced (P5a)] `stopping` stays, with
      # `cleanup-timeout`; a hosted instance's host is ended, after which the
      # Loader's `release` succeeds and the stop completes `unloaded`.
      st.diagnose(st.overrunNote(x))
      st.recordOverrun(x, "the stop deadline passed")
  if hungLeft and st.shuttingDown and not st.shutdownDone:
    st.shutdownStep() # [G1436] what waited for such a start is released
  if st.shuttingDown and not st.shutdownDone and now >= st.shutdownDeadline:
    # [SPEC RUNTIME l.3702, l.3732; P5a M11] Release is initiated for every
    # realization not yet released, the ordering and the authority's hold
    # for renewals no longer held (l.3731; a Loader that owns a realization
    # or runs a call stays `ready` and bound, R3);
    # then every instance still `stopping` records `cleanup-timeout` and its
    # forced cleanup is requested. Shutdown completes with that recorded
    # cleanup failure.
    for x in st.shutdownOrder():
      if st.releasable(x, expiry = true):
        st.stopInstance(x, nil, keepIntent = true)
    for x in st.shutdownOrder():
      if x.state == msStopping:
        st.recordOverrun(x, "the shutdown grace period passed")
    for x in st.instances.values:
      # [G269; SPEC RUNTIME l.3732] Every Module Host left is ended; its
      # release completes after shutdown, before `close`.
      x.endHost("the shutdown grace period passed")
    st.finishShutdown()

proc nextDeadline(st: State): Opt[MonoTime] =
  var t = Opt.none(MonoTime)
  template consider(d: MonoTime) =
    if t.isNone or d < t.get:
      t = Opt.some(d)

  if st.ldr.configure != nil and st.ldr.checking and st.ldr.cannotStart.isNone:
    consider(st.ldr.deadline)
  for x in st.instances.values:
    let a = x.attempt
    if a != nil and a.phase in {apBind, apInit, apRealize} and not a.expired and
        not a.cancelled and not a.failed:
      consider(a.deadline)
    if a != nil and a.phase == apRealize and a.initUntil.isSome:
      # [G1436] Once it is over: what `endHungInit` waits for may wake nobody.
      let now = getMonoTime()
      consider(
        if x.initOver(now):
          now + InitLook
        else:
          a.initUntil.get
      )
    if a != nil and a.phase == apReadyPending:
      consider(a.deadline)
      consider(
        if st.storeFailed:
          st.nextStoreTry
        else:
          getMonoTime()
      )
    if x.state == msStopping and x.stopDeadline.isSome:
      consider(x.stopDeadline.get)
    if x.apply != nil and not x.apply.expired:
      consider(x.apply.deadline)
    if x.apply != nil and x.apply.hostKill.isSome:
      consider(x.apply.hostKill.get)
    if x.prevHost:
      consider(st.nextLockTry)
  if st.storeFailed:
    consider(st.nextStoreTry)
  if st.writeOwed:
    consider(st.writeOwedSince + SharedWriteBound) # [G1397]
  if st.unsettled.len > 0:
    consider(st.nextSettleTry)
  if st.shuttingDown and not st.shutdownDone:
    consider(st.shutdownDeadline)
  for a in st.asyncCalls.values:
    if not a.terminal and a.deadline.isSome:
      consider(a.deadline.get)
  let starving = st.starvationDeadline()
  if starving.isSome:
    consider(starving.get)
  for p in st.pendings.values:
    if not p.done:
      consider(p.deadline)
  let e = st.nextExpiry()
  if e.isSome:
    consider(e.get)
  let r = st.snapshots.nextReclaim()
  if r.isSome:
    consider(r.get)
  let x = st.nextExecution()
  if x.isSome:
    consider(x.get)
  let tr = st.nextTransported()
  if tr.isSome:
    consider(tr.get)
  let sy = st.nextSystem()
  if sy.isSome:
    consider(getMonoTime() + initDuration(nanoseconds = max(sy.get - st.monoNow, 0)))
  if st.heldHints > 0 and st.heldDue.isSome:
    consider(
      getMonoTime() + initDuration(nanoseconds = max(st.heldDue.get - st.monoNow, 0))
    )
  t

# Opening ------------------------------------------------------------------------

const
  UncleanEnd = "the Runtime ended without completing shutdown"
  StopAcrossRuns = "the stop did not complete before the previous run ended"

proc restore(st: State, snap: Snapshot) =
  ## [SPEC RUNTIME §9.3 l.3364-3370; IMPL] The retained instances, each with
  ## its id, provider id, record, intent, intent revision, origin and failure
  ## (RUN-0646), and a revision past every value exposed before (l.3370): the
  ## epoch's first. No direct realization survives the previous process (the
  ## store lock is the evidence: its open file description is the holder, so
  ## no second open reaches here while a direct cleanup is outstanding, and
  ## `close` refuses while module code runs), so its cleanup is complete; a
  ## hosted one's may not be until its restart lock is free (G275).
  ##
  ## [SPEC RUNTIME l.3606, l.3634-3637; IMPL-DECISION G357 (TF-58 interim)]
  ## `loaded` and `ready` records restore as `error` with `host-terminated`:
  ## the envelope ended without ordering their cleanup. A `stopping` record
  ## does so too after an unclean end (no completed-shutdown record: a crash,
  ## or a v1 store); its enforced classification goes. After a completed
  ## shutdown its cleanup was ordered and forced (l.3732): the stop completes
  ## now (`unloaded`, l.576), or for a hosted one whose lock is still held,
  ## when it is free (`retryLocks`), `stopping` with `cleanup-timeout` till then.
  var heldAtOpening = Opt.none(seq[string]) # asked once, by the first that needs it
  for s in snap.instances:
    let x = Inst(
      id: s.instance,
      record: s.record,
      providerId: s.providerId,
      created: s.created,
      state: s.state,
      failure: s.failure,
      revision: (st.epoch shl 32) + 1,
      intent: s.intent,
      packagePin: s.packagePin,
      packageSelection: s.packageSelection,
      groupLocks: s.groupLocks,
      groupHosted: s.groupHosted,
      soloHosted: s.soloHosted,
      neverStarted: s.neverStarted,
      stateFloor: s.stateFloor,
        # [G726] `activeSigner` stays none until this run's first handoff
    )
    if s.intent == inRequested:
      x.intentRevision = s.intentRevision
      x.intentOrigin = s.origin
      x.startReceipt = s.startReceipt
    let soloHeld =
      s.record.strategy == stHostedDynamic and (not s.groupHosted or s.soloHosted) and
      not lockFree(st.cfg.workDir, x.id)
    var keptGroupLocks: seq[string]
    var groupHeld = false
    var waitsFor: seq[string]
    var groupLocks = s.groupLocks
    if s.groupHosted and s.state in {msLoaded, msStopping, msError}:
      # [IMPL-DECISION G1465] A start stores a name before its Loader call, and the
      # call may join a host that another member's start made meanwhile. An older build
      # stored that host's name when the start had ended well, this one before the
      # member's initialization (G1525). So a member of a start that had not, takes every
      # group's lock that is held. All are of hosts of the earlier run.
      if heldAtOpening.isNone:
        heldAtOpening = Opt.some(heldGroupLocks(st.cfg.workDir))
      for lk in heldAtOpening.get:
        if lk notin groupLocks:
          groupLocks.add(lk)
    for lk in groupLocks:
      # [AMEND RUNTIME §9.3; C3-C7] Across an unclean restart, prune a group
      # lock ONLY when the lock file exists AND flock succeeds. A missing or
      # still-held `grp-<uuid>.lock` stays unpruned (fail closed).
      if lockExistsAndFree(groupLockPath(st.cfg.workDir, lk)):
        continue
      keptGroupLocks.add(lk)
      if not fileExists(groupLockPath(st.cfg.workDir, lk)):
        # Missing file keeps `groupLocks` non-empty (blocking state transfers),
        # without marking `prevHost` forever if the user merely starts fresh.
        discard
      else:
        groupHeld = true
        waitsFor.add(groupLockPath(st.cfg.workDir, lk))
    x.groupLocks = keptGroupLocks
    let held = soloHeld or groupHeld
    if s.state in {msLoaded, msReady} or
        (s.state == msStopping and not snap.completedShutdown):
      # [SPEC RUNTIME l.3634 (RUN-1194, RUN-1195)] An unclean end: `error`
      # with `host-terminated`, intent and origin kept (G193 replaced).
      x.state = msError
      x.failure = Opt.some(Failure(kind: fkHostTerminated, reason: UncleanEnd))
    elif s.state == msStopping:
      x.enforced = s.enforced
      if held:
        if x.failure.isNone or x.failure.get.kind != fkCleanupTimeout:
          x.failure = Opt.some(Failure(kind: fkCleanupTimeout, reason: StopAcrossRuns))
      else:
        x.state = msUnloaded
        x.failure = x.takeEnforced()
    if held:
      # [G275, amends G193 for hosts; plan R6] Its Module Host may outlive the
      # previous run: nothing is realized for it until the lock can be taken.
      x.prevHost = true
      if soloHeld:
        waitsFor.add(lockPath(st.cfg.workDir, x.id))
      st.diagnose(
        x.id & " waits until these restart lock files are free: " & waitsFor.join(", ") &
          ". A Module Host of the previous run, or a process that its module started, " &
          "may still hold them; a file that this user cannot open counts as held"
      )
      st.nextLockTry = getMonoTime() + initDuration(seconds = 1)
    # [G178] Created in an earlier process: its next exposure is a change.
    x.seen = true
    x.seenState = x.state
    when defined(lcnTestHooks):
      x.tableState = x.state
    st.enters(x)
    st.putFacts(x)
  for r in snap.retired:
    st.tombstones[r.instance] = r.stateAssignment
    let left = st.unconfirmed(r.hostLocks)
    if left.len > 0:
      st.leftLocks[r.instance] = left
    if r.facts.isSome:
      st.kept[r.instance] = r.facts.get
    if r.purgedAt.isSome:
      st.purged[r.instance] = r.purgedAt.get
  for p in snap.purged:
    st.purgedNames[p.assignment] = p.purgedAt
  st.retirements = snap.retirements
  st.createKeys = snap.createKeys

proc restoreConfigs(st: State): Opt[string] =
  ## [SPEC CONFIG §7 l.253-259; I87] Each configurable instance's state from
  ## its side record, nothing re-accepted or re-validated (CFG-0048,
  ## CFG-0131). A missing record, or one that does not hold the binding its
  ## instance record names, refuses the open, naming the instance: the
  ## instance cannot keep its identity without it (CFG-0029).
  for x in st.instances.values:
    if not x.configurable:
      continue
    let data = st.store.getSide(ConfigSide, x.id).valueOr:
      return
        Opt.some("the configuration of instance " & x.id & " cannot be read: " & error)
    if data.isNone:
      return Opt.some("the configuration of instance " & x.id & " is missing")
    x.config = configOf(data.get, x.record.configuration.get).valueOr:
      return Opt.some(
        "the configuration of instance " & x.id & " cannot be restored: " & error
      )
  Opt.none(string)

proc restoreSettings(st: State): Opt[string] =
  ## [SPEC RUNTIME l.2471, l.2519-2528; I93 (R6, R17)] Each instance's
  ## settings from its `prm` side record, its revision and status kept; the
  ## store must agree with the selection, fail closed [IMPL]: a record with no
  ## profile selected, or one naming a permission the profile does not define
  ## or constraints it does not admit, refuses the open, naming the instance
  ## (accepted settings are never dropped silently). No realization survives
  ## the previous process, so a `pending` one settles now (`applied`, or
  ## `failed` for an inactive definition), before anything is exposed and
  ## with no event. [G275 amended; owner batch C 11; 4b-4 plan R26] A hosted
  ## instance whose restart lock is still held keeps its `pending` settings
  ## until the lock is taken (`retryLocks`): a Module Host of the previous
  ## run may still hold the old access (RUNTIME l.2528). An instance with
  ## no record was created without a profile: it gets the default (the
  ## Loader: its construction's minimum). What changed is written back.
  let stored = st.store.listSide(PrmSide).valueOr:
    return Opt.some("the permission settings cannot be read: " & error)
  if not st.profiled:
    if stored.len > 0:
      return Opt.some(
        "the state store holds permission settings, but no permission profile is selected"
      )
    return Opt.none(string)
  for x in st.instances.values:
    let data = st.store.getSide(PrmSide, x.id).valueOr:
      return Opt.some(
        "the permission settings of instance " & x.id & " cannot be read: " & error
      )
    var write = data.isNone
    if data.isNone:
      x.settings = initialSettings(
        if x.id == LoaderInstanceId:
          st.profile.minimum
        else:
          newSeq[PermissionSetting]()
      )
    else:
      x.settings = settingsOf(data.get).valueOr:
        return Opt.some(
          "the permission settings of instance " & x.id & " cannot be restored: " & error
        )
      if st.profile.checkSettings(x.settings.permissions).isErr:
        return Opt.some(
          "the permission settings of instance " & x.id &
            " name a permission the selected profile does not define as saved"
        )
      let to = x.settings.settled(st.remainsOf(x), st.profile, x.record.placement)
      if to.isSome:
        x.settings.application = to.get
        write = true
        if to.get == saFailed and x.state == msUnloaded:
          x.failure = Opt.some(Failure(kind: fkPermissionEnforcementFailed))
    if write:
      let bytes = prmBytes(x.settings).valueOr:
        return Opt.some(
          "the permission settings of instance " & x.id & " cannot be encoded: " & error
        )
      st.store.putSide(PrmSide, x.id, bytes).isOkOr:
        return Opt.some(
          "the permission settings of instance " & x.id & " cannot be written: " & error
        )
  Opt.none(string)

proc selectProfile(st: State): Opt[EngineError] =
  ## [I93; G279] The selected permission profile, this thread's copy, and the
  ## protected initial settings checked against it: ascending names, defined
  ## and conforming, every one enforced by an active point (G280).
  if st.cfg.permissions == nil:
    return Opt.none(EngineError)
  st.profile = build(st.cfg.permissions)
  checkProfile(st.profile).isOkOr:
    return Opt.some(
      engineError(ecInvalidParams, "the permission profile is not valid: " & error)
    )
  for e in st.cfg.initialSettings:
    let what =
      "the initial permission settings of " &
      (if e.instance.len > 0: "instance " & e.instance
      else: "module " & e.module)
    if st.profile.checkSettings(e.permissions).isErr:
      return Opt.some(engineError(ecInvalidParams, what & " are not valid"))
    for p in e.permissions:
      if not st.profile.activeIn(p.permission):
        return Opt.some(
          engineError(
            ecInvalidParams, what & " name " & p.permission & ", which is not enforced"
          )
        )
  Opt.none(EngineError)

proc load(st: State): Opt[EngineError] =
  ## [IMPL] Before any request (DECISIONS I82): the store is locked and read,
  ## the identity checked [G192 interim (TF-27)], the instances restored, a
  ## new revision epoch computed and everything written back. Without
  ## `storeDir` only the identity is set.
  let refused = st.selectProfile()
  if refused.isSome:
    return refused
  if st.cfg.storeDir.isNone:
    st.runtimeId = st.cfg.runtimeInstanceId
    return Opt.none(EngineError)
  let (store, snap) = openStore(st.cfg.storeDir.get).valueOr:
    return Opt.some(engineError(ecModule, "the state store cannot be opened: " & error))
  st.store = store
  st.shared.storeWasNew.store(store.wasNew, moRelease) # [G1002]
  template fail(code: ErrorCode, message: string) =
    st.store.close()
    return Opt.some(engineError(code, message))

  var stored = 0'u64
  if snap.isSome:
    if st.cfg.runtimeInstanceId.len > 0 and
        st.cfg.runtimeInstanceId != snap.get.runtimeInstanceId:
      fail(
        ecInvalidParams, "the configuration names another Runtime than its state store"
      )
    st.runtimeId = snap.get.runtimeInstanceId
    stored = snap.get.epoch
  elif st.cfg.runtimeInstanceId.len > 0:
    st.runtimeId = st.cfg.runtimeInstanceId
  else:
    st.runtimeId = newRuntimeInstanceId()
  # [IMPL] The epoch passes the stored one and the wall clock, so a revision
  # of this start exceeds any exposed before, even from a run whose last
  # writes were lost or a store restored from a backup (RUN-0632).
  st.epoch = max(stored + 1, uint64(max(getTime().toUnix, 0)))
  if st.epoch > RevisionMask:
    fail(ecModule, "the revision epoch is exhausted")
  if snap.isSome:
    st.restore(snap.get)
  var known = initHashSet[string]()
  for id in st.instances.keys:
    known.incl(id)
  var retired = initHashSet[string]()
  for id in st.tombstones.keys:
    retired.incl(id)
  # [I96; owner's condition 4 (batch F item 21)] A retired target keeps its
  # `xfer` record with its tombstone: `logosctl state purge` reads it.
  let reaped = st.store.reapSides(known, retired).valueOr:
    fail(ecModule, "the state store cannot be read: " & error)
  for id in reaped:
    st.diagnose("removed the side records of unknown instance " & id)
  let xfers = st.store.listSide(XferSide).valueOr:
    fail(ecModule, "the state store cannot be read: " & error)
  for (id, data) in xfers:
    let rec = xferOf(data).valueOr:
      fail(ecModule, "the transfer record of " & id & " is malformed: " & error)
    if id in st.instances:
      st.xfers[id] = rec
  let lost = st.restoreConfigs()
  if lost.isSome:
    st.releaseConfigs()
    fail(ecModule, lost.get)
  let disagree = st.restoreSettings()
  if disagree.isSome:
    st.releaseConfigs()
    fail(ecModule, disagree.get)
  st.store.write(st.snapshot()).isOkOr:
    st.releaseConfigs()
    fail(ecModule, NotPersisted & ": " & error)
  Opt.none(EngineError)

proc ioSink(ev: sink IoEvent, ctx: pointer) {.nimcall, gcsafe, raises: [].} =
  ## [I90; plan §2.1] Every event of the transport I/O thread goes to the
  ## Runtime thread's inbox, in order; never blocks. Dropped once the port
  ## closes (`freeEngine`).
  let s = cast[ptr Shared](ctx)
  var ev = ev
  if not s.tport.closing:
    s.post(Msg(kind: mkIo, io: move ev))
  else:
    wipe(ev) # [DECISIONS G276]

proc hostEndSink(ctx: pointer, h: Host, e: HostEnd) {.nimcall, gcsafe, raises: [].} =
  ## [R27; plan §2.3] Supervision thread: a Module Host ended. Posted before
  ## the Loader can report anything that follows from the end; the message
  ## holds a reference, dropped on the Runtime thread (or by `freeEngine`).
  let s = cast[ptr Shared](ctx)
  retain(h)
  s.post(
    Msg(
      kind: mkHostEnded,
      host: h,
      hostEnd: HostEndNote(
        orderly: e.orderly,
        byRuntime: e.byRuntime,
        endedBecauseOfPeer: e.endedBecauseOfPeer,
        memberAlone: e.memberAlone,
        lost: e.carrierLost,
        how: (if e.exited: "exit status " else: "signal ") & $e.status,
        clean: e.exited and e.status == 0,
        groupName: e.groupName,
        groupGen: e.groupGen,
        operatorStopped: e.operatorStopped,
      ),
    )
  )

proc lockSink(ctx: pointer, h: Host) {.nimcall, gcsafe, raises: [].} =
  ## [IMPL-DECISION G1525] The Loader's thread: `h`'s member waits for `lockAsked`.
  retain(h)
  cast[ptr Shared](ctx).post(Msg(kind: mkLockAsked, host: h))

func endpointBase(cfg: EngineConfig): string =
  ## [C36] `runtime.endpoint_dir`, by default `<work_dir>/endpoints`.
  if cfg.endpointDir.len > 0:
    cfg.endpointDir
  else:
    cfg.workDir / "endpoints"

proc startTransportFor(s: ptr Shared, cfg: EngineConfig): Opt[EngineError] =
  ## [I90; plan §2.3; G125 (b)] On the Runtime thread at open, when some routing
  ## rule selects local transport, Module Hosts are enabled, or remote transport
  ## is active: the endpoint directory (skipped when starting exclusively for
  ## in-process remote, which uses socketless virtual endpoints and anonymous
  ## `socketpair` legs), then the I/O thread. A failure fails the open.
  let inProcOnly =
    not anyTransported(cfg.routing) and s.hosts == nil and cfg.remote.isSome and
    cfg.remote.get.driver.inProcess
  if not inProcOnly:
    let base = endpointBase(cfg)
    try:
      if not dirExists(base):
        createDir(base)
        when defined(posix):
          setFilePermissions(base, {fpUserRead, fpUserWrite, fpUserExec})
        protectEndpointBase(base).isOkOr:
          return Opt.some(engineError(ecModule, "the endpoint directory: " & error.msg))
    except OSError, IOError:
      return Opt.some(
        engineError(
          ecModule, "the endpoint directory cannot be made: " & getCurrentExceptionMsg()
        )
      )
    checkEndpointBase(base).isOkOr:
      return Opt.some(engineError(ecModule, "the endpoint directory: " & error.msg))
  if s.hosts != nil:
    # [G273] Every host's loop reports as the Runtime's own does, and orders
    # for a hosted connection go to its host.
    let hs = cast[HostSupervisor](s.hosts)
    hs.setIoSink(ioSink, s)
    s.tport.setHosted(submitHosted, hs)
  s.tport.ensureStarted(ioSink, s).isOkOr:
    return Opt.some(engineError(ecModule, "the transport cannot start: " & error))
  Opt.none(EngineError)

proc passEnd(st: State): bool =
  ## [IMPL-DECISION G1431] The messages put aside in this pass, in the order they came;
  ## one state write for what they and the changes before them did; then what each accepted
  ## change permits. True when there was anything to do: something may wait again then.
  if st.aside.len == 0 and not st.writeOwed:
    return false
  let aside = move st.aside
  st.together = st.putsAside
  for message in aside:
    message()
  st.writeGathered()
  if aside.len > 0:
    st.followPrerequisites()
    st.followRealizations()
  true

func asksForState(m: Msg): bool =
  ## [G1431] A request, or an answer that lets one go on: whoever asks sees what has
  ## happened, so the changes before it are written first.
  m.kind notin {
    mkLoaderReply, mkBound, mkInitialized, mkDestroyed, mkJobDone, mkApplied,
    mkHostEnded, mkCallDone, mkDiagnostic, mkCallJobDone, mkCompleted, mkDeferredIdle,
    mkRcHandled, mkSubEndDone, mkFacadeProcEnded,
  }

proc runtimeLoop(s: ptr Shared) =
  var first: Msg
  try:
    first = s.inbox.recv()
    when defined(lcnTestHooks):
      s.inboxLenForTests -= 1
  except Exception:
    return
  doAssert first.kind == mkRequest and first.request.kind == rqConfigure
  let cfg = first.request.config
  # [IMPL] 128 random bits per start keep every name this engine makes apart
  # from every earlier one (RUNTIME l.2560, l.3084-3086; I82).
  var rnd: array[16, byte]
  doAssert urandom(rnd), "no system randomness"
  var prefix = ""
  for b in rnd:
    prefix.add(toHex(int(b), 2).toLowerAscii)
  let st = State(
    shared: s,
    cfg: cfg,
    realizer: newRealizer(cfg.workDir, cfg.stateRoot),
    authorizer:
      initAuthorizer(cfg.policy, prefix, cfg.limits.effective.openDiagnosticsKept),
    prefix: prefix,
    ctx: pinnedContext(),
    clock: cfg.clock,
    budget: (if cfg.revisionBudget == 0: DefaultRevisionBudget else: cfg.revisionBudget),
    limits: cfg.limits.effective,
    snapshots: initSnapshots(cfg.limits.effective),
    sv: newServed(s.tport, endpointBase(cfg)),
    groupRegistry: newSharedGroupRegistry(cfg.hostGroups),
    hostGroupEventHook: cfg.onHostGroupEvent,
    hostGroupEventData: cfg.hostGroupEventData,
    openAdmissionDisabled: cfg.openAdmissionOff,
  )
  defer:
    if not st.groupRegistry.isNil:
      st.groupRegistry.destroy()
      st.groupRegistry = nil
  for reg in cfg.statics:
    if reg.binding == LoaderBindingId or reg.module == LoaderModuleName:
      # [IMPL-DECISION G246] Only the bootstrap mechanism holds the Loader's
      # registration, so bootstrap is non-recursive (BOOTSTRAP l.292, K4).
      first.request.reply.answer(
        Reply(
          error: Opt.some(
            engineError(
              ecInvalidParams,
              "the static registration names the reserved Module Loader",
            )
          )
        )
      )
      s.finished = true
      return
  if anyTransported(cfg.routing) or s.hosts != nil or
      (cfg.remote.isSome and cfg.remote.get.driver.start != nil):
    # [Rev R10] A Module Host may serve or call through local transport.
    # [G414] A remote route's local leg reaches a direct provider through its
    # served endpoint.
    let failed = startTransportFor(s, cfg)
    if failed.isSome:
      first.request.reply.answer(Reply(error: failed))
      s.finished = true
      return
  let failed = st.load()
  if failed.isSome:
    first.request.reply.answer(Reply(error: failed))
    s.finished = true
    return
  # [G412, 5-7b] The configuration's records, under the identity the store settled.
  let rs = cfg.remote.get(RemoteSetup())
  st.remote = configRecords(st.runtimeId, rs.listeners, rs.exports)
  st.remoteAvailable = rs.driver.start != nil
  st.facadeFreshnessMs =
    if rs.facadeFreshnessMs > 0: rs.facadeFreshnessMs else: DefaultFacadeFreshnessMs
  st.maxContinuationHops =
    if rs.maxContinuationHops > 0:
      rs.maxContinuationHops
    else:
      DefaultMaxContinuationHops
  for fc in rs.facades:
    for y in st.instances.values:
      if y.providerId == fc.provider:
        first.request.reply.answer(
          Reply(
            error: Opt.some(
              engineError(
                ecInvalidParams,
                "facade provider " & fc.provider &
                  " collides with local provider of instance " & y.id,
              )
            )
          )
        )
        s.finished = true
        return
    st.facades[fc.provider] = newFacade(fc)
    if st.cfg.facts != nil:
      discard st.cfg.facts.putFacade(fc.provider, fc.module)
    for k, ex in st.remote.exports.mpairs:
      if ex.provider == fc.provider and ex.module.len == 0:
        ex.module = fc.module
  # [plan §2.6 step 1] The bootstrap mechanism's one registration.
  discard st.realizer.registerStatic(loaderStaticRegistration())
  st.side = s.side
  if cfg.authority.isSome:
    st.caRoot = toDigest(caRoots().contract)
  if s.hosts != nil and not sandboxSupported():
    # [G996; Fable's Track B fixes recheck, point 1] Why the Loader will not
    # advertise `sandbox`, once per start: a `sandbox` start is then refused
    # (NOT_AUTHORISED under an authority, `loader-unsupported-strategy`
    # without) before any Module Host could say why.
    st.diagnose(
      "the sandbox placement is not offered here: " & sandboxUnsupportedReason()
    )
  st.ldr.configure = first.request.reply
  st.establishLoader()
  st.checkLoader()
  st.inPass = true
  while not st.done:
    while true:
      var got: tuple[dataAvailable: bool, msg: Msg]
      try:
        got = s.inbox.tryRecv()
      except Exception:
        break
      if not got.dataAvailable:
        break
      when defined(lcnTestHooks):
        s.inboxLenForTests -= 1
      if st.writeOwed and not st.shuttingDown and got.msg.asksForState:
        discard st.passEnd()
      when defined(lcnTestHooks):
        doAssert not st.hasOutcomes,
          "[G1431] a pass ended before an accepted change began"
        let o = st.orchestrator
        doAssert o.isNil or st.instances.getOrDefault(o.id) == o,
          "[G1431] the orchestration instance was never made"
      st.handle(move got.msg)
      st.followPrerequisites()
      st.followRealizations()
      if st.done:
        break
      if (st.writeOwed or st.aside.len > 0) and
          getMonoTime() - st.writeOwedSince >= SharedWriteBound:
        # [G1397, G1431] a steady stream of messages does not put it off
        discard st.passEnd()
    if st.done:
      break
    # [G1431] Before the deadlines: no attempt fails because its turn was put off.
    var again = st.aside.len > 0 and st.passEnd()
    st.checkDeadlines()
    st.followPrerequisites()
    st.followRealizations()
    st.checkBinding()
    st.checkSystemBinding()
    st.checkLoader()
    st.checkBootstrap()
    if st.passEnd():
      again = true
    # [G1370] After what may change the answer to a hint that waits: nothing
    # wakes this thread again for a change made in this pass.
    st.checkHeldHints()
    if st.done:
      break
    st.compactRoutes()
    if not again:
      # [G1431] What the write let begin may already ask for the next one.
      when defined(lcnTestHooks):
        discard s.waitedForTests.fetchAdd(1)
      s.bell.wait(st.nextDeadline())
  if st.aside.len > 0:
    discard st.passEnd() # those that still wait for an answer are refused
  # Idle workers leave; one still inside module code keeps its thread.
  for i in 0 ..< s.spawned:
    try:
      s.jobs.send(Job(kind: jkQuit))
    except Exception:
      discard
  for i in 0 ..< s.callSpawned:
    try:
      s.calls.send(CallJob(kind: cjQuit))
    except Exception:
      discard
  for i in 0 ..< s.evalSpawned:
    try:
      s.evals.send(EvalJob(kind: ejQuit))
    except Exception:
      discard
  if s.renewSpawned:
    try:
      s.renewals.send(EvalJob(kind: ejQuit))
    except Exception:
      discard
  if s.sysSpawned:
    try:
      s.sysCalls.send(CallJob(kind: cjQuit))
    except Exception:
      discard
  if s.handoffSpawned:
    try:
      s.handoffs.send(HandoffJob(quit: true))
    except Exception:
      discard
  for i in 0 ..< s.rcSpawned:
    try:
      s.rcJobs.send(RcJob(kind: rjQuit))
    except Exception:
      discard
  st.releaseConfigs()
  for x in st.instances.values:
    for g in x.formerGroupHosts:
      dropGroup(g)
    x.formerGroupHosts.setLen(0)
  st.liveGroupCreationDefs.clear()
  st.unwire()
  if not st.groupRegistry.isNil:
    st.groupRegistry.destroy()
    st.groupRegistry = nil
  st.store.close()
  if st.bootOpen:
    while st.bootChan.tryRecv()[0]:
      discard
    st.bootChan.close()
    st.bootOpen = false
  st.linksStopped()
  st.sv.removeAll() # [plan §2.9] what is still present
  s.finished = true

proc runtimeMain(s: ptr Shared) {.thread.} =
  markRuntimeThread()
  runtimeLoop(s)
  releaseOwner() # [I90] the transport's owner thread is leaving
  releasePerThread() # after the loop's locals are gone

# The engine handle ------------------------------------------------------------------

proc freeEngine(e: Engine) =
  ## Every thread but the transport I/O thread has left. [I90; plan §2.9] That
  ## one stops first, once no port call is inside; the sink drops what it
  ## reports after that, so nothing then sends to any channel or rings the bell.
  closeSupervisor(cast[HostSupervisor](e.hosts)) # a failed open's
  e.hosts = nil
  closeTransport(e.tport)
  freeTransportPorts(e.tport)
  while true:
    # [plan §2.3] What came after the Runtime thread left: a host's end
    # holds a reference.
    var got: bool
    var m: Msg
    try:
      (got, m) = e.inbox.tryRecv()
    except Exception:
      break
    if not got:
      break
    if m.kind in {mkHostEnded, mkLockAsked}:
      dropHost(cast[Host](m.host))
  e.inbox.close()
  e.jobs.close()
  e.calls.close()
  e.evals.close()
  e.renewals.close()
  e.sysCalls.close()
  e.handoffs.close()
  e.rcJobs.close()
  e.closeSlots()
  deinitLock(e.slotLock)
  deinitLock(e.remoteLock)
  freeBell(e.bell)
  freeAuditLog(e.audit)
  freeSideTable(e.side)
  when defined(lcnTestHooks):
    if e.ownFaults:
      freeLoaderFaultBox(e.faults)
  deallocShared(e)

proc joinAll(e: Engine) =
  ## The Runtime thread has left, and asked every worker to.
  joinThread(e.runtime)
  for i in 0 ..< e.spawned:
    joinThread(e.workers[i])
  for i in 0 ..< e.evalSpawned:
    joinThread(e.evalWorkers[i])
  if e.renewSpawned:
    joinThread(e.renewWorker)
  if e.sysSpawned:
    joinThread(e.sysWorker)
  if e.handoffSpawned:
    joinThread(e.handoffWorker)
  for i in 0 ..< e.callSpawned:
    joinThread(e.callWorkers[i])
  for i in 0 ..< e.rcSpawned:
    joinThread(e.rcWorkers[i])

proc openEngine*(cfg: EngineConfig): Result[Engine, EngineError] =
  ## Starts the Runtime thread with `cfg`; with `storeDir`, opens and restores
  ## the persistent state first (`load`). Static registrations whose table is
  ## invalid were rejected by `checkStaticRegistration` before this. A Runtime
  ## identity has 1 to 128 UTF-8 bytes (§9.2) and may be left empty only with
  ## a store. INVALID_PARAMS for a configuration the store refuses, MODULE_ERROR
  ## for a store that cannot be used; nothing is left running.
  let id = cfg.runtimeInstanceId
  if not (id.len in 1 .. 128 and isValidUtf8(id)) and
      not (id.len == 0 and cfg.storeDir.isSome):
    return err(engineError(ecInvalidParams, "invalid runtime instance id"))
  if cfg.authority.isSome and cfg.authority.get.instance.len == 0:
    return err(engineError(ecInvalidParams, "the authority policy names no instance"))
  # [IMPL-DECISION G61, amended 2026-11-14; SPEC RUNTIME l.628] finite and
  # positive.
  if cfg.loaderStartupDeadline <= DurationZero or
      cfg.loaderStartupDeadline > MaxLoaderStartupDeadline:
    return err(
      engineError(
        ecInvalidParams,
        "the Module Loader's startup deadline is not above zero and at most an hour",
      )
    )
  # [SPEC INTERFACE §4.5.1 l.3104; IF-02, I88] one setting, at least 128.
  let depth = (if cfg.maxPayloadDepth == 0: DefaultMaxDepth else: cfg.maxPayloadDepth)
  if depth < MinMaxDepth or depth > DefaultMaxDepth:
    return err(
      engineError(
        ecInvalidParams,
        "the payload depth is outside " & $MinMaxDepth & ".." & $DefaultMaxDepth,
      )
    )
  # [IMPL-DECISION G254; I90] Rules built in code get the decode checks.
  checkRules(cfg.routing, unixStreamSupported()).isOkOr:
    return err(engineError(ecInvalidParams, "routing: " & error))
  var cfgNorm = cfg
  if cfgNorm.hostGroups.len > 0:
    when not (defined(posix) or defined(windows)):
      return err(
        engineError(
          ecInvalidParams, "host_groups is only supported on POSIX and Windows hosts"
        )
      )
    else:
      if cfgNorm.moduleHost.isNone:
        return err(engineError(ecInvalidParams, "host_groups requires module_host"))
      var progNames = initHashSet[string]()
      for p in cfgNorm.hostPrograms:
        progNames.incl(p.name)
      var forbidden = initHashSet[string]()
      forbidden.incl(LoaderModuleName)
      forbidden.incl(AuthorityModule)
      forbidden.incl("logos_package_manager")
      let prof =
        if cfgNorm.permissions != nil:
          cfgNorm.permissions()
        else:
          NoProfile
      var validatedGroups: seq[HostGroupDef]
      for g in cfgNorm.hostGroups:
        let vg = validateHostGroupDef(g, prof, true, progNames, forbidden).valueOr:
          return err(engineError(ecInvalidParams, "host_groups: " & error))
        validatedGroups.add(vg)
      checkCrossGroupUniqueness(validatedGroups).isOkOr:
        return err(engineError(ecInvalidParams, "host_groups: " & error))
      cfgNorm.hostGroups = validatedGroups
  var tcfg = cfg.transport.get(defaultTransportConfig())
  tcfg.maxPayloadDepth = depth # [G241] one payload depth for every decoder
  tcfg.terminationDrain = 0
    # [plan §2.8] the Runtime decides every call before it terminates a session
  for i, (instance, bytes) in cfg.protectedInputs:
    # [IMPL-DECISION G400] What the host configuration checks, for a
    # configuration built in code.
    if instance.len == 0 or instance.len > 128 or bytes.len == 0 or
        bytes.len > MaxProtectedInputBytes:
      return
        err(engineError(ecInvalidParams, "protected_inputs: an entry is out of bounds"))
    for j in 0 ..< i:
      if cfg.protectedInputs[j][0] == instance:
        return err(
          engineError(
            ecInvalidParams, "protected_inputs: " & instance & " has two entries"
          )
        )
  let tp = newTransportPorts(tcfg).valueOr:
    return err(engineError(ecInvalidParams, "transport: " & error))
  let e = createShared(Shared)
  e.tport = tp
  e.audit = newAuditLog(cfg.callRecords, cfg.admissionCallRecords)
  e.audit.setSink(cfg.callRecordSink, cfg.callRecordSinkData)
  e.clock = cfg.clock
  e.limits = cfg.limits.effective
  e.evaluationDeadline = cfg.evaluationDeadlineOf
  e.payloadDepth = depth
  e.inbox.open()
  e.jobs.open()
  e.calls.open()
  e.evals.open()
  e.renewals.open()
  e.sysCalls.open()
  e.handoffs.open()
  e.rcJobs.open()
  e.bell = newBell()
  e.side = newSideTable()
  for (instance, bytes) in cfg.protectedInputs:
    # [G400] Before any thread starts, kept until the table is freed; the
    # entries were checked before anything was made.
    discard e.side.addProtected(instance, bytes)
  if cfg.moduleHost.isSome:
    # [plan §2.3; G265] Its threads start with the first spawn.
    e.hosts = newSupervisor(cfg.moduleHost.get, cfg.moduleHostEnv, cfg.allowCoreDumps)
    for p in cfg.hostPrograms:
      # [G1121] Index i is `cfg.hostPrograms[i]` (`hostProgramIndex`).
      discard addProgram(cast[HostSupervisor](e.hosts), p.path, p.env, p.disclaim)
    setEndNotify(cast[HostSupervisor](e.hosts), hostEndSink, cast[pointer](e))
    setLockNotify(cast[HostSupervisor](e.hosts), lockSink, cast[pointer](e))
    setAbandon(cast[HostSupervisor](e.hosts), abandonCall)
  when defined(lcnTestHooks):
    e.ownFaults = cfg.loaderFaults.isNil
    e.faults = (if e.ownFaults: newLoaderFaultBox() else: cfg.loaderFaults)
  initLock(e.slotLock)
  initLock(e.remoteLock)
  if cfg.remote.isSome:
    e.remote = cfg.remote.get.driver
  try:
    createThread(e.runtime, runtimeMain, e)
  except ResourceExhaustedError:
    doAssert false, "cannot start the Runtime thread"
  let r = e.call(Request(kind: rqConfigure, config: cfgNorm))
  if r.error.isSome:
    e.joinAll()
    e.freeEngine()
    return err(r.error.get)
  ok(e)

when defined(lcnTestHooks):
  proc forceReleaseForTests*(e: Engine, instance: string): Result[void, EngineError] =
    ## [AMEND RUNTIME §10.2; C3-C5] Test hook: issues `lmRelease(force = true)`
    ## for `instance`'s live realization so tests can verify pending-force retry
    ## behavior end-to-end through the Runtime.
    let r = e.call(
      Request(kind: rqTransportHook, reason: "force-release", instance: instance)
    )
    if r.error.isSome:
      return err(r.error.get)
    ok()

  proc occupyForTests*(e: Engine, ms: int) =
    ## Test hook: the Runtime thread is busy for `ms` with this one
    ## message, so what is sent meanwhile is handled in the same pass of its loop.
    discard
      e.call(Request(kind: rqTransportHook, reason: "occupy", generation: uint64(ms)))

  proc evaluationsForTests*(e: Engine): int =
    ## Test hook: the evaluations that run now, those nobody waits for any more
    ## included, and those that wait for a place.
    int(e.call(Request(kind: rqTransportHook, reason: "evaluations")).generation)

  proc waitsForTests*(e: Engine): int =
    ## Test hook: how often the Runtime thread has had nothing to do and waited, for
    ## a message or its next deadline.
    e.waitedForTests.load

  proc changesInOneWriteForTests*(e: Engine): int =
    ## [G1397] The most changes that one state write covered so far, of those that
    ## waited for a shared one.
    e.mostSharedForTests.load

  proc holdPassForTests*(e: Engine) =
    ## Test hook [G1431]: what is posted until `endPassForTests` is handled in one pass of
    ## the Runtime thread, in the order it is posted, however slow the machine is.
    e.onePassForTests.store(false)
    e.post(
      Msg(
        kind: mkRequest, request: Request(kind: rqTransportHook, reason: "until-posted")
      )
    )

  proc atTurnsForTests*(e: Engine, then: proc() {.nimcall, gcsafe, raises: [].}) =
    ## Test hook [G1431]: `then` runs on the Runtime thread where the messages put aside in
    ## this pass have their turns, before those of the messages posted later.
    e.post(
      Msg(
        kind: mkRequest,
        request: Request(
          kind: rqTransportHook,
          reason: "at-turns",
          generation: uint64(cast[uint](then)),
        ),
      )
    )

  proc ownedForTests*(e: Engine): int =
    ## [SPEC RUNTIME l.3945 at 513c8faa] The realizations requested so far whose ownership
    ## the store had by then. One that it did not have ends the process (`checkOwnedForTests`).
    e.ownedSeenForTests.load

  proc postedForTests*(e: Engine): int =
    ## The messages that wait for the Runtime thread.
    e.inboxLenForTests.load

  proc endPassForTests*(e: Engine) =
    e.post(
      Msg(
        kind: mkRequest, request: Request(kind: rqTransportHook, reason: "bound-again")
      )
    )
    e.onePassForTests.store(true)

  proc shutdownInOnePassForTests*(e: Engine, ends: int) =
    ## Test hook: requests the shutdown and returns at once. The pass of the
    ## Runtime thread's loop that begins the stops also handles the next `ends`
    ## ends of releases, and one state write covers them all, however slow the
    ## machine is: the thread waits first until all three messages are posted, then
    ## for those ends. Once per engine, as a shutdown is.
    let ended = e.releasesForTests.load + ends
    e.post(
      Msg(
        kind: mkRequest, request: Request(kind: rqTransportHook, reason: "until-posted")
      )
    )
    e.post(Msg(kind: mkRequest, request: Request(kind: rqRequestShutdown)))
    e.post(
      Msg(
        kind: mkRequest,
        request: Request(
          kind: rqTransportHook, reason: "until-released", generation: uint64(ended)
        ),
      )
    )
    e.onePassForTests.store(true)

  proc breakMemberCarrierForTests*(
      e: Engine, instance: string
  ): Result[void, EngineError] =
    ## [AMEND RUNTIME §9.3.19; Rule 5] Test hook: closes one group member's
    ## carrier without killing the shared Module Host.
    let r = e.call(
      Request(kind: rqTransportHook, reason: "break-member-carrier", instance: instance)
    )
    if r.error.isSome:
      return err(r.error.get)
    ok()

  proc strayOrderForTests*(e: Engine, instance: string): Result[void, EngineError] =
    ## Test hook (G1432): an order for a session that `instance`'s host never had.
    let r =
      e.call(Request(kind: rqTransportHook, reason: "stray-order", instance: instance))
    if r.error.isSome:
      return err(r.error.get)
    ok()

  proc groupPidForTests*(e: Engine, instance: string): string =
    ## Test hook: returns the OS PID of `instance`'s GroupHost (empty if solo).
    e.call(Request(kind: rqTransportHook, reason: "group-pid", instance: instance)).id

  proc groupLockForTests*(e: Engine, instance: string): string =
    ## Test hook: returns the `grp-<uuid>.lock` filename of `instance`'s GroupHost.
    e.call(Request(kind: rqTransportHook, reason: "group-lock", instance: instance)).id

  proc closeSessionsForTests*(e: Engine, route: string): Result[void, EngineError] =
    ## A test hook (4b-2 plan §4.1): the provider side closes every session of
    ## `route` at once; the caller sees a lost connection (TF-15).
    let r =
      e.call(Request(kind: rqTransportHook, reason: "close-sessions", route: route))
    if r.error.isSome:
      return err(r.error.get)
    ok()

  proc holdHellosForTests*(e: Engine, on: bool): Result[void, EngineError] =
    ## A test hook (core-pm-stop): while `on`, the Hello of every connection
    ## to a provider, the engine's own endpoint's or a Module Host's
    ## (`io_hello`), waits with no verdict, as from a provider that never
    ## answers; the consumer's own connect wait runs. Ending the hold judges
    ## the Hellos still open, in order. System endpoints are not held.
    let r = e.call(
      Request(kind: rqTransportHook, reason: "hold-hellos", generation: uint64(ord(on)))
    )
    if r.error.isSome:
      return err(r.error.get)
    ok()

  proc heldHellosForTests*(e: Engine): int =
    ## A test hook (core-pm-stop): how many Hellos `holdHellosForTests` holds
    ## now. A connection's goes once its close is reported; the engine's own
    ## endpoint reads nothing while a Hello waits for its verdict, so it
    ## reports none until then.
    int(e.call(Request(kind: rqTransportHook, reason: "held-hellos")).generation)

  proc failNextConnectForTests*(
      e: Engine, cause: ConnectFailure
  ): Result[void, EngineError] =
    ## A test hook (4b-2 plan §4.1, [Rev R15]): the next materialization of a
    ## transported route fails with `cause`, as if the I/O thread reported it
    ## (K12: one process cannot fake another uid).
    let r = e.call(
      Request(
        kind: rqTransportHook, reason: "connect-fault", generation: uint64(ord(cause))
      )
    )
    if r.error.isSome:
      return err(r.error.get)
    ok()

  # [Tier 5 step 5-6a-2; plan §10.2] The system-service binding's hooks.

  type
    SystemBindingView* = object
      state*: string ## "" with no binding, else `bsPending`, `bsReady` or `bsInvalid`
      failures*: int ## its Hellos that failed
      path*: string ## its system-service endpoint
      established*: bool ## the engine's session to it is established

    HandoffResult* = object
      done*: bool ## the request has resumed
      ok*: bool
      result*: seq[byte] ## the encoded response map
      code*: ErrorCode
      message*: string
      order*: int ## its place among the requests resumed, from 1

  proc sysHook(e: Engine, reason: string, generation = 0'u64): Reply =
    e.call(Request(kind: rqTransportHook, reason: reason, generation: generation))

  proc systemBindingForTests*(e: Engine): SystemBindingView =
    let r = e.sysHook("sys-state")
    SystemBindingView(
      state: r.id, failures: int(r.generation), path: r.name, established: r.pending
    )

  proc refuseSystemHellosForTests*(e: Engine, on: bool) =
    ## Every Hello on a system-service endpoint is refused while `on`.
    discard e.sysHook("sys-refuse", (if on: 1'u64 else: 0'u64))

  proc failNextSystemHelloForTests*(e: Engine, cause: ConnectFailure) =
    ## The engine client's next Hello fails with `cause` before anything is
    ## sent, as a failed peer check would; its ticket goes as for any failure.
    discard e.sysHook("sys-fault", uint64(ord(cause)))

  proc lastSystemTicketForTests*(e: Engine): seq[byte] =
    ## The ticket the engine's client was last given, for a test that presents
    ## it again.
    e.sysHook("sys-ticket").bytes

  proc issueSystemTicketForTests*(
      e: Engine, systemPurpose = true
  ): Result[seq[byte], EngineError] =
    ## A live ticket of the current binding; without `systemPurpose`, one whose
    ## record states no system-service purpose.
    let r = e.sysHook("sys-issue", (if systemPurpose: 0'u64 else: 1'u64))
    if r.error.isSome:
      return err(r.error.get)
    ok(r.bytes)

  proc requestHandoffForTests*(
      e: Engine, package, version, module: string, timeoutMs: int
  ): uint64 =
    ## `requestHandoff` with a deadline `timeoutMs` from now; returns its handle.
    e.call(
      Request(
        kind: rqTransportHook,
        reason: "sys-handoff",
        instance: package,
        route: version,
        module: module,
        generation: uint64(max(timeoutMs, 0)),
      )
    ).generation

  proc handoffOutcomeForTests*(e: Engine, id: uint64): HandoffResult =
    let r = e.sysHook("sys-outcome", id)
    if r.pending:
      return HandoffResult()
    if r.id == "ok":
      return HandoffResult(
        done: true, ok: true, result: r.bytes, order: int(r.invalidations)
      )
    HandoffResult(
      done: true,
      code: ErrorCode(int(r.generation)),
      message: r.name,
      order: int(r.invalidations),
    )

  proc withdrawHandoffForTests*(e: Engine, id: uint64) =
    discard e.sysHook("sys-withdraw", id)

  proc closeSystemSessionsForTests*(e: Engine): int =
    ## The provider side closes every system-service session at once.
    int(e.sysHook("sys-close").generation)

  proc systemRequestsSentForTests*(e: Engine): int =
    ## The handoff Requests the engine has sent on its session.
    int(e.sysHook("sys-sent").generation)

  proc loseRcForTests*(
      e: Engine, instance: string, id: uint64
  ): Result[void, EngineError] =
    ## A test hook (G225): `instance`'s active Runtime Control subscription `id`,
    ## or every one for 0, is lost, as one past a bound is, whatever its
    ## binding is doing.
    let r = e.call(
      Request(
        kind: rqTransportHook, reason: "lose-rc", instance: instance, generation: id
      )
    )
    if r.error.isSome:
      return err(r.error.get)
    ok()

  proc moduleHostForTests*(e: Engine, instance: string): Host =
    ## A test hook (plan §2.3, R20): `instance`'s Module Host, with a
    ## reference the caller drops (`dropHost`); nil when it has none. The
    ## supervision hooks (`holdEnd`, `breakCarrier`, `pidOf`) act on it.
    let r =
      e.call(Request(kind: rqTransportHook, reason: "module-host", instance: instance))
    if r.subs.len > 0:
      cast[Host](r.subs[0])
    else:
      nil

  proc asyncCallsForTests*(e: Engine): int =
    ## A test hook: the asynchronous calls prepared and not yet freed, which
    ## `MaxAsyncCalls` bounds.
    e.outstanding.load

  proc realizationForTests*(e: Engine, instance: string): string =
    ## A test hook (plan §2.3): `instance`'s realization status as
    ## `get_execution_summary` would give it (`rsCurrent`, `rsAbsent`,
    ## `rsUnknown`); empty for an unknown instance.
    e.call(Request(kind: rqTransportHook, reason: "realization", instance: instance)).id

  proc hostedEndpointForTests*(e: Engine, instance: string): string =
    ## A test hook (4b-3 plan §4.3 P-1): the path of `instance`'s hosted
    ## endpoint; empty when it serves none.
    e.call(
      Request(kind: rqTransportHook, reason: "hosted-endpoint", instance: instance)
    ).id

  proc setRemoteTicketLifeForTests*(e: Engine, ms: uint64): Result[void, EngineError] =
    ## A test hook (G414; 5-7a-3): remote route tickets issued from now on
    ## live at most `ms` (they still end with their route); 0 restores the
    ## TRANSPORT §8.1.1 60 s.
    let r =
      e.call(Request(kind: rqTransportHook, reason: "ticket-life", generation: ms))
    if r.error.isSome:
      return err(r.error.get)
    ok()

  proc openKeptForTests*(e: Engine): OpenKept =
    ## A test hook: what the Runtime holds for Open Admission consumers now.
    e.call(Request(kind: rqTransportHook, reason: "open-kept")).id.toOpenKept

  proc causesAwaitedForTests*(e: Engine): int =
    ## Test hook [G1522]: the closed links that wait for the reason of their end now.
    int(e.call(Request(kind: rqTransportHook, reason: "causes-awaited")).generation)

  proc widenRouteForTests*(e: Engine, route: string) =
    ## A test hook: `route` permits every method of its contract from now on,
    ## which no request can bring about when one is marked.
    discard e.call(Request(kind: rqTransportHook, reason: "route-widen", route: route))

  proc remoteSessionsForTests*(e: Engine, route: string): seq[seq[byte]] =
    ## A test hook (G414; 5-7a-3): the channel binding of each live remote
    ## provider session of `route`, in the order the sessions were admitted.
    let r =
      e.call(Request(kind: rqTransportHook, reason: "remote-sessions", route: route))
    for i in 0 ..< int(r.generation):
      let a = i * ChannelBindingBytes
      if a + ChannelBindingBytes <= r.bytes.len:
        result.add(r.bytes[a ..< a + ChannelBindingBytes])

  proc facadeConfigGenForTests*(e: Engine, provider: string): uint64 =
    ## A test hook (5-7b): current `configGen` of facade `provider` (0 if absent).
    e.call(Request(kind: rqTransportHook, reason: "facade-gen", instance: provider)).generation

  proc reconfigureFacadeForTests*(
      e: Engine, provider, newTargetRuntime: string, newPort: uint16 = 0
  ) =
    ## A test hook (5-7b; RUN-1046, RUN-1047, RUN-0936): reconfigures a facade's
    ## target runtime/port, bumps `configGen`, and clears reflected state.
    discard e.call(
      Request(
        kind: rqTransportHook,
        reason: "facade-reconfig",
        instance: provider,
        route: newTargetRuntime,
        generation: uint64(newPort),
      )
    )

  proc srcRouteForTests*(e: Engine, consumer, route: string): string =
    ## A test hook (G697): the engine's record of `consumer`'s remote route, as
    ## its state and its failure code; empty without one.
    e.call(
      Request(
        kind: rqTransportHook, reason: "src-route", instance: consumer, route: route
      )
    ).id

  proc srcRouteExpiryForTests*(e: Engine, consumer, route: string): uint64 =
    ## A test hook: the wall expiry in that record; 0 without one.
    e.call(
      Request(
        kind: rqTransportHook, reason: "src-route", instance: consumer, route: route
      )
    ).generation

  proc srcRemoteUseForTests*(e: Engine, consumer, route: string): uint64 =
    ## A test hook (G1368): the `valid_until` of the `remote_use_scope` decision
    ## in that record; 0 without one.
    e
      .call(
        Request(
          kind: rqTransportHook, reason: "src-route", instance: consumer, route: route
        )
      ).remoteUseUntil
      .get(0)

  proc srcRoutesForTests*(e: Engine): int =
    ## A test hook: how many records of remote routes the engine has.
    int(e.call(Request(kind: rqTransportHook, reason: "src-routes")).conn)

  proc setPackageSignerForTests*(
      e: Engine, instance, package: string, key: openArray[byte]
  ) =
    ## A test hook: `instance` runs as `package`, signed with `key`, without a
    ## Package Manager, for `invalidatePackageTrust`.
    discard e.call(
      Request(
        kind: rqTransportHook,
        reason: "package-signed",
        instance: instance,
        module: package,
        payload: @key,
      )
    )

  proc removeFacadeForTests*(e: Engine, provider: string) =
    ## A test hook (5-7b; RUN-1047): removes a facade record and ends directly-
    ## backed routes (leaving continuation-resolved routes untouched).
    discard e.call(
      Request(kind: rqTransportHook, reason: "facade-remove", instance: provider)
    )

  proc setWipeAuditForTests*(e: Engine, patterns: openArray[seq[byte]]) =
    ## A test hook (4b-3b plan §4.1; DECISIONS I92): every Module Host spawned
    ## from now on is sent `patterns` in its `init`; an audit build of the
    ## host arms its free scan with them and exits 97 at a graceful end that
    ## found one. Process-wide; empty: none.
    setWipeAudit(patterns)

  proc setErasureMissingForTests*(
      e: Engine, modes: set[RouteMode]
  ): Result[void, EngineError] =
    ## A test hook (4b-3b plan §2.6, W-10): `establish_route` treats `modes` as
    ## path kinds without erasure, so a contract that marks a payload is
    ## refused on them as before the lift (G277). Empty: none.
    var bits = 0'u64
    for m in modes:
      bits = bits or (1'u64 shl ord(m))
    let r = e.call(
      Request(kind: rqTransportHook, reason: "erasure-missing", generation: bits)
    )
    if r.error.isSome:
      return err(r.error.get)
    ok()

  proc setStartupDeadlineForTests*(e: Engine, d: Duration): Result[void, EngineError] =
    ## A test hook: the startup deadline of the attempts that begin from now
    ## on, so a case can bound one start without binding the starts before it.
    let r = e.call(
      Request(
        kind: rqTransportHook,
        reason: "startup-deadline",
        generation: uint64(d.inMilliseconds),
      )
    )
    if r.error.isSome:
      return err(r.error.get)
    ok()

  proc shutdownDeadlineForTests*(e: Engine): uint64 =
    ## A test hook [SPEC RUNTIME l.3700-3701 (RUN-1198, TXT-0311)]: the one
    ## drain deadline of the shutdown in progress, as monotonic ticks; 0
    ## before shutdown is accepted.
    e.call(Request(kind: rqTransportHook, reason: "shutdown-deadline")).generation

  proc setPolicyForTests*(e: Engine, policy: AuthzPolicy): Result[void, EngineError] =
    ## A test hook: the internal authorizer's rules from now on, so a case can
    ## name an identifier the engine allocated, such as a provider's.
    var cfg = EngineConfig()
    cfg.policy = policy
    let r = e.call(Request(kind: rqTransportHook, reason: "policy", config: cfg))
    if r.error.isSome:
      return err(r.error.get)
    ok()

  proc spoilNextTicketForTests*(e: Engine): Result[void, EngineError] =
    ## A test hook (4b-2 plan §4.1): the next materialization of a transported
    ## route connects with a ticket the provider never issued, so the
    ## provider's Hello answers ProtocolError NOT_AUTHORISED (RUN-0803).
    ## [G1000] A remote route's materialization takes it too: its local leg's
    ## Hello carries a local ticket the source side never issued.
    let r = e.call(Request(kind: rqTransportHook, reason: "spoil-ticket"))
    if r.error.isSome:
      return err(r.error.get)
    ok()

  proc endConnectingForTests*(e: Engine): Result[void, EngineError] =
    ## A test hook (G1368): the `remote_use_scope` decision of the next remote
    ## handle to connect, direct or hosted, is over by the clock when it has
    ## connected, and the engine has not looked at that yet.
    let r = e.call(Request(kind: rqTransportHook, reason: "end-connecting"))
    if r.error.isSome:
      return err(r.error.get)
    ok()

when defined(lcnTestHooks):
  export sidetable.JournalEntry

  proc loaderJournalForTests*(e: Engine): seq[JournalEntry] =
    ## A test hook (plan §2.12): each request the Module Loader served, in
    ## order, as plain values. [Rev R14] 4b-6's BCP-0021-0024 evidence.
    e.side.journalOf()

  proc setLoaderFaultsForTests*(e: Engine, f: LoaderFaults): Result[void, EngineError] =
    ## A test hook (plan §2.12): faults for the next Module Loader call of
    ## each method; with `reportFailure`, the Loader reports its own failure
    ## through its realization-bound association now.
    e.faults.setFaults(f)
    if f.reportFailure:
      let v = e.call(Request(kind: rqView, instance: LoaderInstanceId))
      if v.error.isSome:
        return err(v.error.get)
      let r = e.call(
        Request(
          kind: rqReportFailure,
          instance: LoaderInstanceId,
          attempt: v.view.attempt,
          reason: "a failure injected by the test",
        )
      )
      if r.error.isSome:
        return err(r.error.get)
    ok()

  proc diagnoseForTests*(e: Engine, text, by: string, count: int) =
    ## A test hook (DAEMON.md §12): `count` diagnostics, each holding `text`
    ## as the Runtime records text it did not write (`by` supplied it), then
    ## once they are retained.
    let line = "a diagnostic injected by the test: " & supplied(text, by)
    for _ in 0 ..< count:
      e.diagnose(line)
    # After them in the Runtime thread's order: they are retained.
    discard e.call(Request(kind: rqDiagnostics, cursor: high(uint64)))

  proc releaseLoaderStallForTests*(e: Engine) =
    ## A test hook: every Loader call held by `stall` replies.
    e.faults.releaseStall()

  proc clearLoaderFaultsForTests*(e: Engine) =
    ## A test hook for teardown: every armed fault is dropped and every held
    ## call replies.
    e.faults.clearFaults()

  proc stalledLoaderCallsForTests*(e: Engine): int =
    ## A test hook: how many Loader calls are held by `stall` now.
    e.faults.stalledCalls()

  proc confirmTerminationForTests*(e: Engine) =
    ## A test hook (plan §2.12): the protected mechanism's confirmation that
    ## the realizations a lost Loader owned are gone. Returns once they are
    ## absent and a lost Loader's release has begun.
    discard e.call(Request(kind: rqConfirmTermination))

proc newEngine*(cfg: EngineConfig): Engine =
  ## `openEngine` for a configuration without a store, which fails only for an
  ## invalid configuration or a Module Loader that cannot start (RUNTIME l.3939).
  doAssert cfg.storeDir.isNone, "a persistent engine is opened with openEngine"
  let e = openEngine(cfg)
  doAssert e.isOk, "openEngine failed: " & $e.error.code & " " & e.error.message
  e.get

template toResult(r: Reply, body: untyped): untyped =
  if r.error.isSome:
    err(r.error.get)
  else:
    ok(body)

proc create*(
    e: Engine,
    record: ModuleRecord,
    instance = "",
    origin = hostOrigin(),
    configuration = Opt.none(AcceptedConfiguration),
): Result[InstanceView, EngineError] =
  ## Creates a module instance from a resolved record; `instance` is a
  ## protected input's instance identity, or empty for a fresh one. A record
  ## that names a configuration binding comes with its accepted declaration.
  let r = e.call(
    Request(
      kind: rqCreate,
      record: record,
      instance: instance,
      origin: origin,
      configuration: configuration,
    )
  )
  r.toResult(r.view)

proc start*(
    e: Engine,
    instance: string,
    origin = hostOrigin(),
    expectedRevision = Opt.none(uint64),
): Result[InstanceView, EngineError] =
  ## [SPEC RUNTIME §9.3 start_module] Returns the resulting state.
  let r = e.call(
    Request(
      kind: rqStart,
      instance: instance,
      origin: origin,
      expectedRevision: expectedRevision,
    )
  )
  r.toResult(r.view)

proc stop*(
    e: Engine,
    instance: string,
    origin = hostOrigin(),
    expectedRevision = Opt.none(uint64),
): Result[InstanceView, EngineError] =
  ## [SPEC RUNTIME §9.3 stop_module] Returns the resulting state.
  let r = e.call(
    Request(
      kind: rqStop,
      instance: instance,
      origin: origin,
      expectedRevision: expectedRevision,
    )
  )
  r.toResult(r.view)

proc recover*(
    e: Engine, instance: string, expectedRevision: uint64, origin = hostOrigin()
): Result[InstanceView, EngineError] =
  ## [SPEC RUNTIME §9.3 recover_module] Returns the resulting state, as
  ## `start` does.
  let r = e.call(
    Request(
      kind: rqRecover,
      instance: instance,
      origin: origin,
      expectedRevision: Opt.some(expectedRevision),
    )
  )
  r.toResult(r.view)

proc reportFailure*(
    e: Engine, instance, attempt: string, reason = ""
): Result[void, EngineError] =
  ## [SPEC RUNTIME §9.3 report_failure] Through the binding of `attempt`.
  let r = e.call(
    Request(kind: rqReportFailure, instance: instance, attempt: attempt, reason: reason)
  )
  if r.error.isSome:
    err(r.error.get)
  else:
    ok()

proc view*(e: Engine, instance: string): Result[InstanceView, EngineError] =
  let r = e.call(Request(kind: rqView, instance: instance))
  r.toResult(r.view)

proc list*(e: Engine): seq[InstanceView] =
  e.call(Request(kind: rqList)).views

proc answers*(e: Engine): seq[AuthzAnswer] =
  ## The retained authorization answers, oldest first.
  e.call(Request(kind: rqAnswers)).answers

proc changes*(e: Engine): seq[StateChange] =
  ## The retained committed changes, in commit order.
  e.call(Request(kind: rqChanges)).changes

proc runtimeInstanceId*(e: Engine): string =
  e.call(Request(kind: rqIdentity)).id

proc cleanupPending*(e: Engine, instance: string): bool =
  ## [IMPL] Host and test observation: `instance` is `unloaded` or `error` and
  ## the cleanup of its previous realization has not completed, so a start or
  ## a recovery answers NOT_READY (RUNTIME §3.4 l.578, l.3403; G20). The
  ## view does not show it: an instance reaches `error` before its cleanup
  ## ends. False for an unknown instance.
  e.call(Request(kind: rqCleanup, instance: instance)).pending

proc routes*(e: Engine): seq[LogosNSRuntimeControlRouteRecord] =
  ## The route records not dropped, in creation order (host and test
  ## observation).
  e.call(Request(kind: rqRoutes)).routes

proc diagnostics*(e: Engine): seq[string] =
  ## [SPEC RUNTIME l.1149] The retained diagnostics, oldest first: dropped
  ## publications, ignored provider completions, long delivery waits.
  for d in e.call(Request(kind: rqDiagnostics)).diagnostics:
    result.add(d.text)

proc diagnosticsAfter*(
    e: Engine, cursor: uint64
): tuple[entries: seq[Diagnostic], overwritten: uint64] =
  ## [SPEC RUNTIME l.1149; I95 amended 2026-11-16] The retained diagnostics
  ## after `cursor` (the serial of the last one read; 0: none), oldest first,
  ## and how many after it the ring dropped before this read (it keeps
  ## `MaxDiagnostics`). The next cursor is the last entry's serial.
  let r = e.call(Request(kind: rqDiagnostics, cursor: cursor))
  (entries: r.diagnostics, overwritten: r.overwritten)

proc stopForAuthority*(
    e: Engine, instance: string, ending: FailureKind
): Result[InstanceView, EngineError] =
  ## [SPEC RUNTIME §10.1 l.3663-3666; plan §2.10; C26] Stops a running
  ## instance whose execution authority ended for a reason the Runtime did
  ## not see itself, as the engine does for its own (intent and origin kept,
  ## `unloaded` with `ending` as `failure`). `ending` is one of
  ## `AuthorityEndings`. Nothing happens to an instance that is not loading
  ## or ready. Settings reconciliation stops by its own path, with no
  ## classification (`profiledSettings`; G281).
  let r = e.call(Request(kind: rqStopForAuthority, instance: instance, ending: ending))
  r.toResult(r.view)

proc authorityBound*(e: Engine): (bool, uint64) =
  ## [IMPL] Host and test observation (I85): whether a Capability Authority
  ## is bound, and the binding generation, which every establishment and
  ## every loss advances.
  let r = e.call(Request(kind: rqAuthorityState))
  (r.bound, r.generation)

proc setPackagePin*(
    e: Engine,
    module, package, version: string,
    placement: string,
    persistentState = true,
): Result[void, EngineError] =
  ## [5-8 D1(b); G1139; D1-C1; RUNTIME l.3490] Protected in-process host call:
  ## sets the exact package pin and placement (`"process"` or `"sandbox"`) for
  ## `module`, affecting only subsequent `create_module` calls.
  let r = e.call(
    Request(
      kind: rqSetPackagePin,
      module: module,
      packagePin: PackagePin(package: package, version: version),
      persistentState: persistentState,
      pinPlacement: placement,
    )
  )
  if r.error.isSome:
    err(r.error.get)
  else:
    ok()

proc setHostProgram*(
    e: Engine, module: string, program: Opt[string]
): Result[void, EngineError] =
  ## [IMPL-DECISION G1126] Protected in-process host call: `module`'s Module
  ## Hosts started afterwards run `program`, one `host_programs` defines (none:
  ## the configured assignment is removed, so `module_host`). Module-wide only;
  ## a running host keeps its program; the configuration is not written.
  let r = e.call(Request(kind: rqSetHostProgram, module: module, hostProgram: program))
  if r.error.isSome:
    err(r.error.get)
  else:
    ok()

proc setHostChannel*(e: Engine, rule: HostChannelRule): Result[void, EngineError] =
  ## [IMPL-DECISION G1132; C2-C5] Actor-serialized in-process host call: upserts
  ## a module-wide host channel rule for subsequent `Ready` transitions.
  let r = e.call(Request(kind: rqSetHostChannel, channelRule: rule))
  if r.error.isSome:
    err(r.error.get)
  else:
    ok()

proc removeHostChannel*(e: Engine, name, module: string): Result[void, EngineError] =
  ## [IMPL-DECISION G1132; C2-C5] Actor-serialized in-process host call: removes
  ## module-wide host channel rules matching `(name, module)`.
  let r = e.call(Request(kind: rqRemoveHostChannel, channelName: name, module: module))
  if r.error.isSome:
    err(r.error.get)
  else:
    ok()

proc setResourceFolder*(
    e: Engine, module: string, path: Opt[string]
): Result[void, EngineError] =
  ## [IMPL-DECISION G1133; C2-C5] Actor-serialized in-process host call: sets or
  ## clears `module`'s read-only packaged resource folder for future sandboxed starts.
  let r =
    e.call(Request(kind: rqSetResourceFolder, module: module, resourceFolder: path))
  if r.error.isSome:
    err(r.error.get)
  else:
    ok()

proc updateHostGroup*(e: Engine, def: HostGroupDef): Result[uint64, EngineError] =
  ## [AMEND RUNTIME §5.3, §10.2; D32] Actor-serialized in-process host call:
  ## validates and upserts a host-group definition, returning the new registry
  ## revision.
  let r = e.call(Request(kind: rqUpdateHostGroup, hostGroupDef: def))
  if r.error.isSome:
    err(r.error.get)
  else:
    ok(r.groupRev)

proc removeHostGroup*(e: Engine, name: string): Result[uint64, EngineError] =
  ## [AMEND RUNTIME §5.3, §10.2; D32] Actor-serialized in-process host call:
  ## removes host-group `name`, stopping any live/starting members with
  ## `authority-revoked`.
  let r = e.call(Request(kind: rqRemoveHostGroup, hostGroupName: name))
  if r.error.isSome:
    err(r.error.get)
  else:
    ok(r.groupRev)

proc hostGroupStatus*(
    e: Engine, name: string
): Result[HostGroupLiveStatus, EngineError] =
  ## [IMPL-DECISION G1248; D2-C4] Actor-serialized in-process host call: returns
  ## authoritative live status and `managedInstances` for host group `name`.
  let r = e.call(Request(kind: rqHostGroupStatus, hostGroupName: name))
  if r.error.isSome:
    err(r.error.get)
  else:
    ok(r.groupStatus)

proc forceStopHostGroup*(e: Engine, name: string): Result[bool, EngineError] =
  ## [IMPL-DECISION G1248; D2-C2] Actor-serialized in-process host call: marks
  ## all live/starting members of `name` `inStopped` (`keepIntent = false`),
  ## terminates the shared GroupHost with `operatorGroupStop = true` so members
  ## finish cleanly in `msUnloaded` (never `msError`), and awaits confirmed OS
  ## process reap before returning.
  let r = e.call(Request(kind: rqForceStopHostGroup, hostGroupName: name))
  if r.error.isSome:
    return err(r.error.get)
  if r.groupHostPtr != nil:
    let g = cast[GroupHost](r.groupHostPtr)
    awaitEndGroup(g)
    dropGroup(g)
    # Wait briefly for in-flight Loader releases to commit `teardownDone` -> `msUnloaded`.
    for _ in 0 ..< 1000:
      let stRes = e.hostGroupStatus(name)
      if stRes.isErr:
        break
      let st = stRes.get
      if not st.hostAlive and st.members.len == 0:
        break
      os.sleep(5)
  ok(r.groupStopped)

proc withdrawRequest*(
    e: Engine, instance: string, revision: uint64
): Result[bool, EngineError] =
  ## [IMPL-DECISION G1499] Actor-serialized in-process host call: stops `instance` if its
  ## start is requested, its execution revision is still `revision`, and no start or
  ## recovery of it is under way. False: nothing was changed.
  let r = e.call(
    Request(
      kind: rqWithdrawRequest,
      instance: instance,
      expectedRevision: Opt.some(revision),
      origin: hostOrigin(),
    )
  )
  if r.error.isSome:
    err(r.error.get)
  else:
    ok(r.withdrawn)

proc setHostGroupHook*(
    e: Engine, hook: HostGroupEventHook, userData: pointer
): Result[void, EngineError] =
  ## [IMPL-DECISION G1248] Sets or clears the in-process host-group lifecycle hook.
  let r = e.call(
    Request(
      kind: rqSetHostGroupHook, hostGroupEventHook: hook, hostGroupEventData: userData
    )
  )
  if r.error.isSome:
    err(r.error.get)
  else:
    ok()

proc clearPackagePin*(e: Engine, module: string): Result[void, EngineError] =
  ## [5-8 D1(b); RUNTIME l.3490] Protected in-process host call: clears the
  ## runtime package pin for `module`. Never alters existing instances.
  let r = e.call(Request(kind: rqClearPackagePin, module: module))
  if r.error.isSome:
    err(r.error.get)
  else:
    ok()

proc instanceHandoff*(
    e: Engine, instance: string
): Result[InstanceHandoffInfo, EngineError] =
  ## [5-8; logosd Option 2] Protected in-process host call: returns verified
  ## package-backed handoff facts for `instance`.
  let r = e.call(Request(kind: rqInstanceHandoff, instance: instance))
  if r.error.isSome:
    err(r.error.get)
  elif r.handoff.isNone:
    err(engineError(ecModule, "missing handoff info"))
  else:
    ok(r.handoff.get)

proc upgradeInstance*(e: Engine, u: UpgradeRequest): Result[Upgraded, UpgradeRefused] =
  ## [IMPL-DECISION G1505] Protected in-process host call: a new instance of `u.module` on
  ## `u.pin` with the state of the retired instance `u.source`. It waits while the Package
  ## Manager hands the package off. An error changed nothing, unless it is `unknown`.
  let r = e.call(Request(kind: rqUpgradeInstance, upgrade: @[u]))
  if r.error.isSome:
    err(
      UpgradeRefused(
        error: r.error.get, refusal: r.refusal, movingTo: r.replacement, unknown: r.lost
      )
    )
  else:
    ok(r.upgraded)

proc replacementOf*(e: Engine, source: string): Result[Opt[string], EngineError] =
  ## [IMPL-DECISION G1505] Protected in-process host call: the live instance that the state
  ## of the retired instance `source` was moved into, if there is one.
  let r = e.call(Request(kind: rqReplacementOf, instance: source))
  if r.error.isSome:
    err(r.error.get)
  elif r.replacement.len == 0:
    ok(Opt.none(string))
  else:
    ok(Opt.some(r.replacement))

proc retiredStates*(e: Engine, module = ""): Result[seq[RetiredState], EngineError] =
  ## [IMPL-DECISION G1505] Protected in-process host call: what the retired instances of
  ## `module` left, in the order in which they were retired; of every module when it is
  ## empty, and only then also of those whose module is not known.
  let r = e.call(Request(kind: rqRetiredStates, module: module))
  if r.error.isSome:
    return err(r.error.get)
  var states = r.states
  for s in states.mitems:
    s.present = entryKind(s.dir) in {ekDir, ekLinkToDir}
  ok(states)

proc instanceFacts*(e: Engine, instance: string): Result[StateFacts, EngineError] =
  ## [IMPL-DECISION G1505] Protected in-process host call: what a retirement of the live
  ## `instance` would keep of it.
  let r = e.call(Request(kind: rqInstanceFacts, instance: instance))
  if r.error.isSome:
    err(r.error.get)
  else:
    ok(r.facts[0])

proc replaceProtectedInput*(
    e: Engine, instance: string, data: openArray[byte]
): Result[void, EngineError] =
  ## [G965] Protected in-process host call: atomically replaces
  ## `instance`'s protected realization input bytes while the instance is
  ## `unloaded` with no active transition or stop in flight, so the next
  ## `start_module` delivers the updated input.
  let r = e.call(Request(kind: rqReplaceProtected, instance: instance, payload: @data))
  if r.error.isSome:
    err(r.error.get)
  else:
    ok()

proc attachRemoteSrc*(
    e: Engine, src: pointer, hooks: RemoteSrcHooks
): Result[void, EngineError] =
  ## [IMPL-DECISION G799] The source side of the remote routes, before bootstrap.
  ## NOT_READY once a shutdown has begun: the engine never uses `src` then.
  var h = hooks
  let r =
    e.call(Request(kind: rqAttachRemoteSrc, remoteSrc: src, remoteSrcHooks: addr h))
  if r.error.isSome:
    return err(r.error.get)
  ok()

proc activateConfiguredFacade*(
    e: Engine, provider: string, run: uint64
): Result[void, EngineError] =
  ## [5-7b; RUN-1050] Marks a configured `started: true` facade locally started
  ## after its dedicated target process reached `target_ready`.
  let r = e.call(Request(kind: rqFacadeActivate, module: provider, facadeRun: run))
  if r.error.isSome:
    return err(r.error.get)
  ok()

proc updateRemoteEnrolled*(
    e: Engine, enrolled, openTrusted: seq[string]
): Result[void, EngineError] =
  ## [SPEC RUNTIME §9.3.7; RDC-F4] Updates the engine's forwarded-consumer
  ## state after a live remote trust enrollment update, and ends every
  ## source-side route whose target its list leaves out: `enrolled` under Mutual
  ## Runtime Enrollment, `openTrusted` under Open Admission.
  let r = e.call(
    Request(
      kind: rqUpdateRemoteEnrolled, enrolledRuntimes: enrolled, openTrusted: openTrusted
    )
  )
  if r.error.isSome:
    return err(r.error.get)
  ok()

proc authorizeRemoteTrust*(
    e: Engine, consumer, runtimeId, profile, action: string
): Result[void, EngineError] =
  ## [SPEC CA §3.4] Protected in-process host call: a new decision (never a
  ## cached one) on one change to the remote trust record `(runtimeId,
  ## profile)`, for the local instance `consumer`.
  let r = e.call(
    Request(
      kind: rqAuthorizeRemoteTrust,
      instance: consumer,
      authz: @[
        AuthzRequest(
          action: aaRemoteTrust,
          operation: action,
          consumer: consumer,
          target: runtimeId,
          targetRuntime: runtimeId,
          profile: profile,
          fresh: true,
        )
      ],
    )
  )
  if r.error.isSome:
    return err(r.error.get)
  ok()

proc invalidatePackageTrust*(
    e: Engine, trustBytes: openArray[byte]
): Result[void, EngineError] =
  ## [SPEC PM §4.1 l.407-410; RDC-F3] Invalidates withdrawn package signers on
  ## the Runtime thread and re-evaluates signer-dependent executions/routes.
  let r = e.call(Request(kind: rqInvalidatePackageTrust, payload: @trustBytes))
  if r.error.isSome:
    return err(r.error.get)
  ok()

proc addFacade*(e: Engine, fc: RemoteFacadeConfig): Result[void, EngineError] =
  ## [SPEC RUNTIME §9.3.10; RDC-F5] Adds a remote-module facade live. If
  ## `fc.started`, starts its target process and activates it (rolling back on
  ## failure).
  let r = e.call(Request(kind: rqAddFacade, facadeConfig: @[fc]))
  if r.error.isSome:
    return err(r.error.get)
  if fc.started:
    let d = e.remote
    if d.startFacade == nil:
      discard e.call(Request(kind: rqRemoveFacade, module: fc.provider, rebuilt: false))
      return
        err(engineError(ecModule, "remote transport is not supported by this Runtime"))
    let run = d.startFacade(d.data, fc.provider, fc.target.runtimeInstanceId).valueOr:
      discard e.call(Request(kind: rqRemoveFacade, module: fc.provider, rebuilt: false))
      return err(error)
    let act = e.activateConfiguredFacade(fc.provider, run)
    if act.isErr:
      if d.stopFacade != nil:
        d.stopFacade(d.data, fc.provider)
      discard e.call(Request(kind: rqRemoveFacade, module: fc.provider, rebuilt: false))
      return act
  ok()

proc removeFacade*(e: Engine, provider: string): Result[void, EngineError] =
  ## [SPEC RUNTIME §9.3.9 l.2953, §9.3.10; RDC-F5] Removes a remote-module
  ## facade live, tombstoning its provider id, cleaning exports/cache/routes,
  ## and stopping any dedicated facade target process.
  let r = e.call(Request(kind: rqRemoveFacade, module: provider, rebuilt: true))
  if r.error.isSome:
    return err(r.error.get)
  let d = e.remote
  if d.stopFacade != nil:
    d.stopFacade(d.data, provider)
  ok()

proc setRouting*(e: Engine, rules: seq[RoutingRule]): Result[void, EngineError] =
  ## [SPEC RUNTIME §4.2.1 l.909; RDC-F5] Replaces routing rules for subsequent
  ## route establishments without retargeting existing handles.
  let r = e.call(Request(kind: rqSetRouting, routingRules: rules))
  if r.error.isSome:
    return err(r.error.get)
  ok()

proc setOrdering*(
    e: Engine, ordering: seq[(string, string)]
): Result[void, EngineError] =
  ## [SPEC RUNTIME §3.7; RDC-F5] Replaces lifecycle ordering rules after
  ## enforcing system-instance guards and verifying acyclicity.
  let r = e.call(Request(kind: rqSetOrdering, orderingPairs: ordering))
  if r.error.isSome:
    return err(r.error.get)
  ok()

proc setStopDeadline*(
    e: Engine, module = "", instance = "", deadlineMs: Opt[uint64] = Opt.none(uint64)
): Result[void, EngineError] =
  ## [SPEC RUNTIME §10.2; RDC-F5] Updates default, module, or instance stop
  ## deadline for subsequent explicit and enforcement stops.
  let r = e.call(
    Request(
      kind: rqSetStopDeadline,
      module: module,
      instance: instance,
      stopDeadlineMs: deadlineMs,
    )
  )
  if r.error.isSome:
    return err(r.error.get)
  ok()

proc registerDeclaration*(
    e: Engine, decl: ModuleDeclaration
): Result[void, EngineError] =
  ## [SPEC CFG §7 l.256-260; RDC-F5] Registers a new non-package declaration
  ## for future `create_module` calls without mutating existing declarations.
  let r = e.call(
    Request(
      kind: rqRegisterDeclaration,
      record: decl.record,
      configuration: decl.configuration,
      persistentState: decl.persistentState,
    )
  )
  if r.error.isSome:
    return err(r.error.get)
  ok()

proc updateProvisionedConfig*(
    e: Engine, instance: string, value: openArray[byte]
): Result[void, EngineError] =
  ## [SPEC CONFIG §4 l.141; RDC-F5] The stored configuration of a declared
  ## instance for its next startup; `instance` empty: the orchestration
  ## instance's.
  let r = e.call(
    Request(kind: rqUpdateProvisionedConfig, instance: instance, payload: @value)
  )
  if r.error.isSome:
    return err(r.error.get)
  ok()

proc bootstrap*(
    e: Engine,
    instances: seq[BootstrapInstance],
    orchestration: string,
    transfers = newSeq[StateTransfer](),
): Result[InstanceView, EngineError] =
  ## [SPEC RUNTIME l.1553, §13.2, l.3939-3940] Creates `instances` and starts
  ## `orchestration`, one of them; returns once it is `ready`, or with the
  ## code its failure maps to (`checkBootstrap`). [I96] `transfers` are
  ## applied first, once; a refused one fails the bootstrap before anything
  ## starts.
  let r = e.call(
    Request(
      kind: rqBootstrap,
      bootstrap: instances,
      instance: orchestration,
      transfers: transfers,
    )
  )
  r.toResult(r.view)

proc shutdown*(e: Engine) =
  ## [SPEC RUNTIME §10.2] Host-initiated graceful shutdown; returns once every
  ## realization is released or its cleanup failure is recorded.
  discard e.call(Request(kind: rqShutdown))

proc requestShutdown*(e: Engine) =
  ## [SPEC RUNTIME §13.2] Accepts shutdown and returns without waiting.
  discard e.call(Request(kind: rqRequestShutdown))

proc awaitShutdown*(e: Engine): Result[void, EngineError] =
  ## [SPEC RUNTIME §13.2; G60] Waits for shutdown, initiated by anyone, without
  ## initiating it; the one stored result.
  let r = e.call(Request(kind: rqAwaitShutdown))
  if r.error.isSome:
    err(r.error.get)
  else:
    ok()

proc storeWasNew*(e: Engine): bool =
  ## [G1002] Whether the state store was new when this engine took its lock:
  ## it did not exist, or held nothing but the lock file.
  e.storeWasNew.load(moAcquire)

proc shutdownCompletedNow*(e: Engine): bool =
  ## [SPEC RUNTIME §13.2; G1001] Whether the shutdown sequence completed,
  ## without waiting and without initiating it. Once true, stays true.
  e.shutdownCompleted.load(moAcquire)

proc tryClose*(e: Engine): Result[void, EngineError] =
  ## Stops the Runtime thread after shutdown and frees the engine. NOT_READY,
  ## with the engine intact and running, before shutdown completed or while a
  ## worker is inside module code that may still report to it.
  if cast[HostSupervisor](e.hosts).busy:
    # [plan §2.3; R26] A Module Host or a Runtime Control request of one still
    # needs the Runtime thread.
    return err(engineError(ecNotReady, "module code is still running"))
  let r = e.call(Request(kind: rqTerminate))
  if r.error.isSome:
    return err(r.error.get)
  # [R26] No host survives the engine: any left is ended and confirmed.
  closeSupervisor(cast[HostSupervisor](e.hosts))
  e.hosts = nil
  e.joinAll()
  e.freeEngine()
  ok()

proc close*(e: Engine, patience = initDuration(seconds = 10)): bool =
  ## `tryClose`, tried again while module code is still running, for up to
  ## `patience`. False when the engine is still open.
  let until = getMonoTime() + patience
  while true:
    let r = e.tryClose()
    if r.isOk:
      return true
    if r.error.message != "module code is still running" or getMonoTime() >= until:
      return false
    sleep(1)
