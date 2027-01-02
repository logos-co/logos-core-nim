## The engine's messages and the channels that carry them: what callers on any
## thread send to the Runtime thread (`call`, `post`) and what it answers.
## Shared by `engine.nim` (the Runtime thread) and the native bindings modules
## call through (`bindings.nim`, `callside.nim`, `invoke.nim`, `events.nim`,
## `asynccall.nim`).
##
## Messages carry values only (no `ref`), so they move between threads under
## ORC and are deep-copied under refc.

{.push raises: [].}

import std/[atomics, locks, sysrand, tables, times, typedthreads]
import results
import logos_sdk_common/abi/types
import logos_sdk_common/base/[clock, testhooks]
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/outcome
import std/monotimes
import ../authority/facts
import
  ./[
    authz, bell, callaudit, configcheck, hostgroups, loaderbinding, openlog, records,
    realizer, routes,
  ]
import ./routing
from ../transport/io/api import CallOutcome, TransportConfig, IoEvent
from ./tport import TransportPorts
from ./sidetable import SideTable
from ../loader/contract import LoaderInstanceId, LoaderModuleName, LoaderBindingId
from ../permissions import ProfileSource, PermissionSetting

export
  authz, callaudit, clock, configcheck, facts, hostgroups, loaderbinding,
  openlog.OpenNews, records, realizer, routes, routing, outcome.ErrorCode,
  hashinput.Digest, LoaderInstanceId, LoaderModuleName, LoaderBindingId, ProfileSource,
  PermissionSetting

const
  DefaultStartupDeadline* = initDuration(seconds = 120)
  DefaultLoaderStartupDeadline* = initDuration(seconds = 120)
    ## [IMPL-DECISION G61, amended 2026-11-14] how long the Module Loader's own
    ## start may take, from the open through its binding checks
  MaxLoaderStartupDeadline* = initDuration(hours = 1)
    ## [IMPL] the longest, as for the host configuration's deadlines
  DefaultStopDeadline* = initDuration(seconds = 10)
  DefaultShutdownGrace* = initDuration(seconds = 10)
  DefaultCancelledStart* = initDuration(seconds = 2)
    ## [IMPL-DECISION G1436] how long the initialization of a hosted module may still
    ## run once the module is stopped; at most a fifth of the deadline of that stop
  InitLook* = initDuration(milliseconds = 200)
    ## [IMPL-DECISION G1436] how often it is looked at again when that time is over and
    ## its Module Host cannot be ended yet
  DefaultApplyDeadline* = initDuration(seconds = 120)
    ## [IMPL-DECISION G61, fourth deadline; I87] how long a live
    ## configuration application may take: expiry is destructive
  DefaultEndedRoutes* = 4096
    ## [IMPL] ended route records kept per consumer once nothing reaches them
  MaxWorkers* = 64 ## [IMPL] worker threads; more jobs wait in the queue
  FixedCallWorkers* = 64
    ## [IMPL] both call-worker pools' size, fixed (docs/HOST-CONFIG.md)
  MaxCallWorkers* {.intdefine: "lcnMaxCallWorkers".} = FixedCallWorkers
    ## [IMPL] threads that run asynchronous calls (INTERFACE §2.9), apart from
    ## the lifecycle workers so long provider calls never hold bind, init or
    ## destroy jobs; more calls wait in their queue. [5-6a-2] A test build may
    ## lower it (`test_system_binding`); no other build may change it (below).
  MaxNestedWorkers* = 64
    ## [IMPL; I88 D-d] overflow lifecycle workers, spawned one at a time while
    ## queued jobs starve behind 64 busy ones (`EngineLimits.starvationDelay`)
  MaxNestedCallWorkers* {.intdefine: "lcnMaxNestedCallWorkers".} = FixedCallWorkers
    ## [IMPL; I88 D-d] overflow call workers, the same; past them the oldest
    ## queued call is refused (`EngineLimits.refuseDelay`)
  MaxAsyncCalls* = 4096
    ## [IMPL] asynchronous calls prepared and not yet released, per engine;
    ## preparing another is MODULE_ERROR (INTERFACE l.1997-1998)
  MaxRetainedChanges* = 4096 ## [IMPL] committed state changes kept for observation
  MaxDiagnostics* = 4096 ## [IMPL] diagnostics kept for observation, oldest dropped
  DefaultRevisionBudget* = (1'u64 shl 32) - (1'u64 shl 16)
    ## [IMPL] accepting commits per instance and start; the 2^16 left over is
    ## for the commits that follow them, which must still advance (I82)
  MaxInstances* = 1024
    ## [IMPL] Runtime-known instances, retained ones included, past which
    ## `create_module` is MODULE_ERROR (BCP l.375; I82)
  EvalWorkers* = 4
    ## [IMPL] threads of the ordinary evaluation lane (I85): they call the
    ## Capability Authority's `evaluate`, apart from the lifecycle and call
    ## workers, so a CA `watch_changes` holding a call worker never delays an
    ## evaluation (CAP-0382)
  EvalQueue* = 256
    ## [IMPL] evaluations waiting for an ordinary-lane worker; one more is an
    ## admission failure, answered as an evaluation failure at once
  DefaultEvaluationDeadline* = initDuration(seconds = 5)
    ## [IMPL] how long an operation waits for its decisions (I85)
  DefaultListLimit* = 100 ## [SPEC RUNTIME l.3237] a list page without `limit`
  DefaultTransferBytes* = 1'u64 shl 30
    ## [IMPL-DECISION I96; BCP l.375] a `copy` transfer's `max_bytes`
    ## when the entry gives none: 1 GiB
  MaxTransferBytes* = 1'u64 shl 40 ## [IMPL] the largest `max_bytes`: 1 TiB
  MaxEventWorkers* = 64
    ## [IMPL-DECISION G178] threads that run Runtime Control event handlers,
    ## apart from the lifecycle, call and evaluation workers, so a slow
    ## handler never delays a start or a call; more drains wait in their queue
  MaxListLimit* = 1000 ## [SPEC RUNTIME l.3237]

when not defined(lcnTestHooks) and
    (MaxCallWorkers != FixedCallWorkers or MaxNestedCallWorkers != FixedCallWorkers):
  # [DECISIONS G493 (g); Fable §13.1] docs/HOST-CONFIG.md calls both pools fixed: only a
  # test-hook build may change their size.
  {.
    error:
      "lcnMaxCallWorkers and lcnMaxNestedCallWorkers are fixed at 64 (docs/HOST-CONFIG.md); only a test-hook build (lcnTestHooks) may set them"
  .}

func namesLoader*(id: string, rec: ModuleRecord): bool =
  ## [IMPL-DECISION G246; LOADER l.80] The Module Loader's reserved instance
  ## id, module name or static binding id: only the Runtime's bootstrap names
  ## them (host configuration, `create_module` and declarations cannot).
  id == LoaderInstanceId or rec.module == LoaderModuleName or
    (rec.strategy == stDirectStatic and rec.binding == LoaderBindingId)

testHooksMarker("plumbing")

when defined(lcnTestHooks):
  type
    LoaderFaults* = object
      ## [D27 revised 2026-11-13; plan §2.12] Faults for the next Module Loader
      ## call of each method, each taken once by the call it hits.
      reportFailure*: bool ## the Loader reports its own failure now
      garble*: set[LoaderMethod]
        ## the response is replaced by bytes that do not decode: an invalid
        ## response, the Loader's work done
      failInvocation*: set[LoaderMethod] ## MODULE_ERROR before any work
      loseReply*: set[LoaderMethod]
        ## the Loader's work done, its reply lost: MODULE_ERROR instead
      stall*: set[LoaderMethod]
        ## the Loader's work done, its reply held until `releaseStall`
      hold*: set[LoaderMethod]
        ## [G1477] held until `releaseStall` before the Loader gets the call

    LoaderFaultBoxObj = object
      lock: Lock
      cond: Cond
      faults: LoaderFaults
      stalled: int ## calls holding their reply
      releases: int ## `releaseStall` calls so far
      early: bool ## a `releaseStall` found no call held: the next one passes

    LoaderFaultBox* = ptr LoaderFaultBoxObj

  proc newLoaderFaultBox*(): LoaderFaultBox =
    result = createShared(LoaderFaultBoxObj)
    initLock(result.lock)
    initCond(result.cond)

  proc freeLoaderFaultBox*(b: LoaderFaultBox) =
    if b != nil:
      deinitCond(b.cond)
      deinitLock(b.lock)
      deallocShared(b)

  proc setFaults*(b: LoaderFaultBox, f: LoaderFaults) =
    withLock b.lock:
      b.faults.garble = b.faults.garble + f.garble
      b.faults.failInvocation = b.faults.failInvocation + f.failInvocation
      b.faults.loseReply = b.faults.loseReply + f.loseReply
      b.faults.stall = b.faults.stall + f.stall
      b.faults.hold = b.faults.hold + f.hold

  proc takeFaults*(b: LoaderFaultBox, m: LoaderMethod): LoaderFaults =
    ## The faults for one call of `m`, each taken; `reportFailure` unused.
    withLock b.lock:
      for (have, take) in [
        (addr b.faults.garble, addr result.garble),
        (addr b.faults.failInvocation, addr result.failInvocation),
        (addr b.faults.loseReply, addr result.loseReply),
        (addr b.faults.stall, addr result.stall),
        (addr b.faults.hold, addr result.hold),
      ]:
        if m in have[]:
          take[].incl(m)
          have[].excl(m)

  proc clearFaults*(b: LoaderFaultBox) =
    ## Every armed fault is dropped and every held call replies.
    withLock b.lock:
      b.faults = LoaderFaults()
      inc b.releases
      broadcast(b.cond)

  proc stallHere*(b: LoaderFaultBox) =
    ## Holds the calling worker until the next `releaseStall`, or not at all
    ## if one came while no call was held.
    withLock b.lock:
      if b.early:
        b.early = false
        return
      let gen = b.releases
      inc b.stalled
      while b.releases == gen:
        wait(b.cond, b.lock)
      dec b.stalled

  proc releaseStall*(b: LoaderFaultBox) =
    ## [IMPL] With no call held, the release is kept for the next one: a call
    ## that took its `stall` fault but was slow to reach `stallHere` (a test
    ## whose wait for the stall gave up, 4b-8's closing check) is not held for
    ## good.
    withLock b.lock:
      inc b.releases
      if b.stalled == 0:
        b.early = true
      broadcast(b.cond)

  proc stalledCalls*(b: LoaderFaultBox): int =
    withLock b.lock:
      result = b.stalled

type
  ModuleState* = enum
    ## [SPEC RUNTIME §3.4] `logos.runtime_control.state` for a local instance
    msUnloaded = "unloaded"
    msLoaded = "loaded"
    msReady = "ready"
    msStopping = "stopping"
    msError = "error"

  Intent* = enum ## [SPEC RUNTIME §9.3] `execution_state.intent`
    inUninitialized = "uninitialized"
    inRequested = "requested"
    inStopped = "stopped"

  FailureKind* = enum
    ## [SPEC RUNTIME §9.3.19 l.3605] The initial classifications, in the
    ## spec's order; `fkLoader` is `loader-` followed by the typed Module
    ## Loader error code (l.3607; I89: the bound Module Loader realizes every
    ## instance but its own). Nothing persists the ordinals: the store and
    ## Runtime Control carry the spelling.
    fkStartupTimeout = "startup-timeout"
    fkInitializationFailed = "initialization-failed"
    fkReportedByModule = "reported-by-module"
    fkHostTerminated = "host-terminated"
    fkAuthorityDenied = "authority-denied"
    fkAuthorityExpired = "authority-expired"
    fkAuthorityRevoked = "authority-revoked"
    fkAuthorityEvaluationFailed = "authority-evaluation-failed"
    fkPermissionEnforcementFailed = "permission-enforcement-failed"
    fkConfigurationMissing = "configuration-missing"
      ## [SPEC RUNTIME l.3613] no eligible configuration (CONFIG l.142-145)
    fkConfigurationIndeterminate = "configuration-indeterminate"
    fkStaticBindingMismatch = "static-binding-mismatch"
      ## [SPEC RUNTIME l.1319-1322] registration no longer supplies the binding
      ## with the retained declaration's facts
    fkPrerequisiteUnavailable = "prerequisite-unavailable"
      ## [SPEC RUNTIME l.3613] a prerequisite not ready, with no attempt in
      ## progress
    fkCleanupFailed = "cleanup-failed"
    fkCleanupTimeout = "cleanup-timeout"
    fkRemoteStateUnknown = "remote-state-unknown"
    fkOther = "other"
    fkLoader = "loader"

  Failure* = object
    kind*: FailureKind
    reason*: string ## diagnostics only; never replaces the classification
    loader*: LoaderErrorCode ## for `fkLoader`
    internal*: bool
      ## [IMPL] `reason` is the realizer's text, which may name host paths:
      ## kept for diagnostics, never stored, and disclosed by
      ## `observe.disclosedReason`'s one exception alone

  Origin* = object
    ## The authenticated requester: the host's protected input, or a module
    ## instance through its Runtime Control binding.
    host*: bool
    instance*: string

  ExecutionState* = object ## [SPEC RUNTIME §9.3] `execution_state`
    revision*: uint64
    intent*: Intent
    intentRevision*: Opt[uint64] ## exactly when intent is `requested`

  StartReceipt* = object
    ## [SPEC RUNTIME §9.3] Recorded atomically with `requested` intent when
    ## established by a keyed `start_module`.
    consumer*: string
    key*: string

  InstanceView* = object ## One committed snapshot of an instance (§9.1 l.1747-1748).
    instance*: string
    module*: string
    state*: ModuleState
    failure*: Opt[Failure]
    execution*: ExecutionState
    intentOrigin*: Origin ## the origin of `requested` intent
    startReceipt*: Opt[StartReceipt]
      ## [SPEC RUNTIME §9.3] keyed start receipt of the current `requested` intent
    stateAssignment*: Opt[string]
    primaryContract*: Opt[Digest]
    implements*: seq[Digest]
    extends*: seq[Digest] ## [G394 r13] the record's earlier contracts
    provider*: bool ## a provider view passed the §3.3 checks
    providerId*: string
      ## [SPEC RUNTIME §9.3 l.2799-2806] the instance's provider record, kept
      ## across stop and start; empty when its record expects no contract
    attempt*: string
      ## the current execution attempt; Runtime Control bindings for this
      ## realization are associated with it (report_failure)
    orchestration*: bool
      ## [SPEC RUNTIME l.178-183; G53] the instance holds the orchestration
      ## role; observation only, it grants nothing (RUN-0785)

  StateChange* = object ## one committed transition, in commit order
    serial*: uint64
    view*: InstanceView

  RcErrorCode* = enum
    ## [SPEC RUNTIME §9.3.1 l.1818-1822] `error_code`: a typed outcome a
    ## Runtime Control response carries in its `error` arm.
    recStaleRevision = "stale-revision"
    recConfigurationRejected = "configuration-rejected"
    recDeclarationUnavailable = "declaration-unavailable"

  TypedError* = object
    ## [SPEC RUNTIME §9.3.2] `error`: the code and, for `stale-revision`, the
    ## revision the Runtime holds.
    code*: RcErrorCode
    currentRevision*: Opt[uint64]

  EngineError* = object
    code*: ErrorCode
    message*: string
    typed*: Opt[TypedError]
      ## [re-pin P4a; I108] a typed Runtime Control outcome: a successful
      ## response holding the method's error arm, not an invocation error.
      ## `code` is then MODULE_ERROR, so one that reaches an invocation-error
      ## path is loud, and never `ecOk`, the parked marker

  BootstrapInstance* = object
    ## [SPEC RUNTIME §8, §13.2] One module instance of the protected bootstrap
    ## input, with its protected instance identity.
    instance*: string
    record*: ModuleRecord
    configuration*: Opt[AcceptedConfiguration]
      ## [SPEC CONFIG §2, §4] the accepted declaration, with this instance's
      ## provisioned value if any (G141); its digest is `record.configuration`
    pendingProvisioned*: Opt[seq[byte]]
      ## [5-8 D1(a)] For a package-backed instance, its configured
      ## `provisioned_configuration` bytes validated once the handoff supplies
      ## the module's configuration declaration (and used for reprovisioning).

  TransferMode* = enum
    ## [IMPL-DECISION I96; G305] How a transfer fills the replacement's fresh
    ## state assignment from the source's preserved storage (RUNTIME l.3415).
    tmMove = "move" ## the source's directory is renamed to the target's
    tmCopy = "copy" ## the source's directory is copied and left as it was

  StateTransfer* = object
    ## [SPEC RUNTIME l.3411-3418; IMPL-DECISION I96; G306] One entry of the
    ## protected `state_transfers` input: the deployment's authorization of a
    ## migration from `source` (retained or retired, not configured) into
    ## `target` (configured, new to the Runtime), applied once by bootstrap.
    source*: string
    target*: string
    mode*: TransferMode
    maxBytes*: uint64 ## `copy` only; 0: the default (`DefaultTransferBytes`)

  AuthorityPolicy* = object
    ## [SPEC RUNTIME §9; plan §2.3, §2.13] The `capability-authority` policy:
    ## protected input names the instance whose Capability Authority binding
    ## decides every module operation (DECISIONS I85).
    instance*: string ## the `logos_capability_authority` instance to bind
    evaluationDeadline*: Duration
      ## [IMPL] how long an operation waits for its decisions; 0 is
      ## `DefaultEvaluationDeadline`
    recovery*: bool
      ## [SPEC RUNTIME l.1590-1596] the derived rules also apply after a
      ## binding loss, so orchestration can recover the authority

  ModuleDeclaration* = object
    ## [G55] The one accepted declaration for a module name that
    ## `create_module` selects: protected deployment input (BCP l.372; RUNTIME
    ## l.3481-3490), a direct record.
    record*: ModuleRecord ## with no state assignment
    configuration*: Opt[AcceptedConfiguration]
      ## [SPEC CONFIG §2] the accepted declaration, never a provisioned value
      ## (RUN-0923); its digest is `record.configuration`
    persistentState*: bool
      ## [IMPL] each created instance gets a fresh state assignment
      ## (RUNTIME §8 l.1383)

  EngineLimits* = object
    ## [IMPL; I86] The engine's limits, documented in docs/HOST-CONFIG.md; 0
    ## is the default (`effective`). Only the ones of Open Admission are
    ## host-tunable (`OpenLimit`). Tests set them small.
    listResponseBytes*: int
      ## the records of one list page (RUNTIME l.3239); default 4 MiB
    snapshotsPerConsumer*: int ## retained list snapshots per consumer; default 8
    snapshotBytesPerConsumer*: int ## their storage per consumer; default 8 MiB
    snapshotsTotal*: int ## retained list snapshots in all; default 256
    snapshotBytesTotal*: int ## their storage in all; default 64 MiB
    snapshotIdle*: Duration ## a snapshot without a page expires; default 10 min
    snapshotLifetime*: Duration
      ## a snapshot expires this long after it was made; default 1 h
    endRegsPerConsumer*: int
      ## `observe_end` registrations per consumer instance (INTERFACE l.1451);
      ## default 1024
    endRegsTotal*: int ## `observe_end` registrations in all; default 16384
    rcQueue*: int
      ## [G178, G225] judged Runtime Control events waiting for one
      ## subscription's handler; one more loses the subscription; default 256,
      ## at least 2
    eventQueue*: int
      ## [G176] direct deliveries one subscription's queue holds while its
      ## handler runs on another thread; one more ends the subscription with
      ## MODULE_ERROR (INTERFACE l.1472-1473); default 1024
    eventQueueBytes*: int
      ## [G176] their copied event data; the first queued delivery is taken
      ## whatever its size; default 16 MiB
    rcUnjudged*: int
      ## [G178] events waiting for a decision before they can join one
      ## subscription's queue; one more loses the subscription; default 256
    rcHintFacts*: int
      ## [G178] distinct affected subjects one pending `inventory_changed`
      ## hint retains; past it the hint is marked overflowed; default 1024
    rcSubsPerSubscriber*: int
      ## Runtime Control subscriptions one module instance holds (until it
      ## unsubscribes them or its attempt ends); default 32
    rcSubsTotal*: int ## Runtime Control subscriptions in all; default 1024
    rcWorkersPerSubscriber*: int
      ## [G178] event workers running one subscriber's handlers at once;
      ## default 4
    rcDrainQuota*: int
      ## [G178] entries one drain of a subscription delivers before it goes
      ## behind the others; default 16
    starvationDelay*: Duration
      ## [IMPL; I88] how long queued lifecycle jobs or calls wait behind busy
      ## workers, none finishing, before one overflow worker is spawned;
      ## default 50 ms
    refuseDelay*: Duration
      ## [IMPL; I88] how long queued calls wait so with every call worker,
      ## overflow ones included, busy before the oldest is refused; default 1 s
    openMaxEvalsPerListener*: int
      ## [SPEC RUNTIME §9.3.9.1] max concurrent Open Admission CA evaluations per listener; default 16
    openMaxEvalsTotal*: int
      ## [SPEC RUNTIME §9.3.9.1] max concurrent Open Admission CA evaluations total; default 64
    openEvalRatePerSecPerListener*: int
      ## [SPEC RUNTIME §9.3.9.1] max Open Admission CA evaluations per second per listener; default 64
    openEvalRatePerSecTotal*: int
      ## [SPEC RUNTIME §9.3.9.1] max Open Admission CA evaluations per second total; default 256
    openMaxAssociationsPerListener*: int
      ## [SPEC RUNTIME §9.3.9.2] max live Open Admission Control associations per listener; default 256
    openMaxAssociationsTotal*: int
      ## [SPEC RUNTIME §9.3.9.2] max live Open Admission Control associations total; default 1024
    openMaxRoutesPerAdmission*: int
      ## [IMPL; G1355; SPEC RUNTIME §9.3.9.2 l.2990] live routes of one admission; one
      ## more `establish_route` is MODULE_ERROR; default 16
    openKeptPerAdmission*: int
      ## [IMPL; G1355; SPEC RUNTIME §9.3.9.2 l.2990] what is kept for one admission
      ## while it lives: so many replay answers, and as many ended route
      ## records; the oldest goes first; default 64
    openKeptTotal*: int
      ## [IMPL; G1355; SPEC RUNTIME §9.3.9.2 l.2990] the same for all admissions
      ## together; past it the admission that has the most loses its oldest;
      ## default 4096
    openEndedRoutesKept*: int
      ## [IMPL; G1355; SPEC RUNTIME l.3420-3426] ended route records of all admissions
      ## that ended, kept for observation; the oldest goes first; default 4096
    openIdleMs*: int
      ## [IMPL; G1356; SPEC RUNTIME §9.3.9.2 l.2990-2992] an admission with no Runtime
      ## Control request and no traffic on a session for so long ends, its
      ## routes first; default 300 000 ms
    openDiagnosticLines*: int
      ## [IMPL; G1357; SPEC RUNTIME l.3427-3440] so many diagnostics about consumers
      ## without an enrollment are lines of their own in one interval; what
      ## follows in it is counted (`openlog.nim`); default 16
    openDiagnosticIntervalMs*: int
      ## [IMPL; G1357] that interval, with one line for what was counted in it;
      ## default 60 000 ms
    openDiagnosticsKept*: int
      ## [IMPL; G1357] how many of these lines are kept for observation, beside and
      ## never instead of the others; default 256

    openPendingBytes*: int
      ## [IMPL; G1358; SPEC TRANSPORT §8.6] the Runtime Control requests of one
      ## admission that wait or run, each counted with 1 KiB of its own; past it
      ## the connection's next frame is not read; default 64 KiB
    openMaxReevals*: int
      ## [IMPL; G1359; SPEC CA §8] live admissions, and routes of theirs, evaluated
      ## again at once after a policy change; the rest wait their turn, a route
      ## until it is used; default 16
    openMaxOutgoing*: int
      ## [IMPL; G1360; SPEC TRANSPORT §8.6] Open Admission associations this Runtime
      ## has with others for its own consumers, live or being opened; default 256
    openMaxOutgoingPerConsumer*: int
      ## [IMPL; G1360; SPEC TRANSPORT §8.6] the same, of one consumer; default 64
    openControlWorkers*: int
      ## [IMPL; G1361; SPEC TRANSPORT §8.6] of the 8 workers that serve remote Runtime
      ## Control (`remoterc.nim`), those Open Admission connections may keep
      ## busy; default 4
    openEvalWorkers*: int
      ## [IMPL; G1361; SPEC TRANSPORT §8.6] of the ordinary evaluation lane's
      ## `EvalWorkers`, those evaluations for Open Admission consumers may keep
      ## busy; default 2
    openHintIntervalMs*: int
      ## [IMPL; G1370; SPEC RUNTIME l.3566-3573] a subscription to
      ## `inventory_changed` gets one hint at most in so many milliseconds for
      ## what Open Admission consumers did; default 1,000

  OpenLimit* = enum
    ## [IMPL; G1355 to G1361, G1370; SPEC RUNTIME §9.3.9.1, §9.3.9.2; TRANSPORT §8.6]
    ## The limits of Open Admission that the application configuration sets, as
    ## its `remote.open_admission` names them (docs/HOST-CONFIG.md).
    olEvals = "max_evaluations"
    olEvalsPerListener = "max_evaluations_per_listener"
    olEvalRate = "evaluations_per_second"
    olEvalRatePerListener = "evaluations_per_second_per_listener"
    olAssociations = "max_associations"
    olAssociationsPerListener = "max_associations_per_listener"
    olRoutes = "max_routes_per_admission"
    olKept = "kept_per_admission"
    olKeptTotal = "kept_total"
    olEndedRoutes = "ended_routes_kept"
    olIdle = "idle_ms"
    olLines = "diagnostic_lines"
    olLineInterval = "diagnostic_interval_ms"
    olLinesKept = "diagnostics_kept"
    olPending = "pending_request_bytes"
    olReevals = "max_reevaluations"
    olControlWorkers = "control_workers"
    olEvalWorkers = "evaluation_workers"
    olHintInterval = "hint_interval_ms"
    olOutgoing = "max_outgoing_associations"
    olOutgoingPerConsumer = "max_outgoing_per_consumer"

  TerminationHook* =
    proc(data: pointer, unresolved: seq[string]) {.nimcall, gcsafe, raises: [].}
    ## [IMPL-DECISION G249; plan §2.11 step 6] Called once, on the Runtime
    ## thread, when the Module Loader failed owning realizations the process
    ## must end to clean (RUNTIME l.3685): their instance ids. It must not
    ## call into the engine.

  RetireHook* = proc(data: pointer, instance: string) {.nimcall, gcsafe, raises: [].}
    ## [5-8] Called once, on the Runtime thread, right after `instance` is
    ## retired (`retireCommitted`). Must return promptly and must NOT call back
    ## into the Runtime or Capability Authority synchronously (queue work to a
    ## background thread instead).

  HostGroupEventKind* = enum
    ## [IMPL-DECISION G1248] In-process host-group lifecycle notices for
    ## deployment coordinators (never exposed over public Runtime Control).
    hgeHostEnded ## a shared GroupHost OS process ended (once per generation)
    hgeMemberFailed ## a member of a host group entered `msError`

  HostGroupEventHook* = proc(
    userData: pointer,
    kind: HostGroupEventKind,
    groupName: string,
    generation: uint64,
    unexpected: bool,
  ) {.nimcall, gcsafe, raises: [].}
    ## [IMPL-DECISION G1248] Non-blocking notice fired on the Runtime thread;
    ## must return at once and never call back into the Runtime.

  HostGroupMemberStatus* = object
    ## [IMPL-DECISION G1248] Live status of one member currently bound to a group.
    instance*: string
    module*: string
    state*: ModuleState
    realizationLive*: bool
    pendingForce*: bool

  HostGroupLiveStatus* = object
    ## [IMPL-DECISION G1248; D2-C4] Authoritative host-group status for trusted
    ## in-process hosts (`runtimeHostGroupStatus`). `managedInstances` holds the
    ## exact per-instance set owned by this group (active, last-group-hosted, or
    ## persisted group-hosted across restart), disambiguating solo-fallback and
    ## distinct-signer instances of the same module.
    name*: string
    definitionRevision*: uint64
    hostAlive*: bool
    hostGeneration*: uint64
    standingRevision*: uint64
      ## of the definition that the live host's members stand on: the one it was created
      ## with, or the last one under which it took a new member [G1477]
    needsNewHost*: bool
      ## [G1477] a start that only a change of the definition admits cannot join the live
      ## host, now or later: the current definition has other controls or another program, or
      ## a member that runs no more cannot leave the host
    hostPid*: int
    members*: seq[HostGroupMemberStatus]
    managedInstances*: seq[string]

  InstanceHandoffInfo* = object
    ## [5-8; logosd Option 2] Verified package-backed handoff facts of a live
    ## instance, returned by `runtimeInstanceHandoff`.
    instance*: string
    module*: string
    providerId*: string
    package*: string
    version*: string
    placement*: string
      ## [G1139; D1-C1] Hosted placement recorded on the instance (`"process"` or `"sandbox"`).
    manifestCommitment*: ManifestCommitment
    signerProfile*: string
    signerPublicKey*: seq[byte]
    primaryContract*: Opt[Digest]
    implements*: seq[Digest]
    extends*: seq[Digest]
    requestedPermissions*: seq[RequestedPermission]
      ## [G970] the verified handoff's `requested_permissions`, as declared
      ## (PKG-0335): logosd limits a package instance's permission settings to
      ## them. Each `reason` crosses too: it is the package's own text, so
      ## whoever shows it clips and escapes it; logosd's check ignores it.
    resolved*: bool

  UpgradeRequest* = object
    ## [IMPL-DECISION G1505] rqUpgradeInstance: a new instance of `module` on `pin`, with
    ## the state of `source`, a retired instance.
    source*: string
    module*: string
    pin*: PackagePin
    placement*: string ## `"process"` or `"sandbox"`
    expectedRoot*: Digest
      ## the value root of the manifest commitment that the deployment pinned
    requireSigner*: seq[byte]
      ## the package signer's key: the state's own, or another one that the owner named

  Upgraded* = object ## [IMPL-DECISION G1505] The new instance has the state.
    instance*: string
    directoryOwed*: bool
      ## the state's directory could not be moved into its place yet; the next start of
      ## `instance` does it

  UpgradeRefused* = object ## [IMPL-DECISION G1505]
    error*: EngineError
    refusal*: Opt[StateRefusal] ## the rule that refused it, when one did
    movingTo*: string ## srBeingMoved: the instance that is owed the state
    unknown*: bool
      ## The Runtime's answer was not received: the move may be made, now or later
      ## (`runtimeReplacementOf` tells). Otherwise nothing was changed.

  RetiredState* = object ## [IMPL-DECISION G1505] What one retired instance left.
    instance*: string
    facts*: Opt[RetiredFacts]
      ## none for one that a build before G1504 retired, or whose state cannot be moved
    dir*: string ## its state directory
    present*: bool ## `dir` is there
    movingTo*: Opt[string] ## an instance that is owed it

  StateFacts* = object
    ## [IMPL-DECISION G1505] What a retirement of a live instance would keep.
    module*: string
    created*: bool ## false: the configuration names it
    facts*: Opt[RetiredFacts]
      ## without `retiredSeq` and `retiredAt`; none: nothing, since it is configured, is
      ## not from a package or has no state of its own

  ExposureField* = enum
    ## [G412; Q4] A field of a listener or export record Runtime Control can
    ## turn off.
    efEnabled = "enabled"
    efRuntimeControl = "runtime_control_enabled"

  RemoteStart* = proc(
    data: pointer, key: seq[byte], host: string, port: uint16
  ): Result[void, EngineError] {.nimcall, gcsafe, raises: [].}
    ## [G411] Binds the listener address `key` names, starts its listener
    ## process and returns once it listens: TRANSPORT_ERROR for a bind or
    ## start failure (RUNTIME l.3299).

  RemoteStop* = proc(data: pointer, key: seq[byte]) {.nimcall, gcsafe, raises: [].}
    ## [G411] Ends the listener process at `key`, if one runs; returns at once.

  RemotePersist* = proc(
    data: pointer,
    listener: seq[byte],
    provider: string,
    off: set[ExposureField],
    consumer: string,
  ): Result[void, string] {.nimcall, gcsafe, raises: [].}
    ## [G412; Q4] Records, durably, the fields Runtime Control left off for
    ## the listener `listener` (`provider` empty) or its export of
    ## `provider`; `off` empty removes the entry. May block (fsync).

  RemoteClose* =
    proc(data: pointer, tokens: seq[string]) {.nimcall, gcsafe, raises: [].}
    ## [G413] Ends the remote Runtime Control connections the engine admitted
    ## as `tokens` (`rqRemoteHello`); returns at once. [G414] Also the remote
    ## provider sessions it admitted (`rqRemoteRouteHello`), from the Runtime
    ## thread: it only queues, and takes no lock of the engine's.

  RemoteFacadeStart* = proc(
    data: pointer, provider, targetRuntime: string
  ): Result[uint64, EngineError] {.nimcall, gcsafe, raises: [].}
    ## [5-7b] Starts a dedicated `logos_remote target` process for facade
    ## `provider` targeting `targetRuntime`; returns its run id once ready.

  RemoteFacadeStop* =
    proc(data: pointer, provider: string) {.nimcall, gcsafe, raises: [].}
    ## [5-7b] Stops the dedicated target process for facade `provider`.

  RemoteRcEventFn* = proc(
    data: pointer, token: string, subId: uint64, event: string, bytes: seq[byte]
  ) {.nimcall, gcsafe, raises: [].}
    ## [5-7b; G413 lifted] Delivers one Runtime Control event to a remote
    ## forwarded subscription on connection `token`. Non-blocking.

  RemoteRcSubEndFn* = proc(data: pointer, token: string, subId: uint64, code: ErrorCode) {.
    nimcall, gcsafe, raises: []
  .}
    ## [5-7b; G413 lifted] Ends a remote forwarded Runtime Control subscription
    ## on connection `token`. Non-blocking.

  RemoteDriver* = object
    ## [G411, G412, 5-7b] The engine's way to remote transport: the remote
    ## supervisor (`remotesup.nim`) and logosd's exposure store. Each
    ## procedure but `close`, `rcEvent`, `rcSubEnd` runs on the Runtime Control
    ## call's own thread, never on the Runtime thread, with the engine's remote
    ## lock held.
    data*: pointer
    start*: RemoteStart ## nil: no remote transport here (G298)
    stop*: RemoteStop
    persist*: RemotePersist ## nil: nothing is recorded across a restart
    close*: RemoteClose ## nil: no remote Runtime Control connection exists
    startFacade*: RemoteFacadeStart ## [5-7b] nil: no remote transport
    stopFacade*: RemoteFacadeStop ## [5-7b]
    rcEvent*: RemoteRcEventFn ## [5-7b] nil: no remote RC subscriber sink
    rcSubEnd*: RemoteRcSubEndFn ## [5-7b] nil: no remote RC subscriber sink
    inProcess*: bool ## [G125 (b)] true when realized in-process (`remoteinproc`)

  HostedRemoteMaterialize* = object
    ## [G573; RUNTIME §4.1] Outcome of materializing a remote route for a hosted
    ## consumer: either connects directly to `path` with `ticket`, or attaches
    ## to an existing live shared remote provider connection `sharedConn` (non-zero).
    conn*: uint64
    sharedConn*: uint64
    uid*: uint32
    module*: string
    path*: string
    ticket*: seq[byte]

  FacadeEstablishTarget* = object
    ## [5-7b] One authorized local facade candidate to refresh and resolve off
    ## the Runtime thread during `establish_route`.
    providerId*: string
    configGen*: uint64
    module*: string
    targetRuntime*: string
    targetAddress*: LogosNSRuntimeRemoteListenerAddress
    targetProvider*: Opt[string]
    mayForget*: bool
      ## `targetProvider` is an earlier answer's, not configuration, and this
      ## consumer may find it gone
    targetModule*: Opt[string]
    primaryContract*: Digest
    implements*: seq[Digest]
    extends*: seq[Digest]
    narrowedAccess*: LogosNSRuntimeControlRouteAccess

  FacadeEstablishWork* = object
    ## [5-7b] Off-Runtime-thread work for local-consumer `establish_route` when
    ## one or more selected candidates are remote-module facades.
    active*: bool
    consumer*: string
    attempt*: string
    contract*: Digest
    all*: bool
    omitted*: bool
    requestKey*: string
    reqBytes*: seq[byte]
    maxHops*: uint8
    freshnessMs*: uint32
    localRoutes*: seq[LogosNSRuntimeControlRouteRecord]
    localRedacted*: seq[LogosNSRuntimeControlRouteRecord]
    existingLocalRoutes*: seq[string]
    targets*: seq[FacadeEstablishTarget]

  FacadeRefreshCommit* = object
    ## [5-7b; RUN-1045..1049, RUN-1059, RUN-1174..1176] Result of one
    ## consumer-attributed facade refresh, guarded by `(providerId, configGen)`.
    providerId*: string
    consumer*: string ## the consumer the refresh was for
    configGen*: uint64
    ready*: bool
    failureCode*: string
      ## exact NL-07 spelling; empty when `ready`, or when no state is shown
    reason*: Opt[string]
    remoteProvider*: Opt[string]
    forgot*: Opt[string] ## the learned provider the target no longer lists
    unselected*: bool ## not `ready`: the request named no provider
    shownOf*: Opt[string] ## not `ready`: the provider whose record shows it
    surface*: seq[byte]
    surfaceContracts*: seq[Digest]
    observedNs*: int64
      ## `getMonoTime` ticks when the target's answer was received; 0: unknown

  FacadeResolveResult* = object ## [5-7b] Result of `RemoteSrcHooks.resolveFacades`.
    ok*: bool
    failure*: InvocationFailure
    routes*: seq[LogosNSRuntimeControlRouteRecord]
    partial*: bool

  RemoteSrcHooks* = object
    ## [G416, G572, G573, G575, 5-7b] Engine/binding/hostsup hooks into `remotesrc`.
    onBeginStop*: proc(src: pointer, consumer, attempt: string, deadline: MonoTime) {.
      nimcall, gcsafe, raises: []
    .}
    onEndAttempt*:
      proc(src: pointer, consumer, attempt: string) {.nimcall, gcsafe, raises: [].}
    authorityChanged*: proc(src: pointer): uint64 {.nimcall, gcsafe, raises: [].}
      ## [G574; CA l.929-943] What the authority decided may no longer hold.
      ## Runtime thread; it returns at once, with how many changes there were:
      ## `Request.authSeq` names the state a decision was taken under by it.
    revokeRoute*:
      proc(src: pointer, consumer, routeId: string) {.nimcall, gcsafe, raises: [].}
      ## [SPEC RUNTIME §9.3.8] Tells `remotesrc` to close session legs and mark
      ## a route `rtRevoked` after `engine.nim` already committed `rtRevoked`.
    linkClosed*: proc(
      src: pointer, consumer, routeId: string, conn: uint64, closeRemote: bool
    ) {.nimcall, gcsafe, raises: [].}
      ## [SPEC RUNTIME §4.1, §9.3.16; CORE3C-F2] Synchronously fences `sr.live`
      ## when the local link of a shared remote provider session is closing or
      ## released.
    routeEndCause*: proc(src: pointer, consumer, routeId: string): Opt[ErrorCode] {.
      nimcall, gcsafe, raises: []
    .}
      ## [G1457] The code with which `remotesrc` ended a route itself, until its
      ## request to end the engine's record of it is done. Runtime thread; it
      ## waits for nobody.
    hasRoute*: proc(src: pointer, consumer, routeId: string): bool {.
      nimcall, gcsafe, raises: []
    .}
    forwardRouteOp*: proc(
      src: pointer, consumer, attempt, op: string, params: seq[byte], routeId: string
    ): Result[seq[byte], InvocationFailure] {.nimcall, gcsafe, raises: [].}
    connectRemote*: proc(
      src: pointer,
      consumer, attempt, targetRuntime, host: string,
      port: uint16,
      serverName, profile: string,
      bindingBytes: seq[byte],
      expectedRoot: Digest,
      outBinding: ptr LogosRuntimeControlBinding,
    ): LogosResult {.nimcall, gcsafe, raises: [].}
    materializeLocal*: proc(
      src: pointer,
      consumer, attempt, routeId: string,
      expectedRoot: Digest,
      schema: seq[byte],
      outRoute: ptr LogosRouteHandle,
    ): Opt[LogosResult] {.nimcall, gcsafe, raises: [].}
    materializeHosted*: proc(
      src: pointer,
      consumer, attempt, routeId: string,
      expectedRoot: Digest,
      schema: seq[byte],
      targetRuntime: string,
    ): Opt[Result[HostedRemoteMaterialize, EngineError]] {.nimcall, gcsafe, raises: [].}
    bindingTarget*: proc(binding: ptr LogosRuntimeControlBinding): string {.
      nimcall, gcsafe, raises: []
    .}
    endFacadeRoutes*: proc(
      src: pointer, provider: string
    ): seq[tuple[consumer, route: string]] {.nimcall, gcsafe, raises: [].}
      ## [5-7b; RUN-0610, TXT-0187] Terminates remote routes directly backed by
      ## facade `provider` (never continuation-resolved routes) in the source
      ## actor, and names them: the engine ends its own records of them.
    resolveFacades*: proc(src: pointer, work: FacadeEstablishWork): FacadeResolveResult {.
      nimcall, gcsafe, raises: []
    .}
      ## [5-7b; RUN-0554, RUN-0562, RUN-0600, RUN-1167] Performs
      ## consumer-attributed facade refresh and continuation resolution off the
      ## Runtime thread.

const
  DefaultFacadeFreshnessMs* = 30_000'u32
    ## [5-7b; RUN-1061, RUN-1062, RUN-1190] Default freshness window for
    ## reflected remote facade state; older observations report
    ## `remote-state-unknown`.
  MinFacadeFreshnessMs* = 100'u32
    ## [G1200] 100 ms as the 5-7b row and docs/HOST-CONFIG.md record it (it
    ## was 1 here, and logosd refused under 100)
  MaxFacadeFreshnessMs* = 3_600_000'u32
  DefaultMaxContinuationHops* = 4'u8
    ## [5-7b; RUN-0562] Default maximum continuation hops followed for a local
    ## consumer during `establish_route`.
  MinContinuationHops* = 1'u8
  MaxContinuationHops* = 16'u8
  DefaultFacadeRefreshTimeoutMs* = 5_000'u32
    ## [IMPL; G797, G1200] The most each call of a facade's refresh waits:
    ## each call's bound is `min(max(facade_freshness_ms, 500), this)`.
    ## `remote.facade_refresh_timeout_ms` sets it.
  MinFacadeRefreshTimeoutMs* = 500'u32
  MaxFacadeRefreshTimeoutMs* = 600_000'u32
  MinHandshakeTimeoutMs* = 1_000'u32
    ## [IMPL; G1200] `remote.handshake_timeout_ms`'s range; its default is
    ## `transport/tls/params.DefaultHandshakeTimeoutMs` (10 s). The top stays
    ## low: anyone who reaches a listener can hold one of its handshake slots
    ## this long without credentials.
  MaxHandshakeTimeoutMs* = 120_000'u32
  DefaultOpenTimeoutMs* = 15_000'u32
    ## [IMPL; G1200] The bound waiting for a target's `open_rc` or
    ## `open_session`; a dial and its handshake waits are inside it.
    ## `remote.open_timeout_ms` sets it.
  MinOpenTimeoutMs* = 1_000'u32
  MaxOpenTimeoutMs* = 600_000'u32
  DefaultProcessStartTimeoutMs* = 10_000'u32
    ## [IMPL; G1200] From a remote listener or target process's spawn to its
    ## `listening` or `target_ready`. `remote.process_start_timeout_ms` sets
    ## it; an in-process remote starts no process.
  MinProcessStartTimeoutMs* = 1_000'u32
  MaxProcessStartTimeoutMs* = 600_000'u32

  NeedsCredential* =
    "needs this Runtime's own key and certificate (remote.in_process.key_file, and " &
    "certificate or certificate_file)"
    ## [IMPL-DECISION G1540] what a listener, a facade and a connection under Mutual
    ## Runtime Enrollment are refused with where the configuration gives neither

type
  RemoteFacadeTarget* = object
    ## [5-7b; RUN-0286, RUN-0529, RUN-0530, RUN-1175] The remote target of a
    ## configured facade provider record.
    runtimeInstanceId*: string
    address*: LogosNSRuntimeRemoteListenerAddress
    provider*: Opt[string]
    module*: Opt[string]

  RemoteFacadeConfig* = object
    ## [5-7b; B4; RUN-0286, RUN-0603, RUN-0604] Protected configuration of one
    ## remote-module facade provider record. Never a module instance.
    provider*: string
    module*: string
    primaryContract*: Digest
    implements*: seq[Digest]
    extends*: seq[Digest]
    target*: RemoteFacadeTarget
    started*: bool

  RemoteSetup* = object
    ## [G412, 5-7b] The deployment configuration's listener, export, and facade
    ## records, checked as Runtime Control checks them (`host_config.checkRemote`),
    ## with the retained disables applied (Q4), and the driver.
    listeners*: seq[LogosNSRuntimeControlRemoteListenerRecord]
    exports*: seq[LogosNSRuntimeControlProviderExportRecord]
    facades*: seq[RemoteFacadeConfig]
    facadeFreshnessMs*: uint32
    maxContinuationHops*: uint8
    driver*: RemoteDriver

  FacadeWorkKind* = enum
    fwNone
    fwStart
    fwStop

  RemoteWork* = object
    ## [G412, 5-7b] rqRc phase 1 of `set_remote_listener`, `set_provider_export`,
    ## or facade `start_module`/`stop_module`: what the call's thread does
    ## before (`pending`) or after the commit.
    pending*: bool
      ## a commit (rqRemoteCommit / rqFacadeLifecycleCommit) follows the work;
      ## false: phase 1 committed
    start*: bool ## pending: start the listener process at `key` first
    stop*: bool ## phase 1 disabled the listener: end its process
    facadeWork*: FacadeWorkKind ## [5-7b] facade target process start/stop work
    facadeTargetRuntime*: string ## [5-7b] target Runtime UUIDv4 for fwStart
    facadeStops*: uint64 ## fwStart: `Facade.stops` when the start was accepted
    key*: seq[byte] ## the listener address's deterministic-CBOR bytes
    host*: string
    port*: uint16
    persist*: bool ## the driver records the fields left off (`off`)
    provider*: string ## an export's or facade's provider id; empty: the listener
    off*: set[ExposureField]
    consumer*: string ## the consumer making the change, as an address text
    close*: seq[string]
      ## [G413] the remote Runtime Control connections the change ended (its
      ## listener disabled, or its Runtime Control turned off): closed by the
      ## driver once committed

  InitialSettings* = object
    ## [SPEC RUNTIME l.2470; G110; I93] Protected provisioning of a new
    ## instance's permission settings: the entry naming the instance, else
    ## its module's entry (`instance` empty).
    module*: string
    instance*: string ## empty: every new instance of `module`
    permissions*: seq[PermissionSetting] ## ascending by name; may be empty

  StopDeadlines* = object
    ## [IMPL-DECISION G561; SPEC RUNTIME l.3699] The deployment's stop deadline
    ## figures: the entry naming the instance, else its module's, else
    ## `EngineConfig.stopDeadline`. They bound explicit and enforcement stops
    ## and their route drains, never a release inside a Runtime shutdown
    ## (RUNTIME l.3700, l.3723).
    byInstance*: Table[string, Duration]
    byModule*: Table[string, Duration]

  HostProgram* = object
    ## [IMPL-DECISION G1121; docs/HOST-PROGRAM.md §7] One of
    ## `runtime.host_programs`: a program a Module Host may run in place of
    ## `moduleHost`, protected deployment input as it is.
    name*: string
    path*: string
    env*: seq[string]
      ## the variables it gets from this process's environment (absent in the
      ## configuration: `moduleHostEnv`'s)
    disclaim*: bool ## [IMPL-DECISION G1123] macOS: spawned responsible for itself

  HostAssignments* = object
    ## [IMPL-DECISION G1122] `host_program_assignments`: the entry naming the
    ## instance (with its module), else its module's, else `moduleHost`.
    byInstance*: Table[string, (string, string)] ## instance -> (module, program)
    byModule*: Table[string, string] ## module -> program

  HostChannelRule* = object
    ## [IMPL-DECISION G1130, G1131] Protected host channel between two hosted
    ## modules' Module Hosts (POSIX only).
    name*: string
    module*: string
    instance*: Opt[string]
    targetModule*: string
    targetInstance*: Opt[string]
    requireDisplay*: bool

  ResourceFolders* = object
    ## [IMPL-DECISION G1133] `resource_folders`: canonical read-only packaged
    ## resource directory per instance (with its module) or module.
    byInstance*: Table[string, (string, string)] ## instance -> (module, path)
    byModule*: Table[string, string] ## module -> path

  EngineConfig* = object
    runtimeInstanceId*: string
      ## [SPEC RUNTIME §9.2 l.2586-2594] this Runtime's identity, assigned by
      ## the host (`newRuntimeInstanceId`). Without `storeDir` nothing
      ## persists, so a host gives each engine start a fresh one and instance
      ## addresses and execution revisions never repeat under one identity
      ## [IMPL]. With `storeDir` it may be empty: the store's identity is
      ## used, generated when the store was created [G192 interim (TF-27)].
    workDir*: string ## private copies of dynamic artifacts
    stateRoot*: Opt[string] ## module state directories [G143]
    storeDir*: Opt[string]
      ## [IMPL] the persistent Runtime state (`store.nim`; DECISIONS I82);
      ## none: nothing persists
    revisionBudget*: uint64
      ## [IMPL] accepting commits per instance and engine start before the
      ## execution revision counts as exhausted (RUNTIME l.3371); 0 is
      ## `DefaultRevisionBudget`
    statics*: seq[StaticRegistration] ## protected static bindings (§2.3, §13.3)
    packageManager*: Opt[string]
      ## [IMPL-DECISION G490] the hosted instance the host configuration's
      ## `package_manager` marks: its host accepts the reserved name, and the
      ## Runtime its reserved surface; none: no hosted module may use them
    artifactAdoption*: seq[string]
      ## [IMPL-DECISION G505] the host configuration's `artifact_adoption`:
      ## dynamic instances whose retained record takes a new artifact hash at
      ## bootstrap when every other fact is equal
    policy*: AuthzPolicy
      ## the internal policy (`allow-all`, with the test rules); unused under
      ## `authority`
    authority*: Opt[AuthorityPolicy]
      ## [IMPL] the `capability-authority` policy; none: the internal policy
    clock*: Clock
      ## [IMPL] the wall clock of decision validity (8a's `base/clock.nim`);
      ## nil: the system clock. Evaluation deadlines use the monotonic clock.
    facts*: SharedFacts
      ## [IMPL] the Capability Authority's attribute source, which the engine
      ## keeps current (8a's `authority/facts.nim`); nil: none. The host owns
      ## it, and makes one whenever there is an authority. Without one the authority has
      ## no signer from the Runtime, so the cached decisions stay when a package's trust
      ## changes (G1434).
    ordering*: seq[(string, string)]
      ## [SPEC RUNTIME §3.7] accepted lifecycle-ordering constraints as
      ## (prerequisite instance, dependent instance)
    declarations*: seq[ModuleDeclaration]
      ## [G55] what `create_module` may create, one per module name; a change
      ## affects only later creations (RUNTIME l.3490)
    startupDeadline*: Duration
      ## [G61, revised by A18] each module realization's, the Module Loader's
      ## excepted
    loaderStartupDeadline*: Duration
      ## [IMPL-DECISION G61, amended 2026-11-14; SPEC RUNTIME l.628] the Module
      ## Loader's start, from the open through its binding checks: above zero
      ## and at most `MaxLoaderStartupDeadline`, or the open is INVALID_PARAMS
    stopDeadline*: Duration
    stopDeadlines*: StopDeadlines
      ## [IMPL-DECISION G561] per-instance and per-module figures for explicit
      ## and enforcement stops; `stopDeadline` where neither names the instance
    shutdownGrace*: Duration
    cancelledStart*: Duration
      ## [IMPL-DECISION G1436] how long a stopped module's initialization may still run,
      ## and at most the deadline of that stop; zero is `DefaultCancelledStart`
    applyDeadline*: Duration
      ## [G61, fourth deadline; I87] `apply_configuration`, from acceptance
      ## to the hook's result; zero is `DefaultApplyDeadline`
    endedRoutes*: int
      ## [SPEC RUNTIME §9.3 l.3135] retention selection: how many ended route
      ## records each consumer keeps once nothing reaches them (`engine.nim`)
    callRecords*: int
      ## [IMPL] how many call audit records are retained (`callaudit.nim`); 0
      ## is `DefaultCallRecords`
    admissionCallRecords*: int
      ## [IMPL; G1357] the same for Open Admission consumers, apart from the others;
      ## 0 is `DefaultAdmissionCallRecords`
    maxPayloadDepth*: int
      ## [SPEC INTERFACE §4.5.1 l.3104; IF-02, I88] the one payload depth
      ## setting: arrays and maps counted from each payload's root, for every
      ## validator and decoder the engine builds (route calls, events,
      ## asynchronous calls, Runtime Control, configuration values); 128 to
      ## `DefaultMaxDepth`, and 0 is `DefaultMaxDepth`
    limits*: EngineLimits ## [IMPL; I86]
    onTerminationRequired*: TerminationHook
      ## [IMPL-DECISION G249 (S4b1-1 (a))] an in-process host's (logosd's)
      ## notice that it must end its process; nil: none. A C host learns it
      ## from `logos_runtime_wait_for_shutdown`.
    terminationData*: pointer ## passed to `onTerminationRequired`
    callRecordSink*: CallRecordSink
      ## [IMPL-DECISION G304] an in-process host's (logosd's) receiver of each
      ## retained call record (`callaudit.nim`); nil: none
    callRecordSinkData*: pointer ## passed to `callRecordSink`
    onRetire*: RetireHook
      ## [5-8] an in-process host's (logosd's) notice that an instance was
      ## retired; nil: none
    retireData*: pointer ## passed to `onRetire`
    onHostGroupEvent*: HostGroupEventHook
      ## [IMPL-DECISION G1248] an in-process host's non-blocking notice of
      ## host-group process exits (`hgeHostEnded`) and member failures
      ## (`hgeMemberFailed`); nil: none
    hostGroupEventData*: pointer ## passed to `onHostGroupEvent`
    openAdmissionOff*: bool
      ## [SPEC RUNTIME §9.3.9] Open Admission is switched off from the start,
      ## until `rqSetOpenAdmissionEnabled` switches it on
    routing*: seq[RoutingRule]
      ## [IMPL-DECISION G254; I90] the routing-selection input; empty:
      ## every route is direct (`routing.nim`)
    transport*: Opt[TransportConfig]
      ## [SPEC TRANSPORT §8.6; I90] the transport I/O thread's limits; none:
      ## `defaultTransportConfig()`. Its payload depth is always
      ## `maxPayloadDepth` (G241), and the I/O layer's `terminationDrain` stays
      ## 0: a readiness end's drain is the Runtime's (§2.8 of the 4b-2 plan)
    endpointDir*: string
      ## [SPEC TRANSPORT §8.2; G58; I90] where the Runtime makes the endpoints
      ## it serves; empty: `<workDir>/endpoints`
    moduleHost*: Opt[string]
      ## [plan §2.2; G264] the `logos-module-host` program, protected
      ## deployment input (LOADER l.107-108); none: the Module Loader does not
      ## advertise `hosted_dynamic`. Never searched for, never read from the
      ## environment.
    moduleHostEnv*: seq[string]
      ## [R4; G264] the variables every Module Host gets from this process's
      ## environment; nothing else reaches a host
    allowCoreDumps*: bool
      ## [IMPL-DECISION G795] Module Hosts are started with `AllowCoreDumpsFlag`
    hostPrograms*: seq[HostProgram]
      ## [IMPL-DECISION G1121] `runtime.host_programs`, checked; only with
      ## `moduleHost`
    hostAssignments*: HostAssignments
      ## [IMPL-DECISION G1122] the configured assignments; the module-wide ones
      ## change at run time (`runtimeSetHostProgram`, G1126)
    requireHostAssignment*: bool
      ## [IMPL-DECISION G1127] a package-backed `process` instance with no
      ## assignment is refused at its start
    hostChannels*: seq[HostChannelRule]
      ## [IMPL-DECISION G1130, G1131] protected host channels between running
      ## Module Hosts (POSIX only); module-wide rules may change via
      ## `runtimeSetHostChannel`/`runtimeRemoveHostChannel` (G1132)
    resourceFolders*: ResourceFolders
      ## [IMPL-DECISION G1133] protected read-only resource folders; module-wide
      ## entries may change via `runtimeSetResourceFolder`
    hostGroups*: seq[HostGroupDef]
      ## [AMEND LOADER §6.1, RUNTIME §5.3; D32] protected host-group definitions
      ## (POSIX only); definitions may change at run time via
      ## `runtimeUpdateHostGroup` / `runtimeRemoveHostGroup`
    permissions*: ProfileSource
      ## [I93; G279] the selected permission profile, as the constructor each
      ## thread that needs it builds its own value from (the Runtime thread,
      ## the evaluation workers); nil: none, and permission settings keep the
      ## constant form (G229)
    initialSettings*: seq[InitialSettings]
      ## [SPEC RUNTIME l.2470; I93] with `permissions`: the protected initial
      ## settings of new instances; unused without it
    defaultPackagePermissions*: Opt[seq[PermissionSetting]]
      ## [5-8 D4/D1] with `permissions`: protected fallback initial settings for
      ## package-backed instances without an explicit instance or module entry
      ## in `initialSettings`
    remote*: Opt[RemoteSetup]
      ## [G411, G412] the remote listener and export records and the driver;
      ## none: no record at start and no remote transport
    protectedInputs*: seq[(string, seq[byte])]
      ## [IMPL-DECISION G400] `protected_inputs`: each instance's protected
      ## realization input, copied into the side table when the engine is made
    when defined(lcnTestHooks):
      loaderFaults*: LoaderFaultBox
        ## [D27 revised] a test's own fault box, armed before the open and
        ## freed by the test after the engine; nil: the engine makes its own

  # Messages ---------------------------------------------------------------------
  RequestKind* = enum
    rqConfigure
    rqCreate
    rqStart
    rqStop
    rqReportFailure
    rqView
    rqList
    rqAnswers
    rqChanges
    rqShutdown
    rqTerminate
    rqRc ## a Runtime Control method through a module's binding
    rqRcPrecheck ## the checks before a malformed Runtime Control request
    rqMaterialize ## `materialize_route`
    rqAdmit ## a call through a route handle
    rqLinkCall
      ## [I90] a synchronous call through a transported route handle: sent on
      ## its link, answered when the Response comes (`transported.nim`)
    rqObserveEnd ## a route handle's `observe_end`
    rqSubEndAdmit
      ## a route handle's `observe_subscription_end`: refused with a terminal
      ## handle's retained code (DECISIONS I105)
    rqReleaseHandle ## a route handle's `release`
    rqRoutes ## every route record (observation for the host and tests)
    rqIdentity ## this Runtime's identity
    rqCleanup
      ## whether an instance's previous realization still has cleanup to
      ## complete (observation for the host and tests)
    rqSubscribe ## a route handle's `subscribe`
    rqUnsubscribe ## a route handle's `unsubscribe`
    rqCandidates ## the subscriptions an ordinary publication may reach
    rqScoped ## the subscriptions an invocation-scoped publication may reach
    rqDeliver ## the admission of one event handler invocation
    rqQueueBound
      ## [G176] a publisher found a direct subscription's delivery queue at
      ## its bound: the subscription ends with MODULE_ERROR
    rqDiagnostics ## the retained diagnostics
    rqBootstrap
      ## [SPEC RUNTIME l.1553, §13.2] the configured instances, then the
      ## orchestration instance realized to `ready` (l.3838-3840, l.3939)
    rqRequestShutdown ## [SPEC RUNTIME §13.2] accept shutdown and answer at once
    rqAwaitShutdown ## wait for shutdown without initiating it (RUN-0728)
    rqRecover ## [SPEC RUNTIME §9.3 recover_module] from the host or a test
    rqAuthorityNotice
      ## [SPEC CA §8; plan §2.8] a `grant_changed` or `policy_changed`
      ## publication, from the publishing thread (`events.publishOp`)
    rqAuthorityState ## the binding (observation for the host and tests)
    rqStopForAuthority
      ## [SPEC RUNTIME §10.1 l.3663-3666] an execution authorization ended
      ## outside the Runtime's own checks (`engine.stopForAuthority`)
    rqRefusal
      ## [S8b-1 interim] a routed Capability Authority call refused at the
      ## invocation boundary, to be retained (`invoke.authorityRefusal`)
    rqRcSubscribe ## [G178] a Runtime Control binding's `subscribe`
    rqRcUnsubscribe ## [G178] a Runtime Control binding's `unsubscribe`
    rqRcDeliver
      ## [G178] an event worker asks for the next entry of a subscription it
      ## drains, admitted for one handler invocation
    rqConfigCommit
      ## [I87] phase 2 of a staging `update_configuration`: the value the
      ## caller's thread validated, committed if phase 1's checks still hold
    rqConfirmTermination
      ## [D27 revised; plan §2.12] `confirmTerminationForTests`: served only
      ## in a build with `lcnTestHooks`
    rqTransportHook
      ## [I90; 4b-2 plan §4.1] `closeSessionsForTests`, `failNextConnectForTests`:
      ## served only in a build with `lcnTestHooks`
    rqActivate
      ## [I90; plan §2.7] a call worker asks for the activation of a
      ## Subscribe a session received (`conn`, `subId`, `bare`); the Runtime
      ## thread records it on the session before it answers [Rev R7]
    rqLinkSubscribe
      ## [I90] a transported handle's `subscribe`: answered when the
      ## SubscriptionResult comes
    rqLinkUnsubscribe ## [I90] a transported handle's `unsubscribe`
    rqLinkNext
    rqHostedResult
      ## [plan §2.8] a hosted consumer's connection for its handle completed
      ## its Hello or failed
    rqHostedConnectPath
      ## [Track B; B-C1] a sandboxed consumer host asks the Runtime to verify
      ## `conn` belongs to an active authorized route of its attempt and return
      ## the provider endpoint path so the Runtime can connect and pass the fd
    rqHostedAdmit ## [plan §2.8] one operation through a hosted handle
    rqHostedClosed ## [plan §2.8] a hosted handle's connection ended
    rqRemoteCommit
      ## [G412] phase 3 of a `set_remote_listener` or `set_provider_export`
      ## whose work (a listener started, a retained disable removed) the
      ## call's thread did: the record committed if the call still may
    rqRemoteHello
      ## [G413] a remote Runtime Control connection whose Hello passed the
      ## remote judge's checks, for the forwarded consumer `origin` at the
      ## listener whose address bytes are `payload`: admitted (its token in
      ## `Reply.id`) while that listener serves Runtime Control
    rqRemoteClosed
      ## [G413] the remote Runtime Control connection `attempt` ended; [G414]
      ## or the remote provider session `attempt`'s connection
    rqRemoteRouteHello
      ## [G414] a provider session's Hello (`hello`) at the listener whose
      ## address bytes are `payload`, from the Runtime the handshake
      ## authenticated (`instance`), on a connection whose `tls-exporter`
      ## value is `channel`: admitted with its leg (`Reply.id`, `bytes`,
      ## `legPath`), or refused with the Hello's code
    rqRemoteRouteRenew
      ## [SPEC TRANSPORT §3.5; RUNTIME §9.3.16] target-side SessionRenewal on an
      ## established remote provider session (`attempt` = session token,
      ## `payload` = listener key, `hello` = raw 32-byte renewal ticket)
    rqOpenAdmissionHello
      ## [SPEC RUNTIME §9.3.9.1; TRANSPORT §3.1, §8.4.3] target-side Open
      ## Admission Control Hello: export validation, rate/concurrency limits,
      ## CSPRNG admission_id, CA admission_scope evaluation -> open_admission_result
    rqOpenRoutePrep
      ## [SPEC TRANSPORT §8.4.3.4; PLAN-C3] target-side Open Admission provider
      ## Hello step 1 (before ticket redemption): validate ticket/route/admission
      ## without consuming ticket, return (controlRun, controlConnId, ctxDigest)
    rqOpenRouteAdmit
      ## [SPEC TRANSPORT §8.4.3.4; PLAN-C3] target-side Open Admission provider
      ## Hello step 2 (after constant-time exporter proof passed): verify schema,
      ## recheck admission/route/provider, atomically redeem ticket & mint leg
    rqSetOpenAdmissionEnabled
      ## [SPEC RUNTIME §9.3.9] Runtime-wide Open Admission switch; turning off
      ## blocks new admissions and withdraws existing ones (`authority-revoked`)
    rqOpenAdmissionEnabled
      ## [SPEC RUNTIME §9.3.9] Reads current Runtime-wide Open Admission switch
    rqAttachRemoteSrc
      ## [G799] `start`'s: `remoteSrc` and `remoteSrcHooks` are the source side from now
      ## on; refused once a shutdown has begun
    rqUpdateRemoteEnrolled
      ## [SPEC RUNTIME §9.3.7; RDC-F4] Updates engine view after remote trust
      ## enrollment changes: evicts forwarded-consumer cache & revokes inbound
      ## routes / remote RC subscriptions of revoked peer Runtimes
    rqAuthorizeRemoteTrust
      ## [SPEC CA §3.4] protected in-process host call: the decisions `authz`,
      ## remote trust changes the local instance `instance` asked the host for
    rqInvalidatePackageTrust
      ## [SPEC PM §4.1 l.407-410; RDC-F3] Clears `activeSigner` for withdrawn
      ## `(package, signer)` pairs, enforces `[D32]` group admission, and
      ## re-evaluates/ends signer-dependent executions and routes
    rqAddFacade ## [SPEC RUNTIME §9.3.10; RDC-F5] Adds a remote-module facade live
    rqRemoveFacade
      ## [SPEC RUNTIME §9.3.9, §9.3.10; RDC-F5] Removes a remote-module facade
      ## live, cleaning exports/cache/routes and tombstoning its provider id
    rqSetRouting
      ## [SPEC RUNTIME §4.2.1; RDC-F5] Replaces routing rules for subsequent
      ## route establishments without retargeting existing handles
    rqSetOrdering
      ## [SPEC RUNTIME §3.7; RDC-F5] Replaces lifecycle ordering rules after
      ## verifying acyclicity and system-instance guards
    rqSetStopDeadline
      ## [SPEC RUNTIME §10.2; RDC-F5] Updates default/module/instance stop
      ## deadline for subsequent explicit and enforcement stops
    rqRegisterDeclaration
      ## [SPEC CFG §7; RDC-F5] Registers a new non-package declaration for
      ## future `create_module` calls without mutating existing declarations
    rqUpdateProvisionedConfig
      ## [SPEC CONFIG §4; RDC-F5] The host's update (`payload`) of the stored
      ## configuration of `instance`, or, with `instance` empty, of the
      ## orchestration instance after a live `runtimeUpdateOrchestration`
    rqConnectRemoteAuth
      ## [G574; SPEC RUNTIME §9.3.8] source-side `connect_remote` (or G572
      ## once-only forward): checks consumer liveness and evaluates the remote
      ## use of the binding in `payload`, of the Runtime `instance`
    rqEnterSrcRoute
      ## [SPEC RUNTIME §9.3.8] records a source-side remote route before its
      ## session is opened, so that what changes meanwhile applies to it
    rqMaterializeRemote
      ## [G416, G573] source-side `materialize_route` for a remote route:
      ## connects a local leg (direct) or returns `(conn, uid, module)` (hosted)
    rqUpdateSrcRoute
      ## [SPEC RUNTIME §9.3.16] updates a source-side remote route's wall expiry
      ## and `remote_use_scope` bounds after SessionRenewal installation
    rqCloseRemoteRoute ## [G416] ends source-side links for a closed remote route
    rqSysAdmit
      ## [G492; TRN-0344, RUN-0853] the binding's own worker asks for the
      ## admission of a call on a system-service session (`call`, `bare`)
    rqHostedReleased
      ## [plan §2.8] a hosted handle was released
      ## [I90] an event worker draining a transported subscription asks for
      ## its next Event; `credit` is the one it is done with
    rqDeliverConn
      ## [I90; plan §2.7] the admission of one Event to one transported
      ## subscriber connection (`conn`, `route`): ordinary, or `scoped`
    rqScopedConn
      ## [I90] the checks of an invocation-scoped publication on a session
      ## (`conn`) before its payload is validated
    rqPublishVerdict ## [I90; E2] wait for the verdict on scoped publication `pubTag`
    rqSetPackagePin
      ## [5-8 D1(b)] protected in-process host call: pin `module` to `packagePin`
      ## for subsequent `create_module` calls (RUNTIME l.3490)
    rqClearPackagePin
      ## [5-8 D1(b)] protected in-process host call: remove runtime pin for `module`
    rqInstanceHandoff
      ## [5-8] protected in-process host call: query verified handoff info for `instance`
    rqSetHostProgram
      ## [IMPL-DECISION G1126] protected in-process host call: `module`'s
      ## host program for hosts started afterwards (`hostProgram`; none:
      ## `module_host`)
    rqSetHostChannel
      ## [IMPL-DECISION G1132; C2-C5] protected in-process host call: upsert a
      ## module-wide host channel rule for future Ready transitions
    rqRemoveHostChannel
      ## [IMPL-DECISION G1132; C2-C5] protected in-process host call: remove
      ## module-wide host channel rules matching (`channelName`, `module`)
    rqSetResourceFolder
      ## [IMPL-DECISION G1133; C2-C5] protected in-process host call: set or
      ## clear `module`'s read-only resource folder for future sandboxed starts
    rqUpdateHostGroup
      ## [AMEND RUNTIME §5.3; D32] protected in-process host call: upsert a
      ## host-group definition, invalidate cached decisions, and stop any member
      ## no longer admitted by the new definition
    rqRemoveHostGroup
      ## [AMEND RUNTIME §5.3; D32] protected in-process host call: remove a
      ## host-group definition, invalidate cached decisions, and stop its members
    rqHostGroupStatus
      ## [IMPL-DECISION G1248] protected in-process host call: read authoritative
      ## live status & managed instances of a host group
    rqForceStopHostGroup
      ## [IMPL-DECISION G1248; D2-C2] protected in-process host call: mark all
      ## live/starting group members `inStopped` (`keepIntent = false`) and
      ## terminate the GroupHost with `operatorGroupStop = true` so members finish
      ## cleanly in `msUnloaded` (never `msError`)
    rqWithdrawRequest
      ## [IMPL-DECISION G1499] protected in-process host call: stop `instance` if its
      ## start is requested and nobody works on it
    rqSetHostGroupHook
      ## [IMPL-DECISION G1248] protected in-process host call: set or clear
      ## `onHostGroupEvent` at run time
    rqUpgradeInstance ## [G1505] protected in-process host call: `upgrade`
    rqReplacementOf
      ## [G1505] protected in-process host call: the live instance that the state of the
      ## retired `instance` was moved into
    rqRetiredStates
      ## [G1505] protected in-process host call: what retired instances of `module` left;
      ## of every module when it is empty
    rqInstanceFacts
      ## [G1505] protected in-process host call: what a retirement of `instance` would keep
    rqReplaceProtected
      ## [G965] protected in-process host call: atomically replace `instance`'s
      ## protected realization input (`payload`) while `unloaded` with no transition
      ## or stop in flight
    rqFacadeLifecycleCommit
      ## [5-7b] phase 2 of facade `start_module` after target process started
    rqFacadeActivate
      ## [5-7b] bootstrap activation of a configured `started: true` facade
    rqRemoteRcSubscribe
      ## [5-7b; G413 lifted] remote forwarded consumer `subscribe` on RC
    rqRemoteRcUnsubscribe
      ## [5-7b; G413 lifted] remote forwarded consumer `unsubscribe` on RC
    rqFacadeRefreshCommit
      ## [5-7b; RUN-1045..1049] commits a consumer-attributed facade refresh
      ## guarded by `(providerId, configGen)`
    rqFacadeEstablishRetain
      ## [5-7b] retains redacted `establish_route` replay bytes after off-thread
      ## facade/continuation resolution

  RcMethod* = enum
    ## The Runtime Control methods this Runtime performs (RUNTIME §9.3).
    rmGetSelf = "get_self"
    rmEstablishRoute = "establish_route"
    rmRenewRoute = "renew_route"
    rmCloseRoute = "close_route"
    rmStartModule = "start_module"
    rmStopModule = "stop_module"
    rmReportFailure = "report_failure"
    rmShutdownRuntime = "shutdown_runtime"
    rmGetExecutionPermissions = "get_execution_permissions"
    rmGetReadiness = "get_readiness"
    rmRecoverModule = "recover_module"
    rmRetireModule = "retire_module"
    rmCreateModule = "create_module"
    rmDescribeProvider = "describe_provider"
    rmListModules = "list_modules"
    rmListRoutes = "list_routes"
    rmGetExecutionSummary = "get_execution_summary"
    rmGetStartReceipt = "get_start_receipt"
    rmGetPermissionSettings = "get_permission_settings"
    rmUpdatePermissionSettings = "update_permission_settings"
    rmGetConfigurationSchema = "get_configuration_schema"
    rmGetConfigurationSummary = "get_configuration_summary"
    rmGetConfiguration = "get_configuration"
    rmUpdateConfiguration = "update_configuration"
    rmApplyConfiguration = "apply_configuration"
    rmListRemoteListeners = "list_remote_listeners"
      ## [K19 interim; G298] authorized, then an empty page: no listener exists
    rmSetRemoteListener = "set_remote_listener"
    rmListProviderExports = "list_provider_exports"
    rmSetProviderExport = "set_provider_export"

  ConfigUpdate* = object
    ## [SPEC CONFIG §5; I87] `update_configuration` as the Runtime thread
    ## sees it: a staged value stays on the caller's thread until it is
    ## validated (`configcheck.checkValue`), then crosses as a retained blob.
    target*: LogosNSRuntimeModuleInstanceAddress
    expectedRevision*: uint64
    expectedCommitment*: LogosNSModuleConfigurationSchemaCommitment
    stage*: bool ## `stage`; else `discard`
    value*: Blob
      ## rqConfigCommit: the validated value, borrowed: the caller's thread
      ## keeps its reference until the reply, and staging takes its own
    valueRoot*: Digest ## rqConfigCommit: its value root
    mismatch*: bool
      ## rqConfigCommit: the value is not one of the root
      ## (`configuration-schema-mismatch`); `value` is nil
    answers*: seq[AuthzAnswer] ## rqConfigCommit: phase 1's decisions
    gen*, invalidations*: uint64
      ## rqConfigCommit: the binding generation and invalidations phase 1
      ## was decided under (`fresh`)

  RcCall* = object ## One checked Runtime Control request.
    request*: seq[byte] ## its deterministic CBOR, for `request_key` replay
    case m*: RcMethod
    of rmEstablishRoute:
      establish*: LogosNSRuntimeControlEstablishRouteRequest
    of rmRenewRoute:
      renew*: LogosNSRuntimeControlRenewRouteRequest
    of rmCloseRoute:
      close*: LogosNSRuntimeControlCloseRouteRequest
    of rmStartModule:
      start*: LogosNSRuntimeControlStartModuleRequest
    of rmStopModule:
      stop*: LogosNSRuntimeControlStopModuleRequest
    of rmReportFailure:
      report*: LogosNSRuntimeControlReportFailureRequest
    of rmGetReadiness:
      readiness*: LogosNSRuntimeControlGetReadinessRequest
    of rmRecoverModule:
      recover*: LogosNSRuntimeControlRecoverModuleRequest
    of rmRetireModule:
      retire*: LogosNSRuntimeControlRetireModuleRequest
    of rmCreateModule:
      createModule*: LogosNSRuntimeControlCreateModuleRequest
    of rmDescribeProvider:
      describe*: LogosNSRuntimeControlDescribeProviderRequest
    of rmListModules:
      listModules*: LogosNSRuntimeControlListModulesRequest
    of rmListRoutes:
      listRoutes*: LogosNSRuntimeControlListRoutesRequest
    of rmGetExecutionSummary:
      summary*: LogosNSRuntimeControlGetExecutionSummaryRequest
    of rmGetStartReceipt:
      startReceipt*: LogosNSRuntimeControlGetStartReceiptRequest
    of rmGetPermissionSettings:
      getSettings*: LogosNSRuntimeControlGetPermissionSettingsRequest
    of rmUpdatePermissionSettings:
      updateSettings*: LogosNSRuntimeControlUpdatePermissionSettingsRequest
    of rmGetConfigurationSchema, rmGetConfigurationSummary, rmGetConfiguration:
      cfgTarget*: LogosNSRuntimeModuleInstanceAddress
    of rmUpdateConfiguration:
      cfgUpdate*: ConfigUpdate
    of rmApplyConfiguration:
      cfgApply*: LogosNSRuntimeControlApplyConfigurationRequest
    of rmListRemoteListeners:
      listListeners*: LogosNSRuntimeControlListRemoteListenersRequest
    of rmListProviderExports:
      listExports*: LogosNSRuntimeControlListProviderExportsRequest
    of rmSetProviderExport:
      setExport*: LogosNSRuntimeControlSetProviderExportRequest
    of rmSetRemoteListener:
      setListener*: LogosNSRuntimeControlSetRemoteListenerRequest
    of rmGetSelf, rmShutdownRuntime, rmGetExecutionPermissions:
      discard

  CallTicket* = object
    ## One admitted route call, on the shared heap: the Runtime thread marks
    ## it cancelled when its route or consumer ends, or the asynchronous call
    ## is cancelled or times out (INTERFACE l.2060-2061), and frees it when the
    ## call has left the provider.
    id*: uint64
      ## [P3 F1] a route call's number, set before admission and never reused:
      ## what a queued scoped delivery names its call by, since the ticket
      ## may be freed before it runs
    cancelled*: Atomic[bool]
    cancelSent*: Atomic[bool]
      ## [IMPL] a hosted provider's host was sent the call's `call_cancel`
      ## (`hostcall`); read only for the stop deadline's diagnostic
    closed*: Atomic[bool]
      ## its invocation-scoped destination is closed: a terminal outcome was
      ## decided (RUNTIME l.1194-1202)
    lock*: Lock
    endCode*: int
      ## under `lock`: the termination code of the route the call came
      ## through, once it ended (0 while it is ready); a result is committed
      ## only after reading it under the same lock (RUNTIME l.1212, l.1271;
      ## `invoke.endedByRoute`)

  Admission* = object
    ## What a route call needs once the Runtime thread admitted it: the
    ## selected provider's binding and context, read at admission.
    introspection*: bool
      ## a well-known method the boundary answers itself: no provider code runs
    schema*: seq[byte]
      ## introspection: the selected contract's deterministic
      ## `logos.schema_response`, from the provider's validated surface
      ## (RUNTIME l.407-409); empty: it has no such contract
    dispatch*: ModuleDispatchFn
    free*: ModuleFreeFn
    context*: ptr LogosModuleContext
    access*: pointer ## the provider's invocation-access state
    provider*: string ## the provider instance, named again when the call leaves
    route*: string
    ticket*: ptr CallTicket
    runtimeId*: string
      ## the caller's Runtime: this one, or a forwarded consumer's own (G414)
    consumer*: string
      ## [G414] the route's consumer as the engine names it (`forwarded.nim`)
    asyncApi*: ptr LogosAsyncProviderApi
      ## the provider's deferred surface (INTERFACE §2.9.2); nil: synchronous
    authority*: bool
      ## [SPEC CA l.89-92, l.571] the route selects the Capability Authority
      ## contract: the caller checks the request before dispatch
      ## (`invoke.authorityRefusal`)
    capture*: CallCapture
      ## [SPEC CA l.1219-1220] what the applied call decision requires the
      ## boundary to record (`callaudit.nim`); empty: nothing
    host*: pointer
      ## [G273] the provider's Module Host (a retained `hostsup.Host`), which
      ## runs the call (`hostcall.nim`); nil: the provider is in this process
    acceptsAdmissionReference*: bool
      ## [SPEC INTERFACE §2.6; RUNTIME §9.3.9.1] true iff the provider's
      ## validated call surface declares `accepts_admission_reference: true`
    hasAdmission*: bool
      ## [SPEC RUNTIME §4.1] true when the route's consumer is an Open
      ## Admission reference (`LOGOS_CALLER_ADMISSION`)
    admissionTargetRuntime*: string
    admissionId*: array[32, byte]

  Diagnostic* = object
    ## [SPEC RUNTIME l.1149; I95 amended 2026-11-16] One retained diagnostic.
    serial*: uint64 ## its position among every diagnostic since start, from 1
    warn*: bool
      ## a failed requirement it reports (a call record not kept, state not
      ## persisted): logosd logs it as a warning
    text*: string ## one line (`logtext.oneLine`)

  Reply* = object
    error*: Opt[EngineError]
    view*: InstanceView
    views*: seq[InstanceView]
    answers*: seq[AuthzAnswer]
    changes*: seq[StateChange]
    bytes*: seq[byte] ## rqRc: the encoded response, unless `view` answers it
    admission*: Admission
    routes*: seq[LogosNSRuntimeControlRouteRecord]
    id*: string ## rqIdentity
    subs*: seq[pointer]
      ## rqUnsubscribe, rqReleaseHandle, rqCandidates, rqScoped: subscriptions,
      ## each with a reference the receiver drops
    ready*: bool ## rqScoped: the invocation's destination is open
    admitted*: bool ## rqDeliver: the handler may run
    diagnostics*: seq[Diagnostic] ## rqDiagnostics: those after `cursor`, oldest first
    overwritten*: uint64
      ## rqDiagnostics: the diagnostics after `cursor` dropped from the ring
      ## before this read
    pending*: bool ## rqCleanup
    bound*: bool ## rqAuthorityState: a Capability Authority is bound
    generation*: uint64 ## rqAuthorityState: the binding generation
    remoteUseIssuedAt*: uint64
    remoteUseUntil*: Opt[uint64]
      ## [SPEC RUNTIME §9.3.8] rqConnectRemoteAuth with a route: the validity of
      ## the remote_use_scope decision in force on it (G1368)
    capture*: CallCapture
      ## rqRc, rqRcPrecheck: what the applied Runtime Control decision
      ## requires the caller to record (`callaudit.nim`); empty: nothing
    name*: string ## rqRcDeliver: the admitted event's name (its bytes in `bytes`)
    host*: pointer
      ## rqRcDeliver: the subscriber's Module Host (a retained `hostsup.Host`),
      ## which the worker drops once the handler has returned; nil: none
    drained*: bool
      ## rqRcDeliver: the drain ends here (no entry left, the subscription
      ## inactive, or its quota used); the worker leaves it
    config*: ConfigState
      ## [I87] rqRc, rqConfigCommit: the target's configuration state for the
      ## response, with references the receiver releases (`config.release`)
    invalidations*: uint64
      ## [I87] rqRc phase 1 of a staging update: the invalidations its
      ## decisions (`answers`) were made under, with `generation`
    schemaAllowed*: bool
      ## [I87] rqConfigCommit: a `configuration-schema-mismatch` may carry its
      ## detail (the caller holds `get_configuration_schema` authority)
    conn*: uint64 ## [I90] rqMaterialize: the transported handle's link; 0: direct
    failure*: Opt[InvocationFailure]
      ## [I90] rqLinkCall: the call's failure as its Response gave it (the
      ## result is in `bytes`)
    recheck*: bool
      ## [I90] rqLinkCall: the session refused the request locally as
      ## INVALID_PARAMS; the caller's thread rebuilds the detail
    targets*: seq[PublishTarget]
      ## [I90] rqCandidates: the transported subscriber connections, each
      ## with a retained selected contract the receiver drops
    credit*: int ## [I90] rqLinkNext: the admitted Event's credit
    pubTag*: uint64 ## [I90] rqDeliverConn (scoped): the publication's tag
    uid*: uint32 ## [plan §2.8] rqMaterialize (hosted): the provider's expected peer uid
    module*: string ## [plan §2.8] rqMaterialize (hosted): the provider's module
    first*: ErrorCode ## [plan §2.8] rqHostedClosed: the handle's first terminal cause
    firstFollows*: bool ## [G1522] the same, when it is not known yet
    remote*: RemoteWork ## [G412] rqRc: the work of a remote record change
    legPath*: string
      ## [G414] rqRemoteRouteHello: the provider's endpoint the leg connects
      ## to; `bytes` is the leg's Hello and `id` the session's token
    legFdAdopted*: bool
      ## [G125 (b); G1000] rqMaterializeRemote: the engine took `Request.legFd`
      ## and closed it or handed it to the transport I/O thread, which closes
      ## it; set on every answer to that request once it reached the engine
    handoff*: Opt[InstanceHandoffInfo]
      ## [5-8] rqInstanceHandoff: verified handoff info of a package-backed instance
    facadeEstablish*: FacadeEstablishWork
      ## [5-7b] rqRc (`establish_route`): off-Runtime-thread facade/continuation work
    groupRev*: uint64
      ## [AMEND RUNTIME §5.3] rqUpdateHostGroup / rqRemoveHostGroup: new registry revision
    groupStatus*: HostGroupLiveStatus
      ## [IMPL-DECISION G1248] rqHostGroupStatus: authoritative live group status
    groupStopped*: bool
      ## [IMPL-DECISION G1248; D2-C2] rqForceStopHostGroup: true if a live GroupHost was terminated
    groupHostPtr*: pointer
      ## [IMPL-DECISION G1248; D2-C2] rqForceStopHostGroup: retained GroupHost to await outside Runtime thread
    withdrawn*: bool ## [IMPL-DECISION G1499] rqWithdrawRequest: the instance was stopped
    lost*: bool ## [IMPL-DECISION G1505] `call` made this answer: none was received
    upgraded*: Upgraded ## [G1505] rqUpgradeInstance
    refusal*: Opt[StateRefusal] ## [G1505] rqUpgradeInstance, with `error`
    replacement*: string ## [G1505] rqReplacementOf; rqUpgradeInstance: `movingTo`
    states*: seq[RetiredState] ## [G1505] rqRetiredStates
    facts*: seq[StateFacts] ## [G1505] rqInstanceFacts: the one, on the heap (G276)
    controlRun*: uint64
      ## [SPEC TRANSPORT §8.4.3.4] rqOpenRoutePrep: Control listener run id
    controlConnId*: uint64
      ## [SPEC TRANSPORT §8.4.3.4] rqOpenRoutePrep: Control listener conn id

  PublishTarget* = object
    ## [I90; plan §2.7] One transported subscriber connection of an ordinary
    ## publication.
    conn*: uint64
    route*: string
    blob*: pointer ## its selected contract (`ptr SchemaBlob`), retained

  ReplyChannel* = ptr Channel[Reply]

  Request* = object
    kind*: RequestKind
    origin*: Origin
    instance*: string
    module*: string ## rqStart, rqStop: the expected module name, when given
    record*: ModuleRecord
      ## rqCreate; rqRegisterDeclaration, with `configuration` and
      ## `persistentState`: the declaration's fields, which are not repeated in
      ## a field of their own (each message carries every field, G276)
    configuration*: Opt[AcceptedConfiguration] ## `record`'s declaration
    expectedRevision*: Opt[uint64]
    requestKey*: Opt[string] ## [SPEC RUNTIME §9.3] keyed `start_module`
    attempt*: string ## the attempt token of the binding a module called through
    reason*: string
    config*: EngineConfig
    bootstrap*: seq[BootstrapInstance] ## rqBootstrap; `instance` names orchestration
    transfers*: seq[StateTransfer] ## rqBootstrap: the `state_transfers` entries [I96]
    rc*: RcCall
    route*: string
    root*: Digest ## rqMaterialize: `expected_contract_root`
    rebuilt*: bool ## rqMaterialize: the construction input reconstructs `root`
    handle*: pointer ## a route handle's state
    bare*: string ## rqAdmit: the method name
    handler*: LogosRouteEndHandler
    userData*: pointer
    generation*: uint64 ## a route handle's or an invocation's path generation
    subId*: LogosSubscriptionId ## rqUnsubscribe
    outId*: ptr LogosSubscriptionId
      ## rqSubscribe: written before the subscription becomes active
    call*: pointer ## rqAdmit: the asynchronous call being admitted, if any
    ticket*: ptr CallTicket
      ## rqScoped, rqScopedConn, rqDeliverConn: the invocation's ticket
    callId*: uint64
      ## [P3 F1] rqDeliver, scoped: the invocation's call by its ticket's
      ## number, which the Runtime thread resolves on the route; 0: none
    scoped*: bool ## rqDeliver, rqDeliverConn: an invocation-scoped publication
    credit*: int ## [I90] rqLinkNext: the credit of the Event its handler finished
    pubTag*: uint64 ## [I90] rqPublishVerdict
    cursor*: uint64 ## rqDiagnostics: the serial of the last diagnostic read; 0: none
    abandon*: bool
      ## [I90] rqPublishVerdict: the publication was not sent (the loop is
      ## stopping); forget it
    payload*: seq[byte]
      ## rqAuthorityNotice: the event payload; empty when the publication was
      ## dropped before it was read (a malformed notice)
    hello*: seq[byte] ## [G414] rqRemoteRouteHello: the Hello frame's body
    channel*: seq[byte]
      ## [G414] rqRemoteRouteHello: the connection's channel binding; never logged
    ending*: FailureKind ## rqStopForAuthority: the classification
    gated*: bool
      ## rqRcDeliver: the worker holds the subscription's gate, so an entry
      ## may be admitted
    conn*: uint64 ## [I90] rqLinkCall: the handle's link
    sharedConn*: uint64
      ## [SPEC RUNTIME §4.1] rqMaterializeRemote: non-zero when attaching a new
      ## handle to an existing live shared remote provider connection
    certDeadlineMs*: Opt[uint64]
      ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.16] rqRemoteRouteHello: TLS cert `notAfter` ms
    sessionExpiresAt*: Opt[uint64]
      ## [SPEC RUNTIME §9.3.16; CORE3C-F1] verified session wall expiry (ms)
    sessionValidForMs*: Opt[uint64]
      ## [SPEC RUNTIME §9.3.16; CORE3C-F1] verified session monotonic validity (ms)
    sessionContinued*: bool
      ## [SPEC RUNTIME §9.3.16; CORE3C-F1] true ONLY when SessionRenewal installed `continued`
    hosted*: bool ## [plan §2.8] rqMaterialize: a hosted consumer's, whose host connects
    material*: bool
      ## [plan §2.8] rqMaterialize: the host holds unused invocation material
    op*: uint8
      ## [plan §2.8] rqHostedAdmit: 0 call, 1 subscribe, 2 unsubscribe, 3 observe
    closed*: Opt[ErrorCode]
      ## [plan §2.8] rqHostedAdmit: the host's connection ended with this code
    connectFailed*: bool ## [plan §2.8] rqHostedResult: the connection failed
    failCause*: uint8 ## [plan §2.8] rqHostedResult: its `ConnectFailure`
    code*: ErrorCode ## [plan §2.8] rqHostedResult, rqHostedClosed: its code
    legPath*: string ## [G416] rqMaterializeRemote: target process local-leg path
    hasLegFd*: bool ## [G125 (b)] rqMaterializeRemote: adopt `legFd` instead of `legPath`
    legFd*: cint ## [G125 (b)] rqMaterializeRemote: pre-connected `socketpair` fd
    localTicket*: seq[byte] ## [G416] rqMaterializeRemote: 32-byte one-time local ticket
    controlRun*: uint64
      ## [SPEC TRANSPORT §8.4.3.4] rqOpenAdmissionHello: Control listener run id
    controlConnId*: uint64
      ## [SPEC TRANSPORT §8.4.3.4] rqOpenAdmissionHello: Control listener conn id
    accessBytes*: seq[byte] ## [G416] rqMaterializeRemote: encoded route_access
    remoteSrc*: pointer ## [G799] rqAttachRemoteSrc
    remoteSrcHooks*: ptr RemoteSrcHooks
      ## [G799] rqAttachRemoteSrc: the caller's, who waits for the reply
    expiresAt*: Opt[uint64]
      ## [G416] rqEnterSrcRoute, rqMaterializeRemote: remote route expiry
    routeRev*: uint64
      ## rqEnterSrcRoute, rqMaterializeRemote, rqUpdateSrcRoute: which state of
      ## the route `expiresAt` is of (`RemoteSourceRoute.rev`)
    remoteUseTarget*: string ## [SPEC RUNTIME §9.3.8] rqEnterSrcRoute: target Runtime id
    remoteOpen*: bool ## rqEnterSrcRoute: the route is under Open Admission
    remoteUseBinding*: seq[byte]
      ## [SPEC RUNTIME §9.3.8] rqEnterSrcRoute: canonical invocation binding
    remoteUseControl*: seq[byte]
      ## [G1379] rqEnterSrcRoute, rqUpdateSrcRoute, rqConnectRemoteAuth: the
      ## canonical binding of the route's Runtime Control address
    remoteUseIssuedAt*: uint64
      ## [SPEC RUNTIME §9.3.8] rqEnterSrcRoute: remote_use_scope issued_at
    remoteUseUntil*: Opt[uint64]
      ## [SPEC RUNTIME §9.3.8] rqEnterSrcRoute: remote_use_scope valid_until
    remoteUseGrants*: seq[string]
      ## [SPEC RUNTIME §9.3.8] rqEnterSrcRoute: remote_use_scope grants
    authSeq*: uint64
      ## [SPEC RUNTIME §9.3.8] rqEnterSrcRoute: the authority changes the
      ## remote_use_scope decision is as new as (`RemoteSrcHooks.authorityChanged`)
    decideBy*: Opt[MonoTime]
      ## [G1368] rqConnectRemoteAuth: when its answer is needed at the latest
    packagePin*: PackagePin ## [5-8 D1(b)] rqSetPackagePin: exact package pin
    upgrade*: seq[UpgradeRequest]
      ## [G1505] rqUpgradeInstance: the one request, on the heap (G276)
    persistentState*: bool
      ## [5-8 D1(b)] rqSetPackagePin, rqRegisterDeclaration: fresh state assignment
    pinPlacement*: string ## [G1139; D1-C1] rqSetPackagePin: `"process"` or `"sandbox"`
    hostProgram*: Opt[string] ## [G1126] rqSetHostProgram: the program, or none
    channelRule*: HostChannelRule ## [G1132] rqSetHostChannel: module-wide rule
    channelName*: string ## [G1132] rqRemoveHostChannel: channel name
    resourceFolder*: Opt[string] ## [G1133] rqSetResourceFolder: canonical dir or none
    hostGroupDef*: HostGroupDef ## [AMEND RUNTIME §5.3] rqUpdateHostGroup
    hostGroupName*: string
      ## [AMEND RUNTIME §5.3; G1248] rqRemoveHostGroup, rqHostGroupStatus, rqForceStopHostGroup
    hostGroupEventHook*: HostGroupEventHook ## [G1248] rqSetHostGroupHook
    hostGroupEventData*: pointer ## [G1248] rqSetHostGroupHook
    facadeRun*: uint64 ## [5-7b] facade target process run id
    facadeStops*: uint64 ## `RemoteWork.facadeStops`
    facadeRefresh*: FacadeRefreshCommit ## [5-7b] rqFacadeRefreshCommit
    enrolledRuntimes*: seq[string] ## [RDC-F4] rqUpdateRemoteEnrolled
    openTrusted*: seq[string]
      ## rqUpdateRemoteEnrolled: the Runtimes trusted as Open Admission targets
    authz*: seq[AuthzRequest] ## rqAuthorizeRemoteTrust
    facadeConfig*: seq[RemoteFacadeConfig]
      ## [RDC-F5] rqAddFacade: the one facade, on the heap (G276)
    routingRules*: seq[RoutingRule] ## [RDC-F5] rqSetRouting
    orderingPairs*: seq[(string, string)] ## [RDC-F5] rqSetOrdering
    stopDeadlineMs*: Opt[uint64] ## [RDC-F5] rqSetStopDeadline
    reply*: ReplyChannel

  JobKind* = enum
    jkQuit ## first and without fields, as `MsgKind`
    jkBind
    jkInit
    jkDestroy
    jkObserveEnd ## a route handle's terminal callback
    jkComplete ## an asynchronous call's completion callback
    jkRequestCancel ## a deferred invocation's `request_cancel` hook
    jkApply ## [I87] `_MODULE_apply_configuration` on a live context
    jkLoader ## [I89] one call of the bound Module Loader (`LoaderJob`)

  Job* = object
    id*: int
    case kind*: JobKind
    of jkBind:
      spec*: BindSpec
    of jkInit:
      init*: ModuleInitFn
      input*: ptr LogosModuleInitInput
    of jkDestroy:
      destroy*: ModuleDestroyFn
      context*: ptr LogosModuleContext
    of jkObserveEnd:
      handle*: pointer
    of jkComplete:
      call*: pointer
    of jkRequestCancel:
      deferred*: pointer
    of jkApply:
      apply*: ModuleApplyConfigurationFn
      applyContext*: ptr LogosModuleContext
      applyData*: ptr UncheckedArray[uint8]
        ## the `configuration_input`, which the engine keeps until the hook
        ## has returned
      applyLen*: int
    of jkLoader:
      loader*: LoaderJob
    of jkQuit:
      discard

  LoaderJob* = object
    ## [SPEC RUNTIME l.1568-1583; plan §2.6] One Module Loader method called by
    ## the Runtime with a SYSTEM_SERVICE context on a lifecycle worker, which
    ## then reads and checks the response (`loaderbinding.readReply`).
    meth*: LoaderMethod
    request*: seq[byte] ## the encoded request
    instance*: string ## the request's module instance (none for list_capabilities)
    realization*: Opt[string] ## the request's realization id, if it names one
    dispatch*: ModuleDispatchFn ## the Loader realization's
    free*: ModuleFreeFn
    context*: ptr LogosModuleContext
    access*: pointer ## the Loader instance's invocation-access state
    ticket*: ptr CallTicket ## cancelled when the attempt is cancelled or expires
    runtimeId*: string
    confirming*: bool
      ## [plan §2.11 step 4, §2.12] a release made for the protected
      ## mechanism's confirmation, after the Loader was lost; every other job
      ## is answered as an invocation failure without a call once it is

  EvalJobKind* = enum
    ejQuit ## first and without fields, as `MsgKind`
    ejRun

  EvalJob* = object
    ## One `evaluate` for an evaluation worker (`authbinding.nim`): the bound
    ## Capability Authority's realization, read when it was dispatched.
    case kind*: EvalJobKind
    of ejRun:
      id*: int
      request*: seq[byte] ## the encoded `evaluate_request`
      dispatch*: ModuleDispatchFn
      free*: ModuleFreeFn
      context*: ptr LogosModuleContext
      access*: pointer ## the authority's invocation-access state
      ticket*: ptr CallTicket ## marked cancelled when the deadline passes
      runtimeId*: string
      profile*: ProfileSource
        ## [I93] the selected permission profile; the worker checks the
        ## decision's permission scopes against its own copy
    of ejQuit:
      discard

  CallJobKind* = enum
    cjQuit ## first and without fields, as `MsgKind`
    cjRun
    cjActivate
      ## [I90; plan §2.7] a Subscribe a session received: `rqActivate`, then
      ## the SubscriptionResult

  CallJob* = object
    ## What a call worker runs (`asynccall.runCall`, `engine.activation`).
    case kind*: CallJobKind
    of cjRun:
      call*: pointer
    of cjActivate:
      conn*: uint64
      subId*: uint64
      event*: string
    of cjQuit:
      discard

  RcJobKind* = enum
    rjQuit ## first and without fields, as `MsgKind`
    rjDrain
    rjLinkDrain
      ## [I90] one drain of a transported subscription (`events.linkDrain`),
      ## holding one reference to its `SubState`
    rjSubEnd
      ## [G225] one report of a binding-ended subscription
      ## (`rcevents.runReport`)

  RcJob* = object
    ## [G178] What an event worker runs: one drain of one Runtime Control
    ## subscription (`rcevents.drain`), holding one reference to it.
    case kind*: RcJobKind
    of rjDrain, rjLinkDrain:
      sub*: pointer
    of rjSubEnd:
      report*: int ## the Runtime thread's number for it (`mkSubEndDone`)
      owner*: pointer
        ## a route handle's `HandleState`, holding one reference, or a
        ## binding's `AttemptServices`
      onHandle*: bool
      subId*: uint64
      reason*: ErrorCode
    of rjQuit:
      discard

  AsyncEvent* = enum
    aeSubmit ## an asynchronous call was submitted
    aeTerminal ## its terminal outcome was decided off the Runtime thread
    aeDeferred ## it was handed to a deferred provider (`extra`)
    aeHook ## a deferred invocation's `request_cancel` is due (`extra`)
    aeLinkHold
      ## [I90; Rev R5] a call was prepared on a transported handle: its link
      ## (`extra`, the `ConnId`) stays until the call is submitted or released
    aeLinkDrop ## [I90] such a call was released unsubmitted

  MsgKind* = enum
    ## [IMPL] The first kind carries no fields. Nim 2.2.14's `=wasMoved` for a
    ## case object resets the active branch, sets the discriminator to its
    ## first value and then resets that branch too, reading the discriminators
    ## of case objects nested in it from bytes another branch wrote. Their
    ## `switch` ends in `__builtin_unreachable()`, so a stale value is
    ## undefined behaviour: GCC -O3 on Linux ran off the end of the hook
    ## (`Msg` with `Request.rc` first, `Job` with `BindSpec` first). A
    ## field-less first branch leaves nothing to reset.
    mkJobDone ## any other job returned
    mkRequest
    mkBound
    mkInitialized
    mkDestroyed
    mkCallDone ## a route call admitted into a provider has left it
    mkDiagnostic ## a diagnostic recorded off the Runtime thread
    mkAsync ## an asynchronous call's event (`AsyncEvent`)
    mkCallJobDone ## a call worker finished with a call
    mkCompleted ## a completion callback job returned
    mkDeferredIdle ## a deferred invocation has no execution or entry left
    mkEvaluated ## an evaluation worker finished one `evaluate` (`job`)
    mkRcHandled ## [G178] a Runtime Control event handler returned (`target`)
    mkApplied ## [I87] `_MODULE_apply_configuration` returned (`res`)
    mkLoaderReply ## [I89] a Module Loader call returned (`loaderReply`)
    mkIo ## [I90] an event of the transport I/O thread (`io`)
    mkHostEnded
      ## [I91; R27] a Module Host's end, before the Loader reports anything
      ## that follows from it (`host`, `hostEnd`)
    mkLockAsked
      ## [IMPL-DECISION G1525] a member joined a group host whose lock its store may not
      ## name, and its start waits for the answer (`host`)
    mkSubEndDone ## [G225] a subscription-end report job ended (`job`)
    mkSysCallDone ## [G492] the binding's own worker finished with a call
    mkHandoffVerified ## [G730] a Package Manager handoff was verified (`job`)
    mkFacadeProcEnded ## [5-7b] a facade's target process ended unexpectedly

  HostEndNote* = object
    ## [R7] How a Module Host ended, as plain values (`hostsup.HostEnd`).
    orderly*: bool ## a terminal lane-0 message came first
    byRuntime*: bool ## the Runtime ended it
    endedBecauseOfPeer*: bool
      ## [AMEND RUNTIME §9.3.19; C3-C4] shared host was ended because of a peer;
      ## bystander classifies as `host-terminated` and keeps its intent
    memberAlone*: bool
      ## [AMEND RUNTIME §9.3.19] this member's carrier ended while the shared
      ## Module Host continued running; classifies as `other`
    lost*: string ## why its carrier failed; empty: it did not
    how*: string ## its exit status or signal, for diagnostics
    clean*: bool ## [IMPL-DECISION G567] it exited, with status 0
    groupName*: string ## [IMPL-DECISION G1248] host-group name (empty for solo hosts)
    groupGen*: uint64 ## [IMPL-DECISION G1248] GroupHost generation (0 for solo hosts)
    operatorStopped*: bool
      ## [IMPL-DECISION G1248; D2-C2] true when ended by `runtimeForceStopHostGroup`

  HandoffFailureKind* = enum
    hfNotReady ## PM binding unavailable, transport loss, timeout, or cancelled
    hfRefused ## PM returned a typed package_error refusal
    hfInvalid ## Malformed/inconsistent handoff or failed independent validation

  HandoffFailure* = object
    kind*: HandoffFailureKind
    reason*: string
    pmCode*: Opt[string]

  VerifiedHandoff* = object
    ## [SPEC PM §12; RUNTIME §8; 5-8] Independently verified handoff ready to
    ## build or re-verify a package-backed module instance.
    record*: ModuleRecord
    selection*: RetainedPackageSelection
    configuration*: Opt[AcceptedConfiguration]

  HandoffVerdict* = Result[VerifiedHandoff, HandoffFailure]

  HandoffNote* = object
    ## [G730] A `HandoffVerdict` in a message. Not a `Result`: both its branches
    ## nest case objects, which a move of the message must not reset (`MsgKind`).
    ## The handoff is on the heap, so the channel's slot keeps no digest of it
    ## (G276).
    handoff*: seq[VerifiedHandoff] ## the one verified, else none and `failure`
    failure*: HandoffFailure

  HandoffJob* = object
    ## [G730] What `handoffcheck.verifyHandoff` takes; `quit` ends the worker.
    quit*: bool
    id*: int
    outcome*: CallOutcome
    pin*: PackagePin
    module*: string
    placement*: string
      ## [G992] the instance's declared placement, `process` or `sandbox`
    stateAssignment*: Opt[string]
    provisioned*: Opt[seq[byte]]

  Msg* = object
    job*: int
    case kind*: MsgKind
    of mkRequest:
      request*: Request
    of mkBound:
      bound*: BindResult
    of mkInitialized, mkApplied:
      res*: LogosResult
      context*: ptr LogosModuleContext ## mkInitialized
    of mkDestroyed, mkJobDone, mkSubEndDone:
      discard
    of mkCallDone:
      provider*: string
      route*: string
      ticket*: ptr CallTicket
    of mkDiagnostic:
      text*: string
      warn*: bool ## [I95 amended 2026-11-16] logged as a warning
      open*: bool ## about a consumer without an enrollment (`openlog.nim`)
      ofRoute*: string ## the same, when this route is one's
      news*: OpenNews
      cause*: string ## how a count names it, in the Runtime's own words
      times*: uint64
    of mkAsync, mkCallJobDone, mkCompleted, mkDeferredIdle, mkRcHandled, mkSysCallDone:
      event*: AsyncEvent
      target*: pointer ## the asynchronous call, or the deferred invocation
      extra*: pointer
    of mkEvaluated:
      evaluated*: EvalResult
    of mkLoaderReply:
      loaderReply*: LoaderReply
    of mkHandoffVerified:
      verified*: HandoffNote
    of mkIo:
      io*: IoEvent
    of mkHostEnded, mkLockAsked:
      host*: pointer ## retained for the message; the Runtime thread drops it
      hostEnd*: HostEndNote ## `mkHostEnded`'s
    of mkFacadeProcEnded:
      facadeProvider*: string
      facadeRun*: uint64
      facadeHow*: string

  ReplySlot = object
    ## One reply channel, reused by one call after another [IMPL]. A sender
    ## signals the channel after releasing its lock (Nim 2.2.14
    ## `channels_builtin.sendImpl`), so the receiver cannot tell when the
    ## sender is done with it; a channel closed and freed after each reply
    ## takes that late signal in freed memory, often the next call's channel,
    ## whose wake-up is then lost. Slots are closed only by `close`, after the
    ## Runtime thread has been joined.
    ch: Channel[Reply]
    nextFree: ptr ReplySlot
    nextAll: ptr ReplySlot

  Shared* = object
    inbox*: Channel[Msg]
    jobs*: Channel[Job]
    bell*: Bell
    slotLock*: Lock
    freeSlots: ptr ReplySlot
    allSlots: ptr ReplySlot
    runtime*: Thread[ptr Shared]
    workers*: array[MaxWorkers + MaxNestedWorkers, Thread[ptr Shared]]
    spawned*: int ## written by the Runtime thread only
    calls*: Channel[CallJob]
    callWorkers*: array[MaxCallWorkers + MaxNestedCallWorkers, Thread[ptr Shared]]
    callSpawned*: int ## written by the Runtime thread only
    callInJob*: Atomic[int]
      ## [G242 revised] call workers inside a job, from taking it until its
      ## completion message is sent; a worker spawned but not yet running one
      ## is not. A refusal needs all of them inside one
    callTaken*: Atomic[int] ## [G242 revised] call jobs taken so far
    evals*: Channel[EvalJob] ## the ordinary evaluation lane
    evalWorkers*: array[EvalWorkers, Thread[ptr Shared]]
    evalSpawned*: int ## written by the Runtime thread only
    renewals*: Channel[EvalJob]
      ## [SPEC CA §5.1] the renewal lane: execution renewals only
    renewWorker*: Thread[ptr Shared]
    renewSpawned*: bool ## written by the Runtime thread only
    sysCalls*: Channel[CallJob]
      ## [G492] the system-service binding's own lane: the provider side of
      ## its sessions' calls, outside the shared call workers
    sysWorker*: Thread[ptr Shared]
    sysSpawned*: bool ## written by the Runtime thread only
    handoffs*: Channel[HandoffJob]
      ## [G730] Package Manager handoffs to decode and verify, off the Runtime
      ## thread and one at a time
    handoffWorker*: Thread[ptr Shared]
    handoffSpawned*: bool ## written by the Runtime thread only
    rcJobs*: Channel[RcJob] ## [G178] drains for the event workers
    rcWorkers*: array[MaxEventWorkers, Thread[ptr Shared]]
    rcSpawned*: int ## written by the Runtime thread only
    outstanding*: Atomic[int] ## asynchronous calls prepared and not yet freed
    finished*: bool ## the Runtime thread has left its loop
    storeWasNew*: Atomic[bool]
      ## [G1002] the state store was new when the engine took its lock
      ## (`Store.wasNew`); written before `openEngine` returns
    shutdownCompleted*: Atomic[bool]
      ## [SPEC RUNTIME §13.2; G1001] set once, by the Runtime thread, when its
      ## shutdown sequence completed; never reset. A host reads it to close
      ## what still uses the engine (the remote parts) before freeing it
    audit*: AuditLog ## [SPEC CA l.1202, l.1374] the retained call records
    clock*: Clock ## the configured clock, for call-record timestamps
    payloadDepth*: int
      ## [IF-02, I88] `EngineConfig.maxPayloadDepth`, filled in; written before
      ## any thread starts
    side*: SideTable
      ## [I89] the private handoffs with the Module Loader; made before any
      ## thread starts and freed after every thread has left, so a Loader
      ## thread still running never reads a freed table
    loaderLost*: Atomic[bool]
      ## [SPEC RUNTIME l.1573; plan §2.11 step 1] the Module Loader has
      ## failed: a queued Loader job is answered as an invocation failure
      ## without a call
    tport*: TransportPorts
      ## [I90] the port to the transport I/O thread (`tport.nim`); made at
      ## open, started only when needed, closed after every worker has left
    hosts*: pointer
      ## [plan §2.3; G265] the `hostsup.HostSupervisor` when `moduleHost` is
      ## configured, else nil; made at open, closed after the Runtime thread
      ## ends its loop and before any worker is joined
    remoteLock*: Lock
      ## [G412] held by a `set_remote_listener` or `set_provider_export` call
      ## from its phase 1 to its end, so their work never interleaves
    remote*: RemoteDriver
      ## [G411] `EngineConfig.remote`'s, written before any thread starts
    limits*: EngineLimits
      ## `EngineConfig.limits` with the defaults filled in, for the remote side's
      ## threads; written before any thread starts
    evaluationDeadline*: Duration
      ## `AuthorityPolicy.evaluationDeadline` with the default filled in, for the
      ## remote side; written before any thread starts
    remoteSrc*: pointer
      ## [G416, G572] `remotesrc.RemoteSrc`, given by `host.nim` before bootstrap; written
      ## by the Runtime thread (`rqAttachRemoteSrc`), and read elsewhere only by what
      ## began later
    remoteSrcHooks*: RemoteSrcHooks
      ## [G416, G572, G573, G575] callbacks into `remotesrc`
    when defined(lcnTestHooks):
      faults*: LoaderFaultBox ## [D27 revised; plan §2.12] the injected faults
      ownFaults*: bool ## `faults` is the engine's own, freed with it
      takeAtForTests*: Atomic[int64]
        ## [G242 revised] the latest time a call worker took a job, in
        ## `MonoTime` ticks (ns): the largest stamp, each written after
        ## `callTaken` counts its take
      refusalsForTests*: Atomic[int] ## [G242 revised] queued calls refused
      refusedAtForTests*: array[8, Atomic[int64]]
        ## [G242 revised] when each of the first eight was refused (ticks)
      refusedTakeForTests*: array[8, Atomic[int64]]
        ## [G242 revised] the latest take the Runtime had seen then (ticks)
      releasesForTests*: Atomic[int]
        ## releases the Module Loader answered, each answer posted
      mostSharedForTests*: Atomic[int]
        ## [G1397] the most changes one state write covered, of those that waited
      waitedForTests*: Atomic[int]
        ## how often the Runtime thread waited for a message or its next deadline
      onePassForTests*: Atomic[bool]
        ## the messages of `shutdownInOnePassForTests` or `holdPassForTests` are all
        ## posted
      ownedSeenForTests*: Atomic[int]
        ## [G1431] the realizations requested whose ownership was found in the store
      inboxLenForTests*: Atomic[int]
        ## [G1431] the messages in `inbox`; another thread must not read its own count

  Engine* = ptr Shared

when defined(lcnTestHooks):
  from std/os import sleep

  var
    rcAnswerHold: Atomic[int] ## 1 + the held method's ordinal; 0: none
    rcAnswersHeld: Atomic[int] ## calls waiting at the hold

  proc holdRcAnswerForTests*(m: RcMethod) =
    ## [I97] Each successful call of `m` waits with the Runtime's answer in
    ## hand, before its outcome is decided, until `releaseRcAnswerForTests`.
    rcAnswerHold.store(ord(m) + 1)

  proc releaseRcAnswerForTests*() =
    rcAnswerHold.store(0)

  proc rcAnswerHeldForTests*(): bool =
    rcAnswersHeld.load > 0

  proc waitAtRcAnswerHold*(m: RcMethod) =
    if rcAnswerHold.load != ord(m) + 1:
      return
    rcAnswersHeld += 1
    while rcAnswerHold.load == ord(m) + 1:
      sleep(1)
    rcAnswersHeld -= 1

  var
    handoffHold: Atomic[bool]
    handoffsHeld: Atomic[int] ## handoffs waiting at the hold, unverified

  proc holdHandoffsForTests*(held: bool) =
    ## [G730] Every verification of a handoff waits before it begins.
    handoffHold.store(held)

  proc handoffsHeldForTests*(): int =
    handoffsHeld.load

  proc waitAtHandoffHold*() =
    if not handoffHold.load:
      return
    handoffsHeld += 1
    while handoffHold.load:
      sleep(1)
    handoffsHeld -= 1

  var
    queueBoundHold: Atomic[bool]
    queueBoundsHeld: Atomic[int] ## publishers waiting at the hold

  proc holdQueueBoundForTests*(on: bool) =
    ## [P3 §12.1] A publisher that found a subscription's delivery queue at
    ## its bound, and deactivated the subscription, waits before it tells
    ## the Runtime thread (`events.deliverOrQueue`).
    queueBoundHold.store(on)

  proc queueBoundHeldForTests*(): bool =
    queueBoundsHeld.load > 0

  proc waitAtQueueBoundHold*() =
    if not queueBoundHold.load:
      return
    queueBoundsHeld += 1
    while queueBoundHold.load:
      sleep(1)
    queueBoundsHeld -= 1

const AuthorityEndings* = {
  fkAuthorityDenied, fkAuthorityExpired, fkAuthorityRevoked, fkAuthorityEvaluationFailed
} ## [SPEC RUNTIME l.3605; G168 extended] what an authority stop leaves

func classification*(f: Failure): string =
  ## [SPEC RUNTIME §9.3] The failure code reported for `f`.
  if f.kind == fkLoader:
    "loader-" & $f.loader
  else:
    $f.kind

const OpenLimitBounds*: array[OpenLimit, tuple[default, least, most: int]] = [
  olEvals: (64, 1, 256),
  olEvalsPerListener: (16, 1, 256),
  olEvalRate: (256, 1, 100_000),
  olEvalRatePerListener: (64, 1, 100_000),
  olAssociations: (1024, 1, 65_536),
  olAssociationsPerListener: (256, 1, 65_536),
  olRoutes: (16, 1, 1024),
  olKept: (64, 1, 4096),
  olKeptTotal: (4096, 1, 65_536),
  olEndedRoutes: (4096, 16, 8192),
  olIdle: (300_000, 10_000, 86_400_000),
  olLines: (16, 1, 1024),
  olLineInterval: (60_000, 1_000, 3_600_000),
  olLinesKept: (256, 16, 4096),
  olPending: (64 * 1024, 1024, 16 * 1024 * 1024),
  olReevals: (16, 1, 256),
  olControlWorkers: (4, 1, 7),
  olEvalWorkers: (2, 1, 3),
  olHintInterval: (1_000, 100, 60_000),
  olOutgoing: (256, 1, 65_536),
  olOutgoingPerConsumer: (64, 1, 65_536),
]
  ## [IMPL] Each limit's default and the range `remote.open_admission` takes.
  ## The engine's own setting takes any value above 0: tests set them small.

func open*(l: var EngineLimits, o: OpenLimit): var int =
  ## The field of `l` that holds `o`.
  case o
  of olEvals:
    result = l.openMaxEvalsTotal
  of olEvalsPerListener:
    result = l.openMaxEvalsPerListener
  of olEvalRate:
    result = l.openEvalRatePerSecTotal
  of olEvalRatePerListener:
    result = l.openEvalRatePerSecPerListener
  of olAssociations:
    result = l.openMaxAssociationsTotal
  of olAssociationsPerListener:
    result = l.openMaxAssociationsPerListener
  of olRoutes:
    result = l.openMaxRoutesPerAdmission
  of olKept:
    result = l.openKeptPerAdmission
  of olKeptTotal:
    result = l.openKeptTotal
  of olEndedRoutes:
    result = l.openEndedRoutesKept
  of olIdle:
    result = l.openIdleMs
  of olLines:
    result = l.openDiagnosticLines
  of olLineInterval:
    result = l.openDiagnosticIntervalMs
  of olLinesKept:
    result = l.openDiagnosticsKept
  of olPending:
    result = l.openPendingBytes
  of olReevals:
    result = l.openMaxReevals
  of olControlWorkers:
    result = l.openControlWorkers
  of olEvalWorkers:
    result = l.openEvalWorkers
  of olHintInterval:
    result = l.openHintIntervalMs
  of olOutgoing:
    result = l.openMaxOutgoing
  of olOutgoingPerConsumer:
    result = l.openMaxOutgoingPerConsumer

func effective*(l: EngineLimits): EngineLimits =
  ## The limits with every 0 replaced by its default.
  result = l
  template fill(field, value: untyped) =
    if result.field <= default(typeof(result.field)):
      result.field = value

  fill(listResponseBytes, 4 * 1024 * 1024)
  fill(snapshotsPerConsumer, 8)
  fill(snapshotBytesPerConsumer, 8 * 1024 * 1024)
  fill(snapshotsTotal, 256)
  fill(snapshotBytesTotal, 64 * 1024 * 1024)
  fill(snapshotIdle, initDuration(minutes = 10))
  fill(snapshotLifetime, initDuration(hours = 1))
  fill(endRegsPerConsumer, 1024)
  fill(endRegsTotal, 16384)
  fill(rcQueue, 256)
  fill(eventQueue, 1024)
  fill(eventQueueBytes, 16 * 1024 * 1024)
  fill(rcUnjudged, 256)
  fill(rcHintFacts, 1024)
  fill(rcSubsPerSubscriber, 32)
  fill(rcSubsTotal, 1024)
  fill(rcWorkersPerSubscriber, 4)
  fill(rcDrainQuota, 16)
  fill(starvationDelay, initDuration(milliseconds = 50))
  fill(refuseDelay, initDuration(seconds = 1))
  for o in OpenLimit:
    if result.open(o) <= 0:
      result.open(o) = OpenLimitBounds[o].default
  # [G178 (D2)] Room for one pending hint of each collection: a stalled
  # `inventory_changed` handler never loses its subscription.
  result.rcQueue = max(result.rcQueue, 2)

proc ticketCancelled*(t: ptr CallTicket): bool =
  ## [SPEC INTERFACE l.3308] Whether the call's cancellation is known at the
  ## provider boundary: the Runtime thread marked its ticket cancelled.
  t != nil and t.cancelled.load

proc newRuntimeInstanceId*(): string =
  ## A lowercase canonical UUID version 4 (RFC 9562), the form the remote
  ## profiles require (RUNTIME l.2592-2593).
  var b: array[16, byte]
  doAssert urandom(b), "no system randomness"
  b[6] = (b[6] and 0x0F'u8) or 0x40'u8
  b[8] = (b[8] and 0x3F'u8) or 0x80'u8
  const hex = "0123456789abcdef"
  for i, x in b:
    if i in [4, 6, 8, 10]:
      result.add('-')
    result.add(hex[int(x shr 4)])
    result.add(hex[int(x and 0x0F)])

func stopDeadlineFor*(c: EngineConfig, instance, module: string): Duration =
  ## [IMPL-DECISION G561] The stop deadline figure of `instance` of `module`.
  c.stopDeadlines.byInstance.getOrDefault(
    instance, c.stopDeadlines.byModule.getOrDefault(module, c.stopDeadline)
  )

proc defaultConfig*(workDir: string): EngineConfig =
  ## A configuration with a fresh Runtime identity and allow-all policy.
  EngineConfig(
    runtimeInstanceId: newRuntimeInstanceId(),
    workDir: workDir,
    policy: allowAll(),
    startupDeadline: DefaultStartupDeadline,
    loaderStartupDeadline: DefaultLoaderStartupDeadline,
    stopDeadline: DefaultStopDeadline,
    shutdownGrace: DefaultShutdownGrace,
    applyDeadline: DefaultApplyDeadline,
    endedRoutes: DefaultEndedRoutes,
  )

func isRuntimeForm*(name: string): bool =
  ## [IMPL] A name of the form this Runtime gives what it creates:
  ## `m-` (instance), `s-` (state assignment) or `p-` (provider), 32 lowercase
  ## hex digits, `-` and a decimal number. The host configuration may not use
  ## one, and the random prefix keeps every later one apart from it (I82). So a
  ## retired Runtime-assigned instance id is kept as a tombstone only when it
  ## holds a state assignment (engine.nim, `retireMutation`).
  if name.len < 36 or name[0] notin {'m', 's', 'p'} or name[1] != '-' or name[34] != '-':
    return false
  for i in 2 .. 33:
    if name[i] notin {'0' .. '9', 'a' .. 'f'}:
      return false
  for i in 35 ..< name.len:
    if name[i] notin {'0' .. '9'}:
      return false
  true

func hostOrigin*(): Origin =
  Origin(host: true)

func moduleOrigin*(instance: string): Origin =
  Origin(instance: instance)

func engineError*(code: ErrorCode, message: string): EngineError =
  EngineError(code: code, message: message)

func typedError*(code: RcErrorCode, current = Opt.none(uint64)): EngineError =
  ## [SPEC RUNTIME l.1818-1822] A typed outcome (`EngineError.typed`).
  EngineError(
    code: ecModule,
    message: $code,
    typed: Opt.some(TypedError(code: code, currentRevision: current)),
  )

func isTyped*(e: EngineError): bool =
  ## A typed Runtime Control outcome, which callers must not read by `code`.
  e.typed.isSome

# Worker threads -----------------------------------------------------------------

proc post*(s: ptr Shared, m: sink Msg) =
  try:
    s.inbox.send(m)
    when defined(lcnTestHooks):
      s.inboxLenForTests += 1
  except Exception:
    discard # [IMPL] cannot happen for these value-only messages
  s.bell.ring()

proc insideStop*(deadline: MonoTime): MonoTime =
  ## [IMPL-DECISION G575, G260] When the Runtime ends what a stopping instance
  ## still waits for: a margin before its stop deadline, 1 s or a quarter of
  ## what is left, in which the module wakes its thread and returns from
  ## `_MODULE_destroy`. At the deadline itself a hosted one is ended. Never
  ## after the deadline, never in the past, and not within 10 ms unless the
  ## deadline is.
  let
    now = getMonoTime()
    left = inNanoseconds(deadline - now)
  if left <= 0:
    return now
  let wait = max(10_000_000'i64, left - min(1_000_000_000'i64, left div 4))
  now + initDuration(nanoseconds = min(left, wait))

proc diagnose*(s: ptr Shared, text: string, warn = false) =
  ## [SPEC RUNTIME l.1149] Records a diagnostic from any thread.
  s.post(Msg(kind: mkDiagnostic, text: text, warn: warn))

proc diagnoseOpen*(
    s: ptr Shared,
    news: OpenNews,
    cause, text: string,
    count = 1'u64,
    warn = false,
    route = "",
) =
  ## [IMPL; G1357; SPEC RUNTIME l.3427-3440] The same for what a consumer without an
  ## enrollment caused, or, with `route`, for what happened on that route,
  ## whose consumer may be one: its own line, or counted (`openlog.nim`).
  s.post(
    Msg(
      kind: mkDiagnostic,
      text: text,
      warn: warn,
      open: route.len == 0,
      ofRoute: route,
      news: news,
      cause: cause,
      times: count,
    )
  )

proc takeSlot(e: Engine): ptr ReplySlot =
  withLock e.slotLock:
    result = e.freeSlots
    if result != nil:
      e.freeSlots = result.nextFree
    else:
      result = createShared(ReplySlot)
      result.ch.open()
      result.nextAll = e.allSlots
      e.allSlots = result

proc giveSlot(e: Engine, slot: ptr ReplySlot) =
  withLock e.slotLock:
    slot.nextFree = e.freeSlots
    e.freeSlots = slot

proc call*(e: Engine, q: sink Request): Reply =
  ## Sends `q` to the Runtime thread and waits for its one reply.
  let slot = e.takeSlot()
  let carriedLeg = q.hasLegFd
  q.reply = addr slot.ch
  e.post(Msg(kind: mkRequest, request: q))
  try:
    result = slot.ch.recv()
  except Exception:
    # The slot stays out of use: its reply may still arrive. [IMPL-DECISION
    # G1000] So may the engine have adopted a leg the request carried: the
    # answer says adopted, and the binding leaves the descriptor alone. A leak
    # is the safer answer than a second close. No test reaches this: the
    # receive does not raise in any case the suites can make.
    return Reply(
      error: Opt.some(engineError(ecNotReady, "no reply")),
      legFdAdopted: carriedLeg,
      lost: true,
    )
  e.giveSlot(slot)

proc closeSlots*(e: Engine) =
  ## Closes and frees every reply channel: only after the Runtime thread has
  ## been joined.
  var slot = e.allSlots
  while slot != nil:
    let next = slot.nextAll
    slot.ch.close()
    deallocShared(slot)
    slot = next
  e.allSlots = nil
  e.freeSlots = nil

func isValidHostChannelName*(name: string): bool =
  ## [G1130; C2-R1] Channel identifiers match `[a-z0-9._-]` (1..64 bytes),
  ## forbidding NUL bytes and arbitrary characters so `cstring` handoff and
  ## deduplication keys never collide or truncate.
  if name.len == 0 or name.len > 64:
    return false
  for c in name:
    if c notin {'a' .. 'z', '0' .. '9', '.', '_', '-'}:
      return false
  true
