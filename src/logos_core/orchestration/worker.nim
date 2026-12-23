## The reference orchestration module's worker thread (DECISIONS I94; RUNTIME
## l.65-66, l.173-185, l.1553-1556, l.3283-3286, l.3631-3652, l.3663-3670).
##
## One worker per orchestration instance makes every decision, every Runtime
## Control call and every state-file write. Other threads only hand it data:
##
## - Event handlers (the Runtime's event workers, G178) copy the event's bytes
##   into a ring of 128 hints and ring the bell; a full ring or a larger event
##   sets `overflow`, which makes the worker traverse everything at once.
## - Completions of the module's asynchronous lifecycle calls (the Runtime's
##   lifecycle workers) copy the code and response into the call's slot and
##   ring the bell.
##
## Nothing the garbage collector owns crosses threads, under orc or refc: the
## shared block is `allocShared0`'d, and the worker decodes its own settings
## from the configuration's bytes.
##
## Phases (plan §2.5): identity (`get_self`), bring-up of the authority under
## the derived rules (only with `authority`), the binding probe
## (`list_modules {limit: 1}`, G290), then operational: subscriptions, a full
## traversal with the first reconciliation pass, hints, timers and a periodic
## resync that subscribes anew (G225). A NOT_AUTHORISED on `list_modules`
## returns to bring-up when an authority is configured.
##
## Lifecycle calls are asynchronous (`prepare_call`; G173): one per instance,
## 16 at once [IMPL]. Every answer is followed by a fresh `get_readiness` of
## the instance before anything else is decided (RUNTIME l.3376).
##
## **The preparation service** (W3-S; DECISIONS G562-G565; RUNTIME l.3738-3740;
## `prepare.nim`). A requester on another thread (P7) puts a request in one of
## four slots of the shared block and waits on its own bell, for its own bound:
## a worker that hangs is an unavailable service, never a held stop. The worker
## serves one request at a time, beside its reconciliation:
##
## - it publishes the plan (the members and their methods), then each outcome
##   as it settles, so a caller whose bound passes returns what there is and
##   counts the rest `timed-out`;
## - each member's call goes over its own route (`prepare.openPreparation`),
##   from up to 16 more slots, its deadline cut to what is left of the bound;
## - a shutdown phase quiesces the worker: no `start_module` or
##   `recover_module` until `endPreparation`, the module's destroy, or 60 s
##   after the phase's report (`QuiesceLimitMs`); its timers stay armed;
## - the outcomes of the last stop preparation per instance, and of the last
##   shutdown phase, are kept for `undoPreparation` and `endPreparation`.
##
## The registry maps the `runtime_instance_id` the worker learned from
## `get_self` to its shared block, once it is operational. `closeService`, in
## the module's destroy and before the worker stops, takes it out, wakes every
## waiting caller and waits until none uses the block.

{.push raises: [], gcsafe.}

import
  std/[algorithm, atomics, locks, monotimes, os, sets, strutils, sysrand, tables, times]
import results
import ../durable
import logos_sdk_common/base/[hex, perthread]
import ../runtime/bell
import logos_sdk_common/contracts/rc_arms, logos_sdk/kit/rcclient
import ../loader/contract
import ./[accounting, policy, prepare, settings]

when defined(lcnTestHooks):
  import ./testhooks

const
  HintSlots* = 128
    ## [IMPL] queued hints before a full re-read: 64 events, since two
    ## generations of subscriptions deliver each one (`resync`)
  HintBytes* = 1024 ## [IMPL] a larger event is a full re-read
  MaxInFlight* = 16 ## [IMPL] lifecycle calls at once
  MaxRequests* = 4 ## [IMPL] preparation requests queued or served at once
  MaxWaiters = 4 ## [IMPL] callers of one request: later shutdown requests join it
  MaxRegistered = 16 ## [IMPL] orchestrators registered in one process
  PageLimit = 256'u16
  BringUpFirstMs = 100'i64 ## [IMPL] authority polls: 100 ms doubling to 5 s
  BringUpMaxMs = 5_000'i64
  ProbeFirstMs = 50'i64 ## [IMPL] binding probes: 50 ms doubling to 2 s
  ProbeMaxMs = 2_000'i64
  NoticeEveryMs = 30_000'i64 ## [IMPL] a repeated diagnostic at most this often
  EvModuleState = "logos.runtime_control.module_state_changed_event"
  EvExecutionState = "logos.runtime_control.execution_state_changed_event"
  EvInventory = "logos.runtime_control.inventory_changed_event"
  EvConfigurationState = "logos.runtime_control.configuration_state_changed_event"
  EvPermissionSettings = "logos.runtime_control.permission_settings_changed_event"
  Events = [
    EvModuleState, EvExecutionState, EvInventory, EvConfigurationState,
    EvPermissionSettings,
  ]

type
  DiagnosticsSink* = proc(line: string) {.nimcall, gcsafe, raises: [].}
    ## [I94] P6: receives the module's diagnostic lines, on its worker thread

  ExternalRecoveryPredicate* =
    proc(runtimeId, module, instance: string): bool {.nimcall, gcsafe, raises: [].}
    ## [IMPL-DECISION G1248; D2-C4] P8: returns true when an external recovery
    ## coordinator (e.g. host-group recovery in logosd) owns `stepRecover` for
    ## `(runtimeId, module, instance)` across all three `stepRecover` branches
    ## (`4f` firstPass, `4g` not live, `4h` live) while leaving `stepStart`
    ## (`intentUninitialized`) to `lcn_orchestrator`.

  HintKind = enum
    hintModuleState
    hintExecutionState
    hintInventory
    hintConfigurationState
    hintPermissionSettings

  Hint = object
    kind: HintKind
    len: int
    data: array[HintBytes, byte]

  Slot = object
    shared: ptr Shared
    call: LogosAsyncCall ## the worker's, while `busy`
    busy: bool ## the worker's
    done: bool ## under `lock`: the completion came
    code: ErrorCode
    response: SharedBytes

  RequestKind* = enum
    ## [IMPL-DECISION G565] What a P7 request asks of the worker.
    rqStop ## `prepareForStop`
    rqShutdown ## `prepareForShutdown`
    rqUndo ## `undoPreparation`
    rqEnd ## `endPreparation`

  RequestState = enum
    rsFree
    rsQueued
    rsRunning
    rsDone

  Request = object ## One P7 request, under `lock`.
    state: RequestState
    kind: RequestKind
    abandoned: bool ## no caller waits any more: whoever ends it frees it
    cancelled: bool ## `cancelPreparation`: its calls are cancelled
    order: int64 ## submission order
    requestedAt: int64 ## monotonic ms: where the bound is counted from
    deadlineAt: int64 ## the callers' own: `requestedAt`, the bound and `HandoffMs`
    payload: SharedBytes
    report: SharedBytes ## `packReport`'s bytes; empty until the plan is published
    waiters: array[MaxWaiters, Bell] ## the callers' bells

  Shared* = object
    lock: Lock
    bell: Bell
    quit: Atomic[bool]
    hints: array[HintSlots, Hint]
    hintHead, hintCount: int
    overflow: bool
    slots: array[MaxInFlight, Slot]
    prepSlots: array[MaxPrepInFlight, Slot] ## the preparation calls'
    requests: array[MaxRequests, Request]
    nextOrder: int64
    kept: SharedBytes
      ## [IMPL-DECISION G565] the undo bounds of the stops kept for an undo:
      ## (instance, the undo's deadline ms) pairs, written by the worker, read
      ## by `undoPreparation`'s caller for its own wait
    operational: Atomic[bool] ## P7 requests are accepted
    closing: Atomic[bool] ## `closeService` ran: nothing is accepted
    users: int ## P7 callers using the block, under `regLock`
    rc*: ptr LogosRuntimeControlBinding
    config: SharedBytes ## the configuration value's CBOR
    configUpdatePending: bool
      ## [RDC-F5] protected live host update waiting for the worker
    configUpdateDone: bool
    configUpdateBytes: SharedBytes
    configUpdateErr: SharedBytes
    configUpdateBell: Bell
    stateDir: SharedBytes ## empty: no state directory
    thread: Thread[ptr Shared]
    started: bool

  Phase = enum
    phaseIdentity
    phaseBringUp
    phaseProbe
    phaseOperational
    phaseHalted

  Issued = object
    module, instance: string
    step: Step
    charged: bool
    revision: uint64

  Planned = object ## What one member of a phase calls.
    module, methodName: string
    contract, request: seq[byte]
    deadlineMs: int64

  Running = object ## One preparation call in flight.
    slot: int
    startedAt, deadlineAt: int64
    opened: OpenedCall

  PhaseRun = object ## The request the worker serves.
    active: bool
    req: int
    kind: RequestKind
    requestedAt, boundAt: int64
    sched: Schedule
    plan: Table[string, Planned]
    running: Table[string, Running]
    planned: seq[(string, string)] ## instance and method, in plan order
    chosen: Table[string, Preparation] ## each member's entry, kept after the run
    outcomes: seq[PreparationOutcome]

  Kept = object
    ## [IMPL-DECISION G565] A `prepared` or `timed-out` member's entry, kept
    ## until its phase ends: the undo after a refused stop and the end of a
    ## phase no shutdown followed use it, never an entry passed again.
    module: string
    kind: PreparationOutcomeKind
    entry: Preparation

  Worker = object
    sh: ptr Shared
    rc: ptr LogosRuntimeControlBinding
    s: Settings
    acc: Accounting
    phase: Phase
    selfId, runtimeId: string
    known: Table[string, View]
    memos: Table[string, Memo]
    timers: Table[string, int64]
    firstPassOpen: HashSet[string]
    inFlight: Table[string, int]
    issued: array[MaxInFlight, Issued]
    reads: seq[string]
    readSet: HashSet[string]
    blocked: HashSet[string]
    subs: seq[LogosSubscriptionId]
    prior: seq[LogosSubscriptionId] ## the generation before `subs` (`resync`)
    nextTry: int64
    bringDelay, probeDelay: int64
    nextResync: int64
    rescan: bool
    firstTraversalDone: bool
    operationalSince: int64
    notices: Table[string, int64]
    run: PhaseRun
    quiescing: bool
    quiesceUntil: int64 ## 0: none set; else when quiescing ends by itself
    deferred: HashSet[string] ## starts and recoveries quiescing held back
    lastStop: Table[string, Kept]
      ## each instance's last stop preparation that may need an undo, until
      ## its undo, its next stop preparation or a shutdown phase
    lastPhase: seq[(string, Kept)]
      ## the last shutdown phase's members that may need an undo, until
      ## `endPreparation` or the next phase
    registered: bool
    closeRoutes: bool ## false while stopping: no Runtime Control call then
    startKeySeq: uint64 ## [SPEC RUNTIME §10.1] sequence for keyed start_module

var sinkPtr: Atomic[pointer]

proc setOrchestratorDiagnostics*(sink: DiagnosticsSink) =
  ## [I94] P6: where the module's diagnostic lines go; nil for nowhere.
  sinkPtr.store(cast[pointer](sink))

proc setOrchestratorDiagnosticsIfNone*(sink: DiagnosticsSink): bool =
  ## [IMPL-DECISION G955] P6 for a host that set no sink: `sink`, only while
  ## the lines go nowhere. A sink a host set stays. True when `sink` was set.
  var none: pointer = nil
  sinkPtr.compareExchange(none, cast[pointer](sink))

proc standardErrorDiagnostics*(line: string) {.nimcall, gcsafe, raises: [].} =
  ## [IMPL-DECISION G955] A diagnostic line to the process's standard error, in
  ## one write: where a C host that cannot set a sink finds them, once it has
  ## pointed standard error at its log before `logos_runtime_create`.
  try:
    stderr.write(line & "\n")
    stderr.flushFile()
  except IOError:
    discard

proc diag*(line: string) =
  ## One diagnostic line, prefixed with the module's name.
  let p = sinkPtr.load
  if p != nil:
    cast[DiagnosticsSink](p)("lcn_orchestrator: " & line)

proc monoMs(): int64 =
  getMonoTime().ticks div 1_000_000

proc wallMs(): int64 =
  let t = getTime()
  t.toUnix * 1000 + int64(t.nanosecond div 1_000_000)

proc notice(w: var Worker, key, line: string) =
  ## A repeated diagnostic, at most every 30 s per `key`.
  let now = monoMs()
  let last = w.notices.getOrDefault(key, low(int64))
  if last == low(int64) or now - last >= NoticeEveryMs:
    w.notices[key] = now
    diag(line)

proc sharedCopy(data: openArray[byte]): SharedBytes =
  if data.len == 0:
    return SharedBytes()
  result.len = data.len
  result.data = cast[ptr UncheckedArray[byte]](allocShared(data.len))
  copyMem(result.data, unsafeAddr data[0], data.len)

proc bytesOf(b: SharedBytes): seq[byte] =
  result = newSeq[byte](b.len)
  if b.len > 0:
    copyMem(addr result[0], b.data, b.len)

proc textOf(b: SharedBytes): string =
  result = newString(b.len)
  if b.len > 0:
    copyMem(addr result[0], b.data, b.len)

# Threads that only hand data over ------------------------------------------------------

proc onEvent(
    eventName: cstring,
    cborData: ptr UncheckedArray[uint8],
    cborDataLen: csize_t,
    userData: pointer,
) {.lcnCallback.} =
  ## [SPEC RUNTIME l.3285] A hint only: the worker reads before it decides.
  let sh = cast[ptr Shared](userData)
  when defined(lcnTestHooks):
    if hintsSuppressed():
      return
  let name = $eventName
  var kind: HintKind
  if name == EvModuleState:
    kind = hintModuleState
  elif name == EvExecutionState:
    kind = hintExecutionState
  elif name == EvInventory:
    kind = hintInventory
  elif name == EvConfigurationState:
    kind = hintConfigurationState
  elif name == EvPermissionSettings:
    kind = hintPermissionSettings
  else:
    return
  withLock sh.lock:
    if cborDataLen > csize_t(HintBytes) or sh.hintCount == HintSlots:
      sh.overflow = true
    else:
      let i = (sh.hintHead + sh.hintCount) mod HintSlots
      sh.hints[i].kind = kind
      sh.hints[i].len = int(cborDataLen)
      if cborDataLen > 0:
        copyMem(addr sh.hints[i].data[0], cborData, int(cborDataLen))
      inc sh.hintCount
  sh.bell.ring()

proc onComplete(
    userData: pointer,
    status: LogosResult,
    responseCbor: ptr UncheckedArray[uint8],
    responseCborLen: csize_t,
    owner: LogosResponseOwner,
) {.lcnCallback.} =
  let slot = cast[ptr Slot](userData)
  let (code, copy) = readCompletion(status, responseCbor, responseCborLen, owner)
  let sh = slot.shared
  withLock sh.lock:
    slot.code = code
    slot.response = copy
    slot.done = true
  sh.bell.ring()

# Shared block --------------------------------------------------------------------------

proc newShared*(
    rc: ptr LogosRuntimeControlBinding, config: openArray[byte], stateDir: string
): ptr Shared =
  result = cast[ptr Shared](allocShared0(sizeof(Shared)))
  initLock(result.lock)
  result.bell = newBell()
  result.rc = rc
  result.config = sharedCopy(config)
  result.stateDir = sharedCopy(stateDir.toOpenArrayByte(0, stateDir.high))
  for i in 0 ..< MaxInFlight:
    result.slots[i].shared = result
  for i in 0 ..< MaxPrepInFlight:
    result.prepSlots[i].shared = result

proc freeShared*(sh: ptr Shared) =
  ## After the worker has ended and `closeService`: nothing else refers to the
  ## block.
  for i in 0 ..< MaxInFlight:
    free(sh.slots[i].response)
  for i in 0 ..< MaxPrepInFlight:
    free(sh.prepSlots[i].response)
  for i in 0 ..< MaxRequests:
    free(sh.requests[i].payload)
    free(sh.requests[i].report)
  free(sh.kept)
  free(sh.config)
  free(sh.configUpdateBytes)
  free(sh.configUpdateErr)
  free(sh.stateDir)
  freeBell(sh.bell)
  deinitLock(sh.lock)
  deallocShared(sh)

# The registry (P7) ----------------------------------------------------------------------

type
  Registered = object
    id: SharedBytes ## the Runtime's `runtime_instance_id`
    sh: ptr Shared

  ExtRecoveryEntry = object
    id: SharedBytes
    pred: ExternalRecoveryPredicate

var
  regLock: Lock ## the registry and every block's `users`; before a block's `lock`
  registry: array[MaxRegistered, Registered]
  extRecovery: array[MaxRegistered, ExtRecoveryEntry]
  onWorker {.threadvar.}: bool

initLock(regLock)

proc sameText(b: SharedBytes, s: string): bool =
  if b.len != s.len:
    return false
  for i in 0 ..< b.len:
    if char(b.data[i]) != s[i]:
      return false
  true

proc setExternalRecoveryPredicate*(runtimeId: string, pred: ExternalRecoveryPredicate) =
  ## [IMPL-DECISION G1248; D2-C4] P8: registers or clears (when `pred == nil`)
  ## an external recovery predicate for `runtimeId`. Safe to call before or
  ## after the orchestrator becomes operational.
  withLock regLock:
    for i in 0 ..< MaxRegistered:
      if extRecovery[i].pred != nil and sameText(extRecovery[i].id, runtimeId):
        if pred.isNil:
          free(extRecovery[i].id)
          extRecovery[i] = ExtRecoveryEntry()
        else:
          extRecovery[i].pred = pred
        return
    if pred.isNil:
      return
    for i in 0 ..< MaxRegistered:
      if extRecovery[i].pred == nil:
        extRecovery[i] = ExtRecoveryEntry(
          id: sharedCopy(runtimeId.toOpenArrayByte(0, runtimeId.high)), pred: pred
        )
        return

proc isExternallyRecovered(runtimeId, module, instance: string): bool =
  var pred: ExternalRecoveryPredicate = nil
  withLock regLock:
    for i in 0 ..< MaxRegistered:
      if extRecovery[i].pred != nil and sameText(extRecovery[i].id, runtimeId):
        pred = extRecovery[i].pred
        break
  if pred != nil:
    return pred(runtimeId, module, instance)
  false

proc register(sh: ptr Shared, runtimeId: string): bool =
  ## [IMPL-DECISION G565] Once operational: P7 finds the block by its Runtime.
  withLock regLock:
    for i in 0 ..< MaxRegistered:
      if registry[i].sh == sh:
        return true
    for i in 0 ..< MaxRegistered:
      if registry[i].sh == nil:
        registry[i] = Registered(
          id: sharedCopy(runtimeId.toOpenArrayByte(0, runtimeId.high)), sh: sh
        )
        return true
  false

proc acquireShared(runtimeId: string): ptr Shared =
  ## The operational block registered for `runtimeId`, its use counted; nil
  ## for none.
  withLock regLock:
    for i in 0 ..< MaxRegistered:
      let sh = registry[i].sh
      if sh != nil and sameText(registry[i].id, runtimeId) and not sh.closing.load and
          sh.operational.load:
        inc sh.users
        return sh
  nil

proc releaseShared(sh: ptr Shared) =
  withLock regLock:
    dec sh.users

proc ringWaiters(r: ptr Request) =
  for k in 0 ..< MaxWaiters:
    if not r.waiters[k].isNil:
      r.waiters[k].ring()

proc closeService*(sh: ptr Shared) =
  ## [IMPL-DECISION G565] In the module's destroy, before the worker stops:
  ## the block leaves the registry, nothing more is accepted, every waiting
  ## caller returns with what it has, and none uses the block afterwards.
  withLock regLock:
    for i in 0 ..< MaxRegistered:
      if registry[i].sh == sh:
        free(registry[i].id)
        registry[i] = Registered()
    sh.closing.store(true)
  withLock sh.lock:
    for i in 0 ..< MaxRequests:
      ringWaiters(addr sh.requests[i])
    if not sh.configUpdateBell.isNil:
      sh.configUpdateBell.ring()
  while true:
    var users = 0
    withLock regLock:
      users = sh.users
    if users == 0:
      break
    sleep(1)

# Views ---------------------------------------------------------------------------------

func lifeOf(s: LogosNSRuntimeControlState): Life =
  case s.kind
  of LogosNSRuntimeControlStateKind.Unloaded: lifeUnloaded
  of LogosNSRuntimeControlStateKind.Loaded: lifeLoaded
  of LogosNSRuntimeControlStateKind.Ready: lifeReady
  of LogosNSRuntimeControlStateKind.Stopping: lifeStopping
  of LogosNSRuntimeControlStateKind.Error: lifeError

proc viewOf(
    w: Worker,
    module, instance: string,
    state: LogosNSRuntimeControlState,
    execution: LogosNSRuntimeControlExecutionState,
    failure: Opt[string],
): View =
  View(
    module: module,
    instance: instance,
    life: lifeOf(state),
    intent: (
      case execution.intent.kind
      of LogosNSRuntimeControlExecutionStateIntentChoiceKind.Requested: intentRequested
      of LogosNSRuntimeControlExecutionStateIntentChoiceKind.Stopped: intentStopped
      of LogosNSRuntimeControlExecutionStateIntentChoiceKind.Uninitialized:
        intentUninitialized
    ),
    intentRevision: execution.intent_revision.get(0),
    revision: execution.revision,
    isSelf: instance == w.selfId,
    isLoader: instance == LoaderInstanceId,
    resumable: resumable(failure),
  )

proc prerequisitesReady(w: Worker, instance: string): bool =
  ## [G287] Every prerequisite the module's `ordering` names is `ready`.
  for p in w.s.prerequisites.getOrDefault(instance):
    let v = w.known.getOrDefault(p)
    if v.instance.len == 0 or v.life != lifeReady:
      return false
  true

# Calls ---------------------------------------------------------------------------------

template counted(w: Worker, methodName, instance: string) =
  when defined(lcnTestHooks):
    recordCall(methodName, instance)

proc readiness(
    w: var Worker, module, instance: string
): Result[LogosNSRuntimeControlGetReadinessResponse, RcFailure] =
  w.counted("get_readiness", instance)
  call(
    w.rc,
    "get_readiness",
    LogosNSRuntimeControlGetReadinessRequest(
      module: module, instance: Opt.some(instance)
    ),
    LogosNSRuntimeControlGetReadinessResponse,
  )

proc startReceipt(
    w: var Worker, instance, key: string
): Result[LogosNSRuntimeControlGetStartReceiptResponse, RcFailure] =
  ## [SPEC RUNTIME §9.3, §10.1] Verify whether a keyed `start_module`
  ## established the currently retained `requested` intent.
  w.counted("get_start_receipt", instance)
  call(
    w.rc,
    "get_start_receipt",
    LogosNSRuntimeControlGetStartReceiptRequest(
      target: LogosNSRuntimeModuleInstanceAddress(
        runtime_instance_id: w.runtimeId, module_instance_id: instance
      ),
      request_key: key,
    ),
    LogosNSRuntimeControlGetStartReceiptResponse,
  )

proc nextStartKey(w: var Worker): string =
  ## [SPEC RUNTIME §9.3, §10.1] Fresh unique `request_key` for each distinct
  ## conditional `start_module`.
  inc w.startKeySeq
  var rnd: array[16, byte]
  discard urandom(rnd)
  "start-" & toHex(rnd) & "-" & $w.startKeySeq

proc save(w: var Worker): bool =
  when defined(lcnTestHooks):
    if writesFail():
      diag("the accounting could not be written: a test fault")
      return false
  let r = w.acc.save()
  if r.isErr:
    diag("the accounting could not be written: " & r.error)
    return false
  true

proc queueRead(w: var Worker, instance: string) =
  if not w.readSet.containsOrIncl(instance):
    w.reads.add(instance)

proc freeSlot(w: Worker): int =
  for i in 0 ..< MaxInFlight:
    if not w.sh.slots[i].busy:
      return i
  -1

proc methodOf(step: Step): string =
  case step
  of stepStart: "start_module"
  of stepStop: "stop_module"
  of stepRecover: "recover_module"
  of stepNone: ""

proc refund(w: var Worker, instance: string) =
  ## The write-ahead of a call that was never made is undone, as a refusal is.
  w.acc.entries.withValue(instance, e):
    e[].settle(answerRefused)
  discard w.save()

proc issue(w: var Worker, v: View, d: Decision, memo: var Memo): bool =
  ## [SPEC RUNTIME l.1727-1728, l.3402-3409; G173] One asynchronous lifecycle
  ## call; false when no slot was free. A charged call is written first.
  let i = w.freeSlot()
  if i < 0:
    w.blocked.incl(v.instance)
    return false
  let now = monoMs()
  var startKey = Opt.none(string)
  var beforeStartEntry = Opt.none(Entry)
  var hadStartEntry = false
  let maxEntries =
    when defined(lcnTestHooks):
      (let c = maxEntriesForTests(); if c > 0: c else: MaxEntries)
    else:
      MaxEntries
  if d.step == stepStart:
    # [SPEC RUNTIME §9.3, §10.1] Durably retain a fresh `request_key` before
    # sending a conditional `start_module` so a lost response can be checked
    # with `get_start_receipt` after restart. Never send an unpersisted keyed
    # start when the accounting table is at its bound.
    let key = w.nextStartKey()
    startKey = Opt.some(key)
    hadStartEntry = v.instance in w.acc.entries
    if hadStartEntry:
      beforeStartEntry = Opt.some(w.acc.entries.getOrDefault(v.instance))
    elif w.acc.entries.len < maxEntries:
      w.acc.entries[v.instance] =
        Entry(module: v.module, instance: v.instance, intentRevision: v.intentRevision)
    else:
      w.notice("entries", "more than 4096 open episodes: no keyed start is made")
      w.timers[v.instance] = now + w.s.resyncMs
      return true
    w.acc.entries.withValue(v.instance, pe):
      pe[].pending = Opt.some(d.revision)
      pe[].pendingKey = startKey
    if not w.save():
      if hadStartEntry:
        w.acc.entries[v.instance] = beforeStartEntry.get
      else:
        w.acc.entries.del(v.instance)
      w.timers[v.instance] = now + w.s.restartFor(v.instance).backoff.initialMs
      return true
  if d.charged:
    if v.instance notin w.acc.entries and w.acc.entries.len >= maxEntries:
      w.notice("entries", "more than 4096 open episodes: no new retry is made")
      w.timers[v.instance] = now + w.s.resyncMs
      return true
    var entry = w.acc.entries.getOrDefault(v.instance)
    var opt =
      if v.instance in w.acc.entries:
        Opt.some(entry)
      else:
        Opt.none(Entry)
    let before = opt
    opt.charge(v, wallMs(), now)
    w.acc.entries[v.instance] = opt.get
    if not w.save():
      # [I94] A failed write means no call: the bound never depends on a write
      # that did not happen. Retried at the next due time.
      if before.isSome:
        w.acc.entries[v.instance] = before.get
      else:
        w.acc.entries.del(v.instance)
      w.timers[v.instance] = now + w.s.restartFor(v.instance).backoff.initialMs
      return true
  else:
    memo.noteProbe(now)
  when defined(lcnTestHooks):
    if d.step in {stepStart, stepStop}:
      if pauseGateSet():
        notePaused()
        while pauseGateSet() and not w.sh.quit.load:
          sleep(5)
  let name = methodOf(d.step)
  w.counted(name, v.instance)
  let slot = addr w.sh.slots[i]
  var prepared: Result[void, RcFailure]
  case d.step
  of stepStart:
    prepared = prepare(
      w.rc,
      name,
      LogosNSRuntimeControlStartModuleRequest(
        module: v.module,
        instance: Opt.some(v.instance),
        expected_execution_revision: Opt.some(d.revision),
        request_key: startKey,
      ),
      entered(onComplete),
      slot,
      slot.call,
    )
  of stepStop:
    prepared = prepare(
      w.rc,
      name,
      LogosNSRuntimeControlStopModuleRequest(
        module: v.module,
        instance: Opt.some(v.instance),
        expected_execution_revision: Opt.some(d.revision),
      ),
      entered(onComplete),
      slot,
      slot.call,
    )
  of stepRecover:
    prepared = prepare(
      w.rc,
      name,
      LogosNSRuntimeControlRecoverModuleRequest(
        module: v.module, instance: v.instance, expected_execution_revision: d.revision
      ),
      entered(onComplete),
      slot,
      slot.call,
    )
  of stepNone:
    return true
  if prepared.isErr:
    # [I94] No call was made: a charged one is refunded, the next is spaced.
    diag(name & " " & v.instance & ": not prepared: " & $prepared.error)
    if d.charged:
      w.refund(v.instance)
    if d.step == stepStart and startKey.isSome:
      if hadStartEntry:
        w.acc.entries[v.instance] = beforeStartEntry.get
      else:
        w.acc.entries.del(v.instance)
      discard w.save()
    w.timers[v.instance] = now + w.s.restartFor(v.instance).backoff.initialMs
    return true
  slot.busy = true
  w.issued[i] = Issued(
    module: v.module,
    instance: v.instance,
    step: d.step,
    charged: d.charged,
    revision: d.revision,
  )
  w.inFlight[v.instance] = i
  if d.charged:
    let e = w.acc.entries.getOrDefault(v.instance)
    let limit = w.s.restartFor(v.instance).backoff.maxAttempts
    diag(
      name & " " & v.instance & ": attempt " & $e.attempts &
        (if limit > 0: " of " & $limit else: "")
    )
  submit(slot.call)
  # [I94, G288] The spacing runs from the call, read once it is made: a slow
  # write or a stalled thread must not bring the next call closer than the
  # delay. The file keeps the write-ahead's time, which a restart reads.
  let called = monoMs()
  if d.charged:
    w.acc.entries.withValue(v.instance, e):
      e[].lastCallMono = Opt.some(called)
  else:
    memo.lastProbeAt = Opt.some(called)
  true

proc publishKept(w: var Worker)

proc decideOne(w: var Worker, view: View) =
  ## [SPEC RUNTIME l.3631-3652] One decision on one fresh view, acted on.
  if view.instance in w.inFlight:
    return # one lifecycle call per instance
  var v = view
  v.prerequisitesReady = w.prerequisitesReady(v.instance)
  w.known[v.instance] = v
  # [IMPL-DECISION G565; Fable's check §9] A kept stop preparation's phase
  # ends once its stop is seen: nothing is left to undo.
  if v.intent == intentStopped and v.instance in w.lastStop:
    w.lastStop.del(v.instance)
    w.publishKept()
  # [SPEC RUNTIME §10.1] Reconcile an unconfirmed conditional `start_module`
  # using `get_start_receipt` rather than attributing solely from observed
  # revision numbers. A nonmatch NEVER restores retry allowance or repeats the
  # start solely on that basis.
  if v.instance in w.acc.entries and
      w.acc.entries.getOrDefault(v.instance).pendingKey.isSome:
    let pKey = w.acc.entries.getOrDefault(v.instance).pendingKey.get
    var clearKey = true
    if v.intent == intentRequested:
      let rr = w.startReceipt(v.instance, pKey)
      if rr.isOk:
        if rr.get.intent_revision.isSome:
          diag(
            v.instance & ": confirmed keyed start receipt at intent_revision " &
              $rr.get.intent_revision.get
          )
        else:
          diag(
            v.instance &
              ": keyed start receipt did not match retained intent; not attributing"
          )
      elif rr.error.code == ecNotAuthorised:
        w.notice(
          "receipt " & v.instance,
          "get_start_receipt " & v.instance & ": not authorised; not attributing",
        )
      else:
        w.notice(
          "receipt " & v.instance, "get_start_receipt " & v.instance & ": " & $rr.error
        )
        clearKey = false
        w.timers[v.instance] = monoMs() + w.s.restartFor(v.instance).backoff.initialMs
        return
    if clearKey:
      w.acc.entries.withValue(v.instance, pe):
        pe[].pendingKey = Opt.none(string)
        pe[].pending = Opt.none(uint64)
      let cur = w.acc.entries.getOrDefault(v.instance)
      if cur.attempts == 0 and cur.calls == 0 and not cur.exhausted:
        w.acc.entries.del(v.instance)
      discard w.save()
  var entry =
    if v.instance in w.acc.entries:
      Opt.some(w.acc.entries.getOrDefault(v.instance))
    else:
      Opt.none(Entry)
  var memo = w.memos.getOrDefault(v.instance)
  let firstPass = v.instance in w.firstPassOpen
  w.timers.del(v.instance)
  let d = decide(
    v,
    entry,
    memo,
    w.s.restartFor(v.instance),
    w.s.defaultFor(v.instance),
    monoMs(),
    firstPass,
  )
  if d.step == stepRecover and isExternallyRecovered(w.runtimeId, v.module, v.instance):
    # [IMPL-DECISION G1248; D2-C4] External recovery coordinator owns `stepRecover`
    # across all three branches (4f firstPass, 4g not live, 4h live); leave
    # `stepStart` (`intentUninitialized`) untouched and do not charge or persist
    # `lcn_orchestrator`'s own retry budget.
    w.firstPassOpen.excl(v.instance)
    w.memos[v.instance] = memo
    return
  if entry.isSome:
    w.acc.entries[v.instance] = entry.get
  else:
    w.acc.entries.del(v.instance)
  if d.entryChanged:
    discard w.save()
  if d.note.len > 0:
    diag(v.instance & ": " & d.note) # after the write it reports
  if d.dueAt.isSome:
    w.timers[v.instance] = d.dueAt.get
  var consumed = true
  if v.intent == intentRequested and v.life in {lifeUnloaded, lifeError} and
      not v.prerequisitesReady:
    consumed = false # rule 4d: the first pass waits for the prerequisites
  if d.step in {stepStart, stepRecover} and w.quiescing:
    # [IMPL-DECISION G563] Quiescing: no start or recovery until it ends; the
    # instance is read and decided again then. Nothing was charged: the
    # write-ahead is `issue`'s.
    w.deferred.incl(v.instance)
    consumed = false
  elif d.step != stepNone and not w.issue(v, d, memo):
    consumed = false
  if consumed:
    w.firstPassOpen.excl(v.instance)
  w.memos[v.instance] = memo

# Phases --------------------------------------------------------------------------------

proc identity(w: var Worker) =
  ## [SPEC RUNTIME l.2481-2488; I94] `get_self` first: the module's own id and
  ## the Runtime's, which the state file is checked against.
  w.counted("get_self", "")
  let r = call(
    w.rc,
    "get_self",
    LogosNSRuntimeControlGetSelfRequest(),
    LogosNSRuntimeControlGetSelfResponse,
  )
  let now = monoMs()
  if r.isErr:
    w.notice("identity", "get_self: " & $r.error & "; retrying")
    w.nextTry = now + w.bringDelay
    w.bringDelay = min(w.bringDelay * 2, BringUpMaxMs)
    return
  w.selfId = r.get.consumer.module_instance_id
  w.runtimeId = r.get.consumer.runtime_instance_id
  w.bringDelay = BringUpFirstMs
  if w.acc.checkRuntime(w.runtimeId):
    diag(
      "the accounting belongs to another Runtime instance: every entry is " & "discarded"
    )
  if w.acc.dir.len > 0:
    discard w.save()
  w.acc.placeOnClock(w.s, wallMs(), now)
  if w.s.authority.isSome and w.s.authority.get.instance == w.selfId:
    diag("authority names this module's own instance: ignored")
    w.s.authority = Opt.none(Target)
  if w.s.authority.isSome:
    w.firstPassOpen.incl(w.s.authority.get.instance)
    w.phase = phaseBringUp
  else:
    w.phase = phaseProbe
  w.nextTry = now

proc bringUp(w: var Worker) =
  ## [SPEC RUNTIME l.1553-1556, l.1590-1596; HOST-CONFIG "Who starts the
  ## authority"] The authority, under the derived rules, until it is `ready`.
  let a = w.s.authority.get
  let now = monoMs()
  if a.instance in w.inFlight:
    w.nextTry = now + w.bringDelay
    return
  let r = w.readiness(a.module, a.instance)
  if r.isErr:
    if r.error.code == ecNotAuthorised:
      # The derived rules do not apply: an authority already bound, or
      # `recovery: false` after a loss.
      w.phase = phaseProbe
      w.nextTry = now
      return
    w.notice("bringup", "get_readiness " & a.instance & ": " & $r.error)
    w.nextTry = now + w.bringDelay
    w.bringDelay = min(w.bringDelay * 2, BringUpMaxMs)
    return
  let g = r.get
  if g.execution.isNone:
    w.notice("bringup", "the authority " & a.instance & " has no execution state")
    w.nextTry = now + w.bringDelay
    w.bringDelay = min(w.bringDelay * 2, BringUpMaxMs)
    return
  let v = w.viewOf(a.module, a.instance, g.state, g.execution.get, g.failure)
  if v.life == lifeReady and v.intent == intentRequested:
    w.known[a.instance] = v
    w.phase = phaseProbe
    w.nextTry = now
    return
  w.decideOne(v)
  w.notice("bringup", "waiting for the authority " & a.instance & " to be ready")
  w.nextTry = now + w.bringDelay
  w.bringDelay = min(w.bringDelay * 2, BringUpMaxMs)

proc subscribeAll(w: var Worker): seq[LogosSubscriptionId] =
  for e in Events:
    let r = subscribe(w.rc, e, entered(onEvent), w.sh)
    if r.isOk:
      result.add(r.get)
    else:
      # [SPEC RUNTIME l.3286] No events; the resync still runs.
      w.notice("subscribe " & e, "subscribe " & e & ": " & $r.error)

proc unsubscribeAll(w: var Worker, ids: seq[LogosSubscriptionId]) =
  for id in ids:
    let r = unsubscribe(w.rc, id)
    if r.isErr:
      diag("unsubscribe: " & $r.error)

proc lostAuthority(w: var Worker) =
  ## [I94, plan §2.5.3] Active policy no longer answers `list_modules`.
  let now = monoMs()
  if w.s.authority.isSome:
    diag("list_modules refused: back to the authority's bring-up")
    w.sh.operational.store(false) # [G565] P7 is unavailable until the probe
    w.unsubscribeAll(w.subs & w.prior)
    w.subs = @[]
    w.prior = @[]
    w.phase = phaseBringUp
    w.bringDelay = BringUpFirstMs
    w.nextTry = now
  else:
    w.notice("lost", "list_modules refused: retrying at the resync interval")
    w.nextResync = now + w.s.resyncMs

proc traverse(w: var Worker): bool =
  ## [SPEC RUNTIME l.3283-3286, l.3631] Every listed instance, read and
  ## decided: the topological order of `ordering` first, then listing order.
  var cursor = Opt.none(string)
  var listed: seq[View]
  var seen = initHashSet[string]()
  while true:
    w.counted("list_modules", "")
    let r = call(
      w.rc,
      "list_modules",
      LogosNSRuntimeControlListModulesRequest(
        limit: Opt.some(PageLimit), cursor: cursor
      ),
      LogosNSRuntimeControlListModulesResponse,
    )
    if r.isErr:
      if r.error.code == ecNotAuthorised:
        w.lostAuthority()
      else:
        w.notice("list", "list_modules: " & $r.error)
      return false
    let page = r.get
    for m in page.modules:
      if m.instance.isNone or m.execution.isNone or m.remote.isSome:
        continue
      let inst = m.instance.get
      if seen.containsOrIncl(inst):
        continue
      listed.add(w.viewOf(m.module, inst, m.state, m.execution.get, m.failure))
    if page.next_cursor.isNone:
      break
    cursor = Opt.some(page.next_cursor.get)
  # Retired instances: their episodes and memory go.
  var gone: seq[string]
  for k in w.acc.entries.keys:
    if k notin seen:
      gone.add(k)
  if gone.len > 0:
    for k in gone:
      w.acc.entries.del(k)
    discard w.save()
  var forget: seq[string]
  for k in w.known.keys:
    if k notin seen:
      forget.add(k)
  for k in forget:
    w.known.del(k)
    w.memos.del(k)
    w.timers.del(k)
  for v in listed:
    w.known[v.instance] = v
  if not w.firstTraversalDone:
    # [G289] The first traversal opens one first-pass decision for each
    # instance not decided yet (the authority was, in bring-up).
    w.firstTraversalDone = true
    for v in listed:
      if v.instance notin w.memos:
        w.firstPassOpen.incl(v.instance)
  var byName = initTable[string, int]()
  for i, v in listed:
    byName[v.instance] = i
  var done = initHashSet[string]()
  for inst in w.s.order:
    let i = byName.getOrDefault(inst, -1)
    if i >= 0:
      done.incl(inst)
      w.decideOne(listed[i])
  for v in listed:
    if v.instance notin done:
      w.decideOne(v)
  true

proc probe(w: var Worker) =
  ## [SPEC RUNTIME l.1556, l.1561-1573; G290] The first `list_modules` active
  ## policy allows shows the binding.
  let now = monoMs()
  if w.s.authority.isSome:
    let a = w.s.authority.get
    let r = w.readiness(a.module, a.instance)
    if r.isOk and r.get.state.kind != LogosNSRuntimeControlStateKind.Ready:
      w.phase = phaseBringUp
      w.nextTry = now
      return
  w.counted("list_modules", "")
  let r = call(
    w.rc,
    "list_modules",
    LogosNSRuntimeControlListModulesRequest(limit: Opt.some(1'u16)),
    LogosNSRuntimeControlListModulesResponse,
  )
  if r.isErr:
    w.notice("probe", "waiting for the authority binding: list_modules " & $r.error)
    w.nextTry = now + w.probeDelay
    w.probeDelay = min(w.probeDelay * 2, ProbeMaxMs)
    return
  # [I94; S4b5-2] Operational: subscriptions before the first traversal.
  w.subs = w.subscribeAll()
  w.phase = phaseOperational
  w.operationalSince = now
  w.nextResync = now + w.s.resyncMs
  diag("operational")
  discard w.traverse()
  # [IMPL-DECISION G565] P7 finds the worker once its first traversal has
  # listed what a phase prepares.
  if not w.registered:
    w.registered = register(w.sh, w.runtimeId)
    if not w.registered:
      diag("the preparation service cannot register: 16 orchestrators already are")
  w.sh.operational.store(w.registered)

proc resync(w: var Worker) =
  ## [SPEC RUNTIME l.3284, l.3286; G225] Subscribe anew first, then end the
  ## generation before the current one, then traverse everything.
  ##
  ## [IMPL; I94] The current generation stays until the next resync.
  ## Unsubscribing discards what its queue holds, and the traversal decides
  ## from readings alone, with no hint. Ended at once, the old generation
  ## lost a settings event the Runtime had queued but not yet delivered; the
  ## probe that event would have brought forward waited for its schedule
  ## (12.8 s on x86_64 orc CI, 2026-11-16). Kept one interval, an event is
  ## lost only if its delivery takes longer than that interval. Meanwhile,
  ## both generations deliver each event, and a hint is idempotent.
  let now = monoMs()
  let fresh = w.subscribeAll()
  w.unsubscribeAll(w.prior)
  w.prior = w.subs
  w.subs = fresh
  w.nextResync = now + w.s.resyncMs
  w.rescan = false
  if now - w.operationalSince >= w.s.resyncMs:
    w.probeDelay = ProbeFirstMs
  discard w.traverse()

proc takeHints(w: var Worker): (seq[(HintKind, seq[byte])], bool) =
  var got: seq[(HintKind, seq[byte])]
  var overflow = false
  withLock w.sh.lock:
    while w.sh.hintCount > 0:
      let h = addr w.sh.hints[w.sh.hintHead]
      var b = newSeq[byte](h.len)
      if h.len > 0:
        copyMem(addr b[0], addr h.data[0], h.len)
      got.add((h.kind, b))
      w.sh.hintHead = (w.sh.hintHead + 1) mod HintSlots
      dec w.sh.hintCount
    overflow = w.sh.overflow
    w.sh.overflow = false
  (got, overflow)

proc hinted(w: var Worker, instance: string) =
  var m = w.memos.getOrDefault(instance)
  m.hinted = true
  w.memos[instance] = m
  w.queueRead(instance)

proc applyHints(w: var Worker) =
  ## [SPEC RUNTIME l.3285] Hints name what to read again.
  let (got, overflow) = w.takeHints()
  if overflow:
    # Hints the ring had no room for: the subscriptions themselves are intact.
    w.rescan = true
  for (kind, bytes) in got:
    case kind
    of hintModuleState:
      let e = LogosNSRuntimeControlModuleStateChangedEvent.decode(bytes)
      if e.isErr or e.get.instance.isNone:
        continue
      let inst = e.get.instance.get
      w.hinted(inst)
      if e.get.new_state.kind == LogosNSRuntimeControlStateKind.Ready:
        for d in w.s.dependents.getOrDefault(inst):
          w.queueRead(d)
        if w.s.authority.isSome and inst == w.s.authority.get.instance:
          # [G288] The authority's return brings every probe forward.
          var waiting: seq[string]
          for k, m in w.memos:
            if m.waiting == waitingProbe:
              waiting.add(k)
          for k in waiting:
            w.hinted(k)
    of hintExecutionState:
      let e = LogosNSRuntimeControlExecutionStateChangedEvent.decode(bytes)
      if e.isOk:
        w.queueRead(e.get.instance)
    of hintInventory:
      w.rescan = true
    of hintConfigurationState:
      # [G162, G288] A configuration for the instance brings its probe forward.
      let e = LogosNSRuntimeControlConfigurationStateChangedEvent.decode(bytes)
      if e.isOk:
        let inst = e.get.target.module_instance_id
        if inst in w.known:
          w.hinted(inst)
        else:
          w.rescan = true
    of hintPermissionSettings:
      # [SPEC RUNTIME l.3665; G288] A change of the instance's permission
      # settings brings its probe forward: a settlement after a
      # reconciliation stop, or a replacement that gives back what it lacked.
      let e = LogosNSRuntimeControlPermissionSettingsChangedEvent.decode(bytes)
      if e.isOk:
        let inst = e.get.target.module_instance_id
        if inst in w.known:
          w.hinted(inst)
        else:
          w.rescan = true

proc takeAnswers(w: var Worker) =
  ## [I94; C-9] Each answered call: the accounting settled, the instance read
  ## again.
  for i in 0 ..< MaxInFlight:
    if not w.sh.slots[i].busy:
      continue
    var done = false
    var code = ecOk
    var response = SharedBytes()
    withLock w.sh.lock:
      if w.sh.slots[i].done:
        done = true
        code = w.sh.slots[i].code
        response = w.sh.slots[i].response
        w.sh.slots[i].response = SharedBytes()
        w.sh.slots[i].done = false
    if not done:
      continue
    release(w.sh.slots[i].call)
    w.sh.slots[i].busy = false
    let c = w.issued[i]
    w.inFlight.del(c.instance)
    when defined(lcnTestHooks):
      if dropThisAnswer():
        free(response)
        diag("the answer of " & methodOf(c.step) & " " & c.instance & " was dropped")
        w.phase = phaseHalted
        return
    var answered =
      if code == ecOk:
        ""
      else:
        $code
    var typedRefusal = false
    if code == ecOk:
      # [SPEC RUNTIME l.1818-1822; re-pin P4a] A response's error arm is a
      # refusal (the worker sends `expected_execution_revision`, so
      # `stale-revision` can come back), handled as INVALID_PARAMS was.
      template read(T: typedesc) =
        let r = decodeShared(response, T)
        if r.isOk:
          let accepted = r.get.accepted
          if accepted.isSome:
            answered = toLowerAscii($accepted.get.state.kind)
          else:
            answered = $r.get.refusal.get
            typedRefusal = true

      case c.step
      of stepRecover:
        read(LogosNSRuntimeControlRecoverModuleResponse)
      of stepStart:
        read(LogosNSRuntimeControlStartModuleResponse)
      of stepStop:
        read(LogosNSRuntimeControlStopModuleResponse)
      of stepNone:
        discard
    free(response)
    if c.step == stepRecover and c.charged:
      let a = classifyRecover(code, typedRefusal)
      var settled = false
      w.acc.entries.withValue(c.instance, e):
        e[].settle(a)
        settled = true
      if settled:
        discard w.save()
    elif c.step == stepStart:
      # [SPEC RUNTIME §10.1] Clear `pendingKey` on a definitive response; leave
      # it persisted on a lost/cancelled answer so recovery queries `get_start_receipt`.
      let a = classifyRecover(code, typedRefusal)
      if a in {answerAccepted, answerRefused}:
        var changed = false
        if c.instance in w.acc.entries:
          w.acc.entries.withValue(c.instance, e):
            if e[].pendingKey.isSome:
              e[].pendingKey = Opt.none(string)
              e[].pending = Opt.none(uint64)
              changed = true
          let cur = w.acc.entries.getOrDefault(c.instance)
          if changed and cur.attempts == 0 and cur.calls == 0 and not cur.exhausted:
            w.acc.entries.del(c.instance)
        if changed:
          discard w.save()
    diag(methodOf(c.step) & " " & c.instance & ": answered " & answered)
    w.queueRead(c.instance)
  if w.blocked.len > 0 and w.freeSlot() >= 0:
    var b: seq[string]
    for k in w.blocked:
      b.add(k)
    w.blocked.clear()
    for k in b:
      w.queueRead(k)

proc runReads(w: var Worker) =
  ## [SPEC RUNTIME l.3285] Each named instance read with `get_readiness`, then
  ## decided.
  let names = w.reads
  w.reads = @[]
  w.readSet.clear()
  for inst in names:
    if w.sh.quit.load or w.phase != phaseOperational:
      return
    if inst in w.inFlight:
      continue
    let known = w.known.getOrDefault(inst)
    if known.instance.len == 0:
      w.rescan = true
      continue
    let r = w.readiness(known.module, inst)
    if r.isErr:
      w.notice("read " & inst, "get_readiness " & inst & ": " & $r.error)
      continue
    let g = r.get
    if g.execution.isNone:
      continue
    w.decideOne(w.viewOf(known.module, inst, g.state, g.execution.get, g.failure))

proc dueTimers(w: var Worker, now: int64) =
  var due: seq[string]
  for k, at in w.timers:
    if at <= now:
      due.add(k)
  for k in due:
    w.timers.del(k)
    w.queueRead(k)

# The preparation service ----------------------------------------------------------------

proc publish(w: var Worker) =
  ## The plan and the outcomes so far, where the request's callers read them.
  let copy = sharedCopy(packReport(w.run.planned, w.run.outcomes))
  withLock w.sh.lock:
    let r = addr w.sh.requests[w.run.req]
    free(r.report)
    r.report = copy

proc publishKept(w: var Worker) =
  ## [IMPL-DECISION G565] The kept stops' undo bounds, for the callers.
  var b: seq[byte]
  var names: seq[string]
  for k, v in w.lastStop:
    if v.entry.undo.isSome:
      names.add(k)
  names.sort()
  b.putInt(names.len)
  for k in names:
    b.putText(k)
    b.putInt(w.lastStop.getOrDefault(k).entry.undo.get.deadlineMs)
  let copy = sharedCopy(b)
  withLock w.sh.lock:
    free(w.sh.kept)
    w.sh.kept = copy

func undoing(w: Worker): bool =
  w.run.kind in {rqUndo, rqEnd}

proc record(w: var Worker, o: PreparationOutcome) =
  ## [IMPL-DECISION G562] One outcome: kept, logged as one line, published.
  w.run.outcomes.add(o)
  diag(o.line(w.undoing))
  w.publish()

proc noteOutcome(
    w: var Worker,
    instance, methodName: string,
    kind: PreparationOutcomeKind,
    note: string,
) =
  ## An outcome with no call and no place in the schedule.
  w.record(
    PreparationOutcome(
      instance: instance, methodName: methodName, kind: kind, code: ecOk, note: note
    )
  )

proc settle(
    w: var Worker,
    instance: string,
    kind: PreparationOutcomeKind,
    code: ErrorCode,
    note: string,
    startedAt: int64,
) =
  ## A member's outcome: the schedule moves on.
  w.run.sched.markSettled(instance)
  w.record(
    PreparationOutcome(
      instance: instance,
      methodName: w.run.plan.getOrDefault(instance).methodName,
      kind: kind,
      code: code,
      note: note,
      elapsedMs: (if startedAt > 0: monoMs() - startedAt else: 0),
    )
  )

proc planMember(
    w: var Worker, instance, module: string, e: Preparation, undo: bool
): string =
  ## A member of the phase; its instance.
  let p =
    if undo:
      let u = e.undo.get
      Planned(
        module: module,
        methodName: u.methodName,
        contract: e.contract,
        request: u.request,
        deadlineMs: u.deadlineMs,
      )
    else:
      Planned(
        module: module,
        methodName: e.methodName,
        contract: e.contract,
        request: e.request,
        deadlineMs: e.deadlineMs,
      )
  w.run.plan[instance] = p
  w.run.planned.add((instance, p.methodName))
  w.run.chosen[instance] = e
  instance

proc endQuiesce(w: var Worker, why: string) =
  ## [IMPL-DECISION G563] Starts and recoveries resume: each one held back is
  ## read and decided again.
  if not w.quiescing:
    return
  w.quiescing = false
  w.quiesceUntil = 0
  diag("quiescing ended: " & why)
  for k in w.deferred:
    w.queueRead(k)
  w.deferred.clear()

proc beginRun(
    w: var Worker, req: int, kind: RequestKind, payload: seq[byte], requestedAt: int64
) =
  ## [IMPL-DECISION G563, G564, G565] A request's members and bound, published
  ## before any call.
  w.run = PhaseRun(
    active: true, req: req, kind: kind, requestedAt: requestedAt, boundAt: requestedAt
  )
  var r = reader(payload)
  var members: seq[string]
  var edges = initTable[string, seq[string]]()
  template undecodable() =
    diag("a preparation request does not decode")
    w.run.sched = newSchedule(members, edges)
    w.publish()
    return

  case kind
  of rqStop, rqUndo:
    let module = r.getText().valueOr:
      undecodable()
    let instance = r.getText().valueOr:
      undecodable()
    if kind == rqStop:
      let entries = r.unpackPreparations().valueOr:
        undecodable()
      let e = entries.entryFor(module, instance)
      w.lastStop.del(instance)
      w.publishKept()
      if instance == w.selfId or instance == LoaderInstanceId:
        w.noteOutcome(
          instance, "", poNotApplicable,
          "the orchestration instance and the Module Loader are never prepared",
        )
      elif e.isNone:
        w.noteOutcome(instance, "", poNotApplicable, "no preparation is configured")
      else:
        w.run.boundAt = requestedAt + e.get.deadlineMs
        members.add(w.planMember(instance, module, e.get, undo = false))
    else:
      # [IMPL-DECISION G565] The entry the stop's preparation used, kept
      # since: nothing is passed again.
      let had = instance in w.lastStop
      let k = w.lastStop.getOrDefault(instance)
      w.lastStop.del(instance)
      w.publishKept()
      if not had:
        w.noteOutcome(instance, "", poNotApplicable, "no preparation to undo")
      elif k.entry.undo.isNone:
        w.noteOutcome(
          instance, k.entry.methodName, poNotApplicable,
          "no undo is configured: the module stays prepared",
        )
      else:
        w.run.boundAt = requestedAt + k.entry.undo.get.deadlineMs
        members.add(w.planMember(instance, k.module, k.entry, undo = true))
  of rqShutdown, rqEnd:
    var entries: seq[Preparation]
    if kind == rqShutdown:
      entries = r.unpackPreparations().valueOr:
        undecodable()
    let grace = r.getInt().valueOr:
      undecodable()
    w.run.boundAt = requestedAt + grace
    if kind == rqShutdown:
      if not w.quiescing:
        diag("quiescing: no start or recovery until the shutdown")
      w.quiescing = true
      w.quiesceUntil = 0
      w.lastStop.clear()
      w.publishKept()
      w.lastPhase = @[]
      var names: seq[string]
      for k in w.known.keys:
        names.add(k)
      names.sort()
      for inst in names:
        let v = w.known.getOrDefault(inst)
        if v.isSelf or v.isLoader:
          continue
        let e = entries.entryFor(v.module, inst)
        if e.isSome:
          members.add(w.planMember(inst, v.module, e.get, undo = false))
      edges = w.s.dependents # [IMPL; R l.3718] dependents first
    else:
      w.endQuiesce("the shutdown was not accepted (endPreparation)")
      # [IMPL-DECISION G565] The phase's own kept entries.
      for (inst, k) in w.lastPhase:
        if k.entry.undo.isNone:
          w.noteOutcome(
            inst, k.entry.methodName, poNotApplicable,
            "no undo is configured: the module stays prepared",
          )
        else:
          members.add(w.planMember(inst, k.module, k.entry, undo = true))
      w.lastPhase = @[]
      edges = w.s.prerequisites # prerequisites first
  w.run.sched = newSchedule(members, edges)
  w.publish()
  when defined(lcnTestHooks):
    if stallGateSet():
      noteStalled()
      while stallGateSet() and not w.sh.quit.load:
        sleep(5)

proc startOne(w: var Worker, m: string) =
  ## One member's call, over its own route, with its deadline cut to the bound.
  w.run.sched.markStarted(m)
  let p = w.run.plan.getOrDefault(m)
  let t0 = monoMs()
  let deadlineAt = min(t0 + p.deadlineMs, w.run.boundAt)
  if deadlineAt <= t0:
    w.settle(m, poTimedOut, ecTimeout, "no time was left of the bound", 0)
    return
  var i = -1
  for k in 0 ..< MaxPrepInFlight:
    if not w.sh.prepSlots[k].busy:
      i = k
      break
  if i < 0:
    w.settle(m, poFailed, ecModule, "no call slot was free", t0)
    return
  w.counted(p.methodName, m)
  var opened = openPreparation(w.rc, p.module, m, p.methodName, p.contract).valueOr:
    w.settle(m, error.kind, error.code, error.note, t0)
    return
  let left = deadlineAt - monoMs()
  if left <= 0:
    closePreparation(w.rc, opened, w.closeRoutes)
    w.settle(m, poTimedOut, ecTimeout, "no time was left of the bound", t0)
    return
  let slot = addr w.sh.prepSlots[i]
  let params = requestBytes(p.request)
  let prepared = prepareRouteCall(
    opened, p.methodName, params, entered(onComplete), slot, slot.call, uint64(left)
  )
  if prepared.isErr:
    closePreparation(w.rc, opened, w.closeRoutes)
    w.settle(
      m, poFailed, prepared.error.code, "not prepared: " & prepared.error.message, t0
    )
    return
  slot.busy = true
  w.run.running[m] =
    Running(slot: i, startedAt: t0, deadlineAt: deadlineAt, opened: opened)
  submit(slot.call)

proc endCall(w: var Worker, m: string, cancelIt: bool, why: string) =
  ## A call ended: answered, or cancelled at its deadline, at the bound or by
  ## `cancelPreparation`. The response is released unread (plan §3.7).
  var r = w.run.running.getOrDefault(m)
  w.run.running.del(m)
  let slot = addr w.sh.prepSlots[r.slot]
  if cancelIt:
    cancel(slot.call)
  release(slot.call) # waits for a completion that is running
  slot.busy = false
  var done = false
  var code = ecOk
  withLock w.sh.lock:
    done = slot.done
    code = slot.code
    free(slot.response)
    slot.done = false
  closePreparation(w.rc, r.opened, w.closeRoutes)
  if done:
    w.settle(m, outcomeOf(code), code, "", r.startedAt)
  else:
    w.settle(m, poTimedOut, ecCancelled, why, r.startedAt)

proc cancelAll(w: var Worker, why: string) =
  var names: seq[string]
  for k in w.run.running.keys:
    names.add(k)
  for m in names:
    w.endCall(m, cancelIt = true, why)
  for m in w.run.sched.unstarted:
    w.settle(m, poTimedOut, ecCancelled, why, 0)

proc finishRun(w: var Worker) =
  ## The request is answered: its outcomes kept for an undo, its callers woken.
  # [IMPL-DECISION G565] A member that may have run keeps its entry until its
  # phase ends; the others have nothing to undo.
  case w.run.kind
  of rqStop:
    for o in w.run.outcomes:
      if o.kind in {poPrepared, poTimedOut} and o.instance in w.run.chosen:
        w.lastStop[o.instance] = Kept(
          module: w.run.plan.getOrDefault(o.instance).module,
          kind: o.kind,
          entry: w.run.chosen.getOrDefault(o.instance),
        )
    w.publishKept()
  of rqShutdown:
    for o in w.run.outcomes:
      if o.kind in {poPrepared, poTimedOut} and o.instance in w.run.chosen:
        w.lastPhase.add(
          (
            o.instance,
            Kept(
              module: w.run.plan.getOrDefault(o.instance).module,
              kind: o.kind,
              entry: w.run.chosen.getOrDefault(o.instance),
            ),
          )
        )
    if w.quiescing:
      var limit = QuiesceLimitMs
      when defined(lcnTestHooks):
        if quiesceLimitForTests() > 0:
          limit = quiesceLimitForTests()
      w.quiesceUntil = monoMs() + limit
  of rqUndo, rqEnd:
    discard
  withLock w.sh.lock:
    let r = addr w.sh.requests[w.run.req]
    if r.abandoned:
      free(r.payload)
      free(r.report)
      r[] = Request()
    else:
      r.state = rsDone
      ringWaiters(r)
  w.run = PhaseRun()

proc advanceRun(w: var Worker) =
  var abandoned, cancelled: bool
  withLock w.sh.lock:
    abandoned = w.sh.requests[w.run.req].abandoned
    cancelled = w.sh.requests[w.run.req].cancelled
  if cancelled or abandoned:
    w.cancelAll(if cancelled: "cancelled" else: "its caller's bound passed")
  else:
    var answered: seq[string]
    for m, r in w.run.running:
      withLock w.sh.lock:
        if w.sh.prepSlots[r.slot].done:
          answered.add(m)
    for m in answered:
      w.endCall(m, cancelIt = false, "")
    let now = monoMs()
    var late: seq[string]
    for m, r in w.run.running:
      if now >= r.deadlineAt:
        late.add(m)
    for m in late:
      w.endCall(m, cancelIt = true, "its deadline passed")
    while true:
      if monoMs() >= w.run.boundAt:
        for m in w.run.sched.unstarted:
          w.settle(m, poTimedOut, ecTimeout, "no time was left of the bound", 0)
        break
      let room = MaxPrepInFlight - w.run.running.len
      if room <= 0:
        break
      let next = w.run.sched.startable(room)
      if next.len == 0:
        break
      for m in next:
        w.startOne(m)
  if w.run.sched.finished and w.run.running.len == 0:
    w.finishRun()

proc servePreparations(w: var Worker) =
  ## [IMPL-DECISION G565] The next request, once the one served is answered.
  if not w.run.active:
    var pick = -1
    var kind = rqStop
    var payload: seq[byte]
    var requestedAt = 0'i64
    withLock w.sh.lock:
      var best = high(int64)
      for i in 0 ..< MaxRequests:
        let r = addr w.sh.requests[i]
        if r.state == rsQueued and not r.cancelled and not r.abandoned and r.order < best:
          best = r.order
          pick = i
      if pick >= 0:
        let r = addr w.sh.requests[pick]
        r.state = rsRunning
        kind = r.kind
        payload = bytesOf(r.payload)
        requestedAt = r.requestedAt
    if pick >= 0:
      w.beginRun(pick, kind, payload, requestedAt)
  if w.run.active:
    w.advanceRun()
  if w.quiescing and w.quiesceUntil > 0 and monoMs() >= w.quiesceUntil:
    # [IMPL-DECISION G563, G565] The phase ends at quiescing's own limit, and
    # its entries go with it.
    w.lastPhase = @[]
    w.endQuiesce(
      "no shutdown followed the preparation phase within its limit; its entries are dropped"
    )

proc requestWaiting(w: Worker): bool =
  withLock w.sh.lock:
    for i in 0 ..< MaxRequests:
      let r = addr w.sh.requests[i]
      if r.state == rsQueued and not r.cancelled and not r.abandoned:
        return true
  false

proc nextWake(w: Worker, now: int64): int64 =
  case w.phase
  of phaseIdentity, phaseBringUp, phaseProbe:
    result = w.nextTry
  of phaseOperational:
    result = w.nextResync
    for at in w.timers.values:
      result = min(result, at)
    if w.reads.len > 0 or w.rescan:
      result = now
  of phaseHalted:
    return now + 60_000
  # [IMPL-DECISION G563, G565] The preparation service's own times.
  if w.run.active:
    result = min(result, w.run.boundAt)
    for r in w.run.running.values:
      result = min(result, r.deadlineAt)
  elif w.phase != phaseIdentity and w.requestWaiting():
    result = now
  if w.quiescing and w.quiesceUntil > 0:
    result = min(result, w.quiesceUntil)

proc applyPendingConfig(w: var Worker) =
  ## [RDC-F5] Applies a protected live orchestration settings update on the
  ## worker thread, keeping S5's denial of raw RC `update_configuration` intact.
  var bytes: seq[byte]
  var have = false
  withLock w.sh.lock:
    if w.sh.configUpdatePending:
      have = true
      w.sh.configUpdatePending = false
      bytes = bytesOf(w.sh.configUpdateBytes)
      free(w.sh.configUpdateBytes)
  if not have:
    return
  var errMsg = ""
  let dec = LcnOrchestratorConfig.decode(bytes)
  if dec.isErr:
    errMsg = "the orchestration configuration does not decode: " & dec.error
  else:
    let next = settingsOf(dec.get)
    if next.isErr:
      errMsg = "the orchestration configuration is invalid: " & next.error
    elif w.acc.dir.len == 0 and next.get.needsStateDir:
      errMsg = "restart policy requires a state directory"
    else:
      w.s = next.get
      w.timers.clear()
      for _, m in w.memos.mpairs:
        m.disabledNoted = false
      w.rescan = true
      let now = monoMs()
      w.nextResync = min(w.nextResync, now + w.s.resyncMs)
      withLock w.sh.lock:
        free(w.sh.config)
        w.sh.config = sharedCopy(bytes)
  withLock w.sh.lock:
    free(w.sh.configUpdateErr)
    if errMsg.len > 0:
      w.sh.configUpdateErr = sharedCopy(errMsg.toOpenArrayByte(0, errMsg.high))
    w.sh.configUpdateDone = true
    if not w.sh.configUpdateBell.isNil:
      w.sh.configUpdateBell.ring()

proc shutdown(w: var Worker) =
  ## [SPEC RUNTIME l.3668; I94] Nothing stays armed: subscriptions end (each
  ## waits for a running handler), calls in flight are cancelled and released
  ## (each waits for a running completion). A charged call keeps its
  ## `pending` for the next start. A preparation request being served is
  ## answered with what it has, its calls cancelled and their handles
  ## released; its routes end with this instance (no `close_route` while it
  ## stops).
  w.sh.operational.store(false)
  withLock w.sh.lock:
    if w.sh.configUpdatePending:
      w.sh.configUpdatePending = false
      free(w.sh.configUpdateBytes)
      free(w.sh.configUpdateErr)
      let msg = "the orchestrator is stopping"
      w.sh.configUpdateErr = sharedCopy(msg.toOpenArrayByte(0, msg.high))
      w.sh.configUpdateDone = true
      if not w.sh.configUpdateBell.isNil:
        w.sh.configUpdateBell.ring()
  if w.run.active:
    w.closeRoutes = false
    w.cancelAll("the orchestrator is stopping")
    w.finishRun()
  w.unsubscribeAll(w.subs & w.prior)
  w.subs = @[]
  w.prior = @[]
  for i in 0 ..< MaxInFlight:
    if w.sh.slots[i].busy:
      cancel(w.sh.slots[i].call)
      release(w.sh.slots[i].call)
      w.sh.slots[i].busy = false
      withLock w.sh.lock:
        free(w.sh.slots[i].response)
        w.sh.slots[i].done = false

proc runWorker(sh: ptr Shared) =
  var w = Worker(
    sh: sh,
    rc: sh.rc,
    phase: phaseIdentity,
    bringDelay: BringUpFirstMs,
    probeDelay: ProbeFirstMs,
    closeRoutes: true,
  )
  let config = LcnOrchestratorConfig.decode(bytesOf(sh.config))
  if config.isErr:
    diag("the configuration does not decode: " & config.error)
    return
  let s = settingsOf(config.get)
  if s.isErr:
    diag("the configuration is invalid: " & s.error)
    return
  w.s = s.get
  let dir = textOf(sh.stateDir)
  if dir.len > 0:
    let bytes = readBounded(dir / StateFileName, MaxStateBytes)
    if bytes.isErr:
      diag("the accounting cannot be read: " & bytes.error)
      return
    if bytes.get.isSome:
      let a = decodeState(bytes.get.get)
      if a.isErr:
        diag("the accounting cannot be read: " & a.error)
        return
      w.acc = a.get
    w.acc.dir = dir
  while not sh.quit.load:
    let now = monoMs()
    w.takeAnswers()
    w.applyPendingConfig()
    if sh.quit.load:
      break
    # [IMPL-DECISION G565] Serve queued or active preparation requests before
    # periodic reconciliation/resync so a bounded preparation or undo does not
    # wait behind a full resync pass.
    if w.phase notin {phaseIdentity, phaseHalted} and
        (w.run.active or w.requestWaiting()):
      w.servePreparations()
    case w.phase
    of phaseIdentity:
      if now >= w.nextTry:
        w.identity()
    of phaseBringUp:
      if now >= w.nextTry:
        w.bringUp()
    of phaseProbe:
      if now >= w.nextTry:
        w.probe()
    of phaseOperational:
      w.applyHints()
      if now >= w.nextResync:
        w.resync()
      elif w.rescan:
        # [SPEC RUNTIME l.3283] A hint marked the readings stale, and the
        # subscriptions stand: read everything again, without subscribing
        # anew (that is the periodic resync's, `resync`).
        w.rescan = false
        discard w.traverse()
      w.dueTimers(monoMs())
      w.runReads()
    of phaseHalted:
      discard
    if sh.quit.load:
      break
    if w.phase notin {phaseIdentity, phaseHalted}:
      w.servePreparations()
    let at = w.nextWake(monoMs())
    let left = at - monoMs()
    if left > 0:
      sh.bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = left)))
  w.shutdown()

proc workerMain(sh: ptr Shared) {.thread.} =
  onWorker = true
  runWorker(sh)
  # [I94; R17] This thread's tables are freed before it ends.
  releasePerThread()

proc startWorker*(sh: ptr Shared): Result[void, string] =
  try:
    createThread(sh.thread, workerMain, sh)
    sh.started = true
    ok()
  except ResourceExhaustedError as e:
    err("the orchestration worker cannot start: " & e.msg)

proc stopWorker*(sh: ptr Shared) =
  ## Ends the worker and waits for it: nothing calls the binding after.
  sh.quit.store(true)
  sh.bell.ring()
  if sh.started:
    joinThread(sh.thread)
    sh.started = false

# P7's side: the caller's thread -------------------------------------------------------

proc keptBound(kept: SharedBytes, instance: string): int64 =
  ## [IMPL-DECISION G565] The undo deadline kept for `instance`; 0: none.
  var r = reader(bytesOf(kept))
  let n = r.getInt().valueOr:
    return 0
  for _ in 0 ..< n:
    let k = r.getText().valueOr:
      return 0
    let d = r.getInt().valueOr:
      return 0
    if k == instance:
      return d
  0

proc handoffBound(): int64 =
  when defined(lcnTestHooks):
    let ms = handoffMsForTests()
    if ms > 0:
      return ms
  HandoffMs

proc requestPreparation*(
    runtimeId: string,
    kind: RequestKind,
    payload: seq[byte],
    boundMs: int64,
    undoOf = "",
): PreparationReport =
  ## [IMPL-DECISION G565] P7's one path: the request handed to the worker of
  ## the orchestrator registered for `runtimeId`, then a wait on the caller's
  ## own bell for at most `boundMs` and `HandoffMs` from now, whatever the
  ## worker does. A shutdown request while one is served joins it and keeps
  ## its bound (as RUNTIME l.3701 does for shutdown). With `undoOf`, the
  ## bound is the undo deadline the worker kept for that instance (`kept`),
  ## read here under the lock. Members with no outcome
  ## when the wait ends are `timed-out`; a worker that never published its
  ## plan is an unavailable service.
  if onWorker:
    diag("a preparation request from the orchestrator's own worker: refused")
    return PreparationReport(available: false)
  let sh = acquireShared(runtimeId)
  if sh.isNil:
    return PreparationReport(available: false)
  let bell = newBell()
  var slot = -1
  var deadlineAt, requestedAt: int64
  withLock sh.lock:
    let now = monoMs()
    let bound = (if undoOf.len > 0: keptBound(sh.kept, undoOf)
    else: boundMs)
    var joined = false
    if kind == rqShutdown:
      for i in 0 ..< MaxRequests:
        let r = addr sh.requests[i]
        if r.state in {rsQueued, rsRunning} and r.kind == rqShutdown and not r.cancelled and
            not r.abandoned:
          joined = true
          for k in 0 ..< MaxWaiters:
            if r.waiters[k].isNil:
              r.waiters[k] = bell
              slot = i
              break
          break
    if not joined:
      for i in 0 ..< MaxRequests:
        if sh.requests[i].state == rsFree:
          let r = addr sh.requests[i]
          inc sh.nextOrder
          r[] = Request(
            state: rsQueued,
            kind: kind,
            order: sh.nextOrder,
            requestedAt: now,
            deadlineAt: now + max(bound, 0) + handoffBound(),
            payload: sharedCopy(payload),
          )
          r.waiters[0] = bell
          slot = i
          break
    if slot >= 0:
      deadlineAt = sh.requests[slot].deadlineAt
      requestedAt = sh.requests[slot].requestedAt
  if slot < 0:
    freeBell(bell)
    releaseShared(sh)
    diag("a preparation request found no free slot: unavailable")
    return PreparationReport(available: false)
  sh.bell.ring()
  while true:
    var stop = sh.closing.load
    withLock sh.lock:
      let r = addr sh.requests[slot]
      if r.state == rsDone or r.cancelled:
        stop = true
    let left = deadlineAt - monoMs()
    if stop or left <= 0:
      break
    bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = left)))
  var bytes: seq[byte]
  var done = false
  withLock sh.lock:
    let r = addr sh.requests[slot]
    done = r.state == rsDone
    bytes = bytesOf(r.report)
    var others = 0
    for k in 0 ..< MaxWaiters:
      if r.waiters[k] == bell:
        r.waiters[k] = nil
      elif not r.waiters[k].isNil:
        inc others
    if others == 0:
      if r.state in {rsDone, rsQueued}:
        free(r.payload)
        free(r.report)
        r[] = Request()
      else:
        r.abandoned = true # the worker frees it once its calls are cancelled
  freeBell(bell)
  releaseShared(sh)
  if bytes.len == 0:
    diag("a preparation request was not answered within its bound: unavailable")
    return PreparationReport(available: false)
  let u = unpackReport(bytes).valueOr:
    diag("a preparation report does not decode: " & error)
    return PreparationReport(available: false)
  result = PreparationReport(available: true, outcomes: u[1])
  if not done:
    var have = initHashSet[string]()
    for o in u[1]:
      have.incl(o.instance)
    let elapsed = monoMs() - requestedAt
    var missing = 0
    for (instance, methodName) in u[0]:
      if instance notin have:
        inc missing
        result.outcomes.add(
          PreparationOutcome(
            instance: instance,
            methodName: methodName,
            kind: poTimedOut,
            code: ecTimeout,
            note: "the request's bound passed",
            elapsedMs: elapsed,
          )
        )
    if missing > 0:
      diag(
        "a preparation request's bound passed with " & $missing &
          " outcome(s) still to come: counted timed-out"
      )

proc updateOrchestratorConfig*(
    runtimeId: string, configBytes: openArray[byte]
): Result[void, string] =
  ## [RDC-F5] Protected in-process host update: validates and pushes updated
  ## `lcn_orchestrator.config` CBOR bytes directly to the operational worker for
  ## `runtimeId` without touching Runtime Control `update_configuration` (S5).
  if onWorker:
    return err("cannot update orchestration from the orchestrator's own worker")
  let sh = acquireShared(runtimeId)
  if sh.isNil:
    return err("the orchestrator is not operational")
  defer:
    releaseShared(sh)
  let bell = newBell()
  defer:
    freeBell(bell)
  var busy = false
  withLock sh.lock:
    if sh.configUpdatePending or not sh.configUpdateBell.isNil:
      busy = true
    else:
      free(sh.configUpdateBytes)
      free(sh.configUpdateErr)
      sh.configUpdateBytes = sharedCopy(configBytes)
      sh.configUpdatePending = true
      sh.configUpdateDone = false
      sh.configUpdateBell = bell
  if busy:
    return err("another orchestration update is already in progress")
  sh.bell.ring()
  let deadlineAt = monoMs() + 15_000'i64
  while true:
    var stop = sh.closing.load
    withLock sh.lock:
      if sh.configUpdateDone:
        stop = true
    let left = deadlineAt - monoMs()
    if stop or left <= 0:
      break
    bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = left)))
  var done = false
  var errMsg = ""
  withLock sh.lock:
    done = sh.configUpdateDone
    errMsg = textOf(sh.configUpdateErr)
    sh.configUpdateBell = nil
    free(sh.configUpdateErr)
    if not done:
      sh.configUpdatePending = false
      free(sh.configUpdateBytes)
  if not done:
    return err("the orchestrator did not apply the configuration update in time")
  if errMsg.len > 0:
    return err(errMsg)
  ok()

proc cancelShutdownPreparation*(runtimeId: string) =
  ## [IMPL-DECISION G563] A second signal: the shutdown phase's callers return
  ## at once and its calls are cancelled. It waits on nothing but two locks.
  withLock regLock:
    for i in 0 ..< MaxRegistered:
      let sh = registry[i].sh
      if sh != nil and sameText(registry[i].id, runtimeId):
        withLock sh.lock:
          for k in 0 ..< MaxRequests:
            let r = addr sh.requests[k]
            if r.kind == rqShutdown and r.state in {rsQueued, rsRunning}:
              r.cancelled = true
              ringWaiters(r)
        sh.bell.ring()

{.pop.}
