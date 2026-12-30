## The Module Host program (Tier 4b step 4b-3; DECISIONS G264, G266; plan
## §2.1, §2.2) [IMPL]: one process per hosted realization, started by the
## Runtime's supervision for the Module Loader (`runtime/hostsup.nim`). It
## initializes one module instance in its own address space and owns its
## context until the release destroys it, exactly once (LDR-0119).
##
## - **Startup** (plan §2.2): SIGPIPE ignored; on Linux the host dies with the
##   daemon (`PR_SET_PDEATHSIG`); fd 3 must be a connected stream socket of
##   the local family, or the host was not started by a Loader and exits 2;
##   fd 4 (a provider's listener, 4b-3.2) and fd 5 (the restart lock, 4b-3.1b)
##   are kept and never inherited by module children. Nothing per instance
##   comes from `argv` or the environment. Core dumps are settled before this
##   module's code runs (`logos_module_host.nim`; G795).
## - **The main thread** reads the carrier and never runs module code. Lane-0
##   requests go to the lifecycle thread in order, lane-1 replies to the
##   thread that waits for them, deliveries and completions to their workers.
##   Anything else, a frame that does not decode or one out of order, breaks
##   the protocol: the host exits 70 at once without destroying the context
##   (RUNTIME RUN-0812, l.911).
## - **The lifecycle thread** runs the module's lifecycle entries with the
##   realizer's own phases (`mapStaged`, `probeCode`, `completeProbe`,
##   `checkLive`, `initInputFor`, `initModule`, `checkInit`), so a hosted
##   realization makes the direct one's checks with the direct one's errors
##   (LOADER l.388-403). After `released` the host exits 0.
## - **A provider's endpoint** (4b-3.2; `endpoint.nim`): with `init.endpoint`
##   the loop serves fd 4 before `initialized` is sent; the Runtime's lane-2
##   orders and verdicts go to it from the main thread, in order, and the
##   release stops it before the context is destroyed.
## - **The release** waits, in the host itself, for the Runtime Control
##   callbacks in flight (event deliveries and completions) and, by running
##   on the lifecycle thread, any `apply` hook, before `_MODULE_destroy`
##   (G267).

{.push raises: [], gcsafe.}

import std/[atomics, locks, strutils]
when defined(posix):
  import std/posix
elif defined(windows):
  import std/winlean
  import ../transport/io/winhandoff

  proc winGetProcessId(
    hProcess: Handle
  ): DWORD {.stdcall, dynlib: "kernel32", importc: "GetProcessId".}

import results
import logos_sdk_common/abi/[checks, cstatus, types]
import logos_sdk_common/base/[perthread, utf8clip, wipe]
import logos_sdk_common/iface/accept
import ../runtime/[carrierid, realizer]
import ../sandbox
import ../coredumps
from ../runtime/hostsup import GroupFlag, SandboxFlag
when defined(lcnWipeAudit):
  import logos_sdk_common/base/wipeaudit
import ../transport/io/sock
import ./[consumer, endpoint, entrysandbox, rcbinding, selected, state, steptrace]
when defined(windows):
  import std/monotimes
  from std/times import inMilliseconds, initDuration

export SandboxExtra

when defined(linux):
  proc prctl(
    option: cint, arg2: culong, arg3, arg4, arg5: culong = 0
  ): cint {.importc, header: "<sys/prctl.h>", varargs.}

  const PrSetPdeathsig = cint(1)

const
  CarrierFd = cint(3)
  ListenerFd* = cint(4)
  LockFd* = cint(5)
  SystemFd* = cint(6) ## [G492] the system-service listener
  FirstHighFd = cint(64)
  MaxQueuedChannels = 64 ## [G1129] bounded per-member channel delivery queue

when defined(windows):
  var parentWatchThread: Thread[uint64] ## the process's, not a member's

type
  Phase = enum
    phWaiting ## no `init` yet
    phActive ## the context exists
    phFailed ## the initialization failed: only the end is left
    phReleased

  Lifecycle = object
    phase: Phase
    binding: ref NativeBinding
    context: ptr LogosModuleContext
    live: bool ## the startup handoff declared live reconfiguration

  SandboxStep = enum
    sbNotAsked ## no sandbox entry yet
    sbApplied
    sbRefused ## the entry failed: the run ends with 70 (G1111)

  BeforeLoadFn* = proc(
    hostData: pointer,
    module, hashSuite: cstring,
    digest: ptr uint8,
    digestLen: csize_t,
    path: cstring,
    reason: ptr char,
    reasonCap: csize_t,
  ): cint {.cdecl, gcsafe, raises: [].}
    ## [G1113; docs/HOST-PROGRAM.md §6.1] 0: load it; anything else refuses.

  MainFn* = proc(arg: pointer) {.cdecl, gcsafe, raises: [].}

  RunOnMainFn* =
    proc(hostData: pointer, fn: MainFn, arg: pointer) {.cdecl, gcsafe, raises: [].}
    ## [G1116; docs/HOST-PROGRAM.md §6.2] Runs `fn(arg)` on the program's main
    ## thread and returns after it.

  ChannelFn* = proc(
    hostData: pointer, channel, peerModule, peerInstance: cstring, fd: cint
  ) {.cdecl, gcsafe, raises: [].}
    ## [G1129; docs/HOST-PROGRAM.md §6.3] Runtime delivered one end of a
    ## configured host channel. Ownership of `fd` transfers to the host program.

  MemberHooks* = object
    ## [G1111] What a host program gives a member; the plain host gives none.
    flags*: uint32 ## `MemberReturn` | `MemberShared`
    hostData*: pointer
    beforeLoad*: BeforeLoadFn ## nil: every load is allowed
    runOnMain*: RunOnMainFn ## nil: the lifecycle thread runs the entries
    onChannel*: ChannelFn ## [G1129] nil: close received channel fd

  GroupMemberAddFn* = proc(
    groupData: pointer,
    memberSeq: uint64,
    module, instance: cstring,
    outHooks: ptr MemberHooks,
    reason: ptr char,
    reasonCap: csize_t,
  ): cint {.cdecl, gcsafe, raises: [].}
    ## [AMEND LOADER §6.1; C3-C6] Per-member admission & hook customization.

  GroupMemberRemoveFn* = proc(
    groupData: pointer, memberSeq: uint64, memberHostData: pointer, exitStatus: cint
  ) {.cdecl, gcsafe, raises: [].}
    ## [AMEND LOADER §6.1; C3-C6] Guaranteed cleanup after a member exits.

  GroupHooks* = object
    ## [AMEND LOADER §6.1; C3-C6] Optional group-level callbacks for `groupRun`.
    groupData*: pointer
    onMemberAdd*: GroupMemberAddFn
    onMemberRemove*: GroupMemberRemoveFn

  MemberFds* = object
    ## [G1111; docs/HOST-PROGRAM.md §3] What the process duties found.
    carrier*, listener*, lock*, system*: cint ## -1: none
    sandbox*: bool ## started with `--sandbox`
    group*: bool ## [AMEND LOADER §6.1] started with `--group`
    parentHandle*: uint64 ## Windows: the Runtime's process
    selfSid*: string ## Windows: this process's user
    lockHandle*: uint64 ## Windows: the restart lock (`--lock`)

  MainCallKind = enum
    mcInit
    mcApply
    mcDestroy

  MainCall = object ## [G1116] One lifecycle entry, for `run_on_main`.
    member: Member
    kind: MainCallKind
    initFn: ModuleInitFn
    input: ptr LogosModuleInitInput
    applyFn: ModuleApplyConfigurationFn
    config: ptr UncheckedArray[uint8]
    configLen: csize_t
    destroyFn: ModuleDestroyFn
    ctx: ptr LogosModuleContext
    res: LogosResult
    ran: bool ## the entry ran (`runMainCall`), which `onMain` checks

  QueuedChannel = object
    channel: cstring
    peerModule: cstring
    peerInstance: cstring
    fd: cint

  LifeState = object ## [G1110] One member's lifecycle and descriptors.
    lifeCh: ptr Channel[seq[byte]]
    lifeThread: Thread[Member]
    chanLock: Lock
    chanCond: Cond
    chanBuf: array[MaxQueuedChannels, QueuedChannel]
    chanHead, chanCount: int
    chanClosed: bool
    chanThreadStarted: bool
    chanThreadJoined: bool
    chanThread: Thread[Member]
    maxPayloadDepth: int ## [plan §2.7] what `init` carried, for the endpoint's checks
    sandboxActive: bool ## [Track B; B-C2] set on main thread before spawning threads
    sandboxArtifactPath: cstring ## shared immutable copy set before spawning threads
    sandboxStateDir: cstring ## shared immutable copy (nil: none)
    listenerFd: cint ## the endpoint's listener (fd 4, or `--listener` on Windows)
    systemFd: cint ## [G492] the system-service listener (fd 6, or `--system`)
    lockHandle: uint64 ## Windows: the restart lock's handle, kept open (G275)
    lockFd: cint ## POSIX: the restart lock (fd 5), kept open (G275)
    hooks: MemberHooks
    sandboxWanted: bool ## started with `--sandbox`
    sandboxStep: SandboxStep
    helloChecked: bool
    carry: ptr UncheckedArray[byte]
      ## the carrier's read-ahead, frames and a partial one, for the next reader
    carryLen: int
    carryFds: ptr UncheckedArray[cint] ## descriptors received with it
    carryFdsLen: int
    ctrunc: int
    wakeRead, wakeWrite: cint
      ## [G1112] the return mode's (POSIX): the lifecycle thread wakes the carrier loop
    when defined(windows):
      wakeEv: uint
        ## [G1313] the return/shared mode's (Windows): wake event for carrierLoop
    running: bool ## `memberRun` was called

const
  MemberReturn* = 1'u32
    ## [G1112] `lcn_member_run` returns at the release instead of ending the
    ## process.
  MemberShared* = 2'u32
    ## [AMEND RUNTIME §4.2.1] Per-member carrier loss returns 70 from
    ## `memberRun` instead of exiting the process, leaving peer members alive.

proc currentMemberHostData*(): pointer =
  ## [C3-C6] Returns the active member's `hooks.hostData` on the calling thread,
  ## or `nil` when outside a member scope.
  let m = currentMemberOrNil()
  if m == nil:
    return nil
  let life = cast[ptr LifeState](m.parts[mpLife])
  if life == nil:
    return nil
  life.hooks.hostData

template lifeState(): ptr LifeState =
  part(LifeState, mpLife)

template lifeCh(): untyped =
  lifeState.lifeCh

template lifeThread(): untyped =
  lifeState.lifeThread

template maxPayloadDepth(): untyped =
  lifeState.maxPayloadDepth

template sandboxActive(): untyped =
  lifeState.sandboxActive

template sandboxArtifactPath(): untyped =
  lifeState.sandboxArtifactPath

template sandboxStateDir(): untyped =
  lifeState.sandboxStateDir

# Lane 0: the lifecycle thread ------------------------------------------------------------

func initFailed(
    id: uint64, e: LoaderError, phase: LcnCarrierInitFailedPhaseChoiceKind
): LcnCarrierMessage =
  type C = LcnCarrierInitFailedCodeChoiceKind
  let code =
    case e.code
    of lecAbiInvalid: C.Abi_invalid
    of lecArtifactUnavailable: C.Artifact_unavailable
    else: C.Realization_failed
  var f = LcnCarrierInitFailed(
    id: id,
    code: LcnCarrierInitFailedCodeChoice(kind: code),
    message: e.message,
    phase: LcnCarrierInitFailedPhaseChoice(kind: phase),
  )
  if e.cause.isSome:
    f.cause = Opt.some(toCarrier(e.cause.get))
  toMessage(f)

proc gracefulStatus(): cint =
  ## 0, or in an armed audit build [DECISIONS I92] 97 once a released block
  ## held a pattern; the backtraces go to stderr first.
  when defined(lcnWipeAudit):
    if wipeAuditHits() > 0:
      reportWipeAudit(2)
      return ExitWipeAudit
  0

proc runMainCall(arg: pointer) {.cdecl, gcsafe, raises: [].} =
  ## [G1116; docs/HOST-PROGRAM.md §6.2] One lifecycle entry, on the thread
  ## `run_on_main` runs it on (or the lifecycle thread): the member current and
  ## the thread marked as the host's for the call, both restored after.
  bindingEnter()
  let c = cast[ptr MainCall](arg)
  memberScope(c.member)
  let owned = swapHostOwned(true)
  defer:
    discard swapHostOwned(owned)
  case c.kind
  of mcInit:
    (c.res, c.ctx) = initModule(c.initFn, c.input)
  of mcApply:
    c.res = c.applyFn(c.ctx, c.config, c.configLen)
  of mcDestroy:
    c.destroyFn(c.ctx)
  c.ran = true

proc onMain(c: var MainCall) =
  ## Lifecycle thread: `c` through the host program's `run_on_main`, or here
  ## without one, as the plain host always has. The thread waits for it.
  ## [G1116] A hook that returns without running it (a main loop that already
  ## ended, with Qt's blocking queued call) ends the host: its zeroed result
  ## would read as LOGOS_OK.
  c.member = currentMember()
  let h = lifeState.hooks
  if h.runOnMain.isNil:
    runMainCall(addr c)
  else:
    h.runOnMain(h.hostData, runMainCall, addr c)
    if not c.ran:
      carrierLost("run_on_main returned without running the entry")

when defined(lcnTestHooks):
  from std/os import fileExists, getEnv

  proc afterCalloutsForTests() =
    ## [IMPL] A test seam, `LCN_TEST_AFTER_CALLOUTS=<file>` (unset: none): once
    ## `_MODULE_destroy` returned and the callouts closed, the lifecycle thread
    ## creates `<file>` and waits until `<file>.go` exists, so that a case can
    ## bring completions, Events and subscription ends in that window (G1112;
    ## `test_module_host` H-28). Then every job they made has run before the
    ## release goes on, so that a callback which began would be seen.
    let marker = getEnv("LCN_TEST_AFTER_CALLOUTS")
    if marker.len == 0:
      return
    try:
      writeFile(marker, "")
    except IOError:
      discard
    while not fileExists(marker & ".go"):
      os.sleep(5)
    awaitCallbacks()

proc closeAllCallouts() =
  ## [G1112] No callback of the module's begins from now on: the route
  ## handles' (`closeCallouts`) and the Runtime Control binding's
  ## (`closeBindingCallouts`).
  closeCallouts()
  closeBindingCallouts()

proc destroyOnMain(fn: ModuleDestroyFn, ctx: ptr LogosModuleContext) =
  ## [G1116] Every `_MODULE_destroy` goes through `run_on_main`. [G1112] Once
  ## it returned no callback of the module's begins (`closeAllCallouts`).
  var c = MainCall(kind: mcDestroy, destroyFn: fn, ctx: ctx)
  onMain(c)
  closeAllCallouts()
  when defined(lcnTestHooks):
    afterCalloutsForTests()

proc beforeLoad(m: LcnCarrierInit): Opt[string] =
  ## [G1113; docs/HOST-PROGRAM.md §6.1] The host program's answer, before the
  ## library at `m.artifact_path` is mapped: none to load it, or the refusal's
  ## whole message, clipped to the 512 bytes of `init_failed`'s.
  let h = lifeState.hooks
  if h.beforeLoad.isNil:
    return Opt.none(string)
  var reason: array[512, char]
  let rc = h.beforeLoad(
    h.hostData,
    cstring(m.module),
    cstring(m.hash_suite),
    (if m.artifact_hash.len > 0: unsafeAddr m.artifact_hash[0]
    else: nil),
    csize_t(m.artifact_hash.len),
    cstring(m.artifact_path),
    addr reason[0],
    csize_t(reason.len),
  )
  if rc == 0:
    return Opt.none(string)
  reason[^1] = '\0'
  let why = repairUtf8($cast[cstring](addr reason[0]))
  Opt.some(clipUtf8("the host program refused to load " & m.module & ": " & why, 512))

proc initialize(life: var Lifecycle, m: LcnCarrierInit) =
  ## [SPEC LOADER §6 steps 5-8; plan §2.5 step 8] Bind, then the one
  ## `_MODULE_init` call. The host is ended by the Runtime after a failure.
  type P = LcnCarrierInitFailedPhaseChoiceKind
  life.phase = phFailed
  template refuse(e: LoaderError, phase: P) =
    # Terminal: the Runtime ends the host; the carrier's end is expected.
    hs.stopping.store(true)
    send(initFailed(m.id, e, phase))
    return

  when not defined(lcnWipeAudit):
    # [DECISIONS I92] Test support only: a host that cannot scan is not one a
    # test may believe armed. An audit build armed itself in `route`.
    if m.wipe_audit.isSome:
      carrierLost("an init with wipe_audit for a host that is no audit build")
  if m.system_endpoint.isSome and (m.system.isNone or m.endpoint.isNone):
    # [G492] Only the marked Package Manager's provider serves one.
    carrierLost(
      "an init with system_endpoint for a host that is not the marked provider"
    )
  if sandboxActive:
    # [Track B; B-C2] Defense-in-depth: verify `init` matches the locked-down
    # artifact and state_dir authorized in the pre-dlopen sandbox frame.
    let expectedArt =
      if sandboxArtifactPath != nil:
        $sandboxArtifactPath
      else:
        ""
    let expectedState =
      if sandboxStateDir != nil:
        Opt.some($sandboxStateDir)
      else:
        Opt.none(string)
    if m.artifact_path != expectedArt or m.state_dir != expectedState:
      carrierLost("init artifact_path or state_dir does not match sandbox policy")
  maxPayloadDepth = int(min(m.max_payload_depth, uint64(high(int32))))
  # [plan §2.8] A consumer's own connections use the Runtime's limits.
  setConsumerTransport(m.transport.get(@[]), maxPayloadDepth)
  let refusal = beforeLoad(m)
  if refusal.isSome:
    # [G1113] The library is never mapped: none of its code runs.
    refuse(loaderError(lecRealizationFailed, refusal.get), P.Bind)
  let code = mapStaged(m.artifact_path).valueOr:
    refuse(error, P.Bind)
  # [AMEND LOADER §6.1, RUNTIME §2.2] `mapStaged` never calls `dlclose`; loaded
  # libraries stay mapped for the life of the Module Host process so peer
  # members in a host group are never disturbed by another member's release.
  # [G490] Only the host of the instance the host configuration's
  # `package_manager` marks accepts a reserved `logos_` name and the `logos.`
  # rules; every other hosted module is refused them, as before.
  let b = completeProbe(code, probeCode(code, m.module), m.system.isSome).valueOr:
    refuse(error, P.Bind)
  when not ChannelsMove:
    # [DECISIONS G277] A refc host carries no marked payload: a provider that
    # exposes a contract marking one is refused before `_MODULE_init`.
    if b.provider and b.contracts.marksPayloads:
      refuse(loaderError(lecRealizationFailed, MarkedUnsupportedByHost), P.Bind)
  checkLive(m.live, b[]).isOkOr:
    refuse(error, P.Bind)
  if b.provider:
    # [SPEC INTERFACE l.3351; DECISIONS I106] Before `_MODULE_init`: the
    # publish callback checks under these from the first publication.
    keepProvider(
      b.contracts, m.module.startsWith("logos_"), maxPayloadDepth, b.callSurface
    ).isOkOr:
      refuse(
        loaderError(lecRealizationFailed, "the provider's contracts: " & error), P.Bind
      )
  let (rc, publish, publishUserData, access) = hostServices()
  let services = InitServices(
    runtimeControl: rc,
    publish: publish,
    publishUserData: publishUserData,
    invocationAccess: access,
  )
  # The state directory and the configuration stay here until init returns.
  let stateDir = m.state_dir.get("")
  var configuration = m.configuration.get(@[])
  if m.configuration.isSome and configuration.len == 0:
    configuration.add(0) # [IMPL] present but empty: a non-null pointer, length 0
  var input = initInputFor(
    services,
    (if m.state_dir.isSome: cstring(stateDir) else: nil),
    (
      if m.configuration.isSome:
        cast[ptr UncheckedArray[uint8]](addr configuration[0])
      else:
        nil
    ),
    m.configuration.get(@[]).len,
    b.declaresEvents,
  ).valueOr:
    refuse(error, P.Bind)
  var call = MainCall(kind: mcInit, initFn: b.init, input: addr input)
  onMain(call) # [G1116]
  let (res, ctx) = (call.res, call.ctx)
  let (outcome, returnedOk) = checkInit(res, ctx)
  if outcome.isErr:
    if returnedOk and ctx != nil:
      # [IMPL; realizer `completeInitChecked`] LOGOS_OK with an invalid
      # status: the instance exists and is destroyed exactly once, its
      # binding's subscription-end reports suppressed first (M5).
      suppressReports()
      destroyOnMain(b.destroy, ctx)
    refuse(initFailure(outcome.error), P.Init)
  if m.endpoint.isSome:
    # [SPEC LOADER §5.3; RUN-0200, TRN-0184-TRN-0186] The provider's endpoint
    # is served from the listener the Runtime made before `initialized`; one
    # that cannot be served ends the realization, its context destroyed.
    let served =
      if not b.provider:
        Result[void, string].err("the module provides no contract to serve")
      elif m.transport.isNone or m.runtime_id.isNone:
        Result[void, string].err("the endpoint's transport limits are missing")
      else:
        # [G492; TRN-0330] The marked Package Manager's system-service
        # listener, fd 6 (or `--system` on Windows), is served beside it.
        let useListener = lifeState.listenerFd
        let useSystem = lifeState.systemFd
        # [G1112] The endpoint's transport loop owns what it is handed and
        # closes it when it stops serving: the member closes it no more.
        lifeState.listenerFd = -1
        let system =
          if m.system_endpoint.isSome:
            lifeState.systemFd = -1
            Opt.some((path: m.system_endpoint.get, listener: useSystem))
          else:
            Opt.none(tuple[path: string, listener: cint])
        serveEndpoint(
          b, ctx, access.state, m.module, m.endpoint.get, m.runtime_id.get,
          m.transport.get, useListener, maxPayloadDepth, system,
        )
    if served.isErr:
      suppressReports() # [M5]
      destroyOnMain(b.destroy, ctx)
      refuse(
        loaderError(
          lecRealizationFailed, "the endpoint cannot be served: " & served.error
        ),
        P.Bind,
      )
  life.binding = b
  life.context = ctx
  life.live = m.live
  life.phase = phActive
  var done = LcnCarrierInitialized(id: m.id)
  if b.provider:
    done.call_surface = Opt.some(b.callSurface)
  send(toMessage(done))

proc apply(life: var Lifecycle, m: LcnCarrierApply) =
  ## [SPEC LOADER §8; CONFIG §6] The hook once on the context; its status as
  ## the Loader reads it (`readStatus`).
  let p =
    if m.configuration.len == 0:
      nil
    else:
      cast[ptr UncheckedArray[uint8]](unsafeAddr m.configuration[0])
  var call = MainCall(
    kind: mcApply,
    applyFn: life.binding.applyConfiguration,
    ctx: life.context,
    config: p,
    configLen: csize_t(m.configuration.len),
  )
  onMain(call) # [G1116]
  let res = call.res
  var a = LcnCarrierApplied(id: m.id)
  readStatus(res).isOkOr:
    a.failure = Opt.some(toCarrier(error))
  send(toMessage(a))

proc wakeCarrierLoop() =
  ## [G1112, G1313] Lifecycle thread, in the return mode: the carrier loop returns.
  when defined(posix):
    var b = 1'u8
    discard posix.write(lifeState.wakeWrite, addr b, 1)
  elif defined(windows):
    if lifeState.wakeEv != 0'u:
      discard winSetEvent(lifeState.wakeEv)

proc closeChannels() {.gcsafe.}
proc enqueueChannel(ch: LcnCarrierChannelOpen, fd: cint) {.gcsafe.}

proc release(life: var Lifecycle, m: LcnCarrierRelease) =
  ## [SPEC LOADER §9 (LDR-0119)] `_MODULE_destroy` exactly once, then
  ## `released` and a clean exit.
  # [G1129; C2-C2] Drain/join `on_channel` delivery BEFORE `_MODULE_destroy`
  # in both default and `LCN_MEMBER_RETURN` modes so no channel callback races
  # with member teardown.
  closeChannels()
  if life.phase == phActive:
    # [IMPL-DECISION G267] The host itself waits before `_MODULE_destroy`,
    # whatever the Runtime already waited for: the dispatched calls
    # (`stopServing`) and its Runtime Control callbacks (`awaitCallbacks`). A
    # pending `apply` hook ran on this thread before the release was read.
    stopServing()
    awaitCallbacks()
    destroyOnMain(life.binding.destroy, life.context)
    life.context = nil
    reportLeakedHandles()
    stopConsumerTimer()
    wipeConsumer() # [DECISIONS G276] what the module never released
  else:
    stopConsumerTimer() # a call `_MODULE_init` prepared may have armed it
  life.phase = phReleased
  hs.stopping.store(true)
  send(toMessage(LcnCarrierReleased(id: m.id)))
  if (lifeState.hooks.flags and MemberReturn) == 0:
    exitnow(gracefulStatus())
  # [G1112] The return mode: the member ends and the carrier loop returns.
  # Nothing follows `released` on the carrier: a thread still waiting for
  # room to write (a Runtime that no longer reads) fails at once, as it would
  # at the plain host's exit, instead of holding the member's end.
  when defined(posix) or defined(windows):
    hs.writer.endWrites()
  endMember(currentMember())
  wakeCarrierLoop()

proc lifecycleLoop() =
  markHostThread()
  var life = Lifecycle()
  type K = LcnCarrierMessageKind
  while true:
    var f: seq[byte]
    try:
      f = lifeCh[].recv()
    except Exception:
      memberCarrierLost("the lifecycle queue failed")
      return
    if f.len == 0:
      return # [G1112] the return mode's end, with no release
    let m = decodeMessage(f).valueOr:
      memberCarrierLost("a lane-0 frame does not decode")
      return
    case m.kind
    of K.lcn_Carrier_init:
      if life.phase != phWaiting:
        memberCarrierLost("a second init")
        return
      life.initialize(m.arm_lcn_Carrier_init)
    of K.lcn_Carrier_apply:
      # [SPEC LOADER l.532 (LDR-0113)] The Loader refuses an apply for a
      # startup-only realization: one here calls no hook.
      if life.phase != phActive or not life.live:
        memberCarrierLost("an apply with no live instance")
        return
      life.apply(m.arm_lcn_Carrier_apply)
    of K.lcn_Carrier_release:
      if life.phase notin {phActive, phFailed}:
        memberCarrierLost("a release with no realization")
        return
      life.release(m.arm_lcn_Carrier_release)
      return # [G1112] only in the return mode
    else:
      memberCarrierLost("an unexpected lane-0 message")
      return

proc lifecycleMain(m: Member) {.thread.} =
  enterMember(m)
  lifecycleLoop()
  releasePerThread()

# The carrier loop ------------------------------------------------------------------------

when defined(lcnWipeAudit):
  var auditArmed: bool
    ## main thread; the process's audit, armed by the first `init` that carries
    ## patterns (`armWipeAudit` is process-wide)

  proc auditInit(f: var seq[byte], m: var LcnCarrierMessage) =
    ## [DECISIONS I92] An audit build arms its scan with the patterns of the
    ## Runtime's first `init`, here, before the init goes on, and then zeroes
    ## every copy of them it holds: the lifecycle thread gets the init
    ## re-encoded without them, so no copy is released once armed.
    if m.arm_lcn_Carrier_init.wipe_audit.isNone:
      return
    var p = move(m.arm_lcn_Carrier_init.wipe_audit.get)
    m.arm_lcn_Carrier_init.wipe_audit = Opt.none(seq[seq[byte]])
    for i in 0 ..< p.len:
      if i >= MaxPatterns or auditArmed:
        if p[i].len > 0:
          zeroMem(addr p[i][0], p[i].len)
    if p.len > 0 and not auditArmed:
      p.setLen(min(p.len, MaxPatterns))
      auditArmed = true
      armWipeAudit(move p) # zeroed once registered
    if f.len > 0:
      zeroMem(addr f[0], f.len)
    f = encode(m).valueOr:
      carrierLost("an init does not encode")

proc route(f: var seq[byte], receivedFds: var seq[cint], ctruncCount: var int): bool =
  ## Main thread: one frame to whoever handles its kind. Returns false if a
  ## shared member suffered carrier loss and must stop reading.
  var m = decodeMessage(f).valueOr:
    # [SPEC INTERFACE l.375] Not the codec's text: its path may hold a value
    # from the frame.
    memberCarrierLost("a frame does not decode")
    return false
  type K = LcnCarrierMessageKind
  when defined(lcnStepTrace):
    case m.kind
    of K.lcn_Carrier_rc_reply:
      stepTrace("main reads rc_reply " & $m.arm_lcn_Carrier_rc_reply.id)
    of K.lcn_Carrier_scoped_result:
      stepTrace("main reads scoped_result " & $m.arm_lcn_Carrier_scoped_result.id)
    of K.lcn_Carrier_call_cancel:
      stepTrace("main reads call_cancel " & $m.arm_lcn_Carrier_call_cancel.call)
    else:
      stepTrace("main reads " & traceKind(m))
  case m.kind
  of K.lcn_Carrier_init, K.lcn_Carrier_apply, K.lcn_Carrier_release:
    when defined(lcnWipeAudit):
      if m.kind == K.lcn_Carrier_init:
        auditInit(f, m)
    try:
      lifeCh[].send(f)
    except Exception:
      memberCarrierLost("the lifecycle queue failed")
      return false
  of K.lcn_Carrier_channel_open:
    let ch = m.arm_lcn_Carrier_channel_open
    when defined(posix):
      var fd: cint = -1
      if receivedFds.len > 0:
        fd = receivedFds[0]
        receivedFds.delete(0)
      elif ctruncCount > 0:
        # [G1129; C2-C2] Ancillary SCM_RIGHTS fd truncated (e.g. RLIMIT_NOFILE):
        # drop this channel_open cleanly without invoking on_channel(-1) or
        # crashing the host.
        dec ctruncCount
        fd = -1
      else:
        memberCarrierLost("channel_open missing SCM_RIGHTS fd")
        return false
      if fd >= 0:
        enqueueChannel(ch, fd)
    else:
      memberCarrierLost("channel_open is only supported on POSIX")
      return false
  of K.lcn_Carrier_rc_reply:
    let r = m.arm_lcn_Carrier_rc_reply
    answered(r.id, answerOf(r))
  of K.lcn_Carrier_connect_route_reply:
    let r = m.arm_lcn_Carrier_connect_route_reply
    var fd: cint = -1
    if r.passed_fd.get(false):
      when defined(posix):
        if receivedFds.len > 0:
          fd = receivedFds[0]
          receivedFds.delete(0)
        elif ctruncCount > 0:
          # [Track B; Fix 6] Ancillary SCM_RIGHTS fd was truncated/dropped
          # (e.g. RLIMIT_NOFILE exhausted): fail only this materialize cleanly
          # with TRANSPORT_ERROR instead of killing the entire Module Host.
          dec ctruncCount
          fd = -1
        else:
          memberCarrierLost("connect_route_reply missing SCM_RIGHTS fd")
          return false
    answered(r.id, answerOf(r, fd))
  of K.lcn_Carrier_rc_delivery:
    delivered(f)
  of K.lcn_Carrier_async_done:
    completed(f)
  of K.lcn_Carrier_scoped_result:
    let r = m.arm_lcn_Carrier_scoped_result
    answered(r.id, answerOf(r))
  of K.lcn_Carrier_route_ended:
    routeEnded(m.arm_lcn_Carrier_route_ended)
  of K.lcn_Carrier_rc_subscription_ended:
    subscriptionEnded(f, m.arm_lcn_Carrier_rc_subscription_ended)
  of K.lcn_Carrier_io_admit_established, K.lcn_Carrier_io_admit_failed,
      K.lcn_Carrier_io_admit_unavailable, K.lcn_Carrier_io_respond,
      K.lcn_Carrier_io_close, K.lcn_Carrier_io_terminate, K.lcn_Carrier_io_work_ended,
      K.lcn_Carrier_io_subscription_result, K.lcn_Carrier_io_end_subscription,
      K.lcn_Carrier_io_stop_serving, K.lcn_Carrier_admit_verdict,
      K.lcn_Carrier_call_cancel:
    # [K38 interim] In the order the Runtime gave, on one thread: a verdict,
    # a cancellation and a session order apply as they came.
    order(f)
  else:
    memberCarrierLost("an unexpected message: " & $m.kind)
    return false
  not hs.carrierLost.load

when defined(windows):
  const LastRead = initDuration(seconds = 2)
    ## [IMPL] How long a member reads on after its last message, where the Runtime never
    ## closes

  proc readToEnd() =
    ## [IMPL-DECISION G1436] A member of a shared host, after its last message. Windows
    ## drops what this end wrote and the Runtime has not read yet, when a process that
    ## goes on closes the socket with bytes of the Runtime's in it. After a refusal that
    ## is `init`, which follows `hello` at once; after `released` it is an order given
    ## meanwhile. So the writes are ended, and what still comes is read and dropped until
    ## the Runtime closes its end, as it does on both messages.
    discard shutdownWrite(hs.fd)
    let until = getMonoTime() + LastRead
    var buf: array[16384, byte]
    while true:
      let left = (until - getMonoTime()).inMilliseconds
      if left <= 0:
        return
      var fd = hs.fd
      var ready: uint8
      if winPollSockets(0, addr fd, 1, 0, cint(left), addr ready, nil) <= 0:
        return
      let n = sockRecv(fd, addr buf[0], csize_t(buf.len))
      if n == 0 or (n < 0 and not wouldBlock(n)):
        return

proc carrierLoop(
    reader: var FrameReader,
    initialFrames: var seq[seq[byte]],
    receivedFds: var seq[cint],
    ctruncCount: var int,
) =
  ## Never returns in the default mode: the release ends the process. In the
  ## return mode [G1112] it returns once the member was released (the
  ## lifecycle thread's wake) or the carrier ended after an orderly end.
  for f in initialFrames.mitems:
    if not route(f, receivedFds, ctruncCount):
      return
  initialFrames.setLen(0)
  let returning = (lifeState.hooks.flags and (MemberReturn or MemberShared)) != 0
  var frames: seq[seq[byte]]
  while true:
    if hs.carrierLost.load:
      return
    when defined(posix):
      var p = [
        TPollfd(fd: hs.fd, events: POLLIN),
        TPollfd(fd: lifeState.wakeRead, events: POLLIN),
      ]
      discard posix.poll(addr p[0], (if returning: 2 else: 1), -1)
      if returning and (p[1].revents and POLLIN) != 0:
        return
      var newFds: seq[cint]
      let (outcome, why) = readFramesWithFds(hs.fd, reader, frames, newFds, ctruncCount)
      for fd in newFds:
        receivedFds.add(fd)
    elif defined(windows):
      var fd = hs.fd
      var ready: uint8
      var woke: cint = 0
      let ev = if returning: lifeState.wakeEv else: 0'u
      discard winPollSockets(ev, addr fd, 1, 0, -1, addr ready, addr woke)
      if returning and woke != 0:
        if hs.shared and not hs.carrierLost.load:
          readToEnd()
        return
      let (outcome, why) = readFrames(hs.fd, reader, frames)
    for f in frames.mitems:
      if not route(f, receivedFds, ctruncCount):
        return
    frames.setLen(0)
    case outcome
    of roFrames:
      discard
    of roClosed:
      if hs.stopping.load:
        if returning:
          return
        exitnow(gracefulStatus())
      memberCarrierLost(why)
      return
    of roFailed:
      memberCarrierLost(why)
      return

proc sharedCopy(s: string): cstring =
  let p = cast[cstring](allocShared0(s.len + 1))
  if s.len > 0:
    copyMem(p, unsafeAddr s[0], s.len)
  p

proc freeChannelItem(item: var QueuedChannel) =
  if item.channel != nil:
    deallocShared(item.channel)
    item.channel = nil
  if item.peerModule != nil:
    deallocShared(item.peerModule)
    item.peerModule = nil
  if item.peerInstance != nil:
    deallocShared(item.peerInstance)
    item.peerInstance = nil

proc channelDeliveryMain(m: Member) {.thread.} =
  ## [G1129; C2-C2] Dedicated per-member channel delivery thread (never the
  ## carrier reader thread). Drained and joined before `_MODULE_destroy`.
  enterMember(m)
  defer:
    releasePerThread()
  let life = lifeState
  while true:
    var item: QueuedChannel
    var haveItem = false
    withLock life.chanLock:
      while life.chanCount == 0 and not life.chanClosed:
        wait(life.chanCond, life.chanLock)
      if life.chanClosed:
        break
      item = life.chanBuf[life.chanHead]
      life.chanBuf[life.chanHead] = QueuedChannel(fd: -1)
      life.chanHead = (life.chanHead + 1) mod MaxQueuedChannels
      dec life.chanCount
      haveItem = true
    if haveItem:
      let h = life.hooks
      if not h.onChannel.isNil:
        h.onChannel(
          h.hostData, item.channel, item.peerModule, item.peerInstance, item.fd
        )
      elif item.fd >= 0:
        discard fdClose(item.fd)
      freeChannelItem(item)

proc enqueueChannel(ch: LcnCarrierChannelOpen, fd: cint) =
  ## [G1129; C2-C2] Carrier reader thread: enqueue received channel fd for
  ## delivery on `chanThread`, or close immediately if no hook, closed, or full.
  if fd < 0:
    return
  let life = lifeState
  if life.hooks.onChannel.isNil:
    discard fdClose(fd)
    return
  var dropped = false
  withLock life.chanLock:
    if life.chanClosed or not life.chanThreadStarted or
        life.chanCount >= MaxQueuedChannels:
      dropped = true
    else:
      let idx = (life.chanHead + life.chanCount) mod MaxQueuedChannels
      life.chanBuf[idx] = QueuedChannel(
        channel: sharedCopy(ch.channel),
        peerModule: sharedCopy(ch.peer_module),
        peerInstance: sharedCopy(ch.peer_instance),
        fd: fd,
      )
      inc life.chanCount
      signal(life.chanCond)
  if dropped:
    discard fdClose(fd)

proc closeChannels() {.gcsafe.} =
  ## [G1129; C2-C2] Idempotent: closes the channel queue, closes any undelivered
  ## fds, and joins the delivery thread so any in-flight `on_channel` finishes
  ## before `_MODULE_destroy` (or `memberFree`).
  let life = lifeState
  var needJoin = false
  var leftover: seq[QueuedChannel]
  withLock life.chanLock:
    life.chanClosed = true
    while life.chanCount > 0:
      leftover.add(life.chanBuf[life.chanHead])
      life.chanBuf[life.chanHead] = QueuedChannel(fd: -1)
      life.chanHead = (life.chanHead + 1) mod MaxQueuedChannels
      dec life.chanCount
    if life.chanThreadStarted and not life.chanThreadJoined:
      life.chanThreadJoined = true
      needJoin = true
    signal(life.chanCond)
  for i in 0 ..< leftover.len:
    if leftover[i].fd >= 0:
      discard fdClose(leftover[i].fd)
    freeChannelItem(leftover[i])
  if needJoin:
    joinThread(life.chanThread)

proc policyFromMsg(sb: LcnCarrierSandbox): SandboxPolicy =
  result.resourceDir = sb.resource_dir.get("")
  result.display = sb.display.get(false)
  result.fsRead = sb.fs_read.get(@[])
  result.fsWrite = sb.fs_write.get(@[])
  result.netOutbound = NetRule(
    tcp: sb.net_outbound_tcp,
    udp: sb.net_outbound_udp,
    scope:
      case sb.net_outbound_scope
      of 1'u8: nsLoopback
      of 2'u8: nsAny
      else: nsNone
    ,
    tcpPorts: sb.net_outbound_tcp_ports.get(@[]),
  )
  result.netListen = NetRule(
    tcp: sb.net_listen_tcp,
    udp: sb.net_listen_udp,
    scope:
      case sb.net_listen_scope
      of 1'u8: nsLoopback
      of 2'u8: nsAny
      else: nsNone
    ,
    tcpPorts: sb.net_listen_tcp_ports.get(@[]),
  )
  result.processSpawn = sb.process_spawn
  result.maxProcesses = sb.max_processes
  result.maxMemoryBytes = sb.max_memory_bytes
  result.maxOpenFiles = sb.max_open_files
  result.maxFileSizeBytes = sb.max_file_size_bytes
  result.maxCpuSeconds = sb.max_cpu_seconds

proc nextInitialFrame(
    reader: var FrameReader,
    pending: var seq[seq[byte]],
    receivedFds: var seq[cint],
    ctruncCount: var int,
    closedWhy: string,
): seq[byte] =
  ## Main thread, before any thread starts: the next frame, from `pending` (what an
  ## earlier read brought beyond the frame it wanted) or from the carrier. The carrier's
  ## end first is carrier loss.
  while pending.len == 0:
    var frames: seq[seq[byte]]
    when defined(posix):
      var p = TPollfd(fd: hs.fd, events: POLLIN)
      discard posix.poll(addr p, 1, -1)
      var newFds: seq[cint]
      let (outcome, why) = readFramesWithFds(hs.fd, reader, frames, newFds, ctruncCount)
      for fd in newFds:
        receivedFds.add(fd)
    elif defined(windows):
      var fd = hs.fd
      var ready: uint8
      discard winPollSockets(0, addr fd, 1, 0, -1, addr ready, nil)
      let (outcome, why) = readFrames(hs.fd, reader, frames)
    for f in frames.mitems:
      pending.add(move f)
    if pending.len == 0 and outcome != roFrames:
      if hs.shared:
        memberCarrierLost(if why.len > 0: why else: closedWhy)
        return @[]
      carrierLost(if why.len > 0: why else: closedWhy)
  result = move pending[0]
  pending.delete(0)

proc checkHello(
    reader: var FrameReader,
    pending: var seq[seq[byte]],
    receivedFds: var seq[cint],
    ctruncCount: var int,
) =
  ## [G1114; docs/HOST-PROGRAM.md §4] Main thread, before the sandbox and before any
  ## thread starts: the first frame must be `hello` naming this build's carrier
  ## protocol. Otherwise the host answers `hello_refused` with both identifiers, says
  ## so on stderr and ends with 3; nothing else has been read or done.
  ## [IMPL-DECISION G1436] Where the process is shared, only this member ends, with the
  ## same answer: the others have their own carriers, whose protocol was compared.
  let f = nextInitialFrame(
    reader, pending, receivedFds, ctruncCount, "the carrier closed before hello"
  )
  if f.len == 0 and hs.shared:
    return
  let ours = carrierProtocol()
  let m = decodeMessage(f)
  var theirs: string
  if m.isOk and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_hello:
    theirs = m.get.arm_lcn_Carrier_hello.protocol
    if theirs == ours:
      return
  elif m.isOk:
    theirs = "(none: " & ($m.get.kind).replace("lcn_Carrier_", "") & ")"
  else:
    theirs = "(none: a frame that does not decode)"
  hs.stopping.store(true) # a Runtime that already left: the answer is best effort
  send(toMessage(LcnCarrierHelloRefused(host: ours, runtime: theirs)))
  when defined(windows):
    if hs.shared:
      readToEnd()
  let why =
    "the Runtime speaks carrier protocol " & theirs & "; this host program speaks " &
    ours & ": build both from one core revision"
  if hs.shared:
    memberCarrierLost(why)
    return
  try:
    stderr.writeLine("logos-module-host: " & why)
  except IOError:
    discard
  exitnow(ExitProtocolRefused)

var processSandboxed: Atomic[bool]
  ## [G1118] A sandbox entry applied in this process: no member is made after it.

proc sandboxedProcess*(): bool =
  ## [G1118] True once a sandbox entry applied the sandbox in this process.
  processSandboxed.load

proc entryApply(
    sb: LcnCarrierSandbox, receivedFds: seq[cint], extra: SandboxExtra
): Result[void, string] =
  ## [G1117-G1119; docs/HOST-PROGRAM.md §9] The checks, which change nothing;
  ## then every descriptor closed but 0 to 2, the member's own (the carrier,
  ## fds 4 to 6, any it received) and the program's kept ones; then the
  ## platform's sandbox with the program's read-only paths.
  if membersMade() > 1:
    return err(
      "the process holds another member: a sandboxed host program runs one " &
        "(the sandbox confines the whole process)"
    )
  var own = @[hs.fd]
  when defined(posix):
    let life = lifeState
    own.add([ListenerFd, LockFd, SystemFd, life.listenerFd, life.lockFd, life.systemFd])
  for fd in receivedFds:
    own.add(fd)
  ?checkEntry(extra, own)
  ?closeOthers(own & extra.keepFds)
  applySandbox(sb.artifact_path, sb.state_dir, policyFromMsg(sb), extra.readOnly)

proc applyInitialSandbox(
    reader: var FrameReader,
    pending: var seq[seq[byte]],
    receivedFds: var seq[cint],
    ctruncCount: var int,
    extra: SandboxExtra,
): Result[void, string] =
  ## [Track B; B-C2] Runs on the single-threaded main thread immediately after
  ## `checkHello`, BEFORE `initBinding()`, `initConsumer()`, `lifeThread`,
  ## and `mapStaged()` (`dlopen`). Reads the initial `lcn.carrier_sandbox`
  ## frame, installs OS sandbox controls, and sends `lcn.carrier_sandbox_ack`.
  ## Any failure fails closed with `exit(70)` before any module code loads.
  ## `pending` keeps the frames read beyond it, for the carrier loop.
  ## [G1117-G1119] `extra`: the host program's read-only paths and kept
  ## descriptors (`entryApply`); a refusal of them is acknowledged as the
  ## platform's is.
  let first = nextInitialFrame(
    reader, pending, receivedFds, ctruncCount, "carrier closed before sandbox policy"
  )
  let m = decodeMessage(first).valueOr:
    carrierLost("initial sandbox frame does not decode")
  if m.kind != LcnCarrierMessageKind.lcn_Carrier_sandbox:
    carrierLost("expected initial sandbox message, got " & $m.kind)
  let sb = m.arm_lcn_Carrier_sandbox
  let applied = entryApply(sb, receivedFds, extra)
  if applied.isErr:
    # [G1111] Reported to the Runtime; the run then ends with 70.
    hs.stopping.store(true)
    send(
      toMessage(
        LcnCarrierSandboxAck(id: sb.id, error: Opt.some(clipUtf8(applied.error, 512)))
      )
    )
    return err(applied.error)
  sandboxActive = true
  processSandboxed.store(true)
  sandboxArtifactPath = sharedCopy(sb.artifact_path)
  if sb.state_dir.isSome:
    sandboxStateDir = sharedCopy(sb.state_dir.get)
  send(toMessage(LcnCarrierSandboxAck(id: sb.id)))
  ok()

# Startup ---------------------------------------------------------------------------------

proc notStarted(why: string) {.noreturn.} =
  try:
    stderr.writeLine("logos-module-host: " & why & "; it is started by a Module Loader")
  except IOError:
    discard
  exitnow(ExitNotStartedByLoader)

when defined(posix):
  proc carrierFd(): cint =
    ## [plan §2.2 step 3] fd 3, a connected local stream socket, moved to a
    ## close-on-exec descriptor above 64.
    var typ, domain, listening: cint
    if sockInfo(CarrierFd, addr typ, addr domain, addr listening) != 0:
      notStarted("fd 3 is not a socket")
    if typ != sock.SockStream or domain != sock.AfUnix or listening != 0:
      notStarted("fd 3 is not a connected local stream socket")
    result = fcntl(CarrierFd, F_DUPFD_CLOEXEC, FirstHighFd)
    if result < 0:
      notStarted("fd 3 cannot be moved")
    discard posix.close(CarrierFd)
    if setNonblock(result) < 0:
      notStarted("the carrier cannot be made non-blocking")

  proc keepPrivate(fd: cint, listening: bool) =
    ## [plan §2.2 steps 4-5] Kept, and not inherited by a module's children. A
    ## number the Runtime left closed is held on /dev/null, so no descriptor the
    ## host opens later takes it and is served as the listener or kept as the
    ## lock [IMPL]. [G1111] An open one must be of its kind, since a host
    ## program's load-time code could have opened anything there: a listening
    ## local stream socket (fds 4 and 6) or a regular file (fd 5, the lock).
    if fcntl(fd, F_GETFD) >= 0:
      if listening:
        var typ, domain, l: cint
        if sockInfo(fd, addr typ, addr domain, addr l) != 0 or typ != sock.SockStream or
            domain != sock.AfUnix or l == 0:
          notStarted(
            "fd " & $fd & " is open and is not a listening local stream socket"
          )
      else:
        var st: Stat
        if fstat(fd, st) != 0 or not S_ISREG(st.st_mode):
          notStarted("fd " & $fd & " is open and is not a regular file")
      discard fcntl(fd, F_SETFD, FD_CLOEXEC)
      return
    let n = posix.open("/dev/null", O_RDONLY or O_CLOEXEC)
    if n < 0:
      notStarted("fd " & $fd & " cannot be held")
    if n != fd:
      let d = dup2(n, fd)
      discard posix.close(n)
      if d < 0:
        notStarted("fd " & $fd & " cannot be held")
      discard fcntl(fd, F_SETFD, FD_CLOEXEC)

elif defined(windows):
  proc parseU64Flag(args: openArray[string], prefix: string): Opt[uint64] =
    for a in args:
      if a.startsWith(prefix):
        let tail = a[prefix.len .. ^1]
        if tail.len == 0:
          return Opt.none(uint64)
        try:
          return Opt.some(parseBiggestUInt(tail))
        except ValueError:
          return Opt.none(uint64)
    Opt.none(uint64)

  proc parentWatcherMain(h: uint64) {.thread.} =
    discard winWaitProcess(uint(h), 0xFFFFFFFF'u32, nil)
    exitnow(ExitCarrierLost)

from std/cmdline import commandLineParams
from logos_sdk_common/base/parentwatch import bindToParent, parentArg

proc hostStart*(args: openArray[string]): MemberFds =
  ## [G1111; docs/HOST-PROGRAM.md §3] The process duties, in order: core dumps
  ## (G795), SIGPIPE, the parent (G264), fds 4 to 6, then the carrier. Never
  ## returns on a failure: the process ends with 2 (not started by a Loader)
  ## or 70.
  guardCoreDumps("logos-module-host", args) # [G795] before any module
  result = MemberFds(carrier: -1, listener: -1, lock: -1, system: -1)
  result.sandbox = SandboxFlag in args
  result.group = GroupFlag in args
  if result.group and result.sandbox:
    notStarted("--group and --sandbox cannot be combined")
  when defined(posix):
    discard signal(SIGPIPE, SIG_IGN)
    # [G264, amended 2026-11-21] The parent watch first, then the parent the
    # Runtime named compared with this process's: a Runtime that ended before
    # the watch was set is noticed here.
    let parent = parentArg(args).valueOr:
      notStarted("no --parent=<pid> argument")
    let bound = bindToParent(parent)
    if bound.isErr:
      carrierLost(bound.error)
    keepPrivate(ListenerFd, listening = true)
    keepPrivate(LockFd, listening = false)
    keepPrivate(SystemFd, listening = true)
    result.carrier = carrierFd()
    if result.group:
      # [AMEND LOADER §6.1] Group hosts receive per-member carriers and listeners
      # over fd 3 via SCM_RIGHTS; fd 5 holds the single group restart lock.
      result.listener = -1
      result.lock = LockFd
      result.system = -1
    else:
      result.listener = ListenerFd
      result.lock = LockFd
      result.system = SystemFd
  elif defined(windows):
    if not unixStreamSupported():
      notStarted("hosted placement is not supported on this Windows build")
    if not result.sandbox:
      # [B-C7] AppContainer tokens do not hold SeBackupPrivilege/SeRestorePrivilege.
      disableBackupPrivileges().isOkOr:
        notStarted(error)
    ignoreConsoleSignals().isOkOr:
      notStarted(error)
    let parent = parentArg(args).valueOr:
      notStarted("no --parent=<pid> argument")
    let parentH = parseU64Flag(args, "--parent-handle=").valueOr:
      notStarted("no --parent-handle=<handle> argument")
    if parentH == 0'u64:
      notStarted("invalid --parent-handle")
    clearInherit(parentH)
    let carrierU = parseU64Flag(args, "--carrier=").valueOr:
      notStarted("no --carrier=<handle> argument")
    if carrierU > uint64(high(cint)):
      notStarted("invalid --carrier handle")
    let fd = cint(carrierU)
    clearInherit(carrierU)
    var typ, domain, listening: cint
    if sockInfo(fd, addr typ, addr domain, addr listening) != 0:
      notStarted("carrier is not a socket")
    if typ != sock.SockStream or domain != sock.AfUnix or listening != 0:
      notStarted("carrier is not a connected local stream socket")
    if setNonblock(fd) < 0:
      notStarted("the carrier cannot be made non-blocking")
    let lOpt = parseU64Flag(args, "--listener=")
    let kOpt = parseU64Flag(args, "--lock=")
    let sOpt = parseU64Flag(args, "--system=")
    if result.group:
      if lOpt.isSome or sOpt.isSome:
        notStarted("--group cannot be combined with --listener or --system")
    else:
      if lOpt.isSome and lOpt.get <= uint64(high(cint)):
        result.listener = cint(lOpt.get)
        clearInherit(lOpt.get)
        discard setFlags(result.listener)
      if sOpt.isSome and sOpt.get <= uint64(high(cint)):
        result.system = cint(sOpt.get)
        clearInherit(sOpt.get)
        discard setFlags(result.system)
    if kOpt.isSome and kOpt.get != 0'u64:
      result.lockHandle = kOpt.get
      clearInherit(result.lockHandle)
    # Verify parent handle identity & liveness before proceeding (TRN-0360..0365, G264)
    let handlePid = winGetProcessId(Handle(parentH))
    if handlePid == 0 or handlePid != DWORD(parent):
      carrierLost("the parent " & $parent & " is gone or does not match parent handle")
    if not wouldBlock(winWaitProcess(uint(parentH), 0'u32, nil)):
      carrierLost("the parent " & $parent & " is gone")
    var sidBuf: array[256, char]
    let sidLen = winSelfSidRaw(addr sidBuf[0], cint(sidBuf.len))
    if sidLen <= 0:
      carrierLost("cannot read current user SID")
    result.carrier = fd
    result.parentHandle = parentH
    result.selfSid = $cast[cstring](addr sidBuf[0])

when defined(posix) or defined(windows):
  proc checkCarrier*(fd: cint): Result[void, string] =
    ## [G1111, G1313] A carrier a host program names (`lcn_member_new`): a
    ## connected local stream socket, made non-blocking and non-inheritable.
    var typ, domain, listening: cint
    if sockInfo(fd, addr typ, addr domain, addr listening) != 0:
      return err("the carrier is not a socket")
    if typ != sock.SockStream or domain != sock.AfUnix or listening != 0:
      return err("the carrier is not a connected local stream socket")
    when defined(posix):
      if setNonblock(fd) < 0 or fcntl(fd, F_SETFD, FD_CLOEXEC) < 0:
        return err("the carrier cannot be made non-blocking and close-on-exec")
    elif defined(windows):
      if setNonblock(fd) < 0:
        return err("the carrier cannot be made non-blocking")
      clearInherit(uint64(fd))
    ok()

proc memberNew*(fds: MemberFds, hooks: MemberHooks): Member =
  ## [G1111; docs/HOST-PROGRAM.md §5] A member on the carrier `fds` names, with
  ## its hooks; current on no thread yet.
  result =
    newMember(fds.carrier, parentHandle = fds.parentHandle, selfSid = fds.selfSid)
  result.shared.shared = (hooks.flags and MemberShared) != 0
  let life = createShared(LifeState)
  life.listenerFd = fds.listener
  life.systemFd = fds.system
  life.lockFd = fds.lock
  life.lockHandle = fds.lockHandle
  life.hooks = hooks
  life.sandboxWanted = fds.sandbox
  life.wakeRead = -1
  life.wakeWrite = -1
  initLock(life.chanLock)
  initCond(life.chanCond)
  for i in 0 ..< MaxQueuedChannels:
    life.chanBuf[i].fd = -1
  result.parts[mpLife] = life

proc takeCarry(
    reader: var FrameReader,
    pending: var seq[seq[byte]],
    fds: var seq[cint],
    ctrunc: var int,
) =
  ## The carrier's read-ahead an earlier entry kept (`keepCarry`), in a new
  ## reader on this thread: the frames it completes, and its partial frame.
  let life = lifeState
  reader = newCarrierReader()
  pending.setLen(0)
  fds.setLen(0)
  if life.carryLen > 0:
    let got = reader.feed(toOpenArray(life.carry, 0, life.carryLen - 1))
    freeWiped(life.carry, life.carryLen)
    life.carry = nil
    life.carryLen = 0
    pending = got.valueOr:
      carrierLost("the carrier's read-ahead does not frame")
  for i in 0 ..< life.carryFdsLen:
    fds.add(life.carryFds[i])
  if life.carryFds != nil:
    deallocShared(life.carryFds)
  life.carryFds = nil
  life.carryFdsLen = 0
  ctrunc = life.ctrunc

proc keepCarry(
    reader: FrameReader, pending: seq[seq[byte]], fds: seq[cint], ctrunc: int
) =
  ## [G1111] What `memberSandbox` read beyond the `sandbox` message, kept as
  ## plain shared bytes, so `memberRun` on another thread reads it first.
  let life = lifeState
  var bytes: seq[byte]
  for f in pending:
    bytes.add(prefixOf(f.len))
    bytes.add(f)
  bytes.add(reader.unread)
  if bytes.len > 0:
    life.carry = cast[ptr UncheckedArray[byte]](allocShared(bytes.len))
    copyMem(life.carry, addr bytes[0], bytes.len)
    life.carryLen = bytes.len
    zeroMem(addr bytes[0], bytes.len)
  if fds.len > 0:
    life.carryFds = cast[ptr UncheckedArray[cint]](allocShared(fds.len * sizeof(cint)))
    for i, fd in fds:
      life.carryFds[i] = fd
    life.carryFdsLen = fds.len
  life.ctrunc = ctrunc

proc memberSandbox*(m: Member, extra = SandboxExtra()): Result[void, string] =
  ## [G1111, G1117-G1119; docs/HOST-PROGRAM.md §9] For a program started with
  ## `--sandbox`, on its main thread while the process has one thread: reads
  ## `hello` (§4), then the `sandbox` message; checks `extra`, closes every
  ## other descriptor, applies the policy with `extra`'s read-only paths and
  ## acknowledges. An error was reported to the Runtime, and `memberRun` then
  ## ends the process with 70.
  memberScope(m)
  let life = lifeState
  if not life.sandboxWanted:
    return err("the host program was not started with --sandbox")
  if life.sandboxStep != sbNotAsked:
    return err("the sandbox entry was called before")
  var reader: FrameReader
  var pending: seq[seq[byte]]
  var fds: seq[cint]
  var ctrunc = 0
  takeCarry(reader, pending, fds, ctrunc)
  if not life.helloChecked:
    checkHello(reader, pending, fds, ctrunc)
    life.helloChecked = true
    if hs.carrierLost.load:
      return err("the carrier ended during handshake")
  let applied = applyInitialSandbox(reader, pending, fds, ctrunc, extra)
  keepCarry(reader, pending, fds, ctrunc)
  if applied.isErr:
    life.sandboxStep = sbRefused
    return err(applied.error)
  life.sandboxStep = sbApplied
  ok()

when defined(windows):
  var parentWatchStarted: Atomic[bool] ## the process's watch, started once

proc closeMemberFds(life: ptr LifeState) =
  ## [G1112] The return mode: the member's descriptors, its carrier last
  ## under the write lock. A listener the endpoint was handed is its
  ## transport loop's, closed when it stopped serving. The restart lock (fd 5)
  ## stays open until the process ends: it is held as long as the host or
  ## anything it forked lives (G275).
  when defined(posix):
    for fd in [life.listenerFd, life.systemFd, life.wakeRead, life.wakeWrite]:
      if fd >= 0:
        discard posix.close(fd)
    life.listenerFd = -1
    life.systemFd = -1
    life.wakeRead = -1
    life.wakeWrite = -1
  elif defined(windows):
    if life.listenerFd >= 0:
      discard fdClose(life.listenerFd)
      life.listenerFd = -1
    if life.systemFd >= 0:
      discard fdClose(life.systemFd)
      life.systemFd = -1
    if life.wakeEv != 0'u:
      hs.sharedWakeEv.store(0'u)
      discard winCloseHandle(life.wakeEv)
      life.wakeEv = 0'u
  hs.writer.closeWriter()
  hs.fd = -1

when defined(lcnTestHooks):
  from std/os import getEnv
  import logos_sdk_common/base/testhooks
  testHooksMarker("host_main")

  proc noMemberMain(x: int) {.thread.} =
    ## [G1110] A test seam's thread with no member: its first read of the
    ## member ends the process with 70 and the diagnostic.
    discard currentMember()

  var noMemberThread: Thread[int]

proc memberRun*(m: Member): cint =
  ## [G1111, G1112; docs/HOST-PROGRAM.md §5] The member's life, on the calling
  ## thread, which reads the carrier and never runs module code. In the
  ## default mode the release ends the process (0, or 97 in an armed audit
  ## build). With `MemberReturn` it returns that status once the member's
  ## threads have ended and its descriptors are closed.
  let prev = swapMember(m)
  let life = lifeState
  if life.running:
    carrierLost("the member was run twice")
  life.running = true
  if life.sandboxWanted and life.sandboxStep != sbApplied:
    # [G1111] Under `--sandbox` no member runs unsandboxed.
    carrierLost(
      if life.sandboxStep == sbRefused:
        "the sandbox could not be applied"
      else:
        "started with --sandbox, and the sandbox entry was never called"
    )
  var reader: FrameReader
  var pending: seq[seq[byte]]
  var fds: seq[cint]
  var ctrunc = 0
  takeCarry(reader, pending, fds, ctrunc)
  if not life.helloChecked:
    checkHello(reader, pending, fds, ctrunc)
    life.helloChecked = true
    if hs.carrierLost.load:
      closeMemberFds(life)
      discard swapMember(prev)
      return ExitCarrierLost
  when defined(lcnTestHooks):
    # [G1110] `LCN_TEST_NO_MEMBER_THREAD=1`: host code on a thread with no
    # member (`test_module_host` H-27).
    if getEnv("LCN_TEST_NO_MEMBER_THREAD") == "1":
      try:
        createThread(noMemberThread, noMemberMain, 0)
      except ResourceExhaustedError:
        discard
  when defined(windows):
    if hs.parentHandle != 0'u64 and not parentWatchStarted.exchange(true):
      try:
        createThread(parentWatchThread, parentWatcherMain, hs.parentHandle)
      except Exception:
        carrierLost("the parent watcher thread cannot start")
  initBinding()
  initConsumer()
  initEndpoint()
  if life.sandboxWanted:
    setConsumerSandboxBrokered(true)
  let returning = (life.hooks.flags and (MemberReturn or MemberShared)) != 0
  when defined(posix):
    if returning:
      var p: array[2, cint]
      if posix.pipe(p) != 0:
        carrierLost("the member's wake pipe cannot be made")
      for fd in p:
        discard fcntl(fd, F_SETFD, FD_CLOEXEC)
      life.wakeRead = p[0]
      life.wakeWrite = p[1]
      hs.sharedWakeWrite = p[1]
  elif defined(windows):
    if returning:
      let ev = winCreateEvent()
      if ev == 0'u:
        carrierLost("the member's wake event cannot be made")
      life.wakeEv = ev
      hs.sharedWakeEv.store(ev)
  else:
    if returning:
      carrierLost("the return mode is for POSIX and Windows")
  lifeCh = createShared(Channel[seq[byte]])
  lifeCh[].open()
  if not life.hooks.onChannel.isNil:
    try:
      withLock life.chanLock:
        life.chanThreadStarted = true
      createThread(life.chanThread, channelDeliveryMain, m)
    except Exception:
      withLock life.chanLock:
        life.chanThreadStarted = false
      carrierLost("the channel delivery thread cannot start")
  try:
    createThread(lifeThread, lifecycleMain, m)
  except Exception:
    carrierLost("the lifecycle thread cannot start")
  carrierLoop(reader, pending, fds, ctrunc)
  # [G1112] The return mode: the member ends, a lifecycle thread with no
  # release returns, and every thread the kit started for it is joined.
  endMember(m)
  try:
    lifeCh[].send(@[])
  except Exception:
    discard
  joinThread(lifeThread)
  # An `_MODULE_init` that failed without a context never reached
  # `destroyOnMain`: its callouts and channel delivery close here, before the
  # threads stop.
  closeChannels()
  closeAllCallouts()
  stopServing()
  stopEndpointPools()
  stopConsumer()
  stopBinding()
  closeMemberFds(life)
  result =
    if hs.carrierLost.load:
      ExitCarrierLost
    else:
      gracefulStatus()
  discard swapMember(prev)

proc memberFree*(m: Member) =
  ## [G1110, G1111] After `memberRun` returned. The member's state stays for
  ## the life of the process (a module thread left after `_MODULE_destroy`
  ## must read no freed memory); what it frees is the read-ahead, if any.
  if m == nil:
    return
  memberScope(m)
  closeChannels()
  let life = lifeState
  if life.carry != nil:
    freeWiped(life.carry, life.carryLen)
    life.carry = nil
    life.carryLen = 0

when defined(posix) or defined(windows):
  type
    GroupReapNode = object
      thr: ptr Thread[ptr GroupMemberArg]
      next: ptr GroupReapNode

    GroupRunState = object
      ctlWriter: CarrierWriter
      groupHooks: GroupHooks
      lock: Lock
      doneCond: Cond
      activeCount: int
      shuttingDown: bool
      anyWipeAudit: bool
      reapHead: ptr GroupReapNode

    GroupMemberArg = object
      gs: ptr GroupRunState
      member: Member
      memberSeq: uint64
      hostData: pointer
      thr: ptr Thread[ptr GroupMemberArg]

  proc reapExitedMembers(gs: ptr GroupRunState) =
    ## [C3-R4] Incrementally joins and frees exited member threads so long-lived
    ## shared group hosts do not accumulate unjoined OS thread stacks.
    var head: ptr GroupReapNode = nil
    withLock gs.lock:
      head = gs.reapHead
      gs.reapHead = nil
    var cur = head
    while cur != nil:
      let next = cur.next
      if cur.thr != nil:
        joinThread(cur.thr[])
        freeShared(cur.thr)
      freeShared(cur)
      cur = next

  proc groupMemberMain(arg: ptr GroupMemberArg) {.thread.} =
    ## [AMEND LOADER §6.1; C3-C6, C3-R4] Dedicated thread for one member inside a
    ## `--group` Module Host process.
    let gs = arg.gs
    let m = arg.member
    let seqNo = arg.memberSeq
    let hData = arg.hostData
    let thr = arg.thr
    freeShared(arg)
    let rc = memberRun(m)
    memberFree(m)
    if not gs.groupHooks.onMemberRemove.isNil:
      gs.groupHooks.onMemberRemove(gs.groupHooks.groupData, seqNo, hData, rc)
    discard gs.ctlWriter.send(
      toMessage(
        LcnCarrierGroupMemberEnded(
          member_seq: seqNo, status: int32(rc), carrier_lost: rc == ExitCarrierLost
        )
      )
    )
    let node = createShared(GroupReapNode)
    node.thr = thr
    withLock gs.lock:
      if rc == ExitWipeAudit:
        gs.anyWipeAudit = true
      node.next = gs.reapHead
      gs.reapHead = node
      dec gs.activeCount
      if gs.activeCount == 0:
        signal(gs.doneCond)
    releasePerThread()

  proc groupNextFrame(
      fd: cint,
      reader: var FrameReader,
      pending: var seq[seq[byte]],
      receivedFds: var seq[cint],
      ctruncCount: var int,
  ): Opt[seq[byte]] =
    while pending.len == 0:
      var frames: seq[seq[byte]]
      when defined(posix):
        var p = TPollfd(fd: fd, events: POLLIN)
        discard posix.poll(addr p, 1, -1)
        var newFds: seq[cint]
        let (outcome, _) = readFramesWithFds(fd, reader, frames, newFds, ctruncCount)
        for x in newFds:
          receivedFds.add(x)
      elif defined(windows):
        var sfd = fd
        var ready: uint8
        discard winPollSockets(0, addr sfd, 1, 0, -1, addr ready, nil)
        let (outcome, _) = readFrames(fd, reader, frames)
      for f in frames.mitems:
        pending.add(move f)
      if pending.len == 0 and outcome != roFrames:
        return Opt.none(seq[byte])
    let res = move pending[0]
    pending.delete(0)
    Opt.some(res)

  proc groupRun*(
      fds: MemberFds, baseHooks: MemberHooks, groupHooks = GroupHooks()
  ): Result[cint, string] =
    ## [AMEND LOADER §6.1; C3-C6; G1311-G1313] Host-group process loop on `fds.carrier`.
    if not fds.group:
      return err("groupRun requires a host started with --group")
    if fds.sandbox:
      return err("host groups cannot use --sandbox")
    ?checkCarrier(fds.carrier)
    when defined(windows):
      if fds.parentHandle != 0'u64 and not parentWatchStarted.exchange(true):
        try:
          createThread(parentWatchThread, parentWatcherMain, fds.parentHandle)
        except Exception:
          carrierLost("the parent watcher thread cannot start")
    let gs = createShared(GroupRunState)
    gs.ctlWriter.initWriter(fds.carrier)
    gs.groupHooks = groupHooks
    initLock(gs.lock)
    initCond(gs.doneCond)
    var reader = newCarrierReader()
    var pending: seq[seq[byte]]
    var receivedFds: seq[cint]
    var ctrunc = 0
    # 1. Verify group_hello protocol match (G1114).
    let helloBytes = groupNextFrame(fds.carrier, reader, pending, receivedFds, ctrunc)
    if helloBytes.isNone:
      carrierLost("the group control channel closed before group_hello")
    let ours = carrierProtocol()
    let hm = decodeMessage(helloBytes.get)
    var theirs = ""
    var matched = false
    if hm.isOk and hm.get.kind == LcnCarrierMessageKind.lcn_Carrier_group_hello:
      theirs = hm.get.arm_lcn_Carrier_group_hello.protocol
      matched = theirs == ours
    elif hm.isOk:
      theirs = "(none: " & ($hm.get.kind).replace("lcn_Carrier_", "") & ")"
    else:
      theirs = "(none: a frame that does not decode)"
    if not matched:
      discard gs.ctlWriter.send(
        toMessage(LcnCarrierGroupHelloRefused(host: ours, runtime: theirs))
      )
      gs.ctlWriter.closeWriter()
      deinitCond(gs.doneCond)
      deinitLock(gs.lock)
      freeShared(gs)
      return ok(ExitProtocolRefused)
    # 2. Dispatch group_add_member until group_shutdown.
    var orderly = false
    while true:
      reapExitedMembers(gs)
      let fOpt = groupNextFrame(fds.carrier, reader, pending, receivedFds, ctrunc)
      reapExitedMembers(gs)
      if fOpt.isNone:
        break
      let msg = decodeMessage(fOpt.get).valueOr:
        carrierLost("group control frame does not decode")
      case msg.kind
      of LcnCarrierMessageKind.lcn_Carrier_group_add_member:
        let add = msg.arm_lcn_Carrier_group_add_member
        var memberCarrier: cint = -1
        var memberListener: cint = -1
        when defined(posix):
          if add.win_carrier_proto.isSome or add.win_listener_proto.isSome:
            for x in receivedFds:
              discard fdClose(x)
            carrierLost("group_add_member carried Windows proto_info on POSIX")
          let needFds = if add.with_listener: 2 else: 1
          if ctrunc > 0 or receivedFds.len < needFds:
            for x in receivedFds:
              discard fdClose(x)
            carrierLost("group_add_member missing or truncated SCM_RIGHTS descriptors")
          memberCarrier = receivedFds[0]
          receivedFds.delete(0)
          if add.with_listener:
            memberListener = receivedFds[0]
            receivedFds.delete(0)
            discard fcntl(memberListener, F_SETFD, FD_CLOEXEC)
          if checkCarrier(memberCarrier).isErr:
            discard fdClose(memberCarrier)
            if memberListener >= 0:
              discard fdClose(memberListener)
            carrierLost("group_add_member received invalid member carrier fd")
        elif defined(windows):
          # [G1311; P6-C4] `WSADuplicateSocketW` installs a handle in this
          # GroupHost immediately; ALWAYS adopt `win_carrier_proto` (and
          # `win_listener_proto`) upfront so any subsequent `gaError` refusal
          # closes both handles cleanly without leaking sockets.
          if add.win_carrier_proto.isNone or
              add.win_listener_proto.isSome != add.with_listener:
            carrierLost("group_add_member missing or mismatched win_*_proto")
          memberCarrier = adoptDuplicatedCarrier(add.win_carrier_proto.get).valueOr:
            carrierLost("group_add_member invalid win_carrier_proto: " & error)
          if add.with_listener:
            memberListener = adoptDuplicatedListener(add.win_listener_proto.get).valueOr:
              discard fdClose(memberCarrier)
              carrierLost("group_add_member invalid win_listener_proto: " & error)
        var mHooks = baseHooks
        mHooks.flags = mHooks.flags or MemberReturn or MemberShared
        var refusedMsg = ""
        if not groupHooks.onMemberAdd.isNil:
          var reasonBuf: array[512, char]
          let rc = groupHooks.onMemberAdd(
            groupHooks.groupData,
            add.member_seq,
            cstring(add.module),
            cstring(add.module_instance),
            addr mHooks,
            addr reasonBuf[0],
            csize_t(reasonBuf.len),
          )
          if rc != 0:
            reasonBuf[^1] = '\0'
            refusedMsg = repairUtf8($cast[cstring](addr reasonBuf[0]))
            if refusedMsg.len == 0:
              refusedMsg = "host program refused member"
        if refusedMsg.len > 0:
          # [P6-C4] Close both adopted sockets before answering `gaError` so
          # refused admissions never leak handles while the GroupHost stays alive.
          discard fdClose(memberCarrier)
          if memberListener >= 0:
            discard fdClose(memberListener)
          discard gs.ctlWriter.send(
            toMessage(
              LcnCarrierGroupMemberAck(
                member_seq: add.member_seq, error: Opt.some(clipUtf8(refusedMsg, 512))
              )
            )
          )
          continue
        mHooks.flags = mHooks.flags or MemberReturn or MemberShared
        let mFds = MemberFds(
          carrier: memberCarrier,
          listener: memberListener,
          lock: -1,
          system: -1,
          sandbox: false,
          group: false,
          parentHandle: fds.parentHandle,
          selfSid: fds.selfSid,
        )
        let m = memberNew(mFds, mHooks)
        let thr = createShared(Thread[ptr GroupMemberArg])
        let arg = createShared(GroupMemberArg)
        arg.gs = gs
        arg.member = m
        arg.memberSeq = add.member_seq
        arg.hostData = mHooks.hostData
        arg.thr = thr
        withLock gs.lock:
          inc gs.activeCount
        try:
          createThread(thr[], groupMemberMain, arg)
        except Exception:
          withLock gs.lock:
            dec gs.activeCount
          freeShared(arg)
          freeShared(thr)
          discard fdClose(memberCarrier)
          if memberListener >= 0:
            discard fdClose(memberListener)
          carrierLost("could not start host-group member thread")
        discard gs.ctlWriter.send(
          toMessage(LcnCarrierGroupMemberAck(member_seq: add.member_seq))
        )
      of LcnCarrierMessageKind.lcn_Carrier_group_shutdown:
        orderly = true
        break
      else:
        carrierLost("unexpected group control message: " & $msg.kind)
    if not orderly:
      # [AMEND RUNTIME §4.2.1] Group control channel lost: fatal to whole group host.
      carrierLost("the group control channel closed unexpectedly")
    withLock gs.lock:
      gs.shuttingDown = true
      while gs.activeCount > 0:
        wait(gs.doneCond, gs.lock)
    reapExitedMembers(gs)
    for x in receivedFds:
      discard fdClose(x)
    let auditHit = gs.anyWipeAudit
    gs.ctlWriter.closeWriter()
    deinitCond(gs.doneCond)
    deinitLock(gs.lock)
    freeShared(gs)
    if auditHit:
      return ok(ExitWipeAudit)
    ok(gracefulStatus())

proc runHost*() {.noreturn.} =
  ## The plain host [G1125]: the kit with no hooks, on its main thread.
  let args =
    try:
      commandLineParams()
    except system.OSError: # only in a library build, which has no `runHost`
      notStarted("no command line")
  let fds = hostStart(args)
  when defined(posix) or defined(windows):
    if fds.group:
      let rc = groupRun(fds, MemberHooks(), GroupHooks()).valueOr:
        carrierLost(error)
      exitnow(rc)
  let m = memberNew(fds, MemberHooks())
  if fds.sandbox:
    discard memberSandbox(m) # a failure ends the run with 70
  discard memberRun(m) # the default mode: the release ends the process
  carrierLost("the member returned in the default mode")
