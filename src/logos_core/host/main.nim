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

import std/[atomics, strutils]
when defined(posix):
  import std/posix
elif defined(windows):
  import std/winlean
  import ../transport/io/winhandoff

  proc winGetProcessId(
    hProcess: Handle
  ): DWORD {.stdcall, dynlib: "kernel32", importc: "GetProcessId".}

import results
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/base/[perthread, utf8clip, wipe]
import logos_sdk_common/iface/accept
import ../runtime/[carrierid, realizer]
import ../sandbox
from ../runtime/hostsup import SandboxFlag
when defined(lcnWipeAudit):
  import logos_sdk_common/base/wipeaudit
import ../transport/io/sock
import ./[consumer, endpoint, rcbinding, selected, state, steptrace]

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

  LifeState = object ## [G1110] One member's lifecycle and descriptors.
    lifeCh: ptr Channel[seq[byte]]
    lifeThread: Thread[Member]
    maxPayloadDepth: int ## [plan §2.7] what `init` carried, for the endpoint's checks
    sandboxActive: bool ## [Track B; B-C2] set on main thread before spawning threads
    sandboxArtifactPath: cstring ## shared immutable copy set before spawning threads
    sandboxStateDir: cstring ## shared immutable copy (nil: none)
    listenerFd: cint ## the endpoint's listener (fd 4, or `--listener` on Windows)
    systemFd: cint ## [G492] the system-service listener (fd 6, or `--system`)
    lockHandle: uint64 ## Windows: the restart lock's handle, kept open (G275)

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
  let code = mapStaged(m.artifact_path).valueOr:
    refuse(error, P.Bind)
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
  let (res, ctx) = initModule(b.init, addr input)
  let (outcome, returnedOk) = checkInit(res, ctx)
  if outcome.isErr:
    if returnedOk and ctx != nil:
      # [IMPL; realizer `completeInitChecked`] LOGOS_OK with an invalid
      # status: the instance exists and is destroyed exactly once, its
      # binding's subscription-end reports suppressed first (M5).
      suppressReports()
      b.destroy(ctx)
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
        let system =
          if m.system_endpoint.isSome:
            Opt.some((path: m.system_endpoint.get, listener: useSystem))
          else:
            Opt.none(tuple[path: string, listener: cint])
        serveEndpoint(
          b, ctx, access.state, m.module, m.endpoint.get, m.runtime_id.get,
          m.transport.get, useListener, maxPayloadDepth, system,
        )
    if served.isErr:
      suppressReports() # [M5]
      b.destroy(ctx)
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
  let res =
    life.binding.applyConfiguration(life.context, p, csize_t(m.configuration.len))
  var a = LcnCarrierApplied(id: m.id)
  readStatus(res).isOkOr:
    a.failure = Opt.some(toCarrier(error))
  send(toMessage(a))

proc release(life: var Lifecycle, m: LcnCarrierRelease) =
  ## [SPEC LOADER §9 (LDR-0119)] `_MODULE_destroy` exactly once, then
  ## `released` and a clean exit.
  if life.phase == phActive:
    # [IMPL-DECISION G267] The host itself waits before `_MODULE_destroy`,
    # whatever the Runtime already waited for: the dispatched calls
    # (`stopServing`) and its Runtime Control callbacks (`awaitCallbacks`). A
    # pending `apply` hook ran on this thread before the release was read.
    stopServing()
    awaitCallbacks()
    life.binding.destroy(life.context)
    life.context = nil
    reportLeakedHandles()
    stopConsumerTimer()
    wipeConsumer() # [DECISIONS G276] what the module never released
  else:
    stopConsumerTimer() # a call `_MODULE_init` prepared may have armed it
  life.phase = phReleased
  hs.stopping.store(true)
  send(toMessage(LcnCarrierReleased(id: m.id)))
  exitnow(gracefulStatus())

proc lifecycleLoop() =
  markHostThread()
  var life = Lifecycle()
  type K = LcnCarrierMessageKind
  while true:
    var f: seq[byte]
    try:
      f = lifeCh[].recv()
    except Exception:
      carrierLost("the lifecycle queue failed")
    let m = decodeMessage(f).valueOr:
      carrierLost("a lane-0 frame does not decode")
    case m.kind
    of K.lcn_Carrier_init:
      if life.phase != phWaiting:
        carrierLost("a second init")
      life.initialize(m.arm_lcn_Carrier_init)
    of K.lcn_Carrier_apply:
      # [SPEC LOADER l.532 (LDR-0113)] The Loader refuses an apply for a
      # startup-only realization: one here calls no hook.
      if life.phase != phActive or not life.live:
        carrierLost("an apply with no live instance")
      life.apply(m.arm_lcn_Carrier_apply)
    of K.lcn_Carrier_release:
      if life.phase notin {phActive, phFailed}:
        carrierLost("a release with no realization")
      life.release(m.arm_lcn_Carrier_release)
    else:
      carrierLost("an unexpected lane-0 message")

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

proc route(f: var seq[byte], receivedFds: var seq[cint], ctruncCount: var int) =
  ## Main thread: one frame to whoever handles its kind.
  var m = decodeMessage(f).valueOr:
    # [SPEC INTERFACE l.375] Not the codec's text: its path may hold a value
    # from the frame.
    carrierLost("a frame does not decode")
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
      carrierLost("the lifecycle queue failed")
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
          carrierLost("connect_route_reply missing SCM_RIGHTS fd")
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
    carrierLost("an unexpected message: " & $m.kind)

proc carrierLoop(
    reader: var FrameReader,
    initialFrames: var seq[seq[byte]],
    receivedFds: var seq[cint],
    ctruncCount: var int,
) {.noreturn.} =
  for f in initialFrames.mitems:
    route(f, receivedFds, ctruncCount)
  initialFrames.setLen(0)
  var frames: seq[seq[byte]]
  while true:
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
      route(f, receivedFds, ctruncCount)
    frames.setLen(0)
    case outcome
    of roFrames:
      discard
    of roClosed:
      if hs.stopping.load:
        exitnow(gracefulStatus())
      carrierLost(why)
    of roFailed:
      carrierLost(why)

proc sharedCopy(s: string): cstring =
  let p = cast[cstring](allocShared0(s.len + 1))
  if s.len > 0:
    copyMem(p, unsafeAddr s[0], s.len)
  p

proc policyFromMsg(sb: LcnCarrierSandbox): SandboxPolicy =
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
  let f = nextInitialFrame(
    reader, pending, receivedFds, ctruncCount, "the carrier closed before hello"
  )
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
  try:
    stderr.writeLine(
      "logos-module-host: the Runtime speaks carrier protocol " & theirs &
        "; this host program speaks " & ours & ": build both from one core revision"
    )
  except IOError:
    discard
  exitnow(ExitProtocolRefused)

proc applyInitialSandbox(
    reader: var FrameReader,
    pending: var seq[seq[byte]],
    receivedFds: var seq[cint],
    ctruncCount: var int,
) =
  ## [Track B; B-C2] Runs on the single-threaded main thread immediately after
  ## `checkHello`, BEFORE `initBinding()`, `initConsumer()`, `lifeThread`,
  ## and `mapStaged()` (`dlopen`). Reads the initial `lcn.carrier_sandbox`
  ## frame, installs OS sandbox controls, and sends `lcn.carrier_sandbox_ack`.
  ## Any failure fails closed with `exit(70)` before any module code loads.
  ## `pending` keeps the frames read beyond it, for the carrier loop.
  let first = nextInitialFrame(
    reader, pending, receivedFds, ctruncCount, "carrier closed before sandbox policy"
  )
  let m = decodeMessage(first).valueOr:
    carrierLost("initial sandbox frame does not decode")
  if m.kind != LcnCarrierMessageKind.lcn_Carrier_sandbox:
    carrierLost("expected initial sandbox message, got " & $m.kind)
  let sb = m.arm_lcn_Carrier_sandbox
  let pol = policyFromMsg(sb)
  let applied = applySandbox(sb.artifact_path, sb.state_dir, pol)
  if applied.isErr:
    hs.stopping.store(true)
    send(
      toMessage(
        LcnCarrierSandboxAck(id: sb.id, error: Opt.some(clipUtf8(applied.error, 512)))
      )
    )
    exitnow(ExitCarrierLost)
  sandboxActive = true
  sandboxArtifactPath = sharedCopy(sb.artifact_path)
  if sb.state_dir.isSome:
    sandboxStateDir = sharedCopy(sb.state_dir.get)
  send(toMessage(LcnCarrierSandboxAck(id: sb.id)))

# Startup ---------------------------------------------------------------------------------

proc startMember(m: Member, listenerFd, systemFd: cint) =
  ## [G1110] The main thread's member, made current, with its lifecycle part.
  enterMember(m)
  let life = createShared(LifeState)
  life.listenerFd = listenerFd
  life.systemFd = systemFd
  m.parts[mpLife] = life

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

  proc keepPrivate(fd: cint) =
    ## [plan §2.2 steps 4-5] Kept, and not inherited by a module's children. A
    ## number the Runtime left closed is held on /dev/null, so no descriptor the
    ## host opens later takes it and is served as the listener or kept as the
    ## lock [IMPL].
    if fcntl(fd, F_GETFD) >= 0:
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

proc runHost*() {.noreturn.} =
  ## The whole program.
  let args = commandLineParams()
  let sandboxFlag = SandboxFlag in args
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
    keepPrivate(ListenerFd)
    keepPrivate(LockFd)
    keepPrivate(SystemFd)
    let fd = carrierFd()
    startMember(newMember(fd), ListenerFd, SystemFd)
  elif defined(windows):
    if not unixStreamSupported():
      notStarted("hosted placement is not supported on this Windows build")
    if not sandboxFlag:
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
    var winListenerFd: cint = -1
    var winSystemFd: cint = -1
    var winLockHandle: uint64 = 0
    let lOpt = parseU64Flag(args, "--listener=")
    if lOpt.isSome and lOpt.get <= uint64(high(cint)):
      winListenerFd = cint(lOpt.get)
      clearInherit(lOpt.get)
      discard setFlags(winListenerFd)
    let kOpt = parseU64Flag(args, "--lock=")
    if kOpt.isSome and kOpt.get != 0'u64:
      winLockHandle = kOpt.get
      clearInherit(winLockHandle)
    let sOpt = parseU64Flag(args, "--system=")
    if sOpt.isSome and sOpt.get <= uint64(high(cint)):
      winSystemFd = cint(sOpt.get)
      clearInherit(sOpt.get)
      discard setFlags(winSystemFd)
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
    let selfSid = $cast[cstring](addr sidBuf[0])
    startMember(
      newMember(fd, parentHandle = parentH, selfSid = selfSid),
      winListenerFd,
      winSystemFd,
    )
    lifeState.lockHandle = winLockHandle
  var reader = newCarrierReader()
  var initialFrames: seq[seq[byte]]
  var receivedFds: seq[cint]
  var ctruncCount = 0
  checkHello(reader, initialFrames, receivedFds, ctruncCount)
  if sandboxFlag:
    # [Track B; B-C2] Single-threaded pre-dlopen OS sandbox lockdown BEFORE
    # starting any threads (`parentWatchThread`, `lifeThread`) or binding/dlopen.
    applyInitialSandbox(reader, initialFrames, receivedFds, ctruncCount)
  when defined(windows):
    try:
      createThread(parentWatchThread, parentWatcherMain, hs.parentHandle)
    except Exception:
      carrierLost("the parent watcher thread cannot start")
  initBinding()
  initConsumer()
  initEndpoint()
  if sandboxFlag:
    setConsumerSandboxBrokered(true)
  lifeCh = createShared(Channel[seq[byte]])
  lifeCh[].open()
  try:
    createThread(lifeThread, lifecycleMain, currentMember())
  except Exception:
    carrierLost("the lifecycle thread cannot start")
  carrierLoop(reader, initialFrames, receivedFds, ctruncCount)
