## The Module Loader's `hosted_dynamic` driver (Tier 4b step 4b-3; DECISIONS
## G264, G268; plan §2.5): what the kit handlers (`provider.nim`) run, on the
## calling thread, where a direct realization would run module code. The
## handler that would call `_MODULE_init` sends lane-0 `init` instead and
## waits on the host's lane-0 mailbox; nothing here runs module code.
##
## - **Start** (`startHosted`): stage the artifact (the verified read-only
##   private copy, LOADER l.212-214), spawn the host through the Runtime's
##   supervision (`hostsup.spawn`), send `hello` (G1114), then `sandbox` for a
##   sandbox placement, then `init`, and wait for `initialized`, `init_failed`,
##   `hello_refused` or the end of the host. On failure the host is ended and
##   reaped before the error returns, and nothing is retained (l.418-421). A
##   write that fails is followed by a read of lane 0 to its end (G1128): a
##   host that refused the protocol and exited before the write is reported as
##   refusing it.
## - **Release** (`releaseHosted`): `release`, then the confirmed end
##   (LDR-0117, LDR-0138; l.587). The host owns the context and destroys it
##   exactly once (LDR-0119).
## - **Apply** (`applyHosted`): `apply` and the hook's status; the host's end
##   while it is outstanding is an indeterminate outcome (L l.496-498).
## - **Ends** (`hostEnded`, `endHosts`): a record whose host ended by itself is
##   `failed` (L l.496-498); the Loader's thread ends and drops every host it
##   still holds when it stops (`closeCore` after a loss, RUNTIME l.3683).

{.push raises: [], gcsafe.}

import std/times
import results
import logos_sdk_common/abi/checks
import logos_sdk_common/iface/outcome
import ../runtime/[carrierid, hostsup, realizer, sidetable]
import ./core

const LastWords = initDuration(seconds = 2)
  ## [IMPL] How long the Loader reads what a member wrote before its carrier failed. The
  ## carrier's end follows at once; the limit is for one that never comes.

type Cancelled* = proc(arg: pointer): bool {.nimcall, gcsafe, raises: [].}
  ## Whether the `realize` that a start belongs to was cancelled. No closure: several
  ## starts run at once, and one that holds the Loader's module would count its
  ## references from several threads.

type HostedOutcome* = object
  outcome*: Result[HostedInit, LoaderError]
  phase*: FailedPhase ## `fpInit`: the failure came from `_MODULE_init`
  cancelled*: bool
    ## [G1436] the `realize` was cancelled before `init` was sent: nothing was created

func failedWith(e: LoaderError, phase = fpNone): HostedOutcome =
  HostedOutcome(outcome: Result[HostedInit, LoaderError].err(e), phase: phase)

func realizationFailed(why: string): LoaderError =
  loaderError(lecRealizationFailed, why)

func cancelledStart(): HostedOutcome =
  ## [LDR-0086; IMPL-DECISION G1436]
  result =
    failedWith(realizationFailed("the realize was cancelled before `_MODULE_init`"))
  result.cancelled = true

proc endHost(h: Host, why: string, grp: GroupHost = nil) =
  ## [SPEC LOADER l.418-421; AMEND LOADER §6.1] Solo: ended and reaped before
  ## the error returns. Group member: leaves the group without killing peer
  ## members; if it was the last member, awaits confirmed group exit.
  if grp != nil:
    let wasLast = h.leaveGroup()
    if wasLast:
      awaitEndGroup(grp)
    dropGroup(grp)
    return
  h.terminate(why)
  discard h.awaitEnd()

func refusal(r: LcnCarrierHelloRefused, ours: string): LoaderError =
  ## [G1114] The host speaks another carrier protocol.
  realizationFailed(
    "the Module Host speaks carrier protocol " & r.host & "; this Runtime speaks " & ours &
      ": build both from one core revision"
  )

proc refusedOr(
    h: Host, why, fallback, ours: string, grp: GroupHost = nil, cancelled = false
): HostedOutcome =
  ## [G1128] A write to the host failed: the host is ended and reaped, then lane 0 is
  ## read to its end, since what the host wrote last is read before its end is final
  ## (`hostsup.confirm`, R3). A `hello_refused` there is the reason; else `fallback`.
  ## [IMPL-DECISION G1436] A member of a shared host leaves its group after that, since
  ## leaving ends lane 0. Its process goes on, so the read has a limit (`LastWords`).
  ## [IMPL-DECISION G1437] `cancelled`: before `init`, a write that failed because the
  ## Runtime ended the host of a cancelled start is that cancellation.
  result =
    if cancelled:
      cancelledStart()
    else:
      failedWith(realizationFailed(fallback))
  if grp == nil:
    h.endHost(why)
  while true:
    let m = (if grp == nil: h.awaitLane0() else: h.awaitLane0(LastWords)).valueOr:
      break
    if m.kind == LcnCarrierMessageKind.lcn_Carrier_hello_refused:
      result = failedWith(refusal(m.arm_lcn_Carrier_hello_refused, ours))
      break
  if grp != nil:
    h.endHost(why, grp)

func codeOf(c: LcnCarrierInitFailedCodeChoice): LoaderErrorCode =
  type K = LcnCarrierInitFailedCodeChoiceKind
  case c.kind
  of K.Abi_invalid: lecAbiInvalid
  of K.Artifact_unavailable: lecArtifactUnavailable
  of K.Realization_failed: lecRealizationFailed

proc startHosted*(
    host: pointer,
    call: HostedCall,
    maxPayloadDepth: int,
    groupProgramIdx = -1,
    groupLockName = "",
    cancelled: Cancelled = nil,
    cancelledArg: pointer = nil,
): HostedOutcome =
  ## [plan §2.5 steps 3-9; AMEND LOADER §6.1] Steps 3, 6 and 7 here; the state
  ## directory (step 4) was established by the Loader's thread.
  let h = cast[Host](host)
  if h == nil:
    return failedWith(realizationFailed("no Module Host handoff came for the instance"))
  let spec = call.spec
  if (spec.placement == "sandbox") != h.isSandboxed():
    # [Fable's Track B review, finding 3; SPEC LOADER l.428, l.665-666] Fail
    # rather than start a `sandbox` placement in an ordinary process, or the
    # reverse, whatever the Runtime decided earlier. Before anything is staged
    # or spawned.
    return failedWith(
      realizationFailed(
        if h.isSandboxed():
          "an OS sandbox policy came for a " & spec.placement & " placement"
        else:
          "the sandbox placement came with no OS sandbox policy"
      )
    )
  if spec.hostGroup.isSome and h.isSandboxed():
    return failedWith(realizationFailed("host groups cannot use sandbox placement"))
  let path = stageArtifact(spec.artifact, spec.dir, spec.name).valueOr:
    return failedWith(error)
  template wasCancelled(): bool =
    cancelled != nil and cancelled(cancelledArg)

  when defined(lcnTestHooks):
    joinGateForTests(spec.moduleInstance)
  if wasCancelled():
    # [LDR-0086; IMPL-DECISION G1437] No host is started or joined for it.
    return cancelledStart()

  var grp: GroupHost = nil
  var actualLock = ""
  if spec.hostGroup.isSome:
    grp = h.supervisor.joinOrSpawnGroup(
      spec.hostGroup.get, groupProgramIdx, spec.workDir, groupLockName, h, spec.module,
      spec.moduleInstance, actualLock,
    ).valueOr:
      # [LDR-0086; IMPL-DECISION G1436] The Runtime tells a host that has not started of
      # its end once the time after the stop is over: that is no failure.
      if wasCancelled():
        return cancelledStart()
      return failedWith(realizationFailed(error))
  else:
    if h.isSandboxed():
      h.setSandboxPaths(path, spec.stateDir.get(""))
    h.spawn().isOkOr:
      if wasCancelled():
        return cancelledStart()
      # [SPEC LOADER l.622] Module Host creation failed.
      return failedWith(realizationFailed("the Module Host was not created: " & error))
  type K = LcnCarrierMessageKind
  # [G1114] The exact protocol first; no answer is awaited: a refusal comes in
  # place of the next lane-0 answer.
  var ours = carrierProtocol()
  when defined(lcnTestHooks):
    let forced = helloProtocolForTests()
    if forced.len > 0:
      ours = forced
    helloGateForTests(spec.moduleInstance)
  h.sendMsg(toMessage(LcnCarrierHello(protocol: ours))).isOkOr:
    return h.refusedOr(
      "the hello message was not sent",
      "the Module Host ended before it was initialized",
      ours,
      grp,
      wasCancelled(),
    )
  if h.isSandboxed():
    # [Track B; B-C2] Send OS sandbox policy BEFORE `init`, while the host is
    # still single-threaded and has not loaded any module code via dlopen().
    let sbMsg = h.sandboxMessage(path, spec.stateDir).valueOr:
      h.endHost("the sandbox policy could not be encoded")
      return failedWith(realizationFailed("the OS sandbox policy failed: " & error))
    h.sendMsg(toMessage(sbMsg)).isOkOr:
      return h.refusedOr(
        "the sandbox message was not sent",
        "the Module Host ended before sandbox lockdown",
        ours,
        cancelled = wasCancelled(),
      )
    let ack = h.awaitLane0().valueOr:
      discard h.awaitEnd()
      if wasCancelled():
        return cancelledStart()
      return
        failedWith(realizationFailed("the Module Host ended before sandbox lockdown"))
    case ack.kind
    of K.lcn_Carrier_sandbox_ack:
      let a = ack.arm_lcn_Carrier_sandbox_ack
      if a.error.isSome:
        h.endHost("OS sandbox lockdown failed")
        return
          failedWith(realizationFailed("OS sandbox lockdown failed: " & a.error.get))
    of K.lcn_Carrier_hello_refused:
      h.endHost("it refused the carrier protocol")
      return failedWith(refusal(ack.arm_lcn_Carrier_hello_refused, ours))
    of K.lcn_Carrier_fatal:
      h.endHost("OS sandbox lockdown failed")
      return failedWith(
        realizationFailed(
          "the Module Host failed: " & ack.arm_lcn_Carrier_fatal.message
        )
      )
    else:
      h.endHost("an unexpected lane-0 message during sandbox lockdown")
      return failedWith(
        realizationFailed("the Module Host answered sandbox with " & $ack.kind)
      )
  var init = LcnCarrierInit(
    id: h.nextRequest(),
    module: spec.module,
    artifact_path: path,
    artifact_hash: @(spec.artifact.hash),
    hash_suite: spec.artifact.hashSuite,
    state_dir: spec.stateDir,
    live: call.live,
    max_payload_depth: uint64(maxPayloadDepth),
  )
  let words = h.transportInit()
  if words.len > 0:
    # [plan §2.8; part 4b-3.3] The Transport limits of the host's own loop,
    # which connects its consumer's handles and serves a provider's endpoint.
    init.transport = Opt.some(words)
  let ep = h.endpointInit()
  if ep.isSome:
    # [SPEC LOADER §5.3; RUN-0200] The Runtime-created listener is the host's
    # fd 4; `init` names its address and the Transport limits it serves with.
    init.endpoint = Opt.some(ep.get.path)
    init.transport = Opt.some(ep.get.transport)
    init.runtime_id = Opt.some(ep.get.runtimeId)
  if h.systemInit():
    # [G490] The marked Package Manager: its host accepts the reserved name.
    init.system = Opt.some(true)
  let sysEp = h.systemEndpointInit()
  if sysEp.isSome:
    # [G492; TRN-0330] Its system-service listener is the host's fd 6.
    init.system_endpoint = sysEp
  when defined(lcnTestHooks):
    # [DECISIONS I92] A test armed the audit hosts (`setWipeAuditForTests`).
    let audit = wipeAuditInit()
    if audit.len > 0:
      init.wipe_audit = Opt.some(audit)
  if call.configuration != nil:
    var b = newSeq[byte](call.configurationLen)
    for i in 0 ..< b.len:
      b[i] = call.configuration[i]
    init.configuration = Opt.some(b)
  if grp != nil and actualLock != groupLockName:
    # [AMEND RUNTIME §9.3; IMPL-DECISION G1525] The host is another one than the store
    # names for this member: another start made it, or the one that was there ended.
    # Nothing of the member may run in it before the store has its lock's name.
    when defined(lcnTestHooks):
      lockGateForTests(spec.moduleInstance)
    if not h.lockStored():
      h.endHost("the Runtime did not store which Module Host it joined", grp)
      if wasCancelled():
        return cancelledStart()
      return failedWith(
        realizationFailed("the Runtime could not store which Module Host it joined")
      )
  if wasCancelled():
    # [LDR-0086; IMPL-DECISION G1436] The last moment at which nothing of the module was
    # loaded: a `realize` that is cancelled before `_MODULE_init` creates nothing. A host
    # of its own is ended; a member leaves its group, whose host goes on.
    h.endHost("its start was cancelled before `_MODULE_init`", grp)
    return cancelledStart()
  when defined(lcnTestHooks):
    initGateForTests(spec.moduleInstance)
  h.sendMsg(toMessage(init)).isOkOr:
    return h.refusedOr(
      "the init message was not sent",
      "the Module Host ended before it was initialized", ours, grp,
    )
  h.openOrders()
  let m = h.awaitLane0().valueOr:
    if grp != nil:
      let wasLast = h.leaveGroup()
      if wasLast:
        awaitEndGroup(grp)
      dropGroup(grp)
    else:
      discard h.awaitEnd()
    return
      failedWith(realizationFailed("the Module Host ended before it was initialized"))
  case m.kind
  of K.lcn_Carrier_initialized:
    retain(h) # the realization's
    HostedOutcome(
      outcome: Result[HostedInit, LoaderError].ok(
        HostedInit(
          surface: m.arm_lcn_Carrier_initialized.call_surface,
          groupHost: cast[pointer](grp), # transfers caller ref from joinOrSpawnGroup
        )
      )
    )
  of K.lcn_Carrier_init_failed:
    let f = m.arm_lcn_Carrier_init_failed
    h.endHost("its initialization failed", grp)
    if f.phase.kind == LcnCarrierInitFailedPhaseChoiceKind.Init:
      # [IMPL-DECISION G796] The record keeps this sentence, so the Runtime's
      # side writes it: the host's `message` may be the module's.
      if f.cause.isNone:
        return failedWith(realizationFailed("_MODULE_init() failed"), fpInit)
      return failedWith(initFailure(toAbi(f.cause.get)), fpInit)
    var e = loaderError(codeOf(f.code), f.message)
    if f.cause.isSome:
      e.cause = Opt.some(toAbi(f.cause.get))
    failedWith(e)
  of K.lcn_Carrier_hello_refused:
    h.endHost("it refused the carrier protocol", grp)
    failedWith(refusal(m.arm_lcn_Carrier_hello_refused, ours))
  of K.lcn_Carrier_fatal:
    h.endHost("it failed", grp)
    failedWith(
      realizationFailed("the Module Host failed: " & m.arm_lcn_Carrier_fatal.message)
    )
  else:
    h.endHost("an unexpected lane-0 message", grp)
    failedWith(realizationFailed("the Module Host answered init with " & $m.kind))

proc releaseHosted*(
    host: pointer,
    force = false,
    inGroup = false,
    terminateGrp = false,
    groupHost: pointer = nil,
) =
  ## [SPEC LOADER §9; AMEND LOADER §6.1, §9] Graceful or forced release of a
  ## solo or host-group member; drops the realization's references.
  let h = cast[Host](host)
  let g = cast[GroupHost](groupHost)
  if not inGroup:
    if h == nil:
      return
    if force:
      h.terminate("force release", byRuntime = true)
      discard h.awaitEnd()
      dropHost(h)
      return
    if h.sendMsg(toMessage(LcnCarrierRelease(id: h.nextRequest()))).isOk:
      type K = LcnCarrierMessageKind
      while true:
        let m = h.awaitLane0()
        if m.isNone or m.get.kind == K.lcn_Carrier_released:
          break
        if m.get.kind == K.lcn_Carrier_fatal:
          h.terminate("it failed during release")
    discard h.awaitEnd()
    dropHost(h)
    return
  # Host-group member release:
  if force:
    if terminateGrp and g != nil:
      terminateGroup(g, "force release of host group", offender = h, byRuntime = true)
      awaitEndGroup(g)
    elif g != nil:
      awaitEndGroup(g)
    if h != nil:
      discard h.leaveGroup()
      dropHost(h)
    if g != nil:
      dropGroup(g)
    return
  if h != nil:
    if h.sendMsg(toMessage(LcnCarrierRelease(id: h.nextRequest()))).isOk:
      type K = LcnCarrierMessageKind
      while true:
        let m = h.awaitLane0()
        if m.isNone or m.get.kind == K.lcn_Carrier_released:
          break
        if m.get.kind == K.lcn_Carrier_fatal:
          h.terminate("it failed during release")
    let wasLast = h.leaveGroup()
    if wasLast and g != nil:
      awaitEndGroup(g)
    dropHost(h)
  if g != nil:
    dropGroup(g)

proc groupEnded*(groupHost: pointer): bool {.nimcall.} =
  ## [AMEND LOADER §9] Confirmed OS end of a host-group's Module Host.
  isGroupGone(cast[GroupHost](groupHost))

proc terminateGroupForPending*(groupHost: pointer) =
  ## [AMEND LOADER §9] Terminates a group host whose remaining live members all
  ## have pending force releases, and awaits its confirmed end.
  let g = cast[GroupHost](groupHost)
  if g == nil:
    return
  terminateGroup(
    g, "all remaining host-group members have pending force release", byRuntime = true
  )
  awaitEndGroup(g)

proc applyHosted*(host: pointer, configuration: openArray[byte]): AbiCheck =
  ## [SPEC LOADER §8, l.496-498; plan §2.10; G270] The hook's status as the
  ## host read it. The host's end while it is outstanding leaves the outcome
  ## indeterminate (the record becomes `failed`), reported only once the end
  ## is confirmed, so the Runtime has handled the end first [R27].
  let h = cast[Host](host)
  template lost(): AbiCheck =
    discard h.awaitEnd()
    AbiCheck.err(
      AbiFailure(code: ecModule, reason: "the Module Host ended during the application")
    )

  h.sendMsg(
    toMessage(LcnCarrierApply(id: h.nextRequest(), configuration: @configuration))
  ).isOkOr:
    return lost()
  type K = LcnCarrierMessageKind
  let m = h.awaitLane0().valueOr:
    return lost()
  if m.kind != K.lcn_Carrier_applied:
    h.terminate("an unexpected lane-0 message")
    return lost()
  let f = m.arm_lcn_Carrier_applied.failure
  if f.isSome:
    return AbiCheck.err(toAbi(f.get))
  AbiCheck.ok()

proc hostEnded*(host: pointer): bool {.nimcall.} =
  ## [SPEC LOADER l.496-498] The host's end is confirmed.
  cast[Host](host).ended

proc endHosts*(hosts: openArray[pointer]) =
  ## [SPEC RUNTIME l.3683; plan §2.9] Hosts of realizations the Loader still
  ## held when its thread stopped: ended, reaped and dropped.
  for p in hosts:
    let h = cast[Host](p)
    h.terminate("its Module Loader stopped")
    discard h.awaitEnd()
    dropHost(h)
