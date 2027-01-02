## Module Host supervision (Tier 4b step 4b-3; DECISIONS G264, G265, G267,
## G271; plan §2.3, R2, R3) [IMPL]: the protected host supervision of RUNTIME
## l.633 and l.3685. One `HostSupervisor` per engine, made when
## `runtime.module_host` is configured; it outlives a failed Module Loader.
##
## - **Hosts.** The Runtime makes one `Host` per hosted attempt (`newHost`):
##   the carrier's socket pair and the attempt's Runtime Control binding and
##   publish callback. The Loader spawns it (`spawn`), talks to it on lane 0
##   (`sendInit`, `awaitLane0`) and ends it (`terminate`, `awaitEnd`). Nothing
##   restarts a host (LOADER l.105).
## - **The supervision thread** polls every live carrier and a wake pipe, and
##   calls `waitpid(pid, WNOHANG)` for each live host on every tick (at most
##   50 ms apart). No SIGCHLD handler and never `waitpid(-1)`: tests spawn
##   other children.
## - **Ends [R3].** After every end, graceful ones too, the host's process
##   group is killed; the end is confirmed once the host is reaped and the
##   group is gone (`kill(-pgid, 0)` is ESRCH). A malformed or oversize frame,
##   or an end of the carrier without `released`, ends the host at once
##   (RUN-0812). A process that left the group is not covered (CONFORMANCE).
## - **Runtime Control over lane 1 [G267].** Each request runs on a proxy
##   worker (a bounded pool) through the attempt's own direct binding, the
##   same vtable a direct module calls, so values, errors, authority and
##   transitions are the direct ones (RUN-0180). The consumer is the
##   attempt's, never a field of the frame (RUN-0171, RUN-0172).
## - **Events [G271].** The direct handler of a hosted subscription forwards
##   each entry to the host and waits for the host's handler to return
##   (`rc_delivered`), so G178's order, one-at-a-time rule and G225's bound
##   apply unchanged. A handler unsubscribing its own subscription is run
##   beside the waiting delivery, on its thread, so it does not wait for its
##   own frame, as direct.
##
## - **Hosted endpoints [G273] (4b-3.2).** A hosted provider's host serves
##   the listener the Runtime made (fd 4) with its own transport loop and
##   forwards the loop's events on lane 2; they reach the engine through
##   `setIoSink` as its own loop's do, in the Runtime's connection numbers
##   (`hostnum.nim`). The Runtime's orders for those connections come back
##   through `submitHosted`, the transport port's hook, onto the host's
##   sender thread, so no Runtime thread waits for a host to read. A call
##   the Runtime admitted runs in the host (`beginDispatch`); its end and its
##   scoped publication steps come back to the waiting call worker
##   (`hostcall.nim`). No payload crosses (plan §2.7): `hostio.toMessage`
##   refuses the commands that would carry one.
##
## On Windows no supervisor is made (`newSupervisor` gives nil, plan §2.1):
## the procedures below are POSIX and have stand-ins there that no host
## reaches.
##
## Lifetimes: a `Host` is reference counted (the engine's attempt, the Loader's
## realization, the supervision list, queued jobs). Its descriptors close when
## the last reference goes; its state never moves between threads except as
## frame bytes and plain values.

{.push raises: [], gcsafe.}

import std/[atomics, locks, monotimes, os, strutils, sysrand, tables]
from std/times import Duration
import results
import logos_sdk_common/abi/[checks, cstatus, types]
import logos_sdk_common/base/[parentwatch, perthread, testhooks]
import logos_sdk_common/base/utf8clip
import logos_sdk_common/iface/[accept, surface]
from ../coredumps import AllowCoreDumpsFlag
from ../directstatic import DirectStaticOnly
import ../sandbox
import ../transport/io/api except decodeMessage
import ../transport/io/sock
import ./[carrier, carrierid, callside, events, hostio, hostlock, subend]
import ./plumbing except Request
import ../host/[dispatchcount, steptrace]

when defined(posix):
  import std/posix
elif defined(windows):
  from ../permissions import pathSubpath
  import ../transport/io/winhandoff

export carrier, hostio, hostlock

testHooksMarker("hostsup")

when defined(posix):
  when not DirectStaticOnly: # G900: no program is started
    {.compile: "hostspawn.c".}

  const HostSpawnHeader = currentSourcePath().parentDir / "hostspawn.h"

  proc cHostSpawn(
    path: cstring,
    argv, envp: cstringArray,
    carrier, listener, lock, system: cint,
    disclaim: cint,
    pid: ptr cint,
  ): cint {.importc: "lcn_host_spawn", header: HostSpawnHeader.}
    ## [DECISIONS I147] The one declaration of `hostspawn.c`'s spawn. With
    ## `header:`, Nim includes the real prototype (`hostspawn.h`) and writes
    ## none of its own, so the C compiler checks every call against it.
    ## Without the header, each Nim `importc` emits its own C prototype, so a
    ## second declaration that fell behind a change of the parameters (G492's
    ## `system`) still compiled. Its call passed the old list, the pid came
    ## back unset, and the caller signalled pid -1. `tools/lint/cimports.py`
    ## refuses a second `importc` of a symbol our C sources define.

  const SpawnNoPid* = cint(-100_000)
    ## [I147] What `lcnHostSpawn` returns for a spawn that reported success
    ## with no pid above 1: below every negated errno, which the spawn's other
    ## failures are.

  const SpawnNoDisclaim* = cint(-100_001)
    ## [G1123] `LCN_SPAWN_NO_DISCLAIM`: `disclaim` was asked for and the system
    ## has no `responsibility_spawnattrs_setdisclaim`.

  when defined(lcnTestHooks):
    var spawnNoPid: Atomic[bool]
    var groupSignals: Atomic[int]
    var disclaimMissing: Atomic[bool]

    proc failNextDisclaimLookup*() =
      ## [G1123] The next host spawn that disclaims looks up a symbol that
      ## does not exist, as on a system without the call.
      disclaimMissing.store(true)

    proc failNextSpawnPid*() =
      ## [I147] The next `lcnHostSpawn` starts nothing and reports success
      ## with the pid left at -1, the result a stale declaration gave.
      spawnNoPid.store(true)

    proc groupSignalsSent*(): int =
      ## [I147] How many signals `signalGroup` has sent in this process.
      groupSignals.load

  proc lcnHostSpawn*(
      path: cstring,
      argv, envp: cstringArray,
      carrier, listener, lock, system: cint,
      pid: ptr cint,
      disclaim = cint(0),
  ): cint =
    ## [I147] Every host, listener and key-holder spawn: `hostspawn.c`'s,
    ## through its one declaration. A spawn that reports success with no pid
    ## above 1 is a failure, `SpawnNoPid`, so nothing ever waits on or
    ## signals such a pid: waitpid(-1) reaps any child, kill(-1) reaches
    ## every process the user owns, and kill(1) is init's.
    var r: cint
    when DirectStaticOnly:
      r = -ENOTSUP
    elif defined(lcnTestHooks):
      if spawnNoPid.exchange(false):
        pid[] = -1
        r = 0
      else:
        r = cHostSpawn(path, argv, envp, carrier, listener, lock, system, disclaim, pid)
    else:
      r = cHostSpawn(path, argv, envp, carrier, listener, lock, system, disclaim, pid)
    if r == 0 and pid[] <= 1:
      pid[] = -1
      return SpawnNoPid
    r

  proc spawnErrorText*(r: cint): string =
    ## A failed `lcnHostSpawn`'s reason.
    if r == SpawnNoPid:
      "the spawn reported no process id"
    elif r == SpawnNoDisclaim:
      "this system has no responsibility_spawnattrs_setdisclaim, which " &
        "disclaim_responsibility needs (G1123)"
    else:
      $strerror(abs(r))

  type GroupSignal* = enum
    gsSent ## sent
    gsGone ## no such group (ESRCH)
    gsFailed ## refused by the system for another reason
    gsRefused ## not sent: the leader's pid is 1 or less

  proc signalGroup*(leader: cint, sig: cint): GroupSignal =
    ## [I147] `kill(-leader, sig)`, aimed at the process group a spawn made
    ## (its leader's pid is the group's id). A leader of 1 or less is refused,
    ## and nothing is sent: -0 is the caller's own group, -1 every process the
    ## user owns, and -(-1) is init. The caller logs a refusal.
    if leader <= 1:
      return gsRefused
    when defined(lcnTestHooks):
      discard groupSignals.fetchAdd(1)
    if kill(Pid(-leader), sig) == 0:
      gsSent
    elif errno == ESRCH:
      gsGone
    else:
      gsFailed

  proc refusedSignal(leader: cint, what: string) =
    ## [I147] The supervision's own log line for a refused group signal: the
    ## host supervisor has no other channel, and stderr reaches the daemon's
    ## log.
    try:
      stderr.writeLine(
        "logos-core: host supervision: refused to signal the process group of pid " &
          $leader & " (" & what & ")"
      )
    except IOError:
      discard

const
  TickMs = 50 ## [IMPL; R2] the supervision tick
  MaxProxyWorkers = 64 ## [IMPL] Runtime Control requests in progress at once, per engine
  ProgramName = "logos-module-host"
  SandboxFlag* = "--sandbox" ## [Track B; B-C2] enables pre-dlopen OS sandbox lockdown
  GroupFlag* = "--group"
    ## [AMEND LOADER §6.1] host-group process on fd 3 control channel
  MaxTransportWords = 64 ## [IMPL] room for `transportWords`
  WinTerminatedExitCode = 0xC000013A'u32
    ## Windows NTSTATUS exit code passed to TerminateJobObject so abnormal kills
    ## are distinguished from normal `_exit(code)` statuses (0, 2, 3, 70, 97).

type
  HostEnd* = object ## [R7 (c)] How a host ended, as supervision saw it.
    exited*: bool ## it exited; otherwise a signal ended it
    status*: int ## the exit status, or the signal number
    terminated*: bool ## supervision ended it before it ended by itself
    reason*: string ## why supervision ended it; empty: it did not
    released*: bool ## it answered `released` first (an orderly end)
    orderly*: bool
      ## [R7 (c)] a terminal lane-0 message came first (`released`,
      ## `init_failed`, `fatal`, `hello_refused`): the Loader's answer decides
    byRuntime*: bool
      ## [R7 (d)] the Runtime ended it (a deadline, its Loader's loss): the
      ## Runtime's classification stays
    endedBecauseOfPeer*: bool
      ## [AMEND RUNTIME §9.3.19; C3-C4] true for bystander members when Runtime
      ## terminated their group Module Host because of ANOTHER member
    memberAlone*: bool
      ## [AMEND RUNTIME §4.2.1] true when ONLY this member's carrier failed
      ## while its group Module Host continued running (failure kind `other`)
    groupName*: string ## [IMPL-DECISION G1248] host-group name (empty for solo)
    groupGen*: uint64 ## [IMPL-DECISION G1248] GroupHost generation (0 for solo)
    operatorStopped*: bool
      ## [IMPL-DECISION G1248; D2-C2] true when ended by `runtimeForceStopHostGroup`
    carrierLost*: string ## why the carrier failed; empty: it did not

  ProxySubObj = object
    ## One Runtime Control subscription a host made: its handler forwards.
    host: Host
    local: uint64 ## the host's token for its handler
    sent, acked: uint64
    delivering: bool
    nested: Channel[seq[byte]]
      ## requests the host's handler made beside the delivery in progress
    next: ptr ProxySubObj

  DispatchObj = object ## [G273] One admitted call the host is running.
    host: Host
    call: uint64
    frames: Channel[seq[byte]]
      ## its `dispatched` and `scoped_publish` frames; empty: the host ended
    next: ptr DispatchObj

  HostDispatch* = ptr DispatchObj

  ProxyAsyncObj = object ## One prepared Runtime Control call a host made.
    host: Host
    call: LogosAsyncCall
    hostCall: uint64
    remote: bool ## through a remote RC binding
    inside: bool
      ## under `host.lock`: the supervision thread is in its `submit` or `cancel`
    next: ptr ProxyAsyncObj

  ProxyRemoteObj = object ## [G573; IFC-0508] One remote RC binding held by a host.
    host: Host
    id: uint64
    binding: LogosRuntimeControlBinding
    refs: int ## 1 while in `h.remotes`, +1 per active proxy worker using it
    released: bool
    next: ptr ProxyRemoteObj

  RemoteBrokerPath = object
    ## [Track B; B-C1] Pending remote-leg local socket path for a sandboxed
    ## host's `connect_route` (consumed once).
    link: uint64
    path: cstring
    next: ptr RemoteBrokerPath

  WinAcGrant = object
    ## [Track B; B-C7] One filesystem path whose DACL received a per-instance
    ## AppContainer ACE; revoked when the sandboxed host's Job Object empties.
    path: cstring
    next: ptr WinAcGrant

  LockAnswer = enum
    laNone ## not asked, or not answered yet
    laStored
    laRefused

  HostObj = object
    sup: HostSupervisor
    refs: Atomic[int]
    lock: Lock
    cond: Cond
    daemonFd, hostFd: cint
    writer: CarrierWriter
    pid: cint
    when defined(windows):
      winProc: WinSpawnedProcess
      winJob: WinJob
      winExitCode: uint32
      winAcProfile: cstring
      winAcSid: cstring
      winAcGrants: ptr WinAcGrant
    spawned, reaped, groupKilled, confirmed, listed: bool
    waitStatus: cint
    terminating: bool
    termReason: FixedText
    byRuntime: bool ## [R7 (d)] the Runtime asked for the end
    orderly: bool ## [R7 (c)] a terminal lane-0 message was read
    lockFd: HostLock ## [G275] the restart lock, the daemon's copy until the spawn
    carrierDown: bool
    lostReason: FixedText
    released: bool
    endHandled: bool
      ## [G360] the Runtime thread has handled its end (`noteEnd`); read and
      ## written on the Runtime thread only
    closedOps: bool
    ops: int
    rc: ptr LogosRuntimeControlBinding
    publish: LogosPublishFn
    publishUserData: pointer
    abandon: AbandonFn ## the supervisor's, which may end before the host
    payloadDepth*: int
    lane0: Channel[seq[byte]] ## lane-0 frames for the Loader; empty: the host ended
    subs: ptr ProxySubObj
    asyncs: ptr ProxyAsyncObj
    remotes: ptr ProxyRemoteObj
    nextRemote: uint64
    nextId: Atomic[uint64]
    services: ptr AttemptServices ## freed with the host (`freeWith`)
    index: uint64 ## [G273] its number in hosted connection and endpoint ids
    listenerFd: cint
      ## [RUN-0200] a copy of its endpoint's listener, for the spawn (fd 4)
    endpointPath, runtimeId: cstring ## shared; nil: no endpoint
    systemFd: cint
      ## [G492] a copy of the system-service endpoint's listener, for the
      ## spawn (fd 6); the marked Package Manager's host only
    systemPath: cstring ## [G492] shared; nil: no system-service endpoint
    transport: array[MaxTransportWords, uint64]
    transportLen: int
    system: bool
      ## [G490] the instance the host configuration's `package_manager` marks;
      ## set before the spawn, read by the Loader's thread for `init`
    sandboxed: bool ## [Track B; G280] private sandbox handoff for `placement: "sandbox"`
    program: int
      ## [G1121] the supervisor's named program it runs (`setProgram`); -1:
      ## `module_host`
    sandboxBytes: ptr UncheckedArray[byte]
      ## encoded `LcnCarrierSandbox` template (shared memory, freed in `freeHost`)
    sandboxLen: int
    sandboxArtifactPath: cstring ## staged artifact path (set before spawn)
    sandboxStateDir: cstring ## assigned state_dir (set before spawn, may be nil)
    remoteBrokerPaths: ptr RemoteBrokerPath ## under `lock`, consumed once
    dispatches: ptr DispatchObj ## under `lock`
    outQ: Channel[seq[byte]] ## lane-2 frames for the sender; empty: stop
    sender: Thread[Host]
    senderRunning: bool ## under `lock`
    ordersOpen: bool
      ## [IMPL-DECISION G1436] under `lock`: `init` is out, so the queued orders may go
    group: GroupHost ## [AMEND LOADER §6.1] non-nil for a member of a shared host group
    memberSeq: uint64 ## monotonic member sequence number within `group`
    memberModule, memberInstance: cstring ## shared copies for `group_add_member` (C3-C6)
    endedBecauseOfPeer: bool ## [C3-C4]
    operatorStopped: bool ## [G1248; D2-C2]
    memberAlone: bool ## [AMEND RUNTIME §4.2.1]
    memberEndedOnCtl: bool ## set when `group_member_ended` arrived on fd 3
    lockAnswer: LockAnswer
      ## [IMPL-DECISION G1525] under `lock`: what the Runtime said to `lockStored`
    groupNext: ptr HostObj ## linked list inside `GroupHostObj.members`
    next: ptr HostObj

  Host* = ptr HostObj

  GroupAckKind = enum
    gaEof
    gaOk
    gaRefused
    gaError

  GroupAck = object
    kind: GroupAckKind
    memberSeq: uint64
    text: string

  GroupHostObj* = object
    ## [AMEND LOADER §6.1; G1311-G1312] One `--group` Module Host process
    ## serving multiple admitted members of a configured host group.
    sup: HostSupervisor
    refs: Atomic[int]
    lock: Lock
    cond: Cond
    joinLock: Lock
      ## serializes `group_add_member` + `group_member_ack` on `daemonCtlFd`;
      ## outermost lock (never held by supervision thread)
    name: cstring ## host group name (shared)
    lockName: cstring ## `grp-<hex>.lock` basename in `<work_dir>/hosts/` (C3-C7)
    generation: uint64 ## monotonically increasing per group host spawn
    program: int ## index in `sup.programs`, or -1 for `module_host`
    pid: cint
    when defined(windows):
      winProc: WinSpawnedProcess
      winJob: WinJob
      winExitCode: uint32
    daemonCtlFd, hostCtlFd: cint
    ctlWriter: CarrierWriter
    lockFd: HostLock ## fd 5 (or `--lock` on Windows) until spawn
    spawned, reaped, groupKilled, hostGone, confirmed, ending, detached, shut, ctlDown,
      operatorStopped: bool
    waitStatus: cint
    terminating: bool
    termReason: FixedText
    offender: Host ## [C3-C4] offending member whose timeout/stop triggered kill
    members: Host ## linked list via `groupNext`, under `lock`
    liveMembers: int ## live attached members, under `lock`
    nextMemberSeq: uint64
    ackCh: Channel[GroupAck]
    next: ptr GroupHostObj

  GroupHost* = ptr GroupHostObj

  GroupSpawnReq = object
    g: GroupHost
    lock: HostLock
    done: bool
    rc: cint
    when defined(windows):
      errText: FixedText
    next: ptr GroupSpawnReq

  ProxyJob = object
    host: Host ## nil: the worker stops
    msg: LcnCarrierMessage
      ## [IMPL] (DECISIONS I101) the lane-1 request `route` decoded, so the
      ## worker does not decode and validate the frame a second time

  SpawnReq = object
    ## [IMPL] A spawn the supervision thread runs: on Linux a host's
    ## `PR_SET_PDEATHSIG` follows the thread that spawned it, and that thread
    ## lives as long as the supervisor.
    h: Host
    listener, system: cint
    lock: HostLock
    done: bool
    rc: cint
    when defined(windows):
      errText: FixedText
    next: ptr SpawnReq

  EndNotify* = proc(ctx: pointer, h: Host, e: HostEnd) {.nimcall, gcsafe, raises: [].}
    ## Supervision thread: `h` has ended as `e` says. Called before anyone
    ## waiting for the end (`awaitEnd`, `awaitLane0`) is woken, so what the
    ## callee posts precedes anything they report [R27]. A callee that keeps
    ## `h` retains it.

  LockNotify* = proc(ctx: pointer, h: Host) {.nimcall, gcsafe, raises: [].}
    ## [IMPL-DECISION G1525] The Loader's thread: `h` joined a group host whose lock the
    ## store may not name. The callee retains `h`, returns at once, and the Runtime thread
    ## answers with `answerLock`.

  AbandonFn* = proc(call: ptr LogosAsyncCall) {.nimcall, gcsafe, raises: [].}
    ## Releases a local prepared call of a host that ended without releasing
    ## it. Never waits for the Runtime thread; returns once no callback of the
    ## call runs or will (`asynccall.abandonCall`).

  NamedProgram = object
    ## [G1121, G1123] One of `runtime.host_programs`, in shared memory.
    path: cstring
    env: cstringArray ## its allow-listed `NAME=value` entries, nil-terminated
    disclaim: bool

  SupervisorObj = object
    program: cstring
    env: cstringArray ## the allow-listed `NAME=value` entries, nil-terminated
    programs: ptr UncheckedArray[NamedProgram]
      ## [G1121] `addProgram`'s, before any spawn; `programCount` of them
    programCount: int
    allowCoreDumps: bool ## [G795] every host gets `AllowCoreDumpsFlag`
    lock: Lock
    hosts: ptr HostObj
    spawns: ptr SpawnReq ## under `lock`
    groups: GroupHost ## [AMEND LOADER §6.1] active & draining group hosts, under `lock`
    groupSpawns: ptr GroupSpawnReq ## under `lock`
    nextGroupGen: Atomic[uint64]
    spawned: Cond ## with `lock`: a spawn is done
    when defined(posix):
      wake: array[2, cint]
    elif defined(windows):
      wakeEv: uint
      carrierDir: cstring
    thread: Thread[HostSupervisor]
    started: bool
    closing: Atomic[bool]
    jobs: Channel[ProxyJob]
    workers: array[MaxProxyWorkers, Thread[HostSupervisor]]
    counts: DispatchCounts ## [IMPL-DECISION I146, G1543] of `workers`, under `lock`
    onEnd: EndNotify
    onEndCtx: pointer
    onLock: LockNotify
    onLockCtx: pointer
    abandon: AbandonFn
    onIo: IoSink ## [G273] where a host's loop events go
    onIoCtx: pointer
    nextIndex: Atomic[uint64]

  HostSupervisor* = ptr SupervisorObj

# Text in shared memory -----------------------------------------------------------------

func clipText(s: string): FixedText =
  ## At most `TextCapacity` bytes, cut at a UTF-8 boundary: a host's end
  ## reason becomes its instance's failure reason, a tstr
  ## (`lcn.rs_failure.reason`) [IMPL; DECISIONS I135].
  fixed(clipUtf8(s, TextCapacity))

proc sharedCString(s: string): cstring =
  let p = cast[cstring](allocShared0(s.len + 1))
  if s.len > 0:
    copyMem(p, unsafeAddr s[0], s.len)
  p

when defined(posix) or defined(windows):
  # The supervisor --------------------------------------------------------------------------

  proc sharedEnv(envNames: openArray[string]): cstringArray =
    ## [R4] The `NAME=value` entries of `envNames` set in this process's
    ## environment, nil-terminated, in shared memory.
    var entries: seq[string]
    for n in envNames:
      if existsEnv(n):
        entries.add(n & "=" & getEnv(n))
    result = cast[cstringArray](allocShared0(sizeof(cstring) * (entries.len + 1)))
    for i, e in entries:
      result[i] = sharedCString(e)

  proc freeSharedEnv(env: cstringArray) =
    var i = 0
    while env[i] != nil:
      deallocShared(env[i])
      inc i
    deallocShared(env)

  proc newSupervisor*(
      program: string, envNames: openArray[string], allowCoreDumps = false
  ): HostSupervisor =
    ## [R4] `envNames`: the variables every host gets, copied from this
    ## process's environment when set; nothing else reaches a host.
    ## `allowCoreDumps` [G795]: each host gets `AllowCoreDumpsFlag` (POSIX).
    ## On Windows, returns nil on unqualified builds (TRN-0352, G333); with
    ## `lcnDirectStaticOnly` always (G900).
    if DirectStaticOnly:
      return nil
    when defined(windows):
      if not unixStreamSupported():
        return nil
    result = createShared(SupervisorObj)
    result.program = sharedCString(program)
    result.allowCoreDumps = allowCoreDumps
    result.env = sharedEnv(envNames)
    initLock(result.lock)
    initCond(result.spawned)
    when defined(posix):
      result.wake = [cint(-1), cint(-1)]
    elif defined(windows):
      result.wakeEv = 0
      result.carrierDir = nil
    result.jobs.open()

  proc addProgram*(
      s: HostSupervisor, path: string, envNames: openArray[string], disclaim: bool
  ): int =
    ## [G1121, G1123] A named host program (`runtime.host_programs`), its
    ## environment copied now as `newSupervisor` copies `module_host`'s; its
    ## index for `setProgram`. Before the first spawn.
    let grown = cast[ptr UncheckedArray[NamedProgram]](allocShared0(
      sizeof(NamedProgram) * (s.programCount + 1)
    ))
    for i in 0 ..< s.programCount:
      grown[i] = s.programs[i]
    if s.programs != nil:
      deallocShared(s.programs)
    s.programs = grown
    s.programs[s.programCount] = NamedProgram(
      path: sharedCString(path), env: sharedEnv(envNames), disclaim: disclaim
    )
    result = s.programCount
    inc s.programCount

  proc setProgram*(h: Host, index: int) =
    ## [G1121] Before the spawn: `h` runs the supervisor's named program
    ## `index` (`addProgram`) in place of `module_host`.
    h.program = index

  proc programOf(s: HostSupervisor, h: Host): (cstring, cstringArray, bool) =
    ## [G1121] What `h`'s spawn starts: its named program, or `module_host`.
    if h.program >= 0 and h.program < s.programCount:
      let p = s.programs[h.program]
      (p.path, p.env, p.disclaim)
    else:
      (s.program, s.env, false)

  proc setEndNotify*(s: HostSupervisor, fn: EndNotify, ctx: pointer) =
    ## Before the first spawn.
    if s == nil:
      return
    s.onEnd = fn
    s.onEndCtx = ctx

  proc setLockNotify*(s: HostSupervisor, fn: LockNotify, ctx: pointer) =
    ## Before the first spawn.
    if s != nil:
      s.onLock = fn
      s.onLockCtx = ctx

  proc setAbandon*(s: HostSupervisor, fn: AbandonFn) =
    ## Before the first host.
    if s != nil:
      s.abandon = fn

  proc setIoSink*(s: HostSupervisor, fn: IoSink, ctx: pointer) =
    ## [G273] Before the first spawn: the engine's sink for the events of
    ## every host's loop, which it handles as its own loop's.
    if s == nil:
      return
    s.onIo = fn
    s.onIoCtx = ctx

  proc wakeUp(s: HostSupervisor) =
    when defined(posix):
      if s.wake[1] >= 0:
        var b = 1'u8
        discard posix.write(s.wake[1], addr b, 1)
    elif defined(windows):
      if s.wakeEv != 0:
        discard winSetEvent(s.wakeEv)

  when defined(windows):
    proc ensureCarrierDir(s: HostSupervisor): Result[string, string] =
      withLock s.lock:
        if s.carrierDir != nil:
          return ok($s.carrierDir)
        let base = getTempDir()
        var rnd: array[6, byte]
        if not urandom(rnd):
          return err("no system randomness for carrier directory")
        var hex = ""
        for b in rnd:
          hex.add(toHex(int(b), 2).toLowerAscii)
        let dir = base / ("lcn_hc_" & hex)
        var errBuf: array[256, char]
        let r = winMkdirProtected(cstring(dir), addr errBuf[0], cint(errBuf.len))
        if r < 0:
          return err(
            "cannot create protected carrier dir: " & $cast[cstring](addr errBuf[0])
          )
        s.carrierDir = sharedCString(dir)
        return ok(dir)

  # Hosts -----------------------------------------------------------------------------------

  proc newHost*(
      s: HostSupervisor,
      rc: ptr LogosRuntimeControlBinding,
      publish: LogosPublishFn,
      publishUserData: pointer,
      payloadDepth: int,
      lockFd: HostLock = InvalidHostLock,
  ): Result[Host, string] =
    ## [plan §2.4] The carrier of one hosted attempt and its launch state: the
    ## attempt's Runtime Control binding and publish callback, from which every
    ## lane-1 frame takes its consumer. One reference, the caller's. `lockFd`
    ## [G275]: the instance's restart lock, held; the host takes it as fd 5 (or
    ## `--lock=<h>` on Windows) and this copy is closed once the host is spawned
    ## (or with the host). On an error the caller still owns it.
    let index = s.nextIndex.fetchAdd(1) + 1
    if index > MaxHostIndex:
      return err("no Module Host number is left")
    var fds: array[2, cint]
    when defined(posix):
      let r = socketPair(addr fds)
      if r < 0:
        return err("the carrier cannot be made (" & $(-r) & ")")
      if setNonblock(fds[0]) < 0:
        discard fdClose(fds[0])
        discard fdClose(fds[1])
        return err("the carrier cannot be made non-blocking")
    elif defined(windows):
      let cdir = ?s.ensureCarrierDir()
      fds = ?createCarrierPair(cdir)
    let h = createShared(HostObj)
    h.sup = s
    h.refs.store(1)
    initLock(h.lock)
    initCond(h.cond)
    h.daemonFd = fds[0]
    h.hostFd = fds[1]
    h.writer.initWriter(fds[0])
    h.pid = -1
    h.program = -1
    h.index = index
    h.listenerFd = -1
    h.systemFd = -1
    h.lockFd = lockFd
    h.rc = rc
    h.publish = publish
    h.publishUserData = publishUserData
    h.abandon = s.abandon
    h.payloadDepth = payloadDepth
    h.lane0.open()
    h.outQ.open()
    ok(h)

  proc retain*(h: Host) =
    discard h.refs.fetchAdd(1)

  proc drainClose[T](ch: var Channel[T]) =
    while true:
      try:
        let (got, _) = ch.tryRecv()
        if not got:
          break
      except Exception:
        break
    ch.close()

  proc freeWith*(h: Host, services: ptr AttemptServices) =
    ## [plan §2.6] `services` (whose binding the host's requests use) are freed
    ## with the host, after its last request.
    withLock h.lock:
      h.services = services

  when defined(lcnTestHooks):
    var doneHeld, forwardHeld: Atomic[bool]
    var donesBegun, forwardsBegun, hostsFreed: Atomic[int]

    proc holdAsyncDoneForTests*(on: bool) =
      ## Every completion callback of a host's prepared Runtime Control call
      ## stays where it begins while `on`.
      doneHeld.store(on)

    proc asyncDonesForTests*(): int =
      ## How many such callbacks began in this process.
      donesBegun.load

    proc holdForwardForTests*(on: bool) =
      ## Every Runtime Control event for a host's subscription stays where its
      ## handler on the Runtime's side begins while `on`.
      forwardHeld.store(on)

    proc forwardsForTests*(): int =
      ## How many such handlers began in this process.
      forwardsBegun.load

    proc hostsFreedForTests*(): int =
      ## How many hosts this process has freed.
      hostsFreed.load

  proc takeAsync(h: Host, call: uint64, remotes = false): ptr ProxyAsyncObj =
    ## Takes a prepared call out of `h.asyncs` for its release: the host's call
    ## `call`, or with `remotes` the next one through a remote binding; nil when
    ## there is none. [SPEC INTERFACE l.2039, l.2044] The host's frames are
    ## untrusted input: none reaches the call from here on, and a `submit` or
    ## `cancel` that was inside the binding has returned. Only the supervision
    ## thread runs those; they post and wait for no thread. It comes here itself
    ## only between them.
    withLock h.lock:
      var q = addr h.asyncs
      while q[] != nil:
        let p = q[]
        if (if remotes: p.remote else: p.hostCall == call):
          q[] = p.next
          while p.inside:
            wait(h.cond, h.lock)
          return p
        q = addr p.next
    nil

  proc releaseAsync(p: ptr ProxyAsyncObj) =
    ## [SPEC INTERFACE l.2040-2045] Releases a call `takeAsync` took. Its
    ## completion callback, which uses the record, has returned then.
    p.call.vtable.release(addr p.call)
    freeShared(p)

  proc releaseRemoteAsyncs(h: Host) =
    ## [G573; G711] Gives back the calls an ended host had prepared through its
    ## remote bindings: their completions use its records. Nothing of the host
    ## runs any more.
    while true:
      let p = h.takeAsync(0, remotes = true)
      if p == nil:
        return
      p.releaseAsync()

  proc abandonAsyncs(h: Host) =
    ## Gives up the local calls an ended host prepared and never released: each
    ## holds one of `MaxAsyncCalls`, and its completion uses the host's records.
    while h.asyncs != nil:
      let p = h.asyncs
      h.asyncs = p.next
      if h.abandon != nil:
        h.abandon(addr p.call)
      freeShared(p)

  when defined(windows):
    proc addWinAcGrant(h: Host, path: string) =
      let node = createShared(WinAcGrant)
      node.path = sharedCString(path)
      withLock h.lock:
        node.next = h.winAcGrants
        h.winAcGrants = node

    proc cleanupWinSandbox(h: Host) =
      ## [Track B; B-C7] Revokes all per-instance AppContainer ACEs and deletes
      ## the ephemeral AppContainer profile once the Job Object is empty.
      var sidStr = ""
      var profStr = ""
      var grants: ptr WinAcGrant
      withLock h.lock:
        if h.winAcSid != nil:
          sidStr = $h.winAcSid
          deallocShared(h.winAcSid)
          h.winAcSid = nil
        if h.winAcProfile != nil:
          profStr = $h.winAcProfile
          deallocShared(h.winAcProfile)
          h.winAcProfile = nil
        grants = h.winAcGrants
        h.winAcGrants = nil
      while grants != nil:
        let n = grants.next
        if grants.path != nil:
          if sidStr.len > 0:
            revokeAppContainerPath(sidStr, $grants.path)
          deallocShared(grants.path)
        freeShared(grants)
        grants = n
      if profStr.len > 0:
        deleteAppContainer(profStr)

  proc dropGroup*(g: GroupHost)

  proc freeHost(h: Host) =
    # [G711] First what may still call back with `subs` and `asyncs`.
    h.releaseRemoteAsyncs()
    h.abandonAsyncs()
    # None of these has a handler that can still begin: the ended host's releases
    # came before the last reference went. `forwardEvent` retains the host, and
    # from zero its drop would free it a second time.
    var rem = h.remotes
    h.remotes = nil
    while rem != nil:
      let n = rem.next
      if rem.binding.vtable != nil:
        rem.binding.vtable.release(addr rem.binding)
        rem.binding.vtable = nil
      freeShared(rem)
      rem = n
    if h.services != nil:
      freeShared(h.services)
    if h.listenerFd >= 0:
      discard fdClose(h.listenerFd)
    if h.systemFd >= 0:
      discard fdClose(h.systemFd)
    if h.endpointPath != nil:
      deallocShared(h.endpointPath)
    if h.systemPath != nil:
      deallocShared(h.systemPath)
    if h.runtimeId != nil:
      deallocShared(h.runtimeId)
    if h.memberModule != nil:
      deallocShared(h.memberModule)
    if h.memberInstance != nil:
      deallocShared(h.memberInstance)
    if h.group != nil:
      dropGroup(h.group)
      h.group = nil
    if h.sandboxBytes != nil:
      deallocShared(h.sandboxBytes)
    if h.sandboxArtifactPath != nil:
      deallocShared(h.sandboxArtifactPath)
    if h.sandboxStateDir != nil:
      deallocShared(h.sandboxStateDir)
    var rb = h.remoteBrokerPaths
    while rb != nil:
      let n = rb.next
      if rb.path != nil:
        deallocShared(rb.path)
      freeShared(rb)
      rb = n
    var d = h.dispatches
    while d != nil:
      let n = d.next
      d.frames.drainClose()
      freeShared(d)
      d = n
    h.outQ.drainClose()
    if h.lockFd.isValid:
      closeLock(h.lockFd)
      h.lockFd = InvalidHostLock
    when defined(windows):
      closeProcess(h.winProc)
      closeJob(h.winJob)
      cleanupWinSandbox(h)
    if h.daemonFd >= 0:
      discard fdClose(h.daemonFd)
    if h.hostFd >= 0:
      discard fdClose(h.hostFd)
    var p = h.subs
    while p != nil:
      let n = p.next
      p.nested.drainClose()
      freeShared(p)
      p = n
    h.lane0.drainClose()
    h.writer.deinitWriter()
    deinitCond(h.cond)
    deinitLock(h.lock)
    freeShared(h)
    when defined(lcnTestHooks):
      discard hostsFreed.fetchAdd(1)

  proc dropHost*(h: Host) =
    ## Gives up one reference; the last frees the host's descriptors.
    if h != nil and h.refs.fetchSub(1) == 1:
      freeHost(h)

  proc nextRequest*(h: Host): uint64 =
    h.nextId.fetchAdd(1) + 1

  func index*(h: Host): uint64 =
    ## [G273] Its number in hosted connection and endpoint ids.
    h.index

  proc noteEnd*(h: Host) =
    ## [P5 §0.4 item 2; G360] Runtime thread: the end of `h` reached the
    ## Runtime (`engine.hostEnded`). Kept on the host, so a new host of the
    ## same instance is never taken as ended.
    h.endHandled = true

  func endHandled*(h: Host): bool =
    ## Runtime thread: `noteEnd` was called for `h`.
    h.endHandled

  proc setTransport*(h: Host, transport: TransportConfig): Result[void, string] =
    ## [plan §2.8; part 4b-3.3] Before the spawn: the Transport limits the
    ## host's own I/O loop runs with, for a hosted consumer's connections and a
    ## hosted provider's endpoint alike (`transportInit`).
    let words = transportWords(transport)
    if words.len > MaxTransportWords:
      return err("the transport limits do not fit")
    for i, w in words:
      h.transport[i] = w
    h.transportLen = words.len
    ok()

  proc transportInit*(h: Host): seq[uint64] =
    ## What `init` carries as `transport`; empty when none was set.
    for i in 0 ..< h.transportLen:
      result.add(h.transport[i])

  proc setEndpoint*(
      h: Host, listener: cint, path, runtimeId: string, transport: TransportConfig
  ): Result[void, string] =
    ## [SPEC LOADER §5.3; RUN-0200; G273] Before the spawn: the endpoint the
    ## Runtime made for this hosted provider. The host gets a copy of
    ## `listener` as its fd 4, which is closed here once it is spawned; the
    ## caller keeps its own. `path`, `runtimeId` and `transport` go into
    ## `init` (`endpointInit`).
    ?h.setTransport(transport)
    let fd = dupFd(listener)
    if fd < 0:
      return err("the listener cannot be duplicated")
    h.listenerFd = fd
    h.endpointPath = sharedCString(path)
    h.runtimeId = sharedCString(runtimeId)
    ok()

  proc setSystem*(h: Host) =
    ## [G490] Before the realization: the host loads the marked Package Manager,
    ## so `init` carries `system` and the host accepts its reserved name.
    h.system = true

  proc setSandbox*(h: Host, pol: SandboxPolicy): Result[void, string] =
    ## [Track B; G280 option (a)] Attaches the compiled OS sandbox policy as a
    ## private handoff onto `h` before realization. Never appears in public
    ## Loader descriptors or records.
    var msg = LcnCarrierSandbox(
      id: 0'u64,
      artifact_path: "/",
      net_outbound_tcp: pol.netOutbound.tcp,
      net_outbound_udp: pol.netOutbound.udp,
      net_outbound_scope: uint8(ord(pol.netOutbound.scope)),
      net_listen_tcp: pol.netListen.tcp,
      net_listen_udp: pol.netListen.udp,
      net_listen_scope: uint8(ord(pol.netListen.scope)),
      process_spawn: pol.processSpawn,
      max_processes: pol.maxProcesses,
      max_memory_bytes: pol.maxMemoryBytes,
      max_open_files: pol.maxOpenFiles,
      max_file_size_bytes: pol.maxFileSizeBytes,
      max_cpu_seconds: pol.maxCpuSeconds,
    )
    if pol.fsRead.len > 0:
      msg.fs_read = Opt.some(pol.fsRead)
    if pol.fsWrite.len > 0:
      msg.fs_write = Opt.some(pol.fsWrite)
    if pol.resourceDir.len > 0:
      msg.resource_dir = Opt.some(pol.resourceDir)
    if pol.display:
      msg.display = Opt.some(true)
    if pol.netOutbound.tcpPorts.len > 0:
      msg.net_outbound_tcp_ports = Opt.some(pol.netOutbound.tcpPorts)
    if pol.netListen.tcpPorts.len > 0:
      msg.net_listen_tcp_ports = Opt.some(pol.netListen.tcpPorts)
    let encoded = ?encode(msg)
    if h.sandboxBytes != nil:
      deallocShared(h.sandboxBytes)
      h.sandboxBytes = nil
      h.sandboxLen = 0
    if encoded.len > 0:
      h.sandboxBytes = cast[ptr UncheckedArray[byte]](allocShared(encoded.len))
      copyMem(h.sandboxBytes, unsafeAddr encoded[0], encoded.len)
      h.sandboxLen = encoded.len
    h.sandboxed = true
    ok()

  func isSandboxed*(h: Host): bool =
    h != nil and h.sandboxed

  proc setSandboxPaths*(h: Host, artifactPath, stateDir: string) =
    if h == nil:
      return
    withLock h.lock:
      if h.sandboxArtifactPath != nil:
        deallocShared(h.sandboxArtifactPath)
      h.sandboxArtifactPath = sharedCString(artifactPath)
      if h.sandboxStateDir != nil:
        deallocShared(h.sandboxStateDir)
        h.sandboxStateDir = nil
      if stateDir.len > 0:
        h.sandboxStateDir = sharedCString(stateDir)

  proc sandboxMessage*(
      h: Host, artifactPath: string, stateDir: Opt[string]
  ): Result[LcnCarrierSandbox, string] =
    ## Builds the `lcn.carrier_sandbox` frame to send before `init`.
    if h == nil or not h.sandboxed or h.sandboxBytes == nil or h.sandboxLen == 0:
      return err("no sandbox policy attached to host")
    var bytes = newSeq[byte](h.sandboxLen)
    copyMem(addr bytes[0], h.sandboxBytes, h.sandboxLen)
    var msg = ?LcnCarrierSandbox.decode(bytes)
    msg.id = h.nextRequest()
    msg.artifact_path = artifactPath
    msg.state_dir = stateDir
    ok(msg)

  proc putRemoteBrokerPath(h: Host, link: uint64, path: string) =
    let node = createShared(RemoteBrokerPath)
    node.link = link
    node.path = sharedCString(path)
    withLock h.lock:
      node.next = h.remoteBrokerPaths
      h.remoteBrokerPaths = node

  proc takeRemoteBrokerPath(h: Host, link: uint64): Opt[string] =
    var found: ptr RemoteBrokerPath
    withLock h.lock:
      var p = addr h.remoteBrokerPaths
      while p[] != nil:
        if p[].link == link:
          found = p[]
          p[] = found.next
          break
        p = addr p[].next
    if found == nil:
      return Opt.none(string)
    let res = $found.path
    deallocShared(found.path)
    freeShared(found)
    Opt.some(res)

  proc setSystemEndpoint*(h: Host, listener: cint, path: string): Result[void, string] =
    ## [G492; TRN-0330, TRN-0333] Before the spawn, after `setSystem` and
    ## `setEndpoint`: the system-service endpoint the Runtime made. The host
    ## gets a copy of `listener` as its fd 6, closed here once it is spawned;
    ## the caller keeps its own. `path` goes into `init` (`systemEndpointInit`).
    if not h.system or h.endpointPath == nil:
      return err("only the marked Package Manager's provider host serves one")
    let fd = dupFd(listener)
    if fd < 0:
      return err("the listener cannot be duplicated")
    h.systemFd = fd
    h.systemPath = sharedCString(path)
    ok()

  proc systemEndpointInit*(h: Host): Opt[string] =
    ## [G492] What `init` carries as `system_endpoint`; none for every other host.
    if h.systemPath == nil:
      return Opt.none(string)
    Opt.some($h.systemPath)

  proc systemInit*(h: Host): bool =
    ## [G490] Whether `init` carries `system`.
    h.system

  proc endpointInit*(
      h: Host
  ): Opt[tuple[path, runtimeId: string, transport: seq[uint64]]] =
    ## [SPEC LOADER §5.3] What `init` carries for a hosted provider; none for
    ## a consumer-only host.
    if h.endpointPath == nil:
      return Opt.none(tuple[path, runtimeId: string, transport: seq[uint64]])
    var words: seq[uint64]
    for i in 0 ..< h.transportLen:
      words.add(h.transport[i])
    Opt.some((path: $h.endpointPath, runtimeId: $h.runtimeId, transport: words))

  proc alive(ctx: pointer): bool {.nimcall.} =
    let h = cast[Host](ctx)
    withLock h.lock:
      result = not h.confirmed and not h.carrierDown

  proc ended*(h: Host): bool =
    ## Its end is confirmed.
    withLock h.lock:
      result = h.confirmed

  when defined(lcnTestHooks):
    # [plan §2.7] The carrier trace: every frame, both ways, is counted, and
    # so is each one holding any of the markers a test set, so a test shows
    # that no payload crosses.
    const MaxMarkers = 8
    var traceLock: Lock
    var markers: array[MaxMarkers, array[64, byte]]
    var markerLens: array[MaxMarkers, int]
    var markerCount: int
    var tracedFrames, tracedHits: Atomic[int]
    initLock(traceLock)

    proc traceMarkers*(marks: openArray[seq[byte]]) =
      ## Starts counting afresh with `marks` (at most 8, each at most 64
      ## bytes); none stops.
      withLock traceLock:
        markerCount = 0
        for m in marks:
          if markerCount < MaxMarkers and m.len > 0 and m.len <= 64:
            for i, b in m:
              markers[markerCount][i] = b
            markerLens[markerCount] = m.len
            inc markerCount
        tracedFrames.store(0)
        tracedHits.store(0)

    proc traced*(): tuple[frames, hits: int] =
      (tracedFrames.load, tracedHits.load)

    # [DECISIONS I92] The patterns an audit build of the host scans released
    # blocks for, sent in `init` to every host spawned while they are set.
    var auditPatterns: seq[seq[byte]] ## under `traceLock`

    proc setWipeAudit*(patterns: openArray[seq[byte]]) =
      ## None: hosts spawned from now on are not armed. The patterns set
      ## before are zeroed: a test's armed scan would find them released.
      withLock traceLock:
        {.cast(gcsafe).}:
          for p in auditPatterns.mitems:
            if p.len > 0:
              zeroMem(addr p[0], p.len)
          auditPatterns = @patterns

    proc wipeAuditInit*(): seq[seq[byte]] =
      withLock traceLock:
        {.cast(gcsafe).}:
          result = auditPatterns

    # [G1114] The identifier the Loader sends in `hello` in place of this
    # build's, so a test meets a Module Host that refuses the protocol.
    var helloOverride: string ## under `traceLock`

    proc setHelloProtocolForTests*(protocol: string) =
      ## Empty: this build's identifier again.
      withLock traceLock:
        {.cast(gcsafe).}:
          helloOverride = protocol

    proc helloProtocolForTests*(): string =
      withLock traceLock:
        {.cast(gcsafe).}:
          result = helloOverride

    proc holds(f: openArray[byte], m: openArray[byte]): bool =
      if m.len == 0 or m.len > f.len:
        return false
      for i in 0 .. f.len - m.len:
        var same = true
        for j in 0 ..< m.len:
          if f[i + j] != m[j]:
            same = false
            break
        if same:
          return true
      false

    proc trace(f: openArray[byte]) =
      var hit = false
      withLock traceLock:
        if markerCount == 0:
          return
        for i in 0 ..< markerCount:
          if f.holds(markers[i].toOpenArray(0, markerLens[i] - 1)):
            hit = true
      discard tracedFrames.fetchAdd(1)
      if hit:
        discard tracedHits.fetchAdd(1)

  proc sendMsg*(h: Host, m: LcnCarrierMessage): Result[void, string] =
    ## One message to the host; an error once its carrier is down.
    if not alive(h):
      return err("the Module Host has ended")
    when defined(lcnTestHooks):
      if m.kind == LcnCarrierMessageKind.lcn_Carrier_init and
          m.arm_lcn_Carrier_init.wipe_audit.isSome:
        # [DECISIONS I92] The trace exempts exactly `init.wipe_audit`, the
        # patterns an audit host is armed with: the rest of the init is
        # traced. The copy's patterns are zeroed before it is dropped.
        var t = m.arm_lcn_Carrier_init
        for p in t.wipe_audit.get.mitems:
          if p.len > 0:
            zeroMem(addr p[0], p.len)
        t.wipe_audit = Opt.none(seq[seq[byte]])
        let f = frameOf(toMessage(t))
        if f.isOk:
          trace(f.get)
      else:
        let f = frameOf(m)
        if f.isOk:
          trace(f.get)
    h.writer.send(m, alive, h)

  when defined(posix):
    proc sendMsgWithFd*(
        h: Host, m: LcnCarrierMessage, passFd: cint
    ): Result[void, string] =
      if not alive(h):
        return err("the Module Host has ended")
      let f = ?frameOf(m)
      when defined(lcnTestHooks):
        trace(f)
      h.writer.sendFrameWithFd(f, passFd, alive, h)

    proc openHostChannel*(
        initiator, target: Host,
        channel, initModule, initInstance, targetModule, targetInstance: string,
    ): Result[void, string] =
      ## [G1129, G1130; C2-C2] Creates one AF_UNIX SOCK_STREAM O_CLOEXEC pair
      ## and delivers one end to each running Module Host over its carrier via
      ## SCM_RIGHTS (under CarrierWriter.lock). Both parent descriptors are
      ## closed unconditionally, including on partial send failure.
      if initiator == nil or target == nil or initiator == target:
        return err("invalid host channel endpoints")
      var sv: array[2, cint] = [-1'i32, -1'i32]
      if socketPair(addr sv) != 0:
        return err("host channel socketpair failed")
      let toTarget = toMessage(
        LcnCarrierChannelOpen(
          channel: channel, peer_module: initModule, peer_instance: initInstance
        )
      )
      let r1 = target.sendMsgWithFd(toTarget, sv[0])
      discard fdClose(sv[0])
      if r1.isErr:
        discard fdClose(sv[1])
        return err("deliver channel to target failed: " & r1.error)
      let toInitiator = toMessage(
        LcnCarrierChannelOpen(
          channel: channel, peer_module: targetModule, peer_instance: targetInstance
        )
      )
      let r2 = initiator.sendMsgWithFd(toInitiator, sv[1])
      discard fdClose(sv[1])
      if r2.isErr:
        return err("deliver channel to initiator failed: " & r2.error)
      ok()

  else:
    proc openHostChannel*(
        initiator, target: Host,
        channel, initModule, initInstance, targetModule, targetInstance: string,
    ): Result[void, string] =
      err("host channels are only supported on POSIX")

  # Test hooks ------------------------------------------------------------------------------

  when defined(lcnTestHooks):
    const MaxEndRecords = 512

    type EndRecord = object ## plain values: written by the supervision thread
      exited, terminated, released, orderly, byRuntime: bool
      status: int
      reason, lost: FixedText

    var ordersGiven, ordersWritten: Atomic[int]
      ## [P3 §12.2] lane-2 orders given to the hosts' senders, and written

    proc hostOrdersWrittenForTests*(): bool =
      ## Every lane-2 order given to a host's sender so far is written to its
      ## carrier (or dropped with its host).
      ordersWritten.load == ordersGiven.load

    type JoinGateForTests* = proc(instance: cstring) {.nimcall, gcsafe, raises: [].}
    var joinGate: Atomic[pointer]

    proc setJoinGateForTests*(gate: JoinGateForTests) =
      ## [G1465] Runs in each hosted start, before it joins or spawns the host, on the
      ## Loader's thread. A test holds one start there until another came, or was stopped
      ## [G1437].
      joinGate.store(cast[pointer](gate))

    proc joinGateForTests*(instance: string) =
      let gate = joinGate.load
      if gate != nil:
        cast[JoinGateForTests](gate)(cstring(instance))

    var helloGate: Atomic[pointer]

    proc setHelloGateForTests*(gate: JoinGateForTests) =
      ## [G1436] Runs in each hosted start on the Loader's thread, when the host is there
      ## and nothing was sent to it. A test brings an order at that moment.
      helloGate.store(cast[pointer](gate))

    proc helloGateForTests*(instance: string) =
      let gate = helloGate.load
      if gate != nil:
        cast[JoinGateForTests](gate)(cstring(instance))

    var initGate: Atomic[pointer]

    proc setInitGateForTests*(gate: JoinGateForTests) =
      ## [G1436] Runs in each hosted start on the Loader's thread, after its last look at
      ## the cancellation and before `init` is written.
      initGate.store(cast[pointer](gate))

    proc initGateForTests*(instance: string) =
      let gate = initGate.load
      if gate != nil:
        cast[JoinGateForTests](gate)(cstring(instance))

    var lockGate: Atomic[pointer]

    proc setLockGateForTests*(gate: JoinGateForTests) =
      ## [G1525] Runs in each hosted start on the Loader's thread, before it asks the
      ## Runtime to store the lock of the host that it joined; never when it need not ask.
      lockGate.store(cast[pointer](gate))

    proc lockGateForTests*(instance: string) =
      let gate = lockGate.load
      if gate != nil:
        cast[JoinGateForTests](gate)(cstring(instance))

    var hookLock: Lock
    var heldHosts, brokenHosts: array[64, uint] ## [plan §2.3] under `hookLock`
    var holdingAll: bool ## [plan §2.3] under `hookLock`: every host's end is held
    var endRecords: ptr UncheckedArray[EndRecord]
    var endCount: int
    initLock(hookLock)
    endRecords = cast[ptr UncheckedArray[EndRecord]](allocShared0(
      sizeof(EndRecord) * MaxEndRecords
    ))

    proc mark(list: var array[64, uint], h: Host, on: bool) =
      let k = cast[uint](h)
      for x in list.mitems:
        if on and x == 0:
          x = k
          return
        if not on and x == k:
          x = 0
          return

    proc marked(list: array[64, uint], h: Host): bool =
      let k = cast[uint](h)
      for x in list:
        if x == k:
          return true
      false

    proc testHeld(h: Host): bool =
      withLock hookLock:
        result = (holdingAll or heldHosts.marked(h)) and not h.sup.closing.load

    proc testBreak(h: Host): bool =
      withLock hookLock:
        result = brokenHosts.marked(h)
        if result:
          brokenHosts.mark(h, false)

    proc recordEnd(e: HostEnd) =
      withLock hookLock:
        if endCount < MaxEndRecords:
          endRecords[endCount] = EndRecord(
            exited: e.exited,
            terminated: e.terminated,
            released: e.released,
            orderly: e.orderly,
            byRuntime: e.byRuntime,
            status: e.status,
            reason: clipText(e.reason),
            lost: clipText(e.carrierLost),
          )
          inc endCount

    proc holdEnd*(h: Host, hold: bool) =
      ## [plan §2.3] Delays (or releases) the confirmation of `h`'s end.
      withLock hookLock:
        heldHosts.mark(h, hold)
      h.sup.wakeUp()

    proc holdEnds*(hold: bool) =
      ## [plan §2.3] Delays (or releases) the confirmation of every host's end,
      ## those not yet spawned included; `holdEnd` on one of them wakes its
      ## supervision.
      withLock hookLock:
        holdingAll = hold

    proc breakCarrier*(h: Host) =
      ## [plan §2.3] The next frame from `h` is treated as malformed.
      withLock hookLock:
        brokenHosts.mark(h, true)

    var killHeld: array[64, uint] ## [G360] under `hookLock`

    proc testKillHeld(h: Host): bool =
      withLock hookLock:
        result = killHeld.marked(h)

    proc holdKill*(h: Host, hold: bool) =
      ## [P5 §3.1 item 4; IMPL-DECISION G360] Defers the kill `terminate`
      ## sends `h`, so its carrier outlives a termination the Runtime ordered;
      ## released, a deferred kill is sent.
      withLock hookLock:
        killHeld.mark(h, hold)
      if not hold:
        when defined(posix):
          var pid: cint = -1
          withLock h.lock:
            if h.terminating and h.spawned and not h.confirmed:
              pid = h.pid
          if pid > 0 and signalGroup(pid, SIGKILL) == gsRefused:
            refusedSignal(pid, "a held kill")
        elif defined(windows):
          var job: WinJob
          withLock h.lock:
            if h.terminating and h.spawned and not h.confirmed:
              job = h.winJob
          if job.handle != 0'u64:
            discard terminateJob(job, WinTerminatedExitCode)
        h.sup.wakeUp()

    var dropListener: Atomic[bool]

    proc dropNextListener*() =
      ## [plan §4.3 P-4] The next host spawned with a listener gets none on
      ## fd 4, as if the transfer were lost.
      dropListener.store(true)

    proc hostEnds*(): seq[HostEnd] =
      ## [plan §2.3] Every end confirmed in this process, in order.
      withLock hookLock:
        for i in 0 ..< endCount:
          let r = endRecords[i]
          result.add(
            HostEnd(
              exited: r.exited,
              status: r.status,
              terminated: r.terminated,
              released: r.released,
              orderly: r.orderly,
              byRuntime: r.byRuntime,
              reason: $r.reason,
              carrierLost: $r.lost,
            )
          )

    proc pidOf*(h: Host): int =
      withLock h.lock:
        result = int(h.pid)

  # Spawning --------------------------------------------------------------------------------

  when defined(windows):
    proc winSpawnHostProc*(
        program: string,
        env: openArray[string],
        carrier: cint,
        listener: cint = -1,
        lock: HostLock = InvalidHostLock,
        args = Opt.none(seq[string]),
        system: cint = -1,
        job = WinJob(),
    ): Result[WinSpawnedProcess, string] =
      if not unixStreamSupported():
        return err("unix-stream is not supported on this Windows build (§8.2.1)")
      let rh = ?duplicateRuntimeHandle(inherit = true)
      defer:
        discard winCloseHandle(uint(rh))
      var argv: seq[string] = @[program]
      if args.isSome:
        for a in args.get:
          argv.add(a)
        argv.add("--parent-handle=" & $rh)
      else:
        argv.add(ParentFlag & $getCurrentProcessId())
        argv.add("--parent-handle=" & $rh)
      var handles: seq[uint64] = @[rh]
      if carrier >= 0:
        argv.add("--carrier=" & $uint64(carrier))
        handles.add(uint64(carrier))
      if listener >= 0:
        argv.add("--listener=" & $uint64(listener))
        handles.add(uint64(listener))
      if lock.isValid:
        argv.add("--lock=" & $uint64(lock))
        handles.add(uint64(lock))
      if system >= 0:
        argv.add("--system=" & $uint64(system))
        handles.add(uint64(system))
      let cmdline = quoteShellCommand(argv)
      spawnProcessEx(
        program,
        cmdline,
        env,
        inheritEnv = false,
        handles,
        job = job,
        useStdHandles = true,
        extraFlags = childConsoleFlags(),
      )

    proc winSpawnSandboxHostProc(
        program: string,
        env: openArray[string],
        carrier: cint,
        listener: cint,
        lock: HostLock,
        system: cint,
        job: WinJob,
        acSid: string,
        allowNetOutbound, allowNetListen, allowSpawn: bool,
    ): Result[WinSpawnedProcess, string] =
      if not unixStreamSupported():
        return err("unix-stream is not supported on this Windows build (§8.2.1)")
      let rh = ?duplicateRuntimeHandle(inherit = true)
      defer:
        discard winCloseHandle(uint(rh))
      var argv: seq[string] = @[
        program,
        ParentFlag & $getCurrentProcessId(),
        "--parent-handle=" & $rh,
        SandboxFlag,
      ]
      var handles: seq[uint64] = @[rh]
      if carrier >= 0:
        argv.add("--carrier=" & $uint64(carrier))
        handles.add(uint64(carrier))
      if listener >= 0:
        argv.add("--listener=" & $uint64(listener))
        handles.add(uint64(listener))
      if lock.isValid:
        argv.add("--lock=" & $uint64(lock))
        handles.add(uint64(lock))
      if system >= 0:
        argv.add("--system=" & $uint64(system))
        handles.add(uint64(system))
      let cmdline = quoteShellCommand(argv)
      spawnSandboxProcessEx(
        program,
        cmdline,
        env,
        handles,
        job = job,
        acSid = acSid,
        allowNetOutbound = allowNetOutbound,
        allowNetListen = allowNetListen,
        allowSpawn = allowSpawn,
        extraFlags = childConsoleFlags(),
      )

  proc spawnProcess*(
      program: string,
      env: openArray[string],
      carrier: cint,
      listener: cint = -1,
      lock: HostLock = InvalidHostLock,
      args = Opt.none(seq[string]),
      system: cint = -1,
  ): Result[int, string] =
    ## [IMPL] One process started as a host is (`hostspawn.c` on POSIX,
    ## `spawnProcessEx` with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` on Windows):
    ## the carrier on fd 3 (or `--carrier=<h>`), `env` its whole environment.
    ## The caller reaps it. The supervision thread spawns hosts with it; the
    ## host suites, their own children. `args` follow the program's name; by
    ## default `--parent=<this process>` (G264, amended 2026-11-21), and only
    ## the host suites pass others.
    when defined(posix):
      let given = args.valueOr:
        @[ParentFlag & $getpid()]
      var argv = newSeq[cstring](given.len + 2)
      argv[0] = cstring(ProgramName)
      for i in 0 ..< given.len:
        argv[i + 1] = cstring(given[i]) # into `given`, not a loop copy
      var envp = newSeq[cstring](env.len + 1)
      for i, e in env:
        envp[i] = cstring(e)
      var pid: cint
      let r = lcnHostSpawn(
        cstring(program),
        cast[cstringArray](addr argv[0]),
        cast[cstringArray](addr envp[0]),
        carrier,
        listener,
        lock,
        system,
        addr pid,
      )
      if r != 0:
        return err(spawnErrorText(r))
      ok(int(pid))
    elif defined(windows):
      var wp = ?winSpawnHostProc(program, env, carrier, listener, lock, args, system)
      let pid = int(wp.pid)
      closeProcess(wp)
      ok(pid)
    else:
      err("hosted placement is not supported on this platform")

  proc startThreads(s: HostSupervisor): Result[void, string]

  proc spawn*(
      h: Host, listener: cint = -1, lock: HostLock = InvalidHostLock
  ): Result[void, string] =
    ## [plan §2.3; R5] The host process, with the carrier on fd 3 (or
    ## `--carrier=<h>`) and, when given, the listener on fd 4 (`--listener=<h>`)
    ## and the restart lock on fd 5 (`--lock=<h>`). The host's end of the
    ## carrier is closed here, so the host holds the only copy.
    let s = h.sup
    if s.closing.load:
      return err("the Runtime is closing")
    withLock h.lock:
      if h.terminating:
        return err("the Module Host was ended before it started")
    ?s.startThreads()
    var req = SpawnReq(
      h: h,
      listener: (if listener >= 0: listener else: h.listenerFd),
      lock: (if lock.isValid: lock else: h.lockFd),
      system: h.systemFd,
    )
    when defined(lcnTestHooks):
      if req.listener >= 0 and dropListener.exchange(false):
        req.listener = -1
    withLock s.lock:
      if s.closing.load:
        return err("the Runtime is closing")
      req.next = s.spawns
      s.spawns = addr req
    s.wakeUp()
    withLock s.lock:
      while not req.done:
        wait(s.spawned, s.lock)
    discard fdClose(h.hostFd)
    h.hostFd = -1
    if h.lockFd.isValid:
      # [G275] The host's fd 5 / `--lock` holds the lock now.
      closeLock(h.lockFd)
      h.lockFd = InvalidHostLock
    if h.listenerFd >= 0:
      # [RUN-0200] The host's fd 4 / `--listener` is its copy; the Runtime keeps its own.
      discard fdClose(h.listenerFd)
      h.listenerFd = -1
    if h.systemFd >= 0:
      # [G492] So is its fd 6 / `--system`.
      discard fdClose(h.systemFd)
      h.systemFd = -1
    if req.rc != 0:
      when defined(posix):
        return err("the Module Host cannot be started: " & spawnErrorText(req.rc))
      elif defined(windows):
        return err("the Module Host cannot be started: " & $req.errText)
    ok()

  proc terminateGroup*(
    g: GroupHost,
    reason: string,
    offender: Host = nil,
    byRuntime = false,
    operatorGroupStop = false,
  )

  proc terminate*(h: Host, reason: string, byRuntime = false): bool {.discardable.} =
    ## [SPEC RUNTIME l.633; G61] Ends the host's process group (Windows: Job
    ## Object); idempotent, returns at once. `awaitEnd` waits for the
    ## confirmation. `byRuntime` [R7 (d)]: the Runtime ends it at a deadline or
    ## after its Loader's loss, also when the host is already ending for another
    ## reason.
    ##
    ## [AMEND RUNTIME §9.3.19, §10.2; C3-C4] For a host-group member, terminates
    ## the shared group Module Host process group with `offender = h`, so `h`
    ## gets `byRuntime` while peer members receive `endedBecauseOfPeer = true`.
    var grp: GroupHost = nil
    withLock h.lock:
      grp = h.group
    if grp != nil:
      terminateGroup(grp, reason, offender = h, byRuntime = byRuntime)
      return false
    when defined(posix):
      var pid: cint = -1
    elif defined(windows):
      var job: WinJob
    withLock h.lock:
      if h.confirmed:
        return false
      if byRuntime and not h.carrierDown:
        h.byRuntime = true
      result = not h.spawned
      if h.terminating:
        return
      h.terminating = true
      h.termReason = clipText(reason)
      if h.spawned:
        when defined(posix):
          pid = h.pid
        elif defined(windows):
          job = h.winJob
    when defined(lcnTestHooks):
      if testKillHeld(h):
        when defined(posix):
          pid = -1 # `holdKill` sends it
        elif defined(windows):
          job = WinJob()
    when defined(posix):
      if pid > 0 and signalGroup(pid, SIGKILL) == gsRefused:
        refusedSignal(pid, "terminate")
    elif defined(windows):
      if job.handle != 0'u64:
        discard terminateJob(job, WinTerminatedExitCode)
    h.sup.wakeUp()

  proc endOf(h: Host): HostEnd =
    ## Under `h.lock`, once confirmed.
    when defined(posix):
      let st = h.waitStatus
      if WIFEXITED(st):
        result.exited = true
        result.status = int(WEXITSTATUS(st))
      elif WIFSIGNALED(st):
        result.status = int(WTERMSIG(st))
    elif defined(windows):
      if (h.winExitCode and 0x80000000'u32) == 0'u32:
        result.exited = true
        result.status = int(h.winExitCode)
      else:
        result.exited = false
        result.status = int(h.winExitCode)
    result.terminated = h.terminating
    result.reason = $h.termReason
    result.released = h.released
    result.orderly = h.orderly
    result.byRuntime = h.byRuntime
    result.endedBecauseOfPeer = h.endedBecauseOfPeer
    result.operatorStopped = h.operatorStopped
    result.memberAlone = h.memberAlone
    if h.group != nil:
      if h.group.name != nil:
        result.groupName = $h.group.name
      result.groupGen = h.group.generation
      if h.group.operatorStopped:
        result.operatorStopped = true
    result.carrierLost = $h.lostReason

  proc awaitEnd*(h: Host): HostEnd =
    ## Blocks until the end is confirmed and no Runtime Control request of the
    ## host is still running; none is admitted after. A host never spawned has
    ## nothing to end.
    withLock h.lock:
      if not h.spawned:
        h.confirmed = true
        h.closedOps = true
        return HostEnd()
      while not h.confirmed or h.ops > 0:
        wait(h.cond, h.lock)
      h.closedOps = true
      result = h.endOf()

  proc retainGroup*(g: GroupHost) =
    if g != nil:
      discard g.refs.fetchAdd(1)

  proc freeGroup(g: GroupHost) =
    if g.name != nil:
      deallocShared(g.name)
    if g.lockName != nil:
      deallocShared(g.lockName)
    if g.lockFd.isValid:
      closeLock(g.lockFd)
      g.lockFd = InvalidHostLock
    when defined(windows):
      closeProcess(g.winProc)
      closeJob(g.winJob)
    if g.hostCtlFd >= 0:
      discard fdClose(g.hostCtlFd)
    g.ctlWriter.closeWriter()
    g.daemonCtlFd = -1
    g.ackCh.drainClose()
    deinitCond(g.cond)
    deinitLock(g.lock)
    deinitLock(g.joinLock)
    freeShared(g)

  proc dropGroup*(g: GroupHost) =
    if g != nil and g.refs.fetchSub(1) == 1:
      freeGroup(g)

  proc lockStored*(h: Host): bool =
    ## [IMPL-DECISION G1525] On the Loader's thread, which holds no lock here and has
    ## joined `h` to a group host: asks the Runtime to store the name of that host's lock
    ## for the member, and waits for its answer. False when it did not store it, or the
    ## start is over. The Runtime thread answers always: it does not leave while a hosted
    ## start runs (`busy`), and it never waits for the Loader.
    let s = h.sup
    if s.onLock == nil:
      return false
    withLock h.lock:
      h.lockAnswer = laNone # the answer to this question, not to an earlier one
    s.onLock(s.onLockCtx, h)
    withLock h.lock:
      while h.lockAnswer == laNone:
        wait(h.cond, h.lock)
      result = h.lockAnswer == laStored

  proc answerLock*(h: Host, stored: bool) =
    ## [IMPL-DECISION G1525] The Runtime thread's answer to `lockStored`.
    withLock h.lock:
      h.lockAnswer = (if stored: laStored else: laRefused)
      broadcast(h.cond)

  proc initSent*(h: Host): bool =
    ## [G1436] The Loader has written `init`: the module's initialization may run.
    withLock h.lock:
      result = h.ordersOpen

  proc hostGroup*(h: Host): GroupHost =
    if h == nil:
      return nil
    withLock h.lock:
      result = h.group

  proc groupPid*(g: GroupHost): cint =
    if g == nil:
      return -1
    withLock g.lock:
      result = g.pid

  proc groupLockName*(g: GroupHost): string =
    if g == nil or g.lockName == nil:
      return ""
    $g.lockName

  proc groupGeneration*(g: GroupHost): uint64 =
    if g == nil:
      return 0
    g.generation

  proc isGroupConfirmed*(g: GroupHost): bool =
    if g == nil:
      return true
    withLock g.lock:
      result = g.confirmed

  proc isGroupGone*(g: GroupHost): bool =
    ## True once `reapGroupStep` has confirmed the OS process group is dead and
    ## `confirmGroup` has latched `hostGone` (strictly BEFORE any member's
    ## `onEnd` / `hgeHostEnded` is delivered to the Runtime), or once
    ## `confirmed` is true (including spawn-failure paths).
    if g == nil:
      return true
    withLock g.lock:
      result = g.hostGone or g.confirmed

  proc awaitEndGroup*(g: GroupHost) =
    ## [AMEND LOADER §6.1, §9] Blocks until the group Module Host process group
    ## is reaped and `kill(-pgid, 0) == ESRCH`.
    if g == nil:
      return
    withLock g.lock:
      if not g.spawned and g.confirmed:
        return
      while not g.confirmed:
        wait(g.cond, g.lock)

  proc terminateGroup*(
      g: GroupHost,
      reason: string,
      offender: Host = nil,
      byRuntime = false,
      operatorGroupStop = false,
  ) =
    ## [AMEND LOADER §9, RUNTIME §9.3.19; C3-C4; G1248 D2-C2] Terminates the
    ## group Module Host process group; when `operatorGroupStop` is true, marks
    ## ALL live members `byRuntime = true, endedBecauseOfPeer = false,
    ## operatorStopped = true` so operator-requested `stop-group --force` ends
    ## every member cleanly in `msUnloaded` (never `msError`). Otherwise marks
    ## `offender` with `byRuntime` and all peer bystanders with
    ## `endedBecauseOfPeer = true` (`byRuntime = false`).
    if g == nil:
      return
    let s = g.sup
    when defined(posix):
      var pid: cint = -1
    elif defined(windows):
      var job: WinJob
    withLock s.lock:
      withLock g.lock:
        if g.confirmed:
          return
        g.ending = true
        g.detached = true
        if operatorGroupStop:
          g.operatorStopped = true
        if offender != nil and g.offender == nil:
          g.offender = offender
        var m = g.members
        while m != nil:
          withLock m.lock:
            if not m.confirmed:
              m.terminating = true
              m.termReason = clipText(reason)
              if operatorGroupStop:
                m.byRuntime = true
                m.endedBecauseOfPeer = false
                m.operatorStopped = true
              elif byRuntime:
                if offender != nil and m == offender:
                  m.byRuntime = true
                else:
                  m.endedBecauseOfPeer = true
                  m.byRuntime = false
          m = m.groupNext
        if not g.terminating:
          g.terminating = true
          g.termReason = clipText(reason)
        when defined(posix):
          if g.pid > 0:
            pid = g.pid
        elif defined(windows):
          if g.winJob.handle != 0'u64:
            job = g.winJob
      broadcast(g.cond)
    when defined(posix):
      if pid > 0 and signalGroup(pid, SIGKILL) == gsRefused:
        refusedSignal(pid, "terminateGroup")
    elif defined(windows):
      if job.handle != 0'u64:
        discard terminateJob(job, WinTerminatedExitCode)
    s.wakeUp()

  proc activeGroupLockName*(s: HostSupervisor, groupName: string): Opt[string] =
    ## Returns the lock filename of the currently active (non-ending) GroupHost
    ## for `groupName`, if one is already live; used by Runtime to persist
    ## `group_locks` before spawning/joining (C3-C7).
    if s == nil:
      return Opt.none(string)
    withLock s.lock:
      var g = s.groups
      while g != nil:
        withLock g.lock:
          if g.name != nil and $g.name == groupName and not g.ending and not g.detached and
              not g.confirmed:
            return Opt.some($g.lockName)
        g = g.next
    Opt.none(string)

  proc newGroupLockName*(): string =
    ## [C3-C7] Unique lock filename `<work_dir>/hosts/grp-<32hex>.lock`.
    var rnd: array[16, byte]
    discard urandom(rnd)
    result = "grp-"
    for b in rnd:
      result.add(toHex(int(b), 2).toLowerAscii)
    result.add(".lock")

  proc unlinkMemberFromGroup(g: GroupHost, h: Host): (bool, bool) =
    ## Must be called under `s.lock` -> `g.lock`. Returns `(removed, becameEmpty)`.
    var p = addr g.members
    while p[] != nil:
      if p[] == h:
        p[] = h.groupNext
        h.groupNext = nil
        if g.liveMembers > 0:
          dec g.liveMembers
        let becameEmpty = g.liveMembers == 0 and not g.ending
        if becameEmpty:
          g.ending = true
          g.detached = true
          g.shut = true
        return (true, becameEmpty)
      p = addr p[].groupNext
    (false, false)

  proc unlistHost(s: HostSupervisor, h: Host): bool =
    ## Removes `h` from `s.hosts` under `s.lock`; returns true if it was listed.
    withLock s.lock:
      var p = addr s.hosts
      while p[] != nil:
        if p[] == h:
          p[] = h.next
          h.next = nil
          h.listed = false
          return true
        p = addr p[].next
    false

  proc joinOrSpawnGroup*(
      s: HostSupervisor,
      groupName: string,
      programIdx: int,
      workDir: string,
      lockFileName: string,
      h: Host,
      module, instance: string,
      outLockName: var string,
  ): Result[GroupHost, string] =
    ## [AMEND LOADER §6.1, §11; C3-C6, C3-C7; G1311-G1312] Atomically joins an
    ## existing live `GroupHost` for `groupName` OR spawns a fresh `--group`
    ## Module Host, then transfers `h`'s carrier (and optional listener) via
    ## SCM_RIGHTS (POSIX) or `WSADuplicateSocketW` (Windows).
    when not (defined(posix) or defined(windows)):
      return err("host groups are only supported on POSIX and Windows platforms")
    else:
      if s == nil or s.closing.load:
        return err("the Runtime is closing")
      withLock h.lock:
        if h.terminating:
          return err("the Module Host was ended before it started")
      ?s.startThreads()
      h.memberModule = sharedCString(module)
      h.memberInstance = sharedCString(instance)
      for retryIdx in 0 ..< 4:
        var g: GroupHost = nil
        var needSpawn = false
        var memberSeq: uint64 = 0
        let lockName =
          if retryIdx == 0 and lockFileName.len > 0:
            lockFileName
          else:
            newGroupLockName()

        withLock s.lock:
          if s.closing.load:
            return err("the Runtime is closing")
          var cur = s.groups
          while cur != nil:
            withLock cur.lock:
              if cur.name != nil and $cur.name == groupName and not cur.ending and
                  not cur.detached and not cur.confirmed:
                g = cur
                inc g.liveMembers
                inc g.nextMemberSeq
                memberSeq = g.nextMemberSeq
                withLock h.lock:
                  h.group = g
                  h.memberSeq = memberSeq
                retainGroup(g) # for h.group
                retainGroup(g) # for caller return
                retain(h) # for g.members list
                h.groupNext = g.members
                g.members = h
                outLockName = $g.lockName
                break
            cur = cur.next

          if g == nil:
            # Spawn a fresh GroupHost; allocate & register under `s.lock` so a
            # concurrent joiner sees `g` and waits for `g.spawned` (Rule 12).
            # If the hint `lockName` belongs to an ending GroupHost still in
            # `s.groups` (join raced the old host's exit), use a fresh lock name!
            var spawnLockName = lockName
            var gScan = s.groups
            while gScan != nil:
              if gScan.lockName != nil and $gScan.lockName == spawnLockName:
                spawnLockName = newGroupLockName()
                break
              gScan = gScan.next
            let (lo, lfd) = takeGroupLock(workDir, spawnLockName)
            if lo != loTaken:
              return err("cannot acquire host group restart lock " & spawnLockName)
            var ctlFds: array[2, cint]
            when defined(posix):
              let sr = socketPair(addr ctlFds)
              if sr < 0 or setNonblock(ctlFds[0]) < 0:
                closeLock(lfd)
                if sr >= 0:
                  discard fdClose(ctlFds[0])
                  discard fdClose(ctlFds[1])
                return err("cannot create group control socketpair")
            elif defined(windows):
              let pairRes = createCarrierPair($s.carrierDir)
              if pairRes.isErr:
                closeLock(lfd)
                return err("cannot create group control socketpair: " & pairRes.error)
              ctlFds = pairRes.get
              if setNonblock(ctlFds[0]) < 0:
                closeLock(lfd)
                discard fdClose(ctlFds[0])
                discard fdClose(ctlFds[1])
                return err("cannot make group control socket non-blocking")
            g = createShared(GroupHostObj)
            g.sup = s
            g.refs.store(1) # supervision list ref
            initLock(g.lock)
            initCond(g.cond)
            initLock(g.joinLock)
            g.name = sharedCString(groupName)
            g.lockName = sharedCString(spawnLockName)
            g.generation = s.nextGroupGen.fetchAdd(1) + 1
            g.program = programIdx
            g.pid = -1
            g.daemonCtlFd = ctlFds[0]
            g.hostCtlFd = ctlFds[1]
            g.ctlWriter.initWriter(ctlFds[0])
            g.lockFd = lfd
            g.ackCh.open()
            g.liveMembers = 1
            g.nextMemberSeq = 1
            memberSeq = 1
            withLock h.lock:
              h.group = g
              h.memberSeq = memberSeq
            retainGroup(g) # for h.group
            retainGroup(g) # for caller return
            retain(h) # for g.members
            h.groupNext = nil
            g.members = h
            g.next = s.groups
            s.groups = g
            outLockName = spawnLockName
            needSpawn = true

        if needSpawn:
          var req = GroupSpawnReq(g: g, lock: g.lockFd)
          withLock s.lock:
            if s.closing.load:
              g.ending = true
              g.detached = true
              g.hostGone = true
              g.confirmed = true
              broadcast(g.cond)
              dropGroup(g)
              if h.hostFd >= 0:
                discard fdClose(h.hostFd)
                h.hostFd = -1
              if h.listenerFd >= 0:
                discard fdClose(h.listenerFd)
                h.listenerFd = -1
              return err("the Runtime is closing")
            req.next = s.groupSpawns
            s.groupSpawns = addr req
          s.wakeUp()
          withLock s.lock:
            while not req.done:
              wait(s.spawned, s.lock)
          if g.hostCtlFd >= 0:
            discard fdClose(g.hostCtlFd)
            g.hostCtlFd = -1
          if g.lockFd.isValid:
            closeLock(g.lockFd)
            g.lockFd = InvalidHostLock
          if req.rc != 0:
            withLock s.lock:
              withLock g.lock:
                discard unlinkMemberFromGroup(g, h)
                g.ending = true
                g.detached = true
                g.hostGone = true
                g.confirmed = true
                broadcast(g.cond)
            dropHost(h) # g.members ref
            dropGroup(g) # caller ref
            if h.hostFd >= 0:
              discard fdClose(h.hostFd)
              h.hostFd = -1
            if h.listenerFd >= 0:
              discard fdClose(h.listenerFd)
              h.listenerFd = -1
            let spawnErr =
              when defined(posix):
                spawnErrorText(req.rc)
              elif defined(windows):
                $req.errText
              else:
                "unsupported"
            return err("the group Module Host cannot be started: " & spawnErr)
          # Send group_hello immediately after spawn.
          var proto = carrierProtocol()
          when defined(lcnTestHooks):
            let ov = helloProtocolForTests()
            if ov.len > 0:
              proto = ov
          let helloSent =
            g.ctlWriter.send(toMessage(LcnCarrierGroupHello(protocol: proto)))
          withLock g.lock:
            g.spawned = true
            broadcast(g.cond)
          if helloSent.isErr:
            terminateGroup(g, "group_hello send failed: " & helloSent.error)
            dropGroup(g)
            if h.hostFd >= 0:
              discard fdClose(h.hostFd)
              h.hostFd = -1
            if h.listenerFd >= 0:
              discard fdClose(h.listenerFd)
              h.listenerFd = -1
            return err("group_hello failed: " & helloSent.error)
        else:
          # Wait for the first member's spawn to complete.
          withLock g.lock:
            while not g.spawned and not g.confirmed:
              wait(g.cond, g.lock)
          var aborted = false
          var droppedHGrp = false
          withLock s.lock:
            withLock g.lock:
              if g.confirmed or g.ending:
                let (removed, _) = unlinkMemberFromGroup(g, h)
                if removed:
                  aborted = true
                g.detached = true
                withLock h.lock:
                  if h.group == g:
                    h.group = nil
                    droppedHGrp = true
          if aborted:
            dropHost(h) # g.members ref
          if droppedHGrp:
            dropGroup(g) # h.group ref
          if aborted or droppedHGrp:
            dropGroup(g) # caller ref
            continue # [Rule 12] raced with group end; spawn fresh GroupHost

        # Serialize group control `group_add_member` + `group_member_ack` under `g.joinLock`.
        var ack: GroupAck
        var sendErr = ""
        withLock g.joinLock:
          let hasL = h.listenerFd >= 0
          when defined(posix):
            let msg = toMessage(
              LcnCarrierGroupAddMember(
                member_seq: memberSeq,
                module: module,
                module_instance: instance,
                with_listener: hasL,
              )
            )
            let fRes = frameOf(msg)
            if fRes.isErr:
              sendErr = fRes.error
            else:
              var passFds = @[h.hostFd]
              if hasL:
                passFds.add(h.listenerFd)
              let sr = g.ctlWriter.sendFrameWithFds(fRes.get, passFds)
              if sr.isErr:
                sendErr = sr.error
          elif defined(windows):
            var procH: uint64
            withLock g.lock:
              procH = g.winProc.procHandle
            if procH == 0'u64:
              sendErr = "group host process handle unavailable"
            else:
              let dupC = duplicateSocketForHost(h.hostFd, procH)
              if dupC.isErr:
                sendErr = dupC.error
              else:
                var dupL = Opt.none(seq[byte])
                if hasL:
                  let lr = duplicateListenerForHost(h.listenerFd, procH)
                  if lr.isErr:
                    sendErr = lr.error
                  else:
                    dupL = Opt.some(lr.get)
                if sendErr.len == 0:
                  let msg = toMessage(
                    LcnCarrierGroupAddMember(
                      member_seq: memberSeq,
                      module: module,
                      module_instance: instance,
                      with_listener: hasL,
                      win_carrier_proto: Opt.some(dupC.get),
                      win_listener_proto: dupL,
                    )
                  )
                  let sr = g.ctlWriter.send(msg)
                  if sr.isErr:
                    sendErr = sr.error
          if sendErr.len == 0:
            try:
              ack = g.ackCh.recv()
            except Exception:
              ack = GroupAck(kind: gaEof)

        if sendErr.len > 0 or ack.kind != gaOk:
          var becameEmpty = false
          var wasRemoved = false
          var droppedHGrp = false
          let shouldRetry =
            not needSpawn and (sendErr.len > 0 or ack.kind == gaEof) and retryIdx < 3
          withLock s.lock:
            withLock g.lock:
              (wasRemoved, becameEmpty) = unlinkMemberFromGroup(g, h)
              if shouldRetry:
                g.ending = true
                g.detached = true
                withLock h.lock:
                  if h.group == g:
                    h.group = nil
                    droppedHGrp = true
          if wasRemoved:
            dropHost(h) # g.members ref
          if droppedHGrp:
            dropGroup(g) # h.group ref
          if shouldRetry:
            # [AMEND LOADER §6.1; Rule 12] Joined an existing group host right as
            # it shut down / exited; retry by spawning a fresh GroupHost with
            # `h.hostFd` and `h.listenerFd` still open!
            dropGroup(g) # caller ref
            continue
          if h.hostFd >= 0:
            discard fdClose(h.hostFd)
            h.hostFd = -1
          if h.listenerFd >= 0:
            discard fdClose(h.listenerFd)
            h.listenerFd = -1
          if ack.kind == gaRefused:
            terminateGroup(g, "group protocol refused: " & ack.text)
            dropGroup(g)
            return err("group carrier protocol refused: " & ack.text)
          elif ack.kind == gaError:
            # [C3-C6] `on_member_add` refused this member alone; peer members live!
            if becameEmpty:
              discard g.ctlWriter.send(toMessage(LcnCarrierGroupShutdown()))
              discard shutdownWrite(g.daemonCtlFd)
              s.wakeUp()
            dropGroup(g)
            return err("the host program refused to add member: " & ack.text)
          else:
            terminateGroup(
              g, if sendErr.len > 0: sendErr else: "group host ended during join"
            )
            dropGroup(g)
            return err(
              if sendErr.len > 0:
                "failed to add member to host group: " & sendErr
              else:
                "the host group ended before member handshake completed"
            )

        # Handshake succeeded: close Runtime's copies of hostFd/listenerFd and enlist `h`.
        if h.hostFd >= 0:
          discard fdClose(h.hostFd)
          h.hostFd = -1
        if h.listenerFd >= 0:
          discard fdClose(h.listenerFd)
          h.listenerFd = -1
        retain(h) # supervision list ref
        withLock h.lock:
          h.pid = g.pid
          h.spawned = true
        withLock s.lock:
          h.listed = true
          h.next = s.hosts
          s.hosts = h
        s.wakeUp()
        return ok(g)
      if h.hostFd >= 0:
        discard fdClose(h.hostFd)
        h.hostFd = -1
      if h.listenerFd >= 0:
        discard fdClose(h.listenerFd)
        h.listenerFd = -1
      err("the host group ended repeatedly during join")

  proc supervisor*(h: Host): HostSupervisor =
    h.sup

  proc stopSender(h: Host)
  proc endDispatches(h: Host)
  proc releaseAllRemotes(h: Host)

  proc leaveGroup*(h: Host): bool =
    ## [AMEND LOADER §6.1, §9] Detaches a gracefully released (or init-failed)
    ## member from its `GroupHost` without disturbing peers. If `h` was the
    ## last live member, latches `g.ending = true` + `g.detached = true` and
    ## sends `group_shutdown` on the control channel; returns true when caller
    ## must call `awaitEndGroup(g)` before completing `release`.
    when not (defined(posix) or defined(windows)):
      return false
    else:
      let g = h.hostGroup()
      if g == nil:
        return false
      retainGroup(g)
      defer:
        dropGroup(g)
      let s = h.sup
      # Wait briefly for `group_member_ended` on control channel if host hasn't ended yet.
      withLock h.lock:
        h.orderly = true
        h.carrierDown = true
      h.stopSender()
      h.releaseAllRemotes()
      h.endDispatches()
      when defined(posix):
        discard posix.shutdown(SocketHandle(h.daemonFd), SHUT_RDWR)
      elif defined(windows):
        discard shutdownBoth(h.daemonFd)
      try:
        h.lane0.send(@[])
      except Exception:
        discard
      var removed = false
      var becameEmpty = false
      withLock s.lock:
        withLock g.lock:
          (removed, becameEmpty) = unlinkMemberFromGroup(g, h)
      withLock h.lock:
        h.confirmed = true
        broadcast(h.cond)
      # Unlisting `h` from `s.hosts` and removing its `readers` entry happens
      # strictly on the supervision thread (`superviseLoop`, woken below) so it
      # can never race with `superviseLoop`'s `live` slice or leak `readers`.
      if removed:
        dropHost(h) # g.members ref
      if becameEmpty:
        discard g.ctlWriter.send(toMessage(LcnCarrierGroupShutdown()))
        discard shutdownWrite(g.daemonCtlFd)
        s.wakeUp()
        return true
      s.wakeUp()
      false

  proc confirmMemberAlone(s: HostSupervisor, h: Host, why: string) =
    ## [AMEND RUNTIME §4.2.1; Rule 5] Confirms ONLY member `h`'s individual
    ## carrier loss while `h.group` continues running for peer members.
    let g = h.hostGroup()
    var e: HostEnd
    var notify = false
    withLock h.lock:
      if h.confirmed:
        return
      h.carrierDown = true
      if why.len > 0 and ($h.lostReason).len == 0:
        h.lostReason = clipText(why)
      h.memberAlone = true
      e = h.endOf()
      notify = true
    if not notify:
      return
    h.stopSender()
    when defined(lcnTestHooks):
      recordEnd(e)
    if s.onEnd != nil:
      s.onEnd(s.onEndCtx, h, e)
    withLock h.lock:
      h.confirmed = true
      broadcast(h.cond)
    h.releaseAllRemotes()
    h.endDispatches()
    when defined(posix):
      discard posix.shutdown(SocketHandle(h.daemonFd), SHUT_RDWR)
    elif defined(windows):
      discard shutdownBoth(h.daemonFd)
    try:
      h.lane0.send(@[])
    except Exception:
      discard
    # Note: do NOT detach `h` from `g.members` until Loader releases `h` (or
    # `g` ends), because under [AMEND RUNTIME §10.2] Runtime initiates a stop
    # for `h` whose Loader release cleans up `h`'s live record and shuts down
    # `g` if `h` was the last member!
    discard g

  when defined(lcnTestHooks):
    proc breakMemberCarrierForTests*(h: Host) =
      ## [HG-05] Closes ONLY `h`'s individual carrier socket without killing
      ## its `GroupHost` process, exercising Rule 5 (`other` failure kind while
      ## peer members keep running).
      if h != nil and h.daemonFd >= 0:
        when defined(posix):
          discard posix.shutdown(SocketHandle(h.daemonFd), SHUT_RDWR)
        elif defined(windows):
          discard shutdownBoth(h.daemonFd)
        h.sup.wakeUp()

  proc endIfConfirmed*(h: Host): Opt[HostEnd] =
    withLock h.lock:
      if h.confirmed:
        return Opt.some(h.endOf())
    Opt.none(HostEnd)

  proc lane0Message(h: Host, f: sink seq[byte]): Opt[LcnCarrierMessage] =
    ## What was read from lane 0; none for the marker of the host's end.
    if f.len == 0:
      try:
        h.lane0.send(f) # the marker stays for any later wait
      except Exception:
        discard
      return Opt.none(LcnCarrierMessage)
    let m = decodeMessage(f).valueOr:
      return Opt.none(LcnCarrierMessage)
    Opt.some(m)

  proc awaitLane0*(h: Host): Opt[LcnCarrierMessage] =
    ## The next lane-0 message from the host; none once it has ended.
    var f: seq[byte]
    try:
      f = h.lane0.recv()
    except Exception:
      return Opt.none(LcnCarrierMessage)
    h.lane0Message(f)

  proc awaitLane0*(h: Host, limit: Duration): Opt[LcnCarrierMessage] =
    ## [IMPL-DECISION G1436] As above, but none after `limit` too: for a member of a
    ## shared host, whose process may go on without ever ending this member's carrier.
    ## With `tryRecv` and not `peek`, whose look at the capacity is a data race with a
    ## `send` that grows the queue ([IMPL], upstream draft 8).
    let until = getMonoTime() + limit
    while true:
      try:
        let (got, f) = h.lane0.tryRecv()
        if got:
          return h.lane0Message(f)
      except Exception:
        return Opt.none(LcnCarrierMessage)
      if getMonoTime() >= until:
        return Opt.none(LcnCarrierMessage)
      sleep(1)

  # Hosted endpoints [G273] ------------------------------------------------------------------

  proc senderMain(h: Host) {.thread.} =
    ## The host's lane-2 orders, written in the order they were given; a write
    ## waits for the host to read, never a Runtime thread.
    while true:
      var f: seq[byte]
      try:
        f = h.outQ.recv()
      except Exception:
        break
      if f.len == 0:
        break
      if alive(h):
        discard h.writer.sendFrame(f, alive, h)
      when defined(lcnTestHooks):
        ordersWritten += 1
    releasePerThread()

  proc senderRuns(h: Host): bool =
    ## Under `h.lock`: the sender's thread runs, or was started now.
    if not h.senderRunning:
      try:
        createThread(h.sender, senderMain, h)
      except Exception:
        return false
      h.senderRunning = true
    true

  proc queueOut(h: Host, f: sink seq[byte]): SubmitResult =
    ## [G273 interim (K38)] One lane-2 order for the sender. None carries a
    ## payload or a success (`hostio.toMessage`), so none is charged against
    ## an output budget: the host's loop charges what it commits itself.
    ## [IMPL-DECISION G1436] Before `openOrders` it stays in the queue.
    when defined(lcnTestHooks):
      trace(f)
    withLock h.lock:
      if h.confirmed or h.carrierDown:
        return sbStopped
      if h.ordersOpen and not h.senderRuns():
        return sbStopped
      try:
        h.outQ.send(f)
      except Exception:
        return sbStopped
      when defined(lcnTestHooks):
        ordersGiven += 1
    sbOk

  proc openOrders*(h: Host) =
    ## [IMPL-DECISION G1436] The Loader's thread, once `init` is written. The Runtime
    ## can have an order for a host from the moment that it is listed, before the Loader
    ## has sent it anything: the end of its endpoint, when the module is stopped at once.
    ## But a host's first messages are `hello`, `sandbox` where it applies, and `init`
    ## (docs/HOST-PROGRAM.md §4), and it ends on any other. So the orders wait for them,
    ## and then go in the order in which they were given.
    withLock h.lock:
      h.ordersOpen = true
      if h.confirmed or h.carrierDown or h.outQ.peek <= 0:
        return
      # Without a thread for it the next order tries again; its host ends with its start.
      discard h.senderRuns()

  proc notify*(h: Host, m: LcnCarrierMessage) =
    ## [plan §2.8; part 4b-3.3] A notice from the Runtime thread
    ## (`route_ended`) or a call worker (`call_cancel`): queued for the sender
    ## behind the lane-2 orders already given, so its writer never waits for a
    ## host to read. Nothing once the host has ended.
    let f = frameOf(m)
    if f.isOk:
      discard h.queueOut(f.get)

  proc forwardSubscriptionEnd*(h: Host, id: uint64, reason: ErrorCode) =
    ## [DECISIONS G225] A Runtime Control subscription the Runtime ended, from
    ## the Runtime thread: the end goes to the host, queued behind what was
    ## already sent and never a write from this thread, and the host reports
    ## it when its module's registration is installed as it reads it (P3
    ## reading against INTERFACE l.1481), during `_MODULE_init` too.
    notify(
      h, toMessage(LcnCarrierRcSubscriptionEnded(sub: id, code: uint8(ord(reason))))
    )

  proc forwardSubEnd(
      id: LogosSubscriptionId, reason: CErrorCode, userData: pointer
  ) {.cdecl.} =
    ## The registration `forwardSubscriptionEnds` keeps: the engine sends a
    ## hosted binding's ends itself (`engine.endRc`), so no report job runs
    ## this; it forwards as the engine would.
    bindingEnter()
    cast[Host](userData).forwardSubscriptionEnd(uint64(id), ErrorCode(int64(reason)))

  proc forwardSubscriptionEnds*(h: Host) =
    ## [G225] At the launch: the attempt's binding has a registration
    ## installed until release or destroy suppresses it, so an end is owed to
    ## the host while the binding is live (`engine.endRc`), whatever its module
    ## registers there; the module's registration is the host's
    ## (`host/rcbinding`).
    discard cast[ptr AttemptServices](h.rc.state).subEnd.register(forwardSubEnd, h)

  proc stopSender(h: Host) =
    ## Supervision thread, once the carrier is down: the sender's write ends
    ## within one step and it is joined.
    var running: bool
    withLock h.lock:
      running = h.senderRunning
      h.senderRunning = false
    if running:
      try:
        h.outQ.send(@[])
      except Exception:
        discard
      try:
        joinThread(h.sender)
      except Exception:
        discard
    else:
      when defined(lcnTestHooks):
        # Orders that waited for `openOrders` are dropped with their host, and counted
        # once: a member's sender can be stopped twice.
        try:
          while h.outQ.tryRecv().dataAvailable:
            ordersWritten += 1
        except Exception:
          discard

  proc findIndex(s: HostSupervisor, index: uint64): Host =
    ## The live host numbered `index`, retained; nil when there is none.
    withLock s.lock:
      var p = s.hosts
      while p != nil:
        if p.index == index:
          retain(p)
          return p
        p = p.next
    nil

  proc findHost*(s: HostSupervisor, conn: uint64): Host =
    ## The live host serving hosted connection `conn`, retained; nil when
    ## there is none.
    if s == nil or not conn.isHostedConn:
      return nil
    s.findIndex(hostOfConn(conn))

  proc submitHosted*(
      ctx: pointer, cmd: var IoCommand
  ): SubmitResult {.nimcall, gcsafe, raises: [].} =
    ## [G273] The transport port's hook (`setHosted`): an order for a hosted
    ## connection or endpoint goes to its host's sender. `sbStopped` once the
    ## host has ended, as for a connection the loop no longer has.
    let s = cast[HostSupervisor](ctx)
    let index =
      if cmd.kind == IoCommandKind.cmdStopServing:
        hostOfEndpoint(cmd.stopEndpoint)
      else:
        hostOfConn(cmd.conn)
    let h = s.findIndex(index)
    if h == nil:
      return sbStopped
    let m = hostio.toMessage(cmd)
    result =
      if m.isNone:
        sbStopped
      else:
        let f = frameOf(m.get)
        if f.isErr:
          sbStopped
        else:
          h.queueOut(f.get)
    dropHost(h)

  proc beginDispatch*(h: Host, call: uint64): HostDispatch =
    ## [G273] Waits for call `call`'s frames from the host; nil once it has
    ## ended. The caller sends `admit_verdict` next and ends with
    ## `endDispatch`.
    let d = createShared(DispatchObj)
    d.host = h
    d.call = call
    d.frames.open()
    withLock h.lock:
      if h.confirmed or h.carrierDown:
        d.frames.close()
        freeShared(d)
        return nil
      d.next = h.dispatches
      h.dispatches = d
    retain(h)
    d

  proc nextFrame*(d: HostDispatch): Opt[seq[byte]] =
    ## The call's next frame, without waiting; an empty frame once the host
    ## has ended.
    try:
      let (got, f) = d.frames.tryRecv()
      if got:
        if f.len == 0:
          d.frames.send(f) # the marker stays
        return Opt.some(f)
    except Exception:
      return Opt.some(newSeq[byte]())
    Opt.none(seq[byte])

  proc endDispatch*(d: HostDispatch) =
    if d == nil:
      return
    let h = d.host
    withLock h.lock:
      var p = addr h.dispatches
      while p[] != nil:
        if p[] == d:
          p[] = d.next
          break
        p = addr p[].next
    d.frames.drainClose()
    freeShared(d)
    dropHost(h)

  proc toDispatch(h: Host, call: uint64, f: seq[byte]) =
    ## Supervision thread: a frame for the waiting call; a frame for a call no
    ## one waits for any more (it was given up) is dropped.
    withLock h.lock:
      var p = h.dispatches
      while p != nil:
        if p.call == call:
          try:
            p.frames.send(f)
          except Exception:
            discard
          return
        p = p.next

  proc endDispatches(h: Host) =
    ## Supervision thread, at the confirmed end: every waiting call is told.
    withLock h.lock:
      var p = h.dispatches
      while p != nil:
        try:
          p.frames.send(@[])
        except Exception:
          discard
        p = p.next

  # Proxy operations ------------------------------------------------------------------------

  proc enterOp(h: Host): bool =
    withLock h.lock:
      if h.closedOps or h.confirmed:
        return false
      inc h.ops
    true

  proc releaseAllRemotes(h: Host) =
    ## [IFC-0508] Releases every remote RC binding still held by a dead/ending
    ## Module Host once no proxy worker is mid-op on it, and the calls prepared
    ## through them once none is in an operation at all. Each release waits for
    ## a callback that runs: it ends with the host.
    var idle: bool
    withLock h.lock:
      idle = h.ops == 0
    if idle:
      h.releaseRemoteAsyncs()
    var victims: seq[ptr ProxyRemoteObj]
    withLock h.lock:
      var prev: ptr ptr ProxyRemoteObj = addr h.remotes
      while prev[] != nil:
        let cur = prev[]
        if not cur.released:
          cur.released = true
          dec cur.refs
        if cur.refs == 0:
          prev[] = cur.next
          cur.next = nil
          victims.add(cur)
        else:
          prev = addr cur.next
    for p in victims:
      if p.binding.vtable != nil:
        p.binding.vtable.release(addr p.binding)
        p.binding.vtable = nil
      freeShared(p)

  proc borrowRemote(h: Host, remoteId: uint64): ptr ProxyRemoteObj =
    withLock h.lock:
      var p = h.remotes
      while p != nil:
        if p.id == remoteId:
          if p.released:
            return nil
          inc p.refs
          return p
        p = p.next
    nil

  proc dropRemote(h: Host, p: ptr ProxyRemoteObj) =
    if p == nil:
      return
    var last = false
    withLock h.lock:
      dec p.refs
      if p.refs == 0:
        var prev: ptr ptr ProxyRemoteObj = addr h.remotes
        while prev[] != nil:
          if prev[] == p:
            prev[] = p.next
            p.next = nil
            break
          prev = addr prev[].next
        last = true
    if last:
      if p.binding.vtable != nil:
        p.binding.vtable.release(addr p.binding)
        p.binding.vtable = nil
      freeShared(p)

  proc leaveOp(h: Host) =
    var cleanup = false
    withLock h.lock:
      dec h.ops
      cleanup = h.confirmed and h.ops == 0
      broadcast(h.cond)
    if cleanup:
      h.releaseAllRemotes()

  proc reply(h: Host, r: sink LcnCarrierRcReply) =
    stepTrace(
      "host " & $h.pid & " request " & $r.id & " answered" &
        (if r.failure.isSome: " (failed " & $r.failure.get.code & ")"
        else: "")
    )
    discard h.sendMsg(toMessage(r))

  func bytesPtr(b: openArray[byte]): ptr UncheckedArray[uint8] =
    if b.len == 0:
      nil
    else:
      cast[ptr UncheckedArray[uint8]](unsafeAddr b[0])

  proc textOf(b: openArray[byte]): string =
    result = newString(b.len)
    for i, c in b:
      result[i] = char(c)

  proc failed(res: LogosResult): Opt[LcnCarrierFailure] =
    let st = readStatus(res)
    if st.isErr:
      return Opt.some(toCarrier(st.error))
    Opt.none(LcnCarrierFailure)

  proc findSub(h: Host, local: uint64): ptr ProxySubObj =
    ## Under `h.lock`, and the record is the caller's only as long: a proxy worker
    ## whose `subscribe` failed takes it out under the lock and frees it.
    result = h.subs
    while result != nil and result.local != local:
      result = result.next

  proc hostedRequest(h: Host, kind: RequestKind): plumbing.Request =
    ## [plan §2.8] A request about a hosted consumer's handle, made through the
    ## attempt's own binding: the consumer and attempt are never the frame's
    ## (RUN-0171, RUN-0172).
    let s = cast[ptr AttemptServices](h.rc.state)
    plumbing.Request(
      kind: kind, origin: moduleOrigin($s.instance), attempt: $s.attempt, hosted: true
    )

  proc hostedReply(h: Host, id: uint64, q: sink plumbing.Request): LcnCarrierRcReply =
    let s = cast[ptr AttemptServices](h.rc.state)
    let reply = s.engine.call(q)
    result = LcnCarrierRcReply(id: id)
    if reply.error.isSome:
      result.failure = Opt.some(
        LcnCarrierFailure(
          code: uint8(ord(reply.error.get.code)),
          message: Opt.some(clip(reply.error.get.message)),
        )
      )
      return
    case q.kind
    of rqMaterialize:
      result.link = Opt.some(reply.conn)
      result.uid = Opt.some(reply.uid)
      result.module = Opt.some(reply.module)
    of rqHostedClosed:
      if not reply.firstFollows:
        result.code = Opt.some(uint8(ord(reply.first)))
    else:
      discard

  proc unsubscribe(h: Host, u: LcnCarrierRcUnsubscribe) =
    if u.remote.isSome:
      let pr = h.borrowRemote(u.remote.get)
      if pr == nil:
        h.reply(
          LcnCarrierRcReply(
            id: u.id,
            failure: Opt.some(
              LcnCarrierFailure(
                code: uint8(ord(ecNotReady)),
                message: Opt.some("the remote binding is released"),
              )
            ),
          )
        )
        return
      defer:
        h.dropRemote(pr)
      let res =
        pr.binding.vtable.unsubscribe(addr pr.binding, LogosSubscriptionId(u.sub))
      h.reply(LcnCarrierRcReply(id: u.id, failure: failed(res)))
      return
    let res = h.rc.vtable.unsubscribe(h.rc, LogosSubscriptionId(u.sub))
    h.reply(LcnCarrierRcReply(id: u.id, failure: failed(res)))

  proc forwardEvent(
      eventName: cstring,
      cborData: ptr UncheckedArray[uint8],
      cborDataLen: csize_t,
      userData: pointer,
  ) {.cdecl.} =
    ## [G271] The direct handler of a hosted subscription, on a Runtime event
    ## worker: the entry goes to the host, and this returns once the host's
    ## handler has (or the host has ended). Its worker holds a reference to the
    ## host (`engine.handOver`). A remote binding's lane has none: the binding's
    ## release waits for this handler, except one this handler's own `unsubscribe`
    ## ran into on this thread. So it takes one.
    bindingEnter()
    when defined(lcnTestHooks):
      discard forwardsBegun.fetchAdd(1)
      while forwardHeld.load:
        sleep(1)
    let p = cast[ptr ProxySubObj](userData)
    let h = p.host
    retain(h)
    var data = newSeq[byte](int(cborDataLen))
    for i in 0 ..< data.len:
      data[i] = cborData[i]
    var seqNo: uint64
    withLock h.lock:
      inc p.sent
      seqNo = p.sent
      p.delivering = true
    let sent = h.sendMsg(
      toMessage(
        LcnCarrierRcDelivery(local: p.local, seq: seqNo, name: $eventName, data: data)
      )
    )
    acquire(h.lock)
    if sent.isOk:
      while p.acked < seqNo and not h.confirmed and not h.carrierDown:
        var got = false
        var f: seq[byte]
        try:
          (got, f) = p.nested.tryRecv()
        except Exception:
          got = false
        if got:
          release(h.lock)
          let m = decodeMessage(f)
          if m.isOk and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_rc_unsubscribe:
            if h.enterOp():
              h.unsubscribe(m.get.arm_lcn_Carrier_rc_unsubscribe)
              h.leaveOp()
          acquire(h.lock)
          continue
        wait(h.cond, h.lock)
    p.delivering = false
    release(h.lock)
    dropHost(h)

  proc asyncDone(
      userData: pointer,
      res: LogosResult,
      responseCbor: ptr UncheckedArray[uint8],
      responseCborLen: csize_t,
      owner: LogosResponseOwner,
  ) {.cdecl.} =
    ## The completion of a host's prepared call: it goes to the host.
    bindingEnter()
    when defined(lcnTestHooks):
      discard donesBegun.fetchAdd(1)
      while doneHeld.load:
        sleep(1)
    let p = cast[ptr ProxyAsyncObj](userData)
    var done = LcnCarrierAsyncDone(call: p.hostCall, failure: failed(res))
    if done.failure.isNone:
      var v = newSeq[byte](int(responseCborLen))
      for i in 0 ..< v.len:
        v[i] = responseCbor[i]
      done.value = Opt.some(v)
    if owner.release != nil:
      owner.release(owner.state)
    discard p.host.sendMsg(toMessage(done))

  proc forwardRemoteSubEnd(
      id: LogosSubscriptionId, reason: CErrorCode, userData: pointer
  ) {.cdecl.} =
    ## [G712] A subscription a remote binding of the host ended.
    bindingEnter()
    let p = cast[ptr ProxyRemoteObj](userData)
    notify(
      p.host,
      toMessage(
        LcnCarrierRcSubscriptionEnded(
          sub: uint64(id), code: uint8(int64(reason)), remote: Opt.some(p.id)
        )
      ),
    )

  proc rcCallReply*(
      rc: ptr LogosRuntimeControlBinding, c: LcnCarrierRcCall
  ): LcnCarrierRcReply =
    ## One lane-1 Runtime Control `call` through `rc`, and the host's reply.
    ## [SPEC INTERFACE §5.2 l.3860-3864] The result and the response outputs are
    ## checked together (`checkOutcome`): a failure needs a null buffer and a
    ## zero length, a success a buffer with bytes, and any other combination is
    ## MODULE_ERROR with nothing read. Only a buffer handed over with LOGOS_OK
    ## is released (`transfersBuffer`), once, after its bytes are copied.
    let name = textOf(c.`method`)
    var outBuf: ptr UncheckedArray[uint8]
    var outLen: csize_t
    setRuntimeOwned(c.runtime_thread)
    let res = rc.vtable.call(
      rc,
      cstring(name),
      bytesPtr(c.params),
      csize_t(c.params.len),
      addr outBuf,
      addr outLen,
    )
    setRuntimeOwned(false)
    result = LcnCarrierRcReply(id: c.id)
    let checked = checkOutcome(res, bufferShape(outBuf, outLen))
    if checked.isErr:
      result.failure = Opt.some(toCarrier(checked.error))
      if transfersBuffer(res, outBuf):
        rc.vtable.releaseResponse(rc, outBuf, outLen)
      return
    var v = newSeq[byte](int(outLen))
    copyMem(addr v[0], outBuf, int(outLen))
    result.value = Opt.some(v)
    rc.vtable.releaseResponse(rc, outBuf, outLen)

  func jobTrace(m: LcnCarrierMessage): string =
    ## [core-pm-stop] a lane-1 request's kind and id, for the step trace
    type K = LcnCarrierMessageKind
    case m.kind
    of K.lcn_Carrier_rc_call:
      "rc_call " & $m.arm_lcn_Carrier_rc_call.id
    of K.lcn_Carrier_rc_subscribe:
      "rc_subscribe " & $m.arm_lcn_Carrier_rc_subscribe.id
    of K.lcn_Carrier_rc_unsubscribe:
      "rc_unsubscribe " & $m.arm_lcn_Carrier_rc_unsubscribe.id
    of K.lcn_Carrier_rc_connect_remote:
      "rc_connect_remote " & $m.arm_lcn_Carrier_rc_connect_remote.id
    of K.lcn_Carrier_rc_release_remote:
      "rc_release_remote " & $m.arm_lcn_Carrier_rc_release_remote.id
    of K.lcn_Carrier_rc_publish:
      "rc_publish " & $m.arm_lcn_Carrier_rc_publish.id
    of K.lcn_Carrier_rc_deliver:
      "rc_deliver " & $m.arm_lcn_Carrier_rc_deliver.id
    of K.lcn_Carrier_rc_prepare:
      "rc_prepare " & $m.arm_lcn_Carrier_rc_prepare.id
    of K.lcn_Carrier_rc_async_release:
      "rc_async_release " & $m.arm_lcn_Carrier_rc_async_release.id
    of K.lcn_Carrier_rc_materialize:
      "rc_materialize " & $m.arm_lcn_Carrier_rc_materialize.id
    of K.lcn_Carrier_rc_link_result:
      "rc_link_result " & $m.arm_lcn_Carrier_rc_link_result.id
    of K.lcn_Carrier_rc_link_admit:
      "rc_link_admit " & $m.arm_lcn_Carrier_rc_link_admit.id
    of K.lcn_Carrier_rc_link_closed:
      "rc_link_closed " & $m.arm_lcn_Carrier_rc_link_closed.id
    of K.lcn_Carrier_rc_link_released:
      "rc_link_released " & $m.arm_lcn_Carrier_rc_link_released.id
    of K.lcn_Carrier_connect_route:
      "connect_route " & $m.arm_lcn_Carrier_connect_route.id
    else:
      $m.kind

  proc runJob(h: Host, m: LcnCarrierMessage) =
    ## One lane-1 request, through the attempt's own binding.
    type K = LcnCarrierMessageKind
    case m.kind
    of K.lcn_Carrier_rc_call:
      let c = m.arm_lcn_Carrier_rc_call
      if c.remote.isSome:
        let pr = h.borrowRemote(c.remote.get)
        if pr == nil:
          h.reply(
            LcnCarrierRcReply(
              id: c.id,
              failure: Opt.some(
                LcnCarrierFailure(
                  code: uint8(ord(ecNotReady)),
                  message: Opt.some("the remote binding is released"),
                )
              ),
            )
          )
          return
        defer:
          h.dropRemote(pr)
        h.reply(rcCallReply(addr pr.binding, c))
      else:
        h.reply(rcCallReply(h.rc, c))
    of K.lcn_Carrier_rc_subscribe:
      let c = m.arm_lcn_Carrier_rc_subscribe
      # [SPEC INTERFACE §1.5; I106] Every byte of the host's name, before the
      # C string below could cut it at a NUL.
      let name = checkEventName(c.event)
      if name.isErr:
        h.reply(LcnCarrierRcReply(id: c.id, failure: Opt.some(toCarrier(name.error))))
        return
      var pr: ptr ProxyRemoteObj = nil
      var targetRc = h.rc
      if c.remote.isSome:
        pr = h.borrowRemote(c.remote.get)
        if pr == nil:
          h.reply(
            LcnCarrierRcReply(
              id: c.id,
              failure: Opt.some(
                LcnCarrierFailure(
                  code: uint8(ord(ecNotReady)),
                  message: Opt.some("the remote binding is released"),
                )
              ),
            )
          )
          return
        targetRc = addr pr.binding
      defer:
        if pr != nil:
          h.dropRemote(pr)
      let p = createShared(ProxySubObj)
      p.host = h
      p.local = c.local
      p.nested.open()
      withLock h.lock:
        p.next = h.subs
        h.subs = p
      var id: LogosSubscriptionId
      let res =
        targetRc.vtable.subscribe(targetRc, cstring(name.get), forwardEvent, p, addr id)
      var r = LcnCarrierRcReply(id: c.id, failure: failed(res))
      if r.failure.isNone:
        r.sub = Opt.some(uint64(id))
      else:
        # [SPEC INTERFACE l.1400] No subscription and no handler: nothing has
        # its record.
        withLock h.lock:
          var q = addr h.subs
          while q[] != nil:
            if q[] == p:
              q[] = p.next
              break
            q = addr q[].next
        p.nested.drainClose()
        freeShared(p)
      h.reply(r)
    of K.lcn_Carrier_rc_unsubscribe:
      h.unsubscribe(m.arm_lcn_Carrier_rc_unsubscribe)
    of K.lcn_Carrier_rc_connect_remote:
      let c = m.arm_lcn_Carrier_rc_connect_remote
      var root: ContractRoot
      for i in 0 ..< min(root.len, c.expected_root.len):
        root[i] = c.expected_root[i]
      var b: LogosRuntimeControlBinding
      let res = h.rc.vtable.connectRemote(
        h.rc, bytesPtr(c.endpoint), csize_t(c.endpoint.len), addr root, addr b
      )
      var r = LcnCarrierRcReply(id: c.id, failure: failed(res))
      if r.failure.isNone:
        let pr = createShared(ProxyRemoteObj)
        pr.host = h
        pr.binding = b
        pr.refs = 2 # the list's, and this worker's: the host may guess its id
        withLock h.lock:
          inc h.nextRemote
          pr.id = h.nextRemote
          pr.next = h.remotes
          h.remotes = pr
        # [SPEC INTERFACE l.1476-1481; G225, G712] Every end goes to the host,
        # which knows whether its module registered a handler.
        discard pr.binding.vtable.observeSubscriptionEnd(
          addr pr.binding, forwardRemoteSubEnd, pr
        )
        r.remote = Opt.some(pr.id)
        h.dropRemote(pr)
      h.reply(r)
    of K.lcn_Carrier_rc_release_remote:
      let c = m.arm_lcn_Carrier_rc_release_remote
      var pr: ptr ProxyRemoteObj = nil
      withLock h.lock:
        var cur = h.remotes
        while cur != nil:
          if cur.id == c.remote:
            if not cur.released:
              cur.released = true
              pr = cur
            break
          cur = cur.next
      if pr != nil:
        h.dropRemote(pr)
      h.reply(LcnCarrierRcReply(id: c.id))
    of K.lcn_Carrier_rc_publish:
      # [SPEC RUNTIME §7.3; plan §2.7] The subscriber sessions of an ordinary
      # publication, in the host's numbers; its payload stays in the host.
      let c = m.arm_lcn_Carrier_rc_publish
      var r = LcnCarrierRcReply(id: c.id, targets: Opt.some(newSeq[LcnCarrierTarget]()))
      let name = checkEventName(c.event)
      if name.isErr:
        r.targets.reset()
        r.failure = Opt.some(toCarrier(name.error))
      elif h.publishUserData != nil:
        let a = cast[ptr AttemptServices](h.publishUserData)
        for t in hostedTargets(a, name.get):
          if t.conn.isHostedConn and hostOfConn(t.conn) == h.index:
            r.targets.get.add(
              LcnCarrierTarget(conn: hostConnOf(t.conn), contract: @(t.root))
            )
      h.reply(r)
    of K.lcn_Carrier_rc_deliver:
      # [SPEC RUNTIME l.1147-1154; G175] Each delivery admitted afresh; the
      # sessions whose contract did not take the payload are diagnostics.
      let c = m.arm_lcn_Carrier_rc_deliver
      var conns: seq[uint64]
      var dropped: seq[(uint64, ErrorCode)]
      for x in c.conns:
        let n = hostedConn(h.index, x)
        if n.isSome:
          conns.add(n.get)
      for x in c.dropped:
        let n = hostedConn(h.index, x.conn)
        if n.isSome:
          dropped.add((n.get, errorCodeOf(x.code).get(ecInvalidParams)))
      # [SPEC INTERFACE §1.5; I106] The host's name, checked as given.
      let name = checkEventName(c.event)
      if name.isErr:
        h.reply(LcnCarrierRcReply(id: c.id, failure: Opt.some(toCarrier(name.error))))
        return
      var admitted: seq[uint64]
      if h.publishUserData != nil:
        for conn in hostedDeliver(
          cast[ptr AttemptServices](h.publishUserData), name.get, conns, dropped
        ):
          admitted.add(hostConnOf(conn))
      h.reply(LcnCarrierRcReply(id: c.id, admitted: Opt.some(admitted)))
    of K.lcn_Carrier_rc_prepare:
      let c = m.arm_lcn_Carrier_rc_prepare
      var pr: ptr ProxyRemoteObj = nil
      var targetRc = h.rc
      if c.remote.isSome:
        pr = h.borrowRemote(c.remote.get)
        if pr == nil:
          h.reply(
            LcnCarrierRcReply(
              id: c.id,
              failure: Opt.some(
                LcnCarrierFailure(
                  code: uint8(ord(ecNotReady)),
                  message: Opt.some("the remote binding is released"),
                )
              ),
            )
          )
          return
        targetRc = addr pr.binding
      defer:
        if pr != nil:
          h.dropRemote(pr)
      let p = createShared(ProxyAsyncObj)
      p.host = h
      p.hostCall = c.call
      p.remote = pr != nil
      var opts = LogosAsyncOptions(
        abiVersion: AsyncCallAbiVersion,
        structSize: csize_t(sizeof(LogosAsyncOptions)),
        hasTimeout: c.timeout_ms.isSome,
        timeoutMs: c.timeout_ms.get(0),
      )
      var cbs = LogosAsyncCallbacks(
        abiVersion: AsyncCallAbiVersion,
        structSize: csize_t(sizeof(LogosAsyncCallbacks)),
        complete: asyncDone,
        userData: p,
      )
      let name = textOf(c.`method`)
      let res = targetRc.vtable.prepareCall(
        targetRc,
        cstring(name),
        bytesPtr(c.params),
        csize_t(c.params.len),
        addr opts,
        addr cbs,
        addr p.call,
      )
      let f = failed(res)
      if f.isNone:
        withLock h.lock:
          p.next = h.asyncs
          h.asyncs = p
      else:
        freeShared(p)
      h.reply(LcnCarrierRcReply(id: c.id, failure: f))
    of K.lcn_Carrier_rc_async_release:
      let c = m.arm_lcn_Carrier_rc_async_release
      let p = h.takeAsync(c.call)
      if p != nil:
        p.releaseAsync()
      h.reply(LcnCarrierRcReply(id: c.id))
    of K.lcn_Carrier_rc_materialize:
      # [plan §2.8; part 4b-3.3] The Runtime's §4.1 checks against its current
      # state; the host connects itself with what it retained.
      let c = m.arm_lcn_Carrier_rc_materialize
      # [SPEC RUNTIME l.900 (RUN-0177); INTERFACE §5.2 l.3904-3906] The
      # construction input as the module gave it: the Runtime rebuilds the
      # contract itself, as the direct binding does, and never takes the
      # host's word for it (RUNTIME l.902).
      let set = acceptSchemaResponse(c.schema, AcceptOptions(system: true)).valueOr:
        h.reply(
          LcnCarrierRcReply(
            id: c.id,
            failure: Opt.some(
              LcnCarrierFailure(
                code: uint8(ord(ecInvalidParams)),
                message: Opt.some("invalid construction input"),
              )
            ),
          )
        )
        return
      var root: Digest
      for i in 0 ..< min(root.len, c.expected_root.len):
        root[i] = c.expected_root[i]
      let svc = cast[ptr AttemptServices](h.rc.state)
      if svc.engine.remoteSrc != nil and
          svc.engine.remoteSrcHooks.materializeHosted != nil:
        var targetRuntime = ""
        if c.remote.isSome:
          let pr = h.borrowRemote(c.remote.get)
          if pr == nil:
            h.reply(
              LcnCarrierRcReply(
                id: c.id,
                failure: Opt.some(
                  LcnCarrierFailure(
                    code: uint8(ord(ecNotReady)),
                    message: Opt.some("the remote binding is released"),
                  )
                ),
              )
            )
            return
          targetRuntime =
            if svc.engine.remoteSrcHooks.bindingTarget != nil:
              svc.engine.remoteSrcHooks.bindingTarget(addr pr.binding)
            else:
              ""
          h.dropRemote(pr)
        let rem = svc.engine.remoteSrcHooks.materializeHosted(
          svc.engine.remoteSrc,
          $svc.instance,
          $svc.attempt,
          c.route,
          root,
          c.schema,
          targetRuntime,
        )
        if rem.isSome:
          if rem.get.isErr:
            h.reply(
              LcnCarrierRcReply(
                id: c.id,
                failure: Opt.some(
                  LcnCarrierFailure(
                    code: uint8(ord(rem.get.error.code)),
                    message: Opt.some(clip(rem.get.error.message)),
                  )
                ),
              )
            )
          else:
            let rm = rem.get.get
            if rm.sharedConn != 0:
              h.reply(
                LcnCarrierRcReply(
                  id: c.id,
                  link: Opt.some(rm.conn),
                  shared_conn: Opt.some(rm.sharedConn),
                  uid: Opt.some(rm.uid),
                  module: Opt.some(rm.module),
                )
              )
            else:
              if h.sandboxed:
                h.putRemoteBrokerPath(rm.conn, rm.path)
              h.reply(
                LcnCarrierRcReply(
                  id: c.id,
                  link: Opt.some(rm.conn),
                  uid: Opt.some(rm.uid),
                  module: Opt.some(rm.module),
                  path: Opt.some(rm.path),
                  ticket: Opt.some(rm.ticket),
                )
              )
          return
        elif c.remote.isSome:
          h.reply(
            LcnCarrierRcReply(
              id: c.id,
              failure: Opt.some(
                LcnCarrierFailure(
                  code: uint8(ord(ecNotAuthorised)), message: Opt.some("not authorised")
                )
              ),
            )
          )
          return
      var q = h.hostedRequest(rqMaterialize)
      q.route = c.route
      q.root = root
      q.rebuilt = c.expected_root.len == q.root.len and set.primary.root == q.root
      q.material = c.material
      var r = h.hostedReply(c.id, q)
      h.reply(r)
    of K.lcn_Carrier_rc_link_result:
      let c = m.arm_lcn_Carrier_rc_link_result
      var q = h.hostedRequest(rqHostedResult)
      q.conn = c.link
      q.connectFailed = c.cause.isSome
      q.failCause = c.cause.get(0)
      q.code = errorCodeOf(c.code.get(0)).get(ecTransport)
      h.reply(h.hostedReply(c.id, q))
    of K.lcn_Carrier_connect_route:
      # [Track B; B-C1; LOADER §5.4] Sandboxed consumer host asks Runtime to
      # connect to the authorized provider endpoint for `c.link` and transfer
      # the connected socket fd over SCM_RIGHTS (POSIX) or WSADuplicateSocketW
      # (Windows). Only authorized active links belonging to this consumer
      # attempt are connected.
      let c = m.arm_lcn_Carrier_connect_route
      var targetPath = ""
      let remotePath = h.takeRemoteBrokerPath(c.link)
      if remotePath.isSome:
        targetPath = remotePath.get
      else:
        let svc = cast[ptr AttemptServices](h.rc.state)
        var q = h.hostedRequest(rqHostedConnectPath)
        q.conn = c.link
        let rep = svc.engine.call(q)
        if rep.error.isSome:
          discard h.sendMsg(
            toMessage(
              LcnCarrierConnectRouteReply(
                id: c.id,
                failure: Opt.some(
                  LcnCarrierFailure(
                    code: uint8(ord(rep.error.get.code)),
                    message: Opt.some(clip(rep.error.get.message)),
                  )
                ),
              )
            )
          )
          return
        targetPath = rep.legPath
      if targetPath.len == 0:
        discard h.sendMsg(
          toMessage(
            LcnCarrierConnectRouteReply(
              id: c.id,
              failure: Opt.some(
                LcnCarrierFailure(
                  code: uint8(ord(ecNotAuthorised)),
                  message: Opt.some("no authorized endpoint for route link"),
                )
              ),
            )
          )
        )
        return
      let fd = unixSocket()
      if fd < 0:
        discard h.sendMsg(
          toMessage(
            LcnCarrierConnectRouteReply(
              id: c.id,
              failure: Opt.some(
                LcnCarrierFailure(
                  code: uint8(ord(ecTransport)),
                  message: Opt.some("broker socket failed"),
                )
              ),
            )
          )
        )
        return
      var connected = false
      var connErr = "broker connect failed"
      var tries = 0
      while tries < 50:
        let r = sockConnect(fd, cstring(targetPath))
        if r == 0:
          connected = true
          break
        when defined(posix):
          if -r == sock.EINPROGRESS:
            var p = TPollfd(fd: fd, events: POLLOUT)
            let pr = posix.poll(addr p, 1, 5000)
            if pr > 0:
              let er = connectResult(fd)
              if er == 0:
                connected = true
              else:
                connErr = "broker connect failed: " & errText(er)
            else:
              connErr = "broker connect timed out"
            break
        elif defined(windows):
          if -r == sock.EINPROGRESS or wouldBlock(r):
            var f = fd
            var ready: uint8
            let pr = winPollSockets(0, addr f, 1, 1, 5000, addr ready, nil)
            if pr > 0 and ready != 0:
              let er = connectResult(fd)
              if er == 0:
                connected = true
              else:
                connErr = "broker connect failed: " & errText(er)
              break
        if wouldBlock(r):
          inc tries
          sleep(10)
          continue
        connErr = "broker connect failed: " & errText(r)
        break
      if not connected:
        discard fdClose(fd)
        discard h.sendMsg(
          toMessage(
            LcnCarrierConnectRouteReply(
              id: c.id,
              failure: Opt.some(
                LcnCarrierFailure(
                  code: uint8(ord(ecTransport)), message: Opt.some(clip(connErr))
                )
              ),
            )
          )
        )
        return
      when defined(posix):
        let sent = h.sendMsgWithFd(
          toMessage(LcnCarrierConnectRouteReply(id: c.id, passed_fd: Opt.some(true))),
          fd,
        )
        discard fdClose(fd)
        if sent.isErr:
          discard
      elif defined(windows):
        var ph: uint64
        withLock h.lock:
          ph = h.winProc.procHandle
        let dup = duplicateListenerForHost(fd, ph)
        discard fdClose(fd)
        if dup.isErr:
          discard h.sendMsg(
            toMessage(
              LcnCarrierConnectRouteReply(
                id: c.id,
                failure: Opt.some(
                  LcnCarrierFailure(
                    code: uint8(ord(ecTransport)), message: Opt.some(clip(dup.error))
                  )
                ),
              )
            )
          )
        else:
          discard h.sendMsg(
            toMessage(
              LcnCarrierConnectRouteReply(id: c.id, proto_info: Opt.some(dup.get))
            )
          )
    of K.lcn_Carrier_rc_link_admit:
      let c = m.arm_lcn_Carrier_rc_link_admit
      var q = h.hostedRequest(rqHostedAdmit)
      q.conn = c.link
      q.op = c.op
      if c.closed.isSome:
        q.closed = Opt.some(errorCodeOf(c.closed.get).get(ecTransport))
      if c.op == 1:
        # [SPEC INTERFACE §1.5] The module's bytes, checked as given.
        let name = checkEventName(c.name.get(@[]))
        if name.isErr:
          h.reply(LcnCarrierRcReply(id: c.id, failure: Opt.some(toCarrier(name.error))))
          return
        q.bare = name.get
      else:
        q.bare = textOf(c.name.get(@[]))
      h.reply(h.hostedReply(c.id, q))
    of K.lcn_Carrier_rc_link_closed:
      let c = m.arm_lcn_Carrier_rc_link_closed
      var q = h.hostedRequest(rqHostedClosed)
      q.conn = c.link
      q.code = errorCodeOf(c.code).get(ecTransport)
      h.reply(h.hostedReply(c.id, q))
    of K.lcn_Carrier_rc_link_released:
      let c = m.arm_lcn_Carrier_rc_link_released
      var q = h.hostedRequest(rqHostedReleased)
      q.conn = c.link
      h.reply(h.hostedReply(c.id, q))
    else:
      discard

  proc workerLoop(s: HostSupervisor) =
    setRuntimeOwned(false)
    while true:
      var j: ProxyJob
      try:
        j = s.jobs.recv()
      except Exception:
        return
      if j.host == nil:
        return
      if j.host.enterOp():
        stepTrace("host " & $j.host.pid & " request " & jobTrace(j.msg) & " runs")
        runJob(j.host, j.msg)
        j.host.leaveOp()
      else:
        stepTrace("host " & $j.host.pid & " request " & jobTrace(j.msg) & " dropped")
      dropHost(j.host)
      withLock s.lock:
        discard s.counts.finished()

  proc workerMain(s: HostSupervisor) {.thread.} =
    workerLoop(s)
    releasePerThread()

  proc enqueue(s: HostSupervisor, h: Host, m: sink LcnCarrierMessage) =
    ## Supervision thread: a request for a proxy worker; the pool grows while
    ## every worker is busy, up to its bound. [IMPL-DECISION G1543] A worker counts as
    ## busy from here on, not only once it has taken the request: of two that come at
    ## once the second would else wait for the first one's answer.
    retain(h)
    var claim: tuple[kind: DispatchClaim, index: int]
    withLock s.lock:
      claim = s.counts.claim(MaxProxyWorkers)
      stepTrace(
        "host " & $h.pid & " request " & jobTrace(m) & " received: " & $s.counts.waiting &
          " waiting, " & $s.counts.idle & " worker(s) idle of " & $s.counts.count
      )
    if claim.kind == dcGrow:
      try:
        createThread(s.workers[claim.index], workerMain, s)
      except Exception:
        withLock s.lock: # the next worker that ends a request takes it
          dec s.counts.count
          inc s.counts.waiting
    try:
      s.jobs.send(ProxyJob(host: h, msg: m))
    except Exception:
      withLock s.lock:
        discard s.counts.finished()
      dropHost(h)

  proc asyncOp(h: Host, m: LcnCarrierMessage) =
    ## Supervision thread: submit and cancel never block, and keep the order the
    ## host sent them in. A call the host has not prepared, or whose release has
    ## begun, gets nothing (`takeAsync`).
    type K = LcnCarrierMessageKind
    if not h.enterOp():
      return
    let call =
      if m.kind == K.lcn_Carrier_rc_async_submit:
        m.arm_lcn_Carrier_rc_async_submit.call
      else:
        m.arm_lcn_Carrier_rc_async_cancel.call
    var p: ptr ProxyAsyncObj
    withLock h.lock:
      p = h.asyncs
      while p != nil and p.hostCall != call:
        p = p.next
      if p != nil:
        p.inside = true
    if p != nil:
      if m.kind == K.lcn_Carrier_rc_async_submit:
        p.call.vtable.submit(addr p.call)
      else:
        p.call.vtable.cancel(addr p.call)
      withLock h.lock:
        p.inside = false
        broadcast(h.cond)
    h.leaveOp()

  when defined(lcnTestHooks):
    proc proxyForTests*(h: Host, m: LcnCarrierMessage) =
      ## Runs `m` of `h` on this thread: a submit or cancel as the supervision
      ## thread does, any other lane-1 request as a proxy worker does.
      if m.kind in {
        LcnCarrierMessageKind.lcn_Carrier_rc_async_submit,
        LcnCarrierMessageKind.lcn_Carrier_rc_async_cancel,
      }:
        h.asyncOp(m)
      elif h.enterOp():
        h.runJob(m)
        h.leaveOp()

    proc preparedForTests*(h: Host): int =
      ## How many prepared calls `h` has a record of.
      withLock h.lock:
        var p = h.asyncs
        while p != nil:
          inc result
          p = p.next

  # The supervision thread ------------------------------------------------------------------

  proc carrierLost(h: Host, why: string) =
    ## [SPEC RUNTIME RUN-0812] Terminal: the host is ended. A plain end of the
    ## carrier after `released` is the orderly exit, which is waited for.
    ## [AMEND RUNTIME §4.2.1; Rule 5] For a group member whose own carrier
    ## failed while the group host is still running, report `memberAlone`
    ## without killing peer members.
    var grp: GroupHost = nil
    var ending = false
    var groupEnding = false
    withLock h.lock:
      grp = h.group
      if not h.carrierDown:
        h.carrierDown = true
        if why.len > 0:
          h.lostReason = clipText(why)
        ending = why.len > 0 or not h.released
      broadcast(h.cond)
    if grp != nil:
      if not ending:
        return
      var grpPid: cint = -1
      var ctlFd: cint = -1
      when defined(windows):
        var grpProcH: uint64 = 0
      withLock grp.lock:
        groupEnding = grp.ending or grp.terminating or grp.confirmed or grp.ctlDown
        grpPid = grp.pid
        ctlFd = grp.daemonCtlFd
        when defined(windows):
          grpProcH = grp.winProc.procHandle
      when defined(posix):
        if not groupEnding and grpPid > 0:
          var st: cint
          let w = waitpid(Pid(grpPid), st, WNOHANG)
          if w == Pid(grpPid):
            withLock grp.lock:
              grp.reaped = true
              grp.waitStatus = st
              grp.ending = true
              grp.detached = true
            groupEnding = true
          elif w < 0 and errno == ECHILD:
            withLock grp.lock:
              grp.reaped = true
              grp.ending = true
              grp.detached = true
            groupEnding = true
        if not groupEnding and ctlFd >= 0:
          var p = TPollfd(fd: ctlFd, events: POLLIN)
          if posix.poll(addr p, 1, 0) > 0 and (
            (p.revents and (POLLHUP or POLLERR)) != 0
          ):
            groupEnding = true
      elif defined(windows):
        # On Windows `TerminateProcess` closes the process's socket handles
        # during `PspExitProcess` slightly before signaling the process object;
        # wait briefly on the held process handle so a killed GroupHost is
        # never misclassified as a solo member carrier loss.
        if not groupEnding and grpProcH != 0'u64:
          var code: uint32
          var w = winWaitProcess(uint(grpProcH), 0'u32, addr code)
          if wouldBlock(w):
            w = winWaitProcess(uint(grpProcH), 50'u32, addr code)
          if w == 0:
            withLock grp.lock:
              grp.reaped = true
              grp.winExitCode = code
              grp.ending = true
              grp.detached = true
            groupEnding = true
          elif not wouldBlock(w):
            withLock grp.lock:
              grp.reaped = true
              grp.winExitCode = WinTerminatedExitCode
              grp.ending = true
              grp.detached = true
            groupEnding = true
      if not groupEnding:
        h.sup.confirmMemberAlone(
          h, if why.len > 0: why else: "member carrier lost; Module Host continued"
        )
      else:
        h.sup.wakeUp()
      return
    if ending:
      h.terminate(if why.len > 0: why else: "the carrier was closed")

  proc route(s: HostSupervisor, h: Host, f: seq[byte]): bool =
    ## One frame from the host; false once its carrier is lost.
    type K = LcnCarrierMessageKind
    when defined(lcnTestHooks):
      if testBreak(h):
        h.carrierLost("the carrier to the Module Host failed: a malformed frame")
        return false
    when defined(lcnTestHooks):
      trace(f)
    var m = decodeMessage(f).valueOr:
      h.carrierLost("the carrier to the Module Host failed: a frame does not decode")
      return false
    case m.kind
    of K.lcn_Carrier_sandbox_ack:
      if m.arm_lcn_Carrier_sandbox_ack.error.isSome:
        withLock h.lock:
          h.orderly = true
      try:
        h.lane0.send(f)
      except Exception:
        discard
    of K.lcn_Carrier_initialized, K.lcn_Carrier_applied:
      try:
        h.lane0.send(f)
      except Exception:
        discard
    of K.lcn_Carrier_init_failed, K.lcn_Carrier_fatal, K.lcn_Carrier_hello_refused:
      # [G1128] A protocol refusal is an orderly end too: the record keeps the
      # Loader's message.
      withLock h.lock:
        h.orderly = true # [R7 (c)]
      try:
        h.lane0.send(f)
      except Exception:
        discard
    of K.lcn_Carrier_released:
      withLock h.lock:
        h.released = true
        h.orderly = true
      try:
        h.lane0.send(f)
      except Exception:
        discard
    of K.lcn_Carrier_rc_call, K.lcn_Carrier_rc_subscribe,
        K.lcn_Carrier_rc_connect_remote, K.lcn_Carrier_rc_release_remote,
        K.lcn_Carrier_rc_publish, K.lcn_Carrier_rc_deliver, K.lcn_Carrier_rc_prepare,
        K.lcn_Carrier_rc_async_release, K.lcn_Carrier_rc_materialize,
        K.lcn_Carrier_connect_route, K.lcn_Carrier_rc_link_result,
        K.lcn_Carrier_rc_link_admit, K.lcn_Carrier_rc_link_closed,
        K.lcn_Carrier_rc_link_released:
      s.enqueue(h, move m)
    of K.lcn_Carrier_rc_unsubscribe:
      let u = m.arm_lcn_Carrier_rc_unsubscribe
      if u.in_handler.isSome:
        var beside = false
        withLock h.lock:
          let p = h.findSub(u.in_handler.get)
          if p != nil and p.delivering:
            beside = true
            try:
              p.nested.send(f)
            except Exception:
              beside = false
            broadcast(h.cond)
        if beside:
          return true
      s.enqueue(h, move m)
    of K.lcn_Carrier_rc_delivered:
      let d = m.arm_lcn_Carrier_rc_delivered
      var ahead = false
      withLock h.lock:
        let p = h.findSub(d.local)
        if p != nil:
          # [SPEC RUNTIME l.889, l.891; G267] The host's frames are untrusted
          # input: an acknowledgement of an entry not yet sent would let later
          # entries pass before its handler returned (G178).
          if d.seq > p.sent:
            ahead = true
          elif d.seq > p.acked:
            p.acked = d.seq
          broadcast(h.cond)
      if ahead:
        h.carrierLost(
          "the carrier to the Module Host failed: an acknowledgement of an entry not sent"
        )
        return false
    of K.lcn_Carrier_rc_async_submit, K.lcn_Carrier_rc_async_cancel:
      h.asyncOp(m)
    of K.lcn_Carrier_call_ended:
      h.toDispatch(m.arm_lcn_Carrier_call_ended.call, f)
    of K.lcn_Carrier_scoped_check:
      h.toDispatch(m.arm_lcn_Carrier_scoped_check.call, f)
    of K.lcn_Carrier_scoped_admit:
      h.toDispatch(m.arm_lcn_Carrier_scoped_admit.call, f)
    of K.lcn_Carrier_scoped_done:
      h.toDispatch(m.arm_lcn_Carrier_scoped_done.call, f)
    of K.lcn_Carrier_io_hello, K.lcn_Carrier_io_established, K.lcn_Carrier_io_dispatch,
        K.lcn_Carrier_io_stop, K.lcn_Carrier_io_closed, K.lcn_Carrier_io_subscribe,
        K.lcn_Carrier_io_unsubscribe, K.lcn_Carrier_io_publish_failed,
        K.lcn_Carrier_io_publish_result, K.lcn_Carrier_io_local_failure:
      # [G273] An event of the host's loop, as the Runtime's own loop reports
      # it. A host without an endpoint has no loop to report from.
      var served: bool
      withLock h.lock:
        served = h.endpointPath != nil
      let ev = toEvent(m, h.index)
      if not served or ev.isErr:
        h.carrierLost(
          "the carrier to the Module Host failed: " &
            (if served: ev.error else: "an endpoint event from a host with no endpoint")
        )
        return false
      if ev.get.isSome and s.onIo != nil:
        s.onIo(ev.get.get, s.onIoCtx)
    else:
      h.carrierLost(
        "the carrier to the Module Host failed: an unexpected " & $m.kind & " message"
      )
      return false
    true

  proc readHost(s: HostSupervisor, h: Host, r: var FrameReader) =
    var frames: seq[seq[byte]]
    let (o, why) = readFrames(h.daemonFd, r, frames)
    for f in frames:
      if not s.route(h, f):
        return
    case o
    of roFrames:
      discard
    of roClosed:
      h.carrierLost("")
    of roFailed:
      h.carrierLost("the carrier to the Module Host failed: " & why)

  proc readRest(s: HostSupervisor, h: Host, r: var FrameReader) =
    ## What the host wrote last: what its carrier holds now.
    for _ in 0 ..< 64:
      var down: bool
      withLock h.lock:
        down = h.carrierDown
      if down:
        break
      when defined(posix):
        var p = TPollfd(fd: h.daemonFd, events: POLLIN)
        if posix.poll(addr p, 1, 0) <= 0:
          break
      elif defined(windows):
        var fd = h.daemonFd
        var ready: uint8
        if winPollSockets(0, addr fd, 1, 0, 0, addr ready, nil) <= 0 or ready == 0:
          break
      s.readHost(h, r)

  proc confirm(s: HostSupervisor, h: Host, r: var FrameReader) =
    ## [R3] The host is reaped and its group is gone: what it wrote last is
    ## read, then the end is final.
    s.readRest(h, r)
    var e: HostEnd
    withLock h.lock:
      h.carrierDown = true
      e = h.endOf()
    h.stopSender()
    when defined(lcnTestHooks):
      recordEnd(e)
    when defined(windows):
      # [Track B; B-C7; Fix 7] `reapStep` has confirmed `jobActiveCount == 0`;
      # revoke per-instance AppContainer ACEs and delete the ephemeral profile
      # BEFORE `onEnd` / `h.confirmed = true` so callers observing confirmed end
      # see cleaned ACLs and no race with a subsequent re-realization.
      if h.sandboxed:
        cleanupWinSandbox(h)
    # [R27] The Runtime hears of the end before the Loader's waits return, so
    # the end is handled before any answer the Loader gives because of it.
    if s.onEnd != nil:
      s.onEnd(s.onEndCtx, h, e)
    withLock h.lock:
      h.confirmed = true
      broadcast(h.cond)
    h.releaseAllRemotes()
    h.endDispatches()
    when defined(posix):
      discard posix.shutdown(SocketHandle(h.daemonFd), SHUT_RDWR)
    elif defined(windows):
      discard shutdownBoth(h.daemonFd)
    try:
      h.lane0.send(@[])
    except Exception:
      discard

  proc reapStep(s: HostSupervisor, h: Host, r: var FrameReader): bool =
    ## One supervision step for a live host; true once its end is confirmed.
    when defined(posix):
      var pid: cint
      var reaped: bool
      withLock h.lock:
        pid = h.pid
        reaped = h.reaped
      if not reaped:
        var st: cint
        let w = waitpid(Pid(pid), st, WNOHANG)
        if w == Pid(pid):
          withLock h.lock:
            h.reaped = true
            h.waitStatus = st
          reaped = true
        elif w < 0 and errno == ECHILD:
          withLock h.lock:
            h.reaped = true
          reaped = true
      if not reaped:
        return false
      var killed: bool
      withLock h.lock:
        killed = h.groupKilled
        h.groupKilled = true
      if not killed and signalGroup(pid, SIGKILL) == gsRefused:
        refusedSignal(pid, "the reaped host's group")
      when defined(lcnTestHooks):
        if testHeld(h):
          return false
      # [I147] A refused leader has no group to wait for: its end is confirmed.
      if signalGroup(pid, 0) in {gsGone, gsRefused}:
        s.confirm(h, r)
        return true
      false
    elif defined(windows):
      var ph: uint64
      var job: WinJob
      var reaped: bool
      withLock h.lock:
        ph = h.winProc.procHandle
        job = h.winJob
        reaped = h.reaped
      if not reaped:
        var code: uint32
        let w = winWaitProcess(uint(ph), 0'u32, addr code)
        if w == 0:
          withLock h.lock:
            h.reaped = true
            h.winExitCode = code
          reaped = true
        elif not wouldBlock(w):
          withLock h.lock:
            h.reaped = true
            h.winExitCode = WinTerminatedExitCode
          reaped = true
      if not reaped:
        return false
      var killed: bool
      withLock h.lock:
        killed = h.groupKilled
        h.groupKilled = true
      if not killed and job.handle != 0'u64:
        discard terminateJob(job, WinTerminatedExitCode)
      when defined(lcnTestHooks):
        if testHeld(h):
          return false
      let active = jobActiveCount(job)
      if active.isErr or active.get == 0'u32:
        s.confirm(h, r)
        return true
      false

  when defined(posix) or defined(windows):
    proc readGroup(
        s: HostSupervisor,
        g: GroupHost,
        r: var FrameReader,
        readers: var Table[uint, FrameReader],
    ) =
      var frames: seq[seq[byte]]
      let (o, why) = readFrames(g.daemonCtlFd, r, frames)
      for f in frames:
        let mRes = decodeMessage(f)
        if mRes.isErr:
          withLock g.lock:
            g.ctlDown = true
          try:
            g.ackCh.send(GroupAck(kind: gaEof))
          except Exception:
            discard
          terminateGroup(g, "group control channel frame does not decode")
          return
        let m = mRes.get
        case m.kind
        of LcnCarrierMessageKind.lcn_Carrier_group_member_ack:
          let a = m.arm_lcn_Carrier_group_member_ack
          try:
            if a.error.isSome:
              g.ackCh.send(
                GroupAck(kind: gaError, memberSeq: a.member_seq, text: a.error.get)
              )
            else:
              g.ackCh.send(GroupAck(kind: gaOk, memberSeq: a.member_seq))
          except Exception:
            discard
        of LcnCarrierMessageKind.lcn_Carrier_group_hello_refused:
          let hr = m.arm_lcn_Carrier_group_hello_refused
          withLock g.lock:
            g.ctlDown = true
          try:
            g.ackCh.send(
              GroupAck(
                kind: gaRefused,
                text: "host speaks " & hr.host & ", runtime speaks " & hr.runtime,
              )
            )
          except Exception:
            discard
          terminateGroup(g, "group carrier protocol refused")
          return
        of LcnCarrierMessageKind.lcn_Carrier_group_member_ended:
          let me = m.arm_lcn_Carrier_group_member_ended
          var found: Host = nil
          withLock g.lock:
            var cur = g.members
            while cur != nil:
              if cur.memberSeq == me.member_seq:
                found = cur
                retain(found)
                break
              cur = cur.groupNext
          if found != nil:
            var wasOrderly = false
            withLock found.lock:
              found.memberEndedOnCtl = true
              wasOrderly = found.orderly or found.released
              broadcast(found.cond)
            if me.carrier_lost and not wasOrderly:
              var gEnd = false
              withLock g.lock:
                gEnd = g.ending or g.terminating or g.confirmed
              if not gEnd:
                # [IMPL-DECISION G1436] This notice can be read before the member's own
                # carrier: what it wrote last, such as `hello_refused`, comes first.
                readers.withValue(cast[uint](found), own):
                  s.readRest(found, own[])
                s.confirmMemberAlone(
                  found, "member carrier lost; Module Host continued"
                )
            dropHost(found)
        else:
          withLock g.lock:
            g.ctlDown = true
          try:
            g.ackCh.send(GroupAck(kind: gaEof))
          except Exception:
            discard
          terminateGroup(g, "unexpected group control message: " & $m.kind)
          return
      if o != roFrames:
        var wasShut = false
        withLock g.lock:
          g.ctlDown = true
          wasShut = g.shut
        try:
          g.ackCh.send(GroupAck(kind: gaEof))
        except Exception:
          discard
        if not wasShut:
          terminateGroup(
            g,
            if why.len > 0:
              "group control channel failed: " & why
            else:
              "group control channel closed unexpectedly",
          )

    proc confirmGroup(
        s: HostSupervisor, g: GroupHost, readers: var Table[uint, FrameReader]
    ) =
      var remaining: seq[Host]
      var gStatus: cint = 0
      when defined(windows):
        var gWinCode: uint32 = 0
      withLock s.lock:
        withLock g.lock:
          g.ending = true
          g.detached = true
          g.ctlDown = true
          g.hostGone = true
          gStatus = g.waitStatus
          when defined(windows):
            gWinCode = g.winExitCode
          var cur = g.members
          g.members = nil
          g.liveMembers = 0
          while cur != nil:
            let nxt = cur.groupNext
            cur.groupNext = nil
            remaining.add(cur)
            cur = nxt
      try:
        g.ackCh.send(GroupAck(kind: gaEof))
      except Exception:
        discard
      for h in remaining:
        withLock h.lock:
          if not h.confirmed:
            h.waitStatus = gStatus
            when defined(windows):
              h.winExitCode = gWinCode
        var alreadyConfirmed = false
        withLock h.lock:
          alreadyConfirmed = h.confirmed
        if not alreadyConfirmed:
          if cast[uint](h) in readers:
            try:
              s.confirm(h, readers[cast[uint](h)])
            except KeyError:
              var dummy = newCarrierReader()
              s.confirm(h, dummy)
          else:
            var dummy = newCarrierReader()
            s.confirm(h, dummy)
        readers.del(cast[uint](h))
        if s.unlistHost(h):
          dropHost(h) # supervision list ref
        dropHost(h) # g.members ref
      withLock g.lock:
        g.confirmed = true
        broadcast(g.cond)

    proc reapGroupStep(
        s: HostSupervisor, g: GroupHost, readers: var Table[uint, FrameReader]
    ): bool =
      when defined(posix):
        var pid: cint
        var reaped: bool
        withLock g.lock:
          if not g.spawned:
            return g.confirmed
          pid = g.pid
          reaped = g.reaped
        if not reaped:
          var st: cint
          let w = waitpid(Pid(pid), st, WNOHANG)
          if w == Pid(pid):
            withLock g.lock:
              g.reaped = true
              g.waitStatus = st
            reaped = true
          elif w < 0 and errno == ECHILD:
            withLock g.lock:
              g.reaped = true
            reaped = true
        if not reaped:
          return false
        var killed: bool
        withLock g.lock:
          killed = g.groupKilled
          g.groupKilled = true
        if not killed and signalGroup(pid, SIGKILL) == gsRefused:
          refusedSignal(pid, "the reaped group host's process group")
        if signalGroup(pid, 0) in {gsGone, gsRefused}:
          s.confirmGroup(g, readers)
          return true
        false
      elif defined(windows):
        var ph: uint64
        var job: WinJob
        var reaped: bool
        withLock g.lock:
          if not g.spawned:
            return g.confirmed
          ph = g.winProc.procHandle
          job = g.winJob
          reaped = g.reaped
        if not reaped:
          var code: uint32
          let w = winWaitProcess(uint(ph), 0'u32, addr code)
          if w == 0:
            withLock g.lock:
              g.reaped = true
              g.winExitCode = code
            reaped = true
          elif not wouldBlock(w):
            withLock g.lock:
              g.reaped = true
              g.winExitCode = WinTerminatedExitCode
            reaped = true
        if not reaped:
          return false
        var killed: bool
        withLock g.lock:
          killed = g.groupKilled
          g.groupKilled = true
        if not killed and job.handle != 0'u64:
          discard terminateJob(job, WinTerminatedExitCode)
        let active = jobActiveCount(job)
        if active.isErr or active.get == 0'u32:
          s.confirmGroup(g, readers)
          return true
        false

    proc runGroupSpawns(s: HostSupervisor) =
      var p: ptr GroupSpawnReq
      withLock s.lock:
        p = s.groupSpawns
        s.groupSpawns = nil
      while p != nil:
        let n = p.next
        let g = p.g
        when defined(posix):
          var pid: cint = -1
          let r =
            if s.closing.load:
              cint(-ECANCELED)
            else:
              let parent = ParentFlag & $getpid()
              var argv =
                [cstring(ProgramName), cstring(parent), cstring(GroupFlag), nil, nil]
              var ai = 3
              if s.allowCoreDumps:
                argv[ai] = cstring(AllowCoreDumpsFlag)
                inc ai
              let (path, env, disclaim) =
                if g.program >= 0 and g.program < s.programCount:
                  let pr = s.programs[g.program]
                  (pr.path, pr.env, pr.disclaim)
                else:
                  (s.program, s.env, false)
              var dis = cint(if disclaim: 1 else: 0)
              when defined(lcnTestHooks):
                if disclaim and disclaimMissing.exchange(false):
                  dis = 2
              lcnHostSpawn(
                path,
                cast[cstringArray](addr argv[0]),
                env,
                g.hostCtlFd,
                cint(-1),
                p.lock,
                cint(-1),
                addr pid,
                dis,
              )
          if r == 0:
            var late = false
            withLock g.lock:
              g.pid = pid
              late = g.terminating
            if late and signalGroup(pid, SIGKILL) == gsRefused:
              refusedSignal(pid, "a group host ended before its spawn")
            if s.closing.load:
              terminateGroup(g, "the Runtime is closing")
          withLock s.lock:
            p.rc = r
            p.done = true
            broadcast(s.spawned)
        elif defined(windows):
          var r: cint = 0
          var errMsg = ""
          if s.closing.load:
            r = -1
            errMsg = "the Runtime is closing"
          else:
            var jobRes = createKillOnCloseJob()
            if jobRes.isErr:
              r = -1
              errMsg = jobRes.error
            else:
              var job = jobRes.get
              let (path, progEnv) =
                if g.program >= 0 and g.program < s.programCount:
                  let pr = s.programs[g.program]
                  (pr.path, pr.env)
                else:
                  (s.program, s.env)
              var envSeq: seq[string]
              var ei = 0
              while progEnv[ei] != nil:
                envSeq.add($progEnv[ei])
                inc ei
              var groupArgs = @[ParentFlag & $getCurrentProcessId(), GroupFlag]
              if s.allowCoreDumps:
                groupArgs.add(AllowCoreDumpsFlag)
              let spawned = winSpawnHostProc(
                $path,
                envSeq,
                g.hostCtlFd,
                cint(-1),
                p.lock,
                Opt.some(groupArgs),
                cint(-1),
                job = job,
              )
              if spawned.isErr:
                closeJob(job)
                r = -1
                errMsg = spawned.error
              else:
                let wp = spawned.get
                var late = false
                withLock g.lock:
                  g.winProc = wp
                  g.winJob = job
                  g.pid = cint(wp.pid)
                  late = g.terminating
                if late:
                  discard terminateJob(job, WinTerminatedExitCode)
                if s.closing.load:
                  terminateGroup(g, "the Runtime is closing")
          withLock s.lock:
            p.rc = r
            if r != 0:
              p.errText = clipText(errMsg)
            p.done = true
            broadcast(s.spawned)
        p = n

  proc runSpawns(s: HostSupervisor) =
    ## Supervision thread: the spawns waiting; refused once the Runtime closes.
    var p: ptr SpawnReq
    withLock s.lock:
      p = s.spawns
      s.spawns = nil
    while p != nil:
      let n = p.next
      when defined(posix):
        var pid: cint = -1
        let r =
          if s.closing.load:
            cint(-ECANCELED)
          else:
            let parent = ParentFlag & $getpid() # [G264, amended 2026-11-21]
            var argv = [cstring(ProgramName), cstring(parent), nil, nil, nil]
            var ai = 2
            if s.allowCoreDumps:
              argv[ai] = cstring(AllowCoreDumpsFlag) # [G795] absent when off
              inc ai
            if p.h.sandboxed:
              argv[ai] = cstring(SandboxFlag) # [Track B; B-C2]
              inc ai
            let (path, env, disclaim) = s.programOf(p.h) # [G1121]
            var dis = cint(if disclaim: 1 else: 0) # [G1123]
            when defined(lcnTestHooks):
              if disclaim and disclaimMissing.exchange(false):
                dis = 2
            lcnHostSpawn(
              path,
              cast[cstringArray](addr argv[0]),
              env,
              p.h.hostFd,
              p.listener,
              p.lock,
              p.system,
              addr pid,
              dis,
            )
        if r == 0:
          let h = p.h
          retain(h) # the supervision list's
          var late = false
          withLock h.lock:
            h.pid = pid
            h.spawned = true
            late = h.terminating
          if late and signalGroup(pid, SIGKILL) == gsRefused:
            refusedSignal(pid, "a host ended before its spawn")
          withLock s.lock:
            h.listed = true
            h.next = s.hosts
            s.hosts = h
          if s.closing.load:
            # [IMPL] Listed after the close collected the live hosts.
            h.terminate("the Runtime is closing")
        withLock s.lock:
          p.rc = r
          p.done = true
          broadcast(s.spawned)
      elif defined(windows):
        var r: cint = 0
        var errMsg = ""
        if s.closing.load:
          r = -1
          errMsg = "the Runtime is closing"
        elif p.h.sandboxed:
          var msgOpt = Opt.none(LcnCarrierSandbox)
          if p.h.sandboxBytes != nil and p.h.sandboxLen > 0:
            var bytes = newSeq[byte](p.h.sandboxLen)
            copyMem(addr bytes[0], p.h.sandboxBytes, p.h.sandboxLen)
            let dec = LcnCarrierSandbox.decode(bytes)
            if dec.isOk:
              msgOpt = Opt.some(dec.get)
            else:
              errMsg = dec.error
          else:
            errMsg = "no sandbox policy attached to host"
          if msgOpt.isNone:
            r = -1
          else:
            let msg = msgOpt.get
            let profName = "lcn.sandbox." & $getCurrentProcessId() & "." & $p.h.index
            let sidRes = createAppContainer(profName)
            if sidRes.isErr:
              r = -1
              errMsg = sidRes.error
            else:
              let acSid = sidRes.get
              withLock p.h.lock:
                p.h.winAcProfile = sharedCString(profName)
                p.h.winAcSid = sharedCString(acSid)
              var jobRes = createSandboxJob(
                msg.max_processes, msg.max_memory_bytes, msg.max_cpu_seconds,
                msg.process_spawn,
              )
              if jobRes.isErr:
                cleanupWinSandbox(p.h)
                r = -1
                errMsg = jobRes.error
              else:
                var job = jobRes.get
                var aclErr = ""
                proc grant(path: string, mode: cint): bool =
                  if path.len == 0:
                    return true
                  let gr = grantAppContainerPath(acSid, path, mode)
                  if gr.isErr:
                    aclErr = gr.error
                    return false
                  addWinAcGrant(p.h, path)
                  true

                var artPath, statePath: string
                withLock p.h.lock:
                  if p.h.sandboxArtifactPath != nil:
                    artPath = $p.h.sandboxArtifactPath
                  if p.h.sandboxStateDir != nil:
                    statePath = $p.h.sandboxStateDir
                let (prog, progEnv, _) = s.programOf(p.h) # [G1121]
                var okAcl =
                  grant($prog, 0'i32) and grant(parentDir($prog), 0'i32) and
                  grant(artPath, 0'i32) and grant(parentDir(artPath), 0'i32)
                if okAcl and statePath.len > 0:
                  okAcl = grant(statePath, 2'i32)
                if okAcl and msg.fs_read.isSome:
                  let readMode = if msg.process_spawn: 0'i32 else: 1'i32
                  for rp in msg.fs_read.get:
                    if msg.process_spawn:
                      # [Track B; Fix 2] W^X defense-in-depth on additive NTFS ACLs.
                      if statePath.len > 0 and pathSubpath(statePath, rp):
                        aclErr =
                          "process-spawn with fs-read enclosing state_dir violates W^X"
                        okAcl = false
                        break
                      if msg.fs_write.isSome:
                        for wp in msg.fs_write.get:
                          if pathSubpath(wp, rp):
                            aclErr =
                              "process-spawn with fs-read enclosing fs-write violates W^X"
                            okAcl = false
                            break
                        if not okAcl:
                          break
                    if not grant(rp, readMode):
                      okAcl = false
                      break
                if okAcl and msg.fs_write.isSome:
                  for wp in msg.fs_write.get:
                    if not grant(wp, 2'i32):
                      okAcl = false
                      break
                if not okAcl:
                  closeJob(job)
                  cleanupWinSandbox(p.h)
                  r = -1
                  errMsg = aclErr
                else:
                  var envSeq: seq[string]
                  var ei = 0
                  while progEnv[ei] != nil:
                    envSeq.add($progEnv[ei])
                    inc ei
                  let spawned = winSpawnSandboxHostProc(
                    $prog,
                    envSeq,
                    p.h.hostFd,
                    p.listener,
                    p.lock,
                    p.system,
                    job,
                    acSid,
                    allowNetOutbound = msg.net_outbound_tcp or msg.net_outbound_udp,
                    allowNetListen = msg.net_listen_tcp or msg.net_listen_udp,
                    allowSpawn = msg.process_spawn,
                  )
                  if spawned.isErr:
                    closeJob(job)
                    cleanupWinSandbox(p.h)
                    r = -1
                    errMsg = spawned.error
                  else:
                    let wp = spawned.get
                    let h = p.h
                    retain(h) # the supervision list's
                    var late = false
                    withLock h.lock:
                      h.winProc = wp
                      h.winJob = job
                      h.pid = cint(wp.pid)
                      h.spawned = true
                      late = h.terminating
                    if late:
                      discard terminateJob(job, WinTerminatedExitCode)
                    withLock s.lock:
                      h.listed = true
                      h.next = s.hosts
                      s.hosts = h
                    if s.closing.load:
                      h.terminate("the Runtime is closing")
        else:
          var jobRes = createKillOnCloseJob()
          if jobRes.isErr:
            r = -1
            errMsg = jobRes.error
          else:
            var job = jobRes.get
            let (prog, progEnv, _) = s.programOf(p.h) # [G1121]
            var envSeq: seq[string]
            var ei = 0
            while progEnv[ei] != nil:
              envSeq.add($progEnv[ei])
              inc ei
            let spawned = winSpawnHostProc(
              $prog,
              envSeq,
              p.h.hostFd,
              p.listener,
              p.lock,
              Opt.none(seq[string]),
              p.system,
              job = job,
            )
            if spawned.isErr:
              closeJob(job)
              r = -1
              errMsg = spawned.error
            else:
              let wp = spawned.get
              let h = p.h
              retain(h) # the supervision list's
              var late = false
              withLock h.lock:
                h.winProc = wp
                h.winJob = job
                h.pid = cint(wp.pid)
                h.spawned = true
                late = h.terminating
              if late:
                discard terminateJob(job, WinTerminatedExitCode)
              withLock s.lock:
                h.listed = true
                h.next = s.hosts
                s.hosts = h
              if s.closing.load:
                h.terminate("the Runtime is closing")
        withLock s.lock:
          p.rc = r
          if r != 0:
            p.errText = clipText(errMsg)
          p.done = true
          broadcast(s.spawned)
      p = n

  proc superviseLoop(s: HostSupervisor) =
    var readers: Table[uint, FrameReader]
    var groupReaders: Table[uint, FrameReader]
    when defined(posix):
      var buf: array[64, byte]
    while true:
      s.runSpawns()
      s.runGroupSpawns()
      var live, watched: seq[Host]
      var liveGroups, watchedGroups: seq[GroupHost]
      var stop: bool
      withLock s.lock:
        var p = s.hosts
        while p != nil:
          retain(p)
          live.add(p)
          p = p.next
        var gp = s.groups
        while gp != nil:
          retainGroup(gp)
          liveGroups.add(gp)
          gp = gp.next
        # Under the lock: a spawn admitted before the close is run (refused).
        stop =
          s.closing.load and live.len == 0 and s.spawns == nil and s.groups == nil and
          s.groupSpawns == nil
      for h in live:
        if cast[uint](h) notin readers:
          readers[cast[uint](h)] = newCarrierReader()
        var down: bool
        withLock h.lock:
          down = h.carrierDown
        if not down:
          watched.add(h)
      for g in liveGroups:
        if cast[uint](g) notin groupReaders:
          groupReaders[cast[uint](g)] = newCarrierReader()
        var watchCtl = false
        withLock g.lock:
          watchCtl = g.spawned and not g.ctlDown and g.daemonCtlFd >= 0
        if watchCtl:
          watchedGroups.add(g)
      if stop:
        for h in live:
          dropHost(h)
        for g in liveGroups:
          dropGroup(g)
        break
      when defined(posix):
        var fds = newSeq[TPollfd](1 + watched.len + watchedGroups.len)
        fds[0] = TPollfd(fd: s.wake[0], events: POLLIN)
        for i, h in watched:
          fds[1 + i] = TPollfd(fd: h.daemonFd, events: POLLIN)
        for j, g in watchedGroups:
          fds[1 + watched.len + j] = TPollfd(fd: g.daemonCtlFd, events: POLLIN)
        discard posix.poll(addr fds[0], Tnfds(fds.len), TickMs)
        if (fds[0].revents and POLLIN) != 0:
          while posix.read(s.wake[0], addr buf[0], buf.len) > 0:
            discard
        for j, g in watchedGroups:
          if fds[1 + watched.len + j].revents != 0:
            try:
              s.readGroup(g, groupReaders[cast[uint](g)], readers)
            except KeyError:
              discard
        for i, h in watched:
          if fds[1 + i].revents != 0:
            try:
              s.readHost(h, readers[cast[uint](h)])
            except KeyError:
              discard
      elif defined(windows):
        let total = watched.len + watchedGroups.len
        var fds = newSeq[cint](total)
        var ready = newSeq[uint8](total)
        for i, h in watched:
          fds[i] = h.daemonFd
        for j, g in watchedGroups:
          fds[watched.len + j] = g.daemonCtlFd
        let fdPtr =
          if fds.len > 0:
            addr fds[0]
          else:
            nil
        let rdPtr =
          if ready.len > 0:
            addr ready[0]
          else:
            nil
        var woke: cint = 0
        discard
          winPollSockets(s.wakeEv, fdPtr, cint(fds.len), 0, TickMs, rdPtr, addr woke)
        for j, g in watchedGroups:
          if ready[watched.len + j] != 0'u8:
            try:
              s.readGroup(g, groupReaders[cast[uint](g)], readers)
            except KeyError:
              discard
        for i, h in watched:
          if ready[i] != 0'u8:
            try:
              s.readHost(h, readers[cast[uint](h)])
            except KeyError:
              discard
      for h in live:
        if h.hostGroup() != nil:
          var grpConfirmed = false
          withLock h.lock:
            grpConfirmed = h.confirmed
          if grpConfirmed:
            readers.del(cast[uint](h))
            if s.unlistHost(h):
              dropHost(h) # the supervision list's
          continue
            # group members are reaped via `reapGroupStep` or detached in `leaveGroup`
        var done = false
        try:
          done = s.reapStep(h, readers[cast[uint](h)])
        except KeyError:
          discard
        if done:
          readers.del(cast[uint](h))
          if s.unlistHost(h):
            dropHost(h) # the supervision list's
      for g in liveGroups:
        if s.reapGroupStep(g, readers):
          groupReaders.del(cast[uint](g))
          withLock s.lock:
            var gp = addr s.groups
            while gp[] != nil:
              if gp[] == g:
                gp[] = g.next
                g.next = nil
                break
              gp = addr gp[].next
          dropGroup(g) # supervision list ref
      for h in live:
        dropHost(h)
      for g in liveGroups:
        dropGroup(g)

  proc superviseMain(s: HostSupervisor) {.thread.} =
    superviseLoop(s)
    releasePerThread()

  proc startThreads(s: HostSupervisor): Result[void, string] =
    withLock s.lock:
      if s.started:
        return ok()
      when defined(posix):
        var p: array[2, cint]
        if posix.pipe(p) != 0:
          return err("the supervision wake pipe cannot be made")
        for fd in p:
          discard fcntl(fd, F_SETFD, FD_CLOEXEC)
          discard fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) or O_NONBLOCK)
        s.wake = p
      elif defined(windows):
        s.wakeEv = winCreateEvent()
        if s.wakeEv == 0:
          return err("the supervision wake event cannot be made")
      try:
        createThread(s.thread, superviseMain, s)
      except Exception as e:
        return err("the supervision thread cannot start: " & e.msg)
      s.started = true
    ok()

  proc busy*(s: HostSupervisor): bool =
    ## A host is still supervised, being spawned, or has a Runtime Control
    ## request queued or running: the Runtime thread is still needed.
    if s == nil:
      return false
    withLock s.lock:
      result =
        s.hosts != nil or s.spawns != nil or s.groups != nil or s.groupSpawns != nil or
        s.counts.waiting > 0 or s.counts.idle < s.counts.count

  proc closeSupervisor*(s: HostSupervisor) =
    ## [plan §2.3] At engine close: every live host is ended and reaped, then
    ## the threads are joined and everything is freed.
    if s == nil:
      return
    s.closing.store(true)
    var live: seq[Host]
    var liveGroups: seq[GroupHost]
    withLock s.lock:
      var p = s.hosts
      while p != nil:
        retain(p)
        live.add(p)
        p = p.next
      var gp = s.groups
      while gp != nil:
        retainGroup(gp)
        liveGroups.add(gp)
        gp = gp.next
    for g in liveGroups:
      terminateGroup(g, "the Runtime is closing")
    for h in live:
      if h.hostGroup() == nil:
        h.terminate("the Runtime is closing")
    for g in liveGroups:
      dropGroup(g)
    for h in live:
      dropHost(h)
    var started: bool
    withLock s.lock:
      started = s.started
    if started:
      s.wakeUp()
      try:
        joinThread(s.thread)
      except Exception:
        discard
      var n: int
      withLock s.lock:
        n = s.counts.count
      for _ in 0 ..< n:
        try:
          s.jobs.send(ProxyJob())
        except Exception:
          discard
      for i in 0 ..< n:
        try:
          joinThread(s.workers[i])
        except Exception:
          discard
      when defined(posix):
        for fd in s.wake:
          discard posix.close(fd)
      elif defined(windows):
        if s.wakeEv != 0:
          discard winCloseHandle(s.wakeEv)
          s.wakeEv = 0
    when defined(windows):
      if s.carrierDir != nil:
        discard winRemoveDir(s.carrierDir)
        deallocShared(s.carrierDir)
        s.carrierDir = nil
    s.jobs.drainClose()
    freeSharedEnv(s.env)
    deallocShared(s.program)
    for i in 0 ..< s.programCount:
      freeSharedEnv(s.programs[i].env)
      deallocShared(s.programs[i].path)
    if s.programs != nil:
      deallocShared(s.programs)
    deinitCond(s.spawned)
    deinitLock(s.lock)
    freeShared(s)

else:
  # [plan §2.1] Stand-ins: hosted placement is not supported here.
  const Unsupported = "hosted placement is not supported on this platform"

  proc newSupervisor*(
      program: string, envNames: openArray[string], allowCoreDumps = false
  ): HostSupervisor =
    nil

  proc addProgram*(
      s: HostSupervisor, path: string, envNames: openArray[string], disclaim: bool
  ): int =
    -1

  proc setProgram*(h: Host, index: int) =
    discard

  proc setEndNotify*(s: HostSupervisor, fn: EndNotify, ctx: pointer) =
    discard

  proc setAbandon*(s: HostSupervisor, fn: AbandonFn) =
    discard

  proc newHost*(
      s: HostSupervisor,
      rc: ptr LogosRuntimeControlBinding,
      publish: LogosPublishFn,
      publishUserData: pointer,
      payloadDepth: int,
      lockFd: cint = -1,
  ): Result[Host, string] =
    err(Unsupported)

  proc retain*(h: Host) =
    discard

  proc freeWith*(h: Host, services: ptr AttemptServices) =
    freeShared(services)

  proc dropHost*(h: Host) =
    discard

  proc nextRequest*(h: Host): uint64 =
    0

  proc ended*(h: Host): bool =
    true

  proc sendMsg*(h: Host, m: LcnCarrierMessage): Result[void, string] =
    err(Unsupported)

  proc forwardSubscriptionEnds*(h: Host) =
    discard

  proc forwardSubscriptionEnd*(h: Host, id: uint64, reason: ErrorCode) =
    discard

  proc notify*(h: Host, m: LcnCarrierMessage) =
    discard

  proc spawnProcess*(
      program: string,
      env: openArray[string],
      carrier: cint,
      listener: cint = -1,
      lock: cint = -1,
      args = Opt.none(seq[string]),
      system: cint = -1,
  ): Result[int, string] =
    err(Unsupported)

  proc spawn*(h: Host, listener: cint = -1, lock: cint = -1): Result[void, string] =
    err(Unsupported)

  proc terminate*(h: Host, reason: string, byRuntime = false): bool {.discardable.} =
    true

  proc noteEnd*(h: Host) =
    discard

  func endHandled*(h: Host): bool =
    false

  proc awaitEnd*(h: Host): HostEnd =
    HostEnd()

  proc endIfConfirmed*(h: Host): Opt[HostEnd] =
    Opt.some(HostEnd())

  proc awaitLane0*(h: Host): Opt[LcnCarrierMessage] =
    Opt.none(LcnCarrierMessage)

  proc awaitLane0*(h: Host, limit: Duration): Opt[LcnCarrierMessage] =
    Opt.none(LcnCarrierMessage)

  proc busy*(s: HostSupervisor): bool =
    false

  proc setLockNotify*(s: HostSupervisor, fn: LockNotify, ctx: pointer) =
    discard

  proc closeSupervisor*(s: HostSupervisor) =
    discard

  proc setIoSink*(s: HostSupervisor, fn: IoSink, ctx: pointer) =
    discard

  func index*(h: Host): uint64 =
    0

  proc setEndpoint*(
      h: Host, listener: cint, path, runtimeId: string, transport: TransportConfig
  ): Result[void, string] =
    err(Unsupported)

  proc setSystem*(h: Host) =
    discard

  proc setSandbox*(h: Host, pol: SandboxPolicy): Result[void, string] =
    err(Unsupported)

  proc openHostChannel*(
      initiator, target: Host,
      channel, initModule, initInstance, targetModule, targetInstance: string,
  ): Result[void, string] =
    err(Unsupported)

  func isSandboxed*(h: Host): bool =
    false

  proc setSandboxPaths*(h: Host, artifactPath, stateDir: string) =
    discard

  proc sandboxMessage*(
      h: Host, artifactPath: string, stateDir: Opt[string]
  ): Result[LcnCarrierSandbox, string] =
    err(Unsupported)

  proc setSystemEndpoint*(h: Host, listener: cint, path: string): Result[void, string] =
    err(Unsupported)

  proc systemEndpointInit*(h: Host): Opt[string] =
    Opt.none(string)

  proc systemInit*(h: Host): bool =
    false

  proc endpointInit*(
      h: Host
  ): Opt[tuple[path, runtimeId: string, transport: seq[uint64]]] =
    Opt.none(tuple[path, runtimeId: string, transport: seq[uint64]])

  proc setTransport*(h: Host, transport: TransportConfig): Result[void, string] =
    err(Unsupported)

  proc transportInit*(h: Host): seq[uint64] =
    @[]

  proc submitHosted*(
      ctx: pointer, cmd: var IoCommand
  ): SubmitResult {.nimcall, gcsafe, raises: [].} =
    sbStopped

  proc findHost*(s: HostSupervisor, conn: uint64): Host =
    nil

  proc beginDispatch*(h: Host, call: uint64): HostDispatch =
    nil

  proc nextFrame*(d: HostDispatch): Opt[seq[byte]] =
    Opt.some(newSeq[byte]())

  proc endDispatch*(d: HostDispatch) =
    discard

  proc openOrders*(h: Host) =
    discard

  when defined(lcnTestHooks):
    # [DECISIONS I92] No Module Host here, so none to arm.
    proc setWipeAudit*(patterns: openArray[seq[byte]]) =
      discard

    proc wipeAuditInit*(): seq[seq[byte]] =
      @[]

    proc setHelloProtocolForTests*(protocol: string) =
      discard

    proc helloProtocolForTests*(): string =
      ""

    proc joinGateForTests*(instance: string) =
      discard

    proc helloGateForTests*(instance: string) =
      discard

    proc initGateForTests*(instance: string) =
      discard

    proc lockGateForTests*(instance: string) =
      discard

  proc retainGroup*(g: GroupHost) =
    discard

  proc dropGroup*(g: GroupHost) =
    discard

  proc lockStored*(h: Host): bool =
    false

  proc answerLock*(h: Host, stored: bool) =
    discard

  proc initSent*(h: Host): bool =
    false

  proc hostGroup*(h: Host): GroupHost =
    nil

  proc groupPid*(g: GroupHost): cint =
    -1

  proc groupLockName*(g: GroupHost): string =
    ""

  proc groupGeneration*(g: GroupHost): uint64 =
    0

  proc isGroupConfirmed*(g: GroupHost): bool =
    true

  proc isGroupGone*(g: GroupHost): bool =
    true

  proc awaitEndGroup*(g: GroupHost) =
    discard

  proc terminateGroup*(
      g: GroupHost,
      reason: string,
      offender: Host = nil,
      byRuntime = false,
      operatorGroupStop = false,
  ) =
    discard

  proc activeGroupLockName*(s: HostSupervisor, groupName: string): Opt[string] =
    Opt.none(string)

  proc newGroupLockName*(): string =
    ""

  proc joinOrSpawnGroup*(
      s: HostSupervisor,
      groupName: string,
      programIdx: int,
      workDir: string,
      lockFileName: string,
      h: Host,
      module, instance: string,
      outLockName: var string,
  ): Result[GroupHost, string] =
    err(Unsupported)

  proc supervisor*(h: Host): HostSupervisor =
    nil

  proc leaveGroup*(h: Host): bool =
    false

  when defined(lcnTestHooks):
    proc breakMemberCarrierForTests*(h: Host) =
      discard
