## Remote process supervision (Tier 5 step 5-7a-2; DECISIONS G411, G412;
## 5-7a plan §3.1, §3.8) [IMPL]: the Runtime's side of `logos_remote`. One
## `RemoteSupervisor` per engine, made when `runtime.remote_program` is
## configured and the in-process host (logosd) gave the remote hooks
## (`host.runtimeSetRemoteHooks`): the TLS certificate and the signer.
##
## - **The spawning thread.** Every remote process is spawned by one thread,
##   the supervision thread, made with the supervisor and ended only after
##   every process it spawned is reaped: on Linux the parent-death signal
##   follows the thread that spawned the child (G265's rule, plan §3.1). A
##   start asked for on any other thread (the host's start, a Runtime Control
##   worker enabling a listener) is queued to it and waited for.
## - **A listener** is one process per enabled listener record. The thread
##   binds the TCP address itself (close-on-exec), takes the restart lock
##   `<work_dir>/remote/listener-<hash>.lock` (G275's mechanism), and spawns
##   the program with fd 3 its control channel, fd 4 the listener and fd 5
##   the lock, then sends the snapshot, the test key (process-copy only) and
##   `listen`. The start succeeds once the process answers `listening`
##   (RUNTIME l.3291-3292), or fails TRANSPORT_ERROR: a bind failure, a lock
##   held, a spawn failure, an exit, or no `listening` within the start
##   timeout (`remote.process_start_timeout_ms`, 10 s by default; [IMPL;
##   G1200]). The bound socket stays with the supervisor while the record is
##   enabled, so a restart rebinds nothing.
## - **Restarts.** A listener process that ends while its record is enabled is
##   started again after 1 s, doubling to 30 s at most [IMPL]; each end is
##   noted (`RemoteHooks.note`).
## - **Stops.** Disabling a listener sends `stop`, closes the socket so no new
##   connection arrives at the address (RUNTIME l.3303), and kills the
##   process group 2 s later if it has not exited [IMPL]. Closing the
##   supervisor closes every control channel at once (each process exits on
##   EOF), kills each group after 2 s and reaps them all before it returns
##   (plan §3.1 item 5), so every lock is free when the Runtime ends.
## - **Signing (G410).** A process's `sign` is answered by the host's signer
##   on the supervisor's sign thread, as a TLS server, so a slow signer never
##   holds the supervision loop.
## - **Hello and Runtime Control** (G413) go to the inbound side
##   (`RemoteInbound`, `remoterc.nim`) as they come, on this thread, which
##   must not block; its answers come back through `post`, each to the one
##   process run it is for, so a restarted process never gets an answer meant
##   for its predecessor's connection. Without an inbound side every Hello is
##   refused and the connection closed.
## - **Failed handshakes** (RUN-0587; G571): a listener process's
##   `handshake_failed` reports, while it listens or stops, each become one
##   diagnostic of the engine `newRemoteRc` named (`setEngine`): the
##   listener, the count, the cause and the TLS verifier's step, never a peer.
##   Nothing else changes. A malformed report ends the process.
##
## On Windows no supervisor is made (`newRemoteSupervisor` gives nil): logosd
## does not start there (TRANSPORT l.1133).

{.push raises: [], gcsafe.}

import std/[atomics, locks, monotimes, strutils, tables, times, typedthreads]
import results
import logos_sdk_common/base/[parentwatch, testhooks]
import logos_sdk_common/base/utf8clip
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/outcome
from ../coredumps import AllowCoreDumpsFlag
from ../directstatic import DirectStaticOnly, InProcessRemote
import ../remote/carrier
import ../transport/tls/params
import ./rcaddress
import ./plumbing except Request
when InProcessRemote:
  import ./remoteinproc
when not (defined(posix) or defined(windows)):
  from ./hostsup import nil # compiles hostspawn.c, whose spawn this module calls
from ./sanitizervars import SanitizerVars # [G442, G560] the one list

when defined(posix):
  import std/posix
  from std/os import `/`, createDir, setFilePermissions, FilePermission, getEnv
  # [DECISIONS I147] hostsup's declaration, the only one, and its guarded group signal.
  from ./hostsup import lcnHostSpawn, spawnErrorText, signalGroup, GroupSignal
  import ../transport/io/endpoint

  proc flock(fd: cint, op: cint): cint {.importc, header: "<sys/file.h>".}
elif defined(windows):
  from std/os import `/`, getEnv, getCurrentProcessId, getTempDir, removeDir
  import ../transport/io/[endpoint, sock, winhandoff]
  import ../durable

testHooksMarker("remotesup")

when defined(lcnTestHooks):
  from std/os import sleep

  var reapPauseMs: Atomic[int]

  proc setReapPauseForTests*(ms: int) =
    ## Test hook [G1433]: while a process stops, the supervision thread does nothing for
    ## `ms` between its reads and its look for processes that ended, as when the machine
    ## takes the processor away from it there.
    reapPauseMs.store(ms)

  var supervisionHeld: Atomic[bool]

  proc holdSupervisionForTests*(held: bool) =
    ## Test hook [G1433]: the supervision thread stands still between two of its turns
    ## until this is called with false. It reads no process's channel meanwhile.
    supervisionHeld.store(held)

  var startsHeld: Atomic[bool]

  proc holdStartsForTests*(held: bool) =
    ## Test hook [G1469]: the supervision thread stands still there while a process that it
    ## started has not said yet that it listens or is ready.
    startsHeld.store(held)

const
  RemoteProgramName* = "logos_remote"
  TargetModuleName* = "logos_remote"
    ## [DECISIONS G416; plan §3.1] reserved system name for the target
    ## process's unix-stream local-leg endpoint (`createEndpoint`)
  TickMs = 50 ## [IMPL] the supervision loop's longest wait
  TurnMs = 4 * TickMs
    ## [IMPL-DECISION G1469] the most that the time between two looks at the clock counts
    ## towards a limit (`clock`)
  StopGrace = times.initDuration(seconds = 2)
    ## [IMPL; plan §3.1 item 5] from `stop` or the channel's close to SIGKILL; as every
    ## limit here on the supervision thread's clock
  ReadMax = 4 * 1024 * 1024
    ## [IMPL; G1433] the most that is read from one process's channel at once. More than a
    ## system keeps unread in one, so a read after the process ended leaves nothing of it;
    ## and an end, should something go on writing there
  TargetIdleGrace* = times.initDuration(seconds = 2)
    ## [IMPL; DECISIONS G572] idle grace after the last binding, session, and
    ## once-only connection to a remote Runtime ends before stopping its target
    ## process
  FirstBackoffMs = 1000
  MaxBackoffMs = 30_000
  TestVarPrefix = "LCN_REMOTE_TEST_"
    ## [lcnTestHooks builds] the variables a test passes to the program

const
  ReplyMessageMax* = 512 ## [IMPL] a start's message is cut there (`cutMessage`)
  ReplyPathMax* = 256 ## [IMPL] fits sun_path on every POSIX platform

type
  RemoteSign* = proc(
    data: pointer, process: uint64, role: TlsRole, alg: uint16, input: seq[byte]
  ): SignResult {.nimcall, gcsafe, raises: [].}
    ## [G410] Signs one CertificateVerify input of the process numbered
    ## `process` as `role`, blocking; runs on the supervisor's one sign
    ## thread. The host applies its checks and its limit per process.

  RemoteSignEnd* = proc(data: pointer) {.nimcall, gcsafe, raises: [].}
    ## The sign thread's last call, before it exits: what `sign` made on that
    ## thread is freed there, since under refc no thread frees memory another
    ## thread's heap made.

  RemoteSignDrop* = proc(data: pointer, process: uint64) {.nimcall, gcsafe, raises: [].}
    ## Drops per-process signing rate-limit state once a listener or target stops.

  RemoteNote* = proc(data: pointer, text: string) {.nimcall, gcsafe, raises: [].}
    ## One line for the host's log (a process's end, a restart).

  RemoteInbound* = object
    ## [G413] Who takes what a listener process relays (`remoterc.nim`).
    ## `frame` and `ended` run on the supervision thread and must not block;
    ## answers go back through `post`.
    data*: pointer
    frame*: proc(data: pointer, key: seq[byte], run: uint64, body: seq[byte]) {.
      nimcall, gcsafe, raises: []
    .}
      ## one `hello_judge`, `rc_in` or `conn_closed` body from the process run
      ## `run` of the listener at `key`
    ended*:
      proc(data: pointer, key: seq[byte], run: uint64) {.nimcall, gcsafe, raises: [].}
      ## that process run ended: every connection it had is gone
    close*: proc(data: pointer, tokens: seq[string]) {.nimcall, gcsafe, raises: [].}
      ## the engine ended these admitted connections (`RemoteDriver.close`);
      ## on the calling thread, at once
    rcEvent*: proc(
      data: pointer, token: string, subId: uint64, event: string, bytes: seq[byte]
    ) {.nimcall, gcsafe, raises: [].}
      ## [5-7b; G413 lifted] deliver one RC event on connection `token`
    rcSubEnd*: proc(data: pointer, token: string, subId: uint64, code: ErrorCode) {.
      nimcall, gcsafe, raises: []
    .} ## [5-7b; G413 lifted] end one RC subscription on connection `token`

  RemoteOutbound* = object
    ## [G416, G572] Who takes what a target process relays (`remotesrc.nim`).
    ## `frame` and `ended` run on the supervision thread and must not block;
    ## answers go back through `post`.
    data*: pointer
    frame*: proc(data: pointer, runtime: string, run: uint64, body: seq[byte]) {.
      nimcall, gcsafe, raises: []
    .}
    ended*:
      proc(data: pointer, runtime: string, run: uint64) {.nimcall, gcsafe, raises: [].}

  Post = object
    run: uint64
    frames: seq[seq[byte]]

  RemoteHooks* = object
    ## What the in-process host gives (`host.runtimeSetRemoteHooks`).
    certificate*: seq[byte] ## the Runtime's TLS certificate, DER
    sign*: RemoteSign
    signData*: pointer
    signEnd*: RemoteSignEnd ## nil: `sign` keeps nothing between calls
    signDrop*: RemoteSignDrop ## nil: per-process rate-limit entries stay until `signEnd`
    persist*: RemotePersist ## [Q4] nil: nothing is recorded across a restart
    persistData*: pointer
    note*: RemoteNote
    noteData*: pointer
    testKey*: seq[byte]
      ## [B1: tests only] process-copy: the key each process signs with
      ## itself; empty otherwise

  JobKind = enum
    jkStart
    jkStop
    jkTargetAcquire
    jkTargetRelease
    jkTargetKill
    jkFacadeStart
    jkFacadeStop
    jkFacadeKill
    jkUpdateTrust

  StartReply = object
    ## A start's answer, which the supervision thread writes and the caller
    ## reads and frees. [refc] No GC'd field: under refc no thread may free
    ## memory another thread's heap made, so the message is copied into the
    ## reply's own bytes (`answer`), cut on a code point (`cutMessage`).
    done: Atomic[bool] ## set last, with release; read with acquire
    code: ErrorCode
    run: uint64
    pathLen: int
    path: array[ReplyPathMax, char]
    messageLen: int
    message: array[ReplyMessageMax, char]

  Job = object
    kind: JobKind
    key: seq[byte]
    targetKey: string ## targets table key (`runtime` or `"facade:" & provider`)
    facadeProvider: string ## non-empty for facade target processes
    runtime: string
    run: uint64
    host: string
    port: uint16
    snapshot: seq[byte]
    reply: ptr StartReply

  SignJob = object
    stop: bool
    procId: uint64
    role: TlsRole
    id: uint64
    alg: uint16
    input: seq[byte]

  SignDone = object
    procId: uint64
    frame: seq[byte]

  OutQueue* = object
    ## [IMPL-DECISION G1530] The bytes that one process's channel has yet to take, oldest
    ## first. Exported for the test.
    bytes: seq[byte]
    sent: int ## how many of `bytes` are written

  ProcState = enum
    psStarting ## spawned, `listening` / `target_ready` not yet answered
    psListening
    psStopping ## asked to end: no restart
    psWaiting ## ended while wanted: a restart is due at `restartAt`

  RemoteProc = ref object
    ## One listener record's process; the supervision thread's only.
    id: uint64 ## this supervisor's own number for the process's run
    key: seq[byte]
    name: string ## `host:port`, for notes
    host: string
    port: uint16
    listenFd: cint ## the bound socket, kept while the record is enabled
    ctl: cint ## the supervisor's end of the control channel; -1 once closed
    pid: cint
    when defined(windows):
      winProc: WinSpawnedProcess
      winJob: WinJob
      winRunning: bool
      winKillSent: bool
    state: ProcState
    reader: FrameReader
    outq: OutQueue
    waiter: ptr StartReply ## the start waiting for `listening`; nil: none
    deadline: MonoTime ## psStarting: `listening` by then
    killAt: MonoTime ## psStopping: SIGKILL the group then
    overdue: bool ## [G1433] it was said that the process is killed for its late end
    backoffMs: int
    restartAt: MonoTime

  TargetProc = ref object
    ## [G416, G572, 5-7b] One target process per remote Runtime or per facade;
    ## the supervision thread's only. Never auto-restarted on crash (`RUN-0045`).
    id: uint64
    key: string ## table key: `runtime` or `"facade:" & facadeProvider`
    runtime: string ## 36-byte remote Runtime UUIDv4 sent in `target_init`
    facadeProvider: string ## non-empty for a dedicated facade process
    pinned: bool ## true while facade is locally started (no idle exit)
    when defined(posix) or defined(windows):
      ep: Endpoint
    hasEp: bool
    ctl: cint
    pid: cint
    when defined(windows):
      winProc: WinSpawnedProcess
      winJob: WinJob
      winRunning: bool
      winKillSent: bool
    state: ProcState
    reader: FrameReader
    outq: OutQueue
    waiters: seq[ptr StartReply]
    uses: int
    idleAt: MonoTime
    deadline: MonoTime
    killAt: MonoTime
    overdue: bool ## as `RemoteProc.overdue`

  SharedBytes = object
    ## [refc] Plain C-heap buffer for strings/bytes held on `createShared`
    ## `RemoteSupervisorObj` so no thread-local refc GC reference crosses threads.
    data: ptr UncheckedArray[byte]
    len: int

  RemoteSupervisorObj = object
    lock: Lock
    cond: Cond
    thread: Thread[ptr RemoteSupervisorObj]
    signThread: Thread[ptr RemoteSupervisorObj]
    closing: Atomic[bool]
    stopped: bool
      ## [G799] under `lock`: the supervision thread has ended, and nobody would
      ## answer a job any more (`ask`)
    when defined(posix):
      wakeR, wakeW: cint
    elif defined(windows):
      wakeEv: uint
      carrierDirBuf: SharedBytes
    jobs: Channel[Job]
    signJobs: Channel[SignJob]
    signed: Channel[SignDone]
    programBuf: SharedBytes
    allowCoreDumps: bool ## [G795] every process gets `AllowCoreDumpsFlag` (POSIX)
    workDirBuf: SharedBytes
    endpointDirBuf: SharedBytes
    snapshotBuf: SharedBytes ## one encoded `lcn.rch_snapshot`
    certBuf: SharedBytes
    testKeyBuf: SharedBytes
    tls: TlsConfig
    startTimeoutMs: int ## [IMPL; G1200] from the spawn to `listening` or `target_ready`
    lookedAt: MonoTime ## supervision thread: its last look at the clock (`clock`)
    stoodNs: int64 ## supervision thread: for how long it stood still until then
    hooks: RemoteHooks
    inbound: RemoteInbound
    outbound: RemoteOutbound
    posts: Channel[Post]
    engine: Engine ## [G571] where failed handshakes are recorded; nil: nowhere
    when InProcessRemote:
      inproc: InProcSupervisor
      noCredential: bool ## [G1540] set before anyone has the supervisor

  RemoteSupervisor* = ptr RemoteSupervisorObj

func len*(q: OutQueue): int =
  ## What is left to write.
  q.bytes.len - q.sent

proc add*(q: var OutQueue, frame: openArray[byte]) =
  q.bytes.add(frame)

proc clear*(q: var OutQueue) =
  q.bytes.setLen(0)
  q.sent = 0

proc front*(q: var OutQueue): ptr byte =
  ## The first of `len` bytes in a row; only while there is one.
  addr q.bytes[q.sent]

proc wrote*(q: var OutQueue, n: int) =
  ## [IMPL-DECISION G1530] The channel took `n` more bytes. What is left moves to the
  ## buffer's beginning only when it is no longer than what was written since the last
  ## move: all moves together copy no more than is written, however little a system takes
  ## at a time, and the buffer is at most twice as long as what is left.
  q.sent += n
  let left = q.len
  if left <= q.sent:
    if left > 0:
      moveMem(addr q.bytes[0], addr q.bytes[q.sent], left)
    q.bytes.setLen(left)
    q.sent = 0

proc freeSharedBuf(b: var SharedBytes, wipeSecret = false) =
  if b.data != nil:
    if wipeSecret and b.len > 0:
      for i in 0 ..< b.len:
        b.data[i] = 0'u8
    deallocShared(b.data)
    b.data = nil
  b.len = 0

proc setSharedBytes(b: var SharedBytes, src: openArray[byte], wipeSecret = false) =
  freeSharedBuf(b, wipeSecret)
  if src.len > 0:
    b.data = cast[ptr UncheckedArray[byte]](allocShared(src.len))
    copyMem(b.data, unsafeAddr src[0], src.len)
    b.len = src.len

proc setSharedText(b: var SharedBytes, src: string) =
  freeSharedBuf(b)
  if src.len > 0:
    b.data = cast[ptr UncheckedArray[byte]](allocShared(src.len))
    copyMem(b.data, unsafeAddr src[0], src.len)
    b.len = src.len

proc getSharedBytes(b: SharedBytes): seq[byte] =
  if b.data == nil or b.len <= 0:
    return @[]
  result = newSeq[byte](b.len)
  copyMem(addr result[0], b.data, b.len)

proc getSharedText(b: SharedBytes): string =
  if b.data == nil or b.len <= 0:
    return ""
  result = newString(b.len)
  copyMem(addr result[0], b.data, b.len)

func cutMessage*(message: string, max = ReplyMessageMax): string =
  ## [IMPL] A start's message as its reply holds it: at most `max` bytes, cut
  ## back to the last complete code point, so that text reaching a tstr (an
  ## error reply, a log, a Runtime Control answer) stays valid UTF-8, which
  ## the strict decoder requires.
  clipUtf8(message, max)

proc wake(s: RemoteSupervisor) =
  when defined(posix):
    var b = 1'u8
    discard posix.write(s.wakeW, addr b, 1)
  elif defined(windows):
    if s.wakeEv != 0:
      discard winSetEvent(s.wakeEv)

func lockFileName*(key: openArray[byte]): string =
  ## [G275's mechanism; plan §3.1 item 3] A fixed-length name for the
  ## listener at the address whose deterministic-CBOR bytes are `key`.
  let d = blake3(key)
  result = "listener-"
  for i in 0 ..< 16:
    result.add(toHex(int(d[i]), 2).toLowerAscii)
  result.add(".lock")

func facadeTargetKey*(provider: string): string =
  ## [5-7b; B1/B4] Target process table key for a dedicated facade process.
  "facade:" & provider

func targetLockFileName*(runtime: string): string =
  ## [G275's mechanism; G572; plan §3.1 item 3] A fixed-length name for the
  ## target process serving `runtime`.
  let d = blake3(runtime.toOpenArrayByte(0, runtime.high))
  result = "target-"
  for i in 0 ..< 16:
    result.add(toHex(int(d[i]), 2).toLowerAscii)
  result.add(".lock")

func remoteLockDir*(workDir: string): string =
  when defined(posix) or defined(windows):
    workDir / "remote"
  else:
    workDir

func failedText*(listener: string, f: HandshakeFailure, count: uint64): string =
  ## [RUN-0587; G571] The diagnostic of one `handshake_failed` report.
  result = "remote listener " & listener & ": " & $count
  if f.cause == fcOverBound:
    result.add(
      (if count == 1: " connection" else: " connections") &
        " closed unread over the handshake or connection bound"
    )
  else:
    result.add(
      (if count == 1: " TLS handshake" else: " TLS handshakes") & " failed (" & $f.cause
    )
    if f.step.isSome:
      result.add(", step " & $f.step.get)
    result.add(")")

func failedTargetText*(f: HandshakeFailure, count: uint64): string =
  ## [RUN-0587; G571] Dial-side `handshake_failed` diagnostic: names no peer
  ## and no address.
  result = "remote target: " & $count
  result.add(
    (if count == 1: " TLS handshake" else: " TLS handshakes") & " failed (" & $f.cause
  )
  if f.step.isSome:
    result.add(", step " & $f.step.get)
  result.add(")")

proc clock(s: RemoteSupervisor): MonoTime =
  ## [IMPL-DECISION G1469] Supervision thread: the time that its limits go by. When the
  ## machine or this process is held, the processes it watches did not run either, or
  ## what they said is still unread. So the time since its last look counts for at most
  ## `TurnMs`, and a limit that passed meanwhile ends only after it ran for that long.
  const Most = int64(TurnMs) * 1_000_000
  let now = getMonoTime()
  let passed = (now - s.lookedAt).inNanoseconds
  if passed > Most and s.lookedAt.ticks != 0:
    s.stoodNs += passed - Most
  s.lookedAt = now
  now - times.initDuration(nanoseconds = s.stoodNs)

proc note(s: RemoteSupervisor, text: string) =
  if s.hooks.note != nil:
    s.hooks.note(s.hooks.noteData, "remote: " & text)

proc record(s: RemoteSupervisor, text: string) =
  ## [IMPL-DECISION G1433] A line beside those of the failed handshakes.
  if s.engine != nil:
    s.engine.diagnose(text)
  else:
    s.note(text)

func droppedText*(who: string): string =
  ## [IMPL-DECISION G1433] `who`: `remote listener <address>` or `remote target`.
  who & ": its control channel ended within a message, which is dropped"

func overdueText*(who: string): string =
  ## [IMPL-DECISION G1433] As `droppedText`.
  who & ": the process did not end within " & $StopGrace.inMilliseconds &
    " ms of its stop and is killed; failed handshakes that it counted may be missing here"

when defined(posix):
  proc killGroup(s: RemoteSupervisor, p: RemoteProc, why: string) =
    ## [I147] SIGKILL to the process group `p`'s spawn made. A pid of 1 or
    ## less is refused and noted instead: -1 would reach every process the
    ## user owns.
    if p.pid > 0 and signalGroup(p.pid, SIGKILL) == GroupSignal.gsRefused:
      s.note("refused to signal the process group of pid " & $p.pid & " (" & why & ")")

elif defined(windows):
  proc killGroup(s: RemoteSupervisor, p: RemoteProc, why: string) =
    if p.winJob.handle != 0:
      p.winKillSent = true
      discard terminateJob(p.winJob, 1'u32)

# The sign thread ---------------------------------------------------------------------

proc signMain(s: RemoteSupervisor) {.thread.} =
  while true:
    let j = s.signJobs.recv()
    if j.stop:
      if s.hooks.signEnd != nil:
        s.hooks.signEnd(s.hooks.signData)
      return
    let r =
      if s.hooks.sign == nil:
        unavailable()
      else:
        s.hooks.sign(s.hooks.signData, j.procId, j.role, j.alg, j.input)
    let f = frameOf(signAnswer(j.id, r)).get(newSeq[byte]())
    s.signed.send(SignDone(procId: j.procId, frame: f))
    s.wake()

# The supervision thread -----------------------------------------------------------------

when defined(posix) or defined(windows):
  when defined(posix):
    proc cloexec(fd: cint) =
      discard fcntl(fd, F_SETFD, FD_CLOEXEC)

    proc nonblocking(fd: cint) =
      let f = fcntl(fd, F_GETFL)
      if f >= 0:
        discard fcntl(fd, F_SETFL, f or O_NONBLOCK)

    proc closeSock(fd: cint) =
      if fd >= 0:
        discard posix.close(fd)

    proc bindListener(host: string, port: uint16): Result[cint, string] =
      ## [SPEC RUNTIME l.3291, l.3299] The address bound and listening.
      var hints: AddrInfo
      hints.ai_family = AF_UNSPEC
      hints.ai_socktype = SOCK_STREAM
      hints.ai_flags = AI_PASSIVE
      var res: ptr AddrInfo
      let service = $port
      let g = getaddrinfo(cstring(host), cstring(service), addr hints, res)
      if g != 0:
        return err("cannot resolve " & host & ": " & $gai_strerror(g))
      defer:
        freeAddrInfo(res)
      var why = "no address"
      var ai = res
      while ai != nil:
        let fd = cint(socket(ai.ai_family, ai.ai_socktype, ai.ai_protocol))
        if fd >= 0:
          cloexec(fd)
          var one: cint = 1
          discard setsockopt(
            SocketHandle(fd), SOL_SOCKET, SO_REUSEADDR, addr one, SockLen(sizeof(one))
          )
          if bindSocket(SocketHandle(fd), ai.ai_addr, ai.ai_addrlen) == 0 and
              listen(SocketHandle(fd), 128) == 0:
            return ok(fd)
          why = $strerror(errno)
          discard posix.close(fd)
        else:
          why = $strerror(errno)
        ai = ai.ai_next
      err("cannot listen at " & host & ":" & $port & ": " & why)

    proc takeLock(s: RemoteSupervisor, key: openArray[byte]): Result[cint, string] =
      let dir = remoteLockDir(s.workDirBuf.getSharedText)
      try:
        createDir(dir)
        setFilePermissions(dir, {fpUserRead, fpUserWrite, fpUserExec})
      except OSError, IOError:
        return err("cannot make " & dir)
      let path = dir / lockFileName(key)
      let fd = posix.open(cstring(path), O_RDWR or O_CREAT or O_CLOEXEC, 0o600)
      if fd < 0:
        return err("cannot open " & path & ": " & $strerror(errno))
      if flock(fd, 2 or 4) != 0: # LOCK_EX | LOCK_NB
        discard posix.close(fd)
        return err(
          "the restart lock " & path & " is held: a process of an earlier run is alive"
        )
      ok(fd)

  elif defined(windows):
    var winCarrierSeq: Atomic[int]

    proc closeSock(fd: cint) =
      if fd >= 0:
        discard fdClose(fd)

    proc ensureCarrierDir(s: RemoteSupervisor): Result[string, string] =
      if s.carrierDirBuf.len > 0:
        return ok(s.carrierDirBuf.getSharedText)
      let seqId = winCarrierSeq.fetchAdd(1)
      let dir = getTempDir() / ("lcn-rs-" & $getCurrentProcessId() & "-" & $seqId)
      ensurePrivateDir(dir).isOkOr:
        return err("cannot create carrier dir: " & error)
      s.carrierDirBuf.setSharedText(dir)
      ok(dir)

    proc bindListener(host: string, port: uint16): Result[cint, string] =
      var fd: cint = -1
      var boundPort: uint16 = 0
      let r = winTcpBindListen(cstring(host), port, 128, addr fd, addr boundPort)
      if r < 0:
        return err("cannot listen at " & host & ":" & $port & ": " & errText(r))
      ok(fd)

    proc takeLockWin(s: RemoteSupervisor, fileName: string): Result[uint, string] =
      let dir = remoteLockDir(s.workDirBuf.getSharedText)
      ensurePrivateDir(dir).isOkOr:
        return err("cannot make " & dir & ": " & error)
      let path = dir / fileName
      var h: uint = 0
      let r = winLockExclusiveOpen(cstring(path), 1, addr h)
      if r == -EAGAIN:
        return err(
          "the restart lock " & path & " is held: a process of an earlier run is alive"
        )
      if r < 0:
        return err("cannot open " & path & ": " & errText(r))
      ok(h)

  proc childEnv(): seq[string] =
    for name in SanitizerVars:
      let v = getEnv(name)
      if v.len > 0:
        result.add(name & "=" & v)
    when defined(lcnTestHooks):
      for name in [
        "LCN_REMOTE_TEST_WEDGE_MS", "LCN_REMOTE_TEST_LEG_PEER",
        "LCN_REMOTE_TEST_VERDICT_MS", "LCN_REMOTE_TEST_LEAVE",
        "LCN_REMOTE_TEST_REFUSED_MS",
      ]:
        let v = getEnv(name)
        if v.len > 0:
          result.add(name & "=" & v)
    discard TestVarPrefix

  proc queue(p: RemoteProc, m: LcnRchMessage) =
    let f = frameOf(m)
    if f.isOk:
      p.outq.add(f.get)

  proc answer(r: ptr StartReply, code: ErrorCode, message: string) =
    ## On the supervision thread: the waiting caller's answer.
    r.code = code
    let m = cutMessage(message, r.message.len)
    if m.len > 0:
      copyMem(addr r.message[0], unsafeAddr m[0], m.len)
    r.messageLen = m.len
    r.done.store(true, moRelease)

  proc reply(p: RemoteProc, code: ErrorCode, message: string) =
    if p.waiter != nil:
      p.waiter.answer(code, message)
      p.waiter = nil

  proc spawnProc(
      s: RemoteSupervisor, p: RemoteProc, nextId: var uint64
  ): Result[void, string] =
    ## One run of `p`'s process on its bound socket.
    when defined(posix):
      let lockFd = ?s.takeLock(p.key)
      var pair: array[2, cint]
      if socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0:
        discard posix.close(lockFd)
        return err("no socket pair: " & $strerror(errno))
      cloexec(pair[0])
      cloexec(pair[1])
      let parent = ParentFlag & $getpid()
      var argv =
        [cstring(RemoteProgramName), cstring("listener"), cstring(parent), nil, nil]
      if s.allowCoreDumps:
        argv[3] = cstring(AllowCoreDumpsFlag) # [G795] absent when off
      let env = childEnv()
      var envp = newSeq[cstring](env.len + 1)
      for i, v in env:
        envp[i] = cstring(v)
      var pid: cint = -1
      let prog = s.programBuf.getSharedText
      let r = lcnHostSpawn(
        cstring(prog),
        cast[cstringArray](addr argv[0]),
        cast[cstringArray](addr envp[0]),
        pair[1],
        p.listenFd,
        lockFd,
        -1, # no system endpoint: that is a Module Host's (G492)
        addr pid,
      )
      discard posix.close(pair[1])
      discard posix.close(lockFd)
      if r != 0:
        discard posix.close(pair[0])
        return err("cannot start " & prog & ": " & spawnErrorText(r))
      nonblocking(pair[0])
      p.ctl = pair[0]
      p.pid = pid
    elif defined(windows):
      let cdir = ?s.ensureCarrierDir()
      let lockH = ?s.takeLockWin(lockFileName(p.key))
      let pair = createCarrierPair(cdir).valueOr:
        discard winCloseHandle(lockH)
        return err("no socket pair: " & error)
      var job = createKillOnCloseJob().valueOr:
        discard fdClose(pair[0])
        discard fdClose(pair[1])
        discard winCloseHandle(lockH)
        return err("cannot create job: " & error)
      let rh = duplicateRuntimeHandle(inherit = true).valueOr:
        closeJob(job)
        discard fdClose(pair[0])
        discard fdClose(pair[1])
        discard winCloseHandle(lockH)
        return err("cannot duplicate runtime handle: " & error)
      let prog = s.programBuf.getSharedText
      let cmdline =
        "\"" & prog & "\" listener " & ParentFlag & $getCurrentProcessId() &
        " --parent-handle=" & $rh & " --ctl=" & $uint64(pair[1]) & " --listen=" &
        $uint64(p.listenFd) & " --lock=" & $uint64(lockH)
      let inheritHandles = @[rh, uint64(pair[1]), uint64(p.listenFd), uint64(lockH)]
      let sp = spawnProcessEx(
        prog,
        cmdline,
        childEnv(),
        inheritEnv = false,
        handles = inheritHandles,
        job = job,
        extraFlags = childConsoleFlags(),
      )
      discard fdClose(pair[1])
      discard winCloseHandle(lockH)
      discard winCloseHandle(uint(rh))
      if sp.isErr:
        closeJob(job)
        discard fdClose(pair[0])
        return err("cannot start " & prog & ": " & sp.error)
      p.ctl = pair[0]
      p.pid = cint(sp.get.pid)
      p.winProc = sp.get
      p.winJob = job
      p.winRunning = true
      p.winKillSent = false
    inc nextId
    p.id = nextId
    p.reader = newRchReader()
    p.outq.clear()
    p.state = psStarting
    p.deadline = s.clock + times.initDuration(milliseconds = s.startTimeoutMs)
    let snap = LcnRchMessage.decode(s.snapshotBuf.getSharedBytes)
    if snap.isOk:
      p.outq.add(frameOf(snap.get).get(newSeq[byte]()))
    if s.testKeyBuf.len > 0:
      p.queue(toMessage(LcnRchTestKey(pkcs8: s.testKeyBuf.getSharedBytes)))
    var listenerProfile = TlsTcpProfile
    let decodedAddr = LogosNSRuntimeRemoteListenerAddress.decode(p.key)
    if decodedAddr.isOk:
      listenerProfile = profileOf(decodedAddr.get)
    p.queue(
      toMessage(
        LcnRchListen(
          certificate: s.certBuf.getSharedBytes,
          limits: limitsOf(s.tls),
          profile: Opt.some(listenerProfile),
        )
      )
    )
    ok()

  proc closeCtl(p: RemoteProc) =
    if p.ctl >= 0:
      closeSock(p.ctl)
      p.ctl = -1

  proc beginStop(s: RemoteSupervisor, p: RemoteProc, closeNow: bool) =
    ## [SPEC RUNTIME l.3303] No new connection at the address: the socket
    ## closes now; the process ends in order, or is killed after the grace.
    if p.listenFd >= 0:
      closeSock(p.listenFd)
      p.listenFd = -1
    if p.pid > 0:
      if closeNow:
        p.closeCtl()
      else:
        p.queue(toMessage(LcnRchStop()))
      p.killAt = s.clock + StopGrace
    p.state = psStopping
    p.reply(ecTransport, "the listener was stopped before it listened")

  proc flush(p: RemoteProc): bool =
    ## Writes what is queued; false when the channel failed.
    while p.outq.len > 0 and p.ctl >= 0:
      when defined(posix):
        let n = posix.write(p.ctl, p.outq.front, p.outq.len)
        if n < 0:
          if errno == EAGAIN or errno == EWOULDBLOCK or errno == EINTR:
            return true
          return false
        p.outq.wrote(n)
      elif defined(windows):
        let n = sockSend(p.ctl, p.outq.front, csize_t(p.outq.len))
        if n < 0:
          if wouldBlock(n):
            return true
          return false
        p.outq.wrote(int(n))
    true

  proc handleFrame(s: RemoteSupervisor, p: RemoteProc, body: seq[byte]): bool =
    ## One message from the process; false for one it may not send, which
    ## ends it.
    let m = decodeMessage(body).valueOr:
      return false
    type K = LcnRchMessageKind
    case m.kind
    of K.lcn_Rch_listening:
      if p.state != psStarting:
        return false
      p.state = psListening
      p.backoffMs = 0
      p.reply(ecOk, "")
    of K.lcn_Rch_sign:
      let x = m.arm_lcn_Rch_sign
      s.signJobs.send(
        SignJob(procId: p.id, role: tlsServer, id: x.id, alg: x.alg, input: x.input)
      )
    of K.lcn_Rch_handshake_failed:
      # [RUN-0587; G571] Recorded, and nothing else: a stopping process
      # sends what its fold held.
      if p.state notin {psListening, psStopping}:
        return false
      let r = failureOf(m.arm_lcn_Rch_handshake_failed).valueOr:
        return false
      if s.engine != nil:
        if isOpenListenerKey(p.key):
          # [IMPL; G1357] Anyone can fail one here (`openlog.nim`).
          s.engine.diagnoseOpen(
            onHandshakeFailed,
            $r.failure.cause,
            failedText(p.name, r.failure, r.count),
            r.count,
          )
        else:
          s.engine.diagnose(failedText(p.name, r.failure, r.count))
    of K.lcn_Rch_hello_judge, K.lcn_Rch_rc_in, K.lcn_Rch_conn_closed,
        K.lcn_Rch_exported_key:
      if p.state != psListening:
        return true # stopping: what it still reports is moot
      if s.inbound.frame != nil:
        s.inbound.frame(s.inbound.data, p.key, p.id, body)
      elif m.kind == K.lcn_Rch_hello_judge:
        p.queue(
          toMessage(LcnRchHelloRefuse(id: m.arm_lcn_Rch_hello_judge.id, response: @[]))
        )
    else:
      return false
    true

  proc readFrom(s: RemoteSupervisor, p: RemoteProc): bool =
    ## Reads what the process sent, up to `ReadMax`, and never waits; false at EOF or a
    ## fault.
    var buf: array[16 * 1024, byte]
    var left = ReadMax
    while p.ctl >= 0 and left > 0:
      when defined(posix):
        let n = posix.read(p.ctl, addr buf[0], min(buf.len, left))
        if n < 0:
          if errno == EAGAIN or errno == EWOULDBLOCK or errno == EINTR:
            return true
          return false
        if n == 0:
          return false
      elif defined(windows):
        let n = sockRecv(p.ctl, addr buf[0], csize_t(min(buf.len, left)))
        if n < 0:
          if wouldBlock(n):
            return true
          return false
        if n == 0:
          return false
      left -= int(n)
      let frames = p.reader.feed(buf.toOpenArray(0, int(n) - 1)).valueOr:
        return false
      for body in frames:
        if not s.handleFrame(p, body):
          return false
    true

  proc endCtl(s: RemoteSupervisor, p: RemoteProc) =
    ## Closes the channel, whose last read was made.
    if p.ctl >= 0 and p.reader.finish().isErr:
      s.record(droppedText("remote listener " & p.name))
    p.closeCtl()

  proc readRest(s: RemoteSupervisor, p: RemoteProc) =
    ## [IMPL-DECISION G1433] What an ended process sent last may have come after this
    ## pass's read: that is read before its channel is closed.
    discard s.readFrom(p)
    s.endCtl(p)

  proc sayOverdue(s: RemoteSupervisor, p: RemoteProc) =
    ## [IMPL-DECISION G1433] The process was told to end, and is killed now.
    if p.ctl >= 0 and not p.overdue:
      p.overdue = true
      s.record(overdueText("remote listener " & p.name))

  proc ended(s: RemoteSupervisor, p: RemoteProc, status: cint) =
    ## The process was reaped.
    s.readRest(p)
    p.pid = -1
    if s.inbound.ended != nil:
      s.inbound.ended(s.inbound.data, p.key, p.id)
    let how =
      when defined(posix):
        if WIFEXITED(status):
          "exited with status " & $WEXITSTATUS(status)
        elif WIFSIGNALED(status):
          "ended by signal " & $WTERMSIG(status)
        else:
          "ended"
      else:
        if p.winKillSent and status == 1:
          "ended by termination"
        else:
          "exited with status " & $status
    case p.state
    of psStarting:
      s.note("the listener at " & p.name & " " & how & " before it listened")
      p.reply(ecTransport, "the listener process " & how & " before it listened")
      if p.listenFd >= 0:
        closeSock(p.listenFd)
        p.listenFd = -1
      p.state = psStopping
    of psListening:
      p.backoffMs =
        if p.backoffMs == 0:
          FirstBackoffMs
        else:
          min(p.backoffMs * 2, MaxBackoffMs)
      p.restartAt = s.clock + times.initDuration(milliseconds = p.backoffMs)
      p.state = psWaiting
      s.note(
        "the listener at " & p.name & " " & how & "; started again in " & $p.backoffMs &
          " ms"
      )
    of psStopping, psWaiting:
      discard

  # Target processes (G416, G572) --------------------------------------------------------

  proc killTargetGroup(s: RemoteSupervisor, p: TargetProc, why: string) =
    when defined(posix):
      if p.pid > 0 and signalGroup(p.pid, SIGKILL) == GroupSignal.gsRefused:
        s.note(
          "refused to signal the process group of pid " & $p.pid & " (" & why & ")"
        )
    elif defined(windows):
      if p.winJob.handle != 0:
        p.winKillSent = true
        discard terminateJob(p.winJob, 1'u32)

  when defined(posix):
    proc takeTargetLock(s: RemoteSupervisor, runtime: string): Result[cint, string] =
      let dir = remoteLockDir(s.workDirBuf.getSharedText)
      try:
        createDir(dir)
        setFilePermissions(dir, {fpUserRead, fpUserWrite, fpUserExec})
      except OSError, IOError:
        return err("cannot make " & dir)
      let path = dir / targetLockFileName(runtime)
      let fd = posix.open(cstring(path), O_RDWR or O_CREAT or O_CLOEXEC, 0o600)
      if fd < 0:
        return err("cannot open " & path & ": " & $strerror(errno))
      if flock(fd, 2 or 4) != 0: # LOCK_EX | LOCK_NB
        discard posix.close(fd)
        return err(
          "the restart lock " & path & " is held: a process of an earlier run is alive"
        )
      ok(fd)

  proc queueTarget(p: TargetProc, m: LcnRchMessage) =
    let f = frameOf(m)
    if f.isOk:
      p.outq.add(f.get)

  proc answerTarget(
      r: ptr StartReply, code: ErrorCode, run: uint64, path, message: string
  ) =
    r.code = code
    r.run = run
    let plen = min(path.len, r.path.len)
    if plen > 0:
      copyMem(addr r.path[0], unsafeAddr path[0], plen)
    r.pathLen = plen
    let m = cutMessage(message, r.message.len)
    if m.len > 0:
      copyMem(addr r.message[0], unsafeAddr m[0], m.len)
    r.messageLen = m.len
    r.done.store(true, moRelease)

  proc replyTargets(p: TargetProc, code: ErrorCode, message: string) =
    let path = if p.hasEp: p.ep.path else: ""
    for w in p.waiters:
      w.answerTarget(code, p.id, path, message)
    p.waiters.setLen(0)

  proc closeTargetCtl(p: TargetProc) =
    if p.ctl >= 0:
      closeSock(p.ctl)
      p.ctl = -1

  proc cleanupTargetEp(p: TargetProc) =
    if p.hasEp:
      discard removeEndpoint(p.ep)
      p.hasEp = false

  proc spawnTargetProc(
      s: RemoteSupervisor, p: TargetProc, nextId: var uint64
  ): Result[void, string] =
    ## [G416, G572] One run of a target process for `p.runtime` with its own
    ## local-leg unix-stream endpoint on fd 4 and restart lock on fd 5.
    let epDir = s.endpointDirBuf.getSharedText
    when defined(posix):
      try:
        createDir(epDir)
        setFilePermissions(epDir, {fpUserRead, fpUserWrite, fpUserExec})
      except OSError, IOError:
        return err("cannot create target local-leg endpoint dir: " & epDir)
    elif defined(windows):
      ensurePrivateDir(epDir).isOkOr:
        return err("cannot create target local-leg endpoint dir: " & error)
    let epRes = createEndpoint(epDir, TargetModuleName)
    if epRes.isErr:
      return err("cannot create target local-leg endpoint: " & epRes.error.msg)
    let ep = epRes.get
    let val = validateEndpoint(ep)
    if val.isErr:
      discard removeEndpoint(ep)
      return err("target local-leg endpoint failed validation: " & val.error.msg)
    when defined(posix):
      let lockFd = s.takeTargetLock(p.key).valueOr:
        discard removeEndpoint(ep)
        return err(error)
      var pair: array[2, cint]
      if socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0:
        discard posix.close(lockFd)
        discard removeEndpoint(ep)
        return err("no socket pair: " & $strerror(errno))
      cloexec(pair[0])
      cloexec(pair[1])
      let parent = ParentFlag & $getpid()
      var argv =
        [cstring(RemoteProgramName), cstring("target"), cstring(parent), nil, nil]
      if s.allowCoreDumps:
        argv[3] = cstring(AllowCoreDumpsFlag) # [G795] absent when off
      let env = childEnv()
      var envp = newSeq[cstring](env.len + 1)
      for i, v in env:
        envp[i] = cstring(v)
      var pid: cint = -1
      let prog = s.programBuf.getSharedText
      let r = lcnHostSpawn(
        cstring(prog),
        cast[cstringArray](addr argv[0]),
        cast[cstringArray](addr envp[0]),
        pair[1],
        ep.listener,
        lockFd,
        -1,
        addr pid,
      )
      discard posix.close(pair[1])
      discard posix.close(lockFd)
      if r != 0:
        discard posix.close(pair[0])
        discard removeEndpoint(ep)
        return err("cannot start " & prog & ": " & spawnErrorText(r))
      nonblocking(pair[0])
      p.ctl = pair[0]
      p.pid = pid
    elif defined(windows):
      let cdir = s.ensureCarrierDir().valueOr:
        discard removeEndpoint(ep)
        return err(error)
      let lockH = s.takeLockWin(targetLockFileName(p.key)).valueOr:
        discard removeEndpoint(ep)
        return err(error)
      let pair = createCarrierPair(cdir).valueOr:
        discard winCloseHandle(lockH)
        discard removeEndpoint(ep)
        return err("no socket pair: " & error)
      var job = createKillOnCloseJob().valueOr:
        discard fdClose(pair[0])
        discard fdClose(pair[1])
        discard winCloseHandle(lockH)
        discard removeEndpoint(ep)
        return err("cannot create job: " & error)
      let rh = duplicateRuntimeHandle(inherit = true).valueOr:
        closeJob(job)
        discard fdClose(pair[0])
        discard fdClose(pair[1])
        discard winCloseHandle(lockH)
        discard removeEndpoint(ep)
        return err("cannot duplicate runtime handle: " & error)
      let prog = s.programBuf.getSharedText
      let cmdline =
        "\"" & prog & "\" target " & ParentFlag & $getCurrentProcessId() &
        " --parent-handle=" & $rh & " --ctl=" & $uint64(pair[1]) & " --listen=" &
        $uint64(ep.listener) & " --lock=" & $uint64(lockH)
      let inheritHandles = @[rh, uint64(pair[1]), uint64(ep.listener), uint64(lockH)]
      let sp = spawnProcessEx(
        prog,
        cmdline,
        childEnv(),
        inheritEnv = false,
        handles = inheritHandles,
        job = job,
        extraFlags = childConsoleFlags(),
      )
      discard fdClose(pair[1])
      discard winCloseHandle(lockH)
      discard winCloseHandle(uint(rh))
      if sp.isErr:
        closeJob(job)
        discard fdClose(pair[0])
        discard removeEndpoint(ep)
        return err("cannot start " & prog & ": " & sp.error)
      p.ctl = pair[0]
      p.pid = cint(sp.get.pid)
      p.winProc = sp.get
      p.winJob = job
      p.winRunning = true
      p.winKillSent = false
    inc nextId
    p.id = nextId
    p.ep = ep
    p.hasEp = true
    p.reader = newRchReader()
    p.outq.clear()
    p.state = psStarting
    p.deadline = s.clock + times.initDuration(milliseconds = s.startTimeoutMs)
    let snap = LcnRchMessage.decode(s.snapshotBuf.getSharedBytes)
    if snap.isOk:
      p.outq.add(frameOf(snap.get).get(newSeq[byte]()))
    if s.testKeyBuf.len > 0:
      p.queueTarget(toMessage(LcnRchTestKey(pkcs8: s.testKeyBuf.getSharedBytes)))
    p.queueTarget(
      toMessage(
        LcnRchTargetInit(
          runtime: p.runtime,
          certificate: s.certBuf.getSharedBytes,
          limits: limitsOf(s.tls),
        )
      )
    )
    ok()

  proc beginTargetStop(s: RemoteSupervisor, p: TargetProc, closeNow: bool) =
    if p.pid > 0:
      if closeNow:
        p.closeTargetCtl()
      else:
        p.queueTarget(toMessage(LcnRchStop()))
      p.killAt = s.clock + StopGrace
    p.state = psStopping
    p.replyTargets(ecTransport, "the target process stopped before it was ready")

  proc flushTarget(p: TargetProc): bool =
    while p.outq.len > 0 and p.ctl >= 0:
      when defined(posix):
        let n = posix.write(p.ctl, p.outq.front, p.outq.len)
        if n < 0:
          if errno == EAGAIN or errno == EWOULDBLOCK or errno == EINTR:
            return true
          return false
        p.outq.wrote(n)
      elif defined(windows):
        let n = sockSend(p.ctl, p.outq.front, csize_t(p.outq.len))
        if n < 0:
          if wouldBlock(n):
            return true
          return false
        p.outq.wrote(int(n))
    true

  proc handleTargetFrame(s: RemoteSupervisor, p: TargetProc, body: seq[byte]): bool =
    let m = decodeMessage(body).valueOr:
      return false
    type K = LcnRchMessageKind
    case m.kind
    of K.lcn_Rch_target_ready:
      if p.state != psStarting:
        return false
      p.state = psListening
      p.replyTargets(ecOk, "")
    of K.lcn_Rch_sign:
      let x = m.arm_lcn_Rch_sign
      s.signJobs.send(
        SignJob(procId: p.id, role: tlsClient, id: x.id, alg: x.alg, input: x.input)
      )
    of K.lcn_Rch_handshake_failed:
      if p.state notin {psListening, psStopping}:
        return false
      let r = failureOf(m.arm_lcn_Rch_handshake_failed).valueOr:
        return false
      if s.engine != nil:
        s.engine.diagnose(failedTargetText(r.failure, r.count))
    of K.lcn_Rch_rc_opened, K.lcn_Rch_session_ready, K.lcn_Rch_open_failed,
        K.lcn_Rch_rc_in, K.lcn_Rch_conn_closed:
      if p.state != psListening:
        return true
      if s.outbound.frame != nil:
        s.outbound.frame(s.outbound.data, p.key, p.id, body)
    else:
      return false
    true

  proc readFromTarget(s: RemoteSupervisor, p: TargetProc): bool =
    ## As `readFrom`.
    var buf: array[16 * 1024, byte]
    var left = ReadMax
    while p.ctl >= 0 and left > 0:
      when defined(posix):
        let n = posix.read(p.ctl, addr buf[0], min(buf.len, left))
        if n < 0:
          if errno == EAGAIN or errno == EWOULDBLOCK or errno == EINTR:
            return true
          return false
        if n == 0:
          return false
      elif defined(windows):
        let n = sockRecv(p.ctl, addr buf[0], csize_t(min(buf.len, left)))
        if n < 0:
          if wouldBlock(n):
            return true
          return false
        if n == 0:
          return false
      left -= int(n)
      let frames = p.reader.feed(buf.toOpenArray(0, int(n) - 1)).valueOr:
        return false
      for body in frames:
        if not s.handleTargetFrame(p, body):
          return false
    true

  proc endTargetCtl(s: RemoteSupervisor, p: TargetProc) =
    ## As `endCtl`.
    if p.ctl >= 0 and p.reader.finish().isErr:
      s.record(droppedText("remote target"))
    p.closeTargetCtl()

  proc readTargetRest(s: RemoteSupervisor, p: TargetProc) =
    ## [G1433] As `readRest`.
    discard s.readFromTarget(p)
    s.endTargetCtl(p)

  proc sayTargetOverdue(s: RemoteSupervisor, p: TargetProc) =
    ## [G1433] As `sayOverdue`.
    if p.ctl >= 0 and not p.overdue:
      p.overdue = true
      s.record(overdueText("remote target"))

  proc endedTarget(s: RemoteSupervisor, p: TargetProc, status: cint) =
    s.readTargetRest(p)
    p.pid = -1
    p.cleanupTargetEp()
    if s.outbound.ended != nil:
      s.outbound.ended(s.outbound.data, p.key, p.id)
    let how =
      when defined(posix):
        if WIFEXITED(status):
          "exited with status " & $WEXITSTATUS(status)
        elif WIFSIGNALED(status):
          "ended by signal " & $WTERMSIG(status)
        else:
          "ended"
      else:
        if p.winKillSent and status == 1:
          "ended by termination"
        else:
          "exited with status " & $status
    if p.state == psStarting:
      s.note("the target process for " & p.key & " " & how & " before it was ready")
      p.replyTargets(ecTransport, "the target process " & how & " before it was ready")
    elif p.state == psListening:
      s.note("the target process for " & p.key & " " & how)
      if p.facadeProvider.len > 0 and p.pinned and s.engine != nil:
        s.engine.post(
          Msg(
            kind: mkFacadeProcEnded,
            facadeProvider: p.facadeProvider,
            facadeRun: p.id,
            facadeHow: how,
          )
        )
    p.pinned = false
    p.state = psStopping

  proc superviseMain(s: RemoteSupervisor) {.thread.} =
    var procs: Table[seq[byte], RemoteProc]
    var targets: Table[string, TargetProc]
    var deferredTargets: seq[Job]
    var nextId = 0'u64
    var shutting = false

    proc handleTargetAcquire(j: Job) =
      if shutting:
        j.reply.answerTarget(ecNotReady, 0, "", "the Runtime is closing")
        return
      let tk = if j.targetKey.len > 0: j.targetKey else: j.runtime
      let isFacade = j.kind == jkFacadeStart
      var p = targets.getOrDefault(tk)
      if p != nil:
        if p.state == psListening:
          if isFacade:
            p.pinned = true
          else:
            inc p.uses
          j.reply.answerTarget(ecOk, p.id, p.ep.path, "")
          return
        if p.state == psStarting:
          if isFacade:
            p.pinned = true
          else:
            inc p.uses
          p.waiters.add(j.reply)
          return
        # Still stopping from idle grace or crash: retry right after reap.
        deferredTargets.add(j)
        return
      p = TargetProc(
        key: tk,
        runtime: j.runtime,
        facadeProvider: j.facadeProvider,
        pinned: isFacade,
        ctl: -1,
        pid: -1,
        uses: (if isFacade: 0 else: 1),
      )
      let spawned = s.spawnTargetProc(p, nextId)
      if spawned.isErr:
        j.reply.answerTarget(ecTransport, 0, "", spawned.error)
        return
      p.waiters.add(j.reply)
      targets[tk] = p

    while true:
      # Retry deferred target acquires once the previous run has exited.
      if deferredTargets.len > 0:
        var keep: seq[Job]
        for dj in deferredTargets:
          let tk = if dj.targetKey.len > 0: dj.targetKey else: dj.runtime
          if shutting:
            dj.reply.answerTarget(ecNotReady, 0, "", "the Runtime is closing")
          elif tk in targets and targets.getOrDefault(tk).state == psStopping:
            keep.add(dj)
          else:
            handleTargetAcquire(dj)
        deferredTargets = keep
      # Jobs.
      while true:
        let (got, j) = s.jobs.tryRecv()
        if not got:
          break
        case j.kind
        of jkStart:
          var p = procs.getOrDefault(j.key)
          if p != nil and p.state in {psStarting, psListening}:
            j.reply.answer(ecOk, "")
            continue
          if shutting:
            j.reply.answer(ecNotReady, "the Runtime is closing")
            continue
          if p != nil and p.state == psWaiting:
            # Ended while enabled and waiting for its restart: now.
            let spawned = s.spawnProc(p, nextId)
            if spawned.isErr:
              j.reply.answer(ecTransport, spawned.error)
            else:
              p.waiter = j.reply
            continue
          if p != nil and p.pid > 0:
            # Still ending from a stop: the address is free, but its lock
            # is held until the process is reaped.
            j.reply.answer(
              ecTransport, "the listener's previous process is still ending"
            )
            continue
          let fd = bindListener(j.host, j.port)
          if fd.isErr:
            j.reply.answer(ecTransport, fd.error)
            continue
          p = RemoteProc(
            key: j.key,
            name: j.host & ":" & $j.port,
            host: j.host,
            port: j.port,
            listenFd: fd.get,
            ctl: -1,
            pid: -1,
          )
          let spawned = s.spawnProc(p, nextId)
          if spawned.isErr:
            closeSock(p.listenFd)
            j.reply.answer(ecTransport, spawned.error)
            continue
          p.waiter = j.reply
          procs[j.key] = p
        of jkStop:
          let p = procs.getOrDefault(j.key)
          if p != nil and p.state != psStopping:
            s.beginStop(p, closeNow = false)
        of jkTargetAcquire, jkFacadeStart:
          handleTargetAcquire(j)
        of jkTargetRelease:
          let tk = if j.targetKey.len > 0: j.targetKey else: j.runtime
          let p = targets.getOrDefault(tk)
          if p != nil and p.id == j.run and p.uses > 0:
            dec p.uses
            if p.uses == 0 and not p.pinned:
              p.idleAt = s.clock + TargetIdleGrace
        of jkTargetKill, jkFacadeKill:
          let tk = if j.targetKey.len > 0: j.targetKey else: j.runtime
          let p = targets.getOrDefault(tk)
          if p != nil and p.pid > 0:
            s.killTargetGroup(p, "killed for crash test")
        of jkFacadeStop:
          let p = targets.getOrDefault(j.targetKey)
          if p != nil:
            p.pinned = false
            if p.state != psStopping:
              s.beginTargetStop(p, closeNow = false)
        of jkUpdateTrust:
          s.snapshotBuf.setSharedBytes(j.snapshot)
          let decoded = LcnRchMessage.decode(j.snapshot)
          if decoded.isOk and decoded.get.kind == LcnRchMessageKind.lcn_Rch_snapshot:
            let fr = frameOf(decoded.get)
            if fr.isOk:
              for p in procs.values:
                if p.ctl >= 0 and p.state in {psStarting, psListening}:
                  p.outq.add(fr.get)
              for t in targets.values:
                if t.ctl >= 0 and t.state in {psStarting, psListening}:
                  t.outq.add(fr.get)
      if s.closing.load and not shutting:
        shutting = true
        for p in procs.values:
          if p.state != psStopping:
            s.beginStop(p, closeNow = true)
          else:
            p.closeCtl()
        for t in targets.values:
          if t.state != psStopping:
            s.beginTargetStop(t, closeNow = true)
          else:
            t.closeTargetCtl()
      # Answers from the sign thread.
      while true:
        let (got, d) = s.signed.tryRecv()
        if not got:
          break
        for p in procs.values:
          if p.id == d.procId and p.ctl >= 0:
            p.outq.add(d.frame)
        for t in targets.values:
          if t.id == d.procId and t.ctl >= 0:
            t.outq.add(d.frame)
      # [G413, G416] Answers from inbound or outbound sides, to the process run they are for.
      while true:
        let (got, d) = s.posts.tryRecv()
        if not got:
          break
        for p in procs.values:
          if p.id == d.run and p.ctl >= 0 and p.state == psListening:
            for f in d.frames:
              p.outq.add(f)
        for t in targets.values:
          if t.id == d.run and t.ctl >= 0 and t.state == psListening:
            for f in d.frames:
              t.outq.add(f)
      # Wait.
      var order: seq[RemoteProc]
      var torder: seq[TargetProc]
      when defined(posix):
        var fds = @[TPollfd(fd: s.wakeR, events: POLLIN)]
        for p in procs.values:
          if p.ctl >= 0:
            var ev = POLLIN
            if p.outq.len > 0:
              ev = ev or POLLOUT
            fds.add(TPollfd(fd: p.ctl, events: ev))
            order.add(p)
        for t in targets.values:
          if t.ctl >= 0:
            var ev = POLLIN
            if t.outq.len > 0:
              ev = ev or POLLOUT
            fds.add(TPollfd(fd: t.ctl, events: ev))
            torder.add(t)
        discard poll(addr fds[0], Tnfds(fds.len), TickMs)
        if (fds[0].revents and POLLIN) != 0:
          var drain: array[64, byte]
          while posix.read(s.wakeR, addr drain[0], drain.len) > 0:
            discard
        for i, p in order:
          let ev = fds[i + 1].revents
          if ev == 0:
            continue
          var ok = true
          if (ev and (POLLIN or POLLHUP or POLLERR)) != 0:
            ok = s.readFrom(p)
            if not ok:
              s.endCtl(p)
          if ok and (ev and POLLOUT) != 0:
            ok = p.flush()
            if not ok:
              s.readRest(p)
          if not ok:
            # A fault or the channel's end: the process is ended.
            s.killGroup(p, "its channel failed")
        let tbase = 1 + order.len
        for i, t in torder:
          let ev = fds[tbase + i].revents
          if ev == 0:
            continue
          var ok = true
          if (ev and (POLLIN or POLLHUP or POLLERR)) != 0:
            ok = s.readFromTarget(t)
            if not ok:
              s.endTargetCtl(t)
          if ok and (ev and POLLOUT) != 0:
            ok = t.flushTarget()
            if not ok:
              s.readTargetRest(t)
          if not ok:
            s.killTargetGroup(t, "its channel failed")
      elif defined(windows):
        # Flush any newly queued outbound frames before sleeping on readability.
        for p in procs.values:
          if p.outq.len > 0 and p.ctl >= 0:
            if not p.flush():
              s.readRest(p)
              s.killGroup(p, "its channel failed")
        for t in targets.values:
          if t.outq.len > 0 and t.ctl >= 0:
            if not t.flushTarget():
              s.readTargetRest(t)
              s.killTargetGroup(t, "its channel failed")
        var sockFds: seq[cint]
        var anyOut = false
        for p in procs.values:
          if p.ctl >= 0:
            if p.outq.len > 0:
              anyOut = true
            sockFds.add(p.ctl)
            order.add(p)
        for t in targets.values:
          if t.ctl >= 0:
            if t.outq.len > 0:
              anyOut = true
            sockFds.add(t.ctl)
            torder.add(t)
        var ready = newSeq[uint8](sockFds.len)
        var woke: cint = 0
        let waitMs: cint = if anyOut: 1'i32 else: TickMs
        discard winPollSockets(
          s.wakeEv,
          (if sockFds.len > 0: addr sockFds[0] else: nil),
          cint(sockFds.len),
          0'i32,
          waitMs,
          (if ready.len > 0: addr ready[0] else: nil),
          addr woke,
        )
        for i, p in order:
          if ready[i] == 0:
            continue
          if not s.readFrom(p):
            s.endCtl(p)
            s.killGroup(p, "its channel failed")
        let tbase = order.len
        for i, t in torder:
          if ready[tbase + i] == 0:
            continue
          if not s.readFromTarget(t):
            s.endTargetCtl(t)
            s.killTargetGroup(t, "its channel failed")
      for p in procs.values:
        if p.outq.len > 0 and p.ctl >= 0:
          if not p.flush():
            s.readRest(p)
            s.killGroup(p, "its channel failed")
      for t in targets.values:
        if t.outq.len > 0 and t.ctl >= 0:
          if not t.flushTarget():
            s.readTargetRest(t)
            s.killTargetGroup(t, "its channel failed")
      when defined(lcnTestHooks):
        while supervisionHeld.load:
          sleep(5)
        if startsHeld.load:
          var isStarting = false
          for p in procs.values:
            isStarting = isStarting or p.state == psStarting
          for t in targets.values:
            isStarting = isStarting or t.state == psStarting
          while isStarting and startsHeld.load:
            sleep(5)
        let pauseMs = reapPauseMs.load
        if pauseMs > 0:
          var isStopping = false
          for p in procs.values:
            isStopping = isStopping or (p.state == psStopping and p.pid > 0)
          for t in targets.values:
            isStopping = isStopping or (t.state == psStopping and t.pid > 0)
          if isStopping:
            sleep(pauseMs)
      # Reaping, deadlines and restarts.
      let now = s.clock
      var gone: seq[seq[byte]]
      for key, p in procs.mpairs:
        if p.pid > 0:
          when defined(posix):
            var status: cint
            let r = waitpid(Pid(p.pid), status, WNOHANG)
            if r == Pid(p.pid):
              s.killGroup(p, "what it left in its group") # [R3]
              s.ended(p, status)
            elif p.state == psStarting and now >= p.deadline:
              s.note(
                "the listener at " & p.name & " did not listen within " &
                  $s.startTimeoutMs & " ms"
              )
              p.reply(ecTransport, "the listener process did not listen in time")
              s.killGroup(p, "it did not listen in time")
              p.closeCtl()
              if p.listenFd >= 0:
                closeSock(p.listenFd)
                p.listenFd = -1
              p.state = psStopping
              p.killAt = now
            elif p.state == psStopping and now >= p.killAt:
              s.sayOverdue(p)
              s.killGroup(p, "it is stopping")
          elif defined(windows):
            var code: uint32 = 0
            if p.winRunning and
                winWaitProcess(uint(p.winProc.procHandle), 0'u32, addr code) == 0:
              if not p.winKillSent and p.winJob.handle != 0:
                discard terminateJob(p.winJob, 1'u32)
              if jobActiveCount(p.winJob).get(0'u32) == 0'u32:
                closeProcess(p.winProc)
                closeJob(p.winJob)
                p.winRunning = false
                # [G1528] Windows' own codes lie above `high(int32)`: no range check
                s.ended(p, cast[cint](code))
            elif p.state == psStarting and now >= p.deadline:
              s.note(
                "the listener at " & p.name & " did not listen within " &
                  $s.startTimeoutMs & " ms"
              )
              p.reply(ecTransport, "the listener process did not listen in time")
              s.killGroup(p, "it did not listen in time")
              p.closeCtl()
              if p.listenFd >= 0:
                closeSock(p.listenFd)
                p.listenFd = -1
              p.state = psStopping
              p.killAt = now
            elif p.state == psStopping and now >= p.killAt:
              s.sayOverdue(p)
              s.killGroup(p, "it is stopping")
        if p.pid <= 0:
          if p.state == psStopping:
            gone.add(key)
          elif p.state == psWaiting and now >= p.restartAt and not shutting:
            let spawned = s.spawnProc(p, nextId)
            if spawned.isErr:
              p.backoffMs = min(max(p.backoffMs, FirstBackoffMs) * 2, MaxBackoffMs)
              p.restartAt = now + times.initDuration(milliseconds = p.backoffMs)
              s.note("the listener at " & p.name & " cannot start: " & spawned.error)
          elif p.state == psWaiting and shutting:
            p.state = psStopping
            gone.add(key)
      for key in gone:
        let p = procs.getOrDefault(key)
        if p != nil and p.listenFd >= 0:
          closeSock(p.listenFd)
        procs.del(key)
      var goneTargets: seq[string]
      for rt, t in targets.mpairs:
        if t.pid > 0:
          when defined(posix):
            var status: cint
            let r = waitpid(Pid(t.pid), status, WNOHANG)
            if r == Pid(t.pid):
              s.killTargetGroup(t, "what it left in its group")
              s.endedTarget(t, status)
            elif t.state == psStarting and now >= t.deadline:
              s.note(
                "the target process for " & rt & " did not become ready within " &
                  $s.startTimeoutMs & " ms"
              )
              t.replyTargets(
                ecTransport, "the target process did not become ready in time"
              )
              s.killTargetGroup(t, "it did not become ready in time")
              t.closeTargetCtl()
              t.state = psStopping
              t.killAt = now
            elif t.state == psListening and not t.pinned and t.uses == 0 and
                now >= t.idleAt:
              # [G572] 2 s idle grace elapsed after last binding/session/once-only.
              s.beginTargetStop(t, closeNow = false)
            elif t.state == psStopping and now >= t.killAt:
              s.sayTargetOverdue(t)
              s.killTargetGroup(t, "it is stopping")
          elif defined(windows):
            var code: uint32 = 0
            if t.winRunning and
                winWaitProcess(uint(t.winProc.procHandle), 0'u32, addr code) == 0:
              if not t.winKillSent and t.winJob.handle != 0:
                discard terminateJob(t.winJob, 1'u32)
              if jobActiveCount(t.winJob).get(0'u32) == 0'u32:
                closeProcess(t.winProc)
                closeJob(t.winJob)
                t.winRunning = false
                s.endedTarget(t, cast[cint](code)) # as the listener's
            elif t.state == psStarting and now >= t.deadline:
              s.note(
                "the target process for " & rt & " did not become ready within " &
                  $s.startTimeoutMs & " ms"
              )
              t.replyTargets(
                ecTransport, "the target process did not become ready in time"
              )
              s.killTargetGroup(t, "it did not become ready in time")
              t.closeTargetCtl()
              t.state = psStopping
              t.killAt = now
            elif t.state == psListening and not t.pinned and t.uses == 0 and
                now >= t.idleAt:
              s.beginTargetStop(t, closeNow = false)
            elif t.state == psStopping and now >= t.killAt:
              s.sayTargetOverdue(t)
              s.killTargetGroup(t, "it is stopping")
        if t.pid <= 0 and t.state == psStopping:
          t.cleanupTargetEp()
          goneTargets.add(rt)
      for rt in goneTargets:
        targets.del(rt)
      withLock s.lock:
        broadcast(s.cond)
      if shutting and procs.len == 0 and targets.len == 0 and deferredTargets.len == 0:
        return

# The handle ------------------------------------------------------------------------------

proc newRemoteSupervisor*(
    program, workDir: string,
    snapshot: seq[byte],
    hooks: RemoteHooks,
    endpointDir = "",
    allowCoreDumps = false,
    tls = defaultTlsConfig(),
    startTimeoutMs = int(DefaultProcessStartTimeoutMs),
): RemoteSupervisor =
  ## Starts the supervision thread, which spawns every remote process. Nil on
  ## unqualified Windows builds, with `lcnDirectStaticOnly` (G900), or when the
  ## threads cannot start. `tls`: the limits each listener and target process
  ## gets (G1200: its handshake deadline is `remote.handshake_timeout_ms`);
  ## `startTimeoutMs`: from a process's spawn to its `listening` or
  ## `target_ready` (G1200).
  if DirectStaticOnly:
    return nil
  when defined(posix) or defined(windows):
    when defined(posix):
      var pipeFds: array[2, cint]
      if pipe(pipeFds) != 0:
        return nil
      for fd in pipeFds:
        cloexec(fd)
        nonblocking(fd)
    elif defined(windows):
      if not unixStreamSupported():
        return nil
      let wakeEv = winCreateEvent()
      if wakeEv == 0:
        return nil
    let s = createShared(RemoteSupervisorObj)
    initLock(s.lock)
    initCond(s.cond)
    when defined(posix):
      s.wakeR = pipeFds[0]
      s.wakeW = pipeFds[1]
    elif defined(windows):
      s.wakeEv = wakeEv
    s.jobs.open()
    s.signJobs.open()
    s.signed.open()
    s.posts.open()
    s.programBuf.setSharedText(program)
    s.allowCoreDumps = allowCoreDumps
    s.workDirBuf.setSharedText(workDir)
    s.endpointDirBuf.setSharedText(
      if endpointDir.len > 0:
        endpointDir
      else:
        workDir / "ep"
    )
    s.snapshotBuf.setSharedBytes(snapshot)
    s.certBuf.setSharedBytes(hooks.certificate)
    s.testKeyBuf.setSharedBytes(hooks.testKey)
    s.tls = tls
    s.startTimeoutMs = startTimeoutMs
    var plainHooks = hooks
    plainHooks.certificate.setLen(0)
    plainHooks.testKey.setLen(0)
    s.hooks = plainHooks
    try:
      createThread(s.thread, superviseMain, s)
      createThread(s.signThread, signMain, s)
    except ResourceExhaustedError:
      return nil
    s
  else:
    nil

when InProcessRemote:
  proc newInProcessRemoteSupervisor*(
      snapshot: seq[byte], hooks: RemoteHooks, tls = defaultTlsConfig()
  ): RemoteSupervisor =
    ## [G125 (b)] Starts an in-process remote supervisor (1 chronos loop thread
    ## + 1 signing thread, zero spawned processes, anonymous `socketpair` legs).
    ## `tls`: its listeners' and targets' limits (G1200: the handshake deadline
    ## is `remote.handshake_timeout_ms`). No process starts, so no start
    ## timeout applies.
    let ip = newInProcSupervisor(
      snapshot, hooks.certificate, hooks.sign, hooks.signData, hooks.signEnd,
      hooks.signDrop, hooks.note, hooks.noteData, tls,
    )
    if ip == nil:
      return nil
    let s = createShared(RemoteSupervisorObj)
    s.hooks = hooks
    s.inproc = ip
    s.noCredential = hooks.certificate.len == 0
    s

func isInProcess*(s: RemoteSupervisor): bool =
  when InProcessRemote:
    s != nil and s.inproc != nil
  else:
    false

func lacksCredential*(s: RemoteSupervisor): bool =
  ## [IMPL-DECISION G1540] An in-process Runtime whose configuration gives no key: it
  ## connects under Open Admission alone. Remote processes always have a certificate
  ## (`runtimeSetRemoteHooks`).
  when InProcessRemote:
    s != nil and s.noCredential
  else:
    false

proc takeSessionFd*(s: RemoteSupervisor, run, connId: uint64): cint =
  ## [G125 (b)] Extracts the caller-side `socketpair` fd of an outbound
  ## in-process provider session; -1 for subprocess supervisors or unknown ids.
  when InProcessRemote:
    if s != nil and s.inproc != nil:
      return s.inproc.takeSessionFd(run, connId)
  -1

proc setInbound*(s: RemoteSupervisor, inbound: RemoteInbound) =
  ## [G413] Before the first start.
  if s != nil:
    s.inbound = inbound
    when InProcessRemote:
      if s.inproc != nil:
        s.inproc.setInbound(
          InProcInbound(data: inbound.data, frame: inbound.frame, ended: inbound.ended)
        )

proc setOutbound*(s: RemoteSupervisor, outbound: RemoteOutbound) =
  ## [G416, G572] Before the first outbound use.
  if s != nil:
    s.outbound = outbound
    when InProcessRemote:
      if s.inproc != nil:
        s.inproc.setOutbound(
          InProcOutbound(
            data: outbound.data, frame: outbound.frame, ended: outbound.ended
          )
        )

proc setEngine*(s: RemoteSupervisor, e: Engine) =
  ## [RUN-0587; G571] The engine whose diagnostics record the listener
  ## processes' failed handshakes. Before the first start.
  if s != nil:
    s.engine = e
    when InProcessRemote:
      if s.inproc != nil:
        s.inproc.setEngine(e)

proc post*(s: RemoteSupervisor, run: uint64, msgs: openArray[LcnRchMessage]) =
  ## [G413] Control-channel messages for the process run `run`, sent after
  ## every earlier one; dropped once that run has ended. Any thread.
  if s == nil:
    return
  when InProcessRemote:
    if s.inproc != nil:
      s.inproc.post(run, msgs)
      return
  if s.closing.load: # every process is ending, its channel closed
    return
  var frames: seq[seq[byte]]
  for m in msgs:
    let f = frameOf(m)
    if f.isOk:
      frames.add(f.get)
  if frames.len > 0:
    s.posts.send(Post(run: run, frames: frames))
    s.wake()

proc ask(s: RemoteSupervisor, r: ptr StartReply, j: sink Job): bool =
  ## [G799] Queues `j` and waits until the supervision thread has answered it in `r`.
  ## False, with `r` freed, once that thread has ended.
  acquire(s.lock)
  if s.stopped:
    release(s.lock)
    freeShared(r)
    return false
  s.jobs.send(j) # under the lock: `stopRemoteSupervisor` finds each one sent before
  s.wake()
  while not r.done.load(moAcquire):
    wait(s.cond, s.lock)
  release(s.lock)
  true

func isClosing(): EngineError =
  engineError(ecNotReady, "the Runtime is closing")

proc startListener*(
    s: RemoteSupervisor, key: seq[byte], host: string, port: uint16
): Result[void, EngineError] =
  ## [SPEC RUNTIME l.3291-3292, l.3299] Queued to the supervision thread and
  ## waited for: OK once the process listens.
  if s == nil:
    return
      err(engineError(ecModule, "remote transport is not supported by this Runtime"))
  when InProcessRemote:
    if s.inproc != nil:
      return s.inproc.startListener(key, host, port)
  let r = createShared(StartReply)
  if not s.ask(r, Job(kind: jkStart, key: key, host: host, port: port, reply: r)):
    return err(isClosing())
  let code = r.code
  var message = newString(r.messageLen)
  if r.messageLen > 0:
    copyMem(addr message[0], addr r.message[0], r.messageLen)
  freeShared(r)
  if code != ecOk:
    return err(engineError(code, message))
  ok()

proc stopListener*(s: RemoteSupervisor, key: seq[byte]) =
  ## [SPEC RUNTIME l.3303] Returns at once; the process ends on the
  ## supervision thread.
  if s != nil:
    when InProcessRemote:
      if s.inproc != nil:
        s.inproc.stopListener(key)
        return
    s.jobs.send(Job(kind: jkStop, key: key))
    s.wake()

proc updateTrust*(s: RemoteSupervisor, snapshot: seq[byte]) =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7] Applies a live protected trust
  ## snapshot update to all running listeners and targets, immediately closing
  ## any open connections whose peer SPKI or trust anchor is no longer trusted.
  if s == nil:
    return
  when InProcessRemote:
    if s.inproc != nil:
      s.inproc.updateTrust(snapshot)
      return
  s.jobs.send(Job(kind: jkUpdateTrust, snapshot: snapshot))
  s.wake()

proc acquireTarget*(
    s: RemoteSupervisor, runtime: string, key = ""
): Result[tuple[run: uint64, legPath: string], EngineError] =
  ## [G416, G572, 5-7b] Ensures a target process for `runtime` (or `key` when
  ## targeting a dedicated facade process) is running and holds one use against
  ## its idle grace; returns its run id and local-leg path.
  if s == nil:
    return
      err(engineError(ecModule, "remote transport is not supported by this Runtime"))
  when InProcessRemote:
    if s.inproc != nil:
      return s.inproc.acquireTarget(runtime, key)
  let r = createShared(StartReply)
  if not s.ask(
    r, Job(kind: jkTargetAcquire, targetKey: key, runtime: runtime, reply: r)
  ):
    return err(isClosing())
  let code = r.code
  let run = r.run
  var legPath = newString(r.pathLen)
  if r.pathLen > 0:
    copyMem(addr legPath[0], addr r.path[0], r.pathLen)
  var message = newString(r.messageLen)
  if r.messageLen > 0:
    copyMem(addr message[0], addr r.message[0], r.messageLen)
  freeShared(r)
  if code != ecOk:
    return err(engineError(code, message))
  ok((run, legPath))

proc releaseTarget*(s: RemoteSupervisor, runtime: string, run: uint64, key = "") =
  ## [G572, 5-7b] Releases one use of the target process; when uses reach 0 and
  ## it is not pinned by a started facade, the 2 s idle grace starts.
  if s != nil:
    when InProcessRemote:
      if s.inproc != nil:
        s.inproc.releaseTarget(runtime, run, key)
        return
    s.jobs.send(Job(kind: jkTargetRelease, targetKey: key, runtime: runtime, run: run))
    s.wake()

proc startFacadeProc*(
    s: RemoteSupervisor, provider, targetRuntime: string
): Result[uint64, EngineError] =
  ## [5-7b; B1/B4] Starts and pins a dedicated `logos_remote target` process
  ## for facade `provider` targeting `targetRuntime`. Returns its run id.
  if s == nil:
    return
      err(engineError(ecModule, "remote transport is not supported by this Runtime"))
  when InProcessRemote:
    if s.inproc != nil:
      return s.inproc.startFacade(provider, targetRuntime, facadeTargetKey(provider))
  let r = createShared(StartReply)
  if not s.ask(
    r,
    Job(
      kind: jkFacadeStart,
      targetKey: facadeTargetKey(provider),
      facadeProvider: provider,
      runtime: targetRuntime,
      reply: r,
    ),
  ):
    return err(isClosing())
  let code = r.code
  let run = r.run
  var message = newString(r.messageLen)
  if r.messageLen > 0:
    copyMem(addr message[0], addr r.message[0], r.messageLen)
  freeShared(r)
  if code != ecOk:
    return err(engineError(code, message))
  ok(run)

proc stopFacadeProc*(s: RemoteSupervisor, provider: string) =
  ## [5-7b; B1/B4] Unpins and stops the dedicated target process for facade
  ## `provider`.
  if s != nil:
    when InProcessRemote:
      if s.inproc != nil:
        s.inproc.stopFacade(facadeTargetKey(provider))
        return
    s.jobs.send(
      Job(
        kind: jkFacadeStop,
        targetKey: facadeTargetKey(provider),
        facadeProvider: provider,
      )
    )
    s.wake()

proc killTargetForTest*(s: RemoteSupervisor, runtime: string) =
  ## [RUN-0045] Kills the target process for `runtime` with SIGKILL (tests).
  if s != nil:
    when InProcessRemote:
      if s.inproc != nil:
        s.inproc.dropTargetForTest(runtime, isFacade = false)
        return
    s.jobs.send(Job(kind: jkTargetKill, runtime: runtime))
    s.wake()

proc killFacadeForTest*(s: RemoteSupervisor, provider: string) =
  ## [5-7b; RUN-0607, RUN-0608] Kills the facade process for `provider` with
  ## SIGKILL to trigger `facade-failed` (tests).
  if s != nil:
    when InProcessRemote:
      if s.inproc != nil:
        s.inproc.dropTargetForTest(
          facadeTargetKey(provider), isFacade = true, provider = provider
        )
        return
    s.jobs.send(
      Job(
        kind: jkFacadeKill,
        targetKey: facadeTargetKey(provider),
        facadeProvider: provider,
      )
    )
    s.wake()

proc driverStart(
    data: pointer, key: seq[byte], host: string, port: uint16
): Result[void, EngineError] {.nimcall, gcsafe, raises: [].} =
  cast[RemoteSupervisor](data).startListener(key, host, port)

proc driverStop(data: pointer, key: seq[byte]) {.nimcall, gcsafe, raises: [].} =
  cast[RemoteSupervisor](data).stopListener(key)

proc driverClose(data: pointer, tokens: seq[string]) {.nimcall, gcsafe, raises: [].} =
  let s = cast[RemoteSupervisor](data)
  if s.inbound.close != nil:
    s.inbound.close(s.inbound.data, tokens)

proc driverStartFacade(
    data: pointer, provider, targetRuntime: string
): Result[uint64, EngineError] {.nimcall, gcsafe, raises: [].} =
  cast[RemoteSupervisor](data).startFacadeProc(provider, targetRuntime)

proc driverStopFacade(data: pointer, provider: string) {.nimcall, gcsafe, raises: [].} =
  cast[RemoteSupervisor](data).stopFacadeProc(provider)

proc driverRcEvent(
    data: pointer, token: string, subId: uint64, event: string, bytes: seq[byte]
) {.nimcall, gcsafe, raises: [].} =
  let s = cast[RemoteSupervisor](data)
  if s.inbound.rcEvent != nil:
    s.inbound.rcEvent(s.inbound.data, token, subId, event, bytes)

proc driverRcSubEnd(
    data: pointer, token: string, subId: uint64, code: ErrorCode
) {.nimcall, gcsafe, raises: [].} =
  let s = cast[RemoteSupervisor](data)
  if s.inbound.rcSubEnd != nil:
    s.inbound.rcSubEnd(s.inbound.data, token, subId, code)

proc driverPersist(
    data: pointer,
    listener: seq[byte],
    provider: string,
    off: set[ExposureField],
    consumer: string,
): Result[void, string] {.nimcall, gcsafe, raises: [].} =
  let s = cast[RemoteSupervisor](data)
  if s.hooks.persist == nil:
    return ok()
  s.hooks.persist(s.hooks.persistData, listener, provider, off, consumer)

proc driver*(s: RemoteSupervisor): RemoteDriver =
  ## The engine's way to this supervisor (`EngineConfig.remote`).
  if s == nil:
    return RemoteDriver()
  RemoteDriver(
    data: s,
    start: driverStart,
    stop: driverStop,
    persist: (if s.hooks.persist == nil: nil else: driverPersist),
    close: driverClose,
    startFacade: driverStartFacade,
    stopFacade: driverStopFacade,
    rcEvent: driverRcEvent,
    rcSubEnd: driverRcSubEnd,
    inProcess: s.isInProcess,
  )

proc drainClose[T](ch: var Channel[T]) =
  ## [IMPL; G798] Closes `ch` once whatever is still queued in it is destroyed:
  ## under ORC `send` moves a value into the channel's buffer and `close` frees
  ## that buffer without destroying it (as `remoterc`, `hostsup`,
  ## `loader/core` and `authority/core` close theirs).
  while true:
    try:
      let (ok, _) = ch.tryRecv()
      if not ok:
        break
    except Exception:
      break
  ch.close()

proc stopRemoteSupervisor*(s: RemoteSupervisor) =
  ## [plan §3.1 item 5] Every process ended and reaped, then the threads
  ## joined. [IMPL-DECISION G799] `s` stays: whoever still holds it is refused or
  ## not heard, and never waits. Once; nil: nothing.
  if s == nil:
    return
  when InProcessRemote:
    if s.inproc != nil:
      stopInProcSupervisor(s.inproc)
      return
  s.closing.store(true)
  s.wake()
  joinThread(s.thread)
  s.signJobs.send(SignJob(stop: true))
  joinThread(s.signThread)
  when defined(posix) or defined(windows):
    withLock s.lock:
      s.stopped = true
      # What came after the thread's last look, with somebody waiting for it.
      while true:
        let (got, j) = s.jobs.tryRecv()
        if not got:
          break
        if j.reply != nil:
          j.reply.answer(ecNotReady, "the Runtime is closing")
      broadcast(s.cond)

proc freeRemoteSupervisor*(s: RemoteSupervisor) =
  ## [IMPL-DECISION G799] After `stopRemoteSupervisor`, once nobody holds `s` any more:
  ## the inbound side's threads are joined, and the engine, which has it as its driver,
  ## is freed. Nil: nothing.
  if s == nil:
    return
  when InProcessRemote:
    if s.inproc != nil:
      freeInProcSupervisor(s.inproc)
      s.inproc = nil
      `=destroy`(s[])
      freeShared(s)
      return
  when defined(posix):
    discard posix.close(s.wakeR)
    discard posix.close(s.wakeW)
  elif defined(windows):
    if s.wakeEv != 0:
      discard winCloseHandle(s.wakeEv)
      s.wakeEv = 0
    if s.carrierDirBuf.len > 0:
      try:
        removeDir(s.carrierDirBuf.getSharedText)
      except CatchableError:
        discard
      freeSharedBuf(s.carrierDirBuf)
  # [IMPL; G798] The sign thread answers every job queued before its stop
  # into `signed`, which nobody reads once the supervision thread is joined,
  # and a post can come after the loop's last drain.
  s.jobs.drainClose()
  s.signJobs.drainClose()
  s.signed.drainClose()
  s.posts.drainClose()
  freeSharedBuf(s.programBuf)
  freeSharedBuf(s.workDirBuf)
  freeSharedBuf(s.endpointDirBuf)
  freeSharedBuf(s.snapshotBuf)
  freeSharedBuf(s.certBuf)
  freeSharedBuf(s.testKeyBuf, wipeSecret = true)
  deinitCond(s.cond)
  deinitLock(s.lock)
  `=destroy`(s[])
  freeShared(s)

proc closeRemoteSupervisor*(s: RemoteSupervisor) =
  ## `stopRemoteSupervisor` and `freeRemoteSupervisor`, where nobody else holds `s`.
  stopRemoteSupervisor(s)
  freeRemoteSupervisor(s)

{.pop.}
