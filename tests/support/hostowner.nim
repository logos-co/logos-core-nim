## The test owner of one Module Host (Tier 4b step 4b-3; plan §4.3,
## `test_module_host`): it spawns `logos-module-host` as the supervision does
## (`hostsup.spawnProcess`), holds the Runtime's end of the carrier and speaks
## lane 0 itself, with no engine. Every wait is scaled by `Slow`. It sends `hello` with
## this build's protocol first (G1114), as the Loader does, unless a case asks it not to.

import std/[monotimes, os, times]
when defined(posix):
  import std/posix
elif defined(windows):
  import std/[strutils, sysrand]
  import ../../src/logos_core/transport/io/winhandoff
import results
import ../../src/logos_core/runtime/[carrier, carrierid, hostlock, hostsup]
import ../../src/logos_core/transport/io/sock
import ../../src/logos_core/testing/[sanitizerenv, signals, slowdown]

export carrier, carrierid, sanitizerenv, slowdown

type HostRun* = object
  pid*: int
  fd*: cint ## the Runtime's end; -1 once closed
  reader: FrameReader
  queue: seq[seq[byte]]
  eof*: bool ## the host closed its end
  status*: cint ## the raw wait status, once `reaped`
  when defined(windows):
    winProc: WinSpawnedProcess
    winJob: WinJob
    winExitCode: uint32
    carrierDir: string
  reaped*: bool

const DefaultWaitMs* = 30_000
  ## [IMPL] A wait for the host's next message or its exit, which returns as soon as it
  ## comes; × `Slow`. 10 s was met once, on CI's MSan runner (run 47340790445, H-6b), while
  ## the whole runner ran 3 to 13 times slower than usual: the host answers within
  ## milliseconds of its fd-6 check, so the time went to starting it. The waits that
  ## expect nothing pass their own bound. The cost: a host that really hangs now fails its
  ## test after 30 s × `Slow` per wait (300 s under TSan).

proc startHost*(
    program: string,
    env: seq[string] = @[],
    listener = cint(-1),
    lock = InvalidHostLock,
    sanitizerEnv = true,
    args = Opt.none(seq[string]),
    system = cint(-1),
    hello = true,
): HostRun =
  ## `env` (`NAME=value` entries) is the host's whole environment, as the supervision's
  ## allow-list makes it. [G442] With `sanitizerEnv`, the default, this process's `SanitizerEnv`
  ## settings are added, so the host reports where the sanitizer check reads; a case turns it off
  ## only to show a host without them. `args`: the host's arguments in place of
  ## `--parent=<this process>`. `system`: its fd 6 (G492). `hello`: send this build's
  ## `hello` first (G1114); false leaves the first frame to the case.
  var whole = env
  if sanitizerEnv:
    whole.add(sanitizerSettings())
  when defined(posix):
    var fds: array[2, cint]
    doAssert socketPair(addr fds) == 0, "no socket pair"
    # [G442] sanitizer-env: `whole` has them, added above
    let pid = spawnProcess(program, whole, fds[1], listener, lock, args, system)
    discard fdClose(fds[1])
    doAssert pid.isOk, "the host did not start: " & pid.error
    result = HostRun(pid: pid.get, fd: fds[0], reader: newCarrierReader())
  elif defined(windows):
    var rnd: array[6, byte]
    doAssert urandom(rnd)
    var hx = ""
    for b in rnd:
      hx.add(toHex(int(b), 2).toLowerAscii)
    let cdir = getTempDir() / ("lcn_ho_" & hx)
    var errBuf: array[256, char]
    doAssert winMkdirProtected(cstring(cdir), addr errBuf[0], cint(errBuf.len)) == 0,
      "carrier dir: " & $cast[cstring](addr errBuf[0])
    let pair = createCarrierPair(cdir)
    doAssert pair.isOk, "no socket pair: " & pair.error
    let fds = pair.get
    let job = createKillOnCloseJob().expect("job")
    let wp =
      winSpawnHostProc(program, whole, fds[1], listener, lock, args, system, job = job)
    discard fdClose(fds[1])
    doAssert wp.isOk, "the host did not start: " & wp.error
    result = HostRun(
      pid: int(wp.get.pid),
      fd: fds[0],
      reader: newCarrierReader(),
      winProc: wp.get,
      winJob: job,
      carrierDir: cdir,
    )
  if hello:
    let f = frameOf(toMessage(LcnCarrierHello(protocol: carrierProtocol())))
    doAssert f.isOk
    var off = 0
    let bytes = f.get
    while off < bytes.len:
      let n = sockSend(result.fd, unsafeAddr bytes[off], csize_t(bytes.len - off))
      if n <= 0:
        if wouldBlock(n):
          sleep(1)
          continue
        break # the host's end is gone: the case sees it
      off += int(n)

proc sendRaw*(r: HostRun, bytes: openArray[byte]): bool =
  ## Every byte, or false once the host's end is gone.
  var off = 0
  while off < bytes.len:
    let n = sockSend(r.fd, unsafeAddr bytes[off], csize_t(bytes.len - off))
    if n <= 0:
      if wouldBlock(n):
        sleep(1)
        continue
      return false
    off += int(n)
  true

proc attachCarrier*(fd: cint, hello = true): HostRun =
  ## [DECISIONS G1110] Another member's carrier in a host program already
  ## started (the C test host's `--two-members`): `fd` is the Runtime's end the
  ## case accepted. It owns no process: `stop` only closes the carrier, and
  ## `waitExit` is the first run's.
  result = HostRun(pid: -1, fd: fd, reader: newCarrierReader(), reaped: true)
  if hello:
    discard result.sendRaw(
      frameOf(toMessage(LcnCarrierHello(protocol: carrierProtocol()))).get
    )

proc send*(r: HostRun, m: LcnCarrierMessage): bool =
  r.sendRaw(frameOf(m).expect("a test message encodes"))

proc next*(r: var HostRun, waitMs = DefaultWaitMs): Opt[LcnCarrierMessage] =
  ## The host's next message; none at its end of the carrier or after
  ## `waitMs` × `Slow`.
  let until = getMonoTime() + initDuration(milliseconds = waitMs * Slow)
  while r.queue.len == 0 and not r.eof:
    let left = (until - getMonoTime()).inMilliseconds
    if left <= 0:
      return Opt.none(LcnCarrierMessage)
    when defined(posix):
      var p = TPollfd(fd: r.fd, events: POLLIN)
      if posix.poll(addr p, 1, cint(min(left, 100))) <= 0:
        continue
    elif defined(windows):
      var fd = r.fd
      var ready: uint8
      if winPollSockets(0, addr fd, 1, 0, cint(min(left, 100)), addr ready, nil) <= 0 or
          ready == 0:
        continue
    let (outcome, _) = readFrames(r.fd, r.reader, r.queue)
    if outcome != roFrames:
      r.eof = true
  if r.queue.len == 0:
    return Opt.none(LcnCarrierMessage)
  let f = r.queue[0]
  r.queue.delete(0)
  Opt.some(decodeMessage(f).expect("the host's message decodes"))

proc closeCarrier*(r: var HostRun) =
  if r.fd >= 0:
    discard fdClose(r.fd)
    r.fd = -1

proc waitExit*(r: var HostRun, waitMs = DefaultWaitMs): bool =
  ## Reaps the host; false if it is still running after `waitMs` × `Slow`.
  if r.reaped:
    return true
  let until = getMonoTime() + initDuration(milliseconds = waitMs * Slow)
  while true:
    when defined(posix):
      var st: cint
      let w = waitpid(Pid(r.pid), st, WNOHANG)
      if w == Pid(r.pid):
        r.status = st
        r.reaped = true
        return true
    elif defined(windows):
      var code: uint32
      let w = winWaitProcess(uint(r.winProc.procHandle), 0'u32, addr code)
      if w == 0:
        r.winExitCode = code
        r.reaped = true
        return true
    if getMonoTime() >= until:
      return false
    sleep(2)

proc exitedWith*(r: HostRun): int =
  ## The exit status; -1 when it did not exit normally.
  when defined(posix):
    if r.reaped and WIFEXITED(r.status):
      int(WEXITSTATUS(r.status))
    else:
      -1
  elif defined(windows):
    if r.reaped and (r.winExitCode and 0x80000000'u32) == 0'u32:
      int(r.winExitCode)
    else:
      -1

proc killedBy*(r: HostRun): int =
  when defined(posix):
    if r.reaped and WIFSIGNALED(r.status):
      int(WTERMSIG(r.status))
    else:
      0
  elif defined(windows):
    if r.reaped and (r.winExitCode and 0x80000000'u32) != 0'u32:
      int(r.winExitCode)
    else:
      0

proc stop*(r: var HostRun) =
  ## Teardown: the host's group is killed and reaped, the carrier closed.
  when defined(posix):
    if not r.reaped:
      discard signalPidGroup(r.pid, SIGKILL)
      discard r.waitExit()
  elif defined(windows):
    if not r.reaped:
      discard terminateJob(r.winJob, 0xC000013A'u32)
      discard r.waitExit()
    closeProcess(r.winProc)
    closeJob(r.winJob)
    if r.carrierDir.len > 0:
      discard winRemoveDir(cstring(r.carrierDir))
      r.carrierDir = ""
  r.closeCarrier()
