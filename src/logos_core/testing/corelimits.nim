## Core dump settings of a process, read from outside, for the suites of
## DECISIONS G795 (`logos_core/coredumps.nim`): `/proc/<pid>/limits` and
## `/proc/<pid>/coredump_filter` (Linux). No test crashes a process.
##
## `startChild` starts a program of ours so that it waits where the test can
## read it: at its first output (`stuck`: the pipe is full), or on the socket
## it was given as fds 3 to 5 (a Module Host, `logos_remote`).

when defined(linux):
  import std/[monotimes, os, posix, strutils, times]
  import ./[sanitizerenv, slowdown]

  type
    CoreSettings* = object
      soft*, hard*: string ## `RLIMIT_CORE` as the kernel prints it
      filter*: string ## `coredump_filter`, in hexadecimal

    LimitChild* = object
      pid*: int
      output: cint ## the read end of its stdout and stderr; -1: closed
      carrier: cint ## the other end of its fds 3 to 5; -1: none
      text: string ## what it wrote, without the filling

  const
    DistinctSoft = 7 * 1024 * 1024
      ## this process's own soft limit in these suites: neither 0, 1 nor a usual
      ## default, so a child that restores what it found shows it
    WaitMs = 20_000 * Slow

  var environ {.importc.}: cstringArray
  var RLIMIT_CORE {.importc, header: "<sys/resource.h>".}: cint

  proc coreSettings*(pid: int): CoreSettings =
    ## Empty fields once the process is gone.
    try:
      for line in lines("/proc/" & $pid & "/limits"):
        if line.startsWith("Max core file size"):
          let f = line["Max core file size".len .. ^1].splitWhitespace()
          result.soft = f[0]
          result.hard = f[1]
      result.filter = readFile("/proc/" & $pid & "/coredump_filter").strip
    except IOError:
      result = CoreSettings()

  proc inheritedSettings*(): CoreSettings =
    ## What a child of this process starts with, once its soft limit is one that
    ## no program of ours sets.
    var l: RLimit
    doAssert getrlimit(RLIMIT_CORE, l) == 0
    if l.rlim_max < 0 or l.rlim_max >= DistinctSoft: # RLIM_INFINITY is -1 here
      l.rlim_cur = DistinctSoft
      doAssert setrlimit(RLIMIT_CORE, l) == 0
    coreSettings(getCurrentProcessId())

  proc offUnder*(s: CoreSettings): CoreSettings =
    ## What a program that turned its core dumps off has under `s`: an inherited
    ## hard limit of 0 cannot be raised to 1.
    let limit = if s.hard == "0": "0" else: "1"
    CoreSettings(soft: limit, hard: limit, filter: "00000000")

  proc heldUnder*(s: CoreSettings): CoreSettings =
    ## The same after the first of the two steps: the hard limit as inherited.
    result = offUnder(s)
    result.hard = s.hard

  proc restored*(got, inherited: CoreSettings): bool =
    ## `got` is what it inherited. A sanitizer runtime turns its process's soft
    ## limit off before `main`, so there that is what the program found: 0, or 1
    ## in newer runtimes (clang 21, gcc 15), for a pattern that pipes.
    got.hard == inherited.hard and got.filter == inherited.filter and
      (got.soft == inherited.soft or (Sanitized and got.soft in ["0", "1"]))

  proc becomes*(pid: int, want: CoreSettings): CoreSettings =
    ## The settings of `pid` once they are `want`, or the last read after a wait.
    let until = getMonoTime() + initDuration(milliseconds = WaitMs)
    while true:
      result = coreSettings(pid)
      if result == want or getMonoTime() >= until:
        return
      sleep(5)

  proc commandLine*(pid: int): seq[string] =
    ## The arguments of `pid`, its name first.
    try:
      result = readFile("/proc/" & $pid & "/cmdline").split('\0')
      if result.len > 0 and result[^1].len == 0:
        result.setLen(result.len - 1)
    except IOError:
      discard

  const Filling = '\x01'

  proc startChild*(
      program: string,
      args: openArray[string],
      stuck = false,
      carrier = false,
      carrierOnly = false,
  ): LimitChild =
    ## `program` with this process's environment; its name in `argv` is the file's.
    ## A `carrier` is on fds 3, 4 and 5 (`logos_remote` checks its listener and
    ## lock are open), or with `carrierOnly` on fd 3 alone: a Module Host takes
    ## fds 4 and 5 only as a listener and a lock file (DECISIONS G1111).
    var pipeFds, pair: array[2, cint]
    doAssert pipe(pipeFds) == 0
    for fd in pipeFds:
      doAssert fcntl(fd, F_SETFD, FD_CLOEXEC) == 0
    if stuck:
      let flags = fcntl(pipeFds[1], F_GETFL)
      doAssert fcntl(pipeFds[1], F_SETFL, flags or O_NONBLOCK) == 0
      let fill = repeat(Filling, 4096)
      while posix.write(pipeFds[1], unsafeAddr fill[0], fill.len) > 0:
        discard
      doAssert fcntl(pipeFds[1], F_SETFL, flags) == 0
    var actions: Tposix_spawn_file_actions
    doAssert posix_spawn_file_actions_init(actions) == 0
    defer:
      discard posix_spawn_file_actions_destroy(actions)
    for fd in [cint(1), 2]:
      doAssert posix_spawn_file_actions_adddup2(actions, pipeFds[1], fd) == 0
    result = LimitChild(output: pipeFds[0], carrier: -1)
    if carrier:
      doAssert socketpair(AF_UNIX, SOCK_STREAM or SOCK_CLOEXEC, 0, pair) == 0
      # Out of the way of the fds they become.
      let theirs = fcntl(pair[1], F_DUPFD_CLOEXEC, cint(20))
      doAssert theirs >= 0
      discard posix.close(pair[1])
      pair[1] = theirs
      for fd in (if carrierOnly: @[cint(3)] else: @[cint(3), 4, 5]):
        doAssert posix_spawn_file_actions_adddup2(actions, theirs, fd) == 0
      result.carrier = pair[0]
    let argv = allocCStringArray(@[program.extractFilename] & @args)
    defer:
      deallocCStringArray(argv)
    var attr: Tposix_spawnattr
    doAssert posix_spawnattr_init(attr) == 0
    defer:
      discard posix_spawnattr_destroy(attr)
    var pid: Pid
    # [G442] sanitizer-env: this process's whole environment
    let code = posix_spawn(pid, cstring(program), actions, attr, argv, environ)
    doAssert code == 0, program & ": " & $strerror(code)
    result.pid = int(pid)
    discard posix.close(pipeFds[1])
    if carrier:
      discard posix.close(pair[1])

  proc readSome(c: var LimitChild, waitMs: int): bool =
    ## False at the end of its output, or after `waitMs`.
    var p = TPollfd(fd: c.output, events: POLLIN)
    if posix.poll(addr p, 1, cint(waitMs)) <= 0:
      return false
    var buf: array[4096, char]
    let n = posix.read(c.output, addr buf[0], buf.len)
    if n <= 0:
      return false
    for i in 0 ..< n:
      if buf[i] != Filling:
        c.text.add(buf[i])
    true

  proc wrote*(c: var LimitChild, text: string): bool =
    ## Waits until the child wrote `text`.
    let until = getMonoTime() + initDuration(milliseconds = WaitMs)
    while text notin c.text:
      if getMonoTime() >= until or not c.readSome(WaitMs):
        return text in c.text
    true

  proc finish*(c: var LimitChild): (string, int) =
    ## Everything it wrote and its exit status (-1: it ended by a signal). Its
    ## carrier is closed first, which ends a Module Host and `logos_remote`.
    if c.carrier >= 0:
      discard posix.close(c.carrier)
      c.carrier = -1
    while c.readSome(WaitMs):
      discard
    discard posix.close(c.output)
    c.output = -1
    var status: cint
    let until = getMonoTime() + initDuration(milliseconds = WaitMs)
    while waitpid(Pid(c.pid), status, WNOHANG) == 0:
      if getMonoTime() >= until:
        discard posix.kill(Pid(c.pid), SIGKILL)
        discard waitpid(Pid(c.pid), status, 0)
        break
      sleep(5)
    (
      c.text,
      if WIFEXITED(status):
        int(WEXITSTATUS(status))
      else:
        -1,
    )
