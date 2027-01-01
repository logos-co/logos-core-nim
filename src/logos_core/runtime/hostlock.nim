## The restart lock of a hosted instance (Tier 4b step 4b-3; DECISIONS G275;
## plan R6) [IMPL]: `<work_dir>/hosts/<hash>.lock`, the directory 0700 (Windows:
## protected self-only DACL), one file per instance id.
##
## - POSIX: The Runtime takes the lock (`flock`, exclusive) before it spawns the
##   instance's Module Host, hands it over as the host's fd 5 and closes its own
##   copy: the lock is held for as long as the host, or a process it forked
##   without exec, lives.
## - Windows: The Runtime opens the lock file with `CreateFileW(dwShareMode = 0)`
##   (kernel-enforced exclusive sharing, which IS inherited across
##   `CreateProcessW` via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, unlike
##   `LockFileEx`), passes the handle to the host via `--lock=<h>`, and closes
##   its own copy. While the host holds the inherited handle, any probe
##   `CreateFileW` fails with `ERROR_SHARING_VIOLATION`, and the kernel releases
##   it the instant the host exits.
##
## After an unclean end of the Runtime, a lock that cannot be taken says a host
## of the previous run may still be running (RUNTIME l.578, l.3398).

{.push raises: [], gcsafe.}

import std/[os, strutils]
import results
import logos_sdk_common/crypto/blake3
import ../durable

when defined(posix):
  import std/posix

  proc flock(fd: cint, op: cint): cint {.importc, header: "<sys/file.h>".}

  const
    LockEx = cint(2)
    LockNb = cint(4)
elif defined(windows):
  import ../transport/io/sock except OsError

when defined(windows):
  type HostLock* = uint64
else:
  type HostLock* = cint

type LockOutcome* = enum
  loTaken ## the lock is held by the caller now
  loHeld ## another open file holds it: a host may still be running
  loFailed ## the file cannot be made or locked

const InvalidHostLock*: HostLock =
  when defined(windows):
    0'u64
  else:
    cint(-1)

func isValid*(h: HostLock): bool =
  when defined(windows):
    h != 0'u64
  else:
    h >= 0

func lockName*(instance: string): string =
  ## A fixed-length name: instance ids may be longer than a file name.
  let d = blake3(instance.toOpenArrayByte(0, instance.high))
  for i in 0 ..< 16:
    result.add(toHex(int(d[i]), 2).toLowerAscii)
  result.add(".lock")

func lockPath*(workDir, instance: string): string =
  workDir / "hosts" / lockName(instance)

func groupLockPath*(workDir, lockFileName: string): string =
  ## [AMEND RUNTIME §5.3; C3-C7] Full path of a host-group restart lock file.
  workDir / "hosts" / lockFileName

proc lockExistsAndFree*(path: string): bool

proc heldGroupLocks*(workDir: string): seq[string] =
  ## [IMPL-DECISION G1465] The basenames of the group restart locks in `<work_dir>/hosts`
  ## that somebody holds now, whoever's store names them.
  try:
    for kind, name in walkDir(workDir / "hosts", relative = true):
      if name.startsWith("grp-") and name.endsWith(".lock") and
          not lockExistsAndFree(groupLockPath(workDir, name)):
        result.add(name)
  except OSError:
    discard # no `hosts`, so no host

proc takeHostLockAt*(workDir, path: string): (LockOutcome, HostLock) =
  ## Opens (making `<work_dir>/hosts` if needed) and locks `path` without waiting.
  when defined(posix):
    let dir = workDir / "hosts"
    try:
      createDir(dir)
      setFilePermissions(dir, {fpUserRead, fpUserWrite, fpUserExec})
    except OSError, IOError:
      return (loFailed, InvalidHostLock)
    let fd = posix.open(cstring(path), O_RDWR or O_CREAT or O_CLOEXEC, 0o600)
    if fd < 0:
      return (loFailed, InvalidHostLock)
    if flock(fd, LockEx or LockNb) != 0:
      let e = errno
      discard posix.close(fd)
      let o = if e == EWOULDBLOCK or e == EAGAIN: loHeld else: loFailed
      return (o, InvalidHostLock)
    (loTaken, fd)
  elif defined(windows):
    if ensurePrivateDir(workDir / "hosts").isErr:
      return (loFailed, InvalidHostLock)
    var h: uint
    let r = winLockExclusiveOpen(cstring(path), 0'i32, addr h)
    if r == 0:
      return (loTaken, uint64(h))
    if wouldBlock(r):
      return (loHeld, InvalidHostLock)
    (loFailed, InvalidHostLock)
  else:
    (loTaken, InvalidHostLock)

proc takeGroupLock*(workDir, lockFileName: string): (LockOutcome, HostLock) =
  ## [AMEND RUNTIME §5.3; C3-C7] Takes an exclusive lock for a host-group
  ## Module Host before spawn; handed to the group host as fd 5.
  takeHostLockAt(workDir, groupLockPath(workDir, lockFileName))

proc takeHostLock*(workDir, instance: string): (LockOutcome, HostLock) =
  ## [G275] Opens (making it if needed) and locks `instance`'s restart lock,
  ## without waiting. `loTaken` gives the descriptor/handle (non-inheritable
  ## until spawn), which the caller owns; closing it releases the lock.
  takeHostLockAt(workDir, lockPath(workDir, instance))

proc closeLock*(h: HostLock) =
  when defined(posix):
    if h >= 0:
      discard posix.close(h)
  elif defined(windows):
    if h != 0'u64:
      discard winCloseHandle(uint(h))

proc makeLockFile(workDir, path: string): bool =
  ## [IMPL-DECISION G1427] Makes the lock file `path`, held by nobody, when it is not
  ## there; false: it cannot be made. Nothing is flushed. On POSIX no lock is taken: a
  ## process that another thread forks meanwhile would hold it until its exec.
  let dir = workDir / "hosts"
  when defined(lcnTestHooks):
    let fresh = not dirExists(dir)
  when defined(posix):
    try:
      createDir(dir)
      setFilePermissions(dir, {fpUserRead, fpUserWrite, fpUserExec})
    except OSError, IOError:
      return false
    let fd = posix.open(cstring(path), O_RDWR or O_CREAT or O_CLOEXEC, 0o600)
    if fd < 0:
      return false
    discard posix.close(fd)
  elif defined(windows):
    if fileExists(path):
      return true
    let (taken, h) = takeHostLockAt(workDir, path)
    closeLock(h)
    if taken == loFailed:
      return false
  when defined(lcnTestHooks):
    when defined(posix) or defined(windows):
      if fresh:
        noteDisk(doMakeDir, dir)
      noteDisk(doMake, path)
  true

proc directoriesOf(workDir: string): seq[string] =
  ## [IMPL-DECISION G1435] What holds the name of a restart lock. Always both, since a
  ## process that was killed may have made them and not come to its flush.
  @[workDir / "hosts", workDir]

proc makeLockAt(workDir, path: string): bool =
  ## `makeLockFile`, with its directory entry on the disk when this returns.
  if not makeLockFile(workDir, path):
    return false
  for dir in directoriesOf(workDir):
    if syncDir(dir).isErr:
      return false
  true

proc makeHostLock*(workDir, instance: string): bool =
  ## [IMPL-DECISION G1427] Makes `instance`'s restart lock file, held by nobody, when
  ## it is not there; false: it cannot be made.
  makeLockAt(workDir, lockPath(workDir, instance))

proc makeHostLockFile*(workDir, instance: string): Opt[seq[string]] =
  ## [IMPL-DECISION G1435] The same without the flush: the caller flushes the directories
  ## that it gets before anything names the instance.
  if not makeLockFile(workDir, lockPath(workDir, instance)):
    return Opt.none(seq[string])
  Opt.some(directoriesOf(workDir))

proc makeGroupLock*(workDir, lockFileName: string): bool =
  ## [IMPL-DECISION G1427] The same for a host group's lock file.
  makeLockAt(workDir, groupLockPath(workDir, lockFileName))

proc lockFree*(workDir, instance: string): bool =
  ## [G275] No process holds `instance`'s restart lock: there is no lock
  ## file, or the lock can be taken (it is given back at once).
  when defined(posix):
    let path = lockPath(workDir, instance)
    if not fileExists(path):
      return true
    let fd = posix.open(cstring(path), O_RDWR or O_CLOEXEC)
    if fd < 0:
      return true # [IMPL] gone in between
    let taken = flock(fd, LockEx or LockNb) == 0
    discard posix.close(fd)
    taken
  elif defined(windows):
    winLockProbe(cstring(lockPath(workDir, instance))) == 1
  else:
    true

proc lockExistsAndFree*(path: string): bool =
  ## [AMEND RUNTIME §5.3; C3-C7] Fail-closed restart-lock probe for persisted
  ## `group_locks`: returns true ONLY when `path` exists on disk AND an
  ## immediate non-blocking exclusive `flock` succeeds. A missing lock file
  ## returns false so deleting `<work_dir>/hosts/` across an unclean restart
  ## never falsely confirms that an orphaned group Module Host has ended.
  when defined(posix):
    if not fileExists(path):
      return false
    let fd = posix.open(cstring(path), O_RDWR or O_CLOEXEC)
    if fd < 0:
      return false
    let taken = flock(fd, LockEx or LockNb) == 0
    discard posix.close(fd)
    taken
  elif defined(windows):
    fileExists(path) and winLockProbe(cstring(path)) == 1
  else:
    false
