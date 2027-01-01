## Durable files: the byte level under the Runtime's state store
## (`runtime/store.nim`) and the Capability Authority's own state directory
## (step 8a). [IMPL] (DECISIONS I82)
##
## - **Atomic replace.** A file is written to `<name>.tmp`, flushed to the
##   medium (`fsync`, or `fcntl(F_FULLFSYNC)` on Darwin, whose `fsync` stops at
##   the drive's cache), renamed over `<name>`, and the directory is flushed
##   too, so after a crash the name holds either the old bytes or the new ones.
##   On Windows: `FlushFileBuffers`, then `MoveFileExW` with
##   `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`, retried for about two
##   seconds while another handle holds the file open.
## - **Bounded read.** A file larger than the caller's bound is refused before
##   it is read. Its integrity is the caller's check: the store decodes one
##   deterministic-CBOR value and checks it against its schema.
## - **The lock.** `flock(LOCK_EX | LOCK_NB)` on `<dir>/lock`, opened
##   `O_CLOEXEC` and held until released. Such a lock belongs to the open file
##   description, so a second holder in the same process is refused too. On
##   Windows: `LockFileEx` with `LOCKFILE_EXCLUSIVE_LOCK |
##   LOCKFILE_FAIL_IMMEDIATELY`.
## - **Append-only files** (logosd's call-evidence store, G301). Created
##   exclusively, 0600, with the directory flushed; each append is written whole
##   and flushed to the medium before it returns.
## - **Modes.** A directory is created 0700; one that group or other may access
##   is refused. Files are created 0600. Windows [G742]: a directory is created
##   with a protected DACL for its user alone; one whose DACL gives anyone but
##   the user, SYSTEM, Administrators and TrustedInstaller a right is refused.
##   Files inherit the directory's DACL. A file outside such a directory that
##   holds a key is made and checked by itself [G752]: `createPrivateFile`,
##   `checkPrivateFile`.
##
## Everything is a plain system call checked by its return value, so every
## proc here is `raises: []`.

{.push raises: [].}

import std/[os, strutils]
when defined(lcnTestHooks):
  import std/[atomics, locks]
import results

when defined(posix):
  import std/posix
elif defined(windows):
  import std/winlean
  import ./transport/io/sock except OsError

export results

const
  LockName* = "lock"
  TmpSuffix* = ".tmp"

type AppendFile* = object ## A file written only at its end, flushed at each append.
  when defined(windows):
    handle: Handle
  else:
    fd: cint
  isOpen: bool

type DurableLock* = object ## An exclusive lock on a directory, held until `release`.
  when defined(windows):
    handle: Handle
  else:
    fd: cint
  held: bool

when defined(lcnTestHooks):
  type
    DiskOpKind* = enum
      doMake ## a file `path` is there, empty
      doMakeDir ## a directory `path` is there, empty
      doWrite ## the file `path` holds `data`
      doToDrive ## the bytes of `path` are with the drive, not yet on the medium
      doDrive ## what was brought to the drive of `path` is on the medium
      doFlush ## the bytes of `path` are on the medium
      doRename ## `path` is `to` now
      doRemove ## `path` is gone
      doFlushDir ## the names in the directory `path` are on the medium

    DiskOp* = object
      ## [IMPL-DECISION G1435] What a power cut may take away, and when not.
      kind*: DiskOpKind
      path*, to*: string
      data*: seq[byte]

  var
    flushDelayMs: Atomic[int]
    refusedWrites: Atomic[bool]
    refusedAfter: Atomic[int] ## of `writesBegun`
    writesBegun: Atomic[int]
    flushesBegun: Atomic[int]
    refusedFlushes: Atomic[bool]
    flushesLeft: Atomic[int] ## before one is refused
    noting: Atomic[bool]
    noted: seq[DiskOp]
    notedLock: Lock
  notedLock.initLock()

  proc setFlushDelayForTests*(ms: int) =
    ## A slow medium: each flush to it takes `ms` longer. 0 turns it off.
    flushDelayMs.store(ms)

  proc refuseWritesForTests*(on: bool, after = 0) =
    ## While `on`, the write of a file fails and leaves the file as it is, once `after`
    ## more writes have begun.
    refusedAfter.store(writesBegun.load + after)
    refusedWrites.store(on)

  proc refuseFlushesForTests*(on: bool, after = 0) =
    ## While `on`, every flush fails, once `after` more have begun.
    flushesLeft.store(after)
    refusedFlushes.store(on)

  proc writesForTests*(): int =
    ## The files whose replacement has begun so far in this process.
    writesBegun.load

  proc flushesForTests*(): int =
    ## The flushes to the medium begun so far in this process, of files and directories.
    flushesBegun.load

  proc noteDiskForTests*(on: bool) =
    ## From now on, or no longer, each file operation is noted.
    {.cast(gcsafe).}:
      withLock notedLock:
        noted.setLen(0)
    noting.store(on)

  proc notedDiskForTests*(): seq[DiskOp] =
    {.cast(gcsafe).}:
      withLock notedLock:
        for op in noted:
          result.add(op)

  proc noteDisk*(
      kind: DiskOpKind, path: string, to = "", data: openArray[byte] = []
  ) {.gcsafe.} =
    ## [G1435] Also from `hostlock` and `statexfer`, for what they do themselves.
    if noting.load:
      {.cast(gcsafe).}:
        withLock notedLock:
          noted.add(DiskOp(kind: kind, path: path, to: to, data: @data))

  proc refusesFlush(): bool =
    ## Each flush begins here: counted, delayed, and refused when a test wants that.
    flushesBegun += 1
    let ms = flushDelayMs.load
    if ms > 0:
      sleep(ms)
    refusedFlushes.load and flushesLeft.fetchSub(1) <= 0

  proc refusesWrite(): bool =
    writesBegun += 1
    refusedWrites.load and writesBegun.load > refusedAfter.load

when defined(posix):
  var
    LOCK_EX {.importc: "LOCK_EX", header: "<sys/file.h>".}: cint
    LOCK_NB {.importc: "LOCK_NB", header: "<sys/file.h>".}: cint
    LOCK_UN {.importc: "LOCK_UN", header: "<sys/file.h>".}: cint
  proc flock(fd: cint, op: cint): cint {.importc, header: "<sys/file.h>".}
  proc c_rename(a, b: cstring): cint {.importc: "rename", header: "<stdio.h>".}
  when defined(macosx):
    var F_FULLFSYNC {.importc: "F_FULLFSYNC", header: "<fcntl.h>".}: cint
    type FileSystemInfo {.importc: "struct statfs", header: "<sys/mount.h>", pure.} = object
      f_fstypename: array[16, char]

    proc fstatfs(
      fd: cint, info: var FileSystemInfo
    ): cint {.importc, header: "<sys/mount.h>".}

  func describe(what, path: string, e: cint): string =
    what & " " & path & ": " & $strerror(e)

  proc flushFd(fd: cint): cint =
    ## To the medium, not only to the drive.
    when defined(lcnTestHooks):
      if refusesFlush():
        errno = EIO
        return -1
    when defined(macosx):
      if fcntl(fd, F_FULLFSYNC) == 0:
        return 0
      # Some file systems refuse F_FULLFSYNC; fsync is then the best there is.
    fsync(fd)

  proc flushDir(dir: string): Result[void, string] =
    let fd = posix.open(cstring(dir), O_RDONLY or O_CLOEXEC)
    if fd < 0:
      return err(describe("cannot open directory", dir, errno))
    let rc = flushFd(fd)
    let e = errno
    discard posix.close(fd)
    if rc != 0:
      return err(describe("cannot flush directory", dir, e))
    when defined(lcnTestHooks):
      noteDisk(doFlushDir, dir)
    ok()

elif defined(windows):
  const
    LOCKFILE_FAIL_IMMEDIATELY = 0x1'i32
    LOCKFILE_EXCLUSIVE_LOCK = 0x2'i32
    ErrorAccessDenied = 5'i32
    ErrorSharingViolation = 32'i32
    ReplaceRetryMs = 2_000
      ## [IMPL] How long a replace waits for whoever has the file open: Windows
      ## refuses to replace a file open without `FILE_SHARE_DELETE`, as a reader,
      ## an indexer or a virus scanner may briefly have it.

  proc lockFileEx(
    hFile: Handle, dwFlags, dwReserved, nLow, nHigh: DWORD, lpOverlapped: pointer
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "LockFileEx".}

  func describe(what, path: string, e: int32): string =
    what & " " & path & ": Windows error " & $e

# Directories ----------------------------------------------------------------------

when defined(posix):
  proc syncFd*(fd: cint): Result[void, string] =
    ## Flushes the open file or directory `fd` to the medium (Tier 4b step
    ## 4b-7's `copy`).
    if flushFd(fd) != 0:
      return err($strerror(errno))
    ok()

proc syncDir*(dir: string): Result[void, string] =
  ## Flushes `dir` itself, so a rename or removal in it survives a crash
  ## (Tier 4b step 4b-7's state transfer). Windows: nothing to flush; a rename
  ## there is made durable by `MOVEFILE_WRITE_THROUGH`.
  when defined(posix):
    flushDir(dir)
  else:
    ok()

proc ensurePrivateDir*(path: string): Result[void, string] =
  ## [IMPL] Creates `path` with mode 0700 (Windows: protected self-only DACL)
  ## when it is missing (its parents get the usual mode). An existing directory
  ## that group or other may access is refused.
  try:
    if not dirExists(path):
      createDir(path.parentDir)
      when defined(posix):
        if mkdir(cstring(path), 0o700) != 0 and errno != EEXIST:
          return err(describe("cannot create", path, errno))
      elif defined(windows):
        var errBuf: array[256, char]
        let r = winMkdirProtected(cstring(path), addr errBuf[0], cint(errBuf.len))
        if r < 0 and cint(-r) != EEXIST:
          return err("cannot create " & path & ": " & $cast[cstring](addr errBuf[0]))
      else:
        createDir(path)
  except CatchableError as e:
    return err(e.msg)
  when defined(posix):
    var s: Stat
    if stat(cstring(path), s) != 0:
      return err(describe("cannot inspect", path, errno))
    if not S_ISDIR(s.st_mode):
      return err(path & " is not a directory")
    if (s.st_mode.cint and 0o077) != 0:
      return err(path & " is accessible to group or other")
    if s.st_uid != getuid():
      return err(path & " is owned by another user")
  elif defined(windows):
    # [G742] The directory itself; a directory others may read is refused, as
    # POSIX refuses 0750. Then, for one this process did not make with its own
    # protected DACL, who may write it or replace it through its ancestors.
    var errBuf: array[512, char]
    if winCheckPrivateDir(cstring(path), addr errBuf[0], cint(errBuf.len)) < 0:
      return err(path & " " & $cast[cstring](addr errBuf[0]))
    var info: WinFileInfo
    let r = winFileInfo(cstring(path), addr info)
    if r < 0:
      return err("cannot inspect " & path & ": " & errText(r))
    if info.is_owner_self == 0 or info.dacl_protected_self_only == 0:
      if winCheckAncestors(cstring(path), 1'i32, addr errBuf[0], cint(errBuf.len)) < 0:
        return err(
          path & " is accessible to group or other: " & $cast[cstring](addr errBuf[0])
        )
  ok()

proc createPrivateFile*(path: string, data: openArray[byte]): Result[void, string] =
  ## [G752] A new file of `data` for this user alone, wherever it is made: 0600,
  ## or on Windows the user as owner and a protected DACL for that user, set by
  ## the call that creates it. A name that is there, a link's included, is
  ## refused. Flushed; removed if it cannot be written whole.
  let p: pointer =
    if data.len > 0:
      unsafeAddr data[0]
    else:
      nil
  when defined(posix):
    let fd =
      posix.open(cstring(path), O_WRONLY or O_CREAT or O_EXCL or O_CLOEXEC, 0o600)
    if fd < 0:
      return err(describe("cannot create", path, errno))
    let n = posix.write(fd, p, data.len)
    let synced = fsync(fd) == 0
    discard posix.close(fd)
    if n != data.len or not synced:
      discard posix.unlink(cstring(path))
      return err(path & " cannot be written")
  elif defined(windows):
    var errBuf: array[256, char]
    let r = winCreatePrivateFile(
      cstring(path), p, cint(data.len), addr errBuf[0], cint(errBuf.len)
    )
    if r == -EEXIST:
      return err(path & " exists")
    if r < 0:
      return err("cannot create " & path & ": " & $cast[cstring](addr errBuf[0]))
  ok()

when defined(windows):
  proc checkPrivateFile*(path: string): Result[void, string] =
    ## [G752] As `ensurePrivateDir` checks a directory [G742]: a regular file, no
    ## link, owned by this user, SYSTEM, Administrators or TrustedInstaller, whose
    ## DACL gives nobody else a right. Unless it or its directory is this user's
    ## with a protected DACL for that user alone, nobody else may replace it
    ## through a directory above it. The error says what is wrong, without the
    ## file's name.
    var errBuf: array[512, char]
    let r = winCheckPrivateFile(cstring(path), addr errBuf[0], cint(errBuf.len))
    if r == -ENOENT:
      return err("cannot be read")
    if r < 0:
      return err($cast[cstring](addr errBuf[0]))
    let dir = path.parentDir
    for p in [path, dir]:
      var info: WinFileInfo
      if winFileInfo(cstring(p), addr info) == 0 and info.is_owner_self == 1 and
          info.dacl_protected_self_only == 1:
        return ok()
    if winCheckAncestors(cstring(dir), 0'i32, addr errBuf[0], cint(errBuf.len)) < 0:
      return err("is accessible to group or other: " & $cast[cstring](addr errBuf[0]))
    ok()

proc fileNames*(dir: string): seq[string] =
  ## The regular files directly in `dir`, by name.
  try:
    for kind, path in walkDir(dir, relative = true):
      if kind == pcFile:
        result.add(path)
  except CatchableError:
    discard

proc holdsOnly*(dir: string, names: openArray[string]): bool =
  ## [G1002] True when every entry directly in `dir`, of any kind, is one of
  ## `names`; false when it holds anything else or cannot be listed.
  try:
    for _, path in walkDir(dir, relative = true):
      if path notin names:
        return false
    true
  except CatchableError:
    false

# Reading --------------------------------------------------------------------------

proc readBounded*(path: string, maxBytes: int): Result[Opt[seq[byte]], string] =
  ## The file's bytes; none when it does not exist; an error when it is larger
  ## than `maxBytes` or cannot be read.
  try:
    if not fileExists(path):
      return ok(Opt.none(seq[byte]))
    let size = getFileSize(path)
    if size > maxBytes:
      return err(path & " is larger than " & $maxBytes & " bytes")
    let text = readFile(path)
    if text.len > maxBytes:
      return err(path & " is larger than " & $maxBytes & " bytes")
    var data = newSeq[byte](text.len)
    for i, c in text:
      data[i] = byte(c)
    ok(Opt.some(data))
  except CatchableError as e:
    err("cannot read " & path & ": " & e.msg)

proc removeIfPresent*(path: string): Result[void, string] =
  try:
    if fileExists(path):
      removeFile(path)
      when defined(lcnTestHooks):
        noteDisk(doRemove, path)
    ok()
  except CatchableError as e:
    err("cannot remove " & path & ": " & e.msg)

# Writing --------------------------------------------------------------------------

when defined(posix):
  proc writeOpen(tmp: string, data: openArray[byte]): Result[cint, string] =
    ## The temporary file `tmp` with `data`, not flushed and still open. On an error it is
    ## gone.
    let fd =
      posix.open(cstring(tmp), O_WRONLY or O_CREAT or O_TRUNC or O_CLOEXEC, 0o600)
    if fd < 0:
      return err(describe("cannot create", tmp, errno))
    when defined(lcnTestHooks):
      noteDisk(doMake, tmp)
    var off = 0
    while off < data.len:
      let n = posix.write(fd, unsafeAddr data[off], data.len - off)
      if n < 0:
        if errno == EINTR:
          continue
        let e = errno
        discard posix.close(fd)
        discard posix.unlink(cstring(tmp))
        return err(describe("cannot write", tmp, e))
      off += n
    when defined(lcnTestHooks):
      noteDisk(doWrite, tmp, data = data)
    ok(fd)

  proc closeFlushed(fd: cint, tmp: string): Result[void, string] =
    ## Its bytes go to the medium, and it is closed. On an error `tmp` is gone.
    if flushFd(fd) != 0:
      let e = errno
      discard posix.close(fd)
      discard posix.unlink(cstring(tmp))
      return err(describe("cannot flush", tmp, e))
    if posix.close(fd) != 0:
      let e = errno
      discard posix.unlink(cstring(tmp))
      return err(describe("cannot close", tmp, e))
    when defined(lcnTestHooks):
      noteDisk(doFlush, tmp)
    ok()

  proc takePlace(tmp, path: string): Result[void, string] =
    ## `tmp` becomes `path`. On an error it is gone.
    if c_rename(cstring(tmp), cstring(path)) != 0:
      let e = errno
      discard posix.unlink(cstring(tmp))
      return err(describe("cannot rename", tmp, e))
    when defined(lcnTestHooks):
      noteDisk(doRename, tmp, path)
    ok()

elif defined(windows):
  proc writeFlushed(tmp: string, data: openArray[byte]): Result[void, string] =
    ## The temporary file `tmp` with `data`, on the medium. On an error it is gone.
    let wtmp = newWideCString(tmp)
    let h =
      createFileW(wtmp, GENERIC_WRITE, 0, nil, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0)
    if h == INVALID_HANDLE_VALUE:
      return err(describe("cannot create", tmp, int32(getLastError())))
    when defined(lcnTestHooks):
      noteDisk(doMake, tmp)
    var off = 0
    while off < data.len:
      var written: int32
      let chunk = int32(min(data.len - off, 1 shl 30))
      if writeFile(h, unsafeAddr data[off], chunk, addr written, nil) == 0:
        let e = int32(getLastError())
        discard closeHandle(h)
        discard deleteFileW(wtmp)
        return err(describe("cannot write", tmp, e))
      off += int(written)
    when defined(lcnTestHooks):
      noteDisk(doWrite, tmp, data = data)
    var flushed = flushFileBuffers(h) != 0
    var e = int32(getLastError())
    when defined(lcnTestHooks):
      if refusesFlush():
        (flushed, e) = (false, ErrorAccessDenied)
    discard closeHandle(h)
    if not flushed:
      discard deleteFileW(wtmp)
      return err(describe("cannot flush", tmp, e))
    when defined(lcnTestHooks):
      noteDisk(doFlush, tmp)
    ok()

  proc takePlace(tmp, path: string): Result[void, string] =
    ## `tmp` becomes `path`, on the medium. On an error it is gone.
    let wtmp = newWideCString(tmp)
    let wpath = newWideCString(path)
    when defined(lcnTestHooks):
      if refusesFlush():
        discard deleteFileW(wtmp)
        return err(describe("cannot replace", path, ErrorAccessDenied))
    var waited = 0
    var pause = 1
    while moveFileExW(wtmp, wpath, MOVEFILE_REPLACE_EXISTING or MOVEFILE_WRITE_THROUGH) ==
        0:
      let e = int32(getLastError())
      if e notin [ErrorAccessDenied, ErrorSharingViolation] or waited >= ReplaceRetryMs:
        discard deleteFileW(wtmp)
        return err(describe("cannot replace", path, e))
      sleep(pause)
      waited += pause
      pause = min(pause * 2, 50)
    when defined(lcnTestHooks):
      noteDisk(doRename, tmp, path)
      noteDisk(doFlushDir, path.parentDir)
    ok()

proc writeAtomic*(dir, name: string, data: openArray[byte]): Result[void, string] =
  ## Replaces `dir/name` with `data`, durably: after a crash the name holds
  ## the old bytes or the new ones, never a mix.
  let path = dir / name
  let tmp = path & TmpSuffix
  when defined(lcnTestHooks):
    if refusesWrite():
      return err("a test refuses the write of " & path)
  when defined(posix):
    let fd = ?writeOpen(tmp, data)
    ?closeFlushed(fd, tmp)
    ?takePlace(tmp, path)
    flushDir(dir)
  elif defined(windows):
    ?writeFlushed(tmp, data)
    takePlace(tmp, path)

# A group of files -----------------------------------------------------------------

type NamedBytes* = tuple[name: string, data: seq[byte]]

when defined(macosx):
  proc sharesFlush(fd: cint): Opt[Dev] =
    ## [IMPL-DECISION G1435] The device of `fd` when one `F_FULLFSYNC` may serve it and
    ## other files there. fcntl(2): "data that had been fsync'd on the same device before
    ## is guaranteed to be persisted when this call returns". On APFS only.
    var info: FileSystemInfo
    var s: Stat
    if fstatfs(fd, info) == 0 and $cast[cstring](addr info.f_fstypename[0]) == "apfs" and
        fstat(fd, s) == 0:
      return Opt.some(s.st_dev)
    Opt.none(Dev)

  proc flushDrive(fd: cint): cint =
    ## Empties the drive's cache. Each file that counts on it had its `fsync`, which is
    ## the best there is where the call is refused (`flushFd`).
    when defined(lcnTestHooks):
      if refusesFlush():
        errno = EIO
        return -1
    if fcntl(fd, F_FULLFSYNC) == 0 or errno in [ENOTSUP, EINVAL, ENOTTY]: 0 else: -1

proc makeTmp*(dir, name: string): Result[void, string] =
  ## [IMPL-DECISION G1435] The temporary file of `dir/name`, empty: `writeTogether` fills
  ## it. So whoever watches the directory sees that something goes on.
  let tmp = dir / name & TmpSuffix
  when defined(posix):
    let fd = ?writeOpen(tmp, [])
    discard posix.close(fd)
    ok()
  elif defined(windows):
    let h = createFileW(
      newWideCString(tmp),
      GENERIC_WRITE,
      0,
      nil,
      CREATE_ALWAYS,
      FILE_ATTRIBUTE_NORMAL,
      0,
    )
    if h == INVALID_HANDLE_VALUE:
      return err(describe("cannot create", tmp, int32(getLastError())))
    discard closeHandle(h)
    when defined(lcnTestHooks):
      noteDisk(doMake, tmp)
    ok()

proc writeTogether*(
    dir: string, files: openArray[NamedBytes], others: openArray[string] = []
): Result[void, string] =
  ## [IMPL-DECISION G1435] `writeAtomic` for several files of `dir`, in an order that lets
  ## them share flushes: the bytes of all, then the names of all, then `dir` and the
  ## directories `others`. Each file is written anew and flushed with the handle that
  ## wrote it, so after a failed flush nothing is flushed a second time. An error leaves no
  ## temporary file; some of the names may be there, and nothing may count on them.
  var left = newSeqOfCap[string](files.len)
  for f in files:
    left.add(dir / f.name & TmpSuffix)

  template refuse(why: string): untyped =
    for tmp in left:
      discard removeIfPresent(tmp)
    return err(why)

  when defined(macosx):
    var
      drive: cint = -1 ## the last file that waits for the one flush of the drive
      device: Dev
    template closeDrive() =
      if drive >= 0:
        discard posix.close(drive)
        drive = -1

  for i, f in files:
    when defined(lcnTestHooks):
      if refusesWrite():
        when defined(macosx):
          closeDrive()
        refuse("a test refuses the write of " & dir / f.name)
    when defined(posix):
      let fd = writeOpen(left[i], f.data).valueOr:
        when defined(macosx):
          closeDrive()
        refuse(error)
      when defined(macosx):
        let on = fd.sharesFlush
        if on.isSome and (drive < 0 or on.get == device):
          closeDrive()
          (drive, device) = (fd, on.get)
          if fsync(fd) != 0:
            let e = errno
            closeDrive()
            refuse(describe("cannot flush", left[i], e))
          when defined(lcnTestHooks):
            noteDisk(doToDrive, left[i])
          continue
      closeFlushed(fd, left[i]).isOkOr:
        when defined(macosx):
          closeDrive()
        refuse(error)
    elif defined(windows):
      writeFlushed(left[i], f.data).isOkOr:
        refuse(error)
  when defined(macosx):
    if drive >= 0:
      let failed = flushDrive(drive) != 0
      let e = errno
      closeDrive()
      if failed:
        refuse(describe("cannot flush the drive of", dir, e))
      when defined(lcnTestHooks):
        noteDisk(doDrive, dir)
  for i, f in files:
    takePlace(left[i], dir / f.name).isOkOr:
      refuse(error)
  when defined(posix):
    if files.len > 0:
      flushDir(dir).isOkOr:
        refuse(error)
    for d in others:
      flushDir(d).isOkOr:
        refuse(error)
  ok()

proc removeDurably*(dir, name: string): Result[void, string] =
  ## Removes `dir/name` and flushes the directory, so the removal survives a
  ## crash.
  ?removeIfPresent(dir / name)
  syncDir(dir)

# Append-only files ------------------------------------------------------------------

proc createAppend*(dir, name: string): Result[AppendFile, string] =
  ## A new file `dir/name`, 0600; an existing one is refused. The directory is
  ## flushed, so the name survives a crash.
  let path = dir / name
  when defined(posix):
    let fd = posix.open(
      cstring(path), O_WRONLY or O_CREAT or O_EXCL or O_APPEND or O_CLOEXEC, 0o600
    )
    if fd < 0:
      return err(describe("cannot create", path, errno))
    flushDir(dir).isOkOr:
      discard posix.close(fd)
      return err(error)
    ok(AppendFile(fd: fd, isOpen: true))
  elif defined(windows):
    let h = createFileW(
      newWideCString(path),
      GENERIC_WRITE,
      FILE_SHARE_READ,
      nil,
      CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL,
      0,
    )
    if h == INVALID_HANDLE_VALUE:
      return err(describe("cannot create", path, int32(getLastError())))
    ok(AppendFile(handle: h, isOpen: true))

proc append*(f: var AppendFile, data: openArray[byte]): Result[void, string] =
  ## Writes `data` at the end, then flushes the file to the medium.
  if not f.isOpen:
    return err("the file is closed")
  when defined(posix):
    var off = 0
    while off < data.len:
      let n = posix.write(f.fd, unsafeAddr data[off], data.len - off)
      if n < 0:
        if errno == EINTR:
          continue
        return err("cannot append: " & $strerror(errno))
      off += n
    if flushFd(f.fd) != 0:
      return err("cannot flush: " & $strerror(errno))
    ok()
  elif defined(windows):
    var off = 0
    while off < data.len:
      var written: int32
      let chunk = int32(min(data.len - off, 1 shl 30))
      if writeFile(f.handle, unsafeAddr data[off], chunk, addr written, nil) == 0:
        return err("cannot append: Windows error " & $getLastError())
      off += int(written)
    if flushFileBuffers(f.handle) == 0:
      return err("cannot flush: Windows error " & $getLastError())
    ok()

proc close*(f: var AppendFile) =
  if not f.isOpen:
    return
  f.isOpen = false
  when defined(posix):
    discard posix.close(f.fd)
  elif defined(windows):
    discard closeHandle(f.handle)

func isOpen*(f: AppendFile): bool =
  f.isOpen

# The lock -------------------------------------------------------------------------

proc acquire*(dir: string): Result[DurableLock, string] =
  ## The exclusive lock on `dir`. An error naming "in use" when another holder,
  ## in this process or another, has it.
  let path = dir / LockName
  when defined(posix):
    let fd = posix.open(cstring(path), O_RDWR or O_CREAT or O_CLOEXEC, 0o600)
    if fd < 0:
      return err(describe("cannot open", path, errno))
    if flock(fd, LOCK_EX or LOCK_NB) != 0:
      let e = errno
      discard posix.close(fd)
      if e == EWOULDBLOCK or e == EAGAIN:
        return err("the state store is in use")
      return err(describe("cannot lock", path, e))
    ok(DurableLock(fd: fd, held: true))
  elif defined(windows):
    let h = createFileW(
      newWideCString(path),
      GENERIC_READ or GENERIC_WRITE,
      FILE_SHARE_READ or FILE_SHARE_WRITE,
      nil,
      OPEN_ALWAYS,
      FILE_ATTRIBUTE_NORMAL,
      0,
    )
    if h == INVALID_HANDLE_VALUE:
      return err(describe("cannot open", path, int32(getLastError())))
    var ov: array[32, byte] # an OVERLAPPED, zeroed: offset 0
    if lockFileEx(
      h, DWORD(LOCKFILE_EXCLUSIVE_LOCK or LOCKFILE_FAIL_IMMEDIATELY), 0, 1, 0, addr ov
    ) == 0:
      discard closeHandle(h)
      return err("the state store is in use")
    ok(DurableLock(handle: h, held: true))

proc release*(l: var DurableLock) =
  ## Gives the lock up; closing the descriptor releases it.
  if not l.held:
    return
  l.held = false
  when defined(posix):
    discard flock(l.fd, LOCK_UN)
    discard posix.close(l.fd)
  elif defined(windows):
    discard closeHandle(l.handle)

func isHeld*(l: DurableLock): bool =
  l.held

func isTmp*(name: string): bool =
  name.endsWith(TmpSuffix)
