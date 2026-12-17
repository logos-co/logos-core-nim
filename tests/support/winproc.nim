## Windows only: what another process of this user is doing, for the suites that
## look at the real Module Host and logos_remote processes.

when defined(windows):
  import std/times
  import ../../src/logos_core/transport/io/winhandoff

  proc spawnWith*(
      exe, cmdline: string, handles: openArray[uint64], job = WinJob()
  ): Result[WinSpawnedProcess, string] =
    ## A child started as the Runtime starts its own: it inherits `handles` alone.
    spawnProcessEx(exe, cmdline, [], inheritEnv = true, handles, job = job)

  type
    FileTime = object
      low, high: uint32

    LuidAndAttributes {.packed.} = object
      low: uint32
      high: int32
      attributes: uint32

  proc openProcess(
    access: uint32, inherit: cint, pid: uint32
  ): uint {.importc: "OpenProcess", stdcall, dynlib: "kernel32".}

  proc getProcessTimes(
    h: uint, created, exited, kernel, user: ptr FileTime
  ): cint {.importc: "GetProcessTimes", stdcall, dynlib: "kernel32".}

  proc closeHandle(
    h: uint
  ): cint {.importc: "CloseHandle", stdcall, dynlib: "kernel32".}

  proc openProcessToken(
    p: uint, access: uint32, tok: ptr uint
  ): cint {.importc: "OpenProcessToken", stdcall, dynlib: "advapi32".}

  proc getTokenInformation(
    tok: uint, class: uint32, info: pointer, size: uint32, need: ptr uint32
  ): cint {.importc: "GetTokenInformation", stdcall, dynlib: "advapi32".}

  proc lookupPrivilegeValue(
    system, name: cstring, luid: ptr array[2, uint32]
  ): cint {.importc: "LookupPrivilegeValueA", stdcall, dynlib: "advapi32".}

  proc opened(pid: int): uint =
    result = openProcess(0x1000'u32, 0, uint32(pid)) # ..._QUERY_LIMITED_INFORMATION
    doAssert result != 0, "process " & $pid & " cannot be opened"

  proc cpuMs*(pid: int): int =
    ## The CPU time `pid` has used, in milliseconds. (Nim's `cpuTime` is this
    ## process's own, and wall time on Windows.)
    let h = opened(pid)
    defer:
      discard closeHandle(h)
    var c, e, k, u: FileTime
    doAssert getProcessTimes(h, addr c, addr e, addr k, addr u) != 0
    let ticks =
      (uint64(k.high) shl 32 or uint64(k.low)) + (
        uint64(u.high) shl 32 or uint64(u.low)
      )
    int(ticks div 10_000)

  proc privilegeEnabled*(pid: int, name: string): bool =
    ## Whether `pid`'s token holds the privilege `name` enabled.
    var luid: array[2, uint32]
    doAssert lookupPrivilegeValue(nil, cstring(name), addr luid) != 0, name
    let h = opened(pid)
    defer:
      discard closeHandle(h)
    var tok: uint
    doAssert openProcessToken(h, 0x8'u32, addr tok) != 0 # TOKEN_QUERY
    defer:
      discard closeHandle(tok)
    var buf: array[4096, byte]
    var need: uint32
    doAssert getTokenInformation(tok, 3, addr buf[0], uint32(buf.len), addr need) != 0
    let
      n = int(cast[ptr uint32](addr buf[0])[])
      all = cast[ptr UncheckedArray[LuidAndAttributes]](addr buf[4])
    for i in 0 ..< n:
      if all[i].low == luid[0] and uint32(all[i].high) == luid[1]:
        return (all[i].attributes and 0x2'u32) != 0 # SE_PRIVILEGE_ENABLED

  type ProcessEntry = object ## PROCESSENTRY32
    size, usage, pid: uint32
    heap: uint
    module, threads, parent: uint32
    priority: int32
    flags: uint32
    exe: array[260, char]

  proc snapshot(
    flags, pid: uint32
  ): uint {.importc: "CreateToolhelp32Snapshot", stdcall, dynlib: "kernel32".}

  proc process32First(
    h: uint, e: ptr ProcessEntry
  ): cint {.importc: "Process32First", stdcall, dynlib: "kernel32".}

  proc process32Next(
    h: uint, e: ptr ProcessEntry
  ): cint {.importc: "Process32Next", stdcall, dynlib: "kernel32".}

  proc entryOf(pid: int): ProcessEntry =
    ## `pid`'s entry in a process snapshot; `pid` 0 when it has none.
    let h = snapshot(0x2'u32, 0) # TH32CS_SNAPPROCESS
    defer:
      discard closeHandle(h)
    var e = ProcessEntry(size: uint32(sizeof(ProcessEntry)))
    var more = process32First(h, addr e) != 0
    while more:
      if int(e.pid) == pid:
        return e
      more = process32Next(h, addr e) != 0

  proc queryInformationJobObject(
    job: uint, class: uint32, info: pointer, size: uint32, ret: ptr uint32
  ): cint {.importc: "QueryInformationJobObject", stdcall, dynlib: "kernel32".}

  proc isProcessInJob(
    p, job: uint, res: ptr cint
  ): cint {.importc: "IsProcessInJob", stdcall, dynlib: "kernel32".}

  type
    JobAccounting = object ## JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
      user, kernel, periodUser, periodKernel: int64
      pageFaults, total, active, terminated: uint32

    JobProcessIds = object ## JOBOBJECT_BASIC_PROCESS_ID_LIST, room for 1024
      assigned, listed: uint32
      ids: array[1024, uint]

  proc jobTotalProcesses*(job: WinJob): int =
    ## How many processes `job` has held, those of the jobs nested in it and
    ## those that ended included.
    var info: JobAccounting
    doAssert queryInformationJobObject(
      uint(job.handle), 1, addr info, uint32(sizeof(info)), nil
    ) != 0 # JobObjectBasicAccountingInformation
    int(info.total)

  proc jobProcessIds*(job: WinJob): seq[int] =
    ## The processes in `job` and in the jobs nested in it, the first 1024.
    var list: JobProcessIds
    # ERROR_MORE_DATA past 1024 still fills the list.
    discard queryInformationJobObject(
      uint(job.handle), 3, addr list, uint32(sizeof(list)), nil
    ) # JobObjectBasicProcessIdList
    for i in 0 ..< min(int(list.listed), list.ids.len):
      result.add(int(list.ids[i]))

  proc createdAt*(process: uint64): int64 =
    ## When the process behind the handle `process` was created, in 100 ns
    ## since 1601 (UTC); 0 when that cannot be read.
    var c, e, k, u: FileTime
    if getProcessTimes(uint(process), addr c, addr e, addr k, addr u) == 0:
      return 0
    int64(uint64(c.high) shl 32 or uint64(c.low))

  proc fileTimeText*(t: int64): string =
    ## A time `createdAt` gave, as UTC to the microsecond.
    if t == 0:
      return "unknown"
    let unix = t - 116_444_736_000_000_000 # 1601 to 1970, in 100 ns
    initTime(unix div 10_000_000, int(unix mod 10_000_000) * 100).utc.format(
      "yyyy-MM-dd'T'HH:mm:ss'.'ffffff'Z'"
    )

  proc describeInJob*(pid: int, job: WinJob, since: int64, sinceWhat: string): string =
    ## For a failure's evidence: `pid`'s image name, parent PID and creation
    ## time, that time also from `since` (a `createdAt` time, of `sinceWhat`),
    ## and whether it is still in `job`. The handle held meanwhile keeps `pid`
    ## from being reused.
    let h = openProcess(0x1000'u32, 0, uint32(pid)) # ..._QUERY_LIMITED_INFORMATION
    if h == 0:
      return "process " & $pid & ": gone"
    defer:
      discard closeHandle(h)
    var inJob: cint
    let member = isProcessInJob(h, uint(job.handle), addr inJob) != 0 and inJob != 0
    let created = createdAt(uint64(h))
    var e = entryOf(pid)
    let image =
      if e.pid == 0:
        "?"
      else:
        $cast[cstring](addr e.exe[0])
    let parent =
      if e.pid == 0:
        "?"
      else:
        $e.parent
    result =
      "process " & $pid & " " & image & ", parent " & parent & ", created " &
      fileTimeText(created)
    if created != 0 and since != 0:
      let ms = (created - since) div 10_000
      result.add(
        " (" & (if ms >= 0: "+" else: "") & $ms & " ms from " & sinceWhat &
          "'s creation)"
      )
    if not member:
      result.add(", no longer in the job")

  proc getConsoleProcessList(
    pids: ptr uint32, n: uint32
  ): uint32 {.importc: "GetConsoleProcessList", stdcall, dynlib: "kernel32".}

  proc onThisConsole*(pid: int): bool =
    ## Whether `pid` is on this process's console, where Ctrl+C would reach it.
    var pids: array[256, uint32]
    let n = int(getConsoleProcessList(addr pids[0], uint32(pids.len)))
    uint32(pid) in pids[0 ..< min(n, pids.len)]

  proc writesToConsole*(): bool =
    ## Whether the Runtime in this process keeps its children on its console.
    childConsoleFlags() == 0x200'u32 # CREATE_NEW_PROCESS_GROUP
