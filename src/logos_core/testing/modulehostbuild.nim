## The `logos-module-host` program for the hosted suites (Tier 4b step 4b-3;
## plan §4.1, R20, R21): built once per test process with the suite's memory
## manager, mode and sanitizer, and without test hooks. A case that needs one of
## the host's own test seams runs `moduleHostProgramWithHooks` instead (G1071).
## `LCN_TEST_MODULE_HOST` may name a prebuilt one; it is test support only, the
## Runtime never reads the environment for the host. Otherwise it is core's own
## source, from `coreSrcDir` (DECISIONS G459), so a suite in another repository
## builds the host from the installed core.
##
## [DECISIONS G1125] With `LCN_TEST_HOST_FORM=c` (test support only, as
## `LCN_TEST_MODULE_HOST`) it is the C test host instead
## (`tests/support/cmember_host.c`): a program written against
## `include/lcn/member.h`, with the kit linked in from this tree, whose members
## run with `LCN_MEMBER_RETURN`. Linux and macOS, core's own suites only.
##
## `hostPids` finds the hosts still running by their executable: a host's
## argv is its bare name (plan §2.3), so a match on the command line would
## count every build's hosts, or none.

import std/[os, strutils]
when defined(linux):
  import std/posix
import ./childbuild

var built: string

proc hostFormC*(): bool =
  ## [G1125] The suite runs against the C test host.
  getEnv("LCN_TEST_HOST_FORM") == "c"

proc hostFormDir*(name: string): string =
  ## A suite's scratch directory `name`, its own in the C form, so the two
  ## forms of one suite never share one.
  if hostFormC():
    name & "-c"
  else:
    name

proc moduleHostProgram*(): string =
  ## The host executable: an absolute path, as `runtime.module_host` is.
  if built.len > 0:
    return built
  let given = getEnv("LCN_TEST_MODULE_HOST")
  built =
    if hostFormC():
      buildChild(
        "tests/support/cmember_host.nim",
        "cmember-host",
        "cmember-host",
        defines = @["noSignalHandler"],
        extra = @["--noMain"],
      )
    elif given.len > 0 and fileExists(given):
      absolutePath(given)
    else:
      when defined(lcnStepTrace):
        # [IMPL] A diagnosis build's step trace (`host/steptrace`), never a test hook.
        buildChild(
          coreSrcDir / "logos_module_host.nim",
          "logos-module-host",
          "module-host-trace",
          defines = @["lcnStepTrace"],
        )
      else:
        buildChild(
          coreSrcDir / "logos_module_host.nim", "logos-module-host", "module-host"
        )
  built

var builtWithHooks: string

proc moduleHostProgramWithHooks*(): string =
  ## [IMPL] The host built from core's source with `lcnTestHooks`, for a case
  ## that drives one of the host's own test seams (G1071's
  ## `LCN_TEST_SUBSCRIBE_AFTER_ROUTE_END`). Built on first use, once per test
  ## process; never a prebuilt `LCN_TEST_MODULE_HOST`.
  if builtWithHooks.len == 0:
    builtWithHooks = buildChild(
      coreSrcDir / "logos_module_host.nim",
      "logos-module-host",
      "module-host-hooks",
      defines = @["lcnTestHooks"],
    )
  builtWithHooks

when defined(macosx) and not defined(ios):
  # The iOS SDK has no `libproc.h`, and no suite that lists processes runs on a
  # phone (tests/mobile.list): there `hostPids` finds none.
  proc procListAllPids(
    buf: pointer, size: cint
  ): cint {.importc: "proc_listallpids", header: "<libproc.h>".}

  proc procPidPath(
    pid: cint, buf: pointer, size: uint32
  ): cint {.importc: "proc_pidpath", header: "<libproc.h>".}

elif defined(windows):
  import std/winlean

  const
    TH32CS_SNAPPROCESS = 0x00000002'i32
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000'i32
    STILL_ACTIVE = 259'i32

  type PROCESSENTRY32W {.pure, final.} = object
    dwSize: DWORD
    cntUsage: DWORD
    th32ProcessID: DWORD
    th32DefaultHeapID: uint
    th32ModuleID: DWORD
    cntThreads: DWORD
    th32ParentProcessID: DWORD
    pcPriClassBase: int32
    dwFlags: DWORD
    szExeFile: array[260, Utf16Char]

  proc createToolhelp32Snapshot(
    dwFlags, th32ProcessID: DWORD
  ): Handle {.stdcall, dynlib: "kernel32", importc: "CreateToolhelp32Snapshot".}

  proc process32FirstW(
    hSnapshot: Handle, lppe: ptr PROCESSENTRY32W
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "Process32FirstW".}

  proc process32NextW(
    hSnapshot: Handle, lppe: ptr PROCESSENTRY32W
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "Process32NextW".}

  proc openProcessWin(
    dwDesiredAccess: DWORD, bInheritHandle: WINBOOL, dwProcessId: DWORD
  ): Handle {.stdcall, dynlib: "kernel32", importc: "OpenProcess".}

  proc queryFullProcessImageNameW(
    hProcess: Handle, dwFlags: DWORD, lpExeName: WideCString, lpdwSize: ptr DWORD
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "QueryFullProcessImageNameW".}

  proc getExitCodeProcessWin(
    hProcess: Handle, lpExitCode: ptr DWORD
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "GetExitCodeProcess".}

proc hostPids*(program = moduleHostProgram()): seq[int] =
  ## The live processes (zombies excluded) whose executable is `program`.
  let want =
    try:
      expandFilename(program)
    except OSError:
      program
  when defined(macosx) and not defined(ios):
    var pids = newSeq[cint](16384)
    let n = procListAllPids(addr pids[0], cint(pids.len * sizeof(cint)))
    var buf: array[4096, char]
    for i in 0 ..< min(int(n), pids.len):
      let pid = pids[i]
      if pid > 0 and procPidPath(pid, addr buf[0], uint32(buf.len)) > 0 and
          $cast[cstring](addr buf[0]) == want:
        result.add(int(pid))
  elif defined(linux):
    # `readlink` into a buffer, not `expandSymlink`: a zombie's `exe` cannot be
    # read, which is how zombies are left out, and `expandSymlink` then raises
    # after making its string result, which ARC/ORC never frees (Nim 2.2.14;
    # LeakSanitizer saw it for every host a test ended by force).
    var buf: array[4096, char]
    for kind, path in walkDir("/proc"):
      let name = path.extractFilename
      if kind == pcDir and name.len > 0 and name.allCharsInSet(Digits):
        let n = readlink(cstring(path / "exe"), cast[cstring](addr buf[0]), buf.len)
        if n > 0 and n < buf.len:
          var exe = newString(n)
          copyMem(addr exe[0], addr buf[0], n)
          if exe == want:
            try:
              result.add(parseInt(name))
            except ValueError:
              discard
  elif defined(windows):
    let snap = createToolhelp32Snapshot(DWORD(TH32CS_SNAPPROCESS), 0)
    if snap == INVALID_HANDLE_VALUE:
      return
    defer:
      discard closeHandle(snap)
    let wantNorm = normalizedPath(want).toLowerAscii
    var pe: PROCESSENTRY32W
    pe.dwSize = DWORD(sizeof(pe))
    if process32FirstW(snap, addr pe) != 0:
      while true:
        if pe.th32ProcessID != 0:
          let h = openProcessWin(
            DWORD(PROCESS_QUERY_LIMITED_INFORMATION), 0, pe.th32ProcessID
          )
          if h != 0 and h != INVALID_HANDLE_VALUE:
            var code: DWORD = 0
            if getExitCodeProcessWin(h, addr code) != 0 and code == DWORD(STILL_ACTIVE):
              var wbuf: array[1024, Utf16Char]
              var sz = DWORD(wbuf.len)
              if queryFullProcessImageNameW(
                h, 0, cast[WideCString](addr wbuf[0]), addr sz
              ) != 0:
                let exe = $(cast[WideCString](addr wbuf[0]))
                if normalizedPath(exe).toLowerAscii == wantNorm:
                  result.add(int(pe.th32ProcessID))
            discard closeHandle(h)
        if process32NextW(snap, addr pe) == 0:
          break
  else:
    discard
