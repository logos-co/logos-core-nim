## Builds a child program for a suite once per test process, with this build's
## mode and sanitizer (the `kitbuild.nim` variant), so the child always runs
## under the suite's sanitizer (`peerbuild.nim`, `modulehostbuild.nim`; Tier 4b
## step 4b-3 plan §4.1), and under orc whatever the suite's manager is: core's
## programs take no other ([IMPL-DECISION G1503]), and a module repository's
## suite may be a refc build.
##
## [DECISIONS G459] An installed helper of core's package: the suite's files and
## the child's output are the suite's repository's, the current directory, as in
## `kitbuild`; core's own files are found from `coreSrcDir`, never from the
## current directory.
##
## Test processes running at once share the output and its nimcache: each
## builds under an exclusive lock on `build.lock` into its own file, then
## renames it over the old one, so no process ever runs a half-written child.

import std/[os, osproc]
when defined(posix):
  import std/posix
elif defined(windows):
  import std/[strutils, winlean]
  from ../transport/io/sock import winProtectPath

  const
    LOCKFILE_EXCLUSIVE_LOCK = 0x2'i32
    ErrorAccessDenied = 5'i32
    ErrorSharingViolation = 32'i32

  proc lockFileEx(
    hFile: Handle, dwFlags, dwReserved, nLow, nHigh: DWORD, lpOverlapped: pointer
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "LockFileEx".}

import logos_sdk/testing/kitbuild
import ./coreroot

export kitbuild

const coreSrcBuilt = sourceDir(2) ## the directory that holds `logos_core/` as compiled

template coreSrcDir*(): string =
  ## [DECISIONS G459] The directory that holds `logos_core/`: `src/` in a
  ## checkout; `src/` or the package's own directory in an install, which come
  ## in both shapes. Core's own sources,
  ## such as its programs, are found from here. On a phone, the same place below
  ## `LCN_CORE_ROOT` (`coreroot`; DECISIONS G901).
  coreDirAt(coreSrcBuilt)

proc buildChild*(
    source, name, subdir: string, defines: seq[string] = @[], extra: seq[string] = @[]
): string =
  ## `source` (relative to the suite's repository, the current directory, or
  ## absolute) as `build/<subdir>/<variant>/<name>` under the current directory,
  ## never inside an installed package; `extra` more compiler switches (the C
  ## test host's `--noMain`, DECISIONS G1125). A source that no configuration file
  ## covers, in an installed package, gets this build's search paths
  ## (`hostPathArgs`, DECISIONS G435).
  let dir = absolutePath("build" / subdir / kitVariant)
  createDir(dir)
  let exeName =
    when defined(windows):
      if name.toLowerAscii.endsWith(".exe"):
        name
      else:
        name & ".exe"
    else:
      name
  let exe = dir / exeName
  let fresh =
    when defined(windows):
      dir / (name & ".tmp-" & $getCurrentProcessId() & ".exe")
    else:
      exe & ".tmp-" & $getCurrentProcessId()
  var args = @[getCurrentCompilerExe(), "c", "--hints:off", "--mm:orc"]
  when defined(release):
    args.add("-d:release")
  when kitSanitizer.len > 0:
    args.add("-d:" & kitSanitizer)
  for d in defines:
    args.add("-d:" & d)
  when defined(windows):
    args.add("-d:BORINGSSL_USE_ASM=false")
  args.add(kitAuditFlags(true))
  args.add(extra)
  let path =
    if source.isAbsolute:
      source
    else:
      absolutePath(source)
  args.add(hostPathArgs(path))
  args.add(["--nimcache:" & dir / "nimcache", "-o:" & fresh, path])
  when defined(posix):
    let lock =
      posix.open(cstring(dir / "build.lock"), O_RDWR or O_CREAT or O_CLOEXEC, 0o644)
    doAssert lock >= 0, "build.lock: " & osErrorMsg(osLastError())
    doAssert lockf(lock, F_LOCK, 0) == 0, "build.lock: " & osErrorMsg(osLastError())
    let (output, code) = execCmdEx(quoteShellCommand(args))
    if code == 0:
      moveFile(fresh, exe)
    discard posix.close(lock) # releases the lock
  elif defined(windows):
    let lock = createFileW(
      newWideCString(dir / "build.lock"),
      GENERIC_READ or GENERIC_WRITE,
      FILE_SHARE_READ or FILE_SHARE_WRITE,
      nil,
      OPEN_ALWAYS,
      FILE_ATTRIBUTE_NORMAL,
      0,
    )
    doAssert lock != INVALID_HANDLE_VALUE, "build.lock: " & osErrorMsg(osLastError())
    var ov: array[32, byte]
    doAssert lockFileEx(lock, DWORD(LOCKFILE_EXCLUSIVE_LOCK), 0, 1, 0, addr ov) != 0,
      "build.lock: " & osErrorMsg(osLastError())
    let (output, code) = execCmdEx(quoteShellCommand(args))
    if code == 0:
      let wfresh = newWideCString(fresh)
      let wexe = newWideCString(exe)
      var waited = 0
      while moveFileExW(
        wfresh, wexe, MOVEFILE_REPLACE_EXISTING or MOVEFILE_WRITE_THROUGH
      ) == 0
      :
        let e = int32(getLastError())
        if e notin [ErrorAccessDenied, ErrorSharingViolation] or waited >= 5_000:
          discard closeHandle(lock)
          doAssert false, "replacing " & exe & " failed: Windows error " & $e
        sleep(25)
        waited += 25
      var errBuf: array[256, char]
      discard winProtectPath(cstring(exe), 0'i32, addr errBuf[0], cint(errBuf.len))
    discard closeHandle(lock)
  doAssert code == 0,
    "building " & name & " failed:\n" & output & withheldPathsNote(path)
  exe
