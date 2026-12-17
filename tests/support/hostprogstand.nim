## [IMPL-DECISION G1121] [IMPL-DECISION G1123] A host program that stands in for
## `logos-module-host` (C1 M2, plan §4): it appends one line to
## `$LCN_STANDIN_OUT`, then becomes `$LCN_STANDIN_HOST` with its own arguments,
## descriptors and process (`execv`), so the start goes on as the real host's.
##
## The line: `<its own path> env=<the names it was given, sorted, comma-separated>
## responsible=<self|other|unknown>`; the last is macOS's
## `responsibility_get_pid_responsible_for_pid` of itself (self: it was spawned
## disclaiming), `unknown` elsewhere. Built by `test_hosted` with `buildChild`.

import std/[algorithm, os, posix, strutils]

when defined(macosx):
  proc dlsym(handle: pointer, name: cstring): pointer {.importc, header: "<dlfcn.h>".}

proc responsible(): string =
  when defined(macosx):
    # RTLD_DEFAULT is ((void *)-2) on Darwin.
    let f = cast[proc(pid: Pid): Pid {.cdecl, gcsafe, raises: [].}](dlsym(
      cast[pointer](-2), "responsibility_get_pid_responsible_for_pid"
    ))
    if f == nil:
      "unknown"
    elif f(getpid()) == getpid():
      "self"
    else:
      "other"
  else:
    "unknown"

proc main(): int =
  let outPath = getEnv("LCN_STANDIN_OUT")
  let host = getEnv("LCN_STANDIN_HOST")
  if outPath.len == 0 or host.len == 0:
    stderr.writeLine("hostprogstand: LCN_STANDIN_OUT and LCN_STANDIN_HOST are needed")
    return 2
  var names: seq[string]
  for k, _ in envPairs():
    names.add(k)
  names.sort()
  let line =
    getAppFilename() & " env=" & names.join(",") & " responsible=" & responsible() & "\n"
  let fd =
    posix.open(cstring(outPath), O_WRONLY or O_APPEND or O_CREAT or O_CLOEXEC, 0o600)
  if fd < 0:
    stderr.writeLine("hostprogstand: cannot open " & outPath)
    return 2
  discard posix.write(fd, unsafeAddr line[0], line.len)
  discard posix.close(fd)
  var args = @[paramStr(0)]
  for i in 1 .. paramCount():
    args.add(paramStr(i))
  let argv = allocCStringArray(args)
  discard execv(cstring(host), argv)
  stderr.writeLine("hostprogstand: cannot run " & host & ": " & $strerror(errno))
  2

quit(main())
