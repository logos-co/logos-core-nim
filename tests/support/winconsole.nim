## Windows only: the owner of one real Module Host (`hostowner.startHost`) with
## a console of its own, or none, for `test_module_host` (G746). Ctrl+C reaches
## every process of a console, so no test process can send it from its own.
##
##   winconsole <program> <outFile> console|file|none
##
## `console`: standard output and error are the new console. `file`: they are a
## file. `none`: no console at all. Once the host answers, it sends Ctrl+C and
## Ctrl+Break to the console, then closes the carrier. Lines written: `host
## shares the console yes|no`, `host's window yes|no` (`none` alone), `host
## after the signals alive|<exit code>`, `host at the end <exit code>`.

when defined(windows):
  import std/[os, strutils]
  import results
  import ./hostowner

  proc freeConsole(): cint {.importc: "FreeConsole", stdcall, dynlib: "kernel32".}
  proc allocConsole(): cint {.importc: "AllocConsole", stdcall, dynlib: "kernel32".}
  proc attachConsole(
    pid: uint32
  ): cint {.importc: "AttachConsole", stdcall, dynlib: "kernel32".}

  proc getConsoleWindow(): uint {.
    importc: "GetConsoleWindow", stdcall, dynlib: "kernel32"
  .}

  proc getConsoleProcessList(
    pids: ptr uint32, n: uint32
  ): uint32 {.importc: "GetConsoleProcessList", stdcall, dynlib: "kernel32".}

  proc setConsoleCtrlHandler(
    handler: pointer, add: cint
  ): cint {.importc: "SetConsoleCtrlHandler", stdcall, dynlib: "kernel32".}

  proc generateConsoleCtrlEvent(
    event, group: uint32
  ): cint {.importc: "GenerateConsoleCtrlEvent", stdcall, dynlib: "kernel32".}

  proc createFileA(
    name: cstring, access, share: uint32, sa: pointer, disp, flags: uint32, tmpl: uint
  ): uint {.importc: "CreateFileA", stdcall, dynlib: "kernel32".}

  proc setStdHandle(
    which: uint32, h: uint
  ): cint {.importc: "SetStdHandle", stdcall, dynlib: "kernel32".}

  proc ignored(event: uint32): cint {.stdcall, gcsafe, raises: [].} =
    1

  proc main() =
    let
      outFile = paramStr(2)
      mode = paramStr(3)
    var report: seq[string]
    discard freeConsole()
    if mode != "none":
      doAssert allocConsole() != 0
    let name =
      case mode
      of "console":
        "CONOUT$"
      of "file":
        outFile & ".out"
      else:
        "NUL"
    const
      ReadWrite = 0xC0000000'u32
      ShareAll = 3'u32
      OpenAlways = 4'u32
      StdOutput = 0xFFFFFFF5'u32
      StdError = 0xFFFFFFF4'u32
    let disp = if mode == "file": OpenAlways else: 3'u32 # OPEN_EXISTING
    let h = createFileA(cstring(name), ReadWrite, ShareAll, nil, disp, 0, 0)
    doAssert h != high(uint)
    doAssert setStdHandle(StdOutput, h) != 0 and setStdHandle(StdError, h) != 0
    discard setConsoleCtrlHandler(cast[pointer](ignored), 1)

    var r = startHost(paramStr(1))
    defer:
      r.stop()
    # Its answer says that it runs; it then waits for the carrier's end.
    let init = LcnCarrierInit(
      id: 1,
      module: "no_module",
      artifact_path: outFile & ".dll",
      artifact_hash: newSeq[byte](32),
      live: false,
      max_payload_depth: 16,
    )
    doAssert r.send(toMessage(init))
    let m = r.next()
    doAssert m.isSome and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_init_failed

    if mode == "none":
      doAssert attachConsole(uint32(r.pid)) != 0
      report.add("host's window " & (if getConsoleWindow() != 0: "yes" else: "no"))
      discard freeConsole()
    else:
      var pids: array[64, uint32]
      let n = int(getConsoleProcessList(addr pids[0], uint32(pids.len)))
      doAssert n > 0
      report.add(
        "host shares the console " &
          (if uint32(r.pid) in pids[0 ..< min(n, pids.len)]: "yes" else: "no")
      )
      for event in [0'u32, 1]: # CTRL_C_EVENT, CTRL_BREAK_EVENT
        doAssert generateConsoleCtrlEvent(event, 0) != 0
        sleep(500 * Slow)
    report.add(
      "host after the signals " & (if r.waitExit(100): $r.exitedWith
      else: "alive")
    )
    r.closeCarrier()
    doAssert r.waitExit()
    report.add("host at the end " & $r.exitedWith)
    writeFile(outFile, report.join("\n") & "\n")

  main()
