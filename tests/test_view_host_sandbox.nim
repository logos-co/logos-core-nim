## View-host confinement (DECISIONS G1060-G1069; the plan:
## tier5-plans/view-host-confinement-plan.md, draft 3, §5.1).
##
## Core's entry for Basecamp's out-of-process QML view host
## (`src/logos_core/host/view_host_sandbox.{c,h}`), driven through a native
## probe, `tests/support/viewhostprobe.c`, which this suite builds with the C
## compiler and runs once per case. The probe confines itself and reports a
## line per row: `ROW <name> PASS|FAIL <detail>`, `REC <name> <value>` for a
## measured fact, and `DONE` at its end.
##
## - Linux: live. Every row of a case must be there and pass. When the probe
##   says the kernel cannot confine, the suite skips, and fails instead when
##   `LCN_SANDBOX_LIVE_REQUIRED` is set (the flake check sets it for this
##   suite, G999's rule).
## - macOS: the entry builds, its probe answers 0, and it refuses (G1064).
## - Windows: nothing is built.

when defined(linux) or defined(macosx):
  import std/[os, osproc, streams, strtabs, strutils]
  import unittest2
  import logos_sdk_common/testing/repopaths

  let
    repo = repoRoot(1)
    hostSrc = repo / "src" / "logos_core" / "host"
    probeSrc = repo / "tests" / "support" / "viewhostprobe.c"
    work0 = scratchBase(repo / "build") / "view-host-sandbox" / $getCurrentProcessId()

  proc cCompiler(): string =
    when defined(msan):
      "clang"
    else:
      getEnv("CC", "cc")

  proc probeEnv(): StringTableRef =
    ## [Fable's view-host review, C5] Under asan the probe is sanitized too.
    ## Leak checking is off (it needs calls the filter refuses), and reports go
    ## to stderr, which the probe relays: a confined probe cannot write the
    ## check's log directory, and a report fails the case by its exit code.
    when defined(asan):
      result = newStringTable(modeCaseSensitive)
      for k, v in envPairs():
        result[k] = v
      for name in ["ASAN_OPTIONS", "UBSAN_OPTIONS"]:
        let was = getEnv(name)
        result[name] =
          (if was.len > 0: was & ":" else: "") & "detect_leaks=0:log_path=stderr"
    else:
      nil

  proc run(cmd: openArray[string]): tuple[output: string, code: int] =
    let p = startProcess(
      cmd[0],
      args = cmd[1 ..^ 1],
      env = probeEnv(),
      options = {poUsePath, poStdErrToStdOut},
    )
    defer:
      p.close()
    p.inputStream.close()
    result.output = p.outputStream.readAll()
    result.code = p.waitForExit()

  proc mustRun(cmd: openArray[string]) =
    let (output, code) = run(cmd)
    if code != 0:
      raise newException(OSError, "command failed: " & cmd.join(" ") & "\n" & output)

when defined(linux):
  import std/tables

  type ProbeOut = object
    rows: OrderedTable[string, seq[string]]
      ## each row's results, in order; a row may report more than once
    recs: OrderedTable[string, string]
    done: bool
    code: int
    text: string

  proc parse(output: string, code: int): ProbeOut =
    result.code = code
    result.text = output
    for line in output.splitLines:
      if line == "DONE":
        result.done = true
      elif line.startsWith("ROW "):
        let rest = line[4 ..^ 1]
        let sp = rest.find(' ')
        if sp > 0:
          result.rows.mgetOrPut(rest[0 ..< sp], @[]).add(rest[sp + 1 ..^ 1])
      elif line.startsWith("REC "):
        let rest = line[4 ..^ 1]
        let sp = rest.find(' ')
        if sp > 0:
          result.recs[rest[0 ..< sp]] = rest[sp + 1 ..^ 1]

  const
    InsideRows = [
      "confine", "app-read", "app-write", "app-create", "app-open-trunc",
      "app-truncate", "app-rename", "read-only-read", "read-only-write", "outside-read",
      "outside-create", "outside-open-trunc", "outside-truncate", "neighbour-read",
      "neighbour-create", "neighbours-parent-list", "socket-unix", "socket-inet",
      "kept-sendto-address", "socketpair-dgram", "socketpair-seqpacket",
      "socketpair-stream", "socketpair-inet", "socketpair-raw",
      "seqpacket-pair-for-sendto", "outside-socket-received-nothing", "execve",
      "kill-parent", "memfd-buffer", "proc-fd-kept-socket", "stray-fd-closed",
      "kept-fd-open",
    ]
    TestListRows =
      ["system-link-read", "system-link-write", "runtime-write", "runtime-execve"]
    CoreListRows = ["no-writable-dir", "etc-passwd-read"]
    RefusalRows = [
      "refuse-keep-pipe", "refuse-keep-dgram", "refuse-keep-listening",
      "refuse-keep-unconnected", "refuse-keep-inet", "refuse-keep-stdout",
      "refuse-app-root-dotdot", "refuse-app-root-link", "refuse-read-only-absent",
      "refuse-read-only-relative", "refuse-runtime-in-app-root", "refuse-runtime-mode",
      "refuse-runtime-not-owned", "refuse-runtime-in-read-only", "refuse-abi-2",
      "refuse-second-thread", "refuse-pipe-stderr", "refuse-close-range-enosys",
      "refuse-app-root-file", "refuse-app-root-slash", "refuse-app-root-host-dir",
      "refuse-app-root-read-only",
    ]

  var
    work = ""
    probe = ""
    probeInHostDir = ""
    liveAbi = -1

  proc prepare() =
    ## The layout the probe expects under `work` (see viewhostprobe.c).
    removeDir(work0)
    createDir(work0)
    work = expandFilename(work0)
    for d in [
      "bin", "app/lib", "qml", "home", "run/pairA", "run/pairB", "sysdir", "hostrd"
    ]:
      createDir(work / d)
    for d in ["run/pairA", "run/pairB", "hostrd"]:
      setFilePermissions(work / d, {fpUserRead, fpUserWrite, fpUserExec})
    writeFile(work / "app/file.txt", "hello\n")
    writeFile(work / "qml/Lib.qml", "lib\n")
    writeFile(work / "home/secret.txt", "secret\n")
    writeFile(work / "run/pairB/file.txt", "n\n")
    writeFile(work / "sysdir/fonts.conf", "conf\n")
    createSymlink(work / "sysdir", work / "syslink")
    createSymlink(work / "app", work / "applink")
    writeFile(work / "lib.c", "int vh_probe_answer(void) { return 42; }\n")
    let cc = cCompiler()
    mustRun(
      [cc, "-shared", "-fPIC", "-o", work / "app/lib/libvhprobe.so", work / "lib.c"]
    )
    probe = work / "bin" / "viewhostprobe"
    let sanitize =
      when defined(asan):
        @[
          "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
          "-fno-omit-frame-pointer", "-g",
        ]
      else:
        newSeq[string]()
    mustRun(
      @[cc, "-O1", "-Wall"] & sanitize &
        @[
          "-DLCN_VIEW_HOST_TESTING",
          "-I" & hostSrc,
          "-o",
          probe,
          probeSrc,
          hostSrc / "view_host_sandbox.c",
          hostSrc / "sandbox_linux.c",
          "-ldl",
          "-lpthread",
        ]
    )
    probeInHostDir = work / "hostrd" / "viewhostprobe"
    copyFileWithPermissions(probe, probeInHostDir)
    let (output, code) = run([probe, "probe", work])
    let p = parse(output, code)
    liveAbi =
      if code == 0 and p.done and p.recs.hasKey("probe"):
        parseInt(p.recs["probe"])
      else:
        -1
    checkpoint "the probe: " & output

  proc liveOrSkip(): bool =
    if liveAbi >= 3:
      return true
    if existsEnv("LCN_SANDBOX_LIVE_REQUIRED"):
      checkpoint "LCN_SANDBOX_LIVE_REQUIRED is set, and lcn_view_host_probe answered " &
        $liveAbi
      fail()
    else:
      skip()
    false

  proc runCase(exe, name: string, refusal = ""): ProbeOut =
    let (output, code) =
      if refusal.len > 0:
        run([exe, name, work, refusal])
      else:
        run([exe, name, work])
    result = parse(output, code)
    checkpoint "case " & name & " " & refusal & ":\n" & output

  proc checkRows(p: ProbeOut, names: openArray[string]) =
    check p.done
    for n in names:
      if not p.rows.hasKey(n):
        checkpoint "row " & n & " did not report"
        fail()
      else:
        for r in p.rows[n]:
          if r != "PASS":
            checkpoint "row " & n & ": " & r
            fail()
    for n, rs in p.rows:
      for r in rs:
        if r != "PASS":
          checkpoint "row " & n & ": " & r
          fail()

  suite "view-host confinement: core's entry for Basecamp's view host [G1060-G1069]":
    prepare()

    test "[G1060, G1061, G1069] confined with Basecamp's paths, a runtime directory and a test-made system list (a link resolved, an absent entry skipped)":
      if liveOrSkip():
        let p = runCase(probe, "live-test-list")
        checkRows(p, @InsideRows & @TestListRows)
        check p.code == 0
        # [plan §2.7] Fable's three facts, measured: a socket is not reopened
        # through /proc/self/fd (a pipe is); execute is checked at execve, so
        # a library loads from a read-only grant and from the runtime directory.
        check p.recs.getOrDefault("proc-fd-socket-before-apply") == "refused:ENXIO"
        check p.recs.getOrDefault("proc-fd-pipe-before-apply") == "reopened"
        check p.recs.getOrDefault("dlopen-app-root") == "loaded:42"
        check p.recs.getOrDefault("dlopen-runtime-dir") == "loaded:42"
        check p.recs.getOrDefault("kept-sendto-address-errno") == "EISCONN"

    test "[G1061, G1067, G1069] confined with core's own system list and no writable directory":
      if liveOrSkip():
        let p = runCase(probe, "live-core-list")
        when defined(asan):
          check p.recs.getOrDefault("sanitized") == "address"
        checkRows(p, @InsideRows & @CoreListRows)
        check p.code == 0
        check p.recs.getOrDefault("dlopen-app-root") == "loaded:42"

    test "[G1062, G1069] refused before anything changes: descriptors, paths, the runtime directory, the floor, a second thread, close_range refused by an outer filter":
      if liveOrSkip():
        # One process per refusal; each must leave the process as it was
        # (the ABI check confines nothing, so it has no such row).
        for name in RefusalRows:
          let p = runCase(probe, "refuse", name)
          when defined(asan):
            check p.recs.getOrDefault("sanitized") == "address"
          if name == "refuse-abi-2":
            checkRows(p, [name])
          else:
            checkRows(p, [name, "unchanged-after-refusal"])
          check p.code == 0

    test "[G1062] descriptor 1 a pipe, or descriptor 0 not /dev/null: refused":
      if liveOrSkip():
        let a = runCase(probe, "refuse-pipe-stdout")
        checkRows(a, ["refuse-pipe-stdout", "unchanged-after-refusal"])
        check a.code == 0
        let b = runCase(probe, "refuse-stdin")
        checkRows(b, ["refuse-stdin", "unchanged-after-refusal"])
        check b.code == 0

    test "[G1061] a runtime directory around the host's own directory is refused (W^X)":
      if liveOrSkip():
        let p = runCase(probeInHostDir, "runtime-around-host")
        checkRows(p, ["refuse-runtime-host-dir", "unchanged-after-refusal"])
        check p.code == 0

    removeDir(work0)
elif defined(macosx):
  suite "view-host confinement: core's entry off Linux [G1064]":
    test "on macOS the entry builds, its probe answers 0, and it refuses":
      removeDir(work0)
      createDir(work0)
      let main = work0 / "offlinux.c"
      writeFile(
        main,
        """
#include <stdio.h>
#include <string.h>
#include "view_host_sandbox.h"
int main(void) {
  char err[256];
  lcn_view_host_cfg_t cfg;
  memset(&cfg, 0, sizeof cfg);
  cfg.app_root = "/";
  int p = lcn_view_host_probe();
  int r = lcn_view_host_confine(&cfg, err, sizeof err);
  printf("probe=%d confine=%d err=%s\n", p, r, err);
  return (p == 0 && r == -1 && strstr(err, "Linux-only")) ? 0 : 1;
}
""",
      )
      let exe = work0 / "offlinux"
      mustRun(
        [
          cCompiler(),
          "-Wall",
          "-I" & hostSrc,
          "-o",
          exe,
          main,
          hostSrc / "view_host_sandbox.c",
        ]
      )
      let (output, code) = run([exe])
      checkpoint output
      check code == 0
      removeDir(work0)
else:
  import unittest2

  suite "view-host confinement [G1064]":
    test "Windows has no view-host confinement; nothing is built":
      skip()
