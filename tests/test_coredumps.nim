## Core dumps off in every program of ours, with the switch (DECISIONS G795;
## `logos_core/coredumps.nim`): the two steps in a probe child, and on Linux each
## program's settings as `/proc` shows them, with `--allow-core-dumps` and
## without. What the Runtime passes on is in `test_hosted`; logosd, logosctl and
## `logos_keyholder` are the daemon's suites'. No test crashes a process.

when defined(posix):
  import std/[os, osproc, strutils]
  import unittest2
  import ../src/logos_core/coredumps
  import ../src/logos_core/testing/childbuild
  when defined(linux):
    import ../src/logos_core/testing/[corelimits, modulehostbuild, remotebuild]

  let probe =
    buildChild("tests/support/coredumpprobe.nim", "coredumpprobe", "coredumpprobe")

  proc probed(steps: string, prefix = ""): seq[string] =
    ## The probe's lines, run by `sh` after `prefix`.
    let (text, code) = execCmdEx(prefix & "exec " & quoteShell(probe) & " " & steps)
    check code == 0
    text.strip.splitLines

  const
    OffFilter = when defined(linux): "00000000" else: "-"
    OffLimit = when defined(linux): "1" else: "0"

  proc hardOf(line: string): string =
    line.splitWhitespace()[1]

  suite "coredumps: the two steps":
    let
      # A soft limit of 8 blocks, so that what is restored shows.
      soft = "ulimit -Sc 8 2>/dev/null; "
      found = probed("found", soft)[0]
      off = if found.hardOf == "0": "0" else: OffLimit

    test "[IMPL] [IMPL-DECISION G795] the first step: the soft limit and the filter off, the hard limit as found":
      check probed("hold", soft) == @[[off, found.hardOf, OffFilter].join(" ")]

    test "[IMPL] [IMPL-DECISION G795] the second step, off: the hard limit goes down too, and nothing raises it again":
      let lines = probed("hold settle-off raise settle-on", soft)
      check lines[0 .. 1] ==
        @[[off, found.hardOf, OffFilter].join(" "), [off, off, OffFilter].join(" ")]
      # Root, or a process with CAP_SYS_RESOURCE, can raise it.
      if execCmdEx("id -u").output.strip != "0":
        check lines[2] == "kept"

    test "[IMPL] [IMPL-DECISION G795] the second step, on: the soft limit, the hard limit and the filter as found":
      check probed("found hold settle-on", soft) ==
        @[found, [off, found.hardOf, OffFilter].join(" "), found]

    test "[IMPL] [IMPL-DECISION G795] both steps at once; an inherited hard limit of 0 stays 0, which is no error":
      check probed("off") == @[[off, off, OffFilter].join(" ")]
      check probed("off", "ulimit -c 0; ") == @["0 0 " & OffFilter]

  when defined(linux):
    let inherited = inheritedSettings()

    proc children(args: seq[string]): seq[(string, string, seq[string])] =
      ## Each program started by another, with its arguments and `args`.
      let parent = "--parent=" & $getCurrentProcessId()
      @[
        ("logos-module-host", moduleHostProgram(), @[parent] & args),
        ("logos_remote", remoteProgram(), @["listener", parent] & args),
        ("logos_remote", remoteProgram(), @["target", parent] & args),
      ]

    suite "coredumps: the programs, from outside (Linux)":
      test "[IMPL] [IMPL-DECISION G795] a Module Host and logos_remote in both roles: soft and hard limit 1 and no memory in a dump, and nothing said":
        for (name, program, args) in children(@[]):
          checkpoint(name & " " & args.join(" "))
          var c = startChild(
            program, args, carrier = true, carrierOnly = name == "logos-module-host"
          )
          check c.pid.becomes(inherited.offUnder) == inherited.offUnder
          let (text, _) = c.finish()
          check "core dump" notin text

      test "[IMPL] [IMPL-DECISION G795] with --allow-core-dumps: as inherited, and one warning line":
        for (name, program, args) in children(@[AllowCoreDumpsFlag]):
          checkpoint(name & " " & args.join(" "))
          var c = startChild(
            program, args, carrier = true, carrierOnly = name == "logos-module-host"
          )
          check c.wrote(name & ": " & CoreDumpsAllowed & "\n")
          check c.pid.coreSettings.restored(inherited)
          let (text, _) = c.finish()
          check text.count(CoreDumpsAllowed) == 1

      test "[IMPL] [IMPL-DECISION G795] only that exact argument counts":
        for bad in [
          "--allow-core-dumps=true", "--allow-core-dumps=", "--allow-core-dump",
          "allow-core-dumps", "--Allow-Core-Dumps",
        ]:
          for (name, program, args) in children(@[bad]):
            checkpoint(name & " " & args.join(" "))
            var c = startChild(
              program, args, carrier = true, carrierOnly = name == "logos-module-host"
            )
            check c.pid.becomes(inherited.offUnder) == inherited.offUnder
            discard c.finish()

      test "[IMPL] [IMPL-DECISION G795] lcn-pkg and lcn-app-config have no switch: off, before its first output, with the argument too":
        for (source, name) in [
          ("lcn_pkg.nim", "lcn-pkg"), ("lcn_app_config.nim", "lcn-app-config")
        ]:
          let program = buildChild(coreSrcDir / source, name, name)
          for args in [newSeq[string](), @[AllowCoreDumpsFlag]]:
            checkpoint(name & " " & args.join(" "))
            # It stops at its first line of output, which a full pipe holds back.
            var c = startChild(program, args, stuck = true)
            check c.pid.becomes(inherited.offUnder) == inherited.offUnder
            let (text, code) = c.finish()
            check code != 0
            check CoreDumpsAllowed notin text
