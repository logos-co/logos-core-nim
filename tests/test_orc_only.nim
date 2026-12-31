## [IMPL-DECISION G1503] Core is compiled with `--mm:orc` only: each program and library of
## core refuses another memory manager when it is compiled (`logos_core/orconly`). Modules are
## not concerned: the `-kit-refc` checks (`nix/core.nix`) load refc modules into an orc
## Runtime and an orc Module Host.

import std/[os, osproc, strutils]
import unittest2
import logos_sdk_common/testing/repopaths

const Roots = [
  "lcn_app_config.nim", "lcn_pkg.nim", "liblcn_member.nim", "liblogos_runtime.nim",
  "logos_module_host.nim", "logos_package_manager.nim", "logos_remote.nim",
]

let
  repo = repoRoot(1)
  work = repo / "build" / "orc-only"

proc compiled(root, mm: string): tuple[output: string, exitCode: int] =
  ## What the compiler says of `root` under `mm`, up to its first error; no C is written.
  execCmdEx(
    quoteShellCommand(
      [
        getCurrentCompilerExe(),
        "c",
        "--hints:off",
        "--mm:" & mm,
        "-d:noSignalHandler", # the two libraries that a host loads ask for it (G340)
        "--compileOnly",
        "--nimcache:" & (work / mm / root.changeFileExt("")),
        repo / "src" / root,
      ]
    ),
    workingDir = repo,
  )

suite "core is built with orc only":
  test "[IMPL-DECISION G1503] the list here is each program and library of core":
    var found: seq[string]
    for kind, path in walkDir(repo / "src", relative = true):
      if kind == pcFile and path.endsWith(".nim") and path != "logos_core.nim":
        found.add(path)
    for root in Roots:
      check root in found
    check found.len == Roots.len

  for root in Roots:
    test "[IMPL-DECISION G1503] " & root & " refuses refc and arc":
      for mm in ["refc", "arc"]:
        let (output, code) = compiled(root, mm)
        checkpoint(output)
        check code != 0
        check "logos_core is built with --mm:orc only (DECISIONS G1503)" in output
