## This library's version and source revision [IMPL]: what `lcn-app-config`
## prints beside an app's bridge rules, and what `logos_runtime_create` compares
## a configuration's `core_version` with (DECISIONS G1423).

{.push raises: [].}

import std/[os, strutils]

func upward(path: string, levels: int): string =
  ## `path` without its last `levels` parts, its separators as the host gave
  ## them: `parentDir` and `/` write the target's, so compiled with
  ## `--os:windows` on a POSIX host they name no file.
  result = path
  for _ in 1 .. levels:
    result.setLen(max(result.rfind({'/', '\\'}), 0))

const CoreVersion* = block:
  ## [IMPL-DECISION G1423] Read from `logos_core.nimble` at compile time, so
  ## every program and library of one checkout has the same one. The file is
  ## beside `logos_core/` in an installed package and one directory above
  ## `src/` in a checkout.
  var found = ""
  for levels in [2, 3]:
    let file = currentSourcePath().upward(levels) & "/logos_core.nimble"
    if found.len == 0 and fileExists(file):
      for line in staticRead(file).splitLines:
        if found.len == 0 and line.startsWith("version"):
          found = line.split('"')[1]
  doAssert found.len > 0, "no version in logos_core.nimble"
  found

const CoreRevision* {.strdefine: "lcnCoreRevision".} = ""
  ## [IMPL-DECISION G1423] The source revision, where the build knows it
  ## (`nix/core.nix` passes a clean tree's). Nothing compares it.

{.pop.}
