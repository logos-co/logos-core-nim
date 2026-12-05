## liblogos_package_manager, the Package Manager module's library, for the suites
## that host it (Tier 5 step 5-6a-1; DECISIONS G491, G494): built once per test
## process with the suite's memory manager, mode and sanitizer
## (`logos_sdk/testing/kitbuild`), with its own `NimMain` prefix, no signal handlers
## (G340) and its export list (G341), as `clibuild.nim` builds liblcn_call.
## `LCN_PM_LIBRARY` may name a prebuilt one (`logosd-smoke` only). The
## `package_manager.artifact` value a test session gives logosd is test_logosd_pm's
## `pmArtifact` (stepW2-X-plan §4 X0.3).
##
## [DECISIONS G459] An installed helper of core's package since X0.5: the library's source is
## core's own, from `coreSrcDir`, and it is built under the working directory's `build/`, the
## suite's repository's, never inside an installed package.

import std/os
import logos_sdk/testing/kitbuild
from ./childbuild import coreSrcDir

export kitbuild

var built: string

proc pmLibrary*(): string =
  ## The library's absolute path.
  if built.len > 0:
    return built
  let given = getEnv("LCN_PM_LIBRARY")
  # The source is in src/, which reads no tests/config.nims: the test hooks the suites
  # use (the extraction pace, PACKAGE-MANAGER.md §9) are named here.
  const hooks: seq[string] =
    when defined(lcnTestHooks):
      @["lcnTestHooks"]
    else:
      @[]
  # [IMPL] A diagnosis build's step trace (`host/steptrace`), in its own directory.
  const (trace, dir) =
    when defined(lcnStepTrace):
      (@["lcnStepTrace"], "pm-lib-trace")
    else:
      (newSeq[string](), "pm-lib")
  built =
    if given.len > 0 and fileExists(given):
      absolutePath(given)
    else:
      buildKitLibraryIn(
        KitTree(
          sources: @[coreSrcDir],
          generated: @[coreSrcDir / "logos_core" / "pm"],
          build: absolutePath("build" / dir),
        ),
        "logos_package_manager.nim",
        "logos_package_manager",
        exports = "logos_package_manager",
        defines = hooks & trace,
      )
  built

var rebuilt: string

proc pmLibraryRebuilt*(): string =
  ## [G505] A second build of the same source with another `NimMain` prefix: other bytes,
  ## the same module, contract and export list, as a new logosd's companion library would
  ## be. Built under `build/pm-lib-b/`, once per test process.
  if rebuilt.len > 0:
    return rebuilt
  const hooks: seq[string] =
    when defined(lcnTestHooks):
      @["lcnTestHooks"]
    else:
      @[]
  rebuilt = buildKitLibraryIn(
    KitTree(
      sources: @[coreSrcDir],
      generated: @[coreSrcDir / "logos_core" / "pm"],
      build: absolutePath("build" / "pm-lib-b"),
    ),
    "logos_package_manager.nim",
    "logos_package_manager_b",
    exports = "logos_package_manager",
    defines = hooks,
  )
  rebuilt
