## TRANSPORT §8.2.1 l.1170-1171; DECISIONS G333: qualified Windows builds for
## `logos.local.unix-stream`.
##
## A Windows build is supported only when its OS build number and `afunix.sys`
## driver build number match a pair whose probe facts are committed under
## `tools/winprobe/facts/`:
##   - 10.0.26300 / afunix.sys 6.2.26100 (Windows 11 26H2 client: the 25H2 machine below, updated)
##   - 10.0.26200 / afunix.sys 6.2.26100 (Windows 11 25H2 client, winvm.lan)
##   - 10.0.26100 / afunix.sys 6.2.26100 (Windows Server 2025, windows-2025)
##   - 10.0.20348 / afunix.sys 6.2.20348 (Windows Server 2022, windows-2022)
##
## Every other Windows build (Windows 10 included) fails closed (TRN-0352,
## TRN-0366, TRN-0367).

{.push raises: [], gcsafe.}

import std/atomics

type WinBuildInfo* = object
  osMajor*, osMinor*, osBuild*: uint32
  afunixMajor*, afunixMinor*, afunixBuild*, afunixRev*: uint32

const QualifiedWindowsBuilds*: array[4, tuple[osBuild, afunixBuild: uint32]] = [
  (26300'u32, 26100'u32),
  (26200'u32, 26100'u32),
  (26100'u32, 26100'u32),
  (20348'u32, 20348'u32),
]

func isQualifiedBuild*(osBuild, afunixBuild: uint32): bool =
  ## Whether `(osBuild, afunixBuild)` is a G333-qualified build pair.
  for pair in QualifiedWindowsBuilds:
    if pair.osBuild == osBuild and pair.afunixBuild == afunixBuild:
      return true
  false

func isQualifiedBuild*(info: WinBuildInfo): bool =
  info.osMajor == 10'u32 and info.osMinor == 0'u32 and
    isQualifiedBuild(info.osBuild, info.afunixBuild)

when defined(lcnTestHooks):
  var forceUnsupportedBuild: Atomic[bool]

  proc setForceUnsupportedBuildForTests*(force: bool) =
    ## [lcnTestHooks] Forces `unixStreamSupported()` to return false on Windows
    ## so tests can exercise TRN-0352 / TRN-0366 fail-closed behaviour on a
    ## qualified host.
    forceUnsupportedBuild.store(force, moRelaxed)

  proc forceUnsupportedBuildForTests*(): bool =
    forceUnsupportedBuild.load(moRelaxed)
