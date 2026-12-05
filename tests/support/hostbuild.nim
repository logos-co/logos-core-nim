## Builds `liblogos_runtime` (`src/liblogos_runtime.nim`) the way
## `kitbuild.buildKitLibrary` builds a kit module: `--app:lib` with this build's
## memory manager, mode and sanitizer, its own `--nimMainPrefix` and nimcache,
## and `-d:noSignalHandler`.
## Also compiles host programs against it (`tests/host/embed_main.c`,
## `tests/host/orch_host.c`), each knowing only `logos_runtime.h`.

import std/[os, osproc, strutils]
import logos_sdk_common/testing/testdirs, logos_sdk/testing/kitbuild

const
  root = sourceDir(2)
  nimExe = getCurrentCompilerExe()
  sanitizerFlags =
    when defined(asan):
      @["-fsanitize=address,undefined"]
    elif defined(tsan):
      @["-fsanitize=thread"]
    elif defined(msan):
      @["-fsanitize=memory"]
    else:
      newSeq[string]()

proc libDir*(): string =
  root / "build" / "lib" / kitVariant

proc buildRuntimeLibrary*(): string =
  ## `liblogos_runtime` under `build/lib/<variant>/`.
  let dir = libDir()
  createDir(dir)
  result = dir / (DynlibFormat % "logos_runtime")
  # [DECISIONS G340] The library leaves the host's signal dispositions alone.
  var args = @[nimExe, "c", "--hints:off", "--mm:" & kitMm, "-d:noSignalHandler"]
  when defined(release):
    args.add("-d:release")
  when defined(asan):
    args.add("-d:asan")
  elif defined(tsan):
    args.add("-d:tsan")
  elif defined(msan):
    args.add("-d:msan")
  when defined(macosx):
    # Linked by name from `embed_main`: found through its rpath.
    args.add("--passL:-Wl,-install_name,@rpath/" & (DynlibFormat % "logos_runtime"))
  args.add(
    [
      "--app:lib",
      "--nimMainPrefix:liblogos_runtime",
      "--nimcache:" & dir / "nimcache-logos_runtime",
      "-o:" & result,
      root / "src" / "liblogos_runtime.nim",
    ]
  )
  let (output, code) = execCmdEx(quoteShellCommand(args))
  doAssert code == 0, "building liblogos_runtime failed:\n" & output

proc cCompiler(): string =
  when defined(macosx) and (defined(asan) or defined(tsan)):
    # As config.nims: the Xcode toolchain's sanitizer runtimes.
    let (path, code) = execCmdEx("env -u DEVELOPER_DIR /usr/bin/xcrun --find clang")
    doAssert code == 0, "sanitizer builds on macOS need Xcode"
    path.strip
  elif defined(msan):
    "clang"
  elif defined(windows):
    # The MinGW-w64 gcc on PATH, the one Nim's own builds use there.
    getEnv("CC", "gcc")
  else:
    getEnv("CC", "cc")

proc buildHostProgram*(library, source: string): string =
  ## `tests/host/<source>.c` as a program linked against `library`, named
  ## `<source>` next to it, with warnings as errors in strict C11.
  let dir = library.parentDir
  result = dir / source
  when defined(windows):
    result = result.addFileExt(ExeExt)
  var args = @[
    cCompiler(),
    "-std=c11",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-pedantic",
    "-I" & generatedDir,
    "-o",
    result,
    root / "tests" / "host" / (source & ".c"),
  ]
  when sanitizerFlags.len > 0:
    # The runtimes' defaults and suppressions, as every Nim test program has them
    # (config.nims). The program needs its own: the library's copy comes after the
    # runtime's weak defaults in symbol lookup order, so the runtime never sees it.
    args.add(root / "tests" / "support" / "sanitizers.c")
  when defined(windows):
    # MinGW's ld links `logos_runtime.dll` itself by name. Windows has no rpath:
    # the loader looks in the program's own directory first, and the program is
    # built next to the library.
    args.add(["-L" & dir, "-llogos_runtime"])
  else:
    args.add(["-L" & dir, "-llogos_runtime", "-Wl,-rpath," & dir])
  args.add(sanitizerFlags)
  let (output, code) = execCmdEx(quoteShellCommand(args))
  doAssert code == 0, "building " & source & " failed:\n" & output

proc buildEmbedMain*(library: string): string =
  ## `tests/host/embed_main.c`, a program that knows only `logos_runtime.h`.
  buildHostProgram(library, "embed_main")
