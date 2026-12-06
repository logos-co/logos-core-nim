## `sandbox_ctor_module`: native module whose C `__attribute__((constructor))`
## attempts filesystem (`/etc/passwd`) and network (`AF_INET`) breakout during
## `dlopen()`, BEFORE `_MODULE_init` runs [Track B; B-C2].

{.push raises: [].}

import std/[os, strutils]
import logos_sdk_common/abi/types
import logos_sdk/codegen/kitrt

when defined(posix):
  {.compile: "sandbox_ctor_ops.c".}
  const CtorHeader = currentSourcePath().parentDir / "sandbox_ctor_ops.h"

  proc cCtorResults(
    outRan, outOpenOk, outOpenErrno, outSockOk, outSockErrno: ptr cint
  ) {.importc: "lcn_sandbox_ctor_results", header: CtorHeader.}

type CtorProbe = object
  dummy: int

proc ctorName(): cstring {.
    exportc: "logos_sandbox_ctor_module_MODULE_name",
    dynlib,
    cdecl,
    lcnNoNimHeap: "a static string"
.} =
  "sandbox_ctor_module"

proc ctorInit(
    input: ptr LogosModuleInitInput, outContext: ptr ptr LogosModuleContext
): LogosResult {.exportc: "logos_sandbox_ctor_module_MODULE_init", dynlib, cdecl.} =
  kitEnter()
  let p = cast[ptr CtorProbe](allocShared0(sizeof(CtorProbe)))
  when defined(posix):
    if input.stateDir != nil:
      let dir = $input.stateDir
      var ran, openOk, openErr, sockOk, sockErr: cint
      cCtorResults(addr ran, addr openOk, addr openErr, addr sockOk, addr sockErr)
      let content =
        "ran=" & $ran & "\n" & "open_ok=" & $openOk & "\n" & "open_errno=" & $openErr &
        "\n" & "sock_ok=" & $sockOk & "\n" & "sock_errno=" & $sockErr & "\n"
      try:
        writeFile(dir / "ctor.out", content)
      except IOError, OSError:
        discard
  outContext[] = cast[ptr LogosModuleContext](p)

proc ctorDestroy(
    module: ptr LogosModuleContext
) {.exportc: "logos_sandbox_ctor_module_MODULE_destroy", dynlib, cdecl.} =
  kitEnter()
  if module != nil:
    deallocShared(cast[ptr CtorProbe](module))
