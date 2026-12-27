## The realizer (`runtime/realizer.nim`), the in-process ABI caller both the
## Module Loader and the Runtime's bootstrap mechanism use (DECISIONS I89):
## static registrations (RUNTIME §2.3, §13.3), symbol resolution and
## call-surface validation (§1.2, §2.2, §2.4) and verified dynamic libraries
## (§3.6; LOADER §3, §12). Realize, release, status and live configuration are
## tested through the Loader's contract in `test_loader`.
##
## Static modules are the kit modules of `tests/kit/` linked into this suite and
## registered through the tables their export templates generate, and small
## hand-written modules that break one rule each. Dynamic modules are the meter
## kit module and a marker library, built as shared libraries.

import std/[os, sequtils, strutils, tables]
when defined(posix):
  import std/posix
elif defined(windows):
  import std/osproc
  from ../src/logos_core/transport/io/sock import
    winCheckPrivateDir, winCheckPrivateFile, winDisableBackupPrivileges, winProtectPath
import unittest2
import logos_sdk_common/testing/[hosttools, repopaths]
from ../src/logos_core/directstatic import DirectStaticOnly
import ../src/logos_core/runtime/realizer
import logos_sdk_common/crypto/blake3
import logos_sdk_common/abi/types
import logos_sdk_common/cbor/utf8
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, names]
import logos_sdk_common/pins
import ../src/logos_core/runtime/config
import logos_sdk_common/testing/[kitruntime, tunerconfig], logos_sdk/testing/kitbuild
import logos_sdk/testing/fixtures/[meter_impl, sensor_impl, shapes_impl]

let work = scratchBase(repoRoot(1) / "build") / "realizer" / kitVariant
removeDir(work)
createDir(work)

proc services(publish = true): InitServices =
  InitServices(
    runtimeControl: addr rcBinding,
    publish: (if publish: publishOp else: nil),
    publishUserData: addr publishState,
    invocationAccess: LogosInvocationAccess(state: addr accessState, current: currentOp),
  )

proc staticRequest(
    instance, module, binding: string, state = Opt.none(string), publish = true
): RealizeRequest =
  RealizeRequest(
    moduleInstance: instance,
    descriptor:
      RealizationDescriptor(strategy: stDirectStatic, module: module, binding: binding),
    state: state,
    services: services(publish),
  )

proc fresh(): Realizer =
  newRealizer(work, Opt.some(work / "state"))

proc meterCall(x: Realization, channel: uint64): Call =
  call(
    x.binding.dispatch,
    x.binding.free,
    x.context,
    "read",
    diag("{\"channel\": " & $channel & "}"),
  )

# Hand-written static modules ------------------------------------------------------

type InitMode = enum
  imOk ## LOGOS_OK and a context
  imOkNull ## LOGOS_OK without a context
  imFail ## MODULE_ERROR with a message and no context
  imFailContext ## MODULE_ERROR that also returns a context
  imOkMessage ## LOGOS_OK, a context and a message

var
  initMode = imOk
  inits, destroys: int
  outWasNull: bool
  seenInput: LogosModuleInitInput
  seenStateDir: string
  contexts: seq[pointer]
  applyResult: LogosResult ## what `plainApply` answers
  applies: int
  seenApply: seq[byte]

proc plainName(): cstring {.cdecl.} =
  "plain_consumer"

proc otherName(): cstring {.cdecl.} =
  "other_module"

proc nullName(): cstring {.cdecl.} =
  nil

proc plainInit(
    input: ptr LogosModuleInitInput, outContext: ptr ptr LogosModuleContext
): LogosResult {.cdecl.} =
  inc inits
  outWasNull = outContext[] == nil
  seenInput = input[]
  seenStateDir = (if input.stateDir == nil: "" else: $input.stateDir)
  let ctx = cast[ptr LogosModuleContext](allocShared0(16))
  case initMode
  of imOk:
    outContext[] = ctx
  of imOkNull:
    deallocShared(ctx)
  of imFail:
    deallocShared(ctx)
    result.code = CErrorCode(ord(ecModule))
    result.message = "cannot start"
  of imFailContext:
    outContext[] = ctx
    result.code = CErrorCode(ord(ecModule))
  of imOkMessage:
    outContext[] = ctx
    result.message = "fine"
  if outContext[] == ctx:
    contexts.add(ctx)

proc plainDestroy(module: ptr LogosModuleContext) {.cdecl.} =
  inc destroys
  doAssert cast[pointer](module) in contexts
  contexts.keepItIf(it != cast[pointer](module))
  deallocShared(module)

proc plainApply(
    module: ptr LogosModuleContext, cbor: ptr UncheckedArray[uint8], len: csize_t
): LogosResult {.cdecl.} =
  inc applies
  doAssert cast[pointer](module) in contexts
  seenApply = @(cbor.toOpenArray(0, int(len) - 1))
  applyResult

proc reset() =
  initMode = imOk
  inits = 0
  destroys = 0
  applyResult = LogosResult()
  applies = 0
  seenApply = @[]
  outWasNull = false
  seenInput = default(LogosModuleInitInput)
  seenStateDir = ""

proc plainTable(
    module = "plain_consumer", name: pointer = cast[pointer](plainName)
): seq[(string, pointer)] =
  let c = projectModule(module)
  @[
    ("logos_" & c & "_MODULE_name", name),
    ("logos_" & c & "_MODULE_init", cast[pointer](plainInit)),
    ("logos_" & c & "_MODULE_destroy", cast[pointer](plainDestroy)),
  ]

proc without(t: seq[(string, pointer)], name: string): seq[(string, pointer)] =
  doAssert t.anyIt(it[0] == name), name
  t.filterIt(it[0] != name)

proc replaced(
    t: seq[(string, pointer)], name: string, p: pointer
): seq[(string, pointer)] =
  doAssert t.anyIt(it[0] == name), name
  t.mapIt(
    if it[0] == name:
      (name, p)
    else:
      it
  )

# Call-surface and async-descriptor variants for the meter's table.

proc garbageSurface(outLen: ptr csize_t): ptr uint8 {.cdecl.} =
  var bytes {.global.} = [0xA0'u8, 0xFF]
  outLen[] = 2
  addr bytes[0]

proc nullSurface(outLen: ptr csize_t): ptr uint8 {.cdecl.} =
  outLen[] = 7
  nil

proc emptySurface(outLen: ptr csize_t): ptr uint8 {.cdecl.} =
  var bytes {.global.} = [0xA0'u8]
  outLen[] = 0
  addr bytes[0]

proc sensorSurface(outLen: ptr csize_t): ptr uint8 {.cdecl.} =
  ## The sensor module's descriptor, offered under the meter's name.
  let f = cast[ModuleCallSurfaceFn](sensorModuleStaticSymbols().filterIt(
    it[0] == "logos_sensor_module_MODULE_call_surface"
  )[0][1])
  f(outLen)

proc submitOp(
    module: ptr LogosModuleContext, invocation: ptr LogosProviderInvocation
) {.cdecl, gcsafe, raises: [].} =
  discard

var
  goodAsync = LogosAsyncProviderApi(
    abiVersion: AsyncProviderAbiVersion,
    structSize: csize_t(sizeof(LogosAsyncProviderApi)),
    submit: submitOp,
  )
  badAsync = LogosAsyncProviderApi(
    abiVersion: 0, structSize: csize_t(sizeof(LogosAsyncProviderApi)), submit: submitOp
  )
  asyncCalls: int

proc goodAsyncApi(): ptr LogosAsyncProviderApi {.cdecl.} =
  inc asyncCalls
  addr goodAsync

proc badAsyncApi(): ptr LogosAsyncProviderApi {.cdecl.} =
  addr badAsync

proc nullAsyncApi(): ptr LogosAsyncProviderApi {.cdecl.} =
  nil

const
  meterName = "logos_meter_module_MODULE_name"
  meterSurface = "logos_meter_module_MODULE_call_surface"
  meterDispatchSym = "logos_meter_module_MODULE_dispatch"
  meterAsync = "logos_meter_module_MODULE_async_api"
  meterRead = "logos_meter_module_CALL_meter_Read"

proc realizeFails(
    r: Realizer,
    binding: string,
    entries: seq[(string, pointer)],
    module = "meter_module",
): LoaderError =
  r.registerStatic(binding, entries).tryGet
  let x = r.realize(staticRequest("i-" & binding, module, binding))
  doAssert x.isErr, binding & " was realized"
  x.error

# Static registration ----------------------------------------------------------------

suite "run.realizer: static registration (RUNTIME §2.3, §13.3) [IMPL]":
  test "[RUN-0079] [RUN-0745] the kit generates a complete registration table for each module":
    let t = meterModuleStaticSymbols()
    let names = t.mapIt(it[0])
    for s in ["name", "init", "destroy", "call_surface", "free", "dispatch"]:
      check ("logos_meter_module_MODULE_" & s) in names
    check meterRead in names
    check t.allIt(it[1] != nil)
    check checkStaticRegistration("meter", t).isOk
    check checkStaticRegistration("sensor", sensorModuleStaticSymbols()).isOk
    check checkStaticRegistration("shapes", shapesModuleStaticSymbols()).isOk

  test "[RUN-0748] empty tables, null addresses, duplicate names and duplicate binding identifiers are rejected":
    reset()
    check checkStaticRegistration("b", newSeq[(string, pointer)]()).isErr
    check checkStaticRegistration(
      "b", plainTable().replaced("logos_plain_consumer_MODULE_init", nil)
    ).isErr
    check checkStaticRegistration("b", plainTable() & plainTable()[0 .. 0]).isErr
    check checkStaticRegistration("", plainTable()).isErr
    check checkStaticRegistration('x'.repeat(129), plainTable()).isErr
    let r = fresh()
    check r.registerStatic("b", plainTable()).isOk
    check r.registerStatic("b", meterModuleStaticSymbols()).isErr
    # The existing registration is unchanged: it still realizes the consumer.
    check r.realize(staticRequest("i1", "plain_consumer", "b")).isOk
    check inits == 1

  test "[RUN-1084] malformed names, two module families and a missing unconditional symbol are rejected":
    let t = plainTable()
    for bad in [
      "plain_consumer_MODULE_init", "logos_plain_consumer_init",
      "logos_Plain_MODULE_init", "logos_plain_consumer_MODULE_start",
      "logos_plain_consumer_CALL_", "logos_plain_consumer_CALL_Meter_Read",
      "logos_plain__consumer_MODULE_free", "logos__MODULE_init",
    ]:
      checkpoint bad
      check checkStaticRegistration("b", t & @[(bad, cast[pointer](plainInit))]).isErr
    check checkStaticRegistration("b", t & meterModuleStaticSymbols()).isErr
    for s in ["name", "init", "destroy"]:
      checkpoint s
      check checkStaticRegistration("b", t.without("logos_plain_consumer_MODULE_" & s)).isErr
    # A canonical `_U` projection is one family.
    check checkStaticRegistration("b", plainTable("a__b_")).get.module == "a__b_"

  test "[RUN-0747] [RUN-1085] [RUN-0749] registration invokes no module code and keeps its own copy":
    reset()
    let r = fresh()
    var t = plainTable(name = cast[pointer](otherName))
    check r.registerStatic("b", t).isOk
    t.setLen(0) # the caller's table is gone
    check inits == 0 and destroys == 0
    # Only binding calls `_MODULE_name()`: here it does not match.
    check r.realize(staticRequest("i1", "plain_consumer", "b")).error.code ==
      lecAbiInvalid

# Binding --------------------------------------------------------------------------

suite "run.realizer: implementation binding (RUNTIME §1.2, §2.2-§2.4; LOADER §6) [IMPL]":
  test "[RUN-0055] [RUN-0058] [RUN-0069] [RUN-0078] [LDR-0160] a missing mandatory symbol is abi-invalid":
    let r = fresh()
    for s in ["name", "init", "destroy"]:
      checkpoint s
      # Through bindNative directly: registration already refuses these tables.
      let code = ModuleCode(
        kind: codeStatic,
        table: plainTable().without("logos_plain_consumer_MODULE_" & s).toTable,
      )
      let b = bindNative(code, "plain_consumer")
      check b.isErr and ("logos_plain_consumer_MODULE_" & s) in b.error
    check r.realizeFails(
      "no-dispatch", meterModuleStaticSymbols().without(meterDispatchSym)
    ).code == lecAbiInvalid

  test "[RUN-0057] [RUN-0196] [LDR-0100] a consumer-only module needs no provider symbol and has no call surface":
    reset()
    let r = fresh()
    r.registerStatic("plain", plainTable()).tryGet
    let x = r.realize(staticRequest("c1", "plain_consumer", "plain")).tryGet
    check not x.binding.provider
    check x.record.callSurface.isNone and x.record.status == rsActive

  test "[RUN-0070] [LDR-0072] [LDR-0019] _MODULE_name() must return the expected module name":
    let r = fresh()
    check r.realizeFails(
      "other", plainTable(name = cast[pointer](otherName)), "plain_consumer"
    ).code == lecAbiInvalid
    check r.realizeFails(
      "null", plainTable(name = cast[pointer](nullName)), "plain_consumer"
    ).code == lecAbiInvalid
    # A registration for one module cannot realize another.
    r.registerStatic("meter", meterModuleStaticSymbols()).tryGet
    let x = r.realize(staticRequest("s1", "sensor_module", "meter"))
    check x.error.code == lecAbiInvalid

  test "[RUN-0056] [RUN-0071] [RUN-0085] [LDR-0073] [RUN-1086] [IFC-0232] the call surface is validated and every per-method function required":
    let r = fresh()
    let t = meterModuleStaticSymbols()
    check r.realizeFails(
      "garbage", t.replaced(meterSurface, cast[pointer](garbageSurface))
    ).code == lecAbiInvalid
    check r.realizeFails("null", t.replaced(meterSurface, cast[pointer](nullSurface))).code ==
      lecAbiInvalid
    check r.realizeFails("empty", t.replaced(meterSurface, cast[pointer](emptySurface))).code ==
      lecAbiInvalid
    check r.realizeFails(
      "sensor", t.replaced(meterSurface, cast[pointer](sensorSurface))
    ).code == lecAbiInvalid
    let missing = r.realizeFails("no-read", t.without(meterRead))
    check missing.code == lecAbiInvalid and meterRead in missing.message
    let extra = r.realizeFails(
      "extra", t & @[("logos_meter_module_CALL_meter_Write", cast[pointer](plainInit))]
    )
    check extra.code == lecAbiInvalid

  test "[RUN-0787] [RUN-0788] [RUN-0789] [RUN-0790] [IFC-0747] the optional _MODULE_async_api descriptor is probed and validated":
    let r = fresh()
    let t = meterModuleStaticSymbols()
    check r.realizeFails("bad-async", t & @[(meterAsync, cast[pointer](badAsyncApi))]).code ==
      lecAbiInvalid
    r.registerStatic("null-async", t & @[(meterAsync, cast[pointer](nullAsyncApi))]).tryGet
    let a = r.realize(staticRequest("n1", "meter_module", "null-async")).tryGet
    check a.binding.asyncApi == nil
    check r.release(a.id, "n1").isOk
    r.registerStatic("good-async", t & @[(meterAsync, cast[pointer](goodAsyncApi))]).tryGet
    let b = r.realize(staticRequest("g1", "meter_module", "good-async")).tryGet
    check b.binding.asyncApi == addr goodAsync
    check r.release(b.id, "g1").isOk

  test "[RUN-0072] [RUN-0082] [RUN-0199] [LDR-0080] [RUN-1090] one binding serves every instance; each call gets its own context":
    asyncCalls = 0
    let r = fresh()
    r.registerStatic(
      "meter", meterModuleStaticSymbols() & @[(meterAsync, cast[pointer](goodAsyncApi))]
    ).tryGet
    let a = r.realize(staticRequest("m1", "meter_module", "meter")).tryGet
    let b = r.realize(staticRequest("m2", "meter_module", "meter")).tryGet
    check asyncCalls == 1 # bound once
    check a.binding == b.binding and a.context != b.context
    check a.context != nil and b.context != nil
    check meterCall(a, 3).response ==
      diag("{\"label\": \"ch3\", \"reading\": {\"value\": 30}}")
    check meterCall(b, 4).status.isOk
    check r.release(a.id, "m1").isOk and r.release(b.id, "m2").isOk

  when defined(windows):
    test "[IMPL-DECISION G743] a state directory that cannot be made private is realization-failed: the module is not initialized":
      proc run(cmd: string): bool =
        let (output, rc) = execCmdEx(cmd)
        checkpoint output
        rc == 0

      let r = fresh()
      r.registerStatic("meter", meterModuleStaticSymbols()).tryGet
      let root = work / "state"
      # One it makes itself is private, also where others may write (`D:\`).
      check r.realize(staticRequest("w1", "meter_module", "meter", Opt.some("w1"))).isOk
      var errBuf: array[256, char]
      check winCheckPrivateDir(cstring(root / "w1"), addr errBuf[0], cint(errBuf.len)) ==
        0
      # A junction: protecting it leaves the directory behind it as it is.
      createDir(work / "elsewhere")
      check run(
        "cmd /c mklink /J " & quoteShell(root / "w2") & " " &
          quoteShell(work / "elsewhere")
      )
      let j = r.realize(staticRequest("w2", "meter_module", "meter", Opt.some("w2")))
      check j.isErr and j.error.code == lecRealizationFailed
      check run("cmd /c rmdir " & quoteShell(root / "w2"))
      # Another principal's directory, whose DACL this user may not change. Only
      # an elevated process can make one; with SeRestore it could also change it.
      createDir(root / "w3")
      let user = getEnv("USERNAME")
      let w3 = quoteShell(root / "w3")
      # One entry first, then that entry replaced (`/grant:r` replaces one with
      # the same inheritance only). `/inheritance:r` alone is not enough: below a
      # directory with a CREATOR OWNER entry, as `D:\`, it leaves the creator's
      # entry, for an elevated process Administrators with every right.
      check winProtectPath(
        cstring(root / "w3"), 1'i32, addr errBuf[0], cint(errBuf.len)
      ) == 0
      check run("icacls " & w3 & " /grant:r " & quoteShell(user & ":(OI)(CI)(M)"))
      if run("icacls " & w3 & " /setowner *S-1-5-19"):
        check run("icacls " & w3) # its entries, shown if what follows fails
        check winDisableBackupPrivileges() == 0
        let o = r.realize(staticRequest("w3", "meter_module", "meter", Opt.some("w3")))
        check o.isErr and o.error.code == lecRealizationFailed
        check run("icacls " & w3 & " /setowner " & quoteShell(user))

var declaredRoots: seq[(Digest, int)]

proc declareStub(
    publishUserData: pointer,
    root: ptr ContractRoot,
    schema: ptr UncheckedArray[uint8],
    schemaLen: csize_t,
) {.cdecl, gcsafe, raises: [].} =
  {.cast(gcsafe).}:
    declaredRoots.add((Digest(root[]), int(schemaLen)))

suite "run.realizer: the publisher's contracts (INTERFACE l.3351; DECISIONS I106)":
  test "[TXT-0099] each contract the call surface exposes is declared before _MODULE_init can run":
    declaredRoots.setLen(0)
    let r = fresh()
    r.registerStatic("meter", meterModuleStaticSymbols()).tryGet
    var req = staticRequest("p1", "meter_module", "meter")
    req.services.declareContract = declareStub
    let step = r.begin(req).tryGet
    check step.kind == skBind
    let b = r.storeBinding(runBind(step.spec)).tryGet
    check declaredRoots.len == 0
    # `prepareInit` makes the input `_MODULE_init` needs; the declarations
    # come with it, so none can follow initialization.
    discard r.prepareInit(req, b).tryGet
    check declaredRoots.mapIt(it[0]) == providerRoots(b.contracts)
    check declaredRoots.allIt(it[1] > 0)
    # No hook (a Module Host, a test double): nothing to declare.
    declaredRoots.setLen(0)
    check declareContracts(InitServices(), b[]).isOk
    check declaredRoots.len == 0

# Realize --------------------------------------------------------------------------

# Dynamic libraries ----------------------------------------------------------------
#
# Built by the host's nim when the suite starts (not on a phone), and realized only by a
# build without `lcnDirectStaticOnly` (DECISIONS G900): a direct-static build skips each
# case of `direct_dynamic`.

let
  meterLib =
    when deviceTarget:
      ""
    else:
      buildKitLibrary("meter_impl.nim", "rzmeter")
  markerLib =
    when deviceTarget:
      ""
    else:
      buildKitLibrary("load_marker.nim", "rzmarker")

template dynamicTest(name: string, body: untyped) =
  ## A case that realizes `direct_dynamic`.
  test name:
    when deviceTarget or DirectStaticOnly:
      skipWithout "direct_dynamic, which a direct-static build refuses (G900), and module libraries the host's nim builds"
    else:
      body

proc digestOfFile(path: string): array[32, byte] =
  var h: Blake3Hasher
  h.init()
  let bytes = readFile(path)
  h.update(bytes.toOpenArrayByte(0, bytes.high))
  h.finish()

proc dynamicRequest(
    instance, module, path: string, hash: array[32, byte]
): RealizeRequest =
  RealizeRequest(
    moduleInstance: instance,
    descriptor: RealizationDescriptor(
      strategy: stDirectDynamic,
      module: module,
      artifact:
        ArtifactRecord(id: module, localPath: path, hash: hash, hashSuite: HashSuiteId),
    ),
    services: services(),
  )

suite "run.realizer: verified dynamic libraries (RUNTIME §2.1, §3.6; LOADER §3, §12) [IMPL]":
  dynamicTest "[LDR-0025] [LDR-0026] [LDR-0141] [RUN-0133] [RUN-0068] [RUN-0197] [RUN-0263] a verified copy in a private directory is mapped and bound":
    let r = fresh()
    let x = r.realize(
      dynamicRequest("d1", "meter_module", meterLib, digestOfFile(meterLib))
    ).tryGet
    check x.binding.provider
    check meterCall(x, 5).response ==
      diag("{\"label\": \"ch5\", \"reading\": {\"value\": 50}}")
    let dirs = toSeq(walkDirs(work / "lcn-artifacts-*"))
    check dirs.len == 1
    let copies = toSeq(walkFiles(dirs[0] / "*"))
    check copies.len == 1
    when defined(posix):
      check getFilePermissions(dirs[0]) == {fpUserRead, fpUserWrite, fpUserExec}
      check getFilePermissions(copies[0]) == {fpUserRead, fpUserExec}
    check digestOfFile(copies[0]) == digestOfFile(meterLib)
    # [RUN-0135] [RUN-0136] A second instance reuses the verified binding.
    let y = r.realize(
      dynamicRequest("d2", "meter_module", meterLib, digestOfFile(meterLib))
    ).tryGet
    check y.binding == x.binding and y.context != x.context
    check toSeq(walkFiles(dirs[0] / "*")).len == 1
    check r.release(x.id, "d1").isOk and r.release(y.id, "d2").isOk

  when defined(windows):
    dynamicTest "[IMPL-DECISION G753] below a directory others may change, the artifact directory and the staged copy give nobody else a right; the copy is mapped, and one that is not mapped is removed with its directory":
      let open = work / "open"
      createDir(open)
      # What `D:\` gives everything made below it.
      check execCmdEx(
        "icacls " & quoteShell(open) & " /grant *S-1-5-32-545:(OI)(CI)(M)"
      )[1] == 0
      var errBuf: array[256, char]
      proc privateErr(path: string, isDir: bool): string =
        let r =
          if isDir:
            winCheckPrivateDir(cstring(path), addr errBuf[0], cint(errBuf.len))
          else:
            winCheckPrivateFile(cstring(path), addr errBuf[0], cint(errBuf.len))
        if r < 0:
          $cast[cstring](addr errBuf[0])
        else:
          ""

      check "accessible to group or other" in privateErr(open, true)
      let r = newRealizer(open, Opt.some(open / "state"))
      let x = r.realize(
        dynamicRequest("o1", "meter_module", meterLib, digestOfFile(meterLib))
      ).tryGet
      check meterCall(x, 5).response ==
        diag("{\"label\": \"ch5\", \"reading\": {\"value\": 50}}")
      let dirs = toSeq(walkDirs(open / "lcn-artifacts-*"))
      check dirs.len == 1
      let copies = toSeq(walkFiles(dirs[0] / "*"))
      check copies.len == 1
      check privateErr(dirs[0], true) == ""
      check privateErr(copies[0], false) == ""
      check r.release(x.id, "o1").isOk
      # [I100] A new directory per call.
      let other = privateDir(open).tryGet
      check other != dirs[0] and privateErr(other, true) == ""
      let copy = stage(
        ArtifactRecord(
          id: "marker_module",
          localPath: markerLib,
          hash: digestOfFile(markerLib),
          hashSuite: HashSuiteId,
        ),
        other,
        "a1",
      ).tryGet
      check privateErr(copy, false) == ""
      removeDir(other)
      check not dirExists(other)

  dynamicTest "[LDR-0025] [LDR-0141] [RUN-0064] [RUN-0065] [RUN-0127] [RUN-0129] [RUN-0131] [PKG-0514] bytes that do not match the digest are never mapped":
    let marker = work / "marker"
    removeFile(marker)
    putEnv("LCN_LOAD_MARKER", marker)
    let r = fresh()
    var wrong = digestOfFile(markerLib)
    wrong[0] = wrong[0] xor 1
    let bad = r.realize(dynamicRequest("k1", "marker_module", markerLib, wrong))
    check bad.error.code == lecArtifactIntegrityFailed
    check markerLib notin bad.error.message
    check not fileExists(marker)
    # The same library with its own digest is mapped (its load-time code runs)
    # and then refused: it exports no module ABI.
    let good = r.realize(
      dynamicRequest("k1", "marker_module", markerLib, digestOfFile(markerLib))
    )
    check good.error.code == lecAbiInvalid
    check fileExists(marker)
    delEnv("LCN_LOAD_MARKER")

  dynamicTest "[RUN-0137] [RUN-0131] a changed digest pin is a fresh acceptance: the binding cached under the old pin is not used for it":
    let r = fresh()
    let pin = digestOfFile(meterLib)
    let x = r.realize(dynamicRequest("p1", "meter_module", meterLib, pin)).tryGet
    var changed = pin
    changed[0] = changed[0] xor 1
    let refused = r.realize(dynamicRequest("p2", "meter_module", meterLib, changed))
    check refused.error.code == lecArtifactIntegrityFailed
    check r.liveCount == 1
    # The old pin is still accepted, and its binding reused.
    let y = r.realize(dynamicRequest("p2", "meter_module", meterLib, pin)).tryGet
    check y.binding == x.binding
    check r.release(x.id, "p1").isOk and r.release(y.id, "p2").isOk

  dynamicTest "[LDR-0132] a missing artifact is artifact-unavailable and the message names no path":
    let r = fresh()
    let path = work / "missing" / "libnothing.so"
    let x =
      r.realize(dynamicRequest("u1", "meter_module", path, digestOfFile(meterLib)))
    check x.error.code == lecArtifactUnavailable
    check path notin x.error.message and work notin x.error.message

  dynamicTest "[IMPL-DECISION G1464] below names with accents, in the system's code page and outside every one of them, a library is staged and mapped":
    for name in ["José Núñez", "Дарья 名前"]:
      let dir = work / name
      createDir(dir)
      let source = dir / "meter" & LibraryExtension
      copyFile(meterLib, source)
      let r = newRealizer(dir)
      let x =
        r.realize(dynamicRequest("w1", "meter_module", source, digestOfFile(meterLib)))
      checkpoint(name & ": " & (if x.isErr: x.error.message else: "mapped"))
      check x.isOk
      if x.isOk:
        check r.release(x.get.id, "w1").isOk

  dynamicTest "[IMPL-DECISION G1464] [LDR-0132] a library that the platform refuses says why, without a host path":
    let dir = work / "no lib's"
    createDir(dir)
    let source = dir / "none" & LibraryExtension
    writeFile(source, "no library at all")
    let r = newRealizer(dir)
    let x =
      r.realize(dynamicRequest("n1", "meter_module", source, digestOfFile(source)))
    check x.isErr
    check x.error.code == lecArtifactUnavailable
    checkpoint(x.error.message)
    const Refused = "the platform loader refused the library: "
    check x.error.message.startsWith(Refused)
    check x.error.message.len > Refused.len + 10
    check work notin x.error.message and '/' notin x.error.message and
      '\\' notin x.error.message

  test "[IMPL-DECISION G1464] a Loader's message is UTF-8 whatever the library has for names, and is cut at a character":
    const
      Q = "\xEF\xBF\xBD" # U+FFFD
      Said = "undefined symbol: "
    for (name, given) in {
      "café": "café",
      "caf\xE9": "caf" & Q,
      "\xE9t\xE9": Q & "t" & Q,
      "a\xC3": "a" & Q, # a sequence that the end cuts
      "\xC0\xAF": Q & Q, # an overlong form
      "\xED\xA0\x80x": Q & Q & Q & "x", # half of a surrogate pair
      "\xF0\x9F\x90\xA7": "\xF0\x9F\x90\xA7",
      "": "",
    }:
      let said = loaderError(lecArtifactUnavailable, Said & name).message
      check said == Said & given
      check isValidUtf8(said.toOpenArrayByte(0, said.high))
    for pad in 0 .. 3:
      let said = loaderError(
        lecArtifactUnavailable, repeat('x', 508 + pad) & "\xE9" & repeat('y', 9)
      ).message
      check said.len <= 512 and said.len >= 508
      check isValidUtf8(said.toOpenArrayByte(0, said.high))

  test "[IMPL-DECISION G1464] [LDR-0132] what the platform loader says is given without its paths":
    const Lib = "/srv/José N/lcn-artifacts-1/7-x.so"
    for (said, given) in {
      Lib & ": undefined symbol: f": "7-x.so: undefined symbol: f",
      "libz.so.1: cannot open shared object file: No such file or directory":
        "libz.so.1: cannot open shared object file: No such file or directory",
      "/lib/libc.so.6: version `GLIBC_2.38' not found (required by " & Lib & ")":
        "... version `GLIBC_2.38' not found (required by 7-x.so)",
      "dlopen(" & Lib & ", 0x0006): tried: '" & Lib &
        "' (not a mach-o file), '/a b/c d' (no such file)":
        "dlopen(7-x.so, 0x0006): tried: '7-x.so' (not a mach-o file), '...' (no such file)",
    }:
      check withoutPaths(said, Lib) == given

  dynamicTest "[LDR-0144] [PKG-0220] [BCP-0049] [BCP-0050] [BCP-0081] a staging control it cannot establish is realization-failed; an unreadable source stays artifact-unavailable":
    # [SPEC LOADER l.625, l.619; C-08, I88] The private copy is the control that
    # maps the verified bytes without a path-replacement gap (l.214). Code runs
    # only from that verified copy, never from the source path (PKG-0220).
    when defined(posix):
      if geteuid() == 0:
        skip() # root writes through 0500
      else:
        let r = fresh()
        let before = toSeq(walkDirs(work / "lcn-artifacts-*"))
        let first = r.realize(
          dynamicRequest("c1", "meter_module", meterLib, digestOfFile(meterLib))
        ).tryGet
        var dir = ""
        for d in walkDirs(work / "lcn-artifacts-*"):
          if d notin before:
            dir = d
        check dir.len > 0
        # Another library needs another staged copy, which cannot be written.
        setFilePermissions(dir, {fpUserRead, fpUserExec})
        let refused = r.realize(
          dynamicRequest("c2", "marker_module", markerLib, digestOfFile(markerLib))
        )
        setFilePermissions(dir, {fpUserRead, fpUserWrite, fpUserExec})
        check refused.isErr
        check refused.error.code == lecRealizationFailed
        check markerLib notin refused.error.message and work notin refused.error.message
        # A source that cannot be read is still artifact-unavailable.
        let gone = r.realize(
          dynamicRequest(
            "c3",
            "marker_module",
            work / "gone" & LibraryExtension,
            digestOfFile(markerLib),
          )
        )
        check gone.error.code == lecArtifactUnavailable
        # The staging failure is not cached: once the control can be
        # established the library is staged and mapped, and refused only for
        # exporting no module ABI.
        let again = r.realize(
          dynamicRequest("c2", "marker_module", markerLib, digestOfFile(markerLib))
        )
        check again.error.code == lecAbiInvalid
        check r.release(first.id, "c1").isOk
    else:
      skip()

# Tests leave realizations active, and one fake returns a context with MODULE_ERROR
# that nothing may destroy. Their contexts are freed here, after every suite has run,
# so LeakSanitizer reports only leaks of the code under test.
for c in contexts:
  deallocShared(c)
contexts.setLen(0)
