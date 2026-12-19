## The build whose Module Loader realizes `direct_static` alone
## (`logos_core/directstatic`; DECISIONS G900), which Android and iOS builds are:
## what it advertises and refuses through the Loader's contract, through the
## engine for a module created at run time, and at `logos_runtime_create`.
##
## `test_direct_static.nims` turns the define on, so a desktop runs these cases too.
## No case builds or loads a library or starts a program.

import std/[atomics, monotimes, os, strutils, times, typedthreads]
import unittest2
import logos_sdk_common/testing/repopaths
import ../src/logos_core/directstatic
import ../src/logos_core/runtime/engine
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/cbor
import logos_sdk_common/codegen/common_types
import logos_sdk_common/commitment
import logos_sdk_common/iface/[accept, outcome, provider, surface]
import logos_sdk_common/pins
import logos_sdk_common/abi/host
from ../src/logos_core/runtime/artifact import ArtifactRecord
import ../src/logos_core/runtime/host_config
import ../src/logos_core/runtime/host_config_types
from ../src/logos_core/runtime/hostsup import newSupervisor
from ../src/logos_core/runtime/remotesup import RemoteHooks, newRemoteSupervisor
import ../src/logos_core/testing/loaderharness except
  codeOf, LogosNSRuntimeModuleProviderAddress, LogosNSRuntimeModuleInstanceAddress
import ../src/logos_core/testing/sanitizerenv
import logos_sdk_common/testing/kitruntime
import logos_sdk/testing/kitbuild
import logos_sdk/testing/fixtures/meter_impl
import logos_sdk/testing/generated/meter_module_calls

static:
  doAssert DirectStaticOnly, "test_direct_static builds with lcnDirectStaticOnly"

let
  repo = repoRoot(1)
  work = scratchBase(repo / "build") / "direct_static" / kitVariant
removeDir(work)
createDir(work)

include ./support/routefixture

let library = work / "meter.so" ## a file that is there, so nothing else can refuse it
writeFile(library, "no library")

# The Loader's contract ----------------------------------------------------------------

proc artifact(): LogosNSModuleLoaderArtifact =
  LogosNSModuleLoaderArtifact(id: "meter", local_path: library, hash: newSeq[byte](32))

proc dynamicDescriptor(): LogosNSModuleLoaderRealizationDescriptor =
  LogosNSModuleLoaderRealizationDescriptor(
    kind: LogosNSModuleLoaderRealizationDescriptorKind.Direct_dynamic,
    arm_Direct_dynamic: LogosNSModuleLoaderRealizationDescriptorARDirectDynamicMap(
      module: "meter_module", artifact: artifact()
    ),
  )

proc hostedDescriptor(): LogosNSModuleLoaderRealizationDescriptor =
  LogosNSModuleLoaderRealizationDescriptor(
    kind: LogosNSModuleLoaderRealizationDescriptorKind.Hosted_dynamic,
    arm_Hosted_dynamic: LogosNSModuleLoaderRealizationDescriptorARHostedDynamicMap(
      module: "meter_module",
      placement: LogosNSModuleLoaderHostedPlacement(
        kind: LogosNSModuleLoaderHostedPlacementKind.Process
      ),
      artifact: artifact(),
    ),
  )

proc staged(dir: string): seq[string] =
  ## The artifact directories a Loader made under `dir`.
  for (_, path) in walkDir(dir):
    if "lcn-artifacts-" in path:
      result.add(path)

suite "ldr.direct-static: the Loader of a direct-static build (LOADER §4, §6) [IMPL] [IMPL-DECISION G900]":
  test "[LDR-0030] [LDR-0033] [LDR-0035] list_capabilities names direct_static alone, wired with a Module Host or not":
    for hosted in [false, true]:
      var h = openHarness(
        @[checkStaticRegistration("meter", meterModuleStaticSymbols()).tryGet],
        work / "capabilities-" & $hosted,
        hosted = hosted,
      ).tryGet
      defer:
        h.close()
      let c = h.at.typed(
        "list_capabilities",
        LogosNSModuleLoaderListCapabilitiesRequest(),
        LogosNSModuleLoaderListCapabilitiesResponse,
      ).get.capabilities
      check c.direct_static == Opt.some(true)
      check c.direct_dynamic.isNone and c.hosted_dynamic.isNone
      check c.force_release.isNone

  test "[LDR-0067] [LDR-0068] [LDR-0142] realize answers unsupported-strategy to direct_dynamic and hosted_dynamic, and copies nothing; direct_static is realized":
    let dir = work / "realize"
    var h = openHarness(
      @[checkStaticRegistration("meter", meterModuleStaticSymbols()).tryGet],
      dir,
      hosted = true,
    ).tryGet
    defer:
      h.close()
    for (id, d) in [("d1", dynamicDescriptor()), ("h1", hostedDescriptor())]:
      let x = h.realizeAs(realizeRequest(id, d))
      check x.response.get.errorCode == Opt.some(lecUnsupportedStrategy)
      check x.phase == Opt.some(fpNone)
      check h.status(id).statusError == Opt.some(lecRealizationNotFound)
    check dir.staged.len == 0
    check h.realize("s1", "meter_module", "meter").response.get.active.isSome

  test "the realizer takes no other driver, and no supervisor is made":
    let r = newRealizer(work / "driver")
    for s in [stDirectDynamic, stHostedDynamic]:
      let x = r.registerDriver(StrategyDriver(strategy: s))
      check x.isErr and x.error == DirectStaticRule
    check newSupervisor(getAppFilename(), @SanitizerEnv).isNil
    check newRemoteSupervisor(getAppFilename(), work, @[], RemoteHooks()).isNil

# The engine ---------------------------------------------------------------------------

suite "run.direct-static: a module created at run time (RUNTIME §9.3) [IMPL] [IMPL-DECISION G900]":
  teardown:
    leftover()

  test "[LDR-0067] [RUN-1191] a created instance of another strategy fails its start with loader-unsupported-strategy; the Loader stays ready":
    # Such a declaration is refused at `logos_runtime_create`; this engine is opened
    # beside that check, with the programs' paths set too.
    var cfg = config()
    cfg.moduleHost = Opt.some(getAppFilename())
    for (module, strategy) in [
      ("meter_module", stDirectDynamic), ("sensor_module", stHostedDynamic)
    ]:
      var r = ModuleRecord(module: module, strategy: strategy)
      r.artifact = ArtifactRecord(id: "a", localPath: library, hashSuite: HashSuiteId)
      if strategy == stHostedDynamic:
        r.placement = "process"
      cfg.declarations.add(ModuleDeclaration(record: r))
    let e = fixtureEngine(cfg)
    let (_, rc) = e.startClient("c")
    for module in ["meter_module", "sensor_module"]:
      let made = rcCall(
          rc,
          "create_module",
          encode(
            LogosNSRuntimeControlCreateModuleRequest(
              module: module, request_key: module
            )
          ).tryGet,
        )
        .accepted(LogosNSRuntimeControlCreateModuleResponse)
      let v = e.start(made.instance).tryGet
      check v.state == msError
      check v.failure.get.classification == "loader-unsupported-strategy"
    check cfg.workDir.staged.len == 0
    check e.view(LoaderInstanceId).tryGet.state == msReady
    e.finish()

# The configuration --------------------------------------------------------------------

proc module(instance, name: string, i: LcnAppImplementation): LcnAppModule =
  LcnAppModule(instance: instance, module: name, implementation: i)

proc staticImpl(binding: string): LcnAppImplementation =
  LcnAppImplementation(
    kind: LcnAppImplementationKind.Direct_static,
    arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: binding),
  )

proc dynamicImpl(): LcnAppImplementation =
  LcnAppImplementation(
    kind: LcnAppImplementationKind.Direct_dynamic,
    arm_Direct_dynamic: LcnAppImplementationARDirectDynamicMap(
      artifact: LcnAppArtifact(id: "a", local_path: library, hash: newSeq[byte](32))
    ),
  )

proc hostedImpl(): LcnAppImplementation =
  LcnAppImplementation(
    kind: LcnAppImplementationKind.Process_hosted_dynamic,
    arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
      artifact: LcnAppArtifact(id: "a", local_path: library, hash: newSeq[byte](32))
    ),
  )

proc baseConfig(): LcnAppConfig =
  LcnAppConfig(
    runtime: LcnAppRuntime(work_dir: work / "w"),
    policy: LcnAppPolicy(),
    orchestration: "orch",
    modules: @[
      module("orch", "test_orchestrator", staticImpl("orchestrator")),
      module("meter-1", "meter_module", staticImpl("meter")),
    ],
  )

proc parse(c: LcnAppConfig): Result[HostConfig, ConfigError] =
  parseHostConfig(AppConfigFormat, encodeCbor(toCbor(c)))

proc rejects(r: Result[HostConfig, ConfigError], message: string): bool =
  if r.isOk:
    checkpoint "accepted"
    return false
  checkpoint r.error.message
  r.error.message == message

const Refused = " is refused: " & DirectStaticRule

suite "run.direct-static: logos_runtime_create (RUNTIME §13.3) [IMPL] [IMPL-DECISION G900]":
  test "the rule's text names the define":
    check "lcnDirectStaticOnly" in DirectStaticRule

  test "[RUN-0741] a module or a declaration of another strategy is refused, an artifact that is there too":
    check baseConfig().parse.isOk
    for (i, strategy) in [
      (dynamicImpl(), "direct_dynamic"), (hostedImpl(), "hosted_dynamic")
    ]:
      var c = baseConfig()
      c.modules.add(module("x-1", "probe_module", i))
      check c.parse.rejects("module instance x-1: " & strategy & Refused)
      c = baseConfig()
      c.declarations =
        Opt.some(@[LcnAppDeclaration(module: "probe_module", implementation: i)])
      check c.parse.rejects("declaration probe_module: " & strategy & Refused)

  test "[RUN-0741] module_host and remote_program are refused, whatever the path names":
    for path in [getAppFilename(), work / "missing"]:
      var c = baseConfig()
      c.runtime.module_host = Opt.some(path)
      check c.parse.rejects("module_host" & Refused)
      c = baseConfig()
      c.runtime.remote_program = Opt.some(path)
      check c.parse.rejects("remote_program" & Refused)

  test "[IMPL-DECISION G490] package_manager has no rule here: a marked direct_static one gets G490's own answer":
    var c = baseConfig()
    c.modules.add(module("pm", PackageManagerModule, staticImpl("pm")))
    check c.parse.isOk
    c.package_manager = Opt.some("pm")
    check c.parse.rejects(
      "package_manager must be a hosted_dynamic instance with placement process or sandbox"
    )

  test "[IMPL-DECISION G1320] host_groups is refused under -d:lcnDirectStaticOnly":
    var c = baseConfig()
    c.host_groups = Opt.some(
      @[
        LcnAppHostGroup(
          name: "ui",
          placement: "process",
          members: @[LcnAppHostGroupMember(module: "meter_module")],
        )
      ]
    )
    check c.parse.rejects("host_groups" & Refused)
