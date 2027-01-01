## Package-backed module selection and Runtime handoff (Tier 5 step 5-8; Batch D:
## D1, D2 / TF-44, D3, D4, D7, D8; RUNTIME §8, §9.3; PACKAGE MANAGER §12).
##
## Covers:
## - Independent handoff verification (`runtime/handoffcheck.nim`) and D2 comparison matrix;
## - Configured form (a), configured declaration form (a2), and runtime pin form (b);
## - Real hosted Package Manager + signed LGX packages containing real compiled `meter_impl`
##   binaries, realized inside real `logos-module-host` processes;
## - Restart & recovery D2 verification (unchanged, signer rotation under equal commitment
##   retaining original signer, differing commitment/declaration, removed package, revoked signer);
## - Contract verification at bind (`primary_contract`, `implements`, `extends`);
## - Upgrades under package pins (installing v2 leaves v1 intact; pin change refused; replacement
##   instance + `state_transfers` succeeds);
## - Capability Authority policy (`packages: [...]` and `signers: [...]` live policy facts
##   [PKG-0423, RUN-0996], `ModuleExecutionScope` carries `package`/`version`/`artifact`,
##   `default_package_permissions`, `runtimeSetOnRetire`,
##   `runtimeIssueProtectedGrant` / `runtimeRevokeProtectedGrant`).

import std/[atomics, monotimes, os, sequtils, strutils, times]
import unittest2
import logos_sdk_common/testing/repopaths
import
  ../src/logos_core/runtime/
    [dcache, engine, handoffcheck, host, host_config, routes, store]
from ../src/logos_core/runtime/stateadmin import purgeState
import ../src/logos_core/runtime/host_config_types except
  LcnAuthorityPolicy, LcnAuthorityPolicyAuditMap,
  LcnApModuleExecutionActionsLIChoiceKind, LcnApActionKind
import ../src/logos_core/pm/logos_package_manager_types as pm_types
import ../src/logos_core/transport/io/api
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/cbor
import logos_sdk_common/codegen/common_types
import logos_sdk_common/commitment
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/[accept, outcome, provider, surface]
import logos_sdk_common/pins
import logos_sdk_common/testing/[kitruntime, specdata, testdirs, tunerconfig]
import logos_sdk/testing/kitbuild
import logos_sdk/testing/fixtures/meter_impl
import logos_sdk/testing/generated/meter_module_calls
import logos_sdk_common/contracts/generated/lcn_storage_fetch_root
import ../src/logos_core/pins as core_pins
import ../src/logos_core/authority/provider except
  LogosNSRuntimeModuleInstanceAddress, LogosNSRuntimeModuleInstanceId,
  LogosNSRuntimeModuleName, LogosNSRuntimeModuleProviderAddress,
  LogosNSRuntimeModuleProviderId, LogosNSRuntimeModuleStateAssignmentId,
  LogosNSRuntimeRouteId, LogosNSRuntimeRuntimeInstanceId
import ../src/logos_core/testing/authfixture except
  LogosNSRuntimeModuleInstanceAddress, LogosNSRuntimeModuleInstanceId,
  LogosNSRuntimeModuleName, LogosNSRuntimeModuleProviderAddress,
  LogosNSRuntimeModuleProviderId, LogosNSRuntimeModuleStateAssignmentId,
  LogosNSRuntimeRouteId, LogosNSRuntimeRuntimeInstanceId
from ../src/logos_core/permissions import HostAmbient, profileV1

let
  repo = repoRoot(1)
  work = scratchBase(repo / "build") / "package-selection" / kitVariant
  cfgTypesDoc = mirror("CFG/9.configuration-types.cddl")
removeDir(work)
createDir(work)

include ./support/routefixture

# Unit tests (platform-independent) ----------------------------------------------------

proc fillBytes(n: int, b: byte): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n:
    result[i] = b

proc onRetireCb(data: pointer, instance: string) {.nimcall, gcsafe, raises: [].} =
  discard instance
  let cnt = cast[ptr Atomic[int]](data)
  discard cnt[].fetchAdd(1)

proc sampleHandoffResp(
    pkg = "logos.meter",
    ver = "1.0.0",
    module = "meter_module",
    artId = "meter",
    localPath = "/abs/path/libmeter.so",
    artHash = fillBytes(32, 0x42'u8),
    valRootByte = 0x99'u8,
    pubByte = 0xAA'u8,
    reasonText = "needs host ambient",
    withConfig = false,
    change: proc(h: var pm_types.LogosNSPackageManagerRuntimeHandoff) = nil,
): seq[byte] =
  ## A handoff response; `change` edits the handoff last.
  var h = pm_types.LogosNSPackageManagerRuntimeHandoff(
    signer: pm_types.LogosNSPackageManagerPackageSigner(
      profile: PackageSigningProfileId,
      public_key: fillBytes(PackageSignerKeyBytes, pubByte),
    ),
    module: module,
    package: pm_types.LogosNSPackageManagerPackageIdentity(package: pkg, version: ver),
    artifact: pm_types.LogosNSPackageManagerRuntimeArtifact(
      id: artId, local_path: localPath, hash: artHash, hash_suite: HashSuiteId
    ),
    manifest_commitment: pm_types.LogosNSPackageManagerManifestCommitment(
      commitment_model: CommitmentModelId,
      schema_root: fillBytes(32, 0x11'u8),
      schema_subtree_root: fillBytes(32, 0x22'u8),
      value_root: fillBytes(32, valRootByte),
      hash_profile: HashProfileId,
      hash_suite: HashSuiteId,
    ),
    primary_contract: Opt.some(
      pm_types.SchemaCommitment(
        commitment_model: CommitmentModelId,
        schema_root: @meterRoot,
        hash_profile: HashProfileId,
        hash_suite: HashSuiteId,
      )
    ),
    requires: Opt.some(
      @[
        pm_types.LogosNSPackageManifestProviderRequirement(
          contract: pm_types.SchemaCommitment(
            commitment_model: CommitmentModelId,
            schema_root: fillBytes(32, 0x77'u8),
            hash_profile: HashProfileId,
            hash_suite: HashSuiteId,
          ),
          cardinality: pm_types.LogosNSPackageManifestProviderRequirementCardinalityChoice(
            kind:
              pm_types.LogosNSPackageManifestProviderRequirementCardinalityChoiceKind.Single
          ),
        )
      ]
    ),
    requested_permissions: Opt.some(
      @[
        pm_types.LogosNSPackageManifestRequestedPermission(
          permission: "host-ambient",
          constraints: encodeCbor(cborMap()),
          reason: Opt.some(reasonText),
        )
      ]
    ),
  )
  if withConfig:
    let (sr, sub) = rootsOf(tunerDocument, TunerRoot)
    h.configuration = Opt.some(
      pm_types.LogosNSModuleConfigurationConfigurationDeclaration(
        schema: pm_types.LogosNSModuleConfigurationSchemaBinding(
          document: tunerDocument,
          root: TunerRoot,
          schema_commitment: pm_types.LogosNSModuleConfigurationSchemaCommitment(
            commitment_model: CommitmentModelId,
            schema_root: sr,
            schema_subtree_root: sub,
            hash_profile: HashProfileId,
            hash_suite: HashSuiteId,
          ),
        ),
        default_value: Opt.some(tunerValue()),
      )
    )
  if change != nil:
    change(h)
  let resp = pm_types.LogosNSPackageManagerGetRuntimeHandoffResponse(
    kind: pm_types.LogosNSPackageManagerGetRuntimeHandoffResponseKind.Map_handoff,
    arm_Map_handoff:
      pm_types.LogosNSPackageManagerGetRuntimeHandoffResponseARMapHandoffMap(handoff: h),
  )
  pm_types.encode(resp).tryGet

suite "run.pkg-selection.unit: handoffcheck validation and D2 comparison matrix":
  test "[PKG-0335] [PKG-0338] [PKG-0345] [PKG-0354] [RUN-1023] [RUN-1024] [RUN-1025] verifyHandoff independently validates every field":
    let pin = PackagePin(package: "logos.meter", version: "1.0.0")
    let okOutcome = CallOutcome(ok: true, result: sampleHandoffResp(withConfig = true))
    let v =
      verifyHandoff(okOutcome, pin, "meter_module", "process", Opt.some("s1")).tryGet
    check v.record.strategy == stHostedDynamic
    check v.record.placement == "process"
    # [G992; Track B] The declared placement is the record's; nothing else is.
    check verifyHandoff(okOutcome, pin, "meter_module", "sandbox", Opt.some("s1")).tryGet.record.placement ==
      "sandbox"
    for bad in ["", "container", "host-ambient"]:
      let r = verifyHandoff(okOutcome, pin, "meter_module", bad, Opt.some("s1"))
      check r.isErr and r.error.kind == hfInvalid
    check v.record.artifact.id == "meter"
    check v.record.artifact.localPath == "/abs/path/libmeter.so"
    check v.record.primaryContract == Opt.some(meterRoot)
    check v.record.requires.len == 1 # advisory preserved
    check v.record.requestedPermissions.len == 1
    check v.record.requestedPermissions[0].reason == Opt.some("needs host ambient")
    check v.configuration.isSome
    check v.record.configuration == Opt.some(v.configuration.get.digest)
    check v.selection.package == "logos.meter"
    check v.selection.version == "1.0.0"

    # Transport / not-ready failure -> hfNotReady.
    let nr = verifyHandoff(
      CallOutcome(
        ok: false,
        failure: InvocationFailure(code: ecNotReady, message: Opt.some("pending")),
      ),
      pin,
      "meter_module",
      "process",
    )
    check nr.isErr and nr.error.kind == hfNotReady

    # Typed PM error refusal -> hfRefused with code text.
    let pmErrBytes = pm_types.encode(
      pm_types.LogosNSPackageManagerGetRuntimeHandoffResponse(
        kind: pm_types.LogosNSPackageManagerGetRuntimeHandoffResponseKind.Map_error,
        arm_Map_error: pm_types.LogosNSPackageManagerGetRuntimeHandoffResponseARMapErrorMap(
          error: pm_types.LogosNSPackageManagerPackageError(
            code: pm_types.LogosNSPackageManagerPackageErrorCode(
              kind:
                pm_types.LogosNSPackageManagerPackageErrorCodeKind.Package_not_installed
            ),
            message: Opt.some("not installed"),
          )
        ),
      )
    ).tryGet
    let rf = verifyHandoff(
      CallOutcome(ok: true, result: pmErrBytes), pin, "meter_module", "process"
    )
    check rf.isErr and rf.error.kind == hfRefused
    check rf.error.pmCode == Opt.some("package-not-installed")

    # Wrong version or package refused (RUN-1023..1025).
    let wrongVer = verifyHandoff(
      CallOutcome(ok: true, result: sampleHandoffResp(ver = "2.0.0")),
      pin,
      "meter_module",
      "process",
    )
    check wrongVer.isErr and wrongVer.error.kind == hfInvalid

    let wrongPkg = verifyHandoff(
      CallOutcome(ok: true, result: sampleHandoffResp(pkg = "logos.other")),
      pin,
      "meter_module",
      "process",
    )
    check wrongPkg.isErr and wrongPkg.error.kind == hfInvalid

    # Reserved logos_ module name refused.
    let sysMod = verifyHandoff(
      CallOutcome(ok: true, result: sampleHandoffResp(module = "logos_evil")),
      pin,
      "logos_evil",
      "process",
    )
    check sysMod.isErr and sysMod.error.kind == hfInvalid

    # Relative local_path refused (PKG-0354).
    let relPath = verifyHandoff(
      CallOutcome(ok: true, result: sampleHandoffResp(localPath = "rel/libmeter.so")),
      pin,
      "meter_module",
      "process",
    )
    check relPath.isErr and relPath.error.kind == hfInvalid

    # Provisioned configuration for a module without configuration refused.
    let noCfgProv = verifyHandoff(
      CallOutcome(ok: true, result: sampleHandoffResp(withConfig = false)),
      pin,
      "meter_module",
      "process",
      provisioned = Opt.some(tunerValue()),
    )
    check noCfgProv.isErr and noCfgProv.error.kind == hfInvalid

  test "[PKG-0345] a configuration declaration with a wrong schema root, subtree root, document or default value is refused, and so is a provisioned value outside the root":
    let pin = PackagePin(package: "logos.meter", version: "1.0.0")
    type Handoff = pm_types.LogosNSPackageManagerRuntimeHandoff
    proc refusal(
        change: proc(h: var Handoff), provisioned = Opt.none(seq[byte])
    ): string =
      let r = verifyHandoff(
        CallOutcome(
          ok: true, result: sampleHandoffResp(withConfig = true, change = change)
        ),
        pin,
        "meter_module",
        "process",
        provisioned = provisioned,
      )
      if r.isOk:
        return "accepted"
      check r.error.kind == hfInvalid
      r.error.reason

    const Refused = "handoff configuration was not accepted"
    check refusal(
      proc(h: var Handoff) =
        discard
    ) == "accepted"
    check refusal(
      proc(h: var Handoff) =
        h.configuration.get.schema.schema_commitment.schema_root[0] =
          h.configuration.get.schema.schema_commitment.schema_root[0] xor 1
    )
      .startsWith(Refused)
    check refusal(
      proc(h: var Handoff) =
        h.configuration.get.schema.schema_commitment.schema_subtree_root[0] =
          h.configuration.get.schema.schema_commitment.schema_subtree_root[0] xor 1
    )
      .startsWith(Refused)
    check refusal(
      proc(h: var Handoff) =
        h.configuration.get.schema.document.add("\nother = tstr\n")
    )
      .startsWith(Refused)
    check refusal(
      proc(h: var Handoff) =
        h.configuration.get.default_value = Opt.some(encodeCbor(cborMap()))
    )
      .startsWith(Refused)
    check refusal(
      proc(h: var Handoff) =
        discard,
      Opt.some(encodeCbor(cborMap())),
    )
      .startsWith(Refused)
    check refusal(
      proc(h: var Handoff) =
        discard,
      Opt.some(tunerValue()),
    ) == "accepted"

  test "[PKG-0347] the record has the handoff's contracts, requirements and requested permissions and no other":
    func commitment(b: byte): pm_types.SchemaCommitment =
      pm_types.SchemaCommitment(
        commitment_model: CommitmentModelId,
        schema_root: fillBytes(32, b),
        hash_profile: HashProfileId,
        hash_suite: HashSuiteId,
      )

    func root(b: byte): Digest =
      for x in result.mitems:
        x = b

    let pin = PackagePin(package: "logos.meter", version: "1.0.0")
    let bare = verifyHandoff(
      CallOutcome(
        ok: true,
        result: sampleHandoffResp(
          change = proc(h: var pm_types.LogosNSPackageManagerRuntimeHandoff) =
            h.primary_contract = Opt.none(pm_types.SchemaCommitment)
            h.requires = Opt.none(h.requires.T)
            h.requested_permissions = Opt.none(h.requested_permissions.T)
        ),
      ),
      pin,
      "meter_module",
      "process",
    ).tryGet.record
    check bare.primaryContract.isNone
    check bare.implements.len == 0 and bare.extends.len == 0
    check bare.requires.len == 0 and bare.requestedPermissions.len == 0
    let full = verifyHandoff(
      CallOutcome(
        ok: true,
        result: sampleHandoffResp(
          change = proc(h: var pm_types.LogosNSPackageManagerRuntimeHandoff) =
            h.implements = Opt.some(@[commitment(1), commitment(2)])
            h.extends = Opt.some(@[commitment(3)])
        ),
      ),
      pin,
      "meter_module",
      "process",
    ).tryGet.record
    check full.primaryContract == Opt.some(meterRoot)
    check full.implements == @[root(1), root(2)]
    check full.extends == @[root(3)]
    check full.requires ==
      @[ProviderRequirement(contract: root(0x77), cardinality: cardSingle)]
    check full.requestedPermissions ==
      @[
        RequestedPermission(
          permission: "host-ambient",
          constraints: encodeCbor(cborMap()),
          reason: Opt.some("needs host ambient"),
        )
      ]

  test "[PKG-0335] [PKG-0627] matchesRetainedHandoff D2 comparison matrix (owner row 38)":
    let pin = PackagePin(package: "logos.meter", version: "1.0.0")
    let base = verifyHandoff(
      CallOutcome(ok: true, result: sampleHandoffResp()), pin, "meter_module", "process"
    ).tryGet

    # Exact match succeeds.
    check matchesRetainedHandoff(
      base.record, base.selection, base.record, base.selection
    ).isOk

    # local_path change only succeeds.
    let moved = verifyHandoff(
      CallOutcome(
        ok: true, result: sampleHandoffResp(localPath = "/other/path/libmeter.so")
      ),
      pin,
      "meter_module",
      "process",
    ).tryGet
    check matchesRetainedHandoff(
      base.record, base.selection, moved.record, moved.selection
    ).isOk

    # Signer rotation with equal manifest_commitment succeeds (owner row 38).
    let rotated = verifyHandoff(
      CallOutcome(ok: true, result: sampleHandoffResp(pubByte = 0xBB'u8)),
      pin,
      "meter_module",
      "process",
    ).tryGet
    check matchesRetainedHandoff(
      base.record, base.selection, rotated.record, rotated.selection
    ).isOk

    # Permission reason text only differs -> succeeds (PKG-0335).
    let diffReason = verifyHandoff(
      CallOutcome(
        ok: true, result: sampleHandoffResp(reasonText = "updated explanation")
      ),
      pin,
      "meter_module",
      "process",
    ).tryGet
    check matchesRetainedHandoff(
      base.record, base.selection, diffReason.record, diffReason.selection
    ).isOk

    # Differing manifest_commitment fails.
    let diffCommit = verifyHandoff(
      CallOutcome(ok: true, result: sampleHandoffResp(valRootByte = 0x88'u8)),
      pin,
      "meter_module",
      "process",
    ).tryGet
    check matchesRetainedHandoff(
      base.record, base.selection, diffCommit.record, diffCommit.selection
    ).isErr

    # Differing artifact hash fails.
    let diffHash = verifyHandoff(
      CallOutcome(ok: true, result: sampleHandoffResp(artHash = fillBytes(32, 0x55'u8))),
      pin,
      "meter_module",
      "process",
    ).tryGet
    check matchesRetainedHandoff(
      base.record, base.selection, diffHash.record, diffHash.selection
    ).isErr

    # Differing artifact id fails.
    let diffArtId = verifyHandoff(
      CallOutcome(ok: true, result: sampleHandoffResp(artId = "meter-alt")),
      pin,
      "meter_module",
      "process",
    ).tryGet
    check matchesRetainedHandoff(
      base.record, base.selection, diffArtId.record, diffArtId.selection
    ).isErr

    # Differing declaration (configuration added) fails.
    let diffCfg = verifyHandoff(
      CallOutcome(ok: true, result: sampleHandoffResp(withConfig = true)),
      pin,
      "meter_module",
      "process",
    ).tryGet
    check matchesRetainedHandoff(
      base.record, base.selection, diffCfg.record, diffCfg.selection
    ).isErr

  test "[PKG-0423] [RUN-0996] DecisionCache.dropInstance evicts consumer, target, and backing provider entries":
    var cache: DecisionCache
    let validUntil = Opt.some(10_000'u64)
    let kConsumer = cacheKey(1'u64, @[1'u8])
    let kTarget = cacheKey(1'u64, @[2'u8])
    let kProvider = cacheKey(1'u64, @[3'u8])
    let kOther = cacheKey(1'u64, @[4'u8])
    cache.put(
      kConsumer,
      AuthzAnswer(
        outcome: azAllow,
        validUntil: validUntil,
        request: AuthzRequest(consumer: "m1", provider: "p-other"),
      ),
      10_000'i64,
    )
    cache.put(
      kTarget,
      AuthzAnswer(
        outcome: azAllow,
        validUntil: validUntil,
        request: AuthzRequest(consumer: "c1", instance: "m1"),
      ),
      10_000'i64,
    )
    cache.put(
      kProvider,
      AuthzAnswer(
        outcome: azAllow,
        validUntil: validUntil,
        request: AuthzRequest(consumer: "c1", provider: "p-m1"),
      ),
      10_000'i64,
    )
    cache.put(
      kOther,
      AuthzAnswer(
        outcome: azAllow,
        validUntil: validUntil,
        request: AuthzRequest(consumer: "c1", instance: "m2", provider: "p-m2"),
      ),
      10_000'i64,
    )
    check cache.len == 4
    cache.dropInstance("m1", "p-m1")
    check cache.len == 1
    check cache.get(kConsumer, 1'u64, 1'i64).isNone
    check cache.get(kTarget, 1'u64, 1'i64).isNone
    check cache.get(kProvider, 1'u64, 1'i64).isNone
    check cache.get(kOther, 1'u64, 1'i64).isSome

# End-to-end POSIX hosted Package Manager + Module Host + CA tests ---------------------

when defined(posix):
  import
    ./support/lgxbuild,
    ../src/logos_core/testing/
      [modulehostbuild, pmbuild, pmfixture, sanitizerenv, shortdir]
  import ../src/logos_core/pm/input_types
  from ../src/logos_core/runtime/hostlock import closeLock, loTaken, takeHostLock
  from std/posix import EACCES, EPERM, geteuid
  from ./support/fakeca import nil
  from ../src/logos_core/sandbox import
    sandboxCapabilities, sandboxSupported, setSandboxUnsupportedForTests
  from logos_sdk/testing/generated/fetch_fake_module_calls import
    invoke, FetchFakeSetReadinessRequest, FetchFakeSetReadinessRequestReadinessChoice,
    FetchFakeSetReadinessRequestReadinessChoiceKind

  const
    Answer = 60 * Slow
    PmModule = "logos_package_manager"
    MeterModule = "meter_module"
    Hosts = [
      ("linux-x86_64", "linux", "x86_64"),
      ("linux-aarch64", "linux", "aarch64"),
      ("darwin-aarch64", "darwin", "aarch64"),
      ("darwin-x86_64", "darwin", "x86_64"),
    ]
    ThisSystem =
      (when defined(macosx): "darwin-" else: "linux-") &
      (when defined(arm64): "aarch64" else: "x86_64")

  let
    hostProgram = moduleHostProgram()
    fakeLib = buildKitLibrary("fetch_fake_impl.nim", "psfake")
    meterLib = buildKitLibrary("meter_impl.nim", "psmeter")
    tunerLib = buildKitLibrary("tuner_impl.nim", "pstuner")
    probeLib = buildKitLibrary("probe_impl.nim", "psprobe")
    # [G992] The OS sandbox probe (`tests/kit/sandbox_probe_impl.nim`) as a package.
    sbProbeLib = buildKitLibrary("sandbox_probe_impl.nim", "pssbprobe")
    pmLib = pmLibrary()
    shortBase = makeShortBase("lcnps", "/e999/12345678/logos_package_manager.sock")
    contractDoc = readFile(sdkContractDir / "lcn_storage_fetch.cddl")
    fakeSet = acceptContractSet(
      readFile(fixtureDir / "fetch_fake_module.cddl"), [contractDoc]
    ).tryGet
    fakeRoot = fakeSet.primary.root
    fakeSchema = encodeCbor(schemaResponse(fakeSet, fakeRoot).tryGet)
    tunerSet = acceptContractSet(readFile(fixtureDir / "tuner_module.cddl")).tryGet
    tunerRoot = tunerSet.primary.root
    pmSet = acceptContractSet(
      core_pins.PackageManagerContractDocument,
      [],
      [core_pins.PackageManifestDocument, cfgTypesDoc],
      AcceptOptions(system: true),
    ).tryGet
    pmRoot = pmSet.primary.root
    pmSchema = encodeCbor(schemaResponse(pmSet, pmRoot).tryGet)
    caDocs = caDocuments()
    caSet = acceptContractSet(
      caDocs[0], caDocs[1], caDocs[2], AcceptOptions(system: true)
    ).tryGet
    caRoot = caSet.primary.root
    caSchema = encodeCbor(schemaResponse(caSet, caRoot).tryGet)

  proc asRoot(): bool =
    geteuid() == 0

  proc digestOf(path: string): array[32, byte] =
    let bytes = readFile(path)
    blake3(bytes.toOpenArrayByte(0, bytes.high))

  proc fileBytes(path: string): seq[byte] =
    let s = readFile(path)
    result = newSeq[byte](s.len)
    if s.len > 0:
      copyMem(addr result[0], unsafeAddr s[0], s.len)

  let
    fakeDigest = digestOf(fakeLib)
    meterDigest = digestOf(meterLib)
    pmDigest = digestOf(pmLib)
    meterBytes = fileBytes(meterLib)
    fakeBytes = fileBytes(fakeLib)
    tunerBytes = fileBytes(tunerLib)
    probeBytes = fileBytes(probeLib)
    sbProbeBytes = fileBytes(sbProbeLib)
    (orgKey1, orgPub1) = testKey(11)
    (orgKey2, orgPub2) = testKey(22)

  proc buildModulePackage(
      name, version, modName, artId: string,
      binBytes: seq[byte],
      kid: string,
      key: SecretKey,
      primary = Opt.some(meterRoot),
      extraExtends: seq[Digest] = @[],
      withConfig = false,
      extraData = "",
      implements: seq[Digest] = @[],
      requests = true,
      others: seq[seq[byte]] = @[],
  ): seq[byte] =
    ## Builds a real signed LGX package with `binBytes` in this system's variant. The
    ## others hold a few bytes: a sanitizer's library is over 5 MB packed, and with four
    ## of them each call to the Package Manager fetched and checked 21 MB. With `others`
    ## they hold those libraries.
    ## Without `requests` its manifest requests no permission.
    let binRel =
      when defined(macosx):
        "lib/lib" & artId & ".dylib"
      else:
        "lib/lib" & artId & ".so"
    var modEntries = @[(cbor("module"), cbor(modName)), (cbor("artifact"), cbor(artId))]
    if primary.isSome:
      modEntries.add((cbor("primary_contract"), commitmentValue(@(primary.get))))
    if implements.len > 0:
      var roots: seq[CborValue]
      for d in implements:
        roots.add(commitmentValue(@d))
      modEntries.add((cbor("implements"), CborValue(kind: ckArray, items: roots)))
    if extraExtends.len > 0:
      var exts: seq[CborValue]
      for d in extraExtends:
        exts.add(commitmentValue(@d))
      modEntries.add((cbor("extends"), CborValue(kind: ckArray, items: exts)))
    # Advisory requires for an absent contract (PKG-0338, D3): must never block.
    modEntries.add(
      (
        cbor("requires"),
        cborArray(
          cborMap(
            (cbor("contract"), commitmentValue(0x66'u8)),
            (cbor("cardinality"), cbor("single")),
          )
        ),
      )
    )
    # Requested permission with explanatory reason (PKG-0335).
    if requests:
      modEntries.add(
        (
          cbor("requested_permissions"),
          cborArray(
            cborMap(
              (cbor("permission"), cbor("host-ambient")),
              (cbor("constraints"), cbor(encodeCbor(cborMap()))),
              (cbor("reason"), cbor("telemetry reading")),
            )
          ),
        )
      )
    proc binary(bytes: seq[byte]): CborValue =
      cborMap(
        (cbor("id"), cbor(artId)),
        (cbor("kind"), cbor("module-binary")),
        (cbor("path"), cbor(binRel)),
        (cbor("hash"), cbor(blake3(bytes))),
      )

    var artList = @[binary(binBytes)]
    var vFiles = @[(binRel, binBytes)]
    if withConfig:
      let spec = tunerSpec()
      let schemaBytes = bytesOf(spec.schema)
      let defaultBytes = spec.default.get
      let (sr, _) = rootsOf(spec.schema, spec.root)
      modEntries.add(
        (
          cbor("configuration"),
          cborMap(
            (cbor("schema_artifact"), cbor(artId & "-config")),
            (cbor("root"), cbor(spec.root)),
            (cbor("schema_commitment"), commitmentValue(sr)),
            (cbor("default_artifact"), cbor(artId & "-defaults")),
          ),
        )
      )
      artList.add(
        cborMap(
          (cbor("id"), cbor(artId & "-config")),
          (cbor("kind"), cbor("schema")),
          (cbor("path"), cbor("schema/cfg.cddl")),
          (cbor("hash"), cbor(blake3(schemaBytes))),
        )
      )
      artList.add(
        cborMap(
          (cbor("id"), cbor(artId & "-defaults")),
          (cbor("kind"), cbor("data")),
          (cbor("path"), cbor("data/defaults.cbor")),
          (cbor("hash"), cbor(blake3(defaultBytes))),
        )
      )
      vFiles.add(("schema/cfg.cddl", schemaBytes))
      vFiles.add(("data/defaults.cbor", defaultBytes))
    if extraData.len > 0:
      let dbytes = bytesOf(extraData)
      artList.add(
        cborMap(
          (cbor("id"), cbor("zz-extra")),
          (cbor("kind"), cbor("data")),
          (cbor("path"), cbor("data/extra.bin")),
          (cbor("hash"), cbor(blake3(dbytes))),
        )
      )
      vFiles.add(("data/extra.bin", dbytes))

    # Artifacts must be strictly increasing by id (PM §4).
    var variants: seq[CborValue]
    var dirs: seq[(string, seq[(string, seq[byte])])]
    var other = 0
    for (vid, osName, archName) in Hosts:
      var library = binBytes
      if vid != ThisSystem:
        library =
          if others.len > 0:
            others[other]
          else:
            bytesOf("no library for " & vid)
        inc other
      artList[0] = binary(library)
      vFiles[0][1] = library
      variants.add(
        cborMap(
          (cbor("id"), cbor(vid)),
          (
            cbor("platform"),
            cborMap((cbor("os"), cbor(osName)), (cbor("architecture"), cbor(archName))),
          ),
          (cbor("artifacts"), CborValue(kind: ckArray, items: artList)),
        )
      )
      dirs.add((vid, vFiles))

    let manifestVal = cborMap(
      (cbor("package"), cbor(name)),
      (cbor("version"), cbor(version)),
      (cbor("modules"), cborArray(CborValue(kind: ckMap, entries: modEntries))),
      (cbor("variants"), CborValue(kind: ckArray, items: variants)),
    )
    let m = decodeManifest(encodeCbor(manifestVal)).tryGet
    let cose = signManifest(m, bytesOf(kid), key).tryGet
    writeLgx(m.encoded, cose, dirs).tryGet

  proc buildMeterPackage(
      name, version, kid: string,
      key: SecretKey,
      primary = Opt.some(meterRoot),
      extraExtends: seq[Digest] = @[],
      extraData = "",
      requests = true,
      others: seq[seq[byte]] = @[],
  ): seq[byte] =
    buildModulePackage(
      name,
      version,
      MeterModule,
      "meter",
      meterBytes,
      kid,
      key,
      primary,
      extraExtends,
      withConfig = false,
      extraData = extraData,
      requests = requests,
      others = others,
    )

  # Build the signed LGX packages once (SLH-DSA signing takes ~1s each).
  var wrongRoot: Digest
  wrongRoot[0] = 0xDE
  wrongRoot[1] = 0xAD
  var bogusExt: Digest
  bogusExt[0] = 0xEE
  let
    pkgMeter100 = buildMeterPackage("logos.meter", "1.0.0", "org1", orgKey1)
    # A real library for each system, and only this system's is the meter: to choose
    # another variant shows.
    pkgMeter100Full = buildMeterPackage(
      "logos.meter",
      "1.0.0",
      "org1",
      orgKey1,
      others = @[tunerBytes, probeBytes, fakeBytes],
    )
    pkgMeter100Key2 = buildMeterPackage("logos.meter", "1.0.0", "org2", orgKey2)
    pkgMeter100AltCommit =
      buildMeterPackage("logos.meter", "1.0.0", "org1", orgKey1, extraData = "changed")
    pkgMeter200 = buildMeterPackage("logos.meter", "2.0.0", "org1", orgKey1)
    pkgTuner100 = buildModulePackage(
      "logos.tuner",
      "1.0.0",
      "tuner_module",
      "tuner",
      tunerBytes,
      "org1",
      orgKey1,
      primary = Opt.some(tunerRoot),
      withConfig = true,
    )
    pkgWrongContract = buildMeterPackage(
      "logos.wrong", "1.0.0", "org1", orgKey1, primary = Opt.some(wrongRoot)
    )
    pkgWrongExtends = buildMeterPackage(
      "logos.badext", "1.0.0", "org1", orgKey1, extraExtends = @[bogusExt]
    )
    pkgProbe100 = buildModulePackage(
      "logos.probe",
      "1.0.0",
      "probe_module",
      "probe",
      probeBytes,
      "org1",
      orgKey1,
      primary = Opt.none(Digest),
    )
    # The fake's contract implements `lcn_storage_fetch`: declared, left out, and
    # with one more.
    pkgFetch = buildModulePackage(
      "logos.fetch",
      "1.0.0",
      "fetch_fake_module",
      "fetchfake",
      fakeBytes,
      "org1",
      orgKey1,
      primary = Opt.some(fakeRoot),
      implements = @[LcnStorageFetchRoot],
    )
    pkgFetchLess = buildModulePackage(
      "logos.fetchless",
      "1.0.0",
      "fetch_fake_module",
      "fetchfake",
      fakeBytes,
      "org1",
      orgKey1,
      primary = Opt.some(fakeRoot),
    )
    pkgFetchMore = buildModulePackage(
      "logos.fetchmore",
      "1.0.0",
      "fetch_fake_module",
      "fetchfake",
      fakeBytes,
      "org1",
      orgKey1,
      primary = Opt.some(fakeRoot),
      implements =
        if LcnStorageFetchRoot[0] < wrongRoot[0]: # the array is a set
          @[LcnStorageFetchRoot, wrongRoot]
        else:
          @[wrongRoot, LcnStorageFetchRoot],
    )
    # Another package with the same module and a higher version.
    pkgOther900 = buildMeterPackage("logos.other", "9.0.0", "org1", orgKey1)
    # [G970] The same package requesting no permission.
    pkgOther900Bare =
      buildMeterPackage("logos.other", "9.0.0", "org1", orgKey1, requests = false)
    allPkgs = @[
      "logos.badext", "logos.fetch", "logos.fetchless", "logos.fetchmore",
      "logos.meter", "logos.other", "logos.probe", "logos.tuner", "logos.wrong",
    ]
    trustBoth = trustOf(
      [anchorOf("org1", allPkgs, orgPub1), anchorOf("org2", allPkgs, orgPub2)]
    ).trustBytes
    trustOnlyKey1 = trustOf([anchorOf("org1", allPkgs, orgPub1)]).trustBytes
    trustRevoked = trustOf([anchorOf("org2", allPkgs, orgPub2)]).trustBytes
    # [G992] The sandbox probe's own package, trust and catalog.
    pkgSbProbe100 = buildModulePackage(
      "logos.sbprobe",
      "1.0.0",
      "sandbox_probe_module",
      "sbprobe",
      sbProbeBytes,
      "org1",
      orgKey1,
      primary = Opt.none(Digest),
    )
    trustSb = trustOf([anchorOf("org1", @["logos.sbprobe"], orgPub1)]).trustBytes

  proc makeCatalog(
      entries: openArray[(string, string, string)], seqNo = 1'u64
  ): seq[byte] =
    var xs: seq[CatalogEntry]
    for (p, v, loc) in entries:
      xs.add(entryOf(p, v, locator = "fetch-fake/state/" & loc))
    catalogBytes(xs, sequence = seqNo)

  let
    catMain = makeCatalog(
      [
        ("logos.meter", "1.0.0", "meter-1.0.0"),
        ("logos.meter", "2.0.0", "meter-2.0.0"),
        ("logos.probe", "1.0.0", "probe-1.0.0"),
        ("logos.tuner", "1.0.0", "tuner-1.0.0"),
        ("logos.wrong", "1.0.0", "wrong-1.0.0"),
        ("logos.badext", "1.0.0", "badext-1.0.0"),
        ("logos.fetch", "1.0.0", "fetch-1.0.0"),
        ("logos.fetchless", "1.0.0", "fetchless-1.0.0"),
        ("logos.fetchmore", "1.0.0", "fetchmore-1.0.0"),
        ("logos.other", "9.0.0", "other-9.0.0"),
      ],
      seqNo = 1'u64,
    )
    catKey2 = makeCatalog([("logos.meter", "1.0.0", "meter-1.0.0-key2")], seqNo = 2'u64)
    catAltCommit =
      makeCatalog([("logos.meter", "1.0.0", "meter-1.0.0-alt")], seqNo = 3'u64)
    catMain4 = makeCatalog([("logos.meter", "1.0.0", "meter-1.0.0")], seqNo = 4'u64)
    catSb = makeCatalog([("logos.sbprobe", "1.0.0", "sbprobe-1.0.0")], seqNo = 5'u64)

  proc writeStorageObjects(
      stateRoot, assignment: string,
      catalog: seq[byte],
      objs: openArray[(string, seq[byte])],
  ) =
    let dir = stateRoot / assignment / "objects"
    createDir(dir)
    writeFile(dir / "catalog", textOf(catalog))
    for (name, bytes) in objs:
      writeFile(dir / name, textOf(bytes))

  proc pmInput(trust, catalog: seq[byte], runtimeId: string): seq[byte] =
    var v = pmValue(
      trust,
      catalog,
      bindings = [("main", "hf")],
      catalogLocator = "fetch-fake/state/catalog",
    )
    v.readers = Opt.some(@["c", "c2"])
    v.runtime_instance_id = Opt.some(runtimeId)
    v.encode.tryGet

  proc fakeRecord(): ModuleRecord =
    ModuleRecord(
      module: "fetch_fake_module",
      strategy: stHostedDynamic,
      placement: "process",
      artifact: ArtifactRecord(
        id: "fetchfake", localPath: fakeLib, hash: fakeDigest, hashSuite: HashSuiteId
      ),
      primaryContract: Opt.some(fakeRoot),
      implements: @[LcnStorageFetchRoot],
      stateAssignment: Opt.some("f"),
    )

  proc pmRecord(): ModuleRecord =
    ModuleRecord(
      module: PmModule,
      strategy: stHostedDynamic,
      placement: "process",
      artifact: ArtifactRecord(
        id: PmModule, localPath: pmLib, hash: pmDigest, hashSuite: HashSuiteId
      ),
      primaryContract: Opt.some(pmRoot),
      stateAssignment: Opt.some("p"),
    )

  proc pkgRecord(
      module, pkg, ver: string, assignment = Opt.none(string)
  ): ModuleRecord =
    ModuleRecord(
      module: module,
      strategy: stHostedDynamic,
      placement: "process",
      pendingPackage: Opt.some(PackagePin(package: pkg, version: ver)),
      stateAssignment: assignment,
    )

  var suiteIdx = 0
  proc hostedConfig(
      trust, catalog: seq[byte],
      storeDir = Opt.none(string),
      stateRoot = Opt.none(string),
      workDirOverride = Opt.none(string),
      runtimeId = "",
      decls: seq[engine.ModuleDeclaration] = @[],
  ): EngineConfig =
    inc suiteIdx
    result = config()
    if workDirOverride.isSome:
      result.workDir = workDirOverride.get
      createDir(result.workDir)
    result.stateRoot =
      if stateRoot.isSome:
        stateRoot
      else:
        Opt.some(result.workDir / "state")
    result.storeDir = storeDir
    let rid =
      if runtimeId.len > 0:
        runtimeId
      else:
        "00000000-0000-4000-8000-" & align($suiteIdx, 12, '0')
    result.runtimeInstanceId = rid
    result.moduleHost = Opt.some(hostProgram)
    result.moduleHostEnv = @SanitizerEnv
    result.endpointDir = shortBase / ("e" & $suiteIdx)
    var t = defaultTransportConfig()
    t.helloTimeout = int64(Answer) * 1_000_000_000'i64
    t.admissionTimeout = int64(Answer) * 1_000_000_000'i64
    t.writeStallTimeout = 10_000'i64 * 1_000_000'i64 * Slow
    result.transport = Opt.some(t)
    result.shutdownGrace = initDuration(seconds = 10 * Slow)
    result.protectedInputs = @[("pm", pmInput(trust, catalog, rid))]
    result.packageManager = Opt.some("pm")
    result.declarations = decls

  var openedRoutes = 0
  proc openRoute(
      rc: ptr LogosRuntimeControlBinding, root: Digest, schema: seq[byte]
  ): LogosRouteHandle =
    inc openedRoutes
    let made = rc.establish("ps-r-" & $openedRoutes, root)
    doAssert made.code == ecOk, "establish failed: " & $made.code & " " & made.message
    let (code, h) = rc.materialize(made.routesOf.routes[0].route, root, schema)
    doAssert code == ecOk, "materialize failed: " & $code
    h

  proc pmCall(h: var LogosRouteHandle, meth: string, req: CborValue): CborValue =
    let r = raw(h, meth, encodeCbor(req))
    doAssert r.code == ecOk, meth & " failed: " & $r.code & " " & r.message
    decodeCbor(r.response).tryGet

  proc installPkg(h: var LogosRouteHandle, pkg, ver: string) =
    let v = h.pmCall(
      "install_package",
      cborMap((cbor("package"), cbor(pkg)), (cbor("version"), cbor(ver))),
    )
    doAssert v.lookup("installed").isSome, "install_package refused: " & toDiag(v)

  proc removePkg(h: var LogosRouteHandle, pkg, ver: string) =
    let v = h.pmCall(
      "remove_package",
      cborMap(
        (
          cbor("identity"),
          cborMap((cbor("package"), cbor(pkg)), (cbor("version"), cbor(ver))),
        )
      ),
    )
    doAssert v.lookup("error").isNone, "remove_package refused: " & toDiag(v)

  proc waitPmReady(e: Engine, pm: var LogosRouteHandle, pkg, ver: string) =
    let until = getMonoTime() + initDuration(seconds = Answer)
    var okInspect = false
    while getMonoTime() < until:
      let r = raw(
        pm,
        "inspect_package",
        encodeCbor(cborMap((cbor("package"), cbor(pkg)), (cbor("version"), cbor(ver)))),
      )
      if r.code == ecOk and decodeCbor(r.response).isOk and
          decodeCbor(r.response).get.lookup("inspection").isSome:
        okInspect = true
        break
      sleep(10)
    doAssert okInspect, "PM did not acquire catalog in time"
    doAssert waitUntil(
      proc(): bool =
        e.systemBindingForTests().state == "bsReady",
      Answer,
    )

  proc summaryOf(
      rc: ptr LogosRuntimeControlBinding, runtimeId, inst: string
  ): LogosNSRuntimeControlGetExecutionSummaryResponse =
    let r = rc.rcCall(
      "get_execution_summary",
      encode(
        LogosNSRuntimeControlGetExecutionSummaryRequest(
          target: LogosNSRuntimeModuleInstanceAddress(
            runtime_instance_id: runtimeId, module_instance_id: inst
          )
        )
      ).tryGet,
    )
    doAssert r.code == ecOk,
      "get_execution_summary failed: " & $r.code & " " & r.message
    LogosNSRuntimeControlGetExecutionSummaryResponse.decode(r.response).tryGet

  proc latestClientRc(): ptr LogosRuntimeControlBinding =
    let i = (clientInits.load - 1) mod MaxClients
    cast[ptr LogosRuntimeControlBinding](clients[i].load)

  proc createViaRc(
      rc: ptr LogosRuntimeControlBinding, module, key: string
  ): LogosNSRuntimeControlCreateModuleResponse =
    let r = rc.rcCall(
      "create_module",
      encode(LogosNSRuntimeControlCreateModuleRequest(module: module, request_key: key)).tryGet,
    )
    doAssert r.code == ecOk, "create_module failed: " & $r.code & " " & r.message
    LogosNSRuntimeControlCreateModuleResponse.decode(r.response).tryGet

  type SideCall = object ## one blocking call on a thread of its own
    e: Engine
    rc: ptr LogosRuntimeControlBinding
    done, ok: Atomic[bool]
    code: Atomic[int] ## `sideCreate`: the call's status

  proc sideStart(j: ptr SideCall) {.thread.} =
    let r = j.e.start("m1")
    j.ok.store(r.isOk and r.get.state == msReady)
    j.done.store(true)

  proc sideView(j: ptr SideCall) {.thread.} =
    let r = j.e.view("m1")
    j.ok.store(
      r.isOk and r.get.state == msUnloaded and r.get.execution.intent == inRequested
    )
    j.done.store(true)

  proc sideCreate(j: ptr SideCall) {.thread.} =
    let r = j.rc.rcCall(
      "create_module",
      encode(
        LogosNSRuntimeControlCreateModuleRequest(
          module: MeterModule, request_key: "held-k1"
        )
      ).tryGet,
    )
    j.code.store(ord(r.code))
    j.ok.store(
      r.code == ecOk and
        LogosNSRuntimeControlCreateModuleResponse.decode(r.response).tryGet.kind ==
        LogosNSRuntimeControlCreateModuleResponseKind.Map_instance_module
    )
    j.done.store(true)

  proc sideShutdown(j: ptr SideCall) {.thread.} =
    j.e.shutdown()

  suite "run.pkg-selection: end-to-end package-backed selection, handoff, restart, upgrades, CA":
    test "[PKG-0335] [PKG-0338] [PKG-0345] [PKG-0347] [PKG-0354] [PKG-0626] [PKG-0627] [RUN-0258] [RUN-0637] [RUN-0994] [RUN-0995] form (a) configured entry: PM not ready -> not installed -> installed -> ready -> summary & config":
      let cfg = hostedConfig(trustOnlyKey1, catMain)
      writeStorageObjects(
        cfg.stateRoot.get,
        "f",
        catMain,
        [
          ("meter-1.0.0", pkgMeter100Full),
          ("meter-2.0.0", pkgMeter200),
          ("tuner-1.0.0", pkgTuner100),
        ],
      )
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        check e.close()

      let cView = e.started(client(), "c")
      check cView.state == msReady
      let rc = latestClientRc()
      let rtId = e.runtimeInstanceId()

      # Configure form (a) package-backed instance before PM is even started.
      let mCreated =
        e.create(pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("m1")), "m1")
      check mCreated.isOk

      # 1. Start before PM is ready -> prerequisite-unavailable, intent stays requested (D7).
      let beforePm = e.start("m1")
      check beforePm.isErr and beforePm.error.code == ecNotReady
      let v1 = e.view("m1").tryGet
      check v1.state == msUnloaded
      check v1.execution.intent == inRequested
      check v1.failure.isSome and v1.failure.get.kind == fkPrerequisiteUnavailable
      check v1.failure.get.reason.len > 0

      # Start storage fake + PM.
      check e.started(fakeRecord(), "hf").state == msReady
      check e.started(pmRecord(), "pm").state == msReady
      var driver = openRoute(rc, fakeRoot, fakeSchema)
      var pm = openRoute(rc, pmRoot, pmSchema)
      defer:
        driver.release()
        pm.release()
      check invoke(
        addr driver,
        FetchFakeSetReadinessRequest(
          readiness: FetchFakeSetReadinessRequestReadinessChoice(
            kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
          )
        ),
      ).isOk
      waitPmReady(e, pm, "logos.meter", "1.0.0")

      # 2. Start while package is NOT installed -> prerequisite-unavailable, reason names refusal (D7).
      let beforeInstall = e.start("m1")
      check beforeInstall.isErr and beforeInstall.error.code == ecNotReady
      let v2 = e.view("m1").tryGet
      check v2.state == msUnloaded
      check v2.execution.intent == inRequested
      check v2.failure.isSome and v2.failure.get.kind == fkPrerequisiteUnavailable
      check "package-not-installed" in v2.failure.get.reason

      # 3. Install logos.meter@1.0.0 and start -> ready!
      installPkg(pm, "logos.meter", "1.0.0")
      let started = e.start("m1")
      checkpoint (if started.isErr: started.error.message else: "ok")
      check started.isOk and started.get.state == msReady

      # 4. get_execution_summary reports package + signer for m1 (RUN-0995),
      # and neither for non-package instances c and pm (RUN-0637, RUN-0994).
      let sumM = summaryOf(rc, rtId, "m1")
      check sumM.selection.isSome
      check sumM.selection.get.implementation.kind ==
        LogosNSRuntimeControlExecutionSelectionImplementationChoiceKind.Hosted_dynamic
      check sumM.selection.get.package.isSome
      check sumM.selection.get.package.get.package == "logos.meter"
      check sumM.selection.get.package.get.version == "1.0.0"
      check sumM.selection.get.signer.isSome
      check sumM.selection.get.signer.get.profile == PackageSigningProfileId
      check sumM.selection.get.signer.get.public_key == @orgPub1

      let sumC = summaryOf(rc, rtId, "c")
      check sumC.selection.isSome
      check sumC.selection.get.package.isNone
      check sumC.selection.get.signer.isNone
      let sumPm = summaryOf(rc, rtId, "pm")
      check sumPm.selection.isSome
      check sumPm.selection.get.package.isNone
      check sumPm.selection.get.signer.isNone

      # 5. Configuration from package default (PKG-0345) accepted & promoted on configurable tuner_module.
      installPkg(pm, "logos.tuner", "1.0.0")
      check e.create(
        pkgRecord("tuner_module", "logos.tuner", "1.0.0", Opt.some("t1")), "t1"
      ).isOk
      let tStarted = e.start("t1")
      check tStarted.isOk and tStarted.get.state == msReady
      let cfgSumRes = rc.rcCall(
        "get_configuration_summary",
        encode(
          LogosNSRuntimeControlGetConfigurationSummaryRequest(
            target: LogosNSRuntimeModuleInstanceAddress(
              runtime_instance_id: rtId, module_instance_id: "t1"
            )
          )
        ).tryGet,
      )
      check cfgSumRes.code == ecOk
      let cfgSum = LogosNSRuntimeControlGetConfigurationSummaryResponse.decode(
        cfgSumRes.response
      ).tryGet
      check cfgSum.state.current.isSome

      # 6. Protected host query instanceHandoff returns verified facts.
      let info = e.instanceHandoff("m1").tryGet
      check info.resolved
      check info.package == "logos.meter"
      check info.version == "1.0.0"
      check info.signerPublicKey == @orgPub1
      check info.primaryContract == Opt.some(meterRoot)
      check info.providerId.len > 0

      # 7. Real route call into the package-backed meter module succeeds!
      var mh = openRoute(rc, meterRoot, meterSchema)
      defer:
        mh.release()
      let ping = invoke(addr mh, MeterReadRequest(channel: 1'u32))
      check ping.isOk

    test "[IMPL-DECISION G1127] [IMPL-DECISION G1126] require_host_assignment: a package-backed process instance with no host program assignment is refused naming the module; configured entries that are not package-backed keep module_host; once its module has an assignment it starts":
      # C1 M2 (plan §2.10). The program named is the plain host itself, as a
      # Windows deployment names it openly.
      var cfg = hostedConfig(trustOnlyKey1, catMain)
      cfg.requireHostAssignment = true
      cfg.hostPrograms =
        @[HostProgram(name: "plain", path: hostProgram, env: @SanitizerEnv)]
      writeStorageObjects(
        cfg.stateRoot.get, "f", catMain, [("meter-1.0.0", pkgMeter100)]
      )
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        check e.close()
      check e.started(client(), "c").state == msReady
      let rc = latestClientRc()
      # Not package-backed: module_host, no assignment needed.
      check e.started(fakeRecord(), "hf").state == msReady
      check e.started(pmRecord(), "pm").state == msReady
      var driver = openRoute(rc, fakeRoot, fakeSchema)
      var pm = openRoute(rc, pmRoot, pmSchema)
      defer:
        driver.release()
        pm.release()
      check invoke(
        addr driver,
        FetchFakeSetReadinessRequest(
          readiness: FetchFakeSetReadinessRequestReadinessChoice(
            kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
          )
        ),
      ).isOk
      waitPmReady(e, pm, "logos.meter", "1.0.0")
      installPkg(pm, "logos.meter", "1.0.0")
      check e.create(
        pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("m1")), "m1"
      ).isOk
      discard e.start("m1")
      let refused = e.view("m1").tryGet
      check refused.state != msReady
      check refused.failure.isSome
      if refused.failure.isSome:
        let f = refused.failure.get
        # The Runtime refuses before it calls the Loader: `other`, not
        # `loader-…` (RUNTIME l.3607-3608; Fable's M2 code review, finding 1).
        check f.classification == "other"
        checkpoint(f.reason)
        check (
          "module " & MeterModule &
          " is package-backed and has no host program assignment"
        ) in f.reason
      check e.diagnostics().anyIt(
        "the start of m1 is refused: module " & MeterModule & " is package-backed" in it
      )
      check e.setHostProgram(MeterModule, Opt.some("plain")).isOk
      let started = e.start("m1")
      checkpoint (if started.isErr: started.error.message else: "ok")
      check started.isOk and started.get.state == msReady

    test "[RUN-1023] [RUN-1024] [RUN-1025] forms (a2) and (b) create_module: declaration-unavailable, exact pin enforcement, and clearPackagePin":
      let a2Decl = engine.ModuleDeclaration(
        record: pkgRecord(MeterModule, "logos.meter", "1.0.0"), persistentState: true
      )
      let cfg = hostedConfig(trustOnlyKey1, catMain, decls = @[a2Decl])
      writeStorageObjects(
        cfg.stateRoot.get,
        "f",
        catMain,
        [
          ("meter-1.0.0", pkgMeter100),
          ("meter-2.0.0", pkgMeter200),
          ("tuner-1.0.0", pkgTuner100),
        ],
      )
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        check e.close()

      check e.started(client(), "c").state == msReady
      let rc = latestClientRc()
      let rtId = e.runtimeInstanceId()

      # Form (a2) before PM ready -> declaration-unavailable; nothing retained (D7).
      let r1 = createViaRc(rc, MeterModule, "key-a2")
      check r1.kind == LogosNSRuntimeControlCreateModuleResponseKind.Map_error
      check r1.arm_Map_error.error.code.kind ==
        LogosNSRuntimeControlErrorCodeKind.Declaration_unavailable

      # Start fake + PM; before install -> still declaration-unavailable.
      check e.started(fakeRecord(), "hf").state == msReady
      check e.started(pmRecord(), "pm").state == msReady
      var driver = openRoute(rc, fakeRoot, fakeSchema)
      var pm = openRoute(rc, pmRoot, pmSchema)
      defer:
        driver.release()
        pm.release()
      check invoke(
        addr driver,
        FetchFakeSetReadinessRequest(
          readiness: FetchFakeSetReadinessRequestReadinessChoice(
            kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
          )
        ),
      ).isOk
      waitPmReady(e, pm, "logos.meter", "1.0.0")

      # Install ONLY 2.0.0: pin for 1.0.0 must NEVER substitute 2.0.0 (RUN-1023..1025)!
      installPkg(pm, "logos.meter", "2.0.0")
      let r2 = createViaRc(rc, MeterModule, "key-a2")
      check r2.kind == LogosNSRuntimeControlCreateModuleResponseKind.Map_error
      check r2.arm_Map_error.error.code.kind ==
        LogosNSRuntimeControlErrorCodeKind.Declaration_unavailable

      # Now install 1.0.0: replay of same key-a2 succeeds!
      installPkg(pm, "logos.meter", "1.0.0")
      let r3 = createViaRc(rc, MeterModule, "key-a2")
      check r3.kind == LogosNSRuntimeControlCreateModuleResponseKind.Map_instance_module
      let instA2 = r3.arm_Map_instance_module.instance
      check e.start(instA2).isOk
      let sumA2 = summaryOf(rc, rtId, instA2)
      check sumA2.selection.get.package.get.version == "1.0.0"

      # Form (b): runtime pin on a fresh engine without configured declarations.
      let cfg2 = hostedConfig(trustOnlyKey1, catMain)
      writeStorageObjects(
        cfg2.stateRoot.get,
        "f",
        catMain,
        [
          ("meter-1.0.0", pkgMeter100),
          ("meter-2.0.0", pkgMeter200),
          ("other-9.0.0", pkgOther900),
        ],
      )
      let e2 = openEngine(cfg2).tryGet
      defer:
        e2.shutdown()
        check e2.close()
      check e2.started(client(), "c2").state == msReady
      let rc2 = latestClientRc()
      let rtId2 = e2.runtimeInstanceId()
      check e2.started(fakeRecord(), "hf").state == msReady
      check e2.started(pmRecord(), "pm").state == msReady
      var driver2 = openRoute(rc2, fakeRoot, fakeSchema)
      var pm2 = openRoute(rc2, pmRoot, pmSchema)
      defer:
        driver2.release()
        pm2.release()
      check invoke(
        addr driver2,
        FetchFakeSetReadinessRequest(
          readiness: FetchFakeSetReadinessRequestReadinessChoice(
            kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
          )
        ),
      ).isOk
      waitPmReady(e2, pm2, "logos.meter", "1.0.0")
      installPkg(pm2, "logos.meter", "1.0.0")
      installPkg(pm2, "logos.meter", "2.0.0")
      # Another package declares the same module at a higher version. Nothing
      # compares the two: with no pin neither is selected, and a pin selects its
      # own package (RUN-1025).
      installPkg(pm2, "logos.other", "9.0.0")

      # Before setPackagePin -> declaration-unavailable.
      let noPin = createViaRc(rc2, MeterModule, "k-b1")
      check noPin.kind == LogosNSRuntimeControlCreateModuleResponseKind.Map_error
      check noPin.arm_Map_error.error.code.kind ==
        LogosNSRuntimeControlErrorCodeKind.Declaration_unavailable

      # Pin to 2.0.0 -> creates 2.0.0 instance; clearPackagePin leaves existing instance intact (R l.3490).
      check e2.setPackagePin(
        MeterModule, "logos.meter", "2.0.0", "process", persistentState = true
      ).isOk
      let createdB = createViaRc(rc2, MeterModule, "k-b1")
      check createdB.kind ==
        LogosNSRuntimeControlCreateModuleResponseKind.Map_instance_module
      let instB = createdB.arm_Map_instance_module.instance
      check summaryOf(rc2, rtId2, instB).selection.get.package.get.package ==
        "logos.meter"
      check e2.clearPackagePin(MeterModule).isOk
      # Subsequent create_module sees no pin.
      let afterClear = createViaRc(rc2, MeterModule, "k-b2")
      check afterClear.kind == LogosNSRuntimeControlCreateModuleResponseKind.Map_error
      check afterClear.arm_Map_error.error.code.kind ==
        LogosNSRuntimeControlErrorCodeKind.Declaration_unavailable
      # Existing instance still starts cleanly from its retained 2.0.0 pin!
      check e2.start(instB).isOk
      let sumB = summaryOf(rc2, rtId2, instB)
      check sumB.selection.get.package.get.version == "2.0.0"

    test "[PKG-0354] [PKG-0423] [PKG-0424] [PKG-0627] [RUN-0995] [RUN-1308] [CAP-0519] [CAP-0520] restart and recovery D2: unchanged, signer rotation retaining original signer, removed package, differing commitment, revoked signer":
      let baseDir = work / "d2-restart"
      let storeDir = baseDir / "store"
      let stateDir = baseDir / "state"
      let rtId = "11111111-2222-4333-8444-555555555555"

      proc currentSigner(f: SharedFacts): Opt[seq[byte]] =
        ## What signer-based policy sees of m1 (PKG-0423).
        let l = f.lookup("m1")
        doAssert l.kind == flFound
        doAssert l.facts.signerUnresolved == l.facts.signer.isNone
        l.facts.signer

      # Run 1: install with key1 and start m1 to ready, then clean shutdown.
      block run1:
        let cfg = hostedConfig(
          trustBoth,
          catMain,
          storeDir = Opt.some(storeDir),
          stateRoot = Opt.some(stateDir),
          runtimeId = rtId,
        )
        writeStorageObjects(
          cfg.stateRoot.get, "f", catMain, [("meter-1.0.0", pkgMeter100)]
        )
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          check e.close()
        check e.bootstrap(
          @[
            BootstrapInstance(instance: "c", record: client()),
            BootstrapInstance(instance: "hf", record: fakeRecord()),
            BootstrapInstance(instance: "pm", record: pmRecord()),
            BootstrapInstance(
              instance: "m1",
              record: pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("m1")),
            ),
          ],
          "c",
        ).isOk
        let rc = latestClientRc()
        check e.start("hf").isOk
        check e.start("pm").isOk
        var driver = openRoute(rc, fakeRoot, fakeSchema)
        var pm = openRoute(rc, pmRoot, pmSchema)
        defer:
          driver.release()
          pm.release()
        check invoke(
          addr driver,
          FetchFakeSetReadinessRequest(
            readiness: FetchFakeSetReadinessRequestReadinessChoice(
              kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
            )
          ),
        ).isOk
        waitPmReady(e, pm, "logos.meter", "1.0.0")
        installPkg(pm, "logos.meter", "1.0.0")
        check e.start("m1").isOk

      # Run 2: restart with unchanged package -> succeeds, then test remove + signer rotation + alt commitment.
      block run2:
        let facts = newSharedFacts(rtId)
        defer:
          freeSharedFacts(facts)
        var cfg = hostedConfig(
          trustBoth,
          catKey2,
          storeDir = Opt.some(storeDir),
          stateRoot = Opt.some(stateDir),
          runtimeId = rtId,
        )
        cfg.facts = facts
        writeStorageObjects(
          cfg.stateRoot.get, "f", catKey2, [("meter-1.0.0-key2", pkgMeter100Key2)]
        )
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          check e.close()
        check e.bootstrap(
          @[
            BootstrapInstance(instance: "c", record: client()),
            BootstrapInstance(instance: "hf", record: fakeRecord()),
            BootstrapInstance(instance: "pm", record: pmRecord()),
            BootstrapInstance(
              instance: "m1",
              record: pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("m1")),
            ),
          ],
          "c",
        ).isOk
        let rc = latestClientRc()
        check e.start("hf").isOk
        check e.start("pm").isOk
        var driver = openRoute(rc, fakeRoot, fakeSchema)
        var pm = openRoute(rc, pmRoot, pmSchema)
        defer:
          driver.release()
          pm.release()
        check invoke(
          addr driver,
          FetchFakeSetReadinessRequest(
            readiness: FetchFakeSetReadinessRequestReadinessChoice(
              kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
            )
          ),
        ).isOk
        waitPmReady(e, pm, "logos.meter", "1.0.0")

        # The selection retained across the restart reports its signer, and policy does not
        # see it: it is provenance, and no handoff of this run stands (PM l.411; G726).
        check summaryOf(rc, rtId, "m1").selection.get.signer.get.public_key == @orgPub1
        check facts.currentSigner.isNone

        # 2a. Unchanged package -> recover/start succeeds!
        let rOk = e.recover("m1", e.view("m1").tryGet.execution.revision)
        check rOk.isOk and rOk.get.state == msReady
        check facts.currentSigner == Opt.some(@orgPub1)
        check e.stop("m1").isOk

        # 2b. Remove package -> start fails prerequisite-unavailable, intent stays requested.
        removePkg(pm, "logos.meter", "1.0.0")
        let rRemoved = e.start("m1")
        check rRemoved.isErr and rRemoved.error.code == ecNotReady
        let vRem = e.view("m1").tryGet
        check vRem.execution.intent == inRequested
        check vRem.failure.isSome and vRem.failure.get.kind == fkPrerequisiteUnavailable
        check "package-not-installed" in vRem.failure.get.reason
        # The refusal ends what the last handoff proved (PKG-0423), not the provenance.
        check facts.currentSigner.isNone
        check summaryOf(rc, rtId, "m1").selection.get.signer.get.public_key == @orgPub1

        # 2c. Re-install same manifest signed by rotated key2 (equal manifest_commitment):
        # succeeds and RETAINS original signer orgPub1 (owner row 38, R l.3384-3386)!
        installPkg(pm, "logos.meter", "1.0.0")
        let rRot = e.recover("m1", e.view("m1").tryGet.execution.revision)
        check rRot.isOk and rRot.get.state == msReady
        let sumRot = summaryOf(rc, rtId, "m1")
        check sumRot.selection.get.signer.get.public_key == @orgPub1
        check facts.currentSigner == Opt.some(@orgPub2)
        check e.stop("m1").isOk
        removePkg(pm, "logos.meter", "1.0.0")

      # Run 3: install alt archive with differing manifest_commitment -> start fails prerequisite-unavailable!
      block run3:
        let cfg = hostedConfig(
          trustBoth,
          catAltCommit,
          storeDir = Opt.some(storeDir),
          stateRoot = Opt.some(stateDir),
          runtimeId = rtId,
        )
        writeStorageObjects(
          cfg.stateRoot.get,
          "f",
          catAltCommit,
          [("meter-1.0.0-alt", pkgMeter100AltCommit)],
        )
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          check e.close()
        check e.bootstrap(
          @[
            BootstrapInstance(instance: "c", record: client()),
            BootstrapInstance(instance: "hf", record: fakeRecord()),
            BootstrapInstance(instance: "pm", record: pmRecord()),
            BootstrapInstance(
              instance: "m1",
              record: pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("m1")),
            ),
          ],
          "c",
        ).isOk
        let rc = latestClientRc()
        check e.start("hf").isOk
        check e.start("pm").isOk
        var driver = openRoute(rc, fakeRoot, fakeSchema)
        var pm = openRoute(rc, pmRoot, pmSchema)
        defer:
          driver.release()
          pm.release()
        check invoke(
          addr driver,
          FetchFakeSetReadinessRequest(
            readiness: FetchFakeSetReadinessRequestReadinessChoice(
              kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
            )
          ),
        ).isOk
        waitPmReady(e, pm, "logos.meter", "1.0.0")
        installPkg(pm, "logos.meter", "1.0.0")
        let rDiff = e.start("m1")
        check rDiff.isErr and rDiff.error.code == ecNotReady
        let vDiff = e.view("m1").tryGet
        check vDiff.execution.intent == inRequested
        check vDiff.failure.isSome and
          vDiff.failure.get.kind == fkPrerequisiteUnavailable
        check "manifest_commitment" in vDiff.failure.get.reason
        # Restore original key1 package before Run 4 tests revoked signer.
        removePkg(pm, "logos.meter", "1.0.0")

      # Run 4: reinstall key1 package under trustBoth, then restart with key1 revoked!
      block run4a:
        let cfg = hostedConfig(
          trustBoth,
          catMain4,
          storeDir = Opt.some(storeDir),
          stateRoot = Opt.some(stateDir),
          runtimeId = rtId,
        )
        writeStorageObjects(
          cfg.stateRoot.get, "f", catMain4, [("meter-1.0.0", pkgMeter100)]
        )
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          check e.close()
        check e.bootstrap(
          @[
            BootstrapInstance(instance: "c", record: client()),
            BootstrapInstance(instance: "hf", record: fakeRecord()),
            BootstrapInstance(instance: "pm", record: pmRecord()),
            BootstrapInstance(
              instance: "m1",
              record: pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("m1")),
            ),
          ],
          "c",
        ).isOk
        let rc = latestClientRc()
        check e.start("hf").isOk
        check e.start("pm").isOk
        var driver = openRoute(rc, fakeRoot, fakeSchema)
        var pm = openRoute(rc, pmRoot, pmSchema)
        defer:
          driver.release()
          pm.release()
        check invoke(
          addr driver,
          FetchFakeSetReadinessRequest(
            readiness: FetchFakeSetReadinessRequestReadinessChoice(
              kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
            )
          ),
        ).isOk
        waitPmReady(e, pm, "logos.meter", "1.0.0")
        installPkg(pm, "logos.meter", "1.0.0")

      block run4b:
        # Trust file no longer accepts orgKey1 -> PM refuses handoff with signature-verification-failed.
        let facts = newSharedFacts(rtId)
        defer:
          freeSharedFacts(facts)
        var cfg = hostedConfig(
          trustRevoked,
          catMain4,
          storeDir = Opt.some(storeDir),
          stateRoot = Opt.some(stateDir),
          runtimeId = rtId,
        )
        cfg.facts = facts
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          check e.close()
        check e.bootstrap(
          @[
            BootstrapInstance(instance: "c", record: client()),
            BootstrapInstance(instance: "hf", record: fakeRecord()),
            BootstrapInstance(instance: "pm", record: pmRecord()),
            BootstrapInstance(
              instance: "m1",
              record: pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("m1")),
            ),
          ],
          "c",
        ).isOk
        let rc = latestClientRc()
        check e.start("hf").isOk
        check e.start("pm").isOk
        var driver = openRoute(rc, fakeRoot, fakeSchema)
        var pm = openRoute(rc, pmRoot, pmSchema)
        defer:
          driver.release()
          pm.release()
        check invoke(
          addr driver,
          FetchFakeSetReadinessRequest(
            readiness: FetchFakeSetReadinessRequestReadinessChoice(
              kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
            )
          ),
        ).isOk
        doAssert waitUntil(
          proc(): bool =
            e.systemBindingForTests().state == "bsReady",
          Answer,
        )
        let rRev = e.start("m1")
        check rRev.isErr and rRev.error.code == ecNotReady
        let vRev = e.view("m1").tryGet
        check vRev.execution.intent == inRequested
        check vRev.failure.isSome and vRev.failure.get.kind == fkPrerequisiteUnavailable
        check "signature-verification-failed" in vRev.failure.get.reason
        # The revoked signer's retained evidence never stands in for current trust (PKG-0424).
        check facts.currentSigner.isNone
        check summaryOf(rc, rtId, "m1").selection.get.signer.get.public_key == @orgPub1

    test "[IMPL-DECISION G992] [IMPL-DECISION G990] [Track B] a configured `sandbox_package` entry keeps `sandbox` through its first handoff and a reopened store and runs confined; a record saved as `process` takes the configured `sandbox` at bootstrap; a `process_package` entry stays `process`; with no profile and under logosd's v1 settings":
      # Pin-placement regression fix (G990/G992): the
      # handoff check wrote `process` into the record that replaces the
      # instance's at the first resolution, so a configured `sandbox_package`
      # entry lost `sandbox` from its first start, without a word. `sbo` is
      # what such a start left in the store: a resolved record saved as
      # `process`, then configured as `sandbox_package` again.
      type P =
        LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicPlacementChoiceKind

      for profiledArm in [false, true]:
        let profiled = profiledArm # captured by the procs below
        let tag = (if profiled: "v1" else: "none")
        checkpoint "profile: " & tag
        let baseDir = work / ("g992-" & tag)
        let storeDir = baseDir / "store"
        let stateDir = baseDir / "state"
        let rtId =
          if profiled:
            "22222222-3333-4444-8555-666666666667"
          else:
            "22222222-3333-4444-8555-666666666666"
        let ambient =
          PermissionSetting(permission: HostAmbient, constraints: encodeCbor(cborMap()))
        proc sbPkg(placement, assignment: string): ModuleRecord =
          # What `host_config` makes of a `sandbox_package` or
          # `process_package` entry (`host_config.nim`, the package forms).
          result = pkgRecord(
            "sandbox_probe_module", "logos.sbprobe", "1.0.0", Opt.some(assignment)
          )
          result.placement = placement

        proc placementOf(rc: ptr LogosRuntimeControlBinding, inst: string): P =
          let sum = summaryOf(rc, rtId, inst)
          doAssert sum.selection.isSome
          doAssert sum.selection.get.implementation.kind ==
            LogosNSRuntimeControlExecutionSelectionImplementationChoiceKind.Hosted_dynamic
          sum.selection.get.implementation.arm_Hosted_dynamic.placement.kind

        proc outPath(inst: string): string =
          stateDir / inst / "sandbox.out"

        proc outLines(inst: string): seq[string] =
          try:
            readFile(outPath(inst)).splitLines.filterIt(it.len > 0)
          except IOError, OSError:
            @[]

        for a in ["sba", "sbo", "ppc"]:
          createDir(stateDir / a)
          writeFile(stateDir / a / "sandbox.cmd", "read /etc/passwd\n")
        proc boot(e: Engine, sboPlacement: string): bool =
          e.bootstrap(
            @[
              BootstrapInstance(instance: "c", record: client()),
              BootstrapInstance(instance: "hf", record: fakeRecord()),
              BootstrapInstance(instance: "pm", record: pmRecord()),
              BootstrapInstance(instance: "sba", record: sbPkg("sandbox", "sba")),
              BootstrapInstance(instance: "sbo", record: sbPkg(sboPlacement, "sbo")),
              BootstrapInstance(instance: "ppc", record: sbPkg("process", "ppc")),
            ],
            "c",
          ).isOk

        proc pmUp(e: Engine, rc: ptr LogosRuntimeControlBinding, install: bool) =
          doAssert e.start("hf").isOk
          doAssert e.start("pm").isOk
          var driver = openRoute(rc, fakeRoot, fakeSchema)
          var pm = openRoute(rc, pmRoot, pmSchema)
          defer:
            driver.release()
            pm.release()
          doAssert invoke(
            addr driver,
            FetchFakeSetReadinessRequest(
              readiness: FetchFakeSetReadinessRequestReadinessChoice(
                kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
              )
            ),
          ).isOk
          waitPmReady(e, pm, "logos.sbprobe", "1.0.0")
          if install:
            installPkg(pm, "logos.sbprobe", "1.0.0")

        proc sbConfig(): EngineConfig =
          result = hostedConfig(
            trustSb,
            catSb,
            storeDir = Opt.some(storeDir),
            stateRoot = Opt.some(stateDir),
            runtimeId = rtId,
          )
          writeStorageObjects(
            result.stateRoot.get, "f", catSb, [("sbprobe-1.0.0", pkgSbProbe100)]
          )
          if profiled:
            # logosd's shape (`compose.permissionsOf`): `host-ambient` for a
            # `process` entry, `[]` (default deny) for a `sandbox` one.
            result.permissions = profileV1
            result.initialSettings = @[
              InitialSettings(module: "client_module", permissions: @[ambient]),
              InitialSettings(module: "fetch_fake_module", permissions: @[ambient]),
              InitialSettings(module: PmModule, permissions: @[ambient]),
              InitialSettings(module: "sandbox_probe_module", permissions: @[]),
              InitialSettings(
                module: "sandbox_probe_module", instance: "ppc", permissions: @[ambient]
              ),
            ]

        proc startProbe(e: Engine, inst: string): Result[void, EngineError] =
          removeFile(outPath(inst))
          let r = e.start(inst)
          checkpoint inst & ": " & (if r.isErr: r.error.message else: "started")
          if r.isErr:
            return err(r.error)
          ok()

        # Run 1: the probe says no (test hook), so the Loader does not offer
        # `sandbox`. `sba`'s first start resolves its handoff and is refused:
        # with `process` in its record it would run. `sbo` is configured as
        # `process_package` with a `sandbox` entry's settings: what a start
        # before the fix did with a `sandbox_package` entry.
        block run1:
          setSandboxUnsupportedForTests(true)
          defer:
            setSandboxUnsupportedForTests(false)
          let e = openEngine(sbConfig()).tryGet
          defer:
            e.shutdown()
            check e.close()
          check boot(e, "process")
          let rc = latestClientRc()
          pmUp(e, rc, install = true)
          discard e.startProbe("sba")
          let v = e.view("sba").tryGet
          check v.state == msError
          check v.failure.isSome and
            v.failure.get.classification == "loader-unsupported-strategy"
          check rc.placementOf("sba") == P.Sandbox
          check outLines("sba").len == 0
          let old = e.startProbe("sbo")
          check rc.placementOf("sbo") == P.Process
          if profiled:
            # [G284] logosd gave the `sandbox` entry `[]`: as `process` it
            # lacks `host-ambient`, and every start is refused before any
            # host is made. It never ran.
            check old.isErr and old.error.code == ecNotAuthorised
            check e.view("sbo").tryGet.failure.get.classification == "authority-denied"
            check e.diagnostics.anyIt(
              "the permission settings of sbo lack logos-core-nim.host-ambient" in it
            )
            check outLines("sbo").len == 0
          else:
            # With no profile nothing checks the settings: it ran unconfined.
            check old.isOk
            check outLines("sbo").len == 1 and outLines("sbo")[0].startsWith("read ok ")
            check e.stop("sbo").isOk
          check e.startProbe("ppc").isOk
          check rc.placementOf("ppc") == P.Process
          check outLines("ppc").len == 1 and outLines("ppc")[0].startsWith("read ok ")

        # Run 2: the store reopened with the OS sandbox on and `sbo`
        # configured as `sandbox_package`. Both keep or take `sandbox` and run
        # confined; `ppc` stays `process`.
        block run2:
          let e = openEngine(sbConfig()).tryGet
          defer:
            e.shutdown()
            check e.close()
          check boot(e, "sandbox")
          let rc = latestClientRc()
          check e.diagnostics.countIt(
            "instance sbo takes its configured placement sandbox in place of the retained process" in
              it
          ) == 1
          check not e.diagnostics.anyIt(
            "instance sba takes its configured placement" in it
          )
          check rc.placementOf("sba") == P.Sandbox
          check rc.placementOf("sbo") == P.Sandbox
          check rc.placementOf("ppc") == P.Process
          if not sandboxSupported():
            # Inside Nix's macOS build sandbox: the records are the case there.
            if existsEnv("LCN_SANDBOX_LIVE_REQUIRED"):
              checkpoint(
                "LCN_SANDBOX_LIVE_REQUIRED is set, and the OS sandbox probe says " &
                  "unsupported (" & sandboxCapabilities().backend & ")"
              )
              fail()
            continue
          pmUp(e, rc, install = false)
          for inst in ["sba", "sba", "sbo"]:
            check e.startProbe(inst).isOk
            check e.view(inst).tryGet.state == msReady
            check rc.placementOf(inst) == P.Sandbox
            let got = outLines(inst)
            checkpoint inst & "'s probe: " & $got
            check got.len == 1
            if got.len == 1:
              # [G996] Confined: the default deny refuses a file outside the grants.
              check got[0].startsWith("read err ")
              check got[0].split("errno=")[^1] in [$EACCES, $EPERM]
            check e.stop(inst).isOk
          check e.startProbe("ppc").isOk
          check rc.placementOf("ppc") == P.Process
          let unconfined = outLines("ppc")
          checkpoint "ppc's probe: " & $unconfined
          check unconfined.len == 1 and unconfined[0].startsWith("read ok ")

    test "[IMPL-DECISION G730] a handoff is verified off the Runtime thread: other requests, a stop and a replayed create_module meanwhile":
      let cfg = hostedConfig(trustOnlyKey1, catMain)
      writeStorageObjects(
        cfg.stateRoot.get, "f", catMain, [("meter-1.0.0", pkgMeter100)]
      )
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        check e.close()
      check e.started(client(), "c").state == msReady
      let rc = latestClientRc()
      check e.started(fakeRecord(), "hf").state == msReady
      check e.started(pmRecord(), "pm").state == msReady
      var driver = openRoute(rc, fakeRoot, fakeSchema)
      var pm = openRoute(rc, pmRoot, pmSchema)
      defer:
        driver.release()
        pm.release()
      check invoke(
        addr driver,
        FetchFakeSetReadinessRequest(
          readiness: FetchFakeSetReadinessRequestReadinessChoice(
            kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
          )
        ),
      ).isOk
      waitPmReady(e, pm, "logos.meter", "1.0.0")
      installPkg(pm, "logos.meter", "1.0.0")
      check e.create(
        pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("m1")), "m1"
      ).isOk
      check e.setPackagePin(MeterModule, "logos.meter", "1.0.0", "process").isOk

      var jobs: array[4, SideCall]
      for j in jobs.mitems:
        j.e = e
        j.rc = rc
      var threads: array[4, Thread[ptr SideCall]]
      var running = 0
      defer:
        holdHandoffsForTests(false)
        for i in 0 ..< running:
          joinThread(threads[i])
      proc spawn(run: proc(j: ptr SideCall) {.thread.}): ptr SideCall =
        result = addr jobs[running]
        createThread(threads[running], run, result)
        inc running

      # A start whose handoff is being verified: the Runtime answers others.
      holdHandoffsForTests(true)
      let starting = spawn(sideStart)
      doAssert waitUntil(
        proc(): bool =
          handoffsHeldForTests() == 1,
        Answer,
      )
      let viewing = spawn(sideView)
      doAssert waitUntil(
        proc(): bool =
          viewing.done.load
      )
      check viewing.ok.load
      check not starting.done.load
      # A stop ends it at once; what the verification gives later is not used.
      check e.stop("m1").isOk
      check waitUntil(
        proc(): bool =
          starting.done.load
      )
      holdHandoffsForTests(false)
      check waitUntil(
        proc(): bool =
          handoffsHeldForTests() == 0
      )
      check e.view("m1").tryGet.state == msUnloaded
      check e.view("m1").tryGet.execution.intent == inStopped
      check e.start("m1").isOk

      # A create_module whose handoff is being verified: its replay joins it.
      holdHandoffsForTests(true)
      let creating = spawn(sideCreate)
      doAssert waitUntil(
        proc(): bool =
          handoffsHeldForTests() == 1,
        Answer,
      )
      let replayed = spawn(sideCreate)
      check e.view("m1").tryGet.state == msReady
      sleep(50)
      check not creating.done.load and not replayed.done.load
      holdHandoffsForTests(false)
      check waitUntil(
        proc(): bool =
          creating.done.load and replayed.done.load,
        Answer,
      )
      check creating.ok.load and replayed.ok.load
      check e.list().countIt(it.module == MeterModule) == 2 # m1 and the one created

    test "[CAP-0188] [IMPL-DECISION G731] a create_module waiting for its handoff is authorized again before the instance is made (review C11)":
      fakeca.resetFake()
      var cfg = hostedConfig(trustOnlyKey1, catMain)
      cfg.statics.add(fakeca.fakeCaRegistration())
      cfg.authority = Opt.some(
        AuthorityPolicy(instance: "ca", evaluationDeadline: initDuration(seconds = 60))
      )
      writeStorageObjects(
        cfg.stateRoot.get, "f", catMain, [("meter-1.0.0", pkgMeter100)]
      )
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        check e.close()
      check e.started(fakeca.fakeCaRecord(), "ca").state == msReady
      check e.authorityBound()[0]
      check e.started(client(), "c").state == msReady
      let rc = latestClientRc()
      check e.started(fakeRecord(), "hf").state == msReady
      check e.started(pmRecord(), "pm").state == msReady
      var driver = openRoute(rc, fakeRoot, fakeSchema)
      var pm = openRoute(rc, pmRoot, pmSchema)
      defer:
        driver.release()
        pm.release()
      check invoke(
        addr driver,
        FetchFakeSetReadinessRequest(
          readiness: FetchFakeSetReadinessRequestReadinessChoice(
            kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
          )
        ),
      ).isOk
      waitPmReady(e, pm, "logos.meter", "1.0.0")
      installPkg(pm, "logos.meter", "1.0.0")
      check e.setPackagePin(MeterModule, "logos.meter", "1.0.0", "process").isOk

      var job: SideCall
      job.e = e
      job.rc = rc
      var thread: Thread[ptr SideCall]
      holdHandoffsForTests(true)
      createThread(thread, sideCreate, addr job)
      let held = waitUntil(
        proc(): bool =
          handoffsHeldForTests() == 1,
        Answer,
      )
      check held
      # The policy that allowed it is replaced by one that denies it.
      fakeca.setScript(fakeca.rule(fakeca.vDeny, "rc:create_module"))
      check fakeca.publish(PolicyChangedName, fakeca.policyChanged(0, 1))
      holdHandoffsForTests(false)
      joinThread(thread)
      check ErrorCode(job.code.load) == ecNotAuthorised
      check e.list().countIt(it.module == MeterModule) == 0
      # Nothing is kept for the key: once the policy allows it, it creates.
      fakeca.setScript()
      check fakeca.publish(PolicyChangedName, fakeca.policyChanged(1, 2))
      check createViaRc(rc, MeterModule, "held-k1").kind ==
        LogosNSRuntimeControlCreateModuleResponseKind.Map_instance_module
      check e.list().countIt(it.module == MeterModule) == 1

    test "[IMPL-DECISION G731] a create_module whose handoff failed at once is answered when shutdown ends its second decision":
      fakeca.resetFake()
      var cfg = hostedConfig(trustOnlyKey1, catMain)
      cfg.statics.add(fakeca.fakeCaRegistration())
      cfg.authority = Opt.some(
        AuthorityPolicy(instance: "ca", evaluationDeadline: initDuration(seconds = 60))
      )
      let e = openEngine(cfg).tryGet
      check e.started(fakeca.fakeCaRecord(), "ca").state == msReady
      check e.authorityBound()[0]
      check e.started(client(), "c").state == msReady
      check e.setPackagePin(MeterModule, "logos.meter", "1.0.0", "process").isOk
      # No Package Manager is bound, so the handoff fails inside the request. The
      # first decision allows; with no `valid_until` it is not kept, and the second
      # one is being evaluated when shutdown begins.
      fakeca.setScript(
        fakeca.Rule(what: "rc:create_module", verdict: fakeca.vHang, validMs: 0)
      )
      fakeca.hold(passes = 1)
      let job = createShared(SideCall)
      job.e = e
      job.rc = latestClientRc()
      let threads = createShared(array[2, Thread[ptr SideCall]])
      createThread(threads[0], sideCreate, job)
      doAssert waitUntil(
        proc(): bool =
          fakeca.hanging.load == 1
      )
      check not job.done.load
      createThread(threads[1], sideShutdown, job)
      # On a failure nothing is freed: the call still waits for its answer.
      doAssert waitUntil(
        proc(): bool =
          job.done.load
      )
      check ErrorCode(job.code.load) == ecNotReady
      fakeca.release()
      joinThread(threads[0])
      joinThread(threads[1])
      check e.close()
      deallocShared(threads)
      deallocShared(job)

    test "[PKG-0289] [PKG-0349] [PKG-0350] [PKG-0351] [TXT-0545] a realized provider whose primary contract, implements or extends differ from the handoff's is refused at bind, with the cause; the exact set is accepted":
      let cfg = hostedConfig(trustOnlyKey1, catMain)
      writeStorageObjects(
        cfg.stateRoot.get,
        "f",
        catMain,
        [
          ("wrong-1.0.0", pkgWrongContract),
          ("badext-1.0.0", pkgWrongExtends),
          ("fetch-1.0.0", pkgFetch),
          ("fetchless-1.0.0", pkgFetchLess),
          ("fetchmore-1.0.0", pkgFetchMore),
        ],
      )
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        check e.close()
      check e.started(client(), "c").state == msReady
      let rc = latestClientRc()
      check e.started(fakeRecord(), "hf").state == msReady
      check e.started(pmRecord(), "pm").state == msReady
      var driver = openRoute(rc, fakeRoot, fakeSchema)
      var pm = openRoute(rc, pmRoot, pmSchema)
      defer:
        driver.release()
        pm.release()
      check invoke(
        addr driver,
        FetchFakeSetReadinessRequest(
          readiness: FetchFakeSetReadinessRequestReadinessChoice(
            kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
          )
        ),
      ).isOk
      waitPmReady(e, pm, "logos.wrong", "1.0.0")
      installPkg(pm, "logos.wrong", "1.0.0")
      installPkg(pm, "logos.badext", "1.0.0")

      for p in ["logos.fetch", "logos.fetchless", "logos.fetchmore"]:
        installPkg(pm, p, "1.0.0")

      const Implemented =
        "the implemented interface contracts differ from the expected ones"
      for (module, package, instance, cause) in [
        (
          MeterModule, "logos.wrong", "bad-primary",
          "the primary contract differs from the expected one",
        ),
        (
          MeterModule, "logos.badext", "bad-ext",
          "the extended contracts differ from the expected ones",
        ),
        ("fetch_fake_module", "logos.fetchless", "bad-impl-less", Implemented),
        ("fetch_fake_module", "logos.fetchmore", "bad-impl-more", Implemented),
      ]:
        checkpoint instance
        check e.create(pkgRecord(module, package, "1.0.0"), instance).isOk
        discard e.start(instance)
        let v = e.view(instance).tryGet
        check v.state == msError
        check v.failure.isSome and v.failure.get.kind == fkInitializationFailed
        check v.failure.isSome and v.failure.get.reason == cause
        # No ready invocation path (PKG-0349).
        check not v.provider
      check e.create(
        pkgRecord("fetch_fake_module", "logos.fetch", "1.0.0"), "good-impl"
      ).isOk
      let good = e.start("good-impl")
      check good.isOk and good.get.state == msReady

    test "[RUN-0997] [RUN-1000] upgrade under package pins: installing v2 leaves v1 intact; pin change refused; replacement + state_transfers succeeds":
      let baseDir = work / "pkg-upgrade"
      let storeDir = baseDir / "store"
      let stateDir = baseDir / "state"
      let sharedWork = baseDir / "work"
      let rtId = "22222222-3333-4444-8555-666666666666"

      # Run 1: install v1 and v2; m_v1 pinned to 1.0.0 writes state marker and stays on 1.0.0.
      block run1:
        let cfg = hostedConfig(
          trustOnlyKey1,
          catMain,
          storeDir = Opt.some(storeDir),
          stateRoot = Opt.some(stateDir),
          workDirOverride = Opt.some(sharedWork),
          runtimeId = rtId,
        )
        writeStorageObjects(
          cfg.stateRoot.get,
          "f",
          catMain,
          [("meter-1.0.0", pkgMeter100), ("meter-2.0.0", pkgMeter200)],
        )
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          check e.close()
        check e.bootstrap(
          @[
            BootstrapInstance(instance: "c", record: client()),
            BootstrapInstance(instance: "hf", record: fakeRecord()),
            BootstrapInstance(instance: "pm", record: pmRecord()),
            BootstrapInstance(
              instance: "m_v1",
              record: pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("st_v1")),
            ),
          ],
          "c",
        ).isOk
        let rc = latestClientRc()
        check e.start("hf").isOk
        check e.start("pm").isOk
        var driver = openRoute(rc, fakeRoot, fakeSchema)
        var pm = openRoute(rc, pmRoot, pmSchema)
        defer:
          driver.release()
          pm.release()
        check invoke(
          addr driver,
          FetchFakeSetReadinessRequest(
            readiness: FetchFakeSetReadinessRequestReadinessChoice(
              kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
            )
          ),
        ).isOk
        waitPmReady(e, pm, "logos.meter", "1.0.0")
        installPkg(pm, "logos.meter", "1.0.0")
        check e.start("m_v1").isOk
        writeFile(stateDir / "st_v1" / "marker.txt", "kept-state")
        # Installing v2.0.0 never alters m_v1.
        installPkg(pm, "logos.meter", "2.0.0")
        check summaryOf(rc, rtId, "m_v1").selection.get.package.get.version == "1.0.0"

      # Run 2: changing m_v1's pin in-place to 2.0.0 is REFUSED by reconcile.
      block run2Refused:
        let cfg = hostedConfig(
          trustOnlyKey1,
          catMain,
          storeDir = Opt.some(storeDir),
          stateRoot = Opt.some(stateDir),
          workDirOverride = Opt.some(sharedWork),
          runtimeId = rtId,
        )
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          check e.close()
        let b = e.bootstrap(
          @[
            BootstrapInstance(instance: "c", record: client()),
            BootstrapInstance(instance: "hf", record: fakeRecord()),
            BootstrapInstance(instance: "pm", record: pmRecord()),
            BootstrapInstance(
              instance: "m_v1",
              record: pkgRecord(MeterModule, "logos.meter", "2.0.0", Opt.some("st_v1")),
            ),
          ],
          "c",
        )
        check b.isErr and b.error.code == ecInvalidParams

      # Run 3: replacement instance m_v2 pinned to 2.0.0 + state_transfers move from m_v1 -> m_v2 succeeds!
      block run3Replacement:
        let cfg = hostedConfig(
          trustOnlyKey1,
          catMain,
          storeDir = Opt.some(storeDir),
          stateRoot = Opt.some(stateDir),
          workDirOverride = Opt.some(sharedWork),
          runtimeId = rtId,
        )
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          check e.close()
        let b = e.bootstrap(
          @[
            BootstrapInstance(instance: "c", record: client()),
            BootstrapInstance(instance: "hf", record: fakeRecord()),
            BootstrapInstance(instance: "pm", record: pmRecord()),
            BootstrapInstance(
              instance: "m_v2",
              record: pkgRecord(MeterModule, "logos.meter", "2.0.0", Opt.some("st_v2")),
            ),
          ],
          "c",
          transfers = @[StateTransfer(source: "m_v1", target: "m_v2", mode: tmMove)],
        )
        check b.isOk
        check e.view("m_v1").isErr # retired!
        check fileExists(stateDir / "st_v2" / "marker.txt")
        check readFile(stateDir / "st_v2" / "marker.txt") == "kept-state"
        let rc = latestClientRc()
        check e.start("hf").isOk
        check e.start("pm").isOk
        var driver = openRoute(rc, fakeRoot, fakeSchema)
        var pm = openRoute(rc, pmRoot, pmSchema)
        defer:
          driver.release()
          pm.release()
        check invoke(
          addr driver,
          FetchFakeSetReadinessRequest(
            readiness: FetchFakeSetReadinessRequestReadinessChoice(
              kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
            )
          ),
        ).isOk
        waitPmReady(e, pm, "logos.meter", "2.0.0")
        # The moved state admits nothing by itself: a replacement whose package is
        # not accepted does not start, and starts once it is (RUN-1000).
        removePkg(pm, "logos.meter", "2.0.0")
        let unaccepted = e.start("m_v2")
        check unaccepted.isErr and unaccepted.error.code == ecNotReady
        let vNot = e.view("m_v2").tryGet
        check vNot.state == msUnloaded
        check vNot.failure.isSome and vNot.failure.get.kind == fkPrerequisiteUnavailable
        check readFile(stateDir / "st_v2" / "marker.txt") == "kept-state"
        installPkg(pm, "logos.meter", "2.0.0")
        let s2 = e.start("m_v2")
        check s2.isOk and s2.get.state == msReady
        check summaryOf(rc, rtId, "m_v2").selection.get.package.get.version == "2.0.0"

    # A retired instance's state goes to a new instance (DECISIONS G1504 to G1506) ------

    type Site = object
      ## One deployment across runs of its Runtime: `c`, the fake storage module and the
      ## Package Manager, and instances that `c` makes on a pin.
      name, runtimeId: string

    proc site(name: string): Site =
      removeDir(work / name)
      inc suiteIdx
      Site(
        name: name, runtimeId: "99999999-8888-4777-8666-" & align($suiteIdx, 12, '0')
      )

    proc stateDir(s: Site): string =
      work / s.name / "state"

    proc storeDir(s: Site): string =
      work / s.name / "store"

    const Objects = ["meter-1.0.0", "meter-1.0.0-key2", "meter-2.0.0", "other-9.0.0"]

    template runningWith(
        s: Site,
        catalog: seq[byte],
        e, rc, pm: untyped,
        extra: seq[BootstrapInstance],
        moves: seq[StateTransfer],
        body: untyped,
    ) =
      block:
        let cfg = hostedConfig(
          trustBoth,
          catalog,
          storeDir = Opt.some(s.storeDir),
          stateRoot = Opt.some(s.stateDir),
          workDirOverride = Opt.some(work / s.name / "work"),
          runtimeId = s.runtimeId,
        )
        writeStorageObjects(
          s.stateDir,
          "f",
          catalog,
          [
            (Objects[0], pkgMeter100),
            (Objects[1], pkgMeter100Key2),
            (Objects[2], pkgMeter200),
            (Objects[3], pkgOther900),
          ],
        )
        let e {.inject.} = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          check e.close()
        let booted = e.bootstrap(
          @[
            BootstrapInstance(instance: "c", record: client()),
            BootstrapInstance(instance: "hf", record: fakeRecord()),
            BootstrapInstance(instance: "pm", record: pmRecord()),
          ] & extra,
          "c",
          transfers = moves,
        )
        doAssert booted.isOk, booted.error.message
        let rc {.inject.} = latestClientRc()
        doAssert e.start("hf").isOk and e.start("pm").isOk
        var driver = openRoute(rc, fakeRoot, fakeSchema)
        var pm {.inject.} = openRoute(rc, pmRoot, pmSchema)
        defer:
          driver.release()
          pm.release()
        doAssert invoke(
          addr driver,
          FetchFakeSetReadinessRequest(
            readiness: FetchFakeSetReadinessRequestReadinessChoice(
              kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
            )
          ),
        ).isOk
        waitPmReady(e, pm, "logos.meter", "1.0.0")
        body

    template running(s: Site, e, rc, pm: untyped, body: untyped) =
      s.runningWith(
        catMain, e, rc, pm, newSeq[BootstrapInstance](), newSeq[StateTransfer]()
      ):
        body

    var createKeys = 0
    proc made(
        e: Engine,
        rc: ptr LogosRuntimeControlBinding,
        version = "1.0.0",
        package = "logos.meter",
    ): string =
      ## An instance that `c` creates on `package`, as an app's install does.
      inc createKeys
      doAssert e.setPackagePin(MeterModule, package, version, "process").isOk
      let r = createViaRc(rc, MeterModule, "app-" & $createKeys)
      doAssert r.kind ==
        LogosNSRuntimeControlCreateModuleResponseKind.Map_instance_module
      r.arm_Map_instance_module.instance

    proc retired(e: Engine, rc: ptr LogosRuntimeControlBinding, instance: string) =
      let r = rc.rcCall(
        "retire_module",
        encode(
          LogosNSRuntimeControlRetireModuleRequest(
            target: LogosNSRuntimeModuleInstanceAddress(
              runtime_instance_id: e.runtimeInstanceId, module_instance_id: instance
            ),
            expected_execution_revision: e.view(instance).tryGet.execution.revision,
          )
        ).tryGet,
      )
      doAssert r.code == ecOk, r.message

    proc dirOfLive(s: Site, e: Engine, instance: string): string =
      s.stateDir / e.view(instance).tryGet.stateAssignment.get

    proc rootOf(
        pm: var LogosRouteHandle, version = "1.0.0", package = "logos.meter"
    ): Digest =
      ## What a deployment pins: the value root of the installed package's manifest.
      let v = pm.pmCall(
        "inspect_package",
        cborMap((cbor("package"), cbor(package)), (cbor("version"), cbor(version))),
      )
      let b = v
        .lookup("inspection").get
        .lookup("manifest_commitment").get
        .lookup("value_root").get.bytes
      for i in 0 ..< 32:
        result[i] = b[i]

    proc wanted(
        source: string, root: Digest, version = "1.0.0", signer = @orgPub1
    ): UpgradeRequest =
      UpgradeRequest(
        source: source,
        module: MeterModule,
        pin: PackagePin(package: "logos.meter", version: version),
        placement: "process",
        expectedRoot: root,
        requireSigner: signer,
      )

    proc stateOf(e: Engine, instance: string): RetiredState =
      for s in e.retiredStates(MeterModule).tryGet:
        if s.instance == instance:
          return s
      doAssert false, instance & " left no state of " & MeterModule

    test "[RUN-1000] [IMPL-DECISION G1504] [IMPL-DECISION G1505] what a retired app instance stored is read by the instance that an upgrade makes, once; a plain create starts empty":
      let s = site("up-take")
      var first, second, third: string
      s.running(e, rc, pm):
        installPkg(pm, "logos.meter", "1.0.0")
        installPkg(pm, "logos.meter", "2.0.0")
        first = e.made(rc)
        check e.instanceFacts(first).tryGet.facts.get.floor.isNone
        check e.start(first).tryGet.state == msReady
        check e.instanceFacts(first).tryGet.facts.get.floor == Opt.some("1.0.0")
        writeFile(s.dirOfLive(e, first) / "marker", "kept")
        check e.stop(first).tryGet.state == msUnloaded
        check e.retiredStates(MeterModule).tryGet.len == 0
        let live = e.upgradeInstance(wanted(first, rootOf(pm, "2.0.0"), "2.0.0"))
        check live.isErr and live.error.error.code == ecInvalidParams
        check live.error.refusal.isNone and not live.error.unknown
        e.retired(rc, first)

        let left = e.stateOf(first)
        check left.present and left.movingTo.isNone
        check readFile(left.dir / "marker") == "kept"
        let f = left.facts.get
        check f.module == MeterModule and f.selection.package == "logos.meter"
        check f.selection.version == "1.0.0"
        check f.selection.signerPublicKey == @orgPub1
        check f.floor == Opt.some("1.0.0") and f.retiredSeq == 1 and f.retiredAt > 0

        # Without the upgrade a new instance has a directory of its own.
        let plain = e.made(rc)
        check e.start(plain).tryGet.state == msReady
        check not fileExists(s.dirOfLive(e, plain) / "marker")
        check e.stop(plain).tryGet.state == msUnloaded

        let up = e.upgradeInstance(wanted(first, rootOf(pm, "2.0.0"), "2.0.0"))
        check up.isOk
        second = up.tryGet.instance
        check not up.tryGet.directoryOwed
        check second notin [first, plain]
        let v = e.view(second).tryGet
        check v.state == msUnloaded and v.execution.intent == inUninitialized
        check readFile(s.dirOfLive(e, second) / "marker") == "kept"
        check not dirExists(left.dir)
        # It was started at 1.0.0 only, so far.
        check e.instanceFacts(second).tryGet.facts.get.floor == Opt.some("1.0.0")
        check e.start(second).tryGet.state == msReady
        check summaryOf(rc, s.runtimeId, second).selection.get.package.get.version ==
          "2.0.0"
        check e.instanceFacts(second).tryGet.facts.get.floor == Opt.some("2.0.0")

        # The state went once, and the Runtime says where to.
        check not e.stateOf(first).present
        let again = e.upgradeInstance(wanted(first, rootOf(pm, "2.0.0"), "2.0.0"))
        check again.isErr and again.error.refusal == Opt.some(srNoState)
        check e.replacementOf(first).tryGet == Opt.some(second)
        check e.replacementOf(plain).tryGet.isNone
      s.running(e, rc, pm):
        check e.replacementOf(first).tryGet == Opt.some(second)
        check e.stateOf(first).facts.get.retiredSeq == 1
        check e.instanceFacts(second).tryGet.facts.get.floor == Opt.some("2.0.0")
        check readFile(s.dirOfLive(e, second) / "marker") == "kept"
        check e.stop(second).isOk
        e.retired(rc, second)
        check e.stateOf(second).facts.get.retiredSeq == 2
        check e.replacementOf(first).tryGet.isNone
        # Taken on, from one instance to the next.
        let up = e.upgradeInstance(wanted(second, rootOf(pm, "2.0.0"), "2.0.0"))
        third = up.tryGet.instance
        check readFile(s.dirOfLive(e, third) / "marker") == "kept"

    test "[IMPL-DECISION G1504] the floor is the highest version whose start was accepted on a state: it goes with the state, and a stop alone does not raise it":
      let s = site("up-floor")
      s.running(e, rc, pm):
        installPkg(pm, "logos.meter", "1.0.0")
        installPkg(pm, "logos.meter", "2.0.0")
        let (one, two) = (rootOf(pm, "1.0.0"), rootOf(pm, "2.0.0"))
        # Never started, but stopped, as an app's removal stops each instance.
        let fresh = e.made(rc, "2.0.0")
        check e.stop(fresh).isOk
        check e.view(fresh).tryGet.execution.intent == inStopped
        e.retired(rc, fresh)
        check e.stateOf(fresh).facts.get.floor.isNone
        createDir(e.stateOf(fresh).dir)
        let lower = e.upgradeInstance(wanted(fresh, one)).tryGet.instance
        # Now 1.0.0 was started on it, and 2.0.0 takes it and is only stopped.
        check e.start(lower).tryGet.state == msReady
        check e.stop(lower).isOk
        e.retired(rc, lower)
        let higher = e.upgradeInstance(wanted(lower, two, "2.0.0")).tryGet.instance
        check e.stop(higher).isOk
        e.retired(rc, higher)
        check e.stateOf(higher).facts.get.floor == Opt.some("1.0.0")
        check e.stateOf(higher).facts.get.selection.version == "2.0.0"
        let back = e.upgradeInstance(wanted(higher, one)).tryGet.instance
        e.retired(rc, back)
        let up = e.upgradeInstance(wanted(back, two, "2.0.0")).tryGet.instance
        check e.start(up).tryGet.state == msReady
        check e.stop(up).isOk
        e.retired(rc, up)
        let below = e.upgradeInstance(wanted(up, one))
        check below.isErr and below.error.refusal == Opt.some(srFloor)
        check e.stateOf(up).present
        let same = e.upgradeInstance(wanted(up, two, "2.0.0"))
        check same.isOk

    test "[IMPL-DECISION G1524] a state that was purged while the Runtime was stopped is no longer there for an upgrade":
      let s = site("up-purged")
      var old: string
      s.running(e, rc, pm):
        installPkg(pm, "logos.meter", "1.0.0")
        installPkg(pm, "logos.meter", "2.0.0")
        old = e.made(rc)
        check e.start(old).tryGet.state == msReady
        check e.stop(old).isOk
        e.retired(rc, old)
        check e.stateOf(old).present
      check purgeState(s.storeDir, s.stateDir, instance = Opt.some(old)).tryGet.removed
      s.running(e, rc, pm):
        let r = e.upgradeInstance(wanted(old, rootOf(pm, "2.0.0"), "2.0.0"))
        check r.isErr and r.error.refusal == Opt.some(srNoState)
        check e.retiredStates(MeterModule).tryGet.len == 0

    test "[IMPL-DECISION G1505] an upgrade is refused, with nothing changed, for another package, module or manifest, for what is not known or not kept, and when its write fails":
      let s = site("up-refused")
      var left: string
      let confirmed = BootstrapInstance(
        instance: "configured",
        record: pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("conf")),
      )
      s.runningWith(catMain, e, rc, pm, @[confirmed], newSeq[StateTransfer]()):
        installPkg(pm, "logos.meter", "1.0.0")
        installPkg(pm, "logos.other", "9.0.0")
        check e.start("configured").tryGet.state == msReady
        check e.instanceFacts("configured").tryGet.facts.isNone
        check not e.instanceFacts("configured").tryGet.created
        check e.instanceFacts("nobody").error.code == ecInvalidParams
        check e.stop("configured").isOk
        left = e.made(rc)
        check e.start(left).tryGet.state == msReady
        writeFile(s.dirOfLive(e, left) / "marker", "kept")
        check e.stop(left).isOk
        e.retired(rc, left)
        let root = rootOf(pm)
        let instances = e.list().len

        proc refusedWith(u: UpgradeRequest): (ErrorCode, Opt[StateRefusal]) =
          let r = e.upgradeInstance(u)
          doAssert r.isErr and not r.error.unknown
          (r.error.error.code, r.error.refusal)

        var u = wanted(left, rootOf(pm, "9.0.0", "logos.other"), "9.0.0")
        u.pin.package = "logos.other"
        check refusedWith(u) == (ecInvalidParams, Opt.some(srOtherPackage))
        u = wanted(left, root)
        u.module = "probe_module"
        check refusedWith(u) == (ecInvalidParams, Opt.none(StateRefusal))
        u = wanted(left, root)
        u.placement = "nowhere"
        check refusedWith(u) == (ecInvalidParams, Opt.none(StateRefusal))
        check refusedWith(wanted("nobody", root)) ==
          (ecInvalidParams, Opt.none(StateRefusal))
        var other = root
        other[0] = other[0] xor 1
        check refusedWith(wanted(left, other)) ==
          (ecInvalidParams, Opt.none(StateRefusal))
        # 2.0.0 is not installed: the Package Manager refuses the handoff.
        check refusedWith(wanted(left, root, "2.0.0")) ==
          (ecModule, Opt.none(StateRefusal))
        if not asRoot():
          let blocked = s.storeDir / (SnapshotName & ".tmp")
          createDir(blocked)
          check refusedWith(wanted(left, root)) == (ecModule, Opt.none(StateRefusal))
          removeDir(blocked)
        check e.list().len == instances
        check readFile(e.stateOf(left).dir / "marker") == "kept"
        check toSeq(walkFiles(s.storeDir / "xfer-*")).len == 0
      s.running(e, rc, pm):
        # `configured` is no longer named: once retired, its state is the operator's.
        e.retired(rc, "configured")
        check e.retiredStates(MeterModule).tryGet.mapIt(it.instance) == @[left]
        check e.retiredStates().tryGet.mapIt(it.instance) == @[left, "configured"]
        let r = e.upgradeInstance(wanted("configured", rootOf(pm)))
        check r.isErr and r.error.refusal == Opt.some(srNoFacts)
        check e.upgradeInstance(wanted(left, rootOf(pm))).isOk

    test "[IMPL-DECISION G1505] a package signed by another key takes the state only when the owner names that key":
      let s = site("up-signer")
      var left: string
      s.running(e, rc, pm):
        installPkg(pm, "logos.meter", "1.0.0")
        left = e.made(rc)
        check e.start(left).tryGet.state == msReady
        check e.stop(left).isOk
        e.retired(rc, left)
        removePkg(pm, "logos.meter", "1.0.0")
      s.runningWith(
        catKey2, e, rc, pm, newSeq[BootstrapInstance](), newSeq[StateTransfer]()
      ):
        installPkg(pm, "logos.meter", "1.0.0")
        let root = rootOf(pm)
        let r = e.upgradeInstance(wanted(left, root))
        check r.isErr and r.error.refusal == Opt.some(srOtherPublisher)
        let named = e.upgradeInstance(wanted(left, root, signer = @orgPub2))
        check named.isOk
        check e.instanceFacts(named.tryGet.instance).tryGet.facts.get.selection.signerPublicKey ==
          @orgPub2
        # Its own key goes on being accepted when the owner names another one.
        let up = named.tryGet.instance
        e.retired(rc, up)
        check e.upgradeInstance(wanted(up, root, signer = @orgPub1)).isOk

    test "[IMPL-DECISION G1506] a move whose rename fails is made: the instance does not start empty, its next start makes the rename, a bootstrap goes on without it, and nobody else gets the state":
      if asRoot():
        skip()
        break
      let s = site("up-owed")
      var left, up: string
      var taking = client()
      taking.stateAssignment = Opt.some("t-state")
      let taker = BootstrapInstance(instance: "taker", record: taking)
      s.running(e, rc, pm):
        installPkg(pm, "logos.meter", "1.0.0")
        left = e.made(rc)
        check e.start(left).tryGet.state == msReady
        writeFile(s.dirOfLive(e, left) / "marker", "kept")
        check e.stop(left).isOk
        e.retired(rc, left)
        let root = rootOf(pm)
        # Nothing can be renamed in the state root.
        setFilePermissions(s.stateDir, {fpUserRead, fpUserExec})
        let r = e.upgradeInstance(wanted(left, root))
        setFilePermissions(s.stateDir, {fpUserRead, fpUserWrite, fpUserExec})
        check r.isOk and r.tryGet.directoryOwed
        up = r.tryGet.instance
        check e.replacementOf(left).tryGet == Opt.some(up)
        check e.stateOf(left).present and e.stateOf(left).movingTo == Opt.some(up)
        let twice = e.upgradeInstance(wanted(left, root))
        check twice.isErr and twice.error.refusal == Opt.some(srBeingMoved)
        check twice.error.movingTo == up
        setFilePermissions(s.stateDir, {fpUserRead, fpUserExec})
        let held = e.start(up)
        setFilePermissions(s.stateDir, {fpUserRead, fpUserWrite, fpUserExec})
        check held.isErr or held.tryGet.state == msError
        check e.view(up).tryGet.failure.get.reason ==
          "the state moved to this instance is not in place yet"
        check e.stop(up).isOk
        check e.stateOf(left).present
      s.running(e, rc, pm):
        # The open made it.
        check readFile(s.dirOfLive(e, up) / "marker") == "kept"
        check e.start(up).tryGet.state == msReady
        check e.stop(up).isOk
        # The case again, and now the open cannot make it either.
        e.retired(rc, up)
        setFilePermissions(s.stateDir, {fpUserRead, fpUserExec})
        let r = e.upgradeInstance(wanted(up, rootOf(pm)))
        setFilePermissions(s.stateDir, {fpUserRead, fpUserWrite, fpUserExec})
        check r.tryGet.directoryOwed
        left = up
        up = r.tryGet.instance
      block:
        var cfg = hostedConfig(
          trustBoth,
          catMain,
          storeDir = Opt.some(s.storeDir),
          stateRoot = Opt.some(s.stateDir),
          workDirOverride = Opt.some(work / s.name / "work"),
          runtimeId = s.runtimeId,
        )
        let named = @[
          BootstrapInstance(instance: "c", record: client()),
          BootstrapInstance(instance: "hf", record: fakeRecord()),
          BootstrapInstance(instance: "pm", record: pmRecord()),
        ]
        let e = openEngine(cfg).tryGet
        setFilePermissions(s.stateDir, {fpUserRead, fpUserExec})
        let taken = e.bootstrap(
          named & taker,
          "c",
          transfers = @[StateTransfer(source: left, target: "taker", mode: tmMove)],
        )
        check taken.isErr and taken.error.code == ecNotReady
        check "is still owed to " & up in taken.error.message
        e.shutdown()
        check e.close()
        let e2 = openEngine(cfg).tryGet
        check e2.bootstrap(named, "c").isOk
        check e2.stateOf(left).movingTo == Opt.some(up)
        setFilePermissions(s.stateDir, {fpUserRead, fpUserWrite, fpUserExec})
        e2.shutdown()
        check e2.close()
      s.running(e, rc, pm):
        check readFile(s.dirOfLive(e, up) / "marker") == "kept"
        check e.start(up).tryGet.state == msReady

    test "[RUN-1000] [IMPL-DECISION G1430] [IMPL-DECISION G1505] a state that a Module Host of its instance may still use is not moved until that host has ended":
      let s = site("up-held")
      s.running(e, rc, pm):
        installPkg(pm, "logos.meter", "1.0.0")
        let left = e.made(rc)
        check e.start(left).tryGet.state == msReady
        writeFile(s.dirOfLive(e, left) / "marker", "kept")
        check e.stop(left).isOk
        # What its module forked, say, still holds the lock when it is retired.
        let (taken, held) = takeHostLock(work / s.name / "work", left)
        check taken == loTaken
        e.retired(rc, left)
        let r = e.upgradeInstance(wanted(left, rootOf(pm)))
        check r.isErr and r.error.error.code == ecNotReady
        check r.error.refusal.isNone and not r.error.unknown
        check e.replacementOf(left).tryGet.isNone
        check readFile(e.stateOf(left).dir / "marker") == "kept"
        closeLock(held)
        let up = e.upgradeInstance(wanted(left, rootOf(pm))).tryGet
        check not up.directoryOwed
        check readFile(s.dirOfLive(e, up.instance) / "marker") == "kept"

    test "[PKG-0424] [PKG-0512] CA policy packages rule, non-matching signer denial, ModuleExecutionScope package/version/artifact, default_package_permissions, retire hook & protected grants":
      let baseDir = work / "pkg-ca"
      let storeDir = baseDir / "store"
      let stateDir = baseDir / "state"
      let workDir = baseDir / "work"
      let rtId = "33333333-4444-4555-8666-777777777777"
      createDir(baseDir)
      writeStorageObjects(
        stateDir,
        "f",
        catMain,
        [
          ("meter-1.0.0", pkgMeter100),
          ("meter-2.0.0", pkgMeter200),
          ("other-9.0.0", pkgOther900Bare),
        ],
      )

      let policyBytesRaw = policyBytes(
        @[
          allowRule(
            subject(modules = @["client_module"]),
            sorted(
              @[
                rcPattern(),
                mePattern(
                  subject(modules = @["fetch_fake_module"]),
                  @[
                    LcnApModuleExecutionActionsLIChoiceKind.Start,
                    LcnApModuleExecutionActionsLIChoiceKind.Stop,
                  ],
                ),
                mePattern(
                  subject(modules = @[PmModule]),
                  @[
                    LcnApModuleExecutionActionsLIChoiceKind.Start,
                    LcnApModuleExecutionActionsLIChoiceKind.Stop,
                  ],
                ),
                # Negative signer check: a rule targeting signers: [orgPub2] MUST NOT match
                # an orgPub1-signed package.
                mePattern(
                  subject(signers = @[@orgPub2]),
                  @[LcnApModuleExecutionActionsLIChoiceKind.Start],
                ),
                paPattern(
                  @[
                    LcnApActionKind.Establish_route, LcnApActionKind.Renew_route,
                    LcnApActionKind.Call,
                  ],
                  exact = SchemaCommitment(schema_root: @fakeRoot),
                ),
                paPattern(
                  @[
                    LcnApActionKind.Establish_route, LcnApActionKind.Renew_route,
                    LcnApActionKind.Call,
                  ],
                  exact = SchemaCommitment(schema_root: @pmRoot),
                ),
                # R l.3390: a rule targeting providers by packages: ["logos.meter"]
                # MUST match via InstanceFacts.selection.package!
                paPattern(
                  @[LcnApActionKind.Establish_route, LcnApActionKind.Call],
                  exact = SchemaCommitment(schema_root: @meterRoot),
                  providers = Opt.some(subject(packages = @["logos.meter"])),
                ),
                permPattern(HostAmbient),
              ]
            ),
          ),
          allowRule(
            subject(modules = @[PmModule]),
            sorted(
              @[
                rcPattern(),
                paPattern(
                  @[
                    LcnApActionKind.Establish_route, LcnApActionKind.Renew_route,
                    LcnApActionKind.Call, LcnApActionKind.Subscribe_event,
                  ],
                  exact = SchemaCommitment(schema_root: @LcnStorageFetchRoot),
                ),
                permPattern(HostAmbient),
              ]
            ),
          ),
          allowRule(
            subject(modules = @["fetch_fake_module"]),
            sorted(
              @[
                paPattern(
                  @[LcnApActionKind.Publish_event],
                  exact = SchemaCommitment(schema_root: @LcnStorageFetchRoot),
                ),
                permPattern(HostAmbient),
              ]
            ),
          ),
        ]
      )
      let policyObj = host_config_types.LcnAuthorityPolicy.fromCbor(
        decodeCbor(policyBytesRaw).tryGet
      ).tryGet

      let ambient = LcnAppPermissionSetting(
        permission: HostAmbient, constraints: encodeCbor(cborMap())
      )
      let appCfg = LcnAppConfig(
        runtime: LcnAppRuntime(
          work_dir: workDir,
          state_root: Opt.some(stateDir),
          store_dir: Opt.some(storeDir),
          runtime_instance_id: Opt.some(rtId),
          module_host: Opt.some(hostProgram),
          module_host_env: Opt.some(@SanitizerEnv),
          endpoint_dir: Opt.some(shortBase / "eca"),
        ),
        policy: LcnAppPolicy(
          kind: LcnAppPolicyKind.Capability_authority,
          arm_Capability_authority: LcnAppPolicyARCapabilityAuthorityMap(
            authority: "ca",
            policy: policyObj,
            evaluation_deadline_ms: Opt.some(60_000'u32),
          ),
        ),
        orchestration: "c",
        package_manager: Opt.some("pm"),
        permissions: Opt.some(
          LcnAppPermissions(
            initial: Opt.some(
              @[
                LcnAppInitialSettings(module: "client_module", permissions: @[ambient]),
                LcnAppInitialSettings(
                  module: "logos_capability_authority", permissions: @[ambient]
                ),
                LcnAppInitialSettings(
                  module: "fetch_fake_module", permissions: @[ambient]
                ),
                LcnAppInitialSettings(module: PmModule, permissions: @[ambient]),
              ]
            ),
            default_package_permissions: Opt.some(@[ambient]),
          )
        ),
        protected_inputs: Opt.some(
          @[
            LcnAppProtectedInput(
              instance: "pm", input: pmInput(trustOnlyKey1, catMain, rtId)
            )
          ]
        ),
        modules: @[
          LcnAppModule(
            instance: "c",
            module: "client_module",
            implementation: LcnAppImplementation(
              kind: LcnAppImplementationKind.Direct_static,
              arm_Direct_static:
                LcnAppImplementationARDirectStaticMap(binding: "client"),
            ),
          ),
          LcnAppModule(
            instance: "ca",
            module: "logos_capability_authority",
            state_assignment: Opt.some("ca-st"),
            implementation: LcnAppImplementation(
              kind: LcnAppImplementationKind.Direct_static,
              arm_Direct_static: LcnAppImplementationARDirectStaticMap(
                binding: "logos_capability_authority"
              ),
            ),
          ),
          LcnAppModule(
            instance: "hf",
            module: "fetch_fake_module",
            state_assignment: Opt.some("f"),
            primary_contract: Opt.some(SchemaCommitment(schema_root: @fakeRoot)),
            implements: Opt.some(@[SchemaCommitment(schema_root: @LcnStorageFetchRoot)]),
            implementation: LcnAppImplementation(
              kind: LcnAppImplementationKind.Process_hosted_dynamic,
              arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
                artifact: LcnAppArtifact(
                  id: "fetchfake",
                  local_path: fakeLib,
                  hash: @fakeDigest,
                  hash_suite: HashSuiteId,
                )
              ),
            ),
          ),
          LcnAppModule(
            instance: "pm",
            module: PmModule,
            state_assignment: Opt.some("p"),
            primary_contract: Opt.some(SchemaCommitment(schema_root: @pmRoot)),
            implementation: LcnAppImplementation(
              kind: LcnAppImplementationKind.Process_hosted_dynamic,
              arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
                artifact: LcnAppArtifact(
                  id: PmModule,
                  local_path: pmLib,
                  hash: @pmDigest,
                  hash_suite: HashSuiteId,
                )
              ),
            ),
          ),
        ],
      )

      let cfgBytes = appCfg.encode.tryGet
      var rCfg = LogosRuntimeConfig(
        abiVersion: RuntimeHostAbiVersion,
        structSize: csize_t(sizeof(LogosRuntimeConfig)),
        configurationFormat: cstring(AppConfigFormat),
        configuration: cast[ptr UncheckedArray[uint8]](unsafeAddr cfgBytes[0]),
        configurationLen: csize_t(cfgBytes.len),
      )
      var rt: ptr LogosRuntimeHandle
      check ErrorCode(runtimeCreate(addr rCfg, addr rt).code) == ecOk

      # Register client static binding.
      let syms = clientTable()
      var symNames: seq[string]
      for (n, _) in syms:
        symNames.add(n)
      var cSyms = newSeq[LogosRuntimeNativeSymbol](syms.len)
      for i in 0 ..< syms.len:
        cSyms[i] = LogosRuntimeNativeSymbol(
          name: cstring(symNames[i]),
          address: cast[LogosRuntimeSymbolAddress](syms[i][1]),
        )
      var bnd = LogosRuntimeNativeBinding(
        abiVersion: RuntimeHostAbiVersion,
        structSize: csize_t(sizeof(LogosRuntimeNativeBinding)),
        binding: cstring("client"),
        symbols: cast[ptr UncheckedArray[LogosRuntimeNativeSymbol]](addr cSyms[0]),
        symbolCount: csize_t(cSyms.len),
      )
      check ErrorCode(runtimeRegisterBinding(rt, addr bnd).code) == ecOk

      # Track retire hook invocations.
      var retiredCount: Atomic[int]
      check ErrorCode(runtimeSetOnRetire(rt, onRetireCb, addr retiredCount).code) == ecOk
      check ErrorCode(runtimeStart(rt).code) == ecOk
      defer:
        discard runtimeRequestShutdown(rt)
        discard runtimeWaitForShutdown(rt)
        discard runtimeDestroy(rt)

      let e = engineOf(rt)
      let rc = latestClientRc()

      # Start CA, hf, pm via Runtime Control.
      for (inst, modName) in [
        ("ca", "logos_capability_authority"),
        ("hf", "fetch_fake_module"),
        ("pm", PmModule),
      ]:
        let sr = rc.rcCall(
          "start_module",
          encode(
            LogosNSRuntimeControlStartModuleRequest(
              module: modName, instance: Opt.some(inst)
            )
          ).tryGet,
        )
        check sr.code == ecOk

      var driver = openRoute(rc, fakeRoot, fakeSchema)
      var pm = openRoute(rc, pmRoot, pmSchema)
      defer:
        driver.release()
        pm.release()
      check invoke(
        addr driver,
        FetchFakeSetReadinessRequest(
          readiness: FetchFakeSetReadinessRequestReadinessChoice(
            kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
          )
        ),
      ).isOk
      waitPmReady(e, pm, "logos.meter", "1.0.0")
      installPkg(pm, "logos.meter", "1.0.0")

      # Set runtime pin via host hook & create_module!
      check ErrorCode(
        runtimeSetPackagePin(rt, MeterModule, "logos.meter", "1.0.0", "process").code
      ) == ecOk
      let created = createViaRc(rc, MeterModule, "ca-k1")
      check created.kind ==
        LogosNSRuntimeControlCreateModuleResponseKind.Map_instance_module
      let instId = created.arm_Map_instance_module.instance

      # Verify runtimeInstanceHandoff returns verified facts (for logosd Option 2).
      let hInfo = runtimeInstanceHandoff(rt, instId).tryGet
      check hInfo.resolved
      check hInfo.placement == "process"
      check hInfo.package == "logos.meter"
      check hInfo.version == "1.0.0"
      check hInfo.signerPublicKey == @orgPub1
      check hInfo.primaryContract == Opt.some(meterRoot)
      check hInfo.providerId.len > 0
      # [G970] the verified requested permissions, as declared (PKG-0335),
      # for logosd's permission-set check; the reason crosses with them.
      check hInfo.requestedPermissions.len == 1
      check hInfo.requestedPermissions[0].permission == "host-ambient"
      check hInfo.requestedPermissions[0].constraints == encodeCbor(cborMap())
      check hInfo.requestedPermissions[0].reason == Opt.some("telemetry reading")

      # Verify facts table populated selection.package and selection.signer (orgPub1),
      # so a rule naming signers: [orgPub2] denies starting instId.
      let startReq = encode(
        LogosNSRuntimeControlStartModuleRequest(
          module: MeterModule, instance: Opt.some(instId)
        )
      ).tryGet

      # Without execution grant, starting instId is NOT_AUTHORISED (wrong signer orgPub2).
      let deniedStart = rc.rcCall("start_module", startReq)
      check deniedStart.code == ecNotAuthorised

      # Issue a protected grant whose ModuleExecutionScope pins EXACT package, version, AND artifact
      # (plus host-ambient permission). Succeeding proves Runtime passed all three into
      # ModuleExecutionScope (PKG-0512) AND default_package_permissions provisioned
      # host-ambient (D4)!
      proc execScopeOf(
          package, version, artifact: string, instance: Opt[string]
      ): Scope =
        toScope(
          ModuleExecutionScope(
            runtime: rtId,
            module: MeterModule,
            instance: instance,
            actions:
              @[MeAction(kind: MeActionKind.Start), MeAction(kind: MeActionKind.Stop)],
            modes: Opt.some(@[ExecMode(kind: ExecModeKind.Local_transport)]),
            placements: Opt.some(@[Placement(kind: PlacementKind.Process)]),
            package: Opt.some(package),
            version: Opt.some(version),
            artifact: Opt.some(artifact),
          )
        )

      let execScope = execScopeOf("logos.meter", "1.0.0", "meter", Opt.some(instId))
      let permScope = toScope(
        PermissionScope(permission: HostAmbient, constraints: encodeCbor(cborMap()))
      )
      let cAddr = Address(runtime_instance_id: rtId, module_instance_id: "c")
      # A grant for another package, version or artifact allows nothing here. It
      # names no instance: the authority refuses one that contradicts the
      # instance's own package or version.
      for (package, version, artifact) in [
        ("logos.other", "1.0.0", "meter"),
        ("logos.meter", "2.0.0", "meter"),
        ("logos.meter", "1.0.0", "meter-alt"),
      ]:
        var others =
          @[execScopeOf(package, version, artifact, Opt.none(string)), permScope]
        canonicalOrder(others)
        check runtimeIssueProtectedGrant(rt, "test.host", cAddr, others).isOk
        check rc.rcCall("start_module", startReq).code == ecNotAuthorised
      var scopes = @[execScope, permScope]
      canonicalOrder(scopes)
      let granted = runtimeIssueProtectedGrant(rt, "test.host", cAddr, scopes).tryGet
      check granted.grant_id.len > 0

      # Now start_module succeeds!
      let allowedStart = rc.rcCall("start_module", startReq)
      checkpoint allowedStart.message
      check allowedStart.code == ecOk

      # Verify policy rule naming `packages: ["logos.meter"]` (R l.3390) admits
      # establishing a route and calling the package-backed provider!
      var mh = openRoute(rc, meterRoot, meterSchema)
      let ping = invoke(addr mh, MeterReadRequest(channel: 2'u32))
      check ping.isOk
      mh.release()

      # Stop instId, revoke the protected grant, and verify start_module is denied again!
      let stopRes = rc.rcCall(
        "stop_module",
        encode(
          LogosNSRuntimeControlStopModuleRequest(
            module: MeterModule, instance: Opt.some(instId)
          )
        ).tryGet,
      )
      check stopRes.code == ecOk
      check waitUntil(
        proc(): bool =
          e.view(instId).tryGet.state == msUnloaded,
        Answer,
      )
      check runtimeRevokeProtectedGrant(rt, "test.host", granted.grant_id).isOk
      let afterRevoke = rc.rcCall("start_module", startReq)
      check afterRevoke.code == ecNotAuthorised

      # The refused grants above differ from this one only in the fact they name.
      var anyInstance =
        @[execScopeOf("logos.meter", "1.0.0", "meter", Opt.none(string)), permScope]
      canonicalOrder(anyInstance)
      check runtimeIssueProtectedGrant(rt, "test.host", cAddr, anyInstance).isOk
      check rc.rcCall("start_module", startReq).code == ecOk

      # Stop again (retire requires no requested intent).
      check e.stop(instId).isOk
      check waitUntil(
        proc(): bool =
          e.view(instId).tryGet.state == msUnloaded,
        Answer,
      )
      # Retire instId and verify runtimeSetOnRetire callback fired!
      let rev = e.view(instId).tryGet.execution.revision
      let retRes = rc.rcCall(
        "retire_module",
        encode(
          LogosNSRuntimeControlRetireModuleRequest(
            expected_execution_revision: rev,
            target: LogosNSRuntimeModuleInstanceAddress(
              runtime_instance_id: rtId, module_instance_id: instId
            ),
          )
        ).tryGet,
      )
      check retRes.code == ecOk
      let retResp =
        LogosNSRuntimeControlRetireModuleResponse.decode(retRes.response).tryGet
      check retResp.kind == LogosNSRuntimeControlRetireModuleResponseKind.Map
      check retiredCount.load == 1

      # [G970] A package that requests nothing: its handoff's list is empty.
      installPkg(pm, "logos.other", "9.0.0")
      check ErrorCode(
        runtimeSetPackagePin(rt, MeterModule, "logos.other", "9.0.0", "process").code
      ) == ecOk
      let bare = createViaRc(rc, MeterModule, "ca-k9")
      check bare.kind ==
        LogosNSRuntimeControlCreateModuleResponseKind.Map_instance_module
      let bareInfo =
        runtimeInstanceHandoff(rt, bare.arm_Map_instance_module.instance).tryGet
      check bareInfo.resolved and bareInfo.package == "logos.other"
      check bareInfo.requestedPermissions.len == 0

    test "[PKG-0423] [RUN-0996] signer-based policy facts: form (a)/(b), targets/providers/consumer subject, negative matching, grants & audit":
      let baseDir = work / "pkg-signer-policy"
      let storeDir = baseDir / "store"
      let stateDir = baseDir / "state"
      let caDir = stateDir / "ca-st"
      let rtId = "44444444-5555-4666-8777-888888888888"
      createDir(baseDir)
      writeStorageObjects(
        stateDir,
        "f",
        catMain,
        [("meter-1.0.0", pkgMeter100), ("probe-1.0.0", pkgProbe100)],
      )
      createDir(stateDir / "pa")
      writeFile(stateDir / "pa" / "probe.cmd", "serve\n")

      proc caRecord(): ModuleRecord =
        ModuleRecord(
          module: "logos_capability_authority",
          strategy: stDirectStatic,
          binding: "logos_capability_authority",
          primaryContract: Opt.some(caRoot),
          stateAssignment: Opt.some("ca-st"),
        )

      proc nonPkgMeterRecord(): ModuleRecord =
        ModuleRecord(
          module: MeterModule,
          strategy: stHostedDynamic,
          placement: "process",
          artifact: ArtifactRecord(
            id: "meter-direct",
            localPath: meterLib,
            hash: meterDigest,
            hashSuite: HashSuiteId,
          ),
          primaryContract: Opt.some(meterRoot),
        )

      let ambient =
        PermissionSetting(permission: HostAmbient, constraints: encodeCbor(cborMap()))
      let pol = policyBytes(
        @[
          allowRule(
            subject(modules = @["client_module"]),
            sorted(
              @[
                rcPattern(),
                mePattern(
                  subject(modules = @["fetch_fake_module"]),
                  @[
                    LcnApModuleExecutionActionsLIChoiceKind.Start,
                    LcnApModuleExecutionActionsLIChoiceKind.Stop,
                  ],
                ),
                mePattern(
                  subject(modules = @[PmModule]),
                  @[
                    LcnApModuleExecutionActionsLIChoiceKind.Start,
                    LcnApModuleExecutionActionsLIChoiceKind.Stop,
                  ],
                ),
                # Only signer-based execution rule for meter_module & probe_module.
                mePattern(
                  subject(signers = @[@orgPub1]),
                  @[
                    LcnApModuleExecutionActionsLIChoiceKind.Start,
                    LcnApModuleExecutionActionsLIChoiceKind.Stop,
                  ],
                ),
                paPattern(
                  @[
                    LcnApActionKind.Discover, LcnApActionKind.Establish_route,
                    LcnApActionKind.Renew_route, LcnApActionKind.Call,
                  ],
                  exact = SchemaCommitment(schema_root: @fakeRoot),
                ),
                paPattern(
                  @[
                    LcnApActionKind.Discover, LcnApActionKind.Establish_route,
                    LcnApActionKind.Renew_route, LcnApActionKind.Call,
                  ],
                  exact = SchemaCommitment(schema_root: @pmRoot),
                ),
                paPattern(
                  @[
                    LcnApActionKind.Discover, LcnApActionKind.Establish_route,
                    LcnApActionKind.Renew_route, LcnApActionKind.Call,
                  ],
                  contract = crCa,
                ),
                paPattern(
                  @[LcnApActionKind.Discover],
                  exact = SchemaCommitment(schema_root: @meterRoot),
                ),
                # Only signer-based provider-access rule for meterRoot.
                paPattern(
                  @[LcnApActionKind.Establish_route, LcnApActionKind.Call],
                  exact = SchemaCommitment(schema_root: @meterRoot),
                  providers = Opt.some(subject(signers = @[@orgPub1])),
                ),
                permPattern(HostAmbient),
              ]
            ),
          ),
          # Consumer subject matched strictly by signers: [orgPub1] (no modules rule!).
          allowRule(
            subject(signers = @[@orgPub1]),
            sorted(
              @[
                rcPattern(),
                paPattern(
                  @[LcnApActionKind.Discover],
                  exact = SchemaCommitment(schema_root: @meterRoot),
                ),
                paPattern(
                  @[LcnApActionKind.Establish_route, LcnApActionKind.Call],
                  exact = SchemaCommitment(schema_root: @meterRoot),
                  providers = Opt.some(subject(signers = @[@orgPub1])),
                ),
              ]
            ),
          ),
          issueRule(
            subject(modules = @["client_module"]),
            targetSubject(subject(signers = @[@orgPub1])),
            @[
              paPattern(
                @[LcnApActionKind.Call],
                exact = SchemaCommitment(schema_root: @meterRoot),
              )
            ],
          ),
          inspectRule(
            subject(modules = @["client_module"]),
            grants = Opt.some(targetSubject(subject(signers = @[@orgPub1]))),
            audit = Opt.some(targetSubject(subject(signers = @[@orgPub1]))),
          ),
          allowRule(
            subject(modules = @[PmModule]),
            sorted(
              @[
                rcPattern(),
                paPattern(
                  @[
                    LcnApActionKind.Discover, LcnApActionKind.Establish_route,
                    LcnApActionKind.Renew_route, LcnApActionKind.Call,
                    LcnApActionKind.Subscribe_event,
                  ],
                  exact = SchemaCommitment(schema_root: @LcnStorageFetchRoot),
                ),
                permPattern(HostAmbient),
              ]
            ),
          ),
          allowRule(
            subject(modules = @["fetch_fake_module"]),
            sorted(
              @[
                paPattern(
                  @[LcnApActionKind.Publish_event],
                  exact = SchemaCommitment(schema_root: @LcnStorageFetchRoot),
                ),
                permPattern(HostAmbient),
              ]
            ),
          ),
        ]
      )

      let facts = newSharedFacts(rtId)
      let clk = systemClock()
      defer:
        unwireAuthority(caDir)
        freeSharedFacts(facts)
      check wireAuthority(
        caDir,
        AuthorityWiring(
          policy: pol, runtimeId: rtId, facts: facts, clock: clk, profile: profileV1
        ),
      ).isOk

      var cfg = hostedConfig(
        trustOnlyKey1,
        catMain,
        storeDir = Opt.some(storeDir),
        stateRoot = Opt.some(stateDir),
        runtimeId = rtId,
      )
      cfg.statics.add(caStaticRegistration())
      cfg.facts = facts
      cfg.clock = clk
      cfg.permissions = profileV1
      cfg.initialSettings = @[
        InitialSettings(module: "client_module", permissions: @[ambient]),
        InitialSettings(module: "logos_capability_authority", permissions: @[ambient]),
        InitialSettings(module: "fetch_fake_module", permissions: @[ambient]),
        InitialSettings(module: PmModule, permissions: @[ambient]),
        InitialSettings(module: MeterModule, permissions: @[ambient]),
      ]
      cfg.defaultPackagePermissions = Opt.some(@[ambient])
      cfg.authority = Opt.some(
        AuthorityPolicy(
          instance: "ca", evaluationDeadline: initDuration(milliseconds = 60_000)
        )
      )

      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        check e.close()

      check e.bootstrap(
        @[
          BootstrapInstance(instance: "c", record: client()),
          BootstrapInstance(instance: "ca", record: caRecord()),
          BootstrapInstance(instance: "hf", record: fakeRecord()),
          BootstrapInstance(instance: "pm", record: pmRecord()),
          BootstrapInstance(
            instance: "m_a",
            record: pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("ma")),
          ),
          BootstrapInstance(
            instance: "p_a",
            record: pkgRecord("probe_module", "logos.probe", "1.0.0", Opt.some("pa")),
          ),
          BootstrapInstance(instance: "m_direct", record: nonPkgMeterRecord()),
        ],
        "c",
      ).isOk
      let rc = latestClientRc()

      proc startViaRc(modName, inst: string): RcResult =
        rc.rcCall(
          "start_module",
          encode(
            LogosNSRuntimeControlStartModuleRequest(
              module: modName, instance: Opt.some(inst)
            )
          ).tryGet,
        )

      check startViaRc("logos_capability_authority", "ca").code == ecOk
      check startViaRc("fetch_fake_module", "hf").code == ecOk
      check startViaRc(PmModule, "pm").code == ecOk

      var driver = openRoute(rc, fakeRoot, fakeSchema)
      var pm = openRoute(rc, pmRoot, pmSchema)
      var caH = openRoute(rc, caRoot, caSchema)
      defer:
        driver.release()
        pm.release()
        caH.release()
      check invoke(
        addr driver,
        FetchFakeSetReadinessRequest(
          readiness: FetchFakeSetReadinessRequestReadinessChoice(
            kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
          )
        ),
      ).isOk
      waitPmReady(e, pm, "logos.meter", "1.0.0")
      installPkg(pm, "logos.meter", "1.0.0")
      installPkg(pm, "logos.probe", "1.0.0")

      # 1. Form (a) configured instance: first handoff resolves signer none -> orgPub1
      # BEFORE execution admission (RUN-0996), matching targets: { signers: [orgPub1] }.
      let sA = startViaRc(MeterModule, "m_a")
      checkpoint sA.message
      check sA.code == ecOk
      check e.view("m_a").tryGet.state == msReady

      # 2. Form (b) create_module instance: handoff resolves signer at creation;
      # targets: { signers: [orgPub1] } admits start_module.
      check e.setPackagePin(MeterModule, "logos.meter", "1.0.0", "process").isOk
      let crB = createViaRc(rc, MeterModule, "signer-b1")
      check crB.kind == LogosNSRuntimeControlCreateModuleResponseKind.Map_instance_module
      let instB = crB.arm_Map_instance_module.instance
      let sB = startViaRc(MeterModule, instB)
      checkpoint sB.message
      check sB.code == ecOk
      check e.view(instB).tryGet.state == msReady

      # 3. providers: { signers: [orgPub1] } admits route establishment & call to m_a.
      let mAProv = e.view("m_a").tryGet.providerId
      let rMa = rc.establish(
        "signer-ma",
        meterRoot,
        provider = Opt.some(
          LogosNSRuntimeModuleProviderAddress(
            runtime_instance_id: Opt.some(rtId), provider: mAProv
          )
        ),
      )
      check rMa.code == ecOk
      let (mCode, meterH) =
        rc.materialize(rMa.routesOf.routes[0].route, meterRoot, meterSchema)
      check mCode == ecOk
      var mh = meterH
      check invoke(addr mh, MeterReadRequest(channel: 7'u32)).isOk
      mh.release()

      # 4. Consumer rule subject: { signers: [orgPub1] } admits probe_module (p_a)
      # establishing a route and calling m_a with NO modules: ["probe_module"] rule.
      let sP = startViaRc("probe_module", "p_a")
      checkpoint sP.message
      check sP.code == ecOk
      check e.view("p_a").tryGet.state == msReady

      func hexOf(b: openArray[byte]): string =
        for x in b:
          result.add(toHex(x, 2).toLowerAscii)

      proc unhexOf(s: string): seq[byte] =
        var i = 0
        while i + 1 < s.len:
          result.add(byte(parseHexInt(s[i .. i + 1])))
          i += 2

      let pDir = stateDir / "pa"
      var pSeq = 0
      proc probeRun(cmd: string): string =
        inc pSeq
        let cPath = pDir / ("cmd-" & $pSeq)
        let oPath = pDir / ("out-" & $pSeq)
        writeFile(cPath & ".tmp", cmd)
        moveFile(cPath & ".tmp", cPath)
        doAssert waitUntil(
          proc(): bool =
            fileExists(oPath),
          Answer,
        )
        readFile(oPath)

      let pEstLine = probeRun(
        "rc establish_route " &
          hexOf(
            establishReq(
              "probe-r1",
              meterRoot,
              provider = Opt.some(
                LogosNSRuntimeModuleProviderAddress(
                  runtime_instance_id: Opt.some(rtId), provider: mAProv
                )
              ),
            )
          )
      )
      checkpoint "probe establish: " & pEstLine
      check pEstLine.startsWith($ord(ecOk) & " ")
      let pEstResp = LogosNSRuntimeControlEstablishRouteResponse.decode(
        unhexOf(pEstLine.split(' ', 1)[1])
      ).tryGet
      check pEstResp.routes.len == 1
      let pRoute = pEstResp.routes[0].route
      let pMatLine = probeRun(
        "materialize 0 " & pRoute & " " & hexOf(meterRoot) & " " & hexOf(meterSchema)
      )
      check pMatLine.startsWith($ord(ecOk))
      let pCallLine = probeRun(
        "call 0 read " & hexOf(encode(MeterReadRequest(channel: 3'u32)).tryGet)
      )
      checkpoint "probe call: " & pCallLine
      check pCallLine.startsWith($ord(ecOk) & " ")
      discard probeRun("release 0")

      # 5. Negative matching: non-package m_direct NEVER matches signers: [orgPub1].
      check startViaRc(MeterModule, "m_direct").code == ecNotAuthorised
      # Start m_direct via a protected grant so we can also test provider-access denial.
      let cAddr = Address(runtime_instance_id: rtId, module_instance_id: "c")
      let directStartScope = toScope(
        ModuleExecutionScope(
          runtime: rtId,
          module: MeterModule,
          instance: Opt.some("m_direct"),
          actions: @[MeAction(kind: MeActionKind.Start)],
          modes: Opt.some(@[ExecMode(kind: ExecModeKind.Local_transport)]),
          placements: Opt.some(@[Placement(kind: PlacementKind.Process)]),
        )
      )
      let permScope = toScope(
        PermissionScope(permission: HostAmbient, constraints: encodeCbor(cborMap()))
      )
      var directScopes = @[directStartScope, permScope]
      canonicalOrder(directScopes)
      check authorityFor(caDir).get
        .issueProtected("test.host", cAddr, directScopes).isOk
      # Clear m_direct's failed state from the denied start, then start it.
      check e.stop("m_direct").isOk
      check waitUntil(
        proc(): bool =
          e.view("m_direct").tryGet.state == msUnloaded,
        Answer,
      )
      check startViaRc(MeterModule, "m_direct").code == ecOk
      let mDirectProv = e.view("m_direct").tryGet.providerId
      let rDirect = rc.establish(
        "signer-direct-deny",
        meterRoot,
        provider = Opt.some(
          LogosNSRuntimeModuleProviderAddress(
            runtime_instance_id: Opt.some(rtId), provider: mDirectProv
          )
        ),
      )
      check rDirect.code == ecNotAuthorised

      # 6. Grants & Audit with targets: { signers: [orgPub1] } & audit: { signers: [orgPub1] }.
      let callMeterScope = toScope(
        ProviderAccessScope(
          contract: SchemaCommitment(schema_root: @meterRoot),
          actions: @[PaAction(kind: PaActionKind.Call)],
        )
      )
      let issueOkRaw = raw(
        caH,
        "issue_grant",
        encode(
          IssueGrantRequest(
            consumer: cAddr,
            target: Address(runtime_instance_id: rtId, module_instance_id: instB),
            scopes: @[callMeterScope],
          )
        ).tryGet,
      )
      check issueOkRaw.code == ecOk
      let issueOk = IssueGrantResponse.decode(issueOkRaw.response).tryGet
      check issueOk.kind == LogosNSCapabilityAuthorityIssueGrantResponseKind.Map_grant
      let issuedGid = issueOk.arm_Map_grant.grant.grant_id

      # Non-package target m_direct is denied by issueRule targets: { signers: [orgPub1] }.
      let issueDenyRaw = raw(
        caH,
        "issue_grant",
        encode(
          IssueGrantRequest(
            consumer: cAddr,
            target: Address(runtime_instance_id: rtId, module_instance_id: "m_direct"),
            scopes: @[callMeterScope],
          )
        ).tryGet,
      )
      check issueDenyRaw.code == ecOk
      let issueDeny = IssueGrantResponse.decode(issueDenyRaw.response).tryGet
      check issueDeny.kind == LogosNSCapabilityAuthorityIssueGrantResponseKind.Map_denial
      check issueDeny.arm_Map_denial.denial.code.kind == DenialKind.Scope_denied

      # list_grants returns the grant targeting orgPub1-signed instB (and never m_direct/c).
      let listRaw =
        raw(caH, "list_grants", encode(ListGrantsRequest(consumer: cAddr)).tryGet)
      check listRaw.code == ecOk
      let listResp = ListGrantsResponse.decode(listRaw.response).tryGet
      check listResp.kind == LogosNSCapabilityAuthorityListGrantsResponseKind.Map_grants
      check listResp.arm_Map_grants.grants.anyIt(it.grant_id == issuedGid)
      check listResp.arm_Map_grants.grants.allIt(
        it.target.module_instance_id in ["m_a", instB, "p_a"]
      )

      # query_audit returns audit records for orgPub1-signed consumer p_a (and never c/pm).
      let auditRaw =
        raw(caH, "query_audit", encode(QueryAuditRequest(consumer: cAddr)).tryGet)
      check auditRaw.code == ecOk
      let auditResp = QueryAuditResponse.decode(auditRaw.response).tryGet
      check auditResp.kind ==
        LogosNSCapabilityAuthorityQueryAuditResponseKind.Map_records
      let auditRecs = auditResp.arm_Map_records.records
      var sawProbeAllow = false
      for rec in auditRecs:
        if rec.kind == LogosNSCapabilityAuthorityAuditRecordKind.Evaluate_allow:
          let cid =
            rec.arm_Evaluate_allow.consumer.arm_logos_NS_runtime_Module_instance_address.module_instance_id
          check cid in ["m_a", instB, "p_a"]
          if cid == "p_a":
            sawProbeAllow = true
      check sawProbeAllow

    test "[PKG-0423] [RUN-0996] equal-commitment signer rotation updates SharedFacts and invalidates cache, policy revision stops execution, source loss fails closed":
      let baseDir = work / "pkg-signer-rotation"
      let storeDir = baseDir / "store"
      let stateDir = baseDir / "state"
      let caDir = stateDir / "ca-st"
      let rtId = "55555555-6666-4777-8888-999999999999"
      createDir(baseDir)

      proc caRecord(): ModuleRecord =
        ModuleRecord(
          module: "logos_capability_authority",
          strategy: stDirectStatic,
          binding: "logos_capability_authority",
          primaryContract: Opt.some(caRoot),
          stateAssignment: Opt.some("ca-st"),
        )

      proc signerPolicy(allowedSigners: seq[seq[byte]]): seq[byte] =
        var cScopes = @[
          rcPattern(),
          mePattern(
            subject(modules = @["fetch_fake_module"]),
            @[
              LcnApModuleExecutionActionsLIChoiceKind.Start,
              LcnApModuleExecutionActionsLIChoiceKind.Stop,
            ],
          ),
          mePattern(
            subject(modules = @[PmModule]),
            @[
              LcnApModuleExecutionActionsLIChoiceKind.Start,
              LcnApModuleExecutionActionsLIChoiceKind.Stop,
            ],
          ),
          paPattern(
            @[
              LcnApActionKind.Discover, LcnApActionKind.Establish_route,
              LcnApActionKind.Renew_route, LcnApActionKind.Call,
            ],
            exact = SchemaCommitment(schema_root: @fakeRoot),
          ),
          paPattern(
            @[
              LcnApActionKind.Discover, LcnApActionKind.Establish_route,
              LcnApActionKind.Renew_route, LcnApActionKind.Call,
            ],
            exact = SchemaCommitment(schema_root: @pmRoot),
          ),
          paPattern(
            @[LcnApActionKind.Discover],
            exact = SchemaCommitment(schema_root: @meterRoot),
          ),
          permPattern(HostAmbient),
        ]
        if allowedSigners.len > 0:
          cScopes.add(
            mePattern(
              subject(signers = allowedSigners),
              @[
                LcnApModuleExecutionActionsLIChoiceKind.Start,
                LcnApModuleExecutionActionsLIChoiceKind.Stop,
              ],
            )
          )
          cScopes.add(
            paPattern(
              @[LcnApActionKind.Establish_route, LcnApActionKind.Call],
              exact = SchemaCommitment(schema_root: @meterRoot),
              providers = Opt.some(subject(signers = allowedSigners)),
            )
          )
        policyBytes(
          @[
            allowRule(subject(modules = @["client_module"]), sorted(cScopes)),
            allowRule(
              subject(modules = @[PmModule]),
              sorted(
                @[
                  rcPattern(),
                  paPattern(
                    @[
                      LcnApActionKind.Discover, LcnApActionKind.Establish_route,
                      LcnApActionKind.Renew_route, LcnApActionKind.Call,
                      LcnApActionKind.Subscribe_event,
                    ],
                    exact = SchemaCommitment(schema_root: @LcnStorageFetchRoot),
                  ),
                  permPattern(HostAmbient),
                ]
              ),
            ),
            allowRule(
              subject(modules = @["fetch_fake_module"]),
              sorted(
                @[
                  paPattern(
                    @[LcnApActionKind.Publish_event],
                    exact = SchemaCommitment(schema_root: @LcnStorageFetchRoot),
                  ),
                  permPattern(HostAmbient),
                ]
              ),
            ),
          ]
        )

      let ambient =
        PermissionSetting(permission: HostAmbient, constraints: encodeCbor(cborMap()))

      # Run 1: install orgKey1 package and start m1 under signers: [orgPub1].
      block run1:
        writeStorageObjects(stateDir, "f", catMain, [("meter-1.0.0", pkgMeter100)])
        let facts = newSharedFacts(rtId)
        let clk = systemClock()
        defer:
          unwireAuthority(caDir)
          freeSharedFacts(facts)
        check wireAuthority(
          caDir,
          AuthorityWiring(
            policy: signerPolicy(@[@orgPub1]),
            runtimeId: rtId,
            facts: facts,
            clock: clk,
            profile: profileV1,
          ),
        ).isOk
        var cfg = hostedConfig(
          trustBoth,
          catMain,
          storeDir = Opt.some(storeDir),
          stateRoot = Opt.some(stateDir),
          runtimeId = rtId,
        )
        cfg.statics.add(caStaticRegistration())
        cfg.facts = facts
        cfg.clock = clk
        cfg.permissions = profileV1
        cfg.initialSettings = @[
          InitialSettings(module: "client_module", permissions: @[ambient]),
          InitialSettings(module: "logos_capability_authority", permissions: @[ambient]),
          InitialSettings(module: "fetch_fake_module", permissions: @[ambient]),
          InitialSettings(module: PmModule, permissions: @[ambient]),
        ]
        cfg.defaultPackagePermissions = Opt.some(@[ambient])
        cfg.authority = Opt.some(
          AuthorityPolicy(
            instance: "ca", evaluationDeadline: initDuration(milliseconds = 60_000)
          )
        )
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          check e.close()
        check e.bootstrap(
          @[
            BootstrapInstance(instance: "c", record: client()),
            BootstrapInstance(instance: "ca", record: caRecord()),
            BootstrapInstance(instance: "hf", record: fakeRecord()),
            BootstrapInstance(instance: "pm", record: pmRecord()),
            BootstrapInstance(
              instance: "m1",
              record: pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("m1")),
            ),
          ],
          "c",
        ).isOk
        let rc = latestClientRc()
        for (modName, inst) in [
          ("logos_capability_authority", "ca"),
          ("fetch_fake_module", "hf"),
          (PmModule, "pm"),
        ]:
          check rc.rcCall(
            "start_module",
            encode(
              LogosNSRuntimeControlStartModuleRequest(
                module: modName, instance: Opt.some(inst)
              )
            ).tryGet,
          ).code == ecOk
        var driver = openRoute(rc, fakeRoot, fakeSchema)
        var pm = openRoute(rc, pmRoot, pmSchema)
        defer:
          driver.release()
          pm.release()
        check invoke(
          addr driver,
          FetchFakeSetReadinessRequest(
            readiness: FetchFakeSetReadinessRequestReadinessChoice(
              kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
            )
          ),
        ).isOk
        waitPmReady(e, pm, "logos.meter", "1.0.0")
        installPkg(pm, "logos.meter", "1.0.0")
        check rc.rcCall(
          "start_module",
          encode(
            LogosNSRuntimeControlStartModuleRequest(
              module: MeterModule, instance: Opt.some("m1")
            )
          ).tryGet,
        ).code == ecOk
        var mh = openRoute(rc, meterRoot, meterSchema)
        check invoke(addr mh, MeterReadRequest(channel: 1'u32)).isOk
        mh.release()

      # Run 2: restart with catKey2 (equal commitment signed by orgKey2).
      block run2:
        writeStorageObjects(
          stateDir, "f", catKey2, [("meter-1.0.0-key2", pkgMeter100Key2)]
        )
        let facts = newSharedFacts(rtId)
        let clk = systemClock()
        defer:
          unwireAuthority(caDir)
          freeSharedFacts(facts)
        check wireAuthority(
          caDir,
          AuthorityWiring(
            policy: signerPolicy(@[@orgPub1]),
            runtimeId: rtId,
            facts: facts,
            clock: clk,
            profile: profileV1,
          ),
        ).isOk
        var cfg = hostedConfig(
          trustBoth,
          catKey2,
          storeDir = Opt.some(storeDir),
          stateRoot = Opt.some(stateDir),
          runtimeId = rtId,
        )
        cfg.statics.add(caStaticRegistration())
        cfg.facts = facts
        cfg.clock = clk
        cfg.permissions = profileV1
        cfg.initialSettings = @[
          InitialSettings(module: "client_module", permissions: @[ambient]),
          InitialSettings(module: "logos_capability_authority", permissions: @[ambient]),
          InitialSettings(module: "fetch_fake_module", permissions: @[ambient]),
          InitialSettings(module: PmModule, permissions: @[ambient]),
        ]
        cfg.defaultPackagePermissions = Opt.some(@[ambient])
        cfg.authority = Opt.some(
          AuthorityPolicy(
            instance: "ca", evaluationDeadline: initDuration(milliseconds = 60_000)
          )
        )
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          check e.close()
        check e.bootstrap(
          @[
            BootstrapInstance(instance: "c", record: client()),
            BootstrapInstance(instance: "ca", record: caRecord()),
            BootstrapInstance(instance: "hf", record: fakeRecord()),
            BootstrapInstance(instance: "pm", record: pmRecord()),
            BootstrapInstance(
              instance: "m1",
              record: pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("m1")),
            ),
          ],
          "c",
        ).isOk
        let rc = latestClientRc()

        proc startViaRc(modName, inst: string): RcResult =
          rc.rcCall(
            "start_module",
            encode(
              LogosNSRuntimeControlStartModuleRequest(
                module: modName, instance: Opt.some(inst)
              )
            ).tryGet,
          )

        proc stopViaRc(modName, inst: string): RcResult =
          rc.rcCall(
            "stop_module",
            encode(
              LogosNSRuntimeControlStopModuleRequest(
                module: modName, instance: Opt.some(inst)
              )
            ).tryGet,
          )

        proc recoverViaRc(inst: string): RcResult =
          let rev = e.view(inst).tryGet.execution.revision
          rc.rcCall(
            "recover_module",
            encode(
              LogosNSRuntimeControlRecoverModuleRequest(
                module: MeterModule, instance: inst, expected_execution_revision: rev
              )
            ).tryGet,
          )

        check startViaRc("logos_capability_authority", "ca").code == ecOk
        check startViaRc("fetch_fake_module", "hf").code == ecOk
        check startViaRc(PmModule, "pm").code == ecOk
        var driver = openRoute(rc, fakeRoot, fakeSchema)
        var pm = openRoute(rc, pmRoot, pmSchema)
        defer:
          driver.release()
          pm.release()
        check invoke(
          addr driver,
          FetchFakeSetReadinessRequest(
            readiness: FetchFakeSetReadinessRequestReadinessChoice(
              kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
            )
          ),
        ).isOk
        waitPmReady(e, pm, "logos.meter", "1.0.0")

        # 2a. Start m1 while orgKey1 is still installed -> succeeds & populates decision cache.
        check startViaRc(MeterModule, "m1").code == ecOk
        check e.view("m1").tryGet.state == msReady
        var mh1 = openRoute(rc, meterRoot, meterSchema)
        check invoke(addr mh1, MeterReadRequest(channel: 1'u32)).isOk
        mh1.release()
        check stopViaRc(MeterModule, "m1").code == ecOk
        check waitUntil(
          proc(): bool =
            e.view("m1").tryGet.state == msUnloaded,
          Answer,
        )

        # 2b. Equal-commitment signer rotation: reinstall orgKey2-signed package.
        removePkg(pm, "logos.meter", "1.0.0")
        installPkg(pm, "logos.meter", "1.0.0")

        # Starting m1 refreshes SharedFacts signer orgPub1 -> orgPub2 and invalidates
        # cached decisions BEFORE admission: denied under signers: [orgPub1]!
        let rotDeny = startViaRc(MeterModule, "m1")
        check rotDeny.code == ecNotAuthorised
        check facts.lookup("m1").facts.signer == Opt.some(@orgPub2)
        # Retained get_execution_summary keeps original orgPub1 per G692.
        check summaryOf(rc, rtId, "m1").selection.get.signer.get.public_key == @orgPub1

        # 2c. Switch policy to signers: [orgPub2] -> policy_changed revokes prior
        # policy-revision executions (including pm), so restart pm (which retains
        # the installed orgKey2 package) and verify recovery + route call succeed!
        let ca = authorityFor(caDir).get
        check ca.replacePolicy(signerPolicy(@[@orgPub2])).isOk
        check waitUntil(
          proc(): bool =
            e.view("pm").tryGet.state == msUnloaded and
              e.view("hf").tryGet.state == msUnloaded,
          Answer,
        )
        check startViaRc("fetch_fake_module", "hf").code == ecOk
        check startViaRc(PmModule, "pm").code == ecOk
        check waitUntil(
          proc(): bool =
            e.systemBindingForTests().state == "bsReady",
          Answer,
        )
        let rotOk =
          if e.view("m1").tryGet.state == msError:
            recoverViaRc("m1")
          else:
            startViaRc(MeterModule, "m1")
        checkpoint rotOk.message
        check rotOk.code == ecOk
        check e.view("m1").tryGet.state == msReady
        var mh2 = openRoute(rc, meterRoot, meterSchema)
        check invoke(addr mh2, MeterReadRequest(channel: 2'u32)).isOk
        mh2.release()
        # Retained get_execution_summary STILL keeps original orgPub1 per G692.
        check summaryOf(rc, rtId, "m1").selection.get.signer.get.public_key == @orgPub1

        # 2d. Policy revision removing orgPub2 stops running execution (authority-revoked).
        check ca.replacePolicy(signerPolicy(@[])).isOk
        check waitUntil(
          proc(): bool =
            let v = e.view("m1").tryGet
            v.state == msUnloaded and v.failure.isSome and
              v.failure.get.kind == fkAuthorityRevoked,
          Answer,
        )

        # 2e. Attribute-source loss (facts.close) fails closed even when policy allows orgPub2.
        check ca.replacePolicy(signerPolicy(@[@orgPub2])).isOk
        facts.close()
        let srcLost = startViaRc(MeterModule, "m1")
        check srcLost.code == ecNotAuthorised
        let ans = e.answers()
        check ans.len > 0 and ans.anyIt(it.outcome == azEvaluationFailed)

    test "[IMPL-DECISION G1139] [D1-C1] runtimeSetPackagePin carries required placement, reports InstanceHandoffInfo.placement, and gives sandboxed package instances empty initial permissions":
      let baseDir = work / "pkg-pin-placement"
      let storeDir = baseDir / "store"
      let stateDir = baseDir / "state"
      let caDir = stateDir / "ca-st"
      let rtId = "66666666-7777-4888-8999-aaaaaaaaaaaa"
      createDir(baseDir)
      writeStorageObjects(stateDir, "f", catMain, [("meter-1.0.0", pkgMeter100)])

      proc caRecord(): ModuleRecord =
        ModuleRecord(
          module: "logos_capability_authority",
          strategy: stDirectStatic,
          binding: "logos_capability_authority",
          primaryContract: Opt.some(caRoot),
          stateAssignment: Opt.some("ca-st"),
        )

      let ambient =
        PermissionSetting(permission: HostAmbient, constraints: encodeCbor(cborMap()))
      let pol = policyBytes(
        @[
          allowRule(
            subject(modules = @["client_module"]),
            sorted(
              @[
                rcPattern(),
                mePattern(
                  subject(modules = @["fetch_fake_module"]),
                  @[
                    LcnApModuleExecutionActionsLIChoiceKind.Start,
                    LcnApModuleExecutionActionsLIChoiceKind.Stop,
                  ],
                ),
                mePattern(
                  subject(modules = @[PmModule]),
                  @[
                    LcnApModuleExecutionActionsLIChoiceKind.Start,
                    LcnApModuleExecutionActionsLIChoiceKind.Stop,
                  ],
                ),
                mePattern(
                  subject(modules = @[MeterModule]),
                  @[
                    LcnApModuleExecutionActionsLIChoiceKind.Start,
                    LcnApModuleExecutionActionsLIChoiceKind.Stop,
                  ],
                ),
                paPattern(
                  @[
                    LcnApActionKind.Discover, LcnApActionKind.Establish_route,
                    LcnApActionKind.Renew_route, LcnApActionKind.Call,
                  ],
                  exact = SchemaCommitment(schema_root: @fakeRoot),
                ),
                paPattern(
                  @[
                    LcnApActionKind.Discover, LcnApActionKind.Establish_route,
                    LcnApActionKind.Renew_route, LcnApActionKind.Call,
                  ],
                  exact = SchemaCommitment(schema_root: @pmRoot),
                ),
                paPattern(
                  @[
                    LcnApActionKind.Discover, LcnApActionKind.Establish_route,
                    LcnApActionKind.Renew_route, LcnApActionKind.Call,
                  ],
                  exact = SchemaCommitment(schema_root: @meterRoot),
                ),
                permPattern(HostAmbient),
              ]
            ),
          ),
          allowRule(
            subject(modules = @[PmModule]),
            sorted(
              @[
                rcPattern(),
                paPattern(
                  @[
                    LcnApActionKind.Discover, LcnApActionKind.Establish_route,
                    LcnApActionKind.Renew_route, LcnApActionKind.Call,
                    LcnApActionKind.Subscribe_event,
                  ],
                  exact = SchemaCommitment(schema_root: @LcnStorageFetchRoot),
                ),
                permPattern(HostAmbient),
              ]
            ),
          ),
          allowRule(
            subject(modules = @["fetch_fake_module"]),
            sorted(
              @[
                paPattern(
                  @[LcnApActionKind.Publish_event],
                  exact = SchemaCommitment(schema_root: @LcnStorageFetchRoot),
                ),
                permPattern(HostAmbient),
              ]
            ),
          ),
        ]
      )

      let facts = newSharedFacts(rtId)
      let clk = systemClock()
      defer:
        unwireAuthority(caDir)
        freeSharedFacts(facts)
      check wireAuthority(
        caDir,
        AuthorityWiring(
          policy: pol, runtimeId: rtId, facts: facts, clock: clk, profile: profileV3
        ),
      ).isOk

      var cfg = hostedConfig(
        trustOnlyKey1,
        catMain,
        storeDir = Opt.some(storeDir),
        stateRoot = Opt.some(stateDir),
        runtimeId = rtId,
      )
      cfg.statics.add(caStaticRegistration())
      cfg.facts = facts
      cfg.clock = clk
      cfg.permissions = profileV3
      cfg.initialSettings = @[
        InitialSettings(module: "client_module", permissions: @[ambient]),
        InitialSettings(module: "logos_capability_authority", permissions: @[ambient]),
        InitialSettings(module: "fetch_fake_module", permissions: @[ambient]),
        InitialSettings(module: PmModule, permissions: @[ambient]),
      ]
      cfg.defaultPackagePermissions = Opt.some(@[ambient])
      cfg.authority = Opt.some(
        AuthorityPolicy(
          instance: "ca", evaluationDeadline: initDuration(milliseconds = 60_000)
        )
      )

      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        check e.close()

      check e.bootstrap(
        @[
          BootstrapInstance(instance: "c", record: client()),
          BootstrapInstance(instance: "ca", record: caRecord()),
          BootstrapInstance(instance: "hf", record: fakeRecord()),
          BootstrapInstance(instance: "pm", record: pmRecord()),
        ],
        "c",
      ).isOk
      let rc = latestClientRc()

      for (m, inst) in [
        ("logos_capability_authority", "ca"),
        ("fetch_fake_module", "hf"),
        (PmModule, "pm"),
      ]:
        check rc.rcCall(
          "start_module",
          encode(
            LogosNSRuntimeControlStartModuleRequest(module: m, instance: Opt.some(inst))
          ).tryGet,
        ).code == ecOk

      var driver = openRoute(rc, fakeRoot, fakeSchema)
      var pm = openRoute(rc, pmRoot, pmSchema)
      defer:
        driver.release()
        pm.release()
      check invoke(
        addr driver,
        FetchFakeSetReadinessRequest(
          readiness: FetchFakeSetReadinessRequestReadinessChoice(
            kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
          )
        ),
      ).isOk
      waitPmReady(e, pm, "logos.meter", "1.0.0")
      installPkg(pm, "logos.meter", "1.0.0")

      # Invalid placement values are refused at setPackagePin.
      for badPlacement in ["", "direct", "hosted", "SANDBOX"]:
        let badR = e.setPackagePin(MeterModule, "logos.meter", "1.0.0", badPlacement)
        check badR.isErr and badR.error.code == ecInvalidParams

      # Process pin records placement == "process" and gets defaultPackagePermissions.
      check e.setPackagePin(MeterModule, "logos.meter", "1.0.0", "process").isOk
      let crProc = createViaRc(rc, MeterModule, "pin-proc-1")
      check crProc.kind ==
        LogosNSRuntimeControlCreateModuleResponseKind.Map_instance_module
      let procId = crProc.arm_Map_instance_module.instance
      let procInfo = e.instanceHandoff(procId).tryGet
      check procInfo.resolved and procInfo.placement == "process"
      let procPermsR = rc.rcCall(
        "get_permission_settings",
        encode(
          LogosNSRuntimeControlGetPermissionSettingsRequest(
            target: LogosNSRuntimeModuleInstanceAddress(
              runtime_instance_id: rtId, module_instance_id: procId
            )
          )
        ).tryGet,
      )
      check procPermsR.code == ecOk
      let procPerms = LogosNSRuntimeControlGetPermissionSettingsResponse.decode(
        procPermsR.response
      ).tryGet.state
      check procPerms.permissions.len == 1
      check procPerms.permissions[0].permission == HostAmbient

      # Sandbox pin records placement == "sandbox", starts with empty applied
      # permissions even when defaultPackagePermissions carries host-ambient,
      # and can start cleanly in sandbox!
      if sandboxSupported():
        check e.setPackagePin(MeterModule, "logos.meter", "1.0.0", "sandbox").isOk
        let crSb = createViaRc(rc, MeterModule, "pin-sb-1")
        check crSb.kind ==
          LogosNSRuntimeControlCreateModuleResponseKind.Map_instance_module
        let sbId = crSb.arm_Map_instance_module.instance
        let sbInfo = e.instanceHandoff(sbId).tryGet
        check sbInfo.resolved and sbInfo.placement == "sandbox"
        let sbPermsR = rc.rcCall(
          "get_permission_settings",
          encode(
            LogosNSRuntimeControlGetPermissionSettingsRequest(
              target: LogosNSRuntimeModuleInstanceAddress(
                runtime_instance_id: rtId, module_instance_id: sbId
              )
            )
          ).tryGet,
        )
        check sbPermsR.code == ecOk
        let sbPerms = LogosNSRuntimeControlGetPermissionSettingsResponse.decode(
          sbPermsR.response
        ).tryGet.state
        check sbPerms.permissions.len == 0
        check ($sbPerms.application.kind).toLowerAscii == "applied"
        let startSb = rc.rcCall(
          "start_module",
          encode(
            LogosNSRuntimeControlStartModuleRequest(
              module: MeterModule, instance: Opt.some(sbId)
            )
          ).tryGet,
        )
        checkpoint startSb.message
        check startSb.code == ecOk
        check e.view(sbId).tryGet.state == msReady
      else:
        let badSb = e.setPackagePin(MeterModule, "logos.meter", "1.0.0", "sandbox")
        check badSb.isErr and badSb.error.code == ecInvalidParams

    test "[SPEC PM §4.1 l.407-410] [AMEND RUNTIME §5.3 l.337] [RDC-F3] [NC-P1-3] invalidatePackageTrust revokes signer-gated execution, route, and D32 group member while preserving non-signer-gated execution and route":
      let baseDir = work / "rdc-f3-trust-withdrawal"
      let storeDir = baseDir / "store"
      let stateDir = baseDir / "state"
      let caDir = stateDir / "ca"
      createDir(caDir)
      let rtId = "77777777-8888-4999-8aaa-bbbbbbbbbbbb"
      let ambient =
        PermissionSetting(permission: HostAmbient, constraints: HostAmbientConstraints)

      # Build a policy where:
      # - `mSigned` execution & route are authorized ONLY via `signers: [@orgPub1]`
      # - `mPlain` execution & route are authorized by `instances: ["mPlain"]` (NO signer check)
      # - `mGroup` runs in a `[D32]` signer-gated host group (`signer: @orgPub1`)
      #   and its CA rule authorizes it by `instances: ["mGroup"]` + `host_groups: ["sg"]`
      #   so ONLY `[D32]` `def.admitsMember` forces its stop on signer withdrawal!
      let grpDef = HostGroupDef(
        name: "sg",
        placement: "process",
        controls: @[ambient],
        members: @[HostGroupMember(module: "probe_module", signer: Opt.some(@orgPub1))],
      )
      proc f3Policy(): seq[byte] =
        var cScopes = @[
          rcPattern(),
          mePattern(
            subject(modules = @["fetch_fake_module"]),
            @[
              LcnApModuleExecutionActionsLIChoiceKind.Start,
              LcnApModuleExecutionActionsLIChoiceKind.Stop,
            ],
          ),
          mePattern(
            subject(modules = @[PmModule]),
            @[
              LcnApModuleExecutionActionsLIChoiceKind.Start,
              LcnApModuleExecutionActionsLIChoiceKind.Stop,
            ],
          ),
          # Signer-gated execution for mSigned ONLY:
          mePattern(
            subject(instances = @["mSigned"], signers = @[@orgPub1]),
            @[
              LcnApModuleExecutionActionsLIChoiceKind.Start,
              LcnApModuleExecutionActionsLIChoiceKind.Stop,
            ],
          ),
          # Non-signer-gated execution for mPlain:
          mePattern(
            subject(instances = @["mPlain"]),
            @[
              LcnApModuleExecutionActionsLIChoiceKind.Start,
              LcnApModuleExecutionActionsLIChoiceKind.Stop,
            ],
          ),
          # Group-hosted execution for mGroup (no signer selector in CA rule — tests D32 admitsMember!):
          policy_types.LcnApScope(
            kind: policy_types.LcnApScopeKind.lcn_Ap_module_execution,
            arm_lcn_Ap_module_execution: policy_types.LcnApModuleExecution(
              targets: policy_types.LcnApSelector(instances: Opt.some(@["mGroup"])),
              actions: @[
                policy_types.LcnApModuleExecutionActionsLIChoice(
                  kind: policy_types.LcnApModuleExecutionActionsLIChoiceKind.Stop
                ),
                policy_types.LcnApModuleExecutionActionsLIChoice(
                  kind: policy_types.LcnApModuleExecutionActionsLIChoiceKind.Start
                ),
              ],
              modes: Opt.some(
                @[
                  policy_types.LcnApModuleExecutionModesLIChoice(
                    kind:
                      policy_types.LcnApModuleExecutionModesLIChoiceKind.Local_transport
                  )
                ]
              ),
              placements: Opt.some(
                @[
                  policy_types.LcnApModuleExecutionPlacementsLIChoice(
                    kind:
                      policy_types.LcnApModuleExecutionPlacementsLIChoiceKind.Process
                  )
                ]
              ),
              host_groups: Opt.some(@["sg"]),
            ),
          ),
          paPattern(
            @[
              LcnApActionKind.Discover, LcnApActionKind.Establish_route,
              LcnApActionKind.Renew_route, LcnApActionKind.Call,
            ],
            exact = SchemaCommitment(schema_root: @fakeRoot),
          ),
          paPattern(
            @[
              LcnApActionKind.Discover, LcnApActionKind.Establish_route,
              LcnApActionKind.Renew_route, LcnApActionKind.Call,
            ],
            exact = SchemaCommitment(schema_root: @pmRoot),
          ),
          paPattern(
            @[LcnApActionKind.Discover],
            exact = SchemaCommitment(schema_root: @meterRoot),
          ),
          # Signer-gated route for mSigned ONLY:
          paPattern(
            @[
              LcnApActionKind.Establish_route, LcnApActionKind.Renew_route,
              LcnApActionKind.Call,
            ],
            exact = SchemaCommitment(schema_root: @meterRoot),
            providers =
              Opt.some(subject(instances = @["mSigned"], signers = @[@orgPub1])),
          ),
          # Non-signer-gated route for mPlain:
          paPattern(
            @[
              LcnApActionKind.Establish_route, LcnApActionKind.Renew_route,
              LcnApActionKind.Call,
            ],
            exact = SchemaCommitment(schema_root: @meterRoot),
            providers = Opt.some(subject(instances = @["mPlain"])),
          ),
          permPattern(HostAmbient),
        ]
        policyBytes(
          @[
            allowRule(subject(modules = @["client_module"]), sorted(cScopes)),
            allowRule(
              subject(modules = @[PmModule]),
              sorted(
                @[
                  rcPattern(),
                  paPattern(
                    @[
                      LcnApActionKind.Discover, LcnApActionKind.Establish_route,
                      LcnApActionKind.Renew_route, LcnApActionKind.Call,
                      LcnApActionKind.Subscribe_event,
                    ],
                    exact = SchemaCommitment(schema_root: @LcnStorageFetchRoot),
                  ),
                  permPattern(HostAmbient),
                ]
              ),
            ),
            allowRule(
              subject(modules = @["fetch_fake_module"]),
              sorted(
                @[
                  paPattern(
                    @[LcnApActionKind.Publish_event],
                    exact = SchemaCommitment(schema_root: @LcnStorageFetchRoot),
                  ),
                  permPattern(HostAmbient),
                ]
              ),
            ),
          ]
        )

      let facts = newSharedFacts(rtId)
      let clk = systemClock()
      defer:
        unwireAuthority(caDir)
        freeSharedFacts(facts)
      check wireAuthority(
        caDir,
        AuthorityWiring(
          policy: f3Policy(),
          runtimeId: rtId,
          facts: facts,
          clock: clk,
          profile: profileV1,
        ),
      ).isOk
      var cfg = hostedConfig(
        trustBoth,
        catMain,
        storeDir = Opt.some(storeDir),
        stateRoot = Opt.some(stateDir),
        runtimeId = rtId,
      )
      writeStorageObjects(
        stateDir,
        "f",
        catMain,
        [("meter-1.0.0", pkgMeter100), ("probe-1.0.0", pkgProbe100)],
      )
      createDir(stateDir / "mGroup")
      writeFile(stateDir / "mGroup" / "probe.cmd", "serve\n")
      cfg.statics.add(caStaticRegistration())
      cfg.facts = facts
      cfg.clock = clk
      cfg.permissions = profileV1
      cfg.hostGroups = @[grpDef]
      cfg.initialSettings = @[
        InitialSettings(module: "client_module", permissions: @[ambient]),
        InitialSettings(module: "logos_capability_authority", permissions: @[ambient]),
        InitialSettings(module: "fetch_fake_module", permissions: @[ambient]),
        InitialSettings(module: PmModule, permissions: @[ambient]),
      ]
      cfg.defaultPackagePermissions = Opt.some(@[ambient])
      cfg.authority = Opt.some(
        AuthorityPolicy(
          instance: "ca", evaluationDeadline: initDuration(milliseconds = 60_000)
        )
      )
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        check e.close()
      let f3CaRec = ModuleRecord(
        module: "logos_capability_authority",
        strategy: stDirectStatic,
        binding: "logos_capability_authority",
        primaryContract: Opt.some(caRoot),
        stateAssignment: Opt.some("ca"),
      )
      check e.bootstrap(
        @[
          BootstrapInstance(instance: "c", record: client()),
          BootstrapInstance(instance: "ca", record: f3CaRec),
          BootstrapInstance(instance: "hf", record: fakeRecord()),
          BootstrapInstance(instance: "pm", record: pmRecord()),
          BootstrapInstance(
            instance: "mSigned",
            record: pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("mSigned")),
          ),
          BootstrapInstance(
            instance: "mPlain",
            record: pkgRecord(MeterModule, "logos.meter", "1.0.0", Opt.some("mPlain")),
          ),
          BootstrapInstance(
            instance: "mGroup",
            record:
              pkgRecord("probe_module", "logos.probe", "1.0.0", Opt.some("mGroup")),
          ),
        ],
        "c",
      ).isOk
      let rc = latestClientRc()

      proc startModRc(modName, inst: string): RcResult =
        rc.rcCall(
          "start_module",
          encode(
            LogosNSRuntimeControlStartModuleRequest(
              module: modName, instance: Opt.some(inst)
            )
          ).tryGet,
        )

      proc stopModRc(modName, inst: string): RcResult =
        rc.rcCall(
          "stop_module",
          encode(
            LogosNSRuntimeControlStopModuleRequest(
              module: modName, instance: Opt.some(inst)
            )
          ).tryGet,
        )

      check startModRc("logos_capability_authority", "ca").code == ecOk
      check startModRc("fetch_fake_module", "hf").code == ecOk
      check startModRc(PmModule, "pm").code == ecOk
      var driver = openRoute(rc, fakeRoot, fakeSchema)
      var pm = openRoute(rc, pmRoot, pmSchema)
      defer:
        driver.release()
        pm.release()
      check invoke(
        addr driver,
        FetchFakeSetReadinessRequest(
          readiness: FetchFakeSetReadinessRequestReadinessChoice(
            kind: FetchFakeSetReadinessRequestReadinessChoiceKind.Ready
          )
        ),
      ).isOk
      waitPmReady(e, pm, "logos.meter", "1.0.0")
      installPkg(pm, "logos.meter", "1.0.0")
      installPkg(pm, "logos.probe", "1.0.0")

      # Start all three instances (all signed by orgPub1).
      check startModRc(MeterModule, "mSigned").code == ecOk
      check startModRc(MeterModule, "mPlain").code == ecOk
      check startModRc("probe_module", "mGroup").code == ecOk
      check e.view("mSigned").tryGet.state == msReady
      check e.view("mPlain").tryGet.state == msReady
      check e.view("mGroup").tryGet.state == msReady
      check e.hostGroupStatus("sg").tryGet.members.len == 1
      check facts.lookup("mSigned").facts.signer == Opt.some(@orgPub1)
      check facts.lookup("mPlain").facts.signer == Opt.some(@orgPub1)
      check facts.lookup("mGroup").facts.signer == Opt.some(@orgPub1)

      # Open explicit routes to mSigned and mPlain.
      let provSigned = e.view("mSigned").tryGet.providerId
      let provPlain = e.view("mPlain").tryGet.providerId
      let estSigned = rc.establish(
        "f3-signed",
        meterRoot,
        provider = Opt.some(LogosNSRuntimeModuleProviderAddress(provider: provSigned)),
      )
      require estSigned.code == ecOk
      let (matSignedCode, hSignedVal) =
        rc.materialize(estSigned.routesOf.routes[0].route, meterRoot, meterSchema)
      require matSignedCode == ecOk
      var hSigned = hSignedVal
      let estPlain = rc.establish(
        "f3-plain",
        meterRoot,
        provider = Opt.some(LogosNSRuntimeModuleProviderAddress(provider: provPlain)),
      )
      require estPlain.code == ecOk
      let (matPlainCode, hPlainVal) =
        rc.materialize(estPlain.routesOf.routes[0].route, meterRoot, meterSchema)
      require matPlainCode == ecOk
      var hPlain = hPlainVal
      defer:
        hSigned.release()
        hPlain.release()
      check invoke(addr hSigned, MeterReadRequest(channel: 1'u32)).isOk
      check invoke(addr hPlain, MeterReadRequest(channel: 2'u32)).isOk

      # Stop package_manager FIRST (RDC-F3 ordering), then withdraw orgPub1 via
      # `invalidatePackageTrust` (keeping only orgPub2).
      check stopModRc(PmModule, "pm").code == ecOk
      check waitUntil(
        proc(): bool =
          e.view("pm").tryGet.state == msUnloaded
      )
      check e.invalidatePackageTrust(trustRevoked).isOk

      # 1. SharedFacts cleared `activeSigner` for all three withdrawn instances!
      check facts.lookup("mSigned").facts.signer.isNone
      check facts.lookup("mPlain").facts.signer.isNone
      check facts.lookup("mGroup").facts.signer.isNone

      # 2. Signer-gated `mSigned` AND `[D32]` signer-gated group member `mGroup`
      #    are immediately stopped with `fkAuthorityRevoked` (intent preserved)!
      check waitUntil(
        proc(): bool =
          let v1 = e.view("mSigned").tryGet
          let v2 = e.view("mGroup").tryGet
          v1.state == msUnloaded and v2.state == msUnloaded
      )
      let vSigned = e.view("mSigned").tryGet
      check vSigned.failure.isSome and vSigned.failure.get.kind == fkAuthorityRevoked
      check vSigned.execution.intent == inRequested
      let vGroup = e.view("mGroup").tryGet
      check vGroup.failure.isSome and vGroup.failure.get.kind == fkAuthorityRevoked
      check vGroup.execution.intent == inRequested

      # 3. Signer-gated route to `mSigned` is revoked (`invoke` fails)!
      check invoke(addr hSigned, MeterReadRequest(channel: 1'u32)).isErr

      # 4. Non-signer-gated `mPlain` stays `msReady` and its route stays usable!
      check e.view("mPlain").tryGet.state == msReady
      check invoke(addr hPlain, MeterReadRequest(channel: 2'u32)).isOk
else:
  suite "run.pkg-selection: POSIX only":
    test "hosted package-backed selection requires POSIX local transport":
      skip()
