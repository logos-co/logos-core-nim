## lcn-pkg, the package-producer tools (PM §4, §4.3, §7.1): each command as the
## CLI runs it, on files under build/scratch/test_lcn_pkg.

import std/[json, os, strutils]
import unittest2
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
from logos_sdk_common/codegen/describe import describe, described
from logos_sdk_common/contracts/rc_types import
  LogosNSModuleConfigurationConfigurationDeclaration,
  LogosNSModuleConfigurationSchemaBinding, LogosNSModuleConfigurationSchemaCommitment,
  encode
import logos_sdk_common/crypto/blake3
from logos_sdk_common/iface/accept import
  AcceptOptions, acceptBinding, acceptContractSet, declarationRoot, find
from logos_sdk_common/iface/surface import schemaCommitment
import logos_sdk_common/pins
import ../src/logos_core/package/lgx
import ../src/logos_core/permissions
import ../src/logos_core/pm/catalog
import ../src/lcn_pkg
when defined(windows):
  import std/osproc
  from ../src/logos_core/transport/io/sock import WinFileInfo, winFileInfo

const work = "build" / "scratch" / "test_lcn_pkg"

proc b(s: string): seq[byte] =
  @(s.toOpenArrayByte(0, s.high))

proc str(data: openArray[byte]): string =
  result = newString(data.len)
  for i, x in data:
    result[i] = char(x)

proc put(path, content: string) =
  createDir(path.parentDir)
  writeFile(path, content)

proc keyOf(path: string): SecretKey =
  let raw = hex.fromHex(readFile(path).strip).get
  doAssert raw.len == SecretKeyBytes
  copyMem(addr result[0], unsafeAddr raw[0], SecretKeyBytes)

proc trustFile(path: string, key: PublicKey, packages: seq[string]) =
  put(
    path,
    $ %*{"anchors": [{"kid": "dev-1", "public_key": key.toHex, "packages": packages}]},
  )

# The artifacts' hashes are left empty: `manifest build` fills them in.
const source = """
{
  "package": "logos.example",
  "version": "0.1.0",
  "modules": [{"module": "alpha_module", "artifact": "alpha"}],
  "variants": [
    {"id": "linux-x86_64", "platform": {"os": "linux", "architecture": "x86_64", "abi": "gnu"},
     "artifacts": [{"id": "alpha", "kind": "module-binary", "path": "lib/libalpha.so", "hash": h''}]},
    {"id": "darwin-aarch64", "platform": {"os": "darwin", "architecture": "aarch64"},
     "artifacts": [{"id": "alpha", "kind": "module-binary", "path": "lib/libalpha.dylib", "hash": h''}]},
  ],
}
"""

let
  keyPath = work / "dev.key"
  edn = work / "manifest.edn"
  variants = work / "variants"
  manifestPath = work / "manifest.cbor"
  cosePath = work / "manifest.cose"
  packagePath = work / "example.lgx"
  trustPath = work / "trust.json"

removeDir(work)
put(edn, source)
put(variants / "linux-x86_64" / "lib" / "libalpha.so", "ALPHA for linux")
put(variants / "darwin-aarch64" / "lib" / "libalpha.dylib", "ALPHA for darwin")

suite "pkg.cli: lcn-pkg producer commands":
  test "[PKG-0442] [IMPL-DECISION I41] keygen makes a fresh FIPS 205 key pair, readable only by its owner, and never overwrites one":
    let other = work / "other.key"
    check:
      keygen(keyPath) == 0
      keygen(other) == 0
      keyOf(keyPath) != keyOf(other)
    when defined(posix):
      check getFilePermissions(keyPath) == {fpUserRead, fpUserWrite}
    elif defined(windows):
      # [G752] Whatever the directory hands down, as a key made under `D:\` gets it.
      let dir = work / "open"
      createDir(dir)
      check execCmdEx("icacls " & quoteShell(dir) & " /grant *S-1-5-32-545:(OI)(CI)(M)")[
        1
      ] == 0
      check keygen(dir / "dev.key") == 0
      for path in [keyPath, dir / "dev.key"]:
        var info: WinFileInfo
        check winFileInfo(cstring(path), addr info) == 0
        check info.is_owner_self == 1 and info.dacl_protected_self_only == 1
    # The file is the FIPS 205 secret key SK.seed || SK.prf || PK.seed || PK.root:
    # its key pair signs and verifies.
    let k = keyOf(keyPath)
    let sig = sign(k, b("m")).get
    check verify(publicKey(k), b("m"), sig)
    let before = readFile(keyPath)
    check:
      keygen(keyPath) == 1
      readFile(keyPath) == before

  test "[PKG-0020] manifest build generates the manifest from a source and the variant files":
    check manifestBuild(edn, variants, manifestPath) == 0
    let m = decodeManifest(b(readFile(manifestPath))).get
    check:
      m.package == "logos.example"
      m.variants.len == 2
    for v in m.variants:
      for a in v.artifacts:
        check a.hash == blake3(b(readFile(variants / v.id / a.path)))
    # A missing variant file and a path outside the variant are refused.
    let missing = work / "missing.edn"
    put(missing, source.replace("libalpha.so", "libgone.so"))
    let escaping = work / "escaping.edn"
    put(escaping, source.replace("lib/libalpha.so", "../libalpha.so"))
    check:
      manifestBuild(missing, variants, work / "missing.cbor") == 1
      manifestBuild(escaping, variants, work / "escaping.cbor") == 1
      not fileExists(work / "missing.cbor")

  test "[PKG-0020] [TXT-0456] manifest build writes extends, a dependency's contracts and the contract documents in commitment order":
    proc commitment(fill: int): string =
      "{\"commitment_model\": \"" & CommitmentModelId & "\", \"schema_root\": h'" &
        toHex(fill, 2).repeat(32) & "', \"hash_profile\": \"" & HashProfileId &
        "\", \"hash_suite\": \"" & HashSuiteId & "\"}"

    let ordered = work / "ordered"
    put(ordered / "linux-x86_64" / "lib" / "libalpha.so", "ALPHA for linux")
    put(ordered / "linux-x86_64" / "schema" / "alpha.cddl", "alpha = uint\n")
    put(ordered / "linux-x86_64" / "schema" / "beta.cddl", "beta = uint\n")
    put(ordered / "linux-x86_64" / "schema" / "gamma.cddl", "gamma = uint\n")
    let src = work / "ordered.edn"
    put(
      src,
      "{\"package\": \"logos.example\", \"version\": \"0.1.0\", " &
        "\"modules\": [{\"module\": \"alpha_module\", \"artifact\": \"alpha\", " &
        "\"primary_contract\": " & commitment(7) & ", " & "\"extends\": [" &
        commitment(2) & ", " & commitment(1) & "]}], " &
        "\"variants\": [{\"id\": \"linux-x86_64\", \"platform\": {\"os\": \"linux\"}, " &
        "\"artifacts\": [{\"id\": \"alpha\", \"kind\": \"module-binary\", " &
        "\"path\": \"lib/libalpha.so\", \"hash\": h''}, {\"id\": \"alpha-schema\", " &
        "\"kind\": \"schema\", \"path\": \"schema/alpha.cddl\", \"hash\": h''}, " &
        "{\"id\": \"beta-schema\", \"kind\": \"schema\", \"path\": \"schema/beta.cddl\", " &
        "\"hash\": h''}, {\"id\": \"gamma-schema\", \"kind\": \"schema\", " &
        "\"path\": \"schema/gamma.cddl\", \"hash\": h''}]}], " &
        "\"dependencies\": [{\"package\": \"logos.base\", \"requirement\": " &
        "{\"kind\": \"compatible\", \"version\": \"1.0.0\"}, \"contracts\": [" &
        commitment(4) & ", " & commitment(3) & "]}], " & "\"contract_documents\": [" &
        "{\"commitment\": " & commitment(6) &
        ", \"schema_artifact\": \"alpha-schema\", \"input_artifacts\": [\"gamma-schema\", \"beta-schema\"]}, " &
        "{\"commitment\": " & commitment(5) &
        ", \"schema_artifact\": \"alpha-schema\"}]}",
    )
    check manifestBuild(src, ordered, work / "ordered.cbor") == 0
    # decodeManifest refuses any of these arrays out of order
    let m = decodeManifest(b(readFile(work / "ordered.cbor"))).get
    check:
      m.modules[0].extends.len == 2
      m.dependencies[0].contracts.len == 2
      m.contractDocuments.len == 2
      m.contractDocuments[1].inputArtifacts == @["gamma-schema", "beta-schema"]

  test "sign: a local key and an external signer (--emit-tbs, --attach-sig) differ only in the hedged signature":
    let tbs = work / "tbs.bin"
    let sig = work / "sig.hex"
    let external = work / "external.cose"
    check:
      signCmd(manifestPath, "dev-1", keyPath, "", "", cosePath) == 0
      signCmd(manifestPath, "dev-1", "", tbs, "", "") == 0
    # Signing is hedged, so the two objects differ only in their signatures.
    let externalSig = sign(keyOf(keyPath), b(readFile(tbs))).get
    put(sig, externalSig.toHex & "\n")
    check:
      signCmd(manifestPath, "dev-1", "", "", sig, external) == 0
      readFile(external).len == readFile(cosePath).len
      readFile(external)[0 ..< ^SignatureBytes] ==
        readFile(cosePath)[0 ..< ^SignatureBytes]
      readFile(external)[^SignatureBytes .. ^1] == str(externalSig)
      # A signature of the wrong length is refused.
    put(work / "short.sig", externalSig[0 ..< 64].toHex)
    check:
      signCmd(manifestPath, "dev-1", "", "", work / "short.sig", work / "short.cose") ==
        1
      # Exactly one of the three modes.
      signCmd(manifestPath, "dev-1", keyPath, tbs, "", "") == 1
      signCmd(manifestPath, "dev-1", "", "", "", "") == 1

  test "lgx pack, then verify against a trust file, per platform":
    let key = publicKey(keyOf(keyPath))
    trustFile(trustPath, key, @["logos.example"])
    check:
      lgxPack(manifestPath, cosePath, variants, packagePath) == 0
      verifyCmd(packagePath, trustPath, "linux/x86_64/gnu") == 0
      verifyCmd(packagePath, trustPath, "darwin/aarch64") == 0
      verifyCmd(packagePath, trustPath, "windows/x86_64") == 1
    var trust: TrustInput
    check trust.addAnchor(b("dev-1"), @key, @["logos.example"]).isOk
    let pkg = openLgx(
      b(readFile(packagePath)),
      trust,
      Platform(os: "linux", architecture: "x86_64", abi: Opt.some("gnu")),
    )
    check:
      pkg.isOk
      pkg.get.variant.id == "linux-x86_64"
    # A signer not authorized for this exact name.
    let narrow = work / "narrow.json"
    trustFile(narrow, key, @["logos.example2"])
    var narrowTrust: TrustInput
    check:
      verifyCmd(packagePath, narrow, "linux/x86_64/gnu") == 1
      narrowTrust.addAnchor(b("dev-1"), @key, @["logos.example2"]).isOk
      openLgx(
        b(readFile(packagePath)),
        narrowTrust,
        Platform(os: "linux", architecture: "x86_64", abi: Opt.some("gnu")),
      ).error.code == pecSignature

  test "lgx pack refuses modified, missing, or undeclared variant files (end-list item 5)":
    let
      badPkg = work / "tampered.lgx"
      badVariants = work / "tampered-variants"
    removeDir(badVariants)
    copyDir(variants, badVariants)
    # 1. Modified artifact bytes after signing: refused, no archive written.
    let target = badVariants / "linux-x86_64" / "lib" / "libalpha.so"
    let orig = readFile(target)
    put(target, orig & "!")
    check:
      lgxPack(manifestPath, cosePath, badVariants, badPkg) == 1
      not fileExists(badPkg)
    put(target, orig)
    # 2. Missing declared artifact: refused, no archive written.
    removeFile(target)
    check:
      lgxPack(manifestPath, cosePath, badVariants, badPkg) == 1
      not fileExists(badPkg)
    put(target, orig)
    # 3. Extra undeclared file in a variant directory: refused, no archive written.
    let extra = badVariants / "linux-x86_64" / "extra.tmp"
    put(extra, "stray")
    check:
      lgxPack(manifestPath, cosePath, badVariants, badPkg) == 1
      not fileExists(badPkg)
    removeFile(extra)
    # Restored directory packs cleanly again.
    check:
      lgxPack(manifestPath, cosePath, badVariants, badPkg) == 0
      fileExists(badPkg)

suite "pkg.cli: lcn-pkg catalog (G401)":
  test "[PKG-0472] catalog writes the canonical document of its entries and prints the digest":
    let src = work / "catalog.edn"
    put(
      src,
      """
[
  {"identity": {"package": "logos.wallet", "version": "1.0.0"},
   "source": {"kind": "lgx", "storage": "main", "object": h'0102'}},
  {"identity": {"package": "logos.example", "version": "1.0.0"},
   "source": {"kind": "lgx", "storage": "main", "object": h'0a0b'}},
  {"identity": {"package": "logos.example", "version": "1.10.0"},
   "source": {"kind": "lgx", "storage": "main", "object": h'0c0d'}},
]
""",
    )
    let output = work / "catalog.cbor"
    check catalogCmd(src, "7", output) == 0
    let bytes = b(readFile(output))
    let c = decodeCatalog(bytes)
    check c.isOk
    check c.get.sequence == 7
    var order: seq[string]
    for e in c.get.entries:
      order.add($e.identity)
    check order == @[
      "logos.example@1.10.0", "logos.example@1.0.0", "logos.wallet@1.0.0"
    ]
    check c.get.digest == blake3(bytes)

  test "catalog refuses a repeated entry, an entry the PM §6 rule refuses, and a bad sequence":
    let dup = work / "dup.edn"
    put(
      dup,
      """
[
  {"identity": {"package": "logos.example", "version": "1.0.0"},
   "source": {"kind": "lgx", "storage": "main", "object": h'01'}},
  {"identity": {"package": "logos.example", "version": "1.0.0"},
   "source": {"kind": "lgx", "storage": "main", "object": h'01'}},
]
""",
    )
    check catalogCmd(dup, "1", work / "dup.cbor") == 1
    check not fileExists(work / "dup.cbor")
    let bad = work / "bad.edn"
    put(
      bad,
      """
[{"identity": {"package": "logos.example", "version": "1.0"},
  "source": {"kind": "lgx", "storage": "main", "object": h'01'}}]
""",
    )
    check catalogCmd(bad, "1", work / "bad.cbor") == 1
    let extra = work / "extra.edn"
    put(
      extra,
      """
[{"identity": {"package": "logos.example", "version": "1.0.0"},
  "source": {"kind": "lgx", "storage": "main", "object": h'01'}, "signer": h'00'}]
""",
    )
    check catalogCmd(extra, "1", work / "extra.cbor") == 1
    check catalogCmd(dup, "-1", work / "neg.cbor") == 1
    check catalogCmd(dup, "", work / "none.cbor") == 1
    check catalogCmd(work / "absent.edn", "1", work / "absent.cbor") == 1

suite "pkg.cli: lcn-pkg pack, merge-stages, repo-sync, and catalog-from":
  const
    supportCddl = """
acme.shared.label = tstr .size (1..64)
"""
    ifaceCddl = """
_interface = "acme.metrics"

acme.metrics.collect_request = {}
acme.metrics.collect_response = {
  label: acme.shared.label,
  count: uint64,
}
"""
    cfgSchemaCddl = """
acme.widget_config.config = {
  enabled: bool,
}
"""

  let
    ifaceSet = acceptContractSet(ifaceCddl, [], [supportCddl], AcceptOptions()).get
    ifaceRootHex = ifaceSet.primary.root.toHex
    baseModCddl =
      "_module = \"widget_module\"\n" & "_implements = [h'" & ifaceRootHex & "']\n\n" &
      "acme.widget.ping_request = {}\n" & "acme.widget.ping_response = { ok: bool }\n"
    v2ModCddl =
      baseModCddl & "\nacme.widget.status_request = {}\n" &
      "acme.widget.status_response = { label: acme.shared.label }\n"

  let
    packWork = work / "pack"
    supportPath = packWork / "shared.cddl"
    ifacePath = packWork / "metrics.cddl"
    baseModPath = packWork / "widget_v1.cddl"
    v2ModPath = packWork / "widget_v2.cddl"
    declPath = packWork / "configuration-declaration.cbor"
    defCfgPath = packWork / "default.cbor"
    realBinPath = packWork / "real" / "libwidget_module.so"
    binPath = packWork / "libwidget_module.so"

  put(supportPath, supportCddl)
  put(ifacePath, ifaceCddl)
  put(baseModPath, baseModCddl)
  put(v2ModPath, v2ModCddl)
  put(realBinPath, "WIDGET-ELF-BYTES")
  when defined(posix):
    createSymlink("real" / "libwidget_module.so", binPath)
  else:
    put(binPath, "WIDGET-ELF-BYTES")

  let
    cfgSet = acceptContractSet(cfgSchemaCddl, [], [], AcceptOptions()).get
    cfgRootDecl = cfgSet.primary.model.find("acme.widget_config.config").get
    cfgSubtree = declarationRoot(cfgSet.primary.model, cfgRootDecl)
    cfgDeclObj = LogosNSModuleConfigurationConfigurationDeclaration(
      schema: LogosNSModuleConfigurationSchemaBinding(
        document: cfgSchemaCddl,
        root: "acme.widget_config.config",
        live_reconfiguration: Opt.some(true),
        schema_commitment: LogosNSModuleConfigurationSchemaCommitment(
          schema_root: @(cfgSet.primary.root), schema_subtree_root: @(cfgSubtree)
        ),
      )
    )
    defCfgBytes = encodeCbor(cborMap((cbor("enabled"), cbor(true))))
  put(declPath, str(cfgDeclObj.encode().get))
  put(defCfgPath, str(defCfgBytes))

  test "pack builds, signs, packs and verifies a module with implements, extends, support, config-decl, permission and symlinked binary":
    let
      outLgx = packWork / "widget-1.2.0.lgx"
      packTrust = packWork / "trust.json"
      pub = publicKey(keyOf(keyPath))
    trustFile(packTrust, pub, @["acme.widget"])

    check packCmd(
      package = "acme.widget",
      version = "1.2.0",
      module = "widget_module",
      binary = binPath,
      contract = v2ModPath,
      supports = @[supportPath],
      implements = @[ifacePath],
      extends = @[baseModPath],
      configDecl = declPath,
      configDefault = defCfgPath,
      permissions = @["host-ambient"],
      reason = "widget needs host-ambient",
      platformText = "linux/x86_64",
      kidText = "dev-1",
      keyPath = keyPath,
      output = outLgx,
      stageOnly = "",
    ) == 0
    check verifyCmd(outLgx, packTrust, "linux/x86_64/gnu") == 0

    var trust: TrustInput
    check trust.addAnchor(b("dev-1"), @pub, @["acme.widget"]).isOk
    let opened = openLgx(
      b(readFile(outLgx)),
      trust,
      Platform(os: "linux", architecture: "x86_64", abi: Opt.some("gnu")),
    )
    check opened.isOk
    let
      pkg = opened.get
      m = pkg.verified.manifest
      d = m.modules[0]
      expectedBinding = acceptBinding(
        "widget_module",
        Opt.some(v2ModCddl),
        [ifaceCddl],
        [supportCddl],
        AcceptOptions(),
        [baseModCddl],
      ).get
    check:
      m.package == "acme.widget"
      m.version == "1.2.0"
      pkg.variant.id == "linux-x86_64"
      d.module == "widget_module"
      d.artifact == "widget_module"
      d.primaryContract.isSome
      encodeCbor(d.primaryContract.get) ==
        encodeCbor(schemaCommitment(expectedBinding.primary.get.root))
      d.implements.len == 1
      encodeCbor(d.implements[0]) == encodeCbor(schemaCommitment(ifaceSet.primary.root))
      d.extends.len == 1
      encodeCbor(d.extends[0]) ==
        encodeCbor(schemaCommitment(expectedBinding.extends[0].root))
      d.requestedPermissions.len == 1
      d.requestedPermissions[0].permission == HostAmbient
      d.requestedPermissions[0].constraints == HostAmbientConstraints
      d.requestedPermissions[0].reason == Opt.some("widget needs host-ambient")
      d.configuration.isSome
      d.configuration.get.schemaArtifact == "config-schema"
      d.configuration.get.root == "acme.widget_config.config"
      d.configuration.get.defaultArtifact == Opt.some("config-default")
      d.configuration.get.liveReconfiguration == true
      encodeCbor(d.configuration.get.schemaCommitment) ==
        encodeCbor(schemaCommitment(cfgSet.primary.root))

  test "pack accepts a .lcnbd binding description as --contract":
    let
      binding = acceptBinding(
        "widget_module",
        Opt.some(v2ModCddl),
        [ifaceCddl],
        [supportCddl],
        AcceptOptions(),
        [baseModCddl],
      ).get
      lcnbdBytes = describe(described(binding)).get
      lcnbdPath = packWork / "widget_module.lcnbd"
      outLgx = packWork / "widget-lcnbd.lgx"
      packTrust = packWork / "trust.json"
    put(lcnbdPath, str(lcnbdBytes))
    check packCmd(
      package = "acme.widget",
      version = "1.2.1",
      module = "widget_module",
      binary = binPath,
      contract = lcnbdPath,
      supports = @[],
      implements = @[],
      extends = @[],
      configDecl = "",
      configDefault = "",
      permissions = @["host-ambient"],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "dev-1",
      keyPath = keyPath,
      output = outLgx,
      stageOnly = "",
    ) == 0
    check verifyCmd(outLgx, packTrust, "linux/x86_64/gnu") == 0

  test "pack --stage-only, merge-stages, sign, lgx pack, and verify across platforms":
    let
      stageLinux = packWork / "stage-linux"
      stageDarwin = packWork / "stage-darwin"
      stageMerged = packWork / "stage-merged"
      darwinBin = packWork / "libwidget_module.dylib"
      mergedCose = packWork / "merged.cose"
      mergedLgx = packWork / "widget-multi.lgx"
      packTrust = packWork / "trust.json"
    put(darwinBin, "WIDGET-MACHO-BYTES")

    check packCmd(
      package = "acme.widget",
      version = "2.0.0",
      module = "widget_module",
      binary = binPath,
      contract = v2ModPath,
      supports = @[supportPath],
      implements = @[ifacePath],
      extends = @[baseModPath],
      configDecl = declPath,
      configDefault = defCfgPath,
      permissions = @["host-ambient"],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "",
      keyPath = "",
      output = "",
      stageOnly = stageLinux,
    ) == 0
    check not symlinkExists(
      stageLinux / "variants" / "linux-x86_64" / "lib" / "libwidget_module.so"
    )

    check packCmd(
      package = "acme.widget",
      version = "2.0.0",
      module = "widget_module",
      binary = darwinBin,
      contract = v2ModPath,
      supports = @[supportPath],
      implements = @[ifacePath],
      extends = @[baseModPath],
      configDecl = declPath,
      configDefault = defCfgPath,
      permissions = @["host-ambient"],
      reason = "",
      platformText = "darwin/aarch64",
      kidText = "",
      keyPath = "",
      output = "",
      stageOnly = stageDarwin,
    ) == 0

    check mergeStagesCmd(@[stageLinux, stageDarwin], stageMerged) == 0
    check signCmd(stageMerged / "manifest.cbor", "dev-1", keyPath, "", "", mergedCose) ==
      0
    check lgxPack(
      stageMerged / "manifest.cbor", mergedCose, stageMerged / "variants", mergedLgx
    ) == 0
    check:
      verifyCmd(mergedLgx, packTrust, "linux/x86_64/gnu") == 0
      verifyCmd(mergedLgx, packTrust, "darwin/aarch64") == 0
      verifyCmd(mergedLgx, packTrust, "windows/x86_64") == 1

    # Invalid flag combinations are refused.
    check packCmd(
      package = "acme.widget",
      version = "2.0.0",
      module = "widget_module",
      binary = binPath,
      contract = v2ModPath,
      supports = @[supportPath],
      implements = @[ifacePath],
      extends = @[],
      configDecl = "",
      configDefault = defCfgPath,
      permissions = @[],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "",
      keyPath = "",
      output = "",
      stageOnly = packWork / "bad-stage",
    ) == 1
    check packCmd(
      package = "acme.widget",
      version = "2.0.0",
      module = "widget_module",
      binary = binPath,
      contract = v2ModPath,
      supports = @[supportPath],
      implements = @[ifacePath],
      extends = @[],
      configDecl = "",
      configDefault = "",
      permissions = @["unknown-perm"],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "",
      keyPath = "",
      output = "",
      stageOnly = packWork / "bad-stage2",
    ) == 1
    check packCmd(
      package = "acme.widget",
      version = "2.0.0",
      module = "widget_module",
      binary = binPath,
      contract = v2ModPath,
      supports = @[supportPath],
      implements = @[ifacePath],
      extends = @[],
      configDecl = "",
      configDefault = "",
      permissions = @[],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "dev-1",
      keyPath = keyPath,
      output = packWork / "conflict.lgx",
      stageOnly = packWork / "conflict-stage",
    ) == 1

  test "repo-sync indexes *.lgx and catalog.cbor by BLAKE3-256 and uses manifest identity":
    let
      repoDir = packWork / "repo"
      pkgA = repoDir / "zzz_not_the_name.lgx"
      pkgB = repoDir / "aaa_other_name.lgx"
    createDir(repoDir)
    # Copy two distinct signed packages with unrelated filenames.
    copyFile(packWork / "widget-1.2.0.lgx", pkgA)
    copyFile(packagePath, pkgB)

    check repoSyncCmd(repoDir, "", "9", "", "", asJson = true) == 0
    let
      catPath = repoDir / "catalog.cbor"
      catBytes = b(readFile(catPath))
      c = decodeCatalog(catBytes).get
      catDigestHex = c.digest.toHex
      digA = blake3(b(readFile(pkgA))).toHex
      digB = blake3(b(readFile(pkgB))).toHex
    check:
      c.sequence == 9
      c.entries.len == 2
      # Canonical order by manifest identity: acme.widget@1.2.0 before logos.example@0.1.0
      $c.entries[0].identity == "acme.widget@1.2.0"
      c.entries[0].source.storage == "local"
      c.entries[0].source.objectLocator.toHex == digA
      $c.entries[1].identity == "logos.example@0.1.0"
      c.entries[1].source.storage == "local"
      c.entries[1].source.objectLocator.toHex == digB
      fileExists(repoDir / "objects" / digA)
      fileExists(repoDir / "objects" / digB)
      fileExists(repoDir / "objects" / catDigestHex)
      b(readFile(repoDir / "objects" / digA)) == b(readFile(pkgA))
      b(readFile(repoDir / "objects" / catDigestHex)) == catBytes

  test "catalog-from writes canonical catalog from FILE.lgx=LOCATOR_HEX pairs":
    let
      outCat = packWork / "from.cbor"
      loc1 = "deadbeef01020304"
      loc2 = "cafebabe05060708"
    check catalogFromCmd(
      "main",
      "12",
      @[packagePath & "=" & loc1, (packWork / "widget-1.2.0.lgx") & "=" & loc2],
      outCat,
      asJson = true,
    ) == 0
    let c = decodeCatalog(b(readFile(outCat))).get
    check:
      c.sequence == 12
      c.entries.len == 2
      $c.entries[0].identity == "acme.widget@1.2.0"
      c.entries[0].source.storage == "main"
      c.entries[0].source.objectLocator.toHex == loc2
      $c.entries[1].identity == "logos.example@0.1.0"
      c.entries[1].source.storage == "main"
      c.entries[1].source.objectLocator.toHex == loc1

    # Bad specs are refused without writing output.
    let badOut = packWork / "bad-from.cbor"
    check catalogFromCmd("main", "12", @[packagePath], badOut) == 1
    check catalogFromCmd("main", "12", @[packagePath & "=zzzz"], badOut) == 1
    check not fileExists(badOut)

suite "pkg.cli: lcn-pkg pack convenience flags (--resource, --data, --schema, --permissions)":
  const
    uiBackendCddl = """
_module = "demo_ui_backend"

acme.demo_ui.get_state_request = {}
acme.demo_ui.get_state_response = {
  ready: bool,
  title: tstr .size (1..64),
}
"""
    uiSupportCddl = """
acme.uishared.tag = tstr .size (1..32)
"""
    uiIfaceCddl = """
_interface = "acme.uihealth"

acme.uihealth.ping_request = {}
acme.uihealth.ping_response = {
  tag: acme.uishared.tag,
}
"""

  let
    uiWork = work / "ui-app"
    uiBin = uiWork / "libdemo_ui_backend.so"
    uiCddlPath = uiWork / "demo_ui_backend.cddl"
    uiLcnbdPath = uiWork / "demo_ui_backend.lcnbd"
    uiMetaPath = uiWork / "basecamp-app.cbor"
    uiQmlPath = uiWork / "Main.qml"
    uiIconPath = uiWork / "icon.svg"
    uiPermsPath = uiWork / "permissions.cbor"
    uiEmptyPermsPath = uiWork / "permissions-empty.cbor"
    uiTrustPath = uiWork / "trust.json"

    uiBinding = acceptBinding(
      "demo_ui_backend", Opt.some(uiBackendCddl), [], [], AcceptOptions()
    ).get
    uiLcnbdBytes = describe(described(uiBinding)).get
    uiMetaBytes = encodeCbor(
      cborMap(
        (cbor("display_name"), cbor("Demo UI")),
        (cbor("main_qml"), cbor("resources/Main.qml")),
        (cbor("icon"), cbor("resources/icon.svg")),
        (cbor("backend_module"), cbor("demo_ui_backend")),
      )
    )
    netConstraints = encodeCbor(
      cborMap(
        (cbor("protocols"), cborArray(cbor("tcp"))),
        (cbor("scope"), cbor("any")),
        (cbor("tcp_ports"), cborArray(cbor(443'u64))),
      )
    )
    resConstraints = encodeCbor(cborMap((cbor("max_open_files"), cbor(256'u64))))
    # Intentionally unsorted permission order to verify canonicalization.
    uiPermsBytes = encodeCbor(
      cborArray(
        cborMap(
          (cbor("permission"), cbor(Resources)),
          (cbor("constraints"), cbor(resConstraints)),
          (cbor("reason"), cbor("bounded file descriptors")),
        ),
        cborMap(
          (cbor("permission"), cbor(NetOutbound)),
          (cbor("constraints"), cbor(netConstraints)),
          (cbor("reason"), cbor("fetch remote metadata over HTTPS")),
        ),
      )
    )

  put(uiBin, "DEMO-UI-BACKEND-ELF")
  put(uiCddlPath, uiBackendCddl)
  put(uiLcnbdPath, str(uiLcnbdBytes))
  put(uiMetaPath, str(uiMetaBytes))
  put(uiQmlPath, "import QtQuick\nItem { property string title: \"Demo\" }\n")
  put(uiIconPath, "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>\n")
  put(uiPermsPath, str(uiPermsBytes))
  put(uiEmptyPermsPath, str(encodeCbor(cborArray())))

  test "packs a signed UI app .lgx v1 with module-binary, schema (.cddl), data (.lcnbd + metadata), resources, and permissions":
    let
      outLgx = uiWork / "demo-ui-1.0.0.lgx"
      pub = publicKey(keyOf(keyPath))
    trustFile(uiTrustPath, pub, @["acme.demo_ui"])

    # Pass IDs in intentionally unsorted order to confirm ascending artifact id sorting.
    check packCmd(
      package = "acme.demo_ui",
      version = "1.0.0",
      module = "demo_ui_backend",
      binary = uiBin,
      contract = uiCddlPath,
      supports = @[],
      implements = @[],
      extends = @[],
      configDecl = "",
      configDefault = "",
      permissions = @[],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "dev-1",
      keyPath = keyPath,
      output = outLgx,
      stageOnly = "",
      resources = @["ui-icon=" & uiIconPath, "qml-main=" & uiQmlPath],
      dataArtifacts =
        @["basecamp-app-meta=" & uiMetaPath, "backend-lcnbd=" & uiLcnbdPath],
      schemas = @["backend-cddl=" & uiCddlPath],
      permissionsFile = uiPermsPath,
    ) == 0
    check verifyCmd(outLgx, uiTrustPath, "linux/x86_64/gnu") == 0

    var trust: TrustInput
    check trust.addAnchor(b("dev-1"), @pub, @["acme.demo_ui"]).isOk
    let plat = Platform(os: "linux", architecture: "x86_64", abi: Opt.some("gnu"))
    let opened = openLgx(b(readFile(outLgx)), trust, plat)
    check opened.isOk
    let inspected = inspectLgx(fileSource(outLgx), trust, plat)
    check inspected.isOk

    let
      pkg = opened.get
      m = pkg.verified.manifest
    var ids: seq[string] = @[]
    var kinds: seq[ArtifactKind] = @[]
    for a in pkg.variant.artifacts:
      ids.add(a.id)
      kinds.add(a.kind)
    check ids ==
      @[
        "backend-cddl", "backend-lcnbd", "basecamp-app-meta", "demo_ui_backend",
        "qml-main", "ui-icon",
      ]
    check kinds == @[akSchema, akData, akData, akModuleBinary, akResource, akResource]
    check:
      m.contractDocuments.len == 1
      m.contractDocuments[0].schemaArtifact == "backend-cddl"
      encodeCbor(m.contractDocuments[0].commitment) ==
        encodeCbor(schemaCommitment(uiBinding.primary.get.root))
      pkg.contracts.len == 1
      m.modules.len == 1
      m.modules[0].requestedPermissions.len == 2
      m.modules[0].requestedPermissions[0].permission == NetOutbound
      m.modules[0].requestedPermissions[0].constraints == netConstraints
      m.modules[0].requestedPermissions[0].reason ==
        Opt.some("fetch remote metadata over HTTPS")
      m.modules[0].requestedPermissions[1].permission == Resources
      m.modules[0].requestedPermissions[1].constraints == resConstraints
      m.modules[0].requestedPermissions[1].reason == Opt.some(
        "bounded file descriptors"
      )

  test "supports multi-document --schema with supporting + interface + module CDDL and empty --permissions":
    let
      ifaceSet =
        acceptContractSet(uiIfaceCddl, [], [uiSupportCddl], AcceptOptions()).get
      modWithIfaceCddl =
        "_module = \"demo_ui_backend\"\n" & "_implements = [h'" &
        ifaceSet.primary.root.toHex & "']\n\n" & "acme.demo_ui.get_state_request = {}\n" &
        "acme.demo_ui.get_state_response = { tag: acme.uishared.tag }\n"
      suppPath = uiWork / "uishared.cddl"
      ifacePath = uiWork / "uihealth.cddl"
      modPath = uiWork / "demo_ui_with_iface.cddl"
      outLgx = uiWork / "demo-ui-multi-1.0.0.lgx"
      pub = publicKey(keyOf(keyPath))
    put(suppPath, uiSupportCddl)
    put(ifacePath, uiIfaceCddl)
    put(modPath, modWithIfaceCddl)

    check packCmd(
      package = "acme.demo_ui",
      version = "1.1.0",
      module = "demo_ui_backend",
      binary = uiBin,
      contract = modPath,
      supports = @[suppPath],
      implements = @[ifacePath],
      extends = @[],
      configDecl = "",
      configDefault = "",
      permissions = @[],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "dev-1",
      keyPath = keyPath,
      output = outLgx,
      stageOnly = "",
      schemas =
        @["mod-cddl=" & modPath, "iface-cddl=" & ifacePath, "supp-cddl=" & suppPath],
      permissionsFile = uiEmptyPermsPath,
    ) == 0

    var trust: TrustInput
    check trust.addAnchor(b("dev-1"), @pub, @["acme.demo_ui"]).isOk
    let opened = openLgx(
      b(readFile(outLgx)),
      trust,
      Platform(os: "linux", architecture: "x86_64", abi: Opt.some("gnu")),
    )
    check opened.isOk
    let pkg = opened.get
    check:
      pkg.verified.manifest.contractDocuments.len == 2
      pkg.contracts.len == 2
      pkg.verified.manifest.modules[0].requestedPermissions.len == 0

  test "rejects binary .lcnbd or non-UTF-8 bytes in --schema, duplicate artifact IDs, and bad --permissions":
    let
      badOut = uiWork / "rejected.lgx"
      rawBinCddl = uiWork / "binary_disguised.cddl"
      badCddl = uiWork / "broken.cddl"
      badPermsCbor = uiWork / "bad-perms.cbor"
      badV2PermsCbor = uiWork / "bad-v2-perms.cbor"
    put(rawBinCddl, "\xff\xfe\x00\x01not-utf8")
    put(badCddl, "this is not valid cddl {{{")
    put(badPermsCbor, "\xff\xff")
    put(
      badV2PermsCbor,
      str(
        encodeCbor(
          cborArray(
            cborMap(
              (cbor("permission"), cbor(NetOutbound)),
              (
                cbor("constraints"),
                cbor(encodeCbor(cborMap((cbor("bogus"), cbor(1'u64))))),
              ),
            )
          )
        )
      ),
    )

    # 1. Binary .lcnbd passed to --schema is rejected (must use --data).
    check packCmd(
      package = "acme.demo_ui",
      version = "1.0.0",
      module = "demo_ui_backend",
      binary = uiBin,
      contract = uiCddlPath,
      supports = @[],
      implements = @[],
      extends = @[],
      configDecl = "",
      configDefault = "",
      permissions = @[],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "dev-1",
      keyPath = keyPath,
      output = badOut,
      stageOnly = "",
      schemas = @["backend-lcnbd=" & uiLcnbdPath],
    ) == 1
    check not fileExists(badOut)

    # 2. Non-UTF-8 binary bytes disguised as .cddl passed to --schema are rejected.
    check packCmd(
      package = "acme.demo_ui",
      version = "1.0.0",
      module = "demo_ui_backend",
      binary = uiBin,
      contract = uiCddlPath,
      supports = @[],
      implements = @[],
      extends = @[],
      configDecl = "",
      configDefault = "",
      permissions = @[],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "dev-1",
      keyPath = keyPath,
      output = badOut,
      stageOnly = "",
      schemas = @["bad-bin=" & rawBinCddl],
    ) == 1

    # 3. Syntactically invalid CDDL passed to --schema is rejected.
    check packCmd(
      package = "acme.demo_ui",
      version = "1.0.0",
      module = "demo_ui_backend",
      binary = uiBin,
      contract = uiCddlPath,
      supports = @[],
      implements = @[],
      extends = @[],
      configDecl = "",
      configDefault = "",
      permissions = @[],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "dev-1",
      keyPath = keyPath,
      output = badOut,
      stageOnly = "",
      schemas = @["broken=" & badCddl],
    ) == 1

    # 4. Duplicate artifact IDs across flags (or colliding with module id) are rejected.
    check packCmd(
      package = "acme.demo_ui",
      version = "1.0.0",
      module = "demo_ui_backend",
      binary = uiBin,
      contract = uiCddlPath,
      supports = @[],
      implements = @[],
      extends = @[],
      configDecl = "",
      configDefault = "",
      permissions = @[],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "dev-1",
      keyPath = keyPath,
      output = badOut,
      stageOnly = "",
      resources = @["dup-id=" & uiQmlPath],
      dataArtifacts = @["dup-id=" & uiMetaPath],
    ) == 1
    check packCmd(
      package = "acme.demo_ui",
      version = "1.0.0",
      module = "demo_ui_backend",
      binary = uiBin,
      contract = uiCddlPath,
      supports = @[],
      implements = @[],
      extends = @[],
      configDecl = "",
      configDefault = "",
      permissions = @[],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "dev-1",
      keyPath = keyPath,
      output = badOut,
      stageOnly = "",
      resources = @["demo_ui_backend=" & uiQmlPath],
    ) == 1

    # 5. Malformed ID=PATH spec is rejected.
    check packCmd(
      package = "acme.demo_ui",
      version = "1.0.0",
      module = "demo_ui_backend",
      binary = uiBin,
      contract = uiCddlPath,
      supports = @[],
      implements = @[],
      extends = @[],
      configDecl = "",
      configDefault = "",
      permissions = @[],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "dev-1",
      keyPath = keyPath,
      output = badOut,
      stageOnly = "",
      resources = @["no-equals-sign"],
    ) == 1

    # 6. Malformed CBOR or non-conforming v2 constraints in --permissions are rejected.
    check packCmd(
      package = "acme.demo_ui",
      version = "1.0.0",
      module = "demo_ui_backend",
      binary = uiBin,
      contract = uiCddlPath,
      supports = @[],
      implements = @[],
      extends = @[],
      configDecl = "",
      configDefault = "",
      permissions = @[],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "dev-1",
      keyPath = keyPath,
      output = badOut,
      stageOnly = "",
      permissionsFile = badPermsCbor,
    ) == 1
    check packCmd(
      package = "acme.demo_ui",
      version = "1.0.0",
      module = "demo_ui_backend",
      binary = uiBin,
      contract = uiCddlPath,
      supports = @[],
      implements = @[],
      extends = @[],
      configDecl = "",
      configDefault = "",
      permissions = @[],
      reason = "",
      platformText = "linux/x86_64",
      kidText = "dev-1",
      keyPath = keyPath,
      output = badOut,
      stageOnly = "",
      permissionsFile = badV2PermsCbor,
    ) == 1
    check not fileExists(badOut)
