## lcn-pkg: package-producer and checking tools for the PM §3/§4 manifest, the
## §4.3 COSE_Sign1 SLH-DSA-SHA2-192s profile, §7.1 LGX archives and the catalog
## document (DECISIONS G401; docs/PACKAGE-MANAGER.md §3). A subset for now: no
## fetch, install or Nix profile.
##
## [IMPL] File formats that are tool conventions, not spec formats:
## - a manifest source is CBOR diagnostic notation (RFC 8949 §8); `manifest
##   build` fills each artifact `hash` from the variant directories and puts the
##   canonical arrays in order (variants keep theirs);
## - a key file holds the 96-byte FIPS 205 secret key `SK.seed || SK.prf ||
##   PK.seed || PK.root` as 192 hex digits, readable only by its owner (PM §4.3
##   leaves private-key storage to the producer);
## - a trust file is JSON: {"anchors": [{"kid": "<text>" | "kid_hex": "<hex>",
##   "public_key": "<hex>", "packages": ["<exact name>", ...]}]}. It is a
##   producer's test convenience and no trust input (PM l.421; DECISIONS I41):
##   logosd reads only the package trust file (daemon/docs/DAEMON.md §6), whose
##   `logosctl trust anchor --kid` takes a hex kid as `hex:`, as `sign` does;
## - a catalog source is CBOR diagnostic notation: an array of PM §6 catalog
##   entries, `{"identity": {"package": ..., "version": ...}, "source": {"kind":
##   "lgx", "storage": BINDING, "object": h'LOCATOR'}}`, in any order.

import std/[algorithm, json, os, parseopt, sets, strutils, tables]
import results
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
import logos_sdk_common/cbor/utf8
import logos_sdk_common/codegen/describe
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/crypto/blake3
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, surface]
import ./logos_core/[coredumps, orconly]
from ./logos_core/durable import createPrivateFile
import ./logos_core/package/[lgx, records]
import ./logos_core/permissions
import ./logos_core/pm/catalog

const usage = """
Usage:
  lcn-pkg keygen --out:KEY
  lcn-pkg manifest build SOURCE.edn --variants:DIR [--out:manifest.cbor]
  lcn-pkg sign MANIFEST.cbor --kid:KID --key:KEY [--out:manifest.cose]
  lcn-pkg sign MANIFEST.cbor --kid:KID --emit-tbs:FILE
  lcn-pkg sign MANIFEST.cbor --kid:KID --attach-sig:FILE [--out:manifest.cose]
  lcn-pkg lgx pack --manifest:manifest.cbor --cose:manifest.cose --variants:DIR
                   --out:PACKAGE.lgx
  lcn-pkg verify PACKAGE.lgx --trust:TRUST.json [--platform:OS/ARCH[/ABI]]
  lcn-pkg catalog SOURCE.edn --sequence:N [--out:catalog.cbor]
  lcn-pkg pack --package:NAME --version:SEMVER --module:MOD --binary:LIB_PATH
               --contract:CONTRACT.{cddl,lcnbd} [--support:SUPPORT.{cddl,lcnbd}]...
               [--implements:IFACE.{cddl,lcnbd}]... [--extends:BASE.{cddl,lcnbd}]...
               [--config-decl:DECLARATION.cbor [--config-default:DEFAULT.cbor]]
               [--permission:host-ambient]... [--permissions:FILE.cbor] [--reason:TEXT]
               [--resource:ID=PATH]... [--data:ID=PATH]... [--schema:ID=PATH]...
               [--platform:OS/ARCH[/ABI]]
               (--kid:KID --key:KEY --out:PACKAGE.lgx | --stage-only:DIR)
               [--json]
  lcn-pkg merge-stages --stage:DIR [--stage:DIR]... --out:DIR [--json]
  lcn-pkg repo-sync --dir:REPO_DIR [--storage:BINDING] --sequence:N
                    [--objects-dir:DIR] [--out:catalog.cbor] [--json]
  lcn-pkg catalog-from --storage:BINDING --sequence:N
                       --entry:FILE.lgx=LOCATOR_HEX [--entry:...]
                       [--out:catalog.cbor] [--json]

keygen         writes a fresh SLH-DSA-SHA2-192s secret key (FIPS 205 key
               generation from the operating-system CSPRNG, PM §4.3) readable
               only by its owner, and prints the 48-byte public key
manifest build fills artifact hashes from DIR/<variant id>/<path>, orders the
               canonical arrays, validates (PM §4, §5, §8) and writes the manifest
sign           signs the manifest's commitment claim (PM §4.3, hedged); --emit-tbs
               writes the Sig_structure bytes for an external signer (pure
               SLH-DSA-SHA2-192s, empty context) and --attach-sig takes its
               16224-byte signature (raw or hex)
lgx pack       writes an LGX archive (PM §7.1) from DIR/<variant id>/...
verify         opens a package: archive rules, signature against the trust
               file, variant selection (default: this host), artifact hashes
catalog        writes the canonical catalog document (G401) of the entries in
               SOURCE under sequence N, refusing a repeated entry, and prints its
               BLAKE3-256 digest for the daemon configuration. It signs
               nothing: the catalog is unsigned, and its entries are location
               data only (PM §6)
pack           builds a canonical manifest from a module binary, CDDL/LCNBD
               contracts, optional configuration declaration and permissions,
               then either signs and packs an LGX archive or stages an unsigned
               manifest.cbor + variants/ tree (--stage-only)
merge-stages   combines multiple single-platform staged trees into one
               multi-variant manifest.cbor + variants/ tree
repo-sync      scans REPO_DIR for *.lgx archives, indexes them and the resulting
               canonical catalog by BLAKE3-256 into objects/<hex>
catalog-from   builds a canonical catalog from FILE.lgx=LOCATOR_HEX pairs,
               reading package identity from each archive's manifest.cbor

KID is text, or hex:<digits> for raw bytes.
"""

proc fail(msg: string): int =
  try:
    stderr.writeLine("lcn-pkg: " & msg)
  except IOError:
    discard
  1

proc bytesOf(s: string): seq[byte] =
  @(s.toOpenArrayByte(0, s.high))

proc readBytes(path: string): Result[seq[byte], string] =
  try:
    ok(bytesOf(readFile(path)))
  except CatchableError as e:
    err("cannot read " & path & ": " & e.msg)

proc writeBytes(path: string, data: openArray[byte]): Result[void, string] =
  try:
    let dir = path.parentDir
    if dir.len > 0:
      createDir(dir)
    var s = newString(data.len)
    for i, b in data:
      s[i] = char(b)
    writeFile(path, s)
    ok()
  except CatchableError as e:
    err("cannot write " & path & ": " & e.msg)

proc parseKid(s: string): Result[seq[byte], string] =
  if s.len == 0:
    return err("--kid is required")
  if s.startsWith("hex:"):
    return hex.fromHex(s[4 .. ^1])
  ok(bytesOf(s))

proc hexOrRaw(data: seq[byte], n: int): Result[seq[byte], string] =
  ## `n` raw bytes, or 2n hex digits with surrounding whitespace.
  if data.len == n:
    return ok(data)
  var s = ""
  for b in data:
    s.add(char(b))
  let h = hex.fromHex(s.strip)
  if h.isOk and h.get.len == n:
    return h
  err("expected " & $n & " raw bytes or " & $(2 * n) & " hex digits")

proc loadKey(path: string): Result[SecretKey, string] =
  ## The key file's secret key; the copies this code makes are cleared
  ## (best effort: the runtime may have moved others).
  var raw = ?readBytes(path)
  let parsed = hexOrRaw(raw, SecretKeyBytes)
  if raw.len > 0:
    zeroMem(addr raw[0], raw.len)
  var bytes = parsed.valueOr:
    return err(path & ": " & error)
  var k: SecretKey
  copyMem(addr k[0], addr bytes[0], SecretKeyBytes)
  zeroMem(addr bytes[0], bytes.len)
  ok(k)

proc loadTrust(path: string): Result[TrustInput, string] =
  var t: TrustInput
  try:
    let doc = parseJson(readFile(path))
    for a in doc["anchors"]:
      let kid =
        if a.hasKey("kid_hex"):
          ?hex.fromHex(a["kid_hex"].getStr)
        else:
          bytesOf(a["kid"].getStr)
      let key = ?hex.fromHex(a["public_key"].getStr)
      var names: seq[string]
      for p in a["packages"]:
        names.add(p.getStr)
      ?t.addAnchor(kid, key, names)
  except CatchableError as e:
    return err("cannot read trust file " & path & ": " & e.msg)
  ok(t)

proc parsePlatform(s: string): Result[Platform, string] =
  let parts = s.split('/')
  if parts.len notin 2 .. 3:
    return err("a platform is OS/ARCH or OS/ARCH/ABI")
  var p = Platform(os: parts[0], architecture: parts[1])
  if parts.len == 3:
    p.abi = Opt.some(parts[2])
  ok(p)

# Commands --------------------------------------------------------------------------

proc keygen*(output: string): int =
  if output.len == 0:
    return fail("--out is required")
  if fileExists(output):
    return fail(output & " exists; refusing to overwrite a key")
  var (sk, pk) = generateKeyPair().valueOr:
    return fail(error)
  try:
    let dir = output.parentDir
    if dir.len > 0:
      createDir(dir)
  except CatchableError as e:
    return fail("cannot write " & output & ": " & e.msg)
  var text = sk.toHex & "\n"
  sk.clear()
  # [G752] For its owner alone before the key is written.
  let written = createPrivateFile(output, text.toOpenArrayByte(0, text.high))
  zeroMem(addr text[0], text.len)
  written.isOkOr:
    return fail(error)
  echo "public key: ", pk.toHex
  0

proc text(v: CborValue, key: string): string =
  v.lookup(key).get(cbor("")).getText.get("")

proc sortItems(v: CborValue, key: string, by: proc(x: CborValue): seq[byte]) =
  let a = v.lookup(key)
  if a.isSome and a.get.kind == ckArray:
    a.get.items.sort(
      proc(x, y: CborValue): int =
        cmpBytes(by(x), by(y))
    )

proc canonicalize(m: CborValue) =
  ## [SPEC PM §4] The canonical array orders; `variants` keeps its order.
  let byText = proc(field: string): proc(x: CborValue): seq[byte] =
    proc(x: CborValue): seq[byte] =
      bytesOf(x.text(field))
  let byBytes = proc(x: CborValue): seq[byte] =
    encodeCbor(x)
  m.sortItems("modules", byText("module"))
  m.sortItems("dependencies", byText("package"))
  for d in m.lookup("dependencies").get(cborArray()).items:
    d.sortItems("contracts", byBytes)
  m.sortItems(
    "contract_documents",
    proc(x: CborValue): seq[byte] =
      encodeCbor(x.lookup("commitment").get(cborNull())),
  ) # `input_artifacts` keep the order written (UF-15)
  for d in m.lookup("modules").get(cborArray()).items:
    d.sortItems("implements", byBytes)
    d.sortItems("extends", byBytes)
    d.sortItems(
      "requires",
      proc(x: CborValue): seq[byte] =
        encodeCbor(x.lookup("contract").get(cborNull())),
    )
    d.sortItems("requested_permissions", byText("permission"))
  for v in m.lookup("variants").get(cborArray()).items:
    v.sortItems("artifacts", byText("id"))

proc fillHashes(m: CborValue, root: string): Result[void, string] =
  ## Each artifact's `hash`: the hash suite over DIR/<variant id>/<path> (§10).
  for v in m.lookup("variants").get(cborArray()).items:
    let id = v.text("id")
    for a in v.lookup("artifacts").get(cborArray()).items:
      let path = a.text("path")
      ?checkArtifactPath(path)
      let data = ?readBytes(root / id / path)
      var replaced = false
      for e in a.entries.mitems:
        if e.key.getText == Opt.some("hash"):
          e.value = cbor(blake3(data))
          replaced = true
      if not replaced:
        a.entries.add((cbor("hash"), cbor(blake3(data))))
  ok()

proc manifestBuild*(source, variants, output: string): int =
  if source.len == 0 or variants.len == 0:
    return fail("manifest build needs SOURCE.edn and --variants\n" & usage)
  let src =
    try:
      readFile(source)
    except CatchableError as e:
      return fail("cannot read " & source & ": " & e.msg)
  let v = parseDiag(src).valueOr:
    return fail(source & ": " & error)
  if v.kind != ckMap:
    return fail(source & " is not a map")
  canonicalize(v)
  fillHashes(v, variants).isOkOr:
    return fail(error)
  let m = decodeManifest(encodeCbor(v)).valueOr:
    return fail($error)
  let c = m.commitment.valueOr:
    return fail($error)
  writeBytes(output, m.encoded).isOkOr:
    return fail(error)
  echo output
  echo "value root: ", c.valueRoot.toHex
  0

proc signCmd*(manifest, kidText, keyPath, emitTbs, attachSig, output: string): int =
  if manifest.len == 0:
    return fail("sign needs MANIFEST.cbor\n" & usage)
  let kid = parseKid(kidText).valueOr:
    return fail(error)
  let raw = readBytes(manifest).valueOr:
    return fail(error)
  let m = decodeManifest(raw).valueOr:
    return fail($error)
  var modes = 0
  for given in [keyPath, emitTbs, attachSig]:
    if given.len > 0:
      inc modes
  if modes != 1:
    return fail("give exactly one of --key, --emit-tbs and --attach-sig")
  let target =
    if output.len > 0:
      output
    else:
      manifest.parentDir / ManifestCosePath
  if emitTbs.len > 0:
    let (_, tbs) = toBeSigned(m, kid).valueOr:
      return fail($error)
    writeBytes(emitTbs, tbs).isOkOr:
      return fail(error)
    echo emitTbs
    return 0
  let cose =
    if keyPath.len > 0:
      var key = loadKey(keyPath).valueOr:
        return fail(error)
      let r = signManifest(m, kid, key)
      key.clear()
      r
    else:
      let raw = readBytes(attachSig).valueOr:
        return fail(error)
      let sig = hexOrRaw(raw, SignatureBytes).valueOr:
        return fail(attachSig & ": " & error)
      attachSignature(m, kid, sig)
  let bytes = cose.valueOr:
    return fail($error)
  writeBytes(target, bytes).isOkOr:
    return fail(error)
  echo target
  0

proc variantFiles(dir: string): Result[seq[(string, seq[byte])], string] =
  ## Regular files under `dir`, by path relative to it; links and special
  ## files are refused (PM §7.1).
  var files: seq[(string, seq[byte])]
  if not dirExists(dir):
    return err("no variant directory " & dir)
  try:
    for path in walkDirRec(
      dir,
      yieldFilter = {pcFile, pcLinkToFile, pcLinkToDir},
      followFilter = {pcDir},
      relative = true,
    ):
      let full = dir / path
      if symlinkExists(full):
        return err("a symbolic link: " & full)
      let info = getFileInfo(full, followSymlink = false)
      if info.kind != pcFile:
        return err("not a regular file: " & full)
      let data = ?readBytes(full)
      files.add((path.replace(DirSep, '/'), data))
  except CatchableError as e:
    return err("cannot list " & dir & ": " & e.msg)
  files.sort(
    proc(a, b: (string, seq[byte])): int =
      cmp(a[0], b[0])
  )
  ok(files)

proc lgxPack*(manifest, cose, variants, output: string): int =
  if manifest.len == 0 or cose.len == 0 or variants.len == 0 or output.len == 0:
    return fail("lgx pack needs --manifest, --cose, --variants and --out\n" & usage)
  let cbor = readBytes(manifest).valueOr:
    return fail(error)
  let signature = readBytes(cose).valueOr:
    return fail(error)
  let m = decodeManifest(cbor).valueOr:
    return fail($error)
  var content: seq[(string, seq[(string, seq[byte])])]
  for v in m.variants:
    let files = variantFiles(variants / v.id).valueOr:
      return fail(error)
    var byPath = initTable[string, seq[byte]]()
    for (rel, data) in files:
      byPath[rel] = data
    var declared = initTable[string, bool]()
    for a in v.artifacts:
      declared[a.path] = true
      if a.path notin byPath:
        return fail(
          "variant " & v.id & ": missing artifact " & a.path & " declared in manifest"
        )
      let actual = blake3(byPath[a.path])
      if actual != a.hash:
        return fail(
          "variant " & v.id & ": artifact " & a.path & " digest mismatch (manifest " &
            a.hash.toHex & ", on disk " & actual.toHex & ")"
        )
    for (rel, _) in files:
      if rel notin declared:
        return fail("variant " & v.id & ": undeclared file " & rel & " not in manifest")
    content.add((v.id, files))
  let archive = writeLgx(cbor, signature, content).valueOr:
    return fail(error)
  readLgx(archive).isOkOr:
    return fail("the written archive does not read back: " & $error)
  writeBytes(output, archive).isOkOr:
    return fail(error)
  echo output
  0

proc verifyCmd*(package, trustPath, platform: string): int =
  if package.len == 0 or trustPath.len == 0:
    return fail("verify needs PACKAGE.lgx and --trust\n" & usage)
  let data = readBytes(package).valueOr:
    return fail(error)
  let trust = loadTrust(trustPath).valueOr:
    return fail(error)
  let p =
    if platform.len > 0:
      parsePlatform(platform).valueOr:
        return fail(error)
    else:
      hostPlatform()
  let pkg = openLgx(data, trust, p).valueOr:
    return fail($error)
  let m = pkg.verified.manifest
  echo "package: ", m.package, " ", m.version
  echo "signer: ", pkg.verified.signer.kid.toHex
  echo "value root: ", pkg.verified.commitment.valueRoot.toHex
  echo "variant: ", pkg.variant.id
  for d in pkg.modules:
    echo "module: ", d.module, " (", d.artifact, ")"
  0

proc catalogCmd*(source, sequenceText, output: string): int =
  ## [G401] The catalog document of SOURCE's entries under `--sequence`.
  if source.len == 0 or sequenceText.len == 0:
    return fail("catalog needs SOURCE.edn and --sequence\n" & usage)
  let sequence =
    try:
      parseBiggestUInt(sequenceText)
    except ValueError:
      return fail("--sequence is not an unsigned integer: " & sequenceText)
  let src =
    try:
      readFile(source)
    except CatchableError as e:
      return fail("cannot read " & source & ": " & e.msg)
  let v = parseDiag(src).valueOr:
    return fail(source & ": " & error)
  if v.kind != ckArray:
    return fail(source & " is not an array of catalog entries")
  var entries: seq[CatalogEntry]
  for i, item in v.items:
    let e = decodeCatalogEntry(item).valueOr:
      return fail(source & ": entry " & $i & ": " & error)
    entries.add(e)
  let bytes = encodeCatalog(uint64(sequence), entries).valueOr:
    return fail(error)
  # The Package Manager's own reading, with its default bounds.
  let c = decodeCatalog(bytes).valueOr:
    return fail("the document would be refused: " & error)
  writeBytes(output, bytes).isOkOr:
    return fail(error)
  echo output
  echo "sequence: ", c.sequence
  echo "entries: ", c.entries.len
  echo "digest: ", c.digest.toHex
  0

proc writeRegularBytes(path: string, data: openArray[byte]): Result[void, string] =
  ## Write regular file bytes, unlinking any existing symlink first so we never
  ## write through a symlink or leave symlinks in a staged variant tree (PM §7.1).
  try:
    let dir = path.parentDir
    if dir.len > 0:
      createDir(dir)
    if symlinkExists(path):
      removeFile(path)
  except CatchableError as e:
    return err("cannot prepare " & path & ": " & e.msg)
  writeBytes(path, data)

proc readTextFile(path: string): Result[string, string] =
  try:
    ok(readFile(path))
  except CatchableError as e:
    err("cannot read " & path & ": " & e.msg)

proc defaultPackPlatform(): Platform =
  ## Host OS and architecture without pinning ABI unless explicitly requested,
  ## so staged/packed variants default to `linux/x86_64`, `linux/aarch64`,
  ## `darwin/aarch64`, etc.
  let hp = hostPlatform()
  Platform(os: hp.os, architecture: hp.architecture, abi: Opt.none(string))

func variantIdOf(p: Platform): string =
  if p.abi.isSome:
    p.os & "-" & p.architecture & "-" & p.abi.get
  else:
    p.os & "-" & p.architecture

func digestOf(bytes: openArray[byte]): Result[Digest, string] =
  if bytes.len != DigestLen:
    return err("expected 32-byte digest, got " & $bytes.len)
  var d: Digest
  for i in 0 ..< DigestLen:
    d[i] = bytes[i]
  ok(d)

proc addUnique(list: var seq[string], item: string) =
  if item notin list:
    list.add(item)

proc loadContractInput(
    path: string,
    isPrimary: bool,
    role: string,
    primaryDoc: var Opt[string],
    ifaceDocs, supportDocs, extendsDocs: var seq[string],
): Result[void, string] =
  ## Load a `.cddl` or `.lcnbd` schema input. For `.lcnbd`, decode the binding
  ## description and extract its canonical CDDL document sources.
  if path.endsWith(DescriptionExt):
    let raw = ?readBytes(path)
    let (desc, _) = readDescription(raw).valueOr:
      return err(path & ": " & error)
    if isPrimary:
      if desc.primary.isSome:
        primaryDoc = Opt.some(desc.primary.get.source)
      for c in desc.interfaces:
        addUnique(ifaceDocs, c.source)
      for c in desc.supporting:
        addUnique(supportDocs, c.source)
      for c in desc.extends:
        addUnique(extendsDocs, c.source)
    else:
      if desc.primary.isNone:
        return err(path & ": binding description has no primary document")
      let src = desc.primary.get.source
      case role
      of "implements":
        addUnique(ifaceDocs, src)
      of "extends":
        addUnique(extendsDocs, src)
      else:
        if declaredRole(src) == srInterface:
          addUnique(ifaceDocs, src)
        else:
          addUnique(supportDocs, src)
      for c in desc.supporting:
        addUnique(supportDocs, c.source)
    return ok()

  let src = ?readTextFile(path)
  if isPrimary:
    primaryDoc = Opt.some(src)
  else:
    case role
    of "implements":
      addUnique(ifaceDocs, src)
    of "extends":
      addUnique(extendsDocs, src)
    else:
      if declaredRole(src) == srInterface:
        addUnique(ifaceDocs, src)
      else:
        addUnique(supportDocs, src)
  ok()

proc artifactMap(id, kind, path: string, data: openArray[byte]): CborValue =
  cborMap(
    (cbor("id"), cbor(id)),
    (cbor("kind"), cbor(kind)),
    (cbor("path"), cbor(path)),
    (cbor("hash"), cbor(blake3(data))),
  )

proc parseArtifactSpec(flag, spec: string): Result[(string, string), string] =
  let eq = spec.find('=')
  if eq <= 0 or eq == spec.high:
    return err("--" & flag & " must be ID=PATH: " & spec)
  let id = spec[0 ..< eq]
  let path = spec[eq + 1 .. ^1]
  if id.len > 128:
    return err("--" & flag & " artifact id exceeds 128 bytes: " & id)
  if not isValidUtf8(id) or '\0' in id:
    return err("--" & flag & " artifact id must be valid UTF-8 without NUL: " & id)
  if path.len == 0:
    return err("--" & flag & " missing path for " & id)
  ok((id, path))

func isUtf8Text(data: openArray[byte]): bool =
  ## Non-empty valid UTF-8 text without NUL or binary control bytes.
  if data.len == 0:
    return false
  var s = newString(data.len)
  for i, b in data:
    if b == 0'u8 or (b < 0x20'u8 and b notin {0x09'u8, 0x0a'u8, 0x0d'u8}):
      return false
    s[i] = char(b)
  isValidUtf8(s)

func bytesToString(data: openArray[byte]): string =
  result = newString(data.len)
  for i, b in data:
    result[i] = char(b)

proc loadPermissionsFile(
    path: string, seenPerms: var Table[string, bool], permItems: var seq[CborValue]
): Result[void, string] =
  ## [G987; PM §4] Validates a deterministic CBOR array of
  ## `logos.package_manifest.requested_permission` maps and appends them.
  let raw = ?readBytes(path)
  let v = decodeCbor(raw).valueOr:
    return err(path & ": not Logos deterministic CBOR: " & $error)
  if v.kind != ckArray:
    return err(path & ": expected a CBOR array of requested_permission maps")
  let v3 = profileV3()
  for i, item in v.items:
    if item.kind != ckMap:
      return err(path & ": entry " & $i & " is not a CBOR map")
    for (k, _) in item.entries:
      let kt = k.getText
      if kt.isNone or kt.get notin ["permission", "constraints", "reason"]:
        return err(path & ": entry " & $i & " has unknown or non-text key")
    let permVal = item.lookup("permission")
    if permVal.isNone or permVal.get.getText.isNone:
      return err(path & ": entry " & $i & " missing text 'permission'")
    let permName = permVal.get.getText.get
    if permName.len == 0 or permName.len > MaxPermissionName or not isValidUtf8(
      permName
    ):
      return err(path & ": entry " & $i & " has invalid 'permission' name")
    if permName in seenPerms:
      return err(path & ": duplicate permission '" & permName & "'")
    let consVal = item.lookup("constraints")
    if consVal.isNone or consVal.get.getBytes.isNone:
      return
        err(path & ": entry " & $i & " (" & permName & ") missing bstr 'constraints'")
    let cBytes = consVal.get.getBytes.get
    if cBytes.len == 0 or cBytes.len > MaxConstraintsBytes:
      return
        err(path & ": entry " & $i & " (" & permName & ") constraints out of bounds")
    decodeCbor(cBytes).isOkOr:
      return err(
        path & ": entry " & $i & " (" & permName &
          ") constraints are not Logos deterministic CBOR: " & $error
      )
    if v3.defines(permName):
      v3.validate(permName, cBytes).isOkOr:
        return err(
          path & ": entry " & $i & " (" & permName &
            ") constraints do not conform to permission-profile.v3: " & $error
        )
    var pe =
      @[(cbor("permission"), cbor(permName)), (cbor("constraints"), cbor(cBytes))]
    let reasonVal = item.lookup("reason")
    if reasonVal.isSome:
      if reasonVal.get.getText.isNone:
        return err(path & ": entry " & $i & " (" & permName & ") 'reason' must be text")
      let rText = reasonVal.get.getText.get
      if rText.len == 0 or rText.len > 512 or not isValidUtf8(rText):
        return
          err(path & ": entry " & $i & " (" & permName & ") 'reason' out of bounds")
      pe.add((cbor("reason"), cbor(rText)))
    seenPerms[permName] = true
    permItems.add(cborMap(pe))
  ok()

proc readLgxManifest(path: string): Result[(Manifest, seq[byte]), string] =
  let data = ?readBytes(path)
  let archive = readLgx(data).valueOr:
    return err(path & ": " & $error)
  for e in archive.entries:
    if e.kind == lekFile and e.path == ManifestCborPath:
      let m = decodeManifest(e.data).valueOr:
        return err(path & ": " & $error)
      return ok((m, data))
  err(path & ": archive has no " & ManifestCborPath)

proc catalogEntriesJson(entries: openArray[CatalogEntry]): JsonNode =
  var arr = newJArray()
  for e in entries:
    var obj = %*{"package": e.identity.package, "version": e.identity.version}
    case e.source.kind
    of skLgx:
      obj["storage"] = %e.source.storage
      obj["object"] = %e.source.objectLocator.toHex
    of skNix:
      obj["flake_ref"] = %e.source.flakeRef
    arr.add(obj)
  arr

proc packCmd*(
    package, version, module, binary, contract: string,
    supports, implements, extends: seq[string],
    configDecl, configDefault: string,
    permissions: seq[string],
    reason, platformText: string,
    kidText, keyPath, output, stageOnly: string,
    asJson = false,
    resources: seq[string] = @[],
    dataArtifacts: seq[string] = @[],
    schemas: seq[string] = @[],
    permissionsFile = "",
): int =
  if package.len == 0:
    return fail("pack needs --package\n" & usage)
  if version.len == 0:
    return fail("pack needs --version\n" & usage)
  if module.len == 0:
    return fail("pack needs --module\n" & usage)
  if binary.len == 0:
    return fail("pack needs --binary\n" & usage)
  if contract.len == 0 and implements.len == 0:
    return fail("pack needs --contract (or --implements)\n" & usage)
  if configDefault.len > 0 and configDecl.len == 0:
    return fail("--config-default requires --config-decl")

  let staging = stageOnly.len > 0
  if staging:
    if kidText.len > 0 or keyPath.len > 0 or output.len > 0:
      return fail("--stage-only cannot be combined with --kid, --key, or --out")
  else:
    if kidText.len == 0 or keyPath.len == 0 or output.len == 0:
      return fail("pack needs either (--kid, --key, --out) or --stage-only\n" & usage)

  let plat =
    if platformText.len > 0:
      parsePlatform(platformText).valueOr:
        return fail(error)
    else:
      defaultPackPlatform()
  let vid = variantIdOf(plat)
  if not isVariantId(vid):
    return fail("invalid variant id derived from platform: " & vid)

  let libName = binary.extractFilename
  if libName.len == 0:
    return fail("--binary has no file name: " & binary)
  let libRel = "lib/" & libName
  checkArtifactPath(libRel).isOkOr:
    return fail(error)
  let binBytes = readBytes(binary).valueOr:
    return fail(error)

  var
    primaryDoc = Opt.none(string)
    ifaceDocs: seq[string] = @[]
    supportDocs: seq[string] = @[]
    extendsDocs: seq[string] = @[]
  if contract.len > 0:
    loadContractInput(
      contract, true, "primary", primaryDoc, ifaceDocs, supportDocs, extendsDocs
    ).isOkOr:
      return fail(error)
  for p in supports:
    loadContractInput(
      p, false, "support", primaryDoc, ifaceDocs, supportDocs, extendsDocs
    ).isOkOr:
      return fail(error)
  for p in implements:
    loadContractInput(
      p, false, "implements", primaryDoc, ifaceDocs, supportDocs, extendsDocs
    ).isOkOr:
      return fail(error)
  for p in extends:
    loadContractInput(
      p, false, "extends", primaryDoc, ifaceDocs, supportDocs, extendsDocs
    ).isOkOr:
      return fail(error)

  let acceptOpts = AcceptOptions(system: module.startsWith("logos_"), byOwnName: true)
  let binding = acceptBinding(
    module, primaryDoc, ifaceDocs, supportDocs, acceptOpts, extendsDocs
  ).valueOr:
    return fail("contract validation failed: " & error)

  var files: seq[(string, seq[byte])] = @[(libRel, binBytes)]
  var artifacts: seq[CborValue] =
    @[artifactMap(module, "module-binary", libRel, binBytes)]
  var seenIds = initHashSet[string]()
  var seenPaths = initHashSet[string]()
  seenIds.incl(module)
  seenPaths.incl(libRel)
  var cfgField = Opt.none(CborValue)

  if configDecl.len > 0:
    let declBytes = readBytes(configDecl).valueOr:
      return fail(error)
    let decl = LogosNSModuleConfigurationConfigurationDeclaration.decode(declBytes).valueOr:
      return fail(configDecl & ": decode failed: " & error)
    let cfgRoot = digestOf(decl.schema.schema_commitment.schema_root).valueOr:
      return fail(configDecl & ": invalid schema_root: " & error)
    const
      schemaRel = "config/schema.cddl"
      defaultRel = "config/default.cbor"
    if seenIds.containsOrIncl("config-schema"):
      return fail("duplicate artifact id: config-schema")
    if seenPaths.containsOrIncl(schemaRel):
      return fail("duplicate artifact path in variant: " & schemaRel)
    let schemaBytes = bytesOf(decl.schema.document)
    files.add((schemaRel, schemaBytes))
    artifacts.add(artifactMap("config-schema", "schema", schemaRel, schemaBytes))
    var cfgEntries = @[
      (cbor("schema_artifact"), cbor("config-schema")),
      (cbor("root"), cbor(decl.schema.root)),
      (cbor("schema_commitment"), schemaCommitment(cfgRoot)),
    ]
    if configDefault.len > 0:
      if seenIds.containsOrIncl("config-default"):
        return fail("duplicate artifact id: config-default")
      if seenPaths.containsOrIncl(defaultRel):
        return fail("duplicate artifact path in variant: " & defaultRel)
      let defBytes = readBytes(configDefault).valueOr:
        return fail(error)
      files.add((defaultRel, defBytes))
      artifacts.add(artifactMap("config-default", "data", defaultRel, defBytes))
      cfgEntries.add((cbor("default_artifact"), cbor("config-default")))
    elif decl.default_value.isSome:
      if seenIds.containsOrIncl("config-default"):
        return fail("duplicate artifact id: config-default")
      if seenPaths.containsOrIncl(defaultRel):
        return fail("duplicate artifact path in variant: " & defaultRel)
      let defBytes = decl.default_value.get
      files.add((defaultRel, defBytes))
      artifacts.add(artifactMap("config-default", "data", defaultRel, defBytes))
      cfgEntries.add((cbor("default_artifact"), cbor("config-default")))
    if decl.schema.live_reconfiguration.get(false):
      cfgEntries.add((cbor("live_reconfiguration"), cbor(true)))
    cfgField = Opt.some(cborMap(cfgEntries))

  # Extra artifacts: --resource, --data, --schema (G987).
  for spec in resources:
    let (id, srcPath) = parseArtifactSpec("resource", spec).valueOr:
      return fail(error)
    if seenIds.containsOrIncl(id):
      return fail("duplicate artifact id: " & id)
    let fileName = srcPath.extractFilename
    if fileName.len == 0:
      return fail("--resource " & id & " has no file name: " & srcPath)
    let rel = "resources/" & fileName
    checkArtifactPath(rel).isOkOr:
      return fail(error)
    checkArchivePath(VariantsDir & "/" & vid & "/" & rel).isOkOr:
      return fail(error)
    if seenPaths.containsOrIncl(rel):
      return fail("duplicate artifact path in variant: " & rel)
    let data = readBytes(srcPath).valueOr:
      return fail(error)
    files.add((rel, data))
    artifacts.add(artifactMap(id, "resource", rel, data))

  for spec in dataArtifacts:
    let (id, srcPath) = parseArtifactSpec("data", spec).valueOr:
      return fail(error)
    if seenIds.containsOrIncl(id):
      return fail("duplicate artifact id: " & id)
    let fileName = srcPath.extractFilename
    if fileName.len == 0:
      return fail("--data " & id & " has no file name: " & srcPath)
    let rel = "data/" & fileName
    checkArtifactPath(rel).isOkOr:
      return fail(error)
    checkArchivePath(VariantsDir & "/" & vid & "/" & rel).isOkOr:
      return fail(error)
    if seenPaths.containsOrIncl(rel):
      return fail("duplicate artifact path in variant: " & rel)
    let data = readBytes(srcPath).valueOr:
      return fail(error)
    files.add((rel, data))
    artifacts.add(artifactMap(id, "data", rel, data))

  var
    suppSchemas: seq[(string, string)] = @[]
    ifaceSchemas: seq[(string, string)] = @[]
    modSchemas: seq[(string, string)] = @[]
  for spec in schemas:
    let (id, srcPath) = parseArtifactSpec("schema", spec).valueOr:
      return fail(error)
    if seenIds.containsOrIncl(id):
      return fail("duplicate artifact id: " & id)
    if srcPath.endsWith(DescriptionExt):
      return fail(
        "--schema " & id & ": binary " & DescriptionExt &
          " files are not schemas; use --data " & id & "=" & srcPath & " instead"
      )
    let fileName = srcPath.extractFilename
    if fileName.len == 0:
      return fail("--schema " & id & " has no file name: " & srcPath)
    let rel = "contracts/" & fileName
    checkArtifactPath(rel).isOkOr:
      return fail(error)
    checkArchivePath(VariantsDir & "/" & vid & "/" & rel).isOkOr:
      return fail(error)
    if seenPaths.containsOrIncl(rel):
      return fail("duplicate artifact path in variant: " & rel)
    let data = readBytes(srcPath).valueOr:
      return fail(error)
    if not isUtf8Text(data):
      return fail(
        "--schema " & id & ": must be a UTF-8 CDDL document, not binary bytes " &
          "(use --data " & id & "=" & srcPath & " for binary artifacts such as .lcnbd)"
      )
    let srcText = bytesToString(data)
    case declaredRole(srcText)
    of srSupporting:
      suppSchemas.add((id, srcText))
    of srInterface:
      ifaceSchemas.add((id, srcText))
    of srModule:
      modSchemas.add((id, srcText))
    of srCommon:
      return fail(
        "--schema " & id & ": reserved common schema cannot be packaged as a contract"
      )
    files.add((rel, data))
    artifacts.add(artifactMap(id, "schema", rel, data))

  var contractDocs: seq[CborValue] = @[]
  if suppSchemas.len > 0 or ifaceSchemas.len > 0 or modSchemas.len > 0:
    let schemaOpts = AcceptOptions(byOwnName: true)
    var
      suppIds: seq[string] = @[]
      suppSrcs: seq[string] = @[]
      ifaceIds: seq[string] = @[]
      ifaceSrcs: seq[string] = @[]
      seenCommitments = initHashSet[seq[byte]]()
    for (id, srcText) in suppSchemas:
      let doc = acceptDocument(srcText, pinnedContext(), schemaOpts).valueOr:
        return fail("--schema " & id & ": invalid CDDL supporting schema: " & error)
      if doc.model.role != srSupporting:
        return fail("--schema " & id & ": expected supporting schema")
      suppIds.add(id)
      suppSrcs.add(srcText)
    for (id, srcText) in ifaceSchemas:
      ifaceIds.add(id)
      ifaceSrcs.add(srcText)
      var
        usedInputs: seq[string] = @[]
        setRes = acceptContractSet(srcText, [], [], schemaOpts)
      if setRes.isErr and suppSrcs.len > 0:
        setRes = acceptContractSet(srcText, [], suppSrcs, schemaOpts)
        usedInputs = suppIds
      let cset = setRes.valueOr:
        return fail("--schema " & id & ": invalid CDDL interface contract: " & error)
      let comm = schemaCommitment(cset.primary.root)
      if seenCommitments.containsOrIncl(encodeCbor(comm)):
        return fail("--schema " & id & ": duplicate contract_documents commitment")
      var cdEntries = @[(cbor("commitment"), comm), (cbor("schema_artifact"), cbor(id))]
      if usedInputs.len > 0:
        var inpVals: seq[CborValue] = @[]
        for x in usedInputs:
          inpVals.add(cbor(x))
        cdEntries.add(
          (cbor("input_artifacts"), CborValue(kind: ckArray, items: inpVals))
        )
      contractDocs.add(cborMap(cdEntries))
    for (id, srcText) in modSchemas:
      var
        usedInputs: seq[string] = @[]
        setRes = acceptContractSet(srcText, [], [], schemaOpts)
      if setRes.isErr and suppSrcs.len > 0:
        let alt = acceptContractSet(srcText, [], suppSrcs, schemaOpts)
        if alt.isOk:
          setRes = alt
          usedInputs = suppIds
      if setRes.isErr and ifaceSrcs.len > 0:
        let alt = acceptContractSet(srcText, ifaceSrcs, [], schemaOpts)
        if alt.isOk:
          setRes = alt
          usedInputs = ifaceIds
      if setRes.isErr and ifaceSrcs.len > 0 and suppSrcs.len > 0:
        let alt = acceptContractSet(srcText, ifaceSrcs, suppSrcs, schemaOpts)
        if alt.isOk:
          setRes = alt
          usedInputs = ifaceIds & suppIds
      let cset = setRes.valueOr:
        return fail("--schema " & id & ": invalid CDDL module contract: " & error)
      let comm = schemaCommitment(cset.primary.root)
      if seenCommitments.containsOrIncl(encodeCbor(comm)):
        return fail("--schema " & id & ": duplicate contract_documents commitment")
      var cdEntries = @[(cbor("commitment"), comm), (cbor("schema_artifact"), cbor(id))]
      if usedInputs.len > 0:
        var inpVals: seq[CborValue] = @[]
        for x in usedInputs:
          inpVals.add(cbor(x))
        cdEntries.add(
          (cbor("input_artifacts"), CborValue(kind: ckArray, items: inpVals))
        )
      contractDocs.add(cborMap(cdEntries))

  var permItems: seq[CborValue] = @[]
  var seenPerms = initTable[string, bool]()
  for p in permissions:
    if p == "host-ambient" or p == HostAmbient:
      if HostAmbient in seenPerms:
        return fail("duplicate --permission: " & p)
      seenPerms[HostAmbient] = true
      var pe = @[
        (cbor("permission"), cbor(HostAmbient)),
        (cbor("constraints"), cbor(HostAmbientConstraints)),
      ]
      if reason.len > 0:
        pe.add((cbor("reason"), cbor(reason)))
      permItems.add(cborMap(pe))
    else:
      return fail("unknown permission '" & p & "' (supported: host-ambient)")
  if permissionsFile.len > 0:
    loadPermissionsFile(permissionsFile, seenPerms, permItems).isOkOr:
      return fail(error)

  var modEntries = @[(cbor("module"), cbor(module)), (cbor("artifact"), cbor(module))]
  if binding.primary.isSome:
    modEntries.add(
      (cbor("primary_contract"), schemaCommitment(binding.primary.get.root))
    )
  if binding.interfaces.len > 0:
    var items: seq[CborValue] = @[]
    for c in binding.interfaces:
      items.add(schemaCommitment(c.root))
    modEntries.add((cbor("implements"), CborValue(kind: ckArray, items: items)))
  if binding.extends.len > 0:
    var items: seq[CborValue] = @[]
    for c in binding.extends:
      items.add(schemaCommitment(c.root))
    modEntries.add((cbor("extends"), CborValue(kind: ckArray, items: items)))
  if permItems.len > 0:
    modEntries.add(
      (cbor("requested_permissions"), CborValue(kind: ckArray, items: permItems))
    )
  if cfgField.isSome:
    modEntries.add((cbor("configuration"), cfgField.get))

  var platEntries =
    @[(cbor("os"), cbor(plat.os)), (cbor("architecture"), cbor(plat.architecture))]
  if plat.abi.isSome:
    platEntries.add((cbor("abi"), cbor(plat.abi.get)))

  let variantEntry = cborMap(
    (cbor("id"), cbor(vid)),
    (cbor("platform"), cborMap(platEntries)),
    (cbor("artifacts"), CborValue(kind: ckArray, items: artifacts)),
  )
  var manifestEntries = @[
    (cbor("package"), cbor(package)),
    (cbor("version"), cbor(version)),
    (cbor("modules"), cborArray(cborMap(modEntries))),
    (cbor("variants"), cborArray(variantEntry)),
  ]
  if contractDocs.len > 0:
    manifestEntries.add(
      (cbor("contract_documents"), CborValue(kind: ckArray, items: contractDocs))
    )
  let manifestVal = cborMap(manifestEntries)
  canonicalize(manifestVal)
  let m = decodeManifest(encodeCbor(manifestVal)).valueOr:
    return fail($error)
  let c = m.commitment.valueOr:
    return fail($error)

  files.sort(
    proc(a, b: (string, seq[byte])): int =
      cmp(a[0], b[0])
  )

  if staging:
    let manifestOut = stageOnly / ManifestCborPath
    writeRegularBytes(manifestOut, m.encoded).isOkOr:
      return fail(error)
    for (rel, data) in files:
      writeRegularBytes(stageOnly / VariantsDir / vid / rel, data).isOkOr:
        return fail(error)
    if asJson:
      echo $(
        %*{
          "package": m.package,
          "version": m.version,
          "variant": vid,
          "manifest": manifestOut,
          "variants": stageOnly / VariantsDir,
          "value_root": c.valueRoot.toHex,
        }
      )
    else:
      echo manifestOut
      echo "package: ", m.package, " ", m.version
      echo "variant: ", vid
      echo "value root: ", c.valueRoot.toHex
    return 0

  let kid = parseKid(kidText).valueOr:
    return fail(error)
  var key = loadKey(keyPath).valueOr:
    return fail(error)
  let coseRes = signManifest(m, kid, key)
  key.clear()
  let coseBytes = coseRes.valueOr:
    return fail($error)
  let archive = writeLgx(m.encoded, coseBytes, @[(vid, files)]).valueOr:
    return fail(error)
  readLgx(archive).isOkOr:
    return fail("the written archive does not read back: " & $error)
  writeBytes(output, archive).isOkOr:
    return fail(error)
  let archiveDigest = blake3(archive)
  if asJson:
    echo $(
      %*{
        "package": m.package,
        "version": m.version,
        "variant": vid,
        "value_root": c.valueRoot.toHex,
        "digest": archiveDigest.toHex,
        "out": output,
      }
    )
  else:
    echo output
    echo "package: ", m.package, " ", m.version
    echo "variant: ", vid
    echo "value root: ", c.valueRoot.toHex
    echo "digest: ", archiveDigest.toHex
  0

proc mergeStagesCmd*(stages: seq[string], outDir: string, asJson = false): int =
  if stages.len == 0 or outDir.len == 0:
    return fail("merge-stages needs at least one --stage and --out\n" & usage)

  var
    baseVal: CborValue = nil
    baseManifest = Manifest()
    seenVariants = initTable[string, bool]()
    mergedVariants: seq[CborValue] = @[]
    allFiles: seq[(string, seq[(string, seq[byte])])] = @[]

  for i, stageDir in stages:
    let manifestPath = stageDir / ManifestCborPath
    let raw = readBytes(manifestPath).valueOr:
      return fail(error)
    let m = decodeManifest(raw).valueOr:
      return fail(manifestPath & ": " & $error)
    if i == 0:
      baseVal = m.value
      baseManifest = m
    else:
      if m.package != baseManifest.package or m.version != baseManifest.version:
        return fail(
          stageDir & ": package identity " & m.package & "@" & m.version &
            " does not match " & baseManifest.package & "@" & baseManifest.version
        )
      for field in ["modules", "dependencies", "contract_documents"]:
        let a = baseVal.lookup(field)
        let b = m.value.lookup(field)
        if a.isSome != b.isSome or (a.isSome and encodeCbor(a.get) != encodeCbor(b.get)):
          return fail(stageDir & ": " & field & " differs from " & stages[0])
    let variantsArr = m.value.lookup("variants").get
    for vi, v in m.variants:
      if v.id in seenVariants:
        return fail("duplicate variant id across stages: " & v.id)
      seenVariants[v.id] = true
      let files = variantFiles(stageDir / VariantsDir / v.id).valueOr:
        return fail(error)
      var byPath = initTable[string, seq[byte]]()
      for (rel, data) in files:
        byPath[rel] = data
      for a in v.artifacts:
        if a.path notin byPath:
          return fail(stageDir & ": variant " & v.id & " missing " & a.path)
        if blake3(byPath[a.path]) != a.hash:
          return fail(stageDir & ": variant " & v.id & " hash mismatch for " & a.path)
      mergedVariants.add(variantsArr.items[vi])
      allFiles.add((v.id, files))

  var mergedEntries: seq[(CborValue, CborValue)] = @[]
  for (k, v) in baseVal.entries:
    if k.getText == Opt.some("variants"):
      mergedEntries.add((k, CborValue(kind: ckArray, items: mergedVariants)))
    else:
      mergedEntries.add((k, v))
  let mergedVal = cborMap(mergedEntries)
  canonicalize(mergedVal)
  let m = decodeManifest(encodeCbor(mergedVal)).valueOr:
    return fail($error)
  let c = m.commitment.valueOr:
    return fail($error)

  let manifestOut = outDir / ManifestCborPath
  writeRegularBytes(manifestOut, m.encoded).isOkOr:
    return fail(error)
  for (vid, files) in allFiles:
    for (rel, data) in files:
      writeRegularBytes(outDir / VariantsDir / vid / rel, data).isOkOr:
        return fail(error)

  if asJson:
    var vids = newJArray()
    for v in m.variants:
      vids.add(%v.id)
    echo $(
      %*{
        "package": m.package,
        "version": m.version,
        "variants": vids,
        "manifest": manifestOut,
        "value_root": c.valueRoot.toHex,
      }
    )
  else:
    echo manifestOut
    echo "package: ", m.package, " ", m.version
    echo "variants: ", m.variants.len
    echo "value root: ", c.valueRoot.toHex
  0

proc repoSyncCmd*(
    repoDir, storageText, sequenceText, objectsDirArg, outArg: string, asJson = false
): int =
  if repoDir.len == 0 or sequenceText.len == 0:
    return fail("repo-sync needs --dir and --sequence\n" & usage)
  if not dirExists(repoDir):
    return fail("no repository directory " & repoDir)
  let sequence =
    try:
      parseBiggestUInt(sequenceText)
    except ValueError:
      return fail("--sequence is not an unsigned integer: " & sequenceText)
  let storage = if storageText.len > 0: storageText else: "local"
  let objectsDir =
    if objectsDirArg.len > 0:
      objectsDirArg
    else:
      repoDir / "objects"
  let outPath =
    if outArg.len > 0:
      outArg
    else:
      repoDir / "catalog.cbor"

  var lgxNames: seq[string] = @[]
  try:
    for kind, name in walkDir(repoDir, relative = true):
      if kind in {pcFile, pcLinkToFile} and name.endsWith(".lgx"):
        lgxNames.add(name)
  except CatchableError as e:
    return fail("cannot list " & repoDir & ": " & e.msg)
  lgxNames.sort(cmp)

  var entries: seq[CatalogEntry] = @[]
  for name in lgxNames:
    let (m, data) = readLgxManifest(repoDir / name).valueOr:
      return fail(error)
    let digest = blake3(data)
    let digestHex = digest.toHex
    writeRegularBytes(objectsDir / digestHex, data).isOkOr:
      return fail(error)
    entries.add(
      CatalogEntry(
        identity: m.identity,
        source: PackageSource(kind: skLgx, storage: storage, objectLocator: @digest),
      )
    )

  let bytes = encodeCatalog(uint64(sequence), entries).valueOr:
    return fail(error)
  let c = decodeCatalog(bytes).valueOr:
    return fail("the document would be refused: " & error)
  let digestHex = c.digest.toHex
  writeBytes(outPath, bytes).isOkOr:
    return fail(error)
  writeRegularBytes(objectsDir / digestHex, bytes).isOkOr:
    return fail(error)

  if asJson:
    echo $(
      %*{
        "sequence": c.sequence,
        "catalog": outPath,
        "object": digestHex,
        "digest": digestHex,
        "entries": catalogEntriesJson(c.entries),
      }
    )
  else:
    echo "catalog: ", outPath
    echo "object: ", digestHex
    echo "digest: ", digestHex
    echo "entries: ", c.entries.len
  0

proc catalogFromCmd*(
    storageText, sequenceText: string,
    entrySpecs: seq[string],
    outArg: string,
    asJson = false,
): int =
  if storageText.len == 0 or sequenceText.len == 0 or entrySpecs.len == 0:
    return fail("catalog-from needs --storage, --sequence, and --entry\n" & usage)
  let sequence =
    try:
      parseBiggestUInt(sequenceText)
    except ValueError:
      return fail("--sequence is not an unsigned integer: " & sequenceText)
  let outPath = if outArg.len > 0: outArg else: "catalog.cbor"

  var entries: seq[CatalogEntry] = @[]
  for spec in entrySpecs:
    let eq = spec.rfind('=')
    if eq <= 0 or eq == spec.high:
      return fail("--entry must be FILE.lgx=LOCATOR_HEX: " & spec)
    let lgxPath = spec[0 ..< eq]
    let locHex = spec[eq + 1 .. ^1].strip
    let locator = hex.fromHex(locHex).valueOr:
      return fail("--entry " & spec & ": invalid locator hex: " & error)
    let (m, _) = readLgxManifest(lgxPath).valueOr:
      return fail(error)
    entries.add(
      CatalogEntry(
        identity: m.identity,
        source: PackageSource(kind: skLgx, storage: storageText, objectLocator: locator),
      )
    )

  let bytes = encodeCatalog(uint64(sequence), entries).valueOr:
    return fail(error)
  let c = decodeCatalog(bytes).valueOr:
    return fail("the document would be refused: " & error)
  let digestHex = c.digest.toHex
  writeBytes(outPath, bytes).isOkOr:
    return fail(error)

  if asJson:
    echo $(
      %*{
        "sequence": c.sequence,
        "catalog": outPath,
        "digest": digestHex,
        "entries": catalogEntriesJson(c.entries),
      }
    )
  else:
    echo outPath
    echo "sequence: ", c.sequence
    echo "entries: ", c.entries.len
    echo "digest: ", digestHex
  0

proc main(): int =
  var
    args: seq[string] = @[]
    opts: seq[(string, string)] = @[]
    pendingOpt = ""
  const spaceValOpts = ["resource", "data", "schema", "permissions"]
  for kind, key, val in getopt():
    case kind
    of cmdArgument:
      if pendingOpt.len > 0:
        opts.add((pendingOpt, key))
        pendingOpt = ""
      else:
        args.add(key)
    of cmdLongOption, cmdShortOption:
      if pendingOpt.len > 0:
        return fail("option --" & pendingOpt & " requires a value")
      if key in ["help", "h"]:
        echo usage
        return 0
      if val.len == 0 and key in spaceValOpts:
        pendingOpt = key
      else:
        opts.add((key, val))
    of cmdEnd:
      discard
  if pendingOpt.len > 0:
    return fail("option --" & pendingOpt & " requires a value")
  proc opt(name: string): string =
    for (k, v) in opts:
      if k == name:
        return v
    ""

  proc optAll(name: string): seq[string] =
    result = @[]
    for (k, v) in opts:
      if k == name:
        result.add(v)

  proc hasOpt(name: string): bool =
    for (k, _) in opts:
      if k == name:
        return true
    false

  const known = [
    "out", "variants", "kid", "key", "emit-tbs", "attach-sig", "manifest", "cose",
    "trust", "platform", "sequence", "package", "version", "module", "binary",
    "contract", "support", "implements", "extends", "config-decl", "config-default",
    "permission", "permissions", "reason", "resource", "data", "schema", "stage-only",
    "stage", "dir", "storage", "objects-dir", "entry", "json",
  ]
  for (k, _) in opts:
    if k notin known:
      return fail("unknown option --" & k & "\n" & usage)
  if args.len == 0:
    return fail(usage.strip)
  case args[0]
  of "keygen":
    keygen(opt("out"))
  of "manifest":
    if args.len < 2 or args[1] != "build":
      return fail(usage.strip)
    let output =
      if opt("out").len > 0:
        opt("out")
      else:
        ManifestCborPath
    manifestBuild(
      if args.len > 2:
        args[2]
      else:
        "",
      opt("variants"),
      output,
    )
  of "sign":
    signCmd(
      if args.len > 1:
        args[1]
      else:
        "",
      opt("kid"),
      opt("key"),
      opt("emit-tbs"),
      opt("attach-sig"),
      opt("out"),
    )
  of "lgx":
    if args.len < 2 or args[1] != "pack":
      return fail(usage.strip)
    lgxPack(opt("manifest"), opt("cose"), opt("variants"), opt("out"))
  of "verify":
    verifyCmd(
      if args.len > 1:
        args[1]
      else:
        "",
      opt("trust"),
      opt("platform"),
    )
  of "catalog":
    catalogCmd(
      if args.len > 1:
        args[1]
      else:
        "",
      opt("sequence"),
      if opt("out").len > 0:
        opt("out")
      else:
        "catalog.cbor",
    )
  of "pack":
    packCmd(
      opt("package"),
      opt("version"),
      opt("module"),
      opt("binary"),
      opt("contract"),
      optAll("support"),
      optAll("implements"),
      optAll("extends"),
      opt("config-decl"),
      opt("config-default"),
      optAll("permission"),
      opt("reason"),
      opt("platform"),
      opt("kid"),
      opt("key"),
      opt("out"),
      opt("stage-only"),
      hasOpt("json"),
      optAll("resource"),
      optAll("data"),
      optAll("schema"),
      opt("permissions"),
    )
  of "merge-stages":
    mergeStagesCmd(optAll("stage"), opt("out"), hasOpt("json"))
  of "repo-sync":
    repoSyncCmd(
      opt("dir"),
      opt("storage"),
      opt("sequence"),
      opt("objects-dir"),
      opt("out"),
      hasOpt("json"),
    )
  of "catalog-from":
    catalogFromCmd(
      opt("storage"), opt("sequence"), optAll("entry"), opt("out"), hasOpt("json")
    )
  else:
    fail(usage.strip)

when isMainModule:
  guardCoreDumps("lcn-pkg") # [G795] before any key
  quit(main())
