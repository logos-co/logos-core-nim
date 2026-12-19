## Protected host-group definitions and the shared versioned registry used by
## both Runtime and Module Loader ([AMEND LOADER §6.1, RUNTIME §5.3]; DECISIONS D32).
##
## To keep cross-thread access 100% Nim ORC / TSan / ASan / MSan clean, the
## shared registry stores only canonical deterministic-CBOR bytes in manual
## shared memory (`allocShared0`) under a leaf `Lock`. Neither thread ever holds
## or aliases another thread's GC-managed `string` or `seq`.

{.push raises: [].}

import std/[locks, sets, tables]
import results
import logos_sdk_common/cbor
import logos_sdk_common/iface/names
import ../permissions

export results, PermissionSetting

const
  MaxHostGroupNameBytes* = 128 ## [AMEND LOADER §6] `tstr .size (1..128)`
  SignerKeyBytes* = 48 ## SLH-DSA-SHA2-192s public key
  ArtifactHashBytes* = 32 ## BLAKE3-256 digest

type
  HostGroupMember* = object
    module*: string
    signer*: Opt[seq[byte]]
      ## 48-byte SLH-DSA-SHA2-192s public key; matches package-backed modules only.
    bootstrapDigest*: Opt[seq[byte]]
      ## 32-byte BLAKE3-256 artifact hash; matches non-package modules only.

  HostGroupDef* = object
    name*: string
    placement*: string ## Always `"process"` ([AMEND LOADER §6.1]).
    program*: Opt[string] ## Entry in `runtime.host_programs`; none = `module_host`.
    controls*: seq[PermissionSetting]
      ## Fixed creation-time controls snapshot (ascending by permission name).
    members*: seq[HostGroupMember]
    allowSoloFallback*: bool
    revision*: uint64 ## Monotonic registry revision stamped by `SharedGroupRegistry`.

  GroupRegistrySnapshot* = object
    revision*: uint64
    groups*: seq[HostGroupDef]

  SharedGroupRegistryObj* = object
    lock: Lock
    revision: uint64
    buf: ptr byte
    bufLen: int

  SharedGroupRegistry* = ptr SharedGroupRegistryObj

func memberIdentityKey*(m: HostGroupMember): string =
  ## Unambiguous key for duplicate / cross-group collision checks.
  result = m.module
  if m.signer.isSome:
    result.add("\0S:")
    for b in m.signer.get:
      result.add(char(b))
  elif m.bootstrapDigest.isSome:
    result.add("\0B:")
    for b in m.bootstrapDigest.get:
      result.add(char(b))

func admitsMember*(
    def: HostGroupDef,
    module: string,
    packageBacked: bool,
    signerKey: openArray[byte],
    artifactHash: openArray[byte],
): bool =
  ## [AMEND RUNTIME §5.3] Exact admission check:
  ## - Package-backed instances match ONLY `signer` against freshly verified
  ##   `activeSigner.public_key` (never `bootstrap_digest`).
  ## - Non-package instances match ONLY `bootstrap_digest` against `artifact.hash`
  ##   (never `signer`).
  for m in def.members:
    if m.module != module:
      continue
    if packageBacked:
      if m.signer.isSome and signerKey.len == SignerKeyBytes and
          m.signer.get.len == SignerKeyBytes:
        var eq = true
        for i in 0 ..< SignerKeyBytes:
          if m.signer.get[i] != signerKey[i]:
            eq = false
            break
        if eq:
          return true
    else:
      if m.bootstrapDigest.isSome and artifactHash.len == ArtifactHashBytes and
          m.bootstrapDigest.get.len == ArtifactHashBytes:
        var eq = true
        for i in 0 ..< ArtifactHashBytes:
          if m.bootstrapDigest.get[i] != artifactHash[i]:
            eq = false
            break
        if eq:
          return true
  false

proc findAdmittingGroup*(
    snap: GroupRegistrySnapshot,
    module: string,
    packageBacked: bool,
    signerKey: openArray[byte],
    artifactHash: openArray[byte],
): Opt[HostGroupDef] =
  ## Returns the unique host group admitting `(module, signer/digest)`, or none.
  for g in snap.groups:
    if g.admitsMember(module, packageBacked, signerKey, artifactHash):
      return Opt.some(g)
  Opt.none(HostGroupDef)

proc findGroup*(snap: GroupRegistrySnapshot, name: string): Opt[HostGroupDef] =
  for g in snap.groups:
    if g.name == name:
      return Opt.some(g)
  Opt.none(HostGroupDef)

proc validateHostGroupDef*(
    def: HostGroupDef,
    profile: PermissionProfile,
    hasModuleHost: bool,
    programNames: HashSet[string],
    forbiddenModules: HashSet[string],
): Result[HostGroupDef, string] =
  ## [AMEND LOADER §6.1, RUNTIME §5.3] Validates one host-group definition and
  ## returns the normalized copy (with default `controls` filled when a
  ## permission profile is selected and `controls` was omitted).
  when not (defined(posix) or defined(windows)):
    return err("host_groups is only supported on POSIX and Windows platforms")
  if not hasModuleHost:
    return err("host_groups needs module_host")
  if def.name.len == 0 or def.name.len > MaxHostGroupNameBytes:
    return err("host_groups entry name must be 1..128 bytes")
  if def.placement != "process":
    return err(
      "host_groups " & def.name & ": only placement \"process\" is permitted (got \"" &
        def.placement & "\")"
    )
  if def.program.isSome:
    let prog = def.program.get
    if prog.len == 0 or prog notin programNames:
      return err(
        "host_groups " & def.name & ": program \"" & prog &
          "\" is not defined in runtime.host_programs"
      )
  if def.members.len == 0:
    return err("host_groups " & def.name & ": members must be non-empty")

  var normalized: HostGroupDef
  normalized.name = def.name
  normalized.placement = "process"
  if def.program.isSome:
    normalized.program = Opt.some(def.program.get)
  normalized.allowSoloFallback = def.allowSoloFallback
  normalized.revision = def.revision

  # Controls validation [AMEND LOADER §6.1, RUNTIME §5.3]
  if not profile.selected:
    if def.controls.len > 0:
      return err(
        "host_groups " & def.name & ": controls require a selected permission profile"
      )
  else:
    if def.controls.len == 0:
      normalized.controls = profile.minimumFor("process")
    else:
      var prev = ""
      for i, c in def.controls:
        if i > 0 and c.permission <= prev:
          return err(
            "host_groups " & def.name &
              ": controls must be strictly ascending by permission name"
          )
        prev = c.permission
        if not profile.defines(c.permission):
          return err(
            "host_groups " & def.name & ": unknown permission \"" & c.permission & "\""
          )
        if not profile.activeInFor(c.permission, "process"):
          return err(
            "host_groups " & def.name & ": permission \"" & c.permission &
              "\" is not active for process placement"
          )
        profile.validate(c.permission, c.constraints).isOkOr:
          return err(
            "host_groups " & def.name & ": permission \"" & c.permission &
              "\" constraints invalid: " & $error
          )
      let mins = profile.minimumFor("process")
      for m in mins:
        var found = false
        for c in def.controls:
          if c.permission == m.permission and
              profile.contained(m.permission, m.constraints, c.constraints):
            found = true
            break
        if not found:
          return err(
            "host_groups " & def.name &
              ": controls must cover the profile minimum for process placement (" &
              m.permission & ")"
          )
      normalized.controls = def.controls

  # Members validation [AMEND RUNTIME §5.3]
  var seenMembers = initHashSet[string]()
  for m in def.members:
    checkModuleName(m.module, system = false).isOkOr:
      return err(
        "host_groups " & def.name & ": member module \"" & m.module &
          "\" is invalid or reserved: " & error
      )
    if m.module in forbiddenModules:
      return err(
        "host_groups " & def.name & ": module \"" & m.module &
          "\" is a system service provider or orchestration module and cannot join a host group"
      )
    if m.signer.isSome == m.bootstrapDigest.isSome:
      return err(
        "host_groups " & def.name & ": member \"" & m.module &
          "\" must specify exactly one of signer or bootstrap_digest"
      )
    if m.signer.isSome and m.signer.get.len != SignerKeyBytes:
      return err(
        "host_groups " & def.name & ": member \"" & m.module &
          "\" signer must be 48 bytes"
      )
    if m.bootstrapDigest.isSome and m.bootstrapDigest.get.len != ArtifactHashBytes:
      return err(
        "host_groups " & def.name & ": member \"" & m.module &
          "\" bootstrap_digest must be 32 bytes"
      )
    let mk = memberIdentityKey(m)
    if mk in seenMembers:
      return err(
        "host_groups " & def.name & ": duplicate member entry for \"" & m.module & "\""
      )
    seenMembers.incl(mk)
    var nm: HostGroupMember
    nm.module = m.module
    if m.signer.isSome:
      nm.signer = Opt.some(m.signer.get)
    if m.bootstrapDigest.isSome:
      nm.bootstrapDigest = Opt.some(m.bootstrapDigest.get)
    normalized.members.add(nm)

  ok(normalized)

proc checkCrossGroupUniqueness*(groups: openArray[HostGroupDef]): Result[void, string] =
  var seenNames = initHashSet[string]()
  var seenOwners = initTable[string, string]()
  for g in groups:
    if g.name in seenNames:
      return err("host_groups names \"" & g.name & "\" twice")
    seenNames.incl(g.name)
    for m in g.members:
      let mk = memberIdentityKey(m)
      if mk in seenOwners:
        return err(
          "host_groups \"" & g.name & "\" and \"" & seenOwners.getOrDefault(mk) &
            "\" both admit module \"" & m.module & "\" with the same identity"
        )
      seenOwners[mk] = g.name
  ok()

# Snapshot CBOR serialization (internal, cross-thread safe) -------------------------

proc encodeSnapshot(snap: GroupRegistrySnapshot): seq[byte] =
  var gArr: seq[CborValue]
  for g in snap.groups:
    var cArr: seq[CborValue]
    for c in g.controls:
      cArr.add(cborArray([cbor(c.permission), cbor(c.constraints)]))
    var mArr: seq[CborValue]
    for m in g.members:
      var kind = 0'u64
      var idBytes: seq[byte]
      if m.signer.isSome:
        kind = 1'u64
        idBytes = m.signer.get
      elif m.bootstrapDigest.isSome:
        kind = 2'u64
        idBytes = m.bootstrapDigest.get
      mArr.add(cborArray([cbor(m.module), cbor(kind), cbor(idBytes)]))
    let hasProg = g.program.isSome
    let progVal = if hasProg: g.program.get else: ""
    gArr.add(
      cborArray(
        [
          cbor(g.name),
          cbor(g.placement),
          cbor(hasProg),
          cbor(progVal),
          cborArray(cArr),
          cborArray(mArr),
          cbor(g.allowSoloFallback),
          cbor(g.revision),
        ]
      )
    )
  encodeCbor(cborArray([cbor(snap.revision), cborArray(gArr)]))

proc decodeSnapshot(bytes: openArray[byte]): GroupRegistrySnapshot =
  if bytes.len == 0:
    return GroupRegistrySnapshot()
  let v = decodeCbor(bytes).valueOr:
    return GroupRegistrySnapshot()
  if v.kind != ckArray or v.items.len != 2:
    return GroupRegistrySnapshot()
  result.revision = v.items[0].uint
  for gv in v.items[1].items:
    var g: HostGroupDef
    g.name = gv.items[0].text
    g.placement = gv.items[1].text
    if gv.items[2].kind == ckSimple and gv.items[2].simple == SimpleTrue:
      g.program = Opt.some(gv.items[3].text)
    for cv in gv.items[4].items:
      g.controls.add(
        PermissionSetting(permission: cv.items[0].text, constraints: cv.items[1].bytes)
      )
    for mv in gv.items[5].items:
      var m: HostGroupMember
      m.module = mv.items[0].text
      let kind = mv.items[1].uint
      if kind == 1'u64:
        m.signer = Opt.some(mv.items[2].bytes)
      elif kind == 2'u64:
        m.bootstrapDigest = Opt.some(mv.items[2].bytes)
      g.members.add(m)
    g.allowSoloFallback =
      gv.items[6].kind == ckSimple and gv.items[6].simple == SimpleTrue
    g.revision = gv.items[7].uint
    result.groups.add(g)

proc storeBytesLocked(reg: SharedGroupRegistry, snap: GroupRegistrySnapshot) =
  let encoded = encodeSnapshot(snap)
  if reg.buf != nil:
    deallocShared(reg.buf)
    reg.buf = nil
    reg.bufLen = 0
  if encoded.len > 0:
    reg.buf = cast[ptr byte](allocShared0(encoded.len))
    copyMem(reg.buf, unsafeAddr encoded[0], encoded.len)
    reg.bufLen = encoded.len
  reg.revision = snap.revision

proc newSharedGroupRegistry*(initial: openArray[HostGroupDef]): SharedGroupRegistry =
  ## Allocates a shared group registry initialized with `initial` at revision 1
  ## (if non-empty) or 0 (if empty).
  result = createShared(SharedGroupRegistryObj)
  initLock(result.lock)
  var snap: GroupRegistrySnapshot
  snap.revision = if initial.len > 0: 1'u64 else: 0'u64
  for g in initial:
    var gg = g
    gg.revision = snap.revision
    snap.groups.add(gg)
  withLock(result.lock):
    storeBytesLocked(result, snap)

proc destroy*(reg: SharedGroupRegistry) =
  if reg == nil:
    return
  withLock(reg.lock):
    if reg.buf != nil:
      deallocShared(reg.buf)
      reg.buf = nil
      reg.bufLen = 0
  deinitLock(reg.lock)
  freeShared(reg)

proc snapshot*(reg: SharedGroupRegistry): GroupRegistrySnapshot =
  ## Copies out an immutable thread-local snapshot of the current group definitions.
  if reg == nil:
    return GroupRegistrySnapshot()
  var bytes: seq[byte]
  withLock(reg.lock):
    if reg.buf != nil and reg.bufLen > 0:
      bytes = newSeq[byte](reg.bufLen)
      copyMem(addr bytes[0], reg.buf, reg.bufLen)
  decodeSnapshot(bytes)

proc currentRevision*(reg: SharedGroupRegistry): uint64 =
  if reg == nil:
    return 0'u64
  withLock(reg.lock):
    result = reg.revision

proc replaceGroups*(reg: SharedGroupRegistry, groups: openArray[HostGroupDef]): uint64 =
  ## Atomically increments the registry revision and replaces all group
  ## definitions; stamps changed/new groups with the new revision while
  ## preserving unchanged groups' revisions (or stamping all with the new rev).
  if reg == nil:
    return 0'u64
  withLock(reg.lock):
    inc reg.revision
    let newRev = reg.revision
    var snap: GroupRegistrySnapshot
    snap.revision = newRev
    for g in groups:
      var gg = g
      if gg.revision == 0'u64:
        gg.revision = newRev
      snap.groups.add(gg)
    storeBytesLocked(reg, snap)
    result = newRev

proc upsertGroup*(reg: SharedGroupRegistry, def: HostGroupDef): Result[uint64, string] =
  ## Replaces or inserts `def` (checking cross-group uniqueness) and stamps `def`
  ## with the new revision.
  if reg == nil:
    return err("group registry is unavailable")
  var bytes: seq[byte]
  withLock(reg.lock):
    if reg.buf != nil and reg.bufLen > 0:
      bytes = newSeq[byte](reg.bufLen)
      copyMem(addr bytes[0], reg.buf, reg.bufLen)
    var snap = decodeSnapshot(bytes)
    inc reg.revision
    let newRev = reg.revision
    var nextGroups: seq[HostGroupDef]
    var updated = false
    for g in snap.groups:
      if g.name == def.name:
        var gg = def
        gg.revision = newRev
        nextGroups.add(gg)
        updated = true
      else:
        nextGroups.add(g)
    if not updated:
      var gg = def
      gg.revision = newRev
      nextGroups.add(gg)
    let uniq = checkCrossGroupUniqueness(nextGroups)
    if uniq.isErr:
      dec reg.revision
      return err(uniq.error)
    snap.revision = newRev
    snap.groups = nextGroups
    storeBytesLocked(reg, snap)
    return ok(newRev)

proc removeGroup*(reg: SharedGroupRegistry, name: string): Result[uint64, string] =
  if reg == nil:
    return err("group registry is unavailable")
  var bytes: seq[byte]
  withLock(reg.lock):
    if reg.buf != nil and reg.bufLen > 0:
      bytes = newSeq[byte](reg.bufLen)
      copyMem(addr bytes[0], reg.buf, reg.bufLen)
    var snap = decodeSnapshot(bytes)
    var nextGroups: seq[HostGroupDef]
    var found = false
    for g in snap.groups:
      if g.name == name:
        found = true
      else:
        nextGroups.add(g)
    if not found:
      return err("host group \"" & name & "\" does not exist")
    inc reg.revision
    snap.revision = reg.revision
    snap.groups = nextGroups
    storeBytesLocked(reg, snap)
    return ok(snap.revision)
