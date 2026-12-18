## Permission definitions and profiles (CA §3.5 l.383-421; RUNTIME §9.3
## l.2450-2532; DECISIONS D25, G110, G279, G280, G283, G286, I93;
## docs/PERMISSIONS.md).
##
## A definition is a value: its name, its constraint CDDL (a supporting schema)
## and root, its containment, the component that enforces it and what happens
## when that component cannot enforce it or the permission is revoked
## (CAP-0021, CAP-0083). A profile is the set of definitions a host selects in
## protected configuration, and the `minimum` every non-sandbox realization's
## settings must hold (G110, G279).
##
## Under `logos-core-nim.permission-profile.v2`:
## - `direct_static`, `direct_dynamic`, and `hosted_dynamic(process)` require
##   `logos-core-nim.host-ambient` (`epRuntimeAdmission`) and reject OS-enforced
##   sandbox permissions (`CAP-0084`).
## - `hosted_dynamic(sandbox)` has an empty minimum `[]` (default-deny OS
##   sandbox), rejects `logos-core-nim.host-ambient`, and enforces the six
##   `epOperatingSystem` definitions (`fs-read`, `fs-write`, `net-outbound`,
##   `net-listen`, `process-spawn`, `resources`).
##
## `logos-core-nim.permission-profile.v1` remains frozen and unchanged.
##
## A profile reaches a thread as a `ProfileSource`, a constructor; each thread
## builds its own value and its own constraint validators, released when the
## thread ends. Only a code pointer crosses threads.
##
## The empty profile (`NoProfile`) defines nothing: every permission is
## unknown, and nothing contains anything (the constant form, G229).

{.push raises: [], gcsafe.}

import std/[strutils, tables]
import results
import logos_sdk_common/base/perthread
import logos_sdk_common/cbor
import logos_sdk_common/codegen/nimrt
import logos_sdk_common/iface/accept

export results

type
  Facility* = enum
    ## [SPEC CA l.396-402] The classes of operating-system or platform access
    ## a profile may expose.
    fcNetwork
    fcFilesystem
    fcPersistentState
    fcProcess
    fcDevice
    fcResources
    fcPlacement
    fcUiIntegration ## [SPEC CA l.398; G1134] display & UI integration access

  EnforcementPoint* = enum
    ## [SPEC CA l.404, l.411-414] The component that enforces a definition.
    epRuntimeAdmission
      ## Runtime refuses a realization whose settings or decision lack the
      ## permission (G110): active for `direct_*` and `hosted_dynamic(process)`
    epModuleLoader ## named, inactive: no Loader-enforced permission (G280)
    epDeploymentControl ## named, inactive
    epOperatingSystem
      ## OS sandbox backend (Linux Landlock+seccomp, macOS Seatbelt, Windows
      ## AppContainer+Job Object): active for `hosted_dynamic(sandbox)`

  Unenforceable* = enum
    ## [SPEC CA l.360, l.415] When the enforcement point cannot enforce it.
    ueFailOperation ## the operation fails (CAP-0084)

  Revoked* = enum
    ## [SPEC CA l.945-946] When a required permission is revoked.
    rvStopExecution ## Runtime stops the execution form (CAP-0192)

  Containment* =
    proc(narrow, broad: openArray[byte]): bool {.nimcall, gcsafe, raises: [].}
    ## Whether `narrow` is equal to or narrower than `broad`; both are
    ## conforming constraints values of the definition (CAP-0021).

  ConstraintCheck* = proc(v: CborValue): bool {.nimcall, gcsafe, raises: [].}
    ## Optional semantic check on a schema-valid decoded constraints value
    ## (strict deterministic-CBOR set ordering, normalized paths, numeric bounds).

  PermissionSetting* = object
    ## `logos.runtime_control.permission_setting` (RUNTIME l.2265-2268).
    permission*: string
    constraints*: seq[byte]

  PermissionDefinition* = object
    name*: string ## 1..128 bytes
    schema*: string ## the constraints' CDDL: a supporting schema
    root*: string ## its root type
    contains*: Containment
    extraCheck*: ConstraintCheck
      ## optional semantic constraints beyond CDDL structure; nil: none
    enforcement*: EnforcementPoint
    unenforceable*: Unenforceable
    revoked*: Revoked
    facilities*: set[Facility]
    containment*: bool
      ## whether the definition claims containment of the access it allows
      ## (CA l.362)

  PermissionProfile* = object
    name*: string ## empty: no profile
    definitions*: seq[PermissionDefinition] ## ascending by name bytes
    minimum*: seq[PermissionSetting]
      ## [G110, G279] the permissions every non-sandbox realization's settings
      ## must hold (by name), and the value a Module Loader is constructed with
      ## (G253). `hosted_dynamic(sandbox)` has an empty minimum `[]`.

  ProfileSource* = proc(): PermissionProfile {.nimcall, gcsafe, raises: [].}
    ## A profile's constructor: what crosses threads.

  PermissionError* = enum
    peUnknown ## not a definition of the profile
    peInvalid ## constraints that are not one conforming deterministic-CBOR value
    peUnordered ## names not strictly ascending by UTF-8 bytes

const
  ProfileV1* = "logos-core-nim.permission-profile.v1" ## [G279] frozen
  ProfileV2* = "logos-core-nim.permission-profile.v2" ## desktop sandboxing (frozen)
  ProfileV3* = "logos-core-nim.permission-profile.v3" ## [G1134] adds display
  Display* = "logos-core-nim.display" ## [G1134]
  HostAmbient* = "logos-core-nim.host-ambient" ## [D25, G110]
  FsRead* = "logos-core-nim.fs-read"
  FsWrite* = "logos-core-nim.fs-write"
  NetOutbound* = "logos-core-nim.net-outbound"
  NetListen* = "logos-core-nim.net-listen"
  ProcessSpawn* = "logos-core-nim.process-spawn"
  Resources* = "logos-core-nim.resources"

  HostAmbientConstraints* = @[0xa0'u8] ## the empty map, its only value
  HostAmbientDocument* = staticRead("permissions/host_ambient.cddl")
  HostAmbientRoot* = "lcn_permissions.host_ambient"

  DisplayDocument* = staticRead("permissions/display.cddl")
  DisplayRoot* = "lcn_permissions.display"

  FsReadDocument* = staticRead("permissions/fs_read.cddl")
  FsReadRoot* = "lcn_permissions.fs_read"

  FsWriteDocument* = staticRead("permissions/fs_write.cddl")
  FsWriteRoot* = "lcn_permissions.fs_write"

  NetOutboundDocument* = staticRead("permissions/net_outbound.cddl")
  NetOutboundRoot* = "lcn_permissions.net_outbound"

  NetListenDocument* = staticRead("permissions/net_listen.cddl")
  NetListenRoot* = "lcn_permissions.net_listen"

  ProcessSpawnDocument* = staticRead("permissions/process_spawn.cddl")
  ProcessSpawnRoot* = "lcn_permissions.process_spawn"

  ResourcesDocument* = staticRead("permissions/resources.cddl")
  ResourcesRoot* = "lcn_permissions.resources"

  MaxPermissionName* = 128
  MaxConstraintsBytes* = 1_048_576
  MinSandboxOpenFiles* = 128'u32
    ## [B-C2] Module Host moves private fds to `FirstHighFd` (64) plus runtime,
    ## transport loop, and library fds.
  MaxSandboxProcesses* = 1024'u16

func selected*(p: PermissionProfile): bool =
  ## Whether `p` is a profile at all (`NoProfile` is not).
  p.name.len > 0

func index*(p: PermissionProfile, name: string): int =
  ## The definition named `name`, or -1.
  for i, d in p.definitions:
    if d.name == name:
      return i
  -1

func defines*(p: PermissionProfile, name: string): bool =
  p.index(name) >= 0

func active*(d: PermissionDefinition): bool =
  ## [SPEC CA l.358-360, l.415] Whether its enforcement point exists in this
  ## library (for at least one placement).
  d.enforcement in {epRuntimeAdmission, epOperatingSystem}

func activeIn*(p: PermissionProfile, name: string): bool =
  let i = p.index(name)
  i >= 0 and p.definitions[i].active

func activeFor*(d: PermissionDefinition, placement: string): bool =
  ## [SPEC CA l.360, l.415; CAP-0084] Whether `d` has an active enforcement
  ## point for `placement`:
  ## - `placement == "sandbox"` enforces `epOperatingSystem` only (rejecting
  ##   `logos-core-nim.host-ambient`).
  ## - `direct_*` (empty placement) and `hosted_dynamic(process)` enforce
  ##   `epRuntimeAdmission` only (rejecting `epOperatingSystem` permissions).
  if placement == "sandbox":
    d.enforcement == epOperatingSystem
  else:
    d.enforcement == epRuntimeAdmission

func activeInFor*(p: PermissionProfile, name, placement: string): bool =
  let i = p.index(name)
  i >= 0 and p.definitions[i].activeFor(placement)

func minimumFor*(p: PermissionProfile, placement: string): seq[PermissionSetting] =
  ## [G110, G279; CAP-0084] The minimum permissions an instance with
  ## `placement` must hold. `sandbox` is default-deny (`[]`); `direct_*` and
  ## `process` require `p.minimum`.
  if placement == "sandbox":
    @[]
  else:
    p.minimum

# Constraint validators, one per schema document and thread -------------------------

var
  validators {.threadvar.}: Table[string, GeneratedSchema]
  validatorsHooked {.threadvar.}: bool

proc dropValidators() {.nimcall, gcsafe, raises: [].} =
  validators = default(Table[string, GeneratedSchema])
  validatorsHooked = false

proc schemaOf(document: string): Result[GeneratedSchema, string] =
  let set = acceptContractSet(document, [], [], AcceptOptions()).valueOr:
    return err("the constraints schema is not accepted: " & error)
  if set.primary.model.role != srSupporting:
    return err("the constraints schema is not a supporting schema")
  ok(loadSchemaSet(set))

proc validator(document: string): Result[GeneratedSchema, string] =
  if not validatorsHooked:
    validatorsHooked = true
    onThreadRelease(dropValidators)
  if document notin validators:
    validators[document] = ?schemaOf(document)
  try:
    ok(validators[document])
  except KeyError:
    err("no validator")

proc conforms*(d: PermissionDefinition, constraints: openArray[byte]): bool =
  ## [SPEC RUNTIME l.2461; CA l.386-388] `constraints` is exactly one Logos
  ## deterministic-CBOR item (D29), with no trailing bytes, that is a value of
  ## the definition's root and passes any semantic constraint checks.
  if constraints.len < 1 or constraints.len > MaxConstraintsBytes:
    return false
  let v = decodeCbor(constraints).valueOr:
    return false
  let g = validator(d.schema).valueOr:
    return false
  if g.checkPath(d.root, v).isErr:
    return false
  if d.extraCheck != nil and not d.extraCheck(v):
    return false
  true

proc validate*(
    p: PermissionProfile, name: string, constraints: openArray[byte]
): Result[void, PermissionError] =
  ## A defined name, then conforming constraints: an unknown name wins.
  let i = p.index(name)
  if i < 0:
    return err(peUnknown)
  if not p.definitions[i].conforms(constraints):
    return err(peInvalid)
  ok()

proc validate*(
    p: PermissionProfile, s: PermissionSetting
): Result[void, PermissionError] =
  p.validate(s.permission, s.constraints)

func checkOrder*(xs: openArray[PermissionSetting]): Result[void, PermissionError] =
  ## [SPEC RUNTIME l.2461, l.2463-2464] Names unique and ordered by their UTF-8
  ## bytes: the request's own validity, checked before its target (l.1828;
  ## re-pin P4 R3).
  for i in 1 ..< xs.len:
    if not (xs[i - 1].permission < xs[i].permission):
      return err(peUnordered)
  ok()

proc checkDefined*(
    p: PermissionProfile, xs: openArray[PermissionSetting]
): Result[void, PermissionError] =
  ## [SPEC RUNTIME l.2462] Every setting defined by the profile and conforming.
  for s in xs:
    ?p.validate(s)
  ok()

proc checkSettings*(
    p: PermissionProfile, xs: openArray[PermissionSetting]
): Result[void, PermissionError] =
  ## [SPEC RUNTIME l.2461-2463] Names unique and ordered by their UTF-8 bytes,
  ## then every setting defined and conforming.
  ?checkOrder(xs)
  p.checkDefined(xs)

proc contained*(
    p: PermissionProfile, name: string, narrow, broad: openArray[byte]
): bool =
  ## [SPEC CA l.132; CAP-0021] Whether constraints `narrow` are equal to or
  ## narrower than `broad` under the definition `name`. False for an unknown
  ## name or a value that does not conform.
  let i = p.index(name)
  if i < 0:
    return false
  let d = p.definitions[i]
  d.conforms(narrow) and d.conforms(broad) and d.contains(narrow, broad)

func missingFor*(
    p: PermissionProfile, xs: openArray[PermissionSetting], placement: string
): seq[string] =
  ## The minimum permissions for `placement` that `xs` does not name.
  for m in p.minimumFor(placement):
    var found = false
    for s in xs:
      if s.permission == m.permission:
        found = true
        break
    if not found:
      result.add m.permission

func missing*(p: PermissionProfile, xs: openArray[PermissionSetting]): seq[string] =
  ## The `minimum` permissions `xs` does not name (non-sandbox placements).
  p.missingFor(xs, "")

proc checkProfile*(p: PermissionProfile): Result[void, string] =
  ## The rules a profile meets: definitions ascending and unique by name, each
  ## schema a supporting schema declaring its root, the minimum ascending,
  ## defined and active.
  if not p.selected:
    return err("a profile has a name")
  for i, d in p.definitions:
    if d.name.len < 1 or d.name.len > MaxPermissionName:
      return err("a definition name has 1 to 128 bytes")
    if i > 0 and not (p.definitions[i - 1].name < d.name):
      return err("definitions are not ascending by name")
    if d.contains == nil:
      return err(d.name & " has no containment")
    let g = ?validator(d.schema)
    if not g.declares(d.root):
      return err(d.name & ": the schema does not declare " & d.root)
  p.checkSettings(p.minimum).isOkOr:
    return err("the minimum is not a valid settings array: " & $error)
  for m in p.minimum:
    if not p.activeIn(m.permission):
      return err("the minimum names " & m.permission & ", which is not active")
  ok()

# Semantic constraint checks & containment (Profile v2) -----------------------------

func cmpBytes(a, b: openArray[byte]): int =
  let n = min(a.len, b.len)
  for i in 0 ..< n:
    if a[i] != b[i]:
      return if a[i] < b[i]: -1 else: 1
  cmp(a.len, b.len)

proc isStrictDetCborSet(items: openArray[CborValue]): bool =
  ## [B-C5] Non-empty, strictly ascending by deterministic-CBOR bytes (no duplicates).
  if items.len == 0:
    return false
  var prev: seq[byte]
  for i, x in items:
    let enc = encodeCbor(x)
    if i > 0 and cmpBytes(prev, enc) >= 0:
      return false
    prev = enc
  true

func isNormalizedAbsPath*(p: string): bool =
  ## A normalized absolute path with no NUL, no `.` or `..` segments, no
  ## repeated separators, and no trailing separator unless it is a root.
  if p.len == 0 or p.len > 4096 or '\0' in p:
    return false
  if p[0] == '/':
    if p == "/":
      return true
    if p[^1] == '/':
      return false
    var i = 1
    while i < p.len:
      var j = i
      while j < p.len and p[j] != '/':
        inc j
      let segLen = j - i
      if segLen == 0:
        return false # "//"
      if segLen == 1 and p[i] == '.':
        return false
      if segLen == 2 and p[i] == '.' and p[i + 1] == '.':
        return false
      i = j + 1
    return true
  when defined(windows):
    # Windows drive path `X:\...` (normalized backslashes, no forward slashes)
    if p.len >= 3 and p[0] in {'A' .. 'Z', 'a' .. 'z'} and p[1] == ':' and p[2] == '\\':
      if '/' in p:
        return false
      if p.len == 3:
        return true
      if p[^1] == '\\':
        return false
      var i = 3
      while i < p.len:
        var j = i
        while j < p.len and p[j] != '\\':
          inc j
        let segLen = j - i
        if segLen == 0:
          return false
        if segLen == 1 and p[i] == '.':
          return false
        if segLen == 2 and p[i] == '.' and p[i + 1] == '.':
          return false
        i = j + 1
      return true
  false

func pathSubpath*(narrow, broad: string): bool =
  ## Whether normalized absolute path `narrow` is equal to or strictly inside
  ## normalized absolute path `broad`.
  if broad == narrow:
    return true
  if broad == "/":
    return narrow.len > 0 and narrow[0] == '/'
  if broad.len > 0 and broad[0] == '/':
    return
      narrow.len > broad.len and narrow.startsWith(broad) and narrow[broad.len] == '/'
  when defined(windows):
    let bn = broad.toLowerAscii
    let nn = narrow.toLowerAscii
    if bn == nn:
      return true
    if bn.len == 3 and bn[1] == ':' and bn[2] == '\\':
      return nn.startsWith(bn)
    if bn.len > 3 and bn[1] == ':' and bn[2] == '\\':
      return nn.len > bn.len and nn.startsWith(bn) and nn[bn.len] == '\\'
  false

proc checkFsPaths(v: CborValue): bool {.nimcall, gcsafe, raises: [].} =
  let paths = v.lookup("paths")
  if paths.isNone or paths.get.kind != ckArray:
    return false
  let arr = paths.get.items
  if not isStrictDetCborSet(arr):
    return false
  for item in arr:
    if item.kind != ckText or not isNormalizedAbsPath(item.text):
      return false
  true

proc fsPathsContain(
    narrow, broad: openArray[byte]
): bool {.nimcall, gcsafe, raises: [].} =
  let nv = decodeCbor(narrow).valueOr:
    return false
  let bv = decodeCbor(broad).valueOr:
    return false
  let na = nv.lookup("paths")
  let ba = bv.lookup("paths")
  if na.isNone or ba.isNone or na.get.kind != ckArray or ba.get.kind != ckArray:
    return false
  for nItem in na.get.items:
    if nItem.kind != ckText:
      return false
    var covered = false
    for bItem in ba.get.items:
      if bItem.kind == ckText and pathSubpath(nItem.text, bItem.text):
        covered = true
        break
    if not covered:
      return false
  true

proc checkNetConstraints(v: CborValue): bool {.nimcall, gcsafe, raises: [].} =
  let protos = v.lookup("protocols")
  if protos.isSome:
    if protos.get.kind != ckArray or not isStrictDetCborSet(protos.get.items):
      return false
  let ports = v.lookup("tcp_ports")
  if ports.isSome:
    if ports.get.kind != ckArray or not isStrictDetCborSet(ports.get.items):
      return false
    for item in ports.get.items:
      if item.kind != ckUint or item.uint > uint64(high(uint16)):
        return false
  let sc = v.lookup("scope")
  if sc.isSome:
    if sc.get.kind != ckText or sc.get.text notin ["loopback", "any"]:
      return false
  true

func protoMask(v: CborValue): uint8 =
  ## Bit 0 = tcp, Bit 1 = udp. Absent field = both (unconstrained).
  let p = v.lookup("protocols")
  if p.isNone:
    return 0b11'u8
  for item in p.get.items:
    if item.kind == ckText:
      if item.text == "tcp":
        result = result or 0b01'u8
      elif item.text == "udp":
        result = result or 0b10'u8

func scopeRank(v: CborValue): int =
  ## loopback = 1, any (or absent) = 2.
  let s = v.lookup("scope")
  if s.isNone:
    return 2
  if s.get.kind == ckText and s.get.text == "loopback":
    return 1
  2

proc netContain(narrow, broad: openArray[byte]): bool {.nimcall, gcsafe, raises: [].} =
  ## [B-C5] Absent optional field in `broad` is unconstrained.
  let nv = decodeCbor(narrow).valueOr:
    return false
  let bv = decodeCbor(broad).valueOr:
    return false
  let nm = protoMask(nv)
  let bm = protoMask(bv)
  if (nm and (not bm)) != 0'u8:
    return false
  if scopeRank(nv) > scopeRank(bv):
    return false
  let bp = bv.lookup("tcp_ports")
  if bp.isSome:
    let np = nv.lookup("tcp_ports")
    if np.isNone:
      return false
    for nPort in np.get.items:
      var found = false
      for bPort in bp.get.items:
        if nPort.kind == ckUint and bPort.kind == ckUint and nPort.uint == bPort.uint:
          found = true
          break
      if not found:
        return false
  true

proc checkProcessSpawn(v: CborValue): bool {.nimcall, gcsafe, raises: [].} =
  let mp = v.lookup("max_processes")
  if mp.isSome:
    if mp.get.kind != ckUint or mp.get.uint < 1'u64 or
        mp.get.uint > uint64(MaxSandboxProcesses):
      return false
  true

proc processSpawnContain(
    narrow, broad: openArray[byte]
): bool {.nimcall, gcsafe, raises: [].} =
  let nv = decodeCbor(narrow).valueOr:
    return false
  let bv = decodeCbor(broad).valueOr:
    return false
  let bm = bv.lookup("max_processes")
  if bm.isSome:
    let nm = nv.lookup("max_processes")
    if nm.isNone or nm.get.uint > bm.get.uint:
      return false
  true

proc checkResources(v: CborValue): bool {.nimcall, gcsafe, raises: [].} =
  let mem = v.lookup("max_memory_bytes")
  if mem.isSome and (mem.get.kind != ckUint or mem.get.uint < 1'u64):
    return false
  let ofiles = v.lookup("max_open_files")
  if ofiles.isSome:
    # [B-C2] Must be >= 128 because Module Host uses FirstHighFd == 64.
    if ofiles.get.kind != ckUint or ofiles.get.uint < uint64(MinSandboxOpenFiles) or
        ofiles.get.uint > uint64(high(uint32)):
      return false
  let fsize = v.lookup("max_file_size_bytes")
  if fsize.isSome and (fsize.get.kind != ckUint or fsize.get.uint < 1'u64):
    return false
  let cpu = v.lookup("max_cpu_seconds")
  if cpu.isSome and (cpu.get.kind != ckUint or cpu.get.uint < 1'u64):
    return false
  true

proc resourcesContain(
    narrow, broad: openArray[byte]
): bool {.nimcall, gcsafe, raises: [].} =
  let nv = decodeCbor(narrow).valueOr:
    return false
  let bv = decodeCbor(broad).valueOr:
    return false
  for field in [
    "max_memory_bytes", "max_open_files", "max_file_size_bytes", "max_cpu_seconds"
  ]:
    let bf = bv.lookup(field)
    if bf.isSome:
      let nf = nv.lookup(field)
      if nf.isNone or nf.get.uint > bf.get.uint:
        return false
  true

proc checkDisplay(v: CborValue): bool {.nimcall, gcsafe, raises: [].} =
  ## [G1134; C2-C4] Optional `features` is a non-empty strict deterministic-CBOR
  ## set of known UI integration feature names. Unknown map keys are rejected.
  if v.kind != ckMap:
    return false
  for (k, _) in v.entries:
    if k.kind != ckText or k.text != "features":
      return false
  let feats = v.lookup("features")
  if feats.isSome:
    if feats.get.kind != ckArray or not isStrictDetCborSet(feats.get.items):
      return false
    for item in feats.get.items:
      if item.kind != ckText or
          item.text notin ["clipboard", "input-method", "notifications"]:
        return false
  true

proc displayContain(
    narrow, broad: openArray[byte]
): bool {.nimcall, gcsafe, raises: [].} =
  ## [G1134; C2-C4] Additive polarity: absent `features` = `{}` (narrowest).
  ## `narrow` is contained in `broad` iff `narrow.features ⊆ broad.features`.
  let nv = decodeCbor(narrow).valueOr:
    return false
  let bv = decodeCbor(broad).valueOr:
    return false
  let nf = nv.lookup("features")
  if nf.isNone:
    return true
  let bf = bv.lookup("features")
  if bf.isNone:
    return false
  for nItem in nf.get.items:
    if nItem.kind != ckText:
      return false
    var found = false
    for bItem in bf.get.items:
      if bItem.kind == ckText and bItem.text == nItem.text:
        found = true
        break
    if not found:
      return false
  true

# The shipped profiles (G279; Track B v2; C2 v3) -------------------------------------

proc sameValue(narrow, broad: openArray[byte]): bool {.nimcall, gcsafe, raises: [].} =
  ## [CAP-0021] Equality of the decoded value: deterministic encodings are
  ## equal exactly when the values are.
  @narrow == @broad

proc displayDef*(): PermissionDefinition =
  ## [SPEC CA l.398, l.401-405; G1134] `logos-core-nim.display`: OS-enforced
  ## display access (Linux Landlock+seccomp; fails closed elsewhere and for any
  ## non-empty `features`).
  PermissionDefinition(
    name: Display,
    schema: DisplayDocument,
    root: DisplayRoot,
    contains: displayContain,
    extraCheck: checkDisplay,
    enforcement: epOperatingSystem,
    unenforceable: ueFailOperation,
    revoked: rvStopExecution,
    facilities: {fcUiIntegration},
    containment: true,
  )

proc hostAmbient*(): PermissionDefinition =
  ## [SPEC CA l.393-405; D25, G110, G283] `logos-core-nim.host-ambient`: every
  ## facility class the host exposes, under one name, with no per-class limit
  ## and no containment; enforced by Runtime admission.
  PermissionDefinition(
    name: HostAmbient,
    schema: HostAmbientDocument,
    root: HostAmbientRoot,
    contains: sameValue,
    enforcement: epRuntimeAdmission,
    unenforceable: ueFailOperation,
    revoked: rvStopExecution,
    facilities: {low(Facility) .. high(Facility)},
    containment: false,
  )

proc fsReadDef*(): PermissionDefinition =
  PermissionDefinition(
    name: FsRead,
    schema: FsReadDocument,
    root: FsReadRoot,
    contains: fsPathsContain,
    extraCheck: checkFsPaths,
    enforcement: epOperatingSystem,
    unenforceable: ueFailOperation,
    revoked: rvStopExecution,
    facilities: {fcFilesystem},
    containment: true,
  )

proc fsWriteDef*(): PermissionDefinition =
  PermissionDefinition(
    name: FsWrite,
    schema: FsWriteDocument,
    root: FsWriteRoot,
    contains: fsPathsContain,
    extraCheck: checkFsPaths,
    enforcement: epOperatingSystem,
    unenforceable: ueFailOperation,
    revoked: rvStopExecution,
    facilities: {fcFilesystem},
    containment: true,
  )

proc netOutboundDef*(): PermissionDefinition =
  PermissionDefinition(
    name: NetOutbound,
    schema: NetOutboundDocument,
    root: NetOutboundRoot,
    contains: netContain,
    extraCheck: checkNetConstraints,
    enforcement: epOperatingSystem,
    unenforceable: ueFailOperation,
    revoked: rvStopExecution,
    facilities: {fcNetwork},
    containment: true,
  )

proc netListenDef*(): PermissionDefinition =
  PermissionDefinition(
    name: NetListen,
    schema: NetListenDocument,
    root: NetListenRoot,
    contains: netContain,
    extraCheck: checkNetConstraints,
    enforcement: epOperatingSystem,
    unenforceable: ueFailOperation,
    revoked: rvStopExecution,
    facilities: {fcNetwork},
    containment: true,
  )

proc processSpawnDef*(): PermissionDefinition =
  PermissionDefinition(
    name: ProcessSpawn,
    schema: ProcessSpawnDocument,
    root: ProcessSpawnRoot,
    contains: processSpawnContain,
    extraCheck: checkProcessSpawn,
    enforcement: epOperatingSystem,
    unenforceable: ueFailOperation,
    revoked: rvStopExecution,
    facilities: {fcProcess},
    containment: true,
  )

proc resourcesDef*(): PermissionDefinition =
  PermissionDefinition(
    name: Resources,
    schema: ResourcesDocument,
    root: ResourcesRoot,
    contains: resourcesContain,
    extraCheck: checkResources,
    enforcement: epOperatingSystem,
    unenforceable: ueFailOperation,
    revoked: rvStopExecution,
    facilities: {fcResources},
    containment: true,
  )

proc profileV1*(): PermissionProfile {.nimcall, gcsafe, raises: [].} =
  ## [G279] `logos-core-nim.permission-profile.v1` (frozen).
  PermissionProfile(
    name: ProfileV1,
    definitions: @[hostAmbient()],
    minimum:
      @[PermissionSetting(permission: HostAmbient, constraints: HostAmbientConstraints)],
  )

proc profileV2*(): PermissionProfile {.nimcall, gcsafe, raises: [].} =
  ## `logos-core-nim.permission-profile.v2`: adds OS-enforced sandbox
  ## permissions (`epOperatingSystem`) beside `host-ambient`
  ## (`epRuntimeAdmission`). Definitions are strictly ascending by UTF-8 name.
  PermissionProfile(
    name: ProfileV2,
    definitions: @[
      fsReadDef(),
      fsWriteDef(),
      hostAmbient(),
      netListenDef(),
      netOutboundDef(),
      processSpawnDef(),
      resourcesDef(),
    ],
    minimum:
      @[PermissionSetting(permission: HostAmbient, constraints: HostAmbientConstraints)],
  )

proc profileV3*(): PermissionProfile {.nimcall, gcsafe, raises: [].} =
  ## [G1134] `logos-core-nim.permission-profile.v3`: adds `logos-core-nim.display`
  ## beside `v2`'s seven definitions. Definitions are strictly ascending by UTF-8 name.
  PermissionProfile(
    name: ProfileV3,
    definitions: @[
      displayDef(),
      fsReadDef(),
      fsWriteDef(),
      hostAmbient(),
      netListenDef(),
      netOutboundDef(),
      processSpawnDef(),
      resourcesDef(),
    ],
    minimum:
      @[PermissionSetting(permission: HostAmbient, constraints: HostAmbientConstraints)],
  )

func builtinProfile*(name: string): Opt[ProfileSource] =
  ## The built-in profile a host configuration may name.
  if name == ProfileV1:
    Opt.some(ProfileSource(profileV1))
  elif name == ProfileV2:
    Opt.some(ProfileSource(profileV2))
  elif name == ProfileV3:
    Opt.some(ProfileSource(profileV3))
  else:
    Opt.none(ProfileSource)

proc build*(source: ProfileSource): PermissionProfile =
  ## This thread's value of `source`; `NoProfile` for nil.
  if source == nil:
    PermissionProfile()
  else:
    source()

const NoProfile* = PermissionProfile()
