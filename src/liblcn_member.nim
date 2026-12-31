## `liblcn_member`: the Module Host kit as a C library, for host programs
## (DECISIONS G1111, G1124; docs/HOST-PROGRAM.md §8; `lcn/member.h` beside it,
## installed as `include/lcn/member.h`).
## Each function is the Nim proc of `logos_core/host/main` the plain host calls
## (G1125). The header is included in this module's C file, so the C compiler
## refuses a definition that differs from its prototype; the structs are the
## header's own.
##
## Built as `liblogos_runtime` is (`nix/core.nix`, `lcnMember`): `--app:lib`,
## `--nimMainPrefix:liblcn_member`, `-d:noSignalHandler` (G340), only what
## `libvisibility` lets through exported. Linux, macOS, and Windows (G1313).

when not defined(noSignalHandler):
  {.
    error:
      "liblcn_member is built with -d:noSignalHandler (DECISIONS G340): otherwise loading it replaces the host program's signal handlers"
  .}
when not (defined(posix) or defined(windows)):
  {.
    error: "liblcn_member is for Linux, macOS, and Windows (docs/HOST-PROGRAM.md §8)"
  .}

{.push raises: [].}

import logos_core/orconly
import logos_sdk_common/base/libvisibility
import logos_sdk_common/base/hostsignals # before anything that imports chronos
import logos_sdk_common/abi/cstatus
import logos_sdk_common/base/utf8clip
from std/os import parentDir
import results
import ./logos_core/host/[entrysandbox, main, state]
import ./logos_core/runtime/carrierid
when defined(windows):
  import std/atomics
  import ./logos_core/transport/io/sock

  # [G1313] Hold Windows process-wide handles populated once by `lcn_host_start`
  # so `LCN_MEMBER_API_VERSION 3` stays ABI-identical across Linux, macOS, and Windows.
  var gWinParentHandle: Atomic[uint64]
  var gWinLockHandle: Atomic[uint64]

  proc winSelfSidStr(): string =
    var sidBuf: array[256, char]
    let sidLen = winSelfSidRaw(addr sidBuf[0], cint(sidBuf.len))
    if sidLen > 0:
      return $cast[cstring](addr sidBuf[0])
    ""

{.passc: "-I" & currentSourcePath().parentDir.} # `lcn/member.h`, beside it

func newerHeader(name: string): string =
  name &
    " is larger than this library's: a newer header (build the host program and the library from one core revision)"

type
  CFds {.importc: "lcn_member_fds_t", header: "lcn/member.h", bycopy.} = object
    size: uint32
    carrier, listener, lock, system: cint
    sandbox: cint
    group: cint

  CHooks {.importc: "lcn_member_hooks_t", header: "lcn/member.h", bycopy.} = object
    size: uint32
    flags: uint32
    host_data: pointer
    before_load: pointer ## a `lcn_member_before_load_fn`, cast where it is read
    run_on_main: pointer ## a `lcn_member_run_on_main_fn`
    on_channel: pointer ## [G1129] a `lcn_member_channel_fn`

  CGroupAddFn = proc(
    groupData: pointer,
    memberSeq: uint64,
    module, instance: cstring,
    outHooks: ptr CHooks,
    reason: ptr char,
    reasonCap: csize_t,
  ): cint {.cdecl, gcsafe, raises: [].}

  CGroupHooks {.importc: "lcn_group_hooks_t", header: "lcn/member.h", bycopy.} = object
    size: uint32
    group_data: pointer
    on_member_add: pointer
    on_member_remove: pointer

  CExtra {.importc: "lcn_sandbox_extra_t", header: "lcn/member.h", bycopy.} = object
    size: uint32
    read_only: pointer
    read_only_len: csize_t
    keep_fds: pointer
    keep_fds_len: csize_t

  # The header's `const` parameters, named as C names them.
  ConstFds {.
    importc: "const lcn_member_fds_t", header: "lcn/member.h", incompleteStruct
  .} = object

  ConstHooks {.
    importc: "const lcn_member_hooks_t", header: "lcn/member.h", incompleteStruct
  .} = object

  ConstGroupHooks {.
    importc: "const lcn_group_hooks_t", header: "lcn/member.h", incompleteStruct
  .} = object

  ConstExtra {.
    importc: "const lcn_sandbox_extra_t", header: "lcn/member.h", incompleteStruct
  .} = object
  ConstChar {.importc: "const char", nodecl.} = object
  CMember {.importc: "lcn_member_t", header: "lcn/member.h", incompleteStruct.} = object

let protocolText = carrierProtocol() # [G1114] computed once, at load

proc putErr(err: cstring, cap: csize_t, msg: string) =
  ## `msg`, clipped at a UTF-8 boundary, NUL-terminated in `err`'s `cap` bytes.
  if err.isNil or cap == 0:
    return
  let s = clipUtf8(msg, int(cap) - 1)
  let dst = cast[ptr UncheckedArray[char]](err)
  if s.len > 0:
    copyMem(addr dst[0], unsafeAddr s[0], s.len)
  dst[s.len] = '\0'

proc lcnHostStart(
    argc: cint, argv: cstringArray, outFds: ptr CFds
) {.exportc: "lcn_host_start", dynlib, cdecl.} =
  bindingEnter()
  if outFds.isNil or outFds.size < uint32(sizeof(CFds)):
    carrierLost("lcn_host_start: no lcn_member_fds_t, or one smaller than version 3's")
  var args: seq[string]
  if argv != nil:
    for i in 1 ..< int(argc):
      args.add($argv[i])
  let f = hostStart(args)
  when defined(windows):
    gWinParentHandle.store(f.parentHandle)
    gWinLockHandle.store(f.lockHandle)
  outFds.carrier = f.carrier
  outFds.listener = f.listener
  outFds.lock = f.lock
  outFds.system = f.system
  outFds.sandbox = cint(ord(f.sandbox))
  outFds.group = cint(ord(f.group))

proc lcnMemberNew(
    fdsIn: ptr ConstFds, hooksIn: ptr ConstHooks, err: cstring, errCap: csize_t
): ptr CMember {.exportc: "lcn_member_new", dynlib, cdecl.} =
  bindingEnter()
  if sandboxedProcess():
    # [G1118] The sandbox confines the whole process to one member's policy.
    putErr(
      err, errCap,
      "the process is sandboxed for another member: no member is made after it",
    )
    return nil
  let fds = cast[ptr CFds](fdsIn)
  if fds.isNil or fds.size < uint32(sizeof(CFds)):
    putErr(err, errCap, "no lcn_member_fds_t, or one smaller than version 3's")
    return nil
  if fds.size > uint32(sizeof(CFds)):
    # [G1124] A header newer than the library: a field it adds would be
    # ignored without a word (docs/HOST-PROGRAM.md §4: one core revision).
    putErr(err, errCap, newerHeader("lcn_member_fds_t"))
    return nil
  if fds.group != 0:
    putErr(
      err, errCap,
      "lcn_member_fds_t has group=1: call lcn_group_run instead of lcn_member_new",
    )
    return nil
  for fd in [fds.listener, fds.lock, fds.system]:
    if fd in 0 .. 2:
      # [G1124] Only a struct left at zero names these: none is -1.
      putErr(
        err, errCap,
        "lcn_member_fds_t names fd 0, 1 or 2 as a listener, lock or system listener (none is -1)",
      )
      return nil
  let carrier = checkCarrier(fds.carrier)
  if carrier.isErr:
    putErr(err, errCap, carrier.error)
    return nil
  var hooks: MemberHooks
  let h = cast[ptr CHooks](hooksIn)
  if not h.isNil:
    if h.size < uint32(sizeof(CHooks)):
      putErr(err, errCap, "lcn_member_hooks_t is smaller than version 2's")
      return nil
    if h.size > uint32(sizeof(CHooks)):
      putErr(err, errCap, newerHeader("lcn_member_hooks_t"))
      return nil
    if (h.flags and not (MemberReturn or MemberShared)) != 0:
      putErr(err, errCap, "lcn_member_hooks_t has a flag this version does not know")
      return nil
    hooks = MemberHooks(
      flags: h.flags,
      hostData: h.host_data,
      beforeLoad: cast[BeforeLoadFn](h.before_load),
      runOnMain: cast[RunOnMainFn](h.run_on_main),
      onChannel: cast[ChannelFn](h.on_channel),
    )
  var mFds = MemberFds(
    carrier: fds.carrier,
    listener: fds.listener,
    lock: fds.lock,
    system: fds.system,
    sandbox: fds.sandbox != 0,
  )
  when defined(windows):
    mFds.parentHandle = gWinParentHandle.load
    mFds.lockHandle = gWinLockHandle.load
    mFds.selfSid = winSelfSidStr()
  let m = memberNew(mFds, hooks)
  cast[ptr CMember](m)

proc lcnMemberSandbox(
    m: ptr CMember, extraIn: ptr ConstExtra, err: cstring, errCap: csize_t
): cint {.exportc: "lcn_member_sandbox", dynlib, cdecl.} =
  bindingEnter()
  when defined(windows):
    discard m
    discard extraIn
    putErr(err, errCap, "sandbox placement is not supported on Windows (G998)")
    return -1
  else:
    if m.isNil:
      putErr(err, errCap, "no member")
      return -1
    let extra = cast[ptr CExtra](extraIn)
    var sx: SandboxExtra
    if not extra.isNil:
      if extra.size < uint32(sizeof(CExtra)):
        putErr(err, errCap, "lcn_sandbox_extra_t is smaller than version 1's")
        return -1
      if extra.size > uint32(sizeof(CExtra)):
        putErr(err, errCap, newerHeader("lcn_sandbox_extra_t"))
        return -1
      if extra.read_only_len > MaxExtra.csize_t or extra.keep_fds_len > MaxExtra.csize_t:
        putErr(
          err,
          errCap,
          "lcn_sandbox_extra_t names more than " & $MaxExtra &
            " read-only paths or kept descriptors",
        )
        return -1
      if (extra.read_only_len > 0 and extra.read_only.isNil) or
          (extra.keep_fds_len > 0 and extra.keep_fds.isNil):
        putErr(err, errCap, "lcn_sandbox_extra_t has a length without its array")
        return -1
      # [G1117] Copied before anything is read from the carrier: the checks and
      # the refusal are the entry's (`main.entryApply`).
      let paths = cast[ptr UncheckedArray[cstring]](extra.read_only)
      for i in 0 ..< int(extra.read_only_len):
        if paths[i].isNil:
          putErr(err, errCap, "lcn_sandbox_extra_t names a read-only path that is NULL")
          return -1
        sx.readOnly.add($paths[i])
      let kept = cast[ptr UncheckedArray[cint]](extra.keep_fds)
      for i in 0 ..< int(extra.keep_fds_len):
        sx.keepFds.add(kept[i])
    let r = memberSandbox(cast[Member](m), sx)
    if r.isErr:
      putErr(err, errCap, r.error)
      return -1
    0

proc lcnMemberRun(m: ptr CMember): cint {.exportc: "lcn_member_run", dynlib, cdecl.} =
  bindingEnter()
  if m.isNil:
    carrierLost("lcn_member_run: no member")
  memberRun(cast[Member](m))

proc lcnMemberFree(m: ptr CMember) {.exportc: "lcn_member_free", dynlib, cdecl.} =
  bindingEnter()
  memberFree(cast[Member](m))

proc lcnMemberProtocol(): ptr ConstChar {.
    exportc: "lcn_member_protocol", dynlib, cdecl
.} =
  bindingEnter()
  cast[ptr ConstChar](cstring(protocolText))

type CGroupBridge = object
  userData: pointer
  onAdd: CGroupAddFn
  onRemove: GroupMemberRemoveFn

proc cGroupAddTrampoline(
    groupData: pointer,
    memberSeq: uint64,
    module, instance: cstring,
    outHooks: ptr MemberHooks,
    reason: ptr char,
    reasonCap: csize_t,
): cint {.cdecl, gcsafe, raises: [].} =
  bindingEnter()
  let b = cast[ptr CGroupBridge](groupData)
  if b == nil or b.onAdd.isNil:
    return 0
  var ch = CHooks(
    size: uint32(sizeof(CHooks)),
    flags: outHooks.flags,
    host_data: outHooks.hostData,
    before_load: cast[pointer](outHooks.beforeLoad),
    run_on_main: cast[pointer](outHooks.runOnMain),
    on_channel: cast[pointer](outHooks.onChannel),
  )
  let rc = b.onAdd(b.userData, memberSeq, module, instance, addr ch, reason, reasonCap)
  if rc != 0:
    return rc
  outHooks.flags = ch.flags
  outHooks.hostData = ch.host_data
  outHooks.beforeLoad = cast[BeforeLoadFn](ch.before_load)
  outHooks.runOnMain = cast[RunOnMainFn](ch.run_on_main)
  outHooks.onChannel = cast[ChannelFn](ch.on_channel)
  0

proc cGroupRemoveTrampoline(
    groupData: pointer, memberSeq: uint64, memberHostData: pointer, exitStatus: cint
) {.cdecl, gcsafe, raises: [].} =
  bindingEnter()
  let b = cast[ptr CGroupBridge](groupData)
  if b != nil and not b.onRemove.isNil:
    b.onRemove(b.userData, memberSeq, memberHostData, exitStatus)

proc lcnGroupRun(
    fdsIn: ptr ConstFds,
    hooksIn: ptr ConstHooks,
    groupHooksIn: ptr ConstGroupHooks,
    err: cstring,
    errCap: csize_t,
): cint {.exportc: "lcn_group_run", dynlib, cdecl.} =
  bindingEnter()
  if sandboxedProcess():
    putErr(err, errCap, "the process is sandboxed and cannot run a host group")
    return -1
  let fds = cast[ptr CFds](fdsIn)
  if fds.isNil or fds.size < uint32(sizeof(CFds)):
    putErr(err, errCap, "no lcn_member_fds_t, or one smaller than version 3's")
    return -1
  if fds.size > uint32(sizeof(CFds)):
    putErr(err, errCap, newerHeader("lcn_member_fds_t"))
    return -1
  if fds.group == 0:
    putErr(err, errCap, "lcn_group_run requires lcn_member_fds_t.group == 1")
    return -1
  if fds.sandbox != 0:
    putErr(err, errCap, "lcn_group_run cannot be combined with sandbox")
    return -1
  var hooks: MemberHooks
  let h = cast[ptr CHooks](hooksIn)
  if not h.isNil:
    if h.size < uint32(sizeof(CHooks)):
      putErr(err, errCap, "lcn_member_hooks_t is smaller than version 3's")
      return -1
    if h.size > uint32(sizeof(CHooks)):
      putErr(err, errCap, newerHeader("lcn_member_hooks_t"))
      return -1
    if (h.flags and not (MemberReturn or MemberShared)) != 0:
      putErr(err, errCap, "lcn_member_hooks_t has a flag this version does not know")
      return -1
    hooks = MemberHooks(
      flags: h.flags,
      hostData: h.host_data,
      beforeLoad: cast[BeforeLoadFn](h.before_load),
      runOnMain: cast[RunOnMainFn](h.run_on_main),
      onChannel: cast[ChannelFn](h.on_channel),
    )
  var bridge: CGroupBridge
  var gHooks: GroupHooks
  let gh = cast[ptr CGroupHooks](groupHooksIn)
  if not gh.isNil:
    if gh.size < uint32(sizeof(CGroupHooks)):
      putErr(err, errCap, "lcn_group_hooks_t is smaller than version 3's")
      return -1
    if gh.size > uint32(sizeof(CGroupHooks)):
      putErr(err, errCap, newerHeader("lcn_group_hooks_t"))
      return -1
    bridge = CGroupBridge(
      userData: gh.group_data,
      onAdd: cast[CGroupAddFn](gh.on_member_add),
      onRemove: cast[GroupMemberRemoveFn](gh.on_member_remove),
    )
    gHooks = GroupHooks(
      groupData: addr bridge,
      onMemberAdd: (if not bridge.onAdd.isNil: cGroupAddTrampoline else: nil),
      onMemberRemove: (if not bridge.onRemove.isNil: cGroupRemoveTrampoline else: nil),
    )
  var gFds = MemberFds(
    carrier: fds.carrier,
    listener: fds.listener,
    lock: fds.lock,
    system: fds.system,
    sandbox: false,
    group: true,
  )
  when defined(windows):
    gFds.parentHandle = gWinParentHandle.load
    gFds.lockHandle = gWinLockHandle.load
    gFds.selfSid = winSelfSidStr()
  let r = groupRun(gFds, hooks, gHooks)
  if r.isErr:
    putErr(err, errCap, r.error)
    return -1
  r.get

proc lcnCurrentMemberHostData(): pointer {.
    exportc: "lcn_current_member_host_data", dynlib, cdecl
.} =
  bindingEnter()
  currentMemberHostData()

# [DECISIONS G340] Last in the library's initializer, after chronos's.
restoreHostSignals()
