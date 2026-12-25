## A provider that implements interfaces of its own, for the routes that carry one
## contract (DECISIONS G1425). `notice_module` declares one method, `status`, and
## implements `alert`, which has a method and an event, `seal`, which marks a
## payload, and `SpareInterfaces` others with a method each. The roots are computed
## from the documents, never typed. It is a scripted static table, as `relayfixture`'s
## module is.

import std/[algorithm, atomics, sequtils, strutils]
import results
import logos_sdk_common/abi/types
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
import logos_sdk_common/iface/[accept, cmap, provider, surface]
import ../../src/logos_core/runtime/records

const
  NoticeModule* = "notice_module"
  SpareInterfaces* = 8
  AlertDoc* =
    "_interface = \"alert\"\n\nalert.clear_request = {}\nalert.clear_response = {}\n\n" &
    "alert.raised_event = {\n  channel: uint32,\n}\n"
  SealDoc* =
    "_interface = \"seal\"\n_sensitive = [\"seal.take_response\"]\n\n" &
    "seal.take_request = {}\nseal.take_response = {\n  key: bstr .size (0..32),\n}\n"
  RaisedEvent* = "alert.raised_event"

let
  alertRoot* = acceptContractSet(AlertDoc).tryGet.primary.root
  sealRoot* = acceptContractSet(SealDoc).tryGet.primary.root
  spareDocs* = (0 ..< SpareInterfaces).mapIt(
    "_interface = \"spare" & $it & "\"\n\nspare" & $it & ".hit" & $it &
      "_request = {}\nspare" & $it & ".hit" & $it & "_response = {}\n"
  )
  implementedDocs = (@[AlertDoc, SealDoc] & spareDocs).sortedByIt(
    toHex(acceptContractSet(it).tryGet.primary.root)
  )
  implemented = implementedDocs.mapIt(acceptContractSet(it).tryGet.primary.root)
  noticeDoc =
    "_module = \"" & NoticeModule & "\"\n_implements = [" &
    implemented.mapIt("h'" & toHex(it) & "'").join(", ") &
    "]\n\nnotice.status_request = {}\nnotice.status_response = {\n  value: uint64,\n}\n"
  notice* = acceptBinding(
    NoticeModule, Opt.some(noticeDoc), implementedDocs, [], AcceptOptions()
  ).tryGet
  noticeRoot* = notice.primary.get.root

var
  noticeCalls*: Atomic[int] ## the calls that reached the module's dispatch
  noticePublish, noticeData: Atomic[pointer]
  noticeBytes: ptr UncheckedArray[uint8]
  noticeLen: int

block:
  let d = callSurfaceDescriptor(notice).tryGet
  noticeLen = d.len
  noticeBytes = cast[ptr UncheckedArray[uint8]](allocShared0(d.len))
  copyMem(noticeBytes, unsafeAddr d[0], d.len)

proc noticeName(): cstring {.cdecl, gcsafe, raises: [].} =
  NoticeModule

proc noticeSurface(outLen: ptr csize_t): ptr uint8 {.cdecl, gcsafe, raises: [].} =
  {.cast(gcsafe).}:
    outLen[] = csize_t(noticeLen)
    cast[ptr uint8](noticeBytes)

proc noticeInit(
    input: ptr LogosModuleInitInput, outContext: ptr ptr LogosModuleContext
): LogosResult {.cdecl, gcsafe, raises: [].} =
  noticePublish.store(cast[pointer](input.publish))
  noticeData.store(input.publishUserData)
  outContext[] = cast[ptr LogosModuleContext](allocShared0(8))

proc noticeDestroy(module: ptr LogosModuleContext) {.cdecl, gcsafe, raises: [].} =
  deallocShared(module)

proc noticeFree(
    module: ptr LogosModuleContext, p: pointer
) {.cdecl, gcsafe, raises: [].} =
  if p != nil:
    deallocShared(p)

proc noticeDispatch(
    module: ptr LogosModuleContext,
    methodName: cstring,
    params: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    outResp: ptr ptr UncheckedArray[uint8],
    outLen: ptr csize_t,
): LogosResult {.cdecl, gcsafe, raises: [].} =
  noticeCalls.atomicInc
  let response =
    case $methodName
    of "status":
      encodeCbor(cborMap((cbor("value"), cbor(7'u64))))
    of "take":
      encodeCbor(cborMap((cbor("key"), cbor(newSeq[byte](4)))))
    else:
      encodeCbor(cborMap())
  let buf = cast[ptr UncheckedArray[uint8]](allocShared0(response.len))
  copyMem(buf, unsafeAddr response[0], response.len)
  outResp[] = buf
  outLen[] = csize_t(response.len)

proc noticeTable*(): seq[(string, pointer)] =
  result = @[
    ("logos_notice_module_MODULE_name", cast[pointer](noticeName)),
    ("logos_notice_module_MODULE_call_surface", cast[pointer](noticeSurface)),
    ("logos_notice_module_MODULE_init", cast[pointer](noticeInit)),
    ("logos_notice_module_MODULE_destroy", cast[pointer](noticeDestroy)),
    ("logos_notice_module_MODULE_dispatch", cast[pointer](noticeDispatch)),
    ("logos_notice_module_MODULE_free", cast[pointer](noticeFree)),
  ]
  for c in cLayout(cSchemaSet(notice)).tryGet.calls:
    result.add((c.symbol, cast[pointer](noticeDispatch)))

proc raiseAlert*(channel: uint32): CErrorCode =
  ## The module publishes its interface's event.
  let data = encodeCbor(cborMap((cbor("channel"), cbor(uint64(channel)))))
  cast[LogosPublishFn](noticePublish.load)(
    noticeData.load,
    RaisedEvent,
    cast[ptr UncheckedArray[uint8]](unsafeAddr data[0]),
    csize_t(data.len),
  )

proc noticeRecord*(): ModuleRecord =
  ModuleRecord(
    module: NoticeModule,
    strategy: stDirectStatic,
    binding: "notice",
    primaryContract: Opt.some(noticeRoot),
    implements: implemented,
  )
