## Providers that take Open Admission consumers (RUNTIME §9.3.9): a kit
## module's static symbols with a call surface that also declares
## `accepts_admission_reference: true`.

{.push raises: [].}

import results
import logos_sdk_common/cbor
import ../../src/logos_core/runtime/engine

type
  SurfaceFn = proc(outLen: ptr csize_t): ptr uint8 {.cdecl, gcsafe, raises: [].}

  Opted = object
    bytes: ptr UncheckedArray[uint8]
    len: int

var opted: array[2, Opted] ## written before an engine starts

proc surfaceAt(slot: static int, outLen: ptr csize_t): ptr uint8 =
  {.cast(gcsafe).}:
    if outLen != nil:
      outLen[] = csize_t(opted[slot].len)
    cast[ptr uint8](opted[slot].bytes)

proc surface0(outLen: ptr csize_t): ptr uint8 {.cdecl, gcsafe, raises: [].} =
  surfaceAt(0, outLen)

proc surface1(outLen: ptr csize_t): ptr uint8 {.cdecl, gcsafe, raises: [].} =
  surfaceAt(1, outLen)

proc takingAdmissions*(
    slot: range[0 .. 1], module: string, syms: openArray[(string, pointer)]
): seq[(string, pointer)] =
  ## `syms`, the static symbols of kit module `module`, with its call surface
  ## replaced; `slot` is one per module of a test program.
  let name = "logos_" & module & "_MODULE_call_surface"
  for (sym, p) in syms:
    if sym != name:
      result.add((sym, p))
      continue
    var n: csize_t = 0
    let own = cast[SurfaceFn](p)(addr n)
    let raw = cast[ptr UncheckedArray[byte]](own)
    var v = decodeCbor(raw.toOpenArray(0, int(n) - 1)).expect("a call surface")
    v.entries.add((cbor("accepts_admission_reference"), cbor(true)))
    let enc = encodeCbor(v)
    if opted[slot].bytes == nil:
      opted[slot].bytes = cast[ptr UncheckedArray[uint8]](allocShared(enc.len))
      copyMem(opted[slot].bytes, unsafeAddr enc[0], enc.len)
      opted[slot].len = enc.len
    result.add(
      (sym, (if slot == 0: cast[pointer](surface0) else: cast[pointer](surface1)))
    )

{.pop.}
