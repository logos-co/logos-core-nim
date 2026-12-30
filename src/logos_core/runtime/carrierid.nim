## The carrier protocol's identifier (C1, DECISIONS G1114; docs/HOST-PROGRAM.md §4)
## [IMPL]: the exact protocol a Runtime and a Module Host program speak on the carrier,
## `lcn.carrier/` and the lowercase hex BLAKE3-256 of, in order:
##
## 1. `carrier.cddl`'s bytes, comments included;
## 2. the names of `TransportConfig`'s fields in declaration order, one per line:
##    `init.transport` is a bare list of numbers in that order (`carrier.cddl`,
##    `hostio.transportWords`), so two builds that order them differently must differ;
## 3. `ProcessText`: the program's arguments, its descriptors and the frame limit, which
##    the schema does not hold.
##
## Every input is what the build embeds; nothing is typed by hand. Any edit to the
## file, the field list or the text changes the identifier, and a host refuses a
## Runtime whose identifier is not its own (`hello_refused`; exit 3, or the member alone
## where it shares its process [G1436]).

{.push raises: [], gcsafe.}

import logos_sdk_common/crypto/blake3
import ../transport/io/api
import ./carrier

const
  CarrierDocument* = staticRead("carrier.cddl") ## the schema's bytes, as built
  ProtocolPrefix* = "lcn.carrier/"
  ProcessText* =
    "logos-core-nim.carrier.v1 process\n" &
    "posix argv: --parent=<pid> [--sandbox] [--group] [--allow-core-dumps]\n" &
    "windows argv: --parent=<pid> --parent-handle=<h> --carrier=<h> [--listener=<h>] " &
    "[--lock=<h>] [--system=<h>] [--sandbox] [--group] [--allow-core-dumps]\n" &
    "fd 3: the carrier (or group control channel with --group), a connected AF_UNIX stream socket\n" &
    "fd 4: the provider's listener, or closed (closed with --group)\n" &
    "fd 5: the restart lock (group lock with --group), or closed\n" &
    "fd 6: the system-service listener, or closed (closed with --group)\n" &
    "frame: 4-byte big-endian length, at most " & $CarrierFrameLimit & " body bytes\n"
    ## [G1114] What `carrier.cddl` does not say about how a host program is started

func transportFieldNamesText(): string {.compileTime.} =
  var c: TransportConfig
  for name, _ in c.fieldPairs:
    result.add(name)
    result.add('\n')

const TransportFieldNames* = transportFieldNamesText()
  ## [G1114] `TransportConfig`'s field names in declaration order, one per line

func lowerHex(d: openArray[byte]): string =
  const digits = "0123456789abcdef"
  result = newStringOfCap(d.len * 2)
  for b in d:
    result.add(digits[int(b shr 4)])
    result.add(digits[int(b and 0x0f)])

proc protocolOf*(document, fieldNames, processText: string): string =
  ## The identifier of a protocol with these inputs (also the test's recomputation).
  var h: Blake3Hasher
  h.init()
  h.update(document.toOpenArray(0, document.high))
  h.update(fieldNames.toOpenArray(0, fieldNames.high))
  h.update(processText.toOpenArray(0, processText.high))
  ProtocolPrefix & lowerHex(h.finish())

proc carrierProtocol*(): string =
  ## [G1114] This build's identifier. Computed on each call (a hash of about 40 KiB).
  protocolOf(CarrierDocument, TransportFieldNames, ProcessText)
