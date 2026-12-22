## [SPEC TRANSPORT §1.3, §8.4.3.4; RUNTIME §9.3.9.1; PLAN-C2, PLAN-C3]
## Pure Open Admission wire helpers (no BoringSSL dependency):
## - `logos.transport.open-provider-token` strict deterministic-CBOR codec
## - `logos.transport.open-provider-proof-context` direct BLAKE3-256 digest
##   (NO commitment `hash-input` wrapper!)
## - Constant-time 32-byte proof comparison
## - `logos.runtime_control.open_admission_result` consumer validation
##   (including `PLAN-C2`: rejecting `share_control_connection: true` on
##   `logos.remote.open.tls-tcp`).

{.push raises: [].}

import results
import logos_sdk_common/cbor
import logos_sdk_common/codegen/common_types
import logos_sdk_common/crypto/blake3
import logos_sdk_common/hash/hashinput
import logos_sdk_common/contracts/rc_types
import ./tls/params

export results, hashinput

type OpenProviderToken* = object
  ## [SPEC TRANSPORT §1.3, §8.4.3.4] `logos.transport.open-provider-token`.
  ticket*: seq[byte]
  proof*: seq[byte]

func constantTimeEq*(a, b: openArray[byte]): bool =
  ## Constant-time byte slice equality for 32-byte exporter proofs.
  if a.len != b.len:
    return false
  var diff: uint8 = 0
  for i in 0 ..< a.len:
    diff = diff or (a[i] xor b[i])
  diff == 0'u8

proc encodeOpenProviderToken*(
    ticket, proof: openArray[byte]
): Result[seq[byte], string] =
  ## [SPEC TRANSPORT §1.3, §8.4.3.4] Deterministic CBOR for
  ## `logos.transport.open-provider-token = { ticket: bstr .size 32, proof: bstr .size 32 }`.
  if ticket.len != 32 or proof.len != OpenProviderProofLen:
    return err("open-provider-token requires 32-byte ticket and 32-byte proof")
  var m = CborValue(kind: ckMap)
  m.entries.add((cbor("proof"), cbor(@proof)))
  m.entries.add((cbor("ticket"), cbor(@ticket)))
  ok(encodeCbor(m))

proc decodeOpenProviderToken*(
    bytes: openArray[byte]
): Result[OpenProviderToken, string] =
  ## [SPEC TRANSPORT §1.3, §8.4.3.4] Strict deterministic-CBOR decoder for
  ## `logos.transport.open-provider-token`: rejects non-deterministic CBOR,
  ## unknown/missing fields, trailing bytes, or non-32-byte `ticket`/`proof`.
  let v = decodeCbor(bytes).valueOr:
    return err("open-provider-token does not decode: " & $error)
  if v.kind != ckMap or v.entries.len != 2:
    return err("open-provider-token must be a 2-entry map")
  let tOpt = v.lookup("ticket")
  let pOpt = v.lookup("proof")
  if tOpt.isNone or pOpt.isNone:
    return err("open-provider-token missing ticket or proof")
  let t = tOpt.get.getBytes.valueOr:
    return err("open-provider-token.ticket must be bstr")
  let p = pOpt.get.getBytes.valueOr:
    return err("open-provider-token.proof must be bstr")
  if t.len != 32 or p.len != OpenProviderProofLen:
    return err("open-provider-token ticket and proof must each be 32 bytes")
  ok(OpenProviderToken(ticket: t, proof: p))

proc openProviderProofContextDigest*(
    admissionBytes, exportBytes: openArray[byte],
    routeId: string,
    expectedContractRoot: Digest,
    accessBytes: openArray[byte],
    ticketDigest: Digest,
    providerChannelBinding: openArray[byte],
): Result[Digest, string] =
  ## [SPEC TRANSPORT §1.3, §8.4.3.4; PLAN-C3] Builds deterministic-CBOR
  ## `logos.transport.open-provider-proof-context` preserving exact optional
  ## field presence from `admission`, `export`, and `access`, and applies
  ## `BLAKE3-256` directly (NO commitment `hash-input` record!).
  if routeId.len == 0 or providerChannelBinding.len != ChannelBindingLen:
    return err("invalid route or provider_channel_binding")
  let admVal = decodeCbor(admissionBytes).valueOr:
    return err("invalid admission_reference CBOR: " & $error)
  let expVal = decodeCbor(exportBytes).valueOr:
    return err("invalid export_reference CBOR: " & $error)
  let accVal = decodeCbor(accessBytes).valueOr:
    return err("invalid route_access CBOR: " & $error)
  let scVal = toCbor(SchemaCommitment(schema_root: @expectedContractRoot))
  var m = CborValue(kind: ckMap)
  m.entries.add((cbor("access"), accVal))
  m.entries.add((cbor("admission"), admVal))
  m.entries.add((cbor("expected_contract"), scVal))
  m.entries.add((cbor("export"), expVal))
  m.entries.add((cbor("provider_channel_binding"), cbor(@providerChannelBinding)))
  m.entries.add((cbor("route"), cbor(routeId)))
  m.entries.add((cbor("ticket_digest"), cbor(@ticketDigest)))
  let encoded = encodeCbor(m)
  ok(blake3(encoded))

proc validateOpenAdmissionResult*(
    token: openArray[byte],
    expectedTargetRuntime: string,
    expectedExportBytes: openArray[byte],
    profile: string,
    nowWallMs: uint64,
): Result[LogosNSRuntimeControlOpenAdmissionResult, string] =
  ## [SPEC RUNTIME §9.3.9.1; TRANSPORT §3.1, §8.4.3.1; PLAN-C2]
  ## Validates the target Runtime's `open_admission_result` Hello response token:
  ## 1. Exact deterministic-CBOR `logos.runtime_control.open_admission_result`.
  ## 2. `admission.target_runtime` == authenticated target Runtime, 32-byte `admission_id`.
  ## 3. `export` == requested export (deterministic CBOR equality including optional fields).
  ## 4. `valid_until > 0` and `valid_until > nowWallMs`.
  ## 5. `PLAN-C2`: `share_control_connection == true` is ONLY valid for
  ##    `logos.remote.open.quic` — MUST be rejected for `logos.remote.open.tls-tcp`!
  if token.len == 0:
    return err("empty open_admission_result token")
  let res = LogosNSRuntimeControlOpenAdmissionResult.decode(token).valueOr:
    return err("open_admission_result does not decode: " & error)
  if res.admission.target_runtime != expectedTargetRuntime or
      res.admission.admission_id.len != 32:
    return err("open_admission_result admission reference mismatch")
  let gotExportBytes = encode(res.`export`).valueOr:
    return err("cannot encode open_admission_result.export")
  if gotExportBytes != @expectedExportBytes:
    return err("open_admission_result export does not match requested export")
  if res.valid_until == 0'u64 or res.valid_until <= nowWallMs:
    return err("open_admission_result valid_until is not in the future")
  if res.share_control_connection:
    if profile != "logos.remote.open.quic":
      return err(
        "share_control_connection: true is prohibited on " & profile &
          " (valid only on logos.remote.open.quic)"
      )
  ok(res)

{.pop.}
