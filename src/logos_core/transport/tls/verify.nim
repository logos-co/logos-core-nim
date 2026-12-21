## TRANSPORT §8.4.1 l.1229-1252; owner decision B2; G324, G325, I99: the
## tls-tcp verifier. It checks the certificates a peer presented against a
## trust snapshot (`trust.nim`) and gives the engine its `PeerCheck`:
## `expectRuntime` for a client, which knows the Runtime it must reach, and
## `anyEnrolled` for a server, which learns who called from the key.
##
## The checks run in a fixed order and the first that fails is the reason. Its
## number is the failure's `step` (G571: a listener reports it, RUN-0587):
##
## 1. accepted current time exists (G325; T l.1243, l.1252);
## 2. exactly one certificate: a direct anchor (G324; B2; T l.1244-1245);
## 3. the enrollment: no two current records hold the leaf's key, for a client
##    as for a server (G324; T l.1237-1238); as client, the expected Runtime's
##    current record is `active` (T l.1229-1231); as server, one current record
##    holds the key, and it is `active` (T l.1235-1236);
## 4. the leaf's DER SPKI is one of that record's keys (T l.1233-1234);
## 5. the leaf's DER equals the record's anchor certificate (T l.1232, l.1244);
## 6. notBefore <= now <= notAfter (T l.1243);
## 7. Key Usage, if present, permits digital signatures (T l.1246);
## 8. Extended Key Usage, if present, names the peer's role; any other purpose
##    alone, `anyExtendedKeyUsage` included, fails (T l.1247-1248);
## 9. no critical extension path validation would not process (T l.1242;
##    RFC 5280 §4.2).
##
## Proof of possession is TLS's CertificateVerify, which BoringSSL checks with
## the leaf's key (T l.1249).

{.push raises: [].}

import std/times
import results
import ./[engine, params, signing, trust, x509]

export results, trust

const TimeFloor* = 1794873600'i64
  ## [IMPL] G325: 2026-11-17T00:00:00Z. A system clock that reads earlier is
  ## not accepted current time; later steps raise the floor.

type Clock* = proc(): Result[int64, string] {.gcsafe, raises: [].}
  ## Accepted current time in POSIX seconds, or why there is none.

proc systemClock*(): Clock =
  ## G325: the system clock, refused below `TimeFloor`.
  result = proc(): Result[int64, string] {.gcsafe, raises: [].} =
    let now = getTime().toUnix()
    if now < TimeFloor:
      return err("the system clock reads before " & $TimeFloor & ", the accepted floor")
    ok(now)

func refused(step: int, reason: string): Result[PeerIdentity, PeerFailure] =
  ## A failure at `step`, whose reason names it first ("3 enrollment: ...").
  err(PeerFailure(step: step, reason: reason))

proc checkPeer*(
    t: TrustSnapshot,
    chain: seq[seq[byte]],
    peerRole: TlsRole,
    expected: string,
    now: Result[int64, string],
    profile = TlsTcpProfile,
): Result[PeerIdentity, PeerFailure] =
  ## The checks above for a peer acting as `peerRole`. `expected` is the
  ## Runtime a client must reach, "" for a server's inbound caller.
  if t == nil:
    return refused(0, "no trust snapshot")
  if now.isErr:
    return refused(1, "1 time: " & now.error)
  let at = now.get
  if chain.len != 1:
    return refused(
      2,
      "2 chain: " & $chain.len &
        " certificates; only one, a directly provisioned anchor, is accepted",
    )
  let leaf = chain[0]
  let info = readCertificate(leaf)
  if info.isErr:
    return refused(2, "2 chain: " & info.error)
  let cert = info.get
  if not cert.keyIsMlDsa65:
    return refused(2, "2 chain: end-entity public key is not ML-DSA-65")
  let holders = t.holdersOf(cert.spki, profile)
  if holders.len > 1:
    return refused(3, "3 enrollment: " & $holders.len & " Runtimes hold this key")
  var rec = TrustRecord()
  if expected.len > 0:
    let r = t.record(expected, profile)
    if r.isNone:
      return refused(3, "3 enrollment: no record for Runtime " & expected)
    rec = r.get
  else:
    if holders.len == 0:
      return refused(3, "3 enrollment: no Runtime is enrolled with this key")
    rec = holders[0]
  case rec.status
  of rsRevoked:
    return refused(3, "3 enrollment: Runtime " & rec.runtime & " is revoked")
  of rsConflicting:
    return
      refused(3, "3 enrollment: Runtime " & rec.runtime & " has conflicting records")
  of rsActive:
    discard
  if cert.spki notin rec.spkis:
    return refused(4, "4 key: not one of Runtime " & rec.runtime & "'s enrolled keys")
  let anchor = t.anchor(rec.anchor)
  if anchor.isNone or anchor.get != leaf:
    return refused(5, "5 anchor: not trust anchor " & rec.anchor & " (complete DER)")
  if at < cert.notBefore or at >= cert.notAfter:
    return refused(6, "6 validity: outside notBefore and notAfter at " & $at)
  if cert.hasKeyUsage and not cert.digitalSignature:
    return refused(7, "7 key usage: digitalSignature not permitted")
  if cert.hasExtKeyUsage:
    let allowed =
      case peerRole
      of tlsClient: cert.clientAuth
      of tlsServer: cert.serverAuth
    if not allowed:
      return refused(8, "8 extended key usage: no " & $peerRole & " purpose")
  if cert.unhandledCritical:
    return refused(9, "9 extensions: a critical extension validation does not process")
  let deadline = earliestNotAfter(chain).valueOr:
    return refused(2, "2 chain: " & error)
  ok(
    PeerIdentity(
      runtime: rec.runtime,
      revision: rec.revision,
      anchor: rec.anchor,
      spki: cert.spki,
      certDer: leaf,
      notAfter: deadline,
    )
  )

proc expectRuntime*(
    t: TrustSnapshot,
    expected: string,
    clock: Clock = systemClock(),
    profile = TlsTcpProfile,
): PeerCheck =
  ## [SPEC TRANSPORT §8.4.1] A client's check: the server must be `expected`,
  ## under its current active trust record.
  result = proc(
      chain: seq[seq[byte]], peerRole: TlsRole
  ): Result[PeerIdentity, PeerFailure] {.gcsafe, raises: [].} =
    if expected.len == 0:
      return refused(0, "no expected Runtime")
    checkPeer(t, chain, peerRole, expected, clock(), profile)

proc expectRuntimeBox*(
    box: TrustBox,
    expected: string,
    clock: Clock = systemClock(),
    profile = TlsTcpProfile,
): PeerCheck =
  ## Live-updatable variant of `expectRuntime` reading the current snapshot
  ## from `box` on each handshake.
  result = proc(
      chain: seq[seq[byte]], peerRole: TlsRole
  ): Result[PeerIdentity, PeerFailure] {.gcsafe, raises: [].} =
    if expected.len == 0:
      return refused(0, "no expected Runtime")
    let snap = if box != nil: box.snap else: nil
    checkPeer(snap, chain, peerRole, expected, clock(), profile)

proc anyEnrolled*(
    t: TrustSnapshot, clock: Clock = systemClock(), profile = TlsTcpProfile
): PeerCheck =
  ## [SPEC TRANSPORT §8.4.1] A server's check: the caller's key matches
  ## exactly one active trust record.
  result = proc(
      chain: seq[seq[byte]], peerRole: TlsRole
  ): Result[PeerIdentity, PeerFailure] {.gcsafe, raises: [].} =
    checkPeer(t, chain, peerRole, "", clock(), profile)

proc anyEnrolledBox*(
    box: TrustBox, clock: Clock = systemClock(), profile = TlsTcpProfile
): PeerCheck =
  ## Live-updatable variant of `anyEnrolled` reading the current snapshot from
  ## `box` on each handshake.
  result = proc(
      chain: seq[seq[byte]], peerRole: TlsRole
  ): Result[PeerIdentity, PeerFailure] {.gcsafe, raises: [].} =
    let snap = if box != nil: box.snap else: nil
    checkPeer(snap, chain, peerRole, "", clock(), profile)

{.pop.}
