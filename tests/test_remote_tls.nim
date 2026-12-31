## TRANSPORT §8.4.1; owner B1; I99, G323, G326, G328: the `logos.remote.tls-tcp`
## carrier's library: P-256 credentials, the signing seam, the sans-I/O engine
## and authenticated streams over loopback TCP (step 5-2b, with the fixture's
## check that pins one SPKI per Runtime id, `logos_core/testing/tls_fixtures.nim`); the
## trust snapshot and the enrollment checks, alone and through real handshakes
## (step 5-2a; G324, G325). Core's suite of the TLS library; the handshakes
## signed through logosd's control channel are the daemon's, in
## `test_remote_signing` (stepW2-X-plan §4 X0.3). The loopback echo server and
## its client are `logos_core/testing/tlsecho.nim`.

import std/[sequtils, strutils, sysrand]
import unittest2
import ./support/[realend, requirelog, tcptimes]
import results
import logos_sdk_common/base/[wipe, wipeaudit]
from logos_sdk_common/iface/outcome import ErrorCode
from ../src/logos_core/transport/io/sock import TcpOption
when defined(windows):
  from ../src/logos_core/transport/io/sock import winTcpBindListen
from ../src/logos_core/transport/framing import MinFrameLimit, prefixOf
import ../src/logos_core/transport/tls/boring
import ../src/logos_core/testing/[slowdown, tlsecho]

proc delayed(inner: Signer, ms: int): Signer =
  result = proc(
      role: TlsRole, alg: uint16, input: seq[byte]
  ): Future[SignResult] {.async: (raises: [CancelledError]), gcsafe.} =
    await sleepAsync(milliseconds(ms))
    return await inner(role, alg, input)

type SignerLog = ref object
  calls: int
  cancelled: int

proc counted(inner: Signer, log: SignerLog, ms: int): Signer =
  ## Answers after `ms`; counts calls and cancellations.
  result = proc(
      role: TlsRole, alg: uint16, input: seq[byte]
  ): Future[SignResult] {.async: (raises: [CancelledError]), gcsafe.} =
    inc log.calls
    try:
      await sleepAsync(milliseconds(ms))
    except CancelledError as x:
      inc log.cancelled
      raise x
    return await inner(role, alg, input)

proc refusing(): Signer =
  result = proc(
      role: TlsRole, alg: uint16, input: seq[byte]
  ): Future[SignResult] {.async: (raises: [CancelledError]), gcsafe.} =
    return refused()

proc silent(): Signer =
  result = proc(
      role: TlsRole, alg: uint16, input: seq[byte]
  ): Future[SignResult] {.async: (raises: [CancelledError]), gcsafe.} =
    await sleepAsync(hours(1))
    return unavailable()

let
  a = newParty(IdA)
  b = newParty(IdB)
  c = newParty(IdC)

suite "tls.credentials":
  test "[SPEC TRANSPORT §8.4] [IMPL-DECISION I99] an ML-DSA-65 key, its PKCS#8 form, a self-signed certificate, CA-issued chain, CRL and SPKI":
    let k = newMlDsa65Key().get
    let spki = k.spkiDer().get
    check spki.len > 1900 # ML-DSA-65 SPKI DER (~1974 bytes)
    var p8 = k.toPkcs8().get
    let k2 = fromPkcs8(p8).get
    check k2.spkiDer().get == spki
    check fromPkcs8(p8 & @[0'u8]).isErr # nothing after the key
    check fromPkcs8(@[1'u8, 2, 3]).isErr
    p8.setLen(0)
    let cert = k.selfSignedCertificate(
      CertificateOptions(
        commonName: IdA,
        notBefore: nowPosix(),
        notAfter: nowPosix() + 86400,
        keyUsage: "critical,digitalSignature",
        extendedKeyUsage: "clientAuth,serverAuth",
      )
    ).get
    check certificateSpki(cert).get == spki
    check certificateSpki(cert & @[0'u8]).isErr
    let info = readCertificate(cert).get
    check info.keyIsMlDsa65
    check info.sigIsMlDsa65
    let x = parseCertificate(cert).get
    let flags = X509_get_extension_flags(x)
    check (flags and EXFLAG_KUSAGE.uint32) != 0
    check (X509_get_key_usage(x) and KuDigitalSignature) != 0
    check (flags and EXFLAG_XKUSAGE.uint32) != 0
    check (X509_get_extended_key_usage(x) and XKU_SSL_CLIENT.uint32) != 0
    check (X509_get_extended_key_usage(x) and XKU_SSL_SERVER.uint32) != 0
    X509_free(x)
    # CA-issued ML-DSA-65 leaf certificate and CRL
    let caKey = newMlDsa65Key().get
    let caCert = caKey.selfSignedCertificate(
      CertificateOptions(
        commonName: "logos-test-ca",
        notBefore: nowPosix() - 60,
        notAfter: nowPosix() + 86400,
        keyUsage: "critical,keyCertSign,cRLSign",
        basicConstraints: "critical,CA:TRUE",
      )
    ).get
    let leafCert = issueCertificate(
      k,
      caKey,
      caCert,
      CertificateOptions(
        commonName: IdA,
        notBefore: nowPosix() - 60,
        notAfter: nowPosix() + 3600,
        keyUsage: "critical,digitalSignature",
        basicConstraints: "critical,CA:FALSE",
      ),
    ).get
    let leafInfo = readCertificate(leafCert).get
    check leafInfo.keyIsMlDsa65 and leafInfo.sigIsMlDsa65
    check leafInfo.spki == spki
    let crl =
      caKey.issueCrl(caCert, nowPosix() - 60, nowPosix() + 3600, @[leafCert]).get
    check verifyCrlMlDsa65(crl, caCert).isOk
    check verifyCrlMlDsa65(crl, cert).isErr
    caKey.free()
    let bad = k.selfSignedCertificate(
      CertificateOptions(commonName: "", notBefore: 0, notAfter: 1)
    )
    check bad.isErr
    k.free()
    k2.free()

  test "[SPEC TRANSPORT §8.4] [IMPL-DECISION I99] two ML-DSA-65 keys differ; classical Ed25519 and P-256 keys are refused":
    let k1 = newMlDsa65Key().get
    let k2 = newMlDsa65Key().get
    check k1.spkiDer().get != k2.spkiDer().get
    # An Ed25519 PKCS#8 key (RFC 8410 §10.3's example).
    let ed = @[
      0x30'u8, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04,
      0x22, 0x04, 0x20, 0xd4, 0xee, 0x72, 0xdb, 0xf9, 0x13, 0x58, 0x4a, 0xd5, 0xb6,
      0xd8, 0xf1, 0xf7, 0x69, 0xf8, 0xad, 0x3a, 0xfe, 0x7c, 0x28, 0xcb, 0xf1, 0xd4,
      0xfb, 0xe0, 0x97, 0xa8, 0x8f, 0x44, 0x75, 0x58, 0x42,
    ]
    check fromPkcs8(ed).error == "not an ML-DSA-65 key"
    # A classical P-256 key is also rejected fail-closed (Owner A3).
    let p256 = newClassicalP256ForTests(
      CertificateOptions(
        commonName: IdC,
        notBefore: nowPosix() - 60,
        notAfter: nowPosix() + 3600,
        keyUsage: "critical,digitalSignature",
      )
    ).get
    check fromPkcs8(p256.pkcs8).isErr
    # [CORE3B-F4] Defense-in-depth: newTlsContext rejects non-ML-DSA-65 or
    # malformed certificates fail-closed for both server and client roles.
    check newTlsContext(tlsServer, p256.cert).isErr
    check newTlsContext(tlsClient, p256.cert).isErr
    check newTlsContext(tlsServer, @[0x01'u8, 0x02, 0x03]).isErr
    check newTlsContext(tlsClient, @[0x01'u8, 0x02, 0x03]).isErr
    k1.free()
    k2.free()

suite "tls.signing":
  proc cvInput(context: string, hashLen = 32): seq[byte] =
    result = newSeqWith(64, 0x20'u8)
    for ch in context:
      result.add(byte(ch))
    result.add(0)
    result.add(newSeqWith(hashLen, 0xab'u8))

  test "[SPEC TRANSPORT §8.4] [IMPL-DECISION G323] a signer signs a TLS 1.3 ML-DSA-65 CertificateVerify input of its own role and nothing else":
    let cli = cvInput("TLS 1.3, client CertificateVerify")
    let srv = cvInput("TLS 1.3, server CertificateVerify", 48)
    check checkSignInput(tlsClient, SigAlgMlDsa65, cli).isOk
    check checkSignInput(tlsServer, SigAlgMlDsa65, srv).isOk
    check checkSignInput(tlsClient, SigAlgMlDsa65, srv).isErr
    check checkSignInput(tlsServer, SigAlgMlDsa65, cli).isErr
    check checkSignInput(tlsClient, 0x0403, cli).isErr # ecdsa_secp256r1_sha256 rejected
    check checkSignInput(tlsClient, 0x0804, cli).isErr # rsa_pss_rsae_sha256 rejected
    check checkSignInput(tlsClient, SigAlgMlDsa65, cli[0 .. ^2]).isErr
    var padded = cli
    padded[3] = 0x21
    check checkSignInput(tlsClient, SigAlgMlDsa65, padded).isErr
    var sep = cli
    sep[64 + 33] = 1
    check checkSignInput(tlsClient, SigAlgMlDsa65, sep).isErr
    check checkSignInput(tlsClient, SigAlgMlDsa65, newSeq[byte](64)).isErr

  test "[SPEC TRANSPORT §8.4] [IMPL-DECISION G323] the test signer answers for its role only, with a 3309-byte ML-DSA-65 signature":
    let sig = keySigner(a.key, tlsClient)
    let cli = cvInput("TLS 1.3, client CertificateVerify")
    let r = waitFor sig(tlsClient, SigAlgMlDsa65, cli)
    check r.status == ssSigned
    check r.signature.len == 3309
    check (waitFor sig(tlsServer, SigAlgMlDsa65, cli)).status == ssRefused
    check (waitFor sig(tlsClient, SigAlgMlDsa65, @[1'u8])).status == ssRefused

suite "tls.params":
  test "[TRN-0376] a server_name must be a DNS name valid for SNI host_name, not an IP literal":
    for good in ["example.org", "a.b-c.example", "x", "node-1.logos.example"]:
      check checkServerName(good).isOk
    for bad in [
      "",
      "127.0.0.1",
      "10.0.0.256",
      "::1",
      "[::1]",
      "a_b.example",
      "-a.example",
      "a-.example",
      "example.org.",
      "a..b",
      "é.example",
      repeat('a', 64) & ".example",
      repeat("abcdefghi.", 26) & "example",
    ]:
      check checkServerName(bad).isErr
    var cfg = defaultTlsConfig()
    check cfg.check().isOk
    cfg.frameLimit = 1024
    check cfg.check().isErr

  test "[TRN-0454] [BCP-0107] [TXT-0128] tls-tcp selects logos.remote.tls-tcp: an address naming another profile is refused":
    let base = TlsTcpAddress(host: "127.0.0.1", port: 9)
    check base.check().isOk
    var named = base
    named.profile = TlsTcpProfile
    check TlsTcpProfile == "logos.remote.tls-tcp"
    check named.check().isOk
    for other in [
      "logos.remote.quic", "logos.local.unix-stream", "logos.remote.tls-tcp "
    ]:
      var wrong = base
      wrong.profile = other
      check wrong.check().isErr

suite "tls.handshake":
  test "[SPEC TRANSPORT §8.4] [TRN-0219] [TRN-0220] [TRN-0228] [TRN-0233] mutual PQ TLS 1.3 with X25519MLKEM768 + ML-DSA-65 + 256-bit AEAD both ways; each side learns the other's Runtime; 32-byte channel binding equal at both ends and new per connection":
    let seen = Seen()
    let l = listen(b, seen, [a])
    let s1 = l.dial(a, b).get
    check s1.peer.runtime == IdB
    check s1.engine.version == 0x0304
    check s1.engine.groupId == GroupX25519MlKem768
    check s1.engine.cipherId in [CipherAes256GcmSha384, CipherChaCha20Poly1305Sha256]
    check s1.engine.peerSignatureAlgorithm == SigAlgMlDsa65
    check s1.engine.alpnSelected == ""
    check s1.roundTrip(@[1'u8, 2, 3]).get == @[1'u8, 2, 3]
    let b1 = s1.takeChannelBinding().get
    check b1.len == ChannelBindingLen
    check s1.takeChannelBinding().isErr # given once
    check seen.peers == @[IdA]
    check seen.versions == @[0x0304]
    check seen.bindings == @[b1]
    let s2 = l.dial(a, b).get
    check s2.roundTrip(@[4'u8]).get == @[4'u8]
    let b2 = s2.takeChannelBinding().get
    check b2 != b1
    check seen.bindings[1] == b2
    waitFor s1.close()
    waitFor s2.close()
    waitFor l.close()

  test "[TRN-0233] no session is offered or resumed; nothing passes before the handshake":
    let seen = Seen()
    let l = listen(b, seen, [a])
    let s = l.dial(a, b).get
    check s.roundTrip(@[9'u8]).isOk
    check s.engine.sessionsOffered == 0
    check not s.engine.sessionReused
    let s2 = l.dial(a, b).get
    check s2.roundTrip(@[9'u8]).isOk
    check not s2.engine.sessionReused
    check s2.engine.sessionsOffered == 0
    waitFor s.close()
    waitFor s2.close()
    waitFor l.close()

  test "[TRN-0219] a TLS 1.2 client and a TLS 1.2 server are refused":
    let seen = Seen()
    let l = listen(b, seen, [a])
    let old =
      newTlsContextForTests(tlsClient, a.cert, maxVersion = TLS1_2_VERSION.uint16).get
    let r = l.dial(a, b, ctx = old)
    check r.isErr
    check waitUntil(
      proc(): bool =
        l.failedHandshakes == 1,
      2000,
    )
    check "UNSUPPORTED_PROTOCOL" in l.lastFailure
    check "PROTOCOL_VERSION" in r.error
    check seen.peers.len == 0
    waitFor l.close()
    old.free()
    let oldServer =
      newTlsContextForTests(tlsServer, b.cert, maxVersion = TLS1_2_VERSION.uint16).get
    let seen2 = Seen()
    let l2 = listen(b, seen2, [a], ctx = oldServer)
    let r2 = l2.dial(a, b)
    check r2.isErr
    check "PROTOCOL_VERSION" in r2.error
    check seen2.peers.len == 0
    waitFor l2.close()
    oldServer.free()

  test "[TRN-0220] [IMPL-DECISION G328] a client with no certificate is refused: the server reads nothing, the client's first read fails":
    let seen = Seen()
    let l = listen(b, seen, [a])
    let bare = newTlsContextForTests(tlsClient, @[], withCertificate = false).get
    let r = l.dial(a, b, ctx = bare)
    if r.isOk:
      # TLS 1.3: the client finishes before the server has checked it (G328).
      let f = waitFor r.get.readFrame()
      check f.isErr
      waitFor r.get.close()
    check waitUntil(
      proc(): bool =
        l.failedHandshakes == 1,
      2000,
    )
    check "PEER_DID_NOT_RETURN_A_CERTIFICATE" in l.lastFailure
    check seen.peers.len == 0
    waitFor l.close()
    bare.free()

  test "[TRN-0221] [IMPL-DECISION G328] a client whose key the server's check refuses gets no stream: its frames are never read":
    let seen = Seen()
    let l = listen(b, seen, [a])
    let r = l.dial(c, b)
    if r.isOk:
      discard waitFor r.get.writeFrame(@[1'u8, 2])
      let f = waitFor r.get.readFrame()
      check f.isErr
      waitFor r.get.close()
    check waitUntil(
      proc(): bool =
        l.failedHandshakes == 1,
      2000,
    )
    check "not pinned" in l.lastFailure
    check seen.peers.len == 0
    check seen.frames == 0
    waitFor l.close()

  test "[TRN-0221] [IMPL-DECISION G328] a server sends no Transport data before its check passed":
    let seen = Seen()
    let speaksFirst: StreamHandler = proc(
        s: TlsStream
    ): Future[void] {.async: (raises: []), gcsafe.} =
      inc seen.frames
      try:
        discard await s.writeFrame(@[7'u8])
        discard await s.readFrame()
      except CancelledError:
        discard
    let l = serve(
      "127.0.0.1",
      0,
      serverContext(b),
      pinnedCheck([a]),
      keySigner(b.key, tlsServer),
      fastConfig(10_000 * Slow),
      speaksFirst,
    ).get
    # refused: the handler never runs and the client's first read is a failure
    let refused = l.dial(c, b)
    if refused.isOk:
      check (waitFor refused.get.readFrame()).isErr
      waitFor refused.get.close()
    check waitUntil(
      proc(): bool =
        l.failedHandshakes == 1,
      2000,
    )
    check seen.frames == 0
    # accepted: the same handler speaks first
    let s = l.dial(a, b).get
    let f = waitFor s.readFrame()
    check f.isOk and f.get.isSome and f.get.get.body == @[7'u8]
    check seen.frames == 1
    waitFor s.close()
    waitFor l.close()

  test "[TRN-0222] the client refuses a server its check does not accept":
    let seen = Seen()
    let l = listen(c, seen, [a])
    let r = l.dial(a, b) # expects b, meets c
    check r.isErr
    check "not pinned" in r.error
    check waitUntil(
      proc(): bool =
        l.failedHandshakes == 1,
      2000,
    )
    check seen.peers.len == 0
    waitFor l.close()

  test "[TRN-0376] SNI host_name is sent when the address names a server_name, and not otherwise; an IP literal is refused before connecting":
    let seen = Seen()
    let l = listen(b, seen, [a])
    let s1 = l.dial(a, b, serverName = "node-b.logos.example").get
    check s1.roundTrip(@[1'u8]).isOk
    let s2 = l.dial(a, b).get
    check s2.roundTrip(@[1'u8]).isOk
    check seen.sni == @["node-b.logos.example", ""]
    let ip = l.dial(a, b, serverName = "127.0.0.1")
    check ip.isErr
    check "IP literal" in ip.error
    check l.dial(a, b, serverName = "bad_name.example").isErr
    check seen.peers.len == 2
    waitFor s1.close()
    waitFor s2.close()
    waitFor l.close()

  test "[TRN-0399] tls-tcp negotiates no ALPN: neither end selects a protocol":
    let seen = Seen()
    let l = listen(b, seen, [a])
    let s = l.dial(a, b).get
    check s.roundTrip(@[1'u8]).isOk
    check s.engine.alpnSelected == ""
    check seen.alpn == @[""]
    waitFor s.close()
    waitFor l.close()

  test "[TRN-0454] [TRN-0448] [TRN-0449] [TRN-0450] [TRN-0451] [TRN-0452] [TRN-0453] [TXT-0128] a client refuses an address whose profile tls-tcp does not select, before connecting; the selected one connects":
    let seen = Seen()
    let l = listen(b, seen, [a])
    var address = l.addressOf()
    address.profile = "logos.remote.quic"
    let r = waitFor connect(
      address,
      clientContext(a),
      expectCheck(b),
      keySigner(a.key, tlsClient),
      fastConfig(10_000 * Slow),
    )
    check r.isErr
    if r.isErr:
      check "profile" in r.error
    address.profile = TlsTcpProfile
    let s = waitFor connect(
      address,
      clientContext(a),
      expectCheck(b),
      keySigner(a.key, tlsClient),
      fastConfig(10_000 * Slow),
    )
    check s.isOk
    if s.isOk:
      check s.get.roundTrip(@[2'u8]).isOk
      waitFor s.get.close()
    check seen.peers == @[IdA]
    check l.failedHandshakes == 0
    waitFor l.close()

suite "tls.streams":
  test "[IMPL-DECISION I99] frames up to 1 MiB pass through the read bound in order; close_notify is a clean end":
    let seen = Seen()
    let l = listen(b, seen, [a])
    let s = l.dial(a, b).get
    var big = newSeq[byte](1024 * 1024)
    for i in 0 ..< big.len:
      big[i] = byte(i mod 251)
    check s.roundTrip(big).get == big
    for i in 0 ..< 20:
      check (waitFor s.writeFrame(@[byte(i)])).isOk
    for i in 0 ..< 20:
      check (waitFor s.readFrame()).get.get.body == @[byte(i)]
    waitFor s.close()
    check waitUntil(
      proc(): bool =
        l.registry.len == 0,
      2000,
    )
    check seen.readErrors.len == 0
    waitFor l.close()

  test "[IMPL-DECISION I99] a frame over the limit is refused by the sender, and by the receiver when it is declared":
    let seen = Seen()
    let l = listen(b, seen, [a])
    let s = l.dial(a, b).get
    let tooBig = newSeq[byte](int(defaultTlsConfig().peerFrameLimit) + 1)
    check (waitFor s.writeFrame(tooBig)).isErr
    # A declared length over the receiver's limit, written below the framing.
    check s.engine.writeApp([0xff'u8, 0xff, 0xff, 0xff]).isOk
    discard waitFor s.writeFrame(@[1'u8])
    check waitUntil(
      proc(): bool =
        seen.readErrors.len == 1,
      2000,
    )
    check "over the limit" in seen.readErrors[0]
    waitFor s.close()
    waitFor l.close()

  test "[TRN-0054] [TRN-0055] [TRN-0199] a length prefix over the limit: the frame before it is delivered, then INVALID_PARAMS goes back, nothing after it, and the connection is closed":
    let seen = Seen()
    let l = listen(b, seen, [a])
    let s = l.dial(a, b).get
    # One record: a frame of one byte, then the prefix alone.
    check s.engine.writeApp(@[0'u8, 0, 0, 1, 7] & @(prefixOf(MinFrameLimit + 1))).isOk
    discard waitFor s.writeFrame(@[1'u8])
    let back = waitFor s.readFrame()
    check back.isOk and back.get.isSome and
      back.get.get.body == protocolErrorBody(ecInvalidParams)
    let last = waitFor s.readFrame()
    check last.isOk and last.get.isNone # close_notify
    check seen.frames == 1 # whose echo was refused
    waitFor s.close()
    waitFor l.close()

  test "[IMPL-DECISION I99] a transport that ends without close_notify is an error, not an end":
    let seen = Seen()
    let l = listen(b, seen, [a])
    let s = l.dial(a, b).get
    check s.roundTrip(@[7'u8]).isOk
    waitFor s.abortForTests()
    check waitUntil(
      proc(): bool =
        seen.readErrors.len == 1,
      2000,
    )
    check "close_notify" in seen.readErrors[0] or "ended" in seen.readErrors[0]
    waitFor l.close()

  test "[IMPL-DECISION I99] closing a stream whose reader the read bound holds back does not wait out closeWaitMs":
    let seen = Seen()
    let l = listen(b, seen, [a])
    var cfg = fastConfig(10_000 * Slow)
    cfg.readBound = 32 * 1024
    cfg.closeWaitMs = 10_000
    let bound = cfg.readBound
    let s = l.dial(a, b, config = cfg).get
    # The echo comes back unread, so the reader stops at the bound.
    check (waitFor s.writeFrame(newSeq[byte](256 * 1024))).isOk
    check waitUntil(
      proc(): bool =
        s.engine.inputBuffered >= bound,
      5000,
    )
    let t0 = Moment.now()
    waitFor s.close()
    check Moment.now() - t0 < milliseconds(5000)
    waitFor l.close()

  test "[TRN-0462] [TRN-0463] [TRN-0465] [RUN-1261] [RUN-1262] closePeer closes every stream of one Runtime and no other":
    let seen = Seen()
    let l = listen(b, seen, [a, c])
    let a1 = l.dial(a, b).get
    let a2 = l.dial(a, b).get
    let c1 = l.dial(c, b).get
    for s in [a1, a2, c1]:
      check s.roundTrip(@[1'u8]).isOk
    check l.registry.len == 3
    check (waitFor l.registry.closePeer(IdA)) == 2
    check l.registry.len == 1
    for s in [a1, a2]:
      let f = waitFor s.readFrame()
      check f.isErr or f.get.isNone
    check c1.roundTrip(@[2'u8]).isOk
    waitFor a1.close()
    waitFor a2.close()
    waitFor c1.close()
    waitFor l.close()

suite "tls.signing seam":
  test "[IMPL-DECISION G323] signatures answered later by another task complete the handshake on both sides":
    let seen = Seen()
    let l = listen(b, seen, [a], signer = delayed(keySigner(b.key, tlsServer), 30))
    let s = l.dial(a, b, signer = delayed(keySigner(a.key, tlsClient), 30)).get
    check s.roundTrip(@[5'u8]).isOk
    check seen.peers == @[IdA]
    waitFor s.close()
    waitFor l.close()

  test "[IMPL-DECISION G323] a refused signature fails the handshake closed, on either side":
    let seen = Seen()
    let l = listen(b, seen, [a], signer = refusing())
    let r = l.dial(a, b)
    check r.isErr
    check waitUntil(
      proc(): bool =
        l.failedHandshakes == 1,
      2000,
    )
    check "refused" in l.lastFailure
    waitFor l.close()
    let seen2 = Seen()
    let l2 = listen(b, seen2, [a])
    let r2 = l2.dial(a, b, signer = refusing())
    check r2.isErr
    check "refused" in r2.error
    check waitUntil(
      proc(): bool =
        l2.failedHandshakes == 1,
      2000,
    )
    check seen2.peers.len == 0
    waitFor l2.close()

  test "[IMPL-DECISION I99] a signer that never answers meets the handshake deadline; a cancelled handshake drops its signature and the signer serves the next":
    let seen = Seen()
    let l = listen(b, seen, [a])
    let t0 = Moment.now()
    let r = l.dial(a, b, signer = silent(), config = fastConfig(300))
    check r.isErr
    check "300 ms" in r.error
    check Moment.now() - t0 < milliseconds(300 + 2000 * Slow)
    let log = SignerLog()
    let slow = counted(keySigner(a.key, tlsClient), log, 200)
    let cctx = clientContext(a)
    let fut =
      connect(l.addressOf(), cctx, expectCheck(b), slow, fastConfig(10_000 * Slow))
    check waitUntil(
      proc(): bool =
        log.calls == 1,
      2000,
    )
    waitFor fut.cancelAndWait()
    check log.cancelled == 1
    let s = l.dial(a, b, signer = slow, ctx = cctx).get
    check s.roundTrip(@[1'u8]).isOk
    check log.calls == 2
    waitFor s.close()
    waitFor l.close()

  test "[IMPL-DECISION I99] 32 handshakes with slow signers run at once without blocking the event loop":
    let seen = Seen()
    let l = listen(b, seen, [a], signer = delayed(keySigner(b.key, tlsServer), 50))
    let cctx = clientContext(a)
    let sig = delayed(keySigner(a.key, tlsClient), 50)
    var ticking = true
    var maxGap = ZeroDuration
    proc ticker() {.async: (raises: []).} =
      var last = Moment.now()
      while ticking:
        try:
          await sleepAsync(milliseconds(1))
        except CancelledError:
          return
        let now = Moment.now()
        maxGap = max(maxGap, now - last)
        last = now

    let t = ticker()
    let t0 = Moment.now()
    var futs: seq[Future[Result[TlsStream, string]].Raising([CancelledError])] = @[]
    for i in 0 ..< 32:
      futs.add(
        connect(l.addressOf(), cctx, expectCheck(b), sig, fastConfig(10_000 * Slow))
      )
    var streams: seq[TlsStream] = @[]
    for f in futs:
      let r = waitFor f
      check r.isOk
      if r.isOk:
        streams.add(r.get)
    let wall = Moment.now() - t0
    ticking = false
    waitFor t
    check streams.len == 32
    # Serially the signatures alone would take 32 × 100 ms.
    check wall < milliseconds(3200 * Slow)
    check maxGap < milliseconds(250 * Slow)
    for s in streams:
      waitFor s.close()
    waitFor l.close()

  test "[IMPL-DECISION I99] past the connection bound a connection is closed at once, unread, until one ends":
    let seen = Seen()
    var cfg = fastConfig(10_000 * Slow)
    cfg.maxHandshakes = 2
    cfg.maxConnections = 2
    let l = listen(b, seen, [a], config = cfg)
    let s1 = l.dial(a, b).get
    let s2 = l.dial(a, b).get
    check s1.roundTrip(@[1'u8]).isOk
    check s2.roundTrip(@[2'u8]).isOk
    check l.connectionsHeld == 2
    check l.handshakesInProgress == 0
    let third = waitFor connect(initTAddress("127.0.0.1", Port(l.localPort)))
    check waitUntil(
      proc(): bool =
        l.refusedOverBound == 1,
      2000,
    )
    var buf: array[16, byte]
    let n =
      try:
        waitFor third.readOnce(addr buf[0], buf.len)
      except CatchableError:
        0
    check n == 0
    waitFor third.closeWait()
    waitFor s1.close()
    check waitUntil(
      proc(): bool =
        l.connectionsHeld == 1,
      2000,
    )
    let s3 = l.dial(a, b).get
    check s3.roundTrip(@[3'u8]).isOk
    waitFor s2.close()
    waitFor s3.close()
    waitFor l.close()

  test "[IMPL-DECISION I99] a limit below the handshake bound is refused":
    var cfg = fastConfig()
    cfg.maxConnections = cfg.maxHandshakes - 1
    check cfg.check().isErr
    cfg = fastConfig()
    cfg.writeBound = 1024
    check cfg.check().isErr

  test "[IMPL-DECISION G1353] the times by which a peer that no longer answers is found keep their ranges":
    check defaultTlsConfig().check().isOk
    for field in 0 .. 3:
      let (lo, hi) =
        if field == 3:
          (1, 20)
        else:
          (1_000, 600_000)
      for value in [lo - 1, lo, hi, hi + 1]:
        checkpoint($field & ": " & $value)
        var cfg = fastConfig()
        case field
        of 0:
          cfg.keepAliveIdleMs = value
        of 1:
          cfg.keepAliveIntervalMs = value
        of 2:
          cfg.unacknowledgedMs = value
        else:
          cfg.keepAliveProbes = value
        check cfg.check().isOk == (value in lo .. hi)

  test "[SPEC TRANSPORT §8.4.3.1] [IMPL-DECISION G1353] keepAlive and limitUnacknowledged set the configured times on the socket of either end, in whole seconds rounded up; an option that the system refuses is named once a process, and the connection goes on":
    var cfg = fastConfig(10_000 * Slow)
    cfg.keepAliveIdleMs = 20_001
    cfg.keepAliveIntervalMs = 7_000
    cfg.keepAliveProbes = 4
    cfg.unacknowledgedMs = 44_000
    var served: TlsStream
    let handler: StreamHandler = proc(
        s: TlsStream
    ): Future[void] {.async: (raises: []), gcsafe.} =
      {.cast(gcsafe).}:
        served = s
      await echoHandler(Seen())(s)
    let l =
      when defined(windows): # as a remote listener process: on an adopted socket
        var fd: cint
        var port: uint16
        doAssert winTcpBindListen("127.0.0.1", 0, 16, addr fd, addr port) == 0
        serveAdopted(
          fd,
          serverContext(b),
          pinnedCheck([a]),
          keySigner(b.key, tlsServer),
          cfg,
          handler,
        ).get
      else:
        serve(
          "127.0.0.1",
          0,
          serverContext(b),
          pinnedCheck([a]),
          keySigner(b.key, tlsServer),
          cfg,
          handler,
        ).get
    let s = l.dial(a, b, config = cfg).get
    check s.roundTrip(@[1'u8]).isOk
    let ends = tcpEnds(l.localPort)
    check ends.len == 2
    for e in ends:
      check not timesOf(e.fd).on
    for x in [s, served]:
      check x.keepAlive().len == 0
    for e in ends:
      checkpoint(if e.accepted: "the listener's end" else: "the dialling end")
      let t = timesOf(e.fd)
      check t.on
      check (t.idleS, t.intervalS, t.probes) == (21, 7, 4)
    for x in [s, served]:
      check x.limitUnacknowledged().len == 0
    for e in ends:
      check timesOf(e.fd) == (true, 21, 7, 4, 44_000)
    refuseTcpOptionForTests(Opt.some(tcKeepIdle))
    let said = s.keepAlive()
    check said.len == 1 and "TCP_KEEPIDLE" in said[0]
    check served.keepAlive().len == 0
    refuseTcpOptionForTests(Opt.none(TcpOption))
    check s.roundTrip(@[2'u8]).isOk
    waitFor s.close()
    check s.keepAlive().len == 0 # its descriptor may be another's
    waitFor l.close()

  test "[IMPL-DECISION I99] output past the write bound is refused with nothing sealed, and the stream stays usable":
    let hold = newAsyncEvent()
    let quiet: StreamHandler = proc(
        s: TlsStream
    ): Future[void] {.async: (raises: []), gcsafe.} =
      # Reads nothing until released, so the sender's output backs up.
      try:
        await hold.wait()
        while true:
          let f = await s.readFrame()
          if f.isErr or f.get.isNone:
            return
      except CancelledError:
        discard
    var cfg = fastConfig(10_000 * Slow)
    cfg.writeBound = 64 * 1024
    let l = serve(
      "127.0.0.1",
      0,
      serverContext(b),
      pinnedCheck([a]),
      keySigner(b.key, tlsServer),
      cfg,
      quiet,
    ).get
    let s = l.dial(a, b, config = cfg).get
    let body = newSeq[byte](32 * 1024)
    var pending: seq[Future[Result[void, string]].Raising([CancelledError])] = @[]
    var refusal = ""
    for i in 0 ..< 4096:
      let w = s.writeFrame(body)
      if w.finished and w.value.isErr:
        refusal = w.value.error
        break
      pending.add(w)
    require refusal.startsWith("output bound")
    # the bound, plus each record's header and tag
    check s.outputRetained <= cfg.writeBound + cfg.writeBound div 256
    let before = s.outputRetained
    check (waitFor s.writeFrame(body)).isErr
    check s.outputRetained == before
    hold.fire()
    for w in pending:
      check (waitFor w).isOk
    check s.outputRetained == 0
    check (waitFor s.writeFrame(body)).isOk
    waitFor s.close()
    waitFor l.close()

  test "[IMPL-DECISION I99] when a stream ends, every write still waiting its turn fails: no frame that was never sent is reported as sent":
    let hold = newAsyncEvent()
    let quiet: StreamHandler = proc(
        s: TlsStream
    ): Future[void] {.async: (raises: []), gcsafe.} =
      try:
        await hold.wait()
      except CancelledError:
        discard
    let l = serve(
      "127.0.0.1",
      0,
      serverContext(b),
      pinnedCheck([a]),
      keySigner(b.key, tlsServer),
      fastConfig(10_000 * Slow),
      quiet,
    ).get
    let s = l.dial(a, b).get
    # More than the sockets' buffers take, then many small frames behind it.
    var waiting = @[s.writeFrame(newSeq[byte](15 * 1024 * 1024))]
    for _ in 0 ..< 60:
      waiting.add(s.writeFrame(@[1'u8]))
    waitFor sleepAsync(milliseconds(200))
    check waiting.countIt(it.finished) == 0
    waitFor s.abortForTests()
    check waiting.countIt((waitFor it).isOk) == 0
    hold.fire()
    waitFor l.close()

  test "[IMPL-DECISION I99] past the handshake bound a connection is closed at once, unread":
    let seen = Seen()
    var cfg = fastConfig(10_000 * Slow)
    cfg.maxHandshakes = 2
    let l = listen(b, seen, [a], config = cfg)
    var idle: seq[StreamTransport] = @[]
    for i in 0 ..< 2:
      idle.add(waitFor connect(initTAddress("127.0.0.1", Port(l.localPort))))
    check waitUntil(
      proc(): bool =
        l.handshakesInProgress == 2,
      2000,
    )
    let third = waitFor connect(initTAddress("127.0.0.1", Port(l.localPort)))
    check waitUntil(
      proc(): bool =
        l.refusedOverBound == 1,
      2000,
    )
    var buf: array[16, byte]
    let n =
      try:
        waitFor third.readOnce(addr buf[0], buf.len)
      except CatchableError:
        0
    check n == 0
    for t in idle & @[third]:
      waitFor t.closeWait()
    check waitUntil(
      proc(): bool =
        l.handshakesInProgress == 0,
      2000,
    )
    let s = l.dial(a, b).get
    check s.roundTrip(@[1'u8]).isOk
    waitFor s.close()
    waitFor l.close()

# Step 5-2a: the trust snapshot and the enrollment checks ---------------------------------

proc uuid(n: int): string =
  ## A lowercase UUIDv4 for party `n`.
  "00000000-0000-4000-8000-" & align($n, 12, '0')

let
  now = nowPosix()
  clock = fixedClock(now)
  eServer = newParty(uuid(1), extendedKeyUsage = "serverAuth")
  eClient = newParty(uuid(2), extendedKeyUsage = "clientAuth")
  eAny = newParty(uuid(3), extendedKeyUsage = "anyExtendedKeyUsage")
  eBoth = newParty(uuid(4), extendedKeyUsage = "clientAuth,serverAuth")
  kuEnc = newParty(uuid(5), keyUsage = "critical,keyEncipherment")
  expired = newParty(uuid(6), notBefore = now - 2 * 86400, notAfter = now - 86400)
  future = newParty(uuid(7), notBefore = now + 86400, notAfter = now + 2 * 86400)
  noKu = newParty(uuid(8), keyUsage = "")
  expiredKuEnc = newParty(
    uuid(9),
    keyUsage = "critical,keyEncipherment",
    notBefore = now - 2 * 86400,
    notAfter = now - 86400,
  )
  oddParties =
    [eServer, eClient, eAny, eBoth, kuEnc, expired, future, noKu, expiredKuEnc]

proc verdict(
    t: TrustSnapshot, p: Party, role: TlsRole, expected: string, cert: seq[byte] = @[]
): Result[PeerIdentity, PeerFailure] =
  checkPeer(t, @[(if cert.len > 0: cert else: p.cert)], role, expected, clock())

proc reason(r: Result[PeerIdentity, PeerFailure]): string =
  ## The failure's reason; a reason names its step first, and that is the step
  ## the failure carries (G571).
  if r.isOk:
    return "ok"
  let f = r.error
  if f.step > 0:
    doAssert f.reason.startsWith($f.step & " "), f.reason
  else:
    doAssert f.reason[0] notin {'0' .. '9'}, f.reason
  f.reason

suite "tls.trust":
  test "[IMPL-DECISION I99] Runtime ids are lowercase UUIDv4 (RUNTIME l.2593); the snapshot refuses malformed protected input":
    check isRuntimeId(IdA)
    check isRuntimeId(uuid(1))
    for bad in [
      "", IdA.toUpperAscii, "0b6f3c3e-9d0f-1c1a-8f43-7a8f2b9b1a01",
      "0b6f3c3e-9d0f-4c1a-7f43-7a8f2b9b1a01", "0b6f3c3e9d0f4c1a8f437a8f2b9b1a01",
      "0b6f3c3e-9d0f-4c1a-8f43-7a8f2b9b1a0g",
    ]:
      check not isRuntimeId(bad)
    let anchors = @[(a.anchorId, a.cert)]
    check newTrustSnapshot(1, anchors, [activeRecord(a)]).isOk
    var upper = activeRecord(a)
    upper.runtime = IdA.toUpperAscii
    check newTrustSnapshot(1, anchors, [upper]).isErr
    # [IMPL-DECISION G408] A record whose anchor was withdrawn is kept, and
    # fails closed at step 5.
    var unknownAnchor = activeRecord(a)
    unknownAnchor.anchor = "nope"
    let withdrawn = newTrustSnapshot(1, anchors, [unknownAnchor])
    check withdrawn.isOk
    check verdict(withdrawn.get, a, tlsServer, IdA).reason ==
      "5 anchor: not trust anchor nope (complete DER)"
    check newTrustSnapshot(
      1, anchors, [activeRecord(a, keys = @[a.spki, b.spki, c.spki])]
    ).isErr
    check newTrustSnapshot(1, anchors, [activeRecord(a, keys = @[a.spki, a.spki])]).isErr
    check newTrustSnapshot(1, anchors, [activeRecord(a), activeRecord(a, 2)]).isErr
    check newTrustSnapshot(1, anchors & anchors, [activeRecord(a)]).isErr
    let t =
      newTrustSnapshot(3, anchors, [activeRecord(a, keys = @[a.spki, b.spki])]).get
    check t.anchorRevision == 3
    check t.holdersOf(b.spki).len == 1

  test "[TRN-0460] [TRN-0461] a presented credential creates or alters nothing: an unknown key fails, again, and the snapshot is unchanged":
    let t = enrolled([a, b])
    let before = (t.anchorCount, t.recordCount)
    for i in 0 ..< 3:
      check verdict(t, c, tlsClient, "").reason.startsWith("3 enrollment")
      check verdict(t, c, tlsServer, IdC).reason.startsWith("3 enrollment")
    check (t.anchorCount, t.recordCount) == before
    check t.record(IdC).isNone
    check t.holdersOf(c.spki).len == 0

suite "tls.verify":
  test "[TRN-0223] [TRN-0224] [TRN-0225] [TRN-0374] [IMPL-DECISION G324] the expected Runtime's active record, or the one record that holds an inbound key; the direct anchor passes on its active status":
    let t = enrolled([a, b])
    let toB = verdict(t, b, tlsServer, IdB)
    check toB.isOk
    check toB.get.runtime == IdB
    check toB.get.revision == 1
    check toB.get.anchor == b.anchorId
    check toB.get.spki == b.spki
    check toB.get.certDer == b.cert
    check toB.get.notAfter > now
    let fromA = verdict(t, a, tlsClient, "")
    check fromA.isOk
    check fromA.get.runtime == IdA
    # another Runtime's certificate for the expected one
    check verdict(t, a, tlsServer, IdB).reason.startsWith("4 key")

  test "[TRN-0375] [IMPL-DECISION G325] no accepted current time fails first; the system clock is accepted only at or past the floor":
    let t = enrolled([a])
    check checkPeer(t, @[a.cert], tlsClient, "", noClock()()).reason.startsWith(
      "1 time"
    )
    check checkPeer(t, @[], tlsClient, "", noClock()()).reason.startsWith("1 time")
    let sys = systemClock()()
    check sys.isOk
    check sys.get >= TimeFloor

  test "[TRN-0224] [TRN-0370] [TRN-0374] [TRN-0375] [IMPL-DECISION G324] one certificate, the direct anchor: a chain, a re-issued certificate for the same key or no certificate fails":
    let t = enrolled([a, b])
    check checkPeer(t, @[a.cert, b.cert], tlsClient, "", clock()).reason.startsWith(
      "2 chain"
    )
    check checkPeer(t, @[], tlsClient, "", clock()).reason.startsWith("2 chain")
    check checkPeer(t, @[@[1'u8, 2, 3]], tlsClient, "", clock()).reason.startsWith(
      "2 chain"
    )
    let reissued = a.key.selfSignedCertificate(
      CertificateOptions(
        commonName: IdA,
        notBefore: now - 3600,
        notAfter: now + 86400,
        keyUsage: ServerKu,
      )
    ).get
    check certificateSpki(reissued).get == a.spki
    check verdict(t, a, tlsClient, "", reissued).reason.startsWith("5 anchor")
    check verdict(t, a, tlsServer, IdA, reissued).reason.startsWith("5 anchor")

  test "[TRN-0226] [RUN-1253] [RUN-1256] no match, several Runtimes, a conflicting, revoked or stale enrollment: each fails authentication":
    # inbound: no record holds the key
    check verdict(enrolled([a]), b, tlsClient, "").reason.startsWith("3 enrollment: no")
    # inbound: two Runtimes hold the key
    let two =
      snapshotOf([a, b], [activeRecord(a), activeRecord(b, keys = @[b.spki, a.spki])])
    check verdict(two, a, tlsClient, "").reason ==
      "3 enrollment: 2 Runtimes hold this key"
    # conflicting: inbound by key, outbound by name
    let conflict = snapshotOf(
      [a, b],
      [
        activeRecord(a),
        TrustRecord(
          runtime: IdB, revision: 4, status: rsConflicting, spkis: @[b.spki, c.spki]
        ),
      ],
    )
    check verdict(conflict, b, tlsClient, "").reason.contains("conflicting")
    check verdict(conflict, c, tlsClient, "").reason.contains("conflicting")
    check verdict(conflict, b, tlsServer, IdB).reason.contains("conflicting")
    check verdict(conflict, a, tlsClient, "").isOk
    # revoked: outbound by name; inbound its key is held by no active record
    let revoked = snapshotOf(
      [a, b],
      [activeRecord(a), TrustRecord(runtime: IdB, revision: 5, status: rsRevoked)],
    )
    check verdict(revoked, b, tlsServer, IdB).reason.contains("revoked")
    check verdict(revoked, b, tlsClient, "").reason.startsWith("3 enrollment: no")
    # stale: only the current revision reaches the snapshot; its new key
    # replaced the old one
    let rotated = snapshotOf([a, c], [activeRecord(a, 2, keys = @[c.spki])])
    check verdict(rotated, a, tlsServer, IdA).reason.startsWith("4 key")
    check verdict(rotated, a, tlsClient, "").reason.startsWith("3 enrollment")

  test "[TRN-0226] [IMPL-DECISION G324] a caller also refuses a target whose key another Runtime's current record holds":
    let two =
      snapshotOf([a, b], [activeRecord(a), activeRecord(b, keys = @[b.spki, a.spki])])
    check verdict(two, a, tlsServer, IdA).reason ==
      "3 enrollment: 2 Runtimes hold this key"
    let conflicting = snapshotOf(
      [a],
      [
        activeRecord(a),
        TrustRecord(runtime: IdB, revision: 4, status: rsConflicting, spkis: @[a.spki]),
      ],
    )
    check verdict(conflicting, a, tlsServer, IdA).reason ==
      "3 enrollment: 2 Runtimes hold this key"
    # a revoked record names no key, so it holds none
    let revoked = snapshotOf(
      [a], [activeRecord(a), TrustRecord(runtime: IdB, revision: 5, status: rsRevoked)]
    )
    check verdict(revoked, a, tlsServer, IdA).isOk

  test "[TRN-0371] the validity period at accepted current time, also for the direct anchor":
    let t = enrolled(oddParties)
    check verdict(t, expired, tlsClient, "").reason.startsWith("6 validity")
    check verdict(t, future, tlsServer, future.id).reason.startsWith("6 validity")
    check checkPeer(
      t, @[expired.cert], tlsClient, "", fixedClock(now - 2 * 86400 + 60)()
    ).isOk

  test "[TRN-0372] Key Usage, when present, must permit digital signatures":
    let t = enrolled(oddParties)
    check verdict(t, kuEnc, tlsClient, "").reason.startsWith("7 key usage")
    check verdict(t, noKu, tlsClient, "").isOk

  test "[TRN-0373] Extended Key Usage, when present, must name the role; anyExtendedKeyUsage alone does not":
    let t = enrolled(oddParties)
    check verdict(t, eServer, tlsServer, eServer.id).isOk
    check verdict(t, eServer, tlsClient, "").reason.startsWith("8 extended key usage")
    check verdict(t, eClient, tlsClient, "").isOk
    check verdict(t, eClient, tlsServer, eClient.id).reason.startsWith("8")
    check verdict(t, eAny, tlsClient, "").reason.startsWith("8")
    check verdict(t, eAny, tlsServer, eAny.id).reason.startsWith("8")
    check verdict(t, eBoth, tlsClient, "").isOk
    check verdict(t, eBoth, tlsServer, eBoth.id).isOk

  test "[TRN-0370] [IMPL-DECISION G324] a critical extension path validation would not process fails":
    let odd = withCriticalExtension(c)
    let t = snapshotOf([c], [activeRecord(c)])
    let t2 = newTrustSnapshot(1, @[(c.anchorId, odd)], [activeRecord(c)]).get
    check checkPeer(t2, @[odd], tlsClient, "", clock()).reason.startsWith(
      "9 extensions"
    )
    check verdict(t, c, tlsClient, "").isOk

  test "[IMPL-DECISION G324] the first failing check is the one reported":
    let t = enrolled(oddParties)
    # expired and without digitalSignature: validity (6) comes before key usage (7)
    check verdict(t, expiredKuEnc, tlsClient, "").reason.startsWith("6 validity")
    # a stranger's chain of two: the chain (2) comes before the enrollment (3)
    check checkPeer(t, @[c.cert, c.cert], tlsClient, "", clock()).reason.startsWith(
      "2 chain"
    )

suite "tls.enrollment handshakes":
  test "[TRN-0221] [TRN-0222] [TRN-0223] [TRN-0225] both ends authenticate through their enrollments before any Transport data":
    let t = enrolled([a, b])
    let seen = Seen()
    let l = listen(b, seen, [], check = anyEnrolled(t, clock))
    let s = l.dial(a, b, check = expectRuntime(t, IdB, clock)).get
    check s.peer.runtime == IdB
    check s.peer.revision == 1
    check s.peer.anchor == b.anchorId
    check s.peer.spki == b.spki
    check s.peer.certDer == b.cert
    check s.peer.notAfter > nowPosix()
    check s.roundTrip(@[3'u8]).get == @[3'u8]
    check seen.peers == @[IdA]
    waitFor s.close()
    waitFor l.close()

  test "[TRN-0222] the caller refuses a target that is not the Runtime it named":
    let t = enrolled([a, b, c])
    let seen = Seen()
    let l = listen(c, seen, [], check = anyEnrolled(t, clock))
    let r = l.dial(a, c, check = expectRuntime(t, IdB, clock))
    check r.isErr
    check "4 key" in r.error
    check waitUntil(
      proc(): bool =
        l.failedHandshakes == 1,
      2000,
    )
    check seen.peers.len == 0
    waitFor l.close()

  test "[TRN-0221] [TRN-0226] an unenrolled, revoked or conflicting caller is refused and closed; its frames are never read":
    let cases = [
      ("unenrolled", enrolled([b])),
      (
        "revoked",
        snapshotOf(
          [a, b],
          [activeRecord(b), TrustRecord(runtime: IdA, revision: 2, status: rsRevoked)],
        ),
      ),
      (
        "conflicting",
        snapshotOf(
          [a, b],
          [
            activeRecord(b),
            TrustRecord(
              runtime: IdA, revision: 2, status: rsConflicting, spkis: @[a.spki]
            ),
          ],
        ),
      ),
    ]
    for (name, t) in cases:
      checkpoint name
      let seen = Seen()
      let l = listen(b, seen, [], check = anyEnrolled(t, clock))
      let r = l.dial(a, b, check = expectRuntime(t, IdB, clock))
      if r.isOk:
        # TLS 1.3: the client finishes before the server has checked it (G328).
        discard waitFor r.get.writeFrame(@[1'u8])
        check (waitFor r.get.readFrame()).isErr
        waitFor r.get.close()
      check waitUntil(
        proc(): bool =
          l.failedHandshakes == 1,
        2000,
      )
      check "3 enrollment" in l.lastFailure
      check seen.peers.len == 0
      check seen.frames == 0
      waitFor l.close()

# G571: what a listener tells of each failed handshake (RUN-0587) --------------------------

type Failures = ref object
  got: seq[HandshakeFailure]

proc watched(l: TlsListener): Failures =
  ## The failures `l` reports from now on.
  let w = Failures()
  l.onFailure = proc(f: HandshakeFailure) {.gcsafe, raises: [].} =
    w.got.add(f)
  w

func failure(cause: FailureCause, step = -1): HandshakeFailure =
  HandshakeFailure(
    cause: cause, step: (if step < 0: Opt.none(int) else: Opt.some(step))
  )

proc tcpTo(l: TlsListener): StreamTransport =
  waitFor connect(initTAddress("127.0.0.1", Port(l.localPort)))

suite "tls.failure causes [IMPL-DECISION G571]":
  test "[DECISIONS G571] a refused peer's failure carries the verifier's step: authentication, or enrollment for step 3":
    let t = enrolled([a, b])
    let seen = Seen()
    for (chk, want) in [
      (anyEnrolled(t, noClock()), failure(fcAuthentication, 1)),
      (anyEnrolled(enrolled([b]), clock), failure(fcEnrollment, EnrollmentStep)),
    ]:
      let l = listen(b, seen, [], check = chk)
      let w = l.watched()
      let r = l.dial(a, b, check = expectRuntime(t, IdB, clock))
      if r.isOk:
        discard waitFor r.get.readFrame()
        waitFor r.get.close()
      check waitUntil(
        proc(): bool =
          w.got.len == 1,
        2000,
      )
      check w.got == @[want]
      waitFor l.close()
    check seen.peers.len == 0

  test "[DECISIONS G571] a handshake with no answer within handshakeTimeoutMs is a timeout, and one over maxHandshakes is closed unread as over_bound":
    var cfg = fastConfig(2_000 * Slow)
    cfg.maxHandshakes = 1
    let l = listen(b, Seen(), [a], config = cfg)
    let w = l.watched()
    let silent = l.tcpTo()
    check waitUntil(
      proc(): bool =
        l.handshakesInProgress == 1,
      2000,
    )
    let over = l.tcpTo()
    check waitUntil(
      proc(): bool =
        w.got.len == 1,
      2000,
    )
    check w.got == @[failure(fcOverBound)]
    check l.refusedOverBound == 1
    check waitUntil(
      proc(): bool =
        w.got.len == 2,
      5_000,
    )
    check w.got[1] == failure(fcTimeout)
    waitFor over.closeWait()
    waitFor silent.closeWait()
    waitFor l.close()

  test "[DECISIONS G571] the listener's own failure is local: its signer refusing, or a peer check that cannot run; a TLS failure before the check is tls":
    for (signer, chk, want) in [
      (refusing(), PeerCheck(nil), failure(fcLocal)),
      (Signer(nil), anyEnrolled(nil, clock), failure(fcLocal)),
    ]:
      let l = listen(b, Seen(), [a], signer = signer, check = chk)
      let w = l.watched()
      let r = l.dial(a, b)
      if r.isOk:
        discard waitFor r.get.readFrame()
        waitFor r.get.close()
      check waitUntil(
        proc(): bool =
          w.got.len == 1,
        2000,
      )
      check w.got == @[want]
      waitFor l.close()
    let l = listen(b, Seen(), [a])
    let w = l.watched()
    let old =
      newTlsContextForTests(tlsClient, a.cert, maxVersion = TLS1_2_VERSION.uint16).get
    check l.dial(a, b, ctx = old).isErr
    old.free()
    check waitUntil(
      proc(): bool =
        w.got.len == 1,
      2000,
    )
    check w.got == @[failure(fcVersionMismatch)]
    waitFor l.close()

  test "[DECISIONS G571] a handshake the listener's close ended is not reported":
    let l = listen(b, Seen(), [a], config = fastConfig(10_000))
    let w = l.watched()
    let silent = l.tcpTo()
    check waitUntil(
      proc(): bool =
        l.handshakesInProgress == 1,
      2000,
    )
    waitFor l.close()
    check l.failedHandshakes == 1
    check w.got.len == 0
    waitFor silent.closeWait()

# G128: an independent peer (pyOpenSSL, so OpenSSL against BoringSSL) -----------------------

when (defined(linux) or defined(macosx)) and not defined(android) and not defined(ios):
  import std/tables
  import ./support/tlspeers

  const PeerId = IdC

  proc peerTrust(own: Party, peerCert: seq[byte]): TrustSnapshot =
    ## `own` and the peer, each enrolled with its certificate as direct anchor.
    let peerRecord = TrustRecord(
      runtime: PeerId,
      profile: TlsTcpProfile,
      revision: 1,
      status: rsActive,
      anchor: "peer-anchor",
      spkis: @[certificateSpki(peerCert).get],
    )
    newTrustSnapshot(
      7,
      [(own.anchorId, own.cert), ("peer-anchor", peerCert)],
      [activeRecord(own), peerRecord],
    ).get

  proc dialPeer(
      peer: PyPeer, own: Party, t: TrustSnapshot, serverName = ""
  ): Result[TlsStream, string] =
    waitFor connect(
      TlsTcpAddress(host: "127.0.0.1", port: peer.port, serverName: serverName),
      clientContext(own),
      expectRuntime(t, PeerId, fixedClock(nowPosix())),
      keySigner(own.key, tlsClient),
      fastConfig(10_000 * Slow),
    )

  proc pattern(n: int): seq[byte] =
    ## More than one TLS record's worth of bytes.
    result = newSeq[byte](n)
    for i in 0 ..< n:
      result[i] = byte(i mod 251)

  suite "tls.independent peer":
    test "[TRN-0219] [TRN-0220] [TRN-0228] [TRN-0233] [TRN-0376] [IMPL-DECISION G128] our client and a pyOpenSSL server: TLS 1.3, both certificates checked, the same exporter, a clean close":
      if peerPython().len == 0:
        skip()
      else:
        let bench = newPeerBench(a.cert)
        var peer = bench.startServer()
        let r = peer.dialPeer(a, peerTrust(a, bench.cert), "peer.example")
        checkpoint(if r.isErr: r.error else: "connected")
        check r.isOk
        var binding: seq[byte]
        if r.isOk:
          let s = r.get
          check s.peer.runtime == PeerId
          check s.engine.version == TLS1_3_VERSION.int
          binding = s.takeChannelBinding().get
          check binding.len == ChannelBindingLen
          let body = pattern(100_000)
          let echoed = s.roundTrip(body)
          check echoed.isOk and echoed.get == body
          waitFor s.close()
        let report = peer.finish()
        checkpoint $report
        check report.getOrDefault("exit") == "0"
        check report.getOrDefault("handshake") == "ok"
        check report.getOrDefault("version") == "TLSv1.3"
        check report.getOrDefault("group") == "X25519MLKEM768"
        check report.getOrDefault("cipher") in
          ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]
        check report.getOrDefault("binding") == hexOf(binding)
        check report.getOrDefault("sni") == "peer.example"
        check report.getOrDefault("close") == "clean"
        bench.remove()

    test "[TRN-0219] [TRN-0220] [TRN-0228] [TRN-0233] [IMPL-DECISION G128] a pyOpenSSL client and our server: TLS 1.3, both certificates checked, the same exporter, a clean close":
      if peerPython().len == 0:
        skip()
      else:
        let bench = newPeerBench(a.cert)
        let seen = Seen()
        let l = listen(
          a,
          seen,
          [],
          config = fastConfig(10_000 * Slow),
          check = anyEnrolled(peerTrust(a, bench.cert), fixedClock(nowPosix())),
        )
        var peer = bench.startClient(l.localPort)
        let report = peer.finish()
        checkpoint $report
        check report.getOrDefault("exit") == "0"
        check report.getOrDefault("handshake") == "ok"
        check report.getOrDefault("version") == "TLSv1.3"
        check report.getOrDefault("group") == "X25519MLKEM768"
        check report.getOrDefault("cipher") in
          ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]
        check report.getOrDefault("echo") == "ok"
        check report.getOrDefault("close") == "clean"
        check seen.peers == @[PeerId]
        check seen.versions == @[TLS1_3_VERSION.int]
        check seen.frames == 1
        check seen.readErrors.len == 0
        check seen.bindings.len == 1
        if seen.bindings.len == 1:
          check seen.bindings[0].len == ChannelBindingLen
          check hexOf(seen.bindings[0]) == report.getOrDefault("binding")
        waitFor l.close()
        bench.remove()

    test "[TRN-0219] [IMPL-DECISION G128] a pyOpenSSL server and a pyOpenSSL client that stop at TLS 1.2 are refused":
      if peerPython().len == 0:
        skip()
      else:
        let bench = newPeerBench(a.cert)
        var server = bench.startServer(["--tls12"])
        let r = server.dialPeer(a, peerTrust(a, bench.cert))
        check r.isErr
        if r.isErr:
          check "PROTOCOL_VERSION" in r.error
        let serverReport = server.finish()
        checkpoint $serverReport
        check serverReport.getOrDefault("exit") == "0"
        check serverReport.getOrDefault("handshake") == "failed"

        let seen = Seen()
        let l = listen(
          a,
          seen,
          [],
          check = anyEnrolled(peerTrust(a, bench.cert), fixedClock(nowPosix())),
        )
        var client = bench.startClient(l.localPort, ["--tls12"])
        let clientReport = client.finish()
        checkpoint $clientReport
        check clientReport.getOrDefault("exit") == "0"
        check clientReport.getOrDefault("handshake") == "failed"
        check waitUntil(
          proc(): bool =
            l.failedHandshakes == 1,
          2000,
        )
        check "UNSUPPORTED_PROTOCOL" in l.lastFailure
        check seen.peers.len == 0
        waitFor l.close()
        bench.remove()

    test "[TRN-0220] [TRN-0233] [IMPL-DECISION G128] [IMPL-DECISION G328] a pyOpenSSL client with no certificate is refused and its frame is never read":
      if peerPython().len == 0:
        skip()
      else:
        let bench = newPeerBench(a.cert)
        let seen = Seen()
        let l = listen(
          a,
          seen,
          [],
          check = anyEnrolled(peerTrust(a, bench.cert), fixedClock(nowPosix())),
        )
        var peer = bench.startClient(l.localPort, ["--no-cert"])
        let report = peer.finish()
        checkpoint $report
        check report.getOrDefault("exit") == "0"
        check report.getOrDefault("echo", "ok") != "ok"
        check waitUntil(
          proc(): bool =
            l.failedHandshakes == 1,
          2000,
        )
        check seen.peers.len == 0
        check seen.frames == 0
        waitFor l.close()
        bench.remove()

    test "[SPEC TRANSPORT §8.4] [PLAN-C5] [IMPL-DECISION G128] a pyOpenSSL server offering only classical P-256, only TLS_AES_128_GCM_SHA256, or a classical P-256 ECDSA cert is refused fail-closed with fcVersionMismatch":
      if peerPython().len == 0:
        skip()
      else:
        # 1. Classical P-256 key exchange group only -> rejected fail-closed
        block:
          let bench = newPeerBench(a.cert)
          var peer = bench.startServer(["--p256-only"])
          var lastCause = Opt.none(FailureCause)
          let r = waitFor connect(
            TlsTcpAddress(host: "127.0.0.1", port: peer.port),
            clientContext(a),
            expectRuntime(peerTrust(a, bench.cert), PeerId, fixedClock(nowPosix())),
            keySigner(a.key, tlsClient),
            fastConfig(10_000 * Slow),
            onFailure = proc(f: HandshakeFailure) {.gcsafe, raises: [].} =
              lastCause = Opt.some(f.cause),
          )
          check r.isErr
          check lastCause == Opt.some(fcVersionMismatch)
          let report = peer.finish()
          checkpoint $report
          check report.getOrDefault("handshake") == "failed"
          bench.remove()
        # 2. TLS_AES_128_GCM_SHA256 only -> rejected fail-closed
        block:
          let bench = newPeerBench(a.cert)
          var peer = bench.startServer(["--aes128-only"])
          var lastCause = Opt.none(FailureCause)
          let r = waitFor connect(
            TlsTcpAddress(host: "127.0.0.1", port: peer.port),
            clientContext(a),
            expectRuntime(peerTrust(a, bench.cert), PeerId, fixedClock(nowPosix())),
            keySigner(a.key, tlsClient),
            fastConfig(10_000 * Slow),
            onFailure = proc(f: HandshakeFailure) {.gcsafe, raises: [].} =
              lastCause = Opt.some(f.cause),
          )
          check r.isErr
          check lastCause == Opt.some(fcVersionMismatch)
          let report = peer.finish()
          checkpoint $report
          check report.getOrDefault("handshake") == "failed"
          bench.remove()
        # 3. Classical P-256 ECDSA certificate -> rejected fail-closed
        block:
          let bench = newPeerBench(a.cert, classical = true)
          var peer = bench.startServer()
          var lastCause = Opt.none(FailureCause)
          let r = waitFor connect(
            TlsTcpAddress(host: "127.0.0.1", port: peer.port),
            clientContext(a),
            expectRuntime(peerTrust(a, bench.cert), PeerId, fixedClock(nowPosix())),
            keySigner(a.key, tlsClient),
            fastConfig(10_000 * Slow),
            onFailure = proc(f: HandshakeFailure) {.gcsafe, raises: [].} =
              lastCause = Opt.some(f.cause),
          )
          check r.isErr
          check lastCause == Opt.some(fcVersionMismatch)
          let report = peer.finish()
          checkpoint $report
          check report.getOrDefault("handshake") == "failed"
          bench.remove()

    test "[TRN-0399] [IMPL-DECISION G128] our client offers no ALPN to a pyOpenSSL server that would select one":
      if peerPython().len == 0:
        skip()
      else:
        let bench = newPeerBench(a.cert)
        var peer = bench.startServer(["--alpn"])
        let r = peer.dialPeer(a, peerTrust(a, bench.cert))
        checkpoint(if r.isErr: r.error else: "connected")
        check r.isOk
        if r.isOk:
          let s = r.get
          check s.engine.alpnSelected == ""
          let echoed = s.roundTrip(@[3'u8])
          check echoed.isOk and echoed.get == @[3'u8]
          waitFor s.close()
        let report = peer.finish()
        checkpoint $report
        check report.getOrDefault("exit") == "0"
        check report.getOrDefault("handshake") == "ok"
        check report.getOrDefault("alpn_offered") == "none"
        bench.remove()

    test "[TRN-0399] [IMPL-DECISION G128] a pyOpenSSL client that offers ALPN to our server gets none selected and still connects":
      if peerPython().len == 0:
        skip()
      else:
        let bench = newPeerBench(a.cert)
        let seen = Seen()
        let l = listen(
          a,
          seen,
          [],
          config = fastConfig(10_000 * Slow),
          check = anyEnrolled(peerTrust(a, bench.cert), fixedClock(nowPosix())),
        )
        var peer = bench.startClient(l.localPort, ["--alpn"])
        let report = peer.finish()
        checkpoint $report
        check report.getOrDefault("exit") == "0"
        check report.getOrDefault("handshake") == "ok"
        check report.getOrDefault("alpn") == "none"
        check report.getOrDefault("echo") == "ok"
        check seen.peers == @[PeerId]
        check seen.alpn == @[""]
        waitFor l.close()
        bench.remove()

# G276: the carrier's erasure of its own copies of decrypted data ------------------------

proc arm(patterns: sink seq[seq[byte]]) =
  ## The patterns are taken and zeroed once registered: pass copies.
  armWipeAudit(patterns)

proc hits(): int =
  ## Blocks released holding a pattern since arming; the backtraces go to stderr.
  result = wipeAuditHits()
  if result > 0:
    reportWipeAudit()

type Sink = ref object
  frames: int
  bytes: int
  done: bool

proc wipingHandler(sink: Sink): StreamHandler =
  ## Reads frames to the end, erasing each, as an owner of marked data must.
  result = proc(s: TlsStream): Future[void] {.async: (raises: []), gcsafe.} =
    try:
      while true:
        var f = await s.readFrame()
        if f.isErr or f.get.isNone:
          break
        inc sink.frames
        sink.bytes += f.get.get.body.len
        wipe(f.get.get)
    except CancelledError:
      discard
    sink.done = true

suite "tls.erasure":
  test "[IMPL-DECISION G276] no released block holds decrypted data from the carrier's own copies (BoringSSL's C++ blocks are zeroed unscanned; its record buffers keep plaintext)":
    if not wipeAuditScans():
      skip()
    else:
      var marker = urandom(32)
      var data = newSeq[byte](256 * 1024)
      for i in 0 ..< data.len:
        data[i] = marker[i mod marker.len]
      let sink = Sink()
      let l = serve(
        "127.0.0.1",
        0,
        serverContext(b),
        pinnedCheck([a]),
        keySigner(b.key, tlsServer),
        fastConfig(10_000 * Slow),
        wipingHandler(sink),
      ).get
      let s = l.dial(a, b).get
      arm(@[marker])
      # the control: a copy released unerased is found
      var leak = data[0 ..< 64]
      leak = @[]
      check wipeAuditHits() >= 1
      disarmWipeAudit()
      arm(@[marker])
      for i in 0 ..< 4:
        check (waitFor s.writeFrame(data.toOpenArray(i * 65536, i * 65536 + 65535))).isOk
      waitFor s.close()
      check waitUntil(
        proc(): bool =
          sink.done,
        5000,
      )
      check sink.frames == 4
      check sink.bytes == data.len
      waitFor l.close()
      check hits() == 0
      disarmWipeAudit()
      wipe(data)
      wipe(marker)

suite "tls.phase3b PQ, ALPN, notAfter, live revocation":
  test "[SPEC TRANSPORT §8.4] [PLAN-C5] BoringSSL refuses classical groups (X25519, P-256), TLS_AES_128_GCM_SHA256, and classical ECDSA P-256 signature algorithm with fcVersionMismatch":
    let l = listen(b, Seen(), [a])
    defer:
      waitFor l.close()
    for (tag, badCtx) in [
      ("X25519", newTlsContextForTests(tlsClient, a.cert, groupsList = "X25519").get),
      ("P-256", newTlsContextForTests(tlsClient, a.cert, groupsList = "P-256").get),
      (
        "AES128",
        newTlsContextForTests(tlsClient, a.cert, tls13Ciphers = [CipherAes128GcmSha256]).get,
      ),
      (
        "ECDSA-P256-sig",
        newTlsContextForTests(tlsClient, a.cert, sigAlgs = [0x0403'u16]).get,
      ),
    ]:
      checkpoint tag
      let w = l.watched()
      var clientCause = Opt.none(FailureCause)
      let r = waitFor connect(
        TlsTcpAddress(host: "127.0.0.1", port: l.localPort),
        badCtx,
        expectCheck(b),
        keySigner(a.key, tlsClient),
        fastConfig(10_000 * Slow),
        onFailure = proc(f: HandshakeFailure) {.gcsafe, raises: [].} =
          clientCause = Opt.some(f.cause),
      )
      badCtx.free()
      check r.isErr
      check clientCause == Opt.some(fcVersionMismatch)
      check waitUntil(
        proc(): bool =
          w.got.len == 1,
        2_000,
      )
      check w.got == @[failure(fcVersionMismatch)]

  test "[SPEC TRANSPORT §8.4.1, §8.4.3] [PLAN-C5] logos.remote.tls-tcp sends/selects no ALPN; Open Admission profile requires exact ALPN and rejects missing or mismatched ALPN with fcVersionMismatch":
    # 1. logos.remote.tls-tcp (alpn = "") selects no ALPN
    block:
      let seen = Seen()
      let l = listen(b, seen, [a])
      defer:
        waitFor l.close()
      let s = l.dial(a, b).get
      check s.engine.alpnSelected == ""
      let echoed = s.roundTrip(@[1'u8, 2, 3])
      check echoed.isOk and echoed.get == @[1'u8, 2, 3]
      waitFor s.close()
      check waitUntil(
        proc(): bool =
          seen.alpn.len == 1,
        2_000,
      )
      check seen.alpn == @[""]

    # 2. Open Admission profile (alpn = TlsOpenTcpProfile) negotiates exact ALPN
    let srvOpen = newTlsContext(tlsServer, b.cert, alpn = TlsOpenTcpProfile).get
    let cliOpen = newTlsContext(tlsClient, a.cert, alpn = TlsOpenTcpProfile).get
    let cliWrong = newTlsContextForTests(tlsClient, a.cert, alpn = "h2").get
    defer:
      srvOpen.free()
      cliOpen.free()
      cliWrong.free()

    let seenOpen = Seen()
    let lOpen = serve(
      "127.0.0.1",
      0,
      srvOpen,
      pinnedCheck([a]),
      keySigner(b.key, tlsServer),
      fastConfig(10_000 * Slow),
      echoHandler(seenOpen),
    ).get
    defer:
      waitFor lOpen.close()

    # Exact match succeeds
    block:
      let s = waitFor connect(
        TlsTcpAddress(host: "127.0.0.1", port: lOpen.localPort),
        cliOpen,
        expectCheck(b),
        keySigner(a.key, tlsClient),
        fastConfig(10_000 * Slow),
      )
      check s.isOk
      if s.isOk:
        check s.get.engine.alpnSelected == TlsOpenTcpProfile
        let echoed = s.get.roundTrip(@[7'u8, 8])
        check echoed.isOk and echoed.get == @[7'u8, 8]
        waitFor s.get.close()
      check waitUntil(
        proc(): bool =
          seenOpen.alpn.len == 1,
        2_000,
      )
      check seenOpen.alpn == @[TlsOpenTcpProfile]

    # Missing ALPN on client against Open Admission server -> fcVersionMismatch
    block:
      var cause = Opt.none(FailureCause)
      let r = waitFor connect(
        TlsTcpAddress(host: "127.0.0.1", port: lOpen.localPort),
        clientContext(a),
        expectCheck(b),
        keySigner(a.key, tlsClient),
        fastConfig(10_000 * Slow),
        onFailure = proc(f: HandshakeFailure) {.gcsafe, raises: [].} =
          cause = Opt.some(f.cause),
      )
      check r.isErr
      check cause == Opt.some(fcVersionMismatch)

    # Wrong ALPN on client against Open Admission server -> fcVersionMismatch
    block:
      var cause = Opt.none(FailureCause)
      let r = waitFor connect(
        TlsTcpAddress(host: "127.0.0.1", port: lOpen.localPort),
        cliWrong,
        expectCheck(b),
        keySigner(a.key, tlsClient),
        fastConfig(10_000 * Slow),
        onFailure = proc(f: HandshakeFailure) {.gcsafe, raises: [].} =
          cause = Opt.some(f.cause),
      )
      check r.isErr
      check cause == Opt.some(fcVersionMismatch)

    # Open Admission client against logos.remote.tls-tcp server (no ALPN) -> fcVersionMismatch
    block:
      let lNoAlpn = listen(b, Seen(), [a])
      defer:
        waitFor lNoAlpn.close()
      var cause = Opt.none(FailureCause)
      let r = waitFor connect(
        TlsTcpAddress(host: "127.0.0.1", port: lNoAlpn.localPort),
        cliOpen,
        expectCheck(b),
        keySigner(a.key, tlsClient),
        fastConfig(10_000 * Slow),
        onFailure = proc(f: HandshakeFailure) {.gcsafe, raises: [].} =
          cause = Opt.some(f.cause),
      )
      check r.isErr
      check cause == Opt.some(fcVersionMismatch)

  test "[SPEC TRANSPORT §8.4] continuous notAfter enforcement terminates an idle open connection no later than peer or own certificate expiry":
    # 1. The peer's certificate expires soon after issuance
    block:
      var life = realEnd(2_000)
      while true:
        life.begin()
        let now = nowPosix()
        let shortClient = newParty(IdC, notBefore = now - 60, notAfter = life.notAfter)
        defer:
          shortClient.free()
        let cCtx = newTlsContext(tlsClient, shortClient.cert).get
        defer:
          cCtx.free()
        let t = enrolled([shortClient, b])
        let seen = Seen()
        let l = listen(b, seen, [], check = anyEnrolled(t, fixedClock(now)))
        defer:
          waitFor l.close()
        let s = waitFor connect(
          TlsTcpAddress(host: "127.0.0.1", port: l.localPort),
          cCtx,
          expectRuntime(t, b.id, fixedClock(now)),
          keySigner(shortClient.key, tlsClient),
          fastConfig(10_000 * Slow),
        )
        var works = false
        if s.isOk:
          let first = s.get.roundTrip(@[0x42'u8])
          works = first.isOk and first.get == @[0x42'u8]
        if life.tooSoon:
          if s.isOk:
            waitFor s.get.close()
          continue
        require s.isOk
        let st = s.get
        check works # before notAfter
        # Stay idle across notAfter: continuous timer closes the stream automatically
        check waitUntil(
          proc(): bool =
            st.isClosed and l.registry.len == 0,
          life.ms + 5_000 * Slow,
        )
        check (waitFor st.writeFrame(@[0x43'u8])).isErr
        waitFor st.close()
        break

    # 2. The server's own certificate expires soon after issuance
    block:
      var life = realEnd(2_000)
      while true:
        life.begin()
        let now = nowPosix()
        let shortServer = newParty(IdC, notBefore = now - 60, notAfter = life.notAfter)
        defer:
          shortServer.free()
        let sCtx = newTlsContext(tlsServer, shortServer.cert).get
        defer:
          sCtx.free()
        let t = enrolled([a, shortServer])
        let seen = Seen()
        let l = serve(
          "127.0.0.1",
          0,
          sCtx,
          anyEnrolled(t, fixedClock(now)),
          keySigner(shortServer.key, tlsServer),
          fastConfig(10_000 * Slow),
          echoHandler(seen),
        ).get
        defer:
          waitFor l.close()
        let s = waitFor connect(
          TlsTcpAddress(host: "127.0.0.1", port: l.localPort),
          clientContext(a),
          expectRuntime(t, shortServer.id, fixedClock(now)),
          keySigner(a.key, tlsClient),
          fastConfig(10_000 * Slow),
        )
        let works = s.isOk and s.get.roundTrip(@[0x55'u8]).isOk
        if life.tooSoon:
          if s.isOk:
            waitFor s.get.close()
          continue
        require s.isOk
        let st = s.get
        check works
        check waitUntil(
          proc(): bool =
            st.isClosed and l.registry.len == 0,
          life.ms + 5_000 * Slow,
        )
        waitFor st.close()
        break

  test "[SPEC TRANSPORT §8.4] [SPEC RUNTIME §9.3.7] live SPKI and trust-anchor revocation closes affected open connections immediately while preserving unaffected ones and pure revision bumps":
    let now = nowPosix()
    let box = newTrustBox(enrolled([a, b, c]))
    let seen = Seen()
    let l = listen(b, seen, [], check = anyEnrolledBox(box, fixedClock(now)))
    defer:
      waitFor l.close()

    let sa = waitFor connect(
      TlsTcpAddress(host: "127.0.0.1", port: l.localPort),
      clientContext(a),
      expectRuntime(enrolled([a, b, c]), b.id, fixedClock(now)),
      keySigner(a.key, tlsClient),
      fastConfig(10_000 * Slow),
    )
    let sc = waitFor connect(
      TlsTcpAddress(host: "127.0.0.1", port: l.localPort),
      clientContext(c),
      expectRuntime(enrolled([a, b, c]), b.id, fixedClock(now)),
      keySigner(c.key, tlsClient),
      fastConfig(10_000 * Slow),
    )
    require sa.isOk and sc.isOk
    check sa.get.roundTrip(@[1'u8]).isOk
    check sc.get.roundTrip(@[2'u8]).isOk
    check l.registry.len == 2

    # 1. Pure revision bump (rev 1 -> rev 2) with same SPKIs and anchors: both stay open!
    let snapRev2 = snapshotOf(
      [a, b, c],
      [
        activeRecord(a, revision = 2),
        activeRecord(b, revision = 2),
        activeRecord(c, revision = 2),
      ],
    )
    box.snap = snapRev2
    check (waitFor l.registry.recheckTrust(snapRev2)) == 0
    check l.registry.len == 2
    check sa.get.roundTrip(@[3'u8]).isOk
    check sc.get.roundTrip(@[4'u8]).isOk

    # 2. SPKI replacement/revocation for `a`: closes `a` immediately, keeps `c` open!
    let aReplacement = newParty(a.id)
    defer:
      aReplacement.free()
    let snapRevokeA = snapshotOf(
      [aReplacement, b, c],
      [
        activeRecord(aReplacement, revision = 3),
        activeRecord(b, revision = 2),
        activeRecord(c, revision = 2),
      ],
    )
    box.snap = snapRevokeA
    check (waitFor l.registry.recheckTrust(snapRevokeA)) == 1
    check l.registry.len == 1
    let aReadFut = sa.get.readFrame()
    check (waitFor aReadFut.withTimeout(milliseconds(1_000)))
    if aReadFut.completed:
      let aRead = aReadFut.read()
      check aRead.isErr or aRead.get.isNone # close_notify or error
    else:
      waitFor aReadFut.cancelAndWait()
    check sc.get.roundTrip(@[5'u8]).isOk

    # 3. Anchor withdrawal for `c`: closes `c` immediately!
    let snapDropC = snapshotOf(
      [aReplacement, b],
      [activeRecord(aReplacement, revision = 3), activeRecord(b, revision = 2)],
    )
    box.snap = snapDropC
    check (waitFor l.registry.recheckTrust(snapDropC)) == 1
    check l.registry.len == 0

    waitFor sa.get.close()
    waitFor sc.get.close()

# The bounds a peer cannot stretch -------------------------------------------------------

proc dialAs(
    port: uint16,
    client, server: Party,
    signer: Signer = nil,
    check: PeerCheck = nil,
    config = fastConfig(10_000 * Slow),
    registry: StreamRegistry = nil,
    onFailure: FailureHook = nil,
): Result[TlsStream, string] =
  ## `client`'s stream to `server` at `port`. The context is its own: the
  ## fixtures keep one per Runtime id, and a test here has several parties of
  ## one id.
  let ctx = newTlsContext(tlsClient, client.cert).get
  result = waitFor connect(
    TlsTcpAddress(host: "127.0.0.1", port: port),
    ctx,
    (if check == nil: expectCheck(server) else: check),
    (if signer == nil: keySigner(client.key, tlsClient) else: signer),
    config,
    registry,
    onFailure,
  )
  ctx.free()

proc beginFrame(s: TlsStream, declared: int) =
  ## Sends the prefix of a `declared`-byte frame and 5 bytes of its body.
  doAssert s.engine.writeApp(@(prefixOf(declared))).isOk
  doAssert (waitFor s.writeFrame(@[0'u8])).isOk

proc drip(s: TlsStream) {.async: (raises: []).} =
  ## 5 more bytes of the frame begun every 50 ms, until the peer is gone.
  try:
    while (await s.writeFrame(@[0'u8])).isOk:
      await sleepAsync(milliseconds(50))
  except CancelledError:
    discard

suite "tls.expiry clocks":
  proc expiresWithClockSetBack(client, server: Party, life: var RealEnd): Opt[bool] =
    ## Whether a connection of these two, more than one timer step before the
    ## earlier `notAfter`, that of `life`, still ends by it when the wall clock is
    ## then set back an hour; none if that came too soon.
    setCertTimerStepMsForTests(500)
    defer:
      setCertTimerStepMsForTests(0)
      setTlsWallOffsetMsForTests(0)
    let ctx = newTlsContext(tlsServer, server.cert).get
    let l = listen(server, Seen(), [client], ctx = ctx)
    defer:
      waitFor l.close()
      ctx.free()
    let dialled = dialAs(l.localPort, client, server)
    defer:
      if dialled.isOk:
        waitFor dialled.get.close()
    let works = dialled.isOk and dialled.get.roundTrip(@[1'u8]).isOk
    if life.tooSoon:
      return Opt.none(bool)
    doAssert works
    let s = dialled.get
    setTlsWallOffsetMsForTests(-3_600_000)
    let ended = proc(): bool =
      s.isClosed and l.registry.len == 0
    Opt.some(waitUntil(ended, life.ms + 5_000 * Slow))

  test "[TRN-0462] a wall clock set back does not keep a connection past the earlier notAfter, the peer's or this side's own, also with more than one timer step left":
    for own in [false, true]:
      var life = realEnd(4_000)
      var expired = Opt.none(bool)
      while expired.isNone:
        life.begin()
        let short = newParty(IdC, notBefore = nowPosix() - 60, notAfter = life.notAfter)
        defer:
          short.free()
        expired =
          if own:
            expiresWithClockSetBack(a, short, life)
          else:
            expiresWithClockSetBack(short, b, life)
      check expired == Opt.some(true)

  test "[TRN-0462] a wall clock set forward ends an idle connection at the next timer step, and a notAfter in the year 9999 overflows no timer":
    let now = nowPosix()
    let far = newParty(IdC, notBefore = now - 60, notAfter = 253_402_300_799)
    defer:
      far.free()
      setCertTimerStepMsForTests(0)
      setTlsWallOffsetMsForTests(0)
    setCertTimerStepMsForTests(100)
    let l = listen(b, Seen(), [a])
    defer:
      waitFor l.close()
    let days = dialAs(l.localPort, a, b).get # a year left
    waitFor sleepAsync(milliseconds(400))
    check days.roundTrip(@[1'u8]).isOk
    setTlsWallOffsetMsForTests(10 * 365 * 86_400_000'i64)
    let ended = proc(): bool =
      days.isClosed and l.registry.len == 0
    check waitUntil(ended, 3_000)
    setTlsWallOffsetMsForTests(0)
    # Two such certificates: the earlier of the two is what counts.
    let farPeer = newParty(IdA, notBefore = now - 60, notAfter = 253_402_300_799)
    defer:
      farPeer.free()
    let ctx = newTlsContext(tlsServer, far.cert).get
    let l2 = listen(far, Seen(), [farPeer], ctx = ctx)
    defer:
      waitFor l2.close()
      ctx.free()
    let years = dialAs(l2.localPort, farPeer, far).get
    waitFor sleepAsync(milliseconds(400))
    check years.roundTrip(@[2'u8]).isOk
    waitFor days.close()
    waitFor years.close()

suite "tls.trust during a handshake":
  test "[TRN-0463] [TRN-0464] a peer revoked while the caller's handshake runs is not accepted: the caller judges it against the trust in force when it registers the stream":
    let l = listen(b, Seen(), [a])
    defer:
      waitFor l.close()
    let box = newTrustBox(enrolled([a, b]))
    let withoutB = enrolled([a, c])
    let registry = newStreamRegistry()
    # The caller's signature comes after its check of the server's certificate.
    let sign = keySigner(a.key, tlsClient)
    var swept = -1
    let slow: Signer = proc(
        role: TlsRole, alg: uint16, input: seq[byte]
    ): Future[SignResult] {.async: (raises: [CancelledError]), gcsafe.} =
      box.snap = withoutB
      swept = await registry.recheckTrust(withoutB)
      return await sign(role, alg, input)
    var cause = Opt.none(FailureCause)
    let r = dialAs(
      l.localPort,
      a,
      b,
      signer = slow,
      check = expectRuntimeBox(box, b.id, fixedClock(nowPosix())),
      registry = registry,
      onFailure = proc(f: HandshakeFailure) {.gcsafe, raises: [].} =
        cause = Opt.some(f.cause),
    )
    check swept == 0 # the stream was not registered yet
    check r.isErr
    check registry.len == 0
    check cause == Opt.some(fcEnrollment)
    if r.isOk:
      waitFor r.get.close()

  test "[TRN-0463] [TRN-0464] a peer revoked while the listener's handshake runs is not served: the listener judges it against the trust in force when it registers the stream":
    let box = newTrustBox(enrolled([a, b]))
    let withoutA = enrolled([b, c])
    let inner = anyEnrolledBox(box, fixedClock(nowPosix()))
    var passed = 0
    let revokedAfterCheck: PeerCheck = proc(
        chain: seq[seq[byte]], peerRole: TlsRole
    ): Result[PeerIdentity, PeerFailure] {.gcsafe, raises: [].} =
      result = inner(chain, peerRole)
      if result.isOk:
        inc passed
        box.snap = withoutA
    let seen = Seen()
    let l = listen(b, seen, [], check = revokedAfterCheck)
    defer:
      waitFor l.close()
    let w = l.watched()
    let r = dialAs(l.localPort, a, b) # done before the listener is
    let judged = proc(): bool =
      seen.peers.len + w.got.len > 0
    check waitUntil(judged, 5_000)
    check passed == 1
    check seen.peers.len == 0
    check l.registry.len == 0
    check w.got == @[failure(fcEnrollment, 3)]
    if r.isOk:
      waitFor r.get.close()

suite "tls.listener places":
  test "[TRN-0379] connections open at one time each free their own place when they end":
    let l = listen(b, Seen(), [a])
    var all: seq[TlsStream]
    for _ in 0 ..< 3:
      all.add(l.dial(a, b).get)
      check all[^1].roundTrip(@[1'u8]).isOk
    check l.connectionsHeld == 3
    for i in 0 ..< 3:
      waitFor all[i].close()
      let freed = proc(): bool =
        l.connectionsHeld == 2 - i
      check waitUntil(freed, 2_000)
    waitFor l.close()

  test "[TRN-0379] handshakes in progress at one time each free their own place when they fail":
    var cfg = fastConfig(2_000 * Slow)
    cfg.maxHandshakes = 5
    cfg.maxConnections = 6
    let l = listen(b, Seen(), [a], config = cfg)
    for _ in 0 ..< 3:
      var raw: seq[StreamTransport]
      for _ in 0 ..< 4:
        raw.add(l.tcpTo())
      let begun = proc(): bool =
        l.handshakesInProgress == 4
      check waitUntil(begun, 2_000)
      for t in raw:
        waitFor t.closeWait()
      let freed = proc(): bool =
        l.connectionsHeld == 0
      check waitUntil(freed, 5_000)
    check l.refusedOverBound == 0
    let r = l.dial(a, b)
    check r.isOk
    if r.isOk:
      waitFor r.get.close()
    waitFor l.close()

when defined(posix):
  import std/nativesockets
  from std/posix as px import nil
  import logos_sdk_common/contracts/rc_types
  import ../src/logos_core/remote/[listener_core, target_core]
  from logos_sdk_common/hash/hashinput import Digest
  from ../src/logos_core/transport/hello import helloRequest

  type Bench = ref object
    ## A remote listener's core as its two hosts run it, with this test as the
    ## Runtime behind the control channel.
    core: ListenerCore
    ctx: TlsContext
    port: uint16
    open: bool
    admits: bool ## each Hello is admitted at once
    leg: Opt[LcnRchLeg] ## what an admit names
    legs: seq[LegTransport] ## the provider's ends of the legs opened
    judged: seq[uint64]
    ended: seq[uint64]
    rcIn: seq[(uint64, byte)] ## each `rc_in`: its connection and first byte
    said: seq[string]
    slow: bool ## the Runtime is slow: no frame is taken until the test says so
    failures: seq[uint64] ## the count of each `handshake_failed`

  const Large = 16 * 1024 * 1024 ## the largest frame body

  proc legPair(): tuple[near, far: LegTransport] =
    ## Both ends of a leg.
    var pair: array[2, cint]
    doAssert px.socketpair(px.AF_UNIX, px.SOCK_STREAM, 0, pair) == 0
    for x in pair:
      discard px.fcntl(x, px.F_SETFL, px.fcntl(x, px.F_GETFL) or px.O_NONBLOCK)
    (
      fromPipe2(AsyncFD(pair[0])).expect("a leg"),
      fromPipe2(AsyncFD(pair[1])).expect("a leg"),
    )

  proc newBench(
      open: bool, trusted: openArray[Party], cfg: TlsConfig, admits = false
  ): Bench =
    let l = Bench(open: open, admits: admits)
    let fd = createNativeSocket()
    doAssert fd != osInvalidSocket
    var name = px.Sockaddr_in(
      sin_family: px.TSa_Family(px.AF_INET),
      sin_addr: px.InAddr(s_addr: px.htonl(0x7F00_0001'u32)),
    )
    doAssert px.bindSocket(
      fd, cast[ptr px.SockAddr](addr name), px.SockLen(sizeof(name))
    ) == 0
    doAssert px.listen(fd, 64) == 0
    var c = cfg
    if open:
      c.alpn = TlsOpenTcpProfile
      c.firstFrameLimit = OpenFirstFrameLimit
      l.ctx = newOpenServerTlsContext(b.cert).get
    else:
      l.ctx = newTlsContext(tlsServer, b.cert).get
    let emit: ListenerEmitFn = proc(m: LcnRchMessage) {.gcsafe, raises: [].} =
      type K = LcnRchMessageKind
      case m.kind
      of K.lcn_Rch_hello_judge:
        let id = m.arm_lcn_Rch_hello_judge.id
        l.judged.add(id)
        if l.admits:
          l.core.admitHello(LcnRchHelloAdmit(id: id, leg: l.leg, response: @[7'u8]))
      of K.lcn_Rch_conn_closed:
        l.ended.add(m.arm_lcn_Rch_conn_closed.id)
      of K.lcn_Rch_rc_in:
        let x = m.arm_lcn_Rch_rc_in
        l.rcIn.add((x.id, (if x.frame.len > 0: x.frame[0] else: 0'u8)))
        if l.open and not l.slow:
          l.core.takenRc(x.id)
      of K.lcn_Rch_handshake_failed:
        l.failures.add(m.arm_lcn_Rch_handshake_failed.count)
      else:
        discard
    let openLeg: ListenerOpenLegFn = proc(
        leg: LcnRchLeg
    ): Future[Result[LegTransport, LegFailure]] {.
        async: (raises: [CancelledError]), gcsafe
    .} =
      let (near, far) = legPair()
      l.legs.add(far)
      return ok(near)
    let say: ListenerSayFn = proc(msg: string) {.gcsafe, raises: [].} =
      l.said.add(msg)
    l.core = startAdopted(
      cint(fd),
      l.ctx,
      enrolled(trusted),
      keySigner(b.key, tlsServer),
      c,
      emit,
      openLeg,
      say,
      openAdmission = open,
    ).get
    l.port = l.core.listener.localPort
    l

  proc stop(l: Bench) =
    for x in l.legs:
      waitFor x.closeWait()
    waitFor l.core.stop()
    l.ctx.free()

  proc held(l: Bench): int =
    l.core.listener.connectionsHeld

  proc dial(l: Bench, client = a): TlsStream =
    if not l.open:
      return dialAs(l.port, client, b).expect("the listener serves " & client.id)
    let ctx = newOpenClientTlsContext().get
    var c = fastConfig(10_000 * Slow)
    c.firstFrameLimit = OpenFirstFrameLimit
    let address =
      TlsTcpAddress(host: "127.0.0.1", port: l.port, profile: TlsOpenTcpProfile)
    let s = waitFor connect(address, ctx, expectCheck(b), nil, c)
    ctx.free()
    s.expect("the listener serves")

  proc admitted(l: Bench, client = a): TlsStream =
    ## A connection whose Hello was admitted and answered.
    result = l.dial(client)
    doAssert result.roundTrip(@[1'u8]).expect("an answer") == @[7'u8]

  proc helloTo(module: string): seq[byte] =
    ## A Hello for `module`; its token is the Runtime's to judge.
    helloRequest(module, @[1'u8], default(Digest)).expect("a Hello")

  suite "tls.listener bounds":
    test "[TRN-0378] [TRN-0383] on both profiles a connection that sends no whole first frame, silent or a few bytes at a time, is closed at the handshake limit and frees its place":
      for open in [false, true]:
        checkpoint(if open: TlsOpenTcpProfile else: TlsTcpProfile)
        let l = newBench(open, [a, b], fastConfig(1_000 * Slow), admits = true)
        let silent = l.dial()
        let slow = l.dial()
        slow.beginFrame(4_000)
        let dripping = slow.drip()
        check l.held == 2
        let freed = proc(): bool =
          l.held == 0
        check waitUntil(freed, 4_000)
        check l.judged.len == 0
        check l.ended.len == 2
        let served = l.admitted()
        check l.held == 1
        for s in [silent, slow, served]:
          waitFor s.close()
        waitFor dripping
        l.stop()

    test "[TRN-0378] [TRN-0383] [TRN-0420] on both profiles a Runtime Control Hello the Runtime never answers is refused at the verdict limit, its place freed, its end reported, and a verdict that comes later changes nothing":
      for open in [false, true]:
        checkpoint(if open: TlsOpenTcpProfile else: TlsTcpProfile)
        let l = newBench(open, [a, b], fastConfig(10_000 * Slow))
        l.core.verdictWaitMs = 500
        let s = l.dial()
        check (waitFor s.writeFrame(helloTo("logos_runtime_control"))).isOk
        let freed = proc(): bool =
          l.judged.len == 1 and l.held == 0
        check waitUntil(freed, 4_000)
        check l.ended == l.judged
        l.core.admitHello(LcnRchHelloAdmit(id: l.judged[0], response: @[7'u8]))
        let answer = s.readFrame()
        check (waitFor answer.withTimeout(milliseconds(2_000 * Slow)))
        if answer.completed:
          let f = answer.value
          check f.isOk and f.get.isSome
          if f.isOk and f.get.isSome:
            check f.get.get.body ==
              protocolErrorBody(if open: ecNotAuthorised else: ecModule)
        waitFor s.close()
        l.stop()

    test "[TRN-0276] on an Open Admission listener a Hello that redeems a ticket is answered MODULE_ERROR at the verdict limit: the uniform NOT_AUTHORISED is Runtime Control's alone":
      let l = newBench(true, [], fastConfig(10_000 * Slow))
      l.core.verdictWaitMs = 500
      let s = l.dial()
      check (waitFor s.writeFrame(helloTo("a_provider"))).isOk
      let answer = s.readFrame()
      check (waitFor answer.withTimeout(milliseconds(4_000 * Slow)))
      if answer.completed:
        let f = answer.value
        check f.isOk and f.get.isSome
        if f.isOk and f.get.isSome:
          check f.get.get.body == protocolErrorBody(ecModule)
      waitFor s.close()
      l.stop()

    test "[TRN-0463] [TRN-0465] a revocation ends the work of every affected connection at once: while the close of one that does not read is waited for, no Runtime Control frame and no provider session frame of the others is taken":
      const CloseWaitMs = 3_000
      var cfg = fastConfig(10_000 * Slow)
      cfg.closeWaitMs = CloseWaitMs
      let l = newBench(false, [a, b, c], cfg, admits = true)
      var live: seq[TlsStream]
      let stuck = l.admitted()
      for _ in 0 ..< 4:
        live.add(l.admitted())
      l.leg = Opt.some(LcnRchLeg(path: "x", hello: @[9'u8]))
      let session = l.dial()
      check (waitFor session.writeFrame(@[1'u8])).isOk
      let opened = proc(): bool =
        l.legs.len == 1
      require waitUntil(opened, 2_000)
      l.leg = Opt.none(LcnRchLeg)
      let other = l.admitted(c)
      # `stuck` reads nothing: most of this waits in the listener.
      l.core.sendRcOut(LcnRchRcOut(id: 1, frame: newSeq[byte](Large)))
      waitFor sleepAsync(milliseconds(200))
      for s in live:
        check (waitFor s.writeFrame(@[2'u8])).isOk
      let taken = proc(): bool =
        l.rcIn.len == live.len
      check waitUntil(taken, 2_000)
      let began = Moment.now()
      let update = l.core.updateTrust(enrolled([b, c]))
      # Sent after the revocation took effect.
      for s in live & @[session]:
        discard waitFor s.writeFrame(@[3'u8])
      check (waitFor other.writeFrame(@[4'u8])).isOk
      waitFor sleepAsync(milliseconds(500))
      check l.held == 2 # `stuck` and `other`
      check not update.finished
      check l.rcIn.filterIt(it[1] == 3).len == 0 # nothing after the revocation
      check l.rcIn.filterIt(it[1] == 4).len == 1 # from the peer it leaves alone
      # The provider's end got the leg's Hello and no frame after it.
      var got = newSeq[byte](64)
      var n = 0
      try:
        while true:
          let r = waitFor l.legs[0].readOnce(addr got[n], got.len - n).wait(
            milliseconds(1_000 * Slow)
          )
          if r == 0:
            break
          n += r
      except CatchableError:
        checkpoint("the leg was not closed")
        fail()
      check got[0 ..< n] == @(prefixOf(1)) & @[9'u8]
      check (waitFor update) == 6
      check Moment.now() - began < milliseconds(2 * CloseWaitMs)
      for s in live & @[stuck, session, other]:
        waitFor s.close()
      l.stop()

    test "[TRN-0381] a declared length reserves only a small first piece on an Open Admission listener, and a body then at most twice what has arrived":
      var cfg = fastConfig(10_000 * Slow)
      cfg.progressWaitMs = 600_000
      let l = newBench(true, [], cfg, admits = true)
      let registry = l.core.listener.registry
      var all: seq[TlsStream]
      for _ in 0 ..< 10:
        all.add(l.admitted())
        all[^1].beginFrame(Large)
      waitFor sleepAsync(milliseconds(200 * Slow))
      check l.held == 10
      checkpoint($registry.bodiesReservedForTests & " bytes reserved for 50 sent")
      check registry.bodiesReservedForTests <= 10 * FirstPieceLen
      check l.core.listener.sharedUsed == 0 # each within its own first piece
      var sent = 5
      for _ in 0 ..< 6:
        check (waitFor all[0].writeFrame(newSeq[byte](100_000))).isOk
        sent += 100_004
        waitFor sleepAsync(milliseconds(50 * Slow))
        check registry.bodiesReservedForTests - 9 * FirstPieceLen in sent .. 2 * sent
      for s in all:
        waitFor s.close()
      l.stop()
      check l.core.listener.sharedUsed == 0

    test "[TRN-0378] [TRN-0379] [TRN-0383] the connections of an Open Admission listener share one memory limit: the one whose frame does not fit is closed, small frames of others pass, and a close gives its bytes back":
      var cfg = fastConfig(10_000 * Slow)
      cfg.sharedLimit = 2 * Large
      cfg.progressWaitMs = 600_000
      let l = newBench(true, [], cfg, admits = true)
      var most = 0
      proc settle(ms = 300) =
        for _ in 0 ..< ms div 10:
          most = max(most, l.core.listener.sharedUsed)
          waitFor sleepAsync(milliseconds(10 * Slow))

      let first = l.admitted()
      let second = l.admitted()
      let third = l.admitted()
      let small = l.admitted()
      for s in [first, second]:
        s.beginFrame(Large)
        check (waitFor s.writeFrame(newSeq[byte](Large * 3 div 4))).isOk
      settle()
      # Past half of its length a body has all of it reserved.
      check l.core.listener.sharedUsed == 2 * (Large - FirstPieceLen)
      # Little enough that the listener has read all of it when it closes: a
      # reset would take its answer away.
      third.beginFrame(Large)
      check (waitFor third.writeFrame(newSeq[byte](50_000))).isOk
      settle()
      check l.held == 3
      let told = waitFor third.readFrame()
      check told.isOk and told.get.isSome
      if told.isOk and told.get.isSome:
        check told.get.get.body == protocolErrorBody(ecTransport)
      check (waitFor small.writeFrame(newSeqWith(10_000, 5'u8))).isOk
      settle()
      check l.rcIn.filterIt(it[1] == 5).len == 1
      waitFor first.close()
      settle()
      check l.core.listener.sharedUsed == Large - FirstPieceLen
      check (waitFor small.writeFrame(newSeqWith(Large - 1, 6'u8))).isOk
      settle(1_000)
      check l.rcIn.filterIt(it[1] == 6).len == 1
      check most <= cfg.sharedLimit
      for s in [second, third, small]:
        waitFor s.close()
      l.stop()
      check l.core.listener.sharedUsed == 0

    test "[TRN-0378] [TRN-0379] an Open Admission connection has one frame at most on its way to the Runtime: the next is read once that one is taken, which counts against the shared limit until then, whatever others do; a connection that ends waits for nothing":
      const Frame = 1024 * 1024
      let l = newBench(true, [], fastConfig(10_000 * Slow), admits = true)
      l.slow = true
      let greedy = l.admitted()
      let other = l.admitted()
      proc of1(l: Bench): int =
        l.rcIn.countIt(it[0] == 1)

      var writes: seq[Future[Result[void, string]].Raising([CancelledError])]
      for i in 1 .. 4:
        writes.add(greedy.writeFrame(newSeqWith(Frame, uint8(i))))
      check waitUntil(
        proc(): bool =
          l.of1 == 1,
        4_000,
      )
      waitFor sleepAsync(milliseconds(500 * Slow))
      check l.of1 == 1
      check l.core.listener.sharedUsed == Frame - FirstPieceLen
      # Another connection's frames are not held up by it.
      check (waitFor other.writeFrame(@[9'u8])).isOk
      check waitUntil(
        proc(): bool =
          l.rcIn.len == 2,
        4_000,
      )
      for i in 2 .. 3:
        l.core.takenRc(1)
        let n = i
        check waitUntil(
          proc(): bool =
            l.of1 == n,
          4_000,
        )
        waitFor sleepAsync(milliseconds(200 * Slow))
        check l.of1 == n
      check l.rcIn.filterIt(it[0] == 1).mapIt(it[1]) == @[1'u8, 2, 3]
      l.core.closeConn(1)
      check waitUntil(
        proc(): bool =
          l.ended == @[1'u64],
        4_000,
      )
      check l.of1 == 3
      check l.core.listener.sharedUsed == 0
      for w in writes:
        discard waitFor w.withTimeout(milliseconds(2_000 * Slow))
      let began = Moment.now()
      l.stop() # `other` still waits
      check Moment.now() - began < milliseconds(4_000 * Slow)
      for s in [greedy, other]:
        waitFor s.close()

    test "[TRN-0378] [TRN-0379] [TRN-0383] output waiting for peers that do not read counts against the same limit, and a peer that takes nothing for the progress time is closed":
      var cfg = fastConfig(10_000 * Slow)
      cfg.sharedLimit = 2 * Large
      cfg.progressWaitMs = 1_000 * Slow
      let l = newBench(true, [], cfg, admits = true)
      var all: seq[TlsStream]
      for _ in 0 ..< 3: # none reads
        all.add(l.admitted())
      for id in l.judged:
        l.core.sendRcOut(LcnRchRcOut(id: id, frame: newSeq[byte](Large - 64 * 1024)))
      # Two are sealed, and less than half of each fits in the sockets' buffers.
      check l.core.listener.sharedUsed in Large .. cfg.sharedLimit
      let rest = proc(): bool =
        l.held == 0
      check waitUntil(rest, 6_000)
      check l.core.listener.sharedUsed == 0
      # The third found no room, so its connection ends at once and first, closed
      # as TLS closes one. The others are cut. How soon after it they are is no
      # matter: their time begins when their output is sealed, and under a
      # sanitizer this thread seals for longer than that time.
      check l.ended.len == 3 and l.ended[0] == l.judged[2]
      for i, s in all:
        let last = waitFor s.readFrame()
        if i == 2:
          check last.isOk and last.get.isNone # close_notify
        else:
          check last.isErr # in the middle of its frame
        waitFor s.close()
      l.stop()

    test "[TRN-0378] [TRN-0379] an output buffer counts at its largest against the same limit until it is empty: what a slow reader has taken makes no room for others":
      const
        Read = 10 * 1024 * 1024
        Left = 5632 * 1024 ## more than the sockets' buffers take
      var cfg = fastConfig(10_000 * Slow)
      cfg.sharedLimit = 2 * Large
      cfg.progressWaitMs = 600_000
      let l = newBench(true, [], cfg, admits = true)
      var slow: seq[TlsStream]
      for _ in 0 ..< 2:
        slow.add(l.admitted())
        var size = 64 * 1024.cint
        doAssert px.setsockopt(
          px.SocketHandle(slow[^1].fdForTests),
          px.SOL_SOCKET,
          px.SO_RCVBUF,
          addr size,
          px.SockLen(sizeof(size)),
        ) == 0
      for id in l.judged:
        l.core.sendRcOut(LcnRchRcOut(id: id, frame: newSeq[byte](Read)))
        l.core.sendRcOut(LcnRchRcOut(id: id, frame: newSeq[byte](Left)))
      for s in slow: # each takes the first frame, and leaves the second
        let f = waitFor s.readFrame()
        check f.isOk and f.get.isSome and f.get.get.body.len == Read
      waitFor sleepAsync(milliseconds(200 * Slow))
      check l.core.listener.sharedUsed >= 2 * (Read - FirstPieceLen)
      # Beside what waits, less than 12 MiB in all, this one would have room.
      let other = l.admitted()
      l.core.sendRcOut(
        LcnRchRcOut(id: l.judged[2], frame: newSeq[byte](14 * 1024 * 1024))
      )
      let refused = proc(): bool =
        l.ended == @[l.judged[2]]
      check waitUntil(refused, 2_000)
      # Once empty the buffers are replaced, and hold nothing any more.
      for s in slow:
        let f = waitFor s.readFrame()
        check f.isOk and f.get.isSome and f.get.get.body.len == Left
      let given = proc(): bool =
        l.core.listener.sharedUsed == 0
      check waitUntil(given, 2_000)
      check l.held == 2
      for s in slow & @[other]:
        waitFor s.close()
      l.stop()

    test "[TRN-0378] [TRN-0383] a body that stops arriving, or arrives a few bytes at a time, is given up after the progress time on an Open Admission listener; a slow one that moves is not":
      var cfg = fastConfig(10_000 * Slow)
      cfg.progressWaitMs = 500 * Slow
      let l = newBench(true, [], cfg, admits = true)
      let stopped = l.admitted()
      let dripped = l.admitted()
      let slow = l.admitted()
      for s in [stopped, dripped]:
        s.beginFrame(4 * 1024 * 1024)
        check (waitFor s.writeFrame(newSeq[byte](2 * 1024 * 1024))).isOk
      let dripping = dripped.drip()
      # 2 MiB in 16 parts, over more than three times the progress time. The
      # empty frame that sends each part adds 4 bytes to it.
      const Part = 128 * 1024
      doAssert slow.engine.writeApp(@(prefixOf(16 * (Part + 4)))).isOk
      for _ in 0 ..< 16:
        doAssert slow.engine.writeApp(newSeqWith(Part, 8'u8)).isOk
        doAssert (waitFor slow.writeFrame(@[])).isOk
        waitFor sleepAsync(milliseconds(100 * Slow))
      check l.held == 1
      check l.ended.len == 2
      check l.rcIn.filterIt(it[1] == 8).len == 1
      for s in [stopped, dripped, slow]:
        waitFor s.close()
      waitFor dripping
      l.stop()
      check l.core.listener.sharedUsed == 0

    test "[TRN-0379] [TRN-0381] a provider session's answers count against the same limit from the moment the leg declares them":
      var cfg = fastConfig(10_000 * Slow)
      cfg.sharedLimit = 2 * Large
      cfg.progressWaitMs = 600_000
      let l = newBench(true, [], cfg, admits = true)
      l.leg = Opt.some(LcnRchLeg(path: "x", hello: @[9'u8]))
      var all: seq[TlsStream]
      for i in 0 ..< 3:
        all.add(l.dial())
        check (waitFor all[^1].writeFrame(@[1'u8])).isOk
        let opened = proc(): bool =
          l.legs.len == i + 1
        require waitUntil(opened, 2_000)
      # Each provider declares a frame and sends none of it.
      for i in 0 ..< 3:
        doAssert (waitFor l.legs[i].write(@(prefixOf(Large)))) == 4
        waitFor sleepAsync(milliseconds(100 * Slow))
        if i == 1:
          check l.core.listener.sharedUsed == 2 * (Large - FirstPieceLen)
      check l.held == 2
      check l.ended == @[l.judged[2]]
      # A stream that has ended takes no count: nothing would give it back.
      waitFor all[0].close()
      check not all[0].expectFrame(1)
      for s in all:
        waitFor s.close()
      l.stop()
      check l.core.listener.sharedUsed == 0

  type Dialler = ref object ## A target process's core, with this test as its Runtime.
    core: TargetCore
    opened: seq[uint64]
    ready: seq[uint64] ## the provider sessions that wait for their consumer
    failed: seq[ErrorCode]
    failures: seq[uint64] ## the count of each `handshake_failed`
    said: seq[string]

  proc newDialler(open: bool, cfg: TlsConfig, target = b): Dialler =
    ## It dials `target`, and trusts it alone.
    let d = Dialler()
    let emit: TargetEmitFn = proc(m: LcnRchMessage) {.gcsafe, raises: [].} =
      type K = LcnRchMessageKind
      case m.kind
      of K.lcn_Rch_rc_opened:
        d.opened.add(m.arm_lcn_Rch_rc_opened.id)
      of K.lcn_Rch_session_ready:
        d.ready.add(m.arm_lcn_Rch_session_ready.id)
      of K.lcn_Rch_open_failed:
        d.failed.add(ErrorCode(m.arm_lcn_Rch_open_failed.code))
      of K.lcn_Rch_handshake_failed:
        d.failures.add(m.arm_lcn_Rch_handshake_failed.count)
      else:
        discard
    let say: TargetSayFn = proc(msg: string) {.gcsafe, raises: [].} =
      d.said.add(msg)
    var peer = activeRecord(target)
    if open:
      peer.profile = TlsOpenTcpProfile
    d.core = newTargetCore(
      snapshotOf([target], [peer]),
      target.id,
      cfg,
      clientContext(a),
      keySigner(a.key, tlsClient),
      emit,
      say = say,
    )
    d

  const Control = "logos_runtime_control"

  proc wanted(l: Bench): LogosNSRuntimeExportReference =
    LogosNSRuntimeExportReference(
      listener: LogosNSRuntimeRemoteListenerAddress(
        kind:
          LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
        arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
          host: "127.0.0.1", port: l.port, profile: TlsOpenTcpProfile
        ),
      ),
      provider: "p1",
    )

  proc openRc(l: Bench): LcnRchOpenRc =
    ## Connection 1: Runtime Control.
    result = LcnRchOpenRc(
      id: 1,
      host: "127.0.0.1",
      port: l.port,
      hello: helloTo(Control),
      expected_root: @(default(Digest)),
    )
    if l.open:
      result.profile = Opt.some(TlsOpenTcpProfile)
      result.expected_export = Opt.some(encode(l.wanted).expect("an export"))

  proc judgedAre(l: Bench, n: int): bool =
    let there = proc(): bool =
      l.judged.len == n
    waitUntil(there, 5_000)

  proc admit(l: Bench, d: Dialler): LogosNSRuntimeAdmissionReference =
    ## Connection 1 of `d`: the Control connection of an Open Admission.
    result = LogosNSRuntimeAdmissionReference(
      target_runtime: b.id, admission_id: newSeq[byte](32)
    )
    let admitted =
      LogosNSRuntimeControlOpenAdmissionResult(admission: result, `export`: l.wanted)
    d.core.spawnOpenRc(l.openRc)
    doAssert l.judgedAre(1)
    l.core.admitHello(
      LcnRchHelloAdmit(
        id: l.judged[0],
        response:
          helloRequest(Control, encode(admitted).get, default(Digest)).expect("a Hello"),
      )
    )
    let opened = proc(): bool =
      d.opened == @[1'u64]
    doAssert waitUntil(opened, 5_000)

  proc join(l: Bench, d: Dialler, admission: LogosNSRuntimeAdmissionReference) =
    ## Connection 2 of `d`: a provider session under `admission`, whose Hello has
    ## reached the provider's end of its leg, `l.legs[0]`.
    d.core.spawnOpenSession(
      LcnRchOpenSession(
        id: 2,
        host: "127.0.0.1",
        port: l.port,
        provider: "p1",
        expected_root: @(default(Digest)),
        local_ticket: newSeq[byte](32),
        profile: Opt.some(TlsOpenTcpProfile),
        control_conn_id: Opt.some(1'u64),
        open_proof: Opt.some(
          LcnRchOpenProof(
            admission: encode(admission).get,
            export_ref: encode(l.wanted).get,
            route: "r1",
            access: @[0xA0'u8],
            raw_ticket: newSeq[byte](32),
          )
        ),
      )
    )
    doAssert l.judgedAre(2)
    l.core.admitHello(
      LcnRchHelloAdmit(
        id: l.judged[1], leg: Opt.some(LcnRchLeg(path: "x", hello: @[9'u8]))
      )
    )
    let joined = proc(): bool =
      l.legs.len == 1
    doAssert waitUntil(joined, 5_000)

  func total(counts: seq[uint64]): uint64 =
    for n in counts:
      result += n

  suite "tls.failures held at a stop":
    const RefusedPauseMs = 300 ## `setRefusedPauseForTests`

    proc told(r: Result[TlsStream, string]): string =
      ## What a refused peer learns, and that it learned it. A TLS 1.3 client finishes its
      ## side first and learns it from the alert.
      if r.isErr:
        return r.error
      let f = waitFor r.get.readFrame()
      if f.isErr:
        result = f.error
      waitFor r.get.abortForTests()

    test "[RUN-0587] [IMPL-DECISION G1433] whoever was refused before the stop is in the record: a listener that is stopped in the moment in which a peer learns of its refusal, by an alert or by the connection's end, has counted that failure":
      setRefusedPauseForTests(tlsServer, RefusedPauseMs)
      defer:
        setRefusedPauseForTests(tlsServer, 0)
      for how in ["not enrolled", "no TLS", "silent"]:
        checkpoint(how)
        let l = newBench(
          false,
          [a, b],
          fastConfig(
            if how == "silent":
              300
            else:
              10_000 * Slow
          ),
        )
        if how == "not enrolled":
          check "alert" in told(dialAs(l.port, c, b)).toLowerAscii
        else:
          let t = l.core.listener.tcpTo()
          if how == "no TLS":
            discard waitFor t.write("GET / HTTP/1.0\r\n\r\n")
          var buf: array[64, byte]
          try:
            # An alert, or the end.
            discard waitFor t.readOnce(addr buf[0], buf.len)
          except TransportError:
            discard
          waitFor t.closeWait()
        let stopping = l.core.stop()
        check l.failures == @[1'u64]
        waitFor stopping
        check l.failures == @[1'u64]
        l.stop()

    test "[RUN-0587] [IMPL-DECISION G1433] a process that dials and is stopped in the moment in which the other Runtime learns of the refusal has counted that failure":
      setRefusedPauseForTests(tlsClient, RefusedPauseMs)
      defer:
        setRefusedPauseForTests(tlsClient, 0)
      let l = newBench(false, [a, b], fastConfig(10_000 * Slow))
      let d = newDialler(false, fastConfig(10_000 * Slow), target = c) # `b` answers
      d.core.spawnOpenRc(l.openRc)
      let learned = proc(): bool =
        l.failures.len == 1
      require waitUntil(learned, 5_000)
      let stopping = d.core.stop()
      check d.failures == @[1'u64]
      waitFor stopping
      check d.failures == @[1'u64]
      check l.failures == @[1'u64]
      l.stop()

    test "[RUN-0587] [IMPL-DECISION G1433] a failed handshake is counted once, whatever its connection does after it, and one that succeeded is not counted, whoever ends its connection and how":
      # Time for the peer's reset to arrive between the alert and the close.
      setRefusedPauseForTests(tlsServer, 30)
      defer:
        setRefusedPauseForTests(tlsServer, 0)
      let l = newBench(false, [a, b], fastConfig(10_000 * Slow), admits = true)
      var refused = 0
      for round in 1 .. 3:
        # Refused; the peer waits for the end, or resets its connection at once.
        discard told(dialAs(l.port, c, b))
        let r = dialAs(l.port, c, b)
        if r.isOk:
          waitFor r.get.abortForTests()
        # No TLS, a handshake cut off, and a connection that says nothing and ends.
        for bytes in ["GET / HTTP/1.0\r\n\r\n", "\x16\x03\x01\x02\x00", ""]:
          let t = l.core.listener.tcpTo()
          if bytes.len > 0:
            discard waitFor t.write(bytes)
          waitFor t.closeWait()
        inc refused, 5
      let seen = proc(): bool =
        l.core.listener.failedHandshakes == refused and l.held == 0
      check waitUntil(seen, 10_000)
      # Those that succeed: ended by the peer, cut off, and ended by the stop.
      waitFor l.admitted().close()
      waitFor l.admitted().abortForTests()
      let last = l.admitted()
      let one = proc(): bool =
        l.held == 1
      check waitUntil(one, 5_000)
      waitFor l.core.stop()
      check l.failures.total == uint64(refused)
      waitFor last.close()
      l.stop()

    test "[RUN-0587] [IMPL-DECISION G1433] a process that dials counts a refused handshake once, and one that succeeded not at all":
      let l = newBench(false, [a, b], fastConfig(10_000 * Slow))
      let wrong = newDialler(false, fastConfig(10_000 * Slow), target = c)
      for i in 1 .. 3:
        var x = l.openRc
        x.id = uint64(i)
        wrong.core.spawnOpenRc(x)
        let answered = proc(): bool =
          wrong.failed.len == i
        require waitUntil(answered, 5_000)
      waitFor wrong.core.stop()
      check wrong.failures.total == 3
      let right = newDialler(false, fastConfig(10_000 * Slow))
      right.core.spawnOpenRc(l.openRc)
      require l.judgedAre(1)
      waitFor right.core.stop()
      check right.failures.len == 0
      l.stop()

    test "[RUN-0587] [IMPL-DECISION G1433] a listener that stops sends the failures it holds before it closes its connections, which a peer that reads nothing can make last":
      var cfg = fastConfig(10_000 * Slow)
      cfg.closeWaitMs = 500
      let l = newBench(false, [a, b], cfg, admits = true)
      let s = l.admitted()
      # The peer reads no more, and this does not fit into what the systems take.
      l.core.sendRcOut(LcnRchRcOut(id: l.judged[0], frame: newSeq[byte](Large)))
      var refused = 0
      while refused < 12 and l.failures.total == uint64(refused):
        # Until one is held: a key's first is sent at once, and its window may end
        # between two of them on a slow machine.
        let r = dialAs(l.port, c, b)
        if r.isOk:
          waitFor r.get.close()
        inc refused
        let seen = proc(): bool =
          l.core.listener.failedHandshakes == refused
        require waitUntil(seen, 5_000)
      check l.failures.total == uint64(refused - 1)
      let stopping = l.core.stop()
      check l.failures.total == uint64(refused)
      check not stopping.finished
      waitFor stopping
      check l.failures.total == uint64(refused)
      waitFor s.close()
      l.stop()

    test "[RUN-0587] [IMPL-DECISION G1433] a target process's core that stops sends the failures it holds before it closes its connections":
      let cfg = fastConfig(10_000 * Slow)
      let gone = newBench(false, [a, b], cfg)
      let nobody = gone.port
      gone.stop()
      let l = newBench(false, [a, b], cfg)
      let d = newDialler(false, cfg)
      d.core.spawnOpenRc(l.openRc)
      require l.judgedAre(1)
      var dials = 0
      while dials < 12 and d.failures.total == uint64(dials):
        inc dials
        var x = l.openRc
        x.id = uint64(1 + dials)
        x.port = nobody
        d.core.spawnOpenRc(x)
        let seen = proc(): bool =
          d.failed.len == dials
        require waitUntil(seen, 5_000)
      check d.failures.total == uint64(dials - 1)
      let stopping = d.core.stop()
      check d.failures.total == uint64(dials)
      check not stopping.finished
      waitFor stopping
      check d.failures.total == uint64(dials)
      l.stop()

  suite "tls.why a session ended":
    ## [IMPL-DECISION G1457] What the reason of an end goes through on its way.
    const Refusal = ecNotAuthorised

    proc next(leg: LegTransport): Opt[seq[byte]] =
      ## The next frame of the leg; none at its end.
      let f = leg.readLeg(Large)
      doAssert (waitFor f.withTimeout(milliseconds(5_000 * Slow))), "the leg stays open"
      f.value

    test "[SPEC TRANSPORT §8.1] [IMPL-DECISION G1457] a frame of the peer that meets a leg which the provider has just closed does not cost the peer the ProtocolError that names why, and a peer that reads nothing holds nothing up":
      var cfg = fastConfig(10_000 * Slow)
      cfg.closeWaitMs = 500
      for reads in [true, false]:
        checkpoint("the peer reads: " & $reads)
        let l = newBench(false, [a, b], cfg, admits = true)
        l.leg = Opt.some(LcnRchLeg(path: "x", hello: @[9'u8]))
        let s = l.dial()
        check (waitFor s.writeFrame(@[1'u8])).isOk
        let joined = proc(): bool =
          l.legs.len == 1
        require waitUntil(joined, 5_000)
        let provider = l.legs[0]
        check provider.next == Opt.some(@[9'u8])
        check (waitFor provider.writeLeg(@[7'u8]))
        check (waitFor s.readFrame()).get.get.body == @[7'u8]
        if reads:
          setRelayPauseMsForTests(100)
        else: # more than the systems take
          check (waitFor provider.writeLeg(newSeq[byte](Large)))
        check (waitFor provider.writeLeg(protocolErrorBody(Refusal)))
        waitFor provider.closeWait()
        let began = Moment.now()
        check (waitFor s.writeFrame(@[2'u8])).isOk
        if reads:
          let f = waitFor s.readFrame()
          check f.isOk and f.get.isSome
          if f.isOk and f.get.isSome:
            check f.get.get.body == protocolErrorBody(Refusal)
        else:
          let freed = proc(): bool =
            l.held == 0
          check waitUntil(freed, 5_000)
          check Moment.now() - began >= milliseconds(RefusalMs)
        setRelayPauseMsForTests(0)
        waitFor s.close()
        l.stop()

    test "[SPEC RUNTIME §9.3.9.2] [IMPL-DECISION G1457] the consumer's end of a provider session under Open Admission is told NOT_AUTHORISED when the Control connection is lost, and nothing when its own Runtime closes that connection or when the session alone is lost":
      type How = enum
        hwControlLost = "the Control connection is lost"
        hwControlClosed = "its own Runtime closes the Control connection"
        hwSessionLost = "the provider session alone is lost"

      for how in How:
        checkpoint($how)
        let l = newBench(true, [], fastConfig(10_000 * Slow))
        let d = newDialler(true, fastConfig(10_000 * Slow))
        l.join(d, l.admit(d))
        let provider = l.legs[0]
        check provider.next == Opt.some(@[9'u8])
        let hello = helloRequest("p1", @[], default(Digest)).expect("a Hello")
        check (waitFor provider.writeLeg(hello))
        let ready = proc(): bool =
          d.ready == @[2'u64]
        require waitUntil(ready, 5_000)
        let (consumer, served) = legPair()
        let serving = d.core.serveLeg(served)
        check (
          waitFor consumer.writeLeg(
            helloRequest("p1", newSeq[byte](32), default(Digest)).expect("a Hello")
          )
        )
        check consumer.next == Opt.some(hello)
        case how
        of hwControlLost:
          l.core.closeConn(l.judged[0])
        of hwControlClosed:
          d.core.closeConn(1)
        of hwSessionLost:
          l.core.closeConn(l.judged[1])
        if how == hwControlLost:
          check consumer.next == Opt.some(protocolErrorBody(Refusal))
        check consumer.next == Opt.none(seq[byte])
        waitFor consumer.closeWait()
        waitFor serving
        waitFor d.core.stop()
        l.stop()

  suite "tls.silent peer":
    test "[SPEC TRANSPORT §8.4.3.1] [IMPL-DECISION G1353] both ends of an Open Admission Control connection and of its provider sessions have keep-alive with the configured times, and both ends of the Control connection alone the limit on unacknowledged data; a Mutual connection has neither":
      var cfg = fastConfig(10_000 * Slow)
      cfg.keepAliveIdleMs = 21_000
      cfg.keepAliveIntervalMs = 7_000
      cfg.keepAliveProbes = 4
      cfg.unacknowledgedMs = 44_000
      let l = newBench(true, [], cfg)
      let d = newDialler(true, cfg)
      let admission = l.admit(d)
      let control = tcpEnds(l.port)
      check control.len == 2
      for e in control:
        checkpoint("the Control connection's end, accepted: " & $e.accepted)
        check timesOf(e.fd) == (true, 21, 7, 4, 44_000)
      l.join(d, admission)
      let session = tcpEnds(l.port).filterIt(it notin control)
      check session.len == 2
      for e in session:
        checkpoint("the provider session's end, accepted: " & $e.accepted)
        check timesOf(e.fd) == (true, 21, 7, 4, 0)
      check l.said.len == 0 and d.said.len == 0
      waitFor d.core.stop()
      l.stop()
      # [G1353] left for later
      let ml = newBench(false, [a, b], cfg)
      let md = newDialler(false, cfg)
      md.core.spawnOpenRc(ml.openRc)
      require ml.judgedAre(1)
      let mutual = tcpEnds(ml.port)
      check mutual.len == 2
      for e in mutual:
        checkpoint("the Mutual connection's end, accepted: " & $e.accepted)
        check timesOf(e.fd) == NoTimes
      waitFor md.core.stop()
      ml.stop()

    test "[IMPL-DECISION G1353] a listener or target process serves with the times of its Runtime's configuration":
      var cfg = fastConfig()
      cfg.keepAliveIdleMs = 21_000
      cfg.keepAliveIntervalMs = 7_000
      cfg.keepAliveProbes = 4
      cfg.unacknowledgedMs = 44_000
      check configOf(limitsOf(cfg)).get == cfg

    test "[IMPL-DECISION G1353] a socket option that the system refuses is said once by the listener, and every connection is served":
      let l = newBench(true, [], fastConfig(10_000 * Slow), admits = true)
      refuseTcpOptionForTests(Opt.some(tcUserTimeout))
      var all: seq[TlsStream]
      for _ in 0 ..< 2:
        all.add(l.admitted())
      refuseTcpOptionForTests(Opt.none(TcpOption))
      check l.said.len == 1 and "TCP_USER_TIMEOUT" in l.said[0]
      check l.held == 2
      for s in all:
        waitFor s.close()
      l.stop()

    test "[SPEC TRANSPORT §8.4.3.1] [IMPL-DECISION G1353] a consumer that takes no events for longer than the limit on unacknowledged data keeps its provider session, and gets them all afterwards":
      const Events = 2 * 1024 * 1024 ## more than the reader's end takes unread
      var cfg = fastConfig(10_000 * Slow)
      cfg.progressWaitMs = 600_000 # this limit is not the one looked at (G1344)
      cfg.keepAliveIdleMs = 1_000
      cfg.keepAliveIntervalMs = 1_000
      cfg.keepAliveProbes = 2
      cfg.unacknowledgedMs = 1_000
      let l = newBench(true, [], cfg, admits = true)
      l.leg = Opt.some(LcnRchLeg(path: "x", hello: @[9'u8]))
      let s = l.dial()
      var size = 64 * 1024.cint
      doAssert px.setsockopt(
        px.SocketHandle(s.fdForTests),
        px.SOL_SOCKET,
        px.SO_RCVBUF,
        addr size,
        px.SockLen(sizeof(size)),
      ) == 0
      check (waitFor s.writeFrame(@[1'u8])).isOk
      let joined = proc(): bool =
        l.legs.len == 1
      require waitUntil(joined, 5_000)
      let given = l.legs[0].write(
        @(prefixOf(1)) & @[7'u8] & @(prefixOf(Events)) & newSeq[byte](Events)
      )
      let answer = waitFor s.readFrame()
      check answer.isOk and answer.get.isSome and answer.get.get.body == @[7'u8]
      waitFor sleepAsync(milliseconds(4_000)) # the systems' own clocks decide
      check l.held == 1
      let events = waitFor s.readFrame()
      check events.isOk and events.get.isSome
      if events.isOk and events.get.isSome:
        check events.get.get.body.len == Events
      check (waitFor given.withTimeout(milliseconds(5_000 * Slow)))
      waitFor s.close()
      l.stop()

    test "[IMPL-DECISION G1353] when the path to the peer is gone, either end of an Open Admission Control connection ends within its times, idle or with data under way, and the listener's end of an idle provider session too":
      type Way = enum
        idleControl
        busyControl
        idleSession
        diallingControl

      var cfg = fastConfig(60_000)
      cfg.keepAliveIdleMs = 1_000
      cfg.keepAliveIntervalMs = 1_000
      cfg.keepAliveProbes = 2
      cfg.unacknowledgedMs = 3_000
      var lost = true
      for way in Way:
        checkpoint($way)
        let l = newBench(true, [], cfg, admits = way != diallingControl)
        if way == idleSession:
          l.leg = Opt.some(LcnRchLeg(path: "x", hello: @[9'u8]))
        var s: TlsStream
        var d: Dialler
        if way == diallingControl:
          d = newDialler(true, cfg)
          d.core.spawnOpenRc(l.openRc)
          require l.judgedAre(1)
        else:
          s = l.dial()
          check (waitFor s.writeFrame(helloTo(Control))).isOk
          require l.judgedAre(1)
          if way == idleSession:
            let joined = proc(): bool =
              l.legs.len == 1
            require waitUntil(joined, 5_000)
          else:
            check (waitFor s.readFrame()).isOk
        waitFor sleepAsync(milliseconds(300)) # what was sent is acknowledged
        lost = losePath(tcpEnds(l.port).filterIt(it.accepted == (d != nil))[0].fd)
        if lost:
          if way == busyControl:
            l.core.sendRcOut(LcnRchRcOut(id: l.judged[0], frame: @[1'u8]))
          let ended = proc(): bool =
            if d != nil:
              d.failed.len == 1
            else:
              l.ended.len == 1
          check waitUntil(ended, 15_000)
          if d != nil:
            check d.failed == @[ecTransport]
        if d != nil:
          waitFor d.core.stop()
        if s != nil:
          waitFor s.close()
        l.stop()
        if not lost:
          break
      if not lost:
        skip()

  suite "tls.revocation sweep":
    test "[TRN-0463] [TRN-0465] a sweep of the open streams waits for the closes of all its victims together, whether for a trust update, one peer or all":
      const CloseWaitMs = 1_500
      var cfg = fastConfig(10_000 * Slow)
      cfg.closeWaitMs = CloseWaitMs
      for way in 0 .. 2:
        checkpoint($way)
        let big = newSeq[byte](Large)
        let flood: StreamHandler = proc(
            s: TlsStream
        ): Future[void] {.async: (raises: []), gcsafe.} =
          try:
            discard await s.writeFrame(big)
            discard await s.readFrame()
          except CancelledError:
            discard
        let l = serve(
          "127.0.0.1",
          0,
          serverContext(b),
          anyEnrolled(enrolled([a, b]), fixedClock(nowPosix())),
          keySigner(b.key, tlsServer),
          cfg,
          flood,
        ).get
        var all: seq[TlsStream]
        for _ in 0 ..< 4: # none reads
          let dialled = dialAs(l.localPort, a, b)
          if dialled.isErr:
            let told = proc(): bool =
              l.failedHandshakes > 0
            discard waitUntil(told, 2_000)
            checkpoint(dialled.error & "; the listener said: " & l.lastFailure)
          require dialled.isOk
          all.add(dialled.get)
        let ready = proc(): bool =
          l.registry.len == 4
        let served = waitUntil(ready, 2_000)
        checkpoint(
          "of 4 streams the listener serves " & $l.registry.len & "; it said: " &
            l.lastFailure
        )
        require served
        waitFor sleepAsync(milliseconds(200))
        let began = Moment.now()
        case way
        of 0:
          check (waitFor l.registry.recheckTrust(enrolled([b]))) == 4
        of 1:
          check (waitFor l.registry.closePeer(a.id)) == 4
        else:
          waitFor l.registry.closeAll()
        check Moment.now() - began < milliseconds(3 * CloseWaitMs)
        check l.registry.len == 0
        for s in all:
          waitFor s.close()
        waitFor l.close()

freeContexts()
for p in [a, b, c]:
  p.free()
for p in oddParties:
  p.free()
