## TRANSPORT §8.4.1; I99, G326, G328: one TLS 1.3 connection with mutual
## authentication, sans-I/O. An engine owns one BoringSSL connection between
## two memory buffers: the caller feeds it what the socket delivered, sends what
## it produced, answers its signing requests (`signing.nim`), and reads and
## writes application bytes once it is established. It never blocks and does no
## I/O, so the chronos driver (`stream.nim`) and any other loop can drive it.
##
## The peer's certificates are checked inside the handshake by the `PeerCheck`
## the engine was given (the enrollment checks of 5-2a, or a test's), before
## either side has sent or accepted any application data.

{.push raises: [].}

import results
import logos_sdk_common/base/[entrymarks, testhooks, wipe]
import ./[boring, params, signing, x509]

export results, signing

testHooksMarker("tls_engine")

type
  PeerIdentity* = object
    ## Who the peer authenticated as: its Runtime id, trust-record revision,
    ## trust anchor, verified leaf SPKI, verified leaf DER (direct anchor),
    ## and earliest peer-chain `notAfter` deadline (POSIX seconds).
    runtime*: string
    revision*: uint64
    anchor*: string
    spki*: seq[byte]
    certDer*: seq[byte]
    notAfter*: int64

  PeerFailure* = object
    ## Why a `PeerCheck` refused the peer: `step`, the step of the verifier's
    ## order that failed (`verify.nim`, 1 to 9), or 0 when no step ran (the
    ## check itself could not run); and `reason`, in words.
    step*: int
    reason*: string

  PeerCheck* = proc(
    chain: seq[seq[byte]], peerRole: TlsRole
  ): Result[PeerIdentity, PeerFailure] {.gcsafe, raises: [].}
    ## Checks the certificates the peer presented (DER, leaf first) for a peer
    ## acting as `peerRole`: who it is, or why it fails. It runs inside the
    ## handshake; a failure ends the handshake with a `bad_certificate` alert.

  TlsContext* = ref object
    ## One side's settings and its certificate, shared by its engines. The
    ## private key is not here: every signature comes from the `Signer`.
    ctx: ptr SSL_CTX
    role: TlsRole
    alpn: string
    ownNotAfter: int64
    withCertificate: bool
    requireClientCert: bool
    when defined(lcnTestHooks):
      relaxPostChecks: bool

  Progress* = enum
    prNeedInput ## send `takeOutput`, then feed what the peer sends
    prNeedSignature ## answer `signRequest` with `answerSignature`
    prEstablished ## authenticated; application data may flow
    prFailed ## see `failure`; send `takeOutput` (an alert) and close

  ReadKind* = enum
    rdData ## `n` bytes were read
    rdNeedInput ## feed more input
    rdClosed ## the peer sent close_notify: a clean end
    rdFailed ## see `failure`

  ReadOutcome* = object
    kind*: ReadKind
    n*: int

  TlsEngine* = ref object
    ssl: ptr SSL
    rbio: ptr BIO
    wbio: ptr BIO
    role: TlsRole
    check: PeerCheck
    peer: PeerIdentity
    checkFailure: PeerFailure
    checkFailed: bool
    checkPassed: bool
    noCertificate: bool
    versionMismatch: bool
    localFailure: bool ## the signer's failure, this side's own
    expectedAlpn: string
    expectedAlpnWire: seq[uint8]
    ownNotAfter: int64
    requireClientCert: bool
    when defined(lcnTestHooks):
      relaxPostChecks: bool
    signAlg: uint16
    signInput: seq[byte]
    signWanted: bool
    answer: SignResult
    answered: bool
    established: bool
    inputEnded: bool
    failure: string
    sessionsOffered: int
    outputPeak: int ## the most output that waited in `wbio` since it was empty

const MaxRecordPlaintext = 16 * 1024 ## RFC 8446 §5.1

let exIndex = SSL_get_ex_new_index(0, nil, nil, nil, nil)
  ## The SSL object's slot that points back to its engine.

proc engineOf(ssl: ptr SSL): TlsEngine =
  cast[TlsEngine](SSL_get_ex_data(ssl, exIndex))

proc cbSign(
    ssl: ptr SSL,
    outp: ptr uint8,
    outLen: ptr csize_t,
    maxOut: csize_t,
    alg: uint16,
    inp: ptr uint8,
    inLen: csize_t,
): enum_ssl_private_key_result_t {.
    cdecl,
    lcnOwnRuntime: "BoringSSL calls it inside the engine's own call, on that thread"
.} =
  ## BoringSSL asks for a CertificateVerify signature: record the input and
  ## suspend the handshake until `answerSignature`.
  let e = engineOf(ssl)
  if e == nil:
    return ssl_private_key_failure
  e.signAlg = alg
  e.signInput = copyBytes(inp, int(inLen))
  e.signWanted = true
  e.answered = false
  ssl_private_key_retry

proc cbComplete(
    ssl: ptr SSL, outp: ptr uint8, outLen: ptr csize_t, maxOut: csize_t
): enum_ssl_private_key_result_t {.
    cdecl,
    lcnOwnRuntime: "BoringSSL calls it inside the engine's own call, on that thread"
.} =
  let e = engineOf(ssl)
  if e == nil:
    return ssl_private_key_failure
  if not e.answered:
    return ssl_private_key_retry
  e.signWanted = false
  case e.answer.status
  of ssSigned:
    let n = e.answer.signature.len
    if n == 0 or csize_t(n) > maxOut:
      e.failure = "the signer's signature does not fit"
      e.localFailure = true
      return ssl_private_key_failure
    copyMem(outp, addr e.answer.signature[0], n)
    outLen[] = csize_t(n)
    ssl_private_key_success
  of ssRefused:
    e.failure = "the signer refused the handshake signature"
    e.localFailure = true
    ssl_private_key_failure
  of ssUnavailable:
    e.failure = "no signer answered"
    e.localFailure = true
    ssl_private_key_failure

var keyMethod = SSL_PRIVATE_KEY_METHOD(sign: cbSign, decrypt: nil, complete: cbComplete)

proc peerChain(ssl: ptr SSL): seq[seq[byte]] =
  result = @[]
  let sk = cast[ptr OPENSSL_STACK](SSL_get0_peer_certificates(ssl))
  if sk == nil:
    return
  for i in 0 ..< int(OPENSSL_sk_num(sk)):
    let b = cast[ptr CRYPTO_BUFFER](OPENSSL_sk_value(sk, csize_t(i)))
    result.add(copyBytes(CRYPTO_BUFFER_data(b), int(CRYPTO_BUFFER_len(b))))

proc cbVerify(
    ssl: ptr SSL, alert: ptr uint8
): enum_ssl_verify_result_t {.
    cdecl,
    lcnOwnRuntime: "BoringSSL calls it inside the engine's own call, on that thread"
.} =
  ## [SPEC TRANSPORT §8.4.1] l.1224-1225: the peer's credential is checked
  ## before the handshake completes, so before any Transport Hello.
  let e = engineOf(ssl)
  if e == nil or e.check == nil:
    if e != nil:
      e.localFailure = true
    alert[] = AlertInternalError
    return ssl_verify_invalid
  let peerRole = if e.role == tlsClient: tlsServer else: tlsClient
  let r = e.check(peerChain(ssl), peerRole)
  if r.isOk:
    e.peer = r.get
    e.checkPassed = true
    ssl_verify_ok
  else:
    e.checkFailure = r.error
    e.checkFailed = true
    alert[] = AlertBadCertificate
    ssl_verify_invalid

proc cbNewSession(
    ssl: ptr SSL, sess: ptr SSL_SESSION
): cint {.
    cdecl,
    lcnOwnRuntime: "BoringSSL calls it inside the engine's own call, on that thread"
.} =
  ## Counts sessions offered for resumption; none is kept (T l.1281).
  let e = engineOf(ssl)
  if e != nil:
    inc e.sessionsOffered
  0

proc cbSelectCert(
    ch: ptr SSL_CLIENT_HELLO
): enum_ssl_select_cert_result_t {.
    cdecl,
    lcnOwnRuntime: "BoringSSL calls it inside the engine's own call, on that thread"
.} =
  ## [SPEC TRANSPORT §8.4.3; PLAN-C5] When the server requires an ALPN protocol,
  ## reject a ClientHello that omits the ALPN extension before ServerHello so
  ## both sides fail closed with `VERSION_MISMATCH`.
  if ch == nil or ch.ssl == nil:
    return enum_ssl_select_cert_result_t(-1)
  let e = engineOf(ch.ssl)
  if e == nil or e.expectedAlpn.len == 0:
    return enum_ssl_select_cert_result_t(1)
  var extData: ptr uint8 = nil
  var extLen: csize_t = 0
  if SSL_early_callback_ctx_extension_get(
    ch,
    TLSEXT_TYPE_application_layer_protocol_negotiation.uint16,
    addr extData,
    addr extLen,
  ) != 1 or extLen == 0:
    e.versionMismatch = true
    return enum_ssl_select_cert_result_t(-1)
  enum_ssl_select_cert_result_t(1)

proc cbAlpnSelect(
    ssl: ptr SSL,
    outp: ptr ptr uint8,
    outLen: ptr uint8,
    inp: ptr uint8,
    inLen: cuint,
    arg: pointer,
): cint {.
    cdecl,
    lcnOwnRuntime: "BoringSSL calls it inside the engine's own call, on that thread"
.} =
  ## [SPEC TRANSPORT §8.4.3; PLAN-C5] Selects exact expected ALPN when configured
  ## (never installed when ALPN is empty, as on `logos.remote.tls-tcp`).
  ## Uses `e.expectedAlpnWire` (owned by `TlsEngine`) so `*outp` remains valid.
  let e = engineOf(ssl)
  if e == nil or e.expectedAlpnWire.len == 0:
    return SSL_TLSEXT_ERR_ALERT_FATAL.cint
  var selected: ptr uint8 = nil
  var selLen: uint8 = 0
  if SSL_select_next_proto(
    addr selected,
    addr selLen,
    addr e.expectedAlpnWire[0],
    cuint(e.expectedAlpnWire.len),
    inp,
    inLen,
  ) == OPENSSL_NPN_NEGOTIATED.cint:
    outp[] = selected
    outLen[] = selLen
    return SSL_TLSEXT_ERR_OK.cint
  e.versionMismatch = true
  SSL_TLSEXT_ERR_ALERT_FATAL.cint

proc wireAlpnList(proto: string): seq[uint8] =
  result = newSeq[uint8](1 + proto.len)
  result[0] = uint8(proto.len)
  for i, ch in proto:
    result[1 + i] = uint8(ch)

proc makeContext(
    role: TlsRole,
    certificate: openArray[byte],
    withCertificate: bool,
    alpn = "",
    requireClientCert = true,
): Result[TlsContext, string] =
  if alpn.len > 255:
    return err("ALPN protocol name exceeds 255 octets")
  var ownNotAfter = 0'i64
  if withCertificate:
    if certificate.len == 0:
      return err("cannot use an empty certificate")
    let info = ?readCertificate(certificate)
    if not info.keyIsMlDsa65 or not info.sigIsMlDsa65:
      return err("certificate is not ML-DSA-65")
    ownNotAfter = info.notAfter
  let ctx = SSL_CTX_new(TLS_method())
  if ctx == nil:
    return err("cannot make a TLS context: " & sslErrors())
  let c = TlsContext(
    ctx: ctx,
    role: role,
    alpn: alpn,
    ownNotAfter: ownNotAfter,
    withCertificate: withCertificate,
    requireClientCert: requireClientCert,
  )
  var algs = [SigAlgMlDsa65]
  var ciphers = [CipherAes256GcmSha384, CipherChaCha20Poly1305Sha256]
  # [SPEC TRANSPORT §8.4, §8.4.1] TLS 1.3 only; X25519MLKEM768 only;
  # TLS_AES_256_GCM_SHA384 / TLS_CHACHA20_POLY1305_SHA256 only;
  # mldsa65 only; no resumption, no early data.
  let configured =
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION.uint16) == 1 and
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION.uint16) == 1 and
    SSL_CTX_set_num_tickets(ctx, 0) == 1 and
    SSL_CTX_set_signing_algorithm_prefs(ctx, addr algs[0], 1) == 1 and
    SSL_CTX_set_verify_algorithm_prefs(ctx, addr algs[0], 1) == 1 and
    SSL_CTX_set1_tls13_ciphers(ctx, addr ciphers[0], nil, csize_t(ciphers.len)) == 1 and
    SSL_CTX_set1_groups_list(ctx, GroupsList) == 1
  if not configured:
    SSL_CTX_free(ctx)
    return err("cannot configure the TLS context: " & sslErrors())
  # [SPEC TRANSPORT §8.4.1, §8.4.3; PLAN-C5] `logos.remote.tls-tcp` MUST NOT
  # send, negotiate, or require ALPN (`alpn == ""`); Open Admission profiles
  # require exact ALPN negotiation (`alpn != ""`).
  if alpn.len > 0:
    case role
    of tlsClient:
      var wire = wireAlpnList(alpn)
      if SSL_CTX_set_alpn_protos(ctx, addr wire[0], csize_t(wire.len)) != 0:
        SSL_CTX_free(ctx)
        return err("cannot set client ALPN: " & sslErrors())
    of tlsServer:
      SSL_CTX_set_select_certificate_cb(ctx, cbSelectCert)
      SSL_CTX_set_alpn_select_cb(ctx, cbAlpnSelect, nil)
  discard SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF.cint)
  discard SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET.uint32)
  SSL_CTX_set_early_data_enabled(ctx, 0)
  SSL_CTX_sess_set_new_cb(ctx, cbNewSession)
  if withCertificate:
    if SSL_CTX_use_certificate_ASN1(
      ctx, csize_t(certificate.len), unsafeAddr certificate[0]
    ) != 1:
      SSL_CTX_free(ctx)
      return err("cannot use the certificate: " & sslErrors())
    SSL_CTX_set_private_key_method(ctx, addr keyMethod)
  # [SPEC TRANSPORT §8.4.1] mutual authentication: a client must present a
  # certificate, and every peer's is checked by the `PeerCheck`.
  if role == tlsClient or requireClientCert:
    SSL_CTX_set_custom_verify(
      ctx, cint(SSL_VERIFY_PEER or SSL_VERIFY_FAIL_IF_NO_PEER_CERT), cbVerify
    )
  ok(c)

proc newTlsContext*(
    role: TlsRole, certificate: openArray[byte], alpn = ""
): Result[TlsContext, string] =
  ## Settings for `role` with `certificate` (DER, ML-DSA-65), whose key the
  ## `Signer` of each connection holds. `alpn` MUST be empty for
  ## `logos.remote.tls-tcp` (`PLAN-C5`).
  makeContext(role, certificate, true, alpn = alpn)

proc newOpenServerTlsContext*(
    certificate: openArray[byte], alpn = TlsOpenTcpProfile
): Result[TlsContext, string] =
  ## [SPEC TRANSPORT §8.4.3; PLAN-C5] Server-authenticated PQ TLS 1.3 context
  ## for Open Admission (`logos.remote.open.tls-tcp`): ML-DSA-65 server cert,
  ## exact ALPN required, NEVER requests a TLS client certificate.
  if alpn.len == 0:
    return err("Open Admission requires an explicit ALPN protocol")
  makeContext(tlsServer, certificate, true, alpn = alpn, requireClientCert = false)

proc newOpenClientTlsContext*(alpn = TlsOpenTcpProfile): Result[TlsContext, string] =
  ## [SPEC TRANSPORT §8.4.3; PLAN-C5] Client context for Open Admission
  ## (`logos.remote.open.tls-tcp`): sends exact ALPN, verifies server ML-DSA-65
  ## cert via `PeerCheck`, and NEVER sends a TLS client certificate.
  if alpn.len == 0:
    return err("Open Admission requires an explicit ALPN protocol")
  makeContext(tlsClient, @[], false, alpn = alpn, requireClientCert = false)

proc requireClientCert*(c: TlsContext): bool =
  c != nil and c.requireClientCert

proc withCertificate*(c: TlsContext): bool =
  c != nil and c.withCertificate

proc free*(c: TlsContext) =
  ## Frees the settings; engines made from them keep what they need.
  if c != nil and c.ctx != nil:
    SSL_CTX_free(c.ctx)
    c.ctx = nil

proc role*(c: TlsContext): TlsRole =
  c.role

proc newEngine*(
    c: TlsContext, check: PeerCheck, serverName = ""
): Result[TlsEngine, string] =
  ## A connection in `c`'s role. A client sends `serverName` as SNI `host_name`
  ## when it is not empty (T l.1256); a server ignores it.
  if c == nil or c.ctx == nil:
    return err("no TLS context")
  if (c.role == tlsClient or c.requireClientCert) and check == nil:
    return err("no peer check")
  if c.role == tlsClient and serverName.len > 0:
    ?checkServerName(serverName)
  let ssl = SSL_new(c.ctx)
  if ssl == nil:
    return err("cannot make a TLS connection: " & sslErrors())
  let rbio = BIO_new(BIO_s_mem())
  let wbio = BIO_new(BIO_s_mem())
  if rbio == nil or wbio == nil:
    if rbio != nil:
      discard BIO_free(rbio)
    if wbio != nil:
      discard BIO_free(wbio)
    SSL_free(ssl)
    return err("out of memory")
  # A read from an empty input buffer means "wait" until the input ends.
  discard BIO_set_mem_eof_return(rbio, -1)
  SSL_set_bio(ssl, rbio, wbio)
  let e = TlsEngine(
    ssl: ssl,
    rbio: rbio,
    wbio: wbio,
    role: c.role,
    check: check,
    expectedAlpn: c.alpn,
    expectedAlpnWire: (if c.alpn.len > 0: wireAlpnList(c.alpn) else: @[]),
    ownNotAfter: c.ownNotAfter,
    requireClientCert: c.requireClientCert,
  )
  when defined(lcnTestHooks):
    e.relaxPostChecks = c.relaxPostChecks
  if SSL_set_ex_data(ssl, exIndex, cast[pointer](e)) != 1:
    SSL_free(ssl)
    return err("cannot link the TLS connection: " & sslErrors())
  case c.role
  of tlsClient:
    SSL_set_connect_state(ssl)
    if serverName.len > 0 and SSL_set_tlsext_host_name(ssl, serverName.cstring) != 1:
      SSL_free(ssl)
      return err("cannot set SNI: " & sslErrors())
  of tlsServer:
    SSL_set_accept_state(ssl)
  ok(e)

proc free*(e: TlsEngine) =
  ## Frees the connection and both buffers; the engine answers nothing after.
  if e != nil and e.ssl != nil:
    discard SSL_set_ex_data(e.ssl, exIndex, nil)
    SSL_free(e.ssl)
    e.ssl = nil
    e.rbio = nil
    e.wbio = nil
    wipe(e.answer.signature)
    if e.failure.len == 0:
      e.failure = "closed"

proc isFreed*(e: TlsEngine): bool =
  e.ssl == nil

func isVersionMismatchReason(reason: int): bool =
  ## [SPEC TRANSPORT §8.4] Negotiation/profile mismatch reasons and TLS
  ## `handshake_failure` alerts map to `VERSION_MISMATCH`.
  reason in [
    SSL_R_UNSUPPORTED_PROTOCOL.int, SSL_R_WRONG_SSL_VERSION.int,
    SSL_R_WRONG_VERSION_NUMBER.int, SSL_R_INAPPROPRIATE_FALLBACK.int,
    SSL_R_NO_SHARED_CIPHER.int, SSL_R_NO_CIPHER_MATCH.int, SSL_R_UNSUPPORTED_CIPHER.int,
    SSL_R_WRONG_CIPHER_RETURNED.int, SSL_R_NO_SHARED_GROUP.int,
    SSL_R_UNSUPPORTED_ELLIPTIC_CURVE.int, SSL_R_NO_COMMON_SIGNATURE_ALGORITHMS.int,
    SSL_R_WRONG_SIGNATURE_TYPE.int, SSL_R_INVALID_SIGNATURE_ALGORITHM.int,
    SSL_R_NO_APPLICATION_PROTOCOL.int, SSL_R_INVALID_ALPN_PROTOCOL.int,
    SSL_R_INVALID_ALPN_PROTOCOL_LIST.int, SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO.int,
    SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE.int, SSL_R_TLSV1_ALERT_PROTOCOL_VERSION.int,
    SSL_R_TLSV1_ALERT_INSUFFICIENT_SECURITY.int,
    SSL_R_TLSV1_ALERT_INAPPROPRIATE_FALLBACK.int,
    SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL.int,
  ]

proc fail(e: TlsEngine, what: string, r: cint) =
  if e.failure.len > 0:
    discard sslErrors()
    return
  if e.checkFailed:
    e.failure = "peer check failed: " & e.checkFailure.reason
    discard sslErrors()
    return
  let code = SSL_get_error(e.ssl, r)
  var codes: seq[uint32]
  let detail = sslErrors(codes)
  for c in codes:
    # [G571] BoringSSL refuses a client with no certificate before the peer
    # check (`SSL_VERIFY_FAIL_IF_NO_PEER_CERT`, tls13_both.cc).
    if c.errLib == ErrLibSsl and c.errReason == SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE:
      e.noCertificate = true
    elif c.errLib == ErrLibSsl and not e.checkPassed and
        isVersionMismatchReason(c.errReason):
      e.versionMismatch = true
  e.failure =
    if e.inputEnded and code in [SSL_ERROR_SYSCALL.cint, SSL_ERROR_ZERO_RETURN.cint] and
        detail.len == 0:
      what & ": the transport ended"
    else:
      what & ": TLS error " & $code & (if detail.len > 0: ": " & detail
      else: "")

proc feed*(e: TlsEngine, data: openArray[byte]) =
  ## Ciphertext the peer sent.
  if e.ssl == nil or data.len == 0:
    return
  discard BIO_write(e.rbio, unsafeAddr data[0], cint(data.len))

proc feedEnd*(e: TlsEngine) =
  ## The transport ended: no more input will come.
  e.inputEnded = true
  if e.ssl != nil:
    discard BIO_set_mem_eof_return(e.rbio, 0)

proc inputBuffered*(e: TlsEngine): int =
  ## Ciphertext fed and not yet consumed.
  if e.ssl == nil:
    0
  else:
    int(BIO_pending(e.rbio))

proc pendingOutput*(e: TlsEngine): int =
  if e.ssl == nil:
    0
  else:
    int(BIO_pending(e.wbio))

proc outputPeak*(e: TlsEngine): int =
  ## The most output that has waited in the buffer since it was empty. The
  ## buffer keeps that size, however little still waits, until the last of it
  ## is taken.
  if e.ssl == nil: 0 else: e.outputPeak

proc takeOutput*(e: TlsEngine, maxLen = 64 * 1024): seq[byte] =
  ## Up to `maxLen` bytes of ciphertext to send, in order.
  let n = min(e.pendingOutput, maxLen)
  if n == 0:
    return @[]
  result = newSeq[byte](n)
  let got = BIO_read(e.wbio, addr result[0], cint(n))
  result.setLen(max(int(got), 0))
  if e.pendingOutput > 0:
    return
  if e.outputPeak > FirstPieceLen:
    # BoringSSL's memory buffer never shrinks: a new one takes its place, so
    # that a connection does not keep the size of its largest output.
    let fresh = BIO_new(BIO_s_mem())
    if fresh == nil:
      return
    SSL_set0_wbio(e.ssl, fresh) # frees the old one
    e.wbio = fresh
  e.outputPeak = 0

proc cipherId*(e: TlsEngine): uint16 =
  if e.ssl == nil:
    return 0
  let c = SSL_get_current_cipher(e.ssl)
  if c == nil:
    return 0
  SSL_CIPHER_get_protocol_id(c)

proc alpnSelected*(e: TlsEngine): string =
  ## [SPEC TRANSPORT §8.4.1] l.1217: the ALPN protocol the handshake selected,
  ## "" when none. `logos.remote.tls-tcp` sets no ALPN list and no selection
  ## callback on either side, so it is always "".
  if e.ssl == nil:
    return ""
  var data: ptr uint8
  var n: cuint
  SSL_get0_alpn_selected(e.ssl, addr data, addr n)
  if data == nil or n == 0:
    return ""
  result = newString(int(n))
  copyMem(addr result[0], data, int(n))

proc verifyPostHandshake(e: TlsEngine): Result[void, string] =
  ## [SPEC TRANSPORT §8.4, §8.4.1, §8.4.3; PLAN-C5] Defense-in-depth verification
  ## before admitting any Logos message: TLS 1.3, X25519MLKEM768, PQ AEAD
  ## cipher suite, ML-DSA-65 signature algorithm, and exact ALPN rule.
  when defined(lcnTestHooks):
    if e.relaxPostChecks:
      return ok()
  if SSL_version(e.ssl) != TLS1_3_VERSION.cint:
    return err("negotiated TLS version is not TLS 1.3")
  if SSL_get_group_id(e.ssl) != GroupX25519MlKem768:
    return err("negotiated key exchange group is not X25519MLKEM768")
  let cid = e.cipherId
  if cid != CipherAes256GcmSha384 and cid != CipherChaCha20Poly1305Sha256:
    return err(
      "negotiated cipher suite is not TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256"
    )
  if e.checkPassed and SSL_get_peer_signature_algorithm(e.ssl) != SigAlgMlDsa65:
    return err("peer signature algorithm is not mldsa65")
  if e.role == tlsServer and not e.requireClientCert and peerChain(e.ssl).len > 0:
    return err("unexpected client certificate on Open Admission connection")
  let gotAlpn = e.alpnSelected
  if gotAlpn != e.expectedAlpn:
    return
      err("ALPN mismatch: expected \"" & e.expectedAlpn & "\", got \"" & gotAlpn & "\"")
  ok()

proc advance*(e: TlsEngine): Progress =
  ## Runs the handshake as far as the input allows.
  if e.failure.len > 0 or e.ssl == nil:
    return prFailed
  if e.established:
    return prEstablished
  if e.signWanted and not e.answered:
    return prNeedSignature
  ERR_clear_error()
  let r = SSL_do_handshake(e.ssl)
  if r == 1:
    let verified = e.verifyPostHandshake()
    if verified.isErr:
      e.versionMismatch = true
      e.failure = "handshake: " & verified.error
      discard SSL_shutdown(e.ssl)
      discard sslErrors()
      return prFailed
    e.established = true
    return prEstablished
  let code = SSL_get_error(e.ssl, r)
  if code == SSL_ERROR_WANT_READ:
    if e.inputEnded and e.inputBuffered == 0:
      e.failure = "handshake: the transport ended"
      return prFailed
    return prNeedInput
  if code == SSL_ERROR_WANT_PRIVATE_KEY_OPERATION and e.signWanted:
    return prNeedSignature
  e.fail("handshake", r)
  prFailed

proc signRequest*(e: TlsEngine): tuple[role: TlsRole, alg: uint16, input: seq[byte]] =
  ## What `advance` is waiting to have signed (`prNeedSignature`).
  (e.role, e.signAlg, e.signInput)

proc answerSignature*(e: TlsEngine, r: SignResult) =
  ## The signer's answer; the next `advance` goes on (or fails, for a refusal).
  if e.signWanted:
    e.answer = r
    e.answered = true

proc recheckPeer*(e: TlsEngine): Result[void, string] =
  ## Runs the peer check again, on the chain the handshake authenticated: the
  ## trust it reads may have changed since. A failure is the engine's, as one
  ## in the handshake is. A server that asked for no certificate has no peer to
  ## judge.
  if e.ssl == nil or not e.established:
    return err("not established")
  if not e.checkPassed:
    return ok()
  let r = e.check(peerChain(e.ssl), if e.role == tlsClient: tlsServer else: tlsClient)
  if r.isErr:
    e.checkFailure = r.error
    e.checkFailed = true
    e.failure = "peer check failed: " & r.error.reason
    return err(e.failure)
  e.peer = r.get
  ok()

proc readApp*(e: TlsEngine, dst: var openArray[byte]): ReadOutcome =
  ## Application bytes into `dst`, once established.
  if e.ssl == nil or not e.established or e.failure.len > 0 or dst.len == 0:
    return ReadOutcome(kind: rdFailed, n: 0)
  ERR_clear_error()
  let r = SSL_read(e.ssl, addr dst[0], cint(min(dst.len, high(cint).int)))
  if r > 0:
    return ReadOutcome(kind: rdData, n: int(r))
  let code = SSL_get_error(e.ssl, r)
  if code == SSL_ERROR_ZERO_RETURN:
    return ReadOutcome(kind: rdClosed, n: 0)
  if code == SSL_ERROR_WANT_READ and not (e.inputEnded and e.inputBuffered == 0):
    return ReadOutcome(kind: rdNeedInput, n: 0)
  if code == SSL_ERROR_WANT_READ:
    e.failure = "read: the transport ended without close_notify"
  else:
    e.fail("read", r)
  ReadOutcome(kind: rdFailed, n: 0)

proc writeApp*(e: TlsEngine, src: openArray[byte]): Result[void, string] =
  ## Application bytes, sealed into records in `takeOutput`. The output buffer
  ## grows as needed: the driver bounds how much it lets wait.
  if e.ssl == nil or not e.established:
    return err("not established")
  if e.failure.len > 0:
    return err(e.failure)
  var off = 0
  while off < src.len:
    let n = min(src.len - off, MaxRecordPlaintext)
    ERR_clear_error()
    let r = SSL_write(e.ssl, unsafeAddr src[off], cint(n))
    if r <= 0:
      e.fail("write", r)
      return err(e.failure)
    off += int(r)
  e.outputPeak = max(e.outputPeak, e.pendingOutput)
  ok()

proc shutdown*(e: TlsEngine) =
  ## Queues close_notify in `takeOutput`.
  if e.ssl != nil and e.established and e.failure.len == 0:
    ERR_clear_error()
    discard SSL_shutdown(e.ssl)
    discard sslErrors()

proc channelBinding*(e: TlsEngine): Result[seq[byte], string] =
  ## [SPEC TRANSPORT §8.4.1] l.1264-1267: RFC 9266 `tls-exporter`: the label
  ## `EXPORTER-Channel-Binding`, a zero-length context, 32 bytes.
  if e.ssl == nil or not e.established:
    return err("not established")
  var v = newSeq[byte](ChannelBindingLen)
  var none: uint8 = 0
  if SSL_export_keying_material(
    e.ssl,
    addr v[0],
    csize_t(ChannelBindingLen),
    ExporterLabel.cstring,
    csize_t(ExporterLabel.len),
    addr none,
    0,
    1,
  ) != 1:
    return err("cannot export the channel binding: " & sslErrors())
  ok(v)

proc exportKeyingMaterial*(
    e: TlsEngine, label: string, context: openArray[byte], outLen = OpenProviderProofLen
): Result[seq[byte], string] =
  ## [SPEC TRANSPORT §8.4.3.4; PLAN-C3] RFC 8446 §7.5 TLS 1.3 exporter with
  ## explicit `label` (no trailing NUL) and `context` bytes (`use_context = 1`).
  if e.ssl == nil or not e.established:
    return err("not established")
  if label.len == 0 or outLen <= 0:
    return err("invalid exporter parameters")
  var v = newSeq[byte](outLen)
  var dummy: uint8 = 0
  let ctxPtr =
    if context.len > 0:
      unsafeAddr context[0]
    else:
      addr dummy
  if SSL_export_keying_material(
    e.ssl,
    addr v[0],
    csize_t(outLen),
    label.cstring,
    csize_t(label.len),
    ctxPtr,
    csize_t(context.len),
    1,
  ) != 1:
    return err("cannot export keying material: " & sslErrors())
  ok(v)

proc established*(e: TlsEngine): bool =
  e.established

proc failure*(e: TlsEngine): string =
  e.failure

proc failureCause*(e: TlsEngine): HandshakeFailure =
  ## [SPEC TRANSPORT §8.4; G571] Why the handshake failed, once `advance` gave
  ## `prFailed`.
  if e.localFailure:
    HandshakeFailure(cause: fcLocal)
  elif e.versionMismatch:
    HandshakeFailure(cause: fcVersionMismatch)
  elif e.checkFailed:
    let step = e.checkFailure.step
    if step == EnrollmentStep:
      HandshakeFailure(cause: fcEnrollment, step: Opt.some(step))
    elif step >= 1 and step <= 9:
      HandshakeFailure(cause: fcAuthentication, step: Opt.some(step))
    else:
      HandshakeFailure(cause: fcLocal) # the check could not run
  elif e.noCertificate:
    HandshakeFailure(cause: fcAuthentication, step: Opt.some(NoCertificateStep))
  elif e.checkPassed:
    HandshakeFailure(cause: fcAuthentication, step: Opt.some(AfterCheckStep))
  else:
    HandshakeFailure(cause: fcTls)

proc peer*(e: TlsEngine): PeerIdentity =
  ## Set once the peer check passed.
  e.peer

proc ownNotAfter*(e: TlsEngine): int64 =
  ## Our own certificate's `notAfter` (POSIX seconds), or 0 when none.
  e.ownNotAfter

proc role*(e: TlsEngine): TlsRole =
  e.role

proc version*(e: TlsEngine): int =
  if e.ssl == nil:
    0
  else:
    int(SSL_version(e.ssl))

proc peerSignatureAlgorithm*(e: TlsEngine): uint16 =
  if e.ssl == nil:
    0
  else:
    SSL_get_peer_signature_algorithm(e.ssl)

proc sessionReused*(e: TlsEngine): bool =
  e.ssl != nil and SSL_session_reused(e.ssl) == 1

proc sessionsOffered*(e: TlsEngine): int =
  ## Sessions the peer offered for resumption (none with a conforming peer).
  e.sessionsOffered

proc serverNameSeen*(e: TlsEngine): string =
  ## A server's view of the client's SNI `host_name`, "" when none was sent.
  if e.ssl == nil:
    return ""
  let n = SSL_get_servername(e.ssl, TlsextNametypeHostName)
  if n == nil:
    ""
  else:
    $n

proc groupId*(e: TlsEngine): uint16 =
  if e.ssl == nil:
    0
  else:
    SSL_get_group_id(e.ssl)

when defined(lcnTestHooks):
  proc newTlsContextForTests*(
      role: TlsRole,
      certificate: openArray[byte],
      maxVersion = TLS1_3_VERSION.uint16,
      withCertificate = true,
      groupsList = GroupsList,
      tls13Ciphers: openArray[uint16] = [],
      sigAlgs: openArray[uint16] = [],
      alpn = "",
  ): Result[TlsContext, string] =
    ## Test hook (D27): settings a conforming peer never has, to verify PQ TLS
    ## refusals (`VERSION_MISMATCH`): earlier TLS version, no certificate,
    ## classical key-exchange group, TLS_AES_128_GCM_SHA256, classical
    ## signature algorithm, or unexpected ALPN.
    let c = ?makeContext(role, certificate, withCertificate, alpn = alpn)
    c.relaxPostChecks = true
    if SSL_CTX_set_min_proto_version(c.ctx, TLS1_2_VERSION.uint16) != 1 or
        SSL_CTX_set_max_proto_version(c.ctx, maxVersion) != 1:
      c.free()
      return err("cannot set the versions")
    if groupsList != GroupsList:
      if SSL_CTX_set1_groups_list(c.ctx, groupsList.cstring) != 1:
        c.free()
        return err("cannot set test groups: " & sslErrors())
    if tls13Ciphers.len > 0:
      var cs = @tls13Ciphers
      if SSL_CTX_set1_tls13_ciphers(c.ctx, addr cs[0], nil, csize_t(cs.len)) != 1:
        c.free()
        return err("cannot set test TLS 1.3 ciphers: " & sslErrors())
    if sigAlgs.len > 0:
      var sa = @sigAlgs
      if SSL_CTX_set_signing_algorithm_prefs(c.ctx, addr sa[0], csize_t(sa.len)) != 1 or
          SSL_CTX_set_verify_algorithm_prefs(c.ctx, addr sa[0], csize_t(sa.len)) != 1:
        c.free()
        return err("cannot set test signature algorithms: " & sslErrors())
    if maxVersion < TLS1_3_VERSION.uint16:
      discard SSL_CTX_set_strict_cipher_list(c.ctx, "ECDHE-ECDSA-AES128-GCM-SHA256")
    ok(c)

{.pop.}
