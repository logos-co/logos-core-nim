## A loopback TLS echo server and a client that dials it, for the suites that run real handshakes:
## core's `test_remote_tls` and the daemon's signing-channel cases in `test_remote_signing`
## (stepW2-X-plan §4 X0.3) [IMPL]. Each party's certificate and the checks are `tls_fixtures`'.

import results
import ./tls_fixtures, ./slowdown

export tls_fixtures

proc waitUntil*(cond: proc(): bool {.gcsafe, raises: [].}, ms: int): bool =
  ## Runs the event loop until `cond` holds, at most `ms` × `Slow`.
  let until = Moment.now() + milliseconds(ms * Slow)
  while not cond():
    if Moment.now() > until:
      return false
    waitFor sleepAsync(milliseconds(2))
  true

type Seen* = ref object ## What `echoHandler` saw of each stream it served.
  peers*: seq[string]
  bindings*: seq[seq[byte]]
  sni*: seq[string]
  alpn*: seq[string]
  versions*: seq[int]
  readErrors*: seq[string]
  frames*: int

proc echoHandler*(seen: Seen): StreamHandler =
  ## Records what the server saw, then echoes frames until the end.
  result = proc(s: TlsStream): Future[void] {.async: (raises: []), gcsafe.} =
    seen.peers.add(s.peer.runtime)
    seen.sni.add(s.engine.serverNameSeen)
    seen.alpn.add(s.engine.alpnSelected)
    seen.versions.add(s.engine.version)
    let b = s.takeChannelBinding()
    seen.bindings.add(
      if b.isOk:
        b.get
      else:
        @[]
    )
    try:
      while true:
        let f = await s.readFrame()
        if f.isErr:
          seen.readErrors.add(f.error)
          return
        if f.get.isNone:
          return
        inc seen.frames
        if (await s.writeFrame(f.get.get.body)).isErr:
          return
    except CancelledError:
      discard

proc listen*(
    server: Party,
    seen: Seen,
    known: openArray[Party],
    signer: Signer = nil,
    config = fastConfig(10_000 * Slow),
    ctx: TlsContext = nil,
    check: PeerCheck = nil,
): TlsListener =
  let sctx =
    if ctx == nil:
      serverContext(server)
    else:
      ctx
  let sig =
    if signer == nil:
      keySigner(server.key, tlsServer)
    else:
      signer
  let chk =
    if check == nil:
      pinnedCheck(known)
    else:
      check
  serve("127.0.0.1", 0, sctx, chk, sig, config, echoHandler(seen)).get

proc addressOf*(l: TlsListener, serverName = ""): TlsTcpAddress =
  TlsTcpAddress(host: "127.0.0.1", port: l.localPort, serverName: serverName)

proc dial*(
    l: TlsListener,
    client: Party,
    server: Party,
    serverName = "",
    signer: Signer = nil,
    config = fastConfig(10_000 * Slow),
    ctx: TlsContext = nil,
    registry: StreamRegistry = nil,
    check: PeerCheck = nil,
): Result[TlsStream, string] =
  let cctx =
    if ctx == nil:
      clientContext(client)
    else:
      ctx
  let sig =
    if signer == nil:
      keySigner(client.key, tlsClient)
    else:
      signer
  let chk =
    if check == nil:
      expectCheck(server)
    else:
      check
  waitFor connect(l.addressOf(serverName), cctx, chk, sig, config, registry)

proc roundTrip*(s: TlsStream, body: seq[byte]): Result[seq[byte], string] =
  ?(waitFor s.writeFrame(body))
  let f = ?(waitFor s.readFrame())
  if f.isNone:
    return err("closed")
  ok(f.get.body)
