## What TCP was told about a peer that no longer answers, read back from this
## process's own sockets, and a path between two of them that is gone (G-TBD (b)).

type
  TcpEnd* = object ## One end, in this process, of a loopback connection.
    fd*: int
    accepted*: bool ## the listener's end

  TcpTimes* = tuple[on: bool, idleS, intervalS, probes, unacknowledgedMs: int]
    ## Keep-alive, and the limit on unacknowledged data (0: the system's).

const NoTimes* = (false, 0, 0, 0, 0)

when defined(windows):
  import std/winlean

  const
    KeepIdle = 3.cint
    KeepInterval = 17.cint
    KeepCount = 16.cint
    Unacknowledged = 5.cint ## TCP_MAXRT
    UnacknowledgedUnit = 1_000
    LastFd = 16_384
    FdStep = 4
else:
  import std/posix

  {.push header: "<netinet/tcp.h>".}
  when defined(macosx) or defined(ios):
    let
      KeepIdle {.importc: "TCP_KEEPALIVE".}: cint
      Unacknowledged {.importc: "TCP_RXT_CONNDROPTIME".}: cint
    const UnacknowledgedUnit = 1_000
  else:
    let
      KeepIdle {.importc: "TCP_KEEPIDLE".}: cint
      Unacknowledged {.importc: "TCP_USER_TIMEOUT".}: cint
    const UnacknowledgedUnit = 1
  let
    KeepInterval {.importc: "TCP_KEEPINTVL".}: cint
    KeepCount {.importc: "TCP_KEEPCNT".}: cint
  {.pop.}
  const
    LastFd = 4_096
    FdStep = 1

const Tcp = 6.cint ## IPPROTO_TCP

proc portOf(a: Sockaddr_in): uint16 =
  let b = cast[array[2, byte]](a.sin_port)
  uint16(b[0]) * 256 + b[1]

proc tcpEnds*(port: uint16): seq[TcpEnd] =
  ## This process's ends of the IPv4 connections to `port`.
  for fd in countup(0, LastFd, FdStep):
    var here, there: Sockaddr_in
    var n = SockLen(sizeof(Sockaddr_in))
    if getsockname(SocketHandle(fd), cast[ptr SockAddr](addr here), addr n) != 0:
      continue
    n = SockLen(sizeof(Sockaddr_in))
    if getpeername(SocketHandle(fd), cast[ptr SockAddr](addr there), addr n) != 0:
      continue
    if int(here.sin_family) != int(AF_INET):
      continue
    if here.portOf == port:
      result.add(TcpEnd(fd: fd, accepted: true))
    elif there.portOf == port:
      result.add(TcpEnd(fd: fd))

proc timesOf*(fd: int): TcpTimes =
  ## `NoTimes` for a socket without keep-alive and without the limit.
  proc option(level, name: cint): int =
    var v: cint
    var n = SockLen(sizeof(v))
    doAssert getsockopt(SocketHandle(fd), level, name, addr v, addr n) == 0, $name
    int(v)

  result.unacknowledgedMs = option(Tcp, Unacknowledged) * UnacknowledgedUnit
  if option(cint(SOL_SOCKET), cint(SO_KEEPALIVE)) != 0:
    result.on = true
    result.idleS = option(Tcp, KeepIdle)
    result.intervalS = option(Tcp, KeepInterval)
    result.probes = option(Tcp, KeepCount)

proc losePath*(fd: int): bool =
  ## From now on neither end of `fd`'s IPv4 connection takes the other's segments,
  ## and nothing says so, as when the path between two hosts is gone: this end's
  ## carry an MD5 signature (RFC 2385) that the other does not expect, and the
  ## other's lack the one this end wants. No other socket is concerned. False where
  ## the system has no such option: only Linux has it for every user.
  when defined(linux):
    var there: Sockaddr_in
    var n = SockLen(sizeof(Sockaddr_in))
    if getpeername(SocketHandle(fd), cast[ptr SockAddr](addr there), addr n) != 0:
      return false
    var sig: array[216, byte] ## `struct tcp_md5sig`
    copyMem(addr sig[0], addr there, sizeof(there))
    sig[130] = 4 # tcpm_keylen, the key at 136
    for i in 136 ..< 140:
      sig[i] = 1
    const TcpMd5Sig = 14.cint
    setsockopt(SocketHandle(fd), Tcp, TcpMd5Sig, addr sig[0], SockLen(sizeof(sig))) == 0
  else:
    false
