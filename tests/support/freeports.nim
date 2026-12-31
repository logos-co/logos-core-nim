## A free port of this machine, for a test that has to name it before anything listens there.

when defined(posix) or defined(windows):
  import std/atomics
  when defined(posix):
    import std/posix
  elif defined(windows):
    import ../../src/logos_core/transport/io/sock

  var given: array[65536, Atomic[bool]] ## those that `freePort` has answered with

  proc bound(): (cint, uint16) =
    ## A socket at a loopback port that the system chose, and that port.
    when defined(posix):
      let fd = socket(posix.AF_INET, posix.SOCK_STREAM, 0)
      doAssert fd.cint >= 0
      var sa: Sockaddr_in
      sa.sin_family = TSa_Family(posix.AF_INET)
      sa.sin_addr.s_addr = htonl(0x7f000001'u32)
      doAssert bindSocket(fd, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa))) == 0
      var len = SockLen(sizeof(sa))
      doAssert getsockname(fd, cast[ptr SockAddr](addr sa), addr len) == 0
      (fd.cint, ntohs(sa.sin_port))
    elif defined(windows):
      var fd: cint = -1
      var port: uint16 = 0
      doAssert winTcpBindListen("127.0.0.1", 0, 1, addr fd, addr port) == 0
      (fd, port)

  proc freePort*(): uint16 =
    ## A loopback port that nothing listens on now, another one with each call. The system
    ## may choose a port again as soon as its socket is closed, so two calls in a row could
    ## get the same one. A port that was given before stays bound here until a new one is
    ## found, so the system has to choose others.
    var taken: seq[cint]
    while true:
      let (fd, port) = bound()
      taken.add(fd)
      if not given[int(port)].exchange(true):
        result = port
        break
    for fd in taken:
      when defined(posix):
        discard posix.close(fd)
      elif defined(windows):
        discard fdClose(fd)
