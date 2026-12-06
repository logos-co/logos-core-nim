## TRANSPORT §8.2, §8.2.1: the peer identity of a connected unix-stream socket,
## from `SO_PEERCRED` (Linux, Android), `getpeereid` with `LOCAL_PEERPID`
## (Darwin, iOS), or `SIO_AF_UNIX_GETPEERPID` verified against an independently
## held `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE` handle to the expected
## Runtime process (Windows, DECISIONS G330).
##
## For a caller it names the process that created and bound the listener, which
## under §8.2 and §8.2.1 is the Runtime, not a Module Host serving the
## transferred descriptor (TRN-0183, TRN-0188, TRN-0360..TRN-0365).

{.push raises: [], gcsafe.}

import results
import ./[api, sock]
when defined(posix):
  from std/posix import getegid, getpid

export results

proc peerCred*(fd: cint): Result[PeerCred, string] =
  ## The connected peer's credentials (for diagnostics on callee accept and for
  ## POSIX caller checks). On Windows this queries `SIO_AF_UNIX_GETPEERPID`
  ## only and never calls `OpenProcess` (TRN-0363); Windows callers MUST use
  ## `verifyPeer` against their independently held Runtime handle.
  when defined(posix):
    var uid, gid: uint32
    var pid: int32
    let r = peerCredRaw(fd, addr uid, addr gid, addr pid)
    if r < 0:
      return err("peer credentials unavailable: " & errText(r))
    let known =
      if pid >= 0:
        Opt.some(pid)
      else:
        Opt.none(int32)
    ok(PeerCred(uid: uid, gid: gid, pid: known))
  elif defined(windows):
    var pid: uint32
    let r = winPeerPid(fd, addr pid)
    if r < 0:
      return err("peer pid unavailable: " & errText(r))
    ok(PeerCred(uid: 0, gid: 0, pid: Opt.some(int32(pid)), sid: ""))
  else:
    err("peer credentials are not supported on this platform (TRANSPORT §8.2.1)")

proc verifyPeer*(fd: cint, expected: PeerIdentity): Result[PeerCred, string] =
  ## [SPEC TRANSPORT §8.2, §8.2.1; DECISIONS G330] Verifies the connected peer
  ## against `expected` before any Hello byte is written.
  ## - POSIX: compares `SO_PEERCRED` / `getpeereid` uid with `expected.uid`.
  ## - Windows: verifies `expected.runtimeHandle` is live, its token user SID
  ##   matches `expected.expectedSid`, and `SIO_AF_UNIX_GETPEERPID` equals
  ##   `GetProcessId(expected.runtimeHandle)` (zero calls to `OpenProcess`).
  when defined(posix):
    let cred = ?peerCred(fd)
    if cred.uid != expected.uid:
      return err("the endpoint's peer is not the expected identity")
    ok(cred)
  elif defined(windows):
    var pid: uint32
    var sidBuf: array[256, char]
    var errBuf: array[256, char]
    let r = winVerifyPeerHandle(
      fd,
      uint(expected.runtimeHandle),
      cstring(expected.expectedSid),
      addr pid,
      addr sidBuf[0],
      cint(sidBuf.len),
      addr errBuf[0],
      cint(errBuf.len),
    )
    if r < 0:
      let msg = $cast[cstring](addr errBuf[0])
      return err(
        if msg.len > 0: msg else: "the endpoint's peer is not the expected identity"
      )
    ok(
      PeerCred(
        uid: 0, gid: 0, pid: Opt.some(int32(pid)), sid: $cast[cstring](addr sidBuf[0])
      )
    )
  else:
    err("peer credentials are not supported on this platform (TRANSPORT §8.2.1)")

proc selfPeerIdentity*(): Result[PeerIdentity, string] =
  ## [DECISIONS G330] Builds a `PeerIdentity` naming this process as the
  ## expected Runtime: on POSIX, `geteuid()`; on Windows, a duplicated
  ## `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE` handle to the current
  ## process together with its token user SID. Call `closePeerIdentity` when
  ## the owner drops it.
  when defined(posix):
    ok(PeerIdentity(uid: geteuid()))
  elif defined(windows):
    var h: uint
    let r = winDupRuntimeHandle(0, 0, 0, addr h)
    if r < 0:
      return err("cannot duplicate runtime process handle: " & errText(r))
    var sidBuf: array[256, char]
    let sr = winSelfSidRaw(addr sidBuf[0], cint(sidBuf.len))
    if sr < 0:
      discard winCloseHandle(h)
      return err("cannot read runtime token user SID: " & errText(sr))
    ok(
      PeerIdentity(
        uid: 0, runtimeHandle: uint64(h), expectedSid: $cast[cstring](addr sidBuf[0])
      )
    )
  else:
    err("peer identity is not supported on this platform (TRANSPORT §8.2.1)")

proc closePeerIdentity*(id: var PeerIdentity) =
  ## Releases any OS handle held by `id` (Windows `runtimeHandle`; no-op on POSIX).
  when defined(windows):
    if id.runtimeHandle != 0'u64:
      discard winCloseHandle(uint(id.runtimeHandle))
      id.runtimeHandle = 0'u64

proc effectiveUid*(): uint32 =
  ## This process's effective uid: the identity of a Runtime that creates
  ## endpoints, and what its callers expect (G58).
  geteuid()

proc selfPeerCred*(): PeerCred =
  ## [G125 (b)] Credentials of this process itself, used when adopting an
  ## in-process anonymous `socketpair` leg where XNU `getpeereid` returns
  ## `EINVAL`.
  when defined(posix):
    PeerCred(uid: geteuid(), gid: uint32(getegid()), pid: Opt.some(int32(getpid())))
  else:
    PeerCred()
