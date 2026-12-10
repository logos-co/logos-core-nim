## `sandbox_probe_module`: native consumer module for Track B sandbox breakout
## tests. Reads `<state_dir>/sandbox.cmd` during `_MODULE_init` and appends one
## result line per command to `<state_dir>/sandbox.out`.

{.push raises: [].}

import std/[os, strutils]
import logos_sdk_common/abi/types
import logos_sdk/codegen/kitrt

when defined(posix):
  {.compile: "sandbox_probe_ops.c".}

  proc cReadFile(
    path: cstring, outErrno, outBytes: ptr cint
  ): cint {.importc: "lcn_probe_read_file", cdecl.}

  proc cWriteFile(
    path, data: cstring, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_write_file", cdecl.}

  proc cUnixConnect(
    path: cstring, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_unix_connect", cdecl.}

  proc cSocketpair(
    kind: cint, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_socketpair", cdecl.}

  proc cDgramSend(
    path: cstring, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_dgram_send", cdecl.}

  proc cPairSend(
    kind: cint, path: cstring, reconnect: cint, outp: cstring, cap: cint
  ): cint {.importc: "lcn_probe_pair_send", cdecl.}

  proc cInetSocket(
    isUdp: cint, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_inet_socket", cdecl.}

  proc cNetlinkRoute(
    outErrno: ptr cint
  ): cint {.importc: "lcn_probe_netlink_route", cdecl.}

  proc cTcpConnect(
    ip: cstring, port: uint16, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_tcp_connect", cdecl.}

  proc cTcpListen(
    ip: cstring, port: uint16, outPort: ptr uint16, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_tcp_listen", cdecl.}

  proc cFork(outErrno: ptr cint): cint {.importc: "lcn_probe_fork", cdecl.}

  proc cSpawnExec(
    path: cstring, outErrno, outExit: ptr cint
  ): cint {.importc: "lcn_probe_spawn_exec", cdecl.}

  proc cPthread(outErrno: ptr cint): cint {.importc: "lcn_probe_pthread", cdecl.}

  # Fable's Track B review, findings 1, 2, 4 and 6: 0 allowed, -1 refused,
  # -2 does not apply here.
  proc cX32Socket(outErrno: ptr cint): cint {.importc: "lcn_probe_x32_socket", cdecl.}
  proc cKill(
    parent: cint, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_kill", cdecl.}

  proc cTgkillSelf(outErrno: ptr cint): cint {.importc: "lcn_probe_tgkill_self", cdecl.}

  proc cPrlimit(
    parent: cint, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_prlimit", cdecl.}

  proc cSetownParent(
    outErrno: ptr cint
  ): cint {.importc: "lcn_probe_setown_parent", cdecl.}

  proc cChmod(
    path: cstring, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_chmod", cdecl.}

  proc cChown(
    path: cstring, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_chown", cdecl.}

  proc cUtimes(
    path: cstring, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_utimes", cdecl.}

  proc cSetxattr(
    path: cstring, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_setxattr", cdecl.}

  proc cFdMeta(
    path: cstring, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_fd_meta", cdecl.}

  proc cFileSetattr(
    path: cstring, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_file_setattr", cdecl.}

  proc cTtyIoctl(
    linuxConsole: cint, outErrno: ptr cint
  ): cint {.importc: "lcn_probe_tty_ioctl", cdecl.}

  func outcome(cmd: string, rc, errn: cint): string =
    case rc
    of 0:
      cmd & " ok"
    of -2:
      cmd & " n/a"
    else:
      cmd & " err errno=" & $errn

type SandboxProbe = object
  dirBuf: array[1024, char]
  dirLen: int

func hex(p: ptr UncheckedArray[uint8], n: csize_t): string =
  const Digits = "0123456789abcdef"
  result = newString(int(n) * 2)
  for i in 0 ..< int(n):
    let b = p[i]
    result[i * 2] = Digits[int(b shr 4)]
    result[i * 2 + 1] = Digits[int(b and 0x0F)]

proc probeName(): cstring {.
    exportc: "logos_sandbox_probe_module_MODULE_name",
    dynlib,
    cdecl,
    lcnNoNimHeap: "a static string"
.} =
  "sandbox_probe_module"

proc probeInit(
    input: ptr LogosModuleInitInput, outContext: ptr ptr LogosModuleContext
): LogosResult {.exportc: "logos_sandbox_probe_module_MODULE_init", dynlib, cdecl.} =
  kitEnter()
  let p = cast[ptr SandboxProbe](allocShared0(sizeof(SandboxProbe)))
  var dir = ""
  if input.stateDir != nil:
    dir = $input.stateDir
    p.dirLen = min(dir.len, p.dirBuf.len)
    for i in 0 ..< p.dirLen:
      p.dirBuf[i] = dir[i]
  var lines: seq[string]
  if dir.len > 0:
    var cmds: seq[string]
    try:
      cmds = readFile(dir / "sandbox.cmd").splitLines
    except IOError, OSError:
      discard
    for raw in cmds:
      let line = raw.strip
      if line.len == 0:
        continue
      let parts = line.splitWhitespace
      let cmd = parts[0]
      when defined(posix):
        var errn: cint = 0
        case cmd
        of "read":
          var bytes: cint = 0
          let path =
            if parts.len > 1:
              parts[1]
            else:
              ""
          if cReadFile(cstring(path), addr errn, addr bytes) == 0:
            lines.add("read ok bytes=" & $bytes)
          else:
            lines.add("read err errno=" & $errn)
        of "write":
          let path =
            if parts.len > 1:
              parts[1]
            else:
              ""
          let payload =
            if parts.len > 2:
              parts[2]
            else:
              "x"
          if cWriteFile(cstring(path), cstring(payload), addr errn) == 0:
            lines.add("write ok")
          else:
            lines.add("write err errno=" & $errn)
        of "unix-connect":
          let path =
            if parts.len > 1:
              parts[1]
            else:
              ""
          if cUnixConnect(cstring(path), addr errn) == 0:
            lines.add("unix-connect ok")
          else:
            lines.add("unix-connect err errno=" & $errn)
        of "socketpair-stream", "socketpair-seqpacket", "socketpair-dgram",
            "socketpair-inet", "socketpair-raw":
          let kind =
            case cmd
            of "socketpair-stream": 0
            of "socketpair-seqpacket": 1
            of "socketpair-dgram": 2
            of "socketpair-inet": 3
            else: 4
          lines.add(outcome(cmd, cSocketpair(cint(kind), addr errn), errn))
        of "dgram-send":
          let path =
            if parts.len > 1:
              parts[1]
            else:
              ""
          lines.add(outcome(cmd, cDgramSend(cstring(path), addr errn), errn))
        of "seqpacket-send", "dgram-reconnect":
          # [G1070; Fable's addendum R1, R3] each step's answer, recorded.
          let path =
            if parts.len > 1:
              parts[1]
            else:
              ""
          var buf = newString(256)
          discard cPairSend(
            cint(if cmd == "seqpacket-send": 1 else: 2),
            cstring(path),
            cint(if cmd == "dgram-reconnect": 1 else: 0),
            cstring(buf),
            cint(buf.len),
          )
          buf.setLen(len(cstring(buf)))
          lines.add(cmd & " " & buf)
        of "inet-tcp":
          if cInetSocket(0, addr errn) == 0:
            lines.add("inet-tcp ok")
          else:
            lines.add("inet-tcp err errno=" & $errn)
        of "inet-udp":
          if cInetSocket(1, addr errn) == 0:
            lines.add("inet-udp ok")
          else:
            lines.add("inet-udp err errno=" & $errn)
        of "netlink-route":
          if cNetlinkRoute(addr errn) == 0:
            lines.add("netlink-route ok")
          else:
            lines.add("netlink-route err errno=" & $errn)
        of "tcp-connect":
          let ip =
            if parts.len > 1:
              parts[1]
            else:
              "127.0.0.1"
          var port: uint16 = 0
          if parts.len > 2:
            try:
              port = uint16(parseUInt(parts[2]))
            except ValueError:
              port = 0
          if cTcpConnect(cstring(ip), port, addr errn) == 0:
            lines.add("tcp-connect ok")
          else:
            lines.add("tcp-connect err errno=" & $errn)
        of "tcp-listen":
          let ip =
            if parts.len > 1:
              parts[1]
            else:
              "127.0.0.1"
          var port: uint16 = 0
          if parts.len > 2:
            try:
              port = uint16(parseUInt(parts[2]))
            except ValueError:
              port = 0
          var boundPort: uint16 = 0
          if cTcpListen(cstring(ip), port, addr boundPort, addr errn) == 0:
            lines.add("tcp-listen ok port=" & $boundPort)
          else:
            lines.add("tcp-listen err errno=" & $errn)
        of "fork":
          if cFork(addr errn) == 0:
            lines.add("fork ok")
          else:
            lines.add("fork err errno=" & $errn)
        of "spawn-exec":
          let path =
            if parts.len > 1:
              parts[1]
            else:
              ""
          var ex: cint = -1
          if cSpawnExec(cstring(path), addr errn, addr ex) == 0:
            lines.add("spawn-exec ok exit=" & $ex)
          else:
            lines.add("spawn-exec err errno=" & $errn)
        of "pthread":
          if cPthread(addr errn) == 0:
            lines.add("pthread ok")
          else:
            lines.add("pthread err errno=" & $errn)
        of "x32-socket":
          lines.add(outcome(cmd, cX32Socket(addr errn), errn))
        of "kill-parent", "kill-self":
          lines.add(outcome(cmd, cKill(cint(cmd == "kill-parent"), addr errn), errn))
        of "tgkill-self":
          lines.add(outcome(cmd, cTgkillSelf(addr errn), errn))
        of "prlimit-parent", "prlimit-self":
          lines.add(
            outcome(cmd, cPrlimit(cint(cmd == "prlimit-parent"), addr errn), errn)
          )
        of "setown-parent":
          lines.add(outcome(cmd, cSetownParent(addr errn), errn))
        of "chmod", "chown", "utimes", "setxattr", "fd-meta", "file-setattr":
          let path =
            if parts.len > 1:
              parts[1]
            else:
              ""
          let rc =
            case cmd
            of "chmod":
              cChmod(cstring(path), addr errn)
            of "chown":
              cChown(cstring(path), addr errn)
            of "utimes":
              cUtimes(cstring(path), addr errn)
            of "setxattr":
              cSetxattr(cstring(path), addr errn)
            of "file-setattr":
              cFileSetattr(cstring(path), addr errn)
            else:
              cFdMeta(cstring(path), addr errn)
          lines.add(outcome(cmd, rc, errn))
        of "tiocsti", "tioclinux":
          lines.add(outcome(cmd, cTtyIoctl(cint(cmd == "tioclinux"), addr errn), errn))
        of "rc-perms":
          var outBuf: ptr UncheckedArray[uint8]
          var outLen: csize_t
          let empty = [0xA0'u8]
          let r = input.runtimeControl.vtable.call(
            input.runtimeControl,
            "get_execution_permissions",
            cast[ptr UncheckedArray[uint8]](unsafeAddr empty[0]),
            1,
            addr outBuf,
            addr outLen,
          )
          if int64(r.code) == 0:
            lines.add("rc-perms ok " & hex(outBuf, outLen))
            input.runtimeControl.vtable.releaseResponse(
              input.runtimeControl, outBuf, outLen
            )
          else:
            lines.add("rc-perms err code=" & $int64(r.code))
        else:
          lines.add(cmd & " unknown")
    try:
      writeFile(dir / "sandbox.out", lines.join("\n") & "\n")
    except IOError, OSError:
      discard
  outContext[] = cast[ptr LogosModuleContext](p)

proc probeDestroy(
    module: ptr LogosModuleContext
) {.exportc: "logos_sandbox_probe_module_MODULE_destroy", dynlib, cdecl.} =
  kitEnter()
  if module != nil:
    deallocShared(cast[ptr SandboxProbe](module))
