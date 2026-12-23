## TRANSPORT §8.4.1; G326, I99: the `logos.remote.tls-tcp` carrier's fixed
## parameters, its `tls-tcp` address and its limits. No BoringSSL here.

{.push raises: [].}

import std/strutils
import results
import ../framing

export results

const
  ExporterLabel* = "EXPORTER-Channel-Binding"
    ## [SPEC TRANSPORT §8.4.1] RFC 9266's registered label.
  ChannelBindingLen* = 32 ## [SPEC TRANSPORT §8.4.1] the output length
  OpenProviderExporterLabel* = "EXPERIMENTAL-Logos-Open-Provider-v1"
    ## [SPEC TRANSPORT §8.4.3.4; PLAN-C3] RFC 8446 §7.5 exporter label (no NUL)
    ## for binding a separate Open Admission provider connection to its Control TLS session.
  OpenProviderProofLen* = 32
    ## [SPEC TRANSPORT §8.4.3.4; PLAN-C3] Open Admission exporter proof length.
  OpenFirstFrameLimit* = 8192'u32
    ## [SPEC TRANSPORT §2.1, §8.4.3] 8 KiB frame-body maximum for the first frame
    ## in each direction of every Open Admission session.
  FirstPieceLen* = 16 * 1024
    ## [IMPL; G1344] the most a frame's declared length reserves by itself, one
    ## TLS record; past it the body grows as its bytes arrive. A connection holds
    ## this much without drawing on `sharedLimit`, so that small frames still
    ## pass when others have used that up.
  ProgressLen* = 64 * 1024
    ## [IMPL; G1344] what `progressWaitMs` asks for, less only at a frame's end
  OpenProgressWaitMs* = 10_000 ## [IMPL; G1344] an Open Admission listener's
  OpenSharedLimit* = 128 * 1024 * 1024
    ## [IMPL; G1344] an Open Admission listener's `sharedLimit`: four frames of
    ## 16 MiB relayed at once
  SigAlgMlDsa65* = 0x0905'u16
    ## [SPEC TRANSPORT §8.4] `mldsa65` (draft-ietf-tls-mldsa-06 / FIPS 204): the
    ## only TLS 1.3 handshake signature algorithm offered or accepted.
  GroupX25519MlKem768* = 0x11EC'u16
    ## [SPEC TRANSPORT §8.4] `X25519MLKEM768` (RFC 10024): the only TLS 1.3 key
    ## exchange group offered or accepted on production remote profiles.
  GroupsList* = "X25519MLKEM768"
    ## [SPEC TRANSPORT §8.4] Strict PQ hybrid key exchange group list (no
    ## classical fallback).
  CipherAes128GcmSha256* = 0x1301'u16
    ## `TLS_AES_128_GCM_SHA256` (PROHIBITED on production remote profiles).
  CipherAes256GcmSha384* = 0x1302'u16
    ## [SPEC TRANSPORT §8.4] `TLS_AES_256_GCM_SHA384` (permitted).
  CipherChaCha20Poly1305Sha256* = 0x1303'u16
    ## [SPEC TRANSPORT §8.4] `TLS_CHACHA20_POLY1305_SHA256` (permitted).
  MaxServerNameLen* = 253 ## a DNS name's longest text form, without the final dot
  TlsTcpProfile* = "logos.remote.tls-tcp"
    ## [SPEC TRANSPORT §8.4, §8.4.1] Mutual Runtime Enrollment over TLS/TCP.
  TlsOpenTcpProfile* = "logos.remote.open.tls-tcp"
    ## [SPEC TRANSPORT §8.4.3] Open Admission over TLS/TCP.

  NoCertificateStep* = 0
    ## [G571] the step of an authentication failure where the peer presented
    ## no certificate (BoringSSL refuses it before the peer check runs)
  EnrollmentStep* = 3 ## [G571] the TLS verifier's enrollment step (`verify.nim`)
  AfterCheckStep* = 10
    ## [G571] the step of a handshake that failed after the peer's certificate
    ## passed the check: its CertificateVerify or Finished did not verify, or
    ## the peer ended it
  MaxFailureStep* = AfterCheckStep

type
  FailureCause* = enum
    ## [G571] What ended a handshake, as a listener reports it (RUN-0587).
    fcAuthentication = "authentication"
      ## the peer did not authenticate: a verifier step other than 3, no
      ## certificate (`NoCertificateStep`), or a failure after its certificate
      ## passed the check (`AfterCheckStep`)
    fcEnrollment = "enrollment" ## the verifier's step 3 (`EnrollmentStep`)
    fcVersionMismatch = "version_mismatch"
      ## [SPEC TRANSPORT §8.4] TLS version, ALPN, key-exchange group, cipher
      ## suite, or signature scheme mismatch (or `handshake_failure` alert)
    fcTimeout = "timeout" ## no handshake within `handshakeTimeoutMs`
    fcTls = "tls" ## any other TLS failure, before the peer check
    fcLocal = "local"
      ## this side's own: the signer, a peer check that could not run, no
      ## engine, the channel binding's export
    fcOverBound = "over_bound"
      ## no handshake: a connection closed unread over a listener's bound

  HandshakeFailure* = object
    ## [G571] A failed handshake's cause, and the verifier step that
    ## `fcAuthentication` and `fcEnrollment` carry (`stepOk`).
    cause*: FailureCause
    step*: Opt[int]

  TlsTcpAddress* = object
    ## RUNTIME l.1899-1905: `host`, `port`, an optional `server_name` and an
    ## optional `profile`; `tls-tcp` has no `alpn`.
    host*: string
    port*: uint16
    serverName*: string ## "" when the address has none
    profile*: string ## "" when the address has none; else `TlsTcpProfile`

  TlsConfig* = object
    ## [IMPL] I99: the carrier's limits, checked by `check` before use.
    handshakeTimeoutMs*: int ## each handshake's deadline, connect included
    maxHandshakes*: int ## a listener's handshakes at once; more are closed unread
    maxConnections*: int
      ## a listener's connections at once, handshaking or open (TRANSPORT §8.6);
      ## more are closed unread
    readBound*: int ## ciphertext taken from the socket but not yet consumed
    writeBound*: int
      ## ciphertext sealed and not yet sent (TRANSPORT §8.6): a frame that would
      ## pass it while output waits is refused; a frame alone always fits
    frameLimit*: uint32 ## the largest frame body accepted (TRANSPORT §2.1)
    peerFrameLimit*: uint32 ## the largest frame body sent (TRANSPORT §2.1)
    closeWaitMs*: int ## how long teardown waits for the reader to end
    alpn*: string
      ## [SPEC TRANSPORT §8.4.1, §8.4.3; PLAN-C5] Optional ALPN identifier.
      ## MUST be empty for `logos.remote.tls-tcp`; set to
      ## `"logos.remote.open.tls-tcp"` for Open Admission over TLS/TCP.
    firstFrameLimit*: uint32
      ## [SPEC TRANSPORT §2.1, §8.4.3] When non-zero, caps the first frame body
      ## in each direction before restoring `frameLimit`/`peerFrameLimit`
      ## (`OpenFirstFrameLimit` = 8192 B for Open Admission).
    keepAliveIdleMs*: int
      ## [IMPL; G-TBD (b)] `stream.keepAlive`: how long a connection is silent
      ## before the first probe
    keepAliveIntervalMs*: int ## between probes
    keepAliveProbes*: int ## probes without an answer that end the connection
    unacknowledgedMs*: int
      ## [IMPL; G-TBD (b)] `stream.limitUnacknowledged`: how long data sent may
      ## wait for the peer's system to acknowledge it before the connection ends
    sharedLimit*: int
      ## [SPEC TRANSPORT §8.6 (TRN-0378, TRN-0379); G1344] When non-zero, the
      ## bytes of Transport input and output that all connections of one listener
      ## may hold together, beyond `FirstPieceLen` each. A frame that does not
      ## fit ends its own connection.
    progressWaitMs*: int
      ## [SPEC TRANSPORT §8.6 (TRN-0378); G1344] When non-zero, how long a frame
      ## body being read, or output being sent, may take for its next
      ## `ProgressLen` bytes before the connection is given up: what holds
      ## `sharedLimit` has to move.

func stepOk*(f: HandshakeFailure): bool =
  ## [G571] Whether `f`'s step fits its cause: authentication takes 0 to 10
  ## but 3, enrollment takes 3, and every other cause takes none.
  case f.cause
  of fcAuthentication:
    f.step.isSome and f.step.get in 0 .. MaxFailureStep and f.step.get != EnrollmentStep
  of fcEnrollment:
    f.step == Opt.some(EnrollmentStep)
  of fcVersionMismatch, fcTimeout, fcTls, fcLocal, fcOverBound:
    f.step.isNone

const DefaultHandshakeTimeoutMs* = 10_000
  ## [IMPL; G61, G1200] Each remote handshake's default deadline, connect
  ## included: a dial's connect, its handshake and the Hello reply are three
  ## such waits one after the other, and a listener's handshake one. A host
  ## sets it with `remote.handshake_timeout_ms` (`runtime/host_config`).

const
  DefaultKeepAliveIdleMs* = 15_000
    ## [IMPL; G-TBD (b)] A peer that no longer answers is found after 30 s: 15 s
    ## of silence and three probes 5 s apart, or 30 s without an acknowledgement.
    ## A host sets the four with `remote.keep_alive_idle_ms`,
    ## `remote.keep_alive_interval_ms`, `remote.keep_alive_probes` and
    ## `remote.unacknowledged_ms` (`runtime/host_config`).
  DefaultKeepAliveIntervalMs* = 5_000
  DefaultKeepAliveProbes* = 3
  DefaultUnacknowledgedMs* = 30_000
  MinSilenceMs* = 1_000 ## the three times' range; systems count them in seconds
  MaxSilenceMs* = 600_000
  MinKeepAliveProbes* = 1
  MaxKeepAliveProbes* = 20

func defaultTlsConfig*(): TlsConfig =
  TlsConfig(
    handshakeTimeoutMs: DefaultHandshakeTimeoutMs,
    maxHandshakes: 64,
    maxConnections: 1024,
    readBound: 64 * 1024,
    writeBound: MinFrameLimit.int,
    frameLimit: MinFrameLimit,
    peerFrameLimit: MinFrameLimit,
    closeWaitMs: 2_000,
    keepAliveIdleMs: DefaultKeepAliveIdleMs,
    keepAliveIntervalMs: DefaultKeepAliveIntervalMs,
    keepAliveProbes: DefaultKeepAliveProbes,
    unacknowledgedMs: DefaultUnacknowledgedMs,
  )

func check*(c: TlsConfig): Result[void, string] =
  ## The bounds each limit must keep.
  if c.handshakeTimeoutMs < 1 or c.handshakeTimeoutMs > 600_000:
    return err("handshakeTimeoutMs must be 1 to 600000")
  if c.maxHandshakes < 1 or c.maxHandshakes > 4096:
    return err("maxHandshakes must be 1 to 4096")
  if c.maxConnections < c.maxHandshakes or c.maxConnections > 65_536:
    return err("maxConnections must be maxHandshakes to 65536")
  if c.readBound < 16 * 1024 + 256 or c.readBound > 16 * 1024 * 1024:
    return err("readBound must hold one TLS record and be at most 16 MiB")
  if c.writeBound < 16 * 1024 + 256 or c.writeBound > 1024 * 1024 * 1024:
    return err("writeBound must hold one TLS record and be at most 1 GiB")
  if c.frameLimit < MinFrameLimit:
    return err("frameLimit below 16 MiB does not conform (TRANSPORT §2.1)")
  if c.peerFrameLimit < MinFrameLimit:
    return err("peerFrameLimit below 16 MiB does not conform (TRANSPORT §2.1)")
  if c.closeWaitMs < 0 or c.closeWaitMs > 60_000:
    return err("closeWaitMs must be 0 to 60000")
  if c.alpn.len > 255:
    return err("alpn must be at most 255 octets")
  if c.firstFrameLimit > c.frameLimit or c.firstFrameLimit > c.peerFrameLimit:
    return err("firstFrameLimit must not exceed frameLimit or peerFrameLimit")
  if c.sharedLimit != 0 and
      c.sharedLimit div 2 < int(max(c.frameLimit, c.peerFrameLimit)):
    return err("sharedLimit must hold two frames of the largest size")
  if c.progressWaitMs < 0 or c.progressWaitMs > 600_000:
    return err("progressWaitMs must be 0 to 600000")
  for ms in [c.keepAliveIdleMs, c.keepAliveIntervalMs, c.unacknowledgedMs]:
    if ms < MinSilenceMs or ms > MaxSilenceMs:
      return err(
        "keepAliveIdleMs, keepAliveIntervalMs and unacknowledgedMs must be 1000 to 600000"
      )
  if c.keepAliveProbes < MinKeepAliveProbes or c.keepAliveProbes > MaxKeepAliveProbes:
    return err("keepAliveProbes must be 1 to 20")
  ok()

func isLdhLabel(s: string): bool =
  if s.len < 1 or s.len > 63 or s[0] == '-' or s[^1] == '-':
    return false
  for c in s:
    if c notin {'a' .. 'z', 'A' .. 'Z', '0' .. '9', '-'}:
      return false
  true

func checkServerName*(name: string): Result[void, string] =
  ## [SPEC TRANSPORT §8.4.1] l.1256: a `server_name` is sent as RFC 6066
  ## `host_name` SNI, so it must be a DNS name valid for that extension: ASCII
  ## LDH labels of 1 to 63 octets, at most 253 octets, no trailing dot, and not
  ## an IP literal. A last label of digits only is refused as an IPv4 literal
  ## (no top-level domain is all digits); IPv6 literals hold `:` and fail the
  ## label rule [IMPL].
  if name.len == 0:
    return err("server_name is empty")
  if name.len > MaxServerNameLen:
    return err("server_name is longer than 253 octets")
  let labels = name.split('.')
  for label in labels:
    if not isLdhLabel(label):
      return err("server_name is not a DNS name of LDH labels: " & name)
  if labels[^1].allCharsInSet(Digits):
    return err("server_name is an IP literal: " & name)
  ok()

func check*(a: TlsTcpAddress): Result[void, string] =
  if a.host.len == 0 or a.host.len > 255:
    return err("host must be 1 to 255 octets")
  if a.port == 0:
    return err("port 0 names no listener")
  if a.serverName.len > 0:
    ?checkServerName(a.serverName)
  # [SPEC TRANSPORT §8.4] l.1184: a present `profile` names the selected one,
  # and a peer rejects a mismatch rather than substitute another (l.1186).
  if a.profile.len > 0 and a.profile notin [TlsTcpProfile, TlsOpenTcpProfile]:
    return err("profile " & a.profile & " is not the one tls-tcp selects")
  ok()

{.pop.}
