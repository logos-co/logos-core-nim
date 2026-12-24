## [SPEC RUNTIME §9.3.8; INTERFACE §5.2; TRANSPORT §8.4] Remote address
## profiles and validation for `logos.runtime.remote_listener_address` and
## `logos.capability_authority.remote_binding_input`.
##
## Recognized profiles in `513c8faa`:
## - `logos.remote.tls-tcp` (transport: `tls-tcp`, Mutual Runtime Enrollment)
## - `logos.remote.quic` (transport: `quic`, Mutual Runtime Enrollment)
## - `logos.remote.open.tls-tcp` (transport: `tls-tcp`, Open Admission)
## - `logos.remote.open.quic` (transport: `quic`, Open Admission)
##
## In Phase 3A, Open Admission profiles are recognized for transport-conflict
## checks (step 1 -> INVALID_PARAMS) and reported as unsupported in step 2
## (VERSION_MISMATCH) until Phase 3D enables `logos.remote.open.tls-tcp`.

{.push raises: [].}

import results
import logos_sdk_common/contracts/rc_types as rc_types
import ../authority/logos_capability_authority_types as ca_types

const
  RemoteTlsTcp* = "logos.remote.tls-tcp"
  RemoteQuic* = "logos.remote.quic"
  RemoteOpenTlsTcp* = "logos.remote.open.tls-tcp"
  RemoteOpenQuic* = "logos.remote.open.quic"

func isRecognizedProfile*(profile: string): bool =
  profile in [RemoteTlsTcp, RemoteQuic, RemoteOpenTlsTcp, RemoteOpenQuic]

func isSupportedProfile*(profile: string): bool =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.8; Owner A1] Supports `logos.remote.tls-tcp`
  ## (Mutual Runtime Enrollment) and `logos.remote.open.tls-tcp` (Open Admission);
  ## QUIC profiles (`logos.remote.quic`, `logos.remote.open.quic`) remain unsupported
  ## (`VERSION_MISMATCH`, matching G702).
  profile in [RemoteTlsTcp, RemoteOpenTlsTcp]

func isOpenAdmissionProfile*(profile: string): bool =
  profile in [RemoteOpenTlsTcp, RemoteOpenQuic]

func transportMatchesProfile*(isQuic: bool, profile: string): bool =
  ## True when `profile` is unrecognized (checked in step 2) OR matches `isQuic`.
  case profile
  of RemoteTlsTcp, RemoteOpenTlsTcp:
    not isQuic
  of RemoteQuic, RemoteOpenQuic:
    isQuic
  else:
    true

func profileOf*(a: rc_types.LogosNSRuntimeRemoteListenerAddress): string =
  case a.kind
  of rc_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Quic_runtime_address:
    a.arm_logos_NS_runtime_Quic_runtime_address.profile
  of rc_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address:
    a.arm_logos_NS_runtime_Tls_tcp_runtime_address.profile

func profileOf*(a: ca_types.LogosNSRuntimeRemoteListenerAddress): string =
  case a.kind
  of ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Quic_runtime_address:
    a.arm_logos_NS_runtime_Quic_runtime_address.profile
  of ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address:
    a.arm_logos_NS_runtime_Tls_tcp_runtime_address.profile

proc isOpenListenerKey*(key: openArray[byte]): bool =
  ## Whether the listener of this address serves Open Admission: `key` is the
  ## address's encoding (`remoterecords.addressKey`).
  let a = rc_types.LogosNSRuntimeRemoteListenerAddress.decode(key)
  a.isOk and profileOf(a.get) == RemoteOpenTlsTcp

func isQuic(a: ca_types.LogosNSRuntimeRemoteListenerAddress): bool =
  a.kind ==
    ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Quic_runtime_address

func mismatching*(a: rc_types.LogosNSRuntimeTlsTcpRuntimeAddress): bool =
  ## [SPEC RUNTIME §9.3.8] A `tls-tcp` address whose profile is not a valid `tls-tcp` profile.
  not isRecognizedProfile(a.profile) or not transportMatchesProfile(false, a.profile)

func mismatching*(a: rc_types.LogosNSRuntimeQuicRuntimeAddress): bool =
  ## [SPEC RUNTIME §9.3.8] A `quic` address whose profile is not a valid `quic` profile.
  not isRecognizedProfile(a.profile) or not transportMatchesProfile(true, a.profile)

func mismatching*(a: rc_types.LogosNSRuntimeRemoteListenerAddress): bool =
  case a.kind
  of rc_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Quic_runtime_address:
    a.arm_logos_NS_runtime_Quic_runtime_address.mismatching
  of rc_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address:
    a.arm_logos_NS_runtime_Tls_tcp_runtime_address.mismatching

func transportConflicts*(a: ca_types.LogosNSRuntimeRemoteListenerAddress): bool =
  ## [SPEC INTERFACE §5.2 step 1] True iff `a.profile` is recognized AND
  ## contradicts `a.transport`.
  let p = a.profileOf
  isRecognizedProfile(p) and not transportMatchesProfile(a.isQuic, p)

func remoteAddress*(
    a: rc_types.LogosNSRuntimeControlRuntimeAddress
): Opt[rc_types.LogosNSRuntimeRemoteListenerAddress] =
  ## The address as a remote one; none for `unix-stream`.
  case a.kind
  of rc_types.LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_Quic_runtime_address:
    Opt.some(
      rc_types.LogosNSRuntimeRemoteListenerAddress(
        kind:
          rc_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Quic_runtime_address,
        arm_logos_NS_runtime_Quic_runtime_address:
          a.arm_logos_NS_runtime_Quic_runtime_address,
      )
    )
  of rc_types.LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_Tls_tcp_runtime_address:
    Opt.some(
      rc_types.LogosNSRuntimeRemoteListenerAddress(
        kind:
          rc_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
        arm_logos_NS_runtime_Tls_tcp_runtime_address:
          a.arm_logos_NS_runtime_Tls_tcp_runtime_address,
      )
    )
  of rc_types.LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_control_Unix_stream_runtime_address:
    Opt.none(rc_types.LogosNSRuntimeRemoteListenerAddress)

{.pop.}
