## Runtime Control addresses and `connect_remote` endpoints (`remote_binding_input`)
## for the M8 and IFC-0939 tests (`test_routes` direct and boundary invariance).

import results
import logos_sdk_common/contracts/rc_types as rc_types
import ../../src/logos_core/authority/logos_capability_authority_types as ca_types
import ../../src/logos_core/runtime/rcaddress

export rcaddress

const OtherRuntime* = "0b6f3c3e-9d0f-4c1a-8f43-7a8f2b9b1a01" ## not the fixture's

proc tlsAddress*(profile = RemoteTlsTcp): rc_types.LogosNSRuntimeControlRuntimeAddress =
  rc_types.LogosNSRuntimeControlRuntimeAddress(
    kind:
      rc_types.LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
    arm_logos_NS_runtime_Tls_tcp_runtime_address: rc_types.LogosNSRuntimeTlsTcpRuntimeAddress(
      host: "node-b.logos.example",
      port: 7443,
      server_name: Opt.none(string),
      profile: profile,
    ),
  )

proc quicAddress*(profile = RemoteQuic): rc_types.LogosNSRuntimeControlRuntimeAddress =
  rc_types.LogosNSRuntimeControlRuntimeAddress(
    kind:
      rc_types.LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_Quic_runtime_address,
    arm_logos_NS_runtime_Quic_runtime_address: rc_types.LogosNSRuntimeQuicRuntimeAddress(
      host: "node-b.logos.example",
      port: 7443,
      server_name: Opt.none(string),
      profile: profile,
    ),
  )

proc unixAddress*(
    profile = Opt.none(string)
): rc_types.LogosNSRuntimeControlRuntimeAddress =
  rc_types.LogosNSRuntimeControlRuntimeAddress(
    kind:
      rc_types.LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_control_Unix_stream_runtime_address,
    arm_logos_NS_runtime_control_Unix_stream_runtime_address: rc_types.LogosNSRuntimeControlUnixStreamRuntimeAddress(
      path: "/run/logos.sock", profile: profile
    ),
  )

proc caListenerOf*(
    a: rc_types.LogosNSRuntimeControlRuntimeAddress
): ca_types.LogosNSRuntimeRemoteListenerAddress =
  case a.kind
  of rc_types.LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_Tls_tcp_runtime_address:
    var res = ca_types.LogosNSRuntimeRemoteListenerAddress(
      kind:
        ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
      arm_logos_NS_runtime_Tls_tcp_runtime_address: ca_types.LogosNSRuntimeTlsTcpRuntimeAddress(
        host: a.arm_logos_NS_runtime_Tls_tcp_runtime_address.host,
        port: a.arm_logos_NS_runtime_Tls_tcp_runtime_address.port,
        server_name: Opt.none(string),
        profile: a.arm_logos_NS_runtime_Tls_tcp_runtime_address.profile,
      ),
    )
    if a.arm_logos_NS_runtime_Tls_tcp_runtime_address.server_name.isSome:
      res.arm_logos_NS_runtime_Tls_tcp_runtime_address.server_name =
        Opt.some(a.arm_logos_NS_runtime_Tls_tcp_runtime_address.server_name.get)
    res
  of rc_types.LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_Quic_runtime_address:
    var res = ca_types.LogosNSRuntimeRemoteListenerAddress(
      kind:
        ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Quic_runtime_address,
      arm_logos_NS_runtime_Quic_runtime_address: ca_types.LogosNSRuntimeQuicRuntimeAddress(
        host: a.arm_logos_NS_runtime_Quic_runtime_address.host,
        port: a.arm_logos_NS_runtime_Quic_runtime_address.port,
        server_name: Opt.none(string),
        profile: a.arm_logos_NS_runtime_Quic_runtime_address.profile,
      ),
    )
    if a.arm_logos_NS_runtime_Quic_runtime_address.server_name.isSome:
      res.arm_logos_NS_runtime_Quic_runtime_address.server_name =
        Opt.some(a.arm_logos_NS_runtime_Quic_runtime_address.server_name.get)
    res
  of rc_types.LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_control_Unix_stream_runtime_address:
    ca_types.LogosNSRuntimeRemoteListenerAddress(
      kind:
        ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
      arm_logos_NS_runtime_Tls_tcp_runtime_address: ca_types.LogosNSRuntimeTlsTcpRuntimeAddress(
        host: "node-b.logos.example",
        port: 7443,
        server_name: Opt.none(string),
        profile: RemoteTlsTcp,
      ),
    )

proc bindingInputOf*(
    id: string,
    address: rc_types.LogosNSRuntimeControlRuntimeAddress,
    admission = Opt.none(ca_types.LogosNSRuntimeExportReference),
): seq[byte] =
  ca_types.encode(
    ca_types.LogosNSCapabilityAuthorityRemoteBindingInput(
      runtime_instance_id: id, address: caListenerOf(address), admission: admission
    )
  ).tryGet

proc endpointOf*(
    id: Opt[string], address: rc_types.LogosNSRuntimeControlRuntimeAddress
): seq[byte] =
  if id.isSome and address.remoteAddress.isSome:
    return bindingInputOf(id.get, address)
  rc_types.encode(
    rc_types.LogosNSRuntimeControlRuntimeEndpoint(
      runtime_instance_id: id, address: address
    )
  ).tryGet

proc listenerAddress*(
    a: rc_types.LogosNSRuntimeControlRuntimeAddress
): rc_types.LogosNSRuntimeRemoteListenerAddress =
  a.remoteAddress.get
