## D28, I99: the TLS engine's view of the pinned BoringSSL binding
## (nim-boringssl 0.0.16): the binding with its link rules and libcrypto
## helpers (`mldsa65.nim`, which imports the binding itself), and libssl's
## constants. Each test suite and program that imports either compiles all of
## BoringSSL, so they are imported only under `transport/tls/`, and no module
## outside that tree imports `tls` except the TLS programs and their one suite.
## logosd and logosctl may reach `mldsa65.nim` but never this module (the layers
## lint's `daemon-no-tls`; Tier 5 step 5-7a-1).

{.push raises: [].}

import ./mldsa65

export mldsa65

const
  TlsextNametypeHostName* = 0.cint ## `TLSEXT_NAMETYPE_host_name`
  AlertBadCertificate* = 42'u8
  AlertInternalError* = 80'u8
  ErrLibSsl* = 16 ## `ERR_LIB_SSL` (an enum value the binding gives as a type)

func errLib*(packed: uint32): int =
  ## `ERR_GET_LIB` (inline in `err.h`, not in the binding).
  int((packed shr 24) and 0xff)

func errReason*(packed: uint32): int =
  ## `ERR_GET_REASON` (inline in `err.h`, not in the binding).
  int(packed and 0xfff)

{.pop.}
