## The transport limits of the test fixtures' Runtimes and Module Hosts
## [IMPL]: the defaults, with the Hello and admission deadlines at 60 s ×
## `Slow`, as the suites that scaled their own already have them
## (`test_hosted_routes`' `Answer`, the Package Manager and system suites).
##
## These deadlines only bound a wait, and no case that uses this helper is
## about them; a case about one sets its own. A Hello with a Module Host
## crosses the carrier both ways, since the Runtime judges it, and a thread's
## first carrier message loads the carrier's schema (`carrier_types`). A
## sandboxed consumer's own I/O loop starts only after the Runtime has
## connected for it (`host/consumer.nim` `ensureLoop`), while the provider's
## host arms its Hello deadline when it accepts, so the consumer's cold start
## counts against that deadline too. On the defaults' 10 s, CI run 50006629768
## (x86_64 tsan) failed `test_sandbox`'s B-C1 with "the Hello exchange failed
## or timed out", most likely at that deadline, and run 49964227192 (x86_64
## msan) a hosted case of `test_remote_routes`.
##
## Not covered: the bounds of the remote side, which `EngineConfig.transport`
## does not set: the TLS handshake and the remote Hello (`handshakeTimeoutMs`)
## and a remote process's start, which an `lcn.app_config` sets in `remote`
## (G1200) and a test that builds its own supervisor passes to it; the local
## leg's connect and first frame (`LegConnectMs`), which nothing sets; and the
## admission deadline of a Runtime made from an `lcn.app_config`, which has no
## field for it (`RoomyHelloMs` is for its `hello_timeout_ms`).

import ../../src/logos_core/transport/io/api, ../../src/logos_core/testing/slowdown

const RoomyHelloMs* = 60_000 * Slow ## ms: the Hello and admission deadlines

proc roomyTransport*(): TransportConfig =
  ## `defaultTransportConfig()` with the Hello and admission deadlines at
  ## `RoomyHelloMs`.
  result = defaultTransportConfig()
  result.helloTimeout = int64(RoomyHelloMs) * 1_000_000
  result.admissionTimeout = int64(RoomyHelloMs) * 1_000_000
