## Shared TLS CertificateVerify signing core (DECISIONS G323, G409, G410, G125 (b)).
##
## Libcrypto-only (`p256.nim`, zero `libssl` symbols): enforces `checkSignInput`
## for the fixed `TlsRole` and a per-process / per-worker token-bucket `RateLimit`
## (100 signatures/s, burst 200) before signing with the Runtime's P-256 TLS key.
## Shared by the in-process remote supervisor (`runtime/remoteinproc.nim`) and
## available to `logosd` / `logos_keyholder` without pulling `libssl`.

{.push raises: [], gcsafe.}

import std/monotimes
import results
import ./[p256, signing]

export p256, signing, results

const
  HolderRate* = 100 ## [IMPL] key holder signatures per second
  HolderBurst* = 200 ## [IMPL] key holder burst
  ProcessRate* = 100 ## [IMPL] per-listener / per-target limit, per second
  ProcessBurst* = 200 ## [IMPL] per-listener / per-target burst

type
  RateLimit* = object
    ## [IMPL] A token bucket: `burst` tokens at most, `rate` more a second.
    rate: float64
    burst: float64
    tokens: float64
    last: int64 ## monotonic nanoseconds of the last refill

  SignCount* = object
    signed*: uint64
    refused*: uint64

  ProcessSigning* = object
    ## One listener's or target's fixed signing role and independent rate limit.
    role*: TlsRole
    limit*: RateLimit

func newRateLimit*(rate, burst: int): RateLimit =
  RateLimit(
    rate: float64(rate), burst: float64(burst), tokens: float64(burst), last: -1
  )

proc monoNs*(): int64 =
  getMonoTime().ticks

proc take*(r: var RateLimit, now: int64): bool =
  ## One token, if the bucket holds one at `now` (monotonic nanoseconds).
  if r.last >= 0 and now > r.last:
    r.tokens = min(r.burst, r.tokens + float64(now - r.last) * r.rate / 1e9)
  r.last = max(r.last, now)
  if r.tokens < 1.0:
    return false
  r.tokens -= 1.0
  true

func newProcessSigning*(role: TlsRole): ProcessSigning =
  ProcessSigning(role: role, limit: newRateLimit(ProcessRate, ProcessBurst))

proc signWith*(
    key: P256Key,
    role: TlsRole,
    alg: uint16,
    input: openArray[byte],
    limit: var RateLimit,
    count: var SignCount,
    now: int64,
): SignResult =
  ## [G323, G410] Refused over the rate limit or when `checkSignInput` refuses
  ## `input` for `role`; otherwise signs with `key` (`ecdsa_secp256r1_sha256`).
  if not limit.take(now) or checkSignInput(role, alg, input).isErr:
    inc count.refused
    return refused()
  let sig = signP256(key, input).valueOr:
    return unavailable()
  inc count.signed
  signed(sig)

{.pop.}
