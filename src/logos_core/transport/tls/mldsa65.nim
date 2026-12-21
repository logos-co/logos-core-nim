## [SPEC TRANSPORT §8.4, §8.4.1; RUNTIME §9.3.7; Owner A3] The ML-DSA-65
## (FIPS 204 / RFC 9881) credential of Logos production remote profiles in
## BoringSSL's libcrypto only: a key, its PKCS#8 form, a self-signed or
## CA-issued X.509 v3 certificate, an ML-DSA-65 CRL, the DER
## `SubjectPublicKeyInfo` a `logos.runtime_trust.trust_record` holds, and
## `mldsa65` (`0x0905`) signing for whoever holds the key (logosd's signing
## service, the key holder, tests). Nothing here writes a file.
##
## Split from the TLS engine's `boring.nim` so that logosd and logosctl can
## sign and make credentials while staying out of libssl: this module calls no
## `SSL_` function, and the layers lint (`daemon-no-ssl`) keeps every module
## logosd and logosctl reach that way. It imports the pinned binding itself,
## with the link rules every BoringSSL build needs; `boring.nim` imports it.

{.push raises: [].}

import boringssl
import results
import logos_sdk_common/base/wipe

export boringssl, results

# BoringSSL is C++. Nim links a mixed C/C++ build through the C++ driver, which
# brings the C++ runtime in, unless the configuration pins the linker: nixpkgs'
# Nim sets `gcc.linkerexe = $CC`, so on Linux the C driver links and the runtime
# must be named. macOS builds link without it. Nim's `linux` includes Android,
# whose NDK has only libc++; it is linked statically, so a binary needs no
# libc++_shared.so beside it (DECISIONS I44, I46).
when defined(android):
  {.compile: "hidden.c".}
  {.passl: "-lc++_static -lc++abi".}
elif defined(linux):
  {.compile: "hidden.c".}
  {.passl: "-lstdc++".}

# macOS sanitizer builds compile with Xcode's clang (`config.nims`), but the Nix shell's SDKROOT
# is nixpkgs' apple-sdk, which has no libc++ headers, and that clang links no C++ runtime by
# itself. Only builds that compile BoringSSL's C++ need the Xcode SDK and libc++ [IMPL].
when defined(macosx) and (defined(asan) or defined(tsan)):
  const xcodeSdk =
    staticExec("env -u DEVELOPER_DIR -u SDKROOT /usr/bin/xcrun --show-sdk-path")
  {.passc: "-isysroot " & xcodeSdk.}
  {.passl: "-isysroot " & xcodeSdk & " -lc++".}

const
  KuDigitalSignature* = 0x0080'u32 ## `KU_DIGITAL_SIGNATURE` (not in the binding)
  MbstringAsc* = 0x1001.cint ## `MBSTRING_ASC` (not in the binding)

proc sslErrors*(codes: var seq[uint32]): string =
  ## The thread's queued BoringSSL errors (libcrypto's `ERR_` queue, which
  ## libssl shares) as text, oldest first, with their packed codes added to
  ## `codes`; the queue is emptied.
  result = ""
  while true:
    let e = ERR_get_error()
    if e == 0:
      break
    codes.add(e)
    var buf: array[256, char]
    discard ERR_error_string_n(e, cast[cstring](addr buf[0]), csize_t(buf.len))
    if result.len > 0:
      result.add("; ")
    result.add($cast[cstring](addr buf[0]))

proc sslErrors*(): string =
  ## As above, without the codes.
  var codes: seq[uint32]
  sslErrors(codes)

proc copyBytes*(p: ptr uint8, n: int): seq[byte] =
  ## `n` bytes at `p` as a new sequence.
  result = newSeq[byte](n)
  if n > 0:
    copyMem(addr result[0], p, n)

type
  MlDsa65Key* = ref object
    ## An ML-DSA-65 (FIPS 204) key pair in BoringSSL's memory, which zeroes it
    ## when freed. Free it with `free`.
    pkey: ptr EVP_PKEY

  CertificateOptions* = object
    ## The certificate `selfSignedCertificate` or `issueCertificate` makes.
    ## `keyUsage`, `extendedKeyUsage`, and `basicConstraints` are X.509 v3
    ## configuration values ("" leaves the extension out).
    commonName*: string ## for people only: identity comes from trust record
    notBefore*: int64 ## POSIX seconds
    notAfter*: int64 ## POSIX seconds
    keyUsage*: string ## e.g. "critical,digitalSignature"
    extendedKeyUsage*: string ## e.g. "clientAuth,serverAuth"
    basicConstraints*: string ## e.g. "critical,CA:TRUE"

proc free*(k: MlDsa65Key) =
  if k != nil and k.pkey != nil:
    EVP_PKEY_free(k.pkey)
    k.pkey = nil

proc raw*(k: MlDsa65Key): ptr EVP_PKEY =
  ## The key for BoringSSL calls in this tree; nil once freed.
  k.pkey

proc isMlDsa65*(pkey: ptr EVP_PKEY): bool =
  ## [SPEC TRANSPORT §8.4] An ML-DSA-65 (FIPS 204 / RFC 9881) key.
  pkey != nil and EVP_PKEY_id(pkey) == EVP_PKEY_ML_DSA_65.cint

proc newMlDsa65Key*(): Result[MlDsa65Key, string] =
  ## A new ML-DSA-65 key from BoringSSL's CSPRNG.
  let pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ML_DSA_65.cint, nil)
  if pctx == nil:
    return err("cannot make an ML-DSA-65 key context: " & sslErrors())
  var pkey: ptr EVP_PKEY = nil
  let made = EVP_PKEY_keygen_init(pctx) == 1 and EVP_PKEY_keygen(pctx, addr pkey) == 1
  EVP_PKEY_CTX_free(pctx)
  if not made or pkey == nil:
    return err("cannot make an ML-DSA-65 key: " & sslErrors())
  ok(MlDsa65Key(pkey: pkey))

proc finishCbb(cbb: var CBB): Result[seq[byte], string] =
  var p: ptr uint8 = nil
  var n: csize_t = 0
  if CBB_finish(addr cbb, addr p, addr n) != 1:
    CBB_cleanup(addr cbb)
    return err("cannot encode: " & sslErrors())
  let bytes = copyBytes(p, int(n))
  OPENSSL_free(p) # OPENSSL_free zeroes what it frees
  ok(bytes)

proc toPkcs8*(k: MlDsa65Key): Result[seq[byte], string] =
  ## The private key as unencrypted PKCS#8 DER. The caller wipes it.
  if k == nil or k.pkey == nil:
    return err("no key")
  var cbb: CBB
  if CBB_init(addr cbb, 128) != 1:
    return err("cannot encode: " & sslErrors())
  if EVP_marshal_private_key(addr cbb, k.pkey) != 1:
    CBB_cleanup(addr cbb)
    return err("cannot encode the key: " & sslErrors())
  finishCbb(cbb)

proc fromPkcs8*(der: openArray[byte]): Result[MlDsa65Key, string] =
  ## [SPEC TRANSPORT §8.4; Owner A3] An ML-DSA-65 key from PKCS#8 DER, with
  ## nothing after it. Classical keys (P-256 ECDSA, Ed25519, RSA) and other
  ## ML-DSA parameter sets are rejected fail-closed. The caller wipes `der`.
  if der.len == 0:
    return err("empty key")
  var cbs = CBS(data: unsafeAddr der[0], len: csize_t(der.len))
  let pkey = EVP_parse_private_key(addr cbs)
  if pkey == nil:
    return err("not a PKCS#8 private key: " & sslErrors())
  if cbs.len != 0:
    EVP_PKEY_free(pkey)
    return err("bytes after the PKCS#8 private key")
  if not isMlDsa65(pkey):
    EVP_PKEY_free(pkey)
    return err("not an ML-DSA-65 key")
  ok(MlDsa65Key(pkey: pkey))

proc spkiDer*(k: MlDsa65Key): Result[seq[byte], string] =
  ## [SPEC RUNTIME §9.3.7] The RFC 9881 DER `SubjectPublicKeyInfo` a
  ## `logos.runtime_trust.trust_record`'s `subject_public_keys` holds.
  if k == nil or k.pkey == nil:
    return err("no key")
  var cbb: CBB
  if CBB_init(addr cbb, 2048) != 1:
    return err("cannot encode: " & sslErrors())
  if EVP_marshal_public_key(addr cbb, k.pkey) != 1:
    CBB_cleanup(addr cbb)
    return err("cannot encode the public key: " & sslErrors())
  finishCbb(cbb)

proc parseCertificate*(der: openArray[byte]): Result[ptr X509, string] =
  ## A DER certificate, with nothing after it. The caller frees it with
  ## `X509_free`.
  if der.len == 0:
    return err("empty certificate")
  var p = unsafeAddr der[0]
  let x = d2i_X509(nil, addr p, clong(der.len))
  if x == nil:
    return err("not a DER certificate: " & sslErrors())
  if cast[uint](p) - cast[uint](unsafeAddr der[0]) != uint(der.len):
    X509_free(x)
    return err("bytes after the certificate")
  ok(x)

proc certificateSpki*(der: openArray[byte]): Result[seq[byte], string] =
  ## The DER `SubjectPublicKeyInfo` of a DER certificate.
  let x = ?parseCertificate(der)
  let pk = X509_get_X509_PUBKEY(x)
  let n = i2d_X509_PUBKEY(pk, nil)
  if n <= 0:
    X509_free(x)
    return err("cannot encode the certificate's public key")
  var spki = newSeq[byte](n)
  var p = addr spki[0]
  let written = i2d_X509_PUBKEY(pk, addr p)
  X509_free(x)
  if written != n:
    return err("cannot encode the certificate's public key")
  ok(spki)

proc addExtension(x: ptr X509, nid: cint, value: string): Result[void, string] =
  if value.len == 0:
    return ok()
  let ext = X509V3_EXT_nconf_nid(nil, nil, nid, value.cstring)
  if ext == nil:
    return err("bad extension value " & value & ": " & sslErrors())
  let added = X509_add_ext(x, ext, -1) == 1
  X509_EXTENSION_free(ext)
  if not added:
    return err("cannot add an extension: " & sslErrors())
  ok()

proc fillCertificate(
    x: ptr X509,
    subjectKey: ptr EVP_PKEY,
    issuerKey: ptr EVP_PKEY,
    issuerName: ptr X509_NAME,
    o: CertificateOptions,
): Result[void, string] =
  if X509_set_version(x, X509_VERSION_3) != 1:
    return err("cannot set the version")
  let bn = BN_new()
  if bn == nil:
    return err("out of memory")
  # A positive serial of at most 127 bits, from the CSPRNG (RFC 5280 §4.1.2.2).
  let serialSet =
    BN_rand(bn, 127, -1, 0) == 1 and
    BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x)) != nil
  BN_free(bn)
  if not serialSet:
    return err("cannot set the serial number: " & sslErrors())
  if ASN1_TIME_set_posix(X509_getm_notBefore(x), o.notBefore) == nil or
      ASN1_TIME_set_posix(X509_getm_notAfter(x), o.notAfter) == nil:
    return err("cannot set the validity: " & sslErrors())
  let name = X509_get_subject_name(x)
  if X509_NAME_add_entry_by_NID(
    name,
    NID_commonName,
    MbstringAsc,
    cast[ptr uint8](o.commonName.cstring),
    cint(o.commonName.len),
    -1,
    0,
  ) != 1:
    return err("cannot set the common name: " & sslErrors())
  let effIssuer = if issuerName != nil: issuerName else: name
  if X509_set_issuer_name(x, effIssuer) != 1 or X509_set_pubkey(x, subjectKey) != 1:
    return err("cannot set the issuer or key: " & sslErrors())
  ?addExtension(x, NID_basic_constraints.cint, o.basicConstraints)
  ?addExtension(x, NID_key_usage.cint, o.keyUsage)
  ?addExtension(x, NID_ext_key_usage.cint, o.extendedKeyUsage)
  # [SPEC TRANSPORT §8.4] ML-DSA-65 uses pure FIPS 204 signing (`md == nil`).
  if X509_sign(x, issuerKey, nil) <= 0:
    return err("cannot sign the certificate: " & sslErrors())
  ok()

proc encodeX509(x: ptr X509): Result[seq[byte], string] =
  let n = i2d_X509(x, nil)
  if n <= 0:
    return err("cannot encode the certificate")
  var der = newSeq[byte](n)
  var p = addr der[0]
  if i2d_X509(x, addr p) != n:
    return err("cannot encode the certificate")
  ok(der)

proc selfSignedCertificate*(
    k: MlDsa65Key, o: CertificateOptions
): Result[seq[byte], string] =
  ## [SPEC TRANSPORT §8.4] A self-signed X.509 v3 certificate for `k` as DER:
  ## subject and issuer one common name, a random serial, `o`'s validity and
  ## extensions, signed with ML-DSA-65 (FIPS 204 / RFC 9881).
  if k == nil or k.pkey == nil:
    return err("no key")
  if o.commonName.len == 0 or o.commonName.len > 64:
    return err("the common name must be 1 to 64 octets")
  if o.notAfter < o.notBefore:
    return err("notAfter is before notBefore")
  let x = X509_new()
  if x == nil:
    return err("out of memory")
  defer:
    X509_free(x)
  ?fillCertificate(x, k.pkey, k.pkey, nil, o)
  encodeX509(x)

proc issueCertificate*(
    subjectKey: MlDsa65Key,
    issuerKey: MlDsa65Key,
    issuerCertDer: openArray[byte],
    o: CertificateOptions,
): Result[seq[byte], string] =
  ## [SPEC TRANSPORT §8.4] Issues an X.509 v3 certificate for `subjectKey`,
  ## signed by `issuerKey` with `issuerCertDer`'s subject as issuer (ML-DSA-65).
  if subjectKey == nil or subjectKey.pkey == nil or issuerKey == nil or
      issuerKey.pkey == nil:
    return err("no key")
  if o.commonName.len == 0 or o.commonName.len > 64:
    return err("the common name must be 1 to 64 octets")
  if o.notAfter < o.notBefore:
    return err("notAfter is before notBefore")
  let issuerCert = ?parseCertificate(issuerCertDer)
  defer:
    X509_free(issuerCert)
  let x = X509_new()
  if x == nil:
    return err("out of memory")
  defer:
    X509_free(x)
  ?fillCertificate(
    x, subjectKey.pkey, issuerKey.pkey, X509_get_subject_name(issuerCert), o
  )
  encodeX509(x)

proc issueCrl*(
    issuerKey: MlDsa65Key,
    issuerCertDer: openArray[byte],
    thisUpdate: int64,
    nextUpdate: int64,
    revokedCerts: openArray[seq[byte]] = [],
): Result[seq[byte], string] =
  ## [SPEC TRANSPORT §8.4] Builds and signs an X.509 v2 CRL using ML-DSA-65
  ## (RFC 9881) containing the serial numbers of `revokedCerts`.
  if issuerKey == nil or issuerKey.pkey == nil:
    return err("no key")
  let issuerCert = ?parseCertificate(issuerCertDer)
  defer:
    X509_free(issuerCert)
  let crl = X509_CRL_new()
  if crl == nil:
    return err("out of memory")
  defer:
    X509_CRL_free(crl)
  if X509_CRL_set_version(crl, 1) != 1 or
      X509_CRL_set_issuer_name(crl, X509_get_subject_name(issuerCert)) != 1:
    return err("cannot configure CRL header: " & sslErrors())
  let tThis = ASN1_TIME_set_posix(nil, thisUpdate)
  let tNext = ASN1_TIME_set_posix(nil, nextUpdate)
  if tThis == nil or tNext == nil:
    if tThis != nil:
      ASN1_TIME_free(tThis)
    if tNext != nil:
      ASN1_TIME_free(tNext)
    return err("cannot encode CRL timestamps")
  let timesOk =
    X509_CRL_set1_lastUpdate(crl, tThis) == 1 and
    X509_CRL_set1_nextUpdate(crl, tNext) == 1
  ASN1_TIME_free(tThis)
  ASN1_TIME_free(tNext)
  if not timesOk:
    return err("cannot set CRL update times: " & sslErrors())
  for rcDer in revokedCerts:
    let rc = ?parseCertificate(rcDer)
    let rev = X509_REVOKED_new()
    if rev == nil:
      X509_free(rc)
      return err("out of memory")
    let tRev = ASN1_TIME_set_posix(nil, thisUpdate)
    let okRev =
      tRev != nil and X509_REVOKED_set_serialNumber(rev, X509_get0_serialNumber(rc)) == 1 and
      X509_REVOKED_set_revocationDate(rev, tRev) == 1 and
      X509_CRL_add0_revoked(crl, rev) == 1
    if tRev != nil:
      ASN1_TIME_free(tRev)
    X509_free(rc)
    if not okRev:
      X509_REVOKED_free(rev)
      return err("cannot add revoked entry to CRL: " & sslErrors())
  if X509_CRL_sign(crl, issuerKey.pkey, nil) <= 0:
    return err("cannot sign CRL with ML-DSA-65: " & sslErrors())
  let n = i2d_X509_CRL(crl, nil)
  if n <= 0:
    return err("cannot encode CRL")
  var der = newSeq[byte](n)
  var p = addr der[0]
  if i2d_X509_CRL(crl, addr p) != n:
    return err("cannot encode CRL")
  ok(der)

proc verifyCrlMlDsa65*(
    crlDer: openArray[byte], issuerCertDer: openArray[byte]
): Result[void, string] =
  ## [SPEC TRANSPORT §8.4] Verifies that `crlDer` is a DER X.509 CRL signed
  ## with ML-DSA-65 by `issuerCertDer`'s ML-DSA-65 public key.
  if crlDer.len == 0:
    return err("empty CRL")
  var p = unsafeAddr crlDer[0]
  let crl = d2i_X509_CRL(nil, addr p, clong(crlDer.len))
  if crl == nil:
    return err("not a DER CRL: " & sslErrors())
  defer:
    X509_CRL_free(crl)
  if cast[uint](p) - cast[uint](unsafeAddr crlDer[0]) != uint(crlDer.len):
    return err("bytes after the CRL")
  if X509_CRL_get_signature_nid(crl) != NID_ML_DSA_65.cint:
    return err("CRL is not signed with ML-DSA-65")
  let issuer = ?parseCertificate(issuerCertDer)
  defer:
    X509_free(issuer)
  let key = X509_get0_pubkey(issuer)
  if not isMlDsa65(key):
    return err("CRL issuer key is not ML-DSA-65")
  if X509_CRL_verify(crl, key) != 1:
    return err("CRL ML-DSA-65 signature verification failed: " & sslErrors())
  ok()

proc sha256Of*(data: openArray[byte]): Result[seq[byte], string] =
  ## SHA-256 of `data`: what `logosctl remote credential` prints for the
  ## operator to compare a certificate by (G409).
  var md = newSeq[byte](32)
  var n: cuint = 0
  if EVP_Digest(
    if data.len > 0:
      unsafeAddr data[0]
    else:
      nil,
    csize_t(data.len),
    addr md[0],
    addr n,
    EVP_sha256(),
    nil,
  ) != 1 or n != 32:
    return err("cannot hash: " & sslErrors())
  ok(md)

proc signMlDsa65*(k: MlDsa65Key, input: openArray[byte]): Result[seq[byte], string] =
  ## [SPEC TRANSPORT §8.4] Pure ML-DSA-65 (FIPS 204) signature over `input`
  ## (3309 bytes). The signer checks the input first (`signing.checkSignInput`).
  if k == nil or k.pkey == nil:
    return err("no key")
  let md = EVP_MD_CTX_new()
  if md == nil:
    return err("out of memory")
  var n = csize_t(EVP_PKEY_size(k.pkey))
  var sig = newSeq[byte](int(n))
  let done =
    EVP_DigestSignInit(md, nil, nil, nil, k.pkey) == 1 and
    EVP_DigestSign(
      md,
      addr sig[0],
      addr n,
      if input.len > 0:
        unsafeAddr input[0]
      else:
        nil,
      csize_t(input.len),
    ) == 1
  EVP_MD_CTX_free(md)
  if not done:
    wipe(sig)
    return err("cannot sign: " & sslErrors())
  sig.setLen(int(n))
  ok(sig)

when defined(lcnTestHooks):
  ## Test-only classical P-256 credential generator for negative controls
  ## verifying fail-closed rejection of classical keys/certificates (Owner A3).
  proc newClassicalP256ForTests*(
      o: CertificateOptions
  ): Result[tuple[pkcs8: seq[byte], cert: seq[byte], spki: seq[byte]], string] =
    let pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC.cint, nil)
    if pctx == nil:
      return err("cannot make P-256 context")
    var pkey: ptr EVP_PKEY = nil
    let made =
      EVP_PKEY_keygen_init(pctx) == 1 and
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) == 1 and
      EVP_PKEY_keygen(pctx, addr pkey) == 1
    EVP_PKEY_CTX_free(pctx)
    if not made or pkey == nil:
      return err("cannot make P-256 key")
    defer:
      EVP_PKEY_free(pkey)
    var cbbPriv: CBB
    if CBB_init(addr cbbPriv, 128) != 1 or
        EVP_marshal_private_key(addr cbbPriv, pkey) != 1:
      CBB_cleanup(addr cbbPriv)
      return err("cannot encode P-256 pkcs8")
    let pkcs8 = ?finishCbb(cbbPriv)
    var cbbPub: CBB
    if CBB_init(addr cbbPub, 128) != 1 or EVP_marshal_public_key(addr cbbPub, pkey) != 1:
      CBB_cleanup(addr cbbPub)
      return err("cannot encode P-256 spki")
    let spki = ?finishCbb(cbbPub)
    let x = X509_new()
    if x == nil:
      return err("out of memory")
    defer:
      X509_free(x)
    if X509_set_version(x, X509_VERSION_3) != 1:
      return err("version")
    let bn = BN_new()
    if bn == nil:
      return err("bn")
    discard BN_rand(bn, 127, -1, 0)
    discard BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x))
    BN_free(bn)
    discard ASN1_TIME_set_posix(X509_getm_notBefore(x), o.notBefore)
    discard ASN1_TIME_set_posix(X509_getm_notAfter(x), o.notAfter)
    let name = X509_get_subject_name(x)
    discard X509_NAME_add_entry_by_NID(
      name,
      NID_commonName,
      MbstringAsc,
      cast[ptr uint8](o.commonName.cstring),
      cint(o.commonName.len),
      -1,
      0,
    )
    discard X509_set_issuer_name(x, name)
    discard X509_set_pubkey(x, pkey)
    ?addExtension(x, NID_key_usage.cint, o.keyUsage)
    ?addExtension(x, NID_ext_key_usage.cint, o.extendedKeyUsage)
    if X509_sign(x, pkey, EVP_sha256()) <= 0:
      return err("cannot sign P-256 cert")
    let cert = ?encodeX509(x)
    ok((pkcs8, cert, spki))

  proc signClassicalP256ForTests*(
      pkcs8Der: openArray[byte], input: openArray[byte]
  ): Result[seq[byte], string] =
    var cbs = CBS(data: unsafeAddr pkcs8Der[0], len: csize_t(pkcs8Der.len))
    let pkey = EVP_parse_private_key(addr cbs)
    if pkey == nil:
      return err("bad pkcs8")
    defer:
      EVP_PKEY_free(pkey)
    let md = EVP_MD_CTX_new()
    if md == nil:
      return err("oom")
    defer:
      EVP_MD_CTX_free(md)
    var n = csize_t(EVP_PKEY_size(pkey))
    var sig = newSeq[byte](int(n))
    let okSig =
      EVP_DigestSignInit(md, nil, EVP_sha256(), nil, pkey) == 1 and
      EVP_DigestSign(
        md,
        addr sig[0],
        addr n,
        if input.len > 0:
          unsafeAddr input[0]
        else:
          nil,
        csize_t(input.len),
      ) == 1
    if not okSig:
      return err("sign failed")
    sig.setLen(int(n))
    ok(sig)

{.pop.}
