## PM §14: the package error codes, as the package/ modules report them.

{.push raises: [].}

from std/strutils import toHex, toLowerAscii
import logos_sdk_common/cbor/utf8

type
  PackageErrorCode* = enum
    ## [SPEC PM §14] `logos.package_manager.package_error_code`, in CDDL order
    ## (a test checks it against the mirrored block).
    pecDenied = "denied"
    pecInvalidRequest = "invalid-request"
    pecUnsupportedSource = "unsupported-source"
    pecPackageUnavailable = "package-unavailable"
    pecPackageNotInstalled = "package-not-installed"
    pecPackageConflict = "package-conflict"
    pecPackageInUse = "package-in-use"
    pecInvalidPackage = "invalid-package"
    pecIncompatiblePlatform = "incompatible-platform"
    pecDependencyUnavailable = "dependency-unavailable"
    pecArtifactIntegrity = "artifact-integrity-failed"
    pecSignature = "signature-verification-failed"
    pecUnsupportedManifest = "unsupported-manifest"

  UnavailableCause* = enum
    ## [SPEC PM §14; PKG-0360; IMPL-DECISION G1455] Why an archive is not available, in words of
    ## ours: a kind, never a value. What a provider or the system said goes to the operator's
    ## log, where it is made; an answer has room for none of it.
    ucStorage = "its storage could not give it"
    ucNoStorage = "its source names no configured storage"
    ucUnreachable = "its storage could not be reached"
    ucLate = "its storage did not answer in time"
    ucTooLarge = "it is larger than this Package Manager takes"
    ucNotKept = "it could not be kept on this machine"
    ucChanged = "its storage gave another archive than the one that was judged"

  PackageError* = object
    code*: PackageErrorCode
    msg*: string
      ## local diagnostic; a Package Manager response carries at most 512 bytes
      ## of it and never host paths or protected input (§14)

func printable*(s: string): string =
  ## [IMPL-DECISION G1527] `s` as a text: an archive's header or a manifest can put any bytes
  ## into a message. A control character is written `\xNN`, and so is every byte above 7F when
  ## `s` is not UTF-8. So what comes out is UTF-8 on one line, and twice gives the same.
  let isText = isValidUtf8(s)
  var i = 0
  template hex(c: char) =
    result.add("\\x" & toHex(ord(c), 2).toLowerAscii)

  while i < s.len:
    let c = s[i]
    if c == '\xc2' and isText and s[i + 1] < '\xa0': # U+0080 to U+009F
      hex(c)
      inc i
      hex(s[i])
    elif c < ' ' or c == '\x7f' or (c > '\x7f' and not isText):
      hex(c)
    else:
      result.add(c)
    inc i

func packageError*(code: PackageErrorCode, msg: string): PackageError =
  PackageError(code: code, msg: msg.printable)

func archiveUnavailable*(about: string, cause: UnavailableCause): PackageError =
  ## [IMPL-DECISION G1455] `about`'s archive is not available. `about` is an identity or the
  ## request's own field.
  packageError(
    pecPackageUnavailable, about & ": its archive is not available: " & $cause
  )

func `$`*(e: PackageError): string =
  $e.code & ": " & e.msg
