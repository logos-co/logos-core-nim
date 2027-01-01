## PM §14: the package error codes, as the package/ modules report them.

{.push raises: [].}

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

  PackageError* = object
    code*: PackageErrorCode
    msg*: string
      ## local diagnostic; a Package Manager response carries at most 512 bytes
      ## of it and never host paths or protected input (§14)

func packageError*(code: PackageErrorCode, msg: string): PackageError =
  PackageError(code: code, msg: msg)

func archiveUnavailable*(about: string, cause: UnavailableCause): PackageError =
  ## [IMPL-DECISION G1455] `about`'s archive is not available. `about` is an identity or the
  ## request's own field.
  packageError(
    pecPackageUnavailable, about & ": its archive is not available: " & $cause
  )

func `$`*(e: PackageError): string =
  $e.code & ": " & e.msg
