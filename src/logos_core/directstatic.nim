## [IMPL; DECISIONS G900] The build whose Module Loader realizes `direct_static`
## alone: `lcnDirectStaticOnly`.
##
## On by default for Android and iOS, where every module is part of the app
## (D11, D19). The default is this constant and not a line of `config.nims`,
## which Nim reads only for a project in core's own tree.
## `-d:lcnDirectStaticOnly` turns it on elsewhere, and
## `-d:lcnDirectStaticOnly=false` off on a phone.
##
## With it:
## - no library is mapped (`runtime/artifact.nim`, `runtime/native.nim`) and no
##   program is started (`runtime/hostspawn.c`), so these sources name none of
##   `dlopen`, `dlsym` and `posix_spawn`;
## - the Module Loader advertises `direct_static` alone [SPEC LOADER l.252-255]
##   and refuses every other strategy with `unsupported-strategy` [SPEC LOADER
##   l.377];
## - `logos_runtime_create` refuses a module or declaration of another strategy,
##   `runtime.module_host` and `runtime.remote_program` (`runtime/host_config.nim`).

const
  DirectStaticOnly* {.booldefine: "lcnDirectStaticOnly".} =
    defined(android) or defined(ios)

  InProcessRemote* {.booldefine: "lcnInProcessRemote".} = DirectStaticOnly
    ## [IMPL; DECISIONS G125 (b), G409] Realizes `logos.remote.tls-tcp` in-process
    ## inside `liblogos_runtime` without spawning `logos_remote` or `logos_keyholder`.
    ## Follows `DirectStaticOnly` by default (on for Android/iOS, off for desktop so
    ## desktop `liblogos_runtime` and `logosd` stay free of `libssl`, G409).
    ## `-d:lcnInProcessRemote` turns it on for desktop tests.

  DirectStaticRule* = "this build realizes direct_static alone (lcnDirectStaticOnly)"
    ## The reason in every refusal of the configuration.
