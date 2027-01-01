# Core's flake body (stepW2-X-plan §3.2, §4 X0.6; DECISIONS G462): the Module Host, the remote
# program and the package tools, core's suites and lints, and the kit toolchain checks, built with
# the SDK's toolchain. Inside the monorepo the root flake.nix calls it with the monorepo's tree and
# the SDK's outputs; at the lift logos-core-nim's flake.nix calls it with its own tree and the SDK
# input, and this file does not change.
{
  # The SDK's nixpkgs (at the lift, `nixpkgs.follows` the SDK input's).
  nixpkgs,
  # The common SDK's outputs (`logos-sdk-common` input).
  common,
  # The Nim SDK's outputs (`logos-sdk-nim` input).
  sdk,
  # This package's tree, as nix/common.nix describes it.
  tree,
  # Packages a flake input provides instead of a fetch (nix/nimble-deps.nix).
  overrides ? { },
}:
let
  inherit (nixpkgs) lib;
  inherit (sdk.lib) forAllSystems versionOf;

  coreVersion = versionOf (tree.root + "/${tree.nimble}");

  # Shared helper for caller-supplied nixpkgs (`mkLcnMember`, `mkLiblogosRuntime`,
  # `mkLogosModuleHost`): avoids `pkgs.extend` on cross-Windows so `pkgsBuildBuild`
  # is never mutated when called with external nixpkgs crossOverlays, resolves Nim
  # and nimble deps from `buildPkgs` (or `pkgs.buildPackages`), and shares the
  # Nim-on-Linux `--os:windows` compile/link normalizer (stripping `-lpthread`/`-ldl`).
  mkCallerNimEnv =
    {
      pkgs,
      buildPkgs ? null,
    }:
    let
      isCrossWin = pkgs.stdenv.hostPlatform.isWindows;
      p = if isCrossWin then pkgs else pkgs.extend common.overlays.default;
      buildP = (if buildPkgs != null then buildPkgs else p.buildPackages).extend common.overlays.default;
      requirement = common.lib.nimRequirementOf (tree.root + "/${tree.nimble}");
      nim =
        assert lib.assertMsg (common.lib.meets requirement buildP.lcn-nim.version)
          "${tree.nimble} requires Nim ${requirement}, but this nixpkgs with common's overlay gives ${buildP.lcn-nim.version}";
        buildP.lcn-nim;
      deps = sdk.lib.mkDeps {
        pkgs = buildP;
        inherit overrides;
        lockFile = tree.root + "/nimble.lock";
        hashesFile = tree.root + "/nix/nimble-deps.json";
      };
      nimDerivation = p.callPackage "${common}/nix/nim-derivation.nix" { inherit nim deps; };
    in
    {
      inherit
        p
        buildP
        nim
        deps
        nimDerivation
        ;
      isWindows = isCrossWin;
    };

  winCrossBuildPy = ''
    python3 - <<'PY'
    import concurrent.futures, glob, json, os, re, shlex, subprocess, sys

    # Nim with --os:windows on a Linux build host emits Windows backslashes
    # in compile-time currentSourcePath()-derived #include and -I paths.
    inc_re = re.compile(r'^(\s*#\s*include\s*")(\\.+?)(".*)$')
    for cpath in glob.glob("build/nimcache/*.c") + glob.glob("build/nimcache/*.cpp"):
        with open(cpath, "r", encoding="utf-8", errors="surrogateescape") as f:
            lines = f.readlines()
        changed = False
        for i, line in enumerate(lines):
            m = inc_re.match(line)
            if m:
                lines[i] = m.group(1) + m.group(2).replace("\\", "/") + m.group(3) + "\n"
                changed = True
        if changed:
            with open(cpath, "w", encoding="utf-8", errors="surrogateescape") as f:
                f.writelines(lines)

    json_files = glob.glob("build/nimcache/*.json")
    assert len(json_files) == 1, f"expected 1 nim json, got {json_files}"
    with open(json_files[0], "r", encoding="utf-8") as f:
        spec = json.load(f)

    def fix_cmd(cmd):
        parts = shlex.split(cmd)
        fixed = []
        for tok in parts:
            if tok.startswith("-I\\"):
                tok = "-I/" + tok[3:].replace("\\", "/")
            elif tok.startswith("\\"):
                tok = "/" + tok[1:].replace("\\", "/")
            fixed.append(tok)
        return fixed

    def run_one(entry):
        cmd = fix_cmd(entry[1])
        r = subprocess.run(cmd)
        if r.returncode != 0:
            raise SystemExit(f"compile failed ({r.returncode}): {cmd}")

    jobs = int(os.environ.get("NIX_BUILD_CORES", "4")) or 4
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        list(ex.map(run_one, spec["compile"]))

    link_cmd = fix_cmd(spec["linkcmd"])
    # Nim's default Windows/Linux configs append `-Wl,-Bstatic -lpthread` and `-ldl`;
    # Nim uses native Win32 threads and UCRT toolchains use mcfgthread (no libpthread.a/libdl).
    cleaned_link = []
    i = 0
    while i < len(link_cmd):
        if link_cmd[i] == "-Wl,-Bstatic" and i + 1 < len(link_cmd) and link_cmd[i + 1] == "-lpthread":
            i += 2
        elif link_cmd[i] in ("-lpthread", "-ldl"):
            i += 1
        else:
            cleaned_link.append(link_cmd[i])
            i += 1
    r = subprocess.run(cleaned_link)
    if r.returncode != 0:
        raise SystemExit(f"link failed ({r.returncode}): {cleaned_link}")
    PY
  '';

  # [DECISIONS G1124, G1314] `liblcn_member`, the host kit's C library (docs/HOST-PROGRAM.md §8),
  # built from core's source with the nixpkgs the caller gives (C1 plan §2.2, Q1's request):
  # common's Nim overlay applied to the build platform (`buildPackages.lcn-nim`), core's locked
  # dependencies, as `liblogos_runtime` is built. Supports Linux, macOS, and Windows (UCRT cross).
  mkLcnMember =
    {
      pkgs,
      buildPkgs ? null,
    }:
    let
      env = mkCallerNimEnv { inherit pkgs buildPkgs; };
      inherit (env)
        p
        buildP
        nimDerivation
        isWindows
        ;
      libExt = p.stdenv.hostPlatform.extensions.sharedLibrary;
      libName = if isWindows then "lcn_member.dll" else "liblcn_member${libExt}";
      installName = lib.optionalString p.stdenv.hostPlatform.isDarwin " --passL:-Wl,-install_name,@rpath/${libName}";
      winDef = ''
        LIBRARY lcn_member.dll
        EXPORTS
          lcn_current_member_host_data
          lcn_group_run
          lcn_host_start
          lcn_member_free
          lcn_member_new
          lcn_member_protocol
          lcn_member_run
          lcn_member_sandbox
      '';
    in
    assert lib.assertMsg (
      p.stdenv.hostPlatform.isLinux || p.stdenv.hostPlatform.isDarwin || isWindows
    ) "liblcn_member is built for Linux, macOS, and Windows (docs/HOST-PROGRAM.md §8)";
    nimDerivation {
      pname = "lcn-member";
      version = coreVersion;
      src = programSource;
      nativeBuildInputs = lib.optional isWindows buildP.python3;
      buildPhase =
        if isWindows then
          ''
            runHook preBuild
            mkdir -p build/bin build/lib build/nimcache
            cat > build/lcn_member.def <<'EOF'
            ${winDef}
            EOF
            cc="${p.stdenv.cc.targetPrefix}gcc"
            nim c --compileOnly --nimcache:build/nimcache \
              --mm:orc --app:lib --nimMainPrefix:liblcn_member -d:noSignalHandler -d:release \
              --os:windows --cpu:amd64 --cc:gcc --gcc.exe:"$cc" --gcc.linkerexe:"$cc" \
              --passL:-Wl,--out-implib,build/lib/liblcn_member.dll.a \
              --passL:build/lcn_member.def \
              --passL:-lws2_32 --passL:-ladvapi32 --passL:-luserenv --passL:-lbcrypt --passL:-lversion \
              -o:build/bin/${libName} ${tree.src}/liblcn_member.nim
            ${winCrossBuildPy}
            runHook postBuild
          ''
        else
          ''
            runHook preBuild
            mkdir -p build/lib
            nim c --mm:orc --app:lib --nimMainPrefix:liblcn_member -d:noSignalHandler -d:release${installName} -o:build/lib/${libName} ${tree.src}/liblcn_member.nim
            runHook postBuild
          '';
      installPhase =
        if isWindows then
          ''
            runHook preInstall
            install -Dm755 build/bin/${libName} $out/bin/${libName}
            install -Dm644 build/lib/liblcn_member.dll.a $out/lib/liblcn_member.dll.a
            install -Dm644 ${tree.src}/lcn/member.h $out/include/lcn/member.h
            mkdir -p $out/lib/pkgconfig
            cat > $out/lib/pkgconfig/lcn-member.pc <<EOF
            prefix=$out
            libdir=\''${prefix}/lib
            includedir=\''${prefix}/include

            Name: lcn-member
            Description: Logos Core host kit: run module instances in a host program
            Version: ${coreVersion}
            Libs: -L\''${libdir} -llcn_member
            Cflags: -I\''${includedir}
            EOF
            sed -i 's/^ *//' $out/lib/pkgconfig/lcn-member.pc
            runHook postInstall
          ''
        else
          ''
            runHook preInstall
            install -Dm755 build/lib/${libName} $out/lib/${libName}
            install -Dm644 ${tree.src}/lcn/member.h $out/include/lcn/member.h
            mkdir -p $out/lib/pkgconfig
            cat > $out/lib/pkgconfig/lcn-member.pc <<EOF
          prefix=$out
          libdir=\''${prefix}/lib
          includedir=\''${prefix}/include

          Name: lcn-member
          Description: Logos Core host kit: run module instances in a host program
          Version: ${coreVersion}
          Libs: -L\''${libdir} -llcn_member
          Cflags: -I\''${includedir}
          EOF
            runHook postInstall
          '';
    };

  # [DECISIONS G340, G701, G1314] `liblogos_runtime`, the Host Embedding C library
  # (RUNTIME §13), built with caller-supplied nixpkgs for Linux, macOS, and Windows (UCRT cross),
  # installing generated `logos_types.h` + `logos_runtime.h` and `logos-runtime.pc`.
  mkLiblogosRuntime =
    {
      pkgs,
      buildPkgs ? null,
    }:
    let
      env = mkCallerNimEnv { inherit pkgs buildPkgs; };
      inherit (env)
        p
        buildP
        nimDerivation
        isWindows
        ;
      lcnGen = sdk.packages.${buildP.stdenv.hostPlatform.system}.lcn-gen;
      libExt = p.stdenv.hostPlatform.extensions.sharedLibrary;
      libName = if isWindows then "logos_runtime.dll" else "liblogos_runtime${libExt}";
      installName = lib.optionalString p.stdenv.hostPlatform.isDarwin " --passL:-Wl,-install_name,@rpath/${libName}";
      winDef = ''
        LIBRARY logos_runtime.dll
        EXPORTS
          logos_runtime_create
          logos_runtime_register_binding
          logos_runtime_start
          logos_runtime_request_shutdown
          logos_runtime_wait_for_shutdown
          logos_runtime_destroy
      '';
    in
    assert lib.assertMsg (
      p.stdenv.hostPlatform.isLinux || p.stdenv.hostPlatform.isDarwin || isWindows
    ) "liblogos_runtime is built for Linux, macOS, and Windows";
    nimDerivation {
      pname = "liblogos-runtime";
      version = coreVersion;
      src = programSource;
      nativeBuildInputs = [ lcnGen ] ++ lib.optional isWindows buildP.python3;
      buildPhase =
        if isWindows then
          ''
            runHook preBuild
            mkdir -p build/bin build/lib build/nimcache
            cat > build/logos_runtime.def <<'EOF'
            ${winDef}
            EOF
            cc="${p.stdenv.cc.targetPrefix}gcc"
            nim c --compileOnly --nimcache:build/nimcache \
              --mm:orc --app:lib --nimMainPrefix:liblogos_runtime -d:noSignalHandler -d:release \
              --os:windows --cpu:amd64 --cc:gcc --gcc.exe:"$cc" --gcc.linkerexe:"$cc" \
              --passL:-Wl,--out-implib,build/lib/liblogos_runtime.dll.a \
              --passL:build/logos_runtime.def \
              --passL:-lws2_32 --passL:-ladvapi32 --passL:-luserenv --passL:-lbcrypt --passL:-lversion \
              -o:build/bin/${libName} ${tree.src}/liblogos_runtime.nim
            ${winCrossBuildPy}
            runHook postBuild
          ''
        else
          ''
            runHook preBuild
            mkdir -p build/lib
            nim c --mm:orc --app:lib --nimMainPrefix:liblogos_runtime -d:noSignalHandler -d:release${installName} -o:build/lib/${libName} ${tree.src}/liblogos_runtime.nim
            runHook postBuild
          '';
      installPhase =
        if isWindows then
          ''
            runHook preInstall
            install -Dm755 build/bin/${libName} $out/bin/${libName}
            install -Dm644 build/lib/liblogos_runtime.dll.a $out/lib/liblogos_runtime.dll.a
            mkdir -p $out/include $out/lib/pkgconfig
            lcn-gen logos-types --out:$out/include
            lcn-gen logos-runtime --out:$out/include
            cat > $out/lib/pkgconfig/logos-runtime.pc <<EOF
            prefix=$out
            libdir=\''${prefix}/lib
            includedir=\''${prefix}/include

            Name: logos-runtime
            Description: Logos Core Host Embedding C library
            Version: ${coreVersion}
            Libs: -L\''${libdir} -llogos_runtime
            Cflags: -I\''${includedir}
            EOF
            sed -i 's/^ *//' $out/lib/pkgconfig/logos-runtime.pc
            runHook postInstall
          ''
        else
          ''
            runHook preInstall
            install -Dm755 build/lib/${libName} $out/lib/${libName}
            mkdir -p $out/include $out/lib/pkgconfig
            lcn-gen logos-types --out:$out/include
            lcn-gen logos-runtime --out:$out/include
            cat > $out/lib/pkgconfig/logos-runtime.pc <<EOF
            prefix=$out
            libdir=\''${prefix}/lib
            includedir=\''${prefix}/include

            Name: logos-runtime
            Description: Logos Core Host Embedding C library
            Version: ${coreVersion}
            Libs: -L\''${libdir} -llogos_runtime
            Cflags: -I\''${includedir}
            EOF
            sed -i 's/^ *//' $out/lib/pkgconfig/logos-runtime.pc
            runHook postInstall
          '';
    };

  # [DECISIONS G264, G1314] `logos-module-host`, the default Module Host executable, built
  # with caller-supplied nixpkgs for Linux, macOS, and Windows (UCRT cross).
  mkLogosModuleHost =
    {
      pkgs,
      buildPkgs ? null,
    }:
    let
      env = mkCallerNimEnv { inherit pkgs buildPkgs; };
      inherit (env)
        p
        buildP
        nimDerivation
        isWindows
        ;
      exeName = if isWindows then "logos-module-host.exe" else "logos-module-host";
    in
    assert lib.assertMsg (
      p.stdenv.hostPlatform.isLinux || p.stdenv.hostPlatform.isDarwin || isWindows
    ) "logos-module-host is built for Linux, macOS, and Windows";
    nimDerivation {
      pname = "logos-module-host";
      version = coreVersion;
      src = programSource;
      nativeBuildInputs = lib.optional isWindows buildP.python3;
      buildPhase =
        if isWindows then
          ''
            runHook preBuild
            mkdir -p build/bin build/nimcache
            cc="${p.stdenv.cc.targetPrefix}gcc"
            nim c --compileOnly --nimcache:build/nimcache \
              --mm:orc -d:release \
              --os:windows --cpu:amd64 --cc:gcc --gcc.exe:"$cc" --gcc.linkerexe:"$cc" \
              --passL:-lws2_32 --passL:-ladvapi32 --passL:-luserenv --passL:-lbcrypt --passL:-lversion \
              -o:build/bin/${exeName} ${tree.src}/logos_module_host.nim
            ${winCrossBuildPy}
            runHook postBuild
          ''
        else
          ''
            runHook preBuild
            mkdir -p build/bin
            nim c -d:release -o:build/bin/${exeName} ${tree.src}/logos_module_host.nim
            runHook postBuild
          '';
      installPhase = ''
        runHook preInstall
        install -Dm755 build/bin/${exeName} $out/bin/${exeName}
        runHook postInstall
      '';
      meta.mainProgram = "logos-module-host";
    };
  testFiles = sdk.lib.testFilesIn tree.root tree.tests;
  # [IMPL-DECISION G1468] What a build or a suite takes of the tree, so that a change of
  # something else does not build or run it again. A program takes `programSource`: no document
  # and no test. A suite takes the tree without the documents, the conformance ledgers, the Nix
  # files and the suites (`suiteBase`, one path for all of them), and its own files over it
  # (`suiteOwn`). Nobody keeps a list: a suite's own text says what else it reads, a suite that it
  # includes ("./test_x") and a document by its name ("X.md"). In the sandbox a file that is
  # missing makes the check red.
  # [IMPL] The limit: a suite that walks through `tests` or `docs` would see only its own part.
  # None does. One that is to do it takes `tree.nimSources`.
  sourceOf =
    fileset:
    lib.fileset.toSource {
      inherit (tree) root;
      inherit fileset;
    };
  suiteBaseFiles = lib.fileset.difference tree.root (
    lib.fileset.unions (
      map (p: lib.fileset.maybeMissing (tree.root + "/${p}")) (
        [
          ".github"
          "README.md"
          "conformance"
          "docs"
          "flake.lock"
          "flake.nix"
          "nix"
        ]
        ++ testFiles
      )
    )
  );
  suiteBase = sourceOf suiteBaseFiles;
  programSource = sourceOf (
    lib.fileset.difference suiteBaseFiles (lib.fileset.maybeMissing (tree.root + "/${tree.tests}"))
  );
  suiteOwn =
    file:
    let
      named = pattern: text: lib.concatLists (lib.filter lib.isList (builtins.split pattern text));
      textOf = f: builtins.readFile (tree.root + "/${f}");
      present = lib.filter (f: builtins.pathExists (tree.root + "/${f}"));
      included = present (
        map (suite: "${tree.tests}/${suite}.nim") (named "\\./(test_[a-z0-9_]+)" (textOf file))
      );
      documents = present (
        map (name: "docs/${name}") (
          lib.concatMap (f: named "([A-Z0-9-]+\\.md)" (textOf f)) ([ file ] ++ included)
        )
      );
    in
    sourceOf (lib.fileset.unions (map (f: tree.root + "/${f}") ([ file ] ++ included ++ documents)));
  # The attributes of a derivation that unpacks `suiteBase` and the files of these suites.
  suiteParts = files: {
    src = suiteBase;
    postUnpack = lib.concatMapStrings (file: ''
      cp -r --no-preserve=mode ${suiteOwn file}/. "$sourceRoot/"
    '') files;
  };
  # [DECISIONS G670] What spectrace reads of core (nix/sdk.nix's `specTreeOf`): its conformance tree
  # (ledgers, claims, inspection, the owners' pending list), its suites, its sources (its two
  # generated modules, and the code sites the re-pin's list names), its docs (the decision rows the
  # list cites) and the re-pin's three files (G675); and its spec data. Its `mirror` and `pins` hold
  # its sets against the SDK's spec data (G459), the same directory as core's inside the monorepo
  # and the SDK's own after the lift.
  specTree = sdk.lib.specTreeOf tree (
    [
      "${tree.dir}/conformance"
      tree.tests
      "${tree.dir}/docs"
    ]
    ++ (tree.srcPaths or [ tree.src ])
    ++ map (f: "${tree.spec or "spec"}/${f}") [
      "repin-pending.toml"
      "repin-baseline.toml"
      "repin-text-cleared.toml"
    ]
  );
  specData = sdk.lib.specDataOf tree;
  specSrcDir = sdk.lib.srcDirOf tree;
  coreSpec =
    cmd:
    "spectrace --package core --root . --src-dir ${specSrcDir} --common-root ${common.specTree} --common-src-dir ${common.specSrcDir} --sdk-root ${sdk.specTree} --sdk-src-dir ${sdk.specSrcDir} --spec-dir ${specData} ${cmd}";

  perSystem =
    system:
    let
      t = sdk.lib.forSystem system;
      inherit (t) pkgs;
      nim = t.nimFor (tree.root + "/${tree.nimble}");
      deps = sdk.lib.mkDeps {
        inherit pkgs overrides;
        lockFile = tree.root + "/nimble.lock";
        hashesFile = tree.root + "/nix/nimble-deps.json";
      };
      nimDerivation = t.mkNimDerivation { inherit nim deps; };
      tlsPeerPython = pkgs.python3.withPackages (ps: [ ps.pyopenssl ]);

      # The Module Host program (Tier 4b step 4b-3; DECISIONS G264): one process per
      # hosted module instance, started by the Runtime from `runtime.module_host`.
      logosModuleHost = nimDerivation {
        pname = "logos-module-host";
        version = coreVersion;
        src = programSource;
        buildPhase = ''
          runHook preBuild
          nim c -d:release --outdir:build/bin ${tree.src}/logos_module_host.nim
          runHook postBuild
        '';
        installPhase = ''
          install -Dm755 build/bin/logos_module_host $out/bin/logos-module-host
        '';
        meta.mainProgram = "logos-module-host";
      };

      # The remote program (Tier 5 step 5-7a-2; DECISIONS G411; docs/REMOTE.md): logosd's
      # TLS processes, the programs that link BoringSSL's libssl, which logosd does not
      # (G409). logosd starts it from `runtime.remote_program`, by default
      # ../libexec/logos-core/logos_remote. A release build without test hooks or test
      # signing (R5, D27).
      logosRemote = nimDerivation {
        pname = "logos-remote";
        version = coreVersion;
        src = programSource;
        buildPhase = ''
          runHook preBuild
          nim c --mm:orc -d:release --outdir:build/bin ${tree.src}/logos_remote.nim
          runHook postBuild
        '';
        installPhase = ''
          install -Dm755 build/bin/logos_remote $out/bin/logos_remote
        '';
        meta.mainProgram = "logos_remote";
      };

      # PM §3, §4, §4.3, §7.1 package tools (a subset: no fetch or install).
      lcnPkg = nimDerivation {
        pname = "lcn-pkg";
        version = coreVersion;
        src = programSource;
        buildPhase = ''
          runHook preBuild
          nim c -d:release --outdir:build/bin ${tree.src}/lcn_pkg.nim
          runHook postBuild
        '';
        installPhase = ''
          install -Dm755 build/bin/lcn_pkg $out/bin/lcn-pkg
        '';
        meta.mainProgram = "lcn-pkg";
      };

      # What an app's configuration needs for its bridge module (DECISIONS G1422 to G1424;
      # docs/APP-BRIDGE.md): run by whoever writes the app's configuration, never by the app.
      lcnAppConfig = nimDerivation {
        pname = "lcn-app-config";
        version = coreVersion;
        src = programSource;
        buildPhase = ''
          runHook preBuild
          nim c -d:release -d:lcnCoreRevision=${tree.revision or ""} --outdir:build/bin ${tree.src}/lcn_app_config.nim
          runHook postBuild
        '';
        installPhase = ''
          install -Dm755 build/bin/lcn_app_config $out/bin/lcn-app-config
        '';
        meta.mainProgram = "lcn-app-config";
      };

      # The Host Embedding C library (RUNTIME §13; TIER5-PLAN.md §8; DECISIONS G340,
      # G701): mirrors logos_core.nimble's `build_runtime_lib` in release mode and is
      # scanned automatically by `no-test-hooks` via `deployedOf packages apps`.
      liblogosRuntime =
        let
          libExt = pkgs.stdenv.hostPlatform.extensions.sharedLibrary;
          libName = "liblogos_runtime${libExt}";
          installName = lib.optionalString pkgs.stdenv.hostPlatform.isDarwin " --passL:-Wl,-install_name,@rpath/${libName}";
        in
        nimDerivation {
          pname = "liblogos-runtime";
          version = coreVersion;
          src = programSource;
          buildPhase = ''
            runHook preBuild
            mkdir -p build/lib
            nim c --mm:orc --app:lib --nimMainPrefix:liblogos_runtime -d:noSignalHandler -d:release${installName} -o:build/lib/${libName} ${tree.src}/liblogos_runtime.nim
            runHook postBuild
          '';
          installPhase = ''
            install -Dm755 build/lib/${libName} $out/lib/${libName}
          '';
        };

      lcnMember = mkLcnMember { inherit pkgs; };

      # [DECISIONS G1124] The host kit's header in C and C++ against the built library: it links,
      # `lcn_member_protocol` and `lcn_member_new`'s refusal answer, loading it changes no signal
      # disposition, and it exports the `lcn_` functions and nothing but what `libvisibility`
      # lets through (its own NimMain and NimDestroyGlobals, BLAKE3's functions).
      lcnMemberLink =
        pkgs.runCommandCC "lcn-member-link"
          {
            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = [ lcnMember ];
          }
          ''
            cat > link.c <<'EOF'
            #define _POSIX_C_SOURCE 200809L
            #include <lcn/member.h>
            #include <signal.h>
            #include <stdio.h>
            #include <string.h>
            #include <sys/socket.h>
            /* No handler of the library's: what the process had (G340). A default or ignored
               disposition is no handler whatever its flags: a Darwin Nix build starts with
               SIGSEGV's default carrying SA_SIGINFO. */
            static int dfl(int sig) {
              struct sigaction sa;
              return sigaction(sig, NULL, &sa) == 0 &&
                     (sa.sa_handler == SIG_DFL || sa.sa_handler == SIG_IGN);
            }
            static void noop_channel(void *ud, const char *ch, const char *pm, const char *pi, int fd) {
              (void)ud; (void)ch; (void)pm; (void)pi; (void)fd;
            }
            int main(void) {
              _Static_assert(LCN_MEMBER_API_VERSION == 3, "the header's version");
              _Static_assert(LCN_MEMBER_SHARED == 2u, "the shared flag");
              const char *p = lcn_member_protocol();
              char err[256] = "";
              lcn_member_fds_t fds;
              memset(&fds, 0, sizeof fds);
              fds.size = 4; /* smaller than version 3's */
              lcn_member_t *m = lcn_member_new(&fds, NULL, err, sizeof err);
              /* [G1124] A newer header's larger struct, and fd 0 named. */
              char e2[256] = "", e3[256] = "", e4[256] = "", e5[256] = "", e6[256] = "";
              fds.size = sizeof fds + 4;
              int larger = lcn_member_new(&fds, NULL, e2, sizeof e2) == NULL &&
                           strstr(e2, "newer header") != NULL;
              int sv[2];
              int pair = socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0;
              fds.size = sizeof fds;
              fds.carrier = sv[0];
              fds.listener = 0;
              fds.lock = -1;
              fds.system = -1;
              int low = pair && lcn_member_new(&fds, NULL, e3, sizeof e3) == NULL &&
                        strstr(e3, "fd 0, 1 or 2") != NULL;
              fds.listener = -1;
              lcn_member_hooks_t h;
              memset(&h, 0, sizeof h);
              h.size = sizeof h + 8;
              h.on_channel = noop_channel;
              int hooks = pair && lcn_member_new(&fds, &h, e4, sizeof e4) == NULL &&
                          strstr(e4, "newer header") != NULL;
              h.size = sizeof h - sizeof(void *); /* version 1 size rejected by version 2+ */
              int hooks_old = pair && lcn_member_new(&fds, &h, e5, sizeof e5) == NULL &&
                              strstr(e5, "version 2") != NULL;
              int grp_err = lcn_group_run(&fds, NULL, NULL, e6, sizeof e6) == -1 &&
                            strstr(e6, "group == 1") != NULL;
              int no_data = lcn_current_member_host_data() == NULL;
              int ok = strncmp(p, "lcn.carrier/", 12) == 0 && strlen(p) == 12 + 64 && m == NULL &&
                       strstr(err, "version 3") != NULL && larger && low && hooks && hooks_old &&
                       grp_err && no_data &&
                       dfl(SIGINT) && dfl(SIGSEGV) && dfl(SIGPIPE) && dfl(SIGBUS);
              printf("protocol=%s err=%s larger=%d low=%d hooks=%d hooks_old=%d grp_err=%d no_data=%d ok=%d\n",
                     p, err, larger, low, hooks, hooks_old, grp_err, no_data, ok);
              return ok ? 0 : 1;
            }
          EOF
            cat > link.cpp <<'EOF'
            #include <lcn/member.h>
            #include <cstring>
            int main() {
              static_assert(LCN_MEMBER_RETURN == 1u, "the return flag");
              static_assert(LCN_MEMBER_SHARED == 2u, "the shared flag");
              lcn_member_hooks_t h;
              std::memset(&h, 0, sizeof h);
              h.size = sizeof h;
              h.flags = LCN_MEMBER_RETURN | LCN_MEMBER_SHARED;
              char err[256];
              return lcn_member_new(nullptr, &h, err, sizeof err) == nullptr &&
                     lcn_current_member_host_data() == nullptr ? 0 : 1;
            }
          EOF
            libdir=$(pkg-config --variable=libdir lcn-member)
            $CC -std=c11 -Wall -Wextra -Werror -o link-c link.c $(pkg-config --cflags --libs lcn-member) -Wl,-rpath,$libdir
            $CXX -std=c++17 -Wall -Wextra -Werror -o link-cpp link.cpp $(pkg-config --cflags --libs lcn-member) -Wl,-rpath,$libdir
            ./link-c
            ./link-cpp
            lib=$(echo $libdir/liblcn_member.*)
            ${
              if pkgs.stdenv.hostPlatform.isDarwin then
                ''syms=$($NM -gU "$lib" | awk '{print $3}' | sed 's/^_//')''
              else
                ''syms=$($NM -D --defined-only "$lib" | awk '{print $3}')''
            }
            echo "$syms" | grep -qx lcn_member_run
            echo "$syms" | grep -qx lcn_group_run
            echo "$syms" | grep -qx lcn_current_member_host_data
            other=$(echo "$syms" | grep -v -e '^lcn_' -e '^liblcn_memberNim' -e '^_\?blake3_' -e '^$' || true)
            if [ -n "$other" ]; then
              echo "lcn-member-link: exported beyond the kit's own: $other" >&2
              exit 1
            fi
            touch $out
          '';

      # [DECISIONS G1314; NC-P6-1] Cross-build `lcn_member.dll` + `liblcn_member.dll.a` on
      # `pkgsCross.ucrt64` (x86_64-linux build host) and assert:
      # - UCRT imports (`api-ms-win-crt-*.dll`) and ZERO `msvcrt.dll`,
      # - exact 8 exported `lcn_*` C API symbols and zero internal Nim symbols,
      # - zero test-hooks markers (`D27`),
      # - C11 and C++17 consumers compile & link cleanly via `pkg-config`.
      lcnMemberWindowsUcrt =
        let
          winPkgs = pkgs.pkgsCross.ucrt64;
          lcnMemberWin = mkLcnMember {
            pkgs = winPkgs;
            buildPkgs = pkgs;
          };
          liblogosRuntimeWin = mkLiblogosRuntime {
            pkgs = winPkgs;
            buildPkgs = pkgs;
          };
          logosModuleHostWin = mkLogosModuleHost {
            pkgs = winPkgs;
            buildPkgs = pkgs;
          };
          objdump = "${winPkgs.stdenv.cc.bintools.targetPrefix}objdump";
          winCc = "${winPkgs.stdenv.cc.targetPrefix}gcc";
          winCxx = "${winPkgs.stdenv.cc.targetPrefix}g++";
        in
        pkgs.runCommand "lcn-member-windows-ucrt"
          {
            nativeBuildInputs = [
              pkgs.pkg-config
              winPkgs.stdenv.cc
              winPkgs.stdenv.cc.bintools
            ];
          }
          ''
            set -euo pipefail
            dll="${lcnMemberWin}/bin/lcn_member.dll"
            implib="${lcnMemberWin}/lib/liblcn_member.dll.a"
            rt_dll="${liblogosRuntimeWin}/bin/logos_runtime.dll"
            rt_implib="${liblogosRuntimeWin}/lib/liblogos_runtime.dll.a"
            host_exe="${logosModuleHostWin}/bin/logos-module-host.exe"
            test -f "$dll"
            test -f "$implib"
            test -f "$rt_dll"
            test -f "$rt_implib"
            test -f "${liblogosRuntimeWin}/include/logos_types.h"
            test -f "${liblogosRuntimeWin}/include/logos_runtime.h"
            test -f "$host_exe"

            # 1. Single-CRT UCRT gate on all three PE artifacts (zero msvcrt.dll, must import api-ms-win-crt-*)
            check_ucrt_pe() {
              local label="$1"
              local bin="$2"
              local out_txt="$3"
              ${objdump} -p "$bin" > "$out_txt"
              local imports
              imports=$(awk '/DLL Name:/ {print $3}' "$out_txt" | tr '[:upper:]' '[:lower:]' | sort -u)
              echo "$label imports:"
              echo "$imports"
              if echo "$imports" | grep -qx 'msvcrt\.dll'; then
                echo "FAIL: $label imports msvcrt.dll (must be UCRT-only)" >&2
                exit 1
              fi
              if ! echo "$imports" | grep -q '^api-ms-win-crt-'; then
                echo "FAIL: $label does not import UCRT (api-ms-win-crt-*.dll)" >&2
                exit 1
              fi
            }
            check_ucrt_pe "lcn_member.dll" "$dll" pe.txt
            check_ucrt_pe "logos_runtime.dll" "$rt_dll" rt-pe.txt
            check_ucrt_pe "logos-module-host.exe" "$host_exe" host-pe.txt

            # [IMPL-DECISION G1464] It runs with UTF-8 as its code page.
            if ! grep -aq '<activeCodePage .*>UTF-8</activeCodePage>' "$host_exe"; then
              echo "FAIL: logos-module-host.exe has no manifest with the code page" >&2
              exit 1
            fi

            # 2a. Exact 8 exported lcn_* symbols + Nim library entrypoints (matching Linux/macOS lcn-member-link)
            extract_exports() {
              awk '
                /^\[Ordinal\/Name Pointer\] Table/ { in_exp = 1; next }
                in_exp && /^[[:space:]]*\[[[:space:]]*[0-9]+\]/ { print $NF; next }
                in_exp && /^$/ { in_exp = 0 }
              ' "$1" | sort
            }
            exports=$(extract_exports pe.txt)
            echo "lcn_member.dll exports:"
            echo "$exports"
            cat > expected-exports.txt <<'EOF'
            lcn_current_member_host_data
            lcn_group_run
            lcn_host_start
            lcn_member_free
            lcn_member_new
            lcn_member_protocol
            lcn_member_run
            lcn_member_sandbox
            liblcn_memberNimDestroyGlobals
            liblcn_memberNimMain
            EOF
            sed -i 's/^ *//' expected-exports.txt
            if ! diff -u expected-exports.txt <(printf '%s\n' "$exports"); then
              echo "FAIL: lcn_member.dll export list does not match expected lcn_* + liblcn_memberNim* symbols" >&2
              exit 1
            fi

            # 2b. All 6 logos_runtime_* C API exports present and zero unexpected internal symbols
            rt_exports=$(extract_exports rt-pe.txt)
            echo "logos_runtime.dll exports:"
            echo "$rt_exports"
            for sym in \
              logos_runtime_create \
              logos_runtime_register_binding \
              logos_runtime_start \
              logos_runtime_request_shutdown \
              logos_runtime_wait_for_shutdown \
              logos_runtime_destroy; do
              if ! printf '%s\n' "$rt_exports" | grep -qx "$sym"; then
                echo "FAIL: logos_runtime.dll missing required export $sym" >&2
                exit 1
              fi
            done
            rt_other=$(printf '%s\n' "$rt_exports" | grep -Ev '^(logos_runtime_|liblogos_runtimeNim|logos_(lcn_orchestrator|logos_capability_authority|logos_module_loader)_(MODULE|CALL)_|$)' || true)
            if [ -n "$rt_other" ]; then
              echo "FAIL: logos_runtime.dll exported unexpected symbols: $rt_other" >&2
              exit 1
            fi

            # 3. Zero test-hooks markers (D27) across all three outputs
            for marker in LCN_TEST_HOOKS_BUILD LCN_KIT_STRICT_DESTROY_BUILD; do
              for dir in "${lcnMemberWin}" "${liblogosRuntimeWin}" "${logosModuleHostWin}"; do
                if grep -rlaF "$marker" "$dir"; then
                  echo "FAIL: $dir carries $marker" >&2
                  exit 1
                fi
              done
            done

            # 4. Cross-compile & link C11 and C++17 consumers via pkg-config for both lcn-member and logos-runtime
            export PKG_CONFIG_PATH="${lcnMemberWin}/lib/pkgconfig:${liblogosRuntimeWin}/lib/pkgconfig"
            cat > link.c <<'EOF'
            #include <lcn/member.h>
            #include <string.h>
            int main(void) {
              _Static_assert(LCN_MEMBER_API_VERSION == 3, "version");
              const char *p = lcn_member_protocol();
              lcn_member_fds_t fds;
              memset(&fds, 0, sizeof fds);
              fds.size = sizeof fds;
              char err[128] = "";
              (void)lcn_member_new(&fds, NULL, err, sizeof err);
              (void)lcn_group_run(&fds, NULL, NULL, err, sizeof err);
              (void)lcn_current_member_host_data();
              return p != NULL ? 0 : 1;
            }
            EOF
            cat > link.cpp <<'EOF'
            #include <lcn/member.h>
            #include <cstring>
            int main() {
              static_assert(LCN_MEMBER_RETURN == 1u, "return");
              static_assert(LCN_MEMBER_SHARED == 2u, "shared");
              lcn_member_hooks_t h;
              std::memset(&h, 0, sizeof h);
              h.size = sizeof h;
              h.flags = LCN_MEMBER_RETURN | LCN_MEMBER_SHARED;
              char err[128];
              return lcn_member_new(nullptr, &h, err, sizeof err) == nullptr ? 0 : 1;
            }
            EOF
            cat > link-rt.c <<'EOF'
            #include <logos_runtime.h>
            #include <stddef.h>
            int main(void) {
              logos_runtime_t *rt = NULL;
              (void)logos_runtime_create(NULL, &rt);
              (void)logos_runtime_register_binding(rt, NULL);
              (void)logos_runtime_start(rt);
              (void)logos_runtime_request_shutdown(rt);
              (void)logos_runtime_wait_for_shutdown(rt);
              (void)logos_runtime_destroy(rt);
              return 0;
            }
            EOF
            cat > link-rt.cpp <<'EOF'
            #include <logos_runtime.h>
            int main() {
              logos_runtime_t *rt = nullptr;
              (void)logos_runtime_create(nullptr, &rt);
              (void)logos_runtime_destroy(rt);
              return 0;
            }
            EOF
            ${winCc} -std=c11 -Wall -Wextra -Werror -o link-c.exe link.c $(pkg-config --cflags --libs lcn-member)
            ${winCxx} -std=c++17 -Wall -Wextra -Werror -o link-cpp.exe link.cpp $(pkg-config --cflags --libs lcn-member)
            ${winCc} -std=c11 -Wall -Wextra -Werror -o link-rt-c.exe link-rt.c $(pkg-config --cflags --libs logos-runtime)
            ${winCxx} -std=c++17 -Wall -Wextra -Werror -o link-rt-cpp.exe link-rt.cpp $(pkg-config --cflags --libs logos-runtime)
            for exe in link-c.exe link-cpp.exe; do
              exe_imports=$(${objdump} -p "$exe" | awk '/DLL Name:/ {print $3}' | tr '[:upper:]' '[:lower:]' | sort -u)
              echo "$exe_imports" | grep -qx 'lcn_member\.dll' || { echo "FAIL: $exe does not import lcn_member.dll" >&2; exit 1; }
              if echo "$exe_imports" | grep -qx 'msvcrt\.dll'; then
                echo "FAIL: $exe imports msvcrt.dll" >&2
                exit 1
              fi
            done
            for exe in link-rt-c.exe link-rt-cpp.exe; do
              exe_imports=$(${objdump} -p "$exe" | awk '/DLL Name:/ {print $3}' | tr '[:upper:]' '[:lower:]' | sort -u)
              echo "$exe_imports" | grep -qx 'logos_runtime\.dll' || { echo "FAIL: $exe does not import logos_runtime.dll" >&2; exit 1; }
              if echo "$exe_imports" | grep -qx 'msvcrt\.dll'; then
                echo "FAIL: $exe imports msvcrt.dll" >&2
                exit 1
              fi
            done
            touch $out
          '';

      # [stepW2-X-plan §3.2] lcn-gen re-exported from the SDK, so `nix run .#lcn-gen` keeps
      # working in core's repository.
      packages = {
        lcn-app-config = lcnAppConfig;
        lcn-pkg = lcnPkg;
        liblogos-runtime = liblogosRuntime;
        lcn-member = lcnMember;
        logos-module-host = logosModuleHost;
        logos-remote = logosRemote;
        inherit (sdk.packages.${system}) lcn-common lcn-gen;
      };
      apps = {
        lcn-app-config = {
          type = "app";
          program = lib.getExe lcnAppConfig;
        };
        lcn-pkg = {
          type = "app";
          program = lib.getExe lcnPkg;
        };
        inherit (sdk.apps.${system}) lcn-common lcn-gen bump overrides;
      };

      # No storage library among the dependencies or in the Package Manager's link inputs
      # (G406): it reaches Logos Storage only through lcn.storage_fetch. nostorage.py
      # reads layers.py beside it, so it runs from the copied tree; the SDK's sources and
      # nimble file come from the SDK input so the check holds identically after the lift.
      lintNostorage =
        let
          coreSrc = lib.fileset.toSource {
            inherit (tree) root;
            fileset = lib.fileset.unions (
              [
                (tree.root + "/${tree.nimble}")
                (tree.root + "/nimble.lock")
                (tree.root + "/nix/nimble-deps.json")
                (tree.root + "/flake.nix")
                (tree.root + "/config.nims")
                (tree.root + "/${tree.src}")
                (tree.root + "/${tree.tests}")
                (tree.root + "/tools/lint")
              ]
              ++ lib.optional (builtins.pathExists (tree.root + "/flake.lock")) (tree.root + "/flake.lock")
            );
          };
          commonSrcRoot =
            if common.tree.src == "." then common.tree.root else common.tree.root + "/${common.tree.src}";
          commonSrc = lib.fileset.toSource {
            root = commonSrcRoot;
            fileset = lib.fileset.unions (
              if common.tree ? srcPaths then
                map (p: commonSrcRoot + "/${p}") common.tree.srcPaths
              else
                [ commonSrcRoot ]
            );
          };
          commonMeta = lib.fileset.toSource {
            root = common.tree.root;
            fileset = lib.fileset.unions (
              map lib.fileset.maybeMissing [
                (common.tree.root + "/${common.tree.nimble}")
                (common.tree.root + "/config.nims")
              ]
            );
          };
          sdkSrcRoot =
            if sdk.tree.src == "." then sdk.tree.root else sdk.tree.root + "/${sdk.tree.src}";
          sdkSrc = lib.fileset.toSource {
            root = sdkSrcRoot;
            fileset = lib.fileset.unions (
              if sdk.tree ? srcPaths then
                map (p: sdkSrcRoot + "/${p}") sdk.tree.srcPaths
              else
                [ sdkSrcRoot ]
            );
          };
          sdkMeta = lib.fileset.toSource {
            root = sdk.tree.root;
            fileset = lib.fileset.unions (
              map lib.fileset.maybeMissing [
                (sdk.tree.root + "/${sdk.tree.nimble}")
                (sdk.tree.root + "/config.nims")
              ]
            );
          };
          nostorageTools = lib.fileset.toSource {
            root = common.tree.root + "/tools/lint";
            fileset = lib.fileset.unions [
              (common.tree.root + "/tools/lint/layers.py")
            ];
          };
        in
        pkgs.runCommand "lint-nostorage" { nativeBuildInputs = [ pkgs.python3 ]; } ''
          work="$TMPDIR/nostorage"
          mkdir -p "$work"
          cp -r ${coreSrc}/. "$work/"
          chmod -R u+w "$work"
          [ -f "$work/tools/lint/layers.py" ] || cp ${nostorageTools}/layers.py "$work/tools/lint/layers.py"
          cd "$work"
          python3 -I tools/lint/nostorage.py --self-test
          python3 -I tools/lint/nostorage.py --config tools/lint/nostorage.toml \
            --extra-src ${commonSrc} --extra-meta ${commonMeta} \
            --extra-src ${sdkSrc} --extra-meta ${sdkMeta}
          touch $out
        '';

      # [DECISIONS I147, G765] One `importc` of each function our C sources define: a second copy of its
      # prototype falls behind when its parameters change, and still compiles. Over the packages of
      # logos-sdk-common and logos-sdk-nim too, since a function one package defines may be imported
      # in another (the daemon's check covers its own tree beside these three). Not over their own
      # tests: before a newer commit of either is locked, its repository runs this lint over them.
      lintCimports = pkgs.runCommand "lint-cimports" { nativeBuildInputs = [ pkgs.python3 ]; } ''
        cd ${tree.nimSources}
        python3 -I tools/lint/cimports.py --self-test
        python3 -I tools/lint/cimports.py ${tree.src} ${tree.tests} \
          ${common.tree.nimSources}/logos_sdk_common ${sdk.tree.nimSources}/logos_sdk
        touch $out
      '';

      # [DECISIONS G442, G765] Every environment a test gives a Module Host names the sanitizer
      # variables (src/logos_core/testing/sanitizerenv.nim), so a sanitizer check sees its hosts' reports.
      # The SDK's suites start no host, so core's and the daemon's checks are the whole.
      lintSanitizerEnv = pkgs.runCommand "lint-sanitizer-env" { nativeBuildInputs = [ pkgs.python3 ]; } ''
        cd ${tree.nimSources}
        python3 -I tools/lint/sanitizerenv.py --self-test
        python3 -I tools/lint/sanitizerenv.py ${tree.tests} ${tree.src}/logos_core/testing
        touch $out
      '';

      # [DECISIONS I14, G17, G765] The SLH-DSA oracle against the NIST ACVP cases, and the COSE_Sign1
      # vectors against what oracle/gen_cose_vectors.py writes, with the common SDK's dCBOR oracle and
      # pins. The other oracles and their generators are the common SDK's `oracle-selftest`.
      oracleSelftest = pkgs.runCommand "oracle-selftest" { nativeBuildInputs = [ t.python ]; } ''
        cd ${tree.nimSources}
        python3 oracle/selftest.py
        python3 oracle/gen_cose_vectors.py --common ${common.tree.nimSources} --check
        touch $out
      '';

      checks =
        # [DECISIONS G1503] Core is compiled with orc only, so no suite has a refc run.
        lib.filterAttrs (name: _: !(lib.hasSuffix "-refc" name)) (t.suiteChecks {
          inherit nimDerivation;
          src = suiteBase;
          files = testFiles;
          dlopenSuites = sdk.lib.dlopenSuitesIn tree.root;
          extra =
            file:
            { inherit (suiteParts [ file ]) postUnpack; }
            // lib.optionalAttrs (baseNameOf file == "test_remote_tls.nim") {
              # The independent TLS peer (DECISIONS G128): test only.
              LCN_TLS_PEER_PYTHON = "${tlsPeerPython}/bin/python3";
              LCN_TLS_PEER_OPENSSL = "${pkgs.openssl.bin}/bin/openssl";
            };
        })
        // refcModuleChecks nimDerivation
        // t.lintChecks {
          src = tree.nimSources;
          code = [
            tree.src
            tree.tests
          ];
          formatted = [
            tree.src
            tree.tests
            tree.nimble
            "config.nims"
          ];
          callbacks = [
            tree.src
            "${tree.tests}/kit"
          ];
        }
        // {
          no-test-hooks = t.noTestHooks (t.deployedOf packages apps);
          lint-nostorage = lintNostorage;
          lint-cimports = lintCimports;
          oracle-selftest = oracleSelftest;
          lint-sanitizer-env = lintSanitizerEnv;
          # [DECISIONS G670, G671] Core's spec checks over its own tree, the SDK's through
          # --sdk-root: its sets against the SDK's, its gate with the SDK's extract.
          spec-mirrors = t.specCheck specTree "spec-mirrors" (coreSpec "mirror --base-spec ${common.specData}");
          spec-pins = t.specCheck specTree "spec-pins" (coreSpec "pins --base-spec ${common.specData}");
          spec-ledger = t.specCheck specTree "spec-ledger" (coreSpec "check");
          spec-owners = t.specCheck specTree "spec-owners" (coreSpec "owners");
          spec-gate = t.specCheck specTree "spec-gate" (coreSpec "gate ${sdk.lib.specClosedTiers}");
          # [DECISIONS G675] The re-pin's list, core's record: what core and the SDK hold. The
          # daemon's run judges the entries that rest on its tree.
          spec-pending = t.specCheck specTree "spec-pending" "spectrace pending --self-test && ${coreSpec "pending"}";
        }
        // {
          lcn-member-link = lcnMemberLink;
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (kitChecks t nimDerivation)
        // lib.optionalAttrs (system == "x86_64-linux") {
          lcn-member-windows-ucrt = lcnMemberWindowsUcrt;
        };
    in
    {
      inherit packages apps checks;
    };

  # [DECISIONS G1503] The product's pairing with a refc module: each suite that loads module
  # libraries, with an orc Runtime and Module Host and its modules built with refc
  # (`LCN_KIT_SWITCHES`, `testing/kitbuild`: a switch it repeats wins). The names end in `-refc`,
  # so they are the CI group `refc`. A new suite that loads a library is in
  # `nix/msan-dlopen-suites.json` and so joins by itself. No check here runs under a sanitizer:
  # to the kit's builder these libraries are orc ones, so it would build them with the
  # sanitizer, which refc does not take. Left out:
  refcModuleSkips = {
    test_host_orchestrator = "loads core's own library only";
    test_host_tutorial = "builds its modules by the guide's own commands";
    test_kit_mixed = "its orc run has a refc module already";
    test_windows_profile = "for Windows only";
    # The C form of a suite here: the same modules and cases, by another host program.
    # `test_host_groups_c` stays in on purpose: refc modules under a host written in C.
    test_hosted_c = "test_hosted";
    test_hosted_routes_c = "test_hosted_routes";
    test_module_host_c = "test_module_host";
    test_sandbox_c = "test_sandbox";
  };
  refcModuleChecks =
    nimDerivation:
    let
      loading = sdk.lib.dlopenSuitesIn tree.root;
      gone = lib.subtractLists loading (builtins.attrNames refcModuleSkips);
    in
    assert lib.assertMsg (gone == [ ])
      "refcModuleSkips names what loads no library: ${lib.concatStringsSep ", " gone}";
    lib.listToAttrs (
      map (
        suite:
        lib.nameValuePair "${suite}-kit-refc" (nimDerivation {
          name = "${suite}-kit-refc";
          inherit (suiteParts [ "${tree.tests}/${suite}.nim" ]) src postUnpack;
          # `refckit` is imported into each of these libraries and compiles under refc only. The
          # variant's directory (`-sw`) shows that a library was built with the switches at all.
          buildPhase = ''
            runHook preBuild
            export LCN_KIT_SWITCHES="--mm:refc --import:$PWD/${tree.tests}/support/refckit"
            nim c -r --mm:orc --outdir:build ${tree.tests}/${suite}.nim
            libs=$(find build -path '*-sw*/lib*' \( -name '*.so' -o -name '*.dylib' \))
            [ -n "$libs" ] || { echo "${suite}-kit-refc: no refc module was built" >&2; exit 1; }
            echo "${suite}-kit-refc: refc modules:" $libs
            echo "${suite}-kit-refc: other libraries:" $(find build -not -path '*-sw*' \
              \( -name 'lib*.so' -o -name 'lib*.dylib' \))
            runHook postBuild
          '';
        })
      ) (lib.subtractLists (builtins.attrNames refcModuleSkips) loading)
    );

  # [DECISIONS G341] The test kit libraries built with the switches the node's libraries build
  # with (`LCN_KIT_SWITCHES`, `testing/kitbuild`), on this toolchain. Under each set, refc
  # libraries in a refc host (`test_kit_dylib`, the confined sensor included) and in orc Runtimes
  # and Module Hosts (`run.mixed`, and `test_kit_mixed`'s confined ledger), the node's pairing.
  # [IMPL] One check per set, so CI can build them in parallel: as one check they took 57 minutes
  # on x86_64 (run 44888184613), 35.5 for storage's set and 21.7 for delivery's.
  # [IMPL; stepW2-X-plan §4 X0.6, X0.9] In core's file: two of the three suites are core's, and
  # the third, test_kit_dylib, runs in a writable copy of sdk.tree.nimSources so it works in both
  # the monorepo and lifted logos-core-nim (where the SDK is a separate flake input).
  kitChecks =
    t: nimDerivation:
    let
      inherit (t) pkgs;
      kitDylib = "${sdk.tree.tests}/test_kit_dylib.nim";
      prepareSdkKit = ''
        sdkKit="$TMPDIR/sdk-kit"
        rm -rf "$sdkKit"
        cp -r ${sdk.tree.nimSources} "$sdkKit"
        chmod -R u+w "$sdkKit"
        # Strip any installed logos_sdk entry from core's nimble.paths so $sdkKit's own config.nims
        # provides logos_sdk once without a duplicate search path.
        grep -v '/pkgs2/logos_sdk-' "$PWD/nimble.paths" > "$sdkKit/nimble.paths" || true
      '';
      kitSuites = ''
        (cd "$sdkKit" && nim c -r --mm:refc --outdir:build ${kitDylib})
        nim c -r --mm:orc --outdir:build ${tree.tests}/test_hosted_routes.nim 'run.mixed:*::*'
        nim c -r --mm:orc --outdir:build ${tree.tests}/test_kit_mixed.nim
      '';
      # logos-storage-nim 4fe02344's switches (`config.nims`; `-d:chronosHandleException`
      # changes how `async` procs compile).
      storageSwitches = "--threads:on --tlsEmulation:off --opt:speed --excessiveStackTrace:on -d:metrics -d:nimTypeNames --styleCheck:usages --styleCheck:error --fieldChecks:on --warningAsError:ProveField:on --legacy:procParamTypeBackendAliases -d:withoutPCRE -d:nimOldCaseObjects -d:chronosHandleException -d:release";
      # logos-delivery d20ee361's library set (`config.nims`, `library/config.nims`).
      deliverySwitches = "--threads:on --deepcopy:on -d:nimOldCaseObjects -d:nimTypeNames -d:metrics";
      kitParts = suiteParts [
        "${tree.tests}/test_hosted_routes.nim"
        "${tree.tests}/test_kit_mixed.nim"
      ];
      kitToolchains =
        set: switches:
        nimDerivation {
          name = "kit-toolchains-${set}";
          inherit (kitParts) src postUnpack;
          buildPhase = ''
            runHook preBuild
            ${prepareSdkKit}
            export LCN_KIT_SWITCHES=${lib.escapeShellArg switches}
            echo "kit-toolchains-${set}: $LCN_KIT_SWITCHES"
            ${kitSuites}
            runHook postBuild
          '';
        };
      # [DECISIONS G439] The same suites with the kit libraries built against a library's own
      # chronos, and the stew, bearssl or httputils it locks at another revision than core's:
      # the commits W2-P fetched under the owner's D-4 (tier5-plans/stepW2-P-downloads.md),
      # from logos-storage-nim 4fe02344's and logos-delivery d20ee361's locks. `kept` is what
      # the library locks at core's own revision; evaluation fails when core's lock moves it,
      # since the variant would then need a fetch for it.
      kitSource =
        repo: pkg: rev: hash:
        pkgs.fetchFromGitHub {
          owner = "status-im";
          inherit repo rev hash;
          # The revision in the store path, so the kits' generated C names it.
          name = "${pkg}-${builtins.substring 0 8 rev}";
        };
      kitVariants = [
        {
          set = "storage";
          rev = "2d81a762";
          switches = storageSwitches;
          swapped = {
            chronos = kitSource "nim-chronos" "chronos" "2d81a7625d74269581ba24c8bc40b69fccf27d47" "sha256-Lg125xjVtfhtnSDRvrn2QRSOnqoA58MYNcZv0TjPuK8=";
            stew = kitSource "nim-stew" "stew" "85c6e3131f44bee0f4b9884754599be0d95aefb7" "sha256-g6zG0VEUwukTHXD6vyWgJtp4WwWY3z6akoDkGu2tk+g=";
            bearssl = kitSource "nim-bearssl" "bearssl" "38a5622be728fb083f6fe55c124502995b2f4e3d" "sha256-sB5YN158rDkcOaSgpeVT5Rly2etp1gP+/bMSZG4xZl0=";
          };
          kept.httputils = "7d771ca337bd3bf563f6834569d2a06085ac21f1";
        }
        {
          set = "delivery";
          rev = "0de7b335";
          switches = deliverySwitches;
          swapped = {
            chronos = kitSource "nim-chronos" "chronos" "0de7b335d0ad5557ad5ba71a4b7662f7b201750e" "sha256-FVQ1gf6/pRr7A06yL37ru7YRDUWDToaeV/gQhwKtSrw=";
            stew = kitSource "nim-stew" "stew" "6a930214323f48d879015a1d2d68db6ace3446fb" "sha256-viiUZTlz3PNPgxccu1iIfBpwwEYmhEQ9iU7DajS7z6A=";
            httputils = kitSource "nim-http-utils" "httputils" "97eafdb8852c52beeedcf49e1c8d16e4b559d331" "sha256-gDc60IW7/DaEGgO72Mpmv+X/utZ3reyr9Xw5UQKaZCU=";
          };
          kept.bearssl = "b6c9a38964a574f6bc51f69efaf8fb2fedea905e";
        }
      ];
      lockedRevision = pkg: (lib.importJSON (tree.root + "/nimble.lock")).packages.${pkg}.vcsRevision;
      # A `--path` in `LCN_KIT_SWITCHES` loses to `nimble.paths`, so the swap is the define
      # `lcnKitVariant`, which only kit compiles get (through `LCN_KIT_SWITCHES`), read by this
      # check's own copy of `config.nims`: the repository's never names it
      # (`kit-toolchains-isolated`). The copy's paths file replaces the swapped packages'
      # entries and adds none in front of them, so no module of core's copy can fill a gap in
      # the library's (Fable, fable-checks/stepW2-P-plan.md §8). Asserted (Fable,
      # fable-checks/stepN-1e-plan.md §8): a host compile of each suite has the same whole
      # configuration under this `config.nims` as under the repository's, without the define;
      # each kit build's own record (`-d:nimBetterRun`: every file it read) names the
      # variant's chronos and no file of a swapped package of core's; the kits' generated C
      # names the variant's chronos and never core's.
      kitToolchainsVariant =
        v:
        let
          name = "kit-toolchains-${v.set}-${v.rev}";
          moved = lib.filterAttrs (pkg: rev: lockedRevision pkg != rev) v.kept;
          coreHostSuites = [
            "--mm:orc ${tree.tests}/test_hosted_routes.nim"
            "--mm:orc ${tree.tests}/test_kit_mixed.nim"
          ];
        in
        assert lib.assertMsg (moved == { })
          "${name}: core's lock moved ${lib.concatStringsSep ", " (builtins.attrNames moved)}, which ${v.set} locks at core's old revision: the variant needs a fetch for it";
        nimDerivation {
          inherit name;
          inherit (kitParts) src postUnpack;
          buildPhase = ''
            runHook preBuild
            fail() { echo "${name}: $*" >&2; exit 1; }
            ${prepareSdkKit}
            # The variant's paths: each swapped package's entry replaced, exactly once.
            cp nimble.paths nimble-kit-variant.paths
            ${lib.concatStrings (
              lib.mapAttrsToList (pkg: src: ''
                n=$(grep -c "^--path:\".*/pkgs2/${pkg}-[^\"]*\"$" nimble-kit-variant.paths || true)
                [ "$n" = 1 ] || fail "nimble.paths has $n entries for ${pkg}"
                sed -i "s#^--path:\".*/pkgs2/${pkg}-[^\"]*\"\$#--path:\"${src}\"#" nimble-kit-variant.paths
              '') v.swapped
            )}
            grep -v '/pkgs2/logos_sdk-' nimble-kit-variant.paths > "$sdkKit/nimble-kit-variant.paths" || true
            # The define's branch, in both core's copy and $sdkKit's copy of config.nims.
            block='when withDir(thisDir(), system.fileExists("nimble.paths")):'
            for cfgdir in "$PWD" "$sdkKit"; do
              [ "$(grep -cxF "$block" "$cfgdir/config.nims")" = 1 ] || fail "$cfgdir/config.nims's Nimble block changed"
              cp "$cfgdir/config.nims" "$cfgdir/config.nims.orig"
              sed -i "s/^when withDir(/when defined(lcnKitVariant):\n  include \"nimble-kit-variant.paths\"\nelif withDir(/" "$cfgdir/config.nims"
              cp "$cfgdir/config.nims" "$cfgdir/config.nims.variant"
              grep -qx '  include "nimble-kit-variant.paths"' "$cfgdir/config.nims" || fail "$cfgdir/config.nims not patched"
            done
            # A host compile of each suite: the same configuration under either config.nims.
            (
              cd "$sdkKit"
              nim dump --hints:off --mm:refc ${kitDylib} > host.dump 2>&1 || fail "nim dump --mm:refc ${kitDylib}: $(cat host.dump)"
              ! grep -qx lcnKitVariant host.dump || fail "the host of ${kitDylib} has lcnKitVariant"
              cp config.nims.orig config.nims
              nim dump --hints:off --mm:refc ${kitDylib} > host.orig.dump 2>&1 || fail "nim dump --mm:refc ${kitDylib}: $(cat host.orig.dump)"
              cp config.nims.variant config.nims
              cmp host.dump host.orig.dump || fail "the variant changed the host configuration of ${kitDylib}"
            )
            ${lib.concatMapStrings (h: ''
              nim dump --hints:off ${h} > host.dump 2>&1 || fail "nim dump ${h}: $(cat host.dump)"
              ! grep -qx lcnKitVariant host.dump || fail "the host of ${h} has lcnKitVariant"
              cp config.nims.orig config.nims
              nim dump --hints:off ${h} > host.orig.dump 2>&1 || fail "nim dump ${h}: $(cat host.orig.dump)"
              cp config.nims.variant config.nims
              cmp host.dump host.orig.dump || fail "the variant changed the host configuration of ${h}"
            '') coreHostSuites}
            export LCN_KIT_SWITCHES=${lib.escapeShellArg "${v.switches} -d:lcnKitVariant -d:nimBetterRun"}
            echo "${name}: $LCN_KIT_SWITCHES"
            ${kitSuites}
            # What each kit build read (both core's build/kit-dylib and $sdkKit's build/kit-dylib).
            records=$(ls build/kit-dylib/*/nimcache-*/*.json "$sdkKit"/build/kit-dylib/*/nimcache-*/*.json) || fail "no kit build record"
            ! grep -l '"depfiles": \[\]' $records || fail "a kit build recorded no files"
            grep -l "${v.swapped.chronos}/" $records > /dev/null || fail "no kit read ${v.swapped.chronos}"
            ${lib.concatStrings (
              lib.mapAttrsToList (pkg: src: ''
                ! grep -l "/pkgs2/${pkg}-" $records || fail "a kit read core's ${pkg}"
              '') v.swapped
            )}
            # The kits' generated C names the variant's chronos and never core's.
            grep -rqs --include='*.c' "${v.swapped.chronos}/" build/kit-dylib "$sdkKit/build/kit-dylib" || fail "no kit's C names ${v.swapped.chronos}"
            ! grep -rls --include='*.c' "/pkgs2/chronos-" build/kit-dylib "$sdkKit/build/kit-dylib" || fail "a kit's C names core's chronos"
            runHook postBuild
          '';
        };
      kitChecksFor =
        variants:
        {
          kit-toolchains-storage = kitToolchains "storage" storageSwitches;
          kit-toolchains-delivery = kitToolchains "delivery" deliverySwitches;
        }
        // lib.listToAttrs (
          map (v: lib.nameValuePair "kit-toolchains-${v.set}-${v.rev}" (kitToolchainsVariant v)) variants
        );
      kits = kitChecksFor kitVariants;
    in
    kits
    // {
      # [DECISIONS G439] Only the variant checks see the variant. The other kit checks'
      # derivations are those made without it (compared in this one check, so evaluating any
      # other does not make them twice: a guard against later wiring), and no source every
      # other check builds from names the define.
      kit-toolchains-isolated =
        let
          bare = kitChecksFor [ ];
        in
        assert lib.assertMsg (lib.all (n: kits.${n}.drvPath == bare.${n}.drvPath) (
          builtins.attrNames bare
        )) "kit-toolchains-isolated: a kit check's derivation changes with the chronos variants";
        pkgs.runCommand "kit-toolchains-isolated" { } ''
          if grep -rl --include='*.nim' --include='*.nims' --include='*.nimble' --include='*.cfg' \
            --include='*.paths' lcnKitVariant ${tree.nimSources}; then
            echo "kit-toolchains-isolated: a source names lcnKitVariant" >&2
            exit 1
          fi
          touch $out
        '';
    };

  bySystem = forAllSystems perSystem;
in
{
  inherit
    tree
    testFiles
    specTree
    specData
    specSrcDir
    ;
  version = coreVersion;
  lib = {
    inherit mkLcnMember mkLiblogosRuntime mkLogosModuleHost;
  };
  packages = forAllSystems (system: bySystem.${system}.packages);
  apps = forAllSystems (system: bySystem.${system}.apps);
  checks = forAllSystems (system: bySystem.${system}.checks);
}
