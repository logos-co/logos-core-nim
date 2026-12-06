# The Host Embedding C library for phones (DECISIONS G910): `logos-runtime-android-{x86_64,arm64}`,
# built here with the pinned NDK, and `build-ios-runtime`, which builds the frameworks with the
# host's Xcode when it runs (I47). Both are liblogos-runtime's build (nix/core.nix) for another
# target, so `direct_static` alone is realized (src/logos_core/directstatic.nim), and both are
# linked with the list of `logos_runtime.h`'s functions: an app's linker sees the Host Embedding API
# and nothing else. Each library passes logos-sdk-common's audit for a phone (`mobile-audit`). [IMPL]
{
  lib,
  pkgs,
  version,
  nimSources,
  nim,
  deps,
  nimDerivation,
  lcnGen,
  # The `noTestHooks` of the SDK's toolchain.
  noTestHooks,
  # The audit of a library for a phone: logos-sdk-common's tools/libaudit.py, as its toolchain gives it.
  mobileAudit,
  # The SDK's `android` outputs (common's nix/android.nix), null on hosts without them.
  android,
}:
let
  audit = mobileAudit;

  # What a library that maps no library and starts no program has no use for (G900).
  refuse = lib.escapeShellArgs (
    map (s: "--refuse=${s}") [
      "dlopen"
      "android_dlopen_ext"
      "dlsym"
      "dlvsym"
      "posix_spawn*"
      "fork"
      "vfork"
      "exec*"
      "fexecve"
      "system"
      "popen"
    ]
  );

  # The C headers, and the export list twice, each from its own source: `link/` from the library's
  # exported procedures, which the linkers take, and `logos_runtime.exports` from the generated
  # header, which the audit holds the result against. A function only one of them has is a fault.
  api = pkgs.runCommand "logos-runtime-api" { nativeBuildInputs = [ lcnGen ]; } ''
    mkdir -p $out/include $out/link
    lcn-gen logos-types --out:$out/include
    lcn-gen logos-runtime --out:$out/include
    sed -nE 's/.*\{\.exportc: "([a-z_]+)", dynlib, cdecl\.\}.*/\1/p' \
      ${nimSources}/src/liblogos_runtime.nim > names
    [ -s names ]
    sed 's/^/_/' names > $out/link/logos_runtime.exports
    { echo "{ global:"; sed 's/$/;/' names; echo "local: *; };"; } > $out/link/logos_runtime.map
    sed -nE 's/^logos_result_t (logos_runtime_[a-z_]+)\($/_\1/p;
             s/^logos_result_t (logos_runtime_[a-z_]+)\(.*\);$/_\1/p' \
      $out/include/logos_runtime.h > $out/logos_runtime.exports
  '';

  # liblogos-runtime's own switches.
  nimFlags = "--mm:orc --app:lib --nimMainPrefix:liblogos_runtime -d:noSignalHandler -d:release";

  # Android, as nix/android.nix of the common SDK builds the suites (I46): API 33 and the NDK's clang.
  minApi = "33";
  ndk = "${android.sdk.ndk-bundle}/libexec/android-sdk/ndk-bundle/toolchains/llvm/prebuilt/linux-x86_64";
  abis = {
    x86_64 = {
      cpu = "amd64";
      triple = "x86_64-linux-android";
    };
    arm64 = {
      cpu = "arm64";
      triple = "aarch64-linux-android";
    };
  };
  target = abi: "--target=${abis.${abi}.triple}${minApi}";
  auditAndroid =
    abi:
    "${lib.getExe audit} --platform android-${abi} --platform-libs ${ndk}/sysroot/usr/lib/${abis.${abi}.triple}/${minApi}";

  androidRuntime =
    abi:
    nimDerivation {
      pname = "logos-runtime-android-${abi}";
      inherit version;
      src = nimSources;
      buildPhase = ''
        runHook preBuild
        export CC=${ndk}/bin/clang CXX=${ndk}/bin/clang++
        mkdir -p build/lib
        nim c ${nimFlags} --os:android --cpu:${abis.${abi}.cpu} --cc:clang \
          --passC:${target abi} --passL:${target abi} \
          --passL:-Wl,-soname,liblogos_runtime.so --passL:-Wl,-z,max-page-size=16384 \
          --passL:-Wl,--version-script=${api}/link/logos_runtime.map \
          -o:build/lib/liblogos_runtime.so src/liblogos_runtime.nim
        ${ndk}/bin/llvm-strip --strip-unneeded build/lib/liblogos_runtime.so
        runHook postBuild
      '';
      installPhase = ''
        runHook preInstall
        ${auditAndroid abi} ${refuse} --exports ${api}/logos_runtime.exports \
          build/lib/liblogos_runtime.so
        # [G934, G939, G125 (b)] Verify BoringSSL weak allocator hooks are closed (absent from .dynsym).
        if ${ndk}/bin/llvm-nm -D build/lib/liblogos_runtime.so | grep -q 'OPENSSL_memory_'; then
          echo "ERROR: OPENSSL_memory_* leaked into dynamic symbol table of liblogos_runtime.so" >&2
          exit 1
        fi
        install -Dm755 -t $out/lib build/lib/liblogos_runtime.so
        cp -r ${api}/include $out/include
        runHook postInstall
      '';
      # The host's strip and patchelf have no business with Android binaries.
      dontFixup = true;
    };
  androidPackages = lib.mapAttrs' (
    abi: _: lib.nameValuePair "logos-runtime-android-${abi}" (androidRuntime abi)
  ) abis;

  buildIosRuntime = pkgs.writeShellApplication {
    name = "build-ios-runtime";
    runtimeInputs = [
      nim
      audit
      pkgs.coreutils
      pkgs.gnused
    ];
    text = ''
      sources=${nimSources}
      api=${api}
      version=${version}
      nimFlags=(${nimFlags})
      refuse=(${refuse})
      # The locked dependencies, one store path per line.
      deps=${lib.escapeShellArg (lib.concatMapStringsSep "\n" (d: "${d.src}") (lib.attrValues deps))}
      ${builtins.readFile ./build-ios-runtime.sh}
    '';
  };
in
{
  packages = lib.optionalAttrs (android != null) androidPackages;
  checks = lib.optionalAttrs (android != null) (
    androidPackages
    // {
      # The test-hook rule (D27) over these deployment outputs.
      no-test-hooks-android = noTestHooks (lib.attrValues androidPackages);
    }
  );
  apps = lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "aarch64-darwin") {
    build-ios-runtime = {
      type = "app";
      program = lib.getExe buildIosRuntime;
    };
  };
}
