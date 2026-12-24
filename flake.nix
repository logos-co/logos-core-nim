{
  description = "logos-core-nim: the Logos Core module specs in Nim";

  inputs = {
    # [stepW2-X-plan §6] The SDK packages by address, never fetched before their push: every local
    # command overrides them. Their nixpkgs is the one core builds with.
    logos-sdk-common.url = "github:logos-co/logos-sdk-common";
    logos-sdk-nim = {
      url = "github:logos-co/logos-sdk-nim";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
    };
    nixpkgs.follows = "logos-sdk-common/nixpkgs";
  };

  outputs =
    {
      self,
      nixpkgs,
      logos-sdk-common,
      logos-sdk-nim,
    }:
    let
      inherit (nixpkgs) lib;
      common = logos-sdk-common;
      sdk = logos-sdk-nim;
      overrides = {
        logos_sdk_common = logos-sdk-common;
        logos_sdk = logos-sdk-nim;
      };
      nimSources = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.difference ./. (
          lib.fileset.unions (
            map lib.fileset.maybeMissing [
              ./.github
              ./flake.nix
              ./flake.lock
            ]
          )
        );
      };
      core = import ./nix/core.nix {
        inherit
          nixpkgs
          common
          sdk
          overrides
          ;
        tree = {
          root = ./.;
          inherit nimSources;
          dir = ".";
          src = "src";
          tests = "tests";
          nimble = "logos_core.nimble";
          spec = "spec";
          # [DECISIONS G1423] For lcn-app-config, which prints it. None for a changed tree.
          revision = self.rev or "";
        };
      };

      perSystem =
        system:
        let
          t = sdk.lib.forSystem system;
          deps = sdk.lib.mkDeps {
            inherit (t) pkgs;
            lockFile = ./nimble.lock;
            hashesFile = ./nix/nimble-deps.json;
            inherit overrides;
          };
          nimDerivation = t.mkNimDerivation {
            inherit (t) nim;
            inherit deps;
          };
          # [DECISIONS G904] The phone runners run what tests/mobile.list says, under orc alone.
          mobileList = ./tests/mobile.list;
          variants = [
            {
              suffix = "orc";
              flags = "--mm:orc";
            }
          ];
          android = t.android {
            inherit
              nimDerivation
              nimSources
              mobileList
              variants
              ;
            inherit (core) testFiles;
            # [DECISIONS G901] The packages' own files on the emulator, beside core's.
            # Core's own root is the repository's tree, which the runner names `repo`.
            packageRoots = {
              LCN_COMMON_ROOT = common.tree.nimSources;
              LCN_SDK_NIM_ROOT = sdk.tree.nimSources;
              LCN_CORE_ROOT = nimSources;
            };
          };
        in
        {
          inherit (t) pkgs;
          inherit android;
          mobile = import ./nix/mobile.nix {
            inherit
              lib
              nimSources
              deps
              nimDerivation
              android
              ;
            inherit (t)
              pkgs
              nim
              noTestHooks
              mobileAudit
              ;
            version = sdk.lib.versionOf ./logos_core.nimble;
            lcnGen = sdk.packages.${system}.lcn-gen;
          };
          ios = t.ios {
            inherit (t) nim;
            inherit
              deps
              nimSources
              mobileList
              variants
              ;
            inherit (core) testFiles;
          };
        };
      bySystem = sdk.lib.forAllSystems perSystem;
      lgxLib = import ./nix/lgx.nix {
        inherit lib;
        defaultLcnPkgFor = system: core.packages.${system}.lcn-pkg;
      };
    in
    core
    // {
      lib = {
        inherit (lgxLib) mkLgxStage mkMultiPlatformLgxStage;
        # [DECISIONS G1124, G1314] Host kit, Host Embedding runtime, and default Module Host
        # built from the caller's nixpkgs (Linux, macOS, and Windows UCRT cross).
        inherit (core.lib) mkLcnMember mkLiblogosRuntime mkLogosModuleHost;
      };

      bundlers = sdk.lib.forAllSystems (
        system:
        let
          lgx = lgxLib.mkBundler {
            pkgs = bySystem.${system}.pkgs;
            lcnPkg = core.packages.${system}.lcn-pkg;
          };
        in
        {
          inherit lgx;
          default = lgx;
        }
      );

      packages = sdk.lib.forAllSystems (
        system:
        let
          s = bySystem.${system};
        in
        core.packages.${system}
        // s.mobile.packages
        // lib.optionalAttrs (s.android != null) {
          android-suites-x86_64 = s.android.suites-x86_64;
          android-suites-arm64 = s.android.suites-arm64;
        }
      );

      apps = sdk.lib.forAllSystems (
        system:
        let
          s = bySystem.${system};
        in
        core.apps.${system}
        // s.mobile.apps
        // lib.optionalAttrs (s.android != null) {
          test-android = {
            type = "app";
            program = lib.getExe s.android.testAndroid;
          };
        }
        // lib.optionalAttrs (s.ios != null) {
          test-ios = {
            type = "app";
            program = lib.getExe s.ios.testIos;
          };
        }
      );

      checks = sdk.lib.forAllSystems (
        system:
        core.checks.${system}
        // bySystem.${system}.mobile.checks
        // sdk.lib.repoChecks {
          inherit system;
          package = "core";
          inherit (core) tree;
          mobileList = ./tests/mobile.list;
          baseNimbles = [
            (common.tree.root + "/${common.tree.nimble}")
            (sdk.tree.root + "/${sdk.tree.nimble}")
          ];
          baseLocks = [
            (common.tree.root + "/nimble.lock")
            (sdk.tree.root + "/nimble.lock")
          ];
        }
      );

      # CI's groups and shards (the SDK's nix/ci-layout.nix). The counts are the monorepo's at the
      # lift until tools/ci_weights.py recomputes them for core's own checks (stepW2-X-plan §7);
      # they match .github/workflows/ci.yml's `shard` lists.
      legacyPackages = sdk.lib.forAllSystems (
        system:
        let
          s = bySystem.${system};
          isLinux = s.pkgs.stdenv.hostPlatform.isLinux;
        in
        sdk.lib.ciLayout {
          inherit (s) pkgs;
          checks = self.checks.${system};
          shardCount =
            group:
            if isLinux then
              {
                orc-spec = 4;
                refc = 4;
                orc-release = 3;
                asan = 5;
                tsan = 4;
                msan = 5;
              }
              .${group} or 2
            else if group == "orc-spec" || group == "refc" then
              3
            else
              2;
          headMinutes = if isLinux then 25 else null;
          weights =
            if builtins.pathExists ./nix/ci-weights.json then lib.importJSON ./nix/ci-weights.json else { };
        }
      );

      inherit (sdk) devShells formatter;
    };
}
