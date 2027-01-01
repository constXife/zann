{
  description = "Zann";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    rust-overlay.url = "github:oxalica/rust-overlay";
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
    }:
    let
      system = "x86_64-linux";
      pkgsFor =
        s:
        import nixpkgs {
          system = s;
          overlays = [ (import rust-overlay) ];
        };
      pkgs = pkgsFor system;
      # Without this, cargo leaked in from the user's global profile and the
      # project was built with a version other than rust-toolchain.toml.
      toolchainFor = p: p.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
      rustToolchain = toolchainFor pkgs;

      # Since 1.90, rustc on x86_64-unknown-linux-gnu links with its bundled
      # rust-lld instead of ld.bfd, so the baseline is already fast. mold still
      # beats lld on large binaries (heavy workspace + libcosmic), and unpacked
      # split-debuginfo keeps DWARF sections in .dwo files so the linker does
      # not copy them into every binary. gcc 15 understands -fuse-ld=mold
      # directly, so the shell does not need clang.
      #
      # Flags are set through env rather than .cargo/config.toml: the linker
      # path comes from the nix store and the shell stays hermetic, so builds
      # outside `nix develop` do not break on a missing mold.
      #
      # The variable is deliberately target-specific: RUSTFLAGS would also hit
      # cross targets (iOS/Android/Windows), where mold and Linux split-debuginfo
      # do not apply.
      moldEnv = {
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS =
          "-C link-arg=-fuse-ld=mold -C split-debuginfo=unpacked";
      };

      # zann-cli and zann-server target both desktop and aarch64 hosts, so
      # packages build for both architectures. Local devShells are verified on
      # x86_64; CLI cross-platform support is checked by per-arch packages.
      packageSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      zannCliFor =
        s:
        let
          p = pkgsFor s;
          toolchain = toolchainFor p;
          rustPlatform = p.makeRustPlatform {
            cargo = toolchain;
            rustc = toolchain;
          };
        in
        rustPlatform.buildRustPackage {
          pname = "zann-cli";
          version = "0.1.0";
          src = self;
          # Not cargoHash: that requires a manual update on every dependency bump.
          # Cargo.lock has no git sources, so vendoring is derived directly.
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [
            "--package"
            "zann-cli"
            "--bin"
            "zann"
          ];
          cargoTestFlags = [
            "--package"
            "zann-cli"
            "--bin"
            "zann"
          ];

          nativeBuildInputs = [ p.pkg-config ];
          buildInputs = with p; [
            openssl
            dbus
            libsecret
            udev
          ];

          meta.mainProgram = "zann";
        };

      zannServerFor =
        s:
        let
          p = pkgsFor s;
          toolchain = toolchainFor p;
          rustPlatform = p.makeRustPlatform {
            cargo = toolchain;
            rustc = toolchain;
          };
        in
        rustPlatform.buildRustPackage {
          pname = "zann-server";
          version = "0.1.0";
          src = self;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [
            "--package"
            "zann-server"
            "--bin"
            "zann-server"
          ];
          doCheck = false;

          nativeBuildInputs = [ p.pkg-config ];
          buildInputs = [ p.openssl ];

          meta.mainProgram = "zann-server";
        };

      # apps/cosmic lives outside the workspace and builds with the latest stable
      # rather than the rust-toolchain.toml pin: libcosmic requires a newer MSRV.
      zannCosmic =
        let
          toolchain = pkgs.rust-bin.stable.latest.default;
          rustPlatform = pkgs.makeRustPlatform {
            cargo = toolchain;
            rustc = toolchain;
          };
          # Libraries loaded via dlopen do not end up in rpath; without them the
          # app fails at startup with NoWaylandLib.
          runtimeLibs = with pkgs; [
            libxkbcommon
            libheif
            wayland
            vulkan-loader
            libGL
          ];
        in
        rustPlatform.buildRustPackage {
          pname = "zann-cosmic";
          version = "0.1.0-unstable-2026-08-05";
          src = self;
          cargoRoot = "apps/cosmic";
          buildAndTestSubdir = "apps/cosmic";
          # libcosmic keeps iced as a git submodule, and a hashed fetchgit does
          # not fetch submodules, so crates under iced/ are not found. Only the
          # allowBuiltinFetchGit path handles submodules, and it also avoids
          # eleven outputHashes. The cost is a fetch at evaluation time instead
          # of a content-addressed fetch.
          cargoLock = {
            lockFile = ./apps/cosmic/Cargo.lock;
            allowBuiltinFetchGit = true;
          };

          # Both the seed_demo_vault example and tests/flows.rs create items via
          # debug_create_kv_item, which is gated on #[cfg(debug_assertions)] and
          # absent in release. The package therefore builds only the binary and
          # skips tests; those belong in debug CI and `just cosmic-test`.
          cargoBuildFlags = [
            "--bin"
            "zann-cosmic"
          ];
          doCheck = false;

          nativeBuildInputs = with pkgs; [
            pkg-config
            makeWrapper
          ];
          buildInputs =
            with pkgs;
            [
              openssl
              libxkbcommon
              libheif
              wayland
              expat
              fontconfig
              freetype
              # zann-keystore pulls in hidapi for FIDO2 keys; its C build needs
              # libudev headers.
              udev
            ]
            ++ runtimeLibs;

          # Shared product icons do not belong to a single client.
          postInstall = ''
            install -Dm644 apps/cosmic/data/com.rlyeh.zann.Cosmic.desktop \
              $out/share/applications/com.rlyeh.zann.Cosmic.desktop
            for pair in 32:32x32 64:64x64 128:128x128 256:128x128@2x 512:icon; do
              size="''${pair%%:*}"; src="''${pair##*:}"
              install -Dm644 "assets/icons/keyhole/''${src}.png" \
                "$out/share/icons/hicolor/''${size}x''${size}/apps/com.rlyeh.zann.Cosmic.png"
            done
            install -Dm644 "assets/icons/keyhole/app-icon.svg" \
              "$out/share/icons/hicolor/scalable/apps/com.rlyeh.zann.Cosmic.svg"
            install -Dm644 "assets/icons/keyhole/zann-symbolic.svg" \
              "$out/share/icons/hicolor/scalable/apps/com.rlyeh.zann.Cosmic-symbolic.svg"
            install -Dm644 "assets/icons/keyhole/zann-symbolic.svg" \
              "$out/share/icons/hicolor/scalable/status/com.rlyeh.zann.Cosmic-symbolic.svg"
            wrapProgram $out/bin/zann-cosmic \
              --prefix LD_LIBRARY_PATH : ${nixpkgs.lib.makeLibraryPath runtimeLibs}
          '';

          meta = {
            mainProgram = "zann-cosmic";
            description = "COSMIC-native zann client";
            license = nixpkgs.lib.licenses.mit;
            platforms = [ "x86_64-linux" ];
          };
        };
    in
    {
      nixosModules = {
        zann-delivery = { lib, pkgs, ... }: {
          imports = [ ./nix/modules/zann-delivery.nix ];
          services.zann.delivery.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.zann-cli;
        };
        default = self.nixosModules.zann-delivery;
      };

      checks.${system} = {
        zann-delivery-module = import ./nix/tests/zann-delivery-module.nix {
          inherit nixpkgs system;
          module = self.nixosModules.zann-delivery;
        };
        zann-delivery-vm = import ./nix/tests/zann-delivery-vm.nix {
          inherit pkgs;
          module = self.nixosModules.zann-delivery;
        };
        zann-delivery-real-server-vm = import ./nix/tests/zann-delivery-real-server-vm.nix {
          inherit pkgs;
          module = self.nixosModules.zann-delivery;
          zannCli = self.packages.${system}.zann-cli;
          zannServer = self.packages.${system}.zann-server;
        };
      };

      packages = nixpkgs.lib.genAttrs packageSystems (
        s:
        rec {
          zann-cli = zannCliFor s;
          zann-server = zannServerFor s;
          default = zann-cli;
        }
        // nixpkgs.lib.optionalAttrs (s == system) {
          # COSMIC client is x86_64-only: nobody has verified libcosmic on aarch64.
          zann-cosmic = zannCosmic;
        }
      );

      devShells.${system} = {
        default = pkgs.mkShell (
          moldEnv
          // {
            packages = with pkgs; [
              rustToolchain
              mold
              cargo-nextest
              cargo-sweep
              k6
              pkg-config
              openssl
              # hidapi (via ctap-hid-fido2) builds a C part and needs libudev
              # headers; without them the keystore FIDO2 backend fails to build.
              udev
              jemalloc
              llvm
              libxkbcommon
              libheif
              wayland
              wayland-protocols
            ];
            LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath [
              pkgs.openssl
              pkgs.libxkbcommon
              pkgs.wayland
            ];
            OPENSSL_DIR = pkgs.openssl.dev;
            OPENSSL_LIB_DIR = "${pkgs.openssl.out}/lib";
            OPENSSL_INCLUDE_DIR = "${pkgs.openssl.dev}/include";
          }
        );

        # apps/cosmic lives outside the workspace and pulls in libcosmic, whose
        # rust-version is ahead of the rust-toolchain.toml pin. A separate shell
        # with the latest stable leaves the rest of the repository's build alone.
        cosmic = pkgs.mkShell (
          moldEnv
          // {
            packages = with pkgs; [
              rust-bin.stable.latest.default
              mold
              cargo-nextest
              pkg-config
              openssl
              udev
              libxkbcommon
              libheif
              wayland
              wayland-protocols
              expat
              fontconfig
              freetype
              libGL
              vulkan-loader
            ];
            LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath [
              pkgs.libxkbcommon
              pkgs.wayland
              pkgs.expat
              pkgs.fontconfig
              pkgs.freetype
              pkgs.libGL
              pkgs.vulkan-loader
            ];
            OPENSSL_DIR = pkgs.openssl.dev;
            OPENSSL_LIB_DIR = "${pkgs.openssl.out}/lib";
            OPENSSL_INCLUDE_DIR = "${pkgs.openssl.dev}/include";
            ZANN_COSMIC_SHELL = "1";
          }
        );
      };
    };
}
