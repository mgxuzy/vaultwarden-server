{
  description = "Hermetic, deterministic, reproducible Rust 1.101.0 + Verus + cargo-mutants environment for vw-run (Nix 2.36.1)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        overlays = [ (import rust-overlay) ];
      };
      lib = pkgs.lib;

      cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);

      rustToolchain = pkgs.rust-bin.stable.${cargoToml.workspace.package.rust-version}.default.override {
        extensions = [ "rust-src" ];
        targets = [ "x86_64-unknown-linux-musl" ];
      };
      verusRust = pkgs.rust-bin.stable."1.100.1".default;

      rustPlatform = pkgs.makeRustPlatform {
        cargo = rustToolchain;
        rustc = rustToolchain;
      };

      verus = pkgs.stdenv.mkDerivation {
        pname = "verus";
        version = "0.2026.12.27.fb52791";
        src = pkgs.fetchurl {
          url = "https://github.com/verus-lang/verus/releases/download/release/0.2026.12.27.fb52791/verus-0.2026.12.27.fb52791-x86-linux.zip";
          sha256 = "5ba9497f2f90cf652b3aced4b5cb259cac6345b69f47c4c704c6a8702e78ac75";
        };
        nativeBuildInputs = [ pkgs.unzip pkgs.autoPatchelfHook pkgs.makeWrapper ];
        buildInputs = [ pkgs.stdenv.cc.cc.lib verusRust ];
        dontConfigure = true;
        dontBuild = true;
        installPhase = ''
          mkdir -p $out/libexec/verus $out/bin
          cp -r ./* $out/libexec/verus/
          for bin in verus cargo-verus; do
            makeWrapper $out/libexec/verus/$bin $out/bin/$bin \
              --set VERUS_USE_RUSTUP 0 \
              --prefix PATH : ${lib.makeBinPath [ verusRust ]} \
              --prefix LD_LIBRARY_PATH : ${verusRust}/lib
          done
        '';
      };

      src = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./Procfile
          ./firestore.rules
          ./.gcloudignore
          ./crates
          ./src
          ./tests
        ];
      };

      commonArgs = {
        pname = cargoToml.package.name;
        version = cargoToml.workspace.package.version;
        inherit src;
        cargoLock.lockFile = ./Cargo.lock;
      };

      vw-run = rustPlatform.buildRustPackage (commonArgs // {
        buildPhase = ''
          runHook preBuild
          cargo build --release --offline --bins
          runHook postBuild
        '';
        installPhase = ''
          runHook preInstall
          install -Dm755 target/release/server $out/bin/server
          install -Dm755 target/release/deploy $out/bin/deploy
          runHook postInstall
        '';
        dontStrip = true;
        doCheck = false;
      });

      server-static = rustPlatform.buildRustPackage (commonArgs // {
        pname = "vw-run-server-static";
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS = "-C target-feature=+crt-static";
        buildPhase = ''
          runHook preBuild
          cargo build --release --offline --bin server --target x86_64-unknown-linux-musl
          runHook postBuild
        '';
        installPhase = ''
          runHook preInstall
          install -Dm755 target/x86_64-unknown-linux-musl/release/server $out/bin/server
          runHook postInstall
        '';
        dontStrip = true;
        doCheck = false;
      });
    in
    {
      packages.${system} = {
        default = vw-run;
        inherit vw-run server-static verus;
      };

      apps.${system} = {
        default = { type = "app"; program = "${vw-run}/bin/server"; meta.description = "Vaultwarden Drive-backed AEAD persistence proxy server"; };
        server = { type = "app"; program = "${vw-run}/bin/server"; meta.description = "Vaultwarden Drive-backed AEAD persistence proxy server"; };
        deploy = { type = "app"; program = "${vw-run}/bin/deploy"; meta.description = "One-shot Cloud Run Starter Tier + Google Drive deployer"; };
      };

      checks.${system} = {
        verus = pkgs.runCommand "vw-core-verus-verify" { nativeBuildInputs = [ verus ]; } ''
          verus --crate-type=lib --edition=2024 ${./crates/vw-core/src/lib.rs}
          touch $out
        '';

        clippy = rustPlatform.buildRustPackage (commonArgs // {
          pname = "vw-run-clippy";
          buildPhase = ''
            runHook preBuild
            cargo clippy --workspace --all-targets --offline -- -D warnings
            runHook postBuild
          '';
          doCheck = false;
          installPhase = "touch $out";
        });

        tests = rustPlatform.buildRustPackage (commonArgs // {
          pname = "vw-run-tests";
          buildPhase = "true";
          checkPhase = ''
            runHook preCheck
            VW_TEST_BIN=${pkgs.vaultwarden}/bin/vaultwarden cargo test --workspace --offline
            runHook postCheck
          '';
          installPhase = "touch $out";
        });
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = [
          rustToolchain
          verus
          pkgs.nixVersions.nix_2_36
          pkgs.cargo-mutants
          pkgs.vaultwarden
          pkgs.gnutar
          pkgs.gzip
          pkgs.jq
        ];
        VW_TEST_BIN = "${pkgs.vaultwarden}/bin/vaultwarden";
        VERUS_BIN = "${verus}/bin/verus";
        CARGO_MUTANTS = "${pkgs.cargo-mutants}/bin/cargo-mutants";
      };
    };
}
