{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane = {
      url = "github:ipetkov/crane";
    };
  };
  outputs = { self, nixpkgs, flake-utils, rust-overlay, crane }:
    flake-utils.lib.eachDefaultSystem
      (system:
        let
          overlays = [
            (import rust-overlay)
            (import ./rocksdb-overlay.nix)
          ];
          pkgs = import nixpkgs {
            inherit system overlays;
          };
          inherit (pkgs) lib;
          rustToolchain = pkgs.pkgsBuildHost.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
          # cargo-fuzz needs nightly for the sanitizers, the version is pinned by flake.lock
          fuzzToolchain = pkgs.pkgsBuildHost.rust-bin.selectLatestNightlyWith (toolchain: toolchain.minimal.override {
            extensions = [ "rust-src" ];
          });
          craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;

          src = lib.cleanSourceWith {
            src = ./.; # The original, unfiltered source
            filter = path: type:
              # (lib.hasSuffix "\.css" path) ||
              (lib.hasInfix "/tests/data/" path) ||
              (craneLib.filterCargoSources path type)
            ;
          };

          nativeBuildInputs = with pkgs; [ rustToolchain pkg-config clang ];
          buildInputs = [ ];
          commonArgs = {
            inherit src buildInputs nativeBuildInputs;

            LIBCLANG_PATH = "${pkgs.libclang.lib}/lib"; # for rocksdb

            # link rocksdb dynamically
            ROCKSDB_INCLUDE_DIR = "${pkgs.rocksdb}/include";
            ROCKSDB_LIB_DIR = "${pkgs.rocksdb}/lib";

            ELEMENTSD_EXEC = "${pkgs.elementsd}/bin/elementsd";
            BITCOIND_EXEC = "${pkgs.bitcoind}/bin/bitcoind";

            # Provide git information for build script
            GIT_COMMIT_HASH =
              if (self ? rev) then self.rev
              else if (self ? dirtyRev) then self.dirtyRev
              else "nix-build-unknown";

          };
          cargoArtifacts = craneLib.buildDepsOnly commonArgs;
          bin = craneLib.buildPackage (commonArgs // {
            inherit cargoArtifacts;
            cargoTestExtraArgs = "-- --test-threads=1";
          });

          # For the docker image: without ROCKSDB_LIB_DIR librocksdb-sys compiles its bundled rocksdb
          # and links it statically, so the image doesn't carry the whole rocksdb package.
          dockerArgs = removeAttrs commonArgs [ "ROCKSDB_INCLUDE_DIR" "ROCKSDB_LIB_DIR" ];
          dockerBin = craneLib.buildPackage (dockerArgs // {
            cargoArtifacts = craneLib.buildDepsOnly (dockerArgs // {
              cargoCheckCommand = "true"; # it would compile rocksdb once more
            });
            cargoTestExtraArgs = "-- --test-threads=1";
            disallowedRequisites = [ pkgs.rocksdb ];
          });

          # Docker image configuration
          mkDockerImage = package: pkgs.dockerTools.buildImage {
            name = "waterfalls";
            tag = "latest";

            # Libraries are found through the rpath of the binary, in /nix/store
            copyToRoot = pkgs.buildEnv {
              name = "image-root";
              paths = [
                package
                pkgs.bash # just to inspect the docker
              ];
              pathsToLink = [ "/bin" ];
            };

            config = {
              Entrypoint = [ "${package}/bin/waterfalls" ];
              Labels = {
                # Links the ghcr.io package to the repository
                "org.opencontainers.image.source" = "https://github.com/RCasatta/waterfalls";
              };
              ExposedPorts = {
                # Expose all possible ports for different networks
                "3100/tcp" = {}; # Liquid
                "3101/tcp" = {}; # LiquidTestnet
                "3102/tcp" = {}; # ElementsRegtest
                "3103/tcp" = {}; # Bitcoin
                "3104/tcp" = {}; # BitcoinTestnet
                "3105/tcp" = {}; # BitcoinRegtest
                "3106/tcp" = {}; # BitcoinSignet
                "3107/tcp" = {}; # BitcoinTestnet4
              };
            };
          };
          dockerImage = mkDockerImage dockerBin;
        in
        with pkgs;
        {
          packages =
            {
              inherit bin dockerImage;
              default = bin;
            };
          devShells.default = mkShell {
            inputsFrom = [ bin ];

            LIBCLANG_PATH = "${pkgs.libclang.lib}/lib"; # for building rocksdb

            # to link rocksdb dynamically
            ROCKSDB_INCLUDE_DIR = "${pkgs.rocksdb}/include";
            ROCKSDB_LIB_DIR = "${pkgs.rocksdb}/lib";

            ELEMENTSD_EXEC = "${pkgs.elementsd}/bin/elementsd";
            BITCOIND_EXEC = "${pkgs.bitcoind}/bin/bitcoind";

            buildInputs = with pkgs; [ cargo-audit heaptrack rocksdb.tools ];
          };
          # `nix develop .#fuzz`, then `cd fuzz && cargo fuzz run <target>`
          devShells.fuzz = mkShell {
            packages = [ fuzzToolchain pkgs.cargo-fuzz pkgs.pkg-config ];
          };
        }
      );
}
