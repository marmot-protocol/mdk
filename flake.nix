{
  description = "MDK development environment";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/d3b13ad75cc492690728f9307e443dec9ef9a20e";

  outputs =
    { nixpkgs, ... }:
    let
      pkgs = import nixpkgs { system = "x86_64-linux"; };
      environment = pkgs.buildFHSEnv {
        name = "mdk-dev";
        includeClosures = true;
        extraOutputsToInstall = [ "dev" ];
        targetPkgs =
          _: with pkgs; [
            rustup
            clang
            gnumake
            cmake
            perl
            pkg-config
            valgrind
            git
            cacert
            just
            curl
            jq
            ripgrep
            python3
            coreutils
            findutils
            gnused
            gnugrep
            gnutar
            gzip
            bzip2
            unzip
            zip
            zstd
            cargo-nextest
            cargo-audit
            cargo-hakari
            # Its upstream tests fail in the Nix sandbox; the binary itself works.
            (cargo-llvm-cov.overrideAttrs { doCheck = false; })
            rust-cbindgen
            tamarin-prover
            # TLC lifecycle-model checks run the downloaded tla2tools.jar.
            jre_headless
            # Test builds (transport-nostr-adapter TLS interop test) link this
            # instead of compiling vendored OpenSSL; shipped artifacts do not
            # depend on OpenSSL.
            openssl
          ];
        profile = ''
          export CC=${pkgs.clang}/bin/clang
          export CXX=${pkgs.clang}/bin/clang++
          export SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt
          export CARGO_HTTP_CAINFO="$SSL_CERT_FILE"
          export PATH=${pkgs.rustup}/bin:$PATH
          # Skip openssl-src's serial build in dev/test shells (used only by
          # transport-nostr-adapter's dev-dependency TLS interop test; shipped
          # artifacts do not compile or link OpenSSL).
          export OPENSSL_NO_VENDOR=1
          # Keep workspace DWARF in per-object .dwo files instead of copying it
          # into each of the ~200 linked test binaries and archives. Set here,
          # not in Cargo.toml, because Windows' MSVC target accepts only
          # `packed`.
          export CARGO_PROFILE_DEV_SPLIT_DEBUGINFO=unpacked
          export CARGO_PROFILE_TEST_SPLIT_DEBUGINFO=unpacked
          # Compress the line tables linked into test binaries and libraries
          # (about a seventh of each); backtraces read them as before.
          export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-Clink-arg=-Wl,--compress-debug-sections=zlib"
          # Delete an outgrown target/ (over 50 GB) before the next build.
          if root=$(git rev-parse --show-toplevel 2>/dev/null) && [ -f "$root/scripts/target_size_guard.py" ]; then
            python3 "$root/scripts/target_size_guard.py" --throttle || true
          fi
        '';
        runScript = pkgs.writeShellScript "development-shell" ''
          if [ "$#" -eq 0 ]; then
            exec ${pkgs.bashInteractive}/bin/bash --noprofile --norc -i
          fi
          exec "$@"
        '';
      };
    in
    {
      packages.x86_64-linux.default = environment;
      devShells.x86_64-linux.default = environment.env;
      apps.x86_64-linux.default = {
        type = "app";
        program = pkgs.lib.getExe environment;
        meta.description = "Run a command in the MDK development environment";
      };
      formatter.x86_64-linux = pkgs.nixfmt;
    };
}
