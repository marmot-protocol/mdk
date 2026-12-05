{
  description = "MDK development environment";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/d3b13ad75cc492690728f9307e443dec9ef9a20e";

  outputs =
    { nixpkgs, ... }:
    let
      pkgs = import nixpkgs { system = "x86_64-linux"; };
      # marmot-markdown checks the compiler revision, which nixpkgs' Odin omits.
      pinnedOdin = pkgs.stdenvNoCC.mkDerivation rec {
        pname = "odin";
        version = "dev-2026-10";
        src = pkgs.fetchurl {
          url = "https://github.com/odin-lang/Odin/releases/download/${version}/odin-linux-amd64-${version}.tar.gz";
          hash = "sha256-w8iwlWIf0Mdff3PjoIKfG01FMkIl8guhHtjcTaMQqKs=";
        };
        dontBuild = true;
        dontFixup = true;
        installPhase = ''
          mkdir -p "$out/bin" "$out/lib/odin"
          cp -r LICENSE odin base core shared vendor "$out/lib/odin/"
          ln -s ../lib/odin/odin "$out/bin/odin"
        '';
      };
      environment = pkgs.buildFHSEnv {
        name = "mdk-dev";
        includeClosures = true;
        extraOutputsToInstall = [ "dev" ];
        targetPkgs =
          _: with pkgs; [
            rustup
            pinnedOdin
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
            uv
            tamarin-prover
            # TLC lifecycle-model checks run the downloaded tla2tools.jar.
            jre_headless
            # Dev builds link this instead of compiling vendored OpenSSL, which
            # otherwise heads every cold build's critical path.
            openssl
          ];
        profile = ''
          export CC=${pkgs.clang}/bin/clang
          export CXX=${pkgs.clang}/bin/clang++
          export SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt
          export CARGO_HTTP_CAINFO="$SSL_CERT_FILE"
          export PATH=${pkgs.rustup}/bin:$PATH
          # Keep uv on Nix's Python rather than downloading an interpreter.
          export UV_PYTHON_DOWNLOADS=never
          export UV_PYTHON=${pkgs.python3}/bin/python3
          # Skip openssl-src's serial ~1.5 minute build in dev shells; CI and
          # release builds outside this shell keep the vendored OpenSSL.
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
