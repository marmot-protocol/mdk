#!/usr/bin/env bash
# Build marmot-c and run the C smoke example against both linkage models:
# the shared object and the static archive, for each compiler given as an
# argument (default: cc). Runs the shared build under valgrind when
# available. The default release build is the packaging/release gate; PR CI
# uses --debug so it can reuse test-profile dependencies while still proving
# the generated header compiles and both linkage models work.
# Generate include/marmot.h first (`just c-header`), or run `just c-smoke`.
# Usage: c-smoke.sh [--debug] [cc...]

set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"

# Avoid Rust/LLVM debug stripping producing a misaligned Mach-O LINKEDIT pool
# rejected by Xcode 27. Match MarmotKit's unstripped Apple artifact policy.
# https://github.com/rust-lang/rust/issues/157750
# Revisit after upgrading the pinned Rust toolchain (fix: rust-lang/rust#158410).
# Remove only after the default optimized shared/static smoke passes without it.
# On Linux/BSD, match c-bindings.sh so release artifacts remain byte-identical.
if [[ "$(uname -s)" == "Darwin" ]]; then
    export CARGO_PROFILE_RELEASE_STRIP=none
else
    export CARGO_PROFILE_RELEASE_STRIP=debuginfo
fi

CRATE_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE_DIR="$(cd "$CRATE_DIR/../.." && pwd)"
if [[ ! -f "$CRATE_DIR/include/marmot.h" ]]; then
    echo "Generate the C header first: just c-header" >&2
    exit 1
fi
TARGET_DIR="${CARGO_TARGET_DIR:-$WORKSPACE_DIR/target}"
PROFILE=release
PROFILE_DIR=release
if [[ "${1:-}" == "--debug" ]]; then
    PROFILE=dev
    PROFILE_DIR=debug
    shift
fi

COMPILERS=("$@")
[ ${#COMPILERS[@]} -gt 0 ] || COMPILERS=(cc)

cd "$WORKSPACE_DIR"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# shellcheck source=crates/marmot-c/c-host-tools.sh
source "$CRATE_DIR/c-host-tools.sh"
export_marmot_c_host_tools "$WORKSPACE_DIR" "$WORK"

echo "==> Building marmot-c ($PROFILE)"
FEATURE_ARGS=()
CFLAGS=(-std=c11 -Wall -Wextra -Werror -I"$CRATE_DIR/include")
if [[ "${APP_PERFORMANCE_TELEMETRY:-0}" == "1" || "${APP_PERFORMANCE_TELEMETRY:-}" == "true" ]]; then
    FEATURE_ARGS+=(--features app-performance-telemetry)
    CFLAGS+=(-DMARMOT_SMOKE_APP_PERFORMANCE_TELEMETRY)
fi
cargo rustc --locked --profile "$PROFILE" -p marmot-c --lib --crate-type cdylib,staticlib ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"}

# Darwin has no libdl (dlopen lives in libSystem) and looks up shared
# libraries through DYLD_LIBRARY_PATH.
case "$(uname -s)" in
  Darwin)
    STATIC_LIBS=(-lm -pthread -framework Security -framework CoreFoundation -liconv)
    LIB_PATH_VAR="DYLD_LIBRARY_PATH"
    ;;
  *) STATIC_LIBS=(-lm -pthread -ldl); LIB_PATH_VAR="LD_LIBRARY_PATH" ;;
esac

run() {
    local bin="$1"; shift
    local home
    home="$(mktemp -d "$WORK/home.XXXXXX")"
    env "$LIB_PATH_VAR=$TARGET_DIR/$PROFILE_DIR" "$@" "$bin" "$home"
    rm -rf "$home"
}

for cc in "${COMPILERS[@]}"; do
    echo "==> [$cc] Compiling smoke.c against the shared object"
    "$cc" "${CFLAGS[@]}" "$CRATE_DIR/examples/smoke.c" \
        -L"$TARGET_DIR/$PROFILE_DIR" -lmarmot_c -o "$WORK/smoke-shared-$cc"

    echo "==> [$cc] Compiling smoke.c against the static archive"
    "$cc" "${CFLAGS[@]}" "$CRATE_DIR/examples/smoke.c" \
        "$TARGET_DIR/$PROFILE_DIR/libmarmot_c.a" "${STATIC_LIBS[@]}" -o "$WORK/smoke-static-$cc"

    echo "==> [$cc] Running smoke (shared)"
    run "$WORK/smoke-shared-$cc"

    echo "==> [$cc] Running smoke (static)"
    run "$WORK/smoke-static-$cc"

    if command -v valgrind >/dev/null 2>&1; then
        echo "==> [$cc] Running smoke (shared, valgrind)"
        run "$WORK/smoke-shared-$cc" valgrind --error-exitcode=1 --leak-check=full \
            --errors-for-leak-kinds=definite
    else
        echo "==> valgrind not found; skipping leak run"
    fi
done

echo "==> c-smoke: all passed"
