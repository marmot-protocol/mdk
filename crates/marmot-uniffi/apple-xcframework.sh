# Shared Apple XCFramework build helper sourced by xcframework.sh (ios) and
# xcframework-macos.sh (macos). Caller sets APPLE_PLATFORM before sourcing.

case "${APPLE_PLATFORM:-}" in
  ios|macos) ;;
  *) echo "error: APPLE_PLATFORM must be ios or macos" >&2; exit 2 ;;
esac

# Split phases let CI build native slices independently; no arguments retains
# the complete local build used by downstream synchronization scripts.
MODE="${1:-all}"
if [[ "$APPLE_PLATFORM" == "ios" ]]; then
  case "$MODE" in
    all|generate|assemble) [[ $# -le 1 ]] || { echo "usage: $0 [all|generate|assemble|native <aarch64-apple-ios|aarch64-apple-ios-sim>]" >&2; exit 2; } ;;
    native)
      [[ $# -eq 2 ]] || { echo "native requires one iOS target" >&2; exit 2; }
      case "$2" in
        aarch64-apple-ios|aarch64-apple-ios-sim) ;;
        *) echo "unsupported iOS target: $2" >&2; exit 2 ;;
      esac
      ;;
    *) echo "usage: $0 [all|generate|assemble|native <aarch64-apple-ios|aarch64-apple-ios-sim>]" >&2; exit 2 ;;
  esac
else
  case "$MODE" in
    all|assemble) [[ $# -le 1 ]] || { echo "usage: $0 [all|assemble|native]" >&2; exit 2; } ;;
    native) [[ $# -eq 1 ]] || { echo "native takes no target argument" >&2; exit 2; } ;;
    *) echo "usage: $0 [all|assemble|native]" >&2; exit 2 ;;
  esac
fi

# Force rustup's cargo to win over any Homebrew-installed cargo, so that
# rust-toolchain.toml is honored and Apple targets are visible.
export PATH="$HOME/.cargo/bin:$PATH"

# Pin the deployment target so bundled C libraries (SQLCipher via rusqlite,
# secp256k1, ring) are built and linked against the same Apple OS version.
# Without this, the build defaults to a very old minimum and links fail with
# missing symbols.
# Target-scoped rather than RUSTFLAGS: Cargo treats RUSTFLAGS as replacing
# `[build] rustflags` from .cargo/config.toml rather than merging with it.
# Native target builds use `--crate-type staticlib` (without `lib`), so Cargo
# runs real thin LTO that consumes workspace/dependency bitcode directly; do
# not pass `-C embed-bitcode=no` (incompatible with `-C lto=thin`). Apple
# targets do not enable `default-uwtable` under `panic=abort`, so native slices
# explicitly pass `-C force-unwind-tables=yes` to preserve unwind tables for
# crash reporters. Residual `__LLVM,__bitcode` sections in prebuilt
# `compiler_builtins` objects are stripped below by
# `release-profile-archive.py --sanitize`.
if [[ "$APPLE_PLATFORM" == "ios" ]]; then
  export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-18.0}"
  IOS_ARCHIVE_RUSTFLAGS="${CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS:+$CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS }-C force-unwind-tables=yes"
  IOS_SIM_ARCHIVE_RUSTFLAGS="${CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUSTFLAGS:+$CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUSTFLAGS }-C force-unwind-tables=yes"
  TARGETS=(aarch64-apple-ios aarch64-apple-ios-sim)
  BUILD_SUBDIR="ios"
  OUT_SUBDIR=""
else
  export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-15.0}"
  export CFLAGS_aarch64_apple_darwin="${CFLAGS_aarch64_apple_darwin:--mmacosx-version-min=${MACOSX_DEPLOYMENT_TARGET}}"
  export CXXFLAGS_aarch64_apple_darwin="${CXXFLAGS_aarch64_apple_darwin:--mmacosx-version-min=${MACOSX_DEPLOYMENT_TARGET}}"
  MACOS_ARCHIVE_RUSTFLAGS="${CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS:+$CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS }-C force-unwind-tables=yes -C link-arg=-mmacosx-version-min=${MACOSX_DEPLOYMENT_TARGET}"
  TARGETS=(aarch64-apple-darwin)
  BUILD_SUBDIR="macos"
  OUT_SUBDIR="/macos"
fi

TOOL_DIR="$(cd "$(dirname "$0")" && pwd)"
# Keep production release behavior and debug-symbol policy in one source of truth.
source "$TOOL_DIR/marmotkit-release-profile.env"
WORKSPACE_DIR="${MARMOTKIT_WORKSPACE_DIR:-$(cd "$TOOL_DIR/../.." && pwd)}"
CRATE_DIR="${MARMOTKIT_CRATE_DIR:-$WORKSPACE_DIR/crates/marmot-uniffi}"
marmotkit_apply_source_panic_policy "$CRATE_DIR"
TARGET_DIR="${CARGO_TARGET_DIR:-$WORKSPACE_DIR/target}"
if [[ "$TARGET_DIR" != /* ]]; then
  TARGET_DIR="$WORKSPACE_DIR/$TARGET_DIR"
fi
# Scoped per platform so cleaning one script's scratch space cannot remove the other's.
BUILD_DIR="$CRATE_DIR/build/$BUILD_SUBDIR"
OUT_DIR="$CRATE_DIR/output$OUT_SUBDIR"

# Set public first-party endpoint defaults for values compiled via option_env!.
# Tokens remain host-app runtime configuration.
source "$TOOL_DIR/marmotkit-endpoints.env"

CRATE_NAME="marmot-uniffi"
LIB_BASENAME="marmot_uniffi"
FRAMEWORK_NAME="MarmotKit"

source "$TOOL_DIR/binding-features.sh"

# Run from the workspace root so cargo resolves the right Cargo.toml no
# matter where this script was invoked from.
cd "$WORKSPACE_DIR"

HOT_CRATES_CONFIG="$TOOL_DIR/marmotkit-hot-crates.toml"

build_target() {
  local target="$1"
  if [[ "$APPLE_PLATFORM" == "macos" ]]; then
    CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS="$MACOS_ARCHIVE_RUSTFLAGS" \
      cargo rustc --locked --release --timings --config "$HOT_CRATES_CONFIG" -p "$CRATE_NAME" --target "$target" --lib --crate-type staticlib ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"}
  elif [[ "$target" == "aarch64-apple-ios" ]]; then
    CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS="$IOS_ARCHIVE_RUSTFLAGS" \
      cargo rustc --locked --release --timings --config "$HOT_CRATES_CONFIG" -p "$CRATE_NAME" --target "$target" --lib --crate-type staticlib ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"}
  else
    CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUSTFLAGS="$IOS_SIM_ARCHIVE_RUSTFLAGS" \
      cargo rustc --locked --release --timings --config "$HOT_CRATES_CONFIG" -p "$CRATE_NAME" --target "$target" --lib --crate-type staticlib ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"}
  fi
}

if [[ "$MODE" == native ]]; then
  target="${2:-${TARGETS[0]}}"
  rustup target add "$target"
  build_target "$target"
  exit 0
fi

if [[ "$MODE" == generate ]]; then
  rm -rf "$BUILD_DIR/swift"
  mkdir -p "$BUILD_DIR/swift"
  echo "==> Building host dylib (used for binding generation)"
  cargo rustc --locked --release --timings --config "$HOT_CRATES_CONFIG" -p "$CRATE_NAME" --lib --crate-type cdylib ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"}

  echo "==> Generating Swift bindings"
  cargo run --locked --release --timings "${BINDGEN_ARGS[@]}" --bin uniffi-bindgen -- \
    generate \
    --library "$TARGET_DIR/release/lib${LIB_BASENAME}.dylib" \
    --language swift \
    --out-dir "$BUILD_DIR/swift"
  exit 0
fi

if [[ "$MODE" == all ]]; then
  echo "==> Cleaning previous build artifacts"
  rm -rf "$BUILD_DIR"
  mkdir -p "$BUILD_DIR"
  echo "==> Ensuring targets are installed (${TARGETS[*]})"
  rustup target add "${TARGETS[@]}"

  echo "==> Building host dylib (used for binding generation)"
  cargo rustc --locked --release --timings --config "$HOT_CRATES_CONFIG" -p "$CRATE_NAME" --lib --crate-type cdylib ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"}

  for target in "${TARGETS[@]}"; do
    echo "==> Building target ($target)"
    build_target "$target"
  done

  echo "==> Generating Swift bindings"
  cargo run --locked --release --timings "${BINDGEN_ARGS[@]}" --bin uniffi-bindgen -- \
    generate \
    --library "$TARGET_DIR/release/lib${LIB_BASENAME}.dylib" \
    --language swift \
    --out-dir "$BUILD_DIR/swift"
fi

# Assembly only consumes existing slices and generated bindings. In particular,
# never delete build/*/swift downloaded from the generation job.
inputs=(
  "$BUILD_DIR/swift/${LIB_BASENAME}.swift"
  "$CRATE_DIR/swift-support/CancellableSubscriptions.swift"
  "$BUILD_DIR/swift/${LIB_BASENAME}FFI.h"
  "$BUILD_DIR/swift/${LIB_BASENAME}FFI.modulemap"
)
for target in "${TARGETS[@]}"; do
  inputs+=("$TARGET_DIR/$target/release/lib${LIB_BASENAME}.a")
done
for input in "${inputs[@]}"; do
  [[ -s "$input" ]] || { echo "error: missing assembly input: $input" >&2; exit 1; }
done
rm -rf "$BUILD_DIR/headers" "$OUT_DIR/$FRAMEWORK_NAME.xcframework" "$OUT_DIR/$FRAMEWORK_NAME.swift" "$OUT_DIR/PrivacyInfo.xcprivacy"
mkdir -p "$BUILD_DIR/headers" "$OUT_DIR"

echo "==> Staging headers + modulemap for XCFramework"
cp "$BUILD_DIR/swift/${LIB_BASENAME}FFI.h" "$BUILD_DIR/headers/"
# XCFramework expects the modulemap to be named module.modulemap
cp "$BUILD_DIR/swift/${LIB_BASENAME}FFI.modulemap" "$BUILD_DIR/headers/module.modulemap"

# Keep strip=none/debug=0. Bitcode sanitization is not a symbol strip: Apple
# rustc and the toolchain compiler_builtins rlib can leave __LLVM,__bitcode
# in members. Remove those sections from every member, then package the
# resulting native archives. Do not skip compiler_builtins by name.
echo "==> Removing leftover Apple bitcode sections from cargo archives"
xcframework_args=()
for target in "${TARGETS[@]}"; do
  archive="$TARGET_DIR/$target/release/lib${LIB_BASENAME}.a"
  python3 "$TOOL_DIR/release-profile-archive.py" --sanitize "$archive"
  xcframework_args+=(-library "$archive" -headers "$BUILD_DIR/headers")
done

echo "==> Creating $FRAMEWORK_NAME.xcframework"
xcodebuild -create-xcframework \
  "${xcframework_args[@]}" \
  -output "$OUT_DIR/$FRAMEWORK_NAME.xcframework"
python3 "$TOOL_DIR/apple-privacy.py" "$OUT_DIR/PrivacyInfo.xcprivacy" \
  --privacy-dir "$CRATE_DIR/apple-privacy" --product-analytics "${PRODUCT_ANALYTICS_EXPORT:-0}"

echo "==> Packaging generated Swift binding and cancellation support"
{
  cat "$BUILD_DIR/swift/${LIB_BASENAME}.swift"
  printf '\n'
  cat "$CRATE_DIR/swift-support/CancellableSubscriptions.swift"
} > "$OUT_DIR/${FRAMEWORK_NAME}.swift"

echo ""
echo "Done."
echo "  SDK privacy:    $OUT_DIR/PrivacyInfo.xcprivacy"
echo "  XCFramework:    $OUT_DIR/$FRAMEWORK_NAME.xcframework"
echo "  Swift binding:  $OUT_DIR/$FRAMEWORK_NAME.swift"
if [[ "$APPLE_PLATFORM" == "macos" ]]; then
  echo "  Deployment target: $MACOSX_DEPLOYMENT_TARGET"
fi
