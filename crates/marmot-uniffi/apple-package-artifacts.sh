# Shared Apple release-asset packager sourced by package-ios-artifacts.sh (ios)
# and package-macos-artifacts.sh (macos). Caller sets APPLE_PLATFORM before sourcing.

case "${APPLE_PLATFORM:-}" in
  ios|macos) ;;
  *) echo "error: APPLE_PLATFORM must be ios or macos" >&2; exit 2 ;;
esac

# Local packaging uses the rustup toolchain; CI supplies verified observations
# from the jobs that compiled each input, rather than sampling the assembler.
export PATH="$HOME/.cargo/bin:$PATH"

usage() {
  echo "usage: $0 <release-id> <release-tag> <source-sha> <dist-dir> <builder-sha>" >&2
  exit 2
}

[[ $# -eq 5 ]] || usage

RELEASE_ID="$1"
RELEASE_TAG="$2"
SOURCE_SHA="$3"
DIST_DIR="$4"
BUILDER_SHA="$5"

TOOL_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$TOOL_DIR/marmotkit-release-profile.env"
WORKSPACE_DIR="${MARMOTKIT_WORKSPACE_DIR:-$(cd "$TOOL_DIR/../.." && pwd)}"
CRATE_DIR="${MARMOTKIT_CRATE_DIR:-$WORKSPACE_DIR/crates/marmot-uniffi}"
marmotkit_apply_source_panic_policy "$CRATE_DIR"

if [[ "$APPLE_PLATFORM" == "ios" ]]; then
  OUTPUT_DIR="$CRATE_DIR/output"
  BUILD_SCRIPT="crates/marmot-uniffi/xcframework.sh"
  deployment_target="${IPHONEOS_DEPLOYMENT_TARGET:-18.0}"
  binary_name="MarmotKitFFI-${RELEASE_ID}.xcframework.zip"
  targets_key="ios_targets"
  targets_json='["aarch64-apple-ios", "aarch64-apple-ios-sim"]'
  deployment_key="ios_deployment_target"
  platform_label="iOS"
else
  OUTPUT_DIR="$CRATE_DIR/output/macos"
  BUILD_SCRIPT="crates/marmot-uniffi/xcframework-macos.sh"
  deployment_target="${MACOSX_DEPLOYMENT_TARGET:-15.0}"
  binary_name="MarmotKitFFI-macos-${RELEASE_ID}.xcframework.zip"
  targets_key="macos_targets"
  targets_json='["aarch64-apple-darwin"]'
  deployment_key="macos_deployment_target"
  platform_label="macOS"
fi

XCFRAMEWORK="$OUTPUT_DIR/MarmotKit.xcframework"
SWIFT_BINDING="$OUTPUT_DIR/MarmotKit.swift"
PRIVACY_MANIFEST="$OUTPUT_DIR/PrivacyInfo.xcprivacy"

if [[ ! "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  echo "error: source SHA must be a full lowercase 40-character Git commit SHA" >&2
  exit 1
fi
if [[ ! "$BUILDER_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  echo "error: builder SHA must be a full lowercase 40-character Git commit SHA" >&2
  exit 1
fi
if [[ ! -d "$XCFRAMEWORK" || ! -f "$SWIFT_BINDING" || ! -f "$PRIVACY_MANIFEST" ]]; then
  echo "error: run $BUILD_SCRIPT before packaging" >&2
  exit 1
fi

python3 "$TOOL_DIR/validate-apple-privacy.py" "$XCFRAMEWORK" --product-analytics "${PRODUCT_ANALYTICS_EXPORT:-0}" --privacy-dir "$CRATE_DIR/apple-privacy"
python3 "$TOOL_DIR/validate-apple-privacy.py" "$PRIVACY_MANIFEST" --product-analytics "${PRODUCT_ANALYTICS_EXPORT:-0}" --privacy-dir "$CRATE_DIR/apple-privacy"

workspace_version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$WORKSPACE_DIR/Cargo.toml" | head -n 1)"
lock_sha="$(shasum -a 256 "$WORKSPACE_DIR/Cargo.lock" | awk '{print $1}')"
rust_version="${MARMOTKIT_BUILD_RUSTC:-$(rustc --version)}"
cargo_version="${MARMOTKIT_BUILD_CARGO:-$(cargo --version)}"
if [[ "${OTLP_EXPORT:-}" != "1" && "${OTLP_EXPORT:-}" != "true" ]]; then
  echo "error: MarmotKit release artifacts require OTLP_EXPORT=1" >&2
  exit 1
fi

swift_name="MarmotKit-${RELEASE_ID}.swift"
manifest_name="marmotkit-${APPLE_PLATFORM}-${RELEASE_ID}.manifest.json"
bundle_name="marmotkit-${APPLE_PLATFORM}-${RELEASE_ID}.zip"
checksums_name="marmotkit-${APPLE_PLATFORM}-${RELEASE_ID}.checksums.txt"
privacy_name="PrivacyInfo-${APPLE_PLATFORM}-${RELEASE_ID}.xcprivacy"

stage_parent="$(mktemp -d)"
trap 'rm -rf "$stage_parent"' EXIT
bundle_dir="$stage_parent/marmotkit-${APPLE_PLATFORM}-$RELEASE_ID"

mkdir -p "$DIST_DIR" "$bundle_dir"
DIST_DIR="$(cd "$DIST_DIR" && pwd)"
cleanup_targets=(
  "$DIST_DIR/$privacy_name"
  "$DIST_DIR/$privacy_name.sha256"
  "$DIST_DIR/$binary_name"
  "$DIST_DIR/$binary_name.sha256"
  "$DIST_DIR/$binary_name.swiftpm-checksum"
  "$DIST_DIR/$manifest_name"
  "$DIST_DIR/$bundle_name"
  "$DIST_DIR/$bundle_name.sha256"
  "$DIST_DIR/$checksums_name"
)
# Only iOS owns the shared Swift binding asset in a shared dist directory.
if [[ "$APPLE_PLATFORM" == "ios" ]]; then
  cleanup_targets+=("$DIST_DIR/$swift_name")
fi
rm -f "${cleanup_targets[@]}"

# A SwiftPM binary-target archive has the XCFramework at the archive root.
(
  cd "$OUTPUT_DIR"
  COPYFILE_DISABLE=1 zip -qry "$DIST_DIR/$binary_name" MarmotKit.xcframework
)

binary_sha="$(shasum -a 256 "$DIST_DIR/$binary_name" | awk '{print $1}')"
swiftpm_checksum="$(swift package compute-checksum "$DIST_DIR/$binary_name")"
swift_sha="$(shasum -a 256 "$SWIFT_BINDING" | awk '{print $1}')"
privacy_sha="$(shasum -a 256 "$PRIVACY_MANIFEST" | awk '{print $1}')"
cp "$PRIVACY_MANIFEST" "$DIST_DIR/$privacy_name"

plist="$XCFRAMEWORK/Info.plist"
device_artifact=""
simulator_artifact=""
index=0
while identifier="$(/usr/libexec/PlistBuddy -c "Print :AvailableLibraries:$index:LibraryIdentifier" "$plist" 2>/dev/null)"; do
  platform="$(/usr/libexec/PlistBuddy -c "Print :AvailableLibraries:$index:SupportedPlatform" "$plist")"
  variant="$(/usr/libexec/PlistBuddy -c "Print :AvailableLibraries:$index:SupportedPlatformVariant" "$plist" 2>/dev/null || true)"
  binary_path="$(/usr/libexec/PlistBuddy -c "Print :AvailableLibraries:$index:LibraryPath" "$plist")"
  [[ "$platform" == "$APPLE_PLATFORM" ]] || { echo "error: unexpected XCFramework platform $platform" >&2; exit 1; }
  artifact="MarmotKit.xcframework/$identifier/$binary_path"
  if [[ "$APPLE_PLATFORM" == "ios" ]]; then
    if [[ "$variant" == "simulator" ]]; then
      [[ -z "$simulator_artifact" ]] || { echo "error: duplicate iOS simulator slice" >&2; exit 1; }
      simulator_artifact="$artifact"
    elif [[ -z "$variant" ]]; then
      [[ -z "$device_artifact" ]] || { echo "error: duplicate iOS device slice" >&2; exit 1; }
      device_artifact="$artifact"
    else
      echo "error: unexpected iOS platform variant $variant" >&2
      exit 1
    fi
  else
    [[ -z "$variant" ]] || { echo "error: unexpected macOS platform variant $variant" >&2; exit 1; }
    [[ -z "$device_artifact" ]] || { echo "error: duplicate macOS slice" >&2; exit 1; }
    device_artifact="$artifact"
  fi
  index=$((index + 1))
done

if [[ "$APPLE_PLATFORM" == "ios" ]]; then
  [[ $index -eq 2 && -n "$device_artifact" && -n "$simulator_artifact" ]] || {
    echo "error: expected exactly one iOS device slice and one simulator slice" >&2
    exit 1
  }
  device_library_sha="$(shasum -a 256 "$XCFRAMEWORK/${device_artifact#MarmotKit.xcframework/}" | awk '{print $1}')"
  simulator_library_sha="$(shasum -a 256 "$XCFRAMEWORK/${simulator_artifact#MarmotKit.xcframework/}" | awk '{print $1}')"
  cp "$SWIFT_BINDING" "$DIST_DIR/$swift_name"
  slice_entries="$(cat <<SLICE
    "$device_artifact": {
      "sha256": "$device_library_sha",
      "architecture": "arm64"
    },
    "$simulator_artifact": {
      "sha256": "$simulator_library_sha",
      "architecture": "arm64"
    }
SLICE
)"
else
  [[ $index -eq 1 && -n "$device_artifact" ]] || {
    echo "error: expected exactly one macOS slice" >&2
    exit 1
  }
  device_library_sha="$(shasum -a 256 "$XCFRAMEWORK/${device_artifact#MarmotKit.xcframework/}" | awk '{print $1}')"
  slice_entries="$(cat <<SLICE
    "$device_artifact": {
      "sha256": "$device_library_sha",
      "architecture": "arm64"
    }
SLICE
)"
fi

features='"otlp-export"'
if [[ "${PRODUCT_ANALYTICS_EXPORT:-}" == "1" || "${PRODUCT_ANALYTICS_EXPORT:-}" == "true" ]]; then
  features+='\, "product-analytics-export"'
fi
if [[ "${APP_PERFORMANCE_TELEMETRY:-}" == "1" || "${APP_PERFORMANCE_TELEMETRY:-}" == "true" ]]; then
  features+='\, "app-performance-telemetry"'
fi
features="${features//\\,/,}"
profile_json="$(python3 "$TOOL_DIR/release-profile-json.py")"
python3 -c 'import json,sys; json.loads(sys.argv[1])' "$profile_json"
cat > "$DIST_DIR/$manifest_name" <<EOF
{
  "schema_version": 1,
  "distribution": "static-library-and-privacy-v1",
  "name": "marmotkit-${APPLE_PLATFORM}",
  "release_identifier": "$RELEASE_ID",
  "release_tag": "$RELEASE_TAG",
  "source_sha": "$SOURCE_SHA",
  "builder_sha": "$BUILDER_SHA",
  "workspace_version": "$workspace_version",
  "cargo_lock_sha256": "$lock_sha",
  "rustc": "$rust_version",
  "cargo": "$cargo_version",
  "features": [$features],
  "$targets_key": $targets_json,
  "$deployment_key": "$deployment_target",
  "rust_release_profile": $profile_json,
  "artifacts": {
    "$binary_name": {
      "sha256": "$binary_sha",
      "swiftpm_checksum": "$swiftpm_checksum"
    },
    "$privacy_name": {
      "sha256": "$privacy_sha"
    },
    "$swift_name": {
      "sha256": "$swift_sha"
    },
$slice_entries
  },
  "contents": ["MarmotKit.xcframework", "MarmotKit.swift", "PrivacyInfo.xcprivacy", "manifest.json"]
}
EOF
python3 -c 'import json,sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$DIST_DIR/$manifest_name"

cp -R "$XCFRAMEWORK" "$bundle_dir/MarmotKit.xcframework"
cp "$SWIFT_BINDING" "$bundle_dir/MarmotKit.swift"
cp "$PRIVACY_MANIFEST" "$bundle_dir/PrivacyInfo.xcprivacy"
cp "$DIST_DIR/$manifest_name" "$bundle_dir/manifest.json"
(
  cd "$stage_parent"
  COPYFILE_DISABLE=1 zip -qry "$DIST_DIR/$bundle_name" "$(basename "$bundle_dir")"
)

bundle_sha="$(shasum -a 256 "$DIST_DIR/$bundle_name" | awk '{print $1}')"
manifest_sha="$(shasum -a 256 "$DIST_DIR/$manifest_name" | awk '{print $1}')"

cat > "$DIST_DIR/$checksums_name" <<EOF
sha256  $binary_sha  $binary_name
swiftpm $swiftpm_checksum  $binary_name
sha256  $swift_sha  $swift_name
sha256  $manifest_sha  $manifest_name
sha256  $bundle_sha  $bundle_name
sha256  $privacy_sha  $privacy_name
EOF

printf '%s\n' "$privacy_sha  $privacy_name" > "$DIST_DIR/$privacy_name.sha256"
printf '%s\n' "$binary_sha  $binary_name" > "$DIST_DIR/$binary_name.sha256"
printf '%s\n' "$swiftpm_checksum" > "$DIST_DIR/$binary_name.swiftpm-checksum"
printf '%s\n' "$bundle_sha  $bundle_name" > "$DIST_DIR/$bundle_name.sha256"

echo "Packaged immutable MarmotKit $platform_label assets in $DIST_DIR"
echo "  Binary artifact:  $binary_name"
echo "  SHA-256:          $binary_sha"
echo "  SwiftPM checksum: $swiftpm_checksum"
if [[ "$APPLE_PLATFORM" == "macos" ]]; then
  echo "  Swift binding:    published by the iOS job as $swift_name (sha256 $swift_sha)"
fi
