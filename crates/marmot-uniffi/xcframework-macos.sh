#!/usr/bin/env bash
# Build the MarmotKit.xcframework for macOS (Apple Silicon).
set -euo pipefail
APPLE_PLATFORM="macos"
source "$(cd "$(dirname "$0")" && pwd)/apple-xcframework.sh"
