#!/usr/bin/env bash
# Build a minimal macOS SwiftPM consumer against a local or remote MarmotKit binary target.
set -euo pipefail
APPLE_PLATFORM="macos"
source "$(cd "$(dirname "$0")" && pwd)/apple-validate-swift-package.sh"
