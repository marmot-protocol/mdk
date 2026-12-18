#!/usr/bin/env bash
# Package a built macOS MarmotKit XCFramework as immutable release assets.
# The generated Swift binding is published once by the iOS job as
# MarmotKit-<release-id>.swift; its SHA-256 is recorded here for provenance.
set -euo pipefail
APPLE_PLATFORM="macos"
source "$(cd "$(dirname "$0")" && pwd)/apple-package-artifacts.sh"
