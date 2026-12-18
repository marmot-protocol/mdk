#!/usr/bin/env bash
# Package a built MarmotKit XCFramework as immutable release assets.
set -euo pipefail
APPLE_PLATFORM="ios"
source "$(cd "$(dirname "$0")" && pwd)/apple-package-artifacts.sh"
