#!/usr/bin/env bash
# Build the MarmotKit.xcframework for iOS device + simulator.
set -euo pipefail
APPLE_PLATFORM="ios"
source "$(cd "$(dirname "$0")" && pwd)/apple-xcframework.sh"
