#!/usr/bin/env bash
# Build a minimal iOS SwiftPM consumer against a local or remote MarmotKit binary target.
set -euo pipefail
APPLE_PLATFORM="ios"
source "$(cd "$(dirname "$0")" && pwd)/apple-validate-swift-package.sh"
