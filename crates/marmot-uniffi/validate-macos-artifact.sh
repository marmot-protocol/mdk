#!/usr/bin/env bash
# Validate macOS XCFramework structure, architecture, deployment target, and ZIP layout.
set -euo pipefail
APPLE_PLATFORM="macos"
source "$(cd "$(dirname "$0")" && pwd)/apple-validate-artifact.sh"
