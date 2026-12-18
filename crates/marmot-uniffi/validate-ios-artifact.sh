#!/usr/bin/env bash
# Validate iOS XCFramework structure, architecture, deployment target, and ZIP layout.
set -euo pipefail
APPLE_PLATFORM="ios"
source "$(cd "$(dirname "$0")" && pwd)/apple-validate-artifact.sh"
