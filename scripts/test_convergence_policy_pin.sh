#!/usr/bin/env bash
set -euo pipefail

export MDK_REQUIRE_PINNED_CONVERGENCE_POLICY=1
cargo test -p cgka-engine --test convergence_policy_pin --locked
log=$(mktemp)
trap 'rm -f -- "$log"' EXIT
if cargo check -p cgka-engine --features test-policy-overrides --locked --color never >"$log" 2>&1; then
    echo 'A shipping build accepted test-policy-overrides' >&2
    exit 1
fi
if ! grep -Fxq 'error[E0080]: evaluation panicked: shipping builds require the pinned convergence policy; remove cgka-engine/test-policy-overrides from the dependency graph' "$log"; then
    cat "$log" >&2
    exit 1
fi
