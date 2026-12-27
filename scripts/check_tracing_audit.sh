#!/usr/bin/env bash
set -euo pipefail

# Runs the repo-wide tracing and direct-output source audit
# (crates/cgka-conformance-simulator/tests/tracing_audit.rs) without building
# the simulator crate. The audit reads source files with std alone, so rustc
# builds it in seconds and the pull-request pre-check runs it this way.
# `cargo nextest run -p cgka-conformance-simulator --test tracing_audit` runs
# the same tests. Arguments go to the test binary, for example a test name.

cd "$(dirname "${BASH_SOURCE[0]}")/.."

crate=crates/cgka-conformance-simulator
edition="$(sed -n 's/^edition = "\(.*\)"/\1/p' Cargo.toml)"
if [[ ! "$edition" =~ ^[0-9]{4}$ ]]; then
    echo "error: expected one edition = \"<year>\" line in Cargo.toml, found: ${edition:-none}" >&2
    exit 1
fi
out="${CARGO_TARGET_DIR:-target}/tracing-audit"
mkdir -p "$out"
# The audit finds the workspace root from env!("CARGO_MANIFEST_DIR"), which
# cargo would set for the simulator crate. Cache the compiled test binary keyed
# on rustc version, edition, manifest path, and source hash so warm runs skip
# rustc (~1.8s -> ~0.08s) while any source/toolchain/checkout change rebuilds.
rustc_version="$(rustc -V)"
if command -v sha256sum >/dev/null 2>&1; then
    src_hash="$(sha256sum "$crate/tests/tracing_audit.rs" | awk '{print $1}')"
else
    src_hash="$(shasum -a 256 "$crate/tests/tracing_audit.rs" | awk '{print $1}')"
fi
stamp="${rustc_version}|${edition}|${PWD}/${crate}|${src_hash}"
stamp_file="$out/tracing_audit.stamp"
if [[ ! -x "$out/tracing_audit" || ! -f "$stamp_file" || "$(cat "$stamp_file" 2>/dev/null || true)" != "$stamp" ]]; then
    tmp_bin="$out/tracing_audit.$$.tmp"
    CARGO_MANIFEST_DIR="$PWD/$crate" rustc --edition "$edition" --test \
        -o "$tmp_bin" "$crate/tests/tracing_audit.rs"
    mv -f "$tmp_bin" "$out/tracing_audit"
    printf '%s\n' "$stamp" > "$stamp_file.$$.tmp"
    mv -f "$stamp_file.$$.tmp" "$stamp_file"
fi
"$out/tracing_audit" "$@"
