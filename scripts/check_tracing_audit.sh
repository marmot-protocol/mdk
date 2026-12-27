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
# cargo would set for the simulator crate. Derive the binary filename directly
# from rustc version, edition, manifest path, and source contents so concurrent
# checkouts sharing CARGO_TARGET_DIR never race on a shared filename or stamp.
rustc_version="$(rustc -V)"
hash_cmd() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum | awk '{print $1}'
    else
        shasum -a 256 | awk '{print $1}'
    fi
}
cache_key="$(
    {
        printf '%s\0%s\0%s\0' "$rustc_version" "$edition" "$PWD/$crate"
        cat "$crate/tests/tracing_audit.rs"
    } | hash_cmd
)"
bin="$out/tracing_audit-${cache_key:0:16}"
if [[ ! -x "$bin" ]]; then
    tmp_bin="$bin.$$.tmp"
    CARGO_MANIFEST_DIR="$PWD/$crate" rustc --edition "$edition" --test \
        -o "$tmp_bin" "$crate/tests/tracing_audit.rs"
    mv -f "$tmp_bin" "$bin"
fi
"$bin" "$@"
