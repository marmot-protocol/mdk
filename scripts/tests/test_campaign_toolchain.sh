#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tmp_root="$(mktemp -d)"
trap 'rm -rf "$tmp_root"' EXIT

mkdir -p "$tmp_root/scripts"
cp "$repo_root/scripts/check_campaign_toolchain.sh" "$tmp_root/scripts/"
cp "$repo_root/Cargo.toml" "$tmp_root/"
cp "$repo_root/rust-toolchain.toml" "$tmp_root/"
cp "$repo_root/Dockerfile.convergence-campaign" "$tmp_root/"

"$tmp_root/scripts/check_campaign_toolchain.sh" >/dev/null

expect_failure() {
    local expected_message="$1"
    shift
    local output
    if output="$("$@" 2>&1)"; then
        echo "expected toolchain gate failure: $expected_message" >&2
        exit 1
    fi
    if [[ "$output" != *"$expected_message"* ]]; then
        echo "toolchain gate failed without expected message: $expected_message" >&2
        printf '%s\n' "$output" >&2
        exit 1
    fi
}

rewrite_file() {
    local expression="$1"
    local file="$2"
    local replacement="${file}.replacement"
    sed "$expression" "$file" >"$replacement"
    mv "$replacement" "$file"
}

cp "$tmp_root/Dockerfile.convergence-campaign" "$tmp_root/Dockerfile.convergence-campaign.clean"
cp "$tmp_root/Cargo.toml" "$tmp_root/Cargo.toml.clean"
toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "$tmp_root/rust-toolchain.toml")"
rewrite_file 's/^FROM rust:[^@]*@/FROM rust:0.0.0-bookworm@/' \
    "$tmp_root/Dockerfile.convergence-campaign"
expect_failure "campaign builder uses rust:0.0.0-bookworm; expected rust:${toolchain}-bookworm" \
    "$tmp_root/scripts/check_campaign_toolchain.sh"

cp "$tmp_root/Dockerfile.convergence-campaign.clean" "$tmp_root/Dockerfile.convergence-campaign"
rewrite_file 's/@sha256:[0-9a-f]\{64\} AS builder/ AS builder/' \
    "$tmp_root/Dockerfile.convergence-campaign"
expect_failure 'campaign builder must use a digest-pinned rust image' \
    "$tmp_root/scripts/check_campaign_toolchain.sh"

cp "$tmp_root/Dockerfile.convergence-campaign.clean" "$tmp_root/Dockerfile.convergence-campaign"
rewrite_file 's/^\(FROM debian:[^@ ]*\)@sha256:[0-9a-f]\{64\}$/\1/' \
    "$tmp_root/Dockerfile.convergence-campaign"
expect_failure 'campaign base images must be digest-pinned' \
    "$tmp_root/scripts/check_campaign_toolchain.sh"

cp "$tmp_root/Dockerfile.convergence-campaign.clean" "$tmp_root/Dockerfile.convergence-campaign"
rewrite_file '/^COPY crates \.\/crates$/d' \
    "$tmp_root/Dockerfile.convergence-campaign"
expect_failure 'campaign builder is missing required source coverage: COPY crates ./crates' \
    "$tmp_root/scripts/check_campaign_toolchain.sh"

cp "$tmp_root/Dockerfile.convergence-campaign.clean" "$tmp_root/Dockerfile.convergence-campaign"
rewrite_file '/^COPY fuzz \.\/fuzz$/d' \
    "$tmp_root/Dockerfile.convergence-campaign"
expect_failure 'campaign builder is missing required source coverage: COPY fuzz ./fuzz' \
    "$tmp_root/scripts/check_campaign_toolchain.sh"

cp "$tmp_root/Dockerfile.convergence-campaign.clean" "$tmp_root/Dockerfile.convergence-campaign"
rewrite_file '/^COPY vendor \.\/vendor$/d' \
    "$tmp_root/Dockerfile.convergence-campaign"
expect_failure 'campaign builder is missing required source coverage: COPY vendor ./vendor' \
    "$tmp_root/scripts/check_campaign_toolchain.sh"

cp "$tmp_root/Dockerfile.convergence-campaign.clean" "$tmp_root/Dockerfile.convergence-campaign"
cp "$tmp_root/Cargo.toml.clean" "$tmp_root/Cargo.toml"
rewrite_file '/^members = \[$/a\
    "tools/extra",
' \
    "$tmp_root/Cargo.toml"
expect_failure 'campaign builder is missing required source coverage: COPY tools ./tools' \
    "$tmp_root/scripts/check_campaign_toolchain.sh"

cp "$tmp_root/Cargo.toml.clean" "$tmp_root/Cargo.toml"
cp "$tmp_root/Dockerfile.convergence-campaign.clean" "$tmp_root/Dockerfile.convergence-campaign"
rewrite_file "/^COPY fuzz \.\/fuzz\$/a\\
ENV RUSTUP_TOOLCHAIN=${toolchain}-x86_64-unknown-linux-gnu
" \
    "$tmp_root/Dockerfile.convergence-campaign"
expect_failure 'release images must use rust-toolchain.toml instead of a fixed RUSTUP_TOOLCHAIN override' \
    "$tmp_root/scripts/check_campaign_toolchain.sh"

cp "$tmp_root/Dockerfile.convergence-campaign.clean" "$tmp_root/Dockerfile.convergence-campaign"
rewrite_file '/snapshot\.debian\.org\/archive\/debian\/%s bookworm main/d' \
    "$tmp_root/Dockerfile.convergence-campaign"
expect_failure 'campaign runtime packages must use the dated Debian snapshot' \
    "$tmp_root/scripts/check_campaign_toolchain.sh"

echo 'campaign toolchain gate tests: pass'
