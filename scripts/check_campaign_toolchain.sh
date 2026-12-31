#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)"
if [[ -z "$toolchain" ]]; then
    echo 'error: rust-toolchain.toml does not declare a channel' >&2
    exit 1
fi

expected_tag="${toolchain}-bookworm"

check_builder_image() {
    local label="$1"
    local dockerfile="$2"
    local builder_line actual_tag

    builder_line="$(sed -n '/^FROM rust:.* AS builder$/p' "$dockerfile")"
    if [[ ! "$builder_line" =~ ^FROM\ rust:([^@]+)@sha256:[0-9a-f]{64}\ AS\ builder$ ]]; then
        echo "error: ${label} builder must use a digest-pinned rust image" >&2
        exit 1
    fi

    actual_tag="${BASH_REMATCH[1]}"
    if [[ "$actual_tag" != "$expected_tag" ]]; then
        echo "error: ${label} builder uses rust:${actual_tag}; expected rust:${expected_tag}" >&2
        exit 1
    fi
}

check_base_image_digests() {
    local label="$1"
    local dockerfile="$2"
    local from_line

    while IFS= read -r from_line; do
        if [[ ! "$from_line" =~ ^FROM\ [^[:space:]@]+@sha256:[0-9a-f]{64}(\ AS\ [A-Za-z0-9_-]+)?$ ]]; then
            echo "error: ${label} base images must be digest-pinned: ${from_line}" >&2
            exit 1
        fi
    done < <(sed -n '/^FROM /p' "$dockerfile")
}

check_builder_image 'campaign' Dockerfile.convergence-campaign
check_base_image_digests 'campaign' Dockerfile.convergence-campaign

workspace_member_roots() {
    python3 - <<'PY'
import pathlib
import sys
import tomllib

manifest = tomllib.loads(pathlib.Path("Cargo.toml").read_text(encoding="utf-8"))
members = manifest.get("workspace", {}).get("members")
if not isinstance(members, list) or not members:
    sys.exit("error: Cargo.toml does not declare [workspace].members")

roots = set()
for member in members:
    parts = pathlib.PurePosixPath(member).parts
    if not parts:
        sys.exit(f"error: invalid workspace member path in Cargo.toml: {member!r}")
    roots.add(parts[0])

for source_patches in manifest.get("patch", {}).values():
    if not isinstance(source_patches, dict):
        continue
    for spec in source_patches.values():
        if isinstance(spec, dict) and isinstance(spec.get("path"), str):
            parts = pathlib.PurePosixPath(spec["path"]).parts
            if parts:
                roots.add(parts[0])

for root in sorted(roots):
    print(root)
PY
}

check_copy_coverage() {
    local label="$1"
    local dockerfile="$2"
    local roots_output root copy_line
    local -a required_copies

    roots_output="$(workspace_member_roots)"
    required_copies=(
        'COPY Cargo.toml Cargo.lock rust-toolchain.toml ./'
        'COPY .cargo ./.cargo'
    )
    while IFS= read -r root; do
        if [[ -n "$root" ]]; then
            required_copies+=("COPY ${root} ./${root}")
        fi
    done <<< "$roots_output"

    for copy_line in "${required_copies[@]}"; do
        if ! grep -Fqx "$copy_line" "$dockerfile"; then
            echo "error: ${label} builder is missing required source coverage: ${copy_line}" >&2
            exit 1
        fi
    done
}

check_copy_coverage 'campaign' Dockerfile.convergence-campaign

if grep -Fq 'RUSTUP_TOOLCHAIN=' Dockerfile.convergence-campaign; then
    echo 'error: release images must use rust-toolchain.toml instead of a fixed RUSTUP_TOOLCHAIN override' >&2
    exit 1
fi

if ! grep -Fq 'snapshot.debian.org/archive/debian/%s bookworm main' Dockerfile.convergence-campaign; then
    echo 'error: campaign runtime packages must use the dated Debian snapshot' >&2
    exit 1
fi

echo "campaign toolchain gate: rust ${toolchain}"
