#!/usr/bin/env bash
# Every selected test must appear in exactly one shard, including ignored tests.
# Usage: check_ci_partitions.sh <scheme>:<shards> <nextest list args...>,
# with the same nextest partition scheme the shards run (`count` or `slice`).
set -euo pipefail

if [[ ! "${1:-}" =~ ^(count|slice):[1-9][0-9]*$ ]]; then
    echo "usage: $0 <count|slice>:<shards> <nextest list args...>" >&2
    exit 2
fi
scheme="${1%%:*}"
partitions="${1#*:}"
shift
work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT

# Only split the workspace flags we know. Other invocations (including the
# count shards) keep forwarding every argument directly to nextest.
list_args=("$@")
prepare_workspace() {
    local -a metadata=() filters=() build=("$@")
    while (($#)); do
        case "$1" in
            --workspace|--timings) shift ;;
            --exclude) shift 2 ;;
            --locked) metadata+=("$1"); shift ;;
            --features) metadata+=("$1" "$2"); shift 2 ;;
            --profile|-E) filters+=("$1" "$2"); shift 2 ;;
            *) return 0 ;;
        esac
    done

    cargo metadata --format-version 1 "${metadata[@]}" > "$work_dir/cargo.json"
    cargo nextest list --list-type binaries-only --message-format json "${build[@]}" > "$work_dir/binaries.json"
    list_args=(--cargo-metadata "$work_dir/cargo.json" --binaries-metadata "$work_dir/binaries.json" "${filters[@]}")
}

SECONDS=0
if [[ $scheme == slice && ${1:-} == --workspace ]]; then
    prepare_workspace "$@"
fi

list_tests() {
    cargo nextest list --run-ignored all --message-format json "${list_args[@]}" "$@" |
        jq -r '."rust-suites" | to_entries[] | .key as $suite | .value.testcases | to_entries[] | select(.value["filter-match"].status == "matches") | "\($suite)::\(.key)"'
}

list_tests | sort > "$work_dir/expected"
test -s "$work_dir/expected"
echo "Inventory including build and metadata: ${SECONDS}s" >&2
SECONDS=0
for ((partition = 1; partition <= partitions; partition++)); do
    list_tests --partition "$scheme:$partition/$partitions" >> "$work_dir/actual"
done
echo "$partitions $scheme partitions: ${SECONDS}s" >&2
sort "$work_dir/actual" -o "$work_dir/actual"
diff -u "$work_dir/expected" "$work_dir/actual"
