#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "usage: $0 <crate> <scratch-dir> [<pkg/feature,...>] [-- <nextest selectors>]" >&2
  exit 2
}

[[ $# -ge 2 ]] || usage
crate=$1
scratch_dir=$2
shift 2
features=()
if [[ $# -gt 0 && $1 != -- ]]; then
  if [[ -n $1 ]]; then
    features=(--features "$1")
  fi
  shift
fi
if [[ $# -gt 0 ]]; then
  [[ $1 == -- ]] || usage
  shift
fi
scratch=$(mkdir -p "$scratch_dir" && cd "$scratch_dir" && pwd)

status=0
cargo nextest run -p "$crate" --locked --no-fail-fast ${features[@]+"${features[@]}"} "$@" \
  > "$scratch/$crate-baseline.log" 2>&1 || status=$?
echo "tests: exit $status, $scratch/$crate-baseline.log"
cargo nextest list -p "$crate" --locked ${features[@]+"${features[@]}"} "$@" --message-format json \
  > "$scratch/$crate-tests.json"

manifest=$(cargo locate-project --workspace --message-format plain)
export CARGO_TARGET_DIR="${manifest%/*}/target/coverage"
export RUSTFLAGS='-C instrument-coverage --cfg=coverage --cfg=trybuild_no_target'
profiles=$(mktemp -d "$scratch/profiles.XXXXXXXX")
trap 'rm -rf -- "$profiles"' EXIT
export LLVM_PROFILE_FILE="$profiles/%p-%14m.profraw"

# List before running so test discovery does not obscure missing run profiles.
cargo nextest list -p "$crate" --locked ${features[@]+"${features[@]}"} "$@" --message-format json \
  > "$profiles/coverage-tests.json"
jq -er '."rust-suites"[]."binary-path"' "$profiles/coverage-tests.json" > "$profiles/binaries"
binaries=()
while IFS= read -r binary; do
  binaries+=("$binary")
done < "$profiles/binaries"

mkdir "$profiles/run"
export LLVM_PROFILE_FILE="$profiles/run/%p-%14m.profraw"
coverage_status=0
cargo nextest run -p "$crate" --locked --no-fail-fast ${features[@]+"${features[@]}"} "$@" \
  > "$scratch/$crate-coverage-run.log" 2>&1 || coverage_status=$?
find "$profiles/run" -name '*.profraw' > "$profiles/profraw.list"
if [[ ! -s "$profiles/profraw.list" ]]; then
  echo "no coverage profiles; see $scratch/$crate-coverage-run.log" >&2
  exit 1
fi

host=$(rustc -vV | sed -n 's/^host: //p')
tools="$(rustc --print sysroot)/lib/rustlib/$host/bin"
"$tools/llvm-profdata" merge -sparse -f "$profiles/profraw.list" -o "$scratch/$crate.profdata"
objects=()
for binary in "${binaries[@]:1}"; do
  objects+=(-object "$binary")
done
"$tools/llvm-cov" export -format=lcov -instr-profile "$scratch/$crate.profdata" "${binaries[0]}" \
  ${objects[@]+"${objects[@]}"} -ignore-filename-regex='/\.cargo/registry/|/rustc/|/target/' \
  > "$profiles/coverage.lcov"
mv "$profiles/coverage.lcov" "$scratch/$crate-baseline.lcov"
echo "coverage: exit $coverage_status, $scratch/$crate-baseline.lcov"
if [[ $coverage_status -ne 0 ]]; then
  echo "coverage run did not pass; see $scratch/$crate-coverage-run.log" >&2
fi
if [[ $status -ne 0 ]]; then
  exit "$status"
fi
exit "$coverage_status"
