#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "usage: $0 <target> <crash-file> <regression-slug>" >&2
  echo "targets: nostr_peeler | mls_ingest | marmot_media_events | uniffi_media" >&2
  exit 2
fi

target="$1"
crash_file="$2"
slug="$3"

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
fuzz_bin="${MARMOT_FUZZ_BIN:-$repo_root/target/debug/marmot-fuzz}"

if [[ ! -x "$fuzz_bin" ]]; then
  cargo build --locked -p marmot-fuzz --bin marmot-fuzz --manifest-path "$repo_root/Cargo.toml"
fi

umask 077
staging_dir="$repo_root/fuzz/artifacts/triage"
mkdir -p "$staging_dir"
chmod 700 "$staging_dir"
minimized="$staging_dir/${target}-${slug}.min.bin"
regression_dest="$repo_root/fuzz/corpus/${target}/regressions/${slug}.bin"

echo "[1/3] Minimizing reproducer in fresh subprocesses..."
"$fuzz_bin" minimize --target "$target" --input "$crash_file" --output "$minimized"

echo "[2/3] Verifying standalone fresh-process reproduction..."
if "$fuzz_bin" replay-one --target "$target" --input "$minimized"; then
  echo "error: minimized input no longer reproduces failure in fresh process" >&2
  exit 1
fi

echo "[3/3] Checking synthetic-data and size bounds..."
"$fuzz_bin" privacy-check --path "$minimized"

cat <<EOF

Triage succeeded:
  minimized reproducer : $minimized
  next step            : fix the root cause, write a deterministic unit test, and copy
                         $minimized -> $regression_dest
                         then run: cargo nextest run -p marmot-fuzz --locked
EOF
