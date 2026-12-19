#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "usage: $0 <target> <crash-file> <regression-slug>" >&2
  echo "targets: nostr_peeler | mls_ingest | marmot_media_events | uniffi_media | marmot_markdown | image_headers | nip19_references | attachment_sniff | pq_welcome | marmot_pairing | app_components | pq_app_wire" >&2
  exit 2
fi

target="$1"
crash_file="$2"
slug="$3"

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
fuzz_bin="${MARMOT_FUZZ_BIN:-$repo_root/target/debug/marmot-fuzz}"
probe_timeout_seconds="${MARMOT_FUZZ_PROBE_TIMEOUT_SECONDS:-15}"
replay_timeout_seconds="${MARMOT_FUZZ_REPLAY_TIMEOUT_SECONDS:-$probe_timeout_seconds}"
max_seconds="${MARMOT_FUZZ_MINIMIZE_MAX_SECONDS:-45}"
max_evals="${MARMOT_FUZZ_MINIMIZE_MAX_EVALS:-512}"

if [[ ! -x "$fuzz_bin" ]]; then
  cargo build --locked -p marmot-fuzz --bin marmot-fuzz --manifest-path "$repo_root/Cargo.toml"
fi

umask 077
staging_dir="${MARMOT_FUZZ_STAGING_DIR:-$repo_root/fuzz/artifacts/triage}"
mkdir -p "$staging_dir"
chmod 700 "$staging_dir"
minimized="$staging_dir/${target}-${slug}.min.bin"
regression_dest="$repo_root/fuzz/corpus/${target}/regressions/${slug}.bin"

echo "[1/3] Minimizing reproducer in fresh subprocesses..."
"$fuzz_bin" minimize \
  --target "$target" \
  --input "$crash_file" \
  --output "$minimized" \
  --max-evals "$max_evals" \
  --max-seconds "$max_seconds" \
  --probe-timeout-seconds "$probe_timeout_seconds"

echo "[2/3] Verifying standalone fresh-process reproduction..."
set +e
"$fuzz_bin" replay-one \
  --target "$target" \
  --input "$minimized" \
  --timeout-seconds "$replay_timeout_seconds"
replay_rc=$?
set -e

case "$replay_rc" in
  0)
    echo "error: minimized input no longer reproduces failure in fresh process" >&2
    exit 1
    ;;
  1|124)
    echo "confirmed reproduction (exit code $replay_rc)"
    ;;
  2)
    echo "error: replay-one failed with CLI/IO error (exit code 2)" >&2
    exit 2
    ;;
  *)
    echo "error: replay-one exited with unexpected status $replay_rc" >&2
    exit "$replay_rc"
    ;;
esac

echo "[3/3] Checking synthetic-data and size bounds..."
"$fuzz_bin" privacy-check --path "$minimized"

cat <<EOF

Triage succeeded:
  minimized reproducer : $minimized
  next step            : fix the root cause, write a deterministic unit test, and copy
                         $minimized -> $regression_dest
                         then run: cargo nextest run -p marmot-fuzz --locked
EOF
