#!/usr/bin/env bash
set -euo pipefail

required=0.29.4
export PATH="$HOME/.cargo/bin:$PATH"
if ! version="$(cbindgen --version)" || [[ "$version" != "cbindgen $required" ]]; then
    echo "C header generation requires cbindgen $required" >&2
    exit 1
fi

crate_dir="$(cd "$(dirname "$0")" && pwd)"
cd "$crate_dir/../.."
mkdir -p "$crate_dir/include"

# Inline the generated OUT_DIR modules directly so cbindgen does not run
# `RUSTC_BOOTSTRAP=1 cargo rustc -Zunpretty=expanded`, which would re-check
# the crate graph and invalidate proc-macro2 fingerprints in target/.
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT
python3 scripts/check_c_binding_parity.py --write-expanded "$tmp_dir/lib.rs"
cbindgen --config "$crate_dir/cbindgen.toml" \
    --output "$crate_dir/include/marmot.h" "$tmp_dir/lib.rs"
