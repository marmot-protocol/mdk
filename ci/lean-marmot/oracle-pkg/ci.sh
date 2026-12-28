#!/usr/bin/env bash
set -euo pipefail
umask 077
MDK=$(realpath -e "${MDK:?set MDK to the MDK checkout}")
SPEC_WORK=$(mktemp -d "${TMPDIR:-/tmp}/mdk-oracle.XXXXXXXX")
export MDK SPEC_WORK RUSTUP_TOOLCHAIN=1.100.1
source "$(dirname "$0")/env.sh"
echo "Oracle work directory: $out"
export WORK="$out" CARGO_TARGET_DIR="$out/oracle" CHECK_SELECTOR=1
if [[ -n ${ORACLE_DOWNLOADS:-} ]]; then
    cp "$ORACLE_DOWNLOADS"/{lean,mi}.tar.gz "$out/downloads/"
fi
sha256sum "$MDK"/{crates/cgka-engine/src/convergence.rs,crates/traits/src/engine.rs,formal/tamarin/policy_cases.json}
oracle-pkg/build.sh
cargo build --locked --release --manifest-path oracle/Cargo.toml
zig build-obj -O ReleaseFast -lc zig/differential.zig -fcompiler-rt -femit-bin="$out/diff.o"
cc -O2 c_consumer/driver.c "$out/diff.o" "$out/bin/libmarmot.a" -lstdc++ -lm -pthread -o "$out/generator"
"$out/generator" 200002 0x4D444B5F5A4947 >"$out/inputs.bin"
"$out/bin/marmot-spec-oracle" --wire-v1 <"$out/inputs.bin" >"$out/lean.bin"
"$out/oracle/release/mdk-oracle" <"$out/inputs.bin" >"$out/rust.bin"
sha256sum "$out"/{inputs,lean,rust}.bin
(cd "$out" && sha256sum --check <<'HASHES'
2cc125573b7c7ed06da0f5a1c861c0a9186e0ea7a308d52cb61d55acacbe0258  inputs.bin
HASHES
)
python3 oracle-pkg/check.py
echo 'PASS CLI parity'
rm -rf -- "$out"
