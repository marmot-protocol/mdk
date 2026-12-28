# Lean branch selector

This is the Linux source subset of marmot-spec-oracle 1.0.0 from Jeff Gardner's signed
`lean-marmot` commit `90c31b36f67ac17ff8066bfb1e4c76cd6caf37a6`. The rights holder authorized
publication under [MIT](LICENSE). See [MDK and dependency notices](NOTICE.md).
The original handoff archive had SHA-256 `405f4b999ae2fadd8cbdd1bdc055ebe6fbb483db71656fdb6f683e36b1dd072e`.
MDK retains the selector, [proofs](oracle-pkg/Oracle.lean), [runtime patch](oracle-pkg/runtime.patch),
generator and independent Rust probe. The runner uses private scratch space, checks the corpus hash
and reports a single framed counterexample. The original Lean and Zig modules are preserved. No binaries are shipped.

## Run locally

From the repository root, run `just convergence-oracle` on a trusted Linux x86-64 checkout.
The Rust probe compiles the checkout's actual selector and priority definition. A clean run
took about two minutes with cached downloads on Debian 13. Use Lean 4.33.1, Zig 0.17.1, Rust
1.100.1 via rustup, Clang++ 19, GCC 14, GNU binutils, libstdc++ headers, Python 3.11+, Bash,
curl, patch, gzip, GNU coreutils and tar. See the [CI image](Dockerfile) for release archive pins.
For offline use, cache the locked Rust dependencies and set `ORACLE_DOWNLOADS` to an absolute
directory with `lean.tar.gz` and `mi.tar.gz`. The build verifies both before extraction.

The generator uses seed `0x4D444B5F5A4947`. All 200,002 replies must match byte for byte,
including the trace, reason and runner-up. The probe checks traced and plain Rust selection
agree. All live policy fixtures must also return their expected winner and reason in both
orders. These checks cover already materialized candidates, policy and witnesses. They cannot
establish MLS authentication, candidate construction, durable recovery or eventual delivery.
Lean proves winner and effect correspondence within its model. Rust parity is empirical.

## Replay

On a differential mismatch, change into the printed work directory. The first mismatching
request is saved as `case.bin` in [wire v1](WIRE.md) format with a little-endian u32 length.
CI prints its hex so it can be recovered with `xxd -r -p > case.bin` on the same failing revision.

```sh
bin/marmot-spec-oracle --wire-v1 < case.bin > lean.reply
oracle/release/mdk-oracle < case.bin > rust.reply
cmp lean.reply rust.reply
```

Remove the failed work directory after diagnosis. Successful runs clean up automatically.
To exercise this path in a disposable copy, reverse the tip digest comparison in
`crates/cgka-engine/src/convergence.rs`. Frame 7 should fail and replay should differ at byte 8.

## Trust and pin updates

The [PR workflow](../../.github/workflows/convergence-oracle.yml) builds from the protected
base SHA. It reads only three Git blobs from the PR head and runs the comparison offline in
a disposable container on a GitHub-hosted runner. An oracle change in the PR therefore needs
local verification before merge. Canary and convergence-hardening use the trusted workflow
revision and compare the selected MDK commit. A release candidate behind a policy change
can therefore disagree until the verified Canary tip advances. The first PR adding this workflow cannot run
its own base-branch trigger.

For a new pin, verify the upstream signature and license, review changes to the selector and
adapter, and update the provenance and toolchain hashes together. Rebuild twice in clean
directories, compare the emitted SHA-256 values, and repeat the negative control. Review
corpus differences before updating the checksum. On Debian 13 with the official Zig release,
two builds produced `7fa3341d640ca2b4cb9814051b360b2666451031abd2dca61d2ec1dcbb73ff52`.
Homebrew Zig 0.17.1 produced the original handoff hash
`4923bb8881e8f18af8d92117c61cb1a940acf286e3c8adbdc5440324059298b9`.
Binary reproducibility requires the same compiler distribution.
