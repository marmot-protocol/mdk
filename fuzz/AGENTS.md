# fuzz/AGENTS.md

Bounded parser fuzzing crate (`marmot-fuzz`, `publish = false`).

## Boundaries

- `fuzz/` owns only stable-Rust fuzz target harnesses, deterministic mutation/minimization runners, privacy validators, synthetic corpora, and deterministic offline fixtures.
- Production crates remain unaware of `marmot-fuzz`; do not add new external crates or nightly-only dependencies into root `Cargo.lock`.
- `marmot-fuzz` is a workspace member with `publish = false` so PR builds and `just dependents-nextest` keep its harnesses compiling (fast mode `cargo check --all-targets`) whenever `transport-nostr-peeler`, `cgka-engine`, `marmot-markdown`, `marmot-app`, `marmot-uniffi`, or `nostr-directory` changes; `just dependents-nextest --full` and post-merge Canary also replay all checked-in synthetic corpora.

## Invariants

- Clamp every target input to `MAX_INPUT_BYTES` (64 KiB), every collection to `MAX_COLLECTION_ELEMENTS` (64), every JSON structure to `MAX_NESTING_DEPTH` (16), and every replay/ingest sequence to `MAX_SEQUENCE_STEPS` (32).
- Never allow network I/O, real keychains, real relay URLs, or sensitive content (`nsec1`, `npub1`, real domains, raw payloads, key material) in corpora, artifacts, or sanitized reports.
- Write temporary databases and crash artifacts with `fs-private` (`0700`/`0600`) and close SQLite/runtime handles before dropping temp directories.
- Do not add `sleep` or short `timeout` calls in Rust tests (`scripts/check_test_timing_ratchet.py`).

## Verification

- `cargo clippy -p marmot-fuzz --all-targets --locked -- -D warnings` (default + `--all-features`)
- `cargo nextest run -p marmot-fuzz --locked`
- `cargo run --locked -p marmot-fuzz --bin marmot-fuzz -- replay --target all`
- `cargo run --locked -p marmot-fuzz --bin marmot-fuzz -- privacy-check --path fuzz/corpus`
