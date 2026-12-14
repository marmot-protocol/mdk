# AGENTS.md - crates/marmot-markdown

Markdown parser and typed AST for app message rendering. For the human overview, renderer security contract, and
`<details>` rules see [`README.md`](README.md).

## Scope

- Keep this crate independent from CGKA engine, storage, transport, and runtime state.
- Parse plaintext message content into a display-oriented AST only; do not define wire format or persistence policy here.
- Keep the parser dependency-light. Runtime dependencies are the AST package and its `serde` dependency.
  `serde_json` is a dev-dependency only. The crate forbids `unsafe` code (`#![forbid(unsafe_code)]` and
  `unsafe_code = "forbid"` in `Cargo.toml`).
- Preserve nostr-aware inline handling and reject ergonomic rendering for private-key entities.
- Add parser behavior with golden/unit coverage before exposing it through FFI (`marmot-app` / `marmot-uniffi`).

## Layout

- `src/lib.rs` — public `parse`, `classify_link_destination`, `for_each_inline_nostr_entity`, public limits, and re-exports.
- `../marmot-markdown-ast/src/lib.rs` — owned AST types and serde implementations, re-exported as `ast`.
- `src/block.rs` — pass 1, block structure, reference-link map, contiguous text slab, and table parsing. Keep passes 1 and 2 unfused.
- `src/inline.rs` — pass 2, inline tokenization, emphasis/delimiter resolution, and the zero-AST `NOSTR_ONLY` visitor.
- `src/details.rs` — bounded `<details>` / `<summary>` grammar and unit work-bound tests.
- `src/nostr.rs` — BIP-173 bech32 validation, NIP-19 shape recognition, sensitive key detection, and link destination classification.
- `src/entities.rs` — named and numeric HTML entity decoding.
- `src/tables.rs` — static `[u8; 256]` ASCII lookup tables, byte helpers, and label normalization.
- `tests/golden/` — `*.md` inputs with `*.json` expected ASTs; `tests/unit_*.rs`, `tests/spec*.rs` — focused coverage.

Clean compile measurements must remove both `marmot-markdown` and `marmot-markdown-ast` outputs. The AST package is
first-party parser code, not a reusable dependency-cache allowance.

## Verification

```sh
cargo test -p marmot-markdown
# Regenerate golden fixtures only for an intentional output change, then review the diff:
MARMOT_MD_UPDATE_GOLDEN=1 cargo test -p marmot-markdown --test markdown golden::
```

Use the crate README's measurement runner (`measure.ts`) for parity-preserving performance work. Every measured case
must meet the runtime threshold; aggregate wins cannot hide regressions.
