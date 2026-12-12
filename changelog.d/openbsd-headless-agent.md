### Fixed

- Headless `wn-agent` builds can now omit the Odin Markdown parser by disabling `marmot-app`'s default `markdown` feature. The agent connector enables the optional `fallback-mentions` feature, which uses a pure-Rust CommonMark parser for bounded `@npub1…` / `nostr:npub1…` mention extraction so NIP-22 comment and notification p-tags do not regress. Full app and bindings builds keep the default feature and the authoritative Odin tokenizer.
