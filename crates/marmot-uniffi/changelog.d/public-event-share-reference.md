### Added

- Cached public event previews expose a shareable Nostr URI with relay hints when available, including for NIP-53 live streams.

### Breaking changes

- Rust callers constructing `PublicEventPreview::Present` or `PublicEventPreviewFfi` must supply `share_reference`. Include it or use `..` in existing match patterns. Regenerate UniFFI bindings alongside the native library to pick up the updated record layout.
