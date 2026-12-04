### Added

- `MarmotPublicEventPreview.share_reference` carries a shareable `nostr:` URI with public relay hints when one is known, including for NIP-53 live streams.

### Breaking changes

- `MarmotPublicEventPreview` gains a trailing `share_reference` field, which changes its size. Rebuild against the matching header and library.
