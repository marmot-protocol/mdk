### Breaking changes

- `transport_nostr::DirectoryFetchOutcome` gains `stalled_endpoints: Vec<TransportEndpoint>`. Callers constructing struct literals or destructuring `DirectoryFetchOutcome` exhaustively must initialize or ignore the new field (for example with `stalled_endpoints: Vec::new()` or `..Default::default()`) (#4884).

### Fixed

- Stop multi-member relay-list fallback in `nostr-directory` from re-dialing discovery relays that already stalled or timed out during the batch fetch, eliminating repeated settle-grace delays when one discovery relay is unresponsive (#4884).
