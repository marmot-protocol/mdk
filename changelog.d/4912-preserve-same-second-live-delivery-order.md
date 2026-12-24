### Fixed

- Preserve arrival order for live and local-publish group frames that arrive within the same wall-clock second through `transport-nostr-adapter`'s `ReplayIngress` buffering, batch merging, carried-live activation replacement, and non-ingress draining paths instead of breaking same-second timestamp ties by random outer event ID (`#4912`).
