### Fixed

- Reject signed Nostr events with an event ID or public key longer or shorter than 32 bytes during verification. KeyPackage references can still be 48 bytes.
