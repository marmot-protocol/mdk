### Changed

- Reuse relay connections within a member KeyPackage lookup. Each read still checks the same relays for fresh results.
- Disable Nagle's algorithm on outbound relay WebSockets so consecutive Nostr requests do not wait behind earlier frames.
