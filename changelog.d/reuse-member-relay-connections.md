### Changed

- Reuse relay connections within a member KeyPackage lookup. Each read still checks the same relays for fresh results. Once a request has been sent, a socket failure before EOSE leaves that read incomplete.
- Disable Nagle's algorithm on outbound relay WebSockets so consecutive Nostr requests do not wait behind earlier frames.
