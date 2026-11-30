### Breaking changes

- `nostr_directory::SlotPublication` adds a `complete_endpoints: Vec<TransportEndpoint>` field recording the relays that returned the winning publication and completed their read; downstream Rust callers that construct or exhaustively destructure `SlotPublication` must include or ignore `complete_endpoints`.

### Fixed

- Resend a device's current KeyPackage when a relay that previously accepted it serves the device's older KeyPackage again.
