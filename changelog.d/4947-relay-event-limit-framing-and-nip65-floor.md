### Fixed

- Adjusted `RelayEventLimitTooSmall` and `propose_relay_repair` event-size floor comparisons for the 10-byte `["EVENT",…]` WebSocket message framing and applied a 64 KiB (`Warning`-only) floor to NIP-65-only relays instead of the 128 KiB / 512 KiB commit/inbox thresholds, so working NIP-65 relays advertising strfry's default `131_072`-byte `max_message_length` (such as `nos.lol` and `whitenoise.nostrdev.com`) no longer trigger warnings or removal proposals (`#4947`).
