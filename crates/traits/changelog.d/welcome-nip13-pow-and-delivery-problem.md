### Breaking changes

- `maintenance::WelcomeDeliveryProblem` adds `ProofOfWorkRequired` for Welcomes refused by all answering inbox relays for insufficient proof of work; exhaustive matches must handle it.
- `TransportEndpointFailure` adds `required_pow_difficulty: Option<u8>` (serde-defaulted, omitted when `None`) for the required bit count parsed from a relay's `pow:` refusal.
- `engine::SealedWelcome` adds `rewrap_material: Option<Vec<u8>>`, `maintenance::DurableTransportFanout` adds `pow_message: Option<TransportMessage>` (serde-defaulted), and `message::StoredMessagePayload::{OutboundWelcome, StagedInviteWelcome}` add `rewrap_material: Option<Vec<u8>>` (binary codec variants `21` and `22`, preserving variants `0..=20` byte-for-byte).

### Added

- `InboxSealer` adds defaulted `seal_welcome_with_pow`, `seal_welcome_for_pow`, `rewrap_welcome_with_pow`, `message_pow_difficulty`, and `sealed_welcome_len_with_pow` methods; `TransportAdapter` adds defaulted `cached_relay_pow_difficulty` and `note_relay_pow_difficulty` methods.
