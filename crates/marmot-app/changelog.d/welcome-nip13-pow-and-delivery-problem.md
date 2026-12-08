### Breaking changes

- Re-exported `WelcomeDeliveryProblem` adds `ProofOfWorkRequired` when all answering inbox relays refuse an outbound Welcome for insufficient NIP-13 proof of work even after MDK's bounded PoW pre-check and retry; exhaustive matches must handle it.

### Added

- Parse `limitation.min_pow_difficulty` from NIP-11 relay documents in `RelayCapsCache`, remember per-relay PoW difficulties learned from NIP-20 `pow:` rejections, and wire them through `AppRelayEventLimits` for outbound Welcome PoW pre-check and reactive retry.
