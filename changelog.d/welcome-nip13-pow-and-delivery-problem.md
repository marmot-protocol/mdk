### Breaking changes

- `cgka_traits::maintenance::WelcomeDeliveryProblem` (re-exported by `marmot-app`), `marmot_uniffi::InviteDeliveryProblemFfi`, and `MarmotInviteDeliveryProblem` add `ProofOfWorkRequired` (`MARMOT_INVITE_DELIVERY_PROBLEM_PROOF_OF_WORK_REQUIRED`); exhaustive matches must handle it.

### Added

- Support NIP-13 proof-of-work mining for outbound NIP-59 gift-wrapped Welcomes (`transport-nostr-peeler`, `marmot-session`, `marmot-app`): MDK pre-checks cached NIP-11 `limitation.min_pow_difficulty` before sealing, reactively re-wraps and retries on NIP-20 `pow:` rejections (up to a 22-bit cap) without re-invoking the account signer, caches learned per-relay PoW requirements, and surfaces `WelcomeDeliveryProblem::ProofOfWorkRequired` when all answering inbox relays still refuse the Welcome for proof of work.
