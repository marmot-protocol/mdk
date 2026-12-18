### Breaking changes

- `marmot_app::ExternalAccountSigner` now also requires `AccountIdentityProofV3ClassicalSigner`: a Rust external signer must sign the local, never-published `kind 490` event behind each `0x8011` account identity proof. The UniFFI `ExternalAccountSignerFfi` and NIP-46 signers already do this through `sign_event`; a signer that allowlists event kinds must allow `kind 490` alongside `kind 450`.

### Added

- Each account now holds an account-level `ML-DSA-44` keypair from an independent 256-bit OS-CSPRNG seed (never derived from the `nsec`). The seed lives only in the account's secret store (Keychain, platform secure storage, or the local file store) and is removed with the account; if the store loses it, the next open mints a new one. Published `kind 30443` KeyPackages and new leaves carry both `0x8009` and `0x8011`, for local and external-signer accounts; an engine with no `0x8011` signer configured no longer advertises `0x8011`. Linked devices do not share the seed yet; each device has its own (Part of #4157).
- Group creation picks a ciphersuite and account-proof set that every founding device covers.
- A new chat whose founding members all carry both proofs keeps requiring `0x8009`, so push v1 and push v2 both keep working (requiring `0x8011` makes a group push-v2-only); its leaves still carry `0x8011`, and an admin can require it later. A host that sets `MarmotAppConfig::require_push_v2_only` gets `0x8011`-only chats instead, with a warning when a founding member does not advertise `marmot-push-v2` (`0xf2e3`). An account's device group requires `0x8011` once every linked device carries it, so a device on an older version cannot be linked until it updates.

### Changed

- The `0x8011` proof adds 3,836 bytes to every KeyPackage and leaf: a KeyPackage event is about 8 KB, a one-member Add Commit about 14 KB, and an inline Welcome about 4.2 KB of MLS per member. Invite-plan size estimates now count proof-carrying leaves, and fewer members fit in one Add Commit under a tight relay limit.
- An invite now sends its ratchet tree by reference (`0xf2e1`) when its inline Welcome would pass 1 MiB (up from 64 KiB), 128 KiB where an invitee's inbox relay limit is unknown, or an invitee's known inbox relay limit; before, an invite to an existing group ignored that known limit and failed as too large. A commit may reach 128 KiB, up from 64 KiB, at a relay whose limit is unknown. Relays in practice accept far larger events (White Noise's accept 2 MiB); a relay's configured or advertised limit still caps what is sent to it.
