### Breaking changes

- Extended exhaustive public `cgka-traits` and `marmot-app` types (`EngineError::WelcomeAuthorBlocked`, `PeelerError::{NotAddressedToThisDevice, LegacyWelcomeRejected, Storage}`, `PeeledContent::Welcome::pq_welcome`, `WelcomeMetadata::pq_wrap`, `WelcomeMetadata::key_package_ref`, `KeyPackageMetadata::welcome_wrap_key`, `Group::local_copy_welcome_created_at_is_lower_bound`, `DeferredReInitWelcome::pq_welcome`, and `MarmotAppConfig::welcome_receive_policy`) and `KeyPackageBundleStorage` / `WelcomeWrapKeySource` / `WelcomeAuthorBlockChecker` for post-quantum Welcome wrapping (#4158).

### Added

- Added KeyPackage-scoped `0x8014` (`marmot.transport.nostr.welcome-wrap-key.v1`, `MLKEM768-X25519`) advertising, validation (FIPS 203 modulus and low-order Curve25519 point checks), `private_key_package_metadata` / `KeyPackageRequirements::validate_private_sibling` for `kind 460` private sibling KeyPackages, local `wrap_sk` OpenMLS persistence and atomic co-deletion with `init_key`, and fail-closed anti-downgrade selection across `cgka-traits`, `storage-sqlite`, `cgka-engine`, `transport-nostr-adapter`, and `nostr-directory` (#4158).
- Added standard NIP-59 `kind 442` (`MarmotPqWelcomeV1`) post-quantum Welcome outer envelopes for published KeyPackages (`delivery_kind = 1`) with fresh ephemeral `kind 13` seals (`zero` remote-signer calls on send), embedded `0xf2e1` `RatchetTreeReferenceV1`, MLS `GroupInfo` `0x8004` relay reading, post-MLS `WelcomeAuthorBlockChecker` dismissal, opt-in `WelcomeReceivePolicy::StrictPqOnly`, and an isolated identity-free (`kp:*`) held-delivery and download sub-bound (#4158).

### Changed

- Enforced strict NIP-59 `kind 1059` unwrapping across incoming gift wraps (including `kind 442`, `kind 444`, and `kind 1159`), rejecting `kind 13` seals with non-empty `tags` or inner rumors carrying a `sig` field as `PeelerError::Malformed` (#4158).
- `forget_group_local` now schedules KeyPackage rotation on the next maintenance pass (without performing network I/O during `forget_group_local` itself) whenever the active `0x8014` wrap key predates a group reset cutoff, so post-forget `kind 442` re-invites to the forgotten group obtain a fresh `0x8014` wrap key while retaining existing wrap keys for concurrent invites to other groups (#4158).
