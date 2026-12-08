### Breaking changes

- `cgka_traits::engine_state`: added `GroupLifecycleState::Reinitialized`, `EpochState::Reinitialized(Reinitialized)`, and `EpochState::is_reinitialized` / `EpochState::is_terminal` for Option B terminal predecessor settlement (`#3976`).
- `cgka_traits::engine`: added `GroupStateChange::GroupReinitialized { new_group_id, new_ciphersuite }`, `GROUP_SYSTEM_TYPE_GROUP_REINITIALIZED`, and `WelcomeMetadata::key_package_ref: Option<Vec<u8>>` (`#3976`).
- `cgka_traits::error`: added `EngineError::ReInitPredecessorMismatch`, `ReInitLeafMismatch`, `ReInitDeferred`, `ReInitDeferredCapacity`, `ReInitOfferLapsed`, and `ReInitAuthorizationFailed(&'static str)` (`#3976`).
- `cgka_traits::group`: added serde-defaulted `leaf_incarnations`, `reinit_offers`, `reinitialized`, and `reinit_origin` fields to `Group`, plus `ReInitTombstone` (with `without_secrets()`), `GroupReInitLineage`, `ReInitOldLeafKey`, `AcceptedReInitWelcome`, `StagedReInitCreatorOffer`, `ReceivedReInitOffer`, and `RedactedSecretBlob` (`#3976`).
- `cgka_traits::ingest`: added serde-defaulted `key_package_ref: Option<Vec<u8>>` to `PeeledContent::Welcome` (`#3976`).
- `cgka_traits::maintenance`: added serde-defaulted `reinit_request` and `reinit_candidates` fields to `GroupMaintenanceState`, plus `ReInitRequest` and `ReInitCandidate` (`#3976`).
- `cgka_traits::storage`: added serde-defaulted `kind: PrivateKeyPackageKind` (`Sibling` / `ReInitOffer`) to `IssuedPrivateKeyPackage` (`#3976`).
- `cgka_traits::transport_adapter`: added `FanoutPendingKind::ReInit` (`#3976`).
- `cgka_traits::welcome`: added serde-defaulted `reinit_deferred: Option<DeferredReInitWelcome>` to `PendingWelcome` (`#3976`).
- `transport_nostr_peeler`: changed `WelcomePeelProvenance::key_package_event_id` from `[u8; 32]` to `Option<[u8; 32]>` and added `key_package_ref: Option<Vec<u8>>` to support mutually exclusive `e`-tagged vs `i`-tagged kind `444` Welcome rumors (`#3976`).

### Added

- Added `MaintenanceStorage::list_reinit_guard_group_ids` (bulk unsettled `ReInit` guard lookup) and `cgka_traits::welcome::DeferredReInitWelcome` metadata (`#3976`).
- Implemented `marmot.group.reinit.v1` (`0x8010`), `kind 462` / `kind 463` KeyPackage request/offer codecs and O(1) reuse (with fixed 7-day `604,800`s remaining-lifetime floor and `0 mod 2048` padding alignment), `0x800e` device-group exclusion (`authorization_failed`), durable `(leaf_index, incarnation_start_epoch)` tracking, Phase-1 `Recovering -> Reinitialized` terminal convergence, Phase-2 `G_new` creation with rotated `0x8004` `nostr_group_id` and inline or external ratchet trees, strict Epoch-1 authentication (`GroupInfo.signer == 0x8010.primary_creator_signature_key`, 1-to-1 `ReInitLeafProofV1` bijection), fail-closed lapse handling, atomic secret/offer erasure, open-time and explicit abandonment sweeps (`sweep_expired_reinit_predecessors`; periodic background scheduling deferred to PR 2.3c), deferred Welcome restart/retry recovery (`reevaluate_pending_reinit_welcomes`), and explicit dismissal (`#3976`, `marmot#546`; default runtime `supported_ciphersuites` remains `[0x0001]`).
