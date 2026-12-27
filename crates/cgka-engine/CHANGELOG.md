# Changelog

Unreleased entries wait as fragment files in `changelog.d/` until a release folds them in here.

## 0.25.0 - 2026-12-27

### Breaking changes

- Removed the `pq-ciphersuites-experimental` Cargo feature; OpenMLS `draft-ietf-mls-pq-ciphersuites` support is now enabled unconditionally while runtime ciphersuite selection continues via `EngineBuilder::supported_ciphersuites`.

### Fixed

- Reading pending invites, and finding Welcomes still to seal, no longer reads and decodes the account's chat messages, so the cost no longer grows with received history (`#4839`).
- A group member can now apply a removal commit that arrived before the leave proposal it references. The engine retries the commit when the proposal arrives.
- Undoing a commit that no relay accepted no longer reports an error once the commit is undone. A storage error in the work that follows, such as replaying the messages that had waited for the commit, was returned as if the rollback had failed. The caller could not repeat it, because the commit was gone, and the app never learned that its change had been undone (mdk#4936).
- The engine now checks every commit it creates against the same rules the other members check it against, before publishing it. A commit they would refuse is refused with an error, instead of leaving this device alone on its own branch. If it is the automatic commit of a member's departure, the departure waits and other sends go on.
- After concurrent commits, a client comparing the resulting branches in slices no longer re-reads and re-hashes all retained group state on every slice. In a 50-member race this cut the group's CPU time by about a quarter.
- Setting something a group already has, such as making an admin an admin again, no longer sends a commit that every
  member has to process. Nothing is published, and `wn` reports `published=0`.

## 0.24.0 - 2026-12-17

### Breaking changes

- `cgka_engine::group_authority::GroupAuthorityFacts`: added `reinitialized: bool` reflecting terminal `ReInit` state (`Part of #3976`).
- Removed `complete_reinit_phase2_with_ratchet_tree_mode`. Phase 2 by reference is now staged with `prepare_reinit_phase2_reference` (its encrypted tree blob stored before commit), committed with `commit_prepared_reinit_phase2` once the caller has attached locators, or dropped with `abort_prepared_reinit_phase2`; `measure_reinit_phase2_inline_welcomes` measures the inline Welcomes without committing. A crash between prepare and commit leaves `G_old`'s resumption PSK intact, and the next attempt discards the leftover state (#4191).
- Removed `engine::ciphersuite_preference_rank`; creators now order suites by `ciphersuite_security_rank`, which moved from `reinit::` to the crate root (#4234).
- Builds with `pq-ciphersuites-experimental` no longer accept `0x0021` or `0x0022` as configured ciphersuites: `validate_configured_ciphersuite` and `EngineBuilder` reject them with `UnsupportedCiphersuite` until they are supported end to end. Only `0x0001` and `0x0020` can be configured (#4234).
- `measure_reinit_phase2_before_commit` takes the `ReInitAccountProofTransition` the Commit will use, so it measures the Commit `prepare_reinit_commit_with_account_proof_transition` stages (#4235).

### Added

- Added `Engine::forget_group_chain_local` to capture pending publish references and routes across an entire stitched `ReInit` lineage chain before executing a single storage wipe (`Part of #3976`).
- Recorded authenticated `cgka_group_reinit_lineage` edges in `cgka-engine` strictly upon OpenMLS-verified `ReInit` + resumption PSK + `0x8010` for non-device groups (`!0x800e`), and enforced durable `reinit_successor` anti-rollback checks across hydration, `create_group`, and `do_join_welcome` even after terminal local wipe (`Part of #3976`).
- `Engine::reinit_phase2_owed_group_ids` lists the settled `ReInit` predecessors whose Phase 2 this device still owes as primary creator; an empty automatic-upgrade countdown no longer keeps a maintenance row alive (`Part of #3976`).
- Implemented `marmot.member.leaf-instance.v1` (`0x8013`) lifecycle management, `0xf2e3` (`marmot.feature.push_notifications.v2`) leaf capability advertisement + self-update extension refresh (`leaf_advertisement`), non-requireability enforcement in `GroupContext` / `RequiredCapabilities`, and canonical ratchet-tree `PushSignedRecordV2` `SignWithLabel` / `VerifyWithLabel` (`"MarmotPushRecordV2"`) in `push_v2` (`#4159`).
- Added `CanonicalPushLeafV2`, `GroupPushV2Context`, and `Engine::group_push_v2_context` (with `group_push_v2_context_from_mls_group`) exposing the canonical ratchet tree's `0x8013` leaf instances, `0xf2e3` capability flags, `signature_key` SHA-256 digests, `0x8011` / PQ anti-downgrade flags, and rollback horizon (`max_rewind_commits`) (`#4159`, `marmot#460`).
- `measure_reinit_phase2_before_commit` measures the Phase 2 Welcomes a `ReInit` would send, inline and with the ratchet tree by reference, before its Phase 1 Commit and without writing anything (#4199).
- `is_post_quantum_ciphersuite`, `is_post_quantum_ciphersuite_id` and `known_secondary_ciphersuite_ids`, read from the one table of suites this build operates, which names suites by OpenMLS variant so a codepoint move follows the OpenMLS pin (#4234).
- `reinit_upgrade_account_proof_transition`: the transition an upgrade should request, `RequireV3Only` when the target is post-quantum and every offer and this device carry a valid `0x8011` proof, `Preserve` otherwise (#4235).

### Fixed

- `Engine::forget_group_local` and `forget_group_chain_local` treat the `ReInit` offer sweep that follows the committed wipe as best-effort: a failing sweep logs a privacy-safe warning instead of reporting a failed forget that already happened (#4181).
- Abandoning a `ReInit`'s Phase 2 (dismissed, past its deadline, or lapsed) deletes the staged successor's MLS state and condemns its unreleased ratchet-tree blob (#4199).
- **Eliminated disk-backed guard snapshots on SQLite probes, duplicate post-apply anchor writes, and unbatched engine write transactions (`#4414`)**:
  - `SnapshotRollbackGuard::contained` and `with_rewound_anchor` now run speculative/read-only probes inside rolled-back SQLite savepoints with zero `cgka_group_snapshots` writes when `StorageProvider::has_atomic_group_savepoints()` is true, keeping the snapshot-guard fallback on non-savepoint backends and full legacy open-time recovery.
  - Removed duplicate post-savepoint `openmls-retained-anchor-E` writes on commit apply, aligned pre-projected `SelfRemove` auto-commit records to `source_epoch` before snapping the pre-commit anchor, and flushed replayed `ReInit` offers before advancing intermediate epochs.
  - Batched commit staging, commit confirmation/application (including transport route indexing), and application message sends into minimal SQLite transactions.

## 0.23.0 - 2026-12-09

### Breaking changes

- Added `KeyPackageMetadata.advertised_ciphersuites: Vec<u16>` on a non-`#[non_exhaustive]` struct; downstream struct literals or exhaustive destructuring must handle the new field (`#3974`).
- Added `ciphersuite: u16` to `private_key_packages::PrivateKeyPackageRequest`, encoding canonical v1 JSON for `0x0001` and canonical v2 JSON with `"ciphersuite"` for other suites (`#3975`).
- Replaced unversioned `RECOVERY_ENTROPY_LEN`, `derive_recovery_key_pair`, `open_with_recovery_key`, and `Engine::{recovery_public_key, open_with_recovery_key}` in `recovery_key` with explicit v1 (`16`-byte entropy) and v2 (`32`-byte entropy, explicit `RecoveryKeyHpkeSuite`) APIs (`#3975`).
- Adapted `EngineOpenMlsProvider`, `device_tag::seal_device_tag`, and `history_key::generate_history_key_pair` to OpenMLS `d8f4c85cd4` (`openmls#2328`), removing `OpenMlsRand` bounds and `OpenMlsProvider::rand()`.
- Updated `pq-ciphersuites-experimental` ciphersuite codepoints to `draft-08` (`openmls#2354`: `0x0020`, `0x0021`, `0x0022` replacing provisional `0x0052`, `0x0051`, `0x0907`), keeping `pq-ciphersuites-experimental` off by default and production `supported_ciphersuites` gated strictly on `0x0001` (`#3973`).
- Added `ratchet_tree: Option<RatchetTreeReference>` to `private_key_packages::SiblingWelcome`; downstream constructors for v1–v3 sibling Welcomes must set `ratchet_tree: None` (`#3516`).
- Added `RatchetTreeCustodyStorage` methods and `OutboundRatchetTreeBlob` / `OutboundRatchetTreeBlobMetadata` storage types required of `StorageProvider` backends, plus `confirm_*` / `commit_prepared_founding_create` / outbound reference API updates (`#3516`).
- `Engine` and `CgkaEngine` operations now return directly and need no async runtime. Remove `.await` from engine calls and `async` from implementations of `CgkaEngine`. Session networking and account-inbox signing remain asynchronous (mdk#3502).

### Added

- Added `Engine::{own_leaf_ciphersuites_stale, own_leaf_advertises_ciphersuite, sibling_leaf_advertises_ciphersuite}` (`#3974`).
- Multi-suite ciphersuite configuration and queries (`supported_ciphersuite_ids`, `own_signature_keys`), per-ciphersuite KeyPackage capability and lifecycle methods (`key_package_advertises_current_capabilities_for_ciphersuite_id`, `stage_key_package_replacement_for_ciphersuite_id`, `promote_key_package_lifecycle_for_ciphersuite_id`, `retire_key_package_lifecycle_material`), and device-group leaf ciphersuite inspection (`own_leaf_advertises_ciphersuite_id`, `sibling_leaf_advertises_ciphersuite_id`, `sibling_leaf_advertised_ciphersuites`).
- Added `ciphersuite_preference_rank`, `preferred_ciphersuites`, `preferred_ciphersuite_ids`, `Engine::create_group_with_optional_group_id_and_ciphersuite_and_siblings_and_audit_context`, and `KeyPackageRequirements::validate_for_ciphersuite_ids` to support spec-compliant creator ciphersuite selection (`#3975`).
- Added `MAX_HAND_OFF_RAW_BYTES`, `hand_off_encoded_len`, `partition_hand_off_batches`, `private_key_package_ciphersuite_id`, and `private_key_package_stock_for_ciphersuite` (`#3975`).
- Added `engine::validate_configured_ciphersuite`, `Engine::create_group_with_chosen_id_and_ciphersuite_and_audit_context`, `device_tag::device_tag_claim_for_ciphersuite`, and `private_key_packages::validate_received_private_key_package_for_ciphersuite` (`#3975`).
- Implemented **Recovery Key v2** (`marmot#545`): `MLKEM768-X25519` / `HKDF-SHA384` / `ChaCha20Poly1305` (`0x647a` / `0x0002` / `0x0003`) via `hpke-rs` + `hpke-rs-rust-crypto/experimental` decoupled from MLS `supported_ciphersuites = [0x0001]` (`#3973`), tagged `0x02 || ...` encoding/decoding (`parse_recovery_public_key`, `recovery_key_version`, `encode_recovery_v2_public_key`), and version-aware `seal_to_recovery_key` / `open_with_recovery_key_v2` alongside legacy v1.
- Added `SiblingWelcomeV4` wire encoding/decoding, `ratchet_tree_blob` encryption/verification (`MLS-Exporter("marmot", "ratchet-tree-v1", 32)` + ChaCha20-Poly1305 + NIP-44 padding), non-consuming pre-fetch inspection (`inspect_welcome_for_ratchet_tree_fetch`, `inspect_sibling_welcome_for_ratchet_tree_fetch`, `inspect_rejoin_welcome_for_ratchet_tree_fetch`), external-tree join/ingest/rejoin helpers, and `0xF2E1` leaf capability advertisement excluded from group `RequiredCapabilities` (`#3516`).
- Added outbound external ratchet-tree reference preparation, padding/encryption for upload before publish, R8 custody state transitions (never deleted early on completion evidence; condemned on abandonment/rollback/branch loss), R12 expired-invitation observation tracking, Decision 9 Option A mixed-capability founding validation, and `SiblingWelcomeV4` external sibling Add generation (`#3516`).

### Changed

- Populated `LeafNode.capabilities.ciphersuites` on built KeyPackages, founding groups, self-updates, and own UpdatePath commits with the engine's deduplicated locally supported ciphersuites (plus the active suite), and included advertised ciphersuites in `key_package_advertises_current_capabilities_for_ciphersuite` (`#3974`).
- Scoped per-`(recipient, ciphersuite)` retained caps, request re-counting, and at-cap reissuance in `issue_private_key_packages_for_ciphersuite`, decoupled `KeyPackageRequirements::supported_by_leaf` from the device group's ciphersuite, and verified device-group leaf tags with the active group signature scheme (`#3975`).
- Signed and verified `0x800f` device tags using the device group's active MLS ciphersuite signature scheme instead of hardcoding Ed25519 (`#3975`).
- Reopening an engine without a stored group's MLS ciphersuite configured now quarantines the group with `GroupHydrationQuarantineReason::UnsupportedCiphersuite` (`"unsupported_ciphersuite"`) instead of `OpenMlsLoadFailed` (`#3974`).
- Incoming Welcome admission avoids duplicate Welcome deserialization on the normal join path while keeping unconfigured-suite refusal strictly before KeyPackage lookup or consumption (`#3974`).

### Fixed

- Adopted OpenMLS `d8f4c85cd4` with the `ResumptionPskStore` oldest-first overflow eviction fix (`openmls#2229`).

## 0.22.0 - 2026-12-06

### Added

- Added the non-default `pq-ciphersuites-experimental` Cargo feature and multi-suite `EngineBuilder::supported_ciphersuites` API alongside explicit-suite group, KeyPackage, lifecycle, and history-key helpers while retaining `[DEFAULT_CIPHERSUITE]` (`[0x0001]`) by default and continuing to reject off-spec non-`0x0001` classical suites (#3974).
- Added `Engine::join_welcome_with_ratchet_tree`, `Engine::ingest_unsealed_with_ratchet_tree`, `Engine::ingest_unsealed_with_ratchet_tree_and_audit_context`, `Engine::confirm_group_rejoin_with_ratchet_tree`, `Engine::join_sibling_welcome_with_ratchet_tree`, and `PreparedRejoin::apply_with_ratchet_tree` to join tree-less Welcomes from a caller-supplied TLS `RatchetTreeIn`, enforcing strict single tree source (`inline` xor supplied), OpenMLS GroupInfo/tree integrity checks, delivery-only refusal isolation, and non-terminal handling of `EngineError::WelcomeRatchetTreeUnavailable`.

### Changed

- Updated `Engine` group hydration, Welcome admission, commit staging, self-updates, recovery signing/validation (bounded up to `MAX_GROUP_RECOVERY_SIGNATURE_BYTES`), and `device-tag-v1` production to derive suites from each group's MLS ciphersuite and sign via `ProviderSigner` across schemes; reopening without a stored group's suite configured quarantines it as `OpenMlsLoadFailed` until re-enabled (#3974).
- Refactored `Identity` to hold per-`SignatureScheme` `SignatureKeyPair` signers and per-`Ciphersuite` durable `0x8009` proofs with strict lazy generation (`load_or_generate_for_ciphersuites`, `ensure_ciphersuite`, and per-scheme/per-suite accessors) while retaining single-ciphersuite compatibility methods for `0x0001` callers, updated history-key storage lookups to be keyed per `(marmot_identity, ciphersuite)`, and added 48-byte `SHA-384` `KeyPackageRef` regression coverage (#3974).
- Isolated `cgka-engine`'s OpenMLS crypto backend behind `provider::EngineCrypto` / `new_crypto()` (retaining `openmls_rust_crypto::RustCrypto` in production), moved `openmls_libcrux_crypto` and `draft-ietf-mls-pq-ciphersuites` strictly to `[dev-dependencies]` for cross-provider PQ KATs, and verified strict `0x0001` production gating.
- Updated OpenMLS to `5cd48cd6de` (`openmls#2286`), which rejects `AppDataUpdateProposal::remove` when the target component is absent from `GroupContext`'s `AppDataDictionary`.
- Split every multi-invitee MLS `Welcome` into single-recipient `MLSMessage(Welcome)` payloads keyed by `KeyPackageRef` (`welcome_split::SplitWelcome`) across founding creates, invites, member recovery, device links, and sibling Welcomes, removing per-invitee `EncryptedGroupSecrets` growth while preserving unmodified receiver compatibility.

### Fixed

- Foreground sends finish a deferred-message retry that has already started, even if it runs past the time budget. Later messages remain eligible for the next sweep (mdk#3500).
- Prevent contested fork convergence from freezing and applying a rival branch (such as an un-witnessed member removal) before unattempted `PeelDeferred` messages in the current peel context are swept and admitted into the collecting convergence pass (#4049).

## 0.21.0 - 2026-12-04

### Breaking changes

- `OpenMlsReplayObservation::ApplicationProcessed::retention` is now `Option<AppMessageRetentionDecision>` instead of
  `AppMessageRetentionDecision`, matching direct ingest when a late application's historical source-epoch anchor is
  unavailable rather than substituting the tip epoch's retention policy (#2419).

### Added

- Add `Engine::stored_outbound_welcome_outcomes` and `Engine::sent_welcome_publish_holds` to read Welcome states, deadlines, and publication holds with batched Welcome and origin-commit lookups.
- `key_package_member_id` names the account a transported KeyPackage belongs to: the recipient of the Welcome that adds it.

### Changed

- A group creation awaits nothing between writing its MLS state and making it canonical: the Welcome size check it runs is synchronous (mdk#3499).
- Loaded `MlsGroup`s are now cached per group: a write to one group's OpenMLS state no longer evicts every other group, and the cache evicts its least recently used entry at its 32-group cap instead of clearing itself. Rollbacks, snapshot restores and commits from other connections still invalidate every group.
- Reading member leaves (capability, credential and account-proof checks, Welcome and commit validation, conformance snapshots) borrows them from the loaded ratchet tree instead of round-tripping the exported tree through a JSON value.
- Candidate-branch replay looks up each path's extending commits by source epoch and groups pending messages once per search; branch selection scores each candidate once. Selection, tie-breaking and replay budget accounting are unchanged.
- KeyPackage metadata, device-tag and capability checks on one package decode and verify it once.

### Fixed

- Group disband settlement, disband requests, and local group termination now clear group runtime shadow state without leaking entries across groups or touching unrelated sibling groups.
- Transient errors in `reingest_deferred_peel_row` now schedule confirmation and convergence replay so `Retryable` raw transport rows are not orphaned.
- Strict-cutover replay of legacy `Proposal::Add` now matches direct-ingest rejection (`MessageState::Failed`, `AuditEventKind::Rejection`, and `IngestOutcome::Rejected`) without poisoning valid sibling commits at the same epoch.
- `prepare_queued_outbound_intent` now generates collision-free queued intent IDs using cryptographic entropy plus live-queue disambiguation.
- OpenMLS replay, canonical convergence apply, and background canonical application drain now resolve message
  retention from each application's authenticated source epoch (tracking in-pass epoch transitions and pre-capturing
  late source-epoch metadata from retained anchors even when no new commits merge) and emit `None` when the
  historical anchor has been pruned (#2419).

## 0.20.0 - 2026-12-01

### Breaking changes

- `OutboundWelcomeStatus::PastDeadline` is a Welcome past its delivery deadline that is not marked expired yet;
  `Settled(WelcomeSettlement::Expired)` now means a Welcome marked expired, at any clock (mdk#3589).
- `Engine::own_account_leaves_tagged_by` returns each leaf's signature key with the slot its tag read as.
- `Engine::queue_app_message_with_audit_context` takes the intent's `only_to_members`.
- The engine no longer seals or unseals the account inbox (mdk#3498). Sends and creates return unsealed
  `OutboundWelcome`s; bind the sealed messages with `Engine::bind_sealed_welcomes`, together with the commit's first
  fanout write when it has one. `ingest` stops at `IngestOutcome::InboxSealed` for a Welcome addressed to this
  client; pass the unseal result to `ingest_unsealed`. To keep wire provenance across unsealing, use
  `Engine::begin_ingest_with_audit_context` and pass its continuation to `ingest_unsealed_with_audit_context`.
  `confirm_group_rejoin` takes the unsealed offer. Read it with `stored_welcome`, which takes the confirmation's
  `local_state_token` and refuses a stale one before anything is unsealed.
  `Engine::rejoin_retry` yields one eligible stored offer at a time. Unseal each offer and apply its result before
  asking for the next one.
  `Engine::transport_peeler` is removed.
- Implement `EntropySource::fill_bytes` to supply engine randomness. The system default is `OsEntropy`.
  Direct callers of `Identity::load_or_generate` pass the MLS crypto provider used to generate new signers (mdk#3497).
- `open_history`, `open_with_recovery_key`, and the corresponding `Engine` methods now return redacted-`Debug`
  zeroizing `SecretBytes` instead of `Vec<u8>` (mdk#3796).

### Added

- `Engine::expire_sent_welcome` marks an outbound Welcome past its delivery deadline expired in one row write: the row
  becomes `Failed` with a `WelcomeExpiry` mark, so it reads `Settled(Expired)` whatever the clock, is never published
  or marked delivered, and is not re-owed when its commit confirms (mdk#3589). `record_sent_welcome_expiry` notes that
  its expiry was recorded, and `unrecorded_welcome_expiries` lists those a stop left unrecorded, reading only rows
  that carry no OpenMLS message and naming each group it could not read (`unrecorded_welcome_expiries_in` reads one
  again).
- `Engine::own_account_self_signed_tags` reads, for this account's other leaves, a device tag that verifies under
  that leaf's own signature key, with the slot it names (mdk#3679).
- An application message sent with `only_to_members` is encrypted only into an epoch whose member accounts it all
  lists, checked at encryption for direct sends and queued ones alike; otherwise it fails with
  `AppMessageNewMembers`, or, queued, is retired through `retire_refused_queued_outbound_intent` and announced as
  `QueuedIntentRefused`.
- `Engine::deferred_stall_evidence_since` returns deferred stall evidence for rows whose arrival epoch falls in
  `min_epoch..=group.epoch`, for active epoch-gap handoffs across partial advances.
- `Engine::stored_outbound_welcome_status`, an outbound Welcome's status read from its stored rows without the
  live-group gate, for the sender's invite delivery view (mdk#1706).
- `Engine::unsealed_owed_welcomes` lists founding Welcomes a create left unsealed, for maintenance to seal (mdk#3498).
- `Engine::member_add_leaf_not_afters` lists each account in a group's current tree that still holds a leaf its Add
  built from a KeyPackage, with the earliest such KeyPackage's `Lifetime.not_after`: devices that have not committed or
  sent an Update since they were added. Advisory.
- `Engine::has_retryable_rejoin_offers` reports whether any stored rejoin offer is actionable by automatic maintenance (`rejoin_retry`) without explicit user confirmation, excluding manual offers on healthy live groups.

### Changed

- `SendIntent::UnlinkDevice` may keep the removed leaf's signature key in the slot's `removed` record once that leaf
  has committed since its Add, and refuses any `removed` record while the removed leaf is still its link's KeyPackage
  leaf (mdk#3679). Receivers are unchanged.
- An invite's and a founding create's Welcome record `deliver_until`: 7 days after
  staging, or the KeyPackage's `not_after` if sooner, and `outbound_welcome_status` reports them
  `Settled(Expired)` from then on (mdk#3589). A device link's deadline is unchanged. `sent_welcome_deliver_until` and
  the status hold a Welcome stored without a deadline to its transport timestamp plus the window.
- Budget-expired deferred-peel evictions delete the deferred row from `cgka_messages` directly instead of calling
  `release_message_for_replay`, so storage hosts are no longer notified via the release journal for budget-expired
  rows, avoiding false epoch-gap arms, `seen_events` retirement, and relay bounce-backs.
- `SendIntent::RecordRemovedSlot` stages the lone `removed` record with no tag signature key and refuses one that
  keeps a key: its Commit removes no leaf and the roster has no entry, so nothing proves one (marmot#520).
  `SendIntent::ImportDeviceGroupRejections` refuses a carried record that keeps a key. A roster state that records a
  slot as `removed` with no key holds the keys this device keeps for the slot as removed, unless one already is, so
  the app still knows the record was held. Receivers are unchanged.

### Fixed

- `drain_events` no longer keeps the peak allocation of a large event backlog: a drain larger than one background
  replay sweep (128 events) hands its buffer to the caller and leaves a bounded one behind, while routine drains still
  reuse the buffer (mdk#3585).
- Re-deferring an unopenable `PeelDeferred` row across an epoch sweep preserves its original arrival epoch instead of
  restamping it to the tip epoch.
- Deferred-peel sweeps at the retry-budget or residence-budget cutoff attempt a newly arrived peel context once before
  deleting the row, so a commit that unlocks the row on the cutoff sweep decrypts instead of being discarded.
- Replaced raw-pointer RAII cleanup guards (`PendingCommitCleanupGuard`, `NewGroupCleanupGuard`, and
  `PreparingEvolutionGuard`) with `Arc<S>` stored on `Engine<S>`, eliminating raw-pointer aliasing UB and all `unsafe`
  blocks in `cgka-engine` without changing public API signatures.
- Validated and allocated pending-publish state before committing durable staging rows across all commit-staging paths,
  ran `PendingCommitCleanupGuard`'s pending-commit and stored-proposal cleanup inside one storage transaction, and
  retained ownership of failed `SelfRemove` staging cleanups across engine retries, outbound sends, and session-open
  hydration (quarantining the group with `PendingCommitRecoveryFailed` if a storage fault persists until hydration
  retry) so failed staging leaves neither orphaned SQLite records nor wedged proposal queues.
- Audit error details use a closed classifier rather than forwarding raw error display strings, and
  `OpenMlsProjectionError::Display` omits raw message identifiers (mdk#3796).
- A Welcome now joins a group in which a member never committed after being added and the KeyPackage lifetime that
  member's leaf still carries has ended. The join no longer judges the lifetimes of leaves already in the tree (RFC
  9420 §7.3); each was judged when its Add was committed and applied. Before, every Welcome into such a group failed
  for every invitee, and the delivery was ignored as `invalid_encoding`.

### Security

- Enforced the local copy history floor (`join_epoch` and `local_copy_install_epoch`) before candidate-branch buffering and across convergence graph/pass seeding, atomically retained founding epoch anchors on group creation, and gated missing-anchor unrecoverable transitions on authenticated installed-copy lineage so unverified past-epoch headers outside a healthy group's retained history are rejected as stale instead of halting the group.

## 0.19.0 - 2026-11-22

### Breaking changes

- `group_context` no longer exports the `agent-text-stream-quic` MLS exporter secret
  (`marmot/agent-text-stream-quic`); the agent text stream is retired. Component `0x8006` is still validated and its
  required roles still enforced on create and invite.
- Sending a kind-1200 agent stream start is refused with `InvalidAppMessagePayload`; one queued before an upgrade is
  retired at drain and announced as `GroupEvent::QueuedIntentRefused`. Received starts are still accepted.

### Fixed

- Encrypted-media keys are kept for a kind-1111 thread message recognized by a lowercase `e` alone, as storage
  already reads its attachments, not only for one with a numeric `k`.

## 0.18.0 - 2026-11-20

### Breaking changes

- The `dev-device-groups` feature is gone (mdk#2628): every build may advertise the device-roster component
  (`marmot.account.device-roster.v1`). `marmot-app` lists it only while device groups are on.
- `SiblingWelcome` gains `forwarded`, encoded as version 3 when anything is forwarded: the original inviter, and for
  a copy with no invitation generation whether it is confirmed (mdk#3546). A sibling join reports it on
  `GroupJoined.forwarded`. Receivers older than this refuse a version-3 Welcome. An Add that forwards anything
  is refused with `SiblingAddUnsettled` rather than queued, so it never forwards facts read before a drain.
- `OutboundWelcomeStatus::Settled` carries a `WelcomeSettlement`: delivered, withdrawn (or retired with its rolled-back
  commit), commit superseded (also once convergence has retired the Welcome with its lost commit, and ahead of a
  deadline), expired, or untracked.
- `Engine::publish_failed_fanout`, `publish_not_delivered` and `publish_refused_as_too_large` take a `RollbackPass`
  (mdk#2332). On `RollbackPass::Later`, a host change the fanout names is recorded as not delivered and announced
  with `GroupChangeNotDelivered`; a retired queued intent is recorded on any pass.
- `Identity::load_or_generate` and `openmls_projection::apply_openmls_canonicalization_result` take the wall-clock
  time from their caller, as a `Timestamp`, instead of reading the system clock (mdk#3496). It dates a newly signed
  account identity proof and the replay-rotation obligations an apply creates.

### Added

- `Engine::stored_rejoin_welcomes` lists every stored rejoin candidate without loading its group, and
  `Engine::rejoin_offers` keeps the candidates whose group's MLS state loads, for the host's published read state
  (#3428).
- `Engine::outbound_welcome_audit_facts` reads one retained outbound Welcome's group, id, transport source,
  recipient, origin commit, KeyPackage event id and state, in any state and without its bytes, for the sender's audit. Invite and founding Welcomes record the
  transport event id of the KeyPackage they answer.
- `Engine::staged_invite_welcome_ids` lists the invite Welcomes still staged with one unconfirmed commit, which its
  rollback retires.
- `EngineBuilder::monotonic_clock` installs the `MonotonicClock` that times the engine's in-process budgets,
  deadlines and duration metrics, so a test moves time forward without sleeping (mdk#3496). An engine built without
  it runs on the new `SystemMonotonicClock`. `SystemWallClock` and `OsMaintenanceRandom`, the other defaults, are
  public, and all three are re-exported from the crate root.
- `Engine::send_host_change_with_audit_context` sends a host's group change, and `host_change_kind` names the change
  a pending commit carries, for its fanout to store (mdk#2332).
- `Engine::publish_not_delivered` rolls back a pending commit the session gave up because it reached no relay
  (mdk#2332), retiring its queued intent in the rollback's transaction and announcing it as `QueuedIntentRefused`
  with reason `not_delivered`.
- `Engine::drained_queued_intent_id` returns the queued intent the drain prepared a pending commit from, for its frozen
  fanout to name (mdk#2332).
- `Engine::retire_drained_queued_intent` retires the queued intent a drained application message or proposal came
  from once its fanout resolves, and is a no-op for an intent already retired (mdk#2332).
  `Engine::is_queued_outbound_intent` says whether an intent is still queued, so a host keeps the fanout naming it
  until it retires.
- `Engine::seeded_group_outbound_fanouts` reads a seeded-but-unhydrated group's stored fanouts without hydrating it,
  for deciding whether a delivery is worth hydrating the group for (mdk#2332). It is empty for a live, quarantined or
  unknown group.

- `Engine::private_key_packages_next_expiry` returns when the earliest issued private KeyPackage expires, and
  `Engine::has_rejoin_offers` whether any stored Welcome is a rejoin offer, so maintenance can wake for them
  (mdk#3265).

### Changed

- A newly signed account identity proof and a replay-rotation obligation are dated by the engine's wall clock
  (`EngineBuilder::maintenance_sources`), no longer by the system clock whatever the builder was given (mdk#3496).
- Every fanout rollback (`publish_failed_with_fanout`, `publish_refused_as_too_large`, `publish_not_delivered`) now
  also refuses a fanout a target may hold (`OutboundFanout::possible_exposure`), so a commit a relay may have kept
  never rolls back (mdk#1577, mdk#2332).

- `Engine::discard_private_key_packages` reads first and opens no writer transaction when nothing matches, so an
  idle maintenance pass no longer writes (mdk#2923).

### Fixed

- A refused Welcome delivery no longer marks the Welcome's content as seen (#3520). Only a completed join, or a
  declined rejoin offer, writes the content marker; a refusal marks only its delivery's wrapper, so a later delivery
  of the same Welcome can still join.
- Stored convergence leaves out this device's own commits that have not confirmed (#3531).
- `Engine::deferred_stall_evidence` propagates storage read failures instead of omitting unread rows from its sample.
  Only `StorageError::NotFound` is skipped when a row disappears after listing, so an incomplete read cannot retire
  recovery demand as though too few failures remained.
- A deferred row released while it may predate this copy's Welcome is journaled as no stall evidence
  (`release_message_for_replay_without_stall_evidence`), so a host consuming its release journal no longer arms the
  epoch gap the suppressed `TransportObjectResourceRefused` withheld (mdk#3536, mdk#3535).
- `uncount_outdated_private_key_packages` opens no writer transaction when nothing is outdated (mdk#3479).
- Hydration restores a pending commit's link to the queued intent it was drained from, from the frozen fanout that
  names it, so confirming the commit, refusing it for size or `publish_not_delivered` after a restart retires that
  intent instead of leaving it for the drain to prepare again (mdk#2332). A hydration that fails after restoring the
  link drops it with the rest of the restored pending state, so the intent is not left marked in flight.
- The drain treats a queued intent that a stored application-message or proposal fanout names as in flight, so a
  drain after a restart, or after a Welcome made the group live without hydrating it, does not prepare the intent
  again, and a later send does not queue behind it (mdk#2332).
- Received NIP-22 comments (kind 1111 with a numeric lowercase `k` tag) carry their source-epoch encrypted-media
  secret through the same ingest and replay handoff as chat attachments (#3409).

## 0.17.0 - 2026-11-15

### Added

- The engine keeps each group's committed roster (mdk#3273). Every record write that merges, clears or re-derives
  membership writes the distinct member account ids of the merged state in the same transaction, never a staged
  commit's projection, and a rewind leaves it as it was. A disbanded group's roster is the members its disband
  ended, from the disband's own evidence. Hydration records the roster of a group stored before rosters existed and
  replaces one that disagrees, with a warning that carries only a count; for a settled disband the session-open
  cheap pass does this from its tombstone. A wrong roster it cannot replace quarantines the group
  (`GroupRecordLoadFailed`) until an open replaces it; a missing one it cannot record stays missing, which never
  reads as a known membership.
- `GroupChangeGeneration::serves_reads` says whether the engine served the group's gated reads when the generation
  was read: neither quarantined nor awaiting hydration (mdk#3273).

### Fixed

- An own disband records the members it ends from the group's tree, not from its stored record (mdk#3273), so a
  record that disagreed with the tree no longer reaches the disband's tombstone.
- A contained rewind window on a storage provider without atomic group savepoints writes one snapshot, not two
  (mdk#3278). It used to run inside the snapshot fallback, so a crash left that snapshot beside the guard's and the
  next open quarantined the group. It now runs on the guard's snapshot alone, which the next open restores. A failed
  restore or release keeps that snapshot and quarantines the group for the session (`RewindRestoreFailed`), as a
  committing window's does, unless an enclosing committing window answers for it; that window keeps its own snapshot
  when it cannot release the nested one. SQLite is unchanged.
- Live ingest reuses the historical peel contexts that deferred sweeps and publish replay cache, and prepares each
  envelope once per ingest (#2492, #3406). A fresh, correctly signed envelope that misses the live key no longer
  makes the engine rebuild past group state again.
- Every OpenMLS load, fresh or cached, goes through one loader that refuses a group whose rewind restore failed
  (#3280, #3395). No entry path reached that state; the loader stops the next one that would. The crate's clippy
  configuration bans `MlsGroup::load` outside it.

## 0.16.0 - 2026-11-12

### Breaking changes

- `Engine::create_group_with_optional_app_components_and_audit_context` and
  `Engine::create_group_with_siblings_and_audit_context` take `welcome_check: Option<&dyn WelcomeSizeCheck>`
  (mdk#2334). After wrapping the founders' Welcomes, and before the creation's canonical write, a Welcome the check
  finds too large refuses the create with `EngineError::EventTooLarge { artifact: Welcome }`; the new group's OpenMLS
  state is removed. Sibling Welcomes and chosen-id creates are not checked. Pass `None` to keep the old behaviour.

### Changed

- A queued intent whose event fits none of its relays is retired, not re-drained forever (mdk#2334). Before, a drained
  commit that every group relay refused for size was rolled back and the drain staged it again on the next pass. The
  new `Engine::publish_refused_as_too_large` rolls the pending commit back like `publish_failed_fanout`, deletes the
  queued intent in the same transaction, and announces `GroupEvent::QueuedIntentRefused` with reason
  `event_too_large`, the artifact and its size class. `Engine::pending_is_queued_invite` tells a drained invite from a
  direct one.
- Engine paths read a group's stored record only through accessors that refuse a quarantined group, and the crate's
  `clippy.toml` bans the raw reads (mdk#3272). For any quarantined group, the settle API and `cancel_leave` return
  `UnknownGroup`, `has_pending_convergence_inputs` answers `false` unless a pass or replay is outstanding,
  `buffer_openmls_convergence_message` refuses it, `reissue_superseded_own_commits_from_state` and authority recovery
  skip it, and a removed copy's input is retained as quarantined rather than in the removed ring.
- `message_processor::MAX_PEEL_DEFERRED_ROWS_PER_GROUP` rises from 2,048 to 8,192,
  `MAX_PEEL_DEFERRED_BYTES_PER_GROUP` from 16 MiB to 64 MiB and `MAX_PEEL_DEFERRED_BYTES_PER_ACCOUNT` from 64 MiB to
  256 MiB (mdk#3297). A full-history recovery of a long-lived group passed the row cap, and with its epoch fixed no row
  aged out, so every later undecryptable input for the group was refused. The conformance snapshot's E3 values change
  with them.
- `Engine::ingest` runs its read-only dedup and own-echo lookups before the audit rows (mdk#3300). A message that ends
  `Ignored { Duplicate | OwnEcho }` records only `ingest_outcome`, with the delivery's transport context; if it ends
  any other way, `transport_received` and `ingest_entry` are written before its outcome or `ingest_error`.

### Fixed

- A convergence pass, deferred-peel sweep or past-epoch peel whose restore fails after it rewound a group onto a
  retained anchor no longer leaves the group live on anchor state (mdk#3272). The group is quarantined as
  `RewindRestoreFailed` with a `GroupHydrationQuarantined` event, and its input is retained. Neither
  `retry_hydrate_quarantined_group`, which answers `false`, nor a re-join Welcome clears it; the next open tries to
  restore the kept live state and replays the input only if that succeeds; otherwise the group is quarantined again.
  Meanwhile `pending_group_rejoins_for` omits the group's stored rejoin offers and `confirm_group_rejoin` returns
  `UnknownGroup` for them, since their consent token would be the anchor's.
- `EngineBuilder::build` restores every group's interrupted rewind before anything reads group state (mdk#3272). With
  deferred hydration, ingest and a Welcome join could read a seeded group's record before its hydration restored a
  rewind interrupted by a crash or a failed restore. A message could then be kept in a removed copy's ring, or a
  re-join committed on the anchor and the live state lost. A group whose restore fails at open is quarantined as
  `RewindRestoreFailed`, as is an ambiguous pair of interrupted rewinds, which used to be `GroupRecordLoadFailed`;
  a retry no longer clears either, and the next open tries again.

## 0.15.0 - 2026-11-09

- An admin's Leave records the leave before anything is published (mdk#3014). New `SendIntent::StepDownAndLeave`:
  from an admin with another active admin it writes the durable `LeaveRequest` and returns the new
  `SendResult::LeaveRequested` without staging anything, and the leave re-drive stages the step-down and then the
  SelfRemove, staging either again if it is refused or lost. The last active admin is refused with `AdminDepletion`,
  and a non-admin's call is a plain `Leave`. Plain `Leave` from an admin is still refused with `AdminCannotSelfRemove`.
  A call made while an earlier intent is queued is queued behind it, and the drain records the leave after that intent
  is prepared, in the same storage transaction that retires the queued leave, blocked if the account has become the
  last active admin meanwhile. No wire or schema change.

- A blocked leave is visible and can be cancelled (mdk#3014). When the selected branch makes a leaving account the
  last active admin, the leave re-drive records `LeaveRequest::blocked = Some(LastActiveAdmin)` and clears it as soon
  as the leave can move forward again; nothing retries meanwhile. New `Engine::leave_blocked`, and
  `Engine::cancel_leave`, which clears the request only while the leave is blocked on a `Stable`, settled group and
  otherwise returns the new `EngineError::LeaveNotBlocked`. A stored marker the branch no longer matches keeps
  `leave_redrive_owed` true until the re-drive records it. No wire or schema change.

- Retire D90/D91 device-group source-observation/proof recovery and its unused Engine APIs; sibling-Welcome origin, current tagged participation, expiry and immutable-carrier guards remain (D100).

- Separate explicit dev device-roster advertisement capability from policy-test timing overrides.

### Fixed

- Retry a failed buffered-message replay after a committed replacement Welcome through the normal background drain
  (mdk#3240). Messages retained while the copy was frozen no longer need redelivery or another publication to replay.
  The committed join returns success even if that replay fails, so inbox and automatic-rejoin callers receive its effects.

- A leaving account that the selected branch makes an admin again steps down again before its SelfRemove
  (mdk#3014). While a durable leave request exists and another active admin remains, the drain stages a step-down
  from the selected branch's admin list, so a promotion on the winning branch stands; the SelfRemove follows once that
  Commit merges; it carries only that update and leaves pending proposals in the store. The last active admin's leave
  stages nothing. A leaving account's lost step-down that did nothing else is no longer re-queued or reported as
  superseded. New `Engine::leave_redrive_owed` (forwarded by the session and runtime) is the
  scheduler's signal to keep a wake armed, and hydration schedules a group with a restored leave request. No wire or
  schema change.

- A pending proposal sealed on one branch no longer invalidates a rival branch's commit at the same epoch
  (mdk#3226). Candidate replay records a proposal that fails sender or membership-tag authentication as that
  branch's evidence and keeps judging the path's own commits, so a device that left on a branch that then loses
  (it holds its own SelfRemove) reaches the selected branch instead of staying there in `Leaving`. Selected-branch
  apply and every other proposal failure are unchanged. No wire or schema change.

- Filter sibling-Welcome origin checks to the device-group carriers being settled, so an unrelated retirement
  failure cannot block a healthy publication. Additive Engine/session/runtime queries preserve the full-query API;
  group and Sent-row scans and their errors still span storage. No wire or schema change.

- Report an already-present sibling as `SiblingAddRefusal::AlreadyPresent`, so stock selection stops instead of
  trying another private KeyPackage for a membership the selected chat already holds.

- Skip optional founding siblings whose KeyPackage ciphersuite differs from the chat, preserving ordinary creation
  and its Welcomes. Shared sibling admission reports the mismatch before staging.
- Retain exact SelfUpdate publication bytes across compatibility restart even when Welcome storage is unavailable.
  Ordinary updates have no Welcome artifacts to discover.
- Allow member recovery past ownerless ordinary Preparing work and obsolete ordinary source records, including
  rollback after a crash during recovery preparation. Current-source prepared/attempted publications and retained
  recovery artifacts still block it.
- Keep the origin Commit on promoted existing-group Welcomes. Reversible branch loss holds the exact artifact and
  retry owner for re-adoption; only terminal origins atomically retire undelivered Welcomes. Already delivered
  usable copies still require explicit replacement consent.
- Reserve saved publication handles from independent durable metadata before hydration. Corrupt pending artifacts
  no longer block healthy groups once that bound exists; exhausted handles refuse staging before mutation.
- Keep recovery send refusals consistent with source validation: pending leave/disband is transient; legacy-cutover
  and device-group refusal is permanent and happens before staging.
- Attachment-bearing kind-7 reactions carry their authenticated source-epoch
  encrypted-media key through receive and convergence replay, including late
  replay after that epoch's retained anchor is pruned (mdk#2151). Plain
  reactions and other attachment-free applications carry no media key.

### Changed

- Capture immutable authenticated admission generations and local Welcome associations atomically with native
  founding/join (mdk#2628 D96). `SiblingWelcome` adds optional `invitation_generation`: None retains V1 bytes, Some
  emits V2 after `to`. New automatic sibling Adds inherit the original anchor; old obligations are never converted.
  Custom experimental senders and receivers must update together; no capability negotiation is added.

- Stop collecting and recording announced KeyPackages when applying device
  rosters (mdk#2863, D81). Roster state, tag-key history and convergence
  behavior are unchanged.
